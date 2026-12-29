import hashlib
import re

from certs import fingerprint
from common import docker, file, need, sha
from java_tls import image_file, java_process
from site_profile import inspect

PASSWORD = "changeit"


def keytool(row, work, *args):
    return docker(
        "KEYTOOL_" + row["label"], "run", "--rm", "--pull=never", "--network", "none",
        "--read-only", "--log-driver", "none", "--user", "0:0", "--entrypoint", row["keytool"],
        "--mount", f"type=bind,source={work},target=/work",
        "--env", "JAVA_TOOL_OPTIONS=", "--env", "JDK_JAVA_OPTIONS=", "--env", "_JAVA_OPTIONS=",
        row["image"], "-J-Duser.language=en", "-J-Duser.country=US", "-J-XX:-UsePerfData",
        *args, timeout=60,
    ).stdout


def listed(raw):
    entries = raw.split(b"Alias name: ")[1:]
    count = re.search(rb"(?m)^Your keystore contains ([0-9]+) entr(?:y|ies)\s*$", raw)
    need(count and int(count[1]) == len(entries), "KEYTOOL_LIST_COUNT")
    result = {}
    for entry in entries:
        alias = entry.splitlines()[0].decode("utf-8")
        types = re.findall(rb"(?m)^Entry type: (\w+)\s*$", entry)
        need(alias not in result and types == [b"trustedCertEntry"]
             and entry.count(b"-----BEGIN CERTIFICATE-----") == 1, "KEYTOOL_TRUST_ENTRY")
        result[alias] = fingerprint(entry)
    return result


def build(window, row, old_ca):
    pid, _, env = inspect(row)
    java_process(row, env)
    cacerts = row["cacerts"]
    need(sha(image_file(pid, row["keytool"])) == row["keytoolSha256"]
         and sha(image_file(pid, cacerts)) == row["cacertsSha256"], "JDK_CONTENT_DRIFT")
    return assemble(window, row, old_ca)


def assemble(window, row, old_ca=None):
    """First provisioning has only the new CA. Rollover retains both anchors."""
    cacerts = row["cacerts"]
    work = window / row["label"]
    work.mkdir(mode=0o700)
    anchors = {"stage-new": window / "ca.pem"}
    if old_ca is not None:
        anchors = {"stage-old": old_ca, **anchors}
    if "siteCa" in row:
        raw = file(row["siteCa"]).read_bytes()
        need(hashlib.sha256(raw).hexdigest() == row["siteCaSha256"], "SITE_CA_DRIFT")
        pattern = rb"-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----"
        certs = re.findall(pattern, raw)
        need(certs and not re.sub(pattern, b"", raw).strip(), "SITE_CA_FORMAT")
        for index, pem in enumerate(certs):
            anchor = work / ("site-" + str(index) + ".pem")
            anchor.write_bytes(pem + b"\n")
            anchors[anchor.stem] = anchor
    for name, path in anchors.items():
        if path.parent != work:
            (work / f"{name}.pem").write_bytes(path.read_bytes())
    original = listed(keytool(row, work, "-list", "-rfc", "-keystore", cacerts,
                              "-storetype", "PKCS12", "-storepass", PASSWORD))
    need(len(original) == row["trustedEntries"], "JDK_ANCHOR_COUNT")
    expected = dict(original)
    target = "/work/truststore.p12"
    dest = ("-keystore", target, "-storetype", "PKCS12", "-storepass", PASSWORD)
    keytool(row, work, "-importkeystore", "-noprompt", "-srckeystore", cacerts,
            "-srcstoretype", "PKCS12", "-srcstorepass", PASSWORD, "-destkeystore", target,
            "-deststoretype", "PKCS12", "-deststorepass", PASSWORD)
    for alias in anchors:
        pem = f"{alias}.pem"
        value = fingerprint((work / pem).read_bytes())
        need(alias not in expected and value not in expected.values(), "STAGE_CA_COLLISION")
        keytool(row, work, "-importcert", "-noprompt", "-alias", alias, "-file", "/work/" + pem,
                *dest)
        expected[alias] = value
    need(listed(keytool(row, work, "-list", "-rfc", *dest)) == expected, "JDK_ANCHOR_SET_DRIFT")
    (work / "truststore.p12").replace(window / (row["label"] + ".p12"))
    return len(expected)


def check_anchors(store, bundle):
    """Also check the initial delivery, when there is no predecessor journal."""
    from certs import PEM
    from common import run
    wanted = {fingerprint(match.group()) for match in PEM.finditer(bundle)}
    need(wanted and not PEM.sub(b"", bundle).strip(), "SITE_CA_FORMAT")
    raw = run("KEYTOOL_TRUST", "/usr/bin/keytool", "-J-Duser.language=en", "-J-Duser.country=US",
              "-list", "-rfc", "-keystore", file(store), "-storetype", "PKCS12",
              "-storepass", PASSWORD, timeout=60).stdout
    need(wanted.issubset(listed(raw).values()), "TRUSTSTORE_CONTENT")


def reconcile(store, previous, successor, mode, extra=()):
    # Work on an offline copy. No module is given the CA key or a writable mount.
    import tempfile
    from pathlib import Path
    from common import run
    def require(ok):
        need(ok, "TRUSTSTORE_CONTENT")
    old, new = fingerprint(file(previous).read_bytes()), fingerprint(file(successor).read_bytes())
    require(old != new)
    with tempfile.TemporaryDirectory() as work:
        candidate = Path(work)/"truststore"
        candidate.write_bytes(file(store).read_bytes())
        def tool(*args):
            return run("KEYTOOL_TRUST", "/usr/bin/keytool", "-J-Duser.language=en", "-J-Duser.country=US", *args,
                       "-keystore", candidate, "-storetype", "PKCS12", "-storepass", "changeit", timeout=60).stdout
        entries = listed(tool("-list", "-rfc"))
        expected = dict(entries)
        known = [(old, previous), (new, successor)]
        known.extend((fingerprint(file(source).read_bytes()), source) for source in extra)
        require(any(der in entries.values() for der, _ in known))
        for der, source in known:
            wanted = mode == "dual" or der == (old if mode == "old" else new)
            matches = [alias for alias, value in entries.items() if value == der]
            if wanted and not matches:
                alias = "ouf-" + der
                require(alias not in entries)
                tool("-importcert", "-noprompt", "-alias", alias, "-file", source)
                expected[alias] = der
            elif not wanted:
                for alias in matches:
                    tool("-delete", "-alias", alias)
                    del expected[alias]
        require(listed(tool("-list", "-rfc")) == expected)
        return candidate.read_bytes()
