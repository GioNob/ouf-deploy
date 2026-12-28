"""Narrow TLS exception for the sealed creation-frame observer (both roles)."""
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat
import subprocess


def check(ok):
    if not ok:
        raise ValueError("R3_TLS_BINDING_DRIFT")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def routes(raw, replacement=None):
    """Preserve even whitespace and escapes outside the two SSL strings."""
    def unique(pairs):
        check(len(dict(pairs)) == len(pairs))
        return dict(pairs)

    check(raw.endswith(b"\n#END\n"))
    doc = json.loads(raw[:-5], object_pairs_hook=unique)
    resource, = doc["ssls"]
    check(resource["snis"] == ["ouf-semantic-southbound-v2"]
          and resource["type"] == "server" and type(resource["status"]) is int
          and resource["status"] == 1 and not {"certs", "keys"}.intersection(resource))
    values = tuple(resource[name].encode("ascii") for name in ("cert", "key"))
    check(all(values) and values[0] != values[1] and b'"@CERT@"' not in raw and b'"@KEY@"' not in raw)
    masked = updated = raw
    for i, original in enumerate(values):
        token = json.dumps(original.decode("ascii")).encode()
        check(raw.count(token) == 1)
        masked = masked.replace(token, (b'"@CERT@"', b'"@KEY@"')[i])
        if replacement:
            updated = updated.replace(token, json.dumps(replacement[i].decode("ascii")).encode())
    if replacement:
        check(routes(updated)[:2] == (digest(masked), replacement))
    return digest(masked), values, updated


def read_file(path, uid=0, mode=0o600, limit=1048576):
    path = Path(path)
    check(path.is_absolute() and ".." not in path.parts)
    for parent in path.parents:
        info = parent.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
              and info.st_uid == info.st_gid == uid and stat.S_IMODE(info.st_mode) == mode
              and 0 < info.st_size <= limit)
        raw = os.read(fd, limit + 1)
        check(len(raw) == info.st_size and os.path.samestat(info, path.lstat())
              and info.st_ctime_ns == os.fstat(fd).st_ctime_ns)
        return raw
    finally:
        os.close(fd)


def verify_leaf(ca, host, cert, key, executable="/usr/bin/openssl"):
    def openssl(data, *args):
        process = subprocess.run([executable, *args], input=data, capture_output=True,
                                 timeout=2, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        check(process.returncode == 0)
        return process.stdout

    check(re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+"
                       rb"-----END CERTIFICATE-----\r?\n?", cert))
    openssl(cert, "verify", "-no-CApath", "-no-CAstore", "-CAfile", ca, "-verify_depth", "0",
            "-purpose", "sslserver", "-verify_hostname", host)
    fields = openssl(cert, "x509", "-noout", "-ext", "subjectAltName,extendedKeyUsage")
    lines = [line.strip() for line in fields.decode("ascii").splitlines()]
    check(len(lines) == 4 and dict(zip(lines[::2], lines[1::2])) == {
        "X509v3 Subject Alternative Name:": "DNS:" + host,
        "X509v3 Extended Key Usage:": "TLS Web Server Authentication"})
    check(openssl(cert, "x509", "-noout", "-pubkey") ==
          openssl(key, "pkey", "-passin", "pass:", "-pubout"))


def continuity(anchor, data, executable="/usr/bin/openssl"):
    """The signed observer accepts a successor only with proof from the pinned predecessor."""
    import tempfile
    expected = anchor
    first = None
    for link in data["links"]:
        prior = link["prior"].encode("ascii")
        check(digest(prior) == expected)
        if first is None:
            first = prior
        expected = link["next"]
        check(re.fullmatch("[0-9a-f]{64}", expected))
        message = b"ouf.r3.ca.v1\n" + expected.encode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            key, signature = Path(tmp)/"pub", Path(tmp)/"signature"
            signature.write_bytes(bytes.fromhex(link["signature"]))
            args = dict(timeout=5, capture_output=True, env={"LC_ALL":"C", "PATH":"/usr/bin:/bin"})
            check(subprocess.run([executable, "x509", "-pubkey", "-noout", "-out", key],
                                 input=prior, **args).returncode == 0)
            check(subprocess.run([executable, "dgst", "-sha256", "-verify", key,
                                  "-signature", signature], input=message, **args).returncode == 0)
    current = data["current"].encode("ascii")
    check(first and digest(current) == expected)
    previous = data["links"][-1]["prior"].encode("ascii")
    check(data["phase"] in ("dual", "single"))
    return first, previous, current


def admitted_ca(policy, anchor, ca):
    try:
        data = json.loads(read_file("/var/lib/ouf-r3-cert-renewal/active-ca.json"))
    except FileNotFoundError:
        check(digest(read_file(ca)) == anchor["ca"])
        return
    first, prior, current = continuity(anchor["ca"], data)
    active = read_file(ca)
    dual = data["phase"] == "dual"
    check(active == current or (dual and active == prior))
    bundle, = [r for r in policy["sources"] if Path(r["source"]).name == "trust-bundle.pem"]
    raw = read_file(bundle["source"], 0, 0o644, bundle["maxBytes"])
    suffix = prior.rstrip()+b"\n"+current if dual else current
    check(bundle["readOnly"] and raw.endswith(suffix))
    # No external anchor, even whitespace in the original prefix, may be changed.
    check(digest(raw[:-len(suffix)]+first) == bundle["sha256"])
    bundle["sha256"] = digest(raw)


def admitted(policy, anchor):
    # This function is embedded in the signed observer. No import from mutable site code.
    ca = "/etc/ouf/r3-cert-renewal/ca.crt"
    admitted_ca(policy, anchor, ca)
    rows = anchor["files"]
    raw = [read_file(row["source"], row["uid"], row["mode"], row["maxBytes"]) for row in rows]
    active = json.loads(read_file("/var/lib/ouf-r3-cert-renewal/active.json"))
    check(active == [digest(value) for value in raw])
    masked, south, _ = routes(raw[2])
    check(masked == anchor["routes"])
    verify_leaf(ca, "ouf-semantic-provider-v2", *raw[:2])
    verify_leaf(ca, "ouf-semantic-southbound-v2", *south)
    matched = []
    for item in policy["sources"]:
        for index, row in enumerate(rows):
            if item == row:
                matched.append(index)
                item["sha256"] = active[index]
    check(sorted(matched) in ([0, 1], [2]))


def select(policies):
    adapter = policies["adapter"]["sources"]
    south = policies["southbound"]["sources"]

    def one(rows, name):
        row, = [item for item in rows if Path(item["source"]).name == name]
        return row

    routes_row, = [r for r in south if r["target"] == "/run/ouf-semantic-provider/historical-apisix.yaml"]
    files = [one(adapter, "server.crt"), one(adapter, "server.key"), routes_row]
    check(len({row["source"] for row in files}) == 3)
    for row, uid in zip(files, (10006, 10006, 636)):
        check(row["uid"] == row["gid"] == uid and row["mode"] == 0o600 and row["readOnly"] is True)
    return files


def origin(policies, installed=None):
    files = select(policies)
    raw = [read_file(row["source"], row["uid"], row["mode"], row["maxBytes"]) for row in files]
    original = [digest(value) for value in raw] == [row["sha256"] for row in files]
    ca = read_file("/etc/ouf/r3-cert-renewal/ca.crt")
    check(re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+"
                       rb"-----END CERTIFICATE-----\r?\n?", ca))
    for policy in policies.values():
        bundle, = [r for r in policy["sources"] if Path(r["source"]).name == "trust-bundle.pem"]
        data = read_file(bundle["source"], 0, 0o644, bundle["maxBytes"])
        check(bundle["readOnly"] is True and digest(data) == bundle["sha256"]
              and data.rstrip().endswith(b"\n" + ca.rstrip()))
    pins = {"ca": digest(ca), "routes": routes(raw[2])[0]}
    if not original:
        # A previous TLS-only transition already installed the signed exception.
        check(installed is not None and b"def admitted(" in installed
              and observer(installed, policies, pins, verify_only=True) == installed)
        check([digest(value) for value in raw] == json.loads(
            read_file("/var/lib/ouf-r3-cert-renewal/active.json")))
    return pins


def observer(raw, policies, pins, *, verify_only=False):
    check(set(pins) == {"ca", "routes"} and all(re.fullmatch("[0-9a-f]{64}", v) for v in pins.values()))
    anchor = dict(pins, files=select(policies))
    marker = b"        policy=decode(policy_raw)\n"
    check(raw.count(marker) == 1)
    functions = (check, digest, routes, read_file, verify_leaf, continuity, admitted_ca, admitted)
    code = "import subprocess, re\n" + "\n".join(inspect.getsource(fn) for fn in functions)
    encoded = json.dumps(anchor, sort_keys=True)
    call = f"        admitted(policy, json.loads({encoded!r}))\n"
    if b"def admitted(" in raw:
        check(raw.count(marker + call.encode()) == 1)
        if raw.startswith(code.encode()):
            return raw
        # A new signed successor may upgrade the exact leaf-only observer.
        # Neither the installed file nor its signed digest is changed in place.
        previous = "import subprocess, re\n" + "\n".join(inspect.getsource(fn) for fn in
                   (check, digest, routes, read_file, verify_leaf, admitted))
        previous = previous.replace("    admitted_ca(policy, anchor, ca)",
                                    '    check(digest(read_file(ca)) == anchor["ca"])').encode()
        check(raw.startswith(previous))
        return raw if verify_only else code.encode() + raw[len(previous):]
    return code.encode() + raw.replace(marker, marker + call.encode())
