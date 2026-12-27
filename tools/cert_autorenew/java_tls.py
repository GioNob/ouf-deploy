import hashlib
import re
import shlex
import tempfile
from pathlib import Path

from common import docker, file, inode, need, regular
import site_profile as site
from site_profile import mounted

# Set to the SHA-256 of TlsProbe.class from the pinned CI compiler.
TLS_PROBE_SHA256 = "1a46a283cfe602bd82a50f5051105dfbf2c45cba30f5a2b2e723e0067bab1448"
OPTIONS = ("JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")
PROP = "-Djavax.net.ssl.trustStore"
OVERRIDE = ("@", "-javaagent:", "-agentlib:", "-agentpath:", "-Xbootclasspath",
            "--patch-module", "--upgrade-module-path", "-Djava.security.", "-Djava.home=",
            "-Djavax.net.", "-Djdk.tls.", "-Dsun.security.", "-Djsse.", "-Dhttps.")


def verify_probe(code):
    payload = file(code / "TlsProbe.class").read_bytes()
    need(len(payload) > 8 and payload.startswith(bytes.fromhex("cafebabe00000034")),
         "PROBE_JAVA_8_BYTECODE_REQUIRED")
    need(hashlib.sha256(payload).hexdigest() == TLS_PROBE_SHA256, "PROBE_SHA256_MISMATCH")
    return payload


def image_file(pid, path):
    root = Path(f"/proc/{pid}/root")
    for part in Path(path).parts[1:]:
        root /= part
        need(not root.is_symlink(), "IMAGE_FILE_SYMLINK")
    regular(root)
    return root


def java_pids(row, deadline=None):
    table = docker("JAVA_PROCESS", "top", row["cid"], "-o", "pid,comm",
                   deadline=deadline).stdout.splitlines()
    pids = [parts[0] for line in table[1:] if (parts := line.split())[1:] == [b"java"]]
    need(all(pid.isdigit() for pid in pids), "JAVA_PROCESS_UNPROVEN")
    return pids


def java_process(row, config, deadline=None):
    pids = java_pids(row, deadline=deadline)
    need(pids, "JAVA_PROCESS_NOT_STARTED")
    need(len(pids) == 1, "JAVA_PROCESS_UNPROVEN")
    pid = pids[0].decode("ascii")
    proc = Path("/proc") / pid
    java = image_file(pid, row["java"])
    need(inode(java.stat()) == inode((proc / "exe").stat()), "JAVA_BINARY_DRIFT")
    argv = (proc / "cmdline").read_bytes().decode().strip("\0").split("\0")
    env = dict(item.split("=", 1) for item in
               (proc / "environ").read_bytes().decode().split("\0") if "=" in item)
    need(all(env.get(key) == config.get(key) for key in OPTIONS), "JVM_OPTIONS_DRIFT")
    opts = [arg for key in OPTIONS for arg in shlex.split(env.get(key, ""))]
    # The R3 Semantic recipe passes exactly these three settings through java.args.
    args_file = "/run/ouf-discovery-trust/java.args"
    if row.get("r3") and opts == ["@" + args_file] and env.get("JDK_JAVA_OPTIONS") == opts[0]:
        path = image_file(pid, args_file)
        need(path.stat().st_size <= 1024, "JVM_TRUST_SETTINGS_UNPROVEN")
        opts = path.read_text(encoding="ascii").splitlines()
        need(len(opts) == 3, "JVM_TRUST_SETTINGS_UNPROVEN")
    trust = [arg for arg in opts if arg.startswith(PROP)]
    allowed = {PROP + "=" + row["trust"], PROP + "Type=PKCS12", PROP + "Password=changeit"}
    need(len(trust) == 3 and set(trust) == allowed
         and not any(arg.startswith(OVERRIDE) for arg in argv[1:])
         and not any(arg.startswith(OVERRIDE) for arg in opts if arg not in trust),
         "JVM_TRUST_SETTINGS_UNPROVEN")
    found = re.search(r"(?m)^NSpid:[ \t]+([1-9][0-9]*(?:[ \t]+[1-9][0-9]*)+)$",
                      (proc / "status").read_text())
    need(found, "JVM_NAMESPACE_PID_UNPROVEN")
    return proc, found[1].split()[-1]


def java_peer(row, config, ip, store, deadline=None):
    proc, pid = java_process(row, config, deadline=deadline)
    mounted(proc.name, row["trust"], store)
    payload = verify_probe(site.HERE)
    with tempfile.TemporaryDirectory(prefix="ouf-jsse-", dir=proc / "root/tmp") as tmp:
        probe = Path(tmp)
        bytecode = probe / "TlsProbe.class"
        bytecode.write_bytes(payload)
        bytecode.chmod(0o644)
        probe.chmod(0o755)
        result = docker("JSSE_HANDSHAKE", "exec", row["cid"], row["java"], "-XX:-UsePerfData",
                        "-cp", "/tmp/" + probe.name, "TlsProbe", pid, row["trust"], "PKCS12",
                        site.HOST, str(site.PORT), ip, timeout=20, check=False, deadline=deadline)
    if result.returncode:
        need(not re.search(rb'(?m)^Exception in thread "main" java\.net\.ConnectException: '
                           rb'Connection refused\r?$', result.stderr), "TLS_CONNECTION_REFUSED")
        need(not re.search(rb'(?m)^Exception in thread "main" java\.net\.SocketTimeoutException:',
                           result.stderr), "TLS_HANDSHAKE_TIMEOUT")
        need(result.returncode != 124, "JSSE_HANDSHAKE_TIMEOUT")
        need(False, f"JSSE_HANDSHAKE_EXIT_{result.returncode}")
    return result.stdout.decode("ascii").strip()
