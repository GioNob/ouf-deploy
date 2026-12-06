import re
import shlex
import tempfile
from pathlib import Path, PurePosixPath

from common import docker, file, inode, need, regular
import site_profile as site
from site_profile import mounted

OPTIONS = ("JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")
PROP = "-Djavax.net.ssl.trustStore"
OVERRIDE = ("@", "-javaagent:", "-agentlib:", "-agentpath:", "-Xbootclasspath",
            "--patch-module", "--upgrade-module-path", "-Djava.security.", "-Djava.home=",
            "-Djavax.net.", "-Djdk.tls.", "-Dsun.security.", "-Djsse.", "-Dhttps.")


def compile_probe(profile, code):
    site.configure(profile)
    row = site.CLIENTS[0]
    site.inspect(row)
    javac = str(PurePosixPath(row["java"]).with_name("javac"))
    result = docker(
        "PROBE_COMPILATION", "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user", f'{row["uid"]}:{row["uid"]}',
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777", "--interactive",
        "--entrypoint", "/bin/sh", row["image"], "-ec",
        'export PATH=/usr/bin:/bin; unset JDK_JAVA_OPTIONS JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVAC_OPTIONS; '
        'cd /tmp; cat > TlsProbe.java; "$1" --release 8 TlsProbe.java >&2; cat TlsProbe.class',
        "ouf-probe-compiler", javac, data=(code / "TlsProbe.java").read_bytes(), timeout=60,
    )
    need(len(result.stdout) > 8 and result.stdout.startswith(bytes.fromhex("cafebabe00000034")),
         "PROBE_JAVA_8_BYTECODE_REQUIRED")
    (code / "TlsProbe.class").write_bytes(result.stdout)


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
    payload = file(site.HERE / "TlsProbe.class").read_bytes()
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
