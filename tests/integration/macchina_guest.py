"""Sonde inviate su stdin via SSH. Solo per la Debian sintetica del banco."""
from contextlib import redirect_stdout
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import time

MEDIA = Path("/mnt/ouf977")
BOOT = Path("/proc/sys/kernel/random/boot_id")
PROFILE = Path("/opt/ouf-platform/profile.json")
LAB = Path("/var/lib/prova977")


def read(path):
    return json.loads(path.read_bytes())


def run(*args, data=None):
    return sp.check_output(args, input=data, text=True, timeout=90).strip()


def require(value):
    if not value:
        raise ValueError()


def mount():
    MEDIA.mkdir(exist_ok=True)
    disk = "/dev/disk/by-label/OUF977"
    if not MEDIA.is_mount():
        run("mount", "-o", "ro,nosuid,nodev", disk, MEDIA)
    require(Path(run("findmnt", "-nro", "SOURCE", "-M", MEDIA)).samefile(disk))
    require("ro" in run("findmnt", "-nro", "OPTIONS", "-M", MEDIA).split(","))


def install(small, phase, prepare=False):
    mount()
    sp.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"],
           cwd=MEDIA, stdout=sp.DEVNULL, check=True)
    args = ["bash", "./installa.sh"]
    if small:
        args.append("prepara" if prepare else phase)
    journals = (Path("/var/lib/ouf-a5.json"),)
    if not small:
        root = Path(read(MEDIA/"macchina.json")["paths"]["root"])
        journals += (root/"journal/servizi.json",)
    with sp.Popen(args, cwd=MEDIA, stdout=sp.DEVNULL, stdin=sp.DEVNULL) as child:
        if phase != "-":
            while child.poll() is None:
                if small:
                    pending = Path("/run/prova977-deposito").exists()
                else:
                    pending = any(p.is_file() and read(p)["pending"] == phase for p in journals)
                if pending and child.poll() is None:
                    print("TAGLIO", flush=True)
                    break
                time.sleep(.05)
        rc = child.wait()
    return rc if rc in (0, 75) else 2


def sql(small):
    pg = "banco-db" if small else read(PROFILE)["generation"]["roles"]["postgres"]
    return ["docker", "exec", "-i", "-u", "postgres", pg, "psql", "-XwqAt",
            "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres"]


def writes(small, nonce):
    # Non chiudere stdin prima del taglio. La seconda sessione non è necessaria:
    # RETURNING conferma l'INSERT, la transazione resta aperta fino al SIGKILL.
    with sp.Popen(sql(small), stdin=sp.PIPE, stdout=sp.PIPE, text=True) as pg:
        pg.stdin.write(f"""SET synchronous_commit=on;
BEGIN;
CREATE TABLE prova_{nonce} (n bigint PRIMARY KEY);
INSERT INTO prova_{nonce} VALUES (0);
COMMIT;
BEGIN;
INSERT INTO prova_{nonce} VALUES (1) RETURNING n;
""")
        pg.stdin.flush()
        require(pg.stdout.readline() == "1\n")
        for i in range(2, 60002):
            pg.stdin.write(f"INSERT INTO prova_{nonce} VALUES ({i}) RETURNING n;\n")
            pg.stdin.flush()
            require(pg.stdout.readline().strip() == str(i))
            if i == 3:
                print("TAGLIO", flush=True)
            time.sleep(.01)
    raise ValueError()


def system(unit, prop):
    return run("systemctl", "show", unit, "-p", prop, "--value")


def expected_levels(root, profile):
    site = read(root/"inbox/sito.json")
    sys.path.insert(0, str(Path(site["access"]["codeRoot"])/"tests/integration"))
    sys.path.insert(0, site["access"]["codeRoot"])
    from tools.platform_restart import profile as boot
    boot.validate_generation(profile)
    batch = read(root/"servizi/live/d213.json")
    services = batch["recovery"]["services"]
    expected = [[services[r]["name"] for r in group if r in services] for group in boot.ORDER]
    levels = [[c["containerName"] for c in level["containers"]] for level in profile["levels"]]
    require([g for g in expected if g] == levels)
    require({v["name"] for v in services.values()} == set(profile["generation"]["active"]))
    journal = read(root/"journal/servizi.json")
    require(journal["pending"] is None and journal["done"]["avvio"] == hashlib.sha256(PROFILE.read_bytes()).hexdigest())
    for timer in journal["done"]["materiali"]:
        require(run("systemctl", "is-active", timer) == "active")
    return levels


def inventory(small, restart, root=None):
    if small:
        unit = "banco.service"
        levels = [["banco-db"], ["banco-web"]]
        ids = {}
        require(run("systemctl", "is-active", unit) == "active")
    else:
        unit = "ouf-platform-start.service"
        for timer in ("ouf-guardian.timer", "ouf-certificati.timer"):
            require(run("systemctl", "is-enabled", timer) == "enabled")
            require(run("systemctl", "is-active", timer) == "active")
        run("ouf-stato")
        run("ouf-certificati", "stato")
        profile = read(PROFILE)
        ids = profile["generation"]["active"]
        levels = expected_levels(root, profile)
    require(run("systemctl", "is-enabled", unit) == "enabled")
    if restart:
        # L'unità OUF è oneshot senza RemainAfterExit. Result da solo vale
        # success anche quando non è mai partita.
        require(system(unit, "Result") == "success")
        require(int(system(unit, "ExecMainExitTimestampMonotonic")) > 0)
    previous = ""
    seen = []
    for group in levels:
        times = []
        for name in group:
            cid, alive, policy, started = run(
                "docker", "inspect", "-f",
                "{{.Id}} {{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{.State.StartedAt}}",
                name).split()
            require(alive == "true" and policy == "no" and (small or ids[name] == cid))
            seen.append(cid)
            times.append(started.rstrip("Z"))
        # finish valida servizi già in esecuzione. Solo un avvio a freddo
        # deve averli lanciati in ordine di livello in questo boot.
        if restart or small:
            require(previous < min(times))
        previous = max(times)
    return hashlib.sha256(" ".join(seen).encode()).hexdigest()


def web():
    context = ssl.create_default_context(cafile=str(LAB/"server.pem"))
    for path, body in (("/", b"pagina"), ("/api", b'{"pronto":true}')):
        with socket.create_connection(("127.0.0.1", 9443), timeout=5) as conn:
            with context.wrap_socket(conn, server_hostname="vm.test") as sock:
                sock.sendall(f"GET {path} HTTP/1.0\r\nHost: vm.test\r\n\r\n".encode())
                response = http.client.HTTPResponse(sock)
                response.begin()
                require(response.status == 200 and response.read(1024) == body)


def site_checks(root):
    site = read(root/"inbox/sito.json")
    import prova_generale as lab
    with redirect_stdout(sys.stderr):
        for module in lab.MODULES:
            lab.health(root/"servizi"/("live" if module == "mcp" else "created"), module)
        lab.site_access.live(site, root)


def check(small, restart, root, nonce):
    # Codici chiusi per la diagnosi. Non esportare stdout dei servizi.
    try:
        require(run("systemctl", "is-system-running") == "running")
        require(not run("systemctl", "--failed", "--no-legend", "--plain", "--no-pager"))
    except Exception:
        return 20
    try:
        digest = inventory(small, restart, root)
    except Exception:
        return 21
    try:
        if small:
            web()
        else:
            site_checks(root)
    except Exception:
        return 22
    try:
        query = "SELECT 1;" if nonce == "-" else f"SELECT n FROM prova_{nonce} ORDER BY n;"
        require(run(*sql(small), data=query) == ("1" if nonce == "-" else "0"))
    except Exception:
        return 23
    print(digest, Path("/proc/uptime").read_text().split()[0])
    return 0


def main(action, mode, boot, phase, path, nonce, restart):
    small = mode == "minima"
    current = BOOT.read_text().strip()
    if action == "boot":
        require(Path("/var/lib/cloud/instance/boot-finished").exists())
        run("cloud-init", "status", "--wait")
        print(current)
        return 0
    require(boot == current)
    if action in ("reboot", "poweroff"):
        run("systemctl", action)
    elif action in ("installa", "prepara"):
        return install(small, phase, action == "prepara")
    elif action == "scrivi":
        writes(small, nonce)
    elif action == "verifica":
        return check(small, restart == "si", Path(path), nonce)
    else:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
