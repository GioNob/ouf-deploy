"""A5 HTTPS. The timer never starts a stopped service and never orders certificates."""
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.a5 import tls_pubblico as tls
from scripts.a5.machine import require, seed, private_directory, Stop, RESTORE
from tools.module_release.contract import digest
from tools.site_profile import foundation

SOCKET = "unix//config/admin.sock"
UNIT = "ouf-tls-pubblico"
STATUS = "tls-pubblico.json"


def atom(path, raw):
    from tools.platform_restart.profile import sync_dir
    if path.exists() and not path.is_symlink() and path.read_bytes() == raw:
        return False
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    if os.name == "posix":
        sync_dir(path.parent)
    return True


def supplied(t):
    """Snapshot both inputs before verification. Caddy reads one immutable PEM pair."""
    values = []
    for field in ("catena", "chiave"):
        path = Path(t[field])
        info = path.lstat()
        require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and 0 < info.st_size < 1048576 and (os.name != "posix" or
                (info.st_uid == 0 and not info.st_mode & (0o077 if field == "chiave" else 0o022))),
                "Controllare permessi e percorso dei file TLS")
        values.append(path.read_bytes().strip()+b"\n")
    chain, key = values
    require(re.fullmatch(rb"(-----BEGIN CERTIFICATE-----\s+[a-zA-Z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+", chain)
            and re.fullmatch(rb"-----BEGIN ((?:EC |RSA )?PRIVATE KEY)-----\s+[a-zA-Z0-9+/=\r\n]+-----END \1-----\s*", key),
            "Usare PEM, certificato seguito da intermedi e chiave separata")
    with tempfile.TemporaryDirectory() as tmp:
        bundle, pair = Path(tmp)/"chain", Path(tmp)/"pair"
        bundle.write_bytes(chain)
        pair.write_bytes(chain+key)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(pair, password=b"")
        san = subprocess.run(["openssl", "x509", "-in", bundle, "-noout", "-ext", "subjectAltName"],
                             capture_output=True, timeout=5, check=True)
        require(b"DNS:" in san.stdout, "Il certificato deve elencare i nomi DNS")
        for host in filter(None, (t["api"], t["iam"])):
            subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", host,
                            "-untrusted", bundle, bundle], check=True, timeout=10,
                           capture_output=True, stdin=subprocess.DEVNULL)
    return chain+key


def dns_ready(settings, address):
    # Skip /etc/hosts. Those names intentionally point to the private peers.
    target = ipaddress.IPv4Address(address)
    for name in filter(None, (settings["api"], settings["iam"])):
        result = subprocess.run(["getent", "-s", "dns", "ahostsv4", name],
                                timeout=12, capture_output=True)
        ips = {row.split()[0].decode() for row in result.stdout.splitlines() if row.strip()}
        if result.returncode or not ips or (target.is_global and ips != {address}):
            return False
    return True


def active_leaf(path):
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(path, password=b"")
    leaf, end, _ = path.read_bytes().partition(b"-----END CERTIFICATE-----")
    return ssl.PEM_cert_to_DER_cert((leaf+end).decode("ascii"))


def renewal_warning(settings):
    try:
        if all(Path(settings[key]).is_file() for key in ("catena", "chiave")):
            return ""
    except OSError:
        pass
    return ("Avviso rinnovo TLS. Ripristinare i file originali dell’ente prima del rinnovo. "
            "Catena attesa in "+settings["catena"])


def check_peer(address, name, cafile=None, *, expected=None):
    with socket.create_connection((address, 443), 5) as raw:
        context = ssl.create_default_context(cafile=cafile)
        if expected is not None:
            context.hostname_checks_common_name = False
        with context.wrap_socket(raw, server_hostname=name) as peer:
            if expected is not None and peer.getpeercert(binary_form=True) != expected:
                raise ValueError("Certificato servito diverso")
            chain = peer.get_verified_chain()
            # Debian 13 Python 3.13, include intermediate expiry in D-216.
            until = []
            for der in chain[:-1] or chain:
                out = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-enddate"],
                                     input=der, capture_output=True, check=True, timeout=5)
                until.append(ssl.cert_time_to_seconds(out.stdout.decode().split("=", 1)[1].strip()))
            return min(until)


def reason(log):
    # Do not publish CA responses, account identifiers or request details.
    text = log.lower()
    if "ratelimited" in text or "rate limit" in text:
        return "limite dell’autorità, attendere il prossimo tentativo di Caddy"
    if "nxdomain" in text or "problem:dns" in text:
        return "verificare il DNS pubblico"
    if "connection refused" in text or "timeout during connect" in text or "problem:connection" in text:
        return "verificare raggiungibilità e firewall TCP 80/443"
    if "problem:" in text or "unauthorized" in text:
        return "richiesta rifiutata, controllare nomi e autorizzazione dell’autorità"
    return "controllare collegamento Internet, directory ACME e porte TCP 80/443"


def update(root, cfg, state, now, docker):
    settings, address, cid = cfg["tls"], cfg["address"], cfg["cid"]
    directory = root/"servizi/caddy"
    active = directory/"Caddyfile"
    acme = settings["profilo"] == "acme"
    if docker("inspect", "-f", "{{.State.Running}}", cid) != "true":
        return "Caddy spento"
    if acme and active.read_bytes() != (directory/"pronto").read_bytes():
        if now < state.get("nextDns", 0):
            return "DNS pubblico in attesa"
        delay = min(3600, max(60, 2*state.get("delay", 30)))
        state.update(delay=delay, nextDns=now+delay)
        if not dns_ready(settings, address):
            return "DNS pubblico assente o diverso, verificare entrambi i nomi"
        state.update(delay=0, nextDns=0)
    # Commit only a verified pair. A durable marker also covers a power loss between
    # replacement and reload. Never restart Caddy to poll ACME.
    changes = {directory/"ca.pem": (root/"ca.pem").read_bytes(), active: (directory/"pronto").read_bytes()}
    expected = None
    if not acme:
        pair = directory/"attivo.pem"
        state["warning"] = renewal_warning(settings)
        # Preserve the copied pair until the restore has checked and published it.
        if not state["warning"] and not (RESTORE.exists() and not seed.private_record(RESTORE)["finished"]):
            changes[pair] = supplied(settings)
    pending = root/"journal/caddy-reload"
    if any(path.read_bytes() != raw for path, raw in changes.items()):
        atom(pending, b"1")
        for path, raw in changes.items():
            atom(path, raw)
    if pending.exists():
        docker("exec", cid, "/usr/bin/caddy", "reload", "--address", SOCKET, "--force",
               "--config", "/etc/ouf/Caddyfile", "--adapter", "caddyfile")
        pending.unlink()
    if not acme:
        expected = active_leaf(pair)
    state.setdefault("until", {})
    for key in ("api", "iam"):
        try:
            if key == "iam" and not settings[key]:
                peer = cfg["externalIam"]
                state["until"][key] = check_peer(peer["host"], peer["host"], peer["chain"])
            else:
                state["until"][key] = check_peer(address, settings[key], expected=expected)
        except ssl.SSLCertVerificationError:
            return "catena non riconosciuta dal sistema, nome o scadenza non validi"
        except OSError:
            if acme:
                return reason(docker("logs", "--tail", "40", cid))
            return "verificare il certificato fornito e TCP 443"
    return ""


def monitor(root):
    cfg = seed.private_record(root/"servizi/caddy.json")
    target = root/"journal"/STATUS
    old = json.loads(target.read_bytes()) if target.exists() else {}
    state = dict(old, automatic=cfg["tls"]["profilo"] == "acme")

    def docker(*args):
        p = subprocess.run(["docker", "--host", "unix://"+cfg["socket"], *args],
                           env=seed.ENV, capture_output=True, timeout=25, check=True)
        return (p.stdout+(p.stderr if args[0] == "logs" else b"")).decode(errors="replace").strip()
    try:
        message = update(root, cfg, state, int(time.time()), docker)
    except (OSError, ValueError, Stop, subprocess.SubprocessError):
        message = ("verificare DNS, Caddy e collegamento" if state["automatic"] else
                   "controllare file, chiave, nomi, validità e catena prima della sostituzione")
    state.update(phase="in attesa" if message else "attivo", reason=message,
                 completedAt=datetime.now(timezone.utc).isoformat())
    atom(target, json.dumps(state, sort_keys=True).encode())
    if message != old.get("reason"):
        print("TLS pubblico", state["phase"], message, flush=True)
    if state.get("warning") and state["warning"] != old.get("warning"):
        print(state["warning"], flush=True)


def start(service, expected):
    from scripts.a5.services import UNITS, REPO, install_units, enabled
    host = service.h
    t, docker = host.cfg["tls"], host.docker
    address = str(ipaddress.IPv4Interface(host.c["address"]).ip)
    directory = service.work/"caddy"
    directory.mkdir(mode=0o700, exist_ok=True)
    private_directory(directory)
    acme = t["profilo"] == "acme"
    ready = tls.caddyfile(t, service.ips, service.s["realm"])
    foundation.put(directory/"pronto", ready)
    active = directory/"Caddyfile"
    initial = tls.caddyfile(t, service.ips, service.s["realm"], active=not acme)
    if host.c.get("iamKind") == "existing-iam":
        t = dict(t, iam="")
    if not active.exists():
        foundation.put(active, initial)
    require(active.read_bytes() in (initial, ready), "Configurazione Caddy cambiata")
    if not (directory/"ca.pem").exists():
        foundation.put(directory/"ca.pem", (service.root/"ca.pem").read_bytes())
    if not acme and not (directory/"attivo.pem").exists():
        try:
            foundation.put(directory/"attivo.pem", supplied(t))
        except (OSError, ValueError, subprocess.SubprocessError):
            raise Stop("Controllare la chiave e la catena dell’ente, la scadenza e i due nomi DNS") from None
    data = service.data("caddy", 0)
    private_directory(data)
    edge = service.gen+"-edge"
    owner = "ouf.a5.edge="+host.plan
    if edge not in docker("network", "ls", "--format", "{{.Name}}").splitlines():
        docker("network", "create", "--driver", "bridge", "--label", owner, edge)
    net, = json.loads(docker("network", "inspect", edge))
    require(net["Driver"] == "bridge" and not net["Internal"] and (net["Labels"] or {}).get("ouf.a5.edge") == host.plan,
            "Controllare la rete esterna di Caddy")
    args = tls.arguments(edge, directory, data, service.images["caddy"], address)
    label = "ouf.a5.services="+digest([host.plan, net["Id"], args])
    cid = foundation.container(docker, label, service.gen+"-caddy", args, start=False, expected=expected, role="caddy")
    require(set(net["Containers"] or {}) <= {cid}, "Rete Caddy condivisa")
    fields = ("Image", "HostConfig.PortBindings", "HostConfig.Memory", "HostConfig.RestartPolicy.Name",
              "HostConfig.ReadonlyRootfs", "NetworkSettings.Networks", "State.Running")
    fmt = "["+",".join("{{json ."+k+"}}" for k in fields)+"]"
    for _ in range(3):
        image, ports, memory, restart, ro, nets, running = json.loads(docker("inspect", "-f", fmt, cid))
        require(image == service.images["caddy"] and ports == tls.firewall(address) and memory == tls.MEMORY << 20
                and ro and restart == "no", "Immagine, porte o limiti Caddy diversi")
        if not running and set(nets) == {edge}:
            docker("network", "connect", "--ip", service.ips["caddy"], service.net, cid)
            continue
        require(set(nets) == {edge, service.net}
                and nets[service.net]["IPAMConfig"]["IPv4Address"] == service.ips["caddy"], "Reti Caddy cambiate")
        if running:
            require(nets[service.net]["NetworkID"] == host.machine_done["reti"][service.net]
                    and nets[service.net]["IPAddress"] == service.ips["caddy"]
                    and nets[edge]["NetworkID"] == net["Id"], "Indirizzo Caddy cambiato")
            break
        docker("start", cid)
    else:
        raise TimeoutError
    cfg = dict(tls=t, address=address, cid=cid, socket=service.s["dockerSocket"])
    if not t["iam"]:
        cfg["externalIam"] = dict(host=service.s["iamHost"], chain=service.a["certificates"]["iam"]["chain"])
    foundation.put(service.work/"caddy.json", seed.canonical(cfg))
    install_units({
        UNITS/(UNIT+".service"): ("[Unit]\nAfter=docker.service ouf-platform-start.service\n[Service]\nType=oneshot\nUMask=0077\n"
            "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\n"
            f"ReadWritePaths={directory} {service.root}/journal\n"
            f"ExecStart={sys.executable} -I -B {REPO}/scripts/a5/caddy.py {service.root}\n").encode(),
        UNITS/(UNIT+".timer"): b"[Timer]\nOnActiveSec=3s\nOnUnitInactiveSec=1min\nAccuracySec=5s\n"
                                  b"[Install]\nWantedBy=timers.target\n"})
    enabled(UNIT+".timer")
    print("TLS pubblico, verificare lo stato in", service.root/"journal"/STATUS, flush=True)
    return cid


if __name__ == "__main__":
    monitor(Path(sys.argv[1]))
