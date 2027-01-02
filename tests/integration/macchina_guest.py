"""Sonde inviate su stdin via SSH. Solo per la Debian sintetica del banco."""
from contextlib import redirect_stdout
import hashlib
import http.client
import json
import os
import re
import uuid
from pathlib import Path
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time

MEDIA = Path("/mnt/ouf977")
BOOT = Path("/proc/sys/kernel/random/boot_id")
PROFILE = Path("/opt/ouf-platform/profile.json")
LAB = Path("/var/lib/prova977")
CUSTODIAN = "mario_rossi"
PUBLIC_DNS = "1.1.1.1"
RESUME = Path("/var/lib/ouf-riaccensione.json")
READY = Path("/opt/ouf-lab-media/macchina.pronta")
SUPPLIED = dict(profilo="catena-fornita", catena="/var/lib/prova977/tls/catena.pem",
                chiave="/var/lib/prova977/tls/chiave.pem")
ANCHOR = Path("/usr/local/share/ca-certificates/ouf-banco.crt")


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


LOG = LAB/"installazione.log"
CHECK = Path("/run/prova977-controllo")
GUARDIAN = Path("/var/lib/ouf-platform/receipts/guardian.json")


def dns_answer(cfg, query):
    """Zona sintetica sul collegamento del banco. Nessun inoltro al DNS esterno."""
    names = {cfg[k] for k in ("dnsName", "domain", "iamHost")}
    require(cfg["address"] == "10.0.2.15/24" and len(names) == 3
            and all(name.endswith(".test") for name in names))
    for name in names:
        labels = name.encode("ascii").split(b".")
        question = b"".join(bytes([len(label)])+label for label in labels)+b"\0\0\1\0\1"
        if query[2:] == bytes.fromhex("01000001000000000000")+question:
            return (query[:2]+bytes.fromhex("85000001000100000000")+question
                    + bytes.fromhex("c00c000100010000001e0004")+socket.inet_aton("10.0.2.15"))
    return None


def serve_dns():
    cfg = read(MEDIA/"macchina.json")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("192.0.2.2", 53))
        while True:
            query, peer = sock.recvfrom(1024)
            reply = dns_answer(cfg, query)
            if reply:
                sock.sendto(reply, peer)


def lab_dns(cfg):
    # Il seed rifiuta cache locali e indirizzi della macchina stessa.
    # Il peer ha solo la veth, senza route predefinita. QEMU resta restrict=on.
    dns_answer(cfg, b"")
    unit = "banco-dns.service"
    if sp.run(["systemctl", "is-active", "--quiet", unit], timeout=10).returncode:
        run("ip", "netns", "add", "banco")
        run("ip", "link", "add", "dns0", "type", "veth", "peer", "name", "dns1", "netns", "banco")
        run("ip", "addr", "add", "192.0.2.1/30", "dev", "dns0")
        run("ip", "link", "set", "dns0", "up")
        run("ip", "-n", "banco", "addr", "add", "192.0.2.2/30", "dev", "dns1")
        run("ip", "-n", "banco", "link", "set", "dns1", "up")
        run("systemd-run", "--quiet", "--unit="+unit, "--property=NetworkNamespacePath=/run/netns/banco",
            "/usr/bin/python3", "-I", "-B", "/root/banco-guest.py", "dns")
    link, = [i["ifname"] for i in json.loads(run("ip", "-j", "-4", "addr"))
             if any(a["local"] == "10.0.2.15" for a in i["addr_info"])]
    if shutil.which("resolvectl") and not sp.run(["resolvectl", "dns", link, "192.0.2.2"], timeout=10).returncode:
        return
    Path("/etc/resolv.conf").write_text("nameserver 192.0.2.2\n")


# Solo sul banco sintetico. Il canale TCP non trasporta l'ora della VM.
NS = 10**9
MAX_RTT_NS = NS//2


def fetch_time():
    with socket.create_connection(("10.0.2.100", 9123), timeout=MAX_RTT_NS/NS) as peer:
        # Anche una lettura parziale non prolunga il termine della richiesta.
        until = time.monotonic() + MAX_RTT_NS/NS
        data = bytearray()
        while len(data) < 9:
            left = until-time.monotonic()
            if left <= 0:
                raise TimeoutError
            peer.settimeout(left)
            chunk = peer.recv(9-len(data))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)


def ntp_stamp(ns):
    seconds, fraction = divmod(ns, NS)
    return (((seconds+2208988800) & 0xffffffff) << 32 | (fraction << 32)//NS).to_bytes(8, "big")


def ntp_request(query):
    return len(query) == 48 and query[0] in (0x1b, 0x23) and any(query[40:])


def ntp_reply(query, sample, elapsed):
    if not ntp_request(query) or len(sample) != 8 or not 0 <= elapsed <= MAX_RTT_NS:
        return None
    utc = int.from_bytes(sample, "big")
    if not 0 < utc < 2**63:
        return None
    # Stima simmetrica. I tempi di ricezione e invio delimitano la lettura
    # dell'host. Il campo origine è il cookie opaco scelto da timesyncd.
    receive = ntp_stamp(utc-elapsed//2)
    transmit = ntp_stamp(utc+elapsed//2)
    header = bytes([query[0]+1, 2, query[2], 0xec])
    dispersion = max(1, (elapsed << 15)//NS)
    return (header+bytes(4)+dispersion.to_bytes(4, "big")+b"HOST"
            +receive+query[40:]+receive+transmit)


def answer_time(query):
    if not ntp_request(query):
        return None
    start = time.monotonic_ns()
    wall = time.time_ns()
    try:
        sample = fetch_time()
    except OSError:
        return None
    elapsed = time.monotonic_ns()-start
    # Un salto durante la misura invalida solo questo scambio. Anche dopo
    # una sospensione si riparte sempre da una nuova lettura dell'host.
    if abs(time.time_ns()-wall-elapsed) > NS//10:
        return None
    return ntp_reply(query, sample, elapsed)


def serve_time():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.2", 123))
        while True:
            query, peer = sock.recvfrom(49)
            reply = answer_time(query)
            if reply:
                sock.sendto(reply, peer)


def require_qemu():
    require(Path("/sys/class/dmi/id/sys_vendor").read_text().strip() == "QEMU"
            and run("systemd-detect-virt", "--vm") in ("kvm", "qemu"))


def machine_session(identity, pin, *, actions=False):
    cfg = read(MEDIA/"macchina.json")
    params = read(MEDIA/"ingressi/parametri.json")
    require(uuid.UUID(identity).version == 4 and uuid.UUID(
        Path("/sys/class/dmi/id/product_uuid").read_text().strip()).hex == identity
        and Path("/var/lib/cloud/data/instance-id").read_text().strip() == identity
        and hashlib.sha256((MEDIA/"SHA256SUMS").read_bytes()).hexdigest() == pin
        and params["runner"] is actions
        and cfg["dnsName"] == os.uname().nodename and cfg["dnsName"].endswith(".test"))
    return cfg, params


def lab_session(identity, pin):
    _, params = machine_session(identity, pin)
    require(params["ambiente"] == params["custode"] == "laboratorio")


def actions_site(cfg, params, media):
    services = read(media/"servizi.json")
    a2 = read(media/"ingressi/a2Base.json")
    routes = read(media/"ingressi/routes.json")
    gen = params["generation"]
    deploy = params["deploy"]
    label = "label-"+gen
    require(params["runner"] is True and params["ambiente"] == "produzione"
            and params["custode"] == cfg["custodian"] == CUSTODIAN
            and gen == "ouf-lab" and cfg["paths"]["root"] == "/srv/"+gen
            and cfg["runnerAccount"] == params["runnerAccount"] == a2["runner"] == "ouf_runner"
            and params["liveCatalog"]["resolver"] == PUBLIC_DNS
            and params["liveCatalog"]["uplink"] == "ens3"
            and all(a2[k] == v for k, v in deploy.items())
            and a2["environment"] == "ouf-vps-privileged" and a2["runnerName"] == gen+"-a2"
            and routes["repository"] == deploy["repository"]
            and routes["deployCommit"] == a2["commit"] == read(media/"raccolta.json")["commit"]
            and len(routes["hosts"]) == 1 and routes["hosts"][0]["label"] == label
            and routes["hosts"][0]["runnerSha256"] == hashlib.sha256(a2["runnerName"].encode()).hexdigest()
            and services["runner"] == dict(archive="/opt/ouf-lab-media/runner.tgz",
                tokenFile="/srv/ouf-lab/runner.token", label=label, unit=gen+"-runner.service"))
    production_bindings(cfg, params, services)


def production_site(cfg, params, services):
    runner = services["runner"]
    require(params["runner"] is False and runner["mode"] == "locale"
            and params["ambiente"] == runner["ambiente"] == "produzione"
            and params["custode"] == runner["custode"] == cfg["custodian"] == CUSTODIAN
            and runner["windowHours"] == params["windowHours"])
    production_bindings(cfg, params, services)


def production_bindings(cfg, params, services):
    require(all(cfg[k] == params[k] for k in ("generation", "runnerAccount"))
            and cfg["networks"][cfg["network"]] == params["subnet"]
            and cfg["iamKind"] == params["iamKind"] == "keycloak-ouf"
            and services["iam"] == dict(admin=params["admin"], callback=params["callback"],
                                        profile="", snapshot="", receipt="")
            and cfg["address"] == params["address"] == "10.0.2.15/24"
            and cfg["dnsName"] == params["dnsName"] == "banco.vm.test"
            and cfg["domain"] == "api.ouf.test" and cfg["iamHost"] == "iam.ouf.test"
            and params["zone"] == "ouf.test"
            and params["tls"] == dict(SUPPLIED, api="", iam="", contatto="", directory="")
            and services["tls"] == dict(params["tls"], ambiente="produzione", api=cfg["domain"], iam=cfg["iamHost"]))


def generate_chain(folder):
    # La chiave della CA non lascia la directory temporanea. Pubblicare la coppia insieme.
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        pair = Path(tmp)/"tls"
        pair.mkdir(mode=0o700)
        def openssl(*args):
            sp.run(["openssl", *args], cwd=tmp, check=True, capture_output=True, timeout=15)
        key = ("-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")
        openssl("req", "-x509", *key, "-days", "120", "-keyout", "ca.key", "-out", "tls/ca.crt",
                "-subj", "/CN=OUF QEMU", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", *key, "-keyout", "tls/chiave.pem", "-out", "csr", "-subj", "/CN=api.ouf.test")
        (pair/"chiave.pem").chmod(0o600)
        (Path(tmp)/"san").write_text("subjectAltName=DNS:api.ouf.test,DNS:iam.ouf.test\n"
                                    "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "csr", "-CA", "tls/ca.crt", "-CAkey", "ca.key",
                "-CAserial", "serial", "-CAcreateserial", "-out", "tls/catena.pem", "-extfile", "san", "-days", "90")
        pair.rename(folder)


def prepare_chain():
    folder = LAB/"tls"
    if not folder.exists():
        generate_chain(folder)
    if not ANCHOR.exists():
        with ANCHOR.open("xb") as out:
            out.write((folder/"ca.crt").read_bytes())
    require(ANCHOR.read_bytes() == (folder/"ca.crt").read_bytes())
    if not (folder/"pronta").exists():
        run("update-ca-certificates")
        (folder/"pronta").touch()


def effect(root, phase):
    path = root/"journal/servizi.json"
    if not path.exists() or read(path)["pending"] != phase:
        return False
    draft = root/"servizi/draft"
    if phase == "deposito":
        cid = Path(read(draft/"storage.json")["root"])/"cid"
        return cid.is_file() and bool(re.fullmatch("[a-f0-9]{64}", cid.read_text()))
    if phase == "iam":
        # The approval wait is not a cut. Wait for the real first startup,
        # after the database receipt and the read-only configuration.
        if not (root/"servizi/keycloak.conf").is_file():
            return False
        name = read(draft/"d213.json")["recovery"]["services"]["iam"]["name"]
        return bool(re.fullmatch("[a-f0-9]{64}", run("docker", "ps", "-q", "--no-trunc",
                                                    "--filter", "name=^/"+name+"$")))
    if phase == "materiali":
        m8 = Path(read(draft/"m8-init.json")["root"])
        return (m8/"generation").is_file() and (m8/"state/operations.db").is_file()
    return True


def custody():
    """The medium is gone after a reboot. Follow the guide: its own command makes the private copy."""
    chosen = LAB/"consegna"
    if not chosen.exists():
        command, = [line for line in (MEDIA/"INSTALLARE_OUF.md").read_text(encoding="utf-8").splitlines()
                    if line.startswith("umask 077 && CONSEGNA=$(mktemp -d /root/consegna.")]
        copied = Path(sp.check_output(["bash", "-ec", command], cwd=MEDIA, text=True, timeout=1800).strip())
        require(copied.parent == Path("/root") and copied.name.startswith("consegna."))
        # Written last: a power cut during the copy starts a new one.
        os.sync()
        partial = chosen.with_suffix(".tmp")
        partial.write_text(str(copied))
        os.replace(partial, chosen)
        os.sync()
    return Path(chosen.read_text())


def public_dns():
    if shutil.which("resolvectl") and not sp.run(["resolvectl", "dns", "ens3", PUBLIC_DNS], timeout=10).returncode:
        return
    Path("/etc/resolv.conf").write_text("nameserver "+PUBLIC_DNS+"\n")


def iam_witness(root, state=Path("/opt/ouf-a2/state"), machine=Path("/etc/machine-id")):
    active = state/"d213-active"
    run_id = read(active)["run"]
    require(re.fullmatch("[1-9][0-9]{0,19}", run_id))
    parent = state/run_id
    created = root/"servizi/created"
    batch = read(created/"d213.json")
    result = read(parent/"bootstrap.result")
    require(read(parent/"approvals") == ["apply"] and batch["status"] == "CREATED"
            and batch["instanceReceipt"] == result["instanceReceipt"] == read(parent/"apply.result")["instanceReceipt"]
            and batch["receipts"] == result["bootstrapReceipts"]
            and set(batch["receipts"]) == {"onboarding", "ingestion", "semantic", "udp", "mcp"}
            and all(row["status"] == "CREATED" for row in batch["receipts"].values())
            and read(state.parent/"profile.json") == read(created/"a2.json"))
    files = (machine, active, parent/"plan", parent/"approvals", parent/"apply.result",
             parent/"bootstrap.result", created/"d213.json", created/"a2.json")
    return hashlib.sha256(b"".join(hashlib.sha256(p.read_bytes()).digest() for p in files)).hexdigest()


def observe_iam(root):
    # L'installatore è di systemd. Il canale resta aperto fino al SIGKILL di QEMU.
    deadline = time.monotonic()+6600
    print("ARMATO", flush=True)
    while time.monotonic() < deadline:
        if effect(root, "iam"):
            print("TAGLIO", flush=True)
            time.sleep(120)
            return 2
        time.sleep(.05)
    return 75


def actions_progress(root, folder, pin, phase):
    journal = root/"journal/servizi.json"
    if RESUME.exists():
        row = read(RESUME)
        require(row["phase"] == "INSTALL" and row["folder"] == str(folder) and row["pin"] == pin
                and row["machine"] == hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest()
                and row["revision"] == read(MEDIA/"raccolta.json")["commit"]
                and run("systemctl", "is-enabled", "ouf-salvataggio-ripresa.service") == "enabled")
        if phase == "iam":
            state = read(journal)
            require(state["pending"] == "iam" and "banche" in state["done"]
                    and not (root/"servizi/iam.sha256").exists())
            return observe_iam(root)
        state = run("systemctl", "show", "-p", "ActiveState", "--value", "ouf-salvataggio-ripresa.service")
        require(state in ("active", "activating", "reloading"))
        return 75
    if journal.exists() or READY.exists():
        state = read(journal)
        require(phase == "-" and READY.read_text() == pin and state["pending"] is None
                and "salute" in state["done"])
        return 0
    require(phase == "-")
    lab_dns(read(MEDIA/"macchina.json"))
    with LOG.open("ab") as log:
        proc = sp.run(["sh", "installa.sh"], cwd=folder, stdin=sp.DEVNULL, stdout=log,
                      stderr=sp.STDOUT, timeout=9300, env=dict(os.environ, PYTHONUNBUFFERED="1"))
    return proc.returncode if proc.returncode in (0, 75) else 2


def actions_guest(action, phase, root, identity, pin):
    require(phase in ("-", "iam") and identity != "-")
    os.umask(0o077)
    require_qemu()
    mount()
    cfg, params = machine_session(identity, pin, actions=True)
    actions_site(cfg, params, MEDIA)
    require(str(root) == cfg["paths"]["root"])
    LAB.mkdir(mode=0o700, exist_ok=True)
    if action == "riscontro-iam":
        require(READY.read_text() == pin and run("systemctl", "is-enabled",
                                               "ouf-salvataggio-ripresa.service") == "enabled")
        print(iam_witness(root))
        return 0
    if action == "prepara-azioni":
        require(not RESUME.exists() and not READY.exists() and phase == "-")
        require(shutil.disk_usage("/").free >= 20 << 30 and
                os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") >= 14 << 30)
        require(any(a["local"] == "10.0.2.15" and a["prefixlen"] == 24
                    for i in json.loads(run("ip", "-j", "-4", "addr", "show", "dev", "ens3"))
                    for a in i["addr_info"]))
        sp.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"],
               cwd=MEDIA, stdout=sp.DEVNULL, check=True, timeout=600)
        prepare_chain()
        public_dns()
        folder = custody()
    else:
        require(action == "installa")
        folder = Path((LAB/"consegna").read_text())
    require(folder.parent == Path("/root") and folder.name.startswith("consegna.")
            and hashlib.sha256((folder/"SHA256SUMS").read_bytes()).hexdigest() == pin)
    if action == "prepara-azioni":
        sp.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"],
               cwd=folder, stdout=sp.DEVNULL, check=True, timeout=600)
        return 0
    # Un collegamento caduto può lasciare vivo il primo sh, prima che A5 armi systemd.
    import fcntl
    with (LAB/"avvio.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 75
        return actions_progress(root, folder, pin, phase)


def install(small, phase, prepare=False, identity="-", pin="-", variant="laboratorio", custody_mode="manuale"):
    synthetic = custody_mode == "sintetico"
    require(custody_mode == "manuale" or (synthetic and identity != "-" and not small and not prepare))
    require(variant == "laboratorio" or
            (variant in ("produzione-locale", "ricerca-esterna") and identity != "-" and not small and not prepare))
    research = variant == "ricerca-esterna"
    if synthetic or research:
        require_qemu()
    mount()
    if identity == "-" or variant == "produzione-locale":
        sp.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"],
               cwd=MEDIA, stdout=sp.DEVNULL, check=True, timeout=600)
    if identity != "-":
        require(not small)
        os.umask(0o077)
        LAB.mkdir(mode=0o700, exist_ok=True)
        if variant == "produzione-locale":
            cfg, params = machine_session(identity, pin)
            production_site(cfg, params, read(MEDIA/"servizi.json"))
            prepare_chain()
        else:
            lab_session(identity, pin)
        cfg = read(MEDIA/"macchina.json")
        if not (Path(cfg["paths"]["bundle"]).parent/"macchina.pronta").exists():
            try:
                lab_dns(cfg)
            except (OSError, ValueError, sp.SubprocessError):
                LOG.write_text("Preparazione DNS del banco fallita\n")
                return 2
        if not Path("/var/lib/ouf-a5.json").exists():
            if (shutil.disk_usage("/").free < 20 << 30 or
                    os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") < 14 << 30):
                LOG.write_text("Risorse insufficienti\n")
                return 2
    folder = MEDIA if small else custody()
    args = ["bash", "./installa.sh"]
    if small:
        args.append("prepara" if prepare else phase)
    journals = (Path("/var/lib/ouf-a5.json"),)
    if not small:
        root = Path(read(MEDIA/"macchina.json")["paths"]["root"])
        journals += (root/"journal/servizi.json",)
    with (LOG.open("wb") if identity != "-" else open(os.devnull, "wb")) as log, sp.Popen(
            args, cwd=folder, stdout=log, stderr=sp.STDOUT if identity != "-" else None,
            env=dict(os.environ, PYTHONUNBUFFERED="1"), stdin=sp.DEVNULL) as child:
        if phase != "-":
            deadline = time.monotonic() + 6600
            while child.poll() is None:
                if time.monotonic() >= deadline:
                    child.kill()
                    if identity != "-":
                        log.write(b"\nIn attesa del servizio o della ricevuta\n")
                    return 75
                if small:
                    pending = Path("/run/prova977-deposito").exists()
                elif phase in ("deposito", "materiali", "iam"):
                    pending = effect(root, phase)
                else:
                    pending = any(p.is_file() and read(p)["pending"] == phase for p in journals)
                if pending and child.poll() is None:
                    print("TAGLIO", flush=True)
                    break
                time.sleep(.05)
        try:
            rc = child.wait(timeout=6600)
        except sp.TimeoutExpired:
            child.kill()
            if identity != "-":
                log.write(b"\nIn attesa del servizio o della ricevuta\n")
            return 75
    if research and rc in (0, 75) and (root/"inbox/sito.json").exists():
        # Do not let the first A2 vote proceed if the site watcher failed.
        run("systemctl", "start", "banco-ricerca.service")
        run("systemctl", "is-active", "banco-ricerca.service")
    if rc == 75 and synthetic and (root/"journal/servizi.json").exists():
        code = Path(read(root/"inbox/sito.json")["access"]["codeRoot"])
        sys.path.insert(0, str(code/"tests/integration"))
        import custode_macchina
        with LOG.open("a") as out, redirect_stdout(out):
            try:
                vote = custode_macchina.review(identity, MEDIA, LOG.read_text(errors="replace"),
                                               variant="laboratorio" if research else variant, pin=pin)
            except (TimeoutError, ConnectionError, sp.TimeoutExpired):
                return 75
            except Exception as exc:
                from scripts.a5.diagnostics import position  # Names and lines only, never values.
                print("Custode sintetico: decisione rifiutata")
                print("Punto "+position(exc))
                return 2
        if vote:
            print("APPROVATO", *vote)
    return rc if rc in (0, 75) else 2


def sql(small):
    pg = "banco-db" if small else read(PROFILE)["generation"]["roles"]["postgres"]
    return ["docker", "exec", "-i", "-u", "postgres", pg, "psql", "-XwqAt",
            "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres"]


def writes(small, nonce, *, repeat=False):
    # Non chiudere stdin prima del taglio. La seconda sessione non è necessaria:
    # RETURNING conferma l'INSERT, la transazione resta aperta fino al SIGKILL.
    with sp.Popen(sql(small), stdin=sp.PIPE, stdout=sp.PIPE, text=True) as pg:
        if not repeat:
            pg.stdin.write(f"""SET synchronous_commit=on;
BEGIN;
CREATE TABLE prova_{nonce} (n bigint PRIMARY KEY);
INSERT INTO prova_{nonce} VALUES (0);
COMMIT;
""")
        pg.stdin.write(f"""BEGIN;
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


def certificate_status(status, output):
    # 'stato' prints a complete JSON document followed by summary lines.
    # Permissions valid until revoked have no expiry row here, see policy_status.
    text = output.decode()
    data, end = json.JSONDecoder().raw_decode(text)
    items = data["items"]
    require({"ca", "storage", "storage-ca", "gateway", "control", "iam", "public", "postgres", "m8"} <= items.keys())
    require(all(row["level"] is None and not row.get("pending") and row.get("phase") != "in attesa"
                for row in items.values()))
    require(status == 0 and not text[end:].strip())


def policy_status(root):
    """The installed reader must have a recent, exact observation of the published permissions."""
    from tools.site_profile import expiry
    require(expiry.policy(read(root/"tls.json")["inventory"], time.time()) == [])


def launched(pid):
    """Ticks from power on. Docker's StartedAt is wall time, and the first clock
    synchronization of a boot moves it while the services are being started."""
    require(pid > 0)
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])


def inventory(small, restart, root=None, *, ids_after=None, notices=None):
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
        require(run("systemctl", "is-enabled", "ouf-permessi-csv.service") == "enabled")
        certs = sp.run(["ouf-certificati", "stato"], capture_output=True, timeout=90)
        certificate_status(certs.returncode, certs.stdout)
        profile = read(PROFILE)
        ids = profile["generation"]["active"] if ids_after is None else ids_after
        levels = expected_levels(root, profile)
        policy_status(root)
    require(run("systemctl", "is-enabled", unit) == "enabled")
    if restart:
        # L'unità OUF è oneshot senza RemainAfterExit. Result da solo vale
        # success anche quando non è mai partita.
        require(system(unit, "Result") == "success")
        require(int(system(unit, "ExecMainExitTimestampMonotonic")) > 0)
    previous = -1
    seen = []
    for group in levels:
        times = []
        for name in group:
            cid, alive, policy, pid = run(
                "docker", "inspect", "-f",
                "{{.Id}} {{.State.Running}} {{.HostConfig.RestartPolicy.Name}} {{.State.Pid}}",
                name).split()
            require(alive == "true" and policy == "no" and (small or ids[name] == cid))
            seen.append(cid)
            times.append(launched(int(pid)))
        # The order of a start is history once every service answers: a notice, never
        # a permanent refusal. The minimal bench exists to prove the order itself.
        if (restart or small) and not previous < min(times):
            require(not small)
            notices.append("fuori-ordine")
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


class ProbeFailure(Exception):
    pass


def release_register(code):
    return json.loads(run(sys.executable, "-I", "-B", code/"scripts/ouf-rilasci", "--json"))


def probe_user(root, site, cfg, installed, actions=False):
    from prova_iam import Lab

    class User(Lab):
        def read(self, role):
            if actions and role.startswith("user-"):
                require(role == "user-amministratore")
                private = LAB/role
                info = private.lstat()
                require(private.is_file() and not private.is_symlink() and info.st_uid == 0
                        and info.st_nlink == 1 and info.st_mode & 0o777 == 0o600)
                return private.read_text(encoding="utf-8")
            if role.startswith("user-"):
                return (root/"servizi"/role).read_text()
            return super().read(role)

    user = User(root/"servizi", site, base=root, callback=cfg["iam"]["callback"], admin=cfg["iam"]["admin"])
    require(("tls" in cfg) == ("caddy" in site.get("recovery", {})))
    if "tls" in cfg:
        # /etc/hosts è riservato ai servizi interni, anche dopo l'apertura.
        # Solo le origini pubbliche passano dal bordo. Master, admin e mTLS restano privati.
        for role, origin, name in (("public", user.public, site["domain"]), ("iam", user.issuer, site["iamHost"])):
            peer = installed.ingress(role)
            require((peer.address, peer.port, peer.host) == ("10.0.2.15", 443, name)
                    and origin == "https://"+name+("/realms/"+site["realm"] if role == "iam" else ""))
            user.mount_edge(origin, peer, anchor=ANCHOR)
    return user


def catalog_ack(batch, result, research):
    delivery = batch["ontopia"]
    if not research:
        require(result == f"ACKED|{delivery['catalogHash']}|{delivery['epoch']}")
        return
    from tools.site_profile import ontopia
    proof = Path("/var/lib/ouf-ricerca/ouf-lab/catalogo-collegamenti.json")
    state, digest, epoch, publication = result.split("|")
    require(state == "ACKED")
    if proof.exists():
        # A completed adoption replaces the original publication on this site.
        receipt = read(proof)
        require(receipt["binding"] == ontopia.hash_json(batch)
                and receipt["pin"] == dict(publicationSetId=publication, catalogHash=digest)
                and int(epoch) > delivery["epoch"] and publication != delivery["publicationSetId"]
                and digest != delivery["catalogHash"])
    else:
        require(result == f"ACKED|{delivery['catalogHash']}|{delivery['epoch']}|{delivery['publicationSetId']}")


def site_checks(root, targets=None, research=False, actions=False):
    # Report the failing probe by its stable number, never its raw exception.
    point = 22
    user = None
    try:
        site = read(root/"inbox/sito.json")
        import prova_generale as lab
        with redirect_stdout(sys.stderr):
            for module in lab.MODULES:
                point = 24 + ("onboarding", "semantic", "udp", "ingestion", "mcp").index(module)
                lab.health(root/"servizi"/("live" if module == "mcp" else "created"), module,
                           expected_image=(targets or {}).get(module, {}).get("image"))
            point = 29
            from tools.collaudo.readers import Installed
            installed = Installed(root)
            cfg = read(MEDIA/"servizi.json")
            user = probe_user(root, site, cfg, installed, actions)
            lab.site_access.live(site, root, edge=user if "tls" in cfg else None)
            from tools.cert_autorenew import runtime
            from tools.storage import generation
            from tools.site_profile import authorization_step
            from scripts.a5.endpoints import request
            work = root/"servizi"
            batch = read(work/"live/d213.json")
            point = 30
            store = read(work/"live/storage.json")
            base = Path(store["root"])
            generation.site.configure(base/"site.json")
            generation.verify(store, read(base/store["configDir"]/"s3.json"), False)
            point = 31
            try:
                runtime.ready(read(root/"tls.json"), "m8", 5)
            except runtime.flow.Pending as exc:
                if exc.args == ("m8", "CLOCK"):
                    point = 38
                raise
            point = 37
            from tools.site_profile import control
            runtime.ready(read(root/"tls.json"), "control", 5)
            proof = read(root/"journal/servizi.json")["done"]["control"]
            require(read(PROFILE)["generation"]["active"][site["access"]["control"]["container"]] == proof["cid"])
            for name in proof["collectors"]:
                require(run("systemctl", "is-enabled", name) == "enabled")
                require(run("systemctl", "is-active", name) == "active")
            control.observed(root, time.time())
            point = 32
            etcd = site["recovery"]["etcd"]
            status, body = request(cfg["addresses"]["etcd"], etcd["port"], "/health")
            require(status == 200 and str(json.loads(body)["health"]).lower() == "true")
            point = 33
            from scripts.a5.endpoints import issuer_key
            from tools.site_profile import keycloak
            keycloak.verify(site, batch["instanceReceipt"])
            if "tls" not in cfg:
                issuer_key(site, cfg["addresses"]["iam"])
            producer = installed.document("tokens-onboarding.json")
            installed.token(producer, "catalog", producer["files"]["catalog"])
            login = user.login(user.public+"/oauth2/authorization/ouf-ths",
                               user.public+"/login/oauth2/code/ouf-ths")
            user.send(login)
            page = user.send(user.public+"/trusted-human/authorization/")
            require(page.status_code == 200 and "text/html" in page.headers["Content-Type"] and page.content)
            point = 34
            plan = read(work/"created/authorization.json")
            active = authorization_step.administrative(
                dict(method="GET", path=authorization_step.API+"/policies/active"), user.internal, user.bearer, user.send)
            authorization_step.check_policy(plan, active["policy"], 2)
            from tools.collaudo import checks as audit
            from tools.collaudo.report import Report
            report = Report("IAM")
            audit.iam(plan, user.iam_state(plan), report)
            require(report.result()["codice"] == 0)
            point = 35
            releases = release_register(Path(site["access"]["codeRoot"]))
            require(not releases["errori"] and {r["modulo"] for r in releases["moduli"]} == set(batch["modules"])
                    and all(r["inUso"] and not r["daGuardare"] for r in releases["moduli"]))
            point = 36
            peer = batch["instanceReceipt"]
            require(lab.instance.system_id(peer, peer["postgresCid"]) == peer["system"])
            publication = ", l.publication_set_id" if research else ""
            result = run(*lab.instance.local(peer, peer["postgresCid"]), "-d", batch["receipts"]["semantic"]["database"],
                         "-v", "tenant="+site["tenant"],
                         data=f"""SELECT o.state, o.catalog_hash, l.epoch{publication} FROM ouf_sem.row_model_live_catalog l
                             JOIN ouf_sem.row_model_catalog_outbox o USING(tenant_id,epoch,publication_set_id)
                             WHERE l.tenant_id=:'tenant' ORDER BY l.epoch DESC LIMIT 1;""")
            delivery = batch["ontopia"]
            catalog_ack(batch, result, research)
            point = 39
            require(("liveCatalog" in site) == ("liveFiles" in delivery))
            if "liveCatalog" in site:
                from tools.ontopia_egress import live
                active = live.verify_site(site)
                return "attesa" if not all(active.values()) else "ammesse"
    except Exception:
        raise ProbeFailure(point) from None
    finally:
        if user is not None:
            user.http.close()


def release_code(root):
    code = Path(read(root/"inbox/sito.json")["access"]["codeRoot"])
    sys.path[:0] = [str(code), str(code/"tests/integration")]
    return code


def refused(exc, code):
    """Keep where the check stopped, so that the diagnosis can name it."""
    try:
        CHECK.write_text(failure(exc))
    except OSError:
        pass
    return code


def check(small, restart, root, nonce, updating=False, research=False, actions=False):
    # Codici chiusi per la diagnosi. Non esportare stdout dei servizi.
    try:
        # systemd leaves "starting" only in an instant with no job at all. Ten token renewals
        # every five seconds can postpone it for long on a slow machine, with the boot complete.
        require(run("systemctl", "show", "--property=SystemState", "--value") in ("running", "starting")
                and run("systemctl", "is-active", "multi-user.target") == "active")
        require(not run("systemctl", "--failed", "--no-legend", "--plain", "--no-pager"))
    except Exception as exc:
        return refused(exc, 20)
    try:
        ids = targets = None
        notices = []
        if updating:
            require(not small and restart and re.fullmatch("[a-f0-9]{32}", nonce))
            code = release_code(root)
            import aggiornamenti_macchina as releases
            ids, targets = releases.verify(read(PROFILE), nonce, BOOT.read_text().strip(), release_register(code))
        digest = inventory(small, restart, root, ids_after=ids, notices=notices)
    except Exception as exc:
        return refused(exc, 21)
    try:
        catalogs = None
        if small:
            web()
        else:
            catalogs = site_checks(root, targets, research, actions)
    except ProbeFailure as exc:
        return refused(exc.__context__ or exc, exc.args[0])
    except Exception as exc:
        return refused(exc, 22)
    try:
        query = "SELECT 1;" if nonce == "-" else f"SELECT n FROM prova_{nonce} ORDER BY n;"
        require(run(*sql(small), data=query) == ("1" if nonce == "-" else "0"))
    except Exception as exc:
        return refused(exc, 23)
    CHECK.unlink(missing_ok=True)
    print(digest, Path("/proc/uptime").read_text().split()[0], *([catalogs] if catalogs else []), *notices[:1])
    return 0


POSITION = "Posizione [a-z0-9_]{1,40}[.]py [0-9]{1,5} [A-Za-z]{1,40}"
# Stable reason of the privileged executor, already free of values and paths.
# From diagnostics.stop: names and lines of the distributed code, never values.
if __name__ != "__main__":
    SOURCE_OFFSET = 0
    from scripts.a5.diagnostics import POINT as SOURCE_POINT, MESSAGES, UNIT, STOP_LINE
    from scripts.a5.local_a2 import CODE, CONTEXT as SOURCE_CONTEXT
# Eseguito via stdin, il guest riceve queste costanti dal motore prima del codice.
CONTEXT = "Contesto "+SOURCE_CONTEXT
POINT = "Punto "+SOURCE_POINT
STOP_CAUSES = ("OutOfMemoryError", "Permission denied", "Connection refused", "SSLHandshakeException",
               "FlywayException", "PSQLException", "BeanCreationException", "FATAL", "ERROR", "corrupt")


def failure(exc):
    """Una sola riga sul canale di controllo. Lo stderr resta privato."""
    diag = sys.modules.get("scripts.a5.diagnostics")
    point = ""
    tb = exc.__traceback__
    while tb:
        code = tb.tb_frame.f_code
        path, line = Path(code.co_filename), tb.tb_lineno
        if code.co_filename == "<stdin>":
            path, line = Path("macchina_guest.py"), line - SOURCE_OFFSET
        elif not (path.is_relative_to("/opt/ouf-a2/lib") or diag and path.is_relative_to(diag.ROOT)):
            tb = tb.tb_next
            continue
        location = f"Posizione {path.name} {line} {type(exc).__name__}"
        if code.co_name not in ("require", "need") and re.fullmatch(POSITION, location):
            point = location
        tb = tb.tb_next
    if diag and point:
        reason = diag.code(getattr(exc, "code", None))
        if (type(exc).__name__ == "Held" or isinstance(exc, diag.ChildStop)) and exc.args:
            # A2 può aggiungere dati sul contenitore dopo il primo codice.
            reason = diag.code(str(exc.args[0]).partition(" ")[0])
        if reason:
            point += " Codice "+reason
    return point


def diagnostics(lines):
    rules = (("Preparazione DNS del banco fallita", "dns-banco"),
             ("Fermo. Verificare reti A5", "rete"), ("Fermo. Reti diverse", "rete"),
             ("Fermo. Verificare motore", "motore"), ("Fermo. Caricare e verificare", "immagine"),
             ("Fermo. Uscita D-213 cambiata", "distinta"), ("Fermo. Riconciliare sito", "distinta"),
             ("Fermo. Verificare i permessi del lettore", "lettore"),
             ("Fermo. Verificare il profilo del deposito", "deposito"),
             ("Manca il file o il comando", "dipendenza"),
             ("Risorse insufficienti", "risorse"), ("Custode sintetico:", "custode"), ("Verificare il comando", "comando"),
             ("Verifica della macchina", "input"), ("Verificare la consegna", "supporto"),
             ("Fermo. APT", "apt"), ("Fermo. Verificare distinta", "distinta"),
             ("Fermo. Comando", "comando"),
             ("Fermo. Verificare la prima emissione", "certificati"),
             ("Fermo. Verificare sincronizzazione", "clock"), ("Fermo.", "piano"),
             ("Controllare input", "input"), ("In attesa", "attesa"),
             ("Esaminare le aggiunte IAM", "iam-voto"), ("Verificare il piano A2", "a2"),
             ("Attesa preparazione", "clock"), ("Verificare HUMAN", "custode"),
             ("Custode locale,", "a2"), ("Prossimo passo", "a2"))
    result = dict(phase="", reason="fase", log=[], containers={}, stopped={})
    for line in lines:
        if re.fullmatch("Fase [a-z]+", line):
            result.pop("code", None)
            result.pop("detail", None)
            result["phase"] = line.split()[1]
            result["reason"] = "fase"
            result["log"].append("fase:"+result["phase"])
        stop = re.fullmatch(STOP_LINE, line)
        if stop:
            detail = stop[4].partition(" · ")[0]
            result.pop("detail", None)
            if detail in MESSAGES or re.fullmatch(UNIT, detail):
                result["detail"] = detail
            result["code"] = detail if re.fullmatch("[A-Z][A-Z0-9_]{1,59}", detail) else stop[1]
            result["reason"] = "input"
            result["log"].append("Punto "+stop[3])
        if re.fullmatch(POSITION, line):
            result["log"].append(line)
        if re.fullmatch(r"Motivo [A-Z][A-Z0-9_]{1,59}", line):
            result["code"] = line.split()[1]
        if any(re.fullmatch(p, line) for p in (CODE, CONTEXT, POINT)):
            result["log"].append(line)
        for prefix, code in rules:
            if line.startswith(prefix) and not (code == "attesa" and result["reason"] in ("custode", "a2")):
                result["reason"] = code
                result["log"].append(code)
                break
    result["log"] = result["log"][-12:]
    return result


ROLES = set(("postgres storage etcd iam gateway control public m8 onboarding semantic udp ingestion mcp "
             "ingestion-acquisition-reader udp-acquisition-reader caddy").split())
CONTAINERS = set("created restarting running removing paused exited dead".split())
UNIT_FIELDS = {
    "ActiveState": "active inactive failed activating deactivating reloading maintenance refreshing".split(),
    "SubState": ("dead failed running waiting elapsed exited start-pre start start-post stop stop-sigterm "
                 "stop-sigkill stop-post final-sigterm final-sigkill auto-restart auto-restart-queued "
                 "condition reload cleaning dead-before-auto-restart failed-before-auto-restart").split(),
    "Result": ("success resources protocol timeout exit-code signal core-dump watchdog start-limit-hit "
               "oom-kill skip-condition exec-condition assert dependency").split(),
}
COUNTERS = ("NRestarts", "ExecMainStatus")
RESTART_CODES = set("""
    SUCCEEDED STOP_REQUESTED BOOT_UNCONFIRMED BOOT_ALREADY_ATTEMPTED BOOT_RECEIPT_CHANGED OPERATION_BUSY IO_FAILED
    PROFILE_HASH_CHANGED INVALID_JSON DUPLICATE_FIELD INVALID_FIELDS INVALID_SCHEMA ROOT_CUSTODY_REQUIRED
    SOCKET_CUSTODY_REQUIRED SITE_LOCK_CHANGED EXECUTOR_LOCK_CHANGED OUTPUT_BINDING_CHANGED BOOT_ID_INVALID
    RELEASE_COMMAND_MISMATCH RELEASE_IMAGE_MISMATCH RELEASE_ENTRYPOINT_MISMATCH RELEASE_CID_MISMATCH
    MODULE_APPROVAL_DRIFT MODULE_CREATE_DRIFT GOVERNED_CONTAINER_CHANGED GOVERNED_CONTAINER_RUNNING
    HOST_MEMORY_INSUFFICIENT PLAN_CHANGED TARGET_CHANGED RETRY_PLAN_DENIED WAIT_DIRECTORY_DRIFT
    READINESS_TIMEOUT READINESS_NOT_UP LEVEL_TIMEOUT DOCKER_TIMEOUT DOCKER_COMMAND_FAILED
    APPLICATION_EXITED OBSERVATION_OR_IO_FAILED PLATFORM_RESTART_CUSTODY_OR_IO_FAILED
    RELEASE_TRANSACTION_OPEN RELEASE_JOURNAL_UNVERIFIED RELEASE_JOURNAL_INVALID MODULE_PROFILE_DRIFT
    MODULE_RELEASE_HEAD_DRIFT GENERATION_CID_DRIFT GENERATION_IDENTITY GENERATION_PROBE_DRIFT
    INVALID_GATE GATE_HELD UNSAFE_RESTART_TARGET MEMORY_LIMIT_DRIFT RETAINED_WRITER_ENABLED
    MISSING_CONTAINER AMBIGUOUS_NAME IPV4_CONFLICT UNSUPPORTED_STATE INVENTORY_CHANGED
    INVENTORY_INVALID INSPECT_INVALID DOCKER_HASH_CHANGED GUARDIAN_STATE_INVALID CRASH_NOT_CONFIRMED
    HANDLER_NOT_ARMED GATE_VERIFICATION_TIMEOUT PROCESS_UNAVAILABLE GATE_OBSERVATION_FAILED
    RUNNING_GENERATION_UNVERIFIED PID1_COMMAND_MISMATCH PID1_UNVERIFIED GATE_START_NOT_OWNED
    GENERATION_CHANGED UNEXPECTED_GATE_RELEASE SIGNAL_UNCONFIRMED FIRST_START_REQUIRES_UPGRADE_OWNER
    CONTAINER_MISMATCH IMAGE_MISMATCH LAUNCH_CONFIG_MISMATCH SERVICE_RESTARTED
""".split())
RESIDUES = set(("executor-lock module-lock gateway-head gateway-status cid generation arming restarting gate "
                "ready-pointer install-pointer install-return unpublished-plan stage.json receipt.json "
                "receipt.ed25519 return-receipt.json rollback.review migrate.review apply.review").split())


def closed_diagnosis(data):
    """Same projection before SSH and after it. Never pass through a journal object."""
    units, exits = {}, {}
    for unit, fields in data.get("unita", {}).items():
        if not isinstance(fields, dict) or not re.fullmatch(
                r"ouf-[a-z0-9-]{1,120}(?:@[a-z0-9-]{1,64})?[.](?:service|timer|socket)", unit):
            continue
        row = {k:fields[k] for k, values in UNIT_FIELDS.items() if fields.get(k) in values}
        for key in COUNTERS:
            value = fields.get(key)
            if type(value) is int and 0 <= value < 2**32:
                row[key] = value
        if row:
            units[unit] = row
    for role, item in data.get("uscite", {}).items():
        if role not in ROLES or not isinstance(item, dict):
            continue
        code, end = item.get("ExitCode"), item.get("FinishedAt")
        if (type(code) is int and 0 <= code <= 255 and isinstance(end, str)
                and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z", end)):
            exits[role] = dict(ExitCode=code, FinishedAt=end)
    result = dict(unita=units, uscite=exits)
    for service in ("riavvio", "guardiano"):
        codes = result[service] = []
        for entry in data.get(service, []):
            if not isinstance(entry, dict):
                continue
            row = {k:entry[k] for k, allowed in (("role", ROLES), ("reason", RESTART_CODES),
                   ("gateReason", RESTART_CODES), ("residual", RESIDUES))
                   if isinstance(entry.get(k), str) and entry[k] in allowed}
            if "reason" in row and (not codes or row != codes[-1]):
                codes.append(row)
        result[service] = codes[-6:]
    return result


def observation(*args):
    try:
        proc = sp.run(list(args), stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=2)
        return proc.stdout.decode(errors="replace").strip() if proc.returncode == 0 else ""
    except (OSError, sp.SubprocessError):
        return ""


def service_diagnosis():
    fields = ",".join(("Id", *UNIT_FIELDS, *COUNTERS))
    raw = observation("systemctl", "show", "--all", "--no-pager", "--property="+fields,
                      "ouf-platform-start.service", "ouf-guardian.service",
                      "ouf-*.service", "ouf-*.timer", "ouf-*.socket")
    data = dict(unita={})
    for block in raw.split("\n\n"):
        row = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        for key in COUNTERS:
            if re.fullmatch("[0-9]{1,10}", row.get(key, "")):
                row[key] = int(row[key])
        data["unita"][row.get("Id", "")] = row
    for key, unit in (("riavvio","ouf-platform-start.service"), ("guardiano","ouf-guardian.service")):
        entries = data[key] = []
        raw = observation("journalctl", "-b", "-u", unit, "--no-pager", "-o", "cat", "-n", "60")
        for line in raw.splitlines():
            try:
                entry = json.loads(line.removeprefix("<3>"))
            except (ValueError, RecursionError):
                continue
            if isinstance(entry, dict):
                if entry.get("status") == "SUCCEEDED":
                    entry = dict(reason="SUCCEEDED")
                entries.append(entry)
    # A successful recovery leaves no journal line, only this counter.
    roles = {name:role for role,name in
             (diagnostic_file(PROFILE).get("generation") or {}).get("roles", {}).items()}
    for name, row in (diagnostic_file(GUARDIAN).get("services") or {}).items():
        if row.get("count"):
            data["guardiano"].append(dict(role=roles.get(name), reason="SERVICE_RESTARTED"))
    return closed_diagnosis(data)


def stopped(name):
    """Only fixed categories may leave the guest, even for short error lines."""
    try:
        p = sp.run(["docker","logs","--tail","200",name], stdout=sp.PIPE, stderr=sp.STDOUT, timeout=1)
    except (OSError, sp.SubprocessError):
        return ["Servizio terminato"]
    log = b"\n".join(line for line in p.stdout.splitlines()
                     if not re.search(rb"(?:JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS|(?:^|\s)-XX:)", line))
    causes = [code for code in STOP_CAUSES if re.search(rb"\b"+code.encode()+rb"\b", log)]
    return causes or ["Servizio terminato"]


def diagnostic_file(path):
    try:
        doc = read(path)
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def diagnose(root, actions=False):
    lines = []
    try:
        with LOG.open("rb") as stream:
            stream.seek(max(0, LOG.stat().st_size-65536))
            lines = stream.read().decode(errors="replace").splitlines()
    except OSError:
        pass
    if actions:
        lines += observation("journalctl", "-b", "-n", "100", "-o", "cat", "--no-pager",
                             "-u", "ouf-salvataggio-ripresa.service").splitlines()
    try:
        lines += CHECK.read_text().splitlines()
    except OSError:
        pass
    data = diagnostics(lines)
    data.update(service_diagnosis())
    services = diagnostic_file(root/"journal/servizi.json")
    for journal in (diagnostic_file(Path("/var/lib/ouf-a5.json")), services):
        if journal.get("pending"):
            data["phase"] = journal["pending"]
    draft = diagnostic_file(root/"servizi/draft/d213.json") or diagnostic_file(root/"servizi/live/d213.json")
    try:
        roles = {v["name"]:k for k,v in draft["recovery"]["services"].items() if k in ROLES}
    except (KeyError, AttributeError, TypeError):
        roles = {}
    if roles:
        exits, off = {}, {}
        for line in observation("docker","ps","-a","--format","{{.Names}} {{.State}}").splitlines():
            parts = line.split()
            if len(parts) != 2 or parts[0] not in roles or parts[1] not in CONTAINERS:
                continue
            name, status = parts
            role = roles[name]
            data["containers"][role] = status
            if status in ("exited", "dead"):
                off[name] = role
        if off:
            # One Engine call for every exit, even with a full stack down.
            fmt = "{{.Name}} {{.State.ExitCode}} {{.State.FinishedAt}}"
            for line in observation("docker", "inspect", "-f", fmt, *off).splitlines():
                parts = line.split()
                if len(parts) == 3 and re.fullmatch("[0-9]{1,3}", parts[1]):
                    role = off.get(parts[0].removeprefix("/"))
                    if role:
                        exits[role] = dict(ExitCode=int(parts[1]), FinishedAt=parts[2])
            for name, role in off.items():
                data["stopped"][role] = stopped(name)
        data["uscite"] = closed_diagnosis(dict(uscite=exits))["uscite"]
    if "salute" in services.get("done", {}) and "code" not in data:
        data.update(phase="salute", reason="installata")
    print(json.dumps(data))


def main(action, mode, boot, phase, path, nonce, restart, identity="-", pin="-", variant="laboratorio",
         custody_mode="manuale"):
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
    elif variant == "prova-actions" and action in ("prepara-azioni", "installa", "riscontro-iam"):
        require(mode == "completa" and custody_mode == "manuale")
        return actions_guest(action, phase, Path(path), identity, pin)
    elif action in ("installa", "prepara"):
        return install(small, phase, action == "prepara", identity, pin, variant, custody_mode)
    elif action == "scrivi":
        writes(small, nonce)
    elif action in ("aggiorna", "ritorno", "copia"):
        require(variant == "laboratorio" and not small and identity != "-" and re.fullmatch("[a-f0-9]{32}", nonce))
        os.umask(0o077)
        mount()
        lab_session(identity, pin)
        root = Path(path)
        require(str(root) == read(MEDIA/"macchina.json")["paths"]["root"])
        code = release_code(root)
        import aggiornamenti_macchina as releases
        if action == "aggiorna":
            releases.update(root, code, nonce, lambda: writes(False, nonce))
        else:
            require(read(releases.WITNESS)["nonce"] == nonce)
            with redirect_stdout(sys.stderr):
                if action == "ritorno":
                    releases.rollback(code)
                else:
                    releases.backup(root)
            if action == "copia":
                releases.next_release(root, code, nonce, lambda: writes(False, nonce, repeat=True))
            print("OK")
    elif action == "diagnosi":
        diagnose(Path(path), variant == "prova-actions")
    elif action == "collaudo":
        require(not small)
        root = Path(path)
        code = Path(read(root/"inbox/sito.json")["access"]["codeRoot"])
        kind = {"-": "leggi", "prova": "installazione"}[phase]
        # prova waits for the real end of a token, so it needs more than its declared lifetime.
        result = sp.run([sys.executable, "-I", "-B", code/"scripts/ouf-collaudo", kind, root, "--json"],
                        timeout=330 if kind == "leggi" else 2700, capture_output=True)
        doc = json.loads(result.stdout)
        require(doc["versione"] == "ouf.collaudo.v1" and doc["codice"] == result.returncode)
        counts = [[row[k] for k in ("conforme", "difforme", "non verificabile")] for row in doc["aree"].values()]
        print(json.dumps(dict(
            conteggi=counts, attese=doc["attese"], incomplete=doc["incomplete"],
            righe=[[r[k] for k in ("area", "punto", "esito", "motivo")]
                   for r in doc["controlli"] if r["esito"] != "conforme"])))
        return result.returncode
    elif action == "verifica":
        if not small:
            mount()
        return check(small, restart == "si", Path(path), nonce, phase == "aggiornata",
                     variant == "ricerca-esterna", variant == "prova-actions")
    else:
        return 2
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["ora"]:
        serve_time()
    elif sys.argv[1:] == ["resolver"]:
        public_dns()
    elif sys.argv[1:] == ["dns"]:
        serve_dns()
    else:
        try:
            sys.exit(main(*sys.argv[1:]))
        except Exception as exc:
            if sys.argv[1] not in ("aggiorna", "ritorno", "copia", "scrivi"):
                raise
            print(failure(exc), flush=True)
            sys.exit(2)
