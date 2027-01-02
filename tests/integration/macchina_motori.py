"""Motori per il solo banco D-238. Nessun accesso al daemon dell'host."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import subprocess as sp
import sys
import threading
import time
import uuid

from rete_actions import filtered_qemu

from scripts.a5.diagnostics import MESSAGES, POINT, STOP_LINE, UNIT
from scripts.a5.local_a2 import CODE, CONTEXT
from tools.analysis_mandate_deploy import clock

HERE = Path(__file__).resolve().parent
A5 = HERE.parents[1]/"scripts/a5"
PREFIX = (f"CODE = {CODE!r}\nSOURCE_CONTEXT = {CONTEXT!r}\nSOURCE_POINT = {POINT!r}\nSTOP_LINE = {STOP_LINE!r}\n"
          f"UNIT = {UNIT!r}\nMESSAGES = {sorted(MESSAGES)!r}\n".encode())
GUEST = PREFIX + f"SOURCE_OFFSET = {len(PREFIX.splitlines()) + 1}\n".encode() + (HERE/"macchina_guest.py").read_bytes()
IMAGE = "debian-13-generic-amd64.qcow2"


def require(ok):
    if not ok:
        raise ValueError()


def run(*args, cwd=None, timeout=1800):
    return sp.run(args, cwd=cwd, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                  check=True, timeout=timeout)


def pin():
    # Unica fonte per entrambi i motori, già revisionata per D-114.
    src = (HERE.parent/"vm/fetch-image.sh").read_text(encoding="utf-8")
    build = re.search(r"^release=(\d+-\d+)$", src, re.M)[1]
    sha = re.search(r"^sha512=([a-f0-9]{128})$", src, re.M)[1]
    url = f"https://cloud.debian.org/images/cloud/trixie/{build}/debian-13-generic-amd64-{build}.qcow2"
    return url, sha


def verify_image(path):
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha512").hexdigest() == pin()[1])


def source(folder, delivery):
    if delivery is None:
        delivery = folder/"minima"
        delivery.mkdir(exist_ok=True)
        script = (HERE/"macchina_minima.sh").read_bytes().replace(b"\r\n", b"\n")
        (delivery/"installa.sh").write_bytes(script)
        (delivery/"SHA256SUMS").write_text(hashlib.sha256(script).hexdigest()+"  installa.sh\n", encoding="ascii",
                                           newline="\n")
    else:
        delivery = delivery.resolve(strict=True)
        require(not folder.is_relative_to(delivery))
        for name in ("installa.sh", "SHA256SUMS", "macchina.json", "servizi.json", "codice.bundle"):
            require((delivery/name).is_file())
        for name in ("ingressi", "inbox", "immagini", "pacchetti", "ontopia", "sorgenti"):
            require((delivery/name).is_dir())
    return delivery


class Engine:
    def __init__(self, work, state):
        self.work = work
        self.s = state
        self.folder = work / ("vm-" + state["id"])

    def ssh(self, action, phase="-", cut=None, timeout=120):
        s = self.s
        variant = s.get("variant", "laboratorio")
        synthetic = s.get("synthetic", False)
        require(type(synthetic) is bool)
        local = synthetic or variant in ("produzione-locale", "ricerca-esterna", "prova-actions")
        if local:
            require(isinstance(self, Qemu) and s["mode"] == "completa")
        command = shlex.join(["sudo", "-n", "python3", "-I", "-B", "-", action, s["mode"],
                              s.get("boot", "-"), phase, s["root"], s.get("nonce", "-"),
                              "si" if s["reboots"] or s.get("event") == "aggiorna" else "no",
                              s["id"] if local else "-",
                              s.get("mediaPin", "-"), variant, "sintetico" if synthetic else "manuale"])
        # The minimal guest holds only invented data, its messages explain a stop.
        errors = None if s.get("mode") == "minima" and action not in ("boot", "verifica", "scrivi") else sp.DEVNULL
        with sp.Popen([*self.client(), command], stdin=sp.PIPE, stdout=sp.PIPE, stderr=errors) as p:
            # SSH resta aperto durante il taglio. EOF prima del segnale non è una prova.
            timer = threading.Timer(timeout, p.kill)
            timer.start()
            try:
                p.stdin.write(GUEST)
                p.stdin.close()
                line = p.stdout.readline(1 << 20).strip()
                if variant == "prova-actions" and cut and action == "installa":
                    if not line:
                        return p.wait(), ""
                    if line != b"ARMATO":
                        return 2, ""
                    print("Osservatore IAM armato", file=sys.stderr, flush=True)
                    if p.stdout.readline(128) != b"TAGLIO\n":
                        return p.wait(), ""
                    line = b"TAGLIO"
                if cut and line == b"TAGLIO" and p.poll() is None:
                    cut()
                    return 0, ""
                return p.wait(), line.decode("ascii")
            except BrokenPipeError:
                return p.wait(), ""
            finally:
                timer.cancel()
                if p.poll() is None:
                    p.kill()

    def boot(self, previous=None):
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            code, value = self.ssh("boot", timeout=12)
            if code == 0 and value != previous and str(uuid.UUID(value)) == value:
                return value
            time.sleep(2)
        raise TimeoutError()


def lab_clock(cloud):
    files = cloud.setdefault("write_files", [])
    files.append(dict(path="/etc/systemd/system/banco-ora.service", permissions="0644", content="""[Unit]
Description=Ora del banco QEMU
After=network.target
[Service]
ExecStart=/usr/bin/python3 -I -B /root/banco-guest.py ora
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
"""))
    files.append(dict(path="/etc/systemd/timesyncd.conf.d/99-banco.conf", permissions="0644", content="""[Time]
NTP=
NTP=127.0.0.2
FallbackNTP=
PollIntervalMinSec=16
PollIntervalMaxSec=32
"""))
    cloud["runcmd"] = [["systemctl", "daemon-reload"],
                       ["systemctl", "enable", "--now", "banco-ora.service"],
                       ["systemctl", "enable", clock.UNIT],
                       ["systemctl", "restart", clock.UNIT]]


def small_cache(cloud):
    """Services need 6 GiB and the guest fills the other 10 with file copies, which end up in the runner's swap.
    Above 3 GiB it forgets them: free-page reporting returns the memory to the host."""
    cloud["write_files"].append(dict(path="/etc/systemd/system/banco-memoria.service", permissions="0644", content="""[Unit]
Description=Copie dei file del banco QEMU
[Service]
ExecStart=/bin/sh -c 'while sleep 15; do while read -r k v u; do if [ "$k" = Cached: ] && [ "$v" -gt 3145728 ]; then echo 1 > /proc/sys/vm/drop_caches; fi; done < /proc/meminfo; done'
Restart=always
[Install]
WantedBy=multi-user.target
"""))
    cloud["runcmd"].append(["systemctl", "enable", "--now", "banco-memoria.service"])


def research_catalog(cloud):
    # A5 publishes the site after installing the packages and checking out the code.
    # Keep the child in a system service, outside the short-lived SSH sessions.
    files = cloud["write_files"]
    for name in ("macchina_ricerca.py", "prova_catalogo.py"):
        files.append(dict(path="/root/"+name, permissions="0600", content=(HERE/name).read_text(encoding="utf-8")))
    files.append(dict(path="/etc/systemd/system/banco-ricerca.path", permissions="0644", content="""[Path]
PathExists=/srv/ouf-lab/inbox/sito.json
[Install]
WantedBy=multi-user.target
"""))
    files.append(dict(path="/etc/systemd/system/banco-ricerca.service", permissions="0644", content="""[Unit]
Description=Catalogo sintetico del banco QEMU
ConditionPathExists=/srv/ouf-lab/inbox/sito.json
After=nftables.service
Before=ouf-live-catalog.service
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 -I -B /root/macchina_ricerca.py catalogo
[Install]
WantedBy=multi-user.target
"""))
    cloud["runcmd"].append(["systemctl", "enable", "--now", "banco-ricerca.path", "banco-ricerca.service"])


def actions_cloud(folder, cloud, port, delivery):
    from scripts.a5 import consegna
    # Account per la sola registrazione. Il banco conserva la sua console separata.
    pin = consegna.contract.digest(consegna.read(delivery/"ingressi/a2Base.json"))
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "registra", "-f", folder/"registra")
    cloud["users"].append(dict(name="ouf-registra", shell="/bin/bash", lock_passwd=True,
        ssh_authorized_keys=["restrict "+(folder/"registra.pub").read_text().strip()],
        sudo="ALL=(root) NOPASSWD:NOSETENV: /usr/bin/python3 -I -B "
             "/opt/ouf-lab-deploy/scripts/a5/services.py runner /opt/ouf-lab-media/servizi.json "+pin))
    path = folder.resolve().as_posix()
    require(not any(c in path for c in '\n\r"\\%$'))
    (folder/"ssh_config").write_text(f"""Host ouf-prova
    User ouf-lab
    IdentityFile "{path}/client"
Host ouf-registra
    User ouf-registra
    IdentityFile "{path}/registra"
Host ouf-prova ouf-registra
    HostName 127.0.0.1
    Port {port}
    HostKeyAlias banco
    HostKeyAlgorithms ssh-ed25519
    UserKnownHostsFile "{path}/known"
    GlobalKnownHostsFile none
    IdentitiesOnly yes
    IdentityAgent none
    ForwardAgent no
    StrictHostKeyChecking yes
    BatchMode yes
    UpdateHostKeys no
""")
    # consegna.py runner invoca ssh per nome e non accetta -F. PATH solo per quel comando.
    tools = folder/"bin"
    tools.mkdir(mode=0o700)
    wrapper = tools/"ssh"
    wrapper.write_text("#!/bin/sh\nexec /usr/bin/ssh -F "+shlex.quote(path+"/ssh_config")+' "$@"\n')
    wrapper.chmod(0o700)
    # Il seed interroga direttamente il peer. Al completamento della macchina
    # e dopo ogni boot ripristinare il resolver pubblico del profilo.
    for suffix, body in (("path", """[Path]
PathExists=/opt/ouf-lab-media/macchina.pronta
[Install]
WantedBy=multi-user.target
"""), ("service", """[Unit]
ConditionPathExists=/opt/ouf-lab-media/macchina.pronta
After=network-online.target
Wants=network-online.target
Before=ouf-salvataggio-ripresa.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I -B /root/banco-guest.py resolver
[Install]
WantedBy=multi-user.target
""")):
        cloud["write_files"].append(dict(path="/etc/systemd/system/banco-resolver."+suffix,
                                        permissions="0644", content=body))
    cloud["runcmd"].append(["systemctl", "enable", "banco-resolver.service"])
    cloud["runcmd"].append(["systemctl", "enable", "--now", "banco-resolver.path"])


class Qemu(Engine):
    def image(self):
        image = self.work/IMAGE
        if not image.exists():
            part = image.with_suffix(".partial")
            run("curl", "--proto", "=https", "--proto-redir", "=https", "--fail", "--location",
                "--retry", "2", "--max-time", "600", "-o", part, pin()[0])
            verify_image(part)
            part.replace(image)
        verify_image(image)

    def client(self):
        return ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=none", "-o", "HostKeyAlias=banco", "-o", "UpdateHostKeys=no",
                "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "StrictHostKeyChecking=yes",
                "-o", "GlobalKnownHostsFile=none", "-o", 'UserKnownHostsFile="'+str(self.folder/"known")+'"',
                "-o", "ConnectTimeout=4", "-o", "ServerAliveInterval=4", "-o", "ServerAliveCountMax=2",
                "-i", self.folder/"client", "-p", str(self.s["port"]), "ouf-lab@127.0.0.1"]

    def create(self, args):
        f = self.folder
        require(os.access("/dev/kvm", os.R_OK | os.W_OK))
        verify_image(self.work/IMAGE)
        f.mkdir(mode=0o700)
        delivery = source(f, args.consegna)
        run("xorriso", "-as", "mkisofs", "-iso-level", "3", "-R", "-V", "OUF977",
            "-o", f/"consegna.iso", delivery)
        for key in ("host", "client"):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", f/key)
        host = (f/"host.pub").read_text().strip()
        (f/"known").write_text("banco "+host+"\n")
        cloud = dict(fqdn=self.s["dns"], prefer_fqdn_over_hostname=True, manage_etc_hosts=True,
                     disable_root=True, ssh_pwauth=False, ssh_deletekeys=True,
                     ssh_keys=dict(ed25519_private=(f/"host").read_text(), ed25519_public=host),
                     users=[dict(name="ouf-lab", shell="/bin/bash", lock_passwd=True,
                                 sudo="ALL=(ALL) NOPASSWD:ALL",
                                 ssh_authorized_keys=[(f/"client.pub").read_text().strip()])])
        if self.s.get("synthetic") or self.s.get("variant") in ("produzione-locale", "ricerca-esterna", "prova-actions"):
            # This seed is private to the disposable VM. cloud-init regenerates
            # /etc/hosts on every boot, so supply the local names at its source.
            cfg = json.loads((delivery/"macchina.json").read_bytes())
            site = json.loads((delivery/"ingressi/sito.json").read_bytes())
            svc = json.loads((delivery/"servizi.json").read_bytes())
            sys.path.insert(0, str(A5.parents[1]))
            from scripts.a5.consegna import local_hosts
            entries = local_hosts(cfg, site, svc)
            require(entries == (delivery/"ingressi/hosts").read_bytes()
                    and all(line.endswith(b".test") for line in entries.splitlines()))
            entries = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n" + entries.decode()
            cloud.update(manage_etc_hosts=False, write_files=[
                dict(path="/etc/hosts", permissions="0644", content=entries),
                dict(path="/root/banco-guest.py", permissions="0600", content=GUEST.decode())])
            lab_clock(cloud)
            if os.environ.get("OUF_RUNNER_MEMORIA_MIB"):
                small_cache(cloud)
            if self.s.get("variant") == "prova-actions":
                actions_cloud(f, cloud, self.s["port"], delivery)
            if self.s.get("variant") == "ricerca-esterna":
                research_catalog(cloud)
            # QEMU ricrea il processo a ogni connessione anche dopo un taglio.
            # La copia privata funziona senza checkout, PYTHONPATH o shell.
            (f/"host-clock.py").write_bytes(Path(clock.__file__).read_bytes()
                + b"\nsys.stdout.buffer.write(host_time())\n")
        (f/"meta").write_text("instance-id: "+self.s["id"]+"\n")
        (f/"user").write_text("#cloud-config\n"+json.dumps(cloud)+"\n")
        run("cloud-localds", "seed.img", "user", "meta", cwd=f)
        (f/"host").unlink()
        (f/"user").unlink()
        run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", "../"+IMAGE,
            "guest.qcow2", str(args.disco)+"G", cwd=f)
        if self.s["mode"] == "minima":
            self.start(prepare=True)
            self.s["boot"] = self.boot()
            require(self.ssh("prepara", timeout=1200)[0] == 0)
            require(self.ssh("poweroff")[0] in (0, 255))
            self.wait_off(120)
        self.start()

    def start(self, prepare=False):
        s = self.s
        net = "user,model=virtio-net-pci,ipv6=off,"
        actions = s.get("variant") == "prova-actions"
        if actions:
            require(not prepare and s["mode"] == "completa" and s["synthetic"] is False
                    and not os.getenv("OUF_RUNNER_MEMORIA_MIB") and 1024 <= s["port"] <= 65535)
        elif not prepare:
            net += "restrict=on,"
        net += f"hostfwd=tcp:127.0.0.1:{s['port']}-:22"
        if s.get("synthetic") or s.get("variant") in ("produzione-locale", "ricerca-esterna", "prova-actions"):
            helper = shlex.quote(str(self.folder.absolute()/"host-clock.py")).replace(",", ",,")
            net += ",guestfwd=tcp:10.0.2.100:9123-cmd:/usr/bin/python3 -I -B "+helper
        args = ("-daemonize", "-pidfile", self.folder/"pid",
            "-uuid", str(uuid.UUID(s["id"])),
            "-accel", "kvm", "-cpu", "host", "-smp", "2", "-m", str(s["ram"]),
            # Free guest pages go back to the host, which on GitHub has no more memory than the guest.
            "-device", "virtio-balloon-pci,free-page-reporting=on",
            "-display", "none", "-monitor", "none", "-serial", "file:console.log" if s.get("mode") == "minima" else "none",
            "-drive", "file=guest.qcow2,if=virtio,format=qcow2,cache=none",
            "-drive", "file=seed.img,if=virtio,format=raw,readonly=on",
            "-drive", "file=consegna.iso,if=virtio,format=raw,readonly=on",
            "-nic", net)
        if actions:
            run(*filtered_qemu(*args), cwd=self.folder)
        else:
            run("qemu-system-x86_64", *args, cwd=self.folder)
        if kept := os.environ.get("OUF_RUNNER_MEMORIA_MIB"):
            # The guest is as large as the hosted runner: the swap must take its cold pages, never the runner agent.
            # Protect the agent instead of limiting the guest, which would freeze it for whole seconds.
            own, = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
            run("sudo", "-n", "sh", "-ec", """mkdir -p "$1"; echo "$3" > "$1/cgroup.procs"; p=$4
                while [ "$p" != / ]; do if [ -e "/sys/fs/cgroup$p/memory.low" ]; then
                    echo "$2" > "/sys/fs/cgroup$p/memory.low"; fi; p=$(dirname "$p"); done""",
                "sh", "/sys/fs/cgroup/ouf-qemu", str(int(kept) << 20), (self.folder/"pid").read_text().strip(), own)

    def pidfd(self):
        # Valida il processo DOPO l'apertura del pidfd. Mai kill su un PID riciclato.
        try:
            pid = int((self.folder/"pid").read_text())
            fd = os.pidfd_open(pid)
        except (FileNotFoundError, ProcessLookupError):
            return None
        try:
            proc = Path("/proc")/str(pid)
            argv = (proc/"cmdline").read_bytes().split(b"\0")
            require(argv[0].endswith(b"qemu-system-x86_64")
                    and argv[argv.index(b"-uuid")+1] == str(uuid.UUID(self.s["id"])).encode()
                    and argv[argv.index(b"-pidfile")+1] == os.fsencode(self.folder/"pid"))
            return fd
        except Exception:
            os.close(fd)
            raise

    def wait_off(self, timeout, kill=False, missing_ok=False):
        fd = self.pidfd()
        if fd is None:
            require(not kill or missing_ok)
            return
        try:
            if kill:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
            require(select.select([fd], [], [], timeout)[0])
        finally:
            os.close(fd)

    def cut(self):
        self.wait_off(30, kill=True)

    def destroy(self):
        self.wait_off(30, kill=True, missing_ok=True)
        if self.folder.exists():
            shutil.rmtree(self.folder)


class HyperV(Engine):
    def ps(self, script, *args):
        run("powershell.exe", "-NoProfile", "-NonInteractive", "-File", script, *args)

    def image(self):
        url, digest = pin()
        self.ps(A5/"Get-OufDebianImage.ps1", "-ImageUri", url, "-ExpectedSha512", digest,
                "-Destination", self.work/IMAGE)
        verify_image(self.work/IMAGE)

    def client(self):
        marker = json.loads((self.folder/"a5-vm.json").read_bytes())
        return ["ssh", "-F", self.folder/"ssh_config", "a5-"+marker["RunId"]]

    def control(self, action):
        self.ps(HERE/"macchina_hyperv.ps1", self.folder, action)

    def create(self, args):
        require(args.switch)
        verify_image(self.work/IMAGE)
        self.ps(A5/"New-OufRebuildVm.ps1", "-RunRoot", self.work, "-VmName", self.folder.name,
                "-SwitchName", args.switch, "-LabDnsName", self.s["dns"], "-ImagePath", self.work/IMAGE,
                "-ExpectedSha512", pin()[1], "-QemuImg", "qemu-img.exe", "-Oscdimg", "oscdimg.exe",
                "-MemoryGiB", str(args.ram//1024), "-DiskGiB", str(args.disco))
        delivery = source(self.folder, args.consegna)
        run("oscdimg.exe", "-m", "-h", "-u2", "-udfver102", "-lOUF977", delivery, self.folder/"consegna.iso")
        self.control("mount")
        self.s["boot"] = self.boot()
        if self.s["mode"] == "minima":
            require(self.ssh("prepara", timeout=1200)[0] == 0)
        self.control("isolate")

    def cut(self):
        self.control("cut")

    def start(self):
        self.control("start")

    def destroy(self):
        if self.folder.exists():
            self.ps(A5/"Remove-OufRebuildVm.ps1", "-RunRoot", self.work, "-VmName", self.folder.name, "-Destroy")
