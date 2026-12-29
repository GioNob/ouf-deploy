"""Copia notturna, prelievo dal PC e ripristino a freddo del sito A5."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
from uuid import UUID

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO/"tools")]
from capture import cold, transfer
from capture.contract import Held, MIB, digest_file, read_json, require
from platform_restart.profile import custody, private_dir, save, sync_dir
from tools.platform_restart.profile import Held as SiteHeld
from scripts.a5 import sito_freddo as host
from scripts.a5.campione import CHECKS, compare

ROOT = Path("/var/backups/ouf-a5")
CONFIG, ACK = ROOT/"profilo.json", ROOT/"prelevata.json"
NAME = host.BACKUP
RUN = r"[0-9]{20}"
SCRIPT = Path(__file__).resolve()
ALARM = "OUF A5, salvataggio fallito o nessuna copia recente verificata fuori macchina"
RECIPIENT = r"age1[a-z0-9]{58}|ssh-(rsa|ed25519) [A-Za-z0-9+/=]+(?: [^\r\n]+)?"


def automatic(generation, recipient):
    if not recipient:
        return None
    require(re.fullmatch(RECIPIENT, recipient), "PUBLIC_RECIPIENT")
    return dict(generation=generation, recipients=[recipient], keep=3, minFreeMiB=2048, sample=None)


def late(timestamp, now):
    return timestamp is None or not 0 <= now - timestamp < 48*3600


def retire(runs, keep, protected):
    require(type(keep) is int and 1 <= keep <= 31, "RETENTION")
    return [r for r in sorted(runs)[:-keep] if r != protected]


def list_runs():
    return sorted(p.name for p in ROOT.iterdir() if re.fullmatch(RUN,p.name)
                  and p.is_dir() and not p.is_symlink() and (p/"manifest.json").is_file())


def config(path):
    custody(path)
    require(not path.stat().st_mode & 0o077, "PRIVATE_PROFILE")
    cfg = read_json(path)
    require(set(cfg) == {"generation","recipients","keep","minFreeMiB","sample"}
            and isinstance(cfg["recipients"],list) and len(cfg["recipients"]) == 1
            and re.fullmatch(RECIPIENT, cfg["recipients"][0])
            and type(cfg["minFreeMiB"]) is int and cfg["minFreeMiB"] >= 1024, "A5_PROFILE")
    if cfg["sample"] is not None:
        require(set(cfg["sample"]) == {"practice","object","asset","slug"}
                and re.fullmatch("[a-zA-Z0-9_-]+", cfg["sample"]["slug"]), "A5_PROFILE")
        for key in ("practice","object","asset"):
            UUID(cfg["sample"][key])
    host.generation(cfg["generation"])
    retire([],cfg["keep"],None)
    return cfg


def units(script=None):
    script = script or SCRIPT
    command = "/usr/bin/python3 -I -B "+script.as_posix()
    require(re.fullmatch(r"/[a-zA-Z0-9_./-]+",script.as_posix()), "SCRIPT_PATH")
    files = {}
    for suffix, calendar, action in [("", "*-*-* 02:30:00", "salva"), ("-controllo", "hourly", "controlla")]:
        label = NAME+suffix
        post = "" if suffix else f"ExecStopPost={command} riaccendi\n"
        retry = "" if suffix else "Restart=on-failure\nRestartPreventExitStatus=2\nRestartSec=10min\n"
        files[label+".service"] = (
            "[Unit]\nAfter=network-online.target docker.service ouf-platform-start.service\n"
            f"OnFailure={NAME}-avviso.service\nStartLimitIntervalSec=1h\nStartLimitBurst=4\n"
            f"[Service]\nType=oneshot\nUMask=0077\n{retry}"
            f"TimeoutStartSec=6h\nTimeoutStopSec=75min\nExecStart={command} {action}\n"+post)
        persistent = "yes" if suffix else "no"
        files[label+".timer"] = (
            f"[Timer]\nOnCalendar={calendar}\nPersistent={persistent}\n[Install]\nWantedBy=timers.target\n")
    # A missed night must never trigger another outage during boot.
    files[NAME+"-ripresa.service"] = (
        f"[Unit]\nAfter={host.BOOT}\nBefore={NAME}.service {NAME}-controllo.service\n"
        f"[Service]\nType=oneshot\nExecStart={command} scarta\n"
        "Restart=on-failure\nRestartSec=60s\nRestartPreventExitStatus=2\n"
        "[Install]\nWantedBy=multi-user.target\n")
    files[NAME+"-avviso.service"] = (
        "[Service]\nType=oneshot\nExecStart=/usr/bin/logger -p daemon.alert -- "+ALARM+"\n"
        "ExecStart=/usr/bin/wall -n "+ALARM+"\n")
    return {host.UNITS/k:v.encode() for k,v in files.items()}


def schedule(cfg):
    from scripts.a5 import services
    host.generation(cfg["generation"])
    script = Path("/opt")/(cfg["generation"]+"-deploy")/"scripts/a5/ripristina.py"
    custody(script)
    require(digest_file(SCRIPT) == digest_file(script), "USE_INSTALLED_CODE")
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    private_dir(ROOT)
    cipher(cfg)
    if not CONFIG.exists():
        save(CONFIG, cfg)
    require(config(CONFIG) == cfg, "PROFILE_CHANGED")
    services.install_units(units(script))
    services.run("systemctl", "enable", NAME+"-ripresa.service")
    require(services.run("systemctl", "is-enabled", NAME+"-ripresa.service") == "enabled", "BOOT_CLEANUP")
    for name in (NAME, NAME+"-controllo"):
        services.enabled(name+".timer")


def cipher(cfg):
    def binding(name):
        path = Path("/usr/bin")/name
        custody(path)
        return dict(path=str(path), sha256=digest_file(path))
    return dict(cfg, age=binding("age"), nice=binding("nice"))


def status():
    runs = list_runs()
    require(runs, "NO_BACKUP")
    folder = ROOT/runs[-1]
    pin = digest_file(folder/"manifest.json")
    cold.manifest(folder, pin)
    return dict(folder=folder.name, pin=pin)


def acknowledge(run, pin):
    require(run in list_runs(), "UNKNOWN_COPY")
    folder = ROOT/run
    cold.manifest(folder, pin)
    # A re-download of a historical copy must never make the site look current.
    if ACK.exists():
        previous = read_json(ACK)
        if previous["folder"] >= run:
            return
    save(ACK, dict(folder=run, pin=pin, when=time.time(), captured=int(run)//1000000))


def monitor():
    record = read_json(ACK) if ACK.exists() else {}
    now = time.time()
    require(not late(record.get("when"), now) and not late(record.get("captured"), now),
            "OFFHOST_OVERDUE")


def discard_partial():
    partial = ROOT/".in-corso"
    # Never retire an older valid copy to make room for an unverified one.
    if os.path.lexists(partial):
        private_dir(partial)
        # A seal alone does not attest that wake and the second read succeeded.
        require(all(p.is_file() and not p.is_symlink() and p.name in {
            "host-files.age","docker-inventory.age","manifest.new","manifest.json"}
                    for p in partial.iterdir()), "UNKNOWN_PARTIAL")
        shutil.rmtree(partial)
        sync_dir(ROOT)
    return partial


def save_site():
    cfg = cipher(config(CONFIG))
    partial = discard_partial()
    previous = list_runs()
    size = sum(p.stat().st_size for p in (ROOT/previous[-1]).glob("*.age")) if previous else 0
    require(shutil.disk_usage(ROOT).free > cfg["minFreeMiB"]*MIB + size, "CAPTURE_FREE_SPACE")
    host.backup(cfg,partial)
    publish(partial,cfg)
    return status()


def publish(partial, cfg):
    name = f"{(partial/'manifest.json').stat().st_mtime_ns//1000:020d}"
    require(not os.path.lexists(ROOT/name), "RUN_COLLISION")
    partial.rename(ROOT/name)
    sync_dir(ROOT)
    protected = read_json(ACK)["folder"] if ACK.exists() else None
    for old in retire(list_runs(), cfg["keep"], protected):
        path = ROOT/old
        private_dir(path)
        require({p.name for p in path.iterdir()} == {"manifest.json","host-files.age","docker-inventory.age"},
                "RETENTION_UNKNOWN")
        shutil.rmtree(path)
    sync_dir(ROOT)


def pc_expired(runs):
    # D-066. One per day and per previous month, plus the latest opened.
    daily, monthly = {}, {}
    for run in sorted(runs, reverse=True):
        day = datetime.fromtimestamp(int(run)//1000000,timezone.utc).date().isoformat()
        daily.setdefault(day,run)
        monthly.setdefault(day[:7],run)
    return sorted(set(runs) - set(list(daily.values())[:14]) - set(list(monthly.values())[:4]))


def pc_archive(folder, dest, pin):
    # Only folders previously verified and marked by this command are eligible.
    stamp = "verificata.sha256"
    files = {"manifest.json",stamp,*(name+".age" for name in cold.FAMILIES)}
    marker = dest/stamp
    if not os.path.lexists(marker):
        with marker.open("x", encoding="ascii") as out:
            out.write(pin)
            out.flush()
            os.fsync(out.fileno())
    require(not marker.is_symlink() and marker.read_text() == pin, "DESTINATION")
    verified = []
    for path in folder.iterdir():
        if (not re.fullmatch(RUN,path.name) or path.is_symlink() or not path.is_dir()
                or getattr(path,"is_junction",lambda:False)()):
            continue
        if {p.name for p in path.iterdir()} != files or any(
                p.is_symlink() or not p.is_file() for p in path.iterdir()):
            continue
        if (path/stamp).read_text() == digest_file(path/"manifest.json"):
            verified.append(path.name)
    for name in pc_expired(verified):
        path = folder/name
        if path != dest:
            for file in files:
                (path/file).unlink()
            path.rmdir()


def pc_task(arguments, sid):
    """Attività interattiva del custode. Nessuna password nel pianificatore."""
    from xml.etree import ElementTree as xml
    task = xml.Element("Task", version="1.2", xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task")
    daily = xml.SubElement(xml.SubElement(task, "Triggers"), "CalendarTrigger")
    xml.SubElement(daily, "StartBoundary").text = datetime.now().date().isoformat()+"T07:30:00"
    xml.SubElement(xml.SubElement(daily, "ScheduleByDay"), "DaysInterval").text = "1"
    user = xml.SubElement(xml.SubElement(task, "Principals"), "Principal", id="Custode")
    xml.SubElement(user, "UserId").text = sid
    xml.SubElement(user, "LogonType").text = "InteractiveToken"
    settings = xml.SubElement(task, "Settings")
    xml.SubElement(settings, "StartWhenAvailable").text = "true"
    retry = xml.SubElement(settings, "RestartOnFailure")
    xml.SubElement(retry, "Interval").text = "PT1H"
    xml.SubElement(retry, "Count").text = "3"
    action = xml.SubElement(xml.SubElement(task, "Actions", Context="Custode"), "Exec")
    xml.SubElement(action, "Command").text = sys.executable
    xml.SubElement(action, "Arguments").text = subprocess.list2cmdline(arguments)
    return xml.tostring(task, encoding="utf-16", xml_declaration=True)


def schedule_pc(peer, generation, folder, identity, age):
    import csv
    import tempfile
    require(sys.platform == "win32", "WINDOWS_SCHEDULER")
    host.generation(generation)
    transfer.peer(dict(host=peer))
    binary = shutil.which(age)
    require(binary and shutil.which("ssh") and shutil.which("scp") and identity.is_file(), "PC_TOOLS")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = folder.resolve(strict=True)
    require(destination.parent != destination and not identity.resolve().is_relative_to(destination),
            "DEDICATED_DESTINATION")
    args = ["-I", "-B", str(SCRIPT), "preleva", peer, f"/opt/{generation}-deploy/scripts/a5/ripristina.py",
            str(destination), str(identity.resolve()), "--age", str(Path(binary).resolve())]
    account = subprocess.check_output(["whoami.exe","/user","/fo","csv","/nh"], timeout=10)
    _, sid = next(csv.reader([account.decode("ascii", errors="replace").strip()]))
    require(re.fullmatch("S-1-[0-9-]+", sid), "PC_USER")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)/"prelievo.xml"
        path.write_bytes(pc_task(args, sid))
        subprocess.run(["schtasks.exe", "/Create", "/TN", "OUF-prelievo-"+generation, "/XML", str(path)],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
    return "Prelievo programmato alle 07:30"


def fetch(peer, script, folder, identity, age):
    remote = dict(host=peer)
    def call(*args):
        return transfer.ssh(remote, "/usr/bin/python3", "-I", "-B", transfer.safe(script), *args)
    info = json.loads(call("ultima"))
    run, pin = info["folder"], info["pin"]
    require(re.fullmatch(RUN,run) and re.fullmatch("[0-9a-f]{64}",pin), "REMOTE_COPY")
    dest = folder/run
    require(folder.is_dir() and not dest.is_symlink() and not getattr(dest,"is_junction",lambda:False)(),
            "DESTINATION")
    dest.mkdir(mode=0o700, exist_ok=True)
    def get(name, digest):
        path = dest/name
        part = dest/(name+".part")
        require(not path.is_symlink() and not part.is_symlink(), "DESTINATION")
        if not path.exists():
            part.unlink(missing_ok=True)
            transfer.execute(["scp",*transfer.OPTIONS,transfer.peer(remote)+":/var/backups/ouf-a5/"+run+"/"+name,
                              str(part)])
            require(digest_file(part) == digest, "SCP_MISMATCH")
            part.replace(path)
        require(digest_file(path) == digest, "SCP_MISMATCH")
    get("manifest.json",pin)
    doc = cold.manifest(dest,pin)
    need = sum(r["cipherBytes"] for k,r in doc["archives"].items() if not (dest/(k+".age")).exists())
    require(shutil.disk_usage(folder).free > need, "DESTINATION_SPACE")
    for name, row in doc["archives"].items():
        get(name+".age",row["cipherSha256"])
    with cold.opened(dest,pin,identity,age,off_host=True) as (data, _):
        host.inventory(data)
    pc_archive(folder,dest,pin)
    call("conferma",run,pin)
    return info


@contextmanager
def locked():
    import fcntl
    require(os.geteuid() == 0, "ROOT_REQUIRED")
    os.umask(0o077)
    fd = os.open("/srv", os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def plaintext(pin):
    # A kill can leave a TemporaryDirectory behind. Reclaim only the two
    # private decrypt outputs for the same trusted manifest before retrying.
    require(re.fullmatch("[a-f0-9]{64}",pin), "MANIFEST_PIN")
    work = Path("/var/lib")/(".ouf-apertura-"+pin)
    work.mkdir(mode=0o700,exist_ok=True)
    private_dir(work)
    for partial in work.iterdir():
        private_dir(partial)
        require(all(p.name in cold.FAMILIES and not p.is_symlink() and p.is_file()
                    for p in partial.iterdir()), "UNKNOWN_DECRYPT_OUTPUT")
        shutil.rmtree(partial)
    try:
        yield work
    finally:
        work.rmdir()


def run(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action",required=True)
    for name in ("salva","ultima","controlla","riaccendi","scarta"):
        subs.add_parser(name)
    subs.add_parser("programma").add_argument("profilo", type=Path)
    ack = subs.add_parser("conferma")
    ack.add_argument("folder")
    ack.add_argument("pin")
    for name in ("ripristina","verifica","preleva","programma-prelievo"):
        sub = subs.add_parser(name)
        if name in ("preleva", "programma-prelievo"):
            sub.add_argument("peer")
            sub.add_argument("script" if name == "preleva" else "generation")
        sub.add_argument("folder", type=Path)
        sub.add_argument("identity", type=Path)
        if name not in ("preleva", "programma-prelievo"):
            sub.add_argument("pin")
        sub.add_argument("--age", default="age")
    a = parser.parse_args(argv)
    if a.action == "programma-prelievo":
        return schedule_pc(a.peer,a.generation,a.folder,a.identity,a.age)
    if a.action == "preleva":
        return fetch(a.peer,a.script,a.folder,a.identity,a.age)
    if a.action == "verifica":
        with cold.opened(a.folder,a.pin,a.identity,a.age) as (data, _):
            host.inventory(data)
            return "OK"
    with locked():
        if a.action == "ripristina":
            custody(a.identity)
            require(not a.identity.stat().st_mode & 0o077, "PRIVATE_IDENTITY")
            if not host.JOURNAL.exists():
                require(not os.path.lexists(ROOT), "EXISTING_BACKUP_CONFIG")
            with plaintext(a.pin) as work:
                with cold.opened(a.folder,a.pin,a.identity,a.age,work=work,off_host=True) as (data,tar):
                    host.restore(data,tar,a.pin,schedule)
            return "OK"
        if a.action == "riaccendi":
            return host.resume()
        if a.action == "programma":
            return schedule(config(a.profilo))
        private_dir(ROOT)
        if a.action == "scarta":
            discard_partial()
            return
        if a.action == "salva":
            host.resume()
            return save_site()
        if a.action == "ultima":
            return status()
        if a.action == "controlla":
            return monitor()
        acknowledge(a.folder,a.pin)


def main(argv):
    try:
        result = run(argv)
        print(json.dumps(result or "OK"))
        return 0
    except (TimeoutError, BlockingIOError, ConnectionError, http.client.IncompleteRead, subprocess.TimeoutExpired):
        print("ATTESA, ripetere lo stesso comando",file=sys.stderr)
        return 75
    except Exception as exc:
        if (isinstance(exc,socket.gaierror) and exc.errno == socket.EAI_AGAIN or
                isinstance(exc,subprocess.CalledProcessError) and exc.returncode == 75):
            print("ATTESA, ripetere lo stesso comando",file=sys.stderr)
            return 75
        # Never pass through paths, process arguments, SQL, identities or service payloads.
        reason = str(exc) if isinstance(exc,(Held,SiteHeld)) and re.fullmatch("[A-Z0-9_]+",str(exc)) else type(exc).__name__
        print("STOP", reason,file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
