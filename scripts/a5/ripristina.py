"""Copia su richiesta o notturna, prelievo dal PC e ripristino a freddo del sito A5."""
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
import tempfile
from uuid import UUID

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO/"tools")]
from capture import cold, transfer
from capture.contract import Held, MIB, digest_file, read_json, require, sha
from platform_restart.profile import custody, private_dir, save, sync_dir
from tools.platform_restart.profile import Held as SiteHeld
from tools.module_release.contract import Held as ModuleHeld
from scripts.a5 import sito_freddo as host, diagnostics, ripresa
from scripts.a5.campione import CHECKS, compare

ROOT = Path("/var/backups/ouf-a5")
CONFIG, ACK = ROOT/"profilo.json", ROOT/"prelevata.json"
NAME = host.BACKUP
RUN = r"[0-9]{20}"
SCRIPT = Path(__file__).resolve()
NIGHT = 6*3600  # TimeoutStartSec del servizio di copia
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
    require(type(cfg.get("nightly", False)) is bool
            and set(cfg) - {"nightly"} == {"generation","recipients","keep","minFreeMiB","sample"}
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
        post = ("RestartForceExitStatus=75\nRestartSec=60s\n" if suffix else
                "RestartMode=direct\nRestartForceExitStatus=75 76\nRestartSec=15min\n"
                f"ExecStopPost=/usr/bin/systemctl --no-block start {ripresa.UNIT}\n")
        alarm = "" if suffix else f"OnFailure={NAME}-avviso.service\n"
        files[label+".service"] = (
            "[Unit]\nAfter=network-online.target docker.service ouf-platform-start.service\n"
            f"{alarm}[Service]\nType=oneshot\nUMask=0077\n"
            f"TimeoutStartSec=6h\nTimeoutStopSec=75min\nExecStart={command} {action}\n"+post)
        persistent = "yes" if suffix else "no"
        files[label+".timer"] = (
            f"[Timer]\nOnCalendar={calendar}\nPersistent={persistent}\n[Install]\nWantedBy=timers.target\n")
    files[NAME+"-riaccendi.path"] = (
        f"[Path]\nPathExists={host.RESUME}\nUnit={ripresa.UNIT}\n[Install]\nWantedBy=multi-user.target\n")
    files[NAME+"-avviso.service"] = (
        "[Service]\nType=oneshot\nExecStart=/usr/bin/logger -p daemon.alert -- "+ALARM+"\n"
        "ExecStart=/usr/bin/wall -n "+ALARM+"\n")
    return {host.UNITS/k:v.encode() for k,v in files.items()} | {host.UNITS/ripresa.UNIT:ripresa.unit()}


def install_profile(generation, key, nightly):
    cfg = automatic(generation, key)
    if nightly is True:
        schedule(cfg)
    else:
        prepare(cfg)


def schedule(cfg):
    from scripts.a5 import services
    prepare(dict(cfg, nightly=True))
    for name in (NAME, NAME+"-controllo"):
        services.enabled(name+".timer")


def restore_profile(cfg):
    if cfg.get("nightly") is True:
        schedule(cfg)
    else:
        prepare(cfg)


def launcher(script):
    return f'#!/bin/sh\nexec /usr/bin/python3 -I -B "{script.as_posix()}" evento "$@"\n'.encode()


def prepare(cfg):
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
    installed = config(CONFIG)
    if installed != cfg and cfg.get("nightly") is True and dict(installed, nightly=True) == cfg:
        # L'attivazione esplicita può cambiare solo la frequenza.
        save(CONFIG, cfg)
        installed = config(CONFIG)
    require(installed == cfg, "PROFILE_CHANGED")
    services.install_units(units(script) | ripresa.files(host.UNITS) |
                           {Path("/usr/local/sbin/ouf-copia"): launcher(script)})
    services.run("systemctl", "enable", ripresa.UNIT)
    require(services.run("systemctl", "is-enabled", ripresa.UNIT) == "enabled", "BOOT_CLEANUP")
    if cfg.get("nightly") is not True:
        services.run("systemctl", "disable", "--now", NAME+".timer", NAME+"-controllo.timer")
    services.enabled(NAME+"-riaccendi.path")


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
    doc = cold.manifest(folder, pin)
    return dict(folder=folder.name, pin=pin, revision=doc["revision"])


def acknowledge(run, pin, opening):
    require(run in list_runs(), "UNKNOWN_COPY")
    folder = ROOT/run
    doc = cold.manifest(folder, pin)
    require(re.fullmatch("[0-9a-f]{64}",opening) and sha(opening.encode()) == doc["openingSha256"],
            "OPENING_REQUIRED")
    # A re-download of a historical copy must never make the site look current.
    if ACK.exists():
        previous = read_json(ACK)
        if previous["folder"] >= run:
            return
    save(ACK, dict(folder=run, pin=pin, when=time.time(), captured=int(run)//1000000))


def integrity(record, now):
    runs = list_runs()
    require(runs, "NO_BACKUP")
    copies = {run:digest_file(ROOT/run/"manifest.json") for run in runs}
    if record:
        require(copies.get(record["folder"]) == record["pin"], "ACK_MISMATCH")
    path = ROOT/"integrita.json"
    previous = read_json(path) if path.exists() else {}
    if previous.get("copies") == copies and 0 <= now-previous["when"] < 86400:
        require(previous["ok"], "CIPHER_MISMATCH")
        return
    row = dict(copies=copies,when=now,ok=False)
    try:
        for run, pin in copies.items():
            cold.verify_archives(ROOT/run,pin)
        row["ok"] = True
    finally:
        save(path,row)


def monitor(expected=None):
    record = read_json(ACK) if ACK.exists() else {}
    now = time.time()
    integrity(record, now)
    require(not late(record.get("when"), now) and not late(record.get("captured"), now),
            "OFFHOST_OVERDUE")
    if expected and list(expected) != [record["folder"], record["pin"]]:
        print("Conferma diversa dalla copia attesa. Verificare cartella e PIN del prelievo sul PC.", file=sys.stderr)
        raise Held("ACK_MISMATCH")
    return record


FILES = {"manifest.json","host-files.age","docker-inventory.age"}


def discard_retired():
    for path in ROOT.glob(".ritirata-*"):
        require(re.fullmatch(r"\.ritirata-"+RUN,path.name), "RETENTION_UNKNOWN")
        private_dir(path)
        require(all(p.name in FILES and p.is_file() and not p.is_symlink() for p in path.iterdir()),
                "RETENTION_UNKNOWN")
        shutil.rmtree(path)
        sync_dir(ROOT)


def discard_partial():
    discard_retired()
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


def reconcile():
    """Solo sotto /srv esclusivo. Un RUNNING rimasto non ha più un proprietario."""
    path = ROOT/"tentativo.json"
    row = read_json(path) if path.exists() else {}
    state = row.get("state")
    if state == "PUBLISHING":
        name, pin = row["folder"], row["pin"]
        require(re.fullmatch(RUN,name) and re.fullmatch("[0-9a-f]{64}",pin), "PUBLICATION_BINDING")
        if os.path.lexists(ROOT/name):
            try:
                private_dir(ROOT/name)
                require(digest_file(ROOT/name/"manifest.json") == pin, "PUBLICATION_BINDING")
                cold.verify_archives(ROOT/name,pin)
            except (Held, FileNotFoundError, ValueError, KeyError, TypeError):
                save(path,dict(row,state="FAILED",failure="PUBLICATION_BINDING"))
                raise
            save(ROOT/"pubblicata.json",dict(folder=name,when=row["when"]))
            row = dict(row,state="OK",failure=None)
            save(path,row)
            return row
    if state in ("RUNNING","PUBLISHING"):
        row = dict(row,state="INTERRUPTED",failure="COPY_INTERRUPTED")
        save(path,row)
    return row


def resume_copy():
    private_dir(ROOT)
    row = reconcile()
    discard_partial()
    # Il riavvio di systemd perde un RestartSec in attesa. Nello stesso boot
    # lasciamo il rilancio al servizio per non scavalcare il suo ritardo.
    retry = row.get("state") == "INTERRUPTED" or (
        row.get("state") == "DEFERRED" and row.get("boot") != host.current_boot())
    if retry and 0 <= time.time()-row["since"] < NIGHT and config(CONFIG).get("nightly") is True:
        host.command("systemctl","--no-block","start",NAME+".service")


def waiting(exc):
    return (isinstance(exc,(TimeoutError,BlockingIOError,ConnectionError,http.client.IncompleteRead,
                            subprocess.TimeoutExpired,host.identity.OpenTransaction))
            or isinstance(exc,socket.gaierror) and exc.errno == socket.EAI_AGAIN
            or isinstance(exc,subprocess.CalledProcessError) and exc.returncode in (75, 255)
            or isinstance(exc, Held) and str(exc) == "NO_BACKUP")


def reason_code(exc):
    if isinstance(exc,host.identity.OpenTransaction):
        return "A2_LOCK_BUSY" if exc.residue == "executor-lock" else exc.code
    if isinstance(exc,(Held,SiteHeld,ModuleHeld,BlockingIOError)) and re.fullmatch("[A-Z0-9_]{1,96}",str(exc)):
        return str(exc)
    return type(exc).__name__


def save_site(*, timer=False):
    path = ROOT/"tentativo.json"
    previous = reconcile()
    start = time.time()
    # La morte del processo lascia una prova negativa finché una copia
    # verificata non viene pubblicata. Mai modificare la conferma del PC.
    since = previous["since"] if previous.get("state") == "DEFERRED" or (
        previous.get("state") == "INTERRUPTED" and start-previous["since"] < NIGHT) else start
    pending = dict(state="RUNNING", since=since, boot=host.current_boot(), pid=os.getpid(), failure=previous.get("failure"))
    save(path, pending)
    try:
        result = capture(timer=timer)
    except Exception as exc:
        if read_json(path)["state"] == "PUBLISHING":
            reconcile()
            raise
        if waiting(exc):
            reason = "ONTOPIA" if isinstance(exc,host.MirrorBusy) else (
                "MAINTENANCE" if isinstance(exc, (BlockingIOError,host.identity.OpenTransaction)) else "SERVICE")
            save(path, dict(pending, state="DEFERRED", reason=reason, cause=reason_code(exc)))
            print("Copia rinviata", reason, reason_code(exc), file=sys.stderr)
            raise
        save(path, dict(state="FAILED", since=start, failure=reason_code(exc)))
        raise
    save(path, dict(read_json(path), state="OK", failure=None))
    return result


def capture(*, timer=False):
    cfg = cipher(config(CONFIG))
    partial = discard_partial()
    previous = list_runs()
    size = sum(p.stat().st_size for p in (ROOT/previous[-1]).glob("*.age")) if previous else 0
    require(shutil.disk_usage(ROOT).free > cfg["minFreeMiB"]*MIB + size, "CAPTURE_FREE_SPACE")
    pin = host.backup(cfg, partial, timer=timer)
    publish(partial,cfg,pin=pin)
    return status()


def publish(partial, cfg, *, pin=None):
    name = f"{(partial/'manifest.json').stat().st_mtime_ns//1000:020d}"
    require(not os.path.lexists(ROOT/name), "RUN_COLLISION")
    when = time.time()
    path = ROOT/"tentativo.json"
    if path.exists():
        attempt = read_json(path)
        digest = digest_file(partial/"manifest.json")
        require(attempt["state"] == "RUNNING" and pin in (None,digest), "PUBLICATION_BINDING")
        save(path,dict(attempt,state="PUBLISHING",folder=name,pin=digest,when=when))
    partial.rename(ROOT/name)
    sync_dir(ROOT)
    save(ROOT/"pubblicata.json", dict(folder=name, when=when))
    if not ACK.exists():
        return
    record = read_json(ACK)
    protected = record["folder"]
    runs = list_runs()
    require(protected in runs and digest_file(ROOT/protected/"manifest.json") == record["pin"],
            "ACK_MISMATCH")
    for old in retire(runs, cfg["keep"], protected):
        path = ROOT/old
        private_dir(path)
        require({p.name for p in path.iterdir()} == FILES, "RETENTION_UNKNOWN")
        path.rename(ROOT/(".ritirata-"+old))
        sync_dir(ROOT)
        discard_retired()


def pc_expired(runs):
    # D-066. One per day and per previous month, plus the latest opened.
    daily, monthly = {}, {}
    for run in sorted(runs, reverse=True):
        day = datetime.fromtimestamp(int(run)//1000000,timezone.utc).date().isoformat()
        daily.setdefault(day,run)
        monthly.setdefault(day[:7],run)
    return sorted(set(runs) - set(list(daily.values())[:14]) - set(list(monthly.values())[:4]))


def durable_move(source, target):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        move.restype = wintypes.BOOL
        if not move(str(source), str(target), 0x8):  # MOVEFILE_WRITE_THROUGH, no overwrite
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        source.rename(target)
        sync_dir(target.parent)


def pc_archive(folder, dest, pin):
    # Only folders previously verified and marked by this command are eligible.
    stamp = "verificata.sha256"
    files = {"manifest.json",stamp,*(name+".age" for name in cold.FAMILIES)}
    for name in sorted(FILES):
        with (dest/name).open("r+b") as stream:
            os.fsync(stream.fileno())
    sync_dir(dest)
    sync_dir(folder)
    marker = dest/stamp
    if not os.path.lexists(marker):
        pending = dest/(stamp+".part")
        pending.unlink(missing_ok=True)
        with pending.open("x", encoding="ascii") as out:
            out.write(pin)
            out.flush()
            os.fsync(out.fileno())
        durable_move(pending,marker)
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


def verify_recipient(folder, identity, keygen):
    from scripts.a5 import consegna
    require(identity.is_file() and not identity.resolve().is_relative_to(folder.resolve()), "PRIVATE_IDENTITY")
    consegna.build(folder)
    key = read_json(folder/"servizi.json").get("backupRecipient")
    require(key and re.fullmatch(RECIPIENT, key), "PUBLIC_RECIPIENT")
    ssh = key.startswith("ssh-")
    command = ["ssh-keygen","-y","-f",str(identity)] if ssh else [keygen,"-y",str(identity)]
    public = subprocess.check_output(command, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     timeout=15).decode().strip()
    require(len(public.splitlines()) == 1 and
            (key.split()[:2] == public.split()[:2] if ssh else key == public), "RECIPIENT_MISMATCH")
    return "Destinatario del kit verificato"


def channel(peer, generation, action, *refs, opening=None, output=None):
    host.generation(generation)
    remote = dict(host=peer)
    command = ["sudo", "-n", "--", "/usr/bin/python3", "-I", "-B",
               f"/opt/{generation}-deploy/scripts/a5/ripristina.py", action]
    if action == "ultima":
        return json.loads(transfer.ssh(remote, *command))
    require(action in ("esporta","conferma"), "REMOTE_COPY")
    payload = json.dumps([*refs, opening] if opening is not None else refs).encode()
    transfer.execute(["ssh","-T",*transfer.OPTIONS,transfer.peer(remote),*command],
                     data=payload, output=output)


def remote_file(peer, generation, run, pin, path, name):
    require(name in FILES, "REMOTE_COPY")
    with path.open("xb") as stream:
        channel(peer, generation, "esporta", run, pin, name, output=stream)


def serve(action):
    request = sys.stdin.buffer.read(257)
    require(len(request) <= 256, "REMOTE_COPY")
    run, pin, value = json.loads(request)
    require(re.fullmatch(RUN, run) and re.fullmatch("[0-9a-f]{64}", pin), "REMOTE_COPY")
    if action == "conferma":
        return acknowledge(run, pin, value)
    require(action == "esporta" and value in FILES and run in list_runs(), "REMOTE_COPY")
    folder = ROOT/run
    cold.manifest(folder, pin)
    path = folder/value
    custody(path)
    with path.open("rb") as stream:
        shutil.copyfileobj(stream, sys.stdout.buffer, MIB)


def workstation(peer, generation, folder, identity, age):
    host.generation(generation)
    require(all(shutil.which(x) for x in (age, "ssh")), "PC_TOOLS")
    require(folder.is_dir() and not folder.is_symlink() and folder.resolve() != folder.resolve().parent
            and identity.is_file() and not identity.is_symlink()
            and not identity.resolve().is_relative_to(folder.resolve()), "DEDICATED_DESTINATION")
    if os.name == "posix":
        require(not identity.stat().st_mode & 0o077 and not folder.stat().st_mode & 0o077, "PRIVATE_IDENTITY")
    info = channel(peer, generation, "ultima")
    run, pin = info["folder"], info["pin"]
    require(re.fullmatch(RUN, run) and re.fullmatch("[0-9a-f]{64}", pin), "REMOTE_COPY")
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        path = Path(temp)
        remote_file(peer, generation, run, pin, path/"manifest.json", "manifest.json")
        doc = cold.manifest(path, pin)
        require("rescue" in doc and doc["rescue"]["revision"] == doc["revision"], "RESCUE_INVENTORY")
        require(shutil.disk_usage(path).free > sum(r["cipherBytes"] for r in doc["archives"].values()),
                "DESTINATION_SPACE")
        # Prova reale della chiave e del binario sul solo inventario cifrato.
        item = "docker-inventory"
        archive = path/(item+".age")
        row = doc["archives"][item]
        require(0 < row["plainBytes"] <= 16*MIB, "INVENTORY_SIZE")
        remote_file(peer, generation, run, pin, archive, archive.name)
        data = cold.open_inventory(path, doc, identity, age, off_host=True)
        require(data["generation"] == generation, "RESCUE_INVENTORY")
        host.inventory(data)
    return "Postazione, accesso e identità verificati. Resta da prelevare e aprire la copia completa."


def linux_timer(generation, args, folder):
    host.generation(generation)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = "ouf-prelievo-"+generation

    def quote(arg):
        require(arg.isprintable(), "PC_ARGUMENT")
        return '"'+arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")+'"'

    command = " ".join(map(quote, [sys.executable, *args]))
    service = ("[Unit]\nDescription=Prelievo OUF\n[Service]\nType=oneshot\nUMask=0077\n"
               "Restart=on-failure\nRestartSec=1h\nRestartPreventExitStatus=2\nExecStart="+command+"\n")
    timer = ("[Unit]\nDescription=Prelievo giornaliero OUF\n[Timer]\nOnCalendar=*-*-* 07:30:00\n"
             "Persistent=true\n[Install]\nWantedBy=timers.target\n")
    for suffix, content in ((".service", service), (".timer", timer)):
        path = folder/(name+suffix)
        if not os.path.lexists(path):
            with tempfile.NamedTemporaryFile(dir=folder, delete=False) as out:
                out.write(content.encode())
                out.flush()
                os.fsync(out.fileno())
            try:
                os.link(out.name, path)
                sync_dir(folder)
            finally:
                Path(out.name).unlink()
        require(not path.is_symlink() and path.read_bytes() == content.encode(), "PC_TIMER_CONFLICT")
    for action in (["daemon-reload"], ["enable", "--now", name+".timer"]):
        subprocess.run(["systemctl", "--user", "--no-ask-password", *action], stdin=subprocess.DEVNULL,
                       timeout=30, check=True, capture_output=True)
    return "Prelievo programmato alle 07:30"


def schedule_pc(peer, generation, folder, identity, age):
    import csv
    require(sys.platform in ("win32", "linux"), "PC_SCHEDULER")
    host.generation(generation)
    transfer.peer(dict(host=peer))
    binary = shutil.which(age)
    require(binary and shutil.which("ssh") and identity.is_file(), "PC_TOOLS")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = folder.resolve(strict=True)
    require(destination.parent != destination and not identity.resolve().is_relative_to(destination),
            "DEDICATED_DESTINATION")
    args = ["-I", "-B", str(SCRIPT), "preleva", peer, generation, "--ultima",
            str(destination), str(identity.resolve()), "--age", str(Path(binary).resolve())]
    if sys.platform == "linux":
        config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config")
        require(config.is_absolute(), "PC_SCHEDULER")
        return linux_timer(generation, args, config/"systemd/user")
    account = subprocess.check_output(["whoami.exe","/user","/fo","csv","/nh"], timeout=10)
    _, sid = next(csv.reader([account.decode("ascii", errors="replace").strip()]))
    require(re.fullmatch("S-1-[0-9-]+", sid), "PC_USER")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)/"prelievo.xml"
        path.write_bytes(pc_task(args, sid))
        subprocess.run(["schtasks.exe", "/Create", "/TN", "OUF-prelievo-"+generation, "/XML", str(path)],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)
    return "Prelievo programmato alle 07:30"


def fetch(peer, generation, folder, identity, age, *, expected):
    info = channel(peer, generation, "ultima")
    run, pin = info["folder"], info["pin"]
    require(re.fullmatch(RUN,run) and re.fullmatch("[0-9a-f]{64}",pin), "REMOTE_COPY")
    require(expected is None or expected == (run,pin), "MANIFEST_PIN")
    published = folder/run
    dest = published if os.path.lexists(published) else folder/(".prelievo-"+run)
    require(folder.is_dir() and not dest.is_symlink() and not getattr(dest,"is_junction",lambda:False)(),
            "DESTINATION")
    dest.mkdir(mode=0o700, exist_ok=True)
    def get(name, digest):
        path = dest/name
        part = dest/(name+".part")
        require(not path.is_symlink() and not part.is_symlink(), "DESTINATION")
        if not path.exists():
            part.unlink(missing_ok=True)
            remote_file(peer, generation, run, pin, part, name)
            require(digest_file(part) == digest, "TRANSFER_MISMATCH")
            with part.open("r+b") as out:
                os.fsync(out.fileno())
            durable_move(part,path)
        require(digest_file(path) == digest, "TRANSFER_MISMATCH")
    get("manifest.json",pin)
    doc = cold.manifest(dest,pin)
    need = sum(r["cipherBytes"] for k,r in doc["archives"].items() if not (dest/(k+".age")).exists())
    require(shutil.disk_usage(folder).free > need, "DESTINATION_SPACE")
    for name, row in doc["archives"].items():
        get(name+".age",row["cipherSha256"])
    with cold.opened(dest,pin,identity,age,off_host=True) as (data, _):
        require(data["generation"] == generation, "RESCUE_INVENTORY")
        host.inventory(data)
    if dest != published:
        sync_dir(dest)
        durable_move(dest,published)
    pc_archive(folder,published,pin)
    require(re.fullmatch("[0-9a-f]{64}",data["opening"]), "OPENING_REQUIRED")
    channel(peer, generation, "conferma", run, pin, opening=data["opening"])
    return info


@contextmanager
def locked(*, wait=False, manual_copy=False):
    import fcntl
    require(os.geteuid() == 0, "ROOT_REQUIRED")
    os.umask(0o077)
    fd = os.open("/srv", os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        flags = fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB)
        host.identity.reserve(lambda: fcntl.flock(fd, flags), wait=manual_copy)
        yield
    finally:
        os.close(fd)


def private_identity(path):
    custody(path)
    require(not path.stat().st_mode & 0o077, "PRIVATE_IDENTITY")


def restore_inputs(a):
    custody(SCRIPT)
    private_identity(a.identity)
    binary = Path(shutil.which(a.age) or a.age).resolve(strict=True)
    custody(binary)
    return binary


def before_event(requested):
    if requested:
        # Le unità già installate eseguono direttamente "salva", senza passare da evento.
        result = run(["salva"], manual_copy=True)
        require(isinstance(result, dict) and {"pin", "folder", "revision"} <= result.keys(), "NO_BACKUP")
        print(json.dumps(result), flush=True)
        return
    try:
        from tools.site_health import site
        now = time.time()
        row = site.copies(dict(directory=str(ROOT), nightly=False), now)
        if not row.level and not late(int(site.runs(ROOT)[-1])/1000000, now):
            print(row.cause, file=sys.stderr)
        else:
            raise ValueError
    except (OSError, ValueError, IndexError, KeyError, TypeError, OverflowError, AttributeError):
        print("Nessuna copia recente verificabile nelle ultime 48 ore.", file=sys.stderr)
    print("Per fare prima una copia aggiungere --con-copia.", file=sys.stderr)


def run(argv, *, manual_copy=False):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action",required=True)
    event = subs.add_parser("evento", allow_abbrev=False)
    event.add_argument("azione", choices=("salva", "prima", "riavvia", "spegni", "programma"), nargs="?", default="salva")
    event.add_argument("--con-copia", action="store_true")
    subs.add_parser("controlla").add_argument("--attesa", nargs=2, metavar=("CARTELLA","PIN"))
    for name in ("salva","ultima","riaccendi","scarta"):
        subs.add_parser(name)
    check = subs.add_parser("verifica-prelievo")
    check.add_argument("folder", type=Path)
    check.add_argument("identity", type=Path)
    check.add_argument("--age-keygen", default="age-keygen")
    subs.add_parser("programma").add_argument("profilo", type=Path)
    subs.add_parser("conferma")
    subs.add_parser("esporta")
    pc = ("preleva", "programma-prelievo", "controlla-postazione")
    for name in ("ripristina", "verifica", "controlla-destinazione", *pc):
        sub = subs.add_parser(name)
        if name in pc:
            sub.add_argument("peer")
            sub.add_argument("generation")
        if name == "preleva":
            mode = sub.add_mutually_exclusive_group(required=True)
            mode.add_argument("--attesa", nargs=2, metavar=("CARTELLA","PIN"))
            mode.add_argument("--ultima", action="store_true")
        sub.add_argument("folder", type=Path)
        sub.add_argument("identity", type=Path)
        if name not in pc:
            sub.add_argument("pin")
        sub.add_argument("--age", default="age")
    a = parser.parse_args(argv)
    if a.action == "evento":
        requested = a.con_copia or a.azione == "salva"
        if (requested or a.azione == "programma") and not CONFIG.is_file():
            print("Configurare prima backupRecipient nella consegna.", file=sys.stderr)
            raise Held("PUBLIC_RECIPIENT")
        if a.azione == "programma":
            if a.con_copia:
                event.error("usare programma senza --con-copia")
            with locked():
                schedule(config(CONFIG))
            print("Copia notturna e controllo orario programmati.")
            return
        before_event(requested)
        if a.azione in ("riavvia", "spegni"):
            subprocess.run(["/usr/bin/systemctl", "--no-ask-password",
                            "reboot" if a.azione == "riavvia" else "poweroff"], check=True)
        return
    if a.action == "verifica-prelievo":
        return verify_recipient(a.folder,a.identity,a.age_keygen)
    if a.action == "controlla-postazione":
        return workstation(a.peer, a.generation, a.folder, a.identity, a.age)
    if a.action == "programma-prelievo":
        return schedule_pc(a.peer,a.generation,a.folder,a.identity,a.age)
    if a.action == "preleva":
        return fetch(a.peer,a.generation,a.folder,a.identity,a.age,expected=tuple(a.attesa) if a.attesa else None)
    if a.action == "verifica":
        with cold.opened(a.folder,a.pin,a.identity,a.age) as (data, _):
            host.inventory(data)
            return "OK"
    if a.action == "controlla":
        with locked():
            private_dir(ROOT)
            return monitor(a.attesa)
    with locked(wait=a.action == "riaccendi", manual_copy=manual_copy):
        if a.action == "controlla-destinazione":
            binary = restore_inputs(a)
            require(not os.path.lexists(ROOT), "EXISTING_BACKUP_CONFIG")
            with cold.opened(a.folder, a.pin, a.identity, binary, off_host=True) as (data, tar):
                host.preflight(data, tar)
            return "OK"
        if a.action == "ripristina":
            if host.cleanup_finished(a.pin):
                if host.RESUME.exists():
                    marker = read_json(host.RESUME)
                    require(marker["phase"] == "RESTORE" and marker["pin"] == a.pin, "OTHER_RESTORE")
                    ripresa.transition(host.RESUME, "IDLE")
                return "OK"
            if not a.identity.exists() or not all((a.folder/name).is_file() for name in FILES):
                print("ATTESA supporto protetto assente. Rimontarlo nello stesso percorso.",file=sys.stderr)
                raise TimeoutError
            binary = restore_inputs(a)
            if not host.JOURNAL.exists():
                require(not os.path.lexists(ROOT), "EXISTING_BACKUP_CONFIG")
            with cold.opened(a.folder,a.pin,a.identity,binary,off_host=True) as (data,tar):
                def arm():
                    ripresa.arm("RESTORE", a.folder, a.pin, data["revision"], code=str(REPO),
                                identity=str(a.identity.resolve()), age=str(binary))
                host.restore(data,tar,a.pin,restore_profile,arm=arm)
            ripresa.transition(host.RESUME, "IDLE")
            return "OK"
        if a.action == "riaccendi":
            host.resume()
            return resume_copy()
        if a.action == "programma":
            return schedule(config(a.profilo))
        private_dir(ROOT)
        if a.action == "scarta":
            require(not host.RESUME.exists(), "RESUME_SITE_FIRST")
            return resume_copy()
        if a.action == "salva":
            if host.RESUME.exists():
                host.resume()
                if reconcile().get("state") != "INTERRUPTED":
                    return "Ripresa completata, copia rinviata"
            return save_site(timer=not manual_copy)
        if a.action == "ultima":
            return status()
        return serve(a.action)


def main(argv):
    try:
        result = run(argv)
        if argv[0] not in ("esporta", "evento"):
            print(json.dumps(result or "OK"))
        return 0
    except host.IncompleteCoverage as exc:
        print("ATTESA copertura incompleta. Ripresa automatica delle unità", *exc.units, file=sys.stderr)
        return 75
    except host.MirrorBusy:
        print("Fase copia · controllo aggiornamento OntoPiA · azione attendere il prossimo ciclo.", file=sys.stderr)
        return 76
    except Exception as exc:
        if isinstance(exc, Held) and str(exc) in ("ROOT_CUSTODY_REQUIRED","PRIVATE_IDENTITY"):
            print("Custodia non verificata. Controllare proprietà root, permessi e collegamenti del percorso.",
                  file=sys.stderr)
        if isinstance(exc, Held) and str(exc) in ("IAM_INVENTORY","IAM_MATERIAL_CHANGED"):
            print("Materiale IAM discordante. Confrontare percorsi e impronte con il manifesto verificato.",
                  file=sys.stderr)
        wait = waiting(exc)
        phase = argv[0] if argv and argv[0] in (
            "evento", "salva", "preleva", "programma-prelievo", "verifica", "ripristina", "controlla",
            "controlla-postazione", "controlla-destinazione", "verifica-prelievo", "riaccendi",
            "esporta", "conferma", "programma", "ultima", "scarta") else "soccorso"
        print("ATTESA" if wait else "STOP", diagnostics.stop(phase, exc, wait=wait,
              check=reason_code(exc) if isinstance(exc, (Held, SiteHeld, ModuleHeld)) else None), file=sys.stderr)
        return 75 if wait else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
