"""Un solo promemoria di boot. I passi restano nei giornali A5 e cold.Journal.

Il file viene installato anche prima di Git e delle dipendenze del kit.
Il ramo __main__ deve poter attendere il supporto con la sola libreria standard.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

MARKER = Path("/var/lib/ouf-riaccensione.json")
PROGRAM = MARKER.with_name("ouf-salvataggio-ripresa.py")
UNIT = "ouf-salvataggio-ripresa.service"
MACHINE = Path("/etc/machine-id")
ISSUE = Path("/etc/issue.d/90-ouf-ripristino.issue")
NOTICE = Path("/etc/motd.d/90-ouf-ripristino")

# IDLE è l'assenza del promemoria. L'attesa non consuma il passo.
NEXT = {
    "IDLE": {"INSTALL", "RESTORE", "COPY"},
    "INSTALL": {"IDLE"},
    "RESTORE": {"IDLE"},
    "COPY": {"WAKE", "IDLE"},  # IDLE diretto solo con riaccensione già riuscita
    "WAKE": {"WAKE", "IDLE"},
}


def transition(path, phase, **fields):
    from tools.platform_restart.profile import save, sync_dir, require
    old = {}
    if os.path.lexists(path):
        require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "RESUME_MARKER")
        old = json.loads(path.read_bytes())
        if isinstance(old, list):  # promemoria della versione precedente
            old = dict(phase="COPY", enabled=old)
    source = old.get("phase", "IDLE")
    if phase == source and phase in ("INSTALL", "RESTORE"):
        require(old == dict(phase=phase, **fields), "RESUME_BINDING_CHANGED")
        return
    # Se il disco pieno ha impedito di registrare WAKE, dopo il successo
    # basta eliminare il promemoria COPY. Non serve altra allocazione.
    if source == "COPY" and phase == "IDLE":
        require(fields.get("woken") is True, "WAKE_REQUIRED")
    require(phase in NEXT[source], "RESUME_CONFLICT")
    if phase == "IDLE":
        path.unlink()
        sync_dir(path.parent)
    else:
        save(path, dict(old, phase=phase, **fields))


def unit():
    return (f"[Unit]\nAfter=ouf-platform-start.service network-online.target docker.service\n"
            "Before=ouf-salvataggio.service ouf-salvataggio-controllo.service\n"
            f"StartLimitIntervalSec=0\nConditionPathExists=|{MARKER}\n"
            "ConditionPathExists=|/var/backups/ouf-a5/.in-corso\n"
            "ConditionPathExists=|/var/backups/ouf-a5/tentativo.json\n"
            "ConditionPathExistsGlob=|/var/backups/ouf-a5/.ritirata-*\n"
            "[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=infinity\n"
            f"ExecStart=/usr/bin/python3 -I -B {PROGRAM}\n"
            "Restart=on-failure\nRestartSec=60s\n[Install]\nWantedBy=multi-user.target\n").encode()


def files(units):
    return {units/UNIT: unit(), PROGRAM: Path(__file__).read_bytes()}


def arm(phase, folder, pin, revision, **extra):
    from scripts.a5 import services
    from tools.platform_restart.profile import sync_dir, require
    record = dict(folder=str(folder.resolve(strict=True)), pin=pin, revision=revision,
                  machine=digest(MACHINE), **extra)
    if phase == "INSTALL":
        delivery_custody(folder)
    if os.path.lexists(MARKER):
        trusted(MARKER)
        transition(MARKER, phase, **record)
        return
    services.install_units(files(services.UNITS))
    services.run("systemctl", "enable", UNIT)
    require(services.run("systemctl", "is-enabled", UNIT) == "enabled", "RESUME_DISABLED")
    sync_dir(services.UNITS/"multi-user.target.wants")
    transition(MARKER, phase, **record)
    # Il primo processo possiede /srv. Se muore o restituisce attesa,
    # systemd prosegue anche senza attendere la prossima accensione.
    services.run("systemctl", "--no-block", "start", UNIT)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def trusted(path):
    for entry in (path, *path.parents):
        st = entry.lstat()
        if st.st_uid or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            raise ValueError("RESUME_CUSTODY")


CUSTODY_COPY = (
    'umask 077 && CONSEGNA=$(mktemp -d /root/consegna.XXXXXXXX) && '
    'cp -R --no-preserve=mode,ownership -- . "$CONSEGNA" && cd "$CONSEGNA" && pwd'
)
CUSTODY_ACTION = (
    "custodia non valida. Prima del primo avvio, da root nella cartella originale senza link, "
    "creare una copia privata e ricontrollare le impronte. Eseguire\n" + CUSTODY_COPY +
    "\nIn ripresa ripristinare la copia verificata nello stesso percorso"
)


def delivery_custody(folder):
    """Solo prima di armare INSTALL, sotto il blocco di /srv."""
    trusted(folder.parent)
    paths = (folder/"SHA256SUMS", folder/"installa.sh")
    try:
        for path in paths:
            trusted(path)
        return
    except ValueError:
        if (os.path.lexists(MARKER) or os.geteuid() != 0
                or folder.parent.lstat().st_mode & 0o077):
            raise

    # Aprire e controllare tutti gli inode prima di cambiare il primo.
    # Non seguire link né cambiare permessi a un file con altri nomi.
    with contextlib.ExitStack() as stack:
        opened = {}
        for path in (folder, *paths):
            st = path.lstat()
            directory = path == folder
            if directory and not stat.S_ISDIR(st.st_mode):
                raise ValueError("RESUME_CUSTODY")
            if not directory and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
                raise ValueError("RESUME_CUSTODY")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(path, flags | (os.O_DIRECTORY if directory else 0))
            stack.callback(os.close, fd)
            if not os.path.samestat(st, os.fstat(fd)):
                raise ValueError("RESUME_CUSTODY")
            opened[path] = fd
        for path, fd in opened.items():
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600 if path == folder/"SHA256SUMS" else 0o700)
    for path in paths:
        trusted(path)


def dispatch(row):
    if isinstance(row,list):
        row = dict(phase="COPY",enabled=row)
    phase = row["phase"]
    if phase in ("IDLE", "COPY", "WAKE"):
        gen = row.get("generation")
        if not gen:
            config = Path("/var/backups/ouf-a5/profilo.json")
            trusted(config)
            gen = json.loads(config.read_bytes())["generation"]
        if not re.fullmatch("[a-z][a-z0-9-]{0,40}", gen):
            raise ValueError("GENERATION")
        script = Path("/opt")/(gen+"-deploy")/"scripts/a5/ripristina.py"
        trusted(script)
        action = "scarta" if phase == "IDLE" else "riaccendi"
        return subprocess.call([sys.executable, "-I", "-B", script, action])
    if digest(MACHINE) != row["machine"]:
        raise ValueError("RESUME_MACHINE")
    folder = Path(row["folder"])
    if phase == "INSTALL":
        sums = folder/"SHA256SUMS"
        trusted(sums)
        trusted(folder/"installa.sh")
        if digest(sums) != row["pin"] or digest(folder/"installa.sh") != row["launcher"]:
            raise ValueError("RESUME_KIT")
        return subprocess.call(["/bin/sh", "installa.sh"], cwd=folder)
    if phase != "RESTORE":
        raise ValueError("RESUME_PHASE")
    code = Path(row["code"])
    script = code/"scripts/a5/ripristina.py"
    trusted(script)
    git = ["/usr/bin/git", "--no-optional-locks", "-C", code]
    def read(*args):
        return subprocess.check_output([*git,*args], stderr=subprocess.DEVNULL, timeout=60,
            env=dict(PATH="/usr/bin:/bin", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
                     GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull))
    if (read("rev-parse", "HEAD").decode().strip() != row["revision"]
            or read("status","--porcelain","--","scripts","tools","contracts")):
        raise ValueError("RESUME_REVISION")
    return subprocess.call([sys.executable, "-I", "-B", script, "ripristina",
                            folder, row["identity"], row["pin"], "--age", row["age"]])


def boot():
    import fcntl
    # Rileggere dopo il proprietario corrente. Il figlio riprende lo stesso
    # blocco all'ingresso e riconfronta l'intera richiesta.
    fd = os.open("/srv", os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if os.path.lexists(MARKER):
            trusted(MARKER)
            row = json.loads(MARKER.read_bytes())
        else:
            folder = Path("/var/backups/ouf-a5")
            if not (folder/".in-corso").exists() and not any(folder.glob(".ritirata-*")) and not (
                    folder/"tentativo.json").exists():
                return 0
            row = dict(phase="IDLE")
    finally:
        os.close(fd)
    return dispatch(row)


if __name__ == "__main__":
    try:
        sys.exit(boot())
    except FileNotFoundError:
        print("ATTESA supporto protetto assente. Rimontarlo nello stesso percorso. Ripresa automatica.",
              file=sys.stderr)
        sys.exit(75)
    except Exception as exc:
        if exc.args == ("RESUME_CUSTODY",):
            print("RESUME_CUSTODY —", CUSTODY_ACTION, file=sys.stderr)
        else:
            print("Ripresa sospesa", type(exc).__name__, file=sys.stderr)
        sys.exit(2)
