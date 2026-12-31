"""Disciplina Linux LP64 usata da M8. Le letture non regolano l'orologio."""
import ctypes
from dataclasses import dataclass
from pathlib import Path
import stat
import subprocess
import sys
import time

MAX_ERROR_MS = 1000
POLL_SECONDS = 512
LOST = 2
WAIT = "Attesa sincronizzazione orologio"
UNIT = "systemd-timesyncd.service"
DROPIN = Path("/etc/systemd/timesyncd.conf.d/90-ouf.conf")
CONFIG = f"# OUF M8\n[Time]\nPollIntervalMaxSec={POLL_SECONDS}\n".encode()


def growth_us(seconds):
    return 500 * seconds * (1 + LOST)


def plan():
    return (f"Orologio M8, limite {MAX_ERROR_MS} ms. Se {UNIT} è attivo, installare "
            f"{DROPIN} con PollIntervalMaxSec={POLL_SECONDS} e riavviare il servizio se necessario. "
            f"Crescita in tre intervalli {growth_us(POLL_SECONDS)//1000} ms. "
            "Con altri servizi verificare solo l'orologio del kernel.")


class Timex(ctypes.Structure):
    # struct timex LP64, modes=0. Riservare anche la coda scritta dal kernel.
    _fields_ = [("modes", ctypes.c_uint), ("offset", ctypes.c_int64), ("freq", ctypes.c_int64),
                ("maxerror", ctypes.c_int64), ("esterror", ctypes.c_int64),
                ("status", ctypes.c_int), ("rest", ctypes.c_int*41)]


@dataclass(frozen=True)
class Sample:
    synced: bool
    error_us: int

    @property
    def ready(self):
        return self.synced and 0 <= self.error_us <= MAX_ERROR_MS*1000


def read_kernel(query):
    data = Timex()
    state = query(ctypes.byref(data))
    return Sample(0 <= state < 5 and not data.status & 0xc0, data.maxerror)


def kernel():
    if sys.platform == "linux" and ctypes.sizeof(ctypes.c_void_p) == 8:
        try:
            return read_kernel(ctypes.CDLL(None).adjtimex)
        except (AttributeError, OSError):
            pass
    return Sample(False, -1)


def require_ready():
    if not kernel().ready:
        raise TimeoutError(WAIT)


def host_time():
    """Una sola lettura per connessione del banco. Nessun input dalla macchina."""
    return time.time_ns().to_bytes(8, "big") if kernel().ready else b""


def read(*args):
    try:
        return subprocess.check_output(args, timeout=5, stderr=subprocess.DEVNULL, text=True).strip()
    except (OSError, subprocess.SubprocessError):
        raise TimeoutError("Attesa verifica servizio orologio") from None


def active():
    state = read("systemctl", "show", UNIT, "-p", "ActiveState", "--value")
    if state not in ("active", "inactive", "failed"):
        raise TimeoutError("Attesa verifica servizio orologio")
    return state == "active"


def poll_seconds():
    # Valore applicato dal demone, incluse le precedenze dei drop-in e i riavvii.
    value = read("busctl", "--system", "--auto-start=no", "get-property",
                 "org.freedesktop.timesync1", "/org/freedesktop/timesync1",
                 "org.freedesktop.timesync1.Manager", "PollIntervalMaxUSec")
    kind, _, usec = value.partition(" ")
    if kind != "t" or not usec.isdecimal() or not 0 < int(usec) < 2**64:
        raise TimeoutError("Attesa verifica servizio orologio")
    return (int(usec)+999999)//1000000


def protected(info):
    return info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o644


def installed():
    try:
        info = DROPIN.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and protected(info)
                and info.st_size == len(CONFIG)
                and DROPIN.read_bytes() == CONFIG)
    except FileNotFoundError:
        return False


@dataclass(frozen=True)
class Observation:
    sample: Sample
    seconds: int | None
    configured: bool | None

    @property
    def summary(self):
        error = self.sample.error_us
        limit = MAX_ERROR_MS*1000
        text = f"maxerror {error} µs, limite M8 {MAX_ERROR_MS} ms, margine attuale {limit-error} µs"
        if not self.sample.synced:
            # Con STA_UNSYNC il valore è una sentinella, non una misura.
            text = f"maxerror non disponibile, limite M8 {MAX_ERROR_MS} ms"
        if not self.sample.ready:
            text = WAIT + " · " + text
        if self.configured is None:
            return text + " · attesa verifica servizio orologio"
        if self.seconds is None:
            return text + " · timesyncd inattivo, intervallo non verificato"
        margin = limit-growth_us(self.seconds)
        return (text + f" · intervallo massimo {self.seconds} s, margine dopo due risposte perse {margin} µs"
                + ("" if self.configured else " · verificare configurazione OUF"))


def observe():
    sample = kernel()
    try:
        if not active():
            return Observation(sample, None, True)
        seconds = poll_seconds()
    except TimeoutError:
        return Observation(sample, None, None)
    return Observation(sample, seconds, installed() and seconds <= POLL_SECONDS
                       and growth_us(seconds) < MAX_ERROR_MS*1000)
