"""One HTTP deadline per collection, outside both staging and the offline kit."""
from email.utils import parsedate_to_datetime
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def state():
    return Path(os.environ.get("OUF_GITHUB_DEADLINE", "/lab/github.deadline"))


def deadline(path):
    try:
        raw = path.read_text("ascii")
    except FileNotFoundError:
        return 0
    return float(raw or 0)


def wait(path=None, end=None):
    path = path or state()
    due = deadline(path)
    if end is not None and (due >= end or time.time() >= end):
        print("Tempo di raccolta insufficiente per ripartire, scadenza Unix", due, flush=True)
        return False
    if due:
        while (remaining := due - time.time()) > 0:
            time.sleep(min(remaining, 3600))
        path.write_text("", "ascii")
    return end is None or time.time() < end


def resume(attempt, path, end=None):
    """Single writer per collection. A 75 always returns to waiting."""
    delay = 30
    while wait(path, end):
        try:
            status = attempt()
        except subprocess.TimeoutExpired:
            status = 75
        if status != 75:
            return status
        now = time.time()
        due = deadline(path)
        if due <= now:
            due = now + delay
            path.write_text(str(due), "ascii")
        print("Raccolta in attesa, ripresa automatica da Unix", due, flush=True)
        delay = 120
    return 75


def retry(status, headers, read_message=None):
    """Consult the body only for a 403 with ambiguous headers."""
    if status not in (403, 408, 429) and not 500 <= status < 600:
        return False
    value = headers.get("Retry-After")
    if value:
        value = value.strip()
        now = time.time()
        try:
            if re.fullmatch("[0-9]+", value):
                due = now + int(value)
            else:
                date = parsedate_to_datetime(value)
                if date.tzinfo is None:
                    raise ValueError
                due = date.timestamp()
        except (ValueError, TypeError, OverflowError, OSError):
            pass
        else:
            if due > now:
                state().write_text(str(due), "ascii")
                print("HTTP", status, "attesa fino a Unix", due, flush=True)
            return True
    if status == 403 and headers.get("X-RateLimit-Remaining") != "0":
        message = read_message().lower() if read_message else ""
        if "rate limit" not in message and "abuse detection" not in message:
            print("HTTP 403: accesso negato, verificare i permessi di lettura", flush=True)
            return False
    return True


if __name__ == "__main__":
    # Both connected kit commands share one absolute budget and one file.
    end = int(sys.argv[1])
    os.environ["OUF_GITHUB_DEADLINE"] = sys.argv[2]
    sys.exit(resume(lambda: subprocess.run(sys.argv[3:], timeout=end-time.time()).returncode,
                    state(), end))
