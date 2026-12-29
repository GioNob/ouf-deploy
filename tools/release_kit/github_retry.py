"""One HTTP deadline per collection, outside both staging and the offline kit."""
from email.utils import parsedate_to_datetime
import os
from pathlib import Path
import re
import time


def state():
    return Path(os.environ.get("OUF_GITHUB_DEADLINE", "/lab/github.deadline"))


def wait(path=None):
    path = path or state()
    try:
        raw = path.read_text("ascii")
    except FileNotFoundError:
        return
    if raw:
        deadline = float(raw)
        while (remaining := deadline - time.time()) > 0:
            time.sleep(min(remaining, 3600))
        path.write_text("", "ascii")


def retry(status, headers, message=""):
    """Return whether to retry. Never log response text or signed URLs."""
    value = headers.get("Retry-After")
    if status == 403:
        if (value is None and headers.get("X-RateLimit-Remaining") != "0"
                and "rate limit" not in message.lower() and "abuse detection" not in message.lower()):
            print("HTTP 403: accesso negato, verificare i permessi di lettura", flush=True)
            return False
    elif status not in (408, 429) and not 500 <= status < 600:
        return False
    if value:
        value = value.strip()
        now = time.time()
        try:
            if re.fullmatch("[0-9]+", value):
                deadline = now + int(value)
            else:
                date = parsedate_to_datetime(value)
                if date.tzinfo is None:
                    return True
                deadline = date.timestamp()
        except (ValueError, TypeError, OverflowError, OSError):
            return True
        if deadline > now:
            state().write_text(str(deadline), "ascii")
            print("HTTP", status, "attesa fino a Unix", deadline, flush=True)
    return True
