"""Narrow diagnostic channel between the disposable PostgreSQL proof and prepara."""
import re
import subprocess
import traceback


class NotReady(RuntimeError):
    """The disposable instance has not finished starting. Carries the last fixed code, if any."""

    def __init__(self, code=""):
        self.code = code if re.fullmatch("[A-Z0-9_]{1,60}", str(code)) else ""
        super().__init__(self.code)


class Unexpected(RuntimeError):
    """The instance answered with another fixed code of its own state machine."""

    def __init__(self, result):
        code = str(result.get("reason") or result.get("status"))
        self.code = code if re.fullmatch("[A-Z0-9_]{1,60}", code) else "CODE_UNKNOWN"
        super().__init__(self.code)


CLASSES = ("AssertionError", "ValueError", "CalledProcessError", "ConnectionRefusedError",
           "FileNotFoundError", "PermissionError", "TimeoutExpired", "TimeoutError",
           "RuntimeError", "KeyError", "TypeError", "Held", "Retry", "NotReady", "Unexpected", "Exception")
RECORD = re.compile(
    r"PostgreSQL (postgres|onboarding|udp|ingestion|semantic|mcp)"
    r"(?: V[0-9]{1,6}(?:\.[0-9]{1,6})*)? (?:SQL|Python) [0-9]{1,8} "
    r"(?:" + "|".join(CLASSES) + r") SQLSTATE (?:[0-9A-Z]{5}|-)(?: [A-Z0-9_]{1,60})? (?:STOP|RETRY)")
PSQL = re.compile(r"^(?:psql:<stdin>:([0-9]{1,8}):[ \t]*|psql: error: connection .* failed: )?"
                  r"(?:ERROR|FATAL|PANIC):[ \t]+(?:([0-9A-Z]{5}):)?", re.M)


def mcp_version(stderr, transaction, scripts):
    """Resolve a psql line in a full or interrupted transaction without rewriting any SQL."""
    match = PSQL.search(stderr.decode("utf-8", "replace"))
    if not match or not match[1]:
        return None
    line = int(match[1])
    offset = 0
    for version, script in enumerate(scripts, 1):
        body = script.encode()
        start = transaction.find(body, offset)
        if start < 0:
            break
        first = 1 + transaction.count(b"\n", 0, start)
        if first <= line <= first + body.rstrip(b"\n").count(b"\n"):
            return version
        offset = start + len(body)
    return None


def diagnostic(module, exc):
    # Never transport an exception message, command, SQL text or stderr.
    kind = type(exc).__name__
    if kind not in CLASSES:
        kind = "Exception"
    line = 0
    for frame, number in traceback.walk_tb(exc.__traceback__):
        if frame.f_code.co_filename.endswith("test_postgres_generation.py"):
            line = number
    location = f"Python {line}"
    version = getattr(exc, "migration_version", None)
    retry = isinstance(exc, (ConnectionRefusedError, NotReady))
    state = "-"
    if isinstance(exc, subprocess.CalledProcessError):
        error = (exc.stderr or b"").decode("utf-8", "replace")
        # psql -v VERBOSITY=verbose -f - reports the end of the failing statement.
        match = PSQL.search(error)
        if match:
            if match[1]:
                location = "SQL " + match[1]
            state = match[2] or "-"
            message = error[match.end():].split("\n", 1)[0].strip()
            retry = state == "-" and message == "the database system is starting up"
        else:
            retry = bool(re.search(r"(?im)^(?:psql: error: connection .* failed: |"
                                   r".*dial unix /var/run/docker\.sock: connect: )connection refused\s*$"
                                   r"|^Cannot connect to the Docker daemon at unix:///var/run/docker\.sock\."
                                   r" Is the docker daemon running\?\s*$", error))
    if state in ("57P03", "08001", "08006"):
        retry = True
    script = f" V{version}" if version is not None else ""
    action = "RETRY" if retry else "STOP"
    code = " " + exc.code if isinstance(exc, (Unexpected, NotReady)) and exc.code else ""
    record = f"PostgreSQL {module}{script} {location} {kind} SQLSTATE {state}{code} {action}"
    return record if RECORD.fullmatch(record) else "PostgreSQL postgres Python 0 Exception SQLSTATE - STOP"


def failure(stderr):
    records = [line for line in stderr.decode("ascii", "replace").splitlines() if RECORD.fullmatch(line)]
    if len(records) != 1:
        return ValueError("Prova PostgreSQL fallita senza diagnostica valida")
    record, = records
    return TimeoutError(record) if record.endswith(" RETRY") else ValueError(record)
