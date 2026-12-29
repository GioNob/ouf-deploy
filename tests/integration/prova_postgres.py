"""Narrow diagnostic channel between the disposable PostgreSQL proof and prepara."""
import re
import subprocess
import traceback

from scripts.a5 import diagnostics
from tools.module_release import contract, generation


class NotReady(RuntimeError):
    """The disposable instance has not finished starting. Carries the last fixed code, if any."""

    def __init__(self, code=""):
        self.code = diagnostics.code(code)
        super().__init__(self.code)


class Unexpected(RuntimeError):
    """The instance answered with another fixed code of its own state machine."""

    def __init__(self, result):
        self.code = diagnostics.code(result.get("reason") or result.get("status")) or "CODE_UNKNOWN"
        super().__init__(self.code)


CLASSES = ("AssertionError", "ValueError", "CalledProcessError", "ConnectionRefusedError",
           "FileNotFoundError", "PermissionError", "TimeoutExpired", "TimeoutError",
           "RuntimeError", "KeyError", "TypeError", "Held", "Retry", "NotReady", "Unexpected", "Exception")
RECORD = re.compile(
    r"PostgreSQL (postgres|onboarding|udp|ingestion|semantic|mcp)"
    r"(?: V[0-9]{1,6}(?:\.[0-9]{1,6})*)? (?:SQL|Python) [0-9]{1,8} "
    r"(?:" + "|".join(CLASSES) + r") SQLSTATE (?:[0-9A-Z]{5}|-)(?: (?P<code>[A-Z0-9_]{1,60}))? (?:STOP|RETRY)")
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
    retry = isinstance(exc, (ConnectionRefusedError, NotReady, generation.Retry))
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
    detail = exc.code if isinstance(exc, (Unexpected, NotReady)) else ""
    if isinstance(exc, (contract.Held, generation.Retry, ValueError)) and exc.args:
        detail = diagnostics.code(exc.args[0])
    code = " " + detail if detail else ""
    record = f"PostgreSQL {module}{script} {location} {kind} SQLSTATE {state}{code} {action}"
    return record if RECORD.fullmatch(record) else "PostgreSQL postgres Python 0 Exception SQLSTATE - STOP"


def valid(line):
    match = RECORD.fullmatch(line)
    return bool(match and (not match["code"] or diagnostics.code(match["code"])))


def reason(exc):
    if type(exc) in (ValueError, TimeoutError) and len(exc.args) == 1 and isinstance(exc.args[0], str):
        line = exc.args[0]
        if valid(line):
            return line
    return diagnostics.reason(exc)


def failure(stderr):
    records = [line for line in stderr.decode("ascii", "replace").splitlines() if valid(line)]
    if len(records) != 1:
        return ValueError("Prova PostgreSQL fallita senza diagnostica valida")
    record, = records
    return TimeoutError(record) if record.endswith(" RETRY") else ValueError(record)
