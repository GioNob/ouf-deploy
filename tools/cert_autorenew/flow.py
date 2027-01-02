"""Interpreter for model.py. The enclosing owner holds its installation lock."""
if __package__:
    from . import model as m
else:
    import model as m


class MissingAck(OSError):
    pass


class StorageError(Exception):
    """Validated receipt code. Normal retry cadence, including after retirement."""
    def __init__(self, code, failed_at):
        super().__init__(code)
        self.failed_at = failed_at


class NegativeAck(ValueError):
    pass


# Only these codes cross the worker boundary. Service names come from
# the approved inventory, never from a path, exception or Docker response.
TRANSIENT = frozenset("STOPPED STARTING PROCESS CHANGED DOCKER CONNECT READINESS CLOCK LEAF TIMEOUT BUSY".split())
PERMANENT = frozenset(("IDENTITY NETWORK MOUNT RECEIPT GATE FILE CA APISIX APISIX_SIZE SNI CLIENT_CA "
                       "JAVA_TRUST EPOCH PROC PERMISSION RELOAD RESTART PROOF CERTIFICATE "
                       "NAMESPACE CLIENT TLS HTTP PIN QUORUM TRUST PROBE WORKER").split())


class Pending(MissingAck):
    status = "waiting"


class Blocked(ValueError):
    status = "blocked"


def service(role):
    return "onboarding" if role == "authorization" else role


def failure(name, check):
    if check in TRANSIENT:
        return Pending(service(name), check)
    if check in PERMANENT:
        return Blocked(service(name), check)
    raise ValueError("Codice TLS sconosciuto")


def reason(role, error):
    if isinstance(error, StorageError):
        return error.args[0]
    if isinstance(error, Pending) and error.args == ("m8", "CLOCK"):
        return "Attesa sincronizzazione orologio"
    if isinstance(error, (Pending, Blocked)):
        return ".".join((role, *error.args))
    return type(error).__name__


def report(role, error):
    code = reason(role, error)
    print("TLS", "bloccato" if isinstance(error, Blocked) else "riprovo", code, flush=True)
    return code


def move(tx, phase):
    tx.update(phase=phase, passed=[], waiting={})
    tx.pop("roll", None)
    if phase not in (m.PRODUCE, m.DELIVER):
        tx.pop("refreshing", None)


def each(tx, roles, effect, save, now, delays):
    """Persist each success. A failed destination never breaks the sweep."""
    passed = tx.setdefault("passed", [])
    if tx.get("phase") in (m.DUAL, m.ACK, m.PROVE, m.SINGLE, m.BACK, m.OLD):
        # A journal records file effects, never live votes from a previous sweep.
        passed.clear()
    waiting = tx.setdefault("waiting", {})
    failure = None
    for role in roles:
        if role in passed:
            continue
        pending = waiting.get(role, {})
        if pending.get("retry", 0) > now:
            continue
        try:
            effect(role)
        except Exception as error:
            n = pending.get("failures", 0)
            waiting[role] = dict(since=pending.get("since", now), reason=reason(role, error), failures=n+1)
            if isinstance(error, Blocked):
                waiting[role]["blocked"] = True
                save()
                raise
            waiting[role]["retry"] = now+3 if isinstance(error, Pending) else m.retry(n, now, delays)
            if failure is None or isinstance(error, NegativeAck):
                failure = error
        else:
            passed.append(role)
            waiting.pop(role, None)
        save()
    if failure:
        raise failure
    if waiting:
        raise MissingAck


def drive(tx, effects, save, *, authority=True, can_return=lambda: False, elapsed=lambda: False, publish_only=False):
    """One writer. Never catch a failed journal commit as a failed external effect."""
    if authority:
        resume = m.resume(tx["phase"], tx.get("refreshing") and not tx.get("sealed"))
        if resume != tx["phase"]:
            move(tx, resume)
            save()
    while tx["phase"] not in m.TERMINAL:
        phase = tx["phase"]
        if phase == m.ACK and publish_only:
            return
        if phase == m.HOLD:
            if not elapsed():
                return
        else:
            try:
                effects[phase]()
            except NegativeAck:
                dest = m.failure(phase, "reject", can_return())
                if phase == m.PROVE and dest == phase:
                    # No valid return path. Reinstall trust and reload from the
                    # committed generation on the next sweep, never spin here.
                    move(tx, m.TRUST)
                    save()
                    raise MissingAck
                if dest == phase:
                    raise
                move(tx, dest)
                save()
                continue
        dest = m.success(phase, authority, tx.get("sealed", False), tx.get("refreshing"))
        if phase == m.PROVE:
            tx["sealed"] = True
        move(tx, dest)
        save()
        if dest == m.HOLD:
            return
