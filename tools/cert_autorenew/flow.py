"""Interpreter for model.py. The enclosing owner holds its installation lock."""
if __package__:
    from . import model as m
else:
    import model as m


class MissingAck(OSError):
    pass


class NegativeAck(ValueError):
    pass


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
            waiting[role] = dict(since=pending.get("since", now), reason=type(error).__name__,
                                 failures=n+1, retry=m.retry(n, now, delays))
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
