"""D-222. Pure decisions. Effects are serial, repeatable and fenced by a durable intent.
A recipient can wait indefinitely. Waiting never holds the execution lock between ticks.
"""
from typing import NamedTuple

REPLACE = "replace-successor"
CREATE, PRODUCE, TRUST, DUAL = "create", "produce", "trust", "verify-dual"
DELIVER, ACK, HOLD, PROVE = "switch", "verify", "overlap", "prove"
REMOVE, SINGLE, FINISH, DONE = "publish-single", "verify-single", "destroy", "finished"
RETURN, BACK, UNDO, OLD, DISCARD, RETURNED = (
    "return", "verify-return", "undo", "verify-old", "discard", "returned")
TERMINAL = (DONE, RETURNED)
REVERSIBLE = (DELIVER, ACK, HOLD, PROVE)
BACKWARD = (RETURN, BACK, UNDO, OLD, DISCARD)

# An ordinary renewal has no trust change. In particular it cannot retire a CA.
CA = (CREATE, PRODUCE, TRUST, DUAL, DELIVER, ACK, HOLD, PROVE, REMOVE, SINGLE, FINISH, DONE)
LEAF = (PRODUCE, DELIVER, ACK, DONE)
ROLLBACK = (RETURN, BACK, UNDO, OLD, DISCARD, RETURNED)


def success(phase, authority=True, sealed=False, refreshing=False):
    if refreshing and phase == PRODUCE and not sealed:
        return DELIVER
    if sealed and phase == ACK:
        return PROVE
    if phase in BACKWARD:
        route = ROLLBACK if authority else (RETURN, BACK, RETURNED)
    else:
        route = CA if authority else LEAF
    return route[route.index(phase) + 1]


def failure(phase, event, can_return):
    if event in ("reject", "roll", "return") and phase in REVERSIBLE and can_return:
        return RETURN
    # Absence, timeout and lost acknowledgements are not negative acknowledgements.
    return phase


def retry(failures, now, minutes):
    return now + 60 * minutes[min(failures, len(minutes)-1)]


def maintenance(phase, *, signer_expired=False, expired=False, previous_expired=False):
    """Never re-open rollback after single trust was authorized.
    A spent issuer needs a fresh generation, not a retry of the same CSR.
    """
    if phase in (*TERMINAL, FINISH, DISCARD, CREATE):
        return phase
    if phase in BACKWARD and not previous_expired:
        return phase
    if signer_expired:
        return CREATE
    if phase in (RETURN, BACK):
        return PRODUCE if expired else DELIVER
    if phase in (UNDO, OLD):
        return PRODUCE
    if expired and phase in (DELIVER, ACK, HOLD, PROVE, REMOVE, SINGLE, DUAL):
        return PRODUCE
    return phase


def rebase(timer, now):
    """Retry deadlines are relative. Never shorten certificate validity checks."""
    for field in ("since", "started", "retry"):
        if isinstance(timer.get(field), (float, int)) and timer[field] > now:
            timer[field] = now
    for wait in timer.get("waiting", {}).values():
        rebase(wait, now)


def ordinary_refresh(phase, sealed):
    # Every leaf has already switched. Reissuing one with the same signer
    # changes no trust set and does not require the other services to start.
    return not sealed and phase in (ACK, HOLD, PROVE)


def ordinary_days(phase, now, end, days, *, switched=False, sealed=False):
    """Only before the first switch may an ordinary leaf use the prior key."""
    if phase != DUAL or switched or sealed:
        return 0
    days = min(days, int((end-now-1)//86400))
    return days if days >= 14 else 0


def resume(phase, refreshing=False):
    # A seal forbids rollback. It is never a cached permission to remove.
    # An interrupted removal may already have changed a subset of stores.
    if phase == REMOVE:
        return TRUST
    return DUAL if phase == DELIVER and not refreshing else phase


class State(NamedTuple):
    phase: str = CREATE
    # Bit i describes role i. Generation is relative to the most recent
    # production: old issuer, superseded successor leaf, current leaf.
    made: int = 0
    delivered: int = 0
    loaded: int = 0
    stale: int = 0
    dual: int = 0
    single: int = 0
    acknowledged: int = 0
    sealed: bool = False
    promoted: bool = False
    valid_old: bool = True
    ordinary: int = 0
    refreshing: bool = False
    stopped: int = 0
    writers: int = 1
    keys: tuple = ("old", "new")
    destroyed: tuple = ()
    replayed: bool = False
    future: bool = False
    retry: int = 0

    def unlink(self, key):
        if key not in self.keys:
            return self._replace(replayed=True)
        return self._replace(keys=tuple(k for k in self.keys if k != key),
                             destroyed=self.destroyed+(key,))

    def trust_gaps(self, count):
        """Live roles unable to authenticate at least one current peer."""
        live = ((1 << count)-1) & ~self.stopped
        successor = live & (self.loaded | self.stale)
        prior = live & ~successor
        missing_new = live & ~(self.dual | self.single) if successor else 0
        missing_old = live & self.single if prior else 0
        return missing_new | missing_old

    def generation(self, role):
        bit = 1 << role
        if self.stopped & bit:
            return None
        return "current" if self.loaded & bit else "stale" if self.stale & bit else "old"


EVENTS = ("ok", "time", "interrupt", "after-effect", "off", "slow", "reject", "roll",
          "leaf-expired", "ca-expired", "restart", "restart-old", "repeat", "return",
          "off-last", "jump", "correct", "read-error", "destroy-again")


def step(s, event, count=2, authority=True, completed=None):
    """One bounded sweep. A restart is an external event, even with bad files.
    The driver can repair it, but cannot ensure availability during that gap.
    The fair suffix supplies responses and time, never an unconditional success.
    """
    p = s.phase
    authority = authority or s.promoted
    full = (1 << count)-1
    if event == "destroy-again" and s.destroyed:
        return s.unlink(s.destroyed[-1])
    if p in TERMINAL or event in ("interrupt", "read-error", "destroy-again"):
        return s
    if event == "repeat":
        # The second request tries to take the installation lock.
        return s if s.writers else s._replace(writers=1)
    if event == "jump":
        return s._replace(future=True, retry=100)
    if event == "correct":
        timer = dict(retry=s.retry)
        rebase(timer, 1)
        return s._replace(future=False, retry=timer["retry"])
    if s.retry > (100 if s.future else 1):
        return s
    if event in ("restart", "restart-old"):
        old = event == "restart-old"
        return s._replace(acknowledged=s.acknowledged & ~1, stopped=s.stopped & ~1,
                          dual=s.dual & ~1 if old else s.dual,
                          single=s.single & ~1 if old else s.single,
                          loaded=s.loaded & ~1 if old else (s.loaded & ~1) | (s.delivered & 1),
                          stale=s.stale & ~1)
    if event in ("leaf-expired", "ca-expired"):
        if p in (FINISH, DISCARD):
            return s
        dest = maintenance(p, signer_expired=event == "ca-expired", expired=True, previous_expired=True)
        if dest == CREATE and not authority:
            s = s._replace(promoted=True)
        if dest == TRUST or dest == DUAL:
            dest = PRODUCE
        refresh = (authority and event == "leaf-expired" and
                   (ordinary_refresh(p, s.sealed) or s.refreshing))
        return s._replace(phase=dest, valid_old=False, made=0, acknowledged=0, refreshing=refresh,
                          delivered=0, stale=s.stale | s.loaded, loaded=0)
    if event in ("roll", "reject", "return"):
        dest = failure(p, event, s.valid_old and not s.sealed)
        return s if dest == p else s._replace(phase=dest, acknowledged=0)
    if event == "time" and p != HOLD:
        return s
    if p == HOLD and event not in ("time", "off", "off-last"):
        return s
    stopped = {"off":1, "off-last":1 << (count-1)}.get(event, 0)
    available = full & ~stopped
    if event == "slow":
        available &= ~1
    if completed is not None:
        available &= completed
    s = s._replace(stopped=stopped, acknowledged=s.acknowledged & available)
    cut = event == "after-effect"
    dest = success(p, authority, s.sealed, s.refreshing)
    if p == PRODUCE:
        s = s._replace(made=full if completed is None else s.made | completed)
        if s.made != full:
            return s
    elif p == DUAL:
        s = s._replace(dual=s.dual | available, single=s.single & ~available)
        if available != full:
            # The predecessor may be unusable after an arbitrarily long outage.
            days = ordinary_days(p, 0, 100*86400 if s.valid_old else 0, 90)
            return s._replace(ordinary=available if days else 0)
    elif p == DELIVER:
        if authority and not s.refreshing and (s.dual != full or stopped):
            return s._replace(phase=DUAL)
        s = s._replace(delivered=full if completed is None else s.delivered | completed)
        if s.delivered != full:
            return s
        if not cut:
            s = s._replace(refreshing=False)
    elif p == REMOVE:
        if s.acknowledged != full or s.loaded != full or s.dual != full:
            return s._replace(phase=TRUST)
        s = s._replace(dual=0, single=full)
    elif p == PROVE and (s.loaded != full or s.dual != full):
        # A stale process cannot prove its replacement. Return to the trust
        # barrier and redeliver the committed files before asking again.
        return s._replace(phase=TRUST, acknowledged=0)
    elif p in (ACK, PROVE, SINGLE):
        # Reload from the published generation and challenge every process.
        # A partial sweep invalidates the other votes, even if they once passed.
        one = p == SINGLE
        s = s._replace(loaded=s.loaded | (available & s.delivered), stale=s.stale & ~available,
                       dual=(s.dual & ~available if one else s.dual | available) if authority else 0,
                       single=s.single | available if one else s.single & ~available,
                       acknowledged=available & s.delivered)
        if s.acknowledged != full:
            return s
        if p == PROVE:
            s = s._replace(sealed=True)
    elif p == RETURN:
        s = s._replace(delivered=0, acknowledged=0)
    elif p in (BACK, OLD):
        s = s._replace(loaded=s.loaded & ~available, stale=s.stale & ~available)
        if available != full:
            return s
    elif p == UNDO:
        s = s._replace(dual=0)
    elif p in (FINISH, DISCARD):
        s = s.unlink("old" if p == FINISH else "new")
    if cut:
        return s._replace(phase=resume(p, s.refreshing) if authority else p)
    return s._replace(phase=dest, writers=int(dest not in TERMINAL))
