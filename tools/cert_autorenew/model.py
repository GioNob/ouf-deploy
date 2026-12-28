"""D-222. Pure decisions. Effects are serial, repeatable and fenced by a durable intent.
A recipient can wait indefinitely. Waiting never holds the execution lock between ticks.
"""
from typing import NamedTuple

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


def success(phase, authority=True, sealed=False, trusted=False):
    # Replacing a stale leaf under the same signer does not invalidate
    # already loaded dual trust, even if a peer stopped after that barrier.
    if (sealed or trusted) and phase == PRODUCE:
        return DELIVER
    if sealed and phase == ACK:
        return REMOVE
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


class State(NamedTuple):
    phase: str = CREATE
    # Bits are recipients, not counts. An ack cannot count twice.
    made: int = 0
    dual: int = 0
    delivered: int = 0
    acknowledged: int = 0
    progress: int = 0
    sealed: bool = False
    destroyed: bool = False
    valid_old: bool = True


EVENTS = ("ok", "time", "interrupt", "off", "slow", "reject", "roll", "leaf-expired",
          "ca-expired", "restart", "repeat", "return", "partial", "partial-last", "off-last")


def step(s, event, count=2, authority=True, completed=None):
    """One bounded sweep. Off/slow refer to recipient zero. Disk remains accessible.
    Expiration of the successor abstracts a full outage, including the predecessor.
    """
    p = s.phase
    all_roles = (1 << count)-1
    if p in TERMINAL or event in ("interrupt", "repeat", "restart"):
        return s
    if event in ("leaf-expired", "ca-expired"):
        dest = maintenance(p, signer_expired=event == "ca-expired", expired=True, previous_expired=True)
        if dest == CREATE and p not in (FINISH, DISCARD):
            return State(CREATE if authority else PRODUCE, valid_old=False)
        if dest in (PRODUCE, TRUST, DELIVER) or p in (REMOVE, SINGLE):
            # After the barrier, refresh under the committed signer, keeping the seal.
            return s._replace(phase=PRODUCE, made=0, delivered=0, acknowledged=0,
                              progress=0, valid_old=False)
        return s._replace(valid_old=False)
    if event == "partial-last":
        completed = all_roles >> 1
    if event == "partial":
        completed = all_roles & ~1
    if event in ("roll", "reject", "return"):
        dest = failure(p, event, s.valid_old and not s.sealed)
        return s if dest == p else s._replace(phase=dest, progress=0)
    if p == HOLD and event != "time":
        return s
    if event == "time" and p != HOLD:
        return s
    available = all_roles
    if event in ("off", "slow") and p in (DUAL, ACK, PROVE, SINGLE, BACK, OLD):
        available &= ~1
    if event == "off-last" and p in (DUAL, ACK, PROVE, SINGLE, BACK, OLD):
        available >>= 1
    ready = s.progress | (available if completed is None else completed)
    delta = {}
    if p == PRODUCE:
        delta.update(made=ready)
    if p == DUAL:
        delta.update(dual=ready)
    if p == DELIVER:
        delta.update(delivered=ready)
    if p == ACK:
        delta.update(acknowledged=ready)
    if p == RETURN and ready == all_roles:
        delta.update(delivered=0, acknowledged=0)
    if p == PROVE and ready == all_roles:
        delta.update(sealed=True)
    if p == FINISH and ready == all_roles:
        delta.update(destroyed=True)
    if ready != all_roles:
        return s._replace(progress=ready, **delta)
    dest = success(p, authority, s.sealed, s.dual == all_roles)
    if dest == UNDO:
        delta.update(dual=0)
    return s._replace(phase=dest, progress=0, **delta)
