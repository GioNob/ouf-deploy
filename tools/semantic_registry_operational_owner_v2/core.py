"""Durable renewal state machine. No endpoint, credential, installer or authority defaults.

This core never treats installation approval as IAM permission. Native adapters
must check installation custody, current service binding and online IAM admission.

D-155: no state needs a person to leave it. A client_credentials request has no
effect to undo, so an uncertain outcome is resolved by a NEW accounted request,
within the hourly limit. TRANSITIONS is the whole behaviour: every state answers
every event, and each state leads back to VERIFY by itself.
"""
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import random


class Denied(RuntimeError): pass


class LedgerUnusable(Denied):
    """The ledger content is missing or damaged: set it aside, never use it."""


class Unavailable(RuntimeError):
    """Temporary failure: retry with growing waits, never before retry_after seconds."""
    def __init__(self, reason, retry_after=0):
        self.reason, self.retry_after = reason, retry_after
        super().__init__(reason)


class Rejected(RuntimeError):
    """The IAM refused this client, scope, credential or token: check again periodically."""
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def require(ok, reason, kind=Denied):
    if not ok: raise kind(reason)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value): return hashlib.sha256(encoded(value)).hexdigest()


def integer(value, low, high): return type(value) is int and low <= value <= high


def number(value): return type(value) in (int, float) and math.isfinite(value) and value >= 0


@dataclass(frozen=True)
class RenewalPolicy:
    minimum_interval_seconds: int
    renew_before_seconds: int
    expiry_safety_seconds: int
    maximum_attempts_per_hour: int
    backoff_ceiling_after_failures: int
    attempt_timeout_seconds: int
    failure_delays: tuple

    def __post_init__(self):
        require(integer(self.minimum_interval_seconds, 10, 3600)
                and integer(self.renew_before_seconds, 15, 3600)
                and integer(self.expiry_safety_seconds, 1, 60)
                and self.expiry_safety_seconds < self.renew_before_seconds
                and integer(self.maximum_attempts_per_hour, 1, 360)
                and integer(self.backoff_ceiling_after_failures, 1, 10)
                and integer(self.attempt_timeout_seconds, 1, 30)
                and type(self.failure_delays) is tuple and 1 <= len(self.failure_delays) <= 10
                and all(integer(x, 1, 3600) for x in self.failure_delays)
                and list(self.failure_delays) == sorted(self.failure_delays), 'BOUNDED_OPERATIONAL_RENEWAL_POLICY_REQUIRED')

    @property
    def sha256(self): return digest(asdict(self))


# Growing waits for a new installation's policy; jitter only shortens them.
RECOVERY_DELAYS = (1, 2, 4, 8, 16, 32, 60)
REJECTED_RECHECK_SECONDS = 300
MAXIMUM_RETRY_AFTER_SECONDS = 3600
CLOCK_TOLERANCE_SECONDS = 5


def recovering_policy(policy):
    """Waits and hourly limit of a new installation; every other value is kept.

    The limit leaves room for an attempt a minute through a long outage: a
    lower one would turn the outage into a pause of its own.
    """
    return dict(policy, failure_delays=list(RECOVERY_DELAYS), backoff_ceiling_after_failures=len(RECOVERY_DELAYS),
                maximum_attempts_per_hour=120)


VERIFY, OPERATIONAL, TEMPORARY_WAIT, CONFIGURATION_INVALID, RECONCILE = STATES = (
    'VERIFY', 'OPERATIONAL', 'TEMPORARY_WAIT', 'CONFIGURATION_INVALID', 'RECONCILE')
EVENTS = ('STARTED',           # a process took both locks: first start, restart, reboot, crash
          'CLOCK_CHANGED',     # wall clock moved against the monotonic clock
          'DUE',               # renewal time or wait reached, or the token on disk is not ours
          'LEASE_CURRENT',     # the token on disk is the admitted one and is still valid
          'ATTEMPT_RESERVED',  # attempt counted on disk BEFORE the request / the publication
          'UNAVAILABLE',       # timeout, 429, 5xx, hourly limit, unexpected failure
          'REJECTED')          # client, scope, credential or issued token refused
TRANSITIONS = {
    VERIFY: dict(STARTED=VERIFY, CLOCK_CHANGED=VERIFY, DUE=VERIFY, LEASE_CURRENT=OPERATIONAL,
                 ATTEMPT_RESERVED=RECONCILE, UNAVAILABLE=TEMPORARY_WAIT, REJECTED=CONFIGURATION_INVALID),
    OPERATIONAL: dict(STARTED=VERIFY, CLOCK_CHANGED=VERIFY, DUE=VERIFY, LEASE_CURRENT=OPERATIONAL,
                      ATTEMPT_RESERVED=RECONCILE, UNAVAILABLE=TEMPORARY_WAIT, REJECTED=CONFIGURATION_INVALID),
    TEMPORARY_WAIT: dict(STARTED=TEMPORARY_WAIT, CLOCK_CHANGED=TEMPORARY_WAIT, DUE=VERIFY, LEASE_CURRENT=OPERATIONAL,
                         ATTEMPT_RESERVED=RECONCILE, UNAVAILABLE=TEMPORARY_WAIT, REJECTED=CONFIGURATION_INVALID),
    CONFIGURATION_INVALID: dict(STARTED=VERIFY, CLOCK_CHANGED=VERIFY, DUE=VERIFY, LEASE_CURRENT=OPERATIONAL,
                                ATTEMPT_RESERVED=RECONCILE, UNAVAILABLE=TEMPORARY_WAIT, REJECTED=CONFIGURATION_INVALID),
    RECONCILE: dict(STARTED=RECONCILE, CLOCK_CHANGED=RECONCILE, DUE=VERIFY, LEASE_CURRENT=OPERATIONAL,
                    ATTEMPT_RESERVED=RECONCILE, UNAVAILABLE=TEMPORARY_WAIT, REJECTED=CONFIGURATION_INVALID),
}

LEDGER_SCHEMA = 'ouf.registry-operational-token-ledger.v2'
LEGACY_SCHEMA = 'ouf.registry-operational-token-ledger.v1'
LEGACY_STATES = {'READY': VERIFY, 'RESERVED': VERIFY, 'ACTIVE': OPERATIONAL, 'RETRY_WAIT': TEMPORARY_WAIT,
                 'DISPATCHING': RECONCILE, 'PUBLISHING': RECONCILE,
                 'BLOCKED': CONFIGURATION_INVALID, 'REVOKED': CONFIGURATION_INVALID}
LEGACY_FIELDS = frozenset(('schema', 'installationHash', 'policyHash', 'predecessorInputsHash', 'version', 'state',
                           'priorControlledAttempts', 'attempts', 'cumulativeAttempts', 'publications',
                           'consecutiveFailures', 'hourlyAttemptsWall', 'bootId', 'lastWall', 'lastMono', 'nextWall',
                           'nextMono', 'tokenExpiresWall', 'tokenExpiresMono', 'tokenHash', 'attemptId', 'reason'))
FIELDS = LEGACY_FIELDS | {'candidateHash', 'candidateExpiresWall'}


def hashed(value): return type(value) is str and len(value) == 64 and set(value) <= set('0123456789abcdef')


def initial(installation_hash, predecessor_hash, prior, policy, boot, clocks, reason='INSTALLED_NO_TOKEN_REQUESTED'):
    require(integer(prior, 1, 1000000000) and type(policy) is RenewalPolicy
            and type(boot) is str and boot and all(number(x) for x in clocks), 'EXACT_OPERATIONAL_INITIAL_INPUTS_REQUIRED')
    require(hashed(installation_hash) and hashed(predecessor_hash), 'EXACT_OPERATIONAL_INITIAL_HASHES_REQUIRED')
    wall, mono = clocks
    return dict(schema=LEDGER_SCHEMA, installationHash=installation_hash,
                policyHash=policy.sha256, predecessorInputsHash=predecessor_hash, version=0, state=VERIFY,
                priorControlledAttempts=prior, attempts=0, cumulativeAttempts=prior, publications=0,
                consecutiveFailures=0, hourlyAttemptsWall=[], bootId=boot, lastWall=wall, lastMono=mono,
                nextWall=wall, nextMono=mono, tokenExpiresWall=None, tokenExpiresMono=None,
                tokenHash=None, candidateHash=None, candidateExpiresWall=None, attemptId=None, reason=reason)


def migrate(row):
    """Read a ledger of the previous version. BLOCKED and REVOKED are no longer
    terminal: whether renewal is authorized is asked again to the fence, the
    mandates and the IAM, never to an old row."""
    if type(row) is not dict or row.get('schema') != LEGACY_SCHEMA: return row
    require(set(row) == LEGACY_FIELDS and row['state'] in LEGACY_STATES, 'EXACT_LEGACY_OPERATIONAL_LEDGER_REQUIRED', LedgerUnusable)
    current = dict(row, schema=LEDGER_SCHEMA, state=LEGACY_STATES[row['state']], candidateHash=None, candidateExpiresWall=None)
    if row['nextWall'] is None or row['nextMono'] is None: current.update(nextWall=row['lastWall'], nextMono=row['lastMono'])
    return current


def validate(row, policy):
    def check(ok, reason): require(ok, reason, LedgerUnusable)
    check(type(row) is dict and set(row) == FIELDS and row['schema'] == LEDGER_SCHEMA
          and row['policyHash'] == policy.sha256 and row['state'] in STATES and type(row['reason']) is str,
          'EXACT_OPERATIONAL_LEDGER_REQUIRED')
    check(all(hashed(row[k]) for k in ('installationHash', 'policyHash', 'predecessorInputsHash')),
          'OPERATIONAL_LEDGER_HASH_REQUIRED')
    check(integer(row['version'], 0, 1000000000000) and integer(row['priorControlledAttempts'], 1, 1000000000)
          and integer(row['attempts'], 0, 1000000000000)
          and type(row['cumulativeAttempts']) is int
          and row['cumulativeAttempts'] == row['priorControlledAttempts'] + row['attempts']
          and integer(row['publications'], 0, row['attempts'])
          and integer(row['consecutiveFailures'], 0, row['attempts'])
          and type(row['hourlyAttemptsWall']) is list
          and len(row['hourlyAttemptsWall']) <= policy.maximum_attempts_per_hour
          and all(number(x) for x in row['hourlyAttemptsWall'])
          and row['hourlyAttemptsWall'] == sorted(row['hourlyAttemptsWall']), 'OPERATIONAL_ACCOUNTING_DRIFT')
    check(type(row['bootId']) is str and bool(row['bootId'])
          and all(number(row[k]) for k in ('lastWall', 'lastMono', 'nextWall', 'nextMono')), 'OPERATIONAL_CLOCK_FIELDS_REQUIRED')
    lease = [row[k] for k in ('tokenHash', 'tokenExpiresWall', 'tokenExpiresMono')]
    check(lease == [None] * 3 or hashed(lease[0]) and number(lease[1]) and number(lease[2]), 'OPERATIONAL_TOKEN_LEASE_REQUIRED')
    candidate = [row['candidateHash'], row['candidateExpiresWall']]
    check(candidate == [None] * 2 or hashed(candidate[0]) and number(candidate[1]), 'OPERATIONAL_TOKEN_CANDIDATE_REQUIRED')
    check(row['state'] != OPERATIONAL or lease[0] is not None and row['nextWall'] <= row['tokenExpiresWall']
          and row['nextMono'] <= row['tokenExpiresMono'], 'BOUNDED_ACTIVE_TOKEN_LEASE_REQUIRED')
    check(row['state'] != RECONCILE or row['attemptId'] == attempt_id(row), 'EXACT_RESERVED_ATTEMPT_ID_REQUIRED')
    return row


def attempt_id(row):
    return digest({'installationHash': row['installationHash'], 'cumulativeAttempt': row['cumulativeAttempts']})


def rebase(row, boot, wall, mono):
    """Carry the row over to the current clocks: (fields to change, clock changed).

    Waits follow the monotonic clock, so correcting the wall clock neither
    stretches nor cancels them, and past attempts keep their real age. Across a
    boot only the wall clock can measure the time spent; if it went back, zero.
    """
    same_boot = boot == row['bootId'] and mono >= row['lastMono']
    elapsed = mono - row['lastMono'] if same_boot else max(0, wall - row['lastWall'])
    offset = wall - row['lastWall'] - elapsed
    changed = abs(offset) > CLOCK_TOLERANCE_SECONDS
    if same_boot and not changed: return {}, False
    wait = max(0, (row['nextMono'] - row['lastMono'] if same_boot else row['nextWall'] - row['lastWall']) - elapsed)
    values = dict(nextWall=wall + wait, nextMono=mono + wait,
                  hourlyAttemptsWall=[max(0, x + offset) for x in row['hourlyAttemptsWall']])
    if row['tokenHash'] is not None:
        remaining = max(0, row['tokenExpiresWall'] - wall)
        if same_boot: remaining = min(remaining, max(0, row['tokenExpiresMono'] - mono))
        values['tokenExpiresMono'] = mono + remaining
    if changed:
        values.update(candidateHash=None, candidateExpiresWall=None)
        if row['state'] != TEMPORARY_WAIT: values.update(nextWall=wall, nextMono=mono)
    return values, changed


class Worker:
    """One invocation lock must enclose start/step and all native adapter calls.

    Adapters return authenticated absolute expiry; a response or local decode is
    insufficient. Installation liveness is checked on every step independently
    of the finite HUMAN installation window, which is never extended or reused.
    A Denied raised by the guard leaves the row untouched: nothing is requested
    and nothing is written while custody is unproven.
    """
    def __init__(self, store, adapter, policy, installation_hash, predecessor_hash, prior, clock, jitter=random.random):
        require(type(policy) is RenewalPolicy, 'ACTUAL_OPERATIONAL_POLICY_REQUIRED')
        self.store, self.adapter, self.policy, self.clock, self.jitter = store, adapter, policy, clock, jitter
        self.installation, self.predecessor, self.prior = installation_hash, predecessor_hash, prior
        self.started_here = False

    def row(self):
        row = validate(migrate(self.store.read()), self.policy)
        require((row['installationHash'], row['predecessorInputsHash'], row['priorControlledAttempts'])
                == (self.installation, self.predecessor, self.prior), 'OPERATIONAL_INSTALLATION_OR_HISTORY_CHANGED', LedgerUnusable)
        self.store.assert_invocation()
        return row

    def now(self):
        boot, wall, mono = self.clock()
        require(type(boot) is str and bool(boot) and number(wall) and number(mono), 'OPERATIONAL_CLOCK_REQUIRED')
        return boot, wall, mono

    def move(self, row, event, reason, **values):
        """The only writer of the state: one event, one durable transition."""
        boot, wall, mono = self.now()
        updated = dict(row, **values)
        updated.update(state=TRANSITIONS[row['state']][event], reason=reason, version=row['version'] + 1,
                       bootId=boot, lastWall=wall, lastMono=mono)
        validate(updated, self.policy)
        self.store.cas(self.store.read(), updated)
        return updated

    def start(self):
        self.adapter.guard()
        try:
            row = self.row()
        except LedgerUnusable:
            # Everything the worker needs is in the signed installation. The
            # damaged content is kept aside as evidence and is never used.
            boot, wall, mono = self.now()
            self.store.rebuild(initial(self.installation, self.predecessor, self.prior, self.policy, boot, (wall, mono),
                                       'DAMAGED_LEDGER_SET_ASIDE'))
            row = self.row()
        values, _ = rebase(row, *self.now())
        if row['state'] == CONFIGURATION_INVALID:
            # A restart is also how a corrected configuration arrives: ask now.
            _, wall, mono = self.now()
            values.update(nextWall=wall, nextMono=mono)
        row = self.move(row, 'STARTED', row['reason'], **values)
        self.started_here = True
        return row

    def step(self):
        require(self.started_here, 'OPERATIONAL_INVOCATION_START_REQUIRED')
        self.adapter.guard()
        row = self.row()
        values, changed = rebase(row, *self.now())
        if changed: row = self.move(row, 'CLOCK_CHANGED', 'CLOCK_CHANGED', **values)
        _, wall, mono = self.now()
        if row['state'] == OPERATIONAL and self.adapter.published() != row['tokenHash']:
            row = self.move(row, 'DUE', 'PUBLISHED_TOKEN_MISSING_OR_REPLACED', nextWall=wall, nextMono=mono)
        elif row['state'] in (OPERATIONAL, TEMPORARY_WAIT, CONFIGURATION_INVALID):
            if mono < row['nextMono']: return row
            row = self.move(row, 'DUE', row['reason'])
        elif row['state'] == RECONCILE:
            # An interrupted attempt: what is on disk decides. The candidate was
            # admitted online before its hash was written, so it can be adopted.
            if (row['candidateHash'] is not None and self.adapter.published() == row['candidateHash']
                    and row['candidateExpiresWall'] > wall + self.policy.expiry_safety_seconds):
                return self.adopt(row, 'INTERRUPTED_PUBLICATION_COMPLETED')
            row = self.move(row, 'DUE', 'INTERRUPTED_ATTEMPT_REQUESTS_A_NEW_TOKEN', nextWall=wall, nextMono=mono)
        if (row['tokenHash'] is not None and mono < row['nextMono'] <= row['tokenExpiresMono']
                and wall < row['tokenExpiresWall'] and self.adapter.published() == row['tokenHash']):
            return self.move(row, 'LEASE_CURRENT', 'CURRENT_PUBLICATION_VERIFIED')
        return self.attempt(row)

    def adopt(self, row, reason):
        _, wall, mono = self.now()
        remaining = row['candidateExpiresWall'] - wall
        delay = max(self.policy.minimum_interval_seconds, remaining - self.policy.renew_before_seconds)
        delay = max(0, min(delay, remaining - self.policy.expiry_safety_seconds))
        return self.move(row, 'LEASE_CURRENT', reason, publications=row['publications'] + 1, consecutiveFailures=0,
                         tokenHash=row['candidateHash'], tokenExpiresWall=row['candidateExpiresWall'],
                         tokenExpiresMono=mono + remaining, candidateHash=None, candidateExpiresWall=None,
                         nextWall=wall + delay, nextMono=mono + delay)

    def attempt(self, row):
        _, wall, mono = self.now()
        hours = [x for x in row['hourlyAttemptsWall'] if wall - x < 3600]
        if len(hours) >= self.policy.maximum_attempts_per_hour:
            due = max(wall, hours[0] + 3600)
            return self.move(row, 'UNAVAILABLE', 'HOURLY_ATTEMPT_RATE_LIMIT', nextWall=due, nextMono=mono + due - wall)
        row = dict(row, cumulativeAttempts=row['cumulativeAttempts'] + 1)
        row = self.move(row, 'ATTEMPT_RESERVED', 'TOKEN_REQUEST_IN_PROGRESS', attempts=row['attempts'] + 1,
                        hourlyAttemptsWall=hours + [max([wall] + hours[-1:])], attemptId=attempt_id(row),
                        candidateHash=None, candidateExpiresWall=None)
        try:
            token, expiry = self.adapter.grant_and_admit(mono + self.policy.attempt_timeout_seconds)
            _, after, _ = self.now()
            if not (type(token) is str and 0 < len(token) <= 16384 and not any(x.isspace() for x in token) and number(expiry)
                    and expiry > after + self.policy.minimum_interval_seconds + self.policy.expiry_safety_seconds):
                raise Rejected('ISSUED_TOKEN_LIFETIME_TOO_SHORT')
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            row = self.move(row, 'ATTEMPT_RESERVED', 'ADMITTED_TOKEN_BEING_PUBLISHED',
                            candidateHash=token_hash, candidateExpiresWall=expiry)
            self.adapter.publish(token, row['attemptId'], token_hash)
            if self.adapter.published() != token_hash: raise Unavailable('PUBLISHED_TOKEN_NOT_CONFIRMED')
            return self.adopt(row, 'TOKEN_ATOMICALLY_PUBLISHED')
        except Denied:
            raise
        except Rejected as error:
            return self.wait(self.row(), 'REJECTED', error.reason, self.rejected_delay)
        except Exception as error:
            # Fixed codes only: an arbitrary message could name endpoints or values.
            retry_after = min(getattr(error, 'retry_after', 0), MAXIMUM_RETRY_AFTER_SECONDS)
            reason = error.reason if type(error) is Unavailable else 'UNEXPECTED_ATTEMPT_FAILURE'
            return self.wait(self.row(), 'UNAVAILABLE', reason, lambda row: max(retry_after, self.growing_delay(row)))

    def wait(self, row, event, reason, delay):
        row = dict(row, consecutiveFailures=row['consecutiveFailures'] + 1)
        seconds = delay(row)
        _, wall, mono = self.now()
        # The previous token is neither removed nor replaced: it serves until it expires.
        return self.move(row, event, reason, candidateHash=None, candidateExpiresWall=None,
                         nextWall=wall + seconds, nextMono=mono + seconds)

    def growing_delay(self, row):
        delays, failures = self.policy.failure_delays, row['consecutiveFailures']
        index = len(delays) if failures >= self.policy.backoff_ceiling_after_failures else min(failures, len(delays))
        return delays[index - 1] * (0.75 + 0.25 * self.jitter())

    def rejected_delay(self, row):
        """Five minutes, or sooner while the previous token can still cover a retry."""
        _, wall, _ = self.now()
        remaining = 0 if row['tokenHash'] is None else row['tokenExpiresWall'] - wall
        if remaining <= 0: return REJECTED_RECHECK_SECONDS
        return min(REJECTED_RECHECK_SECONDS, max(self.policy.minimum_interval_seconds, remaining / 2))


def public_status(row, wall, live=True):
    """Process life and the capability it serves are two different answers; no secrets."""
    remaining = 0 if row is None or row['tokenHash'] is None else max(0, int(row['tokenExpiresWall'] - wall))
    value = {'schema': 'ouf.registry-operational-token-status.v2', 'processLive': live, 'tokenUsable': remaining > 0,
             'tokenRemainingSeconds': remaining, 'applicationReadinessProven': False, 'runtimeAuthorityIssued': False}
    if row is not None:
        value.update(state=row['state'], reason=row['reason'], nextAttemptInSeconds=max(0, int(row['nextWall'] - wall)),
                     consecutiveFailures=row['consecutiveFailures'], publications=row['publications'],
                     controlledCumulativeGrantAttempts=row['cumulativeAttempts'], newOperationalGrantAttempts=row['attempts'])
    return value
