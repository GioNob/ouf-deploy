"""Adapters from the sealed R3 service and driver to the g3 lease owner."""
from contextlib import contextmanager
from pathlib import Path
import time
from types import SimpleNamespace

from tools.semantic_lease_kernel_migration import boot_dispatcher as boot, g3_contract as g, g3_journal as J
from tools.semantic_provider_operation import lease_supervisor_g3 as renew, nft_batch_g3
from tools.semantic_provider_r3 import lease_kernel_g3 as K


def selection(coordinator, generation, *, authorize=True):
    pointer = coordinator['bootPointer']
    if authorize:
        J.require_open(pointer, boot)
    _, receipt = boot.sealed_receipt(pointer)
    boot.need(receipt['schema'] == 'ouf.semantic-lease-kernel-generation.v1'
              and receipt['generation'] == generation
              and receipt['configurationHash'] == coordinator['ownerConfiguration']['sha256'],
              'R3_LEASE_KERNEL_GENERATION_DRIFT')
    return receipt


def authenticate(guards):
    c = guards.cfg
    return guards.head(guards.mandates, c['anchorBinding'], c['mandateRoot'], c['opensslBinding'],
                       c['authorizationRoot'], c['installationRef'], c['entityRef'], c['issuerRef'], guards.clock)


def scope(guards, head, generation):
    try:
        c = guards.cfg['coordinator']
        receipt = selection(c, generation)
        if generation == 3:
            state = K.Runtime(receipt, c, boot)
            state.authenticate(head)
            boot.need(state.journal['state'] in ('QUIESCED', 'LEASE_READY', 'LEASE_UPDATING')
                      and J.optional(boot, state.denial_path) is None, 'G3_JOURNAL_DENIED')
    except Exception as error:
        detail = str(error)
        if detail not in ('LEASE_KERNEL_TRANSITION_IN_PROGRESS', 'R3_LEASE_KERNEL_GENERATION_DRIFT',
                          'G3_JOURNAL_DENIED'):
            detail = 'LOCAL_STATE_UNPROVEN'
        guards.deny('INTEGRITY_UNPROVEN', detail)


class Coordinator:
    def __init__(self, config, owner, hold_lock, hold_until=None, *, driver_head=None, deadline=None):
        self.cfg, self.owner = config, owner
        self.configuration = owner.configuration
        self.hold_lock, self.hold_until = hold_lock, hold_until
        self.driver_head, self.deadline = driver_head, deadline
        self.next_tick = None

    def state(self):
        receipt = selection(self.cfg, 3, authorize=self.driver_head is not None)
        state = K.Runtime(receipt, self.cfg, boot)
        boot.need(state.owner['kernel'] == self.configuration, g.BINDING)
        if self.driver_head is not None:
            boot.need(state.head == self.driver_head, g.BINDING)
        return state

    @staticmethod
    def project(state):
        value = state.journal.copy()
        if value['state'] == 'LEASE_READY':
            admission = boot.document(state.confirmed_admission())
            values = admission['validUntil']
            value['leaseAddresses'] = [sorted(values[f'provider_{i}'])
                                       for i, _ in enumerate(state.owner['kernel']['providerFlows'])]
        else:
            value['leaseAddresses'] = [[] for _ in state.owner['kernel']['providerFlows']]
        return value

    def journal(self):
        return self.project(self.state())

    def pair(self, state, *, finalized=False):
        deadline = self.deadline
        if self.driver_head is None and self.owner.backend.active_deadline is not None:
            deadline = self.owner.backend.active_deadline
        if finalized:
            return state.read_pair(deadline)
        if deadline is None:
            return state.tables()
        return {family: state.read_nft(deadline, 'table', family, state.name) for family in ('inet', 'bridge')}

    def verify_ownership(self, configuration):
        state = self.state()
        boot.need(state.owner['kernel'] == configuration, g.BINDING)
        g.verify_instance(state.local_reference(), state.boot_id, state.head, state.owner_hash,
                          self.pair(state, finalized=True), state.profile, state.footprint)

    def sets(self):
        state = self.state()
        pair = self.pair(state, finalized=self.driver_head is not None)
        if state.journal['state'] == 'BLOCKED':
            boot.need(g.policy_footprint(pair, state.profile) == state.footprint, g.POLICY_DRIFT)
        elif state.journal['state'] == 'LEASE_READY':
            receipt = boot.document(state.confirmed_admission())
            policy = dict(head=state.head, owner=state.owner_hash, generation=3,
                          bootId=state.boot_id, footprint=state.footprint, nftProfile=state.profile)
            g.verify_tick(policy, state.local_reference(), pair, state.membership(receipt), int(time.monotonic()))
        else:
            state.verify(state.local_reference(), pair)
        return self.project(state)['leaseAddresses']

    def publish(self, previous, following):
        # The existing Semantic ingress close hook wraps this publication.
        state = self.state()
        boot.need(self.project(state) == previous and following['state'] == 'QUIESCED', g.BINDING)
        if state.journal['state'] != 'QUIESCED':
            state.transition('QUIESCED')

    def quiesce(self):
        with self.hold_lock():
            state = self.state()
            status = state.journal['state']
            if status == 'BLOCKED':
                boot.need(g.policy_footprint(self.pair(state), state.profile) == state.footprint, g.POLICY_DRIFT)
                return
            seal = state.local_reference()
            if status == 'QUIESCED':
                state.verify(seal, self.pair(state))
            else:
                # The generation token guards the name-based batch after handle readback.
                with nft_batch_g3.guarded_batch() as submit:
                    g.verify_instance(seal, state.boot_id, state.head, state.owner_hash,
                                      self.pair(state), state.profile, state.footprint)
                    if status != 'QUIESCING':
                        state.transition('QUIESCING')
                    transaction = ''.join(f'flush set {f} {state.name} provider_{i}\n'
                        for f in ('inet', 'bridge') for i, _ in enumerate(state.owner['kernel']['providerFlows']))
                    if transaction:
                        submit(state.name, transaction)
                state.verify(seal, self.pair(state))
            before = self.journal()
            self.publish(before, {**before, 'state': 'QUIESCED'})


def driver_coordinator(value, cfg, hold, deadline):
    boot.need(value['lockFile'] == cfg['commonLockPath'] and value['coordinationJournal'] == cfg['journalPath'],
              g.BINDING)
    return Coordinator(cfg, SimpleNamespace(configuration=value['kernel']), hold,
                       driver_head=value['operationBinding']['authorizationSha256'], deadline=deadline)


def checked_legacy_driver(coordinator, cfg):
    original = coordinator.hold_lock

    @contextmanager
    def hold():
        with original():
            selection(cfg, 2)
            yield

    coordinator.hold_lock = hold
    return coordinator


def adapter_type(base, guards, permanent, fingerprint):
    class Adapter(base):
        def transition(self, evidence, deadline, *, opening=False, expected=None, check_commit=None, stop=None):
            self.guard()

            def authorize():
                boot.need(stop is None or not stop.is_set(), 'G3_RENEWAL_CANCELLED')
                if check_commit is not None:
                    check_commit(deadline, False)
                self.guard()
                return authenticate(guards)

            try:
                result = renew.tick(self.c.cfg, authorize, lambda _: evidence['values'], self.compiler.compile_refresh,
                           clock=self.clock, deadline=deadline, opening=opening,
                           expected=expected, project_journal=self.c.project)
            except Exception:
                raise permanent('INTEGRITY_UNPROVEN') from None
            with self.c.hold_until(deadline):
                reference = fingerprint(self.c.journal())
            self.c.next_tick = result['nextTickMonotonic']
            self.publication_sample = (reference, result['verifiedMonotonic'], result['expiresMonotonic'])
            return reference

        def prepare_renewal(self, deadline):
            evidence = super().prepare_renewal(deadline)
            # g3 uses the signed policy and absolute admission deadlines.
            # The legacy cache rollover can publish outside that admission path.
            return {**evidence, 'cacheExpiry': None}

        def publish(self, evidence, deadline, check_commit=None):
            return self.transition(evidence, deadline, opening=True, check_commit=check_commit)

        def publish_renewal(self, evidence, deadline, expected, stop=None):
            return self.transition(evidence, deadline, expected=expected, stop=stop)

    return Adapter
