"""Governed v1 -> v2 upgrade (task-30b) over a synthetic but real v1 installation.

Real root custody, real Ed25519 signatures (installer and attestor roles),
real v1 and v2 guards, real ledgers and fences. Only systemctl is simulated.
"""
import copy
from dataclasses import asdict
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import time
import unittest

import test_native_transport as fixture_transport
from tools.semantic_registry_operational_owner_v2 import core, guard, installation, upgrade
from tools.semantic_registry_operational_owner_v2.store import file_identity
from tools.semantic_registry_operational_owner import contract as v1_contract
from tools.semantic_provider_deployment_authentication import signing_bytes
from tools.semantic_provider_deployment_signing import ExistingEd25519Signer

LOGICAL = '7' * 64


class FakeManager:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv[1:])
        out = b'ActiveState=inactive\nUnitFileState=enabled\n' if argv[1] == 'show' else b''
        return type('Result', (), {'returncode': 0, 'stdout': out})()


@unittest.skipUnless(os.environ.get('OUF_NATIVE_OPERATIONAL_OWNER') == '1', 'Explicit disposable native root scope required')
class Upgrade(unittest.TestCase):
    def setUp(self):
        self.f = fixture_transport.NativeOwner(methodName='runTest')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        for name in v1_contract.SOURCE_NAMES:
            importlib.import_module(name)
        self.parent = f.root / 'deploy'
        self.parent.mkdir(mode=0o700)
        self.units = f.root / 'units'
        self.units.mkdir(mode=0o755)
        (self.units / 'multi-user.target.wants').mkdir(mode=0o755)
        journal = f.root / 'journal'
        journal.mkdir(mode=0o700)
        self.common = f.write(journal / 'invocation.lock', b'')
        self.v1root = self.parent / ('semantic-registry-operational-' + LOGICAL)
        self.v1ledger = self.parent / ('semantic-registry-operational-state-' + LOGICAL)
        for path in (self.v1root, self.v1ledger, self.v1root / 'fence', self.v1root / 'receipt-signatures'):
            path.mkdir(mode=0o700)
        capsule = f.write(self.v1root / 'capsule.py', b'# v1 capsule fixture\n', 0o400)
        manifest = {'schema': 'ouf.registry-operational-owner-sources.v1', 'sourceCommit': 'a' * 40, 'sourceHashes': {},
                    'dependencyClosureHash': 'b' * 64, 'bootstrapHash': 'c' * 64}
        for name in v1_contract.SOURCE_NAMES:
            manifest['sourceHashes'][name] = hashlib.sha256(Path(importlib.import_module(name).__file__).read_bytes()).hexdigest()
        fence_value = {'schema': 'ouf.registry-operational-owner-fence.v1', 'logicalOwnerScopeHash': LOGICAL,
                       'proposalHash': 'd' * 64, 'sourceManifestHash': core.digest(manifest),
                       'journalPath': str(self.v1ledger), 'installationRoot': str(self.v1root),
                       'predecessorWorkerHash': 'e' * 64, 'priorControlledAttempts': 321,
                       'operationalFencePath': str(self.v1root / 'fence/fence.json'), 'active': True}
        verification = {k: v for k, v in f.config['verification'].items() if k != 'mandateLedgerRoot'}
        unit_path = self.units / ('ouf-registry-token-' + LOGICAL[:24] + '.service')
        self.c1 = dict(copy.deepcopy(f.config), sourceManifest=manifest,
                       sources=[{'path': str(capsule), 'sha256': f.binding(capsule)['sha256'], 'maximumBytes': 2097152},
                                f.config['sources'][0]],
                       destinations={'installationRoot': str(self.v1root), 'ledgerRoot': str(self.v1ledger),
                                     'commonInvocationLock': str(self.common)},
                       fenceBinding={'path': str(self.v1root / 'fence/fence.json'), 'value': fence_value},
                       commonLockIdentity=list(file_identity(self.common.stat())), verification=verification,
                       tlsCa={'path': str(self.v1root / 'iam-ca.pem'), 'sha256': f.binding(f.ca)['sha256']},
                       serviceUnitPath=str(unit_path))
        f.write(self.v1root / 'iam-ca.pem', f.ca.read_bytes())
        self.c1_path = f.write(self.v1root / 'configuration.json', core.encoded(self.c1))
        self.c1_sha = hashlib.sha256(self.c1_path.read_bytes()).hexdigest()
        f.write(unit_path, ('ExecStart=:/usr/bin/python3 capsule.py worker --configuration-sha256 ' + self.c1_sha + '\n').encode(), 0o644)
        # The October network projection: a persistent set-property drop-in of the v1 unit.
        self.control = f.root / 'system.control'
        dropins = self.control / (unit_path.name + '.d')
        dropins.mkdir(mode=0o755, parents=True)
        self.control.chmod(0o755)
        peer = f.config['ownerInputs']['iamProfile']['peer_addresses'][0]
        self.dropin = f.write(dropins / '50-IPAddressAllow.conf', (
            '# This is a drop-in unit file extension, created via "systemctl set-property"\n'
            '# or an equivalent operation. Do not edit.\n[Service]\nIPAddressAllow=\n'
            'IPAddressAllow=172.19.0.2/32\nIPAddressAllow=' + peer + '/32\n').encode(), 0o644)
        f.write(self.v1root / 'fence/fence.json', core.encoded(fence_value))
        (f.root / 'global').mkdir(mode=0o700)
        self.global_fence = f.write(f.root / 'global/fence.json', core.encoded(fence_value))
        receipt = {'schema': 'ouf.registry-operational-token-installation-receipt.v1', 'complete': True,
                   'configurationHash': self.c1_sha, 'proposalHash': 'd' * 64, 'sourceManifestHash': core.digest(manifest),
                   'operationalRenewalInstalled': True, 'priorControlledAttempts': 321, 'serviceUnitPath': str(unit_path),
                   'serviceUnitHash': f.binding(unit_path)['sha256']}
        raw = core.encoded(receipt)
        f.write(self.v1root / 'installed.json', raw)
        self.sign(raw, self.v1root / 'receipt-signatures', 'CREATION_ATTESTATION', 'fixture-attestor-key', f.ctx['attestorRef'])
        row = core.initial(self.c1_sha, 'e' * 64, 321, f.policy, 'fixture-boot', (time.time(), time.monotonic()))
        row.update(attempts=9, cumulativeAttempts=330)
        self.write_row(self.legacy(row, 'BLOCKED'))
        f.write(self.v1ledger / 'invocation.lock', b'')
        f.write(self.v1ledger / 'cas.lock', b'')
        self.capsule2 = f.write(f.root / 'capsule-v2.py', b'# v2 capsule fixture\n', 0o400)
        self.manager = FakeManager()

    def legacy(self, row, state):
        """The same row as the version now in service writes it."""
        row = {k: v for k, v in row.items() if k not in ('candidateHash', 'candidateExpiresWall')}
        row.update(schema=core.LEGACY_SCHEMA, state=state, attemptId=core.attempt_id(row))
        if state == 'BLOCKED':
            row.update(nextWall=None, nextMono=None)
        return row

    def write_row(self, row, ledger=None):
        path = (ledger or self.v1ledger) / 'state.json'
        if path.exists():
            path.unlink()
        self.f.write(path, core.encoded(row))

    def sign(self, raw, directory, role, key_ref, issuer):
        f = self.f
        header = dict(schema='ouf.semantic-deployment-detached-signature.v1', algorithm='Ed25519', keyRef=key_ref,
                      role=role, issuerRef=issuer, installationRef=f.ctx['installationRef'], entityRef=f.ctx['entityRef'],
                      payloadHash=hashlib.sha256(raw).hexdigest())
        frame = f.write(f.root / 'frame', signing_bytes(raw, header))
        signature = f.native('pkeyutl', '-sign', '-rawin', '-inkey', str(f.signing_key), '-in', str(frame))
        f.write(directory / (header['payloadHash'] + '.' + role + '.json'), core.encoded(dict(header, signature=signature.hex())))

    def review(self, attempt=1):
        f = self.f
        pred = upgrade.predecessor(str(self.c1_path), self.c1_sha, str(self.global_fence), str(self.control))
        public = {'executables': {'python': {k: f.config['sources'][0][k] for k in ('path', 'sha256')},
                                  'openssl': f.config['verification']['openssl'],
                                  'systemctl': {'path': '/usr/bin/systemctl', 'sha256': '0' * 64}},
                  'authorityProfile': {'syntheticFixtureProfile': True}, 'stdlibHash': 'a' * 64, 'stdlibFileCount': 1}
        return upgrade.compose(pred, f.config['sourceManifest'], f.binding(self.capsule2), public, attempt=attempt,
                               unit_parent=str(self.units), mandate_ledger_root=str(f.mandate_root),
                               authority_public={'fixture': True})

    def authority(self, review):
        f = self.f
        directory = f.root / ('authority-' + core.digest(review)[:12])
        directory.mkdir(mode=0o700)
        now = int(time.time())
        raw = core.encoded({'schema': installation.AUTHORITY_SCHEMA, 'scope': installation.review_scope(review),
                            'issuedAt': now, 'expiresAt': now + 900, 'installationRef': f.ctx['installationRef'],
                            'entityRef': f.ctx['entityRef'], 'automaticReplayAllowed': False, 'budgetReset': False,
                            'releaseAcceptance': False})
        human = {'schema': installation.HUMAN_SCHEMA, 'reviewHash': core.digest(review),
                 'authorityHash': hashlib.sha256(raw).hexdigest(), 'decision': installation.DECISION, 'state': 'ACTIVE',
                 'issuedAt': now, 'expiresAt': now + 900}
        human_path = f.write(directory / 'human.json', core.encoded(human))
        verifier = guard.authenticator(review['verification'], directory)
        for role in ('DEPLOYMENT_INTENT', 'FINAL_DEPLOYMENT_APPROVAL'):
            self.sign(raw, directory, role, 'fixture-installer-key', f.ctx['intentIssuerRef'])
        authority = installation.SignedInstallation(review, raw, f.binding(human_path), core.digest(human), verifier)
        attestor = ExistingEd25519Signer(f.binding(f.signing_key), 'fixture-attestor-key', verifier,
                                         {'role': 'CREATION_ATTESTATION', 'issuerRef': f.ctx['attestorRef'],
                                          'installationRef': f.ctx['installationRef'], 'entityRef': f.ctx['entityRef']})
        return authority, attestor

    def install(self, review=None):
        review = review or self.review()
        authority, attestor = self.authority(review)
        result = upgrade.install(review, authority, attestor, runner=self.manager, sleep=lambda _: None)
        return review, authority, result

    def settle(self, review, serving=True):
        from unittest import mock
        with mock.patch.object(upgrade, 'in_service', lambda *_: serving):
            return upgrade.settle(review, self.manager, lambda _: None)

    def damage(self, raw):
        path = self.v1ledger / 'state.json'
        path.unlink(missing_ok=True)
        if raw is not None:
            self.f.write(path, raw)

    def v1_guard(self):
        from tools.semantic_registry_operational_owner import guard as v1_guard
        return v1_guard.InstalledGuard(self.c1_path, self.c1_sha)

    def test_v1_guard_is_valid_before_the_upgrade(self):
        self.assertIsNotNone(self.v1_guard())

    def test_v2_unit_reproduces_the_v1_ip_projection_exactly(self):
        review = self.review()
        body = review['serviceUnit']['body']
        self.assertIn('\nIPAddressAllow=172.19.0.2/32\n', body)
        self.assertEqual(review['predecessor']['ipProjection']['extra'], ['172.19.0.2/32'])
        self.assertEqual(review['predecessor']['ipProjection']['sha256'], self.f.binding(self.dropin)['sha256'])
        lines = body.split('\n')
        allow = [i for i, line in enumerate(lines) if line.startswith('IPAddressAllow=')]
        self.assertEqual(allow, list(range(allow[0], allow[0] + len(allow))))
        self.assertTrue(lines[allow[0] - 1].startswith('IPAddressDeny='))
        # A changed projection between prepare and install stops before any effect.
        raw = self.dropin.read_bytes().replace(b'172.19.0.2/32', b'172.19.0.3/32')
        self.dropin.unlink()
        self.f.write(self.dropin, raw, 0o644)
        authority, attestor = self.authority(review)
        with self.assertRaises(core.Denied):
            upgrade.install(review, authority, attestor, runner=self.manager, sleep=lambda _: None)
        self.assertFalse(Path(review['configuration']['destinations']['installationRoot']).exists())
        # A projection that widens beyond single hosts is refused.
        self.dropin.unlink()
        self.f.write(self.dropin, b'[Service]\nIPAddressAllow=172.19.0.0/16\n', 0o644)
        with self.assertRaises(core.Denied):
            self.review()

    def test_complete_upgrade_keeps_counter_fences_v1_and_activates_v2(self):
        review, authority, result = self.install()
        self.assertEqual((result['status'], result['retainedCumulativeAttempts']), ('V2_INSTALLED_V1_FENCED_NOT_STARTED', 330))
        c2 = review['configuration']
        owner = guard.InstalledGuard(Path(c2['destinations']['installationRoot']) / 'configuration.json', core.digest(c2))
        self.assertEqual(owner.prior, 330)
        self.assertEqual(installation.read_object(self.global_fence), c2['fenceBinding']['value'])
        self.assertFalse(installation.read_object(self.v1root / 'fence/fence.json')['active'])
        from tools.semantic_registry_operational_owner import core as v1_core
        with self.assertRaises(v1_core.Denied) as caught:
            self.v1_guard()
        self.assertEqual(str(caught.exception), 'OPERATIONAL_OWNER_FENCE_CHANGED')
        self.assertIn(['stop', 'ouf-registry-token-' + LOGICAL[:24] + '.service'], self.manager.calls)
        state = installation.read_object(Path(c2['destinations']['ledgerRoot']) / 'state.json')
        self.assertEqual((state['priorControlledAttempts'], state['cumulativeAttempts'], state['attempts']), (330, 330, 0))
        receipt = installation.read_object(Path(c2['destinations']['installationRoot']) / 'installed.json')
        self.assertEqual((receipt['schema'], receipt['priorControlledAttempts']),
                         ('ouf.registry-operational-token-installation-receipt.v2', 330))
        # The v1 ledger is never written by the upgrade.
        self.assertEqual(installation.read_object(self.v1ledger / 'state.json')['cumulativeAttempts'], 330)
        with self.assertRaises((FileExistsError, core.Denied)):
            upgrade.install(review, authority, self.authority(review)[1], runner=self.manager, sleep=lambda _: None)
        self.write_row(dict(state, attempts=1, cumulativeAttempts=331, publications=1), Path(c2['destinations']['ledgerRoot']))
        self.assertEqual(self.settle(review), 'V2_ACTIVE_PUBLISHED')
        self.assertEqual(self.manager.calls[-3:], [['daemon-reload'],
                                                   ['disable', '--now', 'ouf-registry-token-' + LOGICAL[:24] + '.service'],
                                                   ['enable', '--now', Path(c2['serviceUnitPath']).name]])

    def test_predecessor_drift_between_prepare_and_install_has_no_effect(self):
        review = self.review()
        authority, attestor = self.authority(review)
        changed = installation.read_object(self.global_fence)
        changed['proposalHash'] = '0' * 64
        self.global_fence.unlink()
        self.f.write(self.global_fence, core.encoded(changed))
        with self.assertRaises(core.Denied):
            upgrade.install(review, authority, attestor, runner=self.manager, sleep=lambda _: None)
        self.assertFalse(Path(review['configuration']['destinations']['installationRoot']).exists())
        self.assertEqual(self.manager.calls, [])

    def test_interrupted_predecessor_attempt_never_stops_the_upgrade(self):
        row = installation.read_object(self.v1ledger / 'state.json')
        for attempt, state in enumerate(('DISPATCHING', 'PUBLISHING'), 1):
            with self.subTest(state=state):
                self.write_row(self.legacy(row, state))
                review, _, result = self.install(self.review(attempt=attempt))
                self.assertEqual(result['retainedCumulativeAttempts'], 330)
                upgrade.switch(review, False)

    def test_approval_is_the_exact_hash_and_nothing_is_asked_on_a_terminal(self):
        from unittest import mock
        f = self.f
        review = self.review()
        root = f.root / 'review-upgrade'
        root.mkdir(mode=0o700)
        path = f.write(root / 'review.json', core.encoded(review))
        delivery = {'sourceManifest': f.config['sourceManifest']}
        key = f.binding(f.signing_key)
        profile = {'keyBindings': {'installer': key, 'attestor': key},
                   'keyRefs': {'installer': 'fixture-installer-key', 'attestor': 'fixture-attestor-key'}}
        # Importable only inside the sealed capsule; it names the site's own files.
        from tools.semantic_registry_operational_owner_v2 import authority as installation_authority
        act = lambda action, sha: upgrade.operator(delivery, [action, str(path), sha], '/unused')
        with mock.patch.object(installation_authority, 'site_profile', return_value=(profile, mock.Mock())), \
                mock.patch.object(installation, 'source_custody', lambda _: None), \
                mock.patch.object(upgrade, 'unit_state', lambda *_: {'ActiveState': 'active'}):
            with self.assertRaisesRegex(core.Denied, 'APPROVED_HASH_IS_NOT_THE_PREPARED_REVIEW'):
                act('upgrade-issue', '0' * 64)
            before = sorted(str(p) for p in f.root.rglob('*'))
            checked = act('upgrade-preflight', core.digest(review))
            self.assertEqual((checked['status'], checked['predecessorCumulativeAttempts'], checked['predecessorAbleToRenew']),
                             ('UPGRADE_PREFLIGHT_PASSED', 330, False))
            self.assertEqual(sorted(str(p) for p in f.root.rglob('*')), before)
            with mock.patch.object(upgrade.time, 'time', lambda: json.loads(f.trust.read_bytes())['keys'][0]['expiresAt'] - 600):
                with self.assertRaisesRegex(core.Denied, 'SIGNING_MANDATE_EXPIRES_TOO_SOON'):
                    act('upgrade-preflight', core.digest(review))
            self.assertFalse(upgrade.effects_begun)
            self.assertTrue(act('upgrade-issue', core.digest(review))['installationAuthorityIssued'])
            self.assertTrue(upgrade.effects_begun)
            self.addCleanup(setattr, upgrade, 'effects_begun', False)
            authority = installation.load_installation_authority(review, str(path))
            self.assertTrue(authority.check())
            with self.assertRaisesRegex(core.Denied, 'UPGRADE_ATTEMPT_ALREADY_USED'):
                act('upgrade-preflight', core.digest(review))

    def test_renewed_upgrade_and_interrupted_transaction_after_expiry(self):
        from unittest import mock
        from tools.semantic_authority_mandates import mandates as M
        from tools.semantic_registry_operational_owner_v2 import authority
        f = self.f
        first, _, _ = self.install()
        self.c1_path, self.c1_sha = upgrade.installed_now(str(self.global_fence))
        anchor = f.trust.read_bytes()
        end = min(k['expiresAt'] for k in json.loads(anchor)['keys'])
        now = max(1799020800, end + 86400)
        key = f.binding(f.signing_key)
        profile = {'keyBindings': dict(installer=key, attestor=key),
                   'keyRefs': dict(installer='fixture-installer-key', attestor='fixture-attestor-key')}
        verification = first['verification']

        def renew(at, until):
            M.write_generation(str(f.mandate_root), verification['trustPolicy'],
                               f.ctx['installationRef'], f.ctx['entityRef'],
                               [dict(keyRef=k, notBefore=at, expiresAt=until, state='ACTIVE')
                                for k in profile['keyRefs'].values()],
                               dict.fromkeys(M.PRECONDITION_FLAGS, True), 'renewal', '1'*64, clock=lambda: at)

        with mock.patch.object(time, 'time', return_value=now) as clock, \
                mock.patch.object(authority, 'site_profile', return_value=(profile, mock.Mock())), \
                mock.patch.object(installation, 'source_custody'), \
                mock.patch.object(upgrade, 'unit_state', return_value={'ActiveState': 'inactive'}), \
                mock.patch.object(upgrade, 'effects_begun', False):
            review = self.review(attempt=2)  # dated predecessor still valid
            root = f.root / 'review-renewed'
            root.mkdir(mode=0o700)
            path = f.write(root / 'review.json', core.encoded(review))
            renew(now-20, now+1799)
            with self.assertRaisesRegex(core.Denied, 'SIGNING_MANDATE_EXPIRES_TOO_SOON'):
                upgrade.issue(review, path)
            self.assertFalse((root / 'authority').exists())
            upgrade.unused_attempt(review)
            renew(now-10, now+3600)
            self.assertEqual(upgrade.preflight(review, path)['signingMandateExpiresAt'], now+3600)
            self.assertTrue(upgrade.issue(review, path)['installationAuthorityIssued'])
            result = upgrade.install(review, *upgrade.signers(review, path), runner=self.manager, sleep=lambda _: None)
            self.assertTrue(result['complete'])
            c = review['configuration']
            installed = Path(c['destinations']['installationRoot'])
            self.assertEqual(installation.read_object(installed / 'installed.json')['attestedAt'], now)
            # Publication recorded, transaction interrupted before writing its outcome.
            ledger = Path(c['destinations']['ledgerRoot'])
            row = installation.read_object(ledger / 'state.json')
            self.write_row(dict(row, attempts=1, cumulativeAttempts=331, publications=1), ledger)
            clock.return_value = now + 7200
            self.assertEqual(guard.InstalledGuard(installed / 'configuration.json', core.digest(c)).prior, 330)
            signers = mock.Mock(side_effect=AssertionError('no new signatures'))
            outcome = upgrade.transaction(review, path, signers, self.manager, lambda _: None)
            self.assertEqual((outcome['status'], outcome['reason']), ('V2_ACTIVE_PUBLISHED', 'UPGRADE_INTERRUPTED'))
            signers.assert_not_called()
            self.assertEqual(f.trust.read_bytes(), anchor)

    def test_upgrade_of_an_already_upgraded_and_blocked_installation(self):
        first, _, _ = self.install()
        c2 = first['configuration']
        ledger = Path(c2['destinations']['ledgerRoot'])
        row = installation.read_object(ledger / 'state.json')
        row.update(attempts=5, cumulativeAttempts=335, publications=4)
        self.write_row(self.legacy(row, 'BLOCKED'), ledger)
        path, sha = upgrade.installed_now(str(self.global_fence))
        self.assertEqual((path, sha), (c2['destinations']['installationRoot'] + '/configuration.json', core.digest(c2)))
        self.c1_path, self.c1_sha = path, sha
        second, _, result = self.install(self.review(attempt=2))
        self.assertEqual(result['retainedCumulativeAttempts'], 335)
        c3 = second['configuration']
        # Same egress as before, carried by the unit itself and not by a drop-in.
        allowed = [[line for line in x['serviceUnit']['body'].split('\n') if line.startswith('IPAddressAllow=')] for x in (first, second)]
        self.assertEqual(allowed[0], allowed[1])
        self.assertEqual(len(allowed[1]), 2)
        self.assertEqual((c3['ownerInputs'], c3['commonLockIdentity']), (c2['ownerInputs'], c2['commonLockIdentity']))
        self.assertEqual(c3['policy']['failure_delays'], [1, 2, 4, 8, 16, 32, 60])
        self.assertIn('\nStartLimitIntervalSec=0\n', second['serviceUnit']['body'])
        self.assertIn('\nRestart=always\n', second['serviceUnit']['body'])
        self.assertNotIn('StartLimitBurst', second['serviceUnit']['body'])
        owner = guard.InstalledGuard(c3['destinations']['installationRoot'] + '/configuration.json', core.digest(c3))
        self.assertEqual(owner.prior, 335)
        with self.assertRaises(core.Denied):
            guard.InstalledGuard(path, sha)
        # The new worker really publishes, starting from a blocked predecessor.
        from tools.semantic_registry_operational_owner_v2 import adapter, store
        policy = core.RenewalPolicy(**dict(c3['policy'], failure_delays=tuple(c3['policy']['failure_delays'])))
        state = store.Store(c3['destinations']['ledgerRoot'])
        self.addCleanup(state.close)
        clock = lambda: (Path('/proc/sys/kernel/random/boot_id').read_text().strip(), time.time(), time.monotonic())
        with owner.invocation(), state.invocation():
            worker = core.Worker(state, adapter.NativeAdapter(owner, state, clock), policy, core.digest(c3), sha, 335, clock)
            worker.start()
            row = worker.step()
        self.assertEqual((row['state'], row['cumulativeAttempts']), ('OPERATIONAL', 336))

    def test_unpublished_successor_gives_way_to_a_predecessor_that_can_serve(self):
        self.write_row(self.legacy(installation.read_object(self.v1ledger / 'state.json'), 'READY'))
        review, _, _ = self.install()
        self.assertEqual(self.settle(review), 'PREDECESSOR_BACK_IN_SERVICE')
        self.assertEqual(installation.read_object(self.global_fence), self.c1['fenceBinding']['value'])
        self.assertIsNotNone(self.v1_guard())
        with self.assertRaises(core.Denied):
            guard.InstalledGuard(review['configuration']['destinations']['installationRoot'] + '/configuration.json',
                                 core.digest(review['configuration']))
        # Settling again changes nothing, and the next attempt uses new roots.
        self.assertEqual(self.settle(review), 'PREDECESSOR_BACK_IN_SERVICE')
        second, _, result = self.install(self.review(attempt=2))
        self.assertNotEqual(review['configuration']['destinations'], second['configuration']['destinations'])
        self.assertEqual(result['retainedCumulativeAttempts'], 330)
        self.assertEqual(self.settle(review), 'SUPERSEDED_BY_A_LATER_ATTEMPT')
        self.assertEqual(self.manager.calls[-1], ['enable', '--now', Path(second['serviceUnit']['path']).name])

    def test_predecessor_that_cannot_serve_leaves_the_complete_successor_trying(self):
        review, _, _ = self.install()  # the fixture's predecessor is BLOCKED
        c2 = review['configuration']
        self.assertEqual(self.settle(review), 'V2_KEPT_NOT_YET_PUBLISHED')
        self.assertIsNotNone(guard.InstalledGuard(c2['destinations']['installationRoot'] + '/configuration.json', core.digest(c2)))
        self.assertEqual(installation.read_object(self.global_fence), c2['fenceBinding']['value'])
        # Nothing better exists when the successor was not completed either.
        Path(c2['destinations']['installationRoot'], 'installation-result.json').unlink()
        # and then there is no final outcome: the temporary unit keeps trying.
        with self.assertRaisesRegex(core.Denied, 'PREDECESSOR_NOT_YET_BACK_IN_SERVICE'):
            self.settle(review)
        # A healthy one that is slow to return is tried again, not given up.
        self.write_row(self.legacy(installation.read_object(self.v1ledger / 'state.json'), 'READY'))
        with self.assertRaisesRegex(core.Denied, 'PREDECESSOR_NOT_YET_BACK_IN_SERVICE'):
            self.settle(review, serving=False)

    def test_stale_claim_of_an_equal_or_later_attempt_never_leaves_no_owner(self):
        self.write_row(self.legacy(installation.read_object(self.v1ledger / 'state.json'), 'READY'))
        review = self.review(attempt=2)
        upgrade.unused_attempt(review)
        claim = self.parent / upgrade.claim_name(dict(review, attempt=4))
        self.f.write(claim, b'{}')
        with self.assertRaisesRegex(core.Denied, 'UPGRADE_ATTEMPT_ALREADY_USED_PREPARE_ATTEMPT_5'):
            upgrade.unused_attempt(review)
        # Even past preflight, the claim's number decides nothing: the fence does.
        self.install(review)
        self.assertEqual(self.settle(review), 'PREDECESSOR_BACK_IN_SERVICE')
        self.assertIn(['start', Path(self.c1['serviceUnitPath']).name], self.manager.calls)

    def test_refused_attempt_also_leaves_the_named_owner_enabled(self):
        self.assertEqual(self.settle(self.review()), 'REFUSED_NOTHING_CHANGED')
        self.assertEqual(self.manager.calls[-1], ['enable', '--now', Path(self.c1['serviceUnitPath']).name])

    def test_token_published_but_not_recorded_counts_as_published(self):
        review, _, _ = self.install()
        ledger = Path(review['configuration']['destinations']['ledgerRoot'])
        row = installation.read_object(ledger / 'state.json')
        self.assertFalse(upgrade.published(review))
        token = self.f.write(self.f.output / 'token.jwt', b'DISPOSABLE', 0o440)
        self.write_row(dict(row, candidateHash=hashlib.sha256(token.read_bytes()).hexdigest(), candidateExpiresWall=time.time() + 300), ledger)
        self.assertTrue(upgrade.published(review))

    def test_damaged_predecessor_ledger_is_really_read_and_never_stops_the_upgrade(self):
        whole = (self.v1ledger / 'state.json').read_bytes()
        self.assertEqual(upgrade.retained_counter(self.c1), (330, False))
        for attempt, raw in enumerate((b'', whole[:50], b'{}', None), 1):
            with self.subTest(raw=raw):
                self.damage(raw)
                self.assertEqual(upgrade.retained_counter(self.c1), (321, False))
                review, _, result = self.install(self.review(attempt=attempt))
                self.assertEqual(result['retainedCumulativeAttempts'], 321)
                upgrade.switch(review, False)
        (self.v1ledger / 'invocation.lock').unlink()
        with self.assertRaisesRegex(core.Denied, 'PREDECESSOR_LEDGER_LOCK_MISSING'):
            upgrade.retained_counter(self.c1)

    def test_scope_is_bound_to_the_exact_review(self):
        review = self.review()
        scope = installation.review_scope(review)
        self.assertEqual(scope['reviewHash'], core.digest(review))
        tampered = copy.deepcopy(review)
        tampered['configuration']['policy'] = dict(tampered['configuration']['policy'], maximum_attempts_per_hour=999)
        with self.assertRaises(core.Denied):
            installation.review_scope(tampered)


if __name__ == '__main__':
    unittest.main()
