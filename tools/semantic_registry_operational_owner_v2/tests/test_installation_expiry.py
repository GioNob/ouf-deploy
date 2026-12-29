"""Offline mandate boundaries. Synthetic records, no keys, native calls or site inputs."""
from contextlib import nullcontext
from pathlib import Path
import stat
import sys
import tempfile
import time
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools/semantic_cohort_admission/cohort-draft')]
stub_fcntl = sys.platform == 'win32' and 'fcntl' not in sys.modules
if stub_fcntl:
    sys.modules['fcntl'] = ModuleType('fcntl')
try:
    from tools import semantic_provider_deployment_authentication as auth
    from tools import semantic_provider_deployment_signing as signing
    from tools.semantic_authority_mandates import mandates as M
    from tools.semantic_registry_operational_owner_v2 import authority, core, guard, installation, upgrade
finally:
    if stub_fcntl:
        del sys.modules['fcntl']

END = 1798908417  # 2027-01-02 16:46:57 UTC


class Expiry(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base = self.root / 'base'
        self.base.mkdir()
        ctx = dict(installationRef='site', entityRef='entity', intentIssuerRef='installer',
                   approvalIssuerRef='installer', attestorRef='attestor')
        keys = [dict(keyRef=name, issuerRef=name, roles=roles, publicKey=byte * 64,
                     notBefore=END-86400, expiresAt=END, state='ACTIVE')
                for name, roles, byte in [('installer', ['DEPLOYMENT_INTENT', 'FINAL_DEPLOYMENT_APPROVAL'], '1'),
                                          ('attestor', ['CREATION_ATTESTATION'], '2')]]
        anchor = dict(schema=M.BASE_ANCHOR_SCHEMA, installationRef='site', entityRef='entity', keys=keys)
        path = self.root / 'anchor.json'
        path.write_bytes(core.encoded(anchor))
        self.v = dict(trustPolicy=dict(path=str(path), sha256=core.digest(anchor)), context=ctx,
                      mandateLedgerRoot=str(self.base), openssl={})
        self.clock = self.enterContext(patch.object(time, 'time', return_value=END-899))
        self.enterContext(patch.multiple(M, private_bytes=lambda path, *args: path.read_bytes(),
                                         ledger_directory=Path.stat))
        # Replace native bindings and POSIX custody, retaining the existing-directory requirement.
        def initialize(verifier, binding, directory, openssl, clock):
            self.assertTrue(Path(directory).is_dir())
            verifier.policy_binding, verifier.signature_directory = binding, Path(directory)
            verifier.clock, verifier.budget = clock, None
        self.enterContext(patch.object(auth.DetachedAuthenticator, '__init__', initialize))
        self.enterContext(patch.object(authority, 'site_profile', return_value=({}, Mock())))

    def test_899_seconds_refused_before_exclusive_claim(self):
        review = dict(verification=self.v, logicalOwnerScopeHash='a'*64,
                      configuration=dict(policy=dict(maximum_attempts_per_hour=120),
                                         destinations=dict(installationRoot=str(self.root / 'installed'))))
        path = self.root / 'review.json'
        tty = Mock(O_RDWR=2, O_NOCTTY=0, O_NOFOLLOW=0)
        tty.fstat.return_value.st_mode = stat.S_IFCHR
        tty.read.side_effect = [c.encode() for c in 'APPROVO ' + core.digest(review) + '\n']
        tty.mkdir.side_effect = lambda name, mode, dir_fd: (dir_fd / name).mkdir()

        def exclusive(parent, name, raw):
            with (parent / name).open('xb') as stream:
                stream.write(raw)

        inputs = dict(review=dict(authorityInputs={}))
        with patch.dict(sys.modules, termios=Mock()), patch.multiple(
                installation, os=tty, directory=nullcontext, new_file=exclusive,
                rebuild_review=Mock(return_value=inputs), source_custody=Mock(),
                read_object=Mock(return_value=review), review_scope=Mock(return_value={})):
            with self.assertRaisesRegex(core.Denied, 'WHOLE_INSTALLATION_WINDOW'):
                installation.issue_installation(review, path)
        self.assertFalse((self.root / ('operational-issue-' + 'a'*64 + '.claim.json')).exists())
        self.assertFalse((self.root / 'authority').exists())

    def renew(self):
        record = dict(schema=M.LEDGER_SCHEMA, generation=1, anchor=self.v['trustPolicy'],
                      installationRef='site', entityRef='entity', previousSha256=None,
                      issuedAt=END-100, issuerRef='renewal',
                      preconditions=dict.fromkeys(M.PRECONDITION_FLAGS, True) | {'evidenceSha256': '3'*64},
                      mandates=[dict(keyRef=name, state='ACTIVE', notBefore=END-100, expiresAt=END+3600)
                                for name in ('installer', 'attestor')])
        (self.base / '1.json').write_bytes(core.encoded(record))

    def test_initial_window_at_expiry(self):
        def check(now):
            self.clock.return_value = now
            verifier = authority.InstallationAuthenticator(self.v, self.root, self.v['openssl'])
            verifier.check_window(now, now+900)

        check(END-900)
        with self.assertRaisesRegex(core.Denied, 'WHOLE_INSTALLATION_WINDOW'):
            check(END-1)
        for now in (END, END+1):
            with self.assertRaisesRegex(M.MandateDenied, 'ACTIVE_MANDATE_REQUIRED'):
                check(now)
        self.renew()
        for now in (END-1, END, END+1):
            check(now)

    def test_upgrade_preflight_margin_and_expiry_after_rebind(self):
        paths = dict(installationRoot=str(self.root / 'new'), ledgerRoot=str(self.root / 'ledger'))
        review = dict(verification=self.v, authorityInputs={}, attempt=1, maximumInstallationSeconds=900,
                      configuration=dict(destinations=paths, serviceUnitPath=str(self.root / 'unit')),
                      predecessor=dict(unit=dict(path='old')))
        refs = dict(installer='installer', attestor='attestor')
        profile = dict(keyRefs=refs, keyBindings={name: dict(path=name) for name in refs})

        def signer(binding, ref, verifier, scope):
            public = bytes.fromhex(('1' if ref == 'installer' else '2') * 64)
            return Mock(key={'path': ref}, native=Mock(return_value=auth.DER_PREFIX + public))

        def check(now):
            self.clock.return_value = now
            return upgrade.preflight(review, self.root / 'review.json')['signingMandateExpiresAt']

        with patch.object(authority, 'site_profile', return_value=(profile, Mock())), \
                patch.object(signing, 'ExistingEd25519Signer', signer), patch.object(guard, 'observed_openssl'), \
                patch.multiple(installation, source_custody=Mock(), key_isolation=Mock()), \
                patch.multiple(upgrade, rebind=Mock(return_value={'configuration': {}}), unused_attempt=Mock(),
                               retained_counter=Mock(return_value=(321, True)), unit_state=Mock(),
                               transaction_unit=Mock(return_value=(self.root / 'transaction', ''))):
            self.assertEqual(check(END-1800), END)
            for now in (END-1799, END-1):
                with self.assertRaisesRegex(core.Denied, 'SIGNING_MANDATE_EXPIRES_TOO_SOON'):
                    check(now)
            for now in (END, END+1):
                with self.assertRaisesRegex(M.MandateDenied, 'ACTIVE_MANDATE_REQUIRED'):
                    check(now)
            self.renew()
            for now in (END-1, END, END+1):
                self.assertEqual(check(now), END+3600)

    def test_interrupted_upgrade_after_expiry_settles_without_new_signatures(self):
        self.clock.return_value = END+1
        paths = dict(installationRoot=str(self.root / 'new'), ledgerRoot=str(self.root / 'ledger'))
        review = dict(attempt=1, logicalOwnerScopeHash='a'*64, serviceUnit=dict(path='new.service'),
                      configuration=dict(destinations=paths, fenceBinding=dict(value='new')),
                      predecessor=dict(unit=dict(path='old.service'), globalFence=dict(path='fence', value='old')))
        (self.root / upgrade.claim_name(review)).touch()
        signers, forward = Mock(), Mock()
        with patch.multiple(installation, directory=nullcontext, read_object=Mock(return_value='new')), \
                patch.multiple(upgrade, os=Mock(path=upgrade.os.path, O_RDWR=2, O_CREAT=1, O_NOFOLLOW=0, O_CLOEXEC=0),
                               fcntl=Mock(), effects_begun=False, systemctl=Mock(), forward=forward,
                               _read=Mock(return_value={'publications': 1}), put=Mock(), remove_transaction_unit=Mock()):
            outcome = upgrade.transaction(review, self.root / 'review.json', signers, runner=Mock())
        signers.assert_not_called()
        forward.assert_called_once()
        self.assertEqual(outcome['status'], 'V2_ACTIVE_PUBLISHED')
        self.assertEqual(outcome['reason'], 'UPGRADE_INTERRUPTED')

    def test_predecessor_undated_v1_and_dated_v2_with_and_without_renewal(self):
        (self.root / 'receipt-signatures').mkdir()
        for renewed in (False, True):
            if renewed:
                self.renew()
            for dated in (False, True):
                for now in (END-1, END, END+1):
                    with self.subTest(renewed=renewed, dated=dated, now=now):
                        self.clock.return_value = now
                        if dated or now < END:
                            self.predecessor(dated)
                        else:
                            with self.assertRaisesRegex(auth.PreexecDenied, 'ACTIVE_LOCAL_ROLE_MANDATE_REQUIRED'):
                                self.predecessor(dated)

    def predecessor(self, dated):
        verification = dict(self.v)
        if not dated:
            del verification['mandateLedgerRoot']
        config = dict.fromkeys(upgrade.CONFIG_KEYS)
        config.update(schema='ouf.registry-operational-token-configuration.v1', priorControlledAttempts=321,
                      verification=verification, serviceUnitPath='unit', ownerInputs=dict(iamProfile=dict(peer_addresses=[])),
                      destinations=dict(installationRoot=str(self.root), commonInvocationLock=self.v['trustPolicy']['path']),
                      fenceBinding=dict(path='fence', value=dict(active=True)))
        sha = core.digest(config)
        unit = ('--configuration-sha256 ' + sha + '\n').encode()
        receipt = dict(schema=upgrade.V2_RECEIPT_SCHEMA if dated else upgrade.V1_RECEIPT_SCHEMA,
                       complete=True, configurationHash=sha, serviceUnitPath='unit', serviceUnitHash='4'*64)
        if dated:
            receipt['attestedAt'] = END-500
        signature = core.encoded(dict(schema='ouf.semantic-deployment-detached-signature.v1',
                                      algorithm='Ed25519', keyRef='attestor',
                                      role='CREATION_ATTESTATION', issuerRef='attestor', installationRef='site',
                                      entityRef='entity', payloadHash=core.digest(receipt), signature='0'*128))

        def read(path, *args, **kwargs):
            if Path(path).name == 'installed.json':
                return core.encoded(receipt)
            if path == 'unit':
                return unit
            if path == Path(verification['trustPolicy']['path']):
                return path.read_bytes()
            return signature

        with patch.object(installation, 'read_object', side_effect=[config, {'active': True}, {'active': True}]), \
                patch.multiple(guard, protected_file=read, observed_openssl=Mock(), lock_custody=Mock()), \
                patch.object(upgrade, 'projection_allowlist'), patch.object(auth, 'private_bytes', read), \
                patch.object(auth.DetachedAuthenticator, 'verify') as crypto:
            upgrade.predecessor(self.root / 'configuration.json', sha, 'global')
            crypto.assert_called_once()
