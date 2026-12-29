"""D-028/029/031: temporary Ed25519 keys, no service, socket or site inputs."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools/semantic_cohort_admission/cohort-draft')]
from tools.semantic_authority_mandates import mandates as M
from tools.semantic_registry_operational_owner_v2 import core, durable, guard, installation
from tools.semantic_provider_deployment_signing import ExistingEd25519Signer
from tools.semantic_provider_preexec import PreexecDenied

NOW = 1799020800  # 2027-01-04 UTC
END = 1798908417  # generation zero
INTENT, APPROVAL, RECEIPT = 'DEPLOYMENT_INTENT', 'FINAL_DEPLOYMENT_APPROVAL', 'CREATION_ATTESTATION'


def binding(path):
    return {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


class Mandates(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.ledger = self.root / 'base'
        self.ledger.mkdir(mode=0o700)
        openssl = Path(shutil.which('openssl')).resolve()
        self.ctx = dict(installationRef='site', entityRef='entity', intentIssuerRef='installer',
                        approvalIssuerRef='installer', attestorRef='attestor')
        self.keys, keys = {}, []
        for name, roles in [('installer', [INTENT, APPROVAL]), ('attestor', [RECEIPT])]:
            key = self.root / (name + '.pem')
            subprocess.check_call([str(openssl), 'genpkey', '-algorithm', 'ED25519', '-out', str(key)])
            key.chmod(0o600)
            self.keys[name] = binding(key)
            public = subprocess.check_output([str(openssl), 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'])
            keys.append(dict(keyRef=name, issuerRef=name, roles=roles, publicKey=public[12:].hex(),
                             notBefore=END-86400, expiresAt=END, state='ACTIVE'))
        self.anchor = self.write('anchor.json', core.encoded(dict(schema=M.BASE_ANCHOR_SCHEMA,
                                 installationRef='site', entityRef='entity', keys=keys)))
        self.v = dict(trustPolicy=binding(self.anchor), context=self.ctx, mandateLedgerRoot=str(self.ledger),
                      openssl=dict(binding(openssl), version=subprocess.check_output([str(openssl), 'version']).decode().split()[1]))
        self.clock = patch.object(time, 'time', return_value=NOW).start()
        self.addCleanup(patch.stopall)
        self.review = dict(verification=self.v, maximumInstallationSeconds=900)
        patch.object(installation, 'review_scope', return_value={'reviewHash': core.digest(self.review)}).start()

    def write(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o600)
        return path

    def renew(self, **changes):
        entries = [dict(keyRef=name, state='ACTIVE', notBefore=END-100, expiresAt=NOW+3600) for name in self.keys]
        value = dict(schema=M.LEDGER_SCHEMA, generation=1, anchor=self.v['trustPolicy'], installationRef='site',
                     entityRef='entity', previousSha256=None, issuedAt=END-100, issuerRef='renewal',
                     preconditions=dict.fromkeys(M.PRECONDITION_FLAGS, True) | {'evidenceSha256': '1'*64},
                     mandates=entries)
        value.update(changes)
        self.write('base/1.json', core.encoded(value))
        return value

    def sign(self, verifier, raw, role, owner):
        scope = dict(role=role, issuerRef=owner, installationRef='site', entityRef='entity')
        signature = ExistingEd25519Signer(self.keys[owner], owner, verifier, scope).sign(raw)
        return self.write(hashlib.sha256(raw).hexdigest()+'.'+role+'.json', signature)

    def issue(self, issued=NOW, length=900):
        verifier = guard.authenticator(self.v, self.root)
        raw = core.encoded(dict(schema=installation.AUTHORITY_SCHEMA, scope=installation.review_scope(self.review),
                           issuedAt=issued, expiresAt=issued+length, installationRef='site', entityRef='entity',
                           automaticReplayAllowed=False, budgetReset=False, releaseAcceptance=False))
        human = dict(schema=installation.HUMAN_SCHEMA, reviewHash=core.digest(self.review), decision=installation.DECISION,
                     state='ACTIVE', issuedAt=issued, expiresAt=issued+length, authorityHash=hashlib.sha256(raw).hexdigest())
        path = self.write('human.json', core.encoded(human))
        for role in (INTENT, APPROVAL):
            self.sign(verifier, raw, role, 'installer')
        return installation.SignedInstallation(self.review, raw, binding(path), core.digest(human), verifier)

    def test_renewed_signatures_receipt_and_expiry(self):
        before = self.anchor.read_bytes()
        self.renew()
        approval = self.issue()
        receipt = core.encoded(dict(attestedAt=NOW, authorityHash=hashlib.sha256(approval.raw).hexdigest()))
        self.sign(approval.verifier, receipt, RECEIPT, 'attestor')
        self.assertTrue(approval.check())
        self.clock.return_value = NOW+900
        with self.assertRaisesRegex(core.Denied, 'FRESH_EXACT'):
            approval.check()
        self.assertTrue(durable.verify_receipt(receipt, NOW, self.v, self.root, approval.verifier, lambda: NOW+7200))
        self.assertEqual(self.anchor.read_bytes(), before)

    def test_refuse_missing_expired_revoked_forged_and_other_role(self):
        entries = self.renew()['mandates']
        for name, changes in [('missing', None), ('expired', dict(mandates=[dict(entries[0], expiresAt=NOW), entries[1]])),
                              ('revoked', dict(mandates=[entries[0], dict(entries[1], state='REVOKED')])),
                              ('forged', dict(previousSha256='0'*64)), ('other role', dict(mandates=entries[1:])),
                              ('attestor short', dict(mandates=[entries[0], dict(entries[1], expiresAt=NOW+899)]))]:
            with self.subTest(name=name):
                if changes is None:
                    (self.ledger / '1.json').unlink()
                else:
                    self.renew(**changes)
                with self.assertRaises((core.Denied, M.MandateDenied, PreexecDenied)):
                    self.issue()

    def test_no_retroactive_approval_or_longer_window(self):
        self.renew(issuedAt=NOW)
        with self.assertRaisesRegex(core.Denied, 'WHOLE_INSTALLATION_WINDOW'):
            self.issue(issued=NOW-1)
        with self.assertRaisesRegex(core.Denied, 'FRESH_EXACT'):
            self.issue(length=901)

    def test_recheck_each_signature_and_revocation(self):
        entries = self.renew()['mandates']
        approval = self.issue()
        for role in (INTENT, APPROVAL):
            path = next(self.root.glob('*.'+role+'.json'))
            saved = path.read_bytes()
            path.write_bytes(core.encoded(dict(json.loads(saved), signature='0'*128)))
            with self.assertRaisesRegex(PreexecDenied, 'DETACHED_SIGNATURE_INVALID'):
                approval.check()
            path.write_bytes(saved)
        self.renew(mandates=[dict(entries[0], state='REVOKED'), entries[1]])
        with self.assertRaises((core.Denied, M.MandateDenied)):
            approval.check()

    def test_old_dated_receipt_survives_renewal_but_never_revocation(self):
        self.clock.return_value = END-500
        raw = core.encoded(dict(attestedAt=END-500))
        verifier = guard.authenticator(self.v, self.root)
        self.sign(verifier, raw, RECEIPT, 'attestor')
        self.clock.return_value = NOW
        entries = self.renew()['mandates']
        self.assertTrue(durable.verify_receipt(raw, END-500, self.v, self.root, verifier, time.time))
        self.renew(mandates=[entries[0], dict(entries[1], state='REVOKED')])
        with self.assertRaisesRegex(core.Denied, 'ATTESTOR_KEY_REVOKED'):
            durable.verify_receipt(raw, END-500, self.v, self.root, verifier, time.time)
