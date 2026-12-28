"""Renewable authority checks using the temporary installation fixture."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import test_installation_mandates as fixture
from test_installation_mandates import (APPROVAL, RECEIPT, NOW, M, PreexecDenied, binding, core, guard)


class Authority(unittest.TestCase):
    def setUp(self):
        self.f = fixture.Mandates()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_no_undated_fallback_or_changed_anchor(self):
        missing = dict(self.f.v)
        del missing['mandateLedgerRoot']
        with self.assertRaisesRegex(core.Denied, 'BASE_MANDATE_LEDGER_REQUIRED'):
            guard.authenticator(missing, self.f.root)
        self.f.renew()
        self.f.anchor.write_bytes(self.f.anchor.read_bytes() + b' ')
        with self.assertRaisesRegex(M.MandateDenied, 'MANDATE_ANCHOR_REVOKED_OR_CHANGED'):
            self.f.issue()

    def test_role_and_ledger_change_during_signing(self):
        self.f.renew()
        verifier = guard.authenticator(self.f.v, self.f.root)
        with self.assertRaises((core.Denied, M.MandateDenied, PreexecDenied)):
            self.f.sign(verifier, b'{}', RECEIPT, 'installer')
        original = verifier.verify

        def change(*args):
            original(*args)
            self.f.renew(issuerRef='changed')  # windows identical, ledger changed

        with patch.object(verifier, 'verify', change):
            with self.assertRaisesRegex(core.Denied, 'MANDATE_LEDGER_CHANGED'):
                self.f.sign(verifier, b'{}', APPROVAL, 'installer')

    def test_public_preparation_and_binding(self):
        from tools.semantic_registry_operational_owner_v2 import authority
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'semantic_policy_token_owner'))
        self.addCleanup(sys.path.pop, 0)
        from tools.semantic_policy_token_owner import iam_governance_intake as governance
        profile = dict(schema='ouf.semantic-existing-installation-authority-bindings.v1',
                       authorities=self.f.ctx, policyBinding=self.f.v['trustPolicy'],
                       keyRefs={name: name for name in self.f.keys}, keyBindings=self.f.keys)
        source = binding(self.f.write('profile.json', core.encoded(profile)))
        programs = dict(python=source, docker=source, openssl=self.f.v['openssl'])
        inputs = dict(authorityProfile=source, trustPolicy=self.f.v['trustPolicy'], context=self.f.ctx,
                      executables=programs, stdlibHash='1'*64, stdlibFileCount=1)
        self.f.renew()
        with patch.multiple(governance, PROFILE=source, POLICY=self.f.v['trustPolicy'], CONTEXT=self.f.ctx), \
                patch.object(authority, 'MANDATE_LEDGER_ROOT', str(self.f.ledger)), \
                patch.object(governance, 'public_input', lambda item: Path(item['path']).read_bytes()):
            actual, policy = authority.authority_metadata(inputs)
            self.assertEqual(actual, profile)
            self.assertEqual([k['expiresAt'] for k in policy['keys']], [NOW+3600]*2)
            with self.assertRaises(core.Denied):
                authority.authority_metadata(inputs, dict(self.f.v, mandateLedgerRoot=str(self.f.root)))
            with self.assertRaises(core.Denied):
                authority.authority_metadata(dict(inputs, trustPolicy=source))
            self.f.clock.return_value = NOW+3600
            with self.assertRaises((core.Denied, M.MandateDenied)):
                authority.authority_metadata(inputs)
