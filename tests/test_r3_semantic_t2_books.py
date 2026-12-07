"""Offline round trip and delivery verification of Semantic T2 issue/upgrade."""

from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import patch

import test_semantic_provider_r3_adapter_transition as d115
import test_semantic_provider_r3_v12 as v12

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.semantic_provider_r3 import semantic_t2 as T2, semantic_identity_v25 as S


def load_controller(sources, path, name):
    controller = ModuleType(name)
    controller.__file__ = str(ROOT / path)
    controller.__package__ = name.rpartition('.')[0]
    exec(compile(sources[path], controller.__file__, 'exec'), controller.__dict__)
    return controller


class SemanticT2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d115.setUpModule()
        overlay = runpy.run_path(str(ROOT / 'scripts/semantic_t2_book_sources.py'))['variant']
        sources = overlay(d115.candidate_sources())
        cls.composer = load_controller(sources, 'tools/semantic_provider_r3/compose.py',
                                       'tools.semantic_provider_r3.t2_composer')
        cls.issuer = load_controller(sources, 'scripts/issue-semantic-provider-operation-authorization.py',
                                      't2_issuer')
        cls.upgrade = load_controller(sources, 'tools/semantic_provider_r3/upgrade.py',
                                        'tools.semantic_provider_r3.t2_upgrade')
        cls.issuer.C = cls.upgrade.C = cls.composer

    def inputs(self, sequence, base, retained):
        C = self.composer
        original = C.document(retained['files']['semanticProfile'])
        selected = {'schema': 'ouf.semantic-provider-r3-semantic-t2.v1', 'sequence': sequence,
                    'base': C.document(base['authorization']), 'originalProfile': original,
                    'originalCid': '1' * 64, 'selectedCid': ('2' if sequence == 41 else '1') * 64}
        profile = {**original, 'image': 'sha256:' + '3' * 64, 'configurationSha256': '4' * 64} if sequence == 41 else original
        return {**retained, 'files': {**retained['files'], T2.INPUT: C.canonical(selected),
                                      'semanticProfile': C.canonical(profile)}}

    def head(self, result):
        C = self.composer
        auth = C.document(result['authorization'])
        return dict(sequence=auth['sequence'], decision=auth['decision'], authorization=auth,
                    sha256=C.sha(result['authorization']))

    def test_issue_and_upgrade_round_trip_preserve_d115(self):
        C = self.composer
        for quota in (False, True):
            origin, retained, _ = d115.fixture(quota)
            base = d115.composed(retained, origin, 40)
            baseline = previous = self.head(base)
            for number in (41, 42):
                with self.subTest(quota=quota, sequence=number):
                    inputs = self.inputs(number, base, retained)
                    self.assertTrue(C.input_set(**inputs))
                    result = self.issuer.compose_next(inputs, previous, baseline['authorization']['issuedAt'])
                    selected = self.head(result)
                    roles = selected['authorization']['roles']
                    for role in C.ROLES:
                        for field in ('containerId', 'imageManifestDigest', 'framePolicySha256', 'rootfsSealSha256', 'tableName'):
                            self.assertEqual(roles[role][field], baseline['authorization']['roles'][role][field])
                    self.assertEqual(selected['authorization']['acceptanceSha256'], baseline['authorization']['acceptanceSha256'])
                    self.assertEqual(selected['authorization']['lease'], baseline['authorization']['lease'])
                    self.assertEqual(selected['authorization']['supersedes'], previous['sha256'])
                    self.assertFalse(any(path.startswith('registry/') for path in result['documents']))
                    self.assertEqual(roles['southbound']['transportSha256'] ==
                                     baseline['authorization']['roles']['southbound']['transportSha256'], number == 42)
                    if not quota:
                        fixture = v12.NativeBindingsAndUpgrade().observation_fixture
                        prior_result = base if number == 41 else forward
                        with patch.object(v12, 'U', self.upgrade), fixture((inputs, prior_result, result), version=number) as (args, *_), \
                                patch.object(T2, 'observe', return_value={'containerId': '2' * 64}), \
                                patch.object(S, 'semantic_kernel'):
                            args.adapter_transition = False
                            proposal, recomposed = self.upgrade.observe(args)
                        self.assertEqual(proposal['compositionInputHashes'], result['inputHashes'])
                        self.assertEqual(recomposed['authorization'], result['authorization'])
                        self.assertFalse(any('/registry/' in row['path'] for row in proposal['writes']['files']))
                    forward, previous = result, selected

    def test_quota_plan_and_return_from_composed_t2_41(self):
        from tools.semantic_provider_routes import quota_b1 as B, quota_migration as M, routes as R

        C = d115.C
        origin, retained, _ = d115.fixture()
        base = d115.composed(retained, origin, 40)
        t2 = self.inputs(41, base, retained)
        predecessor = self.issuer.compose_next(t2, self.head(base), self.head(base)['authorization']['issuedAt'])
        previous = self.head(predecessor)['authorization']
        self.assertEqual(previous['sequence'], 41)
        M.require_v40_lease(previous)
        g3 = previous['lease'] | {'generation': 3, 'projection': C.A.LEASE_G3_PROJECTION,
                                  'footprint': previous['lease']['leaseStructureHash']}
        with self.assertRaisesRegex(R.Held, 'QUOTA_G3_BOOT_REBIND_REQUIRED'):
            M.require_v40_lease(previous | {'lease': g3})
        B.check_recipe_binding(C.document(t2['files']['adapterB1']), C.document(t2['files']['acceptance']),
                               B.D115_RECIPE_REVISION, 'QUOTA_B1_PREDECESSOR_RECIPE_DRIFT')

        # Use the actual 41 T2 profile and remove the transition-only controls
        # of the preceding D-115 and T2 operations from the new input index.
        inputs = {**t2, 'files': {key: t2['files'][key] for key in C.DATA_INPUTS_V25}}
        forward, returning, receipt, _, _ = d115.quota_fixture.Migration().quota_inputs(inputs, predecessor)
        prior = receipt['plan']['predecessor']['cids']

        def plan(files, head, sequence):
            M.check_book_selection(receipt['plan'], files['acceptance'], sequence)
            selected = {role: row['containerId'] for role, row in C.document(files['acceptance'])['roles'].items()}
            self.assertEqual(d115.U.quota_pair(receipt, self.head(head)['authorization'], selected, sequence),
                             'forward' if sequence == 42 else 'return')
            return C.compose(inputs | {'files': files}, sequence, sequence=sequence,
                             supersedes=C.sha(head['authorization']))

        switched = plan(forward, predecessor, 42)
        self.assertEqual(plan(forward, predecessor, 42), switched)
        restored = plan(returning, switched, 43)
        self.assertEqual(plan(returning, switched, 43), restored)
        returned = C.A.validate(restored['authorization'])
        self.assertEqual(returned['lease'], previous['lease'])
        self.assertEqual(returned['acceptanceSha256'], previous['acceptanceSha256'])
        self.assertEqual({role: row['containerId'] for role, row in returned['roles'].items()}, prior)
        for document in ('documents/southbound/frame-policy.json', 'documents/southbound/transport.json'):
            self.assertEqual(restored['documents'][f'versions/43/{document}'],
                             predecessor['documents'][f'versions/41/{document}'])
        for sequence, files in ((42, returning), (43, forward)):
            with self.subTest(sequence=sequence), self.assertRaisesRegex(R.Held, 'QUOTA_BOOK_SELECTION_DRIFT'):
                M.check_book_selection(receipt['plan'], files['acceptance'], sequence)

    def test_refuses_drift_and_wrong_return_cid(self):
        C = self.composer
        origin, retained, _ = d115.fixture()
        base = d115.composed(retained, origin, 40)
        previous = self.head(base)
        inputs = self.inputs(41, base, retained)
        for key, mutate, reason in (
            (T2.INPUT, lambda d: d['base']['roles']['adapter'].update(containerId='5' * 64), T2.DRIFT),
            (T2.INPUT, lambda d: d.update(selectedCid=d['originalCid']), T2.PEER),
            ('semanticProfile', lambda d: d.update(containerName='foreign-semantic'), T2.PEER),
            ('settings', lambda d: d['runtimeBinding'].update(path='/usr/bin/other-runc'), T2.DRIFT),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(C.A.OperationDenied, reason):
                self.issuer.compose_next(d115.change_input(inputs, key, mutate), previous, previous['authorization']['issuedAt'])
        valid = self.issuer.compose_next(inputs, previous, previous['authorization']['issuedAt'])
        returning = self.inputs(42, base, retained)
        with self.assertRaisesRegex(C.A.OperationDenied, T2.PEER):
            self.issuer.compose_next(d115.change_input(returning, T2.INPUT, lambda d: d.update(selectedCid='2' * 64)),
                                     self.head(valid), previous['authorization']['issuedAt'])

    def test_generated_books_pin_their_exact_delivery_and_profiles(self):
        generator = runpy.run_path(str(ROOT / 'scripts/gen_r3_runbook_delivery.py'))
        sample = (ROOT / 'ops/vps/r3-issue-v41.sh').read_text(encoding='ascii')
        pin, = generator['PIN'].findall(sample)
        with generator['git_sources'](pin) as sources:
            books, delivery = generator['semantic_t2_books'](sources)
        with TemporaryDirectory() as work:
            for path, raw in delivery.items():
                target = Path(work) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            for entry in ('semantic-t2-r3-book.py', 'issue-semantic-provider-operation-authorization.py',
                          'upgrade-semantic-provider-r3.py'):
                response = subprocess.run([sys.executable, '-I', '-B', str(Path(work) / 'scripts' / entry), '--help'],
                                          capture_output=True, text=True, timeout=30)
                self.assertEqual(response.returncode, 0, response.stderr)
        declared = dict((path, digest) for digest, path in
                        (line.split('  ') for line in delivery['SHA256SUMS'].decode().splitlines()))
        self.assertEqual(declared, {path: sha256(raw).hexdigest() for path, raw in delivery.items() if path != 'SHA256SUMS'})
        pins = json.loads((ROOT / 'ops/vps/r3-runbook-pins-v41-v42.json').read_bytes())
        for name, book in books.items():
            with self.subTest(book=name):
                tracked = name.replace('-v42.sh', '-v42-t2-historical.sh')
                actual = (ROOT / 'ops/vps' / tracked).read_bytes().replace(b'\r\n', b'\n')
                self.assertEqual(actual, book)
                self.assertIn(sha256(delivery['SHA256SUMS']).hexdigest().encode(), book)
                role = re.fullmatch(r'r3-(issue|upgrade)-v(41|42)\.sh', name)
                self.assertEqual(pins[f'{role[1]}-{role[2]}'], {'sourceCommit': pin, 'sha256': sha256(book).hexdigest()})

