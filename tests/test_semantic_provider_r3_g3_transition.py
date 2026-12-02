"""D-114 composition of the sealed g3 and returned g2 R3 closures."""
from pathlib import Path
import unittest
from unittest.mock import patch

from test_semantic_provider_r3_v25 import fixture
from tools.semantic_lease_kernel_migration import migration, transition_g3 as T
from tools.semantic_provider_operation import authorization as A
from tools.semantic_provider_r3 import compose as C, install_common as I, lease_transition as L
from tools.semantic_provider_r3.lease_transition_overlay import BUNDLE

ROOT = Path(__file__).resolve().parents[1]


def head(raw):
    payload = A.validate(raw)
    return {'sequence': payload['sequence'], 'sha256': A.sha(raw), 'decision': payload['decision'],
            'authorization': payload}


def bind(owner, digest):
    owner = {k: v for k, v in owner.items() if k != 'binding'}
    return {**owner, 'binding': {'transactionId': digest, 'configurationHash': C.sha(C.canonical(owner)),
                                'leaseStructureHash': owner['expectedStructureHash']}}


def compose_transition(base, plan, owner):
    files = {k: v for k, v in base['files'].items() if k not in C.MIGRATION_INPUTS | {'coordinationJournal'}}
    settings = C.document(files['settings'])
    owner = bind(owner, plan['planSha256'])
    owner_raw = C.canonical(owner)
    path = plan['bindings']['generation'] + '/coordinated-configuration.json'
    stage = {'schema': plan['schema'], 'planSha256': plan['planSha256'], 'owner': owner,
             'ownerPath': path, 'ownerSha256': C.sha(owner_raw)}
    if plan['schema'] == T.RETURN:
        stage['receiptSha256'] = '8' * 64
    settings['coordinatorBinding'] = {'path': path, 'sha256': C.sha(owner_raw)}
    files.update(settings=C.canonical(settings), coordinator=owner_raw,
                 leaseTransitionPlan=C.canonical(plan), leaseTransitionStage=C.canonical(stage))
    data_keys, source_keys = C.transition_inputs(C.DATA_INPUTS_V25)
    assert files.keys() == data_keys
    sources = base['sources'] | {key: (ROOT / key).read_bytes() for key in source_keys - base['sources'].keys()}
    sources['tools/semantic_provider_operation/authorization.py'] = (ROOT / 'tools/semantic_provider_operation/authorization.py').read_bytes()
    previous = plan['previousHead'] if plan['schema'] == T.RETURN else plan['source']['head']
    sequence = previous['sequence'] + 1
    return {'files': files, 'sources': sources}, C.compose({'files': files, 'sources': sources},
                                                           sequence, sequence=sequence, supersedes=previous['sha256'])


def forward_fixture():
    base, _, old = fixture()
    files = base['files']
    original = C.document(files['coordinator'])
    settings = C.document(files['settings'])
    prior = head(old['authorization'])
    root = '/fixture/lease/g3'
    profile = {'version': '1.1.3', 'jsonSchemaVersion': 1}
    destination = migration.generation_three(original['kernel'])
    forward = migration.digest_plan({'schema': T.SCHEMA, 'source': {'owner': original,
        'ownerSha256': C.sha(C.canonical(original)), 'head': prior, 'nftProfile': profile},
        'destination': destination, 'footprint': 'f' * 64, 'bindings': {'generation': root,
        'claim': '/fixture/lease/claim', 'pointer': '/fixture/selection.json',
        'r3': {'wrapper': '/fixture/runtime', 'install_root': settings['installRoot']}}})
    target = {**original, 'generation': 3, 'kernel': destination,
              'expectedStructureHash': forward['footprint'], 'nftProfile': profile,
              'predecessorTableName': original['kernel']['tableName'], 'journalFile': root + '/coordination-journal.json',
              'authorizationDirectory': settings['installRoot'] + '/authorization'}
    return base, forward, target


class Composition(unittest.TestCase):
    def test_signed_g3_and_returned_g2_include_runtime_and_driver(self):
        base, forward, owner = forward_fixture()
        inputs, composed = compose_transition(base, forward, owner)
        self.assertTrue(C.input_set(inputs['files'], inputs['sources']))
        successor = head(composed['authorization'])
        lease = successor['authorization']['lease']
        self.assertEqual((A.lease_generation(lease), lease['footprint']), (3, forward['footprint']))
        self.assertEqual(successor['authorization']['supersedes'], forward['source']['head']['sha256'])
        reverse_root = '/fixture/lease/return'
        reverse = migration.digest_plan({'schema': T.RETURN, 'previousHead': successor, 'forward': forward,
                                         'bindings': {'generation': reverse_root, 'claim': '/fixture/return-claim'}})
        original = forward['source']['owner']
        _, returned = compose_transition(base, reverse, {**original,
            'journalFile': reverse_root + '/coordination-journal.json', 'expectedStructureHash': '7' * 64})
        restored = head(returned['authorization'])
        self.assertEqual(A.lease_generation(restored['authorization']['lease']), 2)
        self.assertEqual(restored['authorization']['supersedes'], successor['sha256'])
        self.assertEqual(restored['authorization']['lease']['leaseStructureHash'], '7' * 64)
        for result, current in ((composed, successor), (returned, restored)):
            prefix = f"versions/{current['sequence']}/"
            docs = result['documents']
            supervisor = C.contract_module(docs[prefix + 'source/' + C.SUPERVISOR], 'transition')
            supervisor.__file__ = prefix + 'source/' + C.SUPERVISOR
            self.assertEqual(supervisor.validate(docs[prefix + 'supervisor/configuration.json'])
                             ['coordinator']['bootPointer'], forward['bindings']['pointer'])
            bundle = docs[prefix + 'source/' + BUNDLE]
            with I.module_scope(), patch.object(supervisor, 'read_file', return_value=bundle):
                runtime = supervisor.load_lease_transition('/fixture/source')
                self.assertEqual(runtime.g.PROJECTION, A.LEASE_G3_PROJECTION)
            driver = 'tools/semantic_provider_admission_v2/driver_v7.py'
            compile(docs[prefix + 'source/' + driver], driver, 'exec')

    def test_composition_rejects_mixed_staged_owner_or_unrelated_head(self):
        base, forward, owner = forward_fixture()
        with self.assertRaisesRegex(A.OperationDenied, L.DRIFT):
            compose_transition(base, forward, {**owner, 'kernel': forward['source']['owner']['kernel']})
        inputs, _ = compose_transition(base, forward, owner)
        with self.assertRaisesRegex(A.OperationDenied, 'MIGRATION_HEAD_DRIFT'):
            C.compose(inputs, 26, sequence=26, supersedes='0' * 64)
