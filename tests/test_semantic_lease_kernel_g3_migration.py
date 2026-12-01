"""D-114 forward and early return. The chain and nft are synthetic."""
from contextlib import contextmanager, ExitStack
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.semantic_lease_kernel_migration import boot_dispatcher as B
from tools.semantic_lease_kernel_migration import boot_runner_v3 as runner
from tools.semantic_lease_kernel_migration import g3_contract as G, g3_journal as J
from tools.semantic_lease_kernel_migration import transition_g3 as T
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3
from tools.semantic_provider_operation import authorization as A
from tools.semantic_provider_r3 import operate as O, upgrade as U
from test_semantic_lease_kernel_g3_boot import Cut, Fake, NOW, OLD, empty_pair


def tables(name):
    pair = empty_pair()
    for doc in pair.values():
        for row in doc['nftables'][1:]:
            kind, entry = next(iter(row.items()))
            entry['name' if kind == 'table' else 'table'] = name
    return pair


class Fixture(NativeG3):
    def __init__(self, path):
        self.root = path
        self.work = path / 'claim'
        self.generation = path / 'target'
        self.pointer_path = path / 'pointer.json'
        self.fence = T.fence_path(self.pointer_path)
        self.api = Fake(None)
        self.options = {'cohortCgroups': {}, 'tickSeconds': 5, 'renewalMarginSeconds': 7,
                        'applyBudgetSeconds': 2, 'reconcileObserver': {}}
        self.args = type('Args', (), {'install_root': str(path)})()
        self.old = path / 'g2'
        self.old.mkdir()
        self.boot_id = OLD
        source = 'lease_g2'
        self.pairs = {source: tables(source)}
        self.nft = {'path': str(path / 'nft'), 'sha256': 'e' * 64}
        self.profile_nft = G.listing_profile(self.pairs[source]['inet']['nftables'][0])
        structure = B.digest(B.structure(self.pairs[source]))
        self.owner = {'kernel': {'generation': 2, 'providerFlowMatch': 'ORIGINAL_TUPLE',
                                 'tableName': source, 'providerFlows': []},
                      'nftPath': self.nft['path'], 'nftSha256': self.nft['sha256'],
                      'commonLockFile': str(path / 'common.lock'), 'journalFile': str(self.old / 'journal.json'),
                      'expectedStructureHash': structure, 'binding': {'leaseStructureHash': structure,
                          'transactionId': '2' * 64, 'configurationHash': '3' * 64}}
        journal = {'schema': 'ouf.semantic-lease-coordination.v1', **self.owner['binding'],
                   'state': 'QUIESCED', 'leaseAuthorized': False, 'startAuthorized': False, 'leaseAddresses': []}
        self.api.write_once(self.old / 'journal.json', B.canonical(journal))
        receipt = {'generation': 2, 'directory': str(self.old), 'closure': {},
                   'configurationHash': B.digest(self.owner)}
        self.api.write_once(self.old / 'receipt.json', B.canonical(receipt))
        self.api.write_once(path / 'dispatcher.py', b'dispatcher')
        pointer = {'schema': 'ouf.semantic-coordinated-boot-pointer.v1', 'receiptFile': str(self.old / 'receipt.json'),
                   'receiptHash': B.digest(receipt), 'observerFile': str(path / 'dispatcher.py'),
                   'observerHash': B.sha(b'dispatcher')}
        self.api.write_once(self.pointer_path, B.canonical(pointer))
        self.original_pointer = B.canonical(pointer).decode('ascii')
        self.previous = {'sequence': 8, 'sha256': '8' * 64, 'decision': 'OPERATE', 'authorization': {'lease': {
            'ownerConfigurationSha256': B.digest(self.owner), 'leaseStructureHash': structure,
            'dnsProfileSha256': 'd' * 64}}}
        self.current = self.previous
        self.new = None
        self.upgraded = False
        self.effects = []
        self.cut = None

    @contextmanager
    def installed(self):
        durable = T.durable_file
        replace = B.cas
        load_journal = runner._journal_module

        def publish(path, raw):
            durable(path, raw, self.api)
            self.after(Path(path).name)

        def cas(path, before, after):
            replace(path, before, after)
            self.after('CAS')

        def boot_journal(receipt, api):
            module = load_journal(receipt, api)
            module.current_boot_id = J.current_boot_id
            module.private_directory = J.private_directory
            module.cohort_empty = J.cohort_empty
            return module

        with ExitStack() as stack:
            for name in ('private', 'write_once', 'sync'):
                stack.enter_context(patch.object(B, name, getattr(self.api, name)))
            stack.enter_context(patch.object(B, 'safe', Path))
            stack.enter_context(patch.object(B, 'cas', side_effect=cas))
            stack.enter_context(patch.object(B, 'tables', side_effect=lambda _, name: self.pairs.get(name)))
            stack.enter_context(patch.object(J, 'private_directory', side_effect=lambda _, path: path.stat()))
            stack.enter_context(patch.object(J, 'cohort_empty'))
            stack.enter_context(patch.object(J, 'current_boot_id', side_effect=lambda: self.boot_id))
            stack.enter_context(patch.object(runner, '_journal_module', side_effect=boot_journal))
            stack.enter_context(patch.object(T, 'durable_file', side_effect=publish))
            yield

    def after(self, name):
        self.effects.append(name)
        if self.cut == name:
            self.cut = None
            raise Cut(name)

    def locks(self):
        return self.api.lock('writer')

    def delivered_sources(self):
        directory = Path(J.__file__).parent
        return {'source/tools/' + name: (directory / name).read_bytes() for name in ('g3_contract.py', 'g3_journal.py')
                } | {'boot-runner-v3.py': (directory / 'boot_runner_v3.py').read_bytes()}

    def bindings(self):
        return {'sourceHashes': {k: B.sha(v) for k, v in self.delivered_sources().items()}}

    def source(self):
        B.need(self.api.held == ['writer'], T.DRIFT)
        return {'head': self.previous, 'pointer': self.original_pointer, 'owner': self.owner,
                'ownerSha256': B.digest(self.owner), 'nftProfile': self.profile_nft, 'cids': []}

    def template(self, kernel):
        return tables(kernel['tableName'])

    def compile(self, kernel):
        return kernel['tableName']

    def batch(self, name):
        self.pairs[name] = tables(name)
        self.after('nft-create')

    def tables(self, kernel):
        return self.pairs.get(kernel['tableName'])

    def delete(self, kernel):
        del self.pairs[kernel['tableName']]
        self.after('nft-delete')

    def head(self):
        B.need(self.api.held == ['writer'], T.DRIFT)
        if self.current is None:
            raise A.OperationDenied('PARTIAL_HEAD')
        return self.current

    def confirm_head(self, head):
        B.need(self.head() == head, T.DRIFT)

    def sign(self, stage, plan):
        self.new = {'sequence': 9, 'sha256': '9' * 64, 'decision': 'OPERATE', 'authorization': {
            'supersedes': self.previous['sha256'], 'lease': {'ownerConfigurationSha256': stage['ownerSha256'],
                'leaseStructureHash': plan['footprint'], 'dnsProfileSha256': 'd' * 64, 'generation': 3,
                'projection': G.PROJECTION, 'footprint': plan['footprint']}}}
        self.current = self.new

    def verify_upgrade(self, plan, target, head):
        B.need(self.upgraded and head == self.new, 'LEASE_KERNEL_R3_UPGRADE_REQUIRED')


class Migration(unittest.TestCase):
    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            io = Fixture(Path(folder))
            with io.installed():
                yield io

    def staged(self, io):
        plan = T.plan(io)
        return plan, T.stage(io, plan, plan['planSha256'])

    def test_plan_and_early_return_keep_the_exact_g2(self):
        with self.fixture() as io:
            original = copy.deepcopy(io.pairs)
            g2_journal = Path(io.owner['journalFile']).read_bytes()
            plan = T.plan(io)
            self.assertEqual(io.effects, [])
            with self.assertRaisesRegex(ValueError, T.DRIFT):
                T.stage(io, plan, '0' * 64)
            self.assertFalse(io.work.exists())
            T.stage(io, plan, plan['planSha256'])
            with self.assertRaisesRegex(ValueError, 'IN_PROGRESS'):
                T.require_open(io.pointer_path)
            T.restore(io, plan, plan['planSha256'])
            T.restore(io, plan, plan['planSha256'])
            T.require_open(io.pointer_path)
            self.assertEqual(io.pairs, original)
            self.assertEqual(io.pointer(), io.original_pointer)
            self.assertEqual(Path(io.owner['journalFile']).read_bytes(), g2_journal)
            inventory = {(f, name) for name, pair in io.pairs.items() for f in pair}
            status = O.lease_kernel_state(io.owner, B.document(g2_journal), inventory,
                lambda f, name: io.pairs[name][f], head=io.previous, closed_required=True)
            self.assertEqual(status['generation'], 2)

    def test_resume_and_restore_after_each_staging_publication(self):
        cuts = ('plan.json', 'pointer.json.migration.json', 'g3_contract.py', 'g3_journal.py', 'boot-runner-v3.py',
                'nft-intent.json', 'nft-create', 'instance-' + OLD + '.json', 'coordinated-configuration.json',
                'staged.json')
        for cut in cuts:
            with self.subTest(cut=cut), self.fixture() as io:
                plan = T.plan(io)
                digest = plan['planSha256']
                io.cut = cut
                with self.assertRaises(Cut):
                    T.stage(io, plan, digest)
                self.assertEqual(io.pointer(), io.original_pointer)
                first = T.stage(io, plan, digest)
                self.assertEqual(T.stage(io, plan, digest), first)
                T.restore(io, plan, digest)
                self.assertEqual(set(io.pairs), {'lease_g2'})

    def test_return_without_resuming_stage_and_resume_interrupted_return(self):
        for stage_cut, return_cut in (('plan.json', 'restore-receipt.json'), ('nft-create', 'nft-delete')):
            with self.subTest(stage_cut=stage_cut, return_cut=return_cut), self.fixture() as io:
                plan = T.plan(io)
                digest = plan['planSha256']
                io.cut = stage_cut
                with self.assertRaises(Cut):
                    T.stage(io, plan, digest)
                io.cut = return_cut
                with self.assertRaises(Cut):
                    T.restore(io, plan, digest)
                T.restore(io, plan, digest)
                self.assertEqual(set(io.pairs), {'lease_g2'})
                T.require_open(io.pointer_path)

    def test_forward_switch_resume_and_finalize(self):
        cuts = ('initial-binding.json', OLD + '.json', 'coordination-journal.json', 'boot-configuration.json',
                'boot-profile.json', 'generation-receipt.json', 'CAS', 'finalize-intent.json',
                'nft-delete', 'finalize-receipt.json')
        for cut in cuts:
            with self.subTest(cut=cut), self.fixture() as io:
                plan, target = self.staged(io)
                digest = plan['planSha256']
                io.sign(target, plan)
                with self.assertRaisesRegex(ValueError, 'REVERSE_SUCCESSOR_REQUIRED'):
                    T.restore(io, plan, digest)
                if cut not in ('finalize-intent.json', 'nft-delete', 'finalize-receipt.json'):
                    io.cut = cut
                    with self.assertRaises(Cut):
                        T.switch(io, plan, digest)
                selected = T.switch(io, plan, digest)
                self.assertEqual(T.switch(io, plan, digest), selected)
                with self.assertRaisesRegex(ValueError, 'UPGRADE_REQUIRED'):
                    T.finalize(io, plan, digest)
                io.upgraded = True
                if cut in ('finalize-intent.json', 'nft-delete', 'finalize-receipt.json'):
                    io.cut = cut
                    with self.assertRaises(Cut):
                        T.finalize(io, plan, digest)
                T.finalize(io, plan, digest)
                T.finalize(io, plan, digest)
                T.require_open(io.pointer_path)
                self.assertEqual(set(io.pairs), {'lease_g2_g3'})

    def test_pointer_and_authenticated_successor_are_compare_and_swap_conditions(self):
        with self.fixture() as io:
            plan, stage = self.staged(io)
            digest = plan['planSha256']
            with self.assertRaisesRegex(ValueError, 'NOT_SUCCESSOR'):
                T.switch(io, plan, digest)
            io.current = None
            with self.assertRaisesRegex(A.OperationDenied, 'PARTIAL_HEAD'):
                T.restore(io, plan, digest)
            with self.assertRaisesRegex(A.OperationDenied, 'PARTIAL_HEAD'):
                T.switch(io, plan, digest)
            io.sign(stage, plan)
            io.new['authorization']['supersedes'] = '1' * 64
            with self.assertRaisesRegex(ValueError, 'NOT_SUCCESSOR'):
                T.switch(io, plan, digest)
            io.new['authorization']['supersedes'] = io.previous['sha256']
            io.pointer_path.write_bytes(b'foreign')
            with self.assertRaisesRegex(ValueError, 'BOOT_POINTER_CHANGED'):
                T.switch(io, plan, digest)
            self.assertEqual(io.pointer_path.read_bytes(), b'foreign')

    def test_reboot_after_switch_blocks_g3_without_reselecting_g2(self):
        with self.fixture() as io:
            plan, stage = self.staged(io)
            io.sign(stage, plan)
            digest = plan['planSha256']
            selected = T.switch(io, plan, digest)
            io.boot_id = NOW
            self.assertEqual(T.switch(io, plan, digest), selected)
            row = json.loads(Path(stage['owner']['journalFile']).read_bytes())
            self.assertEqual((row['bootId'], row['state'], row['leaseAuthorized'], row['startAuthorized']),
                             (NOW, 'BLOCKED', False, False))

    def test_rebuilt_g2_refuses_early_restore(self):
        with self.fixture() as io:
            plan, stage = self.staged(io)
            io.boot_id = NOW
            row_path = Path(io.owner['journalFile'])
            row = B.document(row_path.read_bytes())
            row_path.write_bytes(B.canonical({**row, 'state': 'BLOCKED'}))
            with self.assertRaisesRegex(ValueError, 'LEASE_KERNEL_JOURNAL_DRIFT'):
                T.restore(io, plan, plan['planSha256'])
            self.assertEqual(io.pointer(), io.original_pointer)
            self.assertTrue(io.fence.exists())
            io.sign(stage, plan)
            T.switch(io, plan, plan['planSha256'])
            self.assertNotEqual(io.pointer(), io.original_pointer)

    def test_upgrade_lease_binding_denies_both_mismatches(self):
        with self.fixture() as io:
            plan, stage = self.staged(io)
            io.sign(stage, plan)
            coordinator = {'ownerConfiguration': {'path': stage['ownerPath'], 'sha256': stage['ownerSha256']},
                           'bootPointer': str(io.pointer_path)}
            with self.assertRaisesRegex(ValueError, 'HEAD_KERNEL_MISMATCH'):
                U.verify_lease_generation(io.current, B.canonical(io.owner), coordinator)
            with self.assertRaisesRegex(ValueError, 'HEAD_KERNEL_MISMATCH'):
                U.verify_lease_generation(io.previous, B.canonical(stage['owner']), coordinator)
            with self.assertRaisesRegex(A.OperationDenied, 'GENERATION_MISMATCH'):
                U.verify_lease_generation(io.current, B.canonical(stage['owner']), coordinator)
            T.switch(io, plan, plan['planSha256'])
            U.verify_lease_generation(io.current, B.canonical(stage['owner']), coordinator)
            original = {**coordinator, 'ownerConfiguration': {'path': str(io.old / 'owner'),
                                                                'sha256': B.digest(io.owner)}}
            with self.assertRaisesRegex(A.OperationDenied, 'GENERATION_MISMATCH'):
                U.verify_lease_generation(io.previous, B.canonical(io.owner), original)


if __name__ == '__main__':
    unittest.main()
