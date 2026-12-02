"""D-114 forward and early return. The chain and nft are synthetic."""
from contextlib import contextmanager, ExitStack
import copy
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.semantic_lease_kernel_migration import boot_dispatcher as B
from tools.semantic_lease_kernel_migration import boot_runner_v3 as runner
from tools.semantic_lease_kernel_migration import g3_contract as G, g3_journal as J
from tools.semantic_lease_kernel_migration import transition_g3 as T
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3
from tools.semantic_provider_operation import authorization as A, lease_supervisor_g3 as Tick
from tools.semantic_provider_r3 import lease_transition_runtime as R, operate as O, upgrade as U
from test_semantic_lease_kernel_g3_boot import Cut, Fake, NOW, OLD, empty_pair
from test_semantic_lease_kernel_v2 import kernel, observations, refresh


def tables(name):
    pair = empty_pair()
    for doc in pair.values():
        for row in doc['nftables'][1:]:
            kind, entry = next(iter(row.items()))
            entry['name' if kind == 'table' else 'table'] = name
    return pair


class Fixture(NativeG3):
    def __init__(self, path, flows=False):
        self.root = path
        self.work = path / 'claim'
        self.generation = path / 'target'
        self.return_work = path / 'return-claim'
        self.return_generation = path / 'return-target'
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
        self.boot = {'expectedFootprint': B.digest(B.stable(self.pairs[source]))}
        self.profile = {'bootGuardFile': str(self.old / 'boot-runner-v2.py')}
        runner_bytes = (Path(J.__file__).parent / 'boot_runner_v2.py').read_bytes()
        self.api.write_once(self.old / 'boot-runner-v2.py', runner_bytes)
        self.owner = {'kernel': {'generation': 2, 'providerFlowMatch': 'ORIGINAL_TUPLE',
                                 'tableName': source, 'providerFlows': []},
                      'nftPath': self.nft['path'], 'nftSha256': self.nft['sha256'],
                      'commonLockFile': str(path / 'common.lock'), 'journalFile': str(self.old / 'journal.json'),
                      'expectedStructureHash': structure, 'binding': {'leaseStructureHash': structure,
                          'transactionId': '2' * 64, 'configurationHash': '3' * 64}}
        if flows:
            self.owner['kernel'] = {**kernel(2), 'tableName': source}
        journal = {'schema': 'ouf.semantic-lease-coordination.v1', **self.owner['binding'],
                   'state': 'QUIESCED', 'leaseAuthorized': False, 'startAuthorized': False,
                   'leaseAddresses': [[] for _ in self.owner['kernel']['providerFlows']]}
        self.api.write_once(self.old / 'journal.json', B.canonical(journal))
        receipt = {'schema': 'ouf.semantic-lease-kernel-generation.v1', 'generation': 2,
                   'predecessorTableName': source[:-3], 'directory': str(self.old), 'runner': 'boot-runner-v2.py',
                   'closure': {'boot-runner-v2.py': B.sha(runner_bytes)},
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
        self.operating = False

    @contextmanager
    def installed(self):
        durable = T.durable_file
        replace = B.cas
        load_journal = runner._journal_module

        def publish(path, raw, **options):
            durable(path, raw, self.api, **options)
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
        return {'claim': str(self.work), 'sourceHashes': {k: B.sha(v) for k, v in self.delivered_sources().items()}}

    def source(self):
        B.need(self.api.held == ['writer'], T.DRIFT)
        return {'head': self.previous, 'pointer': self.original_pointer, 'owner': self.owner,
                'ownerSha256': B.digest(self.owner), 'nftProfile': self.profile_nft, 'cids': [], 'bootId': OLD}

    def template(self, kernel):
        return tables(kernel['tableName'])

    def compile(self, kernel):
        return kernel['tableName']

    def batch(self, raw):
        if raw.startswith('delete table '):
            name = raw.split()[3]
            B.need(raw == f'delete table inet {name}\ndelete table bridge {name}\n', T.DRIFT)
            del self.pairs[name]
            self.after('nft-delete')
        else:
            self.pairs[raw] = tables(raw)
            self.after('nft-create')

    def tables(self, kernel):
        return self.pairs.get(kernel['tableName'])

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
        B.need(self.upgraded and head == self.current, 'LEASE_KERNEL_R3_UPGRADE_REQUIRED')

    def verify_return_history(self, forward, head, target):
        B.need(self.new is not None, 'LEASE_KERNEL_REVERSE_SUCCESSOR_REQUIRED')
        T.after_head(forward, self.new, target)

    def verify_return_quiescence(self, forward, target, head):
        B.need(not self.operating, 'LEASE_KERNEL_PROVIDER_NOT_STOPPED')

    def verify_installed_stopped(self, head, cids):
        B.need(not self.operating, 'LEASE_KERNEL_PROVIDER_NOT_STOPPED')

    def verify_boot_target(self, directory):
        B.need(directory.parent == self.root, T.DRIFT)

    def sign_return(self, target):
        sequence = self.current['sequence'] + 1
        self.current = {'sequence': sequence, 'sha256': f'{sequence:064x}', 'decision': 'OPERATE',
            'authorization': {'supersedes': self.current['sha256'], 'lease': {
                'ownerConfigurationSha256': target['ownerSha256'],
                'leaseStructureHash': target['owner']['expectedStructureHash'], 'dnsProfileSha256': 'd' * 64}}}


class Migration(unittest.TestCase):
    @contextmanager
    def fixture(self, flows=False):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            io = Fixture(Path(folder), flows)
            with io.installed():
                yield io

    def staged(self, io):
        plan = T.plan(io)
        return plan, T.stage(io, plan, plan['planSha256'])

    def legacy_start(self, io, owner):
        """Publish through the original g2 adapter using this transaction's data."""
        runtime = ROOT / 'tools/semantic_lease_recovery'
        sources = ROOT / 'tools/semantic_cohort_admission/cohort-draft/tools'
        bounded = SimpleNamespace(Temporary=RuntimeError, Permanent=RuntimeError, fingerprint=B.digest)
        with patch.dict(sys.modules, {'bounded_recovery': bounded}):
            adapter = runpy.run_path(str(runtime / 'resilient_lease_adapter_v2.py'))['LeaseAdapter']
        with patch.dict(sys.modules, {'fcntl': SimpleNamespace()} if os.name == 'nt' else {}):
            coordinator = runpy.run_path(str(sources / 'semantic_provider_lease_coordination.py'))['Coordinator']
        cfg, path = owner['kernel'], Path(owner['journalFile'])
        pair = io.tables(cfg)
        read = lambda: B.document(B.private(path))
        proof = O.lease_kernel_state(owner, read(), {(f, cfg['tableName']) for f in pair},
                                     lambda family, _: pair[family], head=io.current, closed_required=True)
        self.assertEqual(proof['structureHash'], owner['expectedStructureHash'])

        def verify(_):
            self.assertEqual(B.digest(B.structure(pair)), owner['expectedStructureHash'])

        def read_sets(_):
            return {(family, 0): {r['elem']['val']: r['elem']['expires'] for r in row.get('elem', [])}
                    for family, doc in pair.items() for item in doc['nftables'] if (row := item.get('set'))}

        address = cfg['providerFlows'][0]['addresses'][0]

        def submit(transaction, deadline):
            self.assertGreater(deadline, 100)
            self.assertIn(f'add element inet {cfg["tableName"]} provider_0 {{ {address} timeout 28s }}', transaction)
            self.publish_members(pair, address, 28)

        backend = SimpleNamespace(expected=owner['expectedStructureHash'], verify_ownership=verify,
                                  read_sets=read_sets, apply=submit)
        legacy_owner = SimpleNamespace(configuration=cfg, profile={'applyBudgetSeconds': 2}, backend=backend)
        lease = coordinator(legacy_owner, owner['binding'], io.locks, read,
                            lambda old, new: B.cas(path, B.canonical(old), B.canonical(new)))
        worker = adapter(lease, None, refresh, lambda: None, lambda: None, lambda: 100.0)
        worker.publish({'values': observations(cfg)}, 102)
        self.assertEqual((read()['state'], read()['leaseAuthorized'], read()['leaseAddresses']),
                         ('LEASE_READY', True, [[address]]))

    @staticmethod
    def publish_members(pair, address, ttl):
        for doc in pair.values():
            row = next(item['set'] for item in doc['nftables'] if 'set' in item)
            row['elem'] = [] if ttl is None else [{'elem': {'val': address, 'expires': ttl, 'timeout': ttl}}]

    def test_d080_original_g2_reopens_before_supersession(self):
        with self.fixture(flows=True) as io:
            forward, _ = self.staged(io)
            T.restore(io, forward, forward['planSha256'])
            self.assertEqual(io.pointer(), io.original_pointer)
            self.legacy_start(io, io.owner)

    def test_d080_live_g3_stop_signed_return_and_live_g2_on_candidate_data(self):
        with self.fixture(flows=True) as io:
            forward, stage = self.staged(io)
            digest = forward['planSha256']
            io.sign(stage, forward)
            T.switch(io, forward, digest)
            io.upgraded = True
            T.finalize(io, forward, digest)
            owner = stage['owner']
            cfg = {'bootPointer': str(io.pointer_path), 'journalPath': owner['journalFile'],
                   'commonLockPath': owner['commonLockFile'],
                   'ownerConfiguration': {'path': stage['ownerPath'], 'sha256': stage['ownerSha256']}}
            address = owner['kernel']['providerFlows'][0]['addresses'][0]

            @contextmanager
            def batch():
                def submit(name, transaction):
                    self.assertEqual(name, owner['kernel']['tableName'])
                    ttl = 28 if 'add element' in transaction else None
                    self.publish_members(io.tables(owner['kernel']), address, ttl)
                yield submit

            def compile_refresh(cfg, *args, **kwargs):
                return refresh.compile_refresh({**cfg, 'generation': 2}, *args, **kwargs)

            with patch.object(B, 'lock', side_effect=lambda _: io.locks()), patch.object(Tick.nft_batch_g3,
                    'guarded_batch', side_effect=batch):
                for opening in (True, False):
                    Tick.tick(cfg, lambda: io.current, lambda row: observations(row['kernel']),
                              compile_refresh, opening=opening, clock=lambda: 100.0)
                self.assertEqual(B.document(B.private(owner['journalFile']))['state'], 'LEASE_READY')
                self.assertEqual(B.document(B.private(owner['admissionFile']))['validUntil'],
                                 {'provider_0': {address: 130}})
                io.operating = True
                with self.assertRaisesRegex(ValueError, 'PROVIDER_NOT_STOPPED'):
                    T.return_plan(io, forward)
                backend = SimpleNamespace(active_deadline=None)
                R.Coordinator(cfg, SimpleNamespace(configuration=owner['kernel'], backend=backend),
                              io.locks).quiesce()
            io.operating = False
            self.assertEqual(B.document(B.private(owner['journalFile']))['state'], 'QUIESCED')
            reverse = T.return_plan(io, forward)
            self.assertIsNone(reverse['beforeStructure'])
            target = T.stage_return(io, reverse, reverse['planSha256'])
            io.sign_return(target)
            T.switch_return(io, reverse, reverse['planSha256'])
            T.finalize_return(io, reverse, reverse['planSha256'])
            self.assertEqual(set(io.pairs), {'lease_g2'})
            self.legacy_start(io, target['owner'])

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

    def test_first_durable_publication_blocks_g2_before_plan(self):
        from tools.semantic_lease_kernel_migration.cli import g3_operation
        from tools.semantic_provider_r3.lease_kernel_g3 import submission_gate

        for recover in ('apply', 'restore'):
            with self.subTest(recover=recover), self.fixture() as io:
                plan = T.plan(io)
                digest = plan['planSha256']
                after = io.after

                def stop_at_first_publication(name):
                    if io.cut == 'first-publication' and name in ('plan.json', io.fence.name):
                        io.cut = name
                    after(name)

                io.after = stop_at_first_publication
                io.api.tables = lambda _, name: io.pairs.get(name)
                coordinator = {'bootPointer': str(io.pointer_path), 'commonLockPath': io.owner['commonLockFile'],
                               'ownerConfiguration': {'sha256': B.digest(io.owner)}}
                approved = {'generation': 2, 'structureHash': io.owner['expectedStructureHash']}
                journal = B.document(B.private(io.owner['journalFile']))

                def verify_start():
                    with submission_gate(coordinator, approved, io.owner, journal, lambda _: io.previous,
                                         api=io.api) as verify:
                        verify()

                verify_start()
                io.cut = 'first-publication'
                with self.assertRaises(Cut):
                    T.stage(io, plan, digest)
                with self.assertRaisesRegex(ValueError, 'TRANSITION_IN_PROGRESS'):
                    verify_start()
                self.assertEqual(io.effects, [io.fence.name])
                self.assertFalse(io.work.exists())
                self.assertEqual(io.pointer(), io.original_pointer)
                args = SimpleNamespace(operation='migrate', plan=False, apply=recover == 'apply',
                                       restore=recover == 'restore', finalize=False, switch=False, plan_sha256=digest)
                with patch('tools.semantic_lease_kernel_migration.native_g3.NativeG3', return_value=io):
                    g3_operation(args)
                    if args.apply:
                        args.apply, args.restore = False, True
                        g3_operation(args)
                self.assertEqual(set(io.pairs), {'lease_g2'})
                verify_start()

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
        cuts = ('retiring-g2-' + OLD + '.json', 'initial-binding.json', OLD + '.json',
                'coordination-journal.json', 'admission.json', 'boot-configuration.json',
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

    def test_return_binds_the_reboot_guard_until_stage_and_fences_until_finalize(self):
        with self.fixture() as io:
            forward, target = self.staged(io)
            io.sign(target, forward)
            selected = T.switch(io, forward, forward['planSha256'])
            io.boot_id = NOW
            _, receipt = B.sealed_receipt(io.pointer_path)
            with io.locks():
                runner.run(receipt, B)
            baseline = {'bootId': OLD, 'head': io.previous['sha256']}
            live = {'bootId': NOW, 'head': io.current['sha256'], 'pointer': B.sha(selected.encode('ascii')),
                    'owner': target['ownerSha256'], 'roles': {}}
            epoch = {'epoch': 1, 'state': 'DELETED', 'bootId': OLD, 'failure': None}
            stopped = {'cid': {'current': epoch}}
            with patch.object(io, 'verify_inputs'), patch.object(io, 'verify_installed_stopped',
                    return_value=(io.previous, stopped)), patch.object(io, 'verify_return_quiescence',
                    wraps=NativeG3.verify_return_quiescence.__get__(io)):
                with io.locks():
                    guard = io.verify_reboot_return(forward, live, baseline, {'cid': epoch})
                io.args.return_reboot_guard_sha256 = B.digest(guard)
                reverse = T.return_plan(io, forward)
                digest = reverse['planSha256']
                self.assertEqual(reverse['bindings']['rebootGuardSha256'], B.digest(guard))
                fence = io.fence.read_bytes()
                io.fence.unlink()
                with self.assertRaises(FileNotFoundError):
                    T.stage_return(io, reverse, digest)
                self.assertFalse(io.return_work.exists())
                io.fence.write_bytes(fence)
                journal = Path(target['owner']['journalFile'])
                blocked = journal.read_bytes()
                journal.write_bytes(B.canonical({**B.document(blocked), 'state': 'QUIESCED'}))
                with self.assertRaisesRegex(ValueError, 'RETURN_REBOOT_GUARD_CHANGED'):
                    T.stage_return(io, reverse, digest)
                self.assertFalse(io.return_work.exists())
                journal.write_bytes(blocked)
                stopped['cid'] = {'current': {**epoch, 'epoch': 2}}
                with self.assertRaisesRegex(ValueError, 'RETURN_REBOOT_GUARD_CHANGED'):
                    T.stage_return(io, reverse, digest)
                self.assertFalse(io.return_work.exists())
                stopped['cid'] = {'current': epoch}
                candidate = T.stage_return(io, reverse, digest)
                io.sign_return(candidate)
                T.switch_return(io, reverse, digest)
                with self.assertRaisesRegex(ValueError, 'LEASE_KERNEL_R3_UPGRADE_REQUIRED'):
                    T.finalize_return(io, reverse, digest)
                self.assertTrue(io.fence.exists())
                io.upgraded = True
                T.finalize_return(io, reverse, digest)
                self.assertFalse(io.fence.exists())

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

    def test_return_cuts_after_signature_before_or_after_forward_cas(self):
        cuts = ('plan.json', 'boot-runner-v2.py', 'nft-intent.json', 'g2-seal.json',
                'coordinated-configuration.json', 'coordination-journal.json', 'boot-configuration.json',
                'boot-profile.json', 'generation-receipt.json', 'staged.json', 'CAS',
                'nft-delete', 'finalize-receipt.json')
        for selected in (False, True):
            for cut in cuts:
                with self.subTest(selected=selected, cut=cut), self.fixture() as io:
                    original = io.pairs['lease_g2']
                    plan, stage = self.staged(io)
                    io.sign(stage, plan)
                    if selected:
                        T.switch(io, plan, plan['planSha256'])
                    count = len(io.effects)
                    reverse = T.return_plan(io, plan)
                    self.assertEqual(len(io.effects), count)
                    digest = reverse['planSha256']
                    if cut not in ('CAS', 'nft-delete', 'finalize-receipt.json'):
                        io.cut = cut
                        with self.assertRaises(Cut):
                            T.stage_return(io, reverse, digest)
                    target = T.stage_return(io, reverse, digest)
                    self.assertEqual(T.stage_return(io, reverse, digest), target)
                    io.sign_return(target)
                    if cut == 'CAS':
                        io.cut = cut
                        with self.assertRaises(Cut):
                            T.switch_return(io, reverse, digest)
                    pointer = T.switch_return(io, reverse, digest)
                    self.assertEqual(T.switch_return(io, reverse, digest), pointer)
                    io.upgraded = True
                    if cut in ('nft-delete', 'finalize-receipt.json'):
                        io.cut = cut
                        with self.assertRaises(Cut):
                            T.finalize_return(io, reverse, digest)
                    T.finalize_return(io, reverse, digest)
                    T.finalize_return(io, reverse, digest)
                    self.assertEqual(io.pairs, {'lease_g2': original})
                    T.require_open(io.pointer_path)

    def test_return_requires_n_plus_three_if_reboot_changes_signed_seal(self):
        with self.fixture() as io:
            forward, stage = self.staged(io)
            io.sign(stage, forward)
            selected = T.switch(io, forward, forward['planSha256'])
            reverse = T.return_plan(io, forward)
            target = T.stage_return(io, reverse, reverse['planSha256'])
            io.sign_return(target)
            old_head = dict(io.current)
            old_stage = (io.return_work / 'staged.json').read_bytes()
            io.boot_id = NOW
            io.pairs['lease_g2']['inet']['nftables'][1]['table']['handle'] += 500
            with self.assertRaisesRegex(ValueError, T.STALE_SEAL):
                T.switch_return(io, reverse, reverse['planSha256'])
            self.assertEqual(io.pointer(), selected)
            self.assertEqual((io.return_work / 'staged.json').read_bytes(), old_stage)
            io.return_work = io.root / 'third-claim'
            io.return_generation = io.root / 'third-target'
            third = T.return_plan(io, forward)
            candidate = T.stage_return(io, third, third['planSha256'])
            self.assertNotEqual(candidate['ownerSha256'], target['ownerSha256'])
            io.sign_return(candidate)
            self.assertEqual(io.current['authorization']['supersedes'], old_head['sha256'])
            T.switch_return(io, third, third['planSha256'])
            io.upgraded = True
            T.finalize_return(io, third, third['planSha256'])
            self.assertEqual(B.sealed_receipt(io.pointer_path)[1]['generation'], 2)

    def test_unsigned_return_replans_on_the_same_g3_head_after_seal_changes(self):
        from tools.semantic_provider_r3 import lease_transition as issuer

        with self.fixture() as io:
            forward, stage = self.staged(io)
            io.sign(stage, forward)
            selected = T.switch(io, forward, forward['planSha256'])
            reverse = T.return_plan(io, forward)
            target = T.stage_return(io, reverse, reverse['planSha256'])
            prior = io.current
            claim = io.return_work
            old_stage = (claim / 'staged.json').read_bytes()

            def verify_for_signature(plan, target):
                change = {'plan': plan, 'stage': target, 'claim': str(io.return_work),
                          'forward': forward, 'pointer': str(io.pointer_path)}
                files = {issuer.PLAN: B.canonical(plan), issuer.STAGE: B.canonical(target),
                         'coordinator': B.canonical(target['owner'])}
                issuer.verify_staging(change, files, issuing=True)

            io.boot_id = NOW
            io.pairs['lease_g2']['inet']['nftables'][1]['table']['handle'] += 500
            with self.assertRaisesRegex(A.OperationDenied, T.STALE_SEAL):
                verify_for_signature(reverse, target)
            self.assertEqual(io.current, prior)
            self.assertEqual(io.pointer(), selected)

            io.return_work = io.root / 'replanned-claim'
            io.return_generation = io.root / 'replanned-target'
            following = T.return_plan(io, forward)
            self.assertEqual(following['previousHead'], prior)
            candidate = T.stage_return(io, following, following['planSha256'])
            verify_for_signature(following, candidate)
            io.sign_return(candidate)
            self.assertEqual(io.current['sequence'], prior['sequence'] + 1)
            self.assertEqual(io.current['authorization']['lease']['leaseStructureHash'], io.return_structure())
            self.assertEqual((claim / 'staged.json').read_bytes(), old_stage)
            T.switch_return(io, following, following['planSha256'])
            io.upgraded = True
            T.finalize_return(io, following, following['planSha256'])
            T.require_open(io.pointer_path)


if __name__ == '__main__':
    unittest.main()
