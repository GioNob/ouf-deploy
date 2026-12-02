"""D-114 crash replay at the issuer and upgrade persistence boundaries."""
from contextlib import ExitStack, nullcontext
import importlib.util
import os
from pathlib import Path
import shlex
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_semantic_lease_kernel_g3_boot import Cut, Fake, ROOT
from test_semantic_lease_kernel_g3_migration import Fixture, NativeG3
from tools.semantic_lease_kernel_migration import boot_dispatcher as B, boot_runner_v3 as runner
from tools.semantic_lease_kernel_migration import g3_journal as J, migration, transition_g3 as T
from tools.semantic_provider_operation import authorization as A, supersede_gate as gate
from tools.semantic_provider_r3 import install_common as I, lease_transition as L, upgrade as U
from test_semantic_provider_r3_g3_transition import compose_transition, forward_fixture, head

spec = importlib.util.spec_from_file_location('d114_issuer', ROOT / 'scripts/issue-semantic-provider-operation-authorization.py')
issue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(issue)

UPGRADE_CUTS = ('upgrade-claim.json', 'broker.json', 'configuration.json', 'runtime-configuration.json',
                'replace:supervisor.service', 'start', 'replace:wrapper', 'result.json')


class Publication(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(dir=ROOT))
        self.root = Path(directory)
        self.api = Fake(None)
        self.trace = []
        self.cut = None
        durable = T.durable_file
        replace = os.replace
        exclusive = runner._rename_exclusive

        def publish(path, raw, api=self.api, **options):
            durable(path, raw, api, **options)
            self.after(Path(path).name)

        def rename(source, destination):
            replace(source, destination)
            self.after('replace:' + Path(destination).name)

        def before_rename(source, destination):
            self.after('before-rename:' + Path(destination).name)
            exclusive(source, destination)

        self.enterContext(patch.object(T, 'durable_file', side_effect=publish))
        self.enterContext(patch.object(os, 'replace', side_effect=rename))
        self.enterContext(patch.object(runner, '_rename_exclusive', side_effect=before_rename))
        self.enterContext(patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
        self.enterContext(patch.object(J, 'private_directory', side_effect=lambda _, p: p.stat()))
        for name in ('private', 'write_once', 'sync'):
            self.enterContext(patch.object(B, name, getattr(self.api, name)))
        self.enterContext(patch.object(B, 'lock', side_effect=lambda _: nullcontext()))
        self.enterContext(patch.object(B, 'directory_lock', side_effect=lambda _: nullcontext()))

    def chain_reader(self, stack, chain):
        stack.enter_context(patch.object(A, 'REQUIRED_UID', getattr(os, 'geteuid', lambda: 0)()))
        stack.enter_context(patch.object(A, 'private_file', side_effect=self.api.private))
        if os.name == 'nt':
            actual_lstat = os.lstat

            def lstat(path, *args, **kwargs):
                row = actual_lstat(path, *args, **kwargs)
                if Path(path) == chain:
                    return SimpleNamespace(st_mode=0o40700, st_uid=row.st_uid)
                return row

            stack.enter_context(patch.object(A.os, 'lstat', side_effect=lstat))
        ledger = Mock()
        ledger.view.return_value = {'anchor': {'schema': 'fixture'}}
        mandates = SimpleNamespace(B1B2_ANCHOR_SCHEMA='fixture', MandateDenied=RuntimeError,
                                   MandateLedger=Mock(return_value=ledger), MandateAuthenticator=Mock())

        def verify_entry(_mandates, _ledger, _authenticator, raw, envelope, scope):
            self.assertEqual(envelope, A.sha(raw).encode('ascii'))
            row = A.validate(raw)
            self.assertEqual(tuple(row[k] for k in ('installationRef', 'entityRef', 'issuerRef')), scope)
            return row

        stack.enter_context(patch.object(A, 'verify_entry', side_effect=verify_entry))

        def read(settings, pending_payload=None):
            scope = [settings[k] for k in ('installationRef', 'entityRef', 'issuerRef')]
            return A.head(mandates, None, None, None, chain, *scope, lambda: 2**40,
                          pending_payload=pending_payload)

        return read

    def after(self, name):
        self.trace.append(name)
        if self.cut == name:
            self.cut = None
            raise Cut(name)

    def test_partial_payload_does_not_change_default_head_inventory(self):
        chain = self.root / 'authorization'
        chain.mkdir(mode=0o700)
        base, forward, owner = forward_fixture()
        _, built = compose_transition(base, forward, owner)
        second = A.validate(built['authorization'])
        first = {**second, 'sequence': 1, 'supersedes': None}
        first_raw = A.canonical(first)
        second_raw = A.canonical({**second, 'sequence': 2, 'supersedes': A.sha(first_raw)})
        (chain / '1.json').write_bytes(first_raw)
        (chain / '1.signature.json').write_bytes(b'test-envelope')
        (chain / '2.json').write_bytes(second_raw)
        with patch.object(A, 'REQUIRED_UID', getattr(os, 'geteuid', lambda: 0)()), patch.object(
            A, 'private_file', side_effect=self.api.private
        ), patch.object(A.os, 'lstat', wraps=os.lstat) as lstat:
            if os.name == 'nt':
                actual = os.stat(chain)
                lstat.return_value = SimpleNamespace(st_mode=0o40700, st_uid=actual.st_uid)
            with self.assertRaisesRegex(A.OperationDenied, 'CONTIGUOUS_OPERATION_CHAIN_REQUIRED'):
                A.inventory(chain)
            self.assertEqual(A.inventory(chain, second_raw), 1)
            with self.assertRaisesRegex(A.OperationDenied, 'OPERATION_PENDING_PAYLOAD_DRIFT'):
                A.inventory(chain, first_raw)

    def test_issuer_resumes_each_durable_cut_with_one_signature(self):
        base, forward, owner = forward_fixture()
        source = forward['source']['head']['authorization']
        cuts = ('issue-claim.json', 'prepared-signature.json', 'before-rename:26.json', '26.json',
                'before-rename:26.signature.json', '26.signature.json', 'result.json')
        for index, cut in enumerate(cuts):
            with self.subTest(cut=cut):
                root = self.root / str(index)
                root.mkdir()
                chain, output = root / 'authorization', root / 'output'
                chain.mkdir(mode=0o700)
                args = SimpleNamespace(plan=True, apply=False, plan_sha256=None)
                evidence = {'rolesStopped': True}
                previous = None
                for number in range(1, source['sequence'] + 1):
                    previous_raw = A.canonical({**source, 'sequence': number, 'supersedes': previous})
                    previous = A.sha(previous_raw)
                    self.api.write_once(chain / f'{number}.json', previous_raw)
                    self.api.write_once(chain / f'{number}.signature.json', previous.encode('ascii'))
                prior = head(previous_raw)
                transaction = migration.digest_plan({**{k: v for k, v in forward.items() if k != 'planSha256'},
                    'source': {**forward['source'], 'head': prior}})
                inputs, composed = compose_transition(base, transaction, owner)
                raw = composed['authorization']
                expected = head(raw)
                change = L.from_files(inputs['files'], I.C.document)
                settings = I.C.document(inputs['files']['settings'])
                envelope = A.sha(raw).encode('ascii')

                def observe(_args, _clock, *, transition_claim=None):
                    plan = {'payload': expected['authorization'], 'payloadSha256': expected['sha256'],
                            'previousHead': prior, 'outputDirectory': str(output)}
                    return (plan, composed, Mock(), None, None, None, None, None, settings), change, inputs['files']

                def read_head(_args, _module, _settings, _clock, *, pending_payload=None):
                    return read(settings, pending_payload)

                with ExitStack() as stack:
                    read = self.chain_reader(stack, chain)
                    for target, name, kw in (
                        (issue, 'destinations', {'return_value': (output, chain, (), ())}),
                        (issue, 'observe', {'side_effect': observe}),
                        (issue, 'authorization_head', {'side_effect': read_head}),
                        (issue, 'chain_lock', {}),
                        (issue, 'sign', {'return_value': envelope}),
                        (gate, 'operation_locks', {'return_value': nullcontext()}),
                        (gate, 'observe', {'return_value': evidence}),
                        (L, 'verify_staging', {}),
                    ):
                        stack.enter_context(patch.object(target, name, **kw))
                    proposal = issue.execute_transition(args, issue.progress_initial(), lambda: 1)
                    self.assertFalse(output.exists())
                    args.plan, args.apply, args.plan_sha256 = False, True, proposal['planSha256']
                    self.cut = cut
                    with self.assertRaises(Cut):
                        issue.execute_transition(args, issue.progress_initial(), lambda: 1)
                    if cut.startswith('before-rename:'):
                        if cut == 'before-rename:26.json':
                            self.assertEqual(read(settings), prior)
                        else:
                            with self.assertRaisesRegex(A.OperationDenied, 'CONTIGUOUS_OPERATION_CHAIN_REQUIRED'):
                                read(settings)
                        self.assertEqual(read(settings, raw), prior)
                    result = issue.execute_transition(args, issue.progress_initial(), lambda: 1)
                    self.assertEqual(issue.execute_transition(args, issue.progress_initial(), lambda: 1), result)
                    self.assertEqual(result['payloadSha256'], expected['sha256'])
                    native = SimpleNamespace(args=SimpleNamespace(install_root=str(root)))
                    NativeG3.verify_return_history(native, transaction, read(settings), change['stage'])
                    issue.sign.assert_called_once()

    def test_upgrade_resumes_every_file_and_both_replacements(self):
        for index, cut in enumerate(UPGRADE_CUTS):
            with self.subTest(cut=cut):
                base = self.root / str(index)
                base.mkdir()
                root, output = base / 'r3', base / 'output'
                root.mkdir()
                chain = root / 'authorization'
                chain.mkdir()
                wrapper, unit = base / 'wrapper', base / 'supervisor.service'
                wrapper.write_bytes(b'old-wrapper')
                unit.write_bytes(b'old-unit')
                args = SimpleNamespace(install_root=str(root), output_directory=str(output), wrapper=str(wrapper),
                    current_wrapper_sha256=B.sha(b'old-wrapper'), plan_sha256=None)
                documents = {'versions/26/broker.json': b'broker',
                             'versions/26/supervisor/configuration.json': b'{}',
                             'versions/26/runtime-configuration.json': b'{}'}
                dirs = ['versions', 'versions/26', 'versions/26/supervisor']

                def custody(path, _mode):
                    path = Path(path)
                    stat = path.stat()
                    return path.read_bytes(), (stat.st_dev, stat.st_ino)

                state = {'versionBefore': 25, 'versionAfter': 26, 'stoppedProvider': [],
                    'writes': {'directories': [str(root / name) for name in dirs]}, 'authorization': {},
                    'unit': {'text': 'new-unit'}, 'unitBefore': {'text': 'old-unit'},
                    'unitIdentity': list(custody(unit, 0o600)[1]),
                    'wrapperBeforeText': 'old-wrapper',
                    'wrapperIdentity': list(custody(wrapper, 0o755)[1]),
                    'configurationSha256': 'c' * 64,
                    'wrapperProposed': {'text': 'new-wrapper', 'sha256': B.sha(b'new-wrapper')}}
                proposal = I.digest_plan(state)
                args.plan_sha256 = proposal['planSha256']
                composed = {'documents': documents}
                supervisor = {'state': 'active'}

                def systemctl(_args, action, *_):
                    if action != 'daemon-reload':
                        supervisor['state'] = {'stop': 'inactive', 'start': 'active'}[action]
                        self.after(action)

                def readback(_args, expected, *_, **_options):
                    self.assertEqual(supervisor['state'], expected)

                with ExitStack() as stack:
                    for target, name, kw in (
                        (U, 'transition_lock', {'return_value': nullcontext()}),
                        (U, 'transition_observation', {'return_value': (state, composed)}),
                        (I, 'native_switch', {'return_value': SimpleNamespace(custody=custody)}),
                        (I, 'UNIT_PATH', {'new': unit}),
                        (I, 'operation_locks', {'return_value': nullcontext()}),
                        (I, 'verify_publication', {'return_value': {'pythonPath': '/fixture/python', 'pythonSha256': 'd' * 64}}),
                        (I, 'command', {}),
                        (I, 'systemctl', {'side_effect': systemctl}),
                        (I, 'service_readback', {'side_effect': readback}),
                    ):
                        stack.enter_context(patch.object(target, name, **kw))
                    self.cut = cut
                    interrupted = {}
                    with self.assertRaises(Cut):
                        U.transition_upgrade(args, proposal, interrupted)
                    if cut == 'replace:wrapper':
                        self.assertEqual(interrupted['switchOutcome'], 'UNPROVEN')
                    for _ in range(2):
                        result = {}
                        U.transition_upgrade(args, proposal, result)
                        self.assertEqual(result['status'], 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING')
                    self.assertEqual((wrapper.read_bytes(), unit.read_bytes()), (b'new-wrapper', b'new-unit'))
                    self.assertEqual({name: (root / name).read_bytes() for name in documents}, documents)

    def test_return_from_each_upgrade_cut_reads_published_unit_wrapper_and_chain(self):
        _, template, _ = forward_fixture()
        payload = template['source']['head']['authorization']
        for index, cut in enumerate(UPGRADE_CUTS):
            with self.subTest(cut=cut), ExitStack() as stack:
                host = self.root / str(index)
                host.mkdir(mode=0o700)
                io = Fixture(host)
                stack.enter_context(io.installed())
                root, wrapper, unit = host / 'r3', host / 'wrapper', host / 'supervisor.service'
                chain = root / 'authorization'
                chain.mkdir(mode=0o700, parents=True)
                read_head = self.chain_reader(stack, chain)
                runtime_source = b'''from pathlib import Path
import hashlib
import json

def load_configuration(path):
    raw = Path(path).read_bytes()
    return json.loads(raw), raw

def bound_bytes(binding):
    raw = Path(binding['path']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == binding['sha256']
    return raw

def verify_files(config):
    bound_bytes(config['leaseQuiesce']['configuration'])
'''
                status = host / 'supervisor-status.json'
                args = SimpleNamespace(install_root=str(root), wrapper=str(wrapper), lock=str(host / 'guard.lock'),
                    docker='/fixture/docker', docker_sha256='a' * 64, docker_socket='unix:///fixture/docker.sock',
                    systemctl='/fixture/systemctl', systemctl_sha256='b' * 64, plan=False)
                io.args = args

                def custody(path, _mode):
                    path = Path(path)
                    row = path.stat()
                    return path.read_bytes(), (row.st_dev, row.st_ino)

                def signed(raw):
                    number = A.validate(raw)['sequence']
                    self.api.write_once(chain / f'{number}.json', raw)
                    self.api.write_once(chain / f'{number}.signature.json', A.sha(raw).encode('ascii'))
                    return head(raw)

                def documents(number, owner):
                    version = U.version_root(root, number)
                    sup_path = version / 'supervisor/configuration.json'
                    owner_binding = {'path': str(Path(owner['journalFile']).parent / 'coordinated-configuration.json'),
                                     'sha256': B.digest(owner)}
                    sup = B.canonical({'statusPath': str(status), 'recoveryJournalRoot': str(root / 'recovery'),
                        'coordinator': {'ownerConfiguration': owner_binding, 'commonLockPath': owner['commonLockFile'],
                                        'nftBinding': io.nft, 'bootPointer': str(io.pointer_path),
                                        'journalPath': owner['journalFile']}})
                    cfg = B.canonical({'pythonPath': '/fixture/python', 'pythonSha256': 'c' * 64,
                        'operation': {'authorizationRoot': str(chain)}, 'sourceHash': B.sha(runtime_source),
                        'registryRoot': str(root / 'registry'), 'candidates': {},
                        'leaseQuiesce': {'configuration': {'path': str(sup_path), 'sha256': B.sha(sup)}}})
                    return {p.relative_to(root).as_posix(): raw for p, raw in (
                        (sup_path, sup), (version / 'runtime-configuration.json', cfg),
                        (version / 'source' / I.C.RUNTIME, runtime_source), (version / 'broker.json', b'{}'))}

                def artifact(number, owner, lease, supersedes):
                    docs = documents(number, owner)
                    cfg = docs[f'versions/{number}/runtime-configuration.json']
                    raw = B.canonical({**payload, 'sequence': number, 'supersedes': supersedes, 'lease': lease,
                                       'runtimeConfigurationSha256': B.sha(cfg)})
                    folders = {parent.as_posix() for name in docs for parent in Path(name).parents if parent.parts}
                    return {'authorization': raw, 'documents': docs, 'hashes': {p: B.sha(v) for p, v in docs.items()},
                            'layout': {'directories0700': sorted(folders)}}

                def binding(number, result):
                    prefix = f'versions/{number}/'
                    docs = result['documents']
                    cfg = B.document(docs[prefix + 'runtime-configuration.json'])
                    return cfg, B.document(docs[prefix + 'supervisor/configuration.json'])

                def unit_version(raw):
                    command = next(line for line in raw.decode('ascii').splitlines() if line.startswith('ExecStart='))
                    return int(command.split('/versions/')[1].split('/')[0])

                def portable_unit(_root, cfg, _sup, version):
                    # Preserve the selected version and supervisor digest in the Windows fixture.
                    digest = cfg['leaseQuiesce']['configuration']['sha256']
                    return f'ExecStart={version.as_posix()}/source/supervisor --sha256 {digest}\n'.encode('ascii')

                if os.name == 'nt':
                    wrapper_bytes = I.wrapper_bytes
                    stack.enter_context(patch.object(I, 'unit_bytes', side_effect=portable_unit))
                    stack.enter_context(patch.object(I, 'wrapper_bytes', side_effect=lambda python, version:
                        wrapper_bytes(python, Path(version).as_posix())))
                    stack.enter_context(patch.object(I.V, 'wrapper_targets', side_effect=lambda raw: tuple(
                        shlex.split(raw.decode('ascii').splitlines()[1])[i] for i in (1, 4, 6))))

                previous = None
                for number in range(1, 8):
                    previous = signed(B.canonical({**payload, 'sequence': number, 'supersedes': previous}))['sha256']
                initial = artifact(8, io.owner, io.previous['authorization']['lease'], previous)
                io.current = io.previous = signed(initial['authorization'])
                for relative, raw in initial['documents'].items():
                    path = root / relative
                    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    self.api.write_once(path, raw)
                cfg, sup = binding(8, initial)
                self.api.write_once(wrapper, I.wrapper_bytes(cfg['pythonPath'], U.version_root(root, 8).as_posix()))
                self.api.write_once(unit, I.unit_bytes(root, cfg, sup, U.version_root(root, 8)))
                io.head = lambda: read_head(payload)
                loaded = unit.read_bytes()
                active = True

                def systemctl(_args, action, *_):
                    nonlocal loaded, active
                    if action == 'show':
                        reload = 'no' if loaded == unit.read_bytes() else 'yes'
                        state, sub = ('active', 'running') if active else ('inactive', 'dead')
                        return (f'FragmentPath={unit}\nLoadState=loaded\nDropInPaths=\nNeedDaemonReload={reload}\n'
                                f'ActiveState={state}\nSubState={sub}\n').encode('ascii')
                    if action == 'daemon-reload':
                        loaded = unit.read_bytes()
                        return
                    active = action == 'start'
                    if active:
                        status.write_bytes(B.canonical({'schema': 'ouf.semantic-provider-lease-supervisor-status.v1',
                            'state': 'WAITING', 'reason': 'EPOCH_NOT_LIVE', 'epochs': dict.fromkeys(A.ROLES),
                            'renewals': 0, 'authorizationSequence': unit_version(loaded), 'activationsLastHour': 0}))
                    self.after(action)

                def observe_migration():
                    cfg, _ = io.runtime()
                    sup = B.document(io.bound(cfg['leaseQuiesce']['configuration']))
                    journal = B.document(B.private(sup['coordinator']['journalPath']))
                    role = {'docker': {'Status': 'exited', 'Running': False, 'Pid': 0, 'RestartPolicy': 'no'},
                            'epoch': {'state': 'DELETED', 'live': False}}
                    return {'candidates': dict.fromkeys(A.ROLES, role), 'authorization': io.head(), 'tables': {},
                        'configurationSha256': B.digest(cfg), 'lease': {k: journal[k] for k in ('state', 'leaseAuthorized')},
                        'supervisor': {**B.document(status.read_bytes()), 'unit': dict(line.split('=', 1)
                                         for line in systemctl(args, 'show').decode('ascii').splitlines())}}

                io.observe = observe_migration
                io.verify_upgrade = NativeG3.verify_upgrade.__get__(io)
                old_bindings = io.bindings
                io.bindings = lambda: {**old_bindings(), 'r3': {'lock': args.lock}}
                forward = T.plan(io)
                target = T.stage(io, forward, forward['planSha256'])
                footprint = forward['footprint']
                candidate_lease = {**io.previous['authorization']['lease'], 'ownerConfigurationSha256': target['ownerSha256'],
                    'generation': 3, 'projection': A.LEASE_G3_PROJECTION, 'footprint': footprint, 'leaseStructureHash': footprint}
                result = artifact(9, target['owner'], candidate_lease, io.previous['sha256'])
                io.new = signed(result['authorization'])
                T.switch(io, forward, forward['planSha256'])

                def upgrade_input(plan, target, result, claim):
                    data = {L.PLAN: B.canonical(plan), L.STAGE: B.canonical(target),
                            'coordinator': B.canonical(target['owner'])}
                    previous = plan.get('previousHead', forward['source']['head'])
                    change = {'plan': plan, 'stage': target, 'claim': str(claim), 'forward': forward,
                              'wrapper': str(wrapper), 'previous': previous}
                    reader = SimpleNamespace(hashes={k: B.sha(v) for k, v in data.items()}, verify=lambda: None)
                    return (reader, data, {}, {}), change, result

                inputs = upgrade_input(forward, target, result, io.work)

                def verify_publication(_root, composed, *, code_root, **_options):
                    for relative, raw in composed['documents'].items():
                        self.assertEqual((root / relative).read_bytes(), raw)
                    return U.installed_runtime(root, code_root, io.head()['authorization'])[1]

                # The production observer reads the actual version paths, chain, selection and unit.
                switch = SimpleNamespace(custody=custody, directory=lambda path: path.stat())
                for module, name, options in (
                    (U, 'read_inputs', {'side_effect': lambda _: inputs[0]}),
                    (L, 'from_files', {'side_effect': lambda *_: inputs[1]}),
                    (I.C, 'compose', {'side_effect': lambda *_, **_options: inputs[2]}),
                    (I, 'authorization', {'side_effect': lambda *_: (None, io.head())}),
                    (I, 'native_switch', {'return_value': switch}),
                    (I, 'UNIT_PATH', {'new': unit}),
                    (I, 'operation_locks', {'return_value': nullcontext()}),
                    (U, 'transition_lock', {'return_value': nullcontext()}),
                    (U, 'stopped_provider', {'return_value': {}}),
                    (I.V, 'absolute', {'side_effect': Path}),
                    (I.V, 'private_directory', {'side_effect': lambda path: Path(path).stat()}),
                    (I.V, 'guard_lock', {'return_value': {'path': args.lock}}),
                    (I, 'verify_publication', {'side_effect': verify_publication}),
                    (I, 'command', {}),
                    (I, 'systemctl', {'side_effect': systemctl}),
                ):
                    stack.enter_context(patch.object(module, name, **options))

                def proposal(directory):
                    args.output_directory = str(host / directory)
                    args.current_wrapper_sha256 = B.sha(wrapper.read_bytes())
                    observed, _ = U.transition_observation(args)
                    plan = I.digest_plan(observed)
                    args.plan_sha256 = plan['planSha256']
                    return plan

                interrupted = proposal('forward-upgrade')
                self.cut = cut
                with self.assertRaises(Cut):
                    U.transition_upgrade(args, interrupted, {})
                installed = 9 if cut in ('replace:wrapper', 'result.json') else 8
                published_unit = 9 if cut in UPGRADE_CUTS[4:] else 8
                self.assertEqual(int(I.wrapper_code_root(root, wrapper.read_bytes()).name), installed)
                self.assertEqual(unit_version(unit.read_bytes()), published_unit)
                if cut == 'replace:supervisor.service':
                    self.assertEqual(unit_version(loaded), 8)
                    self.assertFalse(active)

                reverse = T.return_plan(io, forward)
                target = T.stage_return(io, reverse, reverse['planSha256'])
                old_lease = io.previous['authorization']['lease']
                restored = {**old_lease, 'ownerConfigurationSha256': target['ownerSha256'],
                            'leaseStructureHash': target['owner']['expectedStructureHash']}
                result = artifact(10, target['owner'], restored, io.new['sha256'])
                final_head = signed(result['authorization'])
                T.switch_return(io, reverse, reverse['planSha256'])
                inputs = upgrade_input(reverse, target, result, io.return_work)
                returning = proposal('reverse-upgrade')
                self.assertEqual((returning['versionBefore'], returning['versionAfter']), (installed, 10))
                self.assertEqual(unit_version(returning['unitBefore']['text'].encode('ascii')), published_unit)
                report = {}
                U.transition_upgrade(args, returning, report)
                self.assertEqual(report['status'], 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING')
                self.assertEqual(int(I.wrapper_code_root(root, wrapper.read_bytes()).name), 10)
                self.assertEqual(unit_version(unit.read_bytes()), 10)
                self.assertEqual(B.document(status.read_bytes())['authorizationSequence'], 10)
                self.assertEqual(io.head(), final_head)
                T.finalize_return(io, reverse, reverse['planSha256'])
                self.assertEqual(set(io.pairs), {'lease_g2'})
                T.require_open(io.pointer_path)
