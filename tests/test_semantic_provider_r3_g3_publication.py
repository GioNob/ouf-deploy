"""D-114 crash replay at the issuer and upgrade persistence boundaries."""
from contextlib import ExitStack, nullcontext
import importlib.util
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_semantic_lease_kernel_g3_boot import Cut, Fake, ROOT
from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_journal as J, transition_g3 as T
from tools.semantic_provider_operation import authorization as A, supersede_gate as gate
from tools.semantic_provider_r3 import install_common as I, lease_transition as L, upgrade as U
from test_semantic_provider_r3_g3_transition import compose_transition, forward_fixture, head

spec = importlib.util.spec_from_file_location('d114_issuer', ROOT / 'scripts/issue-semantic-provider-operation-authorization.py')
issue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(issue)


class Publication(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(dir=ROOT))
        self.root = Path(directory)
        self.api = Fake(None)
        self.trace = []
        self.cut = None
        durable = T.durable_file
        replace = os.replace

        def publish(path, raw):
            durable(path, raw, self.api)
            self.after(Path(path).name)

        def rename(source, destination):
            replace(source, destination)
            self.after('replace:' + Path(destination).name)

        self.enterContext(patch.object(T, 'durable_file', side_effect=publish))
        self.enterContext(patch.object(os, 'replace', side_effect=rename))
        self.enterContext(patch.object(os, 'O_NOFOLLOW', getattr(os, 'O_NOFOLLOW', 0), create=True))
        self.enterContext(patch.object(J, 'private_directory', side_effect=lambda _, p: p.stat()))
        for name in ('private', 'write_once', 'sync'):
            self.enterContext(patch.object(B, name, getattr(self.api, name)))
        self.enterContext(patch.object(B, 'lock', side_effect=lambda _: nullcontext()))
        self.enterContext(patch.object(B, 'directory_lock', side_effect=lambda _: nullcontext()))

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
        inputs, composed = compose_transition(base, forward, owner)
        raw = composed['authorization']
        expected = head(raw)
        prior = forward['source']['head']
        change = L.from_files(inputs['files'], I.C.document)
        settings = I.C.document(inputs['files']['settings'])
        for index, cut in enumerate(('issue-claim.json', 'prepared-signature.json', '26.json',
                                     '26.signature.json', 'result.json')):
            with self.subTest(cut=cut):
                root = self.root / str(index)
                root.mkdir()
                chain, output = root / 'authorization', root / 'output'
                chain.mkdir()
                args = SimpleNamespace(plan=True, apply=False, plan_sha256=None)
                evidence = {'rolesStopped': True}
                envelope = b'synthetic verified Ed25519 envelope'

                def observe(_args, _clock, *, transition_claim=None):
                    plan = {'payload': expected['authorization'], 'payloadSha256': expected['sha256'],
                            'previousHead': prior, 'outputDirectory': str(output)}
                    return (plan, composed, Mock(), None, None, None, None, None, settings), change, inputs['files']

                def read_head(_args, _module, _settings, _clock, *, pending_payload=None):
                    payload, signature = chain / '26.json', chain / '26.signature.json'
                    if signature.exists():
                        self.assertEqual((payload.read_bytes(), signature.read_bytes()), (raw, envelope))
                        return expected
                    if payload.exists():
                        self.assertEqual(pending_payload, raw)
                    return prior

                with ExitStack() as stack:
                    for target, name, kw in (
                        (issue, 'destinations', {'return_value': (output, chain, (), ())}),
                        (issue, 'observe', {'side_effect': observe}),
                        (issue, 'authorization_head', {'side_effect': read_head}),
                        (issue, 'chain_lock', {}),
                        (issue, 'sign', {'return_value': envelope}),
                        (gate, 'operation_locks', {'return_value': nullcontext()}),
                        (gate, 'observe', {'return_value': evidence}),
                        (L, 'verify_staging', {}),
                        (A, 'verify_entry', {}),
                    ):
                        stack.enter_context(patch.object(target, name, **kw))
                    proposal = issue.execute_transition(args, issue.progress_initial(), lambda: 1)
                    self.assertFalse(output.exists())
                    args.plan, args.apply, args.plan_sha256 = False, True, proposal['planSha256']
                    self.cut = cut
                    with self.assertRaises(Cut):
                        issue.execute_transition(args, issue.progress_initial(), lambda: 1)
                    result = issue.execute_transition(args, issue.progress_initial(), lambda: 1)
                    self.assertEqual(issue.execute_transition(args, issue.progress_initial(), lambda: 1), result)
                    self.assertEqual(result['payloadSha256'], expected['sha256'])
                    issue.sign.assert_called_once()

    def test_upgrade_resumes_every_file_and_both_replacements(self):
        cuts = ('upgrade-claim.json', 'broker.json', 'configuration.json', 'runtime-configuration.json',
                'replace:supervisor.service', 'start', 'replace:wrapper', 'result.json')
        for index, cut in enumerate(cuts):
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
