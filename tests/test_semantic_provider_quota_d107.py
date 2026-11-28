"""D-107 regressions and an opt-in disposable APISIX fixture."""

from contextlib import nullcontext
from copy import deepcopy
from io import BytesIO
import importlib.util
import os
from pathlib import Path, PurePosixPath
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from tools.semantic_provider_r3 import compose, quota_observer, upgrade
from tools.semantic_frame_compiler.quota_policy import D107_ROOT
from tools.semantic_provider_routes import custody as C, publication as P, quota_migration as M
from tools.semantic_provider_routes import quota_b1 as B, quota_release as Q, quota_window as W, routes as R
from test_semantic_provider_routes_d052 import api_bytes


ROOT = Path(__file__).resolve().parents[1]


def fixture_archive(reader):
    buf = BytesIO()
    with ZipFile(buf, 'w') as archive:
        archive.writestr(M.READER_MEMBER, reader)
    return buf.getvalue()


def cli_module():
    spec = importlib.util.spec_from_file_location('d107_cli', ROOT / 'scripts/semantic-provider-quota.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class QuotaRelease(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        (self.root / 'data').mkdir()
        (self.root / 'releases').mkdir()
        self.file = self.root / 'data' / Q.DATA
        self.initial = b'{ "timeWindowSeconds": 60, "count": 200 }\n'
        self.file.write_bytes(self.initial)
        self.profile = self.root / 'profile.json'
        (self.root / 'active.json').write_bytes(R.canonical({'status': 'QUOTA_ACTIVATED',
                                                             'initial': Q.describe(self.initial)}))
        (self.root / 'head.json').write_bytes(b'null\n')
        self.enterContext(patch.object(C, 'locked', return_value=nullcontext()))
        self.enterContext(patch.object(C, 'directory', side_effect=lambda path, **_: path.stat()))
        self.enterContext(patch.object(C, 'sync_dir'))
        self.enterContext(patch.object(C, 'read', side_effect=self.read))
        self.enterContext(patch.object(C, 'write_once', side_effect=self.write_once))

    @staticmethod
    def read(path, expected=None, *, metadata=None, limit=1048576):
        raw = Path(path).read_bytes()
        R.require(len(raw) <= limit and (expected is None or R.sha(raw) == expected), 'CUSTODY')
        return raw

    @staticmethod
    def write_once(path, raw, metadata=None):
        with path.open('xb') as stream:
            stream.write(raw)

    def declare(self, count, window):
        value = {'gateway': {'values': {Q.PREFIX + 'count': count, Q.PREFIX + 'timeWindowSeconds': window}}}
        raw = R.canonical(value)
        self.profile.write_bytes(raw)
        return R.sha(raw)

    def publish(self, release, count, window, expected, **options):
        return Q.execute('apply', root=self.root, release=release, profile_path=self.profile,
                         profile_sha=self.declare(count, window), expected=expected, **options)

    def test_two_publications_and_exact_snapshot_returns_with_same_r3(self):
        signature = self.root / 'r3.signature.json'
        signature.write_bytes(b'synthetic retained signature')
        sealed_routes = self.root / 'apisix.yaml'
        sealed_routes.write_bytes(b'candidate sealed routes')
        readbacks = []
        first = self.publish('one', 300, 65, R.sha(self.initial),
                             readback=lambda _, raw: readbacks.append(raw))
        self.assertEqual(readbacks, [self.initial, Q.encoded({'count': 300, 'timeWindowSeconds': 65})])
        second = self.publish('two', 310, 70, first['after']['sha256'])
        self.assertEqual(second['parent'], 'one')
        self.declare(1, 1)
        with self.assertRaisesRegex(R.Held, 'QUOTA_RETURN_HEAD_CHANGED'):
            Q.execute('return', root=self.root, release='stale', returned='one', expected=second['after']['sha256'])
        returned = Q.execute('return', root=self.root, release='three', returned='two', expected=second['after']['sha256'])
        self.assertEqual(returned['after'], first['after'])
        Q.execute('return', root=self.root, release='four', returned='three', expected=returned['after']['sha256'])
        self.assertEqual(self.file.read_bytes(), (self.root / 'releases' / 'two' / 'after').read_bytes())
        self.assertEqual((self.root / 'releases' / 'one' / 'before').read_bytes(), self.initial)
        self.assertEqual(signature.read_bytes(), b'synthetic retained signature')
        self.assertEqual(sealed_routes.read_bytes(), b'candidate sealed routes')

    def test_first_ordinary_return_uses_exact_bytes(self):
        first = self.publish('one', 310, 70, R.sha(self.initial))
        Q.execute('return', root=self.root, release='back', returned='one', expected=first['after']['sha256'])
        self.assertEqual(self.file.read_bytes(), self.initial)

    def test_release_id_checked_before_unchanged_apply_and_return(self):
        first = self.publish('one', 200, 60, R.sha(self.initial))
        digest = first['after']['sha256']
        folder = self.root / 'releases' / 'one'
        record = R.decode((folder / 'snapshot.json').read_bytes()) | {'before': first['after']}
        (folder / 'before').write_bytes(self.file.read_bytes())
        (folder / 'snapshot.json').write_bytes(R.canonical(record))
        (folder / 'result.json').write_bytes(R.canonical({'status': 'QUOTA_PUBLISHED', **record}))
        for release, error in (('../invalid', 'QUOTA_RELEASE_ID_INVALID'), ('one', 'QUOTA_RELEASE_ID_EXISTS')):
            with self.subTest(release=release), self.assertRaisesRegex(R.Held, error):
                self.publish(release, 200, 60, digest)
            with self.subTest(release=release), self.assertRaisesRegex(R.Held, error):
                Q.execute('return', root=self.root, release=release, expected=digest, returned='one')
        self.assertEqual(self.publish('unused', 200, 60, digest)['status'], 'QUOTA_UNCHANGED')
        self.assertEqual(Q.execute('return', root=self.root, release='unused', returned='one',
                                   expected=digest)['status'], 'QUOTA_UNCHANGED')
        self.assertEqual([folder.name for folder in (self.root / 'releases').iterdir()], ['one'])

    def test_invalid_profile_and_live_file_block_before_effect(self):
        for count, window in ((True, 60), (1, 0), (1001, 3600), (999, 3601), ('12', 20), (1.0, 4)):
            with self.subTest(count=count, window=window), self.assertRaisesRegex(R.Held, 'QUOTA_INVALID'):
                self.publish('bad', count, window, R.sha(self.initial))
        for raw in (b'{"count":1,"count":2,"timeWindowSeconds":60}', b'{"count":1.0,"timeWindowSeconds":60}',
                    b'{"count":2}', b'{"count":2,"timeWindowSeconds":null}', b' ' * 129):
            self.file.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(R.Held):
                Q.execute('read', root=self.root)
        self.assertEqual(list((self.root / 'releases').iterdir()), [])

    def test_reconcile_after_rename_and_uncertain_readback(self):
        def verify(_, raw):
            R.require(raw == self.initial, 'READBACK_INTERRUPTED')

        with self.assertRaisesRegex(R.Held, 'READBACK_INTERRUPTED'):
            self.publish('one', 1, 1, R.sha(self.initial), readback=verify)
        with self.assertRaisesRegex(R.Held, 'QUOTA_RECONCILIATION_REQUIRED'):
            Q.execute('read', root=self.root)
        result = Q.execute('reconcile', root=self.root, release='one')
        self.assertEqual(result['after']['quota'], {'count': 1, 'timeWindowSeconds': 1})
        self.assertEqual(result, Q.execute('reconcile', root=self.root, release='one'))

    def test_reconcile_before_rename(self):
        replace = os.replace

        def interrupt(src, dst):
            if dst == self.file:
                raise OSError('synthetic interruption')
            return replace(src, dst)

        with patch.object(Q.os, 'replace', side_effect=interrupt), self.assertRaises(OSError):
            self.publish('one', 1000, 3600, R.sha(self.initial))
        self.assertEqual(Q.execute('reconcile', root=self.root, release='one')['status'],
                         'QUOTA_UNCHANGED_AFTER_INTERRUPTION')
        self.assertEqual(Q.execute('read', root=self.root)['sha256'], R.sha(self.initial))


class Migration(unittest.TestCase):
    def test_b1_r3_authorize_only_the_two_quota_mounts(self):
        from test_semantic_provider_r3_v25 import fixture

        inputs, _, predecessor = fixture(sealed=True)
        files = inputs['files']
        previous = {key: compose.document(files['southbound/' + key]) for key in B.A.RECIPE_PARTS}
        adapter = compose.document(files['adapter/policy'])
        old = compose.document(files['acceptance'])
        cids = {role: row['containerId'] for role, row in old['roles'].items()}
        routes, = [row for row in previous['policy']['sources'] if row['target'] == P.TARGET]
        destination = PurePosixPath(D107_ROOT) / 'candidate-apisix.yaml'
        plan = {'schema': M.SCHEMA, 'predecessor': {'cids': cids},
                'predecessorRoutes': P.binding(routes['source'], routes['sha256']),
                'candidateRoutes': P.binding(destination, '2' * 64),
                'dataMount': M.mount(PurePosixPath(D107_ROOT) / 'data', M.TARGET_DIR),
                'stateMount': M.mount(PurePosixPath(D107_ROOT) / 'state', M.STATE_TARGET) | {'readOnly': False},
                'predecessorAcceptanceSha256': R.sha(files['acceptance']),
                'predecessorFramePolicySha256': R.sha(R.canonical(previous['policy']))}
        template = deepcopy(previous['template'])
        mounts = template['expectedOci']['mounts']
        next(row for row in mounts if row['destination'] == P.TARGET)['source'] = str(destination)
        for item in (plan['dataMount'], plan['stateMount']):
            options = ['rbind', 'rprivate'] + (['rro'] if item['readOnly'] else [])
            mounts.append({'destination': item['target'], 'source': item['source'], 'type': 'bind', 'options': options})
        successor = '9' * 64
        context = previous['context'] | {'containerId': successor, 'rootfsPath': previous['context']['rootfsPath']
                                       .removesuffix('/' + cids['southbound']) + '/' + successor}
        candidate = B.revise(previous, template, context, plan)
        frame = {'Id': successor, 'Image': old['roles']['southbound']['imageId'], 'RestartCount': 0,
                 'HostConfig': {'RestartPolicy': {'Name': 'no'}, 'Runtime': 'ouf-semantic-admitted-v2'},
                 'Config': {'Labels': {B.OWNER_LABEL: 'f' * 32}},
                 'State': {'Status': 'created', 'Running': False, 'Paused': False, 'Restarting': False,
                           'Pid': 0, 'StartedAt': '0001-01-01T00:00:00Z'},
                 'Mounts': [{'Type': 'bind', 'Source': row['source'], 'Destination': row['target'],
                             'RW': not row['readOnly']} for row in candidate['policy']['manifest']['mounts']]}
        observed = B.observe_candidate(frame, candidate['policy'], old['roles']['southbound'], successor, 'a' * 64)
        self.assertEqual((observed['newCid'], observed['predecessorCid']), (successor, cids['southbound']))
        with self.assertRaisesRegex(R.Held, 'QUOTA_LIVE_MOUNT_UNPROVEN'):
            bad_frame = deepcopy(frame)
            bad_frame['Mounts'][-2]['RW'] = True
            B.observe_candidate(bad_frame, candidate['policy'], old['roles']['southbound'], successor, 'a' * 64)
        with self.assertRaisesRegex(ValueError, 'SOURCE_MOUNT_DRIFT'):
            bad = deepcopy(template)
            bad['expectedOci']['mounts'][-2]['options'].remove('rro')
            B.revise(previous, bad, context, plan)

        old_payload = compose.document(predecessor['authorization'])
        old_head = R.sha(predecessor['authorization'])
        plan['predecessor']['r3'] = {'version': 25, 'authorization': {'sha256': old_head}}
        receipt = {'status': 'QUOTA_MIGRATION_STAGED', 'plan': plan, 'planSha256': R.sha(R.canonical(plan))}
        selected = cids | {'southbound': successor}
        settings = compose.document(files['settings']) | {'compositionCeiling': 25}
        returning = files | {'settings': R.canonical(settings), compose.QUOTA_INPUT: R.canonical(receipt)}
        forward = dict(returning)
        accepted = deepcopy(old)
        accepted['generation'] += 1
        accepted['roles']['southbound']['containerId'] = successor
        for part, value in candidate.items():
            raw = R.canonical(value) + b'\n'
            forward['southbound/' + part] = raw
            accepted['roles']['southbound']['recipe'][part]['sha256'] = R.sha(raw)
        successors = compose.document(files['successors'])
        row, = [row for row in successors['containers'] if row['containerId'] == cids['southbound']]
        row['containerId'] = successor
        successors['transactions'][successor] = successors['transactions'].pop(cids['southbound'])
        forward['successors'] = R.canonical(successors)
        pins = accepted['preparationA']['files']
        pins['successors']['sha256'] = R.sha(forward['successors'])
        manifest = compose.document(files['a2Manifest'])
        manifest['manifest']['successors'] = successors
        entry, = [entry for entry in manifest['manifest']['filesCreated'] if entry['path'] == pins['successors']['path']]
        entry['sha256'] = pins['successors']['sha256']
        forward['a2Manifest'] = R.canonical(manifest)
        pins['manifest']['sha256'] = R.sha(forward['a2Manifest'])
        rootfs = compose.document(files['rootfs'])
        rootfs['aSuccessors']['sha256'] = pins['successors']['sha256']
        rootfs['roles']['southbound']['containerId'] = successor
        forward['rootfs'] = R.canonical(rootfs)
        forward['acceptance'] = compose.ACCEPT.build_acceptance(**accepted)
        projection = compose.document(files['southbound/routesProjection']) | {
            'source': str(destination), 'sha256': plan['candidateRoutes']['sha256']}
        forward['southbound/routesProjection'] = R.canonical(projection)

        self.assertEqual(upgrade.quota_pair(receipt, old_payload, selected, 26), 'forward')
        switched = compose.compose(inputs | {'files': forward}, 26, supersedes=old_head)
        new_payload = compose.document(switched['authorization'])
        self.assertEqual(new_payload['roles']['southbound']['containerId'], successor)
        self.assertEqual(new_payload['acceptanceSha256'], R.sha(forward['acceptance']))
        self.assertEqual(upgrade.quota_pair(receipt, new_payload, cids, 27), 'return')
        restored = compose.compose(inputs | {'files': returning}, 27, supersedes=R.sha(switched['authorization']))
        restored_payload = compose.document(restored['authorization'])
        self.assertEqual(restored_payload['roles']['southbound']['containerId'], cids['southbound'])
        self.assertEqual(restored_payload['acceptanceSha256'], old_payload['acceptanceSha256'])
        policy_path = '/documents/southbound/frame-policy.json'
        self.assertEqual(restored['documents']['versions/27' + policy_path],
                         predecessor['documents']['versions/25' + policy_path])
        self.assertEqual(compose.quota_selection(receipt, files['acceptance'],
                         {'adapter': adapter, 'southbound': previous['policy']}, old_payload['roles']), 'return')
        with self.assertRaisesRegex(compose.A.OperationDenied, 'R3_D107_SELECTION_DRIFT'):
            compose.quota_selection(receipt, files['acceptance'] + b' ',
                                    {'adapter': adapter, 'southbound': previous['policy']}, old_payload['roles'])
        with self.assertRaisesRegex(compose.A.OperationDenied, 'R3_D107_RETURN_DRIFT'):
            upgrade.quota_pair(receipt, new_payload, cids, 28)

        # The emitted observer must understand the same closed source set and
        # still reject an arbitrary writable bind.
        import ast
        from tools.semantic_frame_compiler.build_frame_observer_v2 import literal
        blob = inputs['sources'][compose.OBSERVER_V2]
        generated = switched['documents']['versions/26/source/' + compose.OBSERVER_V2]
        self.assertEqual(generated, quota_observer.build(blob))
        self.assertEqual(restored['documents']['versions/27/source/' + compose.OBSERVER_V2], blob)
        modules = literal(ast.parse(generated), 'SOURCES')
        from types import ModuleType
        tools_namespace = ModuleType('tools')
        closure = {'tools': tools_namespace}
        for name in ('review_semantic_oci_policy', 'observe_semantic_mount_view', 'observe_semantic_creation_frame'):
            module = ModuleType('tools.' + name)
            closure[module.__name__] = module
            setattr(tools_namespace, name, module)
            with patch.dict(sys.modules, closure):
                exec(compile(modules[name], name, 'exec'), vars(module))
        checker = tools_namespace.observe_semantic_creation_frame.inputs
        checker(candidate['policy']['sources'])
        tampered = deepcopy(candidate['policy']['sources'])
        tampered[0]['readOnly'] = False
        with self.assertRaisesRegex(ValueError, 'EXACT_SOURCE_FRAME_INPUTS_REQUIRED'):
            checker(tampered)

    def test_gateway_artifact_pin_is_independent_of_migration_arguments(self):
        reader = b'return function() return 503 end\n'
        archive = fixture_archive(reader)
        digest = R.sha(archive)
        artifact = Path('/fixture/gateway.zip')
        pin = {'schema': 'ouf.gateway-qualified-quota-artifact.v1', 'artifact': P.binding(artifact, digest)}
        served = archive

        def read(path, expected=None, **_):
            if path == M.GATEWAY_PIN:
                self.assertIsNone(expected)
                return R.canonical(pin)
            self.assertEqual((path, expected), (str(artifact), digest))
            R.require(R.sha(served) == expected, 'INPUT_SHA256_MISMATCH')
            return served

        with patch.object(C, 'directory'), patch.object(C, 'read', side_effect=read):
            self.assertEqual(M.qualified_reader(), (reader, digest))
            served = fixture_archive(b'return function() end\n')
            with self.assertRaisesRegex(R.Held, 'INPUT_SHA256_MISMATCH'):
                M.qualified_reader()

    def test_projection_is_private_and_public_result_omits_private_routes(self):
        cli = cli_module()
        view = R.project(P.SOURCE, api_bytes())
        view['adapterTlsIdentity'] = {'dnsNames': ['private.example'], 'certificateSha256': 'd' * 64}
        args = SimpleNamespace(output='/private/projection.json')
        with (patch.object(M, 'project', return_value=view), patch.object(C, 'absolute', side_effect=Path),
              patch.object(C, 'directory') as directory, patch.object(C, 'write_once') as write,
              patch.object(W, 'check')):
            report = cli.private_projection(args)
        raw = R.canonical(view) + b'\n'
        directory.assert_called_once_with(Path(args.output).parent, private=True)
        write.assert_called_once_with(Path(args.output), raw)
        self.assertEqual(report, {'status': 'QUOTA_PROJECTION_WRITTEN', 'projectionSha256': R.sha(raw)})
        self.assertNotIn(b'private.example', R.canonical(report))
        self.assertNotIn(b'fixture-adapter.invalid', R.canonical(report))

    def test_migration_cli_checks_window_before_dispatch(self):
        cli = cli_module()
        window = {'schema': 'ouf.semantic-provider-quota-window.v1', 'opensAt': 100, 'closesAt': 200}
        for now in (99, 200):
            pins = SimpleNamespace(action='stage', window='/private/window.json', window_sha256='f' * 64)
            isolated = SimpleNamespace(platform='linux', flags=SimpleNamespace(isolated=True), dont_write_bytecode=True)
            with (self.subTest(now=now), patch.object(cli, 'arguments', return_value=pins),
                  patch.object(cli, 'sys', isolated), patch.object(os, 'geteuid', create=True, return_value=0),
                  patch.object(os, 'getegid', create=True, return_value=0), patch.object(os, 'umask'),
                  patch.object(C, 'read', return_value=R.canonical(window)), patch.object(W.time, 'time', return_value=now),
                  patch.object(M, 'prepare') as prepare, patch('builtins.print') as out):
                self.assertEqual(cli.main(), 1)
                prepare.assert_not_called()
                self.assertIn('QUOTA_WINDOW_CLOSED', out.call_args.args[0])

    def test_exact_predecessor_candidate_predecessor(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'apisix.yaml'
            document = R.parse_routes(api_bytes())
            document['routes'][0]['plugins']['limit-count']['count'] = 37
            document['routes'][1]['plugins']['limit-count']['time_window'] = 83
            original = b' ' + R.canonical(document) + b'\n' + R.TRAILER
            path.write_bytes(original)
            reader = b'return function() local file = io.open(RATE_FILE, "r") end\n'
            state = M.STATE_TARGET
            candidate, old = M.route_delta(path.read_bytes(), reader, state)
            self.assertEqual([row['quota'] for row in old], [{'count': 37, 'timeWindowSeconds': 60},
                                                            {'count': 20, 'timeWindowSeconds': 83}])
            plan = {'stateDirectory': state, 'routes': old, 'readerSha256': R.sha(reader),
                    'predecessorRoutes': P.binding(P.SOURCE, R.sha(original)),
                    'candidateRoutes': P.binding(M.CANDIDATE_ROUTES, R.sha(candidate))}
            projection = M.candidate_projection(M.CANDIDATE_ROUTES, candidate, original, reader, plan)
            self.assertEqual(projection['sha256'], R.sha(candidate))
            self.assertNotIn(b'TEST_KEY', R.canonical(projection))
            self.assertNotIn(b'RECEIPT_KEY_ENV', R.canonical(projection))
            with self.assertRaises(R.Held):
                M.candidate_projection(M.CANDIDATE_ROUTES, candidate.replace(b'9443', b'9444'), original, reader, plan)
            with self.assertRaises(R.Held):
                R.project(path, candidate)
            # Reconstruct the old route document for comparison while retaining
            # the real fixture bytes independently across both selections.
            expected = R.parse_routes(candidate)
            for previous, current in zip(document['routes'], expected['routes']):
                current['plugins']['serverless-post-function']['functions'].pop()
                current['plugins']['limit-count'] = previous['plugins']['limit-count']
            self.assertEqual(expected, document)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(R.parse_routes(path.read_bytes()), document)

    def test_return_requires_signed_predecessor_and_exact_private_backup(self):
        original = api_bytes()
        digest = R.sha(original)
        routes = [{'id': 's', 'uri': '/search', 'method': 'POST', 'quota': {'count': 37, 'timeWindowSeconds': 91}}]
        cids = {'adapter': '1' * 64, 'southbound': '2' * 64}
        plan = {'schema': M.SCHEMA, 'predecessorRoutes': P.binding(P.SOURCE, digest), 'routes': routes,
                'predecessor': {'cids': cids, 'r3': {'version': 37, 'authorization': {'sha256': 'e' * 64}}},
                'predecessorAcceptanceSha256': 'a' * 64, 'predecessorFramePolicySha256': 'd' * 64}
        receipt = {'status': 'QUOTA_MIGRATION_STAGED', 'planSha256': R.sha(R.canonical(plan)), 'plan': plan}
        observed = {'r3': {'authorization': {'sha256': 'b' * 64}}}
        policy = {'sources': [M.mount(P.SOURCE, P.TARGET) | {'sha256': digest}]}
        intervening = {'supersedes': 'e' * 64, 'roles': {'adapter': {'containerId': cids['adapter']},
                       'southbound': {'containerId': '3' * 64}}}
        auth = {'acceptanceSha256': 'a' * 64, 'supersedes': R.sha(R.canonical(intervening)),
                'roles': {'southbound': {'framePolicySha256': 'd' * 64}}}
        pins = SimpleNamespace(migration_sha256='c' * 64, acceptance_sha256='a' * 64, r3_head_sha256='b' * 64, r3_version=39,
                               adapter_cid=cids['adapter'], southbound_cid=cids['southbound'])
        with (patch.object(M.O, 'fenced', return_value=nullcontext()),
              patch.object(C, 'locked', return_value=nullcontext()),
              patch.object(C, 'read', side_effect=[R.canonical(receipt), R.canonical(intervening), original]),
              patch.object(P, 'route_source', return_value=original),
              patch.object(M, 'predecessor_observation', return_value=observed),
              patch.object(M, 'signed_policy', return_value=(auth, policy))):
            result = M.verify_return(pins, docker=object())
        self.assertEqual(result['routes'], routes)
        self.assertEqual(result['predecessorRoutesSha256'], digest)

    def test_signed_route_binding_needs_full_digest(self):
        policy = {'sources': [M.mount(P.SOURCE, P.TARGET) | {'sha256': 'a' * 64}]}
        M.route_source(policy, P.SOURCE, 'a' * 64)
        with self.assertRaisesRegex(R.Held, 'QUOTA_SIGNED_ROUTES_UNPROVEN'):
            M.route_source(policy, P.SOURCE, 'b' * 64)


@unittest.skipUnless(sys.platform == 'linux' and os.environ.get('OUF_D107_GATEWAY_ARTIFACT'),
                     'requires the qualified Gateway artifact and disposable Linux APISIX fixture')
class QualifiedRoutes(unittest.TestCase):
    def test_invalid_or_missing_data_denies_post_and_get_in_apisix(self):
        import http.client
        import socket
        import time
        from test_gateway_release_native import docker

        artifact = os.environ['OUF_D107_GATEWAY_ARTIFACT']
        raw = Path(artifact).read_bytes()
        digest = os.environ['OUF_D107_GATEWAY_ARTIFACT_SHA256']
        self.assertEqual(R.sha(raw), digest)
        with ZipFile(BytesIO(raw)) as archive:
            reader = archive.read(M.READER_MEMBER)
        candidate, _ = M.route_delta(api_bytes(), reader, M.STATE_TARGET)
        routes = R.parse_routes(candidate)['routes']
        self.assertEqual({tuple(route['methods']) for route in routes}, {('POST',), ('GET',)})
        # Fixture admission marks a matched route. The final function supplies
        # a response only when the exact emitted reader allows the request.
        for route in routes:
            quota = route['plugins']['serverless-post-function']['functions'][-1]
            route['plugins'] = {'serverless-post-function': {'phase': 'access', 'functions': [
                'return function() ngx.header["X-Fixture-Route"] = "yes" end', quota,
                'return function() return 204 end']}}
            route.pop('upstream')
        root = Path(self.enterContext(TemporaryDirectory()))
        config, apisix = root / 'config.yaml', root / 'apisix.yaml'
        apisix.write_bytes(R.canonical({'routes': routes}) + b'\n' + R.TRAILER)
        data, state = root / 'data', root / 'state'
        data.mkdir(mode=0o755)
        state.mkdir(mode=0o755)
        for name in ('search', 'fetch'):
            folder = state / name
            folder.mkdir()
            folder.chmod(0o777)
            (folder / 'window').write_bytes(b'0 0\n')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        config.write_bytes(R.canonical({'apisix': {'node_listen': port, 'enable_admin': False,
            'enable_control': False, 'ssl': {'enable': False}}, 'nginx_config': {'worker_processes': 1},
            'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
            'plugins': ['serverless-post-function']}))
        cid = docker('run', '--pull=never', '-d', '--network', 'host',
                     '-v', f'{config}:/usr/local/apisix/conf/config.yaml:ro',
                     '-v', f'{apisix}:/usr/local/apisix/conf/apisix.yaml:ro',
                     '-v', f'{data}:{M.TARGET_DIR}:ro', '-v', f'{state}:{M.STATE_TARGET}:rw',
                     'apache/apisix:3.18.0-debian')
        self.addCleanup(docker, 'rm', '-f', cid)

        def request(route):
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
            try:
                conn.request(route['methods'][0], route['uri'])
                response = conn.getresponse()
                response.read()
                return response.status, response.getheader('X-Fixture-Route')
            finally:
                conn.close()

        until = time.monotonic() + 30
        while time.monotonic() < until:
            try:
                if request(routes[0]) == (503, 'yes'):
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            self.fail('APISIX fixture did not load the D-107 routes')
        for file, expected in ((None, 503), (b'{"count":0,"timeWindowSeconds":60}\n', 503),
                               (Q.encoded({'count': 200, 'timeWindowSeconds': 60}), 204)):
            if file is not None:
                temporary = data / 'next'
                temporary.write_bytes(file)
                temporary.replace(data / Q.DATA)
            for route in routes:
                with self.subTest(method=route['methods'][0], status=expected):
                    self.assertEqual(request(route), (expected, 'yes'))
