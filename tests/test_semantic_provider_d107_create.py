"""D-107 CREATE orchestration with a fake daemon and bound fixture documents."""

from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from d107_quota_chain_ci import Docker
from test_semantic_provider_quota_d107 import r3_inputs
from tools.semantic_frame_compiler import quota_policy
from tools.semantic_frame_compiler.compile_creation_frame_policy import compile_policy
from tools.semantic_provider_routes import quota_create as D

C, P, B, M, Q, W, R = D.C, D.P, D.B, D.M, D.Q, D.W, D.R
CLAIM = PurePosixPath('/fixture/claim')
PEER = '8' * 64


class D107Create(unittest.TestCase):
    def put(self, path, value):
        raw = value if isinstance(value, bytes) else R.canonical(value) + b'\n'
        self.files[str(path)] = raw
        return P.binding(path, R.sha(raw))

    def read(self, path, expected=None, **_):
        raw = self.files[str(path)] if str(path) in self.files else Path(path).read_bytes()
        R.require(expected is None or expected == R.sha(raw), 'INPUT_SHA256_MISMATCH')
        return raw

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.files = {}
        self.docker = Docker()
        source = r3_inputs()[0]['files']
        accepted = R.decode(source['acceptance'])
        prior = accepted['roles']['southbound']
        self.cids = {role: row['containerId'] for role, row in accepted['roles'].items()}
        cid = self.cids['southbound']
        previous = {part: R.decode(source['southbound/' + part]) for part in ('template', 'launch', 'context')}
        previous['context']['rootfsPath'] = previous['context']['storageParent'] + '/rootfs/overlayfs/' + cid
        mounts = previous['template']['expectedOci']['mounts']
        tmpfs = previous['launch']['manifest'].get('tmpfs', {})
        mounts[:] = [row for row in mounts if row['type'] != 'bind' and row['destination'] not in tmpfs] + sorted(
            (row for row in mounts if row['type'] == 'bind' or row['destination'] in tmpfs),
            key=lambda row: (row['destination'].count('/'), row['destination']))
        previous['policy'] = compile_policy(**previous)
        for part, document in previous.items():
            prior['recipe'][part] = self.put('/fixture/' + part, document)

        self.networks = {'first': {'ipv4': '192.0.2.3', 'aliases': ['one.fixture.invalid']},
                         'second': {'ipv4': '198.51.100.3', 'aliases': ['two.fixture.invalid']}}
        accepted['profile'] = self.put('/fixture/profile', {'roles': {'southbound': {
            'containerName': 'prior', 'networks': self.networks}}})
        roles = accepted['roles']
        transactions = {r: accepted['creation']['roles'][r]['transactionRef'] for r in roles}
        adapter = roles['adapter']
        adapter['recipe']['policy'] = self.put('/fixture/adapter-policy', source['adapter/policy'])
        successors = {'transactions': {self.cids[r]: t for r, t in transactions.items()},
                      'containers': [{'containerId': cid, 'name': '/prior', 'image': prior['imageId']},
                                     {'containerId': adapter['containerId'], 'name': '/adapter',
                                      'image': adapter['imageId'], 'transaction': transactions['adapter']}],
                      'southboundCertificate': {'configuredDerMatches': True}}
        accepted['preparationA']['files']['successors'] = self.put('/fixture/successors', successors)
        accepted['preparationA']['files']['semanticPeer'] = self.put('/fixture/peer', {'containerId': PEER})
        acceptance = self.put('/fixture/acceptance', accepted)
        self.old_transaction = transactions['southbound']
        for role, name in (('southbound', '/prior'), ('adapter', '/adapter')):
            self.docker.seed(self.cids[role], roles[role]['imageId'], name, transactions[role], previous['policy'])
            self.docker.frames[self.cids[role]]['State'].update(Status='exited', StartedAt='2026-11-15T00:00:00Z')
        self.docker.frames[PEER] = {'Id': PEER, 'Name': '/semantic', 'State': {'Status': 'running'}}
        frame = self.docker.frames[cid]
        launch = previous['launch']
        manifest, startup = launch['manifest'], launch['startup']
        frame['Config'].update(Hostname=cid[:12], MacAddress='02:00:00:00:00:01',
            Env=[row for row in startup['env'] if not row.startswith('HOSTNAME=')],
            User=manifest['user'], WorkingDir=startup['cwd'], Entrypoint=startup['args'][:1], Cmd=startup['args'][1:])
        frame['HostConfig'].update(NetworkMode='first', ReadonlyRootfs=manifest['readOnlyRoot'],
            Memory=manifest['memoryBytes'], MemorySwap=manifest['memoryBytes'], PidsLimit=manifest['pidsLimit'],
            Tmpfs=manifest.get('tmpfs'), CapDrop=['ALL'], SecurityOpt=['no-new-privileges:true'])
        frame['NetworkSettings'] = {'Networks': {name: {
            'IPAMConfig': {'IPv4Address': recipe['ipv4']}, 'Aliases': recipe['aliases'] + [cid[:12]],
            'MacAddress': '02:00:00:00:00:02'} for name, recipe in self.networks.items()}}
        self.before = deepcopy(self.docker.frames)

        window = self.put('/fixture/window', {'schema': 'ouf.semantic-provider-quota-window.v1',
                                               'opensAt': 100, 'closesAt': 200})
        source = next(row for row in previous['policy']['sources'] if row['target'] == P.TARGET)
        r3 = {'version': 27, 'authorization': {'sha256': 'a' * 64}, 'configurationSha256': 'b' * 64,
              'wrapperSha256': 'c' * 64, 'runtimeSha256': 'd' * 64}
        self.policy_sha = R.sha(R.canonical(previous['policy']))
        migration = {'schema': M.SCHEMA, 'window': window, 'predecessor': {'cids': self.cids, 'r3': r3},
                     'predecessorAcceptanceSha256': acceptance['sha256'],
                     'predecessorFramePolicySha256': self.policy_sha,
                     'predecessorRoutes': P.binding(source['source'], source['sha256']),
                     'candidateRoutes': self.put(CLAIM / 'candidate-apisix.yaml', b'routes fixture'),
                     'dataMount': M.mount(CLAIM / 'data', M.TARGET_DIR),
                     'stateMount': M.mount(CLAIM / 'state', M.STATE_TARGET) | {'readOnly': False}}
        staged = self.put(CLAIM / 'migration.json', {'status': 'QUOTA_MIGRATION_STAGED', 'plan': migration,
                                                    'planSha256': R.sha(R.canonical(migration))})
        self.pins = SimpleNamespace(plan=True, window=window['path'], window_sha256=window['sha256'],
            acceptance=acceptance['path'], acceptance_sha256=acceptance['sha256'], migration_sha256=staged['sha256'],
            name='candidate', transaction='f' * 32, docker='/fixture/docker', docker_sha256='e' * 64,
            docker_socket='unix:///fixture/docker.sock', output_directory=self.root / 'out')
        self.enterContext(patch.object(Q, 'ROOT', CLAIM))
        self.enterContext(patch.object(M, 'CANDIDATE_ROUTES', CLAIM / 'candidate-apisix.yaml'))
        self.enterContext(patch.object(quota_policy, 'D107_ROOT', str(CLAIM)))
        self.enterContext(patch.object(quota_policy, 'D107_DIRECTORY_BINDS', {
            M.TARGET_DIR: (str(CLAIM / 'data'), True), M.STATE_TARGET: (str(CLAIM / 'state'), False)}))
        self.enterContext(patch.object(C, 'read', side_effect=self.read))
        self.enterContext(patch.object(C, 'directory', return_value=SimpleNamespace(st_gid=0, st_mode=0o40755)))
        self.enterContext(patch.object(C, 'locked', side_effect=lambda *_: nullcontext()))
        self.enterContext(patch.object(C, 'sync_dir'))
        self.enterContext(patch.object(C, 'write_once', side_effect=self.write_once))
        self.enterContext(patch.object(M.O, 'fenced', side_effect=lambda *_: nullcontext()))
        self.enterContext(patch.object(M.O, 'observe_r3', return_value=r3))
        self.enterContext(patch.object(M, 'predecessor_observation', return_value={'r3': r3}))
        self.enterContext(patch.object(M, 'signed_policy', return_value=(
            {'roles': {'southbound': {'framePolicySha256': self.policy_sha}}}, previous['policy'])))
        self.clock = self.enterContext(patch.object(W.time, 'time', return_value=150))
        self.fake_create = self.docker.create
        self.create = self.enterContext(patch.object(self.docker, 'create', wraps=self.fake_create))
        self.remove = Mock(side_effect=self.docker.frames.pop)
        self.docker.remove = self.remove

    @staticmethod
    def write_once(path, raw):
        with path.open('xb') as stream:
            stream.write(raw)

    def execute(self):
        return D.execute(self.pins, docker=self.docker)

    def ready_to_apply(self):
        planned = self.execute()
        self.pins.plan = False
        self.pins.plan_sha256 = planned['planSha256']
        return planned

    def assert_no_changes(self):
        self.assertEqual(self.docker.frames, self.before)
        self.assertFalse(self.pins.output_directory.exists())
        self.remove.assert_not_called()

    def test_plan_apply_and_receipt(self):
        planned = self.ready_to_apply()
        self.assert_no_changes()
        self.create.assert_not_called()
        self.create.side_effect = self.create_with_allocated_mac
        result = self.execute()
        self.create.assert_called_once()
        self.remove.assert_not_called()
        cid = result['newCid']
        request = self.create.call_args.args[1]
        self.assertEqual(R.sha(R.canonical(request)), planned['plan']['requestSha256'])
        self.assertEqual({key: self.docker.frames[key] for key in self.before}, self.before)
        self.assertNotIn(b'MacAddress', R.canonical(request))
        self.assertEqual(result['transaction'], self.pins.transaction)
        self.assertEqual(result['imageId'], self.before[self.cids['southbound']]['Image'])
        self.assertEqual(self.docker.frames[cid]['State']['Status'], 'created')
        self.assertEqual(R.decode((self.pins.output_directory / 'result.json').read_bytes()), result)
        for field in ('template', 'context'):
            binding = result[field]
            self.assertEqual(R.sha(Path(binding['path']).read_bytes()), binding['sha256'])
        template = R.decode(Path(result['template']['path']).read_bytes())
        mounts = template['expectedOci']['mounts']
        self.assertEqual([row['destination'] for row in mounts if row['type'] == 'bind'],
                         sorted((row['destination'] for row in mounts if row['type'] == 'bind'),
                                key=lambda dest: (dest.count('/'), dest)))
        self.assertEqual(next(row['options'] for row in mounts if row['destination'] == M.TARGET_DIR),
                         ['rbind', 'rro', 'rprivate'])
        self.assertEqual(R.decode(Path(result['context']['path']).read_bytes())['containerId'], cid)
        index = self.put('/fixture/a2-inputs', {'acceptance': planned['plan']['acceptance'],
                                                'template': result['template'], 'context': result['context']})
        a2 = SimpleNamespace(**(vars(self.pins) | {'action': 'a2-plan', 'inputs': index['path'],
                             'inputs_sha256': index['sha256'], 'adapter_cid': self.cids['adapter'],
                             'southbound_cid': self.cids['southbound']}))
        self.assertEqual(B.execute(a2, docker=self.docker)['status'], 'QUOTA_A2_PLANNED')
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_OUTPUT_EXISTS'):
            self.execute()
        self.create.assert_called_once()

    def create_with_allocated_mac(self, name, request):
        cid = self.fake_create(name, request)
        frame = self.docker.frames[cid]
        frame['Config']['MacAddress'] = '02:00:00:00:00:03'
        for endpoint in frame['NetworkSettings']['Networks'].values():
            endpoint['MacAddress'] = '02:00:00:00:00:04'
        return cid

    def test_reject_duplicate_name(self):
        self.pins.name = 'adapter'
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_NAME_EXISTS'):
            self.execute()
        self.create.assert_not_called()
        self.assert_no_changes()

    def test_reject_duplicate_transaction(self):
        self.pins.transaction = self.old_transaction.upper()
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_TRANSACTION_EXISTS'):
            self.execute()
        self.create.assert_not_called()
        self.assert_no_changes()

    def test_reject_transaction_on_an_unrelated_container(self):
        self.ready_to_apply()
        frame = deepcopy(self.before[self.cids['southbound']])
        frame.update(Id='7' * 64, Name='/unrelated')
        frame['Config']['Labels'][B.OWNER_LABEL] = self.pins.transaction.upper()
        self.docker.frames[frame['Id']] = frame
        for plan in (True, False):
            self.pins.plan = plan
            with self.assertRaisesRegex(R.Held, 'D107_CREATE_TRANSACTION_EXISTS'):
                self.execute()
        self.create.assert_not_called()
        self.assertFalse(self.pins.output_directory.exists())

    def test_reject_second_apply_on_the_same_claim(self):
        first = self.pins
        second = SimpleNamespace(**(vars(first) | {'name': 'other', 'output_directory': self.root / 'other'}))
        third = SimpleNamespace(**(vars(second) | {'transaction': 'e' * 32}))
        for pins in (first, second, third):
            self.pins = pins
            self.ready_to_apply()
        self.pins = first
        self.execute()
        for pins, reason in ((second, 'D107_CREATE_TRANSACTION_EXISTS'), (third, 'D107_CREATE_CLAIM_IN_USE')):
            self.pins = pins
            with self.assertRaisesRegex(R.Held, reason):
                self.execute()
            self.assertFalse(pins.output_directory.exists())
        self.create.assert_called_once()
        self.remove.assert_not_called()

    def test_reject_output_inside_claim_at_plan(self):
        for path in (CLAIM, CLAIM / 'active.json', CLAIM / 'nuova', CLAIM / 'data', CLAIM / 'data' / 'nested'):
            with self.subTest(path=path):
                self.pins.output_directory = path
                with self.assertRaisesRegex(R.Held, 'D107_CREATE_OUTPUT_RESERVED'):
                    self.execute()
        self.create.assert_not_called()

    def test_reject_output_through_symlink_to_claim_at_plan(self):
        claim = self.root.resolve() / 'claim'
        claim.mkdir()
        link = self.root / 'linked-claim'
        try:
            link.symlink_to(claim, target_is_directory=True)
        except OSError as error:
            if getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows symbolic link privilege unavailable')
            raise
        self.pins.output_directory = link / 'nuova'
        with patch.object(Q, 'ROOT', claim), self.assertRaisesRegex(R.Held, 'D107_CREATE_OUTPUT_RESERVED'):
            self.execute()
        self.create.assert_not_called()

    def test_reject_closed_window_at_apply(self):
        self.ready_to_apply()
        self.clock.return_value = 200
        with self.assertRaisesRegex(R.Held, 'QUOTA_WINDOW_CLOSED'):
            self.execute()
        self.create.assert_not_called()
        self.assert_no_changes()

    def test_reject_plan_digest_drift(self):
        self.ready_to_apply()
        self.pins.plan_sha256 = '0' * 64
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_PLAN_DRIFT'):
            self.execute()
        self.create.assert_not_called()
        self.assert_no_changes()

    def test_reject_predecessor_image_drift(self):
        frame = self.docker.frames[self.cids['southbound']]
        frame['Image'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_IMAGE_DRIFT'):
            self.execute()
        self.create.assert_not_called()
        self.remove.assert_not_called()

    def test_remove_only_created_cid_on_mount_drift(self):
        self.ready_to_apply()
        def create_drift(name, request):
            cid = self.fake_create(name, request)
            self.docker.frames[cid]['Mounts'][-1]['RW'] = False
            return cid

        self.create.side_effect = create_drift
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_READBACK_FAILED'):
            self.execute()
        self.create.assert_called_once()
        self.remove.assert_called_once_with('9' * 64)
        self.assertEqual(self.docker.frames, self.before)
        self.assertEqual(self.journal('cid.json')['newCid'], '9' * 64)
        self.assertFalse((self.pins.output_directory / 'result.json').exists())

    def test_compensation_requires_matching_identity_and_never_started_state(self):
        mutations = (
            ('id', lambda frame: frame.update(Id='7' * 64)),
            ('name', lambda frame: frame.update(Name='/unrelated')),
            ('label', lambda frame: frame['Config']['Labels'].update({B.OWNER_LABEL: 'a' * 32})),
            ('image', lambda frame: frame.update(Image='sha256:' + '0' * 64)),
            ('state', lambda frame: frame['State'].update(Status='exited')),
            ('started', lambda frame: frame['State'].update(StartedAt='2026-11-15T00:00:00Z')),
        )
        for name, mutate in mutations:
            with self.subTest(field=name):
                self.pins.plan = True
                self.pins.output_directory = self.root / name
                self.ready_to_apply()

                def create_drift(name, request):
                    cid = self.fake_create(name, request)
                    frame = self.docker.frames[cid]
                    frame['Mounts'][-1]['RW'] = False
                    mutate(frame)
                    return cid

                self.create.side_effect = create_drift
                with self.assertRaisesRegex(D.CandidateHeld, 'D107_CREATE_CLEANUP_IDENTITY_UNPROVEN') as held:
                    self.execute()
                self.assertEqual(held.exception.cid, '9' * 64)
                self.assertEqual(self.journal('cid.json')['newCid'], held.exception.cid)
                self.remove.assert_not_called()
                self.docker.frames = deepcopy(self.before)
                self.docker.created.clear()

    def test_create_response_cannot_authorize_removing_a_retained_cid(self):
        for cid in (*self.cids.values(), PEER):
            with self.subTest(cid=cid):
                self.pins.plan = True
                self.pins.output_directory = self.root / cid[:12]
                self.ready_to_apply()
                self.create.return_value = cid
                with self.assertRaisesRegex(R.Held, 'D107_CREATE_CID_UNPROVEN'):
                    self.execute()
                self.assertEqual(self.docker.frames, self.before)
                self.remove.assert_not_called()
                self.assertFalse((self.pins.output_directory / 'cid.json').exists())

    def connect(self):
        transport = D.Docker.__new__(D.Docker)
        transport.path = '/fixture/docker.sock'
        transport.check = Mock()
        self.create.side_effect = transport.create
        connection = self.enterContext(patch.object(D, 'UnixHTTP')).return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.length = 0
        return connection, response

    def journal(self, name):
        return R.decode((self.pins.output_directory / name).read_bytes())

    def recover_uncertain_post(self, *, status, raw=None, error=None, remaining=0):
        plan = self.ready_to_apply()
        connection, response = self.connect()

        def accepted(_method, _path, _body, _headers):
            self.assertEqual(self.journal('attempt.json'), {'name': self.pins.name,
                             'transaction': self.pins.transaction, 'planSha256': plan['planSha256']})
            self.fake_create(self.pins.name, self.create.call_args.args[1])

        connection.request.side_effect = accepted
        response.status, response.length = status, remaining
        response.read.return_value = raw
        response.read.side_effect = error
        result = self.execute()
        self.assertEqual(result['status'], 'D107_SOUTHBOUND_CREATED')
        self.assertEqual(self.journal('cid.json')['newCid'], result['newCid'])
        self.assertEqual(self.journal('result.json'), result)
        connection.request.assert_called_once()
        self.remove.assert_not_called()

    def test_recovers_create_after_timeout(self):
        self.recover_uncertain_post(status=201, error=TimeoutError())

    def test_recovers_create_after_truncated_response(self):
        self.recover_uncertain_post(status=201, raw=b'{"Id":"999', remaining=65)

    def test_recovers_create_after_unexpected_status(self):
        self.recover_uncertain_post(status=500, raw=b'{"message":"unavailable"}')

    def test_journal_failure_prevents_post(self):
        self.ready_to_apply()
        with patch.object(C, 'write_document', side_effect=OSError):
            with self.assertRaises(OSError):
                self.execute()
        self.create.assert_not_called()
        self.assertEqual(self.docker.frames, self.before)

    def test_unreconciled_create_is_held_with_attempt_preserved(self):
        self.ready_to_apply()
        connection, _ = self.connect()
        connection.getresponse.side_effect = TimeoutError
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_OUTCOME_UNPROVEN'):
            self.execute()
        self.assertEqual(self.journal('attempt.json')['planSha256'], self.pins.plan_sha256)
        self.assertFalse((self.pins.output_directory / 'cid.json').exists())
        connection.request.assert_called_once()
        self.remove.assert_not_called()

    def test_address_conflict_is_a_single_rejected_create_without_cleanup(self):
        self.ready_to_apply()
        connection, response = self.connect()
        response.status = 409
        response.read.return_value = b'{"message":"Address already in use"}'
        with self.assertRaisesRegex(R.Held, 'D107_CREATE_ADDRESS_CONFLICT'):
            self.execute()
        self.create.assert_called_once()
        connection.request.assert_called_once()
        method, path, body, _ = connection.request.call_args.args
        self.assertEqual((method, path), ('POST', '/v1.44/containers/create?name=candidate'))
        endpoints = R.decode(body)['NetworkingConfig']['EndpointsConfig']
        self.assertEqual({n: (r['IPAMConfig']['IPv4Address'], r['Aliases']) for n, r in endpoints.items()},
                         {n: (r['ipv4'], r['aliases']) for n, r in self.networks.items()})
        self.assertEqual(self.docker.frames, self.before)
        self.assertEqual(self.journal('attempt.json')['planSha256'], self.pins.plan_sha256)
        self.remove.assert_not_called()

    def test_publication_failure_reports_the_verified_candidate(self):
        self.ready_to_apply()
        write_document = C.write_document

        def fail_result(path, document):
            if path.name == 'result.json':
                raise OSError
            write_document(path, document)

        with patch.object(C, 'write_document', side_effect=fail_result):
            with self.assertRaisesRegex(D.CandidateHeld, 'D107_CREATE_PUBLICATION_FAILED') as held:
                self.execute()
        self.create.assert_called_once()
        self.remove.assert_not_called()
        self.assertEqual(held.exception.cid, '9' * 64)
        self.assertEqual(self.journal('cid.json')['newCid'], held.exception.cid)
        self.assertEqual(self.docker.frames[held.exception.cid]['State']['Status'], 'created')
        self.assertFalse((self.pins.output_directory / 'result.json').exists())


if __name__ == '__main__':
    unittest.main()
