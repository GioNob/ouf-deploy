"""D-115 composition, issuance lineage and upgrade/return observation."""

from contextlib import ExitStack, contextmanager, nullcontext
from functools import lru_cache
from pathlib import Path, PurePosixPath
import runpy
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_semantic_provider_quota_d107 as quota_fixture
import test_semantic_provider_r3_v12 as v12
from tools.semantic_provider_r3 import adapter_transition as D
from tools.semantic_provider_r3 import semantic_identity_v25


ORIGIN, FORWARD, RETURN = 39, 40, 41
NEW_CID, NEW_IMAGE, NEW_TX = 'f' * 64, 'sha256:' + 'f' * 64, 'f' * 32
ROOT = Path(__file__).resolve().parents[1]


@lru_cache
def candidate_sources():
    stage = runpy.run_path(str(ROOT / 'scripts/stage-r3-v40-adapter-controllers.py'))
    return stage['candidate_sources']()


def controller(path, name):
    module = ModuleType(name)
    module.__file__ = str(ROOT / path)
    module.__package__ = name.rpartition('.')[0]
    exec(compile(candidate_sources()[path], module.__file__, 'exec'), module.__dict__)
    return module


def setUpModule():
    global C, U
    C = controller('tools/semantic_provider_r3/compose.py', 'tools.semantic_provider_r3.d115_composition')
    U = controller('tools/semantic_provider_r3/upgrade.py', 'tools.semantic_provider_r3.d115_upgrade')
    U.C = C


def receipt_files(files, revision, previous=None):
    files = dict(files)
    accepted = C.document(files['acceptance'])
    prep = accepted['preparationA']
    manifest = C.document(files['a2Manifest'])
    successors = C.document(files['successors'])
    successors['containers'] = [row for row in successors['containers']
                                if row['containerId'] in {r['containerId'] for r in accepted['roles'].values()}]
    for row in successors['containers']:
        row.setdefault('name', '/fixture-' + row['containerId'][:12])
    successors['transactions'] = {row['containerId']: row['transaction'] for row in successors['containers']}
    files['successors'] = C.canonical(successors)
    manifest['manifest']['successors'] = successors
    binding = prep['files']['successors']
    binding['sha256'] = C.sha(files['successors'])
    next(row for row in manifest['manifest']['filesCreated'] if row['path'] == binding['path']).update(binding)
    files['a2Manifest'] = C.canonical(manifest)
    prep['files']['manifest']['sha256'] = C.sha(files['a2Manifest'])
    files['adapterA2Result'] = C.canonical({**manifest, 'status': 'SEMANTIC_PROVIDER_PREPARATION_A_STAGED',
                                           'replayAllowed': False})
    prep['files']['result']['sha256'] = C.sha(files['adapterA2Result'])
    rootfs = C.document(files['rootfs'])
    rootfs.update(schema='ouf.semantic-provider-b1-rootfs-evidence.v1', rule='D-042',
                  status='SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED', aSuccessors=binding)
    for role, row in accepted['roles'].items():
        rootfs['roles'][role] = dict(row['rootfs'], containerId=row['containerId'], imageId=row['imageId'])
    if revision == 6:
        rf = rootfs['roles']['adapter']
        rf['comparison']['sha256'] = C.sha(adapter_comparison(rf))
    files['rootfs'] = C.canonical(rootfs)
    files['acceptance'] = C.ACCEPT.build_acceptance(**accepted)
    b1 = {'schema': 'ouf.semantic-provider-b1-recipes.v1', 'status': 'SEMANTIC_PROVIDER_B1_RECIPES_PREPARED',
          'recipeRevision': revision, 'preparationA': prep, 'recreation': accepted['creation']['recreation'],
          'rootfs': {'path': '/inputs/rootfs.json', 'sha256': C.sha(files['rootfs'])},
          'roles': {role: {'containerId': row['containerId'], 'recipe': row['recipe'],
                           'transaction': accepted['creation']['roles'][role]['transactionRef']}
                    for role, row in accepted['roles'].items()}}
    if previous:
        b1['previousAcceptance'] = {'path': '/inputs/origin.json', 'sha256': previous}
    files['adapterB1'] = C.canonical(b1)
    files['adapterAcceptanceSignature'] = C.canonical({'role': 'ARTIFACT_ACCEPTANCE',
                                                       'payloadHash': C.sha(files['acceptance'])})
    return files


def adapter_comparison(rf):
    return C.canonical({'schema': 'ouf.semantic-provider-b1-post-create-comparison.v1',
                        'role': 'adapter', 'rule': 'D-042', 'nodeViewMatches': True,
                        **{key: rf[key] for key in ('containerId', 'imageId', 'effectiveSeal')}})


def replace_adapter(files, *, cid=NEW_CID, image=NEW_IMAGE, transaction=NEW_TX, seal='8' * 64):
    files = dict(files)
    accepted = C.document(files['acceptance'])
    row = accepted['roles']['adapter']
    old = row['containerId']
    row.update(containerId=cid, imageId=image)
    row['rootfs']['effectiveSeal']['sha256'] = seal
    accepted['generation'] += 1
    accepted['creation']['roles']['adapter']['transactionRef'] = transaction
    successors = C.document(files['successors'])
    next(row for row in successors['containers'] if row['containerId'] == old).update(
        containerId=cid, image=image, transaction=transaction, name='/fixture-new-adapter')
    files['successors'] = C.canonical(successors)
    recipe = {part: C.document(files['adapter/' + part]) for part in C.ACCEPT.RECIPE_PARTS}
    recipe['context']['containerId'] = cid
    recipe['context']['rootfsPath'] = recipe['context']['rootfsPath'].removesuffix(old) + cid
    recipe['policy'] = C.compile_policy(recipe['template'], recipe['launch'], recipe['context'])
    for part, value in recipe.items():
        files['adapter/' + part] = C.canonical(value) + b'\n'
        row['recipe'][part]['sha256'] = C.sha(files['adapter/' + part])
    files['acceptance'] = C.ACCEPT.build_acceptance(**accepted)
    return files


@lru_cache
def fixture(quota=False, *, sealed=True):
    inputs, initial = quota_fixture.r3_inputs(sealed=sealed)
    files = dict(inputs['files'])
    if quota:
        files, *_ = quota_fixture.Migration().quota_inputs(inputs, initial)
        receipt = C.document(files[C.QUOTA_INPUT])
        receipt['plan']['routes'] = [{'method': 'POST', 'uri': '/search'}, {'method': 'GET', 'uri': '/fetch'}]
        receipt['planSha256'] = C.sha(C.canonical(receipt['plan']))
        files[C.QUOTA_INPUT] = C.canonical(receipt)
    files['settings'] = C.canonical(C.document(files['settings']) | {'compositionCeiling': 25})
    returning = receipt_files(files, 5 if quota else 4)
    origin_inputs = {k: v for k, v in returning.items() if k not in D.EVIDENCE}
    sources = inputs['sources']
    origin = C.compose({'files': origin_inputs, 'sources': sources}, ORIGIN, sequence=ORIGIN, supersedes='e' * 64)
    auth = C.document(origin['authorization'])
    forward = receipt_files(replace_adapter(returning), 6, auth['acceptanceSha256'])
    nics = C.document(files['adapter/historicalTemplate'])['candidate']['networkBindings']
    transition = {'schema': D.SCHEMA, 'origin': auth,
                  'originSouthboundTransport': C.document(origin['documents'][
                      'versions/39/documents/southbound/transport.json']),
                  'forwardAdapter': {'containerId': NEW_CID, 'imageId': NEW_IMAGE},
                  'forwardAcceptanceSha256': C.sha(forward['acceptance']),
                  'docker': {'path': '/docker', 'sha256': 'b' * 64, 'socket': 'unix:///docker.sock'},
                  'networks': {nic['bridge']: {'bridge': nic['bridge'], 'ipv4': nic['ipv4'],
                                               'networkId': str(i + 1) * 64, 'aliases': ['adapter']}
                               for i, nic in enumerate(nics)}}
    for selected in (forward, returning):
        selected[D.INPUT] = C.canonical(transition)
        if quota:
            binding = {
                'cids': {'adapter': NEW_CID, 'southbound': auth['roles']['southbound']['containerId']},
                'adapterImageId': NEW_IMAGE, 'acceptanceSha256': transition['forwardAcceptanceSha256'],
                'migrationPlanSha256': receipt['planSha256'], 'routesSha256': receipt['plan']['candidateRoutes']['sha256'],
                'epoch': 7}
            probes = {}
            for route in receipt['plan']['routes']:
                method = route['method']
                request = route | {'querySha256': C.sha(b'q=teatri'), 'bodySha256': C.sha(b'')}
                request_sha = C.sha(C.canonical(request))
                raw = C.canonical({'schema': D.QUOTA_EVIDENCE_SCHEMA, 'binding': binding, 'request': request,
                                   'accepted': {'requestId': C.sha((method + '-1').encode()),
                                                'requestSha256': request_sha, 'status': 200},
                                   'limited': {'requestId': C.sha((method + '-2').encode()),
                                               'requestSha256': request_sha, 'status': 429}})
                selected[D.QUOTA_EVIDENCE[method]] = raw
                probes[method] = {'accepted': 200, 'limited': 429, 'requestSha256': request_sha,
                                  'evidenceSha256': C.sha(raw)}
            selected[D.PROOF] = C.canonical({'schema': D.PROOF_SCHEMA, **binding, 'probes': probes})
    return origin, {'files': forward, 'sources': sources}, {'files': returning, 'sources': sources}


def composed(inputs, prior, sequence):
    return C.compose(inputs, sequence, sequence=sequence, supersedes=C.sha(prior['authorization']))


def change_input(inputs, key, mutate):
    document = C.document(inputs['files'][key])
    mutate(document)
    return inputs | {'files': inputs['files'] | {key: C.canonical(document)}}


class AdapterTransition(unittest.TestCase):
    def test_upgrade_rejects_shared_runtime_path_or_digest_change(self):
        origin, forward, _ = fixture()
        observation = v12.NativeBindingsAndUpgrade().observation_fixture
        for field, value in (('path', '/usr/bin/other-runc'), ('sha256', '0' * 64)):
            inputs = change_input(forward, 'settings', lambda doc: doc['runtimeBinding'].update({field: value}))
            result = composed(inputs, origin, FORWARD)
            with self.subTest(field=field), patch.object(v12, 'U', U), \
                    observation((inputs, origin, result), version=FORWARD) as (args, *_), \
                    patch.object(U, 'adapter_frames') as frames, \
                    patch.object(semantic_identity_v25, 'semantic_kernel'):
                args.adapter_transition = True
                mandates = Mock()
                mandates.MandateAuthenticator.return_value.verify_b1b2_detached.return_value = True
                U.I.authorization.return_value = (mandates, U.I.authorization.return_value[1])
                with self.assertRaisesRegex(C.A.OperationDenied, D.PAIR):
                    U.observe(args)
                frames.assert_not_called()

    def test_composition_issuance_and_monotonic_return(self):
        origin, forward, returning = fixture()
        issuer = controller('scripts/issue-semantic-provider-operation-authorization.py', 'd115_issuer')
        issuer.C = C
        for inputs, sequence in ((forward, FORWARD), (returning, RETURN)):
            self.assertTrue(C.input_set(**inputs))
            auth = C.document(origin['authorization'])
            head = {'sequence': auth['sequence'], 'decision': auth['decision'],
                    'authorization': auth, 'sha256': C.sha(origin['authorization'])}
            result = issuer.compose_next(inputs, head, auth['issuedAt'])
            self.assertEqual(result, composed(inputs, origin, sequence))
            selected = C.document(result['authorization'])
            initial = C.document(fixture()[0]['authorization'])
            self.assertEqual(selected['roles']['southbound']['containerId'], initial['roles']['southbound']['containerId'])
            self.assertEqual(selected['roles']['adapter']['containerId'],
                             NEW_CID if sequence == FORWARD else initial['roles']['adapter']['containerId'])
            origin = result
        self.assertEqual(selected['acceptanceSha256'], initial['acceptanceSha256'])

    def test_rejects_pair_cid_seal_and_acceptance_drift(self):
        origin, forward, _ = fixture()
        for key, mutate, code in (
            (D.INPUT, lambda doc: doc['origin']['roles']['southbound'].update(containerId='5' * 64), D.DRIFT),
            (D.INPUT, lambda doc: doc['forwardAdapter'].update(containerId='5' * 64), D.PAIR),
            ('rootfs', lambda doc: doc.pop('rule'), D.D042),
            ('adapterA2Result', lambda doc: doc.update(replayAllowed=True), D.DRIFT),
            ('adapterB1', lambda doc: doc.update(recipeRevision=5), D.DRIFT),
            ('adapterAcceptanceSignature', lambda doc: doc.pop('payloadHash'), 'ACCEPTANCE_UNPROVEN'),
            (D.INPUT, lambda doc: next(iter(doc['networks'].values())).update(ipv4='10.1.1.1'), D.NETWORK),
        ):
            with self.subTest(key=key, code=code), self.assertRaisesRegex(C.A.OperationDenied, code):
                composed(change_input(forward, key, mutate), origin, FORWARD)
        changed_south = fixture(True)[1]
        plan = C.document(forward['files'][D.INPUT])
        plan['forwardAcceptanceSha256'] = C.sha(changed_south['files']['acceptance'])
        with self.assertRaisesRegex(C.A.OperationDenied, D.PAIR):
            composed(changed_south | {'files': changed_south['files'] | {D.INPUT: C.canonical(plan)}}, origin, FORWARD)

    def test_d107_proof_is_for_both_methods_and_exact_forward_identity(self):
        origin, forward, returning = fixture(True)
        result = composed(forward, origin, FORWARD)
        composed(returning, result, RETURN)
        for mutate in (lambda doc: doc['probes'].pop('GET'),
                       lambda doc: doc['probes']['POST'].update(limited=200),
                       lambda doc: doc['probes']['POST'].update(evidenceSha256='0' * 64),
                       lambda doc: doc['cids'].update(adapter='0' * 64),
                       lambda doc: doc.update(routesSha256='0' * 64)):
            with self.assertRaisesRegex(C.A.OperationDenied, D.QUOTA):
                composed(change_input(forward, D.PROOF, mutate), origin, FORWARD)
        files = {k: v for k, v in forward['files'].items() if k != D.PROOF}
        self.assertFalse(C.input_set(files, forward['sources']))
        with self.assertRaisesRegex(C.A.OperationDenied, 'EXACT_R3_INPUT_SET_REQUIRED'):
            composed(forward | {'files': files}, origin, FORWARD)
        files = {k: v for k, v in files.items() if k not in {C.QUOTA_INPUT, *D.QUOTA_EVIDENCE.values()}}
        with self.assertRaisesRegex(C.A.OperationDenied, D.QUOTA):
            composed(forward | {'files': files}, origin, FORWARD)

    def test_d107_rejects_rebound_evidence_for_a_different_exchange(self):
        origin, forward, _ = fixture(True)
        for method, key in D.QUOTA_EVIDENCE.items():
            missing = {k: v for k, v in forward['files'].items() if k != key}
            self.assertFalse(C.input_set(missing, forward['sources']))
            for mutate in (
                lambda doc: doc['binding']['cids'].update(adapter='0' * 64),
                lambda doc: doc['binding'].update(epoch=8),
                lambda doc: doc['request'].update(uri='/other'),
                lambda doc: doc['accepted'].update(requestSha256='0' * 64),
                lambda doc: doc['limited'].update(status=503),
                lambda doc: doc['limited'].update(requestId=doc['accepted']['requestId']),
            ):
                altered = change_input(forward, key, mutate)
                rebound = change_input(altered, D.PROOF, lambda doc: doc['probes'][method].update(
                    evidenceSha256=C.sha(altered['files'][key])))
                with self.subTest(method=method, evidence=rebound['files'][key]):
                    with self.assertRaisesRegex(C.A.OperationDenied, D.QUOTA):
                        composed(rebound, origin, FORWARD)

    def test_vm_acceptance_bindings_hash_the_exact_issuer_bytes(self):
        _, _, returning = fixture()
        raw = returning['files']['acceptance']
        signature = returning['files']['adapterAcceptanceSignature']
        self.assertTrue(raw.endswith(b'\n'))
        with patch.object(sys, 'path', [str(ROOT / 'tests/vm/g3'), *sys.path]):
            from adapter_switch_inputs import acceptance_bindings

        with tempfile.TemporaryDirectory() as temp:
            origin = Path(temp)
            output = origin / 'acceptance'
            output.mkdir()
            manifest_path = output / 'manifest.json'
            manifest_path.write_bytes(raw)
            signature_path = output / (C.sha(raw) + '.ARTIFACT_ACCEPTANCE.json')
            signature_path.write_bytes(signature)
            manifest, detached = acceptance_bindings(origin)
        self.assertEqual(manifest, {'path': str(manifest_path), 'sha256': C.sha(raw)})
        self.assertEqual(detached, {'path': str(signature_path), 'sha256': C.sha(signature)})
        self.assertEqual(C.document(signature)['payloadHash'], manifest['sha256'])

    def test_acceptance_v51_revision_six_preserves_the_attested_southbound(self):
        _, forward, returning = fixture()
        issuer = controller('scripts/issue-semantic-provider-acceptance-v51.py', 'd115_acceptance')
        files = forward['files']
        prior = returning['files']['acceptance']
        b1 = C.document(files['adapterB1'])
        b1['previousAcceptanceSignature'] = {'path': '/inputs/origin-signature.json', 'sha256': 'e' * 64}
        rootfs = C.document(files['rootfs'])
        south = b1['roles']['southbound']['containerId']
        rows = {r: next(row for row in C.document(files['successors'])['containers'] if row['containerId'] == cid)
                for r, cid in (('adapter', NEW_CID), ('southbound', south))}
        old_cid = C.document(prior)['roles']['adapter']['containerId']
        recreation = {'schema': 'ouf.semantic-provider-r3-adapter-creation.v1', 'status': 'ADAPTER_CREATED_STOPPED',
                      'predecessorCid': old_cid, 'retainedSouthboundCid': south, 'newCid': NEW_CID,
                      'newTransaction': NEW_TX, 'imageId': NEW_IMAGE,
                      'policySha256': b1['roles']['adapter']['recipe']['policy']['sha256']}
        args = SimpleNamespace(generation=C.document(files['acceptance'])['generation'],
                               rootfs_result=b1['rootfs']['path'], rootfs_result_sha256=b1['rootfs']['sha256'])
        sig = returning['files']['adapterAcceptanceSignature']
        comparison_binding = rootfs['roles']['adapter']['comparison']
        contents = {b1['previousAcceptance']['path']: prior,
                    b1['previousAcceptanceSignature']['path']: sig,
                    comparison_binding['path']: adapter_comparison(rootfs['roles']['adapter'])}

        def bound(binding):
            raw = contents[binding['path']]
            if binding != b1['previousAcceptanceSignature']:
                self.assertEqual(C.sha(raw), binding['sha256'])
            return raw

        reader = SimpleNamespace(bound=bound)
        with patch.object(issuer.A, 'Path', PurePosixPath):
            self.assertEqual(issuer.adapter_recreation(reader, args, recreation, b1, rootfs, rows), (prior, sig))
            with self.assertRaisesRegex(RuntimeError, 'D115_ACCEPTANCE_RECIPE_DRIFT'):
                issuer.adapter_recreation(reader, args, recreation | {'retainedSouthboundCid': '1' * 64}, b1, rootfs, rows)
            predecessor = C.document(returning['files']['rootfs'])['roles']['adapter']
            new = rootfs['roles']['adapter']
            for stale_fields in (('containerId',), ('imageId',), ('effectiveSeal',),
                                 ('containerId', 'imageId', 'effectiveSeal')):
                raw = adapter_comparison(new | {key: predecessor[key] for key in stale_fields})
                contents[comparison_binding['path']] = raw
                comparison_binding['sha256'] = C.sha(raw)
                with self.subTest(stale_fields=stale_fields):
                    with self.assertRaisesRegex(RuntimeError, 'D115_ACCEPTANCE_D042_DRIFT'):
                        issuer.adapter_recreation(reader, args, recreation, b1, rootfs, rows)

    def test_docker_ip_network_and_alias_are_required_independently_of_mac(self):
        _, forward, _ = fixture()
        expected = C.document(forward['files'][D.INPUT])['networks']
        networks = {name: {'NetworkID': row['networkId'], 'Aliases': row['aliases'] + ['candidate'],
                           'IPAMConfig': {'IPv4Address': row['ipv4']}, 'MacAddress': 'ignored'}
                    for name, row in expected.items()}
        frame = {'Id': NEW_CID, 'Name': '/candidate', 'NetworkSettings': {'Networks': networks}}
        D.live_network(frame, expected)
        name = next(iter(networks))
        original = networks[name]
        for change in ({'NetworkID': '0' * 64}, {'Aliases': ['candidate']},
                       {'IPAMConfig': {'IPv4Address': '192.0.2.1'}}):
            networks[name] = original | change
            with self.assertRaisesRegex(C.A.OperationDenied, D.NETWORK):
                D.live_network(frame, expected)

    def test_return_requires_a_stopped_failed_adapter_even_without_its_endpoints(self):
        origin, forward, returning = fixture()
        previous = C.document(composed(forward, origin, FORWARD)['authorization'])
        files = returning['files']
        change = C.document(files[D.INPUT])
        selected = C.ACCEPT.decode_manifest(files['acceptance'])
        rows = {r['containerId']: r for r in C.document(files['successors'])['containers']}
        frames = {NEW_CID: {'Id': NEW_CID, 'Image': NEW_IMAGE, 'State': {'Status': 'dead',
                           'Running': False, 'Pid': 0}, 'HostConfig': {'RestartPolicy': {'Name': 'no'}}}}
        for role, accepted in selected['roles'].items():
            cid = accepted['containerId']
            row, policy = rows[cid], C.document(files[role + '/policy'])
            command = policy['expectedOci']['process']['args']
            frames[cid] = {'Id': cid, 'Name': row['name'], 'Image': row['image'],
                           'Path': command[0], 'Args': command[1:],
                           'HostConfig': {'Runtime': row['runtime'], 'RestartPolicy': {'Name': 'no'}},
                           'Config': {'Labels': {D.LABEL: row['transaction']}, 'Entrypoint': command[:1],
                                      'Cmd': command[1:]},
                           'State': {'Status': 'exited', 'Running': False, 'Paused': False,
                                     'Restarting': False, 'Pid': 0},
                           'Mounts': [{'Source': m['source'], 'Destination': m['target'], 'Type': 'bind',
                                       'RW': not m['readOnly']} for m in policy['manifest']['mounts']],
                           'NetworkSettings': {'Networks': {name: {
                               'NetworkID': n['networkId'], 'Aliases': n['aliases'],
                               'IPAMConfig': {'IPv4Address': n['ipv4']}} for name, n in change['networks'].items()}}}
        with patch.object(U.V, 'docker_inspect', side_effect=lambda *pins: frames[pins[-1]]):
            U.adapter_frames(SimpleNamespace(), files, change, 'return', previous)
            frames[NEW_CID]['State']['Running'] = True
            with self.assertRaisesRegex(C.A.OperationDenied, D.PAIR):
                U.adapter_frames(SimpleNamespace(), files, change, 'return', previous)

    def test_upgrade_fresh_registry_and_return_after_terminal_failed_start(self):
        origin, forward, returning = fixture()
        new = composed(forward, origin, FORWARD)
        restored = composed(returning, new, RETURN)
        observation = v12.NativeBindingsAndUpgrade().observation_fixture
        for inputs, prior, result, sequence in ((forward, origin, new, FORWARD), (returning, new, restored, RETURN)):
            previous = C.document(prior['authorization'])
            signed = C.document(result['authorization'])
            outgoing = previous['roles']['adapter']['containerId']
            incoming = signed['roles']['adapter']['containerId']
            south = signed['roles']['southbound']['containerId']
            head = {'sequence': sequence, 'decision': 'OPERATE', 'sha256': C.sha(result['authorization']),
                    'authorization': signed}
            history = {outgoing: {'current': {'state': 'FAILED'}}, south: {'current': None}}
            verifier = Mock()
            verifier.MandateAuthenticator.return_value.verify_b1b2_detached.return_value = True
            with patch.object(v12, 'U', U), observation((inputs, prior, result), version=sequence) as (args, *_), \
                    patch.object(U.I, 'authorization', return_value=(verifier, head)), \
                    patch.object(U, 'adapter_frames') as frames, \
                    patch.object(U, 'stopped_provider', side_effect=[history, {incoming: {'current': None}}]), \
                    patch.object(semantic_identity_v25, 'semantic_kernel'):
                args.adapter_transition = True
                plan, rebuilt = U.observe(args)
                frames.assert_called_once()
            registry = f'registry/{incoming}/operation.lock'
            self.assertEqual(registry in rebuilt['documents'], sequence == FORWARD)
            self.assertEqual(plan['adapterTransition']['operationLocks'],
                             sorted({outgoing, south} | ({incoming} if sequence == RETURN else set())))
            self.assertEqual((plan['versionBefore'], plan['versionAfter']), (sequence - 1, sequence))

    def test_resume_published_upgrade_after_supervisor_start_fails(self):
        origin, forward, _ = fixture()
        new = composed(forward, origin, FORWARD)
        observation = v12.NativeBindingsAndUpgrade().observation_fixture
        with ExitStack() as stack:
            inject = lambda target, name, **options: stack.enter_context(patch.object(target, name, **options))
            inject(v12, 'U', new=U)
            args, *_ = stack.enter_context(observation((forward, origin, new), version=FORWARD))
            args.adapter_transition, args.lease_transition = True, False
            args.plan, args.apply, args.resume_adapter_switch = False, True, False
            root, output = PurePosixPath(args.install_root), PurePosixPath(args.output_directory)
            version = root / 'versions/40'
            unit, wrapper = U.I.UNIT_PATH, PurePosixPath(args.wrapper)
            native = U.I.native_switch()
            original_custody = native.custody
            old_wrapper = original_custody(wrapper, 0o755)[0]
            identity = tuple(range(9))
            disk, directories, systemd_calls = {}, set(), []
            guard_held = False

            @contextmanager
            def guard(*_):
                nonlocal guard_held
                self.assertFalse(guard_held)
                guard_held = True
                try:
                    yield 17
                finally:
                    guard_held = False

            def custody(path, mode):
                if isinstance(path, str):
                    path = PurePosixPath(path)
                if path in disk:
                    return disk[path], identity
                return original_custody(path, mode)

            def write_once(path, raw, report):
                self.assertNotIn(path, disk)
                if path.name.startswith('adapter-resume-claim-'):
                    self.assertTrue(guard_held)
                disk[path] = raw

            def mkdir_once(path, report):
                self.assertNotIn(path, directories)
                directories.add(path)

            def verify_publication(base, result, *, code_root, require_no_epochs):
                self.assertEqual(code_root, version)
                for name, raw in result['documents'].items():
                    C.require(disk.get(base / name) == raw, 'R3_PUBLICATION_DRIFT')
                return C.document(disk[version / 'runtime-configuration.json'])

            def systemctl(args, action, *argv):
                if action == 'show':
                    return properties
                if action in ('daemon-reload', 'start'):
                    self.assertFalse(guard_held)
                    if args.resume_adapter_switch:
                        claimed = [C.document(raw)['planSha256'] for path, raw in disk.items()
                                   if path.name.startswith('adapter-resume-claim-')]
                        self.assertIn(args.plan_sha256, claimed)
                    systemd_calls.append(action)
                if action == 'start':
                    if systemd_calls.count('start') <= 2:
                        raise C.A.OperationDenied('R3_SYSTEMCTL_FAILED')

            def switch(path, expected, after, out, lock, expected_identity, verify):
                self.assertEqual(C.sha(custody(wrapper, 0o755)[0]), expected)
                verify(17, 'BEFORE_RENAME')
                disk[wrapper] = after
                verify(17, 'AFTER_RENAME')
                return {'switchOutcome': 'REPLACED'}

            properties = U.I.systemctl.return_value
            mandates = Mock()
            mandates.MandateAuthenticator.return_value.verify_b1b2_detached.return_value = True
            head = U.I.authorization.return_value[1]
            U.I.authorization.return_value = mandates, head
            for target, name, options in (
                (U, 'Path', {'new': PurePosixPath}),
                (U, 'sys', {'new': SimpleNamespace(platform='linux', flags=SimpleNamespace(
                    isolated=True, dont_write_bytecode=True))}),
                (U, 'arguments', {'return_value': args}),
                (U, 'adapter_frames', {}),
                (semantic_identity_v25, 'semantic_kernel', {}),
                (native, 'custody', {'new': custody}),
                (native, 'sync', {'create': True}),
                (native, 'switch_existing_wrapper', {'side_effect': switch, 'create': True}),
                (U.os, 'geteuid', {'return_value': 0, 'create': True}),
                (U.os, 'getegid', {'return_value': 0, 'create': True}),
                (U.os, 'umask', {}),
                (U.os, 'replace', {'side_effect': lambda src, dest: disk.update({dest: disk.pop(src)})}),
                (U.os, 'fstat', {'return_value': SimpleNamespace(st_dev=0, st_ino=1)}),
                (U.I, 'module_scope', {'side_effect': nullcontext}),
                (U.I, 'guard', {'side_effect': guard}),
                (U.I, 'mkdir_once', {'side_effect': mkdir_once}),
                (U.I, 'write_once', {'side_effect': write_once}),
                (U.I, 'verify_publication', {'side_effect': verify_publication}),
                (U.I, 'command', {}),
                (U.I, 'no_epochs', {}),
                (U.I, 'service_readback', {}),
            ):
                inject(target, name, **options)
            locks = inject(U.I, 'operation_locks', side_effect=lambda *_: nullcontext())
            U.os.path.lexists.side_effect = lambda path: PurePosixPath(path) in disk or PurePosixPath(path) in directories
            U.I.systemctl.side_effect = systemctl
            printer = stack.enter_context(patch('builtins.print'))

            state, _ = U.observe(args)
            args.plan_sha256 = U.I.digest_plan(state)['planSha256']
            self.assertEqual(U.main(), 1)
            failure = C.document(disk[output / 'result.json'])
            self.assertEqual((failure['phase'], failure['switchOutcome']), ('START_SUPERVISOR', 'UNCHANGED'))
            self.assertEqual(custody(wrapper, 0o755)[0], old_wrapper)
            published = {p: raw for p, raw in disk.items() if p.is_relative_to(version)}
            self.assertIn(version / 'runtime-configuration.json', published)
            native.switch_existing_wrapper.assert_not_called()

            args.plan, args.apply, args.resume_adapter_switch, args.plan_sha256 = True, False, True, None
            self.assertEqual(U.main(), 0, printer.call_args)
            resume = C.document(printer.call_args.args[0].encode())
            self.assertEqual(resume['adapterResume']['claimSha256'], C.sha(disk[output / 'upgrade-claim.json']))
            first_claim = output / f"adapter-resume-claim-{resume['adapterResume']['claimSha256']}.json"
            args.plan, args.apply, args.plan_sha256 = False, True, '0' * 64
            self.assertEqual(U.main(), 1)
            self.assertEqual(systemd_calls, ['daemon-reload', 'start'])
            args.plan_sha256 = resume['planSha256']
            cfg_path = version / 'runtime-configuration.json'
            disk[cfg_path] = b'changed since resume plan'
            self.assertEqual(U.main(), 1)
            self.assertEqual(systemd_calls, ['daemon-reload', 'start'])
            disk[cfg_path] = published[cfg_path]
            self.assertNotIn(first_claim, disk)
            stale = U.I.digest_plan(U.adapter_resume_observation(args)[0])
            self.assertEqual(U.main(), 1)
            self.assertEqual(C.document(printer.call_args.args[0].encode())['reason'], 'R3_SYSTEMCTL_FAILED')
            self.assertEqual(systemd_calls, ['daemon-reload', 'start'] * 2)
            self.assertNotIn(output / 'adapter-resume-result.json', disk)
            self.assertEqual(U.main(), 1, 'a failed resume must consume its approval')
            self.assertEqual(C.document(printer.call_args.args[0].encode())['reason'], 'R3_PLAN_DIGEST_CHANGED')
            with self.assertRaisesRegex(C.A.OperationDenied, 'R3_OBSERVATION_DRIFT'):
                U.adapter_resume(args, stale, {})
            self.assertEqual(systemd_calls, ['daemon-reload', 'start'] * 2)

            args.plan, args.apply, args.plan_sha256 = True, False, None
            self.assertEqual(U.main(), 0, printer.call_args)
            retry = C.document(printer.call_args.args[0].encode())
            self.assertNotEqual(retry['planSha256'], resume['planSha256'])
            self.assertEqual(retry['adapterResume']['previousAttemptSha256'], C.sha(disk[first_claim]))
            args.plan, args.apply, args.plan_sha256 = False, True, retry['planSha256']
            self.assertEqual(U.main(), 0, printer.call_args)
            locks.assert_called_with(root, sorted({*state['adapterTransition']['operationLocks'], NEW_CID}))
            self.assertEqual(systemd_calls, ['daemon-reload', 'start'] * 3)
            self.assertEqual(C.sha(disk[wrapper]), state['wrapperProposed']['sha256'])
            self.assertEqual(C.document(disk[output / 'result.json']), failure)
            self.assertEqual(C.document(disk[output / 'adapter-resume-result.json'])['status'],
                             'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING')
            self.assertEqual({p: raw for p, raw in disk.items() if p.is_relative_to(version)}, published)
