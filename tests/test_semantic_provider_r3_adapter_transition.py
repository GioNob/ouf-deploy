"""D-115 composition, issuance lineage and upgrade/return observation."""

from functools import lru_cache
from pathlib import Path, PurePosixPath
import runpy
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


def replace_adapter(files):
    files = dict(files)
    accepted = C.document(files['acceptance'])
    row = accepted['roles']['adapter']
    old = row['containerId']
    row.update(containerId=NEW_CID, imageId=NEW_IMAGE)
    row['rootfs']['effectiveSeal']['sha256'] = '8' * 64
    accepted['generation'] += 1
    accepted['creation']['roles']['adapter']['transactionRef'] = NEW_TX
    successors = C.document(files['successors'])
    next(row for row in successors['containers'] if row['containerId'] == old).update(
        containerId=NEW_CID, image=NEW_IMAGE, transaction=NEW_TX, name='/fixture-new-adapter')
    files['successors'] = C.canonical(successors)
    recipe = {part: C.document(files['adapter/' + part]) for part in C.ACCEPT.RECIPE_PARTS}
    recipe['context']['containerId'] = NEW_CID
    recipe['context']['rootfsPath'] = recipe['context']['rootfsPath'].removesuffix(old) + NEW_CID
    recipe['policy'] = C.compile_policy(recipe['template'], recipe['launch'], recipe['context'])
    for part, value in recipe.items():
        files['adapter/' + part] = C.canonical(value) + b'\n'
        row['recipe'][part]['sha256'] = C.sha(files['adapter/' + part])
    files['acceptance'] = C.ACCEPT.build_acceptance(**accepted)
    return files


@lru_cache
def fixture(quota=False):
    inputs, initial = quota_fixture.r3_inputs()
    files = dict(inputs['files'])
    if quota:
        files, *_ = quota_fixture.Migration().quota_inputs(inputs, initial)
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
            receipt = C.document(files[C.QUOTA_INPUT])
            selected[D.PROOF] = C.canonical({
                'schema': D.PROOF_SCHEMA,
                'cids': {'adapter': NEW_CID, 'southbound': auth['roles']['southbound']['containerId']},
                'adapterImageId': NEW_IMAGE, 'acceptanceSha256': transition['forwardAcceptanceSha256'],
                'migrationPlanSha256': receipt['planSha256'], 'routesSha256': receipt['plan']['candidateRoutes']['sha256'],
                'probes': {method: {'accepted': 200, 'limited': 429, 'evidenceSha256': digest * 64}
                           for method, digest in (('POST', 'a'), ('GET', 'b'))}})
    return origin, {'files': forward, 'sources': sources}, {'files': returning, 'sources': sources}


def composed(inputs, prior, sequence):
    return C.compose(inputs, sequence, sequence=sequence, supersedes=C.sha(prior['authorization']))


def change_input(inputs, key, mutate):
    document = C.document(inputs['files'][key])
    mutate(document)
    return inputs | {'files': inputs['files'] | {key: C.canonical(document)}}


class AdapterTransition(unittest.TestCase):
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
                       lambda doc: doc['cids'].update(adapter='0' * 64),
                       lambda doc: doc.update(routesSha256='0' * 64)):
            with self.assertRaisesRegex(C.A.OperationDenied, D.QUOTA):
                composed(change_input(forward, D.PROOF, mutate), origin, FORWARD)
        files = {k: v for k, v in forward['files'].items() if k != D.PROOF}
        self.assertFalse(C.input_set(files, forward['sources']))
        with self.assertRaisesRegex(C.A.OperationDenied, 'EXACT_R3_INPUT_SET_REQUIRED'):
            composed(forward | {'files': files}, origin, FORWARD)
        files.pop(C.QUOTA_INPUT)
        with self.assertRaisesRegex(C.A.OperationDenied, D.QUOTA):
            composed(forward | {'files': files}, origin, FORWARD)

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
        reader = SimpleNamespace(bound=lambda binding: prior if binding == b1['previousAcceptance'] else sig)
        with patch.object(issuer.A, 'Path', PurePosixPath):
            self.assertEqual(issuer.adapter_recreation(reader, args, recreation, b1, rootfs, rows), (prior, sig))
            with self.assertRaisesRegex(RuntimeError, 'D115_ACCEPTANCE_RECIPE_DRIFT'):
                issuer.adapter_recreation(reader, args, recreation | {'retainedSouthboundCid': '1' * 64}, b1, rootfs, rows)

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
            frames[cid] = {'Id': cid, 'Name': row['name'], 'Image': row['image'],
                           'HostConfig': {'Runtime': row['runtime'], 'RestartPolicy': {'Name': 'no'}},
                           'Config': {'Labels': {D.LABEL: row['transaction']}},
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
