"""Prepare B1 recipes for the exact D-107 southbound mount delta."""

from copy import deepcopy
import os
import re
import stat

from tools.semantic_b1_acceptance import acceptance as A
from tools.semantic_frame_compiler.compile_creation_frame_policy import compile_policy
from tools.semantic_frame_compiler.quota_policy import compile_quota_policy

from . import custody as C, publication as P, quota_migration as M, quota_release as Q, quota_window as W, routes as R


CANDIDATE_SCHEMA = 'ouf.semantic-provider-d107-stopped-candidate.v1'
CANDIDATE_STATUS = 'SOUTHBOUND_D107_CANDIDATE_OBSERVED'
OWNER_LABEL = 'ouf.semantic.provider.successor.creation'
D107_RECIPE_REVISION = 5
D115_RECIPE_REVISION = 6


def bound(binding):
    return R.decode(C.read(binding['path'], binding['sha256']))


def accepted_candidate(accepted, migration_sha256):
    receipt = R.decode(C.read(Q.ROOT / 'b1' / 'result.json'))
    check_recipe_binding(receipt, accepted, D107_RECIPE_REVISION, 'QUOTA_B1_ACCEPTANCE_DRIFT')
    R.require(receipt['migrationSha256'] == migration_sha256, 'QUOTA_B1_ACCEPTANCE_DRIFT')


def check_recipe_binding(receipt, accepted, revision, code):
    R.require(receipt['schema'] == 'ouf.semantic-provider-b1-recipes.v1'
              and receipt['status'] == 'SEMANTIC_PROVIDER_B1_RECIPES_PREPARED'
              and type(receipt.get('recipeRevision')) is int and receipt['recipeRevision'] == revision
              and receipt['preparationA'] == accepted['preparationA']
              and receipt['recreation'] == accepted['creation']['recreation']
              and set(receipt['roles']) == set(A.ROLES)
              and all(receipt['roles'][role]['containerId'] == accepted['roles'][role]['containerId']
                      and receipt['roles'][role]['recipe'] == accepted['roles'][role]['recipe']
                      and receipt['roles'][role]['transaction'] == accepted['creation']['roles'][role]['transactionRef']
                      for role in A.ROLES), code)


def revise(previous, template, context, plan):
    launch = deepcopy(previous['launch'])
    old, staged = plan['predecessorRoutes'], plan['candidateRoutes']
    M.route_source(previous['policy'], old['path'], old['sha256'])
    R.require(compile_policy(previous['template'], launch, previous['context']) == previous['policy'],
              'QUOTA_B1_PREDECESSOR_POLICY_DRIFT')
    for row in launch['manifest']['mounts'] + launch['sources']:
        if row['target'] == P.TARGET:
            row['source'] = staged['path']
            if 'sha256' in row:
                row['sha256'] = staged['sha256']
    for bind in (plan['dataMount'], plan['stateMount']):
        launch['manifest']['mounts'].append(bind)
        launch['sources'].append(bind | {'kind': 'directory', 'uid': 0, 'gid': 0, 'mode': 0o755})

    # The independent template supplies Docker's mount order. Its only permitted
    # changes are the source of the route bind and the two added directory binds.
    retained = deepcopy(template)
    mounts = retained['expectedOci']['mounts']
    mounts[:] = [row for row in mounts if row['destination'] not in (M.TARGET_DIR, M.STATE_TARGET)]
    for row in mounts:
        if row['destination'] == P.TARGET:
            R.require(row['source'] == staged['path'], 'QUOTA_B1_TEMPLATE_DRIFT')
            row['source'] = old['path']
    R.require(retained == previous['template'], 'QUOTA_B1_TEMPLATE_DRIFT')
    prior_context = previous['context']
    new_cid = context['containerId']
    previous_cid = prior_context['containerId']
    R.require(new_cid != previous_cid and context == (prior_context | {
        'containerId': new_cid, 'networkNamespaceName': context['networkNamespaceName'],
        'rootfsPath': prior_context['rootfsPath'].removesuffix('/' + previous_cid) + '/' + new_cid}),
        'QUOTA_B1_CONTEXT_DRIFT')
    policy = compile_quota_policy(template, launch, context)
    M.signed_mounts(policy, plan)
    return {'template': template, 'launch': launch, 'context': context, 'policy': policy}


def observe_candidate(frame, policy, predecessor, cid, migration_sha256):
    M.live_mounts(frame, policy)
    transaction = frame['Config']['Labels'][OWNER_LABEL]
    R.require(frame['Id'] == cid != predecessor['containerId'] and frame['Image'] == predecessor['imageId']
              and frame['State']['Status'] == 'created' and frame['RestartCount'] == 0
              and re.fullmatch(r'0001-01-01T00:00:00(?:[.]0+)?Z', frame['State']['StartedAt'])
              and frame['HostConfig']['Runtime'] == 'ouf-semantic-admitted-v2', 'QUOTA_B1_CREATION_DRIFT')
    A.transaction(transaction, 'QUOTA_B1_CREATION_DRIFT')
    return {'schema': CANDIDATE_SCHEMA, 'status': CANDIDATE_STATUS,
            'migrationSha256': migration_sha256, 'predecessorCid': predecessor['containerId'],
            'newCid': cid, 'newTransaction': transaction, 'imageId': frame['Image'],
            'policySha256': R.sha(R.canonical(policy))}


def retained_adapter(frame, row, policy, transaction):
    M.live_mounts(frame, policy)
    R.require(frame['Id'] == row['containerId'] and frame['Image'] == row['imageId']
              and frame['Config']['Labels'][OWNER_LABEL] == transaction
              and frame['HostConfig']['Runtime'] == 'ouf-semantic-admitted-v2'
              and frame['State']['Status'] == 'exited'
              and re.fullmatch(r'\d{4}-\d\d-\d\dT.+Z', frame['State']['StartedAt'])
              and not frame['State']['StartedAt'].startswith('0001-01-01T'),
              'QUOTA_ADAPTER_NOT_RETAINED')


def prepare_a2(pins, accepted, candidate, frame, folder, acceptance, adapter_policy, south_policy):
    previous = accepted['preparationA']['files']
    successors = bound(previous['successors'])
    peer = bound(previous['semanticPeer'])
    prior = accepted['roles']
    R.require(successors['southboundCertificate']['configuredDerMatches'] is True
              and len(successors['containers']) == 2, 'QUOTA_A2_PREDECESSOR_UNPROVEN')
    adapter, = [row for row in successors['containers'] if row['containerId'] == prior['adapter']['containerId']]
    old, = [row for row in successors['containers'] if row['containerId'] == prior['southbound']['containerId']]
    R.require(adapter['image'] == prior['adapter']['imageId'] and frame['Name'] != old['name']
              and candidate['newTransaction'] not in successors['transactions'].values(), 'QUOTA_A2_CANDIDATE_DRIFT')
    south = {'containerId': candidate['newCid'], 'name': frame['Name'], 'image': candidate['imageId'],
             'status': 'created', 'runtime': frame['HostConfig']['Runtime'], 'transaction': candidate['newTransaction']}
    successors = {'containers': [adapter, south], 'transactions': {r['containerId']: r['transaction'] for r in (adapter, south)},
                  'southboundCertificate': successors['southboundCertificate'], 'lineage': candidate}
    payloads = {'successors.json': successors, 'semantic-peer.json': peer, 'candidate.json': candidate,
                'southbound-policy.json': south_policy, 'southbound-oci.json': south_policy['expectedOci'],
                'adapter-oci.json': adapter_policy['expectedOci']}
    raw = {name: R.canonical(doc) + b'\n' for name, doc in payloads.items()}
    manifest = {'schema': 'ouf.semantic-provider-preparation-a.manifest.v1', 'directory': {'path': str(folder)},
                'successors': successors, 'semanticPeer': peer, 'previousPreparation': accepted['preparationA'],
                'previousAcceptance': acceptance,
                'filesCreated': [P.binding(folder / name, R.sha(data)) for name, data in raw.items()]}
    digest = R.sha(R.canonical(manifest))
    if pins.action == 'a2-plan':
        return {'status': 'QUOTA_A2_PLANNED', 'planSha256': digest}
    R.require(pins.plan_sha256 == digest, 'QUOTA_A2_PLAN_DRIFT')
    W.check(pins)
    folder.mkdir(mode=0o700)
    C.sync_dir(folder.parent)
    for name, data in raw.items():
        C.write_once(folder / name, data)
    wrapper = {'manifest': manifest, 'planSha256': digest}
    C.write_document(folder / 'manifest.json', wrapper)
    C.write_document(folder / 'result.json', wrapper | {
        'status': 'SEMANTIC_PROVIDER_PREPARATION_A_STAGED', 'replayAllowed': False})
    return {'status': 'SEMANTIC_PROVIDER_PREPARATION_A_STAGED', 'planSha256': digest,
            'successorsSha256': R.sha(raw['successors.json']), 'candidateSha256': R.sha(raw['candidate.json']),
            'rootfsInputs': {
                'adapter': {'policy': accepted['roles']['adapter']['recipe']['policy'],
                            'oci': P.binding(folder / 'adapter-oci.json', R.sha(raw['adapter-oci.json']))},
                'southbound': {'policy': P.binding(folder / 'southbound-policy.json', R.sha(raw['southbound-policy.json'])),
                               'oci': P.binding(folder / 'southbound-oci.json', R.sha(raw['southbound-oci.json']))}}}


def execute(pins, *, docker=None):
    docker = C.Docker() if docker is None else docker
    cids = M.roles(pins)
    a2 = pins.action in ('a2-plan', 'a2-stage')
    folder = Q.ROOT / ('a2' if a2 else 'b1')
    with M.O.fenced(cids), C.locked(Q.ROOT / 'lock'):
        plan = M.staged_plan(pins.migration_sha256)
        R.require(plan['window'] == P.binding(pins.window, pins.window_sha256), 'QUOTA_WINDOW_STAGING_DRIFT')
        R.require(cids == plan['predecessor']['cids'], 'QUOTA_PREDECESSOR_CIDS_DRIFT')
        observed = M.predecessor_observation(docker, pins, cids)
        R.require(observed['r3'] == plan['predecessor']['r3'], 'QUOTA_B1_HEAD_DRIFT')
        index = R.decode(C.read(pins.inputs, pins.inputs_sha256))
        fields = {'acceptance', 'template', 'context'}
        if 'predecessorRecipeRevision' in plan or plan['predecessor']['r3']['version'] == M.V40_PREDECESSOR:
            fields.add('predecessorRecipes')
        if not a2:
            fields |= {'preparationA', 'rootfs', 'recreation'}
        R.require(set(index) == fields, 'QUOTA_B1_INPUT_SET_INVALID')
        accepted = A.decode_manifest(C.read(index['acceptance']['path'], plan['predecessorAcceptanceSha256']))
        R.require(index['acceptance']['sha256'] == plan['predecessorAcceptanceSha256'], 'QUOTA_ACCEPTANCE_DRIFT')
        if 'predecessorRecipes' in fields:
            check_recipe_binding(bound(index['predecessorRecipes']), accepted, plan.get('predecessorRecipeRevision', D115_RECIPE_REVISION),
                                 'QUOTA_B1_PREDECESSOR_RECIPE_DRIFT')
        context = bound(index['context'])
        successor = context['containerId']
        R.require(C.CID.fullmatch(successor) and successor not in cids.values(), 'QUOTA_SUCCESSOR_IDS_INVALID')
        prior_south = accepted['roles']['southbound']
        retained = {key: bound(prior_south['recipe'][key]) for key in A.RECIPE_PARTS}
        _, signed = M.signed_policy(pins, observed['r3'], 'southbound')
        R.require(retained['policy'] == signed, 'QUOTA_B1_PREDECESSOR_POLICY_DRIFT')
        revised = revise(retained, bound(index['template']), context, plan)
        south_frame = docker.inspect(successor)
        candidate = observe_candidate(south_frame, revised['policy'], prior_south, successor, pins.migration_sha256)
        C.read(M.CANDIDATE_ROUTES, plan['candidateRoutes']['sha256'], metadata=P.SOURCE_META, limit=R.MAX_BYTES)
        if a2:
            R.require(not os.path.lexists(folder), 'QUOTA_A2_ALREADY_PREPARED')
            adapter = accepted['roles']['adapter']
            R.require(adapter['containerId'] == cids['adapter'], 'QUOTA_ADAPTER_NOT_RETAINED')
            return prepare_a2(pins, accepted, candidate, south_frame, folder, index['acceptance'],
                              bound(adapter['recipe']['policy']), revised['policy'])
        creation = bound(index['recreation'])
        a2_root = Q.ROOT / 'a2'
        R.require(index['recreation']['path'] == str(a2_root / 'candidate.json') and creation == candidate,
                  'QUOTA_B1_CREATION_DRIFT')
        preparation = index['preparationA']
        R.require(preparation['root'] == str(a2_root), 'QUOTA_B1_PREPARATION_DRIFT')
        successors = bound(preparation['files']['successors'])
        rootfs = bound(index['rootfs'])
        R.require(rootfs['rule'] == 'D-042' and rootfs['aSuccessors'] == preparation['files']['successors'],
                  'QUOTA_B1_ROOTFS_DRIFT')
        retained_rootfs = accepted['roles']['adapter']['rootfs']
        adapter_rootfs = rootfs['roles']['adapter']
        # D-042 writes a fresh comparison for both roles, including the retained adapter.
        comparison = bound(adapter_rootfs['comparison'])
        R.require(all(adapter_rootfs[key] == retained_rootfs[key]
                      for key in ('offlineImageReceipt', 'offlineDockerReceipt', 'effectiveSeal'))
                  and comparison['rule'] == 'D-042' and comparison['role'] == 'adapter'
                  and all(comparison[key] == adapter_rootfs[key] for key in ('containerId', 'imageId', 'effectiveSeal')),
                  'QUOTA_B1_ADAPTER_ROOTFS_DRIFT')
        roles, artifacts = {}, {}
        for role, cid in (('adapter', cids['adapter']), ('southbound', successor)):
            prior = accepted['roles'][role]
            R.require(prior['containerId'] == cids[role], 'QUOTA_B1_PREDECESSOR_ROLE_DRIFT')
            docs = revised if role == 'southbound' else {key: bound(prior['recipe'][key]) for key in A.RECIPE_PARTS}
            if role == 'southbound':
                artifacts = {key: R.canonical(value) + b'\n' for key, value in docs.items()}
            row, = (item for item in successors['containers'] if item['containerId'] == cid)
            frame = south_frame if role == 'southbound' else docker.inspect(cid)
            M.live_mounts(frame, docs['policy'])
            R.require(frame['Id'] == cid and frame['Image'] == row['image'] == prior['imageId']
                      and rootfs['roles'][role]['containerId'] == cid
                      and rootfs['roles'][role]['imageId'] == row['image']
                      and frame['HostConfig']['Runtime'] == row['runtime'] == 'ouf-semantic-admitted-v2',
                      'QUOTA_B1_ROLE_DRIFT')
            if role == 'southbound':
                R.require(row['transaction'] == candidate['newTransaction'], 'QUOTA_B1_CREATION_DRIFT')
            recipe = (prior['recipe'] if role == 'adapter' else
                      {key: P.binding(folder / (key + '.json'), R.sha(raw)) for key, raw in artifacts.items()})
            roles[role] = {'containerId': cid, 'transaction': row['transaction'], 'recipe': recipe}
        for directory in (Q.ROOT / 'data', M.STATE_SOURCE):
            info = C.directory(directory)
            R.require(info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o755, 'QUOTA_B1_DIRECTORY_CUSTODY')
        result = {'schema': 'ouf.semantic-provider-b1-recipes.v1', 'recipeRevision': D107_RECIPE_REVISION,
                  'status': 'SEMANTIC_PROVIDER_B1_RECIPES_PREPARED', 'preparationA': preparation,
                  'rootfs': index['rootfs'], 'recreation': index['recreation'], 'roles': roles,
                  'migrationSha256': pins.migration_sha256, 'previousAcceptance': index['acceptance'],
                  'inputsSha256': pins.inputs_sha256}
        digest = R.sha(R.canonical(result))
        R.require(not os.path.lexists(folder), 'QUOTA_B1_ALREADY_PREPARED')
        if pins.action == 'b1-plan':
            return {'status': 'QUOTA_B1_PLANNED', 'planSha256': digest}
        R.require(pins.plan_sha256 == digest, 'QUOTA_B1_PLAN_DRIFT')
        W.check(pins)
        folder.mkdir(mode=0o700)
        C.sync_dir(folder.parent)
        for key, raw in artifacts.items():
            C.write_once(folder / (key + '.json'), raw)
        C.write_document(folder / 'result.json', result)
        return {'status': result['status'], 'recipesSha256': R.sha(R.canonical(result) + b'\n')}
