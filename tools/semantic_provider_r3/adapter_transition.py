"""D-115 admission for one adapter replacement and its immediate return."""

from copy import deepcopy
import ipaddress
import re

from tools.semantic_frame_compiler.quota_policy import directory_sources
from tools.semantic_provider_admission_v2.broker_v2 import absolute
from tools.semantic_provider_operation import authorization as A


INPUT = 'adapterTransition'
PROOF = 'adapterQuotaProof'
QUOTA_EVIDENCE = {'POST': 'adapterQuotaPostEvidence', 'GET': 'adapterQuotaGetEvidence'}
EVIDENCE = {'adapterA2Result', 'adapterB1', 'adapterAcceptanceSignature'}
SCHEMA = 'ouf.semantic-provider-r3-adapter-transition.v1'
PROOF_SCHEMA = 'ouf.semantic-provider-r3-adapter-quota-proof.v2'
QUOTA_EVIDENCE_SCHEMA = 'ouf.semantic-provider-r3-adapter-quota-exchanges.v1'
DRIFT = 'R3_ADAPTER_TRANSITION_DRIFT'
PAIR = 'R3_ADAPTER_TRANSITION_PAIR_DRIFT'
NETWORK = 'R3_ADAPTER_TRANSITION_NETWORK_DRIFT'
D042 = 'R3_ADAPTER_TRANSITION_D042_REQUIRED'
QUOTA = 'R3_ADAPTER_TRANSITION_QUOTA_PROOF_REQUIRED'
RESUME = 'R3_ADAPTER_TRANSITION_RESUME_UNPROVEN'
IMAGE = re.compile(r'sha256:[0-9a-f]{64}')
LABEL = 'ouf.semantic.provider.successor.creation'
require, canonical, sha = A.require, A.canonical, A.sha


def exact(row, fields, code):
    require(type(row) is dict and row.keys() == set(fields.split()), code)


def hashed(value):
    return type(value) is str and A.HEX64.fullmatch(value) is not None


def describe(plan, sequence, supersedes):
    exact(plan, 'schema origin originSouthboundTransport forwardAdapter forwardAcceptanceSha256 networks docker', DRIFT)
    require(plan['schema'] == SCHEMA, DRIFT)
    origin = A.validate(canonical(plan['origin']))
    target = plan['forwardAdapter']
    exact(target, 'containerId imageId', PAIR)
    require(origin['decision'] == 'OPERATE'
            and hashed(target['containerId'])
            and target['containerId'] not in {row['containerId'] for row in origin['roles'].values()}
            and type(target['imageId']) is str and IMAGE.fullmatch(target['imageId'])
            and target['imageId'] != origin['roles']['adapter']['imageManifestDigest']
            and hashed(plan['forwardAcceptanceSha256'])
            and plan['forwardAcceptanceSha256'] != origin['acceptanceSha256'], PAIR)
    delta = sequence - origin['sequence']
    require(delta in (1, 2) and sequence <= A.MAX_CHAIN and hashed(supersedes)
            and (delta != 1 or (supersedes == sha(canonical(origin)) and sequence < A.MAX_CHAIN)), DRIFT)
    docker = plan['docker']
    exact(docker, 'path sha256 socket', DRIFT)
    require(absolute(docker['path']) and hashed(docker['sha256'])
            and type(docker['socket']) is str and re.fullmatch(r'unix:///[A-Za-z0-9_./-]+', docker['socket']), DRIFT)
    require(sha(canonical(plan['originSouthboundTransport'])) == origin['roles']['southbound']['transportSha256'], DRIFT)
    return 'forward' if delta == 1 else 'return'


def network_profile(networks, nics):
    require(type(networks) is dict and len(networks) == len(nics), NETWORK)
    for name, row in networks.items():
        exact(row, 'networkId bridge ipv4 aliases', NETWORK)
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name)
                and hashed(row['networkId']) and type(row['bridge']) is str and type(row['ipv4']) is str
                and type(row['aliases']) is list and row['aliases']
                and all(type(alias) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', alias)
                        for alias in row['aliases'])
                and row['aliases'] == sorted(set(row['aliases'])), NETWORK)
        try:
            require(str(ipaddress.IPv4Address(row['ipv4'])) == row['ipv4'], NETWORK)
        except ValueError:
            require(False, NETWORK)
    require(sorted((row['bridge'], row['ipv4']) for row in networks.values())
            == sorted((nic['bridge'], nic['ipv4']) for nic in nics)
            and len({row['networkId'] for row in networks.values()}) == len(networks), NETWORK)


def quota_selection(receipt, proof, plan, policies, data, files):
    """Reuse the exact D-107 mounts on the retained southbound."""
    from tools.semantic_provider_routes import quota_migration as Q

    south = policies['southbound']
    require(not directory_sources(policies['adapter']['sources']), QUOTA)
    if not directory_sources(south['sources']):
        require(receipt is None and proof is None, QUOTA)
        return
    require(receipt is not None and proof is not None, QUOTA)
    staged = receipt['plan']
    try:
        require(receipt['status'] == 'QUOTA_MIGRATION_STAGED' and staged['schema'] == Q.SCHEMA
                and receipt['planSha256'] == sha(canonical(staged))
                and len(directory_sources(south['sources'])) == 2, QUOTA)
        Q.signed_mounts(south, staged)
    except Q.R.Held:
        require(False, QUOTA)
    exact(proof, 'schema cids adapterImageId acceptanceSha256 migrationPlanSha256 routesSha256 epoch probes', QUOTA)
    require(proof['schema'] == PROOF_SCHEMA and proof['cids'] == {
        'adapter': plan['forwardAdapter']['containerId'],
        'southbound': plan['origin']['roles']['southbound']['containerId']}
        and proof['adapterImageId'] == plan['forwardAdapter']['imageId']
        and proof['acceptanceSha256'] == plan['forwardAcceptanceSha256']
        and proof['migrationPlanSha256'] == receipt['planSha256']
        and proof['routesSha256'] == staged['candidateRoutes']['sha256']
        and type(proof['epoch']) is int and proof['epoch'] > 0, QUOTA)
    exact(proof['probes'], 'POST GET', QUOTA)
    routes = staged['routes']
    require(len(routes) == 2 and {route['method'] for route in routes} == QUOTA_EVIDENCE.keys(), QUOTA)
    binding = {key: proof[key] for key in ('cids', 'adapterImageId', 'acceptanceSha256',
                                          'migrationPlanSha256', 'routesSha256', 'epoch')}
    for route in routes:
        method = route['method']
        result = proof['probes'][method]
        key = QUOTA_EVIDENCE[method]
        exact(result, 'accepted limited requestSha256 evidenceSha256', QUOTA)
        require(key in files and sha(files[key]) == result['evidenceSha256'], QUOTA)
        quota_exchanges(data[key], binding, route, result)


def quota_exchanges(evidence, binding, route, result):
    exact(evidence, 'schema binding request accepted limited', QUOTA)
    require(evidence['schema'] == QUOTA_EVIDENCE_SCHEMA and canonical(evidence['binding']) == canonical(binding), QUOTA)
    request = evidence['request']
    exact(request, 'method uri querySha256 bodySha256', QUOTA)
    require(request['method'] == route['method'] and request['uri'] == route['uri']
            and hashed(request['querySha256']) and hashed(request['bodySha256'])
            and sha(canonical(request)) == result['requestSha256'], QUOTA)
    for outcome in ('accepted', 'limited'):
        exchange = evidence[outcome]
        exact(exchange, 'requestId requestSha256 status', QUOTA)
        require(hashed(exchange['requestId']) and exchange['requestSha256'] == result['requestSha256']
                and type(result[outcome]) is int and type(exchange['status']) is int
                and exchange['status'] == result[outcome], QUOTA)
    require(evidence['accepted']['requestId'] != evidence['limited']['requestId']
            and 200 <= evidence['accepted']['status'] < 300 and evidence['limited']['status'] == 429, QUOTA)


def check_artifacts(plan, mode, accepted, data, files, policies, rows):
    origin = plan['origin']
    require(all(origin[key] == data['settings'][key] for key in ('installationRef', 'entityRef', 'issuerRef')), DRIFT)
    expected_adapter = (plan['forwardAdapter'] if mode == 'forward' else {
        'containerId': origin['roles']['adapter']['containerId'],
        'imageId': origin['roles']['adapter']['imageManifestDigest']})
    expected_acceptance = (plan['forwardAcceptanceSha256'] if mode == 'forward' else origin['acceptanceSha256'])
    require(rows['adapter']['containerId'] == expected_adapter['containerId']
            and rows['adapter']['image'] == expected_adapter['imageId']
            and rows['southbound']['containerId'] == origin['roles']['southbound']['containerId']
            and sha(files['acceptance']) == expected_acceptance, PAIR)
    a2, b1 = data['adapterA2Result'], data['adapterB1']
    prep = accepted['preparationA']
    signature = data['adapterAcceptanceSignature']
    require(signature.get('role') == 'ARTIFACT_ACCEPTANCE'
            and signature.get('payloadHash') == expected_acceptance, 'R3_ADAPTER_TRANSITION_ACCEPTANCE_UNPROVEN')
    require(a2.get('status') == 'SEMANTIC_PROVIDER_PREPARATION_A_STAGED'
            and a2.get('replayAllowed') is False
            and a2.get('planSha256') == prep['planSha256']
            and a2.get('manifest') == data['a2Manifest']['manifest']
            and sha(files['adapterA2Result']) == prep['files']['result']['sha256']
            and len(data['successors']['containers']) == 2
            and data['successors']['transactions'] == {row['containerId']: row['transaction'] for row in rows.values()},
            DRIFT)
    rootfs = data['rootfs']
    role = rootfs['roles']['adapter']
    require(rootfs.get('schema') == 'ouf.semantic-provider-b1-rootfs-evidence.v1'
            and rootfs.get('status') == 'SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED'
            and rootfs.get('rule') == 'D-042'
            and rootfs['aSuccessors'] == accepted['preparationA']['files']['successors']
            and all(role.get(k) == v for k, v in accepted['roles']['adapter']['rootfs'].items()), D042)
    require(b1.get('schema') == 'ouf.semantic-provider-b1-recipes.v1'
            and b1.get('status') == 'SEMANTIC_PROVIDER_B1_RECIPES_PREPARED'
            and b1['preparationA'] == prep and b1['recreation'] == accepted['creation']['recreation']
            and b1['rootfs']['sha256'] == sha(files['rootfs'])
            and b1['roles'] == {role: {'containerId': row['containerId'], 'transaction': row['transaction'],
                                      'recipe': accepted['roles'][role]['recipe']} for role, row in rows.items()}, DRIFT)
    if mode == 'forward':
        require(b1.get('recipeRevision') == 6 and b1['previousAcceptance']['sha256'] == origin['acceptanceSha256'], DRIFT)
    network_profile(plan['networks'], data['adapter/historicalTemplate']['candidate']['networkBindings'])
    quota_selection(data.get('quotaMigration'), data.get(PROOF), plan, policies, data, files)


def verify_forward_acceptance(verifier, settings, files):
    require(verifier.verify_b1b2_detached(files['acceptance'], files['adapterAcceptanceSignature'],
            'ARTIFACT_ACCEPTANCE', settings['issuerRef'], settings['installationRef'], settings['entityRef']) is True,
            'R3_ADAPTER_TRANSITION_ACCEPTANCE_UNPROVEN')


def check_roles(plan, mode, roles, lease, adapter_policy=None):
    origin = plan['origin']
    require(lease == origin['lease'], DRIFT)
    for role in A.ROLES:
        old, selected = origin['roles'][role], roles[role]
        fields = {'tableName', 'transportSha256'} if role == 'adapter' and mode == 'forward' else {
            'containerId', 'imageManifestDigest', 'tableName', 'framePolicySha256', 'rootfsSealSha256'}
        if mode == 'return':
            fields.add('transportSha256')
        require(all(old[k] == selected[k] for k in fields), PAIR)
    if mode == 'forward' and adapter_policy is not None:
        require(roles['adapter']['rootfsSealSha256'] != origin['roles']['adapter']['rootfsSealSha256'], D042)
        retained = deepcopy(plan['originSouthboundTransport'])
        peers = [flow['peerIngress']['declaration'] for flow in retained['transport']
                 if flow['peerIngress']['kind'] == 'CREATED_CANDIDATE']
        require(len(peers) == 1 and peers[0]['containerId'] == origin['roles']['adapter']['containerId'], PAIR)
        peers[0].update(containerId=plan['forwardAdapter']['containerId'],
                        applicationHash=sha(canonical(adapter_policy['expectedOci'])))
        require(sha(canonical(retained)) == roles['southbound']['transportSha256'], PAIR)


def check_head(plan, previous, sequence, supersedes):
    mode = describe(plan, sequence, supersedes)
    require(previous['sequence'] == sequence - 1 and previous['decision'] == 'OPERATE'
            and sha(canonical(previous)) == supersedes, DRIFT)
    origin = plan['origin']
    if mode == 'forward':
        require(previous == origin, DRIFT)
    else:
        adapter = previous['roles']['adapter']
        require(previous['supersedes'] == sha(canonical(origin))
                and previous['acceptanceSha256'] == plan['forwardAcceptanceSha256']
                and adapter['containerId'] == plan['forwardAdapter']['containerId']
                and adapter['imageManifestDigest'] == plan['forwardAdapter']['imageId'], DRIFT)
        check_roles(plan, 'forward', previous['roles'], previous['lease'])
    return mode


def live_command(frame, policy):
    config = frame['Config']
    expected = policy['expectedOci']['process']['args']
    require(bool(expected) and (config.get('Entrypoint') or []) + (config.get('Cmd') or []) == expected
            and frame['Path'] == expected[0] and frame['Args'] == expected[1:], PAIR)


def live_frame(frame, row, policy, *, fresh=False):
    from tools.semantic_provider_routes import quota_migration as Q

    state = frame['State']
    require(frame['Id'] == row['containerId'] and frame['Image'] == row['image']
            and frame['Name'].removeprefix('/') == row['name'].removeprefix('/')
            and frame['HostConfig']['Runtime'] == row['runtime']
            and frame['Config']['Labels'][LABEL] == row['transaction']
            and state['Status'] in ({'created'} if fresh else {'created', 'exited'}), PAIR)
    live_command(frame, policy)
    try:
        Q.live_mounts(frame, policy)
    except Q.R.Held:
        require(False, PAIR)


def live_network(frame, networks):
    live = frame['NetworkSettings']['Networks']
    require(live.keys() == networks.keys(), NETWORK)
    for name, expected in networks.items():
        endpoint = live[name]
        builder = {frame['Id'][:12], frame['Name'].removeprefix('/')}
        aliases = set(endpoint.get('Aliases') or ())
        require(endpoint['NetworkID'] == expected['networkId']
                and endpoint.get('IPAddress') in ('', None, expected['ipv4'])
                and (endpoint.get('IPAMConfig') or {}).get('IPv4Address') == expected['ipv4']
                and set(expected['aliases']) <= aliases <= set(expected['aliases']) | builder, NETWORK)
