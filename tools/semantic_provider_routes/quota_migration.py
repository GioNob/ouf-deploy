"""Prepare and attest the one-time, operator-governed D-107 migration."""

import os
import stat
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from tools.semantic_provider_config import observation as O
from tools.semantic_provider_operation.authorization import MAX_CHAIN, lease_generation
from tools.semantic_provider_r3 import read_routes_v15

from . import custody as C, publication as P, quota_release as Q, quota_window as W, routes as R


TARGET_DIR = '/run/ouf-semantic-provider/quota'
TARGET_FILE = TARGET_DIR + '/' + Q.DATA
CANDIDATE_ROUTES = Q.ROOT / 'candidate-apisix.yaml'
STATE_SOURCE = Q.ROOT / 'state'
STATE_TARGET = '/run/ouf-semantic-provider/quota-state'
SCHEMA = 'ouf.semantic-provider-quota-migration.v1'
V40_PREDECESSOR = 42
V40_FORWARD = V40_PREDECESSOR + 1
V40_RETURN = V40_FORWARD + 1
GATEWAY_PIN = Path('/etc/ouf/gateway-release-pins/semantic-provider-quota.json')
READER_MEMBER = 'tools/lua/limit_semantic_provider.lua'


def qualified_reader():
    # Provisioned by the Gateway release owner, independently of this migration.
    C.directory(GATEWAY_PIN.parent, private=True)
    pin = R.decode(C.read(GATEWAY_PIN, limit=4096))
    R.require(type(pin) is dict and set(pin) == {'schema', 'artifact'}
              and pin['schema'] == 'ouf.gateway-qualified-quota-artifact.v1', 'QUOTA_GATEWAY_PIN_INVALID')
    artifact = pin['artifact']
    R.require(type(artifact) is dict and set(artifact) == {'path', 'sha256'}
              and type(artifact['sha256']) is str and Q.HEX.fullmatch(artifact['sha256']), 'QUOTA_GATEWAY_PIN_INVALID')
    raw = C.read(artifact['path'], artifact['sha256'], limit=16777216)
    with ZipFile(BytesIO(raw)) as archive:
        entries = [entry for entry in archive.infolist() if entry.filename == READER_MEMBER]
        R.require(len(entries) == 1 and 0 < entries[0].file_size <= 32768, 'QUOTA_GATEWAY_READER_UNPROVEN')
        return archive.read(entries[0]), artifact['sha256']


def route_delta(original, reader, state_dir):
    """Reproduce 69a's two narrow plugin changes from the retained bytes."""
    R.require(state_dir == STATE_TARGET, 'QUOTA_STATE_PATH_INVALID')
    text = reader.decode('ascii')
    R.require(0 < len(reader) <= 32768 and b'\r' not in reader, 'QUOTA_READER_INVALID')
    document = R.parse_routes(original)
    R.project(P.SOURCE, original)
    routes = document['routes']
    R.require(len(routes) == 2 and {tuple(route['methods']) for route in routes} == {('POST',), ('GET',)}
              and all(type(route.get('id')) is str and route['id'] for route in routes)
              and len({route['id'] for route in routes}) == len({route['uri'] for route in routes}) == 2,
              'QUOTA_ROUTE_SET_INVALID')
    predecessor = []
    for route in routes:
        plugins = route['plugins']
        old = plugins.pop('limit-count', None)
        post = plugins.get('serverless-post-function', {})
        R.require(type(old) is dict and old.get('key_type', 'var') == 'var'
                  and old.get('key') == 'remote_addr' and old.get('policy', 'local') == 'local'
                  and old.get('rejected_code') == 429 and post.get('phase') == 'access'
                  and len(post['functions']) == 1, 'QUOTA_PREDECESSOR_PLUGIN_INVALID')
        name = 'search' if route['methods'] == ['POST'] else 'fetch'
        body = ('local RATE_FILE=' + R.canonical(TARGET_FILE).decode('ascii') + '\n'
                'local STATE_PATH=' + R.canonical(state_dir + '/' + name).decode('ascii') + '\n' + text)
        post['functions'].append(body)
        previous = Q.quota({'count': old['count'], 'timeWindowSeconds': old['time_window']})
        predecessor.append({'id': route['id'], 'uri': route['uri'], 'method': route['methods'][0],
                            'quota': previous, 'readerSha256': R.sha(body.encode('ascii'))})
    candidate = R.canonical(document) + b'\n' + R.TRAILER
    R.require(len(candidate) <= R.MAX_BYTES, 'QUOTA_CANDIDATE_ROUTES_TOO_LARGE')
    return candidate, predecessor


def candidate_projection(path, raw, original, reader, plan):
    # Only the two exact expansions of the pinned 69a reader may use file I/O.
    # The default projector still inspects every predecessor plugin/function.
    expected, bindings = route_delta(original, reader, plan['stateDirectory'])
    R.require(raw == expected and bindings == plan['routes'] and plan['readerSha256'] == R.sha(reader)
              and plan['predecessorRoutes'] == P.binding(P.SOURCE, R.sha(original))
              and plan['candidateRoutes'] == P.binding(path, R.sha(raw)), 'QUOTA_ROUTES_PROJECTION_DRIFT')
    projection = R.project(path, original)
    for route, binding in zip(projection['routes'], bindings):
        for plugin in route['serverless']:
            if plugin['plugin'] == 'serverless-post-function':
                plugin['functionSha256'].append(binding['readerSha256'])
    return projection | {'sha256': R.sha(raw), 'bytes': len(raw)}


def staged_plan(digest):
    staged = R.decode(C.read(Q.ROOT / 'migration.json', digest))
    plan = staged['plan']
    R.require(staged['status'] == 'QUOTA_MIGRATION_STAGED' and plan['schema'] == SCHEMA
              and staged['planSha256'] == R.sha(R.canonical(plan)), 'QUOTA_MIGRATION_UNPROVEN')
    return plan


def check_staged_window(pins, raw, *, enforce_window=True):
    receipt = R.decode(raw)
    plan = staged_plan(R.sha(raw))
    R.require(plan == receipt['plan'], 'R3_D107_MIGRATION_DRIFT')
    R.require(plan['window'] == P.binding(pins.window, pins.window_sha256), 'QUOTA_WINDOW_STAGING_DRIFT')
    # The return and post-switch observations still bind the staged document.
    return checked_forward(pins, receipt) if enforce_window else receipt



def require_v40_lease(head):
    # The existing upgrade can keep a g2 owner. A g3 boot configuration
    # authenticates the exact head and needs a coordinated successor binding.
    R.require(lease_generation(head['lease']) == 2, 'QUOTA_G3_BOOT_REBIND_REQUIRED')


def check_book_selection(plan, acceptance, sequence):
    origin = plan['predecessor']
    R.require(valid_book_sequence(origin['r3']['version'], sequence),
              'QUOTA_BOOK_SEQUENCE_DRIFT')
    accepted = R.decode(acceptance)
    selected = {role: row['containerId'] for role, row in accepted['roles'].items()}
    retained = origin['cids']
    R.require(set(selected) == set(retained) and selected['adapter'] == retained['adapter']
              and (selected == retained) == (sequence == origin['r3']['version'] + 2)
              and (sequence != origin['r3']['version'] + 2 or R.sha(acceptance) == plan['predecessorAcceptanceSha256']),
              'QUOTA_BOOK_SELECTION_DRIFT')


def check_book(pins, sequence):
    R.require(not getattr(pins, 'adapter_transition', False) and not getattr(pins, 'lease_transition', False),
              'QUOTA_BOOK_TRANSITION_DRIFT')
    index = R.decode(C.read(pins.inputs, pins.inputs_sha256))
    files = index['files']
    migration = files['quotaMigration']
    R.require(migration['path'] == str(Q.ROOT / 'migration.json'), 'QUOTA_MIGRATION_UNPROVEN')
    receipt = check_staged_window(pins, C.read(migration['path'], migration['sha256']))
    acceptance = files['acceptance']
    plan = receipt['plan']
    check_book_selection(plan, C.read(acceptance['path'], acceptance['sha256']), sequence)
    origin = plan['predecessor']['r3']
    original = C.read(Path(pins.install_root) / 'authorization' / f"{origin['version']}.json",
                      origin['authorization']['sha256'])
    require_migration_origin(origin["version"], R.decode(original), Path(pins.install_root) / 'authorization')


def start_window(authorization, authorization_root):
    """Only a first forward activation needs the D-107 interval."""
    try:
        (Q.ROOT / 'migration.json').lstat()
    except FileNotFoundError:
        return None
    plan = staged_plan(None)
    predecessor = plan['predecessor']
    version = predecessor['r3']['version']
    predecessor_sha = predecessor['r3']['authorization']['sha256']
    prior = predecessor['cids']
    sequence = authorization['sequence']
    selected = {role: row['containerId'] for role, row in authorization['roles'].items()}
    if selected == prior:
        return None
    if sequence == version + 1:
        # A different cohort must prove activation against this exact head.
        same_pair = (authorization['supersedes'] == predecessor_sha
                     and selected['adapter'] == prior['adapter'])
        # A missing receipt never authorizes an out-of-window restart.
        proven = same_pair and activated(authorization, selected)
        return None if proven else plan['window']
    # A different cohort on the reserved return slot is not a return.
    # No later head inherits the stale migration interval.
    return plan['window'] if sequence == version + 2 else None


def project(pins):
    plan = staged_plan(pins.migration_sha256)
    original = C.read(Q.ROOT / 'predecessor-apisix.yaml', plan['predecessorRoutes']['sha256'], limit=R.MAX_BYTES)
    reader, artifact_sha = qualified_reader()
    R.require(R.sha(reader) == plan['readerSha256'] and artifact_sha == plan['gatewayArtifactSha256'],
              'QUOTA_GATEWAY_ARTIFACT_DRIFT')
    return read_routes_v15.observe(pins, project=lambda path, raw: candidate_projection(
        path, raw, original, reader, plan))


def signed_policy(pins, observed, role):
    head = R.decode(C.read(P.AUTHORIZATION / f'{pins.r3_version}.json', observed['authorization']['sha256']))
    cfg = P.INSTALL / 'versions' / str(pins.r3_version) if pins.r3_version > 1 else P.INSTALL
    policy = cfg / 'documents' / role / 'frame-policy.json'
    return head, R.decode(C.read(policy, head['roles'][role]['framePolicySha256']))


def mount(source, target):
    return {'source': str(source), 'target': target, 'readOnly': True}


def route_source(policy, source, digest):
    rows = [row for row in policy['sources'] if row['target'] == P.TARGET]
    R.require(len(rows) == 1 and rows[0]['sha256'] == digest
              and all(rows[0][key] == value for key, value in mount(source, P.TARGET).items()),
              'QUOTA_SIGNED_ROUTES_UNPROVEN')


def signed_mounts(policy, plan):
    route_source(policy, plan['candidateRoutes']['path'], plan['candidateRoutes']['sha256'])
    mounts = (plan['dataMount'], plan['stateMount'])
    R.require(all(policy['manifest']['mounts'].count(item) == 1
                  and policy['sources'].count(item | {'kind': 'directory', 'uid': 0, 'gid': 0, 'mode': 0o755}) == 1
                  for item in mounts), 'QUOTA_SIGNED_MOUNT_UNPROVEN')


def live_mounts(frame, policy):
    C.stopped(frame)
    R.require(frame['HostConfig']['RestartPolicy']['Name'] == 'no', 'PROVIDER_AUTO_RESTART_CONFIGURED')
    expected = sorted((item['source'], item['target'], 'bind', not item['readOnly'])
                      for item in policy['manifest']['mounts'])
    R.require(sorted((row['Source'], row['Destination'], row['Type'], row['RW']) for row in frame['Mounts'])
              == expected, 'QUOTA_LIVE_MOUNT_UNPROVEN')


def roles(pins):
    cids = {'adapter': pins.adapter_cid, 'southbound': pins.southbound_cid}
    R.require(all(C.CID.fullmatch(cid) for cid in cids.values()) and len(set(cids.values())) == 2,
              'QUOTA_ROLE_IDS_INVALID')
    return cids


def predecessor_observation(docker, pins, cids):
    observed = O.observe_r3(pins, cids=cids)
    inventory, frames = C.mount_scan(docker, cids, P.SOURCE)
    rows = [row for row in frames[cids['southbound']]['Mounts'] if row['Destination'] == P.TARGET]
    R.require(len(rows) == 1 and rows[0]['Type'] == 'bind' and rows[0]['Source'] == str(P.SOURCE)
              and rows[0]['RW'] is False, 'QUOTA_PREDECESSOR_MOUNT_UNPROVEN')
    R.require(all(row['HostConfig']['RestartPolicy']['Name'] == 'no' for row in frames.values()),
              'PROVIDER_AUTO_RESTART_CONFIGURED')
    return {'r3': observed, 'inventory': inventory, 'cids': cids}


def prepare(pins, *, docker=None):
    """Plan and stage artifacts while the exact predecessor owns the signed head."""
    docker = C.Docker() if docker is None else docker
    cids = roles(pins)
    with O.fenced(cids):
        C.directory(Q.ROOT.parent)
        R.require(not os.path.lexists(Q.ROOT), 'QUOTA_MIGRATION_ALREADY_PREPARED')
        observed = predecessor_observation(docker, pins, cids)
        auth, policy = signed_policy(pins, observed['r3'], 'southbound')
        require_migration_origin(pins.r3_version, auth, P.AUTHORIZATION)

        route_source(policy, P.SOURCE, pins.routes_sha256)
        original = P.route_source(pins.routes_sha256)
        reader, artifact_sha = qualified_reader()
        candidate, predecessor = route_delta(original, reader, STATE_TARGET)
        initial = Q.encoded(Q.profile(pins.profile, pins.profile_sha256))
        plan = {'schema': SCHEMA, 'window': P.binding(pins.window, pins.window_sha256),
                'predecessorRoutes': P.binding(P.SOURCE, R.sha(original)),
                'candidateRoutes': P.binding(CANDIDATE_ROUTES, R.sha(candidate)), 'routes': predecessor,
                'readerSha256': R.sha(reader), 'gatewayArtifactSha256': artifact_sha, 'initial': Q.describe(initial),
                'profileSha256': pins.profile_sha256, 'stateDirectory': STATE_TARGET,
                'predecessorAcceptanceSha256': auth['acceptanceSha256'],
                'predecessorFramePolicySha256': auth['roles']['southbound']['framePolicySha256'],
                'predecessor': observed, 'dataMount': mount(Q.ROOT / 'data', TARGET_DIR),
                'stateMount': {'source': str(STATE_SOURCE), 'target': STATE_TARGET, 'readOnly': False}}
        digest = migration_digest(pins, plan, auth)
        if pins.action == 'plan':
            return {'status': 'QUOTA_MIGRATION_PLANNED', 'planSha256': digest, 'plan': plan}
        R.require(pins.plan_sha256 == digest, 'QUOTA_MIGRATION_PLAN_DRIFT')
        W.check(pins)
        Q.ROOT.mkdir(mode=0o700)
        C.sync_dir(Q.ROOT.parent)
        for name, mode in (('data', 0o755), ('releases', 0o700), ('state', 0o755)):
            directory = Q.ROOT / name
            directory.mkdir(mode=mode)
            directory.chmod(mode)
        C.sync_dir(Q.ROOT)
        C.write_once(Q.ROOT / 'lock', b'')
        C.write_once(Q.ROOT / 'predecessor-apisix.yaml', original)
        C.write_once(CANDIDATE_ROUTES, candidate, P.SOURCE_META)
        C.write_once(Q.ROOT / 'data' / Q.DATA, initial, Q.METADATA)
        uid, gid = policy['startup']['uid'], policy['startup']['gid']
        for name in ('search', 'fetch'):
            directory = STATE_SOURCE / name
            directory.mkdir(mode=0o700)
            # Write before handing directory ownership to the APISIX user.
            C.write_once(directory / 'window', b'0 0\n', (uid, gid, 0o600))
            os.chown(directory, uid, gid)
            C.sync_dir(directory)
        C.sync_dir(STATE_SOURCE)
        C.write_document(Q.ROOT / 'head.json', None)
        R.require(P.route_source(pins.routes_sha256) == original
                  and predecessor_observation(docker, pins, cids) == observed,
                  'QUOTA_PREDECESSOR_CHANGED')
        result = {'status': 'QUOTA_MIGRATION_STAGED', 'planSha256': digest, 'plan': plan}
        C.write_document(Q.ROOT / 'migration.json', result)
        return result


def activate(pins, *, docker=None):
    """Enable ordinary publication only for the accepted, mounted successor."""
    docker = C.Docker() if docker is None else docker
    cids = roles(pins)
    with O.fenced(cids), C.locked(Q.ROOT / 'lock'):
        C.directory(Q.ROOT, private=True)
        plan = staged_plan(pins.migration_sha256)
        R.require(plan['window'] == P.binding(pins.window, pins.window_sha256), 'QUOTA_WINDOW_STAGING_DRIFT')
        previous = plan['predecessor']['cids']
        R.require(cids['adapter'] == previous['adapter'] and cids['southbound'] != previous['southbound'],
                  'QUOTA_SUCCESSOR_IDS_INVALID')
        predecessor = plan['predecessor']['r3']
        R.require(pins.r3_version == predecessor['version'] + 1, 'QUOTA_MIGRATION_UNPROVEN')
        observed = O.observe_r3(pins, cids=cids)
        auth, policy = signed_policy(pins, observed, 'southbound')
        R.require(auth['acceptanceSha256'] == pins.acceptance_sha256
                  and auth['supersedes'] == predecessor['authorization']['sha256'], 'QUOTA_ACCEPTANCE_DRIFT')
        route_source(policy, CANDIDATE_ROUTES, plan['candidateRoutes']['sha256'])
        signed_mounts(policy, plan)
        _, adapter_policy = signed_policy(pins, observed, 'adapter')
        live_mounts(docker.inspect(cids['adapter']), adapter_policy)
        live_mounts(docker.inspect(cids['southbound']), policy)
        C.read(CANDIDATE_ROUTES, plan['candidateRoutes']['sha256'], metadata=P.SOURCE_META, limit=R.MAX_BYTES)
        backup = C.read(Q.ROOT / 'predecessor-apisix.yaml', plan['predecessorRoutes']['sha256'], limit=R.MAX_BYTES)
        R.require(P.route_source(plan['predecessorRoutes']['sha256']) == backup
                  and Q.describe(Q.read_data(Q.ROOT)) == plan['initial']
                  and stat.S_IMODE(C.directory(Q.ROOT / 'data').st_mode) == 0o755,
                  'QUOTA_MIGRATION_READBACK_FAILED')
        result = {'status': 'QUOTA_ACTIVATED', 'initial': plan['initial'], 'cids': cids, 'dataMountTarget': TARGET_DIR,
                  'migrationSha256': pins.migration_sha256, 'r3HeadSha256': pins.r3_head_sha256}
        # A retry verifies the same publication, never overwrites it.
        publish_activation(pins, result)
        return result


def verify_return(pins, *, docker=None):
    """Verify the exact original bytes and signed original route binding before start."""
    docker = C.Docker() if docker is None else docker
    cids = roles(pins)
    with O.fenced(cids), C.locked(Q.ROOT / 'lock'):
        plan = staged_plan(pins.migration_sha256)
        R.require(plan['window'] == P.binding(pins.window, pins.window_sha256), 'QUOTA_WINDOW_STAGING_DRIFT')
        R.require(plan['predecessor']['cids'] == cids, 'QUOTA_PREDECESSOR_CIDS_DRIFT')
        predecessor = plan['predecessor']['r3']
        R.require(pins.r3_version == predecessor['version'] + 2, 'QUOTA_RETURN_SEQUENCE_DRIFT')
        digest = plan['predecessorRoutes']['sha256']
        verification = predecessor_observation(docker, pins, cids)
        auth, policy = signed_policy(pins, verification['r3'], 'southbound')
        intervening = R.decode(C.read(P.AUTHORIZATION / f'{pins.r3_version - 1}.json', auth['supersedes']))
        R.require(intervening['supersedes'] == predecessor['authorization']['sha256']
                  and intervening['roles']['adapter']['containerId'] == cids['adapter']
                  and intervening['roles']['southbound']['containerId'] != cids['southbound'],
                  'QUOTA_RETURN_SEQUENCE_DRIFT')
        route_source(policy, P.SOURCE, digest)
        R.require(auth['acceptanceSha256'] == pins.acceptance_sha256 == plan['predecessorAcceptanceSha256']
                  and auth['roles']['southbound']['framePolicySha256'] == plan['predecessorFramePolicySha256'],
                  'QUOTA_PREDECESSOR_AUTHORIZATION_DRIFT')
        backup = C.read(Q.ROOT / 'predecessor-apisix.yaml', digest, limit=R.MAX_BYTES)
        R.require(P.route_source(digest) == backup, 'QUOTA_PREDECESSOR_BYTES_CHANGED')
        # A later quiescence after the smoke probes can be verified independently.
        observed = verification['r3']
        journal = observed['lease']['sha256']
        proof = {'status': 'QUOTA_PREDECESSOR_VERIFIED', 'windowSha256': pins.window_sha256,
                 'migrationSha256': pins.migration_sha256, 'predecessorHeadSha256': intervening['supersedes'],
                 'candidateHeadSha256': auth['supersedes'], 'r3HeadSha256': pins.r3_head_sha256,
                 'acceptanceSha256': auth['acceptanceSha256'], 'cids': cids, 'journalSha256': journal}
        path = Q.ROOT / f'verified-return-{journal}.json'
        # Recovery is bound to the predecessor, independent of the clock.
        if os.path.lexists(path):
            R.require(C.read(path) == R.canonical(proof) + b'\n', 'QUOTA_RETURN_RECEIPT_DRIFT')
        else:
            C.write_document(path, proof)
        return {'status': 'QUOTA_PREDECESSOR_VERIFIED', 'predecessorRoutesSha256': digest,
                'routes': [{key: row[key] for key in ('id', 'uri', 'method', 'quota')} for row in plan['routes']],
                'r3HeadSha256': pins.r3_head_sha256}


def require_adapter_origin(head, authorization_root, version=V40_PREDECESSOR):
    """Distinguish the D-115 forward head from the historical T2 return at 42."""
    lease_generation(head['lease'])
    R.require(head['sequence'] == version and head['decision'] == 'OPERATE',
              'QUOTA_ADAPTER_ORIGIN_DRIFT')
    previous = R.decode(C.read(Path(authorization_root) / f'{version - 1}.json', head['supersedes']))
    old, new = previous['roles'], head['roles']
    retained_fields = ('containerId', 'imageManifestDigest', 'framePolicySha256', 'rootfsSealSha256', 'tableName')
    R.require(previous['sequence'] == version - 1 and previous['decision'] == 'OPERATE'
              and previous['lease'] == head['lease']
              and all(old['southbound'][key] == new['southbound'][key] for key in retained_fields)
              and old['adapter']['containerId'] != new['adapter']['containerId']
              and old['adapter']['imageManifestDigest'] != new['adapter']['imageManifestDigest'],
              'QUOTA_ADAPTER_ORIGIN_DRIFT')


def require_migration_origin(version, head, authorization_root):
    # The historical native D-107 scenario still stages above its 37.
    if version == 37:
        return
    R.require(type(version) is int and 0 < version <= MAX_CHAIN - 2
              and head.get('sequence') == version and head.get('decision') == 'OPERATE',
              'QUOTA_MIGRATION_ORIGIN_DRIFT')
    if version != V40_PREDECESSOR:
        # The authenticated chain may contain several T2 releases since D-115.
        # Follow the retained acceptance back to the actual adapter change.
        current = head
        while current['sequence'] > 1:
            number = current['sequence'] - 1
            previous = R.decode(C.read(Path(authorization_root) / f'{number}.json', current['supersedes']))
            R.require(previous['sequence'] == number and previous['decision'] == 'OPERATE'
                      and previous['lease'] == current['lease'], 'QUOTA_MIGRATION_ORIGIN_DRIFT')
            if current['acceptanceSha256'] != previous['acceptanceSha256']:
                return require_adapter_origin(current, authorization_root, number + 1)
            for role in current['roles']:
                for key in ('containerId', 'imageManifestDigest', 'framePolicySha256', 'rootfsSealSha256', 'tableName'):
                    R.require(previous['roles'][role][key] == current['roles'][role][key],
                              'QUOTA_MIGRATION_ORIGIN_DRIFT')
            current = previous
        raise R.Held('QUOTA_ADAPTER_ORIGIN_DRIFT')
    require_v40_lease(head)
    require_adapter_origin(head, authorization_root)


def valid_book_sequence(version, sequence):
    return (type(version) is int and 0 < version <= MAX_CHAIN - 2
            and type(sequence) is int and sequence in (version + 1, version + 2))


def migration_digest(pins, plan, auth):
    if pins.r3_version not in (37, V40_PREDECESSOR):
        revision = getattr(pins, 'predecessor_recipe_revision', None)
        R.require(type(revision) is int and revision > 0, 'QUOTA_RECIPE_REVISION_REQUIRED')
        plan['predecessorRecipeRevision'] = revision
        plan['lease'] = auth['lease']
    return R.sha(R.canonical(plan))


def version_arguments(command, name):
    command.add_argument('--r3-version', type=int, required=True)
    if name in ('plan', 'stage'):
        command.add_argument('--predecessor-recipe-revision', type=int)


def checked_forward(pins, receipt):
    W.check(pins)
    return receipt


def publish_activation(pins, result):
    path = Q.ROOT / 'active.json'
    if hasattr(pins, 'upgrade_receipt'):
        result['upgrade'] = pins.upgrade_receipt
        R.require(verified_upgrade(result, pins.r3_head_sha256, pins.r3_version, roles(pins)),
                  'QUOTA_ACTIVATION_DRIFT')
    if os.path.lexists(path):
        R.require(C.read(path) == R.canonical(result) + b'\n', 'QUOTA_ACTIVATION_DRIFT')
    else:
        # The T2 readback has already authenticated the signed switch under
        # the operation locks. Standalone D-107 still owns its own admission.
        if not hasattr(pins, 'upgrade_receipt'):
            W.check(pins)
        C.write_document(path, result)


def activated(authorization, selected):
    # The migration receipt alone is not proof of a switch. Follow its pin
    # to the root-owned upgrade result and verify the corresponding claim.
    try:
        active = R.decode(C.read(Q.ROOT / 'active.json'))
        return verified_upgrade(active, R.sha(R.canonical(authorization)), authorization['sequence'], selected)
    except (OSError, R.Held, ValueError, TypeError, KeyError, AttributeError):
        return False


def verified_upgrade(active, stamp, sequence, selected):
    try:
        binding = active['upgrade']
        path = Path(binding['path'])
        raw = C.read(path, binding['sha256'])
        result = R.decode(raw)
        claim = R.decode(C.read(path.with_name('upgrade-claim.json'), limit=8388608))
        digest = claim.pop('planSha256')
        return (path.name in ('result.json', 'reconciled-result.json') and R.sha(raw) == binding['sha256']
                and active['status'] == 'QUOTA_ACTIVATED' and active['cids'] == selected
                and active['migrationSha256'] == claim['compositionInputHashes']['quotaMigration']
                and result['status'] == 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING'
                and result['switchOutcome'] == 'REPLACED'
                and result['planSha256'] == digest == R.sha(R.canonical(claim))
                and result['versionAfter'] == claim['versionAfter'] == sequence
                and result['authorization'] == claim['authorization']
                and result['authorization']['sequence'] == sequence
                and result['authorization']['sha256'] == active['r3HeadSha256'] == stamp
                and selected['adapter'] in claim['quotaOperationLocks']
                and result['wrapperAfter'] == claim['wrapperProposed']['sha256'])
    except (OSError, R.Held, ValueError, TypeError, KeyError, AttributeError):
        return False
