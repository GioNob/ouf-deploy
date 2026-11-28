"""Prepare and attest the one-time, operator-governed D-107 migration."""

import os
import stat

from tools.semantic_provider_config import observation as O
from tools.semantic_provider_r3 import read_routes_v15

from . import custody as C, publication as P, quota_release as Q, routes as R


TARGET_DIR = '/run/ouf-semantic-provider/quota'
TARGET_FILE = TARGET_DIR + '/' + Q.DATA
CANDIDATE_ROUTES = Q.ROOT / 'candidate-apisix.yaml'
STATE_SOURCE = Q.ROOT / 'state'
STATE_TARGET = '/run/ouf-semantic-provider/quota-state'
SCHEMA = 'ouf.semantic-provider-quota-migration.v1'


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


def project(pins):
    plan = staged_plan(pins.migration_sha256)
    original = C.read(Q.ROOT / 'predecessor-apisix.yaml', plan['predecessorRoutes']['sha256'], limit=R.MAX_BYTES)
    reader = C.read(pins.reader, plan['readerSha256'], limit=32768)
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
        route_source(policy, P.SOURCE, pins.routes_sha256)
        original = P.route_source(pins.routes_sha256)
        reader = C.read(pins.reader, pins.reader_sha256, limit=32768)
        candidate, predecessor = route_delta(original, reader, STATE_TARGET)
        initial = Q.encoded(Q.profile(pins.profile, pins.profile_sha256))
        R.require(Q.quota_bytes(initial) == {'count': 200, 'timeWindowSeconds': 60}, 'QUOTA_INITIAL_PROFILE_MISMATCH')
        plan = {'schema': SCHEMA, 'predecessorRoutes': P.binding(P.SOURCE, R.sha(original)),
                'candidateRoutes': P.binding(CANDIDATE_ROUTES, R.sha(candidate)), 'routes': predecessor,
                'readerSha256': R.sha(reader), 'initial': Q.describe(initial),
                'profileSha256': pins.profile_sha256, 'stateDirectory': STATE_TARGET,
                'predecessorAcceptanceSha256': auth['acceptanceSha256'],
                'predecessorFramePolicySha256': auth['roles']['southbound']['framePolicySha256'],
                'predecessor': observed, 'dataMount': mount(Q.ROOT / 'data', TARGET_DIR),
                'stateMount': {'source': str(STATE_SOURCE), 'target': STATE_TARGET, 'readOnly': False}}
        digest = R.sha(R.canonical(plan))
        if pins.action == 'plan':
            return {'status': 'QUOTA_MIGRATION_PLANNED', 'planSha256': digest, 'plan': plan}
        R.require(pins.plan_sha256 == digest, 'QUOTA_MIGRATION_PLAN_DRIFT')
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
        previous = plan['predecessor']['cids']
        R.require(cids['adapter'] == previous['adapter'] and cids['southbound'] != previous['southbound'],
                  'QUOTA_SUCCESSOR_IDS_INVALID')
        R.require(pins.r3_version > plan['predecessor']['r3']['version'], 'QUOTA_MIGRATION_UNPROVEN')
        observed = O.observe_r3(pins, cids=cids)
        auth, policy = signed_policy(pins, observed, 'southbound')
        R.require(auth['acceptanceSha256'] == pins.acceptance_sha256, 'QUOTA_ACCEPTANCE_DRIFT')
        route_source(policy, CANDIDATE_ROUTES, plan['candidateRoutes']['sha256'])
        data_mount = mount(Q.ROOT / 'data', TARGET_DIR)
        state_mount = plan['stateMount']
        R.require(all(policy['manifest']['mounts'].count(item) == 1 for item in (data_mount, state_mount))
                  and plan['dataMount'] == data_mount, 'QUOTA_SIGNED_MOUNT_UNPROVEN')
        for role, cid in cids.items():
            frame = docker.inspect(cid)
            C.stopped(frame)
            R.require(frame['HostConfig']['RestartPolicy']['Name'] == 'no', 'PROVIDER_AUTO_RESTART_CONFIGURED')
            mounts = (data_mount, state_mount)
            concerned = [row for row in frame['Mounts'] if any(row['Source'] == item['source']
                         or row['Destination'] == item['target'] for item in mounts)]
            expected = sorted((item['source'], item['target'], 'bind', not item['readOnly'])
                              for item in mounts) if role == 'southbound' else []
            R.require(sorted((row['Source'], row['Destination'], row['Type'], row['RW'])
                             for row in concerned) == expected, 'QUOTA_LIVE_MOUNT_UNPROVEN')
            if role == 'southbound':
                route_mounts = [row for row in frame['Mounts'] if row['Destination'] == P.TARGET]
                R.require(len(route_mounts) == 1 and route_mounts[0]['Type'] == 'bind'
                          and route_mounts[0]['Source'] == str(CANDIDATE_ROUTES)
                          and route_mounts[0]['RW'] is False, 'QUOTA_LIVE_ROUTE_MOUNT_UNPROVEN')
        C.read(CANDIDATE_ROUTES, plan['candidateRoutes']['sha256'], metadata=P.SOURCE_META, limit=R.MAX_BYTES)
        backup = C.read(Q.ROOT / 'predecessor-apisix.yaml', plan['predecessorRoutes']['sha256'], limit=R.MAX_BYTES)
        R.require(P.route_source(plan['predecessorRoutes']['sha256']) == backup
                  and Q.describe(Q.read_data(Q.ROOT)) == plan['initial']
                  and stat.S_IMODE(C.directory(Q.ROOT / 'data').st_mode) == 0o755,
                  'QUOTA_MIGRATION_READBACK_FAILED')
        result = {'status': 'QUOTA_ACTIVATED', 'initial': plan['initial'], 'cids': cids, 'dataMountTarget': TARGET_DIR,
                  'migrationSha256': pins.migration_sha256, 'r3HeadSha256': pins.r3_head_sha256}
        C.write_document(Q.ROOT / 'active.json', result)
        return result


def verify_return(pins, *, docker=None):
    """Verify the exact original bytes and signed original route binding before start."""
    docker = C.Docker() if docker is None else docker
    cids = roles(pins)
    with O.fenced(cids), C.locked(Q.ROOT / 'lock'):
        plan = staged_plan(pins.migration_sha256)
        R.require(plan['predecessor']['cids'] == cids, 'QUOTA_PREDECESSOR_CIDS_DRIFT')
        digest = plan['predecessorRoutes']['sha256']
        verification = predecessor_observation(docker, pins, cids)
        auth, policy = signed_policy(pins, verification['r3'], 'southbound')
        route_source(policy, P.SOURCE, digest)
        R.require(auth['acceptanceSha256'] == pins.acceptance_sha256 == plan['predecessorAcceptanceSha256']
                  and auth['roles']['southbound']['framePolicySha256'] == plan['predecessorFramePolicySha256'],
                  'QUOTA_PREDECESSOR_AUTHORIZATION_DRIFT')
        backup = C.read(Q.ROOT / 'predecessor-apisix.yaml', digest, limit=R.MAX_BYTES)
        R.require(P.route_source(digest) == backup, 'QUOTA_PREDECESSOR_BYTES_CHANGED')
        return {'status': 'QUOTA_PREDECESSOR_VERIFIED', 'predecessorRoutesSha256': digest,
                'routes': [{key: row[key] for key in ('id', 'uri', 'method', 'quota')} for row in plan['routes']],
                'r3HeadSha256': pins.r3_head_sha256}
