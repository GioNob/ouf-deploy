"""Plan and create the stopped southbound for the staged D-107 migration."""

from copy import deepcopy
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address
import os
import re
import socket
import stat
import subprocess
from types import SimpleNamespace

from . import custody as C, publication as P, quota_b1 as B
from . import quota_migration as M, quota_release as Q, quota_window as W, routes as R


RUNTIME = 'ouf-semantic-admitted-v2'
DOCKER_CONFIG = 'd107-create-docker-config'
RESERVED_OUTPUT = ('a2', 'b1', 'data', 'releases', 'state', DOCKER_CONFIG)
NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]+')
ADDRESS_CONFLICT = re.compile(
    r'address(?: [0-9a-f:.]+)? (?:is )?already (?:in use|allocated|assigned)'
    r'|(?:duplicate|conflicting) (?:ip )?address', re.I)
ERRORS = (RuntimeError, ValueError, OSError, TypeError, KeyError, AttributeError,
          HTTPException, subprocess.SubprocessError)


class UnixHTTP(HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host_path)


class CandidateHeld(R.Held):
    def __init__(self, reason, cid):
        super().__init__(reason)
        self.cid = cid


class Docker:
    """Use the pinned CLI for inventory/inspect/rm and Engine for the full create request."""

    def __init__(self, pins):
        self.pins = pins
        self.path = C.absolute(pins.docker_socket.removeprefix('unix://'))
        self.socket = 'unix://' + str(self.path)
        self.config = Q.ROOT / DOCKER_CONFIG

    def check(self):
        C.executable(self.pins.docker, self.pins.docker_sha256)
        R.require(not os.path.lexists(self.config), 'D107_CREATE_DOCKER_CONFIG_PRESENT')

    def command(self, *args):
        self.check()
        result = subprocess.run(
            [self.pins.docker, '--host', self.socket, '--config', str(self.config), 'container', *args],
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'DOCKER_API_VERSION': '1.44'},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=25, check=False)
        self.check()
        R.require(len(result.stdout) <= 2097152 and len(result.stderr) <= 2097152,
                  'D107_CREATE_DOCKER_RESPONSE_TOO_LARGE')
        return result

    def ids(self):
        result = self.command('ls', '--all', '--no-trunc', '--format', '{{.ID}}')
        rows = result.stdout.decode('ascii').splitlines()
        R.require(result.returncode == 0 and all(C.CID.fullmatch(cid) for cid in rows)
                  and len(rows) == len(set(rows)), 'D107_CREATE_INVENTORY_UNPROVEN')
        return rows

    def inspect(self, reference, *, absent=False):
        result = self.command('inspect', reference)
        if absent and result.returncode == 1 and result.stderr.strip().lower() in (
                b'error: no such container: ' + reference.lower().encode('ascii'),
                b'error response from daemon: no such container: ' + reference.lower().encode('ascii')):
            return None
        R.require(result.returncode == 0, 'D107_CREATE_INSPECT_FAILED')
        rows = R.decode(result.stdout)
        R.require(type(rows) is list and len(rows) == 1, 'D107_CREATE_INSPECT_FAILED')
        return rows[0]

    def create(self, name, request):
        self.check()
        R.require(NAME.fullmatch(name), 'D107_CREATE_NAME_INVALID')
        conn = UnixHTTP('localhost', timeout=25)
        conn.host_path = str(self.path)
        try:
            conn.request('POST', '/v1.44/containers/create?name=' + name,
                         R.canonical(request), {'Content-Type': 'application/json'})
            with conn.getresponse() as response:
                status, raw = response.status, response.read(65537)
                R.require(response.length in (None, 0), 'D107_CREATE_OUTCOME_UNPROVEN')
        finally:
            conn.close()
        R.require(len(raw) <= 65536, 'D107_CREATE_OUTCOME_UNPROVEN')
        result = R.decode(raw)
        R.require(type(result) is dict, 'D107_CREATE_OUTCOME_UNPROVEN')
        if status != 201:
            message = result.get('message', '')
            R.require(type(message) is not str or not ADDRESS_CONFLICT.search(message),
                      'D107_CREATE_ADDRESS_CONFLICT')
            raise R.Held('D107_CREATE_OUTCOME_UNPROVEN')
        return result.get('Id')

    def remove(self, cid):
        R.require(C.CID.fullmatch(cid), 'D107_CREATE_CID_UNPROVEN')
        result = self.command('rm', cid)
        R.require(result.returncode == 0 and result.stdout.strip() == cid.encode('ascii'),
                  'D107_CREATE_CLEANUP_FAILED')


def template_for(previous, migration):
    template = deepcopy(previous['template'])
    mounts = template['expectedOci']['mounts']
    route, = (m for m in mounts if m['destination'] == P.TARGET)
    route['source'] = migration['candidateRoutes']['path']
    # Match the qualified depth-path baseline, including the role tmpfs.
    tmpfs = previous['launch']['manifest'].get('tmpfs', {})
    defaults = [m for m in mounts if m['type'] != 'bind' and m['destination'] not in tmpfs]
    ordered = [m for m in mounts if m['type'] == 'bind' or m['destination'] in tmpfs]
    for row in (migration['dataMount'], migration['stateMount']):
        ordered.append({'type': 'bind', 'source': row['source'], 'destination': row['target'],
                        'options': ['rbind', 'rro', 'rprivate'] if row['readOnly'] else ['rbind', 'rprivate']})
    ordered.sort(key=lambda m: (m['destination'].count('/'), m['destination']))
    mounts[:] = defaults + ordered
    return template


def context_for(prior, cid, sandbox):
    root = prior['rootfsPath'].removesuffix('/' + prior['containerId'])
    R.require(root != prior['rootfsPath'], 'D107_CREATE_ROOTFS_LAYOUT_UNPROVEN')
    prefix = prior['networkNamespaceParent'] + '/'
    R.require(sandbox == '' or sandbox.startswith(prefix), 'D107_CREATE_NAMESPACE_UNPROVEN')
    return prior | {'containerId': cid, 'rootfsPath': root + '/' + cid,
                    'networkNamespaceName': sandbox.removeprefix(prefix) or None}


def endpoints_for(profile, frame):
    expected = profile['networks']
    live = frame['NetworkSettings']['Networks']
    R.require(expected and set(live) == set(expected)
              and frame['HostConfig']['NetworkMode'] in expected, 'D107_CREATE_NETWORK_DRIFT')
    endpoints = {}
    for name, recipe in expected.items():
        addr = str(IPv4Address(recipe['ipv4']))
        aliases = recipe['aliases']
        ipam = {'IPv4Address': addr}
        R.require(type(aliases) is list and len(aliases) == len(set(aliases))
                  and (live[name].get('IPAMConfig') or {}) == ipam
                  and set(live[name].get('Aliases') or ()) - {frame['Id'][:12]} == set(aliases) - {frame['Id'][:12]},
                  'D107_CREATE_NETWORK_DRIFT')
        endpoints[name] = {'IPAMConfig': ipam, 'Aliases': aliases}
    return endpoints


def configuration(frame):
    return {key: value for key, value in frame['Config'].items() if key != 'MacAddress'}


def private_bind(item):
    return {'Type': 'bind', 'Source': item['source'], 'Target': item['target'],
            'ReadOnly': item['readOnly'], 'BindOptions': {'Propagation': 'rprivate'}}


def create_request(frame, previous, migration, profile, pins):
    launch = previous['launch']
    startup, manifest = launch['startup'], launch['manifest']
    config = configuration(frame)
    host = deepcopy(frame['HostConfig'])
    expected_env = dict(entry.split('=', 1) for entry in startup['env'] if not entry.startswith('HOSTNAME='))
    actual_env = dict(entry.split('=', 1) for entry in config['Env'] or ())
    # Docker supplies the default PATH when it is absent from Config.Env.
    actual_env.setdefault('PATH', '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
    R.require(config['Hostname'] == frame['Id'][:12]
              and config['User'] == manifest['user'] and config['WorkingDir'] == startup['cwd']
              and (config['Entrypoint'] or []) + (config['Cmd'] or []) == startup['args']
              and actual_env == expected_env and not config.get('Volumes')
              and not config.get('Tty')
              and host['Runtime'] == RUNTIME and not host.get('AutoRemove')
              and not host.get('Privileged') and not host.get('VolumesFrom')
              and not host.get('PortBindings') and not host.get('PublishAllPorts')
              and host['CapDrop'] == ['ALL'] and not host.get('CapAdd')
              and host['SecurityOpt'] == ['no-new-privileges:true']
              and host['ReadonlyRootfs'] is manifest['readOnlyRoot']
              and host['Memory'] == host['MemorySwap'] == manifest['memoryBytes']
              and host['PidsLimit'] == manifest['pidsLimit']
              and (host.get('Tmpfs') or {}) == manifest.get('tmpfs', {}), 'D107_CREATE_LAUNCH_DRIFT')
    config.pop('Hostname')
    config['Image'] = frame['Image']
    config['Labels'] = config['Labels'] | {B.OWNER_LABEL: pins.transaction}
    retained = host['Mounts']
    R.require(not host.get('Binds') and sorted((m['Source'], m['Target'], m['ReadOnly'], m['Type']) for m in retained)
              == sorted((m['source'], m['target'], m['readOnly'], 'bind') for m in manifest['mounts'])
              and all(m.get('BindOptions', {}).get('Propagation') == 'rprivate' for m in retained),
              'D107_CREATE_BIND_REQUEST_DRIFT')
    route, = (m for m in retained if m['Target'] == P.TARGET)
    route['Source'] = migration['candidateRoutes']['path']
    retained.extend(private_bind(migration[key]) for key in ('dataMount', 'stateMount'))
    return config | {'HostConfig': host, 'NetworkingConfig': {'EndpointsConfig': endpoints_for(profile, frame)}}


def check_inventory(docker, pins, migration):
    claim_in_use = False
    # The staged route source identifies this claim even across names and transactions.
    route_source = migration['candidateRoutes']['path']
    for cid in docker.ids():
        frame = docker.inspect(cid)
        R.require(frame['Id'] == cid, 'D107_CREATE_INVENTORY_UNPROVEN')
        labels = (frame.get('Config') or {}).get('Labels') or {}
        if B.OWNER_LABEL in labels:
            transaction = labels[B.OWNER_LABEL]
            R.require(transaction.lower() != pins.transaction.lower(), 'D107_CREATE_TRANSACTION_EXISTS')
            if any(mount['Source'] == route_source and mount['Destination'] == P.TARGET
                   for mount in (frame.get('Mounts') or ())):
                claim_in_use = True
    R.require(not claim_in_use, 'D107_CREATE_CLAIM_IN_USE')


def plan_for(pins, docker, migration, cids):
    W.check(pins)
    R.require(migration['window'] == P.binding(pins.window, pins.window_sha256), 'QUOTA_WINDOW_STAGING_DRIFT')
    R.require(migration['predecessorAcceptanceSha256'] == pins.acceptance_sha256, 'QUOTA_ACCEPTANCE_DRIFT')
    r3 = migration['predecessor']['r3']
    r3_pins = SimpleNamespace(r3_version=r3['version'], r3_head_sha256=r3['authorization']['sha256'],
                             r3_configuration_sha256=r3['configurationSha256'], r3_wrapper_sha256=r3['wrapperSha256'],
                             r3_runtime_sha256=r3['runtimeSha256'])
    R.require(M.O.observe_r3(r3_pins, cids=cids) == r3, 'D107_CREATE_R3_HEAD_DRIFT')
    accepted = B.A.decode_manifest(C.read(pins.acceptance, pins.acceptance_sha256))
    R.require({role: row['containerId'] for role, row in accepted['roles'].items()} == cids,
              'QUOTA_PREDECESSOR_CIDS_DRIFT')
    prior = accepted['roles']['southbound']
    successors = B.bound(accepted['preparationA']['files']['successors'])
    peer_cid = B.bound(accepted['preparationA']['files']['semanticPeer'])['containerId']
    R.require(C.CID.fullmatch(peer_cid), 'D107_CREATE_PEER_CID_UNPROVEN')
    R.require(pins.transaction.lower() not in {tx.lower() for tx in successors['transactions'].values()},
              'D107_CREATE_TRANSACTION_EXISTS')
    old, = (row for row in successors['containers'] if row['containerId'] == prior['containerId'])
    R.require('/' + pins.name != old['name'] and docker.inspect(pins.name, absent=True) is None,
              'D107_CREATE_NAME_EXISTS')
    check_inventory(docker, pins, migration)
    frame = docker.inspect(prior['containerId'])
    R.require(frame['Image'] == old['image'] == prior['imageId'], 'D107_CREATE_IMAGE_DRIFT')
    profile = B.bound(accepted['profile'])['roles']['southbound']
    R.require(frame['Id'] == prior['containerId'] and frame['Name'] == old['name'] == '/' + profile['containerName']
              and frame['Config']['Labels'][B.OWNER_LABEL] == successors['transactions'][prior['containerId']]
              == accepted['creation']['roles']['southbound']['transactionRef'], 'D107_CREATE_PREDECESSOR_DRIFT')
    adapter = docker.inspect(cids['adapter'])
    C.stopped(adapter)
    R.require(adapter['Id'] == cids['adapter'] and adapter['Image'] == accepted['roles']['adapter']['imageId'],
              'D107_CREATE_ADAPTER_DRIFT')
    previous = {key: B.bound(prior['recipe'][key]) for key in B.A.RECIPE_PARTS}
    head, signed = M.signed_policy(r3_pins, r3, 'southbound')
    R.require(previous['policy'] == signed and previous['context']['containerId'] == prior['containerId']
              and head['roles']['southbound']['framePolicySha256'] == migration['predecessorFramePolicySha256'],
              'QUOTA_B1_PREDECESSOR_POLICY_DRIFT')
    M.live_mounts(frame, previous['policy'])
    routes = migration['candidateRoutes']
    C.read(routes['path'], routes['sha256'], metadata=P.SOURCE_META, limit=R.MAX_BYTES)
    for row in (migration['dataMount'], migration['stateMount']):
        info = C.directory(row['source'])
        R.require(info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o755, 'D107_CREATE_DIRECTORY_CUSTODY')
    template = template_for(previous, migration)
    # Compile before CREATE as well. The actual CID and sandbox are bound afterwards.
    probe = '0' * 64 if prior['containerId'] != '0' * 64 else '1' * 64
    B.revise(previous, template, context_for(previous['context'], probe, ''), migration)
    request = create_request(frame, previous, migration, profile, pins)
    summary = {'migrationSha256': pins.migration_sha256, 'acceptance': P.binding(pins.acceptance, pins.acceptance_sha256),
               'docker': P.binding(pins.docker, pins.docker_sha256), 'dockerSocket': pins.docker_socket,
               'predecessorCid': prior['containerId'], 'name': pins.name, 'transaction': pins.transaction,
               'imageId': prior['imageId'], 'outputDirectory': str(pins.output_directory),
               'requestSha256': R.sha(R.canonical(request)), 'templateSha256': R.sha(R.canonical(template) + b'\n')}
    return summary, prior, previous, template, request, peer_cid


def verify_created(frame, request, prior, previous, template, migration, pins, cid):
    context = context_for(previous['context'], cid, frame['NetworkSettings']['SandboxKey'])
    policy = B.revise(previous, template, context, migration)['policy']
    observed = B.observe_candidate(frame, policy, prior, cid, pins.migration_sha256)
    requested_host = request['HostConfig'].copy()
    if requested_host.get('OomKillDisable', False) is None:
        requested_host['OomKillDisable'] = False
    requested_host['Mounts'] = [
        {k: v for k, v in mount.items() if k != 'ReadOnly' or v or 'ReadOnly' in live}
        for mount, live in zip(requested_host['Mounts'], frame['HostConfig']['Mounts'], strict=True)]
    requested_config = {k: v for k, v in request.items() if k not in ('HostConfig', 'NetworkingConfig')}
    R.require(frame['Name'] == '/' + pins.name and observed['newTransaction'] == pins.transaction
              and frame['HostConfig'] == requested_host
              and configuration(frame) == requested_config | {'Hostname': cid[:12]}
              and all(m['Propagation'] == 'rprivate' for m in frame['Mounts']), 'D107_CREATE_FRAME_DRIFT')
    expected = request['NetworkingConfig']['EndpointsConfig']
    live = frame['NetworkSettings']['Networks']
    R.require(set(expected) == set(live), 'D107_CREATE_NETWORK_DRIFT')
    for name, endpoint in expected.items():
        aliases = set(endpoint['Aliases'])
        row = live[name]
        R.require(row['IPAMConfig'] == endpoint['IPAMConfig']
                  and set(row.get('Aliases') or ()) in (aliases, aliases | {cid[:12]})
                  and not row.get('EndpointID') and not row.get('IPAddress'),
                  'D107_CREATE_NETWORK_DRIFT')
    return context


def matches_attempt(frame, pins):
    return (frame['Name'] == '/' + pins.name
            and (frame['Config']['Labels'] or {}).get(B.OWNER_LABEL) == pins.transaction)


def create_candidate(docker, pins, request, excluded):
    reason = 'D107_CREATE_OUTCOME_UNPROVEN'
    try:
        cid = docker.create(pins.name, request)
        if type(cid) is str and C.CID.fullmatch(cid) and cid not in excluded:
            return cid
        reason = 'D107_CREATE_CID_UNPROVEN'
    except (*ERRORS, KeyboardInterrupt) as error:
        if isinstance(error, R.Held) and error.args == ('D107_CREATE_ADDRESS_CONFLICT',):
            reason = error.args[0]
    try:
        frame = docker.inspect(pins.name, absent=True)
        if frame is not None:
            cid = frame['Id']
            R.require(matches_attempt(frame, pins) and C.CID.fullmatch(cid) and cid not in excluded,
                      'D107_CREATE_OUTCOME_UNPROVEN')
            return cid
    except (*ERRORS, KeyboardInterrupt):
        raise R.Held('D107_CREATE_OUTCOME_UNPROVEN') from None
    raise R.Held(reason)


def compensate(docker, pins, cid, image):
    try:
        frame = docker.inspect(cid)
        C.stopped(frame)
        state = frame['State']
        R.require(frame['Id'] == cid and matches_attempt(frame, pins) and frame['Image'] == image
                  and state['Status'] == 'created' and type(frame['RestartCount']) is int
                  and frame['RestartCount'] == 0
                  and re.fullmatch(r'0001-01-01T00:00:00(?:[.]0+)?Z', state['StartedAt']),
                  'D107_CREATE_CLEANUP_IDENTITY_UNPROVEN')
    except (*ERRORS, KeyboardInterrupt) as error:
        raise CandidateHeld('D107_CREATE_CLEANUP_IDENTITY_UNPROVEN', cid) from error
    try:
        docker.remove(cid)
    except (*ERRORS, KeyboardInterrupt) as error:
        raise CandidateHeld('D107_CREATE_CLEANUP_FAILED', cid) from error


def execute(pins, *, docker=None):
    B.A.transaction(pins.transaction, 'D107_CREATE_TRANSACTION_INVALID')
    R.require(NAME.fullmatch(pins.name) and not C.CID.fullmatch(pins.name.lower()), 'D107_CREATE_NAME_INVALID')
    folder = pins.output_directory
    R.require(folder != Q.ROOT and not {folder, *folder.parents}.intersection(
        Q.ROOT / name for name in RESERVED_OUTPUT), 'D107_CREATE_OUTPUT_RESERVED')
    C.directory(folder.parent)
    W.check(pins)
    docker = Docker(pins) if docker is None else docker
    migration = M.staged_plan(pins.migration_sha256)
    cids = migration['predecessor']['cids']
    M.roles(SimpleNamespace(**{role + '_cid': cid for role, cid in cids.items()}))
    with M.O.fenced(cids), C.locked(Q.ROOT / 'lock'):
        R.require(M.staged_plan(pins.migration_sha256) == migration, 'D107_CREATE_MIGRATION_DRIFT')
        R.require(not os.path.lexists(folder), 'D107_CREATE_OUTPUT_EXISTS')
        summary, prior, previous, template, request, peer_cid = plan_for(pins, docker, migration, cids)
        digest = R.sha(R.canonical(summary))
        if pins.plan:
            return {'status': 'D107_CREATE_PLANNED', 'planSha256': digest, 'plan': summary}
        R.require(digest == pins.plan_sha256, 'D107_CREATE_PLAN_DRIFT')
        W.check(pins)
        folder.mkdir(mode=0o700)
        C.directory(folder, private=True)
        C.sync_dir(folder.parent)
        C.write_document(folder / 'attempt.json', {
            'name': pins.name, 'transaction': pins.transaction, 'planSha256': digest})
        W.check(pins)
        cid = create_candidate(docker, pins, request, (*cids.values(), peer_cid))
        try:
            C.write_document(folder / 'cid.json', {'newCid': cid, 'planSha256': digest})
        except (*ERRORS, KeyboardInterrupt) as error:
            raise CandidateHeld('D107_CREATE_PUBLICATION_FAILED', cid) from error
        try:
            context = verify_created(docker.inspect(cid), request, prior, previous, template, migration, pins, cid)
        except (*ERRORS, KeyboardInterrupt) as error:
            compensate(docker, pins, cid, prior['imageId'])
            raise R.Held('D107_CREATE_READBACK_FAILED') from error
        try:
            bindings = {}
            for name, document in (('template', template), ('context', context)):
                raw = R.canonical(document) + b'\n'
                path = folder / (name + '.json')
                C.write_once(path, raw)
                bindings[name] = P.binding(path, R.sha(raw))
            receipt = {'schema': 'ouf.semantic-provider-d107-create.v1', 'status': 'D107_SOUTHBOUND_CREATED',
                       'planSha256': digest, 'migrationSha256': pins.migration_sha256, 'newCid': cid,
                       'transaction': pins.transaction, 'name': pins.name, 'imageId': prior['imageId'], **bindings}
            C.write_document(folder / 'result.json', receipt)
        except (*ERRORS, KeyboardInterrupt) as error:
            raise CandidateHeld('D107_CREATE_PUBLICATION_FAILED', cid) from error
        return receipt
