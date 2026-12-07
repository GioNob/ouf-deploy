"""D-107 forward and D-080 return with simulated Docker, rootfs views and systemd."""

from contextlib import contextmanager
from copy import deepcopy
from functools import partial
from pathlib import Path
import json
import os
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from test_prepare_semantic_provider_b1_rootfs_v2 import entry, seal
from test_semantic_acceptance_v51 import m as acceptance
from test_semantic_provider_quota_d107 import cli_module, fixture_archive, relocate_r3_inputs, r3_inputs
from test_semantic_provider_r3_operate import arguments as operate_args, observation, successful
from test_semantic_provider_r3_v15 import HOST, generate_certificate, route_bytes
from test_semantic_provider_r3_v27 import Chain, mandates
from test_semantic_provider_routes_d052 import api_bytes
from test_semantic_provider_r3_v12 import F
from tools.semantic_frame_compiler import quota_policy
from tools.semantic_provider_operation import supersede_gate
from tools.semantic_provider_r3 import compose, operate, quota_observer, semantic_identity_v25, upgrade
from tools.semantic_provider_routes import custody as C, publication as P, quota_b1 as B
from tools.semantic_provider_routes import quota_create
from tools.semantic_provider_routes import quota_migration as M, quota_release as Q, quota_window as W, routes as R

producer = F.load('scripts/prepare-semantic-provider-d107-rootfs-input.py', 'd107_rootfs_input')
issuer = F.load('scripts/issue-semantic-provider-operation-authorization.py', 'd107_issuer')
D = producer.D
I = upgrade.I


class Docker:
    def __init__(self):
        self.frames = {}
        self.created = []

    def seed(self, cid, image, name, transaction, policy, *, running=False):
        assert cid not in self.frames
        self.frames[cid] = {'Id': cid, 'Name': name, 'Image': image, 'RestartCount': 0,
            'Config': {'Labels': {B.OWNER_LABEL: transaction}},
            'HostConfig': {'Runtime': 'ouf-semantic-admitted-v2', 'RestartPolicy': {'Name': 'no'}, 'Binds': None,
                'Mounts': [{'Type': 'bind', 'Source': m['source'], 'Target': m['target'], 'ReadOnly': m['readOnly'],
                            'BindOptions': {'Propagation': 'rprivate'}} for m in policy['manifest']['mounts']]},
            'State': {'Status': 'running' if running else 'created', 'Running': running,
                'Pid': 101 if running else 0, 'StartedAt': '2026-11-15T00:00:00Z' if running else '0001-01-01T00:00:00Z',
                'FinishedAt': '0001-01-01T00:00:00Z', 'ExitCode': 0, 'Error': '', 'OOMKilled': False,
                'Paused': False, 'Restarting': False, 'Dead': False},
            'Mounts': [{'Source': m['source'], 'Destination': m['target'], 'RW': not m['readOnly'], 'Type': 'bind'}
                       for m in policy['manifest']['mounts']]}

    def create(self, name, request):
        cid = '9' * 64
        assert not self.created and cid not in self.frames
        host = deepcopy(request['HostConfig'])
        config = {k: v for k, v in request.items() if k not in ('HostConfig', 'NetworkingConfig')}
        endpoints = deepcopy(request['NetworkingConfig']['EndpointsConfig'])
        mounts = [{'source': m['Source'], 'target': m['Target'], 'readOnly': m['ReadOnly']} for m in host['Mounts']]
        self.seed(cid, config['Image'], '/' + name, config['Labels'][B.OWNER_LABEL], {'manifest': {'mounts': mounts}})
        frame = self.frames[cid]
        frame.update(Config=config | {'Hostname': cid[:12]}, HostConfig=host,
                     NetworkSettings={'Networks': endpoints, 'SandboxKey': ''})
        for mount in host['Mounts']:
            if not mount['ReadOnly']:
                del mount['ReadOnly']
        for mount in frame['Mounts']:
            mount['Propagation'] = 'rprivate'
        self.created.append(cid)
        return cid

    def stop(self, _args, verb, _time, _seconds, cid):
        assert verb == 'stop' and self.frames[cid]['State']['Running']
        self.frames[cid]['State'].update(Status='exited', Running=False, Pid=0)
        return b''

    def ids(self):
        return sorted(self.frames)

    def inspect(self, cid, *, absent=False):
        if absent:
            return next((deepcopy(frame) for frame in self.frames.values() if frame['Name'] == '/' + cid), None)
        return deepcopy(self.frames[cid])

    def read(self, verb, *args):
        if verb == 'inspect':
            return R.canonical([self.inspect(args[0])])
        if verb == 'info':
            return R.canonical({'DockerRootDir': '/var/lib/docker', 'Driver': 'overlayfs', 'ServerVersion': '29.8.1'})
        if verb == 'version':
            return R.canonical({'Version': '29.8.1', 'GitCommit': D.V1.SUPPORTED_INIT_COMMIT[:7]})
        raise AssertionError(verb)

    def states(self):
        return {cid: self.inspect(cid)['State'] for cid in self.ids()}

    selected = D.Docker.selected


def grammar_adapter_fixture(root):
    build = 'releases/r3-v40-adapter/build-inputs-v42.json'
    sources = 'releases/provider-r3-v42-adapter-sources.json'
    gateway = json.loads((root / build).read_bytes())['gateway']
    manifest = json.loads((root / sources).read_bytes())
    if gateway['pullRequest'] != 152 or gateway['sourceCommit'] != manifest['sourceCommit']:
        raise ValueError('VM_D107_GRAMMAR_SOURCE_DRIFT')
    return {'gatewaySourceCommit': gateway['sourceCommit'],
            'syntheticImageId': 'sha256:' + R.sha((root / build).read_bytes() + (root / sources).read_bytes())}


class QuotaChain(unittest.TestCase):
    def put(self, path, value, metadata=C.PRIVATE):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = value if isinstance(value, bytes) else R.canonical(value) + b'\n'
        C.write_once(path, raw, metadata)
        return P.binding(path, R.sha(raw))

    def binding(self, path):
        return P.binding(path, R.sha(Path(path).read_bytes()))

    def change(self, obj, key, value):
        self.enterContext(patch.object(obj, key, value))

    def setUp(self):
        self.assertEqual((sys.platform, os.geteuid(), os.getegid()), ('linux', 0, 0))
        self.addCleanup(os.umask, os.umask(0o077))
        self.root = Path(self.enterContext(TemporaryDirectory(prefix='ouf-d107-chain-', dir='/var/lib')))
        self.install = self.root / 'install'
        self.install.mkdir(mode=0o700)
        self.wrapper, self.unit, self.guard = (self.root / name for name in ('wrapper', 'supervisor.service', 'guard.lock'))
        self.claim = self.root / 'quota'
        self.put(self.guard, b'')
        self.docker = Docker()
        for module, name, value in ((P, 'SOURCE', self.root / 'original-apisix.yaml'), (P, 'INSTALL', self.install),
                                    (P, 'AUTHORIZATION', self.install / 'authorization'), (P, 'GUARD', self.guard),
                                    (Q, 'ROOT', self.claim), (M, 'STATE_SOURCE', self.claim / 'state'),
                                    (M, 'CANDIDATE_ROUTES', self.claim / 'candidate-apisix.yaml'), (I, 'UNIT_PATH', self.unit),
                                    (supersede_gate, 'WRAPPER', self.wrapper), (D, 'OUTPUT_PARENT', self.root)):
            self.change(module, name, value)
        binds = {M.TARGET_DIR: (str(self.claim / 'data'), True), M.STATE_TARGET: (str(M.STATE_SOURCE), False)}
        self.change(quota_policy, 'D107_ROOT', str(self.claim))
        self.change(quota_policy, 'D107_DIRECTORY_BINDS', binds)
        self.change(quota_observer, 'D107_DIRECTORY_BINDS', binds)
        self.enterContext(I.module_scope())
        self.change(I, 'coordinator_state', lambda *_: {'state': 'QUIESCED'})
        self.change(semantic_identity_v25, 'semantic_kernel', lambda: None)
        self.change(semantic_identity_v25, 'semantic_kernel_probe', lambda *_: None)
        self.change(upgrade.V, 'docker_inspect', lambda *args: self.docker.inspect(args[-1]))
        self.change(upgrade, 'installed_runtime', self.installed_runtime)
        self.change(I, 'command', lambda *_: b'')
        self.change(I, 'service_readback', lambda _args, state, *_a, **_kw: self.assertEqual(state, self.systemd))
        self.change(I, 'systemctl', self.systemctl)
        self.change(I, 'verify_publication', self.publication)
        self.change(M.O, 'observe_r3', self.observe_r3)
        self.change(supersede_gate, 'observe', self.supersession)

        source, _ = r3_inputs()
        original = compose.document(source['files']['acceptance'])['roles']['adapter']['imageId']
        self.historical_adapter = original
        self.origin_adapter = grammar_adapter_fixture(ROOT)
        image = self.origin_adapter['syntheticImageId']
        # The source pins identify the successor. Each fixture binding containing
        # the historical image ID must follow the same synthetic image.
        source = source | {'files': {key: raw.replace(original.encode(), image.encode())
                                     for key, raw in source['files'].items()}}
        self.files, self.settings = relocate_r3_inputs(source, self.install)
        self.sources = dict(source['sources'])
        self.relocate_coordinator()
        self.scope = {k: self.settings[k] for k in ('installationRef', 'entityRef', 'issuerRef')}
        self.chain = Chain(self.root, scope=self.scope, directory=P.AUTHORIZATION)
        while self.chain.count < M.V40_PREDECESSOR - 2:
            self.chain.append()
        self.change(W.time, 'time', lambda: self.chain.now)
        self.change(acceptance.V, 'LedgerSigner', partial(acceptance.V.LedgerSigner, clock=lambda: self.chain.now))
        self.authority = self.put('authority.json', {
            'schema': 'ouf.semantic-existing-installation-authority-bindings.v1',
            'keyRefs': {'installer': self.chain.signer['keyRef']}, 'keyBindings': {'installer': self.binding(self.chain.key)},
            'policyBinding': self.put('base.json', {}), 'authorities': {
                'installationRef': self.scope['installationRef'], 'entityRef': self.scope['entityRef'],
                'intentIssuerRef': self.scope['issuerRef'], 'approvalIssuerRef': self.scope['issuerRef']}})
        anchor = R.decode(Path(self.chain.anchor['path']).read_bytes())
        anchor['basePolicy'] = R.decode(Path(self.authority['path']).read_bytes())['policyBinding']
        anchor['authorityProfile'] = self.authority
        anchor['keys'][0]['roles'].append('ARTIFACT_ACCEPTANCE')
        self.chain.anchor = self.put('trust.json', anchor)
        self.settings.update(anchorBinding=self.chain.anchor, issuedAt=self.chain.now,
                             mandateRoot=str(self.chain.ledger), opensslBinding=self.chain.ssl)
        self.files['settings'] = compose.canonical(self.settings)
        self.prepare_predecessor()
        self.systemd = 'active'

    def relocate_coordinator(self):
        keys = ('migrationPlan', 'coordinator', 'coordinationJournal', 'migrationReceipt', 'generationReceipt', 'bootPointer')
        plan, owner, journal, receipt, generation, pointer = (compose.document(self.files[key]) for key in keys)
        directory = self.root / 'lease-generation'
        plan['paths']['generationDirectory'] = generation['directory'] = str(directory)
        plan['context']['owner']['commonLockFile'] = owner['commonLockFile'] = str(self.guard)
        plan_sha = R.sha(compose.canonical({key: value for key, value in plan.items() if key != 'planSha256'}))
        plan['planSha256'] = receipt['planSha256'] = generation['migrationPlanSha256'] = plan_sha
        owner['journalFile'] = str(directory / 'coordination-journal.json')
        owner['binding']['configurationHash'] = R.sha(compose.canonical({key: value for key, value in owner.items() if key != 'binding'}))
        owner['binding']['transactionId'] = plan_sha
        journal.update(owner['binding'])
        self.settings['coordinatorBinding'] = self.put(directory / 'coordinated-configuration.json', compose.canonical(owner))
        generation['configurationHash'] = generation['closure']['coordinated-configuration.json'] = self.settings['coordinatorBinding']['sha256']
        pointer['receiptFile'] = str(directory / 'generation-receipt.json')
        pointer['receiptHash'] = R.sha(compose.canonical(generation))
        self.files.update({key: compose.canonical(value) for key, value in zip(keys, (plan, owner, journal, receipt, generation, pointer))})

    def systemctl(self, _args, verb, *_):
        if verb == 'show':
            return f'FragmentPath={self.unit}\nNeedDaemonReload=no\nDropInPaths=\nLoadState=loaded\n'.encode()
        if verb != 'daemon-reload':
            self.systemd = {'stop': 'inactive', 'start': 'active'}[verb]
        return b''

    def publication(self, root, composed, *, code_root, **_):
        for name, raw in composed['documents'].items():
            self.assertEqual(C.read(root / name), raw)
        return compose.document(C.read(code_root / 'runtime-configuration.json'))

    def installed_runtime(self, root, code, authorization):
        self.assertEqual(root, self.install)
        raw = C.read(code / 'runtime-configuration.json', authorization['runtimeConfigurationSha256'])
        epochs = SimpleNamespace(current=lambda *_: None, TERMINAL={'DELETED'})
        runtime = SimpleNamespace(bound_bytes=lambda b: C.read(b['path'], b['sha256']),
                                  operation_modules=lambda _: (None, epochs))
        return runtime, compose.document(raw), raw

    def supersession(self, root, head):
        self.assertEqual(root, self.install)
        return {row['containerId']: {} for row in head['authorization']['roles'].values()
                if not self.docker.inspect(row['containerId'])['State']['Running']}

    def head(self):
        return compose.A.head(mandates, self.chain.anchor, str(self.chain.ledger), self.chain.ssl,
                              str(self.chain.directory), self.scope['installationRef'], self.scope['entityRef'],
                              self.scope['issuerRef'], lambda: self.chain.now)

    def r3_binding(self, sequence):
        code = self.install / 'versions' / str(sequence)
        head = self.binding(P.AUTHORIZATION / f'{sequence}.json')['sha256']
        return dict(r3_version=sequence, r3_head_sha256=head, r3_wrapper_sha256=self.binding(self.wrapper)['sha256'],
                    r3_configuration_sha256=self.binding(code / 'runtime-configuration.json')['sha256'],
                    r3_runtime_sha256=self.binding(code / 'source' / compose.RUNTIME)['sha256'])

    def observe_r3(self, pins, *, cids):
        head = self.head()
        self.assertEqual(head['sequence'], pins.r3_version)
        self.assertEqual({role: row['containerId'] for role, row in head['authorization']['roles'].items()}, cids)
        self.assertEqual({k: getattr(pins, k) for k in self.r3_binding(head['sequence'])}, self.r3_binding(head['sequence']))
        self.assertTrue(all(not self.docker.inspect(cid)['State']['Running'] for cid in cids.values()))
        owner = compose.document(self.files['coordinator'])
        lease = P.checked_lease(self.files['coordinationJournal'], owner['binding'])
        return {'version': head['sequence'], 'authorization': {k: head[k] for k in ('sha256', 'sequence', 'decision')},
                'configurationSha256': pins.r3_configuration_sha256, 'wrapperSha256': pins.r3_wrapper_sha256,
                'runtimeSha256': pins.r3_runtime_sha256, 'lease': lease}

    def prepare_predecessor(self):
        old = compose.document(self.files['acceptance'])
        old['trustPolicy'] = self.chain.anchor
        successors = compose.document(self.files['successors'])
        for row in successors['containers']:
            role, = [r for r in D.ROLES if old['roles'][r]['containerId'] == row['containerId']]
            row['name'] = '/' + role
        successors['southboundCertificate'] = {'configuredDerMatches': True, 'sni': 'southbound.fixture.invalid'}
        a2 = compose.document(self.files['a2Manifest'])
        a2['manifest']['successors'] = successors
        for name, key, value in (('successors.json', 'successors', successors), ('semantic-peer.json', 'semanticPeer', self.files['semanticPeer'])):
            binding = self.put('old-a2/' + name, value)
            old['preparationA']['files'][key] = binding
            self.files[key] = Path(binding['path']).read_bytes()
        a2['manifest']['directory']['path'] = str(self.root / 'old-a2')
        a2['manifest']['filesCreated'] = [old['preparationA']['files'][key] for key in ('successors', 'semanticPeer')]
        old['preparationA']['root'] = str(self.root / 'old-a2')
        old['preparationA']['files']['manifest'] = self.put('old-a2/manifest.json', a2)
        self.files['a2Manifest'] = C.read(self.root / 'old-a2/manifest.json')
        rootfs = compose.document(self.files['rootfs'])
        self.source_sha = 'a' * 64
        rootfs.update(aSuccessors=old['preparationA']['files']['successors'], status=D.PREPARED,
                      schema=D.SCHEMA, sourceManifestSha256=self.source_sha, engine={
                          'version': '29.8.1', 'commit': D.V1.SUPPORTED_INIT_COMMIT,
                          'serverGitCommit': D.V1.SUPPORTED_INIT_COMMIT[:7], 'storageDriver': 'overlayfs',
                          'dockerRoot': '/var/lib/docker', 'dockerSocket': 'unix:///fixture/docker.sock'})
        route_document = R.parse_routes(route_bytes())
        quota_plugins = R.parse_routes(api_bytes())['routes'][0]['plugins']
        for row, method in zip(route_document['routes'], ('POST', 'GET')):
            row.update(id=method.lower(), methods=[method])
            row['plugins'].update({key: quota_plugins[key] for key in ('limit-count', 'serverless-post-function')})
        route_raw = R.canonical(route_document) + b'\n' + R.TRAILER
        self.routes = self.put(P.SOURCE, route_raw, P.SOURCE_META)
        cert_raw = generate_certificate(self.root, str(self.chain.openssl), 'DNS:' + HOST)
        self.cert = self.put('server.crt', cert_raw, P.SOURCE_META)
        for role, binding in (('adapter', self.cert), ('southbound', self.routes)):
            cid = old['roles'][role]['containerId']
            docs = {p: compose.document(self.files[role + '/' + p]) for p in ('template', 'launch', 'context')}
            target = '/run/adapter/server.crt' if role == 'adapter' else P.TARGET
            for mount in docs['template']['expectedOci']['mounts']:
                if mount['destination'] == target:
                    mount['source'] = binding['path']
            for mount in docs['launch']['manifest']['mounts']:
                if mount['target'] == target:
                    mount['source'] = binding['path']
            for item in docs['launch']['sources']:
                if item['target'] == target:
                    item.update(source=binding['path'], sha256=binding['sha256'])
            if role == 'southbound':
                mounts = docs['template']['expectedOci']['mounts']
                tmpfs = docs['launch']['manifest'].get('tmpfs', {})
                mounts[:] = [m for m in mounts if m['type'] != 'bind' and m['destination'] not in tmpfs] + sorted(
                    (m for m in mounts if m['type'] == 'bind' or m['destination'] in tmpfs),
                    key=lambda m: (m['destination'].count('/'), m['destination']))
            docs['context']['rootfsPath'] = '/var/lib/docker/rootfs/overlayfs/' + cid
            docs['policy'] = compose.compile_policy(**docs)
            for part, doc in docs.items():
                path = role + '/' + part
                old['roles'][role]['recipe'][part] = self.put(path + '.json', doc)
                self.files[path] = C.read(self.root / (path + '.json'))
            tx = old['creation']['roles'][role]['transactionRef']
            self.docker.seed(cid, old['roles'][role]['imageId'], '/' + role, tx, docs['policy'], running=True)
            if role == 'southbound':
                frame = self.docker.frames[cid]
                startup, manifest = (docs['launch'][key] for key in ('startup', 'manifest'))
                frame['Config'].update(Hostname=cid[:12], User=manifest['user'], WorkingDir=startup['cwd'],
                    Entrypoint=startup['args'][:1], Cmd=startup['args'][1:],
                    Env=[row for row in startup['env'] if not row.startswith('HOSTNAME=')])
                frame['HostConfig'].update(NetworkMode='backend', ReadonlyRootfs=manifest['readOnlyRoot'],
                    Memory=manifest['memoryBytes'], MemorySwap=manifest['memoryBytes'], PidsLimit=manifest['pidsLimit'],
                    Tmpfs=manifest.get('tmpfs'), CapDrop=['ALL'], SecurityOpt=['no-new-privileges:true'])
                frame['NetworkSettings'] = {'Networks': {'backend': {
                    'IPAMConfig': {'IPv4Address': '192.0.2.14'}, 'Aliases': ['southbound.fixture.invalid']}}}
            retained = old['roles'][role]['rootfs']
            retained.update({key: self.put(role + '/' + key + '.json', {'fixture': role, 'field': key})
                             for key in ('offlineImageReceipt', 'offlineDockerReceipt', 'comparison')})
            retained['effectiveSeal'] = self.snapshot(role, corrected=True)
            rootfs['roles'][role] |= retained
        self.old_rootfs = self.put('old-rootfs/result.json', rootfs)
        self.files['rootfs'] = C.read(self.old_rootfs['path'])
        profile = compose.document(self.files['installationProfile'])
        profile.update(paths={'authorityProfile': self.authority['path']}, roles={
            role: {'containerName': role, 'networks': {'backend': {'aliases': [role + '.fixture.invalid'],
                                                                 'ipv4': '192.0.2.14' if role == 'southbound' else '192.0.2.15'}}}
            for role in D.ROLES})
        self.profile = profile
        old['profile'] = self.put('profile.json', profile)
        self.files['installationProfile'] = C.read(old['profile']['path'])
        from tools.semantic_provider_config.contract import PROFILE_PATH
        raw = self.sources[compose.ADAPTER_CONTRACT]
        self.sources[compose.ADAPTER_CONTRACT] = raw.replace(PROFILE_PATH.encode(), str(self.root / 'profile.json').encode())
        # Version 25's contract binds the profile path as well as the bytes.
        self.old = old
        self.old_acceptance = self.put('old-acceptance.json', compose.ACCEPT.build_acceptance(**old))
        self.files['acceptance'] = C.read(self.old_acceptance['path'])
        projection = R.project(P.SOURCE, route_raw) | {'adapterTlsIdentity': {'certificateSha256': self.cert['sha256'], 'dnsNames': [HOST]}}
        self.files['southbound/routesProjection'] = compose.canonical(projection)
        self.cids = {r: old['roles'][r]['containerId'] for r in D.ROLES}
        sequence = self.chain.count + 1
        self.assertEqual(sequence + 1, M.V40_PREDECESSOR)
        inputs = {'files': self.files, 'sources': self.sources}
        prior = compose.compose(inputs, sequence, sequence=sequence, supersedes=self.chain.digest)
        self.chain.payload = compose.A.validate(prior['authorization'])
        self.chain.payload['roles']['adapter'].update(containerId='d' * 64, imageManifestDigest=self.historical_adapter)
        self.chain.append()
        sequence += 1
        composed = compose.compose(inputs, sequence, sequence=sequence, supersedes=self.chain.digest)
        self.chain.payload = compose.A.validate(composed['authorization'])
        self.chain.append()
        for name in composed['layout']['directories0700']:
            (self.install / name).mkdir(parents=True, exist_ok=True, mode=0o700)
        for name, raw in composed['documents'].items():
            self.put(self.install / name, raw)
        for cid in self.cids.values():
            path = self.install / 'registry' / cid / 'operation.lock'
            if not path.exists():
                self.put(path, b'')
        code = self.install / 'versions' / str(sequence)
        cfg = compose.document(C.read(code / 'runtime-configuration.json'))
        sup = compose.document(C.read(code / 'supervisor/configuration.json'))
        self.put(self.wrapper, I.wrapper_bytes(cfg['pythonPath'], code), (0, 0, 0o755))
        self.put(self.unit, I.unit_bytes(self.install, cfg, sup, code))

    def stop(self):
        args = operate_args('stop', str(self.root / 'stop'), role=None, install_root=str(self.install), timeout_seconds=2)
        running = observation(True)
        head = self.head()
        running['authorization'] = {key: head[key] for key in ('sha256', 'sequence', 'decision')}
        running['configurationSha256'] = head['authorization']['runtimeConfigurationSha256']
        running['supervisor']['authorizationSequence'] = head['sequence']
        for role, row in running['candidates'].items():
            row['cid'] = self.cids[role]
        stopped = successful('stop', running)

        def observe(*_args, **_kw):
            return (running if any(s['Running'] for s in self.docker.states().values()) else stopped)

        with patch.object(operate, 'observe', observe), patch.object(operate, 'docker', self.docker.stop):
            planned = operate.proposal(args, observe())
            args.plan_sha256 = planned['planSha256']
            result = dict(operate.COUNTERS)
            operate.apply(args, planned, result)
        self.assertEqual(result['status'], 'SEMANTIC_PROVIDER_R3_STOPPED')
        self.assertEqual(result['lastObservation']['authorization']['sha256'], head['sha256'])

    def quota(self, action, **options):
        args = [action]
        for key, value in (self.window_args | options).items():
            args += ['--' + key.replace('_', '-'), str(value)]
        cli = cli_module()
        pins = cli.arguments(args)
        W.check(pins)
        if action in ('plan', 'stage'):
            return cli.public_result(action, M.prepare(pins, docker=self.docker))
        if action in cli.PREPARATION_ACTIONS:
            return B.execute(pins, docker=self.docker)
        if action == 'projection':
            return cli.private_projection(pins)
        if action == 'verify-return':
            return M.verify_return(pins, docker=self.docker)
        return M.activate(pins, docker=self.docker)

    def create_and_stage(self):
        profile = self.put('quota-profile.json', {'gateway': {'values': {
            Q.PREFIX + 'count': 200, Q.PREFIX + 'timeWindowSeconds': 60}}})
        archive = self.put('fixture.zip', fixture_archive(b'return function() return 503 end\n'))
        self.change(M, 'GATEWAY_PIN', Path(self.put('pins/gateway.json', {
            'schema': 'ouf.gateway-qualified-quota-artifact.v1', 'artifact': archive})['path']))
        win = self.put('window.json', {'schema': 'ouf.semantic-provider-quota-window.v1',
                                      'opensAt': self.chain.now - 1, 'closesAt': self.chain.now + 600})
        self.window_args = {'window': win['path'], 'window_sha256': win['sha256']}
        self.prior_pins = self.r3_binding(self.chain.count) | {r + '_cid': v for r, v in self.cids.items()}
        args = self.prior_pins | {'profile': profile['path'], 'profile_sha256': profile['sha256'],
                                  'routes_sha256': self.routes['sha256']}
        planned = self.quota('plan', **args)
        self.assertEqual(self.quota('stage', **args, plan_sha256=planned['planSha256'])['status'], 'QUOTA_MIGRATION_STAGED')
        self.migration = self.binding(self.claim / 'migration.json')
        controller = F.load('scripts/create-semantic-provider-d107-southbound.py', 'd107_create')
        create = self.window_args | {'migration_sha256': self.migration['sha256'], 'name': 'southbound-quota',
            'transaction': 'f' * 32, 'acceptance': self.old_acceptance['path'],
            'acceptance_sha256': self.old_acceptance['sha256'], 'docker': '/fixture/docker',
            'docker_sha256': 'a' * 64, 'docker_socket': 'unix:///fixture/docker.sock',
            'output_directory': self.root / 'create'}
        options = [item for key, value in create.items() for item in ('--' + key.replace('_', '-'), str(value))]
        kwargs = {'docker': self.docker}
        before = deepcopy(self.docker.frames)
        args = controller.arguments(['--plan', *options])
        args.output_directory = Path(args.output_directory)
        proposal = quota_create.execute(args, **kwargs)
        self.assertEqual(self.docker.frames, before)
        args = controller.arguments(['--apply', '--plan-sha256', proposal['planSha256'], *options])
        args.output_directory = Path(args.output_directory)
        result = quota_create.execute(args, **kwargs)
        self.new_cid, self.new_tx = result['newCid'], result['transaction']
        self.assertEqual(self.docker.created, [self.new_cid])
        self.assertEqual({cid: self.docker.inspect(cid) for cid in before}, before)
        predecessor_recipes = self.put('old-b1/result.json', {
            'schema': 'ouf.semantic-provider-b1-recipes.v1',
            'status': 'SEMANTIC_PROVIDER_B1_RECIPES_PREPARED', 'recipeRevision': 6,
            'preparationA': self.old['preparationA'], 'recreation': self.old['creation']['recreation'],
            'roles': {role: {'containerId': row['containerId'], 'recipe': row['recipe'],
                             'transaction': self.old['creation']['roles'][role]['transactionRef']}
                      for role, row in self.old['roles'].items()}})
        self.a2_index = {'acceptance': self.old_acceptance, 'predecessorRecipes': predecessor_recipes,
                         **{k: result[k] for k in ('context', 'template')}}
        self.a2 = self.stage('a2', self.a2_index)

    def stage(self, action, index):
        binding = self.put(action + '.json', index)
        options = self.prior_pins | {'inputs': binding['path'], 'inputs_sha256': binding['sha256'],
                                      'migration_sha256': self.migration['sha256']}
        plan = self.quota(action + '-plan', **options)
        return self.quota(action + '-stage', **options, plan_sha256=plan['planSha256'])

    def snapshot(self, role, corrected):
        return seal({'': entry('', mode=0o755), 'run': entry('run', mode=0o711 if corrected else 0o700),
                     role: entry(role, 'file')})

    def comparison(self, args, _docker, role, previous, inputs, baselines, _sealer):
        row = previous['roles'][role]
        for key in ('offlineImageReceipt', 'offlineDockerReceipt', 'comparison'):
            D.binding_document(row[key], inputs)
        policy = D.bound(getattr(args, role + '_frame_policy'), getattr(args, role + '_frame_policy_sha256'), inputs)
        oci = D.bound(getattr(args, role + '_oci_config'), getattr(args, role + '_oci_config_sha256'), inputs)
        self.assertEqual(oci, policy['expectedOci'])
        self.assertEqual(oci['root']['path'], '/var/lib/docker/rootfs/overlayfs/' + row['containerId'])
        self.assertEqual(row['containerId'], baselines[role]['Id'])
        current = self.snapshot(role, self.corrected[role])
        expected = self.snapshot(role, True)
        return {'rule': D.RULE, 'role': role, 'containerId': row['containerId'], 'imageId': row['imageId'],
                'ancestors': [{'path': 'run', 'currentMode': 0o711 if self.corrected[role] else 0o700, 'expectedMode': 0o711}],
                'currentSeal': current, 'upperSeal': current, 'nodeRootfsSeal': current,
                'expectedUpperSeal': expected, 'expectedSeal': expected, 'effectiveSeal': expected}

    def rootfs(self):
        a2 = self.claim / 'a2'
        fields = {'previous_result': self.old_rootfs, 'a_successors': self.binding(a2 / 'successors.json')}
        for role, pins in self.a2['rootfsInputs'].items():
            fields[role + '_frame_policy'] = pins['policy']
            fields[role + '_oci_config'] = pins['oci']
        args = SimpleNamespace(**self.window_args, date='20261201', plan=True, apply=False,
                               migration_sha256=self.migration['sha256'], source=self.root / 'source',
                               source_manifest_sha256=self.source_sha, plan_sha256=None)
        for key, binding in fields.items():
            setattr(args, key, Path(binding['path']))
            setattr(args, key + '_sha256', binding['sha256'])
        for role in D.ROLES:
            for kind in ('image', 'container'):
                view = self.root / (role + '-' + kind)
                view.mkdir(mode=0o700)
                setattr(args, role + '_' + kind + '_view', view)
        for name in ('docker', 'mount', 'umount'):
            setattr(args, name, Path('/fixture') / name)
            setattr(args, name + '_sha256', 'a' * 64)
        self.corrected = {'adapter': True, 'southbound': False}

        @contextmanager
        def correction_fds(plan):
            yield [(role, row, role, None) for role in D.ROLES for row in plan['roles'][role]['comparison']['ancestors']]

        def chmod(_fd, _row, role, _output, _progress, _chmods):
            self.corrected[role] = True

        for name, fn in (('program', lambda *_: None), ('load_sealer', lambda *_: None), ('compare_role', self.comparison),
                         ('correction_fds', correction_fds), ('chmod_ancestor', chmod)):
            self.change(D, name, fn)
        self.assertRaisesRegex(D.Denied, 'A_SUCCESSOR_BINDING_MISMATCH', D.observe, args, self.docker)
        alternate = self.put('other-window.json', Path(args.window).read_bytes())
        with self.assertRaisesRegex(R.Held, 'QUOTA_WINDOW_STAGING_DRIFT'):
            producer.execute(SimpleNamespace(**(vars(args) | {'window': alternate['path']})), self.docker)
        frame = self.docker.frames[self.new_cid]
        with patch.dict(frame, Id=self.cids['southbound']), self.assertRaisesRegex(D.Denied, 'STOPPED_EXACT_CANDIDATE_REQUIRED'):
            producer.execute(args, self.docker)
        adapter = self.docker.frames[self.cids['adapter']]
        with patch.dict(adapter['Config']['Labels'], {B.OWNER_LABEL: self.new_tx}), self.assertRaisesRegex(R.Held, 'QUOTA_ADAPTER_NOT_RETAINED'):
            producer.execute(args, self.docker)

        output = self.claim / 'rootfs-input'
        self.docker.config = output / 'docker-config'  # Initial path from the Docker constructor.

        def compare_input(args, docker, *rest):
            D.ancestors(docker.config)  # Same path validation as the stopped export.
            C.directory(docker.config.parent, private=True)
            self.assertFalse(os.path.lexists(docker.config))
            self.assertFalse(os.path.lexists(output))
            return self.comparison(args, docker, *rest)

        with patch.object(D, 'compare_role', side_effect=compare_input):
            plan = producer.execute(args, self.docker)
            self.assertFalse(self.docker.config.parent.exists())
            args.plan, args.apply, args.plan_sha256 = False, True, plan['planSha256']
            prepared = producer.execute(args, self.docker)['result']
            self.assertFalse(self.docker.config.parent.exists())
        self.assertEqual(self.old_rootfs, self.binding(self.old_rootfs['path']))
        args.previous_result, args.previous_result_sha256 = Path(prepared['path']), prepared['sha256']
        plan = D.observe(args, self.docker)
        args.plan_sha256 = D.sha(D.canonical(plan))
        result = D.apply_plan(args, self.docker, plan, {})
        self.assertEqual(result['roles']['southbound']['containerId'], self.new_cid)
        self.assertEqual(self.corrected, {'adapter': True, 'southbound': True})
        return self.binding(Path(plan['output']) / 'result.json')

    def accept(self, rootfs):
        prep = {'root': str(self.claim / 'a2'), 'planSha256': self.a2['planSha256'],
                'files': {key: self.binding(self.claim / 'a2' / name) for key, name in acceptance.A_FILES.items()}}
        recreation = self.binding(self.claim / 'a2/candidate.json')
        self.stage('b1', self.a2_index | {'rootfs': rootfs, 'recreation': recreation, 'preparationA': prep})
        recipes = self.binding(self.claim / 'b1/result.json')
        profile = deepcopy(self.profile)
        profile['roles']['southbound']['containerName'] = 'southbound-quota'
        next_profile = self.put('profile-next.json', profile)
        (self.root / 'profile-next.json').replace(self.root / 'profile.json')
        profile = P.binding(self.root / 'profile.json', next_profile['sha256'])
        publications = {'installation_profile': profile, 'authority_profile': self.authority, 'trust_policy': self.chain.anchor,
                        'recreation_receipt': recreation, 'rootfs_result': rootfs, 'recipes_result': recipes, 'openssl': self.chain.ssl}
        closure_root = self.root / 'acceptance-delivery'
        closure = []
        for path in sorted(acceptance.CLOSURE):
            binding = self.put(closure_root / path, (ROOT / path).read_bytes())
            closure.append(f"{path}={binding['sha256']}")
        self.change(acceptance, 'ROOT', closure_root)
        args = SimpleNamespace(**self.window_args, plan=True, apply=False, plan_sha256=None, output_root=str(self.root),
            output_name='acceptance', generation=self.old['generation'] + 1, mandate_root=str(self.chain.ledger),
            issued_at=self.chain.now, openssl_version=self.chain.ssl['version'], a2_root=prep['root'],
            a2_plan_sha256=prep['planSha256'], a2_successors_sha256=prep['files']['successors']['sha256'],
            adapter_transaction=self.old['creation']['roles']['adapter']['transactionRef'], southbound_transaction=self.new_tx,
            closure_source_commit='a' * 40, declared_gap=[], closure_file=closure)
        for key, binding in publications.items():
            setattr(args, key, binding['path'])
            setattr(args, key + '_sha256', binding['sha256'])
        args.plan_sha256 = acceptance.execute(args, {})['planSha256']
        args.plan, args.apply = False, True
        result = acceptance.execute(args, dict(writtenFiles=[]))
        self.assertEqual(result['status'], 'SEMANTIC_PROVIDER_ACCEPTANCE_V51_ISSUED')
        return result['manifest']

    def wrapper_delivery(self):
        delivery = self.root / 'wrapper-delivery'
        for name in ('r3-quota-v40.sh', 'r3-issue-v40.sh', 'r3-upgrade-v40.sh'):
            path = Path('ops/vps') / name
            self.put(delivery / path, (ROOT / path).read_bytes())
        path = Path('scripts/semantic-provider-quota-r3-book.py')
        book = (ROOT / path).read_text(encoding='utf-8').replace(
            'sys.path.insert(0, str(ROOT))', f'sys.path.insert(0, {str(ROOT)!r})')
        self.put(delivery / path, book.encode())
        for controller in ('issue-semantic-provider-operation-authorization', 'upgrade-semantic-provider-r3'):
            self.put(delivery / 'scripts' / (controller + '.py'), f"""
import json
from pathlib import Path
import runpy
from tools.semantic_provider_routes import quota_release, quota_window
from tools.semantic_provider_r3 import upgrade
quota_release.ROOT = Path({str(self.claim)!r})
quota_window.time.time = lambda: {self.chain.now!r}
arguments = upgrade.arguments if {controller!r}.startswith('upgrade') else runpy.run_path(
    {str(ROOT / 'scripts' / (controller + '.py'))!r})['arguments']

def main(argv):
    print(json.dumps(vars(arguments(argv))))
    return 0
""".encode())
        sums = b''.join(f'{self.binding(file)["sha256"]}  {file.relative_to(delivery)}\n'.encode()
                        for file in sorted(delivery.rglob('*')) if file.is_file())
        self.put(delivery / 'SHA256SUMS', sums)
        generator = runpy.run_path(str(ROOT / 'scripts/gen_r3_runbook_delivery.py'))
        for name, book in generator['quota_wrappers']((delivery / 'ops/vps/r3-quota-v40.sh').read_bytes(),
                                                      'a' * 40, sums).items():
            self.put(self.root / 'quota-books' / name, book)
        python = Path(sys.executable).resolve()
        self.book_env = dict(os.environ, OUF_R3_QUOTA_DELIVERY=str(delivery),
                             OUF_R3_QUOTA_MANIFEST_SHA256=R.sha(sums), OUF_R3_QUOTA_PYTHON=str(python),
                             OUF_R3_QUOTA_PYTHON_SHA256=R.sha(python.read_bytes()))
        return delivery

    def wrapper_arguments(self, mode, delivery, args):
        values = {k: v for k, v in vars(args).items() if v is not None and type(v) is not bool}
        sequence = self.head()['sequence'] + int(mode == 'issue')
        arguments = ['--plan' if args.plan else '--apply']
        for key, value in values.items():
            option = '--' + key.replace('_', '-')
            if key == 'private_key_path':
                for path in value:
                    arguments.extend((option, path))
            else:
                arguments.append(option)
                arguments.extend(map(str, value) if isinstance(value, list) else [str(value)])
        legacy = ['bash', str(delivery / 'ops/vps' / f'r3-{mode}-v40.sh'), 'quota', str(sequence)]
        sealed = ['bash', str(self.root / 'quota-books' / f'r3-{mode}-v{sequence}.sh')]
        accepted = subprocess.run(sealed + arguments, env=self.book_env, capture_output=True, timeout=20, check=False)
        self.assertEqual(accepted.returncode, 0, (accepted.stdout + accepted.stderr).decode(errors='replace'))
        parsed = json.loads(accepted.stdout)
        self.assertEqual(parsed, vars(args))
        if args.plan:
            delegated = subprocess.run(legacy + arguments, env=self.book_env, capture_output=True,
                                       timeout=20, check=True)
            self.assertEqual(json.loads(delegated.stdout), parsed)
            command = sealed + arguments
            command[command.index('--window') + 1] = str(self.root / 'other-window.json')
            denied = subprocess.run(command, env=self.book_env, capture_output=True, timeout=20, check=False)
            self.assertEqual(denied.returncode, 1)
            self.assertEqual(json.loads(denied.stdout)['reason'], 'QUOTA_WINDOW_STAGING_DRIFT')
        # Keep the controller execution in the process with the simulated services.
        return SimpleNamespace(**parsed)

    def r3_index(self, name, bindings):
        files = bindings | {'quotaMigration': self.migration, 'coordinator': self.settings['coordinatorBinding']}
        for key, raw in self.files.items():
            if key not in files:
                files[key] = self.put(f'{name}/files/{key}', raw)
        sources = {key: self.put(f'{name}/sources/{key}', raw) for key, raw in self.sources.items()}
        return self.put(f'{name}/index.json', {'schema': 'ouf.semantic-provider-r3-inputs.v1',
                                              'files': files, 'sources': sources})

    def candidate_index(self, rootfs, accepted):
        manifest = compose.ACCEPT.decode_manifest(C.read(accepted['path'], accepted['sha256']))
        self.assertEqual(manifest['roles']['southbound']['containerId'], self.new_cid)
        south, adapter = (manifest['roles'][role]['recipe'] for role in ('southbound', 'adapter'))
        projection = self.root / 'quota-projection.json'
        route = self.binding(M.CANDIDATE_ROUTES)
        options = {'routes': route, 'southbound_launch': south['launch'], 'southbound_policy': south['policy'],
                   'adapter_launch': adapter['launch'], 'openssl': self.chain.ssl}
        self.quota('projection', output=projection, migration_sha256=self.migration['sha256'],
                   **{key + suffix: v[field] for key, v in options.items() for suffix, field in (('', 'path'), ('_sha256', 'sha256'))})
        paths = {f'{role}/{part}': b for role, row in manifest['roles'].items() for part, b in row['recipe'].items()}
        paths |= {'acceptance': accepted, 'rootfs': rootfs, 'installationProfile': manifest['profile'],
                  'southbound/routesProjection': self.binding(projection)}
        for key, field in (('a2Manifest', 'manifest'), ('successors', 'successors'), ('semanticPeer', 'semanticPeer')):
            paths[key] = manifest['preparationA']['files'][field]
        peer = compose.document(self.files['identityProviderPeer'])
        peer['southbound']['containerId'] = self.new_cid
        paths['identityProviderPeer'] = self.put('new-idp-peer.json', peer)
        return self.r3_index('forward', paths)

    def issue_and_upgrade(self, delivery, index):
        previous = self.head()
        output = Path(index['path']).parent
        common = dict(**self.window_args, inputs=index['path'], inputs_sha256=index['sha256'], install_root=str(self.install),
                      issued_at=self.chain.now, lease_transition=False,
                      table_name=[f'{k}={v}' for k, v in self.settings['tableNames'].items()])
        args = SimpleNamespace(**common, plan=True, apply=False, supersede=True, plan_sha256=None,
                               authority_profile=self.authority['path'], authority_profile_sha256=self.authority['sha256'],
                               output_directory=str(output / 'issue'), private_key_path=[str(self.chain.key)])
        clock = lambda: self.chain.now
        result = issuer.execute(self.wrapper_arguments('issue', delivery, args), issuer.progress_initial(), clock=clock)
        self.assertEqual(result['payload']['supersedes'], previous['sha256'])
        args.plan, args.apply, args.plan_sha256 = False, True, result['planSha256']
        result = issuer.execute(self.wrapper_arguments('issue', delivery, args), issuer.progress_initial(), clock=clock)
        self.assertEqual(result['sequence'], previous['sequence'] + 1)
        args = SimpleNamespace(**common, plan=True, apply=False, plan_sha256=None, wrapper=str(self.wrapper),
            current_wrapper_sha256=self.binding(self.wrapper)['sha256'], lock=str(self.guard),
            output_directory=str(output / 'upgrade'), docker='/fixture/docker', docker_sha256='a' * 64,
            docker_socket='unix:///fixture/docker.sock', systemctl='/fixture/systemctl', systemctl_sha256='b' * 64)
        state, composed = upgrade.observe(self.wrapper_arguments('upgrade', delivery, args))
        proposal = I.digest_plan(state)
        args.plan, args.apply, args.plan_sha256 = False, True, proposal['planSha256']
        report = {}
        upgrade.apply(self.wrapper_arguments('upgrade', delivery, args), proposal, composed, report)
        self.assertEqual(report['status'], 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING')
        self.assertEqual(report['authorization']['sha256'], result['payloadSha256'])
        return report['versionAfter']

    def assert_retained_adapter(self, sequence):
        selected = self.head()['authorization']
        self.assertEqual(selected['sequence'], sequence)
        adapter = selected['roles']['adapter']
        self.assertEqual(adapter['containerId'], self.cids['adapter'])
        self.assertEqual(adapter['imageManifestDigest'], self.origin_adapter['syntheticImageId'])
        self.assertEqual(self.docker.inspect(self.cids['adapter'])['Image'], adapter['imageManifestDigest'])

    def test_quota_forward_and_d080_return_through_v42(self):
        self.assert_retained_adapter(M.V40_PREDECESSOR)
        self.origin_head = self.head()['authorization']
        self.stop()
        self.create_and_stage()
        rootfs = self.rootfs()
        accepted = self.accept(rootfs)
        delivery = self.wrapper_delivery()
        index = self.candidate_index(rootfs, accepted)
        sequence = self.issue_and_upgrade(delivery, index)
        self.assertEqual(sequence, M.V40_FORWARD)
        self.assert_retained_adapter(sequence)
        self.forward_head = self.head()['authorization']
        receipt = self.quota('activate', **self.r3_binding(sequence), adapter_cid=self.cids['adapter'],
                             southbound_cid=self.new_cid, migration_sha256=self.migration['sha256'],
                             acceptance_sha256=accepted['sha256'])
        self.assertEqual(receipt['status'], 'QUOTA_ACTIVATED')
        self.assertEqual(receipt['cids'], self.cids | {'southbound': self.new_cid})
        self.assertEqual(self.docker.inspect(self.new_cid)['State']['Status'], 'created')

        profile = self.put('profile-return.json', self.files['installationProfile'])
        Path(profile['path']).replace(self.old['profile']['path'])
        index = self.r3_index('return', {'acceptance': self.old_acceptance, 'rootfs': self.old_rootfs,
                                         'installationProfile': self.old['profile']})
        returned = self.issue_and_upgrade(delivery, index)
        self.assertEqual((self.prior_pins['r3_version'], returned), (M.V40_PREDECESSOR, M.V40_RETURN))
        self.assert_retained_adapter(returned)
        self.return_head = self.head()['authorization']
        self.assertEqual(self.return_head['acceptanceSha256'], self.origin_head['acceptanceSha256'])
        self.assertEqual(self.forward_head['lease'], self.origin_head['lease'])
        self.assertEqual(self.return_head['lease'], self.origin_head['lease'])
        self.assertIn(f'/versions/{returned}/'.encode(), self.wrapper.read_bytes())
        receipt = self.quota('verify-return', **self.r3_binding(returned), adapter_cid=self.cids['adapter'],
                             southbound_cid=self.cids['southbound'], migration_sha256=self.migration['sha256'],
                             acceptance_sha256=self.old_acceptance['sha256'])
        self.assertEqual(receipt['status'], 'QUOTA_PREDECESSOR_VERIFIED')
        self.assertEqual(receipt['predecessorRoutesSha256'], self.routes['sha256'])
        journal_sha = R.sha(self.files['coordinationJournal'])
        proof = R.decode(C.read(self.claim / f'verified-return-{journal_sha}.json'))
        self.assertEqual(proof['journalSha256'], journal_sha)


class RunbookPins(unittest.TestCase):
    def test_v38_pins_resolve_reviewed_git_blobs(self):
        pins = json.loads((ROOT / 'ops/vps/r3-runbook-pins-v37-v38.json').read_bytes())
        for op in ('issue', 'upgrade'):
            with self.subTest(op=op):
                pin = pins[f'{op}-38']
                path = f'ops/vps/r3-{op}-v38.sh'
                raw = subprocess.run(
                    ['git', 'cat-file', 'blob', f"{pin['artifactCommit']}:{path}"],
                    cwd=ROOT, env=os.environ | {'GIT_NO_REPLACE_OBJECTS': '1'},
                    capture_output=True, check=True, timeout=10,
                ).stdout
                self.assertEqual(R.sha(raw), pin['sha256'])
                self.assertEqual([line for line in raw.split(b'\n') if line.startswith(b'C=')],
                                 [f"C={pin['sourceCommit']}".encode()])


if __name__ == '__main__':
    unittest.main()
