"""Disposable signed R3 inputs for the live observer on the VM."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
from stat import S_ISREG
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from unittest.mock import patch

from observe import G3_STATUS, ROOT, ROLES, SUPERVISOR, boot_id, command, load, snapshot
import plan_trace
from signing import generate_key
from tools.semantic_authority_mandates import mandates
from tools.semantic_lease_kernel_migration import boot_dispatcher as api, g3_contract as g, g3_reconcile
from tools.semantic_lease_kernel_migration import g3_observer_locks as locks
from tools.semantic_lease_kernel_migration.site_composer import capture_bounded, observer_script, verified_executable
from tools.semantic_provider_operation import authorization as a
from tools.semantic_provider_r3 import install_common as i

INSTALL = ROOT / 'live-r3'
CHAIN = INSTALL / 'authorization'
REGISTRY = INSTALL / 'registry'
CONFIG = ROOT / 'live-observer.json'
LAUNCHER = ROOT / 'live-observer'
SUP_CONFIG = INSTALL / 'supervisor.json'
SOURCE = ROOT / 'source'
SCOPE = {'installationRef': 'vm-installation', 'entityRef': 'vm-entity', 'issuerRef': 'vm-issuer'}
KEY_REF = 'vm-ephemeral-key'


def put(path, doc):
    api.write_once(path, api.canonical(doc))
    return bind(path)


def bind(path):
    return {'path': str(path), 'sha256': api.sha(path.read_bytes())}


def binary(name):
    return bind(Path(shutil.which(name)).resolve(strict=True))


def stage(owner, cids):
    for path in (INSTALL, CHAIN, REGISTRY, INSTALL / 'ledger', INSTALL / 'runtime', ROOT / 'revocation'):
        path.mkdir(mode=0o700)
    for cid in cids.values():
        slot = REGISTRY / cid
        slot.mkdir(mode=0o700)
        api.write_once(slot / 'operation.lock', b'')
        (slot / 'epochs').mkdir(mode=0o700)
    ssl = {**binary('openssl'), 'version': command('openssl', 'version').split()[1]}
    anchor = INSTALL / 'anchor.json'
    guard = ROOT / 'reconcile-guard.lock'
    api.write_once(guard, b'')
    config = {'pointer': str(ROOT / 'pointer'), 'guardLock': str(guard), 'installRoot': str(INSTALL),
              'wrapper': str(ROOT / 'live-wrapper'), 'opensslBinding': ssl, **SCOPE,
              'mandateRoot': str(INSTALL / 'ledger'), 'docker': binary('docker'),
              'dockerSocket': 'unix:///var/run/docker.sock', 'systemctl': binary('systemctl'),
              'supervisorUnit': SUPERVISOR}
    return config, anchor, {**owner, 'authorizationDirectory': str(CHAIN),
                            'operationLockFiles': [str(REGISTRY / cid / 'operation.lock') for cid in cids.values()]}


def observer_args(config):
    return ['-I', '-B', str(SOURCE / 'scripts/observe-semantic-lease-kernel-g3.py'),
            '--configuration', config['path'], '--configuration-sha256', config['sha256']]


def pinned_observer_args(config):
    entry = ('import sys; sys.path[:0] = sys.argv[1:3]; '
             'from live_observer import observe_with_pinned_openssl; '
             'raise SystemExit(observe_with_pinned_openssl(*sys.argv[3:]))')
    return ['-I', '-B', '-c', entry, str(ROOT), str(SOURCE), config['path'], config['sha256']]


def observe_with_pinned_openssl(config_path, config_digest, *args):
    from tools.semantic_lease_kernel_migration import g3_observer

    config = api.document(api.private(config_path, config_digest))
    # Keep the real verifier and its budget checks. The legacy version probe
    # needs a procfd exec so the trace can identify the writer of its spool.
    with verified_executable(config['opensslBinding'], limit=64_000_000, snapshot=False) as (binary, _):
        class FixtureAuthenticator(mandates.MandateAuthenticator):
            def executable(self):
                super().executable()
                return f'/proc/{os.getpid()}/fd/{binary.fileno()}'

        with patch.object(mandates, 'MandateAuthenticator', FixtureAuthenticator):
            return g3_observer.main(['--configuration', config_path, '--configuration-sha256', config_digest, *args])


def sign(config, key, payload, destination, *, key_ref=KEY_REF):
    sequence = payload['sequence']
    raw = a.canonical(payload)
    header = {'schema': a.SIGNATURE_SCHEMA, 'algorithm': 'Ed25519', 'role': a.ROLE, 'keyRef': key_ref,
              **{name: payload[name] for name in SCOPE}, 'payloadHash': api.sha(raw)}
    frame = key.with_name(f'frame-{sequence}')
    api.write_once(frame, a.signing_bytes(raw, header))
    signature = api.command(config['opensslBinding'], ['pkeyutl', '-sign', '-rawin', '-inkey', str(key),
                                                        '-in', str(frame)])
    api.write_once(destination / f'{sequence}.json', raw)
    put(destination / f'{sequence}.signature.json', {**header, 'signature': signature.hex()})
    return header['payloadHash']


def install_runtime(config, install, wrapper_path, cids, placeholder, supervisor, entry,
                    *, code_root=None, bundle_parents=None):
    code_root = install if code_root is None else code_root
    bundle_parents = dict.fromkeys(cids, str(install)) if bundle_parents is None else bundle_parents
    refs = ('semantic_provider_operation/authorization.py', 'semantic_provider_operation/epochs.py',
            'semantic_authority_mandates/mandates.py', i.C.RUNTIME.removeprefix('tools/'))
    installed = []
    for ref in refs:
        relative = Path('tools') / ref
        path = code_root / 'source' / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        api.write_once(path, (SOURCE / relative).read_bytes())
        installed.append(bind(path))
    auth, epochs, mandates_module, runtime = installed
    python, runc = binary('python3'), binary('runc')
    chain = install / 'authorization'
    operation = {k: config[k] for k in (*SCOPE, 'mandateRoot', 'anchorBinding')}
    runtime_config = put(code_root / 'runtime-configuration.json', {
        'schema': 'ouf.semantic-docker-runtime-adapter.v5.2', 'sourceHash': runtime['sha256'],
        'pythonPath': python['path'], 'pythonSha256': python['sha256'],
        'runtimePath': runc['path'], 'runtimeSha256': runc['sha256'],
        'registryRoot': str(install / 'registry'), 'runtimeStateRoot': str(install / 'runtime'),
        'opensslBinding': config['opensslBinding'], 'limits': {'maxEpochsPerHour': 6},
        'authorizationModule': auth, 'epochsModule': epochs,
        'operation': {**operation, 'authorizationRoot': str(chain), 'mandatesModule': mandates_module},
        'candidates': {cid: {'role': role, 'bundleParents': [bundle_parents[role]]} for role, cid in cids.items()},
        'admissionConfigurations': dict.fromkeys(cids.values(), placeholder),
        'admissionPath': placeholder['path'], 'admissionSha256': placeholder['sha256'],
        'driverPath': placeholder['path'], 'driverSha256': placeholder['sha256'],
        'leaseQuiesce': {'entrypoint': entry, 'configuration': supervisor}})
    api.write_once(wrapper_path, i.wrapper_bytes(python['path'], code_root))
    wrapper_path.chmod(0o755)
    return runtime_config


def publish(config, anchor, owner, footprint, cids):
    # The observer launcher must be pinned in the owner before the head signs it.
    # Its trust anchor is built from a VM-only key before the launcher is installed.
    python = binary('python3')
    with TemporaryDirectory(dir=ROOT) as temp:
        key, public = generate_key(Path(temp), config['opensslBinding'])
        now = int(time.time())
        placeholder = put(INSTALL / 'fixture.json', {'fixture': True})
        config['anchorBinding'] = put(anchor, {'schema': mandates.B1B2_ANCHOR_SCHEMA,
            'installationRef': SCOPE['installationRef'], 'entityRef': SCOPE['entityRef'],
            'basePolicy': placeholder, 'authorityProfile': placeholder,
            'keys': [{'keyRef': KEY_REF, 'issuerRef': SCOPE['issuerRef'], 'roles': [a.ROLE],
                      'publicKey': public.hex(), 'state': 'ACTIVE',
                      'notBefore': now - 60, 'expiresAt': now + 3600}]})
        config_ref = put(CONFIG, config)
        api.write_once(LAUNCHER, observer_script(python, pinned_observer_args(config_ref)))
        LAUNCHER.chmod(0o755)
        owner.update(reconcileObserver=bind(LAUNCHER))
        owner_ref = put(ROOT / 'owner', owner)
        entry = bind(ROOT / 'scenario.py')
        scope = {k: config[k] for k in (*SCOPE, 'mandateRoot', 'anchorBinding')}
        operation = {**scope, 'authorizationRoot': str(CHAIN)}
        sup = put(SUP_CONFIG, {**operation, 'opensslBinding': config['opensslBinding'],
            'registryRoot': str(REGISTRY), 'statusPath': str(G3_STATUS), 'limits': {'heartbeatSeconds': 1},
            'coordinator': {'ownerConfiguration': owner_ref, 'bootPointer': config['pointer'],
                            'commonLockPath': owner['commonLockFile'], 'journalPath': owner['journalFile'],
                            'dnsProfile': placeholder}})
        runtime_config = install_runtime(config, INSTALL, Path(config['wrapper']), cids, placeholder, sup, entry)
        role_bindings = {role: {**dict.fromkeys(('framePolicySha256', 'admissionConfigurationSha256',
                         'rootfsSealSha256', 'transportSha256'), placeholder['sha256']), 'containerId': cid,
                         'tableName': 'vm_' + role, 'imageManifestDigest': 'sha256:' + placeholder['sha256']}
                         for role, cid in cids.items()}
        lease = {'ownerConfigurationSha256': owner_ref['sha256'], 'dnsProfileSha256': placeholder['sha256'],
                 'leaseStructureHash': footprint, 'generation': 3, 'projection': g.PROJECTION, 'footprint': footprint}
        payload = {'schema': a.SCHEMA, **SCOPE, 'sequence': 1, 'issuedAt': now, 'decision': 'OPERATE',
                   'supersedes': None, 'runtimeConfigurationSha256': runtime_config['sha256'],
                   'acceptanceSha256': placeholder['sha256'], 'roles': role_bindings, 'lease': lease}
        head = sign(config, key, payload, CHAIN)
        sign(config, key, {**payload, 'sequence': 2, 'decision': 'STOP', 'supersedes': head}, ROOT / 'revocation')
    return head, owner_ref['sha256']


def head():
    config = load(CONFIG)
    return a.head(mandates, config['anchorBinding'], config['mandateRoot'], config['opensslBinding'],
                  CHAIN, *SCOPE.values(), time.time)


def active_generations(cohort):
    from tools.semantic_runtime_v52 import semantic_provider_docker_runtime_v52 as adapter

    _, epochs = adapter.operation_modules(load(INSTALL / 'runtime-configuration.json'))
    return {role: {'pid': row['pid'], 'startTicks': epochs.start_ticks(row['pid'])} for role, row in cohort.items()}


def terminal_records(active):
    # The fixture runtime uses the real runc lifecycle. Record the PID generation
    # sampled on start and publish the terminal journal only after Docker stopped.
    current = load(CHAIN / '1.json')
    digest = bind(CHAIN / '1.json')['sha256']
    after = snapshot()
    for role, row in after['cohort'].items():
        api.need(not row['running'] and row['pid'] == 0 and row['status'] == 'exited', 'VM_OBSERVER_DOCKER_STOP')
        slot = REGISTRY / row['id']
        epoch = slot / 'epochs/1'
        epoch.mkdir(mode=0o700)
        raw = put(epoch / 'adapter.json', {'schema': 'ouf.semantic-docker-runtime-journal.v2',
            'containerId': row['id'], 'epoch': 1, 'bootId': boot_id(), 'authorizationSha256': digest,
            'configurationHash': current['runtimeConfigurationSha256'], 'state': 'DELETED', 'runtimeRoot': None,
            'bundleHash': None, 'driverHash': None, 'generation': active[role],
            'openedAt': int(time.time()), 'failure': None})
        put(slot / 'current', {'epoch': 1, 'journalSha256': raw['sha256']})


def sealed_launcher_identity(fd, expected_sha256):
    import fcntl

    info = os.fstat(fd)
    error = 'VM_PLAN_LAUNCHER_UNPROVEN'
    api.need(S_ISREG(info.st_mode) and 0 < info.st_size <= locks.MAX_LAUNCHER_BYTES, error)
    seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    api.need(seals & plan_trace.REQUIRED_SEALS == plan_trace.REQUIRED_SEALS, error)
    raw = os.pread(fd, info.st_size + 1, 0)
    api.need(len(raw) == info.st_size and api.sha(raw) == expected_sha256, error)
    return os.getpid(), fd, info.st_dev, info.st_ino


def plan_with_pinned_nft(path, digest, launcher_sha256):
    # Keep the real table reads and both legacy checks, with stdout collected
    # through a bounded pipe so the traced plan does not need a disk spool.
    ref = {'path': path, 'sha256': digest}
    original = api.command
    launch = locks.launch
    launcher = None

    def command(binding, argv, raw=None):
        if binding != ref or raw is not None or argv[:2] != ['-j', 'list']:
            return original(binding, argv, raw)
        checked = api.executable(path, digest)
        try:
            with verified_executable(ref, snapshot=False) as (binary, _):
                return capture_bounded([checked, *argv], binary.fileno(), (),
                                       {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
                                       timeout=30, limit=8_388_608, reason='BOUNDED_COMMAND_FAILED')
        finally:
            api.executable(path, digest)

    def trace_launch(binary, launcher_fd, head, fds, *, python_fd=None):
        nonlocal launcher
        api.need(launcher is None, 'VM_PLAN_LAUNCHER_UNPROVEN')
        launcher = sealed_launcher_identity(launcher_fd, launcher_sha256)
        if python_fd is not None:
            os.fstat(python_fd)
        return launch(binary, launcher_fd, head, fds, python_fd=python_fd)

    output = StringIO()
    with patch.object(api, 'command', command), patch.object(locks, 'launch', trace_launch), redirect_stdout(output):
        status = g3_reconcile.main()
    if status:
        sys.stderr.write(output.getvalue())
        return status
    api.need(launcher is not None, 'VM_PLAN_LAUNCHER_UNPROVEN')
    receipt = api.document(output.getvalue().strip().encode('ascii'))
    print(api.canonical({'receipt': receipt, 'launcher': launcher}).decode('ascii'))
    return 0


def traced_plan(owner, pointer, guard, cids):
    config = load(CONFIG)
    readers = {config[k]['path'] for k in ('opensslBinding', 'docker', 'systemctl')}
    launcher_sha256 = owner['reconcileObserver']['sha256']
    cli = ('import sys; sys.path[:0] = sys.argv[1:3]; bindings = sys.argv[3:6]; del sys.argv[1:6]; '
           'from live_observer import plan_with_pinned_nft; raise SystemExit(plan_with_pinned_nft(*bindings))')
    with TemporaryDirectory(dir=ROOT) as temp, plan_trace.pinned_reader_identities(readers) as approved:
        trace = Path(temp) / 'plan.trace'
        raw = subprocess.check_output([*plan_trace.STRACE_FOLLOW, '-yy', '-Y', '-s', '256', '-o', str(trace),
                                       '-e', f'trace={plan_trace.TRACE}', '-e', 'abbrev=!fstat,newfstatat',
                                       '--', sys.executable, '-I', '-B',
                                       '-c', cli, str(ROOT), str(SOURCE), owner['nftPath'], owner['nftSha256'],
                                       launcher_sha256,
                                       '--pointer', str(pointer), '--guard-lock',
                                       str(guard), 'plan'], timeout=120, start_new_session=True,
                                      stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
        observed = api.document(raw)
        launcher = (*observed['launcher'], launcher_sha256)
        with trace.open(encoding='ascii') as lines:
            effects = plan_trace.effects(lines, config['dockerSocket'].removeprefix('unix://'), cids, approved, launcher)
    return observed['receipt'], effects


def exercise(boot):
    expected = {'head': boot['authority'], 'owner': boot['journal']['owner'], 'generation': 3, 'decision': 'OPERATE',
                'projection': g.PROJECTION, 'footprint': load(ROOT / 'boot')['expectedFootprint'],
                'bootId': boot['bootId'], 'cohortStopped': True, 'epochsTerminal': True, 'supervisor': 'WAITING'}
    owner = load(ROOT / 'owner')
    pointer = ROOT / 'pointer'
    guard = Path(load(CONFIG)['guardLock'])
    before = snapshot()
    cmd = [sys.executable, *observer_args(bind(CONFIG)), 'observe', expected['head']]
    with api.lock(guard):
        contended = subprocess.run(cmd, capture_output=True, timeout=90)
    guard_required = (contended.returncode == 1 and contended.stdout == b''
                      and contended.stderr == b'HELD G3_OBSERVER_EVIDENCE_UNPROVEN\n')
    live = api.document(subprocess.check_output(cmd, timeout=90))
    planned, effects = traced_plan(owner, pointer, guard, [row['id'] for row in before['cohort'].values()])
    plan_state_unchanged = snapshot() == before
    plan_read_only = plan_trace.read_only(plan_state_unchanged, effects)
    receipt = g3_reconcile.apply(pointer, planned['planSha256'], guard_lock=guard)
    reconciled = snapshot()
    with locks.held(locks.layout(owner, guard)):
        for suffix in ('json', 'signature.json'):
            name = '2.' + suffix
            api.write_once(CHAIN / name, api.private(ROOT / 'revocation' / name))
        successor = bind(CHAIN / '2.json')['sha256']
        api.cas(ROOT / 'head-current', expected['head'].encode('ascii'), successor.encode('ascii'))
    revoked = subprocess.run(cmd, capture_output=True, timeout=90)
    after = snapshot()
    no_effect = after == {**reconciled, 'authority': successor}
    ok = (expected == live == planned['plan']['observation'] and plan_read_only and guard_required
          and reconciled['journal']['state'] == 'QUIESCED' and reconciled['digests']['seal'] == receipt['sealSha256']
          and revoked.returncode == 1 and revoked.stdout == b'' and revoked.stderr == b'HELD OPERATION_NOT_OPERATE\n'
          and no_effect)
    return ok, after, {'expected': expected, 'live': live, 'reconcilePlan': planned, 'reconciled': receipt,
                       'planReadOnly': plan_read_only, 'planStateUnchanged': plan_state_unchanged,
                       'planEffects': effects, 'distinctGuardRequired': guard_required,
                       'successor': successor, 'revocationDenied':
                       revoked.stderr.decode('ascii').strip(), 'revocationUnchanged': no_effect}
