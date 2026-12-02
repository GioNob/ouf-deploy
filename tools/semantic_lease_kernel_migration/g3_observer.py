"""Authenticate and observe the stopped R3 installation selected for g3 reconciliation."""
import argparse
import os
from pathlib import Path
import re
import sys
import time

from tools.semantic_authority_mandates import mandates
from tools.semantic_provider_operation import authorization, supersede_gate
from tools.semantic_provider_r3 import lease_kernel_g3, operate

from . import boot_dispatcher as boot, g3_journal as journal, g3_observer_locks as locks

FIELDS = {'pointer', 'guardLock', 'installRoot', 'wrapper', 'anchorBinding', 'mandateRoot',
          'opensslBinding', 'installationRef', 'entityRef', 'issuerRef', 'docker', 'dockerSocket',
          'systemctl', 'supervisorUnit'}
SCOPE = 'G3_OBSERVER_SCOPE_UNPROVEN'
COHORT = 'G3_COHORT'
EPOCH = 'G3_OBSERVER_EPOCH_UNPROVEN'
SUPERVISOR = 'G3_OBSERVER_SUPERVISOR_UNPROVEN'


def bound(binding):
    return boot.document(boot.private(binding['path'], binding['sha256']))


def authenticate(config, chain, requested):
    head = authorization.head(mandates, config['anchorBinding'], config['mandateRoot'],
                              config['opensslBinding'], chain, config['installationRef'],
                              config['entityRef'], config['issuerRef'], time.time)
    boot.need(head['decision'] == 'OPERATE', 'OPERATION_NOT_OPERATE')
    boot.need(head['sha256'] == requested, 'G3_OBSERVER_HEAD_CHANGED')
    return head


def cohort_cgroups(owner, roles):
    hierarchy = Path('/sys/fs/cgroup')
    mountinfo = Path('/proc/self/mountinfo')
    before = mountinfo.read_bytes()
    mounts = {}
    for line in before.splitlines():
        left, right = line.split(b' - ', 1)
        root, target = left.split()[3:5]
        # mountinfo escapes whitespace and backslashes as octal sequences.
        target = re.sub(rb'\\(011|012|040|134)', lambda match: bytes([int(match[1], 8)]), target)
        mounts.setdefault(Path(os.fsdecode(target)), []).append((root, right.split()[0]))
    boot.need(mounts.get(hierarchy) == [(b'/', b'cgroup2')]
              and os.path.samefile('/proc/self/ns/cgroup', '/proc/1/ns/cgroup'), COHORT)
    paths = owner['cohortCgroups']
    boot.need(paths.keys() == roles.keys(), COHORT)
    for role, cid in roles.items():
        leaf = boot.safe(paths[role])
        boot.need(leaf.is_relative_to(hierarchy) and leaf.name in (cid, f'docker-{cid}.scope')
                  and not any(target != hierarchy and target.is_relative_to(hierarchy)
                              and (leaf.is_relative_to(target) or target.is_relative_to(leaf))
                              for target in mounts), COHORT)
        # A missing leaf (or per-driver parent) is valid after reboot. A link
        # or any other non-directory at an existing component is ambiguous.
        path = hierarchy
        for component in leaf.relative_to(hierarchy).parts:
            path /= component
            boot.need(not path.is_symlink() and (path.is_dir() or not os.path.lexists(path)), COHORT)
    journal.cohort_empty(owner, boot)
    boot.need(mountinfo.read_bytes() == before, COHORT)


def docker_stopped(config, roles):
    socket = config['dockerSocket']
    boot.need(type(socket) is str and socket.startswith('unix://'), COHORT)
    boot.safe(socket.removeprefix('unix://'))
    cids = [roles[role] for role in sorted(roles)]
    template = ('{"Id":{{json .Id}},"State":{{json .State}},"RestartCount":{{json .RestartCount}},'
                '"RestartPolicy":{{json .HostConfig.RestartPolicy.Name}}}')
    binary = config['docker']
    boot.ancestors(binary['path'])
    raw = operate.command(binary['path'], binary['sha256'],
                          ['--host', socket, 'inspect', '--type', 'container', '--format', template, *cids], 10)
    rows = [boot.document(line) for line in raw.splitlines()]
    boot.need([row['Id'] for row in rows] == cids, COHORT)
    for row in rows:
        state = row['State']
        boot.need(state['Status'] in ('created', 'exited') and type(state['Pid']) is int and state['Pid'] == 0
                  and all(state[key] is False for key in ('Running', 'Paused', 'Restarting', 'Dead'))
                  and row['RestartPolicy'] == 'no' and type(row['RestartCount']) is int
                  and row['RestartCount'] >= 0, COHORT)
    return [(row['Id'], row['State'], row['RestartCount']) for row in rows]


def terminal_epochs(cfg, runtime, epochs, bindings, roles, boot_id):
    observed = {}
    for role, cid in roles.items():
        base = Path(cfg['registryRoot']) / cid
        runtime.private_directory(base)
        current = epochs.current(cfg['registryRoot'], cid)
        boot.need(current is not None, EPOCH)
        history = runtime.epoch_inventory(base, epochs, current)
        boot.need(history and max(history, key=lambda row: row['epoch']) == current, EPOCH)
        for row in history:
            payload = bindings[row['authorizationSha256']]
            boot.need(row['state'] in epochs.TERMINAL and payload['decision'] == 'OPERATE'
                      and payload['runtimeConfigurationSha256'] == row['configurationHash']
                      and payload['roles'][role]['containerId'] == cid, EPOCH)
            process = row['generation']
            if process is not None and row['bootId'] == boot_id:
                boot.need(epochs.start_ticks(process['pid']) != process['startTicks'], EPOCH)
        observed[role] = current['epoch']
    return observed


def supervisor_process(config, cfg, epochs):
    unit = config['supervisorUnit']
    boot.need(type(unit) is str and re.fullmatch(r'[A-Za-z0-9_.@-]+\.service', unit)
              and not unit.startswith('-'), SUPERVISOR)
    expected = {'Id': unit, 'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running',
                'NeedDaemonReload': 'no'}
    keys = (*expected, 'MainPID', 'InvocationID', 'ExecMainStartTimestampMonotonic')
    raw = boot.command(config['systemctl'], ['show', '--all', *(f'--property={key}' for key in keys), '--', unit])
    pairs = [line.split('=', 1) for line in raw.decode('ascii').splitlines()]
    values = dict(pairs)
    boot.need(len(pairs) == len(keys) and values.keys() == set(keys)
              and all(values[k] == v for k, v in expected.items())
              and re.fullmatch(r'[0-9a-f]{32}', values['InvocationID'])
              and int(values['InvocationID'], 16) != 0
              and re.fullmatch(r'[1-9][0-9]{0,18}', values['ExecMainStartTimestampMonotonic'])
              and re.fullmatch(r'[1-9][0-9]{0,6}', values['MainPID']), SUPERVISOR)
    pid = int(values['MainPID'])
    ticks = epochs.start_ticks(pid)
    boot.need(pid > 1 and type(ticks) is int and ticks > 0, SUPERVISOR)
    q = cfg['leaseQuiesce']
    args = [cfg['pythonPath'], '-I', '-B', q['entrypoint']['path'], '--configuration',
            q['configuration']['path'], '--configuration-sha256', q['configuration']['sha256']]
    proc = Path('/proc') / str(pid)
    boot.need((proc / 'cmdline').read_bytes() == b'\0'.join(map(os.fsencode, args)) + b'\0'
              and os.path.samefile(proc / 'exe', cfg['pythonPath']), SUPERVISOR)
    return pid, ticks, values['InvocationID'], int(values['ExecMainStartTimestampMonotonic'])


def waiting(sup, sequence, observed, started_us):
    path = boot.safe(sup['statusPath'])
    before = path.lstat()
    status = boot.document(boot.private(path))
    after = path.lstat()
    now_ns = time.time_ns()
    age_ns = time.monotonic_ns() - started_us * 1000
    now = now_ns // 10**9
    updated = status['updatedAt']
    heartbeat = sup['limits']['heartbeatSeconds']
    boot.need(status['schema'] == 'ouf.semantic-provider-lease-supervisor-status.v1'
              and status['state'] == 'WAITING' and status['reason'] in ('EPOCH_NOT_LIVE', 'G3_JOURNAL_DENIED')
              and type(status['authorizationSequence']) is int and status['authorizationSequence'] == sequence
              and status['epochs'].keys() == observed.keys()
              and all(value is None or type(value) is int and value == observed[role]
                      for role, value in status['epochs'].items())
              and type(heartbeat) is int and heartbeat > 0
              and os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns
              and before.st_ctime_ns == after.st_ctime_ns
              and age_ns >= 0 and now_ns - age_ns <= after.st_mtime_ns <= now_ns
              and type(updated) is int and (now_ns - age_ns) // 10**9 <= updated <= now
              and now - updated <= 2 * heartbeat, SUPERVISOR)


def observe(config, requested, inherited=None):
    boot.need(config.keys() == FIELDS and re.fullmatch(r'[0-9a-f]{64}', requested)
              and type(config['guardLock']) is str, SCOPE)
    guard = boot.safe(config['guardLock'])
    path = config['pointer']
    selection = boot.sealed_receipt(path)
    ref = selection[1]['bootProfile']
    profile = bound(ref)
    owner_ref = {'path': profile['coordinatedConfiguration'], 'sha256': profile['coordinatedConfigurationHash']}
    owner = bound(owner_ref)
    with locks.held(locks.layout(owner, guard), inherited):
        boot.need(boot.sealed_receipt(path) == selection, 'BOOT_POINTER_CHANGED')
        journal.require_open(path, boot)
        root = boot.safe(config['installRoot'])
        chain = root / 'authorization'
        boot.need(owner['authorizationDirectory'] == str(chain), SCOPE)
        head = authenticate(config, chain, requested)
        payload = head['authorization']
        roles = {role: row['containerId'] for role, row in payload['roles'].items()}
        registry = root / 'registry'
        boot.need(set(owner['operationLockFiles']) == {str(registry / cid / 'operation.lock')
                                                     for cid in roles.values()}, SCOPE)
        cfg, runtime, epochs = supersede_gate.installed(root, head, config['wrapper'])
        runtime.verify_files(cfg)
        q = cfg['leaseQuiesce']
        sup = bound(q['configuration'])
        coordinator = sup['coordinator']
        lease = payload['lease']
        boot.need(all(cfg['operation'][k] == config[k] == sup[k] for k in
                      ('anchorBinding', 'mandateRoot', 'installationRef', 'entityRef', 'issuerRef'))
                  and cfg['opensslBinding'] == config['opensslBinding'] == sup['opensslBinding']
                  and sup['registryRoot'] == str(registry) and sup['authorizationRoot'] == str(chain)
                  and coordinator['bootPointer'] == path and coordinator['ownerConfiguration'] == owner_ref
                  and coordinator['dnsProfile']['sha256'] == lease['dnsProfileSha256'], SCOPE)
        state = lease_kernel_g3.Runtime(selection[1], coordinator, boot)
        policy = state.authenticate(head)
        boot.need(state.journal['state'] in ('BLOCKED', 'QUIESCED'), 'G3_JOURNAL_DENIED')
        process = supervisor_process(config, cfg, epochs)
        docker = docker_stopped(config, roles)
        cohort_cgroups(state.owner, roles)
        bindings = supersede_gate.chain_bindings(chain, head)
        current = terminal_epochs(cfg, runtime, epochs, bindings, roles, state.boot_id)
        boot.need(authenticate(config, chain, requested) == head, 'G3_OBSERVER_HEAD_CHANGED')
        boot.need(docker_stopped(config, roles) == docker, COHORT)
        cohort_cgroups(state.owner, roles)
        boot.need(boot.sealed_receipt(path) == selection and journal.current_boot_id() == state.boot_id
                  and boot.private(state.owner['journalFile']) == state.raw, SCOPE)
        waiting(sup, head['sequence'], current, process[3])
        boot.need(supervisor_process(config, cfg, epochs) == process, SUPERVISOR)
        policy.pop('nftProfile')
        return {**policy, 'decision': head['decision'], 'projection': lease['projection'],
                'cohortStopped': True, 'epochsTerminal': True, 'supervisor': 'WAITING'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configuration', required=True)
    parser.add_argument('--configuration-sha256', required=True)
    parser.add_argument('action', choices=['observe'])
    parser.add_argument('head')
    args = parser.parse_args(argv)
    try:
        config = boot.document(boot.private(args.configuration, args.configuration_sha256))
        result = observe(config, args.head, os.environ.get(locks.HANDOFF))
    except Exception as error:
        codes = {SCOPE, COHORT, EPOCH, SUPERVISOR, locks.DENIED, 'OPERATION_NOT_OPERATE',
                 'G3_OBSERVER_HEAD_CHANGED', 'BOOT_POINTER_CHANGED', 'G3_JOURNAL_DENIED',
                 'OPERATION_SIGNATURE_INVALID', 'OPERATION_KEY_REVOKED'}
        code = str(error)
        print('HELD', code if code in codes else 'G3_OBSERVER_EVIDENCE_UNPROVEN', file=sys.stderr)
        return 1
    print(boot.canonical(result).decode('ascii'))
    return 0
