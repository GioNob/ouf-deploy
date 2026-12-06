"""Semantic-only successors on the exact D-115 pair in the disposable guest."""

import re
import sys
import time

from adapter_switch import (C, CHAIN, INSTALL, ROLES, ROOT, SOCKET, WORK, WRAPPER, api, binary,
                            bind, close, docker, inspect, load, renew, start_selected,
                            stopped, verified_head, wait_supervisor, write)
from tools.semantic_provider_r3 import semantic_identity_v25 as S


CASE = 'adapter-switch-semantic-t2'
GATE = "trap 'echo Started; exec /busybox sleep 3600' USR1; echo GateWaiting; while :; do /busybox sleep 1 & wait $!; done"


def semantic_create(profile, image):
    return docker('create', '--pull', 'never', '--name', profile['containerName'],
                  '--network', profile['network'], '--ip', profile['ipv4'],
                  image, '/busybox', 'sh', '-c', GATE)


def wait_log(cid, label, count):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if docker('logs', cid).splitlines().count(label) == count:
            return
        time.sleep(0.1)
    raise RuntimeError(f'VM_T2_SEMANTIC_LOG_TIMEOUT_{label}')


def open_gate(cid, count):
    api.need(docker('logs', cid).splitlines().count('Started') == count - 1, 'VM_T2_GATE_OPENED_EARLY')
    frame = inspect(cid)
    pid = frame['State']['Pid']
    ticks = S.semantic_process(pid)
    docker('kill', '--signal', 'USR1', cid)
    wait_log(cid, 'Started', count)
    api.need(inspect(cid)['State']['Pid'] == pid and S.semantic_process(pid) == ticks,
             'VM_T2_SEMANTIC_GENERATION_CHANGED')
    return ticks


def baseline(data, image, networks):
    profile = data['semanticProfile']
    bridge = profile['bridge']
    keys = {'network': f'vm-{bridge}', 'networkId': networks[bridge]}
    profile.update(keys)
    data['identityProviderPeer']['southbound'].update(keys)
    data['identityProviderPeer']['peer'].update(keys)
    cid = semantic_create(profile, image)
    docker('start', cid)
    wait_log(cid, 'GateWaiting', 1)
    frame = inspect(cid)
    profile.update(image=frame['Image'], configurationSha256=S.semantic_configuration(frame))
    open_gate(cid, 1)
    return cid


def archive(cid, name):
    docker('stop', '--time', '1', cid)
    api.need(stopped(inspect(cid)), 'VM_T2_SEMANTIC_NOT_STOPPED')
    docker('rename', cid, name)


def registry():
    root = INSTALL / 'registry'
    return {str(path.relative_to(root)): bind(path)['sha256'] for path in sorted(root.rglob('*')) if path.is_file()}


def bookset(site, sequence, home, guard):
    from runbooks import Books

    home.mkdir(mode=0o700)
    cfg = {'runbooks': {}, 'semanticT2Base': {'books': site}}
    for op in ('issue', 'upgrade'):
        path = ROOT / 'semantic-t2-books' / f'r3-{op}-v{sequence}.sh'
        pin, = re.findall(rb'^C=([0-9a-f]{40})$', path.read_bytes(), re.M)
        cfg['runbooks'][f'{op}-{sequence}'] = {**bind(path), 'sourceCommit': pin.decode('ascii')}
    return Books(cfg, home, guard=guard)


def denied(book, plan, reason):
    from mandate import Held

    try:
        book.call('issue', plan['payload']['sequence'], plan['planSha256'])
    except Held as error:
        api.need(str(error) == reason, f'VM_T2_WRONG_DENIAL_{error}')
    else:
        raise RuntimeError('VM_T2_DENIAL_NOT_OBSERVED')


def exercise(data, native, authority, original_cid, image, head, live, details, check):
    sys.path.insert(0, str(ROOT / 'semantic-t2-executor'))
    original_registry = set((INSTALL / 'registry').iterdir())
    profile = data['semanticProfile']
    details['stop40'] = close(data, 40, live)
    site = write(WORK / 'semantic-t2-site.json', {
        'schema': 'ouf.semantic-provider-r3-t2-book-site.v1',
        'baseInputs': bind(WORK / 'forward/inputs/inputs.json'),
        'baseAuthorization': bind(CHAIN / '40.json'), 'originalCid': original_cid,
        'authorityProfile': authority, 'wrapper': str(WRAPPER),
        'docker': {**native['docker'], 'socket': SOCKET}, 'systemctl': native['systemctl']})
    bindings = {'site': site, 'python': binary('python3'), 'delivery': str(ROOT / 'semantic-t2-delivery')}
    archive(original_cid, profile['containerName'] + '-retained')
    cid = semantic_create(profile, image)
    docker('start', cid)
    wait_log(cid, 'GateWaiting', 1)
    previous = head
    for sequence in (41, 42):
        before, wrapper = registry(), bind(WRAPPER)
        if sequence == 41:
            contender = bookset(bindings, sequence, WORK / 't2-contender', lambda: 60)
            plan = contender.call('issue', sequence)
            with api.lock(data['coordinator']['commonLockFile']):
                denied(contender, plan, 'RUNBOOK_HELD')
            receipts = [load(p) for p in contender.home.glob('book-*')]
            refusal, = (row['result'] for row in receipts if row['mode'] == 'apply')
            api.need(refusal['status'] == 'HELD' and refusal['reason'] == 'R3_SEMANTIC_T2_COMMON_LOCK_BUSY'
                     and refusal['signaturesIssued'] == refusal['privateKeysRead'] == 0
                     and not (CHAIN / '41.json').exists() and registry() == before and bind(WRAPPER) == wrapper,
                     'VM_T2_CONTENTION_EFFECT')
            details['contention'] = refusal
            check('SEM2-COMMON-LOCK')
        deadline = time.monotonic() + 180
        book = bookset(bindings, sequence, WORK / f't2-reviewed-{sequence}',
                       lambda: max(0, deadline - time.monotonic()))
        if sequence == 42:
            expired = bookset(bindings, sequence, WORK / 't2-expired', lambda: 0)
            stale = expired.call('issue', sequence)
            denied(expired, stale, 'R3_WINDOW_CLOSED')
            api.need(not (CHAIN / '42.json').exists() and registry() == before and bind(WRAPPER) == wrapper,
                     'VM_T2_EXPIRY_EFFECT')
            details['expiredPlanSha256'] = stale['planSha256']
            check('SEM2-EXPIRY')
        issue = book.call('issue', sequence)
        signed = book.call('issue', sequence, issue['planSha256'])
        upgrade = book.call('upgrade', sequence)
        installed = book.call('upgrade', sequence, upgrade['planSha256'])
        selected = verified_head(data, sequence)
        base, payload = head['authorization'], selected['authorization']
        api.need(selected['sha256'] == signed['payloadSha256'] == installed['authorization']['sha256']
                 and issue['compositionInputHashes'] == upgrade['compositionInputHashes']
                 and payload['supersedes'] == previous['sha256'] and payload['acceptanceSha256'] == base['acceptanceSha256']
                 and payload['lease'] == base['lease'] and registry() == before and bind(WRAPPER) != wrapper
                 and set((INSTALL / 'registry').iterdir()) == original_registry
                 and all(payload['roles'][r]['containerId'] == base['roles'][r]['containerId'] for r in ROLES),
                 'VM_T2_COUPLE_OR_LINEAGE_DRIFT')
        denied(book, issue, 'RUNBOOK_HELD')
        wait_supervisor(sequence)
        epochs = {role: row['epoch'] for role, row in live.items()}
        live, _ = start_selected(data, sequence, containerd=True)
        api.need(all(live[role]['epoch'] == epochs[role] + 1 for role in ROLES), 'VM_T2_EPOCH_HISTORY_DRIFT')
        peer = cid if sequence == 41 else original_cid
        actual = open_gate(peer, 1 if sequence == 41 else 2)
        api.need(issue['semanticT2']['containerId'] == upgrade['semanticT2']['containerId'] == peer
                 and issue['semanticT2']['generation'] == upgrade['semanticT2']['generation'] == actual,
                 'VM_T2_SEMANTIC_GENERATION_DRIFT')
        details[f'head{sequence}'] = {'head': selected, 'issue': signed, 'upgrade': installed,
                                      'lease': renew(data, sequence, live), 'semanticCid': peer, 'generation': actual}
        check(f'SEM2-HEAD-{sequence}')
        previous = selected
        if sequence == 41:
            details['stop41'] = close(data, 41, live)
            archive(cid, profile['containerName'] + '-failed')
            docker('rename', original_cid, profile['containerName'])
            docker('start', original_cid)
            wait_log(original_cid, 'GateWaiting', 2)
    api.need(stopped(inspect(cid)) and inspect(original_cid)['State']['Running'], 'VM_T2_RETURN_CID_DRIFT')
    check('SEM2-ORIGINAL-CID')
