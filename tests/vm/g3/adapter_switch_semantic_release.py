"""Exercise a Semantic-only successor and return on a live D-115 publication."""

from pathlib import Path
import runpy
import shutil
import subprocess
import sys

from adapter_switch import (C, CHAIN, DELIVERY, INSTALL, ISSUED, ROOT, ROLES, SOCKET, WAITING,
                            WORK, WRAPPER, api, bind, close, docker, inspect, load, pinned, renew,
                            start_selected, stopped, verified_head, write)
from adapter_switch_semantic_t2 import archive, open_gate, semantic_create, wait_log
from tools.semantic_provider_r3 import semantic_t2 as T2


SITE = 'ouf.semantic-provider-r3-t2-book-site.v2'


def delivery():
    source = ROOT / 'source/scripts'
    stage = WORK / 'semantic-release-delivery'
    shutil.copytree(DELIVERY, stage)
    entries = ('tools/semantic_provider_r3/compose.py',
               'scripts/issue-semantic-provider-operation-authorization.py',
               'tools/semantic_provider_r3/upgrade.py')
    variant = runpy.run_path(str(source / 'semantic_t2_book_sources.py'))['variant']
    overrides = variant({name: (DELIVERY / name).read_bytes() for name in entries}, release=True)
    for name, raw in overrides.items():
        (stage / name).write_bytes(raw)
    entry = stage / 'scripts/semantic-t2-r3-book.py'
    shutil.copyfile(source / entry.name, entry)
    files = sorted(path for path in stage.rglob('*') if path.is_file()
                   and path.name != 'SHA256SUMS')
    sums = ''.join(f"{bind(path)['sha256']}  {path.relative_to(stage)}\n" for path in files)
    manifest = stage / 'SHA256SUMS'
    if manifest.exists():
        manifest.unlink()
    write(manifest, sums.encode('ascii'))
    return entry


def invoke(entry, site, sequence, operation, status, *args):
    result = subprocess.run(
        [sys.executable, '-I', '-B', entry, *pinned(site=site), str(sequence), operation, *args],
        capture_output=True, timeout=180)
    row = C.document(result.stdout)
    api.need(result.returncode == 0 and row['status'] == status,
             f"VM_T2_RELEASE_{operation}_{row.get('reason', row['status'])}")
    return row


def adopt(entry, native, site, origin, cid, profile):
    sys.path.insert(0, str(ROOT / 'semantic-t2-executor'))
    from mandate import Held, digest
    from pipeline import Cutover

    number = origin['sequence']
    state = WORK / 'a2'
    completed = state / '1'
    completed.mkdir(mode=0o700, parents=True)
    anchor = bind(CHAIN / f'{number - 1}.json')['sha256']
    # Seed A2's completed archive using the signed baseline from the guest.
    # The fixture runs the external adapter transition without A2.
    plan_sha = '1' * 64
    plan = {'planSha256': plan_sha, 'payloadSha256': anchor, 'payload': {'sequence': number - 1}}
    stage = {'cid': cid, 'profile': profile, 'issue': plan}
    write(completed / 'plan', {})
    write(completed / 'stage', stage)
    write(completed / 'sign.review', {'request': {'digest': plan_sha}})
    write(completed / 'issue.claim', {'parent': digest(stage), 'plan': plan_sha})
    archived = {'head': number - 1, 'pointers': {'forward-stage': {'run': completed.name}}}
    write(completed / 'closed-forward', archived)
    write(state / 'completed-forward', {'run': completed.name, 'archive': digest(archived)})

    tool = runpy.run_path(str(ROOT / 'source/scripts/pin-semantic-t2-a2.py'))
    template = (ROOT / 'source/ops/vps/r3-semantic-t2.sh.in').read_text(encoding='ascii')
    source = (WORK / 'baseline-commit').read_text(encoding='ascii').strip()
    manifest = bind(entry.parents[1] / 'SHA256SUMS')['sha256']
    bindings = {}
    for sequence in T2.release_pair(number):
        body = tool['release_wrapper'](template, source, manifest, 'issue', sequence)
        path = WORK / f'a2-issue-{sequence}.sh'
        write(path, body)
        # The guest exercises adoption and the real issue/upgrade controllers.
        # Other A2 book pins are checked for presence at adoption time.
        for op in ('issue', 'upgrade', 'start', 'stop', 'probe'):
            bindings[f'{op}-{sequence}'] = {**bind(path), 'sourceCommit': source}
    bindings[f'start-{number}'] = bindings[f'start-{number + 1}']
    cfg = {'installRoot': str(INSTALL), 'socket': SOCKET.removeprefix('unix://'),
           'queue': {}, 'runbooks': bindings, 'originalProfile': profile,
           'semanticT2Base': {'releases': {str(number): {
               'delivery': str(entry.parents[1]), 'site': site, 'python': native['python']}}}}
    request = {'direction': 'forward', 'release': 'next', 'run': '2', 'phase': 'plan'}
    controller = Cutover(cfg, state, request)
    try:
        controller.source_head
    except Held as error:
        api.need(str(error) == 'EXTERNAL_HEAD_ADOPTION_REQUIRED', 'VM_T2_ADOPTION_WRONG_REFUSAL')
    else:
        raise RuntimeError('VM_T2_ADOPTION_IMPLICIT')
    evidence = WORK / 'a2-adoption.json'
    write(evidence, {'steps': [{'inputs': load(Path(site['path']))['baseInputs']}]})
    ready = controller.adopt_external_head(evidence)
    applied = controller.adopt_external_head(evidence, ready['planSha256'])
    api.need(controller.source_head == number and ready['steps'] == [
        {'sequence': number, 'sha256': origin['sha256'], 'profile': 'D-115'}]
        and applied['status'] == 'EXTERNAL_HEAD_ADOPTED', 'VM_T2_ADOPTION_READBACK')
    return {'plan': ready, 'apply': applied}


def exercise(case, data, native, authority, original_cid, image, origin, live, details, check):
    entry = delivery()
    initial = origin['authorization']
    number = initial['sequence']
    forward, returning = T2.release_pair(number)
    profile = data['semanticProfile']
    custody = WORK / 'semantic-release-custody'
    custody.mkdir(mode=0o700)
    image_id = docker('image', 'inspect', '--format', '{{.Id}}', image)
    index_path = WORK / 'forward/inputs/inputs.json'
    base_inputs = bind(index_path)
    if case.endswith('-forward'):
        index = load(index_path)
        journal = index['files']['coordinationJournal']
        path = Path(data['coordinator']['journalFile'])
        # Model the site's live binding using the hash captured before renewal.
        api.need(bind(path)['sha256'] != journal['sha256'], 'VM_T2_LIVE_JOURNAL_UNCHANGED')
        journal['path'] = str(path)
        base_inputs = write(WORK / 'semantic-release-live-inputs.json', index)
    # Match the socket path published in the signed Semantic ingress.
    peer_socket = data['identityProviderPeer']['peer']['dockerSocket']
    site = write(WORK / 'semantic-release-site.json', {
        'schema': SITE, 'baseInputs': base_inputs,
        'baseAuthorization': bind(CHAIN / f'{number}.json'), 'originalCid': original_cid,
        'authorityProfile': authority, 'wrapper': str(WRAPPER),
        'docker': {**native['docker'], 'socket': 'unix://' + peer_socket},
        'systemctl': native['systemctl'],
        'custody': str(custody), 'image': image_id})
    if case.endswith('-forward'):
        details['adoption'] = adopt(entry, native, site, origin, original_cid, profile)
        check('SEM2-ADOPTED')
    invoke(entry, site, number, 'prepare', 'SEMANTIC_T2_ORIGIN_PREPARED', 'plan')
    check('SEM2-PREPARED')
    close(data, number, live)
    archive(original_cid, profile['containerName'] + '-retained')
    cid = semantic_create(profile, image)
    docker('start', cid)
    wait_log(cid, 'GateWaiting', 1)

    both = case.endswith('-return')
    for sequence in ((forward, returning) if both else (forward,)):
        peer = cid if sequence == forward else original_cid
        issue = invoke(entry, site, sequence, 'issue', 'PLAN_READY', 'plan')
        signed = invoke(entry, site, sequence, 'issue', ISSUED, 'apply', issue['planSha256'])
        upgrade = invoke(entry, site, sequence, 'upgrade', 'PLAN_READY', 'plan')
        installed = invoke(entry, site, sequence, 'upgrade', WAITING, 'apply',
                           upgrade['planSha256'])
        selected = verified_head(data, sequence)
        index = bind(custody / f'semantic-t2-{sequence}' / 'inputs.json')
        T2.retained_authorization(initial, selected['authorization'])
        api.need(selected['sha256'] == signed['payloadSha256']
                 == installed['authorization']['sha256']
                 and signed['semanticPeer'] == {'cid': peer, 'inputsSha256': index['sha256']}
                 and issue['compositionInputHashes'] == upgrade['compositionInputHashes']
                 and list(sorted(upgrade['stoppedProvider']))
                 == sorted(row['containerId'] for row in initial['roles'].values()),
                 'VM_T2_RELEASE_COUPLE_DRIFT')
        epochs = {role: row['epoch'] for role, row in live.items()}
        live, _ = start_selected(data, sequence)
        generation = open_gate(peer, 1 if sequence == forward else 2)
        api.need(all(live[role]['epoch'] == epochs[role] + 1 for role in ROLES)
                 and issue[T2.INPUT]['containerId'] == upgrade[T2.INPUT]['containerId'] == peer
                 and issue[T2.INPUT]['generation'] == upgrade[T2.INPUT]['generation'] == generation,
                 'VM_T2_RELEASE_GENERATION_DRIFT')
        details[f'head{sequence}'] = {'head': selected, 'issue': signed, 'upgrade': installed,
                                     'lease': renew(data, sequence, live), 'semanticCid': peer}
        check('SEM2-FORWARD' if sequence == forward else 'SEM2-RETURN')
        if sequence == forward and both:
            close(data, sequence, live)
            archive(cid, profile['containerName'] + '-failed')
            docker('rename', original_cid, profile['containerName'])
            docker('start', original_cid)
            wait_log(original_cid, 'GateWaiting', 2)
    retired = cid if both else original_cid
    api.need(stopped(inspect(retired)) and inspect(peer)['State']['Running'],
             'VM_T2_RELEASE_RETIRED_PEER_DRIFT')
