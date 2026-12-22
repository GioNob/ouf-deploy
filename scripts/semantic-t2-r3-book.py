#!/usr/bin/env python3
"""Freeze one Semantic T2 input index and invoke its sealed R3 controller."""

import argparse
import json
import os
import re
from pathlib import Path
import sys
import time
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.privileged_executor.semantic_t2_install_books import (
    LEGACY_EXCLUDED, ROW_FILES, ROW_SITE, ROW_SOURCES, STEP_B, row_stamp, verify_preparation_delivery,
    quota_pair, verify_row_transition)
from tools.semantic_authority_mandates import mandates as M
from tools.semantic_lease_kernel_migration.transition_g3 import durable_directory, durable_file
from tools.semantic_provider_r3 import compose as C, install_common as I
from tools.semantic_provider_r3 import semantic_identity_v25 as S, semantic_t2 as T2
from tools.semantic_provider_r3 import upgrade as U
from tools.semantic_provider_r3.operate import error_fields


SITE = 'ouf.semantic-provider-r3-t2-book-site.v2'
SITE_DRIFT = 'R3_SEMANTIC_T2_SITE_DRIFT'
OCCUPIED = 'R3_SEMANTIC_T2_SEQUENCE_OCCUPIED'
ADOPTION = 'R3_SEMANTIC_T2_ADOPTION_DRIFT'
ISSUANCE = 'R3_SEMANTIC_T2_FORWARD_ISSUANCE_UNPROVEN'
SITE_KEYS = {'schema', 'baseInputs', 'baseAuthorization', 'originalCid', 'authorityProfile',
             'wrapper', 'docker', 'systemctl'}


def binding(path, raw):
    return {'path': str(path), 'sha256': C.sha(raw)}


def options(**values):
    return [part for key, value in values.items() for part in ('--' + key.replace('_', '-'), str(value))]


def pinned(name, value):
    return options(**{name: value['path'], name + '_sha256': value['sha256']})


def freeze(args, site, directory, reader, index, base, settings):
    native = I.native_switch()
    fields = index['files']
    original = C.document(reader.bound(fields['semanticProfile']))
    door = C.document(reader.bound(fields['southbound/historicalTemplate']))
    docker = site['docker']
    commands = {'docker': {key: docker[key] for key in ('path', 'sha256')},
                'socket': docker['socket'].removeprefix('unix://'),
                **{name: {'path': door['commands'][name], 'sha256': door['commandHashes'][name]}
                   for name in ('ip', 'nsenter')}}
    current, = json.loads(S.semantic_command(commands['docker'], [
        '--host', docker['socket'], 'container', 'inspect', original['containerName']]))
    profile = {**original, 'image': current['Image'], 'configurationSha256': S.semantic_configuration(current)}
    observed, _ = S.semantic_observe(profile, commands)
    C.require(observed['containerId'] == current['Id'], T2.PEER)
    require_base = {'schema': 'ouf.semantic-provider-r3-semantic-t2.v1', 'sequence': args.sequence,
                    'base': base, 'originalProfile': original, 'originalCid': site['originalCid'],
                    'selectedCid': current['Id']}
    C.require((profile == original if args.sequence == 42 else profile['image'] != original['image'])
              and (site['originalCid'] == current['Id']) == (args.sequence == 42), T2.PEER)
    owner = C.document(reader.bound(fields['coordinator']))
    journal, _ = native.custody(owner['journalFile'], 0o600)
    I.coordinator_state(settings, {'coordinationJournal': journal, 'coordinator': reader.bound(fields['coordinator'])}, reader)
    wrapper, _ = native.custody(site['wrapper'], 0o755)
    state = {'issuedAt': int(time.time()), 'wrapperSha256': C.sha(wrapper), 'siteSha256': args.site_sha256}
    reader.verify()
    directory.mkdir(mode=0o700)
    changes = {}
    for name, value in (('semanticProfile', profile), (T2.INPUT, require_base), ('metadata', state)):
        raw = C.canonical(value)
        path = directory / (name + '.json')
        I.write_once(path, raw, {})
        changes[name] = binding(path, raw)
    changes.pop('metadata')
    changes['coordinationJournal'] = binding(owner['journalFile'], journal)
    I.write_once(directory / 'inputs.json', C.canonical({**index, 'files': {**fields, **changes}}), {})


def available(install, *sequences):
    for sequence in sequences:
        paths = (install / 'authorization' / f'{sequence}.json',
                 install / 'authorization' / f'{sequence}.signature.json',
                 install / 'versions' / str(sequence))
        C.require(not any(os.path.lexists(path) for path in paths), OCCUPIED)


def release_commands(site, docs):
    ingress = C.document(docs[T2.SUPERVISOR])['semanticIngress']
    T2.ingress_gate(C.document(docs[T2.SOUTHBOUND])['transport'], ingress['profile'])
    commands = ingress['commands']
    docker = site['docker']
    C.require(docker == {**commands['docker'], 'socket': 'unix://' + commands['socket']},
              SITE_DRIFT)
    return ingress['profile'], commands


def inspect_peer(commands, target):
    row, = json.loads(S.semantic_command(commands['docker'], [
        '--host', 'unix://' + commands['socket'], 'container', 'inspect', target]))
    return row


def stopped_peer(commands, cid):
    row = inspect_peer(commands, cid)
    state = row['State']
    C.require(row['Id'] == cid and state['Running'] is False
              and state['Status'] in ('created', 'exited') and state['Pid'] == 0, T2.PEER)


def observed_peer(profile, commands, cid):
    first, frame = S.semantic_observe(profile, commands)
    second, _ = S.semantic_observe(profile, commands)
    C.require(frame['Id'] == first['containerId'] == cid and first == second, T2.PEER)
    return frame


def require_head(settings, sources, install, expected, wrapper):
    _, head = I.authorization(settings, sources, install)
    C.require(head['decision'] == 'OPERATE'
              and head['sha256'] == C.sha(C.canonical(expected))
              and C.canonical(head['authorization']) == C.canonical(expected), T2.DRIFT)
    C.require(I.wrapper_code_root(install, wrapper) == install / 'versions' / str(head['sequence']),
              T2.DRIFT)


def quota_forward(reader, files, receipt, prior, binding):
    from tools.semantic_b1_acceptance.acceptance import decode_manifest
    from tools.semantic_provider_routes import quota_b1 as B

    code = 'QUOTA_B1_ACCEPTANCE_DRIFT'
    accepted = decode_manifest(files['acceptance'])
    b1 = C.document(reader.bound(binding))
    B.check_recipe_binding(b1, accepted, B.D107_RECIPE_REVISION, code)
    original = reader.bound(b1['previousAcceptance'])
    plan = receipt['plan']
    C.require(b1['migrationSha256'] == C.sha(files[C.QUOTA_INPUT])
              and C.sha(original) == prior['acceptanceSha256']
              == plan['predecessorAcceptanceSha256'], code)
    old = decode_manifest(original)
    old_recipe = {key: C.document(reader.bound(pin))
                  for key, pin in old['roles']['southbound']['recipe'].items()}
    candidate = {key: C.document(files['southbound/' + key]) for key in old_recipe}
    old_policy = C.sha(C.canonical(old_recipe['policy']))
    C.require(old_policy == prior['roles']['southbound']['framePolicySha256']
              == plan['predecessorFramePolicySha256']
              and B.revise(old_recipe, candidate['template'], candidate['context'], plan)
              == candidate, code)


def verify_adopted_acceptance(verifier, settings, files):
    C.require(T2.verify_acceptance_at_issuance(
        verifier, files['acceptance'], files['adapterAcceptanceSignature'],
        settings['issuerRef'], settings['installationRef'], settings['entityRef']) is True,
        'R3_ADAPTER_TRANSITION_ACCEPTANCE_UNPROVEN')


def adoption_files(reader, pins):
    files = {key: reader.bound(pin) for key, pin in pins.items() if key != 'coordinationJournal'}
    if 'coordinationJournal' not in pins:
        return files
    pin = pins['coordinationJournal']
    C.require(type(pin) is dict and pin.keys() == {'path', 'sha256'},
              'R3_EXACT_INPUT_BINDING_REQUIRED')
    owner = C.document(files['coordinator'])
    if pin['path'] != owner['journalFile']:
        files['coordinationJournal'] = reader.bound(pin)
        return files
    C.require(I.V.hashed(pin['sha256']), 'R3_INPUT_HASH_REQUIRED')
    journal, _ = I.native_switch().custody(owner['journalFile'], 0o600)
    row = C.document(journal)
    lease_ready = row.get('state') == 'LEASE_READY'
    settings = C.document(files['settings'])
    C.require(reader.bound(settings['coordinatorBinding']) == files['coordinator'],
              'R3_COORDINATOR_INPUT_DRIFT')
    # Same checks as I.coordinator_state, with the live lease state admitted.
    C.require(row.get('state') == ('LEASE_READY' if lease_ready else 'QUIESCED')
              and row.get('leaseAuthorized') is lease_ready
              and row.get('startAuthorized') is False, 'R3_COORDINATOR_NOT_QUIESCED')
    C.require(row.get('transactionId') == owner['binding']['transactionId']
              and all(row.get(k) == v for k, v in owner['binding'].items()),
              'R3_COORDINATOR_BINDING_DRIFT')
    # Composition checks the quiescent issuance precondition. Journal state
    # does not enter the signed payload, which adoption compares byte for byte.
    files['coordinationJournal'] = C.canonical({
        **row, 'state': 'QUIESCED', 'leaseAuthorized': False,
    }) if lease_ready else journal
    return files


def adoption_step(root, previous, current, evidence, old_docs, new_docs, settings):
    """Rebuild the signed payload with the same comparisons as issue and upgrade."""
    sequence = current['sequence']
    raw = C.canonical(current)
    supersedes = C.sha(C.canonical(previous))
    C.require(current['supersedes'] == supersedes and previous['decision'] == 'OPERATE'
              and current['decision'] == 'OPERATE' and current['lease'] == previous['lease'],
              ADOPTION)
    pins = evidence['inputs']
    tables = [f"{role}={row['tableName']}" for role, row in previous['roles'].items()]
    reader, files, sources, _ = U.read_inputs(SimpleNamespace(
        inputs=pins['path'], inputs_sha256=pins['sha256'], install_root=str(root),
        issued_at=current['issuedAt'], table_name=tables), load_files=adoption_files)
    adapter = T2.D115.INPUT in files
    C.require((adapter or C.QUOTA_INPUT in files) and T2.INPUT not in files
              and 'leaseTransitionPlan' not in files, 'R3_SEMANTIC_T2_ADOPTION_PROFILE')
    if adapter:
        mode = T2.D115.check_head(C.document(files[T2.D115.INPUT]), previous, sequence, supersedes)
        old_cfg = C.document(old_docs[T2.RUNTIME])
        new_cfg = C.document(new_docs[T2.RUNTIME])
        # The sealed book supplies the verifier for historical acceptance.
        U.verify_adapter_publication({'authorization': current}, previous, old_cfg, new_cfg,
                                     mode, M, settings, files, reader,
                                     verify_acceptance=verify_adopted_acceptance)
    else:
        receipt = C.document(files[C.QUOTA_INPUT])
        selected = {role: row['containerId'] for role, row in current['roles'].items()}
        direction = U.quota_pair(receipt, previous, selected, sequence)
        # A quota return can only restore the signed predecessor of the outgoing head.
        entry = receipt['plan']['predecessor']['r3']
        number = entry['version']
        prior = C.A.validate(reader.read(root / 'authorization' / f'{number}.json',
                                         entry['authorization']['sha256']))
        C.require(prior['sequence'] == number and prior['decision'] == 'OPERATE'
                  and prior['lease'] == current['lease'], ADOPTION)
        if direction == 'return':
            T2.retained_authorization(prior, current)
        else:
            quota_forward(reader, files, receipt, prior, evidence['quotaB1'])
        for field in ('imageManifestDigest', 'framePolicySha256', 'rootfsSealSha256',
                      'tableName'):
            C.require(current['roles']['adapter'][field] == prior['roles']['adapter'][field],
                      ADOPTION)
    composed = C.compose({'files': files, 'sources': sources}, version=sequence,
                         sequence=sequence, supersedes=supersedes)
    I.payload_match(composed, {**current, 'sha256': C.sha(raw), 'authorization': current}, raw)
    U.shared_state(sequence, C.document(old_docs[T2.SUPERVISOR]),
                   C.document(new_docs[T2.SUPERVISOR]), files, previous)
    reader.verify()
    return 'D-115' if adapter else 'D-107'


def adoption(args, site, reader, index, base, settings):
    install = I.V.absolute(settings['installRoot'])
    sources = {key: reader.bound(pin) for key, pin in index['sources'].items()}
    evidence = C.document(reader.read(args.digest, args.adoption_sha256))
    C.require(evidence.keys() == {'steps'}, ADOPTION)
    evidence = evidence['steps']
    C.require(type(evidence) is list and evidence and len(evidence) < base['sequence'], ADOPTION)
    C.require(evidence[-1]['inputs'] == site['baseInputs'], ADOPTION)
    number = base['sequence'] - len(evidence)
    C.require(site.get('schema') != ROW_SITE, ADOPTION)
    wrapper, _ = I.native_switch().custody(site['wrapper'], 0o755)
    require_head(settings, sources, install, base, wrapper)
    pair = T2.origin_pair(base)
    C.require(args.sequence == pair[0], ADOPTION)
    available(install, *pair)
    current = C.A.validate(reader.read(install / 'authorization' / f'{number}.json',
                                       args.archive_head))
    steps = []
    for sequence in range(number, base['sequence'] + 1):
        prefix = install / 'versions' / str(sequence)
        docs = T2.publication(str(install), current,
                              lambda path, sha: reader.read(prefix / path, sha), C.document)
        runtime = C.document(docs[T2.RUNTIME])
        trust = ('anchorBinding', 'mandateRoot', 'installationRef', 'entityRef', 'issuerRef')
        C.require(all(runtime['operation'][key] == settings[key] for key in trust)
                  and runtime['opensslBinding'] == settings['opensslBinding'], ADOPTION)
        sup = C.document(docs[T2.SUPERVISOR])
        if sequence == number:
            original = sup['semanticIngress']['profile']
        profile, commands = release_commands(site, docs)
        C.require(profile == original, ADOPTION)
        if sequence > number:
            sha = C.sha(C.canonical(current))
            kind = adoption_step(install, previous, current, evidence[sequence - number - 1],
                                 previous_docs, docs, settings)
            steps.append({'sequence': sequence, 'sha256': sha, 'profile': kind})
        if sequence < base['sequence']:
            previous, previous_docs = current, docs
            current = C.A.validate(I.native_switch().custody(
                install / 'authorization' / f'{sequence + 1}.json', 0o600)[0])
            C.require(current['sequence'] == sequence + 1, ADOPTION)
    C.require(current == base, ADOPTION)
    observed_peer(original, commands, site['originalCid'])
    reader.verify()
    require_head(settings, sources, install, base,
                 I.native_switch().custody(site['wrapper'], 0o755)[0])
    available(install, *pair)
    return {'status': 'SEMANTIC_T2_ADOPTION_VERIFIED', 'steps': steps, 'origin': base['sequence'],
            'headSha256': C.sha(C.canonical(base)), 'cid': site['originalCid'], 'peer': original,
            'installRoot': str(install), 'inputs': site['baseInputs']}


def check_selection(site, site_digest, selected):
    if site.get('schema') == ROW_SITE:
        C.require(selected['schema'] == T2.ROW_RELEASE and selected['siteSha256'] == site_digest
                  and selected['rowModel'] == site['rowModel'] and selected['originalCid'] == site['originalCid']
                  and selected['originalProfile']['image'] == site['rowModel']['sourceImage']
                  and site['image'] == site['rowModel']['targetImage'], SITE_DRIFT)
    else:
        C.require(selected['schema'] == T2.RELEASE, SITE_DRIFT)


def forward_emission(native, reader, path, install, site, site_sha256, base, *, authorization=None):
    number, _ = T2.origin_pair(base)
    stored = C.document(native.custody(path / 'metadata.json', 0o600)[0])
    C.require(stored['siteSha256'] == site_sha256, SITE_DRIFT)
    sealed = C.document(reader.read(path / 'inputs.json', stored['inputsSha256']))
    selected = T2.selection(reader.bound(sealed['files'][T2.INPUT]), C.document)
    check_selection(site, site_sha256, selected)
    C.require(selected['base'] == base and selected['sequence'] == number
              and selected['originalCid'] == site['originalCid'], T2.DRIFT)
    receipt = path / 'issue' / 'result.json'
    C.require(os.path.lexists(receipt), ISSUANCE)
    emitted = C.document(native.custody(receipt, 0o600)[0])
    chain = install / 'authorization'
    raw = native.custody(chain / f'{number}.json', 0o600)[0]
    C.require(emitted.get('status') == 'SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED'
              and emitted.get('sequence') == number and emitted.get('decision') == 'OPERATE'
              and emitted.get('authorizationRoot') == str(chain)
              and emitted.get('payloadSha256') == C.sha(raw)
              and (authorization is None or authorization == emitted['payloadSha256'])
              and emitted.get('semanticPeer') == {'cid': selected['selectedCid'],
                                                  'inputsSha256': stored['inputsSha256']}, ISSUANCE)
    profile = C.document(reader.bound(sealed['files']['semanticProfile']))
    T2.check_profile(selected['originalProfile'], profile, returning=False, model=selected.get('rowModel'),
                     allocation=selected.get('allocationSha256'))
    return selected['selectedCid'], profile, C.A.validate(raw)


def quota_rates(pair, plan):
    C.require(plan['window'] == pair['window'] and plan['initial']['quota'] == pair['target']
              and len(plan['routes']) == 2 and {r['method'] for r in plan['routes']} == {'GET', 'POST'}
              and all(r['quota'] == pair['source'] for r in plan['routes']), 'R3_D107_SELECTION_DRIFT')


def quota_index(custody, direction, reader, index):
    """Freeze the operator's stopped D-107 candidate into this same issuance."""
    from tools.semantic_provider_routes import quota_release as Q
    code = 'R3_D107_SELECTION_DRIFT'
    native = I.native_switch()
    path = custody / f'quota-{direction}.json'
    C.require(os.path.lexists(path), 'R3_D107_ACCEPTANCE_PENDING')
    raw = native.custody(path, 0o600)[0]
    bundle = C.document(reader.read(path, C.sha(raw)))
    files = bundle['files']
    C.require(bundle.keys() == index.keys() and bundle['schema'] == index['schema']
              and set(files) == (C.DATA_INPUTS_V25 - {'semanticProfile'}) | {C.QUOTA_INPUT}
              and set(bundle['sources']) == C.SOURCE_INPUTS_V25
              and all(bundle['sources'][k] == pin for k, pin in index['sources'].items())
              and all(files[k] == index['files'][k] for k in ('settings', 'coordinator'))
              and files[C.QUOTA_INPUT]['path'] == str(Q.ROOT / 'migration.json'), code)
    return bundle


def quota_deferred(key):
    """Only observations of the stopped epochs and of the new southbound can be outstanding."""
    return key.startswith('southbound/') or key in {
        'acceptance', 'rootfs', 'a2Manifest', 'successors', 'identityProviderPeer', 'coordinationJournal', C.QUOTA_INPUT}


def quota_preflight(args, site, home, reader, index, base, settings):
    from tools.semantic_provider_routes import quota_migration as Q, quota_release
    pair = args.quota
    code = 'R3_D107_SELECTION_DRIFT'
    install = Path(settings['installRoot'])
    sources = {key: reader.bound(pin) for key, pin in index['sources'].items()}
    require_head(settings, sources, install, base, I.native_switch().custody(site['wrapper'], 0o755)[0])
    available(install, *T2.origin_pair(base))
    Q.require_migration_origin(base['sequence'], base, install / 'authorization')
    owner = reader.bound(index['files']['coordinator'])
    root = install / 'versions' / str(base['sequence'])
    docs = T2.publication(str(install), base, lambda name, sha: reader.read(root / name, sha), C.document)
    sup = C.document(docs[T2.SUPERVISOR])
    U.verify_lease_generation(dict(authorization=base, sha256=pair['headSha256']), owner, sup['coordinator'])
    bundle = quota_index(home, 'forward', reader, index)
    files = bundle['files']
    C.require(files['coordinator']['sha256'] == base['lease']['ownerConfigurationSha256']
              and C.sha(reader.bound(index['files']['acceptance'])) == base['acceptanceSha256'], code)
    for key, pin in {**bundle['sources'], **files}.items():
        C.require(type(pin) is dict and pin.keys() == {'path', 'sha256'}, code)
        I.V.absolute(pin['path'])
        if pin['sha256'] is None:
            C.require(quota_deferred(key), code)
        else:
            reader.bound(pin)
    pending = sorted(key for key, pin in files.items() if pin['sha256'] is None)
    migration = files[C.QUOTA_INPUT]['sha256']
    C.require(migration is not None or files['acceptance']['sha256'] is None, code)
    if migration is None:
        C.require(not os.path.lexists(quota_release.ROOT), 'QUOTA_MIGRATION_ALREADY_PREPARED')
        original = Q.C.read(Q.P.SOURCE, metadata=Q.P.SOURCE_META, limit=Q.R.MAX_BYTES)
        policy = C.document(docs['documents/southbound/frame-policy.json'])
        Q.route_source(policy, Q.P.SOURCE, C.sha(original))
        _, routes = Q.route_delta(original, Q.qualified_reader()[0], Q.STATE_TARGET)
        C.require(all(row['quota'] == pair['source'] for row in routes), code)
    if migration is not None:
        plan = Q.staged_plan(migration)
        quota_rates(pair, plan)
        C.require(plan['lease'] == base['lease']
                  and plan['predecessor']['r3']['authorization']['sha256'] == pair['headSha256']
                  and plan['predecessor']['cids'] == {r: v['containerId'] for r, v in base['roles'].items()}, code)
        if files['acceptance']['sha256'] is not None:
            quota_inputs(pair, home, 'forward', reader, index, base, {})
            Q.check_book_selection(plan, reader.bound(files['acceptance']), args.sequence)
    pins = SimpleNamespace(window=pair['window']['path'], window_sha256=pair['window']['sha256'])
    quota_margin(pins, reader, pair, site['rowModel']['discoveryDrain']['maxSeconds'])
    reader.verify()
    # These bytes belong to the same sealed delivery as this preflight.
    sources = {path: C.sha((ROOT / path).read_bytes()) for path in (
        'tools/semantic_provider_routes/quota_migration.py', 'tools/semantic_provider_r3/operate.py')}
    return dict(status='QUOTA_PREFLIGHT_READY', inputsSha256=C.sha(C.canonical(bundle)), pending=pending,
                startSources=sources)


def quota_margin(pins, reader, pair, margin):
    from tools.semantic_provider_routes import quota_window
    quota_window.check(pins)
    window = C.document(reader.bound(pair['window']))
    C.require(window['closesAt'] - time.time() > margin, 'QUOTA_WINDOW_MARGIN')


def check_quota_review(bundle, review):
    files = bundle['files']
    C.require(all(T2.D115.hashed(pin['sha256']) for pin in files.values()), 'R3_D107_ACCEPTANCE_PENDING')
    reviewed = {key: dict(pin, sha256=None) if key in review['pending'] else pin for key, pin in files.items()}
    C.require(C.sha(C.canonical(dict(bundle, files=reviewed))) == review['inputsSha256'],
              'R3_QUOTA_PREFLIGHT_DRIFT')


def quota_inputs(pair, custody, direction, reader, index, base, selection):
    from tools.semantic_provider_routes import quota_release as Q
    code = 'R3_D107_SELECTION_DRIFT'
    native = I.native_switch()
    bundle = quota_index(custody, direction, reader, index)
    files = bundle['files']
    if direction == 'forward' and 'OUF_R3_T2_QUOTA_REVIEW' in os.environ:
        review = C.document(os.environ['OUF_R3_T2_QUOTA_REVIEW'].encode('ascii'))
        check_quota_review(bundle, review)
    migration = reader.bound(files[C.QUOTA_INPUT])
    receipt = C.document(migration)
    plan = receipt['plan']
    quota_rates(pair, plan)
    if direction == 'forward':
        b1 = Q.ROOT / 'b1' / 'result.json'
        evidence = {k: reader.bound(pin) for k, pin in files.items()
                    if k in ('acceptance', C.QUOTA_INPUT) or k.startswith('southbound/')}
        quota_forward(reader, evidence, receipt, base, binding(b1, native.custody(b1, 0o600)[0]))
        acceptance = C.document(evidence['acceptance'])
        prior = C.document(reader.bound(index['files']['acceptance']))
        C.require(acceptance['generation'] == prior['generation'] + 1, code)
        selection['quotaPair'] = {'migrationSha256': C.sha(migration),
                                  'southbound': acceptance['roles']['southbound']['containerId'],
                                  'acceptanceSha256': files['acceptance']['sha256']}
    else:
        directory = custody / f"semantic-t2-{base['sequence'] + 1}"
        metadata = C.document(native.custody(directory / 'metadata.json', 0o600)[0])
        forward = C.document(reader.read(directory / 'inputs.json', metadata['inputsSha256']))
        chosen = T2.selection(reader.bound(forward['files'][T2.INPUT]), C.document)
        C.require(chosen['base'] == base and chosen['quotaPair']['migrationSha256'] == C.sha(migration)
                  and files['acceptance'] == index['files']['acceptance'], code)
        selection['quotaPair'] = chosen['quotaPair']
    index['sources'] = bundle['sources']
    index['files'].update(files)


def freeze_release(args, site, custody, reader, index, base, settings):
    model = site.get('rowModel')
    if args.operation == 'prepare' and model and model['roles'] == STEP_B:
        verify_preparation_delivery(ROOT, model['programs']['manifestSha256'], C.require)
    native = I.native_switch()
    install = I.V.absolute(settings['installRoot'])
    fields = index['files']
    original_root = install / 'versions' / str(base['sequence'])
    sources = {key: reader.bound(pin) for key, pin in index['sources'].items()}
    snapshot = {}

    def load(name, digest):
        path = original_root / name
        snapshot[T2.SNAPSHOT + name] = {'path': str(path), 'sha256': digest}
        return reader.bound(snapshot[T2.SNAPSHOT + name])

    docs = T2.publication(str(install), base, load, C.document)
    original, commands = release_commands(site, docs)
    C.require(C.sha(reader.bound(fields['acceptance'])) == base['acceptanceSha256']
              and C.sha(reader.bound(fields['coordinator']))
              == base['lease']['ownerConfigurationSha256'], T2.DRIFT)
    forward, returning = T2.origin_pair(base)
    wrapper, _ = native.custody(site['wrapper'], 0o755)
    if model is None:
        stamp = {'siteSha256': args.site_sha256, 'originSha256': C.sha(C.canonical(base))}
    else:
        C.require(original['image'] == model['sourceImage'], SITE_DRIFT)
        stamp = row_stamp(args.site_sha256, base, model)
    prepared = custody / 'origin.json'
    if args.operation == 'prepare':
        C.require(args.sequence == base['sequence'], T2.DRIFT)
        require_head(settings, sources, install, base, wrapper)
        available(install, forward, returning)
        C.require((site['image'] == original['image']) == (model is not None and model['roles'] == STEP_B
                  and 'imageChange' not in model), T2.PEER)
        frame = observed_peer(original, commands, site['originalCid'])
        if model is not None:
            T2.check_row_frame(frame, original, model)
            C.require(all(not os.path.lexists(custody / f'semantic-t2-{n}') for n in (forward, returning)), OCCUPIED)
        reader.verify()
        require_head(settings, sources, install, base, native.custody(site['wrapper'], 0o755)[0])
        available(install, forward, returning)
        I.write_once(prepared, C.canonical(stamp), {})
        return

    if model is None:
        C.require(native.custody(prepared, 0o600)[0] == C.canonical(stamp), T2.DRIFT)
    is_return = args.sequence == returning
    previous, forward_profile = base, None
    retired = site['originalCid']
    if is_return:
        path = custody / f'semantic-t2-{forward}'
        retired, forward_profile, previous = forward_emission(
            native, reader, path, install, site, args.site_sha256, base)
    require_head(settings, sources, install, previous, wrapper)
    available(install, *((returning,) if is_return else (forward, returning)))
    stopped_peer(commands, retired)
    current = inspect_peer(commands, original['containerName'])
    profile = {**original, 'image': current['Image'],
               'configurationSha256': S.semantic_configuration(current)}
    allocation = None
    if model is not None:
        if not is_return:
            T2.check_row_target(current, model)
        allocation = T2.allocation_stamp(model, forward_profile if is_return else profile)
    T2.check_profile(original, profile, returning=is_return, model=model, allocation=allocation)
    C.require((current['Id'] == site['originalCid']) == is_return
              and current['Image'] == (original['image'] if is_return else site['image']), T2.PEER)
    observed_peer(profile, commands, current['Id'])
    selection = {'schema': T2.RELEASE, 'base': base, 'sequence': args.sequence,
                 'originalProfile': original, 'originalCid': site['originalCid'],
                 'selectedCid': current['Id'], 'forwardProfile': forward_profile,
                 'forwardAuthorization': previous if is_return else None}
    if model is not None:
        direction = 'return' if is_return else 'forward'
        selection.update(schema=T2.ROW_RELEASE, rowModel=model, siteSha256=args.site_sha256,
                         direction=direction, role=model['roles'][direction])
        if allocation is not None:
            selection['allocationSha256'] = allocation
    if getattr(args, 'quota', None):
        quota_inputs(args.quota, custody, direction, reader, index, base, selection)
    T2.selection(C.canonical(selection), C.document)
    owner = C.document(reader.bound(fields['coordinator']))
    journal, _ = native.custody(owner['journalFile'], 0o600)
    I.coordinator_state(settings, {'coordinationJournal': journal,
                                   'coordinator': reader.bound(fields['coordinator'])}, reader)
    reader.verify()
    directory = custody / f'semantic-t2-{args.sequence}'
    directory.mkdir(mode=0o700)
    for name, value in (('semanticProfile', profile), (T2.INPUT, selection)):
        raw = C.canonical(value)
        path = directory / (name + '.json')
        I.write_once(path, raw, {})
        fields[name] = binding(path, raw)
    fields.update(snapshot, coordinationJournal=binding(owner['journalFile'], journal))
    raw = C.canonical(index)
    I.write_once(directory / 'inputs.json', raw, {})
    metadata = {'issuedAt': int(time.time()), 'wrapperSha256': C.sha(wrapper),
                'siteSha256': args.site_sha256, 'inputsSha256': C.sha(raw)}
    I.write_once(directory / 'metadata.json', C.canonical(metadata), {})


SWITCH_DRIFT = 'R3_QUOTA_SWITCH_UNPROVEN'


def quota_result(output, claim, native):
    # A previous controller may have saved a HELD diagnosis in result.json.
    # Preserve it. It is neither evidence of a rename nor evidence against it.
    path = output / 'result.json'
    if os.path.lexists(path):
        result = C.document(native.custody(path, 0o600)[0])
        C.require(result['planSha256'] == claim['planSha256'], SWITCH_DRIFT)
        if result['status'] == 'HELD':
            path = output / 'reconciled-result.json'
    return path


def quota_position(args):
    """Reconstruct the original plan without trusting a persisted phase."""
    output = Path(args.output_directory)
    native = I.native_switch()
    claim_path = output / 'upgrade-claim.json'
    exists = os.path.lexists(output)
    if exists:
        I.V.private_directory(output)
    if not os.path.lexists(claim_path):
        C.require(not exists or not any(output.iterdir()), SWITCH_DRIFT)
        state, composed = U.observe(args, empty_output=exists)
        C.require(T2.INPUT in state and 'quotaOperationLocks' in state, SWITCH_DRIFT)
        return I.digest_plan(state), composed, 'SIGNED'
    claim = C.document(native.custody(claim_path, 0o600)[0])
    C.require(I.digest_plan({k: v for k, v in claim.items() if k != 'planSha256'}) == claim
              and T2.INPUT in claim and claim['quotaOperationLocks'], SWITCH_DRIFT)
    wrapper, wid = native.custody(args.wrapper, 0o755)
    unit, uid = native.custody(I.UNIT_PATH, 0o600)
    switched = C.sha(wrapper) == claim['wrapperProposed']['sha256']
    installed = C.sha(unit) == claim['unit']['sha256']
    C.require((switched or (C.sha(wrapper) == claim['wrapperBefore']['sha256']
                            and list(wid) == claim['wrapperIdentity']))
              and (installed or (C.sha(unit) == claim['unitBefore']['sha256']
                                 and list(uid) == claim['unitIdentity']))
              and (not switched or installed), SWITCH_DRIFT)
    primitive = output / 'runtime-switch-claim.json'
    if switched or os.path.lexists(primitive):
        attempt = C.document(native.custody(primitive, 0o600)[0])
        C.require(installed and attempt == dict(schema='ouf.semantic-provider-runtime-switch-claim.v1',
                  state='SWITCHING', priorWrapperHash=claim['wrapperBefore']['sha256'],
                  proposedWrapperHash=claim['wrapperProposed']['sha256'],
                  containerLifecycleOperations=0, notReleaseAcceptance=True), SWITCH_DRIFT)
    # Rebuild from the verified signed head, stopped CIDs and frozen inputs.
    # Only a partially copied tree may lack the new registry and version.
    state, composed = U.observe(args, published=installed, unit_switched=installed,
                                switched=switched, recovering=True)
    C.require(U.comparable(state) == U.comparable(claim), SWITCH_DRIFT)
    result = quota_result(output, claim, native)
    if os.path.lexists(result):
        proof = C.document(native.custody(result, 0o600)[0])
        C.require(switched and proof['status'] == 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING'
                  and proof['switchOutcome'] == 'REPLACED' and proof['authorization'] == claim['authorization']
                  and proof['versionAfter'] == claim['versionAfter']
                  and proof['wrapperAfter'] == claim['wrapperProposed']['sha256']
                  and proof['planSha256'] == claim['planSha256'], SWITCH_DRIFT)
        return claim, composed, 'RECEIPT'
    return claim, composed, 'SWITCHED' if switched else 'UNIT' if installed else 'CLAIMED'


def quota_upgrade(args):
    """Resume only the missing effects of this signed, stopped publication."""
    proposal, _, _ = quota_position(args)
    if args.plan:
        return dict(proposal, status='PLAN_READY')
    C.require(args.plan_sha256 == proposal['planSha256'], 'R3_PLAN_DIGEST_CHANGED')
    native = I.native_switch()
    root, output = Path(args.install_root), Path(args.output_directory)
    version = proposal['versionAfter']
    new_root = U.version_root(root, version)
    report = dict(schema=U.SCHEMA, planSha256=args.plan_sha256, doNotRerunApply=True, **I.COUNTERS)
    with I.operation_locks(root, proposal['quotaOperationLocks']):
        with I.guard(args, proposal['lock']):
            fresh, composed, position = quota_position(args)
            C.require(fresh == proposal, SWITCH_DRIFT)
            result = quota_result(output, proposal, native)
            if position == 'RECEIPT':
                return C.document(native.custody(result, 0o600)[0])
            if position in ('SIGNED', 'CLAIMED'):
                durable_directory(output)
                durable_file(output / 'upgrade-claim.json', C.canonical(proposal),
                             temporary_directory=output.parent)
                paths = (Path(row['path']) for row in proposal['writes']['directories'])
                for path in sorted(paths, key=lambda p: (len(p.parts), p)):
                    durable_directory(path)
                for relative, raw in sorted(composed['documents'].items()):
                    durable_file(root / relative, raw)
                cfg = I.verify_publication(root, composed, code_root=new_root, require_no_epochs=False)
                I.command(cfg['pythonPath'], cfg['pythonSha256'],
                          ['-I', '-B', str(new_root / 'source' / C.RUNTIME), '--configuration',
                           str(new_root / 'runtime-configuration.json'), '--version'], 'R3_DIRECT_SMOKE_FAILED')
                fresh, _ = U.observe(args, published=True)
                C.require(U.comparable(fresh) == U.comparable(proposal), SWITCH_DRIFT)
            else:
                I.verify_publication(root, composed, code_root=new_root, require_no_epochs=False)
            if position == 'SWITCHED':
                # AFTER_RENAME may have failed before the primitive returned.
                # Never attempt the CAS again. Smoke and activation stay separate.
                native.sync(Path(args.wrapper).parent)
                report.update(status='SEMANTIC_PROVIDER_R3_UPGRADED_WAITING', phase='COMPLETE',
                              switchOutcome='REPLACED', reconciled=True, installRoot=str(root),
                              versionBefore=proposal['versionBefore'], versionAfter=version,
                              wrapperBefore=args.current_wrapper_sha256, wrapperAfter=proposal['wrapperProposed']['sha256'],
                              authorization=proposal['authorization'], configurationSha256=proposal['configurationSha256'],
                              unit=proposal['unit'], documentHashes={p: C.sha(b) for p, b in composed['documents'].items()})
                durable_file(result, C.canonical(report))
                return report
        if position in ('SIGNED', 'CLAIMED'):
            I.systemctl(args, 'stop', I.UNIT)
            I.service_readback(args, 'inactive')
            with I.guard(args, proposal['lock']):
                fresh, _ = U.observe(args, published=True)
                C.require(I.digest_plan(fresh) == proposal, SWITCH_DRIFT)
                temporary = I.UNIT_PATH.with_name('.' + I.UNIT + '.r3-upgrade-' + args.plan_sha256)
                durable_file(temporary, proposal['unit']['text'].encode('ascii'))
                expected = proposal['unitBefore']['text'].encode('ascii'), tuple(proposal['unitIdentity'])
                C.require(native.custody(I.UNIT_PATH, 0o600) == expected, SWITCH_DRIFT)
                os.replace(temporary, I.UNIT_PATH)
        native.sync(I.UNIT_PATH.parent)
        # Each primitive attempt has exclusive evidence. A previous attempt
        # can only be superseded after proving the old wrapper and inode.
        evidence = output
        if os.path.lexists(output / 'runtime-switch-claim.json'):
            evidence = Path(tempfile.mkdtemp(prefix='switch-', dir=output))
            native.sync(output)
        U.finish_upgrade(args, proposal, composed, report, evidence=evidence,
                         publish=lambda row: durable_file(result, C.canonical(row)))
        return report


def quota_readback(argv):
    # Reconstruct the switched publication under the same signed input pins.
    # This path never calls apply or writes the upgrade result.
    args = U.arguments(argv)
    output = Path(args.output_directory)
    native = I.native_switch()
    claim = C.document(native.custody(output / 'upgrade-claim.json', 0o600)[0])
    path = quota_result(output, claim, native)
    raw = native.custody(path, 0o600)[0]
    args.upgrade_receipt = binding(path, raw)
    result = C.document(raw)
    code = 'R3_QUOTA_SWITCH_UNPROVEN'
    C.require(I.digest_plan({k: v for k, v in claim.items() if k != 'planSha256'}) == claim
              and result['status'] == 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING'
              and result['switchOutcome'] == 'REPLACED'
              and result['planSha256'] == claim['planSha256']
              and result['authorization'] == claim['authorization']
              and result['wrapperAfter'] == claim['wrapperProposed']['sha256'], code)
    with I.module_scope():
        C.require(C.sha(native.custody(args.wrapper, 0o755)[0]) == result['wrapperAfter'], code)
        I.command(args.wrapper, result['wrapperAfter'], ['--version'], 'R3_WRAPPER_SMOKE_FAILED')
        root = Path(args.install_root)
        with I.operation_locks(root, claim['quotaOperationLocks']), I.guard(args, claim['lock']) as fd:
            state, composed = U.observe(args, published=True, unit_switched=True, switched=True)
            C.require(U.comparable(state) == U.comparable(claim)
                      and (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == tuple(claim['lock']['identity'][:2]), code)
            version = claim['versionAfter']
            I.verify_publication(root, composed, code_root=U.version_root(root, version), require_no_epochs=False)
            sup = C.document(composed['documents'][f'versions/{version}/{T2.SUPERVISOR}'])
            I.service_readback(args, 'active', sup, version, retained_history=True)
        proof = T2.quota_readback(args, claim, composed)
    C.require(proof['r3HeadSha256'] == claim['authorization']['sha256'], code)
    return dict(status=proof['status'], planSha256=claim['planSha256'], r3HeadSha256=proof['r3HeadSha256'])


def command(args):
    native = I.native_switch()
    reader = I.Reader()
    site = C.document(reader.read(args.site, args.site_sha256))
    release = site['schema'] in (SITE, ROW_SITE)
    effect = os.environ.get('OUF_R3_T2_QUOTA_EFFECT')
    if effect is not None:
        C.require(args.mode == 'plan' and 'OUF_R3_T2_QUOTA' in os.environ
                  and (effect, args.operation) in {('preflight', 'issue'), ('readback', 'upgrade')}, SITE_DRIFT)
    reconciliation = os.environ.get('OUF_R3_T2_RETURN_AUTHORIZATION_SHA256')
    if reconciliation is not None:
        C.require(site['schema'] == ROW_SITE and site['rowModel']['roles'] == STEP_B
                  and args.operation == 'upgrade' and args.sequence == site['rowModel']['forward']
                  and T2.D115.hashed(reconciliation), ISSUANCE)
    extra = {'rowModel'} if site['schema'] == ROW_SITE else set()
    if extra:
        C.require(args.mode != 'adopt-plan', SITE_DRIFT)
        if site['rowModel']['roles'] == STEP_B:
            extra.add('closedA')
    C.require(site.keys() == (SITE_KEYS | {'custody', 'image'} | extra if release else SITE_KEYS)
              and (release or site['schema'] == 'ouf.semantic-provider-r3-t2-book-site.v1'),
              SITE_DRIFT)
    if extra:
        model = site['rowModel']
        returning = args.sequence == model['return']
        C.require(ROW_FILES == C.DATA_INPUTS and ROW_SOURCES == {
            C.MANDATES, 'tools/semantic_provider_operation/authorization.py'}, T2.DRIFT)
        index, raw_base, settings = verify_row_transition(
            model['roles']['return' if returning else 'forward'], site, {'path': args.site, 'sha256': args.site_sha256},
            None, C.require, head=model['forward'] if returning else model['origin'],
            sequence=args.sequence, preparing=args.operation == 'prepare', hashes=reader.hashes,
            drained=args.operation != 'prepare' and effect != 'preflight', reconciling=reconciliation is not None)
    else:
        index = C.document(reader.bound(site['baseInputs']))
        C.require(index.keys() == {'schema', 'files', 'sources'}
                  and index['schema'] == 'ouf.semantic-provider-r3-inputs.v1', T2.DRIFT)
        raw_base = reader.bound(site['baseAuthorization'])
        settings = C.document(reader.bound(index['files']['settings']))
    base = C.A.validate(raw_base)
    args.quota = None
    if 'OUF_R3_T2_QUOTA' in os.environ:
        args.quota = C.document(os.environ['OUF_R3_T2_QUOTA'].encode('ascii'))
        quota_pair({'quotaPair': args.quota, 'rowRoles': site['rowModel']['roles']},
                   base['sequence'], site, C.require)
        reader.bound(args.quota['window'])
    install = Path(settings['installRoot'])
    origin = base['sequence']
    if not extra:
        C.require(raw_base == reader.read(install / 'authorization' / f'{origin}.json',
                                         C.sha(raw_base)), T2.DRIFT)
    if release:
        pair = T2.origin_pair(base)
        C.require(extra or origin not in LEGACY_EXCLUDED, SITE_DRIFT)
        C.require(T2.D115.hashed(site['originalCid']) and type(site['image']) is str
                  and T2.D115.IMAGE.fullmatch(site['image']), SITE_DRIFT)
        C.require(args.sequence in ((origin,) if args.operation == 'prepare' else pair), T2.DRIFT)
        C.require(C.DATA_INPUTS <= index['files'].keys(), T2.DRIFT)
        index['files'] = {key: index['files'][key] for key in C.DATA_INPUTS}
        index['sources'] = {key: index['sources'][key] for key in (
            C.MANDATES, 'tools/semantic_provider_operation/authorization.py')}
    else:
        C.require(origin == T2.ACTIVATION_BASE and args.operation != 'prepare'
                  and args.sequence in (origin + 1, origin + 2)
                  and T2.INPUT not in index['files'] and T2.D115.INPUT in index['files']
                  and C.input_set(index['files'], index['sources']), T2.DRIFT)
    if args.mode == 'adopt-plan':
        C.require(release and args.operation == 'issue', ADOPTION)
        return adoption(args, site, reader, index, base, settings)
    if release:
        home = I.output_directory(site['custody'], install, native, absent=False)
    else:
        home = I.V.absolute(os.environ['HOME'])
    I.V.private_directory(home)
    work = home / f'semantic-t2-{args.sequence}'
    if effect == 'preflight':
        C.require(args.sequence == pair[0] and not os.path.lexists(work), OCCUPIED)
        return quota_preflight(args, site, home, reader, index, base, settings)
    if reconciliation is not None:
        forward_emission(native, reader, work, install, site, args.site_sha256, base,
                         authorization=reconciliation)
        reader.verify()
    first_plan = args.operation == 'issue' and args.mode == 'plan' and not os.path.lexists(work)
    if release and (args.operation == 'prepare' or first_plan):
        freeze_release(args, site, home, reader, index, base, settings)
        if args.operation == 'prepare':
            return None
    elif first_plan:
        freeze(args, site, work, reader, index, base, settings)
    if release and args.operation == 'issue':
        available(install, *(pair if args.sequence == pair[0] else pair[1:]))
    I.V.private_directory(work)
    stored = C.document(native.custody(work / 'metadata.json', 0o600)[0])
    C.require(stored['siteSha256'] == args.site_sha256, 'R3_SEMANTIC_T2_SITE_DRIFT')
    path = work / 'inputs.json'
    raw = native.custody(path, 0o600)[0]
    if release:
        C.require(C.sha(raw) == stored['inputsSha256'], T2.DRIFT)
        if extra:
            selection = T2.selection(reader.bound(C.document(raw)['files'][T2.INPUT]), C.document)
            check_selection(site, args.site_sha256, selection)
            C.require(('quotaPair' in selection) == bool(args.quota), SITE_DRIFT)
            C.require(selection['base'] == base and selection['sequence'] == args.sequence, SITE_DRIFT)
        if args.sequence == pair[1] and not first_plan:
            _, profile, previous = forward_emission(native, reader, home / f'semantic-t2-{pair[0]}',
                                                      install, site, args.site_sha256, base)
            fields = C.document(raw)['files']
            selected = T2.selection(reader.bound(fields[T2.INPUT]), C.document)
            C.require(selected['forwardAuthorization'] == previous
                      and selected['forwardProfile'] == profile, ISSUANCE)
            reader.verify()
    common = [*pinned('inputs', binding(path, raw)),
              *options(install_root=install, issued_at=stored['issuedAt'], output_directory=work / args.operation),
              '--table-name', *(f"{r}={base['roles'][r]['tableName']}" for r in C.ROLES)]
    if args.quota:
        common.extend(pinned('window', args.quota['window']))
    if args.operation == 'issue':
        authority = C.document(reader.bound(site['authorityProfile']))
        specific = ['--supersede', *pinned('authority_profile', site['authorityProfile']),
                    *(part for value in authority['keyBindings'].values()
                      for part in options(private_key_path=value['path']))]
        entry = 'issue-semantic-provider-operation-authorization.py'
    else:
        docker = site['docker']
        owner = C.document(reader.bound(index['files']['coordinator']))
        specific = [*options(wrapper=site['wrapper'], current_wrapper_sha256=stored['wrapperSha256'],
                             lock=owner['commonLockFile'], docker_socket=docker['socket']),
                    *pinned('docker', docker), *pinned('systemctl', site['systemctl'])]
        entry = 'upgrade-semantic-provider-r3.py'
    mode = ['--plan'] if args.mode == 'plan' else ['--apply', '--plan-sha256', args.digest]
    if effect == 'readback':
        return quota_readback([*mode, *common, *specific])
    if args.quota and args.operation == 'upgrade':
        with I.module_scope():
            return quota_upgrade(U.arguments([*mode, *common, *specific]))
    return [sys.executable, '-I', '-B', str(ROOT / 'scripts' / entry), *mode, *common, *specific]


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--site', required=True)
    parser.add_argument('--site-sha256', required=True)
    parser.add_argument('sequence', type=int)
    parser.add_argument('operation', choices=('prepare', 'issue', 'upgrade'))
    parser.add_argument('mode', choices=('plan', 'apply', 'adopt-plan'))
    parser.add_argument('digest', nargs='?')
    parser.add_argument('adoption_sha256', nargs='?')
    parser.add_argument('archive_head', nargs='?')
    args = parser.parse_args()
    try:
        adopt = (args.mode == 'adopt-plan' and args.digest is not None
                 and T2.D115.hashed(args.adoption_sha256) and T2.D115.hashed(args.archive_head))
        book = (args.adoption_sha256 is None and (args.mode == 'plan' and args.digest is None
                or args.mode == 'apply' and T2.D115.hashed(args.digest)))
        C.require(sys.flags.isolated and sys.flags.dont_write_bytecode
                  and os.geteuid() == os.getegid() == 0 and (adopt or book)
                  and (args.operation != 'prepare' or args.mode == 'plan'),
                  'R3_SEMANTIC_T2_BOOK_ARGUMENTS')
        os.umask(0o077)
        argv = command(args)
        if adopt or isinstance(argv, dict):
            print(C.canonical(argv).decode('ascii'), flush=True)
            return 0
        if argv is None:
            print(C.canonical({'status': 'SEMANTIC_T2_ORIGIN_PREPARED',
                               'sequence': args.sequence}).decode('ascii'), flush=True)
            return 0
        os.execv(argv[0], argv)
    except Exception as error:
        print(C.canonical({'status': 'HELD', **error_fields(error)}).decode('ascii'), flush=True)
        return 1


if __name__ == '__main__':
    sys.exit(main())
