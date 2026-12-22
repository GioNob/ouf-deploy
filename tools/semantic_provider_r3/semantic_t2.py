"""Select the Semantic T2 peer over an authenticated R3 publication."""

from copy import deepcopy
from tools.privileged_executor.semantic_t2_install_books import LEGACY_EXCLUDED, row_commitment, row_projection, row_target
from pathlib import PurePosixPath
import re

from tools.semantic_authority_mandates import mandates as M
from tools.semantic_provider_operation import authorization as A
from . import adapter_transition as D115, semantic_identity_v25 as S


INPUT = 'semanticT2'
SNAPSHOT = 'semanticOrigin/'
RELEASE = 'ouf.semantic-provider-r3-semantic-t2.v2'
ROW_RELEASE = 'ouf.semantic-provider-r3-semantic-t2.v5'
ACTIVATION_BASE = 40
RUNTIME = 'runtime-configuration.json'
SUPERVISOR = 'supervisor/configuration.json'
SOUTHBOUND = 'documents/southbound/transport.json'
DRIFT = 'R3_SEMANTIC_T2_BASE_DRIFT'
PEER = 'R3_SEMANTIC_T2_PEER_DRIFT'
BOOT_REBIND = 'R3_SEMANTIC_T2_G3_BOOT_REBIND_REQUIRED'
require, canonical, sha = A.require, A.canonical, A.sha


def verify_acceptance_at_issuance(verifier, raw, signature_raw, issuer, installation, entity):
    """Verify a historical D-115 acceptance during adoption."""
    issued_at = M.decode(raw, 131072).get('issuedAt')
    M.require(type(issued_at) is int, 'ACCEPTANCE_ISSUED_AT_REQUIRED')
    M.require(all(M.identity(value) for value in (issuer, installation, entity)),
              'EXACT_AUTHENTICATION_SCOPE_REQUIRED')
    verifier.budget.check()
    now = M.instant(verifier.clock())
    M.require(M.instant(issued_at) <= now, 'ACCEPTANCE_ISSUED_IN_FUTURE')

    ledger = M.MandateLedger(verifier.anchor_binding, verifier.ledger_root, installation, entity,
                            verifier.clock, verifier.budget)
    ledger.refresh(now)
    view = ledger.view()
    M.require(view['anchor']['schema'] == M.B1B2_ANCHOR_SCHEMA, 'EXACT_B1B2_ANCHOR_REQUIRED')
    snapshot = ledger.snapshot()
    record = M.decode(signature_raw, 4096)
    role = 'ARTIFACT_ACCEPTANCE'
    M.require(set(record) == M.HEADER_FIELDS | {'signature'} and record['schema'] == M.SIGNATURE_SCHEMA
              and record['algorithm'] == 'Ed25519' and M.identity(record['keyRef'])
              and (record['role'], record['issuerRef'], record['installationRef'],
                   record['entityRef'], record['payloadHash']) == (role, issuer, installation, entity, sha(raw))
              and type(record['signature']) is str and re.fullmatch(r'[0-9a-f]{128}', record['signature']),
              'EXACT_DETACHED_SIGNATURE_REQUIRED')
    key_ref = record['keyRef']
    M.require(key_ref in view['keys'], 'ACTIVE_MANDATE_REQUIRED')
    mandate = ledger.at(key_ref, issued_at)
    M.require(role in mandate['roles'] and mandate['state'] == 'ACTIVE'
              and mandate['notBefore'] <= issued_at < mandate['expiresAt'],
              'ACCEPTANCE_MANDATE_AT_ISSUANCE_REQUIRED')
    M.require(not ledger.ever_revoked(key_ref), 'ACCEPTANCE_KEY_REVOKED')
    M.require(mandate['issuerRef'] == issuer, 'ACTIVE_MANDATE_REQUIRED')
    signature = bytes.fromhex(record.pop('signature'))
    verifier.verify(M.signing_bytes(raw, record), bytes.fromhex(mandate['publicKey']), signature)

    finished = M.instant(verifier.clock())
    M.require(finished >= now, 'MANDATE_CLOCK_REGRESSED')
    ledger.refresh(finished)
    M.require(ledger.snapshot() == snapshot, 'MANDATE_LEDGER_CHANGED_DURING_VERIFICATION')
    M.require(ledger.at(key_ref, issued_at) == mandate, 'ACTIVE_MANDATE_REQUIRED')
    verifier.budget.check()
    return True


def manifest(files, sources, input_set):
    if SNAPSHOT + RUNTIME in files:
        from .compose import DATA_INPUTS, MANDATES

        ordinary = {key for key in files if not key.startswith(SNAPSHOT)}
        if 'quotaMigration' in ordinary:
            from .compose import DATA_INPUTS_V25, SOURCE_INPUTS_V25
            return ordinary == DATA_INPUTS_V25 | {INPUT, 'quotaMigration'} and set(sources) == SOURCE_INPUTS_V25
        return ordinary == DATA_INPUTS | {INPUT, 'semanticProfile'} and set(sources) == {
            MANDATES, 'tools/semantic_provider_operation/authorization.py'}
    return D115.INPUT in files and input_set(set(files) - {INPUT}, sources)


def release_pair(origin):
    require(type(origin) is int and ACTIVATION_BASE < origin <= A.MAX_CHAIN - 2, DRIFT)
    return origin + 1, origin + 2


def origin_pair(base):
    require(base['decision'] == 'OPERATE', DRIFT)
    require(A.lease_generation(base['lease']) == 2, BOOT_REBIND)
    return release_pair(base['sequence'])


def selection(raw, document):
    value = document(raw)
    if value.get('schema') in (RELEASE, ROW_RELEASE):
        return release_selection(value)
    D115.exact(value, 'schema sequence base originalProfile originalCid selectedCid', DRIFT)
    require(value['schema'] == 'ouf.semantic-provider-r3-semantic-t2.v1'
            and type(value['sequence']) is int and value['sequence'] in (41, 42), DRIFT)
    base = A.validate(canonical(value['base']))
    require(base['sequence'] == 40 and base['decision'] == 'OPERATE', DRIFT)
    S.semantic_profile(value['originalProfile'])
    require(all(D115.hashed(value[key]) for key in ('originalCid', 'selectedCid'))
            and (value['selectedCid'] == value['originalCid']) == (value['sequence'] == 42), PEER)
    return value


def release_selection(value):
    row = value['schema'] == ROW_RELEASE
    require(row or value['schema'] == RELEASE, DRIFT)
    extra = ' rowModel direction role siteSha256' if row else ''
    if 'quotaPair' in value:
        extra += ' quotaPair'
        pair = value['quotaPair']
        D115.exact(pair, 'migrationSha256 southbound acceptanceSha256', DRIFT)
        require(row and 'imageChange' in value['rowModel']
                and all(D115.hashed(pin) for pin in pair.values()), DRIFT)
    if row and 'allocationSha256' in value:
        require(D115.hashed(value['allocationSha256']), DRIFT)
        extra += ' allocationSha256'
    D115.exact(value, 'schema sequence base originalProfile originalCid selectedCid '
               'forwardAuthorization forwardProfile' + extra, DRIFT)
    base = A.validate(canonical(value['base']))
    forward, returning = origin_pair(base)
    require(row or base['sequence'] not in LEGACY_EXCLUDED, DRIFT)
    sequence = value['sequence']
    require(type(sequence) is int and sequence in (forward, returning), DRIFT)
    original = S.semantic_profile(value['originalProfile'])
    if row:
        model = value['rowModel']
        row_commitment(model, require, original_cid=value['originalCid'])
        require(base['sequence'] == model['origin'] and D115.hashed(value['siteSha256'])
                and original['image'] == model['sourceImage']
                and original['configurationSha256'] == model['sourceSha256']
                and value['direction'] == ('forward' if sequence == forward else 'return')
                and value['role'] == model['roles'][value['direction']], DRIFT)
    provider = {row['containerId'] for row in base['roles'].values()}
    require(all(D115.hashed(value[key]) and value[key] not in provider
                for key in ('originalCid', 'selectedCid'))
            and (value['selectedCid'] == value['originalCid']) == (sequence == returning), PEER)
    if sequence == forward:
        require(value['forwardAuthorization'] is None and value['forwardProfile'] is None, DRIFT)
    else:
        prior = A.validate(canonical(value['forwardAuthorization']))
        require(prior['sequence'] == forward and prior['supersedes'] == sha(canonical(base)), DRIFT)
        if 'quotaPair' in value:
            quota_authorization(base, prior, value['quotaPair'])
        else:
            retained_authorization(base, prior)
        check_profile(original, S.semantic_profile(value['forwardProfile']), returning=False,
                      model=value.get('rowModel'), allocation=value.get('allocationSha256'))
    return value


def check_row_frame(frame, original, model):
    row_commitment(model, require, original_cid=frame['Id'])
    require(frame['Config']['Image'] == frame['Image'] == original['image'] == model['sourceImage']
            and S.semantic_configuration(frame)
            == original['configurationSha256'] == model['sourceSha256'], PEER)
    expected, present = row_target(frame, model['targetImage'], model['after'], model.get('ontopia'),
                                   model.get('additions'), require)
    require(present == model['present'], PEER)
    check_row_target(expected, model)


def check_row_target(frame, model):
    if 'imageChange' in model:
        require(frame['Config']['Image'] == model['imageChange']['target']['ci']['imageId'], PEER)
    if 'programs' in model:
        key = model['programs']['binding']
        require([v for v in frame['Config']['Env'] if v.startswith(key + '=')]
                == [key + '=' + model['additions']['env'][key]], PEER)
    require(S.semantic_configuration(row_projection(frame)) == model['targetSha256'], PEER)


def allocation_stamp(model, profile):
    """Bind the frozen, full R3 profile to the pre-CREATE delta checked on the live frame."""
    if profile['configurationSha256'] != model['targetSha256']:
        return sha(canonical({'targetSha256': model['targetSha256'], 'profile': profile}))


def check_profile(original, profile, *, returning, model=None, allocation=None):
    if model is not None:
        row_commitment(model, require)
        require(original['image'] == model['sourceImage']
                and original['configurationSha256'] == model['sourceSha256'], PEER)
        if returning:
            require(profile == original, PEER)
        else:
            require(profile == {**original, 'image': model['targetImage'],
                                'configurationSha256': profile['configurationSha256']}
                    and allocation == allocation_stamp(model, profile), PEER)
        return
    stable = original.keys() - {'image', 'configurationSha256'}
    require(all(profile[key] == original[key] for key in stable)
            and (profile == original if returning else profile['image'] != original['image']), PEER)


def retained_roles(base, roles, lease):
    require(lease == base['lease'] and roles.keys() == base['roles'].keys(), DRIFT)
    for role, old in base['roles'].items():
        changed = {'admissionConfigurationSha256'}
        if role == 'southbound':
            changed.add('transportSha256')
        require(roles[role].keys() == old.keys()
                and all(roles[role][key] == old[key] for key in old.keys() - changed), DRIFT)


def quota_readback(args, proposal, composed):
    from types import SimpleNamespace
    from tools.semantic_provider_routes import quota_migration as migration
    from .compose import RUNTIME as runtime_source

    payload = A.validate(composed['authorization'])
    version = payload['sequence']
    digest = proposal['compositionInputHashes']['quotaMigration']
    plan = migration.staged_plan(digest)
    roles = payload['roles']
    pins = SimpleNamespace(
        r3_version=version, window=args.window, window_sha256=args.window_sha256,
        migration_sha256=digest, acceptance_sha256=payload['acceptanceSha256'],
        adapter_cid=roles['adapter']['containerId'], southbound_cid=roles['southbound']['containerId'],
        r3_wrapper_sha256=proposal['wrapperProposed']['sha256'],
        r3_runtime_sha256=sha(composed['documents'][f'versions/{version}/source/{runtime_source}']),
        r3_configuration_sha256=proposal['configurationSha256'], r3_head_sha256=sha(composed['authorization']))
    if version == plan['predecessor']['r3']['version'] + 1:
        pins.upgrade_receipt = args.upgrade_receipt
        return migration.activate(pins)
    return migration.verify_return(pins)


def quota_pair_origin(files, base, pair, sequence, document):
    from tools.semantic_provider_routes.quota_migration import check_book_selection
    raw = files['quotaMigration']
    plan = document(raw)['plan']
    prior = plan['predecessor']
    require(sha(raw) == pair['migrationSha256']
            and prior['r3']['version'] == base['sequence']
            and prior['r3']['authorization']['sha256'] == sha(canonical(base))
            and prior['cids'] == {role: row['containerId'] for role, row in base['roles'].items()}
            and plan['predecessorAcceptanceSha256'] == base['acceptanceSha256']
            and plan['predecessorFramePolicySha256'] == base['roles']['southbound']['framePolicySha256']
            and plan['lease'] == base['lease'], 'R3_D107_PREDECESSOR_DRIFT')
    check_book_selection(plan, files['acceptance'], sequence)


def quota_transport(docs, emitted, sequence, pair, profile, forward, document):
    """Only the sibling binding and the Semantic declaration may change."""
    prefix = f'versions/{sequence}/'
    adapter = 'documents/adapter/transport.json'
    expected = document(docs[adapter])
    south = document(docs[SOUTHBOUND])
    if forward:
        siblings = [flow['peerIngress']['declaration'] for flow in expected['transport']
                    if flow['peerIngress']['kind'] == 'CREATED_CANDIDATE']
        require(len(siblings) == 1, DRIFT)
        policy = document(emitted[prefix + 'documents/southbound/frame-policy.json'])
        siblings[0].update(containerId=pair['southbound'], applicationHash=sha(canonical(policy['expectedOci'])))
        for flow in south['transport']:
            if flow['peerIngress']['kind'] == 'SEMANTIC_PROFILE':
                flow['peerIngress']['declaration'] = profile
    require(emitted[prefix + adapter] == canonical(expected)
            and emitted[prefix + SOUTHBOUND] == canonical(south), DRIFT)


def quota_authorization(base, payload, pair):
    south = payload['roles']['southbound']
    original = base['roles']['southbound']
    require(south['containerId'] == pair['southbound'] != original['containerId']
            and payload['acceptanceSha256'] == pair['acceptanceSha256'] != base['acceptanceSha256']
            and south['imageManifestDigest'] == original['imageManifestDigest']
            and south['tableName'] == original['tableName'], DRIFT)
    # The retained adapter's sibling declaration includes the new CID and OCI hash.
    adapter = dict(payload['roles']['adapter'], transportSha256=base['roles']['adapter']['transportSha256'])
    retained_authorization(base, {**payload, 'acceptanceSha256': base['acceptanceSha256'],
                                 'roles': {'adapter': adapter, 'southbound': original}})


def retained_authorization(base, payload):
    """Compare canonical bytes after removing only derived bindings and chain metadata."""
    def retained(value):
        body = {key: item for key, item in value.items() if key not in {
            'sequence', 'supersedes', 'issuedAt', 'runtimeConfigurationSha256', 'roles'}}
        body['roles'] = {
            role: {key: item for key, item in row.items()
                   if key != 'admissionConfigurationSha256'
                   and (role != 'southbound' or key != 'transportSha256')}
            for role, row in value['roles'].items()}
        return canonical(body)

    require(retained(base) == retained(payload), DRIFT)


def check_head(raw, document, previous, sequence, supersedes):
    requested = selection(raw, document)
    base = requested['base']
    require(sequence == requested['sequence'] and previous['decision'] == 'OPERATE'
            and previous['sequence'] == sequence - 1 and sha(canonical(previous)) == supersedes, DRIFT)
    if requested['schema'] in (RELEASE, ROW_RELEASE):
        expected = requested['forwardAuthorization'] or base
        require(canonical(previous) == canonical(expected), DRIFT)
    elif sequence == 41:
        require(previous == base, DRIFT)
    else:
        require(previous['supersedes'] == sha(canonical(base))
                and previous['acceptanceSha256'] == base['acceptanceSha256'], DRIFT)
        retained_roles(base, previous['roles'], previous['lease'])


def compose(composer, inputs, version, sequence, supersedes, document):
    selected = selection(inputs['files'][INPUT], document)
    if selected['schema'] in (RELEASE, ROW_RELEASE):
        return compose_release(inputs, selected, version, sequence, supersedes, document, composer)
    base = selected['base']
    require(version == sequence == selected['sequence'] and D115.hashed(supersedes)
            and (sequence != 41 or supersedes == sha(canonical(base))), DRIFT)
    files = {key: raw for key, raw in inputs['files'].items() if key != INPUT}
    original = selected['originalProfile']
    profile = S.semantic_profile(document(files['semanticProfile']))
    require(all(profile[key] == original[key] for key in original.keys() - {'image', 'configurationSha256'})
            and (profile == original if sequence == 42 else profile['image'] != original['image']), PEER)
    settings = document(files['settings'])
    require(settings['issuedAt'] >= base['issuedAt'], DRIFT)
    rebuilt = composer({**inputs, 'files': {**files, 'semanticProfile': canonical(original),
                       'settings': canonical({**settings, 'issuedAt': base['issuedAt']})}},
                       40, sequence=40, supersedes=base['supersedes'])
    require(rebuilt['authorization'] == canonical(base), DRIFT)
    result = composer({**inputs, 'files': files}, version, sequence=sequence, supersedes=supersedes,
                      _semantic_t2_base=base)
    payload = A.validate(result['authorization'])
    retained_roles(base, payload['roles'], payload['lease'])
    require(payload['acceptanceSha256'] == base['acceptanceSha256'], DRIFT)
    suffix = 'documents/southbound/transport.json'
    old = document(rebuilt['documents'][f'versions/40/{suffix}'])
    gates = [flow['peerIngress'] for flow in old['transport']
             if flow['peerIngress']['kind'] == 'SEMANTIC_PROFILE']
    require(len(gates) == 1 and gates[0]['declaration'] == original, DRIFT)
    gates[0]['declaration'] = profile
    require(canonical(old) == result['documents'][f'versions/{version}/{suffix}'], DRIFT)
    result['inputHashes'][INPUT] = sha(inputs['files'][INPUT])
    return result


def ingress_gate(transport, profile):
    gates = [flow['peerIngress'] for flow in transport
             if flow['peerIngress']['kind'] == 'SEMANTIC_PROFILE']
    require(len(gates) == 1 and gates[0]['declaration'] == profile, PEER)
    return gates[0]


def publication(root, base, load, document):
    """Walk only the files committed by the signed runtime and its closed bindings."""
    from .compose import RUNTIME as RUNTIME_SOURCE

    prefix = f"{root}/versions/{base['sequence']}/"
    docs = {}

    def read(name, digest):
        path = PurePosixPath(name)
        require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name,
                DRIFT)
        if name not in docs:
            docs[name] = load(name, digest)
        require(sha(docs[name]) == digest, DRIFT)
        return docs[name]

    def bound(binding, name=None):
        path = binding['path']
        require(path.startswith(prefix), DRIFT)
        relative = path.removeprefix(prefix)
        require(name is None or name == relative, DRIFT)
        return read(relative, binding['sha256'])

    def sources(config):
        require(config['sourceRoot'] == prefix + 'source', DRIFT)
        for path, digest in config['sourceHashes'].items():
            read('source/' + path, digest)

    cfg = document(read(RUNTIME, base['runtimeConfigurationSha256']))
    read('source/' + RUNTIME_SOURCE, cfg['sourceHash'])
    for role, row in base['roles'].items():
        cid = row['containerId']
        require(cfg['candidates'][cid]['role'] == role
                and cfg['admissionConfigurations'][cid]['sha256']
                == row['admissionConfigurationSha256'], DRIFT)
        broker = document(bound(cfg['admissionConfigurations'][cid], f'broker/{role}.json'))
        require(broker['role'] == role and broker['containerId'] == cid, DRIFT)
        for field, stamp, filename in (
            ('framePolicyBinding', 'framePolicySha256', 'frame-policy.json'),
            ('rootfsSealBinding', 'rootfsSealSha256', 'rootfs-seal.json'),
            ('transportBinding', 'transportSha256', 'transport.json'),
            ('preparerTemplate', None, 'preparer-template.json'),
        ):
            binding = broker[field]
            require(stamp is None or binding['sha256'] == row[stamp], DRIFT)
            bound(binding, f'documents/{role}/{filename}')
        sources(broker)
        bound(broker['operation']['mandatesModule'])
        bound(broker['creationFrameObserverBinding']['source'])
    for key in ('authorizationModule', 'epochsModule'):
        bound(cfg[key])
    for key in ('admission', 'driver'):
        bound({'path': cfg[key + 'Path'], 'sha256': cfg[key + 'Sha256']})
    bound(cfg['operation']['mandatesModule'])
    bound(cfg['leaseQuiesce']['entrypoint'])
    sup = document(bound(cfg['leaseQuiesce']['configuration'], SUPERVISOR))
    sources(sup)
    bound(sup['mandatesModule'])
    dns = sup['coordinator']['dnsProfile']
    require(dns['sha256'] == base['lease']['dnsProfileSha256'], DRIFT)
    bound(dns, 'supervisor/dns-profile.json')
    return docs


def successor(docs, root, base, sequence, supersedes, issued, original, profile, document):
    old, new = (f'{root}/versions/{number}' for number in (base['sequence'], sequence))
    documents = docs.copy()

    def put(name, value):
        raw = documents[name] = canonical(value)
        return sha(raw)

    def rebase(container, *keys):
        for key in keys:
            path = container[key]
            require(path.startswith(old + '/'), DRIFT)
            container[key] = new + path.removeprefix(old)

    transport = document(docs[SOUTHBOUND])
    template = document(docs['documents/southbound/preparer-template.json'])
    candidate = template['candidate']
    require(canonical({key: candidate[key] for key in transport}) == docs[SOUTHBOUND], DRIFT)
    ingress_gate(transport['transport'], original)['declaration'] = profile
    ingress_gate(candidate['transport'], original)['declaration'] = profile
    put('documents/southbound/preparer-template.json', template)
    transport_sha = put(SOUTHBOUND, transport)

    sup = document(docs[SUPERVISOR])
    rebase(sup, 'sourceRoot')
    rebase(sup['mandatesModule'], 'path')
    rebase(sup['coordinator']['dnsProfile'], 'path')
    ingress = sup['semanticIngress']
    south = base['roles']['southbound']
    require(ingress['profile'] == original and ingress['containerId'] == south['containerId']
            and ingress['table'] == south['tableName'], PEER)
    ingress['profile'] = profile
    cfg = document(docs[RUNTIME])
    rebase(cfg, 'admissionPath', 'driverPath')
    for bound in (cfg['authorizationModule'], cfg['epochsModule'],
                  cfg['operation']['mandatesModule'],
                  *cfg['leaseQuiesce'].values(), *cfg['admissionConfigurations'].values()):
        rebase(bound, 'path')
    cfg['leaseQuiesce']['configuration']['sha256'] = put(SUPERVISOR, sup)
    roles = deepcopy(base['roles'])
    for role, row in roles.items():
        name = f'broker/{role}.json'
        broker = document(docs[name])
        rebase(broker, 'sourceRoot')
        for bound in (broker['operation']['mandatesModule'],
                      broker['creationFrameObserverBinding']['source'],
                      broker['creationFrameObserverBinding']['configuration'],
                      *(broker[key] for key in ('framePolicyBinding', 'rootfsSealBinding',
                                                'transportBinding', 'preparerTemplate'))):
            rebase(bound, 'path')
        if role == 'southbound':
            broker['transportBinding']['sha256'] = row['transportSha256'] = transport_sha
            broker['preparerTemplate']['sha256'] = sha(
                documents['documents/southbound/preparer-template.json'])
        digest = put(name, broker)
        cfg['admissionConfigurations'][row['containerId']]['sha256'] = digest
        row['admissionConfigurationSha256'] = digest
    payload = {**base, 'sequence': sequence, 'supersedes': supersedes, 'issuedAt': issued,
               'roles': roles, 'runtimeConfigurationSha256': put(RUNTIME, cfg)}
    raw = canonical(payload)
    retained_authorization(base, A.validate(raw))
    return raw, documents


def compose_release(inputs, selected, version, sequence, supersedes, document, composer=None):
    files = inputs['files']
    base = selected['base']
    settings = document(files['settings'])
    original = selected['originalProfile']
    profile = S.semantic_profile(document(files['semanticProfile']))
    previous = selected['forwardAuthorization'] or base
    check_head(files[INPUT], document, previous, sequence, supersedes)
    scope = ('installationRef', 'entityRef', 'issuerRef')
    require(version == sequence and settings['issuedAt'] >= previous['issuedAt']
            and all(settings[key] == base[key] for key in scope)
            and settings.get('compositionCeiling') == base.get('compositionCeiling')
            and settings['tableNames'] == {r: row['tableName'] for r, row in base['roles'].items()}
            and sha(files['acceptance']) == (selected['quotaPair']['acceptanceSha256']
                if 'quotaPair' in selected and previous is base else base['acceptanceSha256'])
            and sha(files['coordinator']) == base['lease']['ownerConfigurationSha256'], DRIFT)
    root = settings['installRoot']
    docs = publication(root, base, lambda name, _: files[SNAPSHOT + name], document)
    declared = {key.removeprefix(SNAPSHOT) for key in files if key.startswith(SNAPSHOT)}
    require(declared == docs.keys(), DRIFT)
    check_profile(original, profile, returning=previous is not base, model=selected.get('rowModel'),
                  allocation=selected.get('allocationSha256'))
    require(('quotaPair' in selected) == ('quotaMigration' in files), DRIFT)
    if 'quotaPair' in selected:
        pair = selected['quotaPair']
        quota_pair_origin(files, base, pair, sequence, document)
        ingress_gate(document(docs[SOUTHBOUND])['transport'], original)
        ordinary = {k: v for k, v in files.items() if k != INPUT and not k.startswith(SNAPSHOT)}
        result = composer({**inputs, 'files': ordinary}, version, sequence=sequence, supersedes=supersedes)
        payload = A.validate(result['authorization'])
        if previous is base:
            quota_authorization(base, payload, pair)
        else:
            retained_authorization(base, payload)
        emitted = result['documents']
        quota_transport(docs, emitted, sequence, pair, profile, previous is base, document)
        require(document(emitted[f'versions/{sequence}/{SUPERVISOR}'])['semanticIngress']['profile'] == profile, PEER)
        result['inputHashes'].update({k: sha(v) for k, v in files.items()})
        result['audit']['originAuthorizationSha256'] = sha(canonical(base))
        return result
    if previous is not base:
        forward, _ = successor(docs, root, base, previous['sequence'], previous['supersedes'],
                               previous['issuedAt'], original, selected['forwardProfile'], document)
        require(forward == canonical(previous), DRIFT)
    raw, emitted = successor(docs, root, base, sequence, supersedes, settings['issuedAt'],
                             original, profile, document)
    documents = {f'versions/{version}/{name}': content for name, content in emitted.items()}
    folders = {str(parent) for name in documents for parent in PurePosixPath(name).parents
               if str(parent) != '.'}
    auth_path = f'authorization/{sequence}'
    return {'documents': documents, 'authorization': raw,
            'hashes': {**{name: sha(content) for name, content in documents.items()},
                       auth_path + '.json': sha(raw)},
            'inputHashes': {**{k: sha(v) for k, v in files.items()},
                            **{'repository/' + k: sha(v) for k, v in inputs['sources'].items()}},
            'audit': {'originAuthorizationSha256': sha(canonical(base))},
            'layout': {'installRoot': root, 'directories0700': sorted(folders),
                       'files0600': sorted([*documents, auth_path + '.json',
                                            auth_path + '.signature.json'])}}


def observe(composed, raw, document):
    value = selection(raw, document)
    prefix = f"versions/{value['sequence']}/supervisor/configuration.json"
    ingress = document(composed['documents'][prefix])['semanticIngress']
    first, frame = S.semantic_observe(ingress['profile'], ingress['commands'])
    second, _ = S.semantic_observe(ingress['profile'], ingress['commands'])
    require(frame['Id'] == value['selectedCid'] and first == second, PEER)
    if value.get('direction') == 'forward':
        check_row_target(frame, value['rowModel'])
    return first
