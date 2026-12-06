"""Recompose the signed D-115 cohort while selecting the Semantic T2 peer."""

from tools.semantic_provider_operation import authorization as A
from . import adapter_transition as D115, semantic_identity_v25 as S


INPUT = 'semanticT2'
DRIFT = 'R3_SEMANTIC_T2_BASE_DRIFT'
PEER = 'R3_SEMANTIC_T2_PEER_DRIFT'
require, canonical, sha = A.require, A.canonical, A.sha


def manifest(files, sources, input_set):
    return D115.INPUT in files and input_set(set(files) - {INPUT}, sources)


def selection(raw, document):
    value = document(raw)
    D115.exact(value, 'schema sequence base originalProfile originalCid selectedCid', DRIFT)
    require(value['schema'] == 'ouf.semantic-provider-r3-semantic-t2.v1'
            and type(value['sequence']) is int and value['sequence'] in (41, 42), DRIFT)
    base = A.validate(canonical(value['base']))
    require(base['sequence'] == 40 and base['decision'] == 'OPERATE', DRIFT)
    S.semantic_profile(value['originalProfile'])
    require(all(D115.hashed(value[key]) for key in ('originalCid', 'selectedCid'))
            and (value['selectedCid'] == value['originalCid']) == (value['sequence'] == 42), PEER)
    return value


def retained_roles(base, roles, lease):
    require(lease == base['lease'] and roles.keys() == base['roles'].keys(), DRIFT)
    for role, old in base['roles'].items():
        changed = {'admissionConfigurationSha256'}
        if role == 'southbound':
            changed.add('transportSha256')
        require(roles[role].keys() == old.keys()
                and all(roles[role][key] == old[key] for key in old.keys() - changed), DRIFT)


def check_head(raw, document, previous, sequence, supersedes):
    requested = selection(raw, document)
    base = requested['base']
    require(sequence == requested['sequence'] and previous['decision'] == 'OPERATE'
            and previous['sequence'] == sequence - 1 and sha(canonical(previous)) == supersedes, DRIFT)
    if sequence == 41:
        require(previous == base, DRIFT)
    else:
        require(previous['supersedes'] == sha(canonical(base))
                and previous['acceptanceSha256'] == base['acceptanceSha256'], DRIFT)
        retained_roles(base, previous['roles'], previous['lease'])


def compose(composer, inputs, version, sequence, supersedes, document):
    selected = selection(inputs['files'][INPUT], document)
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


def observe(composed, raw, document):
    value = selection(raw, document)
    prefix = f"versions/{value['sequence']}/supervisor/configuration.json"
    ingress = document(composed['documents'][prefix])['semanticIngress']
    first, frame = S.semantic_observe(ingress['profile'], ingress['commands'])
    second, _ = S.semantic_observe(ingress['profile'], ingress['commands'])
    require(frame['Id'] == value['selectedCid'] and first == second, PEER)
    return first
