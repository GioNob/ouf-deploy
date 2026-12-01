"""Composition and custody checks for the D-114 staged lease owner."""
from pathlib import Path, PurePosixPath

from tools.semantic_lease_kernel_migration import boot_dispatcher as boot, migration, transition_g3 as T
from tools.semantic_provider_operation import authorization as A

PLAN = 'leaseTransitionPlan'
STAGE = 'leaseTransitionStage'
INPUTS = {PLAN, STAGE}
DRIFT = 'R3_LEASE_TRANSITION_BINDING_DRIFT'


def describe(data, owner_hash):
    plan, stage, settings = data[PLAN], data[STAGE], data['settings']
    migration.validate_plan(plan)
    inverse = plan['schema'] == T.RETURN
    A.require(inverse or plan['schema'] == T.SCHEMA, DRIFT)
    forward = plan['forward'] if inverse else plan
    migration.validate_plan(forward)
    A.require(forward['schema'] == T.SCHEMA, DRIFT)
    original = forward['source']['owner']
    A.require(T.generation(original) == 2, DRIFT)
    source_head = forward['source']['head']
    T.check_head(source_head, forward['source']['ownerSha256'], original)
    A.require(boot.digest(original) == forward['source']['ownerSha256'], DRIFT)
    previous = plan['previousHead'] if inverse else source_head
    owner = data['coordinator']
    claim = PurePosixPath(plan['bindings']['claim'])
    generation = PurePosixPath(plan['bindings']['generation'])
    pointer = PurePosixPath(forward['bindings']['pointer'])
    owner_path = str(generation / 'coordinated-configuration.json')
    expected_stage = {'schema': plan['schema'], 'planSha256': plan['planSha256'],
                      'owner': owner, 'ownerPath': owner_path, 'ownerSha256': owner_hash}
    if inverse:
        A.require(A.HEX64.fullmatch(stage.get('receiptSha256', '')), DRIFT)
        expected_stage['receiptSha256'] = stage['receiptSha256']
    A.require(all(p.is_absolute() and '..' not in p.parts for p in (claim, generation, pointer))
              and stage == expected_stage
              and forward['bindings']['r3']['install_root'] == settings['installRoot']
              and settings['coordinatorBinding'] == {'path': owner_path, 'sha256': owner_hash}
              and owner['journalFile'] == str(generation / 'coordination-journal.json')
              and owner['binding'] == {'transactionId': plan['planSha256'],
                  'configurationHash': boot.digest({k: v for k, v in owner.items() if k != 'binding'}),
                  'leaseStructureHash': owner['expectedStructureHash']}, DRIFT)
    changed = {'journalFile', 'expectedStructureHash', 'binding'}
    if inverse:
        A.require({k: v for k, v in owner.items() if k not in changed} ==
                  {k: v for k, v in original.items() if k not in changed}, DRIFT)
        first = source_head['sequence'] + 1
        A.require(previous['sequence'] >= first, DRIFT)
        lease = previous['authorization']['lease']
        if previous['sequence'] == first:
            A.require(A.lease_generation(lease) == 3 and lease['footprint'] == forward['footprint']
                      and previous['authorization']['supersedes'] == source_head['sha256'], DRIFT)
        else:
            A.require(A.lease_generation(lease) == 2, DRIFT)
    else:
        A.require(type(owner.get('generation')) is int and owner['generation'] == 3
                  and owner['kernel'] == forward['destination']
                  == migration.generation_three(original['kernel'])
                  and owner['predecessorTableName'] == original['kernel']['tableName']
                  and owner['expectedStructureHash'] == forward['footprint']
                  and owner['nftProfile'] == forward['source']['nftProfile']
                  and all(owner[k] == original[k] for k in ('commonLockFile', 'nftPath', 'nftSha256', 'dns'))
                  and owner['authorizationDirectory'] == settings['installRoot'] + '/authorization', DRIFT)
    A.require(T.role_bindings(previous) == T.role_bindings(source_head)
              and settings['tableNames'] == {r: name for r, (_, name) in T.role_bindings(previous).items()}, DRIFT)
    return {'plan': plan, 'stage': stage, 'forward': forward, 'previous': previous,
            'claim': str(claim), 'pointer': str(pointer),
            'wrapper': forward['bindings']['r3']['wrapper']}


def from_files(files, document):
    return describe({name: document(files[name]) for name in (*INPUTS, 'settings', 'coordinator')},
                    A.sha(files['coordinator']))


def fence(transition):
    plan = transition['plan']
    value = {'schema': plan['schema'], 'claim': transition['claim'], 'planSha256': plan['planSha256']}
    if plan['schema'] == T.RETURN:
        value['forwardPlanSha256'] = transition['forward']['planSha256']
    return value


def verify_staging(transition, files, *, issuing=False, payload_pending=False):
    """Read immutable stage bytes and, before issuance, the exact held fence."""
    plan, stage = transition['plan'], transition['stage']
    claim = Path(transition['claim'])
    for path, raw in ((claim / 'plan.json', files[PLAN]), (claim / 'staged.json', files[STAGE]),
                      (Path(stage['ownerPath']), files['coordinator'])):
        A.require(boot.private(path, A.sha(raw)) == raw, DRIFT)
    if not issuing:
        return
    pointer = transition['pointer']
    A.require(boot.document(boot.private(T.fence_path(pointer))) == fence(transition), DRIFT)
    expected = plan['expectedPointer'] if plan['schema'] == T.RETURN else plan['source']['pointer']
    A.require(boot.private(pointer) == expected.encode('ascii'), 'BOOT_POINTER_CHANGED')
    if plan['schema'] == T.RETURN and not payload_pending:
        owner = stage['owner']
        path = Path(stage['ownerPath']).parent / 'generation-receipt.json'
        receipt = boot.document(boot.private(path, stage['receiptSha256']))
        A.require(receipt['generation'] == 2 and receipt['configurationHash'] == stage['ownerSha256']
                  and receipt['migrationPlanSha256'] == plan['planSha256'], DRIFT)
        migration.quiesced(owner, boot.document(boot.private(owner['journalFile'])))
        nft = {'path': owner['nftPath'], 'sha256': owner['nftSha256']}
        pair = boot.tables(nft, owner['kernel']['tableName'])
        A.require(pair is not None, T.STALE_SEAL)
        boot.empty(pair)
        A.require(boot.digest(boot.structure(pair)) == owner['expectedStructureHash'], T.STALE_SEAL)
