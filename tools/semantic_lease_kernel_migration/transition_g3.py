"""D-114 transaction ordering, independent of the host and signing key."""
from pathlib import Path
from uuid import uuid4

from . import boot_dispatcher as boot
from . import g3_contract as g3
from . import g3_journal
from . import migration

SCHEMA = 'ouf.semantic-lease-kernel-transition.g3.v1'
RETURN = 'ouf.semantic-lease-kernel-return.g2.v1'
DRIFT = 'LEASE_KERNEL_TRANSITION_DRIFT'
STALE_SEAL = 'LEASE_KERNEL_REVERSE_SEAL_CHANGED'


fence_path = g3_journal.fence_path


def require_open(pointer, api=boot):
    return g3_journal.require_open(pointer, api)


def fence_token(plan):
    token = {'schema': plan['schema'], 'claim': plan['bindings']['claim'], 'planSha256': plan['planSha256']}
    if plan['schema'] == RETURN:
        token['forwardPlanSha256'] = plan['forward']['planSha256']
    return token


def fence_record(plan):
    return {**fence_token(plan), 'plan': plan}


def matches_fence(value, plan):
    return value == fence_token(plan) or value == fence_record(plan)


def durable_file(path, raw, api=boot, *, temporary_directory=None):
    """Publish complete bytes and finish a previous rename's missed fsync."""
    from .boot_runner_v3 import _rename_exclusive

    try:
        existing = api.private(path)
    except FileNotFoundError:
        temporary = (temporary_directory or path.parent) / ('.lease-transition-' + uuid4().hex)
        api.write_once(temporary, raw)
        _rename_exclusive(temporary, path)
    else:
        api.need(existing == raw, DRIFT)
    g3_journal.sync_verified(api, path, raw, DRIFT)
    if temporary_directory is not None:
        api.sync(temporary_directory)


def durable_directory(path, api=boot):
    if not g3_journal.make_directory(api, path):
        api.sync(path.parent)


def generation(owner):
    value = owner['kernel'].get('generation', 1)
    boot.need(type(value) is int and value in (1, 2, 3)
              and owner.get('generation', value) == value, DRIFT)
    return value


def role_bindings(head):
    return {role: (row['containerId'], row['tableName'])
            for role, row in head['authorization'].get('roles', {}).items()}


def check_head(head, owner_hash, owner):
    from tools.semantic_provider_operation import authorization

    lease = head['authorization']['lease']
    number = generation(owner)
    boot.need(head['decision'] == 'OPERATE' and lease['ownerConfigurationSha256'] == owner_hash
              and authorization.lease_generation(lease) == (3 if number == 3 else 2)
              and lease['leaseStructureHash'] == owner['expectedStructureHash'],
              'LEASE_KERNEL_R3_HEAD_KERNEL_MISMATCH')


def plan(io):
    """Observe and derive under the same locks used by all writers."""
    with io.locks():
        return _plan(io)


def _plan(io):
    source = io.source()
    boot.need(generation(source['owner']) == 2, DRIFT)
    check_head(source['head'], source['ownerSha256'], source['owner'])
    kernel = migration.generation_three(source['owner']['kernel'])
    template = io.template(kernel)
    footprint = g3.policy_footprint(template, source['nftProfile'])
    return migration.digest_plan({'schema': SCHEMA, 'source': source,
        'destination': kernel, 'footprint': footprint, 'bindings': io.bindings(),
        'startAuthorized': False, 'leaseAuthorized': False})


def approved(io, planned, digest):
    migration.validate_plan(planned)
    boot.need(planned['schema'] == SCHEMA and planned['planSha256'] == digest
              and planned['bindings'] == io.bindings(), DRIFT)


def after_head(planned, head, target):
    prior = planned['source']['head']
    boot.need(head['sequence'] == prior['sequence'] + 1 and head['authorization']['supersedes'] == prior['sha256'],
              'LEASE_KERNEL_R3_HEAD_NOT_SUCCESSOR')
    check_head(head, target['ownerSha256'], target['owner'])
    boot.need(head['authorization']['lease']['footprint'] == planned['footprint'], DRIFT)
    boot.need(role_bindings(head) == role_bindings(prior), DRIFT)


def successor(plan, head, target):
    if plan['schema'] == SCHEMA:
        after_head(plan, head, target)
        return
    before = plan['previousHead']
    boot.need(head['sequence'] == before['sequence'] + 1
              and head['authorization']['supersedes'] == before['sha256']
              and role_bindings(head) == role_bindings(before), 'LEASE_KERNEL_R3_HEAD_NOT_SUCCESSOR')
    check_head(head, target['ownerSha256'], target['owner'])


def stage(io, planned, digest):
    """Reserve the start/renewal fence and prepare the unsigned target."""
    with io.locks():
        approved(io, planned, digest)
        if not io.claimed(planned):
            boot.need(_plan(io) == planned, DRIFT)
            io.claim(planned)
        boot.need(io.head() == planned['source']['head'] and io.pointer() == planned['source']['pointer'], DRIFT)
        io.verify_fence(planned)
        return io.stage(planned)


def switch(io, planned, digest):
    """Select only a durable generation authorized by the current signed head."""
    with io.locks():
        approved(io, planned, digest)
        io.verify_fence(planned)
        target = io.staged(planned)
        head = io.head()
        after_head(planned, head, target)
        old = planned['source']['pointer']
        current = io.pointer()
        boot.need(current == old or current == io.candidate_pointer(planned), 'BOOT_POINTER_CHANGED')
        if current == old:
            io.confirm_retiring_g2(planned)
        io.confirm_head(head)
        new = io.generation_receipt(planned, target, head)
        io.confirm_selection(planned, target, new, head)
        # Confirm under the same locks as the issuer, immediately before CAS.
        boot.need(io.head() == head, 'LEASE_KERNEL_R3_HEAD_CHANGED')
        current = io.pointer()
        if current == old:
            io.cas_pointer(old, new)
        else:
            boot.need(current == new, 'BOOT_POINTER_CHANGED')
        io.confirm_pointer(new)
        return new


def finalize(io, planned, digest):
    """The retired pair may be deleted only after a coherent R3 upgrade."""
    with io.locks():
        approved(io, planned, digest)
        target = io.staged(planned)
        head = io.head()
        after_head(planned, head, target)
        io.confirm_head(head)
        pointer = io.pointer()
        io.confirm_selection(planned, target, pointer, head)
        io.confirm_pointer(pointer)
        io.verify_upgrade(planned, target, head)
        if not io.finalized(planned):
            io.verify_fence(planned)
            io.retire(planned)
            io.mark_finalized(planned, head, pointer)
        io.release_fence(planned)


def restore(io, planned, digest):
    """D-080 early return. A partial head is an error from the authenticated reader."""
    with io.locks():
        approved(io, planned, digest)
        boot.need(io.head() == planned['source']['head'], 'LEASE_KERNEL_REVERSE_SUCCESSOR_REQUIRED')
        boot.need(io.pointer() == planned['source']['pointer'], 'BOOT_POINTER_CHANGED')
        io.verify_original_g2(planned)
        if not io.restored(planned):
            boot.need(io.claimed(planned), DRIFT)
            io.verify_fence(planned)
            io.discard_staged_pair(planned)
            io.mark_restored(planned)
        io.release_fence(planned)


def return_plan(io, forward):
    with io.locks():
        return _return_plan(io, forward)


def _return_plan(io, forward, pending=None):
    approved(io, forward, forward['planSha256'])
    io.return_available()
    target = io.staged(forward)
    head = io.head()
    io.verify_return_history(forward, head, target)
    pointer = io.pointer()
    bindings = io.return_bindings()
    if 'rebootGuardSha256' in bindings:
        io.verify_return_entry_fence(forward, pending)
        boot.need(pointer == io.candidate_pointer(forward), 'BOOT_POINTER_CHANGED')
    boot.need(pointer in (forward['source']['pointer'], io.candidate_pointer(forward),
                          io.prior_return_pointer(forward)), 'BOOT_POINTER_CHANGED')
    io.verify_return_quiescence(forward, target, head)
    current = io.return_structure()
    if head['sequence'] > forward['source']['head']['sequence'] + 1:
        boot.need(current != head['authorization']['lease']['leaseStructureHash'],
                  'LEASE_KERNEL_REVERSE_SEAL_STILL_CURRENT')
    return migration.digest_plan({'schema': RETURN, 'previousHead': head, 'expectedPointer': pointer,
        'forward': forward, 'bindings': bindings, 'beforeStructure': current,
        'startAuthorized': False, 'leaseAuthorized': False})


def approve_return(io, plan, digest):
    migration.validate_plan(plan)
    forward = plan['forward']
    approved(io, forward, forward['planSha256'])
    boot.need(plan['schema'] == RETURN and plan['planSha256'] == digest
              and plan['bindings'] == io.return_bindings(), DRIFT)
    return forward


def stage_return(io, plan, digest):
    with io.locks():
        forward = approve_return(io, plan, digest)
        boot.need(io.head() == plan['previousHead'] and io.pointer() == plan['expectedPointer'], DRIFT)
        claimed = io.return_claimed(plan)
        if not claimed:
            boot.need(_return_plan(io, forward, plan) == plan, DRIFT)
        elif 'rebootGuardSha256' in plan['bindings']:
            io.verify_fence(plan)
        io.verify_return_quiescence(forward, io.staged(forward), plan['previousHead'])
        io.ensure_return_fence(forward, plan)
        if not claimed:
            io.claim_return(plan)
        return io.stage_return(plan)


def switch_return(io, plan, digest):
    with io.locks():
        forward = approve_return(io, plan, digest)
        io.verify_fence(plan)
        target = io.staged_return(plan)
        head = io.head()
        successor(plan, head, target)
        io.confirm_head(head)
        pointer = io.return_pointer(plan)
        old = plan['expectedPointer']
        boot.need(io.pointer() in (old, pointer), 'BOOT_POINTER_CHANGED')
        io.verify_return_quiescence(forward, io.staged(forward), head)
        boot.need(io.head() == head, 'LEASE_KERNEL_R3_HEAD_CHANGED')
        io.confirm_return_selection(plan, target, pointer)
        if io.pointer() == old:
            if old != pointer:
                io.cas_pointer(old, pointer)
        else:
            boot.need(io.pointer() == pointer, 'BOOT_POINTER_CHANGED')
        io.confirm_pointer(pointer)
        return pointer


def finalize_return(io, plan, digest):
    with io.locks():
        forward = approve_return(io, plan, digest)
        target, head = io.staged_return(plan), io.head()
        successor(plan, head, target)
        pointer = io.return_pointer(plan)
        boot.need(io.pointer() == pointer, 'BOOT_POINTER_CHANGED')
        io.confirm_head(head)
        io.confirm_return_selection(plan, target, pointer)
        io.verify_upgrade(plan, target, head)
        if not io.return_finalized(plan, head, pointer):
            io.verify_fence(plan)
            io.discard_staged_pair(forward)
            io.mark_return_finalized(plan, head, pointer)
        io.release_fence(plan)
