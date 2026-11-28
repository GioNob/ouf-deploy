"""Publish the D-107 data file and retain byte-exact return snapshots."""

import os
from pathlib import Path
import re
import secrets
import stat

from . import custody as C
from .routes import canonical, decode, require, sha


ROOT = Path('/etc/ouf/deploy-snapshots/semantic-provider-quota-d107')
DATA = 'quota.json'
LIMIT = 128
METADATA = (0, 0, 0o444)
PREFIX = 'gateway.rateLimits.semanticProvider.'
FIELDS = {'count': 1000, 'timeWindowSeconds': 3600}
HEX = re.compile('[0-9a-f]{64}')
RELEASE = re.compile('[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')


def quota(value):
    require(type(value) is dict and set(value) == set(FIELDS)
            and all(type(value[key]) is int and 1 <= value[key] <= maximum
                    for key, maximum in FIELDS.items()), 'QUOTA_INVALID')
    return value


def quota_bytes(raw):
    # Match the reader's wire grammar, including its whitespace and size bound.
    require(0 < len(raw) <= LIMIT and re.fullmatch(rb'[\x20\t\r\n{}",:A-Za-z0-9]+', raw),
            'QUOTA_INVALID')
    return quota(decode(raw))


def profile(path, digest):
    require(HEX.fullmatch(digest), 'PROFILE_SHA256_REQUIRED')
    document = decode(C.read(path, digest))
    values = document['gateway']['values']
    require(type(values) is dict and all(PREFIX + key in values for key in FIELDS), 'QUOTA_PROFILE_REQUIRED')
    return quota({key: values[PREFIX + key] for key in FIELDS})


def encoded(value):
    return canonical(quota(value)) + b'\n'


def read_data(root):
    raw = C.read(root / 'data' / DATA, metadata=METADATA, limit=LIMIT)
    quota_bytes(raw)
    return raw


def describe(raw):
    return {'sha256': sha(raw), 'quota': quota_bytes(raw)}


def publish(path, raw, scratch, *, metadata=C.PRIVATE):
    C.write_once(scratch, raw, metadata)
    os.replace(scratch, path)
    C.sync_dir(path.parent)
    if scratch.parent != path.parent:
        C.sync_dir(scratch.parent)
    require(C.read(path, sha(raw), metadata=metadata) == raw, 'QUOTA_READBACK_MISMATCH')


def transaction(root, release):
    require(type(release) is str and RELEASE.fullmatch(release), 'QUOTA_RELEASE_ID_INVALID')
    return root / 'releases' / release


def snapshot(root, release):
    folder = transaction(root, release)
    C.directory(folder, private=True)
    record = decode(C.read(folder / 'snapshot.json'))
    before = C.read(folder / 'before', limit=LIMIT)
    after = C.read(folder / 'after', limit=LIMIT)
    require(record['release'] == release and record['before'] == describe(before)
            and record['after'] == describe(after), 'QUOTA_SNAPSHOT_DRIFT')
    return folder, record, before, after


def result(folder, record, status):
    receipt = {'status': status, **record}
    path = folder / 'result.json'
    if os.path.lexists(path):
        require(decode(C.read(path)) == receipt, 'QUOTA_RECEIPT_DRIFT')
    else:
        publish(path, canonical(receipt) + b'\n', folder / ('receipt-' + secrets.token_hex(8)))
    return receipt


def execute(action, *, root=ROOT, release=None, expected=None, profile_path=None, profile_sha=None,
            returned=None, readback=None):
    folder = transaction(root, release) if action in ('apply', 'return', 'reconcile') else None
    C.directory(root, private=True)
    C.directory(root / 'releases', private=True)
    with C.locked(root / 'lock'):
        if action in ('apply', 'return'):
            require(not os.path.lexists(folder), 'QUOTA_RELEASE_ID_EXISTS')
        # Written only after the governed activation has verified the installed mount and R3 head.
        activation = decode(C.read(root / 'active.json'))
        require(activation.get('status') == 'QUOTA_ACTIVATED', 'QUOTA_MIGRATION_REQUIRED')
        head_path = root / 'head.json'
        head = decode(C.read(head_path))
        live = read_data(root)
        if readback is not None:
            readback(activation, live)
        if head is None:
            require(describe(live) == activation['initial'], 'QUOTA_INITIAL_DRIFT')
        else:
            current, record, before, after = snapshot(root, head)
            complete = os.path.lexists(current / 'result.json')
            if action == 'reconcile':
                require(release == head, 'QUOTA_RELEASE_HEAD_CHANGED')
                if live == after:
                    C.sync_dir(root / 'data')
                    C.sync_dir(current)
                    return result(current, record, 'QUOTA_PUBLISHED')
                require(live == before, 'QUOTA_LIVE_DRIFT')
                receipt = result(current, record, 'QUOTA_UNCHANGED_AFTER_INTERRUPTION')
                publish(head_path, canonical(record['parent']) + b'\n',
                        current / ('reconciled-head-' + secrets.token_hex(8)))
                return receipt
            require(complete, 'QUOTA_RECONCILIATION_REQUIRED')
            require(live == after and decode(C.read(current / 'result.json')) ==
                    {'status': 'QUOTA_PUBLISHED', **record}, 'QUOTA_LIVE_DRIFT')
        if action == 'read':
            return {'status': 'QUOTA_OBSERVED', 'release': head, **describe(live)}
        require(expected is not None and sha(live) == expected, 'QUOTA_PREDECESSOR_DRIFT')
        if action == 'return':
            require(head is not None and head == returned, 'QUOTA_RETURN_HEAD_CHANGED')
            updated = before
        else:
            require(action == 'apply', 'QUOTA_ACTION_INVALID')
            updated = encoded(profile(profile_path, profile_sha))
        if updated == live:
            return {'status': 'QUOTA_UNCHANGED', 'release': head, **describe(live)}
        folder.mkdir(mode=0o700)
        C.sync_dir(folder.parent)
        record = {'release': release, 'parent': head, 'before': describe(live), 'after': describe(updated)}
        if action == 'apply':
            record['profileSha256'] = profile_sha
        else:
            record['returnedRelease'] = returned
        C.write_once(folder / 'before', live)
        C.write_once(folder / 'after', updated)
        C.write_document(folder / 'snapshot.json', record)
        publish(head_path, canonical(release) + b'\n', folder / 'pending-head')
        require(read_data(root) == live, 'QUOTA_PREDECESSOR_DRIFT')
        # The private journal is outside the mounted directory. Both are on the
        # same filesystem, so rename exposes only complete data to APISIX.
        publish(root / 'data' / DATA, updated, folder / 'next', metadata=METADATA)
        require(read_data(root) == updated, 'QUOTA_READBACK_MISMATCH')
        if readback is not None:
            readback(activation, updated)
        return result(folder, record, 'QUOTA_PUBLISHED')


def mounted_readback(activation, raw, *, docker=None):
    """Read from the running process's mount namespace, without a container exec."""
    docker = C.Docker() if docker is None else docker
    cid = activation['cids']['southbound']
    target = activation['dataMountTarget']
    frame = docker.inspect(cid)
    state = frame['State']
    pid = state['Pid']
    require(state['Running'] is True and state['Status'] == 'running'
            and type(pid) is int and pid > 1, 'QUOTA_SOUTHBOUND_NOT_RUNNING')
    rows = [row for row in frame['Mounts'] if row['Destination'] == target]
    require(len(rows) == 1 and rows[0]['Type'] == 'bind' and rows[0]['RW'] is False
            and rows[0]['Source'] == str(ROOT / 'data'), 'QUOTA_RUNTIME_MOUNT_DRIFT')
    source = C.directory(ROOT / 'data')
    path = Path('/proc') / str(pid) / 'root' / target.lstrip('/')
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(os.fstatvfs(fd).f_flag & os.ST_RDONLY
                and (info.st_dev, info.st_ino) == (source.st_dev, source.st_ino), 'QUOTA_RUNTIME_INODE_DRIFT')
        child = os.open(DATA, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            entry = os.fstat(child)
            require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1 and entry.st_size == len(raw)
                    and (entry.st_uid, entry.st_gid, stat.S_IMODE(entry.st_mode)) == METADATA
                    and os.read(child, LIMIT + 1) == raw
                    and C.identity(entry) == C.identity(os.fstat(child)) == C.identity(
                        os.stat(DATA, dir_fd=fd, follow_symlinks=False)), 'QUOTA_RUNTIME_READBACK_MISMATCH')
        finally:
            os.close(child)
        after = docker.inspect(cid)['State']
        require(after['Running'] is True and after['Pid'] == pid and after['StartedAt'] == state['StartedAt']
                and os.path.samestat(info, (ROOT / 'data').lstat()),
                'QUOTA_RUNTIME_GENERATION_CHANGED')
    finally:
        os.close(fd)
