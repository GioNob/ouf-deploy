"""Summarize effects from strace on the VM plan and its descendants."""
from collections import Counter
from contextlib import ExitStack, contextmanager
import os
from os import stat
import re
from stat import S_ISREG, S_ISSOCK


WRITES = {'write', 'writev', 'pwrite64', 'pwritev', 'pwritev2', 'sendto', 'sendmsg', 'sendmmsg'}
OPEN = {'open', 'openat', 'openat2'}
FILE_CHANGES = {'creat', 'mkdir', 'mkdirat', 'rmdir', 'unlink', 'unlinkat', 'rename', 'renameat',
                'renameat2', 'link', 'linkat', 'symlink', 'symlinkat', 'chmod', 'fchmodat', 'fchmodat2',
                'chown', 'lchown', 'fchownat', 'truncate', 'mknod', 'mknodat', 'utime', 'utimes',
                'futimesat', 'utimensat', 'setxattr', 'lsetxattr', 'removexattr', 'lremovexattr'}
FD_CHANGES = {'close', 'close_range', 'dup2', 'dup3'}
TRACE = ','.join(('%file', 'fstat', 'memfd_create', 'connect', 'clone', 'clone3', 'exit', 'exit_group',
                  *sorted(FD_CHANGES | WRITES)))
QUOTED = re.compile(r'"([^"\\]*)"')
DESCRIPTOR_EXEC = re.compile(r'/proc/(self|[1-9][0-9]*)/fd/([0-9]+)')
EXEC_AT = re.compile(r'^(\d+)(?:<[^>]+>[^,]*)?, "", .*\bAT_EMPTY_PATH\) = 0$')
FD_STAT = re.compile(r'\bst_dev=makedev\((\w+), (\w+)\), st_ino=(\d+)\b')
ANONYMOUS_EXECUTABLES = {'ouf-g3-observer', 'ouf-g3-executable'}
UNIX_FD = re.compile(r'^\d+<UNIX-STREAM:\[(\d+)')
UNIX_PATH = re.compile(r'\bsun_path="([^"\\]+)"')
MODE = re.compile(r'\bO_(?:WRONLY|RDWR|CREAT|TRUNC|TMPFILE)\b')
TEMP_DIR = r'/tmp/ouf-mandate-verification-[a-z0-9_]{8}'
MANDATE_FILE = re.compile(TEMP_DIR + r'/(public\.der|signature\.bin|frame\.bin)')
TEMP_PROBE = re.compile(r'/tmp/[a-z0-9_]{8}')


def calls(lines):
    pending = {}
    for line in lines:
        match = re.fullmatch(r'(\d+)\s+(.*)', line.rstrip())
        if match is None:
            raise ValueError('VM_PLAN_TRACE_INCOMPLETE')
        pid, call = match.groups()
        if call.endswith(' <unfinished ...>'):
            pending[pid] = call.removesuffix(' <unfinished ...>')
            continue
        if call.startswith('<... '):
            call = pending.pop(pid) + call.split(' resumed>', 1)[1]
        name, sep, args = call.partition('(')
        if sep:
            yield pid, name, args
    if pending:
        raise ValueError('VM_PLAN_TRACE_INCOMPLETE')


def fd_path(text):
    match = re.match(r'\d+<(/[^<>]+)>', text)
    return match[1].removesuffix(' (deleted)') if match else None


def socket_identity(path):
    try:
        info = stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if S_ISSOCK(info.st_mode):
        return info.st_dev, info.st_ino
    return None


@contextmanager
def pinned_reader_identities(paths):
    # Keep the approved inodes alive for the duration of the trace.
    with ExitStack() as stack:
        identities = set()
        for path in paths:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if S_ISREG(info.st_mode):
                identities.add((info.st_dev, info.st_ino))
        yield identities


def executable_identity(pid, name, args, descriptors):
    if name == 'execveat':
        match = EXEC_AT.match(args)
        return descriptors.get((pid, int(match[1]))) if match else None
    path = QUOTED.match(args)
    if path and (match := DESCRIPTOR_EXEC.fullmatch(path[1])):
        owner, fd = match.groups()
        return descriptors.get((pid if owner == 'self' else owner, int(fd)))
    # A successful pathname exec in strace carries no device or inode.
    return None


def discard_fds(owner, first, last, descriptors, anonymous):
    for records in (descriptors, anonymous):
        for key in list(records):
            if key[0] == owner and first <= key[1] <= last:
                del records[key]


def effects(lines, socket_path, cids, approved_identities):
    engine_identity = socket_identity(socket_path)
    if engine_identity is None:
        raise ValueError('VM_PLAN_DOCKER_SOCKET_UNPROVEN')
    engine_sockets = set()
    programs, thread_parents = {}, {}
    descriptors, anonymous, fd_owners = {}, {}, {}
    reader_spools, probes = set(), set()
    engine_writes, writable_opens, file_changes, file_writes = [], [], [], []
    for pid, name, args in calls(lines):
        owner = fd_owners.get(pid, pid)
        if name in {'execve', 'execveat'} and args.endswith(' = 0'):
            programs[pid] = executable_identity(owner, name, args, descriptors)
            # Exec can close descriptors marked CLOEXEC. New evidence is required.
            if owner == pid:
                discard_fds(owner, 0, float('inf'), descriptors, anonymous)
            fd_owners.pop(pid, None)
            thread_parents.pop(pid, None)
        elif name in {'clone', 'clone3'}:
            if match := re.search(r' = ([1-9][0-9]*)$', args):
                if 'CLONE_THREAD' in args:
                    thread_parents[match[1]] = pid
                if 'CLONE_FILES' in args:
                    fd_owners[match[1]] = owner
        elif name in {'exit', 'exit_group'}:
            if owner == pid:
                discard_fds(owner, 0, float('inf'), descriptors, anonymous)
            programs.pop(pid, None)
            fd_owners.pop(pid, None)
            thread_parents.pop(pid, None)
        elif name == 'fstat' or (name == 'newfstatat' and re.match(r'^\d+[^,]*, "", .*AT_EMPTY_PATH', args)):
            fd = re.match(r'^\d+', args)
            if fd and args.endswith(' = 0') and (match := FD_STAT.search(args)):
                major, minor, inode = match.groups()
                descriptors[owner, int(fd[0])] = (os.makedev(int(major, 0), int(minor, 0)), int(inode))
        elif name in FD_CHANGES:
            numbers = re.match(r'^(\d+)(?:<[^>]*>[^,)]*)?(?:,\s*(\d+|~0U))?', args)
            if numbers:
                first, second = numbers.groups()
                if name == 'close':
                    discard_fds(owner, int(first), int(first), descriptors, anonymous)
                elif name == 'close_range' and second:
                    discard_fds(owner, int(first), int(second) if second.isdigit() else float('inf'),
                                descriptors, anonymous)
                elif second:
                    discard_fds(owner, int(second), int(second), descriptors, anonymous)
        elif name == 'memfd_create':
            label = QUOTED.match(args)
            result = args.rsplit(' = ', 1)[-1]
            if label and label[1] in ANONYMOUS_EXECUTABLES and fd_path(result) == '/memfd:' + label[1]:
                anonymous[owner, int(result.split('<', 1)[0])] = fd_path(result)
        elif name == 'connect':
            path = UNIX_PATH.search(args)
            if path and socket_identity(path[1]) == engine_identity:
                fd = UNIX_FD.match(args)
                if fd is None:
                    raise ValueError('VM_PLAN_TRACE_INCOMPLETE')
                # Later writes carry the client socket inode in the fd annotation.
                engine_sockets.add(fd[1])
        elif name in WRITES:
            if match := UNIX_FD.match(args):
                engine_writes.append((match[1], name, args))
            elif path := fd_path(args):
                fd = int(args.split('<', 1)[0])
                if anonymous.get((owner, fd)) == path:
                    continue
                legacy_spool = False
                if path.startswith('/tmp/#') and args.startswith('1<'):
                    writer = pid
                    while writer in thread_parents:
                        writer = thread_parents[writer]
                    if programs.get(writer) in approved_identities:
                        reader_spools.add(path)
                        legacy_spool = True
                file_writes.append((path, legacy_spool))
                if TEMP_PROBE.fullmatch(path) and re.match(r'^\d+<[^>]+>, "blat", 4\)', args):
                    probes.add(path)
        elif name in OPEN and MODE.search(args.split(') = ', 1)[0]):
            writable_opens.append((args, fd_path(args.rsplit(' = ', 1)[-1])))
        elif name in FILE_CHANGES:
            file_changes.append((name, args))

    inspected = Counter()
    metadata = other_engine = 0
    for inode, name, args in engine_writes:
        if inode not in engine_sockets:
            continue
        request = args.partition('"')[2] if name in {'write', 'sendto'} else ''
        if match := re.match(r'GET /(?:v\d+\.\d+/)?containers/([0-9a-f]{64})/json HTTP/1\.[01]\\r\\n', request):
            inspected[match[1]] += 1
        elif re.match(r'(?:(?:HEAD|GET) /_ping|GET /(?:v\d+\.\d+/)?version) HTTP/1\.[01]\\r\\n', request):
            metadata += 1
        else:
            other_engine += 1

    legacy = unexpected = 0
    mandate_files = set()
    for args, result in writable_opens:
        path = QUOTED.search(args)
        path = path[1] if path else None
        if path == '/dev/null':
            continue
        if result in reader_spools and path == '/tmp' and 'O_TMPFILE' in args:
            legacy += 1
        elif result in probes and result == path and 'O_EXCL' in args:
            legacy += 1
        elif result == path and path and MANDATE_FILE.fullmatch(path) and 'O_CREAT' in args:
            mandate_files.add(path)
            legacy += 1
        else:
            unexpected += 1
    mandate_dirs = {path.rsplit('/', 1)[0] for path in mandate_files}
    for name, args in file_changes:
        paths = QUOTED.findall(args)
        if name == 'unlinkat' and len(paths) == 1 and not paths[0].startswith('/'):
            parent = fd_path(args)
            if parent:
                paths[0] = f'{parent}/{paths[0]}'
        allowed = len(paths) == 1 and (
            name in {'mkdir', 'rmdir'} and paths[0] in mandate_dirs
            or name in {'unlink', 'unlinkat'} and paths[0] in probes | mandate_files
            or name in {'chmod', 'fchmodat', 'fchmodat2'} and paths[0] in mandate_files)
        unexpected += not allowed
    unexpected += sum(not legacy_spool and path not in probes | mandate_files | {'/dev/null'}
                      for path, legacy_spool in file_writes)
    exact_inspects = inspected == Counter({cid: 2 for cid in cids})
    return {'dockerInspectGets': sum(inspected.values()), 'dockerMetadataReads': metadata,
            'dockerOtherWrites': other_engine, 'dockerInspectCoverage': exact_inspects,
            'legacyTemporaryOpens': legacy, 'mandateTemporaryFiles': len(mandate_files),
            'unexpectedFileEffects': unexpected}


def read_only(state_unchanged, observed):
    # The fixture has one signature and the observer authenticates it twice.
    return (state_unchanged and observed['dockerInspectCoverage'] and not observed['dockerOtherWrites']
            and observed['mandateTemporaryFiles'] == 6 and not observed['unexpectedFileEffects'])
