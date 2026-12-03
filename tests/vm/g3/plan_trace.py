"""Summarize effects from strace on the VM plan and its descendants."""
from collections import Counter
from os import stat
import re
from stat import S_ISSOCK


WRITES = {'write', 'writev', 'pwrite64', 'pwritev', 'pwritev2', 'sendto', 'sendmsg', 'sendmmsg'}
OPEN = {'open', 'openat', 'openat2'}
FILE_CHANGES = {'creat', 'mkdir', 'mkdirat', 'rmdir', 'unlink', 'unlinkat', 'rename', 'renameat',
                'renameat2', 'link', 'linkat', 'symlink', 'symlinkat', 'chmod', 'fchmodat', 'fchmodat2',
                'chown', 'lchown', 'fchownat', 'truncate', 'mknod', 'mknodat', 'utime', 'utimes',
                'futimesat', 'utimensat', 'setxattr', 'lsetxattr', 'removexattr', 'lremovexattr'}
TRACE = ','.join(('%file', 'connect', 'clone', 'clone3', *sorted(WRITES)))
QUOTED = re.compile(r'"([^"\\]*)"')
DESCRIPTOR_EXEC = re.compile(r'^"/proc/self/fd/\d+", \["([^"\\]*)"')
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


def effects(lines, socket_path, cids, legacy_readers):
    engine_identity = socket_identity(socket_path)
    if engine_identity is None:
        raise ValueError('VM_PLAN_DOCKER_SOCKET_UNPROVEN')
    engine_sockets = set()
    programs, thread_parents = {}, {}
    spool_writers, probes = [], set()
    engine_writes, writable_opens, file_changes, file_writes = [], [], [], []
    for pid, name, args in calls(lines):
        if name == 'execve' and args.endswith(' = 0'):
            descriptor = DESCRIPTOR_EXEC.match(args)
            # Descriptor-pinned readers still supply their bound path as argv[0].
            programs[pid] = (descriptor or QUOTED.match(args))[1]
        elif name in {'clone', 'clone3'} and 'CLONE_THREAD' in args:
            if match := re.search(r' = ([1-9][0-9]*)$', args):
                thread_parents[match[1]] = pid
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
                file_writes.append(path)
                if path.startswith('/tmp/#') and args.startswith('1<'):
                    spool_writers.append((pid, path))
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

    reader_spools = set()
    for pid, path in spool_writers:
        while pid in thread_parents:
            pid = thread_parents[pid]
        if programs.get(pid) in legacy_readers:
            reader_spools.add(path)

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
    unexpected += sum(path not in probes | mandate_files | reader_spools | {'/dev/null'}
                      and path != '/memfd:ouf-g3-observer' for path in file_writes)
    exact_inspects = inspected == Counter({cid: 2 for cid in cids})
    return {'dockerInspectGets': sum(inspected.values()), 'dockerMetadataReads': metadata,
            'dockerOtherWrites': other_engine, 'dockerInspectCoverage': exact_inspects,
            'legacyTemporaryOpens': legacy, 'mandateTemporaryFiles': len(mandate_files),
            'unexpectedFileEffects': unexpected}


def read_only(state_unchanged, observed):
    # The fixture has one signature and the observer authenticates it twice.
    return (state_unchanged and observed['dockerInspectCoverage'] and not observed['dockerOtherWrites']
            and observed['mandateTemporaryFiles'] == 6 and not observed['unexpectedFileEffects'])
