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
TRACE = ','.join(('%file', 'fstat', 'memfd_create', 'connect', 'clone', 'clone3', 'fork', 'vfork',
                  'unshare', 'exit', 'exit_group',
                  *sorted(FD_CHANGES | WRITES)))
QUOTED = re.compile(r'"([^"\\]*)"')
DESCRIPTOR_EXEC = re.compile(r'/proc/(self|[1-9][0-9]*)/fd/([0-9]+)')
FD_ARGUMENT = r'(\d+)(?:<.*>(?:\(deleted\))?)?'
EXEC_AT = re.compile(FD_ARGUMENT + r', "", .*\bAT_EMPTY_PATH\) = 0$')
STAT_STRUCT = r'\{st_dev=makedev\((\w+), (\w+)\), st_ino=(\d+), st_mode=[^{}]+\}'
FD_STAT = {
    'fstat': re.compile(FD_ARGUMENT + r', ' + STAT_STRUCT + r'\) = 0'),
    'newfstatat': re.compile(FD_ARGUMENT + r', "", ' + STAT_STRUCT + r', AT_EMPTY_PATH\) = 0'),
}
FD_RANGE = re.compile(r'^(\d+), (\d+|~0U), ([A-Z0-9_|]+)\) = 0$')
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


def executable_identity(pid, name, args, tables):
    if name == 'execveat':
        match = EXEC_AT.match(args)
        return tables[pid].identities.get(int(match[1])) if match else None
    path = QUOTED.match(args)
    if path and (match := DESCRIPTOR_EXEC.fullmatch(path[1])):
        owner, fd = match.groups()
        table = tables.get(pid if owner == 'self' else owner)
        return table.identities.get(int(fd)) if table is not None else None
    # A successful pathname exec in strace carries no device or inode.
    return None


class Descriptors:
    def __init__(self):
        self.identities = {}
        self.snapshots = {}

    def copy(self):
        result = Descriptors()
        result.identities = self.identities.copy()
        result.snapshots = self.snapshots.copy()
        return result

    def discard(self, first, last):
        for records in (self.identities, self.snapshots):
            for fd in list(records):
                if first <= fd <= last:
                    del records[fd]

    def record_change(self, name, args):
        if name == 'memfd_create':
            label = QUOTED.match(args)
            result = args.rsplit(' = ', 1)[-1]
            if label and label[1] in ANONYMOUS_EXECUTABLES and fd_path(result) == '/memfd:' + label[1]:
                self.snapshots[int(result.split('<', 1)[0])] = fd_path(result)
        elif name == 'close_range':
            if (match := FD_RANGE.fullmatch(args)) and 'CLOSE_RANGE_CLOEXEC' not in match[3].split('|'):
                first, last, _ = match.groups()
                self.discard(int(first), int(last) if last.isdigit() else float('inf'))
        elif name in FD_CHANGES:
            target = args if name == 'close' else args.rsplit(' = ', 1)[-1]
            if match := re.match(r'\d+', target):
                fd = int(match[0])
                self.discard(fd, fd)

    def is_snapshot(self, args, path):
        return self.snapshots.get(int(args.split('<', 1)[0])) == path


def effects(lines, socket_path, cids, approved_identities):
    engine_identity = socket_identity(socket_path)
    if engine_identity is None:
        raise ValueError('VM_PLAN_DOCKER_SOCKET_UNPROVEN')
    engine_sockets = set()
    programs, tables = {}, {}
    reader_spools, probes = set(), set()
    engine_writes, writable_opens, file_changes, file_writes = [], [], [], []
    for pid, name, args in calls(lines):
        descriptors = tables.get(pid)
        if descriptors is None:
            descriptors = tables[pid] = Descriptors()
        if name in {'execve', 'execveat'} and args.endswith(' = 0'):
            programs[pid] = executable_identity(pid, name, args, tables)
            # Exec detaches the table and can close descriptors marked CLOEXEC.
            tables[pid] = Descriptors()
        elif name in {'clone', 'clone3', 'fork', 'vfork'}:
            if match := re.search(r' = ([1-9][0-9]*)$', args):
                child = match[1]
                # With vfork the child may already have executed before the parent resumes.
                if child not in tables:
                    tables[child] = descriptors if 'CLONE_FILES' in args else descriptors.copy()
                    if 'CLONE_THREAD' in args:
                        programs[child] = programs.get(pid)
        elif name == 'unshare' and args.endswith(') = 0'):
            if 'CLONE_FILES' in args.removesuffix(') = 0').split('|'):
                tables[pid] = descriptors.copy()
        elif name in {'exit', 'exit_group'}:
            programs.pop(pid, None)
            tables.pop(pid, None)
        elif name in FD_STAT:
            if match := FD_STAT[name].fullmatch(args):
                fd, major, minor, inode = match.groups()
                descriptors.identities[int(fd)] = (os.makedev(int(major, 0), int(minor, 0)), int(inode))
        elif name in FD_CHANGES or name == 'memfd_create':
            if name == 'close_range' and (match := FD_RANGE.fullmatch(args)) \
                    and 'CLOSE_RANGE_UNSHARE' in match[3].split('|'):
                descriptors = tables[pid] = descriptors.copy()
            descriptors.record_change(name, args)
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
                if descriptors.is_snapshot(args, path):
                    continue
                legacy_spool = False
                if path.startswith('/tmp/#') and args.startswith('1<'):
                    if programs.get(pid) in approved_identities:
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
