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
FORKS = {'clone', 'clone3', 'fork', 'vfork'}
PROCESS_CHANGES = FORKS | {'unshare', 'exit', 'exit_group'}
FD_INSTALLS = OPEN | {'creat', 'dup', 'dup2', 'dup3', 'memfd_create'}
FD_CHANGES = FD_INSTALLS | {'close', 'close_range', 'fcntl'}
TRACE = ','.join(('%file', 'fstat', 'connect', *sorted(PROCESS_CHANGES),
                  *sorted(FD_CHANGES | WRITES)))
QUOTED = re.compile(r'"([^"\\]*)"')
DESCRIPTOR_EXEC = re.compile(r'/proc/(self|[1-9][0-9]*)/fd/([0-9]+)')
FD_ARGUMENT = r'(\d+)(?:<.*>(?:\(deleted\))?)?'
FD_RESULT = re.compile(r'\) = (\d+)(?:<(?:[^<>]|<[^<>]*>)*>(?:\(deleted\))?)?$')
FD_DUP = re.compile(FD_ARGUMENT + r', F_DUPFD(?:_CLOEXEC)?,')
FD_FLAGS = re.compile(FD_ARGUMENT + r', F_SETFD, (0|FD_CLOEXEC)\) = 0')
PID_COMM = r'(?:<([^<>]*)>)?'
CHILD_PID = re.compile(r' = ([1-9][0-9]*)' + PID_COMM + '$')
EXEC_AT = re.compile(FD_ARGUMENT + r', "", .*\bAT_EMPTY_PATH\) = 0$')
STAT_STRUCT = r'\{st_dev=makedev\((\w+), (\w+)\), st_ino=(\d+), st_mode=[^{}]+\}'
FD_STAT = {
    'fstat': re.compile(FD_ARGUMENT + r', ' + STAT_STRUCT + r'\) = 0'),
    'newfstatat': re.compile(FD_ARGUMENT + r', "", ' + STAT_STRUCT + r', AT_EMPTY_PATH\) = 0'),
}
FD_RANGE = re.compile(r'^(\d+), (\d+|~0U), ([A-Z0-9_|]+)\) = 0$')
OBSERVER_SNAPSHOT = '/memfd:ouf-g3-observer'
ANONYMOUS_EXECUTABLES = {'ouf-g3-observer', 'ouf-g3-executable'}
UNIX_FD = re.compile(r'^\d+<UNIX-STREAM:\[(\d+)')
UNIX_PATH = re.compile(r'\bsun_path="([^"\\]+)"')
MODE = re.compile(r'\bO_(?:WRONLY|RDWR|CREAT|TRUNC|TMPFILE)\b')
TTY_PROBE = re.compile(r'AT_FDCWD, "/dev/tty", O_RDWR(?:\|O_(?:NOCTTY|NONBLOCK|CLOEXEC))*'
                       r'\) = -1 ENXIO(?: \([^)]*\))?')
TEMP_DIR = r'/tmp/ouf-mandate-verification-[a-z0-9_]{8}'
MANDATE_FILE = re.compile(TEMP_DIR + r'/(public\.der|signature\.bin|frame\.bin)')
TEMP_PROBE = re.compile(r'/tmp/[a-z0-9_]{8}')
PUBLIC_PATH = re.compile(
    rf'{TEMP_DIR}(?:/(?:public\.der|signature\.bin|frame\.bin))?|/tmp/#[0-9]+|'
    r'/memfd:ouf-g3-(?:observer|executable)|/proc/(?:self|[0-9]+)/fd/[0-9]+|'
    r'/dev/(?:null|tty|urandom|random)|/root/\.docker(?:/config\.json)?|'
    r'/var/lib/g3-vm/(?:pointer|common\.lock|reconcile-guard\.lock|live-observer)')
OPERATION_LOCK = re.compile(r'/var/lib/g3-vm/live-r3/registry/[0-9a-f]{64}/operation\.lock')
PUBLIC_COMM = re.compile(r'[0-9]+|python3(?:\.[0-9]+)?|bash|sh|nft|openssl|docker|systemctl|live-observer')


def calls(lines):
    pending = {}
    ordered = []
    for line in lines:
        match = re.fullmatch(r'(\d+)' + PID_COMM + r'\s+(.*)', line.rstrip())
        if match is None:
            raise ValueError('VM_PLAN_TRACE_INCOMPLETE')
        pid, comm, call = match.groups()
        start = None
        if call.endswith(' <unfinished ...>'):
            name = call.partition('(')[0]
            if name in FORKS:
                start = len(ordered)
                ordered.append(None)
            pending[pid] = call.removesuffix(' <unfinished ...>'), start
            continue
        if call.startswith('<... '):
            prefix, start = pending.pop(pid)
            call = prefix + call.split(' resumed>', 1)[1]
        name, sep, args = call.partition('(')
        if sep:
            event = pid, comm, name, args
            if start is not None and CHILD_PID.search(args):
                # The child can use inherited descriptors before clone returns.
                # A vfork child can even finish exec before the resume line.
                ordered[start] = event
            else:
                ordered.append(event)
    if pending:
        raise ValueError('VM_PLAN_TRACE_INCOMPLETE')
    yield from (event for event in ordered if event is not None)


def fd_path(text):
    match = re.match(r'\d+<(/[^<>]+)(?:<char \d+:\d+>)?>', text)
    return match[1].removesuffix(' (deleted)') if match else None


def public_path(path):
    if path is None or PUBLIC_PATH.fullmatch(path):
        return path
    if OPERATION_LOCK.fullmatch(path):
        return '/var/lib/g3-vm/live-r3/registry/<cid>/operation.lock'
    if TEMP_PROBE.fullmatch(path):
        return '/tmp/<tempfile-name>'
    # Keep the location class useful without printing arbitrary names or trace payloads.
    for parent in ('/var/lib/g3-vm', '/root/.docker', '/tmp', '/run', '/dev', '/etc', '/proc', '/sys'):
        if path == parent:
            return path
        if path.startswith(parent + '/'):
            return f'{parent}/<redacted>'
    return '<redacted>'


def file_effect(origin, path, destination=None):
    pid, comm, name, (identity, snapshot) = origin
    # A shebang exec identifies the script passed to exec, while its interpreter
    # runs under the same PID and may retain the fd number as its comm.
    effect = {'syscall': name, 'path': public_path(path), 'pid': int(pid),
              'comm': comm if comm is None or PUBLIC_COMM.fullmatch(comm) else '<redacted>',
              'executableIdentity': {'device': identity[0], 'inode': identity[1]} if identity else None}
    if snapshot:
        effect['execTarget'] = snapshot
    if destination is not None:
        effect['destination'] = public_path(destination)
    return effect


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


def executable_origin(pid, name, args, tables):
    if name == 'execveat':
        match = EXEC_AT.match(args)
        if match:
            return tables.origin(pid, int(match[1]))
    else:
        path = QUOTED.match(args)
        if path and (match := DESCRIPTOR_EXEC.fullmatch(path[1])):
            owner, fd = match.groups()
            return tables.origin(pid if owner == 'self' else owner, int(fd))
    # A successful pathname exec in strace carries no device or inode.
    return None, None


class Descriptors:
    def __init__(self):
        self.identities = {}
        self.snapshots = {}
        self.inheritable = set()

    def copy(self):
        result = Descriptors()
        result.identities = self.identities.copy()
        result.snapshots = self.snapshots.copy()
        result.inheritable = self.inheritable.copy()
        return result

    def after_exec(self):
        # Only descriptors explicitly made inheritable in the trace survive
        # for attribution. Snapshot writes still require a pre-exec creation.
        result = Descriptors()
        result.identities = {fd: identity for fd, identity in self.identities.items() if fd in self.inheritable}
        result.inheritable = self.inheritable.copy()
        return result

    def discard(self, first, last):
        self.mark_cloexec(first, last)
        for records in (self.identities, self.snapshots):
            for fd in list(records):
                if first <= fd <= last:
                    del records[fd]

    def mark_cloexec(self, first, last):
        self.inheritable.difference_update(fd for fd in tuple(self.inheritable) if first <= fd <= last)

    def record_change(self, name, args):
        if name in FD_STAT:
            if match := FD_STAT[name].fullmatch(args):
                fd, major, minor, inode = match.groups()
                self.identities[int(fd)] = (os.makedev(int(major, 0), int(minor, 0)), int(inode))
        elif name == 'close_range':
            if match := FD_RANGE.fullmatch(args):
                first, last, flags = match.groups()
                bounds = int(first), int(last) if last.isdigit() else float('inf')
                if 'CLOSE_RANGE_CLOEXEC' in flags.split('|'):
                    self.mark_cloexec(*bounds)
                else:
                    self.discard(*bounds)
        elif name == 'fcntl' and (match := FD_FLAGS.fullmatch(args)):
            fd, flags = match.groups()
            if flags == '0':
                self.inheritable.add(int(fd))
            else:
                self.inheritable.discard(int(fd))
        elif name == 'close':
            if match := re.match(r'\d+', args):
                fd = int(match[0])
                self.discard(fd, fd)
        elif name in FD_INSTALLS or (name == 'fcntl' and FD_DUP.match(args)):
            if match := FD_RESULT.search(args):
                fd = int(match[1])
                self.discard(fd, fd)
                if name == 'memfd_create' and (label := QUOTED.match(args)) and label[1] in ANONYMOUS_EXECUTABLES:
                    path = fd_path(args[match.start(1):])
                    if path == '/memfd:' + label[1]:
                        self.snapshots[fd] = path

    def is_snapshot(self, args, path):
        return self.snapshots.get(int(args.split('<', 1)[0])) == path


class DescriptorTables:
    def __init__(self):
        self.tables = {}

    def for_pid(self, pid):
        if pid not in self.tables:
            self.tables[pid] = Descriptors()
        return self.tables[pid]

    def origin(self, pid, fd):
        table = self.tables.get(pid)
        return (table.identities.get(fd), table.snapshots.get(fd)) if table is not None else (None, None)

    def record_change(self, pid, name, args):
        table = self.for_pid(pid)
        if name in FORKS:
            if match := CHILD_PID.search(args):
                child = match[1]
                if 'CLONE_FILES' in args:
                    self.tables[child] = table
                elif child not in self.tables:
                    self.tables[child] = table.copy()
        elif name in {'execve', 'execveat'} and args.endswith(' = 0'):
            self.tables[pid] = table.after_exec()
        elif name in {'exit', 'exit_group'}:
            self.tables.pop(pid)
        else:
            if (name == 'unshare' and args.endswith(') = 0')
                    and 'CLONE_FILES' in args.removesuffix(') = 0').split('|')) or (
                    name == 'close_range' and (match := FD_RANGE.fullmatch(args))
                    and 'CLOSE_RANGE_UNSHARE' in match[3].split('|')):
                table = self.tables[pid] = table.copy()
            table.record_change(name, args)


def effects(lines, socket_path, cids, approved_identities):
    engine_identity = socket_identity(socket_path)
    if engine_identity is None:
        raise ValueError('VM_PLAN_DOCKER_SOCKET_UNPROVEN')
    engine_sockets = set()
    programs, tables = {}, DescriptorTables()
    reader_spools, probes = set(), set()
    engine_writes, writable_opens, file_changes, file_writes = [], [], [], []
    for pid, comm, name, args in calls(lines):
        program = programs.get(pid, (None, None))
        if name in {'execve', 'execveat'} and args.endswith(' = 0'):
            programs[pid] = executable_origin(pid, name, args, tables)
        elif name in FORKS:
            if match := CHILD_PID.search(args):
                programs[match[1]] = program
        elif name in {'exit', 'exit_group'}:
            programs.pop(pid, None)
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
                if tables.for_pid(pid).is_snapshot(args, path):
                    continue
                legacy_spool = False
                if path.startswith('/tmp/#') and args.startswith('1<'):
                    if program[0] in approved_identities:
                        reader_spools.add(path)
                        legacy_spool = True
                file_writes.append(((pid, comm, name, program), path, legacy_spool))
                if TEMP_PROBE.fullmatch(path) and re.match(r'^\d+<[^>]+>, "blat", 4\)', args):
                    probes.add(path)
        elif name in OPEN and MODE.search(args.split(') = ', 1)[0]):
            writable_opens.append(((pid, comm, name, program), args, fd_path(args.rsplit(' = ', 1)[-1])))
        elif name in FILE_CHANGES:
            file_changes.append(((pid, comm, name, program), args))
        tables.record_change(pid, name, args)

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

    legacy = 0
    unexpected = []
    terminal_probes = []
    mandate_files = set()
    for origin, args, result in writable_opens:
        path = QUOTED.search(args)
        path = path[1] if path else None
        if path == '/dev/null':
            continue
        _, _, syscall, (identity, snapshot) = origin
        if syscall == 'openat' and snapshot == OBSERVER_SNAPSHOT and identity and TTY_PROBE.fullmatch(args):
            # Bash can probe for a controlling tty even after setsid. ENXIO
            # guarantees this exact call acquired no descriptor.
            terminal_probes.append(file_effect(origin, path))
        elif result in reader_spools and path == '/tmp' and 'O_TMPFILE' in args:
            legacy += 1
        elif result in probes and result == path and 'O_EXCL' in args:
            legacy += 1
        elif result == path and path and MANDATE_FILE.fullmatch(path) and 'O_CREAT' in args:
            mandate_files.add(path)
            legacy += 1
        else:
            unexpected.append(file_effect(origin, result or path))
    mandate_dirs = {path.rsplit('/', 1)[0] for path in mandate_files}
    for origin, args in file_changes:
        _, _, name, _ = origin
        paths = QUOTED.findall(args)
        if name == 'unlinkat' and len(paths) == 1 and not paths[0].startswith('/'):
            parent = fd_path(args)
            if parent:
                paths[0] = f'{parent}/{paths[0]}'
        allowed = len(paths) == 1 and (
            name in {'mkdir', 'rmdir'} and paths[0] in mandate_dirs
            or name in {'unlink', 'unlinkat'} and paths[0] in probes | mandate_files
            or name in {'chmod', 'fchmodat', 'fchmodat2'} and paths[0] in mandate_files)
        if not allowed:
            destination = (paths[1] if len(paths) > 1 and name.startswith(('rename', 'link', 'symlink'))
                           else None)
            unexpected.append(file_effect(origin, paths[0] if paths else fd_path(args), destination))
    for origin, path, legacy_spool in file_writes:
        if not legacy_spool and path not in probes | mandate_files | {'/dev/null'}:
            unexpected.append(file_effect(origin, path))
    exact_inspects = inspected == Counter({cid: 2 for cid in cids})
    return {'dockerInspectGets': sum(inspected.values()), 'dockerMetadataReads': metadata,
            'dockerOtherWrites': other_engine, 'dockerInspectCoverage': exact_inspects,
            'legacyTemporaryOpens': legacy, 'mandateTemporaryFiles': len(mandate_files),
            'terminalProbeDetails': terminal_probes,
            'unexpectedFileEffects': len(unexpected), 'unexpectedFileEffectDetails': unexpected}


def read_only(state_unchanged, observed):
    # The fixture has one signature and the observer authenticates it twice.
    return (state_unchanged and observed['dockerInspectCoverage'] and not observed['dockerOtherWrites']
            and observed['mandateTemporaryFiles'] == 6 and not observed['unexpectedFileEffects'])
