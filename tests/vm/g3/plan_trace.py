"""Summarize effects from strace on the VM plan and its descendants."""
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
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
EXIT_CALLS = {'exit', 'exit_group'}
PROCESS_CHANGES = FORKS | EXIT_CALLS | {'unshare'}
FD_INSTALLS = OPEN | {'creat', 'dup', 'dup2', 'dup3', 'memfd_create'}
FD_CHANGES = FD_INSTALLS | {'close', 'close_range', 'fcntl'}
# Keep exit notifications while suppressing attach and detach messages.
STRACE_FOLLOW = ('strace', '-f', '-q')
TRACE = ','.join(('%file', 'fstat', 'connect', *sorted(PROCESS_CHANGES),
                  *sorted(FD_CHANGES | WRITES)))
QUOTED = re.compile(r'"([^"\\]*)"')
DESCRIPTOR_EXEC = re.compile(r'/proc/(self|[1-9][0-9]*)/fd/([0-9]+)')
FD_ARGUMENT = r'(\d+)(?:<.*>(?:\(deleted\))?)?'
FD_RESULT = re.compile(r'\) = (\d+)(?:<(?:[^<>]|<[^<>]*>)*>(?:\(deleted\))?)?$')
FAILED_RESULT = re.compile(r'\) = -1(?: ([A-Z][A-Z0-9_]*)(?: \([^\r\n]*\))?)?$')
NULL_RESULT = re.compile(r'\) = \d+</dev/null<char 1:3>>$')
FD_DUP = re.compile(FD_ARGUMENT + r', F_DUPFD(?:_CLOEXEC)?,')
FD_FLAGS = re.compile(FD_ARGUMENT + r', F_SETFD, (0|FD_CLOEXEC)\) = 0')
FD_SEALS = re.compile(FD_ARGUMENT + r', F_GET_SEALS\) = (0x[0-9a-f]+|\d+)(?: \([^)]*\))?')
PID_COMM = r'(?:<([^<>]*)>)?'
CHILD_PID = re.compile(r' = ([1-9][0-9]*)' + PID_COMM + '$')
PID_LINE = re.compile(r'([1-9][0-9]*)' + PID_COMM + r'[ \t]+(.+)')
SYSCALL = r'[A-Za-z_][A-Za-z0-9_]*'
CALL = re.compile(rf'({SYSCALL})\((.*)')
RESUMED = re.compile(rf'<\.\.\. ({SYSCALL}) resumed>(.*)')
UNFINISHED = ' <unfinished ...>'
ANNOTATION = r'<(?:->|[^<>]|<[^<>]*>)*>'
ARG_MARK = re.compile(r'"(?:[^"\\]|\\.)*"|/\*.*?\*/|' + ANNOTATION + r'|[()"]')
DESCRIPTION = r'\((?:[^()]|\([^()]*\))*\)'
ERRNO = r'[A-Z][A-Z0-9_]*'
RETURN = re.compile(
    rf'[ \t]+=[ \t]+(-1 {ERRNO}(?: {DESCRIPTION})?'
    rf'|\?(?: <unavailable>| {ERRNO}(?: {DESCRIPTION})?)?'
    rf'|(?:-?[0-9]+|0x[0-9a-f]+)(?:{ANNOTATION}(?:\(deleted\))?)?(?: {DESCRIPTION})?)')
SIGNAME = r'SIG[A-Z0-9_]+'
SIGNAL = re.compile(rf'--- ({SIGNAME})(?: \{{si_signo=\1(?:, .*)?\}})? ---|--- stopped by {SIGNAME} ---')
EXITED = re.compile(r'\+\+\+ exited with ([0-9]{1,3}) \+\+\+')
KILLED = re.compile(rf'\+\+\+ killed by {SIGNAME}(?: \(core dumped\))? \+\+\+')
EXIT_STATUS = re.compile(r'-?[0-9]{1,10}')
EXEC_AT = re.compile(FD_ARGUMENT + r', "", .*\bAT_EMPTY_PATH\) = 0$')
STAT_STRUCT = r'\{st_dev=makedev\((\w+), (\w+)\), st_ino=(\d+), st_mode=[^{}]+\}'
FD_STAT = {
    'fstat': re.compile(FD_ARGUMENT + r', ' + STAT_STRUCT + r'\) = 0'),
    'newfstatat': re.compile(FD_ARGUMENT + r', "", ' + STAT_STRUCT + r', AT_EMPTY_PATH\) = 0'),
}
FD_RANGE = re.compile(r'^(\d+), (\d+|~0U), ([A-Z0-9_|]+)\) = 0$')
OBSERVER_SNAPSHOT = '/memfd:ouf-g3-observer'
OBSERVER_PATH = '/var/lib/g3-vm/live-observer'
REQUIRED_SEALS = 0xF
ANONYMOUS_EXECUTABLES = {'ouf-g3-observer', 'ouf-g3-executable'}
UNIX_FD = re.compile(r'^\d+<UNIX-STREAM:\[(\d+)')
UNIX_PATH = re.compile(r'\bsun_path="([^"\\]+)"')
MODE = re.compile(r'\bO_(?:WRONLY|RDWR|CREAT|TRUNC|TMPFILE)\b')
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
DIAGNOSTIC_TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*(?:"|\\?$)|\{[^\r\n]*\}|(?:[0-9]+)?<(?!\.\.\.[ \t])[^>]*>'
    r'|<\.\.\.|[()>=?]|[ \t]+|[^ \t"()>=?]+|.')
DIAGNOSTIC_WORDS = {
    '<...', '>', '(', ')', '=', '?', '---', '+++', 'strace:', 'Process', 'attached', 'detached',
    'unfinished', 'resumed', 'exited', 'with', 'killed', 'by', 'stopped', 'core', 'dumped', 'superseded',
    'execve', 'in', 'pid', 'runs', 'mode', 'bit', 'unavailable',
}


def argument_end(args):
    depth = 1
    for token in ARG_MARK.finditer(args):
        marker = token[0]
        if marker == '(':
            depth += 1
        elif marker == ')':
            depth -= 1
            if depth == 0:
                return token.start()
        elif marker == '"':
            break
    return None


def record_shape(record):
    # Keep only trace syntax. Quoted values, annotations and siginfo stay opaque.
    parts = []
    for token in DIAGNOSTIC_TOKEN.findall(record[:256]):
        if token in DIAGNOSTIC_WORDS:
            parts.append(token)
        elif token.isspace():
            parts.append(' ')
        elif token.startswith('{'):
            parts.append('{<redacted>}')
        else:
            parts.append('<redacted>')
    return ''.join(parts) + ('...' if len(record) > 256 else '')


def incomplete_trace(line, pid=None, name=None, unfinished=False, *, record=None):
    detail = f'pid={pid or "?"} syscall={name or "?"} line={line}'
    if unfinished:
        detail += f' record={name}(<redacted> <unfinished ...>'
    elif record is not None:
        detail += f' record={record_shape(record)}'
    return ValueError(f'VM_PLAN_TRACE_INCOMPLETE {detail}')


@dataclass(frozen=True)
class PendingCall:
    line: int
    name: str
    args: str
    fork_index: int | None = None
    awaiting_exit: bool = False

    def error(self, pid):
        return incomplete_trace(self.line, pid, self.name, unfinished=True)


def calls(lines):
    pending = {}
    ordered = []
    for line_number, line in enumerate(lines, 1):
        match = PID_LINE.fullmatch(line.rstrip())
        if match is None:
            raise incomplete_trace(line_number, record=line)
        pid, comm, call = match.groups()
        suspended = pending.get(pid)
        if SIGNAL.fullmatch(call):
            continue
        exited = EXITED.fullmatch(call)
        if exited or KILLED.fullmatch(call):
            if exited and int(exited[1]) > 255:
                raise suspended.error(pid) if suspended else incomplete_trace(line_number, pid)
            if suspended:
                name, args = suspended.name, suspended.args
                if exited:
                    coherent = (EXIT_STATUS.fullmatch(args) and (int(args) & 255) == int(exited[1])
                                if name in EXIT_CALLS else suspended.awaiting_exit)
                    if not coherent:
                        raise suspended.error(pid)
                if argument_end(args + ')') != len(args):
                    raise suspended.error(pid)
                del pending[pid]
                # The syscall may already have had effects. Preserve its arguments and unknown result.
                ordered.append((pid, comm, name, args + ') = ?'))
            continue
        start = None
        if resumed := RESUMED.fullmatch(call):
            if suspended is None:
                raise incomplete_trace(line_number, pid, resumed[1])
            if suspended.name != resumed[1] or suspended.awaiting_exit:
                raise suspended.error(pid)
            name, args, start = suspended.name, suspended.args + resumed[2], suspended.fork_index
            del pending[pid]
        else:
            if suspended:
                raise suspended.error(pid)
            entry = CALL.fullmatch(call)
            if entry is None:
                raise incomplete_trace(line_number, pid, record=call)
            name, args = entry.groups()
            if args.endswith(UNFINISHED):
                args = args.removesuffix(UNFINISHED)
                if argument_end(args) is not None:
                    raise incomplete_trace(line_number, pid, name, unfinished=True)
                if name in FORKS:
                    start = len(ordered)
                    ordered.append(None)
                pending[pid] = PendingCall(line_number, name, args, start)
                continue
        end = argument_end(args)
        result = RETURN.fullmatch(args[end + 1:]) if end is not None else None
        origin = suspended.line if suspended else line_number
        if result is None:
            raise incomplete_trace(origin, pid, name, unfinished=suspended is not None)
        arguments = args[:end]
        if arguments.endswith(UNFINISHED):
            if result[1] != '?':
                raise incomplete_trace(origin, pid, name, unfinished=True)
            arguments = arguments.removesuffix(UNFINISHED)
            pending[pid] = PendingCall(origin, name, arguments, awaiting_exit=True)
            continue
        if result[1] == '?' and (suspended or name in EXIT_CALLS):
            pending[pid] = PendingCall(origin, name, arguments, awaiting_exit=True)
            continue
        args = f'{arguments}) = {result[1]}'
        event = pid, comm, name, args
        if start is not None and CHILD_PID.search(args):
            # The child can use inherited descriptors before clone returns.
            # A vfork child can even finish exec before the resume line.
            ordered[start] = event
        else:
            ordered.append(event)
    if pending:
        pid, suspended = next(iter(pending.items()))
        raise suspended.error(pid)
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


def syscall_result(args):
    if match := FD_RESULT.search(args):
        return int(match[1]), None
    if match := FAILED_RESULT.search(args):
        return -1, match[1]
    return None, None


def file_effect(origin, path, args, destination=None):
    pid, comm, name, (identity, snapshot, digest) = origin
    returned, errno = syscall_result(args)
    # A shebang exec identifies the script passed to exec, while its interpreter
    # runs under the same PID and may retain the fd number as its comm.
    effect = {'syscall': name, 'path': public_path(path), 'pid': int(pid), 'returnValue': returned, 'errno': errno,
              'comm': comm if comm is None or PUBLIC_COMM.fullmatch(comm) else '<redacted>',
              'executableIdentity': {'device': identity[0], 'inode': identity[1]} if identity else None}
    if snapshot:
        effect['execTarget'] = snapshot
    if digest:
        effect['executableSha256'] = digest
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
    if name == 'execveat' and (match := EXEC_AT.match(args)):
        return tables.origin(pid, int(match[1]))
    path = QUOTED.search(args) if name == 'execveat' else QUOTED.match(args)
    if path and (match := DESCRIPTOR_EXEC.fullmatch(path[1])):
        owner, fd = match.groups()
        return tables.origin(pid if owner == 'self' else owner, int(fd))
    if path and path[1] in {OBSERVER_PATH, OBSERVER_SNAPSHOT}:
        return None, path[1], None
    # A successful pathname exec in strace carries no device or inode.
    return None, None, None


class Descriptors:
    def __init__(self):
        self.identities = {}
        self.snapshots = {}
        self.launchers = {}
        self.inheritable = set()

    def copy(self):
        result = Descriptors()
        result.identities = self.identities.copy()
        result.snapshots = self.snapshots.copy()
        result.launchers = self.launchers.copy()
        result.inheritable = self.inheritable.copy()
        return result

    def after_exec(self):
        # Only descriptors explicitly made inheritable in the trace survive
        # for attribution. Snapshot writes still require a pre-exec creation.
        result = Descriptors()
        result.identities = {fd: identity for fd, identity in self.identities.items() if fd in self.inheritable}
        result.launchers = {fd: digest for fd, digest in self.launchers.items() if fd in self.inheritable}
        result.inheritable = self.inheritable.copy()
        return result

    def discard(self, first, last):
        self.mark_cloexec(first, last)
        for records in (self.identities, self.snapshots, self.launchers):
            for fd in list(records):
                if first <= fd <= last:
                    del records[fd]

    def mark_cloexec(self, first, last):
        self.inheritable.difference_update(fd for fd in tuple(self.inheritable) if first <= fd <= last)

    def record_change(self, name, args, pid, launcher):
        if name in FD_STAT:
            if match := FD_STAT[name].fullmatch(args):
                fd, major, minor, inode = match.groups()
                fd = int(fd)
                identity = os.makedev(int(major, 0), int(minor, 0)), int(inode)
                if fd in self.launchers and self.identities.get(fd) != identity:
                    self.launchers[fd] = None
                self.identities[fd] = identity
                if fd_path(args) == OBSERVER_SNAPSHOT:
                    self.launchers.setdefault(fd, None)
        elif name == 'fcntl' and (match := FD_SEALS.fullmatch(args)):
            fd, seals = int(match[1]), int(match[2], 0)
            identity = self.identities.get(fd)
            if (launcher and identity and self.snapshots.get(fd) == OBSERVER_SNAPSHOT
                    and launcher[:4] == (int(pid), fd, *identity) and seals & REQUIRED_SEALS == REQUIRED_SEALS):
                self.launchers[fd] = launcher[4]
                return True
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
                path = fd_path(args[match.start(1):])
                if path == OBSERVER_SNAPSHOT:
                    self.launchers[fd] = None
                if name == 'memfd_create' and (label := QUOTED.match(args)) and label[1] in ANONYMOUS_EXECUTABLES:
                    if path == '/memfd:' + label[1]:
                        self.snapshots[fd] = path

    def is_snapshot(self, args, path):
        return self.snapshots.get(int(args.split('<', 1)[0])) == path


class DescriptorTables:
    def __init__(self, launcher=None):
        self.tables = {}
        self.launcher = launcher

    def for_pid(self, pid):
        if pid not in self.tables:
            self.tables[pid] = Descriptors()
        return self.tables[pid]

    def origin(self, pid, fd):
        table = self.tables.get(pid)
        if table is None:
            return None, None, None
        target = OBSERVER_SNAPSHOT if fd in table.launchers else table.snapshots.get(fd)
        return table.identities.get(fd), target, table.launchers.get(fd)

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
            if table.record_change(name, args, pid, self.launcher):
                self.launcher = None


def effects(lines, socket_path, cids, approved_identities, launcher=None):
    engine_identity = socket_identity(socket_path)
    if engine_identity is None:
        raise ValueError('VM_PLAN_DOCKER_SOCKET_UNPROVEN')
    engine_sockets = set()
    programs, tables = {}, DescriptorTables(launcher)
    reader_spools, probes = set(), set()
    engine_writes, writable_opens, file_changes, file_writes = [], [], [], []
    failed_opens = []
    for pid, comm, name, args in calls(lines):
        program = programs.get(pid, (None, None, None))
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
                file_writes.append(((pid, comm, name, program), path, legacy_spool, args))
                if TEMP_PROBE.fullmatch(path) and re.match(r'^\d+<[^>]+>, "blat", 4\)', args):
                    probes.add(path)
        elif name in OPEN or name == 'creat':
            origin = (pid, comm, name, program)
            quoted = QUOTED.search(args)
            path = quoted[1] if quoted else None
            flags = args[quoted.end():] if quoted else args
            writable = name == 'creat' or MODE.search(flags.partition(') = ')[0])
            returned, _ = syscall_result(args)
            if returned == -1:
                if writable or path == '/dev/tty':
                    failed_opens.append(file_effect(origin, path, args))
            elif writable or path == '/dev/tty':
                result = FD_RESULT.search(args)
                writable_opens.append((origin, args, path, fd_path(args[result.start(1):]) if result else None))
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
    mandate_files = set()
    for origin, args, path, result in writable_opens:
        _, _, syscall, (_, target, digest) = origin
        if syscall == 'creat' or (target in {OBSERVER_SNAPSHOT, OBSERVER_PATH} and digest is None):
            unexpected.append(file_effect(origin, result or path, args))
        elif path == '/dev/null' and NULL_RESULT.search(args):
            continue
        elif result in reader_spools and path == '/tmp' and 'O_TMPFILE' in args:
            legacy += 1
        elif result in probes and result == path and 'O_EXCL' in args:
            legacy += 1
        elif result == path and path and MANDATE_FILE.fullmatch(path) and 'O_CREAT' in args:
            mandate_files.add(path)
            legacy += 1
        else:
            unexpected.append(file_effect(origin, result or path, args))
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
            unexpected.append(file_effect(origin, paths[0] if paths else fd_path(args), args, destination))
    for origin, path, legacy_spool, args in file_writes:
        if not legacy_spool and path not in probes | mandate_files | {'/dev/null'}:
            unexpected.append(file_effect(origin, path, args))
    exact_inspects = inspected == Counter({cid: 2 for cid in cids})
    return {'dockerInspectGets': sum(inspected.values()), 'dockerMetadataReads': metadata,
            'dockerOtherWrites': other_engine, 'dockerInspectCoverage': exact_inspects,
            'legacyTemporaryOpens': legacy, 'mandateTemporaryFiles': len(mandate_files),
            'failedOpenDetails': failed_opens,
            'unexpectedFileEffects': len(unexpected), 'unexpectedFileEffectDetails': unexpected}


def read_only(state_unchanged, observed):
    # The fixture has one signature and the observer authenticates it twice.
    return (state_unchanged and observed['dockerInspectCoverage'] and not observed['dockerOtherWrites']
            and observed['mandateTemporaryFiles'] == 6 and not observed['unexpectedFileEffects'])
