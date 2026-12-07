#!/usr/bin/env python3
"""Govern the group permissions of the existing Gateway SQLite store."""

import argparse
from contextlib import contextmanager, nullcontext
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


DEFAULT_UNITS = (
    'ouf-gateway-authority-mandates-probe.service',
    'ouf-gateway-etcd-probe.service',
    'ouf-gateway-operational-collector.service',
)
DROP_IN = '90-ouf-operations-store-group-write.conf'
DROP_IN_TEXT = b'[Service]\nStateDirectoryMode=2770\nUMask=0007\n'
TARGET_SETTINGS = {'StateDirectoryMode': 0o2770, 'UMask': 0o007}
STORE_MODES = {'directory': 0o2770, 'sqlite': 0o660, 'wal': 0o660, 'shm': 0o660}
UNIT_KEYS = (
    'Id', 'LoadState', 'ActiveState', 'NeedDaemonReload', 'FragmentPath', 'DropInPaths',
    'StateDirectory', 'StateDirectoryMode', 'UMask', 'User', 'Group', 'DynamicUser',
    'RootDirectory', 'RootImage',
)
SCHEMA = 'ouf.gateway-operations-store-group-write.v1'
GROUP_PROBE = '''
import os
import secrets
import sys

gid, directory, *files = sys.argv[1:]
if not os.access(directory, os.R_OK | os.W_OK | os.X_OK):
    sys.exit(1)
if not all(os.access(path, os.R_OK | os.W_OK) for path in files):
    sys.exit(1)
path = os.path.join(directory, '.ouf-gw-store-probe-' + secrets.token_hex(16))
fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o666)
try:
    info = os.fstat(fd)
    sys.exit(int(info.st_gid != int(gid) or info.st_mode & 0o777 != 0o660))
finally:
    try:
        os.unlink(path)
    finally:
        os.close(fd)
'''


class Held(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Held(reason)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def check_digest(expected, approved):
    need(hmac.compare_digest(expected, approved), 'PLAN_SHA256_MISMATCH')


def inode(info):
    return dict(device=info.st_dev, inode=info.st_ino, uid=info.st_uid, gid=info.st_gid)


def mode(info):
    return stat.S_IMODE(info.st_mode)


def trusted_directory(path):
    need(path.resolve(strict=True) == path, 'UNSAFE_DIRECTORY_PATH')
    for parent in (path, *path.parents):
        info = parent.stat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not mode(info) & 0o022,
             'UNTRUSTED_PARENT_DIRECTORY')
    return path.stat()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, raw, permissions, replace=False):
    fd, temporary = tempfile.mkstemp(prefix='.ouf-gw-store-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), permissions)
            os.fsync(stream.fileno())
        need(replace or not os.path.lexists(path), 'PUBLISH_TARGET_EXISTS')
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    sync_directory(path.parent)


def check_acl(fd):
    for name in ('system.posix_acl_access', 'system.posix_acl_default'):
        try:
            os.getxattr(fd, name)
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, errno.EOPNOTSUPP):
                raise
        else:
            raise Held('STORE_EXTENDED_ACL')


@contextmanager
def store_entry(path, *, directory=False, parent_fd=None):
    original = os.stat(path, dir_fd=parent_fd, follow_symlinks=False)
    if directory:
        need(stat.S_ISDIR(original.st_mode), 'UNSAFE_STORE_DIRECTORY')
    else:
        need(stat.S_ISREG(original.st_mode) and original.st_nlink == 1, 'UNSAFE_STORE_FILE')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory:
        flags |= os.O_DIRECTORY
    fd = os.open(path, flags, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        named = os.stat(path, dir_fd=parent_fd, follow_symlinks=False)
        need(inode(original) == inode(info) == inode(named), 'STORE_ENTRY_REPLACED')
        if not directory:
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'UNSAFE_STORE_FILE')
        check_acl(fd)
        yield fd, {**inode(info), 'mode': mode(info)}
    finally:
        os.close(fd)


def file_metadata(path):
    info = path.stat()
    need(stat.S_ISREG(info.st_mode), 'UNIT_SOURCE_INVALID')
    return {**inode(info), 'mode': mode(info), 'size': info.st_size, 'ctime': info.st_ctime_ns}


def account_record(user, gid):
    import pwd

    account = pwd.getpwnam(user)
    # The probe joins the store group as a supplementary group, exactly like a
    # container started with groupAdd: host membership is not required.
    need(account.pw_uid != 0, 'PROBE_USER_ROOT')
    return dict(uid=account.pw_uid, primaryGid=account.pw_gid)


def check_probe_owner(account, entries):
    need(all(record is None or record['uid'] != account['uid'] for record in entries.values()),
         'PROBE_USER_OWNS_STORE_ENTRY')


class Host:
    def __init__(self, args):
        self.args = args
        self.store = args.store
        self.files = dict(sqlite=self.store.name, wal=self.store.name + '-wal', shm=self.store.name + '-shm')

    def systemctl(self, *arguments):
        result = subprocess.run([self.args.systemctl, '--no-pager', *arguments],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
                                text=True, timeout=self.args.timeout, env={'LC_ALL': 'C', 'PATH': os.defpath})
        need(result.returncode == 0, 'SYSTEMCTL_FAILED')
        return result.stdout

    def unit(self, name, directory):
        import grp
        import pwd

        raw = self.systemctl('show', '--all', '--property=' + ','.join(UNIT_KEYS), '--', name)
        values = dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)
        need(set(values) == set(UNIT_KEYS) and values['Id'] == name and values['LoadState'] == 'loaded',
             'UNIT_NOT_LOADED_OR_INCOMPLETE')
        relative = directory.relative_to(self.args.state_root).as_posix()
        need(values['StateDirectory'] == relative and values['DynamicUser'] == 'no' and
             values['RootDirectory'] in ('', '/') and not values['RootImage'], 'UNIT_STATE_DIRECTORY_MISMATCH')
        user = values['User'] or 'root'
        group = values['Group']
        account = pwd.getpwuid(int(user)) if user.isdecimal() else pwd.getpwnam(user)
        gid = account.pw_gid
        if group:
            gid = int(group) if group.isdecimal() else grp.getgrnam(group).gr_gid
        sources = list(map(Path, [values['FragmentPath'], *values['DropInPaths'].split()]))
        own_drop_in = self.drop_in(name)
        need(all(p.is_absolute() for p in sources), 'UNIT_SOURCE_INVALID')
        need(all(p.name != DROP_IN or p == own_drop_in for p in sources), 'MANAGED_DROP_IN_COLLISION')
        settings = {}
        for key in TARGET_SETTINGS:
            need(re.fullmatch(r'[0-7]{1,4}', values[key]), 'UNIT_MODE_INVALID')
            settings[key] = int(values[key], 8)
        return {
            'sources': [[str(path), file_metadata(path)] for path in sources if path != own_drop_in],
            'uid': account.pw_uid, 'gid': gid, 'settings': settings,
            'loaded': own_drop_in in sources, 'active': values['ActiveState'],
            'clean': values['NeedDaemonReload'] == 'no',
        }

    def drop_in(self, name):
        return self.args.unit_directory / (name + '.d') / DROP_IN

    def drop_in_state(self, name, check_content):
        path = self.drop_in(name)
        try:
            parent = trusted_directory(path.parent)
        except FileNotFoundError:
            need(not path.parent.is_symlink(), 'UNSAFE_DROP_IN_DIRECTORY')
            return None, False
        try:
            info = path.lstat()
        except FileNotFoundError:
            return {**inode(parent), 'mode': mode(parent)}, False
        need(check_content, 'MANAGED_DROP_IN_COLLISION')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            opened = os.fstat(stream.fileno())
            need(inode(opened) == inode(info) and stat.S_ISREG(opened.st_mode) and
                 opened.st_uid == 0 and opened.st_nlink == 1 and mode(opened) == 0o644 and
                 opened.st_size == len(DROP_IN_TEXT) and stream.read(len(DROP_IN_TEXT) + 1) == DROP_IN_TEXT,
                 'MANAGED_DROP_IN_DRIFT')
        return {**inode(parent), 'mode': mode(parent)}, True

    def store_state(self):
        with store_entry(self.store.parent, directory=True) as (fd, directory):
            entries = {'directory': directory}
            for role, name in self.files.items():
                try:
                    with store_entry(name, parent_fd=fd) as (_, entries[role]):
                        need(entries[role]['gid'] == directory['gid'], 'STORE_GROUP_MISMATCH')
                except FileNotFoundError:
                    need(role != 'sqlite', 'STORE_MISSING')
                    entries[role] = None
        return entries

    def chmod_store(self, files, desired, returning):
        order = ('directory', 'sqlite', 'wal', 'shm') if returning else ('sqlite', 'wal', 'shm', 'directory')
        with store_entry(self.store.parent, directory=True) as (directory_fd, directory):
            need(directory == files['directory'], 'STORE_ENTRY_CHANGED')
            for role in order:
                if files[role] is None:
                    continue
                handle = (nullcontext((directory_fd, directory)) if role == 'directory' else
                          store_entry(self.files[role], parent_fd=directory_fd))
                with handle as (fd, current):
                    need(current == files[role], 'STORE_ENTRY_CHANGED')
                    if current['mode'] != desired[role]:
                        os.fchmod(fd, desired[role])
                        os.fsync(fd)

    def probe(self, account, gid, files):
        result = subprocess.run([sys.executable, '-I', '-B', '-c', GROUP_PROBE, str(gid),
                                 str(self.store.parent), *(str(self.store.parent / name)
                                 for role, name in self.files.items() if files[role] is not None)],
                                user=account['uid'], group=account['primaryGid'], umask=0o007,
                                extra_groups=[gid] if gid != account['primaryGid'] else [],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={}, timeout=self.args.timeout, check=False)
        need(result.returncode == 0, 'GROUP_WRITE_PROBE_FAILED')

    def set_drop_in(self, name, previous_parent, present):
        path = self.drop_in(name)
        parent, installed = self.drop_in_state(name, check_content=True)
        if present:
            if installed:
                return
            if parent is None:
                path.parent.mkdir(mode=0o755)
                sync_directory(path.parent.parent)
            publish(path, DROP_IN_TEXT, 0o644)
        else:
            if installed:
                path.unlink()
                sync_directory(path.parent)
            if previous_parent is None and parent is not None:
                path.parent.rmdir()
                sync_directory(path.parent.parent)


def unit_basis(unit):
    return {key: unit[key] for key in ('sources', 'uid', 'gid')}


def binding(args):
    return dict(store=str(args.store), stateRoot=str(args.state_root), unitDirectory=str(args.unit_directory),
                units=args.units, systemctl=str(args.systemctl), storeGid=args.store_gid, probeUser=args.probe_user,
                journal=str(args.journal))


def collect(args, host, baseline=None):
    files = host.store_state()
    directory = files['directory']
    gid = directory['gid']
    need(gid > 0 and (args.store_gid is None or gid == args.store_gid), 'STORE_GROUP_MISMATCH')
    account = baseline['account'] if args.action == 'return' else account_record(args.probe_user, gid)
    if args.action != 'return':
        check_probe_owner(account, files)
    units = {}
    for name in args.units:
        unit = host.unit(name, args.store.parent)
        parent, present = host.drop_in_state(name, check_content=baseline is not None)
        need((unit['uid'], unit['gid']) == (directory['uid'], gid), 'UNIT_STORE_OWNER_MISMATCH')
        if baseline is None:
            need(not unit['loaded'] and unit['clean'], 'UNIT_CONFIGURATION_NOT_CURRENT')
        units[name] = {**unit, 'parent': parent, 'present': present}
    return files, account, units


def make_plan(args, host):
    files, account, units = collect(args, host)
    originals = {name: {**unit_basis(unit), 'settings': unit['settings'], 'parent': unit['parent']}
                 for name, unit in units.items()}
    return dict(binding=binding(args), schema=SCHEMA, files=files, account=account, units=originals,
                target=dict(store=STORE_MODES, unit=TARGET_SETTINGS, dropInSha256=hashlib.sha256(DROP_IN_TEXT).hexdigest()))


def plan_report(plan):
    def difference(before, after):
        return {'before': f'{before:04o}', 'after': f'{after:04o}'}

    return dict(status='PLANNED', planSha256=digest(plan),
                store={role: difference(entry['mode'], STORE_MODES[role]) if entry else 'ABSENT'
                       for role, entry in plan['files'].items()},
                units={name: {key: difference(unit['settings'][key], desired)
                              for key, desired in TARGET_SETTINGS.items()} | {'dropIn': 'ADD'}
                       for name, unit in plan['units'].items()})


def read_journal(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and mode(info) == 0o600 and
             info.st_nlink == 1 and info.st_size <= 1024 * 1024, 'UNSAFE_JOURNAL')
        return json.load(stream)


def save_journal(args, plan, phase, initial=False):
    publish(args.journal, encode(dict(plan=plan, phase=phase, planSha256=digest(plan))), 0o600, replace=not initial)


def check_journal(args, journal):
    need(isinstance(journal, dict) and 'plan' in journal, 'JOURNAL_INVALID')
    plan = journal['plan']
    need(plan['schema'] == SCHEMA and plan['binding'] == binding(args) and
         digest(plan) == journal['planSha256'] and
         plan['target'] == dict(store=STORE_MODES, unit=TARGET_SETTINGS,
                                dropInSha256=hashlib.sha256(DROP_IN_TEXT).hexdigest()), 'JOURNAL_MISMATCH')
    if args.plan_sha256 is not None:
        check_digest(journal['planSha256'], args.plan_sha256)
    return plan, journal['phase']


def inspect(args, host, plan, *, final=None):
    files, account, units = collect(args, host, baseline=plan)
    need(account == plan['account'], 'PROBE_ACCOUNT_CHANGED')
    for role, before in plan['files'].items():
        now = files[role]
        if final == 'applied' and role in ('wal', 'shm'):
            need(now is None or now['mode'] == STORE_MODES[role], 'STORE_MODE_MISMATCH')
            continue
        need((now is None) == (before is None), 'STORE_ENTRY_PRESENCE_CHANGED')
        if now is not None:
            need({key: value for key, value in now.items() if key != 'mode'} ==
                 {key: value for key, value in before.items() if key != 'mode'}, 'STORE_ENTRY_REPLACED')
            expected = {'applied': (STORE_MODES[role],), 'returned': (before['mode'],)}
            need(now['mode'] in expected.get(final, (before['mode'], STORE_MODES[role])), 'STORE_MODE_MISMATCH')
    for name, before in plan['units'].items():
        unit = units[name]
        need(unit_basis(unit) == unit_basis(before), 'UNIT_SOURCE_OR_OWNER_CHANGED')
        if before['parent'] is not None:
            need(unit['parent'] == before['parent'], 'DROP_IN_DIRECTORY_CHANGED')
        elif unit['parent'] is not None:
            need(all(entry.name == DROP_IN for entry in host.drop_in(name).parent.iterdir()),
                 'DROP_IN_DIRECTORY_CHANGED')
        if final == 'returned':
            need(unit['parent'] == before['parent'], 'DROP_IN_DIRECTORY_CHANGED')
        if final is None:
            need(unit['active'] in ('inactive', 'failed'), 'STORE_OWNER_UNIT_NOT_QUIESCED')
            need(all(unit['settings'][key] in (before['settings'][key], desired)
                     for key, desired in TARGET_SETTINGS.items()), 'UNIT_SETTINGS_DRIFT')
        else:
            check_loaded(unit, before, final == 'applied')
    return files, units


def check_loaded(unit, before, applied):
    settings = TARGET_SETTINGS if applied else before['settings']
    need(unit['clean'] and unit['present'] == unit['loaded'] == applied and unit['settings'] == settings,
         'EFFECTIVE_UNIT_SETTINGS_MISMATCH')


def verify(args, host, plan):
    files, _ = inspect(args, host, plan, final='applied')
    host.probe(plan['account'], files['directory']['gid'], files)
    after, _ = inspect(args, host, plan, final='applied')
    need(files == after, 'STORE_CHANGED_DURING_GROUP_PROBE')


def run_action(args, host):
    if args.action == 'plan':
        need(not os.path.lexists(args.journal), 'JOURNAL_ALREADY_EXISTS')
        return plan_report(make_plan(args, host))
    journal = read_journal(args.journal)
    if journal is None:
        need(args.action == 'apply', 'JOURNAL_MISSING')
        plan = make_plan(args, host)
        check_digest(digest(plan), args.plan_sha256)
        inspect(args, host, plan)
        save_journal(args, plan, 'applying', initial=True)
        phase = 'applying'
    else:
        plan, phase = check_journal(args, journal)
    if args.action == 'verify' or (args.action == 'apply' and phase == 'applied'):
        need(phase == 'applied', 'APPLY_NOT_VERIFIED')
        verify(args, host, plan)
        status = 'VERIFIED' if args.action == 'verify' else 'ALREADY_APPLIED'
    elif args.action == 'return' and phase == 'returned':
        inspect(args, host, plan, final='returned')
        status = 'ALREADY_RETURNED'
    else:
        returning = args.action == 'return'
        need(phase in ('applying', 'applied', 'returning') if returning else phase == 'applying', 'JOURNAL_PHASE')
        files, _ = inspect(args, host, plan)
        if returning:
            if phase != 'returning':
                save_journal(args, plan, 'returning')
            host.chmod_store(files, {role: entry['mode'] for role, entry in plan['files'].items() if entry}, True)
        for name, unit in plan['units'].items():
            host.set_drop_in(name, unit['parent'], present=not returning)
        host.systemctl('daemon-reload')
        if returning:
            inspect(args, host, plan, final='returned')
        else:
            files, units = inspect(args, host, plan)
            for name, unit in units.items():
                check_loaded(unit, plan['units'][name], applied=True)
            host.chmod_store(files, STORE_MODES, False)
            verify(args, host, plan)
        save_journal(args, plan, 'returned' if returning else 'applied')
        status = 'RETURNED' if returning else 'APPLIED'
    return dict(status=status, planSha256=digest(plan))


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('plan', 'apply', 'verify', 'return'):
        action.add_argument('--' + name, action='store_const', const=name, dest='action')
    parser.add_argument('--store', type=Path, default=Path('/var/lib/ouf-gateway-operations/gateway-operations.sqlite'),
                        help='Existing SQLite file')
    parser.add_argument('--state-root', type=Path, default=Path('/var/lib'), help='System manager StateDirectory root')
    parser.add_argument('--unit-directory', type=Path, default=Path('/etc/systemd/system'),
                        help='Persistent systemd drop-in root')
    parser.add_argument('--systemctl', type=Path, default=Path('/usr/bin/systemctl'), help='System manager command')
    parser.add_argument('--unit', dest='units', action='append', help='Repeat for every store-owning service')
    parser.add_argument('--store-gid', type=int, help='Assert the store directory GID (default: read its GID)')
    parser.add_argument('--probe-user', required=True, help='Existing non-owner account in the store group')
    parser.add_argument('--journal', type=Path, required=True, help='Private transaction file')
    parser.add_argument('--plan-sha256', help='Plan approval; required for --apply and --return')
    parser.add_argument('--timeout', type=int, default=45, help='Command timeout in seconds')
    args = parser.parse_args(argv)
    args.units = sorted(args.units or DEFAULT_UNITS)
    need(len(args.units) == len(set(args.units)) and
         all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]*\.service', name) for name in args.units), 'UNIT_NAME_INVALID')
    paths = (args.store, args.state_root, args.unit_directory, args.systemctl, args.journal)
    need(all(p is None or (p.is_absolute() and '..' not in p.parts and not any(c.isspace() for c in str(p)))
             for p in paths), 'PATH_INVALID')
    need(args.store.parent != args.state_root and args.store.parent.is_relative_to(args.state_root), 'STATE_ROOT_MISMATCH')
    if args.action in ('apply', 'return') or args.plan_sha256 is not None:
        need(re.fullmatch(r'[a-f0-9]{64}', args.plan_sha256 or ''), 'PLAN_SHA256_REQUIRED')
    need(1 <= args.timeout <= 300 and (args.store_gid is None or args.store_gid > 0), 'OPTION_OUT_OF_RANGE')
    return args


@contextmanager
def host_lock(args):
    import fcntl

    trusted_directory(args.store.parent.parent)
    trusted_directory(args.unit_directory)
    trusted_directory(args.journal.parent)
    directory = os.open(args.unit_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        lock_type = fcntl.LOCK_SH if args.action in ('plan', 'verify') else fcntl.LOCK_EX
        try:
            fcntl.flock(directory, lock_type | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Held('CONCURRENT_STORE_OPERATION') from None
        yield
    finally:
        os.close(directory)


def main(argv=None):
    try:
        args = parse_args(argv)
        need(sys.platform == 'linux' and os.geteuid() == 0, 'LINUX_ROOT_REQUIRED')
        with host_lock(args):
            report = run_action(args, Host(args))
    except Held as exc:
        report = dict(status='HELD', reason=str(exc))
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError):
        report = dict(status='HELD', reason='HOST_OR_JOURNAL_ERROR')
    print(encode(report).decode(), end='')
    return int(report['status'] == 'HELD')


if __name__ == '__main__':
    sys.exit(main())
