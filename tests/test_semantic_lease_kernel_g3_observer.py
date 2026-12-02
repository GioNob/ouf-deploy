"""Portable observer denials and native Linux descriptor handoff."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shlex
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
from tools.semantic_lease_kernel_migration import g3_observer as observer, g3_observer_locks as locks


class Observer(unittest.TestCase):
    def test_authentication_verifies_chain_and_refuses_stop_or_other_head(self):
        cfg = {key: key for key in ('anchorBinding', 'mandateRoot', 'opensslBinding', 'installationRef',
                                    'entityRef', 'issuerRef')}
        head = {'sequence': 2, 'sha256': 'a' * 64, 'decision': 'OPERATE'}
        with patch.object(observer.authorization, 'head', return_value=head) as read:
            self.assertEqual(observer.authenticate(cfg, Path('/issuer'), head['sha256']), head)
            self.assertEqual(read.call_args.args[1:8], ('anchorBinding', 'mandateRoot', 'opensslBinding',
                           Path('/issuer'), 'installationRef', 'entityRef', 'issuerRef'))
            with self.assertRaisesRegex(ValueError, 'G3_OBSERVER_HEAD_CHANGED'):
                observer.authenticate(cfg, Path('/issuer'), 'b' * 64)
            read.return_value = {**head, 'decision': 'STOP'}
            with self.assertRaisesRegex(ValueError, 'OPERATION_NOT_OPERATE'):
                observer.authenticate(cfg, Path('/issuer'), head['sha256'])

    def test_stopped_requires_exact_two_cids_and_all_docker_flags(self):
        roles = {'adapter': 'a' * 64, 'southbound': 'b' * 64}
        stop = dict(Status='exited', Pid=0, Running=False, Paused=False, Restarting=False, Dead=False)
        rows = [dict(Id=cid, State=stop.copy(), RestartCount=0, RestartPolicy='no') for cid in roles.values()]
        cfg = {'dockerSocket': 'unix:///run/sample.sock', 'docker': {'path': 'docker', 'sha256': 'c' * 64}}
        with (patch.object(boot, 'safe', Path), patch.object(boot, 'ancestors'),
              patch.object(observer.operate, 'command') as read):
            def result():
                read.return_value = b'\n'.join(boot.canonical(row) for row in rows)
                return observer.docker_stopped(cfg, roles)

            self.assertEqual([row[0] for row in result()], list(roles.values()))
            rows[1]['State']['Pid'] = False
            with self.assertRaisesRegex(ValueError, observer.COHORT):
                result()
            rows[1]['State']['Pid'] = 0
            rows[1]['State']['Restarting'] = True
            with self.assertRaisesRegex(ValueError, observer.COHORT):
                result()
            rows[1]['State']['Restarting'] = False
            rows[1]['Id'] = rows[0]['Id']
            with self.assertRaisesRegex(ValueError, observer.COHORT):
                result()

    def test_terminal_epoch_requires_bound_history_and_no_surviving_process(self):
        cfg = {'registryRoot': '/registry'}
        roles = {'adapter': 'a' * 64}
        row = {'epoch': 1, 'state': 'DELETED', 'authorizationSha256': 'digest', 'configurationHash': 'config',
               'bootId': 'now', 'generation': {'pid': 42, 'startTicks': 12}}
        payload = {'decision': 'OPERATE', 'runtimeConfigurationSha256': 'config',
                   'roles': {'adapter': {'containerId': roles['adapter']}}}
        epochs = SimpleNamespace(TERMINAL={'DELETED'}, current=lambda *_: row, start_ticks=lambda _: None)
        runtime = SimpleNamespace(private_directory=lambda _: None, epoch_inventory=lambda *_: [row])

        def result():
            return observer.terminal_epochs(cfg, runtime, epochs, {'digest': payload}, roles, 'now')

        self.assertEqual(result(), {'adapter': 1})
        epochs.start_ticks = lambda _: 12
        with self.assertRaisesRegex(ValueError, observer.EPOCH):
            result()
        row['bootId'] = 'previous'
        self.assertEqual(result(), {'adapter': 1})
        payload['roles']['adapter']['containerId'] = 'different'
        with self.assertRaisesRegex(ValueError, observer.EPOCH):
            result()
        epochs.current = lambda *_: None
        with self.assertRaisesRegex(ValueError, observer.EPOCH):
            result()

    def test_cgroups_require_the_unified_host_mount_and_the_signed_role_binding(self):
        mount = Path('/sys/fs/cgroup')
        roles = {'adapter': 'a' * 64, 'southbound': 'b' * 64}
        leaf = {role: str(mount / f'docker-{cid}.scope') for role, cid in roles.items()}
        owner = {'cohortCgroups': leaf}
        mountinfo = os.fsencode(f'31 24 0:27 / {mount} rw - cgroup2 cgroup rw\n')
        with (patch.object(Path, 'read_bytes', return_value=mountinfo) as table,
              patch.object(boot, 'safe', Path), patch.object(observer.os.path, 'samefile', return_value=True),
              patch.object(observer.journal, 'cohort_empty') as empty):
            observer.cohort_cgroups(owner, roles)
            empty.assert_called_once_with(owner, boot)
            with patch.dict(leaf, adapter=leaf['southbound']):
                with self.assertRaisesRegex(ValueError, observer.COHORT):
                    observer.cohort_cgroups(owner, roles)
            table.return_value = mountinfo.replace(b' / ', b' /subtree ')
            with self.assertRaisesRegex(ValueError, observer.COHORT):
                observer.cohort_cgroups(owner, roles)

    def test_waiting_belongs_to_the_running_invocation_and_head(self):
        sup = {'statusPath': 'status', 'limits': {'heartbeatSeconds': 1}}
        status = {'schema': 'ouf.semantic-provider-lease-supervisor-status.v1', 'state': 'WAITING',
                  'reason': 'EPOCH_NOT_LIVE', 'authorizationSequence': 2, 'updatedAt': 99,
                  'epochs': {'adapter': None, 'southbound': 3}}
        file = SimpleNamespace(st_mtime_ns=99 * 10**9, st_ctime_ns=99 * 10**9, st_dev=1, st_ino=2)
        with (patch.object(boot, 'safe', return_value=SimpleNamespace(lstat=lambda: file)),
              patch.object(boot, 'private', side_effect=lambda _: boot.canonical(status)),
              patch.object(observer.time, 'time_ns', return_value=100 * 10**9),
              patch.object(observer.time, 'monotonic_ns', return_value=10 * 10**9)):
            def result(started_us=8 * 10**6):
                return observer.waiting(sup, 2, {'adapter': 3, 'southbound': 3}, started_us)

            result()
            with self.assertRaisesRegex(ValueError, observer.SUPERVISOR):
                result(9_500_000)
            for key, invalid in [('authorizationSequence', 1), ('state', 'ACTIVE'), ('updatedAt', 97),
                                 ('reason', 'CONFIGURATION_DRIFT'), ('epochs', {'adapter': 2, 'southbound': 3})]:
                with self.subTest(key=key), patch.dict(status, {key: invalid}):
                    with self.assertRaisesRegex(ValueError, observer.SUPERVISOR):
                        result()

    def test_failure_leaves_stdout_empty_and_does_not_expose_private_data(self):
        with (patch.object(boot, 'private', side_effect=OSError('/private/example')),
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            rc = observer.main(['--configuration', 'conf', '--configuration-sha256', 'd' * 64,
                                'observe', 'a' * 64])
        self.assertEqual((rc, out.getvalue(), err.getvalue()), (1, '', 'HELD G3_OBSERVER_EVIDENCE_UNPROVEN\n'))


class LockOrder(unittest.TestCase):
    def test_operations_issuer_guard_common_and_shared_guard_once(self):
        owner = {'operationLockFiles': ['/b', '/a'], 'authorizationDirectory': '/issuer', 'commonLockFile': '/common'}
        self.assertEqual([(p.name, d) for p, d in locks.layout(owner, '/guard')],
                         [('a', False), ('b', False), ('issuer', True), ('guard', False), ('common', False)])
        self.assertEqual([p.name for p, _ in locks.layout(owner, '/common')], ['a', 'b', 'issuer', 'common'])


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'requires native Linux root custody')
class NativeLocks(unittest.TestCase):
    def test_inheritance_confirms_actual_exclusive_locks_and_releases_on_exit(self):
        with TemporaryDirectory(dir='/run') as temp:
            root = Path(temp)
            owner = {'operationLockFiles': [str(root / name) for name in ('b', 'a')],
                     'authorizationDirectory': str(root / 'issuer'), 'commonLockFile': str(root / 'common')}
            entries = locks.layout(owner)
            for path, directory in entries:
                if directory:
                    path.mkdir(mode=0o700)
                else:
                    boot.write_once(path, b'')
            launcher = root / 'observer'
            script = (f'import os,sys; sys.path.insert(0,{str(ROOT)!r}); '
                      'from tools.semantic_lease_kernel_migration import g3_observer_locks as L\n'
                      f'with L.held(L.layout({owner!r}), os.environ[L.HANDOFF]): print("{{}}")')
            raw = ('#!/bin/sh\nexec ' + shlex.join([sys.executable, '-I', '-B', '-c', script]) + '\n').encode()
            boot.write_once(launcher, raw)
            launcher.chmod(0o755)
            binding = {'path': str(launcher), 'sha256': boot.sha(raw)}
            with locks.held(entries) as fds:
                with self.assertRaises(BlockingIOError), locks.held(entries):
                    self.fail('accepted contended locks')
                self.assertEqual(locks.invoke(binding, 'a' * 64, fds), {})
                with self.assertRaisesRegex(ValueError, locks.DENIED):
                    locks.confirm(entries, tuple(reversed(fds)))
            with locks.held(entries):
                self.assertTrue(True)
            fds = [os.open(path, os.O_RDONLY) for path, _ in entries]
            try:
                with self.assertRaisesRegex(ValueError, locks.DENIED):
                    locks.confirm(entries, fds)
            finally:
                for fd in fds:
                    os.close(fd)


if __name__ == '__main__':
    unittest.main()
