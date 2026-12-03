"""Portable observer denials and native Linux descriptor handoff."""
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shlex
import shutil
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
from tools.semantic_lease_kernel_migration import g3_observer as observer, g3_observer_locks as locks
from tools.semantic_lease_kernel_migration import site_composer as composer


class Observer(unittest.TestCase):
    def test_driver_launcher_execs_with_the_verified_python_descriptor(self):
        python = {'path': '/usr/bin/python3.11', 'sha256': 'a' * 64}
        launcher = {'path': '/run/observer', 'sha256': 'b' * 64}
        script = composer.observer_script(python, ['-I', '-B', '/delivery/observe.py'])
        self.assertIn(b'exec -a /usr/bin/python3.11 "/proc/self/fd/${OUF_G3_OBSERVER_PYTHON_FD:?}"', script)

        executable = SimpleNamespace(fileno=lambda: 18)
        process = SimpleNamespace(returncode=0, stdout=SimpleNamespace(close=lambda: None), wait=lambda: 0)
        with (patch.object(os, 'pread', return_value=script, create=True) as inspect,
              patch.object(locks, 'pinned_launcher', return_value=nullcontext((launcher['path'], 17))),
              patch.object(composer, 'verified_executable',
                           return_value=nullcontext((executable, python['sha256']))) as verify,
              patch.object(locks.boot, 'executable'),
              patch.object(locks, 'read_output', return_value=b'{}'),
              patch.object(locks.subprocess, 'Popen', return_value=process) as launch):
            self.assertEqual(locks.invoke(launcher, 'c' * 64, (7, 8)), {})
        inspect.assert_called_once_with(17, 4096, 0)
        verify.assert_called_once_with(python)
        self.assertEqual(launch.call_args.kwargs['pass_fds'], (7, 8, 17, 18))
        self.assertEqual(launch.call_args.kwargs['env'][composer.OBSERVER_PYTHON_FD], '18')

    def test_explicit_guard_is_required_before_reading_the_selection(self):
        cfg = dict.fromkeys(observer.FIELDS)
        with patch.object(boot, 'sealed_receipt') as selection:
            for invalid in (None, False, [], '', 'relative.lock'):
                with self.subTest(guard=invalid), self.assertRaises(ValueError):
                    observer.observe({**cfg, 'guardLock': invalid}, 'a' * 64)
            selection.assert_not_called()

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
        with patch.object(boot, 'safe', Path), patch.object(observer, 'execute_bounded') as read:
            def result():
                read.return_value = b'\n'.join(boot.canonical(row) for row in rows)
                return observer.docker_stopped(cfg, roles)

            self.assertEqual([row[0] for row in result()], list(roles.values()))
            self.assertEqual(read.call_args.args[0], cfg['docker'])
            self.assertEqual(read.call_args.kwargs, {'timeout': 10, 'limit': 131_072})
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

    def test_cgroups_deny_shadowed_leaves_even_when_their_paths_are_missing(self):
        root = Path('/sys/fs/cgroup')
        roles = {'adapter': 'a' * 64, 'southbound': 'b' * 64}
        parent = root / 'system.slice'
        paths = {role: str(parent / f'docker-{cid}.scope') for role, cid in roles.items()}
        owner = {'cohortCgroups': paths}
        host = os.fsencode(f'31 24 0:27 / {root} rw - cgroup2 cgroup rw\n')

        def extra(target):
            return os.fsencode(f'32 31 0:28 / {target} rw - tmpfs tmpfs rw\n')

        with (patch.object(Path, 'read_bytes') as read, patch.object(boot, 'safe', Path),
              patch.object(observer.os.path, 'samefile', return_value=True),
              patch.object(observer.journal, 'cohort_empty') as empty):
            read.return_value = host + extra(root / 'system.slice-other')
            observer.cohort_cgroups(owner, roles)
            empty.assert_called_once_with(owner, boot)
            empty.reset_mock()
            for shadow in (parent, Path(paths['adapter']), Path(paths['adapter']) / 'cgroup.events'):
                with self.subTest(shadow=shadow), self.assertRaisesRegex(ValueError, observer.COHORT):
                    read.return_value = host + extra(shadow)
                    observer.cohort_cgroups(owner, roles)
            empty.assert_not_called()
            read.side_effect = [host, host + extra(parent)]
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
    def test_launcher_uses_verified_bytes_when_path_is_replaced_at_exec(self):
        with TemporaryDirectory(dir='/run') as temp:
            root = Path(temp)
            launcher, replacement, marker = (root / name for name in ('observer', 'replacement', 'ran'))
            trusted = b'#!/bin/sh\nprintf "{}\\n"\n'
            for path, raw in ((launcher, trusted), (replacement, f'#!/bin/sh\n: > {marker}\n'.encode())):
                boot.write_once(path, raw)
                path.chmod(0o755)
            binding = {'path': str(launcher), 'sha256': boot.sha(trusted)}
            popen = composer.subprocess.Popen

            def swap_then_exec(*args, **kwargs):
                os.replace(launcher, root / 'original')
                os.replace(replacement, launcher)
                return popen(*args, **kwargs)

            with patch.object(composer.subprocess, 'Popen', side_effect=swap_then_exec):
                with self.assertRaisesRegex(ValueError, 'EXECUTABLE_HASH_CHANGED'):
                    locks.invoke(binding, 'a' * 64, ())
            self.assertFalse(marker.exists())

    def test_driver_launcher_ignores_python_path_replacement_at_exec(self):
        # /run can be mounted noexec, which rejects Python before the exec handoff.
        with TemporaryDirectory(dir='/root') as temp:
            root = Path(temp)
            self.assertFalse(os.statvfs(root).f_flag & os.ST_NOEXEC, 'Python fixture requires an executable mount')
            launcher, python, replacement, result = (root / name for name in ('observer', 'python', 'replacement', 'result'))
            shutil.copyfile(Path(sys.executable).resolve(), python)
            python.chmod(0o755)
            replacement.write_bytes(b'#!/bin/sh\nexit 99\n')
            replacement.chmod(0o755)
            python_binding = {'path': str(python), 'sha256': composer.file_hash(python, executable=True)}
            code = f'import sys; from pathlib import Path; Path({str(result)!r}).write_text(sys.executable); print("{{}}")'
            raw = composer.observer_script(python_binding, ['-I', '-B', '-c', code])
            boot.write_once(launcher, raw)
            launcher.chmod(0o700)
            binding = {'path': str(launcher), 'sha256': boot.sha(raw)}
            popen = composer.subprocess.Popen

            def swap_then_exec(*args, **kwargs):
                os.replace(replacement, python)
                return popen(*args, **kwargs)

            with patch.object(composer.subprocess, 'Popen', side_effect=swap_then_exec):
                with self.assertRaisesRegex(ValueError, 'BOUND_FILE_CHANGED'):
                    locks.invoke(binding, 'a' * 64, ())
            self.assertEqual(result.read_text(), str(python))

    def test_launcher_captures_output_without_a_tempfile_and_rejects_excess(self):
        with TemporaryDirectory(dir='/run') as temp:
            launcher = Path(temp) / 'observer'
            for size in (2, 4097):
                raw = ('#!/bin/sh\nexec ' + shlex.join([sys.executable, '-I', '-B', '-c',
                       f'print("{{}}" if {size} == 2 else "x" * {size}, end="")']) + '\n').encode()
                boot.write_once(launcher, raw)
                launcher.chmod(0o755)
                binding = {'path': str(launcher), 'sha256': boot.sha(raw)}
                with patch('tempfile.TemporaryFile', side_effect=AssertionError('stdout spooled to a file')):
                    if size == 2:
                        self.assertEqual(locks.invoke(binding, 'a' * 64, ()), {})
                    else:
                        with self.assertRaisesRegex(ValueError, 'G3_RECONCILE_OBSERVATION'):
                            locks.invoke(binding, 'a' * 64, ())
                launcher.unlink()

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
