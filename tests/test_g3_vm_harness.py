"""Portable protocol tests for the hosted VM lab. No network or hypervisor."""
import hashlib
import json
import os
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

VM = Path(__file__).resolve().parent / "vm"
sys.path.insert(0, str(VM))
from harness import (LIVE_LIFECYCLE, MOUNTPOINTS, SEMANTIC_T2, offline_base, scenario_run,
                     stage_adapter_switch, stage_semantic_t2_executor, stage_suite, uses_site_engine, wait_boot)
from receipts import contract, engine_observation, evaluate, receipt, report

FIRST = "2989822c-c8a2-4dff-889d-985eeff83c2e"
SECOND = "ec1cc147-9a25-4ccb-b947-6267a98d243c"


class GuestCommandTests(unittest.TestCase):
    def test_fixture_import_probes_the_same_cli_and_reports_stderr(self):
        sys.path.insert(0, str(VM / "g3"))
        self.addCleanup(sys.path.pop, 0)
        from fixture_image import import_image

        docker = ("/usr/local/bin/docker", "--host", "unix:///var/run/docker.sock")
        ready = [*docker, "info"]
        load_image = [*docker, "import", "-", "g3-vm-fixture:local"]
        failure = subprocess.CalledProcessError(1, load_image, stderr=b"snapshotter refused import\n")
        with (tempfile.TemporaryDirectory() as root,
              patch("fixture_image.subprocess.check_output", return_value=b"tar stream"),
              patch("fixture_image.subprocess.run") as run):
            run.side_effect = subprocess.CalledProcessError(1, ready)
            with self.assertRaises(subprocess.CalledProcessError):
                import_image(root, "g3-vm-fixture:local", docker)
            run.assert_called_once_with(ready, stdout=subprocess.DEVNULL, check=True, timeout=15)

            run.reset_mock()
            run.side_effect = [None, failure]
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                import_image(root, "g3-vm-fixture:local", docker)
            self.assertEqual(run.call_args_list, [
                call(ready, stdout=subprocess.DEVNULL, check=True, timeout=15),
                call(load_image, input=b"tar stream", stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                     check=True, timeout=30),
            ])
            self.assertIs(raised.exception, failure)
            self.assertIn("snapshotter refused import", raised.exception.__notes__[0])

    def test_semantic_t2_executor_imports_runbooks_from_staged_library(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp)
            stage_semantic_t2_executor(destination)
            subprocess.run([sys.executable, '-I', '-B', '-c', '''
import sys
from pathlib import Path

library = Path(sys.argv[1])
sys.path.insert(0, str(library))
import runbooks
from module_release import profile_options

assert Path(runbooks.__file__) == library / 'runbooks.py'
assert Path(profile_options.__file__) == library / 'module_release' / 'profile_options.py'
''', str(destination / 'semantic-t2-executor')], cwd=destination, check=True, timeout=30)

    def test_semantic_release_controller_imports_from_the_staged_delivery(self):
        with tempfile.TemporaryDirectory() as temp:
            destination = Path(temp)
            stage_adapter_switch(destination, quota=False)
            delivery = destination / 'adapter-switch-controllers'
            subprocess.run([sys.executable, '-I', '-B', '-c', '''
import sys
from pathlib import Path

delivery = Path(sys.argv[1])
sys.path.insert(0, str(delivery))
from tools.semantic_provider_r3 import semantic_t2

assert Path(semantic_t2.__file__).is_relative_to(delivery)
''', str(delivery)], cwd=destination, check=True, timeout=30)

    def test_command_error_keeps_stderr_and_exit_code(self):
        sys.path.insert(0, str(VM / 'g3'))
        self.addCleanup(sys.path.pop, 0)
        from observe import command

        self.assertEqual(command(sys.executable, '-c', 'print("ok")'), 'ok')
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            command(sys.executable, '-c', 'import sys; sys.stderr.write("mount refused\\n"); sys.exit(32)')
        self.assertEqual(raised.exception.returncode, 32)
        self.assertEqual(raised.exception.stderr.strip(), 'mount refused')
        self.assertIn('exit status 32', str(raised.exception))
        self.assertIn('mount refused', str(raised.exception))


class PlanTraceTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(VM / 'g3'))
        self.addCleanup(sys.path.pop, 0)
        import plan_trace
        self.trace = plan_trace

        self.socket = '/var/run/docker.sock'
        self.cids = ('a' * 64, 'b' * 64)
        self.openssl = '/usr/bin/openssl'
        self.readers = {(7, 21)}
        self.socket_stats = {self.socket: self.socket_stat(7, 42)}
        self.enterContext(patch.object(plan_trace, 'stat', side_effect=self.stat_path, create=True))
        self.enterContext(patch.object(plan_trace.os, 'makedev', side_effect=lambda major, minor: major * 256 + minor,
                                       create=True))
        allowed = [self.connect(self.socket, 111),
                   '101 write(4<UNIX-STREAM:[111->222]>, "HEAD /_ping HTTP/1.1\\r\\n", 21) = 21']
        for cid in self.cids * 2:
            allowed.extend((f'102 write(4<UNIX-STREAM:[111->222]>, "GET /v1.47/containers/{cid}/json HTTP/1.1\\r\\n", 121 <unfinished ...>',
                            '102 <... write resumed>) = 121'))
        for suffix in ('aaaaaaaa', 'bbbbbbbb'):
            directory = f'/tmp/ouf-mandate-verification-{suffix}'
            allowed.append(f'100 mkdir("{directory}", 0700) = 0')
            for name in ('public.der', 'signature.bin', 'frame.bin'):
                path = f'{directory}/{name}'
                allowed.extend((f'100 openat(AT_FDCWD, "{path}", O_WRONLY|O_CREAT|O_CLOEXEC, 0600) = 3<{path}>',
                                f'100 unlinkat(9<{directory}>, "{name}", 0) = 0'))
            allowed.append(f'100 rmdir("{directory}") = 0')
        allowed.extend(('100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#1>(deleted)',
                        '100 newfstatat(8</actual>, "", {st_dev=makedev(0, 7), st_ino=21, '
                        'st_mode=S_IFREG|0755}, AT_EMPTY_PATH) = 0',
                        '103 execve("/proc/100/fd/8", ["openssl", "version"], []) = 0',
                        '103 clone(child_stack=0x1, flags=CLONE_VM|CLONE_THREAD) = 105',
                        '105 write(1</tmp/#1>(deleted), "OpenSSL version", 15) = 15'))

        self.allowed = allowed

    @staticmethod
    def socket_stat(device, inode):
        return SimpleNamespace(st_mode=stat.S_IFSOCK, st_dev=device, st_ino=inode)

    def stat_path(self, path):
        if path not in self.socket_stats:
            raise FileNotFoundError(path)
        return self.socket_stats[path]

    @staticmethod
    def connect(path, inode):
        return f'101 connect(4<UNIX-STREAM:[{inode}]>, {{sa_family=AF_UNIX, sun_path="{path}"}}, 110) = 0'

    def summarize(self, *extra, launcher=None):
        return self.trace.effects([*self.allowed, *extra], self.socket, self.cids, self.readers, launcher)

    def test_strace_interleaves_resumed_errno_with_session_syscalls_and_signals(self):
        calls = self.trace.calls([
            '1262<bash> setsid()                     = 1262<bash>\n',
            '1262<bash> openat(AT_FDCWD</root>, "/dev/tty", O_RDWR|O_NONBLOCK <unfinished ...>\n',
            '1263<sh>   ioctl(0</dev/pts/0<char 136:0>>, TIOCSCTTY, 0) = -1 EPERM (Operation not permitted)\n',
            '1262<bash> --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=1263, si_status=0} ---\n',
            '1262<bash> <... openat resumed>)        = -1 ENXIO (No such device or address)\n',
            '1262<bash> openat(AT_FDCWD</root>, "/tmp/a) = b", O_RDONLY <unfinished ...>\n',
            '1262<bash> <... openat resumed>)        = ? ERESTARTSYS (To be restarted if SA_RESTART is set)\n',
            '1262<bash> dup(4<UNIX-STREAM:[111->222]>) = 5<UNIX-STREAM:[111->222]>\n',
        ])
        self.assertEqual(list(calls), [
            ('1262', 'bash', 'setsid', ') = 1262<bash>'),
            ('1263', 'sh', 'ioctl', '0</dev/pts/0<char 136:0>>, TIOCSCTTY, 0) = -1 EPERM (Operation not permitted)'),
            ('1262', 'bash', 'openat', 'AT_FDCWD</root>, "/dev/tty", O_RDWR|O_NONBLOCK) = -1 ENXIO '
             '(No such device or address)'),
            ('1262', 'bash', 'openat', 'AT_FDCWD</root>, "/tmp/a) = b", O_RDONLY) = ? ERESTARTSYS '
             '(To be restarted if SA_RESTART is set)'),
            ('1262', 'bash', 'dup', '4<UNIX-STREAM:[111->222]>) = 5<UNIX-STREAM:[111->222]>'),
        ])

    def test_strace_terminates_exit_calls_without_a_resume(self):
        calls = self.trace.calls([
            '1262<bash> exit_group(0 <unfinished ...>',
            '1263<sh>   exit_group(127)               = ?',
            '1263<sh>   +++ exited with 127 +++',
            '1262<bash> +++ exited with 0 +++',
            '1264<sh>   exit_group(1 <unfinished ...>) = ?',
            '1264<sh>   +++ exited with 1 +++',
            '1265<sh>   +++ killed by SIGKILL +++',
        ])
        self.assertEqual(list(calls), [
            ('1263', 'sh', 'exit_group', '127) = ?'),
            ('1262', 'bash', 'exit_group', '0) = ?'),
            ('1264', 'sh', 'exit_group', '1) = ?'),
        ])

    def test_strace_keeps_calls_without_a_return_when_the_tracee_dies(self):
        calls = self.trace.calls([
            '412   write(4</scratch/result>, "data", 4 <unfinished ...>',
            '410   exit_group(0)                     = ?',
            '412   <... write resumed> <unfinished ...>) = ?',
            '412   +++ exited with 0 +++',
            '410   +++ exited with 0 +++',
            '420   openat(AT_FDCWD, "/scratch/fifo", O_WRONLY <unfinished ...>',
            '421   openat(AT_FDCWD, "/scratch/fifo", O_WRONLY <unfinished ...>) = ?',
            '421   +++ killed by SIGKILL +++',
            '420   +++ killed by SIGKILL +++',
        ])
        self.assertEqual(list(calls), [
            ('412', None, 'write', '4</scratch/result>, "data", 4) = ?'),
            ('410', None, 'exit_group', '0) = ?'),
            ('421', None, 'openat', 'AT_FDCWD, "/scratch/fifo", O_WRONLY) = ?'),
            ('420', None, 'openat', 'AT_FDCWD, "/scratch/fifo", O_WRONLY) = ?'),
        ])

    def test_strace_reports_the_suspended_line_without_trace_payloads(self):
        prefix = (
            '410   close(3) = 0',
            '412<private-comm> write(4</private/file>, "private-payload", 15 <unfinished ...>',
        )
        for suffix in (
            (),
            ('412<private-comm> <... write resumed> <unfinished ...>) = ?',),
            ('412<private-comm> <... write resumed>) = ?', '413   +++ killed by SIGKILL +++'),
            ('412<private-comm> --- SIGTERM {si_signo=SIGTERM, si_code=SI_USER, si_pid=410, si_uid=0} ---',),
            ('412<private-comm> close(4</private/file>) = 0',),
            ('412<private-comm> <... write resumed>) = malformed-private-return',),
        ):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError) as raised:
                list(self.trace.calls([*prefix, *suffix]))
            self.assertEqual(str(raised.exception),
                             'VM_PLAN_TRACE_INCOMPLETE pid=412 syscall=write line=2 '
                             'record=write(<redacted> <unfinished ...>')

    def test_strace_reports_the_shape_of_an_unclassified_record(self):
        prefix = '5856<private-comm> '
        for line, shape in (
            ('<... resumed>) = ?', '<... resumed>) = ?'),
            ('--- invalid-signal {si_signo=private-signal} ---', '--- <redacted> {<redacted>} ---'),
            ('+++ exited with private-status +++', '+++ exited with <redacted> +++'),
            ('<... resumed> "private \\"resumed\\"" 4</secret/file>) = ?',
             '<... resumed> <redacted> <redacted>) = ?'),
        ):
            with self.subTest(line=line), self.assertRaises(ValueError) as raised:
                list(self.trace.calls(['5855 close(3) = 0', prefix + line]))
            self.assertEqual(str(raised.exception),
                             f'VM_PLAN_TRACE_INCOMPLETE pid=5856 syscall=? line=2 record={shape}')

    def test_strace_rejects_malformed_or_unresolved_records(self):
        unfinished = '1262<bash> openat(AT_FDCWD, "/dev/tty", O_RDWR <unfinished ...>'
        resumed = '1262<bash> <... openat resumed>) = -1 ENXIO (No such device or address)'
        for lines in (
            ('no pid',),
            ('1262<bash> arbitrary text',),
            ('1262<bash> --- arbitrary text ---',),
            ('1262<bash> setsid() = fake) = 1262',),
            ('1262<bash> openat(AT_FDCWD, "/dev/tty, O_RDWR) = -1 ENXIO',),
            (resumed,),
            (unfinished,),
            (unfinished, unfinished, resumed),
            (unfinished, '1262<bash> setsid() = 1262', resumed),
            (unfinished, resumed.replace('1262', '1263')),
            (unfinished, resumed.replace('openat resumed', 'ioctl resumed')),
            (unfinished, resumed + ' trailing garbage'),
            (unfinished, '1262<bash> +++ exited with 0 +++'),
            (unfinished, '1263<sh> +++ killed by SIGKILL +++'),
            (unfinished + ') = 0', '1262<bash> +++ killed by SIGKILL +++'),
            (unfinished, '1262<bash> <... openat resumed> <unfinished ...>) = ?', resumed),
            ('1262<bash> exit_group(1) = ?', '1262<bash> +++ exited with 0 +++'),
            ('1262<bash> exit_group(1 <unfinished ...>', '1262<bash> +++ exited with 0 +++'),
            ('1262<bash> exit_group(0 <unfinished ...>', '1263<sh> +++ exited with 0 +++'),
            ('1262<bash> exit_group(0 <unfinished ...>', '1262<bash> +++ exited with 256 +++'),
        ):
            with self.subTest(lines=lines), self.assertRaisesRegex(ValueError, '^VM_PLAN_TRACE_INCOMPLETE '):
                list(self.trace.calls(lines))

    def test_unchanged_snapshot_is_insufficient_when_engine_or_temp_effects_drift(self):
        read_only, summarize = self.trace.read_only, self.summarize
        self.assertTrue(read_only(True, summarize()))
        self.assertFalse(read_only(False, summarize()))
        self.assertFalse(read_only(True, self.trace.effects([], self.socket, self.cids, self.readers)))
        posted = summarize(f'102 write(4<UNIX-STREAM:[111->222]>, "POST /containers/{self.cids[0]}/start HTTP/1.1\\r\\n", 99) = 99')
        self.assertEqual(posted['dockerOtherWrites'], 1)
        self.assertFalse(read_only(True, posted))
        spooled = summarize('100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#2>(deleted)',
                            '104 execve("/usr/bin/python3", ["python3"], []) = 0',
                            '104 write(1</tmp/#2>(deleted), "{}", 2) = 2')
        self.assertGreater(spooled['unexpectedFileEffects'], 0)
        self.assertFalse(read_only(True, spooled))

    def test_descriptor_exec_uses_stat_identity_and_ignores_argv_zero(self):
        prior_stat = '100 newfstatat(8</actual>,'
        exec_prefix = '103 execve("/proc/100/fd/8", ["openssl",'
        for owner, target, argv_zero, dev, ino, intervening, allowed in (
            (100, '/proc/100/fd/8', 'different-name', 7, 21, [], True),
            (103, '/proc/self/fd/8', 'different-name', 7, 21, [], True),
            (100, '/proc/100/fd/8', self.openssl, 7, 22, [], False),
            (100, '/proc/100/fd/8', self.openssl, 8, 21, [], False),
            (100, '/proc/100/fd/8', self.openssl, 7, 21, ['100 close(8</actual>) = 0'], False),
            (100, '/proc/100/fd/8', self.openssl, 7, 21, ['100 dup2(3</other>, 8</actual>) = 8</other>'], False),
            (100, '/proc/100/fd/8', self.openssl, 7, 21,
             ['100 dup2(3</other<nested>>, 8</actual>) = 8</other<nested>>'], False),
            (100, '/proc/100/fd/9', self.openssl, 7, 21, [], False),
        ):
            with self.subTest(target=target, argv_zero=argv_zero, dev=dev, ino=ino, intervening=intervening):
                descriptor = f'103 execve("{target}", ["{argv_zero}",'
                observed = (f'{owner} newfstatat(8</actual>, "", {{st_dev=makedev(0, {dev}), st_ino={ino}, '
                            'st_mode=S_IFREG|0755}, AT_EMPTY_PATH) = 0')
                lines = []
                for line in self.allowed:
                    if line.startswith(prior_stat):
                        continue
                    if line.startswith(exec_prefix):
                        lines.extend((observed, *intervening, line.replace(exec_prefix, descriptor)))
                    else:
                        lines.append(line)
                result = self.trace.effects(lines, self.socket, self.cids, self.readers)
                self.assertEqual(self.trace.read_only(True, result), allowed)

    def test_anonymous_snapshot_writes_require_a_traced_memfd(self):
        created = '103 memfd_create("ouf-g3-executable", MFD_ALLOW_SEALING) = 6</memfd:ouf-g3-executable>(deleted)'
        written = '103 write(6</memfd:ouf-g3-executable>(deleted), "bytes", 5) = 5'
        self.assertTrue(self.trace.read_only(True, self.summarize(created, written)))
        self.assertFalse(self.trace.read_only(True, self.summarize(written)))

    def test_receipt_reports_unexpected_effects_with_only_public_trace_metadata(self):
        summary = self.summarize(
            '100<python3.13> fstat(8</usr/bin/openssl>, {st_dev=makedev(0, 7), st_ino=21, st_mode=S_IFREG|0755}) = 0',
            '110<python3.13> execve("/proc/100/fd/8", ["hidden-argv"], ["hidden-env"]) = 0',
            '110<openssl> clone(child_stack=NULL, flags=CLONE_FILES|CLONE_THREAD) = 111<openssl>',
            '111<openssl> write(4</tmp/hidden-name>, "hidden-payload", 14 <unfinished ...>',
            '111<openssl> <... write resumed>) = 14',
            '112<bash> execve("/usr/bin/bash", ["bash"], []) = 0',
            '112<bash> openat(AT_FDCWD, "/dev/tty", O_RDWR) = -1 ENXIO (No such device or address)',
            '112<hidden-comm> rename("/var/lib/g3-vm/pointer", "/hidden-destination") = 0',
        )
        self.assertEqual(self.summarize()['unexpectedFileEffectDetails'], [])
        self.assertEqual(summary['unexpectedFileEffects'], 2)
        self.assertCountEqual(summary['unexpectedFileEffectDetails'], [
            {'syscall': 'write', 'path': '/tmp/<redacted>', 'pid': 111, 'comm': 'openssl',
             'executableIdentity': {'device': 7, 'inode': 21}, 'returnValue': 14, 'errno': None},
            {'syscall': 'rename', 'path': '/var/lib/g3-vm/pointer', 'destination': '<redacted>',
             'pid': 112, 'comm': '<redacted>', 'executableIdentity': None, 'returnValue': 0, 'errno': None},
        ])
        self.assertEqual(summary['failedOpenDetails'], [
            {'syscall': 'openat', 'path': '/dev/tty', 'pid': 112, 'comm': 'bash',
             'executableIdentity': None, 'returnValue': -1, 'errno': 'ENXIO'},
        ])
        self.assertNotIn('hidden-', json.dumps(summary))
        self.assertFalse(self.trace.read_only(True, summary))

    def test_detached_launcher_probe_and_python_exec_are_attributed_across_vfork(self):
        launcher = '/memfd:ouf-g3-observer'
        python = '/memfd:ouf-g3-executable'
        digest = 'a' * 64
        result = self.summarize(
            f'100 memfd_create("ouf-g3-observer", MFD_CLOEXEC|MFD_ALLOW_SEALING) = 9<{launcher}>(deleted)',
            f'100 fstat(9<{launcher}>(deleted), {{st_dev=makedev(0, 7), st_ino=42, st_mode=S_IFREG|0500}}) = 0',
            f'100 fcntl(9<{launcher}>(deleted), F_GET_SEALS) = 0xf (seals F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE)',
            f'100 memfd_create("ouf-g3-executable", MFD_CLOEXEC) = 11<{python}>(deleted)',
            f'100 fstat(11<{python}>(deleted), {{st_dev=makedev(0, 7), st_ino=43, st_mode=S_IFREG|0500}}) = 0',
            '100 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88 <unfinished ...>',
            f'1262 fcntl(9<{launcher}>(deleted), F_SETFD, 0) = 0',
            f'1262 fcntl(11<{python}>(deleted), F_SETFD, 0) = 0',
            '1262 execve("/proc/self/fd/9", ["live-observer", "observe"], []) = 0',
            '100 <... clone3 resumed>) = 1262<9>',
            '1262<9> openat(AT_FDCWD</root>, "/dev/tty", O_RDWR|O_NONBLOCK <unfinished ...>',
            '1262<9> <... openat resumed>) = -1 ENXIO (No such device or address)',
            '1262<9> execve("/proc/self/fd/11", ["python3"], []) = 0',
            '1262<11> write(3</dev/tty<char 5:0>>, "x", 1) = 1',
            launcher=(100, 9, 7, 42, digest),
        )
        self.assertEqual(result['failedOpenDetails'], [
            {'syscall': 'openat', 'path': '/dev/tty', 'pid': 1262, 'comm': '9',
             'executableIdentity': {'device': 7, 'inode': 42}, 'execTarget': launcher, 'executableSha256': digest,
             'returnValue': -1, 'errno': 'ENXIO'},
        ])
        self.assertEqual(result['unexpectedFileEffectDetails'], [
            {'syscall': 'write', 'path': '/dev/tty', 'pid': 1262, 'comm': '11',
             'executableIdentity': {'device': 7, 'inode': 43}, 'returnValue': 1, 'errno': None},
        ])
        self.assertFalse(self.trace.read_only(True, result))

    def test_cloexec_invalidates_inherited_identity_after_exec(self):
        for name, args in (('fcntl', '11</python>, F_SETFD, FD_CLOEXEC) = 0'),
                           ('close_range', '11, ~0U, CLOSE_RANGE_CLOEXEC) = 0')):
            with self.subTest(name=name):
                tables = self.trace.DescriptorTables()
                tables.record_change('100', 'fstat',
                                     '11</python>, {st_dev=makedev(0, 7), st_ino=43, st_mode=S_IFREG|0500}) = 0')
                tables.record_change('100', 'fcntl', '11</python>, F_SETFD, 0) = 0')
                tables.record_change('100', name, args)
                self.assertEqual(tables.origin('100', 11), ((7, 43), None, None))
                tables.record_change('100', 'execve', '"/bin/bash", ["bash"], []) = 0')
                self.assertEqual(tables.origin('100', 11), (None, None, None))

    def test_failed_opens_have_no_effect_but_successful_creates_and_writable_opens_do(self):
        for call, path, error in (
            ('openat(AT_FDCWD</root>, "/dev/tty", O_RDWR|O_TRUNC)', '/dev/tty', 'ENXIO'),
            ('open("/private/file", O_RDWR|O_CREAT, 0600)', '/private/file', 'EACCES'),
            ('openat2(AT_FDCWD, "/private/file", {flags=O_WRONLY}, 24)', '/private/file', 'EROFS'),
            ('creat("/private/file", 0600)', '/private/file', 'ENOENT'),
        ):
            with self.subTest(call=call):
                result = self.summarize(f'112 {call} = -1 {error} (redact-this)',
                                        '112 open("O_WRONLY", O_RDONLY) = 6</other>')
                self.assertTrue(self.trace.read_only(True, result))
                detail, = result['failedOpenDetails']
                self.assertEqual((detail['returnValue'], detail['errno']), (-1, error))
                self.assertNotIn('redact-this', json.dumps(result))
                result = self.summarize(f'112 {call} = 0<{path}>')
                self.assertFalse(self.trace.read_only(True, result))
                detail, = result['unexpectedFileEffectDetails']
                self.assertEqual((detail['returnValue'], detail['errno']), (0, None))
        for line in ('112 open("/dev/null", O_WRONLY|O_CREAT, 0600) = 6</dev/null>',
                     '112 open("/private/file", O_WRONLY) = ? ERESTARTSYS (To be restarted)'):
            self.assertFalse(self.trace.read_only(True, self.summarize(line)))

    def test_only_attested_launcher_can_use_existing_open_exceptions(self):
        launcher = '/memfd:ouf-g3-observer'
        expected = (100, 9, 7, 42, 'a' * 64)
        created = f'100 memfd_create("ouf-g3-observer", MFD_CLOEXEC|MFD_ALLOW_SEALING) = 9<{launcher}>(deleted)'
        observed = f'100 fstat(9<{launcher}>(deleted), {{st_dev=makedev(0, 7), st_ino=42, st_mode=S_IFREG|0500}}) = 0'
        repeated = f'100 fcntl(9<{launcher}>(deleted), F_GET_SEALS) = 0xf'
        for proof, seals, intervening, path, device, verified, accepted in (
            (expected, '0xf', [], '/dev/null', '1:3', True, True),
            (expected, '0xf', [], '/dev/tty', '5:0', True, False),
            (None, '0xf', [], '/dev/null', '1:3', False, False),
            (expected, '0x1', [], '/dev/null', '1:3', False, False),
            ((100, 9, 7, 43, expected[4]), '0xf', [], '/dev/null', '1:3', False, False),
            ((101, 9, 7, 42, expected[4]), '0xf', [], '/dev/null', '1:3', False, False),
            (expected, '0xf', [created, observed, repeated], '/dev/null', '1:3', False, False),
        ):
            with self.subTest(proof=proof, seals=seals, replaced=bool(intervening), path=path):
                result = self.summarize(
                    created, observed, f'100 fcntl(9<{launcher}>(deleted), F_GET_SEALS) = {seals}', *intervening,
                    '1262 execve("/proc/100/fd/9", ["live-observer"], []) = 0',
                    f'1262<9> openat(AT_FDCWD, "{path}", O_RDWR) = 10<{path}<char {device}>>',
                    launcher=proof,
                )
                self.assertEqual(self.trace.read_only(True, result), accepted)
                self.assertEqual(result['failedOpenDetails'], [])
                if not accepted:
                    detail, = result['unexpectedFileEffectDetails']
                    self.assertEqual(detail['returnValue'], 10)
                    self.assertEqual(detail.get('executableSha256'), expected[4] if verified else None)
        for call in ('execve("/var/lib/g3-vm/live-observer", ["live-observer"], [])',
                     'execveat(AT_FDCWD, "/var/lib/g3-vm/live-observer", ["live-observer"], [], 0)'):
            result = self.summarize(f'1262 {call} = 0',
                                    '1262 open("/dev/null", O_RDWR) = 10</dev/null<char 1:3>>', launcher=expected)
            self.assertFalse(self.trace.read_only(True, result))

    def test_stat_uses_the_returned_structure_even_with_a_lookalike_fd_path(self):
        for name, prefix, suffix in (('fstat', '', ''), ('newfstatat', '"", ', ', AT_EMPTY_PATH')):
            for path_inode, stat_inode in ((21, 22), (22, 21)):
                with self.subTest(name=name, path_inode=path_inode, stat_inode=stat_inode):
                    result = self.summarize(
                        '100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#2>(deleted)',
                        f'106 {name}(8</tmp/st_dev=makedev(0, 7), st_ino={path_inode}>, {prefix}'
                        f'{{st_dev=makedev(0, 7), st_ino={stat_inode}, st_mode=S_IFREG|0755}}{suffix}) = 0',
                        '106 execve("/proc/self/fd/8", ["reader"], []) = 0',
                        '106 write(1</tmp/#2>(deleted), "extra", 5) = 5',
                    )
                    self.assertEqual(self.trace.read_only(True, result), stat_inode == 21)

    def test_unshare_copies_the_descriptor_table_and_isolates_later_changes(self):
        for unshare, target, allowed in (
            ('CLONE_FILES) = 0', '/proc/self/fd/8', False),
            ('CLONE_FILES) = 0', '/proc/110/fd/8', True),
            ('CLONE_FILES) = -1 EPERM (Operation not permitted)', '/proc/self/fd/8', True),
            ('CLONE_FILES|CLONE_FS) = 0', '/proc/111/fd/8', False),
        ):
            with self.subTest(unshare=unshare, target=target):
                result = self.summarize(
                    '100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#2>(deleted)',
                    '110 fstat(8</old>, {st_dev=makedev(0, 7), st_ino=22, st_mode=S_IFREG|0755}) = 0',
                    '110 clone(child_stack=NULL, flags=CLONE_FILES|SIGCHLD) = 111',
                    f'111 unshare({unshare}',
                    '110 close(8</old>) = 0',
                    '110 fstat(8</approved>, {st_dev=makedev(0, 7), st_ino=21, st_mode=S_IFREG|0755}) = 0',
                    f'111 execve("{target}", ["reader"], []) = 0',
                    '111 write(1</tmp/#2>(deleted), "extra", 5) = 5',
                )
                self.assertEqual(self.trace.read_only(True, result), allowed)

    def test_unshare_keeps_the_identity_already_seen_in_the_shared_table(self):
        result = self.summarize(
            '100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#2>(deleted)',
            '110 fstat(8</approved>, {st_dev=makedev(0, 7), st_ino=21, st_mode=S_IFREG|0755}) = 0',
            '110 clone(child_stack=NULL, flags=CLONE_FILES|SIGCHLD) = 111',
            '111 unshare(CLONE_FILES) = 0',
            '110 close(8</approved>) = 0',
            '111 execveat(8</approved>, "", ["reader"], [], AT_EMPTY_PATH) = 0',
            '111 write(1</tmp/#2>(deleted), "extra", 5) = 5',
        )
        self.assertTrue(self.trace.read_only(True, result))

    def test_child_replaces_shared_descriptor_before_clone_returns(self):
        for inode, replacement, accepted in (
            (21, '111 dup2(3</other>, 8</approved>) = 8</other>', False),
            (22, '111 fstat(8</approved>, {st_dev=makedev(0, 7), st_ino=21, st_mode=S_IFREG|0755}) = 0', True),
        ):
            with self.subTest(replacement=replacement):
                result = self.summarize(
                    '100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#2>(deleted)',
                    f'110 fstat(8</original>, {{st_dev=makedev(0, 7), st_ino={inode}, st_mode=S_IFREG|0755}}) = 0',
                    '110 clone(child_stack=NULL, flags=CLONE_FILES|SIGCHLD <unfinished ...>',
                    replacement,
                    '110 <... clone resumed>) = 111',
                    '110 execve("/proc/self/fd/8", ["reader"], []) = 0',
                    '110 write(1</tmp/#2>(deleted), "extra", 5) = 5',
                )
                self.assertEqual(self.trace.read_only(True, result), accepted)

    def test_nft_stdout_spools_require_the_pinned_executable(self):
        readers = self.readers | {(7, 42)}
        for target, unexpected in (('/usr/sbin/nft', 9), ('/proc/100/fd/10', 0)):
            with self.subTest(target=target):
                lines = [*self.allowed,
                         '100 newfstatat(10</usr/sbin/nft>, "", {st_dev=makedev(0, 0x7), st_ino=42, '
                         'st_mode=S_IFREG|0755, st_nlink=1}, AT_EMPTY_PATH) = 0']
                for pid, argv, chunks in ((201, '"tables"', 1), (202, '"table", "inet", "g3"', 2),
                                          (203, '"table", "bridge", "g3"', 3)):
                    spool = f'/tmp/#{pid}'
                    lines.extend((f'100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3<{spool}>(deleted)',
                                  f'{pid} execve("{target}", ["nft", "-j", "list", {argv}], []) = 0'))
                    lines.extend([f'{pid} write(1<{spool}>(deleted), "json", 4) = 4'] * chunks)
                result = self.trace.effects(lines, self.socket, self.cids, readers)
                self.assertEqual(result['unexpectedFileEffects'], unexpected)
                self.assertEqual(self.trace.read_only(True, result), unexpected == 0)

    def test_path_exec_cannot_borrow_identity_from_post_trace_stat(self):
        # The approved inode can be back at this pathname after a different
        # executable has used it. The trace has no identity for that exec.
        for pid in (103, 106):
            with self.subTest(pid=pid):
                result = self.summarize(
                    '100 openat(AT_FDCWD, "/tmp", O_RDWR|O_TMPFILE, 0600) = 3</tmp/#2>(deleted)',
                    f'{pid} execve("{self.openssl}", ["openssl"], []) = 0',
                    f'{pid} write(1</tmp/#2>(deleted), "bad", 3) = 3',
                )
                self.assertEqual(result['unexpectedFileEffects'], 2)
                self.assertFalse(self.trace.read_only(True, result))

    def test_allowed_reader_does_not_authorize_another_writer_to_the_same_spool(self):
        result = self.summarize('106 execve("/proc/self/fd/8", ["/usr/bin/openssl"], []) = 0',
                                '106 write(1</tmp/#1>(deleted), "bad", 3) = 3')
        self.assertFalse(self.trace.read_only(True, result))

    def test_docker_requests_through_socket_alias_are_counted(self):
        alias = '/run/docker.sock'
        self.socket_stats[alias] = self.socket_stat(7, 42)
        cid = self.cids[0]
        for request, count, expected in (
            (f'GET /v1.47/containers/{cid}/json', 'dockerInspectGets', 5),
            (f'POST /containers/{cid}/start', 'dockerOtherWrites', 1),
        ):
            with self.subTest(request=request):
                summary = self.summarize(
                    self.connect(alias, 333),
                    f'102 write(4<UNIX-STREAM:[333->444]>, "{request} HTTP/1.1\\r\\n", 99) = 99',
                )
                self.assertEqual(summary[count], expected)
                self.assertFalse(self.trace.read_only(True, summary))

    def test_different_socket_is_ignored_even_if_one_identity_field_matches(self):
        other = '/tmp/docker.sock'
        for device, inode in ((7, 43), (8, 42)):
            with self.subTest(device=device, inode=inode):
                self.socket_stats[other] = self.socket_stat(device, inode)
                summary = self.summarize(self.connect(other, 333),
                                         '102 write(4<UNIX-STREAM:[333->444]>, "POST /example HTTP/1.1\\r\\n", 99) = 99')
                self.assertEqual(summary['dockerOtherWrites'], 0)
                self.assertTrue(self.trace.read_only(True, summary))


class ComposeTraceTests(unittest.TestCase):
    def test_terminated_write_remains_in_compose_write_scope(self):
        self.enterContext(patch.object(sys, 'path', [str(VM / 'g3'), str(VM.parents[1]), *sys.path]))
        import compose_site

        self.enterContext(patch.object(compose_site, 'Path', PurePosixPath))
        trace = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'compose.trace'
        write = '412   write(4</outside/unexpected>, "bytes", 5 <unfinished ...>\n'
        trace.write_text(write + '412   +++ killed by SIGKILL +++\n', encoding='ascii')
        self.assertEqual(list(compose_site.trace_writes(trace)), [PurePosixPath('/outside/unexpected')])
        trace.write_text(write, encoding='ascii')
        with self.assertRaisesRegex(ValueError, 'VM_PLAN_TRACE_INCOMPLETE pid=412 syscall=write line=1'):
            list(compose_site.trace_writes(trace))

    def test_write_without_closed_descriptor_annotation_is_rejected(self):
        self.enterContext(patch.object(sys, 'path', [str(VM / 'g3'), str(VM.parents[1]), *sys.path]))
        import compose_site

        self.enterContext(patch.object(compose_site, 'Path', PurePosixPath))
        trace = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'compose.trace'
        trace.write_text('412   write(4</outside/unexpected, "bytes", 5) = 5\n', encoding='ascii')
        with self.assertRaisesRegex(ValueError, 'VM_UNPARSED_WRITE'):
            list(compose_site.trace_writes(trace))
        trace.write_text('412   write(4<pipe:[123]>, "bytes", 5) = 5\n', encoding='ascii')
        self.assertEqual(list(compose_site.trace_writes(trace)), [])

    def test_only_mutations_of_traced_snapshots_are_exempt(self):
        self.enterContext(patch.object(sys, 'path', [str(VM / 'g3'), str(VM.parents[1]), *sys.path]))
        import compose_site

        self.enterContext(patch.object(compose_site, 'Path', PurePosixPath))
        trace_writes = compose_site.trace_writes
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        trace = root / 'compose.trace'
        launcher = '/memfd:ouf-g3-observer'
        executable = '/memfd:ouf-g3-executable'
        trace.write_text(
            f'100 memfd_create("ouf-g3-observer", MFD_CLOEXEC|MFD_ALLOW_SEALING) = 4<{launcher}>(deleted)\n'
            f'100 write(4<{launcher}>(deleted), "bytes", 5) = 5\n'
            f'100 fchmod(4<{launcher}>(deleted), 0500) = 0\n'
            f'100 memfd_create("ouf-g3-executable", MFD_CLOEXEC|MFD_ALLOW_SEALING) = 6<{executable}>(deleted)\n'
            f'100 write(6<{executable}>(deleted), "bytes", 5) = 5\n'
            f'100 fchmod(6<{executable}>(deleted), 0500) = 0\n'
            '100 openat(AT_FDCWD, "/scratch", O_RDWR|O_TMPFILE, 0600) = 8</scratch/#123>(deleted)\n'
            '100 write(8</scratch/#123>(deleted), "OpenSSL version", 15) = 15\n'
            '100 write(1</outside/unexpected>, "bytes", 5) = 5\n', encoding='ascii')
        self.assertCountEqual(trace_writes(trace), map(PurePosixPath, ('/scratch', '/scratch/#123', '/outside/unexpected')))

        with trace.open('a', encoding='ascii') as stream:
            stream.write(f'101 write(6<{executable}>(deleted), "bytes", 5) = 5\n'
                         f'101 memfd_create("ouf-g3-observer", MFD_ALLOW_SEALING) = 4<{launcher}>(deleted)\n'
                         f'101 close(4<{launcher}>(deleted)) = 0\n'
                         f'101 write(4<{launcher}>(deleted), "bytes", 5) = 5\n')
        self.assertCountEqual(trace_writes(trace), map(PurePosixPath, (
            '/scratch', '/scratch/#123', '/outside/unexpected', executable, launcher)))

    def test_shared_memfd_exemption_is_invalidated_by_another_task(self):
        self.enterContext(patch.object(sys, 'path', [str(VM / 'g3'), str(VM.parents[1]), *sys.path]))
        import compose_site

        self.enterContext(patch.object(compose_site, 'Path', PurePosixPath))
        trace = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'compose.trace'
        executable = '/memfd:ouf-g3-executable'
        for split, replaced, expected in (
            ('', f'101 write(6<{executable}>(deleted), "setup", 5) = 5\n', []),
            ('', f'101 dup3(8, 6<{executable}>(deleted), O_CLOEXEC) = 6<{executable}>(deleted)\n', [executable]),
            ('', f'101 close(6<{executable}>(deleted)) = 0\n', [executable]),
            ('', '101 memfd_create("other", MFD_ALLOW_SEALING) = 6</memfd:other>(deleted)\n', [executable]),
            ('', f'101 fcntl(8, F_DUPFD_CLOEXEC, 6) = 6<{executable}>(deleted)\n', [executable]),
            ('', f'101 openat(AT_FDCWD, "/proc/self/fd/8", O_RDONLY) = 6<{executable}>(deleted)\n', [executable]),
            ('', '101 close_range(6, ~0U, 0) = 0\n', [executable]),
            ('', '101 close_range(6, ~0U, CLOSE_RANGE_CLOEXEC) = 0\n', []),
            ('', '101 dup3(8, 6, O_CLOEXEC) = -1 EBADF (Bad file descriptor)\n', []),
            ('101 unshare(CLONE_FILES) = 0\n', f'101 close(6<{executable}>(deleted)) = 0\n', []),
            ('101 close_range(7, ~0U, CLOSE_RANGE_UNSHARE) = 0\n',
             f'101 close(6<{executable}>(deleted)) = 0\n', []),
        ):
            with self.subTest(split=split, replaced=replaced):
                trace.write_text(
                    f'100 memfd_create("ouf-g3-executable", MFD_ALLOW_SEALING) = 6<{executable}>(deleted)\n'
                    '100 clone(child_stack=NULL, flags=CLONE_FILES|SIGCHLD <unfinished ...>\n'
                    f'{split}{replaced}'
                    '100 <... clone resumed>) = 101\n'
                    f'100 write(6<{executable}>(deleted), "later", 5) = 5\n', encoding='ascii')
                self.assertEqual(list(compose_site.trace_writes(trace)), list(map(PurePosixPath, expected)))


class NativeLaunchTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(sys, 'path', [str(VM / 'g3'), str(VM.parents[1]), *sys.path]))
        self.enterContext(patch.object(sys, 'argv', []))

    def test_native_test_hooks_preserve_the_verified_python_launch(self):
        import issuer_cut
        import window_start
        from tools.semantic_g3_window.controllers import Commands

        commands = Commands(None, 42)
        ref = {'path': '/usr/bin/python3', 'sha256': 'a' * 64}
        binary = Mock(**{'fileno.return_value': 81})
        self.enterContext(patch('tools.semantic_g3_window.controllers.verified_executable',
                                return_value=nullcontext((binary, ref['sha256']))))
        run = self.enterContext(patch.object(commands, 'run', return_value=b'{}'))
        root = '/vm'
        script = '/delivery/scripts/g3-window.py'
        for fixture, entry, name, apply, unchanged, prefix in (
            (issuer_cut, lambda: issuer_cut.driver_at_claim(root, script), issuer_cut.ISSUER,
             ['--apply'], ['--plan'], ['issuer', root, '100']),
            (window_start, lambda: window_start.driver(script, ['apply', 'start']), window_start.OPERATE,
             ['--plan', '--action', 'start'], ['--apply', '--action', 'stop'], ['operate']),
        ):
            target = Path('/delivery/scripts') / name
            wrapper = fixture.__file__

            def execute(*_, **__):
                for flags in (apply, unchanged):
                    commands.run_bound(ref, ['-I', '-B', target, *flags], pass_fds=(14,), allow_held=True)

            with self.subTest(script=name), patch.object(fixture.runpy, 'run_path', side_effect=execute), \
                    patch.object(issuer_cut.os, 'getpid', return_value=100):
                run.reset_mock()
                entry()
                wrapped, original = run.call_args_list
                for call, expected in ((wrapped, [wrapper, *prefix, target, *apply]),
                                       (original, [target, *unchanged])):
                    argv, = call.args
                    self.assertEqual(argv[:2], ['/bin/bash', '-c'])
                    self.assertEqual(argv[3:], [ref['path'], '/proc/self/fd/81', '-I', '-B', *expected])
                    self.assertEqual(call.kwargs, {'pass_fds': (14, 81), 'allow_held': True})

    def test_guest_observer_retains_version_checks_and_executes_openssl_by_descriptor(self):
        import live_observer
        from tools.semantic_lease_kernel_migration import g3_observer

        config = {'path': '/vm/observer.json', 'sha256': 'a' * 64}
        openssl = {'path': '/usr/bin/openssl', 'sha256': 'b' * 64, 'version': '3.0.1'}
        verifier = live_observer.mandates.MandateAuthenticator
        binary_open = False

        @contextmanager
        def verify_binary(*args, **kwargs):
            nonlocal binary_open
            binary_open = True
            try:
                yield SimpleNamespace(fileno=lambda: 12), openssl['sha256']
            finally:
                binary_open = False

        def observe(args):
            self.assertTrue(binary_open)
            self.assertEqual(args, ['--configuration', config['path'], '--configuration-sha256',
                                    config['sha256'], 'observe', 'head'])
            fixture = live_observer.mandates.MandateAuthenticator
            self.assertEqual(fixture.__new__(fixture).executable(), '/proc/100/fd/12')
            return 0

        _, _, _, entry, *args = live_observer.pinned_observer_args(config)
        raw = live_observer.api.canonical({'opensslBinding': openssl})
        with (patch.object(sys, 'argv', ['-c', *args, 'observe', 'head']),
              patch.object(live_observer.api, 'private', return_value=raw) as custody,
              patch.object(live_observer, 'verified_executable', side_effect=verify_binary) as verified,
              patch.object(live_observer.os, 'getpid', return_value=100),
              patch.object(verifier, 'executable', return_value=openssl['path']) as legacy,
              patch.object(g3_observer, 'main', side_effect=observe), self.assertRaises(SystemExit) as result):
            exec(entry, {})
        self.assertEqual(result.exception.code, 0)
        self.assertIs(live_observer.mandates.MandateAuthenticator, verifier)
        custody.assert_called_once_with(config['path'], config['sha256'])
        verified.assert_called_once_with(openssl, limit=64_000_000, snapshot=False)
        legacy.assert_called_once_with()

    def test_traced_reconcile_pipes_pinned_nft_without_changing_the_reader_checks(self):
        import live_observer

        path, digest = '/usr/sbin/nft', 'a' * 64
        launcher_digest = 'b' * 64
        launcher = (100, 9, 7, 42)
        binary = Mock(**{'fileno.return_value': 12})
        legacy = live_observer.api
        locks = live_observer.locks
        listing = legacy.canonical({'nftables': [{'table': {'family': f, 'name': 'g3'}} for f in ('inet', 'bridge')]})

        def capture(argv, fd, inherited, env, **kwargs):
            self.assertEqual(argv[:3], [path, '-j', 'list'])
            self.assertEqual((fd, inherited), (12, ()))
            self.assertEqual(env, {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
            self.assertEqual(kwargs, {'timeout': 30, 'limit': 8_388_608, 'reason': 'BOUNDED_COMMAND_FAILED'})
            return listing

        def reconcile():
            self.assertEqual(set(legacy.tables({'path': path, 'sha256': digest}, 'g3')), {'inet', 'bridge'})
            self.assertEqual(legacy.command({'path': '/usr/bin/other'}, ['version']), b'fallback')
            self.assertEqual(locks.launch('/vm/launcher', 9, 'head', (3, 4), python_fd=11), b'{}')
            print('{}')
            return 0

        with (patch.object(legacy, 'executable', side_effect=lambda path, _: path) as check,
              patch.object(legacy, 'command', return_value=b'fallback') as fallback,
              patch.object(live_observer, 'capture_bounded', side_effect=capture) as executed,
              patch.object(live_observer, 'verified_executable', return_value=nullcontext((binary, digest))) as verified,
              patch.object(locks, 'launch', return_value=b'{}') as launch,
              patch.object(live_observer, 'sealed_launcher_identity', return_value=launcher) as seal,
              patch.object(live_observer.os, 'fstat') as fstat,
              patch.object(live_observer.g3_reconcile, 'main', side_effect=reconcile),
              redirect_stdout(StringIO()) as output):
            self.assertEqual(live_observer.plan_with_pinned_nft(path, digest, launcher_digest), 0)
            self.assertIs(legacy.command, fallback)
        self.assertEqual(json.loads(output.getvalue()), {'receipt': {}, 'launcher': list(launcher)})
        fallback.assert_called_once_with({'path': '/usr/bin/other'}, ['version'], None)
        self.assertEqual(verified.call_args_list, [unittest.mock.call({'path': path, 'sha256': digest}, snapshot=False)] * 3)
        self.assertEqual(check.call_args_list, [unittest.mock.call(path, digest)] * 6)
        self.assertEqual([call.args[0][3:] for call in executed.call_args_list],
                         [['tables'], ['table', 'inet', 'g3'], ['table', 'bridge', 'g3']])
        fstat.assert_called_once_with(11)
        seal.assert_called_once_with(9, launcher_digest)
        launch.assert_called_once_with('/vm/launcher', 9, 'head', (3, 4), python_fd=11)

    def test_launcher_identity_requires_write_seals_and_the_expected_digest(self):
        import live_observer

        raw = b'#!/bin/bash\nexit 0\n'
        expected = hashlib.sha256(raw).hexdigest()
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o500, st_size=len(raw), st_dev=7, st_ino=42)
        fcntl = SimpleNamespace(F_GET_SEALS=1034, fcntl=Mock())
        with (patch.dict(sys.modules, {'fcntl': fcntl}), patch.object(os, 'fstat', return_value=info),
              patch.object(os, 'pread', return_value=raw, create=True) as read):
            fcntl.fcntl.return_value = 0x7
            with self.assertRaisesRegex(ValueError, 'VM_PLAN_LAUNCHER_UNPROVEN'):
                live_observer.sealed_launcher_identity(9, expected)
            read.assert_not_called()
            fcntl.fcntl.return_value = 0xf
            with self.assertRaisesRegex(ValueError, 'VM_PLAN_LAUNCHER_UNPROVEN'):
                live_observer.sealed_launcher_identity(9, '0' * 64)
            self.assertEqual(live_observer.sealed_launcher_identity(9, expected), (os.getpid(), 9, 7, 42))
            read.assert_called_with(9, len(raw) + 1, 0)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'memfd_create'), 'requires Linux memfd and PTY')
    def test_real_sealed_launcher_cannot_open_callers_controlling_tty(self):
        import errno
        import pty

        probe = '''
import errno, json, os
try:
    fd = os.open('/dev/tty', os.O_RDWR | os.O_NONBLOCK)
except OSError as error:
    returned, status = -1, errno.errorcode[error.errno]
else:
    returned, status = fd, None
    os.close(fd)
print(json.dumps([returned, status, os.getsid(0) == os.getpid(), [os.isatty(fd) for fd in range(3)]]))
'''
        caller = r'''
import fcntl, hashlib, os, shlex, sys, termios
sys.path[:0] = sys.argv[1:3]
from live_observer import sealed_launcher_identity, locks
from tools.semantic_lease_kernel_migration.site_composer import executable_snapshot, seal_executable
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
os.close(os.open('/dev/tty', os.O_RDWR | os.O_NOCTTY))
raw = ('#!/bin/bash\nif { exec 3<>/dev/tty; } 2>/dev/null; then exit 78; fi\n'
       + 'exec ' + shlex.join([sys.executable, '-I', '-B', '-c', sys.argv[3]]) + '\n').encode()
with executable_snapshot('ouf-g3-observer') as snapshot:
    snapshot.write(raw)
    seal_executable(snapshot)
    fd = snapshot.fileno()
    assert sealed_launcher_identity(fd, hashlib.sha256(raw).hexdigest())[:2] == (os.getpid(), fd)
    sys.stdout.buffer.write(locks.launch('/vm/launcher', fd, 'head', ()))
'''
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        raw = subprocess.check_output([sys.executable, '-I', '-B', '-c', caller, str(VM / 'g3'),
                                       str(VM.parents[1]), probe], stdin=slave, start_new_session=True, timeout=15)
        self.assertEqual(json.loads(raw), [-1, errno.errorcode[errno.ENXIO], True, [False] * 3])

    def test_traced_plan_and_launcher_detach_from_the_terminal(self):
        import live_observer

        config = {name: {'path': f'/usr/bin/{name}'} for name in ('opensslBinding', 'docker', 'systemctl')}
        config['dockerSocket'] = 'unix:///var/run/docker.sock'
        approved = {(7, 42)}
        launcher_sha256 = 'b' * 64

        def trace(argv, **kwargs):
            self.assertEqual(kwargs, {'timeout': 120, 'start_new_session': True, 'stdin': subprocess.DEVNULL,
                                      'stderr': subprocess.PIPE})
            self.assertEqual(argv[:3], ['strace', '-f', '-q'])
            self.assertEqual(argv[argv.index('--pointer') - 1], launcher_sha256)
            Path(argv[argv.index('-o') + 1]).write_text('trace\n', encoding='ascii')
            return b'{"launcher":[100,9,7,42],"receipt":{}}'

        with (tempfile.TemporaryDirectory() as root, patch.object(live_observer, 'ROOT', Path(root)),
              patch.object(live_observer, 'load', return_value=config),
              patch.object(live_observer.plan_trace, 'pinned_reader_identities', return_value=nullcontext(approved)),
              patch.object(live_observer.plan_trace, 'effects', return_value={'ok': True}) as effects,
              patch.object(live_observer.subprocess, 'check_output', side_effect=trace)):
            self.assertEqual(live_observer.traced_plan({'nftPath': '/usr/sbin/nft', 'nftSha256': 'a' * 64,
                                                       'reconcileObserver': {'sha256': launcher_sha256}},
                                                       'pointer', 'guard', ('cid',)), ({}, {'ok': True}))
        self.assertEqual(effects.call_args.args[1:], ('/var/run/docker.sock', ('cid',), approved,
                                                      (100, 9, 7, 42, launcher_sha256)))
        locks = live_observer.locks
        with (patch.object(locks.subprocess, 'Popen', return_value=Mock(returncode=0)) as popen,
              patch.object(locks, 'read_output', return_value=b'{}')):
            self.assertEqual(locks.launch('/vm/launcher', 9, 'head', (), python_fd=11), b'{}')
        options = popen.call_args.kwargs
        self.assertEqual(options['executable'], '/proc/self/fd/9')
        self.assertTrue(options['start_new_session'])
        self.assertEqual((options['stdin'], options['stdout'], options['stderr']),
                         (subprocess.DEVNULL, subprocess.PIPE, subprocess.DEVNULL))


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.scenario = "r058/b"
        _, self.spec = contract(self.scenario)
        self.write("ssh-boots", {"pre": FIRST, "post": SECOND})
        for phase, boot in (("pre", FIRST), ("post", SECOND)):
            self.write(phase, {
                "scenario": self.scenario, "phase": phase, "bootId": boot,
                "checks": dict.fromkeys(self.spec[phase], True),
                "versions": dict.fromkeys(("kernel", "systemd", "docker", "nft", "python"), "1.0"),
            })

    def write(self, name, obj):
        (self.root / (name + ".json")).write_text(json.dumps(obj))

    def post(self):
        return receipt(self.root / "post.json", "post", self.scenario, self.spec)

    def result(self):
        records = [receipt(self.root / f"{p}.json", p, self.scenario, self.spec) for p in ("pre", "post")]
        return evaluate(*records, json.loads((self.root / "ssh-boots.json").read_text()))

    def test_complete_pair(self):
        self.assertTrue(self.result()["passed"])
        self.assertEqual(self.result()["preBootId"], FIRST)
        self.assertEqual(self.result()["postBootId"], SECOND)

    def test_equal_boots(self):
        self.write("post", dict(self.post(), bootId=FIRST))
        self.write("ssh-boots", {"pre": FIRST, "post": FIRST})
        self.assertFalse(self.result()["checks"]["A4-VM-BOOT"])
        self.assertFalse(self.result()["passed"])

    def test_mismatched_ssh(self):
        self.write("ssh-boots", {"pre": SECOND, "post": FIRST})
        self.assertFalse(self.result()["passed"])

    def test_one_failed_check(self):
        post = self.post()
        post["checks"]["A3-VM-JOB"] = False
        self.write("post", post)
        self.assertFalse(self.result()["passed"])

    def test_missing_fields_or_wrong_types(self):
        valid = self.post()
        for key, bad in (("checks", {}), ("checks", dict(valid["checks"], **{"A3-VM-JOB": 1})),
                         ("versions", {"kernel": "1"}), ("bootId", "invalid"),
                         ("bootId", None), ("phase", "pre"), ("scenario", "r058/c")):
            with self.subTest(key=key, value=bad):
                self.write("post", dict(valid, **{key: bad}))
                with self.assertRaises(ValueError):
                    self.result()

    def test_truncated_or_missing_receipt(self):
        path = self.root / "post.json"
        path.write_text("{")
        with self.assertRaises(ValueError):
            self.result()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.result()

    def test_partial_summary_keeps_pre_checks(self):
        (self.root / "post.json").unlink()
        table = StringIO()
        with redirect_stdout(table):
            self.assertFalse(report(self.scenario, self.root))
        result = json.loads((self.root / "result.json").read_text())
        self.assertFalse(result["passed"])
        self.assertTrue(result["checks"]["pre/A3-VM-STATE"])
        self.assertIsNone(result["checks"]["post/A3-VM-JOB"])
        self.assertIn("MANCANTE", table.getvalue())

    def test_semantic_t2_report_requires_matching_site_engine(self):
        _, spec = contract(SEMANTIC_T2)
        for phase in ("pre", "post"):
            record = json.loads((self.root / f"{phase}.json").read_text())
            self.write(phase, dict(record, scenario=SEMANTIC_T2, bootId=FIRST,
                                   checks=dict.fromkeys(spec[phase], True)))
        self.write("ssh-boots", {"pre": FIRST, "post": FIRST})
        valid = {phase: engine_observation(FIRST) for phase in ("pre", "boot")}
        wrong_boot = dict(valid, boot=engine_observation(SECOND))
        wrong_version = dict(valid, boot=dict(valid["boot"], dockerVersion="1.0"))

        self.assertTrue(uses_site_engine(SEMANTIC_T2))
        for observations in (None, wrong_boot, wrong_version, valid):
            with self.subTest(observations=observations), redirect_stdout(StringIO()):
                if observations is not None:
                    self.write("site-engine", observations)
                expected = observations == valid
                self.assertEqual(report(SEMANTIC_T2, self.root), expected)
                result = json.loads((self.root / "result.json").read_text())
                self.assertIs(result["checks"]["A4-VM-SITE-ENGINE"], expected)


class BootWaitTests(unittest.TestCase):
    def setUp(self):
        self.now = 100

    def advance(self, seconds):
        self.now += seconds

    def wait(self, probe, timeout):
        return wait_boot(probe, FIRST, timeout, clock=lambda: self.now, sleep=self.advance)

    def test_old_ssh_connection_is_not_a_new_boot(self):
        probe = Mock(side_effect=[FIRST, None, SECOND])
        self.assertEqual(self.wait(probe, 20), SECOND)
        self.assertEqual(self.now, 104)

    def test_probe_and_sleep_share_deadline(self):
        def stalled(remaining):
            self.advance(remaining)
            return SECOND

        with self.assertRaises(TimeoutError):
            self.wait(stalled, 5)
        self.assertEqual(self.now, 105)

    def test_same_boot_times_out(self):
        with self.assertRaises(TimeoutError):
            self.wait(lambda _: FIRST, 3)
        self.assertEqual(self.now, 103)


class WindowEntryTests(unittest.TestCase):
    def setUp(self):
        source = VM.parents[1]
        self.enterContext(patch.object(sys, "path", [str(VM / "g3"), str(source), *sys.path]))
        self.enterContext(patch.object(sys, "argv", sys.argv[:]))
        import window_driver as vm

        self.vm = vm
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(vm, ROOT=self.root, SOURCE=source, WINDOW=self.root / "window.json"))

    def test_fixture_window_wrapper_forwards_stop_budget(self):
        vm = self.vm
        receipt = {"mode": "g3", "opensAt": 99, "closesAt": 200}
        budget = vm.cli.STOP_APPLY_SECONDS

        def check_window(*args, **kwargs):
            vm.cli.Window(receipt, budget_seconds=budget)

        with patch.object(vm.runpy, "run_path", side_effect=check_window), \
                patch.object(vm.D, "Window", wraps=vm.D.Window) as constructor:
            vm.entry(["apply", "stop"])
        constructor.assert_called_once_with(receipt, budget_seconds=budget)

    @contextmanager
    def offline_fixture(self):
        vm = self.vm
        boot = SimpleNamespace(platform="linux", flags=SimpleNamespace(isolated=True, dont_write_bytecode=True))

        def private(path, expected=None):
            raw = Path(path).read_bytes()
            if expected is not None:
                self.assertEqual(vm.D.B.sha(raw), expected)
            return raw

        with patch.object(vm.D.B, "write_once", side_effect=lambda path, raw: path.write_bytes(raw)), \
                patch.object(vm.D.B, "sync"), patch.object(vm.D.B, "safe", side_effect=Path), \
                patch.object(vm.D.B, "private", side_effect=private), patch.object(vm.cli, "sys", boot), \
                patch.object(vm.os, "geteuid", return_value=0, create=True), \
                patch.object(vm.os, "getegid", return_value=0, create=True), patch.object(vm.os, "umask"), \
                patch.object(vm.cli, "custody", return_value=nullcontext(0)), \
                patch.object(vm.cli, "alarm", return_value=nullcontext()), \
                patch.object(vm.J, "make_directory", side_effect=lambda _, path: path.mkdir()), \
                patch.object(vm.J, "private_directory"), patch.object(vm.J, "current_boot_id", return_value=FIRST):
            yield

    def fixture_call(self, *args, expected=0):
        stdout = StringIO()
        with redirect_stdout(stdout), self.assertRaises(SystemExit) as result:
            self.vm.entry(list(args))
        status = json.loads(stdout.getvalue())
        self.assertEqual(result.exception.code, expected, status)
        return status

    def test_first_status_reads_window_generated_by_fixture(self):
        vm = self.vm
        with self.offline_fixture():
            vm.prepare_fixture("window-forward")
            status = self.fixture_call("status")
        self.assertEqual((status["status"], status["next"], status["mode"]), ("READY", "preflight", "g3"))
        self.assertEqual(status["live"]["bootId"], FIRST)
        self.assertFalse(any(self.root.glob("g3-*")))

    def test_same_boot_stop_r1_qualification_fixture_through_cli(self):
        vm = self.vm
        with self.offline_fixture(), patch.object(vm, "run", side_effect=self.fixture_call):
            result = vm.pre(vm.QUALIFICATION_CASE)
        self.assertEqual((result["stops"], result["starts"], result["emissions"], result["swaps"]), (1, [1], [], []))
        self.assertEqual(result["stageDenial"], "QUALIFICATION_STEP_NOT_ALLOWED")

    def test_mode_is_bound_to_custody_and_plan_digest(self):
        vm = self.vm
        with self.offline_fixture():
            vm.prepare_fixture("window-forward")
            previous = self.fixture_call("plan", "preflight")
            vm.D.atomic(vm.WINDOW, {**vm.load(vm.WINDOW), "mode": vm.D.QUALIFICATION})
            blocked = self.fixture_call("apply", "preflight", "--plan-sha256", previous["planSha256"], expected=1)
            current = self.fixture_call("plan", "preflight")
        self.assertEqual(blocked["missing"], "SELECTED_PLAN_DIGEST_REQUIRED")
        self.assertNotEqual(previous["plan"]["windowSha256"], current["plan"]["windowSha256"])
        self.assertNotEqual(previous["planSha256"], current["planSha256"])


class G3ScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = patch.object(sys, "path", [str(VM / "g3"), str(VM.parents[1]), *sys.path])
        path.start()
        cls.addClassCleanup(path.stop)
        import scenario
        cls.scenario_module = scenario

    def test_failed_post_preserves_guest_receipt_and_ssh_observation(self):
        scenario = "g3/window-reboot-post-cas"
        _, spec = contract(scenario)
        pre = {"phase": "pre", "scenario": scenario, "bootId": FIRST,
               "versions": dict.fromkeys(("kernel", "systemd", "docker", "nft", "python"), "1.0"),
               "checks": dict.fromkeys(spec["pre"], True), "observation": {"bootId": FIRST}}
        post = {"error": {"message": "G3_RECONCILE_OBSERVATION"}}
        snapshots = [{"bootId": FIRST}, {"bootId": SECOND}, {"bootId": SECOND, "supervisorState": "ACTIVE"}]
        probes = iter(snapshots)
        engine_boots = iter((FIRST, SECOND))
        failure = subprocess.CalledProcessError(1, "post.sh")

        def ssh(*args, **kwargs):
            command = args[-1]
            if "mountpoints-engine.sh verify" in command:
                return SimpleNamespace(stdout=f"{next(engine_boots)} 29.8.1 464cd50 2.3.5\n".encode())
            if "sudo bash post.sh" in command:
                self.assertEqual(json.loads(kwargs["input"]), pre)
                raise failure
            data = None
            if "sudo cat pre.json" in command:
                data = pre
            elif "sudo cat post.json" in command:
                data = post
            elif "sudo bash probe.sh" in command:
                data = next(probes)
            return SimpleNamespace(stdout=json.dumps(data).encode())

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "archive.tgz"
            archive.write_bytes(b"engine fixture")
            env = dict(VM_D042_ENGINE_ARCHIVE=str(archive), VM_D042_CONTAINERD_ARCHIVE=str(archive),
                       VM_D042_CONTAINERD_SHA256=hashlib.sha256(archive.read_bytes()).hexdigest())
            with (patch.dict(os.environ, env), patch("harness.checked_archive", return_value=archive),
                  patch("harness.guest", return_value=nullcontext((Mock(), 5))),
                  patch("harness.wait_boot", side_effect=[FIRST, SECOND]),
                  patch("harness.stage_suite", return_value=""),
                  patch("harness.hard_reset") as reset, patch("harness.run", side_effect=ssh) as run):
                with self.assertRaises(subprocess.CalledProcessError) as raised:
                    scenario_run(scenario, root, root)
                commands = [invocation.args[-1] for invocation in run.call_args_list]
                self.assertLess(commands.index("cd scenario && sudo bash mountpoints-engine.sh reboot"),
                                commands.index("cd scenario && sudo bash pre.sh window-reboot-post-cas"))
                reset.assert_called_once_with(root)
            self.assertIs(raised.exception, failure)
            self.assertEqual(json.loads((root / "post.json").read_bytes()), post)
            self.assertEqual(json.loads((root / "ssh-state.json").read_bytes()),
                             dict(zip(("pre", "boot", "post"), snapshots, strict=True)))
            engine = json.loads((root / "site-engine.json").read_bytes())
            self.assertEqual({phase: item["bootId"] for phase, item in engine.items()}, {"pre": FIRST, "boot": SECOND})
            self.assertEqual({item["systemContainerdVersion"] for item in engine.values()}, {"2.3.5"})

    def test_reconcile_mismatch_is_written_to_failed_post_receipt(self):
        vm_scenario = self.scenario_module

        state = SimpleNamespace(api=vm_scenario.api, journal={"bootId": SECOND}, boot_id=SECOND,
                                owner={"renewalMarginSeconds": 7, "tickSeconds": 5},
                                head="head", owner_hash="owner", footprint="footprint")
        current = {"sha256": state.head, "decision": "OPERATE", "authorization": {"lease": {
            "ownerConfigurationSha256": state.owner_hash, "projection": vm_scenario.g.PROJECTION,
            "footprint": state.footprint}}}
        after = {"bootId": SECOND, "supervisorState": "ACTIVE"}

        def reconcile_after_reset(case, record):
            evidence = record["details"]["reconcileObservations"] = []
            vm_scenario.g3_reconcile._inspect(state, lambda state: vm_scenario.observe_reconcile(state, evidence))

        output = StringIO()
        with (patch.object(sys, "argv", ["scenario.py", "post", "lease-ready-reset"]),
              patch.object(vm_scenario, "boot_id", return_value=SECOND),
              patch.object(vm_scenario, "versions", return_value={}),
              patch.object(vm_scenario, "post", side_effect=reconcile_after_reset),
              patch.object(vm_scenario, "snapshot", return_value=after),
              patch.object(vm_scenario, "head", return_value=current),
              patch.object(vm_scenario, "supervisor_state", return_value="ACTIVE"),
              patch.object(vm_scenario.j, "cohort_empty"), redirect_stdout(output)):
            with self.assertRaisesRegex(ValueError, "^G3_RECONCILE_OBSERVATION$"):
                vm_scenario.main()
        post = json.loads(output.getvalue())
        self.assertEqual(post["error"]["message"], "G3_RECONCILE_OBSERVATION")
        self.assertFalse(post["checks"]["A3-VM-G3-CASE"])
        self.assertEqual(post["observation"], after)
        comparison, = post["details"]["reconcileObservations"]
        self.assertEqual(comparison["expected"]["supervisor"], "WAITING")
        self.assertEqual(comparison["live"], dict(comparison["expected"], supervisor="ACTIVE"))

    def test_quiescence_evidence_requires_the_closing_journal_and_nft_readback(self):
        FAMILIES, stop_matches = self.scenario_module.FAMILIES, self.scenario_module.stop_matches
        journal = {"bootId": FIRST, "state": "LEASE_READY", "leaseAuthorized": True, "startAuthorized": False}
        nft = {family: {"handles": [1], "members": {"provider_0": ["198.51.100.10"]}} for family in FAMILIES}
        pre = {"bootId": FIRST, "journal": journal, "digests": {"journal": "active"}, "nft": nft}
        marker = {"bootId": FIRST, "from": "active", "closing": dict(journal, state="QUIESCING", leaseAuthorized=False),
                  "after": "quiesced", "beforeNft": nft,
                  "afterNft": {f: dict(nft[f], members={"provider_0": []}) for f in FAMILIES}}
        self.assertTrue(stop_matches(marker, pre, "quiesced"))
        for field, drift in (("closing", journal), ("afterNft", nft), ("after", "active")):
            with self.subTest(field=field):
                self.assertFalse(stop_matches(dict(marker, **{field: drift}), pre, "quiesced"))

    def test_real_supervisor_publishes_waiting_from_boot_block(self):
        supervisor = self.scenario_module.load_supervisor(VM.parents[1])
        coordinator = SimpleNamespace(hold_lock=nullcontext, quiesce=Mock(), sets=lambda: [[]],
                                      journal=lambda: {"state": "BLOCKED", "leaseAuthorized": False,
                                                       "startAuthorized": False})

        class ClosedScope(Exception):
            pass

        guards = SimpleNamespace(Permanent=ClosedScope, sequence=1, epochs=dict.fromkeys(supervisor.ROLES),
                                 custody_guard=Mock(), scope_guard=Mock(side_effect=ClosedScope))
        stop = Mock()
        stop.is_set.side_effect = [False, True]
        writer = Mock()
        service = supervisor.Service({"statusPath": "status", "limits": {"heartbeatSeconds": 1}},
                                     coordinator, guards, Mock(), SimpleNamespace(count=lambda _: 0),
                                     stop=stop, writer=writer)
        self.assertEqual(service.run(), 0)
        self.assertEqual([call.args[1]["state"] for call in writer.call_args_list], ["WAITING", "STOPPED"])

    def test_engine_gate_surfaces_revocation_before_post(self):
        operate = self.scenario_module.operate

        class Denied(RuntimeError):
            pass

        approved = {"configurationSha256": "cfg", "authorization": {"decision": "OPERATE"},
                    "leaseKernel": {"generation": 3}, "lease": {"state": "QUIESCED"},
                    "candidates": {r: {"cid": r} for r in operate.ROLES}}
        args = SimpleNamespace(action="start", timeout_seconds=1)
        calls = operate.requests(args, approved)
        clients = {r: Mock() for r in operate.ROLES}
        report = dict(operate.COUNTERS)
        with (patch("scenario.runtime.submission_gate",
                    return_value=nullcontext(Mock(side_effect=Denied("OPERATION_NOT_OPERATE")))),
              patch("scenario.runtime.connect_request", side_effect=lambda _, cid, __: (clients[cid], cid))):
            with self.assertRaisesRegex(operate.A.OperationDenied, "^OPERATION_NOT_OPERATE$"):
                operate.submit_governed(args, approved, approved, (), calls, "dockerStartRequests", report)
        self.assertEqual(report["dockerStartRequests"], 0)
        for client in clients.values():
            client.request.assert_not_called()

    def test_matrix_has_every_hosted_case_only(self):
        workflow = VM.parents[1] / ".github/workflows/g3-vm-qualification.yml"
        matrix = [line.strip().removeprefix("- ") for line in workflow.read_text().splitlines()
                  if line.strip().startswith(("- r058/", "- g3/"))]
        ready = set()
        for suite in ("r058", "g3"):
            spec = json.loads((VM / suite / "scenario.json").read_text())
            for case in spec["cases"]:
                name = f"{suite}/{case}"
                if case in spec.get("pending", {}):
                    with self.assertRaisesRegex(ValueError, "requires 63l"):
                        contract(name)
                else:
                    contract(name)
                    ready.add(name)
        self.assertIn(LIVE_LIFECYCLE, ready)
        self.assertIn(MOUNTPOINTS, ready)
        self.assertIn(SEMANTIC_T2, ready)
        local_release = {"g3/adapter-switch-semantic-release-forward",
                         "g3/adapter-switch-semantic-release-return"}
        self.assertTrue(local_release <= ready)
        self.assertCountEqual(matrix, ready - {LIVE_LIFECYCLE} - (local_release - set(matrix)))

    def test_feature_scenarios_prepare_the_cohort_once(self):
        vm = self.scenario_module
        cgroups, bindings, coordinator, owner = object(), object(), object(), object()
        observed = {"bootId": FIRST, "journal": {}, "cohort": {}, "nft": {},
                    "digests": {"journal": "journal", "seal": "seal"},
                    "supervisor": {"ActiveState": "active"}, "supervisorState": "WAITING",
                    "invocations": {"guard": 1, "docker": 1}}
        stop = {"status": vm.operate.SUCCESS["stop"], "dockerStopRequests": len(vm.ROLES)}
        probe = {"passed": True, "kernel": {"bootId": FIRST, "journalSha256": "journal"}}
        proc = Mock()
        proc.read_text.return_value = "systemd\n"
        with tempfile.TemporaryDirectory() as temp:
            for case, detail in (("governed-stop", "cProbe"), ("live-observer", "operateStop"),
                                 ("compose-site", "composeSite")):
                with self.subTest(case=case):
                    flows = Mock()
                    flows.create_cohort.return_value = cgroups
                    flows.load_context.return_value = (coordinator, owner)
                    flows.snapshot.return_value = observed
                    flows.governed_stop.return_value = stop
                    flows.c_probe.stage_assets.return_value = bindings
                    flows.c_probe.run_phase.return_value = probe
                    flows.composer.run.return_value = {"passed": True}
                    live = case == "live-observer"
                    with (patch.dict(sys.modules, c_probe_fixture=flows.c_probe,
                                     live_observer=flows.observer, compose_site=flows.composer),
                          patch.multiple(vm, ROOT=Path(temp), Path=Mock(return_value=proc),
                                         command=flows.command, create_cohort=flows.create_cohort,
                                         stage=flows.stage, install_units=flows.install_units,
                                         install_refresh_import=flows.install_refresh_import,
                                         load_context=flows.load_context, snapshot=flows.snapshot,
                                         start=flows.start, governed_stop=flows.governed_stop,
                                         boot_id=lambda: FIRST, running=lambda _: True, populated=lambda _: True,
                                         stopped=lambda _: True, empty=lambda _: True, closed=lambda *_: True,
                                         stop_matches=lambda *_: True)):
                        _, details, checks = vm.pre(case)
                    flows.create_cohort.assert_called_once_with()
                    flows.stage.assert_called_once_with(cgroups, live=live,
                                                        c_bindings=bindings if case == "governed-stop" else None)
                    flows.install_units.assert_called_once_with(live=live)
                    self.assertIn(detail, details)
                    self.assertEqual("cProbe" in details, case == "governed-stop")
                    self.assertTrue(all(checks.values()))

    def test_cohort_registers_the_same_runtime_and_docker_binding_used_for_create(self):
        vm = self.scenario_module
        runtime = "ouf-semantic-admitted-v2"
        docker = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            daemon = root / "docker" / "daemon.json"
            busybox = root / "busybox"
            busybox.write_bytes(b"fixture")
            cids = {"adapter": "a" * 64, "southbound": "b" * 64}
            with (patch.multiple(vm, ROOT=root, Path=Mock(return_value=daemon), put=Mock(),
                                 command=Mock(side_effect=[None, *cids.values(), "systemd"])),
                  patch.object(vm.shutil, "which", return_value=str(busybox)),
                  patch.object(vm.subprocess, "check_output", return_value=b"image"),
                  patch.object(vm.subprocess, "run") as imported):
                cgroups = vm.create_cohort(runtime_name=runtime, runtime_path="/usr/bin/runc", docker=docker)
                self.assertEqual(json.loads(daemon.read_bytes()), {"runtimes": {runtime: {"path": "/usr/bin/runc"}}})
                restart, *creates, info = [call.args for call in vm.command.call_args_list]
                self.assertEqual(restart, ("systemctl", "restart", "docker.service"))
                for args in creates:
                    self.assertEqual(args[:4], (*docker, "create"))
                    self.assertEqual(args[args.index("--runtime") + 1], runtime)
                self.assertEqual(info, (*docker, "info", "--format", "{{.CgroupDriver}}"))
                self.assertEqual(imported.call_args_list, [
                    call([*docker, "info"], stdout=subprocess.DEVNULL, check=True, timeout=15),
                    call([*docker, "import", "-", vm.IMAGE], input=b"image", stdout=subprocess.DEVNULL,
                         stderr=subprocess.PIPE, check=True, timeout=30),
                ])
                vm.put.assert_called_once_with(root / "cids.json", cids)
                self.assertEqual(cgroups, {role: f"/sys/fs/cgroup/system.slice/docker-{cid}.scope"
                                           for role, cid in cids.items()})

    def test_native_window_requires_all_provider_sets_empty_in_both_families(self):
        from migration_63l import empty
        from test_semantic_provider_r3_v25 import fixture

        inputs, _, _ = fixture()
        kernel = json.loads(inputs["files"]["coordinator"])["kernel"]
        flow_count = len(kernel["providerFlows"])
        self.assertEqual(flow_count, 2)

        stage = {family: {"members": {"provider_0": []}} for family in ("inet", "bridge")}
        functional = {family: {"members": {"provider_0": [], "provider_1": []}}
                      for family in ("inet", "bridge")}
        self.assertTrue(empty(stage))
        self.assertFalse(empty(functional))
        self.assertTrue(empty(functional, provider_flow_count=flow_count))
        for label, drift in (
            ("missing family", {"inet": functional["inet"]}),
            ("missing set", {**functional, "bridge": stage["bridge"]}),
            ("extra set", {**functional, "bridge": {"members": {"provider_0": [], "provider_1": [],
                                                               "provider_2": []}}}),
            ("residual address", {**functional, "bridge": {"members": {"provider_0": [],
                                                                       "provider_1": ["198.51.100.10"]}}}),
        ):
            with self.subTest(drift=label):
                self.assertFalse(empty(drift, provider_flow_count=flow_count))

    def test_native_stop_epochs_are_published_after_both_docker_exits(self):
        import native_window as vm

        cids = {"adapter": "a" * 64, "southbound": "b" * 64}
        running = {role: {"id": cid, "status": "running", "pid": 10} for role, cid in cids.items()}
        exited = {role: {"id": cid, "status": "exited", "pid": 0} for role, cid in cids.items()}
        samples = Mock(side_effect=[running, {**running, "adapter": exited["adapter"]}, exited])
        with tempfile.TemporaryDirectory() as temp:
            registry = Path(temp)
            for cid in cids.values():
                path = registry / cid / "epochs/1/adapter.json"
                path.parent.mkdir(parents=True)
                raw = vm.api.canonical({"state": "STARTED", "epoch": 1, "containerId": cid})
                path.write_bytes(raw)
                (registry / cid / "current").write_bytes(vm.api.canonical({"epoch": 1, "journalSha256": vm.api.sha(raw)}))

            def cas(path, before, after):
                self.assertEqual(samples.call_count, 3)
                self.assertEqual(path.read_bytes(), before)
                path.write_bytes(after)

            with (patch.object(vm, "REGISTRY", registry), patch.object(vm, "cohort", samples),
                  patch.object(vm.time, "sleep"), patch.object(vm.api, "private", Path.read_bytes),
                  patch.object(vm.api, "cas", side_effect=cas),
                  patch.object(vm.install_common, "operation_locks", return_value=nullcontext()) as locks):
                vm.publish_stop_epochs()
            locks.assert_called_once_with(vm.INSTALL, list(cids.values()))
            for cid in cids.values():
                raw = (registry / cid / "epochs/1/adapter.json").read_bytes()
                self.assertEqual(json.loads(raw), {"state": "DELETED", "epoch": 1, "containerId": cid})
                self.assertEqual(json.loads((registry / cid / "current").read_bytes()),
                                 {"epoch": 1, "journalSha256": vm.api.sha(raw)})

    def test_return_supervisor_fixture_satisfies_native_upgrade_readback(self):
        import native_window as vm

        with tempfile.TemporaryDirectory() as temp:
            install = Path(temp)
            status_path = install / "status.json"
            config = install / "versions/26/supervisor/configuration.json"
            raw = vm.api.canonical({"statusPath": str(status_path)})
            custody = Mock(side_effect=lambda path, mode: (path.read_bytes(), None))
            properties = (f"ActiveState=active\nSubState=running\nFragmentPath={vm.install_common.UNIT_PATH}\n"
                          "NeedDaemonReload=no\nDropInPaths=\n").encode("ascii")
            with (patch.object(vm, "INSTALL", install), patch.object(vm, "STATUS", status_path),
                  patch.object(vm, "baseline_sequence", return_value=24),
                  patch.object(vm.api, "private", return_value=raw) as verified,
                  patch.object(vm.D, "atomic", side_effect=lambda path, value: path.write_bytes(vm.api.canonical(value))),
                  patch.object(vm.signal, "pause", create=True, side_effect=InterruptedError),
                  patch.object(vm.install_common, "systemctl", return_value=properties),
                  patch.object(vm.install_common, "native_switch", return_value=SimpleNamespace(custody=custody))):
                with self.assertRaises(InterruptedError):
                    vm.supervise_return(config, vm.api.sha(raw))
                verified.assert_called_once_with(config, vm.api.sha(raw))
                vm.install_common.service_readback(None, "active", json.loads(raw), 26, retained_history=True)
                with patch.object(vm.install_common.time, "monotonic", side_effect=[0, 30]):
                    with self.assertRaisesRegex(vm.install_common.A.OperationDenied, "R3_SUPERVISOR_READBACK_TIMEOUT"):
                        vm.install_common.service_readback(None, "active", json.loads(raw), 24, retained_history=True)

    def test_apply_start_fixture_times_out_without_runtime_readback(self):
        import window_start as vm
        from copy import deepcopy
        from test_semantic_provider_r3_operate import O, arguments, observation
        from tools.semantic_g3_window import cli, driver as D
        from tools.semantic_g3_window.controllers import options, plan_body
        from tools.semantic_provider_r3 import lease_kernel_g3

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        window_path = root / "window.json"
        window_path.write_bytes(D.B.canonical({"mode": "g3", "opensAt": 99, "closesAt": 1300}))
        seal = D.B.sha(window_path.read_bytes())
        custody = root / ("g3-" + seal)
        folder = custody / "attempt-start"
        folder.mkdir(parents=True)
        work = folder / "work"
        before = observation()
        before["authorization"]["sequence"] = before["supervisor"]["authorizationSequence"] = 26
        before["leaseKernel"] = {"generation": 2}
        for row in before["candidates"].values():
            row["epoch"] = {"epoch": 1, "state": "DELETED", "live": False}
            row["docker"]["Status"] = "exited"
        # The Engine accepted both POSTs. runc leaves terminal epochs and no lease.
        after = deepcopy(before)
        for pid, row in enumerate(after["candidates"].values(), 100):
            row["docker"].update(Status="running", Running=True, Pid=pid)
        restore = root / "volatile.json"
        restore.write_bytes(D.B.canonical({"roles": {
            role: {"containerId": row["cid"]} for role, row in before["candidates"].items()}}))
        args = arguments(output=str(work), volatile_rootfs_result=str(restore),
                         volatile_rootfs_result_sha256=D.B.sha(restore.read_bytes()))
        bindings = options(**{key: value for key, value in vars(args).items()
                              if value is not None and key != "timeout_seconds"})
        elapsed = 0

        def monotonic():
            nonlocal elapsed
            elapsed += .01
            self.assertLess(elapsed, vm.DRIVER_BUDGET_SECONDS)
            return elapsed

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds

        posts = []

        def connect(_args, cid, _stack):
            client = Mock()
            client.request.side_effect = lambda method, resource, *, body: posts.append((method, resource, body))
            client.getresponse.return_value = nullcontext(SimpleNamespace(status=204))
            return client, f"/containers/{cid}/start"

        def observe(_args, *, for_submission=False, **_kwargs):
            if for_submission:
                return before, ()
            return after if posts else before

        def private(path, expected=None):
            raw = Path(path).read_bytes()
            if expected is not None:
                self.assertEqual(D.B.sha(raw), expected)
            return raw

        platform = SimpleNamespace(platform="linux", flags=SimpleNamespace(isolated=True, dont_write_bytecode=True))
        self.enterContext(patch.multiple(D.B, private=private, safe=Path, sync=Mock(),
                                         write_once=lambda path, raw: Path(path).write_bytes(raw)))
        self.enterContext(patch.object(cli.J, "private_directory"))
        self.enterContext(patch.object(cli, "sys", platform))
        self.enterContext(patch.object(O, "sys", platform))
        self.enterContext(patch.object(O.os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(O.os, "getegid", return_value=0, create=True))
        self.enterContext(patch.object(O.os, "umask"))
        self.enterContext(patch.object(O, "time", SimpleNamespace(monotonic=monotonic, sleep=sleep)))
        self.enterContext(patch.object(O, "observe", side_effect=observe))
        self.enterContext(patch.object(O.I, "module_scope", side_effect=nullcontext))
        self.enterContext(patch.object(O.I, "native_switch", return_value=D.B))
        self.enterContext(patch.object(O.I, "write_once",
                                       side_effect=lambda path, raw, _report: D.B.write_once(path, raw)))
        self.enterContext(patch.object(lease_kernel_g3, "submission_gate", return_value=nullcontext(Mock())))
        self.enterContext(patch.object(lease_kernel_g3, "connect_request", side_effect=connect))
        self.enterContext(patch.object(cli, "custody", return_value=nullcontext(0)))
        self.enterContext(patch.object(cli, "alarm", return_value=nullcontext()))
        self.enterContext(patch.object(sys, "argv", []))

        def run_entry(script, **_kwargs):
            entry = O.main if script == vm.OPERATE else cli.main
            raise SystemExit(entry(sys.argv[1:]))

        self.enterContext(patch.object(vm.runpy, "run_path", side_effect=run_entry))

        def native(*argv):
            out = StringIO()
            with redirect_stdout(out), self.assertRaises(SystemExit) as result:
                vm.operate(vm.OPERATE, list(argv))
            return result.exception.code, out.getvalue().encode("ascii")

        code, raw = native(*bindings, "--plan")
        self.assertEqual(code, 0, raw)
        proposal = json.loads(raw)
        native_plan = folder / "controller-plan.json"
        D.atomic(native_plan, plan_body("operate", proposal))
        live = {"bootId": FIRST, "head": before["authorization"]["sha256"], "generation": 2}
        host = cli.Host.__new__(cli.Host)
        host.live = Mock(return_value=live)
        host.gate = Mock()
        host.operate_args = Mock(return_value=bindings)

        def controller(_state, kind, argv, *, capture, allow_held):
            self.assertEqual(kind, "operate")
            self.assertTrue(allow_held)
            code, raw = native(*argv)
            self.assertEqual(code, 1, raw)
            capture.write_bytes(raw)
            return raw

        host.cli = Mock(side_effect=controller)
        window = D.Window({"mode": "g3", "opensAt": 99, "closesAt": 1300}, lambda: 100, monotonic,
                          budget_seconds=vm.DRIVER_BUDGET_SECONDS)
        host.window = window
        driver = D.Driver(custody, seal, window, host)
        driver.state["leg"] = {"kind": "reverse", "id": "r2", "skip": ["stop"], "bootId": FIRST}
        done = dict.fromkeys(D.REVERSE[1:D.REVERSE.index("start")], {})
        driver.state["done"] = done
        plan_path = folder / "plan.json"
        D.atomic(plan_path, {"step": "start", "leg": "r2", "before": live, "windowSha256": seal,
                             "controller": {"proposal": proposal, "nativePlan": D.reference(native_plan)}})
        selected = D.reference(plan_path)
        driver.state["selected"] = {"plan": selected, "approved": False}
        driver.save()
        self.assertEqual(driver.status()["next"], "start")

        def fixture_window(value, *, budget_seconds):
            host.window = D.Window(value, lambda: 100, monotonic, budget_seconds=budget_seconds)
            return host.window

        out = StringIO()
        with (patch.object(cli, "Window", side_effect=fixture_window), patch.object(cli, "Host", return_value=host),
              redirect_stdout(out), self.assertRaises(SystemExit) as result):
            vm.driver("g3-window.py", ["--window", str(window_path), "apply", "start",
                                      "--plan-sha256", selected["sha256"]])
        self.assertEqual(result.exception.code, 1)
        self.assertEqual(json.loads(out.getvalue()), {"status": "HELD", "missing": "R3_READBACK_TIMEOUT"})
        self.assertGreaterEqual(elapsed, vm.START_TIMEOUT_SECONDS)
        self.assertLess(elapsed, vm.DRIVER_BUDGET_SECONDS)
        self.assertEqual(posts, [("POST", f"/containers/{before['candidates'][role]['cid']}/start", b"")
                                 for role in O.ROLES])
        host.cli.assert_called_once()
        native_result = json.loads((work / "result.json").read_bytes())
        self.assertEqual((native_result["status"], native_result["reason"]), ("HELD", "R3_READBACK_TIMEOUT"))
        self.assertEqual({key: native_result[key] for key in O.COUNTERS},
                         {**O.COUNTERS, "dockerStartRequests": 2})
        self.assertEqual(native_result["requestErrors"], [])
        self.assertEqual(native_result["lastObservation"], after)
        self.assertEqual({p.name for p in work.iterdir()}, {"operate-claim.json", "result.json"})
        self.assertFalse((folder / "receipt.json").exists())
        self.assertEqual(json.loads(driver.index.read_bytes())["done"], done)

    def test_native_driver_uses_an_internal_budget_below_guest_watchdog(self):
        import native_window as vm
        import window_start as start

        def entry(*_, **__):
            self.assertLess(vm.cli.STOP_APPLY_SECONDS, vm.DRIVER_TIMEOUT_SECONDS)
            for requested, expected in ((None, start.DRIVER_BUDGET_SECONDS),
                                        (vm.cli.STOP_APPLY_SECONDS, vm.cli.STOP_APPLY_SECONDS)):
                now = int(vm.time.time())
                window = vm.cli.Window({"mode": "g3", "opensAt": now - 1, "closesAt": now + 1200}, budget_seconds=requested)
                self.assertAlmostEqual(window.remaining(), expected, delta=1)
                self.assertLess(expected, vm.DRIVER_TIMEOUT_SECONDS)

        with patch.object(start.runpy, "run_path", side_effect=entry), patch.object(sys, "argv", []):
            start.driver("g3-window.py", ["apply", "start"])

    def test_native_preflight_reports_the_missing_reader_cli(self):
        import native_window as vm
        import window_start as start

        with tempfile.TemporaryDirectory() as temp:
            site_cli = Path(temp) / "site-docker"
            reader_cli = Path(temp) / "reader-docker"
            site_cli.touch()

            def entry(*_, **__):
                try:
                    os.path.samefile(site_cli, reader_cli)
                except FileNotFoundError as error:
                    self.assertEqual(vm.cli.reason(error), "WINDOW_EVIDENCE_FILENOTFOUNDERROR")
                else:
                    self.fail("the reader CLI should be missing")

            stderr = StringIO()
            with (patch.object(start.runpy, "run_path", side_effect=entry), patch.object(sys, "argv", []),
                  redirect_stderr(stderr)):
                start.driver("g3-window.py", ["--window", "window.json", "plan", "preflight"])
            self.assertEqual(stderr.getvalue(), f"VM_PREFLIGHT_MISSING_FILE {str(reader_cli)!r}\n")

    def test_g3_site_engine_selection_and_archive_requirements(self):
        spec = json.loads((VM / "g3/scenario.json").read_text())
        expected = {"governed-stop", "active-reboot", "same-boot-replacement", "adapter-switch-mountpoints",
                    "adapter-switch-semantic-t2",
                    "window-reboot", "window-reboot-signed", "window-reboot-post-cas", "window-live-lifecycle"}
        self.assertEqual({case for case in spec["cases"] if uses_site_engine(f"g3/{case}")}, expected)
        with patch.dict(os.environ, {}, clear=True), patch("harness.guest") as guest:
            for case in expected:
                with self.subTest(case=case):
                    scenario = f"g3/{case}"
                    reason = "VM_LIVE_FIXTURE_REQUIRED" if scenario == LIVE_LIFECYCLE else "VM_D042_ENGINE_ARCHIVE_REQUIRED"
                    with self.assertRaisesRegex(ValueError, reason):
                        scenario_run(scenario, Path("."), Path("."))
            guest.assert_not_called()
        self.assertFalse(uses_site_engine("r058/b"))

    def test_historical_adapter_boot_ignores_site_archives(self):
        with (patch.dict(os.environ, {"VM_D042_ENGINE_ARCHIVE": "unused.tgz"}),
              patch("harness.checked_archive") as check_archive,
              patch("harness.guest", side_effect=RuntimeError("reached guest")) as guest):
            with self.assertRaisesRegex(RuntimeError, "reached guest"):
                scenario_run("g3/adapter-switch-return", Path("."), Path("."))
            check_archive.assert_not_called()
            guest.assert_called_once_with(Path("."), Path("."))

    def test_runtime_selects_runc_for_each_guest_engine(self):
        import shutil

        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("requires Bash")
        runtime = (VM / "g3/runtime.sh").read_text()
        engine = (VM / "g3/mountpoints-engine.sh").read_text()
        self.assertIn("-C /usr/local/bin", engine)
        self.assertIn("docker/docker-proxy docker/runc", engine)
        self.assertIn("ln -sT /usr/local/bin/docker /usr/bin/docker", engine)
        docker_unit = engine.split("cat > /etc/systemd/system/docker.service", 1)[1].split("\nEOF\n", 1)[0]
        self.assertIn("\nType=notify\n", docker_unit)
        for installed, command, path in (("true", "/usr/local/bin/runc", "/missing"),
                                         ("false", "runc", "/usr/sbin:/usr/bin:/sbin:/bin")):
            with self.subTest(pinned=installed):
                intercept = (f'test() {{ {installed}; }}; '
                             'exec() { printf "%s\\n" "$PATH" "$@"; exit; }; export PATH=/missing\n')
                run = subprocess.run([bash, "-s", "--", "--version"], input=intercept + runtime,
                                     capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout.splitlines(), [path, command, "--version"])

    def test_d042_cases_validate_containerd_and_require_initlayer_before_boot(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            docker = work / "docker.tgz"
            docker.write_bytes(b"engine")
            containerd = work / "containerd.tgz"
            env = {"VM_D042_ENGINE_ARCHIVE": str(docker), "VM_D042_CONTAINERD_ARCHIVE": str(containerd),
                   "VM_D042_CONTAINERD_SHA256": hashlib.sha256(b"original").hexdigest(),
                   "VM_D042_INITLAYER": str(work / "missing-initlayer")}
            with patch.dict(os.environ, env, clear=True), patch("harness.guest") as guest, \
                    patch("harness.DOCKER_29_SHA256", hashlib.sha256(b"engine").hexdigest()):
                for scenario in (MOUNTPOINTS, SEMANTIC_T2):
                    with self.subTest(scenario=scenario):
                        containerd.write_bytes(b"altered")
                        with self.assertRaisesRegex(ValueError, "VM_D042_CONTAINERD_ARCHIVE_HASH"):
                            scenario_run(scenario, work, work)
                        containerd.write_bytes(b"original")
                        with self.assertRaisesRegex(FileNotFoundError, "missing-initlayer"):
                            scenario_run(scenario, work, work)
                guest.assert_not_called()

    def test_adapter_window_41_matrix_and_no_quota_inputs(self):
        workflow = (VM.parents[1] / ".github/workflows/g3-vm-qualification.yml").read_text(encoding="utf-8")
        for mode in ("forward", "return", "resume", "return-resume"):
            scenario = f"g3/adapter-switch-v41-{mode}"
            with self.subTest(scenario=scenario):
                suite, spec = contract(scenario)
                self.assertIn(f"- {scenario}\n", workflow)
                self.assertEqual(spec["origin"], 41)
                self.assertEqual(set(spec["pre"]), {"D115-41-SIGNED", "D115-41-LIVE"})
                self.assertTrue({"D115-STOP-41", "D115-SWITCH-42", "D115-NO-QUOTA"} <= set(spec["post"]))
                self.assertEqual("D115-SWITCH-43" in spec["post"], mode != "forward")
                self.assertEqual("D115-RESUME-ONE-SHOT" in spec["post"], "resume" in mode)
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "scenario"
            manifest = stage_suite(suite, dest, adapter_switch="adapter-switch-v41-return")
            for name in ("quotaMigration", "adapterQuotaProof", "adapterQuotaPostEvidence", "adapterQuotaGetEvidence"):
                self.assertNotIn(f"adapter-switch-inputs/{name}", manifest)

    def test_semantic_release_site_pins_the_published_ingress_socket(self):
        import runpy

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            host = Mock(WORK=root, CHAIN=root, WRAPPER=root / "wrapper",
                        SOCKET="unix:///var/run/docker.sock")
            host.docker.return_value = "sha256:" + "a" * 64
            with patch.dict(sys.modules, adapter_switch=host, adapter_switch_semantic_t2=Mock()):
                guest = runpy.run_path(str(VM / "g3/adapter_switch_semantic_release.py"))
            exercise = guest["exercise"]
            docker = {"path": "/usr/bin/docker", "sha256": "b" * 64}
            ingress = {"dockerBinding": docker, "dockerSocket": "/run/docker.sock"}
            live_journal = root / "coordination-journal.json"
            journal_pin = {"path": "/snapshot/journal.json", "sha256": "c" * 64}
            host.load.return_value = {"files": {"coordinationJournal": journal_pin.copy()}}
            host.bind.return_value = {"sha256": "d" * 64}
            data = {"identityProviderPeer": {"peer": ingress}, "semanticProfile": {},
                    "coordinator": {"journalFile": str(live_journal)}}
            for mode in ("forward", "return"):
                with self.subTest(mode=mode):
                    work = root / mode
                    work.mkdir()
                    with patch.dict(exercise.__globals__, WORK=work, delivery=Mock(),
                                    adopt=Mock(), invoke=Mock(side_effect=StopIteration)):
                        with self.assertRaises(StopIteration):
                            exercise(f"adapter-switch-semantic-release-{mode}", data,
                                     {"docker": docker, "systemctl": {}}, {}, "c" * 64,
                                     "image", {"authorization": {"sequence": 42}}, {}, {}, Mock())
                    self.assertEqual(host.write.call_args.args[1]["docker"],
                                     {**docker, "socket": "unix:///run/docker.sock"})
                    if mode == "forward":
                        self.assertEqual(host.write.call_args_list[-2].args, (
                            work / "semantic-release-live-inputs.json",
                            {"files": {"coordinationJournal": {**journal_pin, "path": str(live_journal)}}},
                        ))

    def test_quota_window_stages_the_grammar_origin_and_chain(self):
        suite, spec = contract("g3/adapter-switch-quota")
        self.assertEqual(spec["origin"], 42)
        self.assertEqual(spec["cases"]["adapter-switch-quota"], "same-boot")
        self.assertEqual(set(spec["post"]), {"D107-42-SIGNED", "D107-SWITCH-43", "D107-SWITCH-44",
                                             "D107-ADAPTER-RETAINED"})
        with tempfile.TemporaryDirectory() as temp:
            manifest = stage_suite(suite, Path(temp) / "scenario", adapter_switch="adapter-switch-quota")
            for name in ("fixture-inputs/seed/authorization", "tests/d107_quota_chain_ci.py",
                         "ops/vps/r3-quota-v40.sh", "releases/provider-r3-v42-adapter-sources.json",
                         "releases/r3-v40-adapter/build-inputs-v42.json"):
                self.assertIn(f"d107-fixture/{name}", manifest)
            self.assertIn("quota_window_vm.py", manifest)
            fixture = Path(temp) / "scenario/d107-fixture"
            subprocess.run([sys.executable, "-I", "-B", "-c", '''
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path[:0] = [str(root / 'tests'), str(root)]
import d107_quota_chain_ci as chain
assert chain.M.V40_PREDECESSOR == 42
assert chain.grammar_adapter_fixture(root)['gatewaySourceCommit']
''', str(fixture)], check=True, timeout=30)

    def test_adapter_switch_delivery_uses_pinned_controllers(self):
        suite, spec = contract("g3/adapter-switch-retained-quota")
        self.assertEqual(spec["cases"]["adapter-switch-retained-quota"], "same-boot")
        self.assertTrue({"D115-SWITCH-40", "D115-LEASE-40", "D107-MOUNTS", "D107-POST", "D107-GET"}
                        <= set(spec["post"]))
        pins = json.loads((VM.parents[1] / "releases/provider-r3-v40-adapter-controllers.json").read_bytes())
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "scenario"
            manifest = dict(line.split("  ", 1)[::-1] for line in
                            stage_suite(suite, dest, adapter_switch="adapter-switch-retained-quota").splitlines())
            for name, binding in pins["controllers"].items():
                self.assertEqual(manifest[f"adapter-switch-controllers/{name}"], binding["candidateSha256"])
            self.assertIn("adapter-switch-inputs/quotaMigration", manifest)
            self.assertIn("adapter_switch_quota.py", manifest)
            self.assertIn("adapter_switch_mountpoints.py", manifest)
            subprocess.run([sys.executable, "-I", "-B", "-c", """
import json
import os
import runpy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, call, patch
sys.path.insert(0, sys.argv[1])
import observe
observe.ROOT = Path(sys.argv[1])
import adapter_switch_inputs as inputs
from adapter_switch import ADDRESS, ORIGIN, FORWARD, RETURN, lease_extended
from adapter_switch_inputs import C, DELIVERY, read_fixture, source_bytes
from adapter_switch_quota import QUOTA_ROUTES
from adapter_switch_mountpoints import FILES, TARGET, add_fixture_binds
import adapter_switch_mountpoints as mountpoints
from tools.semantic_provider_r3.upgrade import adapter_resume_observation
import tools
window = runpy.run_path(str(DELIVERY / "scripts/prepare-r3-v40-window.py"))
assert window["controller"]("d042")["compare_role"].__name__ == "compare_role"
fixture = read_fixture(False)
add_fixture_binds(fixture)
policy = C.compile_policy(*(fixture[f"adapter/{part}"] for part in ("template", "launch", "context")))
assert {row["target"] for row in policy["sources"] if row["target"].startswith(TARGET + "/")} == {
    f"{TARGET}/{name}" for name in FILES}
assert len(FILES) == 5 and TARGET == "/run/ouf-semantic-provider"

cid = "f" * 64
probe_receipt = {"containerId": cid, "bundleParent": str(mountpoints.BUNDLE_PARENT),
                 "bundle": str(mountpoints.BUNDLE_PARENT / cid), "runtimeRoot": "/run/runc/mock",
                 "ociFile": {"mode": 0o644}}
daemons = {
    "dockerd": {"cgroup": "/system.slice/docker.service", "umask": "0000",
                "argv": ["dockerd", "--containerd=/run/containerd/containerd.sock"]},
    "containerd": {"cgroup": "/system.slice/containerd.service", "umask": "0022",
                   "binary": {"path": "/usr/local/bin/containerd"}},
}
with patch.object(mountpoints, "daemon_processes", return_value=daemons), \
     patch.object(mountpoints.Path, "is_socket", return_value=True), \
     patch.object(mountpoints, "command", side_effect=lambda *args:
                  "containerd github.com/containerd/containerd/v2 v2.3.5 mock" if args[-1] == "--version" else cid), \
     patch.object(mountpoints.subprocess, "run", return_value=SimpleNamespace(returncode=1)), \
     patch.object(mountpoints, "PROBE", MagicMock()), patch.object(mountpoints, "PROBE_RECEIPT", MagicMock()), \
     patch.object(mountpoints, "write"), patch.object(mountpoints, "inspect", return_value={"State": {"Pid": 0}}), \
     patch.object(mountpoints.api, "private", side_effect=lambda _: C.canonical(probe_receipt)):
    details = {"engine": {"containerd": {"version": "v2.3.5", "commit": "mock"}}}
    probe_data = {"settings": {}, "adapter/context": {}, "southbound/context": {}}
    mountpoints.observe_engine_binding(probe_data, "image", details)
    assert details["engineBinding"]["configMode"] == "0644"
    assert details["engineBinding"]["daemonUmasks"] == {"dockerd": "0000", "containerd": "0022"}
    for row, changes, denial in (
        (probe_receipt, {"bundle": "/run/docker/containerd/" + cid}, "VM_D042_ENGINE_BUNDLE_PATH"),
        (probe_receipt, {"ociFile": {"mode": 0o666}}, "VM_D042_ENGINE_BUNDLE_MODE"),
        (daemons["containerd"], {"umask": "0000"}, "VM_D042_ENGINE_DAEMON_UMASK"),
    ):
        with patch.dict(row, changes):
            try:
                mountpoints.observe_engine_binding(probe_data, "image", details)
            except ValueError as error:
                assert str(error).startswith(denial), str(error)
            else:
                raise AssertionError(denial)

cohort = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
for name, digest in json.loads((cohort / "sources.json").read_bytes())["sourceHashes"].items():
    assert C.sha((cohort / name).read_bytes()) == digest, name
tools.__path__ = [*tools.__path__, str(DELIVERY / "tools/semantic_cohort_admission/cohort-draft/tools")]
from tools.semantic_lease_recovery import materialize_southbound_lease_refresh_v2 as refresh
if sys.platform == "linux":
    from tools.semantic_provider_node_observation import rootfs_seal
assert (ORIGIN, FORWARD, RETURN) == (39, 40, 41)
assert set(QUOTA_ROUTES) == {"POST", "GET"}
data = read_fixture(True)
assert set(data) == C.DATA_INPUTS_V25 | {C.QUOTA_INPUT}
assert set(source_bytes()) == C.SOURCE_INPUTS_V25
kernel = data["coordinator"]["kernel"]
for name, digest in data["coordinator"]["sourceHashes"].items():
    assert C.sha((observe.ROOT / "adapter-switch-g2-sources" / name).read_bytes()) == digest
resolutions = [
    {key: flow[key] for key in ("endpointRef", "endpoint", "resolutionEvidenceRef")}
    | {"addresses": [ADDRESS], "observedMonotonic": 10, "expiresMonotonic": 40,
       "historicalEvidenceOnly": False} for flow in kernel["providerFlows"]
]
plan = refresh.compile_refresh(kernel, resolutions, 10, apply_budget_seconds=2)
assert not plan["denyOnly"], plan

def sample(now, renewals, inet, bridge):
    return {"sampledMonotonic": now, "status": {"renewals": renewals},
            "sets": {"inet": {"provider_0": [{"expires": inet}]},
                     "bridge": {"provider_0": [{"expires": bridge}]}}}

before = sample(10, 0, 27, 27)
assert not lease_extended(before, sample(16, 0, 27, 27))
assert not lease_extended(before, sample(16, 1, 21, 21))
assert not lease_extended(before, sample(16, 1, 27, 21))
assert lease_extended(before, sample(16, 1, 27, 27))

# Exercise fixture sealing with the real D-042 comparison and simulated guest
# mount and Engine calls. The inspected root has its own certificate bytes.
sys.path[:0] = [str(DELIVERY / "tools" / name)
                for name in ("semantic_image_rootfs", "semantic_stopped_rootfs")]
from prepare_provider_image_rootfs import Denied

observer = ModuleType("tools.semantic_provider_node_observation")
observer.rootfs_seal = object()
engine_init = "/engine/container-init/diff"
engine_layer = "/engine/layer/diff"
engine_lowers = f"{engine_init}:{engine_layer}"
node_root = (observe.ROOT / "engine/merged").resolve()
node_root.mkdir(parents=True)
upper = node_root.with_name("diff")
image = observe.ROOT / "authored-image"
frame = {"Id": "c" * 64, "Image": "sha256:" + "a" * 64,
         "State": {"Status": "created", "Pid": 0, "Running": False, "Paused": False, "Restarting": False},
         "GraphDriver": {"Name": "overlay2", "Data": {"LowerDir": engine_lowers, "UpperDir": str(upper),
                                                    "MergedDir": str(node_root)}}}
inspected = json.loads(json.dumps(frame))
root_entry = {"path": "", "kind": "directory", "mode": 0o755, "uid": 0, "gid": 0, "links": 1, "xattrs": {}}
certificate = observe.ROOT / "configured-certificate"
certificate.write_bytes(b"fixture certificate")
cert_entry = {"path": "vm-southbound.crt", "kind": "file", "mode": 0o644, "uid": 0, "gid": 0, "links": 1,
              "size": len(certificate.read_bytes()), "sha256": C.sha(certificate.read_bytes()), "xattrs": {}}
node_cert = node_root / cert_entry["path"]
node_cert.write_bytes(certificate.read_bytes())
node_reads = []
unexpected_upper = {}

def read_entries(sealer, path, limits):
    assert sealer is observer.rootfs_seal
    if path == upper:
        rows = {"": dict(root_entry, links=2), **unexpected_upper}
    elif path == node_root:
        node_reads.append(path)
        raw = node_cert.read_bytes()
        rows = {"": root_entry, cert_entry["path"]: dict(cert_entry, size=len(raw), sha256=C.sha(raw))}
    else:
        rows = {"": root_entry, cert_entry["path"]: cert_entry}
    return {"sha256": C.sha(C.canonical(rows))}, rows

mounted = set()

def engine_command(tool, *args, **kwargs):
    if tool == "mount":
        assert not mounted, "overlays must be mounted sequentially"
        mounted.add(args[-1])
    elif tool == "umount":
        mounted.remove(args[-1])
    elif (tool, *args) == (*inputs.DOCKER, "container", "inspect", frame["Id"]):
        assert kwargs["env"] == {"DOCKER_API_VERSION": "1.44"}
        return json.dumps([inspected])

export = MagicMock()
export.__enter__.return_value = export
export.wait.return_value = export.poll.return_value = 0
guest_os = SimpleNamespace(path=SimpleNamespace(ismount=lambda path: path in mounted or
                                                (path == node_root and start_export.called),
                                                samestat=os.path.samestat), environ={}, chown=lambda *args: None,
                           listxattr=lambda path: [], stat=lambda path: SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o755))
with patch.dict(sys.modules, {observer.__name__: observer}), patch.object(inputs, "WORK", observe.ROOT), \
     patch("rootfs_difference_report.entries", side_effect=read_entries), \
     patch.object(inputs, "command", side_effect=engine_command) as mount, patch.object(inputs, "os", guest_os), \
     patch.object(inputs.subprocess, "Popen", return_value=export) as start_export, \
     patch.object(inputs.subprocess, "run") as drain_export, \
     patch.object(inputs, "write", side_effect=lambda path, value: value) as write:
    details = {}
    policy = {"expectedOci": {"mounts": []}}
    receipt = inputs.seal_container(observe.ROOT / "seal", "southbound", frame, image, policy, {},
                                    details=details, certificate=certificate)
    assert receipt["comparison"]["nodeViewMatches"]
    assert receipt["comparison"]["nodeRootfsPath"] == str(node_root)
    assert receipt["comparison"]["nodeRootfsSeal"] == receipt["effectiveSeal"]
    assert node_reads == [node_root]
    start_export.assert_called_once_with([*inputs.DOCKER, "export", frame["Id"]], stdout=inputs.subprocess.PIPE,
                                         env={"DOCKER_API_VERSION": "1.44"})
    drain_export.assert_called_once_with(["cat"], stdin=export.stdout, stdout=inputs.subprocess.DEVNULL,
                                         check=True, timeout=30)
    assert not details
    expected_calls = []
    for name in ("image-view", "container-view"):
        directory = observe.ROOT / name
        scratch = directory / "upper"
        if name != "image-view":
            expected_calls.append(call("cp", "--archive", "--preserve=xattr", "--no-target-directory", "--", upper, scratch))
        options = f"ro,index=off,lowerdir={engine_lowers},upperdir={scratch},workdir={directory / 'work'}"
        expected_calls.extend((call("mount", "-t", "overlay", "overlay", "-o", options, directory / "view"),
                               call("umount", directory / "view")))
        assert not directory.exists()
    assert mount.call_args_list == [*expected_calls, call(*inputs.DOCKER, "container", "inspect", frame["Id"],
                                                         env={"DOCKER_API_VERSION": "1.44"})]
    assert not mounted
    for path, content, reason in (
        (image, certificate.read_bytes(), "VM_D042_ENGINE_ROOTFS_PATH_DRIFT"),
        (node_root, b"other certificate!!", "VM_D042_NODE_VIEW_DRIFT"),
    ):
        inspected["GraphDriver"]["Data"]["MergedDir"] = str(path)
        node_cert.write_bytes(content)
        write.reset_mock()
        try:
            inputs.seal_container(observe.ROOT / "seal", "southbound", frame, image, policy, {}, details=details)
            raise AssertionError("the wrong node tree must block D115-D042-ACCEPTANCE")
        except ValueError as error:
            assert str(error) == reason, error
        write.assert_not_called()
        assert not mounted
    assert start_export.call_count == 1
    # A byte-identical copy-up is invisible in the merged view and still denied.
    unexpected_upper[cert_entry["path"]] = cert_entry
    try:
        inputs.seal_container(observe.ROOT / "seal", "southbound", frame, image, policy, {},
                              details=details, certificate=certificate)
        raise AssertionError("an undeclared upper entry must be denied")
    except Denied as error:
        assert str(error) == "POST_CREATE_UPPER_UNDECLARED_PATH", error
    assert details["rootfsUpper"] == {"role": "southbound", "containerId": frame["Id"],
                                      "undeclaredPaths": ["/vm-southbound.crt"], "missingPaths": []}
    assert not mounted

failed_view = observe.ROOT / "failed-view"
failure = observe.CommandFailed(32, ["mount"], stderr="bad overlay option")
with patch.object(inputs, "os", guest_os), patch.object(inputs, "command", side_effect=failure) as mount:
    try:
        with inputs.layer_view(failed_view, [engine_init, engine_layer]):
            raise AssertionError("failed mount must not yield a view")
    except observe.CommandFailed as error:
        assert error is failure and "bad overlay option" in str(error)
    assert mount.call_count == 1
    assert not failed_view.exists()
""", dest], check=True, timeout=30)

    def test_manifest_includes_real_sources_and_phase_scripts(self):
        suite, spec = contract("g3/nft-before-pointer-cas")
        self.assertEqual(spec["cases"]["nft-before-pointer-cas"], "reset")
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "scenario"
            manifest = dict(line.split("  ", 1)[::-1] for line in stage_suite(suite, dest).splitlines())
            for name in ("pre.sh", "post.sh", "probe.sh", "migration-63l.sh", "migration_63l.py", "live_lifecycle.py",
                         "native_window.py", "window_start.py", "signing.py", "source/ops/vps/readers/r3-status.py",
                         "delivery_check.py", "live_observer.py", "plan_trace.py", "compose_site.py",
                         "c_probe_fixture.py", "source/scripts/probe-semantic-provider-c.py"):
                self.assertIn(name, manifest)
            for name in (suite / "sources.txt").read_text().splitlines():
                raw = (VM.parents[1] / name).read_bytes()
                self.assertEqual((dest / "source" / name).read_bytes(), raw)
                self.assertEqual(manifest[f"source/{name}"], hashlib.sha256(raw).hexdigest())
            # Use only the staged source tree, as the guest has no checkout.
            subprocess.run([sys.executable, "-I", "-B", "-c", """
import sys, types
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import observe
observe.ROOT = Path(sys.argv[1])
from migration_63l import BeforePointerCAS, InterruptedMigration
from native_window import CASE, REBOOT_CAS_CASE, SIGNED_CASE, STEPS
from live_lifecycle import lifecycle_state, retain
from scenario import load_supervisor
from live_observer import head
from tools.semantic_lease_kernel_migration import g3_observer, site_composer
from tools.semantic_provider_r3 import install_common
assert callable(head) and callable(g3_observer.main)
assert CASE == "g3/window-native-stage" and STEPS[-3:] == ("nft-review", "stop", "stage")
assert SIGNED_CASE == "g3/window-native-signed"
assert REBOOT_CAS_CASE == "g3/window-reboot-post-cas"
assert callable(site_composer.main)
if sys.platform == "win32":
    sys.modules["fcntl"] = types.ModuleType("fcntl")
else:
    from compose_site import run as compose
    assert callable(compose)
assert callable(install_common.native_switch().custody)
assert len(install_common.installed_runtime_hashes()) == 3
rows = dict.fromkeys(("adapter", "southbound"), dict(
    cid="cid", epoch=1, epochBoot="boot", epochHead="head", running=False, state="exited",
    epochLive=False, epochState="DELETED", brokerState="CLEANED", pid=0, epochPid=100))
stopped = dict(bootId="boot", head="head", generation=2, sequence=24, pointer="pointer",
               wrapper="wrapper", fence=False, supervisor={"InvocationID": "unit"}, roles=rows,
               status={"state": "WAITING", "authorizationSequence": 24},
               journal={"state": "QUIESCED", "leaseAuthorized": False},
               providerSets={"inet": {"provider_0": []}, "bridge": {"provider_0": []}},
               roleTables={"adapter": [], "southbound": []})
assert lifecycle_state(stopped, active=False)
for failed in ({"epochState": "FAILED"}, {"brokerState": "PROTECTED"}, {"epochBoot": "old"}):
    observed = dict(stopped, roles=dict(rows, southbound=dict(rows["southbound"], **failed)))
    assert not lifecycle_state(observed, active=False)
assert not retain(stopped, dict(stopped, supervisor={"InvocationID": "restart"}), advance=0)
running_rows = {role: dict(row, epoch=2, running=True, state="running", epochLive=True,
                           epochState="STARTED", brokerState="PROTECTED", pid=100)
                for role, row in rows.items()}
started = dict(stopped, roles=running_rows,
               status={"state": "ACTIVE", "authorizationSequence": 24, "epochs": dict.fromkeys(rows, 2),
                       "semanticEpoch": "peer"},
               journal={"state": "LEASE_READY", "leaseAuthorized": True},
               providerSets={"inet": {"provider_0": ["192.0.2.1"]}, "bridge": {"provider_0": ["192.0.2.1"]}},
               roleTables=dict.fromkeys(rows, ["bridge", "inet"]))
assert lifecycle_state(started, active=True) and retain(stopped, started, advance=1)
assert not retain(stopped, dict(started, roles=dict(running_rows, adapter=rows["adapter"])), advance=1)
from c_probe_fixture import ENTRYPOINT
assert ENTRYPOINT.is_file()
module = load_supervisor(observe.ROOT / "source")
assert callable(module.Service.run)
try:
    InterruptedMigration.cas_pointer(None, "g2", "g3")
except BeforePointerCAS as cut:
    assert cut.args == ("g2", "g3")
else:
    raise AssertionError("CAS cut not triggered")
""", str(dest)], check=True, timeout=30)

    def test_same_boot_receipt_does_not_inherit_the_reboot_pass(self):
        pre = {"phase": "pre", "bootId": FIRST, "checks": {"stop": True}}
        post = {"phase": "post", "bootId": FIRST, "checks": {"start": True}}
        boots = {"pre": FIRST, "post": FIRST}
        self.assertTrue(evaluate(pre, post, boots, same_boot=True)["passed"])
        self.assertFalse(evaluate(pre, post, boots)["passed"])
        self.assertFalse(evaluate(pre, {**post, "bootId": SECOND}, {**boots, "post": SECOND},
                                  same_boot=True)["passed"])

    def test_offline_lifecycle_requires_a_pinned_standalone_image(self):
        import os

        with patch.dict(os.environ, {}, clear=True), patch("harness.run") as qemu:
            with self.assertRaisesRegex(ValueError, "VM_LIVE_FIXTURE_REQUIRED"):
                offline_base()
            qemu.assert_not_called()
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "fixture.qcow2"
            image.write_bytes(b"fixture")
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            with patch.dict(os.environ, VM_LIFECYCLE_IMAGE=str(image), VM_LIFECYCLE_IMAGE_SHA256=digest), \
                    patch("harness.run") as qemu:
                qemu.return_value.stdout = b'{"format":"qcow2","backing-filename":"base.qcow2"}'
                with self.assertRaisesRegex(ValueError, "VM_LIVE_FIXTURE_IMAGE_MUST_BE_STANDALONE_QCOW2"):
                    offline_base()
                qemu.return_value.stdout = b'{"format":"qcow2"}'
                self.assertEqual(offline_base(), (image.resolve(), digest))
                image.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "VM_LIVE_FIXTURE_IMAGE_HASH"):
                    offline_base()

    def test_ssh_reads_before_post_effects_and_after_them(self):
        _, spec = contract("g3/revoked-head")
        snapshots = {"pre": {"bootId": FIRST, "journal": "QUIESCED"},
                     "boot": {"bootId": SECOND, "journal": "BLOCKED", "leaseAuthorized": False},
                     "post": {"bootId": SECOND, "journal": "BLOCKED", "decision": "STOP"}}
        pre = {"phase": "pre", "bootId": FIRST, "checks": dict.fromkeys(spec["pre"], True),
               "observation": snapshots["pre"]}
        post = {"phase": "post", "bootId": SECOND, "checks": dict.fromkeys(spec["post"], True),
                "bootObservation": snapshots["boot"], "observation": snapshots["post"]}
        boots = {"pre": FIRST, "post": SECOND}
        self.assertTrue(evaluate(pre, post, boots, snapshots, observe=True)["passed"])
        for key in snapshots:
            with self.subTest(phase=key):
                drift = dict(snapshots, **{key: {"bootId": SECOND, "journal": "LEASE_READY"}})
                result = evaluate(pre, post, boots, drift, observe=True)
                self.assertFalse(result["checks"]["A3-VM-SSH-STATE"])
        wrong_boot = dict(snapshots, boot=dict(snapshots["boot"], bootId=FIRST))
        self.assertFalse(evaluate(pre, dict(post, bootObservation=wrong_boot["boot"]),
                                  boots, wrong_boot, observe=True)["passed"])
        wrong_type = dict(snapshots, boot=dict(snapshots["boot"], leaseAuthorized=0))
        self.assertFalse(evaluate(pre, post, boots, wrong_type, observe=True)["passed"])
        self.assertFalse(evaluate(pre, post, boots, None, observe=True)["passed"])


if __name__ == "__main__":
    unittest.main()
