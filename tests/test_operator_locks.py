"""Contesa simulata, senza privilegi, servizi o attese reali."""
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scripts.a5 import ripristina as backup, sito_freddo as host
from tools.cert_autorenew import manager
from tools.platform_restart import controller, identity, recovery
from tools.site_health import cli as health


class OperatorLocks(unittest.TestCase):
    def setUp(self):
        use = self.enterContext
        self.root = Path(use(tempfile.TemporaryDirectory()))
        self.now = 0
        self.flock = Mock()
        fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=self.flock)
        use(patch.dict(sys.modules, fcntl=fcntl))
        use(patch("time.monotonic", lambda: self.now))
        use(patch("time.sleep", self.pause))
        use(patch("builtins.print"))
        use(patch.object(os, "umask"))
        use(patch.object(os, "geteuid", return_value=0, create=True))
        use(patch.object(os, "O_DIRECTORY", 0, create=True))
        use(patch.object(os, "O_NOFOLLOW", 0, create=True))

    def pause(self, seconds):
        self.assertGreater(seconds, 0)
        self.now += seconds
        self.assertLessEqual(self.now, 120)

    def test_platform_plan_and_guardian(self):
        script = Path("scripts/platform-restart.py")
        with patch.object(sys, "path", sys.path.copy()):
            execute = runpy.run_path(str(script))["execute"]
        args = SimpleNamespace(mode="plan", action="start", receipts=str(self.root),
                               incidents=str(self.root), profile=script, profile_sha256="pin",
                               plan_sha256=None)
        cfg = dict(receipts=args.receipts, incidents=args.incidents)
        ctl = Mock()
        ctl.return_value.run.return_value = dict(status="PLAN_READY")
        with patch.dict(execute.__globals__, private_dir=Mock(), custody=Mock(), Docker=Mock(),
                        Controller=ctl, load_profile=Mock(return_value=cfg), receipt=Mock(return_value="r")), \
                patch.object(sys, "argv", [str(script)]), patch.object(os, "open", return_value=7), \
                patch.object(os, "fstat", return_value=self.root.stat()), patch.object(os, "close"):
            self.flock.side_effect = [BlockingIOError(), None]
            self.assertEqual(execute(args), 0)
            self.assertGreater(self.now, 0)
            args.action = "stop"
            self.now = 0
            self.flock.side_effect = BlockingIOError
            self.assertEqual(execute(args), 75)
            self.assertEqual(self.now, 120)
            args.mode = "watch"
            self.now = 0
            self.assertEqual(execute(args), 75)
            self.assertEqual(self.now, 0)
            ctl.return_value.run.assert_called_once()

    def test_executor_retry_before_plan_or_action_only(self):
        cfg = dict(receipts=str(self.root), levels=[], bootRetryDelaysSeconds=[], recovery={})
        ctl = controller.Controller(cfg, "pin", None, clock=lambda: self.now, sleep=self.pause)
        plan = dict(steps=[], reasons=[])
        digest = controller.sha(controller.canonical(plan))
        busy = identity.OpenTransaction("executor-lock")
        with patch.object(identity, "release_locks") as lock, patch.object(controller, "receipt"), \
                patch.object(recovery, "check_memory"), patch.object(ctl, "plan", return_value=plan) as read, \
                patch.object(ctl, "execute") as apply:
            for mode, action in (("plan", "start"), ("apply", "start"), ("apply", "stop")):
                lock.side_effect = [busy, nullcontext()]
                result = ctl.run(mode, action, digest)
                self.assertEqual(result["status"], "PLAN_READY" if mode == "plan" else "SUCCEEDED")
            self.assertEqual((read.call_count, apply.call_count), (3, 2))
            self.now = 0
            lock.side_effect = busy
            result = ctl.run("apply", "stop", digest)
            self.assertTrue(recovery.retry_boot(result))
            self.assertEqual((result["status"], result["residual"], self.now), ("HELD", "executor-lock", 120))
            self.now = 0
            lock.side_effect = identity.OpenTransaction("module-lock")
            self.assertEqual(ctl.run("apply", "start", digest)["residual"], "module-lock")
            self.assertEqual(self.now, 0)
            lock.side_effect = busy
            with patch.object(recovery, "stopping", side_effect=[False, True]):
                self.assertEqual(ctl.run("apply", "start", digest)["reason"], "STOP_REQUESTED")
            self.assertLess(self.now, 120)
            self.assertEqual(apply.call_count, 2)

    def test_stop_preempts_start_plan_wait(self):
        cfg = dict(receipts=str(self.root), levels=[], bootRetryDelaysSeconds=[], recovery={})
        ctl = controller.Controller(cfg, "pin", None, clock=lambda: self.now, sleep=self.pause)
        (self.root/"stop-owner.pending").touch()
        with patch.object(identity, "release_locks", side_effect=identity.OpenTransaction("executor-lock")), \
                patch.object(controller, "receipt"):
            self.assertEqual(ctl.run("plan", "start")["reason"], "STOP_REQUESTED")
            self.assertEqual(self.now, 0)

    def test_certificates_release_a2_before_waiting(self):
        data = json.dumps(dict(schema="ouf.certificates.v1", inventory=dict(generation="test"),
                               rows=dict(web=dict(adapter="internal")))).encode()
        argv = ["table", hashlib.sha256(data).hexdigest()]
        held = []

        @contextmanager
        def maintenance():
            held.append(True)
            try:
                yield
            finally:
                held.pop()

        def pause(seconds):
            self.assertFalse(held)
            self.pause(seconds)

        root = self.root/"ouf-test-tls"
        with patch.object(manager.expiry, "read", return_value=data), patch("time.sleep", pause), \
                patch.object(manager, "Path", return_value=self.root), \
                patch.object(type(root), "stat", return_value=SimpleNamespace(st_uid=0, st_mode=0o40700)), \
                patch.object(identity, "maintenance_lock", side_effect=maintenance) as lock, \
                patch.object(manager, "cycle", return_value=0) as cycle:
            self.flock.side_effect = [BlockingIOError(), None]
            self.assertEqual(manager.main(argv+["rinnova", "--riga", "web"]), 0)
            self.assertEqual(lock.call_count, 2)
            self.assertGreater(self.now, 0)
            cycle.assert_called_once()

        with patch.object(manager.expiry, "read", return_value=data), patch.object(identity, "RECEIPTS", self.root), \
                patch.object(identity, "release_locks", side_effect=identity.OpenTransaction("module-lock")) as release, \
                patch.object(type(root), "stat", return_value=SimpleNamespace(st_uid=0, st_mode=0o40700)), \
                patch.object(sys, "path", sys.path.copy()):
            for args, delay in [(["ritorna", "--riga", "web"], 120), (["controlla"], 0)]:
                self.now = 0
                with patch.object(sys, "argv", ["manager", *argv, *args]), \
                        patch("pathlib.Path", side_effect=[Path(manager.__file__), self.root, self.root]), \
                        self.assertRaises(SystemExit) as result:
                    runpy.run_path(manager.__file__, run_name="__main__")
                self.assertEqual((result.exception.code, self.now), (75, delay))
                release.assert_called()
                release.reset_mock()

    def test_mail_commands_and_timer(self):
        with patch.object(health, "STATE", self.root/"state"), patch.object(health.site, "load", return_value={}), \
                patch.object(health, "test_mail") as send, patch.object(health, "configure_mail") as configure:
            self.flock.side_effect = [BlockingIOError(), None]
            self.assertEqual(health.execute("prova-posta"), 0)
            self.assertGreater(self.now, 0)
            self.now = 0
            self.flock.side_effect = BlockingIOError
            with patch.object(sys, "argv", ["health", "configura-posta", "--host", "host",
                                            "--mittente", "from", "--destinatario", "to"]):
                self.assertEqual(health.main(), 75)
            self.assertEqual(self.now, 120)
            self.now = 0
            with patch.object(sys, "argv", ["health", "controlla", "--timer"]):
                self.assertEqual(health.main(), 75)
            self.assertEqual(self.now, 0)
            send.assert_called_once()
            configure.assert_not_called()

    def test_catalogue_retries_only_lock_acquisition(self):
        busy = identity.OpenTransaction("executor-lock")
        with patch.object(identity, "release_locks", side_effect=[busy, nullcontext()]) as lock, \
                patch.object(host, "read_json", side_effect=host.Held("SAFETY")) as read:
            with self.assertRaisesRegex(host.Held, "SAFETY"):
                host.catalogue(self.root)
            read.assert_called_once()
            self.assertGreater(self.now, 0)
            lock.side_effect = busy
            self.now = 0
            with self.assertRaises(identity.OpenTransaction):
                host.catalogue(self.root)
            self.assertEqual(self.now, 120)
            self.now = 0
            lock.side_effect = identity.OpenTransaction("gateway-head")
            with self.assertRaises(identity.OpenTransaction):
                host.catalogue(self.root)
            self.assertEqual(self.now, 0)

    def test_manual_copy_and_timers(self):
        with patch.object(os, "open", return_value=7), patch.object(os, "close"), \
                patch.object(backup, "private_dir"), patch.object(host, "RESUME", self.root/"resume"), \
                patch.object(backup, "CONFIG"), patch.object(backup, "save_site",
                    return_value=dict(pin="pin", folder="copy", revision="rev")) as save:
            self.flock.side_effect = [BlockingIOError(), None]
            self.assertEqual(backup.main(["evento", "salva"]), 0)
            self.assertGreater(self.now, 0)
            save.assert_called_once_with()
            self.now = 0
            self.flock.side_effect = BlockingIOError
            self.assertEqual(backup.main(["evento", "prima", "--con-copia"]), 75)
            self.assertEqual(self.now, 120)
            self.now = 0
            self.assertEqual(backup.main(["controlla"]), 75)
            self.assertEqual(backup.main(["salva"]), 75)
            self.assertEqual(self.now, 0)
            save.assert_called_once()
            self.flock.side_effect = None
            with patch.object(identity, "maintenance_lock", side_effect=[BlockingIOError(), nullcontext()]), \
                    patch.object(host, "capture_locked", return_value=save.return_value) as capture, \
                    patch.object(host, "generation"), patch.object(host, "verify_awake"):
                save.side_effect = lambda: host.stopped_copy({}, self.root, dict(generation="test"))
                self.assertEqual(backup.main(["salva"]), 0)
                self.assertGreater(self.now, 0)
                capture.assert_called_once()
