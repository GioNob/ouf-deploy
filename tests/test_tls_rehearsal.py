"""Rehearse controlla with two real journals, without systemd, listeners or containers."""
import contextlib
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
from runpy import run_path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import prova_generale as lab
from tools.cert_autorenew import adapters, authority, common, manager, settings, table
from tools.cert_autorenew import main as storage_job, test_deposit


class Timer(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.base = self.root/"new"
        self.base.mkdir()
        self.state = self.root/("ouf-"+self.root.name+"-tls")
        self.state.mkdir()
        self.path = self.state/"giornale.json"
        self.enterContext(patch.object(lab, "tls_journal", side_effect=lambda root: json.loads(self.path.read_bytes())))
        self.enterContext(patch.object(lab.os, "fchown", create=True))
        self.start = self.enterContext(patch.object(lab.services, "start_timer"))
        self.stop = self.enterContext(patch.object(lab, "run"))
        self.store = self.root/"storage"
        self.store.mkdir()
        self.source = dict(host="lab.test", address="127.0.0.1", token="unused", report=str(self.state))
        self.inventory = dict(generation=self.root.name, root=str(self.base), storageRoot=str(self.store),
                              caSha256=authority.digest(b"old"), certificateSettings=self.source)
        self.rows = dict(ca=table.authority_row("/ca.pem"),
                         mcp=dict(adapter="internal", authority="ca", certificate="mcp", files=[]),
                         storage=dict(adapter="storage", authority="storage-ca", days=90, advance=30))
        self.rows["storage-ca"] = dict(adapter="storage", authority="storage-ca", days=365, advance=120,
                                       overlapDays=91, files=[dict(path=str(self.store/"ca.pem"))])
        (self.store/"ca.pem").write_bytes(b"old")
        (self.base/"ca.pem").write_bytes(b"old")
        self.table = dict(rows=self.rows, inventory=self.inventory)
        adapters.save(self.base/"tls.json", self.table)
        self.pristine = dict(schema="ouf.certificate-settings.v1", author="OUF",
                             date="1970-01-01T00:00:00Z", defaults={}, rows={})

        (self.root/"clock.py").write_bytes((lab.HERE/"prova_orologio_tls.py").read_bytes())

    def wrapped(self, program, action):
        script = self.root/"clock.py"
        with patch.object(sys, "argv", [str(script), str(program), str(self.base/"tls.json"), "pin", "controlla"]), \
                patch.object(sys, "path", sys.path.copy()), patch("runpy.run_path", side_effect=action), \
                patch.object(settings, "download", settings.download), \
                patch.object(common, "overlap_time", common.overlap_time), \
                patch.object(test_deposit.d.common, "overlap_time", test_deposit.d.common.overlap_time):
            run_path(str(script), run_name="__main__")

    def test_schedule_cannot_mask_failed_download_or_replace_admin_changes(self):
        adapters.save(self.path, dict(items={}))
        with self.assertRaises(TimeoutError):
            lab.rotate_authority(self.root)
        def fetch(*args, **kw):
            settings.download("lab.test", self.base/"ca.pem", None)
        with patch.object(settings, "download", side_effect=OSError), self.assertRaises(OSError):
            self.wrapped(Path(manager.__file__), fetch)
        with patch.object(settings, "download", return_value=dict(self.pristine, defaults=dict(days=60))), \
                self.assertRaisesRegex(RuntimeError, "inattese"):
            self.wrapped(Path(manager.__file__), fetch)

    def test_timer_uses_active_source_then_retires_both(self):
        # Reuse the storage owner's temporary X.509 pairs and mock only external observations.
        fixture = test_deposit.Deposit()
        self.addCleanup(fixture.doCleanups)
        d = test_deposit.d
        prepare = d.certs.prepare_pair
        def initial(home, renew):
            d.site.LEAF_DAYS = 90
            prepare(home, renew)
        with patch.object(d.certs, "prepare_pair", initial):
            fixture.setUp()
        self.enterContext(patch.object(d.site, "configure", return_value="profile"))
        self.enterContext(patch.object(d.ack, "confirm"))
        self.store = fixture.home
        (self.store/"state").mkdir()
        self.inventory["storageRoot"] = str(self.store)
        self.rows["storage-ca"]["files"][0]["path"] = str(self.store/"ca.pem")
        adapters.save(self.base/"tls.json", self.table)
        now = int(datetime.now(timezone.utc).timestamp()) + 60
        def delegate(*args, **kw):
            timing = json.loads((self.state/"ouf-certificati-storage.job").read_bytes())
            self.assertFalse(timing["force"] or timing["renewCA"])
            adapters.save(self.state/"timing", timing)
            result = dict(completedAt=datetime.fromtimestamp(now, timezone.utc).isoformat())
            with patch.dict(os.environ, CREDENTIALS_DIRECTORY=str(self.state)):
                self.wrapped(lab.REPO/"tools/storage/generation.py",
                             lambda *a, **k: storage_job.run_cycle(Mock(), result, None, fixture.pending, False))
            adapters.save(self.store/"state/status.json", result)

        def custody(folder, tx, action):
            if action == "create":
                (folder/"successor.pem").write_bytes(b"new")

        def trust(folder, role, mode):
            if role == "root" and mode == "new":
                (self.base/"ca.pem").write_bytes(b"new")

        issued = now
        def dates(path, *args, **kwargs):
            return iter([issued + (3650 if path.name == "successor.pem" else 365)*authority.DAY])

        self.enterContext(patch.object(adapters, "run", side_effect=delegate))
        self.enterContext(patch.object(manager.time, "time", side_effect=lambda: now))
        self.enterContext(patch.object(d, "utc_now", side_effect=lambda: datetime.fromtimestamp(now, timezone.utc)))
        self.enterContext(patch.object(authority.expiry, "dates", dates))
        self.enterContext(patch.object(manager, "validate"))
        self.enterContext(patch.object(authority, "future", return_value=False))
        self.enterContext(patch.object(authority, "custody", custody))
        self.enterContext(patch.object(authority, "trust", trust))
        self.enterContext(patch.object(authority, "proof"))
        self.enterContext(patch.object(adapters, "Internal")).return_value.refresh_expired.return_value = False
        download = self.enterContext(patch.object(settings, "download", return_value=self.pristine))
        def tick(*args, **kw):
            manager.cycle(self.table, self.state, monitor=lambda *a: 0)
        def states():
            return json.loads(self.path.read_bytes())["items"]

        tick()  # permessi
        self.assertEqual(states()["ca"]["phase"], manager.OK)
        self.assertEqual(states()["storage"]["result"], "OK")
        self.assertNotIn("caPhase", states()["storage"])
        with self.assertRaises(TimeoutError):
            lab.rotate_authority(self.root)
        self.start.assert_called_once_with("ouf-certificati.timer")
        # A local file alone has no effect, even at the next ordinary hourly check.
        now += 3600
        tick()
        self.assertEqual(states()["ca"]["phase"], manager.OK)
        self.assertEqual(states()["storage"]["authority"]["advance"], 120)
        self.assertNotIn("caPhase", states()["storage"])
        self.assertEqual(json.loads((self.state/"certificate-settings.json").read_bytes()), self.pristine)
        for _ in range(2):
            now += 15
            self.wrapped(Path(manager.__file__), tick)
            items = states()
            self.assertEqual((items["ca"]["phase"], items["storage"].get("caPhase")),
                             ("overlap", "overlap"))
        self.assertEqual(download.call_count, 4)
        self.assertEqual(items["storage"]["authority"]["advance"], 3500)
        self.assertEqual(items["ca"]["until"]-items["ca"]["since"], 91*authority.DAY)
        with self.assertRaises(TimeoutError):
            lab.rotate_authority(self.root)
        self.assertTrue((self.root/"overlap-observed.json").exists())
        now += 15
        # The site has edited the shared stores. Its JVM reload has not
        # finished yet. Leave the storage overlap open, even past its deadline.
        def reloading(folder, role, mode):
            trust(folder, role, mode)
            if mode == "loaded":
                raise manager.flow.Pending("iam", "PROCESS")
        with patch.object(authority, "trust", reloading):
            self.wrapped(Path(manager.__file__), tick)
        self.assertEqual(states()["ca"]["phase"], "verify-single")
        self.assertEqual((self.base/"ca.pem").read_bytes(), b"new")
        self.assertEqual(states()["storage"]["caPhase"], "overlap")
        now += 15
        self.wrapped(Path(manager.__file__), tick)
        with patch("tools.cert_autorenew.identity.validate", return_value="leaf"), \
                patch("tools.cert_autorenew.runtime.ready", return_value="leaf"):
            lab.rotate_authority(self.root)
        self.stop.assert_called_once_with("systemctl", "stop", "ouf-certificati.timer")
        self.assertEqual(states()["storage"]["caPhase"], "finished")

    def test_storage_receipt_and_scheduled_retry(self):
        state = self.store/"state"
        state.mkdir()
        receipt = state/"status.json"
        now = 10000
        tx = dict(role="storage", phase=manager.DUE, attempt="a"*64, force=False, days=90, advance=30)
        owner = adapters.Delegate(self.state, "storage", self.rows["storage"], self.inventory, tx)
        code = "STORAGE_VERIFY_SINGLE_UDP_PROCESS"
        def service(*args, **kwargs):
            self.assertEqual(args, ("systemctl", "start", "ouf-certificati-storage.service"))
            stamp = datetime.fromtimestamp(now, timezone.utc).isoformat()
            if now == 10000:
                adapters.save(receipt, dict(status="ERRORE", attempt=tx["attempt"], completedAt=stamp, reason=code))
                raise subprocess.CalledProcessError(2, ["private command"], stderr=b"private message")
            adapters.save(receipt, dict(status="RINNOVATO", attempt=tx["attempt"], completedAt=stamp, caPhase="finished"))
        output = io.StringIO()
        with patch.object(adapters, "run", side_effect=service) as start, \
                patch.object(manager.time, "time", side_effect=lambda: now), contextlib.redirect_stdout(output):
            def tick(sample):
                manager.transition(tx, owner, lambda: None, sample, settings.DEFAULTS["retryMinutes"])
            tick(now-56)  # The site sweep started before the delegated service failed.
            self.assertEqual((tx["resume"], tx["retry"], tx["reason"]), ("switch", now+900, code))
            self.assertEqual(lab.authority_progress("storage-ca", tx)["reason"], code)
            for now in range(10005, 10900, 5):
                tick(now)
                with self.assertRaises(TimeoutError):
                    lab.authority_wait(self.root, tx, "ritiro", manager.deferred(tx, now))
            start.assert_called_once()
            now = 10900
            tick(now)
            self.assertEqual((start.call_count, tx["phase"], tx["caPhase"]), (2, manager.DONE, "finished"))
        self.assertNotIn("private", output.getvalue())

    def test_failed_service_cannot_relay_another_receipt_or_command(self):
        (self.store/"state").mkdir()
        for attempt, reason, timestamp in (("other", "TLS_LISTENER", 100), ("same", "TLS_LISTENER", 99),
                                           ("same", "private command", 100), ("same", ["SECRET"], 100)):
            tx = dict(role="storage", phase=manager.ISSUED, started=100, attempt="same", force=False, days=90, advance=30)
            owner = adapters.Delegate(self.state, "storage", self.rows["storage"], self.inventory, tx)
            stamp = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
            adapters.save(owner.path, dict(attempt=attempt, reason=reason, status="ERRORE", completedAt=stamp))
            with patch.object(adapters, "run", side_effect=subprocess.CalledProcessError(1, ["private"])), \
                    patch.object(manager.time, "time", return_value=100):
                manager.transition(tx, owner, lambda: None, 100, [15,30])
            self.assertEqual(tx["reason"], "STORAGE_SERVICE_RECEIPT")

    def test_filtered_diagnostics_and_stagnation(self):
        ca = dict(phase="in regola")
        storage = dict(phase="concluso", result="OK", reason="SECRET /private/"+"a"*64)
        journal = dict(settings=self.pristine, download="ok", items=dict(ca=ca, storage=storage))
        def poll():
            adapters.save(self.path, journal)
            lab.rotate_authority(self.root)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(TimeoutError):
            poll()
        pattern = (lab.HERE/"prova_step.sh").read_text().split("grep --line-buffered -E '")[1].split("'")[0]
        log = "\n".join(line for line in output.getvalue().splitlines() if re.fullmatch(pattern, line))
        for value in ("ca", "in regola", "storage-ca", "concluso", "caPhase", "assente", "OK", "Onboarding"):
            self.assertIn(value, log)
        for value in ("SECRET", "private", "a"*64):
            self.assertNotIn(value, output.getvalue())
        with contextlib.redirect_stdout(output):
            for attempt in range(lab.TLS_STALL-2):
                journal.update(last=attempt)
                storage.update(attempt=str(attempt), failures=attempt, retry=attempt+3)
                with self.assertRaises(TimeoutError):
                    poll()
            with self.assertRaisesRegex(ValueError, "TLS.*fermo"):
                poll()
        self.assertIn("Motivo TLS fermo", output.getvalue())
        self.assertFalse((self.root/"overlap-observed.json").exists())

    def test_partial_progress_resets_stall_before_next_poll(self):
        ca = dict(phase="trust", passed=[])
        adapters.save(self.path, dict(items=dict(ca=ca)))
        with patch.object(lab, "TLS_STALL", 2), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(TimeoutError):
                lab.rotate_authority(self.root)
            for role in ("root", "mcp"):
                ca["passed"].append(role)
                adapters.save(self.path, dict(items=dict(ca=ca), settings=lab.load(self.base/"certificate-settings.json")))
                with self.assertRaises(TimeoutError):
                    lab.rotate_authority(self.root)
            with self.assertRaisesRegex(ValueError, "doppia fiducia"):
                lab.rotate_authority(self.root)

    def test_blocked_still_shows_all_rows(self):
        ca = dict(phase="verify-dual", blocked=True, waiting={
            "mcp":dict(reason="mcp.mcp.PIN", blocked=True),
            "m8":dict(reason="Attesa sincronizzazione orologio")})
        adapters.save(self.path, dict(items=dict(ca=ca, storage=dict(phase="in attesa", reason="MissingAck"))))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(ValueError):
            lab.rotate_authority(self.root)
        for value in ("verify-dual", "mcp.mcp.PIN", "Attesa sincronizzazione orologio", "storage-ca", "in attesa", "MissingAck"):
            self.assertIn(value, out.getvalue())
