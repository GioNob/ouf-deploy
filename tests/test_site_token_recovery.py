"""Synthetic clocks, local files, no IAM, network or service manager."""
from contextlib import redirect_stdout
from email.utils import formatdate
from io import BytesIO, StringIO
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from tools.site_profile import renewal, renewal_state as state, foundation


class Recovery(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.profile = dict(credential=str(self.base/"clients/test"), directory=str(self.base/"out"),
                            generation="demo")
        self.path = state.record(self.profile, "policy")
        self.now = [1800000000, 100, "first"]
        self.enterContext(patch.object(state, "clock", side_effect=lambda: tuple(self.now)))
        self.enterContext(patch.object(state.random, "uniform", return_value=1))
        self.call = Mock(side_effect=state.Retry("IAM"))

    def step(self, version="first"):
        return state.transition(self.path, version, self.call, lambda row: True)

    def row(self):
        return json.loads(self.path.read_bytes())

    def advance(self, seconds):
        self.now[0] += seconds
        self.now[1] += seconds

    def recover(self):
        self.call.side_effect = None
        self.call.return_value = (self.now[0], self.now[0]+900, 45, [])
        self.assertTrue(self.step())
        self.assertEqual(self.row()["state"], state.CURRENT)
        self.assertTrue(state.describe(self.profile, "policy")[0])

    def test_six_hours_restart_then_resume(self):
        start = self.now[0]
        pauses = []
        while self.now[0]-start < 21600:
            self.assertFalse(self.step())
            row = self.row()
            pauses.append(row["delay"])
            self.assertEqual(row["since"], start)
            if self.now[0]-start >= 10800 and self.now[2] == "first":
                self.advance(10)
                self.now[1:] = [1, "second"]
                calls = self.call.call_count
                self.assertFalse(self.step())
                self.assertEqual(self.call.call_count, calls)
                self.assertEqual(self.row()["next"], row["next"])
            self.advance(row["next"]-self.now[0])
        self.assertEqual(pauses[:5], list(state.DELAYS))
        self.recover()

    def test_no_attempt_or_day_ceiling(self):
        self.step()
        row = self.row()
        state.save(self.path, dict(row, failures=128, since=self.now[0]-90000))
        self.advance(6)
        self.step()
        self.assertEqual(self.row()["failures"], 129)
        self.advance(300)
        self.recover()

    def test_spaced_refusal_single_updated_warning_and_input_change(self):
        self.call.side_effect = state.Retry("DENIED", refused=True)
        self.step()
        initial = self.row()
        for delta in (5, 200, 90):
            self.advance(delta)
            self.step()
        self.assertEqual(self.call.call_count, 1)
        self.advance(5)
        self.step()
        self.assertEqual(self.call.call_count, 2)
        self.assertEqual(self.row()["since"], initial["since"])
        self.assertIn("rifiutato", state.describe(self.profile, "policy")[1])
        self.call.side_effect = None
        self.call.return_value = (self.now[0], self.now[0]+900, 45, [])
        self.assertTrue(self.step("replaced"))
        self.assertEqual(len(list(self.path.parent.glob("*.json"))), 1)
        self.assertNotIn("rifiutato", state.describe(self.profile, "policy")[1])

    def test_retry_after_and_clock_jumps(self):
        self.call.side_effect = state.Retry("RATE", after=2400)
        self.step()
        self.now[0] += 9000
        self.assertFalse(self.step("changed"))
        self.now[0] -= 20000
        self.now[1:] = [0, "another"]
        self.assertFalse(self.step())
        self.advance(2399)
        self.step()
        self.assertEqual(self.call.call_count, 1)
        self.advance(1)
        self.recover()

    def test_http_status_and_malformed_date(self):
        for value, seconds in [("600", 600), ("bad", 0), ("9"*100, 0), (None, 0),
                               (formatdate(self.now[0]+1800, usegmt=True), 1800)]:
            response = BytesIO()
            response.code, response.headers = 429, {"Retry-After": value}
            with patch.object(renewal.time, "time", return_value=self.now[0]), \
                    self.assertRaises(renewal.Temporary) as raised:
                renewal.GrantErrors().https_response(None, response)
            self.assertEqual(raised.exception.retry_after, seconds)
        for status, body, error in [(503, b"", renewal.Temporary), (401, b"", renewal.Permanent),
                                    (400, b'{"error":"temporarily_unavailable"}', renewal.Temporary)]:
            response = BytesIO(body)
            response.code, response.headers = status, {}
            with self.assertRaises(error):
                renewal.GrantErrors().https_response(None, response)

    def test_a_refusal_is_probed_again_before_the_token_expires(self):
        # 02/01/2027: one wrong local check stopped a role for 48 minutes, token 900 s.
        for life in (900, 300):
            with self.subTest(life=life):
                self.path.unlink(missing_ok=True)
                self.call.side_effect = None
                self.call.return_value = (self.now[0], self.now[0]+life, 45, [])
                self.assertTrue(self.step())
                expires = self.now[0]+life
                self.advance(46)
                self.call.side_effect = state.Retry("CONFIG", refused=True)
                self.assertFalse(self.step())
                self.assertEqual(self.row()["state"], state.REFUSED)
                self.advance(self.row()["delay"])
                self.assertLess(self.now[0], expires-60)
                self.recover()

    def test_folders_are_checked_only_inside_the_turn(self):
        # The neighbour publishing a token changes the folder: outside the turn the
        # protected check reads it as tampering, and refuses the whole role.
        from tools.site_profile import renew
        self.profile.update(files={"policy": "read"}, gid=1, ca="ca")
        with patch.object(renew, "directory", side_effect=renewal.Permanent("INTEGRITY_UNPROVEN")) as check:
            with state.locked(state.record(self.profile, "@client")):
                self.assertEqual(renew.refresh(self.profile), 75)
                check.assert_not_called()
            self.assertFalse(self.path.exists())
            with patch.object(renewal, "metadata", return_value=None):
                self.assertEqual(renew.refresh(self.profile), 75)
            check.assert_called_once()
        self.assertEqual((self.row()["state"], self.row()["reason"]), (state.REFUSED, "CONFIG"))

    def test_waiting_renewals_are_named_without_values(self):
        self.call.side_effect = state.Retry("CONFIG", refused=True)
        self.step()
        job = self.base/"tokens-control.json"
        job.write_text(json.dumps(dict(self.profile, files={"policy": "private"})))
        with redirect_stdout(StringIO()) as output:
            foundation.waiting(job)
        self.assertEqual(output.getvalue(), "Motivo Rinnovo control policy REFUSED CONFIG 300\n")

    def test_concurrent_workers_and_interrupted_reply(self):
        entered, release = threading.Event(), threading.Event()

        def request(_):
            entered.set()
            release.wait(5)
            return self.now[0], self.now[0]+900, 45, []

        self.call.side_effect = request
        worker = threading.Thread(target=self.step)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            with self.assertRaises(OSError):
                self.step()
        finally:
            release.set()
            worker.join()
        self.assertTrue(self.step())
        self.assertEqual(self.call.call_count, 1)
        self.advance(50)
        self.call.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.step()
        self.assertEqual(self.row()["state"], state.REQUESTING)
        self.assertFalse(self.step())
        self.advance(30)
        self.recover()

    def test_installation_visits_remaining_roles(self):
        files = {"tokens-"+role+".json": "pin" for role in ("a", "b")}
        for name in files:
            (self.base/name).touch()
        with patch.object(foundation, "load", return_value=dict(access=dict(files=files))), \
                patch.object(foundation.renew, "main", side_effect=[75, 0]) as call, \
                redirect_stdout(StringIO()), self.assertRaises(TimeoutError):
            foundation.refresh(self.base)
        self.assertEqual(call.call_count, 2)

    def test_bad_profile_never_runs_and_recovers_on_exact_restore(self):
        import hashlib
        path = self.base/"tokens-control.json"
        pin = hashlib.sha256(b"{}").hexdigest()
        path.write_text("changed")
        with patch.object(foundation.renew, "refresh", return_value=0) as refresh:
            self.assertEqual(foundation.renew.main(path, pin), 75)
            refresh.assert_not_called()
            self.assertEqual(json.loads((self.path.parent/path.name).read_bytes())["state"], "REFUSED")
            path.write_bytes(b"{}")
            self.assertEqual(foundation.renew.main(path, pin), 0)
            refresh.assert_called_once()

    def status(self):
        import hashlib
        name = "tokens-control.json"
        data = json.dumps(dict(self.profile, files={"policy": {}})).encode()
        (self.base/name).write_bytes(data)
        batch = json.dumps(dict(access=dict(files={name: hashlib.sha256(data).hexdigest()}))).encode()
        (self.base/"d213.json").write_bytes(batch)
        with redirect_stdout(StringIO()) as output:
            code = state.status(self.base, hashlib.sha256(batch).hexdigest())
        return code, output.getvalue()

    def test_status_rereads_in_flight_without_taking_worker_lock(self):
        self.recover()
        done = self.row()
        pending = state.stamp(state.REQUESTING, "IN_FLIGHT", 30, self.now, exp=done["exp"])
        with state.locked(self.path):
            state.save(self.path, pending)
            with patch.object(state.time, "sleep", side_effect=lambda _: state.save(self.path, done)):
                code, detail = self.status()
            self.assertEqual(code, 0)
            self.assertIn("attesa", detail.lower())
            self.assertIn(state.CURRENT, detail)
            state.save(self.path, pending)
            with patch.object(state.time, "sleep") as pause:
                self.assertEqual(self.status()[0], 75)
                self.assertLessEqual(sum(c.args[0] for c in pause.call_args_list), 3)
            self.assertEqual(self.row(), pending)
            self.advance(31)
            self.assertEqual(self.status()[0], 1)

    def test_retry_with_valid_token_and_busy_manifest(self):
        self.recover()
        read = Path.read_bytes
        occupied = True
        def once(path):
            nonlocal occupied
            if occupied:
                occupied = False
                raise BlockingIOError
            return read(path)
        with patch.object(Path, "read_bytes", once), patch.object(state.time, "sleep") as pause:
            self.assertEqual(self.status()[0], 0)
            pause.assert_called_once()
        self.advance(46)
        self.call.side_effect = state.Retry("RATE", after=30)
        self.assertFalse(self.step())
        with patch.object(state.time, "sleep"):
            code, output = self.status()
            self.assertEqual(code, 75)
            self.assertIn("rallentare", output)
            self.advance(31)
            self.assertEqual(self.status()[0], 1)

    def test_read_contention_and_concurrent_fault(self):
        self.recover()
        describe = state.describe
        with patch.object(state, "describe", side_effect=[BlockingIOError(),describe(self.profile,"policy",with_state=True)]), \
                patch.object(state.time, "sleep") as pause:
            self.assertEqual(self.status()[0], 0)
            pause.assert_called_once()
        mixed = [("one",False,"occupato","BUSY"),("two",False,"rifiutato",state.REFUSED)]
        with patch.object(state,"summaries",return_value=mixed), patch.object(state.time,"sleep") as pause:
            code, output = self.status()
            self.assertEqual(code,1)
            self.assertIn("rifiutato",output)
            pause.assert_not_called()

    def test_status_refusal_and_expiry_are_failures(self):
        self.call.side_effect = state.Retry("DENIED", refused=True)
        self.step()
        with patch.object(state.time, "sleep") as pause:
            self.assertEqual(self.status()[0], 1)
            state.save(self.path, state.stamp(state.REQUESTING, "IN_FLIGHT", 30, self.now, exp=self.now[0]))
            self.assertEqual(self.status()[0], 1)
            pause.assert_not_called()

    def test_status_launcher_keeps_both_checks(self):
        from tools.site_profile import recovery
        meta = dict(python="/usr/bin/python3", receipts="/a", incidents="/b", checksum="/usr/bin/sha256sum",
                    profileSha256="a"*64, renewals=["/state/renewal_state.py", "/installed/live", "b"*64])
        command = recovery.launchers(meta)[recovery.COMMANDS/"ouf-stato"].decode()
        self.assertIn("renewal_state.py /installed/live "+"b"*64, command)
        self.assertIn("platform.pyz status", command)
        # Execute the generated shell with only the two readers replaced.
        import shutil
        import subprocess
        shell = shutil.which("sh")
        if not shell:
            self.skipTest("Richiede una shell POSIX")
        for renew in (0, 1, 75):
            for guard in (0, 1, 75):
                lines = []
                for line in command.splitlines():
                    if line.startswith(meta["checksum"]):
                        continue
                    if line.startswith(meta["python"]):
                        name,code = ("guard",guard) if "platform.pyz" in line else ("renew",renew)
                        line = f"(echo {name} && exit {code}) || " + line.split(" || ")[1]
                    lines.append(line)
                run = subprocess.run([shell,"-c","\n".join(lines)],text=True,capture_output=True)
                self.assertEqual(run.stdout.splitlines(),["renew","guard"])
                self.assertEqual(run.returncode, 1 if 1 in (renew,guard) else max(renew,guard))

    def test_keeper_unit_confined_to_onboarding(self):
        config = renewal.keeper_profile(dict(root="/root/store", spaces={"onboarding.config":{"name":"config"}}))
        for role in ("onboarding", "control"):
            args = ("/root", "/code", role, "tokens-"+role+".json", "a"*64, 45, "/root/"+role)
            service = foundation.renew.units(*args, config if role == "onboarding" else None)["ouf-"+role+".service"]
            self.assertIn("/root/renewals", service)
            self.assertEqual("/root/store/config" in service, role == "onboarding")
            self.assertIn("ProtectSystem=strict", service)

    def test_https_grant_keeps_retry_and_explicit_client_refusal(self):
        import ssl
        import sys
        import urllib.request
        from types import SimpleNamespace
        profile = dict(issuer="https://iam.test/realms/lab", client="test", credential="unused",
                       endpoint="https://iam.test/realms/lab/protocol/openid-connect/token", gid=42)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if sys.platform == "win32":
            self.enterContext(patch.dict(sys.modules, {"fcntl": SimpleNamespace()}))
        from tools.semantic_policy_token_owner import producer
        self.enterContext(patch.object(producer.CredentialFile, "read", return_value="fixture"))
        self.enterContext(patch("socket.create_connection", side_effect=AssertionError))
        for status, body, reason, refused in [(408, b"", "IAM", False), (425, b"", "IAM", False),
                                              (429, b"", "RATE", False), (503, b"", "IAM", False),
                                              (401, b'{"error":"invalid_client"}', "CLIENT", True),
                                              (400, b'{"error":"invalid_scope"}', "DENIED", True)]:
            response = BytesIO(body)
            response.code, response.headers = status, {"Retry-After": "7200"}
            with patch.object(urllib.request.HTTPSHandler, "https_open", return_value=response), \
                    self.assertRaises(state.Retry) as raised:
                renewal.grant(profile, "read", self.base/"policy", context)
            failure = raised.exception
            self.assertEqual((failure.reason, failure.refused, failure.after), (reason, refused, 7200))

    def test_initial_failure_arms_the_timers(self):
        from scripts.a5 import services
        from types import SimpleNamespace
        host = SimpleNamespace(root=self.base, draft=self.base/"out")
        timers = ["one.timer", "two.timer"]
        with patch.object(services.profile, "private_dir"), patch.object(services, "enabled") as enabled, \
                patch.object(foundation, "refresh", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            services.Host.activate_tokens(host, timers)
        self.assertEqual([call.args[0] for call in enabled.call_args_list], timers)
