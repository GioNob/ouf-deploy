"""Gateway renewal with one explicit scope: authority, host reading and the real systemd lifecycle."""
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import runpy
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools" / directory) for directory in
                ("", "privileged_executor", "semantic_application_cutover", "semantic_provider_r3")]
import gateway_policy_token as subject
import mandate
import store

SHARED_PROGRAM = (ROOT / "tests/fixtures/refresh_policy_token.source").read_bytes()
COMMIT = "a" * 40


def request(action="install", phase="plan", run="123", stamp=None):
    req = dict(operation="gateway-policy-token", action=action, phase=phase, run=run, attempt="1", commit=COMMIT)
    return dict(req, digest=stamp or mandate.intent(req))


class Authority(unittest.TestCase):
    policy = dict(commit=COMMIT, repositoryId=10, branch="default", runner="fixture", gateway={},
                  environment="protected", environmentId=20, reviewerIds=[30])

    def api(self, req, approvals=()):
        run = "/actions/runs/" + req["run"]
        return {
            run: dict(id=int(req["run"]), run_attempt=1, event="workflow_dispatch", status="in_progress",
                      path=".github/workflows/gateway-policy-token.yml", head_sha=COMMIT, head_branch="default",
                      repository={"id": 10}, head_repository={"id": 10}),
            run + "/attempts/1/jobs?per_page=100": {"jobs": [
                dict(status="in_progress", runner_name="fixture", name=f"{req['phase']} {req['digest']}")]},
            "/branches/default": {"protected": True, "commit": {"sha": COMMIT}},
            "": {"default_branch": "default"},
            "/environments/protected": dict(id=20, name="protected", protection_rules=[
                dict(type="required_reviewers", reviewers=[dict(type="User", reviewer={"id": 30})])]),
            run + "/approvals": [dict(state="approved", user={"id": who, "type": "User"},
                                      environments=[{"id": 20, "name": "protected"}]) for who in approvals],
        }.__getitem__

    def test_only_the_approved_plan_changes_the_host(self):
        dispatch = runpy.run_path(str(ROOT / "scripts/ouf-a2-executor"))["dispatch"]
        host = {"files": {}, "missing": ["/one"], "pending": False, "kept": {}, "others": []}
        with TemporaryDirectory() as work, patch.object(store, "sync_dir"), \
                patch.object(store, "read", lambda path: json.loads(path.read_bytes())), \
                patch.object(subject, "observe_install", side_effect=lambda: host), \
                patch.object(subject, "install", return_value=None) as install:
            state, plan = Path(work), request()
            stamp = dispatch(plan, self.policy, state, self.api(plan))["digest"]
            apply = request(phase="apply", stamp=stamp)
            for req, approvals, code in ((apply, (), "EXACT_HUMAN_REVIEW_REQUIRED"),
                                         (apply, (31,), "EXACT_HUMAN_REVIEW_REQUIRED"),
                                         (dict(apply, digest="b" * 64), (30,), "APPROVED_PLAN_DRIFT"),
                                         (dict(apply, action="other"), (30,), "GATEWAY_TOKEN_REQUEST_SCOPE")):
                with self.subTest(code=code), self.assertRaisesRegex(mandate.Held, code):
                    dispatch(req, self.policy, state, self.api(req, approvals))
            install.assert_not_called()
            self.assertEqual(dispatch(apply, self.policy, state, self.api(apply, (30,)))["status"], "INSTALLED")
            install.assert_called_once_with(host)
            # A host changed after the review is not the approved one.
            plan = request(run="124")
            stamp = dispatch(plan, self.policy, state, self.api(plan))["digest"]
            host = dict(host, kept={"/new": {"sha256": "0", "directives": []}})
            apply = request(phase="apply", run="124", stamp=stamp)
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_TOKEN_PLAN_DRIFT"):
                dispatch(apply, self.policy, state, self.api(apply, (30,)))
            install.assert_called_once()

    def test_request_fields_are_closed(self):
        for change in ({"action": None}, {"phase": "migrate"}, {"extra": "1"}):
            with self.subTest(change=change), self.assertRaisesRegex(mandate.Held, "GATEWAY_TOKEN_REQUEST_SCOPE"):
                mandate.validate(dict(request(), **change), self.policy)
        missing = request()
        del missing["action"]
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_TOKEN_REQUEST_SCOPE"):
            mandate.validate(missing, self.policy)


class HostReading(unittest.TestCase):
    def test_drop_ins_are_kept_or_stop_the_plan(self):
        with TemporaryDirectory() as work:
            path = Path(work) / "zz.conf"
            facts = {"DropInPaths": str(path)}
            path.write_text("# note\n[Service]\nRestart=no\nTimeoutStopSec=120s\n")
            self.assertEqual(subject.drop_ins("unit", facts)[str(path)]["directives"], ["Restart", "TimeoutStopSec"])
            for text in ("[Service]\nExecStart=\nExecStart=/bin/true\n", "[Service]\nUser=other\n",
                         "[Service]\nRestart=no \\\n  odd\n"):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaisesRegex(mandate.Held, "DROP_IN_NOT_UNDERSTOOD"):
                    subject.drop_ins("unit", facts)


@unittest.skipUnless(os.environ.get("OUF_GATEWAY_TOKEN_NATIVE") == "1", "disposable root host with systemd")
class Lifecycle(unittest.TestCase):
    """Real units, timers and programs. Only the IAM is simulated, over HTTPS."""
    DEFAULTS = "email authorization.bundle.read profile"
    KEPT = "[Service]\nRestart=no\nSendSIGKILL=no\nRuntimeDirectoryPreserve=yes\nTimeoutStopSec=120s\n"

    @classmethod
    def setUpClass(cls):
        assert os.geteuid() == 0 and not subject.CONFIGS.exists() and not subject.OLD.exists(), "disposable host only"
        cls.mode, cls.seen, cls.serial, case = "defaults", [], 0, cls

        class IAM(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                asked = form.get("scope", [None])[0]
                case.seen.append((form["client_id"][0], asked))
                # Keycloak adds the defaults to the request. Once they are moved, only the request counts.
                scope = " ".join(sorted({*(asked or "").split(), *(case.DEFAULTS.split() if case.mode != "moved" else ())}))
                case.serial += 1
                part = base64.urlsafe_b64encode(json.dumps(dict(iss="https://localhost", sub="s-" + form["client_id"][0],
                    azp=form["client_id"][0], scope=scope, jti=case.serial)).encode()).decode().rstrip("=")
                ok = case.mode != "refuse"
                body = json.dumps({"access_token": f"h.{part}.s", "token_type": "Bearer", "expires_in": 300}
                                  if ok else {"error": "invalid_scope"}).encode()
                self.send_response(200 if ok else 400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        work = cls.enterClassContext(TemporaryDirectory())
        key, cert = Path(work) / "key.pem", Path("/usr/local/share/ca-certificates/ouf-gateway-token-test.crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)
        subprocess.run(["update-ca-certificates"], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)

        def serve():
            cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), IAM)
            cls.server.socket = tls.wrap_socket(cls.server.socket, server_side=True)
            threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.serve = staticmethod(serve)
        serve()
        cls.addClassCleanup(lambda: cls.server.shutdown())

        secret = Path("/etc/ouf/test-secrets/mcp")
        secret.parent.mkdir(parents=True)
        secret.touch(0o600)
        secret.write_text("not-a-real-secret\n")
        subject.CONFIGS.mkdir(parents=True)
        subject.NEW.parent.mkdir(parents=True, exist_ok=True)
        subject.NEW.write_bytes(SHARED_PROGRAM)
        # The retained program is not in a repository: this stands for it, without any scope.
        old = SHARED_PROGRAM.decode().replace('os.environ.get(name, "").strip()', 'FIXED.get(name, "")').replace(
            "class NoRedirect", "SECRETS = Path('/etc/ouf/test-secrets')\nSECRET = SECRETS / 'mcp'\nFIXED = " + repr({
                "OUF_POLICY_TOKEN_CLIENT_ID": "ouf-test-mcp", "OUF_POLICY_TOKEN_SECRET_FILE": "@",
                "OUF_POLICY_TOKEN_ENDPOINT": "https://localhost:18443/token",
                "OUF_POLICY_TOKEN_RUNTIME_DIR": "/run/ouf-gateway-auth",
                "OUF_POLICY_TOKEN_RUNTIME_GID": "10001"}).replace("'@'", "str(SECRET)") + "\n\nclass NoRedirect", 1)
        subject.OLD.write_text(old)
        cls.enterClassContext(patch.dict(subject.PROGRAMS, {
            subject.OLD: hashlib.sha256(old.encode()).hexdigest()}))
        (subject.CONFIGS / "udp.conf").write_text("".join(f"OUF_POLICY_TOKEN_{k}={v}\n" for k, v in dict(
            CLIENT_ID="ouf-test-udp", SECRET_FILE=secret, ENDPOINT="https://localhost:18443/token",
            RUNTIME_DIR="/run/ouf-udp-auth", RUNTIME_GID=10002, REQUIRED_SCOPE=subject.SCOPE).items()))
        service = ("[Service]\nType=oneshot\nUser=root\nTimeoutStartSec=25\nUMask=0077\nRuntimeDirectory=ouf-{0}-auth\n"
                   "RuntimeDirectoryMode=0750\nRuntimeDirectoryPreserve=yes\nNoNewPrivileges=true\nPrivateTmp=true\n"
                   "ProtectHome=true\nProtectSystem=strict\nReadWritePaths=/run/ouf-{0}-auth\n{1}")
        timer = "[Timer]\nOnBootSec=1s\nOnUnitActiveSec=3s\nAccuracySec=100ms\n[Install]\nWantedBy=timers.target\n"
        for name, text in {
                subject.UNIT + ".service": service.format("gateway", f"ExecStart=/usr/bin/python3 {subject.OLD}\n"),
                subject.SHARED + ".service": service.format("%i", "EnvironmentFile=/etc/ouf/policy-token/%i.conf\n"
                                                            f"ExecStart=/usr/bin/python3 {subject.NEW}\n"),
                subject.UNIT + ".timer": timer, subject.SHARED + ".timer": timer}.items():
            (subject.UNITS / name).write_text(text)
        kept = subject.UNITS / (subject.UNIT + ".service.d") / "zzzz-kept.conf"
        kept.parent.mkdir(mode=0o700)
        kept.write_text(cls.KEPT)
        subject.systemctl("daemon-reload")
        subject.systemctl("enable", "--now", subject.UNIT + ".timer", subject.SHARED + "udp.timer")
        cls.enterClassContext(patch.object(store, "read", lambda path: json.loads(path.read_bytes())))

    def token(self, name="gateway"):
        path = Path(f"/run/ouf-{name}-auth/token")
        info = path.stat()
        return path.read_text(), (info.st_uid, info.st_gid, info.st_mode & 0o777)

    def until(self, check, seconds=15):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                if check():
                    return
            except OSError:
                pass
            time.sleep(0.1)
        self.fail("the timer did not recover by itself")

    def renewed(self, name="gateway"):
        before = self.token(name)[0]
        self.until(lambda: self.token(name)[0] != before)

    def refused(self, name, expected):
        """Both timers keep failing for a while. The previous token is sampled between and during starts."""
        before, samples = self.token(name)[0], set()
        calls = len(self.seen)
        self.until(lambda: samples.add(self.token(name)[1]) or len(self.seen) >= calls + 4)
        self.assertEqual(self.token(name)[0], before)
        self.assertEqual(samples, expected)

    def execute(self, action, run, between=lambda: None):
        with TemporaryDirectory() as work:
            root = Path(work)
            (root / run).mkdir()
            plan = subject.execute({}, root, request(action, run=run), "review")
            between()
            return plan, subject.execute({}, root, request(action, "apply", run, plan["digest"]), "review")

    @staticmethod
    def files():
        return {str(path): (path.read_bytes(), path.stat().st_mode) for base in (subject.UNITS, subject.CONFIGS)
                for path in base.rglob("*") if path.is_file() and not path.is_symlink() and "ouf-" in str(path)}

    def test_lifecycle(self):
        self.until(lambda: self.token() and self.token("udp"))
        good = {"gateway": (0, 10001, 0o440), "udp": (0, 10002, 0o440)}
        original = self.files()

        with self.subTest("as released, one refusal makes a valid token unreadable"):
            type(self).mode = "refuse"
            time.sleep(4)
            self.assertEqual(self.token("udp")[1], (0, 0, 0o440))
            with self.assertRaisesRegex(mandate.Held, "IAM_REFUSED_OR_UNAVAILABLE"):
                self.execute("install", "1")
            self.assertEqual(self.files(), original)
            type(self).mode = "defaults"
            self.renewed()

        with self.subTest("a first renewal that fails while the previous one works returns by itself"):
            with self.failing_once(), self.assertRaisesRegex(mandate.Held, "INSTALL_FAILED_AND_RETURNED"):
                self.execute("install", "2")
            self.assertEqual(self.files(), original)
            self.renewed()

        with self.subTest("IAM stops between review and first renewal: nothing to do by hand"):
            real = subject.trial

            def stop(values):
                try:
                    return real(values)
                finally:
                    self.trials += 1
                    if self.trials == 2:
                        type(self).mode = "refuse"
            self.trials = 0
            with patch.object(subject, "trial", stop), self.assertRaisesRegex(mandate.Held, "RENEWAL_PENDING"):
                self.execute("install", "3")
            time.sleep(4)
            self.assertEqual((self.token()[1], self.token("udp")[1]), (good["gateway"], good["udp"]))
            type(self).mode = "defaults"
            self.renewed()
            self.renewed("udp")
            self.clean()
            self.assertEqual(self.files(), original)

        with self.subTest("installation asks for one scope, names what changes and keeps the rules of others"):
            plan, result = self.execute("install", "4")
            self.assertEqual((plan["status"], result["status"]), ("INSTALL", "INSTALLED"))
            self.assertEqual(set(plan["files"]), {str(path) for path in (*subject.DROP_INS, subject.CONFIG)})
            self.assertEqual(plan["services"], [subject.UNIT, subject.SHARED + "udp"])
            self.assertIn("SendSIGKILL", plan["keptDirectives"])
            self.assertEqual(original, {k: v for k, v in self.files().items() if k in original})
            self.renewed()
            calls = len(self.seen)
            self.renewed()
            self.assertLessEqual(set(self.seen[calls:]), {("ouf-test-mcp", subject.SCOPE), ("ouf-test-udp", subject.SCOPE)})
            self.assertEqual(self.execute_plan("5")["status"], "UNCHANGED")

        with self.subTest("the shared program writes only in the directory of its instance"):
            probe = subject.CONFIGS / "probe.conf"
            probe.write_text((subject.CONFIGS / "udp.conf").read_text().replace("ouf-udp-auth", "ouf-elsewhere"))
            self.assertNotEqual(self.systemctl("start", subject.SHARED + "probe.service"), 0)
            self.assertFalse(Path("/run/ouf-elsewhere").exists())
            probe.unlink()

        with self.subTest("once the defaults are moved the token has that scope only"):
            type(self).mode = "moved"
            self.renewed()
            self.renewed()
            self.assertEqual(subject.claims(subject.RUNTIME / "token")["scope"], subject.SCOPE)

        for name in ("gateway", "udp"):
            with self.subTest("IAM refuses, then accepts", service=name):
                type(self).mode = "refuse"
                time.sleep(1)
                self.refused(name, {good[name]})
                type(self).mode = "moved"
                self.renewed(name)

            with self.subTest("IAM is off, then on", service=name):
                self.server.shutdown()
                self.server.server_close()
                before = self.token(name)
                time.sleep(7)
                self.assertEqual(self.token(name), before)
                self.serve()
                self.renewed(name)

            with self.subTest("restart: empty /run and a program killed while writing", service=name):
                directory = Path(f"/run/ouf-{name}-auth")

                def owner():
                    info = directory.stat()
                    return info.st_uid, info.st_gid, info.st_mode & 0o777
                expected = (0, good[name][1], 0o750)
                self.assertEqual(owner(), expected)
                type(self).mode = "refuse"
                time.sleep(1)
                subprocess.run(["rm", "-rf", str(directory)], check=True)
                # The directory is ready for its reader even before the IAM answers.
                self.until(lambda: owner() == expected)
                self.assertFalse((directory / "token").exists())
                type(self).mode = "moved"
                self.until(lambda: self.token(name)[1] == good[name])
                (directory / ".token-interrupted").write_text("h.par")
                self.renewed(name)
                self.assertEqual((self.token(name)[1], owner()), (good[name], expected))

        shared, gateway = subject.DROP_INS
        with self.subTest("a failed resumption never goes back to a renewal without the scope"):
            gateway.unlink()
            self.systemctl("daemon-reload")
            with self.failing_once(), self.assertRaisesRegex(mandate.Held, "RENEWAL_PENDING"):
                self.execute("install", "6")
            self.assertTrue(gateway.exists() and shared.exists() and subject.CONFIG.exists())
            self.renewed()
            self.assertEqual(subject.claims(subject.RUNTIME / "token")["scope"], subject.SCOPE)

        with self.subTest("the return is refused when the previous renewal would lose the scope"):
            before = self.files()
            with self.assertRaisesRegex(mandate.Held, "RETURN_WOULD_LOSE_SCOPE"):
                self.execute("return", "7")
            type(self).mode = "refuse"
            with self.assertRaisesRegex(mandate.Held, "IAM_REFUSED_OR_UNAVAILABLE"):
                self.execute("return", "8")
            self.assertEqual(self.files(), before)
            type(self).mode = "defaults"

        with self.subTest("a failed resumption keeps what already worked"):
            shared.unlink()
            self.systemctl("daemon-reload")
            with self.failing_once(), self.assertRaisesRegex(mandate.Held, "RENEWAL_PENDING"):
                self.execute("install", "9")
            self.assertTrue(gateway.exists() and subject.CONFIG.exists())
            self.assertEqual(self.execute("install", "10")[1]["status"], "INSTALLED")

        with self.subTest("the return gives the Gateway back and leaves the shared correction"):
            plan, result = self.execute("return", "11")
            self.assertEqual((plan["status"], result["status"], result["renewed"]), ("RETURN", "RETURNED", True))
            self.assertEqual((set(plan["files"]), plan["services"]), ({str(gateway), str(subject.CONFIG)}, [subject.UNIT]))
            self.assertEqual({k: v for k, v in self.files().items() if k != str(shared)}, original)
            calls = len(self.seen)
            self.renewed()
            self.assertIn(("ouf-test-mcp", None), self.seen[calls:])

        with self.subTest("files removed without a reload are work to do, not a dead end"):
            for action in ("return", "install"):
                self.execute("install", "12" + action)
                gateway.unlink()
                subject.CONFIG.unlink()
                self.assertNotEqual(self.systemctl("start", subject.UNIT + ".service"), 0)
                self.assertNotEqual(self.execute(action, "13" + action)[1]["status"], "UNCHANGED")
                self.both_renew()

        type(self).mode = "defaults"
        for action in ("install", "return"):
            finished = None
            for stop in range(30):
                with self.subTest("interrupted before an effect", action=action, effect=stop):
                    self.clean()
                    if action == "return":
                        self.execute("install", "14")
                    if not self.interrupted(action, stop):
                        finished = stop
                        break
                    self.both_renew()
                    self.systemctl("daemon-reload")  # what a restart of the host reads
                    self.both_renew()
                    self.execute(action, "15")
                    self.assertEqual(self.execute(action, "16")[0]["status"], "UNCHANGED")
                    self.assertEqual((gateway.exists(), subject.CONFIG.exists()), (action == "install",) * 2)
                    self.both_renew()
            self.assertGreater(finished or 0, 4)

    @staticmethod
    def systemctl(*args):
        return subprocess.run(["systemctl", *args], capture_output=True).returncode

    def clean(self):
        for path in (*subject.DROP_INS, subject.CONFIG):
            path.unlink(missing_ok=True)
            if path != subject.CONFIG and path.parent.exists() and not any(path.parent.iterdir()):
                path.parent.rmdir()
        self.systemctl("daemon-reload")
        self.both_renew()

    def both_renew(self):
        for name, unit in (("gateway", subject.UNIT), ("udp", subject.SHARED + "udp")):
            self.systemctl("reset-failed", unit + ".service")
            self.assertEqual(self.systemctl("start", unit + ".service"), 0, unit)
            self.assertEqual(self.systemctl("is-active", unit + ".timer"), 0, unit)
            self.assertIn(subject.SCOPE, subject.claims(Path(f"/run/ouf-{name}-auth/token"))["scope"].split())

    @staticmethod
    def failing_once():
        """One momentary error of the first renewal, with the IAM answering again right after."""
        real, calls = subject.renew, []

        def renew(name):
            calls.append(name)
            if len(calls) == 1:
                raise mandate.Held("MOMENTARY")
            real(name)
        return patch.object(subject, "renew", renew)

    def interrupted(self, action, stop):
        """Lose the process before effect number `stop` of the apply. False when the apply has fewer effects."""
        armed, count, ours = [], [0], {*subject.DROP_INS, subject.CONFIG}

        def guard(real, effect=lambda *args: True):
            def call(*args, **kwargs):
                if armed and effect(*args):
                    if count[0] == stop:
                        raise KeyboardInterrupt
                    count[0] += 1
                return real(*args, **kwargs)
            return call
        with patch.object(subject, "save_bytes", guard(subject.save_bytes)), \
                patch.object(subject, "systemctl", guard(subject.systemctl, lambda verb, *_: verb in ("daemon-reload", "start"))), \
                patch.object(Path, "unlink", guard(Path.unlink, lambda path, *_: path in ours)):
            try:
                self.execute(action, "17", lambda: armed.append(True))
                return False
            except KeyboardInterrupt:
                return True

    def execute_plan(self, run):
        with TemporaryDirectory() as work:
            (Path(work) / run).mkdir()
            return subject.execute({}, Path(work), request(run=run), "review")


if __name__ == "__main__":
    unittest.main()
