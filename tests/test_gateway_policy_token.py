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
        host = {"files": {}, "missing": ["/one"], "kept": {}, "others": []}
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

        with self.subTest("a refusal between review and first renewal returns by itself"):
            def refuse():
                type(self).mode = "refuse"
            with patch.object(subject, "trial", side_effect=lambda _: subject.claims(subject.RUNTIME / "token")), \
                    self.assertRaisesRegex(mandate.Held, "INSTALL_FAILED_AND_RETURNED"):
                self.execute("install", "2", refuse)
            self.assertEqual(self.files(), original)
            type(self).mode = "defaults"
            self.renewed()

        with self.subTest("installation asks for one scope and keeps the rules of others"):
            plan, result = self.execute("install", "3")
            self.assertEqual((plan["status"], result["status"], result["files"]), ("INSTALL", "INSTALLED", 3))
            self.assertIn("SendSIGKILL", plan["keptDirectives"])
            self.assertEqual(original, {k: v for k, v in self.files().items() if k in original})
            self.renewed()
            calls = len(self.seen)
            self.renewed()
            self.assertLessEqual(set(self.seen[calls:]), {("ouf-test-mcp", subject.SCOPE), ("ouf-test-udp", subject.SCOPE)})
            self.assertEqual(self.execute_plan("4")["status"], "UNCHANGED")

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
                subprocess.run(["rm", "-rf", f"/run/ouf-{name}-auth"], check=True)
                self.until(lambda: self.token(name)[1] == good[name])
                (Path(f"/run/ouf-{name}-auth") / ".token-interrupted").write_text("h.par")
                self.renewed(name)
                self.assertEqual(self.token(name)[1], good[name])

        with self.subTest("an installation interrupted halfway is completed by the next run"):
            list(subject.DROP_INS)[1].unlink()
            subject.systemctl("daemon-reload")
            plan, result = self.execute("install", "5")
            self.assertEqual((plan["files"], result["status"]), (1, "INSTALLED"))

        with self.subTest("the return is identical, even with the IAM off"):
            type(self).mode = "refuse"
            plan, result = self.execute("return", "6")
            self.assertEqual((plan["status"], result["status"], result["renewed"]), ("RETURN", "RETURNED", False))
            self.assertEqual(self.files(), original)
            type(self).mode = "defaults"
            calls = len(self.seen)
            self.renewed()
            self.assertIn(("ouf-test-mcp", None), self.seen[calls:])

    def execute_plan(self, run):
        with TemporaryDirectory() as work:
            (Path(work) / run).mkdir()
            return subject.execute({}, Path(work), request(run=run), "review")


if __name__ == "__main__":
    unittest.main()
