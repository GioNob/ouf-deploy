"""The issuer key file follows the key of the current token, and survives every outage."""
import base64
import contextlib
import http.server
import io
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import issuer_public_key as subject

OPENSSL = shutil.which("openssl")


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@unittest.skipUnless(OPENSSL, "openssl makes the disposable keys")
class IssuerKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.pairs = {}
        for kid in ("one", "two"):
            private = cls.keys / kid
            cls.openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private))
            public = cls.openssl("pkey", "-in", str(private), "-pubout")
            modulus = cls.openssl("rsa", "-in", str(private), "-noout", "-modulus").decode().strip().partition("=")[2]
            cls.pairs[kid] = (private, public.replace(b"\r", b""), bytes.fromhex(modulus))

    @staticmethod
    def openssl(*args, data=None):
        return subprocess.run([OPENSSL, *args], input=data, check=True, capture_output=True).stdout

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now, self.requests, self.reply = 0, 0, self.jwks("one")
        self.token_file, self.key_file = self.root / "token", self.root / "key/issuer.pem"
        self.key_file.parent.mkdir()
        self.config = {"issuer": "https://iam.example/realms/x", "tokenFile": str(self.token_file),
                       "publicKeyFile": str(self.key_file)}
        self.keeper = subject.Keeper(self.config, clock=lambda: self.now)
        self.sign("one")
        test = self
        def fetch(url, context, seconds, limit):
            test.requests += 1
            test.assertEqual(url, "https://iam.example/realms/x/protocol/openid-connect/certs")
            if isinstance(test.reply, Exception):
                raise test.reply
            return test.reply if isinstance(test.reply, tuple) else (200, None, test.reply)
        self.enterContext(patch.object(subject, "fetch", fetch))

    def jwks(self, *kids, **changes):
        return json.dumps({"keys": [{"kid": "enc", "kty": "RSA", "use": "enc"}] + [
            {"kid": kid, "kty": "RSA", "use": "sig", "n": b64(self.pairs[kid][2]), "e": "AQAB", **changes}
            for kid in kids]}).encode()

    def sign(self, kid, *, key=None, alg="RS256"):
        signed = b64(json.dumps({"alg": alg, "kid": kid}).encode()) + "." + b64(b'{"sub":"service"}')
        signature = self.openssl("dgst", "-sha256", "-sign", str(self.pairs[key or kid][0]), data=signed.encode())
        self.token_file.write_text(signed + "." + b64(signature))

    def check(self, state, reason=None):
        status = self.keeper.step()
        self.assertEqual(status["state"], state, status)
        if reason:
            self.assertEqual(status["reason"], reason)

    def test_writes_the_same_pem_as_openssl_then_stays_silent(self):
        self.check("CURRENT")
        self.assertEqual(self.key_file.read_bytes(), self.pairs["one"][1])
        before = self.key_file.stat().st_mtime_ns
        for _ in range(3):
            self.check("CURRENT")
        self.assertEqual((self.requests, self.key_file.stat().st_mtime_ns), (1, before))
        self.assertEqual([p.name for p in self.key_file.parent.iterdir()], ["issuer.pem"])

    def test_rotation_follows_the_token_and_not_the_order_of_the_keys(self):
        self.check("CURRENT")
        self.reply = self.jwks("two", "one")
        self.check("CURRENT")
        self.assertEqual(self.key_file.read_bytes(), self.pairs["one"][1])
        self.sign("two")
        self.check("CURRENT")
        self.assertEqual(self.key_file.read_bytes(), self.pairs["two"][1])

    def test_a_removed_file_comes_back_without_requests(self):
        self.check("CURRENT")
        self.key_file.unlink()
        self.check("CURRENT")
        self.assertTrue(self.key_file.exists())
        self.assertEqual(self.requests, 1)

    def test_outages_keep_the_old_key_wait_and_recover_alone(self):
        self.check("CURRENT")
        self.sign("two")
        def http(code, pause=None):
            return code, pause, b""
        for reply, reason in ((ConnectionError(), "ISSUER_UNREACHABLE"), (http(503), "ISSUER_HTTP_503"),
                              (http(429, "120"), "ISSUER_HTTP_429"),
                              (http(503, "soon"), "ISSUER_HTTP_503"), (http(404), "ISSUER_HTTP_404"),
                              (b"<html>", "ISSUER_KEYS_UNREADABLE"), (b"[]", "ISSUER_KEYS_UNREADABLE"),
                              (self.jwks("one"), "TOKEN_KEY_NOT_PUBLISHED")):
            with self.subTest(reason=reason):
                self.reply = reply
                self.check("WAITING", reason)
                self.assertEqual(self.key_file.read_bytes(), self.pairs["one"][1])
                before = self.requests
                self.check("WAITING", reason)
                self.assertEqual(self.requests, before, "no request inside the delay")
                if reason == "ISSUER_HTTP_429":
                    self.assertGreaterEqual(self.keeper.next - self.now, 120)
                self.now = self.keeper.next
        self.reply = self.jwks("one", "two")
        self.check("CURRENT")
        self.assertEqual(self.key_file.read_bytes(), self.pairs["two"][1])
        self.assertEqual(self.keeper.delay, 5)

    def test_delay_grows_to_the_configured_maximum(self):
        self.reply, delays = ConnectionError(), []
        for _ in range(9):
            self.check("WAITING")
            delays.append(self.keeper.next - self.now)
            self.now = self.keeper.next
        self.assertEqual(delays, [5, 10, 20, 40, 80, 160, 300, 300, 300])

    def test_a_key_that_does_not_verify_the_token_is_never_written(self):
        self.sign("one", key="two")
        self.check("REFUSED", "KEY_DOES_NOT_VERIFY_TOKEN")
        self.assertFalse(self.key_file.exists())
        self.sign("one", alg="none")
        self.now = self.keeper.next
        self.check("REFUSED", "TOKEN_ALGORITHM_UNSUPPORTED")

    def test_missing_token_or_directory_waits(self):
        self.token_file.unlink()
        self.check("WAITING", "TOKEN_FILE_UNAVAILABLE")
        self.token_file.write_text("not a token")
        self.now = self.keeper.next
        self.check("WAITING", "TOKEN_UNREADABLE")
        self.sign("one")
        self.key_file.parent.rmdir()
        self.now = self.keeper.next
        self.check("WAITING", "KEY_FILE_UNAVAILABLE")
        self.key_file.parent.mkdir()
        self.now = self.keeper.next
        self.check("CURRENT")

    def test_configuration_is_closed_and_https_only(self):
        for change in ({"issuer": "http://iam.example/realms/x"}, {"issuer": "https://iam.example/"}, {"other": 1},
                       {"checkSeconds": 0}, {"fileMode": "777"}, {"certsPath": "certs"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                subject.configuration({**self.config, **change})

    def test_one_check_from_the_command_line(self):
        path = self.root / "c.json"
        path.write_text(json.dumps(self.config))
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(subject.main(["--configuration", str(path), "--once"]), 0)
            self.token_file.unlink()
            self.assertEqual(subject.main(["--configuration", str(path), "--once"]), 75)
        self.assertNotIn("iam.example", shown.getvalue())


@unittest.skipUnless(OPENSSL, "openssl makes the disposable keys")
class OverTls(unittest.TestCase):
    """Real socket and certificate: only the configured CA is trusted, redirects are not followed."""
    @classmethod
    def setUpClass(cls):
        IssuerKey.setUpClass()
        cls.addClassCleanup(IssuerKey.doClassCleanups)
        cls.tls = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        IssuerKey.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                          "-addext", "subjectAltName=DNS:localhost", "-keyout", str(cls.tls / "tls.key"),
                          "-out", str(cls.tls / "ca.pem"))

    def setUp(self):
        self.case, self.root = IssuerKey("setUp"), Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.answers = answers = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                code, body, *rest = answers.pop(0)
                headers, pause = (*rest, *({}, 0)[len(rest):])
                self.send_response(code)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    for part in ([body] if not pause else [body[i:i + 1] for i in range(len(body))]):
                        self.wfile.write(part)
                        time.sleep(pause)
                except OSError:
                    pass  # The client gave up.

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.tls / "ca.pem", self.tls / "tls.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.daemon_threads, server.block_on_close = True, False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.case.token_file = self.token_file = self.root / "token"
        self.case.sign("one")
        self.key_file = self.root / "issuer.pem"
        self.key_file.write_bytes(b"previous")
        self.config = {"issuer": f"https://localhost:{server.server_port}/realms/x", "tokenFile": str(self.token_file),
                       "publicKeyFile": str(self.key_file), "caFile": str(self.tls / "ca.pem"), "timeoutSeconds": 5}

    def wait(self, reason, *, state="WAITING", **changes):
        keeper = subject.Keeper({**self.config, **changes})
        status = keeper.step()
        self.assertEqual((status["state"], status["reason"]), (state, reason))
        self.assertEqual(self.key_file.read_bytes(), b"previous")
        self.assertLessEqual(keeper.next - time.monotonic(), 300)
        return keeper

    def test_real_https(self):
        self.wait("ISSUER_UNREACHABLE", caFile=None)
        self.answers.append((302, b"", {"Location": "/realms/x/protocol/openid-connect/certs"}))
        self.wait("ISSUER_HTTP_302")
        self.answers.append((200, self.case.jwks("one")))
        self.assertEqual(subject.Keeper(self.config).step()["state"], "CURRENT")
        self.assertEqual(self.key_file.read_bytes(), IssuerKey.pairs["one"][1])

    def test_hostile_answers_only_wait(self):
        nested = b"[" * 100_000 + b"]" * 100_000
        for name, answer, reason in (
                ("nested", (200, nested), "ISSUER_KEYS_UNREADABLE"),
                ("nested in keys", (200, b'{"keys":' + nested + b"}"), "ISSUER_KEYS_UNREADABLE"),
                ("long number", (200, b'{"keys":' + b"9" * 9000 + b"}"), "ISSUER_KEYS_UNREADABLE"),
                ("not UTF-8", (200, b"\xff\xfe\xff"), "ISSUER_KEYS_UNREADABLE"),
                ("keys of another type", (200, b'{"keys":[1,null,{"kid":"one"}]}'), "ISSUER_KEYS_UNREADABLE"),
                ("numeric modulus", (200, self.case.jwks("one", n=7)), "ISSUER_KEYS_UNREADABLE"),
                ("long Retry-After", (503, b"", {"Retry-After": "9" * 5000}), "ISSUER_HTTP_503"),
                ("other digits", (503, b"", {"Retry-After": "\xb2"}), "ISSUER_HTTP_503"),
                ("impossible date", (503, b"", {"Retry-After": "Mon, 99 Foo 99999 99:99:99 GMT"}), "ISSUER_HTTP_503"),
                ("first year", (503, b"", {"Retry-After": "Mon, 01 Jan 0001 00:00:00 +2359"}), "ISSUER_HTTP_503")):
            with self.subTest(name):
                self.answers[:] = [answer]
                self.wait(reason)

    def test_costly_key_is_refused_at_once(self):
        for change in ({"e": b64(b"\xff" * 90_000)}, {"n": b64(b"\xff" * 90_000)}, {"e": "Ag"}, {"n": "AQAB"}):
            with self.subTest(change=next(iter(change))):
                self.answers[:] = [(200, self.case.jwks("one", **change))]
                started = time.monotonic()
                self.wait("ISSUER_KEY_UNSUPPORTED", state="REFUSED")
                self.assertLess(time.monotonic() - started, 3)

    def test_slow_answer_ends_at_the_total_timeout(self):
        self.answers.append((200, b" " * 12, {}, 1))
        started = time.monotonic()
        self.wait("ISSUER_UNREACHABLE", timeoutSeconds=2)
        self.assertLess(time.monotonic() - started, 9)  # The body alone would take 12.

    def test_hostile_tokens_only_wait(self):
        head, body, signature = self.token_file.read_text().split(".")
        nested = b64(b"[" * 100_000 + b"]" * 100_000)
        tokens = [".".join((head, body, signature[:cut])) for cut in (0, 1, 5, 200, len(signature) - 2)]
        tokens += [head, head + "." + body, "a.b.c.d", nested + "." + body + "." + signature, "", "\u00e0.b.c",
                   *(b64(json.dumps(value).encode()) + "." + body + "." + signature for value in (
                       {"alg": ["RS256"], "kid": "one"}, {"alg": "RS256", "kid": {}}, [], "x", 1, None))]
        for number, token in enumerate(tokens):
            with self.subTest(number=number):
                self.answers[:] = [(200, self.case.jwks("one"))]
                self.token_file.write_text(token, encoding="utf-8")
                self.wait("TOKEN_UNREADABLE")

    def test_an_unforeseen_failure_waits_too(self):
        with patch.object(subject, "verifies", side_effect=RuntimeError):
            self.answers.append((200, self.case.jwks("one")))
            self.wait("UNEXPECTED_RuntimeError")

if __name__ == "__main__":
    unittest.main()
