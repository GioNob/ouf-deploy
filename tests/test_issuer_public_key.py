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
import urllib.error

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
        class Opener:
            def open(self, request, timeout):
                test.requests += 1
                test.assertEqual(request.full_url, "https://iam.example/realms/x/protocol/openid-connect/certs")
                if isinstance(test.reply, Exception):
                    raise test.reply
                return io.BytesIO(test.reply)
        self.enterContext(patch.object(subject.urllib.request, "build_opener", lambda *_: Opener()))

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
        def http(code, headers=None):
            return urllib.error.HTTPError("https://iam.example", code, "", headers or {}, None)
        for reply, reason in ((ConnectionError(), "ISSUER_UNREACHABLE"), (http(503), "ISSUER_HTTP_503"),
                              (http(429, {"Retry-After": "120"}), "ISSUER_HTTP_429"),
                              (http(503, {"Retry-After": "soon"}), "ISSUER_HTTP_503"), (http(404), "ISSUER_HTTP_404"),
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
    def test_real_https(self):
        case = IssuerKey("setUp")
        IssuerKey.setUpClass()
        self.addCleanup(IssuerKey.doClassCleanups)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        IssuerKey.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                          "-addext", "subjectAltName=DNS:localhost", "-keyout", str(root / "tls.key"),
                          "-out", str(root / "ca.pem"))
        answers = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                code, body = answers.pop(0)
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", "/realms/x/protocol/openid-connect/certs")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "ca.pem", root / "tls.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        case.token_file = root / "token"
        case.sign("one")
        config = {"issuer": f"https://localhost:{server.server_port}/realms/x", "tokenFile": str(root / "token"),
                  "publicKeyFile": str(root / "issuer.pem"), "caFile": str(root / "ca.pem"), "timeoutSeconds": 5}
        self.assertEqual(subject.Keeper({**config, "caFile": None}).step()["reason"], "ISSUER_UNREACHABLE")
        answers.append((302, b""))
        self.assertEqual(subject.Keeper(config).step()["reason"], "ISSUER_HTTP_302")
        answers.append((200, case.jwks("one")))
        self.assertEqual(subject.Keeper(config).step()["state"], "CURRENT")
        self.assertEqual((root / "issuer.pem").read_bytes(), IssuerKey.pairs["one"][1])


if __name__ == "__main__":
    unittest.main()
