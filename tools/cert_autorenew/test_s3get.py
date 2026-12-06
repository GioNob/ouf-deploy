import hashlib
import json
import ssl
import subprocess
import sys
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

import s3get

HOST = "storage-fixture"
ACCESS = "AKIAIOSFODNN7EXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
BODY = b"local SeaweedFS fixture\n"
SCRIPT = Path(s3get.__file__).resolve()


class SignatureTest(unittest.TestCase):
    def test_aws_s3_get_object_vector(self):
        # AWS S3 API, Signature Calculations for the Authorization Header, GET Object.
        headers = {
            "host": "examplebucket.s3.amazonaws.com",
            "range": "bytes=0-9",
            "x-amz-content-sha256": s3get.EMPTY_SHA256,
            "x-amz-date": "20130524T000000Z",
        }
        self.assertEqual(
            s3get.authorization(ACCESS, SECRET, "us-east-1", "/test.txt", headers),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        )


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.connection.seen_sni, self.path, self.headers))
        self.send_response(self.server.code)
        self.send_header("Content-Length", str(len(BODY) + self.server.extra_length))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_):
        pass


class LocalTLSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        work = Path(temp.name)
        config = work / "openssl.cnf"
        config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")

        def openssl(*args):
            subprocess.run(("openssl", *args), cwd=work, check=True, capture_output=True)

        for root in ("ca", "other"):
            openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-config", config.name, "-keyout", root + ".key", "-out", root + ".pem",
                    "-subj", "/CN=" + root, "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-addext", "subjectKeyIdentifier=hash")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", config.name,
                "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=" + HOST)
        (work / "leaf.ext").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n"
            "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n", encoding="ascii")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", "1", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem")
        cls.ca, cls.other_ca = work / "ca.pem", work / "other.pem"
        leaf = work / "leaf.pem"
        cls.leaf = hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf.read_text(encoding="ascii"))).hexdigest()
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(leaf, work / "leaf.key")
        cls.context.set_servername_callback(lambda sock, name, _: setattr(sock, "seen_sni", name))

    def setUp(self):
        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        server.socket = self.context.wrap_socket(server.socket, server_side=True)
        server.requests, server.code, server.extra_length = [], 200, 0
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.server = server

    def request(self, host=HOST, ca=None, leaf=None):
        proc = subprocess.run(
            (sys.executable, "-I", "-B", SCRIPT, "127.0.0.1", str(self.server.server_port), host,
             ca or self.ca, leaf or self.leaf, "eu-west-1", "fixture", "a b/+%é//./z"),
            input=json.dumps([ACCESS, SECRET]), text=True, capture_output=True, check=True, timeout=10,
        )
        self.assertEqual(proc.stderr, "")
        self.assertNotIn(ACCESS, proc.stdout)
        self.assertNotIn(SECRET, proc.stdout)
        return json.loads(proc.stdout)

    def test_get_uses_signed_path_style_and_hashes_body(self):
        self.assertEqual(self.request(), {
            "http": "200", "bodySha256": hashlib.sha256(BODY).hexdigest(), "reason": None,
        })
        [(sni, path, headers)] = self.server.requests
        self.assertEqual(sni, HOST)
        self.assertEqual(path, "/fixture/a%20b/%2B%25%C3%A9//./z")
        self.assertEqual(headers["Host"], f"{HOST}:{self.server.server_port}")
        self.assertEqual(headers["x-amz-content-sha256"], hashlib.sha256(b"").hexdigest())
        self.assertRegex(headers["x-amz-date"], r"^[0-9]{8}T[0-9]{6}Z$")
        signed = {name: headers[name] for name in ("host", "x-amz-content-sha256", "x-amz-date")}
        self.assertEqual(headers["Authorization"],
                         s3get.authorization(ACCESS, SECRET, "eu-west-1", path, signed))

    def test_wrong_leaf_sends_no_http(self):
        self.assertEqual(self.request(leaf="0" * 64), {
            "http": "000", "bodySha256": None, "reason": "TLS_LEAF_FINGERPRINT",
        })
        self.assertEqual(self.server.requests, [])

    def test_hostname_mismatch_sends_no_http(self):
        self.assertEqual(self.request(host="wrong-stage")["reason"], "TLS_CERT_VERIFICATION")
        self.assertEqual(self.server.requests, [])

    def test_untrusted_ca_sends_no_http(self):
        self.assertEqual(self.request(ca=self.other_ca)["reason"], "TLS_CERT_VERIFICATION")
        self.assertEqual(self.server.requests, [])

    def test_http_error_preserves_status_without_waiting_for_complete_body(self):
        self.server.extra_length = 1
        for code in (403, 503):
            with self.subTest(code=code):
                self.server.code = code
                self.assertEqual(self.request(), {
                    "http": str(code), "bodySha256": None, "reason": None,
                })

    def test_truncated_body_preserves_status_without_hash(self):
        self.server.extra_length = 1
        self.assertEqual(self.request(), {
            "http": "200", "bodySha256": None, "reason": "S3_BODY_INCOMPLETE",
        })


if __name__ == "__main__":
    unittest.main()
