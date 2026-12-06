import importlib.util
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "read-certificate-expiry.py"
SPEC = importlib.util.spec_from_file_location("certificate_expiry", SCRIPT)
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)


class CertificateInputTests(unittest.TestCase):
    def test_unavailable_path_is_an_error(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "missing.pem"
            self.assertEqual(reader.inspect_file("missing", path, 0, 30), {
                "id": "missing", "status": "ERROR", "error": "CERTIFICATE_FILE_UNAVAILABLE",
            })

    def test_private_pem_header_is_rejected_before_body_is_read(self):
        class UnexpectedHeader:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def readline(self, _):
                if hasattr(self, "header_read"):
                    raise AssertionError("Unexpected read after private-key header")
                self.header_read = True
                return b"-----BEGIN PRIVATE KEY-----\n"

        with patch.object(Path, "is_file", return_value=True), patch.object(
            Path, "open", return_value=UnexpectedHeader(),
        ):
            row = reader.inspect_file("unexpected", Path("unexpected.pem"), 0, 30)
        self.assertEqual(row["error"], "INVALID_CERTIFICATE_PEM")


@unittest.skipUnless(shutil.which("openssl"), "requires local OpenSSL")
class CertificateExpiryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.long = cls.issue("long", 90)
        cls.short = cls.issue("short", 10)

    @classmethod
    def issue(cls, name, days):
        path = cls.root / f"{name}.crt"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", str(cls.root / f"{name}.key"), "-out", str(path),
            "-days", str(days), "-subj", f"/CN={name}.example.invalid",
        ], check=True, capture_output=True)
        return path

    def boundaries(self, path):
        result = subprocess.run(
            ["openssl", "x509", "-in", str(path), "-noout", "-dates"], check=True, capture_output=True,
        )
        return [ssl.cert_time_to_seconds(line.split("=", 1)[1])
                for line in result.stdout.decode("ascii").splitlines()]

    def cli(self, *args):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), *args], capture_output=True, text=True)
        return result, json.loads(result.stdout)

    def test_inclusive_threshold_and_expiration(self):
        start, end = self.boundaries(self.long)
        bounds = [
            (start - 1, "NOT_YET_VALID"), (start, "OK"),
            (end - 30 * reader.DAY - 1, "OK"), (end - 30 * reader.DAY, "EXPIRING"),
            (end - 1, "EXPIRING"), (end, "EXPIRED"),
        ]
        pem = self.long.read_bytes()
        for now, expected in bounds:
            with self.subTest(now=now):
                row = reader.inspect_certificate(pem, now, 30)
                self.assertEqual(row["status"], expected)
                self.assertEqual(row["secondsRemaining"], end - now)

    def test_bundle_alerts_if_a_certificate_after_the_first_is_due(self):
        chain = self.root / "chain.pem"
        original = self.long.read_bytes() + self.short.read_bytes()
        chain.write_bytes(original.replace(b"\n", b"\r\n"))
        before = chain.read_bytes()
        cli, output = self.cli("--cert", f"bundle={chain}")
        self.assertEqual(cli.returncode, 1, cli.stderr)
        self.assertEqual(output["status"], "ALERT")
        certs = output["inputs"][0]["certificates"]
        self.assertEqual([cert["status"] for cert in certs], ["OK", "EXPIRING"])
        self.assertEqual(len({cert["sha256"] for cert in certs}), 2)
        self.assertEqual(chain.read_bytes(), before)
        self.assertNotIn(str(chain), cli.stdout)

    def test_cli_threshold_is_configurable(self):
        cli, output = self.cli("--threshold-days", "1", "--cert", f"leaf={self.short}")
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(output["status"], "OK")
        self.assertEqual(output["thresholdDays"], 1)

    def test_truncated_input_takes_precedence_over_another_inputs_alarm(self):
        invalid = self.root / "invalid.pem"
        invalid.write_bytes(self.long.read_bytes() + reader.BEGIN + b"\n")
        cli, output = self.cli("--cert", f"short={self.short}", "--cert", f"bad={invalid}")
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertEqual(output["status"], "ERROR")
        self.assertEqual(output["inputs"][0]["status"], "ALERT")
        self.assertEqual(output["inputs"][1], {
            "id": "bad", "status": "ERROR", "error": "INVALID_CERTIFICATE_PEM",
        })


if __name__ == "__main__":
    unittest.main()
