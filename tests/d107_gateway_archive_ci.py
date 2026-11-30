"""Exercise the archive gate used by the D-107 workflow."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from d107_qualification_profile import READER_MEMBER


ROOT = Path(__file__).resolve().parents[1]
COMMIT = "c" * 40


class GatewayArchive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.bash = shutil.which("bash")
        self.assertIsNotNone(self.bash, "bash is required by the workflow")
        self.env = os.environ | {
            "RUNNER_TEMP": str(self.root), "GITHUB_ENV": str(self.root / "github-env"),
            "PATH": str(self.root) + os.pathsep + os.environ["PATH"],
        }
        for key in ("ARCHIVE_REPOSITORY", "ARCHIVE_RUN", "ARCHIVE_ARTIFACT", "ARCHIVE_COMMIT", "ARCHIVE_SHA256"):
            self.env.pop(key, None)

    def command(self, **pins):
        return subprocess.run([self.bash, "tests/d107_gateway_archive.sh"], cwd=ROOT,
                              env=self.env | pins, capture_output=True, text=True, timeout=15)

    def test_missing_or_partial_pins_fail_before_download(self):
        complete = {"ARCHIVE_REPOSITORY": "GioNob/ouf-deploy", "ARCHIVE_RUN": "11",
                    "ARCHIVE_ARTIFACT": "22", "ARCHIVE_COMMIT": COMMIT, "ARCHIVE_SHA256": "a" * 64}
        for missing in (None, *complete):
            with self.subTest(missing=missing):
                pins = {} if missing is None else {k: v for k, v in complete.items() if k != missing}
                result = self.command(**pins)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("::error::D-107 requires", result.stderr, result.stdout)
                self.assertFalse((self.root / "d107-artifact.zip").exists())
                self.assertFalse((self.root / "github-env").exists())

    @unittest.skipUnless(shutil.which("jq"), "jq is required by the workflow")
    def test_only_the_pinned_zip_is_exported(self):
        original = self.root / "owner.zip"
        with ZipFile(original, "w") as archive:
            archive.writestr(READER_MEMBER, b"return function() end\n")
        with ZipFile(self.root / "envelope.zip", "w") as envelope:
            envelope.write(original, "qualified.zip")
        gh = self.root / "gh"
        gh.write_text(r'''#!/usr/bin/env bash
case "$*" in
  'api repos/GioNob/ouf-deploy/actions/runs/11')
    printf '{"conclusion":"success","head_repository":{"full_name":"GioNob/ouf-deploy"},"head_sha":"%s"}\n' "$FIXTURE_COMMIT" ;;
  'api repos/GioNob/ouf-deploy/actions/artifacts/22')
    echo '{"workflow_run":{"id":11},"expired":false}' ;;
  'api repos/GioNob/ouf-deploy/actions/artifacts/22/zip') cat "$RUNNER_TEMP/envelope.zip" ;;
  *) exit 2 ;;
esac
''', encoding="utf-8", newline="\n")
        gh.chmod(0o755)
        self.env["FIXTURE_COMMIT"] = COMMIT
        pins = {"ARCHIVE_REPOSITORY": "GioNob/ouf-deploy", "ARCHIVE_RUN": "11",
                "ARCHIVE_ARTIFACT": "22", "ARCHIVE_COMMIT": COMMIT}
        digest = sha256(original.read_bytes()).hexdigest()
        result = self.command(**(pins | {"ARCHIVE_COMMIT": "d" * 40}), ARCHIVE_SHA256=digest)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "d107-artifact.zip").exists())
        self.assertFalse((self.root / "github-env").exists())
        result = self.command(**pins, ARCHIVE_SHA256="a" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "github-env").exists())
        result = self.command(**pins, ARCHIVE_SHA256=digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "d107-gateway.zip").read_bytes(), original.read_bytes())
        self.assertIn(f"OUF_D107_GATEWAY_ARTIFACT_SHA256={digest}\n", (self.root / "github-env").read_text())
