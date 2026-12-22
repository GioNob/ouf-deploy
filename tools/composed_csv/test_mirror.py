import argparse
import hashlib
import io
import json
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import mirror


class MirrorTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / "banco.json"
        self.config.write_text(json.dumps({
            "dati": "dati", "driver": ".", "ontopia": "vecchio",
            "moduli": {"semantic": {"sorgente": "repo", "rif": "aaaaaaa"}},
        }))
        (self.root / "lib").mkdir()
        (self.root / "lib/test.jar").touch()
        (self.root / "ontopia").mkdir()
        (self.root / "ontopia/a.ttl").write_bytes(b"a\r\n")
        self.hash = hashlib.sha256(b"{}").hexdigest()
        self.git = self.enterContext(patch.object(mirror, "_git", side_effect=self.archivio))
        self.enterContext(patch.object(mirror, "QUAL", self.root))
        self.enterContext(patch.object(mirror, "esegui", side_effect=self.comando))

    def archivio(self, repo, azione, *args):
        if azione == "ls-tree":
            return b"a.ttl\0"
        self.assertEqual(azione, "archive")
        dati = io.BytesIO()
        with tarfile.open(fileobj=dati, mode="w") as tar:
            tar.addfile(tarfile.TarInfo("src/main/java/" + mirror.BUILDER.replace(".", "/") + ".java"))
        return dati.getvalue()

    def comando(self, programma, *args):
        if programma == "git":
            return ("b" if args[-1] == "HEAD^{commit}" else args[-1][0]) * 40 + "\n"
        if args[0] == "-jar":
            self.assertTrue(args[-1].is_file())
            return ""
        self.assertEqual(args[3], mirror.BUILDER)
        self.extra = args[6:]
        args[5].mkdir()
        (args[5] / "manifest.json").write_bytes(b"{}")
        return f"avviso\nmanifestSha256={self.hash}\n"

    def genera(self, *opzioni):
        parser = argparse.ArgumentParser()
        mirror.opzioni(parser)
        args = parser.parse_args(opzioni)
        args.config = self.config
        return mirror.genera(mirror.Banco.carica(self.config), args)

    def test_default_e_rifiuto_sovrascrittura(self):
        prima = self.config.read_bytes()
        out = self.genera()
        self.assertEqual(out.name, "bbbbbbb-aaaaaaa-default")
        self.assertEqual(self.extra, ())
        self.git.assert_called_once_with(self.root / "repo", "archive", "--format=tar", "a" * 40, "src/main/java")
        with self.assertRaisesRegex(SystemExit, "esistente"):
            self.genera("--usa")
        self.assertEqual(self.config.read_bytes(), prima)

    def test_exact_usa(self):
        out = self.genera("--profilo", "exact", "--rif", "ccccccc", "--semantic", "altro",
                          "--checkout", str(self.root / "ontopia"), "--usa")
        self.assertEqual(self.extra, ("--max-turtle-bytes=3",))
        self.assertEqual(out.name, "bbbbbbb-ccccccc-exact")
        self.assertEqual(json.loads(self.config.read_bytes())["ontopia"], out.relative_to(self.root).as_posix())

    def test_hash_errato(self):
        prima = self.config.read_bytes()
        self.hash = "0" * 64
        with self.assertRaisesRegex(SystemExit, "manifestSha256"):
            self.genera("--usa")
        self.assertEqual(self.config.read_bytes(), prima)
