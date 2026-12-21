import codecs
import csv
import hashlib
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from datasets.generate import generate


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "data"
        generate(self.root, 43)
        self.expected = json.loads((self.root / "expected.json").read_bytes())

    def rows(self, stem, delimiter=";"):
        with (self.root / (stem + ".csv")).open(encoding="utf-8-sig", newline="") as src:
            return list(csv.DictReader(src, delimiter=delimiter, strict=True))

    def test_seed_and_paging(self):
        other = self.root.parent / "other"
        generate(other, 43)
        for f in self.root.iterdir():
            self.assertEqual(f.read_bytes(), (other / f.name).read_bytes())
        different = self.root.parent / "different"
        generate(different, 44)
        self.assertNotEqual((self.root / "A.csv").read_bytes(), (different / "A.csv").read_bytes())
        self.root = self.root.parent / "lots"
        generate(self.root, 44, 1200)
        for domain in "ABC":
            self.assertEqual(len(self.rows(domain)), 1200)

    def test_typed_oracles(self):
        a, b, c = (self.rows(d) for d in "ABC")
        self.assertEqual(len(a), 12)
        self.assertLess(len({r["denominazione"] for r in a}), 12)
        self.assertEqual(self.expected["A"]["keys"], [["denominazione", "ordine"], ["codice_plesso"]])
        self.assertLess(len({r["ordine"] for r in a}), 12)
        self.assertEqual(len({(r["denominazione"], r["ordine"]) for r in a}), 12)
        self.assertEqual(len({r["codice_plesso"] for r in a}), 12)
        self.assertEqual(a, self.expected["A"]["records"])
        self.assertEqual({r["tipologia"] for r in b}, {"Albergo", "B&B", "Foresteria"})
        for row in b:
            date.fromisoformat(row["data_apertura"])
            row["posti_letto"] = int(row["posti_letto"])
        self.assertEqual(b, self.expected["B"]["records"])
        self.assertEqual(list(c[0]), "localita ingresso_libero id_sede recapito specie intitolazione".split())
        for row, expected in zip(c, self.expected["C"]["records"], strict=True):
            self.assertEqual(row["id_sede"], expected["codice_luogo"])
            self.assertEqual(row["ingresso_libero"] == "SI", expected["accesso_gratuito"])
            self.assertEqual(row["intitolazione"], expected["denominazione"])

    def test_bom_pairs(self):
        manifest = json.loads((self.root / "manifest.json").read_bytes())["files"]
        for stem, sep in (("A-semi", ";"), ("A-comma", ",")):
            original = (self.root / (stem + ".csv")).read_bytes()
            raw = (self.root / (stem + "-bom.csv")).read_bytes()
            self.assertEqual(raw, codecs.BOM_UTF8 + original)
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
            self.assertIn(b'""', raw)
            self.assertEqual(manifest[stem + "-bom"]["fileHash"], "sha256:" + hashlib.sha256(raw).hexdigest())
            rows = self.rows(stem, sep)
            self.assertEqual(rows, self.rows(stem + "-bom", sep))
            self.assertEqual(len(rows), 7)
            self.assertEqual(list(rows[0])[0], "codice_plesso")
            self.assertTrue(all(r["codice_plesso"] for r in rows))
            self.assertTrue(any(r["ordine"] == "" for r in rows))
            self.assertTrue(any(sep in r["indirizzo"] and "\r\n" in r["indirizzo"] for r in rows))
            self.assertEqual(self.expected[stem], self.expected[stem + "-bom"])

    def test_execution_oracle_and_new_column(self):
        rows = self.rows("B-lotto-bom")
        self.assertEqual(len(rows), 240)
        self.assertTrue((self.root / "B-lotto-bom.csv").read_bytes().startswith(codecs.BOM_UTF8))
        new = next(k for k in rows[0] if k.startswith("inizio_esercizio_"))
        self.assertEqual(self.expected["B-lotto-bom"]["logical"][new], "data_apertura")
        oracle = json.loads((self.root / "B-lotto-bom.oracle.json").read_bytes())
        self.assertEqual(oracle["excluded"], [n for n, r in enumerate(rows, 1) if r["tipologia"] == "Foresteria"])
        self.assertEqual((len(oracle["excluded"]), oracle["represented"], oracle["count"]), (80, 160, 160))
        self.assertEqual(len(self.rows("A-comma", ",")), 7)
