import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import banco
import riprese


class BancoD166(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.b = banco.Banco(json.loads((banco.QUI / "d166/banco.json").read_bytes()), Path(tmp.name))

    def test_costruisci(self):
        for args in ([], ["udp", "gateway"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["banco.py", "--config", "d166/banco.json", "costruisci", *args]), patch.object(banco.Banco, "carica", return_value=self.b), patch.object(banco.sorgenti, "costruisci") as build:
                banco.main()
                build.assert_called_once_with(self.b, args or list(banco.MODULI))

    def test_mancano_immagini(self):
        with patch.object(banco.sorgenti, "minio") as scarica, self.assertRaisesRegex(SystemExit, "costruisci"):
            banco.accendi(self.b)
        scarica.assert_not_called()

    def test_precondizioni(self):
        with patch.object(banco, "sonda", return_value={}) as sonda:
            with self.assertRaisesRegex(SystemExit, "impronte"):
                riprese.esegui(self.b, banco)
            sonda.assert_not_called()
            src = self.b.dati / "sorgenti"
            src.mkdir()
            for m, spec in self.b.moduli.items():
                (src / (m+".base")).write_text(spec["rif"])
                (src / (m+".sha256")).write_text("a"*64)
            (src / "gateway.d166.json").write_text('{"test":true}')
            bundle = self.b.generati / "bundle"
            bundle.mkdir(parents=True)
            (bundle / "bundle.sha256").write_text("b"*64)
            with self.assertRaisesRegex(SystemExit, "mcp"):
                riprese.esegui(self.b, banco)
            self.assertFalse((self.b.dati / "riprese").exists())
            sonda.return_value = dict.fromkeys(banco.SONDE, "pronto")
            with patch.object(riprese, "Prova") as prova, self.assertRaisesRegex(SystemExit, "0-sano"):
                prova.return_value.dati = {}
                prova.return_value.esame.side_effect = ValueError("errore")
                riprese.esegui(self.b, banco)
            prova.assert_called_once()
