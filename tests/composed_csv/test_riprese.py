import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2] / "tools/composed_csv"
sys.path.insert(0, str(ROOT))
import attese
from config import Banco
from contratti.gateway166 import componi


class Riprese(unittest.TestCase):
    def test_isolamento(self):
        originale, nuovo = [json.loads((ROOT / x).read_bytes()) for x in ("banco.json", "d166/banco.json")]
        for k in ("progetto", "dati", "porte"):
            self.assertNotEqual(originale[k], nuovo[k])
        self.assertEqual(nuovo["moduli"]["gateway"]["applica"], ["da2e3b0", "fb7e776"])
        with self.assertRaises(ValueError):
            componi(None, None, None, "901550d", ["fb7e776"])

    @patch("attese.subprocess.run")
    def test_ripristina(self, run):
        b = Banco(dict(progetto="p", dominio="test"), ROOT)
        with self.assertRaises(TimeoutError), attese.Via(b, "semantic"):
            raise TimeoutError
        self.assertEqual([r.args[0][2] for r in run.call_args_list], ["disconnect", "connect"])
        self.assertIn("semantic.test", run.call_args.args[0])

    def test_tempo_e_guasto(self):
        import tempfile
        import guasti
        with tempfile.TemporaryDirectory() as d:
            b = Banco(dict(riprese=True), Path(d))
            t = b.generati / "tempo"
            t.mkdir(parents=True)
            (t/"ore").write_bytes(bytes([0]))
            (t/"guasto").touch()
            def orologio(*args):
                return [guasti.time.time()+3600*(t/"ore").read_bytes()[0]]
            def compose(*args, **kw):
                from types import SimpleNamespace
                return SimpleNamespace(returncode=0,stdout="%02d"%(t/"ore").read_bytes()[0])
            with patch.object(guasti, "leggi", orologio):
                with self.assertRaises(TimeoutError), guasti.guasto(b, "/test", "perdi"), guasti.avanti(b, compose, 25):
                    self.assertEqual((t/"ore").read_bytes()[0], 25)
                    raise TimeoutError
            self.assertEqual((t/"ore").read_bytes()[0], 0)
            self.assertFalse((t/"guasto").read_bytes())

    def test_prove(self):
        from osservazioni import verifica_prove
        p = dict(attestazione="a",effetto="INSTALL",prova="b",durata=30)
        verifica_prove([p],"INSTALL")
        for righe in ([], [p,p], [dict(p,durata=31)], [dict(p,prova="a")]):
            with self.assertRaises(ValueError):
                verifica_prove(righe,"INSTALL")

    def test_sonde(self):
        from osservazioni import verifica_sonde
        a = dict(istante=1,sonda=False,status=503,retryAfter=60)
        b = dict(istante=90001,sonda=True,status=200)
        verifica_sonde([a,b])
        for eventi in ([a], [a,dict(b,istante=59)], [a,b,b], [a,dict(b,sonda=False)]):
            with self.assertRaises(ValueError):
                verifica_sonde(eventi)

    def test_rapporti_incompleti(self):
        import riprese
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            from unittest.mock import Mock
            b = Banco(dict(riprese=True, progetto="ouf-banco-d166", moduli={}), Path(d))
            api = Mock(SONDE=["gateway"])
            with self.assertRaisesRegex(SystemExit, "D-166 non pronto: impronte"):
                riprese.esegui(b, api)
            api.sonda.assert_not_called()

            bundle = b.generati / "bundle"
            bundle.mkdir(parents=True)
            (bundle / "bundle.sha256").write_text("a" * 64)
            (b.dati / "sorgenti").mkdir()
            (b.dati / "sorgenti/gateway.d166.json").write_text('{"test": true}')
            api.sonda.return_value = {"gateway": "guasto"}
            with self.assertRaisesRegex(SystemExit, "D-166 non pronto: .*salute per gateway"):
                riprese.esegui(b, api)
            self.assertFalse((b.dati / "riprese").exists())

            api.sonda.return_value = {"gateway": "pronto"}
            with patch.object(riprese.Prova, "esame", return_value=None):
                with self.assertRaisesRegex(SystemExit, "riferimento 0-sano fallito, riprese interrotte"):
                    riprese.esegui(b, api)
            rapporto, = (b.dati / "riprese").iterdir()
            doc = json.loads((rapporto / "0-sano.json").read_bytes())
            self.assertEqual(doc["esito"], "FAIL")
            self.assertTrue(doc["mancanti"])
            self.assertEqual(json.loads((rapporto / "riepilogo.json").read_bytes()), {"0-sano": "FAIL"})

    def test_promote_legato_a_outcome(self):
        from osservazioni import verifica_prove
        h = "sha256:"+"a"*64
        p = dict(attestazione="a",effetto="PROMOTE:"+h,prova="b",durata=8)
        verifica_prove([p],"PROMOTE",h)
        for errato in (None,"sha256:"+"b"*64):
            with self.assertRaises(ValueError):
                verifica_prove([p],"PROMOTE",errato)

    def test_consegne(self):
        from osservazioni import verifica_consegne
        a = dict(id="1",destinatario="UDP",stato="ACK",ricevuta="r",positivi=0,
                 aperto="ieri",risolto="oggi",recuperata=True)
        b = dict(a,destinatario="INGESTION_RUNTIME")
        verifica_consegne([a,b])
        for righe in ([a], [a,a,b], [dict(a,recuperata=False),b], [a,dict(b,positivi=1)]):
            with self.assertRaises(ValueError):
                verifica_consegne(righe)

    def test_consenso_ths(self):
        from tools.composed_csv.driver.mcp import Gateway
        from unittest.mock import Mock
        import os
        g = Mock()
        for modo in ("null","breve"):
            with patch.dict(os.environ,D166_CONSENSO=modo):
                Gateway.confirm(g,"challenge",{"card":{"configuration_hash":"x","lockVersion":1}})
                doc = g.browser.call_args.args[-1]
                if modo=="null":
                    self.assertIsNone(doc["consentExpiresAt"])
                else:
                    self.assertTrue(doc["consentExpiresAt"].endswith("Z"))

    def test_sola_lettura(self):
        from guasti import leggi
        from unittest.mock import Mock
        compose = Mock()
        compose.return_value.stdout = "42"
        self.assertEqual(leggi(None,compose,"udp","select 42"),[42])
        query = compose.call_args.kwargs["input"]
        self.assertTrue(query.startswith("BEGIN READ ONLY;"))
        self.assertIn("ROLLBACK;",query)
