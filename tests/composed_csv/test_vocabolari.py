import csv
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from uuid import uuid4

from tools.composed_csv import vocabolari as v
from tools.composed_csv.driver.common import Divergence
from tools.composed_csv.driver.vocabolari import riservato, riepilogo, piano
from tools.composed_csv.servizi.lettura_v import verifica

ROOT = Path(__file__).resolve().parents[2] / "tools/composed_csv"


class Vocabolari(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = v.dati(Path(temp.name), 123)

    def righe(self, nome):
        with (self.root / (nome + ".csv")).open(newline="") as f:
            return list(csv.DictReader(f, delimiter=";"))

    def test_isolamento(self):
        b = json.loads((ROOT / "vocabolari/banco.json").read_bytes())
        self.assertTrue(b["vocabolari"])
        self.assertEqual(b["progetto"], "ouf-banco-vocabolari")
        self.assertEqual(b["dati"], "../../../../_corsie/banco-vocabolari")
        self.assertTrue({18443, 18446, 28443, 28446}.isdisjoint(b["porte"].values()))
        self.assertEqual(len(set(b["porte"].values())), 2)
        self.assertEqual(len(b["moduli"]), 6)

    def test_mirror(self):
        digest = v.mirror(self.root)
        self.assertEqual(v.mirror(self.root), digest)
        manifest = json.loads((self.root / "manifest.json").read_bytes())
        raw = (self.root / "resources.json").read_bytes()
        self.assertEqual(manifest["artifactSha256"], hashlib.sha256(raw).hexdigest())
        concepts = {e["uri"]: e for e in json.loads(raw) if e["type"] == "CONCEPT"}
        self.assertEqual(len(concepts), 5)
        for k, label in v.VOCI.items():
            term = concepts[v.SCHEMA + "/" + k]
            self.assertIn(f'"{label}"@it', term["rdf"])
            self.assertIn(f'notation> "{k}"', term["rdf"])

    def test_piani_e_protezione(self):
        a, b = self.righe("V"), self.righe("W")
        self.assertEqual(len(a), 24)
        self.assertEqual(a[:-1], b[:-1])
        self.assertEqual(set(v.VOCI), {r["finitura"] for r in a})
        self.assertEqual(b[-1]["finitura"], v.IGNOTO)
        for line in (self.root / "W.jsonl").read_text().splitlines():
            obj = json.loads(line)
            riservato(obj)
            if "csvPlan" in obj:
                piano(obj["csvPlan"], {"finitura": {"term": v.PROP}})
        for value in [*v.VOCI, *v.VOCI.values(), v.IGNOTO, v.SCHEMA + "/altra"]:
            with self.assertRaises(Divergence):
                riservato({"content": [{"text": json.dumps({"foo": value})}]})

    def test_json_rpc_testo_alternativo(self):
        from tools.composed_csv.driver.evidence import Report
        from tools.composed_csv.driver.mcp import Gateway

        def trasporto(cfg, method, path, headers, body, timeout):
            result = dict(structuredContent={"status": "OK"}, content=[dict(type="text", text=v.IGNOTO)])
            return dict(jsonrpc="2.0", id=json.loads(body)["id"], result=result)

        cfg = dict(gateway="https://api.banco.test", bearerFile="sintetico",
                   limits=dict(seconds=30, timeout=1, requests=10))
        gateway = Gateway(cfg, Report(), trasporto)
        gateway.vocabolari = "W"
        with patch("tools.composed_csv.driver.mcp.material", return_value="sintetico"):
            with self.assertRaisesRegex(Divergence, "D-158"):
                gateway.rpc("tools/list")

    def test_decisione(self):
        s = dict(contract="ouf.codelist.summary.v1", field="finitura", status="VERIFIED_PARTIAL",
                 distinct=dict(total=6, matched=5, unmatched=1, ambiguous=0),
                 rows=dict(total=24, matched=23, unmatched=1, ambiguous=0, missing=0))
        step = dict(userMessage="Copertura parziale. La persona decide nella THS se accettare gli irrisolti.")
        riepilogo("W", [s], step)
        with self.assertRaises(Divergence):
            riepilogo("W", [s], {})
        with self.assertRaises(Divergence):
            riepilogo("V", [s], step)
        s["status"] = "VERIFIED"
        s["rows"].update(matched=24, unmatched=0)
        s["distinct"].update(total=5, unmatched=0)
        riepilogo("V", [s], {})

    def test_lettura_per_riga(self):
        righe = self.righe("V")
        ids = [str(uuid4()) for _ in righe]
        richiesta = dict(ids=ids, labels=v.VOCI, property=v.PROP, name="nome")
        dati = {i: dict(urbanObjectId=i, conceptStatus={v.PROP: "resolved"},
                        properties={v.PROP: v.VOCI[r["finitura"]], "nome": r["denominazione"].strip()})
                for i, r in zip(ids, righe)}
        self.assertTrue(verifica(righe, richiesta, dati.get))
        for errato in [v.SCHEMA + "/FVQ01", "FVQ01", v.VOCI["FVQ03"]]:
            dati[ids[0]]["properties"][v.PROP] = errato
            self.assertFalse(verifica(righe, richiesta, dati.get))

    def test_byte_prima_della_modifica(self):
        # Stessi input, materiale e orologio. Nessun accesso alla directory dati originale.
        sys.path.insert(0, str(ROOT))
        self.addCleanup(sys.path.remove, str(ROOT))
        import config, configura, materiale
        cfg = json.loads((ROOT / "banco.json").read_bytes())
        self.assertNotIn("vocabolari", cfg)
        cfg.update(driver=ROOT.parents[1], ontopia=self.root)
        b = config.Banco(cfg, self.root)
        v.mirror(self.root)
        materiale.prepara(b)
        for path, obj in (("gateway/config/environments/dev.yaml", {"values": {"gateway.managedUploadMediaTypes": "text/csv"}}),
                          ("onboarding/contracts/row-control-routes.example.json", {"routes": []}),
                          ("mcp/internal/manifest/capabilities.json", {"capabilities": []})):
            f = self.root / "sorgenti" / path
            f.parent.mkdir(parents=True, exist_ok=True)
            v.scrivi(f, obj)
        base = "62207c3044c6db11bf61d4d782c503500443c6d2"
        def storico(nome):
            src = subprocess.check_output(["git", "show", f"{base}:tools/composed_csv/{nome}.py"], cwd=ROOT)
            mod = types.ModuleType(nome)
            mod.__file__ = str(ROOT / (nome + ".py"))
            exec(compile(src, mod.__file__, "exec"), mod.__dict__)
            return mod
        with patch.dict(sys.modules, {"catalogo": storico("catalogo")}):
            prima = storico("configura")
        class Orologio(datetime.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 12, 1, tzinfo=tz)
        scopes = sorted({s for client in configura.catalogo.SERVIZI.values() for s in client})
        documento = dict(resources=[dict(id="test", body=dict(labels={"ouf-caller": "udp"},
                         plugins={"openid-connect": {"required_scopes": scopes}}))], placeholders=[])
        def genera(mod):
            with patch.object(mod.dt, "datetime", Orologio), patch.object(mod, "_pubblico_mcp", return_value={}), \
                    patch.object(mod, "bundle", return_value=documento):
                mod.tutto(b)
            return {f.relative_to(b.generati): f.read_bytes() for f in b.generati.rglob("*") if f.is_file()}
        atteso = genera(prima)
        for path in atteso:
            (b.generati / path).unlink()
        attuale = genera(configura)
        self.assertGreater(len(atteso), 15)
        self.assertEqual(atteso.keys(), attuale.keys())
        for path, raw in atteso.items():
            self.assertTrue(raw == attuale[path], str(path))
