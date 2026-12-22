"""Il chatbot del banco non riceve valori delle celle, in qualunque punto della risposta si trovino."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "tools/composed_csv/servizi"))
from oscura import AVVISO, SPIEGAZIONE, TOLTO, Oscuramento

COLONNE = [{"ordinal": 0, "name": "note", "dataType": "STRING"}, {"ordinal": 1, "name": "località", "dataType": "STRING"}]
SENTINELLE = ["QZK7001", "ŋ1ŧ", "8360011", "Žabnice"]


class OscuraTest(unittest.TestCase):
    def setUp(self):
        self.velo = Oscuramento("https://api.banco.test:18443")
        self.velo.corpo({"columns": COLONNE})

    def passa(self, corpo, **altro):
        return self.velo.risposta({"structuredContent": corpo, "content": [{"type": "text", "text": json.dumps(corpo)}], **altro})

    def assente(self, corpo):
        testo = json.dumps(self.passa(corpo), ensure_ascii=False)
        for s in (*SENTINELLE, 8360011):
            self.assertNotIn(str(s), testo)

    def test_meaning_options_reach_the_chatbot(self):
        # Senza queste scelte la persona non può confermare il significato: il chatbot si ferma prima della scheda.
        scelta = {"termRef": "https://w3id.org/italia/onto/l0/name", "assessRef": "a" * 64, "label": "nome",
                  "definition": "Il nome di una entità.", "truncated": False}
        corpo = {"items": [{"ordinal": 0, "disposition": {"kind": "CANDIDATE", "reasonCode": "CSV_MEANING_REQUIRED",
                                                           "meaningOptions": [scelta]}}]}
        self.assertEqual(self.passa(corpo)["structuredContent"], corpo)
        self.assertEqual(self.velo.ignoti, set())

    def test_unexamined_fields_are_named(self):
        self.passa({"items": [{"ordinal": 0, "campoNuovo": 1}]})
        self.assertEqual(self.velo.ignoti, {"items.campoNuovo"})

    def test_values_are_dropped_everywhere(self):
        for v in (*SENTINELLE, 8360011):
            for corpo in (
                    {"columns": [{**COLONNE[0], "distinctValues": [v], "examples": [v], "sampleValues": [v], "min": v}]},
                    {"observation": {"columns": [{**COLONNE[0], "distinctValues": [v]}]}},
                    {"rows": [[v]]}, {"rows": [{"note": v}]}, {"items": [{"properties": {"x": v}, "label": {str(v): 1}}]},
                    {"data": {"items": [{"field": v}, {"reason": f"valore {v} non valido"}]}},
                    {"code": "X", "detail": v, "message": v, "errors": [{"value": v}]}, {"counts": {str(v): 3}},
                    {"groups": [{"when": [{"field": "note", "in": [v]}]}]}, {"valueMaps": [{"entries": [{"code": v, "label": v}]}]},
                    {"codelist": {"unmatched": [v]}}, {"path": [v, {"x": v}]} if v == "Žabnice" else {"path": {"x": v}}, {"tableDetail": {"text": json.dumps([v]), "format": "JSON_FRAGMENT"}},
                    {"next": {"arguments": {"csvPlan": {"groups": [{"when": [{"in": [v]}]}]}}}}, {"keys": {"candidates": [[v]]}},
                    {"items": [{"ordinal": 3, "name": v}]}, [v], v):
                with self.subTest(corpo=corpo):
                    self.assente(corpo)

    def test_text_is_rebuilt_from_the_filtered_structure(self):
        esito = self.velo.risposta({"structuredContent": {"code": "X"}, "content": [{"type": "text", "text": "QZK7001"}], "isError": True})
        self.assertEqual(json.loads(esito["content"][0]["text"]), esito["structuredContent"])
        self.assertTrue(esito["isError"])
        self.assertNotIn("QZK7001", json.dumps(self.velo.risposta({"content": [{"type": "text", "text": "QZK7001"}]})))
        self.assertNotIn("QZK7001", json.dumps(self.velo.errore({"code": -32602, "message": "QZK7001", "data": "QZK7001"})))

    def test_structure_and_next_step_survive(self):
        corpo = {"state": "READY_FOR_DECISION", "recordCount": 240, "columns": COLONNE, "next": {
            "action": "CALL_TOOL", "tool": "source.analysis.decide", "userMessage": "Scegli.", "arguments": {
                "analysisId": "a" * 64, "expectedRevision": 2, "rowClassChoice": {"action": "SELECT", "classRef": "https://w3id.org/italia/onto/CLV/Address"}}},
            "pickerUrl": "https://api.banco.test:18443/trusted-human/managed-files/?handoff=x"}
        self.assertEqual(self.passa(corpo)["structuredContent"], corpo)

    def test_removal_is_declared(self):
        esito = self.passa({"columns": [{**COLONNE[0], "distinctValues": ["a"], "ignoto": 1}]})["structuredContent"]
        self.assertEqual(esito[AVVISO], SPIEGAZIONE)
        self.assertEqual(esito["columns"][0]["distinctValues"], [TOLTO])
        self.assertNotIn("ignoto", json.dumps(esito))

    def test_only_the_chatbots_own_words_come_back(self):
        piano = {"grain": "Una riga è un luogo", "fields": {"località": {"reason": "Serve"}}}
        self.assertNotEqual(self.passa({"next": {"arguments": {"csvPlan": piano}}})["structuredContent"]["next"]["arguments"]["csvPlan"], piano)
        self.velo.ascolta({"csvPlan": piano})
        self.assertEqual(self.passa({"next": {"arguments": {"csvPlan": piano}}})["structuredContent"]["next"]["arguments"]["csvPlan"], piano)

    def test_code_of_a_published_choice_can_be_sent_back(self):
        codice = "0123456789abcdef" * 4
        scelta = {"ordinal": 1, "action": "ADOPT", "assessRef": "a1", "reason": codice}
        casi = [(scelta, codice), ({**scelta, "reason": codice + "a"}, TOLTO), ({**scelta, "reason": "Via Roma 1"}, TOLTO),
                ({"ordinal": 1, "action": "REOPEN", "reason": codice}, TOLTO)]
        for decisione, atteso in casi:
            corpo = {"next": {"alternatives": [{"arguments": {"decisions": [decisione]}}]}}
            esito = self.passa(corpo)["structuredContent"]["next"]["alternatives"][0]["arguments"]["decisions"][0]
            self.assertEqual(esito["reason"], atteso)
        self.assertEqual(self.passa({"items": [{"assessRef": "a1", "reason": codice}]})["structuredContent"]["items"][0]["reason"], TOLTO)

    def test_fixed_reasons_can_be_sent_back_and_values_cannot(self):
        fisso, valore = "La colonna serve a distinguere le righe.", "Valore di cella"
        corpo = {"next": {"arguments": {"decisions": [{"ordinal": 1, "action": "REOPEN", "reason": r} for r in (fisso, valore)]}}}
        motivi = [d["reason"] for d in self.passa(corpo)["structuredContent"]["next"]["arguments"]["decisions"]]
        self.assertEqual(motivi, [fisso, TOLTO])
        piano = {"groups": [{"when": {"field": "stato", "in": [valore]}}]}
        self.assertNotIn(valore, json.dumps(self.passa({"next": {"arguments": {"csvPlan": piano}}})))

    def test_links_stay_on_the_bench(self):
        self.assertEqual(self.passa({"pickerUrl": "https://altrove.test/trusted-human/"})["structuredContent"]["pickerUrl"], TOLTO)


if __name__ == "__main__":
    unittest.main()
