"""Accesso per colonna e comandi rinviati: voci 53 e 55 del banco."""
import json
import unittest
from unittest.mock import patch

import test_driver
from fake_server import BATCH, alternative, call, poll, step, uid
from tools.composed_csv.driver.common import parse


class AccessTests(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp
    load = test_driver.DriverTests.load
    cfg = test_driver.DriverTests.cfg
    fake_material = test_driver.DriverTests.fake_material
    drive = test_driver.DriverTests.drive

    def governed(self):
        self.load("C")
        self.server.local_key, self.server.governed = "id_sede", True

    def errors(self, *args):
        """Il servizio finto risponde con un corpo: qui diventa errore MCP, come la lettura negata vera."""
        result = self.server(*args)
        body = result.get("result", {}).get("structuredContent", {})
        if body.get("code") == "CSV_GENERATION_NOT_VISIBLE":
            result["result"]["isError"] = True
        return result

    def opening(self, wire=None, count=1):
        with patch("tools.composed_csv.driver.mcp.time.sleep"):
            return self.drive(wire or self.errors, opening=count)

    def test_all_reserved_is_expected(self):
        self.governed()
        steps = self.drive(self.errors)
        self.assertEqual([s["firstDivergence"] for s in steps], [None] * 5)
        # Il titolare non riceve il lotto: la generazione non si può confrontare e resta dichiarata non eseguita.
        self.assertEqual([k for s in steps for k, v in s["checks"].items() if v != "PASS"], ["generazione"])
        self.assertIn(dict(state="CSV_GENERATION_NOT_VISIBLE", count=None, expected=True), steps[4]["observed"])
        self.assertEqual(self.server.calls.count("urban.object.search"), 1)

    def test_reserved_with_a_count_is_refused(self):
        self.governed()
        def wire(*args):
            result = self.errors(*args)
            body = result.get("result", {}).get("structuredContent", {})
            if body.get("code") == "CSV_GENERATION_NOT_VISIBLE":
                body["count"] = 3
            return result
        self.assertEqual(self.drive(wire)[4]["outcome"], "ERROR")

    def test_open_column_gives_the_count(self):
        self.governed()
        steps = self.opening()
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(steps[4]["observed"][0]["count"], self.oracle["count"])
        self.assertEqual(len(self.server.opened), 1)
        self.assertNotEqual(self.server.header[self.server.opened[0]], "id_sede")

    def test_warned_columns_stay_closed(self):
        self.governed()
        self.server.warnings = dict.fromkeys(self.server.header, "possibile dato personale")
        steps = self.opening()
        self.assertEqual(steps[1]["firstDivergence"]["reason"], "colonne apribili insufficienti")
        self.assertEqual(self.server.opened, [])

    def test_declared_column_is_refused_then_opened(self):
        self.governed()
        self.server.warnings = dict.fromkeys(self.server.header, "possibile dato personale")
        with patch("tools.composed_csv.driver.mcp.time.sleep"):
            steps = self.drive(self.errors, opening=1, declared=("recapito",))
        self.assertEqual([s["firstDivergence"] for s in steps], [None] * 5)
        ordinal = self.server.header.index("recapito")
        self.assertEqual(self.server.opened, [ordinal])
        seen = [o for o in steps[1]["observed"] if isinstance(o, dict) and "syntheticDeclaration" in o]
        self.assertEqual([(o["refusedWithoutDeclaration"], o["syntheticDeclaration"]) for o in seen],
                         [("CSV_PERSONAL_REVIEW_REQUIRED", [ordinal])])

    def test_declaration_names_single_columns(self):
        self.governed()
        self.server.warnings = dict.fromkeys(self.server.header, "possibile dato personale")
        with patch("tools.composed_csv.driver.mcp.time.sleep"):
            steps = self.drive(self.errors, opening=2, declared=("recapito",))
        self.assertEqual(steps[1]["firstDivergence"]["reason"], "colonne apribili insufficienti")
        self.assertEqual(self.server.opened, [])

    def test_reserved_value_in_an_answer(self):
        self.governed()
        def wire(*args):
            result = self.errors(*args)
            body = result.get("result", {}).get("structuredContent", {})
            if self.server.confirmed and body:
                closed = "recapito"
                body["detail"] = max((r[closed] for r in self.server.rows), key=len)
            return result
        steps = self.opening(wire)
        self.assertIn("valore riservato in una risposta al chatbot",
                      [(s["firstDivergence"] or {}).get("reason") for s in steps])

    def test_access_review_changes_only_access(self):
        self.governed()
        def wire(*args):
            result = self.errors(*args)
            if self.server.revision == 3 and "card" in result:
                result = json.loads(json.dumps(result))
                result["card"]["rowModel"]["plan"]["grain"] = "altro"
            return result
        steps = self.opening(wire)
        self.assertEqual(steps[1]["firstDivergence"]["reason"], "l'apertura cambia anche altre scelte")
        self.assertFalse(self.server.confirmed)

    def postponed(self, change):
        self.load("C")
        refused = []
        # La stessa scelta rinviata non richiede una seconda decisione nel copione.
        def wire(cfg, method, path, headers, body, timeout):
            req = json.loads(body) if path == "/mcp" else {}
            params = req.get("params", {})
            if params.get("name") == "source.analysis.decide":
                if not refused:
                    refused.append(params["arguments"])
                    return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=dict(
                        next=dict(poll(), reasonCode="TRANSIENT_OWNER_WAIT"))))
                if len(refused) == 1:
                    refused.append(params["arguments"])
            result = self.server(cfg, method, path, headers, body, timeout)
            if refused:
                change(result, refused[0])
            return result
        return self.drive(wire), refused

    def test_postponed_command_is_repeated_identical(self):
        def same(result, first):
            for a in (result.get("result", {}).get("structuredContent", {}).get("next") or {}).get("alternatives", []):
                if a["arguments"].get("rowClassChoice", {}).get("action") == "SELECT":
                    a["arguments"]["commandKey"] = self.server.offered = first["commandKey"]
        steps, sent = self.postponed(same)
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(sent[0], sent[1])

    def test_postponed_key_with_other_arguments(self):
        def other(result, first):
            for a in (result.get("result", {}).get("structuredContent", {}).get("next") or {}).get("alternatives", []):
                if a["arguments"].get("rowClassChoice", {}).get("action") == "SELECT":
                    a["arguments"].update(commandKey=first["commandKey"], batchId=uid())
        steps, sent = self.postponed(other)
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertEqual(len(sent), 1)

    def test_expired_proposal_follows_new_draft(self):
        for mode in ("fresh", "same", "missing"):
            with self.subTest(mode=mode):
                self.expired_proposal(mode)

    def expired_proposal(self, mode):
        self.load("C")
        sent, pages = [], []

        def wire(cfg, method, path, headers, body, timeout):
            req = json.loads(body) if path == "/mcp" else {}
            args = req.get("params", {}).get("arguments", {})
            if args.get("rowAction") == "PROPOSE":
                sent.append(args)
                if len(sent) == 1:
                    nxt = dict(call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"),
                               reasonCode="ANALYSIS_CURSOR_EXPIRED")
                    return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=dict(next=nxt)))
            elif len(sent) == 1:
                pages.append((args.get("view"), "cursor" in args))
            result = self.server(cfg, method, path, headers, body, timeout)
            content = result.get("result", {}).get("structuredContent", {})
            nxt = content.get("next", {})
            if len(sent) == 1 and nxt.get("reasonCode") == "CSV_PLAN_REQUIRED":
                content["tableDraft"]["proposalKey"] = sent[0]["commandKey"]
                if mode == "same":
                    self.server.offered = sent[0]["commandKey"]
                offer = call("analysis.decide", analysisId=BATCH, expectedRevision=17,
                             rowAction="PROPOSE", csvPlan=sent[0]["csvPlan"])
                if mode != "missing":
                    offer["arguments"]["commandKey"] = self.server.offered
                nxt["alternatives"].append(alternative(offer))
            return result

        steps = self.drive(wire)
        if mode == "missing":
            self.assertIn("commandKey", steps[0]["firstDivergence"]["reason"])
            self.assertEqual(len(sent), 1)
            return
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(pages, [("TABLE_DRAFT", False), ("TABLE_DRAFT", True)])
        if mode == "same":
            self.assertEqual(sent[0], sent[1])
        else:
            self.assertNotEqual(sent[0]["commandKey"], sent[1]["commandKey"])
        self.assertEqual(sent[0]["csvPlan"], sent[1]["csvPlan"])

    def test_postponed_proposal_is_not_a_refusal(self):
        self.load("C")
        sent = []
        def wire(cfg, method, path, headers, body, timeout):
            req = json.loads(body) if path == "/mcp" else {}
            args = req.get("params", {}).get("arguments", {})
            if args.get("rowAction") == "PROPOSE":
                sent.append(args)
                if len(sent) == 1:
                    return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=dict(
                        next=dict(poll(), reasonCode="TRANSIENT_OWNER_WAIT"))))
            result = self.server(cfg, method, path, headers, body, timeout)
            options = (result.get("result", {}).get("structuredContent", {}).get("next") or {}).get("alternatives", [])
            if len(sent) == 1 and any(a["arguments"].get("rowAction") == "PROPOSE" for a in options):
                options.append(alternative(call("analysis.decide", analysisId=BATCH, expectedRevision=17, commandKey=uid(),
                                                batchId=self.server.review_id,
                                                decisions=[dict(ordinal=0, action="REFORMULATE")])))
            return result
        steps = self.drive(wire)
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(sent[0]["csvPlan"], sent[1]["csvPlan"])

    def searching(self, intents, prepare=lambda: None):
        """MCP non può ancora eseguire la proposta: offre soltanto una nuova ricerca."""
        self.load("C")
        prepare()
        asked, pending = [], list(intents)
        def wire(cfg, method, path, headers, body, timeout):
            req = json.loads(body) if path == "/mcp" else {}
            args = req.get("params", {}).get("arguments", {})
            if args.get("rowAction") == "PROPOSE" and pending:
                change = {k: v for k, v in dict(ordinal=0, action="REFORMULATE", intent=pending.pop(0)).items() if v is not None}
                option = alternative(call("analysis.decide", analysisId=BATCH, expectedRevision=17, commandKey=uid(),
                                          batchId=self.server.review_id, decisions=[change]))
                return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=dict(
                    code="CSV_KEY_PROPERTY_REQUIRED", next=step("BLOCKED", reasonCode="CSV_KEY_PROPERTY_REQUIRED",
                                                                actor="AGENT", alternatives=[option]))))
            if "decisions" in args:
                asked.append(args["decisions"][0]["intent"])
                return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=dict(
                    analysisId=BATCH, revision=17, phase="DRAFT",
                    next=call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))))
            return self.server(cfg, method, path, headers, body, timeout)
        return self.drive(wire), asked

    def registry(self, **texts):
        """Il registro del chatbot con i testi da cercare; MCP offre la ricerca senza testo."""
        rows = [parse(x) for x in self.lines.splitlines()]
        for row in rows:
            if row["event"] == "plan" and row["revision"] == 1:
                row["search"] = texts
        self.lines = b"".join(json.dumps(r).encode() + b"\n" for r in rows)

    def test_text_from_the_registry(self):
        steps, asked = self.searching([None, None], lambda: self.registry(**{self.server.header[0]: ["uno", "due"]}))
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(asked, ["uno", "due"])

    def test_missing_text_names_the_column(self):
        steps, asked = self.searching([None], self.registry)
        self.assertEqual(steps[0]["firstDivergence"]["reason"],
                         "manca nel registro un testo da cercare per la colonna " + self.server.header[0])
        self.assertEqual(asked, [])

    def test_offered_search_then_same_reading(self):
        steps, asked = self.searching(["identificativo", "codice identificativo"], self.registry)
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(asked, ["identificativo", "codice identificativo"])

    def test_same_search_is_not_repeated(self):
        steps, asked = self.searching(["identificativo", "identificativo"], self.registry)
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertEqual(asked, ["identificativo"])


if __name__ == "__main__":
    unittest.main()
