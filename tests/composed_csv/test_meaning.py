import io
import json
import unittest
from unittest.mock import Mock

import test_driver
from fake_server import BATCH
from tools.composed_csv.driver.decisions import Decisions
from tools.composed_csv.driver.evidence import Report
from tools.composed_csv.driver.mcp import DECIDE
from tools.composed_csv.driver.review_flow import Flow

SCOPUS = "identificativo affiliazione in Scopus"


def candidate(ref, label, definition=""):
    return dict(termRef="urn:" + ref, assessRef="fit-" + ref, label=label, definition=definition)


class MeaningTests(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp
    load = test_driver.DriverTests.load
    cfg = test_driver.DriverTests.cfg
    drive = test_driver.DriverTests.drive
    fake_material = test_driver.DriverTests.fake_material

    def labelled_draft(self):
        self.server.labels = {1: "Denominazione", 2: "Denominazione del comune",
                              3: "Indirizzo completo", 4: "Codice di avviamento postale",
                              5: "Grado di istruzione"}

    def test_choice_and_independent_check(self):
        self.labelled_draft()
        self.server.meaning_rounds[0] = [[candidate("bad", SCOPUS),
                                          candidate("good", "Codice", "Codice meccanografico del plesso.")]]
        steps = self.drive()
        self.assertEqual(steps[-1]["outcome"], "PASS", [s["firstDivergence"] for s in steps])
        self.assertEqual(self.server.meaning_commands[0]["decisions"][0]["assessRef"], "fit-good")
        self.assertIn("codice_plesso", steps[0]["meaning"]["verified"])

    def test_none_then_exclude(self):
        self.labelled_draft()
        self.server.labels[0] = "Codice meccanografico del plesso"
        self.server.meaning_rounds[4] = [[candidate("bad", SCOPUS)], []]
        steps = self.drive()
        self.assertEqual(steps[-1]["outcome"], "PASS", [s["firstDivergence"] for s in steps])
        first, last = [c["decisions"][0] for c in self.server.meaning_commands]
        self.assertEqual((first["action"], first["intent"]), ("REFORMULATE", "codice di avviamento postale"))
        self.assertEqual(last["action"], "EXCLUDE")

    def test_mixed_and_next_intent(self):
        self.labelled_draft()
        self.server.meaning_rounds = {
            0: [[candidate("bad", SCOPUS)], [candidate("good", "Codice meccanografico del plesso")]],
            1: [[candidate("name", "Denominazione")]],
            4: [[candidate("wrong", "Numero di telefono")]],
        }
        original = self.server.meaning_page

        def page(draft):
            step = original(draft)
            draft["items"][0]["searchedIntents"] = ["Codice meccanografico"]
            return step

        self.server.meaning_page = page
        steps = self.drive()
        self.assertEqual(steps[-1]["outcome"], "PASS", [s["firstDivergence"] for s in steps])
        changes = self.server.meaning_commands[0]["decisions"]
        self.assertEqual([c["action"] for c in changes], ["REFORMULATE", "ADOPT", "EXCLUDE"])
        self.assertEqual(changes[0]["intent"], "identificativo")

    def test_wrong_term_after_correct_decision(self):
        self.labelled_draft()
        self.server.meaning_rounds[0] = [[candidate("bad", SCOPUS),
                                          candidate("good", "Codice meccanografico del plesso")]]
        original = self.server.record_meanings

        def substitute(args):
            result = original(args)
            self.server.published[0] = "urn:bad"
            return result

        self.server.record_meanings = substitute
        steps = self.drive()
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertIn(SCOPUS, steps[0]["firstDivergence"]["reason"])

    def test_legacy_wrong_label(self):
        self.server.labels[0] = SCOPUS
        steps = self.drive()
        self.assertEqual(steps[0]["outcome"], "ERROR")
        for text in ("codice_plesso", SCOPUS, "codice meccanografico del plesso"):
            self.assertIn(text, steps[0]["firstDivergence"]["reason"])

    def test_legacy_missing(self):
        steps = self.drive()
        self.assertEqual(steps[0]["meaning"]["status"], "NON ESEGUITO")

    def test_multiple_pages(self):
        names = [f"campo{i}" for i in range(10)]
        self.server.header = names
        self.server.chosen = True
        self.server.meaning_rounds = {i: [[candidate(name, name)]] for i, name in enumerate(names)}
        choice = dict(event="plan", revision=1, meaning={n: n for n in names}, csvPlan={})
        gateway = Mock(tools={DECIDE}, report=Report(), limits={"lineBytes": 32768})
        flow = Flow(gateway, "A.csv", self.raw, Decisions(io.BytesIO(json.dumps(choice).encode())),
                    self.notes, self.oracle, None)
        for size in (8, 2):
            page = self.server.page({})
            flow.draft = page["tableDraft"]
            flow.items = flow.draft["items"]
            tool, args = flow.follow(page["next"])
            self.assertEqual((tool, args["analysisId"], len(args["decisions"])), (DECIDE, BATCH, size))
            self.server.record_meanings(args)
        self.assertFalse(self.server.meaning_rounds)
