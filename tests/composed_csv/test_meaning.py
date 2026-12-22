import io
import json
import unittest
from unittest.mock import Mock

import test_driver
from fake_server import BATCH
from tools.composed_csv.driver.common import Divergence
from tools.composed_csv.driver.decisions import Decisions, NoFitBlocked
from tools.composed_csv.driver.evidence import Report, check_meanings
from tools.composed_csv.driver.mcp import DECIDE, READ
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

    def test_equivalent_name_is_accepted_and_unrelated_one_is_not(self):
        plan = dict(groups=[], leaves=[dict(field="denominazione", action="INCLUDE",
                                            target=dict(propertyIri="urn:x", role="ATTRIBUTE", label=None))])
        items = [dict(name="denominazione", disposition={})]
        for label, accepted in (("Nome", True), (SCOPUS, False)):
            plan["leaves"][0]["target"]["label"] = label
            args = plan, items, {"denominazione": "denominazione"}, {}, {}, True
            if accepted:
                check_meanings(*args, same={"denominazione": ["nome"]})
            with self.assertRaises(Divergence):
                check_meanings(*args)

    def test_excluded_column_reopened_as_key(self):
        self.labelled_draft()
        self.server.published[0] = None
        steps = self.drive()
        self.assertEqual(steps[-1]["outcome"], "PASS", [s["firstDivergence"] for s in steps])
        self.assertEqual(self.server.reopened, [0])
        self.assertIn("codice_plesso", steps[0]["columns"]["excluded"])
        self.assertEqual(steps[1]["columns"]["localKeys"], ["codice_plesso"])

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
        # Senza etichette e senza una scelta richiesta da MCP il significato non è provato, né smentito.
        self.server.labels.clear()
        steps = self.drive()
        self.assertEqual(steps[0]["meaning"]["status"], "NON ESEGUITO")
        self.assertTrue(steps[0]["meaning"]["unavailable"])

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

    def test_accommodation_single_unit(self):
        self.load("B")
        self.doc["limits"]["requests"] = 150
        self.server.no_fit = {2, 3, 4, 5}
        steps = self.drive()
        self.assertEqual(steps[-1]["outcome"], "PASS", [s["firstDivergence"] for s in steps])
        for result in steps[:2]:
            self.assertEqual(result["singleUnit"]["fields"], ["tipologia"])
            self.assertEqual(set(result["columns"]["excluded"]), set(self.server.header[2:]))
            self.assertIn("nome", result["meaning"]["verified"])
            self.assertIn("numero di posti letto", result["columns"]["excluded"]["posti_letto"])
        self.assertEqual(steps[3]["expectedCounts"]["represented"], self.oracle["rows"])
        for i in range(2, 6):
            changes = [d for d in self.server.no_fit_commands if d["ordinal"] == i]
            self.assertEqual(changes[-1]["action"], "EXCLUDE")
            self.assertEqual([d["intent"] for d in changes[:-1]],
                             json.loads(self.lines.splitlines()[1])["search"][self.server.header[i]])

    def test_places_reformulate(self):
        self.load("C")
        self.doc["limits"]["requests"] = 150
        self.server.class_query = "punto di interesse"
        self.server.no_fit = {0, 1, 4}
        self.server.local_key = "id_sede"
        steps = self.drive()
        self.assertEqual(steps[-1]["outcome"], "PASS", [s["firstDivergence"] for s in steps])
        self.assertEqual(self.server.class_queries, ["luogo culturale", "museo", "punto di interesse"])
        columns = steps[0]["columns"]
        self.assertEqual(columns["localKeys"], ["id_sede"])
        self.assertEqual(columns["excluded"]["specie"], "Astenersi se la categoria non è verificabile.")
        self.assertIn("intitolazione", columns["published"])

    def test_exhausted_classes(self):
        self.load("C")
        self.server.class_query = "mai"
        steps = self.drive()
        self.assertEqual(steps[0]["outcome"], "BLOCKED", steps[0]["firstDivergence"])
        self.assertEqual(self.server.class_queries, json.loads(self.lines.splitlines()[0])["search"])
        self.assertFalse(self.server.chosen)

    def test_only_key(self):
        for local in (True, False):
            self.load("B")
            self.server.labels[0] = "Codice della struttura ricettiva"
            if local:
                self.server.local_key = "codice_struttura"
            self.server.published = dict.fromkeys(range(1, 6))
            steps = self.drive()
            self.assertEqual(steps[0]["meaning"]["status"], "FAIL")
            self.assertIn("oltre alla chiave", steps[0]["firstDivergence"]["reason"])

    def test_only_exclusions(self):
        plan = dict(groups=[], leaves=[dict(field="x", action="EXCLUDE", reason="Nessun termine")])
        report = {}
        with self.assertRaisesRegex(Divergence, "oltre alla chiave"):
            check_meanings(plan, [{}], {}, {}, report, False)
        self.assertEqual(report["meaning"]["status"], "FAIL")

    def test_key_cannot_be_excluded_by_meaning(self):
        self.load("C")
        self.server.meaning_rounds = {2: [[]]}
        result = self.drive()[0]
        self.assertEqual(result["outcome"], "BLOCKED")
        self.assertIn("chiave non escludibile", result["firstDivergence"]["reason"])
        self.assertFalse(self.server.meaning_commands)

    def test_incompatible_groups(self):
        self.load("B")
        choices = list(map(json.loads, self.lines.splitlines()))
        choices[1]["csvPlan"]["groups"][1]["key"] = ["nome"]
        self.lines = b"".join(json.dumps(c).encode() + b"\n" for c in choices)
        self.server.published[2] = None
        result = self.drive()[0]
        self.assertEqual(result["outcome"], "BLOCKED")
        self.assertIn("chiave comuni", result["firstDivergence"]["reason"])
        self.assertFalse(self.server.commands)

    def test_exclusion_pages(self):
        def option(key, ordinal):
            return dict(tool=DECIDE, arguments=dict(commandKey=key, expectedRevision=17,
                        decisions=[dict(ordinal=ordinal, action="EXCLUDE")]))

        for conflict in (False, True):
            flow = Flow(Mock(tools={DECIDE, READ}, report=Report()), "x.csv", self.raw,
                        None, self.notes, self.oracle, None)
            flow.items = [dict(ordinal=i, name=n) for i, n in enumerate(["id", "x", "y"])]
            flow.reading = dict(key=["id"], fields={})
            flow.taken = dict(meaning={"x": "nome", "y": "indirizzo"})
            flow.revision = 1
            page = dict(view="ROW_MODEL", offset=8)
            first = [option("a", 1), dict(tool=READ, arguments=page)]
            self.assertEqual(flow.choose(first, "NO_FIT_CANDIDATE"), (READ, page))
            last = [option("b" if conflict else "a", 1), option("c", 2)]
            if conflict:
                with self.assertRaisesRegex(NoFitBlocked, "comandi diversi"):
                    flow.choose(last, "NO_FIT_CANDIDATE")
            else:
                _, args = flow.choose(last, "NO_FIT_CANDIDATE")
                self.assertEqual(args["commandKey"], "a")
                self.assertEqual([d["ordinal"] for d in args["decisions"]], [1])
