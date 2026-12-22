import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from datasets.generate import generate
from fake_server import BASE, TRAP, StrictServer, step
from tools.composed_csv.driver.__main__ import main
from tools.composed_csv.driver.common import Divergence, canonical, config, parse
from tools.composed_csv.driver.decisions import Decisions, NoFitBlocked
from tools.composed_csv.driver.mcp import DECIDE, READ, WAIT, PLAN
from tools.composed_csv.driver.evidence import Report
from tools.composed_csv.driver.mcp import Gateway, https
from tools.composed_csv.driver.review_flow import Flow, run


class DriverTests(unittest.TestCase):
    def setUp(self):
        self.sleep = self.enterContext(patch("tools.composed_csv.driver.review_flow.time.sleep"))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.files = self.root / "datasets"
        generate(self.files, 12)
        self.doc = dict(gateway=BASE, model="test", caFile="unused", bearerFile="bearer",
                        reviewCookieFile="review", upload={"pickerCookieFile": "picker"},
                        limits=dict(requests=60, seconds=60, timeout=5, responseBytes=1000000,
                                    lineBytes=32768, csvBytes=10485760))
        self.view = io.BytesIO()
        self.load("A")

    def test_deferred_wait_advances_only_same_analysis_draft(self):
        flow = Flow(Mock(), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.observe(dict(analysisId="a", phase="ROW_CLASSES", revision=17), dict(action="POLL"), {}, tool=PLAN)
        flow.observe({}, dict(action="POLL", reasonCode="TRANSIENT_OWNER_WAIT"), {}, tool=WAIT)
        self.assertEqual(flow.draft_revision, 17)
        args = dict(analysisId="a", view="TABLE_DRAFT")
        step = dict(action="CALL_TOOL", tool=READ, arguments=args, reasonCode="ANALYSIS_NEXT_PAGE")
        draft = dict(analysisId="a", revision=20, tableReviewId="r", profileRef=flow.unit, catalogHash="a"*64)
        obs = dict(analysisId="a", phase="CLASS_CHOICE", revision=20, tableDraft=draft)
        with self.assertRaises(Divergence):
            flow.observe(obs, dict(step, arguments=dict(args, analysisId="b")), {}, tool=WAIT)
        flow.observe(obs, step, {}, tool=WAIT)
        self.assertEqual((flow.draft_revision, flow.revision), (20, 0))
        for change in (dict(analysisId="b"), dict(revision=19)):
            with self.assertRaises(Divergence):
                flow.observe(dict(analysisId="a", phase="DRAFT", revision=21) | change, {}, args)
        with self.assertRaises(Divergence):
            flow.observe(dict(obs, revision=21, tableDraft=dict(draft, revision=21)), {}, dict(args, cursor="c"))

    def test_a_092044_corrected_model_returns_to_independent_draft(self):
        flow = Flow(Mock(), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.refs["analysisId"] = "a"
        flow.revision = flow.model_revision = 1
        flow.draft_revision = 69
        model = dict(analysisId="a", view="ROW_MODEL", expectedRevision=1)
        read = dict(analysisId="a", view="TABLE_DRAFT")
        step = dict(action="CALL_TOOL", tool=READ, arguments=read, reasonCode="ANALYSIS_NEXT_PAGE")
        flow.before(READ, model)
        flow.observe(dict(analysisId="a", station="PROPOSE", revision=1), step, model)
        flow.before(READ, read)
        draft = dict(tableReviewId="r", profileRef=None, catalogHash="a"*64, revision=70)
        obs = dict(analysisId="a", revision=70, tableDraft=draft)
        flow.observe(obs, step, read)
        self.assertEqual((flow.model_revision, flow.draft_revision), (1, 70))
        for revision, args in [(69, read), (71, dict(read, cursor="c"))]:
            with self.assertRaisesRegex(Divergence, "osservazione di altra revisione"):
                flow.observe(dict(obs, revision=revision, tableDraft=dict(draft, revision=revision)), step, args)
        flow.observe(dict(analysisId="a", phase="TABLE_DRAFT", revision=71), step, {}, tool=DECIDE)
        with self.assertRaisesRegex(Divergence, "osservazione di altra revisione"):
            flow.observe(dict(obs, revision=72, tableDraft=dict(draft, revision=72)), step, read)

    def test_b_161210_wait_may_still_see_the_revision_opened_in_ths(self):
        flow = Flow(Mock(), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.revision = flow.model_revision = 3
        flow.opened_from = 2
        stale = dict(analysisId="a", revision=2, revisionScope="ROW_MODEL")
        poll = dict(action="POLL", reasonCode="ANALYSIS_RUNNING")
        flow.observe(stale, poll, {}, tool=WAIT)
        self.assertEqual(flow.model_revision, 3)
        for obs, step, tool in ((dict(stale, revision=1), poll, WAIT), (stale, poll, READ),
                                (stale, dict(action="WAIT_FOR_HUMAN", reasonCode="CSV_REVIEW_WAIT"), WAIT)):
            with self.assertRaisesRegex(Divergence, "osservazione di altra revisione"):
                flow.observe(obs, step, dict(analysisId="a", view="ROW_MODEL"), tool=tool)
        flow.observe(dict(stale, revision=3), poll, {}, tool=WAIT)
        with self.assertRaisesRegex(Divergence, "osservazione di altra revisione"):
            flow.observe(stale, poll, {}, tool=WAIT)

    def test_a_092947_poll_then_wait_returns_to_model(self):
        flow = Flow(Mock(), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.revision = 2
        flow.model_revision = 1
        flow.draft_revision = 74
        decide = dict(analysisId="a", expectedRevision=74, rowAction="PROPOSE", commandKey="k")
        flow.before(DECIDE, decide)
        poll = dict(action="POLL", reasonCode="ANALYSIS_RUNNING", tool="ouf.wait")
        flow.observe(dict(analysisId="a", phase="RUNNING", revision=75), poll, decide, tool=DECIDE)
        read = dict(analysisId="a", view="ROW_MODEL", expectedRevision=1)
        nxt = dict(action="CALL_TOOL", tool=READ, reasonCode="ANALYSIS_NEXT_PAGE", arguments=read)
        flow.before("ouf.wait", {})
        flow.observe(dict(analysisId="a", station="VERIFY", revision=1), nxt, {}, tool=WAIT)
        self.assertEqual((flow.draft_revision, flow.model_revision), (75, 1))
        with self.assertRaises(Divergence):
            flow.before(DECIDE, decide)
        with self.assertRaises(Divergence):
            flow.before(READ, dict(read, expectedRevision=0))

    def test_banco_a_revision_replays(self):
        # Estratti da esito.mcp.jsonl e registro.jsonl. Stazione e fase da
        # esito.json per rpcId. Ultimo next ricostruito da csv.go:130.
        cases = json.loads(Path(__file__).with_name("banco_a_revisions.json").read_bytes())
        for name, end in (("A-092044", 70), ("A-092947", 75), ("A-094153", 73)):
            with self.subTest(session=name):
                case = cases[name]
                first, correction = case["plans"]
                flow = Flow(Mock(resuming=False), "A.csv", self.raw, None, self.notes, None, None)
                flow.revision = first["revision"]
                rows = case["exchanges"]
                for i, row in enumerate(rows):
                    tool = row["operation"]
                    args = dict(analysisId="a") if tool != WAIT else {}
                    args.update({k: row[k] for k in ("view", "expectedRevision", "cursor") if k in row})
                    if tool == DECIDE:
                        self.assertNotEqual(first["key"], correction["key"])
                        flow.revision = correction["revision"]
                        args.update(commandKey="search", decisions=[dict(action="REFORMULATE")])
                        flow.searching = args.copy()
                    flow.before(tool, args)
                    obs = dict(analysisId="a", **{k: row[k] for k in ("revision", "phase", "station", "status")
                                                  if k in row})
                    if args.get("view") == "TABLE_DRAFT":
                        obs["tableDraft"] = dict(tableReviewId="r", profileRef=None, catalogHash="a"*64,
                                                 rowClass={}, revision=row["revision"])
                    step = dict(action=row["action"], reasonCode=row["reasonCode"])
                    if row["action"] == "CALL_TOOL":
                        following = rows[i+1] if i+1 < len(rows) else {"view": "TABLE_DRAFT"}
                        step.update(tool=READ, arguments=dict(analysisId="a", view=following["view"]))
                    flow.observe(obs, step, args, tool=tool)
                self.assertEqual((flow.model_revision, flow.draft_revision), (1, end))
                if tool == WAIT:
                    # La pagina successiva deve ancora rispettare la revisione della bozza.
                    with self.assertRaisesRegex(Divergence, "altra revisione"):
                        flow.observe(dict(analysisId="a", revision=end-1), {}, step["arguments"])

    def test_wait_scope_is_independent_of_next_view(self):
        flow = Flow(Mock(), "A.csv", self.raw, None, self.notes, None, None)
        flow.model_revision, flow.draft_revision = 1, 73
        step = dict(action="CALL_TOOL", tool=READ, arguments=dict(analysisId="a", view="TABLE_DRAFT"))
        obs = dict(analysisId="a", revisionScope="ROW_MODEL", revision=2)
        flow.observe(obs, step, {}, tool=WAIT)
        self.assertEqual((flow.model_revision, flow.draft_revision), (2, 73))
        with self.assertRaises(Divergence):
            flow.observe(dict(obs, revision=1), step, {}, tool=WAIT)
        with self.assertRaises(Divergence):
            flow.observe(dict(analysisId="a", revision=1), dict(action="POLL"), {}, tool=WAIT)

    def test_analysis_poll_advances_independently_of_pages(self):
        flow = Flow(Mock(), "A.csv", self.raw, None, self.notes, self.oracle, None)
        args = dict(analysisId="a", view="STATUS", expectedRevision=80)
        flow.before(READ, args)
        flow.observe(dict(analysisId="a", revision=81), dict(action="POLL"), args)
        flow.before(READ, dict(args, view="TABLE_DRAFT", expectedRevision=3))
        self.assertEqual((flow.analysis_revision, flow.draft_revision), (81, 3))
        with self.assertRaises(Divergence):
            flow.before(READ, args)

    def test_class_poll_stops_on_manual_wait_block(self):
        flow = Flow(Mock(tools={DECIDE, "ouf.wait"}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        poll = dict(action="POLL", reasonCode="ANALYSIS_RUNNING", tool="ouf.wait", arguments={"ref": "private"})
        self.assertEqual(flow.follow(poll), ("ouf.wait", poll["arguments"]))
        manual = dict(action="WAIT_FOR_HUMAN", reasonCode="WAIT_RESOURCE_CHANGED", userMessage="private")
        with patch("sys.stderr", new_callable=io.StringIO) as stderr:
            with self.assertRaisesRegex(Divergence, "MCP BLOCKED WAIT_RESOURCE_CHANGED"):
                flow.follow(dict(action="BLOCKED", reasonCode="WAIT_RESOURCE_CHANGED",
                                 actor="OPERATOR", alternatives=[manual]))
        self.assertIn("WAIT_FOR_HUMAN", stderr.getvalue())
        self.assertNotIn("private", stderr.getvalue())

    def test_key_search_before_local_or_exhaustion(self):
        for outcome in ("PROPOSE", "PROPOSE_LOCAL", "exhausted"):
            with self.subTest(outcome=outcome):
                choice = parse(self.lines.splitlines()[1])
                flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
                flow.report.current = {"observed": []}
                flow.items = [dict(ordinal=n, name=name) for n, name in enumerate(self.server.header)]
                flow.taken, flow.revision, flow.local_answer = choice, 1, choice["localKey"]
                plan = flow.reading = dict(choice["csvPlan"], fields={"ordine": {"reason": "Astensione"}})
                base = dict(analysisId="a", batchId="b", expectedRevision=17)
                other = dict(tool=DECIDE, arguments=dict(base, commandKey="c", rowClassChoice=dict(action="ABSTAIN")))
                search = dict(tool=DECIDE, arguments=dict(base, commandKey="s",
                              decisions=[dict(ordinal=5, action="REFORMULATE")]))
                options = [other, search]
                first, second = choice["search"]["ordine"]
                choice["search"]["ordine"].insert(1, "  ORDINE  DI SCUOLA ")
                _, args = flow.choose(options, "NO_FIT_CANDIDATE")
                self.assertEqual(args["decisions"], [dict(ordinal=5, action="REFORMULATE", intent=first)])
                if outcome == "exhausted":
                    _, args = flow.choose(options, "NO_FIT_CANDIDATE")
                    self.assertEqual(args["decisions"][0]["intent"], second)
                    with self.assertRaisesRegex(NoFitBlocked, "testi di ricerca esauriti per ordine"):
                        flow.choose(options, "NO_FIT_CANDIDATE")
                    continue
                local = dict(analysisId="a", expectedRevision=18, commandKey="k", rowAction=outcome)
                if outcome == "PROPOSE":
                    target = dict(node="record", role="LOCAL_KEY", direction="FORWARD")
                    local["csvPlan"] = dict(plan, fields={"ordine": dict(target=target)})
                options.append(dict(tool=DECIDE, arguments=local))
                self.assertEqual(flow.choose(options, "CSV_KEY_PROPERTY_REQUIRED"),
                                 (DECIDE, dict(local, csvPlan=local.get("csvPlan", plan))))
                self.assertEqual(flow.revision, 1)

    def test_no_fit_then_local_compound_key(self):
        choice = parse(self.lines.splitlines()[1])
        del choice["csvPlan"]["fields"]["ordine"]  # Registro precedente alla scelta locale esplicita.
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=n, name=name) for n, name in enumerate(self.server.header)]
        flow.taken, flow.reading, flow.revision = choice, choice["csvPlan"], 1
        flow.local_answer = choice["localKey"]
        exclude = dict(tool=DECIDE, reasonCode="NO_FIT_CANDIDATE",
                       arguments=dict(expectedRevision=17, decisions=[dict(ordinal=0, action="EXCLUDE")]))
        search = dict(tool=DECIDE, arguments=dict(expectedRevision=17,
                      decisions=[dict(ordinal=5, action="REFORMULATE")]))
        flow.searched = {(5, text) for text in choice["search"]["ordine"]}
        _, args = flow.choose([search, exclude])
        self.assertEqual(args["decisions"], [dict(ordinal=0, action="EXCLUDE", reason="Codice interno, non pubblicato")])
        plan = choice["csvPlan"]
        self.assertEqual(plan["key"], ["denominazione", "ordine"])
        self.assertNotIn("ordine", choice["noFit"])
        self.assertEqual(choice["noFit"]["comune"]["action"], "link")
        fields = dict(plan["fields"], ordine=dict(target=dict(role="LOCAL_KEY", node="record", direction="FORWARD")))
        local = dict(tool=DECIDE, arguments=dict(commandKey="k", rowAction="PROPOSE", csvPlan=dict(plan, fields=fields)))
        self.assertEqual(flow.choose([search, local]), (DECIDE, local["arguments"]))
        self.assertEqual(flow.revision, 1)
        self.assertNotIn("codice_plesso", parse(self.lines.splitlines()[2])["noFit"])

    def test_every_layout_has_meanings_and_queries(self):
        for stem, oracle in parse((self.files / "expected.json").read_bytes()).items():
            for line in (self.files / (stem + ".jsonl")).read_bytes().splitlines()[1:]:
                plan = parse(line)
                for name in oracle["logical"]:
                    self.assertTrue(plan["meaning"][name])
                    self.assertIn(plan["meaning"][name], plan["search"][name])

    def test_term_priority_and_consent(self):
        flow = Flow(Mock(tools={DECIDE}, report=Report()), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=1, name="campo")]
        flow.reading = dict(key=["id"], fields={})
        flow.revision = 1
        flow.taken = dict(search={"campo": ["descrizione"]})
        def option(action, **kw):
            return dict(tool=DECIDE, arguments=dict(expectedRevision=81,
                        decisions=[dict(ordinal=1, action=action, **kw)]))
        exclude = option("EXCLUDE")
        search = option("REFORMULATE")
        adopt = option("ADOPT", assessRef="fit")
        code = "CSV_TERM_UNVERIFIABLE"
        self.assertEqual(flow.choose([exclude, search, adopt], code)[1], adopt["arguments"])
        self.assertEqual(flow.choose([exclude, search], code)[1]["decisions"][0]["intent"], "descrizione")
        with self.assertRaisesRegex(NoFitBlocked, "testi esauriti"):
            flow.choose([exclude, search], code)
        flow.taken["noFit"] = {"campo": dict(action="exclude", reason="facoltativo")}
        flow.reading["key"] = ["campo"]
        with self.assertRaises(NoFitBlocked):
            flow.choose([exclude], code)
        flow.reading["key"] = ["id"]
        self.assertEqual(flow.choose([exclude], code)[1]["decisions"][0]["reason"], "facoltativo")

    def test_term_journal_across_pages(self):
        report = Report()
        report.exchange(READ, "MCP", "driver", "rpc1")
        item = dict(ordinal=1, name=TRAP, disposition=dict(publicationRef=dict(semanticId="urn:old"),
                    alternatives=[dict(assessRef="fit", termRef="urn:new")]))
        report.mcp_response({}, dict(tableDraft=dict(items=[item])), {})
        report.exchange(READ, "MCP", "driver", "rpc2")
        option = dict(tool=DECIDE, userMessage=TRAP, arguments=dict(decisions=[
            dict(action="ADOPT", ordinal=1, assessRef="fit", reason=TRAP)]))
        report.mcp_response(dict(cursor="next"), dict(tableDraft=dict(items=[])),
                            dict(reasonCode="CSV_TERM_UNVERIFIABLE", alternatives=[option]))
        entry = report.current["exchanges"][-1]
        self.assertEqual(entry["termAlternatives"], [dict(ordinal=1, action="ADOPT", assessRef="fit",
                                                         termUri="urn:old", alternativeUri="urn:new")])
        self.assertNotIn(TRAP, json.dumps(entry))

    def test_unverifiable_search_resumes_saved_plan(self):
        from tools.composed_csv.driver.common import fingerprint
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=n, name=name, disposition=dict(kind="OPEN"))
                      for n, name in enumerate(self.server.header)]
        flow.draft = dict(rowClass=dict(classRef="school"), revision=69)
        flow.report.current = {"observed": []}
        flow.items[1]["disposition"] = dict(kind="PUBLISHED", publicationRef=dict(semanticId="name"))
        flow.again = parse(self.lines.splitlines()[1])
        del flow.again["csvPlan"]["fields"]["ordine"]  # Simula la conferma compatta PROPOSE_LOCAL.
        _, proposed = flow.propose([dict(commandKey="p")], [])
        del proposed["csvPlan"]["fields"]["indirizzo"]["dependsOn"]
        flow.choose([dict(tool=DECIDE, arguments=dict(commandKey="k", rowAction="PROPOSE_LOCAL"))])
        target = dict(node="record", role="LOCAL_KEY", direction="FORWARD")
        reading = dict(proposed["csvPlan"], fields=dict(proposed["csvPlan"]["fields"], ordine=dict(target=target)))
        search = dict(tool=DECIDE, arguments=dict(expectedRevision=69,
                      decisions=[dict(ordinal=1, action="REFORMULATE")]))
        self.assertEqual(flow.choose([search], "CSV_TERM_UNVERIFIABLE")[1]["expectedRevision"], 69)
        flow.draft.update(revision=70, proposalKey="next")
        ref = dict(grain="Piano conservato. Invia questo riferimento senza modificarlo.",
                   key=["csvPlan"], reason=fingerprint(reading))
        resume = dict(tool=DECIDE, arguments=dict(rowAction="PROPOSE", expectedRevision=70,
                      commandKey="next", csvPlan=ref))
        other = dict(tool=DECIDE, arguments=dict(resume["arguments"], csvPlan=dict(ref, reason=fingerprint({}))))
        with self.assertRaises(Divergence):
            flow.choose([other], "CSV_PLAN_REQUIRED")
        self.assertEqual(flow.choose([other, resume], "CSV_PLAN_REQUIRED"), (DECIDE, resume["arguments"]))
        self.assertEqual(flow.reading, reading)
        self.assertEqual(flow.revision, 1)

    def test_local_key_skipped_and_record_search_exhausted(self):
        choice = parse(self.lines.splitlines()[1])
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.report.current = {"observed": []}
        flow.items = [dict(ordinal=n, name=name, disposition=dict(kind="OPEN"))
                      for n, name in enumerate(self.server.header)]
        flow.draft = dict(rowClass=dict(classRef="school"))
        flow.again = choice
        search = dict(expectedRevision=94, decisions=[dict(ordinal=n, action="REFORMULATE") for n in (1, 5)])
        for text in choice["search"]["denominazione"]:
            _, args = flow.propose([dict(commandKey="p")], [search])
            self.assertEqual(args["decisions"], [dict(ordinal=1, action="REFORMULATE", intent=text)])
        with self.assertRaisesRegex(NoFitBlocked, "CSV_RECORD_PROPERTY_REQUIRED: testi esauriti per denominazione$"):
            flow.choose([dict(tool=DECIDE, arguments=search)], "CSV_RECORD_PROPERTY_REQUIRED")
        self.assertEqual(flow.reading["fields"]["ordine"],
                         dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD")))
        self.assertNotIn("ordine", parse(self.lines.splitlines()[2])["csvPlan"]["fields"])

    def test_exam_a_local_key_after_exclusions(self):
        choice = parse(self.lines.splitlines()[1])
        del choice["csvPlan"]["fields"]["ordine"]  # MCP propone la chiave dopo le esclusioni.
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=n, name=name, disposition=dict(kind="OPEN"))
                      for n, name in enumerate(self.server.header)]
        flow.draft = dict(rowClass=dict(classRef="school"))
        flow.again = choice
        _, proposed = flow.propose([dict(commandKey="p")], [])
        plan = proposed["csvPlan"]
        for revision, ordinals in enumerate(([0], [2, 3, 4]), 17):
            exclude = dict(tool=DECIDE, reasonCode="NO_FIT_CANDIDATE",
                           arguments=dict(expectedRevision=revision, decisions=[
                               dict(ordinal=n, action="EXCLUDE") for n in ordinals]))
            _, args = flow.choose([exclude])
            self.assertEqual([d["ordinal"] for d in args["decisions"]], ordinals)
        street = plan["fields"]["indirizzo"]
        self.assertEqual(street["dependsOn"], ["comune"])
        target = dict(node="record", role="LOCAL_KEY", direction="FORWARD")
        fields = dict(plan["fields"], indirizzo=dict(reason=street["reason"]), ordine=dict(target=target))
        offer = dict(plan, fields=fields)
        local = dict(tool=DECIDE, arguments=dict(commandKey="k", rowAction="PROPOSE", csvPlan=offer))
        self.assertEqual(flow.choose([local]), (DECIDE, local["arguments"]))
        self.assertEqual(flow.revision, 1)
        from tools.composed_csv.driver.decisions import local_key
        for changed in (dict(offer, fields=dict(fields, cap=dict(reason="altro"))),
                        dict(offer, fields=dict(fields, indirizzo=street)),
                        dict(offer, fields=dict(fields, ordine=dict(target=dict(target, node="other")))),
                        dict(offer, fields={k: v for k, v in fields.items() if k != "comune"}),
                        dict(offer, nodes=[dict(id="other")])):
            with self.assertRaises(Divergence):
                local_key(flow.report, [dict(local["arguments"], csvPlan=changed)],
                          flow.previous_reading, flow.local_answer)

    def test_exam_a_resumed_plan_drops_links_of_earlier_exclusions(self):
        # A-121542: tre colonne escluse nel primo giro, «ordine» dopo la rettifica.
        choice = parse(self.lines.splitlines()[2])
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=n, name=name, disposition=dict(kind="EXCLUDE" if n > 1 else "PUBLISHED"))
                      for n, name in enumerate(self.server.header)]
        flow.draft = dict(rowClass=dict(classRef="school"), revision=78)
        flow.previous_class, flow.proposal_action, flow.revision = "school", "PROPOSE", 1
        flow.previous_reading, flow.again = choice["csvPlan"], choice
        street = choice["csvPlan"]["fields"]["indirizzo"]
        self.assertEqual(street["dependsOn"], ["comune"])
        plan = dict(choice["csvPlan"], fields=dict(choice["csvPlan"]["fields"], indirizzo=dict(reason=street["reason"])))

        def offer(csv_plan):
            return dict(tool=DECIDE, arguments=dict(
                commandKey="k", rowAction="PROPOSE", expectedRevision=78, csvPlan=csv_plan))
        with self.assertRaises(Divergence):
            flow.choose([offer(dict(plan, grain="altro"))], "CSV_PLAN_REQUIRED")
        resumed = offer(plan)
        self.assertEqual(flow.choose([resumed], "CSV_PLAN_REQUIRED"), (DECIDE, resumed["arguments"]))
        self.assertEqual(flow.reading, plan)

    def test_exclusions_remove_nodes_without_columns(self):
        from tools.composed_csv.driver.decisions import after_exclusions
        nodes = [dict(id="sede", parent="record"), dict(id="via", parent="sede"), dict(id="ente", parent="record")]
        plan = dict(nodes=nodes, fields=dict(indirizzo=dict(node="via"), nome=dict(node="ente")))
        self.assertEqual(after_exclusions(plan, {"indirizzo"}),
                         dict(nodes=nodes[2:], fields=dict(nome=dict(node="ente"))))
        self.assertEqual(after_exclusions(plan, {"nome"})["nodes"], nodes[:2])
        self.assertEqual(plan["nodes"], nodes)

    def test_no_fit_uses_only_offered_actions(self):
        choice = parse(self.lines.splitlines()[2])
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=n, name=name, disposition=dict(kind="OPEN"))
                      for n, name in enumerate(self.server.header)]
        flow.taken, flow.reading, flow.revision = choice, choice["csvPlan"], 2
        flow.searched = {(n, text.casefold()) for n, name in enumerate(self.server.header)
                         for text in choice["search"].get(name, [])}

        def option(key, **args):
            return dict(tool=DECIDE, reasonCode="NO_FIT_CANDIDATE",
                        arguments=dict(commandKey=key, expectedRevision=17, **args))

        exclude = option("e", decisions=[dict(ordinal=n, action="EXCLUDE") for n in range(2, 6)])
        link = option("l", rowAction="PROPOSE")
        search = option("s", decisions=[dict(ordinal=n, action="REFORMULATE") for n in range(5)])
        _, args = flow.choose([link, exclude, search])
        self.assertEqual(args["decisions"], [
            dict(ordinal=n, action="EXCLUDE", reason=choice["noFit"][self.server.header[n]]["reason"])
            for n in range(2, 6)])
        self.assertEqual(args["commandKey"], "e")
        self.assertNotIn("nodes", choice["csvPlan"])
        with self.assertRaisesRegex(NoFitBlocked, "esclusione"):
            flow.choose([search, link])

    def test_linked_catalog_then_refusal(self):
        choice = parse(self.lines.splitlines()[2])
        flow = Flow(Mock(tools={DECIDE}), "A.csv", self.raw, None, self.notes, self.oracle, None)
        flow.items = [dict(ordinal=n, name=name) for n, name in enumerate(self.server.header)]
        flow.taken, flow.reading, flow.revision = choice, choice["csvPlan"], 2

        def adopt(n, label, key):
            return dict(tool=DECIDE, reasonCode="CSV_LINKED_PROPERTY_CHOICE", userMessage=label,
                        arguments=dict(commandKey=key, expectedRevision=17, decisions=[
                            dict(ordinal=n, action="ADOPT", assessRef="fit", reason=key + "-selection")]))

        street = adopt(3, "Ha sede → Via", "street")
        self.assertIs(flow.choose([adopt(3, "Contatto → Via", "other"), street])[1], street["arguments"])
        town = adopt(2, "Lo stesso oggetto descritto da «indirizzo». Ha sede → Località → Nome", "town")
        separate = adopt(2, "Un oggetto diverso. Ha sede → Località → Nome", "separate")
        flow.gateway.tools = {DECIDE, READ}
        page = dict(tool=READ, arguments=dict(view="ROW_MODEL", offset=3, expectedRevision=17))
        self.assertEqual(flow.choose([separate, page]), (READ, page["arguments"]))
        self.assertIs(flow.choose([town])[1], town["arguments"])
        self.assertEqual(flow.revision, 2)
        exclude = dict(tool=DECIDE, reasonCode="NO_FIT_CANDIDATE",
                       arguments=dict(expectedRevision=17, decisions=[dict(ordinal=2, action="EXCLUDE")]))
        _, args = flow.choose([exclude, town])
        self.assertEqual(args["decisions"], [dict(ordinal=2, action="EXCLUDE",
                                                  reason=choice["noFit"]["comune"]["reason"])])
        self.assertEqual(flow.link_attempts, {"comune", "indirizzo"})

    def load(self, stem):
        self.oracle = parse((self.files / (stem + ".oracle.json")).read_bytes())
        self.raw = (self.files / (stem + ".csv")).read_bytes()
        self.notes = parse((self.files / (stem + ".human.json")).read_bytes())
        self.lines = (self.files / (stem + ".jsonl")).read_bytes()
        self.server = StrictServer(self.raw, "," if "comma" in stem else ";")

    def cfg(self):
        path = self.root / "cfg.json"
        path.write_text(json.dumps(self.doc), encoding="utf-8")
        return config(path)

    def fake_material(self, path):
        return {"picker": "picker=" + TRAP, "review": "review=" + TRAP, "bearer": TRAP,
                "url": "https://attachment.invalid/" + TRAP}[path.name]

    def drive(self, transport=None, external=False, opening=0, declared=()):
        decisions = Decisions(io.BytesIO(self.lines), self.view if external else None)
        outcome = Mock()
        outcome.read_bytes.side_effect = lambda: json.dumps(self.server.outcome).encode()
        with patch("tools.composed_csv.driver.mcp.material", self.fake_material):
            steps = run(self.cfg(), "test.csv", self.raw, decisions, self.notes, transport or self.server,
                        oracle=self.oracle, outcome_file=getattr(self, "proof", outcome), opening=opening, declared=declared)
        self.assertNotIn(TRAP, json.dumps(steps))
        self.assertNotIn(TRAP.encode(), self.view.getvalue())
        return steps

    def test_review_candidate_after_terms(self):
        review = Flow.review
        for revision, iri, valid in ((1, "urn:fixture:f0", True), (2, "urn:fixture:f0", False),
                                     (1, "urn:other", False)):
            with self.subTest(revision=revision, iri=iri):
                self.load("A")

                def retained_page(flow, challenge, deadline):
                    if flow.revision == 1:
                        flow.terms_revision = revision
                        flow.items[0]["disposition"] = dict(kind="CANDIDATE", preferred=dict(termRef=iri))
                    return review(flow, challenge, deadline)

                with patch.object(Flow, "review", retained_page):
                    first = self.drive()[0]
                if valid:
                    self.assertEqual(first["outcome"], "PASS", first["firstDivergence"])
                else:
                    self.assertEqual(first["firstDivergence"]["reason"], "proprietà o ruolo discordante")

    def test_terms_without_human_and_session_log(self):
        verdict = Flow.verdict
        for case in ("match", "propertyIri", "role"):
            iri = "urn:wrong" if case == "propertyIri" else "urn:fixture:f0"
            self.load("A")
            self.cfg()
            log = self.root / "registro.jsonl"
            log.write_bytes(self.lines)
            def automatic(flow):
                if flow.revision == 1:
                    flow.terms = True
                    flow.model(dict(status="CSV_TERMS"), {}, {})
                    flow.terms = False
                    if case == "role":
                        flow.reading["fields"].setdefault(flow.items[0]["name"], {})["nativeList"] = [TRAP]
                    flow.items[0]["disposition"] = dict(kind="CANDIDATE", preferred=dict(
                        termRef=iri, path=["hasAddress", "hasCity", iri], sample=TRAP))
                verdict(flow)
            path = self.root / (case + ".json")
            argv = ["driver", str(self.root / "cfg.json"), str(self.files / "A.csv"),
                    str(self.files / "A.human.json"), str(path), "--registry", str(log), "--session-log", str(log)]
            with patch("sys.argv", argv), patch.object(Flow, "verdict", automatic), patch(
                    "tools.composed_csv.driver.mcp.material", self.fake_material), patch(
                    "tools.composed_csv.driver.__main__.run", side_effect=lambda *a, **k: run(*a, transport=self.server, **k)):
                main()
            if case == "match":
                self.assertEqual(parse(path.read_bytes())["steps"][0]["outcome"], "PASS")
                self.assertEqual(log.read_bytes(), self.lines)
            else:
                extra = log.read_bytes()[len(self.lines):]
                self.assertNotIn(TRAP.encode(), extra)
                columns = parse(extra)["columns"]
                self.assertTrue(parse(extra)["termsObserved"])
                self.assertEqual(columns[0]["differences"], [case])
                self.assertEqual(len(columns), len(self.server.header))
                self.assertEqual(columns[0]["expected"]["propertyIri"], iri)
                self.assertEqual(columns[0]["received"]["propertyIri"], "urn:fixture:f0")

    def test_roundtrip(self):
        for case in ("A", "B", "C", "B-lotto-bom", "A-semi", "A-comma", "A-semi-bom", "A-comma-bom"):
            with self.subTest(case=case):
                self.load(case)
                steps = self.drive()
                self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5,
                                 [s["firstDivergence"] for s in steps])
                self.assertEqual(steps[1]["difference"]["identityChanged"], case == "A")
                self.assertEqual(len(set(self.server.commands)), 2)
                self.assertEqual(self.server.posts, 1)
                self.assertEqual(self.server.calls.count("source.analysis.plan"), 1)
                self.assertEqual(self.server.calls.count("urban.object.search"), 1)
                self.assertEqual(steps[4]["observed"][0]["count"], self.oracle["count"])
                for key in ("profileHash", "schemaHash", "model", "fileHash", "practice", "batch"):
                    self.assertEqual(steps[0]["fingerprints"][key], steps[1]["fingerprints"][key])
                for key in ("basisHash", "planHash", "command", "receipt", "challenge"):
                    self.assertNotEqual(steps[0]["fingerprints"][key], steps[1]["fingerprints"][key])

    def test_local_key(self):
        self.load("C")
        self.server.local_key = "id_sede"
        steps = self.drive()
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        leaf = next(x for x in self.server.cards[1]["rowModel"]["plan"]["leaves"] if x["field"] == "id_sede")
        self.assertEqual(leaf["target"]["role"], "LOCAL_KEY")

    def test_compact_local_key(self):
        self.load("C")
        self.server.local_key, self.server.compact_local = "id_sede", True
        steps = self.drive()
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])

    def test_local_key_refused(self):
        self.load("C")
        self.server.local_key = "id_sede"
        self.lines = b"\n".join(
            json.dumps({k: v for k, v in parse(x).items() if k != "localKey"}).encode() for x in self.lines.splitlines()) + b"\n"
        steps = self.drive()
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertEqual(steps[0]["firstDivergence"]["reason"], "uso della chiave solo locale non accettato dalla persona")
        self.assertEqual(self.server.commands, [])

    def test_external_attachment(self):
        self.doc["upload"] = {"fileId": "file_fake", "downloadUrlFile": "url"}
        self.server = StrictServer(self.raw, attachment=True)
        steps = self.drive(external=True)
        self.assertEqual(steps[1]["outcome"], "PASS")
        prompts = list(map(parse, self.view.getvalue().splitlines()))
        self.assertEqual([p["event"] for p in prompts], ["class", "plan", "plan"])
        self.assertEqual(prompts[-1]["feedback"], self.notes)
        self.assertEqual(len(prompts[1]["columns"]), 6)
        self.assertEqual(self.server.posts, 0)

    def test_unknown_field_refused_by_server(self):
        gateway = Gateway(self.cfg(), Report(), self.server)
        with patch("tools.composed_csv.driver.mcp.material", self.fake_material):
            with self.assertRaisesRegex(Divergence, "JSON-RPC"):
                gateway.rpc("tools/call", name="source.file.upload", arguments={"unexpected": 1})

    def test_unavailable_manifest_does_not_create_another_practice(self):
        def replace(*args):
            res = self.server(*args)
            body = res.get("result", {}).get("structuredContent", {})
            if body.get("analysisId") and not self.server.chosen:
                body["next"] = step("CALL_TOOL", tool="source.onboarding.create", arguments={})
            return res
        steps = self.drive(replace)
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertNotIn("source.onboarding.create", self.server.calls)
        self.assertEqual(self.server.calls.count("source.analysis.plan"), 1)

    def test_untrusted_next(self):
        def replace(*args):
            res = self.server(*args)
            body = res["result"].get("structuredContent")
            if body:
                body["next"]["human"]["reviewUrl"] = "https://untrusted.invalid/?challenge=" + TRAP
            return res
        steps = self.drive(replace)
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertEqual(self.server.posts, 0)
        self.assertEqual(steps[0]["firstDivergence"]["producer"], "MCP")

    def test_transport_failure_and_budget(self):
        def fail(*args):
            raise TimeoutError(TRAP)
        steps = self.drive(fail)
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertEqual(steps[0]["firstDivergence"]["operation"], "tools/list")
        self.doc["limits"]["requests"] = 2
        steps = self.drive()
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertEqual(self.server.posts, 0)

    def test_only_rejects_multiple_class_offers(self):
        from tools.composed_csv.driver.decisions import row_class
        for second, count in (("A", 1), ("B", 2)):
            decisions = Decisions(io.BytesIO(b'{"event":"class","select":"only","reason":"Unica"}'))
            gateway = Mock(report=Report(), limits=self.doc["limits"])
            options = [dict(rowClassChoice=dict(action="SELECT", classRef=c)) for c in ("A", second)]
            options.append(dict(rowClassChoice=dict(action="ABSTAIN")))
            with self.assertRaisesRegex(Divergence, f"2 offerte, {count} distinte"):
                row_class(gateway, decisions, options, dict(recommendedRef="A"), [])

    def test_a_100000_terms_after_ths(self):
        flow = Flow(Mock(report=Report()), "A.csv", self.raw, None, self.notes, None, None)
        self.server.revision = flow.revision = 1
        self.server.basis = "sha256:" + "c"*64
        model = self.server.station("VERIFYING")
        flow.observe(model, {}, {})
        flow.first = {"progress": {"basisHash": model["basisHash"]}}
        flow.feedback, flow.version = self.notes, 5
        flow.revision, flow.draft_revision = 2, 83
        terms = dict(model, station="TERMS", revision=83, revisionScope="ROW_MODEL",
                     basisHash="sha256:" + "a"*64, data=dict(model["data"], status="CSV_TERMS"))
        read = dict(action="CALL_TOOL", reasonCode="ANALYSIS_CONTINUE", tool=READ,
                    arguments=dict(analysisId=model["analysisId"], view="ROW_MODEL"))
        flow.observe(terms, read, dict(expectedRevision=83), tool=DECIDE)
        self.assertEqual(flow.version, 5)
        for key in ("practiceRef", "modelId", "batchId", "version"):
            bad = 1 if key == "version" else "88888888-8888-4888-8888-888888888888"
            with self.subTest(key=key), self.assertRaises(Divergence):
                flow.model(dict(terms, data=dict(terms["data"], **{key: bad})), {}, {})
        flow.terms = False
        with self.assertRaisesRegex(Divergence, "versione discordante"):
            flow.model(model, {}, {})

    def test_terms_then_row_model(self):
        from tools.composed_csv.driver.mcp import READ, WAIT
        gateway = Mock(report=Report(), tools={READ, WAIT}, resuming=False, end=float("inf"))
        flow = Flow(gateway, "A.csv", self.raw, None, self.notes, None, None)
        flow.revision, flow.draft_revision = 1, 9
        self.server.revision = 1
        self.server.basis = "sha256:" + "c"*64
        model = self.server.station("VERIFYING")
        model["station"] = "ROW_MODEL"
        flow.refs["analysisId"] = model["analysisId"]
        args = dict(analysisId=model["analysisId"], view="ROW_MODEL")
        read = dict(action="CALL_TOOL", tool=READ, arguments=args)
        terms = dict(model, station="TERMS", revision=9, basisHash="sha256:" + "a"*64,
                     data=dict(model["data"], status="CSV_TERMS"))
        flow.observe(terms, read, {})
        self.assertEqual(flow.follow(read), (READ, args))
        wait = dict(resumeArguments=dict(args, expectedRevision=9))
        poll = dict(action="POLL", tool=WAIT, arguments=wait, pollAfterSeconds=0)
        flow.observe(dict(terms, basisHash="sha256:" + "b"*64), poll, args)
        flow.before(*flow.follow(poll))
        human = dict(human=dict(decisionKind="APPROVE_EACH_ROW"))
        with self.assertRaisesRegex(Divergence, "link THS assente"):
            flow.follow(dict(alternatives=[human, poll]))
        gateway.card.assert_not_called()
        self.assertFalse(flow.bases)
        self.assertIsNone(flow.station)
        held = dict(analysisId=model["analysisId"], revision=9, station="BLOCKED", status="HELD")
        stop = dict(action="BLOCKED", reasonCode="ANALYSIS_PROFILE_CHANGED")
        with self.assertRaisesRegex(Divergence, "HELD senza risorsa"):
            flow.observe(held, stop, args)
        held["data"] = dict(status="HELD", missingTerms=1)
        with self.assertRaisesRegex(Divergence, "altra revisione"):
            flow.observe(dict(held, revision=1), stop, args)
        with self.assertRaisesRegex(Divergence, "termini sospesi da MCP: ANALYSIS_PROFILE_CHANGED"):
            flow.observe(held, stop, args)
        self.assertFalse(flow.bases)
        self.assertIsNone(flow.station)
        with self.assertRaises(Divergence):
            flow.observe(dict(terms, data=dict(terms["data"], version=0)), read, args)
        flow.observe(model, read, args)
        self.assertEqual(flow.bases, {1: model["basisHash"]})
        self.assertIs(flow.station, model)
        flow.observe(dict(model, revision=9), read, args)
        with self.assertRaises(Divergence):
            flow.observe(model, read, args)

    def test_no_fit_then_csv_terms_wait(self):
        from tools.composed_csv.driver.mcp import WAIT, SEMANTIC
        cookie = self.root / "review"
        cookie.write_text("reviewer=test")
        gateway = Gateway(dict(self.doc, reviewCookieFile=cookie), Report())
        gateway.tools = {WAIT, READ}
        flow = Flow(gateway, "A.csv", self.raw, None, self.notes, None, None)
        flow.observe(dict(analysisId="a", phase="TABLE_DRAFT", revision=66),
                     dict(action="BLOCKED", reasonCode="NO_FIT_CANDIDATE"), {}, tool=DECIDE)
        flow.revision = 1
        challenge, rev1, rev2 = [f"00000000-0000-4000-8000-00000000000{i}" for i in range(3)]
        end = "2099-01-01T00:00:00Z"
        args = dict(waitRef="opaque")
        step = dict(action="WAIT_FOR_HUMAN", reasonCode="CSV_TERMS_WAIT", tool=WAIT, arguments=args)
        terms = dict(analysisId="a", station="TERMS", revision=66, status="CSV_TERMS")
        flow.observe(terms, step, {})
        with self.assertRaisesRegex(Divergence, "azione assente dal copione"):
            flow.follow(step)
        step["human"] = dict(decisionKind="APPROVE_EACH_ROW", expiresAt=end,
                             reviewUrl=BASE + SEMANTIC + "?challenge=" + challenge)
        card = dict(challenge_id=challenge, kind="REVIEW_BATCH", status="OPEN", expires_at=end,
                    target_content_hash="a"*64, itemCount=2, items=[
                        dict(position=1, revision_id=rev1), dict(position=2, revision_id=rev2, dependsOnPositions=[1])])
        gateway.request = Mock(side_effect=[dict(card=card, csrfHeader="X-CSRF-TOKEN", csrfToken="token"),
                                            dict(counts=dict(published=2))])
        self.assertEqual(flow.follow(step), (WAIT, args))
        get, post = [c.args for c in gateway.request.call_args_list]
        self.assertEqual(get[:2], ("GET", SEMANTIC + "api/" + challenge))
        self.assertEqual(post[:2], ("POST", get[1] + "/decision"))
        self.assertEqual(post[2]["Cookie"], "reviewer=test")
        self.assertEqual(post[2]["X-CSRF-TOKEN"], "token")
        self.assertEqual(json.loads(post[3]), dict(expectedContentHash="a"*64, items=[
            dict(position=1, revisionId=rev1, decision="APPROVED"),
            dict(position=2, revisionId=rev2, decision="APPROVED")]))
        with self.assertRaisesRegex(Divergence, "già gestita"):
            flow.follow(step)

        read = dict(analysisId="a", view="ROW_MODEL")
        nxt = dict(action="CALL_TOOL", reasonCode="ANALYSIS_NEXT_PAGE", tool=READ, arguments=read)
        flow.observe(terms, nxt, {}, tool=WAIT)
        flow.before(*flow.follow(nxt))
        advanced = dict(terms, revision=67)
        flow.observe(advanced, nxt, read)
        self.assertEqual((flow.draft_revision, flow.revision), (67, 1))
        for change in (dict(analysisId="b"), dict(revision=66)):
            with self.assertRaises(Divergence):
                flow.observe(advanced | change, nxt, read)
        with self.assertRaises(Divergence):
            flow.observe(dict(advanced, revision=68), nxt, dict(read, offset=1))
        page = dict(read, expectedRevision=68, offset=1)
        flow.observe(dict(advanced, revision=68), dict(nxt, arguments=page), read)
        flow.before(READ, page)
        self.assertEqual(flow.draft_revision, 68)
        with self.assertRaises(Divergence):
            flow.observe(advanced, nxt, page)
        flow.before(READ, dict(read, expectedRevision=1))
        self.assertEqual(flow.model_revision, 1)

    def test_motivated_block_only(self):
        for codes in ([], [{"reasonCode": "RANGE_MISMATCH"}]):
            self.load("A")
            original = self.server.station

            def station(status):
                result = original(status)
                from fake_server import call, BATCH
                result["station"] = "PROPOSE"
                result["next"] = call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT")
                result["data"].update(status="BLOCKED", items=codes)
                return result

            self.server.station = station
            steps = self.drive()
            self.assertEqual(steps[0]["outcome"], "BLOCKED" if codes else "ERROR")
            self.assertEqual(steps[1]["outcome"], "NON ESEGUITO")
            self.assertFalse(self.server.cards)

    def test_never_infer_next(self):
        def stop(*args):
            res = self.server(*args)
            body = res.get("result", {}).get("structuredContent", {})
            if body.get("state") == "IN_REVIEW":
                body["next"] = step("DONE")
            return res
        steps = self.drive(stop)
        self.assertEqual(steps[1]["outcome"], "ERROR")
        self.assertFalse(self.server.cards)

    def test_wrong_column_and_injected_approval(self):
        for replace in (lambda p: p.update(key=["missing"]), lambda p: p.update(approval={})):
            self.load("A")
            choices = list(map(parse, self.lines.splitlines()))
            replace(choices[1]["csvPlan"])
            self.lines = b"".join(json.dumps(c).encode() + b"\n" for c in choices)
            steps = self.drive()
            self.assertEqual(steps[0]["outcome"], "ERROR")
            self.assertEqual(steps[0]["firstDivergence"]["producer"], "chatbot")
            self.assertFalse(self.server.commands)

    def offer_other_class(self):
        original = self.server.page

        def page(args):
            result = original(args)
            if not self.server.chosen:
                from copy import deepcopy
                other = deepcopy(result["next"]["alternatives"][-1])
                other["arguments"]["rowClassChoice"]["classRef"] = "urn:fixture:other"
                result["next"]["alternatives"].append(other)
            return result
        self.server.page = page

    def test_unique_acceptable_class(self):
        self.offer_other_class()
        self.assertEqual(self.drive()[0]["outcome"], "PASS")
        self.assertTrue(self.server.chosen)

    def test_class_abstain_then_match(self):
        from tools.composed_csv.driver.decisions import row_class
        decisions = Decisions(io.BytesIO(self.lines))
        gateway = Mock(report=Report(), limits=self.doc["limits"])
        options = [dict(rowClassChoice=dict(action="SELECT", classRef=c)) for c in ("Address", "Identifier")]
        options.append(dict(expectedRevision=17, rowClassChoice=dict(action="ABSTAIN")))
        answer = row_class(gateway, decisions, options, {}, [])
        self.assertEqual(answer["rowClassChoice"], dict(action="ABSTAIN", reason=parse(self.lines.splitlines()[0])["intent"]))
        options.append(dict(rowClassChoice=dict(action="SELECT", classRef="https://example.org/#PuntoDiErogazioneDelServizio")))
        self.assertIs(row_class(gateway, decisions, options, dict(recommendedRef="Address"), []), options[-1])

    def test_multiple_acceptable_classes(self):
        lines = list(map(parse, self.lines.splitlines()))
        lines[0]["acceptable"].append("other")
        self.lines = b"".join(json.dumps(c).encode() + b"\n" for c in lines)
        self.offer_other_class()
        self.assertEqual(self.drive()[0]["outcome"], "BLOCKED")
        self.assertFalse(self.server.chosen)

    def test_class_next_after_direct_or_transient_wait(self):
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                decisions = Decisions(io.BytesIO(self.lines))
                gateway = Mock(tools={READ, DECIDE, "ouf.wait"}, report=Report(), limits=self.doc["limits"])
                flow = Flow(gateway, "A.csv", self.raw, decisions, self.notes, self.oracle, None)
                flow.observe(dict(analysisId="a", phase="ROW_CLASSES", revision=17), {}, {}, tool=PLAN)
                if deferred:
                    poll = dict(action="POLL", tool="ouf.wait", arguments={"ref": "private"},
                                reasonCode="TRANSIENT_OWNER_WAIT")
                    flow.observe({}, poll, {}, tool=WAIT)
                    self.assertEqual(flow.follow(poll), ("ouf.wait", poll["arguments"]))
                read = dict(analysisId="a", view="TABLE_DRAFT")
                nxt = dict(action="CALL_TOOL", tool=READ, arguments=read)
                draft = dict(analysisId="a", phase="CLASS_CHOICE", revision=20, tableReviewId="r",
                             profileRef=None, catalogHash="a"*64, rowClass={})
                obs = dict(analysisId="a", phase="CLASS_CHOICE", revision=20)
                flow.observe(dict(obs, tableDraft=draft) if deferred else obs, nxt, {}, tool=WAIT)
                self.assertEqual(flow.follow(nxt), (READ, read))
                flow.observe(dict(obs, tableDraft=draft), {}, read)
                base = dict(analysisId="a", batchId="r", expectedRevision=20, commandKey="k")
                abstain = dict(base, rowClassChoice=dict(action="ABSTAIN"))
                options = [dict(tool=DECIDE, arguments=abstain)]
                step = dict(action="BLOCKED", reasonCode="TABLE_ROW_CLASS_REQUIRED", alternatives=options)
                for _ in range(5):
                    tool, args = flow.follow(step)
                    self.assertEqual(tool, DECIDE)
                    self.assertEqual(args, dict(base, rowClassChoice=dict(action="ABSTAIN",
                                         reason=parse(self.lines.splitlines()[0])["intent"])))
                selected = dict(base, commandKey="new", rowClassChoice=dict(action="SELECT",
                                classRef="urn:test:" + decisions.class_intent["acceptable"][0]))
                options.append(dict(tool=DECIDE, arguments=selected))
                self.assertEqual(flow.follow(step), (DECIDE, selected))
                self.assertEqual((flow.draft_revision, flow.revision), (20, 0))

    def test_divergence_r2(self):
        for field in ("previousPlan", "previousFeedback", "receiptRef", "generation", "basisHash"):
            with self.subTest(field=field):
                self.load("A")

                def stale(*args):
                    result = self.server(*args)
                    if "card" in result and self.server.revision == 2:
                        card = result["card"]
                        if field.startswith("previous"):
                            card[field] = []
                        else:
                            card["progress"][field] = self.server.cards[0]["progress"].get(field, "different")
                    return result

                steps = self.drive(stale)
                self.assertEqual(steps[1]["outcome"], "ERROR")
                self.assertEqual(steps[1]["firstDivergence"]["operation"], "review.card")
                self.assertEqual(steps[1]["firstDivergence"]["producer"], "THS")

    def test_config_and_json(self):
        for invalid in ("http://example.invalid", "https://a@b", "https://b/other"):
            self.doc["gateway"] = invalid
            with self.assertRaises(Divergence):
                self.cfg()
        self.doc["gateway"] = BASE
        self.doc["bearer"] = TRAP
        with self.assertRaises(Divergence):
            self.cfg()
        with self.assertRaises(Divergence):
            parse('{"a":1,"a":2}')
        for item in (1.0, 2**53):
            with self.assertRaises(Divergence):
                canonical(item)
        self.assertEqual(canonical({"\ue000": 1, "\U00010000": 0}), '{"\U00010000":0,"\ue000":1}'.encode())

    def test_cli_writes_only_redacted_report(self):
        self.cfg()
        path = self.root / "result.json"
        argv = ["driver", str(self.root / "cfg.json"), str(self.files / "A.csv"),
                str(self.files / "A.human.json"), str(path), "--registry", str(self.files / "A.jsonl")]
        with patch("sys.argv", argv), patch("tools.composed_csv.driver.mcp.material", self.fake_material), \
                patch("tools.composed_csv.driver.__main__.run", side_effect=lambda *a, **k: run(*a, transport=self.server, **k)):
            self.assertEqual(main(), 1)
            with self.assertRaises(FileExistsError):
                main()
        body = path.read_bytes()
        journal = path.with_suffix(".mcp.jsonl").read_bytes()
        self.assertNotIn(TRAP.encode(), journal)
        calls = list(map(parse, journal.splitlines()))
        self.assertEqual(len(calls), sum("rpcId" in e for s in parse(body)["steps"] for e in s["exchanges"]))
        offered = next(e for e in calls if e["reasonCode"] == "TABLE_ROW_CLASS_REQUIRED")
        self.assertEqual((offered["operation"], offered["action"], offered["revision"]), (READ, "BLOCKED", 17))
        self.assertEqual(offered["classes"], [dict(iri=self.server.class_ref,
                                                 label=self.server.class_ref.split(":")[-1])])
        self.assertNotIn(TRAP.encode(), body)
        self.assertEqual(parse(body)["steps"][1]["outcome"], "PASS")
        self.assertEqual(parse(body)["steps"][4]["outcome"], "NON ESEGUITO IN PARTE")
        self.load("A")
        path = self.root / "complete.json"
        proof = self.root / "proof.json"
        argv[4] = str(path)
        argv.extend(["--outcome", str(proof)])
        def transport(*args):
            res = self.server(*args)
            if res.get("state") == "APPROVED":
                proof.write_bytes(json.dumps(self.server.outcome).encode())
            return res
        with patch("sys.argv", argv), patch("tools.composed_csv.driver.mcp.material", self.fake_material), \
                patch("tools.composed_csv.driver.__main__.run", side_effect=lambda *a, **k: run(*a, transport=transport, **k)):
            self.assertEqual(main(), 0)
        self.assertTrue(parse(path.read_bytes())["steps"][4]["outcomeCompared"])

    def test_altered_impact_and_file(self):
        for fault in ("recheck", "file"):
            with self.subTest(fault=fault):
                self.load("A")
                original = self.server.build

                def build(plan):
                    original(plan)
                    doc = self.server.document
                    if fault == "file":
                        doc["source"]["observed"]["fileHash"] = "sha256:" + "f" * 64
                    elif self.server.revision == 2:
                        doc["plan"]["change"]["recheck"] = []
                    # A new, internally consistent binding cannot justify a different file
                    # or the omission of a dependent field.
                    from fake_server import h
                    result = doc.pop("result")
                    self.server.basis = h(doc)
                    result["binding"].update(planHash=h(doc["plan"]), basisHash=h(doc), profileHash=h(doc["source"]))
                    doc["result"] = result

                self.server.build = build
                steps = self.drive()
                self.assertEqual(steps[1]["outcome"], "ERROR")
                self.assertEqual(steps[1]["firstDivergence"]["operation"], "review.card")
                self.assertEqual(len(self.server.cards), 1 if fault == "file" else 2)

    def test_repeated_cursor_stops_before_proposal(self):
        original = self.server.page

        def page(args):
            result = original(args)
            if args.get("cursor"):
                result["tableDraft"]["nextCursor"] = args["cursor"]
                result["next"] = step("CALL_TOOL", tool="source.analysis.read", arguments=args)
            return result
        self.server.page = page
        steps = self.drive()
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertFalse(self.server.commands)

    def test_sse_no_socket(self):
        with patch("ssl.create_default_context"), patch("http.client.HTTPSConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.headers.get_content_type.return_value = "text/event-stream"
            response.readline.side_effect = [b":alive\n", b"\n", b'data: {"id":"a",\n', b'data: "result":{}}\n', b"\n"]
            self.assertEqual(https(self.cfg(), "POST", "/mcp", {}, b"", 2), {"id": "a", "result": {}})


def test_esclusione_stacca_solo_il_campo_escluso():
    from tools.composed_csv.driver.decisions import after_exclusions
    plan = {"fields": {"via": {"dependsOn": ["comune"], "reason": "r"},
                       "comune": {"dependsOn": ["provincia"], "reason": "c"}}}
    out = after_exclusions(plan, {"comune"})
    assert out["fields"] == {"via": plan["fields"]["via"], "comune": {"reason": "c"}}
    assert plan["fields"]["comune"]["dependsOn"] == ["provincia"]
