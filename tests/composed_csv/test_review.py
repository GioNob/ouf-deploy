"""Una regressione per ciascuna voce della review del task 113."""
import csv
import json
import unittest

import test_driver
from fake_server import BATCH, call, step, h


class ReviewTests(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp
    load = test_driver.DriverTests.load
    cfg = test_driver.DriverTests.cfg
    drive = test_driver.DriverTests.drive
    fake_material = test_driver.DriverTests.fake_material

    def mutate(self, edit):
        def wire(*args):
            result = self.server(*args)
            body = result.get("result", {}).get("structuredContent", result)
            edit(body)
            return result
        return self.drive(wire)

    def positive(self, steps):
        self.assertEqual([x["outcome"] for x in steps[:2]], ["PASS", "PASS"],
                         [x["firstDivergence"] for x in steps])

    def test_01_class_after_wait(self):
        self.positive(self.drive())
        self.assertEqual(self.server.projections[0]["phase"], "CLASS_CHOICE")
        self.assertEqual(set(self.server.projections[0]), {"analysisId", "revision", "phase", "counts"})

    def test_02_short_wait(self):
        self.positive(self.drive())
        seen = set()
        for obs in self.server.projections:
            if "status" in obs:
                self.assertEqual(set(obs), {"analysisId", "revision", "station", "status"})
                seen.add(obs["status"])
        self.assertTrue({"VERIFYING", "PASS", "CHANGES_REQUESTED"} <= seen)

    def test_03_prepared_version(self):
        self.positive(self.drive())
        self.assertEqual([c["lockVersion"] for c in self.server.cards], [4, 8])

    def test_04_editable_block(self):
        def edit(body):
            if body.get("station") == "VERIFY":
                body["data"].update(status="BLOCKED", items=[{"reasonCode": "RANGE_MISMATCH"}])
                body.update(station="PROPOSE", next=call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))
        steps = self.mutate(edit)
        self.assertEqual([s["outcome"] for s in steps], ["BLOCKED"] + ["NON ESEGUITO"] * 4)

    def test_05_two_schemas(self):
        self.server.unit["schemaHash"] = h("independent")
        self.positive(self.drive())

    def test_06_negative_receipts(self):
        for fault in ("rule", "file"):
            with self.subTest(fault=fault):
                self.load("A")
                def edit(body):
                    if "rowModel" in body.get("card", {}):
                        model = body["card"]["rowModel"]
                        if fault == "rule":
                            model["result"]["rules"][0]["status"] = "DEFERRED"
                        if fault == "file":
                            model["source"]["observed"]["fileHash"] = h("another")
                steps = self.mutate(edit)
                self.assertEqual(steps[0]["outcome"], "ERROR")

    def test_07_target(self):
        for name, spec in (("comune", {"dependsOn": ["codice_struttura"]}), ("nome", {"reason": "editoriale"})):
            with self.subTest(name=name):
                self.load("B")
                choices = list(map(json.loads, self.lines.splitlines()))
                choices[-1]["csvPlan"]["fields"] = {name: spec}
                self.lines = b"".join(json.dumps(c).encode() + b"\n" for c in choices)
                self.assertEqual(self.drive()[1]["outcome"], "ERROR")

    def test_08_reverse(self):
        self.load("B")
        build = self.server.build
        def omit(plan):
            build(plan)
            if self.server.revision == 2:
                doc = self.server.document
                doc["plan"]["change"]["recheck"] = ["nome"]
                result = doc.pop("result")
                self.server.basis = h(doc)
                result["binding"].update(planHash=h(doc["plan"]), basisHash=h(doc))
                doc["result"] = result
        self.server.build = omit
        def edit(body):
            if body.get("data", {}).get("status") == "CHANGES_REQUESTED":
                data = body["data"]
                data["items"] = [i for i in data["items"] if i.get("field", "nome") == "nome"]
        self.assertEqual(self.mutate(edit)[1]["outcome"], "ERROR")

    def test_09_no_comment(self):
        self.notes[0].pop("comment")
        self.positive(self.drive())

    def test_10_quoted_header(self):
        for name, sep in (("semi", ";"), ("comma", ",")):
            self.load("A-" + name)
            header = next(csv.reader(self.raw.decode().splitlines(), delimiter=sep))
            self.assertIn("cap" + sep + "zona", header)
            self.assertEqual(self.notes[0]["target"], "cap" + sep + "zona")

    def test_no_proposal_without_key(self):
        def edit(body):
            body.get("tableDraft", {}).pop("proposalKey", None)
        steps = self.mutate(edit)
        self.assertIn("ciclo next", steps[0]["firstDivergence"]["reason"])
        self.assertFalse(self.server.commands)
        self.assertEqual(len(steps[0]["decisions"]), 1)

    def test_loop_without_progress(self):
        def edit(body):
            if body.get("phase") == "CLASS_CHOICE":
                body["next"] = call("analysis.read", analysisId=BATCH, view="BATCH")
        steps = self.mutate(edit)
        self.assertIn("ciclo next", steps[0]["firstDivergence"]["reason"])
        self.assertFalse(self.server.chosen)

    def test_wait_without_feedback_read(self):
        def edit(body):
            if (body.get("observation") or {}).get("status") == "CHANGES_REQUESTED":
                body["next"] = call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT")
        steps = self.mutate(edit)
        self.assertIn("ROW_MODEL", steps[1]["firstDivergence"]["reason"])
        self.assertEqual(len(self.server.commands), 1)

    def test_block_second_revision(self):
        def edit(body):
            if body.get("station") == "VERIFY" and body["revision"] == 2:
                body["data"].update(status="BLOCKED", items=[{"reasonCode": "RANGE_MISMATCH"}])
                body.update(station="PROPOSE", next=call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))
        steps = self.mutate(edit)
        self.assertEqual([s["outcome"] for s in steps], ["PASS", "BLOCKED"] + ["NON ESEGUITO"] * 3)
        self.assertFalse(self.server.confirmed)

    def test_approval_and_promotion_are_required(self):
        for fault, index in (("confirm", 2), ("published", 2), ("delivered", 3)):
            with self.subTest(fault=fault):
                self.load("B")
                def edit(body):
                    if fault == "confirm" and body.get("state") == "APPROVED":
                        body["state"] = "REJECTED"
                    if (body.get("observation") or {}).get("status") == fault.upper():
                        body["next"] = step("DONE", outcome="SUCCEEDED")
                steps = self.mutate(edit)
                self.assertEqual([s["outcome"] for s in steps],
                                 ["PASS"] * index + ["ERROR"] + ["NON ESEGUITO"] * (4-index))
                self.assertNotIn("urban.object.search", self.server.calls)

    def test_udp_receipt_positive(self):
        for bad in (dict(count=True), dict(count=0), dict(count=12), dict(state="NO_OBJECTS"),
                    dict(publicationRef="other"), dict(sequenceNo=False), dict(visibleHash="invalid")):
            with self.subTest(field=bad):
                self.load("B")
                def edit(body):
                    if "visibleHash" in body:
                        body.update(bad)
                steps = self.mutate(edit)
                self.assertEqual(steps[4]["outcome"], "ERROR")
                self.assertEqual(steps[4]["firstDivergence"]["operation"], "urban.object.search")

    def test_selector_validation_before_search(self):
        for bad in (dict(practiceRef="other"), dict(sourceId="other")):
            with self.subTest(field=bad):
                self.load("B")
                def edit(body):
                    if body.get("next", {}).get("tool") == "urban.object.search":
                        body["next"]["arguments"].update(bad)
                steps = self.mutate(edit)
                self.assertEqual(steps[3]["outcome"], "ERROR")
                self.assertNotIn("urban.object.search", self.server.calls)

    def test_oracle_catches_wrong_rows_at_equal_count(self):
        self.load("B")
        excluded = self.oracle["excluded"]
        excluded[0] = next(i for i in range(1, 13) if i not in excluded)
        excluded.sort()
        steps = self.drive()
        self.assertIn("indici esclusi", steps[1]["firstDivergence"]["reason"])
        self.assertFalse(self.server.confirmed)

    def test_owner_outcome_and_visible_hash(self):
        for fault in ("none", "excluded", "progressive", "hash", "lot"):
            with self.subTest(fault=fault):
                self.load("B-lotto-bom")
                self.proof = self.root / "lot.json"
                def edit(body):
                    if body.get("state") == "APPROVED":
                        proof = dict(self.server.outcome)
                        if fault == "excluded":
                            proof["excluded"] = [dict(reason="other", count=80)]
                            del proof["outcomeHash"]
                            proof["outcomeHash"] = h(proof)
                        self.proof.write_bytes(json.dumps(proof).encode())
                    if "visibleHash" in body:
                        if fault == "progressive":
                            body["sequenceNo"] += 1
                        if fault == "lot":
                            body["lotId"] = self.server.practice
                        if fault == "hash":
                            body["visibleHash"] = h("different")
                steps = self.mutate(edit)
                if fault == "excluded":
                    self.assertEqual(steps[3]["outcome"], "ERROR")
                    self.assertEqual(steps[4]["outcome"], "NON ESEGUITO")
                else:
                    self.assertTrue(steps[4]["outcomeCompared"])
                    self.assertEqual(steps[4]["outcome"], "PASS" if fault == "none" else "ERROR")

    def test_direct_repeat_without_retryable_is_not_authorized(self):
        for changed in (False, True):
            with self.subTest(changed=changed):
                self.load("A")
                attempts = []

                def wire(*args):
                    if args[2] == "/mcp":
                        req = json.loads(args[4])
                        params = req["params"]
                        if params.get("name") == "source.analysis.decide" and "csvPlan" in params["arguments"]:
                            attempts.append(params["arguments"])
                            if len(attempts) == 1:
                                retry = call("analysis.decide", **attempts[0])
                                if changed:
                                    retry["arguments"]["expectedRevision"] += 1
                                return dict(jsonrpc="2.0", id=req["id"], result=dict(isError=True,
                                            structuredContent=dict(code="TRANSIENT_OWNER_WAIT", next=retry)))
                    return self.server(*args)

                steps = self.drive(wire)
                self.assertEqual(len(attempts), 1)
                self.assertEqual(steps[0]["outcome"], "ERROR")

    def test_not_visible_only_resumes_if_offered(self):
        from fake_server import poll
        for resume in (True, False):
            with self.subTest(resume=resume):
                self.load("B")
                self.server.lifecycle = iter(["INSTALLED", "RUNNING", "VISIBLE", "VISIBLE"])
                def wire(*args):
                    result = self.server(*args)
                    if self.server.calls[-1] == "urban.object.search" and self.server.calls.count("urban.object.search") == 1:
                        nxt = poll() if resume else step("BLOCKED", actor="AGENT")
                        result["result"] = dict(isError=True, structuredContent=dict(
                            code="CSV_GENERATION_NOT_VISIBLE", retryable=True, next=nxt))
                    return result
                steps = self.drive(wire)
                self.assertEqual(steps[4]["outcome"], "PASS" if resume else "ERROR")
                self.assertEqual(self.server.calls.count("urban.object.search"), 2 if resume else 1)

    def test_full_pass_if_re_read_offered(self):
        from fake_server import read_model
        def edit(body):
            if (body.get("observation") or {}).get("status") == "PASS":
                body["next"] = read_model()
        self.positive(self.mutate(edit))

    def test_stale_class_revision(self):
        def edit(body):
            if (body.get("observation") or {}).get("phase") == "CLASS_CHOICE":
                body["observation"]["revision"] -= 1
        steps = self.mutate(edit)
        self.assertIn("revisione", steps[0]["firstDivergence"]["reason"])
        self.assertFalse(self.server.chosen)

    def test_incomplete_or_wrong_semantic_rule(self):
        def edit(body):
            if "rowModel" in body.get("card", {}):
                body["card"]["rowModel"]["result"]["rules"][0]["owner"] = "ONBOARDING"
        steps = self.mutate(edit)
        self.assertEqual(steps[0]["outcome"], "ERROR")
        self.assertIn("Semantic", steps[0]["firstDivergence"]["reason"])

    def test_publication_advances_between_polls(self):
        for valid in (False, True):
            with self.subTest(valid=valid):
                self.load("A")
                self.server.lifecycle = iter(["VISIBLE"])
                def edit(body):
                    if not valid and "visibleHash" in body:
                        body["count"] = 0
                steps = self.mutate(edit)
                self.assertEqual(steps[2]["outcome"], "PASS" if valid else "NON ESEGUITO")
                self.assertEqual(steps[4]["outcome"], "PASS" if valid else "ERROR")
