"""Sequenze della review 113-c, con contratti e vettore condiviso."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import test_driver
from fake_server import StrictServer, call, h, poll, uid, read_model, wait
from tools.composed_csv.driver.common import Divergence
from tools.composed_csv.driver.evidence import csv_rows, profile


class Rows(unittest.TestCase):
    def test_onboarding_vector(self):
        for case in json.loads(Path(__file__).with_name("righe.json").read_bytes())["cases"]:
            with self.subTest(csv=case["csv"]):
                raw = case["csv"].encode()
                if "errorLine" in case:
                    with self.assertRaisesRegex(Divergence, f"riga {case['errorLine']}$"):
                        profile(raw, ";")
                    continue
                self.assertEqual(profile(raw, ";")[1], case["observed"])
                header, rows = csv_rows(raw, ";")
                records = list(rows)
                self.assertEqual({name: [r[name] or None for r in records] for name in header}, case["columns"])

    def test_width(self):
        for width, record, expected in (
                (2, ";", []), (2, '" "; ', []), (2, '""', []), (2, ";;;;", []),
                (2, "1;2;", [["1", "2"]]), (1, "", []), (1, '""', [[""]]), (1, " ", [[" "]]),
                (2, "\u202f;\u0085", []), (2, " a ; b ;\u3000", [[" a ", " b "]]),
                (2, "\x1c;", [["\x1c", ""]])):
            with self.subTest(record=record):
                raw = (("a;b" if width == 2 else "a") + "\n" + record + "\n").encode()
                self.assertEqual([list(r.values()) for r in csv_rows(raw, ";")[1]], expected)

    def test_ordinals(self):
        self.assertRaisesRegex(Divergence, "riga 4", profile, b'a;b\n"multi\nline";1\n1;2;3', ";")


class Sequences(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp
    load = test_driver.DriverTests.load
    cfg = test_driver.DriverTests.cfg
    drive = test_driver.DriverTests.drive
    fake_material = test_driver.DriverTests.fake_material

    def complete(self, steps):
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])

    def alter(self, edit):
        def wire(*args):
            res = self.server(*args)
            edit(res.get("result", {}).get("structuredContent", res))
            return res
        return self.drive(wire)

    def test_ignored_rows_do_not_shift_exclusions(self):
        self.load("B")
        self.raw = self.raw.replace(b"\n", b"\n;;;;\n\"\"\n ; \n")
        self.oracle["fileHash"] = h(self.raw)
        self.server = StrictServer(self.raw)
        self.complete(self.drive())

    def test_refused(self):
        for tool in ("source.file.preview", "source.file.upload", "source.analysis.read", "urban.object.search"):
            for fault in ("none", "args", "final", "unknown") if tool == "source.file.upload" else ("none", "args"):
                with self.subTest(tool=tool, fault=fault):
                    self.load("A")
                    attempts, waits = [], []

                    def wire(*args):
                        if args[2] == "/mcp":
                            req = json.loads(args[4])
                            params = req["params"]
                            if params.get("name") == tool:
                                attempts.append(params["arguments"])
                                if len(attempts) == 1:
                                    nxt = poll()
                                    nxt["arguments"]["resumeArguments"] = {"other": True} if fault == "args" else attempts[0]
                                    code = "OWNER_TIMEOUT" if fault == "unknown" else "TOOL_WINDOW_BUDGET_EXHAUSTED"
                                    body = dict(code=code, retryable=fault != "final", next=nxt)
                                    return dict(jsonrpc="2.0", id=req["id"], result=dict(isError=True, structuredContent=body))
                            if params.get("name") == "ouf.wait" and attempts and not waits:
                                waits.append(params["arguments"])
                                self.assertEqual(waits[0]["resumeArguments"], attempts[0])
                                if tool == "source.file.upload":
                                    body = dict(changed=False, observation=None, next=call("file.upload", **attempts[0]))
                                else:
                                    obs = self.server.invoke(tool, attempts[0])
                                    nxt = obs.pop("next")
                                    body = dict(changed=True, observation=obs, next=nxt)
                                return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=body))
                        return self.server(*args)
                    steps = self.drive(wire)
                    if fault in ("none", "unknown"):
                        self.complete(steps)
                        self.assertEqual(self.server.posts, 1)
                        if tool == "source.file.upload":
                            self.assertEqual(attempts, [{}, {}])
                        elif tool != "source.analysis.read":
                            self.assertEqual(len(attempts), 1)
                    else:
                        self.assertFalse(waits)
                        self.assertEqual(len(attempts), 1)
                        self.assertIn("ERROR", [s["outcome"] for s in steps])

    def test_temporary_review(self):
        for state in ("PASS", "IN_REVIEW", "CHANGES_REQUESTED"):
            for projected in ((False,) if state == "IN_REVIEW" else (False, True)):
                with self.subTest(state=state, projected=projected):
                    self.load("A")
                    injected = []
                    def wire(*args):
                        if args[2] == "/mcp" and len(injected) == 1:
                            req = json.loads(args[4])
                            self.assertEqual(req["params"]["name"], "ouf.wait")
                            injected.append(True)
                            obs = dict(analysisId="a" * 64, revision=1, status=state,
                                       station="THS" if state != "CHANGES_REQUESTED" else "PROPOSE")
                            body = dict(changed=True, observation=obs, next=read_model())
                            return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=body))
                        res = self.server(*args)
                        body = res.get("result", {}).get("structuredContent", {})
                        if not injected and body.get("data", {}).get("status") == state:
                            injected.append(True)
                            body.update(station="ATTESA_LOTTO", next=poll())
                            body["data"].update(items=[], hasMore=False)
                        return res
                    if projected:
                        def edit(body):
                            if (body.get("observation") or {}).get("status") == state and not injected:
                                injected.append(True)
                                body["observation"]["station"] = "ATTESA_LOTTO"
                        steps = self.alter(edit)
                    else:
                        steps = self.drive(wire)
                    self.assertTrue(injected)
                    self.complete(steps)
                    self.assertEqual(len(self.server.cards), 2)

    def test_expiry_omitted(self):
        for revision in (1, 2):
            for point in ("read", "post", "renewed"):
                with self.subTest(revision=revision, point=point):
                    self.load("A")
                    clock = [1800000000]
                    def edit(body):
                        if self.server.revision != revision:
                            return
                        if "challengeExpiresAt" in body:
                            body["challengeExpiresAt"] = "2027-01-15T08:00:01Z"
                        if point == "read" and body.get("data", {}).get("status") == "IN_REVIEW":
                            clock[0] += 2
                        if "progress" in body.get("card", {}):
                            if point != "renewed":
                                del body["card"]["progress"]["challengeExpiresAt"]
                            clock[0] += 2
                    with patch("time.time", side_effect=lambda: clock[0]):
                        steps = self.alter(edit)
                    self.assertIn("ERROR", [s["outcome"] for s in steps])
                    self.assertFalse(self.server.confirmed)
                    if revision == 1:
                        self.assertFalse(hasattr(self.server, "notes"))

    def test_change(self):
        for fault in ("missing", "empty", "wrong", "extra", "omitted", "included", "identity"):
            with self.subTest(fault=fault):
                self.load("A" if fault == "identity" else "A-semi")
                build = self.server.build
                def alter(plan):
                    build(plan)
                    if self.server.revision != 2:
                        return
                    doc = self.server.document
                    change = doc["plan"]["change"]
                    if fault == "missing":
                        del change["fields"]
                    elif fault == "empty":
                        change["fields"] = []
                    elif fault in ("wrong", "identity"):
                        change["fields"] = [self.server.header[-1]]
                    elif fault == "extra":
                        change["fields"].append(self.server.header[-1])
                    else:
                        leaf = next(l for l in doc["plan"]["leaves"] if l["field"] == "ordine")
                        leaf["reason"] += " aggiornato"
                        self.assertNotIn("ordine", change["recheck"])
                        if fault == "included":
                            change["recheck"] = [k for k in self.server.header if k in change["recheck"] + ["ordine"]]
                    result = doc.pop("result")
                    self.server.basis = h(doc)
                    result["binding"].update(planHash=h(doc["plan"]), basisHash=h(doc))
                    doc["result"] = result
                self.server.build = alter
                steps = self.drive()
                if fault == "included":
                    self.complete(steps)
                else:
                    self.assertEqual(steps[1]["outcome"], "ERROR")
                    self.assertFalse(self.server.confirmed)

    def test_deferred_pass(self):
        def edit(body):
            if body.get("state") == "APPROVED":
                outcome = self.server.outcome
                outcome["results"] = [dict(ruleHash=h("rule"), status="PASS", evidenceRef="proof")]
                del outcome["outcomeHash"]
                outcome["outcomeHash"] = h(outcome)
        steps = self.alter(edit)
        self.assertEqual(steps[3]["outcome"], "ERROR")
        self.assertNotIn("urban.object.search", self.server.calls)

    def test_unit_direct_and_through_wait(self):
        for resumed in (False, True):
            with self.subTest(resumed=resumed):
                self.load("A")
                pending = []
                def wire(*args):
                    if args[2] == "/mcp":
                        req = json.loads(args[4])
                        params = req["params"]
                        if resumed and params.get("name") == "source.file.preview":
                            pending.append(params["arguments"])
                            nxt = poll()
                            nxt["arguments"]["resumeArguments"] = pending[0]
                            body = dict(code="NEW_WINDOW", retryable=True, next=nxt)
                            return dict(jsonrpc="2.0", id=req["id"], result=dict(isError=True, structuredContent=body))
                        if pending:
                            self.assertEqual(params["name"], "ouf.wait")
                            self.assertEqual(params["arguments"]["resumeArguments"], pending[0])
                            obs = self.server.invoke("source.file.preview", pending.pop())
                            body = dict(changed=True, observation=obs, next=obs.pop("next"))
                            return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=body))
                    return self.server(*args)
                steps = self.drive(wire)
                self.complete(steps)
                self.sleep.assert_called_with(1)
                self.assertEqual("source.file.preview" in self.server.calls, not resumed)
                for fact in ("PROFILE_COLUMNS", "READY", "TABLE"):
                    self.assertIn(fact, json.dumps(steps[0]["exchanges"]))

    def test_prefilled_class_and_draft_key(self):
        for projected in (False, True):
            with self.subTest(projected=projected):
                self.load("A")
                self.server.class_read = not projected
                choices = list(map(json.loads, self.lines.splitlines()))
                choices[0] = dict(event="class", select=self.server.class_ref, reason=choices[0]["reason"])
                self.lines = b"".join(json.dumps(c).encode() + b"\n" for c in choices)
                offered = []
                def edit(body):
                    nxt = body.get("next", {})
                    if "alternatives" in nxt:
                        nxt.update(reasonCode="NEW_DIALOG", actor="FUTURE")
                        options = nxt["alternatives"]
                        if "rowClassChoice" in options[-1]["arguments"]:
                            other = json.loads(json.dumps(options[-1]))
                            other["arguments"].update(commandKey=uid(), rowClassChoice=dict(
                                action="SELECT", classRef="urn:other"))
                            options.insert(0, other)
                        else:
                            self.assertEqual(options[0]["arguments"]["view"], "TABLE_DRAFT")
                            offered.append(body["tableDraft"]["proposalKey"])
                self.complete(self.alter(edit))
                self.assertEqual(self.server.commands, offered)
                self.assertEqual(len(offered), 2)

    def test_temporary_feedback_page_and_restart(self):
        for last in (False, True):
            with self.subTest(last=last):
                self.load("B")
                pages = []
                invoke = self.server.invoke
                def temporary(tool, args):
                    if last and tool == "ouf.wait" and len(pages) == 2:
                        return dict(changed=True, observation=dict(analysisId="a"*64, revision=1,
                                    station="PROPOSE", status="CHANGES_REQUESTED"), next=read_model())
                    body = invoke(tool, args)
                    if body.get("data", {}).get("status") == "CHANGES_REQUESTED":
                        pages.append(args.get("offset", 0))
                        if len(pages) == (2 if last else 1):
                            body["station"] = "ATTESA_LOTTO"
                            if last:
                                body["next"] = poll()
                    return body
                self.server.invoke = temporary
                self.complete(self.drive(external=True))
                self.assertEqual(pages, [0, len(self.notes)] * (2 if last else 1))
                self.assertEqual(json.loads(self.view.getvalue().splitlines()[-1])["feedback"], self.notes)

    def test_profile_job_across_polls(self):
        for fault in ("none", "observation", "projection"):
            with self.subTest(fault=fault):
                self.load("A")
                invoke = self.server.invoke
                job = uid()
                projection = dict(assetId=self.server.asset, jobId=job)
                profile, waits = [], []
                def delayed(tool, args):
                    if tool == "source.file.profile":
                        profile.append(invoke(tool, args))
                        return dict(**projection, status="QUEUED", next=poll())
                    if tool == "ouf.wait" and profile:
                        waits.append(args)
                        if len(waits) == 1 and fault != "observation":
                            nxt = poll()
                            nxt["arguments"]["resumeArguments"] = dict(projection, jobId=uid()) if fault == "projection" else projection
                            return dict(changed=False, observation=dict(assetId=self.server.asset, status="RUNNING"), next=nxt)
                        if fault == "none":
                            self.assertEqual(args["resumeArguments"], projection)
                        obs = profile.pop()
                        obs.update(status="SUCCEEDED", assetId=self.server.asset, jobId=uid() if fault == "observation" else job)
                        return dict(changed=True, observation=obs, next=obs.pop("next"))
                    return invoke(tool, args)
                self.server.invoke = delayed
                steps = self.drive()
                if fault == "none":
                    self.complete(steps)
                    self.assertEqual(len(waits), 2)
                else:
                    self.assertIn("jobId", steps[0]["firstDivergence"]["reason"])
                    self.assertEqual(len(waits), 1)
                    self.assertNotIn("source.file.preview", self.server.calls)

    def test_reread_registered_changes_after_expiry(self):
        clock = [1800000000]
        def edit(body):
            if self.server.revision == 1:
                if "challengeExpiresAt" in body:
                    body["challengeExpiresAt"] = "2027-01-15T08:00:01Z"
                if body.get("state") == "CHANGES_REQUESTED":
                    clock[0] += 2
        with patch("time.time", side_effect=lambda: clock[0]):
            self.complete(self.alter(edit))
        self.assertEqual(clock[0], 1800000002)
        self.assertEqual(sum(p.endswith("/changes") for p in self.server.calls), 1)
        self.assertEqual(self.server.calls.count("/trusted-human/onboarding/api/" + self.server.cards[0]["challenge_id"]), 2)

    def test_unknown_labels_are_observations(self):
        def edit(body):
            if "next" in body:
                body["next"]["reasonCode"] = "V2_DIFFERENT"
                body["newField"] = True
            if "unitSummary" in body:
                body.update(status="FUTURE_PROFILE", code="profile.vNext")
            if "tableDraft" in body:
                body.update(phase="OTHER_PHASE", state="EVOLVING")
                for item in body["tableDraft"]["items"]:
                    item["disposition"]["kind"] = "NEW_KIND"
            if "station" in body:
                body["station"] = "NEW_STATION"
                body["data"]["status"] = "OWNER_IN_PROGRESS"
            if "station" in (body.get("observation") or {}):
                body["observation"].update(station="NEW_STATION", status="ANOTHER_STATE")
        steps = self.alter(edit)
        self.complete(steps)
        for label in ("V2_DIFFERENT", "FUTURE_PROFILE", "profile.vNext", "OTHER_PHASE", "EVOLVING",
                      "NEW_KIND", "NEW_STATION", "OWNER_IN_PROGRESS", "ANOTHER_STATE"):
            self.assertIn(label, json.dumps(steps))

    def test_identity_across_pages_waits_and_decisions(self):
        for fault in ("profileId", "assetId", "unitRef", "analysisId", "revision", "basisHash",
                      "sourceId", "practiceRef", "modelId", "batchId", "challengeId", "confirmation"):
            with self.subTest(fault=fault):
                self.load("A")
                def edit(body):
                    if fault == "profileId" and "unitSummary" in body:
                        body["profileId"] = uid()
                    if "origin" in body and fault in ("assetId", "unitRef"):
                        body["origin"][fault] = uid()
                    obs = body.get("observation") or {}
                    if "station" in obs and fault in ("analysisId", "revision"):
                        obs[fault] = 2 if fault == "revision" else "b"*64
                    data = body.get("data", {})
                    if data.get("status") == "CHANGES_REQUESTED" and not data["hasMore"]:
                        if fault == "basisHash":
                            body[fault] = h("other")
                        elif fault in data:
                            data[fault] = uid()
                    if fault == "challengeId" and body.get("state") == "CHANGES_REQUESTED":
                        body[fault] = uid()
                    if fault == "confirmation" and body.get("state") == "APPROVED":
                        body["challengeId"] = uid()
                steps = self.alter(edit)
                self.assertIn("ERROR", [s["outcome"] for s in steps])
                self.assertNotIn("urban.object.search", self.server.calls)
                if fault != "confirmation":
                    self.assertFalse(self.server.confirmed)

    def test_early_effect_and_deadline(self):
        for fault in ("search", "published", "delay", "elapsed"):
            with self.subTest(fault=fault):
                self.load("A")
                clock = [0]
                def edit(body):
                    if body.get("station") == "VERIFY":
                        if fault == "search":
                            body["next"].update(tool="urban.object.search", action="CALL_TOOL",
                                arguments=dict(sourceId=self.server.source, practiceRef=self.server.practice,
                                               canonicalType="CSV", publicationRef=self.server.publication))
                        elif fault == "published":
                            body["data"]["status"] = "PUBLISHED"
                        elif fault == "delay":
                            body["next"]["pollAfterSeconds"] = 61
                        else:
                            clock[0] += 61
                with patch("time.monotonic", side_effect=lambda: clock[0]):
                    steps = self.alter(edit)
                self.assertEqual(steps[0]["outcome"], "ERROR")
                self.assertNotIn("urban.object.search", self.server.calls)
                self.assertFalse(self.server.cards)

    def test_changed_distribution_with_same_totals_and_fresh_hash(self):
        self.load("B")
        def edit(body):
            if body.get("state") == "APPROVED":
                outcome = self.server.outcome
                outcome["measures"][0]["distribution"][0]["bucketHash"] = h("other")
                del outcome["outcomeHash"]
                outcome["outcomeHash"] = h(outcome)
        steps = self.alter(edit)
        self.assertIn("distribuzione", steps[3]["firstDivergence"]["reason"])
        self.assertNotIn("urban.object.search", self.server.calls)

    def test_decision_deadline_checked_at_post(self):
        for revision in (1, 2):
            with self.subTest(revision=revision):
                self.load("A")
                clock = [1800000000]
                material = self.fake_material
                def read_session(path):
                    if path.name == "review" and len(self.server.cards) == revision and self.server.revision == revision:
                        clock[0] += 2
                    return material(path)
                self.fake_material = read_session
                def edit(body):
                    if self.server.revision == revision and "challengeExpiresAt" in body:
                        body["challengeExpiresAt"] = "2027-01-15T08:00:01Z"
                with patch("time.time", side_effect=lambda: clock[0]):
                    steps = self.alter(edit)
                self.fake_material = material
                self.assertIn("scaduta", steps[revision]["firstDivergence"]["reason"])
                self.assertFalse(self.server.confirmed)
                self.assertEqual(hasattr(self.server, "notes"), revision == 2)

    def test_same_challenge_cannot_be_substituted(self):
        for fault in ("link", "card", "cancelled", "progress", "prepare"):
            with self.subTest(fault=fault):
                self.load("B")
                def edit(body):
                    card = body.get("card", {})
                    human = body.get("next", {}).get("human", {})
                    if fault == "link" and human.get("decisionKind") == "APPROVE_OR_REJECT":
                        human["reviewUrl"] = human["reviewUrl"].replace(self.server.challenge, uid())
                    if fault == "card" and "progress" in card:
                        card["challenge_id"] = uid()
                    if fault == "progress" and "progress" in card:
                        card["progress"]["challengeId"] = uid()
                    if fault == "cancelled" and card.get("status") == "CANCELLED":
                        card["challenge_id"] = uid()
                    if fault == "prepare" and self.server.revision == 2 and "challengeId" in body:
                        body["challengeId"] = self.server.cards[0]["challenge_id"]
                steps = self.alter(edit)
                self.assertIn("ERROR", [s["outcome"] for s in steps])
                self.assertFalse(self.server.confirmed)
                if fault in ("link", "card", "progress"):
                    self.assertFalse(hasattr(self.server, "notes"))

    def test_link_repeated_after_approval(self):
        for same in (True, False):
            with self.subTest(same=same):
                self.load("B")
                seen = []
                def edit(body):
                    if self.server.confirmed and not seen and body.get("next", {}).get("action") == "POLL":
                        seen.append(1)
                        body["next"] = wait("APPROVE_OR_REJECT", "/trusted-human/onboarding/?challenge="
                                            + (self.server.challenge if same else uid()))
                steps = self.alter(edit)
                self.assertTrue(seen)
                if same:
                    self.complete(steps)
                else:
                    self.assertIn("ERROR", [s["outcome"] for s in steps])

    def test_optional_details_and_comparison_values(self):
        self.load("A-semi")
        self.raw = self.raw.replace(b"\r\n", b"\r\n  ", 1)
        self.oracle["fileHash"] = h(self.raw)
        self.server = StrictServer(self.raw)
        def edit(body):
            if "visibleHash" in body:
                body["newField"] = True
            if body.get("state") == "APPROVED":
                outcome = self.server.outcome
                outcome.update(optionalEvidence=True)
                del outcome["outcomeHash"]
                outcome["outcomeHash"] = h(outcome)
        self.complete(self.alter(edit))

    def test_command_error_can_offer_a_read_without_repeating_the_command(self):
        def wire(*args):
            response = self.server(*args)
            if self.server.calls[-1] == "source.file.profile":
                body = response["result"]["structuredContent"]
                response["result"].update(isError=True, structuredContent=dict(
                    code="SEE_PROFILE", retryable=False, next=body["next"]))
            return response
        self.complete(self.drive(wire))
        self.assertEqual(self.server.calls.count("source.file.profile"), 1)
