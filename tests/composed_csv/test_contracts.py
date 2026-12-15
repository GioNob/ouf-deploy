"""Regressioni 113-c, con binding e hash ricalcolati dopo le alterazioni."""
import json
import unittest
from copy import deepcopy

import test_driver
from fake_server import StrictServer, call, h, poll, uid
from tools.composed_csv.driver.common import Divergence
from tools.composed_csv.driver.evidence import profile


class Contracts(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp
    load = test_driver.DriverTests.load
    cfg = test_driver.DriverTests.cfg
    drive = test_driver.DriverTests.drive
    fake_material = test_driver.DriverTests.fake_material

    def play(self, edit=lambda body: None, *, proof=True, external=False):
        self.proof = self.root / "lot.json" if proof else None

        def wire(*args):
            response = self.server(*args)
            body = response.get("result", {}).get("structuredContent", response)
            edit(body)
            if self.proof and body.get("state") == "APPROVED":
                self.proof.write_bytes(json.dumps(self.server.outcome).encode())
            return response
        return self.drive(wire, external)

    def test_profiled_attachment(self):
        self.doc["upload"] = {"fileId": "file_fake", "downloadUrlFile": "url"}
        self.server = StrictServer(self.raw, attachment=True)
        def edit(body):
            if self.server.calls[-1] == "source.file.upload":
                body["status"] = "PROFILED"
        self.assertEqual(self.play(edit)[4]["outcome"], "PASS")

    def test_refused_wait_keeps_pending_command(self):
        def wire(*args):
            if args[2] == "/mcp":
                req = json.loads(args[4])
                params = req["params"]
                if params.get("name") == "source.analysis.plan" and not held:
                    held.append(params["arguments"])
                    step = poll()
                    step["arguments"]["resumeArguments"] = held[0]
                    body = dict(code="WINDOW_EXHAUSTED", retryable=True, next=step)
                elif params.get("name") == "ouf.wait" and len(held) in (1, 2):
                    self.assertEqual(params["arguments"]["resumeArguments"], held[0])
                    held.append(None)
                    step = poll()
                    step["arguments"]["resumeArguments"] = held[0]
                    body = dict(code="WINDOW_EXHAUSTED", retryable=True, changed=False, observation=None, next=step)
                    if len(held) == 3:
                        body = dict(changed=False, observation=None, next=call("analysis.plan", **held[0]))
                else:
                    return self.server(*args)
                return dict(jsonrpc="2.0", id=req["id"], result=dict(isError="code" in body, structuredContent=body))
            return self.server(*args)
        held = []
        steps = self.drive(wire)
        self.assertEqual([s["outcome"] for s in steps], ["PASS"] * 5, [s["firstDivergence"] for s in steps])
        self.assertEqual(len(held), 3)
        self.assertEqual(self.server.calls.count("source.analysis.plan"), 1)

    def test_retry(self):
        for fault in ("final", "direct", "ok", "key", "arguments", "tool", "resume"):
            with self.subTest(fault=fault):
                self.load("A")
                attempts = []
                waits = []
                def wire(*args):
                    if args[2] == "/mcp":
                        req = json.loads(args[4])
                        p = req["params"]
                        if p.get("name") == "source.analysis.decide" and "csvPlan" in p["arguments"]:
                            attempts.append(p["arguments"])
                            if len(attempts) == 1:
                                nxt = call("analysis.decide", **attempts[0]) if fault == "direct" else poll()
                                if fault == "resume":
                                    nxt["arguments"] = dict(nxt["arguments"], resumeArguments={"commandKey": uid()})
                                return dict(jsonrpc="2.0", id=req["id"], result=dict(isError=True,
                                            structuredContent=dict(code="WINDOW_EXHAUSTED",
                                                                   retryable=fault != "final", next=nxt)))
                        if p.get("name") == "ouf.wait" and len(attempts) == 1:
                            waits.append(p["arguments"])
                            nxt = call("analysis.decide", **deepcopy(attempts[0]))
                            if fault == "key":
                                nxt["arguments"]["commandKey"] = uid()
                            if fault == "arguments":
                                nxt["arguments"]["csvPlan"]["reason"] += "!"
                            if fault == "tool":
                                nxt = call("file.profile", assetId=self.server.asset, commandKey=uid())
                            return dict(jsonrpc="2.0", id=req["id"], result=dict(structuredContent=dict(
                                observation=None, changed=False, next=poll() if len(waits) == 1 else nxt)))
                    return self.server(*args)
                steps = self.drive(wire)
                if fault == "ok":
                    self.assertEqual(steps[0]["outcome"], "PASS", steps[0]["firstDivergence"])
                    self.assertEqual(attempts[0], attempts[1])
                    self.assertEqual(len(waits), 2)
                else:
                    self.assertEqual(steps[0]["outcome"], "ERROR")
                    self.assertEqual(len(attempts), 1)
                    self.assertEqual(self.server.calls.count("source.file.profile"), 1)
                    if fault in ("resume", "final"):
                        self.assertFalse(waits)

    def test_expired_card(self):
        for rev in (1, 2):
            for bad in (dict(challengeExpired=True), dict(challengeStatus="EXPIRED"),
                        dict(humanReviewPending=False), dict(challengeExpiresAt="2001-01-01T00:00:00Z")):
                with self.subTest(rev=rev, bad=bad):
                    self.load("A")
                    def edit(body):
                        if self.server.revision == rev and "progress" in body.get("card", {}):
                            body["card"]["progress"].update(bad)
                    self.assertEqual(self.play(edit)[rev-1]["outcome"], "ERROR")
                    self.assertFalse(self.server.confirmed)
                    if rev == 1:
                        self.assertFalse(hasattr(self.server, "notes"))

    def test_before_r2(self):
        self.load("B")
        def edit(body):
            data = body.get("data", {})
            if data.get("status") == "CHANGES_REQUESTED" and not data["hasMore"]:
                data["items"] = [dict(field="tipologia")]
        steps = self.play(edit, external=True)
        self.assertEqual(steps[1]["outcome"], "ERROR")
        self.assertEqual(len(self.view.getvalue().splitlines()), 2)
        self.assertEqual(len(self.server.commands), 1)

    def test_change_fields(self):
        self.load("A-semi")
        build = self.server.build
        def alter(plan):
            build(plan)
            if self.server.revision == 2:
                doc = self.server.document
                doc["plan"]["change"].update(fields=[self.server.header[-1]], recheck=self.server.header[:-1])
                result = doc.pop("result")
                self.server.basis = h(doc)
                result["binding"].update(planHash=h(doc["plan"]), basisHash=h(doc))
                doc["result"] = result
        self.server.build = alter
        def edit(body):
            data = body.get("data", {})
            if data.get("status") == "CHANGES_REQUESTED" and not data["hasMore"]:
                data["items"] = data["items"][:-1]
        self.assertEqual(self.play(edit)[1]["outcome"], "ERROR")
        self.assertFalse(self.server.confirmed)

    def test_complete(self):
        for bad in (dict(duplicateRows=1), dict(handoffCount=0), dict(results=[dict(
                ruleHash=h("rule"), status="FAIL", evidenceRef="proof")]), dict(measures=[])):
            with self.subTest(bad=bad):
                self.load("B")
                def edit(body):
                    if body.get("state") == "APPROVED":
                        doc = self.server.outcome
                        doc.update(bad)
                        del doc["outcomeHash"]
                        doc["outcomeHash"] = h(doc)
                self.assertEqual(self.play(edit)[3]["outcome"], "ERROR")

    def test_no_proof(self):
        self.load("B")
        def edit(body):
            if "visibleHash" in body:
                body.update(visibleHash=h("other"), sequenceNo=10, lotId=uid())
        last = self.play(edit, proof=False)[4]
        self.assertEqual(last["outcome"], "NON ESEGUITO IN PARTE")
        self.assertFalse(last["outcomeCompared"])

    def test_empty_and_short(self):
        raw = b'a;b\r\nx;y\r\n\r\nz;w\r\n'
        _, stats = profile(raw, ";")
        self.assertEqual(stats["rowCount"], 2)
        self.assertEqual(stats["fileHash"], h(raw))
        with self.assertRaisesRegex(Divergence, "riga 5"):
            profile(raw + b"short\r\n", ";")
        self.load("B")
        self.raw = self.raw.replace(b"\n", b"\n\n")
        self.oracle["fileHash"] = h(self.raw)
        self.server = StrictServer(self.raw)
        self.assertEqual(self.play()[4]["outcome"], "PASS")

    def test_unclassified(self):
        self.load("B")
        choices = list(map(json.loads, self.lines.splitlines()))
        choices[1]["csvPlan"]["fields"] = {"tipologia": {"reader": "VALUE_MAP_V2"}}
        self.lines = b"".join(json.dumps(c).encode() + b"\n" for c in choices)
        self.assertIn("vocabolario non ancora verificato", self.drive()[0]["firstDivergence"]["reason"])
        self.assertFalse(self.server.commands)
