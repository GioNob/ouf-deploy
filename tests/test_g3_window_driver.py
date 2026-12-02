"""Transition-table and custody tests without runtime services."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.semantic_g3_window import driver as D
from tools.semantic_g3_window.controllers import plan_body, responses
from tools.semantic_g3_window.host import Host, OPERATED


class SimulatedCut(BaseException):
    pass


class FakeClock:
    def __init__(self):
        self.now = 100

    def __call__(self):
        return self.now


class Backend:
    def __init__(self):
        self.frames = {"head": "N", "stopped": False, "bootId": "a", "generation": 2}
        self.calls = []
        self.pending = D.Recovery("ready")
        self.on_effect = lambda _: None

    def live(self, state, pending=None):
        return deepcopy(self.frames)

    def prepare(self, state, step, folder, live):
        return {"action": step}

    def recover(self, state, plan, folder, live):
        return self.pending

    def can_leave(self, state, plan, folder, live, recovery):
        return False

    def execute(self, state, plan, folder, live):
        self.calls.append(plan["step"])
        self.on_effect(plan["step"])
        return {"status": "OK", "head": live["head"], "live": live}

    def verify_saved(self, state, plan, result, live):
        D.require(result["live"] == live, "SAVED_EVIDENCE_CHANGED")
        return D.Recovery("done", result)

    def accept(self, state, plan, folder, result):
        return result


class Transitions(unittest.TestCase):
    def test_paths_have_no_implicit_effect(self):
        for kind, sequence, skip in (
            ("forward", D.FORWARD, []), ("original", D.ORIGINAL, []),
            ("original", D.ORIGINAL[1:], ["restore"]), ("reverse", D.REVERSE, []),
            ("reverse", D.REVERSE[1:], ["stop"]),
        ):
            with self.subTest(kind=kind, skip=skip):
                state = {"leg": {"kind": kind, "skip": skip}, "done": {}}
                for step in sequence:
                    self.assertEqual(step, D.next_step(state))
                    state["done"][step] = {"status": "OK"}
                self.assertIsNone(D.next_step(state))

    def test_d080_uses_signed_head_when_pointer_still_g2(self):
        state = {"leg": {"kind": "forward"}, "done": {"stop": {"head": "N"}}}
        live = {"head": "N", "stopped": True, "generation": 2}
        self.assertEqual(D.return_kind(state, live), "original")
        live["head"] = "N+1"
        self.assertIsNone(D.return_kind(state, live))
        state["done"]["issue"] = {"head": "N+1"}
        self.assertEqual(D.return_kind(state, live), "signed")

    def test_reverse_denial_and_unsigned_boot_rollover_are_distinct(self):
        state = {"leg": {"kind": "reverse", "head": "N+1", "bootId": "a", "skip": ["stop"]},
                 "done": {}}
        live = {"bootId": "b", "head": "N+1"}
        self.assertEqual(D.return_kind(state, live), "new-boot")
        live["head"] = "N+2"
        self.assertIsNone(D.return_kind(state, live))
        state["done"] = {"issue": {"head": "N+2"}, "cas": {"status": "REVERSE_SEAL_CHANGED"}}
        self.assertEqual(D.next_step(state), "return")
        self.assertEqual(D.return_kind(state, live), "next-successor")


class Custody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backend = Backend()
        self.clock = FakeClock()
        self.window = D.Window({"opensAt": 99, "closesAt": 200}, self.clock, self.clock)
        for name, effect in {
            "private": lambda path, expected=None: self.read(path, expected),
            "sync": lambda path: None,
            "write_once": lambda path, value: Path(path).write_bytes(value),
        }.items():
            active = patch.object(D.B, name, side_effect=effect)
            active.start()
            self.addCleanup(active.stop)

    def read(self, path, expected):
        value = Path(path).read_bytes()
        if expected is not None:
            self.assertEqual(expected, D.B.sha(value))
        return value

    def driver(self):
        return D.Driver(self.root, "seal", self.window, self.backend)

    def test_wrong_digest_and_plan_drift_cannot_enter_controller(self):
        driver = self.driver()
        plan = driver.plan("preflight")
        with self.assertRaisesRegex(D.Held, "STEP_OUT_OF_ORDER"):
            driver.plan("start")
        with self.assertRaisesRegex(D.Held, "SELECTED_PLAN_DIGEST_REQUIRED"):
            driver.apply("preflight", "0" * 64)
        self.backend.frames["bootId"] = "b"
        with self.assertRaisesRegex(D.Held, "LIVE_CHANGED_REPLAN"):
            driver.apply("preflight", plan["planSha256"])
        corrected = driver.plan("preflight")
        self.assertNotEqual(plan["planSha256"], corrected["planSha256"])
        self.assertEqual(self.backend.calls, [])

    def test_cut_before_controller_then_after_receipt(self):
        driver = self.driver()
        digest = driver.plan("preflight")["planSha256"]
        self.backend.on_effect = lambda _: self.assertTrue(self.driver().approved())
        with patch.object(driver, "recover", side_effect=SimulatedCut):
            with self.assertRaises(SimulatedCut):
                driver.apply("preflight", digest)
        self.assertEqual(self.backend.calls, [])
        self.assertEqual(self.driver().plan("preflight")["planSha256"], digest)
        driver = self.driver()
        with patch.object(driver, "save", side_effect=SimulatedCut):
            with self.assertRaises(SimulatedCut):
                driver.apply("preflight", digest)
        self.assertEqual(self.driver().status()["pending"], "done")
        self.assertEqual(self.driver().apply("preflight", digest)["status"], "OK")
        self.assertEqual(self.driver().apply("preflight", digest)["status"], "ALREADY_RECORDED")
        self.assertEqual(self.backend.calls, ["preflight"])

    def test_unproven_effect_holds_without_invocation(self):
        driver = self.driver()
        digest = driver.plan("preflight")["planSha256"]
        self.backend.pending = D.Recovery("held", reason="MISSING_RECEIPT")
        with self.assertRaisesRegex(D.Held, "MISSING_RECEIPT"):
            driver.apply("preflight", digest)
        self.assertEqual(self.driver().status()["missing"], "MISSING_RECEIPT")
        self.assertEqual(self.backend.calls, [])

    def test_expiry_after_application_prevents_publication(self):
        driver = self.driver()
        driver.state["leg"] = {"kind": "original", "id": "original", "skip": ["restore", "start"]}
        driver.save()
        digest = driver.plan("smoke")["planSha256"]
        self.backend.on_effect = lambda _: setattr(self.clock, "now", 200)
        with self.assertRaisesRegex(D.Held, "WINDOW_CLOSED"):
            driver.apply("smoke", digest)
        self.assertNotIn("smoke", self.driver().state["done"])
        self.assertEqual(list(self.root.glob("attempt-*/receipt.json")), [])

    def test_operate_result_compares_decoded_json_with_trailing_lf(self):
        h = Host.__new__(Host)
        stamp = "b" * 64
        work = self.root / "work"
        work.mkdir()
        (work / "result.json").write_bytes(b"")
        live = {"head": stamp, "sequence": 3, "pointer": stamp, "bootId": "a",
                "running": True, "roles": {role: {"cid": role} for role in ("adapter", "southbound")}}
        body = {"schema": "operation-fixture", "action": "start", "outputDirectory": str(work),
                "observation": {"authorization": {"sha256": stamp}, "candidates": {
                    role: {"cid": role, "epoch": {"epoch": 1}} for role in live["roles"]}}}
        proposal = {"status": "PLAN_READY", "planSha256": D.B.digest(body), **body}
        claim = plan_body("operate", proposal)
        native = self.root / "controller-plan.json"
        native.write_bytes(D.B.canonical(claim))
        result = {"schema": body["schema"], "status": OPERATED["start"], "action": "start",
                  "lastObservation": deepcopy(body["observation"]), "planSha256": claim["planSha256"]}
        for role in live["roles"]:
            result["lastObservation"]["candidates"][role]["epoch"]["epoch"] = 2
        (work / "result.json").write_bytes(D.B.canonical(result))
        (self.root / "call-ok.json").write_bytes(D.B.canonical(result) + b"\n")
        (self.root / "call-partial.json").write_bytes(b"{")
        self.assertEqual(list(responses(self.root))[0][1], result)
        plan = {"step": "start", "before": live,
                "controller": {"proposal": proposal, "nativePlan": D.reference(native)}}
        with patch("tools.semantic_g3_window.host.J.private_directory"), patch.object(h, "technical"):
            (work / "operate-claim.json").write_bytes(D.B.canonical(claim))
            self.assertEqual(h.recover_effect({}, plan, self.root, live).kind, "done")
            (self.root / "call-ok.json").write_bytes(D.B.canonical({**result, "extra": 1}) + b"\n")
            with self.assertRaisesRegex(D.Held, "OPERATE_STDOUT_DRIFT"):
                h.recover_effect({}, plan, self.root, live)



    def test_signed_head_recovery_uses_original_issue_claim(self):
        h = Host.__new__(Host)
        h.chain = self.root / "authorization"
        h.chain.mkdir()
        work = self.root / "work"
        work.mkdir()
        before = {"head": "N", "sequence": 1, "pointer": "g2", "bootId": "a"}
        payload = {"sequence": 2, "supersedes": "N", "decision": "OPERATE"}
        signed = {"head": D.B.digest(payload), "sequence": 2, "pointer": "g2", "bootId": "b"}
        claim = {"schema": "issue-fixture", "outputDirectory": str(work), "payload": payload,
                 "payloadSha256": signed["head"]}
        proposal = {"status": "PLAN_READY", **claim, "planSha256": D.B.digest(claim)}
        plan_path = self.root / "controller-plan.json"
        plan_path.write_bytes(D.B.canonical(claim))
        plan = {"step": "issue", "before": before, "controller": {
            "proposal": proposal, "nativePlan": D.reference(plan_path), "transition": {"fixture": True}}}
        with patch("tools.semantic_g3_window.host.J.private_directory"):
            self.assertEqual(h.recover_effect({}, plan, self.root, before).kind, "ready")
            (work / "issue-claim.json").write_bytes(D.B.canonical(claim))
            self.assertEqual(h.recover_effect({}, plan, self.root, before).kind, "ready")
            (work / "ouf-operation-signing-cut").mkdir()
            with self.assertRaisesRegex(D.Held, "ISSUE_SIGNING_OUTCOME_UNCERTAIN"):
                h.recover_effect({}, plan, self.root, before)
            (work / "ouf-operation-signing-cut").rmdir()
            (work / "prepared-signature.json").write_bytes(b"fixture-envelope")
            (h.chain / "2.json").write_bytes(D.B.canonical(payload))
            (h.chain / "2.signature.json").write_bytes(b"fixture-envelope")
            # live() must already have authenticated the complete chain.
            self.assertEqual(h.recover_effect({}, plan, self.root, signed).kind, "ready")
            result = {"status": "SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED",
                      "schema": claim["schema"], "decision": "OPERATE", "sequence": 2,
                      "authorizationRoot": str(h.chain), "payloadSha256": signed["head"],
                      "planSha256": proposal["planSha256"]}
            (work / "result.json").write_bytes(D.B.canonical(result))
            recovered = h.recover_effect({}, plan, self.root, signed)
            self.assertEqual(recovered.kind, "done")
            self.assertEqual(recovered.receipt["head"], signed["head"])

    def test_expected_inverse_cas_denial_remains_bound_to_claim(self):
        from tools.semantic_lease_kernel_migration import transition_g3 as T

        h = Host.__new__(Host)
        body = {"schema": T.RETURN, "bindings": {"claim": str(self.root / "reverse-claim")},
                "forward": {"planSha256": "1" * 64}, "planSha256": "2" * 64}
        live = {"fence": T.fence_token(body), "head": "N+2", "pointer": "g3", "stopped": True}
        plan = {"step": "cas", "before": live, "controller": {"migration": body}}
        denial = {"schema": T.RETURN, "status": "HELD", "reason": T.STALE_SEAL,
                  "planSha256": body["planSha256"], "startAuthorized": False, "leaseAuthorized": False}
        (self.root / "call-denial.json").write_bytes(D.B.canonical(denial) + b"\n")
        recovered = h.recover_migration({}, plan, self.root, live)
        self.assertEqual(recovered.receipt["status"], "REVERSE_SEAL_CHANGED")
        with self.assertRaisesRegex(D.Held, "REVERSE_CAS_DENIAL_UNPROVEN"):
            h.recover_migration({}, plan, self.root, {**live, "pointer": "different"})


if __name__ == "__main__":
    unittest.main()

