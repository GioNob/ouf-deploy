"""Transition-table and custody tests without runtime services."""
from contextlib import nullcontext
from copy import deepcopy
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.semantic_g3_window import driver as D
from tools.semantic_g3_window.controllers import (RUN_DELIVERY, delivery_file, exit_record, plan_body, responses)
from tools.semantic_g3_window.host import Host, ISSUED, OPERATED, T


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

    def verify_saved(self, state, plan, folder, result, live):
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

    def test_operate_result_requires_success_and_rejects_denial(self):
        for action in OPERATED:
            with self.subTest(action=action):
                self.operate_outcomes(action, self.root / action)

    def operate_outcomes(self, action, folder):
        h = Host.__new__(Host)
        stamp = "b" * 64
        work = folder / "work"
        work.mkdir(parents=True)
        live = {"head": stamp, "sequence": 3, "pointer": stamp, "bootId": "a",
                "running": action == "start", "stopped": action == "stop",
                "roles": {role: {"cid": role} for role in ("adapter", "southbound")}}
        body = {"schema": "operation-fixture", "action": action, "outputDirectory": str(work),
                "observation": {"authorization": {"sha256": stamp}, "candidates": {
                    role: {"cid": role, "epoch": {"epoch": 1}} for role in live["roles"]}}}
        proposal = {"status": "PLAN_READY", "planSha256": D.B.digest(body), **body}
        claim = plan_body("operate", proposal)
        native = folder / "controller-plan.json"
        native.write_bytes(D.B.canonical(claim))
        result = {"schema": body["schema"], "status": OPERATED[action], "action": action,
                  "lastObservation": deepcopy(body["observation"]), "planSha256": claim["planSha256"]}
        for role in live["roles"]:
            result["lastObservation"]["candidates"][role]["epoch"]["epoch"] = 1 + int(action == "start")
        (work / "result.json").write_bytes(D.B.canonical(result))
        capture = folder / "call-ok.json"
        capture.write_bytes(D.B.canonical(result) + b"\n")
        (folder / "call-partial.json").write_bytes(b"{")
        self.assertEqual(list(responses(folder))[0][1], result)
        plan = {"step": action, "before": live,
                "controller": {"proposal": proposal, "nativePlan": D.reference(native)}}
        with patch("tools.semantic_g3_window.host.J.private_directory"), patch.object(h, "technical"):
            (work / "operate-claim.json").write_bytes(D.B.canonical(claim))
            with self.assertRaisesRegex(D.Held, "OPERATE_CONTROLLER_EXIT_UNPROVEN"):
                h.recover_effect({}, plan, folder, live)
            D.atomic(exit_record(capture), {"code": 1, "stdoutSha256": D.B.sha(capture.read_bytes())})
            with self.assertRaisesRegex(D.Held, "OPERATE_CONTROLLER_EXIT_UNPROVEN"):
                h.recover_effect({}, plan, folder, live)
            D.atomic(exit_record(capture), {"code": 0, "stdoutSha256": D.B.sha(capture.read_bytes())})
            self.assertEqual(h.recover_effect({}, plan, folder, live).kind, "done")
            denial = folder / "call-denial.json"
            denial.write_bytes(D.B.canonical({"status": "HELD", "reason": "OPERATION_IO_UNPROVEN"}) + b"\n")
            with self.assertRaisesRegex(D.Held, "OPERATION_IO_UNPROVEN"):
                h.recover_effect({}, plan, folder, live)
            denial.unlink()
            capture.write_bytes(D.B.canonical({**result, "extra": 1}) + b"\n")
            with self.assertRaisesRegex(D.Held, "OPERATE_STDOUT_DRIFT"):
                h.recover_effect({}, plan, folder, live)

    def issue_plan(self):
        h = Host.__new__(Host)
        h.chain = self.root / "authorization"
        h.chain.mkdir()
        folder = self.root / "attempt-issued"
        work = folder / "work"
        work.mkdir(parents=True)
        before = {"head": "N", "sequence": 1, "pointer": "g2", "bootId": "a", "wrapper": "old",
                  "owner": "g2", "generation": 2, "signedGeneration": 2, "selectionPlan": None,
                  "fence": {"plan": "stage"}, "roles": {"adapter": {"cid": "adapter"}},
                  "stopped": True, "leaseState": "QUIESCED", "leaseAuthorized": False, "startAuthorized": False}
        payload = {"sequence": 2, "supersedes": "N", "decision": "OPERATE"}
        signed = {**before, "head": D.B.digest(payload), "sequence": 2, "signedGeneration": 3}
        claim = {"schema": "issue-fixture", "outputDirectory": str(work), "payload": payload,
                 "payloadSha256": signed["head"]}
        proposal = {"status": "PLAN_READY", **claim, "planSha256": D.B.digest(claim)}
        plan_path = folder / "controller-plan.json"
        D.atomic(plan_path, claim)
        plan = {"step": "issue", "before": before, "windowSha256": "seal", "leg": "forward", "controller": {
            "proposal": proposal, "nativePlan": D.reference(plan_path), "transition": {"fixture": True}}}
        return h, folder, before, signed, plan, claim

    def test_uncertain_signature_holds_after_scratch_cleanup(self):
        h, folder, before, _, plan, claim = self.issue_plan()
        work = folder / "work"
        with patch("tools.semantic_g3_window.host.J.private_directory"), patch.object(h, "gate"):
            self.assertEqual(h.recover_effect({}, plan, folder, before).kind, "ready")
            (work / "issue-claim.json").write_bytes(D.B.canonical(claim))
            with self.assertRaisesRegex(D.Held, "ISSUE_SIGNING_OUTCOME_UNCERTAIN"):
                h.recover_effect({}, plan, folder, before)
            (work / "prepared-signature.json").write_bytes(b"fixture-envelope")
            with patch("tools.semantic_g3_window.host.J.sync_verified") as sync:
                self.assertEqual(h.recover_effect({}, plan, folder, before).kind, "ready")
                sync.assert_called_once()

    def test_saved_issue_reconciles_after_reboot_and_records_done(self):
        h, folder, before, signed, plan, claim = self.issue_plan()
        work = folder / "work"
        with patch("tools.semantic_g3_window.host.J.private_directory"), \
                patch("tools.semantic_g3_window.host.J.sync_verified"):
            D.atomic(work / "issue-claim.json", claim)
            (work / "prepared-signature.json").write_bytes(b"fixture-envelope")
            (h.chain / "2.json").write_bytes(D.B.canonical(claim["payload"]))
            (h.chain / "2.signature.json").write_bytes(b"fixture-envelope")
            D.atomic(work / "result.json", {"status": ISSUED, "schema": claim["schema"], "decision": "OPERATE",
                "sequence": 2, "authorizationRoot": str(h.chain), "payloadSha256": signed["head"],
                "planSha256": D.B.digest(claim)})
            recovered = h.recover_effect({}, plan, folder, signed)
            D.atomic(folder / "plan.json", plan)
            selected = D.reference(folder / "plan.json")
            driver = D.Driver(self.root, "seal", self.window, h)
            driver.state["done"] = {step: {} for step in D.FORWARD[:D.FORWARD.index("issue")]}
            driver.state["done"]["stop"]["head"] = before["head"]
            driver.state["selected"] = {"plan": selected, "approved": True}
            driver.save()
            D.atomic(folder / "receipt.json", {"planSha256": selected["sha256"], "result": recovered.receipt})
            reboot = {**signed, "bootId": "b", "leaseState": "BLOCKED"}
            with patch.object(h, "live", return_value=reboot), patch.object(h, "execute") as execute:
                self.assertEqual(driver.status()["pending"], "done")
                driver.apply("issue", selected["sha256"])
                execute.assert_not_called()
                driver = D.Driver(self.root, "seal", self.window, h)
                self.assertEqual(driver.state["done"]["issue"]["head"], signed["head"])
                self.assertEqual(driver.status()["return"], "signed")

    def test_issue_inputs_use_role_indexed_key_paths_on_both_legs(self):
        host = Host.__new__(Host)
        host.install = self.root
        authority, inputs = self.root / "authority.json", self.root / "inputs.json"
        D.atomic(authority, {"keyBindings": {"installer": {"path": "/keys/install"},
                                            "approver": {"path": "/keys/approve"}}})
        D.atomic(inputs, {})
        head = {"authorization": {"roles": {role: {"tableName": role} for role in ("adapter", "southbound")}}}
        with patch.object(host, "bindings", return_value=({"authority": D.reference(authority)}, None, [], [])):
            for stage in ({"source": {"head": head}}, {"previousHead": head}):
                with patch.object(host, "stage_plan", return_value=stage):
                    args = host.change_args({}, "issue", {"inputs": D.reference(inputs), "issuedAt": 1}, {}, self.root)
                    paths = [args[i + 1] for i, arg in enumerate(args) if arg == "--private-key-path"]
                    self.assertEqual(paths, ["/keys/approve", "/keys/install"])

    def test_digest_denial_replans_in_existing_unclaimed_directory(self):
        host = Host.__new__(Host)
        host.install = self.root
        for step, reason in (("issue", "PLAN_DIGEST_MISMATCH"), ("upgrade", "R3_PLAN_DIGEST_CHANGED")):
            with self.subTest(step=step):
                folder = self.root / step
                work = folder / "work"
                work.mkdir(parents=True)
                body = {"outputDirectory": str(work)}
                if step == "upgrade":
                    body["planSha256"] = D.B.digest(body)
                proposal = {"status": "PLAN_READY", "planSha256": D.B.digest(body), **body}
                D.atomic(folder / "controller-plan.json", body)
                before = {}
                plan = {"step": step, "before": before, "controller": {"proposal": proposal,
                        "nativePlan": D.reference(folder / "controller-plan.json")}}
                D.atomic(folder / "call-denied.json", {"status": "HELD", "reason": reason})
                (folder / "call-denied.json").write_bytes((folder / "call-denied.json").read_bytes() + b"\n")
                with patch("tools.semantic_g3_window.host.J.private_directory"):
                    self.assertEqual(host.recover_effect({}, plan, folder, before).kind, "replan")

    def test_original_requires_restore_evidence_when_staging_was_recorded(self):
        host = Host.__new__(Host)
        host.root = host.chain = self.root
        original = {"head": "N", "pointer": "g2", "generation": 2, "wrapper": "w", "sequence": 37,
                    "bootId": "a", "stopped": True, "fence": None}
        work = self.root / "d050-forward"
        work.mkdir()
        stage = {"schema": T.SCHEMA, "planSha256": "stage", "bindings": {
            "claim": str(work), "generation": str(self.root / "g3")}}
        stage_path = self.root / "stage.json"
        D.atomic(stage_path, stage)
        state = {"leg": {"kind": "forward", "id": "forward"}, "done": {"stop": {"head": "N"},
            "preflight": {"live": original}, "stage": {"controllerPlan": D.reference(stage_path)}}}
        with self.assertRaisesRegex(D.Held, "RESTORE_RECEIPT_REQUIRED"):
            host.return_context(state, original)
        active = {**original, "fence": T.fence_token(stage)}
        self.assertEqual(host.return_context(state, active)["leg"]["skip"], [])
        D.atomic(work / "restore-receipt.json", {"schema": T.SCHEMA, "planSha256": "stage",
                                                 "status": "LEASE_KERNEL_G2_RESTORED"})
        self.assertEqual(host.return_context(state, original)["leg"]["skip"], [])

    def test_new_boot_requires_previous_d050_and_fence_provenance(self):
        host = Host.__new__(Host)
        host.root = host.chain = self.root
        signed = self.root / "signed.json"
        D.atomic(signed, {"payloadSha256": "N"})
        state = {"leg": {"kind": "reverse", "id": "return-1", "head": "N", "bootId": "a"}, "done": {},
                 "history": [{"done": {"issue": {"head": "N", "native": D.reference(signed)}}}]}
        before = {"head": "N", "sequence": 4, "fence": None, "bootId": "b", "stopped": True}
        claim = self.root / "d050-return-1"
        self.assertEqual(host.return_context(state, before)["status"], "R2_SELECTED")
        with self.assertRaisesRegex(D.Held, "RETURN_PREVIOUS_D050_UNPROVEN"):
            host.return_context(state, {**before, "fence": {"claim": str(claim)}})
        claim.mkdir()
        with self.assertRaisesRegex(D.Held, "RETURN_PREVIOUS_D050_UNPROVEN"):
            host.return_context(state, before)
        plan = {"schema": T.RETURN, "previousHead": {"sha256": "N", "sequence": 4}, "planSha256": "return",
                "bindings": {"claim": str(claim)}, "forward": {"planSha256": "forward"}}
        D.atomic(claim / "plan.json", plan)
        state["done"]["stage"] = {"controllerPlan": D.reference(claim / "plan.json")}
        with patch("tools.semantic_g3_window.host.J.private_directory"):
            fence = T.fence_token(plan)
            with self.assertRaisesRegex(D.Held, "RETURN_PREVIOUS_FENCE_CHANGED"):
                host.return_context(state, {**before, "fence": {**fence, "planSha256": "other"}})
            self.assertEqual(host.return_context(state, {**before, "fence": fence})["status"], "R2_SELECTED")

    def test_preflight_binds_approved_sequence_and_epochs(self):
        host = Host.__new__(Host)
        path = self.root / "baseline.json"
        expected = dict.fromkeys(("adapter", "southbound"), 40)
        D.atomic(path, {"sequence": 37, "epochs": expected})
        host.value = {"baseline": D.reference(path)}
        live = {"sequence": 36, "generation": 2, "signedGeneration": 2, "running": True, "fence": None,
                "leaseAuthorized": True}
        with self.assertRaisesRegex(D.Held, "BASELINE_SEQUENCE_CHANGED"):
            host.preflight({}, self.root, live)
        live["sequence"] = 37
        host.commands, host.checkout, host.pointer, host.pin = None, self.root, self.root / "pointer", "abc"
        with patch("tools.semantic_g3_window.host.O.require_open"), \
                patch("tools.semantic_g3_window.host.pinned_tool", return_value=nullcontext((lambda _: b"{}", 0))), \
                patch.object(host, "application"), patch.object(D.B, "executable"), \
                patch.object(host, "config", return_value={"systemctl": {"path": "test", "sha256": "seal"}}), \
                patch.object(host, "read_command", side_effect=[b"abc\n", b"NeedDaemonReload=no\n" * 3]), \
                patch.object(host, "technical", return_value={**expected, "adapter": 39}), \
                self.assertRaisesRegex(D.Held, "BASELINE_EPOCH_CHANGED"):
            host.preflight({}, self.root, live)

    def test_delivery_launcher_rejects_non_root_or_writable_files(self):
        path = self.root / "deliver.py"
        path.write_bytes(b"pass\n")
        digest = D.B.sha(path.read_bytes())
        for owner, group, mode in ((1000, 0, 0o644), (0, 1000, 0o644), (0, 0, 0o664), (0, 0, 0o646)):
            with self.subTest(owner=owner, group=group, mode=oct(mode)):
                info = SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=owner, st_gid=group,
                                       st_size=5, st_nlink=1, st_mtime_ns=1, st_ctime_ns=1)
                with patch.object(D.B, "ancestors"), patch.object(os, "fstat", return_value=info), \
                        patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True), \
                        patch.object(os, "O_NONBLOCK", getattr(os, "O_NONBLOCK", 0), create=True), \
                        self.assertRaisesRegex(D.Held, "DELIVERY_TOOL_CUSTODY"):
                    with delivery_file(path, digest):
                        self.fail("unsafe launcher verified")

    def test_delivery_host_passes_the_verified_descriptor_to_the_child(self):
        host = Host.__new__(Host)
        host.root, host.checkout, host.pin, host.python = self.root, self.root, "a" * 40, sys.executable
        calls = []

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return b"{}"

        host.commands = SimpleNamespace(run=run)
        with patch("tools.semantic_g3_window.host.pinned_tool", return_value=nullcontext((None, 42))), \
                patch("tools.semantic_g3_window.host.J.make_directory"), \
                patch("tools.semantic_g3_window.host.verify_delivery"):
            host.execute({}, {"step": "delivery", "controller": {}}, self.root, {})
        [(argv, options)] = calls
        self.assertEqual(argv[:6], [host.python, "-I", "-B", "-c", RUN_DELIVERY, 42])
        self.assertEqual(options, {"pass_fds": (42,)})

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "Linux root descriptor custody")
    def test_delivery_executes_the_verified_descriptor_after_path_replacement(self):
        path = self.root / "deliver.py"
        path.write_text("print(__file__)\n")
        with patch.object(D.B, "ancestors"), delivery_file(path, D.B.sha(path.read_bytes())) as fd:
            replacement = self.root / "replacement"
            replacement.write_text("raise SystemExit(99)\n")
            replacement.replace(path)
            stdout = subprocess.check_output([sys.executable, "-I", "-B", "-c", RUN_DELIVERY, str(fd), path],
                                             pass_fds=(fd,), timeout=5)
            self.assertEqual(os.fsdecode(stdout).strip(), str(path))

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

