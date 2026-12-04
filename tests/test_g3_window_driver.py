"""Transition-table and custody tests without runtime services."""
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from io import StringIO
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.semantic_g3_window import cli, driver as D
from tools.semantic_g3_window.controllers import (Commands, RUN_DELIVERY, delivery_file, exit_record, plan_body,
                                                  responses)
from tools.semantic_g3_window.host import Host, I, ISSUED, OPERATED, T, UPGRADED
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3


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
        if step == "return":
            return {"status": "R1_SELECTED", "leg": {"kind": "original", "id": "original", "skip": ["restore"],
                                                      "head": live["head"], "bootId": live["bootId"]}}
        return {"action": step}

    def recover(self, state, plan, folder, live):
        return self.pending

    def can_leave(self, state, plan, folder, live, recovery):
        return False

    def execute(self, state, plan, folder, live):
        step = plan["step"]
        self.calls.append(step)
        self.on_effect(step)
        if step == "return":
            return plan["controller"]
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


class WindowReceipt(unittest.TestCase):
    def test_rejects_malformed_receipt_types_before_using_clock(self):
        valid = {"mode": "g3", "opensAt": 99, "closesAt": 200}
        for value, reason in (
            ([], "WINDOW_DOCUMENT"),
            ({"closesAt": 200}, "WINDOW_TIMES"),
            ({**valid, "opensAt": True}, "WINDOW_TIMES"),
            ({**valid, "closesAt": "200"}, "WINDOW_TIMES"),
            ({**valid, "closesAt": 200.0}, "WINDOW_TIMES"),
            ({"opensAt": 99, "closesAt": 200}, "WINDOW_MODE"),
            ({**valid, "mode": "qualification"}, "WINDOW_MODE"),
            ({**valid, "mode": []}, "WINDOW_MODE"),
            ({**valid, "mode": True}, "WINDOW_MODE"),
            ({**valid, "stateParent": []}, "WINDOW_STATE_PARENT"),
            ({**valid, "stateParent": None}, "WINDOW_STATE_PARENT"),
        ):
            with self.subTest(value=value):
                clock = Mock()
                with self.assertRaisesRegex(D.Held, f"^{reason}$"):
                    D.Window(value, clock, clock)
                clock.assert_not_called()


class Custody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backend = Backend()
        self.clock = FakeClock()
        self.window = D.Window({"mode": "g3", "opensAt": 99, "closesAt": 200}, self.clock, self.clock)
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
            D.require(expected == D.B.sha(value), "SEALED_FILE_CHANGED")
        return value

    def driver(self):
        return D.Driver(self.root, "seal", self.window, self.backend)

    def stopped_window(self, mode):
        window = D.Window({**self.window.value, "mode": mode}, self.clock, self.clock)
        root = Path(tempfile.mkdtemp(dir=self.root))
        backend = Backend()
        driver = D.Driver(root, D.B.digest(window.value), window, backend)
        driver.state["done"] = {step: {} for step in D.PREPARATION[:-1]}
        driver.state["done"]["preflight"] = {"live": backend.live(driver.state)}

        def accept(state, plan, folder, result):
            path = folder / "native.json"
            D.atomic(path, {"planSha256": plan["controller"]["proposal"]["planSha256"]})
            return {**result, "native": D.reference(path), "live": {**result["live"], "stopped": True}}

        with patch.object(backend, "prepare", return_value={"proposal": {"planSha256": "b" * 64}}), \
                patch.object(backend, "accept", side_effect=accept):
            planned = driver.plan("stop")
            driver.apply("stop", planned["planSha256"])
        backend.frames["stopped"] = True
        return driver, backend

    def select_step(self, driver, step, controller=None):
        folder = Path(tempfile.mkdtemp(dir=driver.root))
        plan = {"step": step, "leg": driver.state["leg"]["id"], "windowSha256": driver.seal,
                "before": driver.backend.live(driver.state), "controller": controller or {}}
        path = folder / "plan.json"
        D.atomic(path, plan)
        ref = D.reference(path)
        driver.state["selected"] = {"plan": ref, "approved": False}
        return ref["sha256"]

    def test_g3_status_after_reboot_with_stage_recorded(self):
        driver, backend = self.stopped_window("g3")
        driver.apply("stage", driver.plan("stage")["planSha256"])
        self.assertEqual(driver.status()["return"], "original")
        backend.frames["bootId"] = "b"

        status = D.Driver(driver.root, driver.seal, driver.window, backend).status()
        self.assertEqual((status["status"], status["next"], status["return"]), ("READY", "issue", None))
        self.assertNotIn("missing", status)
        self.assertEqual(status["evidence"]["stage"]["live"]["bootId"], "a")
        self.assertEqual(status["live"]["bootId"], "b")

    def test_qualification_status_holds_after_stop_boot_changes(self):
        for r1_selected in (False, True):
            with self.subTest(r1_selected=r1_selected):
                driver, backend = self.stopped_window(D.QUALIFICATION)
                stop = driver.state["done"]["stop"]
                if r1_selected:
                    driver.apply("return", driver.plan("return")["planSha256"])
                backend.frames["bootId"] = "b"

                status = driver.status()
                self.assertEqual((status["status"], status["missing"], status["next"], status["return"]),
                                 ("HELD", "R1_STOP_BOOT_CHANGED", None, None))
                evidence = status["history"][0]["done"] if r1_selected else status["evidence"]
                self.assertEqual(evidence["stop"], stop)
                self.assertEqual(status["live"]["bootId"], "b")

    def test_qualification_status_holds_after_reboot_clears_stop_before_r1(self):
        driver, backend = self.stopped_window(D.QUALIFICATION)
        stop = driver.state["done"]["stop"]
        backend.frames.update(bootId="b", stopped=False)
        self.assertIsNone(D.return_kind(driver.state, backend.frames))

        status = driver.status()

        self.assertEqual((status["status"], status.get("missing"), status["next"], status["return"]),
                         ("HELD", "R1_STOP_BOOT_CHANGED", None, None))
        self.assertEqual(status["evidence"]["stop"], stop)
        self.assertEqual(status["live"], backend.frames)

    def test_qualification_rejects_each_forbidden_step_even_with_matching_digest(self):
        driver, backend = self.stopped_window(D.QUALIFICATION)
        status = driver.status()
        self.assertEqual((status["mode"], status["next"], status["return"]),
                         (D.QUALIFICATION, "return", "original"))
        for step in ("stage", "issue", "cas", "upgrade", "finalize", "restore", "start", "smoke", "unknown"):
            with self.subTest(step=step):
                digest = self.select_step(driver, step)
                with patch.object(backend, "live") as live:
                    with self.assertRaisesRegex(D.Held, f"^{D.QUALIFICATION_STEP}$"):
                        driver.plan(step)
                    with self.assertRaisesRegex(D.Held, f"^{D.QUALIFICATION_STEP}$"):
                        driver.apply(step, digest)
                    live.assert_not_called()
        self.assertEqual(backend.calls, ["stop"])

    def test_qualification_rejects_r2_and_r3_routes_even_with_matching_digest(self):
        for route in ("signed", "cas-reboot", "new-boot", "next-successor"):
            with self.subTest(route=route):
                driver, backend = self.stopped_window(D.QUALIFICATION)
                backend.frames["head"] = "N+1"
                if route in ("signed", "cas-reboot"):
                    driver.state["done"]["issue"] = {"head": "N+1"}
                    if route == "cas-reboot":
                        backend.frames.update(bootId="b", generation=3)
                else:
                    driver.state["leg"].update(kind="reverse", head="N+1", bootId="a")
                    if route == "new-boot":
                        backend.frames["bootId"] = "b"
                    else:
                        driver.state["done"].update(issue={"head": "N+1"}, cas={"status": "REVERSE_SEAL_CHANGED"})
                self.assertEqual(D.return_kind(driver.state, backend.frames), route)
                digest = self.select_step(driver, "return", {"leg": {"kind": "reverse", "skip": ["stop"]}})
                with self.assertRaisesRegex(D.Held, f"^{D.QUALIFICATION_RETURN}$"):
                    driver.plan("return")
                with self.assertRaisesRegex(D.Held, f"^{D.QUALIFICATION_RETURN}$"):
                    driver.apply("return", digest)
                self.assertEqual(backend.calls, ["stop"])

    def test_qualification_rejects_r1_with_pending_restore(self):
        driver, backend = self.stopped_window(D.QUALIFICATION)
        context = {"status": "R1_SELECTED", "leg": {"kind": "original", "skip": []}}
        with patch.object(backend, "prepare", return_value=context):
            with self.assertRaisesRegex(D.Held, f"^{D.QUALIFICATION_RETURN}$"):
                driver.plan("return")
        digest = self.select_step(driver, "return", context)
        with self.assertRaisesRegex(D.Held, f"^{D.QUALIFICATION_RETURN}$"):
            driver.apply("return", digest)
        self.assertEqual(backend.calls, ["stop"])

    def test_r1_revalidates_stop_before_plan_and_apply_in_both_modes(self):
        for mode in ("g3", D.QUALIFICATION):
            for step in ("return", "start"):
                for fault, code in (("missing", "RECEIPT_REQUIRED"), ("digest", "RECEIPT_CHANGED"),
                                    ("receipt plan", "PLAN_CHANGED"), ("plan file", "PLAN_CHANGED"),
                                    ("native file", "RECEIPT_REQUIRED"), ("native digest", "RECEIPT_CHANGED"),
                                    ("record boot", "BOOT_CHANGED"), ("live boot", "BOOT_CHANGED")):
                    with self.subTest(mode=mode, step=step, fault=fault):
                        driver, backend = self.stopped_window(mode)
                        forward = driver.state["done"]
                        stop = forward["stop"]
                        if step == "start":
                            digest = driver.plan("return")["planSha256"]
                            self.assertEqual(driver.apply("return", digest)["next"], "start")
                        digest = driver.plan(step)["planSha256"]
                        path = Path(stop["receipt"]["path"])
                        receipt = D.read(stop["receipt"])
                        if fault == "missing":
                            path.unlink()
                        elif fault == "digest":
                            D.atomic(path, {**receipt, "extra": True})
                        elif fault == "receipt plan":
                            D.atomic(path, {**receipt, "planSha256": "a" * 64})
                            stop["receipt"] = D.reference(path)
                        elif fault == "plan file":
                            path.with_name("plan.json").unlink()
                        elif fault == "native file":
                            Path(stop["native"]["path"]).unlink()
                        elif fault == "native digest":
                            D.atomic(Path(stop["native"]["path"]), {"planSha256": "c" * 64})
                        elif fault == "record boot":
                            del receipt["result"]["live"]["bootId"]
                            D.atomic(path, receipt)
                            stop.update(live=receipt["result"]["live"], receipt=D.reference(path))
                        else:
                            backend.frames["bootId"] = "b"
                        # The approved-plan shortcut and apply's recovery must both hold.
                        driver.state["selected"]["approved"] = True
                        before = list(backend.calls)
                        expected = "R1_STOP_" + code
                        with patch.object(backend, "recover") as recover:
                            with self.assertRaisesRegex(D.Held, f"^{expected}$"):
                                driver.plan(step)
                            with self.assertRaisesRegex(D.Held, f"^{expected}$"):
                                driver.apply(step, digest)
                            recover.assert_not_called()
                        status = driver.status()
                        if mode == D.QUALIFICATION:
                            self.assertEqual((status["status"], status["missing"]), ("HELD", expected))
                        else:
                            self.assertEqual(status["status"], "READY")
                        self.assertEqual(backend.calls, before)

    def test_recorded_r1_start_apply_checks_the_original_boot(self):
        driver, backend = self.stopped_window(D.QUALIFICATION)
        driver.apply("return", driver.plan("return")["planSha256"])
        digest = driver.plan("start")["planSha256"]
        driver.apply("start", digest)
        self.assertEqual(driver.apply("start", digest)["status"], "ALREADY_RECORDED")
        backend.frames["bootId"] = "b"
        with self.assertRaisesRegex(D.Held, "^R1_STOP_BOOT_CHANGED$"):
            driver.apply("start", digest)
        self.assertEqual(backend.calls, ["stop", "return", "start"])

    def reboot_window(self, recorded=True):
        driver = self.driver()
        driver.state["done"] = {step: {} for step in D.FORWARD[:8]}
        driver.state["done"]["preflight"] = {"live": {"bootId": "a"}}
        driver.state["done"]["stop"] = {"head": "N"}
        driver.state["done"]["issue"] = {"head": "N+1"}
        if recorded:
            driver.state["done"]["cas"] = {"approval": "a" * 64}
        self.backend.frames.update(bootId="b", head="N+1", generation=3, stopped=True)
        driver.save()
        return driver

    def test_post_cas_reboot_denies_forward_before_claim_or_reconciliation(self):
        for recorded in (True, False):
            with self.subTest(recorded=recorded):
                driver = self.reboot_window(recorded)
                step = "upgrade" if recorded else "cas"
                plan = {"step": step, "leg": "forward", "windowSha256": "seal",
                        "before": {**self.backend.frames, "bootId": "a"}, "controller": {}}
                path = self.root / ("attempt-" + step) / "plan.json"
                path.parent.mkdir()
                D.atomic(path, plan)
                driver.state["selected"] = {"plan": D.reference(path), "approved": True}
                driver.save()
                guard = {"status": "R2_SELECTED"}
                before = driver.index.read_bytes()
                with patch.object(self.backend, "return_context", return_value=guard, create=True), \
                        patch.object(self.backend, "recover") as recover:
                    status = driver.status()
                    self.assertEqual((status["status"], status["next"], status["return"]),
                                     ("HELD", "return", "cas-reboot"))
                    for action, args in ((driver.plan, (step,)), (driver.apply, (step, D.reference(path)["sha256"]))):
                        with self.assertRaisesRegex(D.Held, "FORWARD_POST_CAS_REBOOT"):
                            action(*args)
                    if recorded:
                        with self.assertRaisesRegex(D.Held, "FORWARD_POST_CAS_REBOOT"):
                            driver.apply("cas", "a" * 64)
                    recover.assert_not_called()
                self.assertEqual(driver.index.read_bytes(), before)
                self.assertEqual(self.backend.calls, [])

    def test_reboot_return_guard_is_rechecked_before_plan_and_apply(self):
        driver = self.reboot_window()
        with patch.object(self.backend, "return_context", create=True) as guard:
            guard.side_effect = D.Held("RETURN_REBOOT_GUARD_CHANGED")
            self.assertIsNone(driver.status()["return"])
            with self.assertRaisesRegex(D.Held, "RETURN_REBOOT_GUARD_CHANGED"):
                driver.plan("return")
            self.assertEqual(list(self.root.glob("attempt-*")), [])
            guard.side_effect = None
            guard.return_value = {"status": "R2_SELECTED", "guard": {"bootId": "b"}}
            plan = driver.plan("return")
            index = driver.index.read_bytes()
            guard.return_value = {"status": "R2_SELECTED", "guard": {"bootId": "c"}}
            with self.assertRaisesRegex(D.Held, "RETURN_CONTEXT_CHANGED"):
                driver.apply("return", plan["planSha256"])
            self.assertEqual(driver.index.read_bytes(), index)
            self.assertEqual(self.backend.calls, [])
        self.backend.frames["head"] = "N"
        self.assertIsNone(D.return_kind(driver.state, self.backend.frames))
        with self.assertRaisesRegex(D.Held, "D080_RETURN_UNPROVEN"):
            driver.plan("return")

    def test_native_reboot_guard_rejects_boot_journal_and_pair_drift(self):
        io = NativeG3.__new__(NativeG3)
        forward = {"source": {"bootId": "a"}, "footprint": "policy"}
        target = {"ownerSha256": "owner"}
        journal = {"bootId": "b", "state": "BLOCKED", "leaseAuthorized": False, "startAuthorized": False}
        state = Mock(boot_id="b", journal=dict(journal), owner_hash="owner", head="N+1", footprint="policy",
                     raw=D.B.canonical(journal), owner={"journalFile": "journal"})
        state.tables.return_value = {"inet": [], "bridge": []}
        state.guard.return_value = {"instance": "sealed"}
        state.previous.return_value = b'{"bootId":"a","state":"QUIESCED"}'
        with patch("tools.semantic_lease_kernel_migration.native_g3.J.BootState", return_value=state), \
                patch("tools.semantic_lease_kernel_migration.native_g3.G.classify_journal", return_value=T.g3.QUIESCENT), \
                patch.object(D.B, "private", return_value=state.raw):
            self.assertEqual(io.reboot_guard(forward, {}, target, "b", "N+1")["guardSha256"],
                             D.B.digest(state.guard.return_value))
            for key, value in (("bootId", "a"), ("state", "QUIESCED"), ("leaseAuthorized", True),
                               ("startAuthorized", True)):
                with self.subTest(journal=key), patch.object(state, "journal", {**journal, key: value}):
                    with self.assertRaisesRegex(ValueError, "RETURN_REBOOT_GUARD_CHANGED"):
                        io.reboot_guard(forward, {}, target, "b", "N+1")
            for key, value in (("head", "N"), ("owner_hash", "other"), ("footprint", "other")):
                with self.subTest(guard=key), patch.object(state, key, value):
                    with self.assertRaisesRegex(ValueError, "RETURN_REBOOT_GUARD_CHANGED"):
                        io.reboot_guard(forward, {}, target, "b", "N+1")
            state.tables.return_value = None
            with self.assertRaisesRegex(ValueError, "RETURN_REBOOT_G3_PAIR_MISSING"):
                io.reboot_guard(forward, {}, target, "b", "N+1")
            state.tables.return_value = {"inet": [], "bridge": []}
            state.guard.side_effect = ValueError("G3_SEAL_DRIFT")
            with self.assertRaisesRegex(ValueError, "G3_SEAL_DRIFT"):
                io.reboot_guard(forward, {}, target, "b", "N+1")

    def test_return_requires_cas_plan_fence_wrapper_and_cohort_bindings(self):
        host = Host.__new__(Host)
        forward = {"schema": T.SCHEMA, "planSha256": "g3-plan", "bindings": {"claim": "forward"}}
        roles = {"adapter": {"cid": "A"}, "southbound": {"cid": "S"}}
        baseline = {"bootId": "a", "head": "N", "sequence": 1, "wrapper": "N-wrapper", "roles": roles}
        live = {**baseline, "bootId": "b", "head": "N+1", "sequence": 2, "stopped": True,
                "generation": 3, "signedGeneration": 3, "pointer": "g3", "selectionPlan": "g3-plan",
                "fence": T.fence_token(forward)}
        receipt = self.root / "cas.json"
        D.atomic(receipt, {"status": "LEASE_KERNEL_G3_SELECTED", "pointerSha256": "g3", "planSha256": "g3-plan"})
        stop_path = self.root / "stop.json"
        terminal = {"epoch": 7, "state": "DELETED", "bootId": "a", "failure": None}
        stop_result = {"status": OPERATED["stop"], "action": "stop", "lastObservation": {
            "authorization": {"sha256": "N"},
            "candidates": {role: {**row, "epoch": {**terminal, "live": False}} for role, row in roles.items()}}}
        D.atomic(stop_path, stop_result)
        state = {"leg": {"kind": "forward", "id": "forward"}, "history": [], "done": {
            "preflight": {"live": baseline}, "issue": {"head": "N+1"},
            "stop": {"native": D.reference(stop_path), "epochs": dict.fromkeys(roles, 7), "head": "N", "live": baseline},
            "cas": {"head": "N+1", "pointer": "g3", "native": D.reference(receipt)}}}
        with patch.object(host, "stage_plan", return_value=forward), \
                patch.object(host, "migration_args", return_value=[]), \
                patch("tools.semantic_g3_window.host.migration_arguments"), \
                patch("tools.semantic_g3_window.host.NativeG3") as constructor:
            io = constructor.return_value
            io.locks.return_value = nullcontext()
            io.verify_reboot_return.return_value = {"bootId": "b"}
            self.assertEqual(host.verify_reboot_return(state, live), {"bootId": "b"})
            io.verify_reboot_return.assert_called_once_with(
                forward, live, baseline, dict.fromkeys(("A", "S"), terminal), upgraded=False)
            with patch.dict(state["done"]["stop"], epochs={"adapter": 7, "southbound": 6}):
                with self.assertRaisesRegex(D.Held, "REBOOT_RETURN_STOP_RECEIPT_CHANGED"):
                    host.verify_reboot_return(state, live)
            for key, value in (("stopped", False), ("generation", 2), ("signedGeneration", 2),
                               ("roles", {**roles, "adapter": {"cid": "different"}}), ("wrapper", "N+1-wrapper"),
                               ("sequence", 3), ("selectionPlan", "different"), ("fence", None),
                               ("fence", {**live["fence"], "planSha256": "different"})):
                with self.subTest(live=key), self.assertRaisesRegex(D.Held, "REBOOT_RETURN_BINDING_CHANGED"):
                    host.verify_reboot_return(state, {**live, key: value})
            with self.assertRaisesRegex(D.Held, "REBOOT_RETURN_CAS_RECEIPT_CHANGED"):
                host.verify_reboot_return(state, {**live, "pointer": "other"})
            del state["done"]["cas"]
            state["selected"] = None
            with self.assertRaisesRegex(D.Held, "REBOOT_RETURN_CAS_APPROVAL_REQUIRED"):
                host.verify_reboot_return(state, live)
            plan = self.root / "cas-plan.json"
            D.atomic(plan, {"leg": "forward", "step": "cas", "before": {**baseline, "head": "N+1"},
                            "controller": {"migration": forward}})
            state["selected"] = {"approved": True, "plan": D.reference(plan)}
            self.assertEqual(host.verify_reboot_return(state, live), {"bootId": "b"})
            D.atomic(plan, {"leg": "forward", "step": "cas", "before": live,
                            "controller": {"migration": forward}})
            state["selected"]["plan"] = D.reference(plan)
            with self.assertRaisesRegex(D.Held, "REBOOT_RETURN_CAS_APPROVAL_CHANGED"):
                host.verify_reboot_return(state, live)

    def test_apply_without_plan_does_not_initialize_cli_custody(self):
        boot = SimpleNamespace(platform="linux", flags=SimpleNamespace(isolated=True, dont_write_bytecode=True))
        window_path = self.root / "window.json"
        D.atomic(window_path, self.window.value)
        with patch.object(cli, "sys", boot), patch.object(D.B, "safe", side_effect=Path), \
                patch.object(cli.os, "geteuid", return_value=0, create=True), \
                patch.object(cli.os, "getegid", return_value=0, create=True), patch.object(cli.os, "umask"), \
                patch.object(cli, "Window", return_value=self.window), \
                patch.object(cli, "custody", return_value=nullcontext(0)), \
                patch.object(cli, "alarm", return_value=nullcontext()), patch.object(cli, "Host") as host, \
                patch.object(cli.J, "make_directory", side_effect=lambda _, path: path.mkdir()) as mkdir:
            for now, expected in ((100, "SELECTED_PLAN_DIGEST_REQUIRED"), (200, "WINDOW_CLOSED")):
                self.clock.now = now
                with self.subTest(now=now), redirect_stdout(StringIO()) as stdout:
                    self.assertEqual(cli.main(["--window", str(window_path), "apply", "stop",
                                               "--plan-sha256", "a" * 64]), 1)
                    self.assertEqual(D.B.document(stdout.getvalue().encode()), {"status": "HELD", "missing": expected})
                self.assertEqual(list(self.root.iterdir()), [window_path])
            mkdir.assert_not_called()
            host.assert_not_called()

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

    def test_stop_budget_limits_effect_and_receipt_even_while_window_is_open(self):
        monotonic = FakeClock()
        budget = cli.STOP_APPLY_SECONDS
        self.window = D.Window({"mode": "g3", "opensAt": 99, "closesAt": 200}, self.clock, monotonic,
                               budget_seconds=budget)
        driver = self.driver()
        driver.state["done"] = {step: {} for step in D.FORWARD[:D.FORWARD.index("stop")]}
        driver.save()
        digest = driver.plan("stop")["planSha256"]
        self.assertEqual(self.window.remaining(), budget)
        self.clock.now = 180
        self.assertEqual(self.window.remaining(), 20)
        self.clock.now = 100
        self.backend.on_effect = lambda _: setattr(monotonic, "now", 100 + budget)
        with self.assertRaisesRegex(D.Held, D.DEADLINE_RECONCILE):
            driver.apply("stop", digest)
        self.assertEqual(self.backend.calls, ["stop"])
        self.assertTrue(self.driver().approved())
        self.assertNotIn("stop", self.driver().state["done"])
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

    def test_completed_upgrade_before_index_reconciles_across_reboot(self):
        host = Host.__new__(Host)
        host.install = self.root / "install"
        folder = self.root / "attempt-upgrade"
        work = folder / "work"
        work.mkdir(parents=True)
        roles = {"adapter": {"cid": "A"}, "southbound": {"cid": "S"}}
        before = {"head": "N+1", "sequence": 2, "generation": 3, "signedGeneration": 3,
                  "bootId": "a", "leaseState": "QUIESCED", "wrapper": "N-wrapper", "pointer": "g3",
                  "owner": "owner", "selectionPlan": "stage", "fence": {}, "stopped": True, "roles": roles}
        after = {**before, "wrapper": "N+1-wrapper"}
        reboot = {**after, "bootId": "b", "leaseState": "BLOCKED"}
        configuration = host.install / "versions" / "2" / "runtime-configuration.json"
        configuration.parent.mkdir(parents=True)
        D.atomic(configuration, {"fixture": True})
        unit = b"[Service]\n"
        unit_binding = {"path": str(I.UNIT_PATH), "sha256": D.B.sha(unit), "text": unit.decode("ascii")}
        claim = {"schema": "ouf.semantic-provider-r3-upgrade.v1", "outputDirectory": str(work),
                 "authorization": {"sha256": before["head"]}, "versionBefore": 1, "versionAfter": 2,
                 "bootId": "a", "wrapperBefore": {"sha256": before["wrapper"]},
                 "wrapperProposed": {"sha256": after["wrapper"]}, "selectionSha256": before["pointer"],
                 "configurationSha256": D.reference(configuration)["sha256"], "unit": unit_binding}
        claim["planSha256"] = D.B.digest(claim)
        native_plan = folder / "native-plan.json"
        D.atomic(native_plan, claim)
        D.atomic(work / "upgrade-claim.json", claim)
        result = {key: claim[key] for key in ("schema", "authorization", "versionBefore", "versionAfter",
                                            "configurationSha256", "planSha256")}
        result.update(status=UPGRADED, phase="COMPLETE", switchOutcome="REPLACED", wrapperAfter=after["wrapper"])
        native_result = work / "result.json"
        plan = {"step": "upgrade", "leg": "forward", "windowSha256": "seal", "before": before,
                "controller": {"proposal": {"status": "PLAN_READY", **claim}, "nativePlan": D.reference(native_plan)}}
        D.atomic(folder / "plan.json", plan)
        selected = D.reference(folder / "plan.json")
        driver = D.Driver(self.root, "seal", self.window, host)
        driver.state["done"] = {step: {} for step in D.FORWARD[:D.FORWARD.index("upgrade")]}
        driver.state["done"]["preflight"] = {"live": {"bootId": "a"}}
        driver.state["done"]["issue"] = {"head": "N+1"}
        driver.state["selected"] = {"plan": selected, "approved": True}
        driver.save()
        with patch.object(host, "live", return_value=reboot), patch.object(host, "execute") as execute, \
                patch.object(host, "gate") as gate, patch.object(host, "verify_reboot_return") as guard, \
                patch.object(host, "return_context", side_effect=D.Held("REBOOT_RETURN_BINDING_CHANGED")), \
                patch.object(I, "native_switch", return_value=SimpleNamespace(custody=lambda *_: (unit, None))), \
                patch.object(cli.J, "private_directory"), patch.object(cli.J, "sync_verified"):
            self.assertEqual(driver.status()["status"], "HELD")
            D.atomic(native_result, {**result, "planSha256": "wrong"})
            self.assertEqual(driver.status()["status"], "HELD")
            D.atomic(native_result, result)
            for saved in (False, True):
                if saved:
                    old = host.recover_effect(driver.state, plan, folder, after)
                    D.atomic(folder / "receipt.json", {"planSha256": selected["sha256"], "result": old.receipt})
                    gate.reset_mock()
                with self.subTest(saved=saved):
                    status = driver.status()
                    self.assertEqual((status["status"], status.get("pending"), status["next"]),
                                     ("READY", "done", "upgrade"))
            self.assertEqual(driver.plan("upgrade")["planSha256"], selected["sha256"])
            self.assertEqual(driver.apply("upgrade", selected["sha256"])["next"], "finalize")
            guard.assert_called_with(driver.state, reboot, upgraded=True)
            execute.assert_not_called()
            gate.assert_not_called()
        reloaded = D.Driver(self.root, "seal", self.window, host)
        self.assertEqual(reloaded.state["done"]["upgrade"]["native"], D.reference(native_result))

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
        stopped = self.enterContext(patch.object(host, "verify_return_stopped"))
        signed = self.root / "signed.json"
        D.atomic(signed, {"payloadSha256": "N"})
        state = {"leg": {"kind": "reverse", "id": "return-1", "head": "N", "bootId": "a"}, "done": {},
                 "history": [{"done": {"issue": {"head": "N", "native": D.reference(signed)}}}]}
        before = {"head": "N", "sequence": 4, "fence": None, "bootId": "b", "stopped": True, "generation": 2}
        claim = self.root / "d050-return-1"
        self.assertEqual(host.return_context(state, before)["status"], "R2_SELECTED")
        stopped.assert_called_once_with(state, before)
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

    def test_second_g3_boot_requires_a_new_qualified_guard_before_rollover(self):
        driver = self.driver()
        driver.state["leg"] = {"kind": "reverse", "id": "return-1", "head": "N+1", "bootId": "b",
                               "rebootGuardSha256": "a" * 64, "skip": ["stop"]}
        driver.save()
        before = driver.index.read_bytes()
        self.backend.frames.update(bootId="c", head="N+1", generation=3, stopped=True)
        status = driver.status()
        self.assertEqual((status["status"], status.get("missing"), status["return"], status["next"]),
                         ("HELD", D.RETURN_REBOOT_GUARD, None, None))
        for step in ("return", "stage"):
            with self.assertRaisesRegex(D.Held, D.RETURN_REBOOT_GUARD):
                driver.plan(step)
        host = Host.__new__(Host)
        with self.assertRaisesRegex(D.Held, D.RETURN_REBOOT_GUARD):
            host.return_context(driver.state, self.backend.frames)
        self.assertEqual(driver.index.read_bytes(), before)
        self.assertEqual(list(self.root.glob("attempt-*")), [])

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
                patch.object(host, "application"), \
                patch.object(host, "config", return_value={"systemctl": {"path": "test", "sha256": "seal"}}), \
                patch.object(host, "read_command", return_value=b"abc\n"), \
                patch.object(host, "read_bound", return_value=b"NeedDaemonReload=no\n" * 3), \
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
        host.root, host.checkout, host.pin = self.root, self.root, "a" * 40
        host.python_ref = {"path": sys.executable, "sha256": "b" * 64}
        calls = []

        def run_bound(ref, argv, **kwargs):
            calls.append((ref, argv, kwargs))
            return b"{}"

        host.commands = SimpleNamespace(run_bound=run_bound)
        with patch("tools.semantic_g3_window.host.pinned_tool", return_value=nullcontext((None, 42))), \
                patch("tools.semantic_g3_window.host.J.make_directory"), \
                patch("tools.semantic_g3_window.host.verify_delivery"):
            host.execute({}, {"step": "delivery", "controller": {}}, self.root, {})
        [(ref, argv, options)] = calls
        self.assertEqual(ref, host.python_ref)
        self.assertEqual(argv[:5], ["-I", "-B", "-c", RUN_DELIVERY, 42])
        self.assertEqual(options, {"pass_fds": (42,)})

    def test_bound_command_passes_executable_and_existing_descriptors_to_timeout(self):
        commands = Commands(None, 11)
        ref = {"path": "/usr/bin/docker", "sha256": "b" * 64}
        binary = Mock()
        binary.fileno.return_value = 81
        with patch("tools.semantic_g3_window.controllers.verified_executable",
                   return_value=nullcontext((binary, ref["sha256"]))) as verify, \
                patch.object(commands, "run", return_value=b"[]") as run:
            self.assertEqual(commands.run_bound(ref, ["inspect", "cid"], pass_fds=(42,), before_open=True), b"[]")
        verify.assert_called_once_with(ref)
        argv, = run.call_args.args
        self.assertEqual(argv[:2], ["/bin/bash", "-c"])
        self.assertEqual(argv[3:], [ref["path"], "/proc/self/fd/81", "inspect", "cid"])
        self.assertEqual(run.call_args.kwargs, {"pass_fds": (42, 81), "before_open": True})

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

