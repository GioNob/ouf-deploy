"""Custody and transition rules. The backend owns observations and controller calls."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import time
from uuid import uuid4

from tools.semantic_lease_kernel_migration import boot_dispatcher as B


PREPARATION = ("preflight", "delivery", "site", "site-approval", "nft-review", "stop")
FORWARD = (*PREPARATION, "stage", "issue", "cas", "upgrade", "finalize", "start", "smoke")
ORIGINAL = ("restore", "start", "smoke")
REVERSE = ("stop", "stage", "issue", "cas", "upgrade", "finalize", "start", "smoke")
QUALIFICATION = "qualification-stop-r1"
QUALIFICATION_STEP = "QUALIFICATION_STEP_NOT_ALLOWED"
QUALIFICATION_RETURN = "QUALIFICATION_RETURN_NOT_R1"
QUALIFICATION_FORWARD = (*PREPARATION, "return")
QUALIFICATION_ORIGINAL = ("start", "smoke")
DEADLINE_RECONCILE = "WINDOW_DEADLINE_RECONCILE_CUSTODY"
RETURN_REBOOT_GUARD = "RETURN_REBOOT_GUARD_REQUALIFICATION_REQUIRED"


class Held(ValueError):
    """The evidence named by the exception is required for continuation."""


def require(condition, reason):
    if not condition:
        raise Held(reason)


@dataclass(frozen=True)
class Recovery:
    # ready: safe controller entry, replan: unused claim or changed bindings,
    # done: verified durable receipt, held: effect unproven.
    kind: str
    receipt: dict | None = None
    reason: str | None = None


def next_step(state, mode="g3"):
    leg = state["leg"]
    done = state["done"]
    if mode == QUALIFICATION:
        sequence = {"forward": QUALIFICATION_FORWARD, "original": QUALIFICATION_ORIGINAL}.get(leg["kind"], ())
        return next((step for step in sequence if step not in done), None)
    if done.get("cas", {}).get("status") == "REVERSE_SEAL_CHANGED":
        return "return"
    sequence = {"forward": FORWARD, "original": ORIGINAL, "reverse": REVERSE}[leg["kind"]]
    return next((step for step in sequence if step not in done and step not in leg["skip"]), None)


def post_cas_reboot(state, live):
    done = state["done"]
    baseline = done.get("preflight", {}).get("live", {})
    return (state["leg"]["kind"] == "forward" and "issue" in done and "upgrade" not in done
            and baseline.get("bootId") not in (None, live.get("bootId"))
            and ("cas" in done or live.get("generation") == 3))


def return_kind(state, live):
    """D-080 uses the authenticated head, independently of the pointer generation."""
    leg, done = state["leg"], state["done"]
    if leg["kind"] == "original":
        return None
    if leg["kind"] == "reverse":
        if done.get("cas", {}).get("status") == "REVERSE_SEAL_CHANGED":
            return "next-successor" if live["head"] == done["issue"]["head"] else None
        if live["bootId"] != leg["bootId"] and live["head"] == leg["head"]:
            return "new-boot"
        return None
    if post_cas_reboot(state, live):
        return "cas-reboot" if live["head"] == done["issue"]["head"] else None
    if "issue" in done and live["head"] == done["issue"]["head"]:
        return "signed"
    if "stop" in done and live["head"] == done["stop"]["head"] and live["stopped"]:
        return "original"
    return None


def unqualified_return_reboot(state, live):
    return live.get("generation") == 3 and return_kind(state, live) == "new-boot"


class Window:
    def __init__(self, value, clock=time.time, monotonic=time.monotonic, *, budget_seconds=None):
        require(isinstance(value, dict), "WINDOW_DOCUMENT")
        self.opens = value.get("opensAt")
        self.closes = value.get("closesAt")
        require(type(self.opens) is int and type(self.closes) is int and 0 <= self.opens < self.closes,
                "WINDOW_TIMES")
        self.mode = value.get("mode")
        require(self.mode in ("g3", QUALIFICATION), "WINDOW_MODE")
        require("stateParent" not in value or isinstance(value["stateParent"], str), "WINDOW_STATE_PARENT")
        self.value = value
        self.clock = clock
        self.monotonic = monotonic
        started = monotonic()
        self.deadline = started + (self.closes - clock())
        self.apply_deadline = None if budget_seconds is None else started + budget_seconds
        self.verify_seal = lambda: None

    def check_step(self, step):
        require(self.mode != QUALIFICATION or step in (*QUALIFICATION_FORWARD, *QUALIFICATION_ORIGINAL),
                QUALIFICATION_STEP)

    def remaining(self, *, before_open=False):
        self.verify_seal()
        now = self.clock()
        monotonic_now = self.monotonic()
        left = min(self.closes - now, self.deadline - monotonic_now)
        require(left > 0 and (before_open or self.opens <= now), "WINDOW_CLOSED")
        if self.apply_deadline is not None:
            left = min(left, self.apply_deadline - monotonic_now)
            require(left > 0, DEADLINE_RECONCILE)
        return left


def atomic_bytes(path, raw, *, before_commit=None, mode=0o600):
    temp = path.with_name(".publish-" + uuid4().hex)
    B.write_once(temp, raw)
    if mode != 0o600:
        with temp.open("rb") as stream:
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
    if before_commit is not None:
        before_commit()
    temp.replace(path)
    B.sync(path.parent)


def atomic(path, value, *, before_commit=None):
    atomic_bytes(path, B.canonical(value), before_commit=before_commit)


def reference(path):
    return {"path": str(path), "sha256": B.sha(B.private(path))}


def read(ref):
    return B.document(B.private(ref["path"], ref["sha256"]))


class Driver:
    def __init__(self, root, seal, window, backend):
        self.root, self.seal, self.window, self.backend = root, seal, window, backend
        self.index = root / "state.json"
        try:
            self.state = B.document(B.private(self.index))
        except FileNotFoundError:
            self.state = {"schema": "ouf.g3-window/v1", "windowSha256": seal,
                          "leg": {"kind": "forward", "id": "forward", "skip": []},
                          "done": {}, "history": [], "selected": None}
        require(self.state["schema"] == "ouf.g3-window/v1"
                and self.state["windowSha256"] == seal, "WINDOW_STATE_BINDING")

    def save(self, *, before_commit=None):
        atomic(self.index, self.state, before_commit=before_commit)

    def next_step(self):
        return next_step(self.state, self.window.mode)

    def check_step(self, step):
        self.window.check_step(step)
        if self.window.mode == QUALIFICATION and step in QUALIFICATION_ORIGINAL:
            require(self.state["leg"]["kind"] == "original", QUALIFICATION_STEP)

    def selected(self):
        selection = self.state["selected"]
        if selection is None:
            return None, None
        plan = read(selection["plan"])
        folder = Path(selection["plan"]["path"]).parent
        require(folder.parent == self.root and plan["windowSha256"] == self.seal
                and plan["leg"] == self.state["leg"]["id"], "SELECTED_PLAN_BINDING")
        return plan, folder

    def recover(self, plan, folder, live):
        path = folder / "receipt.json"
        try:
            receipt = B.document(B.private(path))
        except FileNotFoundError:
            receipt = None
        try:
            if receipt is None:
                return self.backend.recover(self.state, plan, folder, live)
            require(receipt["planSha256"] == self.state["selected"]["plan"]["sha256"], "DRIVER_RECEIPT_PLAN")
            return self.backend.verify_saved(self.state, plan, folder, receipt["result"], live)
        except (ValueError, OSError, KeyError, RuntimeError) as error:
            return Recovery("held", reason=reason(error))

    def completed_upgrade_on_reboot(self, plan, folder, live):
        if (post_cas_reboot(self.state, live) and self.approved() and plan["step"] == "upgrade"
                and plan["before"].get("wrapper") != live.get("wrapper")):
            recovery = self.recover(plan, folder, live)
            if recovery.kind == "done":
                return recovery
        return None

    def status(self):
        result = {"status": "READY", "mode": self.window.mode, "leg": self.state["leg"], "next": self.next_step(),
                  "evidence": self.state["done"], "history": self.state["history"]}
        if self.state.get("superseded"):
            result["superseded"] = self.state["superseded"]
        try:
            plan, folder = self.selected()
            if plan:
                result["selected"] = self.state["selected"]
            self.window.remaining(before_open=True)
            live = self.backend.live(self.state, plan if self.approved() else None)
            result["live"] = live
            route = return_kind(self.state, live)
            if self.window.mode == QUALIFICATION:
                self.check_return(route, live)
                if result["next"] == "start" and self.state["leg"]["kind"] == "original":
                    self.verify_stop(live)
            elif route == "original":
                stop_live = self.state["done"]["stop"].get("live")
                if not isinstance(stop_live, dict) or stop_live.get("bootId") != live["bootId"]:
                    route = None
            completed = self.completed_upgrade_on_reboot(plan, folder, live)
            if completed is not None:
                result.update(pending="done", pendingEvidence=completed.receipt, **{"return": None})
                return result
            if unqualified_return_reboot(self.state, live):
                result.update(status="HELD", missing=RETURN_REBOOT_GUARD, next=None, **{"return": None})
                return result
            if post_cas_reboot(self.state, live):
                result.update(status="HELD", missing="FORWARD_POST_CAS_REBOOT", next=None)
                result["return"] = None
                self.backend.return_context(self.state, live)
                result["next"], result["return"] = "return", "cas-reboot"
                return result
            result["return"] = route
            if plan and self.approved():
                recovery = self.recover(plan, folder, live)
                result["pending"] = recovery.kind
                if recovery.kind == "held":
                    result.update(status="HELD", missing=recovery.reason)
                elif recovery.kind == "done":
                    result["pendingEvidence"] = recovery.receipt
            elif self.state["done"].get("smoke"):
                smoke = self.state["done"]["smoke"]
                result["status"] = "COMPLETE" if smoke["live"] == live else "HELD"
                if result["status"] == "HELD":
                    result["missing"] = "SMOKE_LIVE_BINDING_CHANGED"
        except (ValueError, OSError, KeyError, RuntimeError) as error:
            result.update(status="HELD", missing=reason(error))
            if result["missing"].startswith(("R1_STOP_", "QUALIFICATION_")):
                result.update(next=None, **{"return": None})
        return result

    def approved(self):
        return bool(self.state["selected"] and self.state["selected"]["approved"])

    def verify_stop(self, live):
        # R1 always returns to the original forward stop, including after restore.
        forward = (self.state["history"] or [self.state])[0]
        stop = forward["done"].get("stop", {})
        ref = stop.get("receipt")
        require(ref and forward["leg"]["kind"] == "forward", "R1_STOP_RECEIPT_REQUIRED")
        try:
            path = Path(ref["path"])
            require(path.name == "receipt.json" and path.parent.parent == self.root
                    and re.fullmatch(r"[a-f0-9]{64}", ref["sha256"]), "R1_STOP_RECEIPT_CHANGED")
            receipt = read(ref)
        except FileNotFoundError as error:
            raise Held("R1_STOP_RECEIPT_REQUIRED") from error
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise Held("R1_STOP_RECEIPT_CHANGED") from error

        digest = stop.get("approval")
        require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest)
                and isinstance(receipt, dict) and receipt.get("planSha256") == digest, "R1_STOP_PLAN_CHANGED")
        try:
            plan = read({"path": str(path.with_name("plan.json")), "sha256": digest})
        except (OSError, ValueError) as error:
            raise Held("R1_STOP_PLAN_CHANGED") from error
        require(isinstance(plan, dict) and plan.get("step") == "stop" and plan.get("windowSha256") == self.seal
                and plan.get("leg") == forward["leg"]["id"], "R1_STOP_PLAN_CHANGED")
        result = receipt.get("result")
        require(isinstance(result, dict) and stop == {**result, "approval": digest, "receipt": ref},
                "R1_STOP_RECEIPT_CHANGED")
        result_live, before = result.get("live"), plan.get("before")
        boot = result_live.get("bootId") if isinstance(result_live, dict) else None
        require(isinstance(boot, str) and boot and isinstance(before, dict)
                and boot == live.get("bootId") == before.get("bootId"),
                "R1_STOP_BOOT_CHANGED")
        if "native" in result:
            try:
                native = read(result["native"])
            except FileNotFoundError as error:
                raise Held("R1_STOP_RECEIPT_REQUIRED") from error
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise Held("R1_STOP_RECEIPT_CHANGED") from error
            require(native["planSha256"] == plan["controller"]["proposal"]["planSha256"], "R1_STOP_PLAN_CHANGED")

    def check_return(self, route, live):
        require(self.window.mode != QUALIFICATION or route in (None, "original"), QUALIFICATION_RETURN)
        if route == "original":
            self.verify_stop(live)

    def check_r1(self, step, live):
        if step == "return":
            self.check_return(return_kind(self.state, live), live)
        if step == "start" and self.state["leg"]["kind"] == "original":
            self.verify_stop(live)

    def eligible(self, step, live):
        require(not unqualified_return_reboot(self.state, live), RETURN_REBOOT_GUARD)
        require(step == "return" or not post_cas_reboot(self.state, live), "FORWARD_POST_CAS_REBOOT")
        if step == "return":
            require(return_kind(self.state, live) is not None, "D080_RETURN_UNPROVEN")
        else:
            require(step == self.next_step(), "STEP_OUT_OF_ORDER")

    def plan(self, step):
        self.check_step(step)
        self.window.remaining(before_open=step == "preflight")
        old, folder = self.selected()
        live = self.backend.live(self.state, old if self.approved() else None)
        self.check_r1(step, live)
        require(not unqualified_return_reboot(self.state, live), RETURN_REBOOT_GUARD)
        if self.completed_upgrade_on_reboot(old, folder, live) is not None:
            require(step == "upgrade", "APPROVED_STEP_PENDING")
            return self.show(old, folder)
        returning = None
        if post_cas_reboot(self.state, live):
            self.eligible(step, live)
            returning = self.backend.return_context(self.state, live)
        if old and self.approved():
            recovery = self.recover(old, folder, live)
            if recovery.kind != "replan":
                # Only a qualified return can abandon a controller's resumable,
                # unsigned attempt or a stopped forward upgrade.
                if step != "return" or not self.backend.can_leave(self.state, old, folder, live, recovery):
                    require(step == old["step"], recovery.reason or "APPROVED_STEP_PENDING")
                    require(recovery.kind != "held", recovery.reason)
                    return self.show(old, folder)
        self.eligible(step, live)
        folder = self.root / ("attempt-" + uuid4().hex)
        folder.mkdir(mode=0o700)
        B.sync(self.root)
        body = returning if returning is not None else self.backend.prepare(self.state, step, folder, live)
        if step == "return" and self.window.mode == QUALIFICATION:
            require(body["leg"]["kind"] == "original" and "restore" in body["leg"]["skip"], QUALIFICATION_RETURN)
        self.window.remaining(before_open=step == "preflight")
        plan = {"step": step, "leg": self.state["leg"]["id"], "windowSha256": self.seal,
                "before": live, "controller": body}
        path = folder / "plan.json"
        atomic(path, plan)
        if self.state["selected"]:
            self.state.setdefault("superseded", []).append(self.state["selected"])
        self.state["selected"] = {"plan": reference(path), "approved": False}
        self.save()
        return self.show(plan, folder)

    def show(self, plan, folder):
        return {"status": "PLAN_READY", "planSha256": self.state["selected"]["plan"]["sha256"],
                "path": str(folder / "plan.json"), "plan": plan}

    def apply(self, step, digest):
        self.check_step(step)
        require(re.fullmatch(r"[a-f0-9]{64}", digest), "PLAN_DIGEST_REQUIRED")
        # A duplicate never reaches a controller, including after a later step.
        completed = [*self.state["history"], self.state]
        for leg in completed:
            for name, receipt in leg["done"].items():
                if name == step and receipt["approval"] == digest:
                    if leg is self.state and name == "cas" and self.state["leg"]["kind"] == "forward" \
                            and "upgrade" not in self.state["done"]:
                        self.window.remaining()
                        live = self.backend.live(self.state)
                        if post_cas_reboot(self.state, live):
                            plan, folder = self.selected()
                            require(self.completed_upgrade_on_reboot(plan, folder, live) is not None,
                                    "FORWARD_POST_CAS_REBOOT")
                    if name == "return" and self.window.mode == QUALIFICATION:
                        require(receipt["leg"]["kind"] == "original", QUALIFICATION_RETURN)
                    if name == "start" and leg["leg"]["kind"] == "original":
                        self.window.remaining()
                        self.verify_stop(self.backend.live(self.state))
                    return {"status": "ALREADY_RECORDED", "result": receipt, "next": self.next_step()}
        self.window.remaining(before_open=step == "preflight")
        plan, folder = self.selected()
        require(plan and plan["step"] == step
                and self.state["selected"]["plan"]["sha256"] == digest, "SELECTED_PLAN_DIGEST_REQUIRED")
        live = self.backend.live(self.state, plan if self.approved() else None)
        self.check_r1(step, live)
        if step == "return" and self.window.mode == QUALIFICATION:
            context = plan["controller"]["leg"]
            require(context["kind"] == "original" and "restore" in context["skip"], QUALIFICATION_RETURN)
        recovery = self.completed_upgrade_on_reboot(plan, folder, live)
        if recovery is None:
            self.eligible(step, live)
        if not self.approved():
            require(plan["before"] == live, "LIVE_CHANGED_REPLAN")
            if post_cas_reboot(self.state, live):
                require(plan["controller"] == self.backend.return_context(self.state, live), "RETURN_CONTEXT_CHANGED")
            self.state["selected"]["approved"] = True
            self.save()
        if recovery is None:
            recovery = self.recover(plan, folder, live)
        require(recovery.kind in ("ready", "done"), recovery.reason or "REPLAN_REQUIRED")
        result = (recovery.receipt if recovery.kind == "done"
                  else self.backend.execute(self.state, plan, folder, live))
        self.window.remaining(before_open=step == "preflight")
        receipt_path = folder / "receipt.json"
        if not receipt_path.exists():
            result = self.backend.accept(self.state, plan, folder, result)
            atomic(receipt_path, {"planSha256": digest, "result": result},
                   before_commit=lambda: self.window.remaining(before_open=step == "preflight"))
        record = {**result, "approval": digest, "receipt": reference(receipt_path)}
        if step == "return":
            self.state["done"][step] = record
            self.state["history"].append({"leg": self.state["leg"], "done": self.state["done"]})
            self.state["leg"] = result["leg"]
            self.state["done"] = {}
        else:
            self.state["done"][step] = record
        self.state["selected"] = None
        self.save(before_commit=lambda: self.window.remaining(before_open=step == "preflight"))
        return {"status": result["status"], "result": record, "next": self.next_step()}


def reason(error):
    value = str(error)
    if re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", value):
        return value
    return "WINDOW_EVIDENCE_" + type(error).__name__.upper()
