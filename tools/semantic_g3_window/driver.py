"""Custody and transition rules. The backend owns observations and controller calls."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import time
from uuid import uuid4

from tools.semantic_lease_kernel_migration import boot_dispatcher as B


FORWARD = ("preflight", "delivery", "site", "site-approval", "nft-review", "stop", "stage",
           "issue", "cas", "upgrade", "finalize", "start", "smoke")
ORIGINAL = ("restore", "start", "smoke")
REVERSE = ("stop", "stage", "issue", "cas", "upgrade", "finalize", "start", "smoke")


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


def next_step(state):
    leg = state["leg"]
    done = state["done"]
    if done.get("cas", {}).get("status") == "REVERSE_SEAL_CHANGED":
        return "return"
    sequence = {"forward": FORWARD, "original": ORIGINAL, "reverse": REVERSE}[leg["kind"]]
    return next((step for step in sequence if step not in done and step not in leg["skip"]), None)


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
    if "issue" in done and live["head"] == done["issue"]["head"]:
        return "signed"
    if "stop" in done and live["head"] == done["stop"]["head"] and live["stopped"]:
        return "original"
    return None


class Window:
    def __init__(self, value, clock=time.time, monotonic=time.monotonic):
        self.value = value
        self.clock = clock
        self.monotonic = monotonic
        self.opens = value["opensAt"]
        self.closes = value["closesAt"]
        require(type(self.opens) is int and type(self.closes) is int and 0 <= self.opens < self.closes,
                "WINDOW_TIMES")
        self.deadline = monotonic() + (self.closes - clock())
        self.verify_seal = lambda: None

    def remaining(self, *, before_open=False):
        self.verify_seal()
        now = self.clock()
        left = min(self.closes - now, self.deadline - self.monotonic())
        require(left > 0 and (before_open or self.opens <= now), "WINDOW_CLOSED")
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

    def status(self):
        plan, folder = self.selected()
        result = {"status": "READY", "leg": self.state["leg"], "next": next_step(self.state),
                  "evidence": self.state["done"], "history": self.state["history"]}
        if plan:
            result["selected"] = self.state["selected"]
        if self.state.get("superseded"):
            result["superseded"] = self.state["superseded"]
        try:
            self.window.remaining(before_open=True)
            live = self.backend.live(self.state, plan if self.approved() else None)
            result["live"] = live
            result["return"] = return_kind(self.state, live)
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
        return result

    def approved(self):
        return bool(self.state["selected"] and self.state["selected"]["approved"])

    def eligible(self, step, live):
        if step == "return":
            require(return_kind(self.state, live) is not None, "D080_RETURN_UNPROVEN")
        else:
            require(step == next_step(self.state), "STEP_OUT_OF_ORDER")

    def plan(self, step):
        self.window.remaining(before_open=step == "preflight")
        old, folder = self.selected()
        live = self.backend.live(self.state, old if self.approved() else None)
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
        body = self.backend.prepare(self.state, step, folder, live)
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
        require(re.fullmatch(r"[a-f0-9]{64}", digest), "PLAN_DIGEST_REQUIRED")
        # A duplicate never reaches a controller, including after a later step.
        completed = [*self.state["history"], self.state]
        for leg in completed:
            for name, receipt in leg["done"].items():
                if name == step and receipt["approval"] == digest:
                    return {"status": "ALREADY_RECORDED", "result": receipt, "next": next_step(self.state)}
        self.window.remaining(before_open=step == "preflight")
        plan, folder = self.selected()
        require(plan and plan["step"] == step
                and self.state["selected"]["plan"]["sha256"] == digest, "SELECTED_PLAN_DIGEST_REQUIRED")
        live = self.backend.live(self.state, plan if self.approved() else None)
        self.eligible(step, live)
        if not self.approved():
            require(plan["before"] == live, "LIVE_CHANGED_REPLAN")
            self.state["selected"]["approved"] = True
            self.save()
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
        return {"status": result["status"], "result": record, "next": next_step(self.state)}


def reason(error):
    value = str(error)
    if re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", value):
        return value
    return "WINDOW_EVIDENCE_" + type(error).__name__.upper()
