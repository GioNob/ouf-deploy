"""Exercise the shipped CLI, custody and transition table in the two-boot guest.

The fixture implements the native controller boundary with disposable documents.
The native nft, issuer and Docker capability tests remain in the companion cases.
"""
from pathlib import Path
import os
import runpy
import signal
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path("/var/lib/g3-vm")
SOURCE = ROOT / "source"
WINDOW = ROOT / "window.json"
QUALIFICATION_CASE = "window-qualification-r1"
sys.path.insert(0, str(SOURCE))

from tools.semantic_g3_window import cli, driver as D
from tools.semantic_lease_kernel_migration import g3_journal as J


def load(path):
    return D.B.document(D.B.private(path))


def fields(step):
    return (ROOT / (step + ".json")).absolute()


def marker(state, label):
    path = ROOT / ("observed-" + label)
    if not path.exists():
        D.atomic(path, {"head": state["head"], "pointer": state["pointer"]})


def cut(label):
    fault = fields("fault")
    if fault.exists() and load(fault)["at"] == label:
        marker(load(fields("live")), label)
        fault.unlink()
        D.B.sync(ROOT)
        os.kill(os.getpid(), signal.SIGKILL)


class Fixture:
    def __init__(self, window, window_ref, root, commands):
        self.window, self.root = window, root

    def live(self, state, pending=None):
        value = load(fields("live"))
        return {**value, "bootId": J.current_boot_id()}

    def can_leave(self, state, plan, folder, live, recovery):
        return D.return_kind(state, live) in ("new-boot", "original") and plan["step"] in ("stage", "issue")

    def prepare(self, state, step, folder, live):
        if step == "return":
            route = D.return_kind(state, live)
            kind = "original" if route == "original" else "reverse"
            skip = (["restore"] if not live["inhibited"] else []) if kind == "original" else (
                ["stop"] if live["stopped"] else [])
            return {"status": route.upper(), "leg": {
                "kind": kind, "id": f'{kind}-{live["head"]}-{live["bootId"]}', "skip": skip,
                "bootId": live["bootId"], "head": live["head"]}}
        if step == "start":
            D.require(not live["inhibited"], "LEASE_KERNEL_TRANSITION_IN_PROGRESS")
        return {"action": step, "bootId": live["bootId"]}

    def recover(self, state, plan, folder, live):
        step, before = plan["step"], plan["before"]
        claim, result = folder / "claim.json", folder / "native.json"
        if result.exists():
            return self.verify_saved(state, plan, folder, load(result), live)
        if step == "start":
            D.require(not live["inhibited"], "LEASE_KERNEL_TRANSITION_IN_PROGRESS")
        if not claim.exists():
            return D.Recovery("ready" if live == before else "replan", reason="LIVE_CHANGED_REPLAN")
        D.require(load(claim) == plan, "FIXTURE_CLAIM")
        # A recoverable issuer or CAS gets its original claim. An uncertain
        # non-reentrant lifecycle request needs its durable result.
        if step in ("issue", "cas"):
            return D.Recovery("ready")
        return D.Recovery("held", reason="FIXTURE_DURABLE_RESULT_REQUIRED")

    def verify_saved(self, state, plan, folder, result, live):
        D.require(result["live"] == live, "FIXTURE_RECEIPT_DRIFT")
        return D.Recovery("done", result)

    def accept(self, state, plan, folder, result):
        return result

    def execute(self, state, plan, folder, before):
        step = plan["step"]
        if step == "return":
            return plan["controller"]
        raw = load(fields("live"))
        ledger = load(fields("effects"))
        claim = folder / "claim.json"
        if step in ("issue", "cas"):
            cut("before-" + step + "-claim")
        if not claim.exists():
            D.atomic(claim, plan)
        if step in ("issue", "cas"):
            cut("after-" + step + "-claim")
        result = "COMPLETE"
        reverse = state["leg"]["kind"] == "reverse"
        if step == "stop":
            D.require(not raw["stopped"], "FIXTURE_DOUBLE_STOP")
            raw.update(stopped=True, lease=False)
            ledger["stops"] += 1
        if step == "stage":
            raw["inhibited"] = True
        if step == "issue":
            cut("before-sign")
            # Chain publication is idempotent on the approved predecessor.
            predecessor = plan["before"]["head"]
            number = predecessor + 1
            if raw["head"] == predecessor:
                ledger["emissions"].append(number)
                raw["head"] = number
                D.atomic(fields("effects"), ledger)
                D.atomic(fields("live"), raw)
            D.require(raw["head"] == number, "FIXTURE_ISSUED_HEAD")
            cut("after-sign")
        if step == "cas":
            cut("before-cas")
            if reverse and raw["head"] == 3 and load(fields("case"))["name"] == "window-r3":
                result = "REVERSE_SEAL_CHANGED"
            elif raw["pointer"] != raw["head"]:
                raw.update(pointer=raw["head"], generation=2 if reverse else 3)
                ledger["swaps"].append(raw["head"])
                D.atomic(fields("effects"), ledger)
                D.atomic(fields("live"), raw)
            cut("after-cas")
        if step == "upgrade":
            D.require(raw["pointer"] == raw["head"], "FIXTURE_UPGRADE_POINTER")
            raw["runtime"] = raw["head"]
        if step in ("finalize", "restore"):
            D.require(raw["inhibited"], "FIXTURE_FENCE")
            raw["inhibited"] = False
        if step == "start":
            D.require(raw["stopped"] and not raw["inhibited"]
                      and raw["runtime"] == raw["pointer"] == raw["head"], "FIXTURE_START_BINDING")
            raw.update(stopped=False, lease=True)
            ledger["starts"].append(raw["head"])
        if step == "smoke":
            D.require(raw["lease"] and raw["pointer"] == raw["head"], "FIXTURE_SMOKE_BINDING")
            if load(fields("case"))["name"] == "window-expiry":
                time.sleep(self.window.remaining() + 1)
            raw["smoke"] = raw["head"]
            result = "APPLICATION_PASS"
        D.atomic(fields("effects"), ledger)
        D.atomic(fields("live"), raw)
        verdict = {"status": result, "head": raw["head"], "live": self.live(state)}
        if step == "stage":
            verdict["staged"] = True
        if step in ("issue", "cas", "start"):
            cut("before-" + step + "-receipt")
        D.atomic(folder / "native.json", verdict)
        if step in ("issue", "cas", "start"):
            cut("after-" + step + "-receipt")
        return verdict


def entry(args):
    real_atomic = D.atomic

    def atomic(path, value, **kwargs):
        if path.name == "receipt.json" and "result" in value and value["result"]["status"] == "COMPLETE":
            cut("before-driver-receipt")
        real_atomic(path, value, **kwargs)
        if path.name == "receipt.json":
            cut("after-driver-receipt")

    def window(value, *, budget_seconds=None):
        if args[:2] == ["apply", "smoke"] and load(fields("case"))["name"] == "window-expiry":
            started = time.time()
            return D.Window(value, clock=lambda: value["closesAt"] - 3 + (time.time() - started),
                            budget_seconds=budget_seconds)
        return D.Window(value, budget_seconds=budget_seconds)

    with patch.object(cli, "Host", Fixture), patch.object(cli, "Window", window), patch.object(D, "atomic", atomic):
        sys.argv = [str(SOURCE / "scripts/g3-window.py"), "--window", str(WINDOW), *args]
        runpy.run_path(sys.argv[0], run_name="__main__")


def run(*args, expected=0):
    proc = subprocess.run([sys.executable, "-I", "-B", __file__, "cli", *args],
                          capture_output=True, timeout=30)
    assert proc.returncode == expected, (args, proc.returncode, proc.stdout, proc.stderr)
    return D.B.document(proc.stdout) if proc.stdout else None


def do(step):
    if step == "return":
        plan = run("return", "plan")
        return run("return", "apply", "--plan-sha256", plan["planSha256"])
    plan = run("plan", step)
    return run("apply", step, "--plan-sha256", plan["planSha256"])


def until(stop=None):
    for _ in range(20):
        status = run("status")
        if status["next"] == stop:
            return status
        assert status["next"], (stop, status)
        do(status["next"])
    raise AssertionError("driver did not converge")


def interrupt(step, label):
    plan = run("plan", step)
    digest = plan["planSha256"]
    D.atomic(fields("fault"), {"at": label})
    run("apply", step, "--plan-sha256", digest, expected=-signal.SIGKILL)
    assert (ROOT / ("observed-" + label)).exists()
    status = run("status")
    assert status["next"] == step and status["selected"]["approved"]
    assert run("plan", step)["planSha256"] == digest
    result = run("apply", step, "--plan-sha256", digest)
    assert run("apply", step, "--plan-sha256", digest)["status"] == "ALREADY_RECORDED"
    return result


def final(number, generation, emissions, starts):
    state = load(fields("live"))
    events = load(fields("effects"))
    assert state["head"] == state["pointer"] == state["runtime"] == state["smoke"] == number
    assert state["lease"] and not state["inhibited"] and not state["stopped"]
    assert state["generation"] == generation and events["starts"] == starts and events["emissions"] == emissions
    assert len(set(events["emissions"])) == len(events["emissions"])
    return {"head": number, "generation": generation, **events}


def observation():
    return {"bootId": J.current_boot_id(), "live": load(fields("live")), "effects": load(fields("effects"))}


def prepare_fixture(case):
    D.atomic(fields("case"), {"name": case})
    now = int(time.time())
    mode = D.QUALIFICATION if case == QUALIFICATION_CASE else "g3"
    D.atomic(WINDOW, {"mode": mode, "opensAt": now - 1, "closesAt": now + 600})
    D.atomic(fields("live"), {"head": 1, "pointer": 1, "generation": 2, "runtime": 1, "stopped": False,
                             "inhibited": False, "lease": True, "smoke": None})
    D.atomic(fields("effects"), {"emissions": [], "starts": [], "stops": 0, "swaps": []})


def pre(case):
    prepare_fixture(case)
    if case == QUALIFICATION_CASE:
        baseline = until("stop")
        assert baseline["mode"] == "qualification-stop-r1"
        stopped = do("stop")
        assert stopped["next"] == "return" and stopped["result"]["live"]["stopped"]
        denied = run("plan", "stage", expected=1)
        assert denied == {"status": "HELD", "missing": "QUALIFICATION_STEP_NOT_ALLOWED"}
        selected = do("return")
        assert selected["status"] == "ORIGINAL" and selected["next"] == "start"
        started = do("start")
        assert started["result"]["live"]["bootId"] == stopped["result"]["live"]["bootId"] == baseline["live"]["bootId"]
        assert do("smoke")["status"] == "APPLICATION_PASS" and run("status")["status"] == "COMPLETE"
        outcome = final(1, 2, [], [1])
        assert outcome["stops"] == 1 and outcome["swaps"] == []
        return {**outcome, "mode": baseline["mode"], "stageDenial": denied["missing"]}
    if case == "window-r1":
        until("issue")
        assert do("return")["status"] == "ORIGINAL"
        until()
        return final(1, 2, [], [1])
    if case == "window-r2-active":
        until()
        do("return")
        assert run("status")["next"] == "stop"
        until()
        result = final(3, 2, [2, 3], [2, 3])
        assert result["stops"] == 2
        return result
    if case in ("window-r2", "window-r3", "window-reboot", "window-reboot-signed"):
        until("cas")
        assert run("status")["live"]["generation"] == 2  # D-080 before forward CAS.
        do("return")
        if case == "window-reboot":
            return {"beforeReversePlan": run("status")["next"]}
        if case == "window-reboot-signed":
            until("issue")
            plan = run("plan", "issue")
            D.atomic(fields("fault"), {"at": "after-sign"})
            run("apply", "issue", "--plan-sha256", plan["planSha256"], expected=-signal.SIGKILL)
            assert load(fields("live"))["head"] == 3 and load(fields("live"))["pointer"] == 1
            return {"issueApproval": plan["planSha256"], "signedBeforeReceipt": True}
        until()
        return final(3, 2, [2, 3], [3]) if case == "window-r2" else final(4, 2, [2, 3, 4], [4])
    if case.startswith("window-cut-"):
        label = case.removeprefix("window-cut-")
        step = "issue" if "issue" in label or "sign" in label else (
            "cas" if "cas" in label else "start")
        until(step)
        interrupt(step, label)
        until()
        return final(2, 3, [2], [2])
    if case == "window-expiry":
        until("smoke")
        plan = run("plan", "smoke")
        output = run("apply", "smoke", "--plan-sha256", plan["planSha256"], expected=1)
        assert output == {"status": "HELD", "missing": "WINDOW_DEADLINE_RECONCILE_CUSTODY"}
        assert load(fields("live"))["smoke"] is None
        return {"expiry": output["missing"], "noApplicationPass": True}
    if case == "window-inhibited":
        until("start")
        plan = run("plan", "start")
        D.atomic(fields("live"), {**load(fields("live")), "inhibited": True})
        assert run("plan", "start", expected=1)["missing"] == "LEASE_KERNEL_TRANSITION_IN_PROGRESS"
        assert run("apply", "start", "--plan-sha256", plan["planSha256"], expected=1)["status"] == "HELD"
        assert load(fields("effects"))["starts"] == []
        assert not any(load(path)["step"] == "start" for path in ROOT.glob("g3-*/attempt-*/claim.json"))
        return {"inhibitionBeforeClaim": True}
    if case == "window-double":
        until("start")
        plan = run("plan", "start")
        digest = plan["planSha256"]
        with cli.custody(ROOT):
            assert run("apply", "start", "--plan-sha256", digest, expected=1)["missing"] == "WINDOW_INVOCATION_BUSY"
        assert run("apply", "start", "--plan-sha256", digest)["status"] == "COMPLETE"
        assert run("apply", "start", "--plan-sha256", digest)["status"] == "ALREADY_RECORDED"
    until()
    return final(2, 3, [2], [2])


def post(case):
    boot = observation()
    if case == "window-reboot":
        assert run("status")["return"] == "new-boot"
        assert do("return")["status"] == "NEW-BOOT"
        until()
        return boot, final(3, 2, [2, 3], [3])
    if case == "window-reboot-signed":
        digest = load(fields("summary"))["issueApproval"]
        assert run("plan", "issue")["planSha256"] == digest
        run("apply", "issue", "--plan-sha256", digest)
        until()
        return boot, final(3, 2, [2, 3], [3])
    return boot, {"custodyRetained": load(fields("summary"))}


def version(*args):
    return subprocess.check_output(args, timeout=6, text=True).splitlines()[0]


def main(phase, case=None):
    if phase == "observe":
        print(D.B.canonical(observation()).decode())
        return
    if phase == "cli":
        entry(sys.argv[2:])
        return
    checks = (["A3-VM-G3-BASELINE", "A3-VM-G3-PRECONDITION"] if phase == "pre" else
              ["A3-VM-G3-RESIDUE", "A3-VM-G3-DOCKER", "A3-VM-G3-CLOSED", "A3-VM-G3-CASE"])
    record = {"phase": phase, "scenario": "g3/" + case, "bootId": J.current_boot_id(),
              "checks": dict.fromkeys(checks, False), "versions": {
                  "kernel": version("uname", "-r"), "systemd": version("systemctl", "--version"),
                  "docker": version("docker", "--version"), "nft": version("nft", "--version"),
                  "python": sys.version.split()[0]}}
    try:
        if phase == "pre":
            record["details"] = pre(case)
            D.atomic(fields("summary"), record["details"])
        else:
            record["bootObservation"], record["details"] = post(case)
        record["observation"] = observation()
        record["checks"] = dict.fromkeys(checks, True)
    finally:
        print(D.B.canonical(record).decode())


if __name__ == "__main__":
    os.umask(0o077)
    main(*sys.argv[1:3])

