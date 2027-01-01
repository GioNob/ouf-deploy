"""D-229. One sample under the platform lock. Never start the whole stack from a timer."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from . import identity
from .profile import Held, require, save, supervised_gate, sync_dir, unique

WINDOW = 300
ALARM = 3

# La sospensione per copia vale solo per questo avvio. Non diventa mai
# "stopped" e non si mescola con gli stop persistenti dell'operatore.
COPY_PAUSE = Path("/run/ouf-copia.pause")


def retry_boot(report):
    """Classify temporary errors for manual operations. Boot always rechecks."""
    return (report.get("reason") in {
        "READINESS_TIMEOUT", "READINESS_NOT_UP", "LEVEL_TIMEOUT", "DOCKER_TIMEOUT", "APPLICATION_EXITED",
        "DOCKER_COMMAND_FAILED", "OBSERVATION_OR_IO_FAILED",
    } or report.get("residual") == "executor-lock" or report.get("gateReason") in {
        "HANDLER_NOT_ARMED", "GATE_VERIFICATION_TIMEOUT", "PROCESS_UNAVAILABLE",
        "GATE_OBSERVATION_FAILED", "RUNNING_GENERATION_UNVERIFIED",
    })


def check_memory(limits):
    total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    require(sum(limits["memoryBytes"].values()) + (limits["reserveMiB"] << 20) <= total,
            "HOST_MEMORY_INSUFFICIENT")


def lock_marker(stream):
    import fcntl
    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def request_stop(directory, owner=None):
    """Independent of the long-running platform lock. Each stop owns its own marker."""
    import uuid
    marker = Path(directory)/("stop-"+uuid.uuid4().hex+".pending")
    from .controller import persist
    if os.environ.get("OUF_COLD_COPY") == "1":
        persist(COPY_PAUSE.parent, COPY_PAUSE.name, {"action":"copy"})
        return COPY_PAUSE
    # Publish only after acquiring the lease. A crash before publication
    # leaves no visible stop, a crash afterwards releases the lease.
    staged = marker.with_suffix(".request")
    persist(directory, staged.name, {"action":"stop"})
    if owner is not None:
        lock_marker(owner.enter_context(staged.open("rb")))
    staged.replace(marker)
    sync_dir(marker.parent)
    return marker


def begin_stop(marker):
    if marker == COPY_PAUSE:
        return marker
    running = marker.replace(marker.with_suffix(".running"))
    sync_dir(marker.parent)
    return running


def finish_stop(marker, success):
    if marker == COPY_PAUSE:
        return
    target = marker.parent/"stopped" if success else marker.with_suffix(".cancelled")
    marker.replace(target)
    sync_dir(marker.parent)


def outstanding(directory):
    for suffix in ("pending", "running"):
        yield from Path(directory).glob("stop-*." + suffix)


def reconcile_stops(directory):
    """Under the site lock. An operator waiting for that lock still owns its request."""
    for marker in outstanding(directory):
        try:
            with marker.open("rb") as stream:
                lock_marker(stream)
            finish_stop(marker, False)
        except (BlockingIOError, FileNotFoundError):
            continue


def resume_after_stop(directory, previous):
    """Only an explicit start issued after the completed stop can clear it."""
    marker = Path(directory)/"stopped"
    if previous is not None and marker.exists() and os.path.samestat(previous, marker.stat()):
        marker.unlink()
        sync_dir(marker.parent)


def stopping(directory):
    root = Path(directory)
    return COPY_PAUSE.exists() or (root/"stopped").exists() or any(outstanding(root))


def transition(row, sample, now):
    """Count changes of the application process, not Docker's RestartCount."""
    previous = row.get("process")
    process = sample["process"]
    if process and previous and process != previous:
        row["count"] += 1
        row["last"] = now
        row["recent"].append(now)
    if process:
        row["process"] = process
    row["recent"] = [t for t in row["recent"] if now - t < WINDOW]
    row["status"] = sample["status"]
    if "databaseEndpoints" in sample:
        row["databaseEndpoints"] = sample["databaseEndpoints"]
    else:
        row.pop("databaseEndpoints", None)
    if sample.get("waiting"):
        row.setdefault("waiting", now)
    else:
        row.pop("waiting", None)
    if sample.get("oom"):
        row["oom"] = now


def describe(state):
    yield "Sorveglianza " + ("attiva" if state["enabled"] else "sospesa")
    for name, row in sorted(state["services"].items()):
        failures = sum(state["at"] - t < WINDOW for t in row.get("failures", []))
        alarm = "ALLARME ripartenze continue  " if max(len(row["recent"]), failures) >= ALARM else ""
        if "waiting" in row and state["at"] - row["waiting"] >= 15:
            alarm = "ALLARME programma ancora in ripartenza  "
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["last"])) if row["count"] else "-"
        cause = "  memoria esaurita" if row.get("oom") else ""
        if row.get("reason"):
            cause += "  " + row["reason"]
        yield (f"{alarm}{name}  {row['status']}  ripartenze {row['count']}  ultima {when}{cause}")


def observations(controller, names):
    # Two local CLI calls per ordinary sample, no Env and no third-party argv.
    rows = {}
    for gated in (False, True):
        ids = [controller.cfg["generation"]["active"][name] for name in names
               if ("gate" in controller.members[name]) == gated]
        if ids:
            fields = "Id Name State.Status State.StartedAt State.Pid State.ExitCode State.OOMKilled " \
                     "State.FinishedAt HostConfig.RestartPolicy.Name"
            if gated:
                fields += " Config.Entrypoint Config.Cmd"
            fmt = "[" + ",".join("{{json ." + field + "}}" for field in fields.split()) + "]"
            # L'istanza PostgreSQL non ha un IP statico. Nella stessa osservazione
            # del guardiano includere solo i suoi riferimenti di rete correnti.
            generation = controller.cfg["generation"]
            postgres = generation["active"].get(generation.get("roles", {}).get("postgres"))
            if postgres in ids and not gated:
                fmt = (fmt[:-1] + '{{if eq .Id "' + postgres + '"}}{{range $n,$e := .NetworkSettings.Networks}}'
                       ',[{{json $n}},{{json (index $e "NetworkID")}},{{json (index $e "IPAddress")}}]'
                       '{{end}}{{end}}]')
            raw = controller.docker.command("inspect", "--type", "container", "--format", fmt, *ids)
            batch = [json.loads(line) for line in raw.splitlines()]
            require([row[0] for row in batch] == ids, "INVENTORY_CHANGED")
            rows.update(zip(ids, batch))
    return rows


def sample(controller, name, rows=None):
    cid = controller.cfg["generation"]["active"][name]
    if rows is None:
        rows = observations(controller, [name])
    found, label, status, since, pid, code, oom, end, policy, *launch = rows[cid]
    require((found, label, policy) == (cid, "/" + name, "no"), "GENERATION_CID_DRIFT")
    if status != "running":
        return dict(status="fermo", process=None, oom=oom, end=end,
                    failed=status == "exited" and (oom or code != 0))
    key = since
    if name == controller.cfg["generation"].get("roles", {}).get("postgres"):
        return dict(status="in esecuzione", process=key, databaseEndpoints=launch)
    if "gate" in controller.members[name]:
        entry, command = launch
        proc = Path("/proc") / str(pid)
        require(entry == controller.members[name]["gate"]["entrypoint"]
                and supervised_gate.is_supervised(entry), "INVALID_GATE")
        child = supervised_gate.application(proc, command)
        if not child:
            gate = supervised_gate.shell_state(proc, entry, command)
            waiting = gate == "admitted"
            return dict(status="in ripartenza" if waiting else "al cancello", process=None,
                        waiting=waiting, armed=gate == "armed")
        key += ":" + child.name + ":" + (child / "stat").read_text().rsplit(")", 1)[1].split()[19]
    return dict(status="in esecuzione", process=key)


def crash(docker, cid, end, now):
    # A docker stop can also produce exit 137/143. Wait for its terminal event.
    # An incomplete/expired event history never authorizes a restart.
    from datetime import datetime
    epoch = int(datetime.fromisoformat(end).timestamp())
    if now < epoch + 3:
        return False
    events = docker._command(("events", "--since", str(epoch - 1), "--until", str(now),
                              "--filter", "type=container", "--filter", "container=" + cid,
                              "--format", "{{.Action}}"), None, stderr=subprocess.DEVNULL).splitlines()
    return "die" in events and "stop" not in events and "destroy" not in events


def recover(controller, name, end, now):
    sources = [m["gate"]["identity"] for m in controller.members.values() if "gate" in m]
    weekly = ("ontopia" in controller.cfg.get("recovery", {})
              and name == controller.cfg["generation"]["roles"]["semantic"])
    with identity.release_locks(sources, exclusive=weekly):
        plan = controller.plan("start")
        if plan["reasons"]:
            raise Held(plan["reasons"][0][0])
        step = next(s for s in plan["steps"] if s["containerName"] == name)
        row = step["observation"]
        if end is None:
            # Lost between docker start and USR1. plan() checked the A2 release
            # and ownership, open_gate must recheck the same generation again.
            require("gate" in controller.members[name] and step["operation"] == "skip"
                    and row["status"] == "running", "TARGET_CHANGED")
            controller.level("start", [step], dict(plan=plan, events=[], recovery=True), {}, {})
            return True
        require(step["operation"] == "start" and row["status"] == "exited", "TARGET_CHANGED")
        current = sample(controller, name)
        if current.get("failed") and current["end"] == end and crash(controller.docker, row["cid"], end, now):
            report = dict(plan=plan, events=[], recovery=True)
            if weekly:
                from . import mirror
                if mirror.ordered(controller, step, report):
                    return True
            controller.level("start", [step], report, {}, {})
            return True
    return False


def watch_failure(controller, name, row, reason, **detail):
    row["reason"] = reason
    record = dict(reason=reason, **detail)
    for role, target in controller.cfg["generation"].get("roles", {}).items():
        if target == name:
            record["role"] = role
            break
    print(json.dumps(record), file=sys.stderr, flush=True)


def tick(controller, state, now, *, observe_only=False):
    try:
        rows = observations(controller, controller.members)
    except (Held, OSError, ValueError, IndexError, TypeError):
        rows = None  # Report individual discrepancies if one member is missing.
    for name in controller.members:
        row = state["services"].setdefault(name, dict(count=0, recent=[]))
        try:
            current = sample(controller, name, rows)
            transition(row, current, now)
            row["cid"] = controller.cfg["generation"]["active"][name]
            armed = current.get("armed") and "gate" in controller.members[name]
            if not (current.get("failed") or armed):
                for key in ("retry", "attempts", "reason"):
                    row.pop(key, None)
                continue
            if observe_only or now < row.get("retry", 0):
                continue
            # A supervised child retries in PID 1. Once PID 1 itself has
            # exited, the same event proof is needed as for any other crash.
            if not armed and current["end"] != row.get("failedAt"):
                row["failedAt"] = current["end"]
                row["failures"] = [t for t in row.get("failures", []) if now-t < WINDOW] + [now]
            row["attempts"] = min(6, max(row.get("attempts", 0) + 1, len(row.get("failures", []))))
            row["retry"] = now + min(60, 2 ** row["attempts"])
            if recover(controller, name, None if armed else current["end"], now):
                transition(row, sample(controller, name), int(time.time()))
                row.pop("reason", None)
            else:
                watch_failure(controller, name, row, "CRASH_NOT_CONFIRMED")
        except (Held, OSError, ValueError, IndexError, KeyError, TypeError) as error:
            row["status"] = "verifica sospesa"
            reason = (error.code if isinstance(error, identity.ReleaseError) else
                      str(error) if isinstance(error, Held) else "OBSERVATION_OR_IO_FAILED")
            detail = dict(gateReason=error.detail) if hasattr(error, "detail") else {}
            if isinstance(error, identity.OpenTransaction):
                detail["residual"] = error.residue
            watch_failure(controller, name, row, reason, **detail)
    state["at"] = now


def monitor(controller, mode, boot):
    path = Path(controller.cfg["receipts"]) / "guardian.json"
    # This snapshot is telemetry, never an authorization. A corrupt snapshot
    # cannot authorize watch or prevent a proven start publishing a new one.
    lost = False
    try:
        state = json.loads(path.read_bytes(), object_pairs_hook=unique)
        if not (isinstance(state, dict) and type(state.get("enabled")) is bool
                and isinstance(state.get("services"), dict)):
            raise ValueError
    except FileNotFoundError:
        lost = True
        state = {}
    except (ValueError, Held):
        lost = True
        state = {}
        if mode != "status":
            print(json.dumps(dict(reason="GUARDIAN_STATE_INVALID")), file=sys.stderr, flush=True)
    now = int(time.time())
    if state.get("boot") != boot or state.get("profile") != controller.profile_hash:
        state = dict(boot=boot, profile=controller.profile_hash, enabled=False, services={})
    if stopping(controller.cfg["receipts"]):
        state["enabled"] = False
        if mode == "start":
            mode = "stop"
    if mode == "status":
        print(*describe(state), sep="\n")
        if not state["enabled"]:
            print("Sorveglianza sospesa per avvio non confermato o arresto richiesto. Verificare lo stato di avvio.")
            return 1
        if now - state.get("at", 0) > 60:
            print("ALLARME sorveglianza senza aggiornamenti. Verificare il timer e il servizio di controllo.")
            return 1
        return 0
    if mode == "watch":
        if not state["enabled"]:
            from .controller import Boot
            if stopping(path.parent):
                print(json.dumps(dict(reason="STOP_REQUESTED")), file=sys.stderr, flush=True)
                return 0
            if not lost or not Boot(controller, boot).complete():
                print(json.dumps(dict(reason="BOOT_UNCONFIRMED")), file=sys.stderr, flush=True)
                return 0
            state["enabled"] = True
        sources = [m["gate"]["identity"] for m in controller.members.values() if "gate" in m]
        try:
            with identity.release_locks(sources):
                controller.refresh_generation()
        except identity.OpenTransaction as error:
            if error.residue == "executor-lock":
                print(json.dumps(dict(reason=error.code, residual=error.residue)), file=sys.stderr, flush=True)
                return 0
            raise
        tick(controller, state, now)
    else:
        if mode == "start" and not state["enabled"]:
            for row in state["services"].values():
                row.pop("process", None)
        state["enabled"] = mode == "start"
        if state["enabled"]:
            tick(controller, state, now, observe_only=True)
        else:
            for row in state["services"].values():
                row.update(status="arresto richiesto")
    save(path, state)
    return 0
