import json
import re
import signal
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep

from certs import fingerprint, verify
from common import Held, docker, need, private_dir, reason
from java_tls import java_pids
from probes import STARTUP_SECONDS, accept, wait_listener
from rotation import frame, opaque, replace, target_mode
import site_profile as site
from site_profile import inspect

GATE = 'OUF_APPLICATION_GATE=0; trap "OUF_APPLICATION_GATE=1" USR1; while [ "$OUF_APPLICATION_GATE" = 0 ]; do sleep 1 & wait "$!"; done; exec "$@"'
GATED_ENTRYPOINT = ["/bin/sh", "-c", GATE, "ouf-gated-application"]
START_INSPECT = ('[{{json .Config.Entrypoint}},{{json .State.Running}},'
                 '{{json .State.Pid}},{{json .State.StartedAt}}]')
TIMESTAMP = re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")


def startup_frame(row, deadline):
    result = docker("CLIENT_START_INSPECT", "inspect", "--type", "container", "--format",
                    START_INSPECT, row["cid"], deadline=deadline)
    entry, running, pid, started_at = json.loads(result.stdout)
    need(TIMESTAMP.fullmatch(started_at.encode("ascii")), "CLIENT_START_GENERATION_UNPROVEN")
    need("ouf-gated-application" not in (entry or []) or entry == GATED_ENTRYPOINT,
         "CLIENT_GATE_ENTRYPOINT_UNPROVEN")
    return entry == GATED_ENTRYPOINT, pid if running is True else 0, started_at


def gate_armed(pid):
    # Docker can return from restart before PID 1 has installed the trap.
    try:
        lines = (Path("/proc") / str(pid) / "status").read_text().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        return False
    status = dict(line.split(":", 1) for line in lines if ":" in line)
    caught = int(status["SigCgt"], 16) & (1 << (signal.SIGUSR1 - 1))
    return status["Name"].strip() == "sh" and status["NSpid"].split()[-1] == "1" and bool(caught)


def timestamp_key(stamp):
    seconds, _, fraction = stamp[:-1].partition(b".")
    return seconds, fraction.ljust(9, b"0")


def started_log(row, started_at, deadline):
    result = docker("CLIENT_START_LOG", "logs", "--since", started_at, "--timestamps",
                    row["cid"], deadline=deadline)
    app = row["application"]
    message = re.compile(rb"(?:^|:[ \t]+)Started " + app.encode("ascii")
                         + rb"(?: in [0-9.]+ seconds(?: \([^)]*\))?)?[ \t]*$")
    since = timestamp_key(started_at.encode("ascii"))
    for line in result.stdout.splitlines() + result.stderr.splitlines():
        stamp, _, body = line.partition(b" ")
        if TIMESTAMP.fullmatch(stamp) and timestamp_key(stamp) >= since and message.search(body):
            return {"application": app, "time": stamp.decode("ascii")}
    return None


def steady_frame(row, deadline):
    """Read the startup frame, retrying transient Docker failures until the deadline."""
    while True:
        try:
            return startup_frame(row, deadline)
        except Exception:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise
            sleep(min(1, remaining))


def wait_application(row, evidence, previous_started_at):
    deadline = monotonic() + STARTUP_SECONDS
    previous = timestamp_key(previous_started_at.encode("ascii"))
    generation = None
    while monotonic() < deadline:
        try:
            # Transient Docker read failures are retried until the deadline:
            # never leave the client parked at the gate because of one failed inspect.
            observed = steady_frame(row, deadline)
        except Exception:
            break
        need(generation is None or observed == generation, "CLIENT_START_GENERATION_CHANGED")
        gated, pid, started_at = observed
        if pid > 0 and timestamp_key(started_at.encode("ascii")) > previous:
            generation = observed
            try:
                pids = java_pids(row, deadline=deadline)
                evidence["javaStarted"] |= bool(pids)
                line = started_log(row, started_at, deadline)
            except Held:
                # Retry both reads after rechecking the generation, including during return.
                pass
            else:
                if pids and line is not None:
                    need(steady_frame(row, deadline) == generation, "CLIENT_START_GENERATION_CHANGED")
                    evidence["startedLogLine"] = line
                    return
                if (gated and not evidence["gateOpened"] and not pids and line is None
                        and gate_armed(pid)):
                    need(steady_frame(row, deadline) == generation, "CLIENT_START_GENERATION_CHANGED")
                    if gate_armed(pid):
                        docker("CLIENT_GATE_USR1", "kill", "-s", "USR1", row["cid"], deadline=deadline)
                        evidence["gateOpened"] = True
        remaining = deadline - monotonic()
        if remaining > 0:
            sleep(min(1, remaining))
    need(generation is not None, "CLIENT_START_GENERATION_UNPROVEN")
    gated = generation[0]
    need(not gated or evidence["gateOpened"] or evidence["javaStarted"], "CLIENT_GATE_NOT_ARMED")
    need(False, "CLIENT_APPLICATION_STARTUP_DEADLINE")


def restart_container(ctx, row, evidence=None):
    error = None
    previous_started_at = None
    try:
        inspect(row, running=False)
        if evidence is not None:
            _, _, previous_started_at = startup_frame(row, None)
        docker("DOCKER_RESTART", "restart", "--time", "10", row["cid"], timeout=45)
    except Exception as exc:
        error = reason(exc)
    ctx.event("restart", container=row["label"], reason=error)
    if previous_started_at is not None:
        wait_application(row, evidence, previous_started_at)
        return None
    return error


def restart(ctx, state, listener, keep_going_clients=False, expired=False):
    failure = None
    if restart_container(ctx, site.SERVER):
        failure = "SEAWEEDFS_RESTART_FAILED"
    elif not wait_listener(ctx, *listener, expired):
        failure = "SEAWEEDFS_LISTENER_FAILED"
    proceed = failure is None
    # Only a changed truststore needs a new JVM. Restarting arms the gate, so this is also the only
    # gate that the rotation may open.
    for row in site.touched(state):
        if row["label"] + ".p12" not in state["new"]:
            continue
        evidence = dict(gateOpened=False, javaStarted=False, startedLogLine=None)
        error = "CLIENT_RESTART_SKIPPED"
        if proceed:
            try:
                error = restart_container(ctx, row, evidence)
                if error:
                    failure = failure or "CLIENT_RESTART_FAILED"
            except Exception as exc:
                error = reason(exc)
                # The gate is open and the application may be waiting for a certificate still valid.
                if not (expired and error == "CLIENT_APPLICATION_STARTUP_DEADLINE"):
                    failure = "CLIENT_APPLICATION_NOT_RESTARTED_" + row["label"]
            proceed = error is None or keep_going_clients
        ctx.event("client startup", client=row["label"], reason=error, **evidence)
    return failure


def verify_backup(backup, state, expired):
    private_dir(backup)
    for name, (path, uid) in site.TARGETS.items():
        mode = target_mode(name)
        need(frame(backup / name, uid, mode) == state["old"][name],
             "BACKUP_FILE_DRIFT_" + name)
        live = frame(path, uid, mode)
        need(live in (state["old"][name], state["new"].get(name)), "RETURN_TARGET_DRIFT_" + name)
    ca, leaf = backup / "ca.pem", backup / "server.pem"
    need(fingerprint(leaf.read_bytes()) == state["previous"]["leafSha256"], "BACKUP_LEAF_DRIFT")
    verify(ca, leaf, expired)


def restore(ctx, window, state, backup):
    ctx.phase = "restore"
    expired = datetime.fromisoformat(state["previous"]["leafNotAfter"]) <= datetime.now(timezone.utc)
    verify_backup(backup, state, expired)
    restored = True
    for name in state["new"]:
        path, uid = site.TARGETS[name]
        error = None
        try:
            source = backup / name
            mode = target_mode(name)
            need(frame(source, uid, mode) == state["old"][name], "BACKUP_FILE_DRIFT")
            replace(source, path, window)
            need(frame(path, uid, mode) == state["old"][name], "RESTORED_FILE_DRIFT")
        except Exception as exc:
            error = reason(exc)
            restored = False
        ctx.event("restore file", file=name, reason=error)
    if not restored:
        return "RESTORE_FILES_FAILED"
    leaf = state["previous"]["leafSha256"]
    failure = restart(ctx, state, (backup / "ca.pem", leaf), keep_going_clients=True, expired=expired)
    if failure:
        return failure
    # An expired predecessor cannot pass a client probe: the next cycle replaces it.
    if not expired and not accept(ctx, site.touched(state), backup / "ca.pem", leaf, opaque(state),
                                  use_jvm=True, after_restart=True):
        return "RESTORE_PROBE_FAILED"
    return None


def change(ctx, window, state, backup, expired=False):
    ctx.phase = "change"
    detail = None
    try:
        for name, prepared in state["new"].items():
            path, uid = site.TARGETS[name]
            need(frame(window / name, uid, target_mode(name)) == prepared, "PREPARED_FILE_DRIFT")
            need(frame(path, uid, target_mode(name)) == state["old"][name], "LIVE_FILE_DRIFT")
            replace(window / name, path, window)
            ctx.event("install file", file=name)
        leaf = state["next"]["leafSha256"]
        ca = window / "ca.pem"
        failure = restart(ctx, state, (ca, leaf), expired=expired)
        need(failure is None, failure)
        if not accept(ctx, site.touched(state), ca, leaf, opaque(state), use_jvm=True, after_restart=True):
            # Going back to an expired certificate would help no client.
            need(expired, "POST_CHANGE_PROBE_FAILED")
            detail = "POST_CHANGE_PROBE_FAILED"
    except (Exception, KeyboardInterrupt) as exc:
        error = reason(exc)
        ctx.event("change failed", reason=error)
        try:
            failure = restore(ctx, window, state, backup)
        except (Exception, KeyboardInterrupt) as restore_error:
            failure = reason(restore_error)
        if failure is None:
            return "ROLLED_BACK", error
        return "ROLLBACK_FAILED", failure
    return "CHANGED", detail
