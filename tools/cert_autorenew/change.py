import hashlib
import json
import re
import signal
from pathlib import Path
from time import monotonic, sleep

from certs import fingerprint, verify
from common import Held, docker, need, private_dir, reason
from java_tls import java_pids
from probes import STARTUP_SECONDS, accept, wait_listener, tls, get, await_startup
from rotation import frame, opaque, replace, target_mode
import site_profile as site
from site_profile import inspect

GATE = 'OUF_APPLICATION_GATE=0; trap "OUF_APPLICATION_GATE=1" USR1; while [ "$OUF_APPLICATION_GATE" = 0 ]; do sleep 1 & wait "$!"; done; exec "$@"'
GATED_ENTRYPOINT = ["/bin/sh", "-c", GATE, "ouf-gated-application"]
# Gate of tools/module_release/supervised_gate.py: its shell stays PID 1 and starts Java as a child.
SUPERVISED_GATE_SHA256 = "cc0f6aca8808fb22f71b5c4d3dc115d18d2e1473da19fdb8dc0b2a661bf80cc8"
START_INSPECT = ('[{{json .Config.Entrypoint}},{{json .State.Running}},'
                 '{{json .State.Pid}},{{json .State.StartedAt}}]')
TIMESTAMP = re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")


def known_gate(entry):
    if entry == GATED_ENTRYPOINT:
        return True
    return (isinstance(entry, list) and len(entry) == 4 and entry[:2] + entry[3:] == ["/bin/sh", "-c", "ouf-gated-application"]
            and hashlib.sha256(entry[2].encode()).hexdigest() == SUPERVISED_GATE_SHA256)


def startup_frame(row, deadline):
    result = docker("CLIENT_START_INSPECT", "inspect", "--type", "container", "--format",
                    START_INSPECT, row["cid"], deadline=deadline)
    entry, running, pid, started_at = json.loads(result.stdout)
    need(TIMESTAMP.fullmatch(started_at.encode("ascii")), "CLIENT_START_GENERATION_UNPROVEN")
    gated = known_gate(entry)
    need("ouf-gated-application" not in (entry or []) or gated, "CLIENT_GATE_ENTRYPOINT_UNPROVEN")
    return gated, pid if running is True else 0, started_at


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
        if not TIMESTAMP.fullmatch(stamp) or timestamp_key(stamp) < since:
            continue
        if body.lstrip().startswith(b"{"):
            try:
                entry = json.loads(body)
            except ValueError:
                continue
            if not isinstance(entry, dict) or not isinstance(entry.get("message"), str):
                continue
            body = entry["message"].encode()
        if message.search(body):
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


def restart(ctx, keep_going_clients=False, listener=None):
    failure = None
    if restart_container(ctx, site.SERVER):
        failure = "SEAWEEDFS_RESTART_FAILED"
    elif listener is not None and not wait_listener(ctx, *listener):
        failure = "SEAWEEDFS_LISTENER_FAILED"
    proceed = failure is None
    for row in site.CLIENTS:
        evidence = dict(gateOpened=False, javaStarted=False, startedLogLine=None)
        error = "CLIENT_RESTART_SKIPPED"
        if proceed:
            try:
                error = restart_container(ctx, row, evidence)
                if error:
                    failure = failure or "CLIENT_RESTART_FAILED"
            except Exception as exc:
                error = reason(exc)
                failure = "CLIENT_APPLICATION_NOT_RESTARTED_" + row["label"]
            proceed = error is None or keep_going_clients
        ctx.event("client startup", client=row["label"], reason=error, **evidence)
    return failure


def verify_backup(backup, state):
    private_dir(backup)
    for name, (path, uid) in site.TARGETS.items():
        mode = target_mode(name)
        if name == "issuer.key" and name not in state["new"]:
            need(frame(path, uid, mode) == state["old"][name], "ISSUER_DRIFT")
            continue
        need(frame(backup / name, uid, mode) == state["old"][name],
             "BACKUP_FILE_DRIFT_" + name)
        live = frame(path, uid, mode)
        need(live in (state["old"][name], state["new"].get(name)), "RETURN_TARGET_DRIFT_" + name)
    ca, leaf = backup / "ca.pem", backup / "server.pem"
    need(fingerprint(leaf.read_bytes()) == state["previous"]["leafSha256"], "BACKUP_LEAF_DRIFT")
    verify(ca, leaf)


def restore(ctx, window, state, backup):
    ctx.phase = "restore"
    verify_backup(backup, state)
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
    failure = restart(ctx, keep_going_clients=True, listener=(backup / "ca.pem", leaf))
    if failure:
        return failure
    if not accept(ctx, backup / "ca.pem", leaf, opaque(state),
                  use_jvm=True, after_restart=True):
        return "RESTORE_PROBE_FAILED"
    return None


def publish_store(ctx, row, source, expected, ca, leaf, opaque_files, window):
    name = row["label"] + ".p12"
    path, uid = site.TARGETS[name]
    inspect(row)  # Do not start a deliberately stopped client.
    need(frame(source, uid, target_mode(name)) == expected, "PREPARED_FILE_DRIFT")
    replace(source, path, window)
    evidence = dict(gateOpened=False, javaStarted=False, startedLogLine=None)
    need(not restart_container(ctx, row, evidence), "CLIENT_RESTART_FAILED")
    need(await_startup(ctx, row["label"], [(tls, (row, ca, leaf, True)),
         (get, (row, ca, leaf, opaque_files))]), "CLIENT_TRUST_FAILED")


def change(ctx, window, state, backup):
    ctx.phase = "change"
    try:
        if state.get("authority"):
            ctx.phase = "dual trust"
            for row in site.CLIENTS:
                name = row["label"] + ".p12"
                path, uid = site.TARGETS[name]
                need(frame(path, uid, target_mode(name)) == state["old"][name], "LIVE_FILE_DRIFT")
                publish_store(ctx, row, window/name, state["new"][name], backup/"ca.pem",
                              state["previous"]["leafSha256"], opaque(state), window)
            ctx.phase = "change"
            inspect(site.SERVER)
        for name, prepared in state["new"].items():
            if state.get("authority") and name.endswith(".p12"):
                continue
            path, uid = site.TARGETS[name]
            need(frame(window / name, uid, target_mode(name)) == prepared, "PREPARED_FILE_DRIFT")
            need(frame(path, uid, target_mode(name)) == state["old"][name], "LIVE_FILE_DRIFT")
            replace(window / name, path, window)
            ctx.event("install file", file=name)
        leaf = state["next"]["leafSha256"]
        ca = window / "ca.pem"
        if state.get("authority"):
            failure = restart_container(ctx, site.SERVER)
            need(not failure and wait_listener(ctx, ca, leaf), "SEAWEEDFS_LISTENER_FAILED")
        else:
            failure = restart(ctx, listener=(ca, leaf))
        need(failure is None, failure)
        need(accept(ctx, ca, leaf, opaque(state),
                    use_jvm=True, after_restart=True),
             "POST_CHANGE_PROBE_FAILED")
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
    return "CHANGED", None
