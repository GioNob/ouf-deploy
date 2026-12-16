import argparse
import json
import os
import re
import shutil
import signal
import stat
import sys
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile, mkdtemp
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parent))

import site_profile as site
from change import change, restore
from common import Held, file, need, private_dir, reason, sync_dir
from probes import IN_SERVICE, SUSPENDED, client_state, on_disk, served
from rotation import backups, metadata, preflight, prepare

STATE = Path("/var/lib/ouf-seaweedfs-cert-renewal")
CONFIG = Path("/etc/ouf/seaweedfs-cert-renewal/site.json")
SCHEMA = "ouf.seaweedfs.cert-renewal.status.v1"
WINDOW_NAME = re.compile(r"rotation-[a-z0-9_]{8}")
# Shorter than the installation book's wait for a running cycle.
RELEASE_WAIT = 240
# systemd restarts the service early on this code (RestartForceExitStatus).
RETRY_SOON = 3


class Waiting(Held):
    """A client release is under way: the next cycle tries again."""


def utc_now():
    return datetime.now(timezone.utc)


def journal(event, **fields):
    try:
        print(json.dumps(dict(event=event, **fields)), flush=True)
    except OSError:
        # Journal transport failures must not suppress a required return.
        pass


class Report:
    phase = "input"

    def event(self, event, **fields):
        journal(event, phase=self.phase, **fields)


def atomic_json(path, data, mode):
    with NamedTemporaryFile(mode="w", encoding="ascii", dir=path.parent, delete=False) as out:
        staged = Path(out.name)
        try:
            json.dump(data, out, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            os.replace(staged, path)
            sync_dir(path.parent)
        finally:
            staged.unlink(missing_ok=True)


@contextmanager
def locked(directory):
    import fcntl

    site.secure_directory(directory)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        need(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o755,
             "INVALID_STATE_DIRECTORY")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            need(False, "RENEWAL_BUSY")
        yield
    finally:
        os.close(fd)


@contextmanager
def releases_idle(hold):
    """Wait for a running release phase, then exclude new ones for the block if hold is set.

    The executor's flock vanishes with its owner, so an interrupted cycle never blocks a release.
    """
    if not (site.A2 / "lock").exists():
        yield
        return
    import fcntl

    deadline = monotonic() + RELEASE_WAIT
    with (site.A2 / "lock").open("rb") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if monotonic() >= deadline:
                    raise Waiting("RELEASE_IN_PROGRESS") from None
                sleep(5)
        if not hold:
            fcntl.flock(lock, fcntl.LOCK_UN)
        yield


def read_json(path):
    try:
        return json.loads(file(path).read_bytes())
    except FileNotFoundError:
        return None


def expired(stamp):
    return datetime.fromisoformat(stamp) <= utc_now()


def due(observation, now, leaf_threshold, ca_threshold):
    _, leaf_end, ca_end = observation
    ca_due = ca_end - now <= timedelta(days=ca_threshold)
    return ca_due or leaf_end - now <= timedelta(days=leaf_threshold), ca_due


def update_result(result, status, detail, observation=None):
    result.update(status=status, reason=detail, served=observation)


def run_cycle(ctx, result, profile, pending, last_result, check):
    profile_hash = site.configure(profile)
    transaction = read_json(pending)
    if transaction is not None:
        need(not check, "RETURN_PENDING")
        with releases_idle(True):
            return recover(ctx, result, transaction, last_result)
    hold, _ = due(on_disk(), utc_now(), site.LEAF_THRESHOLD, site.CA_THRESHOLD)
    # The installation book runs the check from inside the release executor.
    with nullcontext() if check else releases_idle(hold):
        return renew(ctx, result, profile_hash, pending, check)


def recover(ctx, result, transaction, last_result):
    """Close an interrupted rotation. Only the containers that it recorded can be touched."""
    run_id = transaction["runId"]
    need(WINDOW_NAME.fullmatch(run_id), "RETURN_WINDOW_DRIFT")
    result["runId"] = run_id
    window = site.WORK / run_id
    private_dir(window)
    # A terminal receipt can survive a kill between publication and removal of the marker.
    if (last_result or {}).get("runId") == run_id and last_result.get("status") in (
            "RINNOVATO", "RITORNO"):
        result.update(last_result)
        return window
    state = transaction["files"]
    site.inspect(site.SERVER, running=False)
    clients = []
    for row in site.CLIENTS:
        condition, _ = client_state(row)
        label = row["label"]
        ours = row.get("cid") == transaction["containers"].get(label, "") and not site.open_release(row)
        # A client to restart can be stopped or at the gate because of the interruption itself.
        if label in state.get("clients", transaction["containers"]) and ours and (
                condition == IN_SERVICE or label + ".p12" in state["new"]):
            clients.append(label)
    state["clients"] = clients
    failure = restore(ctx, window, state, window / "backup")
    need(failure is None, failure)
    update_result(result, "RITORNO", "INTERRUPTED_ROTATION", state["previous"])
    return window


def renew(ctx, result, profile_hash, pending, check):
    stale = on_disk()[1] <= utc_now()
    site.inspect(site.SERVER)
    states = {row["label"]: client_state(row) for row in site.CLIENTS}
    skipped = {label: detail for label, (condition, detail) in states.items() if condition != IN_SERVICE}
    ctx.phase = "served certificate"
    observation = served(stale)
    result["observedBefore"] = metadata(*observation)
    now = utc_now()
    leaf_due = observation[1] - now <= timedelta(days=site.LEAF_THRESHOLD)
    _, ca_due = due(observation, now, site.LEAF_THRESHOLD, site.CA_THRESHOLD)
    if skipped and not leaf_due:
        waiting = not check and all(states[label][0] == SUSPENDED for label in skipped)
        raise (Waiting if waiting else Held)(next(iter(skipped.values())))
    renew_ca = ca_due and not skipped and not any(site.open_release(row) for row in site.CLIENTS)
    if check or leaf_due or renew_ca:
        state = preflight(ctx, observation, [row for row in site.CLIENTS if row["label"] not in skipped], stale)
        failed = {label: "PRE_CHANGE_PROBE_FAILED" for label in states
                  if label not in skipped and label not in state["clients"]}
        # A client that already fails cannot hold back the leaf that the others need.
        need(not failed or leaf_due and not check, "PRE_CHANGE_PROBE_FAILED")
        skipped.update(failed)
        renew_ca = renew_ca and not failed
    result["untouchedClients"] = skipped
    if check or not (leaf_due or renew_ca):
        update_result(result, "OK", None, result["observedBefore"])
        return None

    window = Path(mkdtemp(prefix="rotation-", dir=site.WORK))
    result["runId"] = window.name
    prepare(ctx, window, state, renew_ca)
    ctx.phase = "backup"
    backup = backups(window, state)
    containers = {row["label"]: row["cid"] for row in (site.SERVER, *site.touched(state))}
    atomic_json(pending, dict(runId=window.name, profileSha256=profile_hash,
                             containers=containers, files=state), 0o600)
    outcome, detail = change(ctx, window, state, backup, stale)
    if outcome == "CHANGED":
        result["caRenewed"] = renew_ca
        update_result(result, "RINNOVATO", detail, state["next"])
    elif outcome == "ROLLED_BACK":
        update_result(result, "RITORNO", detail, state["previous"])
    else:
        update_result(result, "ERRORE", detail)
        return None
    return window


def terminate(_signum, _frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description="Automatic SeaweedFS stage certificate renewal")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--check", action="store_true", help="Run the acceptance checks without rotation")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, terminate)
    ctx = Report()
    status_file = STATE / "status.json"
    pending = STATE / "pending.json"
    result = dict(schema=SCHEMA, startedAt=utc_now().isoformat(), runId=None,
                  observedBefore=None, caRenewed=False)
    try:
        need(os.geteuid() == 0, "ROOT_REQUIRED")
        with locked(STATE):
            window = None
            try:
                journal("start", check=args.check)
                previous = read_json(status_file) if pending.exists() else None
                window = run_cycle(ctx, result, args.config, pending, previous, args.check)
            except Waiting as exc:
                update_result(result, "ATTESA", reason(exc))
            except (Exception, KeyboardInterrupt) as exc:
                update_result(result, "ERRORE", reason(exc))
            result.setdefault("completedAt", utc_now().isoformat())
            if not args.check:
                atomic_json(status_file, result, 0o644)
                if window is not None:
                    pending.unlink()
                    sync_dir(STATE)
                    try:
                        shutil.rmtree(window)
                    except OSError:
                        ctx.event("private workspace retained", reason="WORKSPACE_CLEANUP_FAILED")
            journal("result", **result)
            if result["status"] not in ("RITORNO", "ERRORE"):
                return 0
            # An open return or an expired predecessor leaves the storage without a usable
            # certificate: do not wait for the daily timer.
            returned = result.get("served") or {}
            return RETRY_SOON if pending.exists() or returned and expired(returned["leafNotAfter"]) else 2
    except (Exception, KeyboardInterrupt) as exc:
        journal("result", schema=SCHEMA, status="ERRORE", phase=ctx.phase, reason=reason(exc),
                completedAt=utc_now().isoformat())
        return 2


if __name__ == "__main__":
    sys.exit(main())
