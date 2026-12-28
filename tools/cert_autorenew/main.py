import argparse
import json
import os
import re
import shutil
import signal
import stat
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile, mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parent))

import site_profile as site
from change import change, restore
from common import Held, file, need, private_dir, reason, sync_dir
from probes import served
from rotation import backups, metadata, preflight, prepare

STATE = Path("/var/lib/ouf-seaweedfs-cert-renewal")
CONFIG = Path("/etc/ouf/seaweedfs-cert-renewal/site.json")
SCHEMA = "ouf.seaweedfs.cert-renewal.status.v1"
WINDOW_NAME = re.compile(r"rotation-[a-z0-9_]{8}")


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


def read_json(path):
    try:
        return json.loads(file(path).read_bytes())
    except FileNotFoundError:
        return None


def due(observation, now, leaf_threshold, ca_threshold):
    _, leaf_end, ca_end = observation
    ca_due = ca_end - now <= timedelta(days=ca_threshold)
    return ca_due or leaf_end - now <= timedelta(days=leaf_threshold), ca_due


def update_result(result, status, detail, observation=None):
    result.update(status=status, reason=detail, served=observation)


def run_cycle(ctx, result, profile, pending, last_result, check):
    profile_hash = site.configure(profile)
    timing = {}
    if os.environ.get("CREDENTIALS_DIRECTORY"):
        timing = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"])/"timing").read_bytes())
        need(7 <= timing["advance"] < timing["days"] <= 90 and timing["days"] < site.CA_THRESHOLD,
             "INVALID_RENEWAL_INTERVAL")
        result["attempt"] = timing["attempt"]
        site.LEAF_THRESHOLD, site.LEAF_DAYS = timing["advance"], timing["days"]
    transaction = read_json(pending)
    if transaction is not None:
        need(not check, "RETURN_PENDING")
        run_id = transaction["runId"]
        need(WINDOW_NAME.fullmatch(run_id) and transaction["profileSha256"] == profile_hash,
             "RETURN_PROFILE_OR_WINDOW_DRIFT")
        result["runId"] = run_id
        window = site.WORK / run_id
        private_dir(window)
        # A terminal receipt can survive a kill between publication and removal of the marker.
        if (last_result or {}).get("runId") == run_id and last_result.get("status") in (
                "RINNOVATO", "RITORNO"):
            result.update(last_result)
            return window
        site.bind_containers(transaction["containers"])
        state = transaction["files"]
        failure = restore(ctx, window, state, window / "backup")
        need(failure is None, failure)
        update_result(result, "RITORNO", "INTERRUPTED_ROTATION", state["previous"])
        return window

    containers = site.bind_containers()
    ctx.phase = "served certificate"
    observation = served()
    result["observedBefore"] = metadata(*observation)
    rotate, renew_ca = due(observation, utc_now(), site.LEAF_THRESHOLD, site.CA_THRESHOLD)
    renew_ca = renew_ca or timing.get("renewCA", False)
    rotate = rotate or renew_ca or timing.get("force", False)
    if check or rotate:
        state = preflight(ctx, observation)
    if check or not rotate:
        update_result(result, "OK", None, result["observedBefore"])
        return None

    window = Path(mkdtemp(prefix="rotation-", dir=site.WORK))
    result["runId"] = window.name
    prepare(ctx, window, state, renew_ca)
    site.bind_containers(containers)
    ctx.phase = "backup"
    backup = backups(window, state)
    atomic_json(pending, dict(runId=window.name, profileSha256=profile_hash,
                             containers=containers, files=state), 0o600)
    outcome, detail = change(ctx, window, state, backup)
    if outcome == "CHANGED":
        result["caRenewed"] = renew_ca
        update_result(result, "RINNOVATO", None, state["next"])
    elif outcome == "ROLLED_BACK":
        update_result(result, "RITORNO", detail, state["previous"])
    else:
        update_result(result, "ERRORE", detail)
        return None
    return window


def terminate(_signum, _frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def remember_renewal(path, result):
    # A routine check must not erase the previous rotation between timer ticks.
    if result["status"] in ("RINNOVATO", "RITORNO", "RETRY", "ERRORE", "REFUSED"):
        result["lastRenewal"] = result["status"]
        result["renewalAt"] = result["completedAt"]
        return
    try:
        old = read_json(path)
        if isinstance(old, dict) and old.get("lastRenewal") in ("RINNOVATO", "RITORNO", "RETRY", "ERRORE", "REFUSED"):
            result.update(lastRenewal=old["lastRenewal"],
                          renewalAt=datetime.fromisoformat(old["renewalAt"]).isoformat())
    except (Held, OSError, ValueError, KeyError, TypeError):
        # A missing history must never interrupt a rotation.
        pass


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
            except (Exception, KeyboardInterrupt) as exc:
                update_result(result, "ERRORE", reason(exc))
            result.setdefault("completedAt", utc_now().isoformat())
            if not args.check:
                remember_renewal(status_file, result)
                atomic_json(status_file, result, 0o644)
                if window is not None:
                    pending.unlink()
                    sync_dir(STATE)
                    try:
                        shutil.rmtree(window)
                    except OSError:
                        ctx.event("private workspace retained", reason="WORKSPACE_CLEANUP_FAILED")
            journal("result", **result)
        return 2 if result["status"] in ("RITORNO", "ERRORE") else 0
    except (Exception, KeyboardInterrupt) as exc:
        journal("result", schema=SCHEMA, status="ERRORE", phase=ctx.phase, reason=reason(exc),
                completedAt=utc_now().isoformat())
        return 2


if __name__ == "__main__":
    sys.exit(main())
