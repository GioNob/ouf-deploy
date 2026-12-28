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
import common
from change import change, restore, publish_store
from common import Held, file, need, private_dir, reason, sync_dir
from probes import served
from rotation import backups, metadata, preflight, prepare, frame, opaque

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


def release_stores(window):
    # The committed stores can now be updated independently by the site CA.
    for row in site.CLIENTS:
        (window/(row["label"]+".p12")).unlink(missing_ok=True)
    sync_dir(window)


def retire(ctx, marker, record, state, observation):
    from stores import build
    window = site.WORK / record["runId"]
    private_dir(window)
    ca = site.TARGETS["ca.pem"][0]
    need(ca.read_bytes() == file(window/"ca.pem").read_bytes(), "STORAGE_CA_DRIFT")
    leaf = observation[0]
    for row in site.CLIENTS:
        name = row["label"]+".p12"
        path, uid = site.TARGETS[name]
        # The old and new PKCS12 were verified by keytool before publication.
        # Read back the live listener and both real clients before each removal.
        need(served() == observation, "PEER_CHANGED")
        if row["label"] in record["done"]:
            need(frame(path, uid, 0o400) == record["done"][row["label"]], "STORE_DRIFT")
            continue
        if "prepared" not in record:
            # A site CA rollover may have legitimately rebuilt the same store.
            # Keep the actual dual store for return, including current site anchors.
            work = Path(mkdtemp(prefix="retire-", dir=window))
            expected = frame(path, uid, 0o400)
            os.link(path, work/"dual.p12", follow_symlinks=False)
            (work/"ca.pem").write_bytes(ca.read_bytes())
            build(work, row, None)
            candidate = work/name
            os.chown(candidate, uid, uid)
            candidate.chmod(0o400)
            with candidate.open("rb") as stream:
                os.fsync(stream.fileno())
            sync_dir(work)
            sync_dir(window)
            record["prepared"] = [work.name, frame(candidate, uid, 0o400), expected]
            atomic_json(marker, record, 0o600)
        directory, prepared, expected = record["prepared"]
        dual = window/directory/"dual.p12"
        need(re.fullmatch(r"retire-[a-z0-9_]{8}", directory)
             and frame(path, uid, 0o400) in (expected, prepared), "RETIRE_STORE_DRIFT")
        try:
            publish_store(ctx, row, window/directory/name, prepared, ca, leaf, opaque(state), window)
        except Exception:
            publish_store(ctx, row, dual, expected, ca, leaf, opaque(state), window)
            raise
        record["done"][row["label"]] = prepared
        del record["prepared"]
        atomic_json(marker, record, 0o600)
    preflight(ctx, served())
    # No return after both clients have proved the single anchor.
    record["cleanup"] = True
    atomic_json(marker, record, 0o600)
    finish_retirement(marker, window)


def finish_retirement(marker, window):
    # Both the previous issuer and a link to the current issuer may still
    # exist. Keep the durable reference even across an interrupted rmtree.
    if window.exists():
        private_dir(window)
        shutil.rmtree(window)
    sync_dir(site.WORK)
    marker.unlink()
    sync_dir(marker.parent)


def run_cycle(ctx, result, profile, pending, last_result, check):
    profile_hash = site.configure(profile)
    timing = {}
    if os.environ.get("CREDENTIALS_DIRECTORY"):
        timing = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"])/"timing").read_bytes())
        if "authority" in timing:
            cfg = timing["authority"]
            site.CA_THRESHOLD, site.CA_DAYS = cfg["advance"], cfg["days"]
            need(timing["days"] < cfg["overlapDays"] < site.CA_THRESHOLD < site.CA_DAYS <= 3650,
                 "INVALID_CA_INTERVAL")
            for row in site.CLIENTS:
                if "siteCa" in row:
                    row["siteCaSha256"] = timing["sitePin"]
        need(7 <= timing["advance"] < timing["days"] <= 90 and timing["days"] < site.CA_THRESHOLD,
             "INVALID_RENEWAL_INTERVAL")
        result["attempt"] = timing["attempt"]
        site.LEAF_THRESHOLD, site.LEAF_DAYS = timing["advance"], timing["days"]
    marker = pending.with_name("overlap.json")
    overlap = read_json(marker) if marker.exists() else None
    transaction = read_json(pending)
    if transaction is not None:
        need(not check, "RETURN_PENDING")
        run_id = transaction["runId"]
        need(WINDOW_NAME.fullmatch(run_id) and transaction["profileSha256"] == profile_hash,
             "RETURN_PROFILE_OR_WINDOW_DRIFT")
        result["runId"] = run_id
        window = site.WORK / run_id
        if "cleanup" in transaction:
            result.update(transaction["cleanup"])
            result["completedAt"] = utc_now().isoformat()
            return window
        private_dir(window)
        if transaction.get("preparing"):
            # No live mutation was authorized. Discard even a partially linked backup.
            update_result(result, "RITORNO", "INTERRUPTED_PREPARATION")
            return window
        if overlap and overlap["runId"] == run_id:
            # Commit was durable before the terminal status was written.
            site.bind_containers(transaction["containers"])
            current = served()
            need(current[0] == transaction["files"]["next"]["leafSha256"], "PEER_CHANGED")
            preflight(ctx, current)
            release_stores(window)
            result.update(caRenewed=True, caPhase="overlap")
            update_result(result, "RINNOVATO", None, metadata(*current))
            return window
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
    if overlap:
        need(WINDOW_NAME.fullmatch(overlap["runId"]) and overlap["profileSha256"] == profile_hash
             and containers == overlap["containers"], "CA_OVERLAP_DRIFT")
        if overlap.get("cleanup") and not check:
            preflight(ctx, observation)
            finish_retirement(marker, site.WORK/overlap["runId"])
            result.update(caRetired=True, caPhase="finished")
            update_result(result, "OK", None, result["observedBefore"])
            return None
        renew_ca = False
        repeat = timing.get("renewCA", False)
        rotate = ((timing.get("force", False) and not repeat)
                  or observation[1] <= utc_now()+timedelta(days=site.LEAF_THRESHOLD))
        result["caPhase"] = "overlap"
        if repeat and not rotate and common.overlap_time(utc_now().timestamp()) < overlap["until"]:
            preflight(ctx, observation)
        if not check and common.overlap_time(utc_now().timestamp()) >= overlap["until"] and not rotate:
            retire(ctx, marker, overlap, preflight(ctx, observation), observation)
            result.update(caRetired=True, caPhase="finished")
    if check or rotate:
        state = preflight(ctx, observation)
    if check or not rotate:
        update_result(result, "OK", None, result["observedBefore"])
        return None

    if renew_ca:
        need(utc_now()+timedelta(days=site.CA_DAYS-site.CA_THRESHOLD)
             > observation[1]+timedelta(seconds=1), "CA_OVERLAP_TOO_LONG")
    window = Path(mkdtemp(prefix="rotation-", dir=site.WORK))
    result["runId"] = window.name
    if renew_ca:
        atomic_json(pending, dict(runId=window.name, profileSha256=profile_hash, preparing=True), 0o600)
    prepare(ctx, window, state, renew_ca)
    if renew_ca:
        state["authority"] = True
    site.bind_containers(containers)
    ctx.phase = "backup"
    backup = backups(window, state)
    atomic_json(pending, dict(runId=window.name, profileSha256=profile_hash,
                             containers=containers, files=state), 0o600)
    outcome, detail = change(ctx, window, state, backup)
    if outcome == "CHANGED":
        if renew_ca:
            result["caPhase"] = "overlap"
            duration = timing.get("authority", {}).get("overlapDays", site.LEAF_DAYS+1)
            until = max((utc_now()+timedelta(days=duration)).timestamp(), observation[1].timestamp()+1)
            atomic_json(marker, dict(runId=window.name, until=until, containers=containers,
                        profileSha256=profile_hash, done={}), 0o600)
            release_stores(window)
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
                if window is not None:
                    if (read_json(pending.with_name("overlap.json")) or {}).get("runId") != window.name:
                        transaction = read_json(pending)
                        atomic_json(pending, dict(transaction, cleanup=result), 0o600)
                        if window.exists():
                            private_dir(window)
                            shutil.rmtree(window)
                        sync_dir(site.WORK)
                atomic_json(status_file, result, 0o644)
                if window is not None:
                    pending.unlink()
                    sync_dir(STATE)
            journal("result", **result)
        return 2 if result["status"] in ("RITORNO", "ERRORE") else 0
    except (Exception, KeyboardInterrupt) as exc:
        journal("result", schema=SCHEMA, status="ERRORE", phase=ctx.phase, reason=reason(exc),
                completedAt=utc_now().isoformat())
        return 2


if __name__ == "__main__":
    sys.exit(main())
