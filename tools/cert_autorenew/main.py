import argparse
import json
import os
import re
import signal
import stat
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import site_profile as site
from common import Held, file, need, private_dir, reason, sha, storage_reason, sync_dir
from probes import served
from rotation import metadata, preflight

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
            out.close()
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


def run_cycle(ctx, result, profile, pending, check):
    timing = {}
    if os.environ.get("CREDENTIALS_DIRECTORY"):
        timing = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"])/"timing").read_bytes())
        result["attempt"] = timing["attempt"]
    profile_hash = site.configure(profile)
    if timing:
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
        site.LEAF_THRESHOLD, site.LEAF_DAYS = timing["advance"], timing["days"]
    if check:
        need(not pending.exists(), "RENEWAL_PENDING")
        site.bind_containers()
        observation = served()
        preflight(ctx, observation)
        update_result(result, "OK", None, metadata(*observation))
        return
    import deposit
    timing.setdefault("retryMinutes", [15, 30, 60])
    timing.setdefault("force", False)
    timing.setdefault("renewCA", False)
    timing.setdefault("authority", dict(overlapDays=site.LEAF_DAYS+1))
    return deposit.cycle(ctx, result, profile_hash, pending, timing)


def terminate(_signum, _frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise KeyboardInterrupt


def trust_hashes():
    return {name: sha(site.TARGETS[name][0]) for name in ("ca.pem", "onboarding.p12", "udp.p12")}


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
            # A new timer slot can follow immediately after retirement. Keep the
            # verified CA state, never the previous attempt or its job outcome.
            retired = old.get("retirement")
            if (result["status"] == "OK" and old["lastRenewal"] == "RINNOVATO"
                    and old.get("caPhase") == "finished" and isinstance(retired, dict)
                    and WINDOW_NAME.fullmatch(retired["runId"]) and result["served"] == old["served"]
                    and retired["files"] == trust_hashes()):
                result.update(caPhase="finished", retirement=retired)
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
                window = run_cycle(ctx, result, args.config, pending, args.check)
            except (Exception, KeyboardInterrupt) as exc:
                update_result(result, "ERRORE", storage_reason(exc))
            result.setdefault("completedAt", utc_now().isoformat())
            if not args.check:
                remember_renewal(status_file, result)
                atomic_json(status_file, result, 0o644)
                if window is not None:
                    pending.unlink()
                    sync_dir(STATE)
            journal("result", **result)
        return 2 if result["status"] in ("RITORNO", "ERRORE") else 0
    except (Exception, KeyboardInterrupt) as exc:
        journal("result", schema=SCHEMA, status="ERRORE", phase=ctx.phase, reason=storage_reason(exc),
                completedAt=utc_now().isoformat())
        return 2


if __name__ == "__main__":
    sys.exit(main())
