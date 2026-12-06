#!/usr/bin/env python3
"""Prepare a private TLS candidate for the selected SeaweedFS stage bind."""

import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path


HOST = "ouf-seaweedfs-stage"
THRESHOLD_DAYS = 10
LEAF_DAYS = 30
CA_DAYS = 365
DAY = 86400
OPENSSL = "/usr/bin/openssl"
DOCKER = "/usr/bin/docker"
INSPECT = '{{.Id}} {{.Image}} {{range .Mounts}}{{if eq .Destination "/config"}}{{.Type}} {{.Source}} {{.RW}}{{end}}{{end}}'


class Held(Exception):
    pass


def command(args, failure):
    try:
        return subprocess.run(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise Held(failure) from error


def openssl(*args):
    return command([OPENSSL, *map(str, args)], "OPENSSL_OPERATION_FAILED")


def binding(tls_dir):
    raw = command([DOCKER, "inspect", "--type", "container", "--format", INSPECT, HOST],
                  "STAGE_BIND_UNAVAILABLE")
    parts = raw.decode("utf-8").split()
    if (len(parts) != 5 or parts[2:] != ["bind", str(tls_dir.parent), "false"]
            or not re.fullmatch(r"[a-f0-9]{64}", parts[0])
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", parts[1])):
        raise Held("STAGE_BIND_CHANGED")
    return {"containerId": parts[0], "imageId": parts[1]}


def cert_pair(inspect_file, directory, now):
    result = {}
    for role, name in (("ca", "ca.pem"), ("server", "server.pem")):
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 32768:
            raise Held("PUBLIC_CERTIFICATE_FILE_UNAVAILABLE")
        row = inspect_file(role, path, now, THRESHOLD_DAYS)
        if len(row.get("certificates", [])) != 1:
            raise Held("CERTIFICATE_INSPECTION_FAILED")
        result[role] = row["certificates"][0]
    return result


def verify_chain(directory, *options):
    openssl("verify", *options, "-purpose", "sslserver", "-verify_hostname", HOST,
            "-trusted", directory / "ca.pem", directory / "server.pem")


def choose_issuer(state, current, now, inspect_file):
    if current["ca"]["secondsRemaining"] <= (LEAF_DAYS + 1) * DAY:
        return None
    if current["ca"]["status"] == "NOT_YET_VALID":
        raise Held("CURRENT_CA_NOT_YET_VALID")
    for path in sorted(state.iterdir()):
        if re.fullmatch(r"[a-f0-9]{64}", path.name) and not path.is_symlink():
            if (path / "ca.key").is_file() and not (path / "ca.key").is_symlink():
                certs = cert_pair(inspect_file, path, now)
                if certs["ca"]["sha256"] == current["ca"]["sha256"]:
                    return path
    raise Held("CURRENT_CA_SIGNER_NOT_IN_CUSTODY")


def issue(directory, issuer):
    if issuer is None:
        openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-days", CA_DAYS, "-subj", "/CN=OUF SeaweedFS stage CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", directory / "ca.key", "-out", directory / "ca.pem")
        issuer = directory
    else:
        shutil.copyfile(issuer / "ca.pem", directory / "ca.pem")
    extensions = directory / "server.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{HOST}\n",
        encoding="ascii",
    )
    csr = directory / "server.csr"
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-subj", f"/CN={HOST}", "-keyout", directory / "server.key", "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", directory / "ca.pem",
            "-CAkey", issuer / "ca.key", "-set_serial", "0x" + os.urandom(16).hex(),
            "-days", LEAF_DAYS, "-sha256", "-extfile", extensions,
            "-out", directory / "server.pem")
    verify_chain(directory)


def sync_path(path, flags=os.O_RDONLY):
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def stable_identity(certs):
    return {role: {key: data[key] for key in ("sha256", "notBefore", "notAfter")}
            for role, data in certs.items()}


@contextmanager
def locked_state(state):
    import fcntl

    stat = state.stat()
    if state.is_symlink() or stat.st_uid != os.geteuid() or stat.st_mode & 0o077:
        raise Held("PRIVATE_STATE_DIRECTORY_REQUIRED")
    with (state / "stage.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def stage(tls_dir, state, reader):
    inspect_file = reader["inspect_file"]
    with locked_state(state):
        now = int(time.time())
        runtime = binding(tls_dir)
        current = cert_pair(inspect_file, tls_dir, now)
        verify_chain(tls_dir, "-no_check_time")
        observation = {
            "schema": "ouf.seaweedfs-stage-tls.v1", "observedAt": reader["utc"](now),
            "thresholdDays": THRESHOLD_DAYS, "current": current, "runtime": runtime,
        }
        statuses = {cert["status"] for cert in current.values()}
        if "NOT_YET_VALID" in statuses:
            raise Held("CURRENT_CERTIFICATE_NOT_YET_VALID")
        if statuses == {"OK"}:
            return {**observation, "status": "OK"}, 0

        predecessor = stable_identity(current)
        digest = hashlib.sha256(json.dumps(predecessor, sort_keys=True).encode()).hexdigest()
        selected = state / digest
        pending = state / (".pending-" + digest)
        if selected.is_symlink() or pending.is_symlink():
            raise Held("PRIVATE_STAGE_PATH_CHANGED")
        if pending.exists():
            raise Held("PRIVATE_STAGING_INTERRUPTED")
        if not selected.exists():
            issuer = choose_issuer(state, current, now, inspect_file)
            pending.mkdir(mode=0o700)
            issue(pending, issuer)
            candidate = cert_pair(inspect_file, pending, int(time.time()))
            if any(cert["status"] != "OK" for cert in candidate.values()):
                raise Held("CANDIDATE_VALIDITY_INSUFFICIENT")
            if binding(tls_dir) != runtime or stable_identity(cert_pair(inspect_file, tls_dir, now)) != predecessor:
                raise Held("PREDECESSOR_CHANGED_DURING_STAGING")
            plan = {
                "schema": "ouf.seaweedfs-stage-tls-candidate.v1",
                "hostname": HOST, "runtime": runtime, "predecessor": predecessor,
                "candidate": stable_identity(candidate),
                "caRotation": issuer is None,
            }
            (pending / "candidate.json").write_text(json.dumps(plan, sort_keys=True) + "\n", encoding="ascii")
            for path in pending.iterdir():
                sync_path(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
            sync_path(pending)
            pending.rename(selected)
            sync_path(state)

        plan_bytes = (selected / "candidate.json").read_bytes()
        plan = json.loads(plan_bytes)
        candidate = cert_pair(inspect_file, selected, int(time.time()))
        verify_chain(selected)
        if (plan["runtime"] != runtime or plan["predecessor"] != predecessor
                or plan["candidate"] != stable_identity(candidate)
                or any(cert["status"] != "OK" for cert in candidate.values())):
            raise Held("STAGED_CANDIDATE_RECONCILIATION_REQUIRED")
        return {**observation, "status": "PENDING_APPROVAL", "candidateId": digest,
                "candidateSha256": hashlib.sha256(plan_bytes).hexdigest(),
                "caRotation": plan["caRotation"], "candidate": plan["candidate"]}, 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tls-dir", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    reader = runpy.run_path(str(Path(__file__).with_name("read-certificate-expiry.py")))
    try:
        report, result = stage(args.tls_dir, args.state_dir, reader)
    except Held as error:
        report, result = {"status": "HELD", "reason": str(error)}, 2
    except (OSError, ValueError, KeyError, TypeError):
        report, result = {"status": "HELD", "reason": "PRIVATE_STAGE_IO_OR_STATE_INVALID"}, 2
    print(json.dumps(report, sort_keys=True))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
