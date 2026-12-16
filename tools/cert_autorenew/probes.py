import configparser
import json
import os
import re
import stat
import sys
from pathlib import Path
from time import monotonic, sleep

from certs import NO_DEFAULT_CA, PEM, dates, fingerprint
from common import binary, file, inode, need, reason, run
from java_tls import java_peer, java_pids
import site_profile as site
from site_profile import inspect, mounted, route, server_ip

STARTUP_SECONDS = 120
RETRY_SECONDS = 3
STARTUP_ERRORS = {
    "TLS_CONNECTION_REFUSED", "TLS_HANDSHAKE_TIMEOUT", "JSSE_HANDSHAKE_TIMEOUT",
    "JAVA_PROCESS_NOT_STARTED", "S3_GET_TIMEOUT",
    "CONTAINER_NOT_RUNNING_seaweedfs", "CONTAINER_NOT_RUNNING_onboarding",
    "CONTAINER_NOT_RUNNING_udp",
}

# One row per client state. A leaf renewal keeps the CA: a client needs no restart and accepts the
# new leaf on its next connection, so only clients in service are probed and no other is touched.
# A CA renewal replaces the truststores and restarts the clients: it needs all of them in service,
# with no release open.
#               leaf renewal          CA renewal        outside a renewal
# IN_SERVICE    probed, no restart    restarted         OK
# SUSPENDED     untouched             postponed         ATTESA
# STOPPED       untouched             postponed         ERRORE
# UNKNOWN       untouched             postponed         ERRORE
IN_SERVICE, SUSPENDED, STOPPED, UNKNOWN = "IN_SERVICE", "SUSPENDED", "STOPPED", "UNKNOWN"


def client_state(row):
    label, opened = row["label"], site.open_release(row)
    try:
        pid, _, _ = inspect(row, running=False)
        if pid > 0 and java_pids(row):
            return IN_SERVICE, None
    except Exception as exc:
        if not opened:
            return UNKNOWN, reason(exc)
    return (SUSPENDED, "RELEASE_IN_PROGRESS_" + label) if opened else (STOPPED, "CONTAINER_NOT_RUNNING_" + label)


def credentials(row, pid, env, opaque):
    values = []
    for var, name in row["credentialFiles"]:
        target = row["destination"] + "/" + name
        need(env.get(var) == target, "CREDENTIAL_PATH_DRIFT")
        source = file(Path(row["source"]) / name)
        mounted(pid, target, source)
        fd = os.open(source, os.O_PATH | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == row["uid"]
                 and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= 8192
                 and inode(info) not in opaque, "CREDENTIAL_FILE_METADATA")
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                values.append(stream.read(8193).decode("utf-8"))
        finally:
            os.close(fd)
    if row["credentialFormat"] == "split":
        access, secret = (value.strip() for value in values)
    else:
        ini = configparser.ConfigParser(interpolation=None)
        ini.read_string(values[0])
        profile = ini[env.get("AWS_PROFILE", "default")]
        need(not profile.get("aws_session_token"), "S3_SESSION_TOKEN_UNSUPPORTED")
        access, secret = profile["aws_access_key_id"], profile["aws_secret_access_key"]
    need(re.fullmatch(r"[A-Za-z0-9._-]+", access) and secret
         and all(33 <= ord(ch) <= 126 for ch in secret), "CREDENTIAL_FORMAT")
    return access, secret


def from_client(pid, program):
    return binary("/usr/bin/nsenter"), "--target", str(pid), "--net", "--", binary(program)


def get(ctx, row, ca, leaf, opaque, deadline=None):
    status, body_sha, error = "000", None, None
    try:
        pid, ip, env = route(row, deadline=deadline)
        command = from_client(pid, Path(sys.executable).resolve())
        result = run("S3_GET", *command, "-I", "-B", file(site.HERE / "s3get.py"),
                     ip, str(site.PORT), site.HOST, ca, leaf, site.REGION,
                     row["bucket"], row["knownKey"], timeout=25, deadline=deadline,
                     data=json.dumps(credentials(row, pid, env, opaque)).encode("ascii"))
        response = json.loads(result.stdout)
        status, body_sha = response["http"], response["bodySha256"]
        need(not status.startswith(("4", "5")), "S3_GET_FAILED")
        need(response["reason"] is None, response["reason"])
        need(status == "200", "S3_GET_FAILED")
        need(body_sha == row["knownSha256"], "S3_OBJECT_SHA_MISMATCH")
    except Exception as exc:
        error = reason(exc)
    ctx.event("GET response", client=row["label"], http=status,
              outcome="PASS" if error is None else "FAIL", reason=error)
    return error


def peer_certificate(pid, ip, ca, deadline=None, expired=False):
    result = run("TLS_HANDSHAKE", *from_client(pid, "/usr/bin/openssl"), "s_client",
                 "-connect", f"{ip}:{site.PORT}", "-servername", site.HOST,
                 "-verify_hostname", site.HOST,
                 "-verify_return_error", "-showcerts", "-CAfile", ca, *NO_DEFAULT_CA,
                 *(("-no_check_time",) if expired else ()),
                 timeout=12, check=False, deadline=deadline)
    if result.returncode:
        need(b"Connection refused" not in result.stderr, "TLS_CONNECTION_REFUSED")
        need(result.returncode != 124, "TLS_HANDSHAKE_TIMEOUT")
        need(False, f"TLS_HANDSHAKE_EXIT_{result.returncode}")
    return result.stdout


def openssl_peer(pid, ip, ca, deadline, expired=False):
    return fingerprint(peer_certificate(pid, ip, ca, deadline, expired))


def on_disk():
    ca, leaf = (file(site.TARGETS[name][0]).read_bytes() for name in ("ca.pem", "server.pem"))
    return fingerprint(leaf), dates(leaf)[1], dates(ca)[1]


def served(expired=False):
    ca, disk = (file(site.TARGETS[name][0]) for name in ("ca.pem", "server.pem"))
    issuer = ca.read_bytes()
    need(len(PEM.findall(issuer)) == 1, "CA_CERTIFICATE_COUNT")
    pid, network, _ = inspect(site.SERVER)
    presented = peer_certificate(pid, server_ip(network), ca, expired=expired)
    need(ca.read_bytes() == issuer, "CA_CERTIFICATE_DRIFT")
    leaf = fingerprint(presented)
    need(leaf == fingerprint(disk.read_bytes()), "SERVED_LEAF_DISK_DRIFT")
    return leaf, dates(presented)[1], dates(issuer)[1]


def listener(ctx, ca, expected, expired, deadline=None):
    error = None
    try:
        pid, network, _ = inspect(site.SERVER, deadline=deadline)
        actual = openssl_peer(pid, server_ip(network), ca, deadline, expired)
        need(actual == expected, "TLS_LEAF_FINGERPRINT")
    except Exception as exc:
        error = reason(exc)
    ctx.event("listener TLS", container=site.SERVER["label"], reason=error)
    return error


def tls(ctx, row, ca, expected, use_jvm, deadline=None):
    error = None
    try:
        pid, ip, env = route(row, deadline=deadline)
        if use_jvm:
            actual = java_peer(row, env, ip, site.TARGETS[row["label"] + ".p12"][0],
                               deadline=deadline)
        else:
            actual = openssl_peer(pid, ip, ca, deadline)
        need(actual == expected, "TLS_LEAF_FINGERPRINT")
    except Exception as exc:
        error = reason(exc)
    ctx.event("TLS", client=row["label"], engine="JSSE" if use_jvm else "OpenSSL", reason=error)
    return error


def await_startup(ctx, target, pending):
    deadline = monotonic() + STARTUP_SECONDS
    while pending:
        next_attempt = monotonic() + RETRY_SECONDS
        retry = []
        for probe, args in pending:
            if monotonic() >= deadline:
                break
            error = probe(ctx, *args, deadline=deadline)
            if error is None:
                continue
            if error not in STARTUP_ERRORS and error != "STARTUP_PROBE_DEADLINE":
                return False
            retry.append((probe, args))
        remaining = deadline - monotonic()
        if remaining <= 0:
            ctx.event("startup probes exhausted", target=target, reason="STARTUP_PROBE_DEADLINE")
            return False
        if not retry:
            return True
        ctx.event("startup probes retry", target=target, pending=len(retry))
        delay = min(next_attempt, deadline) - monotonic()
        if delay > 0:
            sleep(delay)
        pending = retry


def wait_listener(ctx, ca, leaf, expired=False):
    return await_startup(ctx, site.SERVER["label"], [(listener, (ca, leaf, expired))])


def accept(ctx, rows, ca, leaf, opaque, use_jvm=False, after_restart=False):
    order = ((tls, use_jvm), (get, opaque)) if use_jvm else ((get, opaque), (tls, use_jvm))
    if not after_restart:
        errors = [probe(ctx, row, ca, leaf, arg) for row in rows for probe, arg in order]
        return all(error is None for error in errors)
    for row in rows:
        checks = [(probe, (row, ca, leaf, arg)) for probe, arg in order]
        if not await_startup(ctx, row["label"], checks):
            return False
    return True
