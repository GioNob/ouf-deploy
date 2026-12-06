#!/usr/bin/env python3
"""Report expiry from explicitly selected, certificate-only PEM files."""

import argparse
import json
import re
import ssl
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


BEGIN = b"-----BEGIN CERTIFICATE-----"
END = b"-----END CERTIFICATE-----"
DAY = 86400


class InspectionError(Exception):
    pass


def certificates(path):
    if not path.is_file():
        raise InspectionError("CERTIFICATE_FILE_UNAVAILABLE")
    # Stop at an unexpected header without reading the following PEM body.
    block = []
    found = False
    with path.open("rb", buffering=0) as source:
        for raw in iter(lambda: source.readline(4096), b""):
            line = raw.strip()
            if not line:
                continue
            if not block and line == BEGIN:
                block.append(line)
            elif block and line == END:
                yield b"\n".join([*block, END, b""])
                found = True
                block.clear()
            elif block and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", line):
                block.append(line)
            else:
                raise InspectionError("INVALID_CERTIFICATE_PEM")
    if block or not found:
        raise InspectionError("INVALID_CERTIFICATE_PEM")


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def inspect_certificate(pem, now, threshold_days):
    try:
        result = subprocess.run(
            ["openssl", "x509", "-noout", "-dates", "-sha256", "-fingerprint"],
            input=pem, capture_output=True, check=True, timeout=10,
        )
    except OSError as error:
        raise InspectionError("OPENSSL_UNAVAILABLE") from error
    except subprocess.TimeoutExpired as error:
        raise InspectionError("OPENSSL_TIMEOUT") from error
    except subprocess.CalledProcessError as error:
        raise InspectionError("INVALID_CERTIFICATE") from error

    try:
        fields = dict(line.split("=", 1) for line in result.stdout.decode("ascii").splitlines())
        start = ssl.cert_time_to_seconds(fields["notBefore"])
        end = ssl.cert_time_to_seconds(fields["notAfter"])
        fingerprint = fields["sha256 Fingerprint"].replace(":", "").lower()
        if start >= end or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("Invalid validity interval or fingerprint")
    except (KeyError, ValueError) as error:
        raise InspectionError("INVALID_CERTIFICATE_METADATA") from error

    seconds_left = end - now
    status = "OK"
    if now < start:
        status = "NOT_YET_VALID"
    elif seconds_left <= 0:
        status = "EXPIRED"
    elif seconds_left <= threshold_days * DAY:
        status = "EXPIRING"
    return {
        "sha256": fingerprint,
        "notBefore": utc(start),
        "notAfter": utc(end),
        "secondsRemaining": seconds_left,
        "status": status,
    }


def inspect_file(identity, path, now, threshold_days):
    try:
        entries = [inspect_certificate(pem, now, threshold_days) for pem in certificates(path)]
    except InspectionError as error:
        return {"id": identity, "status": "ERROR", "error": str(error)}
    except OSError:
        return {"id": identity, "status": "ERROR", "error": "CERTIFICATE_READ_FAILED"}
    status = "ALERT" if any(entry["status"] != "OK" for entry in entries) else "OK"
    return {"id": identity, "status": status, "certificates": entries}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", metavar="ID=PEM", action="append", required=True)
    parser.add_argument("--threshold-days", type=int, default=30)
    args = parser.parse_args(argv)
    if args.threshold_days < 1:
        parser.error("--threshold-days must be positive")
    paths = {}
    for spec in args.cert:
        identity, _, filename = spec.partition("=")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", identity) or not filename or identity in paths:
            parser.error("--cert requires a unique ID and a certificate-only PEM path")
        paths[identity] = Path(filename)

    now = int(time.time())
    rows = [inspect_file(identity, path, now, args.threshold_days) for identity, path in paths.items()]
    statuses = {row["status"] for row in rows}
    status, exit_code = "OK", 0
    if "ERROR" in statuses:
        status, exit_code = "ERROR", 2
    elif "ALERT" in statuses:
        status, exit_code = "ALERT", 1
    print(json.dumps({
        "schemaVersion": 1,
        "observedAt": utc(now),
        "thresholdDays": args.threshold_days,
        "status": status,
        "inputs": rows,
    }))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
