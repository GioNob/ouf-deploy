"""Verify Authorization mTLS on the dedicated D-104 readiness endpoint."""

import argparse
import http.client
import os
from pathlib import Path
import socket
import ssl
import sys

from . import profile
from .authority_inventory import require
from .pki import private_path


PROBE_PATH = "/health/d104-readiness"
CLIENT_CERT_ALERTS = {"TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_HANDSHAKE_FAILURE",
                      "SSLV3_ALERT_BAD_CERTIFICATE", "TLSV1_ALERT_ACCESS_DENIED"}


def request(context, address, port, endpoint):
    with socket.create_connection((str(address), port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=endpoint.hostname) as tls:
            tls.sendall((f"GET {PROBE_PATH} HTTP/1.1\r\nHost: {endpoint.netloc}\r\n"
                         "Connection: close\r\n\r\n").encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                return response.status


def probe(document, links):
    require(isinstance(document, dict) and set(document) == {"url", "address", "ca", "cert", "key"},
            "READINESS_SPEC_INVALID")
    endpoint = profile.origin(document["url"], "readiness", PROBE_PATH)
    address = profile.private_address(document["address"])
    port = endpoint.port or 443
    require(all((address, port) != (link.destination, link.port) for link in links.values()),
            "READINESS_BATCH_ENDPOINT_OVERLAP")
    ca = str(private_path(document["ca"]))
    context = ssl.create_default_context(cafile=ca)
    anonymous = ssl.create_default_context(cafile=ca)
    context.minimum_version = anonymous.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(private_path(document["cert"]), private_path(document["key"]))
    require(request(context, address, port, endpoint) == 204, "READINESS_PROBE_DENIED")
    try:
        status = request(anonymous, address, port, endpoint)
    except ssl.SSLError as error:
        if getattr(error, "reason", None) not in CLIENT_CERT_ALERTS:
            raise
    else:
        require(status in {401, 403}, "READINESS_CLIENT_CERT_NOT_REQUIRED")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--probe", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        _, links = profile.resolve(profile.load(private_path(args.profile)), os.environ)
        probe(profile.load(private_path(args.probe)), links)
    except (OSError, ValueError, TypeError, RecursionError, http.client.HTTPException):
        print("HELD D104_READINESS_UNPROVEN", file=sys.stderr)
        return 2
    print("D104_READINESS_MTLS_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
