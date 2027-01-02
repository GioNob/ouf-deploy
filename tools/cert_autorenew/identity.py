"""ouf.tls-identity.v1. Call only after TLS or offline chain validation."""
import hashlib
import re
import ssl
import subprocess
import time

URI = re.compile(r"spiffe://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?/ouf/[a-z0-9][a-z0-9-]{0,62}")


def pin(uri):
    if not URI.fullmatch(uri):
        raise ValueError("URI di identità non valido")
    return hashlib.sha256(uri.encode("ascii")).hexdigest()


def verified_identity(path):
    names = ssl._ssl._test_decode_cert(str(path)).get("subjectAltName", ())
    uris = [value for kind, value in names if kind == "URI" and value.startswith("spiffe://")]
    if uris:
        uri, = uris
        return pin(uri)
    return fingerprint(path)


def fingerprint(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text("ascii"))).hexdigest()


def future(path, now):
    return ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(str(path))["notBefore"]) > now


def validate(row, leaf, key=None, expired=False):
    """Check independent authority, every name and EKU before comparing the identity."""
    ca = row["chain"]
    def openssl(*args):
        return subprocess.run(["openssl", *args], check=True, capture_output=True,
                              input=b"", timeout=10).stdout

    verify = ["verify", "-no-CApath", "-no-CAstore", "-CAfile", ca]
    if expired:
        # Identify a predecessor offline even after a clock correction.
        # Publication and rollback always require validity at the current time.
        end = ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(str(leaf))["notAfter"])
        if end <= time.time() or future(leaf, time.time()):
            verify.extend(["-attime", str(int(end)-1)])
    if "server" in row["usage"]:
        for host in row["names"]:
            openssl(*verify, "-purpose", "sslserver", "-verify_hostname", host, leaf)
    if "client" in row["usage"]:
        openssl(*verify, "-purpose", "sslclient", leaf)
    if key and openssl("x509", "-in", leaf, "-pubkey", "-noout") != openssl(
            "pkey", "-in", key, "-passin", "pass:", "-pubout"):
        raise ValueError("Chiave diversa dal certificato")
    if row["uri"]:
        names = ssl._ssl._test_decode_cert(str(leaf)).get("subjectAltName", ())
        if sorted(names) != sorted([("DNS", name) for name in row["names"]] + [("URI", row["uri"])]):
            raise ValueError("Nomi alternativi diversi da quelli attesi")
    if row["uri"] and verified_identity(leaf) != pin(row["uri"]):
        raise ValueError("Identità diversa da quella attesa")
    return fingerprint(leaf)
