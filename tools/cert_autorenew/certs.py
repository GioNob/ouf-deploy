import base64
import hashlib
import re
from datetime import datetime, timedelta, timezone

from common import need, ssl
import site_profile as site

PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+(.*?)-----END CERTIFICATE-----", re.S)
NO_DEFAULT_CA = ("-no-CApath", "-no-CAstore")


def fingerprint(data):
    match = PEM.search(data)
    need(match, "TLS_CERTIFICATE_MISSING")
    return hashlib.sha256(base64.b64decode(b"".join(match[1].split()), validate=True)).hexdigest()


def verify(ca, leaf, expired=False):
    ssl("CERT_CHAIN_VALIDITY", "verify", *NO_DEFAULT_CA, *(("-no_check_time",) if expired else ()), "-check_ss_sig",
        "-purpose", "sslserver", "-verify_hostname", site.HOST, "-CAfile", ca, leaf)


def dates(pem):
    raw = ssl("CERT_DATES", "x509", "-noout", "-startdate", "-enddate", data=pem).stdout
    return tuple(datetime.strptime(line.split("=", 1)[1], "%b %d %H:%M:%S %Y GMT")
                 .replace(tzinfo=timezone.utc) for line in raw.decode("ascii").splitlines())


def lifetime(path, days):
    before, after = dates(path.read_bytes())
    need(after - before == timedelta(days=days), "CERT_LIFETIME")


def check_key(public, private):
    cert_key = ssl("CERT_PUBLIC_KEY", "x509", "-in", public, "-pubkey", "-noout").stdout
    key = ssl("PRIVATE_PUBLIC_KEY", "pkey", "-in", private, "-passin", "pass:",
              "-pubout").stdout
    need(cert_key and cert_key == key, "CERT_PRIVATE_KEY_MISMATCH")


def prepare_pair(window, renew_ca):
    issuer = site.TARGETS["issuer.key"][0]
    ca = window / "ca.pem"
    key = window / "server.key"
    days = site.LEAF_DAYS
    leaf = window / "server.pem"
    csr = window / "server.csr"
    ext = window / "leaf.ext"
    config = window / "openssl.cnf"
    config.touch(exist_ok=False)
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   f"extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n"
                   f"subjectAltName=DNS:{site.HOST}\n", encoding="ascii")
    if renew_ca:
        issuer = window / "issuer.key"
        ssl("KEY_GENERATION", "genpkey", "-algorithm", "RSA", "-pkeyopt",
            "rsa_keygen_bits:2048", "-out", issuer)
        ssl("CA_CREATION", "req", "-new", "-x509", "-key", issuer, "-passin", "pass:",
            "-sha256", "-out", ca, "-days", str(site.CA_DAYS), "-subj", f"/CN={site.CA_NAME}",
            "-config", config, "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
        lifetime(ca, site.CA_DAYS)
    else:
        ca.write_bytes(site.TARGETS["ca.pem"][0].read_bytes())
        # The CA can be close to its end when a client was not available for its replacement.
        days = min(days, (dates(ca.read_bytes())[1] - datetime.now(timezone.utc)).days)
        need(days > 0, "CA_EXPIRED")
    check_key(ca, issuer)
    ssl("KEY_GENERATION", "genpkey", "-algorithm", "RSA", "-pkeyopt",
        "rsa_keygen_bits:2048", "-out", key)
    ssl("CSR_CREATION", "req", "-new", "-key", key, "-passin", "pass:", "-sha256", "-out", csr,
        "-config", config, "-subj", f"/CN={site.HOST}")
    ssl("LEAF_SIGNING", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", issuer,
        "-passin", "pass:", "-days", str(days), "-sha256", "-extfile", ext, "-out", leaf)
    check_key(leaf, key)
    verify(ca, leaf)
    lifetime(leaf, days)
    need(dates(leaf.read_bytes())[1] <= dates(ca.read_bytes())[1], "LEAF_OUTLIVES_CA")
    fields = ssl("LEAF_EXTENSIONS", "x509", "-in", leaf, "-noout", "-ext",
                 "subjectAltName,extendedKeyUsage").stdout.decode("ascii")
    lines = [line.strip() for line in fields.splitlines()]
    expected = {"X509v3 Subject Alternative Name:": f"DNS:{site.HOST}",
                "X509v3 Extended Key Usage:": "TLS Web Server Authentication"}
    need(len(lines) == 4 and dict(zip(lines[::2], lines[1::2])) == expected, "LEAF_SAN_OR_EKU")
