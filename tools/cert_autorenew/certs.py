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


def verify(ca, leaf):
    ssl("CERT_CHAIN_VALIDITY", "verify", *NO_DEFAULT_CA, "-check_ss_sig",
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
    check_key(ca, issuer)
    ssl("KEY_GENERATION", "genpkey", "-algorithm", "RSA", "-pkeyopt",
        "rsa_keygen_bits:2048", "-out", key)
    ssl("CSR_CREATION", "req", "-new", "-key", key, "-passin", "pass:", "-sha256", "-out", csr,
        "-config", config, "-subj", f"/CN={site.HOST}")
    ssl("LEAF_SIGNING", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", issuer,
        "-passin", "pass:", "-days", str(site.LEAF_DAYS), "-sha256", "-extfile", ext, "-out", leaf)
    check_key(leaf, key)
    verify(ca, leaf)
    lifetime(leaf, site.LEAF_DAYS)
    need(dates(leaf.read_bytes())[1] <= dates(ca.read_bytes())[1], "LEAF_OUTLIVES_CA")
    fields = ssl("LEAF_EXTENSIONS", "x509", "-in", leaf, "-noout", "-ext",
                 "subjectAltName,extendedKeyUsage").stdout.decode("ascii")
    lines = [line.strip() for line in fields.splitlines()]
    expected = {"X509v3 Subject Alternative Name:": f"DNS:{site.HOST}",
                "X509v3 Extended Key Usage:": "TLS Web Server Authentication"}
    need(len(lines) == 4 and dict(zip(lines[::2], lines[1::2])) == expected, "LEAF_SAN_OR_EKU")


def single_certificate(path):
    data = path.read_bytes()
    need(PEM.fullmatch(data.strip()) and len(PEM.findall(data)) == 1, "TLS_SINGLE_CERTIFICATE")
    return fingerprint(data)


def initial_certificate(ca, expected_ca, leaf=None, names=(), key=None):
    """First install. No host globals, system anchors, CN fallback or CA generation."""
    from ipaddress import ip_address

    need(single_certificate(ca) == expected_ca, "TLS_CA_DRIFT")
    if leaf is None:
        ssl("CA_VALIDITY", "verify", *NO_DEFAULT_CA, "-check_ss_sig", "-x509_strict",
            "-CAfile", ca, ca)
        fields = ssl("CA_EXTENSIONS", "x509", "-in", ca, "-noout", "-ext",
                     "basicConstraints,keyUsage").stdout.decode("ascii")
        lines = [line.strip() for line in fields.splitlines()]
        ext = dict(zip(lines[::2], lines[1::2]))
        need(len(lines) == 4 and ext.get("X509v3 Basic Constraints: critical", "").split(",")[0] == "CA:TRUE"
             and "Certificate Sign" in ext.get("X509v3 Key Usage: critical", "").split(", "), "TLS_CA_USAGE")
        return expected_ca
    result = single_certificate(leaf)
    expected = []
    for name in names:
        try:
            ip = ip_address(name)
        except ValueError:
            expected.append("DNS:" + name)
            option = "-verify_hostname"
        else:
            expected.append("IP Address:" + str(ip))
            option = "-verify_ip"
        ssl("CERT_CHAIN_VALIDITY", "verify", *NO_DEFAULT_CA, "-check_ss_sig", "-x509_strict",
            "-purpose", "sslserver", option, name, "-CAfile", ca, leaf)
    need(expected and dates(leaf.read_bytes())[1] <= dates(ca.read_bytes())[1], "TLS_LIFETIME")
    fields = ssl("LEAF_EXTENSIONS", "x509", "-in", leaf, "-noout", "-ext",
                 "subjectAltName,extendedKeyUsage,basicConstraints,keyUsage").stdout.decode("ascii")
    lines = [line.strip() for line in fields.splitlines()]
    ext = dict(zip(lines[::2], lines[1::2]))
    actual = ext.get("X509v3 Subject Alternative Name:", "").split(", ")
    actual = ["IP Address:" + str(ip_address(s[11:])) if s.startswith("IP Address:") else s for s in actual]
    need(len(lines) == 8 and ext.get("X509v3 Basic Constraints: critical") == "CA:FALSE"
         and ext.get("X509v3 Key Usage: critical") in ("Digital Signature",
                                                       "Digital Signature, Key Encipherment")
         and ext.get("X509v3 Extended Key Usage:") == "TLS Web Server Authentication"
         and sorted(actual) == sorted(expected),
         "LEAF_SAN_OR_EKU")
    if key is not None:
        need(re.fullmatch(rb"-----BEGIN PRIVATE KEY-----\s+[a-zA-Z0-9+/=\s]+-----END PRIVATE KEY-----\s*",
                          key.read_bytes()), "TLS_SINGLE_PRIVATE_KEY")
        ssl("PRIVATE_KEY_CHECK", "pkey", "-in", key, "-passin", "pass:", "-check", "-noout")
        check_key(leaf, key)
    return result
