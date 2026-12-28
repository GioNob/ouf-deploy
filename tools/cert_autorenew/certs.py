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


def verify(ca, leaf, *, host=None):
    ssl("CERT_CHAIN_VALIDITY", "verify", *NO_DEFAULT_CA, "-check_ss_sig",
        "-purpose", "sslserver", "-verify_hostname", host or site.HOST, "-CAfile", ca, leaf)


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


def create_authority(window, name, days):
    issuer, ca, config = (window / n for n in ("issuer.key", "ca.pem", "openssl.cnf"))
    config.touch(exist_ok=True)
    ssl("KEY_GENERATION", "genpkey", "-algorithm", "RSA", "-pkeyopt",
        "rsa_keygen_bits:3072", "-out", issuer)
    ssl("CA_CREATION", "req", "-new", "-x509", "-key", issuer, "-passin", "pass:",
        "-sha256", "-out", ca, "-days", str(days), "-subj", f"/CN={name}",
        "-config", config, "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    lifetime(ca, days)
    check_key(ca, issuer)
    return issuer


def prepare_pair(window, renew_ca, *, profile=site, client=False, server=True, aliases=()):
    issuer = profile.TARGETS["issuer.key"][0]
    ca = window / "ca.pem"
    key = window / "server.key"
    leaf = window / "server.pem"
    csr = window / "server.csr"
    ext = window / "leaf.ext"
    config = window / "openssl.cnf"
    config.touch(exist_ok=False)
    ec = getattr(profile, "P256", False)
    usage = "digitalSignature" if ec else "digitalSignature,keyEncipherment"
    hosts = (profile.HOST, *aliases)
    san, purposes = extensions(hosts, client, server)
    uri = getattr(profile, "URI", None)
    if uri:
        san += ",URI:" + uri
    eku = ",".join(p + "Auth" for p in purposes)
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   f"keyUsage=critical,{usage}\n"
                   f"extendedKeyUsage={eku}\nauthorityKeyIdentifier=keyid\n"
                   f"subjectAltName={san}\n", encoding="ascii")
    if renew_ca:
        issuer = create_authority(window, profile.CA_NAME, profile.CA_DAYS)
    else:
        ca.write_bytes(profile.TARGETS["ca.pem"][0].read_bytes())
    check_key(ca, issuer)
    algorithm, option = ("EC", "ec_paramgen_curve:P-256") if ec else ("RSA", "rsa_keygen_bits:2048")
    ssl("KEY_GENERATION", "genpkey", "-algorithm", algorithm, "-pkeyopt", option, "-out", key)
    ssl("CSR_CREATION", "req", "-new", "-key", key, "-passin", "pass:", "-sha256", "-out", csr,
        "-config", config, "-subj", f"/CN={profile.HOST}")
    ssl("LEAF_SIGNING", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", issuer,
        "-passin", "pass:", "-days", str(profile.LEAF_DAYS), "-sha256", "-extfile", ext, "-out", leaf)
    verify_pair(window, profile.LEAF_DAYS, hosts, client, server, uri)


def extensions(hosts, client, server):
    purposes = (["server"] if server else []) + (["client"] if client else [])
    need(purposes and all(all(site.DNS.fullmatch(part) for part in h.split(".")) for h in hosts),
         "INVALID_LEAF_PROFILE")
    return ",".join("DNS:" + h for h in hosts), purposes


def verify_pair(window, days, hosts, client, server, uri=None):
    ca, leaf = window / "ca.pem", window / "server.pem"
    san, purposes = extensions(hosts, client, server)
    if uri:
        san += ",URI:" + uri
    check_key(leaf, window / "server.key")
    if server:
        for host in hosts:
            verify(ca, leaf, host=host)
    if client:
        ssl("CLIENT_CHAIN_VALIDITY", "verify", *NO_DEFAULT_CA, "-check_ss_sig",
            "-purpose", "sslclient", "-CAfile", ca, leaf)
    lifetime(leaf, days)
    need(dates(leaf.read_bytes())[1] < dates(ca.read_bytes())[1], "LEAF_OUTLIVES_CA")
    fields = ssl("LEAF_EXTENSIONS", "x509", "-in", leaf, "-noout", "-ext",
                 "subjectAltName,extendedKeyUsage").stdout.decode("ascii")
    lines = [line.strip() for line in fields.splitlines()]
    expected = {"X509v3 Subject Alternative Name:": san.replace(",", ", "),
                "X509v3 Extended Key Usage:": ", ".join("TLS Web " + p.title() + " Authentication" for p in purposes)}
    need(len(lines) == 4 and dict(zip(lines[::2], lines[1::2])) == expected, "LEAF_SAN_OR_EKU")
