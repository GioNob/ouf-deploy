"""Offline preparation and verification of D-104 client credentials."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys


ROLES = ("mcp-to-gateway", "gateway-to-authorization")
CLIENT_EXTENSIONS = (
    "[client]\nbasicConstraints=critical,CA:FALSE\n"
    "keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,clientAuth\n"
)


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *map(str, args)], input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise ValueError(f"OpenSSL {args[0]} failed")
    return result.stdout


def private_path(path, *, directory=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("use a canonical absolute custody path")
    if any((parent / ".git").exists() for parent in (path, *path.parents)):
        raise ValueError("custody must be outside Git worktrees")
    mode = path.stat().st_mode
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if os.name != "posix" or not expected(mode) or mode & 0o077:
        raise ValueError("custody requires a private POSIX directory or file")
    if path.stat().st_uid != os.geteuid():
        raise ValueError("custody must be owned by the invoking account")
    return path


def label(value):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value):
        raise ValueError("invalid installation label or generation")
    return value


def client_subject(installation, role):
    if role not in ROLES:
        raise ValueError("invalid credential role")
    return f"CN={label(installation)},OU={role}".encode("ascii")


def prepare(custody, installation, role, generation):
    client_subject(installation, role)
    directory = private_path(custody, directory=True) / f"{label(installation)}.{role}.{label(generation)}"
    directory.mkdir(mode=0o700)
    key = directory / "client.key"
    csr = directory / "client.csr"
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
    key.chmod(0o600)
    openssl("req", "-new", "-key", key, "-subj", f"/OU={role}/CN={installation}", "-out", csr)


def issue(issuer_custody, csr, ca, ca_key, installation, role, generation, days):
    directory = private_path(issuer_custody, directory=True) / label(generation)
    ca_key = private_path(ca_key)
    if not 1 <= days <= 90:
        raise ValueError("client certificate lifetime must be 1 to 90 days")
    openssl("req", "-in", csr, "-noout", "-verify")
    csr_subject = openssl("req", "-in", csr, "-noout", "-subject", "-nameopt", "RFC2253").strip()
    if csr_subject != b"subject=" + client_subject(installation, role):
        raise ValueError("CSR subject does not match the approved installation and role")
    directory.mkdir(mode=0o700)
    extensions = directory / "client.ext"
    extensions.write_text(CLIENT_EXTENSIONS, encoding="ascii")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
            "-set_serial", "0x" + os.urandom(19).hex(), "-days", days, "-sha256",
            "-extfile", extensions, "-extensions", "client", "-out", directory / "client.pem")


def leaf_pin(cert):
    leaf = Path(cert).read_bytes().split(b"-----END CERTIFICATE-----", 1)[0]
    der = ssl.PEM_cert_to_DER_cert((leaf.strip() + b"\n-----END CERTIFICATE-----").decode("ascii"))
    return hashlib.sha256(der).hexdigest()


def verify(key, cert, ca, installation, role):
    key = private_path(key)
    subject = openssl("x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253").strip()
    expected = b"subject=" + client_subject(installation, role)
    if subject != expected:
        raise ValueError("certificate subject does not match this installation and role")
    purposes = openssl("x509", "-in", cert, "-noout", "-ext", "extendedKeyUsage")
    if purposes.splitlines()[-1].strip() != b"TLS Web Client Authentication":
        raise ValueError("certificate must have clientAuth as its only extended key usage")
    openssl("verify", "-purpose", "sslclient", "-CAfile", ca, "-no-CApath", "-no-CAstore",
            "-untrusted", cert, cert)
    public_key = openssl("pkey", "-in", key, "-pubout")
    if openssl("x509", "-in", cert, "-noout", "-pubkey") != public_key:
        raise ValueError("certificate and private key differ")
    return leaf_pin(cert), public_key


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("prepare", "verify", "issue"):
        command = commands.add_parser(name)
        command.add_argument("--installation", required=True)
        command.add_argument("--role", choices=ROLES, required=True)
    commands.choices["prepare"].add_argument("--custody", required=True, type=Path)
    commands.choices["prepare"].add_argument("--generation", required=True)
    verify_cmd = commands.choices["verify"]
    for name in ("key", "cert", "ca"):
        verify_cmd.add_argument(f"--{name}", required=True, type=Path)
    verify_cmd.add_argument("--previous-cert", type=Path)
    issuer = commands.choices["issue"]
    for name in ("issuer-custody", "csr", "ca", "ca-key"):
        issuer.add_argument(f"--{name}", required=True, type=Path)
    issuer.add_argument("--generation", required=True)
    issuer.add_argument("--days", required=True, type=int)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.action == "prepare":
            prepare(args.custody, args.installation, args.role, args.generation)
        elif args.action == "issue":
            issue(args.issuer_custody, args.csr, args.ca, args.ca_key,
                  args.installation, args.role, args.generation, args.days)
        else:
            pin, public_key = verify(args.key, args.cert, args.ca, args.installation, args.role)
            if args.previous_cert and public_key == openssl("x509", "-in", args.previous_cert, "-noout", "-pubkey"):
                raise ValueError("rotation requires a fresh key")
            print(pin)
    except (OSError, ValueError, IndexError) as error:
        print(str(error) if not isinstance(error, OSError) else "credential custody operation failed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
