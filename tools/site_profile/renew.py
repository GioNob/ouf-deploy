"""Linux jobs for an approved D-213 generation. No connection during compilation."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time


def units(root, code, name, filename, pin, interval, writable=None):
    if any(not re.fullmatch(r"/[A-Za-z0-9_./-]+", p) for p in (code, root)):
        raise ValueError("Unsafe systemd path")
    base = "ouf-" + name
    service = ("[Unit]\nAfter=network-online.target\n[Service]\nType=oneshot\nUMask=0077\n"
               "NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nSuccessExitStatus=75\n"
               f"ExecStart=/usr/bin/python3 -I -B {code}/tools/site_profile/renew.py {root}/{filename} {pin}\n")
    if filename == "tls.json":
        service += f"StateDirectory={base}\nStateDirectoryMode=0700\n"
    if writable:
        service += f"ReadWritePaths={writable}\n"
    timer = ("[Timer]\nOnBootSec=10s\nAccuracySec=1s\n"
             f"OnUnitInactiveSec={interval}s\n[Install]\nWantedBy=timers.target\n")
    return {base + ".service": service, base + ".timer": timer}


def publish(path, token, gid):
    from tools.semantic_policy_token_owner.producer import protected_directory
    with protected_directory(path.parent, gid=gid, mode=0o750) as fd:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            try:
                out.write(token.encode("ascii"))
                out.flush()
                os.fchown(out.fileno(), 0, gid)
                os.fchmod(out.fileno(), 0o440)
                os.fsync(out.fileno())
                os.replace(tmp.name, path.name, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
            finally:
                tmp.unlink(missing_ok=True)


def directory(path, gid):
    from tools.semantic_policy_token_owner.producer import protected_directory
    with protected_directory(path.parent, gid=gid, mode=0o750) as fd:
        try:
            os.mkdir(path.name, mode=0o700, dir_fd=fd)
        except FileExistsError:
            pass
        s = path.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_gid not in (0, gid) or s.st_mode & 0o027:
            raise ValueError("Token directory")
        os.chown(path, 0, gid)
        os.chmod(path, 0o750)


def check_claims(token, profile, scope, now):
    """Consistency of the direct TLS response. Consumers still verify the signature."""
    header, body, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    audience = claims["aud"]
    if isinstance(audience, str):
        audience = [audience]
    if (not header or not signature or not isinstance(audience, list) or profile["audience"] not in audience
            or claims["iss"] != profile["issuer"] or claims["tenant_id"] != profile["tenant"]
            or claims["ouf_actor_type"] != "SERVICE" or "source_id" in claims or not claims["sub"]
            or claims.get("azp", claims.get("client_id")) != profile["client"]
            or claims.get("client_id", profile["client"]) != profile["client"]
            or set(claims["scope"].split()) != set(scope.split())
            or claims["exp"] <= now + profile["interval"] + 30 or claims.get("nbf", 0) > now):
        raise ValueError("Unexpected IAM claims")


def refresh(profile):
    from tools.semantic_policy_token_owner.producer import (CredentialFile, Binding, HttpsGrant, token_response,
                                                           Temporary, Permanent)
    base, gid = Path(profile["directory"]), profile["gid"]
    directory(base, gid)
    context = ssl.create_default_context(cafile=profile["ca"])
    grant = HttpsGrant(lambda: (time.time(), time.monotonic()), context)
    secret = CredentialFile(profile["credential"]).read()
    pending = False
    for member, scope in profile["files"].items():
        target = base / member
        if target.parent != base:
            if target.parent != base / "csv" or target.name != scope:
                raise ValueError("Unexpected token path")
            directory(target.parent, gid)
        binding = Binding(profile["endpoint"], profile["client"], scope, str(target.parent), target.name, gid,
                          minimum_remaining=profile["interval"] + 30)
        try:
            response = grant.request(binding, secret, time.monotonic() + 10)
        except (Temporary, Permanent):
            # IAM access can be temporarily absent during activation. Keep the last complete file.
            pending = True
            continue
        token, _ = token_response(response, binding)
        if set(response.get("scope", "").split()) != set(scope.split()):
            raise ValueError("Unexpected IAM scope")
        check_claims(token, profile, scope, time.time())
        publish(target, token, gid)
    return 75 if pending else 0


def initial_days(access):
    days = access.get("initialCertificateDays", 120)
    if type(days) is not int or not 90 <= days <= 180:
        raise ValueError("Initial certificate lifetime")
    return days


def names(site, role):
    a = site["access"]
    if role == "gateway":
        return (a["privateHost"], a["exchangeHost"])
    if role == "m8":
        return (a["m8Host"],)
    if role == "postgres":
        return (site["postgres"]["container"],)
    if role == "authorization":
        return ("authorization",)
    return (site["modules"][role]["container"],)


def issuer_unit(site, role):
    a = site["access"]
    hosts = names(site, role)
    if not all(re.fullmatch("[a-zA-Z0-9.-]+", h) for h in hosts) or a["warningDays"] >= 90:
        raise ValueError("TLS issuer profile")
    return ("[Service]\nType=oneshot\nDynamicUser=yes\nStateDirectory=%N\nStateDirectoryMode=0700\n"
            "UMask=0077\nPrivateNetwork=yes\nPrivateDevices=yes\nNoNewPrivileges=yes\nCapabilityBoundingSet=\n"
            f"LoadCredential=ca.pem:{site['root']}/ca.pem\n"
            f"LoadCredential=issuer.key:/etc/ouf/{a['storage']['generation']}/issuer.key\n"
            f"ExecStart=/usr/bin/python3 -I -B {a['codeRoot']}/tools/cert_autorenew/issue.py "
            f"{site['files']['ca.pem']} {a['certificates'][role]['sha256']} {role} {' '.join(hosts)}\n")


def candidate_pin(site, folder, role, path):
    """Public input only. The caller also checks the independent issuer digest."""
    access = site["access"]
    ca = folder / "ca.pem"
    if ca.is_symlink() or hashlib.sha256(ca.read_bytes()).hexdigest() != site["files"]["ca.pem"]:
        raise ValueError("TLS CA drift")
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("TLS candidate path")
    pem = path.read_bytes()
    if not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*", pem):
        raise ValueError("TLS candidate PEM")
    def check(*args):
        if subprocess.run(["openssl", *args], input=pem, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=10).returncode:
            raise ValueError("TLS candidate rejected")
    check("x509", "-noout", "-checkend", str(access["warningDays"] * 86400))
    verify = ("verify", "-no-CApath", "-no-CAstore", "-CAfile", str(ca))
    check(*verify, "-purpose", "sslclient")
    if role != "authorization":
        for host in names(site, role):
            check(*verify, "-purpose", "sslserver", "-verify_hostname", host)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))).hexdigest()


def certificates(profile, outcomes=None):
    outcomes = {} if outcomes is None else outcomes
    pending = refused = False
    for name, row in profile["certificates"].items():
        path = row["certificate"]
        try:
            def run(*cmd):
                return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      timeout=120, check=False).returncode
            for attempt in range(2):
                der = ssl.PEM_cert_to_DER_cert(Path(path).read_text(encoding="ascii"))
                if hashlib.sha256(der).hexdigest() != row["sha256"]:
                    outcomes[name] = "impronta diversa"
                    refused = True
                    break
                if not run("openssl", "x509", "-in", path, "-noout", "-checkend", str(profile["warningDays"]*86400)):
                    if run("openssl", "verify", "-no-CApath", "-no-CAstore", "-CAfile", row["chain"],
                           "-untrusted", row["chain"], path):
                        outcomes[name] = "catena non valida"
                        refused = True
                    elif attempt:
                        outcomes[name] = "verificato"
                    break
                if attempt:
                    pending = True
                    break
                unit = row["renewalUnit"]
                outcomes[name] = "in attesa"
                failed = run("systemctl", "start", unit)
                if name in profile.get("issuers", ()):
                    if failed:
                        result = subprocess.run(("systemctl", "show", "-p", "ExecMainStatus", "--value", unit),
                                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
                        if result.returncode or result.stdout.strip() != b"2":
                            pending = True
                            break
                        outcomes[name] = "emissione rifiutata"
                    else:
                        outcomes[name] = "preparato, cambio da coordinare"
                    refused = True
                    break
                if failed:
                    pending = True
                    break
        except ValueError:
            outcomes[name] = "da verificare"
            refused = True
        except (OSError, subprocess.TimeoutExpired):
            outcomes[name] = "da verificare"
            pending = True
    return 2 if refused else 75 if pending else 0


def main(path, expected, check_only=False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            return 2
        profile = json.loads(raw)
        if check_only and (path.name != "tls.json" or "inventory" not in profile):
            return 2
        if path.name != "tls.json":
            return refresh(profile)
        outcomes = {}
        result = 0 if check_only else certificates(profile, outcomes)
        if "inventory" in profile:
            from tools.site_profile.expiry import monitor
            check = monitor(profile, Path(os.environ["STATE_DIRECTORY"]), outcomes)
            return result or check
        return result
    except OSError:
        return 75
    except Exception:
        return 2


if __name__ == "__main__":
    if sys.argv[3:] not in ([], ["--check"]):
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1]), sys.argv[2], bool(sys.argv[3:])))
