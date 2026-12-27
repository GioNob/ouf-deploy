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


def certificates(profile):
    pending = False
    for name, row in profile["certificates"].items():
        path = row["certificate"]
        try:
            der = ssl.PEM_cert_to_DER_cert(Path(path).read_text(encoding="ascii"))
            if hashlib.sha256(der).hexdigest() != row["sha256"]:
                print("TLS pin reconciliation required", name, file=sys.stderr)
                pending = True
            def run(*cmd):
                return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      timeout=120, check=False).returncode
            due = run("openssl", "x509", "-in", path, "-noout", "-checkend", str(profile["warningDays"]*86400))
            if due:
                print("TLS renewal due", name, file=sys.stderr)
                if run("systemctl", "start", row["renewalUnit"]):
                    pending = True
            if run("openssl", "verify", "-CAfile", row["chain"], "-untrusted", row["chain"], path):
                pending = True
        except (OSError, subprocess.TimeoutExpired):
            pending = True
    return 75 if pending else 0


def main(path, expected):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            return 2
        profile = json.loads(raw)
        return certificates(profile) if path.name == "tls.json" else refresh(profile)
    except OSError:
        return 75
    except Exception:
        return 2


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]), sys.argv[2]))
