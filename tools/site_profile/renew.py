"""Linux jobs for an approved D-213 generation. No connection during compilation."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import tempfile


def units(root, code, name, filename, pin, interval, writable=None, keeper=None):
    if any(not re.fullmatch(r"/[A-Za-z0-9_./-]+", p) for p in (code, root)):
        raise ValueError("Unsafe systemd path")
    base = "ouf-" + name
    service = ("[Unit]\nAfter=network-online.target\n[Service]\nType=oneshot\nUMask=0077\n"
               "NoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\nSuccessExitStatus=75\n"
               f"ExecStart=/usr/bin/python3 -I -B {code}/tools/site_profile/renew.py {root}/{filename} {pin}\n")
    if writable:
        paths = [writable, root+"/renewals"]
        if keeper:
            paths.append(keeper["publicKeyFile"].rsplit("/", 1)[0])
        if any(not re.fullmatch(r"/[A-Za-z0-9_./-]+", path) for path in paths):
            raise ValueError("Unsafe writable path")
        service += "TimeoutStartSec=10min\nReadWritePaths=" + " ".join(paths) + "\n"
    timer = ("[Timer]\nOnBootSec=10s\nAccuracySec=1s\n"
             f"OnUnitInactiveSec={min(interval, 5)}s\n[Install]\nWantedBy=timers.target\n")
    return {base + ".service": service, base + ".timer": timer}


def publish(path, token, gid, guard):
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
                guard()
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
        if s.st_gid != gid:
            os.chown(path, 0, gid)
        if stat.S_IMODE(s.st_mode) != 0o750:
            os.chmod(path, 0o750)


def check_claims(token, profile, scope, now, *, at_issue=True):
    """Check identity and scopes independently of the signature check."""
    header, body, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    margin = 0
    if at_issue:
        # Keep the original issue margin on normal grants. A shorter realm
        # lifetime needs a correspondingly earlier next tick.
        margin = profile["interval"] + 30
        if "iat" in claims:
            margin = min(margin, max(15, (claims["exp"]-claims["iat"])/2))
    audience = claims["aud"]
    if isinstance(audience, str):
        audience = [audience]
    if ("cnf" in claims or not header or not signature or not isinstance(audience, list) or profile["audience"] not in audience
            or claims["iss"] != profile["issuer"] or claims["tenant_id"] != profile["tenant"]
            or claims["ouf_actor_type"] != "SERVICE" or "source_id" in claims or not claims["sub"]
            or claims.get("azp", claims.get("client_id")) != profile["client"]
            or claims.get("client_id", profile["client"]) != profile["client"]
            or set(claims["scope"].split()) != set(scope.split())
            or claims["exp"] <= now + margin or claims.get("nbf", 0) > now):
        raise ValueError("Unexpected IAM claims")


CHECK_SCOPE = "ouf.udp.mapping.check"
VERSION_FILE = "csv/" + CHECK_SCOPE + ".csv-version"


def token_directories(files, declared):
    """Only direct children of the role's protected mount. A file cannot shadow a directory."""
    def safe_name(name):
        return name not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)

    if not isinstance(declared, list) or not all(isinstance(n, str) and safe_name(n) for n in declared):
        raise ValueError("Token directory invalid")
    names = set(declared)
    for member, scope in files.items():
        if safe_name(member):
            continue
        if member == VERSION_FILE:
            if scope != CHECK_SCOPE or files.get("csv/" + CHECK_SCOPE) != CHECK_SCOPE:
                raise ValueError("Credenziali CHECK e CSV_VERSION discordanti")
        elif member != "csv/" + scope or not safe_name(scope):
            raise ValueError("Unexpected token path")
        names.add("csv")
    if names.intersection(files):
        raise ValueError("Token directory invalid")
    return sorted(names)


def refresh(profile, check_profile=lambda: True):
    from tools.site_profile import renewal
    base, gid = Path(profile["directory"]), profile["gid"]
    names = token_directories(profile["files"], profile.get("directories", []))
    try:
        directory(base, gid)
        for name in names:
            directory(base / name, gid)
        context = ssl.create_default_context(cafile=profile["ca"])
    except OSError:
        return renewal.cycle(profile, None, check_profile, renewal.Retry("STORAGE"))
    except (ValueError, renewal.Permanent):
        return renewal.cycle(profile, None, check_profile, renewal.Retry("CONFIG", refused=True))
    return renewal.cycle(profile, context, check_profile)


def initial_days(access):
    return 90


def names(site, role):
    a = site["access"]
    if role == "gateway":
        return (a["privateHost"], a["exchangeHost"])
    if role == "m8":
        return (a["m8Host"],)
    from .evidence import profiles
    if role in profiles(site):
        return (profiles(site)[role]["container"],)
    if role == "control":
        return (a["control"]["container"],)
    if role == "postgres":
        return (site["postgres"]["container"],)
    if role == "authorization":
        return ("authorization",)
    return (site["modules"][role]["container"],)


def main(path, expected, check_only=False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        if not check_only and re.fullmatch(r"tokens-[a-z0-9-]+\.json", path.name):
            from tools.site_profile.renewal_state import pinned
            raw = pinned(path, expected)
            if raw is None:
                return 75
        else:
            raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            return 2
        profile = json.loads(raw)
        if check_only and (path.name != "tls.json" or "inventory" not in profile):
            return 2
        if path.name != "tls.json":
            return refresh(profile, lambda: path.read_bytes() == raw)
        if check_only:
            from tools.site_profile.expiry import monitor
            if "rows" in profile:
                from tools.cert_autorenew import manager, settings
                from tools.site_profile.expiry import read
                journal = Path(os.environ["STATE_DIRECTORY"])/"giornale.json"
                if journal.exists():
                    log = json.loads(read(journal))
                    inv = profile["inventory"]
                    inv["caSha256"] = manager.authority.active_pin(log, inv)
                profile = manager.view(profile, settings.resolve(profile["rows"], None))
            return monitor(profile, Path(os.environ["STATE_DIRECTORY"]), {})
        return 2
    except OSError:
        return 75
    except Exception:
        return 2


if __name__ == "__main__":
    if sys.argv[3:] not in ([], ["--check"]):
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1]), sys.argv[2], bool(sys.argv[3:])))
