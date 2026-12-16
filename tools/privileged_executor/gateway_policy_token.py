"""Make the Gateway policy-token renewal ask for one scope, with the shared renewal program.

The existing unit, timer and drop-ins stay. Three added files select the shared program, and
removing them is the return. The second drop-in fixes every user of the shared program: systemd
gives RuntimeDirectory back to root at each start, so one refused renewal made the previous,
still valid, token unreadable to its service.
"""
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from mandate import Held, digest, intent, need
from store import save, save_bytes

P = "GATEWAY_TOKEN_"
UNIT = "ouf-gateway-policy-token"
SHARED = "ouf-policy-token@"
SCOPE = "authorization.bundle.read"
RUNTIME = Path("/run/ouf-gateway-auth")
CONFIGS = Path("/etc/ouf/policy-token")
UNITS = Path("/etc/systemd/system")
OLD = Path("/opt/ouf/ops/refresh-gateway-policy-token.py")
NEW = Path("/opt/ouf/ops/refresh-policy-token.py")
PROGRAMS = {OLD: "3a1532d372ef442a6a09989b57a917343e5bef8096567875537a632bfe0e4818",
            NEW: "728b4c44d0e24b3c3bfc31769346c0c05752e870e93c096fac1c2897250e5c79"}
CONFIG = CONFIGS / "gateway.conf"
DIRECTORY = """[Service]
# With RuntimeDirectory, systemd takes the token away from its reader at every start.
# The program creates its directory in /run, also after a restart of the host.
RuntimeDirectory=
ReadWritePaths=
ReadWritePaths=/run
"""
DROP_INS = {
    UNITS / (SHARED + ".service.d") / "50-ouf-keep-token.conf": DIRECTORY,
    UNITS / (UNIT + ".service.d") / "50-ouf-explicit-scope.conf": DIRECTORY
    + f"EnvironmentFile={CONFIG}\nExecStart=\nExecStart=/usr/bin/python3 {NEW}\n",
}
# What the Gateway and the policy owner read besides the scope: it must not change.
IDENTITY = ("iss", "azp", "sub", "aud", "acr", "tenant_id", "ouf_actor_type")
# Directives of other drop-ins that neither select the program nor touch its files.
KNOWN = {"Description", "After", "Wants", "Restart", "RestartSec", "SendSIGKILL", "TimeoutStartSec",
         "TimeoutStopSec", "RuntimeDirectoryPreserve", "IPAddressAllow", "IPAddressDeny"}


def systemctl(*args):
    result = subprocess.run(["/usr/bin/systemctl", *args], stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=60)
    need(result.returncode == 0, P + "SYSTEMCTL_FAILED")
    return result.stdout


def show(unit):
    names = "LoadState,ActiveState,UnitFileState,NeedDaemonReload,User,ExecStart,DropInPaths"
    return dict(line.split("=", 1) for line in systemctl("show", unit, "--property=" + names).splitlines())


def drop_ins(unit, facts):
    """Read the additions of others. Keep them, or stop when their meaning is not known."""
    found = {}
    for path in map(Path, facts["DropInPaths"].split()):
        if path in DROP_INS:
            continue
        raw = path.read_bytes()
        lines = [line.strip() for line in raw.decode().splitlines()]
        names = {line.partition("=")[0].strip() for line in lines
                 if line and line[0] not in "#;" and line not in ("[Unit]", "[Service]")}
        if not names <= KNOWN:
            error = Held(P + "DROP_IN_NOT_UNDERSTOOD")
            error.public_context = ",".join(sorted(n if re.fullmatch("[A-Za-z]{1,40}", n) else "UNREADABLE"
                                                   for n in names - KNOWN))
            raise error
        found[str(path)] = {"sha256": hashlib.sha256(raw).hexdigest(), "directives": sorted(names)}
    return found


def service(name):
    facts, timer = show(name + ".service"), show(name + ".timer")
    need(facts["LoadState"] == timer["LoadState"] == "loaded" and facts["User"] in ("", "root")
         and (timer["ActiveState"], timer["UnitFileState"]) in (("active", "enabled"), ("active", "enabled-runtime")),
         P + "UNIT_NOT_RENEWING")
    need(facts["NeedDaemonReload"] == "no" or any(path.exists() for path in DROP_INS), P + "UNIT_RELOAD_PENDING")
    return facts


def shared_instances():
    """The other services already renewed by the shared program, without the masked ones."""
    names = [SHARED + path.stem for path in sorted(CONFIGS.glob("*.conf")) if path != CONFIG]
    return [name for name in names if show(name + ".timer")["ActiveState"] == "active"]


def secret_path(source):
    """The only private root file named by the retained program. Its content is never read here."""
    tree = ast.parse(source)
    names = {t.id: n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
             for t in n.targets if isinstance(t, ast.Name)}

    def text(node, depth=0):
        if depth > 8:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return text(names.get(node.id), depth + 1)
        if isinstance(node, ast.Call) and len(node.args) == 1:
            return text(node.args[0], depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left, right = text(node.left, depth + 1), text(node.right, depth + 1)
            return left and right and left + ("/" if isinstance(node.op, ast.Div) else "") + right
        return None

    found = set()
    for value in filter(None, map(text, ast.walk(tree))):
        if re.fullmatch(r"/[\w./@-]{1,200}", value) and Path(value).is_file() and RUNTIME not in Path(value).parents:
            info = Path(value).stat()
            if info.st_uid == 0 and not stat.S_IMODE(info.st_mode) & 0o077:
                found.add(str(Path(value).resolve()))
    need(len(found) == 1, P + "SECRET_PATH_NOT_FOUND")
    return found.pop()


def claims(path):
    try:
        part = path.read_text().split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (OSError, ValueError, IndexError):
        raise Held(P + "TOKEN_UNREADABLE") from None


def trial(values):
    """Ask the IAM with the real program and a throwaway directory, before any change."""
    directory = Path(tempfile.mkdtemp(prefix="ouf-a2-policy-token-", dir="/run"))
    try:
        env = {**values, "OUF_POLICY_TOKEN_RUNTIME_DIR": str(directory)}
        result = subprocess.run(["/usr/bin/python3", str(NEW)], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30)
        need(result.returncode == 0, P + "IAM_REFUSED_OR_UNAVAILABLE")
        return claims(directory / "token")
    finally:
        shutil.rmtree(directory)


def observe_install():
    for path, expected in PROGRAMS.items():
        need(hashlib.sha256(path.read_bytes()).hexdigest() == expected, P + "PROGRAM_DRIFT")
    facts = service(UNIT)
    need(str(OLD) in facts["ExecStart"] or str(NEW) in facts["ExecStart"], P + "PROGRAM_NOT_SELECTED")
    others = shared_instances()
    need(others, P + "ENDPOINT_NOT_FOUND")
    kept = drop_ins(UNIT, facts)
    for name in others:
        kept.update(drop_ins(name, service(name)))
    # Every installed instance uses the same IAM: the trial below compares the issuer.
    endpoints = set(re.findall(r"^OUF_POLICY_TOKEN_ENDPOINT=(https://\S+)$", "\n".join(
        (CONFIGS / (name.removeprefix(SHARED) + ".conf")).read_text() for name in others), re.M))
    need(len(endpoints) == 1, P + "ENDPOINT_NOT_FOUND")
    current = claims(RUNTIME / "token")
    client, gid = current.get("azp"), RUNTIME.stat().st_gid
    need(isinstance(client, str) and re.fullmatch(r"[\w.-]{1,80}", client) and gid > 0, P + "IDENTITY_NOT_FOUND")
    values = {"OUF_POLICY_TOKEN_" + key: value for key, value in {
        "CLIENT_ID": client, "SECRET_FILE": secret_path(OLD.read_bytes()), "ENDPOINT": endpoints.pop(),
        "RUNTIME_DIR": str(RUNTIME), "RUNTIME_GID": str(gid), "REQUIRED_SCOPE": SCOPE}.items()}
    offered = trial(values)
    need(all(offered.get(key) == current.get(key) for key in IDENTITY), P + "IDENTITY_CHANGED")
    need(SCOPE in str(offered.get("scope", "")).split(), P + "SCOPE_NOT_GRANTED")
    files = {str(CONFIG): "".join(f"{key}={value}\n" for key, value in values.items()),
             **{str(path): text for path, text in DROP_INS.items()}}
    for name, text in files.items():
        need(not Path(name).exists() or Path(name).read_text() == text, P + "FILE_DRIFT")
    missing = [name for name in files if not Path(name).exists()]
    return {"files": files, "missing": missing, "kept": kept, "others": others}


def observe_return():
    present = [path for path in (*DROP_INS, CONFIG) if path.exists()]
    need(all(path.read_text() == DROP_INS[path] for path in present if path != CONFIG), P + "FILE_DRIFT")
    return {"present": [str(path) for path in present], "others": shared_instances()}


def renew(name):
    # The first start can join a renewal already running with the previous definition.
    for _ in range(2):
        systemctl("start", name + ".service")


def remove(paths):
    """Return to the retained program. An unavailable IAM is left to the timer."""
    for path in map(Path, paths):
        path.unlink(missing_ok=True)
        if path != CONFIG and path.parent.is_dir() and not any(path.parent.iterdir()):
            path.parent.rmdir()
    systemctl("daemon-reload")
    try:
        renew(UNIT)
        return True
    except (Held, subprocess.TimeoutExpired):
        return False


def install(host):
    try:
        for name in host["missing"]:
            path = Path(name)
            path.parent.mkdir(mode=0o755, exist_ok=True)
            save_bytes(path, host["files"][name].encode())
            os.chmod(path, 0o644)
        systemctl("daemon-reload")
        for name in (UNIT, *host["others"]):
            renew(name)
            service(name)
        info = (RUNTIME / "token").stat()
        need(str(NEW) in show(UNIT + ".service")["ExecStart"] and info.st_gid == RUNTIME.stat().st_gid > 0
             and SCOPE in claims(RUNTIME / "token")["scope"].split(), P + "RENEWAL_UNPROVEN")
    except Exception as error:
        remove(host["files"])
        raise Held(P + "INSTALL_FAILED_AND_RETURNED") from error


def execute(_cfg, root, req, review):
    installing, phase = req["action"] == "install", req["phase"]
    directory = root / req["run"]
    save(directory / (phase + ".review"), {"request": req, "review": review})
    host = observe_install() if installing else observe_return()
    plan = {"intent": intent(req), "host": host}
    work = host["missing"] if installing else host["present"]
    result = {"status": ("INSTALL" if installing else "RETURN") if work else "UNCHANGED",
              "digest": digest(plan), "scope": SCOPE, "files": len(work),
              "keptDirectives": sorted({d for row in host.get("kept", {}).values() for d in row["directives"]})}
    if phase == "plan":
        save(directory / "plan", plan)
        return result
    need(digest(plan) == req["digest"], P + "PLAN_DRIFT")
    if work:
        result["status"] = "INSTALLED" if installing else "RETURNED"
        result["renewed"] = install(host) is None if installing else remove(host["present"])
    save(directory / "result", result)
    return result
