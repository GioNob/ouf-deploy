"""Make the Gateway policy-token renewal ask for one scope, with the shared renewal program.

The existing unit, timer and drop-ins stay. CONFIG and SELECT choose the shared program for the
Gateway, and removing them is the return. KEEP corrects every user of the shared program and stays:
systemd gives RuntimeDirectory back to root at each start, so one refused renewal made the
previous, still valid, token unreadable to its service.

Every step can be the last one. CONFIG is written before SELECT and removed only after systemd has
forgotten SELECT, so the loaded and the written definition both renew at any point. A missing
reload is work to do. The previous renewal comes back only if the IAM still gives it the scope.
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
import time

from mandate import Held, digest, intent, need
from store import save, save_bytes

P = "GATEWAY_TOKEN_"
PREFIX = "OUF_POLICY_TOKEN_"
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
RuntimeDirectory=
ReadWritePaths=
ReadWritePaths=-/run/ouf-{0}-auth
ExecStartPre=+/usr/bin/mkdir -p -m 0750 /run/ouf-{0}-auth
"""
KEEP = UNITS / (SHARED + ".service.d") / "50-ouf-keep-token.conf"
SELECT = UNITS / (UNIT + ".service.d") / "50-ouf-explicit-scope.conf"
DROP_INS = {KEEP: DIRECTORY.format("%i"),
            SELECT: DIRECTORY.format("gateway")
            + f"EnvironmentFile={CONFIG}\nExecStart=\nExecStart=/usr/bin/python3 {NEW}\n"}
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
    written = {str(path) for path in (UNITS / (unit + ".service.d")).glob("*.conf")}
    for path in map(Path, sorted({*facts["DropInPaths"].split(), *written})):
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
    # A pending reload is ours when one of our files is written and not loaded, or the opposite.
    ours = SELECT if name == UNIT else KEEP
    need(facts["NeedDaemonReload"] == "no" or ours.exists() != (str(ours) in facts["DropInPaths"].split()),
         P + "UNIT_RELOAD_PENDING")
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


def settings(text):
    lines = (line.partition("=") for line in text.splitlines())
    return {key: value.strip().strip("\"'") for key, _, value in lines if key.startswith(PREFIX)}


def scopes(values):
    return str(trial(values).get("scope", "")).split()


def previous_scopes(values):
    """What the retained program obtains: the same request without a scope."""
    return scopes({key: value for key, value in values.items() if key != PREFIX + "REQUIRED_SCOPE"})


def answers(request, values):
    try:
        return request(values)
    except (Held, OSError, subprocess.TimeoutExpired):
        return None


def instance_settings(name):
    return settings((CONFIGS / (name.removeprefix(SHARED) + ".conf")).read_text())


def configuration(others, current):
    """Derive the shared program's settings from the host, without site values in the code."""
    need(hashlib.sha256(OLD.read_bytes()).hexdigest() == PROGRAMS[OLD], P + "PROGRAM_DRIFT")
    # Every installed instance uses the same IAM: the trial compares the issuer.
    endpoints = {instance_settings(name).get(PREFIX + "ENDPOINT") for name in others}
    need(len(endpoints) == 1 and None not in endpoints, P + "ENDPOINT_NOT_FOUND")
    # A renewal of the retained unit leaves the directory to root for a moment.
    for _ in range(50):
        if gid := RUNTIME.stat().st_gid:
            break
        time.sleep(0.1)
    client = current.get("azp")
    need(isinstance(client, str) and re.fullmatch(r"[\w.-]{1,80}", client) and gid > 0, P + "IDENTITY_NOT_FOUND")
    return {PREFIX + key: value for key, value in {
        "CLIENT_ID": client, "SECRET_FILE": secret_path(OLD.read_bytes()), "ENDPOINT": endpoints.pop(),
        "RUNTIME_DIR": str(RUNTIME), "RUNTIME_GID": str(gid), "REQUIRED_SCOPE": SCOPE}.items()}


def observe_install():
    need(hashlib.sha256(NEW.read_bytes()).hexdigest() == PROGRAMS[NEW], P + "PROGRAM_DRIFT")
    facts = service(UNIT)
    need(str(OLD) in facts["ExecStart"] or str(NEW) in facts["ExecStart"], P + "PROGRAM_NOT_SELECTED")
    others = shared_instances()
    kept, pending = drop_ins(UNIT, facts), [facts["NeedDaemonReload"]]
    for name in others:
        facts = service(name)
        kept.update(drop_ins(name, facts))
        pending.append(facts["NeedDaemonReload"])
    current = claims(RUNTIME / "token")
    values = configuration(others, current)
    offered = trial(values)
    need(all(offered.get(key) == current.get(key) for key in IDENTITY), P + "IDENTITY_CHANGED")
    need(SCOPE in str(offered.get("scope", "")).split(), P + "SCOPE_NOT_GRANTED")
    files = {str(CONFIG): "".join(f"{key}={value}\n" for key, value in values.items()),
             **{str(path): text for path, text in DROP_INS.items()}}
    for name, text in files.items():
        need(not Path(name).exists() or Path(name).read_text() == text, P + "FILE_DRIFT")
    return {"files": files, "missing": [name for name in files if not Path(name).exists()],
            "pending": "yes" in pending, "kept": kept, "others": others}


def observe_return():
    pending = service(UNIT)["NeedDaemonReload"] == "yes"
    present = [str(path) for path in (SELECT, CONFIG) if path.exists()]
    need(not SELECT.exists() or SELECT.read_text() == DROP_INS[SELECT], P + "FILE_DRIFT")
    if present or pending:
        values = settings(CONFIG.read_text()) if CONFIG.exists() else configuration(shared_instances(), claims(RUNTIME / "token"))
        need(SCOPE in previous_scopes(values), P + "RETURN_WOULD_LOSE_SCOPE")
    return {"present": present, "pending": pending}


def renew(name):
    # The first start can join a renewal already running with the previous definition.
    for _ in range(2):
        systemctl("reset-failed", name + ".service")  # Starts close to the timer's are not a failure loop.
        systemctl("start", name + ".service")


def remove(paths):
    """Forget the drop-ins first. The loaded definition needs CONFIG until the reload."""
    for path in (SELECT, KEEP):
        if path in paths:
            path.unlink(missing_ok=True)
            if path.parent.is_dir() and not any(path.parent.iterdir()):
                path.parent.rmdir()
    systemctl("daemon-reload")
    if CONFIG in paths:
        CONFIG.unlink(missing_ok=True)
    try:
        renew(UNIT)
        return True
    except (Held, subprocess.TimeoutExpired):
        return False  # The timer tries again.


def install(host):
    try:
        for name, text in host["files"].items():
            path = Path(name)
            if name in host["missing"]:
                path.parent.mkdir(mode=0o755, exist_ok=True)
                save_bytes(path, text.encode())
            os.chmod(path, 0o644)
        systemctl("daemon-reload")
        for name in (UNIT, *host["others"]):
            renew(name)
            service(name)
        info = (RUNTIME / "token").stat()
        need(str(NEW) in show(UNIT + ".service")["ExecStart"] and info.st_gid == RUNTIME.stat().st_gid > 0
             and SCOPE in claims(RUNTIME / "token")["scope"].split(), P + "RENEWAL_UNPROVEN")
    except Exception as error:
        # Undo only what this run added, and only if the previous renewal works now.
        # Otherwise the new files stay: they are complete, and the timers try again.
        undo = []
        if str(SELECT) in host["missing"] and SCOPE in (
                answers(previous_scopes, settings(host["files"][str(CONFIG)])) or ()):
            undo += [SELECT, CONFIG]
        if str(KEEP) in host["missing"] and all(
                answers(scopes, instance_settings(name)) is not None for name in host["others"]):
            undo.append(KEEP)
        remove(undo)
        raise Held(P + ("INSTALL_FAILED_AND_RETURNED" if SELECT in undo else "RENEWAL_PENDING")) from error


def execute(_cfg, root, req, review):
    installing, phase = req["action"] == "install", req["phase"]
    directory = root / req["run"]
    save(directory / (phase + ".review"), {"request": req, "review": review})
    host = observe_install() if installing else observe_return()
    plan = {"intent": intent(req), "host": host}
    files = host["missing"] if installing else host["present"]
    work = files or host["pending"]
    shared = installing and (str(KEEP) in files or host["pending"])
    result = {"status": ("INSTALL" if installing else "RETURN") if work else "UNCHANGED",
              "digest": digest(plan), "scope": SCOPE, "files": files,
              "services": [UNIT, *(host["others"] if shared else ())] if work else [],
              "keptDirectives": sorted({d for row in host.get("kept", {}).values() for d in row["directives"]})}
    if phase == "plan":
        save(directory / "plan", plan)
        return result
    need(digest(plan) == req["digest"], P + "PLAN_DRIFT")
    if work:
        result["status"] = "INSTALLED" if installing else "RETURNED"
        result["renewed"] = install(host) is None if installing else remove([SELECT, CONFIG])
    save(directory / "result", result)
    return result
