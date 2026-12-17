"""Install the recovery timer disabled, next to the governed restart. Run from a reviewed checkout, as root."""
import argparse
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import zipfile

SOURCE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SOURCE / "tools"))
from platform_restart.install import filehash, publish, systemctl
from platform_restart.profile import Held, canonical, custody, load_profile, private_dir, require, safe_path, sha

SERVICE, TIMER = "ouf-platform-watch.service", "ouf-platform-watch.timer"
MODULES = {"platform_restart": ("__init__", "profile", "docker", "identity", "controller", "watch"),
           "module_release": ("__init__", "contract", "frame", "public_output", "fingerprints")}


def archive():
    """The same bytes on every machine, so that the reviewer can compute the digest elsewhere."""
    files = {"__main__.py": SOURCE / "scripts/platform-watch.py"}
    files.update({f"{package}/{name}.py": SOURCE / "tools" / package / f"{name}.py"
                  for package, names in MODULES.items() for name in names})
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as delivery:
        for member, path in files.items():
            info = zipfile.ZipInfo(member)
            info.create_system = 3
            delivery.writestr(info, path.read_bytes())
    return result.getvalue()


def contents(args, dest):
    """Every byte to be installed, derived only from the source and from the declared inputs."""
    source = safe_path(args.profile)
    custody(source)
    profile = source.read_bytes()
    cfg = load_profile(profile, args.profile_sha256)
    units = safe_path(args.unit_dir)
    custody(units, stat.S_ISDIR)
    for directory in (cfg["receipts"], cfg["incidents"]):
        private_dir(directory)
        require(not (dest.is_relative_to(directory) or Path(directory).is_relative_to(dest)
                     or units.is_relative_to(directory)), "OUTPUT_OVERLAPS_INSTALLATION")
    # System programs are named by their stable path, without a digest: an update must not stop the recovery.
    python, checksum = (str(safe_path(os.path.abspath(p))) for p in (sys.executable, args.checksum))
    for program in (python, checksum, cfg["docker"]["path"]):
        custody(Path(program).resolve())
    require(sys.version_info >= (3, 11), "PYTHON_311_REQUIRED")
    pyz = archive()
    members = sum(len(level["containers"]) for level in cfg["levels"])
    budget = 120 + cfg["inventoryTimeoutSeconds"] + 120 * members + sum(v["timeoutSeconds"] for v in cfg["levels"])
    service = (SOURCE / "ops/vps/systemd" / SERVICE).read_text(encoding="utf8")
    for key, value in dict(CHECKSUM=checksum, DEST=str(dest), PYTHON=python, PROFILE_SHA=args.profile_sha256,
                           RECEIPTS=cfg["receipts"], INCIDENTS=cfg["incidents"], PASS_TIMEOUT=str(budget)).items():
        service = service.replace(f"@{key}@", value)
    sums = f"{sha(pyz)}  {dest / 'watch.pyz'}\n"
    return {dest / "profile.json": profile, dest / "watch.pyz": pyz, dest / "watch.sha256": sums.encode(),
            units / SERVICE: service.encode(), units / TIMER: (SOURCE / "ops/vps/systemd" / TIMER).read_bytes()
            }, dict(receipts=cfg["receipts"], passSeconds=budget)


def configure(args, dest):
    require(all((args.profile, args.profile_sha256, args.unit_dir, args.checksum)), "INSTALL_ARGUMENT_REQUIRED")
    files, runtime = contents(args, dest)
    custody(dest.parent, stat.S_ISDIR)
    if dest.exists():
        private_dir(dest)
        require(set(dest.iterdir()) <= {*files, dest / "installation.json"}, "INSTALL_DIRECTORY_IN_USE")
    for path, raw in files.items():
        require(not os.path.lexists(path) or filehash(path) == sha(raw), "INSTALL_TARGET_CHANGED")
    require(systemctl(args.systemctl, "is-enabled", TIMER, check=False) != "enabled", "TIMER_ALREADY_ENABLED")
    plan = dict(action="install-watch", files={str(path): sha(raw) for path, raw in files.items()},
                **runtime, enable=False, start=False)
    digest = sha(canonical(plan))
    if args.mode == "plan":
        return dict(status="PLAN_READY", plan=plan, planSha256=digest)
    require(args.plan_sha256 == digest, "INSTALL_PLAN_CHANGED")
    dest.mkdir(mode=0o700, exist_ok=True)
    # First the list: an interrupted installation can be completed or removed.
    publish(dest / "installation.json", canonical(dict(runtime, files=plan["files"])), 0o600)
    for path, raw in files.items():
        publish(path, raw, 0o600 if path.parent == dest else 0o644)
    systemctl(args.systemctl, "daemon-reload")
    return dict(status="INSTALLED_DISABLED", planSha256=digest)


@contextmanager
def quiet(receipts, seconds):
    """Hold the lock of the passes. Systemd ends a pass after the same number of seconds."""
    import fcntl
    directory = os.open(receipts, os.O_DIRECTORY)
    try:
        deadline = time.monotonic() + seconds
        while True:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < deadline, "TIMER_OFF_PASS_STILL_RUNNING")
                time.sleep(0.2)
        yield
    finally:
        os.close(directory)


def administer(args, dest):
    private_dir(dest)
    manifest = dest / "installation.json"
    custody(manifest)
    installed = json.loads(manifest.read_bytes())
    files = installed["files"]
    if args.mode == "enable":
        for path, expected in files.items():
            require(filehash(path) == expected, "INSTALLED_FILE_CHANGED")
        systemctl(args.systemctl, "enable", "--now", TIMER)
        require(systemctl(args.systemctl, "is-active", TIMER, check=False) == "active", "ENABLE_UNCONFIRMED")
        return dict(status="ENABLED")
    # The return never depends on the installed bytes. Containers stay as they are.
    systemctl(args.systemctl, "disable", "--now", TIMER, check=False)
    # No new pass can begin. The one in progress may have started a container and not yet opened its gate.
    with quiet(installed["receipts"], installed["passSeconds"]):
        systemctl(args.systemctl, "stop", SERVICE, check=False)
    require(systemctl(args.systemctl, "is-active", TIMER, check=False) != "active"
            and systemctl(args.systemctl, "is-enabled", TIMER, check=False) != "enabled", "DISABLE_UNCONFIRMED")
    if args.mode == "disable":
        return dict(status="DISABLED")
    for path in files:
        Path(path).unlink(missing_ok=True)
    manifest.unlink()
    dest.rmdir()
    systemctl(args.systemctl, "daemon-reload")
    return dict(status="REMOVED")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["digest", "plan", "apply", "enable", "disable", "remove"])
    for field in ("dest", "profile", "profile-sha256", "unit-dir", "checksum", "plan-sha256"):
        parser.add_argument("--" + field)
    parser.add_argument("--systemctl", default="/usr/bin/systemctl")
    args = parser.parse_args()
    if args.mode == "digest":
        print(sha(archive()))
        return
    require(sys.platform == "linux" and os.geteuid() == 0, "ROOT_REQUIRED")
    dest = safe_path(args.dest)
    result = configure(args, dest) if args.mode in ("plan", "apply") else administer(args, dest)
    print(canonical(result).decode())


if __name__ == "__main__":
    try:
        main()
    except (Held, OSError, ValueError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, Held) else "INSTALL_IO_FAILED"
        print(canonical(dict(status="HELD", reason=reason)).decode(), file=sys.stderr)
        sys.exit(1)
