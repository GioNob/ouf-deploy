"""One MCP cycle under the boot and A2 publication locks."""
import os
from pathlib import Path
import subprocess
import sys

DEST = Path("/opt/ouf-platform")
if __name__ == "__main__":
    sys.path.insert(0, str(DEST / "platform.pyz"))
    from platform_restart import docker, identity, profile
else:
    from tools.platform_restart import docker, identity, profile


def execute(cfg, runtime):
    with identity.release_locks([dict(executorRoot=identity.EXECUTOR)]):
        name = cfg["generation"]["roles"]["mcp"]
        cid = runtime.command("inspect", "--type", "container", "--format", "{{.Id}}", name).strip()
        row = runtime.inspect(cid)
        profile.require(row["name"] == name and row["running"] and not row["restarting"], "MCP_NOT_RUNNING")
        proof = {}
        identity.check_release("mcp", name, cid, proof)
        profile.require(proof.get("planSha256"), "MCP_RELEASE_UNPROVEN")
        subprocess.run([cfg["docker"]["path"], "--host", "unix://"+cfg["dockerSocket"],
                        "exec", "--user", "10005:10005", "--env", "MCP_MAINTENANCE_BATCH=50",
                        "--env", "MCP_MAX_UNKNOWN_HOLD=24h", cid, "/usr/local/bin/ouf-mcp",
                        "maintenance-worker", "--once"], check=True, env={"LC_ALL":"C", "DOCKER_API_VERSION":"1.44"})


if __name__ == "__main__":
    import fcntl
    receipts = Path("/var/lib/ouf-platform/receipts")
    profile.private_dir(receipts)
    fd = os.open(receipts, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        pin = identity.read(DEST / "installation.json")["profileSha256"]
        profile.custody(DEST / "profile.json")
        cfg = profile.load_profile((DEST / "profile.json").read_bytes(), pin)
        profile.require(cfg["receipts"] == str(receipts), "RECEIPTS_CHANGED")
        execute(cfg, docker.Docker(cfg))
    finally:
        os.close(fd)
