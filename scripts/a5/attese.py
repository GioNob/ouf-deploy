"""Cold restore only. Normal boots and releases keep all retry schedules."""
import re
import subprocess
import time
from pathlib import Path

from capture.contract import read_json, require
from tools.platform_restart.profile import WAIT_DIRS, custody


def sources(root, services):
    paths = {role: services[role]["waitSource"] for role in WAIT_DIRS}
    store = read_json(root/"inbox/sito.json")["access"]["storage"]
    require(Path(store["root"]).parent == root and
            re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", store["spaces"]["probes"]["name"]) and
            paths == dict(mcp=str(Path(store["root"])/store["spaces"]["probes"]["name"]),
                          gateway=str(root/"servizi/oidc-waits")), "WAIT_SOURCES")
    return paths


def recreate(root, expected):
    import stat
    from tools.site_profile.foundation import wait_directory
    services = read_json(root/"servizi/live/d213.json")["recovery"]["services"]
    require(sources(root, services) == expected, "WAIT_SOURCES")
    for role, name in expected.items():
        path = Path(name)
        custody(path.parent, stat.S_ISDIR)
        wait_directory(path, WAIT_DIRS[role][1])
        require(not any(path.iterdir()), "RESTORED_WAIT_NOT_EMPTY")


def shared_probe(root, generation, command):
    """Run once before MCP. Fence any old reservation without rewinding its version."""
    from tools.module_release import instance
    batch = read_json(root/"servizi/live/d213.json")
    peer, db = batch["instanceReceipt"], batch["receipts"]["mcp"]
    cid = peer["postgresCid"]
    require(cid == generation["active"][generation["roles"]["postgres"]] == db["postgresCid"]
            and db["system"] == peer["system"] and re.fullmatch("[0-9a-f]{64}", cid)
            and re.fullmatch("[a-z_][a-z0-9_]{0,62}", db["database"]), "PROBE_DATABASE")
    command("systemctl", "start", "containerd.service", "docker.service", wait=True)
    running = set(command("docker", "ps", "-q", "--no-trunc").splitlines())
    require(running <= {cid}, "WRITER_RUNNING")
    if not running:
        command("docker", "start", cid, wait=True)
    deadline = time.monotonic() + 120
    while command("docker", "inspect", "-f", "{{.State.Health.Status}}", cid) != "healthy":
        if time.monotonic() >= deadline:
            raise TimeoutError
        time.sleep(1)
    require(instance.system_id(peer, cid) == peer["system"], "PROBE_DATABASE")
    sql = b"""BEGIN;
SET LOCAL statement_timeout='10s';
SET LOCAL search_path=pg_catalog;
SELECT 1/count(*) FROM pg_database WHERE datname=current_database()
 AND oid=:'databaseOid' AND datdba=:'roleOid' AND datdba=to_regrole(:'role');
SET LOCAL ROLE :"role";
UPDATE ouf_mcp.iam_probe SET generation=generation+1, failures=0, outage_since=NULL,
 not_before=NULL, lease_until=NULL WHERE singleton AND (failures<>0 OR lease_until IS NOT NULL);
SELECT 1/count(*) FROM ouf_mcp.iam_probe WHERE singleton AND failures=0
 AND not_before IS NULL AND lease_until IS NULL;
COMMIT;"""
    args = instance.local(peer, cid) + ["-d", db["database"]]
    for key in ("databaseOid", "roleOid", "role"):
        args.extend(["-v", key+"="+str(db[key])])
    subprocess.run(args, input=sql, check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
