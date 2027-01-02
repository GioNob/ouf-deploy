"""Gateway operations producer and its two independent observations."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import sqlite3

from tools.row_model_profiles import require
from . import access, foundation

COLLECTOR = "a0599016495b4794ab60c8b9f9bc488bbe23ea65f39312176353858fb676bcdf"
STORE = "gateway-operations.sqlite"
FRESH = 90


def prepare(site, gateway, keys, issue):
    root = Path(site["root"])
    uid = site["access"]["control"]["uid"]
    for name in ("control", "control-tokens", "control-store"):
        path = root/name
        path.mkdir(mode=0o750, exist_ok=True)
        require(not path.is_symlink() and path.is_dir() and path.stat().st_uid == 0, "Gateway custody")
        os.chown(path, 0, uid)
        path.chmod(0o750)
    # Reading positions of the incidents. They survive a new container and never hold incident data.
    path = root/"control-positions"
    path.mkdir(mode=0o700, exist_ok=True)
    require(not path.is_symlink() and path.is_dir() and path.stat().st_uid in (0, uid), "Gateway custody")
    os.chown(path, uid, uid)
    path.chmod(0o700)
    issue(root/"control", uid, "control")
    foundation.put(root/"control/receipt", foundation.key(keys/"gateway-summary"), uid)
    storage = site["access"]["storage"]
    folder = Path(storage["root"])/storage["spaces"]["ingestion.config"]["name"]
    foundation.put(folder/"summary", foundation.key(keys/"ingestion-summary"), storage["modules"]["ingestion"])
    # No imports from a writable checkout or the SQLite directory.
    code = root/"collector/tools"
    for path in (code.parent, code):
        path.mkdir(mode=0o700, exist_ok=True)
        require(not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o077,
                "Collector custody")
    foundation.put(code/"__init__.py", b"")
    for name, pin in (("gateway_operational_collector.py", COLLECTOR),
                      ("operational_incidents.py", access.STORE_SOURCE)):
        raw = (gateway/"tools"/name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == pin, "Gateway collector source")
        foundation.put(code/name, raw)


def args(site):
    root, a = site["root"], site["access"]
    c, urls = a["control"], access.origins(site)
    uid = c["uid"]
    props = {
        "server.port": c["port"], "server.ssl.enabled": "true", "server.ssl.client-auth": "need",
        "server.ssl.certificate": "file:/config/control.pem",
        "server.ssl.certificate-private-key": "file:/config/control.key",
        "server.ssl.trust-certificate": "file:/config/ca.pem",
        "management.endpoint.health.probes.enabled": "true",
        "ouf.summary.database-file": "/store/"+STORE,
        "ouf.incidents.position-directory": "/positions", "ouf.summary.max-evidence-age-seconds": FRESH,
        "ouf.summary.receipt-key-file": "/config/receipt", "ouf.summary.tenant-id": site["tenant"],
        "ouf.summary.issuer": urls["issuer"], "ouf.summary.audience": site["audience"],
        "ouf.summary.workload": site["client"],
        "ouf.authorization.registry-url": urls["services"]+"/internal/capabilities/v1/authorization/policy-bundle/active",
        "ouf.authorization.registry-token-file": "/tokens/control/policy",
    }
    return ["--network", site["postgres"]["network"], "--ip", c["ip"], "--network-alias", c["container"],
            *foundation.protections.cli("control", site["recovery"]["control"] << 20), "--user", f"{uid}:{uid}",
            "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
            *foundation.mount(root+"/control", "/config"), *foundation.mount(root+"/control-store", "/store"),
            "--mount", f"type=bind,src={root}/control-positions,dst=/positions",
            *foundation.mount(root+"/control-tokens", "/tokens"), *foundation.mount(root+"/truststore", "/trust/cacerts"),
            "--env", "JAVA_TOOL_OPTIONS="+access.java_truststore("/trust/cacerts"),
            c["image"], *("--"+k+"="+str(v) for k,v in props.items())]


def units(site, gateway, etcd=None):
    root, a = site["root"], site["access"]
    prefix = "ouf-"+a["installationId"]+"-collector"
    common = ("[Unit]\nAfter=docker.service\nRequires=docker.service\nStartLimitIntervalSec=0\n"
              "[Service]\nUser=root\nUMask=0027\n"
              "PrivateTmp=yes\nProtectSystem=strict\nNoNewPrivileges=yes\n"
              f"Environment=DOCKER_HOST=unix://{site['dockerSocket']}\nWorkingDirectory={root}/collector\n"
              f"ReadWritePaths={root}/control-store\n")
    def command(mode, target):
        # Group= numerico vuole una voce in /etc/group, setpriv no.
        return (f"ExecStart=/usr/bin/setpriv --regid={a['control']['uid']} --clear-groups -- /usr/bin/python3 -E -s -B -m tools.gateway_operational_collector {mode} "
                f"--container {target} --store {root}/control-store/{STORE}\n")
    files = {prefix+".service": common+"Restart=always\nRestartSec=5\n"+command("apisix", gateway)
             +"[Install]\nWantedBy=multi-user.target\n"}
    if etcd:
        files[prefix+"-etcd.service"] = common+"Type=oneshot\n"+command("etcd", etcd)
        files[prefix+"-etcd.timer"] = ("[Timer]\nOnBootSec=5s\nOnUnitInactiveSec=15s\nAccuracySec=1s\n"
                                       "[Install]\nWantedBy=timers.target\n")
    return {name:body.encode("ascii") for name,body in files.items()}


def observed(root, now, required=("APISIX", "ETCD"), *, etcd_since=None):
    path = root/"control-store"/STORE
    if not path.exists():
        raise TimeoutError
    require(not path.is_symlink() and path.is_file(), "Gateway store")
    db = sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=1)
    try:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_operational_collector_state'").fetchone():
            raise TimeoutError
        evidence = dict(db.execute("SELECT source,last_observed_at FROM gateway_operational_collector_state"))
    except sqlite3.OperationalError as error:
        if error.sqlite_errorcode in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise TimeoutError from None
        raise
    finally:
        db.close()
    for key in required:
        if key not in evidence:
            raise TimeoutError("Attesa osservazione "+key)
        sample = datetime.fromisoformat(evidence[key]).astimezone(timezone.utc).timestamp()
        if not 0 <= now - sample < FRESH or (key == "ETCD" and etcd_since is not None and sample < etcd_since):
            raise TimeoutError("Attesa osservazione "+key)
