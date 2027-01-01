"""Independent mTLS journal and A5 private listener. No platform readiness dependency."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

from tools.cert_autorenew import adapters, flow, manager
from tools.cert_autorenew.identity import fingerprint, validate
from tools.site_profile import expiry

SERVER, CLIENT = "catalog-port", "catalog-gateway-client"
IMPACT = "ricerca dal vivo sospesa, copia locale disponibile"


def listener(config, directory):
    """The site already trusts its issuer. Only this installation's private DNS name is eligible."""
    from tools.cert_autorenew import issue, table
    import tempfile
    g = config["gateway"]
    name = g["installation"]
    role = "catalog-listener"
    leaf, key = directory/"listener.pem", directory/"listener.key"
    ca = Path(table.issuer_path(name)).parent
    if (g["hostname"] != "catalog-"+name or g["listener"] != str(leaf) or g["key"] != str(key)
            or digest(ca/"ca.pem") != digest(Path(g["trust"]))):
        raise ValueError("Identità del listener non valida")
    row = dict(chain=g["trust"], names=[g["hostname"]], usage=["server"], uri=f"spiffe://{name}/ouf/{role}")
    if leaf.exists() and key.exists():
        adapters.guard(leaf)
        adapters.guard(key)
        end, = expiry.dates(leaf)
        if end > time.time()+30*expiry.DAY:
            validate(row, leaf, key)
            return
    # Stage and validate before replacing the listener. The key stays outside the containers.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged = Path(tmp)/"initial"
        issue.stage(Path(tmp), ca, digest(ca/"ca.pem"), "initial", role, g["hostname"],
                    uri=row["uri"], usage=row["usage"])
        validate(row, staged/"server.pem", staged/"server.key")
        adapters.atomic(key, (staged/"server.key").read_bytes())
        adapters.atomic(leaf, (staged/"server.pem").read_bytes())


def rows(config, root):
    if not config:
        return {}
    gateway = config["gateway"]
    result = {}
    for role, name, usage, uid, stem in (
        (SERVER, config["fence"]["tlsName"], "server", 10001, root/"tls/server"),
        (CLIENT, gateway["hostname"], "client", gateway["uid"], root/"catalog/client"),
    ):
        files = [dict(path=str(stem.with_suffix(ext)), uid=uid, mode="0600")
                 for ext in (".pem", ".key")]
        result[role] = dict(name=role, owner="ouf-certificati", impact=IMPACT,
                            adapter="internal", authority=role+"-ca", producer="issue.py",
                            names=[name], usage=[usage], depends=[], days=90, advance=30,
                            uri=f"spiffe://{gateway['installation']}/ouf/{role}",
                            files=files, certificate=files[0]["path"],
                            chain=str(root/role/"ca.pem"), verify="catalogs",
                            reload="fenced-start" if role == SERVER else "per-request")
    return result


def digest(path):
    return hashlib.sha256(expiry.read(path)).hexdigest()


def initialize(config, root, *, destination=None):
    # The only keys in the two mounts are leaf keys. A separate authority
    # per EKU prevents any other internal client from entering the port.
    pins = {}
    for role in (SERVER, CLIENT):
        directory = root/role
        directory.mkdir(mode=0o700)
        adapters.run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "ec",
                     "-pkeyopt", "ec_paramgen_curve:prime256v1", "-sha256", "-days", "3650",
                     "-keyout", directory/"issuer.key", "-out", directory/"ca.pem",
                     "-subj", "/CN="+role+"-ca", "-config", "/dev/null",
                     "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                     "-addext", "subjectKeyIdentifier=hash")
        pins[role] = digest(directory/"ca.pem")
    for folder in ("tls", "catalog"):
        (root/folder).mkdir(mode=0o755)
        (root/folder).chmod(0o755)
    gateway = config["gateway"]
    adapters.atomic(root/"tls/gateway-ca.pem", (root/CLIENT/"ca.pem").read_bytes(), 10001)
    adapters.atomic(root/"catalog/trust.pem", (root/SERVER/"ca.pem").read_bytes() + b"\n" +
                    expiry.read(Path(gateway["trust"])), gateway["uid"])
    destination = destination or root
    table = dict(schema="ouf.certificates.v1", rows=rows(config, destination),
                 inventory=dict(root=str(destination), issuers=pins))
    adapters.save(root/"table.json", table)


class Pair(adapters.Internal):
    def __init__(self, state, role, row, inv, tx, activate):
        super().__init__(state, role, row, dict(inv, caSha256=inv["issuers"][role]), tx)
        self.activate = activate
        self.issuer = state/role
        self.new = [self.issuer/tx["attempt"]/name for name in ("server.pem", "server.key")]

    def probe_path(self):
        return self.activate

    def sign(self, job):
        adapters.save(self.issuer/"job.json", job)
        subprocess.run([sys.executable, "-B", Path(adapters.__file__).with_name("issue.py"), self.role],
                       env=dict(STATE_DIRECTORY=str(self.issuer), CREDENTIALS_DIRECTORY=str(self.issuer),
                                PATH="/usr/bin:/bin", LC_ALL="C"), timeout=25,
                       input=b"", check=True, capture_output=True)

    def verify(self, returning=False):
        if self.check(self.live) != self.tx["old" if returning else "new"]:
            raise ValueError("unexpected published pair")
        try:
            self.activate()
        except (ConnectionError, TimeoutError, subprocess.TimeoutExpired):
            # Something is still starting. Seconds, never the renewal backoff.
            raise flow.Pending(self.role, "CONNECT") from None


def monitor(profile, root, outcomes):
    # The platform monitor also observes policy, storage and R3. None is a
    # dependency of this inventory. Keep the same thresholds and journal.
    report = root/"scadenze.json"
    old = json.loads(expiry.read(report))["items"] if report.exists() else {}
    items = {}
    for role, row in profile["rows"].items():
        alerts = profile["thresholds"][role]
        for name, field in ((role, "certificate"), (role+"-ca", "chain")):
            end, = expiry.dates(Path(row[field]))
            level = expiry.threshold(end-time.time(), alerts)
            items[name] = dict(level=level, until=datetime.fromtimestamp(end, timezone.utc).isoformat(),
                               impact=IMPACT, phase=profile["phases"][role], alerts=alerts)
            if level is not None and level != old.get(name, {}).get("level"):
                print(f"{name} scade entro {level} giorni, impatto limitato ai cataloghi dal vivo")
    adapters.save(report, dict(items=items, checkedAt=datetime.now(timezone.utc).isoformat()))
    return expiry.UNKNOWN in outcomes.values()


def check(config, root):
    table = json.loads(expiry.read(root/"table.json"))
    if table["rows"] != rows(config, root) or table["inventory"]["root"] != str(root):
        raise ValueError("certificate inventory changed")
    for role, row in table["rows"].items():
        if digest(Path(row["chain"])) != table["inventory"]["issuers"][role]:
            raise ValueError("issuer changed")
        files = row["files"]
        for item in files:
            adapters.guard(Path(item["path"]), item["uid"])
        validate(row, *(Path(f["path"]) for f in files))
    if (expiry.read(root/"tls/gateway-ca.pem") != expiry.read(root/CLIENT/"ca.pem")
            or expiry.read(root/"catalog/trust.pem") != expiry.read(root/SERVER/"ca.pem") +
            b"\n" + expiry.read(Path(config["gateway"]["trust"]))):
        raise ValueError("trust changed")


def confirmed(root):
    log = json.loads(expiry.read(root/"giornale.json"))
    table = json.loads(expiry.read(root/"table.json"))
    if set(log["items"]) != set(table["rows"]):
        raise RuntimeError("incomplete renewal")
    for role, tx in log["items"].items():
        leaf = Path(table["rows"][role]["certificate"])
        if (tx["phase"] != manager.DONE or tx["result"] != "RINNOVATO"
                or tx["new"] != fingerprint(leaf)):
            raise RuntimeError("unverified renewal")


def renew(config, root, activate, force=None):
    table = json.loads(expiry.read(root/"table.json"))
    if table["rows"] != rows(config, root) or table["inventory"]["root"] != str(root):
        raise ValueError("invalid inventory")

    def adapter(*args):
        return Pair(*args, activate=activate)

    def cycle(*args, **kwargs):
        return manager.cycle(table, root, *args, **kwargs, internal=adapter, monitor=monitor)

    journal = root/"giornale.json"
    for role in table["rows"]:
        items = json.loads(expiry.read(journal))["items"] if journal.exists() else {}
        if items.get(role, {}).get("phase", manager.OK) == manager.OK and not Path(
                table["rows"][role]["certificate"]).exists():
            cycle(role, initial=True)
    # Publish both before proving either, even after a long outage in
    # which both predecessors expired. WAIT never authorizes a restart.
    if not force:
        # A failed forced rotation can return to a still-valid predecessor
        # outside its normal renewal horizon. Retry it after manager backoff.
        force = next((role for role, tx in json.loads(expiry.read(journal))["items"].items()
                      if tx.get("result") == "RITORNO" and time.time() >= tx.get("retry", 0)), None)
    cycle(force, defer_probes=True)
    pending = json.loads(expiry.read(journal))["items"]
    if any(item["phase"] == manager.WAIT or (item.get("retry", 0) > time.time()) for item in pending.values()):
        raise RuntimeError("renewal pending")
    check(config, root)
    if cycle():
        raise RuntimeError("renewal failed")
    confirmed(root)
    for role, tx in json.loads(expiry.read(journal))["items"].items():
        if len(tx["attempt"]) != 64 or set(tx["attempt"]) - set("0123456789abcdef"):
            raise ValueError("invalid issuance path")
        staged = root/role/tx["attempt"]
        if staged.exists():
            shutil.rmtree(staged)
