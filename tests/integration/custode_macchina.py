"""Solo nel guest QEMU sintetico. Nessuna decisione viene importata dall'installatore."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(HERE)]

import macchina_guest as guest
from scripts.a5 import ingresso, local_a2, machine, services
from tools.iam_profile.profile import digest as iam_digest
from tools.module_release.contract import digest
from tools.site_profile import foundation

VOTES = {
    "iam": "iam", "a2-draft": "a2", "a2-created": "banche", "a2-live": "catalogo",
    "rilascio-banche": "banche", "rilascio-bootstrap": "banche",
    "human-bootstrap": "moduli", "human-active": "moduli",
    **{"rilascio-"+k: "moduli" for k in ("onboarding", "gateway", "semantic", "udp", "ingestion")},
    "rilascio-mcp": "apertura", "rilascio-apertura": "apertura",
}


def require(ok):
    if not ok:
        raise ValueError("Custodia sintetica rifiutata")


def guard(identity, machine_id, cloud_id, hostname, c, cfg, *, variant="laboratorio", params=None):
    require(uuid.UUID(identity).version == 4 and uuid.UUID(machine_id).hex == identity == cloud_id
            and c["dnsName"] == hostname and c["iamKind"] == "keycloak-ouf"
            and all(c[k].endswith(".test") for k in ("dnsName", "domain", "iamHost"))
            and cfg["runner"]["mode"] == "locale")
    if variant == "produzione-locale":
        require(params is not None)
        guest.production_site(c, params, cfg)
        from ipaddress import IPv4Network
        from tools.site_profile.first_site import addresses
        peers = addresses(params["subnet"], params["etcdSubnet"])
        require(cfg["addresses"] == dict(peers, caddy=str(IPv4Network(params["subnet"])[14])))
    else:
        require(variant == "laboratorio"
                and cfg["runner"]["ambiente"] == cfg["runner"]["custode"] == c["custodian"] == "laboratorio")
        if params is not None:
            require(params["runner"] is False and params["ambiente"] == params["custode"] == "laboratorio")


def request(output, work, pending):
    requests = []
    for line in output.splitlines():
        match = re.fullmatch(r"(?:Verificare il piano A2|Esaminare le aggiunte IAM in|Custode locale, esaminare)"
                             r" (/\S+) e depositare ([a-f0-9]{64}) in (/\S+)", line)
        if match:
            source, pin, target = match.groups()
            name = Path(target).stem
            require(not name.startswith("human-") and name in VOTES and VOTES[name] == pending
                    and work/(name+".sha256") == Path(target))
            requests.append((name, Path(source), pin))
    if requests:
        row, = requests
        return row


def iam_pin(plan, deltas):
    changes = []
    for delta in deltas:
        body = {k:v for k,v in delta.items() if k != "approvalSha256"}
        require(iam_digest(body) == delta["approvalSha256"])
        if body["additions"]:
            changes.append(delta["approvalSha256"])
    require(changes)
    return digest(dict(plan=plan, changes=changes))


def calculate(host, name, source):
    if name == "iam":
        require(source == host.draft)
        batch = services.private(str(source/"d213.json"))
        require(digest(batch) == host.state["done"]["distinta"])
        for filename in ("iam-additions.json", "authorization.json"):
            require(machine.checked_file(source/filename, mode=0o600) == batch["access"]["files"][filename])
        return iam_pin(host.plan, host.iam_changes())
    if name.startswith("a2-"):
        require(source == getattr(host, name[3:], host.work/name[3:])/"a2.json")
        result = json.loads(services.run(sys.executable, "-I", "-B", services.INSTALL, "plan", source))
        pin = digest(result["files"])
        require(pin == result["planSha256"] and result["files"])
        return pin
    if name.startswith("human-"):
        require(source == host.created/"authorization.json")
        batch = services.private(str(host.created/"d213.json"))
        require(digest(batch) == host.state["done"]["banche"])
        require(machine.checked_file(source, mode=0o600) == batch["access"]["files"][source.name])
        plan = services.private(str(source))
        card, = plan["proposals"]
        require(digest(plan["bundle"]) == plan["bundleSha256"] and digest(card["arguments"]) == card["sha256"])
        return digest(dict(stage=name[6:], installation=host.plan, authorization=plan))
    role = name.removeprefix("rilascio-")
    job = "banche" if role == "bootstrap" else role
    filename = ("gateway.plan" if job in ("gateway", "apertura") else
                "apply.result" if role == "bootstrap" else "plan")
    require(source == services.A2/"state"/local_a2.number(host.plan, job)/filename)
    record = services.private(str(source))
    if job in services.d213.MODULES:
        require(record["plan"]["module"] == job and record["status"] == "PLANNED"
                and record["planSha256"] == digest(record["plan"]))
        return digest(record["plan"])
    if filename == "gateway.plan":
        require(record["stage"] == ("AVVIO" if job == "gateway" else "APERTO"))
    return digest(record)


def people(host, plan, initial):
    from prova_iam import Lab
    work, site = host.work, host.site
    cfg = host.cfg["iam"]

    class People(Lab):
        project = ingresso.Identity.project

        def read(self, role):
            if role.startswith("user-"):
                return foundation.key(getattr(host, "users", work)/role).decode()
            return super().read(role)

    lab = People(work, site, base=host.root, admin=cfg["admin"], callback=cfg["callback"])
    ingresso.reconcile_callbacks(host, lab)
    # The normal realm import creates no HUMAN identities. Use the same Keycloak
    # administrative API as a site administrator, then the real OAuth/THS flow.
    if initial:
        realm = foundation.realm(site, host.created, lab.read, lab.callback, sample_users=True)
        for person in realm["users"]:
            username = person["username"]
            if username not in plan["roles"]:
                continue
            # Keycloak canonicalizes usernames (notably the openData role).
            def find():
                return lab.admin("users?exact=true&username="+username.lower()).json()
            if not find():
                record = {k:v for k,v in person.items() if k != "realmRoles"}
                lab.admin("users", "POST", json=dict(record, username=username.lower(), email=person["email"].lower()))
            matches = find()
            if not matches:
                raise TimeoutError
            row, = matches
            account = "users/"+str(uuid.UUID(row["id"]))
            user = lab.admin(account).json()
            require(user["enabled"] and user["username"] == username.lower()
                    and user["email"] == person["email"].lower()
                    and all(user["attributes"][k] == v for k,v in person["attributes"].items()))
            path = account+"/role-mappings/realm"
            role = lab.admin("roles/"+plan["roles"][username]).json()
            if not any(r["id"] == role["id"] for r in lab.admin(path).json()):
                lab.admin(path, "POST", json=[role])
            require({r["name"] for r in lab.admin(path).json()} & set(plan["roles"].values()) == {role["name"]})

            if username == "amministratore":
                ingresso.save(work/"identita.json", dict(id=user["id"], roles=[username]))
    return lab


def login(host, session, role, scopes, port):
    require(role == "ths")
    token = session.authorize(scopes, "amministratore", role, session.public+"/login/oauth2/code/ouf-ths")
    return ingresso.verified_token(host, session, role, scopes, token)


def humans(host, initial):
    batch = services.private(str(host.created/"d213.json"))
    plan = services.private(str(host.created/"authorization.json"))
    ingresso.prepare(host)
    lab = people(host, plan, initial)
    try:
        # vote() presents the exact request on the first pass and checks it again on retry.
        review = host.work/"pubblica.review.json"
        pin = digest(services.private(str(review))) if initial and review.exists() else None
        args = SimpleNamespace(conferma=pin, sostituisce=getattr(host, "prepare_after", None), porta=None)
        ingresso.authorize(host, batch, plan, lab, args, not initial, authenticate=login, confirm=lab.execute)
    finally:
        lab.http.close()


def human_request(host):
    if services.journal_state(host)["pending"] != "moduli" or not (host.work/"ingresso.json").exists():
        return
    require(services.private(str(host.work/"ingresso.json"))["installation"] == host.plan)
    source = host.created/"authorization.json"
    initial = not (host.work/"human-bootstrap.sha256").exists()
    if not initial and (not (host.work/"bootstrap-session.verified").exists()
                        or (host.work/"human-active.sha256").exists()):
        return
    name = "human-bootstrap" if initial else "human-active"
    pin = calculate(host, name, source)
    batch = services.private(str(host.created/"d213.json"))
    steps = services.window.window(batch, services.A2/"state", routes=host.inputs["routes"])["steps"]
    if steps[4]["done"] and (initial or all(row["done"] for row in steps
            if row["workflow"] == "module-install.yml" and row["step"] != "mcp")):
        return name, source, pin


def approve(host, request):
    name, source, pin = request
    require(calculate(host, name, source) == pin)
    target = host.work/(name+".sha256")
    if name.startswith("human-"):
        humans(host, name == "human-bootstrap")
        require(calculate(host, name, source) == pin and machine.checked_file(target, mode=0o600)
                and target.read_text().strip() == pin)
        return name, pin
    with target.open("x", encoding="ascii") as out:
        out.write(pin+"\n")
        out.flush()
        os.fsync(out.fileno())
    machine.seed.sync_directory(target.parent)
    return name, pin


def review(identity, media, log, *, variant, pin):
    require(sys.flags.isolated and os.geteuid() == 0)
    os.umask(0o077)
    guest.require_qemu()
    sums = (media/"SHA256SUMS").read_bytes()
    require(hashlib.sha256(sums).hexdigest() == pin)
    entries = sums.splitlines()

    def checked(name):
        raw = (media/name).read_bytes()
        require((hashlib.sha256(raw).hexdigest()+"  "+name).encode() in entries)
        return machine.parse(raw)

    c, cfg = checked("macchina.json"), checked("servizi.json")
    guard(identity, Path("/sys/class/dmi/id/product_uuid").read_text().strip(),
          Path("/var/lib/cloud/data/instance-id").read_text().strip(), os.uname().nodename, c, cfg,
          variant=variant, params=checked("ingressi/parametri.json"))
    require(not services.parameters(cfg) and cfg == services.private(str(Path(cfg["machine"]).with_name("servizi.json"))))
    host = services.Host(cfg)
    require(not host.errors and host.local and host.c == c and host.state["plan"] == host.plan
            and host.site["access"]["codeRoot"] == str(REPO))
    if variant == "produzione-locale":
        links = json.loads(guest.run("ip", "-j", "-4", "addr"))
        require(any(f"{a['local']}/{a['prefixlen']}" == c["address"] for link in links for a in link["addr_info"]))
        require(host.site["iamPort"] == host.site["gatewayPort"] == 443 and "caddy" in host.site["recovery"]
                and host.site["access"]["iamKind"] == c["iamKind"]
                and all(host.site[k] == c[k] for k in ("domain", "iamHost")))
    return decide(host, log)


def decide(host, log):
    choice = request(log, host.work, host.state["pending"]) or human_request(host)
    if choice:
        return approve(host, choice)
