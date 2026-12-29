"""Read the installed CSV policy. Only the redacted projection leaves the reader."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cert_autorenew.adapters import save
from tools.module_release import contract, instance
from tools.row_model_profiles import H, require
from tools.site_profile.authorization import UNTIL_REVOKED, role_grant_id
from tools.site_profile import access, authorization_step as step, expiry, foundation


class Difference(ValueError):
    """Only fixed, non-sensitive reasons may leave the reader."""


def check(ok, reason):
    if not ok:
        raise Difference(reason)


def check_roles(tenant, catalogue, grants):
    """A removed assignment must not leave a derived permission in the active bundle."""
    roles = {r["roleId"]: r["permissions"] for r in catalogue["roles"]}
    allowed = {role_grant_id(tenant, a["assignmentId"], p["capabilityId"]): (a, p["capabilityId"])
               for a in catalogue["assignments"] for p in roles[a["roleId"]]}
    for grant in grants:
        if grant["grantId"].startswith("ouf-role:"):
            check(grant["grantId"] in allowed, "Permesso rimasto dopo la revoca del ruolo")
            assignment, cap = allowed[grant["grantId"]]
            check(grant["capabilityId"] == cap and grant["validUntil"] == assignment["validUntil"]
                  and grant["validFrom"] == assignment["validFrom"]
                  and (grant.get("constraints") or {}).get("externalRoleRef") == assignment.get("externalRoleRef"),
                  "Permesso diverso dalla sua assegnazione")


def observe(plan, snapshot, routes, now):
    expected = access.installed_policy(plan)
    check(expected["target"] and snapshot["target"] == expected["target"], "Banca dati diversa")
    check(0 <= now - expiry.instant(snapshot["completedAt"]) <= 36 * 3600, "Lettura non aggiornata")
    active = snapshot["active"]
    version = snapshot["version"]
    check(active and snapshot["closed"] is True and type(version) is int and version >= expected["version"]
          and active["version"] == version == snapshot["latest"]
          and active["bundleId"] == snapshot["bundle"] == expected["bundle"], "Politica attiva assente o diversa")
    check(H(active) == "sha256:" + snapshot["contentHash"].removeprefix("sha256:"),
          "Impronta della politica attiva diversa")
    check(contract.digest(routes) == plan["routesSha256"], "Rotte CSV diverse")
    check(len(snapshot["bindings"]) == len(snapshot["roles"]) == 1, "Designazione o catalogo dei ruoli mancanti")
    binding, = snapshot["bindings"]
    roles, = snapshot["roles"]
    catalogue = roles["payload"]
    check(binding["tenant"] == roles["tenant"] == plan["tenant"]
          and binding["issuer"] == catalogue["issuer"] == plan["issuer"]
          and type(binding["revision"]) is int and binding["revision"] >= 0
          and (binding["role"] == plan["roles"]["amministratore"] or binding["revision"] > 0),
          "Designazione o catalogo dei ruoli diverso")
    card, = plan["proposals"]
    grants = active["grants"]
    check(len({g["grantId"] for g in grants}) == len(grants)
          and all(g["tenantId"] == plan["tenant"] for g in grants), "Permesso duplicato o di altro ente")
    capabilities = {c["capabilityId"] for c in active["capabilities"]}
    check(len(capabilities) == len(active["capabilities"]) and all(g["capabilityId"] in capabilities for g in grants),
          "Capacità duplicata o mancante")
    check_roles(plan["tenant"], catalogue, grants)

    def services(items):
        return {g["grantId"]: {k: v for k, v in g.items() if k not in ("validFrom", "validUntil")}
                for g in step.compact(items) if "servicePrincipalId" in g}
    check(services(grants) == services(plan["bundle"]["grants"] + card["members"]),
          "Permesso tecnico revocato o identità di servizio diversa")
    if version == expected["version"]:
        step.check_policy(plan, active, version)
        original, = [e["roleCatalogue"] for e in card["arguments"]["entries"] if e["operation"] == "REPLACE_ROLES"]
        check(step.compact(catalogue) == original, "Assegnazioni iniziali diverse")
    # Read temporary terms only from the active publication, never from a previous grant.
    assignments = catalogue["assignments"]
    temporary = set()
    for item in grants + assignments:
        start, end = expiry.instant(item["validFrom"]), item.get("validUntil")
        if end != UNTIL_REVOKED:
            check(isinstance(end, str) and re.fullmatch(
                  r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", end)
                  and start < expiry.instant(end), "Termine del permesso non valido")
            temporary.add(end)
    return dict(target=expected["target"], bundle=expected["bundle"], version=version,
                grants=len(grants), assignments=len(assignments), completedAt=snapshot["completedAt"],
                temporary=sorted(temporary, key=expiry.instant))


def read(source):
    # Same approved instance and local peer transport as the D-213 observer.
    # No persistent login, new rights or credentials. Fixed read-only transaction.
    peer = instance.approved(source["instance"])
    cid = peer["postgresCid"]
    target = source["expected"]["policy"]["target"]
    require(instance.system_id(peer, cid) == peer["system"]
            and re.fullmatch("[a-z_][a-z0-9_]{0,62}", target["database"]), "Istanza diversa")
    sql = Path(expiry.__file__).with_suffix(".sql").read_bytes()
    role = source["role"]
    require(re.fullmatch("[a-z_][a-z0-9_]{0,62}", role) and role != "postgres", "Ruolo diverso")
    result = subprocess.run([*instance.local(peer, cid), "-d", target["database"],
                             "-v", "role="+role],
                            input=b'SET SESSION AUTHORIZATION :"role";\n'+sql, capture_output=True, timeout=30)
    if result.returncode == 3:
        raise ValueError("Verificare il contratto della lettura")
    if result.returncode:
        raise TimeoutError
    return json.loads(result.stdout)


def refresh(source, journal):
    status = journal/"policy/status.json"
    try:
        snapshot = read(source)
        plan = json.loads(expiry.read(journal.parent/"servizi/live/authorization.json"))
        check(contract.digest(plan) == source["plan"] and
                access.installed_policy(plan) == source["expected"]["policy"], "Piano diverso")
        now = time.time()
        routes = json.loads(expiry.read(journal.parent/"rotte.json"))["routes"]
        value = observe(plan, snapshot, routes, now)
    except (OSError, subprocess.SubprocessError):
        value = dict(state="WAIT", reason="Lettura della politica temporaneamente indisponibile")
    except Difference as error:
        value = dict(state="REVIEW", reason=str(error))
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, contract.Held):
        value = dict(state="REVIEW", reason="Politica, ruoli o profilo illeggibili o incoerenti")
    if "state" in value:
        save(status, value)
        print(value["reason"])
        return 75 if value["state"] == "WAIT" else 2
    save(status.with_name("verified.json"), value)
    save(status, value)
    return 0


def unit(root, code, batch):
    journal = root/"journal"
    live = root/"servizi/live"
    def checked(name):
        raw = expiry.read(live/name)
        require(sha256(raw).hexdigest() == batch["access"]["files"][name], "Piano diverso")
        return json.loads(raw)
    plan = checked("authorization.json")
    inv = checked("tls.json")["inventory"]
    peer = batch["instanceReceipt"]
    require(inv["root"] == str(root) and inv["policy"] == access.installed_policy(plan)
            and inv["policy"]["target"] and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root))
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(code)), "Profilo installato diverso")
    binding = dict(generation=inv["generation"], policy=inv["policy"])
    source = dict(expected=binding, plan=contract.digest(plan), role=batch["receipts"]["onboarding"]["role"],
                  instance=dict(instanceSha256=peer["planSha256"], journal=peer["journal"]))
    foundation.put(journal/"policy-source.json", json.dumps(source, sort_keys=True).encode())
    (journal/"policy").mkdir(mode=0o700, exist_ok=True)
    return ("[Unit]\nBefore=ouf-certificati.service\nAfter=docker.service time-sync.target\n"
            "[Service]\nType=oneshot\nUMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nPrivateNetwork=yes\n"
            f"ProtectSystem=strict\nReadWritePaths={journal}/policy\nTimeoutStartSec=60s\nSuccessExitStatus=75\n"
            f"ExecStart=/usr/bin/python3 -I -B {code}/scripts/a5/policy.py {journal} {contract.digest(source)}\n"
            "[Install]\nWantedBy=ouf-certificati.service\n").encode()


if __name__ == "__main__":
    os.umask(0o077)
    directory = Path(sys.argv[1])
    cfg = json.loads(expiry.read(directory/"policy-source.json"))
    require(contract.digest(cfg) == sys.argv[2], "Profilo osservatore diverso")
    sys.exit(refresh(cfg, directory))
