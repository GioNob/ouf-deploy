"""Read the installed CSV policy. Only the redacted projection leaves the reader."""
from copy import deepcopy
from datetime import datetime, timezone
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
from tools.row_model_profiles import require
from tools.site_profile import access, authorization_step as step, expiry, first_site, foundation


def observe(plan, snapshot, routes, now):
    expected = access.installed_policy(plan)
    require(expected["target"] and all(snapshot[k] == v for k, v in expected.items())
            and snapshot["complete"] is True
            and 0 <= now - expiry.instant(snapshot["completedAt"]) <= 36 * 3600,
            "Politica diversa o lettura non aggiornata")
    start, end = step.validity(plan)
    require(expiry.instant(start) <= now and expiry.instant(snapshot["until"]) == expiry.instant(end),
            "Termine diverso")
    step.check_policy(plan, snapshot["active"], expected["version"])
    card, = plan["proposals"]
    catalogue, = [e["roleCatalogue"] for e in card["arguments"]["entries"] if e["operation"] == "REPLACE_ROLES"]
    require(step.compact(snapshot["roles"]) == [dict(tenant=plan["tenant"], payload=catalogue)]
            and snapshot["bindings"] == [dict(tenant=plan["tenant"], issuer=plan["issuer"],
                    role=plan["roles"]["amministratore"], revision=0)],
            "Ruoli, designazione o termine diversi")
    until = end
    require(contract.digest(routes) == plan["routesSha256"]
            and [r["policyUntil"] for r in routes if r["operation"] == "PREFLIGHT"] == [until],
            "Rotte diverse")
    row = dict(until=until, level=expiry.threshold(expiry.instant(until) - now))
    expiry.policy_notice(row, now)
    if "review" in row:
        row["review"].update(preparedAt=snapshot["completedAt"],
                             baseRef=expected["bundle"]+":"+str(expected["version"]),
                             planSha256=contract.digest(plan), until=until, roles=expected["assignments"],
                             services=sum("servicePrincipalId" in g for g in snapshot["active"]["grants"]))
    return dict(expected, completedAt=snapshot["completedAt"], complete=True, until=until,
                review=row.get("review"))


def candidate(card, plan, snapshot, routes, at):
    """Disabled preview for the owner. Recheck the locked base at concession time.
    Never submit this through INSTALL_CSV_POLICY or replay bootstrap.
    """
    current = observe(plan, snapshot, routes, at)["review"]
    require(card and current and expiry.instant(snapshot["completedAt"]) == at
            and 0 <= at - expiry.instant(card["preparedAt"]) < 8 * 3600
            and card == dict(current, preparedAt=card["preparedAt"]), "Decisione da riesaminare")
    window = first_site.period(datetime.fromtimestamp(at, timezone.utc))
    policy, roles, routes = deepcopy((snapshot["active"], snapshot["roles"], routes))
    policy.update(version=policy["version"]+1, publishedAt=window["eligibleFrom"])
    for item in policy["grants"] + roles[0]["payload"]["assignments"]:
        item.update(validFrom=window["eligibleFrom"], validUntil=window["policyUntil"])
    for route in routes:
        if route["operation"] == "PREFLIGHT":
            route["policyUntil"] = window["policyUntil"]
    return dict(enabled=False, ifMatch=card["baseRef"], policy=policy, roles=roles, routes=routes)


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
                             "-v", "role="+role, "-v", "verify_policy=1"],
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
        require(contract.digest(plan) == source["plan"] and
                access.installed_policy(plan) == source["expected"]["policy"], "Piano diverso")
        now = time.time()
        routes = json.loads(expiry.read(journal.parent/"rotte.json"))["routes"]
        value = observe(plan, snapshot, routes, now)
    except (OSError, subprocess.SubprocessError):
        value = dict(state="WAIT")
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, contract.Held):
        value = dict(state="REVIEW")
    if "state" in value:
        save(status, value)
        print("Permessi CSV in attesa di verifica" if value["state"] == "WAIT" else
              "Permessi CSV modificati. Verificare revoche, ruoli e banca dati.")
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
    binding = dict(generation=inv["generation"], until=inv["policyUntil"], policy=inv["policy"])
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
