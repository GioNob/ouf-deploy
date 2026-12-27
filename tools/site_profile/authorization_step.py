"""Next human action from private read-only projections. Never sends a request."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from uuid import UUID

from tools.module_release.contract import digest
from tools.row_model_profiles import load, require, uuid
from .authorization import BOOT, sha

API = "/api/trusted-human/v1/authorization"


def compact(value):
    """Jackson writes absent selectors as null and empty constraint collections."""
    if isinstance(value, dict):
        return {k: compact(v) for k, v in value.items() if v is not None and not (
            k in ("allowedDetailLevels", "allowedDataLabels", "requiredAmr", "resourceAttributes",
                  "capabilityRevisions") and v in ([], {}))}
    if isinstance(value, list):
        return [compact(v) for v in value]
    return value


def check_policy(plan, policy, version):
    bundle = plan["bundle"]
    expected = list(bundle["grants"])
    for step in plan["proposals"][:version-1]:
        expected.extend(step["members"])
    require(type(version) is int and 1 <= version <= len(plan["proposals"])+1
            and policy["version"] == version and policy["bundleId"] == bundle["bundleId"],
            "Versione o bundle estraneo")
    for key, items, field in (("capabilities", bundle["capabilities"], "capabilityId"),
                              ("grants", expected, "grantId")):
        def ordered(rows):
            return sorted(compact(rows), key=lambda r: r[field])
        require(ordered(policy[key]) == ordered(items), "Differenze in " + key)


def next_action(plan, db, iam, published=None):
    tenant, roles = plan["tenant"], plan["roles"]
    if not db or not iam or db.get("status") == "RETRY" or iam.get("status") == "RETRY":
        raise TimeoutError
    require(iam["issuer"] == plan["issuer"], "Issuer IAM diverso")
    if not set(roles.values()) <= set(iam["roles"]):
        raise TimeoutError
    if not plan["target"]:
        raise TimeoutError
    require(all(db[k] == v for k, v in plan["target"].items()), "Banca diversa dalla ricevuta D-213")
    known = {(e["descriptor"]["capabilityId"], e["descriptor"].get("revision", 1)): e for e in db["registered"]}
    require(len(known) == len(db["registered"]), "Registro duplicato")
    missing = []
    for row in plan["registrations"]:
        key = row["descriptor"]["capabilityId"]
        if (key, 1) not in known:
            missing.append(row)
        else:
            require(known[key, 1] == row, "Collisione nel registro " + key)
    active = db["active"]
    bundle = plan["bundle"]
    now = datetime.now(timezone.utc)
    if now < datetime.fromisoformat(bundle["publishedAt"].replace("Z", "+00:00")):
        raise TimeoutError
    require(now < datetime.fromisoformat(bundle["grants"][0]["validUntil"].replace("Z", "+00:00")),
            "Validità terminata")
    if active is None:
        if db["closed"] is not False or db["versions"]:
            raise TimeoutError
        require(not db["bindings"] and not db["roles"] and not db["proposals"], "Bootstrap non vergine")
        if iam["bootstrap"] is not True:
            raise TimeoutError
        if missing:
            return dict(action="REGISTER", path=API+"/capabilities", bodies=missing)
        if not db["drafts"]:
            return dict(action="CREATE_DRAFT", path=API+"/policies", body=bundle, sha256=plan["bundleSha256"])
        draft, = db["drafts"]
        require(draft["tenant"] == tenant and draft["base"] == "NONE" and draft["revision"] == 0
                and compact(draft["policy"]) == bundle, "Bozza diversa")
        return dict(action="HUMAN_PUBLISH", path=API+"/policies/"+uuid(draft["id"])+":publish",
                    headers={"If-Match": '"0"'}, body={}, sha256=plan["bundleSha256"])
    if missing or not db["closed"] or db["versions"] > active["version"]:
        raise TimeoutError
    require(db["closed"] is True and db["bindings"] == [dict(tenant=tenant, issuer=plan["issuer"],
            role=roles["amministratore"], revision=0)] and not db["drafts"], "Designazione o bozze discordanti")
    version = active["version"]
    check_policy(plan, active, version)
    require(version == db["versions"], "Storia inattesa")
    expected = [] if version == 1 else [dict(tenant=tenant, payload=plan["proposals"][0]["arguments"]["roleCatalogue"])]
    require(compact(db["roles"]) == expected, "Ruoli diversi")
    if iam["bootstrap"] is not False:
        return dict(action="REMOVE_TEMPORARY_SCOPE", scope=BOOT, client=plan["clients"]["human"])
    ref = bundle["bundleId"] + ":" + str(version)
    if published is not None:
        if not published or published.get("status") == "RETRY" or published["policy"]["version"] != version:
            raise TimeoutError
        require(published["policyRef"] == ref and compact(published["policy"]) == compact(active),
                "Lettura ACTIVE diversa")
    pending = [q for q in db["proposals"] if q["state"] != "EXPIRED"]
    if version > plan["confirmations"]:
        require(not pending, "Proposte residue")
        return dict(action="ALIGNED", policyRef=ref, grants=len(active["grants"]))
    step = plan["proposals"][version-1]
    change = step["arguments"]
    attempts = 0
    for proposal in db["proposals"]:
        if proposal["state"] == "EXPIRED" and proposal["base"] != ref:
            continue
        require(proposal["tenant"] == tenant and proposal["base"] == ref and compact(proposal["change"]) == change,
                "Proposta diversa dalla prossima attesa")
        check_policy(plan, proposal["policy"], version+1)
        if proposal["state"] == "EXPIRED":
            attempts += 1
    if pending:
        q, = pending
        require(q["state"] == "PENDING" and re.fullmatch("sha256:[a-f0-9]{64}", q["hash"]),
                "Proposta respinta o non valida")
        return dict(action="HUMAN_THS", policyRef=ref, revision=q["revision"], proposedHash=q["hash"],
                    path="/trusted-human/authorization/?proposal="+uuid(q["id"]), reason=change["reason"])
    # MCP requires UUID v4 syntax. Reuse the same key until the server records expiry.
    key = digest([ref, step["sha256"], attempts])
    return dict(action="PROPOSE", tool="authorization.permissions.propose", policyRef=ref,
                arguments=dict(change, commandKey=str(UUID(hex=key[:32], version=4))), sha256=step["sha256"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("iam", type=Path)
    parser.add_argument("--active", type=Path, help="Risposta amministrativa GET /policies/active")
    args = parser.parse_args(argv)
    try:
        batch = load(args.batch / "d213.json")
        path = args.batch / "authorization.json"
        raw = path.read_text(encoding="utf-8")
        require(sha(raw) == batch["access"]["files"][path.name], "Impronta del piano")
        db = load(args.snapshot)
        published = load(args.active) if args.active else {}
        result = next_action(json.loads(raw), db, load(args.iam), published)
    except (OSError, json.JSONDecodeError):
        print("RETRY", file=sys.stderr)
        return 75
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        print("Proiezioni discordanti o non valide", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
