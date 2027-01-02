"""Authorization actions from private projections. The CLI only emits the next action."""
import argparse
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
import math
import os
import tempfile
import time
import json
from pathlib import Path
import re
import sys
from uuid import UUID

from tools.module_release.contract import digest
from tools.row_model_profiles import load, require, uuid
from . import permission
from .authorization import ADMIN, BOOT, BOOT_CLIENT, POLICY_ENTRIES, sha, validity

API = "/api/trusted-human/v1/authorization"
CARDS = API + "/permission-proposals"
POLICY_COUNT_TEXT = "undici" if POLICY_ENTRIES == 11 else str(POLICY_ENTRIES)


def http_result(code, retry_after=None):
    if 500 <= code < 600 or code in (408, 425, 429) or (code >= 400 and retry_after is not None):
        error = TimeoutError()
        error.retry_after = retry_after
        raise error


def delay(value, now):
    try:
        raw = str(value).strip()
        if re.fullmatch("[0-9]+", raw):
            seconds = int(raw)
            return max(1, seconds) if seconds < 2**52 else 5
        return max(1, math.ceil(parsedate_to_datetime(raw).timestamp() - now))
    except (ValueError, TypeError, OverflowError, OSError, IndexError):
        return 5


@contextmanager
def wait_budget(path, now=None):
    """Keep the original start and cumulative wait across process restarts."""
    clock = time.time if now is None else lambda: now
    start = math.ceil(clock())
    budget = load(path) if path.exists() else dict(start=start, waited=0, resume=0)
    if clock() < budget["resume"]:
        raise TimeoutError
    try:
        yield
    except OSError as exc:
        at = math.ceil(clock())
        seconds = delay(getattr(exc, "retry_after", None), at)
        budget.update(waited=budget["waited"]+seconds, resume=at+seconds)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as stream:
            json.dump(budget, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(stream.name, path)
        raise


def projection(data):
    if isinstance(data, dict) and type(data.get("status")) is int:
        code = data["status"]
        headers = data.get("headers") if isinstance(data.get("headers"), dict) else {}
        http_result(code, headers.get("Retry-After", headers.get("retry-after")))
        if code == 409 and data.get("body", {}).get("code") == "AUTH_ACTIVE_CHANGED_NEW_PROPOSAL_REQUIRED":
            return dict(state="SUPERSEDED")
        require(200 <= code < 300, "Risposta amministrativa non valida")
        return data["body"]
    return data


def compact(value):
    """Jackson writes absent selectors as null and empty constraint collections."""
    if isinstance(value, dict):
        empty = ("allowedDetailLevels", "allowedDataLabels", "requiredAmr", "resourceAttributes",
                 "capabilityRevisions")
        result = {}
        for key, item in value.items():
            if item is None or (key in empty and item in ([], {})):
                continue
            if key == "resourceAttributes":
                result[key] = item  # Attribute names are data, even when named validFrom.
            elif key in ("validFrom", "publishedAt") or (key == "validUntil" and item != permission.UNTIL_REVOKED):
                result[key] = permission.stamp(item)
            else:
                result[key] = compact(item)
        return result
    if isinstance(value, list):
        return [compact(v) for v in value]
    return value


def check_policy(plan, policy, version):
    bundle = plan["bundle"]
    card, = plan["proposals"]
    expected = bundle["grants"] + (card["members"] if version == 2 else [])
    require(type(version) is int and version in (1, 2)
            and policy["version"] == version and policy["bundleId"] == bundle["bundleId"],
            "Versione o bundle estraneo")
    for key, items, field in (("capabilities", bundle["capabilities"], "capabilityId"),
                              ("grants", expected, "grantId")):
        def ordered(rows):
            return sorted(compact(rows), key=lambda r: r[field])
        require(ordered(policy[key]) == ordered(items), "Differenze in " + key)


def card_key(ref, step, previous):
    key = digest([ref, step["sha256"], previous])
    return str(UUID(hex=key[:32], version=4))


def next_action(plan, db, iam, published=None, status=None, prepare_after=None):
    db, iam, published, status = map(projection, (db, iam, published, status))
    tenant, roles = plan["tenant"], plan["roles"]
    if (not db or not iam or not iam.get("issuer") or not iam.get("roles")
            or type(iam.get("bootstrap")) is not bool or db.get("status") == "RETRY" or iam.get("status") == "RETRY"):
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
    if time.time_ns() < permission.instant(validity(plan)):
        raise TimeoutError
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
                and compact(draft["policy"]) == compact(bundle), "Bozza diversa")
        return dict(action="HUMAN_PUBLISH", path=API+"/policies/"+uuid(draft["id"])+":publish",
                    headers={"If-Match": '"0"'}, body={}, sha256=plan["bundleSha256"])
    if missing or not db["closed"] or db["versions"] > active["version"]:
        raise TimeoutError
    require(db["closed"] is True and db["bindings"] == [dict(tenant=tenant, issuer=plan["issuer"],
            role=roles["amministratore"], revision=0)] and not db["drafts"], "Designazione o bozze discordanti")
    version = active["version"]
    check_policy(plan, active, version)
    require(version == db["versions"], "Storia inattesa")
    step, = plan["proposals"]
    change = step["arguments"]
    require(change["operation"] == "INSTALL_CSV_POLICY" and len(change["entries"]) == POLICY_ENTRIES
            and digest(change) == step["sha256"], "Scheda CSV non valida")
    catalogue, = [e["roleCatalogue"] for e in change["entries"] if e["operation"] == "REPLACE_ROLES"]
    expected = [] if version == 1 else [dict(tenant=tenant, payload=catalogue)]
    require(compact(db["roles"]) == compact(expected), "Ruoli diversi")
    if iam["bootstrap"] is not False:
        return dict(action="REMOVE_TEMPORARY_SCOPE", scope=BOOT, client=plan["clients"][BOOT_CLIENT])
    if type(iam.get("bootstrapSessionClosed")) is not bool:
        raise TimeoutError
    if not iam["bootstrapSessionClosed"]:
        return dict(action="CLOSE_BOOTSTRAP_SESSION", client=plan["clients"][BOOT_CLIENT])
    ref = bundle["bundleId"] + ":" + str(version)
    if published is not None:
        if not published or published.get("status") == "RETRY" or published["policy"]["version"] != version:
            raise TimeoutError
        require(published["policyRef"] == ref and compact(published["policy"]) == compact(active),
                "Lettura ACTIVE diversa")
    base = bundle["bundleId"] + ":1"
    history = db["proposals"]
    for previous in history[:-1]:
        require(previous["tenant"] == tenant and previous["base"] == base
                and previous["state"] in ("REJECTED", "EXPIRED")
                and previous["change"]["operation"] == change["operation"], "Storia delle proposte discordante")
    if status and status.get("state") == "SUPERSEDED" and not history:
        return dict(action="NEW_PREPARATION_REQUIRED")
    if history:
        q = history[-1]
        ident = uuid(q["id"])
        require(q["tenant"] == tenant and q["base"] == base
                and q["change"]["operation"] == change["operation"], "Proposta estranea")
        if status is None:
            return dict(action="READ_PROPOSAL", method="GET", path=CARDS+"/"+ident)
        if not status or status.get("status") == "RETRY":
            raise TimeoutError
        if status.get("state") == "SUPERSEDED":
            return dict(action="NEW_PREPARATION_REQUIRED", proposalId=ident)
        require(status["proposalId"] == ident, "Ricevuta estranea")
        if status["state"] != q["state"] or status["revision"] != q["revision"]:
            raise TimeoutError
        if q["state"] in ("PENDING", "PUBLISHED"):
            prior = history[-2]["id"] if len(history) > 1 else None
            require(q["key"] == card_key(base, step, prior), "Chiave proposta diversa")
            require(compact(q["change"]) == compact(change) and re.fullmatch("sha256:[a-f0-9]{64}", q["hash"]),
                    "Scheda diversa")
            check_policy(plan, q["policy"], 2)
            if q["state"] == "PUBLISHED":
                if version != 2 or not published:
                    raise TimeoutError
                require(status["finalPolicyRef"] == ref, "Pubblicazione diversa")
                return dict(action="ALIGNED", policyRef=ref, grants=len(active["grants"]))
            require(version == 1 and status["approvalPath"] ==
                    plan["publicOrigin"]+"/trusted-human/authorization/?proposal="+ident, "Percorso THS diverso")
            return dict(action="HUMAN_THS", policyRef=ref, revision=q["revision"], proposedHash=q["hash"],
                        approvalPath=status["approvalPath"])
        require(q["state"] in ("REJECTED", "EXPIRED"), "Stato inatteso")
        if prepare_after != ident:
            if q["state"] == "REJECTED" and status.get("reviewOutcome") == "CHANGES_REQUESTED":
                feedback = status["feedback"]
                require(type(feedback["entry"]) is int and 1 <= feedback["entry"] <= len(change["entries"])
                        and isinstance(feedback["comment"], str), "Riscontro non valido")
                return dict(action="CHANGES_REQUESTED", proposalId=ident,
                            untrustedFeedback=dict(entry=feedback["entry"], comment=feedback["comment"]))
            return dict(action="NEW_PREPARATION_REQUIRED", proposalId=ident)
    elif status or prepare_after:
        raise TimeoutError
    if version != 1:
        raise TimeoutError
    return prepare(ref, step, prepare_after)


def prepare(ref, step, previous):
    return dict(action="PREPARE", method="POST", path=CARDS, policyRef=ref,
                headers={"Idempotency-Key": card_key(ref, step, previous)},
                body={"Arguments": step["arguments"]}, sha256=step["sha256"])


def administrative(action, origin, bearer, send):
    """Use the caller's verified transport. No THS decision endpoint is callable."""
    method, path = action["method"], action["path"]
    require((method == "POST" and path == CARDS) or
            (method == "GET" and (path == API+"/policies/active" or
             path.startswith(CARDS+"/") and uuid(path[len(CARDS)+1:]))), "Rotta amministrativa")
    headers = bearer([ADMIN]) | action.get("headers", {})
    response = send(origin+path, method, headers=headers, json=action.get("body"))
    http_result(response.status_code, response.headers.get("Retry-After"))
    try:
        body = response.json()
    except ValueError:
        raise TimeoutError from None
    return projection(dict(status=response.status_code, body=body))


def advance(plan, snapshot, iam, request, *, check=False, prepare_after=None):
    """Reread the database before retrying an uncertain POST, then use GET by ID."""
    db = snapshot()
    active = {}
    if (db and db.get("active") and iam and iam.get("bootstrap") is False
            and iam.get("bootstrapSessionClosed") is True):
        active = request(dict(method="GET", path=API+"/policies/active"))
    action = next_action(plan, db, iam, active, prepare_after=prepare_after)
    if action["action"] == "READ_PROPOSAL":
        status = request(action)
        action = next_action(plan, db, iam, active, status, prepare_after)
    if action["action"] == "PREPARE" and not check:
        receipt = request(action)
        if receipt.get("state") == "SUPERSEDED":
            return dict(action="NEW_PREPARATION_REQUIRED")
        ident = uuid(receipt["proposalId"])
        current = request(dict(method="GET", path=CARDS+"/"+ident))
        db = snapshot()
        if not db["proposals"] or db["proposals"][-1]["id"] != ident:
            raise TimeoutError
        return next_action(plan, db, iam, active, current)
    return action


def read_iam(path):
    try:
        data = load(path)
    except FileNotFoundError:
        raise TimeoutError from None
    if isinstance(data, dict) and data.get("status") in (404, "UNAVAILABLE"):
        raise TimeoutError
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("iam", type=Path)
    parser.add_argument("--active", type=Path, help="Risposta amministrativa GET /policies/active")
    parser.add_argument("--status", type=Path, help="Risposta GET della scheda")
    parser.add_argument("--prepare-after", help="ID della scheda conclusa da sostituire")
    parser.add_argument("--journal", type=Path)
    args = parser.parse_args(argv)
    try:
        batch = load(args.batch / "d213.json")
        path = args.batch / "authorization.json"
        raw = path.read_text(encoding="utf-8")
        require(sha(raw) == batch["access"]["files"][path.name], "Impronta del piano")
        with wait_budget(args.journal or args.snapshot.with_name(args.snapshot.name+".wait")):
            result = next_action(json.loads(raw), load(args.snapshot), read_iam(args.iam),
                                 load(args.active) if args.active else {},
                                 load(args.status) if args.status else None, args.prepare_after)
    except (OSError, json.JSONDecodeError):
        print("RETRY", file=sys.stderr)
        return 75
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        print("Proiezioni discordanti o non valide", file=sys.stderr)
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
