"""Shared by the unprivileged workflows and the installed A2 verifier."""
from datetime import datetime, timezone, timedelta
import hashlib
import http.client
import json
import re
from urllib.parse import urlsplit


WORKFLOW = "mcp-module-release.yml"
READ = "ouf.updates.read"
CONFIRM = "ouf.updates.confirm"
MUTABLE = set(("scanRunRef observedAt lastSeenAt state proposalHash releasePlanHash releaseRunRef "
               "receiptRef challengeId decisionRef exceptionRef").split())


def require(ok, code):
    if not ok:
        raise ValueError(code)


def digest(value):
    data = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def proposal(notice):
    return digest({k: v for k, v in notice.items() if k not in MUTABLE})


def instant(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None, "TIME_REQUIRED")
    return parsed


def now():
    return datetime.now(timezone.utc)


def request(base, token, path, body=None, method=None):
    """No redirects, proxy inheritance, free origins or response logging."""
    url = urlsplit(base)
    require(url.scheme == "https" and url.hostname and not (url.username or url.query or url.fragment)
            and token and path.startswith("/"), "ENDPOINT_REQUIRED")
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=20)
    try:
        conn.request(method or ("GET" if body is None else "POST"), url.path.rstrip("/") + path,
                     None if body is None else json.dumps(body).encode(),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json",
                      "User-Agent": "ouf-updates"})
        reply = conn.getresponse()
        require(200 <= reply.status < 300, "UPSTREAM_FAILURE")
        raw = reply.read(8 * 1024 * 1024 + 1)
        require(len(raw) <= 8 * 1024 * 1024, "RESPONSE_LIMIT")
        return json.loads(raw) if raw else None
    finally:
        conn.close()


def permitted(policy, actor, permission):
    return (all(isinstance(actor.get(k), list) for k in ("externalRoleRefs", "scopes", "activeGrants"))
            and permission in (READ, CONFIRM) and actor.get("kind") == "HUMAN"
            and actor.get("verified") is True and bool(actor.get("subjectRef"))
            and actor.get("tenantId") == policy["tenantId"]
            and actor.get("issuer") == policy["issuer"]
            and policy["updateRoles"][permission] in actor.get("externalRoleRefs", [])
            and permission in actor.get("scopes", []) and permission in actor.get("activeGrants", [])
            and (permission == READ or actor.get("channel") == "THS"))


def authorize(policy, envelope, key, clock):
    # Only accept data read directly from the authenticated outbox.
    n, d = envelope["notice"], envelope["decision"]
    require(n["tenantId"] == policy["tenantId"] and n["installationRef"] == policy["installationRef"]
            and n["componentRef"] == policy["mcpInstance"] and n["workflowRef"] == WORKFLOW
            and n["sourceRepository"] == policy["repository"] and n["severity"] not in ("LOW", "INFO")
            and n["state"] in ("DISPATCH_PENDING", "RELEASE_RUNNING")
            and d["action"] == "CONFIRM_INSTALLATION" and d["revoked"] is False
            and d["decisionRef"] and d["decisionRef"] == n["decisionRef"]
            and all(n[k] == d[k] for k in ("noticeId", "revision", "proposalHash"))
            and n["proposalHash"] == proposal(n) and key == digest([n["noticeId"], n["revision"]])
            and instant(d["expiresAt"]) > clock and instant(n["candidateExpiresAt"]) > clock
            and permitted(policy, d["actor"], CONFIRM), "THS_DENIED")
    return n


def check_plan(n, plan):
    ci = plan["ci"]
    require(plan["operation"] == "module-release" and plan["module"] == "mcp"
            and plan["migrationMode"] == "none" and plan["rollback"] in ("AVAILABLE", "IF_DATABASE_UNCHANGED")
            and plan.get("migrations", []) == []
            and not {"sourcePlan", "mcp-retention-admin-032"} & plan.keys()
            and plan["oldImage"] == n["currentImageId"] and ci["imageId"] == n["targetImageId"]
            and plan["profileSha256"] == n["profileFingerprint"]
            and plan["oldFrameSha256"] == n["baselineFingerprint"]
            and ci["repository"] == n["sourceRepository"] and ci["sourceCommit"] == n["sourceCommit"]
            and ci["pullRequest"] == n["pullRequest"] and str(ci["runId"]) == n["ciRunRef"]
            and ci["artifactId"] == n["artifactId"] and ci["zipSha256"] == n["artifactSha256"]
            and "plan:" + digest(plan) in n["evidenceRefs"], "APPROVED_PLAN_DRIFT")


def verify_mandate(m, n, run, stamp, clock):
    """Authenticated owner response. Additional check only, never waive GitHub review."""
    expected = {k: n[k] for k in ("tenantId", "installationRef", "componentRef", "decisionRef",
                                  "proposalHash", "deployCommit", "workflowRef", "currentImageId", "targetImageId")}
    expected.update(contract="ouf.ths-release-mandate.v1", phases=["apply"], releaseRunRef=run,
                    releasePlanHash=stamp, revoked=False, expiresAt=m["expiresAt"])
    require(m == expected and instant(m["expiresAt"]) > clock, "MANDATE_DRIFT")


def verify_source(n, c, get, ci, proof, clock):
    if __package__:
        from tools.module_release.provenance import select_artifact, verify_tested_tree
    else:
        from module_release.provenance import select_artifact, verify_tested_tree
    require(ci["workflow"] == c["publisherWorkflow"], "CI_WORKFLOW_DRIFT")
    selected = select_artifact(ci, ci["runId"], ci["artifactId"], get, artifact_prefix=ci["artifactPrefix"])
    require(selected == ci, "ARTIFACT_CHANGED")
    artifact = get("/actions/artifacts/" + str(ci["artifactId"]))
    require(artifact["expired"] is False and instant(artifact["expires_at"]) > clock
            and artifact["digest"] == "sha256:" + ci["zipSha256"], "ARTIFACT_EXPIRED")
    verify_tested_tree(ci, proof, get)
    path = "/pulls/" + str(n["pullRequest"])
    pr = get(path)
    require(pr["head"]["sha"] == n["sourceCommit"] and pr["base"]["repo"]["full_name"] == c["repository"]
            and (pr["merged"] is True or (pr["state"] == "open" and not pr["draft"]
                 and proof.get("preMergeQualified") is True)), "PR_CHANGED")
    reviews = get(path + "/reviews?per_page=100")
    verdicts = {}
    require(len(reviews) < 100, "REVIEW_INCOMPLETE")
    for item in reviews:
        if item["commit_id"] == n["sourceCommit"] and item["state"] != "COMMENTED":
            verdicts[item["user"]["id"]] = item["state"]
    require("APPROVED" in verdicts.values() and "CHANGES_REQUESTED" not in verdicts.values(),
            "REVIEW_REQUIRED")


def consume(state, req, key, plan, config, owner, save, source_get):
    """Called under the executor lock after independent GitHub verification."""
    stamp = digest(plan)
    require(config.get("UPDATE_DISPATCH_ENABLED") is True and req["module"] == "mcp"
            and req["phase"] == "apply" and stamp == req["digest"]
            and re.fullmatch("[0-9a-f]{64}", key), "UPDATE_DISABLED")
    claim = state / ("update-" + key)
    require(not claim.exists(), "DECISION_CONSUMED")
    binding = dict(key=key, releaseRunRef=req["run"], releasePlanHash=stamp, deployCommit=req["commit"])
    envelope = owner("/release/authorize", binding)
    n = authorize(config, envelope, key, now())
    require(n["state"] == "RELEASE_RUNNING" and n["releaseRunRef"] == req["run"]
            and n["deployCommit"] == req["commit"], "RUN_DRIFT")
    check_plan(n, plan)
    verify_source(n, config, source_get, plan["ci"], {"testedCommit": n["testedCommit"],
                  "preMergeQualified": config.get("preMergeQualified") is True}, now())
    if config.get("THS_RELEASE_MANDATE_ENABLED") is True:
        verify_mandate(envelope["mandate"], n, req["run"], stamp, now())
    binding.update(decisionRef=n["decisionRef"], proposalHash=n["proposalHash"])
    # Write-ahead intent. No effect until the owner's atomic confirmation.
    # A timeout here leaves a recoverable, unstarted run, never a second apply.
    save(claim, binding)
    require(owner("/release/consume", binding) == dict(binding, consumed=True), "CONSUMPTION_DENIED")


def due(schedule, clock):
    hours = schedule.get("intervalHours", 168)
    require(type(hours) is int and 24 <= hours <= 2160, "INTERVAL_INVALID")
    last = schedule.get("lastSuccessAt")
    return (not schedule.get("inProgress") and
            (bool(schedule.get("reservationRef")) or not last or clock >= instant(last) + timedelta(hours=hours)))
