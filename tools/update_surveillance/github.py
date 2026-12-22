"""GitHub operations. Source repositories and edits come exclusively from site policy."""
import base64
import re
from urllib.parse import quote

from .core import WORKFLOW, check_plan, digest, instant, require, verify_source


def repository(api, name):
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", name) and ".." not in name, "REPOSITORY_REQUIRED")
    return lambda path, *args: api("/repos/" + name + path, *args)


def branch_head(get, branch):
    item = get("/branches/" + quote(branch, safe=""))
    require(item["protected"] is True and item["name"] == branch, "PROTECTED_REF_DRIFT")
    return item["commit"]["sha"]


def qualify(n, c, api, clock):
    require(n["workflowRef"] == WORKFLOW and n["componentRef"] == c["mcpInstance"]
            and n["sourceRepository"] == c["repository"] and instant(n["candidateExpiresAt"]) > clock,
            "CANDIDATE_EXPIRED")
    deploy = repository(api, c["deploy"])
    require(branch_head(deploy, c["branch"]) == n["deployCommit"], "PROTECTED_REF_DRIFT")
    get = repository(api, c["repository"])
    proof = c["proofs"][n["dedupKey"]]
    plan = proof["plan"]
    check_plan(n, plan)
    require(proof["recovery"] == dict(planSha256=digest(plan), status="RECOVERED",
                                      imageId=n["currentImageId"], ready=True)
            and "recovery:" + digest(proof["recovery"]) in n["evidenceRefs"]
            and proof["testedCommit"] == n["testedCommit"]
            and proof["effects"] == {k: n[k] for k in ("expectedImpact", "serviceInterruption",
                "migrationSummary", "compatibility", "recoveryStrategy")}, "RECOVERY_UNPROVEN")
    ci = plan["ci"]
    verify_source(n, c, get, ci, proof, clock)


def ensure_pr(api, c, issue, edit):
    """Single exact substitution on a protected base. Resume after lost ref, PUT or PR response."""
    get = repository(api, c["repository"])
    branch = c["branch"]
    base = branch_head(get, branch)
    path = edit["path"]
    require(path in c["manifests"] and re.fullmatch(r"[\w./-]+", path)
            and not path.startswith(("/", ".")) and ".." not in path and edit["before"]
            and edit["before"] != edit["after"], "EDIT_DENIED")
    key = digest([issue["dedupKey"], edit])
    ref = "updates/" + key
    head = quote(c["repository"].split("/")[0] + ":" + ref, safe="")
    prs = get("/pulls?state=all&head=" + head)
    if prs:
        require(len(prs) == 1 and prs[0]["base"]["ref"] == branch, "PR_CONFLICT")
        return prs[0]["number"]
    endpoint = "/contents/" + path
    refs = get("/git/matching-refs/heads/" + ref)
    if refs:
        require(len(refs) == 1 and refs[0]["ref"] == "refs/heads/" + ref, "BRANCH_CONFLICT")
        ancestry = get("/compare/" + base + "..." + quote(ref, safe=""))
        require(ancestry["ahead_by"] in (0, 1), "DIFF_DRIFT")
        base = ancestry["merge_base_commit"]["sha"]
        require(re.fullmatch("[0-9a-f]{40}", base), "BASE_DRIFT")
    original = get(endpoint + "?ref=" + base)
    data = base64.b64decode(original["content"]).decode()
    require(original["sha"] == edit["blob"] and data.count(edit["before"]) == 1, "MANIFEST_DRIFT")
    updated = data.replace(edit["before"], edit["after"])
    if not refs:
        get("/git/refs", {"ref": "refs/heads/" + ref, "sha": base})
    current = get(endpoint + "?ref=" + quote(ref, safe=""))
    if current["sha"] == original["sha"]:
        get(endpoint, dict(message="Update " + key, branch=ref, sha=original["sha"],
                           content=base64.b64encode(updated.encode()).decode()), "PUT")
    else:
        require(base64.b64decode(current["content"]).decode() == updated, "BRANCH_DRIFT")
    comparison = get("/compare/" + base + "..." + quote(ref, safe=""))
    require(comparison["ahead_by"] == 1 and comparison["behind_by"] == 0
            and [f["filename"] for f in comparison["files"]] == [path], "DIFF_DRIFT")
    body = ("Avviso " + issue["noticeId"] + " (" + issue["severity"] + "). " + issue["type"]
            + "\nFile: " + path + "\nEvidenze: " + digest(issue["evidenceRefs"])
            + "\nRichiede CI, review, verifica in esercizio e controllo push su runner self-hosted prima del merge.")
    return get("/pulls", dict(head=ref, base=branch, title="Update " + key[:12], body=body))["number"]
