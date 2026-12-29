"""Verify publisher coordinates using a reader bound to the approved repository."""
from datetime import datetime
from urllib.parse import quote

from .contract import NAME, SEMANTIC_SCHEMA, SHA, matches, require, validate_vertical_mock_ci


def _matches_pr_head(pr, ci):
    head = pr.get("head") or {}
    return head.get("sha") == ci["sourceCommit"] and (
        "sourceBranch" not in ci or head.get("ref") == ci["sourceBranch"])


def _approved_pr(run, ci, get, *, tested_head):
    number = ci["pullRequest"]
    listed = run.get("pull_requests")
    if not isinstance(listed, list):
        return False
    if listed:
        pr = next((pr for pr in listed if pr["number"] == number), {})
        if _matches_pr_head(pr, ci):
            return True
        # GitHub shows the current head, not the tested one. A later push does not withdraw an
        # approved version, as long as its commit still belongs to the same PR and branch.
        ref = (pr.get("head") or {}).get("ref")
        return (ref is not None and ref == run.get("head_branch") == ci.get("sourceBranch", ref)
                and any(p["number"] == number for p in get(f"/commits/{ci['sourceCommit']}/pulls")))

    # GitHub can return an empty PR list after merge. Require a branch used by only one PR.
    repo = ci["repository"]
    source = ci["sourceCommit"]
    pr = get(f"/pulls/{number}")
    if not (pr.get("number") == number and pr.get("merged") is True
            and _matches_pr_head(pr, ci)
            and all(((pr.get(side) or {}).get("repo") or {}).get("full_name") == repo
                    for side in ("head", "base"))):
        return False
    branch = pr["head"].get("ref")
    if not branch or run.get("head_branch") != branch or (not tested_head and run["head_sha"] != source):
        return False
    try:
        created = datetime.fromisoformat(run.get("created_at", "").replace("Z", "+00:00"))
        merged = datetime.fromisoformat(pr.get("merged_at", "").replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return False
    if created.tzinfo is None or merged.tzinfo is None or created > merged:
        return False

    owner = repo.split("/", 1)[0]
    candidates = get(f"/pulls?state=all&head={owner}:{quote(branch, safe='')}&per_page=100")
    if not isinstance(candidates, list) or len(candidates) != 1:
        return False
    candidate = candidates[0]
    head = candidate.get("head") or {}
    return (candidate.get("number") == number and head.get("sha") == source
            and (head.get("repo") or {}).get("full_name") == repo)


def select_artifact(ci, run_id, artifact_id, get, *, artifact_prefix):
    repo = ci["repository"]
    run = get(f"/actions/runs/{run_id}")
    mcp = ci.get("publisherFormat") == "acquisition-mcp"
    heads = {ci["sourceCommit"]}
    if mcp:
        heads.add(ci["publisherCommit"])
    # Bind a tested merge head to the commit inside the verified Java CI ZIP.
    tested_head = ci.get("manifestSchema") == SEMANTIC_SCHEMA or ("artifactPrefix" in ci and not mcp)
    head = run["head_sha"]
    require(run["id"] == run_id and run["status"] == "completed" and run["conclusion"] == "success"
            and run["event"] == "pull_request" and run["path"] == ".github/workflows/" + ci["workflow"]
            and (head in heads or (tested_head and matches(r"[a-f0-9]{40}", head)))
            and run["repository"]["full_name"] == repo
            and run["head_repository"]["full_name"] == repo
            and _approved_pr(run, ci, get, tested_head=tested_head), "SUCCESSFUL_APPROVED_PR_RUN_REQUIRED")
    artifact = get(f"/actions/artifacts/{artifact_id}")
    require(artifact["id"] == artifact_id and artifact["expired"] is False
            and artifact["workflow_run"]["id"] == run_id and artifact["workflow_run"]["head_sha"] == run["head_sha"]
            and artifact["name"] == f"{artifact_prefix}-{run_id}" and
            matches("sha256:" + SHA, artifact["digest"]), "CI_ARTIFACT_CHANGED")
    if (mcp or tested_head) and run["run_attempt"] > 1:
        created = datetime.fromisoformat(artifact["created_at"].replace("Z", "+00:00"))
        started = datetime.fromisoformat(run["run_started_at"].replace("Z", "+00:00"))
        require(created >= started, "ARTIFACT_ATTEMPT_CHANGED")
    selected = dict(ci, runId=run_id, runAttempt=run["run_attempt"], artifactId=artifact_id,
                    zipSha256=artifact["digest"][7:])
    if tested_head:
        selected["runHead"] = head
    return selected


def verify_tested_tree(ci, receipt, get):
    tested = receipt["testedCommit"]
    tested_head = ci.get("manifestSchema") == SEMANTIC_SCHEMA or ("artifactPrefix" in ci and not ci.get("publisherFormat"))
    if tested_head:
        require(ci["runHead"] in (ci["sourceCommit"], tested), "TESTED_RUN_CHANGED")
    commit = get("/git/commits/" + tested)
    require(commit["sha"] == tested and commit["tree"]["sha"] == ci["sourceTree"] and
            (tested == ci["sourceCommit"] or
             any(p["sha"] == ci["sourceCommit"] for p in commit["parents"])), "TESTED_TREE_CHANGED")
    if ci.get("publisherFormat") == "acquisition-mcp" or tested_head:
        source = get("/git/commits/" + ci["sourceCommit"]) if tested != ci["sourceCommit"] else commit
        require(source["sha"] == ci["sourceCommit"] and source["tree"]["sha"] == ci["sourceTree"],
                "SOURCE_TREE_CHANGED")


LEGACY_MODULES = ("udp", "ingestion", "vertical-mock")
GATEWAY_MODULES = ("gateway-authority", "gateway-iam-adapter", "gateway-source-api", "gateway-analysis-batch")
PINNED_MODULES = (*LEGACY_MODULES, *GATEWAY_MODULES)
PUBLISHER_RECEIPT_MODULES = ("vertical-mock", *GATEWAY_MODULES)


def validate_transport_publisher(profile):
    spec = profile["ci"]
    if profile.get("module") == "vertical-mock":
        validate_vertical_mock_ci(spec)
        require("migrationsField" not in profile, "VERTICAL_MOCK_MIGRATION_PROFILE")
    else:
        require(spec.get("artifactPrefix") == "gateway-authority-image"
                and spec.get("workflow") == "ci.yml" and matches(NAME, spec.get("manifestSchema"))
                and type(spec.get("pullRequest")) is int and spec["pullRequest"] > 0
                and "publisherFormat" not in spec and "migrationsField" not in profile,
                "GATEWAY_PUBLISHER_PINS_REQUIRED")
