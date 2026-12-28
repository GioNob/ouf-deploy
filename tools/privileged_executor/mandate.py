"""Closed request envelope. Only the installed policy and GitHub can grant authority."""
import hashlib
import http.client
import json
import re
import time
from pathlib import Path
from urllib.parse import quote


class Held(Exception):
    """A public, value-free denial code."""


def need(condition, code):
    if not condition:
        raise Held(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def hex64(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


PHASES = ("plan", "apply", "sign", "migrate")
WORKFLOW = ".github/workflows/semantic-a2-cutover.yml"
# The operator publishes this private window once for both D-107 releases.
R3_WINDOW_PATH = Path("/etc/ouf/r3-release-window.json")
R3_WINDOW_SCHEMA = "ouf.semantic-provider-quota-window.v1"


def r3_window(expected=None):
    from store import trusted

    def unique_fields(pairs):
        fields = dict(pairs)
        need(len(fields) == len(pairs), "R3_WINDOW_UNPROVEN")
        return fields

    try:
        with trusted(R3_WINDOW_PATH, private=True).open("rb") as stream:
            raw = stream.read(4097)
        need(0 < len(raw) <= 4096, "R3_WINDOW_UNPROVEN")
        window = json.loads(raw, object_pairs_hook=unique_fields)
    except (Held, OSError, ValueError, RecursionError):
        raise Held("R3_WINDOW_UNPROVEN") from None
    need(type(window) is dict and window.keys() == {"schema", "opensAt", "closesAt"}
         and window["schema"] == R3_WINDOW_SCHEMA and type(window["opensAt"]) is int
         and type(window["closesAt"]) is int and 0 < window["opensAt"] < window["closesAt"], "R3_WINDOW_UNPROVEN")
    window["sha256"] = hashlib.sha256(raw).hexdigest()
    need(expected is None or expected == window, "R3_WINDOW_DRIFT")
    return window


def check_r3_window(expected=None):
    window = r3_window(expected)
    now = time.time()
    need(window["opensAt"] <= now < window["closesAt"], "R3_WINDOW_CLOSED")
    return window["closesAt"] - now


def module_workflow(module):
    return f".github/workflows/{module}-module-release.yml"


def validate(req, policy):
    common = {"commit", "run", "attempt", "phase", "digest"}
    if "generation" in policy.get("modules", {}).get("semantic", {}):
        # The profile supplies DB bindings only. A generic module approval
        # must never bypass the R3 pair or migrate the retained database.
        need(req.get("operation") != "semantic-database-migration"
             and not (req.get("operation") in ("module-release", "module-install")
                      and req.get("module") == "semantic"), "SEMANTIC_R3_REQUIRED")
        if "direction" in req:
            need(req.get("release") == "next" and req.get("queue") == "empty", "SEMANTIC_R3_REQUIRED")
    if req.get("operation") == "module-release":
        need(set(req) == common | {"operation", "module"} and isinstance(req["module"], str)
             and req["module"] in policy["modules"] and (req["phase"] in ("plan", "apply", "migrate")
             or (req["module"] == "mcp" and req["phase"] in ("mcp-retention-admin-032", "analysis-retention-once")
                 and "retentionAdmin032" in policy["modules"]["mcp"]["migration"])
             or (req["phase"] == "rollback" and ({"database", "flyway"}.intersection(
                 policy["modules"][req["module"]]["migration"]) or reviewed_return_allowed(policy["modules"][req["module"]])))),
             "MODULE_REQUEST_SCOPE")
    elif req.get("operation") == "module-install":
        from module_release.install_contract import valid_request
        if "windowRun" in req:
            from d213 import ORDINARY
            need(req.get("module") in ORDINARY and req.get("phase") in ("plan", "apply")
                 and "resumePlan" not in req and isinstance(req["windowRun"], str)
                 and re.fullmatch("[1-9][0-9]{0,19}", req["windowRun"]) and req["windowRun"] != req["run"],
                 "WINDOW_REQUEST_SCOPE")
            common.add("windowRun")
        need(valid_request(req, policy, common), "MODULE_INSTALL_REQUEST_SCOPE")
    elif req.get("operation") == "d213-databases":
        need(set(req) == common | {"operation", "until"} and req["phase"] in ("plan", "apply", "bootstrap")
             and "d213" in policy, "D213_DATABASE_SCOPE")
    elif req.get("operation") in ("semantic-database-migration", "source-api-quota"):
        profile, code = DATABASE_REQUESTS[req["operation"]]
        need(set(req) == common | {"operation"} and req["phase"] in ("plan", "apply") and profile in policy, code)
    elif req.get("operation") == "gateway-release":
        from gateway_policy import valid_request
        need("gateway" in policy and valid_request(req, common), "GATEWAY_REQUEST_SCOPE")
    elif req.get("operation") == "apisix-runtime-key":
        from gateway_policy import valid_profile, valid_start_key
        gateway = policy.get("gateway")
        phase = req.get("phase")
        fields = common | {"operation"}
        if phase == "return":
            fields = fields | {"releaseRun"}
            need(isinstance(req.get("releaseRun"), str)
                 and re.fullmatch("[1-9][0-9]{0,19}", req["releaseRun"])
                 and req["releaseRun"] != req.get("run"), "APISIX_KEY_REQUEST_SCOPE")
        need(set(req) == fields and phase in ("plan", "apply", "verify", "return")
             and valid_profile(gateway) and valid_start_key(gateway["values"]), "APISIX_KEY_REQUEST_SCOPE")
    elif req.get("operation") == "seaweedfs-cert-renewal":
        need(set(req) == common | {"operation"} and req["phase"] == "apply"
             and req["digest"] == intent(req), "CERT_RENEWAL_REQUEST_SCOPE")
    else:
        if req.get("operation") == "vertical-mock-admin":
            from vertical_mock_admin import validate_request
            validate_request(req, common)
        else:
            fields = cutover_request_fields(req, common)
            if "windowRun" in req:
                need(req.get("direction") == "forward" and req.get("release") == "next"
                     and req.get("queue") == "empty" and "confirmNoReturn" not in req
                     and policy.get("modules", {}).get("semantic", {}).get("generation", {}).get("mode") == "new"
                     and isinstance(req["windowRun"], str) and re.fullmatch("[1-9][0-9]{0,19}", req["windowRun"])
                     and req["windowRun"] != req["run"], "WINDOW_REQUEST_SCOPE")
                fields.add("windowRun")
            need(set(req) == fields
                 and req["phase"] in PHASES
                 and req["direction"] in ("forward", "return", "compensate", PROBE_RETRY) and req["queue"] in ("empty", "inventory")
                 and (req["phase"] != "migrate" or req["direction"] == "forward"), "REQUEST_FIELDS")
    need(req["attempt"] == "1"
         and re.fullmatch("[1-9][0-9]{0,19}", req["run"])
         and re.fullmatch("[0-9a-f]{40}", req["commit"]) and req["commit"] == policy["commit"]
         and hex64(req["digest"]), "MANDATE_SCOPE")
    if req["phase"] == "plan":
        need(req["digest"] == intent(req), "PLAN_INTENT_DRIFT")


def intent(req):
    return digest({k: v for k, v in req.items() if k not in ("phase", "digest")})


def github_reader(repo, token):
    need(re.fullmatch(r"[\w.-]+/[\w.-]+", repo) and re.fullmatch(r"[A-Za-z0-9_.-]{1,4095}", token),
         "API_CREDENTIAL")

    def get(endpoint):
        # Fixed TLS origin, no redirects, proxy configuration or caller-supplied URL.
        conn = http.client.HTTPSConnection("api.github.com", timeout=10)
        try:
            conn.request("GET", "/repos/" + repo + endpoint, headers={
                "Authorization": "Bearer " + token, "User-Agent": "ouf-a2-executor",
                "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
            response = conn.getresponse()
            data = response.read(2**20 + 1)
            need(response.status == 200 and len(data) <= 2**20, "GITHUB_READ_UNPROVEN")
            if endpoint.startswith("/pulls?") or (endpoint.startswith("/commits/") and endpoint.endswith("/pulls")):
                need('rel="next"' not in (response.getheader("Link") or ""), "GITHUB_READ_UNPROVEN")
            return json.loads(data)
        finally:
            conn.close()
    return get


def install_execution(req, runner, job_id, review):
    """Private correlation with the native phase review, separate from the host pin."""
    return {"runId": req["run"], "runAttempt": req["attempt"], "phase": req["phase"],
            "runnerName": runner, "jobId": job_id, "reviewRef": review}


def install_host(req, policy, runner, state):
    """The runner name is an A2 policy fact. Keep it across fresh recovery runs."""
    from store import read

    host = {"repositoryId": policy["repositoryId"], "runnerName": runner,
            "commit": req["commit"], "module": req["module"]}
    phase = req["phase"]
    original = req["digest"] if phase == "rollback" else req.get("resumePlan")
    if original:
        record = state / ("install-host-" + original)
        need(record.is_file() and read(record) == host, "MODULE_INSTALL_HOST_DRIFT")
    if phase == "apply":
        directory = state / req["run"]
        record = state / ("install-host-" + req["digest"])
        need(all((directory / name).is_file() for name in ("plan.host", "plan.review", "plan.execution", "plan")),
             "MODULE_INSTALL_HOST_DRIFT")
        proposal = read(directory / "plan")
        planned = dict(req, phase="plan", digest=intent(req))
        review = read(directory / "plan.review")
        execution = read(directory / "plan.execution")
        need(read(directory / "plan.host") == host
             and review["request"] == planned and hex64(review.get("review"))
             and type(execution) is dict and type(execution.get("jobId")) is int and execution["jobId"] > 0
             and execution == install_execution(planned, runner, execution["jobId"], review["review"])
             and proposal.get("status") == "PLANNED"
             and proposal.get("planSha256") == req["digest"] == digest(proposal["plan"])
             and (not original or original == req["digest"])
             and (not (directory / "apply.review").exists() or record.is_file())
             and (not record.exists() or read(record) == host), "MODULE_INSTALL_HOST_DRIFT")
    return host


def gateway_retry(directory, req, review, index):
    from store import read
    phase = req["phase"]
    prefix = "gateway." + phase
    pending = directory / (prefix + ".retry")
    record = directory / (prefix + ".review")
    if phase in ("apply", "return") and record.is_file():
        head = directory.parent / "gateway-head"
        current = read(head) if head.is_file() else None
        resumable = current == dict(status="PENDING", run=req["run"], phase=phase)
        if not resumable and phase == "apply" and (directory / "gateway.snapshot").is_file():
            snapshot = read(directory / "gateway.snapshot")
            result = directory / "gateway.apply.result"
            not_started = (current == snapshot["parent"] and not any(directory.glob("gateway.apply.*.intent"))
                           and not (directory / "gateway.apply.held").exists() and not result.exists())
            completed = (current is not None and current["status"] == "APPLIED" and current["run"] == req["run"]
                         and result.is_file() and read(result) == current)
            resumable = ("returnBaseline" in snapshot and "beforeRaw" in snapshot
                         and digest(snapshot) == req["digest"] and (not_started or completed)
                         and not (directory / "gateway.apply.failure").exists())
        need(read(record) == dict(request=req, review=review)
             and read(directory / "approvals") == [phase] and index == 1 and resumable,
             "GATEWAY_RETRY_DRIFT")
        return True
    if not pending.is_file():
        return False
    phases = [] if phase == "plan" else [phase]
    need(read(pending) == dict(status="RETRY", request=req, review=review)
         and read(directory / "approvals") == phases and len(phases) == index
         and not any((directory / (prefix + suffix)).exists() for suffix in (".review", ".held", ".result"))
         and not (directory / "gateway.snapshot").exists(), "GATEWAY_RETRY_DRIFT")
    return True


def semantic_retry(req, policy, directory, review, index):
    if "direction" not in req or "generation" not in policy.get("modules", {}).get("semantic", {}):
        return False
    from store import read
    phase = req["phase"]
    pending = directory / (phase + ".retry")
    if not pending.is_file():
        return False
    from module_operation import same_review
    ledger = read(directory / "approvals")
    need(read(pending) == {"status": "RETRY", "digest": req["digest"], "review": review}
         and same_review(directory, phase, {"request": req, "review": review})
         and isinstance(ledger, list) and len(ledger) == len(set(ledger)) == index
         and (ledger == [] if phase == "plan" else ledger and ledger[-1] == phase),
         "SEMANTIC_RETRY_DRIFT")
    return True


def semantic_window_review(directory, req, review, index, attempt):
    from store import consume_approval, read, save
    from successor_image import migration_review
    phase = req["phase"]
    prior = {"plan": None, "apply": "plan", "migrate": "apply", "sign": "migrate"}[phase]
    following = {"plan": "apply", "apply": "migrate", "migrate": "sign"}.get(phase)
    claim = {"request": req, "review": review}
    record = directory / (phase + ".review")
    pending = directory / (phase + ".retry")
    ledger = read(directory / "approvals")
    signing = phase == "sign"
    need(index == int(signing), "EXACT_HUMAN_REVIEW_REQUIRED")
    need(ledger == [] or (signing and ledger == ["sign"] and record.is_file()), "WINDOW_ALREADY_USED")
    if prior:
        need((directory / (prior + ".retry")).is_file(), "WINDOW_ORDER")
        completed = read(directory / (prior + ".retry"))
        need(completed["status"] == "COMPLETE" and completed["result"]["digest"] == req["digest"],
             "WINDOW_ORDER")
    if signing:
        plan, stage = read(directory / "plan"), read(directory / "stage")
        migration = migration_review(plan, stage)
        need(migration and stage["parent"] == digest(plan) and stage["issue"]["planSha256"] == req["digest"]
             and read(directory / "migrate.complete") == {"migration": migration}
             and read(directory / "migrate.review")["request"] == dict(req, phase="migrate", digest=migration),
             "MIGRATION_EFFECT_UNPROVEN")
    if record.exists():
        need(read(record) == claim and (not following or not (directory / (following + ".review")).exists()),
             "WINDOW_ALREADY_USED")
        if pending.exists():
            row = read(pending)
            need(row["review"] == review and row["digest"] == req["digest"]
                 and (row["status"] == "RETRY" or row["status"] == "RUNNING" and attempt > row["attempt"]
                      or attempt > 1 and row["status"] == "COMPLETE"),
                 "WINDOW_ALREADY_USED")
    else:
        save(record, claim)
    if signing and not ledger:
        consume_approval(directory, phase, index)
    if not pending.exists() or read(pending)["status"] != "COMPLETE":
        save(pending, dict(status="RUNNING", attempt=attempt, digest=req["digest"], review=review), replace=True)
    return review


def authorize(req, policy, get, state):
    from store import begin_plan, consume_approval, save

    validate(req, policy)
    if ("d213Gateway" in policy and (req.get("direction") == "return" or req["phase"] == "rollback")
            and (state / "gateway-head").is_file()):
        from store import read
        head = read(state / "gateway-head")
        if head:
            need(head["status"] == "APPLIED" and re.fullmatch("[1-9][0-9]{0,19}", head["run"])
                 and (snapshot := read(state / head["run"] / "gateway.snapshot")).get("stage") == "AVVIO"
                 and "opening" not in snapshot,
                 "CLOSE_CHATBOT_BEFORE_RETURN")
    path = "/actions/runs/" + req["run"]
    run = get(path)
    workflow = (module_workflow(req["module"]) if req.get("operation") == "module-release" else WORKFLOW)
    installing = req.get("operation") == "module-install"
    if installing:
        workflow = ".github/workflows/module-install.yml"
    if req.get("operation") in (
        "gateway-release", "vertical-mock-admin", "seaweedfs-cert-renewal", *DATABASE_REQUESTS
    ):
        workflow = f".github/workflows/{req['operation']}.yml"
    if req.get("operation") == "apisix-runtime-key":
        workflow = ".github/workflows/apisix-runtime-key.yml"
    databases = req.get("operation") == "d213-databases"
    if databases:
        from d213 import check_deadline
        check_deadline(req)
        workflow = ".github/workflows/d213-databases.yml"
    attempt = run["run_attempt"]
    directory = state / req["run"]
    phase = req["phase"]
    gateway = req.get("operation") == "gateway-release" and "d213Gateway" in policy
    separate = databases or gateway or "generation" in policy.get("modules", {}).get(
        "semantic" if "direction" in req else req.get("module"), {})
    window_semantic = "windowRun" in req and "direction" in req
    derived = "windowRun" in req and phase != "sign"
    if attempt != 1:
        need(type(attempt) is int and attempt > 1 and separate and (any(directory.glob("*.retry"))
             or databases and (directory / "plan.review").is_file()
             or window_semantic and (state / req["windowRun"] / "semantic.run").is_file()
             or derived and (directory / "plan.execution").is_file()
             or derived and installing and phase == "plan"
             and (state / req["windowRun"] / (req["module"] + ".run")).is_file()
             or gateway and derived and (state / req["windowRun"] / "gateway-AVVIO.run").is_file()
             or gateway and (directory / f"gateway.{phase}.review").is_file()),
             "RUN_NOT_AUTHORIZED")
    need(str(run["id"]) == req["run"]
         and run["event"] == "workflow_dispatch" and run["status"] in ("in_progress", "queued")
         and run["path"] == workflow and run["head_sha"] == req["commit"]
         and run["head_branch"] == policy["branch"]
         and run["repository"]["id"] == run["head_repository"]["id"] == policy["repositoryId"],
         "RUN_NOT_AUTHORIZED")
    page = get(path + f"/attempts/{attempt}/jobs?per_page=100")
    jobs = page["jobs"]
    runner = policy.get("runnerName")
    expected = req["phase"] + " " + req["digest"]
    if installing:
        from module_release.contract import NAME, matches
        # The protected intent pins the selected name without publishing it.
        need(matches(NAME, runner), "RUN_NOT_AUTHORIZED")
        runner_sha = hashlib.sha256(runner.encode()).hexdigest()
        expected += " " + digest([runner_sha, req["run"], req["attempt"], req["commit"], req["module"]])
    else:
        runner = runner or policy["runner"]
    matching = [job for job in jobs if job.get("status") == "in_progress" and job.get("name") == expected]
    if installing:
        need(page.get("total_count", len(jobs)) == len(jobs) and len(matching) == 1, "RUN_NOT_AUTHORIZED")
        job = matching[0]
        job_id = job.get("id")
        need(job.get("runner_name") == runner and type(job_id) is int and job_id > 0, "RUN_NOT_AUTHORIZED")
    else:
        need(any(job.get("runner_name") == runner for job in matching), "RUN_NOT_AUTHORIZED")
    if (status_review := authorize_protected_ref(req, policy, get, state)) is not None:
        return status_review
    env = get("/environments/" + quote(policy["environment"], safe=""))
    rules = [r for r in env["protection_rules"] if r["type"] == "required_reviewers"]
    need(env["id"] == policy["environmentId"] and env["name"] == policy["environment"]
         and len(rules) == 1, "ENVIRONMENT_UNPROTECTED")
    reviewers = {r["reviewer"]["id"] for r in rules[0]["reviewers"] if r["type"] == "User"}
    allowed = reviewers.intersection(policy["reviewerIds"])
    if installing:
        host = install_host(req, policy, runner, state)
        directory = state / req["run"]
        receipt = directory / (req["phase"] + ".execution")
    if derived:
        from d213 import derive
        need(allowed and separate, "WINDOW_REQUEST_SCOPE")
        proof = derive(policy, state, req, run, get)
    elif window_semantic:
        from d213 import window_parent
        window_parent(policy, state, req, run, get)
    if req["phase"] == "plan":
        need(allowed, "ENVIRONMENT_UNPROTECTED")
        review = digest({"mandate": req, "environmentId": env["id"], "approval": "none"})
        if derived:
            review = proof
        if gateway and derived and directory.exists():
            from store import read
            if not any(directory.iterdir()):
                save(directory / "approvals", [])
            need(read(directory / "approvals") == [] and not (directory / "gateway.plan.held").exists()
                 and not (directory / "gateway.apply.review").exists()
                 and (attempt > 1 or (directory / "gateway.plan.retry").is_file()), "WINDOW_ALREADY_USED")
            return proof
        if gateway and gateway_retry(directory, req, review, 0):
            return review
        if window_semantic:
            if not directory.exists():
                begin_plan(directory)
            elif not any(directory.iterdir()):
                save(directory / "approvals", [])
            return semantic_window_review(directory, req, review, 0, attempt)
        if semantic_retry(req, policy, state / req["run"], review, 0):
            return review
        if databases or (installing and separate):
            from store import read
            if directory.exists():
                # derive has already matched the complete reservation, including run and intent.
                initializing = installing and derived and attempt > 1 and not receipt.exists()
                if initializing:
                    need(all(p.name in ("approvals", "plan.host") for p in directory.iterdir()),
                         "PLAN_RETRY_DRIFT")
                if (databases or initializing) and not any(directory.iterdir()):
                    save(directory / "approvals", [])
                replay = (derived and installing and attempt > 1 and (directory / "plan.review").is_file()
                          and not (directory / "apply.execution").exists())
                need(read(directory / "approvals") == [] and (replay or not (directory / "plan").exists())
                     and (databases or derived or (directory / "plan.retry").is_file())
                     and (not (directory / "plan.review").exists() or
                          read(directory / "plan.review") == {"request": req, "review": review}),
                     "PLAN_RETRY_DRIFT")
                if installing:
                    if initializing and not (directory / "plan.host").exists():
                        save(directory / "plan.host", host)
                    need(read(directory / "plan.host") == host, "PLAN_RETRY_DRIFT")
                    if initializing:
                        save(receipt, install_execution(req, runner, job_id, review))
                    if derived:
                        original = read(receipt)
                        need(original == install_execution(req, runner, original["jobId"], review), "PLAN_RETRY_DRIFT")
                    if not derived or (directory / "plan.retry").is_file():
                        need(read(directory / "plan.retry")["status"] == "RETRY", "PLAN_RETRY_DRIFT")
                return review
        begin_plan(state / req["run"])
        if installing:
            save(directory / "plan.host", host)
            save(receipt, install_execution(req, runner, job_id, review))
        return review
    if req.get("operation") == "apisix-runtime-key" and req["phase"] == "verify":
        from store import read
        need(allowed and read(state / req["run"] / "approvals") == ["apply"], "EXACT_HUMAN_REVIEW_REQUIRED")
        return digest({"mandate": req, "environmentId": env["id"], "approval": "verified-apply"})
    approvals = [r["user"]["id"] for r in get(path + "/approvals") if r.get("state") == "approved"
                 and r["user"]["type"] == "User" and r["user"]["id"] in allowed
                 and any(e["id"] == env["id"] and e["name"] == env["name"] for e in r["environments"])]
    index = len(approvals)
    if req["phase"] in ("apply", "sign", "migrate") and requires_r3_window(req, policy):
        check_r3_window()
    review = digest({"mandate": req, "environmentId": env["id"], "approvalIndex": index,
                     "reviewerIds": sorted(set(approvals))})
    if databases:
        from store import read
        prior = [] if phase == "apply" else ["apply"]
        parent = "plan" if phase == "apply" else "apply.result"
        claim = {"request": req, "review": review}
        record = directory / (phase + ".review")
        if phase == "bootstrap":
            applied = read(directory / "apply.review")
            need(applied["review"] == digest({"mandate": applied["request"], "environmentId": env["id"],
                 "approvalIndex": 1, "reviewerIds": sorted(set(approvals))})
                 and applied["request"] == dict(req, phase="apply", digest=digest(read(directory / "plan"))),
                 "DATABASE_REVIEW_DRIFT")
        need(index == 1 and digest(read(directory / parent)) == req["digest"]
             and read(directory / "plan")["request"] == dict(req, phase="plan", digest=intent(req))
             and (not (directory / (phase + ".result")).exists()
                  or attempt > 1 and record.is_file()), "DATABASE_REVIEW_DRIFT")
        if record.exists():
            need(read(record) == claim, "DATABASE_REVIEW_DRIFT")
        else:
            need(read(directory / "approvals") == prior, "DATABASE_REVIEW_DRIFT")
            save(record, claim)
        if phase == "apply" and read(directory / "approvals") == prior:
            consume_approval(directory, phase, index)
        need(read(directory / "approvals") == ["apply"], "DATABASE_REVIEW_DRIFT")
        return review
    if window_semantic:
        return semantic_window_review(directory, req, review if phase == "sign" else proof, index, attempt)
    if gateway and derived:
        from store import read
        need(index == 0 and read(directory / "approvals") == []
             and not any((directory / ("gateway.apply." + k)).exists() for k in ("held", "failure"))
             and (not (directory / "gateway.apply.result").exists() or attempt > 1
                  or read(state / "gateway-head") == dict(status="PENDING", phase="apply", run=req["run"])),
             "WINDOW_ALREADY_USED")
        need(digest(read(directory / "gateway.plan")) == req["digest"], "WINDOW_PLAN_DRIFT")
        return proof
    if gateway and gateway_retry(directory, req, review, index):
        return review
    if semantic_retry(req, policy, state / req["run"], review, index):
        return review
    if installing:
        from store import read
        if derived:
            retry = directory / "apply.retry"
            tip = state / ("module-" + req["module"] + ".installed")
            repair = (phase == "apply" and receipt.is_file()
                      and (attempt > 1 or retry.is_file() and read(retry).get("reason") == "INSTALL_POINTER_PENDING")
                      and (directory / "apply.review").is_file()
                      and (not tip.exists()
                           or read(tip) == dict(run=req["run"], phase=phase, planSha256=req["digest"])))
            need(index == 0 and read(directory / "approvals") == []
                 and (repair or not (directory / "apply.result").exists()) and not (directory / "apply.held").exists(),
                 "WINDOW_ALREADY_USED")
            review = proof
        execution = install_execution(req, runner, job_id, review)
        previous = directory / (req["phase"] + ".review")
        retry = directory / (phase + ".retry")
        if attempt > 1 and receipt.is_file() and (derived or retry.is_file()):
            original = read(receipt)
            need((derived and repair or not (directory / (phase + ".result")).exists())
                 and not (directory / (phase + ".held")).exists()
                 and (not retry.is_file() or read(retry)["status"] == "RETRY")
                 and original == install_execution(req, runner, original["jobId"], review), "MODULE_INSTALL_REVIEW_DRIFT")
            execution = original
            if derived and not previous.exists():
                need(phase == "apply" and not retry.exists(), "MODULE_INSTALL_REVIEW_DRIFT")
                record = state / ("install-host-" + req["digest"])
                if not record.exists():
                    save(record, host)
                return review  # ModuleInstall confirms the review before any native operation.
        if previous.exists() or receipt.exists():
            need(previous.is_file() and receipt.is_file() and canonical(read(receipt)) == canonical(execution),
                 "MODULE_INSTALL_REVIEW_DRIFT")
            phases = read(directory / "approvals")
            need((derived or phases == [req["phase"]] and index == 1)
                 and read(previous) == {"request": req, "review": review}, "MODULE_INSTALL_REVIEW_DRIFT")
            return review
    if req.get("operation") == "module-release" and req["phase"] in ("apply", "migrate", "rollback"):
        from store import read
        directory = state / req["run"]
        phase = req["phase"]
        pending = directory / (phase + ".retry")
        if pending.is_file():
            phases = ["apply", "migrate"] if phase == "migrate" else [phase]
            claim = {"request": req, "review": review}
            need(read(pending)["status"] == "RETRY" and not (directory / (phase + ".result")).exists()
                 and not (directory / (phase + ".held")).exists()
                 and read(directory / "approvals") == phases and index == len(phases)
                 and read(directory / (phase + ".review")) == claim, "MODULE_RETRY_DRIFT")
            if phase != "rollback" and reviewed(policy["modules"][req["module"]]):
                need(read(state / ("module-" + phase + "-" + req["digest"])) == claim, "MODULE_RETRY_DRIFT")
            return review
    if not derived:
        consume_module_approval(req, policy, state, index, review, consume_approval)
    if installing:
        save(receipt, execution)
    if installing and req["phase"] == "apply":
        # Before the native install intent, under the same root lock.
        record = state / ("install-host-" + req["digest"])
        if not record.exists():
            save(record, host)
    return review


_validate_request = validate


def validate(req, policy):
    if isinstance(req, dict) and req.get("operation") in ("module-release", "module-install"):
        from module_release.profile_options import validate_request_profiles
        validate_request_profiles(req, policy, check=need)
    return _validate_request(req, policy)

from module_release.profile_options import reviewed, reviewed_return_allowed


def consume_module_approval(req, policy, state, index, review, consume):
    directory = state / req["run"]
    phase = req["phase"]
    if (req.get("operation") != "module-release" or phase not in ("apply", "migrate") or
            not reviewed(policy["modules"][req["module"]])):
        return consume_direct_approval(req, directory, index, consume)
    from store import read, save
    proposal = read(directory / "plan")
    parent = proposal["planSha256"]
    need(proposal["status"] == "PLANNED" and parent == digest(proposal["plan"])
         and read(directory / "plan.review")["request"] == dict(req, phase="plan", digest=intent(req)),
         "APPROVED_PLAN_DRIFT")
    stamp = req["digest"]
    phases = [] if phase == "apply" else ["apply"]
    need(read(directory / "approvals") == phases and index == len(phases) + 1, "EXACT_HUMAN_REVIEW_REQUIRED")
    if phase == "apply":
        need(stamp == parent, "APPROVED_PLAN_DRIFT")
    else:
        stage = read(directory / "apply.result")
        need(stage["status"] == "GATED" and stage["migrationSha256"] == stamp and
             stage["planSha256"] == proposal["plan"].get("sourcePlan", parent), "APPROVED_MIGRATION_DRIFT")
    # The claim is the consumption point. A crash before the per-run ledger is recoverable.
    target = state / ("module-" + phase + "-" + stamp)
    claim = {"request": req, "review": review}
    if target.exists():
        need(read(target) == claim, "PLAN_ALREADY_CONSUMED")
    else:
        save(target, claim)
    consume(directory, req["phase"], index)


def cutover_request_fields(req, common):
    fields = common | {"direction", "queue"}
    if req.get("direction") in ("compensate", PROBE_RETRY):
        failure_run = req.get("failureRun")
        need(("release" not in req or req["release"] == "next") and req["queue"] == "empty"
             and isinstance(failure_run, str) and re.fullmatch("[1-9][0-9]{0,19}", failure_run)
             and req["run"] != failure_run and "confirmNoReturn" not in req and hex64(req.get("claimSha256"))
             and req["phase"] in ("plan", "apply"),
             "PROBE_RETRY_REQUEST_SCOPE" if req["direction"] == PROBE_RETRY else "PARTIAL_STOP_REQUEST_SCOPE")
        return fields | {"failureRun", "claimSha256"} | ({"release"} if "release" in req else set())
    if req.get("release") == "next":
        fields.add("release")
        if "confirmNoReturn" in req:
            fields.add("confirmNoReturn")
            need(type(req["confirmNoReturn"]) is bool, "RETURN_CONFIRMATION_FIELD")
    return fields


def authorize_protected_ref(req, policy, get, state):
    branch = get("/branches/" + quote(policy["branch"], safe=""))
    need(protected_ref(req, policy, get, branch), "PROTECTED_REF_DRIFT")
    if req.get("operation") == "apisix-runtime-key":
        need(get("")["default_branch"] == policy["branch"], "PROTECTED_REF_DRIFT")
    if req.get("operation") != "vertical-mock-admin":
        return None
    need(get("")["default_branch"] == policy["branch"], "PROTECTED_REF_DRIFT")
    if req["phase"] != "status":
        return None

    from store import begin_plan

    begin_plan(state / req["run"])
    return digest({"mandate": req, "approval": "none"})


DATABASE_REQUESTS = {
    "semantic-database-migration": ("semanticDatabase", "SEMANTIC_DATABASE_REQUEST_SCOPE"),
    "source-api-quota": ("sourceApiQuota", "SOURCE_API_QUOTA_REQUEST_SCOPE"),
}


def protected_ref(req, policy, get, branch):
    return (branch["protected"] is True and branch["commit"]["sha"] == req["commit"]
            and (req.get("operation") not in ("source-api-quota", "seaweedfs-cert-renewal")
                 or get("")["default_branch"] == policy["branch"]))


def consume_direct_approval(req, directory, index, consume):
    if req.get("operation") == "gateway-release" and req["phase"] == "return":
        from store import read
        need(index == 1, "EXACT_HUMAN_REVIEW_REQUIRED")
        planned = dict(req, phase="plan", receipt=req["digest"])
        planned["digest"] = intent(planned)
        record = directory / "gateway.plan.review"
        need(record.is_file() and read(record)["request"] == planned, "GATEWAY_RETURN_RECEIPT")
    if req.get("operation") == "apisix-runtime-key" and req["phase"] == "apply":
        from store import read
        plan = directory / "apisix-key.plan"
        need(plan.is_file() and digest(read(plan)) == req["digest"], "APPROVED_PLAN_DRIFT")
    if req.get("operation") == "source-api-quota":
        from store import read
        need(index == 1, "EXACT_HUMAN_REVIEW_REQUIRED")
        plan = directory / "plan"
        need(plan.is_file() and digest(read(plan)) == req["digest"], "APPROVED_PLAN_DRIFT")
    return consume(directory, req["phase"], index)


def requires_r3_window(req, policy):
    return req.get("direction") in ("compensate", PROBE_RETRY) or ("semanticBackendAliases" in policy and "direction" in req)


PROBE_RETRY = "retry-probe"
