"""Two entry points for protected, dedicated Actions runners."""
import json
import os
from pathlib import Path
import sys
from urllib.parse import quote

from . import scan
from .core import WORKFLOW, authorize, digest, due, now, proposal, request, require
from .github import ensure_pr, qualify, repository
from .journal import deliver, event, open_history, prepare, previous, project_incidents, record


def enabled(name):
    return os.environ.get(name) == "true"


def validator():
    from jsonschema import Draft202012Validator, FormatChecker
    path = Path(__file__).resolve().parents[2] / "contracts/ouf.update-notice.v1.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()), format_checker=FormatChecker()).validate


def surveillance(site, db, owner, api, run, clock):
    publish = enabled("UPDATE_NOTICE_PUBLISH_ENABLED")
    gaps = []
    last = db.execute("SELECT payload FROM events WHERE kind='COMPLETE' ORDER BY seq DESC LIMIT 1").fetchone()
    reservation = site.get("reservationRef")
    if reservation and db.execute("SELECT 1 FROM sent WHERE id=?", ("scan:" + reservation,)).fetchone():
        reservation = None
    schedule = dict(intervalHours=site.get("intervalHours", 168), reservationRef=reservation,
                    lastSuccessAt=json.loads(last[0]).get("checkedAt") if last else None)
    if due(schedule, clock):
        if reservation:
            with db:
                db.execute("INSERT INTO sent VALUES(?)", ("scan:" + reservation,))
        gaps, coverage, seen = collect(site, db, api, run, clock, publish)
        report = dict(run=run, reservationRef=reservation, gaps=gaps, coverage=coverage, checkedAt=clock.isoformat(),
                      status="PARTIAL" if gaps else "COMPLETE")
        with db:
            event(db, report["status"], report)
            if not gaps:
                for key, in db.execute("SELECT DISTINCT id FROM retries").fetchall():
                    if key not in seen:
                        db.execute("DELETE FROM retries WHERE id=?", (key,))
    retry_actions(site, db, api, clock, publish)
    if publish:
        try:
            deliver(db, owner)
        except Exception:
            gaps.append(["outbox", "publication"])
        try:
            project_incidents(db, site, site["incidentStatus"])
        except Exception:
            gaps.append(["incidents", "projection"])
    require(not gaps, "PARTIAL")


def collect(site, db, api, run, clock, publish):
    gaps = []
    coverage, seen = {}, set()
    validate = validator()
    require(site["components"], "INVENTORY_EMPTY")
    for name, c in site["components"].items():
        try:
            installed = scan.inventory(c, clock)
            coverage[name] = installed["currentImageId"]
        except Exception:
            gaps.append([name, "inventory"])
            continue
        findings = {}
        for source, results in scan.sources(c, clock):
            try:
                for raw in results:
                    finding = scan.finding(c, raw)
                    grades = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
                    prior = findings.get(finding["problem"])
                    if not prior or grades.index(prior["severity"]) < grades.index(finding["severity"]):
                        findings[finding["problem"]] = finding
                    with db:
                        event(db, "SCANNER", [run, name, source, raw])
            except Exception:
                gaps.append([name, source])
        try:
            for finding in scan.calendar(c, clock):
                findings[finding["problem"]] = finding
        except Exception:
            gaps.append([name, "calendar"])
        for problem, finding in findings.items():
            issue = prepare(site, name, installed, finding, run, clock, db)
            issue["evidenceRefs"] = sorted(set(issue["evidenceRefs"] + [c["packageRef"]]))
            key = issue["dedupKey"]
            seen.add(key)
            tasks = []
            if issue["severity"] not in ("LOW", "INFO") and key in site["proofs"]:
                try:
                    candidate = qualified(issue, site, api, clock)
                    validate(dict(candidate, proposalHash=proposal(candidate)))
                    issue = candidate
                except Exception:
                    issue["state"] = "BLOCKED"
                    tasks.append("qualification")
            try:
                record(db, issue, finding.get("observation"), validate, publish)
            except Exception:
                gaps.append([name, "invalid-notice"])
                continue
            if enabled("UPDATE_PR_ENABLED") and problem in c["edits"] and issue["severity"] != "LOW":
                try:
                    publish_pr(db, api, c, issue, problem)
                except Exception:
                    tasks.append("pr")
            with db:
                db.execute("DELETE FROM retries WHERE id=?", (key,))
                for task in tasks:
                    defer(db, key, task, problem, clock, 0)
    return gaps, coverage, seen


def qualified(issue, site, api, clock):
    proof = site["proofs"][issue["dedupKey"]]
    require(not issue.keys() & proof["candidate"].keys(), "BASELINE_OVERRIDE")
    candidate = {**issue, **proof["candidate"], "evidenceRefs": list(issue["evidenceRefs"])}
    candidate["evidenceRefs"] += ["plan:" + digest(proof["plan"]), "recovery:" + digest(proof["recovery"])]
    qualify(candidate, site, api, clock)
    return dict(candidate, state="READY_FOR_REVIEW")


def publish_pr(db, api, component, issue, problem):
    edit = component["edits"][problem]
    key = issue["dedupKey"]
    token = digest([key, edit])
    if not db.execute("SELECT 1 FROM sent WHERE id=?", (token,)).fetchone():
        number = ensure_pr(api, component, issue, edit)
        with db:
            db.execute("INSERT INTO sent VALUES(?)", (token,))
            event(db, "PR", [key, number])


def defer(db, key, task, problem, clock, attempts):
    due_at = clock.timestamp() + 3600 * min(24, 2 ** min(attempts, 5))
    db.execute("INSERT OR REPLACE INTO retries VALUES(?,?,?,?,?)",
               (key, task, problem, attempts + 1, due_at))
    event(db, "RETRY", [key, task, attempts + 1, due_at])


def retry_actions(site, db, api, clock, publish):
    rows = db.execute("SELECT id,task,problem,attempts FROM retries WHERE due<=?", (clock.timestamp(),))
    for key, task, problem, attempts in rows.fetchall():
        issue = previous(db, key)
        component = site["components"].get(issue["componentRef"])
        if (not component or issue["tenantId"] != site["tenantId"]
                or issue["installationRef"] != site["installationRef"]):
            continue
        if task == "pr" and not enabled("UPDATE_PR_ENABLED"):
            continue
        try:
            if task == "qualification":
                candidate = qualified(issue, site, api, clock)
                record(db, candidate, None, validator(), publish, retry=True)
            else:
                publish_pr(db, api, component, issue, problem)
        except Exception:
            with db:
                defer(db, key, task, problem, clock, attempts)
            continue
        with db:
            db.execute("DELETE FROM retries WHERE id=? AND task=?", (key, task))


def reconcile(site, owner, api, item, clock, dispatch):
    n = item["notice"]
    key = digest([n["noticeId"], n["revision"]])
    get = repository(api, site["deploy"])
    path = "/actions/workflows/" + WORKFLOW
    title = "ouf-update-" + key
    binding = dict(key=key, proposalHash=n["proposalHash"])
    if item["delivery"] == "PENDING":
        if not dispatch:
            return
        authorize(site, item, key, clock)
        validator()(n)
        qualify(n, site, api, clock)
        require(n["state"] == "DISPATCH_PENDING" and not n.get("releaseRunRef"), "RUN_EXISTS")
        # Atomic outbox CAS. Only the winner sends. An ambiguous response is never retried blindly.
        if owner("/release/reserve", binding)["reserved"] is not True:
            return
        get(path + "/dispatches", {"ref": site["branch"], "inputs": {"update_key": key}})
        # Attempt an immediate match. A delayed run will be picked up by the next poll.
        item = dict(item, delivery="RESERVED")
    require(item["delivery"] in ("RESERVED", "RUNNING"), "DELIVERY_UNKNOWN")
    if item["delivery"] == "RUNNING":
        runs = [get("/actions/runs/" + str(int(n["releaseRunRef"])))]
    else:
        query = "?event=workflow_dispatch&per_page=100&head_sha=" + quote(n["deployCommit"], safe="")
        runs = []
        for page in range(1, 11):
            data = get(path + "/runs" + query + "&page=" + str(page))
            runs += [r for r in data["workflow_runs"] if r["display_title"] == title]
            if data["total_count"] <= page * 100:
                break
        require(data["total_count"] <= page * 100, "RUN_LOOKUP_INCOMPLETE")
        if not runs:
            owner("/release/unobserved", binding)
            return
    require(len(runs) == 1, "AMBIGUOUS_RUN")
    run = runs[0]
    require(run["display_title"] == title and run["head_sha"] == n["deployCommit"]
            and run["run_attempt"] == 1 and run["head_branch"] == site["branch"]
            and run["event"] == "workflow_dispatch" and run["path"] == ".github/workflows/" + WORKFLOW
            and run["repository"]["full_name"] == site["deploy"], "RUN_DRIFT")
    owner("/release/run", dict(binding, releaseRunRef=str(run["id"]), status=run["status"],
                               conclusion=run.get("conclusion")))


def main(mode):
    os.umask(0o077)
    site = json.loads(Path(os.environ["UPDATE_PROFILE"]).read_bytes())
    require(os.environ["GITHUB_REPOSITORY"] == site["deploy"]
            and os.environ["GITHUB_REF"] == "refs/heads/" + site["branch"]
            and os.environ["GITHUB_REF_PROTECTED"] == "true", "REF_DRIFT")

    def owner(path, data=None):
        return request(site["owner"], os.environ["OWNER_TOKEN"], path, data)

    def api(path, *args):
        token = "DISPATCH_TOKEN" if path.endswith("/dispatches") else "SOURCE_TOKEN"
        return request(os.environ["GITHUB_API_URL"], os.environ[token], path, *args)

    if mode == "scan" and enabled("UPDATE_SCAN_ENABLED"):
        db = open_history(site["history"])
        try:
            surveillance(site, db, owner, api, os.environ["GITHUB_RUN_ID"], now())
        finally:
            db.close()
    if mode == "dispatch":
        failed = False
        for item in owner("/release/outbox"):
            try:
                reconcile(site, owner, api, item, now(), enabled("UPDATE_DISPATCH_ENABLED"))
            except Exception:
                failed = True
        require(not failed, "DELIVERY_INCOMPLETE")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception:
        sys.exit("UPDATE_INCOMPLETE")
