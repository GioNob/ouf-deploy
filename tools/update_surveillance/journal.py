"""Private durable scanner history. Only a successful complete pass advances cadence."""
from datetime import timedelta
import json
import sqlite3
import os
import tempfile
from pathlib import Path

from .core import digest, instant, proposal, require

HOURS = {"HIGH": 168, "CRITICAL": 24}


def open_history(path):
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, kind TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS latest(id TEXT PRIMARY KEY, payload TEXT);
        CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, payload TEXT);
        CREATE TABLE IF NOT EXISTS sent(id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS retries(
            id TEXT, task TEXT, problem TEXT, attempts INTEGER, due REAL, PRIMARY KEY(id, task));
    """)
    return db


def event(db, kind, value):
    db.execute("INSERT INTO events(kind,payload) VALUES(?,?)", (kind, json.dumps(value)))


def previous(db, key):
    row = db.execute("SELECT payload FROM latest WHERE id=?", (key,)).fetchone()
    return json.loads(row[0]) if row else None


def prepare(site, component, installed, finding, run, clock, db):
    key = digest([site["tenantId"], site["installationRef"], component, finding["type"], finding["problem"]])
    old = previous(db, key)
    first = old["firstSeenAt"] if old else clock.isoformat()
    issue = {k: v for k, v in finding.items() if k not in ("problem", "observation")}
    issue.update(installed, contract="ouf.update-notice.v1", noticeId=key, dedupKey=key,
                 revision=old["revision"] if old else 1, tenantId=site["tenantId"],
                 installationRef=site["installationRef"], componentRef=component, scanRunRef=run,
                 firstSeenAt=first, lastSeenAt=clock.isoformat(), state="DETECTED")
    if issue["severity"] in HOURS:
        issue.update(incidentRef="incident-" + key, riskRef="risk-" + key,
                     dueAt=(instant(first) + timedelta(hours=HOURS[issue["severity"]])).isoformat())
    return issue


def record(db, issue, observation, validate, publish, *, retry=False):
    old = previous(db, issue["noticeId"])
    if old and (issue["state"] != old["state"] or proposal(issue) != proposal(old)):
        issue["revision"] += 1
    if issue["state"] == "READY_FOR_REVIEW":
        issue["proposalHash"] = proposal(issue)
    validate(issue)
    data = json.dumps(issue)
    with db:
        event(db, "QUALIFIED" if retry else "OBSERVED", [issue, observation])
        db.execute("INSERT OR REPLACE INTO latest VALUES(?,?)", (issue["noticeId"], data))
        if publish and issue["severity"] not in ("LOW", "INFO"):
            db.execute("INSERT OR IGNORE INTO pending VALUES(?,?)", (digest(issue), data))


def deliver(db, owner):
    failure = None
    for key, raw in db.execute("SELECT id,payload FROM pending ORDER BY rowid").fetchall():
        try:
            issue = json.loads(raw)
            latest = previous(db, issue["noticeId"])
            if latest and latest["revision"] > issue["revision"]:
                with db:
                    event(db, "SUPERSEDED", [key, issue["noticeId"], issue["revision"], latest["revision"]])
                    db.execute("DELETE FROM pending WHERE id=?", (key,))
                continue
            message = dict(commandKey=digest([key, "notices"]), notice=issue)
            if issue["severity"] in HOURS:
                message["overdue"] = instant(issue["lastSeenAt"]) >= instant(issue["dueAt"])
            require(owner("/notices", message)["commandKey"] == message["commandKey"], "ACK_REQUIRED")
        except Exception as exc:
            failure = exc
            continue
        with db:
            db.execute("DELETE FROM pending WHERE id=?", (key,))
            event(db, "DELIVERED", key)
    if failure:
        raise failure


def project_incidents(db, site, path):
    generation, raw = db.execute(
        "SELECT seq,payload FROM events WHERE kind IN ('COMPLETE','PARTIAL') ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    report = json.loads(raw)
    require(report["status"] == "COMPLETE", "COVERAGE_INCOMPLETE")
    token = digest(["incidentStatus", str(path), generation])
    if db.execute("SELECT 1 FROM sent WHERE id=?", (token,)).fetchone() and Path(path).is_file():
        return
    # Rebuild from durable observations. A downgrade is no proof of treatment.
    items = {}
    affected = {}
    for kind, raw in db.execute(
            "SELECT kind,payload FROM events WHERE kind IN ('OBSERVED','COMPLETE') AND seq <= ? ORDER BY seq",
            (generation,)):
        if kind == "COMPLETE":
            coverage = json.loads(raw).get("coverage", {})
            for key, (component, image) in affected.items():
                if component in coverage:
                    items[key]["treatmentVerified"] = coverage[component] != image
            continue
        issue, _ = json.loads(raw)
        require(issue["tenantId"] == site["tenantId"] and
                issue["installationRef"] == site["installationRef"], "SCOPE_DRIFT")
        key = issue["dedupKey"]
        if issue["severity"] in HOURS:
            items[key] = dict(dedupKey=key, severity=issue["severity"],
                              firstSeenAt=int(instant(issue["firstSeenAt"]).timestamp()),
                              treatmentVerified=False)
        if key in items:
            affected[key] = (issue["componentRef"], issue["currentImageId"])
            items[key]["treatmentVerified"] = False
    require(len(items) <= 5000, "STATUS_LIMIT")
    data = json.dumps(dict(schema="ouf.update-incident-status.v1", generation=generation,
                           tenantId=site["tenantId"], installationRef=site["installationRef"],
                           checkedAt=int(instant(report["checkedAt"]).timestamp()),
                           complete=True, items=list(items.values()))).encode()
    require(len(data) <= 2 * 1024**2, "STATUS_LIMIT")
    with tempfile.NamedTemporaryFile(dir=Path(path).parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    with db:
        db.execute("INSERT OR IGNORE INTO sent VALUES(?)", (token,))
