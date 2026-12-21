"""Private durable scanner history. Only a successful complete pass advances cadence."""
from datetime import timedelta
import json
import sqlite3

from .core import digest, instant, proposal, require

HOURS = {"HIGH": 168, "CRITICAL": 24}


def open_history(path):
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, kind TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS latest(id TEXT PRIMARY KEY, payload TEXT);
        CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, payload TEXT);
        CREATE TABLE IF NOT EXISTS sent(id TEXT PRIMARY KEY);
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


def record(db, issue, observation, validate, publish):
    old = previous(db, issue["noticeId"])
    if old and proposal(issue) != proposal(old):
        issue["revision"] += 1
    if issue["state"] == "READY_FOR_REVIEW":
        issue["proposalHash"] = proposal(issue)
    validate(issue)
    data = json.dumps(issue)
    with db:
        event(db, "OBSERVED", [issue, observation])
        db.execute("INSERT OR REPLACE INTO latest VALUES(?,?)", (issue["noticeId"], data))
        if publish and issue["severity"] not in ("LOW", "INFO"):
            db.execute("INSERT OR IGNORE INTO pending VALUES(?,?)", (digest(issue), data))


def deliver(db, owner):
    for key, raw in db.execute("SELECT id,payload FROM pending ORDER BY rowid").fetchall():
        issue = json.loads(raw)
        urgent = issue["severity"] in HOURS
        routes = ["notices"]
        if urgent:
            routes += ["incidents", "risks"]
        for route in routes:
            message = dict(commandKey=digest([key, route]), notice=issue)
            if urgent:
                message["overdue"] = instant(issue["lastSeenAt"]) >= instant(issue["dueAt"])
            require(owner("/" + route, message)["commandKey"] == message["commandKey"], "ACK_REQUIRED")
        with db:
            db.execute("DELETE FROM pending WHERE id=?", (key,))
            event(db, "DELIVERED", key)
