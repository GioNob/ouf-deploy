"""Fixture events and C7 result-index comparison for task 69d."""

from . import H, digest, fields, identifier, require
from .periodic import positive
from .periodic_evidence import object_id

INDEX = ("profileHash scopeId sequenceNo baseVisibleHash mode rowsHash tombstonesHash "
         "measuresHash graphHash coverageHash")


def driver():
    """Describe fixture actions in order. The lab owns stimulus and observation."""
    events = [
        {"source": "alfa", "action": "UPDATE", "key": "synthetic-1", "revision": 2},
        {"source": "alfa", "action": "DELETE", "key": "synthetic-2", "revision": 2},
        {"source": "alfa", "action": "PIN_DRIFT", "status": 409},
        {"source": "beta", "action": "UPDATE", "key": "synthetic-1", "revision": 2},
        {"source": "beta", "action": "DELETE", "key": "synthetic-2", "revision": 2},
        {"source": "alfa", "action": "RESTORE_PIN"},
        {"source": "alfa", "action": "VERIFY_THS"},
        {"source": "alfa", "action": "THROTTLE", "status": 429, "requiresRetryAfter": True},
        {"source": "alfa", "action": "RESUME"},
        {"source": "alfa", "action": "RESTART"},
        {"source": "alfa", "action": "UPDATE", "key": "synthetic-1", "revision": 3},
    ]
    return {"kind": "synthetic-events", "events": [dict(row, eventRef=H(row)) for row in events]}


def delete_receipt(receipt):
    """Compare the supplemental DELETE observed by 69d with the requested fixture event."""
    event = next(row for row in driver()["events"] if row["source"] == "beta" and row["action"] == "DELETE")
    fields(receipt, "eventRef source key revision applied proofHash")
    require(all(receipt[k] == event[k] for k in ("eventRef", "source", "key", "revision"))
            and receipt["applied"] is True and digest(receipt["proofHash"]), "PERIODIC_DELETE_BETA")


def utf16(value):
    return identifier(value).encode("utf-16-be")


def index(profile, scope, sequence, base, mode, projections):
    """Hash the five C7 canonical arrays from already verified projections."""
    fields(projections, "rows tombstones measures graph coverage")
    for key in projections:
        require(type(projections[key]) is list, "PERIODIC_V_PROJECTIONS")
    for key, rev, row_hash in projections["rows"]:
        identifier(key)
        positive(rev)
        digest(row_hash)
    for key, rev in projections["tombstones"]:
        identifier(key)
        positive(rev)
    measures = projections["measures"]
    keys = set()
    for field, rule, _ in measures:
        identifier(field)
        if rule is not None:
            digest(rule)
        require((field, rule) not in keys, "PERIODIC_V_MEASURES")
        keys.add((field, rule))
    coverage = []
    identities = set()
    for key, rev, obligations in projections["coverage"]:
        require(type(obligations) is list and obligations and (key, rev) not in identities,
                "PERIODIC_V_COVERAGE")
        identities.add((key, rev))
        coverage.append([identifier(key), positive(rev), sorted(obligations, key=utf16)])
    require(mode in ("REBUILT", "FULL_SNAPSHOT"), "PERIODIC_V_MODE")
    return dict(profileHash=digest(profile), scopeId=object_id(scope), sequenceNo=positive(sequence),
                baseVisibleHash=None if base is None else digest(base), mode=mode,
                rowsHash=H(sorted(projections["rows"], key=lambda r: (utf16(r[0]), r[1], r[2]))),
                tombstonesHash=H(sorted(projections["tombstones"], key=lambda r: (utf16(r[0]), r[1]))),
                measuresHash=H(sorted(measures, key=lambda r: (utf16(r[0]), r[1] or ""))),
                graphHash=H(sorted(projections["graph"], key=utf16)),
                coverageHash=H(sorted(coverage, key=lambda r: (utf16(r[0]), r[1]))))


def compare_indexes(rebuilt, snapshot):
    """Check equivalence at one C7 key. The lab verifies the native origins."""
    for row, mode in ((rebuilt, "REBUILT"), (snapshot, "FULL_SNAPSHOT")):
        fields(row, INDEX)
        require(row["mode"] == mode, "PERIODIC_V_MODE")
        object_id(row["scopeId"])
        positive(row["sequenceNo"])
        for key in ("profileHash", "rowsHash", "tombstonesHash", "measuresHash", "graphHash", "coverageHash"):
            digest(row[key])
        if row["baseVisibleHash"] is not None:
            digest(row["baseVisibleHash"])
    require(rebuilt == dict(snapshot, mode="REBUILT"), "PERIODIC_V_DIVERGENCE")
