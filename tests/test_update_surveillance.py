from pathlib import Path
from copy import deepcopy
from datetime import timedelta
import io
import json
import tarfile
import hashlib

import pytest

from tools.update_surveillance import __main__ as workflow, core, github, journal, scan

NOW = core.now()
FUTURE = (NOW + timedelta(hours=5)).isoformat()
SITE = dict(tenantId="tenant", installationRef="installation", issuer="issuer", mcpInstance="instance",
            updateRoles={core.READ: "reader", core.CONFIRM: "operator"}, repository="org/source",
            deploy="org/deploy", branch="stable", publisherWorkflow="ci.yml", UPDATE_DISPATCH_ENABLED=True, preMergeQualified=True)
ACTOR = dict(kind="HUMAN", subjectRef="subject", verified=True, tenantId="tenant", issuer="issuer",
             externalRoleRefs=["operator"], scopes=[core.CONFIRM], activeGrants=[core.CONFIRM], channel="THS")
BASE = dict(observedAt=NOW.isoformat(), currentVersion="1", currentImageId="sha256:" + "1"*64,
            baselineFingerprint="a"*64)
ISSUE = dict(type="SECURITY_PATCH", problem="id", title="titolo", reason="motivo", severity="HIGH",
             severityReason="impatto", affectedDependencies=["pkg"], advisoryRefs=["id"], evidenceRefs=["ref"])


def candidate(db):
    n = journal.prepare(SITE, "instance", BASE, ISSUE, "1", NOW, db)
    ci = dict(imageId="sha256:" + "2"*64, sourceCommit="a"*40, repository=SITE["repository"],
              pullRequest=1, runId=2, runAttempt=1, artifactId=3, zipSha256="b"*64,
              workflow="ci.yml", artifactPrefix="package", sourceTree="c"*40,
              publisherFormat="acquisition-mcp", publisherCommit="a"*40)
    plan = dict(operation="module-release", module="mcp", ci=ci, oldImage=BASE["currentImageId"],
                oldFrameSha256=BASE["baselineFingerprint"], migrationMode="none", rollback="AVAILABLE",
                profileSha256="d"*64, oldCid="c"*64)
    proof = dict(plan=plan, recovery=dict(planSha256=core.digest(plan), status="RECOVERED",
                 imageId=plan["oldImage"], ready=True), preMergeQualified=True, testedCommit="a"*40,
                 effects=dict(expectedImpact="limitato", serviceInterruption="breve", migrationSummary="nessuna",
                              compatibility="compatibile", recoveryStrategy="ritorno automatico"))
    n.update(**proof["effects"], targetVersion="2", sourceRepository=SITE["repository"], pullRequest=1,
             sourceCommit="a"*40, testedCommit="a"*40, ciRunRef="2", artifactId=3, artifactSha256="b"*64,
             targetImageId=ci["imageId"], profileFingerprint=plan["profileSha256"],
             deployCommit="e"*40, workflowRef=core.WORKFLOW, candidateExpiresAt=FUTURE,
             state="READY_FOR_REVIEW")
    n["evidenceRefs"] = ["plan:" + core.digest(plan), "recovery:" + core.digest(proof["recovery"])]
    journal.record(db, n, {}, workflow.validator(), False)
    n.update(state="DISPATCH_PENDING", decisionRef="decision")
    d = dict(actor=deepcopy(ACTOR), action="CONFIRM_INSTALLATION", revoked=False, expiresAt=FUTURE,
             **{k: n[k] for k in ("noticeId", "revision", "proposalHash", "decisionRef")})
    return dict(SITE, proofs={n["dedupKey"]: proof}), dict(notice=n, decision=d, delivery="PENDING"), plan


@pytest.fixture
def db(tmp_path):
    connection = journal.open_history(tmp_path / "history")
    yield connection
    connection.close()


def test_roles():
    ordinary = dict(ACTOR, externalRoleRefs=[], scopes=["operations.incident.read"])
    for scope in (core.READ, core.CONFIRM):
        assert not core.permitted(SITE, ordinary, scope)
    reader = dict(ACTOR, channel="MCP", externalRoleRefs=["reader"], scopes=[core.READ], activeGrants=[core.READ])
    assert core.permitted(SITE, reader, core.READ)
    assert not core.permitted(SITE, reader, core.CONFIRM)
    assert core.permitted(SITE, ACTOR, core.CONFIRM)
    for change in (dict(channel="MCP"), dict(kind="SERVICE"), dict(tenantId="other"),
                   dict(activeGrants=[]), dict(verified=False), dict(channel="CHAT")):
        assert not core.permitted(SITE, dict(ACTOR, **change), core.CONFIRM)


@pytest.mark.parametrize("severity,hours", [("HIGH", 168), ("CRITICAL", 24), ("MEDIUM", None), ("LOW", None)])
def test_repeat_and_deadlines(db, severity, hours):
    for i in range(2):
        n = journal.prepare(SITE, "instance", BASE, dict(ISSUE, severity=severity), str(i),
                            NOW + timedelta(hours=i), db)
        journal.record(db, n, {}, workflow.validator(), True)
    assert n["revision"] == 1 and db.execute("SELECT COUNT(*) FROM latest").fetchone()[0] == 1
    assert ("dueAt" in n) == ("riskRef" in n) == ("incidentRef" in n) == bool(hours)
    if hours:
        assert core.instant(n["dueAt"]) == NOW + timedelta(hours=hours)
    if severity == "LOW":
        assert not db.execute("SELECT * FROM pending").fetchall()
    changed = journal.prepare(SITE, "instance", dict(BASE, currentVersion="2"), ISSUE, "3", NOW, db)
    journal.record(db, changed, {}, workflow.validator(), True)
    assert changed["revision"] == 2


def test_one_shot(db, tmp_path):
    site, item, plan = candidate(db)
    n = item["notice"]
    n.update(state="RELEASE_RUNNING", releaseRunRef="42")
    key = core.digest([n["noticeId"], n["revision"]])
    req = dict(module="mcp", phase="apply", digest=core.digest(plan), commit=n["deployCommit"], run="42")

    def owner(path, binding):
        return item if path.endswith("authorize") else dict(binding, consumed=True)

    def apply():
        core.consume(tmp_path, req, key, plan, site, owner, lambda path, body: path.touch(exist_ok=False), gh)

    item["decision"]["revoked"] = True
    with pytest.raises(ValueError):
        apply()
    item["decision"]["revoked"] = False
    site["THS_RELEASE_MANDATE_ENABLED"] = True
    with pytest.raises(KeyError):
        apply()
    site["THS_RELEASE_MANDATE_ENABLED"] = False
    apply()
    with pytest.raises(ValueError, match="DECISION_CONSUMED"):
        apply()


def gh(path, *args):
    if "/branches/" in path:
        return dict(protected=True, name="stable", commit={"sha": "e"*40})
    if path.endswith("/actions/runs/2"):
        return dict(id=2, run_attempt=1, head_sha="a"*40, status="completed", conclusion="success",
                    event="pull_request", path=".github/workflows/ci.yml",
                    repository=dict(full_name=SITE["repository"]), head_repository=dict(full_name=SITE["repository"]),
                    pull_requests=[dict(number=1, head=dict(sha="a"*40))])
    if path.endswith("/actions/artifacts/3"):
        return dict(id=3, expired=False, expires_at=FUTURE, workflow_run=dict(id=2, head_sha="a"*40),
                    name="package-2", digest="sha256:" + "b"*64)
    if "/git/commits/" in path:
        return dict(sha="a"*40, tree=dict(sha="c"*40))
    if path.endswith("/pulls/1"):
        return dict(head=dict(sha="a"*40), base=dict(repo=dict(full_name=SITE["repository"])),
                    state="open", merged=False, draft=False)
    if "/reviews?" in path:
        return [dict(commit_id="a"*40, state="APPROVED", user=dict(id=1))]
    raise AssertionError(path)


@pytest.mark.parametrize("endpoint,delta", [("/actions/runs/", dict(conclusion="failure")),
    ("/actions/artifacts/", dict(expired=True)), ("/branches/", dict(commit={"sha": "0"*40})),
    ("/pulls/1", dict(head=dict(sha="0"*40)))])
def test_drift(db, endpoint, delta):
    site, item, plan = candidate(db)
    github.qualify(item["notice"], site, gh, NOW)

    def changed(path):
        result = gh(path)
        if endpoint in path:
            result.update(delta)
        return result

    with pytest.raises(Exception):
        github.qualify(item["notice"], site, changed, NOW)
    with pytest.raises(ValueError):
        core.check_plan(item["notice"], dict(plan, migrationMode="dedicated"))
    with pytest.raises(ValueError):
        core.check_plan(item["notice"], dict(plan, oldImage="sha256:" + "0"*64))


@pytest.mark.parametrize("lost", [True, False])
def test_dispatch_response_lost(db, lost):
    site, item, _ = candidate(db)
    runs = []
    observed = []
    visible = lost

    def owner(path, body):
        if path == "/release/reserve":
            item["delivery"] = "RESERVED"
            return {"reserved": True}
        observed.append(body)

    def api(path, *args):
        if path.endswith("dispatches"):
            runs.append(dict(id=42, display_title="ouf-update-" + args[0]["inputs"]["update_key"],
                             head_sha="e"*40, run_attempt=1, head_branch="stable", event="workflow_dispatch",
                             path=".github/workflows/" + core.WORKFLOW, repository=dict(full_name=site["deploy"]),
                             status="in_progress"))
            if lost:
                raise TimeoutError
            return
        if "/runs?" in path:
            if not visible:
                return dict(total_count=0, workflow_runs=[])
            return dict(total_count=len(runs), workflow_runs=runs)
        return gh(path)

    if lost:
        with pytest.raises(TimeoutError):
            workflow.reconcile(site, owner, api, item, NOW, True)
        assert not observed
    else:
        workflow.reconcile(site, owner, api, item, NOW, True)
        assert observed.pop()["key"] and item["delivery"] == "RESERVED"
        visible = True
    workflow.reconcile(site, owner, api, json.loads(json.dumps(item)), NOW, False)
    assert len(runs) == 1 and observed[0]["releaseRunRef"] == "42"


def test_schedule():
    state = {"lastSuccessAt": NOW.isoformat()}
    assert not core.due(state, NOW)
    assert core.due(state, NOW + timedelta(days=7))
    assert core.due(dict(state, reservationRef="now"), NOW)
    assert not core.due(dict(state, inProgress=True, reservationRef="now"), NOW)
    for hours in (23, 2161, True):
        with pytest.raises(ValueError):
            core.due(dict(state, intervalHours=hours), NOW)


@pytest.mark.parametrize("point,status", [("disconnect", "RECOVERED"), ("start", "INSTALLED"), (None, "RELEASE_FAILED")])
def test_tick_reuses_interrupted_mcp_release(point, status, tmp_path, monkeypatch):
    from test_module_release_mcp import Release
    from tools.update_surveillance import tick
    case = Release()
    case.setUp()
    try:
        stamp = case.planned()["digest"]
        original = getattr(case.rt, point) if point else None

        def interrupt(*args):
            if point == "disconnect":
                original(*args)
            raise KeyboardInterrupt

        if point:
            with monkeypatch.context() as patch:
                patch.setattr(case.rt, point, interrupt)
                with pytest.raises(KeyboardInterrupt):
                    case.call("apply", stamp)
        # Reuse the native fixture's journal, supplying the installed state layout.
        state = tmp_path / "state" / "1"
        state.mkdir(parents=True)
        (state / "plan").write_bytes((case.root / "1" / "plan").read_bytes())
        binding = dict(releaseRunRef="1", releasePlanHash=stamp, deployCommit=case.cfg["commit"])
        receipt = tick.recover(tmp_path, case.cfg, binding)
        assert receipt["state"] == status
        if point:
            assert receipt["ready"] is True
        else:
            assert receipt["receiptRef"] == core.digest(binding)
        assert tick.recover(tmp_path, case.cfg, binding) == receipt
        assert case.rt.events.count("create") == int(status == "INSTALLED")
    finally:
        case.doCleanups()


def test_archive_is_exact(tmp_path):
    raw = json.dumps({"rootfs": {"diff_ids": []}}).encode()
    file = tmp_path / "image.tar"
    with tarfile.open(file, "w") as archive:
        for name, data in [("manifest.json", b'[{"Config":"config","Layers":[]}]'), ("config", raw)]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    image = "sha256:" + hashlib.sha256(raw).hexdigest()
    old = dict(cid="c"*64, status="READY", imageId=image, frameSha256="a"*64)
    c = dict(release=dict(oldImage=image, predecessor=old), archive=file, version="1",
             observed=dict(old, observedAt=NOW.isoformat()))
    assert scan.inventory(c, NOW)["currentImageId"] == image
    c["observed"]["imageId"] = "sha256:" + "0"*64
    with pytest.raises(ValueError, match="INVENTORY_DRIFT"):
        scan.inventory(c, NOW)


def test_partial_preserves_history_and_no_duplicate_pr(db, monkeypatch, tmp_path):
    for key in ("UPDATE_SCAN_ENABLED", "UPDATE_PR_ENABLED", "UPDATE_NOTICE_PUBLISH_ENABLED"):
        monkeypatch.setenv(key, "true")
    component = dict(packageRef="package", edits={"id": {"blob": "b"}}, repository="org/source")
    site = dict(SITE, incidentStatus=tmp_path / "status", components={"instance": component}, proofs={})
    notices, calls = {}, []

    def owner(path, data):
        assert path == "/notices"
        issue = data["notice"]
        notices[issue["noticeId"], issue["revision"]] = issue
        return data

    monkeypatch.setattr(scan, "inventory", lambda *_: BASE)
    monkeypatch.setattr(scan, "sources", lambda *_: [])
    monkeypatch.setattr(scan, "calendar", lambda *_: [ISSUE])
    monkeypatch.setattr(workflow, "ensure_pr", lambda *args: calls.append(args) or 1)
    for i in range(2):
        workflow.surveillance(site, db, owner, None, str(i), NOW + timedelta(days=7*i))
    status = json.loads(site["incidentStatus"].read_bytes())
    assert status["items"] == [dict(dedupKey=next(iter(notices))[0], severity="HIGH",
                                    firstSeenAt=int(NOW.timestamp()), treatmentVerified=False)]
    assert len(calls) == len(notices) == 1
    monkeypatch.setattr(scan, "inventory", inventory_drift)
    with pytest.raises(ValueError, match="PARTIAL"):
        workflow.surveillance(site, db, owner, None, "3", NOW + timedelta(days=14))
    assert json.loads(db.execute("SELECT payload FROM events WHERE kind='PARTIAL'").fetchone()[0])["gaps"] == [["instance", "inventory"]]
    assert journal.previous(db, next(iter(notices))[0]) == next(iter(notices.values()))


def inventory_drift(*_):
    raise ValueError("INVENTORY_DRIFT")


def test_mandate_bound_to_effect_and_expiry(db):
    _, item, plan = candidate(db)
    n = item["notice"]
    mandate = {k: n[k] for k in ("tenantId", "installationRef", "componentRef", "decisionRef",
                                  "proposalHash", "deployCommit", "workflowRef", "currentImageId", "targetImageId")}
    stamp = core.digest(plan)
    mandate.update(contract="ouf.ths-release-mandate.v1", expiresAt=FUTURE, phases=["apply"],
                   releaseRunRef="7", releasePlanHash=stamp, revoked=False)
    core.verify_mandate(mandate, n, "7", stamp, NOW)
    for change in (dict(revoked=True), dict(phases=["apply", "migrate"]), dict(expiresAt=NOW.isoformat()),
                   dict(releaseRunRef="8"), dict(releasePlanHash="0"*64)):
        with pytest.raises(ValueError):
            core.verify_mandate(dict(mandate, **change), n, "7", stamp, NOW)


def test_pr_response_loss_does_not_duplicate():
    import base64
    prs = []
    writes = []

    def api(path, *args):
        if "/branches/" in path:
            return gh(path)
        if "/pulls?" in path:
            return prs
        if "/git/matching-refs/" in path:
            return []
        if "/compare/" in path:
            return dict(ahead_by=1, behind_by=0, files=[dict(filename="go.mod")])
        if path.endswith("/pulls"):
            prs.append(dict(number=23, base=dict(ref="stable")))
            raise TimeoutError
        if args:
            writes.append(path)
            return
        return dict(sha="blob", content=base64.b64encode(b"v1").decode())

    component = dict(SITE, manifests=["go.mod"])
    issue = dict(ISSUE, dedupKey="key", noticeId="notice")
    edit = dict(blob="blob", path="go.mod", before="v1", after="v2")
    with pytest.raises(TimeoutError):
        github.ensure_pr(api, component, issue, edit)
    assert github.ensure_pr(api, component, issue, edit) == 23
    assert len(prs) == 1 and len(writes) == 2


def test_scan_formats(monkeypatch):
    replies = iter([
        json.dumps({"Results": [{"Vulnerabilities": [dict(VulnerabilityID="id", PkgName="pkg",
                                                           Severity="CRITICAL", FixedVersion="2")]}]}),
        json.dumps({"VulnerabilityDB": {"UpdatedAt": NOW.isoformat()}}),
        '{"config": {}}\n{"finding":{"osv":"go","trace":[{"module":"pkg"}]}}',
        '{"results":[{"packages":[{"package":{"name":"pkg"},"vulnerabilities":[{"id":"osv"}]}]}]}',
    ])
    monkeypatch.setattr(scan, "execute", lambda *a, **k: next(replies))
    assert list(scan.trivy("image", "archive", NOW))[0][2] == "CRITICAL"
    assert list(scan.go_findings("source"))[0][0] == "go"
    assert list(scan.osv("source"))[0][0] == "osv"


def test_site_projects_distinct_external_roles():
    from test_site_profile_generate import GenerationTests, sha
    case = GenerationTests()
    case.setUp()
    try:
        roles = SITE["updateRoles"]
        case.profile["iam"]["updateRoles"] = roles
        items = case.manifest["gateways"]["gateway"]["placeholders"]
        for permission in roles:
            items.append({"name": "iam." + permission + ".externalRole", "type": "string"})
        case.profile["release"]["manifestSha256"] = sha(case.manifest)
        host = case.build()["hosts"]["core"]
        assert host["iam"]["updateRoles"] == roles
        for scope, name in roles.items():
            assert host["gateway"]["gateway"]["values"]["iam." + scope + ".externalRole"] == name
    finally:
        case.doCleanups()


def test_consume_timeout_never_reapplies(db, tmp_path):
    site, item, plan = candidate(db)
    n = item["notice"]
    n.update(state="RELEASE_RUNNING", releaseRunRef="42")
    key = core.digest([n["noticeId"], n["revision"]])
    req = dict(module="mcp", phase="apply", digest=core.digest(plan), commit=n["deployCommit"], run="42")
    calls = []

    def owner(path, binding):
        calls.append(path)
        if path.endswith("consume"):
            raise TimeoutError
        return item

    for error in (TimeoutError, ValueError):
        with pytest.raises(error):
            core.consume(tmp_path, req, key, plan, site, owner, lambda path, body: path.touch(exist_ok=False), gh)
    assert calls == ["/release/authorize", "/release/consume"]


def test_update_cannot_waive_environment(monkeypatch):
    from test_module_release_mcp import Release, mandate
    case = Release()
    case.setUp()
    try:
        stamp = case.planned()["digest"]
        real = case.dispatch.__globals__["authorize"]

        def authorize(req, policy, get, state):
            def marked(path):
                response = get(path)
                if path == "/actions/runs/1":
                    response["display_title"] = "ouf-update-" + "0"*64
                return response
            return real(req, policy, marked, state)

        monkeypatch.setitem(case.dispatch.__globals__, "authorize", authorize)
        with pytest.raises(mandate.Held, match="EXACT_HUMAN_REVIEW_REQUIRED"):
            case.call("apply", stamp, approved=False)
        assert "create" not in case.rt.events
    finally:
        case.doCleanups()


def test_scanner_subprocess_isolated(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setenv("OWNER_TOKEN", "synthetic")
    monkeypatch.setenv("SOURCE_TOKEN", "synthetic")
    attempts = []

    def fake(*args, env, **kwargs):
        assert not {"OWNER_TOKEN", "SOURCE_TOKEN"} & env.keys()
        assert env["GOTOOLCHAIN"] == "local"
        attempts.append(1)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(scan.subprocess, "run", fake)
    monkeypatch.setattr(scan.time, "sleep", lambda _: None)
    with pytest.raises(ValueError, match="SCAN_UNAVAILABLE"):
        scan.execute(["trivy"])
    assert len(attempts) == 3


def test_replay_publication_after_interruption(tmp_path):
    path = tmp_path / "events"
    db = journal.open_history(path)
    issue = journal.prepare(SITE, "instance", BASE, ISSUE, "1", NOW, db)
    journal.record(db, issue, {}, workflow.validator(), True)
    calls = {}

    def owner(route, payload):
        calls.setdefault(route, set()).add(payload["commandKey"])
        if route == "/notices" and not owner.restarted:
            raise TimeoutError
        return payload

    owner.restarted = False
    with pytest.raises(TimeoutError):
        journal.deliver(db, owner)
    db.close()
    owner.restarted = True
    db = journal.open_history(path)
    journal.deliver(db, owner)
    assert set(calls) == {"/notices"}
    assert all(len(keys) == 1 for keys in calls.values())
    assert not db.execute("SELECT id FROM pending").fetchall()
    db.close()


def test_outbox_reservation_has_single_winner(db):
    site, item, _ = candidate(db)
    events = []
    calls = []

    def owner(path, body):
        events.append(path)
        if path == "/release/reserve":
            return {"reserved": events.count(path) == 1}

    def api(path, *args):
        if path.endswith("/dispatches"):
            calls.append(args[0])
        elif "/runs?" in path:
            return dict(total_count=0, workflow_runs=[])
        else:
            return gh(path)

    workflow.reconcile(site, owner, api, item, NOW, False)
    assert not events
    for _ in range(2):
        workflow.reconcile(site, owner, api, item, NOW, True)
    assert len(calls) == 1 and events.count("/release/unobserved") == 1
    assert "/release/run" not in events


def test_scheduler():
    import yaml
    doc = yaml.safe_load(Path(".github/workflows/update-schedule.yml").read_text())
    assert doc[True]["schedule"] and doc["permissions"] == {"actions": "write"}
    for job, flag in [("scan", "SCAN"), ("dispatch", "DISPATCH")]:
        spec = doc["jobs"][job]
        assert spec["runs-on"] == "ubuntu-latest"
        assert f"vars.UPDATE_{flag}_ENABLED == 'true'" in spec["if"]
        target = "surveillance" if job == "scan" else job
        assert f"gh workflow run update-{target}.yml" in spec["steps"][0]["run"]


def test_separate_clients():
    for name, role in [("surveillance", "PUBLISH"), ("dispatch", "RELEASE")]:
        text = Path(f".github/workflows/update-{name}.yml").read_text()
        assert f"secrets.UPDATE_{role}_TOKEN" in text and "UPDATE_OWNER_TOKEN" not in text


def test_state_revision(db):
    for state, rev in [("DETECTED", 1), ("BLOCKED", 2), ("BLOCKED", 2)]:
        n = journal.prepare(SITE, "instance", BASE, ISSUE, "1", NOW, db)
        n["state"] = state
        journal.record(db, n, {}, workflow.validator(), True)
        assert n["revision"] == rev


def test_retry_one_row(db):
    calls = []

    def owner(route, payload):
        calls.append(payload["notice"]["scanRunRef"])
        if len(calls) == 1:
            raise TimeoutError
        return payload

    for run in ("1", "2"):
        n = journal.prepare(SITE, run, BASE, dict(ISSUE, severity="MEDIUM"), run, NOW, db)
        journal.record(db, n, {}, workflow.validator(), True)
    with pytest.raises(TimeoutError):
        journal.deliver(db, owner)
    assert calls == ["1", "2"]
    journal.deliver(db, owner)
    assert calls == ["1", "2", "1"]


def test_resume_old_base():
    import base64
    old = "a"*40

    def api(path, *args):
        if "/branches/" in path:
            return gh(path)
        if "/pulls?" in path:
            return []
        if "/git/matching-refs/" in path:
            return [{"ref": "refs/heads/" + path.split("/heads/")[1]}]
        if "/compare/" in path:
            return dict(ahead_by=1, behind_by=int(old not in path),
                        merge_base_commit={"sha": old}, files=[dict(filename="go.mod")])
        if path.endswith("/pulls"):
            return {"number": 7}
        original = "updates" not in path
        return dict(sha="blob" if original else "new",
                    content=base64.b64encode(b"v1" if original else b"v2").decode())

    assert github.ensure_pr(api, dict(SITE, manifests=["go.mod"]),
                            dict(ISSUE, dedupKey="key", noticeId="notice"),
                            dict(blob="blob", path="go.mod", before="v1", after="v2")) == 7


def test_incident_retry_between_scans(db, tmp_path, monkeypatch):
    site = dict(SITE, components={"instance": dict(packageRef="pkg")}, proofs={},
                incidentStatus=tmp_path / "missing" / "status")
    monkeypatch.setenv("UPDATE_NOTICE_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("UPDATE_PR_ENABLED", "false")
    monkeypatch.setattr(scan, "inventory", lambda *_: BASE)
    monkeypatch.setattr(scan, "sources", lambda *_: [])
    monkeypatch.setattr(scan, "calendar", lambda *_: [ISSUE])
    calls = []

    def owner(route, payload):
        calls.append(route)
        return payload

    with pytest.raises(ValueError, match="PARTIAL"):
        workflow.surveillance(site, db, owner, None, "1", NOW)
    site["incidentStatus"].parent.mkdir()
    workflow.surveillance(site, db, owner, None, "2", NOW + timedelta(hours=1))
    assert calls == ["/notices"]
    assert json.loads(site["incidentStatus"].read_bytes())["items"]


def test_missing_owner_does_not_block_gateway(db, tmp_path, monkeypatch):
    site = dict(SITE, components={"instance": dict(packageRef="pkg")}, proofs={},
                incidentStatus=tmp_path / "status")
    monkeypatch.setenv("UPDATE_NOTICE_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("UPDATE_PR_ENABLED", "false")
    monkeypatch.setattr(scan, "inventory", lambda *_: BASE)
    monkeypatch.setattr(scan, "sources", lambda *_: [])
    monkeypatch.setattr(scan, "calendar", lambda *_: [ISSUE])

    def unavailable(*args):
        raise TimeoutError

    with pytest.raises(ValueError, match="PARTIAL"):
        workflow.surveillance(site, db, unavailable, None, "1", NOW)
    assert json.loads(site["incidentStatus"].read_bytes())["items"]
    monkeypatch.setattr(journal.os, "replace", lambda *_: pytest.fail("duplicate projection"))
    workflow.surveillance(site, db, lambda route, payload: payload, None, "2", NOW + timedelta(hours=1))
    assert not db.execute("SELECT id FROM pending").fetchall()


@pytest.fixture
def monitored(tmp_path, monkeypatch):
    monkeypatch.setenv("UPDATE_NOTICE_PUBLISH_ENABLED", "true")
    monkeypatch.setenv("UPDATE_PR_ENABLED", "true")
    monkeypatch.setattr(scan, "inventory", lambda c, clock: c["image"])
    monkeypatch.setattr(scan, "sources", lambda *_: [])
    monkeypatch.setattr(scan, "calendar", lambda c, clock: c["issues"])
    component = dict(packageRef="pkg", edits={}, image=BASE, issues=[ISSUE])
    return dict(SITE, components={"instance": component}, proofs={}, incidentStatus=tmp_path / "status")


def visit(site, db, hour):
    workflow.surveillance(site, db, lambda route, data: data, None, str(hour), NOW + timedelta(hours=hour))
    return json.loads(site["incidentStatus"].read_bytes())["items"][0]


def add_proof(monitored, db, key):
    scratch = journal.open_history(":memory:")
    site, item, _ = candidate(scratch)
    scratch.close()
    proof = site["proofs"][key]
    baseline = journal.prepare(SITE, "instance", BASE, ISSUE, "1", NOW, db)
    proof["candidate"] = {k: v for k, v in item["notice"].items()
                          if k not in baseline and k not in ("proposalHash", "decisionRef")}
    monitored["proofs"][key] = proof


def test_expired_proof_then_replacement(monitored, db):
    key = journal.prepare(SITE, "instance", BASE, ISSUE, "1", NOW, db)["noticeId"]
    add_proof(monitored, db, key)
    proof = monitored["proofs"][key]
    proof["candidate"]["candidateExpiresAt"] = NOW.isoformat()
    assert visit(monitored, db, 0)["severity"] == "HIGH"
    assert journal.previous(db, key)["state"] == "BLOCKED"
    proof["candidate"]["candidateExpiresAt"] = FUTURE
    workflow.surveillance(monitored, db, lambda route, data: data, gh, "2", NOW + timedelta(hours=1))
    updated = journal.previous(db, key)
    assert updated["state"] == "READY_FOR_REVIEW"
    assert updated["lastSeenAt"] == NOW.isoformat()


@pytest.mark.parametrize("task", ["qualify", "ensure_pr"])
def test_independent_retry(monitored, db, monkeypatch, task):
    calls, scans = [], []
    monkeypatch.setattr(scan, "sources", lambda *_: scans.append(1) or [])
    key = journal.prepare(SITE, "instance", BASE, ISSUE, "1", NOW, db)["noticeId"]
    if task == "qualify":
        add_proof(monitored, db, key)
    else:
        monitored["components"]["instance"]["edits"]["id"] = {"blob": "b"}

    def flaky(*args):
        calls.append(1)
        if len(calls) < 3:
            raise TimeoutError
        return 42

    monkeypatch.setattr(workflow, task, flaky)
    for hour, attempts in enumerate([1, 2, 2, 3, 3]):
        assert visit(monitored, db, hour)["severity"] == "HIGH"
        assert len(calls) == attempts and len(scans) == 1
    assert not db.execute("SELECT 1 FROM retries").fetchall()


def test_verified_image(monitored, db):
    component = monitored["components"]["instance"]
    assert not visit(monitored, db, 0)["treatmentVerified"]
    component["issues"] = []
    assert not visit(monitored, db, 168)["treatmentVerified"]
    component["image"] = dict(BASE, currentImageId="sha256:" + "2"*64)
    monitored["components"] = {"other": component}
    assert not visit(monitored, db, 336)["treatmentVerified"]
    monitored["components"] = {"instance": component}
    before = monitored["incidentStatus"].read_bytes()
    monitored["components"]["other"] = {}
    with pytest.raises(ValueError, match="PARTIAL"):
        visit(monitored, db, 504)
    assert monitored["incidentStatus"].read_bytes() == before
    del monitored["components"]["other"]
    assert visit(monitored, db, 505)["treatmentVerified"]
    component["issues"] = [dict(ISSUE, severity="MEDIUM")]
    assert not visit(monitored, db, 673)["treatmentVerified"]


def test_superseded_timeout(db):
    def owner(route, payload):
        if payload["notice"]["revision"] == 1:
            raise TimeoutError
        return payload

    for version in ("1", "2"):
        n = journal.prepare(SITE, "instance", dict(BASE, currentVersion=version), ISSUE, version, NOW, db)
        journal.record(db, n, {}, workflow.validator(), True)
        if version == "1":
            with pytest.raises(TimeoutError):
                journal.deliver(db, owner)
    journal.deliver(db, owner)
    assert not db.execute("SELECT 1 FROM pending").fetchall()
    assert db.execute("SELECT 1 FROM events WHERE kind='SUPERSEDED'").fetchone()
