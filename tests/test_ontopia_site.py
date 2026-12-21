import contextlib
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/privileged_executor"))
import ontopia_site as a
import semantic_t2_install_books as books

OLD = dict(snapshotDirectory="/snap/old", manifestSha256="a"*64)
NEW = dict(snapshotDirectory="/snap/new", manifestSha256="b"*64)


def test_usage_readonly_one_snapshot():
    result = dict(complete=True, publications=[dict(id="pub", release="set", uris=["urn:a"])],
                  rules=[dict(id="rule", release="set", uris=["urn:b"])])
    calls = []
    def query(sql):
        calls.append(sql)
        return result
    for _ in range(2):
        assert a.execute({}, SimpleNamespace(psql=query), "usage", None) == result
    assert calls == [a.USAGE]*2
    assert a.USAGE.strip().startswith("BEGIN READ ONLY;")
    for term in ("semantic_publication_member", "semantic_dependency", "codelist_receipt",
                 "propertyIri", "rangeIri", "schemeIri", "branchIri", "codelist_page"):
        assert term in a.USAGE
    for term in ("sealed", "codelist_pending", "observations", "original", "description"):
        assert term not in a.USAGE
    result["rules"][0]["raw"] = "denied"
    with pytest.raises(ValueError):
        a.execute({}, SimpleNamespace(psql=query), "usage", None)


def test_calculate_projection_is_private_and_repeatable(tmp_path, monkeypatch):
    jar = tmp_path / a.drain.HARNESS
    release = dict(site=dict(path=str(tmp_path / "site")))
    pin = a.w.sha(b"calculator")
    cfg = dict(socket="sock", semantic=dict(discoveryDrain=dict(harnessSha256=pin)),
               semanticT2Base=dict(releases={"48": release}))
    env = [k+"="+v for k, v in zip(books.MIRROR_KEYS, ("true", *books.weekly_values(OLD)))]
    doc = dict(Config=dict(Env=env, Image="image", Entrypoint=a.semantic.ENTRY), Mounts=[], Image="image")
    monkeypatch.setattr(a, "row_bytes", lambda path, *args, **kw: b"calculator" if path == jar else b"")
    frame = dict(activeReferences=[])
    monkeypatch.setattr(a.drain, "material_frame", lambda *args, **kw: frame)
    monkeypatch.setattr(a.drain, "materials", lambda *args, **kw: a.drain.digest(frame))
    def calculate(socket, image, harness, config, mounts, **kw):
        assert (socket, image, harness) == ("sock", "image", jar)
        assert [x.split("=", 1)[1] for x in config["Env"]] == ["true", *a.values(NEW)]
        return "d"*64
    monkeypatch.setattr(a.drain, "calculate", calculate)
    for _ in range(2):
        assert a.measure(cfg, 49, doc, NEW) == "d"*64
        assert doc["Config"]["Env"] == env and NEW["manifestSha256"] not in str(env)
    cfg["semantic"]["discoveryDrain"]["harnessSha256"] = "0"*64
    with pytest.raises(ValueError, match="harness"):
        a.measure(cfg, 49, doc, NEW)


def test_release_configtree_and_partial_return(tmp_path, monkeypatch):
    env = ["SPRING_CONFIG_IMPORT=configtree:/cfg/"]
    origin = dict(Config=dict(Env=env), Mounts=[dict(Type="bind", RW=False, Source=str(tmp_path), Destination="/cfg")])
    result, _ = books.row_environment(env, a.w.require, origin=origin, mirror=OLD)
    origin["Config"]["Env"] = result
    assert a.tree_for(origin, OLD) == tmp_path
    monkeypatch.setattr(a, "row_bytes", lambda p, *args, **kw: p.read_bytes())
    monkeypatch.setattr(a.os, "fchmod", lambda *args: None, raising=False)
    (tmp_path / a.WEEKLY_FILES[0]).write_text(NEW["snapshotDirectory"])
    a.publish_tree(tmp_path, OLD, OLD, NEW)
    assert not list(tmp_path.iterdir())
    a.publish_tree(tmp_path, NEW, OLD, OLD)
    a.publish_tree(tmp_path, NEW, OLD, OLD)
    assert tuple((tmp_path / name).read_text() for name in a.WEEKLY_FILES) == a.values(NEW)
    (tmp_path / a.WEEKLY_FILES[1]).write_text("foreign")
    with pytest.raises(ValueError, match="weekly_tree"):
        a.publish_tree(tmp_path, OLD, OLD, NEW)


@pytest.fixture
def cohort(tmp_path, monkeypatch):
    c = object.__new__(a.Cohort)
    c.cfg, c.version, c.name, c.cid = {}, 49, "configured", "cid"
    c.sup, c.profile = dict(statusPath="status"), {}
    c.site = SimpleNamespace(state=tmp_path)
    c.txn = dict(id="txn", old=OLD, new=NEW, source="s", target="t", generation=3, decision="ref")
    c.frame = dict(state="DRAINED", generation=3, beginDecision="ref", databaseConfigurationDigest="s")
    c.binding, c.initial, c.tree = NEW, OLD, tmp_path
    c.doc = dict(Config={}, HostConfig={}, Mounts=[], Image="img", State=dict(Status="running", Running=True, Pid=123))
    c.kind = "APPLICATION_RUNNING"
    c.guard = lambda: None
    c.closed = lambda sup: None
    c.verify = lambda: dict(configurationDigest="t", manifestSha256=NEW["manifestSha256"])
    def process(kind):
        if kind != c.kind:
            raise a.pipeline.Held("kind")
        return {"pid": 123}
    c.process = process
    c.engine = SimpleNamespace(inspect=lambda cid: c.doc)
    c.providers = lambda: [{"providerId": "ONTOPIA_MIRROR", "enabled": True}]
    c.ready = lambda *args: process("APPLICATION_RUNNING")
    c.check_verified = lambda *args: True
    def journal(path, **kw):
        path.mkdir(exist_ok=True)
    monkeypatch.setattr(a, "Journal", journal)
    def save(path, data, **kw):
        path.write_bytes(a.w.encode(data))
    monkeypatch.setattr(a, "save", save)
    monkeypatch.setattr(a.runbooks, "Books", lambda *args, **kw: None)
    monkeypatch.setattr(a, "read", lambda path: dict(state="ACTIVE") if path == "status" else a.w.parse(path.read_bytes()))
    monkeypatch.setattr(a.pipeline, "verified", lambda *args: contextlib.nullcontext(999))
    return c


def test_lost_replies_resume_each_effect_once(cohort, monkeypatch):
    c = cohort
    calls = []
    def lost(op):
        calls.append(op)
        raise subprocess.TimeoutExpired(op, 1)
    def stop(*args):
        c.doc["State"].update(Status="exited", Running=False, Pid=0)
        lost("stop")
    def gate(*args):
        c.doc["State"].update(Status="running", Running=True, Pid=123)
        c.kind = "GATE_WAITING"
        lost("stage")
    def signal(*args):
        c.kind = "APPLICATION_RUNNING"
        lost("start")
    c.engine.call, c.engine.start_gate = stop, gate
    monkeypatch.setattr(a, "publish_tree", lambda *args, **kw: None)
    monkeypatch.setattr(a.semantic, "signal_once", signal)
    for op in ("stop", "stage", "start"):
        if op == "start":
            with pytest.raises(ValueError):
                c.transition(op)
            c.frame.update(state="ACTIVE", generation=4, databaseConfigurationDigest="t")
        with pytest.raises(subprocess.TimeoutExpired):
            c.transition(op)
        assert c.transition(op)["started" if op == "start" else "workersStopped"]
    assert calls == ["stop", "stage", "start"]
    assert c.probe()["discovery"]
    assert c.probe()["manifestSha256"] == NEW["manifestSha256"]
    c.frame.update(databaseConfigurationDigest="foreign")
    with pytest.raises(ValueError):
        c.probe()
    with pytest.raises(ValueError):
        c.transition("stop")


def test_probe_requires_live_mirror_and_active(cohort, monkeypatch):
    c = cohort
    with pytest.raises(ValueError):
        c.probe()
    c.frame.update(state="ACTIVE", databaseConfigurationDigest="t")
    c.site.cfg = {}
    del c.verify
    monkeypatch.setattr(a, "check_tree", lambda *args, **kw: None)
    monkeypatch.setattr(a, "measure", lambda *args: "t")
    calls = []
    monkeypatch.setattr(a.w, "verify", lambda cfg, path, pin: calls.append((path, pin)))
    assert c.probe()["discovery"]
    assert calls == [(Path("/snap/new"), "b"*64)]
    monkeypatch.setattr(a.w, "verify", lambda *args: a.require(False, "mirror"))
    with pytest.raises(ValueError, match="mirror"):
        c.probe()


def test_lost_book_receipts_reconciled_from_cohort(cohort, monkeypatch):
    c = cohort
    calls = []
    state = {"state": "ACTIVE"}
    def closed(sup):
        if state["state"] != "WAITING":
            raise a.pipeline.Held("busy")
    c.closed = closed
    journal = SimpleNamespace(effect=lambda op, proposal, fn: fn())
    monkeypatch.setattr(a, "Journal", lambda *args, **kw: journal)
    def book(op, version, *approved):
        assert version == 49
        if not approved:
            return dict(observation=dict(lease=dict(state="LEASE_READY"), authorization=dict(sequence=49)),
                        planSha256="a"*64)
        calls.append(op)
        state["state"] = "WAITING" if op == "stop" else "ACTIVE"
        raise subprocess.TimeoutExpired(op, 1)
    monkeypatch.setattr(a.runbooks, "Books", lambda *args, **kw: SimpleNamespace(call=book))
    monkeypatch.setattr(a.runbooks, "stop", lambda books, v, p, record: books.call("stop", v, p["planSha256"]))
    c.engine.call = lambda *args: c.doc["State"].update(Status="exited", Pid=0, Running=False)
    with pytest.raises(subprocess.TimeoutExpired):
        c.transition("stop")
    assert c.transition("stop")["workersStopped"]
    c.frame.update(state="ACTIVE", generation=4, databaseConfigurationDigest="t")
    c.kind = "GATE_WAITING"
    c.doc["State"].update(Status="running", Running=True, Pid=123)
    orig = a.read
    def read(path):
        if path == "status":
            return state
        if path.name == NEW["manifestSha256"]:
            return dict(pid=123)
        return orig(path)
    monkeypatch.setattr(a, "read", read)
    monkeypatch.setattr(a.semantic, "signal_once", lambda *args: setattr(c, "kind", "APPLICATION_RUNNING"))
    with pytest.raises(subprocess.TimeoutExpired):
        c.transition("start")
    assert c.transition("start")["started"]
    assert calls == ["stop", "start"]


def test_adapter_timeout_leaves_pending_for_new_lock_owner(tmp_path, monkeypatch):
    cfg = dict(profile=str(tmp_path / "profile"), stateDirectory=str(tmp_path), lockFd=7,
               buildSeconds=123, commands={"stage": [sys.executable, "-I", "-B", "adapter", "stage"]})
    site = a.w.Site(cfg)
    site.pending.write_bytes(b"pending")
    def timeout(argv, limit, data, **kw):
        assert argv[-1] == "7" and kw["pass_fds"] == (7,)
        raise subprocess.TimeoutExpired(argv, limit)
    monkeypatch.setattr(a.w, "run", timeout)
    with pytest.raises(SystemExit) as exc:
        site.call("stage")
    assert exc.value.code == 75 and site.pending.read_bytes() == b"pending"


def test_ack_idempotent_and_conditional(tmp_path, monkeypatch):
    path = tmp_path / "schedule.json"
    request = str(a.w.uuid.uuid4())
    row = dict(intervalSeconds=90000, requestId=request, revision=2)
    a.w.atomic(path, a.w.encode(row))
    ack = dict(requestId=request, outcome="installed", finishedAt=100)
    assert a.schedule(path, ack) == {"acknowledged": True}
    assert a.w.parse(path.read_bytes()) == dict(row, requestId=None, lastAck=ack)
    monkeypatch.setattr(a.w, "atomic", lambda *args: pytest.fail("duplicate write"))
    assert a.schedule(path, ack) == {"acknowledged": True}
    with pytest.raises(ValueError, match="request_mismatch"):
        a.schedule(path, dict(ack, requestId=str(a.w.uuid.uuid4())))

def test_literal_binding(tmp_path):
    env = ["SPRING_CONFIG_IMPORT=configtree:/cfg/"]
    env.extend(k+"="+v for k,v in zip(books.MIRROR_KEYS, ("true", *a.values(OLD))))
    doc = dict(Config=dict(Env=env), Mounts=[dict(Type="bind", RW=False, Source=str(tmp_path), Destination="/cfg")])
    assert a.tree_for(doc, OLD) == tmp_path
    assert a.literal(doc, OLD)


def test_live_provider_required(cohort):
    cohort.frame.update(state="ACTIVE", databaseConfigurationDigest="t")
    for rows in ([], [dict(providerId="ONTOPIA_MIRROR", enabled=False)]):
        cohort.providers = lambda: rows
        with pytest.raises(ValueError, match="discovery"):
            cohort.probe()


def test_stop_claim_before_effect(cohort, monkeypatch):
    c = cohort
    path = c.site.state / "txn-3-stop"
    path.mkdir()
    (path / "stop.claim").write_text("{}")
    active = [True]
    def closed(sup):
        if active[0]:
            raise a.pipeline.Held("active")
    c.closed = closed
    monkeypatch.setattr(a, "Journal", lambda p, **kw: SimpleNamespace(
        effect=lambda op, plan, fn: pytest.fail("claimed") if (p/(op+".claim")).exists() else fn()))
    monkeypatch.setattr(a.runbooks, "Books", lambda *args, **kw: SimpleNamespace(
        call=lambda *args: dict(observation=dict(lease=dict(state="LEASE_READY")))))
    monkeypatch.setattr(a.runbooks, "stop", lambda *args: active.clear() or active.append(False))
    c.engine.call = lambda *args: c.doc["State"].update(Status="exited", Pid=0, Running=False)
    assert c.transition("stop")["workersStopped"]
    assert (path/"stop.claim").exists()


def test_signal_claim_retires_gate(cohort, monkeypatch):
    c = cohort
    c.binding = OLD
    c.frame.update(state="ACTIVE", generation=5, databaseConfigurationDigest="s")
    c.verify = lambda: dict(configurationDigest="s")
    c.kind = "GATE_WAITING"
    c.path = c.site.state / "txn-5-start"
    c.path.mkdir()
    (c.path/"signal.claim").write_text("{}")
    gate = c.site.state / "txn-4-stage"
    gate.mkdir()
    a.save(gate/OLD["manifestSha256"], {"pid":123})
    monkeypatch.setattr(a.semantic, "signal_once", lambda *args: pytest.fail("duplicate"))
    assert c.start() == {"retireGate": True}


def test_live_request(cohort, monkeypatch):
    import vertical_mock_admin
    c = cohort
    del c.providers
    c.site.cfg = {"discoveryTokenFile":"fixture"}
    c.profile["ipv4"] = "127.0.0.1"
    c.cfg["readinessPort"] = 8080
    c.frame.update(state="ACTIVE", databaseConfigurationDigest="t")
    monkeypatch.setattr(vertical_mock_admin, "read_token", lambda cfg: "fixture")
    provider = dict(providerId="ONTOPIA_MIRROR", enabled=True, manifestSha256="a"*64)
    requests = []
    response = SimpleNamespace(status=200, read=lambda limit: a.w.encode(dict(providers=[provider])))
    conn = SimpleNamespace(request=lambda method, path, headers: requests.append((method,path)),
                           getresponse=lambda: response, close=lambda: None)
    monkeypatch.setattr(a.http.client, "HTTPConnection", lambda *args, **kw: conn)
    with pytest.raises(ValueError, match="discovery"):
        c.probe()
    provider["manifestSha256"] = NEW["manifestSha256"]
    assert c.probe()["discovery"]
    response.status = 503
    with pytest.raises(ValueError, match="discovery"):
        c.probe()
    assert requests == [("GET", "/api/semantic/v1/discovery-requests/providers")]*3


def test_restarted_gate_is_never_signalled(cohort, monkeypatch):
    c = cohort
    c.binding = OLD
    c.frame.update(state="ACTIVE", generation=5, databaseConfigurationDigest="s")
    c.verify = lambda: dict(configurationDigest="s")
    c.kind = "GATE_WAITING"
    c.path = c.site.state / "txn-5-start"
    c.path.mkdir()
    gate = c.site.state / "txn-4-stage"
    gate.mkdir()
    a.save(gate/OLD["manifestSha256"], {"pid":122})
    monkeypatch.setattr(a.semantic, "signal_once", lambda *args: pytest.fail("stale gate"))
    assert c.start() == {"retireGate": True}
