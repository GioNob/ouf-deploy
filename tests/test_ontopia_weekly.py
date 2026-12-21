import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "privileged_executor"))
import ontopia_weekly as w


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(w.time, "sleep", lambda _: None)


def snapshot(directory, letter):
    directory.mkdir()
    artifact = b"[]\n"
    raw = w.encode(dict(commit=letter * 40, formatVersion=1, artifactSha256=w.sha(artifact))) + b"\n"
    (directory / "manifest.json").write_bytes(raw)
    (directory / "resources.json").write_bytes(artifact)
    return dict(snapshotDirectory=directory.as_posix(), manifestSha256=w.sha(raw))


def test_pin_and_java_verification(tmp_path, monkeypatch):
    folder = tmp_path / "snapshot"
    pin = snapshot(folder, "a")["manifestSha256"]
    cfg = dict(classpath="classes", buildSeconds=10)

    def verify(argv, timeout):
        assert argv[3] == w.PACKAGE + "OntopiaWeeklyCheck"
        return f"verified={'a'*40}:{pin}\n".encode()

    monkeypatch.setattr(w, "run", verify)
    assert w.verify(cfg, folder, pin) == "a"*40
    (folder / "resources.json").write_bytes(b"[]")
    with pytest.raises(ValueError, match="artifact"):
        w.verify(cfg, folder, pin)
    path = folder / "manifest.json"
    path.write_bytes(path.read_bytes().strip())
    with pytest.raises(ValueError, match="manifest_pin"):
        w.verify(cfg, folder, pin)


def test_build_pinned_checkout(tmp_path, monkeypatch):
    commit = "b" * 40
    def run(argv, timeout):
        if "clone" in argv:
            return b""
        if "rev-parse" in argv:
            return commit.encode()
        if argv[3].endswith("Builder"):
            pin = snapshot(argv[-1], "b")["manifestSha256"]
            return f"manifestSha256={pin}\n".encode()
        return f"verified={commit}:{argv[-1]}\n".encode()

    monkeypatch.setattr(w, "run", run)
    cfg = dict(repository="remote", snapshotRoot=tmp_path, downloadSeconds=10, buildSeconds=10, classpath="cp")
    assert w.prepare(cfg, commit) != w.prepare(cfg, commit)


def test_impact(tmp_path):
    path = tmp_path / "resources.json"
    scheme = dict(type="VOCABULARY", uri="v")
    concept = dict(type="CONCEPT", uri="c", ontology="v", rdf="one")
    p = dict(type="PROPERTY", uri="p", rdf="same")
    path.write_bytes(w.encode([scheme, concept, p, dict(type="CLASS", uri="a")]))
    before = w.terms(tmp_path)
    path.write_bytes(w.encode([scheme, dict(concept, rdf="two"), dict(p, fileSha256="different"),
                              dict(type="RELATIONSHIP", uri="b")]))
    usage = dict(complete=True, publications=[dict(id="pub", release="old", uris=["a", "p"])],
                 rules=[dict(id="rule", release="older", uris=["v"])])
    result = w.impact(before, w.terms(tmp_path), usage)
    assert {r["uri"]: r["change"] for r in result["changes"]} == {
        "a": "removed", "b": "added", "c": "changed", "v": "changed"}
    assert [(r["release"], r["uris"]) for r in result["thsReview"]] == [("old", ["a"]), ("older", ["v"])]


@pytest.fixture
def site(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    old = snapshot(Path("old"), "a")
    new = snapshot(Path("new"), "b")
    for binding in (old, new):
        binding["snapshotDirectory"] = "/" + binding["snapshotDirectory"]
    # Map the absolute site paths to isolated test directories.
    monkeypatch.setattr(w, "Path", lambda path: Path(str(path).lstrip("/")))
    monkeypatch.setattr(w, "verify", lambda *args: None)
    monkeypatch.setattr(w, "prepare", lambda *args: new)
    monkeypatch.setattr(w, "latest", lambda _: "b"*40)
    Path("profile").write_text(json.dumps(dict(ontopia=old, unrelated=123)))
    instance = w.Site(dict(profile="profile", stateDirectory=".", databaseOid="1", repository="remote",
                           maxSeconds=30))
    instance.old, instance.new = old, new
    instance.preflight = lambda: None
    instance.events = []
    instance.row = dict(generation=7, state="ACTIVE", databaseConfigurationDigest="1"*64,
                        urgent=False, urgentEvent=None, beginDecision=None)

    def sql(statement, **options):
        if "discovery_quiescent" in statement:
            return True
        return instance.row.copy()

    def commit(statement, guard):
        row = instance.row
        if "begin_discovery_drain" in statement:
            ref = statement.split("begin_discovery_drain(")[1].split("'")[1]
            row.update(state="DRAINED", beginDecision=ref, deadlineUs=123)
        else:
            target = statement.split("activate_discovery_frame(")[1].split("'")[1]
            row.update(state="ACTIVE", generation=row["generation"]+1, databaseConfigurationDigest=target)
        instance.events.append(row["state"])

    def call(op, payload=None):
        instance.events.append(op)
        binding = w.parse(instance.profile.read_bytes())["ontopia"]
        result = dict(configurationDigest=("1" if binding == old else "2")*64,
                      manifestSha256=binding["manifestSha256"])
        if op == "probe":
            return dict(result, discovery=True)
        if op == "stage":
            return dict(result, workersStopped=True)
        return {"usage": dict(complete=True, publications=[], rules=[]),
                "calculate": dict(configurationDigest="2"*64), "stop": dict(workersStopped=True),
                "start": dict(started=True)}[op]

    instance.psql, instance.guarded_commit, instance.call = sql, commit, call
    return instance


def test_same_commit_no_effect(site, monkeypatch):
    monkeypatch.setattr(w, "latest", lambda _: "a"*40)
    assert site.update() == "unchanged"
    assert not site.events and not site.pending.exists()


def test_unavailable(site, monkeypatch):
    calls = []
    def unavailable(*args):
        calls.append(True)
        raise subprocess.TimeoutExpired("git", 10)
    monkeypatch.setattr(w, "latest", unavailable)
    with pytest.raises(subprocess.TimeoutExpired):
        site.update()
    assert len(calls) == 3 and not site.events


def test_switch(site):
    assert site.update() == "installed"
    assert site.events[-6:] == ["DRAINED", "stop", "stage", "ACTIVE", "start", "probe"]
    assert w.parse(site.profile.read_bytes()) == dict(ontopia=site.new, unrelated=123)
    assert list(site.state.glob("*.installed")) and not site.pending.exists()


@pytest.mark.parametrize("failure", ["stage", "probe", "start"])
def test_return(site, failure):
    original = site.profile.read_bytes()
    call = site.call
    def fault(op, payload=None):
        if op == failure and site.profile.read_bytes() != original:
            raise OSError()
        return call(op, payload)
    site.call = fault
    with pytest.raises(OSError):
        site.update()
    assert site.profile.read_bytes() == original
    assert site.row["state"] == "ACTIVE" and site.row["databaseConfigurationDigest"] == "1"*64
    assert list(site.state.glob("*.returned")) and not site.pending.exists()


def test_crash_after_activation(site):
    call = site.call
    def crash(op, payload=None):
        if op == "start":
            raise SystemExit()
        return call(op, payload)
    site.call = crash
    with pytest.raises(SystemExit):
        site.update()
    site.call = call
    site.recover()
    assert site.row["generation"] == 9 and not site.pending.exists()
    assert w.parse(site.profile.read_bytes())["ontopia"] == site.old


def test_head(monkeypatch):
    # Test the parser without a network endpoint.
    monkeypatch.setattr(w, "urlsplit", lambda _: type("URL", (), dict(
        scheme="https", hostname=True, username=None, query="", fragment="")))
    monkeypatch.setattr(w, "run", lambda *args: b"a"*40 + b"\tHEAD\n")
    assert w.latest("remote") == "a"*40
    monkeypatch.setattr(w, "run", lambda *args: b"bad\tHEAD\n")
    with pytest.raises(ValueError):
        w.latest("remote")


def test_busy_rolls_back_begin(site):
    del site.guarded_commit
    def sql(statement):
        assert statement.index("begin_discovery_drain") < statement.index("DO $quiet$") < statement.index("COMMIT;")
        assert "generation=7 AND state='DRAINED'" in statement
        raise subprocess.CalledProcessError(3, "psql")
    site.sql = sql
    with pytest.raises(subprocess.CalledProcessError):
        site.update()
    assert "stop" not in site.events and not site.pending.exists()


def test_site_unavailable(site):
    def unavailable(*args):
        site.events.append("offline")
        raise OSError()
    site.call = unavailable
    with pytest.raises(OSError):
        site.update()
    assert site.events == ["offline"] * 3 and not site.pending.exists()


def test_wait_for_existing_work(site, monkeypatch):
    psql = site.psql
    ready = iter([False, True])
    def observe(statement, **options):
        if "discovery_quiescent" in statement:
            return next(ready)
        return psql(statement, **options)
    site.psql = observe
    assert site.update() == "installed"
    assert site.events.count("DRAINED") == 1


def test_interrupted_return_after_failed_stage(site):
    call = site.call
    def failure(op, payload=None):
        if op == "stage" and w.parse(site.profile.read_bytes())["ontopia"] == site.new:
            raise OSError()
        if op == "start":
            raise SystemExit()
        return call(op, payload)
    site.call = failure
    with pytest.raises(SystemExit):
        site.update()
    site.call = call
    site.recover()
    assert site.row["generation"] == 8 and not site.pending.exists()
