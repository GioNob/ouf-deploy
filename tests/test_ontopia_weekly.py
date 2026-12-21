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


IDENTITY = b"true " + b"a"*64 + b" sha256:" + b"f"*64
RESULT = b'[{"providerId":"ONTOPIA_MIRROR","artifactType":"CLASS","candidates":[]}]'


def test_pin_and_java_verification(tmp_path, monkeypatch):
    folder = tmp_path / "snapshot"
    pin = snapshot(folder, "a")["manifestSha256"]
    cfg = dict(socket="/docker.sock", containerName="semantic", buildSeconds=10)

    def verify(argv, timeout):
        if "inspect" in argv:
            return IDENTITY
        assert {"--network=none", "--cap-drop=ALL", "--read-only", "--pull=never",
                "sha256:" + "f"*64, "/app/application.jar", "-Dontopia.manifestSha256=" + pin,
                "-Dloader.main=" + w.PACKAGE + "OntopiaMirrorSearch",
                "org.springframework.boot.loader.launch.PropertiesLauncher",
                f"type=bind,src={folder},dst=/snapshot,readonly"} <= set(argv)
        return RESULT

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
        if "inspect" in argv:
            return IDENTITY
        if "-Dloader.main=" + w.PACKAGE + "OntopiaSnapshotBuilder" in argv:
            mount, = [v for v in argv if v.endswith(",dst=/output")]
            path = Path(mount.split("src=")[1].split(",dst=")[0])
            pin = snapshot(path / "snapshot", "b")["manifestSha256"]
            return f"manifestSha256={pin}\n".encode()
        return RESULT

    if hasattr(w.os, "chown"):
        monkeypatch.setattr(w.os, "chown", lambda *args: None)
    monkeypatch.setattr(w, "run", run)
    cfg = dict(repository="remote", snapshotRoot=tmp_path, downloadSeconds=10, buildSeconds=10, socket="/docker.sock", containerName="semantic")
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

def test_site_observes_missing_week_without_run(tmp_path, capsys):
    due = w.datetime(2026, 12, 22, 3, 17, tzinfo=w.timezone.utc)
    w.deadline(tmp_path, due - w.timedelta(days=1))
    w.deadline(tmp_path, due + w.timedelta(minutes=59))
    assert not capsys.readouterr().out
    w.deadline(tmp_path, due + w.timedelta(hours=1))
    w.deadline(tmp_path, due + w.timedelta(hours=2))
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT missed_week") == 1
    w.atomic(tmp_path / "success.json", w.encode(int(due.timestamp()) + 604801))
    w.deadline(tmp_path, due + w.timedelta(days=8))
    assert not capsys.readouterr().out


def test_rejects_missing_snapshot_and_runtime_drift(tmp_path, monkeypatch):
    folder = tmp_path / "snapshot"
    pin = snapshot(folder, "a")["manifestSha256"]
    cfg = dict(socket="/docker.sock", containerName="semantic", buildSeconds=10)
    bad = RESULT.replace(b'[]', b'[], "diagnostics":{"code":"ONTOPIA_SNAPSHOT_UNAVAILABLE"}')
    calls = iter([IDENTITY, bad, IDENTITY, IDENTITY, RESULT, IDENTITY.replace(b"a"*64, b"c"*64)])
    monkeypatch.setattr(w, "run", lambda *args: next(calls))
    with pytest.raises(ValueError, match="snapshot"):
        w.verify(cfg, folder, pin)
    with pytest.raises(ValueError, match="semantic_drift"):
        w.verify(cfg, folder, pin)

def test_release_delivers_profile_units_and_timer(tmp_path, monkeypatch):
    import importlib.util
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("installer", root / "scripts/install-ouf-a2.py")
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)
    inst.ROOT = tmp_path
    files = {inst.RULE: (b"", 0o440)}
    assert ("ontopia_weekly.py", "tools/privileged_executor/ontopia_weekly.py") in inst.library_sources()
    inst.weekly_files({"runner": "runner"}, files, lambda name: (root / name).read_bytes())
    settings = json.loads(files[tmp_path / "lib/ontopia-weekly.json"][0])
    unit = settings["ONTOPIA_UNIT"]
    assert ("ontopia_site.py", "tools/privileged_executor/ontopia_site.py") in inst.library_sources()
    assert settings["ontopiaCommands"] == {
        op: ["/usr/bin/python3", "-I", "-B", str(tmp_path / "lib/ontopia_site.py"), op]
        for op in ("usage", "calculate", "probe", "stop", "stage", "start")}
    assert settings["ONTOPIA_RUNNER_LABEL"] == "ouf-vps-test"
    assert files[inst.RULE][0].splitlines() == [
        f"runner ALL=(root) NOPASSWD: NOSETENV: /usr/bin/systemctl start {unit}".encode()]
    assert b"ontopia_weekly.py /opt/ouf-a2/profile.json" in files[inst.SYSTEMD / unit][0]
    assert b"--recover" in files[inst.SYSTEMD / "ouf-ontopia-recovery.service"][0]
    assert b"Persistent=true" in files[inst.SYSTEMD / inst.WATCH][0]
    calls = []
    monkeypatch.setattr(inst.subprocess, "run", lambda argv, **kw: calls.append(argv[1:]))
    (tmp_path / "state").mkdir()
    monkeypatch.setattr(inst, "sync_dir", lambda *_: None)
    monkeypatch.setattr(inst, "stage", lambda path, data, mode, stack: write_stage(path, data))
    def write_stage(path, data):
        staged = path.with_suffix(".stage")
        staged.write_bytes(data)
        return staged
    inst.activate_weekly(files)
    assert (tmp_path / "state/ontopia/checked.json").is_file()
    assert calls == [["daemon-reload"], ["enable", "--now", inst.WATCH], ["is-active", "--quiet", inst.WATCH]]
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/ontopia-weekly.json").write_bytes(files[tmp_path / "lib/ontopia-weekly.json"][0])
    binding = dict(snapshotDirectory="/snapshots/old", manifestSha256="a"*64)
    policy = dict(semantic=dict(ontopia=binding, discoveryDrain=dict(maxSeconds=30)),
                  originalProfile=dict(containerName="semantic"), socket="/docker.sock", semanticDatabase={})
    cfg = w.installed_config(tmp_path, policy, tmp_path)
    assert json.loads(Path(cfg["profile"]).read_bytes()) == {"ontopia": binding}
    assert cfg["containerName"] == "semantic"
    assert cfg["commands"] == settings["ontopiaCommands"]
    site = w.Site(dict(cfg, lockFd=19))
    def invoke(argv, timeout, data, **kwargs):
        assert argv == [*site.cfg["commands"]["usage"], "19"]
        assert kwargs == {"pass_fds": (19,)} and data == b"null"
        return b"{}"
    monkeypatch.setattr(w, "run", invoke)
    adapter = tmp_path / "lib/ontopia_site.py"
    adapter.write_bytes((root / "tools/privileged_executor/ontopia_site.py").read_bytes())
    # Exercise the installed argv with the local interpreter on Windows.
    for argv in site.cfg["commands"].values():
        argv[0] = sys.executable
    site.preflight()
    assert site.call("usage") == {}
    monkeypatch.setattr(w, "Path", Path)
    Path(cfg["profile"]).write_bytes(b"updated")
    w.installed_config(tmp_path, policy, tmp_path)
    assert Path(cfg["profile"]).read_bytes() == b"updated"
