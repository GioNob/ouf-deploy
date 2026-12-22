import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace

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
    return dict(enabled=True, snapshotDirectory=directory.as_posix(), manifestSha256=w.sha(raw))


IDENTITY = b"true " + b"a"*64 + b" sha256:" + b"f"*64
IMAGE = IDENTITY.decode().split()[-1]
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


@pytest.mark.parametrize("entry", ["regular", "link", "special", "linked_root"])
def test_build_pinned_checkout(tmp_path, monkeypatch, entry):
    commit = "b" * 40
    synced, modes, directories, directory_modes = [], [], [], []
    real_lstat = Path.lstat

    def lstat(path):
        result = real_lstat(path)
        if (entry == "linked_root" and path.name == "snapshot"
                or entry in ("link", "special") and path.name == "it.ttl"):
            kind = stat.S_IFIFO if entry == "special" else stat.S_IFLNK
            return os.stat_result((kind, *result[1:]))
        return result

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(w, "sync_dir", directories.append)
    monkeypatch.setattr(w, "os", SimpleNamespace(
        name="posix", chown=lambda *args: None,
        fsync=lambda fd: synced.append(os.fstat(fd).st_ino),
        fchmod=lambda fd, mode: modes.append((os.fstat(fd).st_ino, mode))))
    monkeypatch.setattr(Path, "chmod", lambda path, mode: directory_modes.append((path, mode)))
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
            labels = path / "snapshot" / "label-sources" / "nested"
            labels.mkdir(parents=True)
            (labels / "it.ttl").write_bytes(b"label")
            return f"manifestSha256={pin}\n".encode()
        return RESULT

    monkeypatch.setattr(w, "run", run)
    cfg = dict(repository="remote", snapshotRoot=tmp_path, downloadSeconds=10, buildSeconds=10, socket="/docker.sock", containerName="semantic")
    if entry != "regular":
        with pytest.raises(ValueError, match="snapshot_entry"):
            w.prepare(cfg, commit)
        return
    binding = w.prepare(cfg, commit)
    folder = Path(binding["snapshotDirectory"])
    files = [folder / name for name in ("manifest.json", "resources.json", "label-sources/nested/it.ttl")]
    assert sorted(synced) == sorted(p.stat().st_ino for p in files)
    assert [d.name for d in directories[:-1]] == ["nested", "label-sources", "snapshot"]
    assert directories[-1] == tmp_path
    assert sorted(modes) == sorted((p.stat().st_ino, 0o440) for p in files)
    assert directory_modes == [(p, 0o550) for p in directories[:-1]]
    assert binding != w.prepare(cfg, commit)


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
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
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
    monkeypatch.setattr(w, "runtime", lambda cfg: ([], IDENTITY.decode()))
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
            return dict(result, discovery=True, localMirror=True)
        if op == "stage":
            return dict(result, workersStopped=True)
        return {"usage": dict(complete=True, publications=[], rules=[]),
                "calculate": dict(configurationDigest="2"*64), "stop": dict(workersStopped=True),
                "start": dict(started=True)}[op]

    instance.psql, instance.guarded_commit, instance.call = sql, commit, call
    return instance


def test_same_commit_no_effect(site, monkeypatch):
    monkeypatch.setattr(w, "latest", lambda _: "a"*40)
    w.atomic(site.state / "builder.json", w.encode(dict(image=IMAGE, binding=site.old)))
    assert site.update() == "unchanged"
    assert not site.events and not site.pending.exists()


@pytest.fixture
def same_commit(site, monkeypatch):
    monkeypatch.setattr(w, "latest", lambda _: "a"*40)
    Path("new/manifest.json").write_bytes(Path("old/manifest.json").read_bytes())
    site.new["manifestSha256"] = site.old["manifestSha256"]
    return site


@pytest.mark.parametrize("mismatch", ["missing", "image", "copy", "legacy_return"])
def test_rebuild_once_if_builder_unknown_or_changed(same_commit, monkeypatch, mismatch):
    import ontopia_site as a
    site = same_commit
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    reads = []
    def runtime(cfg):
        reads.append(now[0])
        return [], IDENTITY.decode() if now[0] == 1000000 else IDENTITY.decode().replace("a"*64, "c"*64)
    monkeypatch.setattr(w, "runtime", runtime)
    marker = site.state / "builder.json"
    if mismatch == "legacy_return":
        w.atomic(site.state / "returned.json", w.encode(now[0] - 3600))
    elif mismatch != "missing":
        previous = dict(image="sha256:" + "d"*64 if mismatch == "image" else IMAGE,
                        binding=dict(site.old, snapshotDirectory="/other") if mismatch == "copy" else site.old)
        w.atomic(marker, w.encode(previous))
    w.atomic(site.state / "success.json", w.encode(now[0] - 3600))
    for root in ("old", "new"):
        labels = Path(root) / "label-sources"
        labels.mkdir()
        (labels / "it.ttl").write_bytes(b"same")
    assert w.check(site) == "unchanged"
    assert w.parse(marker.read_bytes()) == dict(image=IMAGE, binding=site.old)
    assert not Path("new").exists() and Path("old/label-sources/it.ttl").exists()
    assert not site.pending.exists() and not list(site.state.glob("*.returned"))
    assert not {"DRAINED", "stop", "stage", "start", "calculate"}.intersection(site.events)
    reads.clear()
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: pytest.fail("mount on idle"))
    monkeypatch.setattr(w, "latest", lambda _: pytest.fail("git on idle"))
    now[0] += 3600
    assert w.check(site) == "idle" and reads == [now[0]]


@pytest.mark.parametrize("key", ["Image", "Id"])
def test_snapshot_mount_must_match_pinned_runtime(tmp_path, key):
    import ontopia_site as a
    cfg = dict(snapshotRoot=str(tmp_path), runtimeIdentity=IDENTITY.decode())
    doc = dict(Id="a"*64, Image=IMAGE,
               Mounts=[dict(Type="bind", RW=False, Source=str(tmp_path), Destination=str(tmp_path))])
    a.snapshot_mount(cfg, doc)
    doc[key] = "different"
    with pytest.raises(ValueError, match="semantic_drift"):
        a.snapshot_mount(cfg, doc)


@pytest.mark.parametrize("difference", ["added", "removed", "renamed", "changed"])
def test_labels_outside_manifest_trigger_switch(same_commit, difference):
    site = same_commit
    for root in ("old", "new"):
        if (root, difference) in (("old", "added"), ("new", "removed")):
            continue
        folder = Path(root) / "label-sources"
        folder.mkdir()
        name = "b.ttl" if root == "new" and difference == "renamed" else "a.ttl"
        (folder / name).write_bytes(b"new" if root == "new" and difference == "changed" else b"old")
    assert site.update() == "installed"
    assert site.events.count("stop") == 1
    assert w.parse(Path("builder.json").read_bytes()) == dict(image=IMAGE, binding=site.new)


@pytest.mark.parametrize("next_release", [False, True])
def test_rejected_builder_waits_until_due_or_next_release(same_commit, monkeypatch, next_release):
    site = same_commit
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    Path("new/label-sources").mkdir()
    Path("new/label-sources/a.ttl").write_bytes(b"new")
    previous = w.encode(dict(image="sha256:" + "d"*64, binding=site.old))
    w.atomic(Path("builder.json"), previous)
    w.atomic(Path("success.json"), w.encode(now[0] - 3600))
    call = site.call
    def adapter(op, payload=None):
        if op == "probe" and site.row["generation"] == 8:
            assert Path("builder.json").read_bytes() == previous
            raise ValueError("discovery")
        return call(op, payload)
    site.call = adapter
    assert w.check(site) == "skipped"
    assert site.row["generation"] == 9 and Path("builder.json").read_bytes() == previous
    now[0] += 3600
    assert w.check(site) == "idle" and site.events.count("usage") == 1
    if next_release:
        monkeypatch.setattr(w, "runtime", lambda cfg: ([], IDENTITY.decode().replace("f"*64, "e"*64)))
    else:
        now[0] += w.DEFAULT_INTERVAL - 3600
    assert w.check(site) == "installed"
    assert w.parse(Path("builder.json").read_bytes())["image"] == ("sha256:" + "e"*64 if next_release else IMAGE)


@pytest.mark.parametrize("failure", ["builder_pin", "download_failed", "impact", "plan"])
@pytest.mark.parametrize("due", [False, True])
def test_persistent_build_failure_retries_daily(same_commit, monkeypatch, capsys, failure, due):
    site = same_commit
    now, builds = [1000000], []
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    Path("new/label-sources").mkdir()
    Path("new/label-sources/a.ttl").write_bytes(b"new")
    w.atomic(Path("builder.json"), w.encode(dict(image="sha256:" + "d"*64, binding=site.old)))
    w.atomic(Path("success.json"), w.encode(now[0] - (w.DEFAULT_INTERVAL if due else 3600)))
    prepare, call = w.prepare, site.call
    def build(cfg, commit):
        builds.append(now[0])
        if failure in ("builder_pin", "download_failed"):
            raise ValueError(failure)
        return prepare(cfg, commit)
    monkeypatch.setattr(w, "prepare", build)
    if failure == "impact":
        monkeypatch.setattr(w, "impact", lambda *_: w.require(False, "impact"))
    if failure == "plan":
        site.call = lambda op, payload=None: dict(configurationDigest="bad") if op == "calculate" else call(op, payload)
    for _ in range(26):
        w.check(site)
        assert not site.pending.exists()
        now[0] += 3600
    if failure == "download_failed":
        assert len(builds) == 26
    else:
        assert builds == [1000000, 1000000 + w.BUILD_RETRY]
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1
    assert site.row["generation"] == 7 and "stop" not in site.events


@pytest.mark.parametrize("when", ["forward", "return"])
@pytest.mark.parametrize("interruption", [None, "restarting", "regated"])
@pytest.mark.parametrize("orphan", [False, True])
def test_app_dies_while_probe_job_in_flight(site, monkeypatch, capsys, when, interruption, orphan):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    monkeypatch.setattr(w.time, "time", lambda: 1000000)
    clock = [0.0]
    monkeypatch.setattr(w.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(w.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    app = dict(alive=True, job=False)
    call, sql = site.call, site.psql
    target = {"forward": 8, "return": 9}[when]

    def psql(statement, **kw):
        if "discovery_quiescent" in statement:
            if app["job"] and app["alive"] and not orphan:
                app["job"] = False  # Only the restarted worker can complete it.
                return False
            return not app["job"]
        return sql(statement, **kw)

    def adapter(op, payload=None):
        if op == "probe" and site.row["generation"] == 8 and when == "return":
            raise OSError()
        if op == "probe" and site.row["generation"] == target and not app.get("crashed"):
            app.update(job=True, alive=False, crashed=True)
            raise SystemExit()
        if op == "start" and not app["alive"]:
            if not app.get("gate"):
                return {"retireGate": True}
            app["alive"] = True
        if op == "stage" and not app["alive"]:
            assert site.row["generation"] == target and site.row["state"] == "ACTIVE"
            assert w.parse(site.profile.read_bytes())["ontopia"] == (site.new if when == "forward" else site.old)
            app["gate"] = True
        elif op == "stage" and app["job"]:
            assert orphan and when == "forward" and site.row["state"] == "DRAINED"
            assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
        return call(op, payload)

    site.call, site.psql = adapter, psql
    with pytest.raises(SystemExit):
        w.check(site)
    app["gate"] = False
    recovered_at = clock[0]
    if interruption:
        write = w.atomic

        def interrupt(path, data, **kw):
            write(path, data, **kw)
            if path == site.pending and w.parse(data)["state"] == interruption:
                raise SystemExit()

        monkeypatch.setattr(w, "atomic", interrupt)
        with pytest.raises(SystemExit):
            site.recover()
        monkeypatch.setattr(w, "atomic", write)
    assert w.check(site) == "recovered"
    assert app["alive"] and not site.pending.exists()
    if orphan or when == "return":
        assert app["job"]  # Closing the journal did not depend on cleanup.
    else:
        assert not app["job"]
    assert clock[0] == recovered_at
    assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
    assert site.row["generation"] == 9 and site.row["databaseConfigurationDigest"] == "1"*64
    assert w.check(site) == "idle"
    assert not (site.state / "success.json").exists()
    if orphan or when == "return":
        assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1


@pytest.mark.parametrize("fault", ["local", "busy", "race"])
def test_source_deferral_before_drain(site, monkeypatch, capsys, fault):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    monkeypatch.setattr(w.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(w.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    site.cfg.update(maxSeconds=7200, operationSeconds=45)
    call, sql, commit, builds = site.call, site.psql, site.guarded_commit, []
    busy = fault == "busy"

    def adapter(op, payload=None):
        result = call(op, payload)
        if op == "probe" and fault == "local":
            result.pop("localMirror")  # discovery alone is not local proof.
        return result

    def transaction(statement, guard):
        nonlocal busy
        if fault == "race":
            busy = True
            raise subprocess.CalledProcessError(3, "psql")
        commit(statement, guard)

    site.call, site.guarded_commit = adapter, transaction
    site.psql = lambda s, **kw: not busy if "discovery_quiescent" in s else sql(s, **kw)
    def build(*args):
        builds.append(1)
        return site.new
    monkeypatch.setattr(w, "prepare", build)
    for _ in range(2):
        started = now[0]
        assert w.check(site) == "skipped"
        assert now[0] - started <= 45
        assert not site.pending.exists() and "stop" not in site.events
        assert site.row["state"] == "ACTIVE" and site.row["generation"] == 7
        assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
        assert not (site.state / "success.json").exists()
        now[0] += w.DEFAULT_INTERVAL - 1
        assert w.check(site) == "idle"
        now[0] += 1
    assert len(builds) == int(fault == "race")
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1
    site.call, site.guarded_commit, site.psql = call, commit, sql
    assert w.check(site) == "installed"


@pytest.mark.parametrize("interrupt", [False, True])
def test_busy_candidate_v33_veto_and_automatic_retry(site, monkeypatch, capsys, interrupt):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    call, sql, commit = site.call, site.psql, site.guarded_commit
    attempts = []
    busy = False

    def adapter(op, payload=None):
        nonlocal busy
        if op == "probe" and site.row["generation"] == 8:
            busy = True
            raise ValueError("discovery")
        return call(op, payload)

    def transaction(statement, guard):
        if busy:
            attempts.append(now[0])
            assert "begin_discovery_drain" in statement
            raise subprocess.CalledProcessError(3, "psql")
        commit(statement, guard)

    site.call, site.guarded_commit = adapter, transaction
    site.psql = lambda s, **kw: not busy if "discovery_quiescent" in s else sql(s, **kw)
    if interrupt:
        write = w.atomic
        def crash(path, data, **kw):
            write(path, data, **kw)
            if path == site.state / "checking.json" and w.parse(data).get("outcome") == "skipped":
                raise SystemExit()
        monkeypatch.setattr(w, "atomic", crash)
        with pytest.raises(SystemExit):
            w.check(site)
        monkeypatch.setattr(w, "atomic", write)
        monkeypatch.setattr(w, "prepare", lambda *args: pytest.fail("duplicate build"))
    assert w.check(site) == "skipped"
    assert not (site.state / "checking.json").exists()
    proof, = site.state.glob("*.check.json")
    assert w.parse(proof.read_bytes())["outcome"] == "skipped"
    monkeypatch.setattr(w, "prepare", lambda *args: pytest.fail("duplicate build"))
    for _ in range(2):
        now[0] += 3600
        assert w.check(site) == "skipped"
        assert site.row["state"] == "ACTIVE" and site.row["generation"] == 8
        assert w.parse(site.pending.read_bytes())["state"] == "returning"
        assert not list(site.state.glob("*.returned")) and not list(site.state.glob("*.installed"))
        assert site.events.count("stop") == 1
    busy = False
    now[0] += 3600
    assert w.check(site) == "recovered"
    assert site.row["generation"] == 9 and site.row["databaseConfigurationDigest"] == "1"*64
    assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
    assert not site.pending.exists() and w.check(site) == "idle"
    assert attempts == [1000000] * (1 + interrupt) + [1003600, 1007200]
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1


@pytest.mark.parametrize("event", ["semantic_down", "request", "job_done"])
def test_deferred_window(site, monkeypatch, event, capsys):
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    st = dict(busy=False, alive=True, gate=False)
    plan = dict(requestId=None, intervalSeconds=7776000)
    call, sql, commit = site.call, site.psql, site.guarded_commit

    def adapter(op, payload=None):
        if op == "schedule":
            return plan
        if op == "ack":
            assert not site.pending.exists() and payload["requestId"] == plan["requestId"]
            plan["requestId"] = None
            return {}
        if op == "probe" and site.row["generation"] == 8:
            st["busy"] = True
            raise ValueError("discovery_timeout")
        if op == "stage":
            st["gate"] = True
        if op == "start" and not st["alive"]:
            if not st["gate"]:
                return {"retireGate": True}
            st["alive"] = True
        return call(op, payload)

    def transaction(statement, guard):
        if st["busy"]:
            raise subprocess.CalledProcessError(3, "psql")
        commit(statement, guard)

    site.call, site.guarded_commit = adapter, transaction
    site.psql = lambda s, **kw: not st["busy"] if "discovery_quiescent" in s else sql(s, **kw)
    assert w.check(site) == "skipped" and site.pending.exists()
    if event == "semantic_down":
        st.update(alive=False, gate=False)
    elif event == "request":
        request = plan["requestId"] = str(w.uuid.uuid4())
        now[0] += 3600
        assert w.check(site) == "skipped" and plan["requestId"] == request
        assert site.events.count("usage") == site.events.count("stop") == 1
        st["busy"] = False
    else:
        st["busy"] = False
    now[0] += 3600
    result = w.check(site)
    if event == "semantic_down":
        assert result == "skipped" and st["alive"] and site.pending.exists()
        assert site.row["generation"] == 8 and site.events.count("usage") == 1
    elif event == "request":
        assert result == "installed" and plan["requestId"] is None
        assert w.parse(Path(request + ".check.json").read_bytes())["reason"] == "immediate"
        assert not site.pending.exists() and site.row["generation"] == 10
    else:
        assert result == "recovered" and not site.pending.exists()
        assert site.row["generation"] == 9 and site.events.count("usage") == 1
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1


def test_unavailable(site, monkeypatch):
    calls = []
    def unavailable(*args):
        calls.append(True)
        raise subprocess.TimeoutExpired("git", 10)
    monkeypatch.setattr(w, "latest", unavailable)
    with pytest.raises(subprocess.TimeoutExpired):
        site.update()
    assert len(calls) == 3 and not site.events


@pytest.mark.parametrize("persistent", [False, True])
def test_rejected_snapshot_does_not_block_return(site, monkeypatch, capsys, persistent):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    call = site.call
    searches, builds = [], []
    prepare = w.prepare
    def build(*args):
        builds.append(now[0])
        return prepare(*args)
    monkeypatch.setattr(w, "prepare", build)
    blocked = False
    c = object.__new__(a.Cohort)
    c.site, c.frame, c.cid, c.profile, c.sup, c.version = site, site.row, "cid", {}, {}, 1
    c.process = lambda kind: 42
    c.ready = c.check_verified = c.guard = lambda *args: None
    c.verify = lambda: dict(configurationDigest=site.row["databaseConfigurationDigest"],
                            manifestSha256=c.binding["manifestSha256"])

    def search(pin):
        nonlocal blocked
        searches.append(pin)
        if pin == site.new["manifestSha256"] and now[0] == 1000000:
            blocked = True
        if blocked:
            raise ValueError("discovery")

    def adapter(op, payload=None):
        if op == "probe":
            c.txn = w.parse(site.pending.read_bytes())
            c.binding = w.parse(site.profile.read_bytes())["ontopia"]
            return c.probe()
        return call(op, payload)

    c.search, site.call = search, adapter
    assert w.check(site) == "skipped"
    assert not site.pending.exists() and c.binding == site.old
    assert set(searches) == {site.new["manifestSha256"]}
    assert w.check(site) == "idle"
    now[0] += w.DEFAULT_INTERVAL
    if persistent:
        assert w.check(site) == "skipped"
        assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
        assert not site.pending.exists()
        for hour in range(1, 5):
            now[0] += 3600
            assert w.check(site) == "idle"
        assert len(builds) == 2
        now[0] = builds[-1] + w.DEFAULT_INTERVAL
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1
    blocked = False
    assert w.check(site) == "installed"
    assert set(searches) == {site.new["manifestSha256"]}
    assert len(list(site.state.glob("*.check.json"))) == len(builds) == 2 + int(persistent)
    assert not (site.state / "probe-incident.json").exists()


def test_blocked_persists_even_on_preliminary_probe(site, monkeypatch, capsys):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    now = [1000000]
    monkeypatch.setattr(w.time, "time", lambda: now[0])
    builds, call = [], site.call
    blocked = False

    def build(*args):
        builds.append(now[0])
        return site.new

    def adapter(op, payload=None):
        nonlocal blocked
        if op == "probe" and w.parse(site.pending.read_bytes())["state"] != "returning":
            if w.parse(site.profile.read_bytes())["ontopia"] == site.new:
                blocked = True
            if blocked:
                raise ValueError("discovery")
        return call(op, payload)

    monkeypatch.setattr(w, "prepare", build)
    site.call = adapter
    assert w.check(site) == "skipped"
    now[0] += w.DEFAULT_INTERVAL
    assert w.check(site) == "skipped"
    for _ in range(4):
        now[0] += 3600
        assert w.check(site) == "idle"
    assert builds == [1000000] and not site.pending.exists()
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1
    assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
    assert site.row["generation"] == 9 and site.row["state"] == "ACTIVE"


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

@pytest.fixture
def timer(tmp_path, monkeypatch):
    import ontopia_site as adapter
    runner = w.Site(dict(stateDirectory=str(tmp_path), profile=str(tmp_path / "active.json"),
                         commands={}, initialBinding={}, scheduleFile=str(tmp_path / "custom.json")))
    monkeypatch.setattr(w.time, "time", lambda: 20000000)
    monkeypatch.setattr(adapter, "snapshot_mount", lambda cfg: None)
    monkeypatch.setattr(w, "runtime", lambda cfg: ([], IDENTITY.decode()))
    runner.initialize_profile()
    w.atomic(tmp_path / "builder.json", w.encode(dict(image=IMAGE, binding={})))
    monkeypatch.setattr(runner, "update", lambda token: "unchanged")
    monkeypatch.setattr(runner, "call", lambda op, payload=None: adapter.execute({}, runner, op, payload))
    return runner


def test_interval(timer, tmp_path, capsys):
    w.atomic(tmp_path / "custom.json", w.encode(dict(intervalSeconds=123456)))
    success = tmp_path / "success.json"
    w.atomic(success, w.encode(20000000 - 123455))
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    assert w.check(timer) == "idle"
    assert not capsys.readouterr().out
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}
    w.atomic(success, w.encode(20000000 - 123456))
    assert w.check(timer) == "unchanged"
    assert w.parse(success.read_bytes()) == 20000000
    proof = w.parse(next(tmp_path.glob("*.check.json")).read_bytes())
    assert proof["reason"] == "scheduled" and proof["requestId"] is None
    assert proof["intervalSeconds"] == 123456


@pytest.mark.parametrize("seconds,expected", [(0, 86400), (7776001, 7776000)])
def test_immediate_and_limits(timer, tmp_path, seconds, expected):
    request = str(w.uuid.uuid4())
    w.atomic(tmp_path / "success.json", w.encode(19999999))
    path = tmp_path / "custom.json"
    w.atomic(path, w.encode(dict(intervalSeconds=seconds, requestId=request)))
    assert w.check(timer) == "unchanged"
    proof = w.parse((tmp_path / (request + ".check.json")).read_bytes())
    assert proof["reason"] == "immediate" and proof["requestId"] == request
    assert proof["requestedIntervalSeconds"] == seconds and proof["intervalSeconds"] == expected
    assert timer.call("schedule") == dict(intervalSeconds=seconds, requestId=None)
    assert w.check(timer) == "idle"


@pytest.mark.parametrize("mode", ["missing", "error", "invalid", "absent_file"])
def test_default_schedule(timer, mode):
    if mode == "missing":
        timer.call = w.Site.call.__get__(timer)
    elif mode == "error":
        def unavailable(op):
            raise subprocess.TimeoutExpired(op, 1)
        timer.call = unavailable
    elif mode == "invalid":
        timer.call = lambda op: dict(intervalSeconds=86400, requestId="bad")
    assert w.planning(timer) == dict(intervalSeconds=604800, requestId=None, reason="scheduled")


def test_recover_immediate_before_new_check(timer, tmp_path):
    request = str(w.uuid.uuid4())
    w.atomic(tmp_path / "custom.json", w.encode(dict(requestId=request)))
    w.atomic(tmp_path / "checking.json", w.encode(dict(w.planning(timer), id=request)))
    w.atomic(timer.pending, b"{}")
    timer.recover = lambda: timer.pending.rename(tmp_path / (request + ".returned"))
    assert w.check(timer) == "recovered"
    assert timer.call("schedule")["requestId"] is None
    assert not (tmp_path / "success.json").exists()
    assert w.parse((tmp_path / (request + ".check.json")).read_bytes())["outcome"] == "recovered"


def test_failed_check_and_lost_ack(timer, tmp_path):
    request = str(w.uuid.uuid4())
    w.atomic(tmp_path / "custom.json", w.encode(dict(requestId=request)))
    call = timer.call
    def unavailable(op, payload=None):
        if op == "ack":
            raise OSError()
        return call(op, payload)
    def failed(token):
        raise ValueError("unavailable")
    timer.call = unavailable
    timer.update = failed
    assert w.check(timer) == "skipped"
    assert not (tmp_path / "success.json").exists()
    timer.call = call
    timer.update = lambda token: pytest.fail("duplicate check")
    assert w.check(timer) == "idle"
    assert w.parse((tmp_path / "custom.json").read_bytes())["lastAck"]["outcome"] == "skipped"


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

def test_manual_dispatch():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / ".github/workflows/ontopia-weekly.yml").read_text()
    assert workflow.split("on:\n", 1)[1].split("\n\n", 1)[0].strip() == "workflow_dispatch:"
    assert 'systemctl start "$UNIT"' in workflow


def test_release_delivers_profile_units_and_timer(tmp_path, monkeypatch):
    import importlib.util
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("installer", root / "scripts/install-ouf-a2.py")
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)
    inst.ROOT = tmp_path
    files = {inst.RULE: (b"", 0o440)}
    assert ("ontopia_weekly.py", "tools/privileged_executor/ontopia_weekly.py") in inst.library_sources()
    import semantic_t2_install_books as books
    books.weekly_files({"runner": "runner"}, files, lambda name: (root / name).read_bytes(),
                       inst.ROOT, inst.RULE, inst.check, inst.unique_keys)
    settings = json.loads(files[tmp_path / "lib/ontopia-weekly.json"][0])
    unit = settings["ONTOPIA_UNIT"]
    assert ("ontopia_site.py", "tools/privileged_executor/ontopia_site.py") in inst.library_sources()
    assert settings["ontopiaCommands"] == {
        op: ["/usr/bin/python3", "-I", "-B", str(tmp_path / "lib/ontopia_site.py"), op]
        for op in ("usage", "calculate", "probe", "stop", "stage", "start", "schedule", "ack")}
    assert settings["ONTOPIA_RUNNER_LABEL"] == "ouf-vps-test"
    assert files[inst.RULE][0].splitlines() == [
        f"runner ALL=(root) NOPASSWD: NOSETENV: /usr/bin/systemctl start {unit}".encode()]
    assert b"ontopia_weekly.py /opt/ouf-a2/profile.json" in files[books.SYSTEMD / unit][0]
    assert b"--timer" in files[books.SYSTEMD / "ouf-ontopia-recovery.service"][0]
    assert b"OnCalendar=hourly" in files[books.SYSTEMD / books.WATCH][0]
    assert b"Persistent=true" in files[books.SYSTEMD / books.WATCH][0]
    calls = []
    monkeypatch.setattr(inst.subprocess, "run", lambda argv, **kw: calls.append(argv[1:]))
    (tmp_path / "state").mkdir()
    monkeypatch.setattr(inst, "sync_dir", lambda *_: None)
    monkeypatch.setattr(inst, "stage", lambda path, data, mode, stack: write_stage(path, data))
    def write_stage(path, data):
        staged = path.with_suffix(".stage")
        staged.write_bytes(data)
        return staged
    books.activate_weekly(files, inst.ROOT)
    assert settings["scheduleFile"] == str(tmp_path / "state/ontopia/schedule.json")
    assert calls == [["daemon-reload"], ["enable", "--now", books.WATCH], ["is-active", "--quiet", books.WATCH],
                     ["start", "--no-block", "ouf-ontopia-recovery.service"]]
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/ontopia-weekly.json").write_bytes(files[tmp_path / "lib/ontopia-weekly.json"][0])
    binding = dict(enabled=True, snapshotDirectory="/snapshots/old", manifestSha256="a"*64)
    policy = dict(semantic=dict(ontopia=binding, discoveryDrain=dict(maxSeconds=30)),
                  originalProfile=dict(containerName="semantic"), socket="/docker.sock", semanticDatabase={})
    cfg = w.installed_config(tmp_path, policy, tmp_path)
    assert cfg["initialBinding"] == binding and not Path(cfg["profile"]).exists()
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
    site.initialize_profile()
    assert w.parse(site.profile.read_bytes()) == {"ontopia": binding}
    site.preflight()
    assert site.call("usage") == {}
    monkeypatch.setattr(w, "Path", Path)
    Path(cfg["profile"]).write_bytes(b"updated")
    w.installed_config(tmp_path, policy, tmp_path)
    assert Path(cfg["profile"]).read_bytes() == b"updated"

@pytest.mark.parametrize("phase", "detected prepared drained stopped installed started verified confirmed returning restored".split())
def test_interrupt_each_state(site, monkeypatch, phase):
    write = w.atomic
    def interrupt(path, data, **kw):
        write(path, data, **kw)
        if path == site.pending and w.parse(data).get("state") == phase:
            raise SystemExit()
    monkeypatch.setattr(w, "atomic", interrupt)
    call = site.call
    def fail(op, payload=None):
        if op == "stage" and w.parse(site.profile.read_bytes())["ontopia"] == site.new:
            raise OSError()
        return call(op, payload)
    if phase in ("returning", "restored"):
        site.call = fail
    with pytest.raises(SystemExit):
        site.update()
    monkeypatch.setattr(w, "atomic", write)
    site.call = call
    assert not Path("builder.json").exists()
    monkeypatch.setattr(w, "runtime", lambda cfg: pytest.fail("lost original builder identity"))
    site.recover()
    assert not site.pending.exists() and site.row["state"] == "ACTIVE"
    assert w.parse(site.profile.read_bytes())["ontopia"] == (site.new if phase in ("verified","confirmed") else site.old)
    if phase in ("verified", "confirmed"):
        assert w.parse(Path("builder.json").read_bytes()) == dict(image=IMAGE, binding=site.new)
    else:
        assert not Path("builder.json").exists()


def test_queue_per_term(site, monkeypatch):
    row = dict(source="rules", id="r", release="old", uris=["urn:a"])
    monkeypatch.setattr(w, "impact", lambda *args: dict(changes=[dict(uri="urn:a", change="removed")],
        thsReview=[row,dict(row,id="s")]))
    site.update("test")
    item, = site.state.glob("ths/*.json")
    assert w.parse(item.read_bytes())["references"] == [dict(row,id=i,uris=["urn:a"]) for i in ("r","s")]
    assert w.parse(item.read_bytes())["status"] == "pending"


def test_bootstrap_once(site, monkeypatch):
    import ontopia_site as a
    from types import SimpleNamespace
    site.cfg.update(initialBinding=site.old, socket="sock", containerName="sem")
    doc = dict(Id="cid", Config=dict(Env=[k+"="+v for k,v in zip(a.MIRROR_KEYS, ("true", *a.values(site.old)))]))
    monkeypatch.setattr(a.semantic, "Engine", lambda _: SimpleNamespace(inspect=lambda name: doc))
    monkeypatch.setattr(a, "snapshot_mount", lambda *args: None)
    monkeypatch.setattr(a, "tree_for", lambda *args: site.state)
    monkeypatch.setattr(a, "row_bytes", lambda p,*args,**kw: p.read_bytes())
    monkeypatch.setattr(a.os, "fchmod", lambda *args: None, raising=False)
    call = site.call
    def stage(op, payload=None):
        if op == "stage":
            a.publish_tree(site.state, site.old, site.old, site.old, keys=a.DIRECT)
        return call(op, payload)
    site.call = stage
    site.bootstrap()
    site.bootstrap()
    assert site.events == ["probe","DRAINED","stop","stage","ACTIVE","start","probe"]
    assert site.row["generation"] == 8


def test_recovery_replaces_consumed_gate(site):
    call = site.call
    def fail(op, payload=None):
        if op == "stage" and w.parse(site.profile.read_bytes())["ontopia"] == site.new:
            raise OSError()
        if op == "start" and site.row["generation"] == 8:
            return dict(retireGate=True)
        return call(op, payload)
    site.call = fail
    with pytest.raises(OSError):
        site.update()
    assert site.row["generation"] == 9 and not site.pending.exists()


def test_bootstrap_crash_while_undoing(site):
    raw = site.profile.read_bytes()
    call, activate = site.call, site.activate
    def failure(op, payload=None):
        if op == "probe":
            raise OSError()
        return call(op, payload)
    def interrupt(proof, digest, decision):
        if proof["generation"] == 8:
            raise SystemExit()
        activate(proof, digest, decision)
    site.call, site.activate = failure, interrupt
    with pytest.raises(SystemExit):
        site.install("migration", raw, raw, site.old, site.old, site.frame(), "1"*64, "1"*64, True)
    site.call, site.activate = call, activate
    site.recover()
    assert site.row["generation"] == 9
    assert (site.state/"migration.returned").exists()


def test_partial_queue_recovery(site, monkeypatch):
    uris = ["urn:a", "urn:b"]
    refs = [dict(source="rules", id="r", release="old", uris=uris)]
    changes = [dict(uri=u, change="changed") for u in uris]
    monkeypatch.setattr(w, "impact", lambda *args: dict(changes=changes, thsReview=refs))
    write = w.atomic
    def interrupt(path, data, **kw):
        write(path, data, **kw)
        if path.parent.name == "ths":
            raise SystemExit()
    monkeypatch.setattr(w, "atomic", interrupt)
    with pytest.raises(SystemExit):
        site.update()
    first, = site.state.glob("ths/*.json")
    before = first.stat().st_mtime_ns
    monkeypatch.setattr(w, "atomic", write)
    site.recover()
    assert first.stat().st_mtime_ns == before
    assert sorted(w.parse(p.read_bytes())["uri"] for p in site.state.glob("ths/*.json")) == uris
    assert site.events.count("stop") == 1


def test_verified_rechecks_after_interruption(site, monkeypatch):
    write = w.atomic
    def interrupt(path, data, **kw):
        write(path, data, **kw)
        if path == site.pending and w.parse(data)["state"] == "verified":
            raise SystemExit()
    monkeypatch.setattr(w, "atomic", interrupt)
    with pytest.raises(SystemExit):
        site.update()
    monkeypatch.setattr(w, "atomic", write)
    call = site.call
    def unavailable(op, payload=None):
        if op == "probe" and site.row["generation"] == 8:
            raise OSError()
        return call(op, payload)
    site.call = unavailable
    site.recover()
    assert site.row["generation"] == 9
    assert w.parse(site.profile.read_bytes())["ontopia"] == site.old
    assert not list(site.state.glob("*.installed"))


@pytest.mark.parametrize("migration", [False, True])
def test_one_return_per_interval(site, monkeypatch, capsys, migration):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    now = [1000000]
    monkeypatch.setattr(w.time,"time",lambda: now[0])
    plan = dict(requestId=None,intervalSeconds=86400)
    call = site.call
    def fault(op, payload=None):
        if op == "schedule":
            return plan
        if op == "ack":
            plan["requestId"] = None
            return {}
        if op == "probe" and site.row["generation"] % 2 == 0:
            raise OSError()
        return call(op,payload)
    site.call = fault
    if migration:
        site.cfg["discoveryTokenFile"]="fixture"
        raw = site.profile.read_bytes()
        site.bootstrap = lambda: site.install(w.uuid.uuid4().hex,raw,raw,site.old,site.old,
                                              site.frame(),"1"*64,"1"*64,True)
    assert w.check(site) == "skipped"
    now[0] += 3600
    assert w.check(site) == "idle"
    assert site.events.count("stop") == 2 and not site.pending.exists()
    assert capsys.readouterr().out.count("ONTOPIA_INCIDENT") == 1
    plan["requestId"] = str(w.uuid.uuid4())
    assert w.check(site) == "skipped"
    assert site.events.count("stop") == 4
    now[0] += 86400
    assert w.check(site) == "skipped"
    assert site.events.count("stop") == 6


def test_usage_unsupported_once(site, monkeypatch, capsys):
    import ontopia_site as a
    monkeypatch.setattr(a, "snapshot_mount", lambda cfg: None)
    monkeypatch.setattr(w, "prepare", lambda *args: pytest.fail("build on unsupported schema"))
    call = site.call
    site.call = lambda op,payload=None: {"schemaUnsupported":True} if op=="usage" else call(op,payload)
    assert w.check(site) == "skipped"
    w.check(site)
    output = capsys.readouterr().out
    assert output.count("ONTOPIA_INCIDENT") == 1 and "schema_unsupported" in output
    assert "stop" not in site.events


@pytest.mark.parametrize("roles", [(False, False), (True, False), (False, True), (True, True)])
def test_resume_partial_book_to_running(site, monkeypatch, roles):
    import ontopia_site as a
    from types import SimpleNamespace
    call = site.call
    running = list(roles)
    c = object.__new__(a.Cohort)
    c.site, c.binding, c.version, c.cid = site, site.old, 49, "cid"
    c.frame, c.sup, c.profile = site.row, dict(statusPath="status"), {}
    c.engine = SimpleNamespace(inspect=lambda cid: dict(State=dict(Running=True)))
    c.verify = lambda: dict(configurationDigest="1"*64)
    c.guard = lambda: None
    c.check_verified = c.ready = lambda *args: True
    c.fresh_book = lambda op: None
    c.books = SimpleNamespace(call=lambda *args: dict(observation=dict(authorization=dict(sequence=49))))
    c.process = lambda kind: {"pid": 42}
    monkeypatch.setattr(a, "read", lambda path: dict(state="WAITING") if path == "status" else {"pid": 42})
    def closed(sup):
        if any(running):
            raise a.pipeline.Held("partial")
    def start(*args):
        assert not any(running)
        running[:] = [True, True]
    c.closed, c.apply_book = closed, start
    interrupted = False
    def adapter(op, payload=None):
        nonlocal interrupted
        if op == "stage" and w.parse(site.profile.read_bytes())["ontopia"] == site.new:
            raise OSError()
        if op == "stop" and site.row["generation"] > 7:
            running[:] = [False, False]
        if op == "start":
            if not interrupted:
                interrupted = True
                raise SystemExit()
            c.txn = w.parse(site.pending.read_bytes())
            return c.start()
        return call(op, payload)
    site.call = adapter
    with pytest.raises(SystemExit):
        site.update()
    site.recover()
    assert all(running) and not site.pending.exists()
    assert site.row["generation"] == 8 + int(any(roles))
    assert site.row["state"] == "ACTIVE" and site.events[-1] == "probe"
