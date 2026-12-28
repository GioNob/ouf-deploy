"""Offline protocol replay and opt-in Linux pidfd exercise (no target service)."""
import copy
import hashlib
from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path[:0] = [str(ROOT / "tools" / subdir) for subdir in
                ("privileged_executor", "semantic_provider_r3", "semantic_application_cutover")]
import mandate
import pipeline
import queue_inventory as queue
import runbooks
import semantic
import semantic_t2_install_books as row_rules
import store
from semantic_dns_policy import SEMANTIC_BINDING


R3_WINDOW = {"schema": mandate.R3_WINDOW_SCHEMA, "opensAt": 100, "closesAt": 110}


DRAIN = dict(maxSeconds=17, harnessSha256="7"*64, sourceMaterialsSha256="4"*64,
             targetMaterialsSha256="5"*64, sourceDigest="a"*64, targetDigest="a"*64,
             v33Sha256="3"*64, v33Checksum=33)
DRAIN_B = dict(DRAIN, sourceMaterialsSha256=DRAIN["targetMaterialsSha256"],
               targetMaterialsSha256="6"*64, targetDigest="b"*64)
V33_PIN = dict(name="V33__discovery_frame.sql", sha256=DRAIN["v33Sha256"])


class SeparateSemantic(unittest.TestCase):
    def test_tls_exit(self):
        for action in ("stage", "activate", "verify", "carry"):
            for code in (0, 75, -9, 2, 1):
                with self.subTest(action=action, code=code), patch.object(pipeline, "trusted"), patch.object(
                        pipeline.subprocess, "run", return_value=SimpleNamespace(returncode=code)):
                    if not code:
                        pipeline.generation_tls(action, 7)
                        continue
                    with self.assertRaises(mandate.Held) as caught:
                        pipeline.generation_tls(action, 7)
                    self.assertEqual(pipeline.transient_generation(caught.exception), code in (75, -9))

    def test_wait_causes(self):
        for reason in ("READINESS_HELD/READINESS_HELD", "GATE_HELD/PROCESS_KIND_UNPROVEN",
                       "FINAL_READBACK_HELD/LEASE_EXPIRED", "MCP_WORKER_PROOF_PENDING"):
            self.assertTrue(pipeline.transient_generation(mandate.Held(reason)))
        for reason in ("GATE_HELD/SEMANTIC_FRAME_DRIFT", "READINESS_HELD/READINESS_EPOCH_DRIFT",
                       "GATE_RELEASE_HELD/NFT_BINDING", "QUEUE_NOT_EMPTY", "FLYWAY_HISTORY_UNPROVEN"):
            self.assertFalse(pipeline.transient_generation(mandate.Held(reason)))
        self.assertFalse(pipeline.transient_generation(subprocess.CalledProcessError(2, ["other"])))
        self.assertTrue(pipeline.transient_generation(subprocess.CalledProcessError(2, ["psql"])))

    def test_actions_retry(self):
        call = runpy.run_path(str(ROOT / ".github/scripts/release_review.py"))["module_call"]
        req = dict(phase="sign", digest="a"*64)
        wait = subprocess.CompletedProcess([], 0, json.dumps(dict(status="RETRY", digest=req["digest"])).encode())
        ready = subprocess.CompletedProcess([], 0, json.dumps(dict(digest="b"*64)).encode())
        for final in (wait, ready):
            with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, REVIEW_TOKEN="fixture",
                    GITHUB_STEP_SUMMARY=str(Path(tmp, "summary")), GITHUB_OUTPUT=str(Path(tmp, "out"))), \
                    patch("time.sleep") as delay, patch("subprocess.run", side_effect=[wait, wait, final]) as invoke:
                if final is wait:
                    with self.assertRaises(SystemExit) as exc:
                        call(req, semantic=True)
                    self.assertEqual(exc.exception.code, 75)
                    self.assertIn("da riprendere", Path(tmp, "summary").read_text())
                else:
                    self.assertEqual(call(req, semantic=True), {"digest": "b"*64})
                self.assertFalse(Path(tmp, "out").exists())
                self.assertEqual(invoke.call_count, 3)
                self.assertEqual(len({c.kwargs["input"] for c in invoke.call_args_list}), 1)
                self.assertEqual([c.args[0] for c in delay.call_args_list], [5, 10])

    def test_gate_requires_complete_candidate_inventory(self):
        image = {"migrations": [{"name": f"V{i}__test.sql", "sha256": "a"*64} for i in range(1, 56)]}
        plan = {"semanticGeneration": {}, "successorImage": image}
        cutover = SimpleNamespace(forward=True, engine=Mock())
        with patch.object(pipeline.database, "reviewed", side_effect=mandate.Held("INVENTORY_DRIFT")):
            with self.assertRaisesRegex(mandate.Held, "INVENTORY_DRIFT"):
                pipeline.gated_drain_proof(cutover, plan, "candidate")

    def test_separate_receipt_and_source_binding(self):
        gen = pipeline.db_generation
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old, new = "1"*64, "2"*64
        instance = dict(operation="postgres-instance", sourceSystem="11", sourceCid=old,
                        dockerSocket="/local", networkId="3"*64)
        def record(kind, body, **extra):
            stamp = mandate.digest(body)
            path = root / (kind + "-" + stamp)
            path.mkdir()
            (path / "plan.json").write_bytes(mandate.canonical(body))
            (path / "receipt.json").write_bytes(mandate.canonical(dict(body, planSha256=stamp, **extra)))
            return stamp, path
        peer, _ = record("instance", instance, status="READY", postgresCid=new, system="22")
        body = dict(operation="module-database-bootstrap", module="semantic", database="registry",
                    role="new_role", source="registry", system="22", sourceSystem="11", ip="192.0.2.3",
                    postgresCid=new, instanceSha256=peer, networkId="3"*64)
        stamp, directory = record("bootstrap", body, status="CREATED", roleOid="15", databaseOid="16")
        p = dict(journal=str(root), module="semantic", dockerSocket="/local", networks={"net": {"ipv4": body["ip"]}},
                 generation=dict(database="registry", role="new_role", bootstrapSha256=stamp))
        p["readiness"] = dict(path="/actuator/health/readiness", functionsPath=None, acceptStatus=[200], jsonStatus="UP")
        source = dict(database="registry", postgresCid=old, system="11")
        self.assertEqual(gen.approved_target(p, source)["postgresCid"], new)
        with self.assertRaisesRegex(gen.op.Held, "SAME_POSTGRES_INSTANCE"):
            gen.approved_target(p, dict(source, system="22"))
        path = directory / "receipt.json"
        path.write_bytes(mandate.canonical(dict(json.loads(path.read_bytes()), postgresCid=old)))
        with self.assertRaisesRegex(gen.op.Held, "BOOTSTRAP_RECEIPT_MISMATCH"):
            gen.approved_target(p, source)
        with self.assertRaisesRegex(mandate.Held, "SEMANTIC_R3_REQUIRED"):
            mandate.validate(dict(operation="module-release", module="semantic"), {"modules": {"semantic": p}})
        with self.assertRaisesRegex(mandate.Held, "SEMANTIC_R3_REQUIRED"):
            mandate.validate(dict(operation="semantic-database-migration"), {"modules": {"semantic": p}})

    def test_real_inventory_reader(self):
        import io
        import zipfile
        manifest = []
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as archive:
            for i in range(1, 56):
                name = f"V{i}__test.sql"
                raw = f"SELECT {i};".encode()
                archive.writestr("BOOT-INF/classes/db/migration/" + name, raw)
                manifest.append(dict(name=name, sha256=hashlib.sha256(raw).hexdigest()))
        db = pipeline.database
        with patch.object(db.flyway, "inventory", side_effect=lambda doc, scripts:
                          db.flyway.java_migrations(jar, scripts=scripts)):
            rows, _ = db.reviewed({}, manifest)
            self.assertEqual(db.full_inventory(rows)["count"], 55)
            with self.assertRaisesRegex(mandate.Held, "INVENTORY_DRIFT"):
                db.reviewed({}, manifest[:-1])
            with self.assertRaisesRegex(mandate.Held, "INVENTORY_DRIFT"):
                db.full_inventory(rows[:32] + rows[33:])

    def test_history_after_gate_is_exact_not_just_latest(self):
        gen = pipeline.db_generation
        target = dict(postgresCid="2"*64, database="fresh", databaseOid="32")
        rows = [dict(version=str(i), script=f"V{i}__test.sql", type="SQL", success=True, checksum=i)
                for i in range(1, 56)]
        proof = pipeline.database.full_inventory(rows)
        p = dict(module="semantic", migration={"flyway": {"schema": "ouf_sem"}}, readiness={"attempts": 2})
        plan = {"generation": {"origin": None, "destination": target}}
        facts = dict(target, extensions={"pg_trgm": "public", "pgcrypto": "public"})
        with (patch.object(gen, "destination", side_effect=lambda *a, **k: dict(facts)),
              patch.object(gen.flyway, "reviewed_inventory", return_value=rows),
              patch.object(gen.flyway, "observe") as observed):
            current = dict(peer=target["postgresCid"], db="32", history=rows)
            observed.side_effect = [ConnectionError(), current]
            rt = Mock()
            gen.verify_ready(p, rt, None, {}, plan, proof)
            rt.pause.assert_called_once()
            observed.side_effect = None
            for bad in (rows[:33], rows[1:], rows[:5] + rows[6:], [dict(rows[0], checksum=0), *rows[1:]],
                        rows + [rows[-1]]):
                observed.return_value = dict(current, history=bad)
                with self.assertRaisesRegex(gen.op.Held, "FLYWAY_HISTORY_UNPROVEN"):
                    gen.verify_ready(p, rt, None, {}, plan, proof)

    def test_empty_gate_then_verified_frame_and_read_only_return(self):
        db, gen = pipeline.database, pipeline.db_generation
        frame = dict(oid="1", generation=3, digest="1"*64)
        pair = dict(origin={"databaseOid": "1"}, sourceFrame=frame,
                    destination={"databaseOid": "1"}, targetFrame="2"*64)
        plan = dict(semanticGeneration=pair, template={"Id": "old"})
        source, target = Mock(), Mock()
        source.query.return_value = [frame]
        target.query.return_value = [dict(oid="1", generation=0, digest="2"*64)]
        target.snapshot.return_value = []
        with (patch.object(db, "generation_profile", return_value={"semanticFrameSha256": "2"*64}),
              patch.object(db, "generation_queue", return_value=target),
              patch.object(gen, "verify_origin") as origin, patch.object(gen, "verify_empty") as empty,
              patch.object(gen, "verify_ready") as final, patch.object(db, "apply") as write):
            db.verify_generation({}, source, plan, candidate={})
            self.assertTrue(empty.call_args.kwargs["probe"])
            target.query.assert_not_called()
            for _ in range(2):
                db.verify_generation({}, source, plan, candidate={}, proof={"count": 55})
            self.assertEqual(final.call_count, 2)
            target.query.return_value[0]["generation"] = 1
            with self.assertRaisesRegex(mandate.Held, "FRAME_DRIFT"):
                db.verify_generation({}, source, plan, candidate={}, proof={"count": 55})
            target.query.side_effect = AssertionError("return must not depend on target")
            db.verify_generation({}, source, plan)
            write.assert_not_called()
            self.assertEqual(origin.call_count, 5)
            frame_copy = dict(frame, digest="3"*64)
            source.query.return_value = [frame_copy]
            with self.assertRaisesRegex(mandate.Held, "ORIGIN_CHANGED"):
                db.verify_generation({}, source, plan)

    def test_transient_observation_waits(self):
        cutover = object.__new__(pipeline.Cutover)
        cutover.cfg = {"modules": {"semantic": {"generation": {}}}}
        cutover.req = {"digest": "1"*64, "phase": "plan"}
        cutover.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(store, "sync_dir"))
        cutover.execute_phase = Mock(side_effect=[pipeline.db_generation.Retry("DATABASE_CONNECTION_UNAVAILABLE"),
                                                 {"status": "READY"}])
        self.assertEqual(cutover.execute(None)["status"], "RETRY")
        self.assertEqual(cutover.execute(None)["status"], "READY")

    def test_ready_incomplete_is_final(self):
        op = object.__new__(pipeline.Cutover)
        op.cfg = {"modules": {"semantic": {"generation": {}}}}
        op.req = {"digest": "1"*64, "phase": "sign", "direction": "forward", "release": "next"}
        op.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        op.execute_phase = Mock(side_effect=pipeline.db_generation.Retry("MIGRATION_HISTORY_PENDING"))
        with self.assertRaisesRegex(mandate.Held, "FLYWAY_HISTORY_UNPROVEN"):
            op.execute("review")

    def test_separate_review_includes_every_script(self):
        image = dict(migrations=[V33_PIN], newMigrations=[])
        plan = dict(semanticGeneration={}, successorImage=image)
        self.assertTrue(pipeline.migration_review(plan, {"generationReview": {"count": 1}}))
        self.assertIsNone(pipeline.migration_review(dict(successorImage=image), {}))


STEP_A = {"forward": "forward-A", "return": "return-A-to-85"}
STEP_B = {"forward": "forward-B", "return": "return-B-to-A"}


def row_files(patches):
    """Supply POSIX ownership on Windows, preserving actual file identity, size and links."""
    metadata = {}
    paths = {}
    def info(path, actual):
        fields = {k: getattr(actual, k) for k in (
            "st_dev", "st_ino", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
        fields.update(st_uid=0, st_gid=0, st_mode=0o40700 if path.is_dir() else 0o100600)
        if os.name == "nt":  # Windows lstat reports creation time instead of the link change.
            fields["st_ctime_ns"] = path.lstat().st_ctime_ns
        fields.update(metadata.get(path, {}))
        return SimpleNamespace(**fields)

    def opened(path, flags):
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
        paths[fd] = path
        return fd

    for module in (row_rules, sys.modules["tools.privileged_executor.semantic_t2_install_books"]):
        fs = patches.enter_context(patch.object(module, "os", wraps=os))
        fs.O_RDONLY, fs.O_NOFOLLOW, fs.O_NONBLOCK = os.O_RDONLY, 0, 0
        fs.open.side_effect = opened
        fs.fstat.side_effect = lambda fd: info(paths[fd], os.fstat(fd))
        fs.lstat.side_effect = lambda path: info(path, path.lstat())
    return metadata


def row_inputs(root, origin, book):
    settings = root / "settings.json"
    store.save(settings, dict(installRoot=str(root)))
    pin = dict(path=str(settings), sha256=mandate.digest(store.read(settings)))
    C = book["C"]
    index = dict(schema="ouf.semantic-provider-r3-inputs.v1", files=dict.fromkeys(C.DATA_INPUTS, pin),
                 sources={C.MANDATES: pin, "tools/semantic_provider_operation/authorization.py": pin})
    path = root / f"semantic-t2-{origin}" / "inputs.json"
    path.parent.mkdir()
    store.save(path, index)
    return dict(path=str(path), sha256=mandate.digest(index))


def close_a_again(f, retries, resume=False, omit=None):
    """Reproduce publication of forward-stage *before* close_forward."""
    root = f.root
    issuer = root / "100"
    original = store.read(issuer / "plan")
    stage = store.read(issuer / "stage")
    tip = issuer
    for i in range(retries + int(resume)):
        run = root / str(101 + i)
        run.mkdir()
        intent = dict(run=run.name, direction="forward", attempt="1", release="next", queue="empty", commit="a"*40)
        checkpoint = {"effectRun": tip.name} if tip != issuer else {}
        if i < retries:
            receipt = dict(status="RECONCILED", run=str(301+i), planSha256="4"*64,
                           scope=dict(run=tip.name, claimSha256="5"*64, head=46, zeroEffects={}),
                           authority="6"*64, cleanup={}, review="7"*64)
            if omit:
                del receipt[omit]
            store.save(tip / "start.reconciliation", receipt)
            checkpoint.update({"start.reconciliation": mandate.digest(receipt),
                               "startReconciliationRun": tip.name, "startRecoveryRun": tip.name})
        plan = dict(original, committedFrom=issuer.name, checkpoint=checkpoint, intent=mandate.digest(intent))
        parent = mandate.digest(plan)
        if i < retries:
            store.save(tip / "start-retry.claim", dict(run=run.name, planSha256=parent,
                                                       reconciliation=mandate.digest(receipt)))
        resumed = dict(stage, issue=None, parent=parent)
        store.save(run / "plan", plan)
        store.save(run / "stage", resumed)
        store.save(run / "apply.review", dict(request=dict(intent, phase="apply", digest=parent), review="a"*64))
        store.save(run / "sign.review", dict(request=dict(intent, phase="sign", digest=mandate.digest(resumed)), review="b"*64))
        tip = run
    closure = store.read(issuer / "closed-forward")
    closure["pointers"]["forward-stage"]["run"] = tip.name
    store.save(tip / "result", store.read(issuer / "result"))
    store.save(tip / "closed-forward", closure)
    pin = mandate.digest(closure)
    store.save(root / "completed-forward", dict(run=tip.name, archive=pin), replace=True)
    base = f.cfg["semanticT2Base"]
    base["retiredReturn47"]["completedForwardSha256"] = pin
    binding = base["releases"]["46"]["site"]
    site = Path(binding["path"])
    updated = dict(store.read(site), closedA=dict(path=str(tip / "closed-forward"), sha256=pin))
    store.save(site, updated, replace=True)
    binding["sha256"] = mandate.digest(updated)
    stamp = root / "origin.json"
    store.save(stamp, dict(store.read(stamp), siteSha256=binding["sha256"]), replace=True)


def frame():
    cid = "a"*64
    return dict(Id=cid, Name="/app", Image="sha256:"+"b"*64, Path="/bin/sh", Args=[], Mounts=[],
        Config=dict(Image="sha256:"+"b"*64, User="10001:10001", Hostname=cid[:12], Entrypoint=semantic.ENTRY,
                    Cmd=["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/application.jar"],
                    Env=["OUF_DISCOVERY_WORKER_ENABLED=false", "OUF_SCHEMA_GOV_ENABLED=true", "KEEP=yes"]),
        HostConfig=dict(NetworkMode="fixture", Privileged=False, AutoRemove=False, RestartPolicy={"Name":"no"}),
        NetworkSettings={"Networks": {"fixture": {"NetworkID": "c"*64, "IPAddress": "address",
            "IPAMConfig": {"IPv4Address": "address"}, "Aliases": ["alias"]}}})


class Review(unittest.TestCase):
    def setUp(self):
        self.req = dict(run="123", commit="a"*40, attempt="1", phase="plan", direction="forward", queue="empty")
        self.req["digest"] = mandate.intent(self.req)
        self.cfg = dict(repositoryId=17, environment="private", environmentId=4, reviewerIds=[8],
                        commit=self.req["commit"], branch="protected", runner="local", runnerName="vps")
        self.run = dict(id=123, run_attempt=1, event="workflow_dispatch", status="in_progress",
                        head_sha=self.req["commit"], head_branch="protected", path=mandate.WORKFLOW,
                        repository={"id":17}, head_repository={"id":17})
        self.env = dict(id=4, name="private", protection_rules=[dict(type="required_reviewers",
            reviewers=[dict(type="User", reviewer={"id":8})])])
        self.reviews = [dict(state="approved", comment="", user={"id":8,"type":"User"},
                             environments=[{"id":4,"name":"private"}])]
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(store, "sync_dir"))
        self.effects = Mock()

    def invoke(self, req):
        jobs = {"jobs": [dict(status="in_progress", runner_name="vps", name=req["phase"] + " " + req["digest"])]}
        docs = [self.run, jobs, {"protected":True,"commit":{"sha":self.req["commit"]}}, self.env, self.reviews]
        get = Mock(side_effect=docs)
        review = mandate.authorize(req, self.cfg, get, self.state)
        if req["phase"] == "plan":
            self.assertEqual([call.args[0] for call in get.call_args_list], [
                "/actions/runs/" + req["run"], "/actions/runs/" + req["run"] + f"/attempts/{self.run['run_attempt']}/jobs?per_page=100",
                "/branches/protected", "/environments/private"])
        self.effects(review)
        return review

    def test_semantic_wait_review(self):
        self.cfg["modules"] = {"semantic": {"generation": {}}}
        req = dict(self.req, release="next")
        req["digest"] = mandate.intent(req)
        with self.assertRaises(mandate.Held):
            self.invoke(dict(req, phase="proof"))
        for phase in ("plan", "apply", "migrate", "sign"):
            if phase != "plan":
                req = dict(req, phase=phase, digest="1"*64)
            review = self.invoke(req)
            op = object.__new__(pipeline.Cutover)
            op.cfg, op.req, op.root, op.path = self.cfg, req, self.state, self.state / req["run"]
            op.execute_phase = Mock(side_effect=[TimeoutError(), {"digest": "2"*64}])
            self.assertEqual(op.execute(review)["status"], "RETRY")
            self.run["run_attempt"] += 1
            self.assertEqual(self.invoke(req), review)
            if phase != "plan":
                with self.assertRaises(mandate.Held):
                    self.invoke(dict(req, digest="f"*64))
                self.reviews.append(self.reviews[0])
                with self.assertRaises(mandate.Held):
                    self.invoke(req)
                self.reviews.pop()
            with self.assertRaises(mandate.Held):
                op.execute("wrong")
            self.assertEqual(op.execute(review)["digest"], "2"*64)
            with self.assertRaises(mandate.Held):
                self.invoke(req)
            if phase != "plan":
                self.reviews.append(self.reviews[0])

    def install_request(self, run="123", phase="plan", **extra):
        self.cfg["modules"] = {"mcp": {"install": {}}}
        self.run.update(id=int(run), path=".github/workflows/module-install.yml")
        req = dict(run=run, commit=self.cfg["commit"], attempt="1", phase=phase, module="mcp",
                   operation="module-install", schema="ouf.module-install.v1", **extra)
        req.setdefault("digest", mandate.intent(req))
        return req

    def install_call(self, req, *, selected=None, actual=None, count=1, omit_id=False, **job_fields):
        runner = self.cfg.get("runnerName") or self.cfg["runner"]
        identity = hashlib.sha256((selected or runner).encode()).hexdigest()
        binding = mandate.digest([identity, req["run"], req["attempt"], req["commit"], req["module"]])
        job = dict(status="in_progress", runner_name=actual or runner, labels=["label-core"],
                   name=f"{req['phase']} {req['digest']} {binding}")
        if not omit_id:
            job["id"] = int(req["run"]) * 10 + ("plan", "apply", "rollback").index(req["phase"])
        job.update(job_fields)
        get = Mock(side_effect=[self.run, {"jobs": [job] * count},
                                {"protected": True, "commit": {"sha": req["commit"]}}, self.env, self.reviews])
        return mandate.authorize(req, self.cfg, get, self.state)

    def test_install_rejects_local_account_without_expected_name(self):
        req = self.install_request()
        del self.cfg["runnerName"]
        with self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
            self.install_call(req, actual=self.cfg["runner"], name="plan " + req["digest"])
        self.assertFalse(any(self.state.iterdir()))

    def test_install_requires_positive_integer_job_id_before_reservation(self):
        for i, fields in enumerate([{"omit_id": True}] + [{"id": x} for x in (None, True, 0, -1, 1.5, "12")]):
            req = self.install_request(str(200 + i))
            with self.subTest(fields=fields), self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
                self.install_call(req, **fields)
        self.assertFalse(any(self.state.iterdir()))

    def assert_install_execution(self, req, review, job_id):
        receipt = self.state / req["run"] / (req["phase"] + ".execution")
        self.assertTrue(receipt.is_file())
        self.assertEqual(store.read(receipt), dict(runId=req["run"], runAttempt=req["attempt"],
                         jobId=job_id, runnerName=self.cfg["runnerName"], phase=req["phase"], reviewRef=review))

    def test_install_runner_name_and_intent_both_required(self):
        req = self.install_request()
        for change in (dict(actual="other"), dict(selected="other"), dict(count=2),
                       dict(status="queued"), dict(name="plan " + req["digest"])):
            with self.subTest(change=change), self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
                self.install_call(req, **change)
        for field, value in (("id", 321), ("run_attempt", 2), ("path", mandate.WORKFLOW),
                             ("head_sha", "c" * 40), ("repository", {"id": 18})):
            with self.subTest(field=field), patch.dict(self.run, {field: value}), self.assertRaisesRegex(
                    mandate.Held, "RUN_NOT_AUTHORIZED"):
                self.install_call(req)
        with patch.dict(self.env, id=5), self.assertRaisesRegex(mandate.Held, "ENVIRONMENT_UNPROTECTED"):
            self.install_call(req)
        self.assertFalse(any(self.state.iterdir()))

    def test_install_wait_after_job(self):
        req = self.install_request()
        self.cfg["modules"]["mcp"].update(module="mcp", generation={}, readiness=dict(
            functionsPath=None, path="/health/ready", acceptStatus=[204]))
        review = self.install_call(req)
        path = self.state / req["run"]
        store.save(path / "plan.review", dict(request=req, review=review))
        store.save(path / "plan.retry", dict(status="RETRY"))
        self.run["run_attempt"] = 2
        self.assertEqual(self.install_call(req, id=9000), review)
        plan = dict(module="mcp")
        stamp = mandate.digest(plan)
        store.save(path / "plan", dict(status="PLANNED", plan=plan, planSha256=stamp))
        apply = dict(req, phase="apply", digest=stamp)
        review = self.install_call(apply, id=9001)
        store.save(path / "apply.review", dict(request=apply, review=review))
        store.save(path / "apply.retry", dict(status="RETRY", planSha256=stamp))
        self.run["run_attempt"] = 3
        self.assertEqual(self.install_call(apply, id=9002), review)
        self.assert_install_execution(apply, review, 9001)
        for changed in (dict(apply, digest="f"*64), dict(apply, commit="c"*40)):
            with self.assertRaises(mandate.Held):
                self.install_call(changed)
        store.save(path / "apply.result", dict(status="READY"))
        with self.assertRaises(mandate.Held):
            self.install_call(apply, id=9002)

    def test_install_host_survives_review_resume_and_return(self):
        req = self.install_request()
        review = self.install_call(req)
        self.assert_install_execution(req, review, 1230)
        path = self.state / req["run"]
        plan = {"module": "mcp"}
        stamp = mandate.digest(plan)
        store.save(path / "plan.review", {"request": req, "review": review})
        store.save(path / "plan", {"status": "PLANNED", "plan": plan, "planSha256": stamp})
        apply = dict(req, phase="apply", digest=stamp)
        with patch.dict(self.cfg, runnerName="other"), self.assertRaisesRegex(mandate.Held, "HOST_DRIFT"):
            self.install_call(apply)
        with patch.object(self, "reviews", []), self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW"):
            self.install_call(apply)
        self.assertFalse((self.state / ("install-host-" + stamp)).exists())
        with self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
            self.install_call(apply, omit_id=True)
        self.assertEqual(store.read(path / "approvals"), [])
        self.assertFalse((path / "apply.execution").exists())
        review = self.install_call(apply)
        self.assert_install_execution(apply, review, 1231)
        store.save(path / "apply.review", {"request": apply, "review": review})
        self.assertEqual(self.install_call(apply), review)
        with self.assertRaisesRegex(mandate.Held, "MODULE_INSTALL_REVIEW_DRIFT"):
            self.install_call(apply, id=9001)
        self.assert_install_execution(apply, review, 1231)
        for phase, key in (("plan", "resumePlan"), ("rollback", "digest")):
            run = "124" if phase == "plan" else "125"
            for value, name in ((stamp, "other"), ("c" * 64, self.cfg["runnerName"])):
                retry = self.install_request(run, phase, **{key: value})
                with patch.dict(self.cfg, runnerName=name), self.assertRaisesRegex(mandate.Held, "HOST_DRIFT"):
                    self.install_call(retry)
                self.assertFalse((self.state / run).exists())
            retry = self.install_request(run, phase, **{key: stamp})
            if phase == "rollback":
                with patch.object(self, "reviews", []), self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW"):
                    self.install_call(retry)
            review = self.install_call(retry)
            self.assert_install_execution(retry, review, 1240 if phase == "plan" else 1252)
            if phase == "plan":
                directory = self.state / run
                store.save(directory / "plan.review", {"request": retry, "review": review})
                store.save(directory / "plan", store.read(path / "plan"))
                resumed = dict(retry, phase="apply", digest=stamp)
                with patch.object(self, "reviews", []), self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW"):
                    self.install_call(resumed)
                self.assert_install_execution(resumed, self.install_call(resumed), 1241)
            else:
                store.save(self.state / run / "rollback.review", {"request": retry, "review": review})
                with self.assertRaisesRegex(mandate.Held, "MODULE_INSTALL_REVIEW_DRIFT"):
                    self.install_call(retry, id=9002)
                self.assert_install_execution(retry, review, 1252)

    def test_r3_window_blocks_approval_consumption_at_expiry(self):
        self.cfg["semanticBackendAliases"] = []
        window = self.state / "window"
        store.save(window, R3_WINDOW)
        self.invoke(self.req)
        apply = dict(self.req, phase="apply")
        with patch.object(mandate, "R3_WINDOW_PATH", window), patch.object(mandate, "time") as clock:
            for now in (99, 110):
                with self.subTest(now=now):
                    clock.time.return_value = now
                    with self.assertRaisesRegex(mandate.Held, "R3_WINDOW_CLOSED"):
                        self.invoke(apply)
                    self.assertEqual(store.read(self.state / self.req["run"] / "approvals"), [])
            clock.time.return_value = 100
            self.invoke(apply)
        self.assertEqual(store.read(self.state / self.req["run"] / "approvals"), ["apply"])

    def test_next_confirmation_belongs_to_the_reviewed_intent(self):
        req = dict(self.req, release="next", confirmNoReturn=False)
        req["digest"] = mandate.intent(req)
        self.invoke(req)
        with self.assertRaisesRegex(mandate.Held, "PLAN_INTENT_DRIFT"):
            mandate.validate(dict(req, confirmNoReturn=True), self.cfg)
        with self.assertRaisesRegex(mandate.Held, "RETURN_CONFIRMATION_FIELD"):
            mandate.validate(dict(req, confirmNoReturn="true"), self.cfg)

    def test_compensation_requires_protected_apply_and_has_no_sign_phase(self):
        req = dict(self.req, release="next", direction="compensate", failureRun="78000001234",
                   claimSha256="a" * 64)
        req["digest"] = mandate.intent(req)
        self.invoke(req)
        for fields in [{"phase": "sign"}, {"failureRun": self.req["run"]}, {"queue": "inventory"}]:
            with self.assertRaisesRegex(mandate.Held, "PARTIAL_STOP_REQUEST_SCOPE"):
                mandate.validate({**req, **fields}, self.cfg)
        apply = dict(req, phase="apply", digest="b" * 64)
        with patch.object(mandate, "check_r3_window"):
            with patch.object(self, "reviews", []):
                with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
                    self.invoke(apply)
            self.invoke(apply)
        self.assertEqual(store.read(self.state / req["run"] / "approvals"), ["apply"])

    def test_database_migration_workflow_and_single_approval(self):
        self.cfg["semanticDatabase"] = {}
        req = {k: v for k, v in self.req.items() if k not in ("direction", "queue")}
        req["operation"] = "semantic-database-migration"
        req["digest"] = mandate.intent(req)
        with self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
            self.invoke(req)
        self.run["path"] = ".github/workflows/semantic-database-migration.yml"
        self.invoke(req)
        req.update(phase="apply", digest="c"*64)
        with patch.object(self, "reviews", []), self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            self.invoke(req)
        self.invoke(req)
        with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
            self.invoke(req)

    def test_blank_comment_and_cumulative_reviewer_set(self):
        apply = dict(self.req, phase="apply")
        first = self.invoke(apply)
        self.assertEqual(first, mandate.digest(dict(mandate=apply, environmentId=4,
                                                    approvalIndex=1, reviewerIds=[8])))
        self.cfg["reviewerIds"].append(7)
        self.env["protection_rules"][0]["reviewers"].append(dict(type="User", reviewer={"id": 7}))
        self.reviews.insert(0, dict(self.reviews[0], user={"type": "User", "id": 7}, comment="Va bene"))
        migrate = dict(self.req, phase="migrate", digest="b" * 64)
        self.assertEqual(self.invoke(migrate), mandate.digest(dict(mandate=migrate, environmentId=4,
                                                               approvalIndex=2, reviewerIds=[7, 8])))

    def test_counts_and_phase_replay(self):
        approved = self.reviews[0]
        self.reviews = []
        self.assertEqual(self.invoke(self.req), mandate.digest({
            "mandate": self.req, "environmentId": 4, "approval": "none"}))
        ledger = self.state / "123" / "approvals"
        self.assertEqual(store.read(ledger), [])
        apply = dict(self.req, phase="apply")
        for count in (0, 2):
            self.reviews = [approved] * count
            with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
                self.invoke(apply)
        self.reviews = [approved]
        self.invoke(apply)
        self.reviews.append(approved)
        with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
            self.invoke(self.req)
        with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
            self.invoke(apply)
        self.assertEqual(store.read(ledger), ["apply"])
        self.assertEqual(self.effects.call_count, 2)

    def test_runs_consume_independently(self):
        self.invoke(dict(self.req, phase="apply"))
        self.run["id"] = 456
        req = dict(self.req, run="456", phase="apply")
        self.invoke(req)
        self.assertEqual(self.effects.call_count, 2)

    def test_failed_publication_prevents_dispatch(self):
        req = dict(self.req, phase="apply")
        with patch.object(store, "save", side_effect=OSError), self.assertRaises(OSError):
            self.invoke(req)
        self.effects.assert_not_called()
        with self.assertRaisesRegex(mandate.Held, "APPROVAL_JOURNAL_MISSING"):
            self.invoke(req)

    def test_directory_fsync_failure_after_publication_prevents_effect_and_reuse(self):
        run_dir = self.state / self.req["run"]

        def sync(path):
            if path == run_dir:
                raise OSError("fixture fsync failure")

        with patch.object(store, "sync_dir", side_effect=sync), self.assertRaises(OSError):
            self.invoke(dict(self.req, phase="apply"))
        with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
            self.invoke(dict(self.req, phase="apply"))
        self.effects.assert_not_called()

    def test_drift_before_dispatch(self):
        for key, value in (("digest", "d"*64), ("commit", "b"*40), ("phase", "unknown"), ("run", "456"),
                           ("attempt", "2"), ("direction", "return"), ("queue", "inventory")):
            with self.subTest(key=key), self.assertRaises(mandate.Held):
                self.invoke({**self.req, key:value})
        self.effects.assert_not_called()

    def test_plan_requires_authorized_run_ref_and_protected_environment(self):
        branch = {"protected": True, "commit": {"sha": self.req["commit"]}}
        jobs = {"jobs": [dict(status="in_progress", runner_name="vps", name="plan " + self.req["digest"])]}
        for update in ({"id": 321}, {"run_attempt": 2}, {"event": "push"}, {"status": "completed"},
                       {"path": "other.yml"}, {"head_sha": "b"*40}, {"head_branch": "other"},
                       {"head_repository": {"id": 42}}):
            with self.subTest(update=update), self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
                mandate.authorize(self.req, self.cfg, Mock(side_effect=[dict(self.run, **update)]), self.state)
        for update in ({"protected": False}, {"commit": {"sha": "b"*40}}):
            with self.subTest(update=update), self.assertRaisesRegex(mandate.Held, "PROTECTED_REF_DRIFT"):
                mandate.authorize(self.req, self.cfg, Mock(side_effect=[self.run, jobs, dict(branch, **update)]), self.state)
        for update in ({"id": 42}, {"name": "other"}, {"protection_rules": []},
                       {"protection_rules": [{"type": "required_reviewers", "reviewers": []}]}):
            with self.subTest(update=update), self.assertRaisesRegex(mandate.Held, "ENVIRONMENT_UNPROTECTED"):
                get = Mock(side_effect=[self.run, jobs, branch, dict(self.env, **update)])
                mandate.authorize(self.req, self.cfg, get, self.state)
        self.assertFalse((self.state / self.req["run"]).exists())

    def test_queued_requires_the_active_calling_job_on_the_profile_runner(self):
        job = dict(status="in_progress", runner_name="vps", name="plan " + self.req["digest"])
        for status in ("queued", "in_progress"):
            self.run["status"] = status
            for rows in ([], [dict(job, status="queued")], [dict(job, runner_name="local")], [dict(job, name="intent")]):
                with self.subTest(status=status, rows=rows), self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
                    mandate.authorize(self.req, self.cfg, Mock(side_effect=[self.run, {"jobs": rows}]), self.state)
        self.assertFalse((self.state / self.req["run"]).exists())
        self.run["status"] = "queued"
        self.invoke(self.req)

    def test_missing_unverifiable_or_other_reviewer(self):
        self.cfg["reviewerIds"].append(9)
        self.env["protection_rules"][0]["reviewers"].append(dict(type="User", reviewer={"id": 10}))
        for row in ([], [{**self.reviews[0], "user":{"type":"User","id":9}}],
                    [{**self.reviews[0], "user":{"type":"User","id":10}}],
                    [{**self.reviews[0], "user":{"type":"Bot","id":8}}],
                    [{**self.reviews[0], "state":"rejected"}],
                    [{**self.reviews[0], "environments":[{"id":5,"name":"private"}]}]):
            self.reviews = row
            with self.assertRaises(mandate.Held):
                self.invoke(dict(self.req, phase="apply"))
        with self.assertRaises(OSError):
            mandate.authorize(self.req, self.cfg, Mock(side_effect=OSError), self.state)
        self.effects.assert_not_called()


class Protocol(unittest.TestCase):
    def test_row_model_rejects_pending_sql_and_missing_v32(self):
        cfg = dict(semantic=dict(discoveryDrain=DRAIN, rowModel=dict(enabled=False)))
        db = Mock()
        db.db = {"schema": "fixture"}
        rows = [dict(version="32", script="fixture", checksum=1, success=True, type="SQL")]
        db.history.return_value = {"databaseOid": "1", "history": []}
        with patch.object(pipeline.database, "Database", return_value=db), patch.object(
                pipeline.database, "reviewed", return_value=(rows, {})):
            with self.assertRaisesRegex(mandate.Held, "PENDING_SQL"):
                pipeline.row_database(cfg, {}, [])
            db.history.return_value["history"] = rows
            with self.assertRaisesRegex(mandate.Held, "PENDING_SQL"):
                pipeline.row_database(cfg, {}, [])
            db.history.return_value["history"] = rows + [dict(rows[0], version="33", checksum=33, script=row_rules.V33)]
            self.assertEqual(pipeline.row_database(cfg, {}, [])["applied"], 2)
            rows[0]["version"] = "33"
            with self.assertRaisesRegex(mandate.Held, "V32"):
                pipeline.row_database(cfg, {}, [])

    def test_row_model_drift_before_admission(self):
        old = frame()
        db = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old["Config"]["Env"].append("SPRING_CONFIG_IMPORT=configtree:/fixture/db/")
        old["Mounts"].append(dict(Type="bind", Source=str(db), Destination="/fixture/db", RW=False))
        fields = {}
        ci = dict(imageId=old["Image"], pullRequest=85, artifactId=1, repository="GioNob/ouf-semantic-registry",
                  workflow="module-ci.yml", manifestSchema="ouf.semantic-tested-image.v1", imageName="ouf-semantic-registry",
                  zipSha256="1"*64)
        candidate = dict(ci, pullRequest=123, imageId="sha256:"+"f"*64, artifactId=2, zipSha256="2"*64)
        predecessor = dict(ci=ci, migrations=["baseline"], archiveSha256="a"*64)
        spec = dict(ci=candidate, migrationsField="flywayMigrations", predecessorMigrations=predecessor["migrations"] + [V33_PIN])
        archive = {"head": 45}
        on = dict(enabled=True, remoteEnabled=True, v2Enabled=True)
        model = dict(operation="rowModel", roles=STEP_A, discoveryDrain=DRAIN, origin=45, forward=46, **{"return": 47},
                     before=dict.fromkeys(on, False), after=dict.fromkeys(on, False), present=dict.fromkeys(on, False),
                     sourceSha256=semantic.semantic_configuration(old), targetSha256="2"*64,
                     sourceImage=old["Image"], targetImage=candidate["imageId"],
                     sourceCiSha256=mandate.digest(ci), sourceArchiveSha256="a"*64,
                     ciSha256=mandate.digest(candidate), archiveSha256="b"*64, qualificationSha256="f"*64)
        root = Path("fixture").absolute()
        auth = dict(sequence=45, decision="OPERATE")
        settings = dict(installRoot=str(root))
        pin = dict(path=str(root / "settings.json"), sha256=mandate.digest(settings))
        index = dict(schema="ouf.semantic-provider-r3-inputs.v1", files=dict.fromkeys(row_rules.ROW_FILES, pin),
                     sources=dict.fromkeys(row_rules.ROW_SOURCES, pin))
        inputs = dict(path=str(root / "inputs.json"), sha256=mandate.digest(index))
        proof = dict(completedForwardSha256=mandate.digest(archive), authorizationSha256=mandate.digest(auth), inputs=inputs)
        binding = dict(path=str(root / "site"))
        base = dict(releases={"45": {"site": binding, "rowRoles": STEP_A}}, retiredReturn46=proof)
        cfg = dict(installRoot=str(root), semanticT2Base=base, semantic=dict(rowModel=model["after"], discoveryDrain=DRAIN))
        site = dict(schema=pipeline.ROW_SITE, rowModel=model, originalCid=old["Id"], image=candidate["imageId"],
                    custody=str(root), baseInputs=inputs, baseAuthorization=dict(path=str(root / "authorization/45.json"),
                                                              sha256=mandate.digest(auth)))
        binding["sha256"] = mandate.digest(site)
        cutover = Mock(cfg=cfg, root=root, req={"direction": "forward"})
        docs = {"site": site, "settings.json": settings, "inputs.json": index, "45.json": auth,
                "completed-forward": dict(run="100", archive=mandate.digest(archive)), "closed-forward": archive,
                "qualification.json": {}, "origin.json": row_rules.row_stamp(binding["sha256"], auth, model)}
        with (patch.object(store, "bound", side_effect=lambda pin: pin),
              patch.object(pipeline, "read", side_effect=lambda pin: site if pin is binding else auth),
              patch.object(row_rules, "row_bytes", side_effect=lambda path, *_a, **_kw: mandate.canonical(docs[path.name])),
              patch.object(row_rules, "qualification"), patch.object(pipeline, "row_database") as review):
            pipeline.check_row_origin(cutover, fields, archive, old, predecessor, spec, None)
            review.reset_mock()
            override = db / "ouf.semantic.discovery.sourcePolicy"
            override.touch()
            with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                pipeline.check_row_origin(cutover, fields, archive, old, predecessor, spec, None)
            override.unlink()
            for obj, change in ((site, {"image": old["Image"]}), (model, {"targetImage": "latest"}),
                                (model, {"sourceArchiveSha256": "f"*64}), (candidate, {"zipSha256": "3"*64}),
                                (site, {"originalCid": "1"*64}), (site, {"schema": "v2"}),
                                (spec, {"ci": dict(ci, artifactId=2)}), (predecessor, {"ci": {"imageId": old["Image"]}}),
                                (model, {"sourceSha256": "3"*64}), (model, {"targetSha256": model["sourceSha256"]}),
                                (model, {"present": on}), (archive, {"head": 47})):
                with patch.dict(obj, change), self.assertRaises(mandate.Held):
                    pipeline.check_row_origin(cutover, fields, archive, old, predecessor, spec, None)
            review.assert_not_called()

    def test_row_model_closed_profile(self):
        from itertools import product
        for flags in product((False, True), repeat=3):
            values = dict(zip(("enabled", "remoteEnabled", "v2Enabled"), flags))
            cfg = {"semantic": {"rowModel": values, "discoveryDrain": DRAIN}}
            if not any(flags):
                self.assertEqual(semantic.row_model(cfg), values)
            else:
                with self.assertRaises(mandate.Held):
                    semantic.review_batch_enabled(cfg)
        with self.assertRaises(mandate.Held):
            semantic.row_model({"semantic": {"rowModel": dict.fromkeys(values, False)}})
        for bad in [None, {}, {"enabled": False}, dict(values, extra=False),
                    *(dict(values, enabled=v) for v in (1, "true", None))]:
            with self.assertRaises(mandate.Held):
                semantic.row_model({"semantic": {"rowModel": bad, "discoveryDrain": DRAIN}})

    def test_row_java_values_and_launcher_syntax(self):
        args = Path(self.enterContext(tempfile.TemporaryDirectory())) / "launch.args"
        prefix = (b"-Djavax.net.ssl.trustStore=/fixture/store\n"
                  b"-Djavax.net.ssl.trustStoreType=PKCS12\n-Djavax.net.ssl.trustStorePassword=")
        for char in (b"#", b"'", b'"', b"\\"):
            for quote in (b"", b"'", b'"'):
                with self.subTest(char=char, quote=quote):
                    escaped = b"\\" + char if quote and char in (quote, b"\\") else char
                    args.write_bytes(prefix + quote + b"a" + escaped + b"b" + quote)
                    if char == b"#" and not quote:
                        # Unquoted, it would open a mid-token comment: refused.
                        with self.assertRaises(mandate.Held):
                            row_rules.check_java_keys(args, mandate.need)
                        continue
                    row_rules.check_java_keys(args, mandate.need)
        for data in (
            b"  # @ignored\r\n-Da=v\t# -Xmx1g\n-Dkey\f-Dend=", b"-Da='v#quoted' -Db=\"#\"",
            b"""'-Dfoo=one two' "-Dbar= -Dspring.config.import=x @nested" """,
            b"-Dfoo=\"x\\\ny\" -Dbar='x\\\r\n   y'",
            b"-Dfoo='one\\' two' -Dbar=\"one\\\" two\"",
            b"-Dfoo=one\\ -Dbar=two -Dbaz=\xff",
            b"-Dfoo='ends at newline\n-Dbar=\"ends at eof",
        ):
            args.write_bytes(data)
            row_rules.check_java_keys(args, mandate.need)

    def test_row_java_denies_competing_names_and_non_properties(self):
        args = Path(self.enterContext(tempfile.TemporaryDirectory())) / "launch.args"
        for token in (b"@nested", b"'@nested'", b"-XX:Flags=/more", b"'-jar'", b'""', b"-D",
                      b"-D=bad", b"-Dfoo=ok\x00", b"-Dfoo=one\\ -Xmx1g",
                      b"-Dspring.'config'.import=value", b"'-Douf.semantic.row-model.enabled=true'",
                      b'-D"ouf.ontopia.mi\\\r\n   rror.enabled"=true',
                      b"-Dfoo='ends here\n-Dspring.application.json=x",
                      # A mid-token '#' comments out the rest of the line, quotes included.
                      b'-Dfoo=x#"\\\n-Douf.semantic.row-model.enabled=true',
                      b"-Dfoo=x#'\\\n-Xmx1g", b'-Dfoo=x#"\\\n@nested', b"-Dspring.config#.import=x",
                      b'-Douf.semantic.row-mo""x=1#\n-Del.enabled=true', b'"-"Dfoo=x#\n-Dbar=b',
                      b"-Da=v#literal", b"-Dpad=" + b"x" * 4096):
            args.write_bytes(b"-Dfoo=opaque " + token)
            with self.subTest(token=token), self.assertRaises(mandate.Held) as denial:
                row_rules.check_java_keys(args, mandate.need)
            self.assertEqual(denial.exception.args, (row_rules.ROW_DRIFT,))
            self.assertIsNone(denial.exception.__context__)

    def test_row_request_rechecks_mounts_before_create(self):
        db = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old = frame()
        old["Config"]["Env"].append("SPRING_CONFIG_IMPORT=configtree:/fixture/db/")
        old["Mounts"] = [dict(Type="bind", Source=str(db), Destination="/fixture/db", RW=False)]
        host = old["HostConfig"]
        host["Mounts"] = [dict(Type="bind", Source=str(db), Target="/fixture/db", ReadOnly=True)]
        plan = dict(template=semantic.profile_template(old),
                    rowModel=dict(sourceSha256=semantic.semantic_configuration(old)),
                    request=dict(Env=old["Config"]["Env"].copy(), HostConfig=copy.deepcopy(host)),
                    target=dict(image=old["Image"]))
        forward = SimpleNamespace(forward=True, name="app", engine=Mock())
        rollback = SimpleNamespace(forward=False, original=lambda: plan)
        journal = Mock()
        journal.effect.side_effect = lambda operation, evidence, create: create()
        mount = plan["request"]["HostConfig"]["Mounts"][0]
        for direction in (forward, rollback):
            pipeline.verify_row_request(direction, plan)
            for change in (dict(ReadOnly=False), dict(ReadOnly=1), dict(Type="volume"),
                           dict(Source="/other"), dict(Target="/other")):
                with self.subTest(forward=direction.forward, change=change), patch.dict(mount, change):
                    with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                        pipeline.verify_row_request(direction, plan)
            for mounts in ([], [mount, mount]):
                with patch.dict(plan["request"]["HostConfig"], Mounts=mounts):
                    with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                        pipeline.verify_row_request(direction, plan)
        with patch.dict(mount, ReadOnly=False), self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
            pipeline.Cutover.create_successor(forward, plan, journal)
        journal.effect.assert_not_called()
        forward.engine.create.assert_not_called()

    def test_row_model_inherited_channels(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        db, args = root / "db", root / "launch.args"
        db.mkdir()
        (db / "spring.datasource.password").touch()
        safe = b"-Djavax.net.ssl.trustStore=/fixture/store\n-Djavax.net.ssl.trustStoreType=PKCS12\n"
        args.write_bytes(safe)
        channels = ["SPRING_CONFIG_IMPORT=configtree:/fixture/db/", "JDK_JAVA_OPTIONS=@/fixture/java/launch.args"]
        old = frame()
        env = old["Config"]["Env"]
        env[0] = semantic.WORKER + "=true"
        env.extend(channels)
        mounts = old["Mounts"] = [
            dict(Type="bind", Source=str(db), Destination="/fixture/db", RW=False),
            dict(Type="bind", Source=str(args), Destination="/fixture/java/launch.args", RW=False)]
        old["HostConfig"]["Mounts"] = [dict(Type="bind", Source=m["Source"], Target=m["Destination"],
                                               ReadOnly=True) for m in mounts]
        profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old),
                       containerName="app")

        def prepare(defaults=(), mirror=None):
            switches = dict.fromkeys(row_rules.ROW_FIELDS, mirror is not None)
            image = old["Image"] if mirror else "sha256:" + "f"*64
            return semantic.prepare(old, profile, image, {"Env": list(defaults)}, worker_enabled=True,
                                    row_model=switches, mirror=mirror)[0]["Env"]

        with patch.object(row_rules.os, "open", wraps=os.open) as opened:
            self.assertEqual(prepare(), env)
            self.assertEqual([call.args[0] for call in opened.call_args_list], [args])
        plan = dict(template=semantic.profile_template(old),
                    request=dict(Env=env.copy(), HostConfig=copy.deepcopy(old["HostConfig"])),
                    rowModel=dict(sourceSha256=profile["configurationSha256"]))
        forward = SimpleNamespace(forward=True)
        pipeline.verify_row_request(forward, plan)
        with patch.dict(plan["request"], Env=env[:-1]), self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
            pipeline.verify_row_request(forward, plan)
        mirror = dict(snapshotDirectory="/fixture/snap", manifestSha256="a"*64)
        self.assertEqual(prepare(mirror=mirror)[:-6], env)
        for channel in channels:
            with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                prepare([channel])
        for changed in (env[:-1], env + [channels[0]], env[:-1] + ["JDK_JAVA_OPTIONS=@/other"]):
            with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                row_rules.row_environment(changed, mandate.need, origin=old)
        for key in ("ouf.semantic.row-model.remoteEnabled", "OUF_SEM_ROW_MODEL_V2_ENABLED",
                    "Ouf.Sem.RowModel.ENABLED", "ouf.ontopia.mirror-enabled",
                    "ouf.ontopia.snapshotDirectory", "OUF_ONTOPIA_MANIFEST_SHA256",
                    "ouf.semantic.discovery.source-policy", "OUF_SEM_DISCOVERY_SOURCE_POLICY",
                    "spring.application.json", "spring.config.import"):
            with self.subTest(key=key):
                args.write_bytes(safe + b" -D" + key.encode() + b"=opaque")
                with self.assertRaisesRegex(mandate.Held, "^" + row_rules.ROW_DRIFT + "$"):
                    prepare()
                args.write_bytes(safe)
                (db / key).touch()
                with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                    prepare()
                (db / key).unlink()
        for bad in (b"@/nested", b"-Dfoo=ok\t-Douf.semantic.row-model.enabled",
                    b"'-Douf.ontopia.mirror.enabled=true'", b"-XX:Flags=/more"):
            args.write_bytes(bad)
            with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                prepare()
        args.write_bytes(safe)
        for blocked in ([], mounts + [mounts[0]], mounts + [dict(mounts[1], Destination="/fixture/db/key")]):
            with patch.dict(old, Mounts=blocked), self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                row_rules.row_environment(env, mandate.need, origin=old)
        for change in (dict(RW=True), dict(Type="volume"), dict(Source=str(root / "absent"))):
            with patch.dict(mounts[1], change), self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                row_rules.row_environment(env, mandate.need, origin=old)
        nested = db / "ouf.semantic.row-model"
        nested.mkdir()
        (nested / "enabled").touch()
        with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
            prepare()
        for direction in (forward, SimpleNamespace(forward=False, original=lambda: plan)):
            with self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                pipeline.verify_row_request(direction, plan)

    def test_row_model_refuses_indirect_or_noncanonical_channels(self):
        for entry in ("SPRING_CONFIG_IMPORT=configtree:relative/", "SPRING_CONFIG_IMPORT=configtree:/missing-slash",
                      "SPRING_CONFIG_IMPORT=optional:configtree:/one/", "SPRING_CONFIG_IMPORT=configtree:/one/,file:/two/",
                      "SPRING_CONFIG_IMPORT=configtree:/a/../b/", "SPRING_CONFIG_IMPORT=configtree:/a/*/",
                      "JDK_JAVA_OPTIONS=@relative", "JDK_JAVA_OPTIONS=@/file -Dx=1", "JDK_JAVA_OPTIONS=@/file/",
                      "JDK_JAVA_OPTIONS=@//file", "JDK_JAVA_OPTIONS=-Dfoo=bar", "jdk.java.options=@/file",
                      "spring.config.import=configtree:/one/", "SPRING_CONFIG_LOCATION=/other"):
            with self.subTest(entry=entry), self.assertRaisesRegex(mandate.Held, row_rules.ROW_DRIFT):
                mounts = Mock(__iter__=Mock(side_effect=AssertionError("unexpected mount lookup")))
                row_rules.row_environment([entry], mandate.need, origin={"Config": {"Env": [entry]}, "Mounts": mounts})

    def test_row_model_only_exact_env_delta(self):
        flags = ["OUF_SEM_ROW_MODEL_" + suffix for suffix in ("ENABLED", "REMOTE_ENABLED", "V2_ENABLED")]
        enabled = dict(enabled=False, remoteEnabled=False, v2Enabled=False)
        for batch in ([], [semantic.REVIEW_BATCH + "=false"], [semantic.REVIEW_BATCH + "=true"]):
            old = frame()
            env = old["Config"]["Env"]
            env[0] = semantic.WORKER + "=true"
            env.extend([flags[1] + "=false", *batch, "OTHER=x=y"])
            expected = list(env)
            def prepare(defaults, image="sha256:" + "f"*64):
                profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old),
                               containerName="app")
                return semantic.prepare(old, profile, image, defaults, worker_enabled=True, row_model=enabled)
            request, target = prepare({})
            self.assertEqual(request["Env"], expected)
            self.assertEqual(request["Image"], "sha256:" + "f"*64)
            self.assertEqual(target["image"], request["Image"])
            for invalid in (old["Image"], "fixture:latest", None):
                with self.assertRaises(mandate.Held):
                    prepare({}, invalid)
            self.assertNotEqual(target["configurationSha256"], semantic.semantic_configuration(old))
            for defaults in ({"Env": ["OTHER_NEW=true"]}, {"Env": [flags[0] + "=true"]}, {"User": "", "Labels": {"x": "y"}}):
                with self.assertRaises(mandate.Held):
                    prepare(defaults)
            for entry in ("OUF_SEMANTIC_ROWMODEL_ENABLED=false", "SPRING_APPLICATION_JSON={}",
                          "JAVA_TOOL_OPTIONS=-Dfoo", flags[1] + "=false", flags[0] + "=1", flags[0] + "=true"):
                with patch.dict(old["Config"], Env=env + [entry]), self.assertRaises(mandate.Held):
                    prepare({})

    def test_row_model_activation_is_closed_and_requires_same_image(self):
        mirror = dict(snapshotDirectory="/fixture/snapshot", manifestSha256="8"*64)
        on = dict(enabled=True, remoteEnabled=True, v2Enabled=True)
        old = frame()
        old["Config"]["Env"][0] = semantic.WORKER + "=true"
        old["Config"]["Image"] = old["Image"]
        env = old["Config"]["Env"]
        env.extend(["OUF_ONTOPIA_MIRROR_ENABLED=false", "PRESERVE=x=y", "OUF_SEM_ROW_MODEL_ENABLED=false"])
        def prepare(binding=mirror, image=old["Image"], defaults=None):
            profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old), containerName="app")
            return semantic.prepare(old, profile, image, defaults or {}, worker_enabled=True, row_model=on, mirror=binding)
        request, _ = prepare()
        self.assertEqual(request["Env"], env[:-3] + ["OUF_ONTOPIA_MIRROR_ENABLED=true", "PRESERVE=x=y",
            "OUF_SEM_ROW_MODEL_ENABLED=true", "OUF_SEM_ROW_MODEL_REMOTE_ENABLED=true", "OUF_SEM_ROW_MODEL_V2_ENABLED=true",
            "OUF_ONTOPIA_SNAPSHOT_DIRECTORY=/fixture/snapshot", "OUF_ONTOPIA_MANIFEST_SHA256="+"8"*64])
        for bad in (None, {}, dict(mirror, manifestSha256="0"*64), dict(mirror, manifestSha256="short"),
                    dict(mirror, snapshotDirectory="../fixture"), dict(mirror, extra=True)):
            with self.assertRaises(mandate.Held):
                prepare(bad)
        with self.assertRaises(mandate.Held):
            prepare(image="sha256:"+"f"*64)
        for key in ("OUF_SEM_DISCOVERY_SOURCE_POLICY=NATIONAL_ONLY", "OUF_ONTOPIA_MIRROR_ENABLED=false",
                    "OUF_ONTOPIA_MIRRORENABLED=true", "OUF_SEMANTIC_DISCOVERY_SOURCE_POLICY=NATIONAL_ONLY"):
            with patch.dict(old["Config"], Env=env+[key]), self.assertRaises(mandate.Held):
                prepare()
        with self.assertRaises(mandate.Held):
            prepare(defaults={"Env": ["EXTRA=x"]})

    def test_row_model_uses_only_functional_aliases_in_create(self):
        old = frame()
        old["Config"]["Env"][0] = semantic.WORKER + "=true"
        ep = old["NetworkSettings"]["Networks"]["fixture"]
        ep["Aliases"].extend(["0123456789ab", old["Id"][:12]])
        ep["DNSNames"] = ["app", *ep["Aliases"]]
        profile = dict(image=old["Image"], containerName="app", networkId=ep["NetworkID"], ipv4=ep["IPAddress"],
                       configurationSha256=semantic.semantic_configuration(old))
        flags = dict(enabled=False, remoteEnabled=False, v2Enabled=False)
        request, target = semantic.prepare(old, profile, "sha256:" + "f"*64, {}, worker_enabled=True, row_model=flags)
        aliases = request["NetworkingConfig"]["EndpointsConfig"]["fixture"]["Aliases"]
        self.assertEqual(aliases, ["alias", "0123456789ab"])
        plan = dict(old=old["Id"], request=request, template=semantic.profile_template(old), target=target,
                    rowModel=dict(targetSha256=target["configurationSha256"]))
        for cid in ("c"*64, "d"*64):
            allocated = semantic.allocated_profile(plan, cid)
            actual = copy.deepcopy(old)
            actual.update(Id=cid, Config=dict(semantic.configuration(request), Hostname=cid[:12]))
            actual["NetworkSettings"]["Networks"]["fixture"].update(
                Aliases=[*aliases, cid[:12]], DNSNames=["app", *aliases, cid[:12]])
            self.assertEqual(allocated["configurationSha256"], semantic.semantic_configuration(actual))
        aliases.remove("0123456789ab")
        with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
            semantic.allocated_profile(plan, "e"*64)
        with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
            semantic.prepare(old, profile, "sha256:" + "f"*64, {}, worker_enabled=True, row_model=flags,
                             dns=("alias", ["0123456789ab", old["Id"][:12]]))


    def test_review_batch_binds_semantic_create_and_r3_fingerprint(self):
        old = frame()
        profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old),
                       containerName="app")
        image = {"ci": {"imageId": "sha256:" + "f" * 64}}
        cid = "d" * 64
        flag = semantic.REVIEW_BATCH
        for configured, image_env, expected in ((True, [], [flag + "=true"]),
                (False, [flag + "=true"], [flag + "=false"]), (None, [], []),
                (None, [flag + "=true"], [flag + "=false"])):
            with self.subTest(configured=configured, image_env=image_env):
                cfg = {} if configured is None else {"semantic": {"reviewBatch": {"enabled": configured}}}
                cutover = object.__new__(pipeline.Cutover)
                cutover.cfg, cutover.next_release, cutover.engine = cfg, False, Mock()
                cutover.engine.call.return_value = {"Id": image["ci"]["imageId"], "Config": {"Env": image_env}}
                request, target = cutover.prepare_image(old, profile, image)
                self.assertEqual([entry for entry in request["Env"] if entry.startswith(flag + "=")], expected)
                plan = dict(old=old["Id"], request=request, template=semantic.profile_template(old), target=target)
                allocated = semantic.allocated_profile(plan, cid)
                actual = copy.deepcopy(old)
                actual.update(Id=cid, Config={**semantic.configuration(request), "Hostname": cid[:12]})
                self.assertEqual(allocated["configurationSha256"], semantic.semantic_configuration(actual))
                actual["Config"]["Env"] = [entry for entry in request["Env"] if not entry.startswith(flag + "=")]
                if expected:
                    self.assertNotEqual(allocated["configurationSha256"], semantic.semantic_configuration(actual))
                engine = semantic.Engine("fixture")
                with patch.object(engine, "inspect", return_value=None), patch.object(engine, "call") as call:
                    call.side_effect = [{"Id": image["ci"]["imageId"]}, {"Id": cid}]
                    self.assertEqual(engine.create("app", request, image["ci"]["imageId"]), cid)
                    self.assertEqual(call.call_args.args[2]["Env"], request["Env"])

    def test_image_defaults_and_allocated_config_hash(self):
        old = frame()
        old["Config"].update(Labels={"common": "request"}, ExposedPorts={"one": {}},
                             Volumes={"/mount": {}}, Healthcheck={"Retries": 3}, WorkingDir="")
        old["HostConfig"]["Binds"] = ["volume:/mount", "second:/second"]
        profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old),
                       containerName="app")
        image = dict(Labels={"common": "image", "source": "fixture"}, ExposedPorts={"two": {}},
                     Volumes={"/second": {}}, Env=["KEEP=no", "NEW=yes"], WorkingDir="/work",
                     StopSignal="SIGTERM", Healthcheck={"Retries": 5, "Test": ["NONE"]})
        iid = "sha256:" + "f"*64
        request, target = semantic.prepare(old, profile, iid, image)
        # Independently project the daemon's effective container configuration.
        expected = copy.deepcopy(old)
        expected["Config"].update(Image=iid, Labels={"common": "request", "source": "fixture"},
            Env=["OUF_DISCOVERY_WORKER_ENABLED=true", "OUF_SCHEMA_GOV_ENABLED=true", "KEEP=yes", "NEW=yes"],
            ExposedPorts={"one": {}, "two": {}}, Volumes={"/mount": {}, "/second": {}},
            WorkingDir="/work", StopSignal="SIGTERM", Healthcheck={"Retries": 3, "Test": ["NONE"]})
        self.assertEqual(semantic.configuration(request), {**expected["Config"], "Hostname": ""})
        self.assertEqual(target["configurationSha256"], semantic.semantic_configuration(expected))
        cid = "d"*64
        allocated = semantic.allocated_profile(dict(template=semantic.profile_template(old), request=request,
                                                    old=old["Id"], target=target), cid)
        expected["Id"] = cid
        expected["Config"]["Hostname"] = cid[:12]
        self.assertEqual(allocated["configurationSha256"], semantic.semantic_configuration(expected))
        # Like the real successor image: its own Entrypoint is ignored behind the gate.
        own, _ = semantic.prepare(old, profile, iid, {**image, "Entrypoint": ["java", "-jar", "/app/application.jar"]})
        self.assertEqual(own["Entrypoint"], semantic.ENTRY)
        self.assertEqual(semantic.configuration(own), semantic.configuration(request))
        with self.assertRaisesRegex(mandate.Held, "EXPLICIT_MOUNT_REQUIRED"):
            semantic.prepare(old, profile, iid, {**image, "Volumes": {"/anonymous": {}}})
        defaults = {"User": "user", "Entrypoint": ["gate"], "Cmd": ["app"], "Env": ["ONE=yes"]}
        cfg = {}
        semantic.merge_image(cfg, defaults)
        self.assertEqual(cfg, defaults)
        cfg = {"Entrypoint": ["explicit"], "Cmd": None}
        semantic.merge_image(cfg, defaults)
        self.assertEqual((cfg["Entrypoint"], cfg["Cmd"]), (["explicit"], None))

    def test_public_diagnostic_uses_innermost_executor_frame(self):
        import runpy
        public = runpy.run_path(str(ROOT / "scripts/ouf-a2-executor"))["public_error"]
        with tempfile.TemporaryDirectory() as directory, patch.dict(public.__globals__, ROOT=Path(directory)):
            lib = Path(directory) / "lib"
            inner = compile('raise KeyError("private value")', str(Path(directory) / "external.py"), "exec")
            code = compile('\nexec(inner)', str(lib / "module.py"), "exec")
            try:
                exec(code, {"inner": inner})
            except KeyError as error:
                self.assertEqual(public(error), "A2_EVIDENCE_UNPROVEN/KeyError@module.py:2")
            self.assertEqual(public(mandate.Held("PUBLIC_CODE")), "PUBLIC_CODE")

    def test_only_worker_delta(self):
        old = frame()
        profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old),
                       containerName="app")
        req, target = semantic.prepare(old, profile)
        expected = copy.deepcopy(old)
        expected["Config"]["Env"][0] = "OUF_DISCOVERY_WORKER_ENABLED=true"
        self.assertEqual(target["configurationSha256"], semantic.semantic_configuration(expected))
        self.assertEqual(req["HostConfig"], old["HostConfig"])
        self.assertEqual(req["Env"], expected["Config"]["Env"])
        for mutate in (lambda r: r["Config"]["Env"].append("EXTRA=1"), lambda r: r["Mounts"].append({"Destination":"/x"}),
                       lambda r: r["NetworkSettings"]["Networks"]["fixture"].update(Aliases=[]),
                       lambda r: r["HostConfig"].update(Privileged=True)):
            bad = copy.deepcopy(old)
            mutate(bad)
            with self.assertRaisesRegex(mandate.Held, "BASELINE_DRIFT"):
                semantic.prepare(bad, profile)

    def test_allocated_alias_is_bound_to_the_create_receipt(self):
        old = frame()
        ep = old["NetworkSettings"]["Networks"]["fixture"]
        ep["Aliases"].append(old["Id"][:12])
        ep["DNSNames"] = [old["Id"][:12], "app", "alias"]
        profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old), containerName="app")
        request, target = semantic.prepare(old, profile)
        cid = "f"*64
        plan = dict(old=old["Id"], request=request, target=target, template=semantic.profile_template(old))
        result = semantic.allocated_profile(plan, cid)
        actual = copy.deepcopy(old)
        actual["Config"].update(Env=request["Env"], Hostname=cid[:12])
        actual["Id"] = cid
        for field in ("Aliases", "DNSNames"):
            actual["NetworkSettings"]["Networks"]["fixture"][field].append(cid[:12])
        self.assertEqual(result["configurationSha256"], semantic.semantic_configuration(actual))
        actual["NetworkSettings"]["Networks"]["fixture"]["Aliases"].append("other")
        self.assertNotEqual(result["configurationSha256"], semantic.semantic_configuration(actual))

    def test_docker_generated_dns_name_follows_new_cid(self):
        old = frame()
        net = old["NetworkSettings"]["Networks"]["fixture"]
        net["DNSNames"] = ["app", old["Id"][:12]]
        profile = dict(image=old["Image"], configurationSha256=semantic.semantic_configuration(old), containerName="app")
        request, target = semantic.prepare(old, profile)
        cid = "f"*64
        plan = dict(old=old["Id"], request=request, target=target, template=semantic.profile_template(old))
        actual = copy.deepcopy(old)
        actual["Id"] = cid
        actual["Config"].update(Env=request["Env"], Hostname=cid[:12])
        actual["NetworkSettings"]["Networks"]["fixture"]["DNSNames"] = ["app", cid[:12]]
        self.assertEqual(semantic.allocated_profile(plan, cid)["configurationSha256"],
                         semantic.semantic_configuration(actual))

    def test_installation_dns_label_and_compatibility_allowlist(self):
        values = {SEMANTIC_BINDING: "a" * 63}
        cfg = dict(socket="socket", semanticBackendAliases=["0123456789ab"],
                   gateway=dict(container="apisix", dockerSocket="socket", values=values))
        self.assertIsNone(semantic.installation_dns({"gateway": cfg["gateway"]}))
        self.assertEqual(semantic.installation_dns(cfg), ("a" * 63, ["0123456789ab"]))
        for invalid in ("a" * 64, "semantic.local", "semantic.", "-semantic", "semantic_legacy", "127", None):
            with self.subTest(invalid=invalid), patch.dict(values, {SEMANTIC_BINDING: invalid}):
                with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_LABEL_REQUIRED"):
                    semantic.installation_dns(cfg)
        with patch.dict(cfg, semanticBackendAliases=["a" * 63]):
            with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_ALIASES_REQUIRED"):
                semantic.installation_dns(cfg)

    def test_semantic_dns_limit_includes_stable_alias(self):
        aliases = [f"compat-{index}" for index in range(15)]
        cfg = dict(socket="socket", semanticBackendAliases=aliases,
                   gateway=dict(container="apisix", dockerSocket="socket", values={SEMANTIC_BINDING: "stable"}))
        self.assertEqual(semantic.installation_dns(cfg), ("stable", aliases))
        with patch.dict(cfg, semanticBackendAliases=[*aliases, "compat-extra"]):
            with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_ALIASES_REQUIRED"):
                semantic.installation_dns(cfg)

    def test_r3_runbook_is_bounded_by_remaining_window(self):
        books = runbooks.Books({}, Path("fixture"), guard=lambda: 2)
        with patch.object(books, "binding", return_value=Path("fixture-runbook")), \
                patch.object(runbooks.time, "monotonic", return_value=100), \
                patch.object(runbooks.subprocess, "Popen") as launch, \
                patch.object(runbooks.signal, "SIGKILL", 9, create=True), \
                patch.object(runbooks.os, "killpg", create=True) as kill:
            process = launch.return_value.__enter__.return_value
            process.pid = 17
            process.communicate.side_effect = subprocess.TimeoutExpired("fixture", 2)
            with self.assertRaisesRegex(mandate.Held, "RUNBOOK_WINDOW_OUTCOME_UNPROVEN"):
                books.call("start", 28, "a"*64)
        self.assertTrue(launch.call_args.kwargs["start_new_session"])
        process.communicate.assert_called_once_with(timeout=2)
        kill.assert_called_once_with(17, 9)

    def test_semantic_dns_rejects_missing_compatibility_aliases(self):
        old = frame()
        backend = old["NetworkSettings"]["Networks"]["fixture"]
        backend["DNSNames"] = ["app", old["Id"][:12], "legacy-dns"]
        profile = dict(containerName="app", image=old["Image"], networkId=backend["NetworkID"],
                       ipv4=backend["IPAddress"], configurationSha256=semantic.semantic_configuration(old))
        for incomplete in (["alias"], ["legacy-dns"]):
            with self.subTest(incomplete=incomplete), self.assertRaisesRegex(
                    mandate.Held, "SEMANTIC_DNS_COMPATIBILITY_INCOMPLETE"):
                semantic.prepare(old, profile, dns=("stable", incomplete))
        binding = ("stable", ["alias", "legacy-dns"])
        request, _ = semantic.prepare(old, profile, dns=binding)
        self.assertEqual(request["NetworkingConfig"]["EndpointsConfig"]["fixture"]["Aliases"], [*binding[1], "stable"])
        admin = Mock()
        upstream = {"legacy": {"nodes": [{"host": old["Id"][:12].upper() + "."}]}}
        admin.list_resources.side_effect = lambda kind: upstream if kind == "upstreams" else {}
        with patch.object(semantic, "connect", return_value=nullcontext((admin, {}))):
            with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_COMPATIBILITY_INCOMPLETE"):
                semantic.check_compatibility({"gateway": {}}, old, binding)
            semantic.check_compatibility({"gateway": {}}, old, ("stable", [*binding[1], old["Id"][:12]]))

    def test_semantic_dns_create_digest_and_exact_return(self):
        for dns_names_only in (False, True):
            with self.subTest(dns_names_only=dns_names_only):
                old = frame()
                cid = "f" * 64
                legacy = old["Id"][:12]
                stable = "semantic-registry"
                nets = old["NetworkSettings"]["Networks"]
                backend = nets["fixture"]
                backend["Aliases"] = ["still-used", "123456789abc", "compat"]
                if dns_names_only:
                    backend["DNSNames"] = ["app", legacy, *backend["Aliases"]]
                else:
                    backend["Aliases"].append(legacy)
                nets["backend-looking-name"] = {**backend, "NetworkID": "d" * 64, "Aliases": ["private"], "DNSNames": None}
                profile = dict(containerName="app", image=old["Image"], network="backend-looking-name",
                               networkId=backend["NetworkID"], ipv4=backend["IPAddress"],
                               configurationSha256=semantic.semantic_configuration(old))
                original = semantic.original_networking(old)
                aliases = ["still-used", "123456789abc", "compat", legacy]
                request, target = semantic.prepare(old, profile, dns=(stable, aliases))
                desired = request["NetworkingConfig"]["EndpointsConfig"]
                self.assertEqual(desired["fixture"]["NetworkID"], backend["NetworkID"])
                self.assertEqual(desired["fixture"]["Aliases"], [*aliases, stable])
                self.assertEqual(desired["backend-looking-name"], original["EndpointsConfig"]["backend-looking-name"])
                plan = dict(old=old["Id"], request=request, target=target, template=semantic.profile_template(old),
                            originalNetworkingConfig=original)
                returned = pipeline.Cutover.return_request(plan)["NetworkingConfig"]["EndpointsConfig"]
                self.assertEqual(returned["fixture"]["Aliases"], backend["Aliases"])
                self.assertNotIn(stable, returned["fixture"]["Aliases"])

                actual = copy.deepcopy(old)
                actual["Id"] = cid
                actual["Config"].update(Env=request["Env"], Hostname=cid[:12])
                active = actual["NetworkSettings"]["Networks"]["fixture"]
                active["Aliases"] = [*aliases, stable]
                if dns_names_only:
                    active["DNSNames"] = ["app", *aliases, stable, cid[:12]]
                else:
                    active["Aliases"].append(cid[:12])
                allocated = semantic.allocated_profile(plan, cid)
                self.assertEqual(allocated["configurationSha256"], semantic.semantic_configuration(actual))
                active["Aliases"].append("unapproved")
                self.assertNotEqual(allocated["configurationSha256"], semantic.semantic_configuration(actual))
                active["Aliases"].remove("unapproved")
                following, _ = semantic.prepare(actual, allocated, worker_enabled=True, dns=(stable, aliases))
                self.assertEqual(following["NetworkingConfig"]["EndpointsConfig"]["fixture"]["Aliases"], [*aliases, stable])

    def test_semantic_dns_census_checks_every_apisix_network(self):
        app = frame()
        app["State"] = {"Running": True}
        backend = app["NetworkSettings"]["Networks"]["fixture"]
        backend["IPAddress"] = backend["IPAMConfig"]["IPv4Address"] = "192.0.2.3"
        backend["Aliases"] = ["legacy"]
        other = "e" * 64
        profile = {"networkId": backend["NetworkID"], "ipv4": "192.0.2.3"}
        gateway = dict(Id="d" * 64, Name="/apisix", State={"Running": True}, NetworkSettings={"Networks": {
            "backend": {"NetworkID": backend["NetworkID"], "IPAddress": "192.0.2.4"},
            "other": {"NetworkID": other, "IPAddress": "198.51.100.4"},
        }})
        peer_ep = dict(NetworkID=other, IPAddress="198.51.100.5", DNSNames=["SEMANTIC-REGISTRY"])
        peer = dict(Id="f" * 64, Name="/peer", State={"Running": True}, NetworkSettings={"Networks": {"other": peer_ep}})
        rows = {row["Id"]: row for row in (app, gateway, peer)}
        cfg = {"gateway": {"container": "apisix"}}
        engine = Mock()
        engine.inspect.side_effect = lambda name: gateway if name == "apisix" else rows[name]
        engine.api.side_effect = lambda *_: list(rows.values())

        def census(*, scope=None, cid=app["Id"], stable=True):
            return semantic.dns_owners(cfg, profile, ("semantic-registry", ["legacy"]),
                                       scope=scope, cid=cid, frame=app, stable=stable)

        with patch.object(semantic, "Docker", return_value=engine):
            with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_COLLISION"):
                census(stable=False)
            peer["State"]["Running"] = False
            before = census(stable=False)
            self.assertEqual(before["owners"]["semantic-registry"], {})
            with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_COLLISION"):
                census(cid=None)
            app["State"]["Running"] = False
            self.assertFalse(any(census(cid=None, scope=before["scope"])["owners"].values()))
            app["State"]["Running"] = True
            backend["DNSNames"] = ["semantic-registry"]
            owners = census(scope=before["scope"])["owners"]
            self.assertEqual(owners["semantic-registry"], {app["Id"]: {profile["networkId"]: profile["ipv4"]}})
            with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_COLLISION"):
                census(cid="b" * 64)
            with patch.dict(backend, IPAddress="192.0.2.6"):
                with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_BACKEND_IP"):
                    census()
            with patch.dict(app["NetworkSettings"]["Networks"], other=peer_ep):
                with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_OWNER_DRIFT"):
                    census()

    def test_stop_after_renewal(self):
        observation = dict(configurationSha256="c"*64, authorization={"sequence": 30, "decision": "OPERATE"},
                           candidates={"adapter": {"cid": "d"*64, "epoch": {"epoch": 1}, "image": "fixture"}},
                           supervisor={"epochs": {"adapter": 1}, "semanticEpoch": "e"*64,
                                       "state": "ACTIVE", "reason": "RENEWAL_RETRY_PENDING"},
                           lease={"state": "LEASE_UPDATING", "leaseAuthorized": False, "epoch": 3,
                                  "expiresAt": 100, "renewalObservation": {"tick": 1}})
        old = dict(planSha256="a"*64, outputDirectory="first", observation=observation,
                   lastObservation=copy.deepcopy(observation))
        renewed = {**observation, "lease": {"state": "LEASE_READY", "leaseAuthorized": True,
                                          "epoch": 4, "expiresAt": 115, "renewalObservation": {"tick": 2}},
                   "supervisor": {**observation["supervisor"], "reason": "RENEWED"}}
        fresh = {**old, "planSha256": "b"*64, "outputDirectory": "second",
                 "observation": renewed, "lastObservation": copy.deepcopy(renewed)}

        self.enterContext(patch.object(runbooks, "origin_preflight",
                                       side_effect=lambda cfg, observe, **_: observe(100)))
        books, record = Mock(), Mock()
        books.call.side_effect = [runbooks.RenewalCollision(), fresh, "stopped"]
        self.assertEqual(runbooks.stop(books, 30, old, record), "stopped")
        self.assertEqual([c.args for c in books.call.call_args_list],
                         [("stop", 30, old["planSha256"]), ("stop", 30), ("stop", 30, fresh["planSha256"])])
        books.wait_renewal.assert_called_once_with(required=False)
        record.assert_called_once_with(1, fresh)

        for field in ("observation", "lastObservation"):
            for key, value in (("configurationSha256", "f"*64), ("authorization", {"sequence": 31}),
                               ("candidates", {"adapter": {"cid": "0"*64, "epoch": {"epoch": 1}, "image": "fixture"}}),
                               ("candidates", {"adapter": {"cid": "d"*64, "epoch": {"epoch": 1}, "image": "new"}}),
                               ("candidates", {"adapter": {"cid": "d"*64, "epoch": {"epoch": 2}, "image": "fixture"}}),
                               ("supervisor", {**renewed["supervisor"], "epochs": {"adapter": 2}}),
                               ("lease", {"state": "LEASE_READY", "leaseAuthorized": 1})):
                with self.subTest(field=field, key=key):
                    books, record = Mock(), Mock()
                    drift = {**fresh, field: {**renewed, key: value}}
                    books.call.side_effect = [runbooks.RenewalCollision(), drift]
                    with self.assertRaisesRegex(mandate.Held, "STOP_REQUIRES_NEW_REVIEW"):
                        runbooks.stop(books, 30, old, record)
                    record.assert_not_called()
                    self.assertEqual(books.call.call_count, 2)

        books, record = Mock(), Mock()
        books.call.side_effect = [runbooks.RenewalCollision(), mandate.Held("R3_HEAD_DRIFT")]
        with self.assertRaisesRegex(mandate.Held, "STOP_REQUIRES_NEW_REVIEW"):
            runbooks.stop(books, 30, old, record)
        record.assert_not_called()

        books, record = Mock(), Mock()
        third = {**fresh, "outputDirectory": "third", "planSha256": "c"*64}
        books.call.side_effect = [runbooks.RenewalCollision(), fresh, runbooks.RenewalCollision(),
                                  third, runbooks.RenewalCollision()]
        with self.assertRaisesRegex(mandate.Held, "STOP_RETRY_LIMIT"):
            runbooks.stop(books, 30, old, record)
        self.assertEqual([c.args for c in record.call_args_list], [(1, fresh), (2, third)])
        books.wait_renewal.assert_called_once_with(required=False)

    def test_origin_preflight_waits_for_publication_and_reobserves(self):
        ready = {"state": "LEASE_READY", "leaseAuthorized": True}
        updating = {"state": "LEASE_UPDATING", "leaseAuthorized": False}
        cfg = {"leaseJournal": "fixture", "r3RenewalWaitSeconds": 2}
        now = 0

        def wait(seconds):
            nonlocal now
            now += seconds

        with patch.object(runbooks, "read", side_effect=[updating, ready, updating, ready, ready]), \
                patch.object(runbooks.time, "monotonic", lambda: now), \
                patch.object(runbooks.time, "sleep", side_effect=wait) as pause:
            observe = Mock(side_effect=["overlapped renewal", "stable"])
            self.assertEqual(runbooks.origin_preflight(cfg, observe), "stable")
            self.assertEqual([call.args for call in observe.call_args_list], [(180.1,), (180.2,)])
            self.assertEqual(pause.call_count, 2)
        with patch.object(runbooks, "read", return_value=updating), \
                patch.object(runbooks.time, "monotonic", side_effect=[10, 12]):
            observe = Mock()
            with self.assertRaisesRegex(mandate.Held, "^R3_ORIGIN_NOT_OPERATING$"):
                runbooks.origin_preflight(cfg, observe)
            observe.assert_not_called()

    def test_slow_observation_uses_live_lease_and_acceptance_after_renewal_window(self):
        ready = {"state": "LEASE_READY", "leaseAuthorized": True}
        updating = {"state": "LEASE_UPDATING", "leaseAuthorized": False}
        cfg = {"leaseJournal": "fixture", "r3RenewalWaitSeconds": 15}
        observation = {"planSha256": "a" * 64, "observation": {"lease": ready}}
        scope = runbooks.stop_scope(observation)
        books = Mock(cfg=cfg)

        def observe(deadline):
            nonlocal now
            self.assertEqual(deadline, 190)
            now += 50
            return observation

        for readback, accepted, code in ((ready, True, None), (updating, True, "RENEWAL_TIMEOUT"),
                                         (ready, False, "RENEWAL_TIMEOUT")):
            with self.subTest(readback=readback, accepted=accepted):
                now = 10
                acceptable = Mock(return_value=accepted)
                outcome = self.assertRaisesRegex(mandate.Held, f"^{code}$") if code else nullcontext()
                with patch.object(runbooks, "read", side_effect=[ready, readback]) as read, \
                        patch.object(runbooks.time, "monotonic", lambda: now), \
                        patch.object(runbooks.time, "sleep") as pause, outcome:
                    result = runbooks.replan_stop(books, scope, observe, acceptable)
                    self.assertIs(result, observation)
                self.assertEqual(read.call_count, 2)
                pause.assert_not_called()
                if readback is ready:
                    acceptable.assert_called_once_with(observation)
                else:
                    acceptable.assert_not_called()

    def test_c_probe_preflight_accepts_50_second_observation(self):
        now = 10
        ready = {"state": "LEASE_READY", "leaseAuthorized": True}
        cfg = dict(leaseJournal="fixture", r3RenewalWaitSeconds=15, queue={}, socket="fixture",
                   originalProfile={"containerName": "fixture"})
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "sync_dir"))
        cutover = pipeline.Cutover(cfg, root, {"direction": "forward", "run": "101"})
        stamp = "a" * 64

        def call(books, op, version, *, deadline):
            nonlocal now
            self.assertEqual((op, version, deadline), ("probe", 42, 190))
            now += 50
            return {"planSha256": stamp, "secretsRead": 0, "observation": {"semantic": {"containerId": "fixture"}}}

        with patch.object(runbooks, "read", return_value=ready) as read, \
                patch.object(runbooks.time, "monotonic", lambda: now), \
                patch.object(runbooks.Books, "call", autospec=True, side_effect=call):
            self.assertEqual(cutover.probe_preflight(42, "fixture"), stamp)
        self.assertEqual(read.call_count, 2)

    def test_expired_observation_cannot_authorize_preflight_or_stop(self):
        lease = {"state": "LEASE_READY", "leaseAuthorized": True}
        approved = {"planSha256": "a" * 64, "observation": {"lease": lease}}
        fresh = {**approved, "planSha256": "b" * 64}
        cfg = {"leaseJournal": "fixture", "r3RenewalWaitSeconds": 15, "r3ObservationSeconds": 30}
        for code in ("R3_ORIGIN_NOT_OPERATING", "RENEWAL_TIMEOUT"):
            for timeout in (False, True):
                with self.subTest(code=code, subprocess_timeout=timeout):
                    now = 10
                    def observe(deadline):
                        nonlocal now
                        self.assertEqual(deadline, 40)
                        now = 41
                        if timeout:
                            raise subprocess.TimeoutExpired("book", 30)
                        return fresh

                    def book_call(*args, deadline=None):
                        if deadline is None:
                            raise runbooks.RenewalCollision()
                        return observe(deadline)

                    books, record = Mock(cfg=cfg), Mock()
                    books.call.side_effect = book_call
                    with patch.object(runbooks, "read", return_value=lease), \
                            patch.object(runbooks.time, "monotonic", lambda: now), \
                            self.assertRaisesRegex(mandate.Held, f"^{code}$"):
                        if code == "RENEWAL_TIMEOUT":
                            runbooks.stop(books, 30, approved, record)
                        else:
                            runbooks.origin_preflight(cfg, observe)
                    record.assert_not_called()
                    self.assertEqual(books.call.call_count, 2 if code == "RENEWAL_TIMEOUT" else 0)

    def test_observation_profile_requires_bounded_integer(self):
        for value in (29, 601, True, 30.0, "30", None):
            with self.subTest(value=value), patch.object(runbooks, "read") as read:
                cfg = {"leaseJournal": "fixture", "r3ObservationSeconds": value}
                observe = Mock()
                with self.assertRaisesRegex(mandate.Held, "^R3_OBSERVATION_PROFILE$"):
                    runbooks.origin_preflight(cfg, observe)
                read.assert_not_called()
                observe.assert_not_called()

    def test_stop_retry_waits_for_a_distinct_native_plan(self):
        lease = {"state": "LEASE_READY", "leaseAuthorized": True}
        approved = {"planSha256": "a" * 64, "observation": {"lease": lease}, "outputDirectory": "first"}
        fresh = {**approved, "planSha256": "b" * 64, "outputDirectory": "next"}
        books = Mock(cfg={"leaseJournal": "fixture"})
        books.call.side_effect = [runbooks.RenewalCollision(), approved, fresh, "stopped"]
        record = Mock()
        with patch.object(runbooks, "read", return_value=lease), patch.object(runbooks.time, "sleep"):
            self.assertEqual(runbooks.stop(books, 30, approved, record), "stopped")
        self.assertEqual([c.args for c in books.call.call_args_list if len(c.args) == 3],
                         [("stop", 30, approved["planSha256"]), ("stop", 30, fresh["planSha256"])])
        record.assert_called_once_with(1, fresh)

    def test_stop_head_drift_requires_a_zero_effect_receipt_for_retry(self):
        row = dict(status="HELD", reason="R3_HEAD_DRIFT", action="stop", doNotRerunApply=False,
                   dockerStopRequests=0, dockerStartRequests=0, dockerUpdateRequests=0, dockerRestartRequests=0)
        self.assertTrue(runbooks.stop_digest_changed(1, row))
        self.assertFalse(runbooks.stop_digest_changed(1, {**row, "dockerStopRequests": 1}))
        self.assertFalse(runbooks.stop_digest_changed(1, {**row, "outputCreated": True}))
        del row["dockerStartRequests"]
        self.assertFalse(runbooks.stop_digest_changed(1, row))

    def test_wait_for_new_ready_publication(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        journal = root / "lease"
        def publish(state, authorized):
            pending = root / "pending"
            pending.write_text(json.dumps({"state": state, "leaseAuthorized": authorized}))
            pending.replace(journal)
        publish("LEASE_READY", True)
        updates = iter([("LEASE_UPDATING", True), ("LEASE_READY", False), ("LEASE_READY", True)])
        with patch.object(runbooks, "trusted", side_effect=lambda path, **_: Path(path)), \
             patch.object(runbooks.time, "sleep", side_effect=lambda _: publish(*next(updates))) as wait:
            runbooks.Books({"leaseJournal": journal}, root).wait_renewal()
        self.assertEqual(wait.call_count, 3)
        books = runbooks.Books({"leaseJournal": journal}, root)
        with patch.object(runbooks, "trusted", return_value=journal), \
             patch.object(runbooks, "read", side_effect=lambda path: json.loads(path.read_bytes())), \
             patch.object(runbooks.time, "monotonic", side_effect=[0, 16, 20, 36]):
            books.wait_renewal(required=False)
            with self.assertRaisesRegex(mandate.Held, "RENEWAL_TIMEOUT"):
                books.wait_renewal()

    def test_expired_or_unbounded_kernel_lease(self):
        from ingress import live_members
        # nft -j: whole seconds. 0 = under one second left, 31 > lease, 25000 = milliseconds (wrong unit).
        for ttl in (0, 31, 25000):
            with self.assertRaisesRegex(mandate.Held, "LEASE_EXPIRED"):
                live_members([{"elem":{"val":"member","expires":ttl}}], ["member"], 30, .1)
        with self.assertRaisesRegex(mandate.Held, "LEASE_EXPIRED"):
            live_members([{"elem":{"val":"member","expires":1}}], ["member"], 30, 1.5)
        for ttl in (1, 25, 30):
            live_members([{"elem":{"val":"member","expires":ttl}}], ["member"], 30, .1)

    def test_queue_subset_and_scope(self):
        tenant = {"private-subject": "tenant"}
        pending = ("private-subject","ref","PENDING","ACTIVE",1,3,None,None,None,None)
        rows = queue.inventory([pending],tenant)
        self.assertEqual(set(rows[0]), {"tenant",*queue.FIELDS})
        self.assertNotIn("private-subject", str(rows))
        queue.permit(rows, "inventory", rows)
        for rejected in ([], [{**rows[0], "claimGeneration":4}]):
            with self.assertRaises(mandate.Held):
                queue.permit(rows, "inventory", rejected)
        with self.assertRaises(mandate.Held):
            queue.permit(rows, "empty", rows)
        with self.assertRaises(mandate.Held):
            queue.inventory([pending],{})

    def test_readonly_container_projection(self):
        cfg = dict(container="pg", socket="/run/postgresql", role="reader", database="semantic",
                   subjectTenants={"private-subject": "tenant"})
        reader = queue.Queue(cfg, "/run/docker.sock")
        row = dict.fromkeys(queue.COLUMNS)
        row.update(owner_scope="private-subject", request_id="ref", state="PENDING", attempt_count=1)
        with patch.object(queue.subprocess, "run") as run:
            run.return_value.stdout = json.dumps(row).encode() + b"\n"
            observed, = reader.snapshot()
            self.assertEqual(set(observed), {"tenant", *queue.FIELDS})
            self.assertEqual(observed["tenant"], "tenant")
            args, = run.call_args.args
            self.assertEqual(args, ["/usr/bin/docker", "exec", "-i", "-e",
                "PGOPTIONS=-cdefault_transaction_read_only=on", "pg", "psql", "-X", "-w", "-q",
                "-P", "pager=off", "-v", "ON_ERROR_STOP=1", "-h", "/run/postgresql", "-U",
                "reader", "-d", "semantic", "-A", "-t"])
            sql = run.call_args.kwargs["input"].decode()
            self.assertIn(queue.QUERY, sql)
            self.assertIn("READ ONLY", sql)
            self.assertNotIn("private-subject", str(queue.review_rows([observed])))
            run.return_value.stdout = json.dumps(dict(row, payload="unexpected")).encode()
            with self.assertRaisesRegex(mandate.Held, "PROJECTION"):
                reader.snapshot()

    def test_worker_query_timeout_is_retryable(self):
        reader = queue.Queue(dict(container="pg", socket="/pg", role="reader", database="semantic"), "", peer=True)
        for code, expected in ((b"57014", TimeoutError), (b"42501", subprocess.CalledProcessError)):
            failure = subprocess.CalledProcessError(3, ["psql"], stderr=b"ERROR: "+code+b": fixture")
            with patch.object(queue.subprocess, "run", side_effect=failure), self.assertRaises(expected):
                reader.query("SELECT 1")
            self.assertIsNone(failure.stderr)

    def test_worker_proof_is_private_and_only_reads(self):
        cfg = dict(container="pg", socket="/pg", role="reader", database="semantic",
                   subjectTenants={})
        reader = queue.Queue(cfg, "/run/docker.sock")
        with patch.object(queue.subprocess, "run") as run:
            run.return_value.stdout = json.dumps(["SUCCEEDED", "request-1", 1, 1, True, "a"*64, True]).encode()
            pin = dict(tenant="private-tenant", mirror="b"*64,
                       search=dict(kind="CLASS", intent="private-intent", iri="private-uri"))
            self.assertEqual(len(reader.worker(pin, dict(generation=0, digest="c"*64, oid="42"))), 64)
            self.assertNotIn("private-", str(run.call_args.args))
            sql = run.call_args.kwargs["input"]
            self.assertIn(b"READ ONLY", sql)
            self.assertNotIn(b"private-", sql)
            self.assertIn(b"DISCOVERY_COMPLETED", sql)

    def test_release_rejects_image_pid_and_handler_before_signal(self):
        old = frame()
        old["State"] = {"Pid": 1234, "Running":True, "Paused":False, "Restarting":False}
        engine = semantic.Engine("unused")
        engine.inspect = Mock(return_value=old)
        profile = dict(containerName="app", image=old["Image"], configurationSha256=semantic.semantic_configuration(old))
        generation = dict(pid=1234, startTicks=111, namespaceInode=33, cid=old["Id"], image=old["Image"], startedAt="now")
        old["State"]["StartedAt"] = "now"
        observer = Mock()
        observer.observe.return_value = dict(processKind="UNPROVEN", generation={})
        with patch.object(os, "pidfd_open", create=True, return_value=123), patch.object(os, "close"), \
             patch.object(signal, "pidfd_send_signal", create=True) as send, patch.object(Path, "read_text") as proc, \
             patch.object(semantic, "GatedProcessObservation", return_value=observer):
            for image, pid in (("other",1), (old["Image"],2), (old["Image"],1)):
                proc.return_value = "NSpid:\t1234\t"+str(pid)
                with self.assertRaises(mandate.Held):
                    semantic.signal_once(engine, Mock(), old["Id"], {**profile,"image":image}, generation)
            send.assert_not_called()

    def test_write_ahead_signal_replay(self):
        with tempfile.TemporaryDirectory() as d, patch.object(store, "sync_dir"), \
             patch.object(store, "trusted", side_effect=lambda p, **_: Path(p)), \
             patch.object(os, "pidfd_open", create=True, return_value=123), patch.object(os, "close"), \
             patch.object(signal, "SIGUSR1", create=True, new=10), patch.object(signal, "pidfd_send_signal", create=True) as send:
            log = store.Journal(Path(d))
            gen = {"pid":1100}
            engine = Mock()
            engine.process.return_value = gen
            for _ in range(2):
                self.assertEqual(semantic.signal_once(engine, log, "cid", {}, gen), {"sent":1})
            send.assert_called_once()
            (log.path / "signal.receipt").unlink()
            with self.assertRaisesRegex(mandate.Held, "RECONCILIATION"):
                semantic.signal_once(engine, log, "cid", {}, gen)
            send.assert_called_once()

    def test_r3_window_expiring_during_dns_recheck_blocks_signal(self):
        now = R3_WINDOW["opensAt"]

        def guard():
            mandate.need(now < R3_WINDOW["closesAt"], "R3_WINDOW_CLOSED")

        def recheck_dns():
            nonlocal now
            now = R3_WINDOW["closesAt"]

        with tempfile.TemporaryDirectory() as d, patch.object(store, "sync_dir"), \
                patch.object(semantic, "os"), patch.object(semantic, "signal") as sender:
            journal = store.Journal(Path(d), guard=guard)
            generation = {"pid": 1100}
            engine = Mock()
            engine.process.return_value = generation
            with self.assertRaisesRegex(mandate.Held, "R3_WINDOW_CLOSED"):
                semantic.signal_once(engine, journal, "cid", {}, generation, before_send=recheck_dns)
            sender.pidfd_send_signal.assert_not_called()
            self.assertFalse((journal.path / "signal.receipt").exists())

    def test_return_replay_restores_retained_cid(self):
        with tempfile.TemporaryDirectory() as d, patch.object(store, "sync_dir"), \
             patch.object(store, "trusted", side_effect=lambda p, **_: Path(p)):
            log = store.Journal(Path(d))
            engine = semantic.Engine("unused")
            stopped = dict(Id="old",State={"Running":False},NetworkSettings={"Networks":{}})
            engine.call = Mock()
            engine.inspect = lambda name, absent=False: stopped if name == "old" or (
                name == "semantic" and engine.call.called) else None
            plan = {"old":"old", "source":"new", "endpoints":{"network":{"Aliases":["alias"]}}}
            for _ in range(2):
                outcome = log.effect("reconnect", plan, lambda: engine.reconnect(
                    "old", "semantic", plan["endpoints"], {"network":"id"}))
                self.assertEqual(outcome, "old")
            self.assertEqual(len(engine.call.call_args_list), 2)
            self.assertEqual(engine.call.call_args.args[2], {"Container":"old","EndpointConfig":{"Aliases":["alias"]}})

    def test_head_requires_complete_chain_and_installed_profile(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        chain = root / "authorization"
        chain.mkdir()
        c = object.__new__(pipeline.Cutover)
        c.cfg = {"installRoot": str(root), "runbooks": {f"start-{n}": {} for n in range(27, 32)}}
        for n in range(1, 32):
            for suffix in ("json", "signature.json"):
                (chain / f"{n}.{suffix}").touch()
            if n >= 27:
                self.assertEqual(c.current_version(), n)
        with patch.dict(c.cfg["runbooks"], {"start-30": {}}, clear=True), \
                self.assertRaisesRegex(mandate.Held, "HEAD_RECONCILIATION_REQUIRED"):
            c.current_version()
        (chain / "28.signature.json").unlink()
        with self.assertRaisesRegex(mandate.Held, "HEAD_RECONCILIATION_REQUIRED"):
            c.current_version()

    def test_unauthorized_queue_never_signals(self):
        c = object.__new__(pipeline.Cutover)
        c.forward, c.req, c.root = False, {"direction":"return","run":"123","queue":"inventory"}, Path(".")
        c.owner, c.current_version = Mock(return_value="123"), Mock(return_value=27)
        c.authority = Mock(return_value="chain")
        c.engine, c.books, c.log = Mock(), Mock(), Mock()
        c.log.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        c.window_guard = None
        c.next_release = False
        c.engine.process.return_value = {}
        c.observe, c.closed, c.apply_book = Mock(return_value={}), Mock(), Mock()
        c.supervisor = Mock(return_value={"semanticIngress":{"profile":{}}})
        c.queue = Mock()
        c.queue.snapshot.side_effect = [[], [{"state":"PENDING"}]]
        c.books.call.return_value = {"observation":{"authorization":{"sequence":27}, "configurationSha256":"p"}, "planSha256":"p"}
        plan = dict(head=27,sequence=27,target={},queue=[])
        stage = dict(cid="old",profile={},generation={},epoch={},issue=None)
        with patch.object(pipeline, "verified", return_value=nullcontext(None)), \
             patch.object(pipeline, "signal_once") as send, self.assertRaisesRegex(mandate.Held, "QUEUE_APPROVAL_DRIFT"):
            try:
                c.finish(plan,stage)
            finally:
                send.assert_not_called()

    def test_workflow_intent_matches_protocol(self):
        import yaml
        wf = yaml.safe_load((ROOT / mandate.WORKFLOW).read_text(encoding="utf-8"))
        jobs = wf["jobs"]
        self.assertNotIn("worker_proof", wf[True]["workflow_dispatch"]["inputs"])
        self.assertNotIn("proof", jobs)
        self.assertNotIn("review_proof", jobs)
        self.assertEqual(jobs["migrate"]["needs"], ["apply", "review_migrate"])
        full_cutover = "(inputs.direction == 'forward' || inputs.direction == 'return')"
        self.assertEqual(" ".join(jobs["migrate"]["if"].split()),
            "${{ !cancelled() && needs.apply.result == 'success' && needs.apply.outputs.migration == 'true' && "
            "((needs.review_migrate.result == 'success' && inputs.window_run == '') || "
            "(inputs.window_run != '' && needs.review_migrate.result == 'skipped')) && " + full_cutover + " }}")
        for phase in ("apply", "migrate"):
            self.assertIn("inputs.window_run == ''", jobs["review_" + phase]["if"])
        self.assertNotIn("window_run", jobs["review_sign"]["if"] + jobs["sign"]["if"])
        self.assertEqual(jobs["sign"]["needs"], ["apply", "migrate", "review_sign"])
        self.assertIn(full_cutover, jobs["sign"]["if"])
        for phase in mandate.PHASES:
            job = jobs[phase]
            if phase == "plan":
                self.assertNotIn("environment", job)
            else:
                self.assertNotIn("environment", job)
                self.assertEqual(jobs["review_" + phase]["environment"], "ouf-vps-privileged")
                self.assertIn("review_" + phase, job["needs"])
            script = next(step["run"] for step in job["steps"] if step.get("id") == "call")
            self.assertIn('["module_call"](req, semantic=True)', script)
            self.assertNotIn("checkout", script)
            self.assertNotIn("docker", script)
        env = dict(GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="c"*40,
                   DIRECTION="forward", QUEUE="empty", RELEASE="a2", CONFIRM_NO_RETURN="false")
        with tempfile.TemporaryDirectory() as d:
            env.update(GITHUB_STEP_SUMMARY=d+"/summary", GITHUB_OUTPUT=d+"/output")
            code = jobs["intent"]["steps"][0]["run"].split("<<'PY'\n")[1].rsplit("\nPY",1)[0]
            with patch.dict(os.environ,env):
                exec(compile(code,"intent","exec"),{})
            req = dict(run="123",attempt="1",commit="c"*40,direction="forward",queue="empty",phase="plan")
            req["digest"] = mandate.intent(req)
            summary = Path(d, "summary").read_text()
            self.assertNotIn("Approvare", summary)
            self.assertIn(req["digest"], summary)
            with patch.dict(os.environ, {**env, "RELEASE": "next", "CONFIRM_NO_RETURN": "true"}):
                exec(compile(code, "intent", "exec"), {})
            req["release"] = "next"
            self.assertIn(mandate.intent(req), Path(d, "summary").read_text())
            self.assertEqual(jobs["apply"]["needs"], ["plan", "review_apply"])
            comp = {**env, "RELEASE": "next", "DIRECTION": "compensate",
                    "FAILURE_CLAIM_SHA256": "a" * 64}
            for run in ("78000001234", "78000001235", "78000001236"):
                with patch.dict(os.environ, {**comp, "FAILURE_RUN": run}):
                    exec(compile(code, "intent", "exec"), {})
                req.update(direction="compensate", failureRun=run, claimSha256="a" * 64)
                self.assertIn(mandate.intent(req), Path(d, "summary").read_text())
            with patch.dict(os.environ, {**comp, "FAILURE_RUN": "78000001236",
                                         "GITHUB_RUN_ID": "78000001236"}):
                with self.assertRaises(SystemExit):
                    exec(compile(code, "intent", "exec"), {})
            retry = {**comp, "DIRECTION": mandate.PROBE_RETRY, "FAILURE_RUN": "78000001237"}
            with patch.dict(os.environ, retry):
                exec(compile(code, "intent", "exec"), {})
            req.update(direction=mandate.PROBE_RETRY, failureRun="78000001237")
            mandate.validate(dict(req, digest=mandate.intent(req)), {"commit": req["commit"]})
            self.assertIn(mandate.intent(req), Path(d, "summary").read_text())
            for drift in ({"FAILURE_RUN": "001"}, {"GITHUB_RUN_ID": "78000001237"}):
                with patch.dict(os.environ, {**retry, **drift}), self.assertRaises(SystemExit):
                    exec(compile(code, "intent", "exec"), {})


def sql_frame(root, row):
    """Simulate V33's immutable events from the one-shot journal in the replay."""
    active = row["state"] == "ACTIVE"
    initial = None if active else store.read(sorted(root.glob("*/discovery-begin.claim"))[-1])["initial"]
    return dict({"beginDecision": initial and initial["decision"], "deadlineUs": None if active else 123,
                 "urgentEvent": None}, **row)


def sql_rows(root, *rows):
    sequence = iter(rows)
    def read_row(db, oid, deadline):
        row = next(sequence)
        if isinstance(row, Exception):
            raise row
        return sql_frame(root, row)
    return patch.object(pipeline.discovery, "status", side_effect=read_row)


class RoundTrip(unittest.TestCase):
    """Run the actual phase machine and disk journal against in-memory host boundaries."""

    def test_27_to_28_to_29(self):
        self.round_trip(signed=True)

    def test_new_dispatch_requires_receipt_proving_no_stop_effect(self):
        for requested in (0, 1):
            def exercise(fixture):
                first, _, call = fixture.make_cutover("101", "forward", fixture.new, False)
                output = str(fixture.root / "not-created-by-stop")

                def stop_plan(*args):
                    proposal = call(*args)
                    if args[0] == "stop" and len(args) == 2:
                        proposal["outputDirectory"] = output
                    return proposal

                first.books.call.side_effect = stop_plan
                planned = first.execute("review-plan")
                self.assertEqual(planned["reviewBatch"], {"enabled": False, "configured": False})
                self.assertEqual(planned["warnings"], ["SEMANTIC_REVIEW_BATCH_NOT_CONFIGURED"])
                first.req.update(phase="apply", digest=planned["digest"])

                def failed_stop(books, version, proposal, record):
                    held = {"status": "HELD", "action": "stop", "reason": "R3_PLAN_DIGEST_CHANGED",
                            "doNotRerunApply": False, "dockerStopRequests": requested,
                            "dockerStartRequests": 0, "dockerUpdateRequests": 0, "dockerRestartRequests": 0}
                    store.save(first.path / "book-fixture", {"mode": "apply", "operation": "stop",
                               "version": version, "approved": proposal["planSha256"], "returncode": 1,
                               "result": held})
                    raise mandate.Held("RENEWAL_TIMEOUT")

                with patch.object(pipeline, "stop", side_effect=failed_stop), \
                        self.assertRaisesRegex(mandate.Held, "RENEWAL_TIMEOUT"):
                    first.execute("review-apply")
                self.assertEqual((first.path / "stop-no-effect").is_file(), requested == 0)
                self.assertTrue((first.path / "stop.claim").is_file())
                inactive = pipeline.inactive_forward(first)
                self.assertEqual(bool(inactive), requested == 0)
                if requested == 0:
                    fixture.cfg["semantic"] = {"reviewBatch": {"enabled": True}}
                    replacement, _, _ = fixture.make_cutover("102", "forward", fixture.new, False)
                    fresh = replacement.execute("review-plan")
                    self.assertEqual(replacement.record("plan")["prior"], "101")
                    self.assertEqual(fresh["reviewBatch"], {"enabled": True, "configured": True})
                    replacement.req.update(phase="apply", digest=fresh["digest"])
                    replacement.execute("review-apply")
                    self.assertIn(semantic.REVIEW_BATCH + "=true", fixture.engine.create.call_args.args[1]["Env"])
                    self.assertEqual(replacement.owner("forward"), "102")
                    self.assertTrue((first.path / "stop.claim").exists())
                else:
                    replacement, _, _ = fixture.make_cutover("102", "forward", fixture.new, False)
                    with self.assertRaises(mandate.Held):
                        replacement.execute("review-plan")
                    self.assertEqual(first.owner("forward"), "101")
            with self.subTest(docker_requests=requested):
                self.round_trip(signed=False, exercise=exercise)

    def test_t2_dispatch_recovery_checks_admitted_image_and_stop_effects(self):
        from test_module_release import artifact
        from test_privileged_executor_successor_image import SemanticArtifact
        from successor_image import admit

        def exercise(fixture, outcome, image):
            fixture.scenario("103", "forward", 28, fixture.new)
            _, successor = fixture.configure_next()
            previous = ["V12__baseline.sql", "V13__fixture.sql"]
            image.spec["predecessorMigrations"] = previous
            image.blob = artifact(image.spec, image.root, image_env=["ADDED=yes"],
                                  migrations=[*previous, "V14__discovery.sql"])
            image.obj["digest"] = "sha256:" + image.spec["ci"]["zipSha256"]
            fixture.cfg["nextSuccessorImage"] = image.spec
            fixture.engine.call.return_value["Id"] = image.spec["ci"]["imageId"]
            fixture.cfg["semantic"] = {"reviewBatch": {"enabled": True}}
            first, _, call = fixture.make_cutover("202", "forward", successor, True)

            def stop_plan(*args):
                proposal = call(*args)
                if args[0] == "stop" and len(args) == 2:
                    proposal["outputDirectory"] = str(first.path / "native-stop")
                return proposal

            def failed_stop(books, version, proposal, record):
                row = {"status": "HELD", "action": "stop", "reason": "R3_PLAN_DIGEST_CHANGED",
                       "doNotRerunApply": False, "dockerStopRequests": int(outcome == "effect"),
                       "dockerStartRequests": 0, "dockerUpdateRequests": 0, "dockerRestartRequests": 0}
                store.save(first.path / "book-fixture", {"mode": "apply", "operation": "stop", "version": version,
                           "approved": proposal["planSha256"], "returncode": 1, "result": row})
                raise mandate.Held("RENEWAL_TIMEOUT")

            first.books.call.side_effect = stop_plan
            fixture.engine.create.reset_mock()
            with patch.object(pipeline, "admit", side_effect=lambda cfg, log, _: admit(cfg, log, image.get)):
                planned = first.execute("review-plan")
                first.req.update(phase="apply", digest=planned["digest"])
                admitted = first.record("plan")["successorImage"]
                self.assertEqual(first.record("load-image.claim"), admitted)
                admission_receipt = {"result": None, "planSha256": mandate.digest(admitted)}
                self.assertEqual(first.record("load-image.receipt"), admission_receipt)
                self.assertEqual(image.engine.call_count, 3)

                if outcome == "unattempted":
                    with patch.object(pipeline, "submit_initial_stop", side_effect=RuntimeError("interrupted")), \
                            self.assertRaisesRegex(RuntimeError, "^interrupted$"):
                        first.execute("review-apply")
                    self.assertTrue(first.stop_unattempted("202"))
                    store.save(first.path / "load-image.receipt", {**admission_receipt, "planSha256": "0"*64},
                               replace=True)
                    self.assertFalse(first.stop_unattempted("202"))
                    store.save(first.path / "load-image.receipt", admission_receipt, replace=True)
                else:
                    with patch.object(pipeline, "stop", side_effect=failed_stop), \
                            self.assertRaisesRegex(mandate.Held, "^RENEWAL_TIMEOUT$"):
                        first.execute("review-apply")
                    self.assertEqual((first.path / "stop-no-effect").is_file(), outcome != "effect")
                    if outcome == "incomplete":
                        (first.path / "load-image.receipt").unlink()
                        self.assertFalse(first.stop_unattempted("202"))
                fixture.engine.create.assert_not_called()
                replacement, _, _ = fixture.make_cutover("203", "forward", successor, True)
                if outcome in ("effect", "incomplete"):
                    with self.assertRaises(mandate.Held) as denial:
                        replacement.execute("review-plan")
                    if outcome == "incomplete":
                        self.assertEqual(str(denial.exception), "STOP_NO_EFFECT_UNPROVEN")
                    self.assertEqual(first.owner("forward"), "202")
                    fixture.engine.create.assert_not_called()
                    return

                reviewed = replacement.execute("review-plan")
                self.assertEqual(replacement.record("plan")["prior"], "202")
                self.assertEqual(replacement.record("load-image.claim"), admitted)
                replacement.req.update(phase="apply", digest=reviewed["digest"])
                replacement.execute("review-apply")
                self.assertEqual(replacement.owner("forward"), "203")
                self.assertEqual(first.record("load-image.receipt"), admission_receipt)
                self.assertIn(semantic.REVIEW_BATCH + "=true", fixture.engine.create.call_args.args[1]["Env"])

        for outcome in ("no effect", "effect", "unattempted", "incomplete"):
            with self.subTest(outcome=outcome):
                image = SemanticArtifact()
                try:
                    image.setUp()
                    self.round_trip(signed=True, migrations=["V13__fixture.sql"],
                                    exercise=lambda fixture: exercise(fixture, outcome, image))
                finally:
                    image.doCleanups()

    def test_return_on_27_without_signature(self):
        self.round_trip(signed=False)

    def test_image_and_flyway_review_on_resumed_generation(self):
        self.round_trip(signed=True, migrations=["V13__adoption.sql"])

    def test_image_without_new_migrations(self):
        self.round_trip(signed=True, migrations=[])

    def test_reuse_never_started_successor_then_issue_migrate_sign(self):
        self.round_trip(signed=True, migrations=["V13__adoption.sql"], interrupted=True)

    def test_return_never_started_then_new_forward(self):
        self.round_trip(signed=False, migrations=["V13__adoption.sql"], interrupted=True, restart=True)

    def test_new_forward_retires_only_archived_stopped_failure(self):
        self.round_trip(signed=False, migrations=[], restart=True)

    def test_next_release_after_legacy_completion(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="legacy")

    def test_successive_next_from_29_and_signed_return_to_its_predecessor(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="successive")

    def test_semantic_return_on_38_restores_the_predecessor_from_36(self):
        self.round_trip(signed=True, migrations=["V25__discovery_candidate_pages.sql",
                                                 "V26__semantic_review_batch.sql"],
                        source_sequence=36)

    def discovery_frame(self, root):
        config = dict(Image="sha256:" + "3"*64, WorkingDir="/app", User="222:333",
                      Env=["OUF_SEM_DB_USER=private", "SPRING_PROFILES_ACTIVE=prod", "SITE_FRAME=siteA",
                           "JDK_JAVA_OPTIONS=@/run/launch.args", "ANY=a=b\nsecond", "EMPTY="])
        files = {"app/application-prod.properties": b"ouf.semantic.discovery-worker.frame-id=diverso",
                 "run/launch.args": b"-Douf.semantic.discovery-worker.frame-id=${SITE_FRAME:fallback}",
                 "misc/nested/any": b"arbitrary"}
        for name, data in files.items():
            (root / name).parent.mkdir(parents=True)
            (root / name).write_bytes(data)
        mounts = [dict(Type="bind", Source=str(root / name), Destination="/" + name,
                       Propagation="rprivate", RW=False, Mode="ro")
                  for name in ("app/application-prod.properties", "run/launch.args", "misc")]
        row_rules.check_row_channel("JDK_JAVA_OPTIONS", "@/run/launch.args", mounts, mandate.need)
        return config, mounts, files

    def test_discovery_calculator_compares_complete_docker_frame_before_start(self):
        d, cid = pipeline.discovery, "c"*64
        with tempfile.TemporaryDirectory() as folder, patch.object(d, "Docker") as docker, \
                patch.object(subprocess, "run") as run:
            root = Path(folder).resolve()
            jar = root / "calc.jar"
            jar.write_bytes(b"harness")
            config, mounts, _ = self.discovery_frame(root)
            config["Entrypoint"] = d.ENTRY
            config["Env"].append("OUF_APPLICATION_GATE=0")
            (root / "run/launch.args").write_bytes(
                b"-Douf.semantic.discovery-worker.frame-id=${OUF_APPLICATION_GATE:fallback}")
            mounts[-1].update(RW=True, Mode="rw")
            engine = docker.return_value
            engine.api.return_value = dict(Id=cid)
            original = copy.deepcopy((config, mounts))

            def inspect(identity):
                self.assertEqual(identity, cid)
                request = copy.deepcopy(engine.api.call_args.args[2])
                host = request.pop("HostConfig")
                self.assertEqual({k: v for k, v in request.items() if k != "Cmd"},
                                 dict({k: v for k, v in config.items() if k != "Cmd"},
                                      Env=[*config["Env"][:-1], "OUF_APPLICATION_GATE=1"],
                                      Entrypoint=[*d.RELEASED_ENTRY, "java"]))
                self.assertEqual(host, dict(NetworkMode="none", ReadonlyRootfs=True, CapDrop=["ALL"],
                    SecurityOpt=["no-new-privileges"], LogConfig={"Type": "none"}, Mounts=[
                        dict(Type="bind", Source=m["Source"], Target=m["Destination"], ReadOnly=True,
                             BindOptions={"Propagation": "rprivate"}) for m in sorted(mounts, key=lambda x: x["Destination"])]
                        + [dict(Type="bind", Source=str(jar), Target="/" + d.HARNESS, ReadOnly=True)]))
                doc = dict(Id=cid, Image=config["Image"], Config=request, State=dict(Status="created"),
                           HostConfig=dict(host, Privileged=False),
                           Mounts=[dict(Type="bind", Source=m["Source"], Destination=m["Target"], Mode="",
                                        RW=not m["ReadOnly"], Propagation="rprivate") for m in host["Mounts"]])
                mutate(doc)
                return doc

            args = ("/engine", config["Image"], jar, config, mounts)
            engine.inspect.side_effect = inspect
            success = b"D144-CLOSED\nD144=" + b"a"*64 + b"\n"
            run.return_value = SimpleNamespace(returncode=0, stdout=success)
            mutate = lambda doc: None
            self.assertEqual(d.calculate(*args), "a"*64)
            self.assertEqual(run.call_args.args[0], ["/usr/bin/docker", "--host", "unix:///engine", "start", "-a", cid])
            self.assertEqual(original, (config, mounts))
            run.return_value.stdout = b"D144-DEFAULT=" + hashlib.sha256(b"OPTIONAL").hexdigest().encode() + b"\n" + success
            self.assertEqual(d.calculate(*args), "a"*64)
            # Only Boot sees the embedded YAML. Require its confirmation even
            # for a reference inside a nested default in the runtime ENV.
            config["Env"].insert(-1, "FALLBACK=${SITE_FRAME:${spring.application.name}}")
            with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                d.calculate(*args)
            tag = b"D144-CONFIG=" + hashlib.sha256(b"spring.application.name").hexdigest().encode() + b"\n"
            run.return_value.stdout = tag + success
            self.assertEqual(d.calculate(*args), "a"*64)
            config["Env"].pop(-2)
            # A -D exclusive to the application command is invisible to the calculator JVM.
            config["Cmd"] = ["-Dspring.application.name=runtime"]
            with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                d.calculate(*args)
            del config["Cmd"]
            for output in (success * 2, success.removeprefix(b"D144-CLOSED\n"), b"D144-DENIED\n" + success,
                           b"D144-DEFAULT=" + hashlib.sha256(b"SITE_FRAME").hexdigest().encode() + b"\n" + success,
                           b"D144-REF=" + hashlib.sha256(b"HOSTNAME").hexdigest().encode() + b"\n" + success):
                run.return_value.stdout = output
                with self.assertRaises(mandate.Held):
                    d.calculate(*args)
            run.return_value.stdout = b"D144-CLOSED\n"
            d.calculate(*args, inputs_only=True)
            self.assertIn("DiscoveryDigest$Inputs", " ".join(engine.api.call_args_list[-2].args[2]["Cmd"]))
            run.reset_mock()
            for mutate in (lambda doc: doc["Config"]["Env"].pop(2),
                           lambda doc: doc["Config"]["Env"].__setitem__(-1, "OUF_APPLICATION_GATE=0"),
                           lambda doc: doc["Config"]["Env"].append("UNREVIEWED=value"),
                           lambda doc: doc["Config"].update(User="0"),
                           lambda doc: doc["Config"].update(WorkingDir="/work"),
                           lambda doc: doc["HostConfig"].update(NetworkMode="default"),
                           lambda doc: doc["Mounts"].pop(0),
                           lambda doc: doc["Mounts"][0].update(RW=True),
                           lambda doc: doc["Mounts"][1].update(Source=str(jar)),
                           lambda doc: doc["Mounts"].append(dict(doc["Mounts"][0]))):
                with self.assertRaisesRegex(mandate.Held, "CALCULATION_HELD"):
                    d.calculate(*args)
                engine.api.assert_called_with("DELETE", "/containers/" + cid + "?force=1&v=1")
            run.assert_not_called()

    def test_discovery_closed_placeholders_at_plan_and_gate_even_with_matching_hashes(self):
        d = pipeline.discovery
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            config, mounts, _ = self.discovery_frame(root)
            image, pin = config["Image"], "7"*64
            config["Env"].extend(["OUF_APPLICATION_GATE=0", "JAVA_TOOL_OPTIONS=-Dfoo=literal",
                                  "SPRING_CONFIG_IMPORT=configtree:/misc/nested/"])
            args = root / "run/launch.args"
            leaf = root / "misc/nested/any"
            option = "-Douf.semantic.discovery-worker.frame-id="
            valid = "${SITE_FRAME:${OUF_APPLICATION_GATE:${MISSING:default}}}"
            args.write_text(option + valid)
            leaf.write_text(valid)
            sha = d.materials(config, mounts, image, pin)
            changed = dict(config, Env=[entry.replace("GATE=0", "GATE=1") for entry in config["Env"]])
            self.assertNotEqual(d.materials(changed, mounts, image, pin), sha)

            def reject(frame):
                with patch.object(d, "check_placeholders"):
                    bad = d.materials(frame, mounts, image, pin)
                profile = dict(DRAIN, harnessSha256=pin, targetMaterialsSha256=bad)
                plan = dict(rowModel=dict(targetImage=image, discoveryDrain=profile),
                            discoveryCalculations=dict(target=dict(materialsSha256=bad)))
                doc = dict(Id="cid", Config=frame, Mounts=mounts, Image=image)
                with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                    d.material_frame(frame, mounts, image, pin)
                with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                    d.verify_materials(plan, "target", doc, "cid")

            for value in ("${loader.path:siteA}", "${SITE_FRAME:${java.home}}",
                          "${SITE_FRAME:${foo:default}}", "${${SITE_FRAME}}", "${sun.java.command}",
                          '"$"{user.dir:siteA}', '"#"{expression}', '${LATER:ok} -D"LAT"ER=defined'):
                with self.subTest(value=value):
                    args.write_text(option + value)
                    reject(config)
            args.write_text(option + valid)
            reject(dict(config, Cmd=["java", option + "${loader.main}"]))
            reject(dict(config, Cmd=["java", option + "${runtime:siteA}", "-Druntime"]))
            reject(dict(config, Entrypoint=["java", "-Dkey=#{expression}"]))
            for key in ("SITE_FRAME", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS"):
                for bad in ("${absent.property:siteA}", "#{systemProperties['loader.path'] ?: 'siteA'}"):
                    env = [key + "=" + option + bad if e.startswith(key + "=") else e for e in config["Env"]]
                    reject(dict(config, Env=env))
            leaf.write_text("#{systemProperties['loader.path']}")
            reject(config)
            leaf.write_text("${SITE_FRAME:${loader.path}}")
            reject(config)
            leaf.write_text(valid)
            for bad in ("# #{comment}\n-Dkey=ok", '-Dkey="#{expression}"'):
                args.write_text(bad)
                with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                    d.material_frame(config, mounts, image, pin)

    def test_discovery_admits_original_model_defaults_and_configtree_through_a2(self):
        d = pipeline.discovery
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        config, mounts, _ = self.discovery_frame(root)
        config["Env"].append("SPRING_CONFIG_IMPORT=configtree:/misc/nested/")
        tree = root / "misc/nested"
        (tree / "OUF_SEM_DB_PASSWORD").write_text("fixture")
        (root / "run/launch.args").write_text("-DD144_OPTION=fixture -Dd144.option=fixture")
        env, _ = row_rules.row_environment(config["Env"], mandate.need, origin=dict(Config=config, Mounts=mounts))
        _, names, properties = d.check_inputs(config, d.released_environment(env), mounts)
        fixture = runpy.run_path(str(ROOT / "tests/fixtures/semantic-d080-v33/digest.py"))
        self.assertNotIn("spring.application.name", names)
        active = names | {"spring.application.name"} | fixture["PROFILE_KEYS"]
        for value, expected in fixture["CASES"]:
            with self.subTest(value=value), nullcontext() if expected else self.assertRaises(mandate.Held):
                d.check_placeholders(value, active, properties)
        for suffix in ("CSV_KEY_FILE", "CATALOG_HASH", "TENANT", "ONBOARDING_CLIENT", "RELEASE_FILE",
                       "CATALOG_FILE", "ATTEST_URI", "INVALIDATE_URI", "TOKEN_ENDPOINT", "CLIENT_ID",
                       "CLIENT_SECRET_FILE"):
            key = "OUF_SEM_ROW_MODEL_" + suffix
            self.assertNotIn(key, names)
            d.check_placeholders("${" + key + ":}", names, properties)
        self.assertIn("OUF_SEM_DB_PASSWORD", names)
        self.assertFalse(any(e.startswith("OUF_SEM_DB_PASSWORD=") for e in env))
        with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
            d.check_placeholders("${spring.application.name}", names, properties)
        d.check_placeholders("${D144_OPTION:}", names | {"D144_OPTION"}, properties)

    def test_discovery_dotted_definitions_require_config_and_no_system_override(self):
        d = pipeline.discovery
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        config, mounts, _ = self.discovery_frame(root)
        env = config["Env"] + ["SPRING_CONFIG_IMPORT=configtree:/misc/nested/",
                               "site.name=env", "REFERENCE=${site.name}"]
        with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
            d.check_inputs(config, env, mounts)
        (root / "misc/nested/site.name").write_text("from-tree")
        d.check_inputs(config, env, mounts)
        option = "-Dsite.name=override"
        for field in ("Cmd", "Entrypoint", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"):
            frame = dict(config)
            trial = [e for e in env if not e.startswith(field + "=")]
            if field in ("Cmd", "Entrypoint"):
                frame[field] = [option]
            else:
                trial.append(field + "=" + option)
            with self.subTest(field=field), self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                d.check_inputs(frame, trial, mounts)
        (root / "run/launch.args").write_text('-Dsite."name"=argfile')
        with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
            d.check_inputs(config, env, mounts)

    def test_d080_controls_preserve_origin_env_order_and_reject_drift(self):
        control = runpy.run_path(str(ROOT / "tests/fixtures/semantic-d080-v33/digest.py"))["control_frame"]
        pin = "f"*64
        switches = [*row_rules.ROW_KEYS, row_rules.MIRROR_KEYS[0]]
        env = ["SITE_FRAME=ci-88-on", "OUF_ONTOPIA_MANIFEST_SHA256=" + pin,
               "OUF_APPLICATION_GATE=0", "OUF_ONTOPIA_SNAPSHOT_DIRECTORY=/switch/mirror",
               *(key + "=false" for key in reversed(switches)), "EXTRA=a=b"]
        host = dict(Binds=["/tmp/fixture:/fixture:ro"], NetworkMode="container:db")
        origin = dict(Id="origin", Image="image", State=dict(Status="created"),
                      Config=dict(Env=env), HostConfig=host)
        engine = Mock()
        engine.inspect.return_value = origin
        self.assertIs(control(engine, "control", "image", ["old"]), origin)
        engine.api.assert_not_called()
        for bad in (env + ["OUF_SEM_DB_PASSWORD=value"], env + [env[0]], env[:-2],
                    [e.replace("=false", "=true") for e in env]):
            engine.inspect.return_value = dict(origin, Config=dict(Env=bad))
            with self.assertRaises(mandate.Held):
                control(engine, "control", "image", ["old"])
        expected = [e.replace("=false", "=true") for e in env]
        engine.api.return_value = dict(Id="target")
        for actual in (expected, expected[::-1], expected[:-1], expected + [expected[0]],
                       [*expected[:-1], "EXTRA=changed"], env, [e.replace("GATE=0", "GATE=1") for e in expected]):
            target = dict(origin, Id="target", Config=dict(Env=actual))
            engine.inspect.side_effect = [origin, target]
            with self.subTest(actual=actual), nullcontext() if actual == expected else self.assertRaises(mandate.Held):
                self.assertIs(control(engine, "mirror", "image", ["origin", pin]), target)
            engine.api.assert_called_with("POST", "/containers/create?name=mirror",
                                          dict(Image="image", Env=expected, HostConfig=host))

    def test_discovery_gate_rechecks_profile_argfile_and_arbitrary_inputs(self):
        d = pipeline.discovery
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            config, mounts, files = self.discovery_frame(root)
            image, pin = config["Image"], "7"*64
            sha = d.materials(config, mounts, image, pin)
            profile = dict(DRAIN, harnessSha256=pin, targetMaterialsSha256=sha)
            plan = dict(rowModel=dict(targetImage=image, discoveryDrain=profile),
                        discoveryCalculations=dict(target=dict(materialsSha256=sha)))
            doc = dict(Id="cid", Image=image, Config=config, Mounts=mounts, State=dict(Pid=45))
            view = root / "proc" / "45" / "root"
            self.discovery_frame(view)
            with patch.object(d, "Path", side_effect=lambda path: root / "proc" if path == "/proc" else Path(path)):
                d.verify_materials(plan, "target", doc, "cid", pid=45)
                for name, data in files.items():
                    for location in (view, root):
                        (location / name).write_bytes(b"changed")
                        with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                            d.verify_materials(plan, "target", doc, "cid", pid=45)
                        (location / name).write_bytes(data)
                for change in (dict(Env=config["Env"][:-2] + ["ANY=changed", "EMPTY="]),
                               dict(User="0"), dict(WorkingDir="/work")):
                    with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                        d.verify_materials(plan, "target", dict(doc, Config=dict(config, **change)), "cid", pid=45)
            for change in (dict(Mode="rw"), dict(RW=True), dict(Destination="/other"),
                           dict(Source=str(view / "app/application-prod.properties"))):
                with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                    d.verify_materials(plan, "target", dict(doc, Mounts=[dict(mounts[0], **change), *mounts[1:]]), "cid")

    def test_discovery_rejects_wrong_calculation_and_material_drift_on_cid(self):
        d = pipeline.discovery
        image = "sha256:" + "3"*64
        ci = dict(imageId=image, pullRequest=88, sourceCommit="2f3c3a8187feb2ef8684a9899316082d991caef0")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            tree = root / "bindings"
            tree.mkdir()
            leaf = tree / "ouf.semantic.discovery-worker.frame-id"
            leaf.write_bytes(b"${spring.application.name}")
            config = dict(Image=image, WorkingDir="/app", User="10001:10001",
                          Env=["SPRING_CONFIG_IMPORT=configtree:/settings/"])
            mounts = [dict(Source=str(tree), Destination="/settings", Type="bind", RW=False)]
            pin = hashlib.sha256(b"harness").hexdigest()
            sha = d.materials(config, mounts, image, pin)
            source = dict(config, Image="sha256:" + "4"*64)
            prior = d.materials(source, mounts, source["Image"], pin)
            self.assertNotEqual(prior, sha)
            profile = dict(DRAIN, harnessSha256=pin, sourceMaterialsSha256=prior, targetMaterialsSha256=sha)
            model = dict(origin=45, roles=STEP_A, sourceImage=source["Image"], targetImage=image, discoveryDrain=profile)
            doc = dict(Id="cid", Image=image, Config=config, Mounts=mounts, State=dict(Pid=45))
            plan = dict(template=dict(doc, Config=source), request=config, rowModel=model, successorImage=dict(ci=ci))
            cfg = dict(socket="fixture", semanticT2Base=dict(releases={"45": dict(site=dict(path=str(root/"site")))}))
            with patch.object(d, "row_bytes", return_value=b"harness"), patch.object(d, "calculate") as java:
                drift = dict(config, Env=[*config["Env"], "ARBITRARY=other"])
                changed = dict(profile, targetMaterialsSha256=d.materials(drift, mounts, image, pin))
                with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                    d.reviewed_calculations(cfg, dict(plan, rowModel=dict(model, discoveryDrain=changed), request=drift))
                java.assert_not_called()
                java.return_value = "b"*64
                with self.assertRaisesRegex(mandate.Held, "CALCULATION_HELD"):
                    d.reviewed_calculations(cfg, plan)
                java.return_value = "a"*64
                plan["discoveryCalculations"] = d.reviewed_calculations(cfg, plan)
                refs = {"required": ["spring.application.name"]}
                self.assertEqual([(call.args[1], call.kwargs) for call in java.call_args_list],
                                 [(source["Image"], dict(refs, inputs_only=True)), (image, refs)]*2 + [(image, refs)])
                self.assertEqual(plan["discoveryCalculations"], {
                    side: dict(materialsSha256=value, localConfigurationDigest="a"*64)
                    for side, value in (("source", prior), ("target", sha))})
            d.verify_materials(plan, "target", doc, "cid")
            with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                d.verify_materials(plan, "target", doc, "wrong")
            with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                d.verify_materials(plan, "target", dict(doc, Config=dict(config, Env=[])), "cid")
            with patch.object(d, "content_identity", side_effect=["host", "stale-bind"]):
                with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                    d.verify_materials(plan, "target", doc, "cid", pid=45)
            leaf.write_bytes(b"two")
            with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                d.verify_materials(plan, "target", doc, "cid")

    def test_row_model_incoming_material_drift_prevents_activation(self):
        def exercise(f):
            gate_deadline = time.monotonic() + 10
            pipeline.verified.side_effect = lambda *args: nullcontext(gate_deadline)

            def verify(plan, side, doc, cid, *, pid=None, deadline=None):
                if pid is not None:
                    self.assertEqual((side, cid), ("target", f.new))
                    self.assertEqual(deadline, gate_deadline)
                    raise mandate.Held(pipeline.discovery.MATERIALS)
            pipeline.discovery.verify_materials.side_effect = verify
            with self.assertRaisesRegex(mandate.Held, "MATERIALS_DRIFT"):
                f.scenario("105", "forward", 46, f.new, release_next=True)
            f.db.guarded_commit.assert_called_once()
            self.assertFalse((f.root / "105" / "discovery-activate.claim").exists())
            pipeline.signal_once.assert_not_called()
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_sql_status_and_closed_profile(self):
        db = Mock()
        db.psql.return_value = {"state": "DRAIN_FAILED"}
        self.assertEqual(pipeline.discovery.status(db, "17", 123), db.psql.return_value)
        sql = db.psql.call_args.args[0]
        self.assertEqual(db.psql.call_args.kwargs, {"observe": True, "deadline": 123})
        for item in ("ouf_sem.discovery_drain_status s", "s.state", "s.deadline", "s.generation",
                     "s.urgent", "f.configuration_digest", "b.decision_ref", "u.decision_ref", "='17'"):
            self.assertIn(item, sql)
        self.assertNotIn("f.state", sql)
        for key in ("operationsTenant", "capability", "sourceHost", "targetHost", "other"):
            with self.assertRaises(mandate.Held):
                row_rules.drain_profile(dict(DRAIN, **{key: "x"}), mandate.need)
        source = Path(pipeline.discovery.__file__).read_text()
        for item in ("http.client", "operations-token.json", "sourceHost", "targetHost"):
            self.assertNotIn(item, source)

    def test_row_model_return_before_issue_preserves_forward_drain(self):
        def exercise(f):
            f.scenario("105", "forward", 46, f.new, stop_at_gate=True, release_next=True)
            path = f.root / row_rules.drained_file(STEP_A["forward"])
            first = store.read(path)
            store.save(path, dict(first, decision="c"*64), replace=True)
            with self.assertRaises(mandate.Held):
                f.scenario("106", "return", 45, f.old, release_next=True)
            self.assertFalse((f.root / "return").exists())
            store.save(path, first, replace=True)
            f.scenario("107", "return", 45, f.old, release_next=True)
            sql = [call.args[0] for call in f.db.guarded_commit.call_args_list]
            self.assertEqual(len(sql), 2)
            self.assertIn("begin_discovery_drain(7,17,", sql[0])
            self.assertIn("activate_discovery_frame(7,'LEGACY'", sql[1])
            self.assertNotIn(("signal", f.new), f.counts)
            self.assertIn(("signal", f.old), f.counts)
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_activation_without_commit_never_signals(self):
        def exercise(f):
            f.db.guarded_commit.side_effect = [None, mandate.Held("COMMIT_DENIED")]
            with self.assertRaisesRegex(mandate.Held, "COMMIT_DENIED"):
                f.scenario("105", "forward", 46, f.new, release_next=True)
            self.assertTrue((f.root / "105" / "discovery-activate.failure").is_file())
            self.assertFalse((f.root / "105" / "discovery-activate.receipt").exists())
            pipeline.signal_once.assert_not_called()
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_drain_timeout_required_before_any_effect(self):
        def exercise(f):
            for value in (None, False, 0, -1, "17", 2**31):
                invalid = dict(DRAIN, maxSeconds=value)
                if value is None:
                    invalid.pop("maxSeconds")
                with self.subTest(value=value), patch.dict(f.cfg["semantic"], discoveryDrain=invalid):
                    with self.assertRaises(mandate.Held):
                        f.make_cutover("105", "forward", f.new, True)[0].initial()
                    with self.assertRaises(mandate.Held):
                        row_rules.row_commitment(dict(f.model, discoveryDrain=invalid), mandate.need)
            f.db.guarded_commit.assert_not_called()
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_queue_must_be_empty_after_drain(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            plan = c.execute("review-plan")
            c.queue.snapshot.side_effect = [[], [{"state": "RUNNING"}]]
            c.req.update(phase="apply", digest=plan["digest"])
            with self.assertRaisesRegex(mandate.Held, "QUEUE_APPROVAL_DRIFT"):
                c.execute("review-apply")
            self.assertTrue((c.path / "discovery-outgoing").is_file())
            self.assertFalse((c.path / "stop.claim").exists())
            self.assertFalse(f.counts)
            f.scenario("106", "forward", 47, f.new, release_next=True)
            self.assertEqual(f.db.guarded_commit.call_count, 2)
            self.assertIn(mandate.digest(c.record("plan")), f.db.guarded_commit.call_args.args[0])
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_resume_before_stop_in_both_directions(self):
        def exercise(f):
            if direction == "return":
                f.scenario("105", "forward", 46, f.new, release_next=True)
            cid, seq = (f.new, 46) if direction == "forward" else (f.old, 47)
            before = list(f.counts)
            c, _, call = f.make_cutover("106", direction, cid, True)

            def propose(*args):
                proposal = call(*args)
                if args[0] == "stop" and len(args) == 2:
                    proposal["outputDirectory"] = str(c.path / "native-stop")
                return proposal

            c.books.call.side_effect = propose
            c.req.update(phase="apply", digest=c.execute("review-plan")["digest"])
            if direction == "forward":
                c.log.effect("load-image", c.record("plan")["successorImage"], lambda: None)
            if outcome == "queue":
                c.queue.snapshot.side_effect = [[], [{"state": "RUNNING"}]]
                error = "QUEUE_APPROVAL_DRIFT"
                interrupt = nullcontext()
            elif outcome == "unattempted":
                error = "INTERRUPTED"
                interrupt = patch.object(pipeline, "submit_initial_stop", side_effect=mandate.Held(error))
            else:
                error = "RENEWAL_TIMEOUT"
                interrupt = patch.object(pipeline, "stop", side_effect=mandate.Held(error))
            with interrupt, self.assertRaisesRegex(mandate.Held, error):
                c.execute("review-apply")
            self.assertEqual(before, f.counts)
            decision = mandate.digest(c.record("plan"))
            first = c.record("discovery-outgoing")
            self.assertEqual(first["decision"], decision)
            if outcome != "queue":
                def safe():
                    return (c.stop_unattempted("106") if outcome == "unattempted"
                            else pipeline.stop_no_effect(c.path))
                self.assertTrue(safe())
                original = c.record("discovery-begin.receipt")
                store.save(c.path / "discovery-begin.receipt", dict(original, planSha256="0"*64), replace=True)
                if outcome == "unattempted":
                    self.assertFalse(safe())
                else:
                    with self.assertRaisesRegex(mandate.Held, "STOP_NO_EFFECT_UNPROVEN"):
                        safe()
                store.save(c.path / "discovery-begin.receipt", original, replace=True)
            commits = f.db.guarded_commit.call_count
            f.db.psql.return_value = False
            with self.assertRaisesRegex(mandate.Held, "DISCOVERY_DRAIN_HELD"):
                f.scenario("107", direction, seq, cid, release_next=True)
            self.assertEqual(before, f.counts)
            f.db.psql.assert_called()
            self.assertIn("action='BEGIN'", f.db.psql.call_args.args[0])
            self.assertIn(decision, f.db.psql.call_args.args[0])
            f.db.psql.return_value = True
            f.scenario("108", direction, seq, cid, release_next=True)
            self.assertEqual(f.db.guarded_commit.call_count, commits + 1)
            self.assertIn(decision, f.db.guarded_commit.call_args.args[0])
            self.assertEqual(store.read(f.root / row_rules.drained_file(first["role"])), first)
            self.assertIn(("signal", cid), f.counts)
            drain = pipeline.discovery.Drain(c, c.record("plan"))
            self.assertEqual(drain.state(), pipeline.discovery.State.STOPPED)
            with self.assertRaises(mandate.Held):
                drain.outgoing()

        for direction in ("forward", "return"):
            for outcome in ("queue", "unattempted", "no_effect"):
                with self.subTest(direction=direction, outcome=outcome):
                    self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_interrupted_poll_rejects_regressions_and_resumes_begun(self):
        def exercise(f):
            active = dict(state="ACTIVE", generation=7, urgent=False, databaseConfigurationDigest="a"*64)
            polling = dict(active, state="DRAINING")
            drained = dict(active, state="DRAINED")
            with sql_rows(f.root, active, mandate.Held("SQL_LOST")):
                with self.assertRaisesRegex(mandate.Held, "SQL_LOST"):
                    f.scenario("105", "forward", 46, f.new, release_next=True)
            # Resume a drain opened by the previous executor without replaying BEGIN.
            receipt = f.root / "105" / "discovery-begin.receipt"
            store.save(receipt, dict(store.read(receipt), result=dict(generation=7, state="DRAINING")), replace=True)
            for run, row in enumerate((active, dict(drained, generation=8), dict(drained, urgent=True),
                                       dict(drained, databaseConfigurationDigest="c"*64)), 106):
                with sql_rows(f.root, row), self.assertRaises(mandate.Held):
                    f.scenario(str(run), "forward", 46, f.new, release_next=True)
            self.assertFalse(f.counts)
            f.db.guarded_commit.assert_called_once()
            with sql_rows(f.root, polling, drained, drained), patch("time.sleep"):
                f.scenario("110", "forward", 46, f.new, release_next=True)
            self.assertEqual(f.db.guarded_commit.call_count, 2)
            self.assertIn(mandate.digest(store.read(f.root / "105" / "plan")), f.db.guarded_commit.call_args.args[0])
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_drain_quiet_without_worker_poll(self):
        """V33 BEGIN only freezes admission. Neither SQL observation advances the frame."""
        def exercise(f):
            if returning:
                initial = dict(state="ACTIVE", generation=0, urgent=False, databaseConfigurationDigest=DRAIN["sourceDigest"])
                quiet = dict(initial, state="DRAINED")
                with sql_rows(f.root, initial, quiet, quiet):
                    f.scenario("105", "forward", 46, f.new, release_next=True)
            g = int(returning)
            source, target = ("target", "source") if returning else ("source", "target")
            current = DRAIN["sourceDigest"] if returning else "LEGACY"
            destination = "LEGACY" if returning else DRAIN["targetDigest"]
            state = "ACTIVE"
            offset = len(f.counts)
            reads = []

            def observe(db, oid, deadline):
                side = source if len(reads) < 2 else target
                reads.append((side, state))
                if side == source:
                    self.assertEqual(f.counts[offset:], [])
                else:
                    self.assertEqual(f.counts[offset], ("stop", 45 + g))
                    self.assertEqual(f.counts[-1], ("start", 46 + g))
                return sql_frame(f.root, dict(state=state, generation=g, urgent=False, databaseConfigurationDigest=current))

            def expire(_):
                nonlocal state
                if state == "DRAINING":
                    state = "DRAIN_FAILED"

            def commit(sql, guard):
                nonlocal state
                guard()
                if "begin_discovery_drain" in sql:
                    self.assertEqual(state, "ACTIVE")
                    self.assertIn(f"begin_discovery_drain({g},17,", sql)
                    self.assertIn(f"'{current}'", sql)
                    state = "DRAINING"
                if "SET state='DRAINED'" in sql:
                    self.assertEqual(state, "DRAINING")
                    self.assertIn("ISOLATION LEVEL READ COMMITTED", sql)
                    self.assertLess(sql.index("FOR UPDATE"), sql.index("begin_discovery_drain"))
                    self.assertLess(sql.index("begin_discovery_drain"), sql.index("ouf_sem.discovery_quiescent()"))
                    self.assertLess(sql.index("ouf_sem.discovery_quiescent()"), sql.index("deadline>clock_timestamp()"))
                    self.assertIn("UPDATE ouf_sem.discovery_frame SET state='DRAINED'", sql)
                    self.assertIn(f"generation={g} AND state='DRAINING' AND NOT urgent", sql)
                    self.assertIn("deadline>clock_timestamp()", sql)
                    state = "DRAINED"
                if "activate_discovery_frame" in sql:
                    self.assertEqual(state, "DRAINED")
                    self.assertLess(sql.index("FOR UPDATE"), sql.index("ouf_sem.discovery_drain_status"))
                    self.assertLess(sql.index("ouf_sem.discovery_drain_status"), sql.index("activate_discovery_frame"))
                    self.assertIn(f"configuration_digest='{current}'", sql)
                    self.assertIn(f"activate_discovery_frame({g},'{destination}'", sql)
                    self.assertEqual(reads[-2:], [(source, "DRAINED"), (target, "DRAINED")])
                    self.assertNotIn(("signal", cid), f.counts[offset:])
                    state = "ACTIVE"

            cid = f.old if returning else f.new
            f.db.guarded_commit.side_effect = commit
            with patch.object(pipeline.discovery, "status", side_effect=observe), patch("time.sleep", side_effect=expire):
                f.scenario("106", "return" if returning else "forward", 46 + g, cid, release_next=True)
            self.assertEqual(state, "ACTIVE")
            self.assertEqual(f.counts[-2], ("signal", cid))
            observation = store.read(f.root / "106" / "discovery-outgoing")
            self.assertEqual(observation["databaseConfigurationDigest"], current)
            self.assertEqual(observation["localConfigurationDigest"], DRAIN[source+"Digest"])
            receipt = store.read(f.root / "106" / "discovery-begin.receipt")
            self.assertEqual(receipt["result"], {"action": "BEGIN", "generation": g})
        for returning in (False, True):
            with self.subTest(returning=returning):
                self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_drain_legacy_busy_despite_empty_queue(self):
        def exercise(f):
            f.db.psql.return_value = False  # e.g. an unresolved provider slot
            with self.assertRaisesRegex(mandate.Held, "LEGACY_NOT_QUIESCENT"):
                f.scenario("105", "forward", 46, f.new, release_next=True)
            self.assertIn("ouf_sem.discovery_quiescent()", f.db.psql.call_args.args[0])
            self.assertFalse((f.root / "105" / "discovery-begin.claim").exists())
            f.db.guarded_commit.assert_not_called()
            self.assertEqual(f.counts, [])
            f.db.psql.return_value = True
            f.scenario("106", "forward", 46, f.new, release_next=True)
            begin = f.db.guarded_commit.call_args_list[0].args[0]
            self.assertIn("IF NOT FOUND THEN RAISE EXCEPTION 'legacy drain unconfirmed'", begin)
            self.assertNotIn("discovery_quiescent()", f.db.guarded_commit.call_args.args[0])
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_drain_unconfirmed_begin_blocks_stop_and_replay(self):
        def exercise(f):
            f.db.guarded_commit.side_effect = mandate.Held("SEMANTIC_DATABASE_MIGRATION_HELD")
            with self.assertRaisesRegex(mandate.Held, "DATABASE_MIGRATION_HELD"):
                f.scenario("105", "forward", 46, f.new, release_next=True)
            self.assertTrue((f.root / "105" / "discovery-begin.failure").is_file())
            self.assertFalse((f.root / "105" / "discovery-begin.receipt").exists())
            with self.assertRaisesRegex(mandate.Held, "DISCOVERY_DRAIN_HELD"):
                f.scenario("106", "forward", 46, f.new, release_next=True)
            f.db.guarded_commit.assert_called_once()
            self.assertFalse((f.root / row_rules.drained_file(STEP_A["forward"])).exists())
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_drain_poll_and_release_order(self):
        def exercise(f):
            trail = []
            states = iter(["ACTIVE", "DRAINING", "DRAINED", "DRAINED"])
            def status(db, oid, deadline):
                side = "target" if len(trail) == 4 else "source"
                state = next(states)
                trail.append((state, side))
                if side == "source":
                    self.assertFalse(f.counts)
                else:
                    self.assertEqual(f.counts[-1], ("start", 47))
                return sql_frame(f.root, dict(state=state, generation=9, urgent=False, databaseConfigurationDigest="a"*64))
            def commit(sql, guard):
                self.assertIn("ISOLATION LEVEL READ COMMITTED", sql)
                self.assertIn("IS DISTINCT FROM true", sql)
                self.assertNotIn("legacy drain unconfirmed", sql)
                self.assertNotIn(("signal", f.new), f.counts)
                guard()
                trail.append("begin" if "begin_discovery_drain(9,17," in sql else "activate")
            f.db.guarded_commit.side_effect = commit
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            pending = [dict(tenant="fixture", requestId="job", state="RUNNING", recoveryState="ACTIVE",
                            attempts=1, claimGeneration=2, leaseUntil=None, nextAttemptAt=None,
                            budgetStartedAt=None, budgetDeadline=None)]
            c.queue.snapshot.side_effect = [pending, pending, [], [], []]
            with patch.object(pipeline.discovery, "status", side_effect=status), patch("time.sleep"):
                plan = c.execute("review-plan")
                self.assertEqual(plan["queueCount"], 1)
                c.req.update(phase="apply", digest=plan["digest"])
                stage = c.execute("review-apply")
                c.req.update(phase="sign", digest=stage["digest"])
                c.execute("review-sign")
            self.assertEqual(trail, [("ACTIVE", "source"), "begin", ("DRAINING", "source"),
                                     ("DRAINED", "source"), ("DRAINED", "target"), "activate"])
            first = store.read(f.root / "105" / "discovery-outgoing")
            activation = store.read(f.root / "105" / "discovery-activate.claim")
            self.assertEqual((first["generation"], first["localConfigurationDigest"]), (9, "a"*64))
            self.assertGreater(first["observedAtNs"], 0)
            self.assertEqual(activation["first"], mandate.digest(first))
            self.assertEqual(activation["target"], "b"*64)
            self.assertIn(("signal", f.new), f.counts)
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_second_drain_denies_worker_and_activation(self):
        def exercise(f):
            initial = dict(state="ACTIVE", generation=3, databaseConfigurationDigest="a"*64, urgent=False)
            first = dict(initial, state="DRAINED")
            second = dict(first, **change)
            with sql_rows(f.root, initial, first, second):
                with self.assertRaises(mandate.Held):
                    f.scenario("105", "forward", 46, f.new, release_next=True)
            self.assertNotIn(("signal", f.new), f.counts)
            pipeline.signal_once.assert_not_called()
            f.db.guarded_commit.assert_called_once()
            if receipt:
                self.assertEqual(store.read(f.root / "105" / receipt)["generation"], second["generation"])
        for change, receipt in ((dict(generation=4), "discovery-generation-drift"),
                                (dict(state="DRAIN_FAILED"), "discovery-failed"),
                                (dict(urgent=True), None), (dict(databaseConfigurationDigest="c"*64), None),
                                (dict(deadlineUs=124), None), (dict(beginDecision="d"*64), None)):
            with self.subTest(change=change):
                self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_urgent_47_to_85_requires_reconciliation_and_second_proof(self):
        def exercise(f):
            f.scenario("105", "forward", 46, f.new, release_next=True)
            before = list(f.counts)
            initial = dict(state="ACTIVE", generation=8, databaseConfigurationDigest="a"*64, urgent=False)
            failed = dict(initial, state="DRAIN_FAILED")
            if interrupted:
                with sql_rows(f.root, initial, mandate.Held("SQL_LOST")):
                    with self.assertRaisesRegex(mandate.Held, "SQL_LOST"):
                        f.scenario("106", "return", 47, f.old, release_next=True)
                self.assertTrue((f.root / "106" / "discovery-begin.receipt").is_file())
            failed_run = "107" if interrupted else "106"
            with sql_rows(f.root, *([failed] if interrupted else [initial, failed])):
                with self.assertRaisesRegex(mandate.Held, "URGENT_RETURN_REQUIRED"):
                    f.scenario(failed_run, "return", 47, f.old, release_next=True)
            self.assertEqual(f.counts, before)
            failure = store.read(f.root / failed_run / "discovery-failed")
            decision = mandate.digest(store.read(f.root / "106" / "plan"))
            self.assertEqual(failure["decision"], decision)
            self.assertEqual(failure["generation"], 8)
            self.assertFalse((f.root / "return").exists())
            store.save(f.root / "urgent-return.json", dict(failedRun=failed_run, stopProofSha256="4"*64))
            drained = dict(initial, state="DRAINED", urgent=True)
            ref = mandate.digest(dict(failure=failure, stopProofSha256="4"*64))
            drained["urgentEvent"] = ref
            def authorized(sql, *, observe):
                self.assertTrue(observe)
                self.assertIn("ouf_sem.discovery_frame_event", sql)
                self.assertIn(f"generation=8 AND action='BEGIN' AND decision_ref='{decision}'", sql)
                self.assertIn(f"generation=8 AND action='URGENT' AND decision_ref='{ref}'", sql)
                return granted
            f.db.psql.side_effect = authorized
            granted = False
            with sql_rows(f.root, drained, drained, drained) as control:
                with self.assertRaises(mandate.Held):
                    f.scenario("108", "return", 47, f.old, release_next=True)
                self.assertEqual(f.counts, before)
                granted = True
                f.scenario("109", "return", 47, f.old, release_next=True)
            self.assertEqual(control.call_count, 3)
            claim = store.read(f.root / "109" / "discovery-activate.claim")
            self.assertEqual(claim["second"]["decision"], decision)
            self.assertEqual(claim["second"]["urgentEvent"], ref)
            self.assertEqual(claim["target"], "LEGACY")
            self.assertIn("activate_discovery_frame(8,'LEGACY'", f.db.guarded_commit.call_args.args[0])
            self.assertEqual(store.read(f.root / "109" / "discovery-urgent"),
                             dict(failedRun=failed_run, stopProofSha256="4"*64, event=ref))
            self.assertEqual(f.db.guarded_commit.call_count, 4)
            self.assertIn(decision, f.db.guarded_commit.call_args.args[0])
            self.assertEqual(f.counts[-2], ("signal", f.old))
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_45_46_47_round_trip(self):
        self.round_trip(signed=True, migrations=[], source_sequence=45)

    def test_row_model_b_round_trip_after_verified_a(self):
        self.round_trip(signed=True, migrations=[], source_sequence=46, backend_dns=True)

    def test_row_model_b_requires_original_claim_before_admission(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            (f.root / "100" / "issue.claim").unlink()
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-plan")
            f.admission.assert_not_called()
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_a_rechecks_completed_origin_before_stop(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")
            path = f.root / "100" / "closed-forward"
            changed = dict(store.read(path), result="9"*64)
            store.save(path, changed, replace=True)
            store.save(f.root / "completed-forward", dict(run="100", archive=mandate.digest(changed)), replace=True)
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((f.root / "forward").exists())
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_b_rechecks_a_after_last_queue_read_before_stop(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")

            def drift():
                mutate(f.root / "100" / name)
                return []

            c.queue.snapshot.side_effect = drift
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((f.root / "forward").exists())
            self.assertFalse((f.root / "forward-stage").exists())
            self.assertFalse((c.path / "stop.claim").exists())
            self.assertEqual(f.counts, [])

        def wrong_run(path):
            review = store.read(path)
            review["request"]["run"] = "101"
            store.save(path, review, replace=True)

        for case, name, mutate in (
                ("lost", "issue.claim", Path.unlink),
                ("altered", "issue.claim", lambda p: store.save(p, dict(store.read(p), parent="9"*64), replace=True)),
                ("noncanonical", "issue.claim", lambda p: p.write_bytes(b" " + p.read_bytes())),
                ("raw pin", "closed-forward", lambda p: p.write_bytes(p.read_bytes() + b"\n")),
                ("foreign", "sign.review", wrong_run)):
            with self.subTest(case=case):
                self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_b_rechecks_complete_reviews_before_stop(self):
        def exercise(f):
            if run != "100":
                close_a_again(f, 2)
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")

            def drift():
                path = f.root / run / name
                record = store.read(path)
                del record["review"]
                store.save(path, record, replace=True)
                return []

            c.queue.snapshot.side_effect = drift
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((c.path / "stop.claim").exists())
            self.assertFalse((f.root / "forward").exists())
            self.assertEqual(f.counts, [])

        for run in ("100", "101", "102"):
            for name in ("sign.review", "apply.review"):
                with self.subTest(run=run, name=name):
                    self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_rechecks_bound_inputs_before_stop(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")

            def drift():
                path = f.root / f"semantic-t2-{origin}" / "inputs.json"
                if case == "lost":
                    path.unlink()
                elif case == "bytes":
                    path.write_bytes(path.read_bytes() + b"\n")
                else:
                    f.metadata[path] = {"st_nlink": 2}
                return []

            c.queue.snapshot.side_effect = drift
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((c.path / "stop.claim").exists())
            self.assertFalse((f.root / "forward").exists())
            self.assertEqual(f.counts, [])

        for origin in (45, 46):
            for case in ("lost", "bytes", "custody"):
                with self.subTest(origin=origin, case=case):
                    self.round_trip(signed=True, migrations=[], source_sequence=origin, exercise=exercise)

    def test_row_model_b_return_rechecks_pinned_a_before_stop(self):
        def exercise(f):
            f.scenario("105", "forward", 47, f.new, release_next=True)
            c, _, _ = f.make_cutover("106", "return", f.old, True)
            first = c.execute("review-plan")
            before = f.counts.copy()
            (f.root / "100" / "issue.claim").unlink()
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((f.root / "return").exists())
            self.assertEqual(f.counts, before)
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_b_rechecks_manifest_before_stop(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")
            store.save(f.root / "ontopia-manifest.json", {"snapshot": "changed"}, replace=True)
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((f.root / "forward").exists())
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_b_retry_chain_after_stage_pointer_advanced(self):
        def exercise(f):
            close_a_again(f, 2)
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")
            for name in ("100/start-retry.claim", "101/start-retry.claim", "100/start.reconciliation",
                         "101/start.reconciliation", "101/stage", "102/stage", "101/plan", "102/plan"):
                path = f.root / name
                raw = path.read_bytes()
                path.write_bytes(mandate.canonical(dict(store.read(path), drift=True)))
                with self.subTest(name=name), self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                    pipeline.check_row_transition(c, f.model, f.old, 46)
                path.write_bytes(raw)
            (f.root / "100/start-retry.claim").unlink()
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((c.path / "stop.claim").exists())
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_b_signed_resume_without_another_start(self):
        def exercise(f):
            close_a_again(f, retries, resume=True)
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            c.execute("review-plan")
            if retries:
                (f.root / "100/start-retry.claim").unlink()
                with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                    pipeline.check_row_transition(c, f.model, f.old, 46)
        for retries in (0, 1):
            with self.subTest(retries=retries):
                self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_b_rejects_incomplete_reconciliation_even_if_resealed(self):
        def exercise(f):
            close_a_again(f, 1, omit=field)
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-plan")
            f.admission.assert_not_called()
        for field in ("run", "planSha256", "scope", "authority", "cleanup", "review"):
            with self.subTest(field=field):
                self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_rejects_incomplete_index_even_if_resealed(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            base = f.cfg["semanticT2Base"]
            binding = base["releases"]["46"]["site"]
            site = Path(binding["path"])
            spec = store.read(site)
            path = Path(spec["baseInputs"]["path"])
            original = store.read(path)
            for group, key, field in (("files", "coordinator", None), ("files", "settings", "sha256"),
                                      ("sources", f.book["C"].MANDATES, "path")):
                index = copy.deepcopy(original)
                if field:
                    del index[group][key][field]
                else:
                    del index[group][key]
                store.save(path, index, replace=True)
                spec["baseInputs"]["sha256"] = mandate.digest(index)
                base["retiredReturn47"]["inputs"] = spec["baseInputs"]
                store.save(site, spec, replace=True)
                binding["sha256"] = mandate.digest(spec)
                stamp = f.root / "origin.json"
                store.save(stamp, dict(store.read(stamp), siteSha256=binding["sha256"]), replace=True)
                with self.subTest(key=key, field=field), self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                    pipeline.check_row_transition(c, f.model, f.old, 46)
        self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_b_qualification_and_custody_before_stop(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            first = c.execute("review-plan")
            def drift():
                if case == "missing":
                    (f.root / "qualification.json").unlink()
                elif case == "altered":
                    store.save(f.root / "qualification.json", {}, replace=True)
                else:
                    f.metadata[f.root / "100/issue.claim"] = case
                return []
            c.queue.snapshot.side_effect = drift
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((f.root / "forward").exists())
            self.assertFalse((c.path / "stop.claim").exists())
            self.assertEqual(f.counts, [])
        for case in ("missing", "altered", dict(st_mode=0o100400), dict(st_gid=1), dict(st_nlink=2),
                     dict(st_size=131073)):
            with self.subTest(case=case):
                self.round_trip(signed=True, migrations=[], source_sequence=46, exercise=exercise)

    def test_row_model_book_and_a2_agree_on_same_files(self):
        self.compare_row_gates(enumerate_reads=False)

    def test_row_model_prerequisites_cover_every_book_read_by_role(self):
        self.compare_row_gates(enumerate_reads=True)

    def compare_row_gates(self, *, enumerate_reads):
        class Accepted(Exception):
            pass

        def exercise(f):
            book = f.book
            C, I, T2 = book["C"], book["I"], book["T2"]
            site = f.cfg["semanticT2Base"]["releases"][str(origin)]["site"]
            reader = Mock(hashes={})
            native = Mock()
            reader.read.side_effect = lambda path, sha: Path(path).read_bytes()
            reader.bound.side_effect = lambda pin: reader.read(pin["path"], pin["sha256"])
            command = book["command"]

            def book_accepts(args):
                # Stop at the first operation after the gate, before publication.
                reader.hashes = {}
                reader.reset_mock()
                native.reset_mock()
                with (patch.object(I, "Reader", return_value=reader), patch.object(I, "native_switch", return_value=native),
                      patch.object(C.A, "validate", side_effect=json.loads),
                      patch.object(T2, "origin_pair", return_value=(origin+1, origin+2)),
                      patch.object(I, "output_directory", return_value=f.root),
                      patch.object(I.V, "private_directory", side_effect=[None, Accepted]),
                      patch.dict(command.__globals__, freeze_release=Mock(side_effect=Accepted),
                                 available=Mock(side_effect=Accepted))):
                    try:
                        command(args)
                    except Accepted:
                        return True
                    except C.A.OperationDenied:
                        return False
                    self.fail("book skipped release")

            def compare_reads(args, c, direction):
                role = f.model["roles"][direction]
                common = sys.modules["tools.privileged_executor.semantic_t2_install_books"]
                with (patch.object(common, "row_bytes", wraps=common.row_bytes) as reads,
                      patch.object(Path, "read_bytes", autospec=True, side_effect=Path.read_bytes) as direct):
                    self.assertTrue(book_accepts(args))
                paths = {Path(call.args[0]) for source in (reader.read, native.custody, direct, reads)
                         for call in source.call_args_list}
                self.assertEqual(paths, set(map(Path, reader.hashes)))
                keys = {Path(site["path"]): "site", f.root / "authorization" / f"{origin}.json": "baseAuthorization",
                        f.root / f"semantic-t2-{origin}" / "inputs.json": "baseInputs",
                        f.root / "settings.json": "settings"}

                def names(files):
                    return {keys.get(path, path.name) for path in files}

                declared = row_rules.row_prerequisites(role, preparing=args.operation == "prepare", drained=args.operation != "prepare")
                self.assertTrue(set(keys.values()) <= declared)
                self.assertEqual(names(paths), declared)
                if args.operation != "prepare":
                    with patch.object(row_rules, "row_bytes", wraps=row_rules.row_bytes) as rereads:
                        pipeline.check_row_transition(c, f.model, f.old, args.sequence - 1, args.sequence, drained=True)
                    checked = {call.args[0] for call in rereads.call_args_list}
                    self.assertEqual(names(checked), row_rules.row_prerequisites(role, installed=True, drained=True))
                    self.assertFalse(paths - checked)
                    if origin == 46:
                        for run in ("100", "101", "102"):
                            for proof in ("plan", "stage", "sign.review", "apply.review"):
                                self.assertIn(f.root / run / proof, paths)

            cases = [None, "qualification.json", "origin.json", f"semantic-t2-{origin}/inputs.json"]
            if origin == 46:
                close_a_again(f, 2)
                cases.extend(["100/issue.claim", "101/start-retry.claim", "100/start.reconciliation",
                              "ontopia-manifest.json", "102/closed-forward"])
            for direction in ("forward", "return"):
                c, _, _ = f.make_cutover("105", direction, f.new, True)
                sequence = f.model[direction]
                role = f.model["roles"][direction]
                side = "source" if direction == "forward" else "target"
                receipt = row_rules.drained_file(role)
                store.save(f.root / receipt, dict(role=role, run="105", state="DRAINED", generation=7, decision="1"*64,
                           databaseConfigurationDigest=f.model["discoveryDrain"][side+"Digest"], urgent=False,
                           localConfigurationDigest=f.model["discoveryDrain"][side+"Digest"],
                           materialsSha256=f.model["discoveryDrain"][side+"MaterialsSha256"], deadlineUs=123, urgentEvent=None,
                           observedAtNs=42, siteSha256=site["sha256"]))
                args = SimpleNamespace(site=site["path"], site_sha256=site["sha256"], sequence=sequence)
                if enumerate_reads:
                    for operation in ("prepare", "issue", "upgrade"):
                        if operation == "prepare" and direction == "return":
                            continue
                        args.operation = operation
                        args.sequence = origin if operation == "prepare" else sequence
                        for mode in (("plan",) if operation == "prepare" else ("plan", "apply")):
                            args.mode = mode
                            with self.subTest(role=f.model["roles"][direction], operation=operation, mode=mode):
                                compare_reads(args, c, direction)
                    continue
                for name in cases + [receipt]:
                    f.metadata.clear()
                    if name:
                        f.metadata[f.root / name] = {"st_mode": 0o100400}
                    for mode in ("plan", "apply"):
                        with self.subTest(role=f.model["roles"][direction], mode=mode, drift=name):
                            try:
                                pipeline.check_row_transition(c, f.model, f.old, sequence-1,
                                                              sequence if mode == "apply" else None, drained=True)
                                a2 = True
                            except mandate.Held:
                                a2 = False
                            args.mode = mode
                            for operation in ("issue", "upgrade"):
                                args.operation = operation
                                self.assertEqual((a2, book_accepts(args)), (name is None, name is None))

        for origin in (45, 46):
            self.round_trip(signed=True, migrations=[], source_sequence=origin, exercise=exercise)

    def test_row_model_backend_dns_generated_alias(self):
        self.round_trip(signed=True, migrations=[], source_sequence=45, backend_dns=True)

    def test_row_model_origin_before_plan_and_apply(self):
        def exercise(f):
            c, _, _ = f.make_cutover("105", "forward", f.new, True)
            path = f.root / "origin.json"
            raw = path.read_bytes()
            for key in ("siteSha256", "originSha256", "rowModel"):
                path.write_bytes(mandate.canonical(dict(json.loads(raw), **{key: "9"*64})))
                with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                    c.initial()
            path.unlink()
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.initial()
            path.write_bytes(raw)
            alias = f.root / "invalid-link"
            os.link(path, alias)
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.initial()
            alias.unlink()
            f.admission.assert_not_called()
            first = c.execute("review-plan")
            path.write_bytes(raw + b"\n")
            c.req.update(phase="apply", digest=first["digest"])
            with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                c.execute("review-apply")
            self.assertFalse((f.root / "forward").exists())
            self.assertEqual(f.counts, [])
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_gated_resume_requires_empty_queue(self):
        for direction in ("forward", "return"):
            def exercise(f):
                if direction == "return":
                    f.scenario("105", "forward", 46, f.new, release_next=True)
                cid = f.new if direction == "forward" else f.old
                f.scenario("106", direction, f.head.version + 1, cid, stop_at_gate=True, release_next=True)
                c, _, _ = f.make_cutover("107", direction, cid, True)
                self.assertEqual(c.initial()["resume"]["cid"], cid)
                c.queue.snapshot.return_value = [{"state": "PENDING"}]
                with self.assertRaisesRegex(mandate.Held, "QUEUE_APPROVAL_DRIFT"):
                    c.initial()
                c.req["queue"] = "inventory"
                for rows in ([{"state": "PENDING"}], []):
                    c.queue.snapshot.return_value = rows
                    with self.assertRaisesRegex(mandate.Held, "ROW_MODEL"):
                        c.initial()
            with self.subTest(direction=direction):
                self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_row_model_signed_resume_checks_database(self):
        for direction in ("forward", "return"):
            def exercise(f):
                if direction == "return":
                    f.scenario("105", "forward", 46, f.new, release_next=True)
                cid = f.new if direction == "forward" else f.old
                f.scenario("106", direction, f.head.version + 1, cid, release_next=True)
                self.assertEqual(f.counts[-1], ("issue", f.head.version))
                c, _, _ = f.make_cutover("107", direction, cid, True)
                plan = c.initial()
                self.assertEqual(plan["committedFrom"], "106")
                stage = c.prepare_stage(plan)
                for change in (dict(databaseOid="2"), dict(history=[])):
                    with patch.dict(f.db.history.return_value, change):
                        for action in (c.initial, lambda: c.prepare_stage(plan), lambda: c.finish(plan, stage)):
                            with self.subTest(change=change, action=action), self.assertRaisesRegex(
                                    mandate.Held, "SEMANTIC_MIGRATION_INCOMPLETE"):
                                action()
                self.assertEqual(f.counts[-1], ("issue", f.head.version))
            with self.subTest(direction=direction):
                self.round_trip(signed=True, migrations=[], source_sequence=45, next_mode="row-signed", exercise=exercise)

    def test_row_model_last_check_before_signal(self):
        def exercise(f):
            @contextmanager
            def drift(*args):
                with patch.dict(f.db.history.return_value, databaseOid="2"):
                    yield None
            with patch.object(pipeline, "verified", drift), self.assertRaisesRegex(
                    mandate.Held, "SEMANTIC_MIGRATION_INCOMPLETE"):
                f.scenario("105", "forward", 46, f.new, release_next=True)
            self.assertNotIn(("signal", f.new), f.counts)
            pipeline.signal_once.assert_not_called()
        self.round_trip(signed=True, migrations=[], source_sequence=45, exercise=exercise)

    def test_same_journal(self):
        for mode in ("wait-gate", "wait-signal", "lost-signal", "lost-start", "lost-create",
                     "wait-create", "wait-return-gate", "lost-probe", "tls-stage", "tls-activate", "tls-verify",
                     "wait-stage", "wait-activate", "wait-verify", "wait-carry", "tls-return-wait"):
            with self.subTest(mode=mode):
                self.round_trip(signed=True, migrations=["V2__test.sql"], source_sequence=44,
                                separate=True, next_mode=mode)

    def test_separate_return_after_create_claim(self):
        self.round_trip(signed=True, migrations=["V2__test.sql"], source_sequence=44,
                        separate=True, next_mode="claim-return")

    def test_separate_semantic_round_trip(self):
        for mode in (None, "created", "create.receipt", "start-gate.receipt", "gated", "signed", "signal",
                     "return-signed", "return-signal", "stopped-return", "gated-return", "created-return"):
            with self.subTest(mode=mode):
                self.round_trip(signed=True, migrations=["V2__test.sql"], source_sequence=44,
                                separate=True, next_mode=mode)

    def test_semantic_return_on_46_after_retiring_the_previous_return_45(self):
        self.round_trip(signed=True, migrations=["V30__a.sql", "V31__b.sql", "V32__c.sql"], source_sequence=44)

    def test_next_release_finishes_partial_pointer_archival(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="archive")

    def test_next_release_resume_after_create(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="created")

    def test_first_backend_dns_cutover_and_return(self):
        self.round_trip(signed=False, backend_dns=True)

    def test_backend_dns_resume_after_create(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="created", backend_dns=True)

    def test_backend_dns_collision_blocks_ingress_on_resume_after_signature(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="signed", backend_dns=True,
                        dns_collision_after_sign=True)

    def test_backend_dns_collision_during_ingress_verification_blocks_signal(self):
        def exercise(fixture):
            cutover, _, _ = fixture.make_cutover("101", "forward", fixture.new, False)
            planned = cutover.execute("review-plan")
            cutover.req.update(phase="apply", digest=planned["digest"])
            staged = cutover.execute("review-apply")
            cutover.req.update(phase="sign", digest=staged["digest"])

            endpoint = copy.deepcopy(fixture.containers[fixture.new]["NetworkSettings"]["Networks"]["fixture"])
            endpoint.update(Aliases=[fixture.cfg["gateway"]["values"][SEMANTIC_BINDING]], IPAddress="192.0.2.5")
            peer = dict(Id="7"*64, Name="/peer", State={"Running": True},
                        NetworkSettings={"Networks": {"fixture": endpoint}})

            @contextmanager
            def verified_with_new_owner(sup, profile, cid, seq):
                with patch.dict(fixture.containers, {peer["Id"]: peer}):
                    yield time.monotonic() + 10

            with patch.object(pipeline, "verified", side_effect=verified_with_new_owner), \
                 patch.object(pipeline, "signal_once", semantic.signal_once), \
                 patch.object(semantic, "os"), patch.object(semantic, "signal") as sender:
                with self.assertRaisesRegex(mandate.Held, "SEMANTIC_DNS_COLLISION"):
                    cutover.execute("review-sign")
                sender.pidfd_send_signal.assert_not_called()
            self.assertIn(("start", 28), fixture.counts)
            self.assertTrue((cutover.path / "failure-stop.receipt").is_file())
            self.assertEqual(fixture.process_kinds[fixture.new], "GATE_WAITING")

        self.round_trip(signed=True, backend_dns=True, exercise=exercise)

    def test_r3_window_expiring_between_effects_blocks_detach_and_create(self):
        def exercise(fixture):
            cutover, _, _ = fixture.make_cutover("101", "forward", fixture.new, False)
            planned = cutover.execute("review-plan")
            cutover.req.update(phase="apply", digest=planned["digest"])
            window = cutover.record("plan")["r3Window"]
            store.save(fixture.root / "window", {**R3_WINDOW, "closesAt": 120}, replace=True)
            with self.assertRaisesRegex(mandate.Held, "R3_WINDOW_DRIFT"):
                cutover.execute("review-apply")
            self.assertFalse((cutover.path / "apply.review").exists())
            store.save(fixture.root / "window", R3_WINDOW, replace=True)

            def stop_then_expire(*args):
                result = fixture.stop(*args)
                fixture.clock.time.return_value = window["closesAt"]
                return result

            with patch.object(pipeline, "stop", side_effect=stop_then_expire):
                with self.assertRaisesRegex(mandate.Held, "R3_WINDOW_CLOSED"):
                    cutover.execute("review-apply")
            self.assertTrue((cutover.path / "stop.receipt").is_file())
            self.assertFalse((cutover.path / "detach.claim").exists())
            fixture.engine.detach.assert_not_called()
            fixture.engine.create.assert_not_called()

        self.round_trip(signed=False, backend_dns=True, exercise=exercise)

    def test_r3_window_expiring_after_start_allows_failure_stop(self):
        def exercise(fixture):
            cutover, stored, _ = fixture.make_cutover("101", "forward", fixture.new, False)
            planned = cutover.execute("review-plan")
            cutover.req.update(phase="apply", digest=planned["digest"])
            staged = cutover.execute("review-apply")
            cutover.req.update(phase="sign", digest=staged["digest"])

            def readiness_failure(*args):
                self.assertFalse(fixture.head.waiting)
                cutover.books = runbooks.Books(fixture.cfg, cutover.path, guard=cutover.window_guard)
                fixture.clock.time.return_value = R3_WINDOW["closesAt"]
                raise mandate.Held("READINESS_HELD")

            def run_stop(command, **kwargs):
                observation = {**stored["start"]["observation"],
                               "lease": {"state": "LEASE_READY", "leaseAuthorized": True}}
                plan = {"status": "PLAN_READY", "lastObservation": observation,
                        "observation": observation, "planSha256": "e"*64}
                self.assertEqual(kwargs["env"]["AZIONE"], "stop")
                if command[2:] == ["apply", plan["planSha256"]]:
                    fixture.stop(None, 28, plan, None)
                    plan["status"] = runbooks.SUCCESS["stop"]
                else:
                    self.assertEqual(command[2:], ["plan"])
                return subprocess.CompletedProcess(command, 0, json.dumps(plan).encode())

            with patch.object(cutover.ready, "side_effect", readiness_failure), \
                    patch.object(pipeline, "until", side_effect=lambda fn, *args, **kwargs: fn()), \
                    patch.object(pipeline, "stop", runbooks.stop), \
                    patch.object(runbooks.Books, "binding", return_value=Path("fixture-stop")), \
                    patch.object(runbooks.Books, "wait_renewal"), \
                    patch.object(runbooks.subprocess, "run", side_effect=run_stop) as launch:
                with self.assertRaisesRegex(mandate.Held, "^READINESS_HELD$"):
                    cutover.execute("review-sign")
            self.assertEqual(launch.call_count, 2)
            self.assertTrue(fixture.head.waiting)
            self.assertTrue((cutover.path / "failure-stop.receipt").is_file())

        self.round_trip(signed=True, backend_dns=True, exercise=exercise)

    def test_r3_window_expiring_during_start_allows_failure_stop(self):
        def exercise(fixture):
            cutover, _, call = fixture.make_cutover("101", "forward", fixture.new, False)
            planned = cutover.execute("review-plan")
            cutover.req.update(phase="apply", digest=planned["digest"])
            staged = cutover.execute("review-apply")
            cutover.req.update(phase="sign", digest=staged["digest"])
            cutover.ready.reset_mock()

            def start_then_expire(op, seq, approved=None):
                result = call(op, seq, approved)
                if op == "start" and approved:
                    self.assertFalse(fixture.head.waiting)
                    fixture.clock.time.return_value = R3_WINDOW["closesAt"]
                    raise mandate.Held("RUNBOOK_WINDOW_OUTCOME_UNPROVEN")
                return result

            def cleanup(books, seq, plan, record):
                self.assertIsNone(books.guard)
                return fixture.stop(books, seq, plan, record)

            with patch.object(cutover.books.call, "side_effect", start_then_expire), \
                    patch.object(pipeline, "stop", side_effect=cleanup) as stop:
                with self.assertRaisesRegex(mandate.Held, "^RUNBOOK_WINDOW_OUTCOME_UNPROVEN$"):
                    cutover.execute("review-sign")
            stop.assert_called_once()
            self.assertTrue(fixture.head.waiting)
            self.assertTrue((cutover.path / "start.claim").is_file())
            self.assertFalse((cutover.path / "start.receipt").exists())
            self.assertTrue((cutover.path / "failure-stop.receipt").is_file())
            self.assertFalse((cutover.path / "signal.claim").exists())
            cutover.ready.assert_not_called()

        self.round_trip(signed=True, backend_dns=True, exercise=exercise)

    def test_backend_dns_resume_interrupted_return(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="return-reconnect", backend_dns=True)

    def test_next_release_return_before_issue(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="return")

    def test_next_release_resume_after_detach(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="detached")

    def test_next_release_return_after_stop(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="stopped-return")

    def test_next_release_resume_interrupted_return(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="reconnect")

    def test_next_release_resume_after_signature(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="signed")

    def test_next_release_observe_uncertain_signal(self):
        self.round_trip(signed=True, migrations=["V13.sql"], next_mode="signal")

    def test_post_signature_return_interruptions(self):
        for mode in ("return-before-stop", "return-reconnect", "return-signed", "return-signal", "return-gated", "before-upgrade"):
            with self.subTest(mode=mode):
                self.round_trip(signed=True, migrations=["V13.sql"], next_mode=mode)

    def round_trip(self, signed, migrations=None, interrupted=False, restart=False, next_mode=None,
                   exercise=None, backend_dns=False, dns_collision_after_sign=False, source_sequence=27, separate=False):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as d, ExitStack() as patches:
            root = Path(d)
            patches.enter_context(patch.object(store, "trusted", side_effect=lambda p, **_: Path(p)))
            patches.enter_context(patch.object(pipeline, "trusted", side_effect=lambda p, **_: Path(p)))
            patches.enter_context(patch.object(store, "sync_dir"))
            patches.enter_context(patch.object(pipeline, "verified", side_effect=lambda *args: nullcontext(None)))
            old = frame()
            old["Config"]["Image"] = "fixture:original"
            if source_sequence in (36, 44, 45, 46):
                old["Config"]["Env"][0] = "OUF_DISCOVERY_WORKER_ENABLED=true"
            if source_sequence in (45, 46):
                old["Config"].update(Image=old["Image"], Labels={"org.opencontainers.image.source": "fixture"})
                old["Config"]["Env"].extend(["ADDED=yes", semantic.REVIEW_BATCH + "=true"])
            stable = "semantic-registry"
            if backend_dns:
                endpoint = old["NetworkSettings"]["Networks"]["fixture"]
                endpoint["IPAddress"] = endpoint["IPAMConfig"]["IPv4Address"] = "192.0.2.1"
                endpoint["Aliases"].append(old["Id"][:12])
                if source_sequence in (45, 46):
                    endpoint["Aliases"].extend([stable, "0123456789ab"])
            original = dict(role="semantic", containerName="app", image=old["Image"],
                configurationSha256=semantic.semantic_configuration(old), network="fixture",
                networkId="c"*64, bridge="fixture", direction="semantic-to-southbound",
                ipv4="192.0.2.1", destination="192.0.2.2", protocol="tcp", port=443)
            old_id, new_id = old["Id"], "d"*64
            cfg = dict(originalProfile=original, retainedName="saved", failedName="returned", socket="socket", commit="a"*40,
                       leaseJournal=str(root / "lease"), installRoot=str(root), queue={}, roleTables=["one","two"],
                       roleCids=["first","second"])
            if backend_dns:
                cfg.update(semanticBackendAliases=["alias", old_id[:12]],
                           gateway=dict(container="apisix", dockerSocket="socket", values={SEMANTIC_BINDING: stable}))
                if source_sequence in (45, 46):
                    cfg["semanticBackendAliases"] = ["alias", "0123456789ab"]
                window = root / "window"
                store.save(window, R3_WINDOW)
                patches.enter_context(patch.object(mandate, "R3_WINDOW_PATH", window))
                clock = patches.enter_context(patch.object(mandate, "time"))
                clock.time.return_value = 100
                admin = Mock()
                admin.list_resources.return_value = {}
                patches.enter_context(patch.object(semantic, "connect", return_value=nullcontext((admin, {}))))
            else:
                clock = None
            new_image = original["image"]
            if migrations is not None:
                new_image = original["image"] if source_sequence == 46 else "sha256:" + "f"*64
                cfg["successorImage"] = {"ci": {"imageId": new_image, "zipSha256": "1"*64}}
            admission = patches.enter_context(patch.object(pipeline, "admit",
                return_value={"ci": {"imageId": new_image, "zipSha256": "1"*64},
                              "migrations": ["V12__baseline.sql", *(migrations or [])], "newMigrations": migrations}))
            head = SimpleNamespace(version=source_sequence, profile=original, waiting=False)
            store.save(root / "status", {"state":"ACTIVE"})
            counts = []
            tables = []
            patches.enter_context(patch("semantic_identity_v25.semantic_command",
                                        side_effect=lambda *args: json.dumps({"nftables": tables})))
            def observed(cid, profile, sup):
                self.assertTrue(containers[cid]["State"]["Running"])
                return {"cid":cid, "profile":profile}
            def supervisor(version):
                return {"semanticIngress":{"profile":head.profile,"commands":{"socket":"socket"}, "table":"one"},
                        "coordinator":{"journalPath":str(root / "lease"), "nftBinding":{}}, "statusPath":str(root / "status")}
            def stop_book(books, seq, plan, record):
                counts.append(("stop",seq))
                head.waiting = True
                store.save(root / "lease", {"state": "QUIESCED", "leaseAuthorized": False}, replace=True)
                store.save(root/"status", {"state":"WAITING"}, replace=True)
                return {"lastObservation":plan["observation"]}
            patches.enter_context(patch.object(pipeline, "stop", side_effect=stop_book))
            def signal_gate(engine, log, cid, profile, generation, deadline, *, before_send):
                self.assertFalse(head.waiting)
                before_send()
                if separate and next_mode in ("wait-verify", "tls-verify"):
                    store.save(log.path / "signal.claim", generation)
                process_kinds[cid] = "APPLICATION_RUNNING"
                counts.append(("signal",cid))
            patches.enter_context(patch.object(pipeline, "signal_once", side_effect=signal_gate))
            engine = Mock()
            old["State"] = {"Running": True, "Pid": 42, "Status": "running"}
            containers = {old_id: copy.deepcopy(old)}
            process_kinds = {old_id: "APPLICATION_RUNNING"}
            detached = {}
            def inspect(name, absent=False):
                if name in cfg["roleCids"]:
                    return {"Id": name, "State": {"Status": "exited" if head.waiting else "running",
                                                  "Pid": 0 if head.waiting else 42}}
                row = next((r for r in containers.values() if name in (r["Id"], r["Name"][1:])), None)
                self.assertTrue(row or absent)
                return copy.deepcopy(row)
            engine.inspect.side_effect = inspect
            if backend_dns:
                gateway = dict(Id="f"*64, Name="/apisix", State={"Running": True}, NetworkSettings={"Networks": {
                    "fixture": {"NetworkID": original["networkId"], "IPAddress": "192.0.2.4"}}})
                dns_engine = patches.enter_context(patch.object(semantic, "Docker")).return_value
                dns_engine.inspect.side_effect = lambda name: gateway if name in ("apisix", gateway["Id"]) else inspect(name)
                dns_engine.api.side_effect = lambda *_: list(containers.values())
            engine.call.return_value = {"Id": new_image, "Config": {
                "Labels": {"org.opencontainers.image.source": "fixture"}, "Env": ["ADDED=yes"]}}
            def engine_read(method, resource, **kwargs):
                if resource.startswith("containers/json?all=1&filters="):
                    self.assertIn("ouf.semantic.bootstrap", resource)
                    return []
                return engine.call.return_value
            engine.call.side_effect = engine_read
            def create(name, request, image):
                config = copy.deepcopy(semantic.configuration(request))
                config["Hostname"] = new_id[:12]
                if migrations is not None:
                    config.setdefault("Labels", {}).setdefault("org.opencontainers.image.source", "fixture")
                    if "ADDED=yes" not in config["Env"]:
                        config["Env"].append("ADDED=yes")
                containers[new_id] = {**copy.deepcopy(old), "Id": new_id, "Image": image, "Config": config,
                    "State": {"Running": False, "Pid": 0, "Status": "created", "StartedAt": "0001-01-01T00:00:00Z"}}
                if backend_dns:
                    ep = request["NetworkingConfig"]["EndpointsConfig"]["fixture"]
                    containers[new_id]["NetworkSettings"]["Networks"]["fixture"]["Aliases"] = [*ep["Aliases"], new_id[:12]]
                return new_id
            def detach(cid, name, networks):
                detached[cid] = containers[cid]["NetworkSettings"]
                containers[cid].update(Name="/"+name, NetworkSettings={"Networks": {}},
                    State={"Running": False, "Pid": 0, "Status": "exited"})
                return cid
            def reconnect(cid, name, endpoints, networks):
                self.assertIsNone(inspect(name, True))
                containers[cid].update(Name="/"+name, NetworkSettings=reconnect_frame(cid, endpoints))
                return cid
            def reconnect_frame(cid, endpoints):
                if backend_dns:
                    if source_sequence in (45, 46):
                        self.assertCountEqual(endpoints["fixture"]["Aliases"], ["alias", stable, "0123456789ab"])
                    else:
                        self.assertEqual(endpoints, semantic.original_networking({"NetworkSettings": detached[cid]})["EndpointsConfig"])
                return copy.deepcopy(detached[cid] if backend_dns else old["NetworkSettings"])
            def remove(cid, name, *, created=False):
                self.assertEqual(containers[cid]["Name"], "/"+name)
                self.assertFalse(containers[cid]["State"]["Running"])
                if created:
                    self.assertTrue(semantic.never_started(containers[cid]["State"]))
                del containers[cid]
                return cid
            gate = semantic.Engine("fixture")
            gate.inspect = inspect
            def start_gate(cid, name, request, image):
                gate.stopped_gate(cid, name, request, image)
                process_kinds[cid] = "GATE_WAITING"
                containers[cid]["State"] = {"Pid": 42, "Running": True, "Status": "running"}
            engine.create.side_effect = create
            engine.detach.side_effect = detach
            engine.reconnect.side_effect = reconnect
            def reconnect_missing(cid, name, endpoints, networks, *, rename, missing):
                self.assertFalse(rename)
                self.assertEqual(set(missing), set(networks))
                self.assertEqual(containers[cid]["Name"], "/" + name)
                containers[cid]["NetworkSettings"] = reconnect_frame(cid, endpoints)
                return cid
            engine.reconnect_missing.side_effect = reconnect_missing
            engine.remove_stopped.side_effect = remove
            engine.stopped_gate.side_effect = gate.stopped_gate
            engine.start_gate.side_effect = start_gate
            def process(cid, profile, kind):
                mandate.need(containers[cid]["State"]["Running"] and process_kinds[cid] == kind, "PROCESS_KIND_UNPROVEN")
                if backend_dns:
                    self.assertEqual(semantic.semantic_configuration(containers[cid]), profile["configurationSha256"])
                return {"cid": cid, "pid": 42}
            engine.process.side_effect = process
            import hashlib
            payload_hash = hashlib.sha256(b"payload").hexdigest()
            def make_cutover(run, direction, cid, release_next, confirm=None):
                req = dict(run=run,attempt="1",commit=cfg["commit"],phase="plan",queue="empty",direction=direction)
                if release_next:
                    req["release"] = "next"
                    if confirm is not None:
                        req["confirmNoReturn"] = confirm
                req["digest"] = mandate.intent(req)
                c = pipeline.Cutover(cfg,root,req)
                c.engine, c.books, c.queue = engine, Mock(), Mock(spec=queue.Queue)
                c.current_version = c.authorization_version = lambda: head.version
                c.authority = lambda: "signed-chain"
                c.observe, c.supervisor = observed, supervisor
                c.ready = Mock()
                def probe_preflight(version, cid):
                    books = c.source_probe(c.books)
                    if release_next:
                        self.assertEqual(books.probe_source, root / {28: "103", 29: "202", 36: "100", 44: "100", 45: "100", 46: "100"}[version])
                    return "preflight"
                c.probe_preflight = probe_preflight
                c.queue.snapshot.return_value = []
                stored = {}
                def call(op, version, approved=None):
                    if approved:
                        self.assertEqual(approved, stored[op]["planSha256"])
                        counts.append((op, version))
                        if op=="issue":
                            head.version = version
                            auth = root / "authorization" / f"{version}.json"
                            auth.parent.mkdir(exist_ok=True)
                            auth.write_bytes(b"payload")
                            return {"payloadSha256":payload_hash}
                        if op=="upgrade":
                            stage_dir = root / "202" if (run, version) == ("210", 29) else c.path
                            head.profile = store.read(stage_dir / "stage")["profile"]
                        if op=="start":
                            head.waiting = False
                            store.save(root/"status", {"state":"ACTIVE"}, replace=True)
                        return {"status":"done"}
                    if op in ("stop","start"):
                        obs = {"authorization":{"sequence":head.version, "decision":"OPERATE"},
                               "configurationSha256":"bound",
                               "candidates":{r:{"cid":r} for r in cfg["roleCids"]},
                               "tables":{r:{"tableName":r} for r in cfg["roleTables"]}}
                        value = dict(installRoot=str(root),observation=obs)
                    elif op=="issue":
                        plan = c.record("plan")
                        target = semantic.allocated_profile(plan,cid) if direction=="forward" else plan["original"]
                        value = dict(previousHead={"sequence":version-1,"sha256":"previous"},
                                     payload={"sequence":version,"supersedes":"previous"}, payloadSha256=payload_hash,
                                     compositionInputHashes={"semanticProfile":mandate.digest(target)},privateKeysRead=0)
                    elif op=="upgrade":
                        value = dict(versionBefore=version-1,versionAfter=version,authorization={"sha256":payload_hash},
                                     compositionInputHashes=stored["issue"]["compositionInputHashes"])
                    else:
                        self.assertEqual(op,"probe")
                        value = {"observation":{"semantic":{"containerId":cid}}}
                    stored[op] = {**value,"planSha256":mandate.digest(value)}
                    return stored[op]
                c.books.call.side_effect = call
                return c, stored, call

            def scenario(run, direction, seq, cid, stop_at_gate=False, *, release_next=False, confirm=None):
                c, stored, call = make_cutover(run, direction, cid, release_next, confirm)
                req = c.req
                if interrupted and run == "101":
                    # Capture the old run exactly: no image defaults in its plan or create claim.
                    def legacy_prepare(row, profile, image):
                        return semantic.prepare(row, profile, image["ci"]["imageId"], {})
                    c.prepare_image = legacy_prepare
                if separate and (run, next_mode) in (("105", "signed"), ("106", "return-signed")):
                    stored["issue"] = store.read(root / ("104" if run == "105" else "109") / "stage")["issue"]
                    patches.enter_context(patch.object(pipeline, "Books", return_value=c.books))
                if (run, next_mode) in (("203", "signed"), ("211", "return-signed"), ("210", "before-upgrade")):
                    prior = store.read(root / ("210" if run == "211" else "202") / "stage")["issue"]
                    stored["issue"] = prior
                    patches.enter_context(patch.object(pipeline, "Books", return_value=c.books))
                if run == "203" and next_mode == "signal":
                    with patch.dict(process_kinds, {cid: "GATE_WAITING"}), self.assertRaisesRegex(mandate.Held, "PROCESS_KIND_UNPROVEN"):
                        c.initial()
                if run == "200":
                    spec = cfg["nextSuccessorImage"]
                    with patch.dict(spec, predecessorMigrations=[]), self.assertRaisesRegex(mandate.Held, "PREDECESSOR_MIGRATIONS_CHANGED"):
                        c.initial()
                    with patch.dict(spec["ci"], imageId=head.profile["image"]), self.assertRaisesRegex(mandate.Held, "NEXT_RELEASE_BASELINE_DRIFT"):
                        c.initial()
                if run == "301":
                    before = counts.copy()
                    with patch.dict(cfg, runbooks={"stop-30": {}}), \
                            patch.object(c.books, "binding", runbooks.Books(cfg, c.path).binding), \
                            self.assertRaisesRegex(mandate.Held, "RUNBOOK_BINDING_REQUIRED"):
                        c.initial()
                    self.assertEqual(counts, before)
                first = c.execute("review-plan")
                if source_sequence in (45, 46):
                    self.assertEqual(first["rowModel"]["direction"], direction)
                    self.assertEqual(first["rowModel"]["role"], (STEP_A if source_sequence == 45 else STEP_B)[direction])
                    self.assertNotIn("Env", first["rowModel"])
                    self.assertNotIn("snapshotDirectory", json.dumps(first))
                if backend_dns:
                    self.assertNotIn("semanticDns", first)
                    self.assertNotIn("r3Window", first)
                if release_next and direction == "forward":
                    self.assertEqual(first["returnAfterIssue"], "available")
                    self.assertEqual(first["returnSequence"], seq + 1)
                    for op in pipeline.SUCCESS:
                        c.books.binding.assert_any_call(op, seq + 1)
                if run == "200":
                    c.books.binding.side_effect = mandate.Held("RUNBOOK_BINDING_REQUIRED")
                    req.update(phase="apply", digest=first["digest"])
                    with self.assertRaisesRegex(mandate.Held, "RUNBOOK_BINDING_REQUIRED"):
                        c.execute("review-apply")
                    self.assertFalse((root / "forward").exists())
                    return
                req.update(phase="apply",digest="e"*64)
                with self.assertRaisesRegex(mandate.Held, "APPROVED_PLAN_DRIFT"):
                    c.execute("unbound-review")
                self.assertFalse((c.path / "apply.review").exists())
                req["digest"] = first["digest"]
                if migrations is not None and not interrupted and run == "101":
                    with patch.dict(engine.call.return_value["Config"], Env=["ADDED=changed"]), \
                            self.assertRaisesRegex(mandate.Held, "SUCCESSOR_PLAN_DRIFT"):
                        c.prepare_stage(c.record("plan"))
                    self.assertFalse((root / "forward").exists())
                if separate and run == "104" and next_mode == "claim-return":
                    with patch.object(engine, "create", side_effect=TimeoutError()):
                        self.assertEqual(c.execute("review-apply")["status"], "RETRY")
                    self.assertTrue((c.path / "create.claim").is_file())
                    return
                if (run == "201" or separate and run == "104") and next_mode in ("detached", "stopped-return"):
                    effect = c.log.effect
                    def interrupt(name, claim, action):
                        if name == ("create" if next_mode == "detached" else "detach"):
                            raise InterruptedError
                        return effect(name, claim, action)
                    c.log.effect = interrupt
                    with self.assertRaises(InterruptedError):
                        c.execute("review-apply")
                    return
                if separate and run == "104" and next_mode in ("create.receipt", "start-gate.receipt"):
                    def lost_receipt(path, data, **kw):
                        if path.name == next_mode:
                            raise InterruptedError
                        return pipeline.save(path, data, **kw)
                    with patch.object(store, "save", side_effect=lost_receipt), self.assertRaises(InterruptedError):
                        c.execute("review-apply")
                    return
                if (run == "201" or separate and run == "104") and next_mode in ("created", "created-return"):
                    with patch.object(engine, "start_gate", side_effect=mandate.Held("fixture interruption")), self.assertRaises(mandate.Held):
                        c.execute("review-apply")
                    return
                if (run, next_mode) == ("210", "return-before-stop"):
                    with patch.object(c.log, "effect", side_effect=InterruptedError), self.assertRaises(InterruptedError):
                        c.execute("review-apply")
                    self.assertEqual(c.owner("return"), run)
                    self.assertFalse((c.path / "stop.claim").exists())
                    return
                if interrupted and run == "101":
                    with self.assertRaisesRegex(mandate.Held, "STOPPED_GATE_FRAME_DRIFT"):
                        c.execute("review-apply")
                    for effect in ("stop", "detach", "create"):
                        self.assertTrue((c.path / (effect + ".receipt")).is_file())
                    self.assertTrue((c.path / "start-gate.claim").is_file())
                    self.assertFalse((c.path / "start-gate.receipt").exists())
                    cfg["commit"] = "b"*40
                    return
                if "createdFrom" in c.record("plan") and not release_next:
                    self.assertEqual(c.record("plan")["createdFrom"], "101")
                    with patch.dict(containers[new_id]["State"], StartedAt="different"), \
                            self.assertRaisesRegex(mandate.Held, "NEVER_STARTED_REQUIRED"):
                        c.prepare_stage(c.record("plan"))
                    with patch.dict(containers[old_id]["Config"], User="other"), \
                            self.assertRaisesRegex(mandate.Held, "RETAINED_CID_DRIFT"):
                        c.prepare_stage(c.record("plan"))
                    tables.append({"table": {"name": "one"}})
                    with self.assertRaisesRegex(mandate.Held, "ROLE_TABLES_PRESENT"):
                        c.prepare_stage(c.record("plan"))
                    tables.clear()
                    if direction == "forward":
                        with patch.dict(containers[cid]["Config"], Labels={"changed": "yes"}), \
                                self.assertRaisesRegex(mandate.Held, "STOPPED_GATE_FRAME_DRIFT"):
                            c.prepare_stage(c.record("plan"))
                if (next_mode, run) in (("reconnect", "202"), ("return-reconnect", "210")):
                    def disconnected(cid, name, endpoints, networks):
                        containers[cid]["Name"] = "/" + name
                        raise InterruptedError
                    with patch.object(engine, "reconnect", side_effect=disconnected), self.assertRaises(InterruptedError):
                        c.execute("review-apply")
                    return
                if separate and run == "105" and next_mode == "wait-create":
                    def lose_create(name, request, image):
                        create(name, request, image)
                        raise TimeoutError()
                    with patch.object(engine, "create", side_effect=lose_create):
                        self.assertEqual(c.execute("review-apply")["status"], "RETRY")
                if separate and run == "106" and next_mode == "wait-return-gate":
                    with patch.object(c, "issuance_stage", side_effect=TimeoutError()):
                        self.assertEqual(c.execute("review-apply")["status"], "RETRY")
                if separate and run == "105" and next_mode in ("wait-gate", "lost-start", "lost-create"):
                    target = (c, "issuance_stage") if next_mode == "wait-gate" else (engine, "start_gate")
                    if next_mode == "lost-create":
                        target = (engine, "create")
                    with patch.object(*target, side_effect=TimeoutError()):
                        self.assertEqual(c.execute("review-apply")["status"], "RETRY")
                    if next_mode in ("lost-start", "lost-create"):
                        returned = make_cutover("105-return", "return", old_id, True)[0]
                        with patch.object(pipeline, "Cutover", return_value=returned):
                            self.assertEqual(c.execute("review-apply")["status"], "RETURNED")
                        return
                def tls_step(phase, action):
                    if separate and next_mode == "tls-return-wait" and action == "activate":
                        returned = make_cutover("105-return", "return", old_id, True)[0]
                        with patch.object(pipeline, "Cutover", return_value=returned), patch.object(
                                pipeline, "generation_tls", side_effect=[mandate.Held("R3_RENEWAL_REFUSED"),
                                mandate.Held("R3_RENEWAL_RETRY"), None, None]) as steps:
                            self.assertEqual(c.execute(phase)["status"], "RETRY")
                            self.assertEqual(c.execute(phase)["status"], "RETURNED")
                            self.assertEqual([x.args[0] for x in steps.call_args_list],
                                             ["activate", "carry", "carry", "verify"])
                        return True
                    if not separate or next_mode not in ("tls-" + action, "wait-" + action):
                        return False
                    def interrupt(step, version, *, guard=None):
                        if step == action and version == seq:
                            raise mandate.Held("R3_RENEWAL_RETRY" if next_mode.startswith("wait-")
                                               else "R3_RENEWAL_REFUSED")
                    with patch.object(pipeline, "generation_tls", side_effect=interrupt):
                        if next_mode.startswith("wait-"):
                            self.assertEqual(c.execute(phase)["status"], "RETRY")
                            return False
                        returned = make_cutover("105-return", "return", old_id, True)[0]
                        with patch.object(pipeline, "Cutover", return_value=returned):
                            self.assertEqual(c.execute(phase)["status"], "RETURNED")
                        return True
                if run == "105" and tls_step("review-apply", "stage"):
                    return
                second = c.execute("review-apply")
                if backend_dns and run == "101":
                    proof = c.record("semantic-dns-before-create")
                    self.assertEqual(proof["parent"], mandate.digest(c.record("plan")))
                    self.assertFalse(any(proof["owners"].values()))
                if migrations and direction == "forward" and not (separate and "committedFrom" in c.record("plan")):
                    full = admission.return_value["migrations"] if separate else migrations
                    self.assertEqual(second["migrationsSha256"], mandate.digest(full))
                    stage = c.record("stage")
                    signing = stage["issue"]["planSha256"] if stage["issue"] else mandate.digest(stage)
                    req.update(phase="sign", digest=signing)
                    with self.assertRaisesRegex(mandate.Held, "MIGRATION_REVIEW_REQUIRED"):
                        c.execute("review-sign")
                    req.update(phase="migrate", digest=signing)
                    with self.assertRaisesRegex(mandate.Held, "APPROVED_MIGRATION_DRIFT"):
                        c.execute("wrong-review")
                    if next_mode != "signal" or run != "203":
                        self.assertNotIn(("signal", cid), counts)
                    req["digest"] = second["digest"]
                    second = c.execute("review-migrate")
                    self.assertEqual(second["digest"], signing)
                else:
                    self.assertNotIn("migrationCount", second)
                if stop_at_gate or (run, next_mode) == ("210", "return-gated"):
                    return
                req.update(phase="sign",digest="f"*64)
                with self.assertRaisesRegex(mandate.Held, "APPROVED_ISSUANCE_DRIFT"):
                    c.execute("unbound-review")
                self.assertFalse((c.path / "issue.claim").exists())
                req["digest"] = second["digest"]
                if run == "203" and dns_collision_after_sign:
                    ep = copy.deepcopy(containers[cid]["NetworkSettings"]["Networks"]["fixture"])
                    ep.update(Aliases=[stable], IPAddress="192.0.2.5")
                    peer = dict(Id="7"*64, Name="/peer", State={"Running": True},
                                NetworkSettings={"Networks": {"fixture": ep}})
                    with patch.dict(containers, {peer["Id"]: peer}), self.assertRaisesRegex(
                            mandate.Held, "SEMANTIC_DNS_COLLISION") as error:
                        c.execute("review-sign")
                    context = getattr(error.exception, "public_context", "")
                    self.assertNotIn(peer["Id"], context)
                    self.assertNotIn(ep["IPAddress"], context)
                    self.assertNotIn(("start", seq), counts)
                    self.assertNotIn(("signal", cid), counts)
                    return
                if ((separate and run == "104" and next_mode in ("signed", "signal"))
                        or (separate and run == "109" and next_mode in ("return-signed", "return-signal"))
                        or (run == "202" and next_mode in ("signed", "signal", "before-upgrade"))
                        or (run == "210" and next_mode in ("return-signed", "return-signal"))
                        or (run == "106" and next_mode == "row-signed")):
                    class Interrupted(BaseException):
                        pass
                    stop_before_upgrade = next_mode in ("signed", "return-signed", "before-upgrade", "row-signed")
                    if stop_before_upgrade:
                        def halt(op, version, approved=None):
                            if op == "upgrade":
                                raise Interrupted
                            return call(op, version, approved)
                        c.books.call.side_effect = halt
                    else:
                        def halt(engine, journal, container, profile, generation, deadline, *, before_send):
                            before_send()
                            store.save(journal.path / "signal.claim", generation)
                            process_kinds[container] = "APPLICATION_RUNNING"
                            counts.append(("signal", container))
                            raise Interrupted
                    interruption = nullcontext() if stop_before_upgrade else patch.object(pipeline, "signal_once", side_effect=halt)
                    with interruption, self.assertRaises(Interrupted):
                        c.execute("review-sign")
                    return
                if run == "103" and next_mode == "archive":
                    unlink = Path.unlink
                    def cut(path, *args, **kwargs):
                        if path == root / "forward-stage":
                            raise InterruptedError
                        return unlink(path, *args, **kwargs)
                    with patch.object(Path, "unlink", cut), self.assertRaises(InterruptedError):
                        c.execute("review-sign")
                    self.assertTrue((root / "103" / "closed-forward").is_file())
                    self.assertFalse((root / "forward").exists())
                    return
                if run == "103" and next_mode == "legacy":
                    c.close_forward = Mock()  # installed 17u left these pointers live
                if run == "105" and any(tls_step("review-sign", step) for step in ("activate", "verify")):
                    return
                if run == "106":
                    tls_step("review-sign", "carry")
                if separate and run == "105" and next_mode == "lost-probe":
                    def missing_probe(op, version, approved=None):
                        if op == "probe":
                            if approved:
                                raise TimeoutError()
                            return dict(call(op, version), outputDirectory=str(c.path / "missing"))
                        return call(op, version, approved)
                    with patch.object(c.books, "call", side_effect=missing_probe):
                        self.assertEqual(c.execute("review-sign")["status"], "RETRY")
                    returned = make_cutover("105-return", "return", old_id, True)[0]
                    with patch.object(pipeline, "Cutover", return_value=returned):
                        self.assertEqual(c.execute("review-sign")["status"], "RETURNED")
                    return
                if separate and run == "105" and next_mode in ("wait-signal", "lost-signal"):
                    def lost(engine, journal, container, profile, generation, deadline, *, before_send):
                        store.save(journal.path / "signal.claim", generation)
                        if next_mode == "wait-signal":
                            signal_gate(engine, journal, container, profile, generation, deadline, before_send=before_send)
                        raise TimeoutError()
                    with patch.object(pipeline, "signal_once", side_effect=lost):
                        self.assertEqual(c.execute("review-sign")["status"], "RETRY")
                    if next_mode == "wait-signal":
                        with patch.object(pipeline, "verify_started_generation", side_effect=TimeoutError()):
                            self.assertEqual(c.execute("review-sign")["status"], "RETRY")
                    if next_mode == "lost-signal":
                        returned = make_cutover("105-return", "return", old_id, True)[0]
                        with patch.object(pipeline, "Cutover", return_value=returned):
                            self.assertEqual(c.execute("review-sign")["status"], "RETURNED")
                        return
                done = c.execute("review-sign")
                self.assertEqual((done["ingress"], done["readiness"], done["worker"]),
                                 ("VERIFIED", "UP", "on" if direction == "forward" or release_next else "off"))
                if backend_dns:
                    self.assertNotIn("semanticDns", done)
                    owners = c.record("result")["semanticDns"]["owners"]
                    has_stable = direction == "forward" or c.record("plan")["semanticDns"]["originalStable"]
                    expected = {cid: {original["networkId"]: original["ipv4"]}} if has_stable else {}
                    self.assertEqual(owners[stable], expected)
                c.queue.worker.assert_not_called()
                expected = mandate.Held if (c.path / "sign.retry").exists() else FileExistsError
                with self.assertRaises(expected):
                    c.execute("review-sign")
                self.assertEqual(head.version, seq)
            def configure_next():
                nonlocal new_id, migrations, new_image
                line_c = new_id
                new_id = "e"*64
                previous = admission.return_value["migrations"]
                migrations = ["V14__discovery.sql"]
                new_image = "sha256:" + "9"*64
                cfg["nextSuccessorImage"] = {"ci": {"imageId": new_image, "zipSha256": "9"*64},
                                             "predecessorMigrations": previous}
                admission.return_value = {"ci": cfg["nextSuccessorImage"]["ci"],
                                          "migrations": previous + migrations, "newMigrations": migrations}
                engine.call.return_value["Id"] = new_image
                return line_c, new_id

            if exercise is not None and source_sequence not in (45, 46):
                return exercise(SimpleNamespace(root=root, cfg=cfg, head=head, engine=engine, counts=counts,
                    containers=containers, process_kinds=process_kinds, old=old_id, new=new_id,
                    make_cutover=make_cutover, configure_next=configure_next, stop=stop_book, clock=clock,
                    scenario=scenario))

            if source_sequence in (36, 44, 45, 46):
                forward, back = source_sequence + 1, source_sequence + 2
                baseline_migrations = ["V24__baseline.sql" if source_sequence == 36 else "V29__baseline.sql"]
                if source_sequence == 44:
                    site = root / "site-44"
                    document = {"image": new_image}
                    if separate:
                        module = dict(generation={"bootstrapSha256": "a"*64}, ci=cfg["successorImage"]["ci"])
                        cfg["modules"] = dict(semantic=module)
                        pins = dict(profileSha256=mandate.digest(module), receiptSha256="4"*64, targetSha256="5"*64)
                        document.update(schema=row_rules.GENERATION_SITE, generation=pins, originalCid=old_id)
                        renewal = patches.enter_context(patch.object(pipeline, "generation_tls"))
                        patches.enter_context(patch.object(pipeline.database, "generation_profile", return_value=module))
                        patches.enter_context(patch.object(pipeline.db_generation, "project", side_effect=lambda p, doc:
                            {"Config": dict(doc["Config"], Env=doc["Config"]["Env"] + ["DB=new"])}))
                        patches.enter_context(patch.object(pipeline.database, "generation_plan",
                            return_value=dict(origin=dict(databaseOid="1"), sourceFrame={}, destination=dict(bootstrapReceiptSha256="4"*64))))
                        patches.enter_context(patch.object(pipeline.database, "reviewed",
                            return_value=([{"version": "1"}, {"version": "2"}], {})))
                        patches.enter_context(patch.object(pipeline.database, "active_frame", return_value={}))
                        checked = patches.enter_context(patch.object(pipeline.database, "verify_generation"))
                        patches.enter_context(patch.object(pipeline.database, "generation_receipt"))
                        _, projected = semantic.prepare(old, original, new_image, engine.call.return_value["Config"],
                                                        worker_enabled=True, generation_profile=module)
                        pins["targetSha256"] = projected["configurationSha256"]
                        patches.enter_context(patch.object(pipeline.discovery, "Drain", side_effect=AssertionError))
                        patches.enter_context(patch.object(pipeline.database, "apply", side_effect=AssertionError))
                    store.save(site, document)
                    binding = {"path": str(site), "sha256": hashlib.sha256(site.read_bytes()).hexdigest()}
                    cfg["semanticT2Base"] = {"releases": {"42": {}, "43": {}, "44": {"site": binding}},
                                             "retiredReturn44": {}, "retiredReturn45": {}}
                baseline = root / "100"
                baseline.mkdir()
                previous_plan = {"successorImage": {"ci": {"imageId": old["Image"]},
                                                    "migrations": baseline_migrations}}
                if source_sequence in (45, 46):
                    baseline_migrations[:] = ["V32__fixture.sql"]
                    rows = [dict(version="32", script="fixture", checksum=1, success=True, type="SQL")]
                    db = patches.enter_context(patch.object(pipeline.database, "Database")).return_value
                    db.db = {"schema": "fixture"}
                    full_rows = rows + [dict(rows[0], version="33", script=row_rules.V33, checksum=33)]
                    db.history.return_value = {"databaseOid": "1", "history": full_rows}
                    db.guarded_commit.side_effect = lambda sql, guard: guard()
                    db.psql.return_value = True
                    def reviewed(doc, manifest):
                        return (full_rows if manifest[-1] == V33_PIN else rows), {}
                    patches.enter_context(patch.object(pipeline.database, "reviewed", side_effect=reviewed))
                    if source_sequence == 46:
                        baseline_migrations.append(V33_PIN)
                    def observe_frame(db, oid, deadline):
                        began = len(list(root.glob("*/discovery-begin.receipt")))
                        activated = len(list(root.glob("*/discovery-activate.receipt")))
                        current = "DRAINED" if began > activated else "ACTIVE"
                        side = "target" if activated else "source"
                        return sql_frame(root, dict(state=current, generation=7 + activated, urgent=False,
                                         databaseConfigurationDigest=model["discoveryDrain"][side + "Digest"]))
                    patches.enter_context(patch.object(pipeline.discovery, "status", side_effect=observe_frame))
                    def simulated_calculations(cfg, frame):
                        profile = frame["rowModel"]["discoveryDrain"]
                        return {k: dict(localConfigurationDigest=profile[k+"Digest"],
                                        materialsSha256=profile[k+"MaterialsSha256"]) for k in ("source", "target")}
                    patches.enter_context(patch.object(pipeline.discovery, "reviewed_calculations",
                                                       side_effect=simulated_calculations))
                    patches.enter_context(patch.object(pipeline.discovery, "verify_materials"))
                    candidate = cfg["successorImage"]["ci"]
                    cfg["successorImage"]["migrationsField"] = "flywayMigrations"
                    candidate.update(pullRequest=123, sourceCommit="c"*40, sourceTree="d"*40, runId=2,
                                     runAttempt=1, artifactId=3, repository="GioNob/ouf-semantic-registry",
                                     workflow="module-ci.yml", manifestSchema="ouf.semantic-tested-image.v1",
                                     imageName="ouf-semantic-registry")
                    ci = dict(candidate, imageId=old["Image"], pullRequest=85, zipSha256="0"*64,
                              sourceCommit="a"*40, sourceTree="b"*40, runId=1, artifactId=1)
                    admission.return_value.update(ci=candidate, archiveSha256="b"*64)
                    previous_plan["successorImage"] = dict(ci=ci, archiveSha256="a"*64, migrations=baseline_migrations)
                    on = dict(enabled=True, remoteEnabled=True, v2Enabled=True)
                    cfg["semantic"] = {"rowModel": dict.fromkeys(on, False)}
                    target = copy.deepcopy(old)
                    if backend_dns:
                        target["NetworkSettings"]["Networks"]["fixture"]["Aliases"].remove(old_id[:12])
                    target["Image"] = target["Config"]["Image"] = new_image
                    model = dict(operation="rowModel", roles=STEP_A, discoveryDrain=DRAIN, origin=45, forward=46, **{"return": 47},
                                 before=dict.fromkeys(on, False), after=dict.fromkeys(on, False), present=dict.fromkeys(on, False),
                                 sourceSha256=original["configurationSha256"], targetSha256=semantic.semantic_configuration(target),
                                 sourceImage=old["Image"], targetImage=candidate["imageId"],
                                 sourceCiSha256=mandate.digest(ci), sourceArchiveSha256="a"*64,
                                 ciSha256=mandate.digest(candidate), archiveSha256="b"*64, qualificationSha256="f"*64)
                    site = root / f"site-{source_sequence}"
                    auth = root / "authorization" / f"{source_sequence}.json"
                    auth.parent.mkdir()
                    payload = {"sequence": source_sequence, "decision": "OPERATE"}
                    extra = dict(authorityProfile={}, wrapper="fixture", docker={}, systemctl={})
                    if source_sequence == 46:
                        prior = dict(model, sourceImage="sha256:" + "6"*64, sourceSha256="4"*64,
                                     targetSha256=original["configurationSha256"])
                        intent = dict(run=baseline.name, direction="forward", attempt="1", release="next", queue="empty", commit="a"*40)
                        previous_plan.update(head=45, sequence=46, old="1"*64, rowModel=prior, intent=mandate.digest(intent))
                        manifest = {"snapshot": "fixture"}
                        store.save(root / "ontopia-manifest.json", manifest)
                        mirror = dict(snapshotDirectory="/fixture/snapshot", manifestSha256=mandate.digest(manifest))
                        cfg["semantic"] = dict(rowModel=on, ontopia=mirror)
                        previous_plan["successorImage"].update(ci=candidate, archiveSha256="b"*64)
                        target["Config"]["Env"].extend(["OUF_SEM_ROW_MODEL_" + k + "=true"
                                                       for k in ("ENABLED", "REMOTE_ENABLED", "V2_ENABLED")])
                        target["Config"]["Env"].extend(["OUF_ONTOPIA_MIRROR_ENABLED=true",
                            "OUF_ONTOPIA_SNAPSHOT_DIRECTORY=/fixture/snapshot", "OUF_ONTOPIA_MANIFEST_SHA256="+mirror["manifestSha256"]])
                        model.update(roles=STEP_B, discoveryDrain=dict(DRAIN_B), origin=46, forward=47, after=on, ontopia=mirror, sourceCiSha256=model["ciSha256"],
                            sourceArchiveSha256="b"*64, targetSha256=semantic.semantic_configuration(target), **{"return": 48})
                        payload["supersedes"] = "8"*64
                        extra.update(closedA={"path": str(baseline / "closed-forward")})
                    cfg["semantic"]["discoveryDrain"] = model["discoveryDrain"]
                    reports = ["defaults", "startup", "returnV33", "prerequisites", "idempotency",
                               "drain", "urgentReturn", "batchOnRetries"]
                    if source_sequence == 46:
                        reports.append("mirrorMaterials")
                    qualification = {k: model[k] for k in row_rules.ROW_HASHES | row_rules.ROW_IMAGES | {"discoveryDrain"}}
                    qualification.update({k+"Sha256": "4"*64 for k in reports})
                    if "ontopia" in model:
                        qualification["ontopia"] = model["ontopia"]
                    store.save(root / "qualification.json", qualification)
                    model["qualificationSha256"] = mandate.digest(qualification)
                    with patch.object(sys, "path", sys.path.copy()):
                        book = runpy.run_path(str(ROOT / "scripts/semantic-t2-r3-book.py"))
                    metadata = row_files(patches)
                    extra["baseInputs"] = row_inputs(root, source_sequence, book)
                    store.save(auth, payload)
                    auth_hash = hashlib.sha256(auth.read_bytes()).hexdigest()
                    store.save(site, dict(schema="ouf.semantic-provider-r3-t2-book-site.v5", image=new_image,
                                          custody=str(root), originalCid=old_id, rowModel=model,
                                          baseAuthorization={"path": str(auth), "sha256": auth_hash}, **extra))
                    binding = {"path": str(site), "sha256": hashlib.sha256(site.read_bytes()).hexdigest()}
                    prepared = root / "origin.json"
                    store.save(prepared, dict(siteSha256=binding["sha256"], originSha256=auth_hash, rowModel=model))
                    cfg["semanticT2Base"] = {"releases": {"44": {}, "45": {"site": binding, "rowRoles": STEP_A}},
                                             "retiredReturn46": {"authorizationSha256": auth_hash, "inputs": extra["baseInputs"],
                                                                 "completedForwardSha256": None}}
                store.save(baseline / "plan", previous_plan)
                stage = {"cid": old_id, "profile": original}
                completed = {"head": source_sequence, "pointers": {
                    "forward": {"run": baseline.name, "plan": mandate.digest(previous_plan)},
                    "forward-stage": {"run": baseline.name}}}
                if source_sequence == 46:
                    approved, stamp = mandate.digest(previous_plan), "7"*64
                    stage.update(parent=approved, issue=dict(planSha256=stamp, payload=payload, payloadSha256=auth_hash))
                    store.save(baseline / "apply.review", dict(request=dict(intent, phase="apply", digest=approved), review="a"*64))
                    store.save(baseline / "sign.review", dict(request=dict(intent, phase="sign", digest=stamp), review="b"*64))
                    store.save(baseline / "issue.claim", dict(parent=mandate.digest(stage), plan=stamp))
                    result = dict(worker="on", readiness="UP", ingress="VERIFIED", probe="C_PROBE_PASSED")
                    store.save(baseline / "result", result)
                    completed["result"] = mandate.digest(result)
                    extra["closedA"]["sha256"] = mandate.digest(completed)
                    store.save(site, {**store.read(site), **extra}, replace=True)
                    binding["sha256"] = mandate.digest(store.read(site))
                    store.save(prepared, dict(siteSha256=binding["sha256"], originSha256=auth_hash, rowModel=model), replace=True)
                    cfg["semanticT2Base"] = dict(releases={"45": {"rowRoles": STEP_A}, "46": {"site": binding, "rowRoles": STEP_B}},
                        retiredReturn46=dict(authorizationSha256=payload["supersedes"]),
                        retiredReturn47=dict(authorizationSha256=auth_hash, inputs=extra["baseInputs"],
                                             completedForwardSha256=mandate.digest(completed)))
                store.save(baseline / "stage", stage)
                store.save(baseline / "closed-forward", completed)
                store.save(root / "completed-forward", {"run": baseline.name, "archive": mandate.digest(completed)})
                cfg["nextSuccessorImage"] = cfg.pop("successorImage")
                cfg["nextSuccessorImage"]["predecessorMigrations"] = baseline_migrations
                if source_sequence == 45:
                    cfg["nextSuccessorImage"]["predecessorMigrations"] = baseline_migrations + [V33_PIN]
                admission.return_value["migrations"] = cfg["nextSuccessorImage"]["predecessorMigrations"] + migrations

                if source_sequence in (45, 46):
                    if source_sequence == 45:
                        cfg["semanticT2Base"]["retiredReturn46"]["completedForwardSha256"] = mandate.digest(completed)
                    if exercise is not None:
                        return exercise(SimpleNamespace(root=root, counts=counts, head=head, db=db, admission=admission,
                            old=old_id, new=new_id, make_cutover=make_cutover, scenario=scenario,
                            cfg=cfg, model=model, metadata=metadata, book=book))
                if separate and next_mode in ("stopped-return", "gated-return", "created-return", "claim-return"):
                    scenario("104", "forward", forward, new_id, release_next=True, stop_at_gate=True)
                    scenario("106", "return", source_sequence, old_id, release_next=True)
                    self.assertEqual(containers[old_id]["Config"], old["Config"])
                    self.assertEqual(counts, [("stop", source_sequence), ("start", source_sequence),
                                              ("signal", old_id), ("probe", source_sequence)])
                    return
                if separate and next_mode in ("created", "create.receipt", "start-gate.receipt", "gated", "signed", "signal"):
                    scenario("104", "forward", forward, new_id, release_next=True, stop_at_gate=next_mode == "gated")
                scenario("105", "forward", forward, new_id, release_next=True)
                if separate and next_mode in ("lost-start", "lost-signal", "lost-create", "lost-probe",
                                              "tls-stage", "tls-activate", "tls-verify", "tls-return-wait"):
                    self.assertEqual(store.read(root / "last-closed")["run"], "105-return")
                    self.assertEqual(containers[old_id]["Config"], old["Config"])
                    self.assertTrue(containers[old_id]["State"]["Running"])
                    signals = [("signal", new_id)] if next_mode in ("lost-probe", "tls-verify") else []
                    self.assertEqual([x for x in counts if x[0] == "signal"], signals + [("signal", old_id)])
                    upgraded = next_mode in ("lost-signal", "lost-probe", "tls-activate", "tls-verify", "tls-return-wait")
                    self.assertEqual(counts[-1], ("probe", back if upgraded else source_sequence))
                    return
                if source_sequence in (45, 46):
                    self.assertEqual(old["Image"] == new_image, source_sequence == 46)
                    self.assertEqual(containers[new_id]["Config"], dict(target["Config"], Hostname=new_id[:12]))
                    self.assertEqual(head.profile, dict(original, image=new_image,
                        configurationSha256=semantic.semantic_configuration(containers[new_id])))
                    if backend_dns:
                        aliases = containers[new_id]["NetworkSettings"]["Networks"]["fixture"]["Aliases"]
                        self.assertCountEqual(aliases, ["alias", "0123456789ab", stable, new_id[:12]])
                        self.assertEqual(store.read(root / "105" / "plan")["target"]["configurationSha256"], model["targetSha256"])
                self.assertEqual(containers[old_id]["Name"], f"/saved-v{source_sequence}")
                self.assertEqual(containers[new_id]["Image"], new_image)
                if separate:
                    self.assertIn("DB=new", containers[new_id]["Config"]["Env"])
                    self.assertEqual(checked.call_args.kwargs["proof"]["count"], 2)
                    checked.reset_mock()
                    if next_mode in ("return-signed", "return-signal"):
                        scenario("109", "return", back, old_id, release_next=True)
                scenario("106", "return", back, old_id, release_next=True)
                if separate:
                    self.assertTrue(checked.called)
                    if next_mode is None:
                        self.assertEqual([call.args for call in renewal.call_args_list], [
                            ("stage", forward), ("activate", forward), ("verify", forward),
                            ("carry", back), ("verify", back)])
                    self.assertTrue(all("candidate" not in call.kwargs for call in checked.call_args_list))
                    self.assertEqual(containers[old_id]["Config"], old["Config"])

                self.assertEqual(head.profile, original)
                self.assertEqual((containers[old_id]["Name"], containers[old_id]["Image"]), ("/app", old["Image"]))
                self.assertTrue(containers[old_id]["State"]["Running"])
                self.assertEqual(containers[new_id]["State"]["Status"], "exited")
                restart = [("stop", forward), ("start", forward)] * 2 if next_mode == "wait-signal" else []
                after_probe = [("stop", forward), ("start", forward)] if next_mode == "wait-verify" else []
                self.assertEqual(counts, [("stop", source_sequence), ("issue", forward), ("upgrade", forward),
                                          ("start", forward), ("signal", new_id), *restart, ("probe", forward),
                                          *after_probe, ("stop", forward), ("issue", back), ("upgrade", back),
                                          ("start", back), ("signal", old_id), ("probe", back)])
                self.assertEqual(store.read(root / "last-closed")["run"], "106")
                if source_sequence in (45, 46):
                    self.assertEqual(mandate.canonical(containers[old_id]["Config"]), mandate.canonical(old["Config"]))
                if source_sequence in (44, 45, 46):
                    restored = store.read(root / "completed-forward")
                    self.assertTrue(restored["restored"])
                    self.assertEqual(restored["run"], "106")
                    if source_sequence in (45, 46):
                        closed = store.read(root / restored["run"] / "closed-transaction")
                        self.assertEqual(closed["restoredImage"], previous_plan["successorImage"])
                return

            scenario("101","forward",28,new_id,stop_at_gate=True)
            if signed:
                scenario("103","forward",28,new_id)
                if next_mode:
                    line_c, new_id = configure_next()
                    scenario("200", "forward", 29, new_id, release_next=True, confirm=True)
                    self.assertEqual(store.read(root / "completed-forward")["run"], "103")
                    scenario("201", "forward", 29, new_id, stop_at_gate=True, release_next=True)
                    self.assertEqual(containers[old_id]["Name"], "/saved")
                    self.assertEqual(containers[line_c]["Name"], "/app" if next_mode == "stopped-return" else "/saved-v28")
                    if next_mode in ("return", "stopped-return", "reconnect"):
                        scenario("202", "return", 28, line_c, release_next=True)
                        if next_mode == "reconnect":
                            scenario("203", "return", 28, line_c, release_next=True)
                        self.assertEqual(containers[line_c]["Name"], "/app")
                        self.assertEqual(head.profile["image"], cfg["successorImage"]["ci"]["imageId"])
                        self.assertEqual(store.read(root / "completed-forward")["run"], "103")
                    else:
                        scenario("202", "forward", 29, new_id, release_next=True)
                        if next_mode == "successive":
                            cid29, image29 = new_id, head.profile["image"]
                            previous = admission.return_value["migrations"]
                            new_id, new_image = "7"*64, "sha256:" + "8"*64
                            migrations = []
                            ci = {"imageId": new_image, "zipSha256": "7"*64}
                            cfg["nextSuccessorImage"] = {"ci": ci, "predecessorMigrations": previous}
                            admission.return_value = {"ci": ci, "migrations": previous, "newMigrations": []}
                            engine.call.return_value["Id"] = new_image
                            scenario("299", "forward", 30, new_id, stop_at_gate=True, release_next=True)
                            scenario("300", "return", 29, cid29, release_next=True)
                            self.assertNotIn(("issue", 30), counts)
                            self.assertEqual(store.read(root / "completed-forward")["run"], "202")
                            abandoned = new_id
                            new_id = "6"*64
                            scenario("301", "forward", 30, new_id, release_next=True)
                            self.assertNotIn(abandoned, containers)
                            forward = store.read(root / "301" / "plan")
                            self.assertEqual((forward["head"], forward["old"], forward["original"]["image"]),
                                             (29, cid29, image29))
                            self.assertEqual(containers[cid29]["Name"], "/saved-v29")
                            self.assertEqual(containers[new_id]["Image"], new_image)
                            scenario("302", "return", 31, cid29, release_next=True)
                            self.assertEqual((head.profile["image"], containers[cid29]["Name"]), (image29, "/app"))
                            self.assertIn("OUF_DISCOVERY_WORKER_ENABLED=true", containers[cid29]["Config"]["Env"])
                            self.assertEqual((containers[old_id]["Name"], containers[line_c]["Name"]),
                                             ("/saved", "/saved-v28"))
                            self.assertEqual(containers[new_id]["State"]["Status"], "exited")
                            for seq in (30, 31):
                                for op in ("issue", "upgrade", "start", "probe"):
                                    self.assertEqual(counts.count((op, seq)), 1)
                            self.assertEqual(store.read(root / "last-closed")["run"], "302")
                            return
                        if next_mode in ("signed", "signal"):
                            scenario("203", "forward", 29, new_id, release_next=True)
                            if dns_collision_after_sign:
                                return
                        scenario("210", "return", 30, line_c, release_next=True)
                        if next_mode in ("return-before-stop", "return-signed", "return-reconnect", "return-signal", "return-gated"):
                            scenario("211", "return", 30, line_c, release_next=True)
                        self.assertEqual(head.profile["image"], cfg["successorImage"]["ci"]["imageId"])
                        self.assertEqual(containers[line_c]["Name"], "/app")
                        for op in ("issue", "upgrade", "start", "probe"):
                            self.assertEqual(counts.count((op, 30)), 1)
                        self.assertEqual(counts.count(("issue", 29)), 1)
                        self.assertEqual(counts.count(("signal", new_id)), int(next_mode != "before-upgrade"))
                        self.assertEqual(counts.count(("signal", line_c)), 2)
                        self.assertFalse((root / "forward").exists())
                    self.assertEqual(engine.create.call_count, 1 if next_mode == "stopped-return" else 2)
                    return
                scenario("102","return",29,old_id)
            else:
                scenario("102","return",27,old_id)
            engine.create.assert_called_once()
            self.assertEqual(engine.create.call_args.args[1]["Image"],
                             new_image if migrations is not None else "fixture:original")
            self.assertEqual(engine.create.call_args.args[2], new_image)
            self.assertEqual(engine.start_gate.call_args.args[2]["Image"], "fixture:original")
            self.assertEqual(engine.start_gate.call_args.args[3], original["image"])
            self.assertEqual(admission.call_count, int(migrations is not None))
            self.assertEqual(engine.reconnect.call_args.args[0],old_id)
            expected = [("stop",27),("issue",28),("upgrade",28),("start",28),
                        ("signal",new_id),("probe",28),("stop",28),("issue",29),("upgrade",29),("start",29),
                        ("signal",old_id),("probe",29)] if signed else [
                        ("stop",27),("start",27),("signal",old_id),("probe",27)]
            self.assertEqual(counts, expected)
            archive = store.read(root / "102" / "closed-transaction")
            for key in ("forward", "return", "forward-stage", "return-stage"):
                self.assertFalse((root / key).exists())
                self.assertIn(key, archive["pointers"])
            if interrupted and signed:
                self.assertEqual(archive["pointers"]["forward"]["run"], "103")
                self.assertTrue((root / "103" / "reuse.receipt").exists())
            if restart:
                if interrupted:
                    self.assertTrue((root / "102" / "remove-created.receipt").exists())
                else:
                    check = pipeline.Cutover(cfg, root, {"direction": "forward", "run": "104"})
                    check.engine = engine
                    for bad in ({"Id": "e"*64}, {"State": {"Running": True, "Pid": 42, "Status": "running"}}):
                        with patch.dict(containers[new_id], bad), self.assertRaisesRegex(mandate.Held, "ARCHIVED_CID_DRIFT"):
                            check.archived_failure()
                new_id = "e"*64
                scenario("104", "forward", 28, new_id)
                self.assertEqual(engine.create.call_count, 2)
                self.assertFalse((root / "forward-stage").exists())
                self.assertEqual(store.read(root / "completed-forward")["run"], "104")
                self.assertEqual((root / "104" / "remove-archived.receipt").exists(), not interrupted)


@unittest.skipUnless(sys.platform == "linux" and os.getenv("OUF_A2_NATIVE") == "1", "Linux pidfd opt-in")
class NativeGate(unittest.TestCase):
    def test_one_signal_to_real_waiting_process(self):
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "released"
            child = subprocess.Popen([*semantic.ENTRY, "/usr/bin/touch", str(marker)])
            try:
                proc = Path("/proc",str(child.pid))
                def observe(*_):
                    status = (proc / "status").read_text()
                    caught, = [s.split()[1] for s in status.splitlines() if s.startswith("SigCgt:")]
                    mandate.need(int(caught,16) & (1 << (signal.SIGUSR1-1)), "HANDLER")
                    return {"pid":child.pid}
                pipeline.until(observe, 3, "HANDLER")
                engine = Mock()
                engine.process.side_effect = observe
                semantic.signal_once(engine, store.Journal(Path(d)), "fixture", {}, {"pid":child.pid})
                self.assertEqual(child.wait(timeout=5),0)
                self.assertTrue(marker.is_file())
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    unittest.main()
