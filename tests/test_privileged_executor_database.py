"""Semantic database protocol with a packaged JAR and a transaction-capable double."""
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import test_privileged_executor as executor_tests
from test_privileged_executor import mandate, pipeline, store
import semantic_database as db
from module_release import flyway


def packaged(scripts):
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as z:
        for name, raw in scripts.items():
            z.writestr("BOOT-INF/classes/db/migration/" + name, raw)
    return jar


class SQLiteDatabase:
    db = {"database": "fixture", "schema": "test"}

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE history(row text)")
        self.writes = 0
        self.before_commit = Mock()

    def history(self):
        return {"databaseOid": "42", "history": [json.loads(r[0]) for r in self.conn.execute(
            "SELECT row FROM history ORDER BY rowid")] or None}

    def apply_one(self, before, row, raw, *, commit_guard=None):
        with self.conn:
            self.conn.execute("BEGIN")
            assert self.history() == before
            try:
                for sql in raw.decode().split(";"):
                    if sql.strip():
                        self.conn.execute(sql)
            except sqlite3.DatabaseError:
                raise mandate.Held("SEMANTIC_DATABASE_MIGRATION_HELD") from None
            self.conn.execute("INSERT INTO history VALUES (?)", (json.dumps(row),))
            self.before_commit(row)
            if commit_guard is not None:
                db.check_commit_window(commit_guard)
        self.writes += 1


class CommitWindow(unittest.TestCase):
    def exercise(self, *, expires_before_commit):
        connection = db.Database.__new__(db.Database)
        connection.args = ["fixture-psql"]
        process = Mock()
        process.stdin.fileno.return_value = 10
        process.stdout.fileno.return_value = 11
        process.poll.return_value = 0
        io = Mock()
        io.select.return_value = [True]
        events = []
        closes = executor_tests.R3_WINDOW["closesAt"]
        now = closes - 1

        def write(fd, data):
            self.assertEqual(fd, 10)
            events.append(bytes(data))
            return len(data)

        def ready(fd, limit):
            nonlocal now
            self.assertEqual(fd, 11)
            events.append("ready")
            if expires_before_commit:
                now = closes
            return b"OUF_MIGRATION_READY\n"[:limit]

        def guard():
            events.append("guard")
            mandate.check_r3_window()

        def finish(*, timeout):
            nonlocal now
            self.assertGreater(timeout, 0)
            self.assertEqual(events[-1], b"COMMIT;\n")
            now = closes
            return 0

        process.wait.side_effect = finish
        with patch.object(mandate, "r3_window", return_value=executor_tests.R3_WINDOW), \
                patch.object(mandate, "time") as clock, \
                patch.object(db.subprocess, "Popen") as launch, patch.object(db, "DefaultSelector") as selector, \
                patch.object(db, "os") as pipes:
            clock.time.side_effect = lambda: now
            launch.return_value.__enter__.return_value = process
            selector.return_value.__enter__.return_value = io
            pipes.write.side_effect = write
            pipes.read.side_effect = ready
            if expires_before_commit:
                with self.assertRaisesRegex(db.CommitHeld, "^R3_WINDOW_CLOSED$"):
                    connection.guarded_commit("BEGIN;\n", guard)
            else:
                connection.guarded_commit("BEGIN;\n", guard)
        self.assertEqual(events, [b"BEGIN;\nSELECT 'OUF_MIGRATION_READY';\n", "ready", "guard"]
                         + ([] if expires_before_commit else [b"COMMIT;\n"]))
        process.stdin.close.assert_called()
        self.assertEqual(now, closes)

    def test_open_window_allows_commit_to_finish_after_expiry(self):
        self.exercise(expires_before_commit=False)

    def test_expiry_after_sql_prevents_commit(self):
        self.exercise(expires_before_commit=True)


class SemanticDatabase(unittest.TestCase):
    def test_row_model_history_respects_ingress_deadline(self):
        source = object.__new__(db.Database)
        source.args = ["fixture"]
        plan = dict(databaseOid="1", marker=[], rows=[])
        with patch.object(db.time, "monotonic", return_value=10), patch.object(db.subprocess, "run") as run:
            run.return_value = Mock(returncode=0, stdout=b'{"databaseOid":"1","history":[]}')
            with self.assertRaisesRegex(mandate.Held, "INGRESS_WINDOW_EXPIRED"):
                db.verify(source, plan, deadline=10)
            run.assert_not_called()
            db.verify(source, plan, deadline=10.5)
            self.assertEqual(run.call_args.kwargs["timeout"], .5)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(store, "sync_dir"))
        self.database = SQLiteDatabase()
        self.addCleanup(self.database.conn.close)
        self.scripts = {"V12__base.sql": b"CREATE TABLE events(id int);",
                        "V13__new_data.sql": b"INSERT INTO events VALUES (13);",
                        "V14__add_name.sql": b"ALTER TABLE events ADD name text;"}
        self.manifest = [{"name": n, "sha256": hashlib.sha256(s).hexdigest()} for n, s in self.scripts.items()]
        self.jar = packaged(self.scripts)
        self.enterContext(patch.object(flyway, "inventory", side_effect=lambda doc, **kw:
                                     flyway.java_migrations(self.jar, **kw)))
        self.rows, self.scripts = db.reviewed({}, self.manifest)
        self.database.apply_one(self.database.history(), self.rows[0], self.scripts["V12__base.sql"])
        self.plan = db.proposal(self.database, self.rows, self.scripts)

    def apply(self, plan=None, run="123"):
        db.apply(self.root, run, self.database, plan or self.plan, self.rows, self.scripts, lambda: None)

    def test_prefix_inventory_and_idempotence(self):
        self.assertEqual(self.plan["applied"], 1)
        self.assertEqual([r["version"] for r in self.rows[1:]], ["13", "14"])
        self.assertEqual(self.rows[1]["checksum"], flyway.flyway_checksum(self.scripts["V13__new_data.sql"]))
        self.apply()
        self.apply()
        self.apply(db.proposal(self.database, self.rows, self.scripts), run="124")
        self.assertEqual(self.database.writes, 3)
        self.assertEqual(self.database.history()["history"], self.rows)

    def test_inventory_and_history_drift(self):
        for manifest in (self.manifest[:-1], [*self.manifest[1:], dict(self.manifest[0], sha256="0"*64)]):
            with self.assertRaisesRegex(mandate.Held, "INVENTORY_DRIFT"):
                db.reviewed({}, manifest)
        for changed in ({"checksum": 0}, {"script": "other.sql"}, {"success": False}, {"version": "0"}):
            with self.subTest(changed=changed), self.assertRaisesRegex(mandate.Held, "NOT_EXACT_PREFIX"):
                db.prefix({"databaseOid": "42", "history": [dict(self.rows[0], **changed)]}, self.rows, "test")

    def test_rollback_mid_script(self):
        raw = b"INSERT INTO events VALUES(13); SELECT * FROM absent;"
        self.scripts["V13__new_data.sql"] = raw
        self.rows[1]["checksum"] = flyway.flyway_checksum(raw)
        before = self.database.history()
        with self.assertRaisesRegex(mandate.Held, "MIGRATION_HELD"):
            self.apply(db.proposal(self.database, self.rows, self.scripts))
        self.assertEqual(self.database.history(), before)
        self.assertEqual(self.database.conn.execute("SELECT * FROM events").fetchall(), [])
        self.assertFalse(list(self.root.rglob("*.receipt")))
        failure, = self.root.rglob("*.failure")
        self.assertEqual(store.read(failure)["status"], "HELD")

    def test_reconcile_committed_row_after_process_loss_in_a_fresh_dispatch(self):
        write = self.database.apply_one
        def crash(*args, **kwargs):
            write(*args, **kwargs)
            raise KeyboardInterrupt
        with patch.object(self.database, "apply_one", side_effect=crash), self.assertRaises(KeyboardInterrupt):
            self.apply()
        self.assertFalse(list(self.root.rglob("*.receipt")))
        self.apply(db.proposal(self.database, self.rows, self.scripts), run="124")
        self.assertEqual(self.database.writes, 3)
        self.assertEqual(len(list(self.root.rglob("*.receipt"))), 2)

    def test_frozen_prefix_cannot_advance_between_review_and_apply(self):
        write = self.database.apply_one
        def crash(*args, **kwargs):
            write(*args, **kwargs)
            raise InterruptedError
        with patch.object(self.database, "apply_one", side_effect=crash), self.assertRaises(InterruptedError):
            self.apply()
        with self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT"):
            db.apply(self.root, "124", self.database, self.plan, self.rows, self.scripts, lambda: None, exact=True)
        self.assertFalse(list(self.root.rglob("*.receipt")))
        self.assertEqual(self.database.writes, 2)

    def test_reject_unclaimed_progress(self):
        self.database.apply_one(self.database.history(), self.rows[1], self.scripts["V13__new_data.sql"])
        with self.assertRaisesRegex(mandate.Held, "UNCLAIMED"):
            self.apply()
        self.assertEqual(self.database.writes, 2)

    def test_reject_nontransactional_sql_before_first_effect(self):
        db.check_script(b"CREATE FUNCTION f() RETURNS void AS $f$ BEGIN RETURN; END $f$ LANGUAGE plpgsql;")
        db.check_script(b"/* outer /* BEGIN */ end */ SELECT 'COMMIT';")
        for sql in (b"SELECT 1; /* x */ COMMIT;", b"BEGIN TRANSACTION;", b"CREATE INDEX CONCURRENTLY i ON t(c);",
                    b"END TRANSACTION;", b"\\quit", b"START TRANSACTION;", b"PREPARE /* x */ TRANSACTION 'a';"):
            with self.subTest(sql=sql), self.assertRaises(mandate.Held):
                db.proposal(self.database, self.rows, {**self.scripts, "V14__add_name.sql": sql})
        self.assertEqual(self.database.writes, 1)

    def test_online_plan_and_apply_use_live_r3_and_check_readiness(self):
        req = dict(phase="plan", operation="semantic-database-migration", commit="b"*40, run="101", attempt="1")
        req["digest"] = mandate.intent(req)
        cfg = dict(originalProfile={"containerName": "semantic"}, queue={}, socket="/fixture")
        op = pipeline.Cutover(cfg, self.root, req)
        profile = {"containerName": "semantic", "image": "image"}
        op.engine = Mock()
        op.engine.inspect.return_value = {"Id": "cid", "Image": "image", "State": {"Pid": 1, "StartedAt": "start"}}
        op.engine.process.return_value = {"cid": "cid", "pid": 1, "startedAt": "start"}
        op.current_version = lambda: 29
        op.authority = lambda: "chain"
        op.supervisor = lambda head: {"semanticIngress": {"profile": profile}}
        op.ready = Mock()
        with patch.object(db, "Database", return_value=self.database), patch.object(
                pipeline, "live_manifest", return_value=self.manifest):
            result = op.database_operation("plan-review")
            self.assertEqual(result["pending"], self.rows[1:])
            self.assertEqual(self.database.writes, 1)
            req.update(phase="apply", digest=result["digest"])
            result = op.database_operation("apply-review")
        self.assertEqual((result["lastVersion"], result["readiness"], result["head"]), ("14", "UP", 29))
        op.engine.inspect.assert_called_with("semantic")
        op.ready.assert_called_once_with("cid", profile, op.engine.process.return_value)
        op.engine.call.assert_not_called()

    def test_candidate_routes_and_migrate_before_sign(self):
        for flag in ("true", "false"):
            mode = db.route({"Env": ["SPRING_FLYWAY_ENABLED=" + flag]})
            self.assertEqual(mode, "spring-flyway" if flag == "true" else "governed-sql")
        cfg = dict(originalProfile={"containerName": "app"}, queue={}, socket="/fixture",
                   semanticDatabase=dict(postgresCid="d"*64, socket="/tmp", user="fixture", database="fixture", schema="test"))
        for run, release in (("201", {}), ("202", {"release": "next"})):
            with self.subTest(run=run):
                req = dict(run=run, attempt="1", commit="b"*40, direction="forward", queue="empty", phase="plan", **release)
                req["digest"] = mandate.intent(req)
                op = pipeline.Cutover(cfg, self.root, req)
                plan = {"profileSha256": mandate.digest(cfg), "intent": mandate.intent(req), "queue": [],
                        "request": {"Env": ["SPRING_FLYWAY_ENABLED=false"]}, "head": 27 if not release else 28,
                        "old": "old", "authority": "chain", "successorImage": {"ci": {"imageId": "image", "zipSha256": "zip"},
                        "migrations": self.manifest, "newMigrations": []}}
                op.initial = lambda: plan
                op.current_version = lambda: plan["head"]
                op.authority = lambda: "chain"
                op.owner = lambda k: run
                op.retained = Mock()
                op.bind_return = Mock()
                op.engine = Mock()
                gen = {"pid": 123, "startedAt": "epoch"}
                op.engine.process.return_value = gen
                op.engine.inspect.return_value = {"Id": "candidate", "Image": "image", "State": {"Pid": 123,
                        "StartedAt": "epoch"}, "Config": plan["request"]}
                op.prepare_stage = lambda p: {"cid": "candidate", "profile": {"image": "image"}, "generation": gen,
                                               "parent": mandate.digest(p), "issue": {"planSha256": "sign"}}
                op.finish = Mock(return_value={"ingress": "VERIFIED", "readiness": "UP", "worker": "on"})
                op.close_forward = Mock()
                with patch.object(db, "Database", return_value=self.database):
                    proposed = op.execute("review")
                    self.assertEqual(proposed["migrationMode"], "governed-sql")
                    req.update(phase="apply", digest=proposed["digest"])
                    staged = op.execute("review")
                    self.assertEqual(staged["migrationCount"], 2 if not release else 0)
                    req.update(phase="sign", digest="sign")
                    with self.assertRaisesRegex(mandate.Held, "MIGRATION_REVIEW_REQUIRED"):
                        op.execute("review")
                    review_path = op.path / "migrate.review"
                    store.save(review_path, {"request": dict(req, phase="migrate", digest=staged["digest"])})
                    with self.assertRaisesRegex(mandate.Held, "MIGRATION_EFFECT_UNPROVEN"):
                        op.execute("review")
                    review_path.unlink()
                    req.update(phase="migrate", digest=staged["digest"])
                    with patch.object(op, "retained", side_effect=mandate.Held("RETAINED_CID_DRIFT")), \
                            self.assertRaisesRegex(mandate.Held, "RETAINED_CID_DRIFT"):
                        op.migration_guard(plan, op.record("stage"))
                    signed = op.execute("review")
                    self.assertEqual(self.database.history()["history"], self.rows)
                    op.finish.assert_not_called()
                    req.update(phase="sign", digest=signed["digest"])
                    with patch.object(self.database, "history", return_value={"databaseOid": "42", "history": []}), \
                            self.assertRaisesRegex(mandate.Held, "MIGRATION_INCOMPLETE"):
                        op.execute("review")
                    op.execute("review")
                    op.finish.assert_called_once()
                    op.retained.assert_called_with(plan)

    def after_expired_commit(self, recover, *, expire_at="before_commit"):
        def exercise(fixture):
            fixture.cfg["semanticDatabase"] = dict(postgresCid="d"*64, socket="/tmp", user="fixture",
                                                   database="fixture", schema="test")
            pipeline.admit.return_value.update(migrations=self.manifest, newMigrations=self.manifest[1:])
            fixture.engine.call.return_value["Config"]["Env"].append("SPRING_FLYWAY_ENABLED=false")
            start_gate = fixture.engine.start_gate.side_effect
            process = fixture.engine.process.side_effect

            def started(cid, *args):
                start_gate(cid, *args)
                fixture.containers[cid]["State"]["StartedAt"] = "fixture-epoch"

            fixture.engine.start_gate.side_effect = started
            fixture.engine.process.side_effect = lambda cid, *args: {
                **process(cid, *args), "startedAt": fixture.containers[cid]["State"].get("StartedAt")}

            def stage(run, direction, cid):
                store.begin_plan(fixture.root / run)
                cutover, _, _ = fixture.make_cutover(run, direction, cid, False)
                plan = cutover.execute("review-plan")
                cutover.req.update(phase="apply", digest=plan["digest"])
                store.consume_approval(cutover.path, "apply", 1)
                return cutover, plan, cutover.execute("review-apply")

            forward, _, result = stage("101", "forward", fixture.new)
            self.assertEqual(result["pending"], self.rows[1:])

            def expire():
                fixture.clock.time.return_value = executor_tests.R3_WINDOW["closesAt"]

            def expire_on_last_row(row):
                if expire_at == "before_commit" and row == self.rows[2]:
                    expire()

            self.database.before_commit.reset_mock()
            self.database.before_commit.side_effect = expire_on_last_row
            forward.req.update(phase="migrate", digest=result["digest"])
            mandate.check_r3_window()
            store.consume_approval(forward.path, "migrate", 2)
            migration_guard = forward.migration_guard
            save = db.save

            def check_staged_generation(plan, stage):
                self.assertEqual(forward.record("migrate.review")["request"], forward.req)
                migration_guard(plan, stage)
                if expire_at == "staged_scripts":
                    expire()

            def save_migration_file(path, value):
                save(path, value)
                if expire_at == "before_sql" and path.suffix == ".attempt":
                    expire()

            if expire_at == "phase_entry":
                expire()
            in_database = expire_at in ("before_sql", "before_commit")
            error_type = db.CommitHeld if in_database else mandate.Held
            with patch.object(forward, "migration_guard", side_effect=check_staged_generation), \
                    patch.object(db, "save", side_effect=save_migration_file), \
                    self.assertRaisesRegex(error_type, "^R3_WINDOW_CLOSED$") as error:
                forward.execute("review-migrate")
            self.assertIn("status=HELD phase=before-commit", error.exception.public_context)
            self.assertIn("operator_action=review_migrations_and_choose_resume_or_return_in_new_R3_window",
                          error.exception.public_context)
            held = forward.record("migration-commit.held")
            self.assertEqual((held["status"], held["reason"]), ("HELD", "R3_WINDOW_CLOSED"))
            self.assertEqual(held["database"], forward.record("stage")["databaseMigration"])
            if in_database:
                failure, = fixture.root.rglob("*.failure")
                self.assertEqual(store.read(failure)["reason"], "R3_WINDOW_CLOSED")
            else:
                self.assertFalse(list(fixture.root.rglob("sql-*.attempt")))
            self.assertFalse((forward.path / "migrate.complete").exists())
            if expire_at != "before_commit":
                self.database.before_commit.assert_not_called()
            applied = 2 if expire_at == "before_commit" else 1
            self.assertEqual(self.database.history()["history"], self.rows[:applied])
            self.assertEqual(fixture.process_kinds[fixture.new], "GATE_WAITING")

            new_window = {**executor_tests.R3_WINDOW, "opensAt": 120, "closesAt": 130}
            store.save(fixture.root / "window", new_window, replace=True)
            fixture.clock.time.return_value = new_window["opensAt"]
            self.database.before_commit.reset_mock(side_effect=True)
            with self.assertRaisesRegex(mandate.Held, "R3_WINDOW_DRIFT"):
                forward.execute("review-migrate")
            recover(fixture, stage)

        with patch.object(db, "Database", return_value=self.database):
            executor_tests.RoundTrip.round_trip(self, signed=False, backend_dns=True,
                                                migrations=list(self.scripts)[1:], exercise=exercise)

    def test_expiry_at_each_migrate_window_check_requires_history_in_new_plan(self):
        def recover(fixture, stage):
            recovery, _, _ = fixture.make_cutover("102", "return", fixture.old, False)
            drifted = dict(self.rows[0], checksum=self.rows[0]["checksum"] + 1)
            with patch.object(self.database, "history", return_value={"databaseOid": "42", "history": [drifted]}), \
                    self.assertRaisesRegex(mandate.Held, "FLYWAY_HISTORY_NOT_EXACT_PREFIX"):
                recovery.execute("review-plan")
            self.assertFalse((recovery.path / "plan").exists())
            _, plan, _ = stage("103", "return", fixture.old)
            self.assertEqual(plan["appliedMigrations"], self.rows[:applied])

        for point, applied in (("phase_entry", 1), ("staged_scripts", 1), ("before_sql", 1), ("before_commit", 2)):
            with self.subTest(point=point):
                database = SQLiteDatabase()
                self.addCleanup(database.conn.close)
                self.database.conn.backup(database.conn)
                with patch.object(self, "database", database):
                    self.after_expired_commit(recover, expire_at=point)

    def test_resume_in_new_window_reconciles_committed_prefix(self):
        def recover(fixture, stage):
            resumed, plan, result = stage("102", "forward", fixture.new)
            self.assertEqual(plan["appliedMigrations"], self.rows[:2])
            self.assertEqual(result["pending"], self.rows[2:])
            resumed.req.update(phase="migrate", digest=result["digest"])
            # The final commit may complete after close, with a durable receipt.
            original_apply = self.database.apply_one

            def commit_then_expire(*args, **kwargs):
                original_apply(*args, **kwargs)
                fixture.clock.time.return_value = resumed.record("plan")["r3Window"]["closesAt"]

            with patch.object(self.database, "apply_one", side_effect=commit_then_expire):
                resumed.execute("review-migrate")
            self.assertTrue((resumed.path / "migrate.complete").exists())
            self.assertEqual(self.database.history()["history"], self.rows)
            self.database.before_commit.assert_called_once_with(self.rows[2])
            self.assertEqual(fixture.process_kinds[fixture.new], "GATE_WAITING")

        self.after_expired_commit(recover)

    def test_return_to_predecessor_reviews_applied_migrations(self):
        def recover(fixture, stage):
            returned, plan, result = stage("102", "return", fixture.old)
            self.assertEqual(plan["appliedMigrations"], self.rows[:2])
            returned.req.update(phase="sign", digest=result["digest"])
            with patch.object(self.database, "history", return_value={"databaseOid": "42", "history": self.rows}), \
                    self.assertRaisesRegex(mandate.Held, "MIGRATION_RECOVERY_HISTORY_DRIFT"):
                returned.execute("review-sign")
            self.assertFalse((returned.path / "sign.review").exists())
            self.assertEqual(returned.execute("review-sign")["readiness"], "UP")
            self.assertEqual(fixture.engine.inspect("app")["Id"], fixture.old)
            self.assertEqual(fixture.process_kinds[fixture.old], "APPLICATION_RUNNING")
            self.assertEqual(self.database.history()["history"], self.rows[:2])
            self.database.before_commit.assert_not_called()

        self.after_expired_commit(recover)
