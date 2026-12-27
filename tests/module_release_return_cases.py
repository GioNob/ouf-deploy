"""DEP-58Q interruption matrix. Engine state crosses process boundaries separately from the journal."""
from multiprocessing import Pool
from contextlib import ExitStack
import copy
import json
import os
import shutil
from pathlib import Path
from unittest.mock import patch

import test_module_release as fixture
from tools.module_release import frame, operation as op, reviewed


def run_child(pool, function, *args, **kwargs):
    # Pool.__exit__ terminates a stuck worker even when get times out.
    return pool.apply_async(function, args, kwargs).get(timeout=60)


class Crash(BaseException):
    pass


def bind_database(profile):
    profile["migration"].update(database={"postgresCid": "3"*64, "socket": "/run/postgresql",
                                          "urlEnv": "DB_URL", "version": 1}, migrations=[])


class Engine(fixture.Engine):
    def database(self, old):
        history = [[1, "1"*64, "UTC"]]
        if "migrate" in self.events:
            history.append([2, "2"*64, "UTC"])
        return {"databaseOid": "42", "tables": True, "history": history, "schema": ["relation"]}

    def start(self, cid):
        super().start(cid)
        self.docs[cid]["State"]["StartedAt"] = str(len(self.events))


def interrupted(rt, plan, phase, point, after):
    """Crash on either side of an actual journal publication or Engine method."""
    stamp = op.digest(plan)
    old_cid = fixture.OLD
    with ExitStack() as stack:
        def wrap(owner, method, identify):
            original = getattr(owner, method)

            def invoke(*args, **kwargs):
                hit = point is not None and identify(*args) == point
                if hit and not after:
                    raise Crash()
                value = original(*args, **kwargs)
                if hit and after:
                    raise Crash()
                return value
            stack.enter_context(patch.object(owner, method, invoke))

        def record_point(directory, name, data):
            if directory.name.startswith(".prepare-"):
                return "private-" + name
            if directory.name.startswith("restore-after-"):
                return name if name == "origin.json" else "recycled-" + name
            return name

        wrap(op, "record", record_point)
        wrap(Path, "unlink", lambda path: "cleanup-" + path.name if "-retired-" in path.parent.name else "unlink")
        wrap(reviewed, "acquire", lambda *args: "publish-lock")
        wrap(reviewed, "unlock", lambda *args: "unlock")
        wrap(reviewed.os, "rename", lambda src, dest: "unpublish-lock" if src.name.endswith(".lock") else "rename-lock")
        for method in ("stop", "disconnect", "rename", "create", "start", "connect", "signal", "probe"):
            def identify(cid, *args, method=method):
                if isinstance(cid, dict):
                    cid = cid["Id"]
                if method == "create":
                    return method
                prefix = "old-" if cid == old_cid else "new-"
                if method in ("disconnect", "connect"):
                    return prefix + method + "-" + args[0][0]
                return prefix + method
            wrap(rt, method, identify)
        try:
            if phase in ("apply", "stage"):
                result = op.apply(rt.p, stamp, rt, defer_migration=phase == "stage")
            else:
                result = reviewed.return_run(rt.p, stamp, rt, approved_plan=plan)
        except Crash:
            result = "crash"
    return result, rt


def attest_fixture(binding, directory, *, issue=False):
    signature = directory / "receipt.ed25519"
    value = op.digest(op.read(directory, "receipt.json"))
    if issue and not signature.exists():
        signature.write_text(value)
    if signature.read_text() != value:
        raise AssertionError("fixture receipt signature changed")


def approved_retry(rt, stamp, run, *, interrupt):
    import module_operation
    case = fixture.ReleaseTest()
    case.p, case.rt, case.root = rt.p, rt, Path(rt.p["journal"])
    try:
        dispatch, req = case.governed_dispatch()
        req.update(run=run, digest=stamp, phase="rollback")
        record = module_operation.operation.record
        def publish(directory, name, data):
            if interrupt and name == "return-receipt.json":
                raise Crash()
            record(directory, name, data)
        with patch.object(module_operation.operation, "record", publish), \
             patch.object(module_operation.module_receipt, "attest", attest_fixture):
            try:
                result = dispatch(1)
            except Crash:
                result = "crash"
        return result, rt
    finally:
        case.doCleanups()


class ReturnCases:
    SPRING_FILES = ("flyway-plan.json", "flyway-reader.json", "release-signal.json.failure")

    def case(self, delta=True, *, database=False):
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        p = case.p
        p["migration"] = {"mode": "none", "rollbackCompatible": True}
        if delta:
            p.update(configDelta={"env": [{"name": "LISTEN_ADDRESS", "before": None, "after": "[::1]:8080"}]},
                     envAllowlist=["LISTEN_ADDRESS"], showValues=["LISTEN_ADDRESS"])
        else:
            p["readyReturn"] = True
        if database:
            bind_database(p)
        rt = Engine(p, case.rt.blob)
        plan = op.plan(p, rt)
        self.assertEqual(plan["status"], "PLANNED", plan)
        return rt, plan["plan"]

    def oracle(self, rt, plan, result):
        p = rt.p
        root = Path(p["journal"]) / op.digest(plan)
        self.assertEqual(result["status"], "ROLLED_BACK", result)
        self.assertEqual(rt.inspect(p["container"])["Id"], fixture.OLD)
        self.assertTrue(op.ready(rt, rt.inspect(fixture.OLD), p["readiness"]))
        original = Engine(p, rt.blob).inspect(fixture.OLD)
        doc = rt.inspect(fixture.OLD)
        frame.check_body(original, doc, original["Image"], original["Config"]["Image"])
        frame.check_live_networks(original, doc)
        if fixture.NEW in rt.docs:
            failed = rt.inspect(p["failedName"])
            self.assertEqual((failed["Id"], failed["State"]["Pid"], failed["NetworkSettings"]["Networks"]),
                             (fixture.NEW, 0, {}))
        self.assertFalse(reviewed.lock_path(p).exists())
        self.assertFalse(list(root.parent.glob(".*-retired-" + root.name)))
        self.assertEqual(result, op.read(root, "return-receipt.json"))

    def apply_points(self):
        seed, _ = self.case()
        networks = [ep["NetworkID"][0] for ep in seed.nets.values()]
        points = ["private-plan.json", "private-owner.json", "rename-lock", "publish-lock", "plan.json",
                  "baseline.private.json", "stop-intent.json", "old-stop", *["old-disconnect-" + n for n in networks],
                  "old-rename", "create-intent.json", "create", "created.json", "create-proof.json",
                  "start-intent.json", "new-start", "candidate-epoch.json", "start-generation.json",
                  "release-signal.json", "new-signal", "new-probe", "receipt.json", "unpublish-lock", "unlock"]
        return points

    def return_points(self):
        seed, _ = self.case()
        networks = [ep["NetworkID"][0] for ep in seed.nets.values()]
        points = ["publish-lock", "return-intent.json", "park-epoch.json", "new-stop", *["new-disconnect-" + n for n in networks],
                  "new-rename", "old-rename", *["old-connect-" + n for n in networks], "restore-start.json",
                  "restore-stop-epoch.json", "old-start", "restore-generation.json", "restore-signal.json", "old-signal", "old-probe",
                  "return-receipt.json", "unpublish-lock", "cleanup-plan.json", "cleanup-owner.json", "unlock"]
        return points

    def loss_row(self, rt, plan, label, retry=None, ambiguous_exit=False, spring_only=False):
        """Replay the same independent Docker and filesystem snapshots for each missing file."""
        parent = Path(rt.p["journal"])
        root = parent / op.digest(plan)
        def journal_entries():
            return [p for p in parent.iterdir() if p.is_dir() and (
                p == root or p == reviewed.lock_path(rt.p) or p.name.startswith((".prepare-", "." + rt.p["module"] + ".lock-")))]
        # Keep the approval ledger as a separate input to each dispatch. Only
        # the release journal (including its published/private locks) loses a file.
        release_entries = {d.name for d in journal_entries()}
        def relevant(path):
            return (parent / path) != Path(rt.p.get("fingerprintKeyFile", "")) and path.suffix != ".zip" and (retry is not None or path.parts[0] in release_entries)
        dirs, snapshot = [], {}
        for path in parent.rglob("*"):
            rel = path.relative_to(parent)
            if relevant(rel):
                if path.is_dir():
                    dirs.append(rel)
                else:
                    snapshot[rel] = path.read_bytes()
        files = sorted(rel for rel in snapshot if rel.parts[0] in release_entries)

        database_file = root.relative_to(parent) / "database.private.json"
        if "database" in rt.p["migration"] and database_file not in files:
            files.append(database_file)
        if rt.p["migration"]["mode"] == "spring-flyway":
            spring_files = [root.relative_to(parent) / name for name in self.SPRING_FILES]
            if spring_only:
                files = spring_files
            else:
                files.extend(relative for relative in spring_files if relative not in files)
        ready = json.loads(snapshot.get(root.relative_to(parent) / "receipt.json", b"{}")).get("status") == "READY"

        # Journal publications are immutable. Keep identical files in place
        # across cells, but restore deleted/changed files and discard additions.
        directories = set(dirs)

        def discard_extra(path):
            rel = path.relative_to(parent)
            if path.is_dir():
                if rel not in directories:
                    shutil.rmtree(path)
                else:
                    for child in path.iterdir():
                        discard_extra(child)
            elif rel not in snapshot:
                path.unlink()

        def reset():
            entries = [p for p in parent.iterdir() if relevant(p.relative_to(parent))] if retry else journal_entries()
            for path in entries:
                discard_extra(path)
            for rel in dirs:
                if not (parent / rel).is_dir():
                    (parent / rel).mkdir(parents=True, exist_ok=True)
            for rel, data in snapshot.items():
                target = parent / rel
                if not target.is_file() or target.read_bytes() != data:
                    target.write_bytes(data)

        row = []
        try:
            for lost in [None, *files]:
                with self.subTest(cut=label, lost=str(lost)):
                    reset()
                    if lost:
                        (parent / lost).unlink(missing_ok=True)
                    unobserved = ambiguous_exit and not any((root / name).is_file() for name in
                                                            ("candidate-epoch.json", "start-generation.json"))
                    fresh = copy.deepcopy(rt)
                    missing_ready_db = lost == database_file and ready and "database" in rt.p["migration"]
                    if retry and missing_ready_db:
                        import mandate
                        with self.assertRaisesRegex(mandate.Held, "DATABASE_BASELINE_MISSING"):
                            retry(fresh)
                        self.assertEqual(fresh.events, rt.events)
                        row.append("run/database.private.json=HELD/DATABASE_BASELINE_MISSING")
                        continue
                    if retry is None:
                        result = reviewed.return_run(fresh.p, root.name, fresh, approved_plan=plan)
                    else:
                        result = retry(fresh)
                    cell = str(lost).replace(root.name, "run") if lost else "intact"
                    if missing_ready_db:
                        self.assertEqual((result["status"], result["reason"]), ("HELD", "DATABASE_BASELINE_MISSING"))
                        self.assertEqual(fresh.events, rt.events)
                        cell += "=HELD/DATABASE_BASELINE_MISSING"
                    elif unobserved:
                        self.assertEqual((result["status"], result["reason"]), ("HELD", "START_GENERATION_UNCONFIRMED"))
                        self.assertEqual(rt.events, fresh.events)
                        cell += "=HELD/START_GENERATION_UNCONFIRMED"
                    else:
                        self.oracle(fresh, plan, result)
                    row.append(cell)
        finally:
            reset()
        if label[0] == "dedicated":
            self.assertIn(database_file, snapshot)
            self.assertIn(database_file, files)
            self.bound_migration_cuts.add(label[1:])
        elif label[0] == "spring-flyway":
            # The profile grammar forbids database+spring-flyway. Check the same boundary on a bound release.
            self.assertIn(label[1:], self.bound_migration_cuts)
        print("D-080", label, "(ROLLED_BACK unless indicated)", ", ".join(row), flush=True)
        return len(files) + 1

    def interruption_points(self):
        return {"apply": [*self.apply_points(), "return-frame.json", "database.private.json"],
                "return": [*self.return_points(), "restore-dispatch.json"],
                "recycle": ["restore-recycle.json", "origin.json", "old-stop", "recycled-restore-stop-epoch.json",
                            "recycled-restore-start.json", "old-start", "recycled-restore-generation.json",
                            "recycled-restore-signal.json", "recycled-restore-dispatch.json", "old-signal"],
                "failed-apply": ["rollback-intent.json", "new-stop", "old-start", "receipt.json"]}

    def spring_shared_losses(self, *, after_candidate_stop):
        phases = self.interruption_points()
        phases["apply"].remove("database.private.json")
        phases["apply"].extend(("cleanup-plan.json", "cleanup-owner.json"))
        phases["return"].extend(("private-plan.json", "private-owner.json", "rename-lock"))
        cells = rows = 0
        with (patch.object(os, "fsync"), patch.object(op.flyway, "checkpoint", return_value={"proof": "fixture"}),
              patch.object(op.flyway, "verify")):
            for phase, points in phases.items():
                for point in points:
                    for after in (False, True):
                        if (point == "new-stop" and after) != after_candidate_stop:
                            continue
                        rt, _ = self.case()
                        rt.p["migration"]["mode"] = "spring-flyway"
                        rt.flyway_peer = {"database": "fixture"}
                        plan = op.plan(rt.p, rt)["plan"]
                        if phase in ("return", "recycle"):
                            self.assertEqual(op.apply(rt.p, op.digest(plan), rt)["status"], "READY")
                        if phase == "recycle":
                            self.assertEqual(interrupted(rt, plan, "return", "restore-signal.json", True)[0], "crash")
                        if phase == "failed-apply":
                            rt.fault = "readiness"
                        action = "apply" if phase in ("apply", "failed-apply") else "return"
                        result, rt = interrupted(rt, plan, action, point, after)
                        self.assertEqual(result, "crash", (phase, point, after, result))
                        if after_candidate_stop:
                            self.assertTrue((Path(rt.p["journal"]) / op.digest(plan) / "baseline.private.json").is_file())
                        cells += self.loss_row(rt, plan, ("spring-common", phase, point, after), spring_only=not after_candidate_stop)
                        rows += 1
        print(f"D-080 Spring shared: {rows} interruption boundaries, {cells} cases", flush=True)

    def dedicated_database(self, rt):
        fixture.dedicated_profile(rt.p)
        rt.p["migration"].update(migrations=[{"version": 2, "checksum": "2"*64}],
                                 targetSchemaSha256=op.digest([op.digest("relation")]))

    def matrix(self, points, applying):
        # New OS processes for both retries. No module globals, open FDs or executor stack survive.
        with Pool(1) as retry, Pool(1) as finish:
            for point in points:
                for after in (False, True):
                    with self.subTest(point=point, after=after):
                        rt, plan = self.case()
                        if not applying:
                            ready = op.apply(rt.p, op.digest(plan), rt)
                            self.assertEqual(ready["status"], "READY", ready)
                        phase = "apply" if applying else "return"
                        result, rt = interrupted(rt, plan, phase, point, after)
                        self.assertEqual(result, "crash", result)
                        result, rt = run_child(retry, interrupted, rt, plan, "return", "return-receipt.json", False)
                        self.assertTrue(result == "crash" or result["status"] == "ROLLED_BACK", result)
                        result, rt = run_child(finish, interrupted, rt, plan, "return", None, False)
                        self.oracle(rt, plan, result)

    def check_database_return(self, missing):
        import test_module_release_mcp as mcp
        import mandate
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.p["configDelta"] = {"aliases": {next(iter(case.p["networks"])): ["reviewed-db-client"]}}
        stamp = case.planned()["digest"]
        self.assertEqual(case.call("apply", stamp)["status"], "READY")
        events = list(case.rt.events)
        if missing:
            (case.root / stamp / "database.private.json").unlink()
        else:
            case.db["schema"].append("unexpected column")
        with self.assertRaisesRegex(mandate.Held, "DATABASE_BASELINE_MISSING" if missing else "DATABASE_CHANGED"):
            case.call("rollback", stamp, run="2")
        self.assertEqual(events, case.rt.events)
        self.assertEqual(case.rt.inspect(case.p["container"])["Id"], fixture.NEW)

    def publication_profile(self, case, profile):
        import module_operation
        case.rt = Engine(case.p, case.rt.blob)
        if profile == "none":
            bind_database(case.p)
            return
        case.p["migration"]["mode"] = "spring-flyway"
        case.rt.flyway_peer = {"database": "fixture"}
        flyway = module_operation.operation.flyway
        error = flyway.Held("FLYWAY_READ_FAILED") if profile == "spring-reader" else None
        self.enterContext(patch.object(flyway, "checkpoint", return_value={"proof": "fixture"}, side_effect=error))
        self.enterContext(patch.object(flyway, "verify"))
        if profile == "spring-proof":
            case.rt.fault = "lost_signal"

    def check_spring_witnesses(self, directory, profile):
        expected = {"spring-proof": {"flyway-plan.json", "release-signal.json.failure"},
                    "spring-reader": {"flyway-reader.json"}, "none": set()}
        self.assertEqual({name for name in self.SPRING_FILES if (directory / name).exists()}, expected[profile])

    def signed_republication(self, profile):
        import module_operation
        import mandate
        cells = 0
        for unlock_error, apply_error in ((Crash, Crash), (OSError, mandate.Held)):
            case = self.governed_case()
            self.publication_profile(case, profile)
            case.p["receiptSigning"] = {"publicKey": {"path": str(case.root / "pub"), "sha256": "a"*64},
                                        "privateKey": str(case.root / "key")}
            call, req = case.governed_dispatch()
            stamp = call(0)["digest"]
            plan = op.read(case.root / "1", "plan")["plan"]
            req.update(phase="apply", digest=stamp)
            if profile != "none":
                with patch.object(module_operation.module_receipt, "signing_key"):
                    stage = call(1)
                self.assertEqual(stage["status"], "GATED", stage)
                req.update(phase="migrate", digest=stage["digest"])
            terminal = req["phase"]
            with patch.object(module_operation.module_receipt, "signing_key"), \
                 patch.object(module_operation.operation.reviewed, "unlock", side_effect=unlock_error), self.assertRaises(apply_error):
                call(1 if terminal == "apply" else 2)
            req.update(run="2", phase="rollback", digest=stamp)
            def signed(binding, directory, **kwargs):
                attest_fixture(binding, directory, **kwargs)
                raise Crash()
            with patch.object(module_operation.module_receipt, "attest", signed), self.assertRaises(Crash):
                call(1)
            self.assertTrue((case.root / stamp / "receipt.ed25519").is_file())
            self.check_spring_witnesses(case.root / stamp, profile)
            target = case.root / "1" / (terminal + ".result")
            if unlock_error is OSError and terminal == "apply":
                self.assertEqual(op.read(target.parent, target.name)["status"], "HELD")
            else:
                self.assertFalse(target.exists())
            def governed(fresh):
                result, _ = approved_retry(fresh, stamp, "3", interrupt=False)
                self.assertEqual(result["status"], "ROLLED_BACK", result)
                return op.read(case.root / stamp, "return-receipt.json")
            cells += self.loss_row(case.rt, plan, ("signed-before-republication", profile, unlock_error.__name__), governed)
        print(f"D-080 signed before republication ({profile}): 2 interruption boundaries, {cells} cases", flush=True)

    def governed_case(self):
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.p.update(migration={"mode": "none", "rollbackCompatible": True},
                      configDelta={"env": [dict(name="FEATURE", before=None, after="enabled")]},
                      envAllowlist=["FEATURE"])
        return case

    def late_create_loss_row(self, after):
        rt, plan = self.case(database=True)
        stamp = op.digest(plan)
        result, rt = interrupted(rt, plan, "apply", "create", False)
        self.assertEqual(result, "crash")
        result, rt = interrupted(rt, plan, "return", "old-rename", False)
        self.assertEqual(result, "crash")
        root = Path(rt.p["journal"]) / stamp
        old = op.load_predecessor(rt.p, rt, root)
        req = reviewed.request(rt.p, old, None)
        rt.create(rt.p["container"], reviewed.stamp_request(req, root))
        self.assertEqual(interrupted(rt, plan, "return", "late-create.json", after)[0], "crash")
        return self.loss_row(rt, plan, ("return", "late-create.json", after))

    def ready_publication(self, profile):
        import mandate
        import module_operation
        retry = self.enterContext(Pool(1))
        finish = self.enterContext(Pool(1))
        cells = 0
        result_file = "apply.result" if profile == "none" else "migrate.result"
        for cut in ("apply.review", result_file, "pointer", "signature"):
            for after in (False, True):
                with self.subTest(cut=cut, after=after):
                    case = fixture.ReleaseTest()
                    self.addCleanup(case.doCleanups)
                    case.setUp()
                    case.p.update(readyReturn=True, migration={"mode": "none", "rollbackCompatible": True},
                                  receiptSigning={"publicKey": {"path": str(case.root / "pub"), "sha256": "a"*64},
                                                  "privateKey": str(case.root / "key")})
                    case.p["configDelta"] = {"aliases": {next(iter(case.p["networks"])): ["reviewed"]}}
                    self.publication_profile(case, profile)
                    call, req = case.governed_dispatch()
                    stamp = call(0)["digest"]
                    plan = op.read(case.root / "1", "plan")["plan"]
                    req.update(phase="apply", digest=stamp)
                    save = module_operation.save
                    def publish(path, data, **kwargs):
                        name = "pointer" if path.name.endswith(".ready") else path.name
                        if name == cut and not after:
                            raise Crash()
                        save(path, data, **kwargs)
                        if name == cut and after:
                            raise Crash()
                    def loss(binding, directory, **kwargs):
                        if cut == "signature" and not after:
                            raise Crash()
                        attest_fixture(binding, directory, **kwargs)
                        if cut == "signature":
                            raise Crash()
                    with patch.object(module_operation.module_receipt, "signing_key"), \
                         patch.object(module_operation.module_receipt, "attest", loss), \
                         patch.object(module_operation, "save", publish), self.assertRaises(Crash):
                        stage = call(1)
                        if profile != "none":
                            self.assertEqual(stage["status"], "GATED", stage)
                            req.update(phase="migrate", digest=stage["digest"])
                            call(2)
                    req.update(phase="rollback", run="2", digest=stamp)
                    if cut != "apply.review":
                        self.check_spring_witnesses(case.root / stamp, profile)
                    before = json.dumps(case.rt.docs)
                    with self.assertRaises(mandate.Held):
                        call(0)
                    self.assertEqual(json.dumps(case.rt.docs), before)
                    def governed(fresh):
                        response, _ = approved_retry(fresh, stamp, "2", interrupt=False)
                        self.assertEqual(response["status"], "ROLLED_BACK", response)
                        return op.read(case.root / stamp, "return-receipt.json")
                    cells += self.loss_row(case.rt, plan, ("publication", profile, cut, after), governed)
                    result, rt = run_child(retry, approved_retry, case.rt, stamp, "2", interrupt=True)
                    self.assertEqual(result, "crash")
                    result, rt = run_child(finish, approved_retry, rt, stamp, "3", interrupt=False)
                    self.assertEqual(result["status"], "ROLLED_BACK", result)
                    self.oracle(rt, plan, op.read(case.root / stamp, "return-receipt.json"))

        print(f"D-080 publication ({profile}): 8 interruption boundaries, {cells} cases", flush=True)

    def check_losses(self, phase):
        cells = rows = 0
        with patch.object(os, "fsync"):
            points = self.interruption_points()[phase]
            for point in points:
                for after in (False, True):
                    rt, plan = self.case(database=True)
                    stamp = op.digest(plan)
                    if phase in ("return", "recycle"):
                        self.assertEqual(op.apply(rt.p, stamp, rt)["status"], "READY")
                    if phase == "recycle":
                        self.assertEqual(interrupted(rt, plan, "return", "restore-signal.json", True)[0], "crash")
                    if phase == "failed-apply":
                        rt.fault = "readiness"
                    action = "apply" if phase in ("apply", "failed-apply") else "return"
                    result, rt = interrupted(rt, plan, action, point, after)
                    self.assertEqual(result, "crash", (phase, point, after, result))
                    cells += self.loss_row(rt, plan, (phase, point, after))
                    rows += 1
        print(f"D-080 matrix: {rows} interruption boundaries, {cells} cases", flush=True)
