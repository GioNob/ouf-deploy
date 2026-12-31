"""First installation on the separate instance."""
from contextlib import ExitStack
from pathlib import Path
import unittest
from unittest.mock import patch

from test_module_release_generation import (OLD, PG, PASSWORD, application, boundaries, database_reader,
                                            flyway, generations, interruption, operation, provision)
from module_generation_matrix import interrupt as effect_cut, matrix, Reads


@matrix("install")
@matrix("install_dedicated")
@matrix("uninstall")
class FirstInstall(unittest.TestCase):
    def test_backup_before_migration_and_interrupted_return(self):
        from tools.module_release import generation, install_operation as install
        from tools.module_release.contract import digest
        from unittest.mock import Mock
        import tempfile
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            p = dict(generation=dict(previousWritablePaths=[]), dockerSocket="/fixture",
                     migration=dict(mode="spring-flyway"))
            dest = dict(postgresCid="a"*64, system="1", database="fresh", role="writer", databaseOid="42")
            plan = dict(generation=dict(destination=dest))
            operation.record(root, "plan.json", plan)
            proof = dict(mode="spring-flyway", historySha256=digest(["sql"]))
            calls = []
            def run(args, **kw):
                calls.append(args)
                if "pg_dump" in args:
                    kw["stdout"].write(b"PGDMPfixture")
                else:
                    self.assertIn("pg_restore", args)
                    self.assertEqual(kw["stdin"].read(), b"PGDMPfixture")
                return Mock(returncode=0)
            rt = Mock()
            rt.process.return_value = True
            signal = dict(generation="g")
            with patch.object(generation, "review", return_value=proof), patch("subprocess.run", side_effect=run):
                with patch("subprocess.run", return_value=Mock(returncode=1)), self.assertRaises(install.GateFailure):
                    install.prepare_signal(p, rt, root, Mock(), signal)
                self.assertFalse((root/"install-migration.json").exists())
                self.assertFalse((root/"before-migration.json").exists())
                rt.signal.assert_not_called()
                install.prepare_signal(p, rt, root, Mock(), signal)
                self.assertEqual(len(calls), 2)
                self.assertIn("--role=writer", calls[0])
                install.prepare_signal(p, rt, root, Mock(), signal)
                self.assertEqual(len(calls), 2)
                (root/"before-migration.dump").write_bytes(b"changed")
                with self.assertRaises(install.GateFailure):
                    install.prepare_signal(p, rt, root, Mock(), signal)
                rt.signal.assert_not_called()

    def test_transient_history(self):
        self.first_install("transient")

    def test_functions_before_and_after_receipt(self):
        self.first_install("functions")

    def test_transient_readiness(self):
        self.first_install("slow")

    def test_interrupted_adoption(self):
        for cut in ("install-intent", "install-return", "created", "parked", "unknown", "renamed", "late", "legacy"):
            with self.subTest(cut=cut):
                self.first_install("cancel-" + cut)

    def test_return_after_create(self):
        for cut in ("return-create", "return-create-foreign"):
            with self.subTest(cut=cut):
                self.first_install(cut)

    def test_exited_after_signal(self):
        self.first_install("exited")

    def test_first_install_from_absence(self):
        self.first_install("after-signal")

    def test_first_install_lost_create(self):
        for cut in ("uncertain", "lost-create", "before-signal", "before-gate", "rw"):
            with self.subTest(cut=cut):
                self.first_install(cut)

    def test_foreign_install_after_intent(self):
        self.first_install("foreign")

    def test_late_install_race(self):
        self.first_install("name-race")

    def test_first_install_effects(self):
        for name, when in boundaries(("create", "start")):
            with self.subTest(name=name, when=when):
                self.first_install(name + ":" + when)

    def test_first_install_journal(self):
        for marker in ("plan", "install-intent", "install-dispatch", "created", "start-intent", "started", "generation", "gate-run",
                       "install-migration", "signal-prepared", "signal", "signal-sent", "receipt", "park-intent", "parked"):
            with self.subTest(marker=marker):
                self.first_install(marker + ".json")

    def test_semantic_from_empty_and_existing_then_return(self):
        for origin in ("empty", "previous"):
            with self.subTest(origin=origin):
                self.first_install("semantic-"+origin)

    def test_semantic_bad_archive_stays_closed_and_returns(self):
        self.first_install("semantic-bad-backup")

    def test_restart_after_native_receipt(self):
        self.first_install("receipt.json", restart=True)

    def test_native_install_resumes_under_applied_gateway(self):
        self.first_install("resume")

    def resume_native(self, p, rt, install):
        import module_release
        import module_operation
        import mandate
        import store
        from test_gateway_release import Phases
        from test_platform_restart import Engine
        from tools.platform_restart import identity, profile
        from tools.site_profile import recovery

        root = Path(p["journal"])
        state = root/"state"
        state.mkdir()
        gateway = Phases()
        self.addCleanup(gateway.doCleanups)
        gateway.setUp()
        gateway.root = state
        module, name = p["module"], p["container"]
        cfg = dict(modules={module:p})
        store.save(root/"profile.json", cfg)
        req = dict(run="42", phase="plan", operation="module-install", module=module, commit="a"*40)
        req["digest"] = mandate.intent(req)
        store.begin_plan(state/"42")
        # Use the same package instance as the native database/Engine bench.
        with (install.public_output.scope(p), patch.object(module_release, "install_operation", install, create=True),
              patch.object(install, "engine", return_value=rt)):
            plan = module_operation.ModuleInstall(cfg, state, req).execute("a"*64)
            store.consume_approval(state/"42", "apply", 1)
            req.update(phase="apply", digest=plan["digest"])
            result = module_operation.ModuleInstall(cfg, state, req).execute("b"*64)
        self.assertEqual(result["status"], "READY")
        db = store.read(root/("bootstrap-"+p["generation"]["bootstrapSha256"])/"receipt.json")
        batch = dict(cfg, receipts={module:db}, instance=dict(dockerSocket=p["dockerSocket"]),
                     recovery=dict(reserveMiB=1, services={module:dict(name=name, memoryBytes=512<<20)}))
        doc = rt.inspect(result["receipt"]["cid"])
        engine = Engine(dict(levels=[dict(containers=[dict(containerName=name)])], governedElsewhere=[]))
        engine.rows[name].update(cid=doc["Id"], running=True, status="running", memory=512<<20)
        engine.release_launch = rt.inspect
        engine.install_frame = lambda cid: (cid, doc["Config"]["Labels"][install.LABEL],
                                            doc["Mounts"], doc["NetworkSettings"]["Networks"])
        engine.java_started = lambda *_: True
        def docker(cfg):
            engine.cfg = cfg
            return engine
        with (patch.object(recovery, "STATE", root/"platform"), patch.object(recovery, "Docker", docker),
              patch.object(recovery.install, "filehash", return_value="a"*64),
              patch.object(profile, "custody"), patch.object(profile, "private_dir"),
              patch.object(identity, "custody"), patch.object(identity, "maintenance_lock"),
              patch("os.sysconf", create=True, return_value=1<<20),
              patch("tools.platform_restart.controller.application_ready", return_value=True)):
            from tools.platform_restart.docker import GateHeld
            from unittest.mock import Mock
            request = gateway.plan()
            gateway.admin.on_write = Mock(side_effect=[RuntimeError("lost reply"), None])
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_WRITE_FAILED_RESTORED"):
                gateway.phase(request)
            self.assertIsNone(store.read(state/"gateway-head"))
            with self.assertRaises(recovery.GatewayWait):
                recovery.resume_modules(batch, state, roles={module})
            gateway.admin.on_write = lambda *_: None
            successor = gateway.new_plan_request("72")
            gateway.phase(dict(successor, phase="apply", digest=gateway.phase(successor)["digest"]))

            def unavailable(*args):
                raise GateHeld("PROCESS_UNAVAILABLE")
            engine.gate_state = unavailable
            with self.assertRaises(TimeoutError):
                recovery.resume_modules(batch, state, roles={module})
            for status in ("arming", "restarting", "armed"):
                engine.gate_state = lambda *_: (("generation-0", 22), status)
                with self.assertRaises(profile.Held if status == "armed" else TimeoutError):
                    recovery.resume_modules(batch, state, roles={module})
            engine.gate_state = lambda *_: (("generation-0", 22), "application")
            recovery.resume_modules(batch, state, roles={module})
            self.assertEqual(engine.changes, [])
            (root/plan["digest"]/"signal.json").unlink()
            with self.assertRaisesRegex(profile.Held, "RELEASE_JOURNAL_UNVERIFIED") as missing:
                recovery.resume_modules(batch, state, roles={module})
            self.assertEqual(missing.exception.missing, "signal.json")
            self.assertRegex(missing.exception.refused, r"^FileNotFoundError identity.py:[0-9]+$")

    def first_install(self, cut, boundary=None, *, restart=False):
        import test_module_install as first
        from tools.module_release import install_operation as install

        with generations() as (p, previous, facts, target, _), ExitStack() as effects:
            p["install"] = first.setup_profile(p["journal"])["install"]
            p["install"]["binds"] = []
            p["install"]["env"] = []
            p["networks"] = {"example-net": {"ipv4": "192.0.2.2", "aliases": ["example-service"]}}
            del p["oldImage"]
            p["migration"]["flyway"]["database"] = "fresh"
            if cut.startswith("semantic-"):
                from test_module_release import artifact
                from tools.module_release import contract
                from unittest.mock import Mock
                p["module"] = "semantic"
                p["gate"]["command"] = ["java", "-jar", "/app/app.jar"]
                db = p["migration"]["flyway"]
                db.update(schema="public", urlEnv="OUF_SEM_DB_URL", userEnv="OUF_SEM_DB_USER",
                          passwordEnv="OUF_SEM_DB_PASSWORD")
                db.pop("locations", None)
                p["generation"].update(previousWritablePaths=[] if cut == "semantic-empty" else ["/srv/old"],
                    environment={db["urlEnv"]:"jdbc:postgresql://nextpg/fresh", db["userEnv"]:"writer"})
                p["ci"].update(repository="fixture/ouf-semantic-registry", manifestSchema=contract.SEMANTIC_SCHEMA,
                               artifactPrefix="semantic-registry-governed-image")
                previous.blob = artifact(p, Path(p["inbox"]), qualifiedInCiOnly=True, targetApplyAuthorized=False,
                    humanBudgetGranted=False, releaseAcceptance=False,
                    flywayMigrations=[dict(name=f"V{i}__fixture.sql", sha256="d"*64) for i in (1,2)])
                def backup(args, **kw):
                    if "pg_dump" in args:
                        kw["stdout"].write(b"PGDMPfixture")
                        return Mock(returncode=0)
                    self.assertIn("pg_restore", args)
                    return Mock(returncode=int(cut == "semantic-bad-backup"))
                effects.enter_context(patch("subprocess.run", side_effect=backup))
            if cut == "resume":
                p["module"] = "onboarding"
                p["gate"]["command"] = ["java", "-jar", "/app/app.jar"]
                p["migration"]["flyway"].update(urlEnv="OUF_ONB_DB_URL", userEnv="OUF_ONB_DB_USER",
                                                 passwordEnv="OUF_ONB_DB_PASSWORD")
                p["generation"]["environment"] = dict(OUF_ONB_DB_URL="jdbc:postgresql://nextpg/fresh",
                                                       OUF_ONB_DB_USER="writer")
            provision(p, facts)
            if cut in ("functions", "resume"):
                p["readiness"]["functionsPath"] = "/actuator/health/functions"
            rt = first.Engine(p, previous.blob)
            pg = PG
            rt.docs[pg] = dict(Id=pg, State={"Running": True}, Name="/nextpg", NetworkSettings={"Networks": {
                "example-net": {"NetworkID": "1"*64, "IPAddress": "192.0.2.3"}}})
            signal = rt.signal

            def launch(cid):
                signal(cid)
                target.extend(flyway.reviewed_inventory(rt.inspect(cid), p["migration"]["flyway"]))
                facts["empty"] = False
                if p["module"] == "semantic":
                    facts["extensions"].update(pgcrypto="public", pg_trgm="public")
                elif p["module"] == "udp":
                    facts["extensions"]["pgcrypto"] = "ouf_udp"
                if not cut.endswith(".json") and ":" not in cut and cut not in ("transient", "slow", "functions", "resume"):
                    raise KeyboardInterrupt

            rt.signal = launch
            rt.cut = cut if cut in ("uncertain", "lost-create") else None
            if cut == "resume":
                p["resilience"] = dict(restart=True, memory=dict(limitBytes=512<<20, maxRamPercentage=70))
                probe = rt.probe
                rt.probe = lambda doc, path=None: probe(doc)
                return self.resume_native(p, rt, install)
            if cut == "rw":
                p["install"]["binds"] = first.setup_profile(p["journal"])["install"]["binds"]
                with patch.object(install.frame_spec, "bind_facts", return_value=({}, {"ino": 42})):
                    for inventory in (None, ["/srv/fixture"], ["/srv/fixture/data/index"]):
                        if inventory:
                            p["generation"]["previousWritablePaths"] = inventory
                        self.assertIn("SEPARATE_WRITABLE_PATHS", install.plan(p, rt)["reason"])
                    p["generation"]["previousWritablePaths"] = ["/srv/fixture/old"]
                    self.assertEqual(install.plan(p, rt)["status"], "PLANNED")
                return
            planned = install.plan(p, rt)
            self.assertEqual(planned["status"], "PLANNED", planned)
            self.assertIsNone(planned["plan"]["generation"]["origin"])
            stamp = planned["planSha256"]
            if cut == "semantic-bad-backup":
                result = install.apply(p, stamp, rt)
                self.assertEqual(result.get("rollback"), "ROLLED_BACK", result)
                self.assertNotIn("signal:1", rt.events)
                self.assertFalse(target)
                self.assertFalse(rt.docs[OLD]["State"]["Running"])
                return
            if boundary:
                row, when, returning = boundary
                command, phase, effect, expected, restored = row
                apply = lambda: install.apply(p, stamp, rt)
                rollback = lambda: install.rollback(p, stamp, rt)
                if command == "uninstall":
                    self.assertEqual(apply()["status"], "READY")
                if isinstance(when, Reads):
                    action = rollback if command == "uninstall" else apply
                    when.run(self, rt, Path(p["journal"]) / stamp, action, action, expected)
                    self.assertEqual(len(target), 2)
                    return
                with effect_cut(rt, Path(p["journal"]) / stamp, effect, when, phase), self.assertRaises(KeyboardInterrupt):
                    (rollback if command == "uninstall" else apply)()
                result = (rollback if returning else apply)()
                if when == "before" and effect == "create" and returning:
                    self.assertEqual(result.get("reason"), "CREATE_UNCERTAIN", result)
                    self.assertNotIn("create", rt.events)
                    return
                if returning or (when == "before" and effect == "signal"):
                    expected = restored
                self.assertEqual(result.get("rollback", result["status"]), expected, result)
                self.assertEqual(rt.events.count("create"), 1)
                self.assertLessEqual(rt.events.count("signal:1"), 1)
                if expected == restored:
                    self.assertFalse(rt.docs[OLD]["State"]["Running"])
                return
            if cut == "functions":
                up = (200, b'{"status":"UP"}')
                down = (200, b'{"status":"INVALID","secret":"private.example"}')
                for _ in range(2):
                    with patch.object(rt, "probe", side_effect=[up, down]*2) as probe:
                        result = install.apply(p, stamp, rt)
                        self.assertEqual(result["status"], "RETRY", result)
                        self.assertEqual(probe.call_count, 4)
                    with patch.object(rt, "probe", side_effect=[up, up]):
                        self.assertEqual(install.apply(p, stamp, rt)["status"], "READY")
                self.assertEqual(rt.events.count("signal:1"), 1)
                for file in (Path(p["journal"]) / stamp).glob("*.json"):
                    self.assertNotIn(b"private.example", file.read_bytes())
                return
            if cut == "slow":
                with patch.object(rt, "probe", return_value=(None, b"")):
                    result = install.apply(p, stamp, rt)
                self.assertEqual(result["status"], "RETRY", result)
                self.assertEqual(install.apply(p, stamp, rt)["status"], "READY")
                self.assertEqual(rt.events.count("signal:1"), 1)
                return
            if cut == "transient":
                with patch.object(flyway, "observe", side_effect=TimeoutError):
                    result = install.apply(p, stamp, rt)
                self.assertEqual(result["status"], "RETRY", result)
                self.assertEqual(install.apply(p, stamp, rt)["status"], "READY")
                self.assertEqual(len(target), 2)
                return
            if cut.startswith("cancel-"):
                # Interrupting rt.create models an unknown reply, not the gap before dispatch.
                # Only the latter can close on verified absence. Return never issues CREATE.
                marker = cut.removeprefix("cancel-")
                root = Path(p["journal"]) / stamp
                original = operation.record
                def stop_after(name):
                    def write(folder, file, value):
                        original(folder, file, value)
                        if file == name + ".json":
                            raise KeyboardInterrupt
                    return patch.object(operation, "record", side_effect=write)
                create = rt.create
                with patch.object(rt, "create", side_effect=KeyboardInterrupt) as send:
                    if marker == "late":
                        with self.assertRaises(KeyboardInterrupt):
                            install.apply(p, stamp, rt)
                        with patch.object(rt, "pause") as pause:
                            self.assertEqual(install.rollback(p, stamp, rt)["reason"], "CREATE_UNCERTAIN")
                            self.assertEqual(pause.call_count, p["readiness"]["attempts"] - 1)
                        self.assertEqual(install.apply(p, stamp, rt)["reason"], "CREATE_UNCERTAIN")
                        send.assert_called_once()
                        create(*send.call_args.args)
                        self.assertEqual(install.apply(p, stamp, rt)["status"], "ROLLED_BACK")
                        send.assert_called_once()
                        return
                    with stop_after("install-intent"), self.assertRaises(KeyboardInterrupt):
                        install.apply(p, stamp, rt)
                    if marker == "legacy":
                        claim = operation.read(root, "install-intent.json")
                        del claim["dispatch"]
                        (root/"install-intent.json").unlink()
                        original(root, "install-intent.json", claim)
                        self.assertEqual(install.rollback(p, stamp, rt)["reason"], "CREATE_UNCERTAIN")
                        self.assertEqual(install.apply(p, stamp, rt)["reason"], "CREATE_UNCERTAIN")
                        self.assertFalse((root/"parked.json").exists())
                        send.assert_not_called()
                        return
                    if marker == "unknown":
                        with patch.object(rt, "owned_containers", side_effect=TimeoutError):
                            self.assertEqual(install.rollback(p, stamp, rt)["status"], "RETRY")
                    elif marker == "renamed":
                        with patch.object(rt, "owned_containers", return_value={OLD}):
                            self.assertEqual(install.rollback(p, stamp, rt)["reason"], "INSTALL_OWNER_CHANGED")
                    elif marker != "install-intent":
                        with stop_after(marker), self.assertRaises(KeyboardInterrupt):
                            install.rollback(p, stamp, rt)
                    resume = install.rollback if marker == "install-intent" else install.apply
                    result = resume(p, stamp, rt)
                    self.assertEqual(result, dict(status="ROLLED_BACK", cid=None, planSha256=stamp))
                    self.assertEqual(operation.read(root, "created.json"), dict(cid=None, status="NOT_DISPATCHED"))
                    self.assertEqual(operation.read(root, "parked.json"), result)
                    self.assertEqual(install.rollback(p, stamp, rt), result)
                    self.assertEqual(install.apply(p, stamp, rt), result)
                    self.assertNotEqual(install.plan(p, rt)["planSha256"], stamp)
                    send.assert_not_called()
                return
            if ":" in cut:
                name, when = cut.split(":")
                action = lambda: install.apply(p, stamp, rt)
                with patch.object(rt, name, side_effect=interruption(getattr(rt, name), when)), self.assertRaises(KeyboardInterrupt):
                    action()
                final = action()
                self.assertEqual(final["status"], "READY", final)
                self.assertEqual(action(), final)
                self.assertEqual(rt.events.count("create"), 1)
                self.assertEqual(rt.events.count("gate:1"), 1)
                return
            if cut.endswith(".json"):
                original = operation.record
                def interrupt(directory, name, data):
                    original(directory, name, data)
                    if name == cut:
                        raise KeyboardInterrupt

                action = lambda: install.apply(p, stamp, rt)
                if cut in ("park-intent.json", "parked.json"):
                    self.assertEqual(action()["status"], "READY")
                    action = lambda: install.rollback(p, stamp, rt)
                with patch.object(operation, "record", side_effect=interrupt), patch.object(
                        install, "record", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
                    action()
                if restart:
                    root = Path(p["journal"])/stamp
                    receipt = operation.read(root, "receipt.json")
                    current = rt.docs[receipt["cid"]]
                    current["State"].update(StartedAt="restarted", Pid=333)
                    current["NetworkSettings"]["SandboxID"] = "new"
                    current["NetworkSettings"]["Networks"]["example-net"]["EndpointID"] = "new"
                    with patch.object(install, "RESTART_RECEIPTS", root), patch.object(install, "restart_custody"):
                        self.assertEqual(action()["reason"], "GENERATION_CHANGED")
                        operation.record(root, "restart-"+stamp+".json", dict(
                            cid=current["Id"], planSha256=stamp, startedAt="restarted", pid=333))
                        self.assertEqual(action(), receipt)
                        with patch.dict(current["Config"], Cmd=["other"]):
                            self.assertEqual(action()["status"], "HELD")
                    self.assertEqual(rt.events.count("signal:1"), 1)
                    self.assertEqual(rt.events.count("create"), 1)
                    return
                final = action()
                if cut in ("signal.json", "park-intent.json", "parked.json"):
                    self.assertEqual(final.get("rollback", final["status"]), "ROLLED_BACK", final)
                else:
                    self.assertEqual(final["status"], "READY", final)
                self.assertLessEqual(rt.events.count("create"), 1)
                return
            if cut.startswith("return-create"):
                with patch.object(rt, "create", side_effect=interruption(rt.create, "after")), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                self.assertFalse((Path(p["journal"]) / stamp / "created.json").exists())
                if cut.endswith("foreign"):
                    rt.docs[OLD]["Config"]["Labels"][install.LABEL] = "foreign"
                    self.assertEqual(install.rollback(p, stamp, rt)["reason"], "INSTALL_OWNER_CHANGED")
                    self.assertFalse((Path(p["journal"]) / stamp / "created.json").exists())
                    return
                with patch.object(rt, "create", side_effect=AssertionError):
                    result = install.rollback(p, stamp, rt)
                    self.assertEqual(result["status"], "ROLLED_BACK", result)
                    self.assertEqual(install.apply(p, stamp, rt), result)
                self.assertFalse(rt.docs[OLD]["NetworkSettings"]["Networks"])
                return
            if cut == "foreign":
                create = rt.create
                with patch.object(rt, "create", side_effect=interruption(create, "after")), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                rt.docs[OLD]["Config"]["Labels"][install.LABEL] = "unrelated"
                self.assertEqual(install.apply(p, stamp, rt).get("reason"), "INSTALL_OWNER_CHANGED")
                self.assertNotIn("gate:1", rt.events)
                return
            if cut == "name-race":
                action = lambda: install.apply(p, stamp, rt)
                with patch.object(rt, "create", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    action()
                self.assertEqual(install.plan(p, rt, resume=stamp), planned)
                create = rt.create
                def conflict(name, req):
                    create(name, req)
                    raise operation.Held("ENGINE_REQUEST_FAILED")
                with patch.object(rt, "create", side_effect=conflict), self.assertRaises(KeyboardInterrupt):
                    action()
                self.assertEqual(action()["status"], "READY")
                self.assertEqual(rt.events.count("create"), 1)
                return
            if cut == "uncertain":
                absent = install.apply(p, stamp, rt)
                self.assertEqual(absent["reason"], "CREATE_UNCERTAIN", absent)
                self.assertFalse((Path(p["journal"]) / stamp / "parked.json").exists())
                self.assertEqual(absent, install.apply(p, stamp, rt))
                self.assertEqual(rt.events.count("create"), 2)
                rt.cut = None
                # Simulate the pending daemon request finishing after both calls.
                body = operation.read(Path(p["journal"]) / stamp, "plan.json")
                req = install.approved_request(p, p["ci"]["imageId"], rt.image_defaults(p["ci"]["imageId"]),
                    {n: dict(net, aliases=[], ips=[]) for n, net in body["preconditions"]["networks"].items()})
                req["Labels"][install.LABEL] = stamp
                rt.create(p["container"], req)
                with patch.object(rt, "create", side_effect=AssertionError), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                self.assertEqual(install.apply(p, stamp, rt)["status"], "READY")
                return
            if cut in ("before-signal", "before-gate"):
                stop_at = "prepare_signal" if cut == "before-signal" else "park_proof"
                with patch.object(install, stop_at, side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                rt.docs[OLD]["State"].update(Status="exited", Running=False, Pid=0)
                final = install.apply(p, stamp, rt)
                self.assertEqual(final["status"], "ROLLED_BACK", final)
                self.assertFalse(target)
                return
            with self.assertRaises(KeyboardInterrupt):
                self.fail(install.apply(p, stamp, rt))
            self.assertEqual(rt.events.count("create"), 1)
            if cut == "exited":
                target.pop()
                rt.docs[OLD]["State"].update(Status="exited", Running=False, Pid=0)
                rt.docs[OLD]["NetworkSettings"]["Networks"]["example-net"].update(
                    IPAddress="", EndpointID="", NetworkID="")
                final = install.apply(p, stamp, rt)
                self.assertEqual(final["status"], "ROLLED_BACK", final)
                self.assertEqual(len(target), 1)
                return
            ready = install.apply(p, stamp, rt)
            self.assertEqual(ready["status"], "READY", ready)
            self.assertEqual(install.apply(p, stamp, rt), ready)
            self.assertEqual(install.rollback(p, stamp, rt)["status"], "ROLLED_BACK")
            self.assertEqual(len(target), 2)
            self.assertFalse(rt.docs[OLD]["State"]["Running"])

    def test_first_mcp_install_does_not_repeat_migration(self):
        self.first_mcp_install()

    def test_mcp_transaction_lost_before_and_after_commit(self):
        self.first_mcp_install(atomic=True)

    def first_mcp_install(self, trial=None, *, atomic=False):
        import test_module_install as first
        import test_module_release_mcp as mcp
        from tools.module_release import install_operation as install
        from tools.module_release.contract import digest

        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        p = case.p
        del p["oldImage"]
        p["install"] = first.setup_profile(p["journal"])["install"]
        p["install"]["binds"] = []
        p["networks"] = {"example-net": {"ipv4": "192.0.2.2", "aliases": ["example-service"]}}
        key = p["migration"]["database"]["urlEnv"]
        p["generation"] = dict(mode="new", database="fresh", role="writer", observer="observer",
                               environment={key: "postgresql://writer@nextpg/fresh"})
        target = dict(databaseOid="43", tables=True, history=[], schema=["new table"])
        rt = first.Engine(p, case.rt.blob)
        defaults = {}
        p["readiness"]["functionsPath"] = None
        operation.package(p, image_defaults=defaults)
        rt.image_defaults = lambda image: defaults
        pg = PG
        rt.docs[pg] = dict(Id=pg, State={"Running": True}, Name="/nextpg", NetworkSettings={"Networks": {
            "example-net": {"NetworkID": "1"*64, "IPAddress": "192.0.2.3"}}})
        rt.database = lambda doc, binding=None: target
        p["migration"]["database"]["version"] = 0
        p["migration"].update(mode="dedicated", rollbackCompatible=False,
                              migrations=[dict(version=1, checksum="a"*64)],
                              command=["/usr/local/bin/ouf-mcp", "migrate"],
                              targetSchemaSha256=digest([digest("new table")]))
        facts = dict(system="123", databaseOid="43", roleOid="71", empty=True,
                     exclusive=True)

        provision(p, facts)

        def migrate(cid, command):
            rt.events.append("migrate")
            facts["empty"] = False
            target["history"] = [[1, "a"*64, "UTC"]]
            if trial is None:
                raise KeyboardInterrupt

        rt.migrate = migrate
        if atomic:
            p["migration"]["sqlDirectory"] = str(case.root)
            self.enterContext(patch("tools.module_release.bootstrap.mcp_scripts", return_value=["SELECT 1;"]))

            def transaction(*args):
                if "aborted" not in rt.events:
                    rt.events.append("aborted")
                    return False
                migrate(None, None)

            self.enterContext(patch("tools.module_release.bootstrap.migrate_empty", side_effect=transaction))
            rt.migrate = lambda *args: self.fail("unexpected native dispatch")
        with patch("tools.module_release.postgres.generation_facts", side_effect=database_reader(facts)), patch(
                "tools.module_release.postgres.application_identity", side_effect=application):
            planned = install.plan(p, rt)
            self.assertEqual(planned["status"], "PLANNED", planned)
            stamp = planned["planSha256"]
            if trial:
                action = lambda: install.apply(p, stamp, rt)
                trial.run(self, rt, Path(p["journal"]) / stamp, action, action, "READY")
                self.assertEqual(rt.events.count("migrate"), 1)
                return
            if atomic:
                result = install.apply(p, stamp, rt)
                self.assertEqual(result["status"], "RETRY", result)
                self.assertTrue(facts["empty"])
            with self.assertRaises(KeyboardInterrupt):
                self.fail(install.apply(p, stamp, rt))
            ready = install.apply(p, stamp, rt)
            self.assertEqual(ready["status"], "READY", ready)
            self.assertEqual(rt.events.count("migrate"), 1)
            self.assertEqual(install.rollback(p, stamp, rt)["status"], "ROLLED_BACK")
            for path in (Path(p["journal"]) / stamp).glob("*.json"):
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())
