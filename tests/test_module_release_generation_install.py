"""First installation on the separate instance."""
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
    def test_transient_history(self):
        self.first_install("transient")

    def test_functions_before_and_after_receipt(self):
        self.first_install("functions")

    def test_transient_readiness(self):
        self.first_install("slow")

    def test_interrupted_adoption(self):
        self.first_install("adopt")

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
        for marker in ("plan", "install-intent", "created", "start-intent", "generation", "gate-run",
                       "install-migration", "signal-prepared", "signal", "signal-sent", "receipt", "park-intent", "parked"):
            with self.subTest(marker=marker):
                self.first_install(marker + ".json")

    def first_install(self, cut, boundary=None):
        import test_module_install as first
        from tools.module_release import install_operation as install

        with generations() as (p, previous, facts, target, _):
            p["install"] = first.setup_profile(p["journal"])["install"]
            p["install"]["binds"] = []
            p["install"]["env"] = []
            p["networks"] = {"example-net": {"ipv4": "192.0.2.2", "aliases": ["example-service"]}}
            del p["oldImage"]
            p["migration"]["flyway"]["database"] = "fresh"
            provision(p, facts)
            if cut == "functions":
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
                facts["extensions"]["pgcrypto"] = "ouf_udp"
                if not cut.endswith(".json") and ":" not in cut and cut not in ("transient", "slow", "functions"):
                    raise KeyboardInterrupt

            rt.signal = launch
            rt.cut = cut if cut in ("uncertain", "lost-create") else None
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
            if cut == "adopt":
                with patch.object(rt, "create", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    install.apply(p, stamp, rt)
                with patch.object(rt, "pause") as pause:
                    self.assertEqual(install.rollback(p, stamp, rt)["reason"], "CREATE_UNCERTAIN")
                    self.assertEqual(pause.call_count, p["readiness"]["attempts"] - 1)
                with patch.object(rt, "create", side_effect=AssertionError) as create:
                    self.assertEqual(install.apply(p, stamp, rt)["reason"], "CREATE_UNCERTAIN")
                    create.assert_not_called()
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
