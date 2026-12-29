"""D-229, local observations and A2 journals only. No engine or system manager."""
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid
import zipfile

from test_platform_restart import Clock, Controller, Engine, configuration
from tools.module_release import supervised_gate
from tools.platform_restart import identity, install, profile, recovery
from tools.site_profile import recovery as site
from tools.site_profile import window


class Recovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = self.cfg = configuration()
        cfg.update(receipts=str(self.root), incidents=str(self.root))
        self.engine = engine = Engine(cfg)
        self.names = [level["containers"][0]["containerName"] for level in cfg["levels"]]
        for row in engine.rows.values():
            row["memory"] = 512 << 20
        cfg["generation"] = dict(active={n:engine.rows[n]["cid"] for n in self.names},
                                 retained={n:engine.rows[n]["cid"] for n in cfg["governedElsewhere"]})
        cfg["recovery"] = dict(reserveMiB=512, memoryBytes=dict.fromkeys(self.names, 512 << 20))
        self.clock = clock = Clock()
        self.ctl = Controller(cfg, "a"*64, engine, clock=lambda:clock.now, sleep=clock.sleep, tcp=lambda *_:True)
        self.enterContext(patch.object(recovery.os, "sysconf", create=True,
                                       side_effect=lambda key:4096 if key == "SC_PAGE_SIZE" else 1 << 19))

    def test_waiting_start_cannot_clear_a_later_stop(self):
        marker = self.root/"stopped"
        recovery.request_stop(self.root).replace(marker)
        previous = marker.stat()
        recovery.request_stop(self.root).replace(marker)
        recovery.resume_after_stop(self.root, previous)
        self.assertTrue(recovery.stopping(self.root))
        recovery.resume_after_stop(self.root, marker.stat())
        self.assertFalse(recovery.stopping(self.root))

    def test_stop_preempts_a_blocked_boot(self):
        self.engine.rows[self.names[0]]["health"] = "starting"
        def stop(delay):
            recovery.request_stop(self.root)
            self.clock.sleep(delay)
            self.assertLess(self.clock.now, 1)
        self.ctl.sleep = stop
        result = self.ctl.run("boot", "start", boot_id=str(uuid.uuid4()))
        self.assertEqual(result["reason"], "STOP_REQUESTED")
        self.assertEqual(self.engine.changes, [("start", self.names[0])])
        self.assertTrue(recovery.stopping(self.root))
        self.assertEqual(self.ctl.run("boot", "start", boot_id=str(uuid.uuid4()))["reason"], "STOP_REQUESTED")

    def test_fault_is_finite_and_never_stops_healthy_peers(self):
        self.engine.rows[self.names[1]]["health"] = "starting"
        def wait(delay):
            self.clock.sleep(delay)
            self.assertLess(self.clock.now, 1000)
        self.ctl.sleep = wait
        result = self.ctl.run("boot", "start", boot_id=str(uuid.uuid4()))
        self.assertEqual(result["status"], "HELD")
        self.assertTrue(list(self.root.glob("incident-*.json")))
        self.assertTrue(self.engine.rows[self.names[0]]["running"])
        self.assertFalse(any(action == "stop" for action, name in self.engine.changes))

    def test_loaded_old_launcher_or_return_blocks_finish(self):
        work = self.root/"guard-retirement"
        work.mkdir()
        proposal = dict(detachPredecessor=True, sourceIds={"semantic":"a"*64})
        saved = dict(evidence=dict(window=window.digest(proposal), source=dict(semantic=dict(cid="a"*64))))
        (work/"backup.json").write_text(json.dumps(saved))
        (work/"detached.json").write_text(json.dumps(dict(plan=window.digest(saved))))
        with patch.object(install, "systemctl", return_value="enabled") as ctl:
            with self.assertRaisesRegex(ValueError, "LAUNCHER"):
                site.check_handoff(self.root, proposal)
            ctl.side_effect = lambda *args: dict(UnitFileState="disabled", ActiveState="inactive",
                                                MainPID="0", ControlPID="0")[args[3]]
            site.check_handoff(self.root, proposal)
            (work/"returning.json").touch()
            with self.assertRaisesRegex(ValueError, "RETURN"):
                site.check_handoff(self.root, proposal)

    def test_restart_witness_is_written_before_signal(self):
        name = self.names[0]
        member = self.ctl.members[name]
        member["gate"] = dict(identity=dict(source="module-install"))
        self.ctl.gates = {name:{}}
        cid = self.engine.rows[name]["cid"]
        stamp = "b"*64
        step = dict(containerName=name, observation=dict(cid=cid, startedAt="before"),
                    release=dict(planSha256=stamp))
        self.engine.gate_state = Mock(return_value=(("after", 170), "armed"))
        def signal(*args, **kw):
            witness = json.loads((self.root/("restart-"+stamp+".json")).read_bytes())
            self.assertEqual(witness, dict(cid=cid, planSha256=stamp, startedAt="after", pid=170))
        self.engine.command = Mock(side_effect=signal)
        self.ctl.open_gate(step, member, "start", 9, {})
        self.engine.command.assert_called_once()

    def test_idle_and_interrupted_replacement_never_start(self):
        self.engine.rows[self.names[0]]["cid"] = "b"*64
        result = self.ctl.run("boot", "start", boot_id=str(uuid.uuid4()))
        self.assertEqual(result["reason"], "GENERATION_CID_DRIFT")
        self.assertEqual(self.engine.changes, [])
        with patch.object(identity, "release_locks", side_effect=identity.OpenTransaction("forward-stage")):
            result = self.ctl.run("boot", "start", boot_id=str(uuid.uuid4()))
        self.assertEqual(result["reason"], "RELEASE_TRANSACTION_OPEN")
        self.assertEqual(self.engine.changes, [])

    def test_cold_boot_in_order_once_and_retained_never(self):
        boot = str(uuid.uuid4())
        self.assertEqual(self.ctl.run("boot","start",boot_id=boot)["status"], "SUCCEEDED")
        self.assertEqual(self.ctl.run("boot","start",boot_id=boot)["reason"], "BOOT_ALREADY_ATTEMPTED")
        self.assertEqual(self.engine.changes, [("start", n) for n in self.names])

    def test_restart_semantic_ignores_absent_or_broken_old_guard(self):
        docker = Mock(cfg={"dockerSocket":"/fixture", "recovery":{}})
        cmd = ["java", "-jar", "/app/app.jar"]
        gate = dict(entrypoint=supervised_gate.ENTRY, identity=dict(
            source="module-install", module="semantic", executorRoot=str(self.root)))
        row = dict(cid="b"*64)
        docker.release_launch.return_value = dict(Id=row["cid"], Name="/fixture", Image="sha256:"+"a"*64,
                                                  Config=dict(Entrypoint=gate["entrypoint"], Cmd=cmd))
        policy = dict(modules=dict(semantic=dict(dockerSocket="/fixture")))
        with patch.object(identity, "custody"), patch.object(identity, "read_head", return_value={"status":"APPLIED"}), \
                patch.object(identity, "read", return_value=policy), \
                patch.object(identity, "install_gate", return_value=(gate["entrypoint"], cmd)) as ordinary, \
                patch.object(identity, "semantic_gate", side_effect=AssertionError("legacy gate accessed")):
            for failure in (FileNotFoundError, ValueError):
                with self.subTest(failure=failure), patch("tools.semantic_lease_kernel_migration.boot_dispatcher.sealed_receipt",
                                                        side_effect=failure) as guard:
                    result = identity.resolve(gate, "fixture", row, docker, {})
                    self.assertEqual(result["command"], cmd)
                    guard.assert_not_called()
            self.assertEqual(ordinary.call_count, 2)

    def test_memory_reserve_and_docker_policy(self):
        self.cfg["recovery"]["reserveMiB"] += 1
        self.assertEqual(self.ctl.run("boot","start",boot_id=str(uuid.uuid4()))["reason"], "HOST_MEMORY_INSUFFICIENT")
        self.cfg["recovery"]["reserveMiB"] -= 1
        for name in [self.names[0], self.cfg["governedElsewhere"][0]]:
            self.engine.rows[name]["restartPolicy"]["name"] = "always"
            self.assertEqual(self.ctl.run("boot","start",boot_id=str(uuid.uuid4()))["status"], "HELD")
            self.engine.rows[name]["restartPolicy"]["name"] = "no"
        self.engine.rows[self.names[1]]["memory"] = 0
        self.assertEqual(self.ctl.run("boot","start",boot_id=str(uuid.uuid4()))["reason"], "MEMORY_LIMIT_DRIFT")
        self.assertEqual(self.engine.changes, [])

    def test_external_exit_oom_and_stop(self):
        name = self.names[0]
        self.engine._command = Mock()
        end = "2026-01-01T00:00:00.123456789Z"
        now = 1767225620
        stopped = dict(status="fermo", process=None, failed=True, oom=True, end=end)
        with patch.object(recovery, "sample", return_value=stopped):
            for events in ("die\nstop\n", "", "destroy\n"):
                self.engine._command.return_value = events
                self.assertFalse(recovery.recover(self.ctl, name, end, now))
            self.assertEqual(self.engine.changes, [])
            self.engine._command.return_value = "oom\ndie\n"
            self.assertTrue(recovery.recover(self.ctl, name, end, now))
            self.assertEqual(self.engine.changes, [("start", name)])

    def test_clean_exit_and_manual_stop_disable_recovery(self):
        state = dict(services={})
        with patch.object(recovery, "observations", return_value={}), \
                patch.object(recovery, "sample", return_value=dict(process=None, status="fermo", failed=False)), \
                patch.object(recovery, "recover") as restart, patch.object(recovery, "save") as save:
            recovery.tick(self.ctl, state, 10)
            recovery.monitor(self.ctl, "stop", "boot")
            self.assertFalse(save.call_args.args[1]["enabled"])
            recovery.monitor(self.ctl, "watch", "boot")
            restart.assert_not_called()

    def test_observe_only_active_and_no_argv_for_external_services(self):
        def inspect(*args):
            self.assertNotIn(".Config.", args[4])
            return "\n".join(json.dumps([cid,"/"+name,"running","start",32,0,False,"","no"])
                             for name, cid in self.cfg["generation"]["active"].items())
        self.engine.command = Mock(side_effect=inspect)
        state = dict(services={})
        recovery.tick(self.ctl, state, 10)
        self.assertEqual(self.engine.command.call_count, 1)
        self.assertEqual(set(state["services"]), set(self.names))
        self.assertEqual(set(self.engine.command.call_args.args[5:]), set(self.cfg["generation"]["active"].values()))
        self.assertTrue(all(row["status"] == "in esecuzione" for row in state["services"].values()))

    def test_restart_history_oom_and_loop(self):
        row = dict(count=0, recent=[])
        data = dict(enabled=True, services=dict(udp=row))
        for n in range(4):
            recovery.transition(row, dict(process=str(n), status="in esecuzione"), n*10)
            if n == 0:
                recovery.transition(row, dict(process=None, status="fermo", oom=True), 2)
        text = " ".join(recovery.describe(data))
        self.assertIn("ALLARME", text)
        self.assertIn("ripartenze 3", text)
        self.assertIn("memoria esaurita", text)
        recovery.transition(row, dict(process="3", status="in esecuzione"), 360)
        self.assertNotIn("ALLARME", " ".join(recovery.describe(data)))

    def test_derived_approval_requires_the_parent_and_the_same_plan(self):
        run, parent = self.root/"42", self.root/"25"
        req = dict(run="42", windowRun="25", module="udp", phase="apply", digest="b"*64, commit="c"*40)
        request = dict(operation="d213-databases", run="25", commit=req["commit"])
        proposal = dict(request=request, batchSha256="a"*64)
        db = dict(status="CREATED")
        digest = identity.digest
        records = dict(batchSha256="a"*64, bootstrapReceipts={"udp":db})
        claim = dict(run="42", window=digest(proposal), databases=digest(records),
                     intent=digest({k:v for k,v in req.items() if k not in ("phase","digest")}))
        plan = dict(module="udp", generation=dict(destination=dict(bootstrapReceiptSha256=digest(db))))
        data = {self.root/"d213-active":dict(run="25", digest=digest(proposal)),
                parent/"plan":proposal, run/"approvals":[], parent/"approvals":["apply"],
                parent/"apply.review":dict(request=dict(request,phase="apply",digest=digest(proposal))),
                parent/"udp.run":claim, parent/"bootstrap.result":records,
                parent/"udp.plan":dict(run="42", digest=req["digest"])}
        with patch.object(identity, "read", side_effect=data.__getitem__):
            args = self.root, run, req, plan, req["digest"], digest(dict(claim=claim,request=req))
            self.assertTrue(identity.install_approval(*args))
            data[parent/"udp.plan"]["run"] = "43"
            self.assertFalse(identity.install_approval(*args))

    def test_generated_profile_and_one_inventory_for_manual_and_boot(self):
        roles = [r for group in profile.ORDER for r in group]
        services = {r:dict(name=r, memoryBytes=64<<20, port=443, network="apps") for r in roles}
        modules = {r:dict(container=r, journal="/srv/new", resilience=dict(restart=True),
                          readiness=dict(port=8080,path="/ready",acceptStatus=[200]))
                   for r in profile.GATED}
        prior = {"old-"+r for r in modules} | {"old-pg"}
        rows = {r:dict(name=r, cid=f"{i:064x}", running=r not in prior, restarting=False,
                       restartPolicy=dict(name="no"), memory=64<<20)
                for i,r in enumerate(sorted(set(roles) | prior),1)}
        batch = dict(status="CREATED", ontopia=dict(phase="ACKED"), modules=modules,
                     recovery=dict(reserveMiB=512, services=services),
                     instance=dict(container="postgres", dockerSocket="/run/docker.sock"),
                     instanceReceipt=dict(postgresCid=rows["postgres"]["cid"]),
                     origin=dict(sourceCid=rows["old-pg"]["cid"],
                                 modules={r:dict(container="old-"+r) for r in modules}))
        engine = Mock()
        evidence = dict(source={r:rows["old-"+r] for r in modules})
        self.enterContext(patch.object(window, "load", side_effect=lambda path:
            dict(run="25") if path.name == "d213-active" else dict(evidence=evidence)))
        engine.inventory.return_value = list(rows.values())
        engine.inspect.return_value = rows["old-pg"]
        self.enterContext(patch.object(window, "install_receipt", side_effect=lambda b,s,m:rows[m]))
        self.enterContext(patch.object(window, "window", return_value=dict(steps=[dict(done=True)]*3)))
        cfg = site.compile_profile(batch, Path("/opt/a2/state"), dict(path="/usr/bin/docker", sha256="a"*64),
                                   lambda _:engine)
        items = [m for level in cfg["levels"] for m in level["containers"]]
        self.assertEqual([m["containerName"] for m in items], roles)
        self.assertEqual([m["gate"]["entrypoint"] for m in items if "gate" in m], [supervised_gate.ENTRY]*5)
        self.assertEqual(set(cfg["generation"]["retained"]), prior)
        self.assertEqual(set(cfg["governedElsewhere"]), prior)
        self.assertTrue(all(m["gate"]["identity"]["source"] == "module-install" for m in items if "gate" in m))
        engine.inspect.side_effect = AssertionError("no predecessor or guard")
        batch["origin"] = {}
        empty = site.compile_profile(batch, Path("/opt/a2/state"), cfg["docker"], lambda _:engine)
        self.assertEqual(empty["generation"]["retained"], {})
        self.assertIn("platform_restart/recovery.py", zipfile.ZipFile(io.BytesIO(install.archive(recovery=True))).namelist())

    def test_only_successful_start_receipt_goes_to_enable(self):
        meta = dict(systemctl="/bin/systemctl")
        start = dict(status="SUCCEEDED", receipt="apply-"+"a"*32+".json")
        args = SimpleNamespace()
        with patch.object(window, "load", return_value=meta), patch.object(site,"launchers",return_value={}), \
                patch.object(install,"systemctl",side_effect=["", "", "enabled", "active"]) as system, \
                patch.object(install,"administer") as enable, \
                patch.object(site.subprocess,"check_output",return_value=json.dumps(start)):
            site.activate(args, "a"*40)
            enable.assert_called_once_with(args, site.DEST, "a"*40)
            self.assertEqual((args.mode, args.receipt), ("enable", start["receipt"]))
            system.assert_any_call(meta["systemctl"],"enable","--now","ouf-guardian.timer")

    def test_failed_first_start_never_enables(self):
        meta = dict(systemctl="/bin/systemctl", python="/usr/bin/python3", receipts="/a", incidents="/b",
                    checksum="/usr/bin/sha256sum", profileSha256="b"*64)
        files = site.launchers(meta)
        for cmd in ("ouf-accendi","ouf-spegni","ouf-stato"):
            self.assertIn(meta["profileSha256"].encode(), files[site.COMMANDS/cmd])
        with patch.object(window, "load", return_value=meta), patch.object(site,"launchers",return_value={}), \
                patch.object(install,"systemctl") as system, patch.object(install,"administer") as enable, \
                patch.object(site.subprocess,"check_output",return_value=json.dumps(dict(status="HELD"))):
            with self.assertRaisesRegex(profile.Held, "START_RECEIPT_REQUIRED"):
                site.activate(SimpleNamespace(), "a"*40)
            enable.assert_not_called()
            system.assert_called_once_with(meta["systemctl"],"daemon-reload")
