"""D-229, local observations and A2 journals only. No engine or system manager."""
import io
import json
import os
import subprocess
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

    def test_read_only_status_retries_only_contention(self):
        import runpy
        import sys
        from contextlib import redirect_stdout
        script = Path(__file__).resolve().parents[1]/"scripts/platform-restart.py"
        with patch.object(sys, "path", sys.path.copy()):
            main = runpy.run_path(str(script))["main"]
        argv = [str(script), "status", "--profile", "site", "--profile-sha256", "a"*64,
                "--receipts", "state", "--incidents", "incidents"]
        with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output, \
                patch("time.sleep") as pause:
            for results, code in (([BlockingIOError(), 0], 0), ([BlockingIOError(), 1], 1),
                                  ([BlockingIOError()]*9, 75), ([1], 1)):
                execute = Mock(side_effect=results)
                with patch.dict(main.__globals__, execute=execute):
                    self.assertEqual(main(), code)
                self.assertEqual(execute.call_count, len(results))
            self.assertIn("ATTESA", output.getvalue())
            self.assertEqual(pause.call_count, 10)

    def test_power_cut_after_each_stop_effect(self):
        for count in range(len(self.names) + 1):
            with self.subTest(stopped=count):
                self.assertEqual(self.ctl.run("boot","start",boot_id=str(uuid.uuid4()))["status"],"SUCCEEDED")
                marker = recovery.request_stop(self.root)
                plan = self.ctl.run("plan","stop")
                marker = recovery.begin_stop(marker)
                self.engine.changes.clear()
                change = self.engine.change
                def cut(*args):
                    if len(self.engine.changes) == count:
                        raise InterruptedError
                    change(*args)
                with patch.object(self.engine,"change",side_effect=cut):
                    self.ctl.run("apply","stop",plan["planSha256"])
                self.assertEqual(len(self.engine.changes),count)
                # Process loss before the durable stopped transition, including
                # loss after the final effect but before publication.
                with patch.object(recovery,"lock_marker"):
                    recovery.reconcile_stops(self.root)
                self.assertTrue(marker.with_suffix(".cancelled").exists())
                self.engine.changes.clear()
                result = self.ctl.run("boot","start",boot_id=str(uuid.uuid4()))
                self.assertEqual(result["status"],"SUCCEEDED")
                self.assertEqual(len(self.engine.changes),count)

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

    def test_guardian_service_failure_has_automatic_retry(self):
        meta = dict(python="/usr/bin/python3", profileSha256="a"*64, receipts="/r", incidents="/i",
                    checksum="/usr/bin/sha256sum")
        unit = site.launchers(meta)[site.UNITS/"ouf-guardian.service"].decode()
        for setting in ("StartLimitIntervalSec=0", "Restart=on-failure", "RestartSteps=4",
                        "RestartMaxDelaySec=60s", "SuccessExitStatus=75"):
            self.assertIn(setting, unit)

    def test_boot_rechecks_transaction_and_drift_until_clear(self):
        boot = str(uuid.uuid4())
        head = self.root/"gateway-head"
        head.write_text('{"status":"PENDING"}')
        original = self.ctl.refresh_generation
        def check():
            identity.read_head(head)
            original()
        with patch.object(identity, "custody"), patch.object(self.ctl, "refresh_generation", check):
            for _ in range(6):
                result = self.ctl.run("boot", "start", boot_id=boot)
                self.assertEqual(result["reason"], "RELEASE_TRANSACTION_OPEN")
                self.assertEqual(result["residual"], "gateway-head")
                self.assertTrue(result["deferred"])
                self.assertFalse(self.engine.changes)
            head.write_text('{"status":"READY"}')
            row = self.engine.rows[self.names[1]]
            row["memory"] = 0
            result = self.ctl.run("boot", "start", boot_id=boot)
            self.assertTrue(result["deferred"])
            self.assertFalse(self.engine.changes)
            row["memory"] = 512 << 20
            self.assertEqual(self.ctl.run("boot", "start", boot_id=boot)["status"], "SUCCEEDED")

    def test_guardian_truncated_at_previous_power_cut(self):
        self.engine.command = Mock(side_effect=profile.Held("DOCKER_TIMEOUT"))
        path = self.root/"guardian.json"
        for raw in (b"", b'{"enabled":true,', b"[]", b'{"enabled":true}'):
            self.engine.changes.clear()
            path.write_bytes(raw)
            boot = str(uuid.uuid4())
            recovery.monitor(self.ctl, "watch", boot)
            self.assertFalse(self.engine.changes)
            result = self.ctl.run("boot", "start", boot_id=boot,
                                  on_boot_success=lambda: recovery.monitor(self.ctl, "start", boot))
            self.assertEqual(result["status"], "SUCCEEDED")
            self.assertTrue(json.loads(path.read_bytes())["enabled"])

    def test_nonzero_gated_exit_even_without_oom_retries_the_same_crash(self):
        name = self.names[0]
        self.ctl.members = {name:dict(gate=dict(identity={}))}
        cid = self.cfg["generation"]["active"][name]
        state = dict(services={})
        rows = {cid:[cid, "/"+name, "exited", "start", 0, 1, False, "finish", "no"]}
        with patch.object(recovery, "observations", return_value=rows), \
                patch.object(recovery, "recover", side_effect=profile.Held("DOCKER_TIMEOUT")) as restart:
            now = 100
            for count, delay in enumerate((2,4,8,16,32,60,60), 1):
                recovery.tick(self.ctl, state, now)
                self.assertEqual(restart.call_count, count)
                row = state["services"][name]
                self.assertEqual(row["reason"], "DOCKER_TIMEOUT")
                self.assertEqual(row["retry"], now + delay)
                recovery.tick(self.ctl, state, now+1)
                self.assertEqual(restart.call_count, count)
                now += delay
            self.assertEqual(row["failures"], [100])

    def test_guardian_resumes_only_its_own_interrupted_start(self):
        from contextlib import nullcontext
        name = self.names[0]
        self.ctl.members[name].update(gate=dict(identity=dict(source="module-install", module="udp")),
                                      readiness=dict(timeoutSeconds=1, budgetSeconds=3))
        launch = dict(command=["fixture"], imageId="sha256:"+"d"*64)
        def resolve(gate, name, target, docker, context, *, locked, resume=None):
            context.update(planSha256="a"*64)
            if target["running"] and not resume(launch, (target["startedAt"], 100)):
                raise identity.OpenTransaction("gate")
            return launch
        row = self.engine.rows[name]
        self.engine.command = Mock()
        self.engine.gate_state = lambda *args: (
            (row["startedAt"], 100), "application" if self.engine.command.called else "armed")
        state = dict(services={})
        self.enterContext(patch.object(identity, "current_generation", side_effect=lambda cfg: cfg))
        with patch.object(identity, "resolve", resolve), patch.object(identity, "release_locks", return_value=nullcontext()), \
                patch("tools.platform_restart.controller.application_ready", return_value=True), \
                patch.object(recovery, "observations", return_value={}), \
                patch.object(recovery, "sample", return_value=dict(status="al cancello", process=None, armed=True)):
            plan = self.ctl.plan("start")
            step = plan["steps"][0]
            path, intent = self.ctl.gate_intent(step)
            self.engine.change("start", row["cid"], None)
            recovery.tick(self.ctl, state, 10)
            self.engine.command.assert_not_called()
            profile.save(path, dict(intent, previousStartedAt="generation-0", phase="starting"))
            recovery.tick(self.ctl, state, 80)
            self.assertEqual(self.engine.command.call_count, 1)
            self.assertEqual(self.engine.changes, [("start", name)])

    def test_receipt_not_visible_if_fsync_interrupted(self):
        from tools.platform_restart import controller
        for name in ("incident-x.json", "boot-plan-x.json", "stop-x.request"):
            with patch.object(os, "fsync", side_effect=InterruptedError), self.assertRaises(InterruptedError):
                controller.persist(self.root, name, {"mode":"boot-plan"})
            self.assertFalse((self.root/name).exists())
            controller.persist(self.root, name, {"mode":"boot-plan"})
            with self.assertRaises(FileExistsError):
                controller.persist(self.root, name, {"mode":"apply"})

    def test_watch_uses_only_complete_current_boot_after_lost_snapshot(self):
        boot = str(uuid.uuid4())
        path = self.root/"guardian.json"
        self.engine.command = Mock(side_effect=profile.Held("DOCKER_TIMEOUT"))
        self.ctl.run("boot", "start", boot_id=boot,
                     on_boot_success=lambda: recovery.monitor(self.ctl, "start", boot))
        path.write_bytes(b'{"services":')
        with patch.object(recovery, "tick") as tick:
            recovery.monitor(self.ctl, "watch", str(uuid.uuid4()))
            tick.assert_not_called()
            recovery.monitor(self.ctl, "watch", boot)
            tick.assert_called_once()
            self.assertTrue(json.loads(path.read_bytes())["enabled"])
            path.write_bytes(b"")
            (self.root/"stopped").touch()
            recovery.monitor(self.ctl, "watch", boot)
            tick.assert_called_once()

    def test_deferred_systemd_boot_resumes_or_obeys_stop(self):
        unit = install.TEMPLATE.read_text()
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("StartLimitIntervalSec=0", unit)
        self.assertIn("RestartSteps=", unit)
        self.assertIn("RestartMaxDelaySec=60s", unit)
        self.assertIn("RestartPreventExitStatus=2", unit)  # Only a platform without recovery exits 2.
        self.assertRegex(unit, r"RestartSec=[1-9][0-9]*s")
        for stop in (False, True):
            with self.subTest(stop=stop):
                case = Recovery()
                case.setUp()
                self.addCleanup(case.doCleanups)
                boot = str(uuid.uuid4())
                row = case.engine.rows[case.names[1]]
                row["health"] = "starting"
                result = case.ctl.run("boot", "start", boot_id=boot)
                self.assertEqual(result["status"], "HELD")
                self.assertTrue(result["deferred"])
                self.assertFalse(case.engine.rows[case.names[-1]]["running"])
                row["health"] = "healthy"
                if stop:
                    recovery.request_stop(case.root)
                ctl = Controller(case.cfg, case.ctl.profile_hash, case.engine,
                                 clock=lambda:case.clock.now, sleep=case.clock.sleep, tcp=lambda *_:True)
                result = ctl.run("boot", "start", boot_id=boot)
                if stop:
                    self.assertEqual(result["reason"], "STOP_REQUESTED")
                    self.assertFalse(result.get("deferred"))
                    self.assertFalse(case.engine.rows[case.names[-1]]["running"])
                else:
                    self.assertEqual(result["status"], "SUCCEEDED", result)
                    self.assertEqual(case.engine.changes, [("start", name) for name in case.names])
                    self.assertEqual(ctl.run("boot", "start", boot_id=boot)["reason"], "BOOT_ALREADY_ATTEMPTED")

    def test_boot_cuts_at_each_publication(self):
        from tools.platform_restart import controller
        for cut in ("claim", "plan", "incident", "failure", "deferred", "success", "guardian", "complete"):
            with self.subTest(cut=cut):
                case = Recovery()
                case.setUp()
                self.addCleanup(case.doCleanups)
                boot = str(uuid.uuid4())
                row = case.engine.rows[case.names[1]]
                row["health"] = "starting" if cut not in ("success", "guardian", "complete") else "healthy"
                persist, replace = controller.persist, os.replace
                def write(directory, filename, data):
                    persist(directory, filename, data)
                    if ((cut == "incident" and filename.startswith("incident-")) or
                            (cut == "plan" and data.get("mode") == "boot-plan") or
                            (cut == "failure" and data.get("mode") == "boot" and data["status"] == "HELD") or
                            (cut == "success" and data.get("status") == "SUCCEEDED")):
                        raise KeyboardInterrupt
                def swap(src, dst):
                    replace(src, dst)
                    phase = json.loads(Path(dst).read_bytes()).get("phase")
                    if ((cut == "claim" and phase == "running") or (cut == phase and phase in ("deferred", "complete"))
                            or (cut == "guardian" and Path(dst).name == "guardian.json")):
                        raise KeyboardInterrupt
                case.engine.command = Mock(side_effect=profile.Held("DOCKER_TIMEOUT"))
                def start():
                    return case.ctl.run("boot", "start", boot_id=boot,
                                        on_boot_success=lambda: recovery.monitor(case.ctl, "start", boot))
                with patch.object(controller, "persist", write), patch.object(os, "replace", swap), \
                        self.assertRaises(KeyboardInterrupt):
                    start()
                row["health"] = "healthy"
                result = start()
                if cut == "complete":
                    self.assertEqual(result["reason"], "BOOT_ALREADY_ATTEMPTED")
                else:
                    self.assertEqual(result["status"], "SUCCEEDED", result)
                self.assertTrue(json.loads((case.root/"guardian.json").read_bytes())["enabled"])
                self.assertEqual(case.engine.changes, [("start", n) for n in case.names])

    def test_restart_after_module_witness_revalidates_plan_and_epoch(self):
        from contextlib import nullcontext
        name = self.names[0]
        member = self.ctl.members[name]
        member.update(gate=dict(identity=dict(source="module-install", module="fixture")),
                      readiness=dict(timeoutSeconds=1, budgetSeconds=3))
        release = "a"*64
        def resolve(gate, name, target, docker, context, *, locked, resume=None):
            self.assertTrue(locked)
            context.update(planSha256=release)
            return dict(command=["fixture"], imageId="sha256:"+"d"*64)
        self.enterContext(patch.object(identity, "resolve", resolve))
        self.enterContext(patch.object(identity, "current_generation", side_effect=lambda cfg: cfg))
        self.enterContext(patch.object(identity, "release_locks", return_value=nullcontext()))
        self.enterContext(patch("tools.platform_restart.controller.application_ready", return_value=True))
        row = self.engine.rows[name]
        self.engine.command = Mock()
        self.engine.gate_state = lambda *args: (
            (row["startedAt"], 100), "application" if self.engine.command.called else "armed")
        replace = os.replace
        def interrupt(source, path):
            replace(source, path)
            if Path(path).name == "restart-"+release+".json":
                raise KeyboardInterrupt
        def start():
            return self.ctl.run("apply", "start", self.ctl.run("plan", "start")["planSha256"])
        with patch.object(os, "replace", interrupt), self.assertRaises(KeyboardInterrupt):
            start()
        release = "b"*64
        self.assertEqual(start()["gateReason"], "GATE_START_NOT_OWNED")
        release = "a"*64
        self.engine.command.assert_not_called()
        self.assertEqual(start()["status"], "SUCCEEDED")
        self.engine.command.assert_called_once()
        self.assertEqual(self.engine.changes.count(("start", name)), 1)

    def test_plan_custody_allows_only_the_expected_pair(self):
        import stat
        path = self.root / "unit"
        path.write_bytes(b"fixture")
        pin = profile.sha(path.read_bytes())
        tmp = profile.publication_temp(path, pin)
        os.link(path, tmp)
        lstat = Path.lstat
        def root_info(entry):
            info = lstat(entry)
            return SimpleNamespace(st_mode=info.st_mode & ~0o022, st_nlink=info.st_nlink, st_uid=0, st_gid=0)
        with patch.object(Path, "lstat", root_info):
            with self.assertRaises(profile.Held):
                profile.custody(path)
            profile.custody(path, publishing=pin)
            with self.assertRaises(profile.Held):
                profile.custody(path, publishing="a"*64)
            tmp.rename(self.root / "foreign")
            with self.assertRaises(profile.Held):
                profile.custody(path, publishing=pin)

    def test_staged_finish_uses_the_guard_source(self):
        import inspect
        import subprocess
        import sys
        from tools.site_profile import detach_guard as guard
        for name in ("unit_custody", "capture", "publish_unit"):
            source = inspect.getsource(getattr(guard, name))
            self.assertEqual(inspect.getsource(getattr(profile, name)),
                             source.replace("operation.sync_dir(", "sync_dir(").replace("need(", "require("))
        # install-ouf-a2 stages neither detach_guard nor its dependencies.
        for package, files in (("platform_restart", (*install.MODULES, "install", "recovery")),
                               ("module_release", ("__init__", "contract", "frame", "public_output",
                                                   "fingerprints", "supervised_gate", "history", "messages"))):
            folder = self.root / "tools" / package
            folder.mkdir(parents=True)
            for name in files:
                path = folder / (name+".py")
                path.write_bytes((install.SOURCE / path.relative_to(self.root)).read_bytes())
        subprocess.run([sys.executable, "-I", "-B", "-c", """
import sys, pathlib
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path.cwd()))
from tools.platform_restart import install, profile
with patch.object(profile, 'unit_custody'), patch.object(profile.stat, 'S_IMODE', return_value=0o600):
    install.publish(pathlib.Path('source'), b'fixture', 0o600)
"""], check=True, cwd=self.root)
        self.assertEqual((self.root/"source").read_bytes(), b"fixture")

    def test_finish_resumes_the_exact_guard_publication(self):
        from contextlib import ExitStack
        # Windows does not expose Unix modes or root ownership. Keep actual
        # inode/link checks, including the two links left by a dead process.
        with ExitStack() as stack:
            stack.enter_context(patch.object(profile, "unit_custody"))
            stack.enter_context(patch.object(install, "custody"))
            if os.name == "nt":
                stack.enter_context(patch.object(profile.stat, "S_IMODE", return_value=0o600))
            publish = stack.enter_context(patch.object(profile, "publish_unit", wraps=profile.publish_unit))
            for cut in ("partial", "sync", "link", "unlink", "directory"):
                with self.subTest(cut=cut):
                    path = self.root / cut
                    data = b"fixture"
                    pin = profile.sha(data)
                    tmp = path.with_name("." + path.name + "." + pin)
                    if cut == "partial":
                        tmp.write_bytes(data[:2])
                    else:
                        owner, name = {"sync": (os, "fsync"), "link": (os, "link"),
                                       "unlink": (Path, "unlink"), "directory": (profile, "sync_dir")}[cut]
                        real = getattr(owner, name)
                        def interrupt(*args, **kwargs):
                            real(*args, **kwargs)
                            raise KeyboardInterrupt
                        with patch.object(owner, name, interrupt), self.assertRaises(KeyboardInterrupt):
                            install.publish(path, data, 0o600)
                        if cut == "link":
                            self.assertEqual(path.stat().st_nlink, 2)
                    install.publish(path, data, 0o600)
                    self.assertEqual(publish.call_args.args[:3], (path, dict(mode=0o600, content=data.hex()), pin))
                    self.assertEqual(path.read_bytes(), data)
                    self.assertEqual(path.stat().st_nlink, 1)
                    self.assertFalse(tmp.exists())
            other = self.root / "other"
            os.link(path, other)
            with self.assertRaises((ValueError, profile.Held)):
                install.publish(path, data, 0o600)
            self.assertTrue(other.samefile(path))

    def test_finish_resumes_each_delivery_link_including_last_unit(self):
        from contextlib import ExitStack
        import stat
        files = ("profile.json", "platform.pyz", "boot.sha256", "installation.json", install.UNIT)
        for target in files:
            with self.subTest(target=target), ExitStack() as stack:
                work = self.root / ("cut-" + target)
                work.mkdir()
                dest = work / "dest"
                units = work / "units"
                units.mkdir()
                cfg = dict(self.cfg, receipts=str(work/"receipts"), incidents=str(work/"incidents"))
                args = SimpleNamespace(mode="plan", unit_dir=str(units), systemctl="manager", checksum="checksum")
                def manager(binary, action, *options, **kwargs):
                    if action == "show":
                        return dict(LoadState="not-found", FragmentPath=str(units / install.UNIT),
                                    DropInPaths="", NeedDaemonReload="no")[options[1]]
                    return "disabled"
                def filehash(path, **kw):
                    return profile.sha(Path(path).read_bytes()) if Path(path).exists() else cfg["docker"]["sha256"]
                for key, value in (("safe_path", Path), ("custody", Mock()), ("private_dir", Mock()),
                                   ("filehash", filehash), ("systemctl", manager)):
                    stack.enter_context(patch.object(install, key, value))
                stack.enter_context(patch.object(install.sys, "version_info", (3, 13)))
                stack.enter_context(patch.object(profile, "unit_custody"))
                real_publish = profile.publish_unit
                def publish(path, entry, *args):
                    with patch.object(stat, "S_IMODE", return_value=entry["mode"]):
                        real_publish(path, entry, *args)
                stack.enter_context(patch.object(profile, "publish_unit", publish))
                link = os.link
                def cut(src, dst):
                    link(src, dst)
                    if Path(dst).name == target:
                        raise KeyboardInterrupt
                def finish():
                    if install.delivery_pending(dest, units):
                        args.mode = "plan"
                        args.plan_sha256 = install.install_files(args, dest, "fixture", b"profile", cfg)["planSha256"]
                        args.mode = "apply"
                        install.install_files(args, dest, "fixture", b"profile", cfg)
                    args.mode = "verify"
                    return install.administer(args, dest, "fixture")
                with patch.object(os, "link", cut), self.assertRaises(KeyboardInterrupt):
                    finish()
                path = (units if target == install.UNIT else dest)/target
                self.assertEqual(path.stat().st_nlink, 2)
                self.assertEqual(finish()["status"], "VERIFIED")
                self.assertEqual(path.stat().st_nlink, 1)
                self.assertEqual(sorted(p.name for p in dest.iterdir()), sorted(files[:-1]))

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

    def test_power_loss_during_cold_copy_never_holds_ordered_boot(self):
        from scripts.a5 import ripristina as backup
        volatile = self.root/"run"
        volatile.mkdir()
        copies = self.root/"copies"
        partial = copies/".in-corso"
        partial.mkdir(parents=True)
        (partial/"host-files.age").write_bytes(b"partial")
        # No finally, ExecStopPost or manual start. Only /run disappears.
        with patch.object(recovery, "COPY_PAUSE", volatile/"pause"), patch.object(backup,"ROOT",copies):
            with patch.dict(os.environ, OUF_COLD_COPY="1"):
                recovery.request_stop(self.root)
            self.assertTrue(recovery.stopping(self.root))
            self.assertFalse(list(self.root.glob("stop-*.pending")))
            recovery.COPY_PAUSE.unlink()
            self.assertEqual(self.ctl.run("boot","start",boot_id=str(uuid.uuid4()))["status"], "SUCCEEDED")
            self.assertEqual(self.engine.changes, [("start", n) for n in self.names])
            self.assertTrue(partial.exists())
            with patch.object(backup,"private_dir"):
                backup.discard_partial()
            self.assertFalse(partial.exists())
            self.assertFalse(backup.list_runs())
            recovery.request_stop(self.root).replace(self.root/"stopped")
            self.assertTrue(recovery.stopping(self.root))

    def test_restart_semantic_ignores_absent_or_broken_old_guard(self):
        docker = Mock(cfg={"dockerSocket":"/fixture", "recovery":{}})
        cmd = ["java", "-jar", "/app/app.jar"]
        gate = dict(entrypoint=supervised_gate.ENTRY, identity=dict(
            source="module-install", module="semantic", executorRoot=str(self.root)))
        row = dict(cid="b"*64, running=False)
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
                    result = identity.resolve(gate, "fixture", row, docker, {}, locked=True)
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

    def test_postgres_follows_dynamic_address_after_restart(self):
        from tools.site_health import site
        generation = self.cfg["generation"]
        name = self.names[0]
        generation["roles"] = dict(postgres=name)
        peer = dict(container=name, postgresCid=generation["active"][name],
                    network="test", networkId="b"*64, subnet="192.0.2.0/24")
        state = dict(services={})
        for at, address in enumerate(("192.0.2.2","192.0.2.3"), 1):
            def inspect(*args):
                self.assertIn("NetworkID", args[4])
                self.assertNotIn("MacAddress", args[4])
                return "\n".join(json.dumps([cid,"/"+n,"running",str(at),32,0,False,"","no"]+
                    ([["test",peer["networkId"],address]] if n==name else []))
                    for n,cid in generation["active"].items())
            self.engine.command = inspect
            recovery.tick(self.ctl, state, at)
            self.assertEqual(site.database_address(self.cfg,dict(instanceReceipt=peer),state["services"]), address)
        peer["networkId"] = "c"*64
        with self.assertRaises(ValueError):
            site.database_address(self.cfg,dict(instanceReceipt=peer),state["services"])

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
        batch["ontopia"].update(policy=dict(weekly={}), snapshot="/site/ontopia/initial")
        weekly = site.compile_profile(batch, Path("/opt/a2/state"), cfg["docker"], lambda _:engine)
        self.assertEqual(weekly["recovery"]["ontopia"], dict(root="/site", batchSha256=identity.digest(batch)))
        self.assertIn("platform_restart/recovery.py", zipfile.ZipFile(io.BytesIO(install.archive(recovery=True))).namelist())

    def test_isolated_boot_archive_can_resolve_handoff(self):
        import sys
        archive = self.root/"platform.pyz"
        archive.write_bytes(install.archive(recovery=True))
        subprocess.run([sys.executable, "-I", "-B", "-c",
                        "import sys; sys.path.insert(0,sys.argv[1]); from platform_restart.mirror import ordered; "
                        "from tools.cert_autorenew import trust, manager; from tools.cert_autorenew.issue import certs; "
                        "from stores import listed",
                        str(archive)], check=True)

    def test_last_step_stages_every_file_of_the_boot_archive(self):
        """The real installer's copy of the reviewed commit, not this checkout, builds the archive."""
        import sys
        code = r"""
import runpy, subprocess, sys
from pathlib import Path
root, work = sys.argv[1:]
installer = runpy.run_path(root+"/scripts/install-ouf-a2.py")
def git(*args):
    return subprocess.check_output(["git","--no-replace-objects","-c","safe.directory=*","-C",root,*args])
installer["recovery_source"](git, "HEAD", work)
sys.path.insert(0, work)
from tools.site_profile import recovery, minima
from tools.platform_restart import install
assert Path(recovery.__file__).is_relative_to(work)
assert install.archive(recovery=True)
assert install.TEMPLATE.read_bytes()
"""
        with tempfile.TemporaryDirectory() as work:
            subprocess.run([sys.executable,"-I","-B","-c",code,str(Path(site.__file__).resolve().parents[2]),work],check=True)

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

    def test_a5_only_receipted_modules_before_boot(self):
        roles = profile.GATED
        modules = {k:dict(container=k, journal="/journal/"+k, resilience=dict(restart=True),
                          readiness=dict(port=8443,path="/ready")) for k in roles}
        batch = dict(modules=modules,instance=dict(dockerSocket="/run/docker.sock"),
                     recovery=dict(reserveMiB=1,services={k:dict(name=k,memoryBytes=64<<20) for k in roles}))
        engine = Engine(dict(levels=[dict(containers=[dict(containerName=k) for k in roles])],governedElsewhere=[]))
        for row in engine.rows.values():
            row["memory"] = 64<<20
        receipts = {k:dict(cid=engine.rows[k]["cid"]) for k in roles}
        mcp = receipts.pop("mcp")
        def gate(gate, name, row, docker, context, **options):
            self.assertTrue(options["locked"])
            self.assertEqual(gate["identity"]["module"], name)
            context.update(planSha256=row["cid"])
            return dict(command=["app"],imageId="image",entrypoint=["gate"])
        def state(step,gate,deadline):
            row = engine.rows[step["containerName"]]
            return (row["startedAt"], 123), "application" if row.get("open") else "armed"
        def signal(step, *args):
            engine.rows[step["containerName"]]["open"] = True
        engine.gate_state = state
        self.enterContext(patch.object(site,"STATE",self.root))
        self.enterContext(patch.object(profile,"custody"))
        self.enterContext(patch.object(profile,"private_dir"))
        self.enterContext(patch.object(identity,"maintenance_lock"))
        # No release yet: the generation is the one of the installation receipts.
        self.enterContext(patch.object(identity,"read",return_value=dict(moduleReleases={})))
        self.enterContext(patch.object(identity,"resolve",side_effect=gate))
        self.enterContext(patch.object(window,"install_receipt",side_effect=lambda b,s,k:receipts.get(k)))
        self.enterContext(patch.object(site,"Docker",return_value=engine))
        self.enterContext(patch.object(install,"filehash",return_value="a"*64))
        self.enterContext(patch.object(Controller,"signal_gate",side_effect=signal))
        probe = self.enterContext(patch("tools.platform_restart.controller.application_ready",return_value=True))
        site.resume_modules(batch,self.root,roles=set(roles)-{"mcp"})
        self.assertEqual(engine.changes,[("start",role) for role in roles if role != "mcp"])
        receipts["mcp"] = mcp
        site.resume_modules(batch,self.root,roles={"mcp"})
        self.assertEqual(engine.changes,[("start",role) for role in roles])
        self.assertEqual(probe.call_count,5)
        receipts["mcp"] = dict(cid="b"*64)
        with self.assertRaisesRegex(profile.Held,"GENERATION_CID_DRIFT"):
            site.resume_modules(batch,self.root,roles={"mcp"})
        self.assertEqual(len(engine.changes),5)

    def test_first_start_retries_only_temporary_failures(self):
        for reason, expected in (("READINESS_TIMEOUT", TimeoutError), ("READINESS_NOT_UP", TimeoutError),
                                 ("TARGET_CHANGED", subprocess.CalledProcessError)):
            failure = subprocess.CalledProcessError(1, ["ouf-accendi"], json.dumps(dict(status="HELD", reason=reason)))
            with patch.object(window, "load", return_value=dict(systemctl="/bin/systemctl")), \
                    patch.object(site,"launchers",return_value={}), patch.object(install,"systemctl"), \
                    patch.object(install,"administer") as enable, \
                    patch.object(site.subprocess,"check_output",side_effect=failure) as start:
                with self.assertRaises(expected):
                    site.activate(SimpleNamespace(), "a"*40)
                self.assertLess(start.call_args.kwargs["timeout"], 3600)
                enable.assert_not_called()

    def test_finish_two_readiness_delays_then_success(self):
        error = subprocess.CalledProcessError(1, ["ouf-accendi"],
            json.dumps(dict(status="HELD",reason="READINESS_NOT_UP")))
        started = json.dumps(dict(status="SUCCEEDED", receipt="apply-"+"b"*32+".json"))
        with patch.object(window,"load",return_value=dict(systemctl="/bin/systemctl")), \
                patch.object(site,"launchers",return_value={}), \
                patch.object(install,"systemctl",side_effect=["","","","","enabled","active"]), \
                patch.object(install,"administer") as enable, \
                patch.object(site.subprocess,"check_output",side_effect=[error,error,started]):
            for _ in range(2):
                with self.assertRaises(TimeoutError):
                    site.activate(SimpleNamespace(),"a"*40)
                enable.assert_not_called()
            site.activate(SimpleNamespace(),"a"*40)
            enable.assert_called_once()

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
