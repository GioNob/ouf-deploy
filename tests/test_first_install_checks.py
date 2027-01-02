"""Synthetic Docker documents. Only the transport and external observations are stubbed."""
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_privileged_executor import mandate, store
import d213
import gateway_operation
import module_operation
from module_release import install_operation as install, public_output
from tools.platform_restart import docker


class FirstInstall(unittest.TestCase):
    def setUp(self):
        root = self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **kw: path))
        self.enterContext(patch.object(store, "sync_dir"))
        key = root / "synthetic"
        key.write_bytes(bytes(32))
        key.chmod(0o600)
        modules = {}
        self.cfg = dict(modules=modules, fingerprintKeyFile=str(key))
        self.rt = self.enterContext(patch.object(install, "engine")).return_value
        self.docs = {}
        receipt = {"fixture": True}
        for i, (name, status) in enumerate((("semantic", 200), ("mcp", 204)), 1):
            cid = str(i)*64
            p = modules[name] = dict(module=name, journal=str(root), generation={}, container=name,
                networks=dict(net=dict(ipv4="static", aliases=[name])),
                gate=dict(command=["serve"]), install=dict(user="10005:10005"), ci=dict(imageId="sha256:"+cid),
                readiness=dict(attempts=2, acceptStatus=[status], functionsPath=None))
            material = root/(name+".conf")
            material.write_bytes(b"fixture")
            info = material.stat()
            source = str(material.resolve())
            p["install"]["binds"] = [dict(source=source, target="/settings", mode="ro",
                                          sha256=hashlib.sha256(material.read_bytes()).hexdigest())]
            doc = self.docs[cid] = dict(Id=cid, Name="/"+name, Image=p["ci"]["imageId"],
                Config=dict(Env=["DB_PASSWORD=synthetic"]), Args=[], Path="/app", RestartCount=0,
                State=dict(StartedAt="2026-01-01T00:00:00Z", Pid=i+20, Running=True),
                HostConfig={}, NetworkSettings=dict(Networks={}),
                Mounts=[dict(Type="bind", Source=source, Destination="/settings", RW=False)])
            plan = dict(module=name, artifact={}, operation="module-install", fingerprintRun="run-"+name,
                        generation=dict(destination=dict(bootstrapReceiptSha256=mandate.digest(receipt))))
            plan["preconditions"] = dict(networks=dict(net=dict(NetworkID="network")),
                bindCustody=[dict(dev=info.st_dev, ino=info.st_ino, uid=info.st_uid, gid=info.st_gid, mode=info.st_mode)])
            with public_output.scope(p, key_path=key):
                public_output.use_plan(plan)
                plan["profileSha256"] = public_output.binding("profile", p)
                stamp = mandate.digest(plan)
                doc["Config"].update(Labels={install.LABEL:stamp}, Cmd=["serve"])
                doc["NetworkSettings"]["Networks"]["net"] = dict(NetworkID="network", IPAddress="static",
                    IPAMConfig=dict(IPv4Address="static"), Aliases=[name], EndpointID="old")
                original = install.park_proof(doc)
                frame = original["frameSha256"]
            run = root / str(i)
            run.mkdir()
            (root/stamp).mkdir()
            store.save(root/f"module-{name}.installed", dict(run=run.name, planSha256=stamp, phase="apply"))
            store.save(run/"plan", dict(plan=plan))
            binding = dict(cid=cid, planSha256=stamp, frameSha256=frame)
            result = dict(binding, operation="module-install", status="READY", readyHttp=status, imageId=doc["Image"])
            store.save(run/"apply.result", result)
            store.save(root/stamp/"receipt.json", result)
            store.save(root/stamp/"gate-run.json", original)
            store.save(root/stamp/"plan.json", plan)
            store.save(root/stamp/"created.json", dict(cid=cid))
            for file in ("signal.json", "generation.json"):
                store.save(root/stamp/file, dict(cid=cid, generation=frame))
            store.save(run/"maintenance.proof", dict(binding, status="SUCCEEDED"))
        self.rt.inspect.side_effect = lambda name: self.docs["1"*64 if name == "semantic" else name]
        self.rt.probe.side_effect = lambda doc: (200 if doc["Id"][0]=="1" else 204, b"")
        parent = root/"3"
        parent.mkdir()
        store.save(root/"d213-active", dict(run="3", digest=mandate.digest({})))
        store.save(parent/"plan", {})
        store.save(parent/"approvals", ["apply"])
        store.save(parent/"bootstrap.result", dict(bootstrapReceipts=dict(semantic=receipt)))
        base = dict(self.cfg, modules=dict(semantic=modules["semantic"]))
        store.save(parent/"gateway.binding", dict(profile=mandate.digest(base), head=None))
        for name in ("gateway_descendant", "previous_steps", "verify_retirement"):
            self.enterContext(patch.object(d213, name))

    def test_semantic_from_gateway(self):
        gateway_operation.installed_semantic(self.root, self.cfg, None)

    def test_child_unavailable_under_live_pid1(self):
        from module_release.generation import Retry
        self.rt.probe.side_effect = lambda doc: (503, b"")
        with self.assertRaisesRegex(Retry, "READINESS_NOT_UP"):
            gateway_operation.installed_semantic(self.root, self.cfg, None)
        self.assertEqual(self.rt.probe.call_args.args[0]["Id"], "1"*64)

    def test_semantic_from_mcp(self):
        with public_output.scope(self.cfg["modules"]["mcp"], key_path=self.cfg["fingerprintKeyFile"]):
            public_output.use_plan(dict(fingerprintRun="run-mcp"))
            gateway_operation.installed_semantic(self.root, self.cfg, None)
            self.assertEqual(public_output.run_fields(), dict(fingerprintRun="run-mcp"))

    def restart(self, name):
        tip = store.read(self.root/f"module-{name}.installed")
        result = store.read(self.root/tip["run"]/"apply.result")
        doc = self.docs[result["cid"]]
        doc["State"].update(Pid=45, StartedAt="new")
        doc["NetworkSettings"]["Networks"]["net"]["EndpointID"] = "new"
        self.enterContext(patch.object(install, "RESTART_RECEIPTS", self.root))
        self.enterContext(patch.object(install, "restart_custody"))
        witness = self.root/("restart-"+tip["planSha256"]+".json")
        store.save(witness, dict(cid=doc["Id"], planSha256=tip["planSha256"], startedAt="new", pid=45))
        return doc, witness

    def test_semantic_after_governed_start(self):
        doc, witness = self.restart("semantic")
        def verify():
            return gateway_operation.installed_semantic(self.root, self.cfg, None)
        self.assertEqual(verify()["module"], "semantic")
        for field, change in [(doc, dict(Image="other")), (doc, dict(Id="3"*64)), (doc, dict(Args=["other"])),
                              (doc["State"], dict(Pid=46)), (doc["Config"], dict(Cmd=["other"])),
                              (doc["NetworkSettings"]["Networks"]["net"], dict(Aliases=["other"])),
                              (doc["NetworkSettings"]["Networks"]["net"], dict(NetworkID="other"))]:
            with patch.dict(field, change), self.assertRaises((mandate.Held, install.Held)):
                verify()
        material = self.root/"semantic.conf"
        material.write_bytes(b"changed")
        with self.assertRaisesRegex(install.Held, "INSTALL_MOUNT_DRIFT"):
            verify()
        material.write_bytes(b"fixture")
        witness.unlink()
        with self.assertRaises((mandate.Held, install.Held)):
            verify()

    def test_unpublished_restart_needs_current_readiness(self):
        from module_release.generation import Retry
        self.restart("semantic")
        run = self.root/"1"
        p = self.cfg["modules"]["semantic"]
        plan = store.read(run/"plan")["plan"]
        receipt = store.read(run/"apply.result")
        (self.root/"module-semantic.installed").unlink()
        (run/"apply.result").unlink()
        with public_output.scope(p, key_path=self.cfg["fingerprintKeyFile"]):
            public_output.use_plan(plan)
            self.rt.probe.side_effect = lambda _: (503, b"")
            with self.assertRaises(Retry):
                module_operation.verify_install(p, self.rt, self.root/receipt["planSha256"], plan, run, receipt)

    def test_worker_after_governed_start(self):
        self.restart("mcp")
        proof = self.root/"2/maintenance.proof"
        expected = mandate.digest(store.read(proof))
        def verify():
            return module_operation.installed_worker(self.root, self.cfg)
        self.assertEqual(verify(), expected)
        self.rt.api.assert_not_called()
        self.rt.probe.side_effect = lambda _: (503, b"")
        with self.assertRaisesRegex(mandate.Held, "MCP_WORKER_PROOF_PENDING"):
            verify()
        self.rt.probe.side_effect = lambda _: (204, b"")
        store.save(proof, dict(store.read(proof), cid="a"*64), replace=True)
        with self.assertRaisesRegex(mandate.Held, "WORKER_PROOF_DRIFT"):
            verify()
        self.rt.api.assert_not_called()

    def test_exec_completion_before_final_readiness_survives_daemon_loss(self):
        from module_release import generation
        p = self.cfg["modules"]["mcp"]
        run = self.root/"2"
        receipt = store.read(run/"apply.result")
        (run/"maintenance.proof").unlink()
        ident = "a"*64
        claim = {k:receipt[k] for k in ("cid", "planSha256", "frameSha256")}
        store.save(run/"maintenance-0.exec", dict(claim, execId=ident))
        self.rt.api.return_value = dict(ID=ident, ContainerID=receipt["cid"], Running=False, ExitCode=0)
        with public_output.scope(p, key_path=self.cfg["fingerprintKeyFile"]):
            public_output.use_plan(store.read(run/"plan")["plan"])
            def cycle():
                module_operation.maintenance_proof(p, self.rt, run, receipt)
            with patch.object(generation, "confirm_available", side_effect=[None, KeyboardInterrupt]):
                with self.assertRaises(KeyboardInterrupt):
                    cycle()
            self.rt.api.side_effect = AssertionError("completed worker repeated")
            cycle()
            self.assertEqual(store.read(run/"maintenance.proof"), dict(claim, status="SUCCEEDED"))

    def test_lost_exec_is_not_a_success(self):
        from module_release import generation
        p = self.cfg["modules"]["mcp"]
        run = self.root/"2"
        receipt = store.read(run/"apply.result")
        (run/"maintenance.proof").unlink()
        old = "a"*64
        claim = {k:receipt[k] for k in ("cid", "planSha256", "frameSha256")}
        store.save(run/"maintenance-0.exec", dict(claim, execId=old))
        processes = [["45", "serve"], ["46", "ouf-mcp maintenance-worker --once"]]
        started = []

        def api(method, path, body=None, *, missing=False):
            if path == "/exec/"+old+"/json":
                if missing:
                    return None
                raise install.Held("ENGINE_REQUEST_FAILED")
            if path.endswith("/exec"):
                return dict(Id="b"*64)
            if "/top?" in path:
                self.assertIn("pid,args", path)
                return dict(Titles=["PID", "COMMAND"], Processes=processes)
            if method == "POST":
                started.append(path)
                return
            return dict(ID="b"*64, ContainerID=receipt["cid"], Running=False, ExitCode=0 if started else None)
        self.rt.api.side_effect = api
        with public_output.scope(p, key_path=self.cfg["fingerprintKeyFile"]):
            public_output.use_plan(store.read(run/"plan")["plan"])
            def cycle():
                module_operation.maintenance_proof(p, self.rt, run, receipt)
            doc = self.docs[receipt["cid"]]
            doc["ExecIDs"] = [old]
            with self.assertRaises(generation.Retry):
                cycle()
            self.assertFalse((run/"maintenance-0.lost").exists())
            doc["ExecIDs"] = None
            with self.assertRaises(generation.Retry):
                cycle()
            self.assertFalse((run/"maintenance-0.lost").exists())
            processes.pop()
            with self.assertRaises(generation.Retry):
                cycle()
            self.assertFalse((run/"maintenance.proof").exists())
            self.assertEqual(store.read(run/"maintenance-0.lost"), store.read(run/"maintenance-0.exec"))
            cycle()
            self.assertEqual(started, ["/exec/"+"b"*64+"/start"])
            self.assertEqual(store.read(run/"maintenance-1.exec")["execId"], "b"*64)
            self.assertEqual(store.read(run/"maintenance.proof"), dict(claim, status="SUCCEEDED"))

    def test_resume_native_ready_in_same_run(self):
        self.publish_again("semantic", before_result=True)

    def test_resume_mcp_after_result_in_same_run(self):
        self.publish_again("mcp", before_result=False)
        self.rt.api.assert_not_called()

    def publish_again(self, name, *, before_result):
        doc, _ = self.restart(name)
        tip = self.root/f"module-{name}.installed"
        run = self.root/store.read(tip)["run"]
        p = self.cfg["modules"][name]
        receipt = store.read(run/"apply.result")
        stamp = receipt["planSha256"]
        root = self.root/stamp
        plan = store.read(root/"plan.json")
        tip.unlink()
        if before_result:
            (run/"apply.result").unlink()
        req = dict(run=run.name, module=name, operation="module-install", phase="apply", digest=stamp, windowRun="3")
        store.save(self.root/"3"/(name+".plan"), dict(run=run.name, digest=stamp))
        store.save(run/"plan.review", dict(request=dict(req, phase="plan", digest=mandate.intent(req))))
        store.save(run/"plan", dict(status="PLANNED", planSha256=stamp, plan=plan), replace=True)
        store.save(root/"install-intent.json", dict(module=name, planSha256=stamp, requestSha256="test"))
        if name == "mcp":
            store.save(self.root/"gateway-head", dict(status="APPLIED"))
        self.rt.inspect.side_effect = lambda name, **kw: doc
        with (public_output.scope(p, key_path=self.cfg["fingerprintKeyFile"]),
              patch.object(d213, "active"), patch.object(d213, "guarded", side_effect=lambda w, f, *a:f(*a)),
              patch.object(gateway_operation, "verified_catalogue"),
              patch.object(module_operation, "validate_module_profiles"),
              patch.object(install, "validate"), patch.object(install, "validate_profile_options"),
              patch.object(install, "package", return_value={}),
              patch.object(install, "approved_create", return_value={}),
              patch.object(install, "install_claim", return_value=store.read(root/"install-intent.json")),
              patch.object(install, "verify_frame"), patch.object(install, "installed_baseline"),
              patch.object(module_operation, "close_history")):
            public_output.use_plan(plan)
            self.assertEqual(module_operation.ModuleInstall(self.cfg, self.root, req).execute("c"*64)["receipt"], receipt)
        self.assertEqual(store.read(run/"apply.result"), receipt)
        self.assertEqual(store.read(tip), dict(run=run.name, planSha256=stamp, phase="apply"))
        self.rt.signal.assert_not_called()
        self.rt.create.assert_not_called()

    def test_worker(self):
        module_operation.installed_worker(self.root, self.cfg)
        self.docs["2"*64]["Args"].append("drift")
        with self.assertRaisesRegex(mandate.Held, "WORKER_FRAME_DRIFT"):
            module_operation.installed_worker(self.root, self.cfg)


class Predecessors(unittest.TestCase):
    def test_idle_and_complete_history(self):
        from module_release import instance
        profile = dict(dockerSocket="/fixture")
        sql = dict(version="1", type="SQL", success=True)
        schema = dict(version="0", type="SCHEMA", checksum=None, script="ouf_sem", success=True)
        with patch.object(instance.subprocess, "run") as call:
            def history(rows, idle="t"):
                call.return_value.stdout = (idle+"\n"+json.dumps(dict(history=rows))).encode()
                return instance.source_history(profile, "c"*64, "semantic", "db")
            self.assertEqual(history([schema,sql]), [sql])
            self.assertIn(b"discovery_request", call.call_args.kwargs["input"])
            with self.assertRaisesRegex(Exception, "BUSY"):
                history([sql],"f")
            for bad in ([sql,schema], [dict(sql,success=False)], [dict(schema,script="other"),sql]):
                with self.assertRaisesRegex(Exception, "HISTORY"):
                    history(bad)

    def test_only_the_photographed_line_can_be_retained(self):
        from module_release import instance
        from unittest.mock import Mock
        stopped = dict(Status="exited", Pid=0, Running=False, Restarting=False, StartedAt="before")
        history = [dict(version="1", type="SQL", success=True)]
        row = dict(container="old", database="db", imageId="image", configSha256=mandate.digest({}),
                   historySha256=mandate.digest(history))
        old = dict(Id="a"*64, Name="/old", State=stopped, Image="image", Config={}, Mounts=[],
                   HostConfig=dict(RestartPolicy=dict(Name="no")), RestartCount=0)
        pg = dict(old, Id="b"*64, Name="/pg", State=dict(stopped, Running=True, Status="running", Pid=17))
        batch = dict(instance={}, origin=dict(sourceCid=pg["Id"], image="image", sourceSystem="17",
                                              modules=dict(semantic=row)))
        engine = Mock()
        engine.inspect.side_effect = {"old":old, pg["Id"]:pg}.__getitem__
        with patch.object(instance, "Docker", return_value=engine), patch.object(instance, "system_id", return_value="17"), \
                patch.object(instance, "source_history", return_value=history) as observe:
            ids = instance.source_ids(batch)
            with patch.dict(old, Id="e"*64), self.assertRaisesRegex(Exception, "PREDECESSOR"):
                instance.source_proof(batch, ids)
            for obj, change in [(old["Config"], dict(User="changed")), (stopped, dict(Running=True)),
                                (old["HostConfig"]["RestartPolicy"], dict(Name="always"))]:
                with patch.dict(obj, change), self.assertRaisesRegex(Exception, "PREDECESSOR"):
                    instance.source_proof(batch, ids)
            observe.return_value = []
            with self.assertRaisesRegex(Exception, "HISTORY"):
                instance.source_proof(batch, ids)
            observe.return_value = history
            proof = instance.source_proof(batch, ids)
            with self.assertRaisesRegex(Exception, "PREDECESSOR"):
                instance.verify_stopped(batch, proof)
            pg["State"] = stopped
            instance.verify_stopped(batch, proof)
            with patch.dict(stopped, StartedAt="restarted"), self.assertRaisesRegex(Exception, "PREDECESSOR"):
                instance.verify_stopped(batch, proof)


class Return(unittest.TestCase):
    def test_unpublished_module_remains_in_return_until_parked(self):
        from tools.site_profile import window
        import test_site_generation as fixtures
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        batch = f.complete()
        state = f.root/"state"
        parent = state/"123"
        parent.mkdir(parents=True)
        run = state/"124"
        run.mkdir()
        def save(path, data):
            path.write_text(json.dumps(data))
        save(parent/"bootstrap.result", dict(instanceReceipt=batch["instanceReceipt"], bootstrapReceipts=batch["receipts"]))
        save(parent/"approvals", ["apply"])
        module = "onboarding"
        profile = batch["modules"][module]
        profile["journal"] = str(f.root)
        plan = dict(module=module, operation="module-install", generation=dict(destination=dict(
            bootstrapReceiptSha256=mandate.digest(batch["receipts"][module]))))
        stamp = mandate.digest(plan)
        journal = f.root/stamp
        journal.mkdir()
        save(parent/"onboarding.run", dict(run=run.name))
        save(parent/"onboarding.plan", dict(run=run.name, digest=stamp))
        save(run/"plan", dict(plan=plan))
        save(journal/"plan.json", plan)
        save(journal/"install-intent.json", dict(module=module, planSha256=stamp))
        save(journal/"created.json", dict(cid="c"*64))
        save(journal/"signal.json", dict(cid="c"*64))
        def step():
            return window.window(batch, state, returning=True)["next"]
        self.assertEqual(step()["inputs"]["return_plan"], stamp)
        work = parent/"guard-retirement"
        work.mkdir()
        save(work/"backup.json", {})
        self.assertEqual(step()["action"], "withdraw")
        save(work/"withdrawn.json", dict(plan=mandate.digest({})))
        self.assertEqual(step()["inputs"]["return_plan"], stamp)
        save(journal/"park-intent.json", dict(cid="c"*64))
        self.assertEqual(step()["inputs"]["return_plan"], stamp)
        save(journal/"parked.json", dict(cid="c"*64, status="ROLLED_BACK", planSha256=stamp))
        self.assertEqual(step()["action"], "restore")
        save(work/"restored.json", dict(plan=mandate.digest({})))
        self.assertIsNone(step())
        from tools.site_profile import detach_guard as guard
        from unittest.mock import Mock
        rt = Mock()
        cid = batch["instanceReceipt"]["postgresCid"]
        stopped = dict(Running=False, Restarting=False, Pid=0)
        pg = dict(Id=cid, Name="/"+batch["instance"]["container"], State=dict(stopped, Running=True),
                  HostConfig=dict(RestartPolicy=dict(Name="no")))
        writer = dict(Id="c"*64, State=stopped, NetworkSettings=dict(Networks={}),
                      HostConfig=pg["HostConfig"], Config=dict(Labels={"ouf.install.plan":stamp}))
        observed = {cid:pg, writer["Id"]:writer}
        rt.inspect.side_effect = lambda name, **kwargs: observed.get(name)
        rt.stop.side_effect = lambda value: pg.update(State=stopped)
        with patch.object(guard.instance, "Docker", return_value=rt):
            save(state/"gateway-head", dict(status="PENDING"))
            with self.assertRaisesRegex(ValueError, "GATEWAY_RETURN"):
                guard.verify_return(batch, state, parent, {})
            save(state/"gateway-head", None)
            with patch.dict(writer, State=dict(stopped, Running=True)), self.assertRaisesRegex(ValueError, "WRITER_ACTIVE"):
                guard.verify_return(batch, state, parent, {})
            rt.stop.assert_not_called()
            with patch.dict(observed, {batch["modules"]["semantic"]["container"]: writer}), self.assertRaisesRegex(
                    ValueError, "WRITER_ACTIVE"):
                guard.verify_return(batch, state, parent, {})
            rt.stop.assert_not_called()
            guard.verify_return(batch, state, parent, {})
            guard.verify_return(batch, state, parent, {})
            rt.stop.assert_called_once_with(cid)
            gateway = state/"127"
            gateway.mkdir()
            save(parent/"gateway-AVVIO.run", dict(run="127"))
            save(gateway/"gateway.apply.result", dict(run="127", status="APPLIED", digest="1"*64))
            with self.assertRaisesRegex(ValueError, "GATEWAY_RETURN"):
                guard.verify_return(batch, state, parent, {})


            reverse = state/"128"
            reverse.mkdir()
            applied = json.loads((gateway/"gateway.apply.result").read_text())
            save(gateway/"gateway.returned", dict(run="128",applied=applied,successor=None))
            save(reverse/"gateway.return.review", dict(request=dict(releaseRun="127", phase="return", digest="1"*64)))
            save(reverse/"approvals", ["return"])
            save(reverse/"gateway.return.result", dict(status="RETURNED"))
            guard.verify_return(batch, state, parent, {})


class Inventory(unittest.TestCase):
    @unittest.skipUnless(shutil.which("go"), "Serve Go per eseguire il modello di inspect")
    def test_real_inspect_template(self):
        # Execute Docker's Go text/template with its json helper on synthetic inspect JSON.
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder)/"inspect.go"
            src.write_text('''package main
import ("os"; "encoding/json"; "text/template")
func main() {
 var data struct { Format string; Doc map[string]any }
 if err := json.NewDecoder(os.Stdin).Decode(&data); err != nil { panic(err) }
 funcs := template.FuncMap{"json": func(v any) string { b,_:=json.Marshal(v); return string(b) }}
 t := template.Must(template.New("inspect").Funcs(funcs).Parse(data.Format))
 if err := t.Execute(os.Stdout,data.Doc); err != nil { panic(err) }
}''')
            cid = "a"*64
            engine = docker.Docker(dict(recovery={}, inventoryTimeoutSeconds=120))
            networks = {}
            def command(*args, deadline):
                if args[0] == "ps":
                    return cid+" db running"
                doc = dict(Id=cid, Name="/db", State=dict(Status="running", Running=True,
                    Restarting=False, StartedAt="2026-01-01T00:00:00Z", Health=dict(Status="healthy")),
                    HostConfig=dict(Memory=2**30, RestartPolicy=dict(Name="no", MaximumRetryCount=0)),
                    NetworkSettings=dict(Networks=networks))
                return subprocess.check_output(["go", "run", str(src)], cwd=folder, text=True,
                    input=json.dumps(dict(Format=args[-2], Doc=doc)),
                    env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local"))
            with patch.object(engine, "command", command):
                for n in range(3):
                    if n:
                        networks[str(n)] = dict(IPAddress=f"10.0.0.{n}",
                            IPAMConfig=None if n==1 else dict(IPv4Address="10.0.0.2"))
                    with self.subTest(count=n):
                        row, = engine.inventory({"db"})
                        self.assertEqual(row["memory"], 2**30)
                        self.assertEqual(row["networks"].keys(), networks.keys())
                        if n==2:
                            self.assertEqual(row["networks"]["2"]["static"], "10.0.0.2")
