"""Synthetic Docker documents. Only the transport and external observations are stubbed."""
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
                install=dict(user="10005:10005"), ci=dict(imageId="sha256:"+cid),
                readiness=dict(attempts=2, acceptStatus=[status], functionsPath=None))
            doc = self.docs[cid] = dict(Id=cid, Name="/"+name, Image=p["ci"]["imageId"],
                Config=dict(Env=["DB_PASSWORD=synthetic"]), Args=[], Path="/app", RestartCount=0,
                State=dict(StartedAt="2026-01-01T00:00:00Z", Pid=i+20, Running=True),
                HostConfig={}, Mounts=[], NetworkSettings=dict(Networks={}))
            plan = dict(module=name, operation="module-install", fingerprintRun="run-"+name,
                        generation=dict(destination=dict(bootstrapReceiptSha256=mandate.digest(receipt))))
            with public_output.scope(p, key_path=key):
                public_output.use_plan(plan)
                plan["profileSha256"] = public_output.binding("profile", p)
                frame = install.snapshot(doc)
            stamp = mandate.digest(plan)
            run = root / str(i)
            run.mkdir()
            (root/stamp).mkdir()
            store.save(root/f"module-{name}.installed", dict(run=run.name, planSha256=stamp, phase="apply"))
            store.save(run/"plan", dict(plan=plan))
            binding = dict(cid=cid, planSha256=stamp, frameSha256=frame)
            result = dict(binding, status="READY", readyHttp=status, imageId=doc["Image"])
            store.save(run/"apply.result", result)
            store.save(root/stamp/"receipt.json", result)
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

    def test_gateway_accepts_only_the_attested_semantic_restart(self):
        cid = "1"*64
        profile = self.cfg["modules"]["semantic"]
        doc = self.docs[cid]
        doc["Config"].update(Image=doc["Image"], Entrypoint=[doc["Path"]], Cmd=[])
        doc["HostConfig"].update(RestartPolicy=dict(Name="no"), Mounts=[], GroupAdd=[], Tmpfs={})
        request = dict(doc["Config"], HostConfig=doc["HostConfig"], NetworkingConfig=dict(EndpointsConfig={}))
        plan = store.read(self.root/"1/plan")["plan"]
        plan.update(preconditions=dict(networks={}))
        stamp = mandate.digest(plan)
        journal = self.root/stamp
        journal.mkdir()
        with public_output.scope(profile, key_path=self.cfg["fingerprintKeyFile"]):
            public_output.use_plan(plan)
            original = install.park_proof(doc)
        store.save(journal/"gate-run.json", original)
        receipt = dict(store.read(self.root/"1/apply.result"), planSha256=stamp, frameSha256=original["frameSha256"])
        store.save(journal/"receipt.json", receipt)
        store.save(self.root/"1/apply.result", receipt, replace=True)
        store.save(self.root/"1/plan", dict(plan=plan), replace=True)
        store.save(self.root/"module-semantic.installed", dict(run="1", phase="apply", planSha256=stamp), replace=True)
        doc["State"].update(StartedAt="next", Pid=123)
        self.rt.image_defaults.return_value = {}
        self.enterContext(patch.object(install, "approved_create", return_value=request))
        self.enterContext(patch.object(install, "RESTART_RECEIPTS", self.root))
        self.enterContext(patch.object(install, "restart_custody"))
        def verify():
            return gateway_operation.installed_semantic(self.root, self.cfg, None)
        with self.assertRaisesRegex(mandate.Held, "WORKER_PROOF_DRIFT"):
            verify()
        store.save(self.root/("restart-"+stamp+".json"), dict(cid=cid, planSha256=stamp, startedAt="next", pid=123))
        self.assertEqual(verify(), plan)
        for change in (dict(Id="2"*64), dict(Image="other"), dict(Args=["other"]),
                       dict(State=dict(doc["State"], Pid=124))):
            with patch.dict(doc, change), self.assertRaisesRegex(mandate.Held, "WORKER_PROOF_DRIFT"):
                verify()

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
