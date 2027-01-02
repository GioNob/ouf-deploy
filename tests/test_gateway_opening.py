"""Power cuts in the local D-213 opening, with a small offline Gateway bundle."""
from contextlib import nullcontext
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

import test_gateway_release as release
from test_gateway_release import operation, mandate, store, REQ
from scripts.a5 import local_a2, services, endpoints
from tools.platform_restart import identity, profile
from tools.site_profile import recovery, window


class Opening(unittest.TestCase):
    def setUp(self):
        fixture = release.Phases()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.base = fixture.root
        self.state = self.base/"state"
        self.state.mkdir()
        fixture.root = self.state
        self.cfg, self.admin = fixture.cfg, fixture.admin
        self.admin.data.clear()
        ci, verified = fixture.package.return_value
        path = self.state/"gateway.json"
        store.save(path, verified)
        self.cfg["d213Gateway"] = dict(path=str(path), sha256=mandate.digest(verified),
            sourceSha256=mandate.digest(verified), zipSha256=ci["zipSha256"], ingress=dict(port=443))
        self.cfg["gateway"]["values"].update({operation.PUBLIC:"public", operation.INTERNAL:"private"})
        self.enterContext(patch.object(store, "trusted", side_effect=lambda p, **kw: Path(p)))
        self.enterContext(patch.object(operation, "check_upstreams", return_value=[]))
        self.enterContext(patch.object(operation, "installed_semantic"))
        self.proof = self.enterContext(patch.object(operation, "opening_proof", return_value={"frame":"original"}))
        self.publish = self.enterContext(patch.object(operation, "publish_ingress"))
        self.enterContext(patch.object(operation, "ingress_selection", side_effect=lambda rows, side, *_:
            [r["id"] for r in rows if r["kind"] == "routes" and r[side] and r[side]["status"]]))

        def project(bundle, values, stage):
            bundle["resources"][-1]["body"]["status"] = int(stage == "APERTO")
        self.enterContext(patch.object(operation, "chatbot_routes", side_effect=project))
        self.host = host = services.Host.__new__(services.Host)
        host.plan, host.local, host.work, host.live = "installation", True, self.base, self.base
        host.c = dict(custodian="laboratorio")
        host.inputs = dict(routes={})
        self.binding = dict(installation=host.plan, custode=host.c["custodian"], commit=self.cfg["commit"])
        self.batch = dict(access=dict(gatewayCI=ci, files={"gateway.json":mandate.digest(verified)}))
        self.parent = fixture.phase(dict(REQ, phase="apply", digest=fixture.phase(REQ)["digest"]))
        self.admin.writes.clear()
        self.publish.reset_mock()
        run = local_a2.number(host.plan, "apertura")
        self.path = self.state/run
        store.begin_plan(self.path)
        store.save(self.path/"custode", self.binding)
        req = dict(REQ, run=run, opening="chatbot")
        self.req = dict(req, digest=mandate.intent(req))

    def execute(self, req):
        mandate.validate(req, self.cfg)
        return operation.GatewayRelease(self.cfg, self.state, req).execute(mandate.digest([self.binding, req]), None)

    def approve(self):
        plan = self.execute(self.req)
        self.assertEqual(plan["stage"], "APERTO")
        (self.base/"rilascio-apertura.sha256").write_text(plan["digest"])
        store.consume_approval(self.path, "apply", 1)
        return dict(self.req, phase="apply", digest=plan["digest"])

    def cut(self, req, name):
        def save(path, *args, **kw):
            store.save(path, *args, **kw)
            if path.name == name:
                raise KeyboardInterrupt
        with patch.object(operation, "save", save), self.assertRaises(KeyboardInterrupt):
            self.execute(req)

    def test_plan_review(self):
        self.cut(self.req, "gateway.plan.review")
        self.assertFalse((self.path/"gateway.plan").exists())
        self.assertEqual(self.execute(self.approve())["status"], "APPLIED")

    def test_plan_nonce(self):
        self.cut(self.req, "gateway.plan")
        before = store.read(self.path/"gateway.plan")
        self.assertEqual(self.execute(self.req)["digest"], mandate.digest(before))

    def test_snapshot(self):
        apply = self.approve()
        self.cut(apply, "gateway.snapshot")
        self.assertFalse((self.path/"gateway.apply.review").exists())
        self.assertEqual(self.execute(apply)["status"], "APPLIED")

    def test_snapshot_requires_consumed_vote(self):
        apply = self.approve()
        self.cut(apply, "gateway.snapshot")
        store.save(self.path/"approvals", [], replace=True)
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_RETRY_DRIFT"):
            self.execute(apply)
        self.assertFalse(self.admin.writes)
        self.assertFalse((self.path/"gateway.apply.review").exists())

    def test_local_snapshot_cannot_consume_vote_twice(self):
        apply = self.approve()
        self.cut(apply, "gateway.snapshot")
        store.save(self.path/"approvals", [], replace=True)
        flow = dict(steps=[dict(done=True)]*5, next=dict(workflow="gateway-release.yml", step="open"))
        with patch.object(local_a2.m, "checked_file"), \
                patch.object(store, "consume_approval", side_effect=AssertionError("second vote")), \
                self.assertRaises(services.Stop):
            local_a2.execute(self.host, self.cfg, self.batch, flow, self.state)
        self.assertEqual(store.read(self.path/"approvals"), [])

    def test_apply_review(self):
        apply = self.approve()
        self.cut(apply, "gateway.apply.review")
        self.assertEqual(store.read(self.state/"gateway-head"), dict(self.parent, run=REQ["run"]))
        self.assertEqual(self.admin.writes, [])
        self.assertEqual(self.execute(apply)["status"], "APPLIED")
        self.assertEqual(self.admin.writes, [("routes", "one")])

    def test_parent_rechecks_before_pending(self):
        apply = self.approve()
        self.cut(apply, "gateway.apply.review")
        head = store.read(self.state/"gateway-head")
        def refused():
            with self.assertRaises(mandate.Held):
                self.execute(apply)
            self.assertEqual(store.read(self.state/"gateway-head"), head)
            self.assertFalse(self.admin.writes)
            self.assertFalse(self.publish.called)
            (self.path/"gateway.apply.held").unlink()
        with patch.object(operation, "connect", return_value=nullcontext((self.admin, release.restarted("other")))):
            refused()
        with patch.dict(self.admin.data["routes", "one"], status=1):
            refused()
        with patch.object(self.proof, "return_value", {"frame":"other"}):
            refused()
        for name, value in (("approvals", []), ("gateway.plan", {}), ("gateway.snapshot", {}),
                            ("gateway.apply.review", {}), ("gateway.apply.0.intent", {})):
            path = self.path/name
            data = path.read_bytes() if path.exists() else None
            store.save(path, value, replace=True)
            refused()
            if data:
                path.write_bytes(data)
            else:
                path.unlink()

    def test_retry_after_result_and_after_head(self):
        apply = self.approve()
        self.cut(apply, "gateway.apply.result")
        result = self.execute(apply)
        self.assertEqual(result["status"], "APPLIED")
        self.assertEqual(self.execute(apply), result)
        self.assertEqual(self.admin.writes, [("routes", "one")])

    def test_list_get_paths(self):
        # A window pins the exact LIST value. A differing raw GET must
        # identify the field without publishing the values or writing.
        self.admin.data.clear()
        self.state.joinpath("gateway-head").unlink()
        self.cfg["d213Gateway"].pop("ingress")
        req = dict(REQ, windowRun="123", run="80")
        req.update(digest=mandate.intent(req))
        before = dict(uri="/old", status=0)
        self.admin.data["routes", "one"] = before
        fixture = release.Phases()
        self.addCleanup(fixture.doCleanups)
        fixture.root, fixture.cfg = self.state, self.cfg
        # Feed both Admin parsers the same record inside different envelopes.
        parser = release.Admin("unused", 0, "/admin", "", Mock())
        record = dict(key="/store/routes/one", value=dict(before, id="one", update_time=1))
        direct = dict(record, modifiedIndex=2)
        parser._request = lambda method, path, *args: (200, release.encoded(
            direct if path.endswith("/one") else dict(list=[record], total=1)))
        listed = self.admin.list_resources
        self.admin.list_resources = lambda kind: parser.list_resources(kind) if kind == "routes" else listed(kind)
        self.assertEqual(parser.get_raw(dict(kind="routes", id="one")), parser.list_resources("routes")["one"])
        self.enterContext(patch.object(operation, "private_projection", return_value="avvio"))
        fixture.window_photo([release.row("routes", "one", before)])
        apply = dict(req, phase="apply", digest=self.execute(req)["digest"])
        get_raw = self.admin.get_raw
        direct["value"] = dict(record["value"], update_time=12345678)
        self.admin.get_raw = lambda row: parser.get_raw(row) if row["kind"] == "routes" else get_raw(row)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_DRIFT"):
            self.execute(apply)
        self.assertNotIn(("routes", "one"), self.admin.writes)
        diag = store.read(self.state/"80/gateway.apply.diagnostics")
        self.assertEqual(diag[-1]["paths"], ["update_time: changed"])
        self.assertNotIn("12345678", str(diag))

    def pending(self, running):
        from test_platform_restart import Engine
        from tools.platform_restart import controller
        from tools.module_release import supervised_gate
        roles = profile.GATED
        engine = Engine(dict(levels=[dict(containers=[dict(containerName=k) for k in roles])], governedElsewhere=[]))
        modules = {k:dict(module=k, container=k, journal=str(self.base/k), resilience=dict(restart=True),
                          install={}, networks={}, gate=dict(command=["app"]),
                          readiness=dict(port=8443,path="/ready"), generation={}, dockerSocket="socket") for k in roles}
        self.batch.update(modules=modules, instance=dict(dockerSocket="socket"),
            recovery=dict(reserveMiB=1, services={k:dict(name=k,memoryBytes=64<<20) for k in roles}))
        self.cfg.update(modules=modules)
        for key in ("profile.json", "a2.json"):
            store.save(self.base/key, self.cfg)
        store.save(self.base/"d213.json", self.batch)
        terminals = {}
        for role in roles:
            cid = engine.rows[role]["cid"]
            stamp = mandate.digest(role)
            run = str(int(cid, 16))
            store.save(self.state/("module-"+role+".installed"), dict(run=run, planSha256=stamp))
            path = self.base/role/stamp
            path.mkdir(parents=True)
            terminals[role] = path/"receipt.json"
            store.save(terminals[role], dict(operation="module-install", imageId="image", frameSha256=stamp))
            if role == "mcp":
                (self.state/run).mkdir()
                store.save(self.state/run/"maintenance.proof", dict(cid=cid, planSha256=stamp,
                           frameSha256=stamp, status="SUCCEEDED"))
            engine.rows[role].update(memory=64<<20, running=running, status="running" if running else "exited")
        self.host.created = self.base
        self.host.compile = Mock(return_value=self.batch)
        self.host.state = dict(pending="apertura", done=dict(banche=mandate.digest(self.batch),
                               moduli="m8", catalogo=mandate.digest(self.cfg), gateway="generation"))
        apply = self.approve()
        self.admin.on_write = Mock(side_effect=TimeoutError)
        self.assertEqual(self.execute(apply)["status"], "RETRY")
        self.admin.on_write = Mock()
        self.publish.reset_mock()
        self.enterContext(patch.object(services, "A2", self.base))
        self.enterContext(patch.object(local_a2.m, "checked_file"))
        self.enterContext(patch.object(endpoints, "Services")).return_value.m8.return_value = "m8"
        def docker(cfg):
            engine.cfg = cfg
            return engine
        engine.release_launch = lambda cid: dict(Id=cid, Image="image", Config=dict(
            Entrypoint=supervised_gate.ENTRY, Cmd=["app"]), Name="/"+next(
                k for k,r in engine.rows.items() if r["cid"] == cid))
        def gate_state(step, *_):
            row = engine.rows[step["containerName"]]
            return (row["startedAt"], 123), "application" if running or row.get("open") else "armed"
        engine.gate_state = gate_state
        def signal(step, *_):
            self.assertEqual(self.publish.call_args.args[1], [])
            engine.rows[step["containerName"]]["open"] = True
        self.enterContext(patch.object(controller.Controller, "signal_gate", side_effect=signal))
        self.enterContext(patch.object(controller, "application_ready", return_value=True))
        self.enterContext(patch.object(controller, "receipt"))
        self.enterContext(patch.object(recovery, "STATE", self.base/"platform"))
        self.enterContext(patch.object(recovery, "Docker", docker))
        self.enterContext(patch.object(recovery.install, "filehash", return_value="a"*64))
        self.enterContext(patch("os.sysconf", create=True, return_value=1<<20))
        for target, key in ((profile,"custody"), (profile,"private_dir"), (identity,"custody"),
                            (identity,"maintenance_lock")):
            self.enterContext(patch.object(target, key))
        def history(state, journal, role, **kw):
            return dict(operation="module-install", preconditions=dict(networks={}, bindCustody=[])), terminals[role]
        self.enterContext(patch.object(identity, "module_history", side_effect=history))
        self.gate = self.enterContext(patch.object(identity, "install_gate", wraps=identity.install_gate))
        pinned = {k:engine.rows[k]["cid"] for k in roles}
        engine.install_frame = lambda cid: (cid, mandate.digest(next(k for k in roles if engine.rows[k]["cid"] == cid)), [], {})
        self.enterContext(patch.object(window, "install_receipt", side_effect=lambda b,s,k:dict(cid=pinned[k])))
        def flow(*args, **kwargs):
            head = store.read(self.state/"gateway-head")
            return dict(steps=[dict(done=head["status"]=="APPLIED") for _ in range(7)],
                        next=dict(step="resume", workflow="gateway-release.yml", phase="apply", run=head["run"]))
        self.enterContext(patch.object(window, "window", side_effect=flow))
        def advance(host, batch, flow):
            name, _ = local_a2.job(batch, flow, host.plan)
            self.assertEqual(name, "apertura")
            self.assertEqual(flow["next"]["run"], apply["run"])
            local_a2.execute(host, self.cfg, batch, flow, self.state)
        self.enterContext(patch.object(local_a2, "advance", side_effect=advance))
        return engine

    def resume(self, running):
        engine = self.pending(running)
        self.assertEqual(self.host.reconcile("moduli", "m8"), "m8")
        self.assertEqual(store.read(self.state/"gateway-head")["status"], "PENDING")
        self.assertEqual(self.host.reconcile("apertura", None), mandate.digest(self.batch))
        self.assertEqual(store.read(self.state/"gateway-head")["status"], "APPLIED")
        self.assertEqual(self.admin.writes, [("routes","one")])
        self.assertEqual(self.gate.call_count, len(profile.GATED))
        self.assertEqual(len(engine.changes), 0 if running else len(profile.GATED))

    def test_pending_skip(self):
        self.resume(True)

    def test_pending_cold(self):
        self.resume(False)

    def test_pending_is_private_and_bound(self):
        engine = self.pending(False)
        with self.assertRaises(recovery.GatewayWait):
            recovery.resume_modules(self.batch, self.state, roles={"mcp"})
        with patch.object(identity, "release_locks"):
            self.host.reconcile("proxy", "proxy")
        self.assertEqual(self.publish.call_args.args[1], [])
        self.publish.reset_mock()
        for path, replacement in ((self.path/"custode", {}), (self.path/"approvals", []),
                                  (self.state/"gateway.json", {}),
                                  (self.path/"gateway.apply.review", {}),
                                  (self.state/"gateway-head", dict(status="PENDING", phase="return", run=self.path.name)),
                                  (self.state/"gateway-head", dict(status="PENDING", phase="apply", run="80"))):
            original = path.read_bytes()
            store.save(path, replacement, replace=True)
            with self.assertRaises(services.Stop):
                self.host.reconcile("moduli", "m8")
            path.write_bytes(original)
        with patch.dict(self.host.state["done"], gateway="other"), self.assertRaises(services.Stop):
            self.host.reconcile("moduli", "m8")
        with patch.object(operation, "connect", return_value=nullcontext((self.admin, release.restarted("other")))), \
                self.assertRaises(services.Stop):
            self.host.reconcile("moduli", "m8")
        (self.base/"rilascio-apertura.sha256").write_text("0"*64)
        with self.assertRaises(services.Stop):
            self.host.reconcile("moduli", "m8")
        self.assertFalse(engine.changes)
        self.assertFalse(self.publish.called)

    def test_pending_denied_module(self):
        engine = self.pending(False)
        with patch.dict(engine.rows["semantic"], cid="e"*64), self.assertRaisesRegex(profile.Held, "GENERATION_CID_DRIFT"):
            self.host.reconcile("moduli", "m8")
        launch = engine.release_launch
        with patch.object(engine, "release_launch", lambda cid: dict(launch(cid), Image="other")), \
                self.assertRaisesRegex(profile.Held, "INSTALL_RECEIPT_DRIFT"):
            self.host.reconcile("moduli", "m8")
        frame = engine.install_frame
        for mounts, nets, reason in (([{}], {}, "INSTALL_MOUNT_DRIFT"), ([], {"other":{}}, "INSTALL_NETWORK_DRIFT")):
            with patch.object(engine, "install_frame", lambda cid: (*frame(cid)[:2], mounts, nets)), \
                    self.assertRaisesRegex(profile.Held, reason):
                self.host.reconcile("moduli", "m8")
        self.assertFalse(engine.changes)

    def test_opening_mandate(self):
        self.cut(self.req, "gateway.plan.review")
        def retry(req, index):
            return mandate.gateway_retry(self.path, req, mandate.digest([self.binding, req]), index)
        self.assertTrue(retry(self.req, 0))
        apply = self.approve()
        self.cut(apply, "gateway.snapshot")
        self.assertTrue(retry(apply, 1))
        self.cut(apply, "gateway.apply.review")
        self.assertTrue(retry(apply, 1))
        with self.assertRaises(mandate.Held):
            retry(apply, 2)
