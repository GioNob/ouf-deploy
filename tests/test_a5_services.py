"""Task 971. Nessuna chiamata a Docker, systemd, IAM o GitHub."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
import os
from unittest.mock import Mock, patch
import tempfile
from types import SimpleNamespace
from scripts.a5 import endpoints

from test_a5_machine import example
from scripts.a5 import services as s
from tools.site_profile import foundation as f


class Cut(BaseException):
    pass


class Fake:
    def __init__(self):
        self.plan = "a"*64
        self.state = None
        self.current = {}
        self.changes = []
        self.errors = []

    def preflight(self):
        return self.errors

    def save(self, data):
        self.state = copy.deepcopy(data)

    def reconcile(self, step, expected):
        if step not in self.current:
            self.changes.append(step)
            self.current[step] = step+"-id"
        return self.current[step]


class Services(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("builtins.print"))

    def test_interruption_before_and_after_each_effect(self):
        for step in s.STEPS:
            for after in (False, True):
                with self.subTest(step=step, after=after):
                    h = Fake()
                    run = h.reconcile
                    def crash(name, expected):
                        if name == step:
                            if after:
                                run(name, expected)
                            raise Cut
                        return run(name, expected)
                    with patch.object(h, "reconcile", crash), self.assertRaises(Cut):
                        s.converge(h, True)
                    self.assertEqual(h.state["pending"], step)
                    self.assertEqual(s.converge(h, True), [])
                    self.assertEqual(s.converge(h, True), [])
                    self.assertEqual(h.changes, list(s.STEPS))

    def test_started_service_is_awaited_in_place(self):
        clock = [0]
        time = SimpleNamespace(monotonic=lambda:clock[0], sleep=lambda s:clock.__setitem__(0, clock[0]+s))
        with patch.object(endpoints, "time", time):
            late = Mock(side_effect=[TimeoutError, TimeoutError, "pronto"])
            self.assertEqual(endpoints.ready(late), "pronto")
            self.assertEqual(clock[0], 2)
            with self.assertRaises(TimeoutError):
                endpoints.ready(Mock(side_effect=TimeoutError))
            self.assertEqual(clock[0], 2+endpoints.READY_SECONDS)
            # Un errore di identità non si aspetta.
            wrong = Mock(side_effect=ValueError)
            with self.assertRaises(ValueError):
                endpoints.ready(wrong)
            wrong.assert_called_once_with()

    def test_wait_and_drift(self):
        h = Fake()
        with patch.object(h, "reconcile", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            s.converge(h, True)
        self.assertEqual(h.state["pending"], s.STEPS[0])
        s.converge(h, True)
        h.current[s.STEPS[0]] = "foreign"
        with self.assertRaises(s.Stop):
            s.converge(h, True)
        h.plan = "b"*64
        with self.assertRaises(s.Stop):
            s.converge(h, True)
        h.plan = "a"*64
        del h.state["done"][s.STEPS[1]]
        with self.assertRaises(s.Stop):
            s.converge(h, True)

    def test_all_errors_before_writes(self):
        h = Fake()
        self.assertEqual(s.converge(h, False), list(s.STEPS))
        h.errors = ["rete", "profilo", "immagine"]
        with self.assertRaises(s.Stop) as exc:
            s.converge(h, True)
        for key in h.errors:
            self.assertIn(key, str(exc.exception))
        self.assertIsNone(h.state)
        self.assertFalse(h.changes)
        errors = " ".join(s.parameters({}))
        for key in s.model():
            self.assertIn(key, errors)

    def test_runner_token_not_in_command(self):
        c = example()
        cfg = dict(repository="test/example", runnerName="temporary")
        runner = dict(unit="temporary.service", label="label-test", archive="/opt/media/archive",
                      tokenFile="/private/file")
        args = s.runner_command(c, cfg, runner, 1001, "worker")
        self.assertIn("--property=StandardInput=file:/private/file", args)
        self.assertNotIn("--token", args)
        self.assertIn("--property=Type=notify", args)
        self.assertIn("--uid=robot", args)
        self.assertIn("label-test", args)

    def test_reject_foreign_container_and_resume_after_create(self):
        calls = []
        cid = "d"*64
        def docker(*args):
            calls.append(args)
            if "{{json .HostConfig}}" in args:
                return json.dumps(f.protections.host("control", 512 << 20))
            return cid if args[0] == "ps" else "false"
        args = f.protections.cli("control", 512 << 20)+["image"]
        self.assertEqual(f.container(docker, "owner=test", "svc", args, role="control"), cid)
        self.assertEqual(calls[-1], ("start", cid))
        self.assertNotIn("create", [c[0] for c in calls])
        with self.assertRaises(ValueError):
            f.container(docker, "owner=test", "svc", args, expected="c"*64, role="control")

    def test_certificate_journal_keeps_clock_readings(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))/"giornale.json"
        row = dict(items=dict(iam=dict(phase="LIVE", started=1798542000.25)))
        path.write_text(json.dumps(row))
        with self.assertRaises(ValueError):
            s.load(path)
        self.assertEqual(s.clocked(path), row)
        source = Path(s.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(source, r"[^a-z]load\([^)]*(journal|giornale|scadenze)")

    def test_retry_not_ready(self):
        with self.assertRaises(TimeoutError):
            f.expect({"status":"RETRY"}, "READY")
        with self.assertRaises(ValueError):
            f.expect({"status":"HELD","reason":"INVALID"}, "READY")

    def test_private_gateway_wait_resumes_owner_before_other_modules(self):
        host = s.Host.__new__(s.Host)
        host.created = Path("created")
        host.inputs = dict(routes={})
        host.state = dict(done=dict(banche=s.contract.digest({})), pending='moduli')
        host.compile = lambda path: {}
        flow = dict(steps=[dict(done=False)]*5, next=dict(workflow="gateway-release.yml", phase="apply"))
        with (tempfile.TemporaryDirectory() as tmp, patch.object(s,"A2",Path(tmp)),
              patch.object(endpoints,"Services"), patch.object(s.window,"window",return_value=flow),
              patch.object(s.recovery,"resume_modules",side_effect=s.recovery.GatewayWait),
              patch.object(host,"next_job") as job):
            state = Path(tmp)/"state"
            state.mkdir()
            (state/"gateway-head").touch()
            (state/"module-onboarding.installed").touch()
            with self.assertRaises(TimeoutError):
                host.reconcile("moduli",None)
            job.assert_called_once_with({}, flow=flow)
            flow["next"]["phase"] = "return"
            with self.assertRaises(TimeoutError):
                host.reconcile("moduli",None)
            job.assert_called_once()

    @patch.object(endpoints.clock, "require_ready", lambda: None)
    def test_interrupted_before_launcher(self):
        for last in ("moduli","lettori","apertura"):
            host = s.Host.__new__(s.Host)
            host.state = dict(done=dict.fromkeys(s.STEPS[:s.STEPS.index(last)+1],"pin"), pending=None)
            host.created, host.live = Path("created"), Path("live")
            host.compile = lambda path: {}
            host.state["done"]["banche"] = s.contract.digest({})
            with patch.object(endpoints,"Services") as peer, patch.object(s,"load",return_value={}), \
                    patch.object(s.recovery,"resume_modules") as resume, \
                    patch.object(host,"local_steps",side_effect=AssertionError):
                peer.return_value.m8.return_value = "cid"
                self.assertEqual(host.reconcile("moduli","cid"),"cid")
                resume.assert_called_once_with({},s.A2/"state",roles=set(s.profile.GATED)-{"mcp"})
                if last == "apertura":
                    peer.return_value.m8.reset_mock()
                    with patch.object(host,"local_steps") as opened:
                        peer.return_value.m8.side_effect = lambda *a, **k: self.assertTrue(opened.called)
                        host.reconcile("apertura","pin")
                    # Only now can M8 reach MCP and call itself ready.
                    peer.return_value.m8.assert_called_once_with("pin",operational=True)
                    resume.assert_called_with({},s.A2/"state",roles={"mcp"})

    @patch.object(endpoints.clock, "require_ready", lambda: None)
    def test_m8_is_not_asked_to_reach_mcp_before_it_exists(self):
        service = endpoints.Services.__new__(endpoints.Services)
        service.a = dict(m8Ip="192.0.2.9",m8Port=9443,m8Host="m8.example.test",
                         storage=dict(root="/s",spaces={"mcp.config":dict(name="mcp")}))
        service.s, service.images, service.gen, service.root = {}, dict(m8="image"), "g", Path("/r")
        service.h = SimpleNamespace(created=Path("/c"))
        answers = {"/health/live":204,"/health/ready":503}
        with patch.object(endpoints.base,"m8_args",return_value=[]), patch.object(service,"start",return_value="cid"), \
                patch.object(endpoints.ssl,"create_default_context"), \
                patch.object(endpoints,"request",side_effect=lambda ip,port,path,*a: (answers[path],b"")):
            self.assertEqual(service.m8(None),"cid")
            with self.assertRaises(TimeoutError):
                service.m8("cid",operational=True)
            answers["/health/ready"] = 204
            self.assertEqual(service.m8("cid",operational=True),"cid")
            answers["/health/live"] = 503
            with patch.object(endpoints,"READY_SECONDS",0), self.assertRaises(TimeoutError):
                service.m8("cid")

    @patch.object(endpoints.clock, "require_ready", lambda: None)
    def test_m8_just_started_is_waited_for_in_the_same_step(self):
        service = endpoints.Services.__new__(endpoints.Services)
        service.a = dict(m8Ip="192.0.2.9",m8Port=9443,m8Host="m8.example.test",
                         storage=dict(root="/s",spaces={"mcp.config":dict(name="mcp")}))
        service.s, service.images, service.gen, service.root = {}, dict(m8="image"), "g", Path("/r")
        service.h = SimpleNamespace(created=Path("/c"))
        with patch.object(endpoints.base,"m8_args",return_value=[]), \
                patch.object(service,"start",return_value="cid") as start, \
                patch.object(endpoints.ssl,"create_default_context"), patch.object(endpoints.time,"sleep"), \
                patch.object(endpoints,"request",side_effect=[TimeoutError,(503,b""),(204,b"")]):
            self.assertEqual(service.m8(None),"cid")
        start.assert_called_once()

    def test_model_and_help_offline(self):
        def cli(arg):
            return subprocess.check_output([sys.executable, "-B", "-I", "-S", str(Path(s.__file__)), arg])
        self.assertEqual(json.loads(cli("modello")), s.model())
        for word in (b"controlla", b"prepara", b"75"):
            self.assertIn(word, cli("--help"))

    def test_executor_lost_reply_and_new_plan(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        batch = work/"draft"
        batch.mkdir()
        for path in (batch/"a2.json", work/"profile.json"):
            path.write_text("{}")
        def plan(action):
            return json.dumps(dict(planSha256="a"*64,files={"a":dict(action=action)}))
        invoke = self.enterContext(patch.object(s,"run",return_value=plan("create")))
        self.enterContext(patch.object(s,"A2",work))
        self.enterContext(patch.object(s.m,"checked_file"))
        with self.assertRaises(TimeoutError):
            s.install_executor(batch,work)
        approval = work/"a2-draft.sha256"
        approval.write_text("b"*64)
        with self.assertRaises(s.Stop):
            s.install_executor(batch,work)
        approval.write_text("a"*64)
        invoke.side_effect = [plan("create"),TimeoutError(),plan("unchanged")]
        with self.assertRaises(TimeoutError):
            s.install_executor(batch,work)
        self.assertEqual(s.install_executor(batch,work),s.contract.digest({}))
        self.assertEqual([c.args[4] for c in invoke.call_args_list].count("apply"),1)

    def test_external_iam_requires_exact_receipt_and_watch(self):
        host = object.__new__(s.Host)
        host.c = dict(iamKind="existing-iam")
        host.cfg = s.model()
        host.root = Path("test")
        host.site = dict(iamHost="login.example.test",iamPort=443,domain="api.example.test",
            realm="test",gatewayPort=443,access=dict(privateHost="private.example.test",privatePort=9443,
            exchangeHost="exchange.example.test",m8Host="m8.example.test",m8Port=8443,
            installationId="test",certificates=dict(iam=dict(chain="external"))))
        proof = dict(kind="existing-iam",installationId="test",issuer=s.access.origins(host.site)["issuer"])
        self.enterContext(patch.object(s,"private",return_value=proof))
        gate = self.enterContext(patch("tools.iam_profile.plan.gate",return_value=dict(status="HELD")))
        with self.assertRaises(s.Stop):
            host.check_iam()
        gate.return_value = dict(status="VERIFIED")
        host.check_iam()
        proof["issuer"] += "-other"
        with self.assertRaises(s.Stop):
            host.check_iam()

    def test_discovery_ignores_foreign_key_location(self):
        site = dict(iamHost="id.example.test", iamPort=443, domain="api.example.test", realm="test",
            gatewayPort=443,access=dict(privateHost="p.example.test",exchangeHost="e.example.test",
            privatePort=8443,m8Host="m.example.test",m8Port=9443,certificates=dict(iam=dict(chain="ca"))))
        self.enterContext(patch.object(endpoints.ssl,"create_default_context"))
        call = self.enterContext(patch.object(endpoints,"request",return_value=(200,json.dumps(dict(
            issuer=s.access.origins(site)["issuer"],jwks_uri="https://other.example.test/keys")))))
        with self.assertRaises(s.Stop):
            endpoints.issuer_key(site,site["iamHost"])
        self.assertEqual(call.call_count,1)

    def test_resume_uses_only_bound_container(self):
        host = SimpleNamespace(site=dict(access={},recovery=dict(etcd=dict(network="protected"))),
            cfg=dict(addresses={},images={}), c=example(), root=Path("root"),work=Path("work"),
            machine_done={"reti":{"test-net":"a"*64}},plan="a"*64,docker=Mock())
        app = endpoints.Services(host)
        args = ["--network","test-net","--ip","10.8.0.4",*f.protections.cli("iam",64<<20),"image"]
        cid = "e"*64
        net = dict(IPAddress="10.8.0.4",NetworkID="a"*64,Aliases=[],IPAMConfig=dict(IPv4Address="10.8.0.4"))
        def inspect(running):
            return json.dumps([cid,"/test-a-iam","image","no",f.protections.host("iam",64<<20),{"test-net":net},running,{}])
        host.docker.side_effect = [cid,inspect(False),"exited 137",cid,inspect(True)]
        self.assertEqual(app.start("iam",args,"image",cid),cid)
        self.assertEqual(host.docker.call_args_list[3].args,("start",cid))
        net["IPAddress"]="10.8.0.5"
        host.docker.side_effect = [cid,inspect(True)]
        with self.assertRaises(s.Stop):
            app.start("iam",args,"image",cid)

    def test_private_proxy_and_tls_validation(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("gateway.key","gateway.pem","ca.pem"):
            (folder/name).write_text("synthetic")
        site = dict(domain="x.example.test", gatewayPort=443, modules=dict(udp=dict(ip="192.0.2.3")),
                    access=dict(privateHost="p.example.test", privatePort=9443, control=dict(ip="192.0.2.4")))
        config, listener = f.apisix(site,"gateway",folder,["x.example.test"],[],[])
        self.assertEqual(listener["client"]["ca"],"synthetic")
        self.assertIn("proxy_ssl_verify on",config["nginx_config"]["http_server_location_configuration_snippet"])
        self.assertEqual(config["apisix"]["ssl"]["listen"],[dict(port=9443)])
        self.assertEqual(config["nginx_config"]["http"], {"client_max_body_size":"104857600"})
        # An empty list stops APISIX at startup: the ingress has no variables of its own.
        self.assertEqual(config["nginx_config"]["envs"], ["OUF_OIDC_WAIT_DIR"])
        (folder/"public.key").write_text("synthetic")
        (folder/"public.pem").write_text("synthetic")
        public, _ = f.apisix(site,"public",folder,["x.example.test"],[],[])
        self.assertNotIn("envs", public["nginx_config"])
        config, _ = f.apisix(site,"gateway",folder,["x.example.test"],[],["KEY_A"])
        self.assertEqual(config["nginx_config"]["envs"], ["KEY_A", "OUF_OIDC_WAIT_DIR"])
        # Without this every person would share the address, and the limits, of the ingress.
        config, _ = f.apisix(site,"gateway",folder,["x.example.test"],[],[],ingress="192.0.2.7")
        self.assertEqual(config["nginx_config"]["http"], dict(client_max_body_size="104857600", real_ip_header="X-Forwarded-For",
                         real_ip_recursive="on", real_ip_from=["192.0.2.7/32", "127.0.0.1/32"]))

    def test_directories_reach_the_disk_before_their_name(self):
        """A power cut kept the name of a new directory and emptied its files, signing keys included."""
        import ast
        root = Path(__file__).resolve().parents[1]
        elsewhere = {"artifacts.py", "raccolta.py"}  # They collect the kit, never on the installed machine.
        weak, seen = [], 0
        for folder in ("scripts/a5", "tools/site_profile", "tools/storage", "tools/cert_autorenew",
                       "tools/analysis_mandate_deploy", "tools/module_release", "tools/privileged_executor"):
            for path in (root/folder).glob("*.py"):
                if path.name in elsewhere:
                    continue
                for node in ast.walk(ast.parse(path.read_text(encoding="utf8"))):
                    text = ast.unparse(node) if isinstance(node, ast.FunctionDef) else ""
                    if any(k in text for k in ("stage.rename(", "staging.rename(", "pair.rename(")):
                        seen += 1
                        if not any(k in text for k in ("os.sync(", "os.fsync(", "commit(path)")):
                            weak.append(path.name+":"+node.name)
        self.assertGreater(seen, 5)
        self.assertEqual(weak, [])

    def test_no_local_iam_in_external_recovery(self):
        from tools.platform_restart import profile
        roles = [r for group in profile.ORDER for r in group if r not in profile.OPTIONAL and r != "iam"]
        generation = dict(strategy="D-213",roles={k:k for k in roles},active={k:f"{i:064x}" for i,k in enumerate(roles)},
                          retained={},externalIam=True)
        cfg = dict(generation=generation, governedElsewhere=[],levels=[dict(containers=[
            dict(containerName=k,gate=dict(identity=dict(module=k,source="module-install")))]) for k in roles])
        profile.validate_generation(cfg)
        del generation["externalIam"]
        with self.assertRaises(profile.Held):
            profile.validate_generation(cfg)

    def test_listener_wait_after_put_and_readback(self):
        import contextlib
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("gateway.key", "gateway.pem", "ca.pem"):
            (folder/name).write_text("synthetic")
        cert = dict(id="gateway", snis=["example.test"],cert="synthetic",key="synthetic",
                    client={"ca":"synthetic"})
        admin = dict(admin_listen=dict(ip="127.0.0.1",port=9180))
        config = dict(deployment=dict(role="traditional",admin=admin))
        (folder/"config.yaml").write_text(json.dumps(config))
        (folder/"apisix.yaml").write_text(json.dumps(dict(ssls=[cert])))
        inv = dict(root=str(folder),socket="test",docker={"gateway":{"name":"unit"}})
        row = dict(certificate=str(folder/"gateway.pem"),names=cert["snis"],
                   files=[dict(path=str(folder/name)) for name in ("gateway.pem","gateway.key")])
        table = dict(inventory=inv,rows=dict(gateway=row))
        reply = (200,json.dumps(dict(value=cert)))
        client = Mock(base="/apisix/admin")
        client._request.side_effect = [(404,""),(201,""),(503,""),reply]
        modules = dict(yaml=SimpleNamespace(safe_load=json.loads),
            gateway_admin=SimpleNamespace(connect=lambda cfg:contextlib.nullcontext((client,{"cid":"local"}))))
        with patch.dict(sys.modules,modules), \
                patch.object(endpoints.runtime,"inspect",side_effect=[["local"],["local"],["other"]]):
            with self.assertRaises(TimeoutError):
                endpoints.runtime.publish_listener(table)
            endpoints.runtime.publish_listener(table)
            with self.assertRaises(ValueError):
                endpoints.runtime.publish_listener(table)
        self.assertEqual([r.args[0] for r in client._request.call_args_list],["GET","PUT","GET","GET"])
        self.assertTrue(all(r.args[1] == "/apisix/admin/ssls/gateway" for r in client._request.call_args_list))

    def test_internal_network_conflicts_on_resume(self):
        net = dict(Name="n",Driver="bridge",Scope="local",Internal=True,EnableIPv6=False,
                   Id="a"*64,Labels={"ouf.a5":"p"},Containers={"cid":{"Name":"gate"}},
                   IPAM=dict(Config=[{"Subnet":"10.8.0.0/24"}]))
        inspect = lambda members:s.m.inspect_network(net,"n","10.8.0.0/24","p",members=members)
        self.assertEqual(inspect({"gate"}),"a"*64)
        with self.assertRaises(s.Stop):
            inspect({"other"})
        with self.assertRaises(s.Stop):
            inspect(set())

    def test_runner_receipt_never_reuses_consumed_file(self):
        host = object.__new__(s.Host)
        host.c = example()
        host.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        token = host.work/"input"
        token.touch()
        host.r = dict(unit="temporary.service",label="label-test",archive="/media/runner",tokenFile=str(token))
        host.a2 = dict(runnerName="temp",repository="test/example")
        host.machine_done = dict(utenti={"runner":[1001,1001]})
        host.token = Mock()
        host.local, host.inputs = False, dict(routes={})
        job = dict(step="banche", workflow="d213-databases.yml", run="11", inputs={"id":"original"})
        served = []
        active = False
        def system(*args, **kw):
            nonlocal active
            if args[0]=="systemd-run":
                served.append((job["run"], args[-3]))
                active = True
                return ""
            return dict(ActiveState="active" if active else "inactive",User="robot",Type="notify",
                        Transient="yes").get(args[4],"")
        def resume():
            with self.assertRaises(TimeoutError):  # Wait for the workflow receipt.
                host.next_job({})
        with patch.object(s,"run",side_effect=system) as run, \
                patch.object(s.window,"window",return_value=dict(next=job)), \
                patch("tools.site_profile.operations.dispatch") as dispatch:
            resume()
            resume()
            active = False
            job.update(run="12", workflow="gateway-release.yml", step="gateway")
            resume()  # File already consumed.
            token.unlink(missing_ok=True)
            resume()  # Runner absent.
            self.assertEqual(served, [("11", "label-test")])
            self.assertEqual(job["run"], "12")
            token.touch()
            os.utime(token, (1, 1))
            resume()
            self.assertEqual(served, [("11", "label-test"), ("12", "label-test")])
            dispatch.assert_not_called()
        jobs = [call.args for call in run.call_args_list if call.args[0] == "systemd-run"]
        self.assertEqual(len(jobs), 2)
        self.assertEqual(jobs[0], jobs[1])

    def test_iam_approval_only_for_changes(self):
        host = object.__new__(s.Host)
        host.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        host.plan = "a"*64
        host.draft = host.work/"draft"
        host.iam_changes = Mock(return_value=[dict(additions=[])])
        host.approve_iam()
        host.iam_changes.return_value = [dict(additions=[{}],approvalSha256="b"*64)]
        with self.assertRaises(TimeoutError):
            host.approve_iam()
        path = host.work/"iam.sha256"
        with patch.object(s.m,"checked_file"):
            path.write_text("0"*64)
            with self.assertRaises(s.Stop):
                host.approve_iam()
            path.write_text(s.contract.digest(dict(plan=host.plan,changes=["b"*64])))
            host.approve_iam()


class ManagedKeycloak(unittest.TestCase):
    def setUp(self):
        from tools.site_profile import keycloak as kc
        self.kc = kc
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = self.root/"servizi"
        self.work.mkdir()
        (self.root/"clients").mkdir()
        (self.root/"clients/master").write_text("a"*64)
        pg = dict(container="new-pg", network="apps", subnet="192.0.2.0/24")
        self.site = dict(root=str(self.root), postgres=pg, realm="test", iamHost="id.example.test",
                         iamPort=8443, dockerSocket="/local", recovery=dict(iam=2048),
                         access=dict(iamKind="keycloak-ouf", certificates=dict(iam=dict(uid=1000))))
        image = "sha256:"+"c"*64
        plan = dict(pg, operation="postgres-instance", sourceSystem=None, sourceCid=None, networkId="b"*64,
                    image=image, initialImage=image, databaseRoles=dict(iam=[kc.DATABASE, kc.ROLE]),
                    journal=str(self.root/"journal"), dockerSocket="/local")
        stamp = kc.digest(plan)
        self.peer = dict(plan, system="456", postgresCid="c"*64, planSha256=stamp, status="READY")
        journal = self.root/"journal"/("instance-"+stamp)
        journal.mkdir(parents=True)
        for name, row in (("plan", plan), ("receipt", self.peer)):
            (journal/(name+".json")).write_text(json.dumps(row))
        self.ip = "192.0.2.13"

    def test_interrupted_iam_bootstrap_and_readback(self):
        kc = self.kc
        profile, body, folder = kc.binding(self.site, self.peer, self.ip)
        stamp = kc.digest(body)
        facts = dict(system="456", roleOid=None, databaseOid=None, owner=None, safe=None,
                     open=False, enabled=False, login=False, pristine=True)
        calls = []
        b = kc.bootstrap
        def sql(query):
            if query == b.CATALOG:
                return facts.copy()
            calls.append(query)
            if query == b.ROLE:
                facts.update(roleOid="71", safe=True)
            elif query == b.DATABASE:
                facts.update(databaseOid="43", owner="71")
                raise KeyboardInterrupt
            else:
                self.assertEqual(query, b.OPEN)
                facts.update(open=True, enabled=True, pristine=False)

        with patch.object(b, "prepare_database", side_effect=lambda *a: facts.update(
                login=True, connectionLimit=b.instance.pg_capacity.CONNECTIONS["iam"])):
            with self.assertRaises(KeyboardInterrupt):
                b.apply(profile, stamp, sql)
            first = (folder/"password").read_bytes()
            receipt = b.apply(profile, stamp, sql)
            self.assertEqual(receipt["status"], "CREATED")
            self.assertEqual(receipt, b.apply(profile, stamp, sql))
            self.assertEqual(calls, [b.ROLE, b.DATABASE, b.OPEN])
            self.assertEqual(first, (folder/"password").read_bytes())
            facts.update(databaseOid="99")
            self.assertEqual(b.apply(profile, stamp, sql)["status"], "HELD")
        with patch.object(kc.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"t")) as run:
            kc.verify(self.site, self.peer)
            self.assertIn("oid=43", run.call_args.args[0])
            self.assertIn("rid=71", run.call_args.args[0])
            self.assertIn(b"pg_stat_ssl", run.call_args.kwargs["input"])
            self.assertNotIn(first.decode(), str(run.call_args))
            run.return_value.stdout = b"f"
            with self.assertRaises(ValueError):
                kc.verify(self.site, self.peer)

    def test_only_configuration_file_contains_passwords(self):
        kc = self.kc
        # Simulate root-owned publication on unprivileged test hosts.
        def put(path, data, gid=0):
            if path.exists():
                self.assertEqual(data, path.read_bytes())
            path.write_bytes(data)
        original = Path.lstat
        def info(path):
            current = original(path)
            if path.parent == self.work:
                return SimpleNamespace(st_mode=0o100440, st_uid=0, st_gid=1000, st_nlink=1)
            return current
        with patch.object(kc.bootstrap, "apply", return_value=dict(status="CREATED")), \
                patch.object(kc.instance, "password", return_value="b"*64), \
                patch.object(f, "put", side_effect=put), patch.object(Path, "lstat", info):
            args = kc.prepare(self.site, self.peer, self.work, self.ip, "image", "admin", {})
            with self.assertRaisesRegex(ValueError, "ricevuta"):
                kc.prepare(self.site, self.peer, self.work, self.ip, "image", "admin", {})
            _, _, journal = kc.binding(self.site, self.peer, self.ip)
            journal.mkdir()
            (journal/"receipt.json").write_text("{}")
            self.assertEqual(args, kc.prepare(self.site, self.peer, self.work, self.ip, "image", "admin", {}))
        self.assertIn("--db=postgres", args)
        self.assertIn("--cache=local", args)
        self.assertIn("--db-pool-max-size=10", args)
        self.assertEqual(args[args.index("--memory")+1], str(2048 << 20))
        self.assertIn("--db-url=jdbc:postgresql://new-pg:5432/ouf_iam?sslmode=verify-full&sslrootcert=/lab/ca.pem", args)
        self.assertIn("dst=/opt/keycloak/conf/keycloak.conf,readonly", " ".join(args))
        self.assertNotIn("dst=/opt/keycloak/data,", " ".join(args))
        self.assertFalse(any(arg.startswith("--env") for arg in args))
        for value in ("a"*64, "b"*64):
            self.assertIn(value, (self.work/"keycloak.conf").read_text())
            self.assertNotIn(value, (self.work/"iam.env").read_text()+str(args))

    def test_order_and_pre_bootstrap_recovery(self):
        self.assertLess(s.STEPS.index("gateway"), s.STEPS.index("banche"))
        self.assertLess(s.STEPS.index("banche"), s.STEPS.index("iam"))
        external = SimpleNamespace(c=dict(iamKind="existing-iam"))
        self.assertLess(s.steps(external).index("iam"), s.steps(external).index("banche"))
        host = s.Host.__new__(s.Host)
        host.c, host.draft = self.site["access"], self.root
        host.state = dict(done={}, pending="banche")
        db = dict(journal=self.peer["journal"], instanceSha256=self.peer["planSha256"])
        draft = dict(databases=dict(mcp=db))
        (host.draft/"d213.json").write_text(json.dumps(draft))
        events = []
        def resume(batch):
            events.append("bootstrap")
            raise TimeoutError
        host.next_job = resume
        with patch.object(endpoints, "Services") as services, patch.object(s.d213, "database_result", side_effect=TimeoutError):
            services.return_value.postgres.side_effect = events.append
            for kind in ("keycloak-ouf", "existing-iam"):
                with self.subTest(kind=kind):
                    host.c["iamKind"] = kind
                    events.clear()
                    with self.assertRaises(TimeoutError):
                        host.reconcile("banche", None)
                    self.assertEqual(events, [self.peer["postgresCid"], "bootstrap"])
            db["instanceSha256"] = "0"*64
            (host.draft/"d213.json").write_text(json.dumps(draft))
            events.clear()
            with self.assertRaises(TimeoutError):
                host.reconcile("banche", None)
            self.assertEqual(events, ["bootstrap"])
