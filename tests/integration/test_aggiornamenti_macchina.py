"""A2, dispatcher, package, migrazione e lettori su file locali. Motore e firma doppi."""
from contextlib import nullcontext
import io
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/"tests"), str(Path(__file__).parent)]
import test_module_release_java as java
import test_module_release as native
from test_module_release import OLD, NEW
import aggiornamenti_macchina as lab
import test_prova_macchina as vm
import prova_macchina
import mandate
import module_operation as executor
import module_receipt
import store
from module_release import contract, flyway, frame, history
from tools.platform_restart import controller, identity, register


class Installed(unittest.TestCase):
    def setUp(self):
        module = self.module
        self.runner = identity.subprocess.run
        p, rt, rows, db = self.enterContext(java.fixture("udp" if module in ("semantic", "onboarding") else module))
        p["module"] = module
        if module == "ingestion":
            # The legacy fixture starts with a disabled migrator. D-213 uses
            # the same Java command and datasource on both generations.
            p.pop("candidate")
            doc = rt.docs[OLD]
            cmd = p["gate"]["command"] = p["gate"]["command"][:3]
            doc["Config"]["Cmd"] = cmd
            doc["Args"] = doc["Config"]["Entrypoint"][1:] + cmd
            doc["Config"]["Env"] = [s for s in doc["Config"]["Env"] if not s.startswith("SPRING_")]

        self.rt = rt
        self.db = db
        db[:] = rows
        self.enterContext(patch.object(flyway, "inventory", return_value=rows))
        root = Path(p["journal"])
        state = self.state = root/"state"
        state.mkdir()
        self.enterContext(patch.object(lab, "A2", root))
        self.enterContext(patch.object(lab, "STATE", state))
        self.enterContext(patch.object(identity, "custody"))
        self.enterContext(patch.object(identity, "release_locks", return_value=nullcontext()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **kw: Path(path)))
        self.enterContext(patch.object(store, "sync_dir"))
        if getattr(self, "real_signing", False):
            self.enterContext(patch.object(module_receipt, "trusted", store.trusted))
        else:
            self.enterContext(patch.object(module_receipt, "signing_key"))
            self.enterContext(patch.object(module_receipt, "attest"))
        self.enterContext(patch.object(executor.operation, "Docker", return_value=rt))
        self.installer = runpy.run_path(str(ROOT/"scripts/install-ouf-a2.py"))
        entry = runpy.run_path(str(ROOT/"scripts/ouf-a2-executor"))
        self.enterContext(patch.object(lab.runpy, "run_path", return_value=entry))
        p.update(schema="ouf.module-install.v1", install={"binds":[]}, generation={},
                 resilience=dict(restart=True, memory=None))
        p["readiness"].update(path="/actuator/health/readiness",
                              functionsPath="/actuator/health/functions" if module == "onboarding" else None)
        for k in ("oldImage","retainedName","failedName"):
            p.pop(k, None)
        p["migration"]["rollbackCompatible"] = False
        ci = lab.package(p, root, 1121)
        with zipfile.ZipFile(root/(ci["zipSha256"]+".zip")) as z:
            rt.blob = z.read("image.tar.gz")
        with io.BytesIO(rt.blob) as stream:
            meta, _ = contract.image_metadata(stream, False)
            conf = json.loads(meta[json.loads(meta["manifest.json"])[0]["Config"]])
            self.assertEqual(conf["config"]["Labels"]["org.opencontainers.image.version"], "banco-1121")
        rt.docs[OLD]["Image"] = p["ci"]["imageId"]
        # RFC 8032, Ed25519 test vector 1. The cold catalogue reads the actual SPKI.
        public = root/"pub"
        public.write_bytes(identity.SPKI + bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
        signer = dict(privateKey=str(root/"key"), publicKey=dict(path=str(public), sha256=lab.sha(public.read_bytes())))
        spec = dict(ci=ci, receiptSigning=signer, rollbackCompatible=True, retainedName="retained", failedName="failed")
        self.cfg = dict(modules={module:p}, moduleReleases={module:spec}, d213Gateway={},
                        branch="sprint/1121", commit="a"*40, repositoryId=1, environment="env", environmentId=2,
                        reviewerIds=[3], runnerName="lab")
        rt.p = contract.ordinary_release(self.cfg, module)
        store.save(root/"profile.json", self.cfg)
        binding = dict(executorRoot=str(root), journalRoot=str(root), module=module, source="module-install")
        self.platform = dict(generation=dict(active={"fixture":OLD}, retained={}), governedElsewhere=[],
                             levels=[dict(containers=[dict(containerName="fixture", gate=dict(identity=binding))])])
        # D-213 approval itself is covered in test_release_register. Use one direct install.
        plan = dict(module=module, operation=history.INSTALL, ci=p["ci"],
                    preconditions=dict(bindCustody=[], networks={key: {"NetworkID": "e"*64} for key in p["networks"]}))
        stamp = contract.digest(plan)
        req = dict(module=module, operation=history.INSTALL, phase="apply", digest=stamp, run="12")
        receipt = dict(operation=history.INSTALL, planSha256=stamp, status="READY",
                       cid=OLD, imageId=p["ci"]["imageId"], frameSha256="f"*64)
        run = state/"12"
        run.mkdir()
        store.save(run/"approvals", ["apply"])
        store.save(run/"apply.review", dict(request=req, review="b"*64))
        store.save(run/"plan", dict(status="PLANNED", planSha256=stamp, plan=plan))
        store.save(run/"apply.result", receipt)
        store.save(state/("module-"+module+".installed"), dict(run="12", phase="apply", planSha256=stamp))
        tx = root/stamp
        tx.mkdir()
        for key, data in {"plan": plan, "receipt": receipt, "created": dict(cid=OLD),
                          "generation": dict(cid=OLD, generation="f"*64),
                          "signal": dict(cid=OLD, generation="f"*64)}.items():
            store.save(tx/(key+".json"), data)

    def private_csv_frame(self, name):
        self.rt.docs[OLD]["Config"]["Env"].append(name+"=/storage/example")
        key = self.state.parent/"fingerprint"
        key.write_bytes(b"k"*32)
        key.chmod(0o600)
        self.cfg["fingerprintKeyFile"] = str(key)
        store.save(self.state.parent/"profile.json", self.cfg, replace=True)


class Semantic(Installed):
    module = "semantic"

    def test_weekly_source_follows_signed_semantic_even_with_pending_delivery(self):
        from tools.site_profile import ontopia_refresh as refresh
        root = self.state.parent
        pin = lab.sha(b"active")
        def inventory(doc, *, jar_digest=None, **kw):
            if jar_digest is not None:
                jar_digest.append(pin)
            return self.db
        with patch.object(flyway, "inventory", side_effect=inventory):
            tip = lab.release(self.cfg, self.module)
        tx = root/tip["planSha256"]
        self.assertEqual(store.read(tx/"receipt.json")["jarSha256"], pin)
        active = store.read(tx/"plan.json")["ci"]
        p = self.cfg["modules"]["semantic"]
        p["inbox"] = str(root/"inbox")
        self.cfg["moduleReleases"]["semantic"]["ci"]["zipSha256"] = "d"*64
        store.save(root/"profile.json", self.cfg, replace=True)
        with patch.object(identity, "EXECUTOR", root), patch.object(identity, "verify_signature") as verify:
            with self.assertRaises(identity.Held):
                refresh.semantic_source(root, self.cfg)
            (tx/"receipt.ed25519").touch()
            self.assertEqual(refresh.semantic_source(root, self.cfg), (active, pin))
            verify.assert_called_once()


class Onboarding(Installed):
    module = "onboarding"

    def test_return_with_private_csv_frame(self):
        self.private_csv_frame("OUF_ONBOARDING_STAGING_ACCESS_KEY_FILE")
        defaults = {}
        contract.package(self.rt.p, image_defaults=defaults)
        self.enterContext(patch.object(self.rt, "image_defaults", return_value=defaults))
        self.rt.fault = "readiness"
        installed = store.read(self.state/"module-onboarding.installed")

        def registry(*args):
            row = register.module_record(self.cfg, self.state, self.module, self.cfg["modules"][self.module])
            self.assertFalse(row["daGuardare"])
            return json.dumps(dict(moduli=[row]))

        with patch.object(sys, "path", sys.path.copy()), patch.object(lab.subprocess, "check_output", registry):
            lab.rollback(ROOT)
        self.assertIn("MANAGEMENT_ENDPOINTS_WEB_BASEPATH=/banco-1121", self.rt.docs[NEW]["Config"]["Env"])
        self.assertEqual(self.rt.events.count("signal:2"), 1)
        self.assertEqual(self.rt.events.count("signal:1"), 1)
        self.assertEqual(store.read(self.state/"module-onboarding.installed"), installed)
        self.assertFalse((self.state/"module-onboarding.ready").exists())
        self.assertEqual(identity.current_generation(self.platform)["generation"],
                         dict(active={"fixture":OLD}, retained={"failed":NEW}))


class Ingestion(Installed):
    module = "ingestion"

    def test_second_module_publishes_only_after_signing(self):
        def sign(_, directory, *, issue=False):
            if issue:
                self.assertFalse((self.state/"module-ingestion.ready").exists())
                self.assertEqual(store.read(directory/"receipt.json")["status"], "READY")
                (directory/"receipt.ed25519").touch()

        with patch.object(module_receipt, "attest", side_effect=sign):
            tip = lab.release(self.cfg, self.module)
        self.assertTrue((self.state.parent/tip["planSha256"]/"receipt.ed25519").is_file())
        with patch.object(identity, "verify_signature"):
            current = identity.current_generation(self.platform)
        self.assertEqual(current["generation"]["active"]["fixture"], NEW)


class Release(Installed):
    module = "udp"

    def tls_module(self):
        from tools.cert_autorenew import runtime
        from tools.module_release import supervised_gate
        from tools.platform_restart import docker
        self.enterContext(patch.object(identity, "EXECUTOR", self.state.parent))
        p = self.cfg["modules"]["udp"]
        app = dict(name=p["container"], imageId=p["ci"]["imageId"], journal=p["journal"], command=p["gate"]["command"])
        inv = dict(docker=dict(udp=app), socket=p["dockerSocket"])
        original = store.read(self.state/"module-udp.installed")["planSha256"]
        def inspect(_, op, *args):
            if op != "inspect":
                return b""
            fmt, cid = args[-2:]
            image = self.rt.docs[cid]["Image"]
            if fmt == docker.GATE_INSPECT:
                return json.dumps([cid, "/fixture", "running", next(epochs), 73, image, supervised_gate.ENTRY, app["command"]])
            if fmt.startswith("["):
                return json.dumps([original, self.rt.docs[cid]["Config"]["Labels"].get("ouf.release.plan"), image])
            return original.encode()
        epochs = iter(["before", "after"])
        self.enterContext(patch.object(runtime, "docker", side_effect=inspect))
        self.enterContext(patch.object(docker, "pid1_state", side_effect=["application", "armed"]))
        return runtime, inv, app

    def test_tls_after_release(self):
        from test_platform_restart import signing_fixture, sign
        root = self.state.parent
        with patch.object(identity.subprocess, "run", self.runner):
            signer = signing_fixture(root)
        self.cfg["moduleReleases"]["udp"]["receiptSigning"]["publicKey"] = signer["publicKey"]
        store.save(root/"profile.json", self.cfg, replace=True)
        runtime, inv, app = self.tls_module()
        runtime.installed(inv, app, OLD)
        tip = lab.release(self.cfg, "udp")
        receipt = root/tip["planSha256"]/"receipt.json"
        with self.assertRaises(runtime.flow.Pending):
            runtime.installed(inv, app, NEW)
        with patch.object(identity.subprocess, "run", self.runner):
            sign(receipt, signer, root/"fixture-key")
        def verify(args, **kw):
            self.assertEqual(Path(args[0]), Path("/usr/bin/openssl"))
            return self.runner([signer["openssl"]["path"], *args[1:]], **kw)
        with patch.object(identity.subprocess, "run", side_effect=TimeoutError), self.assertRaises(runtime.flow.Pending):
            runtime.installed(inv, app, NEW)
        with patch.object(identity.subprocess, "run", side_effect=verify):
            runtime.restart_module(inv, app, NEW)
            with self.assertRaises(runtime.flow.Pending):
                runtime.installed(inv, app, OLD)
            receipt.with_suffix(".ed25519").write_bytes(bytes(64))
            with patch.object(runtime, "inspect", return_value=(NEW, 73, None, {})), self.assertRaisesRegex(
                    runtime.flow.Blocked, "RECEIPT"):
                runtime.sample(dict(inventory=inv, rows={}), "udp")

    def test_tls_after_return(self):
        self.rt.fault = "readiness"
        with patch.object(lab, "BROKEN", "udp"):
            lab.release(self.cfg, "udp")
        runtime, inv, app = self.tls_module()
        runtime.restart_module(inv, app, OLD)
        with self.assertRaises(runtime.flow.Pending):
            runtime.installed(inv, app, NEW)

    def test_signed_publication_cut(self):
        class PowerLost(BaseException):
            pass

        def cut():
            self.assertEqual(store.read(self.state/"module-udp.ready")["phase"], "migrate")
            raise PowerLost

        with self.assertRaises(PowerLost):
            lab.release(self.cfg, "udp", cut)
        with self.assertRaises(identity.Held):
            identity.current_generation(self.platform)
        pointer = store.read(self.state/"module-udp.ready")
        tx = self.state.parent/pointer["planSha256"]
        (tx/"receipt.ed25519").touch()
        with patch.object(identity, "verify_signature") as signature:
            actual = identity.current_generation(self.platform)
            signature.assert_called_once()
            self.assertEqual(actual["generation"], dict(active={"fixture":NEW}, retained={"retained":OLD}))
            self.assertEqual(self.platform["generation"]["active"]["fixture"], OLD)
            original = store.read(self.state/"module-udp.installed")["planSha256"]
            profile = self.cfg["modules"]["udp"]
            networks = {key: dict(IPAMConfig=dict(IPv4Address=ep["ipv4"]), Aliases=ep["aliases"], NetworkID="")
                        for key, ep in profile["networks"].items()}
            binding = self.platform["levels"][0]["containers"][0]["gate"]["identity"]
            docker = Mock(cfg=actual)
            docker.install_frame.return_value = (NEW, original, [], networks)
            docker.release_label.return_value = pointer["planSha256"]
            live = self.rt.docs[NEW]
            context = {}
            identity.install_gate(binding, self.state, profile, "fixture", live, docker, context)
            self.assertEqual(context["planSha256"], pointer["planSha256"])
            docker.release_label.return_value = original
            with self.assertRaises(identity.Held):
                identity.install_gate(binding, self.state, profile, "fixture", live, docker, {})
            self.platform["generation"]["active"]["fixture"] = "9"*64
            with self.assertRaises(identity.Held):
                identity.current_generation(self.platform)

    def test_automatic_return_and_partial_evidence(self):
        self.rt.fault = "readiness"
        with patch.object(lab, "BROKEN", "udp"):
            target = lab.release(self.cfg, "udp")
        actual = identity.current_generation(self.platform)
        self.assertEqual(actual["generation"], dict(active={"fixture":OLD}, retained={"failed":NEW}))
        report = register.module_record(self.cfg, self.state, "udp", self.cfg["modules"]["udp"])
        self.assertFalse(report["daGuardare"])
        self.assertIn(history.RETURN, [row["stato"] for row in report["tentativi"]])
        tx = self.state.parent/target["planSha256"]
        store.save(tx/"restore-signal.json", {}, replace=True)
        with self.assertRaises(identity.Held):
            identity.current_generation(self.platform)

    def test_installed_mount_order_is_not_identity(self):
        doc = self.rt.docs[OLD]
        doc["Config"]["Labels"] = {"ouf.install.plan":"f"*64}
        doc["Mounts"] = [dict(Destination="/trust"), dict(Destination="/app/data")]
        expected = frame.snapshot(doc)
        doc["Mounts"].reverse()
        self.assertEqual(frame.snapshot(doc), expected)
        doc["Mounts"][0]["Destination"] = "/app/other"
        self.assertNotEqual(frame.snapshot(doc), expected)

    def test_transient_flyway_read_reuses_gated_process(self):
        # tools/privileged_executor/module_operation.py:738-741 scrive RETRY con
        # automatic e digest. Il lettore deve ricevere anche la prima risposta.
        dispatch = lab.dispatch
        pending = {}
        def call(cfg, req, *args, **kw):
            phase = req["phase"]
            if phase in ("apply", "migrate") and phase not in pending:
                pending[phase] = dict(req)
                with patch.object(flyway, "checkpoint", side_effect=contract.Held("FLYWAY_READ_FAILED")):
                    retry = dispatch(cfg, req)
                self.assertEqual((retry["status"], retry["automatic"]), ("RETRY", True))
                self.assertNotIn("signal:2", self.rt.events)
                return retry
            if phase in pending:
                self.assertEqual(req, pending[phase])
            return dispatch(cfg, req, *args, **kw)
        with patch.object(lab, "dispatch", side_effect=call), patch("time.sleep") as pause:
            tip = lab.release(self.cfg, self.module)
        self.assertEqual([c.args for c in pause.call_args_list], [(15,), (15,)])
        self.assertEqual(self.rt.events.count("create"), 1)
        self.assertEqual(self.rt.events.count("signal:2"), 1)
        self.assertEqual(store.read(self.state/tip["run"]/"approvals"), ["apply","migrate"])

    def test_closed_reason_from_held_only(self):
        from macchina_guest import failure
        for reason, expected in (("GATE_CHANGED", " Codice GATE_CHANGED"), ("NEVER_RENDER", "")):
            with patch.object(lab, "dispatch", return_value=dict(status="HELD", reason=reason)):
                try:
                    lab.release(self.cfg, "udp")
                except mandate.Held as exc:
                    self.assertRegex(failure(exc), r"^Posizione aggiornamenti_macchina\.py \d+ Held"+expected+"$")
                else:
                    self.fail("Rifiuto ignorato")

    def test_automatic_retry_requires_matching_plan(self):
        # tools/privileged_executor/module_operation.py:678-681, plan.retry
        def changed(cfg, req):
            return dict(status="RETRY", digest="altro", automatic=True, reason="WORKER_PENDING")
        with patch.object(lab, "dispatch", side_effect=changed) as send, patch("time.sleep") as pause:
            with self.assertRaisesRegex(ValueError, "RETRY"):
                lab.release(self.cfg, self.module)
        self.assertEqual(send.call_count, 1)
        pause.assert_not_called()

    def test_pending_refused_before_launch(self):
        self.db.pop()
        with self.assertRaisesRegex(mandate.Held, "FLYWAY_BASELINE_CHANGED"):
            lab.release(self.cfg, "udp")
        self.assertNotIn("signal:2", self.rt.events)
        self.assertEqual(identity.current_generation(self.platform)["generation"],
                         dict(active={"fixture":OLD}, retained={"failed":NEW}))
        row = register.module_record(self.cfg, self.state, "udp", self.cfg["modules"]["udp"])
        self.assertFalse(row["daGuardare"])
        self.assertIn(history.RETURN, [a["stato"] for a in row["tentativi"]])
        from tools.site_health import site
        services = dict(fixture=dict(cid=OLD))
        status = dict(boot="boot", profile="pin", enabled=True, at=100, services=services)
        with patch.object(site, "BOOT", Mock(read_text=lambda: "boot")), patch.object(site, "load", return_value=status):
            self.assertEqual(site.guardian(dict(self.platform, receipts=str(self.state)), "pin", 101), services)
        self.assert_install_gate(OLD)
        self.assert_copy_catalogue()
        tx = next(self.state.parent.glob("*/rollback-intent.json")).parent
        store.save(tx/"release-signal.json", dict(cid=NEW))
        with self.assertRaises(identity.Held):
            identity.current_generation(self.platform)

    def assert_install_gate(self, cid, *, tip=None, previous=()):
        binding = self.platform["levels"][0]["containers"][0]["gate"]["identity"]
        docker = Mock(cfg=self.platform)
        if tip:
            docker.release_label.return_value = tip["planSha256"]
        profile = self.cfg["modules"]["udp"]
        networks = {k:dict(Aliases=v["aliases"]+[prior[:12] for prior in previous],
                           IPAMConfig=dict(IPv4Address=v["ipv4"]), NetworkID="e"*64)
                    for k,v in profile["networks"].items()}
        docker.install_frame.return_value = (cid, store.read(self.state/"module-udp.installed")["planSha256"],
                                             [], networks)
        def gate():
            identity.install_gate(binding, self.state, profile, profile["container"], self.rt.docs[cid], docker, {})
        gate()
        next(iter(networks.values()))["Aliases"].append("foreign")
        with self.assertRaisesRegex(identity.Held, "INSTALL_NETWORK_DRIFT"):
            gate()

    def assert_copy_catalogue(self):
        from scripts.a5 import sito_freddo as cold
        from tools.platform_restart import profile
        from tools.site_profile import d213
        from tools.module_release import instance
        root = self.state.parent
        peer = dict(postgresCid="a"*64, system="system")
        batch = dict(instanceReceipt=peer, recovery=dict(services=dict(etcd=dict(name="fixture"))),
                     receipts={m:dict(database=m) for m in d213.MODULES})
        image = self.rt.docs[OLD]["Image"]
        docs = [batch, {}, dict(profileSha256="pin"),
                dict(postgres=dict(volume="vol"), access=dict(iamKind="local", installationId=root.name)),
                dict(done=dict(docker=cold.sha(cold.canonical({}))))]
        responses = ["fixture\nfailed", cold.ENGINE[1], json.dumps([NEW,"exited","no",{}]),
                     json.dumps([OLD,image,[dict(Type="volume", Name="vol")],True,"no"]), "vol",
                     json.dumps(dict(header=dict(revision=1),kvs=[dict(key="k",value="v")],count=1))]
        real = Path.read_bytes
        executor = root/"executor"
        executor.mkdir(exist_ok=True)
        key = identity.SPKI + bytes(32)
        (root/"pub").write_bytes(key)
        self.cfg["moduleReleases"][self.module]["receiptSigning"]["publicKey"]["sha256"] = cold.sha(key)
        store.save(executor/"profile.json", self.cfg)
        with patch.object(identity,"EXECUTOR",executor), patch.object(identity,"release_locks"), \
                patch.object(cold,"read_json",side_effect=docs), patch.object(cold,"mirror"), \
                patch.object(cold.attese,"sources",return_value={}), \
                patch.object(Path,"read_bytes",lambda p: real(p) if p.exists() else b"profile"), patch.object(profile,"load_profile",return_value=self.platform), \
                patch.object(cold,"command",side_effect=responses), patch.object(instance,"system_id",return_value="system"), \
                patch.object(cold.campione,"sql",side_effect=lambda peer, db, *_: db.encode()), \
                patch.object(cold.m,"BINARIES",[]), patch.object(cold,"digest_file"):
            self.assertEqual(cold.catalogue(root)["images"], dict(fixture=image))

    def test_boot_completes_only_signed_tip(self):
        pointer = self.state/"module-udp.ready"
        def loss(tip):
            self.assertFalse(pointer.exists())
            self.assertEqual(tip["phase"], "migrate")
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            lab.release(self.cfg, "udp", loss, before_pointer=True)
        source = next(self.state.glob("*/migrate.result"))
        tx = self.state.parent/store.read(source)["planSha256"]
        binding = self.platform["levels"][0]["containers"][0]["gate"]["identity"]
        with self.assertRaises(identity.Held):
            controller.reconcile_publications([binding])
        self.assertFalse(pointer.exists())
        (tx/"receipt.ed25519").touch()
        with patch.object(identity, "verify_signature"):
            stage = store.read(tx/"migration-plan.json")
            store.save(tx/"migration-plan.json", dict(stage, flywayReview={}), replace=True)
            with self.assertRaises(identity.Held):
                controller.reconcile_publications([binding])
            self.assertFalse(pointer.exists())
            store.save(tx/"migration-plan.json", stage, replace=True)
            controller.reconcile_publications([binding])
            controller.reconcile_publications([binding])
            self.assertEqual(identity.current_generation(self.platform)["generation"]["active"]["fixture"], NEW)
        self.assertEqual(store.read(source.parent/"approvals"), ["apply","migrate"])
        self.assertEqual(self.rt.events.count("signal:2"), 1)

    def test_changed_part_has_a_printable_name(self):
        before = dict(HostMemory="a", NetAddress="b", Id="c")
        kind = lab.changed(before, dict(before, HostMemory="z", NetAddress="y"))
        self.assertEqual(kind.__name__, "CambiatoHostMemoryNetAddress")
        self.assertEqual(lab.changed(before, before).__name__, "Cambiato")
        self.assertLessEqual(len(lab.changed({}, {"Host"+"x"*60:1}).__name__), 40)

    def test_signed_predecessor_after_copy(self):
        self.private_csv_frame("AWS_SHARED_CREDENTIALS_FILE")
        tip = lab.release(self.cfg, "udp")
        root = self.state.parent
        live = self.rt.docs[NEW]
        live["State"].update(StartedAt="restarted", Pid=71)
        live["NetworkSettings"]["SandboxID"] = "9"*64
        spec = self.cfg["moduleReleases"]["udp"]
        spec.update(retainedName="second", failedName="second-failed")
        self.rt.blob = native.artifact(spec, root, image_env=["KEEP=fixture"])
        self.rt.p = p = contract.ordinary_release(self.cfg, "udp")
        req = dict(module="udp", phase="plan", run="321")
        op = executor.ModuleRelease(self.cfg, self.state, req)
        def plan():
            with executor.operation.public_output.scope(p, key_path=op.key_path):
                return executor.operation.plan(p, self.rt, previous_release=op.previous_release)
        with patch.object(executor, "RESTART_RECEIPTS", root, create=True):
            self.assertEqual(plan()["reason"], "PREDECESSOR_START_UNPROVEN")
            stamp = tip["planSha256"]
            store.save(root/("restart-"+stamp+".json"), dict(cid=NEW, planSha256=stamp,
                                                            startedAt="restarted", pid=71))
            with patch.dict(live["Config"], Env=["CHANGED=1"]):
                self.assertEqual(plan()["reason"], "PREDECESSOR_CHANGED")
            approved = plan()
            self.assertEqual(approved["status"], "PLANNED", approved)
            self.assertEqual(approved["plan"]["predecessorPlanSha256"], stamp)
            with patch.dict(live["State"], Pid=72):
                self.assertEqual(plan()["reason"], "PREDECESSOR_START_UNPROVEN")
            store.save(root/"profile.json", self.cfg, replace=True)
            third = "4"*64
            with patch.multiple(native, OLD=NEW, NEW=third):
                next_tip = lab.release(self.cfg, "udp", predecessor=live["Image"])
            for release in (tip, next_tip):
                (root/release["planSha256"]/"receipt.ed25519").touch()
            with patch.object(identity, "verify_signature"):
                generation = identity.current_generation(self.platform)["generation"]
                self.assertEqual(generation, dict(active=dict(fixture=third),
                                                  retained=dict(retained=OLD, second=NEW)))

                self.assert_install_gate(third, tip=next_tip, previous=(OLD, NEW))

    def test_second_delivery_keeps_first_signer(self):
        tip = lab.release(self.cfg, "udp")
        root = self.state.parent
        (root/tip["planSha256"]/"receipt.ed25519").touch()
        merge = self.installer["retain_releases"]
        old = self.cfg["moduleReleases"]["udp"]
        modules = dict(self.cfg["modules"], ingestion={})
        current = dict(modules=modules, moduleReleases=dict(ingestion=old), d213Gateway={})
        merge(current, self.cfg)
        self.assertEqual(current["moduleReleases"], dict(udp=old, ingestion=old))
        store.save(root/"profile.json", current, replace=True)
        with patch.object(identity, "verify_signature") as verified:
            self.assertEqual(identity.current_generation(self.platform)["generation"]["active"]["fixture"], NEW)
            verified.assert_called_once()
        current["moduleReleases"]["udp"] = dict(old, receiptSigning={})
        with self.assertRaisesRegex(ValueError, "MODULE_RECEIPT_KEY_CHANGED"):
            merge(current, self.cfg)

    def test_semantic_installed_release(self):
        profile = dict(self.cfg["modules"]["udp"], module="semantic")
        cfg = dict(self.cfg, modules=dict(semantic=profile),
                   moduleReleases=dict(semantic=self.cfg["moduleReleases"]["udp"]))
        self.assertTrue(contract.ordinary_release(cfg, "semantic")["sameSchema"])

    def test_no_scope_extension(self):
        spec = self.cfg["moduleReleases"]["udp"]
        spec["rollbackCompatible"] = False
        with self.assertRaises(contract.Held):
            contract.ordinary_release(self.cfg, "udp")
        spec["rollbackCompatible"] = True
        spec["migration"] = {}
        with self.assertRaises(contract.Held):
            contract.ordinary_release(self.cfg, "udp")


class Machine(unittest.TestCase):
    def test_weekly_builder_uses_published_artifact_and_signed_jar(self):
        from tools.site_profile import ontopia_refresh as refresh
        original = dict(imageId="first")
        active = dict(imageId="second")
        batch = dict(modules=dict(semantic=dict(ci=original)), ontopia=dict(jarSha256="a"*64))
        def unpack(archive, jar, locations, migrations, collect):
            collect(b"active")
        with patch.object(refresh, "semantic_source", create=True,
                          return_value=(active, lab.sha(b"active"))), patch.object(
                          refresh.contract, "package", return_value={}) as package, patch.object(
                          refresh.d213, "java_rows", side_effect=unpack):
            self.assertEqual(refresh.builder(ROOT, batch), b"active")
            self.assertEqual(package.call_args.args[0]["ci"], active)
            with patch.object(refresh, "semantic_source", return_value=(active, "b"*64)), self.assertRaises(ValueError):
                refresh.builder(ROOT, batch)

    def test_mcp_reservations_wait_and_sql_fence_lives_through_stop(self):
        from module_release import postgres
        from module_release.generation import Retry
        from urllib.parse import urlsplit
        db = dict(postgresCid="a"*64, database="ouf", role="writer", socket="/var/run/postgresql")
        rt = Mock(p=dict(migration=dict(database=db), dockerSocket="/local"))
        rt.inspect.return_value = {"Id": db["postgresCid"]}
        target = urlsplit("postgresql://writer@pg/ouf?sslmode=verify-full"), "writer", "ouf"
        with patch.object(postgres, "database_target", return_value=target), patch.object(
                postgres.subprocess, "Popen") as start, patch.object(postgres.select, "select", return_value=([1], [], [])):
            pg = start.return_value.__enter__.return_value
            pg.stdout.readline.side_effect = [b"MCP_RESERVATIONS_PENDING\n", b"DRAINED\n", b"t\n"]
            with self.assertRaisesRegex(Retry, "MCP_RESERVATIONS_PENDING"), postgres.admission(rt, {}):
                self.fail("reserved")
            pg.stdin.close.assert_called_once()
            pg.stdin.close.reset_mock()
            with postgres.admission(rt, {}) as confirm:
                confirm()
                pg.stdin.close.assert_not_called()
            pg.stdin.close.assert_called_once()
            self.assertIn("IN SHARE MODE NOWAIT", postgres.ADMISSION)
            self.assertIn("state='RESERVED'", postgres.ADMISSION)

    def test_mcp_busy_then_release_and_worker_retry(self):
        import test_module_release_mcp as mcp
        from module_release import postgres
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        cfg, p, rt = case.cfg, case.p, case.rt
        root = case.root
        ci = p["ci"]
        p.update(schema="ouf.module-install.v1", generation=dict(role="writer"), install=dict(user="10005:10005"),
                 resilience=dict(restart=True, memory=None), ci=dict(ci, imageId=rt.docs[OLD]["Image"]))
        p["readiness"]["functionsPath"] = None
        p["migration"].update(mode="dedicated", command=["/usr/local/bin/ouf-mcp","migrate"],
                              migrations=[dict(version=v, checksum=c) for v,c,_ in case.db["history"]],
                              targetSchemaSha256=contract.digest(sorted(map(contract.digest, case.db["schema"]))))
        p["migration"]["database"]["version"] = 0
        signer = dict(privateKey=str(root/"key"), publicKey=dict(path=str(root/"pub"), sha256="d"*64))
        cfg.update(d213Gateway={}, moduleReleases=dict(mcp=dict(ci=ci, receiptSigning=signer,
                   rollbackCompatible=True, retainedName="retained", failedName="failed")))
        rt.p = contract.ordinary_release(cfg, "mcp")
        self.enterContext(patch.object(module_receipt, "signing_key"))
        self.enterContext(patch.object(module_receipt, "attest"))
        with patch.object(postgres, "observe", side_effect=ConnectionError):
            retry = case.planned()
        self.assertEqual((retry["status"], retry["automatic"]), ("RETRY", True))
        plan = case.planned()
        from module_release.generation import Retry
        before = Mock()
        before.__enter__ = Mock(side_effect=Retry("MCP_WORK_PENDING"))
        before.__exit__ = Mock(return_value=False)
        lost = Mock(side_effect=Retry("MCP_ADMISSION_UNAVAILABLE"))
        with patch.object(postgres, "admission", side_effect=[before, nullcontext(lost), nullcontext(lambda: None)]):
            result = case.call("apply", plan["digest"])
            self.assertEqual(result["status"], "RETRY")
            self.assertNotIn("stop:1", rt.events)
            waiting = case.call("apply", plan["digest"], approved=False)
            self.assertEqual(waiting["reason"], "MCP_ADMISSION_UNAVAILABLE")
            self.assertEqual(waiting["status"], "RETRY")
            self.assertNotIn("stop:1", rt.events)
            api = rt.api
            states = iter([None, 1, None, 0])
            def worker(method, path, *args, **kw):
                if path.endswith("/exec"):
                    return dict(Id="5"*64)
                if path.startswith("/exec/"):
                    if method == "POST":
                        return
                    return dict(ContainerID=NEW, ID="5"*64, Running=False, ExitCode=next(states))
                return api(method, path, *args, **kw)
            rt.api = worker
            result = case.call("apply", plan["digest"], approved=False)
            self.assertEqual(result["status"], "RETRY")
            self.assertFalse((root/"module-mcp.ready").exists())
            result = case.call("apply", plan["digest"], approved=False)
            self.assertEqual(result["status"], "READY")
            self.assertEqual(store.read(root/"1"/"maintenance.proof")["cid"], NEW)
            self.assertEqual(rt.events.count("signal:2"), 1)
            self.assertEqual(rt.events.count("create"), 1)
            self.assertEqual(store.read(root/"1"/"approvals"), ["apply"])

    def test_mcp_uses_live_schema_without_running_install_migrations(self):
        p = json.loads((ROOT/"tests/fixtures/module-release/mcp.example.json").read_bytes())
        p.update(schema="ouf.module-install.v1", generation=dict(role="writer"), install=dict(user="10005:10005"),
                 inbox="/in", journal="/log", dockerSocket="/docker", nsenter="/nsenter",
                 networks=dict(db=dict(ipv4="192.0.2.2", aliases=["app"])))
        p["ci"].update(imageId="sha256:"+"a"*64, zipSha256="b"*64, transportSha256="c"*64,
                       runId=1, runAttempt=1, artifactId=2)
        p["migration"]["database"]["socket"] = "/run/postgresql"
        p["migration"].update(mode="dedicated", command=["/usr/local/bin/ouf-mcp","migrate"],
                              migrations=[dict(version=1, checksum="1"*64)], targetSchemaSha256="a"*64)
        p["migration"]["database"].update(version=0, postgresCid="3"*64)
        spec = dict(ci=p["ci"], rollbackCompatible=True, retainedName="retained", failedName="failed",
                    receiptSigning=dict(privateKey=str(ROOT/"key"), publicKey=dict(path=str(ROOT/"pub"), sha256="d"*64)))
        cfg = dict(modules=dict(mcp=p), d213Gateway={}, moduleReleases=dict(mcp=spec))
        release = contract.ordinary_release(cfg, "mcp")
        self.assertEqual(release["migration"]["mode"], "none")
        self.assertEqual(release["migration"]["database"]["version"], 1)
        self.assertEqual(release["migration"]["migrations"], [])

    def test_guardian_detects_mixed_generation(self):
        from tools.site_health import site
        profile = dict(receipts="example", generation=dict(active=dict(udp="old", ingestion="old")),
                       levels=[dict(containers=[dict(gate=dict(identity=dict(source="module-install")))])])
        actual = dict(generation=dict(active=dict(udp="first", ingestion="second")))
        services = dict(udp=dict(cid="first"), ingestion=dict(cid="old"))
        state = dict(services=services, enabled=True, at=100, boot="boot", profile="profile")
        with patch.object(site, "BOOT", Mock(read_text=lambda: "boot")), patch.object(site, "load", return_value=state), \
                patch.object(identity, "release_locks", return_value=nullcontext()), \
                patch.object(identity, "current_generation", return_value=actual):
            self.assertEqual(site.guardian(profile, "profile", 101).level, 2)
            services["ingestion"]["cid"] = "second"
            self.assertEqual(site.guardian(profile, "profile", 101), services)

    def test_busy_lock_is_a_wait(self):
        import time
        busy = identity.OpenTransaction("executor-lock")
        with patch.object(time, "sleep") as sleep, \
                patch.object(identity, "release_locks", side_effect=[busy, busy, nullcontext()]) as locks:
            with lab.reserved(exclusive=True):
                pass
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual([c.kwargs for c in locks.call_args_list], [dict(exclusive=True)]*3)
        # An unfinished transaction is not a busy lock: no wait.
        with patch.object(time, "sleep") as sleep, \
                patch.object(identity, "release_locks", side_effect=identity.OpenTransaction("gateway-head")), \
                self.assertRaises(identity.OpenTransaction), lab.reserved():
            pass
        sleep.assert_not_called()

    def test_one_copy_with_temporary_key(self):
        from scripts.a5 import ripristina as cli
        data = dict(catalogue=dict(images={}))
        with patch.object(lab.tempfile, "TemporaryDirectory", return_value=nullcontext("work")), \
                patch.object(lab.subprocess, "run"), patch.object(lab.subprocess, "check_output", return_value="public"), \
                patch.object(cli, "CONFIG", Mock(exists=lambda: False)), patch.object(cli, "install_profile") as install, \
                patch.object(cli, "run", return_value=dict(folder="copy", pin="pin")) as run, \
                patch.object(cli.cold, "opened", return_value=nullcontext((data, None))) as opened, \
                patch.object(cli.host, "inventory") as inventory, patch.object(lab, "verify_backup") as verify, \
                patch.object(identity, "read", side_effect=[{}, dict(targets={})]):
            lab.backup(Path("site"))
        install.assert_called_once_with("site", "public", nightly=False)
        run.assert_called_once_with(["salva"])
        opened.assert_called_once_with(cli.ROOT/"copy", "pin", Path("work/age"))
        inventory.assert_called_once_with(data)
        verify.assert_called_once_with({}, {}, {})

    def test_cold_copy_rejects_mixed_versions_and_failed_candidate(self):
        names = (*lab.TARGETS, lab.BROKEN)
        policy = dict(modules={m: dict(container=m, ci=dict(imageId=m+"-old")) for m in names},
                      moduleReleases={m: dict(ci=dict(imageId=m+"-new")) for m in names})
        targets = {m: dict(image=m+"-new") for m in lab.TARGETS}
        images = {m: m+("-old" if m == lab.BROKEN else "-new") for m in names}
        lab.verify_backup(images, policy, targets)
        for module in names:
            wrong = module+("-new" if module == lab.BROKEN else "-old")
            with self.subTest(module=module), self.assertRaises(ValueError):
                lab.verify_backup(dict(images, **{module: wrong}), policy, targets)

    def test_cut_and_reboot_select_same_new_digest(self):
        import tempfile
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        engine = vm.Fake()
        bench = prova_macchina.Bench(work, "qemu", {"qemu":engine.engine})
        bench.save(mode="completa", state="verificata", synthetic=True, digest=engine.digest, boot="1")
        engine.alive = True

        def go(cmd):
            bench.save(command=cmd)
            return bench.execute(prova_macchina.parser().parse_args([cmd]))

        with self.assertRaises(ValueError):
            go("copia")
        go("aggiorna")
        with self.assertRaises(ValueError):
            go("verifica")
        engine.digest = "b"*64
        go("verifica")
        go("riavvia")
        engine.digest = "a"*64
        with self.assertRaises(ValueError):
            go("verifica")
        engine.digest = "b"*64
        go("verifica")
        with patch.object(engine, "ssh", return_value=(0,"OK")):
            go("ritorno")
        go("copia")
        with self.assertRaises(ValueError):
            go("verifica")
        engine.digest = "c"*64
        go("verifica")
        self.assertEqual(prova_macchina.report(bench.s)["aggiornamenti"], "copia")
        self.assertEqual(engine.events.count("cut"), 2)
