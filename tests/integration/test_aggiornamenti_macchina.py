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
from test_module_release import OLD, NEW
import aggiornamenti_macchina as lab
import test_prova_macchina as vm
import prova_macchina
import mandate
import module_operation as executor
import module_receipt
import store
from module_release import contract, flyway, frame, history
from tools.platform_restart import identity, register


class Installed(unittest.TestCase):
    def setUp(self):
        module = self.module
        p, rt, rows, db = self.enterContext(java.fixture(module))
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
        self.enterContext(patch.object(module_receipt, "signing_key"))
        self.enterContext(patch.object(module_receipt, "attest"))
        self.enterContext(patch.object(executor.operation, "Docker", return_value=rt))
        entry = runpy.run_path(str(ROOT/"scripts/ouf-a2-executor"))
        self.enterContext(patch.object(lab.runpy, "run_path", return_value=entry))
        p.update(schema="ouf.module-install.v1", install={"binds":[]}, generation={},
                 resilience=dict(restart=True, memory=None))
        p["readiness"].update(path="/actuator/health/readiness", functionsPath=None)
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
        signer = dict(privateKey=str(root/"key"), publicKey=dict(path=str(root/"pub"), sha256="d"*64))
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

    def test_pending_refused_before_launch(self):
        self.db.pop()
        with self.assertRaisesRegex(mandate.Held, "FLYWAY_BASELINE_CHANGED"):
            lab.release(self.cfg, "udp")
        self.assertNotIn("signal:2", self.rt.events)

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
        self.assertEqual(prova_macchina.report(bench.s)["aggiornamenti"], "copia")
        self.assertEqual(engine.events.count("cut"), 1)
