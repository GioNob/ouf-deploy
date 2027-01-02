"""D-213 power cuts between native READY, A2 publication and the first AVVIO."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_platform_restart import Engine
from scripts.a5 import services
from tools.module_release import supervised_gate
from tools.module_release.contract import digest
from tools.platform_restart import controller, identity, profile
from tools.site_profile import recovery


def put(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body), encoding="utf8")


class ModuleResume(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root/"state"
        self.enterContext(patch.dict("sys.modules", yaml=SimpleNamespace(safe_load=json.loads)))
        self.platform = self.root/"platform"
        self.ingress = self.root/"public"/"apisix.yaml"
        put(self.ingress, dict(routes=[], ssls=[dict(id="public")]))
        self.enterContext(patch.object(recovery, "STATE", self.platform))
        self.enterContext(patch.object(recovery.install, "filehash", return_value="b"*64))
        self.enterContext(patch.object(profile, "custody"))
        self.enterContext(patch.object(profile, "private_dir"))
        self.enterContext(patch.object(identity, "custody"))
        self.enterContext(patch.object(identity, "maintenance_lock"))
        self.enterContext(patch.object(recovery, "check_memory"))
        self.enterContext(patch.object(controller, "application_ready", return_value=True))
        # Synthetic host. Keep the M8 readiness check, supply the Linux clock sample.
        clock = services.m.m8clock
        self.enterContext(patch.object(clock, "kernel", return_value=clock.Sample(True, 0)))
        self.enterContext(patch.object(services, "A2", self.root))
        self.enterContext(patch("scripts.a5.endpoints.Services"))
        self.enterContext(patch("scripts.a5.endpoints.ready"))
        self.enterContext(patch.object(recovery, "Docker", self.docker))

    def docker(self, cfg):
        engine = self.engine
        engine.cfg = cfg
        engine.release_launch = lambda cid: self.doc
        engine.install_frame = lambda cid: (cid, self.stamp, self.mounts, {})
        engine.gate_state = lambda *args: ((self.row["startedAt"], 45),
                                           "application" if self.row.get("open") else "armed")
        return engine

    def prepare(self, role, stage):
        engine = self.engine = Engine(dict(levels=[dict(containers=[dict(containerName=role)])], governedElsewhere=[]))
        row = self.row = engine.rows[role]
        cid = row["cid"]
        row["memory"] = 64 << 20
        self.mounts = []
        journal = self.root/role
        image = "sha256:"+"b"*64
        status = 204 if role == "mcp" else 200
        p = dict(container=role, module=role, journal=str(journal), dockerSocket="/local", generation={},
                 resilience=dict(restart=True), install={}, networks={}, gate=dict(command=["serve"]),
                 ci=dict(imageId=image), readiness=dict(port=8443, path="/ready", acceptStatus=[status]))
        self.doc = dict(Name="/"+role, Id=cid, Image=image,
                        Config=dict(Entrypoint=supervised_gate.ENTRY, Cmd=["serve"]))
        state = self.state
        put(self.root/"profile.json", dict(modules={role:p}, d213Gateway=dict(ingress=dict(path=str(self.ingress)))))
        db = dict(batchSha256="a"*64, bootstrapReceipts={role:{"created":True}})
        parent = state/"1"
        request = dict(operation="d213-databases", run="1", commit="c"*40)
        window = dict(request=request, batchSha256=db["batchSha256"], gateway=dict(parent=None))
        put(state/"d213-active", dict(run="1", digest=digest(window)))
        put(parent/"plan", window)
        put(parent/"bootstrap.result", db)
        put(parent/"approvals", ["apply"])
        put(parent/"apply.review", dict(request=dict(request, phase="apply", digest=digest(window))))
        plan = dict(module=role, operation="module-install", ci=p["ci"], profileSha256=digest(p),
                    generation=dict(destination=dict(bootstrapReceiptSha256=digest(db["bootstrapReceipts"][role]))),
                    preconditions=dict(bindCustody=[], networks={}))
        stamp = self.stamp = digest(plan)
        run = state/"2"
        req = dict(module=role, windowRun="1", operation="module-install", run="2", commit=request["commit"])
        claim = dict(run="2", window=digest(window), databases=digest(db), intent=digest(req))
        put(parent/(role+".run"), claim)
        put(parent/(role+".plan"), dict(run="2", digest=stamp))
        req.update(phase="apply", digest=stamp)
        put(run/"apply.review", dict(request=req, review=digest(dict(claim=claim, request=req))))
        put(run/"approvals", [])
        put(run/"plan", dict(status="PLANNED", plan=plan, planSha256=stamp))
        root = self.native = journal/stamp
        put(root/"plan.json", plan)
        put(root/"created.json", dict(cid=cid))
        for name in ("generation", "signal"):
            put(root/(name+".json"), dict(cid=cid, generation="e"*64))
        receipt = dict(operation="module-install", status="READY", cid=cid, frameSha256="e"*64,
                       imageId=image, readyHttp=status, planSha256=stamp)
        if stage != "gate":
            put(root/"receipt.json", receipt)
        if stage in ("result", "published"):
            put(run/"apply.result", receipt)
            if role == "mcp":
                put(run/"maintenance.proof", dict(cid=cid, planSha256=stamp, frameSha256="e"*64, status="SUCCEEDED"))
        if stage == "published":
            put(state/("module-"+role+".installed"), dict(run="2", planSha256=stamp, phase="apply"))
        if role != "onboarding":
            put(state/"gateway-head", dict(status="APPLIED"))
        batch = dict(modules={role:p}, receipts=db["bootstrapReceipts"], instance=dict(dockerSocket="/local"),
                     recovery=dict(reserveMiB=1, services={role:dict(name=role, memoryBytes=row["memory"])}))
        put(self.root/"d213.json", batch)
        host = self.host = services.Host.__new__(services.Host)
        host.local = True
        host.created = host.live = self.root
        host.compile = lambda path: batch
        self.step = "apertura" if role == "mcp" else "moduli"
        host.state = dict(done=dict(banche=digest(batch), moduli=None), pending=self.step)
        host.local_steps = lambda *a, **k: None

    def resume(self):
        def signal(*args):
            self.row["open"] = True
        with patch.object(controller.Controller, "signal_gate", side_effect=signal):
            self.host.reconcile(self.step, None)

    def test_before_avvio(self):
        self.prepare("onboarding", "published")
        self.resume()
        self.assertEqual(self.engine.changes, [("start", "onboarding")])
        self.assertFalse((self.state/"gateway-head").exists())

    def test_before_avvio_rejects_drift(self):
        self.prepare("onboarding", "published")
        for target, change in [(self.doc, dict(Image="changed")), (self.doc["Config"], dict(Cmd=["other"])),
                               (self.row, dict(cid="b"*64))]:
            with patch.dict(target, change), self.assertRaises(profile.Held):
                self.resume()
        self.mounts.append(dict(Type="volume"))
        with self.assertRaisesRegex(profile.Held, "INSTALL_MOUNT_DRIFT"):
            self.resume()
        self.mounts.clear()
        put(self.ingress, dict(routes=[{}], ssls=[dict(id="public")]))
        with self.assertRaises((ValueError,profile.Held)):
            self.resume()
        self.assertFalse(self.engine.changes)

    def test_ready_before_a2_publication(self):
        for role in profile.GATED:
            for stage in ("native", "result"):
                with self.subTest(role=role, stage=stage):
                    case = ModuleResume()
                    case.setUp()
                    self.addCleanup(case.doCleanups)
                    case.prepare(role, stage)
                    case.resume()
                    self.assertEqual(case.engine.changes, [("start", role)])
                    self.assertFalse((case.state/("module-"+role+".installed")).exists())
                    self.assertEqual((case.state/"2/apply.result").exists(), stage == "result")
                    self.assertTrue((case.platform/"receipts"/("restart-"+case.stamp+".json")).is_file())

    def test_no_other_module_before_avvio(self):
        self.prepare("semantic", "native")
        (self.state/"gateway-head").unlink()
        with self.assertRaisesRegex(profile.Held, "RELEASE_JOURNAL_UNVERIFIED"):
            self.resume()
        self.assertFalse(self.engine.changes)

    def test_mcp_proof_cannot_disappear_after_apply_result(self):
        self.prepare("mcp", "result")
        (self.state/"2/maintenance.proof").unlink()
        with self.assertRaisesRegex(profile.Held, "RELEASE_JOURNAL_UNVERIFIED"):
            self.resume()
        self.assertFalse(self.engine.changes)

    def test_gate_is_not_ready(self):
        self.prepare("onboarding", "gate")
        self.resume()
        self.assertFalse(self.engine.changes)

    def test_native_return_or_wrong_run_never_starts(self):
        self.prepare("udp", "native")
        for marker in (self.native/"park-intent.json", self.native/"failure.json", self.native/"install-return.json",
                       self.state/"2/apply.held", self.state/"2/apply.result", self.native/"return-intent.json",
                       self.native/"rollback-intent.json", self.state/"1/guard-retirement/restoring.json",
                       self.state/"1/guard-retirement/restored.json"):
            with self.subTest(marker=marker.name):
                put(marker, {})
                with self.assertRaises((ValueError, profile.Held)):
                    self.resume()
                marker.unlink()
        put(self.state/"1/udp.run", dict(run="3"))
        with self.assertRaises((ValueError,profile.Held)):
            self.resume()
        self.assertFalse(self.engine.changes)
