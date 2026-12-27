"""Offline D-213 pipeline regressions."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_privileged_executor import mandate
import test_site_generation as fixtures
from test_platform_restart import configuration, Engine, Controller, Clock
from tools.site_profile import d213, window
from tools.module_release import transport, contract
from tools.platform_restart import profile


class Pipeline(unittest.TestCase):
    def test_receipts(self):
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        draft = f.build()
        final = f.complete()
        site = dict(f.site)
        del site["instanceReceipt"], site["bootstrapReceipts"]
        records = dict(batchSha256=d213.digest(draft), instanceReceipt=final["instanceReceipt"],
                       bootstrapReceipts=final["receipts"])
        self.assertEqual(d213.with_receipts(site, draft, records), f.site)
        state = f.root / "state"
        run = state / "17"
        run.mkdir(parents=True)
        for key, value in (("bootstrap.result", records), ("approvals", ["apply", "bootstrap"])):
            (run / key).write_text(json.dumps(value))
        self.assertEqual(d213.database_result(state, draft), records)
        self.assertEqual(window.window(final, state)["next"]["step"], "onboarding")
        self.assertEqual(window.window(final, state, routes=dict(hosts=[dict(
            instances={"city-" + k: k for k in d213.MODULES})]))["next"]["inputs"], dict(module="city-onboarding"))
        self.assertIsNone(window.window(final, state, returning=True)["next"])
        plan = fixtures.install_plan(final["modules"]["onboarding"], final, f.root)
        stamp = d213.digest(plan)
        app = state / "19"
        app.mkdir()
        (state / "module-onboarding.installed").write_text(json.dumps(dict(run="19", planSha256=stamp, phase="apply")))
        (app / "plan").write_text(json.dumps(dict(plan=plan)))
        (app / "approvals").write_text('["apply"]')
        (app / "apply.result").write_text(json.dumps(dict(planSha256=stamp, cid="1"*64, status="READY",
                imageId=final["modules"]["onboarding"]["ci"]["imageId"])))
        self.assertTrue(window.window(final, state)["next"]["inputs"]["worker_proof"])
        self.assertEqual(window.window(final, state, returning=True)["next"]["inputs"]["return_plan"], stamp)
        self.assertEqual(window.window(draft, state)["githubApprovals"], 13)
        (f.root / "site.json").write_text(json.dumps(site))
        self.assertEqual(d213.main([str(f.root / "site.json"), str(f.root / "out"), "--database-state", str(state)]), 0)
        self.assertEqual(json.loads((f.root / "out/d213.json").read_bytes()), final)
        records["batchSha256"] = "0"*64
        with self.assertRaises(ValueError):
            d213.with_receipts(site, draft, records)

    def test_chatbot_waits_for_live_catalogue(self):
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.build()
        final = f.complete()
        (f.root / "semantic-site-v6.json").write_text("{}")
        r3 = dict(nextSuccessorImage="i", semanticDatabase="d", retainedName="r", failedName="f", readinessPort=1,
                  queue=dict(subjectTenants={}))
        final["inventories"]["semantic"]["artifact"]["r3"] = r3
        base = dict(socket=final["instance"]["dockerSocket"], modules={}, queue=dict(subjectTenants={"a": "b"}, proof={}),
                    semanticT2Base=dict(releases={"1": dict(generationReplacement={})}))
        state = f.root / "state"
        state.mkdir()
        for phase, chatbot in (("BASE", False), ("ACKED", True)):
            batch = dict(final, ontopia=dict(phase=phase))
            self.assertEqual("mcp" in d213.executor_profile(base, batch, f.root, f.root)["modules"], chatbot)
            step = [s for s in window.window(batch, state)["steps"] if "catalogo vivo" in s["step"]]
            self.assertEqual([s["done"] for s in step], [chatbot])

    def test_mandate(self):
        req = dict(operation="d213-databases", run="18", attempt="1", commit="a"*40, phase="plan")
        req["digest"] = mandate.intent(req)
        mandate.validate(req, dict(commit=req["commit"], d213={"path": "/x", "sha256": "a"*64}))

    def test_transport(self):
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        row = f.site["modules"]["mcp"]
        ci = row["ci"]
        inbox = f.root / "transport"
        inbox.mkdir()
        def api(path, out=None):
            if out is None:
                self.assertTrue(path.endswith("/runs/5/artifacts"))
                return dict(artifacts=[dict(id=10, name="mcp-release-evidence-5")], total_count=1)
            key = "evidenceSha256" if "/10/" in path else "zipSha256"
            out.write((f.root / ((row if key in row else ci)[key] + ".zip")).read_bytes())
        def selected(spec, run, artifact, get, **kwargs):
            if artifact == 10:
                self.assertEqual(kwargs["artifact_prefix"], "mcp-release-evidence")
                return dict(ci, zipSha256=row["evidenceSha256"], artifactId=10)
            return ci
        with patch.object(transport, "transport", side_effect=lambda spec, run, artifact, folder: spec["ci"]) as grouped:
            self.assertEqual(set(transport.site_transport(f.site, inbox)), set(d213.MODULES))
            self.assertEqual(grouped.call_count, 5)
            self.assertEqual(grouped.call_args.args[0]["evidenceSha256"], row["evidenceSha256"])
        p = dict(module="mcp", ci=ci, evidenceSha256=row["evidenceSha256"])
        with patch.object(transport, "github", api), patch.object(transport, "select", selected), patch.object(
                transport, "verify_tested_tree"):
            for _ in range(2):
                result = transport.transport(p, 5, 5, inbox)
                self.assertEqual(result["sqlCount"], 38)
                self.assertEqual(result["evidenceSha256"], row["evidenceSha256"])
            with self.assertRaises(contract.Held):
                transport.transport(dict(p, evidenceSha256="a"*64), 5, 5, inbox)
            (inbox / (row["evidenceSha256"] + ".zip")).write_bytes(b"changed")
            with self.assertRaises(contract.Held):
                transport.transport(p, 5, 5, inbox)

    def test_restart(self):
        with self.assertRaises(profile.Held):
            profile.validate_generation({"levels": [], "generation": {}})
        cfg = configuration()
        roles = "postgres storage iam onboarding semantic udp ingestion gateway mcp m8".split()
        cfg["levels"] = []
        for role in roles:
            item = dict(containerName=role, readiness=dict(type="healthy"))
            if role in d213.MODULES:
                identity = dict(source="semantic-a2", executorRoot="/opt/a2")
                if role != "semantic":
                    identity.update(source="module-install", module=role, journalRoot="/new")
                item["gate"] = dict(identity=identity, entrypoint=contract.ENTRY)
                item["readiness"] = dict(type="actuator", port=8080, address="127.0.0.1", path="/health",
                                         acceptStatus=[200], timeoutSeconds=1, budgetSeconds=2)
            cfg["levels"].append(dict(timeoutSeconds=3, containers=[item]))
        engine = Engine(cfg)
        cfg["generation"] = dict(strategy="D-213", roles={k:k for k in roles},
                                 active={k:engine.rows[k]["cid"] for k in roles},
                                 retained={k:engine.rows[k]["cid"] for k in cfg["governedElsewhere"]})
        raw = profile.canonical(cfg)
        profile.load_profile(raw, profile.sha(raw))
        cfg["levels"].reverse()
        with self.assertRaises(profile.Held):
            profile.validate_generation(cfg)
        cfg["levels"].reverse()
        controller = Controller(cfg, "a"*64, engine)
        with patch("tools.platform_restart.identity.resolve", return_value=dict(imageId="test")):
            self.assertFalse(controller.plan("start")["reasons"])
            old = cfg["governedElsewhere"][0]
            engine.rows[old]["running"] = True
            self.assertIn(["RETAINED_WRITER_ENABLED", old], controller.plan("start")["reasons"])
            engine.rows["postgres"]["cid"] = "9"*64
            self.assertIn(["GENERATION_CID_DRIFT", "postgres"], controller.plan("start")["reasons"])
        engine = Engine(cfg)
        clock = Clock()
        controller = Controller(cfg, "a"*64, engine, clock=lambda: clock.now, sleep=clock.sleep)
        with patch("tools.platform_restart.identity.resolve", return_value=dict(imageId="test", command=["app"])), \
                patch.object(controller, "open_gate", return_value=("1", 1)), \
                patch.object(controller, "gated_ready", return_value=True):
            plan = controller.plan("start")
            report = dict(plan=plan, events=[])
            controller.execute(plan, report, True)
            self.assertEqual(engine.changes, [("start", role) for role in roles])
            self.assertFalse(any(engine.rows[name]["running"] for name in cfg["governedElsewhere"]))
            plan = controller.plan("stop")
            controller.execute(plan, dict(plan=plan, events=[]), False)
            self.assertEqual(engine.changes[len(roles):], [("stop", role) for role in reversed(roles)])
        with patch.object(controller, "_attempt", side_effect=[dict(status="RETRY"), dict(status="SUCCEEDED")]) as run:
            self.assertEqual(controller.run("boot", "start")["status"], "SUCCEEDED")
            self.assertEqual([x.args[-1] for x in run.call_args_list], [False, True])
