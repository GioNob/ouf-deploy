"""Synthetic approval, private receipt and Engine double. No deployment."""
import io
from contextlib import redirect_stdout
import json
from pathlib import Path
import runpy
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_module_release as fixture
import test_row_model_profiles_complete as complete
from tools.module_release import config_delta, contract, frame_spec, operation, profile_options, return_operation
from tools.row_model_profiles import H, load


FLAG = "OUF_ONB_ROW_MODEL_VISIBILITY_ENABLED"
PAGE = "ouf.onboarding.published-data.enabled"


class Release(unittest.TestCase):
    def setUp(self):
        case = fixture.ReleaseTest()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.p, self.rt, self.root = case.p, case.rt, case.root
        self.case = case
        self.change(FLAG)

    def change(self, name, after="true", before=None):
        self.p.update(envAllowlist=[name], configDelta={"env": [dict(name=name, before=before, after=after)]})

    def validate(self):
        return config_delta.validate_delta(self.p["configDelta"], self.p, self.p["module"])

    def test_required_before_engine_or_journal(self):
        before = list(self.root.iterdir())
        with self.assertRaisesRegex(contract.Held, "DOSSIER_REQUIRED"):
            contract.validate(self.p)
        with self.assertRaisesRegex(ValueError, "DOSSIER_REQUIRED"):
            profile_options.validate_profile_options(self.p)
        with patch.object(self.rt, "inspect", side_effect=AssertionError):
            self.assertEqual(operation.plan(self.p, self.rt)["reason"], "DOSSIER_REQUIRED")
            self.assertEqual(operation.apply(self.p, "a"*64, self.rt)["reason"], "DOSSIER_REQUIRED")
        self.assertEqual(list(self.root.iterdir()), before)

    def test_aliases_clients_and_open_data(self):
        for name in ("OUF_ONBOARDING_PUBLISHEDDATA_ENABLED", "OUF_ONBOARDING_PUBLISHED_DATA_ENABLED",
                     "OUF_UDP_PUBLISHEDDATA_ENABLED", "OUF_AUTHORIZATION_THS_ENABLED",
                     "OUF_ONB_ROW_MODEL_UDP_NEXT_CLIENT", "OUF_UDP_MAPPING_READER",
                     "OUF_GATEWAY_INCLUDE_OPEN_DATA", "MCP_OPEN_DATA_PUBLIC_BASE_URL",
                     "OUF_UDP_OPENDATA_ENABLED", "OUF_UDP_OPEN_DATA_LICENSE_TYPE_LABEL"):
            with self.subTest(name=name), self.assertRaisesRegex(contract.Held, "DOSSIER_REQUIRED"):
                self.change(name)
                self.validate()

    def approve(self, **changes):
        case = complete.Complete()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.approved["releaseStep"] = dict(module="onboarding", step=4, expiresAt="2099-01-01T00:00:00Z")
        case.approved["releaseStep"].update(changes)
        self.assertEqual(case.run_dossier(case.on), "OFFLINE MATCH / NO APPLY")
        receipt = self.root / "receipt"
        approval = H(load(case.root / "approved.json"))
        with redirect_stdout(io.StringIO()), patch("sys.argv", ["x", "integrated", str(case.root), "--approval-hash", approval,
                               "--receipt", str(receipt)]):
            complete.command.main()
        result = load(receipt)
        self.assertEqual(result["approvalHash"], approval)
        self.assertEqual(result["expected"][FLAG], "true")
        self.assertNotIn("OUF_UDP_VISIBILITY_ENABLED", result["expected"])
        self.p["dossier"] = {k: result[k] for k in ("module", "step", "approvalHash", "expected")}
        self.p["dossier"]["receipt"] = dict(path=str(receipt), sha256=fixture.sha(receipt.read_bytes()))
        # Windows has no root-owned ancestors. Keep the actual file and digest check.
        self.enterContext(patch("store.trusted", side_effect=lambda path, **kw: Path(path)))
        return receipt

    def test_wrong_module_step_values_or_pin(self):
        receipt = self.approve()
        d = self.p["dossier"]
        for drift in (dict(module="udp"), dict(step=3), dict(approvalHash="sha256:" + "0"*64),
                      dict(expected=d["expected"] | {FLAG: "false"}), dict(receipt={})):
            with self.subTest(drift=list(drift)), patch.dict(d, drift), self.assertRaisesRegex(contract.Held, "DOSSIER"):
                self.validate()
        for after in ("false ", None):
            self.change(FLAG, after, "true")
            with self.assertRaisesRegex(contract.Held, "DOSSIER"):
                self.validate()
        self.change(FLAG)
        plan = operation.plan(self.p, self.rt)
        events = list(self.rt.events)
        receipt.write_bytes(b"{}")
        self.assertIn("DOSSIER", operation.apply(self.p, plan["planSha256"], self.rt)["reason"])
        self.assertEqual(self.rt.events, events)

    def test_expired(self):
        self.approve(expiresAt="2001-01-01T00:00:00Z")
        with self.assertRaisesRegex(contract.Held, "DOSSIER_EXPIRED"):
            self.validate()

    def test_pipeline_binds_the_release_order_and_open_data(self):
        case = complete.Complete()
        case.setUp()
        self.addCleanup(case.doCleanups)
        step = dict(module="udp", step=4, expiresAt="2099-01-01T00:00:00Z")
        case.approved["releaseStep"] = step
        example = load(complete.vectors.DIRECTORY / "open-data-settings.example.json")["openData"]
        self.assertIn("HELD", case.run_dossier(open_data=example))
        step["step"] = 1
        self.assertEqual(case.run_dossier(open_data=example), "OFFLINE MATCH / NO APPLY")
        approval = H(load(case.root / "approved.json"))
        projected = complete.command.integrated(case.root, approval)["expected"]
        self.assertEqual(projected["ouf.udp.open-data.enabled"], "false")
        self.assertEqual(projected["ouf.udp.open-data.public-base-url"], example["publicOrigin"] + example["path"])
        self.assertNotIn(FLAG, projected)

    def test_all_current_names_and_spring_json(self):
        from tools.module_release import dossier
        from tools.row_model_profiles import profile, visibility
        for name in load(visibility.SETTINGS):
            self.assertIsNotNone(dossier.owner(name), name)
        for module, bindings in load(profile.PROFILE)["bindings"].items():
            for prop, name in bindings.items():
                if name.endswith(("_CLIENT", "_CLIENT_ID", "_WORKLOAD", "-reader", "-client")):
                    self.assertEqual(dossier.owner(name), module, name)
                    self.assertEqual(dossier.owner(prop), module, prop)
        self.change("SPRING_APPLICATION_JSON", json.dumps({"ouf": {"onboarding.published-data": {"enabled": True}}}))
        with self.assertRaisesRegex(contract.Held, "DOSSIER_REQUIRED"):
            self.validate()

    def test_governed_return_without_dossier(self):
        receipt = self.approve()
        call, req = self.case.governed_dispatch()
        proposal = call(0)
        self.assertIn(self.p["dossier"]["approvalHash"], proposal["approvalLines"][0])
        req.update(phase="apply", digest=proposal["digest"])
        stage = call(1)
        self.assertEqual(stage["status"], "GATED")
        req.update(phase="migrate", digest=stage["digest"])
        self.assertEqual(call(2)["status"], "READY")
        del self.p["dossier"]
        receipt.unlink()
        req.update(run="2", phase="rollback", digest=proposal["digest"])
        self.assertEqual(call(1)["status"], "ROLLED_BACK")

    def test_isolated_installer_uses_the_file_pin(self):
        import test_privileged_executor_install as installer
        receipt = self.approve()
        case = installer.Bootstrap()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.private_paths.add(receipt)
        policy = json.loads(case.path.read_bytes())
        profile = policy["modules"]["onboarding"]
        profile.update({k: self.p[k] for k in ("configDelta", "envAllowlist", "dossier")})
        case.path.write_text(json.dumps(policy))
        files = case.inst.inspect(case.path)
        self.assertIn(case.inst.ROOT / "lib/module_release/dossier.py", files)
        receipt.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "DOSSIER_RECEIPT_DRIFT"):
            case.inst.inspect(case.path)
        profile["configDelta"]["env"][0].update(before="true", after="false")
        case.path.write_text(json.dumps(policy))
        case.inst.inspect(case.path)

    def test_receipt_lost_while_gated(self):
        receipt = self.approve()
        stamp = self.case.planned()
        stage = operation.apply(self.p, stamp, self.rt, defer_migration=True)
        self.assertEqual(stage["status"], "GATED")
        receipt.unlink()
        with self.assertRaisesRegex(contract.Held, "DOSSIER_RECEIPT"):
            operation.migrate(self.p, stamp, stage["migrationSha256"], self.rt)
        self.assertNotIn("signal:2", self.rt.events)
        self.assertEqual(return_operation.run(self.p, stamp, self.rt)["status"], "ROLLED_BACK")

    def test_properties(self):
        for key in (PAGE, "ouf.authorization.ths.enabled", "ouf.udp.published-data.enabled",
                    r"ouf\u002eonboarding.published-data.enabled", "ouf.onboarding.published-\\\n data.enabled"):
            with self.subTest(key=key), self.assertRaisesRegex(contract.Held, "DOSSIER_REQUIRED"):
                self.properties(key + " : true")
        self.approve()
        self.properties("# ignored\n" + PAGE + "=true")
        with self.assertRaisesRegex(contract.Held, "DOSSIER"):
            self.properties(PAGE + "=other")

    def test_properties_profile_and_shutdown(self):
        with self.assertRaisesRegex(contract.Held, "DOSSIER_REQUIRED"):
            self.properties(PAGE + "=true", validator=contract.validate)
        with self.assertRaisesRegex(ValueError, "DOSSIER_REQUIRED"):
            self.properties(PAGE + "=true", validator=profile_options.validate_profile_options)
        self.properties("unrelated=example")
        self.properties(PAGE + "=false")
        self.p["dossier"] = {}
        self.properties(PAGE + "=false")
        with self.assertRaisesRegex(contract.Held, "DOSSIER"):
            self.properties(PAGE + "=true\n" + PAGE + "=false")

    def properties(self, text, validator=None):
        raw = text.encode()
        row = dict(source="/fixture/source", target="/app/application.properties", mode="ro", sha256=fixture.sha(raw))
        self.p.update(bindRoots=["/fixture"], configDelta={"binds": [row]})
        kernel = Mock(O_DIRECTORY=1, O_RDONLY=2, O_NONBLOCK=4, O_NOFOLLOW=8, SEEK_SET=0)
        kernel.open.side_effect = [1, 2, 3]
        kernel.fstat.return_value = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o600,
                                                   st_ctime_ns=1, st_dev=1, st_ino=3)
        kernel.read.side_effect = [raw, b""]
        kernel.fdopen.return_value = io.StringIO(text)
        with patch.object(frame_spec, "os", kernel):
            validator(self.p) if validator else self.validate()
        kernel.fdopen.assert_called_once_with(3, "r", encoding="latin1", closefd=False)

    def test_approval_and_return_after_loss(self):
        receipt = self.approve()
        report = operation.plan(self.p, self.rt)
        self.assertEqual(report["status"], "PLANNED", report)
        stamp, plan = report["planSha256"], report["plan"]
        approval = self.p["dossier"]["approvalHash"]
        self.assertEqual(plan["dossierApprovalHash"], approval)
        render = runpy.run_path(str(fixture.ROOT / ".github/scripts/release_review.py"))
        self.assertIn(approval, "\n".join(render["delta_lines"](plan)))
        result = operation.apply(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertEqual(result["dossierApprovalHash"], approval)
        receipt.write_bytes(b"{")
        self.p["dossier"] = {"broken": True}
        returned = return_operation.run(self.p, stamp, self.rt)
        self.assertEqual(returned["status"], "ROLLED_BACK", returned)
        del self.p["dossier"]
        receipt.unlink()
        self.assertEqual(return_operation.run(self.p, stamp, self.rt), returned)

    def test_switch_off_and_mixed_delta(self):
        self.change(FLAG, "false", "true")
        self.rt.docs[fixture.OLD]["Config"]["Env"].append(FLAG + "=true")
        plan = operation.plan(self.p, self.rt)
        self.p["dossier"] = "{"
        result = operation.apply(self.p, plan["planSha256"], self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertNotIn("dossierApprovalHash", result)
        self.p["envAllowlist"].append("OUF_ONB_ROW_MODEL_UDP_CLIENT")
        self.p["configDelta"]["env"].append(dict(name=self.p["envAllowlist"][-1], before=None, after="false"))
        with self.assertRaisesRegex(contract.Held, "DOSSIER"):
            self.validate()

    def test_ordinary_delta(self):
        self.change("FEATURE")
        body = operation.plan(self.p, self.rt)["plan"]
        self.assertEqual(body["approvalLines"], config_delta.approval_lines(self.p["configDelta"]))
        self.assertFalse(any("dossier" in name.lower() for name in body))
        self.assertEqual(body["profileSha256"], contract.digest({k: v for k, v in self.p.items()
                                                               if k != "fingerprintKeyFile"}))
