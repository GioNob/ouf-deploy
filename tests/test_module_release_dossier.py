"""Synthetic approval, private receipt and Engine double. No deployment."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

import test_module_release as fixture
import test_row_model_profiles_complete as complete
from tools.module_release import config_delta, dossier, operation, return_operation, reviewed
from tools.module_release.contract import Held, digest
from tools.row_model_profiles import H, load


FLAG = "OUF_ONB_ROW_MODEL_VISIBILITY_ENABLED"
PAGE = "ouf.onboarding.published-data.enabled"
CLIENT = "OUF_ONB_ROW_MODEL_UDP_CLIENT"


class Release(unittest.TestCase):
    def setUp(self):
        self.case = fixture.ReleaseTest()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.p, self.rt, self.root = self.case.p, self.case.rt, self.case.root
        self.change(FLAG)

    def change(self, name, after="true", before=None):
        self.p.update(envAllowlist=[name], configDelta={"env": [dict(name=name, before=before, after=after)]})

    def mount(self, text, target="/app/application.properties"):
        source = self.root / "mounted"
        source.write_bytes(text if isinstance(text, bytes) else text.encode())
        self.p["configDelta"] = {"binds": [dict(source=str(source), target=target, mode="ro",
                                                sha256=fixture.sha(source.read_bytes()))]}

    def held(self, reason):
        with self.assertRaisesRegex(Held, f"^{reason}$"):
            dossier.review(self.p)

    def approve(self, **changes):
        """The producer writes the receipt from a complete dossier with everything on."""
        case = complete.Complete()
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.approved["releaseStep"] = dict(module="onboarding", step=4, expiresAt="2099-01-01T00:00:00Z") | changes
        self.assertEqual(case.run_dossier(case.on), "OFFLINE MATCH / NO APPLY")
        receipt = self.root / "dossier-receipt.json"
        self.approval = H(load(case.root / "approved.json"))
        with redirect_stdout(io.StringIO()), patch("sys.argv", [
                "x", "integrated", str(case.root), "--approval-hash", self.approval, "--receipt", str(receipt)]):
            complete.command.main()
        self.p["dossier"] = dict(path=str(receipt), sha256=fixture.sha(receipt.read_bytes()))
        # The test user is not root. Keep the actual file and digest check.
        self.enterContext(patch("store.trusted", side_effect=lambda path, **kw: Path(path)))
        return receipt

    def test_required_before_the_engine_or_the_journal_change(self):
        before = sorted(self.root.rglob("*"))
        for result in (operation.plan(self.p, self.rt), operation.apply(self.p, "a"*64, self.rt)):
            self.assertEqual((result["status"], result["reason"]), ("HELD", "DOSSIER_REQUIRED"))
        self.assertEqual(sorted(self.root.rglob("*")), before)
        self.assertEqual(set(self.rt.events), {"probe:1"})

    def test_equivalent_names(self):
        for name in (FLAG, CLIENT, "OUF_ONBOARDING_ROWMODEL_VISIBILITYENABLED", "OUF_ONBOARDING_PUBLISHEDDATA_ENABLED",
                     "OUF_ONBOARDING_PUBLISHED_DATA_ENABLED", "OUF_UDP_PUBLISHEDDATA_ENABLED",
                     "OUF_AUTHORIZATION_THS_ENABLED", "OUF_UDP_MAPPING_READER", "OUF_GATEWAY_INCLUDE_OPEN_DATA",
                     "MCP_OPEN_DATA_PUBLIC_BASE_URL", "OUF_UDP_OPENDATA_ENABLED",
                     "OUF_UDP_OPEN_DATA_LICENSE_TYPE_LABEL"):
            with self.subTest(name=name):
                self.change(name)
                self.held("DOSSIER_REQUIRED")

    def test_every_setting_of_the_dossier_is_known(self):
        from tools.row_model_profiles import profile, visibility
        for name in load(visibility.SETTINGS):
            self.assertTrue(dossier.owner(name), name)
        for module, bindings in load(profile.PROFILE)["bindings"].items():
            for prop, name in bindings.items():
                if name.endswith(("_CLIENT", "_CLIENT_ID", "_WORKLOAD", "-reader", "-client")):
                    self.assertEqual((dossier.owner(name), dossier.owner(prop)), (module, module), name)

    def test_setting_inside_another_variable(self):
        nested = json.dumps({"ouf": {"onboarding.published-data": {"enabled": True}}})
        for name, value in (("SPRING_APPLICATION_JSON", nested), ("JAVA_TOOL_OPTIONS", f"-Xss1m -D{PAGE}=true")):
            with self.subTest(name=name):
                self.change(name, value)
                self.held("DOSSIER_REQUIRED")
                self.change(name, value.replace("true", "false"), value)
                self.assertEqual(dossier.review(self.p), {})
                self.change(name, None, value)
                self.held("DOSSIER_REQUIRED")
                # The same value on the two sides changes nothing sensitive.
                self.change(name, value.replace("Xss1m", "Xss2m").replace("}}}", '}},"x":1}'), value)
                self.assertEqual(dossier.review(self.p), {})

    def test_setting_inside_a_mounted_file(self):
        yaml = "ouf:\n  other:\n    enabled: true\n  onboarding: # note\n    published-data:\n      enabled: %s\n"
        files = [("/app/application.properties", t) for t in (
                     PAGE+"=%s", "# note\n "+PAGE+" : %s", PAGE+" %s", r"ouf\u002eonboarding.published-data.enabled=%s",
                     "ouf.onboarding.published-\\\n   data.enabled=%s", "ouf.onboarding.publishedData.enabled=%s")]
        files += [("/app/config/application.yml", yaml), ("/app/application.yaml", f"---\n{PAGE}: '%s'"),
                  ("/app/application.yml", "ouf: {onboarding: {published-data: {enabled: %s}}}"),
                  ("/etc/any", "{ouf: {onboarding: {published-data: {enabled: %s}}}}"),
                  ("/etc/any", '{"ouf": {"onboarding": {"published-data": {"enabled": %s}}}}'),
                  ("/etc/java.args", f"-Xss1m\n-D{PAGE}=%s"), (f"/etc/tree/{PAGE}", "%s\n"),
                  ("/etc/tree/ouf/onboarding/published-data/enabled", "%s")]
        self.p["dossier"] = {}
        for target, text in files:
            with self.subTest(target=target, text=text):
                self.mount(text % "true", target)
                self.held("DOSSIER_REQUIRED")
                self.mount(text % "false", target)
                self.assertEqual(dossier.review(self.p), {})
        self.approve()
        for target, text in files:
            with self.subTest(target=target, text=text, approved=True):
                self.mount(text % "true", target)
                self.assertEqual(dossier.review(self.p)["dossierApprovalHash"], self.approval)
        self.mount(PAGE + "=true\n" + PAGE + "=other")
        self.held("DOSSIER_VALUE")
        (self.root / "mounted").write_text("changed")
        self.held("BIND_DIGEST_CHANGED")

    def test_yaml_switch_off(self):
        for text in ("ouf: {onboarding: {published-data: {enabled: false}}}",
                     "{ouf: {onboarding: {published-data: {enabled: 'false'}}}}",
                     "ouf:\n  onboarding: {published-data: {enabled: false}} # note",
                     "defaults: &off {enabled: false}\nouf.onboarding.published-data: *off"):
            with self.subTest(text=text):
                self.mount(text, "/app/application.yml")
                self.assertEqual(dossier.review(self.p), {})
        for text in (f"{{{PAGE}: false, {CLIENT}: other}}", f"{{{PAGE}: off}}", f"{{{PAGE}: FALSE}}",
                     "ouf: {onboarding: {published-data: {enabled: false}, row-model: {udp-client: other}}}",
                     PAGE+": false\n---\n"+CLIENT+": other"):
            with self.subTest(text=text):
                self.mount(text, "/app/application.yaml")
                self.held("DOSSIER_REQUIRED")

    def test_mounted_encoding(self):
        name = "ouf.udp.open-data.description"
        value = "Città di Trieste, mobilità e qualità dell’aria"
        receipt = self.approve()
        content = json.loads(receipt.read_bytes())
        content.update(module="udp", expected={name: value})
        receipt.write_bytes(json.dumps(content).encode())
        self.p["module"] = "udp"
        self.p["dossier"]["sha256"] = fixture.sha(receipt.read_bytes())
        for suffix, text in (("json", json.dumps({name: value}, ensure_ascii=False)),
                             ("yml", name + ": " + value), ("yaml", name + ": " + value)):
            with self.subTest(suffix=suffix):
                self.mount(text, "/app/application." + suffix)
                self.assertEqual(dossier.review(self.p)["dossierStep"], 4)
            with self.subTest(invalid=suffix):
                self.mount(text.encode().replace(b"Trieste", b"private\xff"), "/app/application." + suffix)
                self.held("DOSSIER_INVALID_UTF8")
        self.mount((name + "=" + value.replace("’", r"\u2019")).encode("latin1"))
        self.assertEqual(dossier.review(self.p)["dossierStep"], 4)

    def test_ordinary_files_are_ignored(self):
        for text in ('{"scope": "ouf.udp.open-data.read", "routes": ["ouf.onboarding.published-data.enabled"]}',
                     "a: {b: 1}\nouf.other=${X}\n# " + PAGE + "=true\n! " + PAGE + "=true", "\x00\xff binary"):
            with self.subTest(text=text):
                self.mount(text)
                self.assertEqual(dossier.review(self.p), {})

    def test_values_must_be_the_approved_ones(self):
        self.approve()
        for after in ("TRUE", " true", "true ", "yes", "${OTHER}", "false ", "FALSE", None):
            with self.subTest(after=after):
                self.change(FLAG, after, "x")
                self.held("DOSSIER_VALUE")

    def test_wrong_broken_or_expired_receipt(self):
        receipt = self.approve()
        good, pin = receipt.read_bytes(), self.p["dossier"]
        content = json.loads(good)
        cases = [("DOSSIER_REQUIRED", None), ("DOSSIER_REQUIRED", "{"), ("DOSSIER_REQUIRED", pin | {"step": 4}),
                 ("DOSSIER_RECEIPT", pin | {"sha256": "0"*64}), ("DOSSIER_RECEIPT", pin | {"path": str(self.root / "no")})]
        for reason, value in cases:
            with self.subTest(value=value), patch.dict(self.p, dossier=value):
                self.held(reason)
        for reason, raw in (("DOSSIER_RECEIPT", b"{"), ("DOSSIER_RECEIPT", b"[]"),
                            ("DOSSIER_RECEIPT", json.dumps(content | {"schema": "other"}).encode()),
                            ("DOSSIER_RECEIPT", json.dumps(content | {"expiresAt": "2099-01-01T00:00:00"}).encode()),
                            ("DOSSIER_EXPIRED", json.dumps(content | {"expiresAt": "2001-01-01T00:00:00Z"}).encode()),
                            ("DOSSIER_MODULE", json.dumps(content | {"module": "udp"}).encode()),
                            ("DOSSIER_VALUE", json.dumps(content | {"expected": {}}).encode())):
            with self.subTest(reason=reason, raw=raw):
                receipt.write_bytes(raw)
                pin["sha256"] = fixture.sha(raw)
                self.held(reason)

    def test_custody_is_the_one_of_the_other_approved_files(self):
        receipt = self.root / "receipt"
        receipt.write_bytes(b"{}")
        self.p["dossier"] = dict(path=str(receipt), sha256=fixture.sha(b"{}"))
        with patch("store.trusted", side_effect=RuntimeError) as trusted:
            self.held("DOSSIER_RECEIPT")
        trusted.assert_called_once_with(str(receipt), private=True)

    def test_change_between_review_and_execution(self):
        receipt = self.approve()
        stamp = self.case.planned()
        raw = json.dumps(json.loads(receipt.read_bytes()) | {"approvalHash": "sha256:" + "0"*64}).encode()
        receipt.write_bytes(raw)
        self.assertEqual(operation.apply(self.p, stamp, self.rt)["reason"], "DOSSIER_RECEIPT")
        self.p["dossier"]["sha256"] = fixture.sha(raw)
        self.assertEqual(operation.apply(self.p, stamp, self.rt)["reason"], "PLAN_CHANGED")
        self.assertEqual(set(self.rt.events), {"probe:1"})

    def test_producer_binds_the_release_order_and_open_data(self):
        case = complete.Complete()
        case.setUp()
        self.addCleanup(case.doCleanups)
        step = case.approved["releaseStep"] = dict(module="udp", step=4, expiresAt="2099-01-01T00:00:00Z")
        example = load(complete.vectors.DIRECTORY / "open-data-settings.example.json")["openData"]
        self.assertIn("HELD", case.run_dossier(open_data=example))
        step["step"] = 1
        self.assertEqual(case.run_dossier(open_data=example), "OFFLINE MATCH / NO APPLY")
        expected = complete.command.integrated(case.root, H(load(case.root / "approved.json")))["expected"]
        self.assertEqual(expected["ouf.udp.open-data.enabled"], "false")
        self.assertEqual(expected["ouf.udp.open-data.public-base-url"], example["publicOrigin"] + example["path"])
        self.assertEqual({dossier.owner(name) for name in expected}, {"udp"})

    def test_approval_shows_the_dossier_and_the_receipts_keep_it(self):
        receipt = self.approve()
        plan = operation.plan(self.p, self.rt)
        self.assertEqual(plan["status"], "PLANNED", plan)
        render = runpy.run_path(str(fixture.ROOT / ".github/scripts/release_review.py"))
        self.assertEqual(render["delta_lines"](plan["plan"])[0], f"Fascicolo {self.approval} passo 4")
        result = operation.apply(self.p, plan["planSha256"], self.rt)
        self.assertEqual((result["status"], result["dossierApprovalHash"]), ("READY", self.approval), result)
        receipt.unlink()
        returned = return_operation.run(self.p, plan["planSha256"], self.rt)
        self.assertEqual(returned["status"], "ROLLED_BACK", returned)
        self.assertEqual(plan["plan"]["dossierApprovalHash"], self.approval)

    def test_interrupted_return_new_to_old(self):
        self.interrupted_return(True)

    def test_interrupted_return_old_to_new(self):
        self.interrupted_return(False)

    def interrupted_return(self, new_writer):
        approval = self.approve()
        current = reviewed.restored

        def previous(p, rt, old, cid, root, plan):
            # Same readiness checks, exact receipt schema from cc6fbd10.
            result = current(p, rt, old, cid, root, plan)
            return {k: result[k] for k in ("status", "planSha256", "restoredCid", "predecessorReadiness",
                                            "predecessorReadyHttp", "configDeltaSha256")}

        writer, reader = (current, previous) if new_writer else (previous, current)
        stamp = self.case.planned()
        self.assertEqual(operation.apply(self.p, stamp, self.rt)["status"], "READY")
        approval.unlink()
        lock = self.root / (self.p["module"] + ".lock")
        receipt = Path(self.p["journal"]) / stamp / "return-receipt.json"
        with patch.object(reviewed, "restored", writer), patch.object(reviewed, "unlock", side_effect=OSError):
            self.assertEqual(return_operation.run(self.p, stamp, self.rt)["status"], "HELD")
        self.assertTrue(lock.exists())
        saved = receipt.read_bytes()
        with patch.object(reviewed, "restored", reader):
            result = return_operation.run(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "ROLLED_BACK", result)
        self.assertFalse(lock.exists())
        self.assertEqual(receipt.read_bytes(), saved)

    def test_governed_release_and_return_without_the_receipt(self):
        """A started release can finish or return: the decision was taken with the plan."""
        receipt = self.approve()
        call, req = self.case.governed_dispatch()
        proposal = call(0)
        self.assertIn(self.approval, proposal["approvalLines"][0])
        req.update(phase="apply", digest=proposal["digest"])
        stage = call(1)
        self.assertEqual(stage["status"], "GATED")
        receipt.unlink()
        req.update(phase="migrate", digest=stage["digest"])
        self.assertEqual(call(2)["status"], "READY")
        req.update(run="2", phase="rollback", digest=proposal["digest"])
        self.assertEqual(call(1)["status"], "ROLLED_BACK")

    def test_return_from_the_gate_without_the_receipt(self):
        receipt = self.approve()
        stamp = self.case.planned()
        self.assertEqual(operation.apply(self.p, stamp, self.rt, defer_migration=True)["status"], "GATED")
        receipt.write_bytes(b"{")
        self.assertEqual(return_operation.run(self.p, stamp, self.rt)["status"], "ROLLED_BACK")

    def test_switch_off_without_dossier(self):
        self.rt.docs[fixture.OLD]["Config"]["Env"].append(FLAG + "=true")
        self.change(FLAG, "false", "true")
        self.p["dossier"] = "{"
        result = operation.apply(self.p, self.case.planned(), self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertNotIn("dossierApprovalHash", result)

    def test_switch_off_carries_nothing_else_sensitive(self):
        self.change(FLAG, "false", "true")
        for name, after in ((CLIENT, "false"), (CLIENT, "other"), ("OUF_ONB_ROW_MODEL_ENABLED", "true"),
                            ("OUF_ONB_ROW_MODEL_PERMITS_NOT_BEFORE", None)):
            with self.subTest(name=name):
                self.p["configDelta"]["env"][1:] = [dict(name=name, before="x", after=after)]
                self.held("DOSSIER_REQUIRED")

    def test_ordinary_delta(self):
        self.change("FEATURE")
        body = operation.plan(self.p, self.rt)["plan"]
        self.assertEqual(body["approvalLines"], config_delta.approval_lines(self.p["configDelta"]))
        self.assertFalse(any("dossier" in name.lower() for name in body))
        self.assertEqual(body["profileSha256"], digest({k: v for k, v in self.p.items() if k != "fingerprintKeyFile"}))


if __name__ == "__main__":
    unittest.main()
