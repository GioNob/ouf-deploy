"""Offline checks for intent, approval, credential custody and response redaction."""

from contextlib import nullcontext
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import yaml

from test_vps_workflows_manual_only import event_names


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tools/privileged_executor")]
import mandate
import store
import vertical_mock_admin as admin


TOKEN = "fixture-admin-token"
SCHEMA_CHANGE = dict(collection="edicole", action="add", name="orario", type="string", nullable=True)
INJECTION = dict(collection="edicole", kind="late", id="record:1", count=100, lateness="PT10M")
OUTAGE = dict(kind="RATE_LIMITED", duration="PT1H", retryAfter=3600)
WORKFLOW = ".github/workflows/vertical-mock-admin.yml"


def request(command="schema", payload=None):
    if payload is None:
        payload = SCHEMA_CHANGE if command == "schema" else {}
    req = dict(operation=admin.OPERATION, schema=admin.SCHEMA, module="vertical-mock", command=command,
               payload=payload, run="123", attempt="1", commit="a" * 40,
               phase="status" if command == "status" else "apply")
    return dict(req, digest=mandate.intent(req))


class Intent(unittest.TestCase):
    def test_valid_payloads(self):
        for command, payload in (
            ("status", {}),
            ("schema", SCHEMA_CHANGE | {"description": "è" * 200, "generator": "calendar:day"}),
            ("schema", dict(collection="edicole", action="revert", version="schema:1")),
            ("inject", INJECTION),
            ("inject", dict(collection="edicole", kind="duplicate")),
            ("outage", OUTAGE),
            ("outage", dict(collection="edicole", kind="UNAVAILABLE", duration="PT0S", retryAfter="PT0.5S")),
        ):
            with self.subTest(command=command, payload=payload):
                self.assertEqual(admin.dispatch_payload("vertical-mock", command, json.dumps(payload)), payload)
        self.assertEqual(admin.dispatch_payload("vertical-mock", "status", ""), {})

    def test_other_schema_actions(self):
        for action, fields in (
            ("remove", {"name": "orario"}), ("rename", {"name": "orario", "newName": "orari"}),
            ("type", {"name": "orario", "type": "boolean"}), ("nullable", {"name": "orario", "nullable": False}),
            ("describe", {"name": "orario", "description": ""}),
        ):
            with self.subTest(action=action):
                self.assertTrue(admin.valid_payload("schema", dict(collection="edicole", action=action, **fields)))

    def test_invalid_payloads(self):
        schema = [SCHEMA_CHANGE | bad for bad in (
            {"action": "reset"}, {"action": "revert"}, {"collection": "UPPER"}, {"name": "/name"},
            {"newName": False}, {"description": "x" * 201}, {"description": 1}, {"generator": "a b"},
            {"generator": "a" * 65}, {"version": "schema 1"}, {"version": "v" * 129}, {"type": "url"},
            {"nullable": 1}, {"port": 42},
        )]
        inject = [INJECTION | bad for bad in (
            {"kind": "other"}, {"count": True}, {"count": 101}, {"count": 0}, {"id": 42},
            {"id": "bad/id"}, {"lateness": "PT0.999S"}, {"lateness": "PT10M0.001S"}, {"lateness": "1s"},
        )]
        outage = [OUTAGE | bad for bad in (
            {"kind": "unavailable"}, {"duration": "PT1H1S"}, {"duration": "PT"}, {"duration": 30},
            {"retryAfter": "PT0S"}, {"retryAfter": 3601}, {"retryAfter": False}, {"collection": None},
            {"host": "fixture.invalid"},
        )]
        for command, invalid in (("status", [{"collection": "edicole"}, None]), ("schema", [{}, *schema]),
                                 ("inject", [{"kind": "create"}, *inject]), ("outage", outage)):
            for payload in invalid:
                with self.subTest(command=command, payload=payload), self.assertRaisesRegex(ValueError, "^INVALID_PAYLOAD$"):
                    admin.dispatch_payload("vertical-mock", command, json.dumps(payload))

    def test_closed_command_module_and_json(self):
        for command in ("reset", "clock", "rate", "expected"):
            with self.subTest(command=command), self.assertRaisesRegex(ValueError, "^INVALID_COMMAND$"):
                admin.dispatch_payload("vertical-mock", command, "{}")
        with self.assertRaisesRegex(ValueError, "^INVALID_MODULE$"):
            admin.dispatch_payload("../vertical-mock", "status", "")
        for raw in ('{"kind":"UNAVAILABLE","kind":"RATE_LIMITED","duration":"PT1S"}',
                    '{"kind":"UNAVAILABLE","duration":"PT1S","retryAfter":NaN}', "[]", ""):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "^INVALID_PAYLOAD$"):
                admin.dispatch_payload("vertical-mock", "outage", raw)

    def test_executor_revalidates_payload_phase_and_intent(self):
        req = request()
        policy = {"commit": req["commit"]}
        mandate.validate(req, policy)
        for change in ({"payload": SCHEMA_CHANGE | {"name": "altro"}}, {"run": "124"}, {"phase": "status"},
                       {"commit": "b" * 40}, {"module": "altro"}, {"host": "fixture.invalid"}, {"attempt": "2"}):
            with self.subTest(change=change), self.assertRaises(mandate.Held):
                mandate.validate(req | change, policy)
        invalid = request(payload=SCHEMA_CHANGE | {"port": 42})
        with self.assertRaisesRegex(mandate.Held, "MOCK_ADMIN_INTENT_INVALID"):
            mandate.validate(invalid, policy)

    def test_authority_matches_workflow_and_requires_review_for_mutation(self):
        for command in ("status", "schema"):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as root:
                self.check_authority(command, Path(root))

    def check_authority(self, command, root):
        req = request(command)
        policy = dict(commit=req["commit"], repositoryId=10, branch="default", runner="fixture",
                      environment="ouf-vps-privileged", environmentId=20, reviewerIds=[30])
        run_path = "/actions/runs/" + req["run"]
        api = {
            run_path: dict(id=123, run_attempt=1, event="workflow_dispatch", status="in_progress", path=WORKFLOW,
                           head_sha=req["commit"], head_branch=policy["branch"],
                           repository={"id": 10}, head_repository={"id": 10}),
            run_path + "/attempts/1/jobs?per_page=100": {"jobs": [
                dict(status="in_progress", runner_name=policy["runner"], name=req["phase"] + " " + req["digest"])]},
            "/branches/default": {"protected": True, "commit": {"sha": req["commit"]}},
            "": {"default_branch": "default"},
        }
        with patch.object(store, "sync_dir"), patch.object(store, "read", lambda path: json.loads(path.read_bytes())):
            if command != "status":
                api["/environments/" + policy["environment"]] = dict(
                    id=20, name=policy["environment"], protection_rules=[
                        dict(type="required_reviewers", reviewers=[dict(type="User", reviewer={"id": 30})])])
                api[run_path + "/approvals"] = []
                with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
                    mandate.authorize(req, policy, api.__getitem__, root)
                api[run_path + "/approvals"] = [
                    dict(state="approved", user={"id": 30, "type": "User"},
                         environments=[{"id": 20, "name": policy["environment"]}])]
            with self.assertRaisesRegex(mandate.Held, "PROTECTED_REF_DRIFT"):
                mandate.authorize(req, policy, (api | {"": {"default_branch": "other"}}).__getitem__, root)
            api[run_path]["path"] = ".github/workflows/module-install.yml"
            with self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
                mandate.authorize(req, policy, api.__getitem__, root)
            api[run_path]["path"] = WORKFLOW
            self.assertTrue(mandate.hex64(mandate.authorize(req, policy, api.__getitem__, root)))
            with self.assertRaisesRegex(mandate.Held, "PHASE_ALREADY_AUTHORIZED"):
                mandate.authorize(req, policy, api.__getitem__, root)


class Executor(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.profile = dict(module="vertical-mock", ci={"manifestSchema": admin.VERTICAL_MOCK_SCHEMA},
                            admin={"tokenFile": str(self.root / "private")}, journal=str(self.root),
                            readiness={"port": 4321}, networks={"fixture": {"ipv4": "192.0.2.10"}})

    def http(self):
        conn = Mock()
        conn.getresponse.return_value.status = 200
        self.enterContext(patch.object(admin, "connection", return_value=conn))
        self.enterContext(patch.object(admin, "signal"))
        return conn

    def test_non_mock_module_is_refused(self):
        self.profile["ci"]["manifestSchema"] = "other"
        with self.assertRaisesRegex(mandate.Held, "MOCK_ADMIN_MODULE_REQUIRED"):
            admin.VerticalMockAdmin({"modules": {"vertical-mock": self.profile}}, request())

    def test_destination_uses_profile_address_and_tls(self):
        self.assertEqual(admin.destination(self.profile), ("192.0.2.10", 4321, None))
        self.profile["networks"]["other"] = {"ipv4": "192.0.2.11"}
        with self.assertRaisesRegex(mandate.Held, "MOCK_ADMIN_DESTINATION"):
            admin.destination(self.profile)
        tls = {"address": "192.0.2.11", "serverName": "mock.fixture.invalid", "caFile": "fixture-ca"}
        self.profile["readiness"]["tls"] = tls
        self.assertEqual(admin.destination(self.profile), ("192.0.2.11", 4321, tls))
        tls["address"] = "192.0.2.12"
        with self.assertRaisesRegex(mandate.Held, "MOCK_ADMIN_DESTINATION"):
            admin.destination(self.profile)

    def test_tls_verifies_profile_server_name_at_pinned_ipv4(self):
        context = Mock()
        raw_socket = object()
        tls = {"serverName": "mock.fixture.invalid", "caFile": "fixture-ca",
               "clientCertFile": "fixture-cert", "clientKeyFile": "fixture-key"}
        with patch.object(admin.ssl, "SSLContext", return_value=context):
            with patch.object(admin.socket, "create_connection", return_value=nullcontext(raw_socket)) as dial:
                conn = admin.connection("192.0.2.10", 4321, tls)
        dial.assert_called_once_with(("192.0.2.10", 4321), timeout=admin.TIMEOUT)
        context.load_verify_locations.assert_called_once_with(cafile="fixture-ca")
        context.load_cert_chain.assert_called_once_with("fixture-cert", "fixture-key", password=b"")
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname=tls["serverName"])
        self.assertEqual(context.minimum_version, admin.ssl.TLSVersion.TLSv1_3)
        self.assertEqual(conn.host, tls["serverName"])

    def test_absent_and_symlink_tokens(self):
        path = Path(self.profile["admin"]["tokenFile"])
        with self.assertRaisesRegex(mandate.Held, "^MOCK_ADMIN_TOKEN_UNAVAILABLE$"):
            admin.read_token(self.profile)
        # Model resolution of a symlink independently of host symlink privileges.
        with patch.object(Path, "resolve", return_value=path.with_name("target")):
            with self.assertRaisesRegex(mandate.Held, "^MOCK_ADMIN_TOKEN_UNAVAILABLE$"):
                admin.read_token(self.profile)

    def test_token_descriptor_custody(self):
        path = Path(self.profile["admin"]["tokenFile"])
        for changes in ({}, {"st_mode": stat.S_IFREG | 0o644}, {"st_mode": stat.S_IFIFO | 0o600},
                        {"st_nlink": 2}, {"st_uid": 1001}, {"st_size": 4097}):
            with self.subTest(changes=changes):
                token_file = MagicMock(spec=io.BufferedReader)
                token_file.__enter__.return_value = token_file
                token_file.read.return_value = (TOKEN + "\n").encode()
                info = dict(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_size=len(TOKEN) + 1) | changes
                fs = SimpleNamespace(O_RDONLY=0, O_NONBLOCK=1, O_NOFOLLOW=2, open=Mock(return_value=42),
                                     fdopen=Mock(return_value=token_file), fstat=Mock(return_value=SimpleNamespace(**info)))
                with patch.object(admin, "os", fs), patch.object(store, "trusted", return_value=path) as trusted:
                    if changes:
                        with self.assertRaisesRegex(mandate.Held, "^MOCK_ADMIN_TOKEN_UNAVAILABLE$"):
                            admin.read_token(self.profile)
                        token_file.read.assert_not_called()
                    else:
                        self.assertEqual(admin.read_token(self.profile), TOKEN)
                        token_file.read.assert_called_once_with(4097)
                trusted.assert_called_once_with(str(path), private=True)
                fs.open.assert_called_once_with(path, fs.O_NOFOLLOW | fs.O_NONBLOCK)

    def test_one_request_and_redacted_receipt_in_private_module_journal(self):
        http = self.http()
        req = request()
        self.enterContext(patch.object(admin, "read_token", return_value=TOKEN))
        self.enterContext(patch.object(admin, "journal_directory", return_value=self.root))
        http.getresponse.return_value.read.return_value = json.dumps({
            "schemaVersion": "v2", "previousSchemaVersion": TOKEN, "fieldsSha256": "f" * 64,
            "nextSince": 12, "rows": [{"item": TOKEN}], "epoch": TOKEN, "items": [TOKEN],
        }).encode()
        operation = admin.VerticalMockAdmin({"modules": {"vertical-mock": self.profile}}, req)
        result = operation.execute("1" * 64)
        self.assertEqual(result, dict(status="OK", digest=req["digest"], receipt=dict(
            command="schema", collection="edicole", httpStatus=200, schemaVersion="v2",
            fieldsSha256="f" * 64, expectedRowCount=1, nextSince=12)))
        raw = (self.root / "vertical-mock-admin-123.json").read_text()
        self.assertEqual(json.loads(raw)["receipt"], result["receipt"])
        self.assertNotIn(TOKEN, raw)
        self.assertNotIn(TOKEN, json.dumps(result))
        admin.connection.assert_called_once_with("192.0.2.10", 4321, None)
        http.request.assert_called_once_with("POST", "/admin/schema", mandate.canonical(SCHEMA_CHANGE), {
            "Authorization": "Bearer " + TOKEN, "Accept": "application/json", "Content-Type": "application/json",
        })
        with self.assertRaisesRegex(mandate.Held, "MOCK_ADMIN_ALREADY_RECORDED"):
            operation.execute("1" * 64)
        self.assertEqual(http.request.call_count, 1)

    def test_no_redirect_and_no_status_body(self):
        http = self.http()
        http.getresponse.return_value.status = 307
        http.getresponse.return_value.read.return_value = b"{}"
        self.assertEqual(admin.exchange(("192.0.2.10", 4321, None), "status", {}, TOKEN), (307, {}, None))
        http.request.assert_called_once_with("GET", "/admin/status", None, {
            "Authorization": "Bearer " + TOKEN, "Accept": "application/json",
        })
        http.close.assert_called_once()

    def test_response_limits_and_errors(self):
        http = self.http()
        for body in (b"x" * (admin.LIMIT + 1), b"[]", b"not-json " + TOKEN.encode()):
            with self.subTest(body_size=len(body)):
                http.getresponse.return_value.read.reset_mock()
                http.getresponse.return_value.read.return_value = body
                self.assertEqual(admin.exchange(("192.0.2.10", 4321, None), "status", {}, TOKEN),
                                 (200, {}, "MOCK_ADMIN_RESPONSE_INVALID"))
                http.getresponse.return_value.read.assert_called_once_with(admin.LIMIT + 1)

    def test_credential_from_http_error_does_not_escape(self):
        http = self.http()
        http.request.side_effect = TimeoutError(TOKEN)
        self.assertEqual(admin.exchange(("192.0.2.10", 4321, None), "status", {}, TOKEN),
                         (None, {}, "MOCK_ADMIN_HTTP_UNPROVEN"))
        http.close.assert_called_once()


class Workflow(unittest.TestCase):
    def test_workflow_gates_and_intent_round_trip(self):
        workflow = yaml.safe_load((ROOT / WORKFLOW).read_bytes())
        jobs = workflow["jobs"]
        self.assertEqual(event_names(workflow), ["workflow_dispatch"])
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(workflow["concurrency"]["group"], "ouf-vps-privileged-operations")
        self.assertEqual(jobs["intent"]["runs-on"], "ubuntu-24.04")
        module_install = yaml.safe_load((ROOT / ".github/workflows/module-install.yml").read_bytes())
        self.assertEqual(jobs["intent"]["if"], "github.ref_type == 'branch' && " + module_install["jobs"]["intent"]["if"])
        self.assertEqual(jobs["status"]["if"], "inputs.command == 'status'")
        self.assertEqual(jobs["apply"]["if"], "inputs.command != 'status'")
        # Administration stays on the test host regardless of the module install route.
        for phase in ("status", "apply"):
            self.assertEqual(jobs[phase]["needs"], "intent")
            self.assertEqual(jobs[phase]["runs-on"], ["self-hosted", "Linux", "X64", "ouf-vps-test"])
        self.assertNotIn("environment", jobs["status"])
        self.assertEqual(jobs["apply"]["environment"], "ouf-vps-privileged")
        intent_source = jobs["intent"]["steps"][1]["run"].splitlines()[1:-1]
        req = request(payload=SCHEMA_CHANGE | {"description": "orari\n\x60\x60\x60"})
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        output, summary = root / "output", root / "summary"
        env = os.environ | dict(MODULE=req["module"], COMMAND=req["command"], RAW_PAYLOAD=json.dumps(req["payload"]),
                                GITHUB_RUN_ID=req["run"], GITHUB_RUN_ATTEMPT=req["attempt"], GITHUB_SHA=req["commit"],
                                GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary))
        subprocess.run([sys.executable, "-I", "-B", "-c", "\n".join(intent_source)], cwd=ROOT, env=env, check=True)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        self.assertEqual(values["digest"], req["digest"])
        self.assertEqual(json.loads(values["payload"]), req["payload"])
        self.assertIn("Comando sul banco: schema", summary.read_text())
        self.assertIn(values["payload"], summary.read_text())

    def test_public_profile_has_only_a_placeholder_for_admin(self):
        profile = json.loads((ROOT / "config/module-release/vertical-mock.example.json").read_bytes())
        self.assertEqual(profile["admin"], {"tokenFile": "<absolute private admin token file>"})


class NumericBearerReceipt(unittest.TestCase):
    def test_numeric_bearer_echoed_in_any_field_is_dropped(self):
        token = "12345678901234567890123456789012"
        body = {"schemaVersion": "v2", "nextSince": int(token), "rows": [],
                "fieldsSha256": "a" * 64, "previousSchemaVersion": "v1"}
        result = admin.receipt("schema", {"collection": "edicole"}, 200, body, token)
        self.assertNotIn(token, json.dumps(result))
        self.assertNotIn("nextSince", result)
        self.assertEqual(result["expectedRowCount"], 0)
