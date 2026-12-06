"""Fixture coverage of the APPLIED ZIP chain and the read-only VPS command."""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import importlib.util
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
from unittest.mock import Mock, call, patch

from test_gateway_release import ROOT, SECRET, artifact, encoded, row

SCRIPT = ROOT / "scripts/r050-preflight.py"
SPEC = importlib.util.spec_from_file_location("r050_preflight", SCRIPT)
r050 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r050)

RELATED = "mcp-related-search"
EXPLAIN = "mcp-operations-explain"
GENERATION = {"cid": "e" * 64, "pid": 42, "netns": [1, 2], "started": "fixture"}


class Fixture(unittest.TestCase):
    def setUp(self):
        setup = ExitStack()
        self.addCleanup(setup.close)
        root = Path(setup.enter_context(tempfile.TemporaryDirectory()))
        self.state = root / "state"
        self.journal = self.state / "123"
        self.journal.mkdir(parents=True)
        self.values = {"gateway.oidcClientSecretRef": SECRET}
        self.rows = []
        for ident, (cap, backend, _, service) in sorted(r050.ROUTES.items()):
            binding, port = "services.bindings." + service, "services.ports." + service
            self.values.update({binding: service, port: 8080})
            self.rows.append(row("routes", ident, {
                "status": 1, "methods": ["POST"], "uri": r050.EXECUTE + cap,
                "upstream": {"nodes": [{"host": {"$installation": binding},
                                       "port": {"$installation": port}, "weight": 1}]},
                "plugins": {
                    "openid-connect": {"client_secret": {
                        "$installation": "gateway.oidcClientSecretRef",
                    }},
                    "proxy-rewrite": {"uri": backend},
                    "request-validation": {"body_schema": {"type": "object"}},
                    "serverless-post-function": {"functions": ["fixture"]},
                },
            }))
        self.gateway = {
            "source": {"repository": "fixture/ouf-api-gateway", "workflow": "publisher.yml"},
            "values": self.values, "container": "apisix",
            "dockerSocket": str(root / "docker.sock"), "keyFile": str(root / "admin.key"),
            "host": "127.0.0.1", "port": 9180, "adminPath": "/apisix/admin",
        }
        self.args = SimpleNamespace(
            bundle=root / "bundle.zip", receipt=None, release_run=self.journal.name,
        )
        setup.enter_context(patch.object(r050, "trusted", side_effect=lambda path, **kwargs: path))
        setup.enter_context(patch("store.trusted", side_effect=lambda path, **kwargs: path))
        self.publish(self.rows)

    def snapshot(self, snapshot):
        self.args.receipt = r050.GatewayRelease.return_stamp(snapshot)
        self.head = {"run": self.args.release_run, "status": "APPLIED", "digest": self.args.receipt}
        for path, obj in ((self.state / "gateway-head", self.head),
                          (self.journal / "gateway.apply.result", self.head),
                          (self.journal / "gateway.snapshot", snapshot)):
            path.write_bytes(encoded(obj))

    def publish(self, rows):
        declarations = [
            {"name": name, "type": (
                "integer" if type(self.values[name]) is int else
                "secret" if name.endswith("SecretRef") else "string"
            )}
            for name in sorted(self.values) if name in json.dumps(rows)
        ]
        ci, raw = artifact(rows, declarations=declarations, retired=[], version="v3")
        self.args.bundle.write_bytes(raw)
        wanted = r050.gateway_bundle.verify(raw, ci, self.values)["resources"]
        self.snapshot({
            "ci": ci, "generation": GENERATION, "profile": r050.digest(self.gateway),
            "rows": [dict(kind=item["kind"], id=item["id"], after=item["body"])
                     for item in wanted],
        })
        self.collections = {kind: {} for kind in r050.KINDS}
        for item in wanted:
            live = deepcopy(item["body"])
            live.update(id=item["id"], create_time=1, update_time=2)
            self.collections[item["kind"]][item["id"]] = live
        self.export = {"schema": r050.EXPORT, "generation": GENERATION,
                       "resources": self.collections}

    def compare(self):
        return r050.compare(self.state, self.args, self.gateway, self.export)

    def test_both_routes_match_applied_original_zip(self):
        live = self.collections["routes"][RELATED]["plugins"]["openid-connect"]
        live["client_secret"] = "opaque-from-etcd"
        live["default_added_by_apisix"] = True
        result = self.compare()
        self.assertEqual(set(result["routes"]), {RELATED, EXPLAIN})
        zip_digest = r050.gateway_bundle.sha(self.args.bundle.read_bytes())
        self.assertEqual(result["zipSha256"], zip_digest)
        self.assertEqual(result["applied"], self.head)
        self.assertNotIn(SECRET, json.dumps(result))

    def test_zip_bytes_are_bound_before_opening_bundle(self):
        self.args.bundle.write_bytes(self.args.bundle.read_bytes() + b"wrong bytes")
        with patch.object(r050.gateway_bundle, "verify") as verify:
            with self.assertRaisesRegex(r050.CheckFailed, "ZIP_DIGEST_MISMATCH"):
                self.compare()
            verify.assert_not_called()

    def test_current_applied_receipt_and_snapshot_are_required(self):
        mutations = (
            (self.state / "gateway-head", {"status": "PENDING"}, "GATEWAY_HEAD_NOT_APPLIED"),
            (self.journal / "gateway.apply.result", {"status": "RETURNED"},
             "APPLIED_RECEIPT_MISMATCH"),
            (self.journal / "gateway.snapshot", {"ci": {}}, "SNAPSHOT_DIGEST_MISMATCH"),
        )
        for path, changed, reason in mutations:
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(encoded(changed))
                with self.assertRaisesRegex(r050.CheckFailed, reason):
                    self.compare()
                path.write_bytes(original)

    def test_even_a_bound_snapshot_must_contain_the_same_bundle_rows(self):
        snapshot = r050.read(self.journal / "gateway.snapshot")
        snapshot["rows"][0]["after"]["status"] = 0
        self.snapshot(snapshot)
        with self.assertRaisesRegex(r050.CheckFailed, "SNAPSHOT_BUNDLE_MISMATCH"):
            self.compare()

    def test_route_id_must_be_in_bundle_as_kind_routes(self):
        unrelated = row("services", EXPLAIN, {"desc": "same ID, different kind"})
        self.publish([unrelated, self.rows[1]])
        with self.assertRaisesRegex(r050.CheckFailed, "BUNDLE_ROUTE_MISSING:" + EXPLAIN):
            self.compare()

    def test_live_route_coverage_retirement_and_generation(self):
        routes = self.collections["routes"]
        missing = routes.pop(RELATED)
        with self.assertRaisesRegex(r050.CheckFailed, "APISIX_ROUTE_MISSING:" + RELATED):
            self.compare()
        routes[RELATED] = missing
        for ident, reason in (("uncovered", "APISIX_ROUTE_UNCOVERED"),
                              ("ouf-5708b3900d0f-001", "OBSOLETE_ROUTE_PRESENT"),
                              ("ouf-6f5155e48422-001", "OBSOLETE_ROUTE_PRESENT")):
            with self.subTest(ident=ident):
                routes[ident] = {"status": 0}
                with self.assertRaisesRegex(r050.CheckFailed, reason):
                    self.compare()
                del routes[ident]
        self.export["generation"] = {**GENERATION, "pid": 43}
        with self.assertRaisesRegex(r050.CheckFailed, "APISIX_GENERATION_MISMATCH"):
            self.compare()

    def test_live_global_rule_must_be_covered_by_the_bundle(self):
        rule = {"plugins": {"fixture-plugin": {}}}
        self.publish([row("global_rules", "bundled", rule), *self.rows])
        self.compare()
        self.collections["global_rules"][RELATED] = rule
        with self.assertRaisesRegex(r050.CheckFailed, "APISIX_GLOBAL_RULE_UNCOVERED"):
            self.compare()

    def test_route_status_method_uri_binding_and_plugins_have_to_match(self):
        routes = self.collections["routes"]
        original = deepcopy(routes[EXPLAIN])
        for field, drift in (
            ("status", 0), ("methods", ["GET"]), ("uri", "/other"),
            ("upstream", {"nodes": [{"host": "other", "port": 8080, "weight": 1}]}),
            ("service_id", "foreign-service"), ("vars", [["http_custom", "==", "internal"]]),
            ("plugins", {**original["plugins"], "foreign": {}}),
        ):
            with self.subTest(field=field):
                routes[EXPLAIN] = {**original, field: drift}
                with self.assertRaises(r050.CheckFailed):
                    self.compare()
        routes[EXPLAIN] = deepcopy(original)
        routes[EXPLAIN]["plugins"]["serverless-post-function"]["functions"] = ["drift"]
        with self.assertRaisesRegex(r050.CheckFailed, "RESOURCE_DIFFERS:routes/" + EXPLAIN):
            self.compare()

    def test_export_only_uses_admin_get_and_checks_inventory_completeness(self):
        requests = []
        admin = r050.gateway_admin.Admin("127.0.0.1", 9180, "/apisix/admin", SECRET, Mock())

        def request(method, path, body=None):
            requests.append((method, path, body))
            kind = path.rsplit("/", 1)[1]
            entries = [{"key": f"/apisix/{kind}/{ident}", "value": data}
                       for ident, data in self.collections[kind].items()]
            return 200, encoded({"list": entries, "total": len(entries)})

        with patch.object(r050.gateway_admin, "connect",
                          return_value=nullcontext((admin, GENERATION))):
            with patch.object(admin, "_request", side_effect=request):
                self.assertEqual(r050.export(self.gateway), self.export)
            with patch.object(admin, "_request", return_value=(200, b'{"list":[],"total":1}')):
                with self.assertRaisesRegex(r050.gateway_admin.Held, "GATEWAY_ADMIN_RESOURCE"):
                    r050.export(self.gateway)
        self.assertEqual(requests, [("GET", f"/apisix/admin/{kind}", None) for kind in r050.KINDS])

    def test_main_saves_private_export_even_when_later_checks_are_held(self):
        root = self.state.parent
        readback, report = root / "readback.json", root / "report.json"
        (root / "profile.json").write_bytes(encoded({"gateway": self.gateway}))
        argv = [
            "preflight", "--a2", str(root), "--bundle", str(self.args.bundle),
            "--release-run", self.args.release_run, "--receipt", self.args.receipt,
            "--readback", str(readback), "--report", str(report), "--token-file", str(root / "tok"),
            "--origin", "https://fixture.invalid", "--installation-id", "fixture",
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(r050, "output_path"),
            patch.object(r050, "locked", return_value=nullcontext()),
            patch.object(r050.os, "geteuid", return_value=0, create=True),
            patch("store.sync_dir"),
            patch.object(r050, "export", return_value=self.export),
            patch.object(r050, "active", side_effect=ValueError(SECRET)),
            patch("builtins.input", side_effect=AssertionError("interactive prompt")),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            previous = os.umask(0o077)
            try:
                status = r050.main(argv)
            finally:
                os.umask(previous)
        self.assertEqual((status, stdout.getvalue(), stderr.getvalue()), (1, "HELD\n", ""))
        self.assertIn(SECRET, readback.read_text())
        result = json.loads(report.read_bytes())
        self.assertNotIn(SECRET, report.read_text())
        self.assertIn("activeProjectionAndPolicy", result["held"])
        self.assertEqual(result["held"]["decisionReceipt"], "DECISION_RECEIPT_REQUIRED")
        self.assertEqual(set(result["gateway"]["routes"]), {RELATED, EXPLAIN})
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(readback.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)

    def test_output_custody_and_collision(self):
        parent = self.state.parent
        path = parent / "output.json"
        native_stat = Path.stat

        def root_stat(item, **kwargs):
            info = native_stat(item, **kwargs)
            mode = (stat.S_IFDIR | (0o700 if item == parent else 0o755)
                    if stat.S_ISDIR(info.st_mode) else info.st_mode)
            return SimpleNamespace(st_mode=mode, st_uid=0)

        with patch.object(Path, "lstat", root_stat), patch.object(Path, "stat", root_stat):
            r050.output_path(path)
            path.write_bytes(b"existing private export")
            with self.assertRaisesRegex(r050.CheckFailed, "OUTPUT_EXISTS"):
                r050.output_path(path)
        self.assertEqual(path.read_bytes(), b"existing private export")

    def test_invalid_cli_argument_is_never_echoed(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), SECRET],
            stdin=subprocess.DEVNULL, capture_output=True, check=False,
        )
        self.assertEqual((result.returncode, result.stdout.splitlines(), result.stderr),
                         (1, [b"HELD"], b""))

    def test_compare_command_reads_saved_export_without_runtime_calls(self):
        root = self.state.parent
        readback = root / "readback.json"
        (root / "profile.json").write_bytes(encoded({"gateway": self.gateway}))
        readback.write_bytes(encoded(self.export))
        report = {"held": {}}
        args = SimpleNamespace(**vars(self.args), mode="compare", a2=root, readback=readback)
        with (
            patch.object(r050, "locked", return_value=nullcontext()),
            patch.object(r050.gateway_admin, "connect") as admin,
            patch.object(r050, "Docker") as docker,
            patch.object(r050, "active") as active,
            patch.object(r050, "save") as save,
        ):
            r050.run(args, report)
        self.assertEqual(report["held"], {})
        self.assertEqual(set(report["gateway"]["routes"]), {RELATED, EXPLAIN})
        for effect in (admin, docker, active, save):
            effect.assert_not_called()

    def test_module_ready_binds_the_running_image_and_probe_to_receipt(self):
        module = "mcp"
        cid, image = "a" * 64, "sha256:" + "b" * 64
        live = {"Id": cid, "Image": image}
        profiles = {module: {"journal": str(self.journal), "container": "fixture",
                             "readiness": {"acceptStatus": [204]}}}
        plan = {"operation": "module-release", "module": module, "ci": {
            "imageId": image, "sourceCommit": "c" * 40,
        }}
        stamp = r050.digest(plan)
        directory = self.journal / stamp
        directory.mkdir()
        receipt = {"operation": "module-release", "status": "READY", "readiness": "UP",
                   "successorCid": cid, "planSha256": stamp}
        (directory / "plan.json").write_bytes(encoded(plan))
        (directory / "receipt.json").write_bytes(encoded(receipt))
        (self.journal / "migrate.result").write_bytes(encoded(receipt))
        (self.state / "module-mcp.ready").write_bytes(encoded({
            "run": self.journal.name, "phase": "migrate", "planSha256": stamp,
        }))
        with (
            patch.object(r050, "Docker") as docker,
            patch.object(r050, "ready_status", return_value=204) as probe,
        ):
            docker.return_value.inspect.return_value = live
            result = r050.module_ready(self.state, profiles, module)
            self.assertEqual((result["status"], result["http"], result["imageId"]),
                             ("READY", 204, image))
            probe.assert_called_once_with(docker.return_value, live, profiles[module]["readiness"])
            probe.return_value = None
            with self.assertRaisesRegex(r050.CheckFailed, "LIVE_READINESS"):
                r050.module_ready(self.state, profiles, module)
            live["Image"] = "sha256:" + "d" * 64
            with self.assertRaisesRegex(r050.CheckFailed, "READY_GENERATION_DRIFT"):
                r050.module_ready(self.state, profiles, module)

    def test_active_gets_are_authenticated_and_require_a_stable_policy(self):
        token = self.state.parent / "token"
        token.write_text(SECRET)
        args = SimpleNamespace(token_file=token, installation_id="fixture",
                               origin="https://fixture.invalid")
        base = "/api/trusted-human/v1/installations/fixture"
        view = {"installationId": "fixture", "revision": 3, "checksum": "a" * 64,
                "generation": 4}
        policy = {"policyRef": "fixture:80", "contentHash": "b" * 64}

        def response(doc, etag=None):
            raw = encoded(doc)
            return Mock(status=200, length=0, read=io.BytesIO(raw).read,
                        getheader=Mock(return_value=etag))

        def context_response(doc, etag=None):
            return nullcontext(response(doc, etag))

        etag = '"3:' + view["checksum"] + ':4"'
        for drift in (False, True):
            with (
                self.subTest(drift=drift),
                patch.object(r050.http.client, "HTTPSConnection") as https,
            ):
                client = https.return_value
                latest = {**policy, "policyRef": "fixture:81"} if drift else policy
                client.getresponse.side_effect = [
                    context_response(policy), context_response(view, etag),
                    context_response({"projection": "fixture"}), context_response(view, etag),
                    context_response(latest),
                ]
                if drift:
                    with self.assertRaisesRegex(r050.CheckFailed, "ACTIVE_POLICY_CHANGED"):
                        r050.active(args)
                else:
                    projection, active = r050.active(args)
                    self.assertEqual(projection["generation"], 4)
                    self.assertEqual(active, policy)
                https.assert_has_calls([call("fixture.invalid", None, timeout=5)] * 5,
                                       any_order=True)
                requests = client.request.call_args_list
                self.assertEqual([entry.args for entry in requests], [
                    ("GET", r050.POLICY_PATH), ("GET", base + "/active"),
                    ("GET", base + "/projection?revision=3"), ("GET", base + "/active"),
                    ("GET", r050.POLICY_PATH),
                ])
                for entry in requests:
                    self.assertEqual(entry.kwargs["headers"]["Authorization"], "Bearer " + SECRET)

    def reviewed_grant(self, *, related=False):
        scope = "urban.object.related_search" if related else "operations.incident.explain"
        now = datetime.now(timezone.utc)
        start, end = [str(now + offset) for offset in (-timedelta(days=1), timedelta(days=1))]
        fixture = "fixture-object" if related else "fixture-incident"
        arguments = {"anchorObjectId" if related else "incidentId": fixture}
        resource = {"resourceType": "capability", "tenantId": "fixture-tenant", "attributes": {}}
        constraints = {"resourceType": "capability"}
        if not related:
            resource.update(resourceType="operational", resourceId=fixture,
                            attributes={"module": "INGESTION", "detailLevel": "TENANT_OPERATIONAL"})
            constraints = {
                "resourceType": "operational", "resourceId": fixture,
                "resourceAttributes": {"module": "INGESTION"},
                "allowedDetailLevels": ["TENANT_OPERATIONAL"],
            }
        policy = {"policyRef": "fixture:80", "contentHash": "1" * 64, "policy": {
            "capabilities": [{"capabilityId": scope, "allowedActors": ["HUMAN"]}],
            "grants": [{
                "capabilityId": scope, "grantId": "fixture", "validFrom": start,
                "validUntil": end, "tenantId": "fixture-tenant", "subjectId": "fixture-user",
                "constraints": constraints,
            }],
        }}
        proof = {"actorType": "HUMAN", "decision": "ALLOW", "capabilityId": scope,
                 "attemptId": f"00000000-0000-4000-8000-{1 + related:012d}",
                 "fixtureRef": fixture, "grantId": "fixture", "validUntil": end,
                 "decidedAt": str(now), "arguments": deepcopy(arguments),
                 "tenantId": "fixture-tenant", "subjectId": "fixture-user",
                 "policyRef": policy["policyRef"], "contentHash": policy["contentHash"],
                 "sessionRef": "fixture-session", "resource": resource}
        smoke = {"sessionRef": "fixture-session", "tenantId": "fixture-tenant",
                 "subjectId": "fixture-user", "arguments": arguments}
        return scope, policy, {"smoke": {scope: smoke}}, {scope: proof}

    def test_reviewed_grant_requires_current_policy_descriptor_and_live_interval(self):
        scope, policy, evidence, decisions = self.reviewed_grant()
        proof = decisions[scope]
        result = r050.verify_grant(evidence, decisions, policy, scope)
        self.assertEqual(result["grantId"], "fixture")
        start = policy["policy"]["grants"][0]["validFrom"]
        for field, drift in (("policyRef", "older"), ("decision", "DENY"), ("validUntil", start),
                             ("fixtureRef", ""), ("grantId", "missing"), ("tenantId", "other"),
                             ("subjectId", "other")):
            with self.subTest(field=field):
                decisions[scope] = {**proof, field: drift}
                with self.assertRaises(r050.CheckFailed):
                    r050.verify_grant(evidence, decisions, policy, scope)

    def test_reviewed_grant_is_bound_to_the_smoke_session_and_fixture(self):
        scope, policy, evidence, decisions = self.reviewed_grant()
        proof = decisions[scope]
        for field, drift in (
            ("sessionRef", "another-session"), ("fixtureRef", "another-incident"),
            ("capabilityId", "another-scope"),
        ):
            with self.subTest(field=field):
                decisions[scope] = {**proof, field: drift}
                with self.assertRaisesRegex(r050.CheckFailed, "GRANT_DECISION"):
                    r050.verify_grant(evidence, decisions, policy, scope)
        decisions[scope] = proof
        evidence["smoke"][scope]["arguments"]["incidentId"] = "another-incident"
        with self.assertRaisesRegex(r050.CheckFailed, "GRANT_DECISION"):
            r050.verify_grant(evidence, decisions, policy, scope)
        evidence["smoke"][scope]["arguments"]["incidentId"] = proof["fixtureRef"]
        proof["resource"]["resourceId"] = "another-incident"
        with self.assertRaisesRegex(r050.CheckFailed, "GRANT_RESOURCE"):
            r050.verify_grant(evidence, decisions, policy, scope)

    def test_self_consistent_smoke_cannot_replace_the_approved_allow_receipt(self):
        scope, policy, evidence, decisions = self.reviewed_grant(related=True)
        decisions.update(self.reviewed_grant()[3])
        root = self.state.parent
        path = root / "allow.json"
        args = SimpleNamespace(a2=root, decision_receipt=path, installation_id="fixture")
        receipt = {"schema": "ouf.r050.human-allow-receipt.v1", "installationId": "fixture",
                   "decisions": decisions}
        raw = encoded(receipt)
        path.write_bytes(raw)
        anchor = root / "r050-decision-anchor.json"
        anchor.write_bytes(encoded({"sha256": r050.gateway_bundle.sha(raw)}))
        approved = r050.decision_receipt(args)
        result = r050.verify_grant(evidence, approved, policy, scope)
        self.assertEqual(result["attemptId"], decisions[scope]["attemptId"])

        smoke = evidence["smoke"][scope]
        smoke.update(sessionRef="another-session", arguments={"anchorObjectId": "another-object"})
        proof = decisions[scope]
        proof.update(sessionRef=smoke["sessionRef"], fixtureRef="another-object",
                     arguments=deepcopy(smoke["arguments"]))
        evidence["grants"] = decisions
        with self.assertRaisesRegex(r050.CheckFailed, "GRANT_DECISION"):
            r050.verify_grant(evidence, r050.decision_receipt(args), policy, scope)
        path.write_bytes(encoded(receipt))
        with self.assertRaisesRegex(r050.CheckFailed, "DECISION_RECEIPT_DIGEST"):
            r050.decision_receipt(args)

    def test_related_search_uses_the_mcp_capability_resource_without_an_object_id(self):
        scope, policy, evidence, decisions = self.reviewed_grant(related=True)
        verify = r050.verify_grant
        self.assertEqual(verify(evidence, decisions, policy, scope)["grantId"], "fixture")
        grant = policy["policy"]["grants"][0]
        proof = decisions[scope]
        grant["constraints"]["resourceId"] = proof["fixtureRef"]
        with self.assertRaisesRegex(r050.CheckFailed, "ACTIVE_GRANT"):
            verify(evidence, decisions, policy, scope)
        proof["resource"]["resourceId"] = proof["fixtureRef"]
        with self.assertRaisesRegex(r050.CheckFailed, "GRANT_RESOURCE"):
            verify(evidence, decisions, policy, scope)

    def test_reviewed_grant_checks_resource_and_session_constraints(self):
        scope, policy, evidence, decisions = self.reviewed_grant()
        grant = policy["policy"]["grants"][0]
        original = grant["constraints"]
        for field, drift in (
            ("resourceId", "another-incident"), ("resourceType", "another-type"),
            ("resourceAttributes", {"module": "OTHER"}),
            ("allowedDetailLevels", ["PUBLIC_OPERATIONAL"]), ("allowedDataLabels", ["OPEN"]),
            ("externalRoleRef", "other-role"), ("requiredAcr", "other-acr"),
            ("requiredAmr", ["fixture-amr"]), ("maxAuthenticationAgeSeconds", 60),
        ):
            with self.subTest(field=field):
                grant["constraints"] = {**original, field: drift}
                with self.assertRaisesRegex(r050.CheckFailed, "ACTIVE_GRANT"):
                    r050.verify_grant(evidence, decisions, policy, scope)
        grant["constraints"] = {
            **original, "externalRoleRef": "fixture-role", "requiredAcr": "fixture-acr",
            "requiredAmr": ["fixture-amr"], "maxAuthenticationAgeSeconds": 60,
        }
        claims = {"externalRoleRefs": ["fixture-role"], "acr": "fixture-acr",
                  "amr": ["fixture-amr"], "authenticatedAt": str(datetime.now(timezone.utc))}
        decisions[scope]["claims"] = claims
        result = r050.verify_grant(evidence, decisions, policy, scope)
        self.assertEqual(result["grantId"], "fixture")
        claims["authenticatedAt"] = grant["validFrom"]
        with self.assertRaisesRegex(r050.CheckFailed, "ACTIVE_GRANT"):
            r050.verify_grant(evidence, decisions, policy, scope)


if __name__ == "__main__":
    unittest.main()
