"""Offline publisher, journal and mandate fixtures for the Gateway workflow."""
from contextlib import nullcontext
from copy import deepcopy
from functools import cache
import itertools
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools/privileged_executor"), str(ROOT / "tools"), str(ROOT)]
import gateway_admin
import gateway_bundle as bundle
from gateway_admin import Admin, AdminRequestError
import gateway_operation as operation
from gateway_policy import CSV_GRANTS, OPEN, REFERENCE_ROUTES, REFUSAL
import mandate
import store


CI = dict(repository="fixture/ouf-api-gateway", workflow="publisher.yml", pullRequest=7,
          sourceCommit="a" * 40, runId=11, runAttempt=1, artifactId=12)
REQ = dict(operation="gateway-release", run="70", attempt="1", commit="b" * 40, phase="plan",
           sourcePr="7", sourceRun="11", artifact="12", sourceCommit=CI["sourceCommit"])
REQ["digest"] = mandate.intent(REQ)
SECRET = "private-synthetic-fixture-value"
MARKER = {"$installation": "binding"}
DECL = [{"name": "binding", "type": "secret"}]


def encoded(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def artifact(resources, *, declarations=None, retired=None, change_bundle=None, change_manifest=None,
             change_files=None, version=None):
    declarations = DECL if declarations is None else declarations
    resources_sha = sha(encoded(resources))
    doc = dict(schema="ouf.gateway-release-bundle.v1", sourceRepository=CI["repository"],
               sourceCommit=CI["sourceCommit"], resources=resources, placeholders=declarations,
               resourcesSha256=resources_sha)
    version = version or ("v1" if retired is None else "v2")
    if retired is not None:
        doc.update(schema=f"ouf.gateway-release-bundle.{version}", retired=retired,
                   retiredSha256=sha(encoded(retired)))
    doc.update(change_bundle or {})
    body = encoded(doc)
    manifest = dict(schema=f"ouf.gateway-release-manifest.{version}", sourceRepository=CI["repository"],
                    sourceCommit=CI["sourceCommit"], workflowPath=".github/workflows/" + CI["workflow"],
                    runId="11", bundleSha256=sha(body), resourcesSha256=resources_sha,
                    placeholders=[item["name"] for item in declarations])
    if retired is not None:
        manifest["retiredSha256"] = doc["retiredSha256"]
    manifest.update(change_manifest or {})
    files = {"bundle.json": body, "manifest.json": encoded(manifest)}
    files["SHA256SUMS"] = "".join(f"{sha(v)}  {k}\n" for k, v in files.items()).encode()
    files.update(change_files or {})
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for key, val in files.items():
            archive.writestr(key, val)
    raw = out.getvalue()
    return dict(CI, zipSha256=sha(raw)), raw


def row(kind, ident, body):
    return {"kind": kind, "id": ident, "body": body}


LEGACY_VARS = [["http_x_review", "==", "legacy-review"]]


def retirement(ident, successor="one", conditions=None):
    return dict(kind="routes", id=ident, supersededBy=successor,
                vars=LEGACY_VARS if conditions is None else conditions)


def obsolete(ident, body):
    keys = "uri uris methods host hosts vars remote_addrs priority filter_func status labels".split()
    return dict(kind="routes", id=ident, supersededBy=None, reason="Ricerca dismessa",
                match={key: deepcopy(body.get(key)) for key in keys})


ROWS = [row("upstreams", "one", {"desc": MARKER}), row("plugin_configs", "cfg", {"plugins": {}}),
        row("routes", "one", {"uri": "/new", "upstream_id": "one", "plugin_config_id": "cfg"})]


def verify(pair):
    ci, raw = pair
    return bundle.verify(raw, ci, {"binding": SECRET})


def invoke_client(planned, summary, output, action="release", *, executor=None, **extra):
    inputs = {key: REQ[key] for key in ("sourceRun", "sourcePr", "sourceCommit", "artifact")}
    env = dict(GITHUB_RUN_ID=REQ["run"], GITHUB_RUN_ATTEMPT="1", GITHUB_SHA=REQ["commit"],
               DISPATCH_INPUTS=json.dumps(dict(inputs, action=action, **extra)), REVIEW_TOKEN=SECRET,
               GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(output))
    with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", ["client", "invoke"]), \
            patch("subprocess.run", side_effect=executor, return_value=Mock(returncode=0, stdout=encoded(planned))):
        runpy.run_path(str(ROOT/".github/scripts/gateway-release.py"), run_name="__main__")


class Contract(unittest.TestCase):
    def test_opening_waits_before_review_within_deadline(self):
        pending = dict(status="RETRY", digest=mandate.intent(dict(REQ, opening="chatbot")))
        with tempfile.TemporaryDirectory() as tmp, patch("time.sleep") as sleep, patch(
                "time.monotonic", side_effect=[0, 0, 5, 10, 2100]), self.assertRaises(SystemExit) as end:
            invoke_client(pending, Path(tmp)/"summary", Path(tmp)/"output", "open-chatbot")
        self.assertEqual(end.exception.code, 75)
        self.assertEqual(sleep.call_count, 3)

    def test_only_declared_encrypted_path_accepts_opaque_readback(self):
        desired = {"plugins": {"openid-connect": {"client_secret": SECRET, "client_id": "id"},
                               "other": {"client_secret": SECRET}}}
        live = deepcopy(desired)
        oidc = live["plugins"]["openid-connect"]
        oidc["client_secret"] = "opaque-fixture"
        self.assertEqual(operation.field_differences(live, desired), [])
        self.assertEqual(operation.field_differences(live, desired, exact=True),
                         ["plugins.openid-connect.client_secret: changed"])
        for invalid in ("", None, False, [], {}):
            oidc["client_secret"] = invalid
            self.assertEqual(operation.field_differences(live, desired), ["plugins.openid-connect.client_secret: changed"])
        del oidc["client_secret"]
        oidc["client_id"] = SECRET
        live["plugins"]["other"]["client_secret"] = "different"
        self.assertEqual(operation.field_differences(live, desired), [
            "plugins.openid-connect.client_id: changed", "plugins.openid-connect.client_secret: missing",
            "plugins.other.client_secret: changed"])

    def test_differences_identify_array_indices_and_preserve_exact_limits(self):
        expected = {"items": [{"maximum": 2**53 - 1}, "sensitive"], "methods": ["GET"]}
        actual = {"items": [{"maximum": float(format(2**53 - 1, ".14g")), SECRET: True}],
                  "methods": ["GET", SECRET]}
        self.assertEqual(operation.field_differences(actual, expected), [
            "items[0].maximum: changed", "items[0]: unexpected field", "items[1]: missing", "methods[1]: unexpected"])

    def test_declared_fields_are_required_and_arrays_are_exact(self):
        conforms = operation.conforms
        self.assertTrue(conforms({"plugin": {"enabled": True, "extra": 1}}, {"plugin": {"enabled": True}}))
        for live, wanted in (({}, {"field": None}), ({"field": False}, {"field": 0}),
                             ([1, 2], [2, 1]), ([1, 2], [1]), ([True], [1]),
                             ([{"k": 0, "extra": 1}], [{"k": 0}]), ({}, None), (None, {})):
            with self.subTest(live=live, wanted=wanted):
                self.assertFalse(conforms(live, wanted))

    def test_admin_uses_only_scoped_paths_and_errors_are_public_codes(self):
        admin = Admin("127.0.0.1", 9180, "/fixture", SECRET, Mock())
        with patch("gateway_admin.http.client.HTTPConnection") as factory:
            conn = factory.return_value
            response = conn.getresponse.return_value
            for kind in bundle.KINDS:
                target = row(kind, "item", {"desc": SECRET})
                response.status = 200
                response.read.return_value = encoded({"key": "/apisix/" + kind + "/item", "value":
                    {"id": "item", "create_time": 1, "update_time": 2, **target["body"]}})
                self.assertEqual(admin.get(target), target["body"])
                self.assertEqual(admin.get_raw(target), dict(target["body"], id="item", create_time=1, update_time=2))
                args = conn.request.call_args.args
                self.assertEqual(args[:3], ("GET", "/fixture/" + kind + "/item", None))
                self.assertEqual(args[3]["X-API-KEY"], SECRET)
            self.assertIsNone(admin.write(target, None))
            self.assertEqual(conn.request.call_args.args[:3], ("DELETE", "/fixture/" + kind + "/item", None))
            response.status = 404
            response.read.return_value = b'{"message":"Key not found"}'
            self.assertIsNone(admin.get(target))
            response.status = 400
            response.read.return_value = encoded({"error_msg": SECRET})
            with self.assertRaisesRegex(mandate.Held, "^GATEWAY_ADMIN_REQUEST$"):
                admin.write(target, target["body"])
            for ident in (".", "..", "x/y"):
                with self.assertRaisesRegex(mandate.Held, "^GATEWAY_RESOURCE_PATH$"):
                    admin.get(dict(target, id=ident))

    def test_admin_route_list_reads_complete_inventory_under_guard(self):
        transport = Mock()
        admin = Admin("127.0.0.1", 9180, "/fixture", SECRET, transport.guard)
        conn = transport.connection.return_value
        response = conn.getresponse.return_value
        routes = {"first": {"uri": "/one"}, "2": {"id": 2, "uris": ["/two"], "update_time": 1}}
        response.status = 200
        response.read.return_value = encoded({"total": len(routes), "list": [
            {"key": f"/apisix/routes/{ident}", "value": value} for ident, value in routes.items()]})
        with patch("gateway_admin.http.client.HTTPConnection", transport.connection):
            self.assertEqual(admin.list_routes(), routes)
            self.assertEqual(transport.mock_calls, [
                call.guard(), call.connection("127.0.0.1", 9180, timeout=10),
                call.connection().request("GET", "/fixture/routes", None,
                                          {"X-API-KEY": SECRET, "Content-Type": "application/json"}),
                call.connection().getresponse(), call.connection().getresponse().read(bundle.LIMIT + 1),
                call.guard(), call.connection().close(),
            ])
            response.read.return_value = encoded({"total": 0, "list": []})
            self.assertEqual(admin.list_routes(), {})
            response.read.return_value = encoded({"total": 1, "list": [
                {"key": "/fixture-store/routes/first", "value": routes["first"]}]})
            self.assertEqual(admin.list_routes(), {"first": routes["first"]})

    def test_admin_route_list_requires_200_and_limits_response(self):
        admin = Admin("127.0.0.1", 9180, "/fixture", SECRET, Mock())
        with patch("gateway_admin.http.client.HTTPConnection") as factory:
            response = factory.return_value.getresponse.return_value
            response.read.return_value = b'{"message":"Key not found"}'
            for status in (201, 404, 500):
                with self.subTest(status=status), self.assertRaises(AdminRequestError) as denied:
                    response.status = status
                    admin.list_routes()
                self.assertEqual(denied.exception.status, status)
            response.status = 200
            with patch("gateway_admin.LIMIT", 16), self.assertRaisesRegex(mandate.Held, "^GATEWAY_ADMIN_RESPONSE$"):
                admin.list_routes()
            response.read.assert_called_with(17)

    def test_admin_route_list_rejects_malformed_or_incomplete_inventory(self):
        admin = Admin("127.0.0.1", 9180, "/fixture", SECRET, Mock())
        entry = {"key": "/apisix/routes/live", "value": {"id": "live"}}
        documents = [None, {"list": []}, {"total": 0, "list": {}}, {"total": True, "list": [entry]},
                     {"total": 2, "list": [entry]}, {"total": 2, "list": [entry, entry]}]
        for invalid in (None, {}, dict(entry, key=12), dict(entry, key="/apisix/services/live"),
                        dict(entry, key="apisix/routes/live"),
                        dict(entry, key="/apisix/routes/"), dict(entry, key="/apisix/routes/secret~marker"),
                        dict(entry, value=[]), dict(entry, value={"id": "other"})):
            documents.append({"total": 1, "list": [invalid]})
        with patch("gateway_admin.http.client.HTTPConnection") as factory:
            response = factory.return_value.getresponse.return_value
            response.status = 200
            for index, payload in enumerate([b"not JSON", b"\xff", *map(encoded, documents)]):
                with self.subTest(case=index), self.assertRaisesRegex(mandate.Held, "^GATEWAY_ADMIN_RESOURCE$"):
                    response.read.return_value = payload
                    admin.list_routes()

    def test_workflow_summary_and_deploy_mandate_agree(self):
        cfg = dict(repositoryId=5, branch="main", commit=REQ["commit"], environmentId=6,
                   environment="ouf-vps-privileged", reviewerIds=[7], runner="fixture", gateway={})
        inputs = {k: REQ[k] for k in ("sourceRun", "sourcePr", "sourceCommit", "artifact")}
        with tempfile.TemporaryDirectory() as tmp:
            summary, output = Path(tmp)/"summary", Path(tmp)/"output"
            env = dict(GITHUB_RUN_ID=REQ["run"], GITHUB_RUN_ATTEMPT="1", GITHUB_SHA=REQ["commit"],
                       DISPATCH_INPUTS=json.dumps(dict(inputs, action="release")),
                       GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(output))
            with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", ["client", "intent"]):
                runpy.run_path(str(ROOT/".github/scripts/gateway-release.py"), run_name="__main__")
            self.assertNotIn("Approvare", summary.read_text())
            self.assertIn(REQ["digest"], summary.read_text())
            self.assertIn("digest=" + REQ["digest"], output.read_text())
            planned = {"status": "PLANNED", "digest": "c"*64, "recoveringRun": "69", "returnChanges": [],
                       "counts": {"create": 0, "update": 6, "unchanged": 1}}
            invoke_client(planned, summary, output)
            self.assertIn("pending run 69", summary.read_text())
            self.assertNotIn(SECRET, summary.read_text())
        workflow = ".github/workflows/gateway-release.yml"
        run = dict(id=70, run_attempt=1, status="in_progress", event="workflow_dispatch", path=workflow,
                   head_sha=REQ["commit"], head_branch="main", repository={"id":5}, head_repository={"id":5})
        branch = {"protected": True, "commit": {"sha": REQ["commit"]}}
        environment = dict(id=6, name=cfg["environment"], protection_rules=[dict(type="required_reviewers",
                           reviewers=[{"type": "User", "reviewer": {"id": 7}}])])
        review = dict(state="approved", user={"id":7,"type":"User"},
                      environments=[{"id":6,"name":cfg["environment"]}])
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(store, "sync_dir"))
        def authorize(request, source=run, reviews=()):
            jobs = {"jobs": [dict(status="in_progress", runner_name="fixture",
                                  name=request["phase"] + " " + request["digest"])]}
            return mandate.authorize(request, cfg, Mock(side_effect=[source, jobs, branch, environment, reviews]), state)
        self.assertTrue(mandate.hex64(authorize(REQ)))
        with self.assertRaisesRegex(mandate.Held, "RUN_NOT_AUTHORIZED"):
            authorize(REQ, dict(run, path=mandate.WORKFLOW))
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            authorize(dict(REQ, phase="apply"))
        with self.assertRaisesRegex(mandate.Held, "PLAN_INTENT_DRIFT"):
            authorize(dict(REQ, sourcePr="8"))
        rollback = dict(operation="gateway-release", run="71", attempt="1", commit=REQ["commit"],
                        phase="return", digest="c" * 64, releaseRun=REQ["run"])
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            authorize(rollback, dict(run, id=71))
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_RETURN_RECEIPT"):
            authorize(rollback, dict(run, id=71), [review])
        preview = dict(rollback, phase="plan", receipt=rollback["digest"])
        preview["digest"] = mandate.intent(preview)
        proof = authorize(preview, dict(run, id=71))
        store.save(state/"71/gateway.plan.review", dict(request=preview, review=proof))
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_RETURN_RECEIPT"):
            authorize(dict(rollback, digest="d"*64), dict(run, id=71), [review])
        self.assertTrue(mandate.hex64(authorize(rollback, dict(run, id=71), [review])))

    def test_legacy_plan_summary_has_only_counts_before_approval(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        planned = dict(status="PLANNED", digest="c"*64, counts=dict(create=1, update=2, unchanged=3))
        invoke_client(planned, root/"summary", root/"output")
        report = (root/"summary").read_text(encoding="utf-8")
        self.assertTrue(report.startswith("**Cosa approvi con il job apply**"))
        self.assertNotIn("| Risorsa |", report)
        self.assertEqual(report[report.index("Gateway PLANNED"):].split("\n\n")[:-2],
                         ["Gateway PLANNED", "create 1", "update 2", "unchanged 3"])

    def test_malformed_changes_fail_before_publishing_approval(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        counts = dict(create=0, update=1, unchanged=0)
        changed = dict(kind="routes", id="one", action="update", paths=["uri"])
        invalid = [None, {}, [], [None], [changed, changed], [dict(changed, kind="route")],
                   [dict(changed, id="..")], [dict(changed, action="delete")],
                   [dict(changed, action="create")], [dict(changed, body=SECRET)],
                   [{"kind": "routes", "id": "one", "action": "update"}],
                   [{"kind": "routes", "id": "one", "action": "unchanged"}]]
        bad_paths = [None, [], "uri", [1], [""], ["uri\nrow"], ["uri: " + SECRET], ["… 1 altri"],
                     ["uri", "uri"], [f"f{i}" for i in range(65)],
                     [f"f{i}" for i in range(64)] + ["… 0 altri"]]
        invalid.extend([dict(changed, paths=paths)] for paths in bad_paths)
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaisesRegex(SystemExit, "^GATEWAY_WORKFLOW_REQUEST_FAILED$"):
                invoke_client(dict(status="PLANNED", digest="c"*64, counts=counts, changes=changes),
                              root/"summary", root/"output")
            self.assertFalse((root/"summary").exists())
            self.assertFalse((root/"output").exists())

    def test_contract_and_recursive_substitution(self):
        rows = deepcopy(ROWS)
        rows[0]["body"] = {"nested": [MARKER, {"unchanged": "$installation"}]}
        verified = verify(artifact(rows))
        self.assertEqual(set(verified), {"resources"})
        self.assertEqual(verified["resources"][0]["body"], {"nested": [SECRET, {"unchanged": "$installation"}]})
        ci, raw = artifact(ROWS)
        with self.assertRaisesRegex(mandate.Held, "ZIP_DIGEST"):
            verify((dict(ci, zipSha256="0" * 64), raw))

    def test_integer_placeholders_for_upstream_ports(self):
        # Contract rev. 2: ports are JSON integers, mixed-case registry names are accepted.
        decl = [{"name": "binding", "type": "secret"}, {"name": "services.ports.Owner", "type": "integer"}]
        body = {"upstream": {"nodes": [{"host": MARKER, "port": {"$installation": "services.ports.Owner"}, "weight": 1}]}}
        ci, raw = artifact([row("routes", "r", body)], declarations=decl)
        out = bundle.verify(raw, ci, {"binding": SECRET, "services.ports.Owner": 8080})
        self.assertEqual(out["resources"][0]["body"]["upstream"]["nodes"][0]["port"], 8080)
        for wrong in ("8080", True, 8080.0):
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_INSTALLATION_VALUE"):
                bundle.verify(raw, ci, {"binding": SECRET, "services.ports.Owner": wrong})
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_INSTALLATION_VALUE"):
            ci2, raw2 = artifact([row("routes", "r", {"x": MARKER})])
            bundle.verify(raw2, ci2, {"binding": 7})
        import gateway_policy
        good = dict(source={"repository": "o/ouf-api-gateway", "workflow": "ci.yml"}, container="apisix",
                    dockerSocket="/var/run/docker.sock", keyFile="/opt/k", host="127.0.0.1", port=9180,
                    adminPath="/apisix/admin", values={"caddy.oidcDiscoveryUrl": "https://x.invalid/r",
                                                       "services.ports.ouf-onboarding": 8080})
        from pathlib import PurePosixPath
        from unittest.mock import patch as _patch
        with _patch.object(gateway_policy, "Path", PurePosixPath):  # host paths are POSIX on the VPS
            self.assertTrue(gateway_policy.valid_profile(good))
            self.assertFalse(gateway_policy.valid_profile(dict(good, values={"x": True})))

    def test_rejects_malformed_or_unbound_package(self):
        cases = [
            artifact(ROWS, change_manifest={"runId": 11}), artifact(ROWS, change_manifest={"extra": ""}),
            artifact(ROWS, change_manifest={"placeholders": []}), artifact(ROWS, change_manifest={"sourceCommit": "b"*40}),
            artifact(ROWS, change_bundle={"resourcesSha256": "0"*64}), artifact(ROWS, change_bundle={"extra": True}),
            artifact(ROWS, change_files={"subdir/other": ""}), artifact(ROWS, change_files={"SHA256SUMS": "invalid"}),
            artifact(ROWS[::-1]), artifact(ROWS + [ROWS[-1]]), artifact(ROWS, declarations=[]),
            artifact(ROWS, declarations=DECL + [{"name": "unused", "type": "string"}]),
            artifact([row("routes", "..", {})]), artifact([row("consumers", "a", {})]),
            artifact([row("routes", "a", {"id": "b"})]), artifact([row("routes", "a", {"desc": {**MARKER, "x": 1}})]),
        ]
        for index, pair in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(mandate.Held):
                verify(pair)

    def test_v2_bundle_binds_retirements_and_preserves_resources(self):
        verified_v1 = verify(artifact(ROWS))
        for retired in ([], [retirement("legacy-a"), retirement("legacy-z")]):
            with self.subTest(retired=retired):
                self.assertEqual(verify(artifact(ROWS, retired=retired)), dict(verified_v1, retired=retired))
        valid = [retirement("legacy-a")]
        for code, pair in (
            ("GATEWAY_BUNDLE_SCHEMA", artifact(ROWS, change_bundle={"schema": "ouf.gateway-release-bundle.v2", "retired": valid})),
            ("GATEWAY_BUNDLE_SCHEMA", artifact(ROWS, retired=valid, change_bundle={"extra": True})),
            ("GATEWAY_MANIFEST", artifact(ROWS, retired=valid, change_manifest={"schema": "ouf.gateway-release-manifest.v1"})),
            ("GATEWAY_MANIFEST", artifact(ROWS, retired=valid, change_manifest={"retiredSha256": "0" * 64})),
            ("GATEWAY_MANIFEST", artifact(ROWS, retired=valid, change_manifest={"extra": True})),
        ):
            with self.subTest(code=code, artifact=pair[0]["zipSha256"]), self.assertRaisesRegex(mandate.Held, f"^{code}$"):
                verify(pair)

    def test_v2_bundle_rejects_malformed_retired(self):
        valid = retirement("legacy-a")
        cases = {
            "not-list": {"retired": None, "retiredSha256": sha(encoded(None))},
            "unsorted": {"retired": [retirement("legacy-z"), valid]},
            "duplicate": {"retired": [valid, valid]},
            "non-route": {"retired": [dict(valid, kind="services")]},
            "invalid-id": {"retired": [retirement("legacy/route")]},
            "dot-id": {"retired": [retirement("..")]},
            "route-id-in-resources": {"retired": [retirement("one")]},
            "other-id-in-resources": {"retired": [retirement("cfg")]},
            "missing-target": {"retired": [retirement("legacy-a", "unknown")]},
            "non-route-target": {"retired": [retirement("legacy-a", "cfg")]},
            "invalid-target": {"retired": [retirement("legacy-a", [])]},
            "missing-field": {"retired": [{"kind": "routes", "id": "legacy-a", "supersededBy": "one"}]},
            "empty-vars": {"retired": [retirement("legacy-a", conditions=[])]},
            "non-list-vars": {"retired": [retirement("legacy-a", conditions="uri")]},
            "non-string-condition": {"retired": [retirement("legacy-a", conditions=[["uri", 1]])]},
            "unexpected-field": {"retired": [dict(valid, body={})]},
            "bad-digest": {"retiredSha256": "0" * 64},
        }
        for name, changes in cases.items():
            retired = changes.get("retired", [valid])
            changes.setdefault("retiredSha256", sha(encoded(retired)))
            with self.subTest(case=name), self.assertRaisesRegex(mandate.Held, "^GATEWAY_RETIRED$"):
                verify(artifact(ROWS, retired=[valid], change_bundle=changes))

    def test_v3_closed_bundle_manifest_and_retirements(self):
        entry = obsolete("legacy", {"uri": "/old", "labels": {"owner": "public"}})
        retired = [entry, retirement("replaced")]
        self.assertEqual(verify(artifact(ROWS, version="v3", retired=retired))["retired"], retired)
        for changes, code in (
            ({"change_bundle": {"schema": "ouf.gateway-release-bundle.v4"}}, "GATEWAY_BUNDLE_SCHEMA"),
            ({"change_bundle": {"extra": 1}}, "GATEWAY_BUNDLE_SCHEMA"),
            ({"change_manifest": {"schema": "ouf.gateway-release-manifest.v2"}}, "GATEWAY_MANIFEST"),
            ({"change_manifest": {"retiredSha256": "0" * 64}}, "GATEWAY_MANIFEST"),
            ({"change_manifest": {"extra": 1}}, "GATEWAY_MANIFEST"),
            ({"change_bundle": {"retired": {}}}, "GATEWAY_RETIRED"),
            ({"change_bundle": {"retired": [dict(entry, reason="Diverso")]}}, "GATEWAY_RETIRED"),
            ({"change_bundle": {"retired": [dict(entry, match=dict(entry["match"], methods=[]))]}}, "GATEWAY_RETIRED"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(mandate.Held, "^" + code + "$"):
                verify(artifact(ROWS, version="v3", retired=retired, **changes))
        invalid = [[None], retired[::-1], [entry, entry], [dict(entry, id="cfg")],
                   [dict(entry, id="..")], [dict(entry, id="/bad")], [dict(entry, kind="services")],
                   [dict(entry, vars=[])], [dict(entry, supersededBy="one")], [dict(entry, reason="  ")],
                   [dict(entry, reason=3)], [dict(entry, match=[])], [dict(entry, match=dict(entry["match"], extra=0))],
                   [dict(retirement("legacy"), reason="extra")],
                   [dict(entry, match=dict(entry["match"], vars=[["arg", "==", MARKER]]))]]
        invalid.extend([{k: v for k, v in entry.items() if k != missing}] for missing in entry)
        for key in entry["match"]:
            invalid.append([dict(entry, match={k: v for k, v in entry["match"].items() if k != key})])
            invalid.append([dict(entry, match=dict(entry["match"], **{key: True}))])
        for entries in invalid:
            with self.subTest(entries=entries), self.assertRaisesRegex(mandate.Held, "^GATEWAY_RETIRED$"):
                verify(artifact(ROWS, version="v3", retired=entries))

    def test_real_selector_runs_before_zip_download(self):
        ci, raw = artifact(ROWS)
        repo = {"full_name": CI["repository"]}
        run = dict(id=11, status="completed", conclusion="success", event="pull_request",
                   path=".github/workflows/publisher.yml", head_sha=CI["sourceCommit"], repository=repo,
                   head_branch="reviewed", created_at="2026-12-02T09:30:00Z",
                   head_repository=repo, pull_requests=[{"number": 7, "head": {"sha": CI["sourceCommit"]}}], run_attempt=1)
        item = dict(id=12, expired=False, workflow_run={"id": 11, "head_sha": CI["sourceCommit"]},
                    name="gateway-release-bundle-11", digest="sha256:" + ci["zipSha256"])
        pr = dict(number=7, head=dict(sha=CI["sourceCommit"], ref="reviewed", repo=repo),
                  base=dict(repo=repo), merged_at="2026-12-02T10:00:00Z")
        source = dict(repository=CI["repository"], workflow=CI["workflow"])
        profile = dict(source=source, values={"binding": SECRET})
        for update, change, merged, accepted in (
                ({}, {}, None, True), ({"pull_requests": []}, {}, True, True),
                ({"pull_requests": []}, {}, False, False), ({"event": "push"}, {}, None, False),
                ({"head_sha": "f"*40}, {}, None, False), ({}, {"expired": True}, None, False),
                ({}, {"id": 99}, None, False), ({}, {"name": "source-onboarding-governed-image-11"}, None, False)):
            responses = {"/actions/runs/11": dict(run, **update), "/actions/artifacts/12": dict(item, **change)}
            if merged is not None:
                responses["/pulls/7"] = dict(pr, merged=merged)
                responses["/pulls?state=all&head=fixture:reviewed&per_page=100"] = [responses["/pulls/7"]]
            api = Mock(side_effect=responses.__getitem__)
            with patch.object(bundle, "github_reader", return_value=api) as reader, \
                    patch.object(bundle, "download", return_value=raw) as download:
                if not accepted:
                    with self.assertRaisesRegex(mandate.Held, "CI_PROVENANCE"):
                        bundle.package(profile, REQ, SECRET)
                    download.assert_not_called()
                else:
                    self.assertEqual(bundle.package(profile, REQ, SECRET), (ci, verify((ci, raw))))
                    download.assert_called_once_with(ci, SECRET)
                reader.assert_called_once_with(CI["repository"], SECRET)


EPOCH = itertools.count(1)


def restarted(cid):
    """The same container after an ordinary restart or a power cut: every step sees a new process."""
    epoch = next(EPOCH)
    return dict(cid=cid, pid=1000+epoch, started=f"boot-{epoch}", netns=[4, epoch])


class MemoryAdmin:
    def __init__(self):
        self.data = {("routes", "one"): {"uri": "/old"}, ("plugin_configs", "cfg"): {"plugins": {}},
                     ("services", "outside"): {"sensitive": SECRET}}
        self.reads, self.writes = [], []
        self.on_write = lambda *_: None

    def get(self, resource):
        key = resource["kind"], resource["id"]
        self.reads.append(key)
        return deepcopy(self.data.get(key))

    def list_resources(self, kind):
        return {i: deepcopy(body) for (k, i), body in self.data.items() if k == kind}

    def get_raw(self, resource):
        return self.list_resources(resource["kind"]).get(resource["id"])

    def list_routes(self):
        return {ident: deepcopy(body) for (kind, ident), body in self.data.items() if kind == "routes"}

    def write(self, resource, value):
        if getattr(self, "before_write", None):
            self.before_write()
        key = resource["kind"], resource["id"]
        self.writes.append(key)
        if value is None:
            del self.data[key]
        else:
            self.data[key] = deepcopy(value)
        self.on_write(key, value)
        return deepcopy(value)


def gateway_source():
    source = os.environ.get("OUF_GATEWAY_SOURCE")
    if not source:
        raise unittest.SkipTest("Set OUF_GATEWAY_SOURCE to the Gateway checkout")
    return Path(source)


@cache
def publisher_zip(live=False):
    """Run the Gateway publisher in its own checkout. Only synthetic bindings enter the test."""
    import subprocess
    gateway = gateway_source()
    if not (gateway / "tools/gateway_release_bundle.py").is_file():
        raise unittest.SkipTest("Set OUF_GATEWAY_SOURCE to the Gateway checkout")
    with tempfile.TemporaryDirectory() as directory:
        from tools.site_profile import first_features
        options = json.loads((ROOT/"tests/integration/prova-generale.json").read_bytes())["gatewayOptions"]
        subprocess.run([sys.executable, "-B", "-c", """
from unittest.mock import patch
from tools.gateway_release_bundle import main
with patch("subprocess.check_output", return_value="a"*40):
    main()
""", "--output", directory, "--workflow-path", ".github/workflows/ci.yml", "--run-id", "11",
                        *first_features.gateway_options(options, live=live)], cwd=gateway, check=True)
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
            for file in Path(directory).iterdir():
                archive.write(file, file.name)
        doc = json.loads((Path(directory) / "bundle.json").read_bytes())
    return doc, raw.getvalue()


@cache
def publisher():
    doc, raw = publisher_zip()
    values = {p["name"]: {"integer": 8080, "url": "https://issuer.test"}.get(p["type"], p["name"].split(".")[-1])
              for p in doc["placeholders"]}
    from tools.site_profile import access, evidence
    from tools.site_profile.first_site import gateway_defaults
    values.update(gateway_defaults(values))
    values.pop(access.META)
    values.pop(access.CHALLENGE)
    values["gateway.issuerUrl"] = "https://issuer.test/realms/test"
    values.update({"gateway.publicApiHost": "gateway.test", "services.bindings.ouf-source-api-adapter":
                   "non-configurato.invalid", "services.ports.ouf-source-api-adapter": 8443})
    for service, role in access.SERVICES.items():
        # The control service and the readers carry the name of the installation.
        values["services.bindings." + service] = "ouf-" + role if role in (*evidence.PROFILES, "control") else role
    ci = dict(CI, repository=doc["sourceRepository"], workflow="ci.yml", zipSha256=sha(raw))
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        (folder/(ci["zipSha256"]+".zip")).write_bytes(raw)
        computed = values | {"gateway.publicApiBaseUrl":"https://gateway.test"}
        verified = access.verified(folder, dict(ci=ci, values={}), computed)
    scopes = access.published(verified["resources"], source=True)
    values.update(access.oauth(values["gateway.issuerUrl"], "https://gateway.test", scopes))
    endpoint, = [r["body"] for r in verified["resources"] if r["id"] == "public-mcp-endpoint"]
    endpoint["plugins"]["openid-connect"]["scope"] = " ".join(scopes)
    for resource in verified["resources"]:
        if resource["kind"] == "routes" and resource["id"] not in access.NATIVE and "upstream" in resource["body"]:
            access.module_upstream(resource["body"]["upstream"])
    return ci, verified, values


def first_install(test):
    ci, _, _ = publisher()
    from test_a5_human import FirstSite
    from tools.site_profile import access, first_site
    doc, raw = publisher_zip()
    fixture = FirstSite()
    test.addCleanup(fixture.doCleanups)
    fixture.setUp()
    site = fixture.render()
    a = site["access"]
    values = first_site.gateway_defaults({p["name"] for p in doc["placeholders"]})
    a["gateway"] = dict(ci=ci, values=values)
    (fixture.folder/"inbox"/(ci["zipSha256"]+".zip")).write_bytes(raw)
    original = fixture.published(site)
    a["humanScopes"] = access.published(original["resources"], source=True)
    return fixture, site, original


class PublishedGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci, cls.resources, cls.values = publisher()

    def test_published_scopes_and_real_keycloak_fixture(self):
        from tools.site_profile import access, authorization
        from integration.prova_keycloak_chatbot import Chatbot
        root = gateway_source()
        rows = json.loads((root/"contracts/mcp-capabilities.json").read_bytes())["capabilities"]
        tools = [r for r in rows if r["publicationState"] == "ACTIVE" and r["toolEligible"]
                 and r["mcpClass"] in ("MCP_TOOL", "MCP_PROPOSAL_ONLY")]
        tools.append(dict(toolName="source.values.doubts.read", requiredAuthorizationCapability="codelist.doubt.count"))
        scopes = access.published(self.resources["resources"])
        self.assertEqual(len(scopes), 31)
        self.assertFalse(authorization.THS_ONLY.intersection(scopes))
        descriptors = {r["requiredAuthorizationCapability"]: dict(allowedActors=["HUMAN"],
                       requiredScope=r.get("requiredScope") or r["requiredAuthorizationCapability"]) for r in tools}
        for caps in authorization.ACQUISITION.values():
            for cap in caps:
                descriptors[cap] = dict(allowedActors=["HUMAN"], requiredScope=cap)
        self.assertEqual(sorted(scopes), authorization.tool_scopes(tools, descriptors))
        for name in ("status", "candidates"):
            descriptors["ouf.semantic.discovery."+name]["requiredScope"] = "ouf.semantic.discovery"
        self.assertEqual(sorted(scopes), authorization.tool_scopes(tools, descriptors))
        self.assertEqual(sorted(set(scopes)-{"codelist.doubt.count"}),
                         authorization.tool_scopes(tools[:-1], descriptors))
        probe = Chatbot(self.resources)
        compile(probe.program(), "chatbot", "exec")
        with tempfile.TemporaryDirectory() as folder:
            realm = probe.realm(Path(folder))
        chat, = [c for c in realm["clients"] if c["clientId"] == "chat"]
        self.assertEqual(chat["optionalClientScopes"], sorted(scopes))
        self.assertFalse(chat["consentRequired"])

    def test_installer_inventory(self):
        from tools.site_profile import human, surfaces
        routes = {r["id"]:r["body"] for r in self.resources["resources"]}
        self.assertEqual(len(routes), len(self.resources["resources"]))
        self.assertEqual(routes.keys(), operation.ROUTES.keys())
        for rid, scope in surfaces.NEW_SCOPES.items():
            body = routes[rid]
            self.assertEqual(body["labels"]["ouf-exposure"], "internal")
            self.assertEqual(body["plugins"]["openid-connect"]["required_scopes"], [scope])
            if rid in human.PROPOSAL_ROUTES:
                self.assertEqual(body["labels"]["ouf-ths-client-id"], self.values["iam.thsClientId"])
        surfaces.check_review_routes(routes, self.values["iam.thsClientId"])
        page = routes[human.REVIEW]
        for verb, suffix in (("GET", "api/x/term-plan"), ("POST", "api/x/term-plan/advance"),
                             ("POST", "api/x/term-plan/decision"), ("GET", "recoveries/api/mandates"),
                             ("GET", "recoveries/api/reminders"),
                             ("POST", "recoveries/api/quarantine/00000000-0000-4000-8000-000000000001")):
            self.assertTrue(surfaces.covers(page, verb, "/trusted-human/onboarding/"+suffix), suffix)
        for suffix in ("api/x/term-plan/adopt", "recoveries/api/other/x"):
            self.assertFalse(surfaces.covers(page, "POST", "/trusted-human/onboarding/"+suffix))

    def test_real_bundle_through_first_install(self):
        from tools.site_profile import access, human, surfaces
        from scripts.a5 import artifacts
        artifacts.gateway_inventory(publisher_zip()[0])
        fixture, site, original = first_install(self)
        a = site["access"]
        _, raw = publisher_zip()
        bindings = access.executor_values(site)
        self.assertEqual(original, bundle.verify(raw, self.ci, bindings))
        after = access.transport(site, original)
        self.assertEqual(access.published(after["resources"]), a["humanScopes"])
        self.assertFalse(human.THS_ONLY.intersection(a["humanScopes"]))
        routes = {r["id"]:r["body"] for r in after["resources"]}
        self.assertEqual(len(routes), len(after["resources"]))
        self.assertEqual(routes.keys(), operation.ROUTES.keys())
        surfaces.check_review_routes(routes, a["clients"]["ths"])
        for stage in ("AVVIO", "APERTO"):
            projected = deepcopy(after)
            operation.chatbot_routes(projected, bindings, stage)
            status = {r["id"]:r["body"]["status"] for r in projected["resources"]}
            for rid in surfaces.NEW_SCOPES:
                self.assertEqual(status[rid], int(stage == "APERTO"))

    def test_the_public_name_travels_over_the_private_one(self):
        from tools.collaudo.prove_network import reach
        from tools.collaudo.wire import Endpoint
        src = Mock(site=dict(access=dict(privateHost="private.test", exchangeHost="exchange.test")))
        with patch.object(Endpoint, "call", autospec=True) as call:
            for host, tls, sent in ((None, "private.test", None), ("exchange.test", "exchange.test", None),
                                    ("api.test", "private.test", "api.test")):
                reach(src, Endpoint("192.0.2.1", 8443, "private.test", None), host)("GET", "/")
                self.assertEqual((call.call_args.args[0].host, call.call_args.kwargs.get("host")), (tls, sent))

    def test_internal_review_denials(self):
        from tools.collaudo import gateway, prove_network
        from tools.collaudo.report import Report, BAD
        site = dict(access=dict(privateHost="private.test", exchangeHost="exchange.test"))
        rows = gateway.declared(self.resources, site)
        for status in (401, 200):
            inside = Mock()
            inside.named.return_value = inside
            inside.call.return_value.status = status
            report = Report("prova")
            prove_network.review_denials(rows, Mock(site=site), inside, report, lambda f,*a:f(*a))
            from tools.site_profile import surfaces
            count = len(surfaces.NEW_SCOPES) + 2
            calls = {(c.args[0], c.args[1]) for c in inside.call.call_args_list}
            self.assertIn(("POST", "/api/internal/v1/ingestion/operations/quarantines"), calls)
            self.assertIn(("POST", "/api/internal/v1/udp/lot-quarantine/ONBOARDING"), calls)
            self.assertEqual(inside.call.call_count, count)
            self.assertEqual(sum(r["esito"] == BAD for r in report.rows), count if status == 200 else 0)

    def test_table_review_paths(self):
        from tools.site_profile import human, surfaces
        routes = {r["id"]:r["body"] for r in self.resources["resources"]}
        page = routes[human.REVIEW]
        from tools.site_profile import first_features
        enabled = first_features.enabled("tableReview")
        self.assertEqual(page.get("uris", [page.get("uri")]), first_features.review_paths())
        self.assertEqual({rid for rid in routes if rid.startswith("ths-table-review-")}, human.TABLE_ROUTES.keys())
        self.assertEqual(len(human.TABLE_ROUTES), 4 if enabled else 0)
        self.assertEqual(surfaces.covers(page, "GET", "/trusted-human/table-review/"), enabled)
        for name in ("managed-files", "onboarding/certificate-settings", *(["table-review"] if enabled else [])):
            browser = routes[human.PICKER] if name == "managed-files" else page
            for verb, actions in zip(("GET","POST"), surfaces.ACTIONS[name]):
                for action in ([""] if verb == "GET" else [])+actions.split():
                    self.assertTrue(surfaces.covers(browser, verb, "/trusted-human/"+name+"/"+action), action)
        self.assertFalse(surfaces.covers(page, "POST", "/trusted-human/table-review/api/x/delete"))
        public = {row["id"] for row in operation.public_routes(self.resources["resources"],
                  self.values[operation.PUBLIC], self.values[operation.INTERNAL], 8443)}
        self.assertIn(human.REVIEW, public)
        base = "/api/internal/v1/mcp/table-review/00000000-0000-4000-8000-000000000001"
        for action in ("read", "patch", "submit", "confirm"):
            rid = "ths-table-review-"+action
            if not enabled:
                self.assertNotIn(rid, routes)
                continue
            self.assertNotIn(rid, public)
            method = "GET" if action == "read" else "POST"
            path = base if action == "read" else base+"/"+action
            self.assertEqual([k for k in human.TABLE_ROUTES if surfaces.covers(routes[k], method, path)], [rid])
            self.assertFalse(surfaces.covers(routes[rid], method, path.replace(base, base[:-1])))
            projected = deepcopy(self.resources)
            body = next(r["body"] for r in projected["resources"] if r["id"] == rid)
            body["vars"] = []
            with self.assertRaises(mandate.Held):
                operation.chatbot_routes(projected, self.values, "APERTO")

    def test_mcp_reject_cleartext(self):
        for row in self.resources["resources"]:
            if operation.ROUTES[row["id"]].service in ("ouf-mcp-server", "mcp-operational-aggregate"):
                with self.subTest(route=row["id"]), patch.dict(row["body"]["upstream"], scheme="http"):
                    with self.assertRaises(mandate.Held):
                        operation.chatbot_routes(deepcopy(self.resources), self.values, "APERTO")

    def test_published_reference_script(self):
        from tools.site_profile import human, surfaces
        doc, _ = publisher_zip(True)
        route, = [r["body"] for r in doc["resources"] if r["id"] == human.REVIEW]
        script = "/trusted-human/onboarding/references/review.js"
        self.assertTrue(surfaces.covers(route, "GET", script), script)

    def test_reference_delivery(self):
        from tools.privileged_executor import gateway_policy as policy
        from tools.site_profile import first_features
        from unittest.mock import patch
        from scripts.a5 import artifacts
        schema = "row-control-routes.schema.json"
        self.assertEqual(json.loads((gateway_source()/"contracts"/schema).read_bytes()),
                         json.loads((ROOT/"profiles/row-model"/schema).read_bytes()))
        # References also have to work on a V1 delivery. The separate ExternalDiscovery
        # suite checks the complete V2 bundle including the three review routes.
        with patch.dict(first_features.FEATURES, discoveryV2=(False,*first_features.FEATURES["discoveryV2"][1:])):
            for live in (False, True):
                doc, _ = publisher_zip.__wrapped__(live)
                artifacts.gateway_inventory(doc, live=live)
                with self.assertRaisesRegex(ValueError, "liveCatalog"):
                    artifacts.gateway_inventory(doc, live=not live)
        with patch.dict(first_features.FEATURES, references=(False, *first_features.FEATURES["references"][1:])):
            off, _ = publisher_zip.__wrapped__()
            self.assertTrue(policy.reference_routes_valid(off["resources"], None, None, False))
            self.assertFalse(any(p["name"].endswith("referenceReceiptKeyEnv") for p in off["placeholders"]))
        rows = doc["resources"]
        from tools.site_profile import human, surfaces
        routes = {r["id"]:r["body"] for r in rows if r["kind"] == "routes"}
        page = routes[human.REVIEW]
        self.assertTrue(surfaces.covers(page, "GET", "/trusted-human/onboarding/references/"))
        for verb, suffix in (("GET", ""), ("POST", "/prepare"), ("POST", "/preview"), ("POST", "/decide")):
            base = "/trusted-human/onboarding/api/{}/references"+suffix
            self.assertTrue(surfaces.covers(page, verb, base.format("00000000-0000-4000-8000-000000000002")))
            self.assertFalse(surfaces.covers(page, verb, base.format("x")))
        private = {"$installation": policy.INTERNAL}
        ths = {"$installation": "iam.thsClientId"}
        self.assertTrue(policy.reference_routes_valid(rows, private, ths, True))
        self.assertFalse(policy.reference_routes_valid(rows, private, ths, False))
        for name in (policy.REFERENCE_READ,policy.REFERENCE_ROUTE+"-preview"):
            plugins = routes[name]["plugins"]
            variants = plugins["request-validation"]["body_schema"]["oneOf"]
            with patch.dict(variants[1]["properties"], samples={"maxItems":1}):
                self.assertFalse(policy.reference_routes_valid(rows, private, ths, True))
            with patch.dict(plugins["serverless-post-function"], functions=["guard"]):
                self.assertFalse(policy.reference_routes_valid(rows, private, ths, True))
        with patch.dict(page["plugins"]["client-control"]["_meta"], pre_function=""):
            self.assertFalse(policy.reference_routes_valid(rows, private, ths, True))
        for name in (policy.REFERENCE_ROUTE, policy.REFERENCE_ROUTE+"-preview"):
            with patch.dict(routes[name]["labels"], {"ouf-owner-key-env":{"$installation":"gateway.semanticReadOwnerKeyEnv"}}):
                self.assertFalse(policy.reference_routes_valid(rows, private, ths, True))
        for rid in policy.REFERENCE_ROUTES:
            self.assertFalse(policy.reference_routes_valid([r for r in rows if r["id"] != rid], private, ths, True))
        for name in policy.REFERENCE_SCOPES:
            body = next(r["body"] for r in rows if r["id"] == name)
            with patch.dict(body["labels"], {"ouf-caller":"mcp"}):
                self.assertFalse(policy.reference_routes_valid(rows, private, ths, True))
            with patch.dict(body["plugins"]["openid-connect"], required_scopes=["lineage.raw.read"]):
                self.assertFalse(policy.reference_routes_valid(rows, private, ths, True))

    def test_selectors(self):
        for state in ("AVVIO", "APERTO"):
            projected = deepcopy(self.resources)
            operation.chatbot_routes(projected, self.values, state)
            live = {r["id"] for r in projected["resources"] if r["body"].get("status", 1)}
            for ident in ("authorization-ths-login", "authorization-ths-page", "authorization-ths-api",
                          "trusted-human-authorization-post", "mcp-authorization-policy-bundle-read",
                          "row-model-catalog-changed"):
                self.assertIn(ident, live)
            for ident in ("public-mcp-endpoint", "public-mcp-oauth-protected-resource", "mcp-permissions-propose",
                          "trusted-human-onboarding-review", "mcp-semantic-discovery-request"):
                self.assertEqual(ident in live, state != "AVVIO", ident)
            self.assertEqual("public-open-data" in live, state == "APERTO")
            self.assertEqual("public-open-data-object-refusal" in live, state == "APERTO")
            self.assertEqual("mcp-managed-file-upload" in live, state == "APERTO")
            if state != "AVVIO":
                for item in projected["resources"]:
                    surface = item["body"].get("labels", {}).get("ouf-surface", "")
                    if surface.startswith("TRUSTED_HUMAN"):
                        self.assertIn(item["id"], live)

    def test_open_data_and_private_versions_fail_closed(self):
        for name, changes in (
                ("public-open-data", [dict(status=0), dict(host=self.values[operation.INTERNAL]),
                                      dict(methods=["GET","POST"]), dict(uri="/*"), dict(labels={})]),
                *((name, [dict(status=0), dict(host=self.values[operation.PUBLIC])]) for name in
                  ("row-model-destinations", "row-model-destination-selection")),
                ("row-model-csv-version-lists", [dict(plugins={}), dict(methods=["GET"])])):
            for change in changes:
                with self.subTest(name=name, key=next(iter(change))), self.assertRaises(mandate.Held):
                    projection = deepcopy(self.resources)
                    next(r["body"] for r in projection["resources"] if r["id"] == name).update(change)
                    operation.chatbot_routes(projection, self.values, "APERTO")

    def test_version_cannot_change_existing_grants(self):
        for name in ("row-model-create", "row-model-udp-mapping-compatibility",
                     "row-model-ingestion-mapping-compatibility", "row-model-udp-onboarding-install"):
            with self.subTest(name=name), self.assertRaises(mandate.Held):
                projected = deepcopy(self.resources)
                body = next(r["body"] for r in projected["resources"] if r["id"] == name)
                body["plugins"]["openid-connect"]["required_scopes"] = ["udp.candidate.write"]
                operation.chatbot_routes(projected, self.values, "APERTO")

    def test_unknown(self):
        for change in ({"id": "unknown"}, {"body": {"uris": ["/unknown"]}},
                       {"body": {"host": "foreign"}}, {"body": {"uri": "/another"}}):
            projected = deepcopy(self.resources)
            first = projected["resources"][0]
            if "body" in change:
                first["body"].update(change["body"])
            else:
                first.update(change)
            with self.assertRaises(mandate.Held):
                operation.chatbot_routes(projected, self.values, "APERTO")

    def test_shared_upstream(self):
        rows = [row("routes", "off", dict(status=0, service_id="service")),
                row("services", "service", dict(upstream_id="shared")),
                row("upstreams", "shared", dict(nodes={"peer:8080": 1}))]
        deferred = []
        def check():
            gateway_admin.check_upstreams({"values": {}}, {}, {"cid": "gw"}, rows, deferred=deferred)
        with patch.object(gateway_admin, "Docker") as engine, patch.object(gateway_admin, "shared_endpoints", return_value={}) as endpoints:
            engine.return_value.inspect.return_value = None
            check()
            self.assertEqual(deferred, ["peer"])
            endpoints.return_value = {"peer": {"wrong": {}}}
            with self.assertRaisesRegex(mandate.Held, "MISMATCH"):
                check()
            endpoints.return_value = {"peer": {"a": {}, "b": {}}}
            with self.assertRaisesRegex(mandate.Held, "AMBIGUOUS"):
                check()
            endpoints.return_value = {}
            rows.append(row("routes", "on", dict(service_id="service")))
            with self.assertRaisesRegex(mandate.Held, "UNRESOLVED"):
                check()

    def test_disabled(self):
        resources = deepcopy(self.resources["resources"])
        for item in resources:
            item["body"]["status"] = 0
        with patch.object(gateway_admin, "Docker") as engine, patch.object(gateway_admin, "shared_endpoints", return_value={}):
            engine.return_value.inspect.return_value = None
            gateway_admin.check_upstreams({"values": self.values}, {}, {"cid": "gw"}, resources, deferred=[])
            resources[-1]["body"]["status"] = 1
            with self.assertRaisesRegex(mandate.Held, "UNRESOLVED"):
                gateway_admin.check_upstreams({"values": self.values}, {}, {"cid": "gw"}, resources, deferred=[])

    def test_active_route_waits_only_for_a_peer_not_yet_installed(self):
        rows = [dict(kind="routes", id="r", body=dict(status=1, upstream=dict(nodes={"peer:8080": 1})))]
        def check(**options):
            found = []
            values = {"services.bindings.later":"Peer.", "services.bindings.another":"other"}
            gateway_admin.check_upstreams({"values": values}, {}, {"cid": "gw"}, rows, deferred=found, **options)
            return found
        with patch.object(gateway_admin, "Docker") as engine, patch.object(gateway_admin, "shared_endpoints", return_value={}):
            engine.return_value.inspect.return_value = None
            self.assertEqual(check(absent={"later"}), ["peer"])
            for other in ((), {"another"}):
                with self.assertRaisesRegex(mandate.Held, "UNRESOLVED"):
                    check(absent=other)
            # Present on the wrong network, or stopped: not an absent peer.
            for running, code in ((True, "MISMATCH"), (False, "UNRESOLVED")):
                engine.return_value.inspect.return_value = dict(State=dict(Running=running))
                with self.assertRaisesRegex(mandate.Held, code):
                    check(absent={"later"})


class Phases(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = {"gateway": {"values": {"binding": SECRET}}, "commit": REQ["commit"]}
        self.admin = MemoryAdmin()
        self.before = deepcopy(self.admin.data)
        ci, raw = artifact(ROWS)
        self.package = self.enterContext(patch.object(operation, "package", return_value=(ci, verify((ci, raw)))))
        self.enterContext(patch.object(operation, "connect", side_effect=lambda _: nullcontext((self.admin, restarted("generation")))))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(store, "sync_dir"))  # non-POSIX temporary directory

    def phase(self, req):
        mandate.validate(req, self.cfg)
        result = operation.GatewayRelease(self.cfg, self.root, req).execute("fixture-review", SECRET)
        self.assertNotIn(SECRET, json.dumps(result))
        return result

    def plan(self):
        result = self.phase(REQ)
        self.assertEqual(result["counts"], {"create": 1, "update": 1, "unchanged": 1})
        self.assertEqual(self.admin.writes, [])
        return dict(REQ, phase="apply", digest=result["digest"])

    def return_req(self, receipt):
        return dict(operation="gateway-release", phase="return", commit=REQ["commit"], run="71",
                    attempt="1", releaseRun=REQ["run"], digest=receipt["digest"])

    def select(self, resources, *, declarations=None, retired=None, version=None):
        pair = artifact(resources, declarations=declarations, retired=retired, version=version)
        self.package.return_value = pair[0], verify(pair)

    def select_retirements(self, *ids):
        resources = deepcopy(ROWS)
        resources[-1]["body"].update(methods=["GET", "POST"], host="fixture.invalid",
                                     vars=[["http_x_review", "==", MARKER]])
        self.select(resources, retired=[retirement(ident) for ident in ids])
        return dict(uris=["/new"], methods=["POST"], hosts=["fixture.invalid"],
                    vars=LEGACY_VARS, priority=12, desc="legacy fixture")

    def new_plan_request(self, run):
        req = dict(REQ, run=run)
        return dict(req, digest=mandate.intent(req))

    def assert_route_conflict(self, req, pairs, remaining=0):
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_ROUTE_CONFLICT$") as denied:
            self.phase(req)
        self.assertEqual(denied.exception.public_context,
                         f"owner=gateway residual=no-head conflicts={','.join(pairs)} remaining={remaining}")
        directory = self.root / req["run"]
        self.assertEqual(store.read(directory / f"gateway.{req['phase']}.held"),
                         {"status": "HELD", "reason": "GATEWAY_ROUTE_CONFLICT", "owner": "gateway",
                          "residual": "no-head", "public_context": denied.exception.public_context})
        self.assertFalse((directory / "gateway.snapshot").exists())
        self.assertFalse((self.root / "gateway-head").exists())
        self.assertEqual(self.admin.writes, [])

    def test_d213_open_and_close(self):
        with self.assertRaises(mandate.Held):
            operation.opening_proof(self.root, self.cfg, None)
        with self.assertRaises(mandate.Held):
            req = dict(REQ, opening="chatbot")
            self.phase(dict(req, digest=mandate.intent(req)))
        self.assertFalse(self.admin.writes)

    def test_d213_open_requires_current_proofs(self):
        digest = mandate.digest
        parent = dict(stage="AVVIO", projectionSha256="a" * 64)
        self.cfg["d213Gateway"] = dict(sha256=parent["projectionSha256"])
        head = dict(status="APPLIED", run="80", digest=operation.GatewayRelease.return_stamp(parent))
        (self.root / "80").mkdir()
        for stage_name in ("APERTO", "COLLAUDO", "unknown"):
            other = dict(parent, stage=stage_name)
            invalid = dict(head, digest=operation.GatewayRelease.return_stamp(other))
            store.save(self.root / "80" / "gateway.snapshot", other, replace=True)
            store.save(self.root / "80" / "gateway.apply.result", invalid, replace=True)
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_AVVIO_REQUIRED"):
                operation.opening_proof(self.root, self.cfg, invalid)
        store.save(self.root / "80" / "gateway.snapshot", parent, replace=True)
        store.save(self.root / "80" / "gateway.apply.result", head, replace=True)
        store.save(self.root / "gateway-head", head)
        stage = self.root / "81"
        stage.mkdir()
        result = dict(status="READY", readyHttp=200, cid="b"*64)
        self.cfg.update(modules={"semantic": {"generation": {}, "install": {}}}, socket="fixture")
        mcp = dict(install=dict(env=[dict(name="OUF_ANALYSIS_TABLE_CATALOG_HASH", value="base")]))
        self.cfg["d213Gateway"]["catalogue"] = dict(frame="a"*64, template=digest(mcp), base="base", mirror="b"*64, tenant="city",
            search=dict(kind="CLASS", intent="Indirizzo", iri="https://w3id.org/italia/onto/CLV/Address"))
        plan = dict(generation=dict(destination=dict(databaseOid="42", database="fresh",
                    role="semantic", postgresCid="a"*64)))
        tip = dict(run="81", phase="apply", planSha256=digest(plan))
        store.save(self.root / "module-semantic.installed", tip)
        self.enterContext(patch.object(operation, "installed_semantic", return_value=plan))
        with self.assertRaisesRegex(mandate.Held, "MCP_WORKER_PROOF_PENDING"):
            operation.opening_proof(self.root, self.cfg, head)
        from test_privileged_executor import queue
        mcp["install"]["env"][0]["value"] = "sha256:" + digest(dict(publicationSetId="new", version="1", turtle="", valueMaps=[]))
        self.cfg["modules"]["mcp"] = mcp
        self.enterContext(patch("module_operation.installed_worker", return_value="b"*64))
        reader = queue.Queue({}, "fixture")
        self.enterContext(patch("queue_inventory.Queue", return_value=reader))
        # Semantic LiveCatalog.java:201-226, RowModelOutbox.java:134-139,210-212,259-263.
        manifest = mandate.canonical(dict(publicationSetId="new", version="1", turtle="", valueMaps=[])).decode()
        live = ["42", mcp["install"]["env"][0]["value"], "new", "ACKED", None, manifest]
        frame = dict(oid="42", generation=0, digest="a"*64)
        rows = []
        def query(sql, **kwargs):
            if "discovery_request" in sql:
                return rows
            if "discovery_frame" in sql:
                return [dict(frame, state="ACTIVE", quiet=True)]
            return [live]
        reader.query = query
        def observe():
            return operation.opening_proof(self.root, self.cfg, head)
        with self.assertRaisesRegex(mandate.Held, "MCP_WORKER_PROOF_PENDING"):
            observe()
        rows.append(["SUCCEEDED", "new", 1, 1, True, "f"*64, True])
        for state in ("READY", "CLAIMED", "BLOCKED", "EXHAUSTED"):
            live[3:5] = [state, "REJECTED_BY_RECIPIENT"]
            with self.assertRaisesRegex(mandate.Held, "MCP_WORKER_PROOF_PENDING"):
                observe()
        for state in ("BLOCKED", "UNKNOWN", "BASELINE"):
            live[3:5] = [state, "HELD_VETO"]
            with self.assertRaisesRegex(mandate.Held, "MCP_CATALOGUE_DRIFT"):
                observe()
        live[3:5] = ["ACKED", None]
        proof = observe()
        self.assertEqual(proof["maintenance"], "b"*64)
        with patch.dict(frame, generation=1):
            self.assertNotEqual(proof, observe())
        with patch.dict(frame, digest="e"*64), self.assertRaisesRegex(mandate.Held, "FRAME_DRIFT"):
            observe()
        for index, value, cause in ((2, 0, "WORKER"), (3, 0, "REQUEST"), (4, False, "REQUEST"),
                                    (5, None, "RDF"), (6, False, "AUDIT")):
            saved, rows[0][index] = rows[0][index], value
            with self.assertRaisesRegex(mandate.Held, "SELFCHECK_" + cause):
                observe()
            rows[0][index] = saved
        for obj, key, value, reason in ((self.cfg["d213Gateway"]["catalogue"], "frame", "changed", "FRAME_DRIFT"),
                                        (mcp, "image", "changed", "MCP_PROFILE_DRIFT"),
                                        (mcp["install"]["env"][0], "value", "wrong", "MCP_CATALOGUE_DRIFT")):
            with patch.dict(obj, {key: value}), self.assertRaisesRegex(mandate.Held, reason):
                operation.opening_proof(self.root, self.cfg, head)
        live[2] = "previous"
        with self.assertRaisesRegex(mandate.Held, "MCP_CATALOGUE_DRIFT"):
            operation.opening_proof(self.root, self.cfg, head)
        self.enterContext(patch.object(operation, "installed_semantic", side_effect=mandate.Held("WORKER_PROOF_DRIFT")))
        with self.assertRaisesRegex(mandate.Held, "WORKER_PROOF_DRIFT"):
            operation.opening_proof(self.root, self.cfg, head)
        self.assertFalse(self.admin.writes)

    @staticmethod
    def clients(verified, evidence):
        read, = (r for r in verified["resources"] if r["id"] == "mcp-authorization-policy-bundle-read")
        labels = read["body"]["labels"]
        return ({k: labels["ouf-"+k+"-workload"] for k in ("mcp", "ingestion", "udp", "semantic")}
                | {k: "client-"+k for k in ("control", *evidence.PROFILES)})

    def projection(self):
        ci, verified, values = publisher()
        self.package.return_value = ci, verified
        self.cfg["gateway"]["values"] = values
        self.admin.data.clear()
        self.enterContext(patch.object(operation, "connect", side_effect=lambda _: nullcontext((self.admin, restarted("gw")))))
        self.engine = self.enterContext(patch.object(gateway_admin, "Docker")).return_value
        self.engine.inspect.side_effect = lambda name, **_: dict(Name="/"+name, Id=name) if name in self.owners else None
        self.owners = {"onboarding": {"onboarding": {}}}
        self.enterContext(patch.object(gateway_admin, "shared_endpoints", return_value=self.owners))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **kw: Path(path)))
        path = self.root / "gateway.json"
        from tools.site_profile import access, evidence
        site = dict(domain="gateway.test", gatewayPort=443, iamHost="issuer.test", iamPort=443, realm="test",
                    postgres=dict(subnet="192.0.2.0/24"),
                    access=dict(exchangeHost=values["gateway.rowModel.exchangeHost"], installationId="ouf", m8Ip="192.0.2.41",
                                control=dict(container="ouf-control", port=8080, image="sha256:"+"c"*64, ip="192.0.2.42",
                                             uid=11235, sources={}, nativeMode="disabled"), pins=dict(control={}),
                                clients=self.clients(verified, evidence) | {"ths": values["iam.thsClientId"]},
                                certificateSettings=dict(enabled=True),
                                privateHost="private", privatePort=443, m8Host="batch", m8Port=443),
                    modules={k: dict(container=k, port=8080, ip=f"192.0.2.{n}", ci=dict(imageId="sha256:"+"d"*64))
                             for n, k in enumerate(("onboarding", "udp", "ingestion", "semantic", "mcp"), 10)})
        # These are the publisher bindings already used by the executor in this fixture.
        with patch.object(access, "executor_values", return_value=values):
            projected = access.transport(site, verified)
        path.write_bytes(mandate.canonical(projected))
        self.cfg["d213Gateway"] = dict(path=str(path), sha256=mandate.digest(projected),
                                       sourceSha256=mandate.digest(verified), zipSha256=ci["zipSha256"])
        return path

    def test_d213_projection_bound_before_write(self):
        path = self.projection()
        plan = self.phase(REQ)
        path.write_bytes(b"{}")
        with self.assertRaises(mandate.Held):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        self.assertFalse(self.admin.writes)

    def test_window_interruptions(self):
        for after in (False, True):
            with self.subTest(after=after):
                case = Phases()
                self.addCleanup(case.doCleanups)
                case.setUp()
                path = case.projection()
                projected = json.loads(path.read_bytes())
                ci, verified = deepcopy(case.package.return_value)
                for data in (projected, verified):
                    data["resources"] = [r for r in data["resources"] if r["id"] in {*CSV_GRANTS, *REFERENCE_ROUTES, OPEN, REFUSAL} or r["id"].startswith(
                        ("authorization-ths-", "trusted-human-authorization-", "mcp-authorization-policy-bundle-read"))]
                    data.pop("retired", None)
                case.package.return_value = ci, verified
                path.write_bytes(mandate.canonical(projected))
                case.cfg["d213Gateway"].update(sha256=mandate.digest(projected), sourceSha256=mandate.digest(verified))
                req = dict(REQ, windowRun="123")
                req["digest"] = mandate.intent(req)
                case.window_photo()
                apply = dict(req, phase="apply", digest=case.phase(req)["digest"])
                original = case.admin.write
                interrupted = set()
                def write(row, body):
                    key = row["kind"], row["id"]
                    if key not in interrupted:
                        interrupted.add(key)
                        if after:
                            original(row, body)
                        raise InterruptedError()
                    return original(row, body)
                case.admin.write = write
                for _ in range(len(store.read(case.root / "70/gateway.plan")["rows"]) + 1):
                    result = case.phase(apply)
                    if result["status"] != "RETRY":
                        break
                self.assertEqual(result["status"], "APPLIED")
                self.assertTrue(interrupted)
                self.assertEqual(len(case.admin.writes), len(interrupted))
                self.assertEqual(case.phase(apply), result)

    def window_photo(self, resources=()):
        prior = dict(resources=list(resources))
        (self.root / "gateway-return.json").write_bytes(mandate.canonical(prior))
        files = {"gateway-return.json": mandate.digest(prior), "gateway.json": self.cfg["d213Gateway"]["sha256"]}
        self.cfg["d213"] = dict(path=str(self.root / "d213.json"))
        photo = operation.window_snapshot(self.cfg, self.root, files)
        store.Journal(self.root / "123")
        proposal = dict(gateway=photo, request=dict(run="123",until="2099-01-01T00:00:00Z"))
        store.save(self.root / "123/plan", proposal)
        store.save(self.root / "d213-active", dict(run="123", digest=mandate.digest(proposal)))
        self.enterContext(patch("d213.gateway_onboarding", return_value="onboarding"))
        return files

    def test_window_exact(self):
        gateway = operation.GatewayRelease(self.cfg, self.root, dict(REQ, windowRun="123"))
        item = dict(kind="routes", id="one", body=dict(uri="/old"))
        self.admin.data["routes", "one"]["vars"] = [["x", "==", "y"]]
        rows = gateway.plan_rows(self.admin, [item], [], None)
        self.assertEqual(rows[0]["action"], "update")

    def test_window_readback_extra_selector(self):
        gateway = operation.GatewayRelease(self.cfg, self.root, dict(REQ, phase="apply", windowRun="123"))
        rows = gateway.plan_rows(self.admin, [dict(kind="routes", id="one", body=dict(uri="/new"))], [], None)
        gateway.check_window = Mock()
        self.admin.on_write = lambda key, body: self.admin.data[key].update(vars=[["x", "==", "y"]])
        with self.assertRaises(mandate.Held):
            gateway.transition(self.admin, dict(rows=rows), "review", None, {})
        self.assertFalse((gateway.path / "gateway.apply.0.receipt").exists())

    def test_compensation_expiry(self):
        gateway = operation.GatewayRelease(self.cfg, self.root, dict(REQ, phase="apply", windowRun="123"))
        rows = gateway.plan_rows(self.admin, [dict(kind="routes", id="one", body=dict(uri="/new"))], [], None)
        gateway.check_window = Mock(side_effect=[{}, mandate.Held("WINDOW_EXPIRED")])
        self.admin.on_write = Mock(side_effect=mandate.Held("failed"))
        with self.assertRaises(mandate.Held):
            gateway.transition(self.admin, dict(rows=rows), "review", None, {})
        self.assertEqual(len(self.admin.writes), 1)
        # The compensation was denied before dispatch. An external rollback
        # must not subsequently be mistaken for our write.
        self.admin.data["routes", "one"] = rows[0]["before"]
        gateway.check_window = Mock()
        self.admin.on_write = Mock()
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
            gateway.transition(self.admin, dict(rows=rows), "review", None, {}, resuming=True)
        self.assertEqual(len(self.admin.writes), 1)

    def test_window_survives_a_restart_but_not_another_container(self):
        item, _ = self.planned_window()
        photo = store.read(self.root / "123/plan")["gateway"]
        self.assertEqual(photo["generation"], dict(cid="generation"))
        for saved, ok in ((dict(cid="gw", pid=7, started="x"), True), (dict(cid="gw"), True),
                          (dict(cid="other"), False), ({}, False), ("gw", False), (None, False)):
            self.assertEqual(operation.same_gateway(saved, restarted("gw")), ok)
        req = dict(REQ, windowRun="123", run="79")
        req["digest"] = mandate.intent(req)
        with patch.object(operation, "connect", return_value=nullcontext((self.admin, restarted("other")))), \
                self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
            self.phase(req)

    def test_recovery_after_partial_compensation(self):
        self.admin.data.clear()
        gateway = operation.GatewayRelease(self.cfg, self.root, dict(REQ, phase="apply", windowRun="123"))
        resources = [dict(kind="services", id=name, body=dict(name=name)) for name in ("first", "second")]
        rows = gateway.plan_rows(self.admin, resources, [], None)
        plan = dict(rows=rows, beforeRaw=[mandate.digest(None)] * 2)
        gateway.check_window = Mock(side_effect=[{}, {}, {}, mandate.Held("WINDOW_EXPIRED")])
        gateway.check_state = Mock(side_effect=mandate.Held("failure"))
        with self.assertRaises(mandate.Held):
            gateway.transition(self.admin, plan, "review", None, {})
        self.assertEqual(len(self.admin.writes), 3)
        with self.assertRaises(mandate.Held):
            gateway.check_window_state(self.admin, plan)
        gateway.check_window_state(self.admin, plan, recovering=True)
        self.admin.data["services", "first"]["name"] = "foreign"
        with self.assertRaises(mandate.Held):
            gateway.check_window_state(self.admin, plan, recovering=True)

    def test_window_expires_during_last_generation_check(self):
        for compensation in (False, True):
            with self.subTest(compensation=compensation):
                req = dict(REQ, windowRun="123", phase="apply", run=str(80 + compensation))
                gateway = operation.GatewayRelease(self.cfg, self.root, req)
                state = {"expired": False}
                def check():
                    mandate.need(not state["expired"], "WINDOW_EXPIRED")
                gateway.check_window = check
                def guard():
                    state["expired"] = True
                admin = Admin("127.0.0.1", 9180, "/fixture", SECRET, guard)
                target = dict(kind="services", id="one", before=None, after=dict(name="new"), action="create")
                admin.get = Mock(side_effect=[None, target["after"]])
                with patch("gateway_admin.http.client.HTTPConnection") as factory:
                    if compensation:
                        write = admin.write
                        def failed(row, body):
                            admin.write = write
                            raise mandate.Held("lost")
                        admin.write = failed
                    with self.assertRaises(mandate.Held):
                        gateway.transition(admin, dict(rows=[target]), "review", None, {})
                    factory.return_value.request.assert_not_called()

    def test_ordinary_projection_exact_at_plan_and_readback(self):
        self.cfg["d213Gateway"] = {"sha256": "a"*64}
        gateway = operation.GatewayRelease(self.cfg, self.root, dict(REQ, phase="apply"))
        item = row("routes", "one", dict(uri="/old"))
        live = self.admin.data["routes", "one"]
        live.update(priority=0, status=1)
        self.assertEqual(gateway.plan_rows(self.admin, [item], [], None)[0]["action"], "unchanged")
        live.update(plugins=dict(foreign=True))
        rows = gateway.plan_rows(self.admin, [item], [], None)
        self.assertEqual(rows[0]["action"], "update")
        self.admin.on_write = lambda key, body: self.admin.data[key].update(vars=[["x", "==", "y"]])
        with self.assertRaises(mandate.Held):
            gateway.transition(self.admin, dict(rows=rows), "review", None, {})
        self.assertFalse((gateway.path / "gateway.apply.0.receipt").exists())
        self.assertEqual(len(self.admin.writes), 1)

    def planned_window(self):
        self.admin.data.clear()
        item = dict(kind="routes", id="public-mcp-endpoint", body=dict(uri="/old", status=1))
        projected = dict(resources=[dict(kind="services", id="first", body=dict(name="first")),
                                    dict(item, body=dict(uri="/old", status=0))])
        path = self.root / "gateway.json"
        path.write_bytes(mandate.canonical(projected))
        ci = self.package.return_value[0]
        self.package.return_value = ci, projected
        self.cfg["d213Gateway"] = dict(path=str(path), sha256=mandate.digest(projected),
                                      sourceSha256=mandate.digest(projected), zipSha256=ci["zipSha256"])
        self.enterContext(patch.object(operation, "chatbot_routes"))
        self.enterContext(patch.object(operation, "check_upstreams", return_value=set()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **kw: Path(path)))
        self.admin.data["routes", item["id"]] = deepcopy(item["body"])
        self.window_photo([item])
        req = dict(REQ, windowRun="123")
        req["digest"] = mandate.intent(req)
        apply = dict(req, phase="apply", digest=self.phase(req)["digest"])
        return item, apply

    def test_deadline_preserves_gateway_retry(self):
        import d213
        _, apply = self.planned_window()
        with patch.object(d213,"STATE",self.root), patch.object(d213.time,"time",return_value=4200000000):
            self.assertEqual(self.phase(apply)["status"],"RETRY")
        self.assertFalse((self.root/apply["run"]/"gateway.apply.held").exists())
        self.assertEqual(self.phase(apply)["status"],"APPLIED")

    def interrupted_window(self):
        item, apply = self.planned_window()
        self.admin.on_write = Mock(side_effect=InterruptedError)
        self.assertEqual(self.phase(apply)["status"], "RETRY")
        self.admin.on_write.side_effect = None
        return item, apply

    def failed_recovery(self, failure, run="72"):
        req = self.new_plan_request(run)
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        store.save(self.root / run / "approvals", ["apply"])
        self.admin.on_write = Mock(side_effect=[mandate.Held("lost"), failure])
        if isinstance(failure, TimeoutError):
            self.assertEqual(self.phase(recovery)["status"], "RETRY")
        else:
            with self.assertRaisesRegex(mandate.Held, "RECONCILIATION_REQUIRED"):
                self.phase(recovery)
            self.assertTrue((self.root / run / "gateway.apply.held").exists())
        self.admin.on_write.side_effect = None
        return recovery

    def test_pending_held_resumes_only_with_same_review(self):
        self.interrupted_window()
        recovery = self.failed_recovery(mandate.Held("lost again"))
        with self.assertRaises(mandate.Held):
            mandate.gateway_retry(self.root/"72", recovery, "other", 1)
        self.assertTrue(mandate.gateway_retry(self.root/"72", recovery, "fixture-review", 1))
        self.assertEqual(self.phase(recovery)["status"], "APPLIED")

    def test_recovery_review_saved_before_pending(self):
        self.interrupted_window()
        req = self.new_plan_request("72")
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        store.save(self.root/"72/approvals", ["apply"])
        def lose_pointer(path, value, **kw):
            if path.name == "gateway-head":
                raise KeyboardInterrupt
            store.save(path, value, **kw)
        with patch.object(operation, "save", side_effect=lose_pointer), self.assertRaises(KeyboardInterrupt):
            self.phase(recovery)
        self.assertTrue(mandate.gateway_retry(self.root/"72", recovery, "fixture-review", 1))
        self.assertEqual(self.phase(recovery)["status"], "APPLIED")
        self.assertEqual(len(self.admin.writes), 2)

    def test_lost_reply_after_held_resume_only_reads_receipt(self):
        self.interrupted_window()
        recovery = self.failed_recovery(mandate.Held("lost again"))
        result = self.phase(recovery)
        self.admin.writes.clear()
        self.assertTrue(mandate.gateway_retry(self.root/"72", recovery, "fixture-review", 1))
        self.assertEqual(self.phase(recovery), result)
        self.assertFalse(self.admin.writes)

    def test_transient_compensation_resumes(self):
        self.interrupted_window()
        recovery = self.failed_recovery(TimeoutError())
        self.assertFalse((self.root/"72/gateway.apply.held").exists())
        self.assertTrue(mandate.gateway_retry(self.root/"72", recovery, "fixture-review", 1))
        self.assertEqual(self.phase(recovery)["status"], "APPLIED")

    def test_pending_held_replaced_twice_then_return_to_first_snapshot(self):
        item, _ = self.interrupted_window()
        self.failed_recovery(mandate.Held("lost again"))
        self.failed_recovery(mandate.Held("lost again"), "73")
        req = self.new_plan_request("74")
        plan = self.phase(req)
        self.assertEqual(plan["recoveringRun"], "73")
        self.assertEqual(store.read(self.root/"74/gateway.plan")["returnBaseline"],
                         mandate.digest(store.read(self.root/"70/gateway.snapshot")))
        store.save(self.root/"74/approvals", [])
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            store.consume_approval(self.root/"74", "apply", 0)
        store.consume_approval(self.root/"74", "apply", 1)
        receipt = self.phase(dict(req, phase="apply", digest=plan["digest"]))
        self.phase(dict(self.return_req(receipt), releaseRun="74"))
        self.assertEqual(self.admin.data, {("routes", item["id"]): item["body"]})

    def test_return_preview_exactly_matches_recovery_writes(self):
        self.interrupted_window()
        req = self.new_plan_request("72")
        plan = self.phase(req)
        invoke_client(plan, self.root/"apply-summary", self.root/"apply-output")
        self.assertIn("services/first da rimuovere", (self.root/"apply-summary").read_text(encoding="utf-8"))
        receipt = self.phase(dict(req, phase="apply", digest=plan["digest"]))
        returning = dict(self.return_req(receipt), releaseRun="72")
        preview = dict(returning, phase="plan", receipt=receipt["digest"])
        preview["digest"] = mandate.intent(preview)
        self.admin.writes.clear()
        shown = self.phase(preview)
        self.assertFalse(self.admin.writes)
        self.assertEqual(shown["digest"], receipt["digest"])
        self.assertEqual(plan["returnChanges"], shown["returnChanges"])
        invoke_client(shown, self.root/"summary", self.root/"output", "return",
                      releaseRun="72", receipt=receipt["digest"])
        summary = (self.root/"summary").read_text(encoding="utf-8")
        self.assertIn("Cosa approvi con il job return", summary)
        self.assertIn("services/first da rimuovere", summary)
        self.assertIn("routes/public-mcp-endpoint da ripristinare", summary)
        self.assertNotIn(SECRET, summary)
        self.assertEqual(self.phase(returning)["status"], "RETURNED")
        self.assertEqual([(r["kind"], r["id"]) for r in shown["returnChanges"]], self.admin.writes)
        self.assertEqual([r["action"] for r in shown["returnChanges"]], ["update", "delete"])

    def test_return_preview_skips_absent_and_unchanged_and_recreates_retired(self):
        self.admin.data["routes", "legacy"] = self.select_retirements("absent", "legacy")
        result = self.phase(dict(REQ, phase="apply", digest=self.phase(REQ)["digest"]))
        returning = self.return_req(result)
        preview = dict(returning, phase="plan", receipt=result["digest"])
        preview["digest"] = mandate.intent(preview)
        self.admin.writes.clear()
        shown = self.phase(preview)["returnChanges"]
        self.assertEqual(shown[0], dict(kind="routes", id="legacy", action="create"))
        self.assertFalse(self.admin.writes)
        self.phase(returning)
        self.assertEqual([(r["kind"], r["id"]) for r in shown], self.admin.writes)
        self.assertNotIn(("routes", "absent"), self.admin.writes)
        self.assertNotIn(("plugin_configs", "cfg"), self.admin.writes)

    def test_receipted_compensation_then_same_recovery(self):
        self.interrupted_window()
        req = self.new_plan_request("72")
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        store.save(self.root/"72/approvals", ["apply"])
        self.admin.on_write = Mock(side_effect=[None, TimeoutError()])
        with patch.object(operation.GatewayRelease, "check_state", side_effect=mandate.Held("failed")):
            self.assertEqual(self.phase(recovery)["status"], "RETRY")
        self.assertTrue((self.root/"72/gateway.apply.1.receipt").exists())
        self.admin.on_write.side_effect = None
        self.assertEqual(self.phase(recovery)["status"], "APPLIED")

    def test_reapplied_receipt_rejects_external_restore(self):
        item, _ = self.interrupted_window()
        req = self.new_plan_request("72")
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        store.save(self.root/"72/approvals", ["apply"])
        self.admin.on_write = Mock(side_effect=[None, TimeoutError()])
        with patch.object(operation.GatewayRelease, "check_state", side_effect=mandate.Held("failed")):
            self.assertEqual(self.phase(recovery)["status"], "RETRY")
        self.admin.on_write.side_effect = None
        with patch.object(operation.GatewayRelease, "check_state", side_effect=TimeoutError()):
            self.assertEqual(self.phase(recovery)["status"], "RETRY")
        self.assertEqual(len(self.admin.writes), 4)
        self.admin.data["routes", item["id"]] = item["body"]
        self.admin.writes.clear()
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
            self.phase(recovery)
        self.assertFalse(self.admin.writes)

    def timestamp_routes(self, item):
        listing = self.admin.list_resources

        def timestamped(kind):
            entries = listing(kind)
            if kind == "routes" and len(self.admin.writes) > 1:
                entries[item["id"]]["update_time"] = len(self.admin.writes)
            return entries
        self.admin.list_resources = timestamped

    def test_restored_parent_binds_new_update_time(self):
        item, _ = self.interrupted_window()
        self.timestamp_routes(item)
        req = self.new_plan_request("72")
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        self.admin.on_write = Mock(side_effect=[mandate.Held("lost"), None])
        with self.assertRaisesRegex(mandate.Held, "WRITE_FAILED_RESTORED"):
            self.phase(recovery)
        with patch.object(self.admin, "writes", self.admin.writes + [None]), self.assertRaisesRegex(
                mandate.Held, "GATEWAY_WINDOW_DRIFT"):
            self.phase(self.new_plan_request("74"))
        self.assertEqual(self.phase(self.new_plan_request("73"))["recoveringRun"], "70")

    def test_attempt_state_table(self):
        # Columns: initial, desired, foreign, initial with new time, desired with new time.
        # B/A = observed before/after, '-' = refuse. Only a live write may produce a new time.
        table = {
            "initial":      "B----",
            "applying":     "BA--A",
            "applied":      "-A---",
            "compensating": "BA-B-",
            "restored":     "B----",
            "reapplying":   "BA--A",
            "reapplied":    "-A---",
        }
        before, after = dict(name="old"), dict(name="new")
        row = dict(kind="services", id="one", before=before, after=after, action="update")
        events = [before, after, dict(name="other"), dict(before, update_time=2), dict(after, update_time=2)]
        for state, expected in table.items():
            attempt = operation.RowAttempt(self.root, "apply", mandate.digest(row), 0, row, mandate.digest(before))
            if state in ("applying", "reapplying"):
                attempt.start("after", mandate.digest(before))
            elif state == "compensating":
                attempt.start("before", mandate.digest(after))
            elif state != "initial":
                side = "before" if state == "restored" else "after"
                attempt.close(side, mandate.digest(row[side]))
            for event, result in zip(events, expected, strict=True):
                with self.subTest(state=state, event=event):
                    args = operation.body_of(event), mandate.digest(event)
                    if result == "-":
                        with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
                            attempt.resolve(*args)
                    else:
                        self.assertEqual(attempt.resolve(*args), {"B": "before", "A": "after"}[result])

    def test_window_and_recovery_cut_after_every_write(self):
        # Replay each prefix with a real process-loss boundary (outside Exception).
        for scenario in ("window", "restore", "reapply"):
            cut = 0
            complete = False
            while not complete:
                cut += 1
                case = Phases()
                try:
                    case.setUp()
                    complete = True
                    with self.subTest(scenario=scenario, cut=cut):
                        complete = case.recovery_cut(scenario, cut)
                finally:
                    case.doCleanups()

    def recovery_cut(self, scenario, cut):
        window, retry = scenario == "window", scenario == "reapply"
        if window:
            item, recovery = self.planned_window()
        else:
            item, _ = self.interrupted_window()
            req = self.new_plan_request("72")
            recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
            directory = self.root / "72"
            store.save(directory / "approvals", ["apply"])
        self.timestamp_routes(item)
        trace, tokens = [], []
        write = self.admin.write

        def boundary(name):
            trace.append(name)
            if len(trace) == cut:
                raise KeyboardInterrupt

        def publish(path, value, **kw):
            store.save(path, value, **kw)
            boundary(path.name)

        def checked_write(row, value):
            head = store.read(self.root / "gateway-head")
            run = self.root / head["run"]
            snapshot = store.read(run / "gateway.snapshot")
            index = snapshot["rows"].index(row)
            claim = run / f"gateway.apply.{index}.intent"
            receipt = claim.with_suffix(".receipt")
            record = store.read(receipt if receipt.exists() else claim)
            self.assertEqual(head, dict(status="PENDING", phase="apply", run=run.name))
            self.assertEqual(record["snapshot"], mandate.digest(snapshot))
            self.assertEqual((record["run"], record["index"], record["phase"]), (run.name, index, "apply"))
            self.assertEqual(record["source"], mandate.digest(self.admin.get_raw(row)))
            self.assertEqual(value, row[record["target"]])
            self.assertNotIn(record["attempt"], tokens)
            tokens.append(record["attempt"])
            result = write(row, value)
            boundary("admin")
            if retry and len(tokens) == 2:
                raise TimeoutError
            return result

        check_state = operation.GatewayRelease.check_state

        def fail_final_check(gateway, admin, rows, side, *args):
            if not window and side == "after" and len(tokens) == 1:
                raise mandate.Held("failed")
            return check_state(gateway, admin, rows, side, *args)

        with patch.object(self.admin, "write", checked_write):
            try:
                with patch.object(operation, "save", publish), patch.object(
                        operation.GatewayRelease, "check_state", fail_final_check):
                    if retry or window:
                        if retry:
                            self.assertEqual(self.phase(recovery)["status"], "RETRY")
                        self.assertEqual(self.phase(recovery)["status"], "APPLIED")
                    else:
                        with self.assertRaisesRegex(mandate.Held, "WRITE_FAILED_RESTORED"):
                            self.phase(recovery)
            except KeyboardInterrupt:
                pass
            else:
                self.assertEqual(len(tokens), 3 if retry else 2)
                self.assertEqual(cut, len(trace) + 1)
                return True

            parent = not window and store.read(self.root / "gateway-head")["run"] == "70"
            before = list(self.admin.writes)
            with patch.dict(self.admin.data["routes", item["id"]], foreign=True):
                with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
                    self.phase(self.new_plan_request("75") if parent else recovery)
            self.assertEqual(self.admin.writes, before)

            if window:
                self.assertEqual(self.phase(recovery)["status"], "APPLIED")
                self.assertEqual(len(self.admin.writes), 2)
                return False

            failed = (directory / "gateway.apply.failure").exists()
            if not parent or (directory / "gateway.apply.review").exists() and not failed:
                self.assertTrue(mandate.gateway_retry(directory, recovery, "fixture-review", 1))
                if not failed:
                    self.assertEqual(self.phase(recovery)["status"], "APPLIED")
                    self.assertEqual(len(self.admin.writes), 2 if len(before) <= 2 else 4)
                    return False
                with self.assertRaisesRegex(mandate.Held, "WRITE_FAILED_RESTORED"):
                    self.phase(recovery)
                self.assertEqual(self.admin.writes, before)
            req = self.new_plan_request("73")
            plan = self.phase(req)
            self.assertEqual(plan["recoveringRun"], "70")
            store.save(self.root/"73/approvals", ["apply"])
            self.assertEqual(self.phase(dict(req, phase="apply", digest=plan["digest"]))["status"], "APPLIED")
            return False

    def test_held_replacement_rejects_drift_then_replans(self):
        self.interrupted_window()
        recovery = self.failed_recovery(mandate.Held("lost again"))
        with patch.dict(self.admin.data["services", "first"], foreign=True):
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
                self.phase(self.new_plan_request("73"))
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_DRIFT"):
                self.phase(recovery)
        self.assertEqual(self.phase(self.new_plan_request("74"))["recoveringRun"], "72")

    def test_held_resume_checks_original_before_any_write(self):
        self.interrupted_window()
        recovery = self.failed_recovery(mandate.Held("lost again"))
        path = self.root/"70/gateway.snapshot"
        store.save(path, dict(store.read(path), nonce="different"), replace=True)
        self.admin.writes.clear()
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_PENDING_JOURNAL"):
            self.phase(recovery)
        self.assertFalse(self.admin.writes)

    def test_recovery_restored_parent_allows_separate_plan(self):
        self.interrupted_window()
        req = self.new_plan_request("72")
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        self.admin.on_write = Mock(side_effect=[mandate.Held("lost"), None])
        with self.assertRaisesRegex(mandate.Held, "WRITE_FAILED_RESTORED"):
            self.phase(recovery)
        self.assertEqual(self.phase(self.new_plan_request("73"))["recoveringRun"], "70")

    def test_pending_restored_receipt_closes_without_reapplying(self):
        self.interrupted_window()
        req = self.new_plan_request("72")
        recovery = dict(req, phase="apply", digest=self.phase(req)["digest"])
        store.save(self.root/"72/approvals", ["apply"])
        self.admin.on_write = Mock(side_effect=[mandate.Held("lost"), None])
        def lose_pointer(path, value, **kw):
            if path.name == "gateway-head" and value["run"] == "70":
                raise KeyboardInterrupt
            store.save(path, value, **kw)
        with patch.object(operation, "save", side_effect=lose_pointer), self.assertRaises(KeyboardInterrupt):
            self.phase(recovery)
        self.admin.writes.clear()
        self.assertTrue(mandate.gateway_retry(self.root/"72", recovery, "fixture-review", 1))
        with self.assertRaisesRegex(mandate.Held, "WRITE_FAILED_RESTORED"):
            self.phase(recovery)
        self.assertEqual(store.read(self.root/"gateway-head")["run"], "70")
        self.assertFalse(self.admin.writes)

    def test_return_pending_held_rechecks_and_resumes(self):
        self.interrupted_window()
        req = self.new_plan_request("72")
        result = self.phase(dict(req, phase="apply", digest=self.phase(req)["digest"]))
        returning = dict(self.return_req(result), releaseRun="72")
        self.admin.on_write = Mock(side_effect=mandate.Held("lost"))
        with self.assertRaisesRegex(mandate.Held, "RECONCILIATION_REQUIRED"):
            self.phase(returning)
        store.save(self.root/"71/approvals", ["return"])
        self.assertTrue(mandate.gateway_retry(self.root/"71", returning, "fixture-review", 1))
        self.admin.on_write.side_effect = None
        self.assertEqual(self.phase(returning)["status"], "RETURNED")

    def test_pending_window_recovery(self):
        item, apply = self.interrupted_window()
        with self.subTest("timestamps"), patch.dict(self.admin.data["routes", item["id"]], update_time=7):
            gateway = operation.GatewayRelease(self.cfg, self.root, apply)
            with self.assertRaises(mandate.Held):
                gateway.check_window_state(self.admin, store.read(self.root/"70/gateway.snapshot"))
        with patch("time.time", return_value=5000000000):
            req = self.new_plan_request("72")
            plan = self.phase(req)
            self.assertEqual(plan["recoveringRun"], "70")
            recovery = dict(req, phase="apply", digest=plan["digest"])
            store.save(self.root/"72/approvals", ["apply"])
            self.admin.on_write.side_effect = TimeoutError
            self.assertEqual(self.phase(recovery)["status"], "RETRY")
            self.admin.on_write.side_effect = None
            result = self.phase(recovery)
            self.assertEqual(result["status"], "APPLIED")
            with self.subTest("lost recovery response"):
                self.assertTrue(mandate.gateway_retry(self.root/"72", recovery, "fixture-review", 1))
                self.assertEqual(self.phase(recovery), result)
            self.assertEqual(self.phase(dict(self.return_req(result), releaseRun="72"))["status"], "RETURNED")
        self.assertEqual(self.admin.data, {("routes", item["id"]): item["body"]})

    def test_window_gateway(self):
        path = self.projection()
        item = next(r for r in json.loads(path.read_bytes())["resources"] if r["id"] == "public-mcp-endpoint")
        item["body"]["status"] = 1
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW_OPENING"):
            operation.private_projection([item])
        self.admin.data["routes", item["id"]] = deepcopy(item["body"])
        files = self.window_photo([item])
        with patch.dict(self.admin.data["routes", item["id"]], filter_func="foreign"):
            with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW"):
                operation.window_snapshot(self.cfg, self.root, files)
        self.admin.data["routes", "outside"] = dict(uri="/foreign")
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW"):
            operation.window_snapshot(self.cfg, self.root, files)
        del self.admin.data["routes", "outside"]
        req = dict(REQ, windowRun="123")
        req["digest"] = mandate.intent(req)
        with self.assertRaises(mandate.Held):
            mandate.validate(dict(req, opening="chatbot"), self.cfg)
        with self.assertRaises(mandate.Held):
            mandate.validate(dict(self.return_req(dict(digest="a"*64)), windowRun="123"), self.cfg)
        plan = self.phase(req)
        private = store.read(self.root / "70/gateway.plan")
        self.assertFalse(any(row["after"]["status"] for row in private["rows"]
                             if row["id"] == "public-mcp-endpoint"))
        self.admin.data["routes", item["id"]]["status"] = 0
        with self.assertRaisesRegex(mandate.Held, "GATEWAY_WINDOW"):
            self.phase(dict(req, phase="apply", digest=plan["digest"]))
        self.assertFalse(self.admin.writes)

    def test_d213_bootstrap(self):
        self.projection()
        plan = self.phase(REQ)
        self.assertEqual(plan["stage"], "AVVIO")
        journal = store.read(self.root / "70" / "gateway.plan")
        self.assertIn("mcp", journal["deferredUpstreams"])
        self.assertNotIn("onboarding", journal["deferredUpstreams"])
        # Semantic is installed after AVVIO and APERTO waits for its catalog. Onboarding confirms
        # that catalog only by reading it back here, so these two routes can never start closed.
        status = {r["id"]:r["after"]["status"] for r in journal["rows"] if r["kind"] == "routes" and r["after"]}
        for name in ("row-model-catalog", "row-model-catalog-changed"):
            self.assertEqual(status[name], 1, name)
        invoke_client(plan, self.root / "summary", self.root / "output")
        summary = (self.root / "summary").read_text(encoding="utf-8")
        logout = any(r["id"] == "authorization-ths-logout" and r["after"]["status"] for r in journal["rows"])
        for text in ("accesso personale", "AVVIO", "Logout THS disponibile" if logout else "Logout THS assente", "Restano chiusi chatbot", "dati e Internet"):
            self.assertIn(text, summary)
        apply = dict(REQ, phase="apply", digest=plan["digest"])
        self.owners.clear()
        self.assertEqual(self.phase(apply)["status"], "RETRY")
        self.owners["onboarding"] = {"onboarding": {}}
        import errno
        self.admin.on_write = Mock(side_effect=OSError(errno.ENETUNREACH, "fixture"))
        self.assertEqual(self.phase(apply)["status"], "RETRY")
        self.admin.on_write.side_effect = None
        store.save(self.root / "70" / "approvals", ["apply"])
        self.assertTrue(mandate.gateway_retry(self.root / "70", apply, "fixture-review", 1))
        with self.assertRaises(mandate.Held):
            mandate.gateway_retry(self.root / "70", apply, "different-review", 1)
        receipt = self.phase(apply)
        self.assertEqual(self.admin.writes.count(self.admin.writes[0]), 1)
        self.assertEqual(self.admin.data["routes", "authorization-ths-page"]["status"], 1)
        self.assertEqual(self.admin.data["routes", "public-mcp-endpoint"]["status"], 0)
        self.assertEqual(self.admin.data["routes", "row-model-catalog"]["status"], 1)
        before = deepcopy(self.admin.data)
        req = dict(self.new_plan_request("72"), opening="chatbot")
        req["digest"] = mandate.intent(req)
        with (patch.object(operation, "opening_proof", return_value={"discoverySha256": "a"*64}) as proof,
              patch.object(operation, "installed_semantic") as semantic):
            self.assertEqual(self.phase(req)["status"], "RETRY")
            proof.assert_not_called()
            self.cfg["originalProfile"] = {"containerName": "semantic"}
            from tools.site_profile.evidence import PROFILES
            for name in ("semantic", "mcp", "ingestion", "udp", "ouf-control", *("ouf-"+r for r in PROFILES)):
                self.owners[name] = {name: {}}
            with patch.object(gateway_admin, "check_semantic_owner"):
                for error in (TimeoutError(), mandate.Held("MCP_WORKER_PROOF_PENDING")):
                    proof.side_effect = error
                    self.assertEqual(self.phase(req)["status"], "RETRY")
                    self.assertFalse((self.root/"72"/"gateway.plan").exists())
                    self.assertEqual(before, self.admin.data)
                proof.side_effect = mandate.Held("SELFCHECK_AUDIT_MISSING")
                denied = dict(req, run="74")
                with self.assertRaisesRegex(mandate.Held, "AUDIT_MISSING"):
                    self.phase(dict(denied, digest=mandate.intent(denied)))
                self.assertFalse((self.root/"74"/"gateway.plan").exists())
                proof.side_effect = None
                for run in ("75", "76", "77"):
                    other = dict(req, run=run)
                    candidate = self.phase(dict(other, digest=mandate.intent(other)))
                    with self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT" if run == "75" else "WRITE_FAILED_RESTORED"):
                        if run == "75":
                            proof.return_value = {"discoverySha256": "b"*64}
                        elif run == "76":
                            self.admin.on_write = Mock(side_effect=[ValueError(), None])
                        else:
                            semantic.side_effect = mandate.Held("WORKER_PROOF_DRIFT")
                        self.phase(dict(other, phase="apply", digest=candidate["digest"]))
                    semantic.side_effect = None
                    self.admin.on_write = Mock()
                    proof.return_value = {"discoverySha256": "a"*64}
                    self.assertEqual(before, self.admin.data)
                    self.assertEqual(store.read(self.root/"gateway-head")["run"], "70")
                opened = self.phase(req)
                invoke_client(opened, self.root/"card", self.root/"out", "open-chatbot")
                self.assertIn("Prova interna Semantic riuscita", (self.root/"card").read_text(encoding="utf-8"))
                self.assertEqual(opened["stage"], "APERTO")
                opening = dict(req, phase="apply", digest=opened["digest"])
                del self.owners["mcp"]
                self.assertEqual(self.phase(opening)["status"], "RETRY")
                self.assertEqual(before, self.admin.data)
                self.owners["mcp"] = {"mcp": {}}
                semantic.reset_mock()
                applied = self.phase(opening)
                semantic.assert_called_with(self.root, self.cfg, dict(receipt, run="70"))
                self.assertEqual(self.admin.data["routes", "public-mcp-endpoint"]["status"], 1)
                self.assertEqual(self.admin.data["routes", "public-open-data"]["status"], 1)
                returning = dict(self.return_req(applied), run="73", releaseRun="72")
                self.admin.on_write = Mock(side_effect=KeyboardInterrupt())
                with self.assertRaises(KeyboardInterrupt):
                    self.phase(returning)
                self.admin.on_write.side_effect = None
                self.phase(returning)
                self.assertEqual(before, self.admin.data)
                self.assertEqual(store.read(self.root / "gateway-head"), dict(receipt, run="70"))
        self.phase(self.return_req(receipt))
        self.assertEqual(self.admin.data, {})

    def test_plan_blocks_route_conflict_on_create(self):
        self.select([row("routes", "new", {"uri": "/same", "methods": ["GET"]})], declarations=[])
        self.admin.data["routes", "foreign"] = {"uri": "/same", "methods": ["GET"], "desc": SECRET}
        self.assert_route_conflict(REQ, ["new~foreign"])
        self.assertFalse((self.root / REQ["run"] / "gateway.plan").exists())

    def test_plan_blocks_route_conflict_on_update_using_desired_selectors(self):
        desired = {"uri": "/one", "uris": ["/shared"], "methods": ["GET", "POST"],
                   "host": "first.invalid", "hosts": ["shared.invalid"], "priority": 1}
        self.select([row("routes", "one", desired)], declarations=[])
        self.admin.data["routes", "foreign"] = {
            "uri": "/shared", "methods": ["POST"], "host": "shared.invalid", "priority": 10, "status": 0,
            "vars": [["fixture_variable", "==", SECRET]], "filter_func": SECRET,
        }
        self.assert_route_conflict(REQ, ["one~foreign"])

    def test_plan_accepts_disjoint_selectors_and_all_bundle_route_ids(self):
        desired = {"uri": "/a/*", "methods": ["GET"], "hosts": ["one.invalid"]}
        self.select([row("routes", "one", desired), row("routes", "two", {"uri": "/replacement"})],
                    declarations=[])
        self.admin.data["routes", "one"] = dict(desired, desc="before")
        self.admin.data["routes", "two"] = desired.copy()
        for index, (name, foreign) in enumerate((
            ("methods", dict(desired, methods=["POST"])),
            ("hosts", dict(desired, hosts=["two.invalid"])),
            ("different_uri", dict(desired, uri="/other")),
            ("literal_wildcard", dict(desired, uri="/a/b")),
        ), start=80):
            with self.subTest(selector=name):
                self.admin.data["routes", "foreign"] = foreign
                result = self.phase(self.new_plan_request(str(index)))
                self.assertEqual(result["counts"], {"create": 0, "update": 1, "unchanged": 1})
        self.assertEqual(self.admin.writes, [])

    def test_plan_treats_unrestricted_methods_and_hosts_as_all(self):
        desired = {"uri": "/same", "methods": ["GET"], "host": "one.invalid"}
        self.select([row("routes", "new", desired)], declarations=[])
        for index, foreign in enumerate(({"uri": "/same"}, {"uri": "/same", "methods": []}), start=80):
            with self.subTest(case=index):
                self.admin.data["routes", "foreign"] = foreign
                self.assert_route_conflict(self.new_plan_request(str(index)), ["new~foreign"])

    def test_plan_reports_at_most_ten_route_conflict_pairs(self):
        desired = {"uri": "/same", "desc": SECRET}
        self.select([row("routes", "new", dict(desired, desc=MARKER))])
        for index in reversed(range(12)):
            self.admin.data["routes", f"live-{index:02}"] = desired.copy()
        self.assert_route_conflict(REQ, [f"new~live-{index:02}" for index in range(10)], remaining=2)

    def test_apply_blocks_route_added_after_plan_before_any_write(self):
        req = self.plan()
        self.admin.data["routes", "late"] = {"uri": "/new", "methods": ["GET"]}
        self.assert_route_conflict(req, ["one~late"])

    def test_return_restores_previous_route_without_reading_inventory(self):
        receipt = self.phase(self.plan())
        late = {"uri": "/old", "methods": ["GET"]}
        self.admin.data["routes", "late"] = late.copy()
        with patch.object(self.admin, "list_routes") as inventory:
            self.assertEqual(self.phase(self.return_req(receipt))["status"], "RETURNED")
            inventory.assert_not_called()
        self.assertEqual(self.admin.data, self.before | {("routes", "late"): late})

    def test_v2_deletes_after_updates_and_return_restores_exact_body(self):
        legacy = ("routes", "a-legacy")
        before = self.select_retirements(legacy[1])
        self.admin.data[legacy] = deepcopy(before)
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)
        self.assertEqual(plan["counts"], dict(create=1, update=1, unchanged=1, delete=1))
        snapshot = store.read(self.root / "70/gateway.plan")
        self.assertEqual(snapshot["rows"][-1], dict(kind="routes", id=legacy[1], before=before,
                                                   after=None, action="delete"))
        self.assertEqual(plan["digest"], sha(encoded(snapshot)))
        self.assertEqual(self.admin.writes, [])
        with patch.object(self.admin, "write", wraps=self.admin.write) as writes:
            receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
            self.assertEqual(receipt["status"], "APPLIED")
            self.assertEqual(self.admin.writes, [("upstreams", "one"), ("routes", "one"), legacy])
            self.assertEqual(writes.call_args, call(snapshot["rows"][-1], None))
            self.assertNotIn(legacy, self.admin.data)
            self.assertEqual(store.read(self.root / "70/gateway.snapshot"), snapshot)
            self.assertTrue((self.root / "70/gateway.apply.3.receipt").is_file())
            writes.reset_mock()
            self.assertEqual(self.phase(self.return_req(receipt))["status"], "RETURNED")
            self.assertEqual(writes.call_args_list[0], call(snapshot["rows"][-1], before))
        self.assertEqual(self.admin.data, baseline)
        self.assertTrue((self.root / "71/gateway.return.0.receipt").is_file())

    def test_v2_absent_retirement_is_visible_and_never_written(self):
        missing = ("routes", "a-missing")
        self.select_retirements(missing[1])
        plan = self.phase(REQ)
        self.assertEqual(plan["counts"], dict(create=1, update=1, unchanged=1, delete=0))
        self.assertEqual(plan["changes"][-1], dict(kind="routes", id=missing[1], action="absent"))
        snapshot = store.read(self.root / "70/gateway.plan")
        self.assertEqual(snapshot["rows"][-1], dict(kind="routes", id=missing[1], before=None,
                                                   after=None, action="absent"))
        summary = self.root / "summary"
        invoke_client(plan, summary, self.root / "output")
        self.assertIn(", 0 da rimuovere", summary.read_text(encoding="utf-8"))
        receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        self.phase(self.return_req(receipt))
        self.assertIn(missing, self.admin.reads)
        self.assertNotIn(missing, self.admin.writes)
        self.assertEqual(self.admin.data, self.before)

    def test_v2_plan_reports_retirements_in_summary_and_annotation(self):
        self.admin.data["routes", "a-legacy"] = self.select_retirements("a-legacy", "z-absent")
        planned = self.phase(REQ)
        self.assertEqual(planned["changes"][-2:], [
            dict(kind="routes", id="a-legacy", action="delete", supersededBy="one"),
            dict(kind="routes", id="z-absent", action="absent")])
        summary = self.root / "summary"
        stdout = io.StringIO()
        with patch.object(sys, "stdout", stdout):
            invoke_client(planned, summary, self.root / "output")
        report = summary.read_text(encoding="utf-8")
        facts = ("Risorse: 1 nuove, 1 modificate, 1 invariate, 1 da rimuovere",
                 "routes/a-legacy: da rimuovere (sostituita da one)", "routes/z-absent: già assente")
        for fact in facts:
            self.assertIn(fact, report)
            self.assertIn(fact, stdout.getvalue())
        self.assertIn("| `routes/a-legacy` | da rimuovere (sostituita da one) | — |\n"
                      "| `routes/z-absent` | già assente | — |", report)
        self.assertNotIn(SECRET, report + stdout.getvalue())

    def test_v2_retirement_rejects_disjoint_selectors_and_different_vars(self):
        legacy = ("routes", "a-legacy")
        before = self.select_retirements(legacy[1])
        cases = {
            "uri": dict(before, uris=["/other"]),
            "method": dict(before, methods=["DELETE"]),
            "host": dict(before, hosts=["other.invalid"]),
            "vars": dict(before, vars=[["http_x_review", "!=", "legacy-review"]]),
            "vars-absent": {k: v for k, v in before.items() if k != "vars"},
        }
        for run, (case, body) in enumerate(cases.items(), start=80):
            with self.subTest(case=case), self.assertRaisesRegex(mandate.Held, "^GATEWAY_RETIRE_MISMATCH$") as error:
                self.admin.data[legacy] = body
                self.phase(self.new_plan_request(str(run)))
            self.assertEqual(error.exception.public_context, "owner=gateway residual=no-head retirement=a-legacy~one")
        self.assertEqual(self.admin.writes, [])

    def test_v2_apply_rechecks_retirement_before_any_writes(self):
        legacy = ("routes", "a-legacy")
        self.admin.data[legacy] = self.select_retirements(legacy[1])
        plan = self.phase(REQ)
        req = dict(REQ, phase="apply", digest=plan["digest"])
        with patch.dict(self.admin.data[legacy], vars=[]), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_RETIRE_MISMATCH$"):
            self.phase(req)
        with patch.dict(self.admin.data[legacy], desc="changed after plan"), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_PLAN_DRIFT$"):
            self.phase(req)
        self.assertEqual(self.admin.writes, [])

    def test_v2_keeps_conflict_for_undeclared_legacy_route(self):
        before = self.select_retirements("a-legacy")
        self.admin.data["routes", "a-legacy"] = before
        self.admin.data["routes", "z-undeclared"] = deepcopy(before)
        self.assert_route_conflict(REQ, ["one~z-undeclared"])

    def test_v2_failed_second_delete_compensates_first_delete(self):
        first, second = ("routes", "a-legacy"), ("routes", "z-legacy")
        before = self.select_retirements(first[1], second[1])
        self.admin.data.update({first: deepcopy(before), second: deepcopy(before)})
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)
        write = self.admin.write

        def fail_second_delete(resource, body):
            if resource["id"] == second[1] and body is None:
                self.assertNotIn(first, self.admin.data)
                raise AdminRequestError(500)
            return write(resource, body)

        with patch.object(self.admin, "write", side_effect=fail_second_delete) as writes, \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_WRITE_FAILED_RESTORED$"):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        attempts = [(args[0]["id"], args[1]) for args, _ in writes.call_args_list]
        self.assertEqual(attempts[2:5], [(first[1], None), (second[1], None), (first[1], before)])
        self.assertEqual(self.admin.data, baseline)
        self.assertEqual(store.read(self.root / "70/gateway.apply.failure"), {"status": "RESTORED"})
        self.assertIsNone(store.read(self.root / "gateway-head"))

    def test_v2_requires_absence_after_delete_ack(self):
        legacy = ("routes", "a-legacy")
        self.admin.data[legacy] = self.select_retirements(legacy[1])
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)
        write = self.admin.write

        def ignore_legacy_delete(resource, body):
            if resource["id"] == legacy[1] and body is None:
                return None
            return write(resource, body)

        with patch.object(self.admin, "write", side_effect=ignore_legacy_delete), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_WRITE_FAILED_RESTORED$"):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        self.assertEqual(self.admin.data, baseline)
        self.assertEqual(store.read(self.root / "70/gateway.apply.diagnostics"), [
            dict(stage="write-get", kind="routes", id=legacy[1], paths=["$: changed"])])
        self.assertFalse((self.root / "70/gateway.apply.3.receipt").exists())

    def test_v2_pending_apply_resumes_after_delete_and_keeps_return_baseline(self):
        first, second = ("routes", "a-legacy"), ("routes", "z-legacy")
        before = self.select_retirements(first[1], second[1])
        self.admin.data.update({first: deepcopy(before), second: deepcopy(before)})
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)

        def interrupt_after_delete(key, body):
            if key == first and body is None:
                raise KeyboardInterrupt

        with patch.object(self.admin, "on_write", side_effect=interrupt_after_delete), self.assertRaises(KeyboardInterrupt):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        self.assertNotIn(first, self.admin.data)
        self.assertIn(second, self.admin.data)
        recovery = self.new_plan_request("72")
        with patch.dict(self.admin.data[second], desc="different live body"), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_PENDING_LIVE_DRIFT$"):
            self.phase(recovery)
        resumed = self.phase(recovery)
        self.assertEqual(resumed["recoveringRun"], REQ["run"])
        self.assertEqual([change["action"] for change in resumed["changes"][-2:]], ["absent", "delete"])
        receipt = self.phase(dict(recovery, phase="apply", digest=resumed["digest"]))
        self.assertEqual(self.admin.writes.count(first), 1)
        self.assertEqual(self.admin.writes.count(second), 1)
        self.phase(dict(self.return_req(receipt), releaseRun=recovery["run"]))
        self.assertEqual(self.admin.data, baseline)

    def test_v2_pending_return_redeletes_restored_route_on_recovery(self):
        legacy = ("routes", "a-legacy")
        self.admin.data[legacy] = self.select_retirements(legacy[1])
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)
        receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        with patch.object(self.admin, "on_write", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.phase(self.return_req(receipt))
        self.assertEqual(self.admin.data[legacy], baseline[legacy])
        recovery = self.new_plan_request("72")
        resumed = self.phase(recovery)
        self.assertEqual(resumed["recoveringRun"], "71")
        self.assertEqual(resumed["counts"]["delete"], 1)
        receipt = self.phase(dict(recovery, phase="apply", digest=resumed["digest"]))
        self.assertNotIn(legacy, self.admin.data)
        self.phase(dict(self.return_req(receipt), run="73", releaseRun=recovery["run"]))
        self.assertEqual(self.admin.data, baseline)

    def select_obsolete(self, *ids):
        body = {"uri": "/retired", "status": 0, "priority": 0, "labels": {"origin": "reviewed"},
                "vars": [["arg_filter", "==", 1]], "desc": SECRET}
        for ident in ids:
            self.admin.data["routes", ident] = deepcopy(body)
        self.select(ROWS, retired=[obsolete(ident, body) for ident in ids], version="v3")
        return body

    def test_v2_plan_digest_matches_original_retirement_contract(self):
        legacy = self.select_retirements("legacy")
        self.admin.data["routes", "legacy"] = legacy
        ci, verified = self.package.return_value
        rows = [dict(kind=r["kind"], id=r["id"], before=self.before.get((r["kind"], r["id"])),
                     after=r["body"], action=action)
                for r, action in zip(verified["resources"], ("create", "unchanged", "update"))]
        rows.append(dict(kind="routes", id="legacy", before=legacy, after=None, action="delete"))
        original = dict(scope=REQ["digest"], profile=sha(encoded(self.cfg["gateway"])), generation=dict(cid="generation"),
                        ci=ci, rows=rows, parent=None, nonce="f" * 64)
        with patch.object(operation.secrets, "token_hex", return_value=original["nonce"]):
            self.assertEqual(self.phase(REQ)["digest"], sha(encoded(original)))

    def test_v3_delete_absent_annotation_and_exact_return(self):
        self.select_obsolete("legacy", "missing")
        del self.admin.data["routes", "missing"]
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)
        summary = self.root / "summary"
        invoke_client(plan, summary, self.root / "output")
        message = summary.read_text(encoding="utf-8")
        self.assertIn("routes/legacy: da rimuovere (obsoleta: Ricerca dismessa)", message)
        self.assertIn("routes/missing: già assente", message)
        self.assertNotIn(SECRET, message)
        apply = dict(REQ, phase="apply", digest=plan["digest"])
        with patch.dict(self.admin.data["routes", "legacy"], desc="outside match"), self.assertRaisesRegex(
                mandate.Held, "^GATEWAY_PLAN_DRIFT$"):
            self.phase(apply)
        self.assertFalse(self.admin.writes)
        receipt = self.phase(apply)
        self.assertEqual(self.admin.writes, [("upstreams", "one"), ("routes", "one"), ("routes", "legacy")])
        self.assertNotIn(("routes", "legacy"), self.admin.data)
        with patch.dict(self.admin.data, {("routes", "legacy"): {"desc": "foreign"}}), self.assertRaisesRegex(
                mandate.Held, "^GATEWAY_RECONCILIATION_REQUIRED$"):
            self.phase(self.return_req(receipt))
        self.assertEqual(len(self.admin.writes), 3)
        self.phase(self.return_req(receipt))
        self.assertEqual(self.admin.data, baseline)
        self.assertNotIn(("routes", "missing"), self.admin.writes)

    def test_v3_literal_match_each_key_and_absence(self):
        body = self.select_obsolete("legacy")
        cases = dict(uri="/else", uris=[], methods=[], host="", hosts=[], vars=[["arg_filter", "==", True]],
                     remote_addrs=[], priority=False, filter_func="", status=1, labels=dict(body["labels"], extra="x"))
        for key, value in [*cases.items(), ("host", None), ("vars", [[1, "==", "arg_filter"]])]:
            with self.subTest(key=key, value=value), patch.dict(self.admin.data["routes", "legacy"], {key: value}), \
                    self.assertRaisesRegex(mandate.Held, "^GATEWAY_RETIRE_MISMATCH$") as error:
                self.phase(REQ)
            self.assertEqual(error.exception.public_context, "owner=gateway residual=no-head retirement=legacy")
        self.assertFalse(self.admin.writes)

    def test_v3_superseded_live_or_desired_and_undeclared_conflict(self):
        for uri in ("/old", "/new"):
            body = {"uris": [uri], "status": 0, "labels": {}, "priority": 12}
            self.admin.data["routes", "legacy"] = body
            self.select(ROWS, retired=[obsolete("legacy", body)], version="v3")
            with self.subTest(uri=uri), self.assertRaisesRegex(mandate.Held, "^GATEWAY_RETIRE_SUPERSEDED$"):
                self.phase(REQ)
        self.select_obsolete("legacy")
        self.admin.data["routes", "foreign"] = {"uri": "/new"}
        self.assert_route_conflict(REQ, ["one~foreign"])

    def test_v3_crash_boundaries_recover_first_snapshot(self):
        for index, (point, after) in enumerate([
            ("gateway.snapshot", False), ("gateway.snapshot", True),
            ("pending", False), ("pending", True), ("gateway.apply.3.intent", False),
            ("gateway.apply.3.intent", True), ("delete", False), ("delete", True),
            ("readback", False), ("readback", True), ("gateway.apply.3.receipt", False),
            ("gateway.apply.3.receipt", True), ("gateway.apply.result", False), ("gateway.apply.result", True),
            ("applied", False), ("applied", True),
        ]):
            with self.subTest(point=point, after=after):
                run = 100 + 3 * index
                self.select_obsolete("legacy")
                baseline = deepcopy(self.admin.data)
                request = self.new_plan_request(str(run))
                plan = self.phase(request)
                save, write, get = operation.save, self.admin.write, self.admin.get

                def boundary(name, function, *args, **kwargs):
                    if point == name and not after:
                        raise KeyboardInterrupt
                    result = function(*args, **kwargs)
                    if point == name and after:
                        raise KeyboardInterrupt
                    return result

                def save_at(path, value, **kwargs):
                    name = value["status"].lower() if path.name == "gateway-head" else path.name
                    return boundary(name, save, path, value, **kwargs)

                def write_at(resource, value):
                    name = "delete" if resource["id"] == "legacy" else "other"
                    return boundary(name, write, resource, value)

                def get_at(resource):
                    removed = resource["id"] == "legacy" and ("routes", "legacy") not in self.admin.data
                    return boundary("readback" if removed else "other", get, resource)

                with patch.object(operation, "save", side_effect=save_at), \
                        patch.object(self.admin, "get", side_effect=get_at), \
                        patch.object(self.admin, "write", side_effect=write_at), self.assertRaises(KeyboardInterrupt):
                    self.phase(dict(request, phase="apply", digest=plan["digest"]))
                if point == "applied" and after:
                    receipt = store.read(self.root / str(run) / "gateway.apply.result")
                    self.phase(dict(self.return_req(receipt), run=str(run + 1), releaseRun=str(run)))
                    self.assertEqual(self.admin.data, baseline)
                    continue
                recovery = self.new_plan_request(str(run + 1))
                resumed = self.phase(recovery)
                if point != "gateway.snapshot" and (point != "pending" or after):
                    self.assertEqual(resumed["recoveringRun"], str(run))
                receipt = self.phase(dict(recovery, phase="apply", digest=resumed["digest"]))
                self.assertNotIn(("routes", "legacy"), self.admin.data)
                self.phase(dict(self.return_req(receipt), run=str(run + 2), releaseRun=recovery["run"]))
                self.assertEqual(self.admin.data, baseline)

    def test_v3_second_interruption_and_partial_return(self):
        self.select_obsolete("first", "second")
        baseline = deepcopy(self.admin.data)
        for run in ("70", "72", "73", "75"):
            req = self.new_plan_request(run)
            plan = self.phase(req)
            apply = dict(req, phase="apply", digest=plan["digest"])
            if run in ("70", "72"):
                def crash(key, value):
                    if key[1] in ("first", "second"):
                        raise KeyboardInterrupt
                with patch.object(self.admin, "on_write", side_effect=crash), self.assertRaises(KeyboardInterrupt):
                    self.phase(apply)
            else:
                receipt = self.phase(apply)
                back = dict(self.return_req(receipt), releaseRun=run, run=str(int(run) + 1))
                if run == "73":
                    with patch.object(self.admin, "on_write", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                        self.phase(back)
                    self.assertNotIn(("routes", "first"), self.admin.data)
                    self.assertEqual(self.admin.data["routes", "second"], baseline["routes", "second"])
                else:
                    self.phase(back)
        self.assertEqual(self.admin.data, baseline)

    def test_v3_compensates_lost_delete_response_and_preserves_occupied_id(self):
        self.select_obsolete("first", "second")
        baseline = deepcopy(self.admin.data)
        for occupied in (False, True):
            req = self.new_plan_request("72" if occupied else "70")
            plan = self.phase(req)
            def lose_response(key, value):
                if key == ("routes", "second") and value is None:
                    if occupied:
                        self.admin.data["routes", "first"] = {"desc": "foreign"}
                    raise OSError(SECRET)
            code = "GATEWAY_RECONCILIATION_REQUIRED" if occupied else "GATEWAY_WRITE_FAILED_RESTORED"
            with patch.object(self.admin, "on_write", side_effect=lose_response), self.assertRaisesRegex(mandate.Held, code):
                self.phase(dict(req, phase="apply", digest=plan["digest"]))
            if occupied:
                self.assertEqual(self.admin.data["routes", "first"], {"desc": "foreign"})
                self.assertEqual(store.read(self.root / "gateway-head")["status"], "PENDING")
            else:
                self.assertEqual(self.admin.data, baseline)

    def test_v3_interrupted_compensation_checks_package_and_generation(self):
        self.select_obsolete("first", "second")
        baseline = deepcopy(self.admin.data)
        plan = self.phase(REQ)
        def fail_second(key, body):
            if key == ("routes", "second"):
                if body is None:
                    raise OSError(SECRET)
                raise KeyboardInterrupt
        with patch.object(self.admin, "on_write", side_effect=fail_second), self.assertRaises(KeyboardInterrupt):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        self.assertNotIn(("routes", "first"), self.admin.data)
        self.assertEqual(self.admin.data["routes", "second"], baseline["routes", "second"])
        req = self.new_plan_request("72")
        ci, verified = self.package.return_value
        with patch.object(operation, "package", return_value=(dict(ci, artifactId=99), verified)), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_PENDING_PACKAGE_DRIFT$"):
            self.phase(req)
        with patch.object(operation, "connect", return_value=nullcontext((self.admin, dict(cid="changed", pid=1)))), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_PENDING_TARGET_DRIFT$"):
            self.phase(req)
        resumed = self.phase(req)
        receipt = self.phase(dict(req, phase="apply", digest=resumed["digest"]))
        self.phase(dict(self.return_req(receipt), releaseRun=req["run"]))
        self.assertEqual(self.admin.data, baseline)

    def test_upstream_map_form_keeps_addresses_private(self):
        endpoint = ("routes", "endpoint")
        self.admin.data[endpoint] = {"upstream": {"nodes": {"old.fixture.test:8080": 1}}}
        for address in ("192.0.2.7:8080", "[2001:db8::1]:8080", "2001:db8::1", "[::1]"):
            self.select([row(*endpoint, {"upstream": {"nodes": {address: 1}}})], declarations=[])
            with self.assertRaisesRegex(mandate.Held, "^GATEWAY_UPSTREAM_LITERAL_IP$"):
                self.phase(REQ)
        nodes = {f"node-{index}.fixture.test:8080": 1 for index in range(70)}
        self.select([row(*endpoint, {"upstream": {"nodes": nodes}})], declarations=[])
        plan = self.phase(REQ)
        self.assertEqual(plan["changes"], [dict(kind="routes", id="endpoint", action="update",
                                                externalResolution=True, paths=["upstream.nodes"])])
        self.assertNotIn("fixture.test", json.dumps(plan))

    def select_upstream(self, host, *, kind="routes"):
        binding = gateway_admin.SEMANTIC_BINDING
        self.cfg["gateway"]["values"][binding] = host
        nodes = [{"host": {"$installation": binding}, "port": 8080, "weight": 1}]
        body = {"nodes": nodes} if kind == "upstreams" else {"upstream": {"nodes": nodes}}
        pair = artifact([row(kind, "endpoint", body)], declarations=[dict(name=binding, type="string")])
        self.package.return_value = pair[0], bundle.verify(pair[1], pair[0], self.cfg["gateway"]["values"])

    def test_upstream_literals_and_external_resolution(self):
        cases = {
            "GATEWAY_UPSTREAM_LITERAL_IP": (
                "192.0.2.7", "127.1", "192.0.2.7.", "0177.0.0.1", "0x7f000001", "2130706433",
                "::1", "[2001:db8::1]", "::ffff:192.0.2.7",
            ),
            "GATEWAY_UPSTREAM_INVALID_NAME": (
                "bad/name", "bad_name", "bad..name", "", "bad\x00name", "2001:db8::invalid", "a" * 64,
                "127.1 garbage",
                "ouf-semantic-fixture-" + "a0123456" * 8, ".".join(["a" * 63] * 3 + ["b" * 62]),
            ),
        }

        def assert_rejected(kind, code):
            with self.assertRaisesRegex(mandate.Held, f"^{code}$") as error:
                self.phase(REQ)
            self.assertEqual(error.exception.public_context, f"owner=gateway residual=no-head resource={kind}/endpoint")
            self.assertEqual(store.read(self.root / REQ["run"] / "gateway.plan.held"),
                             dict(status="HELD", owner="gateway", residual="no-head", reason=code,
                                  public_context=error.exception.public_context))

        with patch.object(gateway_admin, "Docker") as engine:
            for kind in ("routes", "services", "upstreams"):
                for code, hosts in cases.items():
                    for host in hosts:
                        with self.subTest(kind=kind, form="list", host=host):
                            self.select_upstream(host, kind=kind)
                            assert_rejected(kind, code)
                        with self.subTest(kind=kind, form="map", host=host):
                            upstream = {"nodes": {f"{host}:8080": 1}}
                            body = upstream if kind == "upstreams" else {"upstream": upstream}
                            self.select([row(kind, "endpoint", body)], declarations=[])
                            assert_rejected(kind, code)

                invalid_upstreams = [{"nodes": None}, {"nodes": [{}]}, {"nodes": [{"host": 42}]}, {"nodes": [42]}]
                if kind != "upstreams":
                    invalid_upstreams.append(None)
                for upstream in invalid_upstreams:
                    with self.subTest(kind=kind, upstream=upstream):
                        body = upstream if kind == "upstreams" else {"upstream": upstream}
                        self.select([row(kind, "endpoint", body)], declarations=[])
                        assert_rejected(kind, "GATEWAY_UPSTREAM_INVALID_NAME")

            self.assertFalse((self.root / REQ["run"] / "gateway.plan").exists())
            self.select_upstream("service.fixture.test")
            plan = self.phase(REQ)
            self.assertTrue(plan["changes"][0]["externalResolution"])
            self.assertNotIn("service.fixture.test", json.dumps(plan))
            summary = self.root / "summary"
            invoke_client(plan, summary, self.root / "output")
            self.assertIn("routes/endpoint: nuova (risoluzione esterna)", summary.read_text(encoding="utf-8"))
            self.assertNotIn("service.fixture.test", summary.read_text(encoding="utf-8"))
            receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
            self.phase(self.return_req(receipt))
            engine.assert_not_called()

    def test_upstream_docker_ownership_and_semantic_reservation(self):
        def peer(cid, name, network, ip, *, aliases=(), dns=(), running=True):
            endpoint = dict(NetworkID=network, IPAddress=ip, IPAMConfig={"IPv4Address": ip},
                            Aliases=list(aliases), DNSNames=list(dns))
            return dict(Id=cid, Name="/" + name, State={"Running": running},
                        NetworkSettings={"Networks": {network: endpoint}})

        self.cfg["gateway"]["container"] = "fixture-apisix"
        self.cfg["originalProfile"] = {"containerName": "fixture-registry"}
        max_label = "a" * 63
        gateway = peer("gw", "fixture-apisix", "bridge-a", "192.0.2.10")
        active = peer("active", "fixture-registry", "bridge-a", "192.0.2.11", aliases=["blue", max_label], dns=["dns-blue"])
        other = peer("other", "other", "bridge-b", "198.51.100.12", aliases=["blue", "private-only"])
        stopped = peer("stopped", "inactive", "bridge-a", "192.0.2.13", aliases=["blue"], running=False)
        # A name on two shared endpoints of one CID still has one owner.
        for doc, ip in ((gateway, "198.51.100.6"), (active, "198.51.100.7")):
            second = deepcopy(doc["NetworkSettings"]["Networks"]["bridge-a"])
            second.update(NetworkID="bridge-c", IPAddress=ip, IPAMConfig={"IPv4Address": ip})
            doc["NetworkSettings"]["Networks"]["bridge-c"] = second
        docs = {doc["Id"]: doc for doc in (gateway, active, other, stopped)}
        docker = Mock()
        docker.api.side_effect = lambda method, path: list(docs.values()) if (method, path) == ("GET", "/containers/json") else self.fail(path)
        docker.inspect.side_effect = lambda name, **_: active if name == "fixture-registry" else docs[name]
        self.enterContext(patch.object(operation, "connect", side_effect=lambda profile: nullcontext((
            self.admin, {"cid": "gw"}))))
        self.enterContext(patch.object(gateway_admin, "Docker", return_value=docker))
        for host, code in (("private-only", "UNRESOLVED"), ("missing", "UNRESOLVED"), ("inactive", "UNRESOLVED"),
                           ("other-name", "MISMATCH")):
            if host == "other-name":
                docs["another"] = peer("another", host, "bridge-a", "192.0.2.14")
            self.select_upstream(host)
            with self.subTest(host=host), self.assertRaisesRegex(mandate.Held, "^GATEWAY_UPSTREAM_" + code + "$"):
                self.phase(REQ)
        for i, host in enumerate(("fixture-registry", "BLUE", "dns-blue", max_label)):
            self.select_upstream(host)
            self.assertEqual(self.phase(self.new_plan_request(str(80 + i)))["status"], "PLANNED")
        self.select_upstream("blue")
        plan = self.phase(REQ)
        apply = dict(REQ, phase="apply", digest=plan["digest"])
        with patch.dict(docs, {"another": peer("another", "shadow", "bridge-a", "192.0.2.14", dns=["BLUE"])}), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_UPSTREAM_AMBIGUOUS$"):
            self.phase(apply)
        ep = active["NetworkSettings"]["Networks"]["bridge-a"]
        for ipam in (None, {}, {"IPv4Address": "192.0.2.99"}):
            with patch.dict(ep, IPAMConfig=ipam), self.assertRaisesRegex(mandate.Held, "^GATEWAY_UPSTREAM_MISMATCH$"):
                self.phase(apply)
        self.assertFalse(self.admin.writes)
        # A fresh, coherent reservation is checked again without changing the approved digest.
        with patch.dict(ep, IPAddress="192.0.2.15", IPAMConfig={"IPv4Address": "192.0.2.15"}):
            receipt = self.phase(apply)
        with patch.object(docker, "api", side_effect=AssertionError("return read Docker upstreams")):
            self.phase(self.return_req(receipt))

    def test_plan_changes_and_summary_show_only_changed_paths_in_bundle_order(self):
        desired = deepcopy(ROWS)
        desired[2]["body"] = {"uri": "/recognizable-desired-uri", "upstream": {"nodes": [{"host": "recognizable.example", "desc": MARKER}]},
                              "plugins": {"openid-connect": {"client_secret": MARKER}}}
        self.select(desired)
        live = dict(uri="/recognizable-live-uri", upstream={"nodes": ["recognizable-live-node"]},
                    plugins={"openid-connect": {"client_secret": "opaque-fixture"}})
        self.admin.data["routes", "one"] = live
        planned = self.phase(REQ)
        self.assertEqual(planned["counts"], dict(create=1, update=1, unchanged=1))
        self.assertEqual(planned["changes"], [
            dict(kind="upstreams", id="one", action="create"),
            dict(kind="plugin_configs", id="cfg", action="unchanged"),
            dict(kind="routes", id="one", action="update", externalResolution=True, paths=["upstream.nodes[0]", "uri"])])
        summary = self.root/"summary"
        invoke_client(planned, summary, self.root/"output")
        report = summary.read_text(encoding="utf-8")
        self.assertIn("unchanged 1\n\n| Risorsa | Azione | Campi che cambiano |\n|---|---|---|\n"
                      "| `upstreams/one` | nuova | — |\n| `plugin_configs/cfg` | invariata | — |\n"
                      "| `routes/one` | modificata (risoluzione esterna) | `upstream.nodes[0]`, `uri` |\n\nJob `apply ", report)
        for marker in (SECRET, "recognizable", "opaque-fixture"):
            self.assertNotIn(marker, report)
            self.assertNotIn(marker, json.dumps(planned))

    def test_plan_digest_matches_original_snapshot_contract(self):
        nonce = "e" * 64
        self.admin.data["routes", "unrelated"] = {"uri": "/elsewhere"}
        with patch.object(operation.secrets, "token_hex", return_value=nonce):
            planned = self.phase(REQ)
        ci, verified = self.package.return_value
        rows = [dict(kind=r["kind"], id=r["id"], before=self.before.get((r["kind"], r["id"])),
                     after=r["body"], action=action)
                for r, action in zip(verified["resources"], ("create", "unchanged", "update"))]
        original = dict(scope=REQ["digest"], profile=sha(encoded(self.cfg["gateway"])), generation=dict(cid="generation"),
                        ci=ci, rows=rows, parent=None, nonce=nonce)
        self.assertEqual(store.read(self.root/"70/gateway.plan"), original)
        self.assertEqual(planned["digest"], sha(encoded(original)))
        self.admin.data["routes", "unrelated"]["uri"] = "/still-unrelated"
        self.assertEqual(self.phase(dict(REQ, phase="apply", digest=planned["digest"]))["status"], "APPLIED")

    def test_path_limit_and_quoted_keys_in_summary(self):
        key = "a: `|b"
        for size in (64, 67):
            with self.subTest(size=size):
                fields = {key: MARKER, **{f"f{i:02}": MARKER for i in range(1, size)}}
                self.select([row("routes", "one", fields)])
                planned = self.phase(self.new_plan_request(str(100 + size)))
                expected = ['["a: `|b"]', *sorted(fields)[1:64]]
                if size > 64:
                    expected.append("… 3 altri")
                self.assertEqual(planned["changes"][0]["paths"], expected)
                summary = self.root/f"summary-{size}"
                invoke_client(planned, summary, self.root/"output")
                report = summary.read_text(encoding="utf-8")
                self.assertIn(r'``["a: `\|b"]``', report)
                self.assertEqual("… 3 altri" in report, size > 64)

    def test_plugin_defaults_in_ack_and_get_and_replacement_of_old_fields(self):
        key = ("routes", "one")
        limit = {"count": 5, "time_window": 60}
        self.select([row(*key, {"uri": "/old", "desc": MARKER, "plugins": {"limit-count": limit}})])
        self.admin.data[key]["methods"] = ["GET"]
        def materialize(key, body):
            self.admin.data[key]["status"] = 1
            self.admin.data[key]["plugins"]["limit-count"]["policy"] = "local"
        self.admin.on_write = materialize
        write = self.admin.write
        with patch.object(self.admin, "write", side_effect=lambda r, b: dict(write(r, b), priority=0)):
            plan = self.phase(REQ)
            self.assertEqual(plan["counts"]["update"], 1)
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        self.assertNotIn("methods", self.admin.data[key])
        self.assertEqual(self.phase(self.new_plan_request("72"))["counts"]["unchanged"], 1)
        self.assertEqual(self.admin.writes, [key])

    def test_failed_update_removes_additions_and_deletes_new_route_after_different_ack(self):
        new, existing = ("routes", "created"), ("routes", "one")
        self.select([row(*new, {"uri": "/created", "desc": MARKER}),
                     row(*existing, {"uri": "/old", "methods": ["POST"]})])
        def fail_after_second_put(key, body):
            if key == new and body:
                self.admin.data[key]["status"] = 1
            if key == existing and "methods" in body:
                raise RuntimeError("lost response")
        self.admin.on_write = fail_after_second_put
        write = self.admin.write
        def write_with_ack(r, b):
            ack = write(r, b)
            return dict(ack, priority=0) if ack is not None else None
        with patch.object(self.admin, "write", side_effect=write_with_ack) as calls:
            plan = self.phase(REQ)
            with self.assertRaisesRegex(mandate.Held, "^GATEWAY_WRITE_FAILED_RESTORED$"):
                self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
            self.assertIsNone(calls.call_args.args[1])
        self.assertEqual(self.admin.writes, [new, existing, existing, new])
        self.assertEqual(self.admin.data, self.before)

    def test_pending_legacy_snapshot_resumes_from_mixed_live_state(self):
        desired = [row("routes", str(i), {"uri": f"/new/{i}", "desc": MARKER}) for i in range(7)]
        self.select(desired)
        for i in range(1, 7):
            self.admin.data[("routes", str(i))] = {"uri": f"/old/{i}", "methods": ["GET"]}
        original = deepcopy(self.admin.data)
        published = deepcopy(self.package.return_value)
        # The old executor added priority/status to the snapshot and PUT body.
        for resource in self.package.return_value[1]["resources"]:
            resource["body"].update(priority=0, status=1)
        plan = self.phase(REQ)
        def crash(key, body):
            self.admin.data[key]["plugins"] = {}
            raise KeyboardInterrupt()
        self.admin.on_write = crash
        with self.assertRaises(KeyboardInterrupt):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        mixed = deepcopy(self.admin.data)
        pending = store.read(self.root / "gateway-head")
        self.assertEqual(pending, {"status": "PENDING", "phase": "apply", "run": REQ["run"]})
        for other in (desired[:-1], [*desired[:-1], row("routes", "6", {"uri": "/other"})]):
            self.select(other)
            with self.assertRaisesRegex(mandate.Held, "^GATEWAY_PENDING_PACKAGE_DRIFT$"):
                self.phase(self.new_plan_request("74"))
        self.package.return_value = published
        self.admin.on_write = lambda *_: None
        new = self.new_plan_request("72")
        recovered = self.phase(new)
        self.assertEqual(recovered["recoveringRun"], REQ["run"])
        self.assertEqual(recovered["counts"], {"unchanged": 1, "update": 6, "create": 0})
        self.assertEqual(self.admin.data, mixed)
        self.assertEqual(store.read(self.root / "gateway-head"), pending)
        apply = dict(new, phase="apply", digest=recovered["digest"])
        key = ("routes", "1")
        self.admin.data[key]["uri"] = "/unrelated"
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_PENDING_LIVE_DRIFT$"):
            self.phase(apply)
        self.assertEqual(self.admin.writes, [("routes", "0")])
        self.admin.data[key] = mixed[key].copy()
        receipt = self.phase(apply)
        self.assertEqual(self.admin.writes, [("routes", str(i)) for i in range(7)])
        self.assertEqual(store.read(self.root / "gateway-head")["digest"], receipt["digest"])
        for resource in desired:
            self.assertEqual(self.admin.data[("routes", resource["id"])]["uri"], resource["body"]["uri"])
        self.phase(dict(self.return_req(receipt), releaseRun=new["run"]))
        self.assertEqual(self.admin.data, original)
        self.assertIsNone(store.read(self.root / "gateway-head"))

    def test_second_recovery_returns_to_original_applied_parent(self):
        parent = self.phase(self.plan())
        head = store.read(self.root / "gateway-head")
        before = deepcopy(self.admin.data)
        self.select([row("routes", str(i), {"uri": f"/next/{i}", "desc": MARKER}) for i in range(3)])
        def crash(*_):
            raise KeyboardInterrupt
        for run in ("75", "76"):
            request = self.new_plan_request(run)
            plan = self.phase(request)
            self.admin.on_write = crash
            with self.assertRaises(KeyboardInterrupt):
                self.phase(dict(request, phase="apply", digest=plan["digest"]))
        self.admin.on_write = lambda *_: None
        request = self.new_plan_request("77")
        plan = self.phase(request)
        receipt = self.phase(dict(request, phase="apply", digest=plan["digest"]))
        self.phase(dict(self.return_req(receipt), releaseRun="77"))
        self.assertEqual(self.admin.data, before)
        self.assertEqual(store.read(self.root / "gateway-head"), head)
        self.assertEqual(head["digest"], parent["digest"])

    def test_delete_ack_does_not_prove_compensation_without_absence(self):
        key = ("routes", "created")
        self.select([row(*key, {"uri": "/created", "desc": MARKER})])
        write = self.admin.write
        def lost_put_ignored_delete(resource, body):
            if body is not None:
                write(resource, body)
                raise OSError("lost response")
            return None
        with patch.object(self.admin, "write", side_effect=lost_put_ignored_delete) as calls:
            plan = self.phase(REQ)
            with self.assertRaisesRegex(mandate.Held, "^GATEWAY_RECONCILIATION_REQUIRED$"):
                self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
            self.assertIsNone(calls.call_args.args[1])
        self.assertIn(key, self.admin.data)
        self.assertEqual(store.read(self.root / "gateway-head")["status"], "PENDING")

    def test_creation_with_nonconforming_put_response(self):
        key = ("routes", "created")
        self.select([row(*key, {"uri": "/created", "desc": MARKER})])
        write = self.admin.write
        def wrong_ack(resource, body):
            if body is None:
                return write(resource, None)
            write(resource, {"uri": "/unexpected"})
            return ack
        for run, ack, expected in (("73", {"uri": "/unexpected"}, "GATEWAY_WRITE_FAILED_RESTORED"),
                                   ("74", {}, "GATEWAY_RECONCILIATION_REQUIRED")):
            req = self.new_plan_request(run)
            plan = self.phase(req)
            with self.subTest(run=run), patch.object(self.admin, "write", side_effect=wrong_ack), \
                    self.assertRaisesRegex(mandate.Held, "^" + expected + "$"):
                self.phase(dict(req, phase="apply", digest=plan["digest"]))
            self.assertEqual(key in self.admin.data, expected == "GATEWAY_RECONCILIATION_REQUIRED")
            diagnostics = store.read(self.root / run / "gateway.apply.diagnostics")
            self.assertEqual(diagnostics[0]["stage"], "write-ack")
            self.assertEqual(diagnostics[0]["paths"],
                             ["desc: missing", "uri: changed" if ack else "uri: missing"])

    def test_get_and_compensation_failures_retain_only_field_paths(self):
        key = ("routes", "created")
        self.select([row(*key, {"uri": "/new", "plugins": {"openid-connect": {"client_secret": MARKER}}})])
        def alter_readback(key, body):
            self.admin.data[key]["plugins"]["openid-connect"].clear()
            self.admin.data[key]["uri"] = SECRET
        self.admin.on_write = alter_readback
        plan = self.phase(REQ)
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_RECONCILIATION_REQUIRED$"):
            self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        diagnostic = self.root / REQ["run"] / "gateway.apply.diagnostics"
        self.assertEqual(store.read(diagnostic), [
            dict(stage="write-get", kind="routes", id="created",
                 paths=["plugins.openid-connect.client_secret: missing", "uri: changed"]),
            dict(stage="compensation-drift", kind="routes", id="created", paths=["$: changed"])])

    def test_unreadable_get_records_no_response_or_exception_text(self):
        with patch.object(self.admin, "get", side_effect=OSError(SECRET)), \
                self.assertRaisesRegex(mandate.Held, "^GATEWAY_ADMIN_REQUEST$"):
            self.phase(REQ)
        report = store.read(self.root / REQ["run"] / "gateway.plan.held")
        self.assertEqual((report["owner"], report["residual"]), ("gateway", "no-head"))
        self.assertRegex(report["diagnostic"], r"/OSError@gateway_operation\.py:[0-9]+$")
        from scripts.a5.local_a2 import CONTEXT
        self.assertIsNotNone(re.fullmatch(CONTEXT, report["public_context"]))
        self.assertIn(report["diagnostic"]+" stage=plan-get resource=upstreams/one", report["public_context"])
        self.assertNotIn(SECRET, str(report))
        self.assertEqual(store.read(self.root / REQ["run"] / "gateway.plan.diagnostics"), [
            dict(stage="plan-get", kind="upstreams", id="one", paths=["$: unavailable"])])

    def test_pending_return_uses_release_snapshot(self):
        receipt = self.phase(self.plan())
        applied = deepcopy(self.admin.data)
        def interrupt_return(*_):
            raise KeyboardInterrupt()
        self.admin.on_write = interrupt_return
        with self.assertRaises(KeyboardInterrupt):
            self.phase(self.return_req(receipt))
        self.admin.on_write = lambda *_: None
        req = self.new_plan_request("72")
        result = self.phase(req)
        self.assertEqual(result["recoveringRun"], "71")
        self.assertEqual(result["counts"], {"create": 0, "update": 1, "unchanged": 2})
        self.phase(dict(req, phase="apply", digest=result["digest"]))
        self.assertEqual(self.admin.data, applied)

    def test_dispatch_uses_ephemeral_token_for_plan_and_apply(self):
        models = [str(ROOT / "tools" / name) for name in ("semantic_provider_r3", "semantic_application_cutover")]
        with patch.object(sys, "path", models + sys.path):
            dispatch = runpy.run_path(str(ROOT / "scripts/ouf-a2-executor"))["dispatch"]
        token = "synthetic-workflow-token"
        with patch.dict(dispatch.__globals__, authorize=Mock(return_value="fixture-review")):
            plan = dispatch(REQ, self.cfg, self.root, Mock(), token=token)
            self.package.assert_called_once_with(self.cfg["gateway"], REQ, token)
            req = dict(REQ, phase="apply", digest=plan["digest"])
            receipt = dispatch(req, self.cfg, self.root, Mock(), token=token)
            self.package.assert_called_with(self.cfg["gateway"], req, token)
            result = dispatch(self.return_req(receipt), self.cfg, self.root, Mock(), token=token)
        self.assertEqual(result["status"], "RETURNED")
        self.assertEqual(self.package.call_count, 2)
        self.assertNotIn(token, json.dumps([plan, receipt, result]))
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(token.encode(), path.read_bytes())

    def test_ingress_follows_reviewed_selectors_and_return(self):
        binding = dict(port=8443)
        values = {operation.PUBLIC: "site.invalid", operation.INTERNAL: "private.invalid"}
        def body(uri, exposure):
            return dict(uri=uri, methods=["GET"], labels={"ouf-exposure": exposure})

        plan = dict(ingress=binding, rows=[
            dict(kind="routes", id="added", before=None, after=body("/new", "public")),
            dict(kind="routes", id="removed", before=body("/old", "public"), after=None),
            dict(kind="routes", id="private", before=None, after=body("/private", "internal"))])
        for phase, path in (("apply", "/new"), ("return", "/old")):
            release = operation.GatewayRelease.__new__(operation.GatewayRelease)
            release.req = dict(phase=phase, run="10", releaseRun="9")
            release.root, release.path, release.head = self.root, self.root, self.root/"head"
            release.profile, release.projection = dict(values=values), dict(ingress=binding)
            events = []
            release.writes = Mock(return_value=[])
            release.check_state = lambda *a: events.append("verified")
            def publish(pin, routes, domain):
                self.assertEqual((pin, domain), (binding, "site.invalid"))
                events.append([r["uri"] for r in routes])
            with patch.object(operation, "publish_ingress", publish), patch.object(operation, "save"), \
                    patch("module_release.operation.confirm"):
                release.transition(Mock(), plan, {}, {}, {})
            self.assertEqual(events, [[], "verified", [path]])

    def test_apply_then_separately_reviewed_return(self):
        req = self.plan()
        def check_snapshot(*_):
            snap = store.read(self.root / "70/gateway.snapshot")
            self.assertEqual(snap["rows"][2]["before"], {"uri": "/old"})
        self.admin.on_write = check_snapshot
        receipt = self.phase(req)
        self.assertEqual(self.admin.writes, [("upstreams", "one"), ("routes", "one")])
        back = self.return_req(receipt)
        for bad in (dict(back, digest="c"*64), dict(back, releaseRun="99")):
            with self.assertRaisesRegex(mandate.Held, "RETURN_RECEIPT"):
                self.phase(bad)
        self.assertEqual(self.phase(back)["status"], "RETURNED")
        self.assertEqual(self.admin.data, self.before)
        self.assertNotIn(("services", "outside"), self.admin.reads + self.admin.writes)
        with self.assertRaisesRegex(mandate.Held, "RETURN_RECEIPT"):
            self.phase(back)

    def test_wrong_approval_or_drift_causes_zero_writes(self):
        req = self.plan()
        with patch.object(operation, "package") as fetch, self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT"):
            self.phase(dict(req, digest="0"*64))
        fetch.assert_not_called()
        self.admin.data[("routes", "one")]["uri"] = "/foreign"
        with self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT"):
            self.phase(req)
        self.assertFalse(self.admin.writes)
        self.assertFalse((self.root / "70/gateway.snapshot").exists())

    def test_local_refusal_reaches_machine_after_retry(self):
        from contextlib import redirect_stdout
        from types import SimpleNamespace
        from scripts.a5 import local_a2
        from integration import prova_macchina as bench

        host = SimpleNamespace(plan="lab", c=dict(custodian="laboratorio"))
        batch = dict(access=dict(gatewayCI=CI))
        flow = dict(next=dict(workflow="gateway-release.yml", step="Gateway AVVIO"),
                    steps=[dict(done=False)]*5)
        run = local_a2.number(host.plan, "gateway")
        req = dict(REQ, run=run)
        req["digest"] = mandate.intent(req)
        plan = self.phase(req)
        with patch.object(self.admin, "write", side_effect=AdminRequestError(400)), self.assertRaises(mandate.Held) as denial:
            self.phase(dict(req, phase="apply", digest=plan["digest"]))
        error = denial.exception
        row = store.read(self.root/run/"gateway.apply.held")
        self.assertEqual(row["public_context"], error.public_context)
        self.assertRegex(error.public_context, r"^owner=gateway residual=no-head "
                         r"stage=write resource=upstreams/one http=400 fields=[$]$")
        first = io.StringIO()
        with redirect_stdout(first):
            local_a2.refused(self.root, error, error.public_context)
        for _ in range(2):
            out = io.StringIO()
            with redirect_stdout(out), self.assertRaises(local_a2.m.Stop):
                local_a2.execute(host, self.cfg, batch, flow, self.root)
            self.assertEqual(out.getvalue(), first.getvalue())
            lines = out.getvalue().splitlines()
            report = bench.diagnosis(json.dumps(bench.guest.diagnostics(lines)))
            self.assertEqual(report["motivo"], "GATEWAY_WRITE_FAILED_RESTORED")
            self.assertEqual(report["giornale"], ["Codice "+row["reason"], "Contesto "+row["public_context"]])

        del row["public_context"]
        store.save(self.root/run/"gateway.apply.held", row, replace=True)
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(local_a2.m.Stop):
            local_a2.execute(host, self.cfg, batch, flow, self.root)
        self.assertEqual(out.getvalue().splitlines(), ["Codice "+row["reason"], "Contesto owner=gateway residual=no-head"])

    def test_gateway_public_constant_and_unknown_exception(self):
        from scripts.a5 import local_a2
        from integration import prova_macchina as bench
        from contextlib import redirect_stdout

        def invalid_route(*args):
            route = dict(kind="routes", id="bad", body=dict(labels={"ouf-exposure":"public"}))
            operation.public_routes([route], "site.test", "private.test", 443)

        for failure in (invalid_route, mandate.Held("PRIVATE_VALUE"), ValueError(SECRET)):
            with patch.object(operation, "package", side_effect=failure), self.assertRaises(mandate.Held) as denial:
                self.phase(REQ)
            row = store.read(self.root/REQ["run"]/"gateway.plan.held")
            self.assertEqual(row["reason"], str(denial.exception))
            out = io.StringIO()
            with redirect_stdout(out):
                local_a2.refused(self.root, row["reason"], row["public_context"])
            report = bench.diagnosis(json.dumps(bench.guest.diagnostics(out.getvalue().splitlines())))
            if failure is invalid_route:
                self.assertEqual(report["motivo"], "Gateway route selector")
            else:
                self.assertRegex(report["motivo"], rf"^GATEWAY_EVIDENCE_UNPROVEN/{type(failure).__name__}"
                                 r"@gateway_operation[.]py:[0-9]+$")
                self.assertNotIn(str(failure), str(row)+out.getvalue()+str(report))

    def test_local_public_reason(self):
        from contextlib import redirect_stdout
        from scripts.a5 import local_a2
        from integration import prova_macchina as bench
        for reason in ("Gateway route selector", "Gateway route selector "+SECRET, "PRIVATE_VALUE", "HELD "+SECRET):
            out = io.StringIO()
            with redirect_stdout(out):
                error = local_a2.refused(self.root, reason, "owner=gateway residual=no-head value="+SECRET)
            report = bench.diagnosis(json.dumps(bench.guest.diagnostics(out.getvalue().splitlines())))
            if reason == "Gateway route selector":
                self.assertEqual(report["motivo"], reason)
            else:
                self.assertRegex(report["motivo"], r"^A2_REFUSED/Held@local_a2[.]py:[0-9]+$")
                self.assertNotIn(reason, out.getvalue())
            self.assertNotIn(SECRET, str(error)+out.getvalue()+str(report))

    def test_failed_write_after_commit_restores_every_attempt_in_reverse(self):
        req = self.plan()
        def lose_ack(*_):
            if len(self.admin.writes) == 2:
                raise RuntimeError(SECRET)
        self.admin.on_write = lose_ack
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_WRITE_FAILED_RESTORED$") as stopped:
            self.phase(req)
        self.assertIn("stage=write resource=routes/one", stopped.exception.public_context)
        self.assertNotIn(SECRET, stopped.exception.public_context)
        self.assertEqual(self.admin.data, self.before)
        self.assertEqual(self.admin.writes, [("upstreams", "one"), ("routes", "one"),
                                            ("routes", "one"), ("upstreams", "one")])
        self.assertEqual(store.read(self.root / "70/gateway.apply.failure"), {"status": "RESTORED"})

    def test_foreign_state_is_preserved_and_unresolved_write_blocks_new_run(self):
        req = self.plan()
        def foreign(key, value):
            self.admin.data[key] = {"desc": "foreign"}
            raise RuntimeError(SECRET)
        self.admin.on_write = foreign
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_RECONCILIATION_REQUIRED$"):
            self.phase(req)
        req = dict(REQ, run="78")
        req["digest"] = mandate.intent(req)
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_PENDING_LIVE_DRIFT$"):
            self.phase(req)
        self.assertEqual(self.admin.data[("upstreams", "one")], {"desc": "foreign"})

    def test_return_rejects_changed_state_and_compensates_a_partial_return(self):
        req = self.plan()
        receipt = self.phase(req)
        back = self.return_req(receipt)
        applied = deepcopy(self.admin.data)
        self.admin.data[("routes", "one")]["uri"] = "/drift"
        with self.assertRaisesRegex(mandate.Held, "LIVE_DRIFT"):
            self.phase(back)
        self.admin.data = deepcopy(applied)
        def lose_delete_ack(key, value):
            if value is None:
                raise RuntimeError(SECRET)
        self.admin.on_write = lose_delete_ack
        with self.assertRaisesRegex(mandate.Held, "^GATEWAY_WRITE_FAILED_RESTORED$"):
            self.phase(back)
        self.assertEqual(self.admin.data, applied)
        self.assertEqual(store.read(self.root / "gateway-head")["digest"], receipt["digest"])


if __name__ == "__main__":
    unittest.main()
