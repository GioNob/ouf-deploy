import base64
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
from io import StringIO
from ipaddress import ip_address
import json
import os
from pathlib import Path
import subprocess
from subprocess import TimeoutExpired
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, call, patch

from tools.analysis_mandate_deploy import activation_check, activation_window, approval, firewall, pki, profile, readiness_acl
from tools.analysis_mandate_deploy import authority_absence as absence, authority_inventory as inventory
from tools.analysis_mandate_deploy import rollback_window as window


ROOT = Path(__file__).resolve().parents[1]


def addr(number):
    return str(ip_address((10 << 24) + number))


def url(name, path=""):
    return ":".join(("https", "")) + "//" + name + ".invalid" + path


def fixture():
    config = profile.load(ROOT / "profiles/analysis-mandate-d104/references.json")
    bindings = {
        "installationId": "test-installation", "issuer": "test-issuer", "audience": "test-audience",
        "workload": "test-mcp", "thsClient": "test-ths",
        "authorizationRightsSslBundle": "rights-client", "authorizationServerSslBundle": "private-server",
        "gatewayUrl": url("gateway"), "authorizationUrl": url("authorization"),
        "semanticUrl": url("semantic"), "mcpStateUrl": url("state", profile.STATE_PATH),
        "rightsUrl": url("rights", "/clock"), "authorizationRightsUrl": url("rights", "/authorize"),
        "mcpStateListen": addr(1) + ":444",
        "gatewayBindIp": addr(2), "gatewayPeerIps": addr(1), "gatewayIngressInterface": "edge-a",
        "authorizationBindIp": addr(3), "authorizationPeerIps": addr(2), "authorizationIngressInterface": "edge-b",
    }
    for name in config["references"]:
        if name.endswith("File"):
            bindings[name] = "/test-mount/" + name
        if name.endswith("Sha256"):
            bindings[name] = hashlib.sha256(name.encode()).hexdigest()
    return config, {config["references"][key]: val for key, val in bindings.items()}


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.config, self.env = fixture()

    def change(self, key, value):
        self.env[self.config["references"][key]] = value

    def test_reference_profile_projects_consistent_directional_bindings(self):
        vals, links = profile.resolve(self.config, self.env)
        gw = profile.gateway(vals, links["gateway"])
        mcp = profile.mcp(vals, True)
        auth = profile.authorization(vals, links["authorization"], True)
        self.assertEqual(gw["contract"], "ouf.analysis.batch.installation.v2")
        self.assertEqual(mcp["MCP_ANALYSIS_BATCH_GATEWAY_ENDPOINT"], vals["gatewayUrl"])
        self.assertEqual(gw["listen"]["mcpCertSha256"], vals["mcpCertSha256"])
        self.assertEqual(auth[profile.AUTH_PREFIX + "gateway-cert-sha256"], vals["authorizationGatewayCertSha256"])
        self.assertEqual(gw["authorization"]["keyFile"], vals["authorizationKeyFile"])
        self.assertNotEqual(mcp["MCP_ANALYSIS_BATCH_WORKLOAD_KEY_FILE"], gw["authorization"]["keyFile"])
        self.assertEqual(gw["mcpState"]["url"], vals["mcpStateUrl"])
        self.assertEqual(auth["server.ssl.client-auth"], "need")
        self.assertEqual(set(mcp), {profile.MCP_PREFIX + suffix for suffix in (
            "GATEWAY_ENDPOINT", "GATEWAY_CA_FILE", "WORKLOAD_CERT_FILE", "WORKLOAD_KEY_FILE", *profile.MCP_STATE,
        )})
        for key in profile.SIGNING_KEYS:
            self.assertEqual(gw[key + "File"], vals[key + "File"])
            self.assertNotIn(key + "Env", gw)

    def test_existing_env_references_and_mixed_custody_still_compile(self):
        refs = self.config["references"]
        keys = {}
        for key in profile.SIGNING_KEYS:
            binding = refs.pop(key + "File").removesuffix("_FILE")
            refs[key + "Env"] = binding
            keys[binding] = "fixture-material"
        vals, links = profile.resolve(self.config, self.env | keys)
        gw = profile.gateway(vals, links["gateway"])
        for key in profile.SIGNING_KEYS:
            self.assertEqual(gw[key + "Env"], refs[key + "Env"])
            self.assertNotIn(key + "File", gw)
        self.assertNotIn("fixture-material", json.dumps(gw))

        del refs["startKeyEnv"]
        refs["startKeyFile"] = "OUF_D104_START_KEY_FILE"
        vals, links = profile.resolve(self.config, self.env)
        gw = profile.gateway(vals, links["gateway"])
        self.assertEqual(gw["startKeyFile"], self.env[refs["startKeyFile"]])
        self.assertEqual(gw["bindingKeyEnv"], refs["bindingKeyEnv"])

    def test_reject_both_or_missing_signing_references(self):
        for key in profile.SIGNING_KEYS:
            refs = self.config["references"]
            both = refs | {key + "Env": "OUF_D104_EXTRA_KEY"}
            neither = {field: ref for field, ref in refs.items() if field != key + "File"}
            for bad in (both, neither):
                with self.subTest(key=key, both=bad is both), self.assertRaisesRegex(ValueError, "exactly one"):
                    profile.resolve(self.config | {"references": bad}, self.env)

    def test_signing_file_paths_are_absolute_and_do_not_alias_other_files(self):
        refs = self.config["references"]
        for bad in ("relative/key", "/test/../key", self.env[refs["bindingKeyFile"]],
                    self.env[refs["gatewayServerKeyFile"]], self.env[refs["gatewayClientCaFile"]],
                    self.env[refs["mcpStateCertFile"]]):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                profile.resolve(self.config, self.env | {refs["startKeyFile"]: bad})

    def test_default_profile_keeps_both_opt_ins_off(self):
        self.assertIs(self.config["batchOptIn"], False)
        vals, links = profile.resolve(self.config, self.env)
        self.assertTrue(all(not value for value in profile.mcp(vals, self.config["batchOptIn"]).values()))
        self.assertFalse(profile.authorization(vals, links["authorization"], False)[profile.AUTH_PREFIX + "enabled"])

    def test_reject_inline_bindings_unknown_fields_duplicate_json_and_non_bool(self):
        for change in (
            {"batchOptIn": "false"},
            {"address": addr(8)},
            {"references": self.config["references"] | {"gatewayUrl": url("bad")}},
        ):
            with self.subTest(change=next(iter(change))), self.assertRaises(ValueError):
                profile.resolve(self.config | change, self.env)
        with self.assertRaises(ValueError):
            json.loads('{"contract":1,"contract":2}', object_pairs_hook=profile.unique_object)

    def test_reject_missing_shared_malformed_and_inconsistent_bindings(self):
        for key, value in (
            ("gatewayUrl", url("gateway", "/dispatch")), ("authorizationUrl", url("auth", "?query")),
            ("mcpStateUrl", url("state", "/wrong")), ("mcpStateListen", ":443"),
            ("mcpCertSha256", "G" * 64), ("mcpKeyFile", "relative"),
            ("mcpKeyFile", self.env[self.config["references"]["authorizationKeyFile"]]),
            ("authorizationGatewayCertSha256", self.env[self.config["references"]["mcpCertSha256"]]),
            ("authorizationPeerIps", addr(1)), ("gatewayPeerIps", addr(2)),
            ("gatewayIngressInterface", "unsafe iface"), ("gatewayPeerIps", "any"),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                profile.resolve(self.config, self.env | {self.config["references"][key]: value})
        del self.env[self.config["references"]["gatewayUrl"]]
        with self.assertRaisesRegex(ValueError, "missing for gatewayUrl"):
            profile.resolve(self.config, self.env)

    def test_invalid_port_is_redacted(self):
        self.change("gatewayUrl", url("gateway") + ":private-value")
        with self.assertRaisesRegex(ValueError, "^invalid HTTPS endpoint for gatewayUrl$"):
            profile.resolve(self.config, self.env)

    def test_acl_allows_exact_source_interface_destination_and_port(self):
        vals, links = profile.resolve(self.config, self.env)
        links["ipv6"] = profile.Link(ip_address("fd00::3"), tuple(map(ip_address, ("fd00::1", "fd00::2"))),
                                     "edge-v6", 8443)
        for name, link in links.items():
            protocol = "ip" if link.destination.version == 4 else "ip6"
            target = f"{protocol} daddr {link.destination} tcp dport {link.port}"
            sources = ", ".join(map(str, link.sources))
            table = profile.table_name(name, vals["installationId"])
            for fenced in (True, False):
                with self.subTest(name=name, fenced=fenced):
                    rules = profile.acl(name, link, vals["installationId"], fenced)
                    inet, bridge = rules.split("add table bridge ", 1)
                    bridge = "add table bridge " + bridge
                    for family, fragment, name_suffix, hooks, interface_key in (
                        ("inet", inet, "", ("input", "forward", "output"), "iifname"),
                        ("bridge", bridge, "_bridge", ("forward",), "ibrname"),
                    ):
                        qualified = f"{family} {table}{name_suffix}"
                        self.assertTrue(fragment.startswith(
                            f"add table {qualified}\ndelete table {qualified}\ntable {qualified} {{\n"))
                        self.assertEqual(fragment.count("type filter hook"), len(hooks))
                        self.assertEqual(fragment.count(target), len(hooks))
                        peers = "" if fenced else (
                            f'    meta {interface_key} "{link.interface}" {protocol} saddr {{ {sources} }} return\n')
                        self.assertIn(f"  chain peers {{\n{peers}    counter drop\n  }}\n", fragment)
                        for hook in hooks:
                            verdict = "counter drop" if hook == "output" else "jump peers"
                            self.assertIn(f"  chain {hook} {{\n"
                                          f"    type filter hook {hook} priority -5; policy accept;\n"
                                          f"    {target} {verdict}\n  }}\n", fragment)
                    self.assertNotIn("flush ruleset", rules)


    def test_readiness_requires_a_distinct_endpoint_and_off_acl_denies_both_links(self):
        self.assertIs(self.config["batchOptIn"], False)
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        reference = root / "profile.json"
        reference.write_text(json.dumps(self.config), encoding="utf-8")
        args = ["--profile", str(reference)]
        self.addCleanup(profile.os.umask, profile.os.umask(0o077))
        with patch.dict(readiness_acl.os.environ, self.env), patch.object(pki, "private_path", return_value=root):
            for name in ("authorization", "gateway"):
                output = root / (name + ".nft")
                self.assertEqual(profile.main([*args, name + "-acl", "--output", str(output)]), 0)
                self.assertNotIn("saddr", output.read_text(encoding="utf-8"))
        _, links = profile.resolve(self.config, self.env)
        probe = {"url": url("readiness", readiness_acl.PROBE_PATH).replace(".invalid", ".invalid:444"),
                 "address": addr(4), "ca": "/private/ca", "cert": "/private/cert", "key": "/private/key"}
        with self.assertRaisesRegex(inventory.Denied, "READINESS_BATCH_ENDPOINT_OVERLAP"):
            readiness_acl.probe(probe | {"address": addr(3), "url": url("readiness", readiness_acl.PROBE_PATH)},
                                links)

    def test_readiness_success_requires_the_same_request_to_be_denied_without_client_cert(self):
        probe = {"url": url("readiness", readiness_acl.PROBE_PATH).replace(".invalid", ".invalid:444"),
                 "address": addr(4), "ca": "/private/ca", "cert": "/private/cert", "key": "/private/key"}
        missing_cert = readiness_acl.ssl.SSLError("client certificate required")
        missing_cert.reason = "TLSV13_ALERT_CERTIFICATE_REQUIRED"
        for outcome, expected in ((204, 2), (403, 0), (missing_cert, 0), (TimeoutError(), 2)):
            with self.subTest(outcome=outcome):
                authenticated, anonymous = MagicMock(), MagicMock()
                with patch.dict(readiness_acl.os.environ, self.env), \
                        patch.object(readiness_acl, "private_path", side_effect=Path), \
                        patch.object(profile, "load", side_effect=[self.config, probe]), \
                        patch.object(readiness_acl.ssl, "create_default_context",
                                     side_effect=[authenticated, anonymous]) as contexts, \
                        patch.object(readiness_acl.socket, "create_connection") as connect, \
                        patch.object(readiness_acl.http.client, "HTTPResponse") as response, \
                        redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                    reply = response.return_value.__enter__.return_value
                    statuses = iter((204, outcome))

                    def begin():
                        status = next(statuses)
                        if isinstance(status, Exception):
                            raise status
                        reply.status = status

                    reply.begin.side_effect = begin
                    result = readiness_acl.main(["--profile", "profile.json", "--probe", "probe.json"])
                self.assertEqual(result, expected)
                self.assertEqual(stdout.getvalue(), "D104_READINESS_MTLS_OK\n" if expected == 0 else "")
                self.assertEqual(stderr.getvalue(), "" if expected == 0 else "HELD D104_READINESS_UNPROVEN\n")
                self.assertEqual(connect.call_args_list, [call((addr(4), 444), timeout=5)] * 2)
                self.assertEqual(contexts.call_args_list, [call(cafile=str(Path(probe["ca"])))] * 2)
                authenticated.load_cert_chain.assert_called_once_with(Path(probe["cert"]), Path(probe["key"]))
                anonymous.load_cert_chain.assert_not_called()
                request = (b"GET /health/d104-readiness HTTP/1.1\r\nHost: readiness.invalid:444\r\n"
                           b"Connection: close\r\n\r\n")
                for context in (authenticated, anonymous):
                    self.assertEqual(context.wrap_socket.call_args.kwargs, {"server_hostname": "readiness.invalid"})
                    context.wrap_socket.return_value.__enter__.return_value.sendall.assert_called_once_with(request)


class ActivationCheckTests(unittest.TestCase):
    def setUp(self):
        from contextlib import nullcontext

        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.authority = {"dispatchEnabled": False}
        self.env = ["FIXTURE_SECRET=redact-me", "OUF_ANALYSIS_RUN_ENABLED=false"]
        self.plan = {"profileSha256": "f" * 64, "nodes": {"lab": {}}}
        self.rows = {"lab": {key: "a" * 64 for key in absence.SHA_FIELDS} | {
            "startupAuthority": False, "mcp": {}, "mcpBatch": {}, "authority": {},
        }}
        self.enterContext(patch.object(absence, "context", side_effect=self.context))
        self.enterContext(patch.object(absence, "locked_window", return_value=nullcontext()))
        self.observe = self.enterContext(patch.object(absence, "observations", return_value=self.rows))
        self.enterContext(patch.object(activation_check, "private_path", side_effect=Path))
        self.now = 1800000000
        self.enterContext(patch.object(activation_check.time, "time", side_effect=lambda: self.now))

    def put(self, name, document):
        path = self.root / name
        path.write_bytes(json.dumps(document).encode("utf-8"))
        return path

    def context(self, plan, approval, path, *, closing=False):
        profile.signing.validate_references(profile.load(path), profile.CONTRACT, profile.NAMES)
        return self.plan

    def inputs(self, *, authority=(), mcp_envs=None, reference=None):
        path = self.put("profile.json", fixture()[0] if reference is None else reference)
        args = ["--profile", str(path), "--plan", "plan", "--approval", "approval"]
        row = self.rows["lab"]
        row["mcp"].clear()
        row["mcpBatch"].clear()
        row["authority"].clear()
        for index, env in enumerate([self.env] if mcp_envs is None else mcp_envs, start=1):
            cid = f"{index:064x}"
            path = self.put(f"mcp-{index}.json", [{"Id": cid, "Config": {"Env": env}}])
            row["mcp"][cid] = inventory.digest(env)
            row["mcpBatch"][cid] = inventory.digest(sorted(entry for entry in env or []
                if isinstance(entry, str) and entry.partition("=")[0] in profile.mcp({}, enabled=False)))
            args.extend(["--mcp-inspect", str(path)])
        for index, doc in enumerate(authority, start=1):
            path = self.put(f"authority-{index}.json", doc)
            row["authority"][f"{index + 10:064x}"] = inventory.sha(path.read_bytes())
            args.extend(["--authority-config", str(path)])
        return args

    def receipt_args(self, args, receipt=None):
        path = self.put("absence.json", absence.issue(self.plan, self.rows, self.now) if receipt is None else receipt)
        return [*args, "--authority-absence-evidence", str(path)]

    def check(self, args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            try:
                status = activation_check.main(args)
            except SystemExit as error:
                status = error.code
        self.assertNotIn("redact-me", stdout.getvalue() + stderr.getvalue())
        return status, stdout.getvalue().splitlines(), stderr.getvalue().splitlines()

    def held(self, args, reason):
        self.assertEqual(self.check(args), (2, [], ["HELD " + reason]))

    def test_installed_config_and_absence_paths_pass_with_every_replica(self):
        args = self.inputs(authority=[self.authority] * 2, mcp_envs=[self.env] * 2)
        self.assertEqual(self.check(args), (0, ["D104_ACTIVATION_PRECHECK_OK"], []))
        args = self.receipt_args(self.inputs(mcp_envs=[self.env] * 2))
        self.observe.reset_mock()
        self.assertEqual(self.check(args), (0, ["D104_ACTIVATION_PRECHECK_OK"], []))
        self.observe.assert_called_once_with(self.plan)

    def test_omitted_mcp_or_authority_replica_denies(self):
        args = self.inputs(authority=[self.authority] * 2, mcp_envs=[self.env] * 2)
        second_mcp = args.index("--mcp-inspect", args.index("--mcp-inspect") + 1)
        self.held(args[:second_mcp] + args[second_mcp + 2:], "MCP_REPLICA_COVERAGE")
        self.held(args[:-2], "AUTHORITY_REPLICA_COVERAGE")
        args = self.receipt_args(self.inputs(mcp_envs=[self.env] * 2))
        self.held(args[:second_mcp] + args[second_mcp + 2:], "MCP_REPLICA_COVERAGE")

    def test_first_activation_requires_every_batch_env_absent_on_every_replica(self):
        for name in profile.mcp({}, enabled=False):
            with self.subTest(name=name):
                args = self.inputs(authority=[self.authority], mcp_envs=[self.env, [*self.env, name + "="]])
                self.held(args, "MCP_BATCH_ENV_PRESENT")

    def test_every_authority_must_have_explicit_boolean_false(self):
        for bad in ({}, {"dispatchEnabled": True}, {"dispatchEnabled": "false"},
                    {"dispatchEnabled": None}, {"dispatchEnabled": 0}, []):
            with self.subTest(authority=bad):
                args = self.inputs(authority=[self.authority, bad])
                self.held(args, "AUTHORITY_DISPATCH_NOT_DISABLED")

    def test_each_inspect_file_requires_one_exact_false_setting_in_one_replica(self):
        flag = "OUF_ANALYSIS_RUN_ENABLED"
        for env in ([], [flag + "=true"], [flag + "=FALSE"], [flag], [flag + "=false", flag + "=false"],
                    [flag + "=false", flag + "=true"], [flag + "=false", flag], None, flag + "=false"):
            with self.subTest(env=env):
                args = self.inputs(authority=[self.authority], mcp_envs=[self.env, env])
                self.held(args, "MCP_RUN_NOT_DISABLED")
        for bad in ({"Id": "1" * 64}, [], [{"Config": {"Env": self.env}}] * 2, [{}]):
            with self.subTest(inspect=bad):
                args = self.inputs(authority=[self.authority])
                self.put("mcp-1.json", bad)
                self.held(args, "MCP_RUN_NOT_DISABLED")

    def test_rejects_bad_profile_json_and_unreadable_inputs_with_static_diagnostics(self):
        reference = fixture()[0] | {"batchOptIn": "false"}
        args = self.inputs(authority=[self.authority], reference=reference)
        self.held(args, "ACTIVATION_INPUT_UNPROVEN")
        args = self.inputs(authority=[self.authority])
        Path(args[-1]).write_text('{"dispatchEnabled":true,"dispatchEnabled":false}', encoding="utf-8")
        self.held(args, "ACTIVATION_INPUT_UNPROVEN")
        Path(args[-1]).unlink()
        self.held(args, "ACTIVATION_INPUT_UNPROVEN")
        args = self.receipt_args(self.inputs())
        Path(args[-1]).unlink()
        self.held(args, "ACTIVATION_INPUT_UNPROVEN")

    def test_authority_mode_is_required_and_exclusive_and_empty_config_stays_held(self):
        args = self.inputs()
        self.held(args, "ACTIVATION_ARGUMENTS_INVALID")
        self.held(self.receipt_args([*args, "--authority-config", str(self.put("empty.json", []))]),
                  "ACTIVATION_ARGUMENTS_INVALID")
        self.held([*args, "--authority-config", str(self.put("empty.json", []))], "AUTHORITY_REPLICA_EMPTY")

    def test_restartable_service_or_stopped_authority_invalidates_absence(self):
        args = self.receipt_args(self.inputs())
        self.rows["lab"]["startupAuthority"] = True
        self.held(args, "D091_PRESENT_OR_RESTARTABLE")
        self.rows["lab"]["startupAuthority"] = False
        self.rows["lab"]["authority"]["c" * 64] = "d" * 64
        self.held(args, "D091_PRESENT_OR_RESTARTABLE")

    def test_expired_wrong_plan_tampered_generation_or_profile_are_denied(self):
        for change in ("plan", "generation", "profile", "digest", "expired"):
            with self.subTest(change=change):
                self.plan = {"profileSha256": "f" * 64, "nodes": {"lab": {}}}
                self.rows["lab"]["bootSha256"] = "a" * 64
                args = self.inputs()
                receipt = absence.issue(self.plan, self.rows, self.now)
                if change == "plan":
                    self.plan["lockFile"] = "/another-plan"
                elif change == "generation":
                    self.rows["lab"]["bootSha256"] = "b" * 64
                elif change == "profile":
                    self.plan["profileSha256"] = "e" * 64
                elif change == "digest":
                    receipt["receiptSha256"] = "0" * 64
                else:
                    self.now += absence.TTL
                reason = "ABSENCE_EVIDENCE_EXPIRED" if change == "expired" else "ABSENCE_EVIDENCE_DRIFT"
                self.held(self.receipt_args(args, receipt), reason)

    def test_final_live_check_needs_a_publication_plan(self):
        self.held([*self.receipt_args(self.inputs()), "--before-open"], "PUBLICATION_PLAN_REQUIRED")

    def test_precheck_denies_unreadable_node(self):
        args = self.receipt_args(self.inputs())
        self.observe.side_effect = OSError("redact-me")
        self.held(args, "ACTIVATION_INPUT_UNPROVEN")


class PublicationTests(unittest.TestCase):
    context = ActivationCheckTests.context
    put = ActivationCheckTests.put
    inputs = ActivationCheckTests.inputs
    receipt_args = ActivationCheckTests.receipt_args
    check = ActivationCheckTests.check
    held = ActivationCheckTests.held

    def setUp(self):
        ActivationCheckTests.setUp(self)
        self.enterContext(patch.object(activation_window, "private_path", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(approval, "approved_interval", return_value=(0, 200)))
        self.approve = self.enterContext(patch.object(approval, "remaining", return_value=200))
        self.enterContext(patch.object(firewall, "persist", side_effect=lambda path, raw: path.write_bytes(raw)))
        self.config, env = fixture()
        self.values, _ = profile.resolve(self.config, env)
        self.enterContext(patch.dict(os.environ, env))
        self.journal = self.root / "journal.json"
        self.effective_path = self.root / "effective.json"
        d080 = self.put("d080.json", {"status": "verified"})
        self.plan["publication"] = {"journal": str(self.journal), "bindingsSha256": inventory.digest(self.values),
                                    "fragment": str(self.root / "gateway.nft"), "bootRuleset": str(self.root / "boot.nft"),
                                    "closedNodes": self.plan["nodes"], "effectiveProfile": str(self.effective_path),
                                    "d080Receipt": str(d080), "d080ReceiptSha256": inventory.sha(d080.read_bytes())}
        self.gates = {**dict.fromkeys(activation_window.OPEN_GATES, True), "batchOptIn": True}
        self.owner = self.enterContext(patch.object(activation_window.Window, "owner", side_effect=self.site))
        self.writer = self.enterContext(patch.object(activation_window.Window, "writer", return_value="a" * 64))
        self.gateway = self.enterContext(patch.object(firewall, "fence", side_effect=self.network))
        self.fail_phase = None

    def site(self, phase, frame, **kwargs):
        if phase == self.fail_phase:
            raise OSError("redact-me")
        if phase == "verify-open":
            return {**self.gates, "activeProfileSha256": self.plan["profileSha256"],
                    "d080ReceiptSha256": self.plan["publication"]["d080ReceiptSha256"]}
        if phase == "close":
            self.put("effective.json", self.config | {"batchOptIn": False})
            row = self.rows["lab"]
            row["mcpBatch"] = dict.fromkeys(row["mcp"], inventory.digest([]))
            return {}
        if phase == "verify-closed":
            return {**dict.fromkeys(activation_window.CLOSED_GATES, True), "batchOptIn": False,
                    "offProfileSha256": self.plan["publication"]["closedProfileSha256"]}
        identity = "1" if phase == "schools" else "2"
        return {"analysisId": identity * 64, "csvSha256": identity * 64, "mandates": 1,
                "auditVerified": True, "csvToGraph": True}

    def network(self, operation, *args, **kwargs):
        if operation == "open":
            guard = kwargs["authorize_open"](b"active fixture")
            state = json.loads(self.journal.read_bytes())
            assert state["status"] == "PUBLISHING"
            assert state["verification"]["fragmentSha256"] == inventory.sha(b"active fixture")
            guard()

    def publication_args(self, *, enabled=True, with_envs=True):
        env = self.env + ([f"{key}={value}" for key, value in profile.mcp(self.values, enabled=True).items()]
                          if with_envs else [])
        reference = self.config | {"batchOptIn": enabled}
        args = self.inputs(mcp_envs=[env], reference=reference)
        off = self.put("effective.json", self.config | {"batchOptIn": False})
        self.plan["publication"]["closedProfileSha256"] = inventory.sha(off.read_bytes())
        self.put("effective.json", reference)
        self.plan["profileSha256"] = inventory.sha(Path(args[1]).read_bytes())
        return self.receipt_args(args)

    def test_publish_rereads_frame_and_second_csv_closes_with_receipt(self):
        args = self.publication_args()
        self.assertEqual(self.check([*args, "--before-open"]), (0, ["D104_FINAL_LIVE_CHECK_OK"], []))
        self.assertEqual(self.observe.call_count, 2)
        verification = json.loads(self.journal.read_bytes())["verification"]
        self.assertEqual(verification["absenceSha256"], json.loads(Path(args[-1]).read_bytes())["receiptSha256"])
        self.assertEqual(self.check([*args[:6], "--next-csv"]), (0, ["D129_FIRST_CSV_VERIFIED"], []))
        self.assertEqual(self.check([*args[:6], "--next-csv"]), (0, ["D104_WINDOW_CLOSED"], []))
        state = json.loads(self.journal.read_bytes())
        self.assertEqual(state["status"], "CLOSED")
        self.assertEqual(state["closure"]["reason"], "TWO_CSV_COMPLETE")
        self.assertEqual(len(state["completed"]), 2)
        self.assertEqual([call.args[0] for call in self.gateway.call_args_list], ["open", "verify-open", "verify-open", "close", "verify"])
        self.held([*args[:6], "--next-csv"], "D129_WINDOW_NOT_OPEN")

    def test_disabled_opt_in_and_missing_env_hold_and_close(self):
        for enabled, with_envs, reason in ((False, True, "BATCH_OPT_IN_NOT_ACTIVE"),
                                           (True, False, "MCP_BATCH_ENV_DRIFT")):
            with self.subTest(reason=reason):
                args = self.publication_args(enabled=enabled, with_envs=with_envs)
                self.held([*args, "--before-open"], reason)
                self.assertEqual(json.loads(self.journal.read_bytes())["status"], "CLOSED")
                self.assertNotIn("open", [call.args[0] for call in self.gateway.call_args_list])
                self.journal.unlink()

    def test_a_failed_gate_closes_without_publication_and_failed_csv_closes_an_open_window(self):
        args = self.publication_args()
        self.gates["d080Return"] = False
        self.held([*args, "--before-open"], "PUBLICATION_GATES_UNPROVEN")
        self.assertEqual(json.loads(self.journal.read_bytes())["closure"]["reason"], "GATE_FAILED")
        self.assertNotIn("open", [call.args[0] for call in self.gateway.call_args_list])
        self.journal.unlink()
        self.gates["d080Return"] = True
        args = self.publication_args()
        self.assertEqual(self.check([*args, "--before-open"])[0], 0)
        self.fail_phase = "schools"
        self.held([*args[:6], "--next-csv"], "ACTIVATION_INPUT_UNPROVEN")
        self.assertEqual(json.loads(self.journal.read_bytes())["status"], "CLOSED")

    def test_expired_first_gate_closes_the_approved_attempt(self):
        args = self.publication_args()
        self.approve.side_effect = ValueError("expired")
        self.held([*args, "--before-open"], "ACTIVATION_INPUT_UNPROVEN")
        self.assertEqual(json.loads(self.journal.read_bytes())["status"], "CLOSED")

    def test_final_generation_drift_denies_publication(self):
        args = self.publication_args()
        moved = copy.deepcopy(self.rows)
        moved["lab"]["dockerSha256"] = "b" * 64
        self.observe.side_effect = [self.rows, moved, self.rows]
        self.held([*args, "--before-open"], "PUBLICATION_FRAME_DRIFT")
        self.assertNotIn("verification", json.loads(self.journal.read_bytes()))

    def test_csv_and_explicit_close_recover_from_journal_without_opening_bindings(self):
        ref = self.config["references"]["gatewayBindIp"]
        for command, reason in (("--next-csv", "BINDINGS_MISSING"), ("--close", "RECOVERY")):
            with self.subTest(command=command):
                args = self.publication_args()
                self.assertEqual(self.check([*args, "--before-open"])[0], 0)
                self.assertEqual(self.check([*args[:6], "--next-csv"]), (0, ["D129_FIRST_CSV_VERIFIED"], []))
                completed = json.loads(self.journal.read_bytes())["completed"]
                self.assertEqual(len(completed), 1)
                self.gateway.reset_mock()
                self.owner.reset_mock()
                self.writer.reset_mock()
                with patch.dict(os.environ):
                    del os.environ[ref]
                    expected = ((2, ["D104_WINDOW_CLOSED_INCOMPLETE"], []) if command == "--next-csv"
                                else (0, ["D104_WINDOW_CLOSED"], []))
                    self.assertEqual(self.check([*args[:6], command]), expected)
                self.assertEqual([entry.args[0] for entry in self.gateway.call_args_list], ["close", "verify"])
                self.assertEqual(self.gateway.call_args.args[2], self.values)
                self.assertEqual([entry.args[0] for entry in self.owner.call_args_list], ["close", "verify-closed"])
                self.writer.assert_called_once_with(close=True)
                self.assertIs(profile.load(self.effective_path)["batchOptIn"], False)
                state = json.loads(self.journal.read_bytes())
                self.assertEqual(state["status"], "CLOSED")
                self.assertEqual(state["completed"], completed)
                receipt = state["closure"]
                self.assertEqual(receipt["reason"], reason)
                self.assertEqual(receipt["missingBindings"], ["gatewayBindIp"])
                self.assertTrue(receipt["checks"]["gatewayReadback"])
                self.assertTrue(receipt["checks"]["siteReadback"])
                pin = receipt.pop("receiptSha256")
                self.assertEqual(pin, inventory.digest(receipt))
                self.journal.unlink()

    def test_failed_closure_readback_is_held_and_recoverable(self):
        args = self.publication_args()
        self.assertEqual(self.check([*args, "--before-open"])[0], 0)
        self.fail_phase = "verify-closed"
        self.held([*args[:6], "--close"], "CLOSURE_UNPROVEN")
        self.assertEqual(json.loads(self.journal.read_bytes())["status"], "CLOSURE_HELD")
        self.fail_phase = None
        self.assertEqual(self.check([*args[:6], "--close"]), (0, ["D104_WINDOW_CLOSED"], []))


class GateSqlTests(unittest.TestCase):
    def test_catalog_writer_and_excluded_batch_trial_are_required(self):
        sql = (ROOT / "ops/d104/read-new-analyses-gate.sql").read_text(encoding="utf-8")
        for condition in ("pg_catalog.pg_is_in_recovery()", "pg_catalog.pg_control_system()",
                          ":'system_identifier'", ":'database_oid'", "p.prosrc", "p.proconfig",
                          "t.tgenabled = 'A'", "t.tgtype = 7", "INTO excluded_id", "IF NOT FOUND THEN",
                          "INSERT INTO ouf_mcp.analysis_batch_mandate", "D104_REQUIRES_NEW_ANALYSIS",
                          "AS d104_new_analyses_gate", "ROLLBACK;"):
            self.assertIn(condition, sql)

    @unittest.skipUnless(os.environ.get("D104_POSTGRES_FIXTURE") == "1", "requires hosted PostgreSQL")
    def test_writer_and_real_trigger_reject_the_excluded_batch(self):
        binaries = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        data = root / "db"
        subprocess.run([binaries / "initdb", "-D", data, "-A", "trust", "--no-locale"], check=True,
                       stdout=subprocess.DEVNULL)
        server = [binaries / "pg_ctl", "-D", data]
        subprocess.run([*server, "-l", root / "postgres.log", "-o", f"-k {root} -c listen_addresses=''",
                        "-w", "start"], check=True, stdout=subprocess.DEVNULL)
        self.addCleanup(subprocess.run, [*server, "-m", "immediate", "stop"], stdout=subprocess.DEVNULL)
        psql = [binaries / "psql", "-X", "-w", "-qAt", "-h", root, "-d", "postgres", "-v", "ON_ERROR_STOP=1"]

        def query(sql, *args):
            return subprocess.run([*psql, *args], input=sql, text=True, capture_output=True, check=True)

        query("""CREATE SCHEMA ouf_mcp;
            CREATE TABLE ouf_mcp.profile_analysis (analysis_id char(64) PRIMARY KEY, profile jsonb);
            CREATE TABLE ouf_mcp.analysis_batch_mandate (analysis_id char(64) PRIMARY KEY, required text NOT NULL);""")
        query((ROOT / "ops/d104/new-analyses-only.sql").read_text(encoding="utf-8"))
        system, database = query("""SELECT system_identifier, oid FROM pg_control_system()
                                    CROSS JOIN pg_database WHERE datname=current_database();""").stdout.strip().split("|")
        gate = (ROOT / "ops/d104/read-new-analyses-gate.sql").read_text(encoding="utf-8")

        def gate_result(system_id=system):
            return query(gate, "-v", f"system_identifier={system_id}", "-v", f"database_oid={database}")

        self.assertEqual(query("SELECT count(*) FROM ouf_mcp.d104_preexisting_batch;").stdout.strip(), "0")
        self.assertEqual(gate_result().stdout.strip(), "t")
        query("""INSERT INTO ouf_mcp.profile_analysis VALUES (repeat('a',64), '{"mode":"BATCH_V1"}');
                 INSERT INTO ouf_mcp.d104_preexisting_batch VALUES (repeat('a',64));""")
        self.assertEqual(gate_result().stdout.strip(), "t")
        self.assertEqual(gate_result(system + "0").stdout.strip(), "f")
        self.assertEqual(query("SELECT count(*) FROM ouf_mcp.analysis_batch_mandate;").stdout.strip(), "0")
        query("""CREATE OR REPLACE FUNCTION ouf_mcp.d104_require_new_analysis() RETURNS trigger
                 LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
                 AS $$ BEGIN RETURN NEW; END; $$;""")
        self.assertEqual(gate_result().stdout.strip(), "f")


class FirewallTests(unittest.TestCase):
    def table_receipt(self, table, link, family, *, fenced=True):
        name = table if family == "inet" else f"{table}_bridge"
        identity = {"family": family, "table": name}
        drop = [{"counter": {"packets": 8, "bytes": 12}}, {"drop": None}]
        protocol = "ip" if link.destination.version == 4 else "ip6"
        result = [{"metainfo": {"json_schema_version": 1}},
                  {"table": {"name": name, "family": family, "handle": 1}},
                  {"chain": identity | {"name": "peers", "handle": 2}}]
        if not fenced:
            key = "iifname" if family == "inet" else "ibrname"
            source = firewall.match(protocol, "saddr", {"set": list(map(str, reversed(link.sources)))})
            source["match"]["op"] = "in"
            result.append({"rule": identity | {"chain": "peers", "expr": [
                {"match": {"op": "==", "left": {"meta": {"key": key}}, "right": link.interface}},
                source, {"return": None},
            ]}})
        result.append({"rule": identity | {"chain": "peers", "expr": drop}})
        hooks = ("input", "forward", "output") if family == "inet" else ("forward",)
        for hook in hooks:
            target = [firewall.match(protocol, "daddr", str(link.destination)),
                      firewall.match("tcp", "dport", link.port)]
            target += drop if hook == "output" else [{"jump": {"target": "peers"}}]
            result += [{"chain": identity | {"name": hook, "hook": hook, "type": "filter", "prio": -5,
                                             "policy": "accept"}},
                       {"rule": identity | {"chain": hook, "expr": target}}]
        return {"nftables": result}

    def test_readback_verifies_closed_and_open_ipv4_and_ipv6(self):
        for link in (
            profile.Link(ip_address(addr(2)), (ip_address(addr(1)),), "edge-v4", 443),
            profile.Link(ip_address("fd00::3"), tuple(map(ip_address, ("fd00::1", "fd00::2"))), "edge-v6", 8443),
        ):
            for fenced in (True, False):
                with self.subTest(version=link.destination.version, fenced=fenced):
                    inet = self.table_receipt("test", link, "inet", fenced=fenced)
                    bridge = self.table_receipt("test", link, "bridge", fenced=fenced)
                    firewall.check_live("test", link, {"nftables": inet["nftables"] + bridge["nftables"]},
                                        fenced=fenced)

    def test_readback_rejects_missing_or_modified_inet_rules(self):
        vals, links = profile.resolve(*fixture())
        link = links["gateway"]
        table = profile.table_name("gateway", vals["installationId"])
        inet = self.table_receipt(table, link, "inet")["nftables"]
        bridge = self.table_receipt(table, link, "bridge")["nftables"]
        for mutate in (
            lambda entries: entries.pop(),
            lambda entries: entries[3]["rule"]["expr"].insert(0, {"return": None}),
            lambda entries: entries[5]["rule"]["expr"][1]["match"].update(right=999),
        ):
            bad = copy.deepcopy(inet)
            mutate(bad)
            with self.assertRaises(ValueError):
                firewall.check_live(table, link, {"nftables": bad + bridge})

    def test_readback_rejects_missing_drifted_or_open_bridge_against_closed_inet(self):
        vals, links = profile.resolve(*fixture())
        link = links["gateway"]
        table = profile.table_name("gateway", vals["installationId"])
        inet = self.table_receipt(table, link, "inet")["nftables"]
        bridge = self.table_receipt(table, link, "bridge")["nftables"]
        open_bridge = self.table_receipt(table, link, "bridge", fenced=False)["nftables"]
        wrong_priority = copy.deepcopy(bridge)
        wrong_priority[4]["chain"]["prio"] = -6
        dormant = copy.deepcopy(bridge)
        dormant[1]["table"]["flags"] = "dormant"
        for entries in ([], wrong_priority, open_bridge, dormant):
            with self.assertRaises(ValueError):
                firewall.check_live(table, link, {"nftables": inet + entries})

    def test_open_readback_rejects_wrong_bridge_ingress(self):
        vals, links = profile.resolve(*fixture())
        link = links["gateway"]
        table = profile.table_name("gateway", vals["installationId"])
        inet = self.table_receipt(table, link, "inet", fenced=False)["nftables"]
        bridge = self.table_receipt(table, link, "bridge", fenced=False)["nftables"]
        bridge[3]["rule"]["expr"][0]["match"]["right"] = "wrong-bridge"
        with self.assertRaisesRegex(ValueError, "peers differ"):
            firewall.check_live(table, link, {"nftables": inet + bridge}, fenced=False)


    def test_open_consumes_the_gate_before_writing_and_verifies_the_same_fragment(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        fragment, boot = root / "gateway.nft", root / "boot.nft"
        values, links = profile.resolve(*fixture())
        link = links["gateway"]
        installation = values["installationId"]
        table = profile.table_name("gateway", installation)
        closed = profile.acl("gateway", link, installation, True).encode("ascii")
        active = profile.acl("gateway", link, installation, False).encode("ascii")
        fragment.write_bytes(closed)
        boot.write_text(f'include "{fragment}"\n', encoding="utf-8")
        live = closed
        bridge_readback_closed = False
        locker = SimpleNamespace(flock=lambda *_: None, LOCK_EX=1, LOCK_SH=2)

        def native(*args, data=None, **kw):
            nonlocal live
            if args[0] == "--json":
                family = args[-2]
                fenced = live == closed or (family == "bridge" and bridge_readback_closed)
                return json.dumps(self.table_receipt(table, link, family, fenced=fenced)).encode("ascii")
            if args == ("--file", "-"):
                live = data
            return b""

        with patch.dict(sys.modules, {"fcntl": locker}), patch.object(firewall, "private_path",
                side_effect=lambda path, **_: Path(path)), patch.object(firewall, "nft", side_effect=native) as nft, \
                patch.object(firewall, "persist", side_effect=lambda path, raw: path.write_bytes(raw)) as persist:
            def deny(_):
                raise inventory.Denied("PUBLICATION_VERIFICATION_DRIFT")

            with self.assertRaisesRegex(inventory.Denied, "PUBLICATION_VERIFICATION_DRIFT"):
                firewall.fence("open", "gateway", values, link, fragment, boot, authorize_open=deny)
            persist.assert_not_called()
            self.assertFalse(any(item.args[0] == "--file" for item in nft.call_args_list))

            def accept(raw):
                self.assertEqual(raw, active)
                self.assertEqual(fragment.read_bytes(), closed)
                return lambda: 5

            bridge_readback_closed = True
            with self.assertRaisesRegex(ValueError, "peers differ"):
                firewall.fence("open", "gateway", values, link, fragment, boot, authorize_open=accept)
            self.assertEqual(fragment.read_bytes(), closed)
            self.assertEqual(live, closed)
            applied = [item.kwargs["data"] for item in nft.call_args_list if item.args == ("--file", "-")]
            self.assertEqual(applied, [active, closed])
            self.assertEqual([item.args for item in nft.call_args_list[-2:]], [
                ("--json", "list", "table", "inet", table), ("--json", "list", "table", "bridge", f"{table}_bridge"),
            ])

            bridge_readback_closed = False
            firewall.fence("open", "gateway", values, link, fragment, boot, authorize_open=accept)
            self.assertEqual(fragment.read_bytes(), active)
            self.assertEqual(live, active)

            firewall.fence("close", "gateway", values, link, fragment, boot, guard=lambda: 5)
            self.assertEqual(fragment.read_bytes(), closed)
            self.assertEqual(live, closed)
            applied = [item.kwargs["data"] for item in nft.call_args_list if item.args == ("--file", "-")]
            self.assertEqual(applied, [active, closed, active, closed])


    def test_persistent_fence_precedes_live_transaction_and_stays_closed_on_failure(self):
        config, env = fixture()
        vals, links = profile.resolve(config, env)
        link = links["gateway"]
        installation = vals["installationId"]
        closed = profile.acl("gateway", link, installation, True).encode()
        active = profile.acl("gateway", link, installation, False).encode()
        args_seen = []
        locker = SimpleNamespace(LOCK_EX=1, flock=lambda *_: None)
        with tempfile.TemporaryDirectory() as directory:
            fragment = Path(directory) / "allowed.nft"
            loader = Path(directory) / "boot.nft"
            loader.write_text(f'include "{fragment}"', encoding="utf-8")
            fragment.write_bytes(active)

            def nft(*args, data=None, timeout=10):
                args_seen.append(args)
                on_disk = closed if args[0] == "--file" else active
                self.assertEqual(fragment.read_bytes(), on_disk)
                self.assertEqual(data, closed)
                if args[0] == "--file":
                    raise ValueError("simulated live failure")

            with patch.dict(sys.modules, {"fcntl": locker}), patch.object(
                firewall, "private_path", side_effect=lambda path, **kwargs: path,
            ), patch.object(firewall, "persist", side_effect=Path.write_bytes), patch.object(firewall, "nft", nft):
                with self.assertRaisesRegex(ValueError, "simulated live failure"):
                    firewall.fence("close", "gateway", vals, link, fragment, loader, guard=lambda: 1)
            self.assertEqual(fragment.read_bytes(), closed)
            self.assertEqual([args[0] for args in args_seen], ["--check", "--file"])

    def test_close_rejects_closed_window_and_verify_stays_read_only(self):
        config, env = fixture()
        plan = window_plan()
        receiver = plan["receivers"][0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan_path, approval_path = write_window(root, plan)
            profile_path = Path(receiver["profile"])
            argv = ["gateway", "--profile", str(profile_path), "--fragment", receiver["fragment"],
                    "--boot-ruleset", receiver["bootRuleset"]]
            window_args = ["--plan", str(plan_path), "--approval", str(approval_path)]

            def read_profile(path):
                return config if path == profile_path else profile.load(path)

            with patch.object(firewall, "load", side_effect=read_profile), patch.dict(firewall.os.environ, env), \
                    patch.object(firewall, "private_path", side_effect=lambda path: path), \
                    patch.object(approval, "private_path", side_effect=lambda path: path), \
                    patch.object(approval.time, "time", return_value=200), patch.object(firewall, "fence") as fence, \
                    patch.object(firewall.os, "umask"), patch("sys.stderr"), patch("sys.stdout"):
                self.assertEqual(firewall.main(["close", *argv]), 2)
                self.assertEqual(firewall.main(["close", *argv, *window_args]), 2)
                fence.assert_not_called()
                self.assertEqual(firewall.main(["verify", *argv]), 0)
                self.assertIsNone(fence.call_args.kwargs["guard"])
                with patch.object(approval.time, "time", return_value=199):
                    self.assertEqual(firewall.main(["close", *argv, *window_args]), 0)
                    self.assertTrue(callable(fence.call_args.kwargs["guard"]))

    def test_close_rechecks_window_before_persisting_and_before_live_apply(self):
        config, env = fixture()
        vals, links = profile.resolve(config, env)
        link = links["gateway"]
        active = profile.acl("gateway", link, vals["installationId"], False).encode()
        closed = profile.acl("gateway", link, vals["installationId"], True).encode()
        locker = SimpleNamespace(LOCK_EX=1, flock=lambda *_: None)
        for checks, on_disk in (([1], active), ([1, 1], closed)):
            with self.subTest(checks=checks), tempfile.TemporaryDirectory() as directory:
                fragment = Path(directory) / "allowed.nft"
                loader = Path(directory) / "boot.nft"
                loader.write_text(f'include "{fragment}"', encoding="utf-8")
                fragment.write_bytes(active)
                with patch.dict(sys.modules, {"fcntl": locker}), patch.object(
                    firewall, "private_path", side_effect=lambda path, **kwargs: path,
                ), patch.object(firewall, "nft") as nft, patch.object(
                    firewall, "persist", side_effect=Path.write_bytes,
                ), patch.object(firewall, "remaining", side_effect=[*checks, ValueError("window expired")]):
                    with self.assertRaisesRegex(ValueError, "window expired"):
                        firewall.fence("close", "gateway", vals, link, fragment, loader, guard=firewall.remaining)
                self.assertEqual(fragment.read_bytes(), on_disk)
                nft.assert_called_once()
                self.assertEqual(nft.call_args.args[:2], ("--check", "--file"))

    def test_close_bounds_live_nft_by_the_remaining_window(self):
        config, env = fixture()
        vals, links = profile.resolve(config, env)
        link = links["gateway"]
        active = profile.acl("gateway", link, vals["installationId"], False).encode()
        closed = profile.acl("gateway", link, vals["installationId"], True).encode()
        locker = SimpleNamespace(LOCK_EX=1, flock=lambda *_: None)
        for completed in (False, True):
            with self.subTest(completed=completed), tempfile.TemporaryDirectory() as directory:
                fragment = Path(directory) / "allowed.nft"
                loader = Path(directory) / "boot.nft"
                loader.write_text(f'include "{fragment}"', encoding="utf-8")
                fragment.write_bytes(active)
                success = SimpleNamespace(returncode=0, stdout=b"")
                result = success if completed else TimeoutExpired(["nft", "--file", "-"], 0.25)
                with patch.dict(sys.modules, {"fcntl": locker}), patch.object(
                    firewall, "private_path", side_effect=lambda path, **kwargs: path,
                ), patch.object(firewall, "persist", side_effect=Path.write_bytes), patch.object(
                    firewall, "remaining", side_effect=[2, 1, 0.25, ValueError("window expired")],
                ), patch.object(firewall.subprocess, "run", side_effect=[success, result]) as run:
                    with self.assertRaises(ValueError if completed else TimeoutExpired):
                        firewall.fence("close", "gateway", vals, link, fragment, loader, guard=firewall.remaining)
                self.assertEqual(fragment.read_bytes(), closed)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args.args[0], ["nft", "--file", "-"])
                self.assertEqual(run.call_args.kwargs["timeout"], 0.25)

    def test_verify_without_approval_leaves_no_new_lock_file(self):
        config, env = fixture()
        vals, links = profile.resolve(config, env)
        link = links["gateway"]
        installation = vals["installationId"]
        closed = profile.acl("gateway", link, installation, True).encode()
        table = profile.table_name("gateway", installation)

        def read_table(*args):
            return json.dumps(self.table_receipt(table, link, args[-2])).encode()

        locker = SimpleNamespace(LOCK_SH=1, LOCK_EX=2, flock=lambda *_: None)
        with tempfile.TemporaryDirectory() as directory:
            fragment = Path(directory) / "allowed.nft"
            lock = fragment.with_name(".allowed.nft.lock")
            loader = Path(directory) / "boot.nft"
            loader.write_text(f'include "{fragment}"', encoding="utf-8")
            fragment.write_bytes(closed)
            with patch.dict(sys.modules, {"fcntl": locker}), patch.object(
                firewall, "private_path", side_effect=lambda path, **kwargs: path,
            ), patch.object(firewall, "nft", side_effect=read_table) as nft, patch.object(locker, "flock") as flock:
                firewall.fence("verify", "gateway", vals, link, fragment, loader)
                self.assertFalse(lock.exists())
                flock.assert_not_called()
                lock.touch()
                firewall.fence("verify", "gateway", vals, link, fragment, loader)
                self.assertEqual(lock.read_bytes(), b"")
                flock.assert_called_once()
                self.assertEqual(flock.call_args.args[1], locker.LOCK_SH)
            self.assertEqual(fragment.read_bytes(), closed)
            calls = [call.args for call in nft.call_args_list]
            self.assertEqual(calls, [
                ("--json", "list", "table", "inet", table), ("--json", "list", "table", "bridge", f"{table}_bridge"),
            ] * 2)


class PkiTests(unittest.TestCase):
    def test_der_pin_uses_first_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            chain = Path(directory) / "chain.pem"
            data = b"synthetic certificate bytes"
            pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(data) + b"\n-----END CERTIFICATE-----\n"
            chain.write_bytes(pem + pem)
            self.assertEqual(pki.leaf_pin(chain), hashlib.sha256(data).hexdigest())

    def test_prepare_allocates_distinct_generations_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(pki, "private_path", return_value=Path(directory)):
            def fake_openssl(*args):
                Path(args[-1]).touch()
            with patch.object(pki, "openssl", side_effect=fake_openssl) as openssl:
                pki.prepare(directory, "sample", pki.ROLES[0], "one")
                pki.prepare(directory, "sample", pki.ROLES[0], "two")
                with self.assertRaises(FileExistsError):
                    pki.prepare(directory, "sample", pki.ROLES[0], "one")
                self.assertEqual(openssl.call_count, 4)
                self.assertEqual(openssl.call_args_list[0].args[0], "genpkey")
                self.assertNotEqual(openssl.call_args_list[0].args[-1], openssl.call_args_list[2].args[-1])

    def test_verify_checks_role_client_usage_chain_and_key_match(self):
        name = "sample"
        role = pki.ROLES[0]
        subject = f"subject=CN={name},OU={role}".encode()
        purpose = b"X509v3 Extended Key Usage: critical\n    TLS Web Client Authentication\n"
        with patch.object(pki, "private_path", return_value=Path("fixture.key")), patch.object(
            pki, "leaf_pin", return_value="pin",
        ):
            with patch.object(pki, "openssl", side_effect=[subject, purpose, b"OK", b"public", b"public"]) as ssl:
                self.assertEqual(pki.verify("key", "cert", "ca", name, role), ("pin", b"public"))
                self.assertIn("sslclient", ssl.call_args_list[2].args)
            for responses in (
                [b"wrong role"], [subject, b"TLS Web Server Authentication"],
                [subject, purpose, b"OK", b"public", b"unrelated"],
            ):
                with patch.object(pki, "openssl", side_effect=responses), self.assertRaises(ValueError):
                    pki.verify("key", "cert", "ca", name, role)

    def test_issuer_checks_csr_subject_before_signing_and_uses_client_extensions(self):
        role = pki.ROLES[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(pki, "private_path", side_effect=lambda value, **_: Path(value)):
                with patch.object(pki, "openssl", side_effect=[b"", b"other subject"]) as ssl:
                    with self.assertRaisesRegex(ValueError, "CSR subject"):
                        pki.issue(root, "csr", "ca", "ca-key", "sample", role, "first", 30)
                    self.assertEqual(ssl.call_count, 2)
                    self.assertFalse((root / "first").exists())
                with patch.object(pki, "openssl", side_effect=[
                    b"", b"subject=" + pki.client_subject("sample", role), b"",
                ]) as ssl:
                    pki.issue(root, "csr", "ca", "ca-key", "sample", role, "second", 30)
                    self.assertIn("-extfile", ssl.call_args.args)
                    extensions = (root / "second/client.ext").read_text()
                    self.assertIn("extendedKeyUsage=critical,clientAuth", extensions)

    def test_rotation_verification_rejects_reused_key(self):
        argv = ["verify", "--installation", "sample", "--role", pki.ROLES[0],
                "--key", "key", "--cert", "cert", "--ca", "ca", "--previous-cert", "old"]
        with patch.object(pki, "verify", return_value=("pin", b"same")), patch.object(
            pki, "openssl", return_value=b"same",
        ), patch.object(pki.os, "umask"), patch("sys.stderr"):
            self.assertEqual(pki.main(argv), 2)


def window_plan():
    def images(phase):
        return {name: "sha256:" + hashlib.sha256((phase + name).encode()).hexdigest()
                for name in window.COMPONENTS}
    return {
        "contract": window.CONTRACT, "installation": "test-installation",
        "databaseFixtureSha256": "a" * 64, "runnerSha256": "b" * 64,
        "predecessor": images("before"), "candidate": images("after"),
        "writer": {"service": "fixture", "systemIdentifier": "12345", "databaseOid": "6789"},
        "containers": {name: [{"context": "fixture", "name": name}] for name in window.COMPONENTS},
        "receivers": [{"role": role, "transport": [], "profile": "/custody/profile.json",
                       "fragment": f"/custody/{role}.nft", "bootRuleset": "/custody/boot.nft"}
                      for role in ("gateway", "authorization")],
    }


def write_window(root, plan, **approval_changes):
    plan_path = root / "plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    approval_path = root / "approval.json"
    approval_path.write_text(json.dumps({
        "contract": approval.CONTRACT, "planSha256": window.plan_pin(plan), "operation": "rollback",
        "opensAt": 100, "closesAt": 200, **approval_changes,
    }), encoding="utf-8")
    return plan_path, approval_path


def observations(plan, stage):
    output = {
        "stage": stage, "installation": plan["installation"],
        "databaseFixtureSha256": plan["databaseFixtureSha256"], **window.EXPECTATIONS[stage],
    }
    if stage in window.IMAGE_PHASES:
        output["images"] = plan[window.IMAGE_PHASES[stage]].copy()
    return output


class WindowTests(unittest.TestCase):
    def run_fixture(self, fail=None, phases=window.STAGES):
        plan = window_plan()
        stages = []

        def invoke(stage):
            stages.append(stage)
            result = observations(plan, stage)
            if fail and fail[0] == stage:
                result.update(fail[1])
            return result

        with tempfile.TemporaryFile(mode="w+", encoding="ascii") as journal:
            if fail:
                with self.assertRaises(ValueError):
                    window.run_window(journal, plan, invoke, phases)
            else:
                window.run_window(journal, plan, invoke, phases)
            journal.seek(0)
            return stages, journal.read()

    def test_dry_with_fixture_orders_database_and_network_fences_before_return(self):
        window.validate(window_plan())
        stages, journal = self.run_fixture()
        self.assertEqual(stages, list(window.STAGES))
        self.assertLess(stages.index("close-network"), stages.index("drain"))
        self.assertLess(stages.index("fence-mcp"), stages.index("read-fences"))
        self.assertLess(stages.index("read-fences"), stages.index("rollback"))
        self.assertTrue(journal.endswith("predecessor VERIFIED\n"))

    def test_no_rollback_with_missing_fence_or_active_fallback(self):
        for failure in ({"mcpWriterFence": False}, {"interactiveFallbacks": 1}, {"inFlightDispatches": False}):
            stages, journal = self.run_fixture(("read-fences", failure))
            self.assertNotIn("rollback", stages)
            self.assertTrue(journal.endswith("read-fences STARTED\n"))

    def test_wrong_image_stops_at_candidate(self):
        stages, _ = self.run_fixture(("candidate", {"images": window_plan()["predecessor"]}))
        self.assertEqual(stages, ["baseline", "candidate"])

    def test_must_preserve_60_second_legacy_and_fresh_authority(self):
        stages, _ = self.run_fixture(("baseline", {"legacyDelegationMaxSeconds": 61}))
        self.assertEqual(stages, ["baseline"])
        stages, journal = self.run_fixture(("resume-authority", {"dispatchWithoutFreshAdmission": 1}),
                                           window.RESUME_STAGES)
        self.assertEqual(stages, list(window.RESUME_STAGES))
        self.assertTrue(journal.endswith("resume-authority STARTED\n"))

    def test_resume_requires_completed_rollback_bound_to_same_plan(self):
        plan = window_plan()
        _, stages = self.run_fixture()
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "rollback.txt"
            header = f"PLAN {window.plan_pin(plan)}\n"
            journal.write_text(header + stages, encoding="ascii")
            window.require_completed_rollback(plan, journal)
            with self.assertRaises(ValueError):
                window.require_completed_rollback(plan | {"installation": "different"}, journal)
            journal.write_text(header + stages.removesuffix("predecessor VERIFIED\n"), encoding="ascii")
            with self.assertRaises(ValueError):
                window.require_completed_rollback(plan, journal)

    def test_original_v1_plan_previews_and_runs_with_its_approved_runner(self):
        extended = window_plan()
        plan = {key: extended[key] for key in (
            "contract", "installation", "databaseFixtureSha256", "runnerSha256", "predecessor", "candidate",
        )}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = root / "runner"
            runner.write_bytes(b"private runner")
            plan["runnerSha256"] = hashlib.sha256(runner.read_bytes()).hexdigest()
            plan_path, approval_path = write_window(root, plan)
            argv = ["--plan", str(plan_path)]

            def run_command(command, **kwargs):
                self.assertEqual(command, [runner, "baseline", plan_path])
                self.assertEqual(kwargs["timeout"], 100)
                return SimpleNamespace(returncode=0, stdout=json.dumps(observations(plan, "baseline")).encode())

            with patch.object(window, "private_path", side_effect=lambda path: path), \
                    patch.object(approval, "private_path", side_effect=lambda path: path), \
                    patch.object(window, "execute") as execute, patch.object(window.os, "umask"), \
                    patch.object(window.subprocess, "run", side_effect=run_command) as run, \
                    patch("sys.stderr"), patch("sys.stdout", new_callable=StringIO) as output:
                self.assertEqual(window.main(argv), 0)
                self.assertEqual(output.getvalue().splitlines(), list(window.STAGES))
                run.assert_not_called()

                argv += ["--runner", str(runner), "--journal", str(root / "journal"), "--execute"]
                self.assertEqual(window.main(argv), 2)
                execute.assert_not_called()
                with patch.object(approval.time, "time", return_value=100):
                    self.assertEqual(window.main([*argv, "--approval", str(approval_path)]), 0)
                    execute.assert_called_once()
                    invoke = execute.call_args.args[-1]
                    window.require_observations("baseline", invoke("baseline"), plan)
                run.assert_called_once()

    def test_execute_requires_current_approval_for_exact_plan_and_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = root / "runner"
            runner.write_bytes(b"private runner")
            plan = window_plan() | {"runnerSha256": hashlib.sha256(runner.read_bytes()).hexdigest()}
            plan_path, approval_path = write_window(root, plan)
            argv = ["--plan", str(plan_path), "--runner", str(runner), "--journal", str(root / "journal")]
            with patch.object(window, "private_path", side_effect=lambda path: path), \
                    patch.object(approval, "private_path", side_effect=lambda path: path), \
                    patch.object(window, "execute") as execute, patch.object(window.os, "umask"), \
                    patch("sys.stderr"), patch("sys.stdout"):
                self.assertEqual(window.main(argv), 0)
                self.assertEqual(window.main([*argv, "--execute"]), 2)
                argv += ["--execute", "--approval", str(approval_path)]
                for now, changes in ((99, {}), (200, {}), (100, {"planSha256": "0" * 64}),
                                     (100, {"operation": "resume"}), (100, {"opensAt": True})):
                    with self.subTest(now=now, changes=changes), patch.object(approval.time, "time", return_value=now):
                        write_window(root, plan, **changes)
                        self.assertEqual(window.main(argv), 2)
                execute.assert_not_called()
                write_window(root, plan)
                with patch.object(approval.time, "time", return_value=100):
                    self.assertEqual(window.main(argv), 0)
                execute.assert_called_once()

    def test_rehearsal_commands_fence_before_rollback_and_check_runtime_evidence(self):
        for failure in (None, "wrong-writer", "wrong-db", "missing-network-fence", "missing-db-fence",
                        "different-claim-analysis", "fallback", "wrong-image", "legacy-lifetime"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                runner = root / "runner"
                runner.write_bytes(b"private owner adapter")
                plan = window_plan() | {"runnerSha256": hashlib.sha256(runner.read_bytes()).hexdigest()}
                plan_path, approval_path = write_window(root, plan)
                rehearsal = window.Rehearsal(plan, plan_path, runner, approval_path, "rollback")
                state = SimpleNamespace(phase="predecessor", closed=set(), fenced=False, drained=False)
                owner_stages = []

                def command(argv, *, input, timeout, **kwargs):
                    self.assertEqual(timeout, 100)
                    stdout = b""
                    if argv[0] == "psql":
                        self.assertIn("service=fixture", argv)
                        self.assertIn("system_identifier=12345", argv)
                        self.assertIn("database_oid=6789", argv)
                        self.assertTrue(input.startswith(window.WRITER_IDENTITY.encode()))
                        self.assertIn(b"pg_is_in_recovery()", input)
                        stdout = b"1\n"
                        if b"CREATE TRIGGER" in input:
                            self.assertTrue(state.drained)
                            self.assertEqual(state.closed, {"gateway", "authorization"})
                            self.assertIn((window.SQL / "fence-mcp.sql").read_text().encode(), input)
                            if failure == "wrong-db":
                                return SimpleNamespace(returncode=3, stdout=b"")
                            state.fenced = failure != "missing-db-fence"
                            stdout += b"1\n"
                        if b"FROM pg_catalog.pg_trigger" in input:
                            stdout += b"t\n" if state.fenced else b"f\n"
                    elif argv[0] == "docker":
                        self.assertIn("{{if .State.Running}}{{.Image}}{{end}}", argv)
                        image = plan[state.phase][argv[-1]]
                        if failure == "wrong-image" and "rollback" in owner_stages:
                            image = plan["candidate"][argv[-1]]
                        stdout = (image + "\n").encode()
                    elif argv[0] == runner:
                        stage = argv[1]
                        owner_stages.append(stage)
                        if stage == "install-candidate":
                            state.phase = "candidate"
                        elif stage == "drain":
                            state.drained = True
                        elif stage == "rollback":
                            self.assertTrue(state.fenced and state.drained)
                            self.assertEqual(state.closed, {"gateway", "authorization"})
                            self.assertEqual(owner_stages[-2], "read-fences")
                            state.phase = "predecessor"
                        probes = {key: value for key, value in window.EXPECTATIONS.get(stage, {}).items()
                                  if key not in {"bootNetworkFence", "liveNetworkFence", "mcpWriterFence",
                                                 "legacyDelegationMaxSeconds"}}
                        if stage in ("baseline", "candidate", "predecessor"):
                            probes["legacyDelegationLifetimesSeconds"] = {
                                "iam": 58, "gateway": 61 if failure == "legacy-lifetime" else 60,
                            }
                        if stage in window.IMAGE_PHASES:
                            probes["runtimeWriters"] = {"fixture/mcp": {
                                "systemIdentifier": "54321" if failure == "wrong-writer" else "12345",
                                "databaseOid": "6789",
                            }}
                        if stage in {"read-fences", "predecessor"}:
                            del probes["interactiveFallbacks"], probes["oldWorkerAndLegacyClaimDenied"]
                            probes["batchClaimTrials"] = {
                                "worker": {"analysisId": "test-batch", "outcome": "DENIED"},
                                "legacy": {"analysisId": "other" if failure == "different-claim-analysis"
                                           else "test-batch", "outcome": "DENIED"},
                                "interactiveDispatches": 1 if failure == "fallback" else 0,
                            }
                        stdout = json.dumps(probes).encode()
                    else:
                        self.assertEqual(argv[2], "tools.analysis_mandate_deploy.firewall")
                        action, role = argv[3:5]
                        if action == "close":
                            self.assertEqual(argv[-4:], ["--plan", str(plan_path), "--approval", str(approval_path)])
                            if failure != "missing-network-fence" or role != "authorization":
                                state.closed.add(role)
                        if role in state.closed:
                            stdout = b"D104_NETWORK_FENCED\n"
                    return SimpleNamespace(returncode=0, stdout=stdout)

                with patch.object(window.subprocess, "run", side_effect=command), \
                        patch.object(window, "private_path", side_effect=lambda path: path), \
                        patch.object(approval, "private_path", side_effect=lambda path: path), \
                        patch.object(approval.time, "time", return_value=100), \
                        tempfile.TemporaryFile(mode="w+", encoding="ascii") as journal:
                    if failure:
                        with self.assertRaises(ValueError):
                            window.run_window(journal, plan, rehearsal)
                    else:
                        window.run_window(journal, plan, rehearsal)
                    journal.seek(0)
                    records = journal.read()
                if failure in (None, "wrong-image"):
                    self.assertIn("rollback STARTED", records)
                else:
                    self.assertNotIn("rollback STARTED", records)
                self.assertEqual(records.endswith("predecessor VERIFIED\n"), failure is None)


if __name__ == "__main__":
    unittest.main()
