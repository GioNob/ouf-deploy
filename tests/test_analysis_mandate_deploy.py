import base64
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
from io import StringIO
from ipaddress import ip_address
import json
from pathlib import Path
from subprocess import TimeoutExpired
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.analysis_mandate_deploy import activation_check, approval, firewall, pki, profile, readiness_acl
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
        for name, peer, destination in (("gateway", addr(1), addr(2)), ("authorization", addr(2), addr(3))):
            link = links[name]
            active = profile.acl(name, link, vals["installationId"], False)
            closed = profile.acl(name, link, vals["installationId"], True)
            self.assertIn(f'iifname "{link.interface}" ip saddr {{ {peer} }} return', active)
            self.assertNotIn("saddr", closed)
            for mode in (active, closed):
                self.assertEqual(mode.count(f"ip daddr {destination} tcp dport {link.port}"), 3)
                self.assertIn(f"ip daddr {destination} tcp dport {link.port} counter drop", mode)
                self.assertNotIn("flush ruleset", mode)

    def test_readiness_opens_only_authorization_with_batch_opt_in_off(self):
        self.assertIs(self.config["batchOptIn"], False)
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        reference = root / "profile.json"
        reference.write_text(json.dumps(self.config), encoding="utf-8")
        ready = root / "readiness.nft"
        auth = root / "authorization.nft"
        gateway = root / "gateway.nft"
        args = ["--profile", str(reference)]
        self.addCleanup(profile.os.umask, profile.os.umask(0o077))
        # Exercise the private writer while substituting the POSIX custody check.
        with patch.dict(readiness_acl.os.environ, self.env), patch.object(pki, "private_path", return_value=root):
            self.assertEqual(readiness_acl.main([*args, "--output", str(ready)]), 0)
            for name, output in (("authorization", auth), ("gateway", gateway)):
                self.assertEqual(profile.main([*args, name + "-acl", "--output", str(output)]), 0)

        installed = self.env[self.config["references"]["installationId"]]
        auth_table = profile.table_name("authorization", installed)
        gateway_table = profile.table_name("gateway", installed)
        admission = f'    iifname "edge-b" ip saddr {{ {addr(2)} }} return\n'
        ready_rules = ready.read_text(encoding="utf-8")
        self.assertIn(admission, ready_rules)
        self.assertIn(f"table inet {auth_table} {{", ready_rules)
        self.assertNotIn(gateway_table, ready_rules)
        self.assertEqual(ready_rules.replace(admission, ""), auth.read_text(encoding="utf-8"))
        gateway_rules = gateway.read_text(encoding="utf-8")
        self.assertIn(f"table inet {gateway_table} {{", gateway_rules)
        self.assertNotIn("saddr", gateway_rules)


class ActivationCheckTests(unittest.TestCase):
    def setUp(self):
        from contextlib import nullcontext

        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.authority = {"dispatchEnabled": False}
        self.env = ["FIXTURE_SECRET=redact-me", "OUF_ANALYSIS_RUN_ENABLED=false"]
        self.plan = {"profileSha256": "f" * 64, "nodes": {"lab": {}}}
        self.rows = {"lab": {key: "a" * 64 for key in absence.SHA_FIELDS} | {
            "startupAuthority": False, "mcp": {}, "authority": {},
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

    def context(self, plan, approval, path):
        profile.signing.validate_references(profile.load(path), profile.CONTRACT, profile.NAMES)
        return self.plan

    def inputs(self, *, authority=(), mcp_envs=None, reference=None):
        path = self.put("profile.json", fixture()[0] if reference is None else reference)
        args = ["--profile", str(path), "--plan", "plan", "--approval", "approval"]
        row = self.rows["lab"]
        row["mcp"].clear()
        row["authority"].clear()
        for index, env in enumerate([self.env] if mcp_envs is None else mcp_envs, start=1):
            cid = f"{index:064x}"
            path = self.put(f"mcp-{index}.json", [{"Id": cid, "Config": {"Env": env}}])
            row["mcp"][cid] = inventory.digest(env)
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
        self.assertEqual(self.check([*args, "--before-open"]), (0, ["D104_FINAL_LIVE_CHECK_OK"], []))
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

    def test_final_live_check_denies_unreadable_node(self):
        args = self.receipt_args(self.inputs())
        self.observe.side_effect = OSError("redact-me")
        self.held([*args, "--before-open"], "ACTIVATION_INPUT_UNPROVEN")


class GateSqlTests(unittest.TestCase):
    def test_reads_catalog_identity_state_and_counts_in_read_only_transaction(self):
        sql = (ROOT / "ops/d104/read-new-analyses-gate.sql").read_text(encoding="utf-8")
        sql = "\n".join(line.partition("--")[0] for line in sql.splitlines())
        self.assertTrue(sql.strip().startswith("BEGIN READ ONLY;"))
        self.assertTrue(sql.strip().endswith("COMMIT;"))
        self.assertNotRegex(sql, r"(?i)\b(INSERT|UPDATE|DELETE|ALTER|DROP|TRUNCATE|CREATE)\b")
        self.assertNotRegex(sql, r"(?i)\b(FROM|JOIN)\s+ouf_mcp\.")
        for condition in ("c.relname = 'd104_preexisting_batch'", "p.proname = 'd104_require_new_analysis'",
                          "p.pronargs = 0", "p.prosecdef", "f.oid = t.tgfoid", "c.relname = 'analysis_batch_mandate'",
                          "t.tgname = 'd104_new_analysis'", "t.tgenabled = 'A'", "t.tgtype = 7",
                          "NOT pg_catalog.pg_is_in_recovery()", "AS d104_new_analyses_gate",
                          "table_count = 1 AND function_count = 1 AND trigger_count = 1"):
            self.assertIn(condition, sql)


class FirewallTests(unittest.TestCase):
    def receipt(self, table, link):
        drop = [{"counter": {"packets": 8, "bytes": 12}}, {"drop": None}]
        chain = {"name": "peers"}
        result = [{"table": {"name": table, "family": "inet"}}, {"chain": chain},
                  {"rule": {"chain": "peers", "expr": drop}}]
        for name in ("input", "forward", "output"):
            target = [firewall.match("ip", "daddr", str(link.destination)),
                      firewall.match("tcp", "dport", link.port)]
            target += drop if name == "output" else [{"jump": {"target": "peers"}}]
            result += [{"chain": {"name": name, "hook": name, "type": "filter", "prio": -5, "policy": "accept"}},
                       {"rule": {"chain": name, "expr": target}}]
        return {"nftables": result}

    def test_readback_rejects_missing_or_modified_rules(self):
        config, env = fixture()
        vals, links = profile.resolve(config, env)
        link = links["gateway"]
        table = profile.table_name("gateway", vals["installationId"])
        receipt = self.receipt(table, link)
        firewall.check_live(table, link, receipt)
        for mutate in (
            lambda r: r["nftables"].pop(),
            lambda r: r["nftables"][2]["rule"]["expr"].insert(0, {"return": None}),
            lambda r: r["nftables"][4]["rule"]["expr"][1]["match"].update(right=999),
        ):
            bad = copy.deepcopy(receipt)
            mutate(bad)
            with self.assertRaises(ValueError):
                firewall.check_live(table, link, bad)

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
        table = profile.table_name("gateway", vals["installationId"])
        live = SimpleNamespace(returncode=0, stdout=json.dumps(self.receipt(table, link)).encode())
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
                ), patch.object(firewall.subprocess, "run", side_effect=[success, result, live]) as run:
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
        live = json.dumps(self.receipt(table, link)).encode()
        locker = SimpleNamespace(LOCK_SH=1, LOCK_EX=2, flock=lambda *_: None)
        with tempfile.TemporaryDirectory() as directory:
            fragment = Path(directory) / "allowed.nft"
            lock = fragment.with_name(".allowed.nft.lock")
            loader = Path(directory) / "boot.nft"
            loader.write_text(f'include "{fragment}"', encoding="utf-8")
            fragment.write_bytes(closed)
            with patch.dict(sys.modules, {"fcntl": locker}), patch.object(
                firewall, "private_path", side_effect=lambda path, **kwargs: path,
            ), patch.object(firewall, "nft", return_value=live) as nft, patch.object(locker, "flock") as flock:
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
            self.assertEqual(calls, [("--json", "list", "table", "inet", table)] * 2)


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
