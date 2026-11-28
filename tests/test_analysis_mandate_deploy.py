import base64
import copy
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.analysis_mandate_deploy import firewall, pki, profile, rollback_window as window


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
        self.assertEqual(gw["startKeyEnv"], self.config["references"]["startKeyEnv"])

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

            def nft(*args, data=None):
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
                    firewall.fence("close", "gateway", vals, link, fragment, loader)
            self.assertEqual(fragment.read_bytes(), closed)
            self.assertEqual([args[0] for args in args_seen], ["--check", "--file"])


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
        "contract": window.CONTRACT, "installation": "test-window",
        "databaseFixtureSha256": "a" * 64, "runnerSha256": "b" * 64,
        "predecessor": images("before"), "candidate": images("after"),
    }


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

        def invoke(runner, path, stage, pin):
            stages.append(stage)
            result = observations(plan, stage)
            if fail and fail[0] == stage:
                result.update(fail[1])
            return result

        with tempfile.TemporaryFile(mode="w+", encoding="ascii") as journal:
            if fail:
                with self.assertRaises(ValueError):
                    window.run_window(journal, plan, None, None, invoke, phases)
            else:
                window.run_window(journal, plan, None, None, invoke, phases)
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


if __name__ == "__main__":
    unittest.main()
