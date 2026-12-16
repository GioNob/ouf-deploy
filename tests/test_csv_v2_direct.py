"""Offline direct release, original preimage and LOCAL listener."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from tests.test_csv_v2_options import AUTH, local_export, local_m8, proposed
from tests.test_csv_v2_switches import select
from tools.analysis_mandate_deploy import profile as m8
from tools.analysis_mandate_deploy.activation_check import RUN_ENV
from tools.module_release import config_delta, contract, reviewed
from tools.row_model_profiles import csv_v2 as csv, profile


DISABLED = [RUN_ENV + "=false"]


def inventory(*replicas):
    observed = {str(i): entries for i, entries in enumerate(replicas)}
    return {"expected": list(observed), "observed": observed}


def direct_export():
    data = select(local_export(), csv.SWITCH_GROUPS)
    data["before"]["mcp"][RUN_ENV] = "false"
    return dict(data, direct=True, mcpReplicas=inventory(DISABLED.copy(), DISABLED.copy()))


def matching_listener(data):
    config, env = local_m8()
    refs = config["references"]
    gateway = data["properties"]["gateway"]
    auth = data["properties"]["onboarding"]
    for key in ("installationId", "issuer", "audience", "workload"):
        env[refs[key]] = gateway[key]
    for key in ("mcpCertSha256", "humanRelayCertSha256"):
        env[refs[key]] = gateway["listen." + key]
    for key, prop in (("thsClient", "ths-client"), ("authorizationGatewayCertSha256", "gateway-cert-sha256"),
                      ("local.tenant", "local.tenant")):
        env[refs[key]] = auth[AUTH + prop]
    env[refs["authorizationServerSslBundle"]] = auth["server.ssl.bundle"]
    values, _ = m8.resolve(config, env)
    data["properties"]["mcp"].update(m8.mcp(values, True))
    data["owners"].update(batch=values["gatewayUrl"], listen=values["mcpStateListen"],
                          stateLeaf=values["mcpStateGatewayCertSha256"])
    return config, env


def apply_delta(state, rows):
    entries = [key + "=" + value for key, value in state.items()]
    result = config_delta.changed_env(entries, rows, entries)
    return dict(entry.split("=", 1) for entry in result)


class DirectRelease(unittest.TestCase):
    def test_round_trip_all_modules(self):
        data = direct_export()
        original = deepcopy(data)
        plan = csv.prepare(data)
        legacy = csv.prepare({k: v for k, v in data.items() if k not in ("direct", "mcpReplicas")})
        self.assertEqual(len(plan["modules"]), 6)
        self.assertEqual(plan["pending"], legacy["pending"])
        self.assertEqual(plan["mcpPlan"]["phases"], ["direct"])
        for module, phases in plan["modules"].items():
            for name, rows in legacy["modules"][module].items():
                self.assertEqual(phases[name], rows)
            before = data["before"][module]
            active = apply_delta(before, phases["direct"])
            self.assertEqual(active, data["properties"][module])
            self.assertEqual(apply_delta(active, phases["restore"]), before)
            self.assertEqual(apply_delta(active, phases["rollback"]), apply_delta(before, phases["install"]))
        self.assertEqual(data, original)

    def test_collective_comparison_and_approval(self):
        data = direct_export()
        plan = csv.prepare(data)
        for phase in ("direct", "restore"):
            rows = proposed(plan, phase)
            csv.compare(data, phase, rows)
            for module in rows:
                partial = rows.copy()
                del partial[module]
                with self.assertRaisesRegex(csv.Mismatch, "delta." + module):
                    csv.pre_apply(data, phase, partial)
                wrong = deepcopy(rows)
                wrong[module][0]["before"] = "drift"
                with self.assertRaises(csv.Mismatch) as failure:
                    csv.pre_apply(data, phase, wrong)
                self.assertEqual(str(failure.exception), rows[module][0]["name"])
        for phase in ("activate", "direct"):
            with self.assertRaisesRegex(csv.Mismatch, "csv-execution-v2"):
                profile.csv_delivery(data, phase, proposed(plan, phase))
        with self.assertRaisesRegex(csv.Mismatch, "phase"):
            csv.pre_apply(dict(data, direct=False), "direct", proposed(plan, "direct"))

    def test_return_projection_and_forged_forward(self):
        data = direct_export()
        plan = csv.prepare(data)
        delivery = profile.csv_delivery(data, "restore", proposed(plan, "restore"))
        for module in ("mcp", "udp", "ingestion", "onboarding"):
            entry = dict(delivery[module], module=module)
            env = [csv.environment(k) + "=" + v for k, v in data["properties"][module].items()]
            restored = config_delta.changed_env(env, entry["configDelta"]["env"], env)
            self.assertCountEqual(restored, [csv.environment(k) + "=" + v
                                             for k, v in data["before"][module].items()])
            reviewed.check_csv_projection(entry, {"Env": restored}, {})
            entry["csvV2"]["phase"] = "direct"
            with self.assertRaisesRegex(contract.Held, "CSV_EXECUTION_APPROVAL_REQUIRED"):
                reviewed.check_csv_projection(entry, {"Env": restored}, {})

    def test_direct_cannot_be_relabelled_as_restore(self):
        data = dict(local_export(), direct=True, mcpReplicas=inventory(DISABLED))
        data["before"]["mcp"][RUN_ENV] = "false"
        plan = csv.prepare(data)
        delta = {"env": plan["modules"]["mcp"]["direct"], "directories": []}
        active = data["properties"]["mcp"]
        forged = dict(module="mcp", configDelta=delta,
                      csvV2=dict(module="mcp", phase="restore", export=csv.H(data), expected=active,
                                 delta=contract.digest(delta), retained=[]))
        request = {"Env": [k + "=" + v for k, v in active.items()]}
        with self.assertRaisesRegex(contract.Held, "CSV_EXECUTION_APPROVAL_REQUIRED"):
            reviewed.check_csv_projection(forged, request, {})

    def test_mcp_two_steps(self):
        data = direct_export()
        direct = proposed(csv.prepare(data), "direct")
        for replicas, reason in (
            ([], "MCP_REPLICA"), ([DISABLED, []], "MCP_RUN"), ([DISABLED, [RUN_ENV + "=true"]], "MCP_RUN"),
            ([DISABLED, DISABLED * 2], "MCP_RUN"), ([DISABLED, [RUN_ENV]], "MCP_RUN"),
            ([DISABLED, DISABLED + [m8.MCP_PREFIX + "STATE_LISTEN="]], "MCP_BATCH"),
        ):
            candidate = dict(data, mcpReplicas=inventory(*replicas))
            plan = csv.prepare(candidate)
            self.assertEqual(plan["mcpPlan"]["phases"], ["install", "activate"])
            self.assertIn(reason, plan["mcpPlan"]["reason"])
            self.assertNotIn("direct", plan["modules"]["mcp"])
            self.assertNotIn("restore", plan["modules"]["mcp"])
            self.assertIn("direct", plan["modules"]["udp"])
            with self.assertRaisesRegex(csv.Mismatch, reason):
                csv.pre_apply(candidate, "direct", direct)
        del data["before"]["mcp"][RUN_ENV]
        self.assertIn("MCP_RUN", csv.prepare(data)["mcpPlan"]["reason"])
        del data["mcpReplicas"]
        self.assertNotIn("direct", csv.prepare(data)["modules"]["mcp"])

    def test_replica_coverage(self):
        data = direct_export()
        for expected in (["0"], ["0", "0", "1"], ["0", "1", "2"]):
            data["mcpReplicas"]["expected"] = expected
            plan = csv.prepare(data)
            self.assertEqual(plan["mcpPlan"]["reason"], "MCP_REPLICA_COVERAGE")
            self.assertNotIn("direct", plan["modules"]["mcp"])

    def test_opt_in_only(self):
        data = local_export()
        self.assertEqual(csv.prepare(dict(data, direct=False)), csv.prepare(data))
        for invalid in ("true", 1, None):
            with self.assertRaisesRegex(csv.Mismatch, "direct"):
                csv.prepare(dict(data, direct=invalid))
        with self.assertRaises(csv.Mismatch):
            csv.prepare(dict(data, mcpReplicas=inventory(DISABLED)))


class LocalListener(unittest.TestCase):
    def setUp(self):
        self.data = direct_export()
        self.config, self.env = matching_listener(self.data)
        self.rows = proposed(csv.prepare(self.data), "direct")

    def preview(self):
        return profile.csv_gateway_preview(self.data, "direct", self.rows, self.config, self.env)

    def test_single_delivery(self):
        values, links = m8.resolve(self.config, self.env)
        expected = m8.gateway(values, links["gateway"])
        result = self.preview()
        self.assertEqual(result["listener"], dict(expected, rowModelEnabled=True, rowModelV2Enabled=True))
        self.assertIs(result["listener"]["rowModelV2Enabled"], True)
        self.assertNotIn("rights", result["listener"])
        self.assertIs(type(result["listener"]["localClock"]["maxErrorMs"]), int)
        self.assertEqual(result["bundle"]["--analysis-batch-contract"], expected["contract"])
        self.assertEqual(result["bundle"]["--include-analysis-batch-start"], "true")
        self.assertEqual(result["bundle"]["--csv-local-key"], "true")
        self.assertEqual(result["bundle"]["OUF_GATEWAY_INCLUDE_ROW_MODEL_V2"], "true")
        self.assertNotIn("rowModelEnabled", result["bundle"])
        self.assertEqual(set(result["pending"]), {"lot-run", "csv-execution-v2"})
        self.assertFalse(self.config["batchOptIn"])
        del self.rows["udp"]
        with self.assertRaisesRegex(csv.Mismatch, "delta.udp"):
            self.preview()

    def test_listener_drift(self):
        values, links = m8.resolve(self.config, self.env)
        listener = m8.gateway(values, links["gateway"])
        for change in (dict(contract="v2"), dict(clockSkewMs=999), dict(localClock={}),
                       dict(localClock=dict(m8.local.CLOCK, maxErrorMs="1000")),
                       dict(workload="other"), dict(rights={}), dict(issuer="other"),
                       dict(listen=dict(listener["listen"], mcpCertSha256="0"*64))):
            with self.subTest(field=next(iter(change))), patch.object(m8, "gateway", return_value=listener | change):
                with self.assertRaises(csv.Mismatch):
                    self.preview()

    def test_signature(self):
        refs = self.config["references"]
        self.env[refs["startKeyFile"]] = self.env[refs["bindingKeyFile"]]
        with self.assertRaises(csv.Mismatch):
            self.preview()
        del refs["startKeyFile"]
        refs["startKeyEnv"] = "OTHER"
        with self.assertRaises(csv.Mismatch):
            self.preview()
        refs["startKeyEnv"] = self.data["properties"]["gateway"]["gateway.analysisStartKeyEnv"]
        self.assertEqual(self.preview()["listener"]["startKeyEnv"], refs["startKeyEnv"])

    def assert_signing_collision(self, key, kind, value):
        data, config, env = deepcopy((self.data, self.config, self.env))
        refs = config["references"]
        if kind == "File":
            env[refs[key + "File"]] = value
        else:
            del refs[key + "File"]
            refs[key + "Env"] = value
            prop = {"startKey": "gateway.analysisStartKeyEnv",
                    "semanticReadKey": "gateway.semanticReadOwnerKeyEnv",
                    "semanticDiscoveryKey": "gateway.semanticDiscoveryOwnerKeyEnv"}.get(key)
            if prop:
                for side in ("before", "properties"):
                    data[side]["gateway"][prop] = value
        plan = csv.prepare(data)
        for phase in ("direct", "activate"):
            with self.subTest(key=key, kind=kind, phase=phase, value=value):
                with self.assertRaisesRegex(csv.Mismatch, "gateway.signing"):
                    profile.csv_gateway_preview(data, phase, proposed(plan, phase), config, env)

    def test_signing_file_cannot_use_listener_profile(self):
        path = self.data["properties"]["gateway"]["OUF_ANALYSIS_BATCH_PROFILE"]
        for key in m8.SIGNING_KEYS:
            self.assert_signing_collision(key, "File", path)

    def test_signing_env_cannot_use_listener_profile(self):
        for key in m8.SIGNING_KEYS:
            self.assert_signing_collision(key, "Env", "OUF_ANALYSIS_BATCH_PROFILE")

    def test_signing_references_are_exclusive_across_delivery(self):
        props = self.data["properties"]
        self.assert_signing_collision("startKey", "File", props["semantic"]["OUF_SEM_ROW_MODEL_CSV_KEY_FILE"])
        self.assert_signing_collision("startKey", "Env", "OUF_GATEWAY_INCLUDE_ROW_MODEL")
        self.assert_signing_collision("startKey", "Env", props["gateway"]["gateway.udpReadOwnerKeyEnv"])
        self.assert_signing_collision("bindingKey", "Env", props["gateway"]["gateway.analysisStartKeyEnv"])

    def test_signing_env_cannot_use_a_retained_switch(self):
        switch = csv.SWITCH_GROUPS["localKey"]["mcp"]
        self.data.pop("localKey")
        for module, key in csv.SWITCH_GROUPS["localKey"].items():
            self.data["properties"][module].pop(key, None)
        self.data["before"]["mcp"][switch] = "false"
        self.assert_signing_collision("bindingKey", "Env", switch)

    def test_opaque_identity_is_not_a_path(self):
        # Convention 53: a tenant is opaque, even when it looks like a path.
        listener = {"startKeyFile": "/ente/trieste"}
        for module in ("onboarding", "semantic", "ingestion", "udp"):
            for key, (_, rule) in csv.load(csv.PROFILE)["modules"][module].items():
                if rule == "@tenant":
                    self.data["properties"][module][key] = "/ente/trieste"
        profile._check_signing_references(self.data, {}, listener)
        self.data["properties"]["semantic"]["OUF_SEM_ROW_MODEL_CSV_KEY_FILE"] = "/ente/trieste"
        with self.assertRaisesRegex(csv.Mismatch, "gateway.signing"):
            profile._check_signing_references(self.data, {}, listener)

    def test_owner_signing_mismatch(self):
        refs = self.config["references"]
        del refs["semanticReadKeyFile"]
        refs["semanticReadKeyEnv"] = "OTHER"
        with self.assertRaisesRegex(csv.Mismatch, "gateway.semanticReadOwnerKeyEnv"):
            self.preview()

    def test_legacy_activation_candidate_and_peer_mismatch(self):
        plan = csv.prepare(self.data)
        activated = proposed(plan, "activate")
        self.assertEqual(profile.csv_gateway_preview(self.data, "activate", activated, self.config, self.env),
                         self.preview())
        self.env[self.config["references"]["local.freshness-ms"]] = "9000"
        with self.assertRaisesRegex(csv.Mismatch, "local.freshness-ms"):
            self.preview()
