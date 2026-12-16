"""Offline direct release, original preimage and LOCAL listener."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tests.test_csv_v2_options import AUTH, export, local_export, local_m8, proposed
from tests.test_csv_v2_switches import select
from tools.analysis_mandate_deploy import profile as m8
from tools.analysis_mandate_deploy.activation_check import RUN_ENV
from tools.module_release import config_delta, contract, install_operation, operation, reviewed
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


def environment(module, state):
    return [csv.environment(k) + "=" + v for k, v in state[module].items()]


def after_policy():
    """Move only the clock of the compiler past policyUntil."""
    return patch.object(csv, "datetime", **{"now.return_value": datetime(2100, 1, 1, tzinfo=timezone.utc)})


def predecessor(module, fragment, env):
    """Smallest observed frame and site policy accepted by create_projection."""
    entry = dict(fragment, module=module, bindRoots=["/srv/example"], networks={},
                 ci={"imageId": "sha256:" + "0"*64}, migration={},
                 inbox="/opt/ouf-a2/inbox", journal="/opt/ouf-a2/journal", dockerSocket="/run/docker.sock",
                 envAllowlist=list(fragment["csvV2"]["expected"]))
    old = dict(Config=dict(Env=env, Cmd=[], Entrypoint=[]), NetworkSettings=dict(Networks={}),
               Mounts=[], HostConfig={})
    return entry, old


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

    def test_collective_comparison(self):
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
            self.assertEqual(csv.pre_apply(data, phase, proposed(plan, phase)), proposed(plan, phase))
            missing = deepcopy(data)
            del missing["owners"]["csvGatewayPeer"]
            with self.assertRaisesRegex(csv.Mismatch, "owners.csvGatewayPeer"):
                profile.csv_delivery(missing, phase, proposed(plan, phase))
        with self.assertRaisesRegex(csv.Mismatch, "phase"):
            csv.pre_apply(dict(data, direct=False), "direct", proposed(plan, "direct"))

    def test_pending_still_blocks_only_forward_phases(self):
        data = direct_export()
        plan = csv.prepare(data)
        active = {phase: profile.csv_delivery(data, phase, proposed(plan, phase))["mcp"]
                  for phase in ("activate", "direct")}
        env = [k + "=" + v for k, v in data["properties"]["mcp"].items()]
        contract_data = dict(csv.load(csv.PROFILE), pending={"future": "review"})
        with patch.object(csv, "load", side_effect=lambda _: deepcopy(contract_data)), \
                patch.object(csv, "PIN", csv.H(contract_data)):
            for phase in ("activate", "direct"):
                with self.assertRaisesRegex(csv.Mismatch, "future"):
                    profile.csv_delivery(data, phase, proposed(plan, phase))
                with self.assertRaisesRegex(contract.Held, "CSV_PROFILE"):
                    reviewed.check_csv_projection(dict(active[phase], module="mcp"), {"Env": env}, {})
            for phase in ("install", "rollback", "restore"):
                csv.pre_apply(data, phase, proposed(plan, phase))

    def test_release_projection_round_trip(self):
        data = direct_export()
        plan = csv.prepare(data)
        self.assertEqual(plan["pending"], {})
        for path in (("install", "activate", "rollback"), ("direct", "restore")):
            original = {m: {csv.environment(k): v for k, v in data["before"][m].items()}
                        for m in ("mcp", "udp", "ingestion", "onboarding")}
            state = deepcopy(original)
            for phase in path:
                delivery = profile.csv_delivery(data, phase, proposed(plan, phase))
                for module in state:
                    with self.subTest(module=module, phase=phase):
                        entry = dict(delivery[module], module=module)
                        state[module] = apply_delta(state[module], entry["configDelta"]["env"])
                        request = {"Env": [k + "=" + v for k, v in state[module].items()]}
                        self.assertEqual(entry["csvV2"]["export"], csv.H(data))
                        reviewed.check_csv_projection(entry, request, {})
                        if phase in ("activate", "direct"):
                            self.assertEqual(state[module], {csv.environment(k): v
                                             for k, v in data["properties"][module].items()})
                if phase == "install":
                    original = deepcopy(state)
            self.assertEqual(state, original)

    def test_active_proof_recomputed_from_export(self):
        data = direct_export()
        plan = csv.prepare(data)
        for phase in ("activate", "direct"):
            delivery = profile.csv_delivery(data, phase, proposed(plan, phase))
            request = {"Env": [k + "=" + v for k, v in data["properties"]["mcp"].items()]}
            for change in ("export", "phase", "delta", "expected", "source", "omitted", "extra"):
                entry = dict(deepcopy(delivery["mcp"]), module="mcp")
                proof = entry["csvV2"]
                delta = entry["configDelta"]
                if change == "export":
                    proof["export"] = csv.H(dict(data, direct=False))
                elif change == "phase":
                    proof["phase"] = "direct" if phase == "activate" else "activate"
                elif change == "delta":
                    delta["env"][0]["before"] = "drift"
                    proof["delta"] = contract.digest(delta)
                elif change == "expected":
                    del proof["expected"][RUN_ENV]
                elif change == "source":
                    del proof["source"]["properties"]["udp"][csv.SWITCH_GROUPS["localKey"]["udp"]]
                    proof["export"] = csv.H(proof["source"])
                elif change == "omitted":
                    del proof["source"]
                else:
                    delta["aliases"] = {"other": ["other"]}
                with self.subTest(phase=phase, change=change), self.assertRaises(contract.Held):
                    reviewed.check_csv_projection(entry, request, {})

    def test_default_activation_cannot_be_relabelled_as_off(self):
        data = export()
        delivery = profile.csv_delivery(data, "activate", proposed(csv.prepare(data), "activate"))
        for module in csv.A2_MODULES:
            entry = dict(delivery[module], module=module)
            req = {"Env": [csv.environment(k) + "=" + v for k, v in data["properties"][module].items()]}
            reviewed.check_csv_projection(entry, req, {})
            for switches in csv.SWITCH_GROUPS.values():
                if module in switches:
                    key = csv.environment(switches[module])
                    self.assertNotIn(key, entry["csvV2"]["expected"])
                    with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + key):
                        reviewed.check_csv_projection(entry, req, {"Env": [key + "=true"]})
            del entry["csvV2"]["source"]
            for phase in ("install", "rollback"):
                entry["csvV2"]["phase"] = phase
                with self.subTest(module=module, phase=phase), self.assertRaises(contract.Held):
                    reviewed.check_csv_projection(entry, req, {})

    def test_local_effective_and_undeclared_settings(self):
        data = direct_export()
        delivery = profile.csv_delivery(data, "direct", proposed(csv.prepare(data), "direct"))
        entry = dict(delivery["onboarding"], module="onboarding")
        env = [csv.environment(k) + "=" + v for k, v in data["properties"]["onboarding"].items()]
        for key in ("local.tenant", "local.other", "rights-uri", "local.probe"):
            override = "SPRING_APPLICATION_JSON=" + json.dumps({AUTH + key: "unexpected"})
            with self.subTest(key=key), self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/"):
                reviewed.check_csv_projection(entry, {"Env": env + [override]}, {})

    def test_isolated_executor_rechecks_the_private_fragment(self):
        data = direct_export()
        delivery = profile.csv_delivery(data, "direct", proposed(csv.prepare(data), "direct"))
        entry = dict(delivery["onboarding"], module="onboarding")
        request = {"Env": [csv.environment(k) + "=" + v for k, v in data["properties"]["onboarding"].items()]}
        sources = runpy.run_path(str(csv.ROOT / "scripts/install-ouf-a2.py"))["library_sources"]
        with tempfile.TemporaryDirectory() as tmp:
            for dest, source in sources():
                if dest.startswith(("module_release/", "row_model_profiles/")):
                    path = Path(tmp) / dest
                    path.parent.mkdir(exist_ok=True)
                    path.write_bytes((csv.ROOT / source).read_bytes())
            code = ("import sys,json; sys.path.insert(0,sys.argv[1]); "
                    "from module_release.reviewed import check_csv_projection; "
                    "check_csv_projection(*json.load(sys.stdin))")
            for root in (tmp, csv.ROOT / "tools"):
                subprocess.run([sys.executable, "-I", "-B", "-c", code, str(root)],
                               input=json.dumps([entry, request, {}]), text=True, check=True)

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
            with self.assertRaisesRegex(contract.Held, "CSV_DELTA_CHANGED"):
                reviewed.check_csv_projection(entry, {"Env": restored}, {})

    def test_direct_cannot_be_relabelled_as_restore(self):
        data = dict(local_export(), direct=True, mcpReplicas=inventory(DISABLED))
        data["before"]["mcp"][RUN_ENV] = "false"
        plan = csv.prepare(data)
        delta = {"env": plan["modules"]["mcp"]["direct"], "directories": []}
        active = data["properties"]["mcp"]
        forged = dict(module="mcp", configDelta=delta,
                      csvV2=dict(module="mcp", phase="restore", mode="apply", source=data, export=csv.H(data), expected=active,
                                 delta=contract.digest(delta), retained=[]))
        request = {"Env": [k + "=" + v for k, v in active.items()]}
        with self.assertRaisesRegex(contract.Held, "CSV_(PROFILE|DELTA_CHANGED)"):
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


class ReviewedFindings(unittest.TestCase):
    """Review of task 153: every fragment is rebuilt from the approved export."""

    def setUp(self):
        self.data = direct_export()
        self.plan = csv.prepare(self.data)

    def deliver(self, phase):
        return profile.csv_delivery(self.data, phase, proposed(self.plan, phase))

    def test_off_phase_cannot_omit_a_switch(self):
        switches = {RUN_ENV.replace("RUN", "ROW_MODEL"), RUN_ENV.replace("RUN", "ROW_MODEL_V2")}
        active = environment("mcp", self.data["properties"])
        for phase in ("install", "rollback", "restore"):
            entry = dict(deepcopy(self.deliver(phase)["mcp"]), module="mcp")
            proof, delta = entry["csvV2"], entry["configDelta"]
            delta["env"] = [r for r in delta["env"] if r["name"] not in switches]
            for key in switches:
                del proof["expected"][key]
            proof["delta"] = contract.digest(delta)
            state = active if phase != "install" else [
                *environment("mcp", self.data["before"]), *(k + "=true" for k in sorted(switches))]
            request = {"Env": config_delta.changed_env(state, delta["env"], state)}
            self.assertTrue(switches <= {e.removesuffix("=true") for e in request["Env"]})
            with self.subTest(phase=phase), self.assertRaisesRegex(contract.Held, "CSV_DELTA_CHANGED"):
                reviewed.check_csv_projection(entry, request, {})
            # Restoring only the delta does not hide the incomplete expectations.
            entry["configDelta"] = self.deliver(phase)["mcp"]["configDelta"]
            proof["delta"] = contract.digest(entry["configDelta"])
            request = {"Env": active}
            with self.subTest(phase=phase, part="expected"), self.assertRaisesRegex(contract.Held, "CSV_PROFILE"):
                reviewed.check_csv_projection(entry, request, {})

    def test_inverse_phases_are_not_interchangeable(self):
        active = environment("mcp", self.data["properties"])
        for phase, other in (("rollback", "restore"), ("restore", "rollback")):
            entry = dict(self.deliver(phase)["mcp"], module="mcp")
            request = {"Env": config_delta.changed_env(active, entry["configDelta"]["env"], active)}
            reviewed.check_csv_projection(entry, request, {})
            entry["csvV2"]["phase"] = other
            with self.subTest(phase=phase), self.assertRaisesRegex(contract.Held, "CSV_DELTA_CHANGED"):
                reviewed.check_csv_projection(entry, request, {})

    def test_image_update_retains_the_active_configuration(self):
        self.enterContext(after_policy())  # The configured policy may expire while the module is in service.
        for phase in ("activate", "direct"):
            delivery = profile.csv_retention(self.data, phase)
            self.assertEqual(set(delivery), set(csv.A2_MODULES))
            for module, fragment in delivery.items():
                with self.subTest(phase=phase, module=module):
                    self.assertNotIn("configDelta", fragment)
                    active = environment(module, self.data["properties"])
                    entry, old = predecessor(module, fragment, active)
                    if module in self.data["directories"]:
                        with self.assertRaisesRegex(contract.Held, "DIRECTORY_MOUNT_CHANGED"):
                            operation.create_projection(entry, old, {})
                        old = config_delta.expected_after(old, {"directories": self.data["directories"][module]})
                    request = operation.create_projection(entry, old, {})
                    self.assertEqual(request["Env"], active)
                    # Retention proves an already active predecessor. It can never be an activation.
                    for env in (environment(module, self.data["before"]), active[1:]):
                        inactive = deepcopy(old)
                        inactive["Config"]["Env"] = env
                        with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/"):
                            operation.create_projection(entry, inactive, {"Env": active})
                    for mode in ("apply", "other"):
                        relabelled = dict(entry, csvV2=dict(fragment["csvV2"], mode=mode))
                        with self.assertRaisesRegex(contract.Held, "CSV_(PROFILE|DELTA_CHANGED)"):
                            operation.create_projection(relabelled, old, {})
                    with self.assertRaisesRegex(contract.Held, "CSV_PREDECESSOR_REQUIRED"):
                        reviewed.check_csv_projection(entry, request, {})

    def test_applied_delta_cannot_be_relabelled_as_retained(self):
        for phase in ("activate", "direct"):
            fragment = deepcopy(self.deliver(phase)["mcp"])
            fragment["csvV2"]["mode"] = "retain"
            entry, old = predecessor("mcp", fragment, environment("mcp", self.data["before"]))
            with self.assertRaisesRegex(contract.Held, "CSV_DELTA_CHANGED"):
                reviewed.check_csv_projection(entry, {"Env": old["Config"]["Env"]}, {}, old=old)

    def test_policy_expiry_after_approval(self):
        compiled = {phase: self.deliver(phase) for phase in ("activate", "direct")}
        with after_policy():
            for phase, delivery in compiled.items():
                for module in csv.A2_MODULES:
                    entry = dict(delivery[module], module=module)
                    request = {"Env": environment(module, self.data["properties"])}
                    reviewed.check_csv_projection(entry, request, {})
                    with self.assertRaisesRegex(contract.Held, "CSV_ADMISSION"):
                        reviewed.check_csv_admission(entry)
            for phase in ("install", "activate", "direct"):
                with self.assertRaisesRegex(csv.Mismatch, "OUF_ONB_ROW_CONTROL_ROUTES_FILE"):
                    self.deliver(phase)
            for phase in ("rollback", "restore"):
                delivery = self.deliver(phase)
                for module in csv.A2_MODULES:
                    entry = dict(delivery[module], module=module)
                    active = environment(module, self.data["properties"])
                    request = {"Env": config_delta.changed_env(active, entry["configDelta"]["env"], active)}
                    reviewed.check_csv_projection(entry, request, {})
                    reviewed.check_csv_admission(entry)
        for delivery in compiled.values():
            reviewed.check_csv_admission(dict(delivery["mcp"], module="mcp"))

    def test_expired_forward_profile_stops_at_plan(self):
        entry = dict(self.deliver("direct")["mcp"], module="mcp")
        with after_policy():
            result = operation.plan(entry)  # No runtime. The check precedes every Docker read.
        self.assertEqual((result["status"], result["reason"]), ("HELD", "CSV_ADMISSION"))

    def test_expired_install_profile_stops_at_first_plan_only(self):
        entry = dict(self.deliver("install")["mcp"], module="mcp")
        self.assertEqual(entry["csvV2"]["mode"], "apply")
        with after_policy(), patch.object(install_operation, "_plan", return_value={"status": "REACHED"}) as inner:
            self.assertEqual(install_operation.plan(entry), {"status": "HELD", "reason": "CSV_ADMISSION"})
            inner.assert_not_called()
            self.assertEqual(install_operation.plan(entry, resume="a" * 64), {"status": "REACHED"})

    def test_source_is_private_in_every_phase(self):
        deliveries = {phase: self.deliver(phase) for phase in csv.PHASES}
        deliveries["retain"] = profile.csv_retention(self.data, "direct")
        for phase, delivery in deliveries.items():
            for module in csv.A2_MODULES:
                with self.subTest(phase=phase, module=module):
                    self.assertEqual(delivery[module]["csvV2"]["source"], self.data)
                    # Even alone, the proof selects keyed fingerprints for all public bindings.
                    self.assertTrue(contract.private_profile({"csvV2": {"source": self.data}}))
                    self.assertTrue(contract.private_profile(dict(csvV2=delivery[module]["csvV2"])))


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
        self.assertEqual(result["pending"], {})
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
