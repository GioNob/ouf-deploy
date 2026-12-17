"""No site material. Exercise the exact exported example and all three views."""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.row_model_profiles import H, load, csv_v2 as csv, selection, profile
from tools.module_release import reviewed, config_delta, contract, operation


class DynamicCSV(unittest.TestCase):
    def setUp(self):
        self.data = load(csv.PROFILE.with_name("csv-v2.example.json"))
        self.props = self.data["properties"]
        self.now = datetime(2026, 12, 15, tzinfo=timezone.utc)

    def prepare(self):
        return csv.prepare(self.data, synthetic=True, now=self.now)

    def test_inverse(self):
        plan = self.prepare()
        self.assertEqual(plan["pending"], {})
        for mod, phases in plan["modules"].items():
            old = self.data["before"][mod].copy()
            def apply(phase):
                for row in phases[phase]:
                    name = row["name"]
                    self.assertEqual(old.get(name), row["before"])
                    if row["after"] is None:
                        del old[name]
                    else:
                        old[name] = row["after"]
            apply("install")
            off = old.copy()
            for name, (stage, _) in load(csv.PROFILE)["modules"][mod].items():
                if stage == "switch":
                    self.assertEqual(old[name], "false")
                if stage == "activate":
                    self.assertNotIn(name, old)
            if mod == "mcp":
                self.assertEqual(old["OUF_ANALYSIS_RUN_ENABLED"], "false")
                self.assertFalse(any(k.startswith("MCP_ANALYSIS_BATCH_") for k in old))
            apply("activate")
            self.assertEqual(old, self.props[mod])
            apply("rollback")
            self.assertEqual(old, off)
        self.assertEqual(selection.csv_selection(None, None), {})

    def test_ingestion_projection(self):
        expected = sorted("""
            ouf.onboarding.lot-candidate.read ouf.udp.lot.ingestion.head.read
            ouf.onboarding.lot-grant.request ouf.onboarding.ingestion-decision.read
            ouf.authorization.ingestion-decision.read ouf.onboarding.configuration.read
            ouf.onboarding.mapping-evidence.read ouf.internal.object-storage.read
            datalake.write udp.candidate.write ouf.udp.lot-outcome.write ouf.onboarding.lot-outcome.write
        """.split())
        account = self.data["credentials"]["ingestion"]
        key = csv.I + "csv-token-directory"
        props = self.props["ingestion"]
        self.assertEqual(props.get(key), account["csvDirectory"])
        self.assertEqual(props[csv.I + "csv-partition-key"], "part-0")
        self.assertEqual(account["tokens"], [dict(scope=s, file=props[key] + "/" + s) for s in expected])
        self.assertEqual(self.data["scopes"]["ingestion"], expected)
        for directory in (account["apiDirectory"], "/run/not-mounted", "relative"):
            props[key] = directory
            with self.assertRaisesRegex(csv.Mismatch, key):
                self.prepare()
        props[key] = account["csvDirectory"]
        account["tokens"].pop()
        with self.assertRaisesRegex(csv.Mismatch, "credentials.ingestion.tokens"):
            self.prepare()

    def test_data_plane_peers(self):
        key = "ouf.onboarding.row-control.csv-gateway-cert-sha256"
        self.assertEqual(csv.environment(key), "OUF_ONB_ROW_CONTROL_CSV_GATEWAY_CERT_SHA256")
        props = self.props["onboarding"]
        pin = props[key]
        self.assertRegex(pin, "^[0-9a-f]{64}$")
        m8 = props["ouf.authorization.analysis-mandate.gateway-cert-sha256"]
        self.assertNotEqual(pin, m8)
        for value in ("sha256:" + pin, pin[:-1], "A"*64, m8):
            props[key] = value
            with self.assertRaisesRegex(csv.Mismatch, key):
                self.prepare()
        self.data["owners"]["csvGatewayPeer"] = m8
        with self.assertRaisesRegex(csv.Mismatch, "owners.csvGatewayPeer"):
            self.prepare()

    def test_udp_owner(self):
        udp = self.props["udp"]
        self.assertFalse(any("periodic-" in k and "certificate" in k for k in udp))
        key = "ouf.udp.execution.gateway-certificate-sha256"
        self.assertEqual(udp[key], "sha256:" + self.data["owners"]["udpGatewayPeer"])
        udp[key] = self.data["owners"]["udpGatewayPeer"]
        with self.assertRaisesRegex(csv.Mismatch, key):
            self.prepare()

    def test_opaque_tenant(self):
        for tenant in ("ente-esempio", "a@b", "x"*256, "00000000-0000-4000-8000-000000000001"):
            self.data = json.loads(json.dumps(self.data).replace(self.data["owners"]["tenant"], tenant))
            self.prepare()
        for invalid in ("", "a b", "a\tb", "x"*257):
            self.data["owners"]["tenant"] = invalid
            with self.assertRaisesRegex(csv.Mismatch, "owners.tenant"):
                self.prepare()

    def test_delegated_scopes(self):
        pin = "ouf.onboarding.row-model.pin.read"
        preview = "ouf.managed-source.preview"
        human = self.data["scopes"]["human"]
        self.assertIn(preview, human)
        self.assertNotIn(pin, human)
        for side, routes in self.data["routes"].items():
            delegated = self.data["delegatedScopes"][side]
            for name in ("pin", "source", "read", "reconcile", "propose"):
                scope = routes[name][4]
                if name in ("pin", "source"):
                    self.assertEqual(scope, pin)
                expected = preview if name in ("pin", "source") else scope
                self.assertEqual(delegated[name], expected)
                delegated[name] = pin
                with self.assertRaisesRegex(csv.Mismatch, "delegatedScopes." + side):
                    self.prepare()
                delegated[name] = expected
        human.remove(preview)
        with self.assertRaisesRegex(csv.Mismatch, "scopes.human"):
            self.prepare()

    def test_gateway_iam(self):
        for module, name, ref in (
            ("mcp", "MCP_CSV_GATEWAY_AUDIENCE", "audience"),
            ("gateway", "gateway.requiredAudience", "audience"),
            ("gateway", "gateway.issuerUrl", "issuer"),
            ("gateway", "gateway.publicApiHost", "publicGateway"),
            ("gateway", "gateway.rowModel.semanticOriginUrl", "semanticOrigin"),
            ("onboarding", "OUF_IAM_AUDIENCE", "audience"),
            ("onboarding", "OUF_IAM_ISSUER", "issuer"),
            ("onboarding", "ouf.authorization.delegation.workload", "mcp"),
        ):
            props = self.props[module]
            self.assertEqual(props.get(name), self.data["owners"][ref])
            props[name] = "different"
            with self.assertRaisesRegex(csv.Mismatch, name):
                self.prepare()
            props[name] = self.data["owners"][ref]

    def test_signed_batch_and_adoption(self):
        gateway = self.props["gateway"]
        semantic = self.props["semantic"]
        for flag in ("OUF_GATEWAY_INCLUDE_ROW_MODEL", "OUF_GATEWAY_INCLUDE_ROW_MODEL_V2",
                     "OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE"):
            self.assertEqual(gateway.get(flag), "true")
        for field in ("issuer", "audience"):
            self.assertEqual(gateway[field], self.data["owners"][field])
            self.assertEqual(semantic["OUF_SEMANTIC_PROPOSAL_RECEIPT_" + field.upper()], gateway[field])
        self.assertEqual(self.props["onboarding"]["ouf.authorization.analysis-mandate.issuer"], gateway["issuer"])
        self.assertEqual(semantic["OUF_SEMANTIC_PROPOSAL_RECEIPT_WORKLOAD"], gateway["workload"])
        prop = "OUF_SEMANTIC_PROPOSAL_RECEIPT_KEY_FILE"
        semantic[prop] = self.data["before"]["semantic"][prop] = semantic["OUF_SEMANTIC_DELEGATION_KEY_FILE"]
        with self.assertRaisesRegex(csv.Mismatch, prop):
            self.prepare()

    def test_shared_gateway_inputs_survive_rollback(self):
        plan = self.prepare()["modules"]["gateway"]
        for phase in ("activate", "rollback"):
            changes = {r["name"] for r in plan[phase]}
            self.assertFalse(any(k.endswith("KeyEnv") for k in changes))

    def test_missing_module_property(self):
        for module, key in (
            ("mcp", "MCP_CSV_GATEWAY_AUDIENCE"),
            ("gateway", "OUF_GATEWAY_INCLUDE_ROW_MODEL"),
            ("onboarding", "ouf.onboarding.row-control.csv-gateway-cert-sha256"),
            ("semantic", "OUF_SEMANTIC_PROPOSAL_RECEIPT_KEY_FILE"),
            ("ingestion", csv.I + "csv-token-directory"),
            ("ingestion", csv.I + "csv-partition-key"),
            ("udp", "ouf.udp.execution.gateway-certificate-sha256"),
        ):
            value = self.props[module].pop(key)
            with self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                self.prepare()
            self.props[module][key] = value

    def test_gateway_read_timeout(self):
        key = "gateway.sourceApi.readTimeoutSeconds"
        gateway = self.props["gateway"]
        gateway.pop(key, None)
        with self.subTest(value=None), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
            self.prepare()
        for value in ("0", "-1", "1.5", "2147483648"):
            gateway[key] = value
            with self.subTest(value=value), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                self.prepare()
        gateway[key] = "1"
        self.prepare()

    def test_gateway_key_names(self):
        gateway = self.props["gateway"]
        for key in ("analysisStartKeyEnv", "sourceApi.onboardingReceiptKeyEnv", "sourceRevisionOwnerKeyEnv",
                    "semanticReadOwnerKeyEnv", "semanticDiscoveryOwnerKeyEnv", "semanticProposalOwnerKeyEnv",
                    "udpReadOwnerKeyEnv"):
            name = "gateway." + key
            value = gateway[name]
            gateway[name] = self.data["before"]["gateway"][name] = gateway["gateway.delegationKeyEnv"]
            with self.assertRaisesRegex(csv.Mismatch, name):
                self.prepare()
            gateway[name] = self.data["before"]["gateway"][name] = value

    def test_documented_inputs(self):
        doc = (csv.ROOT / "docs/OUF_CSV_V2_CONFIG.md").read_text(encoding="utf-8")
        rows = [line.split(" | ") for line in doc.split("## Matrice delle proprietà")[1].splitlines()
                if line.startswith("| `")]
        expected = [(m, k, stage) for m, fields in load(csv.PROFILE)["modules"].items()
                    for k, (stage, _) in fields.items()]
        expected.extend(("onboarding", "ouf.authorization.row-control.revocation-" + suffix,
                         "prerequisito revoche IAM") for suffix in ("client", "scope", "gateway-sha256"))
        self.assertCountEqual([(row[1], row[0][3:-1], row[3]) for row in rows], expected)

    def test_closed_and_redacted(self):
        self.prepare()
        for module, props in self.props.items():
            for key, value in list(props.items()):
                with self.subTest(key=key):
                    props[key] = "private marker"
                    with self.assertRaises(csv.Mismatch) as error:
                        self.prepare()
                    self.assertEqual(str(error.exception), key)
                    props[key] = value
        for key in ("sourceId", "OUF_ANALYSIS_ROW_MODEL_V2_UNITS", "OUF_ANALYSIS_TABLE_CATALOG_HASH",
                    "ouf.ingestion.mapping-bundle.publication-checksums"):
            self.props["mcp"][key] = "never print"
            with self.assertRaisesRegex(csv.Mismatch, "^mcp$"):
                self.prepare()
            del self.props["mcp"][key]

    def test_coherence(self):
        for module, key, value in (
            ("udp", "OUF_UDP_TENANT_ID", "different"),
            ("onboarding", csv.O + "ASSESS_TOKEN_FILE", "/run/scopes/other"),
            ("ingestion", "ouf.ingestion.activation.token-file", "/run/lot/other"),
            ("gateway", "listen.mcpCertSha256", "5"*64),
            ("semantic", "OUF_SEMANTIC_DISCOVERY_DELEGATION_WORKLOAD", "other"),
            ("udp", "ouf.udp.mapping-reader", "other"),
            ("onboarding", csv.O + "UDP_READERS", "wrong"),
            ("onboarding", csv.O + "CSV_ELIGIBLE_FROM", "2030-01-01T00:00:00Z"),
            ("ingestion", csv.I + "token-directory", "/data/journal"),
            ("ingestion", csv.I + "gateway-certificate-sha256", "sha256:" + "0"*64),
            ("gateway", "gateway.rowModel.clientCertSha256.udp", "1"*64),
            ("gateway", "iam.workloadClients.mcpServer", "different"),
            ("mcp", "OUF_ANALYSIS_RUN_ENABLED", "true"),
            ("semantic", "OUF_SEM_ROW_MODEL_ATTEST_URI", "https://<gateway>/other"),
        ):
            old = self.props[module][key]
            self.props[module][key] = value
            with self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                self.prepare()
            self.props[module][key] = old

    def test_mapping_reader_on_every_udp_instance(self):
        key = "ouf.udp.mapping-reader"
        module = self.props["udp"]
        old = module.pop(key)
        with self.assertRaisesRegex(csv.Mismatch, re.escape("udp." + key)):
            self.prepare()
        module[key] = old
        replicas = self.data["udpReplicas"]
        self.assertIn(replicas["search"], replicas["expected"])
        self.assertGreater(len(replicas["expected"]), 1)
        self.prepare()
        for name in replicas["expected"]:
            for value in (None, "", "other"):
                with self.subTest(name=name, value=value), patch.dict(replicas["mappingReader"], {name: value}), \
                        self.assertRaisesRegex(csv.Mismatch, "^" + re.escape(key) + "$"):
                    self.prepare()
            reader = {k: v for k, v in replicas["mappingReader"].items() if k != name}
            with patch.dict(replicas, mappingReader=reader), self.assertRaisesRegex(csv.Mismatch, "^udpReplicas$"):
                self.prepare()
        for changed in (dict(expected=[]), dict(expected=replicas["expected"] * 2), dict(search="undeclared"),
                        dict(search=None), dict(mappingReader=None)):
            with self.subTest(changed=changed), patch.dict(replicas, changed), \
                    self.assertRaisesRegex(csv.Mismatch, "^udpReplicas$"):
                self.prepare()

    def test_udp_instances_are_required_to_switch_on_but_not_to_return(self):
        from tests.test_csv_v2_direct import direct_export
        data = direct_export()
        del data["udpReplicas"]
        for phase in csv.FORWARD:
            with self.subTest(phase=phase), self.assertRaisesRegex(csv.Mismatch, "^udpReplicas$"):
                csv.plan_phase(data, phase, admit=True)
            csv.plan_phase(data, phase, admit=False)  # An already approved fragment stays reproducible.
        for phase in ("install", *csv.INVERSE):
            csv.plan_phase(data, phase, admit=phase == "install")

    def test_independent_routes_and_scopes(self):
        for side, routes in self.data["routes"].items():
            for i, field in enumerate(("caller", "receiver", "method", "path", "scope")):
                old = routes["source"][i]
                routes["source"][i] = "unexpected"
                with self.assertRaisesRegex(csv.Mismatch, side + ".source." + field):
                    self.prepare()
                routes["source"][i] = old
        for rows in self.data["routes"].values():
            rows["pin"][4] = "same.bad.scope"
        with self.assertRaisesRegex(csv.Mismatch, "pin.scope"):
            self.prepare()
        self.setUp()
        original_picker = self.data["owners"]["picker"]
        self.data["owners"]["picker"] += "other"
        with self.assertRaisesRegex(csv.Mismatch, "owners.picker"):
            self.prepare()
        self.data["owners"]["picker"] = original_picker
        self.data["scopes"]["ingestion"].pop()
        with self.assertRaisesRegex(csv.Mismatch, "scopes.ingestion"):
            self.prepare()

    def test_identity_exports(self):
        for role, identity in self.data["identities"].items():
            for field, value in list(identity.items()):
                identity[field] = "private marker"
                with self.assertRaises(csv.Mismatch) as error:
                    self.prepare()
                self.assertEqual(str(error.exception), "identities." + role + "." + field)
                identity[field] = value

    def test_gate(self):
        with self.assertRaises(csv.Mismatch):
            csv.prepare(self.data)  # synthetic placeholders cannot reach pre_apply
        self.data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        phases = csv.prepare(self.data, now=self.now)["modules"]
        for phase in ("install", "rollback", "activate"):
            proposed = {m: rows[phase] for m, rows in phases.items()}
            self.assertEqual(csv.pre_apply(self.data, phase, proposed, now=self.now), proposed)
            proposed["mcp"][0]["after"] = "tamper"
            with self.assertRaises(csv.Mismatch):
                csv.pre_apply(self.data, phase, proposed, now=self.now)

    def test_private_projection_bound_to_request(self):
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        plans = csv.prepare(data, now=self.now)["modules"]
        install = {module: plan["install"] for module, plan in plans.items()}
        delivery = profile.csv_delivery(data, "install", install, now=self.now)
        for module in ("ingestion", "onboarding", "udp", "mcp"):
            fragment = delivery[module]
            entry = dict(fragment, module=module, bindRoots=["/srv/example"], networks={},
                         inbox="/opt/ouf-a2/inbox", journal="/opt/ouf-a2/journal", dockerSocket="/run/docker.sock",
                         envAllowlist=[r["name"] for r in fragment["configDelta"]["env"]])
            delta = config_delta.validate_delta(entry["configDelta"], entry, module)
            old = [csv.environment(k) + "=" + v for k, v in data["before"][module].items()]
            req = {"Env": config_delta.changed_env(old, delta["env"], old)}
            reviewed.check_csv_projection(entry, req, {})
            first = delta["env"][0]["name"]
            req["Env"] = [s for s in req["Env"] if not s.startswith(first + "=")]
            with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + first):
                reviewed.check_csv_projection(entry, req, {})
            delta["env"][0]["after"] = "true"
            if delta["env"][0]["before"] is None:
                delta["env"][0]["before"] = "drift"
            with self.assertRaisesRegex(contract.Held, "CSV_DELTA_CHANGED"):
                reviewed.check_csv_projection(entry, req, {})

    def test_activation_and_inverse_fit_release_grammar(self):
        # Check both directions against the release grammar.
        plans = self.prepare()["modules"]
        for module in ("ingestion", "onboarding", "udp", "mcp"):
            for phase in ("activate", "rollback"):
                env = [dict(row, name=csv.environment(row["name"])) for row in plans[module][phase]]
                policy = dict(module=module, bindRoots=["/srv/example"], networks={},
                              inbox="/opt/ouf-a2/inbox", journal="/opt/ouf-a2/journal", dockerSocket="/run/docker.sock",
                              envAllowlist=[r["name"] for r in env])
                mounts = [dict(Type="bind", Destination=r["after"], RW=False) for r in env
                          if r["name"].endswith("_FILE") and (r["after"] or "").startswith("/materials/")]
                delta = dict(env=env, directories=self.data["directories"].get(module, []))
                config_delta.validate_delta(delta, policy, module, predecessor_mounts=mounts)

    def compose(self, data):
        plans = csv.prepare(data, now=self.now)["modules"]
        install = {m: rows["install"] for m, rows in plans.items()}
        return profile.csv_delivery(data, "install", install, now=self.now), install

    def baseline(self, module, data, delivery):
        fragment = delivery[module]
        entry = dict(fragment, module=module, bindRoots=["/srv/example"], networks={},
                     ci={"imageId": "sha256:" + "0"*64}, migration={},
                     inbox="/opt/ouf-a2/inbox", journal="/opt/ouf-a2/journal", dockerSocket="/run/docker.sock",
                     envAllowlist=list(fragment["csvV2"]["expected"]))
        env = [csv.environment(k) + "=" + v for k, v in data["before"][module].items()]
        old = dict(Config=dict(Env=env, Cmd=[], Entrypoint=[]), NetworkSettings=dict(Networks={}),
                   Mounts=[], HostConfig={})
        return entry, old

    def test_repeat_off_and_allow_image_only(self):
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        first, install = self.compose(data)
        for mod, changes in install.items():
            data["before"][mod].update({r["name"]: r["after"] for r in changes})
        again, repeated = self.compose(data)
        self.assertFalse(any(repeated.values()))
        self.assertEqual(again["gateway"], [])
        self.assertEqual(again["semantic"], [])
        for mod in ("mcp", "udp", "ingestion", "onboarding"):
            entry, old = self.baseline(mod, data, again)
            self.assertNotIn("configDelta", entry)
            self.assertEqual(first[mod]["csvV2"]["expected"], entry["csvV2"]["expected"])
            with self.assertRaisesRegex(config_delta.SpecHeld, "EMPTY_DELTA"):
                config_delta.validate_delta(dict(env=[], directories=[]), entry, mod)
            if mod in data["directories"]:
                with self.assertRaisesRegex(contract.Held, "DIRECTORY_MOUNT_CHANGED"):
                    operation.create_projection(entry, old, {})
                old = config_delta.expected_after(old, {"directories": data["directories"][mod]})
            request = operation.create_projection(entry, old, {})
            self.assertEqual(request["Image"], entry["ci"]["imageId"])
            self.assertEqual(request["Env"], old["Config"]["Env"])
            if mod == "mcp":
                self.assertNotIn(reviewed.OWNER_LABEL, request.get("Labels", {}))
                with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/MCP_GATEWAY_PRIVATE_ENDPOINT"):
                    operation.create_projection(entry, old, {"Env": ["MCP_GATEWAY_PRIVATE_ENDPOINT=https://other"]})

    def test_complete_site_create(self):
        from tests.test_csv_v2_direct import apply_delta, direct_export, proposed

        data = direct_export()
        plan = csv.prepare(data)
        for phase in ("activate", "direct"):
            delivery = profile.csv_delivery(data, phase, proposed(plan, phase))
            for module in csv.A2_MODULES:
                with self.subTest(phase=phase, module=module):
                    entry, old = self.baseline(module, data, delivery)
                    if phase == "activate":
                        off = apply_delta(data["before"][module], plan["modules"][module]["install"])
                        old["Config"]["Env"] = [csv.environment(k) + "=" + v for k, v in off.items()]
                    old["Mounts"] = [
                        dict(Type="bind", Destination=r["after"], Source=r["after"],
                             RW=False, Mode="ro", Propagation="rprivate")
                        for r in entry["configDelta"]["env"]
                        if r["name"].endswith("_FILE") and r["after"].startswith("/materials/")
                    ]
                    request = operation.create_projection(entry, old, {})
                    self.assertCountEqual(request["Env"], [csv.environment(k) + "=" + v
                                                           for k, v in data["properties"][module].items()])

    def test_relabelled_install_cannot_enter_create(self):
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        entry, old = self.baseline("udp", data, self.compose(data)[0])
        entry["csvV2"]["phase"] = "activate"
        with self.assertRaisesRegex(contract.Held, "CSV_DELTA_CHANGED"):
            operation.create_projection(entry, old, {})

    def test_spring_effective_create(self):
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        delivery, _ = self.compose(data)
        for module, name, prop in (
            ("udp", "OUF_UDP_DEFERRED_VISIBILITY_ENABLED", "ouf.udp.deferred-visibility.enabled"),
            ("ingestion", csv.environment(csv.I + "enabled"), "ouf.ingestion.mapping-bundle.enabled"),
            ("onboarding", csv.O + "V2_ENABLED", "ouf.onboarding.rowModel.v2Enabled"),
            ("onboarding", "OUF_MANAGEDFILEPICKER_INTERNALNETWORK", "ouf.managed-file-picker.internal-network"),
        ):
            with self.subTest(module=module, prop=prop):
                entry, old = self.baseline(module, data, delivery)
                record = True
                for part in reversed(prop.split(".")):
                    record = {part: record}
                override = "SPRING_APPLICATION_JSON=" + json.dumps(record)
                for item in (override, "JAVA_TOOL_OPTIONS=-D" + prop + "=true",
                             "SPRING_APPLICATION_JSON=" + json.dumps({prop: True})):
                    with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + name):
                        reviewed.request(entry, old, {"Env": [item]})
                old["Config"]["Env"].append(override)
                with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + name):
                    reviewed.request(entry, old, {})
                launch = ["java", "-jar", "/app/application.jar"]
                old["Config"].update(Entrypoint=contract.ENTRY, Cmd=launch)
                off = "--" + prop + "=false"
                for key in ("JAVA_OPTS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
                    with self.subTest(key=key), self.assertRaisesRegex(contract.Held, name):
                        operation.create_projection(entry, old, {"Env": [key + "=" + off]})
                old["Config"]["Env"].append("JAVA_OPTS=" + off)
                with self.assertRaisesRegex(contract.Held, name):
                    operation.create_projection(entry, old, {})
                old["Config"]["Cmd"] = launch + [off]
                operation.create_projection(entry, old, {})
                old["Config"]["Cmd"] = launch + ["--" + prop + "=true"]
                with self.assertRaisesRegex(contract.Held, name):
                    reviewed.request(entry, old, {})
        for module, key, prop in (
            ("udp", "OUF_UDP_TENANT_ID", "ouf.udp.lake.tenant-id"),
            ("onboarding", "ouf.managed-file-picker.gateway-upload-url", "ouf.managed-file-picker.gatewayUploadUrl"),
            ("onboarding", "OUF_RUNTIME_PUBLICATIONS_TENANT_ID", "ouf.runtime-publications.tenant-id"),
        ):
            entry, old = self.baseline(module, data, delivery)
            value = data["before"][module][key]
            env = old["Config"]["Env"]
            env.remove(csv.environment(key) + "=" + value)
            env.append("SPRING_APPLICATION_JSON=" + json.dumps({prop: value}))
            reviewed.request(entry, old, {})
            env[-1] = "SPRING_APPLICATION_JSON=" + json.dumps({prop.replace(".", ""): value})
            with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + csv.environment(key)):
                reviewed.request(entry, old, {})
            env[-1] = 'SPRING_APPLICATION_JSON={"ouf":1,"ouf":2}'
            with self.assertRaisesRegex(contract.Held, "CSV_APPLICATION_JSON"):
                reviewed.request(entry, old, {})

    def test_java_opts_does_not_override_application_json_with_flyway(self):
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        entry, old = self.baseline("udp", data, self.compose(data)[0])
        prop = "ouf.udp.deferred-visibility.enabled"
        cfg = old["Config"]
        cfg.update(Entrypoint=contract.ENTRY, Cmd=["java", "-jar", "/app/udp.jar"])
        cfg["Env"].extend(["SPRING_APPLICATION_JSON=" + json.dumps({prop: True}),
                           "JAVA_OPTS=--" + prop + "=false", "DB_URL=jdbc:postgresql://db/fixture", "DB_USER=fixture"])
        binding = dict(effectiveDatasource="profile-env", urlEnv="DB_URL", userEnv="DB_USER", schema="fixture")
        operation.flyway.datasource(binding, cfg, predecessor=True)
        with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/OUF_UDP_DEFERRED_VISIBILITY_ENABLED"):
            operation.create_projection(entry, old, {})
        cfg["Cmd"].append("--" + prop + "=false")
        operation.create_projection(entry, old, {})

    def test_jvm_and_json_sources(self):
        prop = "ouf.udp.deferred-visibility.enabled"
        key = "OUF_UDP_DEFERRED_VISIBILITY_ENABLED"
        def effective(env, *args):
            config = dict(Entrypoint=contract.ENTRY, Cmd=["java", *args])
            return reviewed.spring_value(reviewed.spring_sources(env, config), key, "property")

        jar = ["-jar", "/app/udp.jar"]
        off = "-D" + prop + "=false"
        on = {key: "true"}
        self.assertEqual(effective(on, *jar, off), "true")
        self.assertEqual(effective(on, off, *jar), "false")
        self.assertEqual(effective(dict(on, JAVA_OPTS=off), *jar), "true")
        self.assertEqual(effective(dict(on, JDK_JAVA_OPTIONS=off), *jar), "false")
        raw = json.dumps({prop: False})
        self.assertEqual(effective(on, *jar, "-Dspring.application.json=" + raw), "true")
        self.assertEqual(effective(on, "-Dspring.application.json=" + raw, *jar), "false")
        self.assertEqual(effective(on, *jar, "--spring.application.json=" + raw), "false")
        self.assertEqual(effective(dict(on, JAVA_OPTS="--spring.application.json=" + raw), *jar), "true")

    def test_picker_binding(self):
        key = "ouf.managed-file-picker.internal-network"
        for origin, flag, valid in (("https://public", "false", True), ("http://localhost:9000", "false", True),
                                    ("http://ouf-apisix:9080", "true", True), ("http://ouf-apisix:9080", "false", False),
                                    ("http://ouf-apisix:9081", "true", False), ("http://public", "true", False)):
            url = origin + "/api/managed-sources/v1/files"
            self.data["owners"]["upload"] = url
            for field in ("before", "properties"):
                self.data[field]["onboarding"]["ouf.managed-file-picker.gateway-upload-url"] = url
            self.props["onboarding"][key] = flag
            if valid:
                self.assertIn(dict(name=key, before=None, after=flag), self.prepare()["modules"]["onboarding"]["install"])
            else:
                with self.assertRaises(csv.Mismatch):
                    self.prepare()

    def test_private_group(self):
        for key in csv.PRIVATE:
            value = self.props["mcp"].pop(key)
            with self.assertRaisesRegex(csv.Mismatch, key):
                self.prepare()
            self.props["mcp"][key] = value
        for key in csv.PRIVATE:
            del self.props["mcp"][key]
        self.prepare()

    def test_csv_credentials(self):
        api_scopes = {"ouf.udp.lot.authorization.decision", "ouf.ingestion.lot-distinct.read"}
        for role, account in self.data["credentials"].items():
            self.assertTrue(api_scopes.isdisjoint(t["scope"] for t in account["tokens"]))
            token = account["tokens"][0]
            for change in (dict(source_id=""), dict(sourceId=None), dict(scope="wrong"), dict(file="/other")):
                account["tokens"][0] = dict(token, **change)
                with self.assertRaisesRegex(csv.Mismatch, "credentials." + role):
                    self.prepare()
            account["tokens"][0] = token
            api = account["apiDirectory"]
            account["apiDirectory"] = account["csvDirectory"]
            with self.assertRaisesRegex(csv.Mismatch, "credentials." + role):
                self.prepare()
            account["apiDirectory"] = api
        self.data["grantCapabilities"]["content"] = self.data["routes"]["gateway"]["content"][4]
        with self.assertRaisesRegex(csv.Mismatch, "grantCapabilities.content"):
            self.prepare()

    def test_exchange(self):
        key = csv.I + "exchange-gateway-url"
        for side, rows in self.data["routes"].items():
            saved = rows["handoff-read"][5]
            rows["handoff-read"][5] = self.data["owners"]["host"]
            with self.assertRaisesRegex(csv.Mismatch, side + ".handoff-read.host"):
                self.prepare()
            rows["handoff-read"][5] = saved
        self.props["ingestion"][key] = self.props["ingestion"]["ouf.ingestion.activation.gateway-url"]
        with self.assertRaisesRegex(csv.Mismatch, key):
            self.prepare()

    def test_confirmations(self):
        for key, caller in (("candidate", "ingestion-or-udp"), ("run", "udp")):
            name = "lot-" + key
            row = [caller, "onboarding", "POST", "/api/internal/v1/onboarding/" + name + "s/resolve",
                   "ouf.onboarding." + name + ".read", self.data["owners"]["host"]]
            for side in self.data["routes"].values():
                self.assertEqual(side[name], row)
            for role in caller.split("-or-"):
                self.assertIn(row[4], self.data["scopes"][role])
                self.assertIn(row[4], [r["scope"] for r in self.data["credentials"][role]["tokens"]])
        self.assertNotIn("ouf.onboarding.lot-run.read", self.data["scopes"]["ingestion"])

    def test_control_routes(self):
        name = "OUF_ONB_ROW_CONTROL_ROUTES_FILE"
        control = self.data.get("rowControlRoutes")
        self.assertIsInstance(control, dict)
        self.assertEqual(control["path"], self.props["onboarding"][name])
        rows = control["document"]["routes"]
        self.assertEqual(len(rows), 14)
        self.assertEqual(sum(r["producer"] == "ONBOARDING" for r in rows), 10)
        self.prepare()
        for i, row in enumerate(rows):
            for key in row:
                with self.subTest(i=i, key=key):
                    rows[i] = dict(row, **{key: "private-marker"})
                    with self.assertRaisesRegex(csv.Mismatch, "^" + name + "$"):
                        self.prepare()
                    rows[i] = row
        for change in (rows[:-1], rows + [rows[0]], [dict(rows[0], extra=True), *rows[1:]],
                       [dict(rows[0], fetchScope="ouf.internal.object-storage.read"), *rows[1:]]):
            control["document"]["routes"] = change
            with self.assertRaisesRegex(csv.Mismatch, name):
                self.prepare()
        control["document"]["routes"] = rows[::-1]
        self.prepare()
        control["path"] = "/materials/other"
        with self.assertRaisesRegex(csv.Mismatch, name):
            self.prepare()

    def test_control_contract_125o(self):
        rows = self.data["rowControlRoutes"]["document"]["routes"]
        # Normalized wt-125o control example, independent of site identities and credentials.
        signature = sorted([r["producer"], r["recipient"], r["operation"], r["url"], r["scope"],
                            r.get("lookupUrl"), r.get("fetchScope")] for r in rows)
        self.assertEqual(H(signature), "sha256:3b50155f9150df836f17d23252dc6e4d3d008d22008944d897409bff29f282f5")
        expected = {
            ("ONBOARDING", "INGESTION_RUNTIME"): {"PREFLIGHT", "CHECK", "PUBLISH", "WITHDRAW"},
            ("ONBOARDING", "UDP"): {"CHECK", "PUBLISH", "WITHDRAW", "INSTALL", "INSTALLED", "HEAD"},
            ("AUTHORIZATION", "INGESTION_RUNTIME"): {"MAPPING_READ"},
            ("AUTHORIZATION", "UDP"): {"MAPPING_READ", "INSTALLED", "HEAD"},
        }
        self.assertEqual({(r["producer"], r["recipient"], r["operation"]) for r in rows},
                         {(p, d, op) for (p, d), operations in expected.items() for op in operations})
        for row in rows:
            self.assertEqual(row["sourceId"], "$CSV")
            self.assertTrue(row["url"].startswith("https://"))
            self.assertTrue(row["tokenFile"].startswith("/"))
            if "lookupUrl" in row:
                self.assertEqual(row["lookupUrl"], row["url"] + "/lookup")

    def test_control_credentials_and_policy(self):
        rows = self.data["rowControlRoutes"]["document"]["routes"]
        preflight = next(r for r in rows if r["operation"] == "PREFLIGHT")
        for key, value in (("tokenFile", "/run/scopes/source/" + preflight["scope"]),
                           ("sslBundle", self.data["owners"]["authorizationBundle"]),
                           ("gatewayCertificateSha256", "sha256:" + "1"*64),
                           ("policyUntil", "2026-12-15T00:00:00Z"),
                           ("policyUntil", "2030-01-01T00:00:00+00:00")):
            old = preflight[key]
            preflight[key] = value
            with self.assertRaisesRegex(csv.Mismatch, "ROUTES_FILE"):
                self.prepare()
            preflight[key] = old

    def test_control_api_separate(self):
        control = self.data.get("rowControlRoutes")
        self.assertIsInstance(control, dict)
        rows = control["document"]["routes"]
        csv_row = next(r for r in rows if r["operation"] == "CHECK")
        api = dict(csv_row, sourceId="source-1", tokenFile="/run/api-onboarding/source-1/check")
        rows.append(api)
        self.prepare()
        for change in (dict(tokenFile=csv_row["tokenFile"]), dict(sourceId="$OTHER"),
                       dict(lookupUrl=api["url"]), dict(url="http://bad"), dict(sourceId="")):
            rows[-1] = dict(api, **change)
            with self.assertRaisesRegex(csv.Mismatch, "ROUTES_FILE"):
                self.prepare()

    def test_public_token_outside_both_csv_directories(self):
        key = "ouf.onboarding.object-store.token-file"
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        _, install = self.compose(data)
        for role in ("onboarding", "authorization"):
            account = data["credentials"][role]
            token = (data["properties"]["onboarding"][csv.O + "CATALOG_TOKEN_FILE"]
                     if role == "onboarding" else account["tokens"][0]["file"])
            for value in (token, account["csvDirectory"] + "/nested/public"):
                data["before"]["onboarding"][key] = data["properties"]["onboarding"][key] = value
                with self.subTest(role=role, value=value, phase="prepare"), self.assertRaisesRegex(
                        csv.Mismatch, re.escape(key)):
                    csv.prepare(data, now=self.now)
                with self.subTest(role=role, value=value, phase="install"), self.assertRaisesRegex(
                        csv.Mismatch, re.escape(key)):
                    profile.csv_delivery(data, "install", install, now=self.now)

    def test_control_token_scope_collision(self):
        rows = self.data["rowControlRoutes"]["document"]["routes"]
        token = "/run/api-onboarding/source-1/token"
        for operation in ("CHECK", "PUBLISH"):
            row = next(r for r in rows if r["operation"] == operation)
            rows.append(dict(row, sourceId="source-1", tokenFile=token))
        with self.assertRaisesRegex(csv.Mismatch, "ROUTES_FILE"):
            self.prepare()
        rows[-1]["tokenFile"] = token + "-publish"
        self.prepare()
        key = "ouf.onboarding.object-store.token-file"
        self.props["onboarding"][key] = self.data["before"]["onboarding"][key] = token
        with self.assertRaises(csv.Mismatch):
            self.prepare()

    def test_credential_files_by_channel(self):
        for module, key, other in (
            ("mcp", "MCP_ANALYSIS_BATCH_STATE_KEY_FILE", "MCP_OIDC_CLIENT_SECRET_FILE"),
            ("semantic", "OUF_SEM_ROW_MODEL_CSV_KEY_FILE", "OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE"),
            ("onboarding", "ouf.authorization.delegation.key-file", csv.O + "ASSESS_TOKEN_FILE"),
            ("udp", "OUF_UDP_SEARCH_OWNER_KEY_FILE", "OUF_UDP_EXECUTION_TOKEN_FILE"),
        ):
            data = deepcopy(self.data)
            props = data["properties"][module]
            props[key] = props[other]
            if key in data["before"][module]:
                data["before"][module][key] = props[key]
            with self.subTest(module=module), self.assertRaises(csv.Mismatch):
                csv.prepare(data, synthetic=True, now=self.now)

    def test_token_scopes_across_modules(self):
        key = "ouf.onboarding.object-store.token-file"
        for role in ("ingestion", "udp"):
            token = next(t for t in self.data["credentials"][role]["tokens"]
                         if t["scope"] == "ouf.onboarding.lot-candidate.read")
            self.props["onboarding"][key] = self.data["before"]["onboarding"][key] = token["file"]
            with self.subTest(role=role), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                self.prepare()

    def test_gateway_native_flags(self):
        plans = self.prepare()["modules"]["gateway"]
        for phase, enabled in (("install", False), ("activate", True), ("rollback", False)):
            native = csv.gateway_delivery(plans[phase])
            flags = {r["name"]: r["after"] for r in native if r["name"] in csv.LISTENER}
            self.assertEqual(flags.keys(), csv.LISTENER)
            for flag in flags.values():
                self.assertIs(flag, enabled)
            for row in native:
                if row["name"].startswith("OUF_GATEWAY_INCLUDE_"):
                    self.assertIs(type(row["after"]), str)

    def test_public_and_private_bindings(self):
        mcp = self.props["mcp"]
        # MCP reuses the bundle token for ordinary execute. These grants are HUMAN only.
        self.assertNotIn("MCP_OIDC_BASE_SCOPES", mcp)
        self.assertEqual(self.data["scopes"]["mcp"], sorted("""
            authorization.bundle.read mcp.attempt.recover ouf.onboarding.row-model.pin.read
            ouf.managed-source.onboarding.create ouf.managed-source.onboarding.read
            ouf.managed-source.onboarding.review.prepare ouf.semantic.discovery ouf.semantic.consultation.read
        """.split()))
        for side, routes in self.data["routes"].items():
            for name, scope in (("profile", "ouf.managed-source.file.profile"),
                                ("preview", "ouf.managed-source.preview"), ("search", "urban.object.search")):
                self.assertIsNone(routes[name][4])
                self.assertEqual(self.data["delegatedScopes"][side][name], scope)
                self.assertIn(scope, self.data["scopes"]["human"])
        self.assertEqual(self.data["scopes"]["udp"], sorted([
            "ouf.onboarding.configuration.read", "ouf.onboarding.lot-candidate.read", "ouf.onboarding.lot-run.read"]))
        self.assertEqual(self.data["grantCapabilities"]["content"], "ouf.object-storage.content.read")
        for routes in self.data["routes"].values():
            for route, role, host in (("content", "ingestion", "host"), ("content-own", "onboarding", "publicGateway")):
                self.assertEqual(routes[route], [role, "onboarding", "GET", "/internal/object-storage/v1/content",
                                                "ouf.internal.object-storage.read", self.data["owners"][host]])
            self.assertEqual(routes["recovery"][4], "mcp.attempt.recover")
            self.assertEqual(routes["policy-bundle"][4], "authorization.bundle.read")
        self.assertNotIn("ouf.internal.object-storage.read",
                         {t["scope"] for t in self.data["credentials"]["onboarding"]["tokens"]})

    def test_native_model(self):
        unit = dict(unitRef="table:0", schemaHash=H("native"))
        source = dict(mode="CSV", unitProfileRef=unit, sourceId="fixture", projection={"header":["x"]},
                      schemaVersion="v2", observed={"fileHash": H("bytes")})
        source["schemaHash"] = H({k: source[k] for k in ("schemaVersion", "projection")})
        pin = dict(unitProfileRef=deepcopy(unit), sourceId="fixture", profileHash=H(source), fileHash=H("bytes"))
        result = selection.csv_selection(pin, source)
        self.assertNotEqual(result["nativeSchemaHash"], result["modelSchemaHash"])
        with self.assertRaisesRegex(ValueError, "CSV_FILE_PIN"):
            selection.csv_selection(dict(pin, fileHash=H("other")), source)
        source["schemaHash"] = unit["schemaHash"]
        pin["profileHash"] = H(source)
        with self.assertRaisesRegex(ValueError, "CSV_MODEL_PIN"):
            selection.csv_selection(pin, source)
