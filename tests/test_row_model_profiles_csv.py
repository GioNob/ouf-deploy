"""No site material. Exercise the exact exported example and all three views."""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import sys
import unittest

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
        self.assertEqual(set(plan["pending"]), {"csv-execution-v2", "ingestion.csvCredentials", "lot-run"})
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
            if phase == "activate":
                with self.assertRaisesRegex(csv.Mismatch, "csv-execution-v2"):
                    csv.pre_apply(self.data, phase, proposed, now=self.now)
            else:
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
        # Validate future fragments without bypassing the pre_apply gate.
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

    def test_unapproved_activation_cannot_enter_create(self):
        data = json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(self.data)))
        entry, old = self.baseline("udp", data, self.compose(data)[0])
        entry["csvV2"]["phase"] = "activate"
        with self.assertRaisesRegex(contract.Held, "CSV_EXECUTION_APPROVAL_REQUIRED"):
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
        root = csv.ROOT.parent / "wt-125o/contracts"
        if not (root / "row-control-routes.schema.json").is_file():
            self.skipTest("Onboarding checkout absent")
        try:
            from jsonschema import Draft202012Validator, FormatChecker
        except ImportError:
            self.skipTest("Onboarding schema requires jsonschema")
        schema = load(root / "row-control-routes.schema.json")
        example = load(root / "row-control-routes.example.json")
        document = self.data["rowControlRoutes"]["document"]
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        for doc in (example, document):
            validator.validate(doc)

        def routes(doc):
            return sorted((r["producer"], r["recipient"], r["operation"], r["url"], r["scope"],
                           r.get("lookupUrl"), r.get("fetchScope")) for r in doc["routes"])
        self.assertEqual(routes(document), routes(example))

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

    def test_gateway_checkout(self):
        # The real application validator sees the delivered types. Replace
        # only IO and credential material, including the listener socket.
        import tools
        from unittest.mock import patch, Mock
        root = csv.ROOT.parent / "wt-125g"
        if not (root / "tools/analysis_batch_service.py").is_file():
            self.skipTest("Gateway checkout absent")
        import importlib.util
        if not importlib.util.find_spec("jsonschema"):
            self.skipTest("Gateway requires jsonschema")
        with patch.dict(sys.modules), patch.object(tools, "__path__", [str(root / "tools"), *tools.__path__]):
            from tools import analysis_batch_service as service
        phases = self.prepare()["modules"]["gateway"]
        for phase in ("install", "activate", "rollback"):
            flags = {r["name"]: r["after"] for r in csv.gateway_delivery(phases[phase])
                     if r["name"] in csv.LISTENER}
            doc = dict(contract="ouf.analysis.batch.installation.v2", installationId="site", issuer="fixture",
                       audience="test", workload="fixture-mcp", authorization={}, rights={}, mcpState={},
                       semantic={}, clockSkewMs=100, timeoutSeconds=1, readinessSeconds=1, maxResultBytes=1000,
                       dispatchCapacity=1, listen=dict(host="localhost", port=8443, caFile="", certFile="", keyFile="",
                                                    mcpCertSha256="a"*64, humanRelayCertSha256="b"*64), **flags)
            with patch.multiple(service, credential=Mock(), signing_key=Mock(side_effect=range(4)),
                                BatchMandates=Mock(), Authorization=Mock(), HTTPS=Mock(),
                                Listener=Mock(), tls_context=Mock()):
                service.application(doc)
                settings = service.BatchMandates.call_args.args[0]
                self.assertIs(settings.row_model_enabled, phase == "activate")
                self.assertIs(settings.row_model_v2_enabled, phase == "activate")
                for name in csv.LISTENER:
                    with self.assertRaisesRegex(ValueError, "invalid " + name):
                        service.application(dict(doc, **{name: str(flags[name]).lower()}))

        capability = (root / "ouf-config/capabilities/ouf.object-storage.content.read.yaml").read_text()
        route = (root / "ouf-config/routes/northbound/onboarding-managed-file-read.yaml").read_text()
        def field(text, key):
            return re.search(r"(?m)^\s*" + key + r": (\S+)", text)[1]
        binding = self.data["routes"]["gateway"]["content"]
        self.assertEqual(binding[1:5], [field(capability, "owner"), field(route, "method"),
                                       field(route, "path"), field(capability, "scope")])
        self.assertEqual(field(route, "service"), "ouf-" + binding[1])
        self.assertEqual(field(route, "capabilityRef").split("@")[0], self.data["grantCapabilities"]["content"])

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
