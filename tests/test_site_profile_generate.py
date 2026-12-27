"""C4 generation tests on private temporary files. No site or publisher access."""

import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from ipaddress import IPv6Address
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from site_profile_fixture import approved, c4_bytes, facts_by_host, ready, sha, v1, v2, v3
from tools.module_release import contract, frame_spec
from tools.module_release.transport import admitted_profile
from tools.site_profile import Invalid
from tools.site_profile import generate
from tools.site_profile.__main__ import main


MARKER = "SYNTHETIC_PRIVATE_INPUT"


def environment(module):
    return {entry["name"]: entry["value"] for entry in module["install"]["env"]}


def contents(root):
    return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class GenerationTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.out = self.root / "output"
        self.prepare(v1())

    def prepare(self, profile):
        self.profile = profile
        self.manifest = approved(profile)
        self.facts = facts_by_host(profile)

    def inputs(self, reverse=False):
        def write(name, obj):
            path = self.root / name
            if reverse:
                obj = json.loads(c4_bytes(obj), object_pairs_hook=lambda rows: dict(reversed(rows)))
                path.write_bytes(json.dumps(obj, indent=1).encode())
            else:
                path.write_bytes(c4_bytes(obj))
            return path
        facts = [(write(k, doc), sha(doc)) for k, doc in self.facts.items()]
        return write("profile", self.profile), write("manifest", self.manifest), facts[::-1] if reverse else facts

    def build(self):
        return generate.build(*self.inputs())

    def reject(self, code, inputs=None, *, field=None):
        with self.assertRaises(Invalid) as caught:
            generate.generate(*(inputs or self.inputs()), self.out)
        self.assertEqual(caught.exception.code, code)
        if field is not None:
            self.assertEqual(caught.exception.field, field)
        self.assertNotIn(MARKER, str(caught.exception))
        self.assertFalse(self.out.exists())

    def test_open_data_private_configuration_only(self):
        off = self.build()
        example = Path(__file__).resolve().parents[1] / "profiles/row-model/open-data-settings.example.json"
        settings = json.loads(example.read_bytes())["openData"]
        self.profile["openData"] = settings
        first = self.build()
        settings.update(publicOrigin="https://second.invalid", ipaCode="test_b", publisher="Editore B")
        second = self.build()
        self.assertNotEqual(first["plan"]["configSha256"], second["plan"]["configSha256"])
        for host, original in off["hosts"].items():
            for batch in (first, second):
                actual = dict(batch["hosts"][host])
                actual.pop("openData", None)
                self.assertEqual(c4_bytes(actual), c4_bytes(original))
        self.assertEqual(second["hosts"]["core"]["openData"]["ipaCode"], "test_b")
        self.assertEqual(len(first["hosts"]["core"]["openData"]["roots"]["address"]), 2)
        bindings = first["hosts"]["core"]["openData"]["bindings"]
        udp = bindings["ouf.udp.open-data"]
        self.assertFalse(udp["enabled"])
        self.assertEqual(udp["description"], "Dati sintetici\nCittà di fantasia")
        self.assertEqual(udp["public-base-url"], bindings["MCP_OPEN_DATA_PUBLIC_BASE_URL"])
        settings["mcpPublicBaseUrl"] = "https://other.invalid/opendata"
        self.reject("BASE_MISMATCH", field="$.openData.mcpPublicBaseUrl")
        del settings["mcpPublicBaseUrl"]
        del settings["offices"]["data"]["email"]
        self.reject("MISSING_FIELD", field="$.openData.offices.*.email")

    def test_v1_preliminary_and_explicit_unknown(self):
        self.profile["modules"]["unused"] = {"module": "udp", "enabled": False}
        batch = self.build()
        self.assertFalse(batch["plan"]["applicable"])
        self.assertEqual(batch["plan"]["status"], "PLANNED")
        for field in (b'"oldImage"', b'"cid"', b'"runId":0', b'"reviewRef"'):
            self.assertNotIn(field, c4_bytes(batch))
        core = batch["hosts"]["core"]
        self.assertEqual(core["release"], {})
        self.assertEqual(core["restart"], {})
        self.assertNotIn("unused", core["modules"])
        self.assertEqual(core["modules"]["udp"]["predecessor"], "ABSENT")
        self.assertIn("06:A2_POLICY", core["pending"])
        self.assertIn("23:FLYWAY", core["modules"]["udp"]["pending"])
        self.assertIn("24:MCP_PUBLISHER_AND_MIGRATION", core["modules"]["mcp"]["pending"])
        self.assertIn("30:READY_REQUIRED", core["modules"]["mcp"]["pending"])
        self.facts["core"]["instances"]["mcp"]["status"] = "UNKNOWN"
        module = self.build()["hosts"]["core"]["modules"]["mcp"]
        self.assertEqual(module["predecessor"], "UNKNOWN")
        self.assertNotIn("install", module)
        self.assertIn("06:OBSERVATION_REQUIRED", module["pending"])
        del self.facts["core"]["instances"]["mcp"]
        self.reject("INVALID_FIELDS")

    def test_v2_v3_destinations_observer_and_iam(self):
        for profile in v3():
            with self.subTest(count=len(profile["hosts"]), kind=profile["iam"]["kind"]):
                self.prepare(profile)
                hosts = self.build()["hosts"]
                self.assertEqual(hosts.keys(), profile["hosts"].keys())
                mod = profile["modules"]["mcp"]
                local = hosts[mod["hostId"]]
                mcp = local["modules"]["mcp"]
                env = environment(mcp)
                mode = "MANAGED" if profile["iam"]["kind"] == "keycloak-ouf" else "READ_ONLY"
                for host_id, host in hosts.items():
                    self.assertEqual(host["iam"]["mode"], mode)
                    self.assertEqual(host["policy"]["host"]["runnerLabel"],
                                     profile["hosts"][host_id]["runnerLabel"])
                    for cert in host["pki"]["certificates"].values():
                        self.assertEqual(cert["hostId"], host_id)
                        self.assertTrue(set(cert["requiredSans"]) <= set(cert["sans"]))
                for name, role in (("MCP_GATEWAY_ENDPOINT", "gateway"),
                                   ("MCP_GATEWAY_RECOVERY_ENDPOINT", "recovery"),
                                   ("MCP_AUTHORIZATION_BUNDLE_ENDPOINT", "authorizationBundle")):
                    endpoint = profile["endpoints"][mod["endpointIds"][role]]
                    self.assertEqual(env[name], endpoint["internalOrigin"] + endpoint["path"])
                    self.assertEqual(mcp["endpoints"][role]["caRef"], endpoint["caRef"])
                self.assertEqual(env["MCP_OIDC_CLIENT_ID"], profile["iam"]["clients"]["mcp"]["clientId"])
                db_host = profile["endpoints"]["db"]["hostId"]
                self.assertEqual(mcp["database"]["observer"],
                                 {"hostId": db_host, "a2Ref": profile["hosts"][db_host]["a2Ref"]})
                self.assertEqual([k for k, h in hosts.items() if h["policy"]["databases"]], [db_host])
                if mod["hostId"] != "core":
                    self.assertEqual(set(local["modules"]), {"mcp"})
                    self.assertNotIn("mcp", hosts["core"]["modules"])
                    self.assertNotIn("gateway", local["pki"]["certificates"])

    def test_spring_bindings_flags_and_native_environment_filter(self):
        modules = self.build()["hosts"]["core"]["modules"]
        for key, prefix in (("udp", "UDP"), ("ingestion", "ING"), ("onboarding", "ONB"), ("semantic", "SEM")):
            mod = modules[key]
            env = environment(mod)
            db = self.profile["storage"]["databases"][key]
            self.assertEqual(env[f"OUF_{prefix}_DB_USER"], db["appRole"])
            self.assertEqual(env[f"OUF_{prefix}_DB_URL"],
                             "jdbc:" + self.profile["endpoints"]["db"]["internalOrigin"] + "/" + db["name"])
            self.assertEqual(env["SPRING_CONFIG_ADDITIONAL_LOCATION"], "file:/private/application.properties")
            properties = mod["install"]["privateProperties"]
            self.assertEqual(properties["server.port"], self.profile["endpoints"][key]["listenPort"])
            self.assertEqual(properties["spring.datasource.password"], {"secretRef": db["secretRef"]})
            self.assertNotIn("spring.datasource.password", env)
        self.assertEqual(environment(modules["udp"])["OUF_UDP_S3_PATH_STYLE"], "true")
        self.assertEqual(environment(modules["udp"])["OUF_UDP_TENANT_ID"], next(iter(self.profile["tenants"])))
        sem = environment(modules["semantic"])
        self.assertEqual(sem["SPRING_PROFILES_ACTIVE"], "file-first")
        self.assertEqual(sem["OUF_DISCOVERY_WORKER_ENABLED"], "false")
        self.assertNotIn("OUF_SCHEMA_GOV_GATEWAY_BASE_URL", sem)
        self.assertEqual(environment(modules["ingestion"])["OUF_ING_VERTICAL_ENABLED"], "false")
        props = modules["onboarding"]["install"]["privateProperties"]
        self.assertEqual(props["OUF_ONB_SEMANTIC_TOKEN_FILE"], "/private/semantic")
        self.assertEqual(props["ouf.onboarding.object-store.read-path"], "/read")
        for mod in modules.values():
            spec = mod["install"]
            rows = frame_spec.validate_env(spec["env"])
            frame_spec.check_file_env(rows, [{"Type": "bind", "ReadOnly": b["mode"] == "ro",
                                              "Target": b["target"]} for b in spec["binds"]])
        blocked = modules["mcp"]["install"]["deferredEnv"]
        self.assertEqual(blocked["MCP_OIDC_TOKEN_ENDPOINT"], self.profile["iam"]["tokenEndpoint"])
        with self.assertRaisesRegex(contract.Held, "SECRET_ENV_DENIED"):
            frame_spec.validate_env([{"name": k, "value": v} for k, v in blocked.items()])

    def test_gateway_declared_types_and_secret_references(self):
        gateway = self.build()["hosts"]["core"]["gateway"]["gateway"]
        values = gateway["values"]
        self.assertEqual(values["gateway.issuerUrl"], self.profile["iam"]["issuer"])
        self.assertEqual(values["gateway.oidcClientSecretRef"], "ref:client/gateway")
        self.assertEqual(gateway["pending"], {"gateway.delegationKeyEnv": "secret"})
        port = "services.ports.ouf-onboarding"
        self.assertIs(type(values[port]), int)
        self.assertEqual(values[port], self.profile["endpoints"]["onboarding"]["listenPort"])
        self.assertEqual(values["services.bindings.ouf-onboarding"],
                         self.profile["endpoints"]["onboarding"]["tlsName"])
        items = self.manifest["gateways"]["gateway"]["placeholders"]
        next(x for x in items if x["name"] == port)["type"] = "string"
        self.profile["release"]["manifestSha256"] = sha(self.manifest)
        self.reject("PLACEHOLDER_TYPE")

    def test_gateway_service_errors_are_stable_across_key_orders(self):
        endpoint = self.profile["endpoints"]["onboarding"]
        del endpoint["listenPort"], endpoint["listenAddress"]
        services = self.manifest["gateways"]["gateway"]["services"]
        services["ouf-semantic-registry"] = MARKER
        self.profile["release"]["manifestSha256"] = sha(self.manifest)
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                self.reject("INVALID_LISTENER", self.inputs(reverse=reverse),
                            field="$.modules.*.endpointIds.listen")
        for target in (MARKER, []):
            services["ouf-onboarding"] = target
            self.profile["release"]["manifestSha256"] = sha(self.manifest)
            for reverse in (False, True):
                with self.subTest(reverse=reverse, target_type=type(target).__name__):
                    self.reject("UNRESOLVED_REFERENCE", self.inputs(reverse=reverse),
                                field="$.manifest.gateways.*.services.*")

    def test_shared_gateway_target_does_not_skip_other_listeners(self):
        services = self.manifest["gateways"]["gateway"]["services"]
        services["ouf-semantic-registry"] = services["ouf-onboarding"]
        self.profile["release"]["manifestSha256"] = sha(self.manifest)
        values = self.build()["hosts"]["core"]["gateway"]["gateway"]["values"]
        self.assertEqual(values["services.ports.ouf-semantic-registry"], values["services.ports.ouf-onboarding"])
        endpoint = self.profile["endpoints"]["semantic"]
        del endpoint["listenPort"], endpoint["listenAddress"]
        self.reject("INVALID_LISTENER", field="$.modules.*.endpointIds.listen")

    def test_file_roles_and_private_binding_ambiguity(self):
        udp = self.profile["modules"]["udp"]
        udp["binds"][-1]["target"] = "/private/lake.properties"
        mcp = self.profile["modules"]["mcp"]
        mcp["settings"].pop("MCP_DATABASE_URL_FILE")
        mcp["binds"].pop()
        modules = self.build()["hosts"]["core"]["modules"]
        self.assertEqual(environment(modules["udp"])["OUF_UDP_S3_CREDENTIALS_FILE"], "/private/lake.properties")
        self.assertIn("24:MCP_DATABASE_URL_FILE", modules["mcp"]["pending"])
        self.assertNotIn("MCP_DATABASE_URL", environment(modules["mcp"]))
        self.assertNotEqual(modules["mcp"]["migration"]["secretRef"], modules["mcp"]["database"]["secretRef"])
        udp["binds"].append({"target": "/private/second.properties", "mode": "ro", "secretRef": "ref:other"})
        self.reject("SPRING_BIND_REQUIRED")
        udp["binds"].pop()
        mcp["binds"][0]["secretRef"] = "ref:other"
        self.reject("PRIVATE_BIND_REQUIRED")

    def test_san_mismatch_and_unresolved_destination(self):
        self.profile["pki"]["certificates"]["gateway"]["sans"] = ["other.invalid"]
        self.reject("CERTIFICATE_TARGET")
        self.prepare(v2())
        self.profile["modules"]["mcp"]["endpointIds"]["recovery"] = MARKER
        self.reject("UNRESOLVED_REFERENCE")

    def test_certificate_requires_known_host_matching_endpoint(self):
        self.prepare(v2(True))
        for host in (MARKER, "edge"):
            with self.subTest(host=host):
                self.profile["pki"]["certificates"]["gateway"]["hostId"] = host
                self.reject("CERTIFICATE_TARGET", field="$.pki.certificates.*.hostId")

    def test_required_dns_sans_ignore_case_and_deduplicate(self):
        endpoint = self.profile["endpoints"]["gateway"]
        dns = endpoint["tlsName"]
        endpoint.update(tlsName=dns.upper(), publicOrigin="https://Public.invalid")
        self.profile["pki"]["certificates"]["gateway"]["sans"] = [dns.upper(), "PUBLIC.invalid"]
        cert = self.build()["hosts"]["core"]["pki"]["certificates"]["gateway"]
        self.assertEqual(cert["requiredSans"], sorted([dns, "public.invalid"]))

    def test_equivalent_ipv6_sans_match_and_deduplicate(self):
        address = IPv6Address((0x20010DB8 << 96) + 1)
        endpoint = self.profile["endpoints"]["gateway"]
        endpoint.update(internalOrigin=f"https://[{address.exploded}]:{endpoint['listenPort']}",
                        publicOrigin=f"https://[{address.compressed}]")
        sans = self.profile["pki"]["certificates"]["gateway"]["sans"]
        for spelling in (address.compressed, address.exploded.upper()):
            with self.subTest(compressed=spelling == address.compressed):
                sans[:] = [endpoint["tlsName"], spelling]
                cert = self.build()["hosts"]["core"]["pki"]["certificates"]["gateway"]
                self.assertEqual(cert["requiredSans"], sorted([endpoint["tlsName"], str(address)]))
        sans[-1] = str(address + 1)
        self.reject("CERTIFICATE_TARGET", field="$.pki.certificates.*.sans")

    def test_aliases_are_sets_even_for_instance_ids_named_like_sequences(self):
        for key in ("binds", "springProfiles"):
            with self.subTest(key=key):
                profile = v2()
                mod = profile["modules"][key] = profile["modules"].pop("mcp")
                net = profile["networks"][mod["networkIds"][0]]
                net["allocations"][key] = net["allocations"].pop("mcp")
                aliases = net["aliases"][key] = net["aliases"].pop("mcp") + ["another"]
                self.prepare(profile)
                before = c4_bytes(self.build())
                aliases.reverse()
                self.assertTrue(before == c4_bytes(self.build()))

    def test_sets_are_sorted_and_bind_order_is_preserved(self):
        self.prepare(v2(True))
        before = self.build()
        self.profile["hosts"]["core"]["roles"].reverse()
        self.profile["storage"]["databases"]["semantic"]["extensions"].reverse()
        for network in self.profile["networks"].values():
            network["flows"].reverse()
        self.assertEqual(before, self.build())
        self.profile["modules"]["udp"]["binds"].reverse()
        self.assertNotEqual(before["preliminarySha256"], self.build()["preliminarySha256"])
        profiles = self.profile["modules"]["udp"]["springProfiles"]
        profiles.append("another")
        first = self.build()
        profiles.reverse()
        self.assertNotEqual(first["preliminarySha256"], self.build()["preliminarySha256"])

    def test_v5_bytes_hashes_transport_and_cli(self):
        self.prepare(v2(remote_db=True))
        self.profile["iam"]["clients"]["mcp"]["claims"]["description"] = "città"
        self.profile["modules"]["semantic"]["springProfiles"].append("another")
        first = generate.generate(*self.inputs(), self.out)
        again = self.root / "again"
        p, m, facts = self.inputs(reverse=True)
        command = [sys.executable, "-B", "-m", "tools.site_profile", "generate",
                   "--profile", p, "--manifest", m, "--output", again]
        for path, pin in facts:
            command.extend(["--facts", path, pin])
        result = subprocess.run(command, capture_output=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        self.assertEqual(contents(self.out), contents(again))
        raw = (again / "preliminary.json").read_bytes()
        batch = json.loads(raw)
        self.assertIn("città".encode(), raw)
        self.assertEqual(raw, c4_bytes(batch))
        plan = batch["plan"]
        self.assertEqual(first, sha(plan))
        self.assertEqual(plan["configSha256"], sha(plan["projectionsSha256"]))
        for host_id, host in batch["hosts"].items():
            for name, hashes in plan["projectionsSha256"][host_id].items():
                if isinstance(hashes, dict):
                    self.assertEqual(hashes, {k: sha(v) for k, v in host[name].items()})
                else:
                    self.assertEqual(hashes, sha(host[name]))
        core = batch["hosts"]["core"]
        self.assertEqual(environment(core["modules"]["semantic"])["SPRING_PROFILES_ACTIVE"], "file-first,another")
        pins = self.manifest["packages"]
        self.assertEqual(len(list((again / "transport").iterdir())), len(pins))
        for package in pins.values():
            file = again / "transport" / (sha(package) + ".json")
            self.assertEqual(file.read_bytes(), c4_bytes(package))
            self.assertEqual(set(admitted_profile(json.loads(file.read_bytes()))), {"module", "ci"})
            if os.name == "posix":
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(pins["mcp"]["ci"]["publisherFormat"], "acquisition-mcp")
        self.assertNotIn("manifestSchema", pins["mcp"]["ci"])

    def test_v5_change_destination_only_affects_consumers(self):
        self.prepare(v2(True))
        before = self.build()
        dest = self.profile["endpoints"]["semantic"]
        dest.update(tlsName="updated.invalid", listenPort=23456, internalOrigin="https://updated.invalid:23456")
        self.profile["pki"]["certificates"]["semantic"]["sans"] = [dest["tlsName"]]
        self.profile["modules"]["semantic"]["readiness"]["port"] = dest["listenPort"]
        after = self.build()
        self.assertNotEqual(before["preliminarySha256"], after["preliminarySha256"])
        self.assertNotEqual(before["plan"]["configSha256"], after["plan"]["configSha256"])
        for host in ("edge", "store"):
            self.assertEqual(before["hosts"][host], after["hosts"][host])
        a, b = [batch["hosts"]["core"] for batch in (before, after)]
        self.assertEqual({k for k in a if a[k] != b[k]}, {"pki", "gateway", "modules"})
        self.assertEqual([k for k in a["modules"] if a["modules"][k] != b["modules"][k]], ["semantic"])
        self.assertEqual(b["gateway"]["gateway"]["values"]["services.ports.ouf-semantic-registry"], 23456)
        self.profile["endpoints"]["gateway"]["path"] = "/new"
        changed = self.build()["hosts"]["edge"]
        self.assertTrue(environment(changed["modules"]["mcp"])["MCP_GATEWAY_ENDPOINT"].endswith("/new"))

    def test_v5_ready_keeps_observed_image_and_cid_separate(self):
        self.prepare(v2())
        instances = self.facts["edge"]["instances"]
        row = instances["mcp"] = ready(self.profile, "mcp")
        first = self.build()
        host = first["hosts"]["edge"]
        predecessor = row["observed"]
        release = host["release"]["mcp"]
        self.assertEqual(release["oldImage"], predecessor["imageId"])
        self.assertNotEqual(release["oldImage"], release["ci"]["imageId"])
        self.assertEqual(release["predecessor"]["cid"], predecessor["cid"])
        self.assertEqual(host["restart"]["mcp"]["cid"], predecessor["cid"])
        self.assertNotIn("install", host["modules"]["mcp"])
        self.assertEqual(first["hosts"]["core"]["restart"], {})
        instances["mcp"] = ready(self.profile, "mcp", "second")
        self.assertNotEqual(first["preliminarySha256"], self.build()["preliminarySha256"])

    def test_reject_foreign_or_unverified_receipts(self):
        self.prepare(v2())
        for field, value, code in (("hostId", "core", "RECEIPT_IDENTITY"),
                                   ("instanceId", "udp", "RECEIPT_IDENTITY"),
                                   ("container", MARKER, "RECEIPT_IDENTITY"),
                                   ("status", "UNCERTAIN", "RECEIPT_IDENTITY"),
                                   ("planSha256", sha("other"), "RECEIPT_MISMATCH"),
                                   ("receiptSha256", sha("other"), "RECEIPT_DIGEST")):
            with self.subTest(field=field):
                self.facts["edge"]["instances"]["mcp"] = {**ready(self.profile, "mcp"), field: value}
                self.reject(code)
        row = self.facts["edge"]["instances"]["mcp"] = ready(self.profile, "mcp")
        row["observed"]["cid"] = sha("other")
        self.reject("RECEIPT_MISMATCH")
        row = self.facts["edge"]["instances"]["mcp"] = ready(self.profile, "mcp")
        native = {**json.loads(row["nativeReceipt"]), "status": "ROLLED_BACK"}
        row.update(nativeReceipt=c4_bytes(native).decode(), receiptSha256=sha(native))
        self.reject("RECEIPT_MISMATCH")

    def test_ready_receipt_and_cid_are_unique_across_hosts(self):
        self.prepare(v2())
        mcp = self.facts["edge"]["instances"]["mcp"] = ready(self.profile, "mcp")
        core = self.facts["core"]["instances"]
        udp = core["udp"] = ready(self.profile, "udp")
        self.build()  # Distinct predecessors on two hosts are valid.
        core["udp"] = {**mcp, "hostId": "core", "instanceId": "udp", "container": udp["container"]}
        self.reject("RECEIPT_REUSED", field="$.facts.instances.*.receiptSha256")

    def test_distinct_ready_receipts_cannot_share_a_cid(self):
        self.prepare(v2())
        mcp = self.facts["edge"]["instances"]["mcp"] = ready(self.profile, "mcp")
        udp = self.facts["core"]["instances"]["udp"] = ready(self.profile, "udp")
        udp["observed"]["cid"] = mcp["observed"]["cid"]
        native = {**json.loads(udp["nativeReceipt"]), **udp["observed"]}
        udp.update(nativeReceipt=c4_bytes(native).decode(), receiptSha256=sha(native))
        self.reject("RESOURCE_REUSED", self.inputs(reverse=True), field="$.facts.instances.*.observed.cid")

    def test_facts_must_be_pinned_complete_and_from_current_a2(self):
        self.prepare(v2())
        p, m, facts = self.inputs()
        self.reject("MISSING_FACTS", (p, m, facts[:1]))
        self.reject("FACTS_HOST", (p, m, facts * 2))
        self.reject("FACTS_DIGEST", (p, m, [(facts[0][0], facts[1][1])]))
        for field, value in (("revision", True), ("revision", 2), ("a2Ref", "ref:other"),
                             ("installationId", MARKER), ("deployCommit", "f" * 40)):
            self.facts = facts_by_host(self.profile)
            self.facts["core"][field] = value
            self.reject("FACTS_SOURCE")

    def test_facts_errors_follow_host_order_and_read_each_input_once(self):
        self.prepare(v2())
        self.facts["core"]["revision"] += 1
        self.facts["edge"]["instances"].clear()
        p, m, facts = self.inputs()
        for order in (facts, facts[::-1]):
            with self.subTest(first=order[0][0].name), patch.object(
                    generate, "_read", wraps=generate._read) as read:
                self.reject("FACTS_SOURCE", (p, m, iter(order)), field="$.facts")
                self.assertCountEqual([c.args[0] for c in read.call_args_list], [m, *(f for f, _ in facts)])

    def test_facts_acquisition_errors_have_stable_precedence(self):
        self.prepare(v2(True))
        self.facts["core"]["revision"] += 1
        p, m, facts = self.inputs()
        (self.root / "edge").write_bytes(b"{")
        (self.root / "store").unlink()
        for order in (facts, facts[::-1], facts[1:] + facts[:1]):
            with self.subTest(first=order[0][0].name):
                self.reject("READ_FAILED", (p, m, order), field="$.facts")

    def test_manifest_digest_commit_publisher_and_closed_inputs(self):
        self.manifest["packages"]["udp"]["ci"]["zipSha256"] = sha("changed")
        self.reject("MANIFEST_DIGEST")
        self.profile["release"]["deployCommit"] = "e" * 40
        self.reject("MANIFEST_SOURCE")
        for key, value, code in (("manifestSchema", "fixture", "INVALID_FIELDS"),
                                 ("publisherFormat", "java", "INVALID_MCP_PUBLISHER"),
                                 ("sourceTree", "bad", "INVALID_CI"), ("runAttempt", True, "INVALID_PROVENANCE"),
                                 ("secret", MARKER, "INVALID_FIELDS")):
            self.prepare(v1())
            self.manifest["packages"]["mcp"]["ci"][key] = value
            self.profile["release"]["manifestSha256"] = sha(self.manifest)
            self.reject(code)
        self.prepare(v1())
        for index in (0, 1, 2):
            inputs = self.inputs()
            path = inputs[index] if index < 2 else inputs[2][0][0]
            path.write_bytes(b'{"contract":"x",' + path.read_bytes()[1:])
            self.reject("DUPLICATE_KEY", inputs)

    def test_receipt_digest_covers_native_bytes_without_reserializing(self):
        row = self.facts["core"]["instances"]["udp"] = ready(self.profile, "udp")
        row["nativeReceipt"] += " "
        self.reject("RECEIPT_DIGEST")

    def test_repinning_new_candidate_keeps_only_verified_predecessor(self):
        row = self.facts["core"]["instances"]["udp"] = ready(self.profile, "udp")
        original = self.build()
        self.manifest["packages"]["udp"]["ci"]["imageId"] = "sha256:" + sha("new")
        self.profile["release"]["manifestSha256"] = sha(self.manifest)
        candidate = self.build()
        self.assertNotEqual(original["preliminarySha256"], candidate["preliminarySha256"])
        core = candidate["hosts"]["core"]
        self.assertEqual(core["release"]["udp"]["oldImage"], row["observed"]["imageId"])
        self.assertEqual(core["restart"], original["hosts"]["core"]["restart"])

    def test_release_versions_reject_credential_pairs_before_projection(self):
        self.prepare(v2(True))
        self.profile["release"]["versions"]["PGPASSWORD"] = MARKER
        self.reject("INLINE_CREDENTIAL", field="$.release.versions")

    def test_version_key_and_value_diagnostics(self):
        versions = self.profile["release"]["versions"]
        for key, value, code, field in (
            ("PGPASSWORD", "1.0", "INLINE_CREDENTIAL", "$.release.versions"),
            ("db:PGPASSWORD", "1.0", "INLINE_CREDENTIAL", "$.release.versions"),
            ("db:engine", "component:latest", "INVALID_FORMAT", "$.release.versions.*"),
            ("db:engine", MARKER, "INVALID_FORMAT", "$.release.versions.*"),
        ):
            with self.subTest(key=key, code=code), patch.dict(versions, {key: value}), \
                    patch.object(generate, "project", side_effect=AssertionError("unexpected projection")):
                for reverse in (False, True):
                    self.reject(code, self.inputs(reverse), field=field)

    def test_namespaced_credentials_rejected_before_projection(self):
        self.prepare(v2(True))
        for mapping, field in ((self.profile["release"]["versions"], "$.release.versions"),
                               (self.profile["iam"]["clients"]["mcp"]["claims"], "$.iam.clients.*.claims")):
            for key in ("db:password", "service:client:Secret", "db:PGPASSWORD"):
                with self.subTest(field=field, key=key), patch.dict(mapping, {key: MARKER}), \
                        patch.object(generate, "project", side_effect=AssertionError("unexpected projection")):
                    self.reject("INLINE_CREDENTIAL", field=field)

    def test_namespaced_noncredential_keys_are_preserved(self):
        self.profile["release"]["versions"]["db:engine"] = "1.0"
        self.profile["iam"]["clients"]["mcp"]["claims"]["site:role"] = "reader"
        host = self.build()["hosts"]["core"]
        self.assertEqual(host["policy"]["release"]["versions"]["db:engine"], "1.0")
        self.assertEqual(host["iam"]["clients"]["mcp"]["claims"]["site:role"], "reader")

    def test_no_secret_resolution_or_diagnostic_leak(self):
        with patch.dict(os.environ, {"MCP_DATABASE_URL": MARKER, "PGPASSWORD": MARKER}):
            generate.generate(*self.inputs(), self.out)
        self.assertNotIn(MARKER.encode(), b"".join(contents(self.out).values()))
        self.profile["iam"]["clients"]["udp"]["claims"]["password"] = MARKER
        p, m, facts = self.inputs()
        for args in ([MARKER], ["generate", "--profile", p, "--manifest", m, "--output", self.root / MARKER,
                                 "--facts", *facts[0]]):
            err, out = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(list(map(str, args))), 2)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(MARKER, err.getvalue())
            self.assertEqual(set(json.loads(err.getvalue())), {"code", "field"})
            self.assertFalse((self.root / MARKER).exists())

    def test_failed_write_preserves_previous_batch_and_leaves_no_subset(self):
        inputs = self.inputs()
        prior = self.root / "prior"
        generate.generate(*inputs, prior)
        previous = contents(self.root)
        with self.assertRaisesRegex(Invalid, "OUTPUT_EXISTS"):
            generate.generate(*inputs, prior)
        self.out = self.root / "next"
        write = generate._write

        def interrupt(path, value):
            write(path, value)
            if path.parent.name == "transport":
                raise OSError(MARKER)

        with patch.object(generate, "_write", side_effect=interrupt):
            self.reject("OUTPUT_FAILED", inputs)
        self.assertEqual(contents(self.root), previous)

    def test_publish_retries_only_before_rename_and_never_replaces(self):
        batch = self.build()
        locked = PermissionError()
        locked.winerror = 32
        rename = Path.rename
        calls = []

        def delayed(staging, target):
            calls.append(staging)
            if len(calls) == 1:
                raise locked
            return rename(staging, target)

        with patch.object(Path, "rename", delayed), patch.object(generate.time, "sleep"):
            generate.generate(*self.inputs(), self.out)
        self.assertEqual(calls, [calls[0], calls[0]])
        self.assertEqual((self.out / "preliminary.json").read_bytes(), c4_bytes(batch))
        self.out = self.root / "busy"
        with patch.object(Path, "rename", side_effect=locked) as attempt, patch.object(generate.time, "sleep"):
            self.reject("OUTPUT_FAILED")
            self.assertEqual(attempt.call_count, 4)
