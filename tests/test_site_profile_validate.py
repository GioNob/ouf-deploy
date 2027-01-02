"""C7 cross-checks, synthetic inputs only. No live DNS, IAM, Docker or A2."""

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from ipaddress import ip_network
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from site_profile_fixture import approved, c4_bytes, facts_by_host, ready, sha, v1, v2, v3
from tools.iam_profile import profile as iam_profile
from tools.module_release import contract, frame_spec, install_contract
from tools.site_profile import Invalid, consumers, generate
from tools.site_profile.__main__ import main
from tools.site_profile.projections import project


MARKER = "SYNTHETIC_PRIVATE_INPUT"


class ValidationTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.out = self.root / "next"

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(c4_bytes(data))
        return path

    def inputs(self, profile, manifest=None, facts=None):
        manifest = manifest or approved(profile)
        facts = facts or facts_by_host(profile)
        return (self.write("profile", profile), self.write("manifest", manifest),
                [(self.write(k, v), sha(v)) for k, v in facts.items()])

    def reject(self, args, code, field, **options):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            output = Path(directory) / "next"
            with self.assertRaises(Invalid) as caught:
                generate.generate(*args, output, **options)
            self.assertEqual(list(Path(directory).iterdir()), [])
        self.assertEqual((caught.exception.code, caught.exception.field), (code, "$." + field))
        self.assertNotIn(MARKER, str(caught.exception))

    def test_mcp_listener_requires_https_even_on_same_host(self):
        profile = next(p for p in v3() if len(p["hosts"]) == 1)
        endpoint = profile["endpoints"]["mcp"]
        endpoint["internalOrigin"] = endpoint["internalOrigin"].replace("https://", "http://")
        self.reject(self.inputs(profile), "TLS_REQUIRED", "endpoints.*.internalOrigin")

    def test_mcp_private_probe_port(self):
        profile = next(p for p in v3() if len(p["hosts"]) == 1)
        endpoint = profile["endpoints"]["mcp"]
        ready = profile["modules"]["mcp"]["readiness"]
        ready.update(port=8081, path="/health/ready")
        host = urlsplit(endpoint["internalOrigin"]).hostname
        endpoint.update(listenPort=8081, internalOrigin=f"https://{host}:8081")
        self.reject(self.inputs(profile), "INVALID_LISTENER", "modules.*.endpointIds.listen")
        endpoint.update(listenPort=8080, internalOrigin=f"https://{host}:8080")
        generate.build(*self.inputs(profile))
        ready["port"] = 8080
        self.reject(self.inputs(profile), "READINESS_PORT", "modules.*.readiness.port")

    def test_v1_v2_v3_order_checks_and_deferred_phases(self):
        for p in v3():
            with self.subTest(count=len(p["hosts"]), kind=p["iam"]["kind"]):
                args = self.inputs(p)
                batch = generate.build(*args)
                plan = batch["plan"]
                self.assertFalse(plan["applicable"])
                self.assertEqual(plan["checks"]["crossValidation"], "VERIFIED")
                self.assertCountEqual(plan["order"], p["modules"])
                for key, mod in p["modules"].items():
                    for dep in mod["dependsOn"]:
                        self.assertLess(plan["order"].index(dep), plan["order"].index(key))
                    host = batch["hosts"][mod["hostId"]]
                    self.assertNotIn("03:CROSS_VALIDATION", host["pending"])
                    checks = plan["checks"]["instances"][key]
                    self.assertIn("gatewayRequest" if key == "gateway" else "transport", checks["verified"])
                    self.assertIn("22:NATIVE_PROFILE", checks["deferred"])
                deferred = plan["checks"]["instances"]["mcp"]["deferred"]
                self.assertIn("24:MCP_PUBLISHER_AND_MIGRATION", deferred)
                self.assertIn("22:MCP_OIDC_TOKEN_ENDPOINT", deferred)
        for phase in ("install", "release", "restart"):
            self.reject(args, "PHASE_DEFERRED", "phase", phase=phase)

    def test_v4_independent_mutations(self):
        p = v2(True)
        listen = p["endpoints"]["udp"]
        net = p["networks"]["net-3-core"]
        cases = [
            ("hosts/core/runnerName", None, "MISSING_FIELD", "hosts.*.runnerName"),
            ("modules/gateway/enabled", False, "DISABLED_DEPENDENCY", "modules.*.dependsOn"),
            ("modules/gateway/dependsOn", ["mcp"], "DEPENDENCY_CYCLE", "modules.*.dependsOn"),
            ("modules/mcp/dependsOn", [MARKER], "UNRESOLVED_REFERENCE", "modules.*.dependsOn"),
            ("modules/udp/tenantIds", [MARKER], "UNRESOLVED_REFERENCE", "modules.*.tenantIds"),
            ("tenants/tenant-3/entityId", MARKER, "FOREIGN_ENTITY", "tenants.*.entityId"),
            ("tenants/tenant-3/domains", ["other.invalid"], "FOREIGN_DOMAIN", "tenants.*.domains"),
            ("modules/semantic/container", p["modules"]["udp"]["container"], "COLLISION", "modules.*.container"),
            ("hosts/core/capacity/memoryBytes", 1, "CAPACITY_EXCEEDED", "hosts.*.capacity.memoryBytes"),
            ("hosts/core/capacity/cpuMillis", 2000, "CAPACITY_EXCEEDED", "hosts.*.capacity.cpuMillis"),
            ("networks/net-3-core/allocations/semantic", listen["listenAddress"],
             "COLLISION", "networks.*.allocations.*"),
            ("networks/net-3-core/allocations/udp", str(ip_network(net["cidr"])[0]),
             "INVALID_ALLOCATION", "networks.*.allocations.*"),
            ("networks/net-3-core/allocations/udp", p["endpoints"]["mcp"]["listenAddress"],
             "INVALID_ALLOCATION", "networks.*.allocations.*"),
            ("networks/net-3-core/aliases/semantic", ["LOCAL-UDP"], "INVALID_ALIAS", "networks.*.aliases.*"),
            ("networks/net-3-store/flows", [], "MISSING_FLOW", "networks.*.flows"),
            ("networks/net-3-core/flows", [], "MISSING_FLOW", "networks.*.flows"),
            ("endpoints/db/caRef", "ref:other", "CA_MISMATCH", "endpoints.*.caRef"),
            ("pki/certificates/db/sans", ["other.invalid"], "CERTIFICATE_TARGET", "pki.certificates.*.sans"),
            ("pki/certificates/db", None, "UNRESOLVED_REFERENCE", "pki.certificates.*"),
            ("iam/realm", MARKER, "IAM_REALM", "iam.issuer"),
            ("iam/tokenEndpoint", "https://other.invalid/token", "IAM_ISSUER", "iam.tokenEndpoint"),
            ("iam/clients/mcp/audience", MARKER, "AUDIENCE_MISMATCH", "iam.clients.*.audience"),
            ("iam/clients/mcp/claims/tenant", MARKER, "TENANT_MISMATCH", "iam.clients.*.claims.*"),
            ("iam/clients/mcp/claims/password", MARKER, "INLINE_CREDENTIAL", "iam.clients.*.claims"),
            ("iam/clients/mcp/claims/app:password", MARKER, "INLINE_CREDENTIAL", "iam.clients.*.claims"),
            ("modules/mcp/endpointIds/recovery", "bundle", "DUPLICATE_DESTINATION", "modules.*.endpointIds"),
            ("release/versions/PGPASSWORD", MARKER, "INLINE_CREDENTIAL", "release.versions"),
            ("storage/volumes/catalog/path", "/fixture/core/data-other/catalog",
             "BIND_SOURCE_DENIED", "storage.volumes.*.path"),
            ("hosts/core/paths/runner", "/fixture/core/data/sub", "PATH_OVERLAP", "hosts.*.paths.bindRoots"),
            ("modules/udp/binds/2/target", "/data/key", "PATH_OVERLAP", "modules.*.binds[2].target"),
            ("modules/udp/binds/1/target", "/elsewhere", "MISSING_VOLUME",
             "modules.*.settings.OUF_UDP_HISTORICAL_CONTRACT_CATALOG_PATH"),
            ("modules/mcp/readiness/attempts", 301, "RESTART_REJECTED", "modules.*.readiness"),
        ]
        for field in ("runnerLabel", "runnerName", "dnsName", "a2Ref"):
            cases.append(("hosts/edge/" + field, p["hosts"]["core"][field], "COLLISION", "hosts.*." + field))
        for path, value, code, field in cases:
            with self.subTest(path=path):
                changed = copy.deepcopy(p)
                row = changed
                *parts, name = path.split("/")
                for part in parts:
                    row = row[int(part) if isinstance(row, list) else part]
                if value is None:
                    del row[name]
                else:
                    row[name] = value
                self.reject(self.inputs(changed), code, field)

    def test_v4_database_identity_follows_listener(self):
        for alternate in (False, True):
            with self.subTest(alternate=alternate):
                p = v1()
                p["tenants"]["separate"] = copy.deepcopy(p["tenants"]["tenant-1"])
                p["modules"]["udp"]["tenantIds"] = ["separate"]
                p["iam"]["clients"]["udp"]["claims"]["tenant"] = "separate"
                db = p["endpoints"]["db"]
                name = db["tlsName"].upper()
                if alternate:
                    name = "alternate.invalid"
                    p["pki"]["certificates"]["db"]["sans"].append(name)
                p["endpoints"]["other"] = {
                    "hostId": db["hostId"], "caRef": db["caRef"], "tlsName": db["tlsName"],
                    "internalOrigin": f"postgresql://{name}:{db['listenPort']}", "path": "/",
                }
                databases = p["storage"]["databases"]
                udp, peer = databases["udp"], databases["semantic"]
                udp.update(endpointId="other", name=peer["name"])
                generate.build(*self.inputs(p))  # Distinct schemas on one listener.
                udp["schema"] = peer["schema"]
                self.reject(self.inputs(p), "TENANT_MISMATCH", "modules.*.databaseId")
                p["modules"]["udp"]["tenantIds"] = ["tenant-1"]
                p["iam"]["clients"]["udp"]["claims"]["tenant"] = "tenant-1"
                self.reject(self.inputs(p), "COLLISION", "storage.databases.*.schema")

    def test_v4_s3_bucket_isolation_follows_listener(self):
        p = v1()
        p["tenants"]["separate"] = copy.deepcopy(p["tenants"]["tenant-1"])
        net = p["networks"]["net-1-core"]
        address = net["allocations"]["other"] = str(ip_network(net["cidr"])[20])
        other = p["modules"]["other"] = copy.deepcopy(p["modules"]["udp"])
        other.update(container="fixture-other", tenantIds=["separate"], endpointIds={"listen": "other"},
                     databaseId="other", clientId="other", s3Id="other")
        endpoint = p["endpoints"]["udp"]
        name = "other.invalid"
        p["endpoints"]["other"] = dict(endpoint, listenAddress=address, tlsName=name,
                                       internalOrigin=f"https://{name}:{endpoint['listenPort']}")
        p["pki"]["certificates"]["other"] = dict(p["pki"]["certificates"]["udp"], sans=[name],
                                                certRef="ref:cert/other", keyRef="ref:key/other")
        clients = p["iam"]["clients"]
        clients["other"] = dict(clients["udp"], clientId="other", claims={"tenant": "separate"},
                                secretRef="ref:client/other")
        storage = p["storage"]
        storage["databases"]["other"] = dict(storage["databases"]["udp"], name="fixture_other",
                                              secretRef="ref:db/other", migrationSecretRef="ref:migration/other")
        storage["volumes"]["other"] = dict(storage["volumes"]["catalog"], path="/fixture/core/data/other")
        other["binds"][0]["secretRef"] = "ref:properties/other"
        other["binds"][1]["volumeId"] = "other"
        other["binds"][2]["secretRef"] = "ref:lake/other"
        lake = p["endpoints"]["lake"]
        route = p["endpoints"]["other-lake"] = {k: lake[k] for k in ("hostId", "tlsName", "caRef", "path")}
        bucket = storage["s3"]["other"] = dict(storage["s3"]["lake"], endpointId="other-lake",
                                               secretRef="ref:lake/other")
        for alias in (lake["tlsName"].upper(), "alternate.invalid"):
            with self.subTest(alias=alias):
                route["internalOrigin"] = f"https://{alias}:{lake['listenPort']}"
                if alias == "alternate.invalid":
                    p["pki"]["certificates"]["lake"]["sans"].append(alias)
                bucket["bucket"] = "separate"
                generate.build(*self.inputs(p))
                bucket["bucket"] = storage["s3"]["lake"]["bucket"]
                self.reject(self.inputs(p), "TENANT_MISMATCH", "modules.*.s3Id")

    def test_v4_s3_duplicate_bucket_even_without_second_consumer(self):
        for external in (False, True):
            with self.subTest(external=external):
                p = v1()
                lake = p["endpoints"]["lake"]
                first = p["storage"]["s3"]["lake"]
                if external:
                    first["endpointId"] = "external"
                    lake = p["endpoints"]["external"] = dict(path="/", tlsName="external.invalid",
                                                             internalOrigin="https://external.invalid", caRef="ref:ca")
                port = lake.get("listenPort", 443)
                p["endpoints"]["copy"] = dict(path="/", tlsName=lake["tlsName"], caRef=lake["caRef"],
                                              internalOrigin=f"https://{lake['tlsName'].upper()}:{port}")
                p["storage"]["s3"]["copy"] = dict(first, endpointId="copy", secretRef="ref:copy")
                self.reject(self.inputs(p), "COLLISION", "storage.s3.*.bucket")

    def test_v4_remote_alias_without_host_or_listener_match(self):
        p = v2()
        net = p["networks"]["net-2-core"]
        net["flows"] = [f for f in net["flows"] if f["endpointId"] != "bundle"]
        route = p["endpoints"]["bundle"]
        del route["hostId"]
        alias = "alias.invalid"
        port = p["endpoints"]["gateway"]["listenPort"]
        route.update(internalOrigin=f"https://{alias}:{port}", tlsName=alias, caRef="ref:external")
        generate.build(*self.inputs(p))
        net["aliases"]["gateway"].append(alias.upper())
        self.reject(self.inputs(p), "ALIAS_SCOPE", "endpoints.*.internalOrigin")

    def test_v4_managed_route_without_host(self):
        for change, code, field in (
                ("both", "CA_MISMATCH", "endpoints.*.caRef"),
                ("flow", "MISSING_FLOW", "networks.*.flows"),
                ("ca", "CA_MISMATCH", "endpoints.*.caRef"),
                ("tls", "TLS_NAME", "endpoints.*.tlsName"),
                ("san", "CERTIFICATE_TARGET", "pki.certificates.*.sans")):
            with self.subTest(change=change):
                p = v2()
                route = p["endpoints"]["bundle"]
                del route["hostId"]
                if change != "both":
                    route["internalOrigin"] = route["internalOrigin"].replace(
                        route["tlsName"], route["tlsName"].upper())
                if change in ("flow", "both"):
                    net = p["networks"]["net-2-core"]
                    net["flows"] = [f for f in net["flows"] if f["endpointId"] != "bundle"]
                if change in ("ca", "both"):
                    route["caRef"] = "ref:other"
                elif change == "tls":
                    route["tlsName"] = "other.invalid"
                elif change == "san":
                    route["publicOrigin"] = "https://other.invalid"
                self.reject(self.inputs(p), code, field)

    def test_v4_external_and_ambiguous_routes_without_host(self):
        p = v2()
        route = p["endpoints"]["bundle"]
        del route["hostId"]
        generate.build(*self.inputs(p))  # The exact listener and its flow are unambiguous.
        net = p["networks"]["net-2-core"]
        net["flows"] = [f for f in net["flows"] if f["endpointId"] != "bundle"]
        managed = route.copy()
        route.update(internalOrigin="https://external.invalid", tlsName="external.invalid", caRef="ref:external")
        generate.build(*self.inputs(p))
        route.update(managed)
        address = str(ip_network(p["networks"]["net-2-edge"]["cidr"])[20])
        p["endpoints"]["second"] = dict(p["endpoints"]["gateway"], hostId="edge", listenAddress=address)
        p["pki"]["certificates"]["second"] = dict(p["pki"]["certificates"]["gateway"], hostId="edge")
        self.reject(self.inputs(p), "AMBIGUOUS_LISTENER", "endpoints.*.internalOrigin")

    def test_v4_iam_alias_scope_for_each_destination(self):
        for field in ("issuer", "tokenEndpoint", "jwks", "introspection"):
            with self.subTest(field=field):
                p = v2()
                iam = p["iam"]
                alias = "alias.invalid"
                p["networks"]["net-2-core"]["aliases"]["gateway"].append(alias.upper())
                iam.update(kind="existing-iam", issuer="https://external.invalid/issuer")
                del iam["realm"]
                iam[field] = f"https://{alias}/fixture"
                self.reject(self.inputs(p), "ALIAS_SCOPE", "iam." + field)

    def test_v4_iam_alias_shared_network_only(self):
        for p in (v1(), v2()):
            net = next(iter(p["networks"].values()))
            net["aliases"]["gateway"].append("alias.invalid")
            for key in ("issuer", "tokenEndpoint", "jwks", "introspection"):
                p["iam"][key] = "https://alias.invalid" + urlsplit(p["iam"][key]).path
            if len(p["hosts"]) == 1:
                generate.build(*self.inputs(p))
            else:
                self.reject(self.inputs(p), "ALIAS_SCOPE", "iam.issuer")

    def test_v4_infrastructure_listener_address(self):
        p = v1(ipv6=False)  # Includes IPv4 broadcast and wildcard checks.
        subnet = ip_network(p["networks"]["net-1-core"]["cidr"])
        db = p["endpoints"]["db"]
        for label, address, code in (
                ("network", subnet.network_address, "LISTENER_ADDRESS"),
                ("broadcast", subnet.broadcast_address, "LISTENER_ADDRESS"),
                ("allocated", p["endpoints"]["udp"]["listenAddress"], "LISTENER_ADDRESS"),
                ("outside", subnet.broadcast_address + 1, "LISTENER_NETWORK")):
            with self.subTest(label=label):
                db["listenAddress"] = str(address)
                self.reject(self.inputs(p), code, "endpoints.*.listenAddress")
        db["listenAddress"] = p["endpoints"]["lake"]["listenAddress"]
        generate.build(*self.inputs(p))  # Infrastructure can share a host address on distinct ports.
        db["listenAddress"] = str(ip_network((0, 0))[0])
        generate.build(*self.inputs(p))

    def test_v4_literal_origin_must_reach_listener(self):
        for key, ipv6 in (("db", False), ("db", True), ("semantic", False), ("bundle", True)):
            for wildcard in (False, True):
                with self.subTest(key=key, ipv6=ipv6, wildcard=wildcard):
                    p = v1(ipv6=ipv6)
                    ref = "gateway" if key == "bundle" else key
                    listener = p["endpoints"][ref]
                    route = p["endpoints"][key]
                    scheme = urlsplit(route["internalOrigin"]).scheme
                    valid = listener["listenAddress"]
                    if wildcard:
                        listener["listenAddress"] = str(ip_network((bytes(16 if ipv6 else 4), 0))[0])
                    for address in (valid, p["endpoints"]["udp"]["listenAddress"]):
                        host = f"[{address}]" if ipv6 else address
                        route["internalOrigin"] = f"{scheme}://{host}:{listener['listenPort']}"
                        p["pki"]["certificates"][ref]["sans"].append(address)
                        if address == valid:
                            generate.build(*self.inputs(p))
                        else:
                            self.reject(self.inputs(p), "ORIGIN_ADDRESS", "endpoints.*.internalOrigin")

    def test_v4_wildcard_literal_requires_reachability_on_destination_network(self):
        p = v1(ipv6=False)
        subnet = ip_network(p["networks"]["net-1-core"]["cidr"])
        second = ip_network((int(subnet.network_address) + subnet.num_addresses, subnet.prefixlen))
        p["networks"]["other"] = dict(hostId="core", cidr=str(second), allocations={}, aliases={}, flows=[])
        db = p["endpoints"]["db"]
        address = str(second[20])
        db.update(listenAddress=str(ip_network((0, 0))[0]),
                  internalOrigin=f"postgresql://{address}:{db['listenPort']}")
        p["pki"]["certificates"]["db"]["sans"].append(address)
        self.reject(self.inputs(p), "NETWORK_UNREACHABLE", "modules.*.databaseId")
        flow = {"fromHostId": "core", "endpointId": "db", "protocol": "postgresql"}
        p["networks"]["other"]["flows"].append(flow)
        generate.build(*self.inputs(p))

    def test_v4_gateway_checks_first_listener_address_before_next_service(self):
        p = v1()
        p["endpoints"]["onboarding"]["listenAddress"] = p["endpoints"]["udp"]["listenAddress"]
        manifest = approved(p)
        manifest["gateways"]["gateway"]["services"]["ouf-semantic-registry"] = MARKER
        p["release"]["manifestSha256"] = sha(manifest)
        self.reject(self.inputs(p, manifest), "LISTENER_ADDRESS", "endpoints.*.listenAddress")

    def test_v4_native_transport_publisher(self):
        p = v1()
        manifest = approved(p)
        package = manifest["packages"]["udp"]
        package["ci"]["manifestSchema"] = contract.VERTICAL_MOCK_SCHEMA
        p["release"]["manifestSha256"] = sha(manifest)
        with patch.object(consumers.transport, "select", side_effect=AssertionError):
            with self.assertRaisesRegex(contract.Held, "^MODULE_PROFILE_MISMATCH$"):
                consumers.transport.transport(package, package["ci"]["runId"], package["ci"]["artifactId"], self.root)
        self.reject(self.inputs(p, manifest), "TRANSPORT_REJECTED", "manifest.packages.*.ci.manifestSchema")

    def test_v4_onboarding_transport_requires_prefix_for_semantic_schema(self):
        p = v1()
        manifest = approved(p)
        package = manifest["packages"]["onboarding"]
        ci = package["ci"]
        self.assertNotIn("artifactPrefix", ci)
        ci["manifestSchema"] = contract.SEMANTIC_SCHEMA
        p["release"]["manifestSha256"] = sha(manifest)
        with patch.object(consumers.transport, "github", side_effect=AssertionError):
            with self.assertRaisesRegex(KeyError, "artifactPrefix"):
                consumers.transport.transport(package, ci["runId"], ci["artifactId"], self.root)
        self.reject(self.inputs(p, manifest), "TRANSPORT_REJECTED", "manifest.packages.*.ci.artifactPrefix")

    def test_v4_shared_directory_native_custody(self):
        for change in ("uid", "mode"):
            with self.subTest(change=change):
                p = v1()
                writer = p["modules"]["semantic"]
                writer["binds"].append({"target": "/export", "volumeId": "catalog", "mode": "rw"})
                if change == "uid":
                    p["modules"]["udp"]["uid"] += 1
                else:
                    p["storage"]["volumes"]["catalog"]["mode"] = "0770"
                field = "modules.*.binds[1].volumeId" if change == "uid" else "storage.volumes.*.mode"
                self.reject(self.inputs(p), "BIND_SOURCE_CUSTODY", field)

    def test_v4_root_owned_directory_requires_reader_group_access(self):
        p = v1()
        volume = p["storage"]["volumes"]["catalog"]
        volume["uid"] = 0
        generate.build(*self.inputs(p))
        volume["gid"] += 1
        self.reject(self.inputs(p), "VOLUME_ACCESS", "modules.*.binds[1].volumeId")

    def test_v4_ready_reserved_restart_names(self):
        for token in ("retired", "RETAINED", "Before-"):
            with self.subTest(token=token):
                p = v2()
                p["modules"]["mcp"]["container"] = f"fixture-{token}-mcp"
                facts = facts_by_host(p)
                facts["edge"]["instances"]["mcp"] = ready(p, "mcp")
                self.reject(self.inputs(p, facts=facts), "RESTART_REJECTED", "modules.*.container")

    def test_v4_mcp_equivalent_destination(self):
        p = v1()
        for key in ("gateway", "bundle", "recovery", "semantic-route", "identity", "staging"):
            ep = p["endpoints"][key]
            ep["internalOrigin"] = f"https://{ep['tlsName']}:443"
        p["endpoints"]["gateway"]["listenPort"] = p["modules"]["gateway"]["readiness"]["port"] = 443
        recovery = p["endpoints"]["recovery"]
        recovery["internalOrigin"] = "https://" + recovery["tlsName"].upper()
        generate.build(*self.inputs(p))
        recovery["path"] = p["endpoints"]["bundle"]["path"]
        self.reject(self.inputs(p), "DUPLICATE_DESTINATION", "modules.*.endpointIds")

    def test_v4_duplicate_original_bytes_and_cli_redaction(self):
        args = self.inputs(v1())
        raw = args[0].read_bytes().replace(b'"runnerName":', b'"runnerName":"x","runnerName":')
        args[0].write_bytes(raw)
        self.reject(args, "DUPLICATE_KEY", "hosts.*.runnerName")
        p = v1()
        p["iam"]["clients"]["mcp"]["claims"]["password"] = MARKER
        path, manifest, facts = self.inputs(p)
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(list(map(str, ["generate", "--profile", path, "--manifest", manifest,
                                                "--facts", *facts[0], "--output", self.out]))), 2)
        self.assertEqual(json.loads(err.getvalue()), {"code": "INLINE_CREDENTIAL",
                                                       "field": "$.iam.clients.*.claims"})
        self.assertFalse(self.out.exists())

    def test_v4_listener_bind_scope_and_wildcard(self):
        for p in (v1(ipv6=False), v2()):
            ep = p["endpoints"]["mcp"]
            port = p["endpoints"]["udp"]["listenPort"]
            ep.update(listenPort=port, internalOrigin=f"https://{ep['tlsName']}:{port}")
            p["modules"]["mcp"]["readiness"]["port"] = port
            generate.build(*self.inputs(p))
            ep["listenAddress"] = str(ip_network((0, 0))[0])
            if len(p["hosts"]) == 2:
                generate.build(*self.inputs(p))
            else:
                self.reject(self.inputs(p), "LISTENER_COLLISION", "endpoints.*.listenPort")
                ep["listenAddress"] = p["endpoints"]["udp"]["listenAddress"]
                self.reject(self.inputs(p), "LISTENER_COLLISION", "endpoints.*.listenPort")

    def test_v4_shared_directory_and_tenant_boundary(self):
        p = v2()
        writer = p["modules"]["semantic"]
        writer["binds"].append({"target": "/export", "volumeId": "catalog", "mode": "rw"})
        generate.build(*self.inputs(p))
        writer["uid"] += 1
        self.reject(self.inputs(p), "VOLUME_OWNER", "modules.*.binds[1].volumeId")
        writer["uid"] -= 1
        p["modules"]["mcp"]["binds"].append({"target": "/import", "volumeId": "catalog", "mode": "ro"})
        self.reject(self.inputs(p), "VOLUME_HOST", "modules.*.binds[3].volumeId")
        p["modules"]["mcp"]["binds"].pop()
        p["tenants"]["separate"] = copy.deepcopy(p["tenants"]["tenant-2"])
        writer["tenantIds"] = ["separate"]
        self.reject(self.inputs(p), "TENANT_MISMATCH", "modules.*.binds[1].volumeId")
        writer["tenantIds"] = ["tenant-2"]
        p["storage"]["volumes"]["duplicate"] = copy.deepcopy(p["storage"]["volumes"]["catalog"])
        self.reject(self.inputs(p), "PATH_OVERLAP", "storage.volumes.*.path")

    def test_v4_same_socket_on_different_hosts(self):
        p = v2()
        core, edge = p["networks"].values()
        edge["cidr"] = core["cidr"]
        edge["allocations"]["mcp"] = core["allocations"]["udp"]
        listener = p["endpoints"]["mcp"]
        port = p["endpoints"]["udp"]["listenPort"]
        listener.update(listenAddress=edge["allocations"]["mcp"], listenPort=port,
                        internalOrigin=f"https://{listener['tlsName']}:{port}")
        p["modules"]["mcp"]["readiness"]["port"] = port
        generate.build(*self.inputs(p))

    def test_v4_native_gateway_and_projection_rejections(self):
        p = v2()
        manifest = approved(p)
        manifest["gateways"]["gateway"]["source"]["workflow"] = "fixture"
        p["release"]["manifestSha256"] = sha(manifest)
        self.reject(self.inputs(p, manifest), "GATEWAY_REQUEST", "manifest.gateways.*.source")

        def incorrect_destination(*args):
            hosts = project(*args)
            rows = hosts["edge"]["modules"]["mcp"]["install"]["env"]
            next(r for r in rows if r["name"] == "MCP_GATEWAY_ENDPOINT")["value"] = "https://other.invalid"
            return hosts

        with patch.object(generate, "project", incorrect_destination):
            self.reject(self.inputs(p), "MCP_ENDPOINT", "modules.*.endpointIds.gateway")

    def test_v4_remote_tls_protocol_and_local_alias_on_another_network(self):
        p = v2()
        core = p["networks"]["net-2-core"]
        for ref in ("gateway", "recovery", "bundle", "staging", "identity", "semantic-route"):
            ep = p["endpoints"][ref]
            ep["internalOrigin"] = ep["internalOrigin"].replace("https:", "http:")
        for flow in core["flows"]:
            flow["protocol"] = "http"
        self.reject(self.inputs(p), "TLS_REQUIRED", "endpoints.*.internalOrigin")
        p = v2()
        core = p["networks"]["net-2-core"]
        core["flows"][0]["protocol"] = "other"
        self.reject(self.inputs(p), "FLOW_PROTOCOL", "networks.*.flows[0].protocol")
        p = v1()
        net = p["networks"]["net-1-core"]
        subnet = ip_network(net["cidr"])
        second = ip_network((int(subnet.network_address) + subnet.num_addresses, subnet.prefixlen))
        p["networks"]["other"] = dict(hostId="core", cidr=str(second), allocations={"mcp": str(second[2])},
                                       aliases={}, flows=[])
        del net["allocations"]["mcp"], net["aliases"]["mcp"]
        p["modules"]["mcp"]["networkIds"] = ["other"]
        p["endpoints"]["mcp"]["listenAddress"] = str(second[2])
        self.reject(self.inputs(p), "NETWORK_UNREACHABLE", "modules.*.databaseId")
        for key in ("db", "gateway", "bundle", "recovery"):
            net["flows"].append({"fromHostId": "core", "endpointId": key,
                                 "protocol": "postgresql" if key == "db" else "https"})
        generate.build(*self.inputs(p))
        net["aliases"]["gateway"].append(urlsplit(p["iam"]["issuer"]).hostname)
        self.reject(self.inputs(p), "ALIAS_SCOPE", "iam.issuer")
        net["aliases"]["gateway"].pop()
        net["aliases"]["gateway"].append(p["endpoints"]["gateway"]["tlsName"])
        self.reject(self.inputs(p), "ALIAS_SCOPE", "endpoints.*.internalOrigin")

    def test_v4_alias_and_flow_follow_effective_network(self):
        for p in (v1(), v2()):
            net = next(iter(p["networks"].values()))
            alias = "alias.invalid"
            net["aliases"]["gateway"].append(alias)
            for ref in ("gateway", "recovery", "bundle", "staging", "identity", "semantic-route"):
                ep = p["endpoints"][ref]
                ep.update(internalOrigin=f"https://{alias}:{p['endpoints']['gateway']['listenPort']}",
                          tlsName=alias)
            p["pki"]["certificates"]["gateway"]["sans"] = [alias]
            if len(p["hosts"]) == 1:
                generate.build(*self.inputs(p))
            else:
                self.reject(self.inputs(p), "ALIAS_SCOPE", "endpoints.*.internalOrigin")
        p = v2(True)
        core = p["networks"]["net-3-core"]
        other = p["networks"]["second"] = dict(hostId="core", cidr=core["cidr"],
                                                allocations={}, aliases={}, flows=[])
        self.reject(self.inputs(p), "SUBNET_OVERLAP", "networks.*.cidr")
        other["cidr"] = p["networks"]["net-3-store"]["cidr"]
        generate.build(*self.inputs(p))
        other["flows"].append(core["flows"].pop())
        self.reject(self.inputs(p), "FLOW_NETWORK", "networks.*.flows[0].endpointId")

    def test_v5_drift_and_remote_observer(self):
        p = v2(True)
        manifest = approved(p)
        manifest["deployCommit"] = "e" * 40
        self.reject(self.inputs(p, manifest), "MANIFEST_SOURCE", "manifest")
        manifest = approved(p)
        p["release"]["manifestSha256"] = sha("other")
        self.reject(self.inputs(p, manifest), "MANIFEST_DIGEST", "release.manifestSha256")
        args = self.inputs(p)
        args[2][0] = (args[2][0][0], sha("other"))
        self.reject(args, "FACTS_DIGEST", "facts")

        def wrong_reader(*args):
            hosts = project(*args)
            hosts["edge"]["modules"]["mcp"]["database"]["observer"]["a2Ref"] = p["hosts"]["edge"]["a2Ref"]
            return hosts

        with patch.object(generate, "project", wrong_reader):
            self.reject(self.inputs(p), "DATABASE_OBSERVER", "modules.*.databaseId")

    def test_v5_ready_reuse_across_hosts(self):
        p = v2()
        facts = facts_by_host(p)
        mcp = facts["edge"]["instances"]["mcp"] = ready(p, "mcp")
        udp = facts["core"]["instances"]["udp"] = ready(p, "udp")
        generate.build(*self.inputs(p, facts=facts))
        udp["observed"]["cid"] = mcp["observed"]["cid"]
        native = {**json.loads(udp["nativeReceipt"]), **udp["observed"]}
        udp.update(nativeReceipt=c4_bytes(native).decode(), receiptSha256=sha(native))
        self.reject(self.inputs(p, facts=facts), "RESOURCE_REUSED", "facts.instances.*.observed.cid")

    def test_t2_pins_native_reader_and_site_identity(self):
        config = iam_profile.CONFIG
        fixtures = config.parents[1] / "tools/iam_profile/fixtures"
        doc = iam_profile.materialize(iam_profile.read_json(config / "profile.template.json"),
                                      iam_profile.read_json(fixtures / "parameters.json"))
        bindings = iam_profile.read_json(fixtures / "before.json")["gatewayBindings"]
        p = v2()
        iam = p["iam"]
        p["features"]["t2"] = True
        iam["t2ProfileRef"] = "ref:iam/t2"
        doc.update(installationId=p["site"]["installationId"], providerId=iam["providerId"])
        doc["trust"].update({k: iam[k] for k in ("issuer", "introspection", "jwks", "caRef")})
        doc["trust"]["gatewayOrigin"] = p["endpoints"]["gateway"]["internalOrigin"]
        for key in ("gateway", "ingestion"):
            iam["clients"][key]["audience"] = bindings["gatewayAudience"]
        for k in ("clientId", "secretRef", "audience", "scopes"):
            iam["clients"]["mcp"][k] = doc["clients"]["mcp"][k]
        p["modules"]["mcp"]["binds"][0]["secretRef"] = iam["clients"]["mcp"]["secretRef"]
        args = self.inputs(p)
        self.reject(args, "T2_INPUT_REQUIRED", "iam.t2ProfileRef")

        def files():
            return (iam["t2ProfileRef"], self.write("t2", doc), iam_profile.digest(doc),
                    self.write("bindings", bindings), iam_profile.digest(bindings))

        inputs = files()
        first = generate.build(*args, t2=inputs)
        self.assertEqual(first["plan"]["checks"]["t2"]["status"], "VERIFIED")
        doc["providerId"] = "other"
        self.write("t2", doc)
        self.reject(args, "T2_DIGEST", "iam.t2ProfileRef", t2=inputs)
        self.reject(args, "T2_TRUST", "iam.t2ProfileRef", t2=files())
        doc["providerId"] = iam["providerId"]
        bindings["gatewayAudience"] = "other"
        self.reject(args, "T2_REJECTED", "iam.t2ProfileRef", t2=files())

    def test_last_native_rejection_preserves_previous_batch(self):
        p = v2(True)
        prior = self.root / "prior"
        generate.generate(*self.inputs(p), prior)
        p["site"]["revision"] += 1
        args = self.inputs(p)

        def snapshot():
            return {f: f.read_bytes() if f.is_file() else None for f in self.root.rglob("*")}

        before = snapshot()
        original = consumers.restart.name
        last = p["modules"]["mcp"]["networkIds"][0]

        def reject_last(name):
            if name == last:
                raise consumers.restart.Held(MARKER)
            original(name)

        with patch.object(consumers.restart, "name", side_effect=reject_last), patch.object(generate, "_write") as write:
            self.reject(args, "RESTART_REJECTED", "modules.*.readiness")
            write.assert_not_called()
        self.assertEqual(before, snapshot())

    def test_mcp_native_publisher_and_token_filters(self):
        p = v1(ipv6=False)  # The native frame requires IPv4 before checking CI pins.
        batch = generate.build(*self.inputs(p))
        spec = batch["hosts"]["core"]["modules"]["mcp"]
        section = spec["install"]
        token = "MCP_OIDC_TOKEN_ENDPOINT"
        with self.assertRaisesRegex(frame_spec.SpecHeld, "^SECRET_ENV_DENIED$"):
            frame_spec.validate_env([{"name": token, "value": section["deferredEnv"][token]}])
        # Isolate the last install filter with a complete synthetic validation copy.
        # No DB observation, command or filesystem path below enters a site plan.
        candidate = dict(schema=install_contract.SCHEMA, module="mcp", container=spec["container"],
                         ci=spec["ci"], networks=spec["networks"], install=dict(user=section["user"],
                         failedName="fixture-failed"), readiness=dict(spec["readiness"], acceptStatus=[204]),
                         gate={"command": ["fixture"]}, migration=dict(mode="none", rollbackCompatible=True,
                         database=dict(postgresCid=sha("synthetic"), socket="/fixture/socket",
                                       urlEnv="FIXTURE_DATABASE_URL", version=1), migrations=[]))
        for name in ("inbox", "journal", "dockerSocket", "nsenter"):
            candidate[name] = str(self.root / name)
        self.assertEqual(candidate["ci"]["publisherFormat"], "acquisition-mcp")
        self.assertNotIn("manifestSchema", candidate["ci"])
        contract.validate_ci(candidate["ci"])
        with self.assertRaisesRegex(frame_spec.SpecHeld, "^CI_PINS_REQUIRED$"):
            install_contract.validate(candidate)
