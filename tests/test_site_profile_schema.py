"""C1-C3 format tests only. PET-authorization-033 still requires operational evidence."""

import io
import json
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout
from ipaddress import IPv6Network
from unittest.mock import patch
from urllib.parse import urlsplit

from site_profile_fixture import v1, v2, v3
from tools.site_profile import Invalid, loads, read_profile, validate
from tools.site_profile.credential_schema import credential_patterns
from tools.site_profile.schema import SCHEMA


_MARKER = "SYNTHETIC_PRIVATE_INPUT"
_DELETE = object()


def schema_cases():
    """Shared corpus for the reader and an independent offline 2020-12 validator."""
    for profile in v3():
        yield profile, None
    profile = v1()
    profile["features"]["t2"] = True
    profile["iam"]["t2ProfileRef"] = "ref:iam/t2"
    profile["modules"]["mcp"]["readiness"]["port"] = 65535
    profile["endpoints"]["gateway"]["listenPort"] = 1
    yield profile, None
    profile = v1()
    profile["iam"]["kind"] = "existing-iam"
    del profile["iam"]["realm"]
    del profile["hosts"]["core"]["seedRef"]
    del profile["iam"]["clients"]["udp"]["secretRef"]
    profile["modules"]["spare"] = {"module": "udp", "enabled": False}
    yield profile, None
    profile = v1()
    profile["modules"]["spare"] = {"module": "semantic", "enabled": False,
                                   "endpointIds": {"listen": "semantic"}}
    yield profile, None
    profile = v1()
    profile["modules"]["semantic"]["settings"]["mirror"] = True
    yield profile, None
    profile = v1()
    subnet = IPv6Network((bytes.fromhex("20010db8") + bytes(12), 64))
    profile["networks"]["net-1-core"]["cidr"] = str(subnet)
    profile["endpoints"]["mcp"]["listenAddress"] = str(subnet[1])
    profile["endpoints"]["mcp"]["internalOrigin"] = f"https://[{subnet[1]}]:65535"
    profile["iam"]["issuer"] = f"https://[{subnet[2]}]/fixture"
    profile["release"]["versions"]["image"] = "component:3.0"
    yield profile, None
    profile = v1(ipv6=False)
    address = profile["endpoints"]["mcp"]["listenAddress"]
    cidr = profile["networks"]["net-1-core"]["cidr"]
    profile["endpoints"]["mcp"]["internalOrigin"] = f"https://{address}:1"
    profile["release"]["versions"]["image"] = "component@sha256:" + "c" * 64
    yield profile, None
    for missing, expected in (
        (None, None),
        ("file", ("MISSING_FIELD", "$.modules.*.settings.OUF_SCHEMA_GOV_CLIENT_SECRET_FILE")),
        ("gateway", ("MISSING_FIELD", "$.modules.*.endpointIds.gateway")),
        ("r3", ("INVALID_VALUE", "$.modules.*.settings.OUF_SCHEMA_GOV_ENABLED")),
    ):
        profile = v1()
        profile["features"]["r3"] = missing != "r3"
        semantic = profile["modules"]["semantic"]
        semantic["springProfiles"] = ["fixture"]
        semantic["settings"]["OUF_SCHEMA_GOV_ENABLED"] = True
        if missing != "file":
            semantic["settings"]["OUF_SCHEMA_GOV_CLIENT_SECRET_FILE"] = "/private/provider"
            semantic["binds"].append({"secretRef": "ref:provider", "mode": "ro",
                                      "target": "/private/provider"})
        if missing != "gateway":
            semantic["endpointIds"]["gateway"] = "gateway"
        yield profile, expected
    for name in v1():
        profile = v1()
        del profile[name]
        yield profile, ("MISSING_FIELD", "$." + name)
    for path, replacement, code, field in (
        ("contract", "ouf.site-profile.v2", "INVALID_VALUE", "contract"),
        ("site/revision", True, "WRONG_TYPE", "site.revision"),
        ("site/revision", 0, "OUT_OF_RANGE", "site.revision"),
        ("site/domains", [], "EMPTY_LIST", "site.domains"),
        ("site/entityId", None, "WRONG_TYPE", "site.entityId"),
        ("site/timeZone", "   ", "INVALID_FORMAT", "site.timeZone"),
        ("hosts", {}, "EMPTY_MAP", "hosts"),
        ("hosts/core/runnerName", "", "INVALID_FORMAT", "hosts.*.runnerName"),
        ("hosts/core/capacity/memoryBytes", "1", "WRONG_TYPE", "hosts.*.capacity.memoryBytes"),
        ("hosts/core/paths/rootClone", "relative", "INVALID_FORMAT", "hosts.*.paths.rootClone"),
        ("hosts/core/a2Ref", "", "INVALID_FORMAT", "hosts.*.a2Ref"),
        ("networks/net-1-core/flows", [{}], "MISSING_FIELD", "networks.*.flows[0].fromHostId"),
        ("networks/net-1-core/aliases/udp", "alias", "WRONG_TYPE", "networks.*.aliases.*"),
        ("networks/net-1-core/cidr", "ab/150", "INVALID_FORMAT", "networks.*.cidr"),
        ("networks/net-1-core/cidr", cidr.split("/")[0] + "/33", "INVALID_FORMAT", "networks.*.cidr"),
        ("networks/net-1-core/cidr", f"{subnet.network_address}/129", "INVALID_FORMAT",
         "networks.*.cidr"),
        ("networks/net-1-core/allocations/mcp", "ab", "INVALID_FORMAT", "networks.*.allocations.*"),
        ("endpoints/mcp/listenAddress", "ab", "INVALID_FORMAT", "endpoints.*.listenAddress"),
        ("endpoints/db/internalOrigin", "https://bad..name", "INVALID_FORMAT",
         "endpoints.*.internalOrigin"),
        ("endpoints/db/internalOrigin", "postgresql://bad..name", "INVALID_FORMAT",
         "endpoints.*.internalOrigin"),
        ("endpoints/mcp/publicOrigin", "https://-bad.invalid", "INVALID_FORMAT",
         "endpoints.*.publicOrigin"),
        ("iam/issuer", "https://bad..name/fixture", "INVALID_FORMAT", "iam.issuer"),
        ("iam/issuer", f"https://[ab]/[{subnet[1]}]", "INVALID_FORMAT", "iam.issuer"),
        ("iam/issuer", f"https://999/https://{address}", "INVALID_FORMAT", "iam.issuer"),
        ("endpoints/mcp/listenPort", 65536, "OUT_OF_RANGE", "endpoints.*.listenPort"),
        ("endpoints/mcp/listenPort", 0, "OUT_OF_RANGE", "endpoints.*.listenPort"),
        ("endpoints/mcp/listenPort", "80", "WRONG_TYPE", "endpoints.*.listenPort"),
        ("endpoints/mcp/listenAddress", _DELETE, "MISSING_FIELD", "endpoints.*.listenAddress"),
        ("endpoints/mcp/hostId", _DELETE, "MISSING_FIELD", "endpoints.*.hostId"),
        ("endpoints/db/internalOrigin", "https://db.invalid/path", "INVALID_FORMAT",
         "endpoints.*.internalOrigin"),
        ("endpoints/db/internalOrigin", "postgresql://db.invalid:65536", "INVALID_FORMAT",
         "endpoints.*.internalOrigin"),
        ("endpoints/mcp/publicOrigin", f"https://{_MARKER}@test.invalid", "INVALID_FORMAT",
         "endpoints.*.publicOrigin"),
        ("iam/kind", "unspecified", "INVALID_VALUE", "iam.kind"),
        ("iam/realm", _DELETE, "MISSING_FIELD", "iam.realm"),
        ("iam/issuer", "http://iam.invalid", "INVALID_FORMAT", "iam.issuer"),
        ("iam/tokenEndpoint", f"https://iam.invalid?key={_MARKER}", "INVALID_FORMAT",
         "iam.tokenEndpoint"),
        ("iam/clients/mcp/secretRef", _MARKER, "INVALID_FORMAT", "iam.clients.*.secretRef"),
        ("iam/clients/mcp/secretRef", "ref:../x", "INVALID_FORMAT", "iam.clients.*.secretRef"),
        ("iam/clients/mcp/claims/tenant", "ref:forbidden", "INVALID_FORMAT",
         "iam.clients.*.claims.*"),
        ("iam/clients/mcp/claims/secretRef", _MARKER, "INVALID_KEY", "iam.clients.*.claims.*"),
        ("iam/clients/mcp/password", _MARKER, "UNKNOWN_FIELD", "iam.clients.*.?"),
        ("iam/t2ProfileRef", "ref:unused", "FORBIDDEN_FIELD", "iam.t2ProfileRef"),
        ("features/t2", True, "MISSING_FIELD", "iam.t2ProfileRef"),
        ("features/vertical", 0, "WRONG_TYPE", "features.vertical"),
        ("pki/renewBeforeDays", -1, "OUT_OF_RANGE", "pki.renewBeforeDays"),
        ("pki/certificates/db/keyRef", "ref:", "INVALID_FORMAT", "pki.certificates.*.keyRef"),
        ("storage/databases/mcp/migrationSecretRef", _DELETE, "MISSING_FIELD",
         "storage.databases.*.migrationSecretRef"),
        ("storage/volumes/catalog/mode", 750, "WRONG_TYPE", "storage.volumes.*.mode"),
        ("storage/s3/lake/pathStyle", 1, "WRONG_TYPE", "storage.s3.*.pathStyle"),
        ("modules/mcp/module", "unlisted", "INVALID_VALUE", "modules.*.module"),
        ("modules/mcp/dependsOn", ["gateway", "gateway"], "DUPLICATE_ITEM",
         "modules.*.dependsOn[1]"),
        ("modules/mcp/clientId", _DELETE, "MISSING_FIELD", "modules.*.clientId"),
        ("modules/mcp/endpointIds/recovery", _DELETE, "MISSING_FIELD", "modules.*.endpointIds.recovery"),
        ("modules/udp/endpointIds/recovery", "gateway", "UNKNOWN_FIELD", "modules.*.endpointIds.?"),
        ("modules/udp/s3Id", _DELETE, "MISSING_FIELD", "modules.*.s3Id"),
        ("modules/gateway/s3Id", "lake", "FORBIDDEN_FIELD", "modules.*.s3Id"),
        ("modules/ingestion/springProfiles", _DELETE, "MISSING_FIELD", "modules.*.springProfiles"),
        ("modules/ingestion/settings/OUF_ING_VERTICAL_ENABLED", True, "INVALID_VALUE",
         "modules.*.settings.OUF_ING_VERTICAL_ENABLED"),
        ("modules/udp/limits/cpuMillis", -1, "OUT_OF_RANGE", "modules.*.limits.cpuMillis"),
        ("modules/mcp/readiness/port", 65536, "OUT_OF_RANGE", "modules.*.readiness.port"),
        ("modules/mcp/binds/0/mode", "rw", "INVALID_VALUE", "modules.*.binds[0].mode"),
        ("modules/mcp/binds/0/volumeId", "catalog", "FORBIDDEN_FIELD", "modules.*.binds[0].volumeId"),
        ("modules/mcp/binds/0/secretRef", _DELETE, "MISSING_FIELD", "modules.*.binds[0].volumeId"),
        ("modules/mcp/settings/MCP_DATABASE_URL", _MARKER, "UNKNOWN_FIELD", "modules.*.settings.?"),
        ("modules/mcp/settings/MCP_OIDC_CLIENT_SECRET_FILE", "ref:client", "INVALID_FORMAT",
         "modules.*.settings.MCP_OIDC_CLIENT_SECRET_FILE"),
        ("modules/semantic/settings/OUF_DISCOVERY_WORKER_ENABLED", True, "INVALID_VALUE",
         "modules.*.settings.OUF_DISCOVERY_WORKER_ENABLED"),
        ("modules/semantic/settings/mirror", _DELETE, "MISSING_FIELD", "modules.*.settings.mirror"),
        ("modules/semantic/settings/mirror", 1, "WRONG_TYPE", "modules.*.settings.mirror"),
        ("modules/onboarding/settings/OUF_ONBOARDING_FILES_CSV_MAX_BYTES", False, "WRONG_TYPE",
         "modules.*.settings.OUF_ONBOARDING_FILES_CSV_MAX_BYTES"),
        ("release/manifestSha256", "F" * 64, "INVALID_FORMAT", "release.manifestSha256"),
        ("release/deployCommit", "main", "INVALID_FORMAT", "release.deployCommit"),
        ("release/versions", {"system": "1.0"}, "MISSING_FIELD", "release.versions.tools"),
        ("release/versions/system", _DELETE, "MISSING_FIELD", "release.versions.system"),
        ("release/versions/tools", _DELETE, "MISSING_FIELD", "release.versions.tools"),
        ("release/versions/image", _DELETE, "MISSING_FIELD", "release.versions.image"),
        ("release/versions/image", "latest", "INVALID_FORMAT", "release.versions.*"),
        ("release/versions/image", "component:latest", "INVALID_FORMAT", "release.versions.*"),
        ("release/versions/tools", "tool:Latest", "INVALID_FORMAT", "release.versions.*"),
        ("release/versions/image", "component:stable", "INVALID_FORMAT", "release.versions.*"),
        ("release/versions/image", "sha256:1", "INVALID_FORMAT", "release.versions.*"),
        ("release/maxElapsedSeconds", 0, "OUT_OF_RANGE", "release.maxElapsedSeconds"),
        (_MARKER, _MARKER, "UNKNOWN_FIELD", "?"),
    ):
        profile = v1()
        *parents, key = path.split("/")
        parent = profile
        for part in parents:
            parent = parent[int(part) if isinstance(parent, list) else part]
        if replacement is _DELETE:
            del parent[key]
        else:
            parent[key] = replacement
        yield profile, (code, "$." + field)
    for key in ("", " ", "a/b", "a\\b", "..", "ref:private", "x\n"):
        profile = v1()
        profile["tenants"][key] = profile["tenants"].pop("tenant-1")
        yield profile, ("INVALID_KEY", "$.tenants.*")
    for module in v1()["modules"]:
        profile = v1()
        profile["modules"][module]["settings"]["secretRef"] = "ref:forbidden"
        yield profile, ("UNKNOWN_FIELD", "$.modules.*.settings.?")
    profile = v1(ipv6=True)
    profile["networks"]["net-1-core"]["cidr"] = f"{subnet.network_address}/33"
    yield profile, None
    profile = v1(ipv6=True)
    profile["endpoints"]["mcp"]["internalOrigin"] = f"https://{subnet[1]}:1"
    yield profile, ("INVALID_FORMAT", "$.endpoints.*.internalOrigin")
    # Use a valid version so that only the key can cause rejection in either map.
    for key in ("PGPASSWORD", "db:PGPASSWORD", "service:client:Secret", "db:password"):
        profile = v1(ipv6=False)
        profile["release"]["versions"][key] = "1.0"
        yield profile, ("INLINE_CREDENTIAL", "$.release.versions")
        profile = v1(ipv6=False)
        profile["iam"]["clients"]["mcp"]["claims"][key] = "1.0"
        yield profile, ("INLINE_CREDENTIAL", "$.iam.clients.*.claims")
    for key in ("dbPassword", "APIKeyId", "connection:string:mode", "db:Key:role",
                "sslpassword", "snmp:community", "db:REDISCLI_AUTH", "docker_auth_config",
                "token:configFile", "secretFile:role", "db:passwordEnv"):
        profile = v1()
        profile["iam"]["clients"]["mcp"]["claims"][key] = "SYNTHETIC_ENV"
        yield profile, ("INLINE_CREDENTIAL", "$.iam.clients.*.claims")
    profile = v1()
    profile["iam"]["clients"]["mcp"]["claims"]["passwordEnv"] = "1.0"
    yield profile, ("INLINE_CREDENTIAL", "$.iam.clients.*.claims")
    profile = v1()
    profile["release"]["versions"]["passwordEnv"] = "SYNTHETIC_ENV"
    yield profile, ("INVALID_FORMAT", "$.release.versions.*")
    profile = v1()
    profile["iam"]["clients"]["mcp"]["claims"]["passwordEnv"] = "SYNTHETIC_ENV"
    profile["release"]["versions"]["passwordEnv"] = "V1"
    for key in ("db:engine", "tokenizer", "publicKeyId", "db:passwordFile", "secretFile:configFile"):
        profile["release"]["versions"][key] = "1.0"
    yield profile, None


class SiteProfileTest(unittest.TestCase):
    def test_debian_package_versions(self):
        profile = v1()
        versions = profile["release"]["versions"]
        versions.update(openssl="3.5.10-1~deb13u1", git="1:2.47.3-0+deb13u1")
        self.assertEqual(loads(json.dumps(profile)), profile)
        for char in (" ", "/", "$", ";", "|", "&", chr(96), "\n"):
            versions["openssl"] = "3.5.10-1~deb13u1" + char
            with self.subTest(char=char):
                self.assert_invalid(validate, profile, ("INVALID_FORMAT", "$.release.versions.*"))

    def assert_invalid(self, function, data, expected):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out), self.assertRaises(Invalid) as caught:
            function(data)
        error = caught.exception
        self.assertEqual((error.code, error.field), expected)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(_MARKER, repr(error))
        self.assertIsNone(error.__context__)

    def test_schema_corpus(self):
        for index, (profile, expected) in enumerate(schema_cases()):
            with self.subTest(case=index):
                raw = json.dumps(profile, sort_keys=True).encode()
                if expected:
                    self.assert_invalid(validate, profile, expected)
                    self.assert_invalid(loads, raw, expected)
                else:
                    self.assertIs(validate(profile), profile)
                    self.assertTrue(loads(raw) == profile)

    def test_schema_corpus_without_reader_network_checks(self):
        # A Python-only rejection would hide an overly broad JSON Schema pattern.
        with patch("tools.site_profile.schema._network_value", return_value=True):
            for index, (profile, expected) in enumerate(schema_cases()):
                with self.subTest(case=index):
                    if expected:
                        self.assert_invalid(validate, profile, expected)
                    else:
                        validate(profile)

    def test_credential_keys_precede_value_format(self):
        profile = v1()
        versions = profile["release"]["versions"]
        claims = profile["iam"]["clients"]["mcp"]["claims"]
        for mapping, field in ((versions, "$.release.versions"), (claims, "$.iam.clients.*.claims")):
            for key in ("PGPASSWORD", "db:PGPASSWORD", "service:client:Secret"):
                with self.subTest(field=field, key=key), patch.dict(mapping, {key: _MARKER}):
                    expected = ("INLINE_CREDENTIAL", field)
                    self.assert_invalid(validate, profile, expected)
                    self.assert_invalid(loads, json.dumps(profile), expected)

    def test_schema_credential_rules_without_reader(self):
        # Exercise the schema even when the reader's early diagnostic masks a missing rule.
        definitions = SCHEMA["$defs"]
        for owner, name in (("release", "versions"), ("client", "claims")):
            rule = definitions[owner]["properties"][name]
            self.assertIn({"$ref": "#/$defs/credentialKeys"}, rule.get("allOf", []))
        patterns = definitions["credentialKeys"]["patternProperties"]
        self.assertEqual(patterns, credential_patterns())
        for index, (profile, expected) in enumerate(schema_cases()):
            if expected and expected[0] != "INLINE_CREDENTIAL":
                continue
            with self.subTest(case=index):
                maps = [profile["release"]["versions"]]
                maps.extend(client["claims"] for client in profile["iam"]["clients"].values())
                rejected = any(rule is False or not re.search(rule["pattern"], value)
                               for mapping in maps for key, value in mapping.items()
                               for pattern, rule in patterns.items() if re.search(pattern, key))
                self.assertEqual(rejected, expected is not None)

    def test_c7_topologies_and_iam(self):
        single, remote, split = v1(), v2(), v2(remote_db=True)
        for count, profile in enumerate((single, remote, split), 1):
            self.assertEqual(len(profile["hosts"]), count)
            self.assertFalse(any(profile["features"].values()))
            gateway = profile["modules"]["gateway"]["hostId"]
            self.assertEqual(profile["modules"]["mcp"]["hostId"] != gateway, count >= 2)
            self.assertEqual(profile["endpoints"]["db"]["hostId"] != gateway, count == 3)
        for before, after in ((single, remote), (remote, split)):
            self.assertEqual(before["modules"].keys(), after["modules"].keys())
            for name, module in before["modules"].items():
                if before is single and name == "mcp":
                    continue
                self.assertEqual(module["hostId"], after["modules"][name]["hostId"])
            self.assertNotEqual(before["hosts"]["core"]["dnsName"], after["hosts"]["core"]["dnsName"])
            old, new = (p["endpoints"]["gateway"] for p in (before, after))
            self.assertNotEqual(urlsplit(old["internalOrigin"]).hostname,
                                urlsplit(new["internalOrigin"]).hostname)
            self.assertNotEqual(old["listenPort"], new["listenPort"])
            self.assertNotEqual(before["tenants"].keys(), after["tenants"].keys())
            old_net, new_net = (p["modules"]["gateway"]["networkIds"][0] for p in (before, after))
            self.assertNotEqual(old_net, new_net)
            self.assertNotEqual(before["networks"][old_net]["cidr"], after["networks"][new_net]["cidr"])
        self.assertEqual({(len(p["hosts"]), p["iam"]["kind"]) for p in v3()},
                         {(n, k) for n in (1, 2, 3) for k in ("existing-iam", "keycloak-ouf")})

    def test_duplicate_keys_before_mapping(self):
        for raw, field in (
            ('{"contract":0,"contr\\u0061ct":1}', "$.contract"),
            ('{"site":{"revision":0,"revision":1}}', "$.site.revision"),
            ('{"hosts":{"MARK":0,"MARK":1}}', "$.hosts.*"),
            ('{"modules":{"MARK":{"binds":[{"mode":1,"mode":2}]}}}', "$.modules.*.binds[0].mode"),
            ('{"iam":{"MARK":0,"MARK":1}}', "$.iam.?"),
        ):
            self.assert_invalid(loads, raw.replace("MARK", _MARKER), ("DUPLICATE_KEY", field))

    def test_json_boundary(self):
        for data in (b"\xff", b"\xef\xbb\xbf{}", "{", _MARKER, None, "[" * 2000):
            self.assert_invalid(loads, data, ("INVALID_JSON", "$"))
        for raw in ("[]", "true", "null", "0"):
            self.assert_invalid(loads, raw, ("WRONG_TYPE", "$"))
        for token in ("NaN", "Infinity", "-Infinity", "1.0", "1e500"):
            self.assert_invalid(loads, '{"site":{"revision":' + token + "}}",
                                ("INVALID_NUMBER", "$.site.revision"))

    def test_file_boundary(self):
        with patch("pathlib.Path.read_bytes", return_value=json.dumps(v1()).encode()) as read:
            self.assertTrue(read_profile("fixture") == v1())
            read.assert_called_once_with()
        with patch("pathlib.Path.read_bytes", side_effect=OSError(_MARKER)):
            self.assert_invalid(read_profile, _MARKER, ("READ_FAILED", "$"))

    def test_local_checks_only(self):
        profile = v1()
        profile["modules"]["mcp"]["dependsOn"] = ["unresolved"]
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            validate(profile)  # Reference resolution belongs to task 03.
        profile["networks"]["net-1-core"]["cidr"] = profile["endpoints"]["mcp"]["listenAddress"] + "/24"
        self.assert_invalid(validate, profile, ("INVALID_FORMAT", "$.networks.*.cidr"))
        profile = v1()
        profile["pki"]["attestorPublicKeyRef"] = profile["pki"]["installerKeyRef"]
        self.assert_invalid(validate, profile, ("DUPLICATE_AUTHORITY_REF", "$.pki.attestorPublicKeyRef"))

    def test_schema_is_local(self):
        def visit(rule):
            if isinstance(rule, dict):
                if "$ref" in rule:
                    self.assertEqual(set(rule), {"$ref"})
                    self.assertTrue(rule["$ref"].startswith("#/$defs/"))
                    self.assertIn(rule["$ref"].split("/")[-1], SCHEMA["$defs"])
                self.assertNotIn("default", rule)
                for child in rule.values():
                    visit(child)
            elif isinstance(rule, list):
                for child in rule:
                    visit(child)
        visit(SCHEMA)
