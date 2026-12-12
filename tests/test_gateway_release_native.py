"""Real Admin API in a disposable, labelled GitHub-hosted Docker Engine."""
from contextlib import contextmanager, nullcontext
from http.client import HTTPConnection
from ipaddress import IPv4Network
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import test_gateway_release_runtime_key as runtime_fixture
from test_gateway_release import LEGACY_VARS, MARKER, REQ, ROOT, SECRET, artifact, bundle, mandate, operation, obsolete, retirement, row, verify
from gateway_admin import Admin, AdminRequestError, connect
from test_privileged_executor_native import GATE_SUBNET, NativeGateFixture
from pipeline import Cutover, until
import semantic
from semantic_dns_policy import SEMANTIC_BINDING
from store import Journal
from apisix_runtime_key import RuntimeKey
from gateway_policy import DELEGATION_ENV, START_ENV, START_FILE
from module_release import frame
from module_release.contract import Held as FrameHeld
from module_release.docker import Docker


PUBLISHER = dict(repository="GioNob/ouf-api-gateway", workflow="ci.yml", pullRequest=93,
                 sourceCommit="80aaea4bbe6e50d965bab82ad14c2182f05a6ef5", runId=44815101705,
                 runAttempt=1, artifactId=14668284707,
                 zipSha256="ab32a0b2a218b513e0b0827eb8e0ee441e4982a553c30b2a91061d23de39dd28")
BUNDLE_ZIP = Path(__file__).with_name("fixtures") / "gateway-release-bundle-44815101705.zip"
GATEWAY_SUBNET = IPv4Network("192.0.2.192/28")
GATEWAY_ALIAS = "upstream.fixture.test"
ISSUER = "http://127.0.0.1:9081"
DISCOVERY_PATH = "/.well-known/openid-configuration"
VALUES = {
    "caddy.oidcDiscoveryUrl": ISSUER + DISCOVERY_PATH,
    "gateway.delegationKeyEnv": "FIXTURE_DELEGATION_KEY",
    "gateway.issuerUrl": ISSUER,
    "gateway.oidcClientSecretRef": SECRET,
    "gateway.requiredAudience": "fixture-gateway",
    "gateway.semanticProposalOwnerKeyEnv": "FIXTURE_SEMANTIC_KEY",
    "gateway.sourceRevisionOwnerKeyEnv": "FIXTURE_REVISION_KEY",
    "iam.workloadClients.mcpServer": "fixture-mcp",
    "installationId": "fixture",
    "revision": "fixture-revision",
    "services.bindings.ouf-onboarding": "upstream.fixture.test",
    "services.bindings.ouf-semantic-registry": "upstream.fixture.test",
    "services.ports.ouf-onboarding": 18080,
    "services.ports.ouf-semantic-registry": 18081,
}


def published_request(run):
    req = dict(REQ, run=run, sourcePr=str(PUBLISHER["pullRequest"]), sourceRun=str(PUBLISHER["runId"]),
               artifact=str(PUBLISHER["artifactId"]), sourceCommit=PUBLISHER["sourceCommit"])
    return dict(req, digest=mandate.intent(req))


@contextmanager
def local_publisher():
    # Replace only GitHub selection and transport. package() still verifies the original ZIP on each phase.
    with patch.object(bundle, "select_artifact", return_value=PUBLISHER), \
            patch.object(bundle, "download", return_value=BUNDLE_ZIP.read_bytes()):
        yield


def publisher_profile():
    return dict(source={k: PUBLISHER[k] for k in ("repository", "workflow")}, values=VALUES)


class PublishedBundle(unittest.TestCase):
    def test_verified_fixture_has_seven_plugin_routes_and_integer_ports(self):
        with local_publisher():
            _, verified = bundle.package(publisher_profile(), published_request("70"), SECRET)
        self.assertNotIn("retired", verified)
        routes = verified["resources"]
        self.assertEqual(len(routes), 7)
        for route in routes:
            with self.subTest(route=route["id"]):
                self.assertEqual(route["kind"], "routes")
                body = route["body"]
                self.assertEqual(body["plugins"]["openid-connect"]["discovery"], ISSUER + DISCOVERY_PATH)
                self.assertGreaterEqual(body["plugins"].keys(), {"limit-count", "request-validation",
                                        "serverless-pre-function", "serverless-post-function"})
                for node in body["upstream"]["nodes"]:
                    self.assertIs(type(node["port"]), int)


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, timeout=180)
    if result.returncode:
        raise AssertionError("GATEWAY_FIXTURE_DOCKER")
    return result.stdout.decode().strip()


def endpoint_diagnostic(before, actual, predecessor, candidate):
    """Compare only endpoint fields. Never print arbitrary inspect values."""
    expected = frame.endpoint(before)

    def names(values):
        labels = {GATEWAY_ALIAS: "fixture", predecessor[:12]: "old-cid", candidate[:12]: "new-cid"}
        return sorted(labels.get(value, "other") for value in values or [])

    def compare(value, wanted):
        if value == wanted:
            return "match"
        if value in ("", {}):
            return "empty"
        return "null" if value is None else "different"

    ipam = actual.get("IPAMConfig")
    report = {
        "NetworkID": compare(actual.get("NetworkID"), before["NetworkID"]),
        "IPAMConfig": compare(ipam, expected["IPAMConfig"]) if "IPAMConfig" in actual else "missing",
        "IPv4Address": compare(ipam.get("IPv4Address"), before["IPAddress"]) if isinstance(ipam, dict) else "missing",
        "IPAddress": compare(actual.get("IPAddress"), before["IPAddress"]),
        "GlobalIPv6Address": compare(actual.get("GlobalIPv6Address", ""), expected["IPAMConfig"].get("IPv6Address", "")),
        "Aliases": {"requested": names(expected["Aliases"]), "inspect": names(actual.get("Aliases"))},
        "DNSNames": names(actual.get("DNSNames")),
    }
    for field, default in (("DriverOpts", {}), ("Links", []), ("GwPriority", 0)):
        value = actual.get(field, default)
        if value is None and field != "GwPriority":
            value = default
        report[field] = "match" if value == expected.get(field, default) else "different"
    return json.dumps(report, sort_keys=True)


@contextmanager
def network_diagnostics(predecessor):
    check = frame.check_created_networks
    notes = []

    def diagnose(expected, candidate):
        # Report the exact inputs to the failed check, without a second inspect.
        try:
            check(expected, candidate)
        except FrameHeld as error:
            if str(error) in ("NETWORK_SET_CHANGED", "ENDPOINT_DELTA"):
                notes.append(str(error))
            if str(error) == "ENDPOINT_DELTA":
                actual = candidate["NetworkSettings"]["Networks"]
                for name, ep in expected["NetworkSettings"]["Networks"].items():
                    notes.append(endpoint_diagnostic(ep, actual[name], predecessor, candidate["Id"]))
            raise

    with patch.object(frame, "check_created_networks", diagnose):
        try:
            yield
        except mandate.Held as error:
            if str(error) == "APISIX_CREATED_NETWORK_DELTA":
                for note in notes:
                    error.add_note(note)
            raise


def assert_readback(live, desired, *, exact=False):
    paths = operation.field_differences(live, desired, exact=exact)
    if paths:
        raise AssertionError("\n".join(paths))


def seed_route(admin, target):
    # A standalone route needs routing or plugin configuration in addition to its URI.
    body = {"uri": "/" + target["id"], "status": 1, "priority": 0,
            "upstream": {"type": "roundrobin", "nodes": {"upstream.fixture.test:8080": 1}}}
    written = admin.write(target, body)
    live = admin.get(target)
    assert_readback(written, body)
    assert_readback(live, body)
    return live


def wait_for_writable_route(profile, target):
    deadline = time.monotonic() + 60
    reason = "STARTUP"
    while time.monotonic() < deadline:
        try:
            with connect(profile) as (admin, _):
                return seed_route(admin, target)
        except AdminRequestError as error:
            if not 500 <= error.status < 600:
                raise AssertionError(f"GATEWAY_FIXTURE_ROUTE_HTTP_{error.status}") from error
            reason = f"HTTP_{error.status}"
        except OSError as error:
            reason = type(error).__name__
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise AssertionError(f"GATEWAY_FIXTURE_WRITE_READINESS {reason}")


class FixtureNetwork(unittest.TestCase):
    def test_gateway_and_semantic_can_coexist(self):
        self.assertFalse(GATEWAY_SUBNET.overlaps(GATE_SUBNET))

    def test_created_gateway_rejects_second_entry_for_same_network(self):
        name, network_id = "fixture-net", "3" * 64
        ep = dict(NetworkID=network_id, IPAddress=str(GATEWAY_SUBNET[3]), Aliases=["upstream.fixture.test"])
        old = {"NetworkSettings": {"Networks": {name: ep}}}
        created = {name: dict(frame.endpoint(ep), NetworkID=network_id)}
        candidate = {"Id": "2" * 64, "NetworkSettings": {"Networks": created}}
        frame.check_created_networks(old, candidate)
        created[network_id] = dict(created[name])
        with self.assertRaisesRegex(FrameHeld, "^NETWORK_SET_CHANGED$"):
            frame.check_created_networks(old, candidate)

    def recreate(self, **kwargs):
        case = runtime_fixture.RuntimeKey()
        try:
            case.setUp()
            self.check_creation(case, **kwargs)
        finally:
            case.doCleanups()

    def check_creation(self, case, hostname=GATEWAY_ALIAS, *, change=None, dynamic=False, options=None):
        # Use the offline D-129 journal and Engine, but model the 1.44
        # inspect response independently of the request and of frame.endpoint.
        engine = case.engine
        old, new = runtime_fixture.OLD, runtime_fixture.NEW
        ip = str(GATEWAY_SUBNET[3])
        engine.docs[old]["Config"]["Hostname"] = hostname
        engine.endpoint.update(IPAddress=ip, GlobalIPv6Address="", IPAMConfig=None if dynamic else {"IPv4Address": ip},
                               Aliases=[GATEWAY_ALIAS, old[:12]])
        if options:
            engine.endpoint["DriverOpts"] = options
        stamp = case.phase("plan")["digest"]
        create, start = engine.create, engine.start

        def create_candidate(name, request):
            settings = request["NetworkingConfig"]["EndpointsConfig"]["fixture-net"]
            expected = {"IPAMConfig": {"IPv4Address": ip}, "Aliases": [GATEWAY_ALIAS]}
            if options:
                expected["DriverOpts"] = options
            self.assertEqual(settings, expected)
            self.assertEqual(request["Hostname"], hostname)
            cid = create(name, request)
            ep = {"NetworkID": "", "IPAddress": "", "GlobalIPv6Address": "", "EndpointID": "",
                  "IPAMConfig": {"IPv4Address": ip}, "DriverOpts": options, "Links": None, "GwPriority": 0,
                  "Aliases": list(dict.fromkeys([GATEWAY_ALIAS, new[:12], hostname]))}
            nets = {"fixture-net": ep}
            if change == "network":
                nets["other"] = dict(ep)
            elif change:
                ep.update(change)
            engine.docs[cid]["NetworkSettings"]["Networks"] = nets
            return cid

        def start_candidate(cid):
            ep = engine.docs[cid]["NetworkSettings"]["Networks"]["fixture-net"]
            ep.update(NetworkID=runtime_fixture.NET, IPAddress=ip)
            start(cid)

        with patch.object(engine, "create", create_candidate), patch.object(engine, "start", start_candidate):
            if change or hostname == old[:12]:
                with self.assertRaisesRegex(mandate.Held, "^APISIX_CREATED_NETWORK_DELTA$") as held, \
                        network_diagnostics(old):
                    case.phase("apply", stamp)
                self.assertEqual(held.exception.__notes__[0],
                                 "NETWORK_SET_CHANGED" if change == "network" else "ENDPOINT_DELTA")
                if hostname == old[:12]:
                    diagnostic = json.loads(held.exception.__notes__[1])
                    self.assertEqual(diagnostic["Aliases"], {"requested": ["fixture"],
                                                             "inspect": ["fixture", "new-cid", "old-cid"]})
                self.assertEqual(engine.effects, ["create"])
                self.assertTrue(engine.inspect(old)["State"]["Running"])
                self.assertEqual(case.config.read_bytes(), runtime_fixture.CONFIG)
                return
            self.assertEqual(case.phase("apply", stamp)["status"], "APPLIED")
            self.assertEqual(case.phase("verify", stamp)["status"], "VERIFIED")
            self.assertEqual(case.phase("return", stamp, run="2", release="1")["status"], "RETURNED")

    def test_created_hostname_echo_and_stable_fixture(self):
        self.recreate(hostname=runtime_fixture.OLD[:12])
        self.recreate()
        self.recreate(dynamic=True)

    def test_created_drift_blocks_before_stop(self):
        self.recreate(options={"option": "planned"}, change={"DriverOpts": {"option": "changed"}})
        for change in ("network", {"NetworkID": "9" * 64}, {"Aliases": [runtime_fixture.NEW[:12]]},
                       {"Aliases": [GATEWAY_ALIAS, runtime_fixture.NEW[:12], "a" * 12]},
                       {"IPAMConfig": None}, {"IPAMConfig": {}}, {"IPAMConfig": {"IPv4Address": "192.0.2.9"}},
                       {"IPAddress": "192.0.2.9"}, {"GlobalIPv6Address": "2001:db8::1"},
                       {"DriverOpts": {"option": "extra"}}, {"Links": ["other"]}, {"GwPriority": 1}):
            with self.subTest(change=change):
                self.recreate(change=change)

    def test_endpoint_diagnostic_redacts_unknown_values(self):
        before = {"NetworkID": runtime_fixture.NET, "Aliases": [GATEWAY_ALIAS], "IPAddress": str(GATEWAY_SUBNET[3])}
        actual = {"Aliases": [runtime_fixture.OLD[:12], runtime_fixture.NEW[:12], "private-marker"],
                  "IPAMConfig": {}, "DriverOpts": {"private-marker": "private-marker"},
                  "DNSNames": ["private-marker"], "Env": ["private-marker"]}
        note = endpoint_diagnostic(before, actual, runtime_fixture.OLD, runtime_fixture.NEW)
        self.assertNotIn("private-marker", note)
        report = json.loads(note)
        self.assertEqual(report["Aliases"]["inspect"], ["new-cid", "old-cid", "other"])
        self.assertEqual(report["IPAMConfig"], "empty")
        self.assertEqual(report["DriverOpts"], "different")


class WriteReadiness(unittest.TestCase):
    def test_retries_startup_then_reads_back_same_route(self):
        admin = Mock()
        written = {"uri": "/target", "status": 1, "priority": 0,
                   "upstream": {"type": "roundrobin", "nodes": {"upstream.fixture.test:8080": 1}}}
        admin.write.side_effect = [AdminRequestError(503), written]
        admin.get.return_value = written
        with patch(__name__ + ".connect", return_value=nullcontext((admin, None))), patch.object(time, "sleep"):
            self.assertEqual(wait_for_writable_route({}, {"id": "target"}), written)
        first, retry = admin.write.call_args_list
        self.assertEqual(first, retry)
        self.assertIn("upstream", first.args[1])
        admin.get.assert_called_once_with({"id": "target"})

    def test_invalid_body_and_deadline_fail_with_http_status(self):
        for status, clock, reason in ((400, [0, 0], "ROUTE_HTTP_400"),
                                      (503, [0, 0, 59, 60], "WRITE_READINESS HTTP_503")):
            admin = Mock()
            admin.write.side_effect = AdminRequestError(status)
            with self.subTest(status=status), patch(__name__ + ".connect", return_value=nullcontext((admin, None))), \
                    patch.object(time, "monotonic", side_effect=clock), patch.object(time, "sleep"), \
                    self.assertRaisesRegex(AssertionError, reason):
                wait_for_writable_route({}, {"id": "target"})
            admin.write.assert_called_once()


@unittest.skipUnless(os.getenv("OUF_GATEWAY_RELEASE_NATIVE") == "1", "disposable APISIX opt-in")
class NativeRelease(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)
        labels = json.loads(docker("info", "--format", "{{json .Labels}}"))
        self.assertIn("ouf.a2.fixture=true", labels)
        private = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/root")))
        self.state = private / "state"
        self.state.mkdir(mode=0o700)
        self.private = private
        name = "gateway-release-ci-" + str(os.getpid())
        # CREATE copies HostConfig.NetworkMode and keys EndpointsConfig by network
        # name. Use that same name from the outset, keeping the ID for cleanup.
        network_id = docker("network", "create", "--subnet", str(GATEWAY_SUBNET), name)
        self.addCleanup(docker, "network", "rm", network_id)
        etcd = docker("run", "-d", "--name", name+"-etcd", "--network", name, "quay.io/coreos/etcd:v3.5.17",
                      "etcd", "--listen-client-urls=http://0.0.0.0:2379",
                      "--advertise-client-urls=http://"+name+"-etcd:2379")
        self.addCleanup(docker, "rm", "-f", etcd)
        key = "synthetic-gateway-admin-secret-12345"
        keyfile = private / "admin.key"
        keyfile.write_text(key + "\n")
        keyfile.chmod(0o600)
        config = private / "config.yaml"
        # JSON is also valid YAML. No host port or public listener for the Admin API.
        # A static discovery document on the gateway's own loopback, also reachable during a PUT.
        discovery = json.dumps({"issuer": ISSUER, "jwks_uri": ISSUER + "/jwks"})
        issuer_server = ("server { listen 127.0.0.1:9081; default_type application/json; "
                         f"location = {DISCOVERY_PATH} {{ return 200 '{discovery}'; }} "
                         """location = /jwks { return 200 '{"keys":[]}'; } }""")
        # Match the numeric profile already used by OUF on this image. Three
        # published request-validation schemas require an exact 16-digit maximum.
        assets = ROOT / "tools/chatbot_file_cohort/assets/apisix"
        config.write_text(json.dumps({"apisix": {"extra_lua_path": "/usr/local/apisix/conf/?.lua",
                                                "lua_module_hook": "ouf_json_precision"},
            "nginx_config": {"http_configuration_snippet": issuer_server}, "deployment": {
            "role": "traditional", "role_traditional": {"config_provider": "etcd"},
            "admin": {"admin_listen": {"ip": "127.0.0.1", "port": 9180}, "allow_admin": ["127.0.0.1/32"],
                      "admin_key": [{"name": "admin", "key": key, "role": "admin"}]},
            "etcd": {"host": ["http://" + name + "-etcd:2379"]}}}))
        # Inspect 1.44 includes the hostname in Aliases. CREATE retains
        # Config.Hostname, so give it the fixture's existing stable alias.
        cid = docker("run", "-d", "--network", name, "--ip", str(GATEWAY_SUBNET[3]),
                     "--network-alias", GATEWAY_ALIAS, "--hostname", GATEWAY_ALIAS, "--name", name, "-v",
                     str(config)+":/usr/local/apisix/conf/config.yaml:ro",
                     "-v", str(assets / "ouf_json_precision.lua")+":/usr/local/apisix/conf/ouf_json_precision.lua:ro",
                     "-v", str(assets / "jsonschema.lua")+":/usr/local/apisix/deps/share/lua/5.1/jsonschema.lua:ro",
                     "apache/apisix@sha256:84e6b5e787e9f889ebff88161cb9a16599bafcffa236c6b54c7f779a0655940d")
        self.addCleanup(docker, "rm", "-f", cid)
        self.cid = cid
        self.profile = dict(dockerSocket="/var/run/docker.sock", container=name, host="127.0.0.1",
                            port=9180, adminPath="/apisix/admin", keyFile=str(keyfile), values={"binding": SECRET})
        gateway = Docker(self.profile).inspect(cid)
        self.assertEqual(gateway["Config"]["Hostname"], GATEWAY_ALIAS)
        self.assertEqual(gateway["HostConfig"]["NetworkMode"], name)
        endpoints = gateway["NetworkSettings"]["Networks"]
        self.assertEqual(set(endpoints), {name})
        self.assertEqual(endpoints[name]["NetworkID"], network_id)
        self.assertEqual(endpoints[name]["IPAddress"], str(GATEWAY_SUBNET[3]))
        self.assertIn(GATEWAY_ALIAS, endpoints[name]["Aliases"])
        self.route = row("routes", "target", {})
        self.outside = row("routes", "outside", {})
        self.plugins = row("plugin_configs", "settings", {"plugins": {"proxy-rewrite": {"uri": "/changed"}}})

        self.baseline = wait_for_writable_route(self.profile, self.route)
        with connect(self.profile) as (admin, _):
            self.foreign = seed_route(admin, self.outside)

    def test_runtime_key_recreation_and_published_batch_signature(self):
        env = "FIXTURE_BATCH_START_KEY"
        key = secrets.token_hex(32).encode()
        keyfile = self.private / "start.key"
        keyfile.write_bytes(key + b"\n")
        keyfile.chmod(0o600)
        profile = dict(self.profile, values={START_ENV: env, START_FILE: str(keyfile),
                                             DELEGATION_ENV: "FIXTURE_DELEGATION_KEY"})
        # Exercise the publisher's signer with fixture-only claims in place
        # of OIDC. The fixture has no host-published data or Admin ports.
        signer = (Path(__file__).with_name("fixtures") / "issue_analysis_batch_start-ba370829.lua").read_text()
        prefix = """
return function()
    local cjson = require("cjson")
    local START_KEY_ENV, INSTALLATION = "FIXTURE_BATCH_START_KEY", "fixture"
    local ISSUER, AUDIENCE, MCP_WORKLOAD = "fixture-issuer", "fixture-audience", "fixture-workload"
    local function jwt_claims()
        return {iss=ISSUER, aud=AUDIENCE, azp="fixture-client", sub="fixture-subject",
            tenant_id="fixture-tenant", scope="fixture-scope", ouf_actor_type="HUMAN",
            exp=ngx.time()+120, auth_time=ngx.time()-1}
    end
    local function audience_has(aud, expected) return aud == expected end
    local function text(value) return type(value) == "string" and #value > 0 end
    local function fail(status) return ngx.exit(status) end
    local function encode64(value)
        return ngx.encode_base64(value, true):gsub("%+", "-"):gsub("/", "_")
    end
"""
        suffix = """
    ngx.say(ngx.req.get_headers()["X-OUF-Analysis-Batch-Start"])
    return ngx.exit(200)
end
"""
        route = row("routes", "runtime-key-proof", {})
        with connect(profile) as (admin, _):
            written = admin.write(route, {"uri": "/runtime-key-proof", "methods": ["POST"], "plugins": {
                "serverless-pre-function": {"phase": "access", "functions": [prefix + signer + suffix]}}})
        args = dict(mode="BATCH_V1", assetId="fixture-asset", profileId="fixture-profile",
                    schemaHash="fixture-schema", commandKey="fixture-command")
        wire = json.dumps(dict(method="tools/call", params={"name": "source.analysis.plan", "arguments": args}))

        def proof(expected):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                with connect(profile) as (_, identity):
                    conn = HTTPConnection(profile["host"], 9080, timeout=2)
                    try:
                        conn.request("POST", "/runtime-key-proof", wire, {"Content-Type": "application/json"})
                        response = conn.getresponse()
                        if response.status == expected:
                            return response.read().strip()
                    finally:
                        conn.close()
                time.sleep(0.25)
            self.fail("APISIX_BATCH_SIGNER_STATUS_UNPROVEN")

        def execute(phase, stamp=None, *, run="1", **fields):
            req = dict(operation="apisix-runtime-key", commit="a" * 40, run=run, attempt="1",
                       phase=phase, **fields)
            req["digest"] = stamp or mandate.intent(req)
            with network_diagnostics(self.cid):
                return RuntimeKey(profile, self.state, req).execute("b" * 64)

        (self.state / "1").mkdir(mode=0o700)
        (self.state / "2").mkdir(mode=0o700)
        proof(503)
        stamp = execute("plan")["digest"]
        try:
            self.assertEqual(execute("apply", stamp)["status"], "APPLIED")
            self.assertEqual(execute("verify", stamp)["status"], "VERIFIED")
            token = proof(200)
            payload, signature = token.split(b".")
            expected = hmac.new(key, b"ouf-analysis-batch-start-v1." + payload, hashlib.sha256).digest()
            self.assertTrue(hmac.compare_digest(base64.urlsafe_b64decode(signature + b"="), expected))
            parsed = json.loads(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))
            self.assertEqual(parsed["plan"], args)
            with connect(profile) as (admin, _):
                self.assertEqual(admin.get(route), written)
            self.assertEqual(execute("return", stamp, run="2", releaseRun="1")["status"], "RETURNED")
            proof(503)
            self.assertEqual(Docker(profile).inspect(profile["container"])["Id"], self.cid)
        finally:
            # Remove fixture generations before the fixture network cleanup.
            if (self.state / "1" / "apisix-key.candidate").exists():
                candidate = json.loads((self.state / "1" / "apisix-key.candidate").read_bytes())
                docker("rm", "-f", candidate)

    def test_semantic_stable_dns_through_cutover_and_return(self):
        engine, original_row, original, _ = NativeGateFixture.start_baseline(self, worker_enabled=False)
        old, name, ip = original_row["Id"], original["containerName"], original["ipv4"]
        network = original["networkId"]
        networks = {name: network}
        image = original["image"]
        stable, legacy = "ouf-semantic-registry", old[:12]
        cfg = {"gateway": {**self.profile, "values": {SEMANTIC_BINDING: stable}},
               "socket": self.profile["dockerSocket"], "semanticBackendAliases": [name, legacy]}
        binding = semantic.installation_dns(cfg)
        docker("network", "connect", network, self.cid)
        self.addCleanup(docker, "network", "disconnect", network, self.cid)

        def release(cid, profile):
            generation = until(lambda: engine.process(cid, profile, "GATE_WAITING"), 8, "GATE")
            journal = Journal(self.state / f"signal-{cid}-{time.monotonic_ns()}")
            semantic.signal_once(engine, journal, cid, profile, generation)
            self.assertEqual(until(lambda: engine.process(cid, profile, "APPLICATION_RUNNING"), 12, "JAVA"), generation)

        def write_route(route, host):
            with connect(self.profile) as (admin, _):
                admin.write(route, {"uri": "/" + route["id"], "status": 1,
                            "plugins": {"proxy-rewrite": {"uri": "/ready"}},
                            "upstream": {"type": "roundrobin", "nodes": {host + ":8080": 1}}})
                return admin.get(route)

        def probe(route, host, body):
            addrs = docker("exec", self.cid, "getent", "ahostsv4", host)
            self.assertEqual({line.split()[0] for line in addrs.splitlines()}, {ip})
            with connect(self.profile) as (admin, _):
                def request():
                    conn = HTTPConnection("127.0.0.1", 9080, timeout=3)
                    try:
                        conn.request("GET", "/" + route["id"])
                        response = conn.getresponse()
                        result = response.read()
                        mandate.need(response.status == 200, "APISIX_SEMANTIC_FIXTURE_NOT_READY")
                        return result
                    finally:
                        conn.close()
                self.assertEqual(until(request, 20, "APISIX_SEMANTIC_FIXTURE"), b'{"status":"UP"}')
                self.assertEqual(admin.get(route), body)

        def prepare(source, profile, *, worker_enabled):
            source_row = engine.inspect(source)
            request, target = semantic.prepare(source_row, profile, worker_enabled=worker_enabled, dns=binding)
            return dict(old=source, request=request, target=target, template=semantic.profile_template(source_row),
                        originalNetworkingConfig=semantic.original_networking(source_row))

        def owners(cid, profile, *, stable_present=True):
            return semantic.dns_owners(cfg, profile, binding, scope=scope, cid=cid,
                                       frame=engine.inspect(cid) if cid else None, stable=stable_present)

        def create(plan):
            owners(None, original)
            req = plan["request"]
            cid = engine.create(name, req, image)
            self.addCleanup(engine.call, "DELETE", f"containers/{cid}?force=1")
            # A fresh executor recovers the reviewed, never-started CREATE by CID.
            recovered = semantic.Engine(cfg["socket"])
            self.assertTrue(semantic.never_started(recovered.stopped_gate(cid, name, req, image)["State"]))
            recovered.start_gate(cid, name, req, image)
            profile = semantic.allocated_profile(plan, cid)
            owners(cid, profile)
            release(cid, profile)
            return cid, profile

        def restore(cid, plan, profile):
            req = Cutover.return_request(plan)
            owners(None, profile)
            engine.reconnect(cid, name, req["NetworkingConfig"]["EndpointsConfig"], networks)
            engine.start_gate(cid, name, req, image)
            release(cid, profile)

        release(old, original)
        scope = semantic.dns_scope(cfg, original)[1]
        self.assertEqual(owners(old, original, stable_present=False)["owners"][stable], {})
        legacy_route = row("routes", "semantic-legacy-fixture", {})
        legacy_body = write_route(legacy_route, legacy)
        probe(legacy_route, legacy, legacy_body)

        first = prepare(old, original, worker_enabled=False)
        engine.detach(old, name + "-original", networks)
        first_cid, _ = create(first)
        probe(legacy_route, legacy, legacy_body)
        engine.detach(first_cid, name + "-first-attempt", networks)
        restore(old, first, original)
        owners(old, original, stable_present=False)
        probe(legacy_route, legacy, legacy_body)

        # Recreate from the same frozen declaration with a fresh daemon CID.
        engine.detach(old, name + "-original", networks)
        active, active_profile = create(first)
        self.assertNotEqual(active, first_cid)
        route = row("routes", "semantic-stable-fixture", {})
        installed = write_route(route, stable)
        probe(route, stable, installed)

        second = prepare(active, active_profile, worker_enabled=True)
        self.assertEqual(second["request"]["NetworkingConfig"]["EndpointsConfig"][name]["Aliases"], [name, legacy, stable])
        engine.detach(active, name + "-active", networks)
        next_cid, _ = create(second)
        probe(route, stable, installed)
        engine.detach(next_cid, name + "-second", networks)
        restore(active, second, active_profile)
        owners(active, active_profile)
        probe(route, stable, installed)

    def phase(self, req):
        runner = operation.GatewayRelease({"gateway": self.profile}, self.state, req)
        try:
            result = runner.execute("fixture-review", SECRET)
        except mandate.Held:
            diagnostics = runner.path / ("gateway." + req["phase"] + ".diagnostics")
            if diagnostics.exists():
                for entry in json.loads(diagnostics.read_bytes()):
                    status = f" HTTP {entry['httpStatus']}" if "httpStatus" in entry else ""
                    print(f"{entry['stage']} {entry['kind']}/{entry['id']}{status}", *entry["paths"], sep="\n")
            raise
        self.assertFalse(SECRET in json.dumps(result), "private fixture value in public receipt")
        return result

    @contextmanager
    def selected(self, invalid=False, *, retired=None, version=None):
        body = dict(self.baseline, desc=MARKER, plugin_config_id="settings",
                    plugins={"limit-count": {"count": 5, "time_window": 60, "key": "remote_addr"}})
        if invalid:
            body["methods"] = "invalid-method-list"
        pair = artifact([self.plugins, row("routes", "target", body)], retired=retired, version=version)
        with patch.object(operation, "package", side_effect=lambda *_: (pair[0], verify(pair))):
            yield

    def test_apply_return_then_rejected_route_restores_plugin_config(self):
        with self.selected():
            plan = self.phase(REQ)
            self.assertEqual(plan["counts"], dict(create=1, update=1, unchanged=0))
            with self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT"):
                self.phase(dict(REQ, phase="apply", digest="0"*64))
            receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
            again = dict(REQ, run="73")
            again["digest"] = mandate.intent(again)
            self.assertEqual(self.phase(again)["counts"], dict(create=0, update=0, unchanged=2))
        with connect(self.profile) as (admin, _):
            live = admin.get(self.route)
            self.assertEqual(live["plugin_config_id"], "settings")
            self.assertGreaterEqual(live["plugins"]["limit-count"].keys(), {"count", "time_window", "key"})  # APISIX may or may not materialize defaults
            assert_readback(admin.get(self.outside), self.foreign, exact=True)
        back = dict(operation="gateway-release", run="71", attempt="1", commit=REQ["commit"],
                    phase="return", releaseRun=REQ["run"], digest=receipt["digest"])
        self.assertEqual(self.phase(back)["status"], "RETURNED")
        with self.selected(invalid=True):
            req = dict(REQ, run="72")
            req["digest"] = mandate.intent(req)
            plan = self.phase(req)
            with self.assertRaisesRegex(mandate.Held, "^GATEWAY_WRITE_FAILED_RESTORED$"):
                self.phase(dict(req, phase="apply", digest=plan["digest"]))
        self.assertEqual(json.loads((self.state / "72/gateway.apply.1.intent").read_bytes()),
                         {"id": "target", "kind": "routes"})
        with connect(self.profile) as (admin, _):
            assert_readback(admin.get(self.route), self.baseline, exact=True)
            assert_readback(admin.get(self.plugins), None, exact=True)
            assert_readback(admin.get(self.outside), self.foreign, exact=True)
        self.assertEqual((self.state / "70/gateway.snapshot").stat().st_mode & 0o777, 0o600)

    def published_routes(self):
        # Verify the readback exception against the plugin shipped in this exact image.
        source = docker("exec", self.cid, "cat", "/usr/local/apisix/apisix/plugins/openid-connect.lua")
        encrypted = re.search(r"\bencrypt_fields\s*=\s*\{([^}]*)\}", source)
        self.assertIsNotNone(encrypted, "openid-connect.encrypt_fields: missing")
        self.assertTrue(re.search(r"""["']client_secret["']""", encrypted[1]) is not None,
                        "openid-connect.encrypt_fields.client_secret: missing")
        self.profile.update(publisher_profile())
        self.enterContext(local_publisher())
        with connect(self.profile):
            conn = HTTPConnection("127.0.0.1", 9081, timeout=5)
            try:
                conn.request("GET", DISCOVERY_PATH)
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(json.load(response)["issuer"], ISSUER)
            finally:
                conn.close()
        _, verified = bundle.package(self.profile, published_request("70"), SECRET)
        routes = verified["resources"]
        self.assertEqual(len(routes), 7)
        return routes

    def apply_readback_return(self, req, plan, routes, before, parent):
        receipt = self.phase(dict(req, phase="apply", digest=plan["digest"]))
        self.assertEqual(receipt["status"], "APPLIED")
        with connect(self.profile) as (admin, _):
            for route in routes:
                with self.subTest(route=route["id"]):
                    live = admin.get(route)
                    assert_readback(live, route["body"])
                    oidc = "openid-connect"
                    if live["plugins"][oidc]["client_secret"] != route["body"]["plugins"][oidc]["client_secret"]:
                        print(f"{route['id']} plugins.openid-connect.client_secret: changed (opaque)")
            assert_readback(admin.get(self.outside), self.foreign, exact=True)
        self.assertEqual(self.phase(published_request("73"))["counts"], dict(create=0, update=0, unchanged=7))
        back = dict(operation="gateway-release", run="71", attempt="1", commit=req["commit"],
                    phase="return", releaseRun=req["run"], digest=receipt["digest"])
        self.assertEqual(self.phase(back)["status"], "RETURNED")
        with connect(self.profile) as (admin, _):
            for route, original in zip(routes, before, strict=True):
                with self.subTest(route=route["id"]):
                    assert_readback(admin.get(route), original, exact=True)
            assert_readback(admin.get(self.outside), self.foreign, exact=True)
        self.assertEqual(json.loads((self.state / "gateway-head").read_bytes()), parent)

    def test_published_release_creates_seven_routes_then_returns_to_absence(self):
        routes = self.published_routes()
        req = published_request("70")
        plan = self.phase(req)
        self.assertEqual(plan["counts"], dict(create=7, update=0, unchanged=0))
        self.apply_readback_return(req, plan, routes, [None] * len(routes), None)

    def test_v2_delete_and_return_on_apisix(self):
        legacy = row("routes", "legacy", {})
        with connect(self.profile) as (admin, _):
            admin.write(legacy, dict(self.baseline, desc="legacy fixture", vars=LEGACY_VARS))
            before = admin.get(legacy)
        with self.selected(retired=[retirement("legacy", "target")]):
            plan = self.phase(REQ)
            self.assertEqual(plan["counts"], dict(create=1, update=1, unchanged=0, delete=1))
            receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        back = dict(operation="gateway-release", run="71", attempt="1", commit=REQ["commit"],
                    phase="return", releaseRun=REQ["run"], digest=receipt["digest"])
        with connect(self.profile) as (admin, _):
            self.assertIsNone(admin.get(legacy))
        self.assertEqual(self.phase(back)["status"], "RETURNED")
        with connect(self.profile) as (admin, _):
            assert_readback(admin.get(legacy), before, exact=True)
            assert_readback(admin.get(self.route), self.baseline, exact=True)
            assert_readback(admin.get(self.outside), self.foreign, exact=True)

    def test_v3_obsolete_delete_and_return_on_apisix(self):
        target = row("routes", "obsolete", {})
        with connect(self.profile) as (admin, _):
            before = seed_route(admin, target)
        with self.selected(retired=[obsolete("obsolete", before)], version="v3"):
            plan = self.phase(REQ)
            self.assertEqual(plan["changes"][-1]["action"], "delete")
            receipt = self.phase(dict(REQ, phase="apply", digest=plan["digest"]))
        with connect(self.profile) as (admin, _):
            self.assertIsNone(admin.get(target))
        back = dict(operation="gateway-release", run="71", attempt="1", commit=REQ["commit"],
                    phase="return", releaseRun=REQ["run"], digest=receipt["digest"])
        self.assertEqual(self.phase(back)["status"], "RETURNED")
        with connect(self.profile) as (admin, _):
            assert_readback(admin.get(target), before, exact=True)
            assert_readback(admin.get(self.outside), self.foreign, exact=True)

    def test_published_release_recovers_first_put_and_returns_to_original_snapshot(self):
        routes = self.published_routes()
        with connect(self.profile) as (admin, _):
            old_routes = [seed_route(admin, route) for route in routes[1:]]
        req = published_request("70")
        plan = self.phase(req)
        self.assertEqual(plan["counts"], dict(create=1, update=6, unchanged=0))

        write = Admin.write

        def interrupt_after_put(admin, route, body):
            write(admin, route, body)
            raise KeyboardInterrupt()

        with patch.object(Admin, "write", interrupt_after_put), self.assertRaises(KeyboardInterrupt):
            self.phase(dict(req, phase="apply", digest=plan["digest"]))
        pending = {"status": "PENDING", "phase": "apply", "run": req["run"]}
        self.assertEqual(json.loads((self.state / "gateway-head").read_bytes()), pending)
        with connect(self.profile) as (admin, _):
            mixed = [admin.get(route) for route in routes]
        assert_readback(mixed[0], routes[0]["body"])
        assert_readback(mixed[1:], old_routes, exact=True)

        recovery = published_request("72")
        resumed = self.phase(recovery)
        self.assertEqual(resumed["recoveringRun"], req["run"])
        self.assertEqual(resumed["counts"], dict(create=0, update=6, unchanged=1))
        self.apply_readback_return(recovery, resumed, routes, [None, *old_routes], None)
