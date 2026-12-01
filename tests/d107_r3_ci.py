"""D-107 alias and quota round trip on one disposable Engine."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from d107_qualification_profile import PROFILE, QUOTA, gateway_reader
from d107_quota_launcher import quota_launcher
from d107_r3_closure import Closure
from d107_southbound_fixture import APISIX_ROUTES, await_probe, fixture_token, request, runtime_mounts
from test_semantic_provider_quota_d107 import C, M, P, Q, R, W, api_bytes
from test_semantic_provider_r3_v27 import Chain


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.assertEqual((sys.platform, os.geteuid(), os.getegid()), ("linux", 0, 0))
        gateway_reader()  # Validate custody before touching the disposable Engine.
        alias_source = Path(os.environ["OUF_D107_ALIAS_SOURCE"]).resolve(strict=True)
        sys.path[:0] = [str(alias_source / "tests")]
        from test_privileged_executor_native import NativeGateFixture, Cutover, Journal, until
        import mandate
        import semantic
        from test_gateway_release_native import NativeRelease
        from gateway_admin import connect, open_namespace, switch_namespace
        from semantic_dns_policy import SEMANTIC_BINDING

        self.resources = self.enterContext(ExitStack())
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="ouf-d107-", dir="/var/lib")))
        self.chain = Chain(self.root)
        self.bind_key, self.cutover, self.until = SEMANTIC_BINDING, Cutover, until
        self.semantic, self.connect, self.Journal = semantic, connect, Journal
        self.open_namespace, self.switch_namespace = open_namespace, switch_namespace
        self.socket = os.environ["OUF_A2_FIXTURE_SOCKET"]
        self.host = socket.gethostbyname(PROFILE["loopbackName"])
        self.start_semantic = NativeGateFixture.start_baseline
        NativeRelease.setUp(self)
        self.gateway = self.profile
        self.gateway_cid = self.cid
        self.engine, self.old_row, self.original, _ = self.start_semantic(self, worker_enabled=False)
        self.old_semantic = self.old_row["Id"]
        self.network = self.original["network"]
        self.docker("network", "connect", self.original["networkId"], self.gateway_cid)
        self.addCleanup(self.docker, "network", "disconnect", self.original["networkId"], self.gateway_cid)
        self.legacy_host = self.old_semantic[:12]
        self.stable_host = PROFILE["semanticAlias"]
        self.alias_cfg = {
            "socket": self.socket,
            "originalProfile": self.original,
            "semanticBackendAliases": [self.network, self.legacy_host],
            "gateway": self.gateway | {"values": {self.bind_key: self.stable_host}},
            "queue": {},
            "retainedName": self.network + "-retained",
        }
        self.window = self.root / "window.json"
        now = int(time.time())
        C.write_once(self.window, R.canonical({
            "schema": mandate.R3_WINDOW_SCHEMA, "opensAt": now - 1, "closesAt": now + PROFILE["windowSeconds"],
        }))
        self.window_sha = R.sha(self.window.read_bytes())
        self.resources.enter_context(patch.object(mandate, "R3_WINDOW_PATH", self.window))
        self.release_gate(self.old_semantic, self.original)
        self.fixture_paths()

    def docker(self, *args):
        command = subprocess.run(
            ["docker", "--host", "unix://" + self.socket, *map(str, args)],
            env=os.environ | {"DOCKER_API_VERSION": "1.44"}, capture_output=True, timeout=55,
        )
        self.assertEqual(command.returncode, 0, f"Docker {args[0]} failed")
        return command.stdout

    def fixture_paths(self):
        install = self.root / "install"
        install.mkdir(mode=0o700)
        (install / "registry").mkdir(mode=0o700)
        guard = self.root / "guard"
        C.write_once(guard, b"")
        self.install = install
        self.quota_root = self.root / "quota"
        self.old_routes = self.root / "predecessor.yaml"
        self.new_routes = self.quota_root / "candidate-apisix.yaml"
        gateway = self.engine.inspect(self.gateway_cid)
        address = gateway["NetworkSettings"]["Networks"][self.network]["IPAddress"]
        with self.container_network(gateway["State"]["Pid"]):
            issuer, self.token = fixture_token(self, address, self.root)
        route_marker = 'return function() ngx.header["X-D107-Route-Source"] = "signed-fixture" end'
        original = R.parse_routes(api_bytes(post_lua=route_marker))
        del original["ssls"]
        for route in original["routes"]:
            quota = PROFILE["predecessorQuota"]
            route["plugins"]["limit-count"].update(count=quota["count"], time_window=quota["timeWindowSeconds"])
            route["plugins"]["openid-connect"].update(discovery=issuer + "/.well-known/openid-configuration",
                                                      issuer=issuer)
            route["uri"] = "/ready" + route["uri"]
            upstream = self.original["ipv4"]
            route["upstream"].update(scheme="http", upstream_host=upstream,
                                     nodes={f"{upstream}:{PROFILE['semanticPort']}": 1})
        self.predecessor_bytes = R.canonical(original) + b"\n" + R.TRAILER
        C.write_once(self.old_routes, self.predecessor_bytes, P.SOURCE_META)
        profile = self.root / "profile.json"
        C.write_once(profile, R.canonical(PROFILE))
        self.test_profile = profile
        pin_dir = self.root / "pins"
        pin_dir.mkdir(mode=0o700)
        archive = pin_dir / "gateway.zip"
        C.write_once(archive, Path(os.environ["OUF_D107_GATEWAY_ARTIFACT"]).read_bytes())
        pin = pin_dir / "gateway.json"
        C.write_once(pin, R.canonical({
            "schema": "ouf.gateway-qualified-quota-artifact.v1",
            "artifact": P.binding(archive, os.environ["OUF_D107_GATEWAY_ARTIFACT_SHA256"]),
        }))
        binary = Path(shutil.which("docker")).resolve(strict=True)
        self.closure = Closure(self.root, install, self.chain, guard)
        substitutions = [
            (P, "SOURCE", self.old_routes), (P, "INSTALL", install), (P, "GUARD", guard),
            (P, "AUTHORIZATION", self.chain.directory), (P, "WRAPPER", self.closure.wrapper),
            (P, "ROOT", self.closure.settings_root), (P, "SETTINGS_SHA", self.closure.settings_sha),
            (Q, "ROOT", self.quota_root),
            (M, "CANDIDATE_ROUTES", self.new_routes), (M, "STATE_SOURCE", self.quota_root / "state"),
            (M, "GATEWAY_PIN", pin), (C, "DOCKER", str(binary)), (C, "DOCKER_SHA", R.sha(binary.read_bytes())),
            (C, "DOCKER_SOCKET", "unix://" + self.socket), (C, "DOCKER_CONFIG", str(self.root / "unused-config")),
        ]
        for module, key, value in substitutions:
            self.resources.enter_context(patch.object(module, key, value))
        self.quota_launcher = quota_launcher(self.root / "quota-delivery", substitutions)

    def release_gate(self, cid, profile, guard=None):
        observed = self.until(lambda: self.engine.process(cid, profile, "GATE_WAITING"), 8, "D107_GATE")
        self.semantic.signal_once(
            self.engine, self.Journal(self.root / ("signal-" + str(time.monotonic_ns())), guard=guard),
            cid, profile, observed,
        )
        self.assertEqual(self.until(lambda: self.engine.process(cid, profile, "APPLICATION_RUNNING"),
                                   12, "D107_APPLICATION"), observed)

    def gateway_route(self, host):
        route = {"kind": "routes", "id": "d107-semantic"}
        body = {"uri": "/d107-semantic", "status": 1,
                "plugins": {"proxy-rewrite": {"uri": "/ready"}},
                "upstream": {"type": "roundrobin", "nodes": {f"{host}:{PROFILE['semanticPort']}": 1}}}
        with self.connect(self.gateway) as (admin, _):
            admin.write(route, body)
            return route, admin.get(route)

    def alias_runbook(self, direction):
        cutover = self.cutover(self.alias_cfg, self.root, {"run": "alias-" + direction,
                                                         "direction": direction, "phase": "apply"})
        from mandate import r3_window
        cutover.window = r3_window()
        return cutover

    def alias_forward(self):
        step = self.alias_runbook("forward")
        old = self.engine.inspect(self.old_semantic)
        proof = step.dns_before_stop(old, self.original, stable=False)
        request, target = step.prepare_image(old, self.original, None)
        self.alias_plan = {"old": self.old_semantic, "request": request, "target": target,
                           "original": self.original, "template": self.semantic.profile_template(old),
                           "originalNetworkingConfig": self.semantic.original_networking(old),
                           "semanticDns": {"scope": proof["scope"], "originalStable": False}}
        step.check_window()
        self.docker("stop", "-t", "2", self.old_southbound, self.adapter)
        step.engine.detach(self.old_semantic, step.retained_name, self.networks)
        cid = step.create_successor(self.alias_plan, step.log)
        self.addCleanup(self.engine.call, "DELETE", f"containers/{cid}?force=1")
        step.engine.start_gate(cid, step.name, request, target["image"])
        active = self.semantic.allocated_profile(self.alias_plan, cid)
        step.dns_after_start(self.alias_plan, cid, active)
        self.release_gate(cid, active, step.check_window)
        self.new_semantic, self.new_profile = cid, active
        step.check_window()
        self.gateway_binding = self.gateway_route(self.stable_host)
        self.select_r3(self.old_southbound, self.old_routes, peer=cid)
        self.check_window()
        self.docker("start", self.adapter, self.old_southbound)

    def alias_return(self):
        step = self.alias_runbook("return")
        step.dns_before_stop(self.engine.inspect(self.new_semantic), self.new_profile, stable=True,
                             scope=self.alias_plan["semanticDns"]["scope"])
        request = step.return_request(self.alias_plan)
        step.check_window()
        self.docker("stop", "-t", "2", self.old_southbound, self.adapter)
        step.engine.detach(self.new_semantic, self.network + "-returned", self.networks)
        step.engine.reconnect(self.old_semantic, step.name, request["NetworkingConfig"]["EndpointsConfig"], self.networks)
        step.engine.start_gate(self.old_semantic, step.name, request, self.original["image"])
        step.dns_after_start(self.alias_plan, self.old_semantic, self.original)
        self.release_gate(self.old_semantic, self.original, step.check_window)
        step.check_window()
        self.gateway_binding = self.gateway_route(self.legacy_host)
        self.assertEqual(self.gateway_binding, self.original_gateway_binding)
        self.select_r3(self.old_southbound, self.old_routes, peer=self.old_semantic)
        self.check_window()
        self.docker("start", self.adapter, self.old_southbound)

    def assert_alias(self, stable):
        cid, profile, host = ((self.new_semantic, self.new_profile, self.stable_host) if stable
                              else (self.old_semantic, self.original, self.legacy_host))
        frame = self.engine.inspect(cid)
        proof = self.semantic.dns_owners(self.alias_cfg, profile, self.semantic.installation_dns(self.alias_cfg),
                                        cid=cid, frame=frame, stable=stable)
        self.assertEqual(proof["scope"]["cid"], self.gateway_cid)
        self.assertTrue(frame["State"]["Running"])
        addresses = self.docker("exec", self.gateway_cid, "getent", "ahostsv4", host).splitlines()
        self.assertTrue({row.split()[0] for row in addresses} == {profile["ipv4"].encode()},
                        "the APISIX DNS lookup did not resolve the selected Semantic endpoint")
        route, expected = self.gateway_binding
        with self.connect(self.gateway) as (admin, _):
            self.assertEqual(admin.get(route), expected)
            _, body, _ = await_probe(self.host, PROFILE["apisixPort"], "GET", expected["uri"])
            self.assertEqual(body, b'{"status":"UP"}')

    def create_role(self, image, mounts, *, apisix=False):
        arguments = ["create", "--pull=never", "--network", self.network, "--restart", "no"]
        for entry in mounts:
            mode = "ro" if entry["readOnly"] else "rw"
            arguments.extend(("-v", f"{entry['source']}:{entry['target']}:{mode},rprivate"))
        if apisix:
            arguments.append(image)
        else:
            arguments.extend(("--entrypoint", "sleep", image, str(PROFILE["windowSeconds"])))
        cid = self.docker(*arguments).decode().strip()
        self.addCleanup(self.docker, "rm", "-f", cid)
        lock = self.install / "registry" / cid
        lock.mkdir(mode=0o700)
        C.write_once(lock / "operation.lock", b"")
        return cid

    def create_southbound(self, routes, plan=None):
        self.live_mounts[routes] = runtime_mounts(self.root / (routes.stem + "-runtime"), routes)
        mounts = [M.mount(routes, P.TARGET), *self.live_mounts[routes]]
        if plan is not None:
            mounts.extend((plan["dataMount"], plan["stateMount"]))
        return self.create_role(PROFILE["apisixImage"], mounts, apisix=True)

    def check_window(self):
        W.check(SimpleNamespace(window=self.window, window_sha256=self.window_sha))

    def select_r3(self, southbound, routes, *, peer, plan=None):
        self.check_window()
        version = self.chain.count + 1
        cids = {"adapter": self.adapter, "southbound": southbound}
        code = self.install / "versions" / str(version)
        code.mkdir(mode=0o700, parents=True)
        directory = code / "documents"
        policy_paths = {}
        for role, cid in cids.items():
            C.stopped(C.Docker().inspect(cid))
            policy_dir = directory / role
            policy_dir.mkdir(parents=True, mode=0o700)
            entries = [] if role == "adapter" else [M.mount(routes, P.TARGET), *self.live_mounts[routes]]
            files = [entry | {"sha256": R.sha(routes.read_bytes())}
                     for entry in entries if entry["target"] in (P.TARGET, APISIX_ROUTES)]
            if role == "southbound" and plan is not None:
                for mount in (plan["dataMount"], plan["stateMount"]):
                    entries.append(mount)
                    files.append(mount | {"kind": "directory", "uid": 0, "gid": 0, "mode": 0o755})
            policy = {"manifest": {"mounts": entries}, "sources": files, "startup": {
                "uid": PROFILE["quotaWorkerUid"], "gid": PROFILE["quotaWorkerGid"],
            }}
            raw = R.canonical(policy)
            C.write_once(policy_dir / "frame-policy.json", raw)
            policy_paths[role] = R.sha(raw)
        runtime, configured, wrapper, admissions = self.closure.prepare(code, cids, policy_paths, peer)
        payload = deepcopy(self.chain.payload)
        for role, cid in cids.items():
            payload["roles"][role].update(containerId=cid, framePolicySha256=policy_paths[role],
                                           admissionConfigurationSha256=admissions[cid]["sha256"])
        payload["acceptanceSha256"] = R.sha(R.canonical({"policy": policy_paths, "peer": peer}))
        payload["runtimeConfigurationSha256"] = configured["sha256"]
        self.chain.payload = payload
        self.check_window()
        self.chain.append()

        def verify_stopped():
            self.check_window()
            for cid in cids.values():
                C.stopped(C.Docker().inspect(cid))

        self.closure.select(runtime, configured, wrapper, verify_stopped)
        pins = SimpleNamespace(**{key.replace("-", "_"): value for key, value in self.r3_pins().items()})
        with M.O.fenced(cids):
            observed = M.O.observe_r3(pins, cids=cids)
        self.assertEqual(observed["authorization"]["sha256"], self.chain.digest)
        self.assertEqual(observed["lease"]["state"], "QUIESCED")

    def r3_pins(self):
        return {"r3-version": self.chain.count, "r3-head-sha256": self.chain.digest} | self.closure.observed

    def quota_command(self, action, **options):
        current = self.chain.payload
        args = {
            "window": self.window, "window-sha256": self.window_sha,
            "adapter-cid": current["roles"]["adapter"]["containerId"],
            "southbound-cid": current["roles"]["southbound"]["containerId"],
        } | self.r3_pins() | options
        argv = [action]
        for key, value in args.items():
            argv.extend(("--" + key, str(value)))
        started = time.monotonic()
        command = subprocess.run(["bash", self.quota_launcher, *argv], capture_output=True, timeout=90)
        print(f"D-107 quota-{action} duration_seconds={time.monotonic() - started:.3f}", flush=True)
        self.assertEqual(command.returncode, 0, (command.stdout + command.stderr).decode(errors="replace"))
        return json.loads(command.stdout)

    def quota_apply(self):
        self.check_window()
        self.docker("stop", "-t", "2", self.old_southbound, self.adapter)
        pins = {"profile": self.test_profile, "profile-sha256": R.sha(self.test_profile.read_bytes()),
                "routes-sha256": R.sha(self.predecessor_bytes)}
        proposed = self.quota_command("plan", **pins)
        actual = self.quota_command("stage", **pins, **{"plan-sha256": proposed["planSha256"]})
        self.assertEqual(actual["status"], "QUOTA_MIGRATION_STAGED")
        raw = (self.quota_root / "migration.json").read_bytes()
        self.migration_sha = R.sha(raw)
        plan = R.decode(raw)["plan"]
        self.assertEqual(self.new_routes.read_bytes(),
                         M.route_delta(self.predecessor_bytes, gateway_reader(), M.STATE_TARGET)[0])
        self.new_southbound = self.create_southbound(self.new_routes, plan)
        self.select_r3(self.new_southbound, self.new_routes, peer=self.new_semantic, plan=plan)
        receipt = self.quota_command("activate", **{"migration-sha256": self.migration_sha,
                                    "acceptance-sha256": self.chain.payload["acceptanceSha256"]})
        self.assertEqual((receipt["status"], receipt["initial"]["quota"]), ("QUOTA_ACTIVATED", QUOTA))
        self.check_window()
        self.docker("start", self.adapter, self.new_southbound)

    def quota_return(self):
        self.check_window()
        self.docker("stop", "-t", "2", self.new_southbound, self.adapter)
        self.select_r3(self.old_southbound, self.old_routes, peer=self.new_semantic)
        receipt = self.quota_command("verify-return", **{"migration-sha256": self.migration_sha,
                                    "acceptance-sha256": self.chain.payload["acceptanceSha256"]})
        self.assertEqual(receipt["status"], "QUOTA_PREDECESSOR_VERIFIED")
        self.assertEqual({row["method"]: row["quota"] for row in receipt["routes"]}, self.old_quota)
        self.check_window()
        self.docker("start", self.adapter, self.old_southbound)

    @contextmanager
    def container_network(self, pid):
        with self.open_namespace(f"/proc/{pid}/ns/net") as target, self.open_namespace("/proc/self/ns/net") as source:
            self.switch_namespace(target)
            try:
                yield
            finally:
                self.switch_namespace(source)

    def quota_probe(self, route, candidate):
        method, = route["methods"]
        path, port = route["uri"], PROFILE["apisixPort"]
        started = time.monotonic()
        _, body, headers = await_probe(self.host, port, method, path, token=self.token)
        self.assertEqual(body, b'{"status":"UP"}')
        self.assertEqual(headers["x-d107-route-source"], "signed-fixture")
        if not candidate:
            self.assertEqual(headers["x-ratelimit-limit"], str(self.old_quota[method]["count"]))
            return
        for ordinal in range(2, QUOTA["count"] + 1):
            status, _, _ = request(self.host, port, method, path, token=self.token)
            self.assertEqual(status, 200, f"{method} request {ordinal}")
        status, _, headers = request(self.host, port, method, path, token=self.token)
        self.assertLess(time.monotonic() - started, QUOTA["timeWindowSeconds"])
        self.assertEqual(status, 429)
        self.assertIn(int(headers["retry-after"]), range(1, QUOTA["timeWindowSeconds"] + 1))

    def assert_quota(self, candidate):
        cid, routes = ((self.new_southbound, self.new_routes) if candidate else
                       (self.old_southbound, self.old_routes))
        observed = C.Docker().inspect(cid)
        self.assertTrue(observed["State"]["Running"])
        self.assertTrue(C.Docker().inspect(self.adapter)["State"]["Running"])
        self.assertEqual(observed["Id"], cid)
        mounts = {(row["Source"], row["Destination"], row["RW"]) for row in observed["Mounts"]}
        self.assertTrue({(str(routes), target, False) for target in (P.TARGET, APISIX_ROUTES)} <= mounts)
        raw = self.docker("exec", cid, "cat", APISIX_ROUTES)
        self.assertEqual(raw, routes.read_bytes() if candidate else self.predecessor_bytes)
        if not candidate and hasattr(self, "migration_sha"):
            self.assertEqual(raw, (self.quota_root / "predecessor-apisix.yaml").read_bytes())
        with self.container_network(observed["State"]["Pid"]):
            for route in R.parse_routes(raw)["routes"]:
                self.quota_probe(route, candidate)
        if candidate:
            self.assertFalse(C.Docker().inspect(self.old_southbound)["State"]["Running"])
            self.assertEqual(Q.quota_bytes(self.docker("exec", cid, "cat", M.TARGET_FILE)), QUOTA)
            self.assertEqual(raw, M.route_delta(self.predecessor_bytes, gateway_reader(), M.STATE_TARGET)[0])
        else:
            quota = {route["methods"][0]: {"count": plugin["count"], "timeWindowSeconds": plugin["time_window"]}
                     for route in R.parse_routes(raw)["routes"] for plugin in [route["plugins"]["limit-count"]]}
            self.assertEqual(quota, self.old_quota)
            if hasattr(self, "new_southbound"):
                self.assertFalse(C.Docker().inspect(self.new_southbound)["State"]["Running"])

    def timed_step(self, name, apply, *, stable, candidate):
        start = time.monotonic()
        try:
            apply()
            self.assert_alias(stable)
            self.assert_quota(candidate)
        finally:
            print(f"D-107 {name} duration_seconds={time.monotonic() - start:.3f}", flush=True)

    def test_alias_quota_quota_return_alias_return(self):
        print("D-107 uses real Docker and APISIX and a signed test closure with a fixture supervisor journal",
              flush=True)
        print("D-107 systemd and the VPS admission/runtime lifecycle are outside this fixture", flush=True)
        self.networks = {self.network: self.original["networkId"]}
        self.live_mounts = {}
        self.gateway_binding = self.original_gateway_binding = self.gateway_route(self.legacy_host)
        self.old_quota = dict.fromkeys(("POST", "GET"), PROFILE["predecessorQuota"])
        self.adapter = self.create_role(PROFILE["fixtureImage"], [])
        self.old_southbound = self.create_southbound(self.old_routes)
        self.select_r3(self.old_southbound, self.old_routes, peer=self.old_semantic)
        self.docker("start", self.adapter, self.old_southbound)
        self.assert_alias(False)
        self.assert_quota(False)
        self.timed_step("alias-forward", self.alias_forward, stable=True, candidate=False)
        self.timed_step("quota-forward", self.quota_apply, stable=True, candidate=True)
        self.timed_step("quota-return", self.quota_return, stable=True, candidate=False)
        self.timed_step("alias-return", self.alias_return, stable=False, candidate=False)
