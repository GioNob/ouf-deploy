"""D-107 alias and quota round trip on one disposable Engine."""

from contextlib import ExitStack, contextmanager, redirect_stderr
from copy import deepcopy
from io import StringIO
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
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from d107_qualification_profile import PROFILE, QUOTA, gateway_reader
from d107_alias_launcher import AliasLauncher
from d107_quota_launcher import quota_launcher
from d107_r3_closure import Closure
from d107_southbound_fixture import APISIX_ROUTES, await_probe, fixture_token, request, runtime_mounts
from test_semantic_provider_quota_d107 import C, M, P, Q, R, W, api_bytes
from test_semantic_provider_r3_v27 import Chain


class ReturnHeadGuard(unittest.TestCase):
    """Exercise the plan guard with private evidence fixtures and no Engine calls."""

    def setUp(self):
        tools = Path(__file__).resolve().parents[1] / "tools"
        paths = [str(tools / part) for part in
                 ("privileged_executor", "semantic_provider_r3", "semantic_application_cutover", "")]
        self.enterContext(patch.object(sys, "path", [*paths, *sys.path]))
        import pipeline
        import store

        self.pipeline = pipeline
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.auth = self.root / "authorization"
        self.auth.mkdir()
        for n in range(1, 31):
            self.write(self.auth / f"{n}.json", {})
            self.write(self.auth / f"{n}.signature.json", {})
        self.enterContext(patch.object(store, "trusted", lambda path, **_: path))
        self.enterContext(patch.object(pipeline, "trusted", store.trusted))
        self.enterContext(patch.object(pipeline, "D107_QUOTA_ROOT", self.root))
        self.roles = {role: {"containerId": str(n) * 64, "framePolicySha256": str(n + 2) * 64}
                      for n, role in enumerate(("adapter", "southbound"), 1)}
        self.acceptance = "a" * 64
        self.migration = "b" * 64
        window = {"sha256": "c" * 64}
        self.first = {"head": 27, "sequence": 28, "r3Window": window}
        forward = self.root / "1"
        forward.mkdir()
        self.write(forward / "plan", self.first)
        archive = {"head": 28, "pointers": {"forward": {"run": "1", "plan": pipeline.digest(self.first)},
                                             "forward-stage": {"run": "1"}}}
        self.write(forward / "closed-forward", archive)
        self.write(self.root / "completed-forward", {"run": "1", "archive": pipeline.digest(archive)})
        self.journal = self.root / "lease.json"
        self.lease = {"state": "QUIESCED", "leaseAuthorized": False, "startAuthorized": False}
        self.write(self.journal, self.lease)
        cutover = pipeline.Cutover.__new__(pipeline.Cutover)
        cutover.cfg = {"installRoot": str(self.root), "leaseJournal": str(self.journal),
                       "roleCids": [row["containerId"] for row in self.roles.values()], "runbooks": {}}
        cutover.root, cutover.window = self.root, window
        cutover.forward, cutover.next_release, cutover.window_guard = False, False, Mock()
        cutover.req = {"direction": "return"}
        cutover.books, cutover.engine = Mock(), Mock()
        cutover.closed = Mock()
        cutover.supervisor = Mock(return_value={"coordinator": {"journalPath": str(self.journal)}})
        self.cutover = cutover
        self.evidence()

    @staticmethod
    def write(path, document):
        raw = R.canonical(document)
        path.write_bytes(raw)
        return R.sha(raw)

    def evidence(self, *, candidate=None, window=None, acceptance=None):
        auth = {"sequence": 28, "decision": "OPERATE", "roles": self.roles,
                "acceptanceSha256": self.acceptance, "runtimeConfigurationSha256": "d" * 64}
        source = self.write(self.auth / "28.json", auth)
        stage = {"issue": {"payload": auth, "payloadSha256": source, "planSha256": "e" * 64}}
        self.write(self.root / "1" / "stage", stage)
        self.write(self.root / "1" / "sign.review", {"request": {"digest": stage["issue"]["planSha256"]}})
        self.write(self.root / "1" / "issue.claim", {"parent": self.pipeline.digest(stage),
                                                     "plan": stage["issue"]["planSha256"]})
        if candidate is None:
            candidate = {**self.roles, "southbound": self.roles["southbound"] | {"containerId": "5" * 64}}
        switched = self.write(self.auth / "29.json", auth | {"sequence": 29, "supersedes": source,
                              "roles": candidate, "acceptanceSha256": "f" * 64})
        returned = self.write(self.auth / "30.json", auth | {"sequence": 30, "supersedes": switched,
                              "acceptanceSha256": acceptance or self.acceptance})
        self.write(self.root / "active.json", {"status": "QUOTA_ACTIVATED", "migrationSha256": self.migration,
                   "r3HeadSha256": switched, "cids": {role: row["containerId"] for role, row in candidate.items()}})
        journal = R.sha(self.journal.read_bytes())
        self.proof = self.root / f"verified-return-{journal}.json"
        self.write(self.proof, {"status": "QUOTA_PREDECESSOR_VERIFIED", "migrationSha256": self.migration,
                   "windowSha256": window or self.cutover.window["sha256"], "acceptanceSha256": self.acceptance,
                   "predecessorHeadSha256": source, "candidateHeadSha256": switched, "r3HeadSha256": returned,
                   "cids": {role: row["containerId"] for role, row in self.roles.items()}, "journalSha256": journal})
        self.returned = returned

    def assert_held(self):
        with self.assertRaisesRegex(self.pipeline.Held, "^RETURN_HEAD_DRIFT$"):
            self.cutover.initial()
        self.assertEqual(self.cutover.books.mock_calls, [])
        self.cutover.engine.inspect.assert_not_called()

    def test_exact_receipt_binds_return_head_and_journal(self):
        bound = self.cutover.composed_return(self.first, 30)
        self.assertEqual(bound["head"], self.returned)
        self.assertEqual(bound["receipt"], R.sha(self.proof.read_bytes()))
        self.cutover.closed.assert_called_once()

    def test_non_quota_transition(self):
        self.evidence(candidate=self.roles)
        self.assert_held()

    def test_extra_transition_after_verified_return(self):
        self.write(self.auth / "31.json", {"sequence": 31, "supersedes": self.returned})
        self.write(self.auth / "31.signature.json", {})
        self.assert_held()

    def test_interrupted_return_rejects_advanced_head_before_start_gate(self):
        run = self.root / "2"
        run.mkdir()
        plan = {"quotaReturn": self.cutover.composed_return(self.first, 30),
                "head": 30, "sequence": 31, "authority": self.cutover.authority(),
                "profileSha256": self.pipeline.digest(self.cutover.cfg)}
        self.write(run / "plan", plan)
        self.write(self.root / "return", {"run": run.name, "plan": self.pipeline.digest(plan)})
        self.assertFalse((run / "start-gate.receipt").exists())
        self.write(self.auth / "31.json", {"sequence": 31, "supersedes": self.returned})
        self.write(self.auth / "31.signature.json", {})
        self.assert_held()

    def test_quota_switch_without_return(self):
        for path in self.auth.glob("30.*"):
            path.unlink()
        self.assert_held()

    def test_different_window(self):
        self.evidence(window="1" * 64)
        self.assert_held()

    def test_different_acceptance(self):
        self.evidence(acceptance="2" * 64)
        self.assert_held()

    def test_missing_return_verification(self):
        self.proof.unlink()
        self.assert_held()

    def test_journal_drift(self):
        self.write(self.journal, self.lease | {"startAuthorized": True})
        self.assert_held()

    def test_receipt_is_rechecked_before_apply_and_sign(self):
        bound = self.cutover.composed_return(self.first, 30)
        plan = {"quotaReturn": bound, "head": 30, "authority": self.cutover.authority(), "sequence": 31}
        self.proof.unlink()
        with self.assertRaisesRegex(self.pipeline.Held, "^RETURN_HEAD_DRIFT$"):
            self.cutover.prepare_stage(plan)
        with self.assertRaisesRegex(self.pipeline.Held, "^RETURN_HEAD_DRIFT$"):
            self.cutover.finish(plan, {"cid": "6" * 64})
        self.assertEqual(self.cutover.books.mock_calls, [])
        self.assertEqual(self.cutover.engine.mock_calls, [])


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.assertEqual((sys.platform, os.geteuid(), os.getegid()), ("linux", 0, 0))
        gateway_reader()  # Validate custody before touching the disposable Engine.
        self.alias_source = Path(os.environ["OUF_D107_ALIAS_SOURCE"]).resolve(strict=True)
        from test_privileged_executor_native import NativeGateFixture, Journal, until
        import mandate
        import semantic
        from test_gateway_release_native import NativeRelease
        from gateway_admin import connect, open_namespace, switch_namespace
        from semantic_dns_policy import SEMANTIC_BINDING

        self.resources = self.enterContext(ExitStack())
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="ouf-d107-", dir="/var/lib")))
        self.install = self.root / "install"
        self.install.mkdir(mode=0o700)
        self.chain = Chain(self.root, directory=self.install / "authorization")
        self.bind_key, self.until = SEMANTIC_BINDING, until
        self.semantic, self.connect, self.Journal = semantic, connect, Journal
        self.open_namespace, self.switch_namespace = open_namespace, switch_namespace
        self.socket = os.environ["OUF_A2_FIXTURE_SOCKET"]
        self.host = socket.gethostbyname(PROFILE["loopbackName"])
        self.start_semantic = NativeGateFixture.start_baseline
        NativeRelease.setUp(self)
        self.gateway = self.profile
        self.gateway_cid = self.cid
        self.stable_host = PROFILE["semanticAlias"]
        self.engine, self.old_row, self.original, _ = self.start_semantic(
            self, worker_enabled=True, aliases=(self.stable_host,), extra_env=("SPRING_FLYWAY_ENABLED=false",),
        )
        self.old_semantic = self.old_row["Id"]
        self.network = self.original["network"]
        self.docker("network", "connect", self.original["networkId"], self.gateway_cid)
        self.addCleanup(self.docker, "network", "disconnect", self.original["networkId"], self.gateway_cid)
        self.alias_cfg = {
            "socket": self.socket,
            "originalProfile": self.original,
            "semanticBackendAliases": [self.network],
            "gateway": self.gateway | {"values": {self.bind_key: self.stable_host}},
            "queue": {},
            "retainedName": self.network + "-retained",
            "failedName": self.network + "-returned",
            "readinessPort": PROFILE["semanticPort"],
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
        install = self.install
        (install / "registry").mkdir(mode=0o700)
        guard = self.root / "guard"
        C.write_once(guard, b"")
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

    def alias_forward(self):
        from store import read

        stage = self.alias_launcher.run("forward")
        self.new_semantic, self.new_profile = stage["cid"], stage["profile"]
        self.assertNotEqual(self.new_semantic, self.old_semantic)
        self.assertEqual(self.new_profile["image"], self.alias_cfg["nextSuccessorImage"]["ci"]["imageId"])
        self.assertEqual((self.chain.count, stage["issue"]["previousHead"]["sequence"]), (37, 36))
        archive = read(self.alias_launcher.state / "1" / "closed-forward")
        self.assertEqual(archive["head"], 37)
        self.database_history = self.database.history()
        self.assertEqual(self.database_history["history"], self.migration_rows)

    def prepare_fixture_database(self):
        import pipeline
        from privileged_postgres_fixture import postgres_fixture
        import semantic_database as database

        name = self.network + "-postgres"
        setup = self.enterContext(postgres_fixture(["/usr/bin/docker", "--host", "unix://" + self.socket], name))
        subprocess.run(setup, input=b"""
            CREATE SCHEMA ouf_sem;
            CREATE TABLE ouf_sem.flyway_schema_history (
                installed_rank integer PRIMARY KEY, version text, description text, type text, script text,
                checksum integer, installed_by text, execution_time integer, success boolean);
            """, check=True)
        self.alias_cfg["semanticDatabase"] = {
            "postgresCid": self.engine.inspect(name)["Id"], "socket": "/tmp", "user": "fixture",
            "database": "postgres", "schema": "ouf_sem"}
        self.database = database.Database(self.alias_cfg)
        scripts = {"V24__fixture_baseline.sql": b"CREATE TABLE d107_baseline (value integer);",
                   "V25__fixture_pages.sql": b"CREATE TABLE d107_fixture (value integer);",
                   "V26__fixture_review.sql": b"INSERT INTO d107_fixture VALUES (26);"}
        self.migration_rows = [
            {"version": version, "script": script, "checksum": database.flyway.flyway_checksum(raw),
             "type": "SQL", "success": True} for version, (script, raw) in zip(("24", "25", "26"), scripts.items())]
        self.migration_manifest = [{"name": script, "sha256": R.sha(raw)} for script, raw in scripts.items()]
        baseline = self.migration_rows[:1]
        baseline_scripts = {baseline[0]["script"]: scripts[baseline[0]["script"]]}
        plan = database.proposal(self.database, baseline, baseline_scripts)
        database.apply(self.root, "100", self.database, plan, baseline, baseline_scripts,
                       self.check_window, effect_guard=self.check_window)

        # Use the distinct image already built by the disposable Engine setup.
        image_id = self.engine.call("GET", "images/ouf-ci-gate:a2-successor/json")["Id"]
        ci = {"imageId": image_id, "zipSha256": "a" * 64, "repository": "fixture/ouf-semantic-registry"}
        spec = {"ci": ci, "predecessorMigrations": self.migration_manifest[:1]}
        self.alias_cfg["nextSuccessorImage"] = spec

        def admit_fixture(cfg, journal, source_get):
            self.assertEqual(cfg["successorImage"], spec)
            return {"ci": ci, "migrations": self.migration_manifest, "newMigrations": self.migration_manifest[1:]}

        def reviewed_fixture(doc, manifest):
            self.assertEqual(doc["Image"], image_id)
            self.assertEqual(manifest, self.migration_manifest)
            return self.migration_rows, scripts

        self.resources.enter_context(patch.object(pipeline, "admit", admit_fixture))
        self.resources.enter_context(patch.object(database, "reviewed", reviewed_fixture))

    def assert_alias_return_held(self):
        pins = self.r3_pins()
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as stopped:
            self.alias_launcher.run("return", plan_only=True)
        self.assertEqual(stopped.exception.code, 1)
        self.assertRegex(stderr.getvalue(), r"^RETURN_HEAD_DRIFT\b")
        self.assertEqual({path.name for path in (self.alias_launcher.state / self.alias_launcher.return_run).iterdir()},
                         {"approvals", "plan.review"})
        self.assertEqual(self.r3_pins(), pins)
        head = self.chain.directory / f"{pins['r3-version']}.json"
        self.assertEqual(R.sha(head.read_bytes()), pins["r3-head-sha256"])
        # A fresh dispatch after the completed quota return has its own run ID.
        self.alias_launcher.return_run = "3"

    def alias_return(self):
        from store import read

        self.docker("stop", "-t", "2", self.old_southbound, self.adapter)
        self.alias_launcher.set_active(False)
        self.verify_quota_return()
        restored_head = self.chain.digest
        stage = self.alias_launcher.run("return")
        self.assertEqual((stage["cid"], stage["profile"], self.chain.count), (self.old_semantic, self.original, 40))
        self.assertEqual(stage["issue"]["previousHead"], {"sequence": 39, "sha256": restored_head})
        journal = self.alias_launcher.state / self.alias_launcher.return_run
        plan = read(journal / "plan")
        self.assertEqual((plan["head"], plan["sequence"], plan["quotaReturn"]["head"]), (39, 40, restored_head))
        self.assertEqual(read(journal / "closed-transaction")["failedCid"], self.new_semantic)
        restored = self.engine.inspect(self.old_semantic)
        self.assertEqual(self.semantic.profile_template(restored), self.semantic.profile_template(self.old_row))
        self.assertIn("OUF_DISCOVERY_WORKER_ENABLED=true", restored["Config"]["Env"])
        self.assertEqual(self.database.history(), self.database_history)
        self.assertEqual(self.database.psql("SELECT json_agg(value) FROM ouf_sem.d107_fixture;", observe=True), [26])

    def assert_alias(self, *, successor):
        cid, profile = ((self.new_semantic, self.new_profile) if successor else (self.old_semantic, self.original))
        frame = self.engine.inspect(cid)
        proof = self.semantic.dns_owners(self.alias_cfg, profile, self.semantic.installation_dns(self.alias_cfg),
                                        cid=cid, frame=frame)
        self.assertEqual(proof["scope"]["cid"], self.gateway_cid)
        self.assertTrue(frame["State"]["Running"])
        addresses = self.docker("exec", self.gateway_cid, "getent", "ahostsv4", self.stable_host).splitlines()
        self.assertTrue({row.split()[0] for row in addresses} == {profile["ipv4"].encode()},
                        "the APISIX DNS lookup did not resolve the selected Semantic endpoint")
        route, expected = self.gateway_binding
        with self.connect(self.gateway) as (admin, generation):
            self.assertEqual(generation, self.gateway_generation)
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

    def prepare_r3(self, southbound, routes, *, peer, plan=None):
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
        return cids, runtime, configured, wrapper, payload

    def sign_r3(self, selection):
        self.check_window()
        self.chain.payload = selection[-1]
        self.chain.append()

    def publish_r3(self, selection):
        cids, runtime, configured, wrapper, _ = selection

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

    def select_r3(self, southbound, routes, *, peer, plan=None):
        selection = self.prepare_r3(southbound, routes, peer=peer, plan=plan)
        self.sign_r3(selection)
        self.publish_r3(selection)
        if hasattr(self, "alias_launcher") and southbound == self.old_southbound:
            self.alias_launcher.supervisor(self.chain.count, self.new_profile)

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
        self.alias_launcher.set_active(False)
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
        self.alias_launcher.set_active(True)

    def quota_return(self):
        self.check_window()
        self.docker("stop", "-t", "2", self.new_southbound, self.adapter)
        self.alias_launcher.set_active(False)
        self.select_r3(self.old_southbound, self.old_routes, peer=self.new_semantic)
        self.verify_quota_return()
        self.check_window()
        self.docker("start", self.adapter, self.old_southbound)
        self.alias_launcher.set_active(True)

    def verify_quota_return(self):
        receipt = self.quota_command("verify-return", **{"migration-sha256": self.migration_sha,
                                    "acceptance-sha256": self.chain.payload["acceptanceSha256"]})
        self.assertEqual(receipt["status"], "QUOTA_PREDECESSOR_VERIFIED")
        self.assertEqual({row["method"]: row["quota"] for row in receipt["routes"]}, self.old_quota)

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

    def timed_step(self, name, apply, *, head, successor, candidate):
        start = time.monotonic()
        try:
            apply()
            self.assertEqual(self.chain.count, head)
            self.assert_alias(successor=successor)
            self.assert_quota(candidate)
        finally:
            print(f"D-107 {name} duration_seconds={time.monotonic() - start:.3f}", flush=True)

    def test_d080_next_release_returns_semantic_on_r3_head_40(self):
        print("D-107 uses real Docker and APISIX with a signed test closure", flush=True)
        print("D-107 simulates GitHub reviews, the systemd supervisor, admission, D-042 and the empty queue",
              flush=True)
        print("D-080 uses fixture SQL inventory and commits both migrations in PostgreSQL before signing", flush=True)
        self.live_mounts = {}
        self.gateway_binding = self.gateway_route(self.stable_host)
        with self.connect(self.gateway) as (_, generation):
            self.gateway_generation = generation
        self.old_quota = dict.fromkeys(("POST", "GET"), PROFILE["predecessorQuota"])
        self.adapter = self.create_role(PROFILE["fixtureImage"], [])
        self.old_southbound = self.create_southbound(self.old_routes)
        while self.chain.count < 35:
            self.chain.append()
        self.select_r3(self.old_southbound, self.old_routes, peer=self.old_semantic)
        self.assertEqual(self.chain.count, 36)
        self.docker("start", self.adapter, self.old_southbound)
        southbound = self.engine.inspect(self.old_southbound)["NetworkSettings"]["Networks"][self.network]
        self.original.update(role="semantic", bridge="br-" + self.original["networkId"][:12],
                             destination=southbound["IPAddress"], port=PROFILE["apisixPort"],
                             protocol="tcp", direction="semantic-to-southbound")
        self.prepare_fixture_database()
        self.alias_launcher = AliasLauncher(self)
        self.assert_alias(successor=False)
        self.assert_quota(False)
        self.timed_step("alias-forward", self.alias_forward, head=37, successor=True, candidate=False)
        self.timed_step("quota-forward", self.quota_apply, head=38, successor=True, candidate=True)
        self.assert_alias_return_held()
        self.timed_step("quota-return", self.quota_return, head=39, successor=True, candidate=False)
        self.timed_step("alias-return", self.alias_return, head=40, successor=False, candidate=False)
