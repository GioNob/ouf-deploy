"""Fake Engine and Admin API exercises for the D-129 APISIX runtime key."""

from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path, PurePosixPath
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_gateway_release  # Installs the A2 library paths for the tests.
import apisix_runtime_key as operation
from gateway_policy import DELEGATION_ENV, START_ENV, START_FILE, valid_start_key
from mandate import Held, authorize, canonical, intent, validate
import store


ENV = "FIXTURE_START_KEY"
KEY = b"a" * 64
OLD = "1" * 64
NEW = "2" * 64
NET = "3" * 64
IMAGE = "sha256:" + "4" * 64
CONFIG = b"nginx_config:\n  envs: [FIXTURE_OTHER]\n  http_configuration_snippet: 'existing;'\n"
REVIEW = "5" * 64


def request(phase, stamp=None, *, run="1", release=None):
    req = dict(operation="apisix-runtime-key", commit="6" * 40, run=run, attempt="1", phase=phase)
    if release is not None:
        req["releaseRun"] = release
    req["digest"] = stamp or intent(req)
    return req


class Engine:
    def __init__(self, path):
        self.endpoint = {"NetworkID": NET, "IPAddress": "192.0.2.4", "Aliases": ["gateway-alias"],
                         "IPAMConfig": None, "MacAddress": "02:00:00:00:00:01"}
        self.mounts = [{"Type": "bind", "Source": str(path), "Destination": str(operation.CONFIG)}]
        cfg = {"Image": "fixture-tag", "Env": ["FIXTURE_OTHER=private-existing"], "MacAddress": "legacy",
               "ExposedPorts": {"8080/tcp": {}}}
        host = {"AutoRemove": False, "RestartPolicy": {"Name": "no"}, "NetworkMode": "fixture-net",
                "OomKillDisable": None, "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}}
        self.docs = {OLD: self.doc(OLD, "gateway", cfg, host, {"fixture-net": self.endpoint}, True)}
        self.effects = []

    def doc(self, cid, name, cfg, host, nets, running):
        return {"Id": cid, "Name": "/" + name, "Image": IMAGE, "Config": cfg, "HostConfig": host,
                "Mounts": self.mounts, "Path": "fixture-entry", "Args": ["fixture-arg"], "RestartCount": 0,
                "State": {"Running": running, "StartedAt": "running" if running else "", "Pid": 23 if running else 0},
                "NetworkSettings": {"Networks": nets, "Ports": deepcopy(host["PortBindings"])}}

    def inspect(self, value, missing=False):
        result = self.docs.get(value) or next((doc for doc in self.docs.values() if doc["Name"] == "/" + value), None)
        if result is None and not missing:
            raise AssertionError("unexpected inspect")
        return deepcopy(result)

    def verify_mounted_bind(self, doc, spec):
        if spec["sha256"] != operation.sha(Path(doc["Mounts"][0]["Source"]).read_bytes()):
            raise Held("FAKE_CONFIG_DRIFT")

    def create(self, name, request):
        self.effects.append("create")
        fields = dict(request)
        net = fields.pop("NetworkingConfig")["EndpointsConfig"]["fixture-net"]
        host = fields.pop("HostConfig")
        if "MacAddress" in fields or "MacAddress" in net or net["IPAMConfig"]["IPv4Address"] != self.endpoint["IPAddress"]:
            raise AssertionError("unexpected network request")
        ep = dict(self.endpoint, Aliases=net["Aliases"], IPAMConfig=net["IPAMConfig"], MacAddress="allocated")
        self.docs[NEW] = self.doc(NEW, name, fields, host, {"fixture-net": ep}, False)
        return NEW

    def stop(self, cid):
        self.effects.append("stop")
        self.docs[cid]["State"].update(Running=False, Pid=0)

    def detach_check(self, cid):
        if self.docs[cid]["State"]["Running"]:
            raise AssertionError("disconnect while live")

    def disconnect(self, cid, net):
        self.detach_check(cid)
        self.effects.append("detach")
        del self.docs[cid]["NetworkSettings"]["Networks"]["fixture-net"]

    def connect(self, cid, net, settings):
        self.detach_check(cid)
        self.effects.append("connect")
        self.docs[cid]["NetworkSettings"]["Networks"]["fixture-net"] = dict(
            self.endpoint, MacAddress="reallocated", IPAMConfig=settings["IPAMConfig"], Aliases=settings["Aliases"])

    def rename(self, cid, name):
        self.effects.append("rename")
        self.docs[cid]["Name"] = "/" + name

    def start(self, cid):
        self.effects.append("start")
        self.docs[cid]["State"].update(Running=True, StartedAt="started", Pid=24)

    def pause(self):
        pass


class RuntimeKey(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.state / "1").mkdir()
        (self.state / "2").mkdir()
        self.config = self.state / "config.yaml"
        self.config.write_bytes(CONFIG)
        admin_key = self.state / "admin.key"
        admin_key.write_bytes(b"fixture-admin-key")
        self.profile = {"container": "gateway", "keyFile": str(admin_key),
                        "values": {START_ENV: ENV, START_FILE: "/custody/start.key", DELEGATION_ENV: "FIXTURE_OTHER"}}
        self.engine = Engine(self.config)
        self.store = {"routes": {"fixture": {"plugins": {"proxy-rewrite": {"uri": "/original"}}}}}

        @contextmanager
        def admin(profile):
            doc = self.engine.inspect(profile["container"])
            yield SimpleNamespace(list_resources=lambda kind: self.store.get(kind, {})), {
                "cid": doc["Id"], "started": doc["State"]["StartedAt"], "pid": doc["State"]["Pid"]}

        self.enterContext(patch.object(operation, "connect", admin))
        self.enterContext(patch.object(operation, "Docker", return_value=self.engine))
        self.enterContext(patch.object(operation, "trusted", lambda path, **kwargs: Path(path)))
        self.enterContext(patch.object(store, "trusted", lambda path, **kwargs: Path(path)))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(operation, "sync_dir"))
        self.key = self.enterContext(patch.object(operation, "key_bytes", return_value=(KEY, operation.sha(KEY))))
        self.proof = self.enterContext(patch.object(operation, "worker_status", return_value=204))
        if os.name != "posix":
            self.enterContext(patch.object(operation.os, "fchown", create=True))

    def phase(self, phase, stamp=None, **kwargs):
        return operation.RuntimeKey(self.profile, self.state, request(phase, stamp, **kwargs)).execute(REVIEW)

    def test_plan_apply_verify_return(self):
        planned = self.phase("plan")
        stamp = planned["digest"]
        self.assertEqual(self.engine.effects, [])
        self.assertEqual((planned["status"], planned["routes"]), ("PLANNED", 1))
        plan = (self.state / "1" / "apisix-key.plan").read_bytes()
        self.assertIn(operation.sha(KEY).encode(), plan)
        self.assertNotIn(KEY, plan)
        self.assertNotIn(b"private-existing", plan)
        applied = self.phase("apply", stamp)
        self.assertEqual(applied["status"], "APPLIED")
        self.assertFalse(self.engine.inspect(OLD)["State"]["Running"])
        self.assertEqual(self.engine.inspect(OLD)["Name"], "/ouf-apisix-before-1")
        verified = self.phase("verify", stamp)
        self.assertEqual(verified["status"], "VERIFIED")
        self.assertEqual(self.proof.call_args.args[1], KEY)
        for doc in (planned, applied, verified):
            self.assertNotIn(KEY, canonical(doc))
        for receipt in (self.state / "1").iterdir():
            self.assertNotIn(KEY, receipt.read_bytes())
        self.assertEqual(self.phase("return", stamp, run="2", release="1")["status"], "RETURNED")
        self.assertEqual(self.engine.inspect("gateway")["Id"], OLD)
        self.assertEqual(self.config.read_bytes(), CONFIG)
        self.assertEqual(self.engine.inspect(NEW)["Name"], "/ouf-apisix-returned-1")

    def test_key_drift_before_apply_preserves_predecessor(self):
        stamp = self.phase("plan")["digest"]
        self.key.return_value = (b"b" * 64, operation.sha(b"b" * 64))
        with self.assertRaisesRegex(Held, "APISIX_PLAN_DRIFT"):
            self.phase("apply", stamp)
        self.assertEqual(self.engine.effects, [])
        self.assertEqual(self.config.read_bytes(), CONFIG)

    def test_route_plugin_drift_denies_verify(self):
        stamp = self.phase("plan")["digest"]
        self.phase("apply", stamp)
        self.store["routes"]["fixture"]["plugins"]["proxy-rewrite"]["uri"] = "/drift"
        with self.assertRaisesRegex(Held, "APISIX_ADMIN_DRIFT"):
            self.phase("verify", stamp)

    def test_published_port_drift_denies_verify(self):
        stamp = self.phase("plan")["digest"]
        self.phase("apply", stamp)
        self.engine.docs[NEW]["NetworkSettings"]["Ports"]["8080/tcp"][0]["HostPort"] = "8081"
        with self.assertRaisesRegex(Held, "APISIX_NETWORK_DELTA"):
            self.phase("verify", stamp)

    def test_create_failure_keeps_predecessor_live(self):
        stamp = self.phase("plan")["digest"]
        with patch.object(self.engine, "create", side_effect=Held("FAKE_CREATE_FAILED")), self.assertRaisesRegex(
                Held, "FAKE_CREATE_FAILED"):
            self.phase("apply", stamp)
        self.assertEqual(self.engine.inspect("gateway")["Id"], OLD)
        self.assertTrue(self.engine.inspect(OLD)["State"]["Running"])
        self.assertEqual(self.engine.effects, [])
        self.assertEqual(self.config.read_bytes(), CONFIG)

    def test_created_network_drift_keeps_predecessor_live(self):
        stamp = self.phase("plan")["digest"]
        create = self.engine.create

        def drop_network(*args):
            cid = create(*args)
            self.engine.docs[cid]["NetworkSettings"]["Networks"].clear()
            return cid

        with patch.object(self.engine, "create", side_effect=drop_network), self.assertRaisesRegex(
                Held, "APISIX_CREATED_NETWORK_DELTA"):
            self.phase("apply", stamp)
        self.assertEqual(self.engine.inspect("gateway")["Id"], OLD)
        self.assertTrue(self.engine.inspect(OLD)["State"]["Running"])
        self.assertEqual(self.engine.effects, ["create"])

    def test_start_interruption_allows_approved_return(self):
        stamp = self.phase("plan")["digest"]
        with patch.object(self.engine, "start", side_effect=Held("FAKE_START_FAILED")), self.assertRaisesRegex(
                Held, "FAKE_START_FAILED"):
            self.phase("apply", stamp)
        self.assertEqual(self.engine.inspect(OLD)["Name"], "/ouf-apisix-before-1")
        self.assertEqual(self.phase("return", stamp, run="2", release="1")["status"], "RETURNED")
        self.assertEqual(self.engine.inspect("gateway")["Id"], OLD)
        self.assertEqual(self.config.read_bytes(), CONFIG)

    def test_worker_must_answer_success(self):
        stamp = self.phase("plan")["digest"]
        self.phase("apply", stamp)
        self.proof.return_value = 503
        with patch.object(operation, "ATTEMPTS", 1), self.assertRaisesRegex(Held, "APISIX_READINESS_UNPROVEN"):
            self.phase("verify", stamp)

    def test_refuses_an_existing_variable(self):
        self.engine.docs[OLD]["Config"]["Env"].append(ENV + "=occupied")
        with self.assertRaisesRegex(Held, "APISIX_KEY_ENV_PRESENT"):
            self.phase("plan")

    def test_refuses_delegation_material_as_start_key(self):
        self.engine.docs[OLD]["Config"]["Env"] = ["FIXTURE_OTHER=" + KEY.decode()]
        with self.assertRaisesRegex(Held, "APISIX_KEY_NOT_DISTINCT"):
            self.phase("plan")

    def test_only_approved_digest_consumes_the_apply_review(self):
        stamp = self.phase("plan")["digest"]
        gateway = dict(self.profile, dockerSocket="/fixture/docker", keyFile="/fixture/admin.key",
                       source={"repository": "fixture/ouf-api-gateway", "workflow": "ci.yml"},
                       host="127.0.0.1", port=9180, adminPath="/apisix/admin")
        policy = {"gateway": gateway, "branch": "main", "commit": request("plan")["commit"],
                  "repositoryId": 10, "runner": "fixture-runner", "environment": "fixture-env",
                  "environmentId": 20, "reviewerIds": [30]}
        ledger = self.state / "1" / "approvals"
        store.save(ledger, [])

        def authorize_phase(phase, supplied, approved):
            branch, commit = policy["branch"], policy["commit"]
            user = {"type": "User", "id": 30}
            env = {"id": 20, "name": "fixture-env"}
            run = {"id": 1, "run_attempt": 1, "event": "workflow_dispatch", "status": "in_progress",
                   "head_sha": commit, "head_branch": branch, "repository": {"id": 10},
                   "head_repository": {"id": 10}, "path": ".github/workflows/apisix-runtime-key.yml"}
            jobs = [{"status": "in_progress", "runner_name": "fixture-runner", "name": phase + " " + supplied}]
            api = {"/actions/runs/1": run, "/actions/runs/1/attempts/1/jobs?per_page=100": {"jobs": jobs},
                   "/actions/runs/1/approvals": [{"state": "approved", "user": user, "environments": [env]}]
                   if approved else [], "/branches/main": {"protected": True, "commit": {"sha": commit}},
                   "": {"default_branch": branch}, "/environments/fixture-env": dict(env, protection_rules=[
                       {"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": user}]}])}
            with patch("gateway_policy.Path", PurePosixPath):
                return authorize(request(phase, supplied), policy, api.__getitem__, self.state)

        with self.assertRaisesRegex(Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            authorize_phase("apply", stamp, False)
        with self.assertRaisesRegex(Held, "APPROVED_PLAN_DRIFT"):
            authorize_phase("apply", "7" * 64, True)
        self.assertEqual(store.read(ledger), [])
        authorize_phase("apply", stamp, True)
        authorize_phase("verify", stamp, True)
        self.assertEqual(store.read(ledger), ["apply"])


class ProfileAndConfig(unittest.TestCase):
    def test_closed_request_and_distinct_profile(self):
        profile = {"source": {"repository": "fixture/ouf-api-gateway", "workflow": "ci.yml"},
                   "dockerSocket": "/fixture/socket", "keyFile": "/fixture/admin.key",
                   "container": "gateway", "host": "127.0.0.1", "port": 9180, "adminPath": "/apisix/admin",
                   "values": {START_ENV: ENV, START_FILE: "/fixture/start.key", DELEGATION_ENV: "FIXTURE_OTHER"}}
        req = request("plan")
        with patch("gateway_policy.Path", PurePosixPath):
            validate(req, {"commit": req["commit"], "gateway": profile})
            with self.assertRaisesRegex(Held, "APISIX_KEY_REQUEST_SCOPE"):
                validate(dict(req, startKeyFile="/caller/path"), {"commit": req["commit"], "gateway": profile})
            for changed in ({START_ENV: "lowercase"}, {START_ENV: "FIXTURE_OTHER"},
                            {START_FILE: "relative"}, {START_FILE: "/fixture/../other"}, {START_FILE: None}):
                self.assertFalse(valid_start_key(profile["values"] | changed))
            self.assertFalse(valid_start_key({START_ENV: ENV}))

    def test_yaml_preserves_options_and_reuses_predeclared_env(self):
        import yaml
        original = CONFIG + b"deployment:\n  role: traditional\n"
        updated = operation.candidate_yaml(original, "FIXTURE_OTHER")
        parsed = yaml.safe_load(updated)
        self.assertEqual(parsed["deployment"], {"role": "traditional"})
        self.assertEqual(parsed["nginx_config"]["envs"], ["FIXTURE_OTHER"])
        snippet = parsed["nginx_config"]["http_configuration_snippet"]
        self.assertTrue(snippet.startswith("existing;\n"))
        self.assertIn('os.getenv("FIXTURE_OTHER")', snippet)
        with self.assertRaisesRegex(Held, "APISIX_CONFIG_MAPPING"):
            operation.candidate_yaml(b"nginx_config: {}\nnginx_config: {}\n", ENV)

