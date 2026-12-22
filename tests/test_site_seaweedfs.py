"""C7. Pinned installer, simulated local owner and S3, optional native weed on loopback."""
from contextlib import contextmanager
from copy import deepcopy
import errno
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import test_site_pki as prior
from site_profile_fixture import approved, sha, v2, v3

with patch.object(sys, "path", [str(prior.ROOT), *sys.path]):
    from tools.privileged_executor import site_seaweedfs as sw

LOOP = str(IPv4Address(bytes((127, 0, 0, 1))))
WEED = shutil.which("weed")
OPENSSL = shutil.which("openssl")


def storage(site):
    site["hosts"]["core"]["roles"].append("seaweedfs")
    site["hosts"]["core"]["paths"]["bindRoots"].append("/fixture/core/sessions")
    site["release"]["versions"]["seaweedfs"] = "sha256:" + sha("fixture")
    for role in ("master", "filer", "volume"):
        site["storage"]["volumes"][role] = {
            "hostId": "core", "path": "/fixture/core/data/" + role, "uid": 1001, "gid": 1002,
            "mode": "0700", "backupRef": "ref:backup/" + role}
    site["storage"]["s3"]["stage"] = dict(site["storage"]["s3"]["lake"], bucket="fixture-stage",
                                         secretRef="ref:stage", backupRef="ref:backup/stage")
    site["modules"]["gateway"]["binds"].append(
        {"target": "/private/store", "secretRef": "ref:stage", "mode": "ro"})
    return site


def policy(site):
    tenant, = site["tenants"]
    return {"endpointId": "lake", "sessionRoot": "/fixture/core/sessions",
            "caTargets": {"lake": "/private/ca.pem", "stage": "/private/store-ca.pem"},
            "volumeIds": {r: r for r in ("master", "filer", "volume")},
            "policies": {"lake": {"instanceId": "udp", "tenantId": tenant,
                                  "deleteOnly": sw.probe_key("core", sha(site), "lake"),
                                  "actions": ["GetObject", "ListBucket", "PutObject"]},
                         "stage": {"instanceId": "gateway", "tenantId": tenant,
                                   "deleteOnly": sw.probe_key("core", sha(site), "stage"),
                                   "actions": ["GetObject", "PutObject"]}}}


def compile_site(site):
    prior.pki.desired(site, approved(site), "core")
    return sw.desired(site, "core", policy(site))


class Projection(unittest.TestCase):
    def test_gateway_alias_uses_validated_listener(self):
        site = storage(v2())
        route = site["endpoints"]["staging"]
        alias = "staging-alt.invalid"
        route["internalOrigin"] = route["internalOrigin"].replace(route["tlsName"], alias)
        site["pki"]["certificates"]["gateway"]["sans"].append(alias)
        client = compile_site(site)["dependencies"]["onboarding"]
        self.assertEqual(client["gateway"], "gateway")
        self.assertEqual(client["ouf.onboarding.object-store.gateway-base-url"],
                         route["internalOrigin"] + route["path"])

    def test_s3_names_cannot_shadow_control_inputs(self):
        site = storage(v2())
        row = site["storage"]["s3"]
        row["socket"] = row.pop("stage")
        grant = policy(site)
        for field in ("policies", "caTargets"):
            grant[field]["socket"] = grant[field].pop("stage")
        grant["policies"]["socket"]["deleteOnly"] = sw.probe_key("core", sha(site), "socket")
        spec = sw.desired(site, "core", grant)
        with patch.object(sw.pki, "metadata", return_value=[2, 4]), patch.object(sw, "sessions") as read:
            def version(label):
                read.return_value = ({"socket": sha(label), "lake": sha("lake")}, {})
                return sha(sw.Local(Path("."), spec, Path("."), None, None).inputs)
            self.assertNotEqual(version("first"), version("renewed"))

    def test_c7_topologies_and_iam(self):
        for site in v3():
            storage(site)
            iam = deepcopy(site["iam"])
            spec = compile_site(site)
            self.assertEqual(iam, site["iam"])
            self.assertEqual(spec, compile_site(dict(reversed(list(site.items())))))
            self.assertEqual(spec["dependencies"]["udp"]["env"]["OUF_UDP_S3_CA_FILE"], "/private/ca.pem")
            self.assertEqual(spec["endpoint"], site["endpoints"]["lake"])
            self.assertEqual(spec["clients"]["stage"]["service"], "gateway")
            self.assertEqual(spec["volumes"]["filer"]["backupRef"], "ref:backup/filer")
            self.assertNotIn("s3Id", spec["dependencies"]["onboarding"])
            self.assertEqual(spec["dependencies"]["udp"]["credentialsFile"], "/private/lake")
            self.assertNotIn("mcp", spec["dependencies"])

    def test_pet_onboarding_016_scope(self):
        for change in ("leak", "disabled", "host", "tenant", "policy", "shared", "missing", "tls", "pin"):
            site = storage(v2())
            grant = policy(site)
            mods = site["modules"]
            if change == "leak":
                mods["onboarding"]["binds"].append(mods["gateway"]["binds"].pop())
            elif change == "disabled":
                mods["gateway"]["enabled"] = False
            elif change == "host":
                site["storage"]["volumes"]["filer"]["hostId"] = "edge"
            elif change == "tenant":
                grant["policies"]["lake"]["tenantId"] = "foreign"
            elif change == "policy":
                grant["policies"]["stage"]["actions"].append("ListBucket")
            elif change == "shared":
                mods["udp"]["binds"].append({"volumeId": "filer", "mode": "ro", "target": "/more"})
            elif change == "missing":
                mods["udp"]["binds"].pop()
            elif change == "tls":
                site["endpoints"]["staging"]["caRef"] = "ref:foreign"
            else:
                site["release"]["versions"]["seaweedfs"] = "latest"
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError)):
                sw.desired(site, "core", grant)

    def test_virtual_host_requires_bucket_san(self):
        site = storage(v2())
        site["storage"]["s3"]["lake"]["pathStyle"] = False
        with self.assertRaises(ValueError):
            compile_site(site)
        site["pki"]["certificates"]["lake"]["sans"].append("fixture." + site["endpoints"]["lake"]["tlsName"])
        self.assertFalse(compile_site(site)["clients"]["lake"]["pathStyle"])

    def test_control_binds_request_and_checks_receipt(self):
        adapter = sw.Local.__new__(sw.Local)
        adapter.spec = compile_site(storage(v2()))
        adapter.socket = Path(__file__)
        state = Owner().state
        intent = {"plan": {"planSha256": sha("plan")}}

        def fake(path, request):
            self.assertEqual(request["ifStateSha256"], sha(state))
            self.assertEqual(request["intentSha256"], sha(intent))
            self.assertEqual(request["action"], ["start"])
            return sw.canonical({"requestSha256": sha(request), "state": state})

        with patch.object(sw.pki, "issuer", fake):
            self.assertEqual(adapter.control(["start"], {}, intent, state), state)
        wrong = sw.canonical({"requestSha256": sha("different"), "state": state})
        with patch.object(sw.pki, "issuer", return_value=wrong), self.assertRaises(ValueError):
            adapter.control(["inspect"], {})


class Listener(unittest.TestCase):
    def setUp(self):
        self.spec = {"endpoint": {"listenAddress": LOOP, "listenPort": 0},
                     "attachment": {"link": "sw-test", "prefix": 24, "gateway": LOOP, "bridge": "br-test"}}
        self.commands = []
        self.checks = []
        self.enterContext(patch.object(sw.os, "CLONE_NEWNET", 123, create=True))
        self.unshare = self.enterContext(patch.object(sw.os, "unshare", create=True))
        self.fork = self.enterContext(patch.object(sw.os, "fork", return_value=42, create=True))
        self.wait = self.enterContext(patch.object(sw.os, "waitpid", return_value=(42, 0)))
        def exit_child(code):
            raise SystemExit(code)

        self.enterContext(patch.object(sw.os, "_exit", side_effect=exit_child))
        self.send = self.enterContext(patch.object(socket, "send_fds", create=True, return_value=1))
        self.recv = self.enterContext(patch.object(socket, "recv_fds", create=True))
        self.ip = self.enterContext(patch.object(subprocess, "run", side_effect=self.run_ip))
        # Keep both real endpoints alive so GC cannot hide a missing close.
        pair = socket.socketpair
        self.pairs = []

        def capture():
            endpoints = pair()
            self.pairs.append(endpoints)
            return endpoints

        self.enterContext(patch.object(socket, "socketpair", capture))

    def run_ip(self, argv, **kwargs):
        self.commands.append(argv[1:])
        self.assertEqual(argv[0], "/usr/sbin/ip")
        self.assertTrue(kwargs["check"])
        self.assertEqual(self.checks, list(range(len(self.commands))))

    def listen(self):
        try:
            return sw.listener_socket(self.spec, lambda: self.checks.append(len(self.commands)))
        finally:
            self.assertEqual([s.fileno() for s in self.pairs[-1]], [-1, -1])

    def test_namespace_child_binds_and_passes_listener(self):
        self.fork.return_value = 0

        def send(child, msg, fds):
            self.assertIs(child, self.pairs[-1][1])
            self.assertEqual(self.pairs[-1][0].fileno(), -1)
            self.assertEqual(msg, [b"S"])
            fd, = fds
            listener = socket.socket(fileno=fd)
            try:
                self.assertEqual(listener.getsockname()[0], LOOP)
                self.assertTrue(listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
            finally:
                listener.detach()
            return 1

        self.send.side_effect = send
        with self.assertRaises(SystemExit) as exited:
            self.listen()
        self.assertEqual(exited.exception.code, 0)
        self.unshare.assert_called_once_with(123)
        self.send.assert_called_once()
        self.assertEqual(self.commands, [
            ["link", "add", "ep-test", "type", "veth", "peer", "name", "sw-test", "netns", str(sw.os.getpid())],
            ["address", "add", LOOP + "/24", "dev", "ep-test"],
            ["link", "set", "dev", "ep-test", "up"],
            ["route", "add", "default", "via", LOOP]])

    def test_parent_owns_only_received_listener(self):
        with socket.socket() as source:
            source.bind((LOOP, 0))
            source.listen()
            self.recv.side_effect = lambda *args: (b"S", [source.dup().detach()], 0, None)
            with self.listen() as listener:
                self.assertEqual(listener.getsockname(), source.getsockname())
            self.wait.assert_called_once_with(42, 0)
            self.assertEqual(self.commands, [["link", "set", "dev", "sw-test", "master", "br-test", "up"]])

    def test_failed_fork_wait_and_transfer_close_both_ends(self):
        for primitive in (self.fork, self.wait, self.recv):
            with self.subTest(primitive=primitive):
                primitive.side_effect = OSError()
                with self.assertRaises(OSError):
                    self.listen()
                primitive.side_effect = None
        self.assertFalse(self.commands)

    def test_bad_message_and_failed_bridge_release_received_descriptor(self):
        for message in (b"?", b"S"):
            with self.subTest(message=message), socket.socket() as source:
                fd = source.dup().detach()
                self.recv.return_value = (message, [fd], 0, None)
                self.ip.side_effect = OSError()
                with self.assertRaises(ValueError if message == b"?" else OSError):
                    self.listen()
                with self.assertRaises(OSError):
                    socket.close(fd)

    def test_namespace_failure_closes_child_before_exit(self):
        self.fork.return_value = 0
        self.ip.side_effect = OSError()
        with self.assertRaises(SystemExit) as exited:
            self.listen()
        self.assertEqual(exited.exception.code, 1)
        self.send.assert_not_called()


class BackendPorts(unittest.TestCase):
    def test_explicit_ports_retry_busy_grpc_and_duplicate_base(self):
        bound = []

        def bind(address):
            host, port = address
            self.assertEqual(host, LOOP)
            self.assertGreater(port, 0)  # No dependency on the OS ephemeral range.
            if port == 59152:
                raise OSError(errno.EADDRINUSE, "busy")
            bound.append(port)

        with patch.object(socket, "socket") as sock, patch.object(
                sw.secrets, "randbelow", side_effect=[0, 1, 1, 2, 3, 4, 6383]):
            sock.return_value.__enter__.return_value.bind.side_effect = bind
            ports = sw.backend_ports(LOOP)
        self.assertEqual(ports, {"master": 49153, "volume": 49154, "filer": 49155,
                                 "s3": 49156, "tls": 55535})
        self.assertEqual(bound, [49152, 49153, 59153, 49154, 59154, 49155, 59155,
                                 49156, 59156, 55535, 65535])

    def test_exhausted_ports_fail_closed(self):
        with patch.object(socket, "socket") as sock:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError(errno.EADDRINUSE, "busy")
            with self.assertRaisesRegex(ValueError, sw.CUSTODY):
                sw.backend_ports(LOOP)


def credentials():
    return {k: {"accessKeyId": secrets.token_hex(8), "secretAccessKey": secrets.token_hex(24),
                "sessionToken": secrets.token_hex(20), "expiresAt": "2099-01-01T00:00:00Z"}
            for k in ("lake", "stage")}


class Owner:
    """A synthetic custodian. Model CAS, per-bucket ownership and exclusive probe keys."""
    def __init__(self):
        self.inputs = {"fixture": sha("sessions")}
        self.state = {"runtime": sw.ABSENT, "buckets": dict.fromkeys(("lake", "stage"), sw.ABSENT)}
        self.objects = {("lake", "preserved"): (b"original", {})}
        self.events = []
        self.failure = None
        self.api = self

    def control(self, action, pins, intent=None, expected=None):
        op = action[0]
        if op == "inspect":
            return deepcopy(self.state)
        assert expected == self.state
        self.events.append(action)
        owner = sha(intent)
        if op == "start":
            self.state["runtime"] = {"status": "RUNNING", "version": self.spec["version"],
                                     "configSha256": sha(self.spec), "id": sha("runtime"), "createdBy": owner}
        else:
            key = action[1]
            if op == "create":
                self.state["buckets"][key] = {"status": "OWNED", "id": sha(key), "createdBy": owner,
                                              "claimSha256": sw.claim(self.spec, key), "policy": sw.ABSENT}
            else:
                assert op == "policy"
                self.state["buckets"][key]["policy"] = {"grant": deepcopy(self.spec["clients"][key]["policy"]),
                                                         "createdBy": owner}
        if self.failure == op:
            raise KeyboardInterrupt
        return deepcopy(self.state)

    def request(self, actor, target, method, key="", body=b"", extra=None):
        address = (target, key)
        if actor != target:
            code = b"InvalidToken" if self.failure == "denied" else b"AccessDenied"
            return 403, {}, b"<Error><Code>" + code + b"</Code></Error>"
        if method == "HEAD":
            return 200, {"x-amz-bucket-region": self.spec["clients"][target]["region"]}, b""
        if method == "GET":
            if address not in self.objects:
                return 404, {}, b"<Error><Code>NoSuchKey</Code></Error>"
            data, metadata = self.objects[address]
            return 200, metadata, data
        self.events.append([method.lower(), target])
        if method == "PUT":
            assert extra["if-none-match"] == "*" and address not in self.objects
            meta = {k: v for k, v in extra.items() if k.startswith("x-amz-meta-")}
            self.objects[address] = (body, dict(meta, etag='"' + sw.bootstrap.sha(body) + '"'))
            if self.failure == "put":
                raise OSError("SYNTHETIC_PRIVATE_INPUT")
            if self.failure == "collision":
                return 412, {}, b""
            return 200, {}, b""
        assert method == "DELETE" and extra["if-match"] == self.objects[address][1]["etag"]
        del self.objects[address]
        return 204, {}, b""


class Governed(unittest.TestCase):
    def setUp(self):
        fixture = self.prior = prior.Governed()
        self.addCleanup(fixture.doCleanups)
        with patch.object(prior.prior, "v2", lambda **kw: storage(v2(**kw))):
            fixture.setUp()
        fixture.step("issue")
        publication = fixture.step("install")
        self.network = fixture.prior
        self.f = fixture.f
        self.journal = fixture.journal
        self.mandate = self.network.install_mandate(
            sw.OP, phase="apply", networksReceiptSha256=sha(fixture.network),
            pkiReceiptSha256=sha(publication), **policy(self.network.site))
        self.owner = Owner()
        original = self.f.inst.exec

        def execute(code, namespace):
            original(code, namespace)
            if namespace["__name__"] == "a2_site_seaweedfs":
                if hasattr(self, "host"):
                    return self.host(namespace)
                def local(journal, spec, *args):
                    self.owner.spec = spec
                    return self.owner
                namespace["Local"] = local

        self.enterContext(patch.object(self.f.inst, "exec", execute))

    def cli(self, plan=None, resume=None):
        return self.network.cli(plan, sw.OP, resume=resume)

    def approve(self, plan, job=None):
        return self.f.approve(plan, contract=sw.REVIEW_CONTRACT, jobId=job or 50 + plan["attempt"])

    def test_ready_and_no_writes(self):
        before = self.f.snapshot()
        plan = self.cli()
        self.assertEqual(plan, self.cli())
        self.assertEqual(before, self.f.snapshot())
        self.assertNotIn("cid", plan)
        with self.assertRaisesRegex(ValueError, sw.REVIEW):
            self.cli(plan)
        self.approve(plan, 42)
        with self.assertRaisesRegex(ValueError, sw.REVIEW):
            self.cli(plan)
        self.approve(plan)
        ready = self.cli(plan)
        self.assertEqual(ready["status"], "READY")
        self.assertEqual(ready["step"], "13")
        self.assertEqual(len(ready["probes"]), 2)
        self.assertEqual(ready["dependencies"]["onboarding"]["step"], "18")
        self.assertEqual(ready["dependencies"]["udp"]["step"], "16")
        for key in ("udp", "gateway"):
            mounts = ready["dependencies"][key]["binds"]
            self.assertEqual(len(mounts), 2)
            self.assertTrue(all(m["mode"] == "ro" for m in mounts))
        self.assertNotIn("binds", ready["dependencies"]["onboarding"])
        self.assertNotIn("/sessions/", str(ready["dependencies"]["onboarding"]))
        self.assertEqual(self.owner.events, plan["pending"])
        self.assertEqual(self.owner.objects, {("lake", "preserved"): (b"original", {})})
        snapshot = self.f.snapshot()
        for arg in (None, plan):
            again = self.cli(arg)
            self.assertEqual(again["status"], "UNCHANGED")
            self.assertEqual(again["previousReceiptSha256"], sha(ready))
        self.assertEqual(snapshot, self.f.snapshot())
        self.assertEqual(self.owner.events, plan["pending"])
        sw.seal_path(self.f.inst.ROOT, 1).unlink()
        with self.assertRaises(ValueError):
            self.cli()

    def test_consumed_job_cannot_approve_another_step(self):
        """Step 11 verifies its listeners after this service: the later step must see its reviews."""
        plan = self.cli()
        self.approve(plan)
        ready = self.cli(plan)
        verify = self.prior.cli()
        self.assertEqual(verify["action"], "verify")
        self.prior.approve(verify, ready["jobId"])
        before = self.f.snapshot()
        with self.assertRaisesRegex(ValueError, prior.pki.REVIEW):
            self.prior.cli(verify)
        self.assertEqual(self.f.snapshot(), before)
        self.assertEqual(self.cli()["status"], "UNCHANGED")
        self.prior.approve(verify)
        self.assertEqual(self.prior.cli(verify)["status"], "READY")
        for arg in (None, plan):
            self.assertEqual(self.cli(arg)["previousReceiptSha256"], sha(ready))

    def test_c7_drift_under_lock(self):
        plan = self.cli()
        self.approve(plan)
        self.owner.inputs["fixture"] = sha("changed")
        with self.assertRaisesRegex(ValueError, sw.DRIFT):
            self.cli(plan)
        self.owner.inputs["fixture"] = sha("sessions")
        self.network.machine.directories["/fixture/core/data/volume"]["ino"] += 8
        with self.assertRaisesRegex(ValueError, sw.DRIFT):
            self.cli(plan)
        self.assertFalse(self.owner.events)
        self.assertFalse(list(self.journal.glob("site-seaweedfs-*")))

    def test_pet_onboarding_016_forbidden_mount(self):
        source = policy(self.network.site)["sessionRoot"] + "/" + sha("ref:stage") + ".properties"
        self.network.machine.live["containers"][0]["mounts"].append(
            {"Type": "bind", "Source": source, "Destination": "/private/store", "RW": False})
        with self.assertRaisesRegex(ValueError, sw.CUSTODY):
            self.cli()
        self.assertFalse(self.owner.events)

    def test_explicit_collision_is_not_a_lost_reply(self):
        plan = self.cli()
        self.approve(plan)
        self.owner.failure = "collision"
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(resume=plan["planSha256"])
        self.assertEqual(self.owner.events[-1], ["put", "lake"])

    def test_revocation_and_predecessors(self):
        grant = json.loads(self.mandate.read_bytes())
        for change in ({"decision": "REVOKED"}, {"networksReceiptSha256": sha("other")},
                       {"pkiReceiptSha256": sha("other")}, {"sessionRoot": self.prior.bind_root}):
            self.network.write(self.mandate.name, {**grant, **change})
            with self.assertRaises(ValueError):
                self.cli()
        self.assertFalse(self.owner.events)

    def test_foreign_bucket_policy_and_preexisting_object(self):
        plan = self.cli()
        self.approve(plan)
        self.cli(plan)
        count = len(self.owner.events)
        row = self.owner.state["buckets"]["lake"]
        original = deepcopy(row)
        for key, value in (("claimSha256", sha("other")), ("policy", {"grant": {}, "createdBy": sha("x")})):
            row[key] = value
            with self.assertRaisesRegex(ValueError, sw.CONFLICT):
                self.cli()
            row.update(original)
        pins = {k: v for k, v in plan.items() if k not in (
            "contract", "status", "phase", "before", "pending", "verified", "factsSha256", "attempt", "planSha256")}
        key, _, _ = sw.sample(pins, "lake")
        self.owner.objects["lake", key] = (b"unrelated", {})
        with self.assertRaisesRegex(ValueError, sw.CONFLICT):
            self.cli()
        self.assertEqual(len(self.owner.events), count)
        self.assertEqual(self.owner.objects["lake", key][0], b"unrelated")

    def resume(self, plan):
        self.owner.failure = None
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli()
        original = plan["planSha256"]
        retry = self.cli(resume=original)
        with self.assertRaisesRegex(ValueError, sw.REVIEW):
            self.cli(retry, original)
        self.approve(retry)
        result = self.cli(retry, original)
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["resume_plan"], original)
        self.assertEqual(self.owner.events, plan["pending"])
        return result

    def test_lost_put_and_reconciliation(self):
        plan = self.cli()
        self.approve(plan)
        self.owner.failure = "put"
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        raw = sw.path_for(self.journal, 1, "result").read_bytes()
        self.assertNotIn(b"SYNTHETIC_PRIVATE_INPUT", raw)
        self.assertEqual(json.loads(raw)["status"], "UNCERTAIN")
        receipt = json.loads(raw)
        self.assertEqual(receipt["resources"], self.owner.state)
        observed = sw.observe(self.owner, self.owner.spec, plan)
        self.assertEqual(receipt["readbackSha256"], sha(observed))
        self.assertEqual(self.owner.events[-1], ["put", "lake"])
        result = self.resume(plan)
        self.assertEqual(result["previousReceiptSha256"], sha(json.loads(raw)))
        self.assertEqual(len(self.owner.objects), 1)

    def test_lost_put_with_renewal_needs_fresh_review_and_pins(self):
        plan = self.cli()
        self.approve(plan)
        self.owner.failure = "put"
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        self.owner.inputs["fixture"] = sha("renewed")
        original = plan["planSha256"]
        retry = self.cli(resume=original)
        self.assertEqual(retry["pending"][0], ["delete", "lake"])
        self.assertNotEqual(plan["sessionsSha256"], retry["sessionsSha256"])
        self.approve(retry, 85)
        self.owner.inputs["fixture"] = sha("changed again")
        with self.assertRaisesRegex(ValueError, sw.DRIFT):
            self.cli(retry, original)
        self.assertEqual(self.owner.events[-1], ["put", "lake"])
        self.resume(plan)
        self.assertEqual(self.cli()["status"], "UNCHANGED")

    def test_revocation_during_observe_prevents_plan(self):
        inspect = self.owner.control

        def revoke(*args):
            state = inspect(*args)
            grant = json.loads(self.mandate.read_bytes())
            self.network.write(self.mandate.name, {**grant, "decision": "REVOKED"})
            return state

        self.owner.control = revoke
        with self.assertRaises(ValueError):
            self.cli()
        self.assertFalse(self.owner.events)

    def test_revocation_on_last_read_before_delete(self):
        plan = self.cli()
        self.approve(plan)
        request = self.owner.request
        reads = 0

        def revoke(actor, target, method, *args, **kwargs):
            nonlocal reads
            answer = request(actor, target, method, *args, **kwargs)
            if self.owner.events[-1:] == [["put", "lake"]] and actor == target == "lake" and method == "GET":
                reads += 1
                if reads == 4:
                    grant = json.loads(self.mandate.read_bytes())
                    self.network.write(self.mandate.name, {**grant, "decision": "REVOKED"})
            return answer

        self.owner.request = revoke
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        self.assertEqual(self.owner.events[-1], ["put", "lake"])
        self.assertEqual(json.loads(sw.path_for(self.journal, 1, "result").read_bytes())["resources"],
                         self.owner.state)

    def test_order_of_docker_lists_does_not_change_plan(self):
        plan = self.cli()
        live = self.network.machine.live
        link = self.owner.spec["attachment"]
        network, = self.network.machine.spec["networks"].values()
        self.assertEqual(link["bridge"], network["Options"]["com.docker.network.bridge.name"])
        self.assertEqual(link["gateway"], network["IPAM"]["Config"][0]["Gateway"])
        self.assertNotEqual(link["gateway"], self.owner.spec["endpoint"]["listenAddress"])
        live["volumes"].reverse()
        live["containers"].reverse()
        for doc in live["containers"]:
            doc["mounts"].reverse()
        self.assertEqual(plan, self.cli())

    def test_interruption_after_creation(self):
        plan = self.cli()
        self.approve(plan)
        self.owner.failure = "create"
        with self.assertRaises(KeyboardInterrupt):
            self.cli(plan)
        self.assertFalse(sw.path_for(self.journal, 1, "result").exists())
        self.owner.inputs["fixture"] = sha("renewed")
        self.resume(plan)

    def test_partial_readback_after_policy_is_not_absent(self):
        plan = self.cli()
        self.approve(plan)
        request = self.owner.request

        def unavailable(actor, target, method, *args, **kwargs):
            if method == "HEAD":
                raise OSError()
            return request(actor, target, method, *args, **kwargs)

        self.owner.request = unavailable
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        result = json.loads(sw.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["resources"], self.owner.state)
        self.assertEqual(result["observation"], "CONTROL_ONLY")
        self.owner.request = request
        self.resume(plan)

    def test_confirmed_grant_survives_failed_head_and_lost_control(self):
        plan = self.cli()
        self.approve(plan)
        control = self.owner.control
        failures = []

        def inspect(*args):
            if failures:
                failures.append(args[0])
                raise OSError()
            return control(*args)

        def unavailable(actor, target, method, *args, **kwargs):
            failures.append([method, target])
            raise OSError()

        with patch.object(self.owner, "control", inspect), patch.object(self.owner, "request", unavailable):
            with self.assertRaisesRegex(ValueError, sw.RECONCILE):
                self.cli(plan)
        self.assertEqual(failures, [["HEAD", "lake"], ["inspect"]])
        self.assertEqual(self.owner.events[-1], ["policy", "lake"])
        result = json.loads(sw.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertEqual(result["observation"], "LAST_CONFIRMED")
        self.assertEqual(result["resources"], self.owner.state)
        self.assertEqual(result["readbackSha256"], sha({"control": self.owner.state, "objects": {}}))
        self.resume(plan)

    def test_confirmed_object_survives_later_read_failure(self):
        # review-gpt-13-w: GET lake confirms the PUT, then GET stage and the admin reread fail.
        plan = self.cli()
        self.approve(plan)
        control, request = self.owner.control, self.owner.request
        broken = []

        def inspect(*args):
            if broken:
                raise OSError()
            return control(*args)

        def flaky(actor, target, method, *args, **kwargs):
            if self.owner.events[-1:] == [["put", "lake"]] and method == "GET" and target == "stage":
                broken.append(True)
                raise OSError()
            return request(actor, target, method, *args, **kwargs)

        with patch.object(self.owner, "control", inspect), patch.object(self.owner, "request", flaky):
            with self.assertRaisesRegex(ValueError, sw.RECONCILE):
                self.cli(plan)
        self.assertTrue(broken)
        result = json.loads(sw.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertEqual(result["observation"], "LAST_CONFIRMED")
        self.assertNotEqual(result["readbackSha256"], sha({"control": self.owner.state, "objects": {}}))
        self.resume(plan)

    def test_create_reply_is_confirmed_before_first_inspection(self):
        plan = self.cli()
        self.approve(plan)
        control = self.owner.control

        def disconnected(action, *args):
            if action == ["inspect"] and self.owner.events[-1:] == [["create", "stage"]]:
                raise OSError()
            return control(action, *args)

        with patch.object(self.owner, "control", disconnected), self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        result = json.loads(sw.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["observation"], "LAST_CONFIRMED")
        self.assertEqual(result["resources"], self.owner.state)
        retry = self.cli(resume=plan["planSha256"])
        self.assertEqual(retry["pending"][0], ["policy", "stage"])

    def test_only_missing_bucket_and_policy(self):
        self.cli()
        spec = self.owner.spec
        self.owner.state["runtime"] = {"status": "RUNNING", "version": spec["version"],
                                       "configSha256": sha(spec), "id": sha("old"), "createdBy": sha("init")}
        self.owner.state["buckets"]["lake"] = {
            "status": "OWNED", "id": sha("lake"), "claimSha256": sw.claim(spec, "lake"),
            "createdBy": sha("old"), "policy": {"createdBy": sha("grant"),
                                                 "grant": spec["clients"]["lake"]["policy"]}}
        plan = self.cli()
        self.assertEqual(plan["pending"][:2], [["create", "stage"], ["policy", "stage"]])
        self.approve(plan)
        self.assertEqual(self.cli(plan)["status"], "READY")
        self.assertNotIn(["create", "lake"], self.owner.events)
        self.assertNotIn(["policy", "lake"], self.owner.events)

    def test_wrong_denial_never_ready_or_delete(self):
        plan = self.cli()
        self.approve(plan)
        self.owner.failure = "denied"
        with self.assertRaisesRegex(ValueError, sw.RECONCILE):
            self.cli(plan)
        self.assertEqual(self.owner.events[-1], ["put", "lake"])
        self.resume(plan)


class FileApi(BaseHTTPRequestHandler):
    """Loopback HTTPS double. Simulate only the two scoped sessions and object API."""
    def log_message(self, *args):
        pass

    def reply(self, status, data=b"", headers=None):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def serve(self):
        env = self.server.fixture
        _, bucket, *parts = self.path.split("/")
        key = "/".join(parts)
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        fields = {k.lower(): v for k, v in self.headers.items()
                  if k.lower() not in ("authorization", "accept-encoding", "content-length")}
        target, = [k for k, v in env.spec["clients"].items() if v["bucket"] == bucket]
        region = env.spec["clients"][target]["region"]
        actors = [k for k, v in env.private.items()
                  if fields.get("x-amz-security-token") == v["sessionToken"]
                  and sw.sign(self.command, self.path, fields, v, region) == self.headers["authorization"]]
        if len(actors) != 1 or fields["x-amz-content-sha256"] != sw.bootstrap.sha(data):
            return self.reply(403, b"<Error><Code>InvalidToken</Code></Error>")
        if actors != [target]:
            return self.reply(403, b"<Error><Code>AccessDenied</Code></Error>")
        if self.command == "HEAD":
            return self.reply(200, headers={"x-amz-bucket-region": region})
        path = env.volume / sha([target, key])
        if self.command == "PUT":
            if path.exists() or fields.get("if-none-match") != "*":
                return self.reply(412)
            meta = {k: v for k, v in fields.items() if k.startswith("x-amz-meta-")}
            meta["etag"] = '"' + sw.bootstrap.sha(data) + '"'
            with path.open("xb") as file:
                file.write(sw.canonical(meta) + b"\n" + data)
            return self.reply(200)
        if not path.exists():
            return self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
        header, data = path.read_bytes().split(b"\n", 1)
        if self.command == "GET":
            return self.reply(200, data, json.loads(header))
        if self.headers.get("If-Match") != json.loads(header)["etag"]:
            return self.reply(412)
        path.unlink()
        self.reply(204)

    do_HEAD = do_GET = do_PUT = do_DELETE = serve


@unittest.skipUnless(OPENSSL, "OpenSSL required for ephemeral loopback TLS")
class Loopback(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.volume = self.tmp / "data"
        self.volume.mkdir()
        self.ca, self.key = self.tmp / "tls.pem", self.tmp / "tls.key"
        self.issue(self.ca, self.key)
        self.leaf = sw.bootstrap.sha(ssl.PEM_cert_to_DER_cert(self.ca.read_text()))
        self.private = credentials()
        self.spec = compile_site(storage(v2()))
        self.spec["endpoint"].update(listenAddress=LOOP, internalOrigin="https://" + LOOP)
        self.api = sw.S3(self.spec, self.ca, self.leaf, self.private)
        self.pins = {"hostId": "fixture", "profileSha256": sha("fixture")}

    def issue(self, ca, key):
        prior.native(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                     "-subj", "/CN=Temporary", "-keyout", key, "-out", ca,
                     "-addext", "subjectAltName=IP:" + LOOP)

    def start(self, handler=FileApi):
        server = HTTPServer((LOOP, 0), handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.ca, self.key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.fixture = self
        self.spec["endpoint"]["listenPort"] = server.server_port
        worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()

        def stop():
            server.shutdown()
            worker.join()
            server.server_close()
        self.addCleanup(stop)
        return stop

    def test_pet_udp_014_simulated_api_restart(self):
        stop = self.start()
        self.assertEqual(self.api.request("lake", "lake", "HEAD")[1]["x-amz-bucket-region"], "fixture")
        path, data, meta = sw.sample(self.pins, "lake")
        preserved = self.volume / sha(["lake", "original"])
        preserved.write_bytes(b"untouched")
        state = {"control": {}, "objects": {"lake": sw.ABSENT}}
        sw.mutate(self, ["put", "lake"], state, self.pins, {})
        obj = sw.read_sample(self.api, self.pins, "lake")
        self.assertEqual(obj["sha256"], sw.bootstrap.sha(data))
        self.assertEqual(obj["metadataSha256"], sha(meta))
        self.assertEqual(self.api.request("lake", "lake", "PUT", path, b"different",
                                          {"if-none-match": "*"})[0], 412)
        stop()
        self.start()
        probe = sw.verify_object(self.api, self.spec, self.pins, "lake", obj)
        self.assertEqual(probe["denied"], ["stage"])
        state["objects"]["lake"] = obj
        sw.mutate(self, ["delete", "lake"], state, self.pins, {})
        self.assertEqual(sw.read_sample(self.api, self.pins, "lake"), sw.ABSENT)
        self.assertEqual(preserved.read_bytes(), b"untouched")

    def test_wrong_ca_leaf_and_session(self):
        self.start()
        other = self.tmp / "untrusted.pem"
        self.issue(other, self.tmp / "other.key")
        self.api.ca = other
        with self.assertRaises(ssl.SSLCertVerificationError):
            sw.read_sample(self.api, self.pins, "lake")
        self.api.ca, self.api.leaf = self.ca, sha("other")
        with self.assertRaisesRegex(ValueError, sw.PROBE):
            sw.read_sample(self.api, self.pins, "lake")
        self.api.leaf = self.leaf
        self.private["lake"]["expiresAt"] = "2001-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, sw.CUSTODY):
            sw.read_sample(self.api, self.pins, "lake")
        self.assertFalse(list(self.volume.iterdir()))

    def test_metadata_change_preserves_object_even_with_same_etag(self):
        self.start()
        state = {"control": {}, "objects": {"lake": sw.ABSENT}}
        sw.mutate(self, ["put", "lake"], state, self.pins, {})
        state["objects"]["lake"] = sw.read_sample(self.api, self.pins, "lake")
        path, = self.volume.iterdir()
        meta, data = path.read_bytes().split(b"\n", 1)
        changed = json.loads(meta)
        changed["x-amz-meta-ouf-probe"] = sha("other")
        replacement = sw.canonical(changed) + b"\n" + data
        path.write_bytes(replacement)
        with self.assertRaisesRegex(ValueError, sw.CONFLICT):
            sw.mutate(self, ["delete", "lake"], state, self.pins, {})
        self.assertEqual(path.read_bytes(), replacement)

    def test_sigv4_matches_independent_get_helper(self):
        with patch.object(sys, "path", [str(prior.CODE), *sys.path]):
            import s3get
        session = self.private["lake"]
        fields = {"host": "synthetic.invalid", "x-amz-date": "20260101T000000Z",
                  "x-amz-content-sha256": sw.bootstrap.sha(b""),
                  "x-amz-security-token": session["sessionToken"]}
        actual = sw.sign("GET", "/fixture/check", fields, session, "fixture")
        reference = s3get.authorization(session["accessKeyId"], session["secretAccessKey"], "fixture",
                                        "/fixture/check", fields)
        self.assertTrue(secrets.compare_digest(actual, reference))

    def test_pet_onboarding_016_missing_credentials_and_separation(self):
        with patch.object(sw.bootstrap, "private_dir"), patch.object(sw.pki, "metadata", return_value=[1, 2]):
            with self.assertRaises(FileNotFoundError):
                sw.sessions(self.spec, self.tmp)
            for key, client in self.spec["clients"].items():
                path = self.tmp / (sha(client["secretRef"]) + ".properties")
                path.write_text("".join(f"{k}={v}\n" for k, v in self.private[key].items()), encoding="ascii")
            facts, sessions = sw.sessions(self.spec, self.tmp)
            self.assertEqual(sessions, self.private)
            self.assertNotIn(self.private["lake"]["sessionToken"], str(facts))
            path.write_text("".join(f"{k}={v}\n" for k, v in self.private["lake"].items()), encoding="ascii")
            with self.assertRaisesRegex(ValueError, sw.CUSTODY):
                sw.sessions(self.spec, self.tmp)

    def session_listener(self, timeout=20):
        """Serve the real session handler, one connection at a time, exactly as its child does."""
        buckets = {k: {"policy": {"grant": c["policy"]}} for k, c in self.spec["clients"].items()}
        backend = Mock(request=Mock(return_value=(200, {}, b"")))
        spec = dict(self.spec, timeoutSeconds=timeout)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.ca, self.key)
        listener = socket.create_server((LOOP, 0))
        self.spec["endpoint"]["listenPort"] = spec["endpoint"]["listenPort"] = listener.getsockname()[1]
        served = []

        def worker():
            while True:
                try:
                    conn, peer = listener.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(timeout)
                    start = time.monotonic()
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as secure:
                            sw.SessionRequest(secure, peer, (spec, buckets, self.private, backend))
                    except OSError:
                        pass
                    served.append(time.monotonic() - start)

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()

        def stop():
            # Closing alone does not wake accept() on Linux, shutdown is refused on Windows.
            if os.name != "nt":
                listener.shutdown(socket.SHUT_RDWR)
            listener.close()
            thread.join(10)
            self.assertFalse(thread.is_alive())
        self.addCleanup(stop)
        return backend, served

    @contextmanager
    def raw_request(self, size, method="PUT", actor="stage", target="lake", drop=(), extra=()):
        """Send only the headers. The caller controls when, how fast and whether the body follows."""
        ep, session = self.spec["endpoint"], self.private[actor]
        client = self.spec["clients"][target]
        path = "/" + client["bucket"] + "/other"
        headers = {"host": f"{LOOP}:{ep['listenPort']}",
                   "x-amz-date": sw.datetime.now(sw.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
                   "x-amz-security-token": session["sessionToken"], "x-amz-content-sha256": sha("body")}
        headers["authorization"] = sw.sign(method, path, headers, session, client["region"])
        rows = [f"{k}: {v}" for k, v in headers.items() if k not in drop]
        rows += [f"content-length: {size}"] * (size is not None) + list(extra)
        with socket.create_connection((LOOP, ep["listenPort"]), 20) as sock:
            with sw.tls_peer(sock, LOOP, self.ca, self.leaf) as peer:
                peer.sendall("\r\n".join([f"{method} {path} HTTP/1.1", *rows, "", ""]).encode())
                yield peer

    def assert_denied(self, peer, status=403):
        with sw.http.client.HTTPResponse(peer) as response:
            response.begin()
            self.assertEqual(response.status, status)
            data = response.read()
            self.assertEqual(response.length, 0)
        if status == 403:
            self.assertEqual(sw.error_code(data), "AccessDenied")

    def test_refused_put_always_receives_the_reply(self):
        """The refusal precedes the body. Small, large, slow and unclear bodies cannot erase it."""
        backend, served = self.session_listener()
        chunk = b"x" * 65536
        cases = {"one byte": ({"size": 1}, [b"x"], 0), "large": ({"size": 16 << 20}, [chunk] * 256, 0),
                 "slow": ({"size": 20}, [b"x"] * 20, 0.05),
                 "no session": ({"size": 1 << 20, "drop": ("x-amz-security-token",)}, [chunk] * 16, 0),
                 "bad signature": ({"size": 1 << 20, "drop": ("authorization",)}, [chunk] * 16, 0),
                 "two lengths": ({"size": 65536, "extra": ("content-length: 1",)}, [chunk], 0),
                 "chunked": ({"size": None, "extra": ("transfer-encoding: chunked",)},
                             [b"10000\r\n" + chunk + b"\r\n", b"0\r\n\r\n"], 0),
                 "wrong method": ({"size": 1 << 20, "method": "POST"}, [chunk] * 16, 0)}
        for name, (request, body, pause) in cases.items():
            with self.subTest(name), self.raw_request(**request) as peer:
                time.sleep(0.2)  # The server has already answered.
                for part in body:
                    peer.sendall(part)
                    time.sleep(pause)
                time.sleep(0.1)
                self.assert_denied(peer, 501 if name == "wrong method" else 403)
        backend.request.assert_not_called()

    def test_refused_body_is_discarded_within_limits(self):
        backend, served = self.session_listener(timeout=1)
        with self.subTest("silent client"), self.raw_request(16 << 20) as peer:
            self.assert_denied(peer)
            started = time.monotonic()
            while not served and time.monotonic() - started < 10:
                time.sleep(0.05)
            self.assertEqual(len(served), 1)
            self.assertLess(served[0], 5)
        with self.subTest("endless trickle"), self.raw_request(16 << 20) as peer:
            self.assert_denied(peer)
            started = time.monotonic()
            with self.assertRaises(OSError):
                while time.monotonic() - started < 10:
                    peer.sendall(b"x")
                    time.sleep(0.05)
            self.assertLess(time.monotonic() - started, 5)
        with self.subTest("over the limit"), patch.object(sw, "BODY_LIMIT", 1 << 20), \
                self.raw_request(1 << 40) as peer:
            self.assert_denied(peer)
            with self.assertRaises(OSError):
                for _ in range(1024):
                    peer.sendall(b"x" * 65536)
        backend.request.assert_not_called()

    def test_authorized_put_still_reads_its_exact_body(self):
        backend, _ = self.session_listener()
        body = b"x" * (1 << 20)
        self.assertEqual(self.api.request("lake", "lake", "PUT", "other", body)[0], 200)
        self.assertEqual(backend.request.call_args.args[4], body)

    def launch_host(self, module, listener):
        """Run the daemon branch inline. Only the test module sees the simulated Linux primitives."""
        system = sw.SimpleNamespace(**vars(os))
        system.fork = Mock(side_effect=[0, 42])
        system.waitpid = Mock(return_value=(42, 0))
        system.CLONE_NEWNET = 123
        system.listdir = Mock(return_value=["3"])
        system.O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
        for name in ("chown", "setsid", "umask", "chdir", "close", "open", "fsync", "unshare",
                     "setgroups", "setgid", "setuid", "_exit"):
            setattr(system, name, Mock())
        module["os"] = system
        module["subprocess"] = sw.SimpleNamespace(**vars(subprocess))
        module["subprocess"].run = Mock()

        # Windows has no AF_UNIX or SCM_RIGHTS in Python. Use actual loopback
        # sockets and hand ownership of a listening descriptor to the parent.
        fixture = self

        class Channel(socket.socket):
            def bind(self, path):
                Path(path).touch()
                super().bind((LOOP, 0))
                fixture.address = self.getsockname()

            def connect(self, path):
                super().connect(fixture.address)

            def accept(self):
                conn, peer = super().accept()
                return Channel(fileno=conn.detach()), peer

            def getsockopt(self, level, option, *args):
                if option is sockets.SO_PEERCRED:
                    return sw.struct.pack("3i", os.getpid(), 0, 0)
                return super().getsockopt(level, option, *args)

        sockets = sw.SimpleNamespace(**vars(socket))
        sockets.AF_UNIX = object()
        sockets.SO_PEERCRED = object()
        sockets.socket = lambda *a, **kw: Channel() if a == (sockets.AF_UNIX,) else socket.socket(*a, **kw)

        def receive(*args):
            return b"S", [listener.dup().detach()], 0, None

        sockets.recv_fds = receive
        module["socket"] = sockets
        module["pki"].metadata = lambda path, *args, **kw: sw.pki.identity(path.lstat())

        def issuer(path, req):
            with socket.create_connection(self.address, timeout=20) as conn:
                conn.sendall(sw.canonical(req))
                conn.shutdown(socket.SHUT_WR)
                with conn.makefile("rb") as stream:
                    return stream.read(65537)

        module["pki"].issuer = issuer

    def governed_service(self, native):
        """Use pinned Local, controller, dispatch guard, IAM and session TLS listener in both cases."""
        run = Governed()
        self.addCleanup(run.doCleanups)
        run.setUp()
        endpoint = self.enterContext(socket.socket())
        endpoint.bind((LOOP, 0))
        endpoint.listen()
        self.spec["endpoint"]["listenPort"] = endpoint.getsockname()[1]
        for name in ("master", "volume", "filer"):
            (self.tmp / name).mkdir()
        present = set()
        binary = run.f.tmp / "weed"
        if native:
            shutil.copyfile(WEED, binary)
        else:
            binary.write_bytes(sw.canonical("fixture"))
        with binary.open("rb") as stream:
            os.fchmod(stream.fileno(), 0o555)
            version = "sha256:" + sw.hashlib.file_digest(stream, "sha256").hexdigest()
        directory = sw.pki.folder(self.tmp / "pki", "server", "lake")
        directory.mkdir(parents=True)
        for name, src in (("ca.pem", self.ca), ("server.pem", self.ca), ("server.key", self.key)):
            shutil.copyfile(src, directory / name)

        def stop():
            proc = self.service.backend.process
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=30)

        def spawn(argv, **kwargs):
            fd, cert, key = kwargs["pass_fds"]
            self.assertEqual(argv[0], f"/proc/self/fd/{fd}")
            self.assertEqual(argv[-2:], [f"-s3.cert.file=/proc/self/fd/{cert}", f"-s3.key.file=/proc/self/fd/{key}"])
            self.assertEqual((kwargs["user"], kwargs["group"], kwargs["extra_groups"]), (1001, 1002, []))
            if native:
                return subprocess.Popen(
                    [str(binary), *argv[1:-2], "-s3.cert.file=" + str(self.ca), "-s3.key.file=" + str(self.key)],
                    cwd=kwargs["cwd"], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return sw.SimpleNamespace(poll=lambda: None, terminate=lambda: None, wait=lambda timeout: None)

        def serve(module, original, journal, spec, channel, listener, tls, backend):
            self.assertTrue(channel.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
            self.assertTrue(listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
            backend.spec = dict(spec, leafSha256=self.leaf)
            if not native:
                storage_api = Owner()
                storage_api.spec = spec

                def request(actor, target, method, key="", body=b"", extra=None, query=""):
                    if actor is None:
                        if method == "HEAD":
                            return (200 if target in present else 404), {}, b""
                        self.assertEqual(method, "PUT")
                        self.assertNotIn(target, present)
                        present.add(target)
                        return 200, {}, b""
                    self.assertIn(target, present)
                    return storage_api.request(actor, target, method, key, body, extra)

                backend.request = request
            # Run the real control loop on duplicated descriptors in lieu of a daemon process.
            done = threading.Event()
            control, public = channel.dup(), listener.dup()
            system = module["os"]
            # Run each TLS child inline. Its closes and dropped bootstrap key
            # must affect only its own copy of the daemon's state.
            admin = backend.admin
            system.fork.side_effect = None
            system.fork.return_value = 0
            system._exit.side_effect = lambda status: setattr(backend, "admin", admin)

            def select(read, write, error, timeout):
                if done.is_set():
                    raise SystemExit
                return sw.select.select(read, write, error, 0.1)

            def worker():
                with control, public:
                    try:
                        original(journal, spec, Mock(wraps=control, close=Mock()),
                                 Mock(wraps=public, close=Mock()), tls, backend)
                    except SystemExit:
                        if not done.is_set():
                            raise

            def shutdown():
                done.set()
                thread.join(5)
                self.assertFalse(thread.is_alive())
                system.setgroups.assert_called_with([])
                system.setgid.assert_called_with(1002)
                system.setuid.assert_called_with(1001)

            module["select"] = sw.SimpleNamespace(select=select)
            thread = threading.Thread(target=worker, daemon=True)
            self.addCleanup(stop)
            self.addCleanup(shutdown)
            thread.start()

        def host(module):
            # Only replace host paths, peer transport, PKI/session files and process boundary.
            desired = module["desired"]

            def projected(*args):
                spec = desired(*args)
                spec["endpoint"] = dict(spec["endpoint"], internalOrigin="https://" + LOOP,
                                        listenPort=endpoint.getsockname()[1])
                if native:
                    spec["version"] = version
                for name, row in spec["volumes"].items():
                    row["path"] = str(self.tmp / name)
                return spec

            module["desired"] = projected
            self.launch_host(module, endpoint)
            local = module["Local"]
            module["Local"] = lambda journal, spec, root, ca, leaf: local(journal, spec, binary.parent, ca, leaf)
            module["pki"].folder = lambda base, role, key: sw.pki.folder(
                self.tmp / "pki" if role == "server" else base, role, key)
            module["subprocess"].Popen = spawn
            original = module["serve_private"]
            module["serve_private"] = lambda *args: serve(module, original, *args)
            custodian = module["Custodian"]

            def capture(*args):
                self.service = custodian(*args)
                return self.service

            module["Custodian"] = capture
            module["sessions"] = lambda spec, root: ({"private": sha(self.private)}, self.private)
            module["S3"] = lambda spec, ca, leaf, private: sw.S3(
                dict(spec, endpoint=self.spec["endpoint"]), self.ca, self.leaf, private)

        run.host = host
        plan = run.cli()
        self.assertEqual(plan["pending"][0], ["start"])
        self.assertFalse((run.journal / "a2-seaweedfs.sock").exists())
        run.approve(plan)
        result = run.cli(plan)
        self.assertEqual(result["status"], "READY")
        effects = {run.journal / ("a2-seaweedfs-" + sha(action) + ".json") for action in plan["pending"][:5]}
        self.assertEqual(set(run.journal.glob("a2-seaweedfs-*.json")), effects)
        backend = self.service.backend
        config = json.loads(backend.configuration())
        for key, client in self.service.spec["clients"].items():
            policy = sw.native_policy(self.service.spec, key)
            self.assertIn(policy, config["policies"])
            identity, = [i for i in config["identities"] if i["name"] == policy["name"]]
            self.assertNotIn("actions", identity)
            self.assertEqual(identity["policyNames"], [policy["name"]])
            rules = json.loads(policy["content"])["Statement"]
            arn = "arn:aws:s3:::" + client["bucket"]
            rights = {r["Action"][0]: r["Resource"] for r in rules}
            expected = {"s3:GetObject": [arn + "/*"], "s3:PutObject": [arn + "/*"],
                        "s3:DeleteObject": [arn + "/" + client["policy"]["deleteOnly"]]}
            if client["service"] == "udp":
                expected["s3:ListBucket"] = [arn]
            self.assertEqual(rights, expected)
        self.assertEqual(self.api.request("stage", "stage", "HEAD")[0], 403)
        self.assertEqual(self.api.request("stage", "lake", "PUT", "other", b"x")[0], 403)
        self.assertEqual(self.api.request("lake", "lake", "DELETE", "original")[0], 403)
        self.assertEqual(run.cli()["status"], "UNCHANGED")
        self.assertEqual(set(run.journal.glob("a2-seaweedfs-*.json")), effects)
        return run, stop

    def test_governed_provisioning_without_preinstalled_socket(self):
        run, _ = self.governed_service(False)
        self.assertTrue(self.service.backend.exists("stage"))
        config = self.service.backend.work / "s3.json"
        original = config.read_bytes()
        config.chmod(0o600)
        config.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, sw.CONFLICT):
            self.service.inspect()
        config.write_bytes(original)
        self.service.backend.exists = lambda key: False
        with self.assertRaisesRegex(ValueError, sw.CONFLICT):
            self.service.inspect()
        with self.assertRaises(ValueError):
            run.cli()

    @unittest.skipUnless(WEED, "native SeaweedFS requires a local weed executable")
    def test_pet_udp_014_native_weed_isolated(self):
        run, stop = self.governed_service(True)
        self.assertEqual(self.api.request("lake", "lake", "PUT", "original", b"original",
                                          {"if-none-match": "*"})[0], 200)
        stop()
        self.service.backend.start()
        self.assertEqual(self.api.request("lake", "lake", "GET", "original")[2], b"original")
        self.assertEqual(run.cli()["status"], "UNCHANGED")
