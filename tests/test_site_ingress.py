"""Step 15. Only temporary files, synthetic publisher bytes and loopback sockets."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_network, IPv4Address
import json
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import patch

import test_site_pki as prior
from site_profile_fixture import approved, sha, v2, v3
from test_gateway_release import artifact, row
from tools.privileged_executor import site_ingress as ingress

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ("mcp-status", "mcp-execute")
LOOP = str(IPv4Address(bytes((127, 0, 0, 1))))


def profile(site, count=1):
    network = next(n for n in site["networks"].values() if n["hostId"] == "core")
    subnet = ip_network(network["cidr"])
    domain, = site["site"]["domains"]
    idx = 20

    def add(key, protocol="https"):
        nonlocal idx
        idx += 1
        port = 12000 + len(site["hosts"]) * 100 + idx
        dns = f"{key}.{domain}"
        site["endpoints"][key] = {
            "hostId": "core", "listenAddress": str(subnet[idx]), "listenPort": port, "path": "/",
            "internalOrigin": f"{protocol}://{dns}:{port}", "tlsName": dns, "caRef": "ref:ca"}
        if protocol == "https":
            site["pki"]["certificates"][key] = {
                "hostId": "core", "sans": [dns], "certRef": "ref:cert/" + key, "keyRef": "ref:key/" + key}
        return key

    def unit(name, role):
        site["release"]["versions"][role + "Image"] = "sha256:" + sha(role)
        site["storage"]["volumes"][name] = {
            "hostId": "core", "path": "/fixture/core/data/" + name, "uid": 1201, "gid": 1202,
            "mode": "0700", "backupRef": "ref:backup/" + name}
        return {"volumeId": name, "container": "ingress-" + name}

    members = {}
    for i in range(count):
        name = f"node-{i}"
        members[name] = dict(unit(name, "etcd"), client=add(name + "-client"), peer=add(name + "-peer"))
    units = {k: dict(unit(k, k), endpointId="gateway" if k == "caddy" else add(k)) for k in ingress.ROLES}
    add("recovery")
    add("bundle")
    remote = site["modules"]["mcp"]["hostId"]
    if remote != "core":
        next(n for n in site["networks"].values() if n["hostId"] == remote)["flows"].append(
            {"fromHostId": "core", "endpointId": "mcp", "protocol": "https"})
    relays = {k: {"endpointId": add(k, "http"), "path": "/internal/" + k} for k in SERVICES}
    return {"gateway": "gateway", "members": members, "units": units, "relays": relays,
            "keys": {"runtime": "ref:fixture/runtime", "admin": "ref:fixture/admin"},
            "bindings": {"gateway.delegationKeyEnv": "FIXTURE_DELEGATION",
                         "gateway.analysisStartKeyEnv": "FIXTURE_RUNTIME"},
            "internalRoutes": {k: k for k in SERVICES}}


def package(site, extra=False, edit=None):
    ci = approved(site)
    gateway = ci["gateways"]["gateway"]
    gateway["services"] = dict.fromkeys(SERVICES, "mcp")
    kinds = {r["name"]: r["type"] for r in gateway["placeholders"] if not r["name"].startswith("services.")}
    kinds["gateway.analysisStartKeyEnv"] = "secret"
    common = {key: {"$installation": key} for key in kinds}
    rows = []
    for key in sorted(SERVICES):
        host, port = "services.bindings." + key, "services.ports." + key
        kinds.update({host: "string", port: "integer"})
        node = {"host": {"$installation": host}, "port": {"$installation": port}, "weight": 1}
        rows.append(row("routes", key, {"uri": "/internal/" + key, "methods": ["POST"],
                    "upstream": {"type": "roundrobin", "nodes": [node]}, "plugins": {}, "labels": common}))
    if extra:
        rows.append(row("routes", "outside", {"uri": "/outside"}))
    if edit:
        edit(rows)
    gateway["placeholders"] = [{"name": k, "type": t} for k, t in sorted(kinds.items())]
    gateway["source"], raw = artifact(rows, declarations=gateway["placeholders"], retired=[], version="v3")
    site["release"]["manifestSha256"] = sha(ci)
    return ci, raw


def project(site, policy, ci, raw):
    net, _ = ingress.pki.desired(site, ci, "core")
    with ingress.publisher(lambda name: (ROOT / "tools" / name).read_bytes()) as native:
        return ingress.desired(site, ci, net, "core", policy, native, raw)


class Projection(unittest.TestCase):
    def test_route_alias_to_etcd_is_not_a_bundle_listener(self):
        site = v2()
        policy = profile(site)
        client = site["endpoints"][policy["members"]["node-0"]["client"]]
        site["endpoints"]["bundle"] = {k: client[k] for k in ("hostId", "internalOrigin", "tlsName", "caRef")}
        site["endpoints"]["bundle"]["path"] = "/bundle"
        del site["pki"]["certificates"]["bundle"]
        with self.assertRaisesRegex(ValueError, ingress.SCOPE):
            project(site, policy, *package(site))

    def test_reserved_listener_cannot_be_an_mcp_destination(self):
        for site in v3():
            policy = profile(site)
            ci, raw = package(site)
            for role in ("authorizationBundle", "recovery"):
                for ref in (policy["members"]["node-0"]["client"], "apisix", "semantic", "lake"):
                    bad = deepcopy(site)
                    ids = bad["modules"]["mcp"]["endpointIds"]
                    for net in bad["networks"].values():
                        for flow in net["flows"]:
                            if flow["endpointId"] == ids[role]:
                                flow["endpointId"] = ref
                    ids[role] = ref
                    with self.subTest(role=role, ref=ref), self.assertRaisesRegex(ValueError, ingress.SCOPE):
                        project(bad, policy, ci, raw)

    def test_bundle_rejects_rewrites_unknown_plugins_and_upstreams(self):
        site = v2()
        policy = profile(site)
        for change in (lambda body: body["plugins"].update({"proxy-rewrite": {"uri": "/outside"}}),
                       lambda body: body["plugins"].update({"unknown": {}}),
                       lambda body: body["upstream"].update(type="unknown"),
                       lambda body: body["upstream"].update(pass_host="rewrite"),
                       lambda body: body["upstream"]["nodes"].append(body["upstream"]["nodes"][0])):
            ci, raw = package(site, edit=lambda rows: change(rows[0]["body"]))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, ingress.BUNDLE):
                project(site, policy, ci, raw)

    def test_ci_source_closed_before_projection(self):
        site = v2()
        policy = profile(site)
        for extra in ({"password": "private-canary"}, {"runAttempt": True}, {"pullRequest": "123"}):
            ci, raw = package(site)
            ci["gateways"]["gateway"]["source"].update(extra)
            site["release"]["manifestSha256"] = sha(ci)
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, ingress.BUNDLE) as error:
                project(site, policy, ci, raw)
            self.assertNotIn("private-canary", str(error.exception))

    def test_pet_gateway_081_v1_v2_v3_same_bundle_both_iam_modes(self):
        base, raw = package(v2())
        for site in v3():
            policy = profile(site, 3)
            site["release"]["manifestSha256"] = sha(base)
            original = deepcopy(site)
            spec = project(site, policy, base, raw)
            self.assertEqual(spec, project(dict(reversed(list(site.items()))), policy, base, raw))
            self.assertEqual(site, original)
            self.assertFalse(spec["public"])
            self.assertEqual(spec["cluster"]["quorum"], 2)
            self.assertEqual(spec["release"]["request"]["artifact"], str(base["gateways"]["gateway"]["source"]["artifactId"]))
            self.assertEqual(spec["release"]["request"]["phase"], "plan")
            relays = spec["release"]["relays"]
            self.assertEqual(len({r["listen"]["listenPort"] for r in relays.values()}), 2)
            for relay in relays.values():
                self.assertEqual(relay["upstream"]["hostId"], site["modules"]["mcp"]["hostId"])
                self.assertTrue(relay["verifyTls"])
            self.assertEqual(len({u["volumeId"] for u in spec["units"].values()}), 8)
            self.assertLess(spec["sequence"].index("marker"), spec["sequence"].index("apisix"))

    def test_no_subset_dispatch_or_swapped_destinations(self):
        site = v2()
        policy = profile(site)
        self.assertEqual(project(site, policy, *package(site, extra=True))["release"]["request"], {})
        for edit in (lambda rows: rows[0]["body"].update(uri="/outside"),
                     lambda rows: rows[1]["body"].update(upstream=rows[0]["body"]["upstream"]),
                     lambda rows: rows[1]["body"].update(uri=rows[0]["body"]["uri"]),
                     lambda rows: rows[1]["body"].update(uris=["/*"])):
            with self.assertRaises(ValueError):
                project(site, policy, *package(site, edit=edit))

    def test_v4_tls_flow_storage_key_and_bundle(self):
        for fault in ("ca", "port", "flow", "public", "volume", "alias", "key", "bundle", "type"):
            site = v2()
            policy = profile(site)
            ci, raw = package(site)
            eps = site["endpoints"]
            if fault == "ca":
                eps["mcp"]["caRef"] = "ref:other"
            if fault == "port":
                eps["owner"].update(listenPort=eps["readers"]["listenPort"],
                                    listenAddress=eps["readers"]["listenAddress"])
            if fault == "flow":
                site["networks"]["net-2-edge"]["flows"].clear()
            if fault == "public":
                eps["gateway"]["publicOrigin"] = eps["gateway"]["internalOrigin"]
            if fault == "volume":
                policy["units"]["owner"]["volumeId"] = "collector"
            if fault == "alias":
                eps["mcp"]["internalOrigin"] = "https://local-mcp:" + str(eps["mcp"]["listenPort"])
            if fault == "key":
                policy["bindings"]["gateway.analysisStartKeyEnv"] = "fixture-secret-canary"
            if fault == "bundle":
                raw += b"x"
            if fault == "type":
                ci["gateways"]["gateway"]["placeholders"][-1]["type"] = "string"
                site["release"]["manifestSha256"] = sha(ci)
            with self.subTest(fault=fault), self.assertRaises(ValueError) as error:
                project(site, policy, ci, raw)
            self.assertNotIn("fixture-secret-canary", str(error.exception))


class ClusterDouble(ingress.Etcd):
    """Simulated v3 wire replies, persisted key. Use the actual quorum and transaction code."""
    def __init__(self, path):
        self.path = path
        self.key, self.value = "fixture-key", "fixture-value"
        self.failure = None
        self.transactions = 0

    def post(self, name, method, data):
        ids = {k: str(i) for i, k in enumerate(self.cluster["members"], 1)}
        reply = {"header": {"cluster_id": "71", "member_id": ids[name]}}
        if method == "cluster/member/list":
            reply["members"] = [{"name": k, "ID": ids[k], "peerURLs": [v["peer"]["internalOrigin"]],
                                 "clientURLs": [v["client"]["internalOrigin"]]}
                                for k, v in self.cluster["members"].items()]
            if self.failure == "member":
                reply["members"].pop()
        elif method == "maintenance/status":
            reply["leader"] = "0" if self.failure == "quorum" else "1"
        elif method == "kv/range":
            if self.failure == "partition":
                raise TimeoutError()
            if self.path.exists():
                reply["kvs"] = [dict(json.loads(self.path.read_bytes()), version="1")]
        elif method == "kv/txn":
            self.transactions += 1
            with self.path.open("xb") as stream:
                stream.write(ingress.canonical(data["success"][0]["request_put"]))
            reply["succeeded"] = True
        else:
            raise AssertionError()
        return reply


class Runtime:
    def __init__(self, journal, machine):
        self.actions = []
        self.machine = machine
        self.failure = None
        self.etcd = ClusterDouble(journal / "fixture-store")
        self.journal = journal

    def inventory(self, live):
        names = {u["container"]: k for k, u in self.spec["units"].items()}
        units = {names[doc["name"]]: deepcopy(doc["proof"]) for doc in live["containers"]
                 if doc["name"] in names}
        if self.failure == "owner" and "owner" in units:
            units["owner"]["healthy"] = False
        proofs = {k: v["sha256"] for k, v in ingress.key_files(self.journal, self.policy["keys"]).items()}
        if self.failure == "key":
            proofs["admin"] = proofs["runtime"]
        caddy = self.spec["units"]["caddy"]
        return {"public": self.failure == "public", "units": units, "publishedPorts": [],
                "routes": ["unexpected"] if self.failure == "duplicate" else [], "keyProofs": proofs,
                "listeners": {k: sha(v) for k, v in caddy["relays"].items()},
                "destinations": sha(caddy["destinations"])}

    def prepare(self, name, plan):
        unit = self.spec["units"][name]
        if any(doc["name"] == unit["container"] for doc in self.machine.live["containers"]):
            raise AssertionError("DUPLICATE")
        self.actions.append(name)
        proof = {"cid": sha([name, plan]), "frameSha256": sha([unit, plan]), "configSha256": sha(unit),
                 "imageId": unit["imageId"], "volumeId": unit["volumeId"],
                 "healthy": True, "verifiedTls": True, "planSha256": plan}
        mounts = []
        for field in ("volumeId", "collectorReadOnly"):
            if field in unit:
                key = unit[field]
                volume = next(v for v in self.machine.live["volumes"] if v["Name"] == key)
                mounts.append({"Type": "volume", "Name": key, "Source": volume["Mountpoint"],
                               "Destination": self.machine.spec["volumes"][key]["path"], "RW": field == "volumeId"})
        self.machine.live["containers"].append({"name": unit["container"], "id": proof["cid"], "proof": proof,
            "running": True, "networks": {}, "ports": {}, "mounts": mounts})
        if self.failure == "crash":
            raise KeyboardInterrupt
        if self.failure == "uncertain":
            raise OSError("private-canary")

    def probe(self, target):
        return {"verifiedTls": self.failure != "tls", "ready": self.failure != "upstream",
                "endpointSha256": sha(target["upstream"]), "instanceId": target["instanceId"],
                "receiptSha256": sha(target)}


class GovernedFixture(unittest.TestCase):
    kind = "keycloak-ouf"

    def setUp(self):
        site = v2(True)
        site["iam"]["kind"] = self.kind
        self.policy = profile(site)
        ci, raw = package(site)

        def manifest(doc):
            if "owner" not in doc["endpoints"]:
                return approved(doc)
            doc["release"]["manifestSha256"] = sha(ci)
            return ci

        fixture = self.prior = prior.Governed()
        self.addCleanup(fixture.doCleanups)
        with patch.object(prior.prior, "v2", return_value=site), patch.object(
                prior.prior, "approved", manifest), patch.object(prior.prior.initial, "approved", manifest):
            fixture.setUp()
        base = self.base = fixture.prior
        self.f, self.journal = fixture.f, fixture.journal
        issuance = json.loads(fixture.mandate.read_bytes())
        issuance["owners"] = {key: [1201, 1202] for key, ep in site["endpoints"].items()
                              if ep.get("hostId") == "core" and key in site["pki"]["certificates"]
                              and key not in site["modules"]}
        base.write(fixture.mandate.name, issuance)
        fixture.step("issue")
        installed = fixture.step("install")
        proofs = {}
        for key, db in site["storage"]["databases"].items():
            host = site["endpoints"][db["endpointId"]]["hostId"]
            subject = {"kind": "database", "resourceId": key, "hostId": host}
            proof = {"contract": "ouf.a2-readback.v1", "operation": "database-check", "native": subject,
                     "status": "READY", "cid": sha("db"), "frameSha256": sha("frame")}
            base.write("a2-proof-" + sha(proof), proof)
            fact = {"contract": "ouf.a2-observation.v1", **ingress.promotion.identity(self.f.cfg, site, host),
                    **subject, "status": "READY", "cid": proof["cid"], "frameSha256": proof["frameSha256"],
                    "receiptSha256": sha(proof), "observedAt": "2000-01-01T00:00:00Z",
                    "validUntil": "2099-01-01T00:00:00Z", "runId": 15, "runAttempt": 1, "jobId": 12}
            self.fact_path = base.write("a2-fact-" + sha(subject) + ".json", fact)
            proofs[key] = sha(fact)
        operation = "iam-check" if self.kind == "existing-iam" else "iam-create"
        self.iam = {**base.identity, "step": "14", "status": "READY", "operation": operation,
                    "iamSha256": sha(base.site["iam"]), "reviewRef": "ref:review/iam",
                    "runId": 15, "runAttempt": 1, "jobId": 14}
        self.mandate = base.install_mandate(ingress.OP, phase="apply", networksReceiptSha256=sha(fixture.network),
            pkiReceiptSha256=sha(installed), databaseProofs=proofs, iamReceiptSha256=sha(self.iam), **self.policy)
        self.artifact = self.journal / ("a2-ingress-" + ci["gateways"]["gateway"]["source"]["zipSha256"] + ".zip")
        self.artifact.write_bytes(raw)
        self.artifact.chmod(0o600)
        self.files = {}
        for key, ref in self.policy["keys"].items():
            path = self.files[key] = self.journal / ("a2-ingress-key-" + sha(ref))
            path.write_bytes(secrets.token_hex(32).encode())
            path.chmod(0o600)
        self.runtime = Runtime(self.journal, base.machine)
        self.simulate = True
        original = self.f.inst.exec

        def execute(source, namespace):
            original(source, namespace)
            if namespace["__name__"] == "a2_site_ingress" and self.simulate:
                def adapter(journal, site, cfg, policy, spec):
                    self.runtime.spec, self.runtime.policy = spec, policy
                    self.runtime.etcd.cluster = spec["cluster"]
                    return self.runtime, self.iam
                namespace["site_runtime"] = adapter

        self.enterContext(patch.object(self.f.inst, "exec", execute))

    def cli(self, plan=None, resume=None):
        return self.base.cli(plan, ingress.OP, resume=resume)

    def approve(self, plan):
        return self.f.approve(plan, contract=ingress.REVIEW_CONTRACT, jobId=100 + plan["attempt"])

    def step(self, resume=None):
        plan = self.cli(resume=resume)
        self.approve(plan)
        return self.cli(plan, resume)


class ExistingIam(GovernedFixture):
    kind = "existing-iam"

    def test_existing_iam_read_only(self):
        before = deepcopy(self.base.site["iam"])
        for action in ("etcd:node-0", "marker", *ingress.ROLES, "gateway-plan"):
            result = self.step()
            self.assertEqual(result["action"], action)
        self.assertEqual(result["iamReceiptSha256"], sha(self.iam))
        self.assertEqual(result["status"], "ISOLATED")
        self.assertEqual(self.runtime.actions, ["etcd:node-0", *ingress.ROLES])
        self.assertEqual(json.loads((self.journal / "a2-site.json").read_bytes())["iam"], before)


class Governed(GovernedFixture):
    def test_volume_is_exclusive_to_the_verified_container(self):
        result = self.step()
        self.assertEqual(self.cli()["action"], "marker")
        doc = self.base.machine.live["containers"][-1]
        self.assertEqual(doc["id"], result["resources"]["units"]["etcd:node-0"]["cid"])
        for change in ({"id": sha("foreign")}, {"name": "other-name"}, {"mounts": []},
                       {"mounts": doc["mounts"] * 2}):
            with patch.dict(doc, change), self.assertRaises(ValueError):
                self.cli()
        for change in ({"RW": False}, {"Type": "bind"}, {"Name": "owner"}, {"Source": "/unexpected"}):
            with patch.dict(doc["mounts"][0], change), self.assertRaises(ValueError):
                self.cli()
        self.base.machine.live["containers"].append(dict(doc, name="foreign", id=sha("foreign")))
        with self.assertRaisesRegex(ValueError, "VOLUME_IN_USE"):
            self.cli()

    def test_resume_before_effect_with_and_without_binding(self):
        for action in ("etcd:node-0", "marker", "readers"):
            plan = self.cli()
            self.assertEqual(plan["action"], action)
            self.approve(plan)
            resume = plan["planSha256"]
            if action == "etcd:node-0":
                original = self.runtime.inventory

                def stop_after_intent(*args):
                    if ingress.paths(self.f.inst.ROOT, self.journal, plan["attempt"])[0].exists():
                        raise KeyboardInterrupt
                    return original(*args)

                fault = patch.object(self.runtime, "inventory", stop_after_intent)
            elif action == "marker":
                fault = patch.object(self.runtime.etcd, "mark", side_effect=KeyboardInterrupt)
            else:
                fault = patch.object(self.runtime, "prepare", side_effect=OSError)
            with fault, self.assertRaises(ValueError if action == "readers" else KeyboardInterrupt):
                self.cli(plan)
            path = ingress.binding_path(self.journal, action)
            self.assertEqual(path.exists(), action == "readers")
            if path.exists():
                original_binding = path.read_bytes()
                path.write_bytes(b"{}")
                with self.assertRaisesRegex(ValueError, ingress.DRIFT):
                    self.cli(resume=resume)
                path.write_bytes(original_binding)
            retry = self.cli(resume=resume)
            self.assertEqual(retry["action"], "retry:" + action)
            self.assertEqual(retry["effect"], "ABSENT")
            with self.assertRaisesRegex(ValueError, ingress.REVIEW):
                self.cli(retry, resume)
            self.approve(retry)
            result = self.cli(retry, resume)
            if action != "marker":
                self.assertEqual(result["resources"]["units"][action]["planSha256"], resume)
            self.assertEqual(self.cli(retry, resume)["status"], "UNCHANGED")
        self.assertEqual(self.runtime.actions, ["etcd:node-0", "readers"])
        self.assertEqual(self.runtime.etcd.transactions, 1)

    def test_missing_native_iam_even_with_synthetic_assertion(self):
        self.simulate = False
        self.base.write("a2-iam.json", self.iam)
        with self.assertRaisesRegex(ValueError, ingress.IAM):
            self.cli()
        self.simulate = True
        self.iam["operation"] = "iam-check"
        with self.assertRaisesRegex(ValueError, ingress.IAM):
            self.cli()
        self.assertEqual(self.runtime.actions, [])

    def test_v5_drift_key_bundle_review_and_delegated_db(self):
        plan = self.cli()
        self.assertEqual(plan, self.cli())
        self.assertNotIn("cid", str(plan))
        with self.assertRaisesRegex(ValueError, ingress.REVIEW):
            self.cli(plan)
        self.approve(plan)
        original = self.files["admin"].read_bytes()
        for value, error in ((self.files["runtime"].read_bytes(), ingress.CUSTODY),
                             (secrets.token_hex(32).encode(), ingress.DRIFT)):
            self.files["admin"].write_bytes(value)
            with self.assertRaisesRegex(ValueError, error):
                self.cli(plan)
        self.files["admin"].write_bytes(original)
        raw = self.artifact.read_bytes()
        self.artifact.write_bytes(raw + b"bad")
        with self.assertRaisesRegex(ValueError, ingress.BUNDLE):
            self.cli(plan)
        self.artifact.write_bytes(raw)
        self.base.write(self.fact_path.name, {})
        with self.assertRaisesRegex(ValueError, ingress.promotion.FACT):
            self.cli(plan)
        self.assertFalse(self.runtime.actions)

    def test_pet_gateway_059_060_v6_restart_quorum_unchanged(self):
        last = None
        for action in ("etcd:node-0", "marker", *ingress.ROLES, "gateway-plan"):
            if action == "readers":
                self.runtime.etcd = ClusterDouble(self.runtime.etcd.path)
                for fault in ("quorum", "member", "partition"):
                    self.runtime.etcd.failure = fault
                    with self.assertRaises(ValueError):
                        self.cli()
                self.runtime.etcd.failure = None
            if action == "apisix":
                self.runtime.failure = "owner"
                with self.assertRaises(ValueError):
                    self.cli()
                self.runtime.failure = None
            plan = self.cli()
            self.assertEqual(plan["action"], action)
            self.assertEqual("gatewayRequest" in plan, action == "gateway-plan")
            self.approve(plan)
            result = self.cli(plan)
            self.assertEqual(result["status"], "ISOLATED")
            self.assertFalse(result["resources"]["public"])
            self.assertEqual(result["step"], "15")
            self.assertNotIn(self.files["runtime"].read_text(), str(result))
            if last:
                self.assertEqual(result["previousReceiptSha256"], sha(last))
            last = result
        self.assertEqual(set(last["internalRoutes"]), set(SERVICES))
        self.assertEqual(last["gatewayRequest"]["phase"], "plan")
        self.assertEqual(self.runtime.actions, ["etcd:node-0", *ingress.ROLES])
        before = self.f.snapshot()
        for request in (None, plan):
            again = self.cli(request)
            self.assertEqual(again["status"], "UNCHANGED")
            self.assertEqual(again["previousReceiptSha256"], sha(last))
        self.assertEqual(self.f.snapshot(), before)
        self.assertEqual(self.runtime.etcd.transactions, 0)
        for fault in ("public", "duplicate", "owner", "key", "tls", "upstream"):
            self.runtime.failure = fault
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.cli()

    def test_v6_crash_uncertain_reconcile_and_seal(self):
        for fault, error in (("crash", KeyboardInterrupt), ("uncertain", ValueError)):
            plan = self.cli()
            self.approve(plan)
            self.runtime.failure = fault
            if fault == "uncertain":
                original = self.runtime.etcd.mark

                def interrupted(identity, guard):
                    original(identity, guard)
                    raise OSError("private-canary")
                self.runtime.etcd.mark = interrupted
            with self.assertRaises(error):
                self.cli(plan)
            self.runtime.failure = None
            with self.assertRaisesRegex(ValueError, ingress.RECONCILE):
                self.cli(plan)
            resume = plan["planSha256"]
            if fault == "crash":
                doc = self.base.machine.live["containers"][-1]
                with patch.dict(doc, running=False), self.assertRaisesRegex(ValueError, ingress.DRIFT):
                    self.cli(resume=resume)
            recovery = self.cli(resume=resume)
            self.assertEqual(recovery["resume_plan"], resume)
            self.assertEqual(recovery["effect"], "CONFIRMED")
            with self.assertRaisesRegex(ValueError, ingress.REVIEW):
                self.cli(recovery, resume)
            self.approve(recovery)
            result = self.cli(recovery, resume)
            self.assertEqual(result["action"], "reconcile:" + plan["action"])
        self.assertEqual(self.runtime.actions, ["etcd:node-0"])
        self.assertEqual(self.runtime.etcd.transactions, 1)
        self.assertNotIn(b"private-canary", b"".join(p.read_bytes() for p in self.journal.glob("site-ingress-*")))
        seal = ingress.paths(self.f.inst.ROOT, self.journal, result["attempt"])[2]
        seal.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, ingress.RECONCILE):
            self.cli()


def certificates(root):
    """Ephemeral CA and distinct identities, used only inside this temporary directory."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

    def issue(name, issuer=None, signer=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=not issuer, path_length=None), critical=True))
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(IPv4Address(LOOP))]), critical=False)
            purposes = [ExtendedKeyUsageOID.CLIENT_AUTH]
            if name == "server":
                purposes.append(ExtendedKeyUsageOID.SERVER_AUTH)
            builder = builder.add_extension(x509.ExtendedKeyUsage(purposes), critical=True)
        cert = builder.sign(signer or key, hashes.SHA256())
        (root / (name + ".pem")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if issuer:
            (root / (name + ".key")).write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return subject, key

    ca, signer = issue("ca")
    for name in ("server", "client"):
        issue(name, ca, signer)


def local_cluster(client, peer):
    site = v2()
    policy = profile(site)
    for role, port in (("client", client), ("peer", peer)):
        key = policy["members"]["node-0"][role]
        site["endpoints"][key].update(listenAddress=LOOP, listenPort=port, tlsName=LOOP,
                                     internalOrigin=f"https://{LOOP}:{port}")
        site["pki"]["certificates"][key]["sans"] = [LOOP]
    return ingress.cluster_spec(site, "core", policy["members"])


@contextmanager
def listener(root, respond):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            reply = respond(self.path, data)
            self.send_response(200 if reply else 403)
            self.end_headers()
            self.wfile.write(ingress.canonical(reply))

    with HTTPServer((LOOP, 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "server.pem", root / "server.key")
        tls.load_verify_locations(root / "ca.pem")
        tls.verify_mode = ssl.CERT_REQUIRED
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


class Isolated(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        certificates(self.root)

    def test_native_mtls_four_listeners_synthetic_services(self):
        root = self.root
        endpoints = {}
        for role in (*SERVICES, "gateway", "bundle"):
            def respond(path, data, expected=role):
                return {"role": expected} if path == "/internal/" + expected else None
            endpoints[role] = self.enterContext(listener(root, respond))
        self.assertEqual(len(set(endpoints.values())), 4)
        # Feed the ephemeral ports to C2 before computing the projection. Every
        # connection below uses the projected port, including the negative cases.
        site = v2()
        policy = profile(site)
        for key, port in endpoints.items():
            ep = site["endpoints"][key]
            old = ep["internalOrigin"]
            for other in site["endpoints"].values():
                if other["internalOrigin"] == old:
                    other["internalOrigin"] = old.rsplit(":", 1)[0] + ":" + str(port)
            ep["listenPort"] = port
        site["modules"]["gateway"]["readiness"]["port"] = endpoints["gateway"]
        caddy = project(site, policy, *package(site))["units"]["caddy"]
        self.assertFalse(caddy["recoveryEnabled"])
        projected = {k: v["listen"]["listenPort"] for k, v in caddy["relays"].items()}
        projected.update(gateway=caddy["destinations"]["mcp"]["gateway"]["listenPort"],
                         bundle=caddy["destinations"]["mcp"]["authorizationBundle"]["listenPort"])
        self.assertEqual(projected, endpoints)
        for role, port in projected.items():
            context = ssl.create_default_context(cafile=str(root / "ca.pem"))
            context.load_cert_chain(root / "client.pem", root / "client.key")
            for path in (role, "outside", next(key for key in endpoints if key != role)):
                conn = ingress.http.client.HTTPSConnection(LOOP, port, context=context, timeout=2)
                try:
                    conn.request("POST", "/internal/" + path, b"{}")
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200 if path == role else 403)
                    if path == role:
                        self.assertEqual(json.loads(response.read()), {"role": role})
                finally:
                    conn.close()
        with socket.create_connection((LOOP, port), timeout=2) as channel:
            with self.assertRaises(ssl.SSLCertVerificationError):
                context.wrap_socket(channel, server_hostname="other.invalid")

    def test_three_members_and_revocation_before_txn(self):
        site = v2()
        policy = profile(site, 3)
        client = ClusterDouble(self.root / "kv")
        client.cluster = ingress.cluster_spec(site, "core", policy["members"])
        self.assertEqual(len(client.read(False)["memberIds"]), 3)
        original = client.post

        def partial(name, method, data):
            reply = original(name, method, data)
            if name == "node-1" and method == "kv/range":
                reply["count"] = "1"
            return reply

        with patch.object(client, "post", partial), self.assertRaisesRegex(ValueError, ingress.DRIFT):
            client.read(None)
        for fault in ("member", "quorum"):
            client.failure = fault
            with self.assertRaisesRegex(ValueError, ingress.QUORUM):
                client.read(False)
        client.failure = None

        def revoked():
            raise ValueError("REVOKED")

        with self.assertRaisesRegex(ValueError, "REVOKED"):
            client.mark("71", revoked)
        self.assertEqual(client.transactions, 0)
        self.assertFalse(client.path.exists())

    def test_pet_gateway_059_060_native_tls_simulated_etcd_api(self):
        wire = ClusterDouble(self.root / "kv")
        calls = []

        def respond(path, data):
            calls.append((path, data))
            return wire.post("node-0", path.removeprefix("/v3/"), data)

        port = self.enterContext(listener(self.root, respond))
        wire.cluster = local_cluster(port, port + 1 if port < 65535 else port - 1)
        client = ingress.Etcd(wire.cluster, self.root, 2)
        wire.key, wire.value = client.key, client.value
        self.assertFalse(client.read(False)["marked"])
        client.mark("71", lambda: None)
        self.assertTrue(ingress.Etcd(wire.cluster, self.root, 2).read(True)["marked"])
        with self.assertRaises(ValueError):
            client.mark("71", lambda: None)
        transactions = [data for path, data in calls if path == "/v3/kv/txn"]
        self.assertEqual(len(transactions), 1)
        self.assertEqual(transactions[0]["compare"][0]["version"], "0")
        import base64
        key = base64.b64decode(transactions[0]["success"][0]["request_put"]["key"]).decode()
        self.assertEqual(key, wire.cluster["prefix"] + "/.ouf-install")

    @unittest.skipUnless(shutil.which("etcd"), "native etcd executable unavailable")
    def test_pet_gateway_059_060_native_empty_etcd_restart(self):
        with ExitStack() as stack:
            sockets = [stack.enter_context(socket.socket()) for _ in range(2)]
            for sock in sockets:
                sock.bind((LOOP, 0))
            cluster = local_cluster(*(sock.getsockname()[1] for sock in sockets))
        args = ingress.etcd_args(cluster, "node-0", self.root / "data", self.root, self.root)
        client = ingress.Etcd(cluster, self.root, 2)
        for marked in (False, True):
            with subprocess.Popen([shutil.which("etcd"), *args], cwd=self.root, env={},
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as process:
                try:
                    deadline = time.monotonic() + 15
                    while True:
                        try:
                            state = client.read(marked)
                            break
                        except (OSError, ValueError):
                            if process.poll() is not None or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.1)
                    if not marked:
                        client.mark(state["clusterId"], lambda: None)
                        stored = client.read(True)
                    else:
                        self.assertEqual(state, stored)
                        with self.assertRaises(ValueError):
                            client.mark(state["clusterId"], lambda: None)
                finally:
                    process.terminate()
                    process.wait(timeout=10)

class SharedSchema(unittest.TestCase):
    def test_gateway_source_schema_matches_generator(self):
        from tools.site_profile import generate
        from tools.privileged_executor import site_ingress
        self.assertEqual(site_ingress.GATEWAY_CI_COORDINATES, generate.GATEWAY_CI_COORDINATES)
