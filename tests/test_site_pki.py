"""C7. Pinned installer with simulated hosts, plus temporary OpenSSL and JSSE clients."""
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from ipaddress import IPv4Address, ip_network
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from uuid import uuid4

import test_site_networks as prior
from site_profile_fixture import approved, sha, v2, v3

ROOT = prior.initial.ROOT
with patch.object(sys, "path", [str(ROOT), *sys.path]):
    from tools.privileged_executor import site_pki as pki

CODE = ROOT / "tools/cert_autorenew"
OPENSSL = shutil.which("openssl")
LOOP = str(IPv4Address(bytes((127, 0, 0, 1))))


def compile_site(site, host="core"):
    return pki.desired(site, approved(site), host)[1]


class Projection(unittest.TestCase):
    def test_v2_v3_consumers_and_issuers(self):
        for site in v3():
            original = deepcopy(site["iam"])
            mappings = {h: compile_site(site, h) for h in site["hosts"]}
            for host, spec in mappings.items():
                self.assertEqual(set(spec["servers"]), {k for k, v in site["pki"]["certificates"].items()
                                                        if v["hostId"] == host})
                self.assertNotIn("installer", str(spec))
                self.assertNotIn("attestor", str(spec))
                for client, row in spec["clients"].items():
                    self.assertEqual(site["modules"][client]["hostId"], host)
                    self.assertEqual(row["java"], client in ("udp", "onboarding"))
                    self.assertNotIn("keyRef", row)
            if "edge" in mappings:
                edge = mappings["edge"]
                self.assertEqual(set(edge["peers"]), {"gateway", "db"})
                self.assertEqual(set(edge["servers"]), {"mcp"})
                self.assertNotIn("ref:key/gateway", str(edge))
                gateway = site["endpoints"]["gateway"]
                self.assertTrue(any(c["client"] == "mcp" and c["port"] == gateway["listenPort"]
                                    and c["name"] == gateway["tlsName"] for c in edge["checks"].values()))
            self.assertEqual(site["iam"], original)

    def test_derived_sans_and_remote_flow(self):
        for change in ("name", "host", "ca", "flow", "duplicate", "wildcard"):
            site = v2()
            row = site["pki"]["certificates"]["gateway"]
            if change == "name":
                row["sans"] = ["other.invalid"]
            if change == "host":
                row["hostId"] = "edge"
            if change == "ca":
                site["endpoints"]["gateway"]["caRef"] = "ref:other"
            if change == "flow":
                next(iter(site["networks"].values()))["flows"].clear()
            if change == "duplicate":
                row["sans"].append(row["sans"][0].upper())
            if change == "wildcard":
                row["sans"].append("*.invalid")
            with self.subTest(change=change), self.assertRaises(ValueError):
                compile_site(site, "edge")

    def test_pet_authorization_033_reference_separation(self):
        for field in ("installerKeyRef", "installerPublicKeyRef", "attestorKeyRef",
                      "attestorPublicKeyRef", "caRef"):
            site = v2()
            site["pki"]["certificates"]["gateway"]["keyRef"] = site["pki"][field]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, pki.CUSTODY):
                compile_site(site)
        site = v2()
        site["modules"]["mcp"]["binds"][0]["secretRef"] = site["pki"]["certificates"]["gateway"]["keyRef"]
        with self.assertRaises(ValueError):
            compile_site(site, "edge")


class SimulatedMaterial:
    def __init__(self):
        self.state = {"location": "absent", "resources": {}}
        self.events = []
        self.failure = None
        self.ca = sha("anchor")

    def inputs(self, action):
        facts = {"ca": self.ca}
        if action == "verify":
            facts.update({"peer:" + key: sha(key) for key in self.spec["peers"]})
        return facts

    def read(self):
        return deepcopy(self.state)

    def issue(self, plan, record, before_sign):
        self.events.append("issue")
        for key in self.spec["servers"]:
            before_sign()
            record(key, sha("pem:" + key))
        if self.failure == "issue":
            raise OSError("SYNTHETIC_PRIVATE_INPUT")
        self.state = {"location": "staged", "identitySha256": sha("inode"),
                      "resources": {"server:" + k: {"leafSha256": sha(k), "caSha256": self.ca,
                                                     "pemSha256": sha("pem:" + k)}
                                    for k in self.spec["servers"]}}
        return sha("other" if self.failure == "conflict" else "inode")

    def install(self):
        self.events.append("install")
        self.state["location"] = "installed"
        if self.failure == "install":
            raise OSError("SYNTHETIC_PRIVATE_INPUT")

    def probe(self, state, inputs):
        self.events.append("verify")
        if self.failure == "verify":
            raise OSError()
        return [{"checkSha256": ref, "status": "VERIFIED", "durationMs": 1,
                 "name": "tls-jsse" if row["java"] else "tls",
                 "leafSha256": sha("wrong" if self.failure == "peer" else row["listener"])}
                for ref, row in sorted(self.spec["checks"].items())]


class Governed(unittest.TestCase):
    def setUp(self):
        fixture = self.prior = prior.Governed()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = fixture.fixture
        self.journal = fixture.journal
        plan = fixture.cli()
        fixture.approve(plan)
        self.network = fixture.cli(plan)
        self.machine = SimulatedMaterial()
        self.bind_root = "/fixture/core/private"
        fixture.machine.directories[self.bind_root] = {"dev": 7, "ino": 20}
        self.issuer = None
        self.mandate = fixture.install_mandate(
            pki.OP, phases=["sign", "apply"], networksReceiptSha256=sha(self.network),
            caRef=fixture.site["pki"]["caRef"], caSha256=self.machine.ca, leafDays=30,
            owners={"lake": [1001, 1002]}, bindRoot=self.bind_root,
            tools={k: {"path": "/fixture/" + k, "sha256": sha(k)} for k in ("java", "keytool")})
        code = self.f.inst.REPO / "tools/cert_autorenew"
        code.mkdir(parents=True)
        (code / "TlsProbe.class").write_bytes((CODE / "TlsProbe.class").read_bytes())
        original = self.f.inst.exec

        def execute(source, namespace):
            original(source, namespace)
            if namespace["__name__"] == "a2_site_pki":
                self.invalid = namespace["bootstrap"].Invalid
                material = namespace["Material"]

                def factory(inst, journal, spec, policy, book):
                    self.machine.spec = spec
                    if self.issuer:
                        # Exercise the real batch and CSR dispatch with a local fake signer.
                        def ssl(label, *args):
                            if label == "KEY_GENERATION":
                                args[-1].write_bytes(b"fixture")
                            return SimpleNamespace(stdout=b"CSR")
                        book.common.ssl = ssl
                        namespace["issuer"] = self.issuer
                        batch = material(inst, journal, spec, dict(policy, bindRoot=self.tmp), book)
                        batch.ca = self.tmp / "ca.pem"
                        batch.check_pair = lambda path, key: None
                        self.machine.issue = batch.issue
                    return self.machine
                namespace["Material"] = factory
        self.enterContext(patch.object(self.f.inst, "exec", execute))

    def cli(self, plan=None, resume=None):
        return self.prior.cli(plan, pki.OP, resume=resume)

    def approve(self, plan, job=None):
        return self.f.approve(plan, contract=pki.REVIEW_CONTRACT, jobId=job or 40 + plan["attempt"])

    def step(self, action, resume=None):
        plan = self.cli(resume=resume)
        self.assertEqual(plan["action"], action)
        self.approve(plan)
        return self.cli(plan, resume)

    def test_each_phase_own_review_and_second_pass(self):
        initial = self.f.snapshot()
        plan = self.cli()
        self.assertEqual(self.cli(), plan)
        self.assertEqual(initial, self.f.snapshot())
        self.assertEqual(plan["protectedPhase"], "sign")
        with self.assertRaisesRegex(ValueError, pki.REVIEW):
            self.cli(plan)
        self.approve(plan, 31)
        with self.assertRaisesRegex(ValueError, pki.REVIEW):
            self.cli(plan)
        issued = self.step("issue")
        self.assertEqual(issued["status"], "ISOLATED")
        install = self.cli()
        with self.assertRaisesRegex(ValueError, pki.REVIEW):
            self.cli(install)
        self.approve(install, issued["jobId"])
        with self.assertRaisesRegex(ValueError, pki.REVIEW):
            self.cli(install)
        installed = self.step("install")
        self.assertEqual(installed["previousReceiptSha256"], sha(issued))
        self.assertEqual(installed["status"], "ISOLATED")
        proof = self.step("verify")
        self.assertEqual(proof["previousReceiptSha256"], sha(installed))
        self.assertEqual(proof["status"], "READY")
        self.assertEqual(proof["contract"], "ouf.install-receipt.v1")
        self.assertEqual(proof["step"], "11")
        self.assertTrue(proof["probes"])
        self.assertNotIn("ref:key", str(proof))
        snapshot = self.f.snapshot()
        for request in (None, proof):
            again = self.cli(request)
            self.assertEqual(again["status"], "UNCHANGED")
            self.assertEqual(again["previousReceiptSha256"], sha(proof))
        self.assertEqual(self.f.snapshot(), snapshot)
        self.assertEqual(self.machine.events, ["issue", "install", "verify", "verify", "verify"])

    def test_drift_inside_lock_before_intent(self):
        plan = self.cli()
        self.approve(plan)

        @contextmanager
        def drift(**kwargs):
            self.assertTrue(kwargs["nonblocking"])
            self.machine.ca = sha("other")
            yield

        self.f.lock.side_effect = drift
        with self.assertRaisesRegex(ValueError, pki.DRIFT):
            self.cli(plan)
        self.assertFalse(self.machine.events)
        self.assertFalse(list(self.journal.glob("site-pki-*")))

    def test_revocation_and_wrong_network_receipt(self):
        policy = json.loads(self.mandate.read_bytes())
        for change in ({"decision": "REVOKED"}, {"networksReceiptSha256": sha("other")},
                       {"hostId": "edge"}, {"phases": ["apply"]}, {"bindRoot": "/fixture/core/data"}):
            self.prior.write(self.mandate.name, {**policy, **change})
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.cli()
        self.assertFalse(self.machine.events)

    def test_network_identity_under_lock(self):
        plan = self.cli()
        self.approve(plan)
        net, = self.prior.machine.live["networks"].values()
        net["Id"] = sha("other")
        with self.assertRaisesRegex(ValueError, pki.DRIFT):
            self.cli(plan)
        self.assertFalse(self.machine.events)

    def test_foreign_pki_mounts_before_issue_and_install(self):
        machine = self.prior.machine
        root = self.bind_root
        machine.directories["/fixture/core"] = {"dev": 7, "ino": 19}
        machine.directories["/mirror"] = machine.directories[root]
        machine.directories["/parent"] = machine.directories["/fixture/core"]
        foreign = {"name": "outsider", "id": sha("outsider"), "ports": {}, "networks": {}, "mounts": []}
        machine.live["containers"].append(foreign)
        volume = {"Name": "foreign", "Options": None}
        machine.live["volumes"].append(volume)
        for action in ("issue", "install"):
            plan = self.cli()
            self.assertEqual(plan["action"], action)
            self.approve(plan)
            for field, path in (("Source", root), ("device", root + "/pki"),
                                ("Mountpoint", "/fixture/core"), ("Source", "/mirror/sub"),
                                ("device", "/parent"), ("Mountpoint", "/mirror")):
                mounts = [{"Type": "bind", "Source": path, "RW": False}] if field == "Source" else []
                with self.subTest(action=action, field=field, path=path), \
                        patch.dict(foreign, mounts=mounts), \
                        patch.dict(volume, Options={"device": path} if field == "device" else None,
                                   Mountpoint=path if field == "Mountpoint" else None), \
                        self.assertRaisesRegex(ValueError, pki.CUSTODY):
                    self.cli(plan)
            self.assertNotIn(action, self.machine.events)
            with patch.dict(foreign, mounts=[{"Type": "bind", "Source": root + "-sibling"}]):
                self.assertEqual(self.cli(plan)["status"], "ISOLATED")

    def test_foreign_alias_of_pki_subtree_by_identity(self):
        # review-gpt-11-v: /mirror aliases .pki-pending or pki by device and inode.
        machine = self.prior.machine
        root = self.bind_root
        foreign = {"name": "outsider", "id": sha("outsider"), "ports": {}, "networks": {}, "mounts": []}
        machine.live["containers"].append(foreign)
        plan = self.cli()
        self.approve(plan)
        for depth, sub in enumerate((".pki-pending", "pki", "pki/certs")):
            machine.directories.setdefault(root + "/" + sub, {"dev": 11, "ino": 500 + depth})
        for sub in (".pki-pending", "pki", "pki/certs"):
            machine.directories["/mirror"] = machine.directories[root + "/" + sub]
            for source in ("/mirror", "/mirror/inner"):
                with self.subTest(sub=sub, source=source), \
                        patch.dict(foreign, mounts=[{"Type": "bind", "Source": source, "RW": False}]), \
                        self.assertRaisesRegex(ValueError, pki.CUSTODY):
                    self.cli(plan)
        machine.directories["/mirror"] = {"dev": 99, "ino": 1}
        with patch.dict(foreign, mounts=[{"Type": "bind", "Source": "/mirror"}]):
            self.assertNotEqual(self.cli(plan).get("reasonCode"), pki.CUSTODY)

    def test_installed_gateway_tls_and_foreign_endpoints(self):
        self.step("issue")
        self.step("install")
        machine = self.prior.machine
        key, = machine.spec["networks"]
        network = machine.live["networks"][key]
        binding = machine.spec["bindings"]["gateway"][key]
        name = machine.spec["containerNames"]["gateway"]
        ip, aliases = binding["ipv4"], binding["aliases"]
        cid, eid = sha(name), sha("gateway-endpoint")
        prefix = ip_network(machine.spec["subnets"][key]).prefixlen
        endpoint = {"NetworkID": network["Id"], "EndpointID": eid, "IPAddress": ip,
                    "IPPrefixLen": prefix, "IPAMConfig": None, "Aliases": aliases,
                    "DNSNames": [name, cid[:12], *aliases]}
        member = {"Name": name, "EndpointID": eid, "IPv4Address": f"{ip}/{prefix}"}
        network["Containers"][cid] = member
        published = self.bind_root + "/pki"
        machine.directories[published] = {"dev": 7, "ino": 21}
        private = f"{published}/server-{sha('gateway')}/server.key"
        mount = {"Type": "bind", "Source": private, "RW": False}
        doc = {"name": name, "id": cid, "running": True, "mounts": [mount], "ports": {},
               "networks": {key: endpoint}}
        machine.live["containers"].append(doc)
        machine.live["ports"] = list(machine.spec["listeners"].values())
        with self.assertRaisesRegex(ValueError, "CONTAINER_OCCUPIED"):
            prior.owner.observe(machine.spec, machine)
        plan = self.cli()
        self.approve(plan)
        for change in ({"RW": True}, {"Source": published},
                       {"Source": f"{published}/server-{sha('udp')}/server.key"}):
            with self.subTest(mount=change), patch.dict(mount, change), \
                    self.assertRaisesRegex(ValueError, pki.CUSTODY):
                self.cli(plan)
        wrong = str(IPv4Address(ip) + 1)
        for changes, peer, container in [
                ({"Aliases": []}, {}, {}), ({"Aliases": [*aliases, "extra"]}, {}, {}),
                ({"DNSNames": ["foreign"]}, {}, {}), ({"NetworkID": sha("foreign")}, {}, {}),
                ({"IPAddress": wrong}, {"IPv4Address": f"{wrong}/{prefix}"}, {}),
                ({}, {"EndpointID": sha("other")}, {}),
                ({}, {"Name": "foreign"}, {"name": "foreign"})]:
            with self.subTest(changes=changes, peer=peer), patch.dict(endpoint, changes), \
                    patch.dict(member, peer), patch.dict(doc, container, mounts=[]), self.assertRaises(ValueError):
                self.cli(plan)
        self.assertNotIn("verify", self.machine.events)
        proof = self.cli(plan)
        self.assertEqual(proof["status"], "READY")
        self.assertEqual({p["name"] for p in proof["probes"]}, {"tls", "tls-jsse"})
        self.assertEqual(self.cli()["status"], "UNCHANGED")

    def test_revocation_after_first_signature_stops_batch(self):
        plan = self.cli()
        self.approve(plan)
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.tmp / "ca.pem").write_bytes(b"fixture")
        requests = []

        def revoke(path, request):
            requests.append(request["endpointId"])
            policy = json.loads(self.mandate.read_bytes())
            self.prior.write(self.mandate.name, dict(policy, decision="REVOKED"))
            return b"signed"

        self.issuer = revoke
        # Windows has no fchmod. Elsewhere keep the real one: custody rereads the mode.
        mode = nullcontext() if hasattr(os, "fchmod") else patch.object(os, "fchmod", create=True)
        with patch.object(os, "fchown", create=True), mode, \
                self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(plan)
        self.assertGreater(len(self.machine.spec["servers"]), 1)
        self.assertEqual(requests, [next(iter(self.machine.spec["servers"]))])
        result = json.loads(pki.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertEqual(result["lastEffect"]["returned"],
                         {"certificates": {requests[0]: prior.bootstrap.sha(b"signed")}})
        self.assertEqual(len(list(self.journal.glob("site-pki-*.signed-*.json"))), 1)
        for kind in ("returned", "sealed"):
            self.assertFalse(pki.path_for(self.journal, 1, kind).exists())
        self.assertTrue(pki.seal_path(self.f.inst.ROOT, 1).exists())

    def test_network_seal_and_source_namespace_are_mandatory(self):
        machine = self.prior.machine
        machine.live["ports"] = list(machine.spec["listeners"].values())
        network, observer = next(iter(machine.spec["dnsObservers"].items()))
        with patch.object(machine, "probe_network", wraps=machine.probe_network) as probe:
            plan = self.cli()
            probe.assert_called_once_with(machine.spec["peers"]["db"], network,
                                          machine.live["networks"][network]["Id"], observer)
        self.approve(plan)
        def unreachable(*args):
            raise self.invalid("FLOW_ROUTE", "$.networks.*.flows")

        with patch.object(machine, "probe_network", side_effect=unreachable):
            with self.assertRaisesRegex(ValueError, "FLOW_ROUTE"):
                self.cli(plan)
        seal = prior.owner.seal_path(self.f.inst.ROOT, 1)
        seal.rename(seal.with_name("saved"))
        with self.assertRaisesRegex(ValueError, prior.owner.RECONCILE):
            self.cli(plan)
        self.assertFalse(self.machine.events)

    def test_independent_seals_protect_every_receipt_and_missing_tail(self):
        for action in ("issue", "install", "verify"):
            result = self.step(action)
            attempt = result["attempt"]
            seal = pki.seal_path(self.f.inst.ROOT, attempt)
            self.assertNotEqual(seal.parent, self.journal)
            self.assertEqual(json.loads(seal.read_bytes()), prior.bootstrap.closure(attempt, sha(result)))
            path = pki.path_for(self.journal, attempt, "result")
            self.prior.write(path.name, dict(result, durationMs=result["durationMs"] + 1))
            with self.assertRaisesRegex(ValueError, pki.RECONCILE):
                self.cli()
            self.prior.write(path.name, result)
            saved = seal.with_name("saved")
            seal.rename(saved)
            with self.assertRaisesRegex(ValueError, pki.RECONCILE):
                self.cli()
            saved.rename(seal)
        for entry in self.journal.glob("site-pki-00000003.*"):
            entry.rename(entry.with_name("saved-" + entry.name))
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli()
        self.assertEqual(self.machine.events, ["issue", "install", "verify"])

    def test_conflicting_issue_requires_bound_decision_then_new_review(self):
        plan = self.cli()
        self.approve(plan)
        self.machine.failure = "conflict"
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(plan)
        result = json.loads(pki.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        seal = pki.seal_path(self.f.inst.ROOT, 1)
        self.assertEqual(json.loads(seal.read_bytes()), prior.bootstrap.closure(1, sha(result)))
        effect = result["lastEffect"]
        self.assertEqual(effect["returned"]["identitySha256"], sha("other"))
        self.assertEqual(effect["observed"]["identitySha256"], sha("inode"))
        old = plan["planSha256"]
        name = "a2-reconcile-" + result["intentSha256"] + ".json"
        decision = {"contract": "ouf.site-pki-reconciliation.v1", "decision": "ACCEPT_OBSERVED",
                    "hostId": "core", "planSha256": old, "effect": effect, "receiptSha256": sha(result)}
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(resume=old)
        self.prior.write(name, dict(decision, receiptSha256=sha("wrong")))
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(resume=old)
        self.prior.write(name, decision)
        resume = self.cli(resume=old)
        self.assertEqual(resume["reconciliation"], decision)
        with self.assertRaisesRegex(ValueError, pki.REVIEW):
            self.cli(resume, old)
        self.approve(resume)
        self.assertEqual(self.cli(resume, old)["status"], "ISOLATED")
        self.step("install")
        self.assertEqual(self.step("verify")["status"], "READY")
        self.assertEqual(self.machine.events, ["issue", "install", "verify"])

    def test_pet_authorization_033_review_custody_and_redaction(self):
        plan = self.cli()
        review = self.approve(plan)
        for mapping, value in ((self.f.owners, self.f.uid), (self.f.unsafe, 0o040)):
            with patch.dict(mapping, {review: value}), self.assertRaisesRegex(ValueError, pki.REVIEW):
                self.cli(plan)
        self.machine.failure = "issue"
        with self.assertRaisesRegex(ValueError, pki.RECONCILE) as exc:
            self.cli(plan)
        self.assertNotIn("SYNTHETIC_PRIVATE_INPUT", str(exc.exception))
        result = json.loads(pki.path_for(self.journal, 1, "result").read_bytes())
        for key in self.machine.spec["servers"]:
            marker = pki.path_for(self.journal, 1, "signed-" + sha(key))
            self.assertEqual(json.loads(marker.read_bytes())["pemSha256"], sha("pem:" + key))
            self.assertEqual(result["lastEffect"]["returned"]["certificates"][key], sha("pem:" + key))
        for path in self.journal.glob("site-pki-*"):
            self.assertNotIn(b"SYNTHETIC_PRIVATE_INPUT", path.read_bytes())
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(resume=plan["planSha256"])
        self.assertEqual(self.machine.events, ["issue"])

    def test_crash_after_publication_resume_without_second_rename(self):
        self.step("issue")
        plan = self.cli()
        self.approve(plan)
        self.machine.failure = "install"
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(plan)
        result = json.loads(pki.path_for(self.journal, 2, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        for request in (plan, None):
            with self.assertRaisesRegex(ValueError, pki.RECONCILE):
                self.cli(request)
        old = plan["planSha256"]
        resume = self.cli(resume=old)
        self.assertEqual(resume["previousReceiptSha256"], sha(result))
        with self.assertRaisesRegex(ValueError, pki.REVIEW):
            self.cli(resume, old)
        self.machine.failure = None
        self.step("reconcile-install", old)
        self.assertEqual(self.step("verify")["status"], "READY")
        self.assertEqual(self.machine.events, ["issue", "install", "verify"])

    def test_lost_sign_result_reconciles_only_a_sealed_tree(self):
        plan = self.lose_sign_result()
        self.step("reconcile-issue", plan["planSha256"])
        self.step("install")
        self.assertEqual(self.machine.events, ["issue", "install"])

    def test_lost_result_does_not_hide_conflicting_identity(self):
        self.machine.failure = "conflict"
        self.lose_sign_result()
        intent = json.loads(pki.path_for(self.journal, 1, "intent").read_bytes())
        old = intent["plan"]["planSha256"]
        response = json.loads(pki.path_for(self.journal, 1, "returned").read_bytes())
        self.assertEqual(response["returned"]["identitySha256"], sha("other"))
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(resume=old)
        decision = {"contract": "ouf.site-pki-reconciliation.v1", "decision": "ACCEPT_OBSERVED",
                    "hostId": "core", "planSha256": old, "receiptSha256": None,
                    "effect": {**response, "observed": pki.issue_identity(self.machine.state)}}
        self.prior.write("a2-reconcile-" + sha(intent) + ".json", decision)
        self.step("reconcile-issue", old)
        self.assertEqual(self.machine.events, ["issue"])

    def lose_sign_result(self):
        plan = self.cli()
        self.approve(plan)
        original = Path.open

        def lose_close(path, *args, **kwargs):
            if path == pki.path_for(self.journal, 1, "result") and args == ("xb",):
                raise OSError()
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", lose_close), self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(plan)
        self.assertFalse(pki.path_for(self.journal, 1, "result").exists())
        self.assertFalse(pki.seal_path(self.f.inst.ROOT, 1).exists())
        return plan

    def test_bad_peer_never_ready_and_requires_reviewed_reprobe(self):
        self.step("issue")
        self.step("install")
        plan = self.cli()
        self.approve(plan)
        self.machine.failure = "peer"
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli(plan)
        self.machine.failure = None
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli()
        proof = self.step("verify", plan["planSha256"])
        self.assertEqual(proof["status"], "READY")
        self.assertEqual(self.machine.events, ["issue", "install", "verify", "verify"])

    def test_unknown_predecessor_and_modified_stage_block(self):
        self.machine.state["location"] = "installed"
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli()
        self.machine.state["location"] = "absent"
        self.step("issue")
        self.machine.state["identitySha256"] = sha("other")
        with self.assertRaisesRegex(ValueError, pki.RECONCILE):
            self.cli()
        self.assertEqual(self.machine.events, ["issue"])



def native(*argv, data=b"", **kwargs):
    return subprocess.run(argv, input=data, capture_output=True, timeout=30, check=True,
                          env=dict(os.environ, LC_ALL="C"), **kwargs)


def java_tool(name):
    if shutil.which(name):
        return shutil.which(name)
    if os.name == "nt" and shutil.which("java"):
        settings = native("java", "-XshowSettings:properties", "-version").stderr.decode(errors="replace")
        home = re.search(r"java.home = (.+)", settings)[1].strip()
        candidate = Path(home) / "bin" / (name + ".exe")
        if candidate.is_file():
            return str(candidate)


@contextmanager
def listener(pair):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pair / "server.pem", pair / "server.key")
    with socket.socket() as server:
        server.bind((LOOP, 0))
        server.listen(1)
        server.settimeout(10)

        def answer():
            try:
                raw, _ = server.accept()
                with raw, context.wrap_socket(raw, server_side=True) as tls:
                    tls.settimeout(4)
                    tls.unwrap().close()
            except OSError:
                pass  # negative clients abort the handshake

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        try:
            yield server.getsockname()[1]
        finally:
            thread.join(12)


@unittest.skipUnless(OPENSSL, "OpenSSL 3 required")
class Native(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.book = self.enterContext(pki.renewal(CODE, lambda name: (CODE / name).read_bytes()))
        self.book.common.ssl = self.book.certs.ssl = lambda label, *args, data=b"": native(
            OPENSSL, *args, data=data)
        self.book.common.run = lambda label, *args, data=b"", **kw: native(*args, data=data)
        self.book.probes.binary = lambda name: OPENSSL if name == "/usr/bin/openssl" else name
        self.book.probes.run = self.book.common.run
        self.key = self.tmp / "authority"
        self.ca = self.tmp / "a2-pki-ca.pem"
        native(OPENSSL, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
               "-subj", "/CN=Temporary", "-keyout", self.key, "-out", self.ca,
               "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
               "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
        self.name = uuid4().hex + ".invalid"
        site = v2(remote_db=True)
        for ep in site["endpoints"].values():
            if ep["tlsName"] == site["pki"]["certificates"]["gateway"]["sans"][0]:
                ep["internalOrigin"] = ep["internalOrigin"].replace(ep["tlsName"], self.name)
                ep["tlsName"] = self.name
        site["pki"]["certificates"]["gateway"]["sans"] = [self.name]
        self.local, self.remote = compile_site(site), compile_site(site, "edge")
        self.spec = {**self.local, "servers": {"gateway": self.local["servers"]["gateway"]}, "clients": {}}
        self.pin = self.book.certs.single_certificate(self.ca)
        self.policy = {"caSha256": self.pin, "bindRoot": str(self.tmp), "leafDays": 15, "tools": {}}
        self.material = pki.Material(SimpleNamespace(sync_dir=lambda p: None), self.tmp, self.spec,
                                     self.policy, self.book)
        self.pair = self.tmp / "pair"
        self.pair.mkdir(mode=0o700)
        self.plan = {"installationId": "fixture", "revision": 1, "hostId": "core", "planSha256": sha("plan")}
        self.enterContext(patch.object(pki, "issuer", self.sign))
        if os.name == "nt":
            self.enterContext(patch.object(os, "fchmod", create=True))
        self.signatures = {}
        self.material.sign(self.pair, "gateway", self.plan, self.signatures.__setitem__, lambda: None)
        self.leaf = self.pair / "server.pem"
        self.assertEqual(self.signatures["gateway"], prior.bootstrap.sha(self.leaf.read_bytes()))

    def sign(self, path, request, days=15, usage="serverAuth", names=None):
        self.assertEqual(request["caRef"], self.spec["caRef"])
        self.assertNotIn("PRIVATE KEY", str(request))
        self.request = request
        ext = self.tmp / "extensions"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       "extendedKeyUsage=" + usage + "\nauthorityKeyIdentifier=keyid\n"
                       + ("subjectAltName=" + names + "\n" if names else ""), encoding="ascii")
        return native(OPENSSL, "x509", "-req", "-CA", self.ca, "-CAkey", self.key, "-days", str(days),
                      "-set_serial", "0x" + uuid4().hex, "-sha256", "-extfile", ext,
                      *([] if names else ["-copy_extensions", "copy"]), data=request["csr"].encode()).stdout

    def check(self, key=None):
        return self.book.certs.initial_certificate(self.ca, self.pin, self.leaf, [self.name],
                                                   key or self.pair / "server.key")

    def test_v2_local_and_remote_tls_handshakes(self):
        fp = self.check()
        for spec, client in ((self.local, "ingestion"), (self.remote, "mcp")):
            check = next(c for c in spec["checks"].values()
                         if c["client"] == client and c["listener"] == "gateway")
            # Keep each client tree separate. Only the public anchor crosses the host boundary.
            self.material.spec = {**spec}
            target = pki.folder(self.material.live, "client", client)
            target.mkdir(parents=True)
            (target / "ca.pem").write_bytes(self.ca.read_bytes())
            with listener(self.pair) as port:
                route = dict(check, address=LOOP, port=port)
                self.material.spec["checks"] = {sha(route): route}
                state = {"resources": {"server:gateway": {"leafSha256": fp}}} if spec is self.local else {}
                inputs = {} if spec is self.local else {"peer:gateway": fp}
                with patch.object(socket, "getaddrinfo", return_value=[(None,) * 4 + ((LOOP, port),)]) as dns:
                    probes = self.material.probe(state, inputs)
                self.assertEqual(dns.call_count, int(spec is self.remote))
                pki.verify_probes(self.material.spec, state, inputs, probes)
                self.assertNotIn(self.name, str(probes))
        for name, pin in (("other.invalid", fp), (self.name, sha("other"))):
            with listener(self.pair) as port, self.assertRaises((subprocess.CalledProcessError,
                                                               self.book.common.Held)):
                self.book.probes.initial_peer(LOOP, port, name, self.ca, "https", pin)

    def test_remote_resolution_drift_prevents_tls(self):
        check = next(c for c in self.remote["checks"].values() if c["listener"] == "gateway")
        self.material.spec = {**self.remote, "checks": {sha(check): check}}
        with patch.object(socket, "getaddrinfo", return_value=[]), patch.object(
                self.book.probes, "initial_peer") as connect, self.assertRaisesRegex(ValueError, pki.TLS):
            self.material.probe({}, {"peer:gateway": self.check()})
        connect.assert_not_called()

    def test_wrong_ca_expired_wrong_san_eku_and_key(self):
        self.book.certs.initial_certificate(self.ca, self.pin)
        self.check()
        invalid = (subprocess.CalledProcessError, self.book.common.Held)
        with self.assertRaises(invalid):
            self.check(self.key)
        extra = self.tmp / "concatenated"
        extra.write_bytes((self.pair / "server.key").read_bytes() + self.key.read_bytes())
        with self.assertRaisesRegex(self.book.common.Held, "TLS_SINGLE_PRIVATE_KEY"):
            self.check(extra)
        with self.assertRaises(invalid):
            self.book.certs.initial_certificate(self.ca, sha("other"))
        for changes in ({"days": 0}, {"usage": "clientAuth"}, {"names": "DNS:other.invalid"},
                        {"names": "DNS:" + self.name + ",DNS:extra.invalid"}):
            self.leaf.write_bytes(self.sign(None, self.request, **changes))
            with self.subTest(changes=changes), self.assertRaises(invalid):
                self.check()
        other = self.tmp / "other.pem"
        native(OPENSSL, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
               "-subj", "/CN=Temporary", "-keyout", self.tmp / "other.key", "-out", other,
               "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        self.leaf.write_bytes(self.sign(None, self.request))
        with self.assertRaises(invalid):
            self.book.certs.initial_certificate(other, self.book.certs.single_certificate(other),
                                                self.leaf, [self.name])

    def test_atomic_material_permissions_and_preserved_pair(self):
        owner = [getattr(os, "getuid", lambda: 0)(), getattr(os, "getgid", lambda: 0)()]
        self.spec["servers"]["gateway"]["owner"] = owner
        self.spec["clients"]["mcp"] = {"owner": owner, "java": False}
        # Only ownership and mode reporting are substituted on Windows.
        unsafe = set()
        native_stat = Path.stat

        def metadata(path, *args, **kwargs):
            info = native_stat(path, *args, **kwargs)
            mode = info.st_mode
            if os.name == "nt":
                mode = (0o40700 if info.st_mode & 0o40000 else
                        0o100400 if path.parent.name.startswith("client-") else 0o100600)
            if path in unsafe:
                mode |= 0o040
            return os.stat_result((mode, *info[1:4], 0 if mode & 0o40000 else owner[0],
                                   0 if mode & 0o40000 else owner[1], *info[6:]))

        self.enterContext(patch.object(Path, "stat", metadata))
        if os.name == "nt":
            self.enterContext(patch.object(os, "fchown", create=True))
            self.enterContext(patch.object(pki, "publish", lambda a, b: a.rename(b)))
        created = self.material.issue(self.plan, self.signatures.__setitem__, lambda: None)
        staged = self.material.read()
        self.assertEqual(pki.issue_identity(staged), {"identitySha256": created,
                                                       "certificates": self.signatures})
        private = pki.folder(self.material.stage, "server", "gateway") / "server.key"
        unsafe.add(private)
        with self.assertRaisesRegex(ValueError, pki.CUSTODY):
            self.material.read()
        unsafe.clear()
        self.material.install()
        self.assertEqual(self.material.read(), dict(staged, location="installed"))
        pair = pki.folder(self.material.live, "server", "gateway")
        self.assertEqual({p.name for p in pki.folder(self.material.live, "client", "mcp").iterdir()}, {"ca.pem"})
        self.material.stage.mkdir()
        with self.assertRaises((OSError, ValueError)):
            self.material.install()
        with listener(pair) as port:
            self.book.probes.initial_peer(LOOP, port, self.name, self.ca, "https",
                                          staged["resources"]["server:gateway"]["leafSha256"])

    def test_java_staging_trust_store_and_name(self):
        keytool = java_tool("keytool")
        if not keytool:
            self.skipTest("local Java keytool unavailable")
        self.policy["tools"]["keytool"] = {"path": keytool}
        store = self.tmp / "trust.p12"
        self.material.keytool(store, "-importcert", "-noprompt", "-alias", "site", "-file", self.ca)
        self.assertEqual(self.book.stores.listed(self.material.keytool(store, "-list", "-rfc")),
                         {"site": self.pin})
        fp = self.check()
        if sys.platform.startswith("linux") and shutil.which("java"):
            hosts = self.tmp / "hosts"
            hosts.write_text(LOOP + " " + self.name + " other.invalid\n", encoding="ascii")
            def probe(name, port):
                def run(label, java, *args, **kw):
                    return native(java, "-Djdk.net.hosts.file=" + str(hosts), *args)
                self.book.probes.run = run
                self.book.probes.initial_java_peer(shutil.which("java"), CODE, store, LOOP, port, name, fp)
        elif java_tool("jjs"):
            # Windows JRE 8 has no /proc. Exercise JSSE with the same SNI and HTTPS identity checks.
            script = self.tmp / "client.js"
            script.write_text("""
var tcp = new java.net.Socket(arguments[0], Number(arguments[1]));
var tls = javax.net.ssl.SSLSocketFactory.getDefault().createSocket(tcp, arguments[2],
                                                                 Number(arguments[1]), true);
var params = tls.getSSLParameters();
params.setEndpointIdentificationAlgorithm('HTTPS');
params.setServerNames(java.util.Collections.singletonList(new javax.net.ssl.SNIHostName(arguments[2])));
tls.setSSLParameters(params);
tls.startHandshake();
var leaf = tls.getSession().getPeerCertificates()[0].getEncoded();
print(new java.math.BigInteger(1, java.security.MessageDigest.getInstance('SHA-256').digest(leaf)).toString(16));
tls.close();
""", encoding="ascii")
            def probe(name, port):
                peer = native(java_tool("jjs"), "-J-XX:-UsePerfData", "-J-Djavax.net.ssl.trustStore=" + str(store),
                              "-J-Djavax.net.ssl.trustStoreType=PKCS12",
                              "-J-Djavax.net.ssl.trustStorePassword=changeit", script, "--", LOOP, str(port), name)
                self.assertEqual(peer.stdout.decode().strip().zfill(64), fp)
        else:
            self.skipTest("Linux JSSE or Windows JRE 8 required")
        with listener(self.pair) as port:
            probe(self.name, port)
        with listener(self.pair) as port, self.assertRaises(subprocess.CalledProcessError):
            probe("other.invalid", port)
