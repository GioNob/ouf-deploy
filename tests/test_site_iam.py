"""C7, isolated installer entry. Only service, host and IdP primitives are simulated."""
from copy import deepcopy
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path, PurePosixPath
import socket
import ssl
import subprocess
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, quote, urlsplit
from uuid import UUID

import test_site_pki as prior
import test_site_postgres as postgres
from site_profile_fixture import _database, approved, sha, v2, v3
from test_iam_conformance import bindings, existing_ids, Probe
from tools.privileged_executor import site_iam as iam, site_ingress as ingress
from tools.privileged_executor import site_postgres as pg


def provision(site):
    config = bindings(site)
    if site["iam"]["kind"] == "existing-iam":
        existing_ids(site, config)
        return config
    subnet = ip_network(next(n["cidr"] for n in site["networks"].values() if n["hostId"] == "core"))
    origin = site["iam"]["issuer"].split("/realms/")[0]
    name = origin.split("//")[1]
    site["endpoints"]["auth"] = {
        "hostId": "core", "listenAddress": str(subnet[33]), "listenPort": 443, "internalOrigin": origin,
        "tlsName": name, "caRef": site["iam"]["caRef"], "path": "/"}
    site["pki"]["certificates"]["auth"] = {
        "hostId": "core", "sans": [name], "certRef": "ref:cert/auth", "keyRef": "ref:key/auth"}
    site["storage"]["databases"]["auth"] = _database("auth")
    config["server"] = {"endpointId": "auth", "databaseId": "auth", "binary": "/fixture/bin/kc.sh",
                        "binarySha256": sha("binary"), "unit": "fixture-auth.service"}
    for host in {m["hostId"] for m in site["modules"].values()} - {"core"}:
        next(n for n in site["networks"].values() if n["hostId"] == "core")["flows"].append(
            {"fromHostId": host, "endpointId": "auth", "protocol": "https"})
    return config


def remote_iam_database():
    site = postgres.split_site()
    for row in site["storage"]["databases"].values():
        row["endpointId"] = "data"
    config = provision(site)
    databases = site["storage"]["databases"]
    databases["directory"] = databases.pop("auth")
    config["server"]["databaseId"] = "directory"
    flows = site["networks"]["net-3-store"]["flows"]
    flows.remove({"fromHostId": "edge", "endpointId": "db", "protocol": "postgresql"})
    site["storage"]["volumes"]["remote"] = dict(site["storage"]["volumes"]["cluster"],
                                                hostId="store", path="/fixture/store/data/remote")
    return site, config


class Runtime:
    def __init__(self, spec):
        self.spec = spec
        self.provider = Probe(spec["iam"], spec["cases"])
        self.provider.inventory = self.inventory
        self.service_state, self.realm, self.actions = {}, {}, []
        self.failure = None
        if "server" not in spec:
            self.realm = self.imported("external")

    def service(self):
        return deepcopy(self.service_state)

    def imported(self, origin):
        model = self.spec["realm"]
        accounts = {u["serviceAccountClientId"]: u["id"] for u in model["users"]}
        return {"id": model["id"], "configurationSha256": sha(model), "planSha256": origin,
                "services": {c["id"]: accounts[c["clientId"]] for c in model["clients"]
                             if c["serviceAccountsEnabled"]}}

    def inventory(self):
        return deepcopy(self.realm)

    def mutate(self, action, origin, guard):
        if "server" not in self.spec:
            raise AssertionError("existing provider cannot mutate")
        if self.failure == "before":
            raise KeyboardInterrupt
        guard()
        if action in self.actions:
            raise AssertionError("duplicate effect")
        self.actions.append(action)
        if action == "start":
            self.service_state = {"invocationId": sha("instance")[:32], "unitSha256": sha("unit")}
        else:
            self.realm = self.imported(origin)
        if self.failure == "crash":
            raise KeyboardInterrupt
        if self.failure == "uncertain":
            raise OSError("private-canary")


class Governed(unittest.TestCase):
    def prepare(self, site):
        config = provision(site)
        if "data" in site["endpoints"] and "server" in config:
            site["storage"]["databases"]["auth"]["endpointId"] = "data"
        fixture = prior.Governed()
        self.addCleanup(fixture.doCleanups)
        with patch.object(prior.prior, "v2", return_value=site):
            fixture.setUp()
        base = self.base = fixture.prior
        self.f, self.journal = fixture.f, fixture.journal
        policy = json.loads(fixture.mandate.read_bytes())
        policy["owners"] = {key: [1201, 1202] for key, ep in site["endpoints"].items()
                            if ep.get("hostId") == "core" and key in site["pki"]["certificates"]
                            and key not in site["modules"]}
        base.write(fixture.mandate.name, policy)
        fixture.step("issue")
        last = fixture.step("install")
        local = self.install_database(fixture, last, config) if "cluster" in site["storage"]["volumes"] else None
        extra = {}
        if "server" in config:
            for client in site["iam"]["clients"].values():
                path = self.journal / ("a2-iam-key-" + sha(client["secretRef"]))
                path.write_bytes(b"synthetic-client")
                path.chmod(0o600)
            db = site["storage"]["databases"]["auth"]
            self.db_password = self.journal / ("a2-iam-db-" + sha(db["migrationSecretRef"]))
            self.db_password.write_bytes(b"db-password=synthetic")
            self.db_password.chmod(0o600)
            host = site["endpoints"][db["endpointId"]]["hostId"]
            subject = {"kind": "database", "resourceId": "auth", "hostId": host}
            proof = local["readbacks"]["auth"] if local else {
                "contract": "ouf.a2-readback.v1", "operation": "database-check", "native": subject,
                "status": "READY", "cid": sha("db"), "frameSha256": sha("frame")}
            base.write("a2-proof-" + sha(proof), proof)
            fact = {"contract": "ouf.a2-observation.v1", **iam.promotion.identity(self.f.cfg, site, host),
                    **subject, "status": "READY", "cid": proof["cid"], "frameSha256": proof["frameSha256"],
                    "receiptSha256": sha(proof), "observedAt": "2000-01-01T00:00:00Z",
                    "validUntil": "2099-01-01T00:00:00Z", "runId": 16, "runAttempt": 1, "jobId": 87}
            self.db = base.write("a2-fact-" + sha(subject) + ".json", fact)
            extra["databaseProofSha256"] = sha(fact)
        self.path = base.install_mandate(iam.OP, phase="apply" if extra else "proof",
            pkiReceiptSha256=sha(last), bindings=config, **extra)
        self.policy = json.loads(self.path.read_bytes())
        self.runtime = Runtime(iam.desired(base.site, "core", self.policy))
        original = self.f.inst.exec

        def execute(source, namespace):
            original(source, namespace)
            if namespace["__name__"] == "a2_site_iam":
                namespace["Local"] = lambda *a: self.runtime
        self.enterContext(patch.object(self.f.inst, "exec", execute))

    def install_database(self, fixture, installed, config):
        policy = postgres.policy(self.base.site, "data")
        if "server" in config:
            policy["infrastructure"] = {"auth": "auth"}
            policy["schemaCreation"]["auth"] = "prepare"
        self.base.install_mandate(pg.OP, phase="apply", networksReceiptSha256=sha(fixture.network),
                                   pkiReceiptSha256=sha(installed), **policy)
        machine = self.base.machine
        machine.directories[fixture.bind_root + "/pki"] = {"dev": 7, "ino": 21}
        double, original = postgres.Double(), self.f.inst.exec

        def execute(source, namespace):
            original(source, namespace)
            if namespace["__name__"] == "a2_site_postgres":
                def local(journal, spec, *args):
                    double.spec = spec
                    return double
                namespace["Local"] = local

        # Use the step-12 catalog double and its real journal, with the three
        # native mounts and both Engine views from the step-12 frame fixture.
        with patch.object(self.f.inst, "exec", execute):
            plan = self.base.cli(operation=pg.OP)
            spec = double.spec
            network = machine.live["networks"][spec["network"]]
            pair = iam.pki.folder(PurePosixPath(fixture.bind_root) / "pki", "server", spec["endpointId"])
            request = pg.frame(spec, pair, network["Id"])
            engine = postgres.Engine()
            with patch.object(postgres, "compile_site", return_value=spec), patch.object(pg, "frame", return_value=request):
                engine.setUp()
            engine.endpoint["NetworkID"] = network["Id"]
            engine.live["networks"][spec["network"]]["Id"] = network["Id"]
            facts = engine.observe()
            double.cid = facts["cid"]
            machine.engine = engine.adapter.engine
            self.native = engine.native

            def observe(live, done):
                pg.require(list(done) == double.done, pg.DRIFT)
                return facts if done else {}
            double.engine = observe
            for index, action in enumerate(pg.actions(spec), 1):
                if index > 1:
                    plan = self.base.cli(operation=pg.OP)
                self.assertEqual(plan["action"], action)
                self.f.approve(plan, contract=pg.REVIEW_CONTRACT, jobId=120 + index)
                result = self.base.cli(plan, pg.OP)
        self.assertEqual(result["status"], "READY")
        machine.live["containers"].extend(engine.live["containers"])
        network["Containers"].update(engine.live["networks"][spec["network"]]["Containers"])
        return result

    def test_local_producer_mounts_and_native_database_proof(self):
        self.prepare(postgres.split_site())
        self.assertEqual(self.cli()["action"], "start")
        with patch.dict(self.native["Mounts"][1], RW=True), self.assertRaisesRegex(ValueError, pg.CUSTODY):
            self.cli()
        with patch.dict(self.native["Config"], Env=["foreign"]), self.assertRaisesRegex(ValueError, pg.DRIFT):
            self.cli()
        with patch.dict(self.native, Id=sha("foreign")), self.assertRaisesRegex(ValueError, pg.DRIFT):
            self.cli()
        fact = json.loads(self.db.read_bytes())
        other = {"contract": "ouf.a2-readback.v1", "operation": "database-check", "status": "READY",
                 "native": {"kind": "database", "resourceId": "auth", "hostId": "core"},
                 "cid": sha("foreign"), "frameSha256": fact["frameSha256"]}
        self.base.write("a2-proof-" + sha(other), other)
        self.base.write(self.db.name, dict(fact, receiptSha256=sha(other), cid=other["cid"]))
        with self.assertRaisesRegex(ValueError, iam.DB):
            self.cli()
        self.base.write(self.db.name, fact)
        self.assertEqual(self.step("start")["status"], "ISOLATED")

    def test_existing_iam_with_local_producer_requires_sealed_postgres(self):
        site = postgres.split_site()
        site["iam"]["kind"] = "existing-iam"
        self.prepare(site)
        self.assertEqual(self.cli()["action"], "active")
        seal = sorted(self.f.inst.ROOT.parent.glob("*-site-postgresql-*.closed.json"))[-1]
        seal.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, pg.RECONCILE):
            self.cli()
        self.assertEqual(self.runtime.actions, [])

    def cli(self, plan=None, resume=None):
        return self.base.cli(plan, iam.OP, resume=resume)

    def approve(self, plan):
        return self.f.approve(plan, contract=iam.REVIEW_CONTRACT, jobId=90 + plan["attempt"])

    def step(self, action, resume=None):
        plan = self.cli(resume=resume)
        self.assertEqual(plan["action"], action)
        self.approve(plan)
        return self.cli(plan, resume)

    def finish(self):
        self.assertEqual(self.step("active")["status"], "ISOLATED")
        with self.assertRaisesRegex(ValueError, "IAM_REVOCATION"):
            self.cli()
        self.runtime.provider.revoked = True
        result = self.step("revoked")
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["contract"], "ouf.install-receipt.v1")
        self.assertEqual(result["suiteSha256"], sha([result["iamSha256"], result["resources"]["active"],
                                                    result["resources"]["revoked"]]))
        before = self.f.snapshot()
        self.assertEqual(self.cli()["previousReceiptSha256"], sha(result))
        self.assertEqual(self.f.snapshot(), before)
        self.assertNotIn("tokenRef", str(result))
        self.assertNotIn(next(iter(self.runtime.provider.tokens.values())), str(result))
        policy = dict(self.policy, iamReceiptSha256=sha(result))

        def verify():
            return iam.read_receipt(self.f.inst.ROOT, self.journal, self.base.site, self.f.cfg, policy, set())

        args = (self.journal, self.base.site, self.f.cfg, policy, {"verifyIam": verify})
        with self.assertRaisesRegex(ValueError, "INGRESS_RUNTIME_REQUIRED"):
            ingress.site_runtime(*args)
        with patch.object(ingress, "ingress_runtime", return_value=self.runtime):
            self.assertEqual(ingress.site_runtime(*args)[1], result)
        policy["iamReceiptSha256"] = sha("other")
        with self.assertRaisesRegex(ValueError, ingress.IAM):
            ingress.site_runtime(*args)
        policy["iamReceiptSha256"] = sha(result)
        seal = iam.paths(self.f.inst.ROOT, self.journal, result["attempt"])[2]
        seal.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, ingress.IAM):
            ingress.site_runtime(*args)

    def test_pinned_ingress_consumes_real_chain_and_reserves_all_reviews(self):
        import test_site_ingress as step15

        site = v2(True)
        site["iam"]["kind"] = "existing-iam"
        config = provision(site)
        gate = step15.GovernedFixture()
        gate.kind = "existing-iam"
        self.addCleanup(gate.doCleanups)
        with patch.object(step15, "v2", return_value=site):
            gate.setUp()
        gate.simulate = False
        self.f, self.base, self.journal = gate.f, gate.base, gate.journal
        policy = json.loads(gate.mandate.read_bytes())
        self.base.install_mandate(iam.OP, phase="proof", bindings=config, pkiReceiptSha256=policy["pkiReceiptSha256"])
        runtime = Runtime(iam.desired(gate.base.site, "core", {"bindings": config}))
        original = self.f.inst.exec

        def services(journal, site, cfg, policy, spec):
            gate.runtime.spec, gate.runtime.policy = spec, policy
            gate.runtime.etcd.cluster = spec["cluster"]
            return gate.runtime

        def execute(source, namespace):
            original(source, namespace)
            if namespace["__name__"] == "a2_site_iam":
                namespace["Local"] = lambda *a: runtime
            if namespace["__name__"] == "a2_site_ingress":
                namespace["ingress_runtime"] = services

        with patch.object(self.f.inst, "exec", execute):
            first = self.step("active")
            runtime.provider.revoked = True
            accepted = self.step("revoked")
            self.base.write(gate.mandate.name, dict(policy, iamReceiptSha256=sha(accepted)))
            plan = gate.cli()
            self.assertEqual(plan["iamReceiptSha256"], sha(accepted))
            self.f.approve(plan, contract=ingress.REVIEW_CONTRACT, jobId=first["jobId"])
            with self.assertRaisesRegex(ValueError, ingress.REVIEW):
                gate.cli(plan)
            gate.approve(plan)
            self.assertEqual(gate.cli(plan)["iamReceiptSha256"], sha(accepted))
            self.assertEqual(runtime.actions, [])

    def test_existing_read_only_and_sealed_handoff(self):
        site = v2(True)
        site["iam"]["kind"] = "existing-iam"
        self.prepare(site)
        with patch.object(self.runtime, "mutate", side_effect=AssertionError) as forbidden:
            self.finish()
            forbidden.assert_not_called()

    def test_managed_recovery_before_and_after(self):
        self.prepare(v2(True))
        plan = self.cli()
        self.assertEqual(self.cli(), plan)
        self.approve(plan)
        self.runtime.failure = "before"
        with self.assertRaises(KeyboardInterrupt):
            self.cli(plan)
        self.runtime.failure = "crash"
        resume = plan["planSha256"]
        self.assertEqual(self.cli(resume=resume)["effect"], "ABSENT")
        with self.assertRaises(KeyboardInterrupt):
            self.step("start", resume)
        with self.assertRaisesRegex(ValueError, iam.RECONCILE):
            self.cli()
        confirmed = self.cli(resume=resume)
        self.approve(confirmed)
        with patch.object(self.runtime, "service", side_effect=[self.runtime.service(), KeyboardInterrupt]), \
                self.assertRaises(KeyboardInterrupt):
            self.cli(confirmed, resume)
        with patch.dict(self.runtime.service_state, clear=True), self.assertRaisesRegex(ValueError, iam.RECONCILE):
            self.cli(resume=resume)
        self.assertEqual(self.step("start", resume)["effect"], "CONFIRMED")
        self.runtime.failure = "uncertain"
        plan = self.cli()
        self.approve(plan)
        with self.assertRaisesRegex(ValueError, iam.RECONCILE):
            self.cli(plan)
        self.assertNotIn(b"private-canary", b"".join(v[2] or b"" for v in self.f.snapshot().values()))
        self.assertEqual(self.step("create", plan["planSha256"])["effect"], "CONFIRMED")
        self.finish()
        self.assertEqual(self.runtime.actions, ["start", "create"])

    def test_revoked_after_verified_import_never_recreates_realm(self):
        self.prepare(v2(True))
        self.step("start")
        plan = self.cli()
        self.approve(plan)
        inventory = self.runtime.inventory

        def revoke_after_import():
            observed = inventory()
            if observed:
                self.base.write(self.path.name, dict(self.policy, decision="DENIED"))
            return observed

        with patch.object(self.runtime.provider, "inventory", revoke_after_import), self.assertRaisesRegex(
                ValueError, iam.RECONCILE):
            self.cli(plan)
        result = json.loads(iam.paths(self.f.inst.ROOT, self.journal, plan["attempt"])[1].read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertEqual(result["resources"], dict(plan["before"], realm=inventory()))
        self.base.write(self.path.name, self.policy)
        resume = plan["planSha256"]
        with patch.dict(self.runtime.realm, clear=True), self.assertRaisesRegex(ValueError, iam.RECONCILE):
            self.cli(resume=resume)
        self.assertEqual(self.step("create", resume)["effect"], "CONFIRMED")
        self.assertEqual(self.runtime.actions, ["start", "create"])

    def test_review_drift_db_and_revocation_during_probe(self):
        self.prepare(v2(True))
        plan = self.cli()
        with self.assertRaisesRegex(ValueError, iam.REVIEW):
            self.cli(plan)
        self.approve(plan)
        with self.assertRaisesRegex(ValueError, iam.DRIFT):
            self.cli(dict(plan, planSha256=sha("wrong")))
        original = self.db_password.read_bytes()
        self.db_password.write_bytes(b"db-password=other")
        with self.assertRaisesRegex(ValueError, iam.DRIFT):
            self.cli(plan)
        self.db_password.write_bytes(original)
        raw = self.db.read_bytes()
        self.db.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.cli(plan)
        self.db.write_bytes(raw)
        self.cli(plan)
        create = self.cli()
        self.approve(create)
        self.runtime.service_state["invocationId"] = sha("different")[:32]
        with self.assertRaisesRegex(ValueError, iam.DRIFT):
            self.cli(create)
        self.runtime.service_state["invocationId"] = sha("instance")[:32]

        def revoke():
            self.base.write(self.path.name, dict(self.policy, decision="DENIED"))
            return {}

        with patch.object(self.runtime.provider, "inventory", revoke), self.assertRaisesRegex(
                ValueError, iam.promotion.MANDATE):
            self.cli(create)
        self.assertEqual(self.runtime.actions, ["start"])
        self.base.write(self.path.name, self.policy)
        self.assertEqual(self.cli(create)["status"], "ISOLATED")
        self.assertEqual(self.runtime.actions, ["start", "create"])


class Projection(unittest.TestCase):
    def exercise_jdbc(self, site, config, net, database):
        machine = prior.prior.Machine(net)
        machine.prepare()
        server = iam.desired(site, net["hostId"], {"bindings": config})["server"]
        unit = iam.service_bytes(server, "/pair", "/secret", (1, 2)).decode()
        options = dict(arg.split("=", 1) for arg in unit.split() if arg.startswith("--") and "=" in arg)
        url = urlsplit(options["--db-url"].removeprefix("jdbc:"))
        params = parse_qs(url.query, strict_parsing=True)
        source, = params["localSocketAddress"]
        self.assertEqual(source, options["--http-host"])
        self.assertEqual(params["sslmode"], ["verify-full"])
        endpoint = database["endpoint"]
        self.assertEqual((url.hostname, url.port), (endpoint["tlsName"], endpoint["listenPort"]))
        self.assertIn(f'hostssl "{url.path[1:]}" "{options["--db-username"]}" {source}/32 scram-sha-256',
                      pg.hba(database))

        # Map only the inventoried bridge address to the local test namespace.
        network, = net["networks"].values()
        bridge = network["Options"]["com.docker.network.bridge.name"]
        link = machine.live["interfaces"][bridge]
        cidr, = link["addresses"]
        self.assertEqual(source, cidr.split("/")[0])
        with patch.dict(link, addresses=[]), self.assertRaisesRegex(ValueError, "INTERFACE_DRIFT"):
            iam.networks.observe(net, machine)
        local = str(ip_address(prior.LOOP) + 1)
        with socket.socket() as db, socket.socket() as https:
            https.bind((local, 0))
            https.listen()
            db.bind((prior.LOOP, 0))
            db.listen()
            db.settimeout(2)

            loop = dict(server, endpoint=dict(server["endpoint"], listenAddress=local),
                        peer=dict(endpoint, listenAddress=prior.LOOP, listenPort=db.getsockname()[1],
                                  tlsName=prior.LOOP))
            iam.probe_jdbc(loop, 2)
            with db.accept()[0] as accepted:
                self.assertEqual(accepted.getpeername()[0], local)
        with patch.object(socket, "getaddrinfo", return_value=[]), self.assertRaisesRegex(ValueError, iam.DB):
            iam.probe_jdbc(server, 2)

    def test_jdbc_binding_uses_inventoried_host_in_all_managed_topologies(self):
        for site in v3():
            if site["iam"]["kind"] != "keycloak-ouf":
                continue
            with self.subTest(hosts=len(site["hosts"])):
                postgres.profile(site)
                config = provision(site)
                manifest = approved(site)
                net, _ = iam.pki.desired(site, manifest, "core")
                host = site["endpoints"]["db"]["hostId"]
                policy = postgres.policy(site)
                policy.update(infrastructure={"auth": "auth"})
                policy["schemaCreation"]["auth"] = "prepare"
                db_net, _ = iam.pki.desired(site, manifest, host)
                self.exercise_jdbc(site, config, net, pg.desired(site, db_net, host, policy))
                if host == "core":
                    with patch.dict(site["endpoints"]["auth"], listenAddress=site["endpoints"]["db"]["listenAddress"]), \
                            self.assertRaisesRegex(ValueError, "IAM_HOST_ADDRESS"):
                        iam.pki.desired(site, manifest, "core")

    def test_only_infrastructure_database_remote(self):
        site, config = remote_iam_database()
        flows = site["networks"]["net-3-store"]["flows"]
        manifest = approved(site)
        plans = {h: iam.pki.desired(site, manifest, h) for h in site["hosts"]}
        net, certs = plans["core"]
        self.assertEqual(net["peers"]["db"]["sources"], ["net-3-core"])
        machine = prior.prior.Machine(net)
        self.assertEqual(machine.prepare()["flows"]["db"]["address"], site["endpoints"]["db"]["listenAddress"])
        self.assertIn("db", certs["peers"])
        check, = [c for c in certs["checks"].values() if c["listener"] == "db"]
        material = iam.pki.Material(None, Path("/journal"), dict(certs, checks={sha(check): check}),
                                    {"bindRoot": "/private"}, Mock())
        dns = [(None,) * 4 + ((check["address"], check["port"]),)]
        with patch.object(socket, "getaddrinfo", return_value=dns):
            probes = material.probe({}, {"peer:db": sha("leaf")})
        iam.pki.verify_probes(material.spec, {}, {"peer:db": sha("leaf")}, probes)
        ca = iam.pki.folder(material.live, "server", "auth") / "ca.pem"
        material.book.probes.initial_peer.assert_called_once_with(
            check["address"], check["port"], site["endpoints"]["db"]["tlsName"], ca, "postgresql", sha("leaf"))
        policy = dict(postgres.policy(site), volumeId="remote", infrastructure={"directory": "auth"},
                      schemaCreation={"directory": "prepare"})
        db = pg.desired(site, plans["store"][0], "store", policy)
        self.assertEqual(set(db["databases"]), {"directory"})
        self.exercise_jdbc(site, config, net, db)
        with patch.object(machine, "resolve", return_value={machine.source}), self.assertRaisesRegex(
                ValueError, "FLOW_DNS"):
            iam.networks.observe(net, machine)
        with patch.dict(site["iam"], kind="existing-iam"), self.assertRaisesRegex(ValueError, "FLOW_SOURCE"):
            iam.pki.desired(site, manifest, "core")
        with patch.dict(flows[0], protocol="https"), self.assertRaisesRegex(ValueError, "FLOW_PROTOCOL"):
            iam.pki.desired(site, manifest, "core")
        flows.clear()
        with self.assertRaisesRegex(ValueError, "MISSING_FLOW"):
            iam.pki.desired(site, manifest, "core")
        with self.assertRaisesRegex(ValueError, iam.DB):
            iam.desired(site, "core", {"bindings": config})
        with self.assertRaisesRegex(ValueError, pg.SCOPE):
            pg.desired(site, plans["store"][0], "store", policy)

    def test_topologies(self):
        for site in v3():
            bindings = provision(site)
            with self.subTest(hosts=len(site["hosts"]), kind=site["iam"]["kind"]):
                spec = iam.desired(site, "core", {"bindings": bindings})
                self.assertEqual(spec["iam"], site["iam"])
                self.assertEqual(spec["realm"]["realm"], site["iam"]["realm"])
                self.assertEqual("server" in spec, site["iam"]["kind"] == "keycloak-ouf")
                if "server" in spec:
                    self.assertEqual(spec["server"]["peer"], site["endpoints"]["db"])
                for host in site["hosts"]:
                    net, certs = iam.pki.desired(site, approved(site), host)
                    self.assertEqual(certs["caRef"], site["iam"]["caRef"])
                    if "server" in spec and host == site["modules"]["mcp"]["hostId"] != "core":
                        self.assertEqual(net["peers"]["auth"]["sources"], site["modules"]["mcp"]["networkIds"])
                        self.assertIn("auth", certs["peers"])

    def test_remote_iam_requires_exact_listener_flow_and_enabled_client(self):
        site = v2()
        provision(site)
        ep = site["endpoints"]["auth"]
        manifest = approved(site)
        mod = site["modules"]["mcp"]
        for change in ({"enabled": False}, {"clientId": "unknown"}):
            with patch.dict(mod, change), self.assertRaisesRegex(ValueError, "FLOW_SOURCE"):
                iam.networks.source_networks(site, manifest, {"mcp": mod}, "auth")
        with patch.dict(ep, caRef="ref:wrong"), self.assertRaises(ValueError):
            iam.pki.desired(site, manifest, "edge")
        with patch.dict(ep, internalOrigin="https://other.invalid"), self.assertRaises(ValueError):
            iam.pki.desired(site, manifest, "edge")
        flows = site["networks"]["net-2-core"]["flows"]
        flows.remove({"fromHostId": "edge", "endpointId": "auth", "protocol": "https"})
        with self.assertRaisesRegex(ValueError, "MISSING_FLOW"):
            iam.pki.desired(site, manifest, "edge")

    def test_service_identity_in_first_reconciliation(self):
        for site in v3():
            config = provision(site)
            spec = iam.desired(site, "core", {"bindings": config})
            origin = sha("origin") if "server" in spec else "external"
            row = Runtime(spec).imported(origin)
            row["services"][next(iter(row["services"]))] = str(UUID(int=46))
            with self.assertRaisesRegex(ValueError, iam.DRIFT):
                iam.validate_realm(spec, row, origin)

    def test_infrastructure_database_and_delegated_proof(self):
        for site in v3():
            postgres.profile(site)
            config = provision(site)
            manifest = approved(site)
            for host in site["hosts"]:
                net, _ = iam.pki.desired(site, manifest, host)
                if host != site["endpoints"]["db"]["hostId"]:
                    continue
                policy = postgres.policy(site)
                if "server" not in config:
                    self.assertEqual(len(pg.desired(site, net, host, policy)["databases"]), 5)
                    continue
                policy.update(infrastructure={"auth": "auth"})
                policy["schemaCreation"]["auth"] = "prepare"
                spec = pg.desired(site, net, host, policy)
                row = spec["databases"]["auth"]
                self.assertEqual(row["clientHostId"], "core")
                self.assertIn(f'AUTHORIZATION "{row["migrationRole"]}"', pg.prepare_sql(spec, row))
                address = site["endpoints"]["auth"]["listenAddress"]
                self.assertIn(f'hostssl "{row["name"]}" "{row["migrationRole"]}" {address}/32 scram-sha-256',
                              pg.hba(spec))
                double = postgres.Double()
                double.spec, double.done = spec, pg.actions(spec)
                catalog, probes = pg.sql_facts(spec, double, double.done)
                pg.check_probes(spec, probes)
                self.assertEqual(catalog["databases"]["auth"]["schemaOwner"], row["migrationRole"])
                server = iam.desired(site, "core", {"bindings": config})["server"]
                unit = iam.service_bytes(server, "/pair", "/secret", (1, 2)).decode()
                self.assertIn("--db-username=" + row["migrationRole"], unit)
                self.assertIn("sslmode=verify-full", unit)
                self.assertNotIn(row["appRole"], unit)

    def test_infrastructure_requires_distinct_profile_objects_roles_and_grant(self):
        site = postgres.profile(v2(True))
        config = provision(site)
        databases = site["storage"]["databases"]
        databases["directory"] = db = databases.pop("auth")
        config["server"]["databaseId"] = "directory"
        policy = postgres.policy(site)
        policy["schemaCreation"]["directory"] = "prepare"
        net, _ = iam.pki.desired(site, approved(site), "store")

        def compile_database():
            return pg.desired(site, net, "store", policy)

        with self.assertRaisesRegex(ValueError, pg.SCOPE):
            compile_database()
        policy["infrastructure"] = {"directory": "auth"}
        self.assertIn("directory", compile_database()["databases"])
        for change in ({"migrationRole": db["appRole"]}, {"migrationRole": "migration_mcp"},
                       {"migrationSecretRef": db["secretRef"]}, {"migrationSecretRef": "ref:db/udp"}):
            with patch.dict(db, change), self.assertRaises(ValueError):
                compile_database()
            with patch.dict(db, change), self.assertRaisesRegex(ValueError, iam.DB):
                iam.desired(site, "core", {"bindings": config})
        for change in ({"schema": "public"}, {"schema": "pg_catalog"}, {"schema": "a;b"},
                       {"extensions": ["pgcrypto"]}):
            with patch.dict(db, change), self.assertRaises(ValueError):
                compile_database()
        for change in ({"mcp": "auth"}, {"directory": "gateway"}, {"directory": "undeclared"}):
            with patch.dict(policy["infrastructure"], change), self.assertRaisesRegex(ValueError, pg.SCOPE):
                compile_database()
        site["networks"]["net-3-store"]["flows"].clear()
        with self.assertRaisesRegex(ValueError, pg.SCOPE):
            compile_database()

    def test_existing_explicit_provider_and_realm_without_issuer_inference(self):
        site = v2()
        site["iam"]["kind"] = "existing-iam"
        site["iam"]["clients"]["mcp"]["claims"]["iss"] = site["iam"]["issuer"]
        config = provision(site)
        config["realm"] = site["iam"].pop("realm")
        policy = {"bindings": config}
        self.assertEqual(iam.desired(site, "core", policy)["realm"]["realm"], config["realm"])
        config["providerId"] = "unknown"
        with self.assertRaisesRegex(ValueError, iam.SCOPE):
            iam.desired(site, "core", policy)

    def test_ca_tenant_and_db_denials(self):
        site = v2()
        policy = {"bindings": provision(site)}
        for path, key, value, error in ((site["iam"], "caRef", "ref:foreign", "IAM_CA"),
                                        (site["iam"]["clients"]["mcp"]["claims"], "tenant", "foreign", "IAM_TENANT"),
                                        (policy["bindings"]["server"], "databaseId", "udp", iam.DB)):
            with patch.dict(path, {key: value}), self.assertRaisesRegex(ValueError, error):
                iam.desired(site, "core", policy)


class NativeBoundary(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("PGJDBC_JAR") and prior.OPENSSL, "local pgJDBC jar and OpenSSL required")
    def test_native_jdbc_binds_gateway_and_sends_startup_over_tls(self):
        site, config = remote_iam_database()
        net, _ = iam.pki.desired(site, approved(site), "core")
        machine = prior.prior.Machine(net)
        machine.prepare()
        server = iam.desired(site, "core", {"bindings": config})["server"]
        unit = iam.service_bytes(server, "/pair", "/secret", (1, 2)).decode()
        url = unit.split("--db-url=", 1)[1].split()[0]
        source, = parse_qs(urlsplit(url.removeprefix("jdbc:")).query)["localSocketAddress"]
        bridge = net["networks"]["net-3-core"]["Options"]["com.docker.network.bridge.name"]
        cidr, = machine.inventory()["interfaces"][bridge]["addresses"]
        self.assertEqual(source, cidr.split("/")[0])

        # Reuse step 11's temporary CA. Translate the two synthetic hosts to
        # distinct loopback addresses so an unbound Java socket fails the test.
        native = prior.Native()
        self.addCleanup(native.doCleanups)
        native.setUp()
        native.leaf.write_bytes(native.sign(None, native.request, names="IP:" + prior.LOOP))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(native.leaf, native.pair / "server.key")
        local = str(ip_address(prior.LOOP) + 1)
        db = self.enterContext(socket.socket())
        db.bind((prior.LOOP, 0))
        db.listen()
        db.settimeout(10)
        url = url.replace(server["peer"]["internalOrigin"], f"postgresql://{prior.LOOP}:{db.getsockname()[1]}")
        url = url.replace("%d/ca.pem", quote(str(native.ca)))
        url = url.replace("localSocketAddress=" + source, "localSocketAddress=" + local)
        url += "&user=" + server["database"]["migrationRole"]
        jar = os.environ["PGJDBC_JAR"]
        jjs = prior.java_tool("jjs")
        if jjs:
            script = native.tmp / "Bind.js"
            script.write_text('new org.postgresql.Driver().connect(arguments[0], new java.util.Properties());')
            cmd = [jjs, "-cp", jar, str(script), "--", url]
        else:
            script = native.tmp / "Bind.java"
            script.write_text("class Bind { public static void main(String[] args) throws Exception { "
                              "java.sql.DriverManager.getConnection(args[0]); } }")
            cmd = ["java", "-cp", jar, str(script), url]
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as client:
            try:
                raw, remote = db.accept()
                with raw:
                    self.assertEqual(remote[0], local)
                    raw.settimeout(20)
                    with raw.makefile("rb") as stream:
                        self.assertEqual(stream.read(8), bytes.fromhex("0000000804d2162f"))
                    raw.sendall(b"S")
                    with tls.wrap_socket(raw, server_side=True) as secure, secure.makefile("rb") as stream:
                        size = int.from_bytes(stream.read(4), "big")
                        self.assertTrue(8 < size < 10000)
                        self.assertIn(b"database\0" + server["database"]["name"].encode() + b"\0",
                                      stream.read(size - 4))
            finally:
                client.kill()  # Stop before authentication. No credentials or SQL.

    def test_service_and_confidential_import_with_simulated_system_calls(self):
        site = v2()
        config = provision(site)
        spec = iam.desired(site, "core", {"bindings": config})
        server = spec["server"]
        grant = {"bindRoot": "/private", "owners": {"auth": [1201, 1202]}, "caSha256": sha("ca")}
        journal = Path("/journal")
        book = Mock()
        with patch.object(iam.ssl, "create_default_context") as tls:
            runtime = iam.Local(journal, spec, grant, book)
            tls.assert_called_once_with(cafile=str(journal / "a2-pki-ca.pem"))
        data = {"Id": server["unit"], "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
                "FragmentPath": str(Path("/etc/systemd/system") / server["unit"]), "DropInPaths": "",
                "NeedDaemonReload": "no", "InvocationID": "", "Job": "", "Result": "success",
                "ExecMainStartTimestampMonotonic": "0"}
        pair = iam.pki.folder(Path(grant["bindRoot"]) / "pki", "server", "auth")
        password = journal / ("a2-iam-db-" + sha(server["database"]["migrationSecretRef"]))
        server["binarySha256"] = iam.bootstrap.sha(b"binary")
        events = []

        def read(path):
            if path.name == server["unit"]:
                return unit
            if path == password:
                return b"db-password=fixture\n"
            if path.name == "kc.sh":
                return b"binary"
            return b"synthetic"

        def control(args, **kw):
            self.assertEqual(args[0], "/usr/bin/systemctl")
            self.assertEqual(args[-1], data["Id"])
            self.assertNotIn("db-password", str(kw))
            events.append(args[1])
            if args[1] == "start":
                data.update(ActiveState="active", SubState="running", InvocationID="a" * 32,
                            ExecMainStartTimestampMonotonic="1")
                return b""
            return "\n".join(k + "=" + v for k, v in data.items()).encode()

        with patch.object(iam.bootstrap, "root_tree"), patch.object(Path, "is_file", return_value=True), \
                patch.object(iam.pki, "metadata"), patch.object(Path, "read_bytes", read), \
                patch.object(iam.subprocess, "check_output", control):
            self.assertEqual(runtime.provider.secret(config["adminRef"]), "synthetic")
            with patch.object(iam, "service_bytes", wraps=iam.service_bytes) as build:
                from pathlib import PurePosixPath
                unit = iam.service_bytes(server, PurePosixPath(pair.as_posix()), PurePosixPath(password.as_posix()),
                                         grant["owners"]["auth"])
                self.assertIn(b"sslmode=verify-full", unit)
                self.assertNotIn(b"db-password", unit)
                build.side_effect = lambda *a: unit
                with patch.object(iam, "probe_jdbc", side_effect=lambda *a: events.append("bind")):
                    runtime.mutate("start", sha("plan"), lambda: events.append("guard"))
                self.assertEqual(events, ["show", "bind", "guard", "start"])
                self.assertEqual(runtime.service()["invocationId"], "a" * 32)
                with patch.dict(data, DropInPaths="unexpected"), self.assertRaisesRegex(ValueError, iam.RECONCILE):
                    runtime.service()
            with patch.object(runtime.provider, "inventory", return_value={}), patch.object(
                    runtime.provider, "create") as create:
                runtime.mutate("create", sha("plan"), self.fail)
                create.assert_called_once_with(sha("plan"), self.fail)
            del spec["server"]
            with self.assertRaisesRegex(ValueError, "IAM_READ_ONLY"):
                runtime.mutate("start", sha("plan"), self.fail)

    def test_isolated_errors_do_not_include_raw_input(self):
        cfg = {"deployCommit": "a" * 40}
        isolated = ModuleType("a2_site_iam")
        isolated.pki = iam.pki
        exec(compile(Path(iam.__file__).read_bytes(), iam.__file__, "exec"), vars(isolated))
        self.assertNotIn("suite", vars(isolated))
        with patch.object(iam.subprocess, "check_output", side_effect=OSError("private-canary")), \
                self.assertRaisesRegex(ValueError, "^" + iam.SCOPE + "$"):
            isolated.run(SimpleNamespace(REPO=Path(".")), None, b"", cfg)



class AllTopologies(unittest.TestCase):
    def test_locked_effects_with_simulated_foundations(self):
        for site in v3():
            with self.subTest(hosts=len(site["hosts"]), kind=site["iam"]["kind"]):
                fixture = prior.prior.initial.Initial()
                try:
                    fixture.setUp()
                    self.exercise(fixture, site)
                finally:
                    fixture.doCleanups()

    def exercise(self, fixture, site):
        config = provision(site)
        spec = iam.desired(site, "core", {"bindings": config})
        runtime = Runtime(spec)
        managed = "server" in spec
        pins = {"hostId": "core", "deployCommit": fixture.head, "iamSha256": sha(site["iam"]),
                "operation": "iam-create" if managed else "iam-check", "desiredSha256": sha(spec)}

        def foundation(*args):
            return pins, spec, set(), runtime, lambda: None

        def invoke(plan=None):
            args = SimpleNamespace(mode="apply" if plan else "plan", resume_plan_sha256=None,
                                   plan_sha256=plan["planSha256"] if plan else None)
            return iam.execute(fixture.inst, args, b"", fixture.cfg, None)

        with patch.object(iam, "foundation", foundation):
            if not managed:
                runtime.mutate = Mock(side_effect=AssertionError)
            for phase in iam.ACTIONS[0 if managed else 2:]:
                if phase == "revoked":
                    runtime.provider.revoked = True
                plan = invoke()
                self.assertEqual(plan["action"], phase)
                fixture.approve(plan, contract=iam.REVIEW_CONTRACT, jobId=90 + plan["attempt"])
                if phase == "active":
                    runtime.provider.expires += 1
                    runtime.provider.issue()
                    with self.assertRaisesRegex(ValueError, iam.DRIFT):
                        invoke(plan)
                    runtime.provider.expires -= 1
                    runtime.provider.issue()
                result = invoke(plan)
            self.assertEqual(result["status"], "READY")
            before = fixture.snapshot()
            self.assertEqual(invoke()["status"], "UNCHANGED")
            self.assertEqual(invoke(plan)["status"], "UNCHANGED")
            self.assertEqual(fixture.snapshot(), before)
            self.assertEqual(runtime.actions, ["start", "create"] if managed else [])
            if not managed:
                runtime.mutate.assert_not_called()
