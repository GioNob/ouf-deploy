"""Steps 12 and 13 on one host: one journal, one simulated Engine, real pinned owners.

Runs where both owners are present (after steps 12 and 13 share a branch).
"""
from copy import deepcopy
from ipaddress import ip_network
import json
from pathlib import Path, PurePosixPath
import unittest
from unittest.mock import patch

from site_profile_fixture import sha

if not (Path(__file__).resolve().parents[1] / "tools/privileged_executor/site_postgres.py").exists():
    raise unittest.SkipTest("step 12 is not on this branch yet")

import test_site_postgres as step12
import test_site_seaweedfs as step13

pg, sw = step12.pg, step13.sw


class Cluster(step12.Double):
    """The catalog double of step 12, with its container in the shared Engine inventory."""
    def __init__(self, machine, bind_root):
        super().__init__()
        self.machine, self.bind_root = machine, bind_root
        self.native = None
        machine.engine = self

    def inspect(self, cid):
        assert self.native and cid == self.cid
        return deepcopy(self.native)

    def request(self):
        pair = pg.pki.folder(PurePosixPath(self.bind_root) / "pki", "server", self.spec["endpointId"])
        return pg.frame(self.spec, pair, self.machine.live["networks"][self.spec["network"]]["Id"])

    def engine(self, live, done):
        pg.require(list(done) == self.done, pg.DRIFT)
        return pg.engine_facts(self.machine, live, self.spec, self.request(),
                               "start" in done if "create" in done else None)

    def mutate(self, action):
        if action == "create":
            self.create_container()
        if action == "start":
            self.start_container()
        return super().mutate(action)

    def volume(self, name):
        row, = [v for v in self.machine.live["volumes"] if v["Name"] == name]
        return row

    def create_container(self):
        spec, request = self.spec, self.request()
        mounts = []
        for m in request["HostConfig"]["Mounts"]:
            row = {"Type": m["Type"], "Destination": m["Target"], "RW": not m.get("ReadOnly"), "Source": m["Source"]}
            if m["Type"] == "volume":
                # Docker reports both the name and the mountpoint of a volume.
                row.update(Name=m["Source"], Source=self.volume(m["Source"])["Mountpoint"])
            mounts.append(row)
        endpoint = dict(request["NetworkingConfig"]["EndpointsConfig"][spec["network"]], IPAddress="",
                        IPPrefixLen=0, EndpointID="", Aliases=[], DNSNames=[spec["container"], self.cid[:12]])
        self.native = {"Id": self.cid, "Name": "/" + spec["container"], "Image": spec["imageId"],
                       "HostConfig": dict(request["HostConfig"], Privileged=False, CapAdd=None),
                       "Config": {k: request[k] for k in ("Image", "Cmd", "Entrypoint", "User")},
                       "State": {"Status": "created"}, "Mounts": mounts,
                       "NetworkSettings": {"Networks": {spec["network"]: endpoint}}}
        self.machine.live["containers"].append(
            {"name": spec["container"], "id": self.cid, "running": False, "dns": None, "mounts": mounts,
             "ports": {}, "networks": {spec["network"]: endpoint}})

    def start_container(self):
        spec = self.spec
        network = self.machine.live["networks"][spec["network"]]
        endpoint = self.native["NetworkSettings"]["Networks"][spec["network"]]
        address = spec["endpoint"]["listenAddress"]
        prefix = ip_network(network["IPAM"]["Config"][0]["Subnet"]).prefixlen
        endpoint.update(IPAddress=address, IPPrefixLen=prefix, EndpointID=sha("postgres-endpoint"))
        network["Containers"][self.cid] = {"Name": spec["container"], "EndpointID": endpoint["EndpointID"],
                                           "IPv4Address": f"{address}/{prefix}"}
        self.native["State"]["Status"] = "running"
        # The Engine binds the volume only now: the mountpoint becomes an alias of its directory.
        volume = self.volume(spec["volumeId"])
        self.machine.directories[volume["Mountpoint"]] = self.machine.directories[spec["volume"]["path"]]
        doc, = [d for d in self.machine.live["containers"] if d["id"] == self.cid]
        doc["running"] = True


class Storage(step13.Owner):
    """The custodian double of step 13. Its native listener appears on the shared host."""
    def __init__(self, machine):
        super().__init__()
        self.machine = machine

    def control(self, action, *args, **kwargs):
        if action[0] == "start":
            self.machine.live["ports"].append(self.machine.spec["listeners"]["lake"])
        return super().control(action, *args, **kwargs)


class SameHost(step12.GovernedFixture):
    @staticmethod
    def site_factory(**kwargs):
        return step13.storage(step12.split_site(**kwargs))

    def setUp(self):
        super().setUp()
        self.network = self.prior.prior
        self.machine = self.network.machine
        self.machine.directories[self.prior.bind_root + "/pki"] = {"dev": 7, "ino": 21}
        self.machine.directories["/fixture/core/sessions"] = {"dev": 7, "ino": 22}
        self.db = Cluster(self.machine, self.prior.bind_root)
        self.store = Storage(self.machine)
        grant = json.loads(self.mandate.read_bytes())
        self.network.install_mandate(
            sw.OP, phase="apply", **{k: grant[k] for k in ("networksReceiptSha256", "pkiReceiptSha256")},
            **step13.policy(self.site))
        execute = self.f.inst.exec

        def install(source, namespace):
            execute(source, namespace)
            if namespace["__name__"] == "a2_site_seaweedfs":
                def local(journal, spec, *args):
                    self.store.spec = spec
                    return self.store
                namespace["Local"] = local

        self.enterContext(patch.object(self.f.inst, "exec", install))

    def storage(self, plan=None, resume=None):
        return self.network.cli(plan, sw.OP, resume=resume)

    def approve_storage(self, plan, job=None):
        self.f.approve(plan, contract=sw.REVIEW_CONTRACT, jobId=job or 200 + plan["attempt"])

    def install_storage(self, resume=None):
        plan = self.storage(resume=resume)
        self.approve_storage(plan)
        return self.storage(plan, resume)

    def install_database(self):
        self.cli()
        while len(self.db.done) < len(pg.actions(self.db.spec)):
            result = self.step()
        self.assertEqual(result["status"], "READY")
        return result

    def assert_settled(self, database, storage):
        """Both steps replay the shared journal, change nothing and keep their receipts."""
        before = self.f.snapshot()
        live, done, events = deepcopy(self.machine.live), list(self.db.done), list(self.store.events)
        for plan in (None, database):
            again = self.cli(plan)
            self.assertEqual((again["status"], again["previousReceiptSha256"]), ("UNCHANGED", sha(database)))
        for plan in (None, storage):
            again = self.storage(plan)
            self.assertEqual((again["status"], again["previousReceiptSha256"]), ("UNCHANGED", sha(storage)))
        self.assertEqual((self.f.snapshot(), self.machine.live, self.db.done, self.store.events),
                         (before, live, done, events))
        self.assertEqual(done, pg.actions(self.db.spec))
        self.assertEqual(self.store.objects, {("lake", "preserved"): (b"original", {})})

    def test_database_then_storage_and_replay(self):
        database = self.install_database()
        plan = self.storage()
        self.approve_storage(plan, database["jobId"])
        with self.assertRaisesRegex(ValueError, sw.REVIEW):
            self.storage(plan)
        self.assertFalse(self.store.events)
        self.approve_storage(plan)
        storage = self.storage(plan)
        self.assertEqual(storage["status"], "READY")
        self.assertEqual(self.store.events, plan["pending"])
        self.assert_settled(database, storage)
        # Step 11 can finally probe both listeners. Neither service must be reinstalled.
        self.assertEqual(self.prior.step("verify")["status"], "READY")
        self.assert_settled(database, storage)

    def test_storage_then_database_and_replay(self):
        storage = self.install_storage()
        plan = self.cli()
        self.f.approve(plan, contract=pg.REVIEW_CONTRACT, jobId=storage["jobId"])
        with self.assertRaisesRegex(ValueError, pg.REVIEW):
            self.cli(plan)
        self.assertFalse(self.db.done)
        self.assertFalse(list(self.journal.glob("site-postgresql-*")))
        self.assertEqual(self.storage()["status"], "UNCHANGED")
        database = self.install_database()
        self.assert_settled(database, storage)

    def test_unfinished_database_blocks_storage_until_resumed(self):
        self.cli()
        for action in pg.actions(self.db.spec):
            with self.subTest(action=action):
                plan = self.cli()
                self.approve(plan)
                self.db.failure = "crash:" + action
                with self.assertRaises(KeyboardInterrupt):
                    self.cli(plan)
                self.db.failure = None
                with self.assertRaises(ValueError):
                    self.storage()
                self.assertFalse(self.store.events)
                self.assertFalse(list(self.journal.glob("site-seaweedfs-*")))
                database = self.step(plan["planSha256"])
        self.assertEqual(database["status"], "READY")
        self.assert_settled(database, self.install_storage())

    def test_interrupted_storage_resumes_without_touching_database(self):
        database = self.install_database()
        original = None
        for failure in ("start", "create", "policy"):
            plan = self.storage(resume=original)
            self.approve_storage(plan)
            self.store.failure = failure
            with self.assertRaises(KeyboardInterrupt):
                self.storage(plan, original)
            self.store.failure = None
            original = original or plan["planSha256"]
            with self.assertRaisesRegex(ValueError, sw.RECONCILE):
                self.storage()
            again = self.cli()
            self.assertEqual((again["status"], again["previousReceiptSha256"]), ("UNCHANGED", sha(database)))
        storage = self.install_storage(original)
        self.assertEqual(storage["status"], "READY")
        self.assertEqual(len(self.store.events), len({json.dumps(e) for e in self.store.events}))
        self.assert_settled(database, storage)


if __name__ == "__main__":
    unittest.main()
