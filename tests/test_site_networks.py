"""C7 synthetic topologies and locked A2 installer. No network or daemon access."""
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from ipaddress import ip_network, IPv4Address
import io
import json
import os
from pathlib import PurePosixPath
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import test_a2_bootstrap as initial
from site_profile_fixture import approved, c4_bytes, sha, v1, v2, v3

with patch.object(sys, "path", [str(initial.ROOT), *sys.path]):
    from tools.module_release import frame_spec
    from tools.privileged_executor import bootstrap, promotion, site_networks as owner
    from tools.site_profile.projections import normalize


def compile_site(site, host="core"):
    return owner.desired(site, approved(site), host)


class Machine:
    def __init__(self, spec):
        self.spec = spec
        self.actions, self.directories, self.connections = [], {}, []
        self.failure = None
        self.source = str(IPv4Address(bytes((192, 0, 2, 7))))
        self.live = {"ports": [], "routes": [], "containers": [], "networks": {},
                     "volumes": [], "socket": [1, 2],
                     "interfaces": {"out": {"index": 1, "addresses": [self.source + "/24"]}}}

    def inventory(self):
        return deepcopy(self.live)

    def read_directory(self, path, policy):
        row = self.directories.get(path)
        if row and policy:
            owner.require(all(row[k] == v for k, v in policy.items()), "VOLUME_PERMISSIONS")
        return row

    def source_identity(self, path):
        row = self.directories.get(str(path))
        return (row["dev"], row["ino"]) if row else None

    def tree_identities(self, root):
        root = str(root)
        return {(row["dev"], row["ino"]) for path, row in self.directories.items()
                if path == root or path.startswith(root.rstrip("/") + "/")}

    def resolve(self, name, port):
        return {p["address"] for p in self.spec["peers"].values() if (p["dns"], p["port"]) == (name, port)}

    def probe_network(self, peer, network, network_id, observer):
        assert self.live["networks"][network]["Id"] == network_id
        assert network in peer["sources"]
        self.connections.append((peer["address"], peer["port"]))
        return 100, 2

    def route(self, address):
        return {"source": self.source, "interface": "out"}

    def create(self, action, spec):
        assert self.spec == spec
        self.actions.append(action)
        kind, name = action
        if kind == "network":
            request = spec["networks"][name]
            bridge = request["Options"]["com.docker.network.bridge.name"]
            pool, = request["IPAM"]["Config"]
            self.live["interfaces"][bridge] = {"index": len(self.actions) + 1,
                "addresses": [pool["Gateway"] + "/" + str(ip_network(pool["Subnet"]).prefixlen)]}
            self.live["routes"].append({"dev": bridge, "dst": pool["Subnet"]})
            result = sha(request)
            self.live["networks"][name] = dict(request, Scope="local", Id=result, Internal=False,
                                                EnableIPv6=False, Containers={})
            result = {"Id": result}
        elif kind == "observer":
            result = spec["dnsObservers"][name]
            self.attach(name, ip=result["ipv4"])
            self.live["containers"][0].update(running=True, dns=None)
            bridge = spec["networks"][name]["Options"]["com.docker.network.bridge.name"]
            self.live["interfaces"]["pair"] = {"index": 100, "peer": 2, "master": bridge, "addresses": []}
        elif kind == "directory":
            policy = owner.directory_specs(spec)[name] or {"uid": 0, "gid": 0, "mode": 0o700}
            result = self.directories[name] = dict(policy, dev=1, ino=len(self.actions))
        else:
            row = dict(spec["volumes"][name]["engine"], Scope="local", CreatedAt="fixture",
                       Mountpoint="/fixture/engine/" + name)
            self.live["volumes"].append(row)
            result = row
        if self.failure == kind:
            raise OSError("SYNTHETIC_PRIVATE_INPUT")
        return result

    def prepare(self):
        before, _ = owner.observe(self.spec, self)
        for action in before["pending"]:
            self.create(action, self.spec)
        return owner.observe(self.spec, self)[0]

    def attach(self, key, alias="other", ip=None):
        net = self.live["networks"][key]
        subnet = ip_network(self.spec["subnets"][key])
        ip = ip or str(subnet[90])
        cid, eid = sha("other"), sha("endpoint")
        endpoint = {"NetworkID": net["Id"], "EndpointID": eid, "IPAddress": ip,
                    "IPPrefixLen": subnet.prefixlen, "IPAMConfig": None, "Aliases": [alias]}
        member = {"Name": "other", "EndpointID": eid, "IPv4Address": f"{ip}/{subnet.prefixlen}"}
        net["Containers"][cid] = member
        self.live["containers"] = [{"name": "other", "id": cid, "mounts": [], "ports": {},
                                    "networks": {key: endpoint}}]
        return endpoint, member


class Topology(unittest.TestCase):
    def test_v1_v2_v3_owner_frame_and_flows(self):
        for site in v3():
            for host in site["hosts"]:
                with self.subTest(count=len(site["hosts"]), host=host, iam=site["iam"]["kind"]):
                    original = deepcopy(site["iam"])
                    spec = compile_site(site, host)
                    machine = Machine(spec)
                    state = machine.prepare()
                    self.assertFalse(state["pending"])
                    self.assertEqual(original, site["iam"])
                    self.assertTrue(all(site["networks"][key]["hostId"] == host for key in spec["networks"]))
                    self.assertEqual(set(spec["volumes"]), {"catalog"} if host == "core" else set())
                    for bindings in spec["bindings"].values():
                        live = {k: state["resources"]["network:" + k] for k in bindings}
                        self.assertEqual(set(frame_spec.validate_networks(bindings, live)), set(bindings))
                    if host == "edge":
                        gateway = site["endpoints"]["gateway"]
                        self.assertEqual(spec["peers"]["gateway"]["endpoint"],
                                         gateway["internalOrigin"] + gateway["path"])
                        self.assertIn((gateway["listenAddress"], gateway["listenPort"]), machine.connections)
                        self.assertEqual(set(state["flows"]), {"gateway", "bundle", "recovery", "db"})
                    if host == "store":
                        self.assertEqual(machine.connections, [])

    def test_v5_order_independent_digests_and_interface_collision(self):
        site = v2()
        first = compile_site(site)
        site["networks"] = dict(reversed(list(site["networks"].items())))
        site["modules"] = dict(reversed(list(site["modules"].items())))
        self.assertEqual(sha(first), sha(compile_site(site)))
        machine = Machine(first)
        network, = first["networks"].values()
        name = network["Options"]["com.docker.network.bridge.name"]
        machine.live["interfaces"][name] = {"index": 2, "addresses": []}
        with self.assertRaisesRegex(ValueError, "INTERFACE_OCCUPIED"):
            owner.observe(first, machine)

    def test_ipv6_remains_pending_for_frame(self):
        with self.assertRaisesRegex(ValueError, "IPV6_FRAME"):
            compile_site(v1())

    def test_alias_on_attached_network_only(self):
        site = v1(ipv6=False)
        net = next(iter(site["networks"].values()))
        ep = site["endpoints"]["gateway"]
        net["aliases"]["gateway"].append(ep["tlsName"])
        compile_site(site)
        other = deepcopy(v2()["networks"]["net-2-edge"])
        other.update(hostId="core", allocations={"mcp": other["allocations"]["mcp"]}, flows=[])
        site["networks"]["second"] = other
        site["modules"]["mcp"]["networkIds"] = ["second"]
        site["endpoints"]["mcp"]["listenAddress"] = other["allocations"]["mcp"]
        del net["allocations"]["mcp"], net["aliases"]["mcp"]
        net["flows"].append({"fromHostId": "core", "endpointId": "db", "protocol": "postgresql"})
        with self.assertRaisesRegex(ValueError, "ALIAS_SCOPE"):
            compile_site(site)

    def test_remote_alias_or_missing_flow(self):
        for change in ("alias", "missing", "protocol"):
            site = v2()
            net = site["networks"]["net-2-core"]
            if change == "alias":
                net["aliases"]["gateway"].append(site["endpoints"]["gateway"]["tlsName"])
            elif change == "missing":
                net["flows"] = [f for f in net["flows"] if f["endpointId"] != "gateway"]
            else:
                net["flows"][0]["protocol"] = "http"
            with self.subTest(change=change), self.assertRaises(ValueError):
                compile_site(site, "edge")

    def test_dns_or_route_failure_before_create(self):
        spec = compile_site(v2(), "edge")
        machine = Machine(spec)
        with patch.object(machine, "resolve", return_value={machine.source}), self.assertRaisesRegex(ValueError, "FLOW_DNS"):
            owner.observe(spec, machine)
        self.assertEqual(machine.connections, [])
        with patch.object(machine, "route", side_effect=OSError()), self.assertRaises(OSError):
            owner.observe(spec, machine)
        self.assertEqual(machine.actions, [])

    def test_dns_must_be_verified_from_service_network(self):
        spec = compile_site(v2(), "edge")
        machine = Machine(spec)
        key, = spec["networks"]
        gateway = spec["peers"]["gateway"]
        self.assertEqual(gateway["sources"], [key])
        self.assertTrue(all(p["status"] == "PREFLIGHT" for p in owner.observe(spec, machine)[1]))
        self.assertEqual(machine.connections, [])
        machine.prepare()
        machine.connections.clear()
        with patch.object(machine, "probe_network", side_effect=ValueError("FLOW_DNS")) as query, \
                self.assertRaisesRegex(ValueError, "FLOW_DNS"):
            owner.observe(spec, machine)
        self.assertEqual(query.call_args.args[1:3], (key, machine.live["networks"][key]["Id"]))
        self.assertEqual(machine.connections, [])
        for field in ("Aliases", "DNSNames", "Name"):
            endpoint, member = machine.attach(key)
            shadow = gateway["dns"].upper() + "."
            if field == "Name":
                member["Name"] = machine.live["containers"][0]["name"] = shadow
            else:
                endpoint[field] = [shadow]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "FLOW_DNS"):
                owner.observe(spec, machine)
        machine.attach(key)
        self.assertTrue(all(p["status"] == "VERIFIED" for p in owner.observe(spec, machine)[1]))

    def test_shared_volume_and_paths(self):
        site = v2()
        vol = site["storage"]["volumes"]["catalog"]
        bind = {"volumeId": "catalog", "target": "/fixture/shared", "mode": "rw"}
        site["modules"]["ingestion"]["binds"].append(bind)
        spec = compile_site(site)
        self.assertEqual(spec["volumes"]["catalog"]["users"], {"udp": "ro", "ingestion": "rw"})
        live = Machine(spec).prepare()["resources"]
        self.assertIn("directory:" + vol["path"], live)
        site["modules"]["mcp"]["binds"].append(dict(bind, mode="ro"))
        with self.assertRaisesRegex(ValueError, "VOLUME_HOST"):
            compile_site(site)
        site["modules"]["mcp"]["binds"].pop()
        for path in ("/fixture/core/data-other/catalog", "/fixture/core/data/../catalog", "/fixture/core/data//x"):
            with patch.dict(vol, path=path), self.assertRaises(ValueError):
                compile_site(site)

    def test_dns_observer_requires_scoped_mandate(self):
        spec = compile_site(v2(), "edge")
        key, = spec["networks"]
        row = {"cid": sha("other"), "ipv4": str(ip_network(spec["subnets"][key])[90]), "connect": False}
        for observers in ({}, {"other": row}, {key: dict(row, connect=1)},
                          {key: dict(row, ipv4=spec["bindings"]["mcp"][key]["ipv4"])}):
            with self.assertRaisesRegex(ValueError, promotion.MANDATE):
                owner.bind_observers(spec, observers)
        owner.bind_observers(spec, {key: row})
        machine = Machine(spec)
        machine.live["containers"] = [{"name": "other", "id": row["cid"], "running": True, "dns": None,
                                       "mounts": [], "ports": {}, "networks": {}}]
        with self.assertRaisesRegex(ValueError, owner.SCOPE):
            owner.observe(spec, machine)
        self.assertEqual(machine.actions, [])

    def test_cross_host_overlap_in_one_routing_domain(self):
        site = v2()
        core, edge = site["networks"].values()
        edge["cidr"] = core["cidr"]
        edge["allocations"]["mcp"] = site["endpoints"]["mcp"]["listenAddress"] = str(ip_network(core["cidr"])[90])
        with self.assertRaisesRegex(ValueError, "SUBNET_OVERLAP"):
            compile_site(site)

    def test_foreign_inventory_collisions(self):
        site = v1(ipv6=False)
        spec = compile_site(site)
        gateway = site["endpoints"]["gateway"]
        cidr = next(iter(spec["subnets"].values()))
        for change in ({"ports": [[str(IPv4Address(0)), gateway["listenPort"]]]},
                       {"routes": [{"dst": cidr, "dev": "unrelated"}]},
                       {"networks": {"extra": {"IPAM": {"Config": [{"Subnet": cidr}]}}}},
                       {"volumes": [{"Name": "catalog", "Scope": "local"}]},
                       {"volumes": [{"Name": "extra", "Options": {"device": spec["volumes"]["catalog"]["path"]}}]}):
            machine = Machine(spec)
            machine.live.update(change)
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                owner.observe(spec, machine)
            self.assertEqual(machine.actions, [])

    def test_foreign_endpoint_alias_or_ip(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        key, = spec["networks"]
        binding = spec["bindings"]["gateway"][key]
        for ip, alias in (("", binding["aliases"][0].upper()), ("", spec["containerNames"]["gateway"]),
                          (binding["ipv4"], "other")):
            machine.attach(key, alias, ip)
            with self.assertRaisesRegex(ValueError, "ALIAS_UNAVAILABLE|IPV4_OCCUPIED"):
                owner.observe(spec, machine)

    def test_inventory_must_agree_per_endpoint(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        key, = spec["networks"]
        endpoint, member = machine.attach(key)
        owner.observe(spec, machine)
        address = spec["bindings"]["gateway"][key]["ipv4"]
        for field, value in (("Name", "different"), ("EndpointID", sha("different")),
                             ("IPv4Address", address + "/" + str(endpoint["IPPrefixLen"])),
                             ("Aliases", ["different"]), ("DNSNames", ["different"])):
            with self.subTest(field=field), patch.dict(member, {field: value}), self.assertRaisesRegex(
                    ValueError, owner.INVENTORY):
                owner.observe(spec, machine)
        for change in ({"id": sha("different")}, {"networks": {}}):
            with patch.dict(machine.live["containers"][0], change), self.assertRaisesRegex(ValueError, owner.INVENTORY):
                owner.observe(spec, machine)
        with patch.dict(endpoint, IPAMConfig={"IPv4Address": address}), self.assertRaisesRegex(
                ValueError, owner.INVENTORY):
            owner.observe(spec, machine)

    def test_foreign_paths_resolved_before_overlap_checks(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        machine.live["volumes"].clear()
        doc = {"name": "other", "id": sha("other"), "mounts": [], "ports": {}, "networks": {}}
        machine.live["containers"].append(doc)
        vol = spec["volumes"]["catalog"]
        for source in (vol["root"] + "/../data/catalog", "/" + vol["path"],
                       vol["path"] + "/./sub", vol["path"] + "/.."):
            for field in ("device", "Mountpoint", "Source"):
                with self.subTest(source=source, field=field), self.assertRaisesRegex(ValueError, "VOLUME_"):
                    machine.live["volumes"] = [] if field == "Source" else [
                        {"Name": "other", "Options": {"device": source} if field == "device" else None,
                         "Mountpoint": source if field == "Mountpoint" else None}]
                    doc["mounts"] = [{"Source": source}] if field == "Source" else []
                    owner.observe(spec, machine)
        doc["mounts"] = [{"Source": vol["path"] + "-other"}]
        self.assertEqual(owner.observe(spec, machine)[0]["pending"], [["volume", "catalog"]])

    def test_socket_requires_canonical_disjoint_path(self):
        root = "/fixture/core/data"
        for path in ("/" + root + "/engine.sock", root + "/engine.sock",
                     "/fixture/core/../core/data/engine.sock", "//fixture/elsewhere"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, promotion.MANDATE):
                owner.socket_path(path, [root])
        self.assertEqual(owner.socket_path(root + "-sibling/engine.sock", [root]),
                         Path(root + "-sibling/engine.sock"))

    def test_foreign_bind_identity_even_when_realpaths_are_disjoint(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        machine.live["volumes"].clear()
        doc = {"name": "other", "id": sha("other"), "mounts": [], "ports": {}, "networks": {}}
        machine.live["containers"].append(doc)
        mirror = "/fixture/mirror/catalog"
        leaf = machine.directories[spec["volumes"]["catalog"]["path"]]
        for field in ("Source", "device", "Mountpoint"):
            for path in (mirror, mirror + "/sub"):
                with self.subTest(field=field, path=path):
                    doc["mounts"] = [{"Type": "bind", "Source": path}] if field == "Source" else []
                    machine.live["volumes"] = [] if field == "Source" else [
                        {"Name": "other", "Options": {"device": path} if field == "device" else None,
                         "Mountpoint": path if field == "Mountpoint" else None}]
                    machine.directories[mirror] = leaf
                    with self.assertRaisesRegex(ValueError, "VOLUME_IN_USE|VOLUME_FOREIGN"):
                        owner.observe(spec, machine)
                    machine.directories[mirror] = dict(leaf, dev=leaf["dev"] + 1)
                    self.assertEqual(owner.observe(spec, machine)[0]["pending"], [["volume", "catalog"]])

    def test_foreign_bind_of_an_ancestor_exposes_the_leaf(self):
        # review-gpt-10-w: /fixture/mirror bind of an ancestor of the catalog leaf.
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        machine.live["volumes"].clear()
        doc = {"name": "other", "id": sha("other"), "mounts": [], "ports": {}, "networks": {}}
        machine.live["containers"].append(doc)
        leaf = PurePosixPath(spec["volumes"]["catalog"]["path"])
        for depth, ancestor in enumerate(list(leaf.parents)[:-1]):
            machine.directories.setdefault(str(ancestor), {"dev": 7, "ino": 1000 + depth})
        mirror = "/fixture/mirror"
        for field in ("Source", "device", "Mountpoint"):
            for ancestor in list(leaf.parents)[:-1]:
                with self.subTest(field=field, ancestor=str(ancestor)):
                    doc["mounts"] = [{"Type": "bind", "Source": mirror}] if field == "Source" else []
                    machine.live["volumes"] = [] if field == "Source" else [
                        {"Name": "other", "Options": {"device": mirror} if field == "device" else None,
                         "Mountpoint": mirror if field == "Mountpoint" else None}]
                    machine.directories[mirror] = machine.directories[str(ancestor)]
                    with self.assertRaisesRegex(ValueError, "VOLUME_IN_USE|VOLUME_FOREIGN"):
                        owner.observe(spec, machine)
                    machine.directories[mirror] = {"dev": 99, "ino": 1}
                    self.assertEqual(owner.observe(spec, machine)[0]["pending"], [["volume", "catalog"]])

    @unittest.skipUnless(os.name == "posix", "POSIX symlinks")
    def test_resolve_link_before_dotdot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "data" / "sub").mkdir(parents=True)
            (root / "link").symlink_to(root / "data" / "sub")
            self.assertEqual(str(owner.resolved(str(root / "link" / ".." / "catalog"))),
                             str(root / "data" / "catalog"))
            with self.assertRaisesRegex(ValueError, promotion.MANDATE):
                owner.socket_path(str(root / "link" / "engine.sock"), [str(root / "data")])

    def test_wrong_mode_identity_or_volume_labels_never_repaired(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        previous = deepcopy(machine.actions)
        parent, leaf = machine.directories.values()
        for row, change in ((leaf, {"mode": 0o777}), (leaf, {"uid": 0}), (leaf, {"ino": parent["ino"]}),
                            (machine.live["volumes"][0], {"Labels": {}})):
            with patch.dict(row, change), self.assertRaises(ValueError):
                owner.observe(spec, machine)
        self.assertEqual(previous, machine.actions)

    def test_alias_collision_is_scoped_to_its_network(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        machine.prepare()
        alias = next(iter(spec["bindings"]["gateway"].values()))["aliases"][0]
        machine.live["containers"].append({"name": "unrelated", "id": sha("other"), "mounts": [],
                                           "ports": {}, "networks": {"other": {"Aliases": [alias]}}})
        state, _ = owner.observe(spec, machine)
        self.assertFalse(state["pending"])

    def test_missing_inventory_is_not_absence(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        del machine.live["networks"]
        with self.assertRaises(KeyError):
            owner.observe(spec, machine)
        self.assertFalse(machine.actions)



class Governed(unittest.TestCase):
    def setUp(self):
        f = self.fixture = initial.Initial()
        self.addCleanup(f.doCleanups)
        f.setUp()
        site = v2(remote_db=True)
        self.ci = approved(site)
        self.site = normalize(site)
        cfg = bootstrap.initial_profile(f.batch(site), "core")
        cfg["paths"] = f.cfg["paths"]
        f.cfg, f.hostname = cfg, cfg["dnsName"]
        f.path.write_bytes(c4_bytes(cfg))
        self.seed = f.apply_reviewed()
        self.machine = Machine(owner.desired(self.site, self.ci, "core"))
        network, = self.machine.spec["networks"]
        observers = {network: {"cid": sha("other"), "connect": True,
                               "ipv4": str(ip_network(self.machine.spec["subnets"][network])[90])}}
        owner.bind_observers(self.machine.spec, observers)
        self.machine.live["containers"] = [{"name": "other", "id": sha("other"), "running": True, "dns": None,
                                           "mounts": [], "ports": {}, "networks": {}}]
        self.journal = f.journal
        schema = "config/site-profile/profile.schema.json"
        (f.inst.REPO / schema).parent.mkdir(parents=True)
        (f.inst.REPO / schema).write_bytes((initial.ROOT / schema).read_bytes())

        def blob(argv, **kwargs):
            if argv[-1].startswith(f.head + ":"):
                name = argv[-1].split(":", 1)[1]
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertTrue(name.startswith(("tools/", "scripts/")) or name == schema)
                return (initial.ROOT / name).read_bytes()
            return f.blob(argv, **kwargs)

        f.git.side_effect = blob

        def execute(code, namespace):
            exec(code, namespace)
            if namespace["__name__"] == "a2_site_networks":
                # Same POSIX path mapping as 06. Only the test host and the
                # native Linux adapter are substituted. Execute the pinned owner.
                def check_paths(profile, actual):
                    self.assertEqual(actual["paths"], cfg["paths"])
                    owner.check_paths(profile, dict(actual, paths={
                        k: "/fixture/core/" + Path(p).name for k, p in actual["paths"].items()}))
                namespace.update(Linux=lambda path: self.machine, check_paths=check_paths)

        self.enterContext(patch.object(f.inst, "exec", execute, create=True))
        self.write("a2-site.json", self.site)
        self.write("a2-site-ci.json", self.ci)
        self.identity = promotion.identity(cfg, self.site, "core")
        self.install_mandate("host-inventory", phase="proof", factsSha256=sha(self.seed))
        inventory = self.cli(operation="host-inventory")
        f.approve(inventory, contract=promotion.REVIEW_CONTRACT, jobId=21)
        self.cli(inventory, operation="host-inventory")
        self.mandate = self.install_mandate(owner.OP, phase="apply",
            inventoryPlanSha256=inventory["planSha256"], dockerSocket="/fixture/core/engine.sock",
            dnsObservers=observers)

    def write(self, name, obj):
        path = self.journal / name
        path.write_bytes(c4_bytes(obj))
        path.chmod(0o600)
        return path

    def install_mandate(self, operation, **extra):
        scope = {"operation": operation, "targetId": "core"}
        return self.write("a2-mandate-" + sha(scope) + ".json", {
            "contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
            **self.identity, **scope, "seedReceiptSha256": sha(self.seed),
            "validFrom": "2000-01-01T00:00:00Z", "validUntil": "2099-01-01T00:00:00Z", **extra})

    def cli(self, plan=None, operation=owner.OP, host="core", resume=None):
        inst = self.fixture.inst
        args = ["apply" if plan else "plan", str(inst.ROOT / "profile.json"),
                "--profile-kind", "promotion", "--operation", operation, "--target-id", host]
        if plan:
            args.extend(["--plan-sha256", plan["planSha256"]])
        if resume:
            args.extend(["--resume-plan-sha256", resume])
        with redirect_stdout(io.StringIO()) as out:
            inst.main(args)
        return json.loads(out.getvalue())

    def approve(self, plan, job=None):
        self.fixture.approve(plan, contract=owner.REVIEW_CONTRACT, jobId=job or 30 + plan["attempt"])

    def test_seed_to_ready_then_no_writes(self):
        before = self.fixture.snapshot()
        plan = self.cli()
        self.assertEqual(plan, self.cli())
        self.assertEqual(before, self.fixture.snapshot())
        self.approve(plan)
        result = self.cli(plan)
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["contract"], "ouf.install-receipt.v1")
        self.assertEqual(result["step"], "10")
        self.assertEqual(result["jobId"], 31)
        self.assertEqual(result["probes"][0]["endpointId"], "db")
        for bindings in self.machine.spec["bindings"].values():
            frame_spec.validate_networks(bindings, result["networks"])
        saved = self.fixture.snapshot()
        for request in (None, plan):
            again = self.cli(request)
            self.assertEqual(again["status"], "UNCHANGED")
            self.assertEqual(again["previousReceiptSha256"], sha(result))
        self.assertEqual(saved, self.fixture.snapshot())
        self.assertEqual(plan["before"]["pending"], self.machine.actions)

    def test_wrong_host_no_review_reused_job_or_revocation(self):
        with self.assertRaisesRegex(ValueError, "PROMOTION_SCOPE"):
            self.cli(host="edge")
        plan = self.cli()
        with self.assertRaisesRegex(ValueError, owner.REVIEW):
            self.cli(plan)
        self.approve(plan, job=21)
        with self.assertRaisesRegex(ValueError, owner.REVIEW):
            self.cli(plan)
        self.approve(plan)
        doc = json.loads(self.mandate.read_bytes())
        self.write(self.mandate.name, dict(doc, decision="REVOKED"))
        with self.assertRaisesRegex(ValueError, promotion.MANDATE):
            self.cli(plan)
        self.assertFalse(self.machine.actions)

    def test_gateway_network_drift_under_lock(self):
        plan = self.cli()
        self.approve(plan)

        @contextmanager
        def drift(**kwargs):
            self.assertTrue(kwargs["nonblocking"])
            self.machine.live["interfaces"]["out"]["index"] += 1
            yield

        self.fixture.lock.side_effect = drift
        with self.assertRaisesRegex(ValueError, owner.DRIFT):
            self.cli(plan)
        self.assertEqual(self.machine.actions, [])
        self.assertFalse(list(self.journal.glob("site-networks-*")))

    def test_disconnected_observer_cannot_shadow_remote_dns_or_planned_names(self):
        spec = self.machine.spec
        key, = spec["networks"]
        doc, = self.machine.live["containers"]
        alias = next(b[key]["aliases"][0] for b in spec["bindings"].values() if b[key]["aliases"])
        for name, code in ((spec["peers"]["db"]["dns"], "FLOW_DNS"),
                           (alias, "ALIAS_UNAVAILABLE"),
                           (next(iter(spec["containerNames"].values())), "ALIAS_UNAVAILABLE")):
            doc["name"] = name.upper() + "."
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, code):
                self.cli()
            self.assertFalse(self.machine.actions)
            self.assertFalse(list(self.journal.glob("site-networks-*")))
        doc.update(name="other", hostname=spec["peers"]["db"]["dns"])
        with self.assertRaisesRegex(ValueError, "FLOW_DNS"):
            self.cli()
        self.assertFalse(self.machine.actions)

    def test_pending_observer_conflicts_with_existing_endpoint_alias(self):
        key, = self.machine.spec["networks"]
        observer, = self.machine.live["containers"]
        self.machine.create(["network", key], self.machine.spec)
        _, member = self.machine.attach(key, alias=observer["name"].upper() + ".",
                                        ip=str(ip_network(self.machine.spec["subnets"][key])[91]))
        foreign, = self.machine.live["containers"]
        foreign["id"] = sha("foreign")
        foreign["name"] = member["Name"] = "foreign"
        self.machine.live["networks"][key]["Containers"] = {foreign["id"]: member}
        self.machine.live["containers"].append(observer)
        self.machine.actions.clear()
        with self.assertRaisesRegex(ValueError, "ALIAS_UNAVAILABLE"):
            self.cli()
        self.assertFalse(self.machine.actions)

    def test_readback_identity_drift_after_success(self):
        plan = self.cli()
        self.approve(plan)
        self.cli(plan)
        net, = self.machine.live["networks"].values()
        net["Id"] = sha("replacement")
        self.machine.live["containers"][0]["networks"][net["Name"]]["NetworkID"] = net["Id"]
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli()
        self.assertEqual(self.machine.actions, plan["before"]["pending"])

    def test_interruption_after_effect_reconciles_with_new_review(self):
        plan = self.cli()
        self.approve(plan)
        self.machine.failure = "network"
        with self.assertRaisesRegex(ValueError, owner.RECONCILE) as exc:
            self.cli(plan)
        self.assertNotIn("SYNTHETIC_PRIVATE_INPUT", str(exc.exception))
        self.assertEqual(len(self.machine.actions), 1)
        result = json.loads(owner.journal_path(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        for request in (None, plan):
            with self.assertRaisesRegex(ValueError, owner.RECONCILE):
                self.cli(request)
        digest = plan["planSha256"]
        self.machine.failure = None
        resume = self.cli(resume=digest)
        self.assertEqual(resume["previousReceiptSha256"], sha(result))
        with self.assertRaisesRegex(ValueError, owner.REVIEW):
            self.cli(resume, resume=digest)
        self.approve(resume)
        ready = self.cli(resume, resume=digest)
        self.assertEqual(ready["resume_plan"], digest)
        self.assertEqual(self.cli(resume, resume=digest)["status"], "UNCHANGED")
        self.assertEqual(self.cli()["status"], "UNCHANGED")
        self.assertEqual(self.machine.actions, plan["before"]["pending"])

    def test_process_loss_without_result_keeps_each_effect_once(self):
        plan = self.cli()
        self.approve(plan)
        self.machine.failure = "directory"
        original = Path.open

        def abrupt_exit(path, *args, **kwargs):
            if path == owner.journal_path(self.journal, 1, "result") and args == ("xb",):
                raise OSError()
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", abrupt_exit), self.assertRaises(ValueError):
            self.cli(plan)
        self.assertFalse(owner.journal_path(self.journal, 1, "result").exists())
        self.machine.failure = None
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli()
        old = plan["planSha256"]
        resume = self.cli(resume=old)
        self.assertIn("previousIntentSha256", resume)
        self.approve(resume)
        self.assertEqual(self.cli(resume, resume=old)["status"], "READY")
        self.assertEqual(self.machine.actions, plan["before"]["pending"])

    def test_conflicting_create_requires_specific_decision_and_review(self):
        self.check_conflicting_create("")

    def test_warning_cannot_hide_conflicting_create(self):
        self.check_conflicting_create("SYNTHETIC_PRIVATE_INPUT")

    def test_warning_with_matching_identity_still_stops_apply(self):
        plan = self.cli()
        self.approve(plan)
        create = self.machine.create

        def warn(action, spec):
            return dict(create(action, spec), Warning="SYNTHETIC_PRIVATE_INPUT")

        with patch.object(self.machine, "create", side_effect=warn), self.assertRaisesRegex(
                ValueError, owner.RECONCILE):
            self.cli(plan)
        result = json.loads(owner.journal_path(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        effect = result["lastEffect"]
        self.assertEqual(effect["returned"], effect["observed"])
        self.assertEqual(len(self.machine.actions), 1)

    def test_incomplete_volume_reply_is_recorded_before_validation(self):
        plan = self.cli()
        self.approve(plan)
        create = self.machine.create
        adapter = owner.Linux.__new__(owner.Linux)
        adapter.engine = Mock()
        adapter.engine.api.return_value = {"Name": "catalog", "Mountpoint": "/fixture/different"}

        def incomplete(action, spec):
            result = create(action, spec)
            return adapter.create(action, spec) if action[0] == "volume" else result

        with patch.object(self.machine, "create", side_effect=incomplete), self.assertRaisesRegex(
                ValueError, owner.RECONCILE):
            self.cli(plan)
        result = json.loads(owner.journal_path(self.journal, 1, "result").read_bytes())
        effect = result["lastEffect"]
        self.assertEqual(effect["returned"], dict(adapter.engine.api.return_value, Driver=None, CreatedAt=None))
        self.assertEqual(effect["observed"], owner.volume_id(self.machine.live["volumes"][0]))
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli(resume=plan["planSha256"])

    def check_conflicting_create(self, warning):
        plan = self.cli()
        self.approve(plan)
        create = self.machine.create
        returned = sha("different")
        adapter = owner.Linux.__new__(owner.Linux)
        adapter.engine = Mock()
        adapter.engine.api.return_value = {"Id": returned, "Warning": warning}

        def conflict(action, spec):
            create(action, spec)
            return adapter.create(action, spec)

        with patch.object(self.machine, "create", side_effect=conflict), self.assertRaisesRegex(
                ValueError, owner.RECONCILE):
            self.cli(plan)
        result = json.loads(owner.journal_path(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        observed = next(iter(self.machine.live["networks"].values()))["Id"]
        self.assertEqual(result["lastEffect"]["returned"], returned)
        self.assertEqual(result["lastEffect"]["observed"], observed)
        self.assertNotIn("SYNTHETIC_PRIVATE_INPUT", json.dumps(result))
        marker = json.loads(owner.journal_path(self.journal, 1, "returned-00000000").read_bytes())
        self.assertEqual(marker["returned"], returned)
        original = plan["planSha256"]
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli(resume=original)
        name = "a2-reconcile-" + result["intentSha256"] + ".json"
        decision = {"contract": "ouf.site-networks-reconciliation.v1", "decision": "ACCEPT_OBSERVED",
                    "hostId": "core", "planSha256": original, "effect": result["lastEffect"],
                    "receiptSha256": sha(result)}
        self.write(name, dict(decision, receiptSha256=sha("other")))
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli(resume=original)
        self.write(name, decision)
        resume = self.cli(resume=original)
        self.assertEqual(resume["reconciliation"], decision)
        with self.assertRaisesRegex(ValueError, owner.REVIEW):
            self.cli(resume, resume=original)
        self.approve(resume)
        self.assertEqual(self.cli(resume, resume=original)["status"], "READY")
        self.assertEqual(self.cli()["status"], "UNCHANGED")
        self.assertEqual(self.machine.actions, plan["before"]["pending"])

    def test_independent_seal_rejects_rewritten_or_missing_tail(self):
        plan = self.cli()
        self.approve(plan)
        result = self.cli(plan)
        path = owner.journal_path(self.journal, 1, "result")
        seal = owner.seal_path(self.fixture.inst.ROOT, 1)
        self.assertNotEqual(seal.parent, self.journal)
        self.assertEqual(json.loads(seal.read_bytes()), bootstrap.closure(1, sha(result)))
        self.write(path.name, dict(result, durationMs=result["durationMs"] + 1))
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli()
        self.write(path.name, result)
        seal.rename(seal.with_name("saved"))
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli()
        seal.with_name("saved").rename(seal)
        for entry in self.journal.glob("site-networks-*"):
            entry.rename(entry.with_name("saved-" + entry.name))
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli()

    def test_lost_result_does_not_erase_returned_identity(self):
        plan = self.cli()
        self.approve(plan)
        create, native = self.machine.create, Path.open

        def wrong_id(action, spec):
            create(action, spec)
            return {"Id": sha("other network")}

        def interrupt(path, *args, **kwargs):
            if path == owner.journal_path(self.journal, 1, "result") and args == ("xb",):
                raise OSError()
            return native(path, *args, **kwargs)

        with patch.object(self.machine, "create", side_effect=wrong_id), patch.object(
                Path, "open", interrupt), self.assertRaises(ValueError):
            self.cli(plan)
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli(resume=plan["planSha256"])
        self.assertEqual(len(self.machine.actions), 1)

    def test_unobserved_effect_never_replayed(self):
        plan = self.cli()
        self.approve(plan)
        with patch.object(self.machine, "create", side_effect=OSError()), self.assertRaises(ValueError):
            self.cli(plan)
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli(resume=plan["planSha256"])
        self.assertFalse(self.machine.actions)

    def test_revocation_during_second_probe_prevents_intent(self):
        plan = self.cli()
        self.approve(plan)
        native = self.machine.route

        def revoke(*args):
            doc = json.loads(self.mandate.read_bytes())
            self.write(self.mandate.name, dict(doc, decision="REVOKED"))
            return native(*args)

        with patch.object(self.machine, "route", side_effect=revoke), self.assertRaisesRegex(
                ValueError, promotion.MANDATE):
            self.cli(plan)
        self.assertEqual(self.machine.actions, [])
        self.assertFalse(list(self.journal.glob("site-networks-*")))

    def test_damaged_journal_blocks(self):
        plan = self.cli()
        self.approve(plan)
        self.cli(plan)
        owner.journal_path(self.journal, 1, "effect-00000000").write_bytes(b"{")
        with self.assertRaisesRegex(ValueError, owner.RECONCILE):
            self.cli()


class LocalAdapter(unittest.TestCase):
    def test_scoped_connect_and_namespace_readback(self):
        spec = compile_site(v2(), "edge")
        key, = spec["networks"]
        gateway = spec["peers"]["gateway"]
        machine = Machine(spec)
        machine.prepare()
        endpoint, _ = machine.attach(key)
        cid = sha("other")
        observer = {"cid": cid, "ipv4": endpoint["IPAddress"], "connect": True}
        owner.bind_observers(spec, {key: observer})
        adapter = owner.Linux.__new__(owner.Linux)
        adapter.engine = Mock()
        adapter.network_ids = {key: endpoint["NetworkID"]}
        adapter.create(["observer", key], spec)
        adapter.engine.api.assert_called_once_with("POST", "/networks/" + endpoint["NetworkID"] + "/connect",
            {"Container": cid, "EndpointConfig": {"IPAMConfig": {"IPv4Address": observer["ipv4"]}}})
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp).resolve() / cid / "resolv.conf"
            config.parent.mkdir()
            resolver = str(IPv4Address(bytes((127, 0, 0, 11))))
            config.write_text(f"nameserver {resolver}\n", encoding="ascii")
            doc = {"Id": cid, "ResolvConfPath": str(config), "HostConfig": {},
                   "State": {"Running": True, "Pid": 42}, "NetworkSettings": {
                       "Networks": {key: endpoint}, "SandboxID": sha("sandbox"), "SandboxKey": str(config)}}
            adapter.engine.inspect.return_value = doc
            addresses = {gateway["address"]}
            links = [{"link_index": 100, "ifindex": 2, "ifname": "eth1",
                      "addr_info": [{"local": observer["ipv4"]}]}]
            native = os.stat

            def metadata(path, *args, **kwargs):
                return native(tmp if path == "/proc/self/ns/net" else path, *args, **kwargs)

            with patch.object(os, "stat", side_effect=metadata), patch.object(os, "open", return_value=19), \
                    patch.object(os, "fstat", return_value=config.stat()), patch.object(os, "close"), \
                    patch.object(owner.subprocess, "check_output", return_value=c4_bytes(links)), \
                    patch.object(owner.subprocess, "run") as tcp, \
                    patch.object(owner, "docker_dns", return_value=addresses) as query:
                args = (gateway, key, endpoint["NetworkID"], observer)
                self.assertEqual(adapter.probe_network(*args), (100, 2))
                query.assert_called_once_with(19, resolver, gateway["dns"])
                command, = tcp.call_args.args
                self.assertEqual(command[:3], ["/usr/bin/nsenter", "--net=/proc/self/fd/19", "/usr/bin/python3"])
                self.assertEqual(command[-4:], ["eth1", observer["ipv4"], gateway["address"], str(gateway["port"])])
                self.assertEqual(tcp.call_args.kwargs["pass_fds"], (19,))
                self.assertTrue(tcp.call_args.kwargs["check"])
                query.return_value = {machine.source}
                with self.assertRaisesRegex(ValueError, "FLOW_DNS"):
                    adapter.probe_network(*args)
                tcp.assert_called_once()
                query.return_value = addresses
                changed = deepcopy(doc)
                changed["NetworkSettings"]["Networks"][key]["EndpointID"] = sha("replaced")
                adapter.engine.inspect.side_effect = [doc, changed]
                with self.assertRaisesRegex(ValueError, owner.INVENTORY):
                    adapter.probe_network(*args)

                # The host has a working route to all peers. Only the Gateway
                # is unreachable via the observer's network namespace.
                adapter.engine.inspect.side_effect = None
                machine.live["containers"][0].update(running=True, dns=None)
                bridge = spec["networks"][key]["Options"]["com.docker.network.bridge.name"]
                machine.live["interfaces"]["pair"] = {"index": 100, "peer": 2, "master": bridge, "addresses": []}
                query.side_effect = lambda fd, dns, name: {
                    p["address"] for p in spec["peers"].values() if p["dns"] == name}

                def unreachable(command, **kwargs):
                    if command[-2:] == [gateway["address"], str(gateway["port"])]:
                        raise owner.subprocess.CalledProcessError(1, command)

                tcp.side_effect = unreachable
                with patch.object(machine, "probe_network", adapter.probe_network), \
                        self.assertRaisesRegex(ValueError, "FLOW_ROUTE"):
                    owner.observe(spec, machine)

    def test_namespace_tcp_socket_is_bound_to_source_and_device(self):
        peer = compile_site(v2(), "edge")["peers"]["gateway"]
        source = str(IPv4Address(bytes((192, 0, 2, 8))))
        target = (peer["address"], peer["port"])
        with patch.object(owner.socket, "socket") as factory, \
                patch.object(owner.socket, "SO_BINDTODEVICE", 25, create=True), \
                patch.object(sys, "argv", ["-c", "eth1", source, target[0], str(target[1])]):
            probe = factory.return_value.__enter__.return_value
            probe.getpeername.return_value = target
            probe.getsockname.return_value = (source, 12345)
            exec(owner.TCP_PROBE, {})
            probe.setsockopt.assert_called_once_with(owner.socket.SOL_SOCKET, 25, b"eth1\0")
            probe.bind.assert_called_once_with((source, 0))
            probe.connect.assert_called_once_with(target)

    def test_namespace_queries_both_families_and_rejects_failure(self):
        spec = compile_site(v2(), "edge")
        peer = spec["peers"]["gateway"]
        ip = peer["address"]
        resolver = str(IPv4Address(bytes((127, 0, 0, 11))))
        header = b";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        answer = header + f"{peer['dns']}. 10 IN A {ip}\n".encode()
        with patch.object(owner.subprocess, "check_output", side_effect=[answer, header]) as run:
            self.assertEqual(owner.docker_dns(19, resolver, peer["dns"]), {ip})
        self.assertEqual(run.call_count, 2)
        for call, kind in zip(run.call_args_list, ("A", "AAAA")):
            args, = call.args
            self.assertEqual(args[:3], ["/usr/bin/nsenter", "--net=/proc/self/fd/19", "/usr/bin/dig"])
            self.assertIn("@" + resolver, args)
            self.assertEqual(args[-4:], ["-t", kind, "-q", peer["dns"] + "."])
            self.assertEqual(call.kwargs["pass_fds"], (19,))
        with patch.object(owner.subprocess, "check_output", side_effect=[answer, b";; status: SERVFAIL,"]), \
                self.assertRaisesRegex(ValueError, "FLOW_DNS"):
            owner.docker_dns(19, resolver, peer["dns"])

    def test_network_summary_cross_checks_names_and_addresses(self):
        spec = compile_site(v2(), "edge")
        key, = spec["networks"]
        machine = Machine(spec)
        machine.prepare()
        endpoint, _ = machine.attach(key)
        for change in ({"NetworkID": sha("different")}, {"EndpointID": sha("different")},
                       {"IPAddress": machine.source}, {"Aliases": ["extra"]}, {"DNSNames": ["extra"]}):
            with self.subTest(field=next(iter(change))), self.assertRaisesRegex(ValueError, owner.INVENTORY):
                owner.check_summary({key: dict(endpoint, **change)}, {key: endpoint})
        owner.check_summary({key: dict(endpoint, Aliases=["OTHER."])}, {key: endpoint})

    def test_effective_tcp_publications_without_userspace_listener(self):
        spec = compile_site(v1(ipv6=False))
        address, port = spec["listeners"]["gateway"]
        adapter = owner.Linux.__new__(owner.Linux)
        adapter.identity, adapter.engine = [1, 2], Mock()
        row = {"Id": sha("other")}
        doc = {**row, "Name": "/other", "Mounts": [], "State": {"Running": True},
               "NetworkSettings": {"Networks": {}, "Ports": {}},
               "HostConfig": {"PublishAllPorts": True, "PortBindings": {}}}
        adapter.engine.inspect.return_value = doc
        for source in ("Ports", "PortBindings", "summary"):
            for ip in (address, "", str(IPv4Address(0)), "::", "::ffff:" + address):
                entry = {f"{port}/tcp": [{"HostIp": ip, "HostPort": str(port)}]}
                doc["NetworkSettings"]["Ports"] = entry if source == "Ports" else {}
                doc["HostConfig"]["PortBindings"] = entry if source == "PortBindings" else {}
                row["Ports"] = [{"IP": ip, "Type": "tcp", "PublicPort": port}] if source == "summary" else []
                adapter.engine.api.side_effect = [[], [row], {"Volumes": None, "Warnings": None}]
                with self.subTest(source=source, ip=ip), patch.object(owner, "ip_json", return_value=[]), \
                        patch.object(owner, "listening_ports", return_value=[]), self.assertRaisesRegex(
                            ValueError, "PORT_OCCUPIED"):
                    owner.observe(spec, adapter)
        self.assertEqual(list(owner.published_ports({f"{port}/udp": entry[f"{port}/tcp"]}, assigned=True)), [])

    def test_linux_engine_inventory_and_closed_create_requests(self):
        spec = compile_site(v1(ipv6=False))
        machine = Machine(spec)
        adapter = owner.Linux.__new__(owner.Linux)
        adapter.identity = machine.live["socket"]
        adapter.engine = Mock()
        adapter.engine.api.side_effect = [[], [], {"Volumes": None, "Warnings": None}]
        rows = [{"ifname": "fixture", "ifindex": 1, "addr_info": []}]
        with patch.object(owner, "ip_json", side_effect=[rows, []]), patch.object(
                owner, "listening_ports", return_value=[]), patch.object(
                adapter, "read_directory", return_value=None):
            state, _ = owner.observe(spec, adapter)
        key, = spec["networks"]
        self.assertEqual(state["pending"][0], ["network", key])
        self.assertTrue(all(call.args[0] == "GET" for call in adapter.engine.api.call_args_list))
        machine.prepare()
        adapter.engine.api.side_effect = [{"Id": sha("created")}, machine.live["volumes"][0]]
        self.assertEqual(adapter.create(["network", key], spec), {"Id": sha("created")})
        adapter.engine.api.assert_called_with("POST", "/networks/create",
            dict(spec["networks"][key], CheckDuplicate=True))
        adapter.create(["volume", "catalog"], spec)
        adapter.engine.api.assert_called_with("POST", "/volumes/create", spec["volumes"]["catalog"]["engine"])

    def test_linux_port_table_parser(self):
        header = "sl local_address rem_address st"
        listener = "0: " + bytes(4).hex() + ":1234 0:0 0A"
        with patch.object(Path, "read_text", side_effect=[header + chr(10) + listener, header]):
            self.assertEqual(owner.listening_ports(), [[str(IPv4Address(0)), 0x1234]])

    def test_link_in_ancestor_stops_before_mkdir_or_chown(self):
        def link(part, flags, dir_fd):
            self.assertTrue(flags & os.O_NOFOLLOW)
            raise OSError()

        with patch.object(os, "O_NOFOLLOW", 8, create=True), patch.object(os, "O_DIRECTORY", 4, create=True), \
                patch.object(os, "open", side_effect=link), patch.object(os, "mkdir") as mkdir, \
                patch.object(os, "fchown", create=True) as chown, self.assertRaises(OSError):
            owner.directory("/fixture/link/outside", None, create=True)
        mkdir.assert_not_called()
        chown.assert_not_called()

    def test_policy_paths_bound_to_seed(self):
        site = v1(ipv6=False)
        with self.assertRaisesRegex(ValueError, owner.DRIFT):
            owner.check_paths(site, {"hostId": "core", "paths": {"journal": "/fixture/other"}})

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX directory descriptors")
    def test_real_directory_fds_no_follow_or_repair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            policy = {"uid": os.getuid(), "gid": os.getgid(), "mode": 0o750}
            # Only the parent trust boundary is simulated for an unprivileged temp tree.
            @contextmanager
            def sandbox_parent(path):
                fd = os.open(root, os.O_DIRECTORY)
                try:
                    yield fd
                finally:
                    os.close(fd)
            with patch.object(owner, "parent_fd", sandbox_parent):
                path = root / "volume"
                facts = owner.directory(str(path), policy, create=True)
                self.assertEqual(facts["ino"], path.stat().st_ino)
                with self.assertRaises(ValueError):
                    owner.directory(str(path), dict(policy, mode=0o700))
                self.assertEqual(path.stat().st_mode & 0o777, 0o750)
                (root / "link").symlink_to(root.parent, target_is_directory=True)
                with self.assertRaises(OSError):
                    owner.directory(str(root / "link"), policy)

