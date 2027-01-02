"""Synthetic network frames. No daemon, sockets, credentials or subprocesses."""
import ipaddress
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.collaudo import storage_network as network
from tools.module_release import contract, frame, frame_spec, instance
from tools.site_profile import d213
from tools.storage import generation


class Network(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(subnet="10.8.0.0/24", networkId="b"*64, ip="10.8.0.61",
                        master=19332, volume=18082, filer=18882, renewal=dict(network="files",
                        port=9002, host="s3.test", clients=dict(udp={}, onboarding={})))
        services = {r: dict(name="test-"+r) for r in ("storage", "udp", "onboarding", "ingestion", "mcp",
                    "semantic", "gateway", "etcd", "postgres", "iam", "udp-acquisition-reader")}
        services["storage"].update(network="files", networkId="b"*64)
        self.batch = dict(recovery=dict(services=services), instance=dict(network="apps"))
        self.frames, self.members = {}, {}
        self.clients = set()
        for pid, (role, spec) in enumerate(services.items(), 100):
            cid, name = str(pid), spec["name"]
            nets = {} if role == "storage" else {"apps": {}}
            if role in ("storage", "udp", "onboarding"):
                ip, alias = "10.8.0.61", "s3.test"
                if role != "storage":
                    self.clients.add(pid)
                    ip, alias = d213.storage_endpoint(self.cfg, role, name)["ipv4"], name
                nets["files"] = dict(NetworkID="b"*64, IPAddress=ip, IPAMConfig=dict(IPv4Address=ip), Aliases=[alias])
                self.members[cid] = dict(Name=name)
            self.frames[role] = [cid, pid, "time", nets, {}, False, {}]
        self.bridge = ["b"*64, "bridge", True, False, [dict(Subnet=self.cfg["subnet"])], self.members]
        self.extra = {}
        self.sockets = {("tcp", ipaddress.ip_address("127.0.0.1"), p) for p in (19332, 18082, 18882)}
        self.sockets.add(("tcp", ipaddress.ip_address("10.8.0.61"), 9002))
        self.src = SimpleNamespace(batch=self.batch, site=dict(postgres=dict(network="apps"), dockerSocket="local"),
            listeners=lambda role:self.sockets, identifiers=lambda:{cid.encode() for cid in {*self.members, *self.extra}},
            service=lambda role,*args:json.dumps(self.frames[role]))
        self.enterContext(patch.object(network.runtime, "docker", side_effect=lambda inv,*args:
                               json.dumps(self.bridge if args[0]=="network" else self.extra[args[-1]])))
        self.probe = self.enterContext(patch.object(network, "connect",
            side_effect=lambda pid,*args:[pid in self.clients, False, False, False]))

    def check(self):
        return network.check(self.src, self.cfg)

    def test_allowed_and_refused_from_every_namespace(self):
        self.assertTrue(self.check())
        self.assertEqual(self.probe.call_count, len(self.frames)-1)
        for violation in ("udp", "mcp", "ingestion", "udp-acquisition-reader"):
            self.clients.symmetric_difference_update([self.frames[violation][1]])
            self.assertFalse(self.check())
            self.clients.symmetric_difference_update([self.frames[violation][1]])
        self.probe.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.check()

    def test_silence_is_a_refusal_only_for_who_must_not_enter(self):
        answers = lambda silent: lambda pid,*args: ([None]*4 if pid in silent else [pid in self.clients, False, False, False])
        self.probe.side_effect = answers({self.frames["mcp"][1]})
        self.assertTrue(self.check())
        # A client that gets no answer proves nothing: read again later.
        self.probe.side_effect = answers({self.frames["udp"][1]})
        with self.assertRaises(TimeoutError):
            self.check()

    def test_probe_tells_silence_from_an_answer(self):
        import errno, io
        from contextlib import redirect_stdout
        codes = [0, errno.ECONNREFUSED, errno.EAGAIN, errno.ETIMEDOUT, errno.ENETUNREACH]
        with patch("socket.socket") as socket, patch("sys.argv", ["probe", "192.0.2.1", *"12345"]), \
                redirect_stdout(io.StringIO()) as out:
            socket.return_value.__enter__.return_value.connect_ex.side_effect = codes
            exec(network.PROBE, {})
            self.assertEqual(json.loads(out.getvalue()), [True, False, None, None, False])
            socket.return_value.__enter__.return_value.connect_ex.side_effect = [errno.EACCES]
            with self.assertRaises(SystemExit) as caught:
                exec(network.PROBE, {})
            self.assertEqual(caught.exception.code, 75)

    def test_only_declared_public_bindings_are_allowed(self):
        from scripts.a5.tls_pubblico import firewall
        self.src.site["recovery"] = dict(caddy=dict(name="test-caddy"))
        self.batch["recovery"]["services"]["caddy"] = dict(name="test-caddy")
        ports = firewall("192.0.2.1")
        self.src.ingress = lambda role: SimpleNamespace(address="192.0.2.1")
        row = self.frames["caddy"] = ["edge", 200, "time", {"apps": {}, "edge": {}}, ports, False, ports]
        self.assertTrue(self.check())
        self.clients.add(200)
        self.assertFalse(self.check())
        self.clients.remove(200)
        for index, value in ((3, {"files": {}}), (4, {}), (5, True), (6, firewall("192.0.2.2")),
                             (6, dict(ports, **{"9002/tcp": ports["80/tcp"]}))):
            with self.subTest(index=index):
                self.frames["caddy"] = row.copy()
                self.frames["caddy"][index] = value
                self.assertFalse(self.check())

    def test_members_ports_and_loopback(self):
        for mapping, change in [(self.members, {"x":dict(Name="other")}), (self.extra, {"stopped":{"files":{}}}),
                                (self.frames["storage"][3], {"apps":{}}), (self.frames["udp"][4], {"9002/tcp":[{}]}),
                                (self.frames["onboarding"][3]["files"], {"NetworkID":"c"*64})]:
            with patch.dict(mapping, change):
                self.assertFalse(self.check())
        self.sockets.add(("tcp", ipaddress.ip_address("0.0.0.0"), 19332))
        self.assertFalse(self.check())

    def test_network_identity_and_replacement(self):
        receipt = dict(networkId="a"*64)
        p = dict(module="udp", networks=dict(apps=dict(ipv4="10.7.0.20", aliases=["test-udp"]),
                                            files=d213.storage_endpoint(self.cfg, "udp", "test-udp")))
        ids = contract.install_networks(self.batch, p, receipt)
        self.assertEqual(ids, dict(apps=dict(NetworkID="a"*64), files=dict(NetworkID="b"*64)))
        for invalid in (dict(p, module="ingestion"), dict(p, networks={"apps":{}})):
            with self.assertRaises(contract.Held):
                contract.install_networks(self.batch, invalid, receipt)
        endpoints = frame_spec.validate_networks(p["networks"], {k:dict(v, ips=[], aliases=[]) for k,v in ids.items()})
        live = {k:dict(v, **ids[k], IPAddress=v["IPAMConfig"]["IPv4Address"]) for k,v in endpoints.items()}
        old = dict(Config={}, HostConfig=dict(NetworkMode="apps"), NetworkSettings=dict(Networks=live))
        request = frame.request(old, "image")
        self.assertEqual(request["NetworkingConfig"]["EndpointsConfig"], endpoints)

    def test_reader_and_iam_roles_are_address_specific(self):
        pairs = dict(udp=["data", "app"], iam=["identity", "kc"])
        clients = dict(udp="10.1.0.25", evidence_udp="10.1.0.44", iam="10.1.0.13")
        profile = dict(databaseRoles=pairs, databaseClients=clients, subnet="10.1.0.0/24")
        text = instance.hba_rules(profile)
        self.assertIn('"identity" "kc" 10.1.0.13/32', text)
        self.assertIn('"data" "evidence_udp" 10.1.0.44/32', text)
        self.assertIn('"data" "app" 10.1.0.25/32', text)
        self.assertNotIn("/24", text)
        with patch.dict(clients, iam=clients["udp"]), self.assertRaises(contract.Held):
            instance.hba_rules(profile)

    def test_command(self):
        cfg = dict(self.cfg, dataTarget="/data", tmpTarget="/tmp", volumeMB=32, maxVolumes=128)
        cmd = generation.command(cfg, dict(destination="/config", tlsDir="tls"), 9002)
        self.assertIn("-ip.bind=127.0.0.1", cmd)
        self.assertEqual(cmd[4:7], ["10.8.0.61", "9002", "/tmp"])
        self.assertIn("-s3.port=9002", cmd)
        self.assertIn('-container-ip 127.0.0.1 -container-port "$port"', cmd[2])
        self.assertNotIn("0.0.0.0", " ".join(cmd))
