"""Synthetic target, DNS wire and site settings. No system probes."""
from io import BytesIO
from pathlib import PurePosixPath
import struct
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts.a5.machine import seed
from tools.platform_restart import register
from tools.site_profile import endpoints


class Clock(unittest.TestCase):
    def test_event(self):
        self.assertEqual(register.event_time({"eventAt": "2026-01-02T03:04:05+01:00"}),
                         ("2026-01-02T02:04:05+00:00", "eventAt"))
        for raw in (None, "2026-01-01", "bad", 10, "2026-01-01T10:00:00"):
            self.assertEqual(register.event_time({"utc": raw})[0], register.UNAVAILABLE)


class DNS(unittest.TestCase):
    def test_closed_link_and_declared_names(self):
        seen = []

        def exchange(server, query, until, tcp=False):
            seen.append((server[1][0], query[12:-4], tcp))
            flags = 0x8180 if tcp else 0x8380
            answer = bytes.fromhex("c00c00010001000000200004c0000201") if tcp else b""
            return query[:2]+struct.pack("!5H", flags, 1, int(tcp), 0, 0)+query[12:]+answer

        def run(*args, **kw):
            if args[0] == "ip":
                return b'[{"addr_info":[{"local":"192.0.2.1"}]}]'
            self.assertEqual(args, ("resolvectl", "dns", "eth0"))
            return b"Link (eth0): 192.0.2.53"

        cfg = dict(dnsName="host.test", domain="api.test", iamHost="iam.test")
        with patch.object(seed, "run", run), patch.object(seed, "dns_exchange", exchange), \
                patch.object(seed.socket, "getaddrinfo", side_effect=AssertionError):
            seed.site_dns(cfg, "192.0.2.1", "eth0")
            for address in ("192.0.2.2", "192.0.2.3"):
                with self.assertRaises(seed.Held):
                    seed.site_dns(cfg, address, "eth0")
        self.assertEqual([x[1] for x in seen[:6:2]], [
            bytes([len(label)])+label+b"\x04test\0" for label in (b"host", b"api", b"iam")])
        self.assertTrue(all(x[0] == "192.0.2.53" for x in seen))

    def test_downloads_only_when_declared(self):
        def answer(server, query, deadline, tcp=False):
            name = b"\x03cdn\x04test\0"
            alias = bytes.fromhex("c00c0005000100000020")+struct.pack("!H", len(name))+name
            record = name + bytes.fromhex("00010001000000200004c0000201")
            return query[:2]+struct.pack("!5H", 0x8180, 1, 2, 0, 0)+query[12:]+alias+record

        with patch.object(seed, "dns_servers", return_value=[None]), \
                patch.object(seed, "dns_exchange", answer):
            seed.check_dns("repo.test", None, "eth0", 2)
            with self.assertRaises(seed.Held):
                seed.check_dns("repo.test", "192.0.2.1", "eth0", 2)

    def test_bad_wire_never_passes(self):
        query = bytes.fromhex("01020100000100000000000004686f73740000010001")
        wire = bytes.fromhex("010281800001000100000000")+query[12:]
        record = bytes.fromhex("c00c00010001000000200004c0000201")
        for raw in (wire, wire+record+b"x", wire+record[:-1], wire+b"\xc0\xff"+record[2:],
                    b"xx"+wire[2:]+record, wire+record[:4]+b"xx"+record[6:]):
            with self.assertRaises(seed.Held):
                seed.dns_answers(raw, query, [b"host"])

    def test_local_cache(self):
        for resolver in ("127.0.0.53", "192.0.2.1"):
            with patch.object(seed, "run", side_effect=[("Link: "+resolver).encode(),
                              b'[{"addr_info":[{"local":"192.0.2.1"}]}]']), \
                    patch.object(seed.socket, "socket", side_effect=AssertionError), self.assertRaises(seed.Held):
                seed.site_dns({"dnsName":"host.test"}, "192.0.2.1", "eth0")


class Capacity(unittest.TestCase):
    def test_executor_carries_capacity_module(self):
        import runpy
        sources = runpy.run_path("scripts/install-ouf-a2.py")["library_sources"]
        for ordinary in (True, False):
            self.assertIn("module_release/pg_capacity.py", dict(sources(ordinary=ordinary)))

    def test_database_enforces_module_budgets(self):
        from tools.module_release import bootstrap, pg_capacity
        peer = dict(sourceCid=None, databaseRoles={"iam": ["db", "role"]})
        for module, limit in pg_capacity.CONNECTIONS.items():
            if not module.startswith("evidence_"):
                query = bootstrap.preparation(dict(module=module), peer)
                self.assertIn(f"CONNECTION LIMIT {limit} ", query)
        self.assertEqual(bootstrap.preparation({}, {"sourceCid":"existing"}), bootstrap.PREPARE)

    def test_machines(self):
        from tools.module_release import pg_capacity as pg
        for size, cpus, quota in [(4096, 2, 1024), (16384, 4, 4096), (65536, 16, 16384)]:
            plan = pg.plan(size, cpus)
            self.assertEqual(plan["values"]["memoryMiB"], quota)
            self.assertEqual(plan["values"]["sharedBuffersMiB"], quota//4)
            self.assertEqual(plan["values"]["maxConnections"], sum(plan["connections"].values()) + max(8, 2*cpus))

    def test_query_checks_active_values_and_pending_restart(self):
        from tools.module_release import pg_capacity as pg, instance
        from tools.module_release.contract import Held
        profile = dict(pg.plan(16384, 4)["values"], dockerSocket="/fixture")
        with patch.object(instance.subprocess, "run") as sql:
            sql.return_value.returncode = 0
            sql.return_value.stdout = str(len(pg.settings(profile))).encode()
            instance.verify_settings(profile, "fake")
            query = sql.call_args.kwargs["input"]
            for key in pg.settings(profile):
                self.assertIn(key.encode(), query)
            self.assertIn(b"pending_restart", query)
            self.assertIn(b"READ ONLY", query)
            sql.return_value.stdout = b"0"
            with self.assertRaises(Held):
                instance.verify_settings(profile, "fake")

    def test_cgroup(self):
        from tools.site_profile import postgres
        files = {"/proc/self/cgroup": "0::/site/leaf",
                 "/sys/fs/cgroup/site/memory.max": str(1024 << 20),
                 "/sys/fs/cgroup/site/leaf/memory.max": "max",
                 "/sys/fs/cgroup/site/leaf/cpu.max": "200000 100000"}
        with patch.object(postgres, "Path", PurePosixPath), \
                patch.object(postgres.os, "sysconf", create=True, side_effect=[1 << 24, 4096]), \
                patch.object(postgres.os, "sched_getaffinity", create=True, return_value=set(range(8))), \
                patch.object(postgres.Path, "read_text", lambda p: files[str(p)], create=True), \
                patch.object(postgres.Path, "exists", lambda p: str(p) in files, create=True):
            self.assertEqual(postgres.resources(), (1024, 2))

    def test_limit_and_pins(self):
        from tools.module_release import pg_capacity as pg
        self.assertEqual(pg.plan(65536, 8, limit=1024)["values"]["sharedBuffersMiB"], 256)
        self.assertEqual(pg.plan(65536, 8, pins=dict(sharedBuffersMiB=512))["values"]["sharedBuffersMiB"], 512)
        for pins in (dict(maxConnections=79), dict(sharedBuffersMiB=1024), dict(memoryMiB=2048),
                     dict(memoryMiB=True), dict(unknown=12)):
            with self.assertRaises(ValueError):
                pg.plan(65536, 8, limit=1024, pins=pins)
        with self.assertRaises(ValueError):
            pg.plan(4096, 2, reserved=4096)


class Readers(unittest.TestCase):
    def test_udp_feed_requires_positive_condition(self):
        from tools.site_profile.first_features import check_reference_condition
        annotation = "Lorg/springframework/boot/autoconfigure/condition/ConditionalOnExpression;"
        ref = "${ouf.udp.references.enabled:true}"
        local = "${ouf.udp.deferred-visibility.enabled:false}"
        check_reference_condition({annotation: {"value": local+" && "+ref}})
        for expr in (local, local+" || "+ref, "!"+ref, "${other.enabled:true}"):
            with self.assertRaises(ValueError):
                check_reference_condition({annotation: {"value": expr}})

    def test_packaged_feed(self):
        def u(n, size=2):
            return n.to_bytes(size, "big")

        def package(op):
            expression = "${ouf.udp.deferred-visibility.enabled:false} "+op+" ${ouf.udp.references.enabled:true}"
            pool = ["RuntimeVisibleAnnotations",
                    "Lorg/springframework/boot/autoconfigure/condition/ConditionalOnExpression;", "value", expression]
            attr = u(1)+u(2)+u(1)+u(3)+b"s"+u(4)
            raw = (bytes.fromhex("cafebabe00000041")+u(5)
                   + b"".join(b"\x01"+u(len(s))+s.encode() for s in pool)
                   + bytes(12)+u(1)+u(1)+u(len(attr), 4)+attr)
            buf = BytesIO()
            with ZipFile(buf, "w") as jar:
                jar.writestr("org/springframework/boot/loader/launch/PropertiesLauncher.class", b"loader")
                jar.writestr("BOOT-INF/classes/sample/UdpAcquisitionReadApplication.class",
                             b"Lsample/AcquisitionEvidenceApi;")
                jar.writestr("BOOT-INF/classes/sample/LotReferenceFeed.class", raw)
            return buf.getvalue()

        mains = {}
        endpoints.inventory("udp", package("&&"), mains)
        self.assertIn("udp", mains)
        with self.assertRaisesRegex(ValueError, "LotReferenceFeed"):
            endpoints.inventory("udp", package("||"), {})

    def test_missing_lot_reader(self):
        buf = BytesIO()
        with ZipFile(buf, "w") as jar:
            jar.writestr("org/springframework/boot/loader/launch/PropertiesLauncher.class", b"loader")
            jar.writestr("BOOT-INF/classes/sample/IngestionAcquisitionReadApplication.class",
                         b"Lsample/AcquisitionEvidenceApi;")
        with self.assertRaisesRegex(ValueError, "AcquisitionLotEvidence"):
            endpoints.inventory("ingestion", buf.getvalue(), {})
