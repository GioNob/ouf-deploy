"""Orologio M8 e banco isolato. Nessuna chiamata a sistema, rete o QEMU."""
import ctypes
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import macchina_guest as guest
import prova_macchina as bench
import test_prova_macchina as fixture
import macchina_motori as motors
from scripts.a5 import diagnostics, endpoints, machine, services
from tools.cert_autorenew import runtime
from tools.collaudo import checks
from tools.collaudo.report import Report
from tools.site_health import site

NS = 10**9
NOW = 1_800_000_000 * NS
QUERY = b"\x23"+bytes(39)+b"cookie!!"


class Server(unittest.TestCase):
    def setUp(self):
        from tools.analysis_mandate_deploy import clock
        self.clock = clock
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder)/"timesyncd.conf.d/90-ouf.conf"
        self.enterContext(patch.object(clock, "DROPIN", self.path))
        self.enterContext(patch.object(machine.seed, "trusted"))
        self.enterContext(patch.object(machine.seed, "sync_directory"))
        self.enterContext(patch.object(clock, "protected", return_value=True))
        self.active = self.enterContext(patch.object(clock, "active", return_value=True))
        self.poll = self.enterContext(patch.object(clock, "poll_seconds", return_value=512))
        self.kernel = self.enterContext(patch.object(clock, "kernel", return_value=clock.Sample(True, 277500)))
        self.command = self.enterContext(patch.object(machine, "run"))

    def test_two_missed_responses_and_measurement(self):
        c = self.clock
        self.assertEqual(c.MAX_ERROR_MS, 1000)
        self.assertEqual(c.growth_us(512), 768000)
        self.assertGreater(c.growth_us(1024), c.MAX_ERROR_MS*1000)
        machine.configure_clock()
        row = site.clock_health()
        self.assertEqual(row.level, 0)
        for word in ("277500", "512", "722500", "232000", "1000"):
            self.assertIn(word, row.cause)
        self.poll.return_value = 2048
        self.assertGreater(site.clock_health().level, 0)
        report = Report("leggi")
        checks.clock_margin(report)
        self.assertEqual(report.result()["codice"], 2)

    def test_repeat_and_restart_after_interruption(self):
        machine.configure_clock()
        self.assertIn("PollIntervalMaxSec=512", self.path.read_text())
        machine.configure_clock()
        self.command.assert_called_once_with("systemctl", "restart", "systemd-timesyncd.service")
        self.poll.side_effect = [2048, 512]
        machine.configure_clock()
        self.assertEqual(self.command.call_count, 2)
        self.poll.side_effect = None
        self.path.write_text("foreign")
        with self.assertRaises(machine.Stop):
            machine.configure_clock()
        self.assertEqual(self.path.read_text(), "foreign")
        self.assertGreater(site.clock_health().level, 0)

    def test_neighbours_get_no_answer(self):
        path = self.path.parent.parent/"resolved.conf.d/90-ouf.conf"
        state = dict(active="active", ports="udp UNCONN 0 0 0.0.0.0:5355")
        def run(*args):
            if args[:2] == ("systemctl", "restart"):
                state["ports"] = ""
            return state["ports"] if args[0] == "ss" else state["active"]
        self.command.side_effect = run
        with patch.object(machine, "NAMES", path), patch.object(machine.stat, "S_IMODE", return_value=0o644), \
             patch.object(type(path), "lstat", lambda p: Mock(st_mode=machine.stat.S_IFREG, st_uid=0, st_gid=0)):
            machine.configure_names()
            self.assertIn("LLMNR=no", path.read_text())
            machine.configure_names()
            self.assertEqual([c.args for c in self.command.call_args_list].count(
                ("systemctl", "restart", "systemd-resolved.service")), 1)
            path.write_text("foreign")
            with self.assertRaises(machine.Stop):
                machine.configure_names()
        path.unlink()
        state["active"] = "inactive"
        with patch.object(machine, "NAMES", path):
            machine.configure_names()
        self.assertFalse(path.exists())

    def test_poll_override_or_failure_cannot_pass(self):
        self.poll.return_value = 2048
        with self.assertRaisesRegex(machine.Stop, "Intervallo di sincronizzazione"):
            machine.configure_clock()
        self.poll.side_effect = TimeoutError("Attesa verifica servizio orologio")
        self.kernel.return_value = self.clock.Sample(False, 16000000)
        self.assertIn(self.clock.WAIT, site.clock_health().cause)

    def test_other_client_no_package_no_restart_no_claim_about_poll(self):
        self.active.return_value = False
        machine.configure_clock()
        cfg = {"packages": {"systemd-timesyncd": {"version": "1"}}}
        self.assertEqual(machine.packages(cfg, Path("absent"), {}), [])
        self.command.assert_not_called()
        self.poll.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertIn("non verificato", site.clock_health().cause)
        self.kernel.return_value = self.clock.Sample(False, 0)
        with self.assertRaisesRegex(TimeoutError, "Attesa sincronizzazione orologio"):
            machine.configure_clock()

    def test_kernel_status_and_threshold(self):
        c = self.clock
        for state, status, error, ok in [(0, 0, 1000000, True), (0, 0, 1000001, False),
                                         (0, 64, 0, False), (5, 0, 0, False), (-1, 0, 0, False)]:
            def query(ptr):
                data = ctypes.cast(ptr, ctypes.POINTER(c.Timex)).contents
                self.assertEqual(data.modes, 0)
                data.maxerror, data.status = error, status
                return state
            self.assertEqual(c.read_kernel(query).ready, ok)

    def test_apertura_and_live_timeout_resume(self):
        service = endpoints.Services.__new__(endpoints.Services)
        service.a = dict(m8Ip="ip", m8Port=1, m8Host="host",
                         storage=dict(root="/s", spaces={"mcp.config":dict(name="mcp")}))
        service.s, service.images, service.gen, service.root = {}, dict(m8="image"), "g", Path("/r")
        service.h = Mock()
        with patch.object(endpoints.base, "m8_args"), patch.object(service, "start", return_value="cid"), \
                patch.object(endpoints.ssl, "create_default_context"), patch.object(endpoints, "READY_SECONDS", 0), \
                patch.object(endpoints, "request", return_value=(503, b"")) as request:
            for operational in (False, True):
                for sample in (self.clock.Sample(False, 0), self.clock.Sample(True, 1000001)):
                    self.kernel.return_value = sample
                    with self.assertRaises(TimeoutError) as caught:
                        endpoints.ready(lambda: service.m8("cid", operational=operational))
                    exc = caught.exception
                    line = diagnostics.stop("apertura", exc, wait=diagnostics.transient(exc))
                    self.assertIn("A5_WAIT", line)
                    self.assertIn("Attesa sincronizzazione orologio", line)
                self.kernel.return_value = self.clock.Sample(True, 1000)
                with self.assertRaises(TimeoutError) as caught:
                    service.m8("cid", operational=operational)
                self.assertNotIn("orologio", diagnostics.reason(caught.exception))
            request.return_value = (204, b"")
            self.assertEqual(service.m8("cid", operational=True), "cid")

    def test_apertura_waits_before_replaying_mcp_and_child_keeps_reason(self):
        host = services.Host.__new__(services.Host)
        host.state = dict(done=dict(moduli="cid"), pending="apertura")
        host.live = Path("live")
        host.local = False
        self.kernel.return_value = self.clock.Sample(True, 1024000)
        with patch.object(endpoints, "Services"), patch.object(services, "load") as load, \
                patch.object(services.window, "resume_roles", return_value=False), \
                patch.object(host, "local_steps", side_effect=AssertionError):
            with self.assertRaises(TimeoutError) as caught:
                host.reconcile("apertura", None)
        load.assert_not_called()
        line = diagnostics.stop("apertura", caught.exception, wait=True)
        with self.assertRaises(diagnostics.ChildWait) as child:
            diagnostics.check_child(Mock(returncode=75, stderr=line.encode()))
        self.assertEqual(diagnostics.reason(child.exception), self.clock.WAIT)
        self.assertEqual(host.state["pending"], "apertura")

    def test_tls_readiness_preserves_wait(self):
        table = dict(rows=dict(m8=dict(certificate="/cert")))
        self.kernel.return_value = self.clock.Sample(False, 0)
        with patch.object(runtime, "fingerprint"), \
                patch.object(runtime, "probe", side_effect=runtime.flow.failure("m8", "READINESS")):
            with self.assertRaises(runtime.flow.Pending) as caught:
                runtime.ready(table, "m8", 0)
            self.assertIn(self.clock.WAIT, runtime.flow.reason("m8", caught.exception))
            self.assertEqual(diagnostics.reason(caught.exception), self.clock.WAIT)
            self.assertTrue(diagnostics.transient(caught.exception))
            self.kernel.return_value = self.clock.Sample(True, 0)
            with self.assertRaises(runtime.flow.Pending) as caught:
                runtime.ready(table, "m8", 0)
            self.assertEqual(caught.exception.args[1], "READINESS")

    def test_unsynced_collaudo_is_retryable(self):
        machine.configure_clock()
        self.kernel.return_value = self.clock.Sample(False, 16000000)
        report = Report("leggi")
        checks.clock_margin(report)
        self.assertEqual(report.result()["codice"], 75)
        self.assertIn("Attesa sincronizzazione orologio", report.rows[0]["motivo"])
        self.assertEqual(site.clock_health().status, 75)


class Banco(unittest.TestCase):
    def test_poll_property_is_read_from_running_service(self):
        from tools.analysis_mandate_deploy import clock
        with patch.object(clock, "read", side_effect=["active", "t 512000000", "t 512000001",
                                                     "garbage", "activating", "inactive"]) as probe:
            self.assertTrue(clock.active())
            self.assertEqual(clock.poll_seconds(), 512)
            self.assertIn("PollIntervalMaxUSec", probe.call_args.args)
            self.assertEqual(clock.poll_seconds(), 513)
            with self.assertRaises(TimeoutError):
                clock.poll_seconds()
            with self.assertRaises(TimeoutError):
                clock.active()
            self.assertFalse(clock.active())

    def test_fragmented_host_sample_and_eof(self):
        sample = NOW.to_bytes(8)
        with patch.object(guest.socket, "create_connection") as connect:
            peer = connect.return_value.__enter__.return_value
            peer.recv.side_effect = [sample[:3], sample[3:], b"", b""]
            self.assertEqual(guest.fetch_time(), sample)
            self.assertEqual(guest.fetch_time(), b"")
            self.assertEqual(connect.call_args.args[0], ("10.0.2.100", 9123))
            peer.sendall.assert_not_called()

    def test_bench_wait_and_resume(self):
        scenario = fixture.Scenario()
        scenario.setUp()
        self.addCleanup(scenario.doCleanups)
        scenario.ready()
        scenario.cli("installa")
        scenario.vm.status = 38
        with patch.object(bench.time, "monotonic", side_effect=[0, 10]):
            result = scenario.cli("verifica", "--timeout", "1", rc=75)
        self.assertEqual(result["esito"], "attesa")
        self.assertEqual(result["motivo"], "Attesa sincronizzazione orologio")
        scenario.vm.status = 0
        self.assertEqual(scenario.cli("verifica")["esito"], "ok")

    def test_synthetic_only_even_after_cut(self):
        vm = motors.Qemu(Path("."), dict(id="1"*32, port=2222, ram=3072))
        with patch.object(motors, "run") as run:
            vm.start()
            self.assertNotIn("guestfwd", run.call_args.args[-1])
            vm.s["synthetic"] = True
            for _ in range(2):
                vm.start()
                nic = run.call_args.args[-1]
                self.assertIn("restrict=on", nic)
                self.assertIn("guestfwd=tcp:10.0.2.100:9123-cmd:", nic)
        cloud = {}
        motors.lab_clock(cloud)
        files = {f["path"]: f["content"] for f in cloud["write_files"]}
        self.assertIn("NTP=127.0.0.2", "".join(files.values()))
        self.assertIn("Restart=always", "".join(files.values()))
        self.assertIn(["systemctl", "enable", "--now", "banco-ora.service"], cloud["runcmd"])
        motors.small_cache(cloud)
        self.assertEqual(cloud["write_files"][-1]["path"], "/etc/systemd/system/banco-memoria.service")
        self.assertEqual(cloud["runcmd"][-1], ["systemctl", "enable", "--now", "banco-memoria.service"])

    def test_host_refuses_unsynced_and_reads_each_request(self):
        from tools.analysis_mandate_deploy import clock
        with patch.object(clock, "kernel", side_effect=[clock.Sample(False, 0), clock.Sample(True, 20),
                                                      clock.Sample(True, 20)]), \
                patch.object(clock.time, "time_ns", side_effect=[NOW, NOW+NS]):
            self.assertEqual(clock.host_time(), b"")
            self.assertEqual(clock.host_time(), NOW.to_bytes(8))
            self.assertEqual(clock.host_time(), (NOW+NS).to_bytes(8))

    def test_guest_no_echo_and_no_cache_after_suspend_or_reboot(self):
        def stamp(ns):
            return ((ns//NS+2208988800) << 32 | (ns % NS << 32)//NS).to_bytes(8)
        for utc in (NOW, NOW+3600*NS, NOW-60*NS):
            reply = guest.ntp_reply(QUERY, utc.to_bytes(8), 20_000_000)
            self.assertEqual(len(reply), 48)
            self.assertEqual(reply[0], 0x24)
            self.assertEqual(reply[24:32], QUERY[40:])
            self.assertEqual(reply[32:40], stamp(utc-10_000_000))
            self.assertEqual(reply[40:], stamp(utc+10_000_000))
            self.assertIsNone(guest.ntp_reply(QUERY, b"", 1))

    def test_bad_packet_or_slow_source(self):
        for query in (QUERY[:-1], QUERY+b"x", bytes(48), b"\x24"+QUERY[1:], QUERY[:40]+bytes(8)):
            self.assertIsNone(guest.ntp_reply(query, NOW.to_bytes(8), 10))
        for sample in (b"bad", bytes(8), NOW.to_bytes(8)+b"x"):
            self.assertIsNone(guest.ntp_reply(QUERY, sample, 10))
        self.assertIsNone(guest.ntp_reply(QUERY, NOW.to_bytes(8), NS))

    def test_connection_lost_jump_during_exchange_then_recovery(self):
        with patch.object(guest, "fetch_time", side_effect=[TimeoutError, NOW.to_bytes(8), NOW.to_bytes(8)]), \
                patch.object(guest.time, "monotonic_ns", return_value=1), \
                patch.object(guest.time, "time_ns", side_effect=[0, 0, 2*NS, 0, 0]):
            self.assertIsNone(guest.answer_time(QUERY))
            self.assertIsNone(guest.answer_time(QUERY))
            self.assertEqual(len(guest.answer_time(QUERY)), 48)
