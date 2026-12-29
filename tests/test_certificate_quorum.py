"""Offline ack tests. Only public certificate fixtures and disposable journals."""
import unittest
from unittest.mock import patch

from tests import test_authority
from tools.cert_autorenew import authority as ca, manager


class Quorum(unittest.TestCase):
    def test_ack_sweep_restarts_after_failed_journal_replace(self):
        fixture = test_authority.Authority()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.simulate()
        persist = manager.save

        def fail_once(path, log):
            tx = log["items"]["ca"]
            if tx["phase"] == ca.ACK and tx["passed"] == ["mcp"] and "retry" not in tx:
                with patch.object(ca.adapters.os, "replace", side_effect=PermissionError):
                    persist(path, log)
            else:
                persist(path, log)

        with patch.object(manager, "save", fail_once):
            self.assertEqual(fixture.cycle(), 75)
        tx = fixture.state()
        self.assertEqual((tx["phase"], tx["reason"]), (ca.ACK, "PermissionError"))
        self.assertEqual(fixture.target.verify.call_count, 1)
        self.assertEqual(fixture.cycle(tx["retry"]), 75)
        self.assertEqual(fixture.target.verify.call_count, 3)
        self.assertEqual(fixture.state()["phase"], ca.HOLD)

    def test_reject_restart_replacement_reboot_and_mount_change_during_probe(self):
        from tools.cert_autorenew import ack
        for field in ("cid", "pid", "start", "boot", "ticks", "file", "exe"):
            state = dict.fromkeys(("cid", "pid", "start", "boot", "ticks", "file", "exe"), 1)
            with self.subTest(field=field), self.assertRaises(ack.MissingAck):
                ack.confirm("udp", lambda:tuple(state.values()), lambda:state.update({field:2}))

    def test_linux_epoch_uses_real_child_start_and_specific_mount(self):
        import json
        import os
        import tempfile
        from pathlib import Path
        from tools.cert_autorenew import ack
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp).resolve()
            boot = proc/"sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True)
            boot.write_text("boot")
            for pid in ("10", "20"):
                children = proc/pid/"task"/pid/"children"
                children.parent.mkdir(parents=True)
                children.write_text("20" if pid == "10" else "")
                (proc/pid/"exe").touch()
                (proc/pid/"stat").write_text(pid+" (name with ) spaces) S "+"0 "*18+"100")
            source = proc/"trust"
            source.write_bytes(b"fixture")
            mounted = proc/"10/root/trust/ca.pem"
            mounted.parent.mkdir(parents=True)
            os.link(source, mounted)
            cid = "a"*64
            bind = dict(Type="bind", RW=False, Source=str(source), Destination="/trust/ca.pem")
            data = [cid, "running", 10, "2099-01-01T00:00:00.123456789Z", [bind]]
            def sample():
                return ack.epoch(json.dumps(data), cid, [(source, bind["Destination"])], proc=proc)
            with patch.object(ack.os,"sysconf",create=True,return_value=100), \
                    patch.object(ack.time,"CLOCK_BOOTTIME",create=True,new=7), \
                    patch.object(ack.time,"clock_gettime_ns",create=True,return_value=0):
                first = sample()
                (proc/"20/stat").write_text("20 (new child) S "+"0 "*18+"200")
                self.assertNotEqual(first, sample())
                thread = proc/"10/task/11/children"
                thread.parent.mkdir()
                thread.write_text("20")
                (proc/"10/task/10/children").write_text("")
                self.assertEqual(len(sample()[5]), 2)
                with patch.dict(bind,RW=True), self.assertRaises(ack.MissingAck):
                    sample()
                data[1] = "exited"
                with self.assertRaises(ack.MissingAck):
                    sample()
                data[1] = "running"
                data[3] = "2001-01-01T00:00:00Z"
                with self.assertRaises(ack.Reload):
                    sample()

    def test_mount_is_the_actual_inode_and_predates_process(self):
        import os
        import tempfile
        from pathlib import Path
        from tools.cert_autorenew import ack
        with tempfile.TemporaryDirectory() as tmp:
            host, mounted = Path(tmp)/"ca.pem", Path(tmp)/"root.crt"
            host.write_bytes(b"old")
            os.link(host, mounted)
            started = host.stat().st_ctime_ns
            with self.assertRaises(ack.Reload):
                ack.file_stamp(host, mounted, started)
            ack.file_stamp(host, mounted, started+10**10)
            other = Path(tmp)/"new"
            other.write_bytes(b"old")
            os.replace(other, host)
            with self.assertRaises(ack.Reload):
                ack.file_stamp(host, mounted, started+10**10)

    def test_full_cohort_before_and_after_handshake(self):
        from tools.cert_autorenew import ack
        calls = []
        def sample(role):
            calls.append(role)
            return role
        samples = {name:lambda name=name:sample(name) for name in ("storage","onboarding","udp")}
        ack.quorum(samples, lambda:calls.append("TLS"))
        self.assertEqual(calls, [*samples,"TLS",*samples])
        for k in samples:
            with patch.dict(samples, {k:lambda:None}), self.assertRaises(ack.MissingAck):
                ack.quorum(samples, lambda:None)

    def test_no_cached_or_stopped_vote_and_only_one_restart(self):
        from tools.cert_autorenew import ack
        from unittest.mock import Mock
        restart = Mock()
        probe = Mock()
        with self.assertRaises(ack.MissingAck):
            ack.confirm("mcp", Mock(side_effect=ack.MissingAck), probe, restart)
        restart.assert_not_called()
        ack.confirm("mcp", Mock(side_effect=[ack.Reload(), 2, 2]), probe, restart)
        restart.assert_called_once()
        probe.assert_called_once()

    def test_stale_leaf_issuer_or_trust_blocks_retirement(self):
        from tools.cert_autorenew import runtime, trust
        from pathlib import Path
        tx = dict(leaves=["udp"], completed=dict(udp=dict(new="leaf")))
        rows = dict(udp=dict(adapter="internal", certificate="public.pem", files=[dict(path="public.pem")]))
        with patch.object(runtime,"sample",return_value=1), \
                patch.object(trust,"validate",return_value="leaf"), patch.object(runtime,"probe",return_value="leaf"):
            trust.snapshot(dict(rows=rows), tx, Path("successor.pem"))
            with patch.dict(rows,mcp=rows["udp"]), self.assertRaises(ValueError):
                trust.snapshot(dict(rows=rows), tx, Path("successor.pem"))
        for actual, served, store in (("old","leaf",True), ("leaf","old",True), ("leaf","leaf",False)):
            with patch.object(runtime,"sample",return_value=1 if store else None), \
                    patch.object(trust,"validate",return_value=actual) as validate, \
                    patch.object(runtime,"probe",return_value=served), self.assertRaises((ValueError,OSError)):
                trust.snapshot(dict(rows=rows), tx, Path("successor.pem"))
            if store:
                self.assertEqual(validate.call_args.args[0]["chain"], "successor.pem")
