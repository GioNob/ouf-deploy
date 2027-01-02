"""D-213. Synthetic Docker frames, no daemon, credentials or network."""
import contextlib
import hashlib
import io
import itertools
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from tools.cert_autorenew import ack, adapters, flow, manager, runtime


def install_mcp(inv, cid, pid):
    import prova_tls as lab
    app = inv["docker"]["mcp"]
    request = lab.plan_module(inv)
    doc = dict(Id=cid, Name="/"+app["name"], Image=app["imageId"], Config=request,
               State=dict(StartedAt="first", Pid=pid), RestartCount=0, Path="/bin/sh", Args=[],
               NetworkSettings=dict(Networks={}), HostConfig=request["HostConfig"], Mounts=[])
    lab.archive_module(cid, doc)
    return request["Labels"]["ouf.install.plan"]


class Initial(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.roles = ("gateway", "mcp", "m8")
        self.table = dict(rows={r:dict(verify=v, adapter="internal") for r, v in
                                zip(self.roles, ("mcp", "m8", "mcp"))},
                          inventory=dict(root=str(self.home), docker={r:{} for r in self.roles}))

    def test_lab_gateway_and_installed_mcp(self):
        # The unprivileged suite simulates root custody, procfs and the YAML codec.
        import prova_tls as lab
        from tools.platform_restart import identity
        import os
        import sys
        from types import SimpleNamespace
        from tools.module_release import supervised_gate as gate

        root = self.home
        proc = root/"proc"
        boot = proc/"sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("boot")
        gen = "ouf-lab-csv732"
        ca = b"fixture\n"
        (root/"ca.pem").write_bytes(ca)
        pin = hashlib.sha256(ca).hexdigest()
        inv = self.table["inventory"]
        inv.update(network=gen, networkId="b"*64, caSha256=pin, realm="lab")
        inv["socket"] = lab.SOCKET
        self.enterContext(patch.object(identity, "EXECUTOR", root/"ouf-a2"))
        self.enterContext(patch.object(identity, "custody"))
        lab.reserve_executor(self.enterContext(contextlib.ExitStack()))
        journal = root/"journal"
        gateway = root/"gateway"
        command = ["/usr/local/bin/ouf-mcp", "server"]
        replies = {}
        for role, pid, mount, uid, folder, addr in (
                ("gateway", 42, "/lab", 636, gateway, 43),
                ("mcp", 51, "/config", 10005, root/gen/"mcp-config", 25)):
            folder.mkdir(parents=True)
            cid = str(pid)*32
            name = gen+"-"+role
            inv["docker"][role] = dict(name=name, mount=mount, port=8443 if role=="gateway" else 8444)
            names = ["private."+gen+".test", "exchange."+gen+".test"] if role=="gateway" else [name]
            files = [dict(path=(folder/(role+ext)).as_posix(), uid=uid) for ext in (".pem", ".key")]
            self.table["rows"][role].update(names=names, files=files, certificate=files[0]["path"])
            task = proc/str(pid)
            targets = task/"root"/mount[1:]
            targets.mkdir(parents=True)
            mounts = [dict(Type="bind", RW=False, Source=folder.as_posix(), Destination=mount)]
            (folder/"ca.pem").write_bytes(ca)
            for entry in files:
                Path(entry["path"]).write_text("fixture")
            for p in ([pid] if role=="gateway" else [pid, pid+1]):
                d = proc/str(p)
                thread = d/"task"/str(p)
                thread.mkdir(parents=True)
                (thread/"children").write_text("52" if p==51 else "")
                (d/"stat").write_text(str(p)+" (process) S "+"0 "*18+"100")
                (d/"exe").touch()
            if role=="gateway":
                listener = dict(id=role, snis=names, client=dict(ca=ca.decode(), depth=2))
                (folder/"config.yaml").write_text("{}")
                (folder/"apisix.yaml").write_text(json.dumps(dict(ssls=[listener], routes=[])))
            else:
                image = "sha256:"+"e"*64
                inv["docker"][role].update(command=command, imageId=image, journal=str(journal),
                                           readiness=dict(acceptStatus=[204]), env={})
                stamp = install_mcp(inv, cid, pid)
                (task/"cmdline").write_bytes(gate.command_line(gate.ENTRY+command))
                (task/"status").write_text("SigCgt: 0000000000004000")
                (proc/"52/cmdline").write_bytes(gate.command_line(command))
                (task/"root/trust").mkdir()
                os.link(root/"ca.pem", task/"root/trust/ca.pem")
                mounts.append(dict(Type="bind", RW=False, Source=(root/"ca.pem").as_posix(), Destination="/trust/ca.pem"))
            for path in folder.iterdir():
                os.link(path, targets/path.name)
            net = {gen:dict(NetworkID=inv["networkId"], IPAddress="172.29.232."+str(addr))}
            replies[name] = json.dumps([cid, "/"+name, pid, net, mounts]).encode()
            replies[cid] = json.dumps([cid, "running", pid, "2099-01-01T00:00:00.123456789Z", mounts]).encode()

        def engine(inv, op, flag, fmt, name):
            self.assertEqual((op, flag), ("inspect", "-f"))
            if "ouf.install.plan" in fmt:
                return json.dumps([stamp, "", image]).encode()
            return replies[name]

        epoch = ack.epoch
        def local(path):
            return proc if path == "/proc" else Path(path)
        self.enterContext(patch.object(runtime, "Path", local))
        self.enterContext(patch.object(runtime, "docker", engine))
        self.enterContext(patch.object(Path, "readlink", return_value=Path(command[0])))
        self.enterContext(patch.object(ack, "epoch", lambda *a, **k:epoch(*a, **k, proc=proc)))
        self.enterContext(patch.object(ack.os, "sysconf", create=True, return_value=100))
        self.enterContext(patch.object(ack.time, "CLOCK_BOOTTIME", create=True, new=7))
        self.enterContext(patch.object(ack.time, "clock_gettime_ns", create=True, return_value=0))
        self.enterContext(patch.dict(sys.modules, yaml=SimpleNamespace(safe_load=json.loads)))
        self.enterContext(patch.object(runtime, "ready", return_value="leaf"))
        restart = self.enterContext(patch.object(runtime, "restart_service"))
        runtime.verify_live(self.table, "gateway", "leaf")
        with patch.object(ack, "processes", side_effect=PermissionError("PRIVATE")), self.assertRaises(flow.Blocked) as exc:
            runtime.verify_live(self.table, "gateway", "leaf")
        self.assertEqual(exc.exception.args, ("gateway", "PERMISSION"))
        (journal/stamp/"park-intent.json").touch()
        with self.assertRaises(flow.Pending) as exc:
            runtime.verify_live(self.table, "gateway", "leaf")
        self.assertEqual(exc.exception.args, ("mcp", "BUSY"))
        restart.assert_not_called()
        # A standalone routes file is not an expiry record. The gateway
        # publisher accepts bundles well above the 1 MiB journal limit.
        config = gateway/"apisix.yaml"
        config.write_text(json.dumps(dict(ssls=[listener], routes=[dict(script="x"*(1<<20))])))
        runtime.sample(self.table, "gateway")
        listener["client"]["ca"] = "wrong"
        config.write_text(json.dumps(dict(ssls=[listener])))
        with self.assertRaises(flow.Blocked) as exc:
            runtime.sample(self.table, "gateway")
        self.assertEqual(exc.exception.args, ("gateway", "CLIENT_CA"))

    def test_orders(self):
        # All interleavings of publication and boot. Verify in every order,
        # both at first boot and after publishing another generation.
        started = time.perf_counter()
        sweeps = 0
        def sample(table, name, *, trust_only=False):
            if name in stale:
                raise ack.Reload
            return name
        def restart(table, name):
            stale.remove(name)
            restarts.append(name)
        def ready(table, name, seconds=100):
            self.assertFalse({name, table["rows"][name]["verify"]} & stale)
            return "leaf"
        with patch.object(runtime, "sample", sample), patch.object(runtime, "restart_service", restart), \
                patch.object(runtime, "ready", ready), patch.object(runtime, "update_apisix", lambda *a:None), \
                patch.object(runtime, "publish_listener"):
            for events in itertools.permutations((*self.roles, *map(str.upper, self.roles))):
                for order in itertools.permutations(self.roles):
                    for renewal in (False, True):
                        stale = {r for r in self.roles if events.index(r) < events.index(r.upper())}
                        restarts = []
                        expected = stale.copy()
                        for role in order:
                            if renewal:
                                runtime.reload_service(self.table, role)
                            runtime.verify_live(self.table, role, "leaf")
                        self.assertCountEqual(expected, restarts)
                        sweeps += 1
        print("TLS model", sweeps, "sweeps", round(time.perf_counter()-started, 3), "s")

    def test_manager_round_trip(self):
        stale = set()
        restarts = []
        def sample(table, role, **kw):
            if role in stale:
                raise ack.Reload
            return role
        def restart(table, role):
            stale.remove(role)
            restarts.append(role)

        data = self.table
        class Model(adapters.Internal):
            def issue(self):
                self.tx["new"] = self.tx["attempt"]
            def capture(self):
                self.tx["old"] = None
            def publish(self, returning=False):
                stale.add(self.role)
            def refresh_expired(self):
                return False
            def verify(self, returning=False):
                if not self.tx["initial"]:
                    runtime.reload_service(data, self.role)
                runtime.verify_live(data, self.role, "leaf")

        for row in data["rows"].values():
            row.update(files=[dict(path=str(self.home/"unused"), uid=10005)])
        self.enterContext(patch.object(runtime, "sample", sample))
        self.enterContext(patch.object(runtime, "restart_service", restart))
        self.enterContext(patch.object(runtime, "ready", return_value="leaf"))
        self.enterContext(patch.object(runtime, "update_apisix"))
        self.enterContext(patch.object(runtime, "publish_listener"))
        def cycle(role=None, initial=False):
            return manager.cycle(data, self.home, role, initial=initial, internal=Model,
                                 now=1000, monitor=lambda *a:0)
        start = time.perf_counter()
        for role in self.roles:
            self.assertEqual(cycle(role, True), 75)
        self.assertEqual(cycle(), 0)
        self.assertCountEqual(restarts, self.roles)
        for role in self.roles:
            self.assertEqual(cycle(role), 0)
        self.assertCountEqual(restarts, self.roles*2)
        items = json.loads((self.home/"giornale.json").read_bytes())["items"]
        self.assertTrue(all(tx["phase"] == manager.DONE and "retry" not in tx for tx in items.values()))
        print("TLS manager initial + renewal", round(time.perf_counter()-start, 3), "s")

    def test_blocked_row_does_not_stop_the_others_and_recovers_alone(self):
        broken = {"mcp"}
        verified = []
        class Model(adapters.Internal):
            def issue(self):
                self.tx["new"] = self.tx["attempt"]
            def capture(self):
                self.tx["old"] = None
            def publish(self, returning=False):
                pass
            def refresh_expired(self):
                return False
            def verify(self, returning=False):
                if self.role in broken:
                    raise flow.failure("mcp", "MOUNT")
                verified.append(self.role)

        for row in self.table["rows"].values():
            row.update(files=[dict(path=str(self.home/"unused"), uid=10005)])
        reports = []
        def monitor(profile, directory, outcomes):
            reports.append((profile["pending"], dict(outcomes)))
            return 0
        def cycle(role=None, initial=False, now=1000):
            return manager.cycle(self.table, self.home, role, initial=initial, internal=Model,
                                 now=now, monitor=monitor)
        for role in self.roles:
            self.assertEqual(cycle(role, True), 75)
        self.assertEqual(cycle(), 2)
        self.assertCountEqual(verified, ("gateway", "m8"))
        pending, outcomes = reports[-1]
        self.assertEqual(pending["mcp"]["reason"], "mcp.mcp.MOUNT")
        self.assertIs(pending["mcp"]["blocked"], True)
        self.assertEqual(outcomes["mcp"], manager.expiry.UNKNOWN)
        broken.clear()
        self.assertEqual(cycle(now=1900), 0)
        self.assertCountEqual(verified, self.roles)

    def test_worker_failure_is_closed_and_not_reused(self):
        import subprocess
        def systemctl(*args, **kw):
            try:
                with runtime.worker(self.home, "gateway", "RELOAD"):
                    raise flow.failure("mcp", "MOUNT")
            except flow.Blocked:
                raise subprocess.CalledProcessError(1, ["PRIVATE"])
        def run():
            adapters.worker(self.home, "gateway", {"gateway", "mcp"}, "unit", 1)
        with patch.object(adapters, "run", systemctl), self.assertRaises(flow.Blocked) as exc:
            run()
        self.assertEqual(exc.exception.args, ("mcp", "MOUNT"))
        with patch.object(adapters, "run", side_effect=subprocess.CalledProcessError(1, ["PRIVATE"])), \
                self.assertRaises(flow.Blocked) as exc:
            run()
        self.assertEqual(exc.exception.args, ("gateway", "WORKER"))

    def test_gateway_repairs_mcp_before_vote(self):
        # Real file_stamp on an older process, even with the correct inode.
        path = self.home/"ca.pem"
        path.write_bytes(b"fixture")
        born = path.stat().st_ctime_ns
        def sample(table, name, **kwargs):
            return ack.file_stamp(path, path, born if name == "mcp" else None)
        def restart(table, name):
            nonlocal born
            born += 10**10
        with patch.object(runtime, "sample", sample), patch.object(runtime, "restart_service", side_effect=restart) as call, \
                patch.object(runtime, "ready", return_value="leaf"), patch.object(runtime, "check_java_trust") as java:
            runtime.verify_live(self.table, "gateway", "leaf")
            runtime.verify_live(self.table, "mcp", "leaf")
            call.assert_called_once_with(self.table, "mcp")
            java.assert_not_called()

    def test_persistent_reload_does_not_loop(self):
        def sample(table, name, **kwargs):
            if name == "mcp":
                raise ack.Reload
            return name
        with patch.object(runtime, "sample", sample), patch.object(runtime, "restart_service") as restart, \
                patch.object(runtime, "ready") as ready, self.assertRaises(flow.Blocked):
            runtime.verify_live(self.table, "gateway", "leaf")
        restart.assert_called_once()
        ready.assert_not_called()

    def test_reason_crosses_challenge_and_journal(self):
        row = dict(self.table["rows"]["gateway"], files=[dict(path="unused", uid=636)], certificate="unused")
        def verify(status, check, peer="mcp"):
            tx = dict(role="gateway", phase=manager.LIVE, initial=True, attempt="x", new="leaf")
            adapter = adapters.Internal(self.home, "gateway", row, self.table["inventory"], tx)
            def run(program, role, challenge, **kwargs):
                return json.dumps(dict(challenge=challenge, status=status, service=peer, check=check))
            output = io.StringIO()
            def save():
                adapters.save(self.home/"log", tx)
            with patch.object(adapter, "refresh_expired", return_value=False), patch.object(adapter, "check", return_value="leaf"), \
                    patch.object(adapter, "probe_path", return_value="probe"), patch.object(adapters, "run", run), \
                    contextlib.redirect_stdout(output):
                manager.transition(tx, adapter, save, 100, [15])
            self.assertNotIn("PRIVATE", output.getvalue() + json.dumps(tx))
            self.assertEqual(tx, json.loads((self.home/"log").read_bytes()))
            self.assertIn(tx["reason"], output.getvalue())
            return tx
        tx = verify("waiting", "STOPPED")
        self.assertEqual(tx["reason"], "gateway.mcp.STOPPED")
        self.assertLessEqual(tx["retry"], 105)
        tx = verify("blocked", "MOUNT")
        self.assertEqual(tx["reason"], "gateway.mcp.MOUNT")
        self.assertNotIn("retry", tx)
        self.assertTrue(tx["blocked"])
        for check, peer in (("PRIVATE", "mcp"), ("MOUNT", "PRIVATE"), ("MOUNT", "m8")):
            self.assertEqual(verify("blocked", check, peer)["reason"], "gateway.gateway.PROOF")

    def test_permanent_probe_error_does_not_poll(self):
        self.table["rows"]["gateway"]["certificate"] = "unused"
        with patch.object(runtime, "fingerprint", return_value="leaf"), \
                patch.object(runtime, "probe", side_effect=PermissionError("PRIVATE")), \
                patch.object(runtime.time, "sleep", side_effect=AssertionError), self.assertRaises(flow.Blocked) as exc:
            runtime.ready(self.table, "gateway")
        self.assertNotIn("PRIVATE", str(exc.exception))

    def test_existing_initial_missing_ack_is_observed_again(self):
        tx = dict(role="gateway", phase=manager.WAIT, resume=manager.LIVE, initial=True,
                  reason="MissingAck", retry=900, failures=1)
        from unittest.mock import Mock
        adapter = Mock(spec=adapters.Internal)
        manager.transition(tx, adapter, lambda:None, 5, [15])
        adapter.verify.assert_called_once()
        adapter.issue.assert_not_called()
        adapter.publish.assert_not_called()
        self.assertEqual(tx["phase"], manager.DONE)

    def test_late_reload_discards_the_first_handshake(self):
        observed = iter([1, ack.Reload(), 2, 2, 2])
        def sample(table, name, **kwargs):
            if name == "gateway":
                return 1
            result = next(observed)
            if isinstance(result, ack.Reload):
                raise result
            return result
        with patch.object(runtime, "sample", sample), patch.object(runtime, "restart_service") as restart, \
                patch.object(runtime, "ready", return_value="leaf") as ready:
            runtime.verify_live(self.table, "gateway", "leaf")
        self.assertEqual(ready.call_count, 2)
        restart.assert_called_once_with(self.table, "mcp")
