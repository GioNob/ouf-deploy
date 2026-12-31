import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from tools.cert_autorenew import adapters, identity, manager, runtime, settings

VECTORS = Path(__file__).parent/"tls-identity"


class Certificates(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_postgres_sslrequest(self):
        ctx = MagicMock()
        tls = ctx.wrap_socket.return_value.__enter__.return_value
        tls.getpeercert.return_value = b"served"
        with patch.object(runtime.socket, "create_connection") as create:
            raw = create.return_value.__enter__.return_value
            raw.recv.return_value = b"N"
            with self.assertRaises(ValueError):
                runtime.exchange(ctx, ("192.0.2.1", 5432), "db", "postgres", "")
            ctx.wrap_socket.assert_not_called()
            raw.sendall.assert_called_once_with(bytes.fromhex("0000000804d2162f"))
            raw.recv.return_value = b"S"
            leaf = runtime.exchange(ctx, ("192.0.2.1", 5432), "db", "postgres", "")
            self.assertEqual(leaf, hashlib.sha256(b"served").hexdigest())
            self.assertEqual(create.call_count, 2)
            ctx.wrap_socket.assert_called_once_with(raw, server_hostname="db")

    def test_authorization_receiver(self):
        ctx = MagicMock()
        channel = ctx.wrap_socket.return_value.__enter__.return_value
        channel.getpeercert.return_value = b"m8"
        with patch.object(runtime.socket, "create_connection"), patch.object(runtime.http.client, "HTTPResponse") as http:
            response = http.return_value.__enter__.return_value
            response.status = 404
            def connect():
                return runtime.exchange(ctx, ("192.0.2.1", 9443), "batch", "authorization", "/internal/analysis-batch/v1/revoke")
            with self.assertRaises(ValueError):
                connect()
            response.status = 400
            response.read.return_value = b'{"code":"ANALYSIS_REQUEST_ENVELOPE_INVALID"}'
            self.assertEqual(connect(), hashlib.sha256(b"m8").hexdigest())
            self.assertIn(b"Content-Length: 0", channel.sendall.call_args.args[0])
            response.read.return_value = b'{"code":"OTHER"}'
            with self.assertRaises(ValueError):
                connect()

    def test_first_boot(self):
        rows = {r:dict(adapter="internal", files=[]) for r in ("postgres", "mcp")}
        table = dict(inventory=dict(root=str(self.root)), rows=rows)
        adapter = Mock()
        with patch.dict(manager.ADAPTERS, internal=adapter), patch.object(manager.expiry, "monitor", return_value=0):
            for role in rows:
                self.assertEqual(manager.cycle(table, self.root, role, initial=True), 75)
            adapter.return_value.verify.assert_not_called()
            # The next timer tick closes all initial deliveries without a command per role.
            manager.cycle(table, self.root)
            self.assertEqual(adapter.return_value.issue.call_count, 2)
            self.assertEqual(adapter.return_value.verify.call_count, 2)

    def test_resumed_installation_reads_the_reopened_verification_from_disk(self):
        # The first verification found a service still changing. The installer that resumes reads the journal,
        # not the memory of the process that reopened the delivery.
        table = dict(inventory=dict(root=str(self.root)), rows=dict(public=dict(adapter="internal", files=[])))
        # Only the internal adapter resumes from the verification, others restart from delivery.
        owner = Mock(spec=manager.Internal)
        owner.refresh_expired.return_value = False
        adapter = Mock(return_value=owner)
        def saved():
            return json.loads((self.root/"giornale.json").read_bytes())["items"]["public"]
        with patch.dict(manager.ADAPTERS, internal=adapter), patch.object(manager.expiry, "monitor", return_value=0):
            now = time.time()
            self.assertEqual(manager.cycle(table, self.root, "public", initial=True, now=now), 75)
            owner.verify.side_effect = manager.flow.failure("public", "CHANGED")
            manager.cycle(table, self.root, now=now+1)
            self.assertEqual(saved()["phase"], manager.WAIT)
            self.assertEqual(manager.cycle(table, self.root, "public", initial=True, now=now+10), 75)
            self.assertEqual(saved()["phase"], manager.LIVE)
            self.assertNotIn("retry", saved())
            owner.verify.side_effect = None
            manager.cycle(table, self.root, now=now+20)
            self.assertEqual(saved()["phase"], manager.DONE)
            owner.issue.assert_called_once()

    def test_gateway_requires_the_embedded_client_ca_and_mounted_configuration(self):
        import sys
        app = dict(mount="/lab")
        inv = dict(root=str(self.root), docker=dict(gateway=app), caSha256=hashlib.sha256(b"dual").hexdigest())
        row = dict(names=["gateway.test"])
        table = dict(inventory=inv, rows=dict(gateway=row))
        for name in ("ca.pem", "apisix.yaml", "config.yaml"):
            (self.root/name).write_bytes(b"dual")
        listener = dict(id="gateway", snis=row["names"], client=dict(ca="previous"))
        yaml = Mock()
        yaml.safe_load.return_value = dict(ssls=[listener])
        with patch.dict(sys.modules, yaml=yaml), \
                patch.object(runtime, "inspect", return_value=("cid", 42, None, {"/lab":str(self.root)})), \
                patch.object(runtime, "docker", return_value=b'["cid","running",42]'), \
                patch.object(runtime.ack, "epoch") as epoch:
            with self.assertRaises(ValueError):
                runtime.sample(table, "gateway", trust_only=True)
            listener["client"]["ca"] = "dual"
            runtime.sample(table, "gateway", trust_only=True)
            self.assertIn((self.root/"config.yaml", "/lab/config.yaml"), epoch.call_args.args[2])

    def test_trust_restart_waits_for_current_module_readiness(self):
        from tools.module_release.docker import Docker
        app = dict(readiness=dict(acceptStatus=[200]))
        table = dict(inventory=dict(docker=dict(udp=app)))
        with patch.object(runtime, "sample", side_effect=[runtime.ack.Reload(), *([1]*8)]), \
                patch.object(runtime, "inspect", return_value=("cid", 42, None, {})), \
                patch.object(runtime, "restart_service") as restart, patch.object(runtime.time, "sleep"), \
                patch.object(Docker, "probe", side_effect=[(503,b""),(200,b"")]) as probe:
            runtime.loaded(table, "udp", trust_only=True)
            restart.assert_called_once()
            self.assertEqual(probe.call_count, 2)

    def test_stopped_public_proxy_does_not_block_gateway_renewal(self):
        inv = dict(docker=dict(public=dict(name="public")), network="net")
        table = dict(inventory=inv, rows=dict(gateway={}))
        raw = json.dumps(["a"*64, "/public", 0, {}, []])
        with patch.object(runtime, "prepare_clients"), patch.object(runtime, "docker", return_value=raw), patch.object(runtime, "update_apisix"), \
                patch.object(runtime, "publish_listener"), \
                patch.object(runtime, "loaded") as loaded, patch.object(runtime, "ready"):
            runtime.reload_service(table, "gateway")
            loaded.assert_called_once_with(table, "gateway")
            with self.assertRaises(runtime.flow.Pending) as error:
                runtime.inspect(table, "public")  # Still mandatory for retirement.
            self.assertEqual(error.exception.args, ("public", "STOPPED"))

    def test_initial_delivery_checks_java_store_before_accepting_tls(self):
        row = dict(verify="gateway")
        inv = dict(root=str(self.root), stores=dict(udp="udp.p12"), docker=dict(udp=dict(command=["java"])))
        table = dict(inventory=inv, rows=dict(udp=row))
        with patch.object(runtime, "sample", return_value=1), \
                patch.object(runtime, "check_java_trust", side_effect=ValueError) as check, \
                patch.object(runtime, "ready", return_value="leaf") as ready, self.assertRaises(ValueError):
            runtime.verify_live(table, "udp", "leaf")
        check.assert_called_once_with(inv, "udp")
        ready.assert_not_called()

    def test_iam_postgres_handshake_uses_both_clients(self):
        table = dict(inventory=dict(docker={}), rows=dict(postgres=dict(verify="onboarding")))
        self.assertEqual(runtime.peers(table, "postgres"), ["postgres", "onboarding"])
        table["inventory"]["iamPostgres"] = True
        self.assertEqual(runtime.peers(table, "postgres"), ["postgres", "onboarding", "iam"])
        with patch.object(runtime, "sample", return_value=1), patch.object(runtime, "ready", return_value="leaf"), \
                patch.object(runtime, "probe", return_value="leaf") as probe:
            runtime.verify_live(table, "postgres", "leaf")
            probe.assert_called_once_with(table, "postgres", client="iam")
            probe.return_value = "old"
            with self.assertRaises(runtime.flow.Pending):
                runtime.verify_live(table, "postgres", "leaf")

    def test_relay_probe_brackets_receiver_and_sender(self):
        table = dict(inventory=dict(docker={}), rows=dict(authorization=dict(verify="onboarding")))
        def observe(table, name, **kwargs):
            return next(receiver) if name == "m8" else 1
        receiver = iter([1, 2])
        with patch.object(runtime, "sample", side_effect=observe), \
                patch.object(runtime, "ready", return_value="leaf"), self.assertRaises(runtime.ack.MissingAck):
            runtime.verify_live(table, "authorization", "leaf")

    def test_reload_and_wait(self):
        self.enterContext(patch.object(runtime, "prepare_clients"))
        table = dict(inventory=dict(docker={}), rows=dict(postgres=dict(verify="onboarding")))
        with patch.object(runtime,"inspect",return_value=("cid",1,None,{})), \
                patch.object(runtime,"docker") as docker, patch.object(runtime,"ready") as ready:
            runtime.reload_service(table,"postgres")
            docker.assert_called_once_with(table["inventory"], "kill", "--signal=HUP", "cid")
            ready.assert_called_once_with(table, "postgres", 10)
            ready.side_effect = [TimeoutError, "leaf"]
            with patch.object(runtime,"restart_service") as restart:
                runtime.reload_service(table,"postgres")
                restart.assert_called_once_with(table, "postgres")
        for role in ("onboarding", "authorization"):
            with patch.object(runtime, "sample", side_effect=[runtime.ack.Reload(), 2, 2, 2]), \
                    patch.object(runtime, "ready") as ready, patch.object(runtime,"restart_service") as restart:
                runtime.reload_service(table, role)
                restart.assert_called_once_with(table, "onboarding")
                ready.assert_called_once_with(table, role)
        with patch.object(runtime,"sample",return_value=1), patch.object(runtime,"ready"), \
                patch.object(runtime,"restart_service") as restart:
            runtime.reload_service(table, "onboarding")
            restart.assert_not_called()

    def test_supervisor_admits_only_new_armed_epoch(self):
        from tools.module_release import supervised_gate
        from tools.platform_restart import docker
        app = dict(name="new-udp", imageId="image", command=["java", "-jar", "app.jar"])
        spec = dict(command=app["command"], entrypoint=supervised_gate.ENTRY)
        def epoch(when):
            return json.dumps(["cid", "/new-udp", "running", when, 73, "image", spec["entrypoint"], app["command"]])
        for before, after, accepted in (("old", "new", True), ("old", "old", False)):
            with patch.object(runtime, "docker", side_effect=[epoch(before), b"", epoch(after), b""]) as call, \
                    patch.object(docker, "pid1_state", side_effect=["application", "armed"]):
                if accepted:
                    runtime.restart_module({}, app, "cid")
                    call.assert_called_with({}, "kill", "--signal=USR1", "cid")
                else:
                    with self.assertRaises(ValueError):
                        runtime.restart_module({}, app, "cid")
                    self.assertFalse(any("--signal=USR1" in c.args for c in call.call_args_list))

    def test_only_new_network_and_directory(self):
        inv = dict(network="new", networkId="b"*64, docker=dict(postgres=dict(name="pg", mount="/run/postgres-tls")))
        table = dict(inventory=inv, rows=dict(postgres=dict(certificate="/new/tls/server.crt")))
        net = dict(NetworkID="b"*64, IPAddress="192.0.2.3")
        bind = dict(Type="bind", Destination="/run/postgres-tls", Source="/new/tls", RW=False)
        def inspect():
            raw = json.dumps(["a"*64, "/pg", 5, {"new":net}, [bind]])
            with patch.object(runtime, "docker", return_value=raw):
                return runtime.inspect(table, "postgres")
        self.assertEqual(inspect()[0], "a"*64)
        for changes in (dict(RW=True), dict(Source="/old/tls"), dict(Source="/new/tls/server.crt")):
            with patch.dict(bind, changes), self.assertRaises(ValueError):
                inspect()
        with patch.object(runtime, "docker", return_value=json.dumps(["a"*64, "/pg", 5, {"new":net},
                [bind, dict(bind, Destination="/run/postgres-tls/server.key", Source="/old/server.key")]])):
            with self.assertRaises(ValueError):
                runtime.inspect(table, "postgres")
        with patch.dict(net, NetworkID="e"*64), self.assertRaises(ValueError):
            inspect()

    def test_vectors(self):
        data = json.loads((VECTORS/"vettori.json").read_bytes())
        for name, value in data["vectors"].items():
            with self.subTest(name=name):
                leaf = VECTORS/(name+".pem")
                subprocess.run(["openssl", "verify", "-attime", "1893456000", "-CAfile", VECTORS/"ca.pem",
                                "-no-CApath", "-no-CAstore", "-purpose", "sslclient", leaf],
                               capture_output=True, check=True)
                if value is None:
                    with self.assertRaises(ValueError):
                        identity.verified_identity(leaf)
                else:
                    self.assertEqual(value, identity.verified_identity(leaf))

    def test_issuer(self):
        import sys
        self.enterContext(patch.object(sys, "path", sys.path.copy()))
        from tools.cert_autorenew import issue
        from types import SimpleNamespace
        if os.name == "nt":
            def openssl(label, *args, data=b""):
                return subprocess.run([shutil.which("openssl"), *args], input=data, capture_output=True, check=True)
            self.enterContext(patch.object(issue.certs, "ssl", openssl))
            self.enterContext(patch.object(os, "fsync"))
            self.enterContext(patch.object(issue, "sync_dir"))
        profile = SimpleNamespace(P256=True, HOST="example", LEAF_DAYS=90, CA_DAYS=365,
                                  TARGETS={"issuer.key": (None,)}, CA_NAME="Fixture")
        issue.certs.prepare_pair(self.root, True, profile=profile)
        uri = "spiffe://test/ouf/mcp"
        ca = self.root/"ca.pem"
        row = dict(chain=ca, uri=uri, names=["mcp.example"], usage=["server", "client"])
        for n in ("initial", "a"*64):
            issue.stage(self.root, self.root, issue.sha(ca), n, "mcp", "mcp.example", uri=uri)
            leaf, key = [self.root/n/f for f in ("server.pem", "server.key")]
            identity.validate(row, leaf, key)
            self.assertEqual(identity.verified_identity(leaf), identity.pin(uri))
        self.assertNotEqual(identity.fingerprint(leaf), identity.fingerprint(self.root/"initial/server.pem"))
        for change in (dict(chain=VECTORS/"ca.pem"), dict(names=["other.example"]), dict(uri=uri+"2")):
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                identity.validate(row | change, leaf, key)
        with self.assertRaisesRegex(ValueError, "Chiave"):
            identity.validate(row, leaf, self.root/"initial/server.key")

        # Simulate the issuer unit and the actual client separately. Publication, backup,
        # cryptographic checks and interrupted replacement run on real temporary files.
        live = [self.root/"live.pem", self.root/"live.key"]
        for source, dest in zip(("server.pem", "server.key"), live):
            dest.write_bytes((self.root/"initial"/source).read_bytes())
            dest.chmod(0o600)
        uid = live[0].stat().st_uid
        row.update(files=[dict(path=str(p), uid=uid) for p in live], chain=str(ca), reload="fixture.service",
                   verify="gateway", adapter="internal", certificate=str(live[0]))
        inventory = dict(root=str(self.root), caSha256=issue.sha(ca))
        table = dict(inventory=inventory, rows={"mcp": row})
        previous = identity.fingerprint(live[0])
        actual = adapters.Internal.__init__
        def local(obj, *args):
            actual(obj, *args)
            obj.new = [leaf, key]
        def run(*cmd, **kwargs):
            if cmd[0] == "systemctl":
                return b""
            return json.dumps(dict(client="gateway", role="mcp", challenge=cmd[-1], ok=True,
                                   leafSha256=identity.fingerprint(live[0])))
        if os.name == "nt":
            self.enterContext(patch.object(os, "fchown", create=True))
            self.enterContext(patch.object(adapters, "guard"))
        elif os.geteuid() != 0:
            self.enterContext(patch.object(os, "fchown"))
        self.enterContext(patch.object(adapters.Internal, "probe_path", return_value="probe"))
        self.enterContext(patch.object(adapters.Internal, "__init__", local))
        self.enterContext(patch.object(adapters, "run", run))
        self.enterContext(patch.object(manager.expiry, "monitor", return_value=0))
        original = adapters.atomic
        def fail_second(path, data, uid=None):
            if path == live[1]:
                raise OSError(28, "ENOSPC")
            original(path, data, uid)
        with patch.object(adapters, "atomic", fail_second):
            self.assertEqual(manager.cycle(table, self.root, "mcp", now=100), 75)
        self.assertEqual(manager.cycle(table, self.root, now=999), 75)
        self.assertEqual(manager.cycle(table, self.root, now=1000), 0)
        self.assertEqual(identity.validate(row, *live), identity.fingerprint(leaf))
        self.assertEqual(manager.cycle(table, self.root, "mcp", returning=True, now=1100), 0)
        self.assertEqual(identity.validate(row, *live), previous)

    def test_settings(self):
        rows = {"mcp": dict(adapter="internal")}
        obj = dict(schema="ouf.certificate-settings.v1", author="operatore", date="2026-01-01T00:00:00Z",
                   defaults=dict(hourUTC=1), rows={"mcp": dict(advance=20, windowStartUTC=23, windowHours=2)})
        path = self.root/"settings"
        adapters.save(path, obj)
        cfg, previous = settings.read(rows, path, None)
        self.assertTrue(settings.allowed(0, cfg["mcp"]))
        self.assertFalse(settings.allowed(3600, cfg["mcp"]))
        self.assertEqual(cfg["mcp"]["advance"], 20)
        for override in (dict(days=20), dict(days=91), dict(advance=6), dict(frequencyMinutes=1441),
                         dict(alerts=[]), dict(retryMinutes=[30,15]), dict(windowHours=0),
                         dict(advance=True), dict(issuer="/wrong")):
            bad = obj | dict(date="2026-02-01T00:00:00Z", rows={"mcp": dict(advance=20) | override})
            self.assertEqual(settings.read(rows, path, previous, lambda: bad), (cfg, previous))
        self.assertEqual(settings.read(rows, self.root/"absent", previous), (cfg, previous))

    def test_resume(self):
        class PowerOff(BaseException):
            pass
        for role in ("storage", "r3-provider", "mcp"):
            for cut in (manager.DUE, manager.ISSUED, manager.LIVE, manager.VERIFIED, manager.DONE):
                with self.subTest(role=role, cut=cut):
                    path = self.root/"log"
                    tx = dict(role=role, phase=manager.DUE)
                    adapter = Mock(spec=adapters.Internal if role=="mcp" else adapters.Delegate)
                    def persist():
                        adapters.save(path, tx)
                        if tx["phase"] == cut:
                            raise PowerOff
                    with self.assertRaises(PowerOff):
                        persist()
                        manager.transition(tx, adapter, persist, 0, [15,30])
                    tx = json.loads(path.read_bytes())
                    manager.transition(tx, adapter, lambda: adapters.save(path, tx), 1, [15,30])
                    self.assertEqual(tx["phase"], manager.DONE)
                    adapter.issue.assert_called_once()
                    adapter.publish.assert_called_once()
                    adapter.verify.assert_called_once()

    def test_interrupted_return(self):
        class PowerOff(BaseException):
            pass
        for cut in (manager.RETURN, manager.WAIT):
            tx = dict(role="mcp", phase=manager.LIVE)
            adapter = Mock(spec=adapters.Internal)
            adapter.valid_old.return_value = True
            adapter.verify.side_effect = [manager.flow.NegativeAck(), OSError(), None]
            path = self.root/"return"
            def checkpoint():
                adapters.save(path, tx)
                if tx["phase"] == cut:
                    raise PowerOff
            with self.assertRaises(PowerOff):
                manager.transition(tx, adapter, checkpoint, 0, [15,30])
            tx = json.loads(path.read_bytes())
            for now in (900, 1800):
                manager.transition(tx, adapter, lambda: adapters.save(path, tx), now, [15,30])
            self.assertEqual(tx["result"], "RITORNO")
            self.assertTrue(all(call.args == (True,) for call in adapter.publish.call_args_list))
            adapter.issue.assert_not_called()

    def test_no_second_attempt_during_wait(self):
        for role in ("storage", "r3-provider", "mcp"):
            adapter = Mock(spec=adapters.Internal if role == "mcp" else adapters.Delegate)
            tx = dict(role=role, phase=manager.DUE)
            adapter.issue.side_effect = [OSError(), OSError(), None]
            for now, expected in ((0, 900), (899, 900), (900, 2700), (2699, 2700)):
                manager.transition(tx, adapter, lambda: None, now, [15,30])
                self.assertEqual(tx["retry"], expected)
            manager.transition(tx, adapter, lambda: None, 2700, [15,30])
            self.assertEqual(tx["phase"], manager.DONE)
            self.assertEqual(adapter.issue.call_count, 3)

    def test_return_and_expired(self):
        for valid in (True, False):
            tx = dict(role="mcp", phase=manager.LIVE)
            adapter = Mock(spec=adapters.Internal)
            adapter.verify.side_effect = [manager.flow.NegativeAck(), None]
            adapter.valid_old.return_value = valid
            manager.transition(tx, adapter, lambda: None, 100, [15,30])
            if valid:
                self.assertEqual(tx["result"], "RITORNO")
                adapter.publish.assert_called_once_with(True)
            else:
                self.assertEqual(tx["phase"], manager.WAIT)
                adapter.publish.assert_not_called()
                self.assertEqual(tx["retry"], 1000)
                manager.transition(tx, adapter, lambda: None, 999, [15,30])
                adapter.verify.assert_called_once()
                manager.transition(tx, adapter, lambda: None, 1000, [15,30])
                self.assertEqual(tx["phase"], manager.DONE)

    def test_delegates_after_crash(self):
        import time
        from datetime import datetime, timezone
        for role, adapter in (("storage", "storage"), ("r3-provider", "r3")):
            tx = dict(attempt="a"*64, days=30, advance=10, force=True, started=time.time())
            delegate = adapters.Delegate(self.root, role, dict(adapter=adapter), dict(storageRoot=self.root), tx)
            delegate.path = self.root/role
            with patch.object(adapters, "run") as call:
                delegate.publish()
                adapters.save(delegate.path, dict(attempt=tx["attempt"], status="RINNOVATO",
                                                   completedAt=datetime.now(timezone.utc).isoformat()))
                delegate.publish()
                delegate.verify()
                call.assert_called_once()
                self.assertEqual(tx["result"], "RINNOVATO")

    def test_clock_disk_and_dry_run(self):
        journal = self.root/"giornale.json"
        adapters.save(journal, dict(last=100, items={}))
        before = journal.read_bytes()
        self.assertEqual(manager.cycle({}, self.root, now=99), 75)
        with patch.object(adapters.os, "replace", side_effect=OSError(28, "ENOSPC")), self.assertRaises(OSError):
            adapters.save(journal, dict(last=120))
        self.assertEqual(journal.read_bytes(), before)
        table = self.root/"tls.json"
        adapters.save(table, dict(schema="ouf.certificates.v1", inventory=dict(generation="test"),
                                  rows=dict(mcp=dict(adapter="internal"))))
        with patch.object(manager, "cycle", side_effect=AssertionError):
            self.assertEqual(manager.main([str(table), hashlib.sha256(table.read_bytes()).hexdigest(),
                                           "rinnova", "--riga", "mcp", "--prova"]), 0)
