import hashlib
import os
import stat
from contextlib import nullcontext
from pathlib import Path, PurePosixPath
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from tools.storage import generation as g
from tools.platform_restart import identity
from tools.module_release import frame_spec, generation, install_operation


lab = runpy.run_path(str(Path(__file__).parent / "integration/seaweed_generation.py"))


def example():
    base = PurePosixPath("/srv/lab")
    old = lab["fixture"](base, "earlier", "192.0.2.10", "image", {}, {})
    return lab["fixture"](base, "later", "192.0.2.11", "image", {}, lab["inventory"](old))


class Supervisor(unittest.TestCase):
    """The real shell text, with two harmless programs in place of weed and proxy."""

    def setUp(self):
        busybox = shutil.which("busybox")
        if sys.platform != "linux" or not busybox and not os.environ.get("CI"):
            self.skipTest("Linux e busybox richiesti")
        self.assertTrue(busybox, "busybox assente nella CI")
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        listener = self.enterContext(socket.create_server(("127.0.0.1", 0)))
        for name in ("weed", "docker-proxy"):
            (home/name).write_text("#!/bin/sh\nexec sleep 1000\n")
            (home/name).chmod(0o755)
        script = g.SUPERVISE
        for path, fake in (("/usr/local/bin/weed", home/"weed"), ("/docker-proxy", home/"docker-proxy"),
                           ("/busybox", busybox)):
            self.assertIn(path, script)
            script = script.replace(path, str(fake))
        self.shell = subprocess.Popen([busybox, "sh", "-c", script, "storage", "192.0.2.1",
                                       str(listener.getsockname()[1]), str(home), "server"], start_new_session=True,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.close)
        self.task = Path("/proc")/str(self.shell.pid)
        end = time.monotonic()+10
        def started():
            try:
                return [(Path("/proc")/p/"comm").read_text().strip() for p in self.children()[:2]] == ["sleep"]*2
            except (FileNotFoundError, ProcessLookupError):  # A short-lived child ended between the two reads.
                return False
        while not started():
            self.assertLess(time.monotonic(), end, "programmi non avviati")
            time.sleep(.05)
        time.sleep(1.1)

    def close(self):
        try:
            os.killpg(self.shell.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.shell.wait(10)

    def children(self):
        return (self.task/"task"/str(self.shell.pid)/"children").read_text().split()

    def test_the_process_tree_stays_still_while_the_renewal_checks(self):
        from tools.cert_autorenew import ack
        seen = set()
        for _ in range(50):
            seen.add(ack.processes(self.task))
            time.sleep(.05)
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(seen.pop()), 3)

    def test_either_program_ending_stops_both(self):
        for victim in (0, 1):
            with self.subTest(victim=victim):
                pids = self.children()
                os.kill(int(pids[victim]), signal.SIGKILL)
                self.assertEqual(self.shell.wait(10), 1)
                self.assertFalse(any((Path("/proc")/p).exists() for p in pids))
            if victim == 0:
                self.doCleanups()
                self.setUp()

    def test_term_stops_both_at_once(self):
        pids, since = self.children(), time.monotonic()
        self.shell.terminate()
        self.assertEqual(self.shell.wait(10), 0)
        self.assertLess(time.monotonic()-since, 3)
        self.assertFalse(any((Path("/proc")/p).exists() for p in pids))


class Generation(unittest.TestCase):
    def test_absence_is_explicit_and_exclusive(self):
        cfg = example()
        history = cfg["previous"]
        for invalid in (None, {}, [], {"absent": 1}, {"absent": False},
                        dict(history, absent=True), dict(history, paths=[])):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                g.validate(dict(cfg, previous=invalid), PurePosixPath)
        cfg["previous"] = {"absent": True}
        self.assertEqual(g.validate(cfg, PurePosixPath), PurePosixPath(cfg["root"]))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with self.assertRaisesRegex(ValueError, "INVENTORY"):
                g.separate(root, [])
            with patch.object(g, "docker", return_value="") as engine:
                g.verify_empty(root / "store")
                self.assertEqual([x.args[0] for x in engine.call_args_list], ["ps", "volume"])
                self.assertIn("-aq", engine.call_args_list[0].args)
            for replies in (["stopped"], ["", "volume"]):
                with patch.object(g, "docker", side_effect=replies), self.assertRaisesRegex(ValueError, "NOT_EMPTY"):
                    g.verify_empty(root / "store")
            (root / "store").mkdir()
            with patch.object(g, "docker", return_value=""), self.assertRaisesRegex(ValueError, "NOT_EMPTY"):
                g.verify_empty(root / "store")

    def test_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            old = root / "old"
            old.mkdir()
            g.separate(root / "new", [old])
            for new in (old, old / "journal", root):
                with self.assertRaisesRegex(ValueError, "SHARED"):
                    g.separate(new, [old])
            busy = root / "busy"
            busy.mkdir()
            (busy / "data").touch()
            with self.assertRaisesRegex(ValueError, "NOT_EMPTY"):
                g.separate(busy, [old])

    def test_mcp_release_bind_and_fingerprint(self):
        from tools.module_release import contract, frame, persistent_paths
        profile = dict(module="mcp", migration=dict(installedHistory=list(range(1,43))))
        mount = dict(Type="bind", Destination="/var/lib/ouf-mcp", Source="/srv/test/probes", RW=True)
        bind = dict(Type="bind", Target=mount["Destination"], Source=mount["Source"], ReadOnly=False)
        doc = dict(Config=dict(User="10005:10005", Labels={"ouf.install.plan":"a"*64}),
                   Mounts=[mount], HostConfig=dict(Mounts=[bind]), NetworkSettings=dict(Networks={}))
        for image in ("candidate", "previous"):
            request = frame.request(doc, image)
            self.assertEqual(request["HostConfig"]["Mounts"], [bind])
        persistent_paths.check_persistent_paths(profile, doc)
        pin = contract.digest(frame.frame_mounts(doc))
        for change in (dict(RW=False), dict(Type="volume"), dict(Destination="/tmp")):
            with patch.dict(mount, change), self.assertRaisesRegex(contract.Held, "MCP_PROBE_BIND"):
                persistent_paths.check_persistent_paths(profile, doc)
        with patch.dict(mount, Source="/srv/other/probes"):
            self.assertNotEqual(pin, contract.digest(frame.frame_mounts(doc)))

    def test_wait(self):
        for error in (OSError(28, "disk"), TimeoutError(), g.Wait("S3")):
            with patch.object(g, "apply", side_effect=error):
                self.assertEqual(g.run({})["status"], "RETRY")

    def test_a_dead_server_is_not_a_plain_wait(self):
        with patch.object(g, "apply", side_effect=ConnectionRefusedError()), \
                patch.object(g.site, "SERVER", {"name": "storage"}, create=True):
            for state, reason in (("exited", "STORAGE_STOPPED"), ("running", "ConnectionRefusedError"),
                                  (g.common.Held("STORAGE_ENGINE_INSPECT_EXIT_1"), "ConnectionRefusedError")):
                with patch.object(g, "docker", side_effect=[state]):
                    self.assertEqual(g.run({}), {"status": "RETRY", "reason": reason})

    def test_generation_contract(self):
        cfg = example()
        with patch.object(g.site, "path", PurePosixPath):
            root = g.validate(cfg)
            self.assertEqual(root, PurePosixPath("/srv/lab/later"))
            binds = g.bindings(cfg, root)
            self.assertEqual([m for m in binds["mcp"] if m["mode"] == "rw"],
                             [dict(source=str(root/"probes"), target="/var/lib/ouf-mcp", mode="rw")])
            self.assertEqual({m["target"] for m in binds["ingestion"] if m["mode"] == "rw"},
                             {"/stato/giornale", "/stato/autorita"})
            self.assertEqual({m["target"] for m in binds["udp"] if m["mode"] == "rw"},
                             {"/stato/indice", "/tmp"})
            for key, value, reason in [
                ("ip", "192.0.2.10", "SHARED_GENERATION"),
                ("dataDir", "journal", "SHARED_PATH"),
                ("generation", "earlier", "SHARED_GENERATION")]:
                with patch.dict(cfg, {key: value}), self.assertRaisesRegex(ValueError, reason):
                    g.validate(cfg)
            cfg["renewal"]["clients"]["udp"]["bucket"] = cfg["previous"]["buckets"][0]
            with self.assertRaisesRegex(ValueError, "SHARED_OR_INVALID_BUCKET"):
                g.validate(cfg)

    def test_permissions(self):
        cfg = example()
        leaves = g.layout(cfg)
        for key, module in g.STATE.items():
            uid = cfg["modules"][module]
            self.assertEqual(leaves[key][1:], (uid, uid, 0o700))
        for module, uid in cfg["modules"].items():
            for kind in ("tokens", "config"):
                self.assertEqual(leaves[module + "." + kind][1:], (0, uid, 0o750))
        cfg["spaces"].pop("journal")
        with self.assertRaisesRegex(ValueError, "INCOMPLETE"):
            g.layout(cfg)

    def test_nonempty_on_fresh_only(self):
        profile = dict(journal="/app/journal", inbox="/app/inbox", dockerSocket="/run/docker.sock",
                       generation={})
        bind = dict(source="/srv/data", target="/stato/indice", mode="rw")
        kernel = Mock(wraps=os, O_RDONLY=0, O_NOFOLLOW=32, O_DIRECTORY=64, O_NONBLOCK=128)
        kernel.close = Mock()
        kernel.open.side_effect = lambda name, flags, dir_fd=None: {"/": 1, "srv": 2, "data": 3}[name]
        kernel.fstat.side_effect = lambda fd: Mock(st_uid=42 if fd == 3 else 0, st_gid=42,
                                                  st_mode=stat.S_IFDIR | 0o700, st_dev=1, st_ino=fd)
        kernel.scandir.return_value = nullcontext(iter(["retained"]))
        with patch.object(frame_spec, "os", kernel):
            with self.assertRaisesRegex(frame_spec.SpecHeld, "WRITABLE_NOT_EMPTY"):
                frame_spec.bind_facts(bind, ["/srv"], profile=profile, writable_uid=42, fresh=True)
            frame_spec.bind_facts(bind, ["/srv"], profile=profile, writable_uid=42, fresh=False)
            kernel.scandir.assert_called_once_with(3)

    def test_create_interrupted_before_cid_publication(self):
        cfg = example()
        cid = "a" * 64
        server = dict(cfg["renewal"]["server"], source=Path("config"))
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(g.site, "SERVER", server, create=True), \
             patch.object(g.site, "NETWORK", "test", create=True), \
             patch.object(g.site, "HOST", "new", create=True), \
             patch.object(g.site, "PORT", 9002, create=True):
            root = Path(tmp)
            (root / cfg["dataDir"]).mkdir()
            owner = {"nonce": "fixture"}
            with patch.object(g, "docker", side_effect=["", cid, TimeoutError()]) as engine:
                with self.assertRaises(TimeoutError):
                    g.launch(cfg, root, owner)
                create = engine.call_args_list[1].args
                cmd = create[create.index(server["image"]) + 1:]
            response = [cid, "/" + server["name"], server["image"], "10001:10001", {g.LABEL: "fixture"},
                        cmd, [dict(Type="bind", Source=str(root / cfg["dataDir"]), Destination="/data", RW=True),
                              dict(Type="bind", Source="config", Destination="/config", RW=False),
                              dict(Type="bind", Source=g.BUSYBOX, Destination="/busybox", RW=False),
                              dict(Type="bind", Source=g.PROXY, Destination="/docker-proxy", RW=False)],
                        {"test": dict(IPAMConfig=dict(IPv4Address=cfg["ip"]), Aliases=["new"])}, False, {}, False, ["/busybox"]]
            from tools.module_release.protections import host
            policy = g.encode(host("storage", cfg["memoryBytes"]))
            with patch.object(g, "docker", side_effect=[cid, g.encode(response), policy, "ok"]) as engine, \
                 patch.object(g, "publish") as publish:
                self.assertEqual(g.launch(cfg, root, owner), cid)
                self.assertEqual([x.args[0] for x in engine.call_args_list], ["ps", "inspect", "inspect", "start"])
                publish.assert_called_once_with(root / "cid", cid.encode())
            response[4] = {g.LABEL: "foreign"}
            with patch.object(g, "docker", side_effect=[cid, g.encode(response)]):
                with self.assertRaisesRegex(ValueError, "OWNER_DRIFT"):
                    g.launch(cfg, root, owner)

    def test_alias_and_symlink(self):
        p = PurePosixPath
        mounts = [(p("/"), "8:1", p("/")), (p("/srv/alias"), "8:1", p("/srv/old"))]
        self.assertEqual(g.backing(p("/srv/alias/udp"), mounts), g.backing(p("/srv/old/udp"), mounts))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            with patch.object(Path, "is_symlink", return_value=True), self.assertRaisesRegex(ValueError, "SYMLINK"):
                g.separate(base / "new", [base / "old"])

    def test_probe_replay_and_conflict(self):
        cfg = example()
        row = g.renewal(cfg, Path("new"))["clients"]["onboarding"]
        row["label"] = "onboarding"
        body = g.probe(cfg["generation"], row["label"])
        for answers, methods in [
            ([(404, b""), (200, b""), (404, b""), (200, b"")], ["HEAD", "PUT", "GET", "PUT"]),
            ([(200, b""), (404, b""), (200, b"")], ["HEAD", "GET", "PUT"]),
            ([(200, b""), (200, body)], ["HEAD", "GET"])]:
            with patch.object(g, "request", side_effect=answers) as request:
                g.seed(cfg, (), row)
                self.assertEqual([call.args[2] for call in request.call_args_list], methods)
        with patch.object(g, "request", side_effect=[(200, b""), (200, b"different")]), \
                self.assertRaisesRegex(ValueError, "PROBE_CONFLICT"):
            g.seed(cfg, (), row)

    def test_client_policy_and_cross_denial(self):
        cfg = example()
        profile = g.renewal(cfg, Path("new"))
        clients = [dict(row, label=role) for role, row in profile["clients"].items()]
        iam = {"identities": [{"credentials": [{"accessKey": role, "secretKey": "fixture"}]}
                              for role in g.ROLES]}
        for row in clients:
            policy = g.policy(row, cfg["prefixes"][row["label"]])
            for statement in policy["Statement"]:
                self.assertTrue(all(resource.split(":::")[1].split("/")[0] == row["bucket"]
                                    for resource in statement["Resource"]))
                self.assertNotIn("s3:*", statement["Action"])
        with patch.object(g.site, "CLIENTS", clients, create=True):
            answers = []
            for role in g.ROLES:
                answers += [(200, g.probe("later", role)), (403, b"")]
            with patch.object(g, "request", side_effect=answers):
                g.verify(cfg, iam, False)
            with patch.object(g, "request", side_effect=[answers[0], (200, b"")]), \
                    self.assertRaisesRegex(ValueError, "CROSS_READ"):
                g.verify(cfg, iam, False)

    def test_inherited_writable_rejected(self):
        with self.assertRaisesRegex(Exception, "SEPARATE_WRITABLE_PATHS"):
            generation.plan_binding({"module": "udp", "migration": {}}, None,
                                    {"Mounts": [{"Source": "/old", "RW": True}]}, {}, {})
        for previous in ({}, {"previousWritablePaths": ["/old"]}):
            with self.assertRaisesRegex(Exception, "SEPARATE_WRITABLE_PATHS"):
                install_operation.installation_plan({"generation": previous},
                    None, {}, {"HostConfig": {"Mounts": [{"Source": "/old/journal"}]}}, {}, False)

    def test_empty_writable_inventory_needs_fresh_instance_receipt(self):
        for source in (None, "prior"):
            body = dict(operation="module-database-bootstrap", module="udp", database="db", role="writer",
                        source=None, ip="192.0.2.3", instanceSha256="a"*64, system="new",
                        postgresCid="pg", sourceSystem=source, networkId="net")
            stamp = generation.digest(body)
            receipt = dict(body, status="CREATED", planSha256=stamp, databaseOid="1", roleOid="2")
            peer = dict(body, dockerSocket="/socket", sourceCid=source, image="pg17", initialImage="pg17")
            profile = dict(module="udp", journal="/journal", networks={"n":{"ipv4": body["ip"]}},
                           dockerSocket="/socket", generation=dict(bootstrapSha256=stamp, database="db",
                           role="writer", previousWritablePaths=[]))
            with patch.object(Path, "is_file", return_value=True), \
                    patch.object(generation.op, "read", side_effect=[receipt, body]), \
                    patch.object(generation.instance, "approved", return_value=peer):
                if source is None:
                    self.assertEqual(generation.approved_target(profile, None), receipt)
                else:
                    with self.assertRaisesRegex(Exception, "WRITABLE_INVENTORY_REQUIRED"):
                        generation.approved_target(profile, None)

    def test_renewable_credentials_require_nonrecursive_directory(self):
        profile = dict(journal="/srv/journal", inbox="/srv/inbox", dockerSocket="/run/docker.sock",
                       container="new", generation={}, install=dict(user="11001:11001", failedName="failed",
                       bindRoots=["/srv/new"], binds=[dict(source="/srv/new/s3", target="/storage", mode="dirRo")],
                       env=[dict(name="AWS_SHARED_CREDENTIALS_FILE", value="/storage/credentials")]))
        frame_spec.install_shape(profile)
        for mode in ("ro", "rw"):
            profile["install"]["binds"][0]["mode"] = mode
            with self.assertRaisesRegex(frame_spec.SpecHeld, "FILE_ENV_REQUIRES_RO_BIND"):
                frame_spec.install_shape(profile)

    def test_install_reader(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(identity, "custody"):
            state = Path(tmp)
            journal, run = state / "journal", state / "12"
            plan = dict(module="udp", operation="module-install", ci=dict(imageId="image"),
                        preconditions=dict(bindCustody=[], networks={}))
            stamp = identity.digest(plan)
            root = journal / stamp
            root.mkdir(parents=True)
            run.mkdir()
            cid = "b" * 64
            receipt = dict(operation="module-install", status="READY", cid=cid, imageId="image",
                           planSha256=stamp, frameSha256="a" * 64)
            def save(path, data):
                path.write_bytes(g.encode(data))
            save(state / "module-udp.installed", dict(run="12", phase="apply", planSha256=stamp))
            save(root / "plan.json", plan)
            save(root / "created.json", {"cid": cid})
            save(root / "generation.json", dict(cid=cid, generation="a" * 64))
            save(root / "signal.json", dict(cid=cid, generation="a" * 64))
            save(root / "receipt.json", receipt)
            save(run / "apply.result", receipt)
            save(run / "plan", dict(status="PLANNED", plan=plan, planSha256=stamp))
            save(run / "approvals", ["apply"])
            save(run / "apply.review", dict(review="e" * 64, request=dict(module="udp", operation="module-install",
                                             phase="apply", run="12", digest=stamp)))
            engine = Mock(cfg={"generation": {}})
            engine.install_frame.return_value = (cid, stamp, [], {})
            args = (dict(module="udp", journalRoot=str(journal)), state,
                    dict(journal=str(journal), container="candidate", module="udp", install={}, networks={},
                         gate=dict(command=["java"])),
                    "candidate", dict(Id=cid, Image="image", Config=dict(Entrypoint=["sh"])), engine, {})
            self.assertEqual(identity.install_gate(*args), (["sh"], ["java"]))
            save(run / "apply.result", dict(receipt, cid="c" * 64))
            with self.assertRaisesRegex(identity.Held, "INSTALL_RECEIPT_DRIFT"):
                identity.install_gate(*args)
            save(run / "apply.result", receipt)
            (root / "park-intent.json").touch()
            with self.assertRaises(identity.OpenTransaction):
                identity.install_gate(*args)

    def test_probe(self):
        a = g.probe("new", "udp")
        self.assertNotEqual(a, g.probe("old", "udp"))
        self.assertNotEqual(a, g.probe("new", "onboarding"))
        self.assertEqual(g.sha(a), hashlib.sha256(a).hexdigest())
