"""Only disposable files and offline systemd/lease observations."""
import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools.site_profile import detach_guard as guard


class Guard(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.units = {k:self.temp/k for k in ("guard", "docker")}
        for key, path in self.units.items():
            path.write_bytes(key.encode())
        self.enterContext(patch.object(guard, "custody"))
        self.enterContext(patch.object(guard, "unit_custody"))
        self.work = self.temp/"backup"
        self.check = Mock(return_value={"window":"a"*64})
        self.readback = Mock(return_value={"dropins":["untouched"]})
        self.reload = Mock()
        self.args = self.units, self.work, self.check, self.reload, self.readback
        self.pin = guard.transition("plan", None, *self.args)

    def test_window_and_systemd_binding(self):
        boot = guard.boot
        state = self.temp / "state"
        parent = state/"17"
        parent.mkdir(parents=True)
        args = SimpleNamespace(install_root=str(self.temp), systemctl="ctl", systemctl_sha256="b"*64,
                               nft="nft", nft_sha256="c"*64)
        draft = dict(modules=dict(semantic=dict(install={})), inventories=dict(semantic=dict(artifact={})),
                     instance=dict(dockerSocket="/fixture"), origin=dict(modules={}))
        batch = dict(draft, status="CREATED", instanceReceipt={"system":"12"}, receipts={"semantic":{}})
        proposal = dict(request=dict(run="17", until="2099-01-01T00:00:00Z"),
                        batchSha256=guard.digest(draft), draft=dict(path="draft", sha256="a"*64))
        tables = {k:dict(nftables=[{"set":{"name":"fixture"}}]) for k in ("inet","bridge")}
        kernel = dict(generation=2, tableName="example")
        owner = dict(commonLockFile="lock", kernel=kernel, nftPath=args.nft, nftSha256=args.nft_sha256,
                     expectedStructureHash=boot.digest(boot.structure(tables)), binding=dict(transaction="abc"),
                     journalFile="journal")
        journal = dict(owner["binding"], state="QUIESCED", leaseAuthorized=False, startAuthorized=False)
        pointer = dict(observerFile="/observer", observerHash="b"*64)
        receipt = dict(generation=2, schema="ouf.semantic-lease-kernel-generation.v1", closure={"runner":"a"*64},
                       directory="/example", runner="runner", bootProfile=dict(path="profile", sha256="a"*64),
                       configurationHash=boot.digest(owner))
        sources = {"tools/semantic_lease_kernel_migration/"+k:v for k,v in
                   (("boot_dispatcher.py","b"*64), ("boot_runner_v2.py","a"*64))}
        signature = dict(runtimeConfigurationSha256="a"*64, lease=dict(leaseStructureHash=owner["expectedStructureHash"],
                         ownerConfigurationSha256=receipt["configurationHash"]))
        data = {"d213.json":batch, "draft":draft, "plan":proposal, "journal":journal, "owner":owner,
                "approvals":["apply"], "runner":{}, "1.json":{},
                "bootstrap.result":dict(instanceReceipt=batch["instanceReceipt"], bootstrapReceipts=batch["receipts"],
                                        batchSha256=guard.digest(draft)),
                "apply.review":dict(request=dict(proposal["request"],phase="apply",digest=guard.digest(proposal))),
                "d213-active":dict(run="17", digest=guard.digest(proposal)),
                "profile":dict(coordinatedConfiguration="owner",coordinatedConfigurationHash=receipt["configurationHash"],
                               bootConfiguration="conf",bootConfigurationHash="d"*64),
                "conf":dict(lockFile="lock", kernel=kernel, nftPath=args.nft,
                            expectedFootprint=boot.digest(boot.stable(tables)))}
        (parent/"bootstrap.result").touch()
        obs = dict(candidates={k:dict(cid=str(i)*64, docker=dict(Status="exited", Running=False, Pid=0, RestartPolicy="no"),
                                     epoch=dict(state="DELETED", live=False)) for i,k in enumerate(guard.operate.ROLES,1)},
                   tables={k:dict(inet=False, bridge=False) for k in guard.operate.ROLES},
                   configurationSha256="a"*64, authorization=dict(sequence=1,sha256="b"*64))
        command = "/python -I -B /observer --pointer "+guard.POINTER+" --self-sha256 "+"b"*64
        self.units["guard"].write_text("[Unit]\nBefore=docker.service other.service\n[Service]\nExecStart="+command)
        self.units["docker"].write_text("ExecStartPre="+command)
        self.enterContext(patch.dict(guard.UNITS,{k:str(p) for k,p in self.units.items()}))
        enabled = {guard.OLD}
        calls = []
        def systemctl(_, argv):
            if argv[0] in ("disable", "enable", "stop", "start"):
                calls.append(argv)
                if argv[0] == "disable":
                    enabled.discard(argv[-1])
                elif argv[0] == "enable":
                    enabled.add(argv[-1])
                return b""
            if argv == ["daemon-reload"]:
                return b""
            attached = self.units["docker"].exists()
            props = {"docker.service":dict(MainPID="4", DropInPaths=guard.UNITS["docker"] if attached else "",
                    Requires=guard.GUARD if attached else "", ExecStartPre=command if attached else ""),
                    guard.GUARD:dict(ExecStart=command, FragmentPath=guard.UNITS["guard"]),
                    guard.operate.I.UNIT:dict(ActiveState="inactive",UnitFileState="disabled",MainPID="0",ControlPID="0")}
            props[guard.OLD] = dict(UnitFileState="enabled" if guard.OLD in enabled else "disabled",
                                     ActiveState="inactive", MainPID="0", ControlPID="0", LoadState="loaded",
                                     Wants=guard.GUARD, After=guard.GUARD)
            if argv[1] not in props:
                return b"LoadState=not-found"
            values = dict(NeedDaemonReload="no", **props.get(argv[1], dict(LoadState="not-found")))
            return "\n".join(k+"="+values.get(k,"") for k in argv[-1].split("=")[1].split(",")).encode()
        def mock(obj, name, **kw):
            return self.enterContext(patch.object(obj, name, **kw))
        mock(guard, "lock_site")
        mock(guard, "bindings", return_value=(args,sources))
        mock(boot, "command", side_effect=systemctl)
        mock(boot, "ancestors")
        mock(boot, "tables", return_value=tables)
        mock(boot, "sealed_receipt", return_value=(pointer,receipt))
        mock(boot, "private", side_effect=lambda path,*a:json.dumps(data[Path(path).name]).encode())
        mock(boot, "lock", return_value=nullcontext())
        mock(boot, "directory_lock", return_value=nullcontext())
        mock(guard.operate.I, "operation_locks", return_value=nullcontext())
        mock(guard.operate.I.A, "validate", return_value=signature)
        observer = mock(guard.operate, "observe", return_value=obs)
        def run(action, pin=None):
            return guard.run(action, self.temp, state, self.temp, pin)
        mock(guard.instance, "source_proof", return_value={})
        mock(guard.instance, "verify_stopped")
        mock(guard, "stop_source")
        proposal["sourceIds"] = {}
        data["d213-active"]["digest"] = guard.digest(proposal)
        data["apply.review"]["request"]["digest"] = guard.digest(proposal)
        pin = run("plan")
        with patch.dict(data["d213-active"], run="18"), self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
            run("apply", pin)
        with patch.dict(journal, state="QUIESCING"), self.assertRaisesRegex(ValueError, "LEASE_NOT_CLOSED"):
            run("apply", pin)
        self.assertEqual(run("apply", pin), "DETACHED")
        self.assertFalse(enabled)
        with patch.dict(data["d213-active"], run="18"), self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
            run("restore", pin)
        (parent/"semantic.run").touch()
        self.assertEqual(run("withdraw", pin), "WITHDRAWN")
        self.assertTrue((parent/"guard-retirement/withdrawn.json").exists())
        self.assertFalse(enabled)
        with patch.object(guard, "verify_return", side_effect=ValueError("WRITER_ACTIVE")), self.assertRaisesRegex(ValueError, "WRITER_ACTIVE"):
            run("restore", pin)
        self.assertFalse(enabled)
        self.assertFalse(self.units["docker"].exists())
        mock(guard, "verify_return")
        observer.side_effect = AssertionError("restore must work with Docker unavailable")
        self.assertEqual(run("restore", pin), "RESTORED")
        self.assertEqual(calls[-1], ["enable", guard.OLD])
        self.assertIn("Before=other.service", self.units["guard"].read_text())
        self.assertNotIn("docker.service", self.units["guard"].read_text())
        self.assertFalse(self.units["docker"].exists())

    def test_renewal_restores_only_the_verified_files(self):
        tls = self.temp/"lib/r3_cert"
        tls.mkdir(parents=True)
        for name in ("r3.py", "runbooks.py", "pipeline.py"):
            (tls/name).write_bytes(b"synthetic")
        (tls/"profile.json").write_text(json.dumps(dict(runbooks={})))
        files = sorted(p.relative_to(self.temp).as_posix() for p in tls.iterdir())
        (self.temp/"managed-files.json").write_text(json.dumps(files))
        saved = guard.renewal_files(self.temp)
        (tls/"r3.py").unlink()
        guard.restore_renewal(self.temp, saved, self.pin)
        self.assertEqual((tls/"r3.py").read_bytes(), b"synthetic")
        (tls/"r3.py").write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "FOREIGN"):
            guard.restore_renewal(self.temp, saved, self.pin)
        self.assertEqual((tls/"r3.py").read_bytes(), b"foreign")

    def test_unrelated_hard_link_is_never_reconciled(self):
        guard.transition("apply", self.pin, *self.args)
        path = self.units["guard"]
        path.write_bytes(b"guard")
        guard.os.link(path, self.temp/"foreign")
        with self.assertRaisesRegex(ValueError, "FOREIGN"):
            guard.transition("restore", self.pin, *self.args)
        self.assertEqual(path.stat().st_nlink, 2)

    def test_interrupted_detach_resumes_same_pin(self):
        self.reload.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            guard.transition("apply", self.pin, *self.args)
        self.reload.side_effect = None
        self.assertEqual(guard.transition("apply", self.pin, *self.args), "DETACHED")
        self.assertEqual(guard.transition("apply", self.pin, *self.args), "DETACHED")
        self.assertEqual(guard.transition("restore", self.pin, *self.args), "RESTORED")

    def test_foreign_temporary_preserved(self):
        guard.transition("apply", self.pin, *self.args)
        tmp = self.temp/(".guard."+self.pin)
        tmp.write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "FOREIGN"):
            guard.transition("restore", self.pin, *self.args)
        self.assertEqual(tmp.read_bytes(), b"foreign")

    def test_previous_database_resume_after_start_reply_lost(self):
        batch = dict(instance={}, origin=dict(sourceCid="old"))
        proof = dict(postgres=dict(cid="old", startedAt="first"))
        live = dict(postgres=dict(cid="old", startedAt="second"))
        rt = Mock()
        state = dict(Running=True)
        rt.inspect.return_value = dict(State=state)
        rt.stop.side_effect = lambda _: state.update(Running=False)
        def lost_reply(cid):
            state.update(Running=True)
            raise KeyboardInterrupt
        rt.start.side_effect = lost_reply
        self.work.mkdir()
        with patch.object(guard.instance, "Docker", return_value=rt), patch.object(
                guard.instance, "source_proof", side_effect=[proof,live]), patch.object(guard.instance,"verify_stopped"):
            guard.stop_source(batch, proof, {}, self.work, self.pin)
            with self.assertRaises(KeyboardInterrupt):
                guard.resume_source(batch, proof, {}, self.work, self.pin)
            guard.resume_source(batch, proof, {}, self.work, self.pin)
            guard.resume_source(batch, proof, {}, self.work, self.pin)
        rt.start.assert_called_once_with("old")

    def test_interrupted_unit_link(self):
        guard.transition("apply", self.pin, *self.args)
        link = guard.os.link
        def lose_reply(src, dst):
            link(src, dst)
            raise KeyboardInterrupt
        with patch.object(guard.os, "link", lose_reply), self.assertRaises(KeyboardInterrupt):
            guard.transition("restore", self.pin, *self.args)
        self.assertEqual(guard.transition("restore", self.pin, *self.args), "RESTORED")
        self.assertTrue(self.units["guard"].stat().st_nlink == 1)

    def test_return_without_guard(self):
        guard.transition("apply", self.pin, *self.args)
        self.assertTrue(all(not path.exists() for path in self.units.values()))
        self.readback.assert_called_with(False)
        guard.transition("restore", self.pin, *self.args)
        self.readback.assert_called_with(False)
        self.assertFalse(self.units["docker"].exists())
        self.assertEqual(self.units["guard"].read_bytes(), b"guard")
        self.assertTrue((self.work/"backup.json").is_file())
        with self.assertRaises(ValueError):
            guard.transition("apply", self.pin, *self.args)

    def test_other_dropins_preserved(self):
        self.readback.side_effect = [self.readback.return_value, {"dropins":[]}, self.readback.return_value]
        with self.assertRaisesRegex(ValueError, "OTHER_DOCKER_BINDINGS_CHANGED"):
            guard.transition("apply", self.pin, *self.args)
        guard.transition("restore", self.pin, *self.args)
        self.assertFalse(self.units["docker"].exists())
        self.assertEqual(self.units["guard"].read_bytes(), b"guard")

    def test_cut_after_first_file(self):
        unlink = Path.unlink
        def fail(path, *args, **kwargs):
            if path == self.units["guard"]:
                raise OSError
            return unlink(path, *args, **kwargs)
        with patch.object(Path, "unlink", fail), self.assertRaises(OSError):
            guard.transition("apply", self.pin, *self.args)
        guard.transition("restore", self.pin, *self.args)
        self.assertFalse(self.units["docker"].exists())
        self.assertEqual(self.units["guard"].read_bytes(), b"guard")
    def test_reload_failure(self):
        self.reload.side_effect = [OSError(), None]
        with self.assertRaises(OSError):
            guard.transition("apply", self.pin, *self.args)
        guard.transition("restore", self.pin, *self.args)
        self.assertFalse(self.units["docker"].exists())
        self.assertEqual(self.units["guard"].read_bytes(), b"guard")

    def test_power_loss_and_foreign_file(self):
        self.reload.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            guard.transition("apply", self.pin, *self.args)
        self.reload.side_effect = None
        self.units["docker"].write_bytes(b"other")
        with self.assertRaises(ValueError):
            guard.transition("restore", self.pin, *self.args)
        self.assertEqual(self.units["docker"].read_bytes(), b"other")
        self.units["docker"].unlink()
        guard.transition("restore", self.pin, *self.args)
        self.assertFalse(self.units["docker"].exists())
        self.assertEqual(self.units["guard"].read_bytes(), b"guard")
        self.assertTrue((self.work/"restoring.json").is_file())

    def test_backup_drift(self):
        guard.transition("apply", self.pin, *self.args)
        (self.work/"backup.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "BACKUP_DRIFT"):
            guard.transition("restore", self.pin, *self.args)
        self.assertFalse(any(path.exists() for path in self.units.values()))
    def test_no_change_on_drift(self):
        self.check.return_value = {"window":"b"*64}
        with self.assertRaises(ValueError):
            guard.transition("apply", self.pin, *self.args)
        self.assertFalse(self.work.exists())
        self.reload.assert_not_called()

    def test_preconditions(self):
        journal = dict(state="BLOCKED", leaseAuthorized=False, startAuthorized=False)
        tables = {k:dict(nftables=[{"set":{}}]) for k in ("inet","bridge")}
        row = dict(docker=dict(Status="exited", Running=False, Pid=0, RestartPolicy="no"),
                   epoch=dict(state="DELETED", live=False))
        roles = ("adapter","southbound")
        obs = dict(candidates={k:row for k in roles}, tables={k:dict(inet=False, bridge=False) for k in roles})
        for state in ("BLOCKED","QUIESCED"):
            guard.closed(obs, dict(journal, state=state), tables)
        for obj, change in [(journal,dict(state="QUIESCING")), (journal,dict(startAuthorized=True)),
                            (journal,dict(leaseAuthorized=True)), (row["docker"],dict(Running=True)),
                            (row["docker"],dict(RestartPolicy="always")), (row["epoch"],dict(live=True)),
                            (obs["tables"]["adapter"],dict(bridge=True)),
                            (tables["inet"]["nftables"][0]["set"],dict(elem=[1]))]:
            with patch.dict(obj,change), self.assertRaises(ValueError):
                guard.closed(obs, journal, tables)
