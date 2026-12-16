"""Engine double. No host paths or tenant credentials are opened."""
import json
from pathlib import Path
import runpy
import stat
import unittest
from unittest.mock import patch

import test_module_release as fx
import test_module_release_ready_return as ready
from tools.module_release import config_delta, frame_spec, operation, persistent_paths as paths, return_operation


class Engine(ready.Engine):
    peers = ()
    tamper = False

    def api(self, method, path, **kwargs):
        if path == "/containers/json?all=1":
            return [*[{k: peer[k] for k in ("Id", "State", "Mounts")} for peer in self.peers],
                    *[{"Id": cid, "State": doc["State"]["Status"], "Mounts": doc["Mounts"]}
                      for cid, doc in self.docs.items()]]
        for peer in self.peers:
            if path == "/containers/" + peer["Id"] + "/json":
                return peer
        return super().api(method, path, **kwargs)

    def create(self, name, request):
        cid = super().create(name, request)
        doc = self.docs[cid]
        doc["Mounts"] = []
        for mount in doc["HostConfig"]["Mounts"]:
            rw = not mount.get("ReadOnly")
            doc["Mounts"].append(dict(Type="bind", Source=mount["Source"], Destination=mount["Target"],
                                      Mode="rw" if rw else "ro", RW=rw, Propagation="rprivate"))
            if rw:
                mount.pop("ReadOnly", None)
        if self.tamper:
            doc["Mounts"][0]["RW"] = False
        return cid

    def start(self, cid):
        assert not any(d["State"]["Running"] for d in self.docs.values())
        super().start(cid)


class DirectoryRelease(unittest.TestCase):
    def setUp(self):
        case = fx.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.p = case.p
        self.rt = Engine(self.p, case.rt.blob)
        old = self.rt.docs[fx.OLD]
        old["Mounts"] = []
        old["Config"]["User"] = "2001:2001"
        self.rows = json.loads((fx.ROOT / "profiles/row-model/csv-v2.example.json").read_bytes())["directories"]["ingestion"]
        self.p.update(bindRoots=["/srv/example"], migration={"mode": "none", "rollbackCompatible": True},
                      configDelta={"directories": self.rows})
        self.facts = {row["source"]: dict(dev=1, ino=i, uid=row["uid"], gid=row["gid"],
                                          mode=stat.S_IFDIR | int(row["permissions"], 8))
                      for i, row in enumerate(self.rows)}
        def facts(row, *args, **kwargs):
            return {}, self.facts[row["source"]]
        self.enterContext(patch.object(frame_spec, "bind_facts", side_effect=facts))
        root = paths.absolute_path("/")
        self.parse_roots = paths.mount_roots
        self.roots = {root: ("8:1", root)}
        self.enterContext(patch.object(paths, "mount_roots", return_value=self.roots))
        self.samefile = self.enterContext(patch.object(paths.os.path, "samefile", return_value=False))
        self.mounted = self.enterContext(patch.object(paths, "mounted"))
        self.durable = self.enterContext(patch.object(paths, "durable"))

    def plan(self):
        return operation.plan(self.p, self.rt)

    def test_create_rotation_and_return(self):
        plan = self.plan()
        self.assertEqual(plan["status"], "PLANNED", plan)
        review = runpy.run_path(str(fx.ROOT / ".github/scripts/release_review.py"))
        self.assertEqual(len(review["delta_lines"](plan["plan"])), 4)
        self.assertNotIn("/srv/", json.dumps(plan))
        stamp = plan["planSha256"]
        result = operation.apply(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertTrue(self.mounted.called)
        self.assertTrue(any(probe for (_, probe), _ in self.durable.call_args_list))
        new = self.rt.inspect(fx.NEW)
        self.assertEqual([m["RW"] for m in new["Mounts"]], [True, True, False, False])
        self.assertEqual(config_delta.expected_after(new, self.p["configDelta"]), new)
        self.assertTrue(all(m["BindOptions"]["NonRecursive"] for m in new["HostConfig"]["Mounts"]))
        # An urgent return to an unmounted baseline does not need new credentials.
        self.facts.clear()
        result = return_operation.run(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "ROLLED_BACK", result)
        self.assertEqual(self.rt.inspect(fx.NEW)["Mounts"], new["Mounts"])
        self.assertTrue(self.rt.inspect(fx.OLD)["State"]["Running"])

    def retain_directories(self, phase="install"):
        from tests.test_csv_v2_direct import direct_export
        from tools.row_model_profiles import profile

        self.export = direct_export()
        # Onboarding does not require the Flyway binding of the other two modules.
        rows = self.export["directories"]["onboarding"]
        self.facts = {row["source"]: dict(dev=1, ino=i, uid=row["uid"], gid=row["gid"],
                                          mode=stat.S_IFDIR | int(row["permissions"], 8))
                      for i, row in enumerate(rows)}
        fragment = profile.csv_retention(self.export, phase)["onboarding"]
        del self.p["configDelta"]
        old = config_delta.expected_after(self.rt.docs[fx.OLD], {"directories": rows})
        for mount in old["Mounts"]:
            mount["Mode"] = "rw" if mount["RW"] else "ro"
        self.rt.docs[fx.OLD] = old
        old["Config"]["Env"] += [k + "=" + v for k, v in fragment["csvV2"]["expected"].items() if v is not None]
        self.p.update(fragment, module="onboarding")
        return old

    def test_image_only_retains_directory_proofs(self):
        old = self.retain_directories()
        plan = self.plan()
        self.assertEqual(plan["status"], "PLANNED", plan)
        self.assertNotIn("configDeltaSha256", plan["plan"])
        self.assertNotIn("approvalLines", plan["plan"])
        stamp = plan["planSha256"]
        result = operation.apply(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertTrue(self.mounted.called)
        self.assertEqual(self.rt.inspect(fx.NEW)["Mounts"], old["Mounts"])

    def test_active_csv_image_update_keeps_source_private(self):
        old = self.retain_directories("direct")
        data = self.export
        plan = self.plan()
        self.assertEqual(plan["status"], "PLANNED", plan)
        result = operation.apply(self.p, plan["planSha256"], self.rt)
        self.assertEqual(result["status"], "READY", result)
        self.assertTrue(self.mounted.called)
        self.assertEqual(self.rt.inspect(fx.NEW)["Config"]["Env"], old["Config"]["Env"])
        public = json.dumps([plan, result])
        journal = Path(self.p["journal"]) / plan["planSha256"]
        private = {"baseline.private.json", "return-frame.json"}
        public += "".join(f.read_text() for f in journal.iterdir() if f.is_file() and f.name not in private)
        self.assertIn("fingerprintRun", plan["plan"])
        for value in (self.p["csvV2"]["export"], operation.digest(data), data["owners"]["tenant"], data["owners"]["issuer"],
                      data["owners"]["csvGatewayPeer"], "rowControlRoutes", "/srv/"):
            self.assertNotIn(value, public)

    def late_writer(self):
        original = operation.reviewed.release_gate

        def conflict(*args):
            gate = original(*args)
            self.rt.peers = [dict(Id="peer", State="running",
                                  Mounts=[dict(Type="bind", Source="/srv", RW=True)])]

            return gate

        stamp = self.plan()["planSha256"]
        with patch.object(operation.reviewed, "release_gate", side_effect=conflict):
            result = operation.apply(self.p, stamp, self.rt)
        self.assertTrue(self.rt.peers, result)
        self.assertIn("gate:" + fx.NEW[0], self.rt.events)
        self.assertNotIn("signal:" + fx.NEW[0], self.rt.events)
        self.assertFalse((Path(self.p["journal"]) / stamp / "release-signal.json").exists())

    def test_late_writer_with_delta(self):
        self.late_writer()

    def test_late_writer_image_only(self):
        self.retain_directories()
        self.late_writer()

    def writer_during_record(self, restoring):
        self.retain_directories()
        stamp = self.plan()["planSha256"]
        if restoring:
            self.assertEqual(operation.apply(self.p, stamp, self.rt)["status"], "READY")
        original = operation.record
        marker = "restore-dispatch.json" if restoring else "release-signal.json"

        def conflict(root, name, data):
            original(root, name, data)
            if name == marker:
                self.rt.peers = [dict(Id="peer", State="running",
                                      Mounts=[dict(Type="bind", Source="/srv", RW=True)])]

        with patch.object(operation, "record", side_effect=conflict):
            execute = return_operation.run if restoring else operation.apply
            result = execute(self.p, stamp, self.rt)
        self.assertTrue(self.rt.peers, result)
        self.assertNotIn("signal:" + (fx.OLD if restoring else fx.NEW)[0], self.rt.events)
        self.assertEqual(result["status"], "HELD", result)

    def test_writer_at_forward_dispatch(self):
        self.writer_during_record(False)

    def test_writer_at_return_dispatch(self):
        self.writer_during_record(True)

    def test_closed(self):
        original = self.rows[0]
        for change in (dict(mode="ro"), dict(mode="dirRw"), dict(uid=True), dict(permissions="0777"),
                       dict(extra=False), dict(sha256="0"*64), dict(root="/srv"), dict(source="/etc"),
                       dict(target="/proc"), dict(target="/run/lot/more"), dict(target="/a/../b"),
                       dict(source=self.rows[1]["source"]), dict(source="/srv/example")):
            self.rows[0] = dict(original, **change)
            with self.subTest(change=change):
                self.assertEqual(self.plan()["status"], "HELD")
        self.rows[0] = original
        self.rt.docs[fx.OLD]["HostConfig"]["Tmpfs"] = {"/data": "rw"}
        self.assertEqual(self.plan()["reason"], "MOUNT_TARGET_OVERLAP")

    def test_access_drift_and_foreign_writer(self):
        stamp = self.plan()["planSha256"]
        facts = self.facts[self.rows[0]["source"]]
        for key in ("uid", "gid", "mode"):
            facts[key] += 1
            self.assertEqual(self.plan()["reason"], "DIRECTORY_ACCESS_CHANGED")
            facts[key] -= 1
        facts["ino"] += 100
        self.assertEqual(operation.apply(self.p, stamp, self.rt)["reason"], "PLAN_CHANGED")
        self.rt.peers = [dict(Id="peer", State="paused", Mounts=[dict(Type="bind", Source="/srv", RW=True)])]
        self.assertEqual(self.plan()["reason"], "DIRECTORY_WRITER_CONFLICT")
        self.assertTrue(all(event.startswith("probe:") for event in self.rt.events))

    def test_physical_parent_conflict(self):
        def identity(value):
            return str(value).replace("/alias", "/srv/example")
        self.samefile.side_effect = lambda a, b: identity(a) == identity(b)
        for other in ("/alias", "/alias/directory/nested"):
            with self.subTest(other=other):
                mount = dict(Type="bind", Source=other, RW=True, Destination="/legacy")
                self.rt.peers = [dict(Id="peer", State="running", Mounts=[mount])]
                self.assertEqual(self.plan()["reason"], "DIRECTORY_WRITER_CONFLICT")
                self.rt.peers = []
                old = self.rt.docs[fx.OLD]
                old["Mounts"] = [mount]
                with self.assertRaisesRegex(operation.Held, "DIRECTORY_SOURCE_OVERLAP"):
                    paths.verify_directories(self.p, self.rt, old, predecessor=True)
                old["Mounts"] = []
        self.assertEqual(self.plan()["status"], "PLANNED")

    def test_bind_hides_all_visible_parents(self):
        # /elsewhere is a direct bind of a child of the journal. No visible
        # ancestor of /elsewhere has the identity of the journal root.
        with patch.object(paths, "Path") as path:
            path.return_value.read_text.return_value = (
                "1 0 8:1 / / rw - ext4 device rw\n"
                "2 1 8:1 /srv/example/directory/child /elsewhere rw - ext4 device rw")
            # Exercise the actual parser independently of the Engine double.
            self.roots.update(self.parse_roots())
        self.rt.peers = [dict(Id="peer", State="running",
                              Mounts=[dict(Type="bind", Source="/elsewhere", RW=True)])]
        self.assertEqual(self.plan()["reason"], "DIRECTORY_WRITER_CONFLICT")

    def test_recursive_descendant(self):
        self.enterContext(paths.public_output.scope(self.p))
        absolute = paths.absolute_path
        self.roots[absolute("/other/nested/mirror")] = ("8:1", absolute("/srv/example"))
        mount = dict(Type="bind", Source="/other", Destination="/legacy", RW=True)
        spec = dict(Type="bind", Source="/other", Target="/legacy", BindOptions={})
        old = self.rt.docs[fx.OLD]
        for nonrecursive in (False, True):
            spec["BindOptions"]["NonRecursive"] = nonrecursive
            for peer in (True, False):
                with self.subTest(peer=peer, nonrecursive=nonrecursive):
                    self.rt.peers = [dict(Id="peer", State="paused", Mounts=[mount],
                                          HostConfig=dict(Mounts=[spec]))] if peer else []
                    old["Mounts"] = [] if peer else [mount]
                    old["HostConfig"]["Mounts"] = [] if peer else [spec]
                    if nonrecursive:
                        paths.verify_directories(self.p, self.rt, old, predecessor=True)
                    else:
                        reason = "DIRECTORY_WRITER_CONFLICT" if peer else "DIRECTORY_SOURCE_OVERLAP"
                        with self.assertRaisesRegex(operation.Held, reason):
                            paths.verify_directories(self.p, self.rt, old, predecessor=True)

    def test_readonly_parent_can_expose_writable_submount(self):
        absolute = paths.absolute_path
        self.roots[absolute("/other/mirror")] = ("8:1", absolute("/srv/example"))
        mount = dict(Type="bind", Source="/other", Destination="/legacy", RW=False)
        opts = {"ReadOnlyNonRecursive": True}
        spec = dict(Type="bind", Source="/other", Target="/legacy", BindOptions=opts)
        self.rt.peers = [dict(Id="peer", State="running", Mounts=[mount], HostConfig=dict(Mounts=[spec]))]
        self.assertEqual(self.plan()["reason"], "DIRECTORY_WRITER_CONFLICT")
        spec["BindOptions"] = {"ReadOnlyForceRecursive": True}
        self.assertEqual(self.plan()["status"], "PLANNED")

    def test_probe_failure_before_start(self):
        stamp = self.plan()["planSha256"]
        def probe(row, write):
            if write:
                raise BlockingIOError()
        self.durable.side_effect = probe
        result = operation.apply(self.p, stamp, self.rt)
        self.assertEqual(result.get("rollback"), "ROLLED_BACK", result)
        self.assertNotIn("gate:" + fx.NEW[0], self.rt.events)

    def test_mount_drift_no_signal(self):
        self.rt.tamper = True
        stamp = self.plan()["planSha256"]
        result = operation.apply(self.p, stamp, self.rt)
        self.assertEqual(result["reason"], "CONFIGURATION_DELTA")
        self.assertNotIn("gate:" + fx.NEW[0], self.rt.events)

    def test_renewable_metadata(self):
        doc = {"Config": {"Env": ["READ_TOKEN_FILE=/run/lot/scope"]}}
        from types import SimpleNamespace
        file = SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0, st_gid=2001, st_nlink=1, st_size=123)
        with patch.object(paths.os, "stat", return_value=file):
            paths.renewable_files(doc, self.rows[2], 7, 2001, 2001)
            for mode in (stat.S_IFREG | 0o600, stat.S_IFLNK | 0o777, stat.S_IFREG | 0o666):
                file.st_mode = mode
                with self.assertRaisesRegex(operation.Held, "DIRECTORY_FILE_UNREADABLE"):
                    paths.renewable_files(doc, self.rows[2], 7, 2001, 2001)

    def test_renewable_files(self):
        self.p["envAllowlist"] = ["READ_TOKEN_FILE"]
        row = dict(name="READ_TOKEN_FILE", before=None, after="/run/lot/scope")
        self.p["configDelta"]["env"] = [row]
        self.assertEqual(self.plan()["status"], "PLANNED")
        for value in ("/run/lot", "/run/lot/../other", "/data/journal/scope", "/run/lot/deeper/scope"):
            row["after"] = value
            self.assertEqual(self.plan()["status"], "HELD")


class DirectoryEvidence(unittest.TestCase):
    def test_persistence_and_lock(self):
        from unittest.mock import Mock
        filesystem = "1 0 0:1 / / rw - ext4 device rw"
        row = dict(source="/srv/example/journal", mode="rw")
        fcntl = Mock(LOCK_EX=2, LOCK_NB=4)
        with patch.object(paths, "Path") as path, patch.object(paths, "os") as system, \
                patch.dict("sys.modules", fcntl=fcntl):
            system.listxattr.return_value = []
            system.open.return_value = 7
            system.write.return_value = 1
            for record in (filesystem.replace("ext4", "tmpfs"), filesystem.replace("/ rw", "/ ro"),
                           filesystem + "\n2 1 0:2 / /srv/example/journal/child rw - ext4 device rw"):
                path.return_value.read_text.return_value = record
                with self.assertRaises(operation.Held):
                    paths.durable(row, True)
            system.open.assert_not_called()
            path.return_value.read_text.return_value = filesystem
            paths.durable(row, True)
            fcntl.lockf.assert_called_once_with(7, 6)
            system.fsync.assert_called_once_with(7)
            fcntl.lockf.side_effect = BlockingIOError()
            with self.assertRaises(BlockingIOError):
                paths.durable(row, True)
            self.assertEqual(system.close.call_count, 2)
            system.write.assert_called_once()

    def test_mount_proof_checks_process_and_namespace(self):
        from types import SimpleNamespace
        row = dict(mode="dirRo", target="/run/lot")
        doc = {"State": {"Pid": 23, "Running": True}, "Config": {}}
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o750, st_uid=0, st_gid=2001, st_dev=4, st_ino=5)
        with patch.object(paths, "Path") as path, patch.object(paths, "os") as system:
            (path.return_value / "status").read_text.return_value = "Uid: 2001 2001 2001 2001\nGid: 2001 2001 2001 2001"
            system.fstat.return_value = info
            system.ST_RDONLY = 1
            system.fstatvfs.return_value.f_flag = 1
            paths.mounted(doc, row, dict(dev=4, ino=5), 2001, 2001)
            with self.assertRaisesRegex(operation.Held, "DIRECTORY_PROCESS_CHANGED"):
                paths.mounted(doc, row, dict(dev=4, ino=5), 2002, 2001)
            with self.assertRaisesRegex(operation.Held, "DIRECTORY_MOUNT_CHANGED"):
                paths.mounted(doc, row, dict(dev=4, ino=6), 2001, 2001)
            system.fstatvfs.return_value.f_flag = 0
            with self.assertRaisesRegex(operation.Held, "DIRECTORY_MOUNT_CHANGED"):
                paths.mounted(doc, row, dict(dev=4, ino=5), 2001, 2001)
