"""D-162. No network, daemon or installed JVM required."""
import errno
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.site_profile import ontopia, ontopia_refresh as refresh, renewal_state
from tools.module_release.contract import digest
from tools.collaudo import report


def mirror(path, commit):
    path.mkdir(parents=True)
    for name in ("resources.json", "closure.json", "LICENSE"):
        (path/name).write_bytes(b"fixture")
    pin = ontopia.file_hash(path/"LICENSE")
    manifest = dict(commit=commit, formatVersion=2, topConceptLinksPreserved=True,
                    files={"x.ttl": pin}, artifactSha256=pin, closureSha256=pin)
    (path/"manifest.json").write_text(json.dumps(manifest))
    return ontopia.inventory(path)


class Build(unittest.TestCase):
    def test_java_builder_pin_and_search(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work = root/"work"
            src = work/"source"
            src.mkdir(parents=True)
            (src/"LICENSE.md").write_bytes(b"fixture")
            initial = mirror(root/"initial", "a"*40)
            base = ontopia.stage(root/"initial", root, initial)
            directory = root/"servizi/live"
            directory.mkdir(parents=True)
            prefix = "ouf.semantic.providers.ontopia-mirror."
            raw = refresh.d213.properties_bytes({prefix+"snapshot-directory":str(base),
                                                prefix+"manifest-sha256":base.name})
            (directory/"semantic.properties").write_bytes(raw)
            policy = dict(initial, weekly={}, search={}, terms=["term"], schemes=["scheme"])
            batch = dict(ontopia=dict(policy=policy, snapshot=str(base), propertiesSha256=refresh.d213.sha(raw)))

            def java(command, **kw):
                self.assertIn("OntopiaSnapshotBuilder", command[2])
                output = Path(command[-1])
                pin = mirror(output, "b"*40)["manifestSha256"]
                return subprocess.CompletedProcess(command, 0, ("manifestSha256="+pin+"\n").encode())
            with patch.object(refresh, "checkout"), patch.object(refresh, "builder", return_value=b"jar"), \
                    patch.object(refresh.subprocess, "run", side_effect=java), \
                    patch.object(ontopia, "calculate", return_value="1"*64) as calculator:
                inv, probe = refresh.build(root, batch, "b"*40, work)
                self.assertEqual(probe(), "1"*64)
                self.assertEqual(calculator.call_args.kwargs["required"], ["term", "scheme"])
                self.assertIn(inv["manifestSha256"].encode(), calculator.call_args.args[1])
                self.assertEqual((directory/"semantic.properties").read_bytes(), raw)

    def test_real_clock_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"checkpoint"
            renewal_state.save(path, renewal_state.stamp("CURRENT", "OK", 600, refresh.clock()))
            self.assertGreater(renewal_state.remaining(refresh.load(path), refresh.clock()), 0)


class PowerLoss(BaseException):
    pass


class Weekly(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        source = self.root/"initial"
        self.initial = mirror(source, "a"*40)
        base = ontopia.stage(source, self.root, self.initial)
        policy = dict(self.initial, weekly=dict(repository="group/example", branch="stable/v1"))
        self.batch = dict(ontopia=dict(policy=policy, snapshot=str(base), phase="ACKED",
                                       frame="0"*64, generation="sha256:"+"1"*64, epoch=2,
                                       publicationSetId="initial", catalogHash="initial"))
        self.clock = 100
        self.boot = "first"
        self.commit = "b"*40
        self.calls = []
        self.ready = True
        self.job = refresh.Update(self.root, self.batch)
        self.mock("clock", side_effect=lambda: (self.clock, self.clock, self.boot), module=renewal_state)
        self.mock("latest", side_effect=lambda source: self.commit)
        self.mock("build", side_effect=self.build)
        self.mock("confirm", side_effect=self.confirm)
        self.job.initialize()

    def mock(self, name, module=refresh, **kwargs):
        target = patch.object(module, name, **kwargs)
        self.addCleanup(target.stop)
        return target.start()

    def build(self, root, batch, commit, work):
        self.calls.append(commit)
        candidate = mirror(work/"mirror", commit)
        if self.ready == "bad":
            (work/"mirror/resources.json").write_bytes(b"truncated")
        return candidate, lambda: "f"*64

    def confirm(self, root, batch, row):
        if not self.ready:
            raise TimeoutError
        return dict(epoch=row["active"]["epoch"]+1, generation="sha256:"+"2"*64,
                    publicationSetId="new", catalogHash="new")

    def tick(self, advance=604801):
        self.clock += advance
        return self.job.run()

    def state(self):
        return json.loads(self.job.path.read_bytes())

    def test_outage_and_recovery(self):
        with patch.object(refresh, "latest", side_effect=TimeoutError("private")):
            for _ in range(4):
                self.assertEqual(self.tick(), 75)
                state = self.state()
                self.assertEqual(state["active"]["commit"], "a"*40)
                self.assertGreater(state["next"], self.clock)
                self.assertNotIn("private", str(state))
                self.assertIn("rete", refresh.describe(self.root, self.batch)[1])
        self.assertEqual(self.tick(3601), 0)
        self.assertEqual(self.state()["active"]["commit"], self.commit)

    def test_incomplete_or_disk_full(self):
        self.ready = "bad"
        self.assertEqual(self.tick(), 75)
        with patch.object(refresh, "build", side_effect=OSError(errno.ENOSPC, "private")):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["active"]["commit"], "a"*40)
        self.assertIn("spazio", refresh.describe(self.root, self.batch)[1])

    def test_restart_after_handoff(self):
        self.ready = False
        self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["active"]["commit"], "a"*40)
        self.boot = "next"
        self.job = refresh.Update(self.root, self.batch)
        self.job.initialize()
        self.ready = True
        with patch.object(refresh, "latest", side_effect=AssertionError):
            self.assertEqual(self.tick(3601), 0)
        self.assertEqual(self.calls, [self.commit])
        self.assertEqual(self.state()["previous"]["commit"], "a"*40)
        self.assertEqual(self.state()["active"]["commit"], self.commit)

    def test_interruption_during_atomic_swap(self):
        save = renewal_state.save
        def crash(path, row, **kw):
            if row["active"]["commit"] == self.commit:
                raise PowerLoss
            save(path, row, **kw)
        with patch.object(renewal_state, "save", side_effect=crash), self.assertRaises(PowerLoss):
            self.tick()
        self.assertEqual(self.state()["active"]["commit"], "a"*40)
        self.assertTrue(self.state()["candidate"])
        self.assertEqual(self.tick(), 0)
        self.assertEqual(len(self.calls), 1)

    def test_concurrent_tick_and_retention(self):
        with renewal_state.locked(self.job.lock):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.calls, [])
        for c in "bcdef":
            self.commit = c*40
            self.assertEqual(self.tick(), 0)
            self.assertEqual(self.tick(1), 0)
        self.assertEqual(len(self.calls), 5)
        row = self.state()
        retained = {row[key]["manifestSha256"] for key in ("active", "previous")}
        self.assertEqual({p.name for p in self.job.path.parent.iterdir() if p.is_dir()}, retained)
        ontopia.snapshot(self.root, self.initial)
        self.assertEqual(self.tick(), 0)
        self.assertEqual(len(self.calls), 5)

    def test_approval_and_restart_timer(self):
        from scripts.a5 import services
        from types import SimpleNamespace
        pin = digest(self.batch)
        host = SimpleNamespace(live=self.root, root=self.root, state=dict(done=dict(apertura=pin)),
                               cfg=dict(semanticService="semantic"), local=False)
        with patch.object(services, "load", return_value=self.batch), \
                patch.object(services, "install_units") as install, patch.object(services, "enabled") as enabled, \
                patch.object(refresh, "units", return_value={refresh.TIMER:b"test"}) as units:
            services.Host.weekly(host)
            enabled.assert_called_once_with(refresh.TIMER)
            install.assert_called_once()
            units.assert_called_once_with(self.root, services.REPO, pin, "semantic", False)
        files = refresh.units(PurePosixPath("/site"), PurePosixPath("/code"), pin, "semantic", False)
        self.assertIn(b"Persistent=true", files[refresh.TIMER])
        self.assertIn(b"ouf-platform-start.service", files["ouf-ontopia.service"])
        self.assertIn(pin.encode(), files["ouf-ontopia.service"])
        self.assertEqual(self.calls, [])

    def test_save_failed_after_swap(self):
        save = renewal_state.save
        def fail(path, row, **kw):
            save(path, row, **kw)
            if row["active"]["commit"] == self.commit:
                raise OSError(errno.ENOSPC, "disk")
        with patch.object(renewal_state, "save", side_effect=fail):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.tick(1), 0)
        self.assertEqual(self.state()["active"]["commit"], self.commit)
        self.assertEqual(self.state()["previous"]["commit"], "a"*40)
        self.assertEqual(self.calls, [self.commit])

    def test_hostile_tree(self):
        entry = b"100644 blob "+b"a"*40+b" 3\t"
        valid = b"".join(entry+path+b"\0" for path in
                         (b"Ontologie/a.ttl", b"VocabolariControllati/b.ttl", b"LICENSE.md"))
        refresh.check_tree(valid)
        with self.assertRaises(ValueError):
            refresh.check_tree(valid[:-1])
        with self.assertRaises(ValueError):
            refresh.check_tree(valid+valid)
        with patch.object(refresh, "git", side_effect=[b"", self.commit.encode()+b"\n", b"", valid[:-4]]) as git:
            with self.assertRaises(ValueError):
                refresh.checkout(self.job.source, self.commit, self.root/"checkout")
            self.assertNotIn("restore", [call.args[0] for call in git.call_args_list])

        for name, mode in [("../x", "100644"), ("x/../y", "100644"), ("x", "120000"),
                           (".git/config", "100644"), ("x", "160000"), ("/x", "100644")]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                refresh.check_tree(valid+f"{mode} blob {'a'*40} 3\t{name}\0".encode())

    def test_invalid_ref_or_truncated_archive(self):
        for answer in (b"", b"bad", b"a"*40+b"\trefs/heads/another\n", b"a"*40+b"\trefs/heads/stable/v1\nextra"):
            with patch.object(refresh, "git", return_value=answer), self.assertRaises(ValueError):
                refresh.resolve(self.batch["ontopia"]["policy"]["weekly"])
        with patch.object(refresh, "build", side_effect=EOFError):
            self.assertEqual(self.tick(), 75)
        self.assertFalse(self.state()["candidate"])

    def test_pack_failure_does_not_restore_files(self):
        with patch.object(refresh, "git", side_effect=subprocess.CalledProcessError(128, "clone")) as git, \
                patch.object(refresh.time, "sleep"), self.assertRaises(refresh.DownloadFailed):
            refresh.checkout(self.job.source, self.commit, self.root/"checkout")
        self.assertEqual([call.args[0] for call in git.call_args_list], ["clone"]*3)

    def test_ref_and_branch(self):
        for field in (dict(repository="../x"), dict(repository="group/name?a"), dict(branch="-u"),
                      dict(branch="a..b"), dict(branch="x\nother"), dict(branch="refs//heads")):
            with self.assertRaises(ValueError):
                ontopia.weekly(dict(self.job.source, **field))
        with patch.object(refresh, "git", return_value=self.commit.encode()+b"\trefs/heads/stable/v1\n") as git:
            self.assertEqual(refresh.resolve(self.job.source), self.commit)
            self.assertEqual(git.call_args.args[-1], "refs/heads/stable/v1")
        with patch.object(refresh, "git", side_effect=subprocess.TimeoutExpired("git", 1)) as git, \
                patch.object(refresh.time, "sleep"), self.assertRaises(subprocess.TimeoutExpired):
            refresh.retry(lambda: refresh.resolve(self.job.source))
        self.assertEqual(git.call_count, 3)

    def test_no_second_attempt_before_retry(self):
        with patch.object(refresh, "latest", side_effect=TimeoutError) as git:
            self.assertEqual(self.tick(), 75)
            self.boot = "second"
            self.assertEqual(self.tick(100), 75)
            self.assertEqual(self.tick(300), 75)
            git.assert_called_once()
            self.assertEqual(self.tick(3300), 75)
            self.assertEqual(git.call_count, 2)

    def test_status(self):
        doc = report.Report("leggi")
        refresh.check(self.root, self.batch, doc)
        self.assertIn(self.initial["manifestSha256"], str(doc.result()))
        self.assertIn("prossimo", str(doc.result()))
        self.assertNotIn("group/example", str(doc.result()))
