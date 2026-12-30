"""D-162. No network, daemon or installed JVM required."""
import errno
import contextlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import os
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
                self.assertIn("OntopiaSnapshotBuilder", " ".join(command))
                self.assertIn("-Xmx1024m", command)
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


@unittest.skipIf(os.name == "posix" and os.geteuid() != 0, "Serve root per verificare proprietà e permessi dei file")
class Weekly(unittest.TestCase):
    real_confirm = staticmethod(refresh.confirm)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        source = self.root/"initial"
        self.initial = mirror(source, "a"*40)
        base = ontopia.stage(source, self.root, self.initial)
        policy = dict(self.initial, namespaces=[ontopia.ONTO], terms=[ontopia.ONTO+"term"], schemes=[ontopia.CITIES],
                      weekly=dict(repository="group/example", branch="stable/v1"))
        self.batch = dict(ontopia=dict(tenant="demo", policy=policy, snapshot=str(base), phase="ACKED",
                                       frame="0"*64, generation="sha256:"+"1"*64, epoch=2,
                                       publicationSetId="initial", catalogHash="initial", destinationSha256="callback"),
                          receipts=dict(semantic=dict(status="CREATED")))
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
        self.starts = []
        self.since = "initial"
        self.mock("maintenance", return_value=contextlib.nullcontext(self))
        self.mock("quiet", return_value=True)
        self.mock("activate")
        self.mock("local", module=refresh.mirror, return_value=[b"1", b"f"])
        self.mock("current_publication", module=refresh.mirror, return_value=True)
        self.job.initialize()

    def started(self):
        return self.since

    def restart(self, before):
        if self.since == before:
            self.starts.append((self.job.path.parent/"current.properties").read_text())
            self.since = str(len(self.starts))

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
                    frameGeneration=row["active"]["frameGeneration"]+1+int(row["reason"] == "RETURN"),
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
        self.assertEqual(self.tick(86400), 0)
        self.assertEqual(self.state()["active"]["commit"], self.commit)

    def test_incomplete_or_disk_full(self):
        self.ready = "bad"
        self.assertEqual(self.tick(), 75)
        self.commit = "c"*40
        with patch.object(refresh, "build", side_effect=OSError(errno.ENOSPC, "private")):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["active"]["commit"], "a"*40)
        self.assertIn("spazio", refresh.describe(self.root, self.batch)[1])

    def test_restart_after_handoff(self):
        with patch.object(refresh, "confirm", side_effect=PowerLoss), self.assertRaises(PowerLoss):
            self.tick()
        self.assertEqual(self.state()["active"]["commit"], "a"*40)
        self.boot = "next"
        self.job = refresh.Update(self.root, self.batch)
        self.job.initialize()
        self.ready = True
        with patch.object(refresh, "latest", side_effect=AssertionError):
            self.assertEqual(self.tick(3601), 0)
        self.assertEqual(self.calls, [self.commit])
        self.assertEqual(len(self.starts), 1)
        self.assertEqual(self.state()["previous"]["commit"], "a"*40)
        self.assertEqual(self.state()["active"]["commit"], self.commit)

    def test_restart_once_and_only_on_change(self):
        self.assertEqual(self.tick(), 0)
        self.assertEqual(self.tick(), 0)
        self.assertEqual(len(self.starts), 1)
        self.assertIn(self.state()["active"]["manifestSha256"], self.starts[0])

    def test_busy_then_quiet_and_bounded_wait(self):
        with patch.object(refresh, "quiet", side_effect=[False, True]) as probe, \
                patch.object(refresh.time, "sleep") as pause:
            self.assertEqual(self.tick(), 0)
            self.assertEqual(probe.call_count, 2)
            pause.assert_called_once()
        self.commit = "d"*40
        with patch.object(refresh, "quiet", return_value=False), \
                patch.object(refresh.time, "monotonic", side_effect=lambda: self.clock), \
                patch.object(refresh.time, "sleep", side_effect=lambda n: setattr(self, "clock", self.clock+n)):
            before = self.clock
            self.assertEqual(self.tick(604801), 0)
            self.assertEqual(self.clock-before, 604801+refresh.QUIET_SECONDS)
        self.assertEqual(len(self.starts), 2)

    def test_exclusive_window_busy_then_resume_without_fetch(self):
        with patch.object(refresh, "maintenance", side_effect=BlockingIOError):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["reason"], "PREPARED")
        self.assertFalse(self.starts)
        self.assertEqual(self.tick(1), 0)
        self.assertEqual(self.calls, [self.commit])

    def test_loss_before_and_after_selector_replace(self):
        original = renewal_state.save_bytes
        for after in (False, True):
            self.commit = ("c" if after else "b")*40
            def crash(path, raw, **kw):
                if path.name != "current.properties":
                    return original(path, raw, **kw)
                if after:
                    original(path, raw, **kw)
                raise PowerLoss
            with patch.object(renewal_state, "save_bytes", side_effect=crash), self.assertRaises(PowerLoss):
                self.tick()
            self.assertEqual(self.state()["reason"], "SWITCH")
            if after:
                # The ordered boot already consumed the complete overlay.
                self.restart(self.since)
            self.assertEqual(self.tick(1), 0)
            self.assertEqual(self.state()["active"]["commit"], self.commit)
        self.assertEqual(len(self.starts), 2)

    def test_retry_operational_failure_without_blacklisting(self):
        for error in (subprocess.CalledProcessError(-9, "java"), MemoryError(),
                      subprocess.CalledProcessError(1, "java"), subprocess.TimeoutExpired("java", 1),
                      TimeoutError(), OSError(), ValueError()):
            with self.subTest(error=type(error)), patch.object(refresh, "build", side_effect=error):
                self.assertEqual(self.tick(), 75)
                self.assertFalse(self.state().get("rejected"))
        self.assertEqual(self.tick(), 0)

    def test_backoff_survives_reboot_and_caps_at_one_day(self):
        with patch.object(refresh, "latest", side_effect=TimeoutError):
            for hours in (1, 2, 4, 8, 16, 24, 24):
                self.assertEqual(self.tick(), 75)
                self.assertEqual(self.state()["delay"], hours*3600)
                self.boot += "x"
                self.assertEqual(self.tick(100), 75)
        self.assertEqual(self.tick(86400), 0)

    def test_ack_wait_without_platform_locks_and_recheck(self):
        locked = False
        @contextlib.contextmanager
        def maintenance(*args):
            nonlocal locked
            locked = True
            try:
                yield self
            finally:
                locked = False

        samples = []
        def check(*args):
            samples.append(locked)
            if len(samples) == 1:
                raise TimeoutError
            return self.confirm(*args)

        with patch.object(refresh, "maintenance", maintenance), patch.object(refresh, "confirm", check), \
                patch.object(refresh, "VERIFY_SECONDS", 0):
            self.assertEqual(self.tick(), 75)
            self.assertEqual(samples, [False])
            self.assertEqual(self.state()["reason"], "SWITCH")
            self.assertEqual(self.tick(), 0)
        self.assertEqual(len(self.starts), 1)
        self.assertEqual(self.calls, [self.commit])
        self.assertEqual(samples, [False, False])

    def test_human_publication_between_snapshots_completes_one_switch(self):
        from test_site_ontopia import Delivery
        fixture = Delivery()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        first = fixture.observation()
        first["frame"][:2] = ["f"*64, 1]
        first["release"][1:3] = [self.commit, 1]
        first["live"].update(epoch=3, base_epoch=2,
                             base_hash=ontopia.base("demo", self.initial["manifestSha256"])[1]["catalogHash"])
        catalog = dict(json.loads(first["live"]["manifest"]), publicationSetId="human")
        second = dict(first, head="human", preserved=True,
                      live=dict(first["live"], epoch=4, publication_set_id="human", event_id="human-event",
                                manifest=json.dumps(catalog), catalog_hash=ontopia.hash_json(catalog)))
        observations = iter([first, second, second, second])
        def read(*args, **kwargs):
            row = next(observations)
            pin = self.state()["candidate"]["inventory"]["manifestSha256"]
            row["release"][0] = row["live"]["mirror_hash"] = pin
            return row
        with patch("scripts.a5.lettura.service"), patch.object(refresh, "confirm", self.real_confirm), patch.object(refresh.time, "sleep"), \
                patch.object(refresh.ontopia_check, "query", side_effect=read):
            self.assertEqual(self.tick(), 0)
        active = self.state()["active"]
        self.assertEqual((active["releaseSetId"], active["publicationSetId"], active["eventId"]),
                         ("new", "human", "human-event"))
        self.assertEqual(len(self.starts), 1)
        self.assertEqual(self.calls, [self.commit])
        refresh.activate.assert_called_once()

    def test_refusal_is_bound_to_attempt_and_frame(self):
        import hashlib
        scope = ontopia.ONTO+"example/"
        policy = dict(self.initial, namespaces=[scope, ontopia.CV, ontopia.ONTO, scope])
        batch = dict(ontopia=dict(policy=policy, tenant="demo"), receipts={})
        row = dict(self.state(), reason="SWITCH", baseEpoch=2,
                   candidate=dict(frame="f"*64, inventory=dict(self.initial, manifestSha256="b"*64)))
        identity = "demo\n"+"b"*64+"\n"+json.dumps([ontopia.ONTO, scope], separators=(",", ":"))+"\nD-187/v1"
        with patch.object(refresh.mirror, "local", side_effect=[[b"1",b"f"], [b"1",b"t"]]) as read:
            self.assertFalse(refresh.refused_copy(batch, row))
            self.assertTrue(refresh.refused_copy(batch, row))
        _, sql, *bindings = read.call_args.args
        self.assertIn("operation="+hashlib.sha256(identity.encode()).hexdigest(), bindings)
        self.assertIn("frame="+"f"*64, bindings)
        self.assertIn("g=1", bindings)
        self.assertIn("a.state='BLOCKED'", sql)
        self.assertIn("not exists", sql)
        self.assertIn("ONTOPIA_ABNORMAL_LOSS", sql)
        self.assertIn("ONTOPIA_REMOVAL_UNPROVEN", sql)
        self.assertNotIn("ONTOPIA_REJECTED", sql)
        with patch("scripts.a5.lettura.service") as reader, \
                patch.object(refresh.ontopia_check, "publication", side_effect=refresh.ontopia_check.PendingRelease), \
                patch.object(refresh.mirror, "local", side_effect=[[b"1", b"f"], [b"1", b"t"]]):
            with self.assertRaises(refresh.ontopia_check.PendingRelease):
                self.real_confirm(self.root, batch, row)
            with self.assertRaises(refresh.ontopia_check.RejectedCopy):
                self.real_confirm(self.root, batch, row)

        self.assertEqual(reader.return_value.__exit__.call_count, 2)

    def test_refusal_survives_interrupted_return(self):
        with patch.object(refresh, "refused_copy", return_value=True), \
                patch.object(refresh, "confirm", side_effect=[refresh.ontopia_check.RejectedCopy, PowerLoss]), \
                self.assertRaises(PowerLoss):
            self.tick()
        self.assertEqual(self.state()["reason"], "RETURN")
        self.assertEqual(self.tick(1), 75)
        self.assertEqual(self.state()["reason"], "REJECTED")
        self.assertEqual(self.calls, [self.commit])
        self.assertEqual(len(self.starts), 2)

    def test_refused_publication_returns_once_then_waits_for_new_content(self):
        def refused(root, batch, row):
            if row["reason"] == "SWITCH":
                raise refresh.ontopia_check.RejectedCopy()
            return self.confirm(root, batch, row)
        with patch.object(refresh, "confirm", refused), patch.object(refresh, "refused_copy", return_value=True):
            self.assertEqual(self.tick(), 75)
        row = self.state()
        self.assertEqual(row["reason"], "REJECTED")
        self.assertEqual(row["active"]["frameGeneration"], 2)
        self.assertEqual(row["active"]["commit"], self.initial["commit"])
        self.assertIn(self.initial["manifestSha256"], self.starts[-1])
        self.assertIn("precedente", refresh.describe(self.root, self.batch)[1])
        from tools.site_health import site
        warning = site.mirror(self.root, self.batch)
        self.assertEqual(warning.level, 1)
        self.assertIn("ripristinata", warning.cause)
        self.assertEqual(self.tick(3600), 75)
        self.assertEqual(self.tick(), 75)
        self.assertEqual(self.calls, [self.commit])
        self.assertEqual(len(self.starts), 2)
        self.commit = "d"*40
        self.assertEqual(self.tick(), 0)

    def test_failed_start_recovers_refusal_from_closed_generation(self):
        original = self.restart
        def not_ready(before):
            original(before)
            if len(self.starts) == 1:
                raise refresh.NotReady
        with patch.object(self, "restart", side_effect=not_ready), \
                patch.object(refresh.mirror, "local", return_value=[b"1", b"t"]) as read:
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["reason"], "REJECTED")
        self.assertIn("SUPERSEDED", read.call_args.args[1])
        self.assertEqual(self.tick(), 75)
        self.assertEqual(len(self.starts), 2)

    def test_return_only_on_failed_start_then_retry_same_copy(self):
        restart = self.restart
        def unavailable(before):
            restart(before)
            if len(self.starts) == 1:
                raise refresh.NotReady
        with patch.object(self, "restart", side_effect=unavailable), \
                patch.object(refresh, "confirm", side_effect=ValueError):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["reason"], "RETURN")
        self.assertIn(self.initial["manifestSha256"], self.starts[1])
        self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["active"]["frameGeneration"], 2)
        self.assertFalse(self.state().get("rejected"))
        self.assertEqual(self.tick(), 0)
        self.assertEqual(len(self.starts), 3)
        self.assertEqual(self.calls, [self.commit])

    def test_loss_of_entire_builder_preserves_retry_deadline(self):
        with patch.object(refresh, "build", side_effect=PowerLoss), self.assertRaises(PowerLoss):
            self.tick()
        self.assertEqual(self.state()["delay"], 3600)
        self.assertEqual(self.tick(10), 75)
        self.assertFalse(self.calls)
        self.assertEqual(self.tick(3600), 0)

    def test_pre_v58_cursor_requires_new_publication(self):
        row = self.state()
        active = dict(row["active"], frameGeneration=2, baseEpoch=3, publishedFrame=0)
        self.job.save(dict(row, active=active, reason="REJECTED", state="WAITING",
                           unpublished="e"*64, rejected=dict(commit=self.commit, cause="VERIFY")))
        with patch.object(refresh, "confirm", side_effect=TimeoutError):
            self.assertEqual(self.tick(1), 75)
        self.assertEqual(self.state()["reason"], "SEMANTIC")
        self.assertEqual(self.tick(), 0)
        self.assertNotIn("unpublished", self.state())
        self.assertEqual(self.state()["active"]["frameGeneration"], 2)
        self.assertEqual(self.state()["active"]["publicationSetId"], "new")
        self.assertFalse(self.starts)

    def test_old_build_refusal_does_not_skip_this_week(self):
        self.job.save(dict(self.state(), state="WAITING", reason="REJECTED",
                           rejected=dict(commit=self.commit, cause="BUILD")))
        self.assertEqual(self.tick(1), 0)
        self.assertEqual(self.calls, [self.commit])

    def test_incompatible_content_is_not_replayed(self):
        with patch.object(refresh, "build", side_effect=ontopia.Incompatible) as build:
            self.assertEqual(self.tick(), 75)
            self.assertEqual(self.tick(), 75)
            build.assert_called_once()
        self.assertIn("rifiutata", refresh.describe(self.root, self.batch)[1])
        self.commit = "d"*40
        self.assertEqual(self.tick(), 0)

    def test_stale_ack_does_not_replace_changed_receipt(self):
        def changed(root, batch, row):
            self.job.save(dict(row, binding="0"*64))
            return self.confirm(root, batch, row)
        with patch.object(refresh, "confirm", side_effect=changed):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["binding"], "0"*64)

    def test_interruption_during_atomic_swap(self):
        save = renewal_state.save
        def crash(path, row, **kw):
            if path == self.job.path and row["active"]["commit"] == self.commit:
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
        for setting in (b"Nice=15", b"MemoryMax=1536M", b"MemorySwapMax=0"):
            self.assertIn(setting, files["ouf-ontopia.service"])

        self.assertEqual(self.calls, [])

    def test_selector_changes_during_ack(self):
        def changed(*args):
            (self.job.path.parent/"current.properties").write_bytes(b"changed")
            return self.confirm(*args)
        with patch.object(refresh, "confirm", changed):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["reason"], "SWITCH")
        self.assertEqual(self.state()["active"]["commit"], self.initial["commit"])

    def test_frame_changes_during_ack(self):
        with patch.object(refresh.mirror, "current_publication", return_value=False):
            self.assertEqual(self.tick(), 75)
        self.assertEqual(self.state()["reason"], "SWITCH")
        self.assertEqual(self.state()["active"]["commit"], self.initial["commit"])
        self.assertEqual(self.tick(), 0)
        self.assertEqual(len(self.starts), 1)

    def test_busy_host_does_not_build(self):
        with patch.object(ontopia, "available_mib", return_value=1024):
            self.assertEqual(self.tick(), 75)
        self.assertFalse(self.calls)
        self.assertEqual(self.state()["reason"], "MEMORY")
        self.assertEqual(self.tick(), 0)
        self.assertEqual(self.calls, [self.commit])

    def test_save_failed_after_swap(self):
        save = renewal_state.save
        def fail(path, row, **kw):
            save(path, row, **kw)
            if path == self.job.path and row["active"]["commit"] == self.commit:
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


class OrderedRestart(unittest.TestCase):
    def test_real_controller_only_operates_the_selected_gate(self):
        from test_platform_restart import GatedRestartTests
        from tools.site_profile.ontopia_restart import Semantic
        fixture = GatedRestartTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        engine = fixture.engine
        engine.rows["sample-0"].update(status="running", running=True)
        service = Semantic(fixture.ctrl, "sample-0")
        before = service.started()
        service.restart(before)
        engine.current_logs = ""  # resumed after log rotation
        fixture.reopen_controller()
        Semantic(fixture.ctrl, "sample-0").restart(before)
        self.assertEqual(engine.changes, [("stop", "sample-0"), ("start", "sample-0")])
        self.assertEqual(engine.trace.count(("USR1", "sample-0")), 1)

    def test_restarting_child_needs_this_exact_witness(self):
        from unittest.mock import Mock
        from tools.platform_restart import identity
        row = dict(cid="b"*64, name="demo", running=True, startedAt="A", pid=42)
        context = dict(planSha256="a"*64, recovering=True)
        docker = Mock(cfg={"receipts": "/example"})
        docker.gate_state.return_value = (("A", 42), "restarting")
        witness = dict(cid=row["cid"], startedAt="A", pid=42, planSha256="a"*64)
        with patch.object(identity, "read", return_value=witness):
            identity.check_application(docker, row, {}, 0, "semantic", context, owned=Mock())
            witness["pid"] += 1
            with self.assertRaises(identity.OpenTransaction):
                identity.check_application(docker, row, {}, 0, "semantic", context, owned=Mock())

    def test_dispatch_lock_and_busy_result(self):
        from tools.platform_restart import identity
        with patch.object(identity.os.path, "lexists", return_value=True), \
                patch.object(identity, "release_locks", return_value=contextlib.nullcontext()) as locks:
            with identity.maintenance_lock():
                locks.assert_called_once_with([dict(executorRoot=identity.EXECUTOR)], exclusive=True)
            locks.side_effect = identity.OpenTransaction("executor-lock")
            with self.assertRaises(BlockingIOError), identity.maintenance_lock():
                self.fail("Manutenzione concorrente")

    def test_activity_is_boolean_only_and_activation_binds_replay(self):
        from tools.platform_restart import mirror as adapter
        batch = dict(modules={"semantic":dict(generation=dict(database="demo"))}, ontopia={})
        with patch.object(adapter, "local", return_value=[b"1", b"t"]) as local:
            self.assertTrue(adapter.quiet(batch))
            sql = local.call_args.args[1]
            self.assertIn("pg_stat_activity", sql)
            self.assertNotIn("query", sql)
            self.assertNotIn("ouf_sem.", sql)
            adapter.activate(batch, "a"*64, "b"*64, 0)
            first = local.call_args
            self.assertIn("discovery_quiescent()", first.args[1])
            self.assertIn("e.decision_ref", first.args[1])
            local.return_value = [b"1"]*4+[b"t"]
            adapter.activate(batch, "a"*64, "b"*64, 0)
            self.assertEqual(first, local.call_args)
            adapter.activate(batch, "b"*64, "a"*64, 1)
            self.assertNotEqual(first.args[-1], local.call_args.args[-1])

    def test_stop_interrupted_then_started_at_changed(self):
        from unittest.mock import Mock
        from tools.site_profile.ontopia_restart import Semantic
        ctl = Mock(profile_hash="a"*64, cfg={"receipts": "/example"})
        observed = dict(running=True, startedAt="A", cid="b"*64)
        step = dict(containerName="semantic", observation=observed)
        ctl.plan.return_value = dict(reasons=[], steps=[step, dict(containerName="other")])
        def change(action, steps, *args):
            self.assertEqual(steps, [step])
            if action == "stop":
                observed["running"] = False
                raise PowerLoss
            observed.update(running=True, startedAt="B")
        ctl.level.side_effect = change
        ctl.execute.side_effect = lambda plan, *_: change("start", plan["steps"])
        self.enterContext(patch("tools.site_profile.ontopia_restart.controller.receipt"))
        service = Semantic(ctl, "semantic")
        with self.assertRaises(PowerLoss):
            service.restart("A")
        service.restart("A")
        service.restart("A")
        self.assertEqual(ctl.level.call_count, 1)
        self.assertEqual(ctl.execute.call_count, 2)
        self.assertEqual(service.started(), "B")
        ctl.plan.return_value["reasons"] = [["GENERATION_CID_DRIFT", "semantic"]]
        from tools.platform_restart.profile import Held
        with self.assertRaises(Held):
            service.restart("A")
        self.assertEqual(ctl.level.call_count, 1)
