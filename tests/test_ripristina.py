from pathlib import Path
import tarfile
from unittest.mock import MagicMock
import tempfile
import unittest
from unittest.mock import patch

from capture.contract import Held, digest_file
from capture import cold
from scripts.a5 import ripristina as site


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root/"resume"
        self.pin = "3"*64

    def test_existing_site_never_touched(self):
        target = self.root/"site"
        target.mkdir()
        with self.assertRaises(Held):
            cold.begin(self.log, self.pin, [target], "machine")
        self.assertFalse(self.log.exists())

    def test_interruption_after_move_and_wait(self):
        stage, target = self.root/"stage", self.root/"site"
        stage.mkdir()
        (stage/"file").write_bytes(b"first")
        calls = []
        def check():
            calls.append(1)
            if len(calls) == 1:
                raise TimeoutError
        def resume(pin=self.pin, machine="machine"):
            journal = cold.begin(self.log, pin, [target], machine)
            journal.move(stage, target)
            journal.step("check", check)
            journal.finish()
        with patch.object(cold, "sync_dir", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                resume()
        for args in [("2"*64,), (self.pin, "other")]:
            with self.assertRaises(Held):
                resume(*args)
        with self.assertRaises(TimeoutError):
            resume()
        resume()
        self.assertEqual((target/"file").read_bytes(), b"first")
        self.assertEqual(len(calls), 2)
        with self.assertRaises(Held):
            resume()

    def test_replacement_during_resume(self):
        source, target = self.root/"source", self.root/"target"
        source.mkdir()
        log = cold.begin(self.log, self.pin, [target], "machine")
        log.move(source, target)
        target.rename(self.root/"saved")
        target.mkdir()
        with self.assertRaises(Held):
            cold.begin(self.log, self.pin, [target], "machine").move(source, target)

    def test_traversal_links_duplicates_and_missing(self):
        for names in [["../x"], ["/srv/a"], ["srv/a/../../x"], ["srv/a", "srv/a"],
                      ["srv/b"], ["srv/a", "srv/a/via", "srv/a/via/db"]]:
            path = self.root/"archive"
            with tarfile.open(path, "w") as out:
                for name in names:
                    info = tarfile.TarInfo(name)
                    if name.endswith("/via"):
                        info.type = tarfile.SYMTYPE
                        info.linkname = "/outside"
                    out.addfile(info)
            with self.subTest(names=names), self.assertRaises(Held):
                cold.inspect(path, ["/srv/a"])

    def test_retention_and_stale_ack(self):
        runs = [f"{i:032x}" for i in range(5)]
        self.assertEqual(site.retire(runs, 2, runs[0]), runs[1:3])
        self.assertEqual(site.retire(runs, 2, None), runs[:3])
        self.assertTrue(site.late(None, 0))
        self.assertFalse(site.late(100, 101))
        self.assertTrue(site.late(100, 100 + 49*3600))
        self.assertTrue(site.late(105, 100))

    def test_samples_mandatory_and_distinct(self):
        good = dict.fromkeys(site.CHECKS, self.pin)
        self.assertEqual(len(good), 6)
        site.compare(good, good)
        for key in good:
            with self.subTest(key=key), self.assertRaises(site.SiteHeld):
                site.compare(good, dict(good, **{key:"2"*64}))
        with self.assertRaises(site.SiteHeld):
            site.compare({}, {})

    def test_wait_not_success_or_permanent_failure(self):
        for exc, code in [(TimeoutError(), 75), (BlockingIOError(), 75), (Held("DRIFT"), 2)]:
            with self.subTest(code=code), patch.object(site, "run", side_effect=exc):
                self.assertEqual(site.main([]), code)

    def test_tar_roundtrip_and_pin(self):
        # Same streaming producer and manifest on Windows, with a transparent test cipher.
        def encrypt(host, cfg, target, producer, *args):
            with target.open("xb") as out:
                producer(out)
            return dict(plainSha256=digest_file(target), cipherSha256=digest_file(target),
                        plainBytes=target.stat().st_size, cipherBytes=target.stat().st_size)
        def process(args, **kw):
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = Path(args[-1]).open("rb")
            child.__exit__.side_effect = lambda *a: child.stdout.close()
            child.wait.return_value = 0
            return child
        src = self.root/"file"
        src.write_bytes(b"original")
        folder = self.root/"copy"
        def pack(out):
            with tarfile.open(fileobj=out, mode="w|") as archive:
                archive.add(src, arcname="srv/a")
        with patch.object(cold, "encrypt", encrypt), patch.object(cold.subprocess, "Popen", process), \
                patch.object(cold.Host, "origin", return_value=self.pin):
            rescue = dict(version=1, revision="a"*40, signatures=[])
            pin = cold.seal(folder, dict(minFreeMiB=0), dict(paths=["/srv/a"], rescue=rescue,
                                                              revision=rescue["revision"]), pack)
            self.assertEqual(cold.manifest(folder, pin)["rescue"], rescue)
            with cold.opened(folder, pin, src) as (data, path):
                self.assertEqual(data["paths"], ["/srv/a"])
                self.assertEqual(data["rescue"], rescue)
                self.assertGreater(path.size, 0)
            with self.assertRaises(Held), cold.opened(folder, "1"*64, src):
                pass
            (folder/"host-files.age").write_bytes(b"broken")
            with self.assertRaises(Held):
                cold.verify_archives(folder, pin)
            with self.assertRaises(Held), cold.opened(folder, pin, src):
                pass
