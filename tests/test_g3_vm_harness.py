"""Portable protocol tests for the hosted VM lab. No network or hypervisor."""
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

VM = Path(__file__).resolve().parent / "vm"
sys.path.insert(0, str(VM))
from harness import wait_boot
from receipts import contract, evaluate, receipt, report

FIRST = "2989822c-c8a2-4dff-889d-985eeff83c2e"
SECOND = "ec1cc147-9a25-4ccb-b947-6267a98d243c"


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.scenario = "r058/b"
        _, self.spec = contract(self.scenario)
        self.write("ssh-boots", {"pre": FIRST, "post": SECOND})
        for phase, boot in (("pre", FIRST), ("post", SECOND)):
            self.write(phase, {
                "scenario": self.scenario, "phase": phase, "bootId": boot,
                "checks": dict.fromkeys(self.spec[phase], True),
                "versions": dict.fromkeys(("kernel", "systemd", "docker", "nft", "python"), "1.0"),
            })

    def write(self, name, obj):
        (self.root / (name + ".json")).write_text(json.dumps(obj))

    def post(self):
        return receipt(self.root / "post.json", "post", self.scenario, self.spec)

    def result(self):
        records = [receipt(self.root / f"{p}.json", p, self.scenario, self.spec) for p in ("pre", "post")]
        return evaluate(*records, json.loads((self.root / "ssh-boots.json").read_text()))

    def test_complete_pair(self):
        self.assertTrue(self.result()["passed"])
        self.assertEqual(self.result()["preBootId"], FIRST)
        self.assertEqual(self.result()["postBootId"], SECOND)

    def test_equal_boots(self):
        self.write("post", dict(self.post(), bootId=FIRST))
        self.write("ssh-boots", {"pre": FIRST, "post": FIRST})
        self.assertFalse(self.result()["checks"]["A4-VM-BOOT"])
        self.assertFalse(self.result()["passed"])

    def test_mismatched_ssh(self):
        self.write("ssh-boots", {"pre": SECOND, "post": FIRST})
        self.assertFalse(self.result()["passed"])

    def test_one_failed_check(self):
        post = self.post()
        post["checks"]["A3-VM-JOB"] = False
        self.write("post", post)
        self.assertFalse(self.result()["passed"])

    def test_missing_fields_or_wrong_types(self):
        valid = self.post()
        for key, bad in (("checks", {}), ("checks", dict(valid["checks"], **{"A3-VM-JOB": 1})),
                         ("versions", {"kernel": "1"}), ("bootId", "invalid"),
                         ("bootId", None), ("phase", "pre"), ("scenario", "r058/c")):
            with self.subTest(key=key, value=bad):
                self.write("post", dict(valid, **{key: bad}))
                with self.assertRaises(ValueError):
                    self.result()

    def test_truncated_or_missing_receipt(self):
        path = self.root / "post.json"
        path.write_text("{")
        with self.assertRaises(ValueError):
            self.result()
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.result()

    def test_partial_summary_keeps_pre_checks(self):
        (self.root / "post.json").unlink()
        table = StringIO()
        with redirect_stdout(table):
            self.assertFalse(report(self.scenario, self.root))
        result = json.loads((self.root / "result.json").read_text())
        self.assertFalse(result["passed"])
        self.assertTrue(result["checks"]["pre/A3-VM-STATE"])
        self.assertIsNone(result["checks"]["post/A3-VM-JOB"])
        self.assertIn("MANCANTE", table.getvalue())


class BootWaitTests(unittest.TestCase):
    def setUp(self):
        self.now = 100

    def advance(self, seconds):
        self.now += seconds

    def wait(self, probe, timeout):
        return wait_boot(probe, FIRST, timeout, clock=lambda: self.now, sleep=self.advance)

    def test_old_ssh_connection_is_not_a_new_boot(self):
        probe = Mock(side_effect=[FIRST, None, SECOND])
        self.assertEqual(self.wait(probe, 20), SECOND)
        self.assertEqual(self.now, 104)

    def test_probe_and_sleep_share_deadline(self):
        def stalled(remaining):
            self.advance(remaining)
            return SECOND

        with self.assertRaises(TimeoutError):
            self.wait(stalled, 5)
        self.assertEqual(self.now, 105)

    def test_same_boot_times_out(self):
        with self.assertRaises(TimeoutError):
            self.wait(lambda _: FIRST, 3)
        self.assertEqual(self.now, 103)


if __name__ == "__main__":
    unittest.main()
