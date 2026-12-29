"""Offline g2 exercise. Real dispatcher parsing, CAS, and boot_runner_v2, no host services."""
from contextlib import contextmanager
from pathlib import Path
import json
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools.platform_restart import power, power_boot as secure, power_r3
from tools.platform_restart.profile import Held, canonical, sha
from tools.semantic_lease_kernel_migration import boot_dispatcher as boot, boot_runner_v2
from tools.semantic_provider_r3.install_common import wrapper_bytes


class BootTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = self.root / "power"
        self.journal = self.root / "journal"
        self.original = dict(state="QUIESCING", leaseAuthorized=False, startAuthorized=False,
                             transactionId="t", leaseAddresses=[[]], extra=123)
        self.write()
        self.tables = {k: {"nftables": [{"set": {"name": "s", "handle": 25}}]} for k in ("inet", "bridge")}
        self.owner = dict(kernel=dict(tableName="t"), binding=dict(transactionId="t"),
                          journalFile=str(self.journal), commonLockFile="lock", nftPath="nft", nftSha256="a"*64,
                          expectedStructureHash="old-handles")
        self.conf = dict(kernel=self.owner["kernel"], lockFile="lock", nftPath="nft",
                         expectedFootprint=boot.digest(boot.stable(self.tables)))
        self.candidates = {c*64: dict(role=r) for c, r in zip("ab", ("adapter", "southbound"))}
        self.wrapper = self.root / "wrapper"
        self.wrapper.write_bytes(wrapper_bytes("/usr/bin/python3.13", "/r3/versions/25"))
        self.provider = power_r3.Provider.__new__(power_r3.Provider)
        self.provider.cfg = dict(pointer="pointer", install="/r3", wrapper=self.wrapper)
        self.provider.say = Mock()
        self.provider.pins = {"files": {"tools/semantic_lease_kernel_migration/" + file:
                              sha(Path(module.__file__).read_bytes()) for file, module in
                              (("boot_dispatcher.py", boot), ("boot_runner_v2.py", boot_runner_v2))}}
        self.row = dict(runtime="ouf-semantic-admitted-v2", running=False, restarting=False,
                        status="exited", pid=0, restartPolicy=dict(name="no"))
        self.docker = Mock()
        self.docker.inspect.side_effect = lambda cid, deadline: dict(self.row, cid=cid)
        self.docker.inventory.return_value = []
        self.active, self.enabled = "activating", "enabled"
        self.held = False
        self.effects = []
        self.on_disable = lambda: None
        self.interrupt = None
        self.seal()
        self.real_cas = boot.cas
        self.cas = self.enterContext(patch.object(boot, "cas", wraps=self.real_cas))
        self.enterContext(patch.multiple(boot, private=self.private, tables=lambda *_: self.tables,
            safe=Path, lock=self.lock, sync=lambda _: self.effect("cas"),
            write_once=lambda path, raw: Path(path).write_bytes(raw),
            command=Mock(side_effect=AssertionError("nft write"))))
        self.enterContext(patch.multiple(secure, custody=lambda _: None, check_directory=lambda _: None,
                                         command=self.command))
        self.enterContext(patch.object(secure.time, "sleep"))
        publish = secure.publish

        def record(path, raw):
            self.assertTrue(self.held)
            publish(path, raw)
            self.effect("receipt" if path.name == secure.RECEIPT else "backup")

        self.enterContext(patch.object(secure, "publish", record))

    def seal(self):
        runner = Path(boot_runner_v2.__file__).read_bytes()
        self.files = {"observer": Path(boot.__file__).read_bytes(), "g2/runner": runner}

        def put(name, data):
            self.files[name] = raw = canonical(data)
            return dict(path=name, sha256=sha(raw))

        owner = put("owner", self.owner)
        profile = put("profile", dict(coordinatedConfiguration="owner", coordinatedConfigurationHash=owner["sha256"],
                      bootConfiguration="conf", bootConfigurationHash=put("conf", self.conf)["sha256"]))
        self.receipt = dict(schema="ouf.semantic-lease-kernel-generation.v1", directory="g2", generation=2,
                            bootProfile=profile, closure={"runner": sha(runner)}, runner="runner",
                            configurationHash=owner["sha256"])
        put("pointer", dict(schema="ouf.semantic-coordinated-boot-pointer.v1", observerFile="observer",
                             observerHash=sha(self.files["observer"]), receiptFile="receipt",
                             receiptHash=put("receipt", self.receipt)["sha256"]))
        sup = put("sup", dict(coordinator=dict(ownerConfiguration=owner, journalPath=str(self.journal),
                                               commonLockPath="lock")))
        put("/r3/versions/25/runtime-configuration.json", dict(candidates=self.candidates,
            leaseQuiesce=dict(configuration=sup)))

    def private(self, path, expected=None):
        key = Path(path).as_posix()
        raw = self.files[key] if key in self.files else Path(path).read_bytes()
        boot.need(expected is None or sha(raw) == expected, "SEALED_FILE_CHANGED")
        return raw

    def write(self, **changes):
        self.journal.write_bytes(canonical({**self.original, **changes}) + b"\n")

    @contextmanager
    def lock(self, path):
        self.assertEqual(path, "lock")
        self.assertFalse(self.held)
        self.held = True
        try:
            yield
        finally:
            self.held = False

    def effect(self, name):
        self.effects.append(name)
        if self.interrupt == len(self.effects):
            raise KeyboardInterrupt

    def command(self, args, timeout):
        if args[1] == "show":
            data = f"LoadState=loaded\nActiveState={self.active}\nUnitFileState={self.enabled}\n"
            return SimpleNamespace(returncode=0, stdout=data.encode())
        self.assertEqual(args, [power.SYSTEMCTL, "disable", "--now", secure.SUPERVISOR])
        self.assertFalse(self.held)
        self.active, self.enabled = "inactive", "disabled"
        self.on_disable()
        self.effect("disable")
        return SimpleNamespace(returncode=0)

    def secure(self, **kw):
        return secure.secure_next_boot(self.provider, self.docker, self.directory, **kw)

    def test_real_boot_runner_before_and_after(self):
        raw = self.journal.read_bytes()
        with self.assertRaisesRegex(ValueError, "BOOT_JOURNAL_NOT_QUIESCED"):
            boot_runner_v2.run(self.receipt, boot)
        self.assertNotIn(secure.READY, self.secure(dry=True))
        self.assertFalse(self.directory.exists())
        self.assertFalse(self.effects)
        self.assertEqual(self.secure(), secure.READY)
        self.assertEqual(self.effects, ["disable", "backup", "receipt", "cas", "receipt"])
        self.assertEqual(power.read(self.journal), dict(self.original, state="BLOCKED"))
        report = power.read(self.directory / secure.RECEIPT)
        self.assertTrue(report["verified"])
        self.assertEqual(report["restore"], "sudo systemctl enable --now " + secure.SUPERVISOR)
        self.assertEqual(Path(report["backup"]).read_bytes(), raw)
        with self.lock("lock"):
            boot_runner_v2.run(self.receipt, boot)
        self.assertEqual(power.read(self.journal)["state"], "BLOCKED")

    def test_supervisor_failed_while_stopping_is_off(self):
        self.on_disable = lambda: setattr(self, "active", "failed")
        self.assertEqual(self.secure(), secure.READY)
        self.assertEqual(self.secure(), secure.READY)
        self.assertEqual(self.effects.count("disable"), 1)

    def test_automatic_start_never_undoes_a_stop_of_the_same_boot(self):
        self.directory.mkdir()
        self.assertFalse(power.stopped_on_purpose(self.directory, "now"))
        for phase, boot_id, expected in (("off", "now", True), ("stopping", "now", True), ("off", "before", False),
                                         ("on", "now", False), ("starting", "now", False), ("on", "before", False)):
            (self.directory / "stato.json").write_text(json.dumps(dict(phase=phase, boot=boot_id)))
            self.assertIs(power.stopped_on_purpose(self.directory, "now"), expected)

    def test_allowed_without_journal_write(self):
        for state in ("BLOCKED", "QUIESCED"):
            self.write(state=state)
            raw = self.journal.read_bytes()
            self.assertEqual(self.secure(), secure.READY)
            self.assertEqual(self.journal.read_bytes(), raw)
        self.cas.assert_not_called()
        self.assertNotIn("backup", self.effects)

    def test_disabled_unit_needs_matching_receipt_on_ordinary_start(self):
        self.write(state="BLOCKED")
        self.active, self.enabled = "inactive", "disabled"
        self.assertIsNone(self.secure(automatic=True))
        self.assertFalse(self.effects)
        self.secure()
        self.assertEqual(self.secure(automatic=True), secure.READY)
        receipt = self.directory / secure.RECEIPT
        receipt.write_bytes(canonical(dict(power.read(receipt), guard="different")))
        self.assertIsNone(self.secure(automatic=True))
        self.assertEqual(self.effects, ["receipt"])

    def test_refusal_before_any_effect(self):
        for change in (dict(state="LEASE_READY"), dict(state="LEASE_UPDATING"), dict(state="OTHER"),
                       dict(leaseAuthorized=True), dict(startAuthorized=True), dict(transactionId="other")):
            self.write(**change)
            with self.subTest(change=change), self.assertRaises(Held):
                self.secure()
        self.write()
        for target, change in ((self.conf, dict(nftPath="other")), (self.conf, dict(expectedFootprint="other")),
                               (self.row, dict(running=True)), (self.row, dict(pid=4)),
                               (self.row, dict(restarting=True)), (self.row, dict(status="created")),
                               (self.row, dict(runtime="runc")), (self.candidates, {"c"*64: dict(role="adapter")})):
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(Held):
                self.seal()
                self.secure()
        self.seal()
        for name in ("observer", "g2/runner", "profile"):
            with patch.dict(self.files, {name: b"changed"}), self.assertRaises(Held):
                self.secure()
        self.tables["inet"]["nftables"][0]["set"]["elem"] = ["1"]
        self.conf["expectedFootprint"] = boot.digest(boot.stable(self.tables))
        self.seal()
        with self.assertRaisesRegex(Held, "LEASE_SETS_NOT_EMPTY"):
            self.secure()
        self.assertFalse(self.effects)
        self.assertFalse(self.directory.exists())

    def test_interruption_after_each_effect(self):
        for point in range(1, 6):
            with self.subTest(point=point):
                self.directory = self.root / str(point)
                self.active, self.enabled = "active", "enabled"
                self.write()
                original = self.journal.read_bytes()
                self.effects.clear()
                self.interrupt = point
                with self.assertRaises(KeyboardInterrupt):
                    self.secure()
                self.interrupt = None
                self.assertEqual(self.secure(), secure.READY)
                self.assertEqual(self.effects.count("cas"), 1)
                self.assertEqual(self.effects.count("disable"), 1)
                report = power.read(self.directory / secure.RECEIPT)
                self.assertEqual(Path(report["backup"]).read_bytes(), original)
                self.assertTrue(report["verified"])

    def test_rewrite_during_disable_uses_latest_locked_bytes(self):
        self.on_disable = lambda: self.write(extra=999)
        self.secure()
        self.assertEqual(power.read(self.journal)["extra"], 999)
        self.assertEqual(power.read(Path(power.read(self.directory / secure.RECEIPT)["backup"]))["extra"], 999)

    def test_denial_after_disable(self):
        for mutation in (lambda: self.write(startAuthorized=True), lambda: self.row.update(pid=20),
                         lambda: setattr(self, "enabled", "enabled"), lambda: setattr(self, "active", "active")):
            self.active, self.enabled = "active", "enabled"
            self.row.update(pid=0)
            self.write()
            self.on_disable = mutation
            with self.assertRaises(Held):
                self.secure()
            self.assertFalse(self.directory.exists())
        self.cas.assert_not_called()

    def test_lock_contention_before_and_after_disable(self):
        with patch.object(boot, "lock", side_effect=BlockingIOError), self.assertRaisesRegex(Held, "occupato"):
            self.secure()
        self.assertFalse(self.effects)
        with patch.object(boot, "lock", side_effect=[self.lock("lock")] + [BlockingIOError]*3), \
                self.assertRaisesRegex(Held, "occupato"):
            self.secure()
        self.assertEqual(self.effects, ["disable"])
        self.assertEqual(self.secure(), secure.READY)

    def test_cas_conflict_keeps_foreign_journal(self):
        def conflict(*args):
            self.write(extra=456)
            self.real_cas(*args)

        self.cas.side_effect = conflict
        with self.assertRaisesRegex(Held, "FOREIGN_PUBLICATION_PRESERVED"):
            self.secure()
        self.assertEqual(power.read(self.journal)["extra"], 456)
        self.assertFalse(power.read(self.directory / secure.RECEIPT)["verified"])

    def test_machine_denied_on_final_drift_and_retry_under_lock(self):
        def host(args, timeout):
            if args[-1] == "poweroff":
                self.assertTrue(self.held)
                self.assertEqual(power.read(self.journal)["state"], "BLOCKED")
                self.assertEqual((self.active, self.enabled), ("inactive", "disabled"))
            return SimpleNamespace(returncode=0)

        with patch.object(power, "command", side_effect=host) as system:
            for race in (lambda: self.write(), lambda: setattr(self, "enabled", "enabled"),
                         lambda: self.tables["bridge"]["nftables"].append({"rule": {}})):
                self.write()
                with patch.object(boot, "sync", side_effect=lambda _: race()), self.assertRaises(Held):
                    power.poweroff(self.docker, self.provider, self.directory)
            self.assertEqual([call.args[0] for call in system.call_args_list], [["/usr/bin/sync"]]*3)
            self.tables["bridge"]["nftables"].pop()
            self.docker.inventory.return_value = [dict(running=True)]
            with self.assertRaisesRegex(Held, "Container acceso"):
                power.poweroff(self.docker, self.provider, self.directory)
            self.docker.inventory.return_value = []
            power.poweroff(self.docker, self.provider, self.directory)
            self.assertEqual(system.call_args.args[0][-1], "poweroff")
