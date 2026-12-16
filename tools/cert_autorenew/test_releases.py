"""The expected client identity follows the installed release, and every stop heals itself."""
import hashlib
import json
import os
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import change
import main
import site_profile as site
import stores
from common import Held

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
PINNED, RELEASED, NEXT = ("sha256:" + char * 64 for char in "abc")
OLD_CID, NEW_CID, NEXT_CID, SERVER_CID = (char * 64 for char in "1234")


def release(journal, old, new, receipt, returned=None):
    """Write what module_release leaves behind: a plan named by its digest and its outcomes."""
    plan = {"module": "onboarding", "operation": "module-release", "oldCid": old[0],
            "oldImage": old[1], "ci": {"imageId": new[1]}}
    stamp = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    root = journal / stamp
    root.mkdir()
    (root / "plan.json").write_text(json.dumps(plan))
    for name, body in (("receipt.json", receipt), ("return-receipt.json", returned)):
        if body:
            (root / name).write_text(json.dumps(dict(body, planSha256=stamp)))
    return root


def ready(cid):
    return {"status": "READY", "readiness": "UP", "successorCid": cid}


def rolled_back(cid):
    return {"status": "ROLLED_BACK", "restoredCid": cid}


class ReleasedIdentityTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.journal = Path(work.name).resolve()
        self.live = {}
        server = dict(label="seaweedfs", name="storage", image=PINNED, uid=41, source="/srv/storage",
                      destination="/tls")
        clients = [dict(label=label, name=label, image=PINNED, uid=42, source="/srv/" + label,
                        destination="/trust", journal=self.journal) for label in ("onboarding", "udp")]
        self.deploy("storage", SERVER_CID, PINNED)
        self.deploy("onboarding", OLD_CID, PINNED)
        self.deploy("udp", "5" * 64, PINNED)
        self.enterContext(patch.multiple(
            site, create=True, SERVER=server, CLIENTS=clients, NETWORK="stage", docker=self.docker,
            secure_directory=Mock(), WORK=Path("/private/work"),
            TARGETS={"issuer.key": (Path("/private/issuer/key"), 0)}))

    def deploy(self, name, cid, image):
        self.live[name] = cid, image

    def docker(self, _label, *args, **_):
        cid, image = self.live[args[-1]]
        row = next(row for row in (site.SERVER, *site.CLIENTS) if row["name"] == args[-1])
        mount = dict(Destination=row["destination"], Type="bind", RW=False, Source=row["source"])
        return SimpleNamespace(stdout=json.dumps(
            [cid, image, f"{row['uid']}:{row['uid']}", 10, True, [mount], {"stage": {}}, [],
             "/" + row["name"]]).encode())

    def test_new_release_is_accepted_without_touching_the_profile(self):
        release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), ready(NEW_CID))
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT), ready(NEXT_CID))
        self.deploy("onboarding", NEXT_CID, NEXT)
        self.assertEqual(site.bind_containers()["onboarding"], NEXT_CID)
        self.assertEqual(site.CLIENTS[0]["image"], NEXT)
        self.assertEqual(site.bind_containers()["onboarding"], NEXT_CID)

    def test_return_to_the_previous_release_is_accepted(self):
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT), ready(NEXT_CID), rolled_back(NEW_CID))
        self.deploy("onboarding", NEW_CID, RELEASED)
        self.assertEqual(site.bind_containers()["onboarding"], NEW_CID)

    def test_predecessor_restored_by_a_failed_release_is_accepted(self):
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT),
                {"status": "HELD", "rollback": "ROLLED_BACK", "restoredCid": NEW_CID})
        self.deploy("onboarding", NEW_CID, RELEASED)
        self.assertEqual(site.bind_containers()["onboarding"], NEW_CID)

    def test_unverified_images_are_refused(self):
        root = release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), ready(NEW_CID))
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT), {"status": "GATED", "successorCid": NEXT_CID})
        for cid, image in ((NEXT_CID, NEXT),        # candidate still waiting for its release
                           (NEXT_CID, RELEASED),    # container created outside the release
                           (NEW_CID, NEXT)):        # image other than the approved one
            with self.subTest(cid=cid[0], image=image[-1]):
                site.CLIENTS[0].pop("cid", None)
                self.deploy("onboarding", cid, image)
                with self.assertRaisesRegex(Held, "CONTAINER_NOT_FROM_VERIFIED_RELEASE_onboarding"):
                    site.bind_containers()
        plan = json.loads((root / "plan.json").read_text())
        plan["ci"]["imageId"] = NEXT
        (root / "plan.json").write_text(json.dumps(plan))
        with self.assertRaisesRegex(Held, "RELEASE_RECEIPT_DRIFT_onboarding"):
            site.bind_containers()

    def test_server_and_bound_containers_keep_their_identity(self):
        release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), ready(NEW_CID))
        site.bind_containers()
        self.deploy("onboarding", NEW_CID, RELEASED)
        with self.assertRaisesRegex(Held, "CONTAINER_ID_IMAGE_OR_USER_onboarding"):
            site.bind_containers()
        self.deploy("storage", NEW_CID, RELEASED)
        with self.assertRaisesRegex(Held, "CONTAINER_ID_IMAGE_OR_USER_seaweedfs"):
            site.bind_containers()

    def test_truststore_follows_the_anchors_of_the_released_image(self):
        row = dict(site.CLIENTS[0], image=RELEASED, keytool="/jre/keytool", cacerts="/jre/cacerts")
        work = self.journal
        (work / "old.pem").write_bytes(b"old")
        (work / "ca.pem").write_bytes(b"new")
        anchors = {"public-1": "one", "public-2": "two"}
        final = dict(anchors, **{"stage-old": "old", "stage-new": "new"})

        def keytool(_row, directory, *args):
            (directory / "truststore.p12").write_bytes(b"store")
            return "/work/truststore.p12" in args

        with patch.multiple(stores, inspect=Mock(return_value=(1, {}, {})), java_process=Mock(),
                            keytool=keytool, fingerprint=lambda raw: raw.decode(),
                            listed=lambda built: final if built else anchors):
            self.assertEqual(stores.build(work, row, work / "old.pem"), 4)


class CycleTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name).resolve()
        self.pending = self.work / "pending.json"
        self.site = Mock(LEAF_THRESHOLD=10, CA_THRESHOLD=60, WORK=self.work)
        self.site.bind_containers.return_value = {}
        self.idle = Mock(return_value=nullcontext())
        self.ctx, self.result = main.Report(), {}
        self.enterContext(patch.multiple(main, site=self.site, utc_now=lambda: NOW,
                                         releases_idle=self.idle, preflight=Mock(return_value={}),
                                         prepare=Mock(), backups=Mock(), change=Mock(), restore=Mock(),
                                         private_dir=Mock(), served=Mock(), atomic_json=Mock()))

    def cycle(self, leaf, ca=200, check=False):
        observed = "a" * 64, NOW + timedelta(days=leaf), NOW + timedelta(days=ca)
        main.served.return_value = observed
        with patch.object(main, "on_disk", return_value=observed):
            return main.run_cycle(self.ctx, self.result, Path("site.json"), self.pending, None, check)

    def test_release_lock_is_held_only_to_rotate_and_open_release_yields_until_urgent(self):
        for leaf, hold, urgent in ((11, False, False), (10, True, False), (5, True, True)):
            with self.subTest(leaf=leaf):
                main.change.return_value = "CHANGED", None
                main.preflight.return_value = {"next": {}}
                self.cycle(leaf)
                self.idle.assert_called_with(hold, urgent)

    def test_installation_check_runs_inside_the_release_lock_without_waiting(self):
        self.cycle(3, check=True)
        self.idle.assert_not_called()
        self.assertEqual(self.result["status"], "OK")

    def test_expired_certificate_is_replaced_without_probing_it(self):
        state = {"next": {}}
        main.preflight.return_value = state
        main.change.return_value = "CHANGED", None
        self.cycle(-3)
        main.served.assert_not_called()
        self.assertTrue(main.preflight.call_args.args[-1])
        self.assertEqual(self.result["status"], "RINNOVATO")

    def test_interrupted_rotation_resumes_after_profile_and_containers_changed(self):
        transaction = dict(runId="rotation-abcd1234", profileSha256="before", containers={"onboarding": OLD_CID},
                           files={"previous": {"leafSha256": "old"}})
        self.pending.write_text(json.dumps(transaction))
        main.restore.return_value = None
        with patch.object(main, "file", lambda path: path):
            window = main.run_cycle(self.ctx, self.result, Path("site.json"), self.pending, None, False)
        self.assertEqual(window, self.work / "rotation-abcd1234")
        self.idle.assert_called_once_with(True, True)
        self.site.bind_containers.assert_called_once_with(running=False)
        self.assertEqual(self.result["status"], "RITORNO")


class ExpiredPredecessorTest(unittest.TestCase):
    def restore(self, days):
        state = {"old": {"server.pem": [1]}, "new": {"server.pem": [2]},
                 "previous": {"leafSha256": "old", "leafNotAfter": (NOW + timedelta(days=days)).isoformat()}}
        with patch.multiple(change, verify_backup=Mock(), replace=Mock(), frame=Mock(return_value=[1]),
                            target_mode=Mock(), restart=Mock(return_value="SEAWEEDFS_LISTENER_FAILED"),
                            accept=Mock()), \
                patch.object(site, "TARGETS", {"server.pem": (Path("live"), 1)}, create=True), \
                patch.object(change, "datetime", Mock(now=lambda _tz: NOW, fromisoformat=datetime.fromisoformat)):
            return change.restore(Mock(), Path("window"), state, Path("backup")), change.restart.call_args

    def test_return_to_an_expired_certificate_frees_the_next_cycle(self):
        failure, call = self.restore(-1)
        self.assertIsNone(failure)
        self.assertIsNone(call.kwargs["listener"])
        failure, call = self.restore(1)
        self.assertEqual(failure, "SEAWEEDFS_LISTENER_FAILED")
        self.assertEqual(call.kwargs["listener"], (Path("backup/ca.pem"), "old"))


class ExitTest(unittest.TestCase):
    def run_main(self, effect, pending=False):
        with TemporaryDirectory() as temp:
            state = Path(temp)
            if pending:
                (state / "pending.json").write_text("{}")

            def cycle(ctx, result, *_):
                if isinstance(effect, Exception):
                    raise effect
                result.update(effect)

            published = Mock()
            with patch.multiple(main, STATE=state, locked=lambda _: nullcontext(), run_cycle=cycle,
                                read_json=Mock(return_value=None), atomic_json=published, journal=Mock()), \
                    patch.object(main.os, "geteuid", return_value=0, create=True), \
                    patch.object(main.signal, "signal"), patch("sys.argv", ["main.py"]):
                code = main.main()
            return code, published.call_args.args[1]

    def test_waiting_for_a_release_is_not_an_error(self):
        code, result = self.run_main(main.Waiting("RELEASE_IN_PROGRESS_onboarding"))
        self.assertEqual((code, result["status"], result["reason"]),
                         (0, "ATTESA", "RELEASE_IN_PROGRESS_onboarding"))

    def test_only_unusable_certificates_ask_for_an_early_retry(self):
        self.assertEqual(self.run_main(Held("ANY"))[0], 2)
        self.assertEqual(self.run_main(Held("ANY"), pending=True)[0], main.RETRY_SOON)
        past = {"leafNotAfter": "2000-01-01T00:00:00+00:00"}
        self.assertEqual(self.run_main(dict(status="OK", reason=None, served=past))[0], 0)
        for year, code in ((2000, main.RETRY_SOON), (2999, 2)):
            served = {"leafNotAfter": f"{year}-01-01T00:00:00+00:00"}
            self.assertEqual(self.run_main(dict(status="RITORNO", reason=None, served=served))[0], code)


@unittest.skipUnless(os.name == "posix", "requires flock")
class ReleaseLockTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        (self.root / "lock").touch()
        self.journal = self.root / "journal"
        self.journal.mkdir()
        self.time = 0
        self.after = {}
        self.enterContext(patch.multiple(site, create=True, A2=self.root,
                                         CLIENTS=[dict(label="onboarding", journal=self.journal)]))
        self.enterContext(patch.multiple(main, sleep=self.sleep, monotonic=lambda: self.time))

    def sleep(self, seconds):
        self.time += seconds
        if action := self.after.pop(self.time, None):
            action()

    def executor(self):
        import fcntl
        lock = (self.root / "lock").open("rb")
        self.addCleanup(lock.close)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock

    def test_running_release_is_awaited_then_excluded_while_rotating(self):
        running = self.executor()
        self.after[10] = running.close
        with main.releases_idle(True, False):
            self.assertEqual(self.time, 10)
            with self.assertRaises(BlockingIOError):
                self.executor()
        self.executor()

    def test_daily_reading_does_not_hold_the_release_lock(self):
        with main.releases_idle(False, False):
            self.executor()

    def test_open_release_defers_the_cycle_and_leaves_the_lock_free(self):
        (self.journal / "onboarding.lock").mkdir()
        with self.assertRaisesRegex(main.Waiting, "RELEASE_IN_PROGRESS_onboarding"):
            with main.releases_idle(True, False):
                self.fail("entered")
        self.assertEqual(self.time, main.RELEASE_WAIT)
        self.executor()

    def test_urgent_renewal_ignores_a_stalled_release_but_never_a_running_one(self):
        (self.journal / "onboarding.lock").mkdir()
        with main.releases_idle(True, True):
            self.assertEqual(self.time, 0)
        self.executor()
        with self.assertRaises(Held) as caught:
            with main.releases_idle(True, True):
                self.fail("entered")
        self.assertNotIsInstance(caught.exception, main.Waiting)

    def test_installation_without_release_executor_needs_no_lock(self):
        with patch.object(site, "A2", self.root / "absent"), main.releases_idle(True, False):
            pass


@unittest.skipUnless(os.name == "posix", "requires POSIX paths")
class InstalledProfileTest(unittest.TestCase):
    def test_installed_profile_is_still_read_and_finds_the_release_journal(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for name in ("work", "issuer", "storage", "onboarding", "udp"):
                (root / name).mkdir()
            base = dict(image=PINNED, uid=41, destination="/stage")
            client = dict(base, java="/jre/java", keytool="/jre/keytool", cacerts="/jre/cacerts",
                          keytoolSha256="d" * 64, cacertsSha256="e" * 64, trustedEntries=140,
                          truststore="trust.p12", application="App", bucket="b", knownKey="k",
                          knownSha256="f" * 64, credentialFormat="aws-ini",
                          credentialFiles=[dict(env="AWS_FILE", file="aws")])
            data = dict(schema="ouf.seaweedfs.cert-renewal.site.v1", host="storage", port=8333,
                        network="stage", region="r", workRoot=str(root / "work"),
                        issuerKey=str(root / "issuer/key"),
                        server=dict(base, name="storage", source=str(root / "storage"), tlsDir="tls"),
                        clients={name: dict(client, name=name, source=str(root / name))
                                 for name in ("onboarding", "udp")})
            profile = root / "site.json"
            profile.write_text(json.dumps(data))
            modules = dict(onboarding=dict(container="onboarding", journal="/var/lib/releases"),
                           udp=dict(container="another", journal="/var/lib/other"))
            (root / "profile.json").write_text(json.dumps({"modules": modules}))
            custody = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100600)
            # configure() publishes module globals: restore them for the other tests.
            names = ("SERVER", "CLIENTS", "TARGETS", "WORK", "HOST", "PORT", "REGION", "NETWORK", "LEAF_DAYS",
                     "CA_DAYS", "LEAF_THRESHOLD", "CA_THRESHOLD", "CA_NAME")
            with patch.multiple(site, create=True, **{name: None for name in names}), \
                    patch.multiple(site, A2=root, secure_directory=Mock(), private_dir=Mock(),
                                   regular=Mock(return_value=custody)):
                site.configure(profile)
                self.assertEqual([row["journal"] for row in site.CLIENTS], [Path("/var/lib/releases"), None])
                with patch.object(site, "A2", root / "absent"):
                    site.configure(profile)
                    self.assertEqual([row["journal"] for row in site.CLIENTS], [None, None])


if __name__ == "__main__":
    unittest.main()
