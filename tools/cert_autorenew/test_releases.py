"""The expected client identity follows the installed release, and every stop heals itself."""
import hashlib
import json
import os
import shutil
import subprocess
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import certs
import change
import main
import probes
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


OPENSSL = shutil.which("openssl")


class SiteTest(unittest.TestCase):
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

    def deploy(self, name, cid, image, running=True):
        self.live[name] = cid, image, running

    def bound(self):
        site.inspect(site.CLIENTS[0])
        return site.CLIENTS[0]["cid"]

    def open_release(self, root):
        lock = self.journal / "onboarding.lock"
        lock.mkdir()
        (lock / "owner.json").write_text(json.dumps({"planSha256": root.name}))

    def docker(self, _label, *args, **_):
        cid, image, running = self.live[args[-1]]
        row = next(row for row in (site.SERVER, *site.CLIENTS) if row["name"] == args[-1])
        mount = dict(Destination=row["destination"], Type="bind", RW=False, Source=row["source"])
        return SimpleNamespace(stdout=json.dumps(
            [cid, image, f"{row['uid']}:{row['uid']}", 10 if running else 0, running, [mount], {"stage": {}}, [],
             "/" + row["name"]]).encode())


class ReleasedIdentityTest(SiteTest):
    def test_new_release_is_accepted_without_touching_the_profile(self):
        release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), ready(NEW_CID))
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT), ready(NEXT_CID))
        self.deploy("onboarding", NEXT_CID, NEXT)
        self.assertEqual(self.bound(), NEXT_CID)
        self.assertEqual(site.CLIENTS[0]["image"], NEXT)
        self.assertEqual(self.bound(), NEXT_CID)

    def test_return_to_the_previous_release_is_accepted(self):
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT), ready(NEXT_CID), rolled_back(NEW_CID))
        self.deploy("onboarding", NEW_CID, RELEASED)
        self.assertEqual(self.bound(), NEW_CID)

    def test_predecessor_restored_by_a_failed_release_is_accepted(self):
        release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, NEXT),
                {"status": "HELD", "rollback": "ROLLED_BACK", "restoredCid": NEW_CID})
        self.deploy("onboarding", NEW_CID, RELEASED)
        self.assertEqual(self.bound(), NEW_CID)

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
                    self.bound()
        plan = json.loads((root / "plan.json").read_text())
        plan["ci"]["imageId"] = NEXT
        (root / "plan.json").write_text(json.dumps(plan))
        with self.assertRaisesRegex(Held, "RELEASE_RECEIPT_DRIFT_onboarding"):
            self.bound()

    def test_server_and_bound_containers_keep_their_identity(self):
        release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), ready(NEW_CID))
        self.bound()
        self.deploy("onboarding", NEW_CID, RELEASED)
        with self.assertRaisesRegex(Held, "CONTAINER_ID_IMAGE_OR_USER_onboarding"):
            self.bound()
        self.deploy("storage", NEW_CID, RELEASED)
        with self.assertRaisesRegex(Held, "CONTAINER_ID_IMAGE_OR_USER_seaweedfs"):
            site.inspect(site.SERVER)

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


class ClientStateTest(SiteTest):
    """Every row of the state table, through a whole cycle with the real identity checks."""

    def setUp(self):
        super().setUp()
        self.java = {OLD_CID, NEW_CID, "5" * 64}
        self.failing = set()
        self.ctx, self.result = main.Report(), {}
        self.pending = self.journal / "pending.json"
        self.enterContext(patch.multiple(
            site, create=True, A2=self.journal / "absent", WORK=self.journal, LEAF_THRESHOLD=10,
            CA_THRESHOLD=60, configure=Mock(return_value="profile")))
        self.enterContext(patch.object(probes, "java_pids", lambda row: [b"10"] if row["cid"] in self.java else []))
        self.change = Mock(return_value=("CHANGED", None))
        self.enterContext(patch.multiple(
            main, utc_now=lambda: NOW, prepare=self.prepare, backups=Mock(), change=self.change,
            preflight=self.preflight, restore=Mock(return_value=None), private_dir=Mock(), file=lambda path: path))

    def preflight(self, _ctx, observed, clients, _expired):
        labels = [row["label"] for row in clients if row["label"] not in self.failing]
        return {"new": {}, "next": {"leafSha256": "next"}, "previous": main.metadata(*observed), "clients": labels}

    def prepare(self, _ctx, _window, state, renew_ca):
        state["new"] = {"server.pem": [1], **({"onboarding.p12": [1], "udp.p12": [1]} if renew_ca else {})}

    def cycle(self, leaf, ca=200, check=False):
        observed = "a" * 64, NOW + timedelta(days=leaf), NOW + timedelta(days=ca)
        for row in site.CLIENTS:
            row.pop("cid", None)
        self.change.reset_mock()
        self.pending.unlink(missing_ok=True)
        with patch.multiple(main, on_disk=lambda: observed, served=lambda _expired: observed,
                            atomic_json=lambda path, data, _mode: path.write_text(json.dumps(data))):
            main.run_cycle(self.ctx, self.result, Path("site.json"), self.pending, None, check)
        return self.change.call_args.args[2] if self.change.called else None

    def gate(self, image=NEXT):
        """A candidate waits at its gate for the approval of the migration."""
        release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), ready(NEW_CID))
        self.open_release(release(self.journal, (NEW_CID, RELEASED), (NEXT_CID, image), None))
        self.deploy("onboarding", NEXT_CID, image)

    def suspended(self, image):
        self.gate(image)
        for days in (10, 5, 1, -1):
            with self.subTest(days=days):
                state = self.cycle(days, ca=30)
                self.assertEqual((self.result["status"], self.result["caRenewed"]), ("RINNOVATO", False))
                self.assertEqual((state["clients"], list(state["new"])), (["udp"], ["server.pem"]))
                self.assertEqual(self.result["untouchedClients"], {"onboarding": "RELEASE_IN_PROGRESS_onboarding"})
                self.assertNotIn("onboarding", json.loads(self.pending.read_text())["containers"])
        with self.assertRaisesRegex(main.Waiting, "RELEASE_IN_PROGRESS_onboarding"):
            self.cycle(11)

    def test_suspended_client_is_left_alone_while_the_other_is_verified(self):
        self.suspended(NEXT)

    def test_unapproved_candidate_with_the_profile_image_is_suspended_too(self):
        self.suspended(PINNED)

    def test_stopped_or_unknown_client_is_reported_but_never_blocks_the_leaf(self):
        for cid, image, running, code in (
                (OLD_CID, PINNED, False, "CONTAINER_NOT_RUNNING_onboarding"),
                (NEXT_CID, NEXT, True, "CONTAINER_NOT_FROM_VERIFIED_RELEASE_onboarding")):
            with self.subTest(code=code):
                self.deploy("onboarding", cid, image, running)
                self.assertEqual(self.cycle(10)["clients"], ["udp"])
                self.assertEqual(self.result["untouchedClients"], {"onboarding": code})
                for ca in (200, 30):
                    with self.assertRaisesRegex(Held, code) as caught:
                        self.cycle(11, ca)
                    self.assertNotIsInstance(caught.exception, main.Waiting)

    def test_predecessor_of_an_open_release_is_probed_but_never_restarted(self):
        self.open_release(release(self.journal, (OLD_CID, PINNED), (NEW_CID, RELEASED), None))
        state = self.cycle(10, ca=30)
        self.assertEqual((state["clients"], list(state["new"])), (["onboarding", "udp"], ["server.pem"]))
        self.assertIsNone(self.cycle(11, ca=30))

    def test_ca_renewal_needs_every_client_in_service(self):
        self.assertIn("onboarding.p12", self.cycle(11, ca=30)["new"])
        self.assertTrue(self.result["caRenewed"])
        self.failing = {"onboarding"}
        with self.assertRaisesRegex(Held, "PRE_CHANGE_PROBE_FAILED"):
            self.cycle(11, ca=30)
        state = self.cycle(10, ca=30)
        self.assertEqual((state["clients"], list(state["new"])), (["udp"], ["server.pem"]))

    def test_installation_check_requires_working_clients_and_never_waits_for_the_release_lock(self):
        with patch.object(main, "releases_idle") as idle:
            self.assertIsNone(self.cycle(3, check=True))
            idle.assert_not_called()
        self.assertEqual(self.result["status"], "OK")
        self.failing = {"udp"}
        with self.assertRaisesRegex(Held, "PRE_CHANGE_PROBE_FAILED"):
            self.cycle(3, check=True)

    def recover(self, new, containers):
        transaction = dict(runId="rotation-abcd1234", profileSha256="before", containers=containers,
                           files={"new": new, "previous": {"leafSha256": "old"}, "clients": ["onboarding", "udp"]})
        self.pending.write_text(json.dumps(transaction))
        for row in site.CLIENTS:
            row.pop("cid", None)
        main.restore.reset_mock()
        window = main.run_cycle(self.ctx, self.result, Path("site.json"), self.pending, None, False)
        self.assertEqual((window, self.result["status"]), (self.journal / "rotation-abcd1234", "RITORNO"))
        return main.restore.call_args.args[2]["clients"]

    def test_interrupted_rotation_touches_only_the_containers_that_it_recorded(self):
        stores = {"onboarding.p12": [1], "udp.p12": [1]}
        ours = {"seaweedfs": SERVER_CID, "onboarding": OLD_CID, "udp": "5" * 64}
        self.java = {"5" * 64}  # onboarding is at the gate armed by the interrupted restart
        self.assertEqual(self.recover(stores, ours), ["onboarding", "udp"])
        self.assertEqual(self.recover({"server.pem": [1]}, ours), ["udp"])
        self.deploy("storage", SERVER_CID, PINNED, running=False)
        self.gate(PINNED)  # a later release put its candidate there: that gate is not ours
        self.assertEqual(self.recover(stores, ours), ["udp"])


class ReturnTest(unittest.TestCase):
    """What a return may restart, and which failures an expired predecessor excuses."""

    def restore(self, days, new, startup=None, server=None, listening=True):
        restarted = []

        def restart(_ctx, row, evidence=None):
            restarted.append(row["label"])
            if evidence is None:
                return server
            if startup:
                raise Held(startup)

        state = {"old": {name: [1] for name in new}, "new": {name: [2] for name in new},
                 "clients": ["onboarding", "udp"],
                 "previous": {"leafSha256": "old", "leafNotAfter": (NOW + timedelta(days=days)).isoformat()}}
        rows = [dict(label=label) for label in ("seaweedfs", "onboarding", "udp")]
        self.accept, self.listener = Mock(return_value=True), Mock(return_value=listening)
        with patch.multiple(change, verify_backup=Mock(), replace=Mock(), frame=Mock(return_value=[1]),
                            target_mode=Mock(), restart_container=restart, accept=self.accept,
                            wait_listener=self.listener,
                            datetime=Mock(now=lambda _tz: NOW, fromisoformat=datetime.fromisoformat)), \
                patch.multiple(site, create=True, SERVER=rows[0], CLIENTS=rows[1:],
                               TARGETS={name: (Path(name), 1) for name in new}):
            return change.restore(Mock(), Path("window"), state, Path("backup")), restarted

    def test_leaf_return_restarts_only_the_storage(self):
        self.assertEqual(self.restore(1, ["server.pem"]), (None, ["seaweedfs"]))
        self.accept.assert_called_once()

    def test_stopped_storage_keeps_the_return_open_even_after_expiry(self):
        for days in (1, -1):
            self.assertEqual(self.restore(days, ["server.pem"], server="DOCKER_RESTART_EXIT_1")[0],
                             "SEAWEEDFS_RESTART_FAILED")
            self.assertEqual(self.restore(days, ["server.pem"], listening=False)[0], "SEAWEEDFS_LISTENER_FAILED")
            self.assertIs(self.listener.call_args.args[-1], days < 0)

    def test_expiry_excuses_only_an_application_started_without_storage(self):
        files = ["server.pem", "onboarding.p12", "udp.p12"]
        for startup, days, closed in (("CLIENT_APPLICATION_STARTUP_DEADLINE", -1, True),
                                      ("CLIENT_APPLICATION_STARTUP_DEADLINE", 1, False),
                                      ("CLIENT_GATE_NOT_ARMED", -1, False)):
            with self.subTest(startup=startup, days=days):
                failure, restarted = self.restore(days, files, startup=startup)
                self.assertEqual(failure is None, closed)
                self.assertEqual(restarted, ["seaweedfs", "onboarding", "udp"])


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
        self.time = 0
        self.after = {}
        self.enterContext(patch.multiple(site, create=True, A2=self.root))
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
        with main.releases_idle(True):
            self.assertEqual(self.time, 10)
            with self.assertRaises(BlockingIOError):
                self.executor()
        self.executor()

    def test_daily_reading_does_not_hold_the_release_lock(self):
        with main.releases_idle(False):
            self.executor()

    def test_release_running_beyond_the_wait_defers_the_cycle(self):
        self.executor()
        with self.assertRaisesRegex(main.Waiting, "RELEASE_IN_PROGRESS"):
            with main.releases_idle(True):
                self.fail("entered")
        self.assertEqual(self.time, main.RELEASE_WAIT)

    def test_installation_without_release_executor_needs_no_lock(self):
        with patch.object(site, "A2", self.root / "absent"), main.releases_idle(True):
            pass


@unittest.skipUnless(OPENSSL, "requires OpenSSL")
class LeafLifetimeTest(unittest.TestCase):
    def test_leaf_is_trusted_by_the_old_truststore_and_never_outlives_a_short_ca(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            targets = {name: (root / "ca" / name, 0) for name in ("ca.pem", "issuer.key")}

            def openssl(_label, *args, data=b""):
                return subprocess.run((OPENSSL, *args), input=data, capture_output=True, check=True, timeout=30,
                                      env=dict(os.environ, LC_ALL="C"))

            with patch.multiple(site, create=True, TARGETS=targets, HOST="storage", CA_NAME="Fixture CA",
                                LEAF_DAYS=5, CA_DAYS=20), patch.object(certs, "ssl", openssl):
                (root / "ca").mkdir()
                certs.prepare_pair(root / "ca", True)
                (root / "leaf").mkdir()
                with patch.object(site, "LEAF_DAYS", 30):
                    certs.prepare_pair(root / "leaf", False)
                # The anchor that a suspended client already holds verifies the new leaf.
                certs.verify(root / "ca/ca.pem", root / "leaf/server.pem")
                before, after = certs.dates((root / "leaf/server.pem").read_bytes())
                self.assertEqual((after - before).days, 19)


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
