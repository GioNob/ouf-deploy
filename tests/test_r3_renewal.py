import importlib.util
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch


class Renewal(unittest.TestCase):
    def test_only_the_two_ssl_values_are_replaceable(self):
        from tools.semantic_provider_r3.renewable_tls import routes
        ssl = dict(type="server", status=1, snis=["ouf-semantic-southbound-v2"], cert="old", key="old-key")

        def raw(resource, uri="/approved"):
            return json.dumps(dict(routes=[dict(uri=uri)], ssls=[resource])).encode() + b"\n#END\n"

        before = raw(ssl)
        after = raw(dict(ssl, cert="new", key="new-key"))
        self.assertEqual(routes(before)[0], routes(after)[0])
        self.assertNotEqual(routes(before)[0], routes(after.replace(b"approved", b"changed"))[0])
        for bad in (dict(ssl, certs=[]), dict(ssl, snis=["wrong"])):
            with self.assertRaises(ValueError):
                routes(raw(bad))
        with self.assertRaises(ValueError):
            routes(before.replace(b'"key":', b'"key":"other","key":'))


    def test_real_openssl_pair_and_wrong_name_or_key(self):
        import shutil
        import subprocess
        from types import SimpleNamespace
        from tools.semantic_provider_r3 import renewable_tls as tls

        exe = shutil.which("openssl")
        if not exe:
            self.skipTest("requires OpenSSL 3")

        def command(label, *args, data=b""):
            return subprocess.run([exe, *args], input=data, capture_output=True, check=True)

        with TemporaryDirectory() as d, patch.object(r3.certs, "ssl", command):
            root = Path(d)
            profile = SimpleNamespace(TARGETS={"issuer.key": (None,)}, P256=True,
                                      CA_NAME="test only", HOST=r3.HOSTS[0], CA_DAYS=365, LEAF_DAYS=90)
            r3.certs.prepare_pair(root, True, profile=profile)
            ca = root / "ca.pem"
            issuer = root / "issuer.key"
            sub = root / "south"
            sub.mkdir()
            profile.TARGETS = {"ca.pem": (ca,), "issuer.key": (issuer,)}
            profile.HOST = r3.HOSTS[1]
            r3.certs.prepare_pair(sub, False, profile=profile)
            cert, key = ((root / name).read_bytes() for name in ("server.pem", "server.key"))
            other = (sub / "server.key").read_bytes()
            tls.verify_leaf(ca, r3.HOSTS[0], cert, key, exe)
            tls.verify_leaf(ca, r3.HOSTS[1], (sub / "server.pem").read_bytes(), other, exe)
            for name, private in ((r3.HOSTS[1], key), (r3.HOSTS[0], other)):
                with self.assertRaises(ValueError):
                    tls.verify_leaf(ca, name, cert, private, exe)


ROOT = Path(__file__).resolve().parents[1]


def load():
    pkg = ROOT / "tools"
    with patch.object(sys, "path", [str(pkg / "semantic_provider_r3"), *sys.path]), patch.dict(sys.modules):
        for name in ("main", "certs", "common", "site_profile", "probes", "java_tls", "rotation", "change", "stores"):
            sys.modules.pop(name, None)
        spec = importlib.util.spec_from_file_location("r3_job", pkg / "cert_autorenew/r3.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


r3 = load()
pair_expiry = r3.expiry


class Crash(BaseException):
    pass


class Interruptions(unittest.TestCase):
    def test_dual_is_required_even_forward_only_or_expired(self):
        for forward in (False, True):
            tx = dict(phase=r3.m.DUAL, runId="rotation-abcd1234", scope=self.tx["scope"],
                      files=self.tx["old"], leaf=self.tx, forwardOnly=forward)
            self.confirm.side_effect = r3.flow.MissingAck
            with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                    patch.object(r3, "expiry", side_effect=lambda raw: self.now+timedelta(days=70*(raw == self.new))), \
                    patch.object(r3, "install") as install, self.assertRaises(r3.flow.MissingAck):
                r3.ca_step(tx, self.owner, self.now)
            self.assertEqual(tx["phase"], r3.m.DUAL)
            install.assert_not_called()

    def test_providers_renew_with_semantic_absent(self):
        leaf = dict(self.tx)
        tx = dict(phase=r3.m.DUAL, runId="rotation-abcd1234", scope=self.tx["scope"],
                  files=self.tx["old"], leaf=leaf, oldEnd=self.now.timestamp()+100*86400,
                  until=self.now.isoformat())
        self.confirm.side_effect = r3.flow.MissingAck
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "expiry", side_effect=lambda raw: self.now+timedelta(days=75*(raw == self.new))), \
                patch.object(r3, "prepare", return_value=dict(self.tx)) as issue, self.assertRaises(r3.flow.MissingAck):
            r3.ca_step(tx, self.owner, self.now)
        issue.assert_called_once_with(tx["scope"], self.old, self.now, days=90)
        self.assertEqual(tx["phase"], r3.m.DUAL)
        self.assertEqual(self.live, self.new)
        self.assertTrue(tx["interim"]["done"])
        self.owner.confirm.assert_called_once_with(self.tx["new"], ["old","new"])
        self.owner.verify.assert_called_once_with(self.tx["new"])

    def test_stopped_provider_cannot_block_install_of_ordinary_triplet(self):
        tx = dict(phase=r3.m.DUAL, runId="rotation-abcd1234", scope=self.tx["scope"],
                  files=self.tx["old"], leaf=dict(self.tx), oldEnd=self.now.timestamp()+100*86400,
                  until=self.now.isoformat())
        self.owner.confirm.side_effect = r3.flow.MissingAck
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "expiry", side_effect=lambda raw: self.now+timedelta(days=75*(raw == self.new))), \
                patch.object(r3, "prepare", return_value=dict(self.tx)), self.assertRaises(r3.flow.MissingAck):
            r3.ca_step(tx, self.owner, self.now)
        self.assertEqual(self.live, self.new)
        self.assertNotIn("done", tx["interim"])
        self.assertEqual(tx["phase"], r3.m.DUAL)

    def test_seal_cannot_retire_before_replacement_ack(self):
        tx = dict(phase=r3.m.ACK, runId="rotation-abcd1234", scope=self.tx["scope"],
                  leaf=self.tx, current=self.tx["new"], sealed=True)
        self.owner.confirm.side_effect = r3.flow.MissingAck
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "publish_trust") as publish, patch.object(r3, "publish_client"), \
                self.assertRaises(r3.flow.MissingAck):
            r3.ca_step(tx, self.owner, self.now)
        publish.assert_not_called()

    def test_ca_roll_keeps_both_providers_in_service(self):
        tx = dict(phase="trust", runId="rotation-abcd1234", scope=self.tx["scope"],
                  files=self.tx["old"], semantic="a"*64, leaf=self.tx)
        self.owner.confirm.side_effect = r3.flow.NegativeAck
        self.owner.roll.side_effect = Crash()
        self.owner.close.side_effect = AssertionError("both stopped")
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "publish_trust"), patch.object(r3, "publish_client"), self.assertRaises(Crash):
            r3.ca_step(tx, self.owner, self.now)
        self.assertEqual(self.saved[r3.CA_PENDING]["phase"], "verify-dual")

    def test_roll_failure_can_return_and_missing_ack_waits(self):
        for error, phase in [(r3.flow.NegativeAck(), r3.m.RETURN), (PermissionError(), r3.m.ACK),
                             (r3.flow.MissingAck(), r3.m.ACK)]:
            tx = dict(phase=r3.m.ACK, runId="rotation-abcd1234", scope=self.tx["scope"],
                      leaf=self.tx, current=self.tx["new"])
            self.owner.roll.side_effect = error
            with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                    patch.object(r3, "install", side_effect=Crash), self.assertRaises((Crash, r3.flow.MissingAck)):
                r3.ca_step(tx, self.owner, self.now)
            self.assertEqual(tx["phase"], phase)

    def test_ordinary_live_pair_uses_the_same_rolling_path(self):
        self.tx["rolling"] = True
        self.assertEqual(self.resume(), "RINNOVATO")
        self.owner.close.assert_not_called()
        self.owner.start.assert_not_called()
        self.owner.roll.assert_called_once_with(self.saved[r3.PENDING], r3.PENDING, self.tx["new"])

    def test_stopped_rolling_recipient_keeps_delivered_files(self):
        self.tx["rolling"] = True
        self.owner.roll.side_effect = r3.Held("R3_PROVIDER_ABSENT")
        with self.assertRaises(r3.flow.MissingAck):
            self.resume()
        self.assertEqual(self.saved[r3.PENDING]["phase"], r3.m.ACK)
        self.assertEqual(self.live, self.new)
        self.owner.roll.side_effect = None
        self.assertEqual(self.resume(), "RINNOVATO")

    def test_roll_resumes_one_role_at_a_time(self):
        owner = object.__new__(r3.Owner)
        owner.version = 45
        owner.check = Mock()
        owner.book = Mock()
        owner.verify = Mock()
        applied = []
        epochs = dict(adapter=5, southbound=8)
        def dispatch(op, version, approved=None, *, restart_role):
            self.assertEqual(op, "start")
            if approved:
                epochs[restart_role] += 1
                applied.append(restart_role)
                if restart_role == "adapter":
                    raise Crash
            rows = {k:dict(epoch=dict(epoch=v), docker=dict(Pid=v+50)) for k,v in epochs.items()}
            return dict(observation=dict(candidates=rows), lastObservation=dict(candidates=rows), planSha256="a"*64)
        owner.book.return_value.call.side_effect = dispatch
        tx = dict(phase="verify")
        with self.assertRaises(Crash):
            owner.roll(tx, r3.CA_PENDING, self.tx["new"])
        owner.verify.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            owner.roll(self.saved[r3.CA_PENDING], r3.CA_PENDING, self.tx["new"])
        self.assertEqual(applied, ["adapter"])
        owner.verify.side_effect = None
        owner.roll(self.saved[r3.CA_PENDING], r3.CA_PENDING, self.tx["new"])
        self.assertEqual(applied, ["adapter", "southbound"])

    def test_expired_ca_candidate_never_reenters_verify(self):
        tx = dict(phase="verify", runId="rotation-abcd1234", scope=self.tx["scope"], chain=dict(current="new"), leaf=self.tx)
        self.live = self.new
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "expiry", return_value=self.now), patch.object(r3, "prepare", side_effect=BlockingIOError):
            with self.assertRaises(BlockingIOError):
                r3.ca_step(tx, self.owner, self.now)
            self.owner.verify.assert_not_called()

    def test_expired_ca_candidate_recovers_after_interrupted_install(self):
        self.live = self.new.copy()
        self.enterContext(patch.object(r3, "publish_trust"))
        self.enterContext(patch.object(r3, "publish_client"))
        fresh = [b"j", b"k", b"l"]
        job = dict(self.tx, old=r3.hashes(self.new), new=r3.hashes(fresh))
        tx = dict(phase="verify", runId="rotation-abcd1234", scope=self.tx["scope"], chain=dict(current="new"), leaf=self.tx)
        def snapshot(tx, side):
            return fresh if tx["new"] == job["new"] else self.new
        def interrupted(tx, side):
            self.live[0] = fresh[0]
            raise Crash
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "snapshot", snapshot), patch.object(r3, "prepare", return_value=job) as prepare, \
                patch.object(r3, "expiry", side_effect=lambda raw: self.now+timedelta(days=80*int(raw == fresh))):
            with patch.object(r3, "install", interrupted), self.assertRaises(Crash):
                r3.ca_step(tx, self.owner, self.now)
            self.assertEqual(r3.ca_step(self.saved[r3.CA_PENDING], self.owner, self.now), "RINNOVATO")
            prepare.assert_called_once()
            self.owner.verify.assert_called_once_with(job["new"])
            self.assertEqual(self.live, fresh)

    def test_expired_overlap_reissues_before_retirement(self):
        tx = dict(phase="overlap", runId="rotation-abcd1234", scope=self.tx["scope"],
                  leaf=self.tx, chain=dict(current="new"), until=self.now.isoformat())
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "expiry", return_value=self.now), patch.object(r3, "prepare", side_effect=BlockingIOError):
            with self.assertRaises(BlockingIOError):
                r3.ca_step(tx, self.owner, self.now)
            self.assertEqual(tx["phase"], r3.m.PRODUCE)
        self.owner.verify.assert_not_called()
        self.owner.close.assert_not_called()

    def test_semantic_mount_resume_waits_for_the_same_application(self):
        change = r3.change
        owner = object.__new__(r3.Owner)
        cid = "a"*64
        tx = dict(semantic=cid, store=str(Path("/trusted")), stores=dict(dual=r3.tls.digest(b"store")))
        profile = dict(trust="/client", store=tx["store"])
        mount = dict(Source=tx["store"], Destination="/client", RW=False, Type="bind")
        inspect = Mock(stdout=json.dumps([cid, True, 17, [mount]]))
        with patch.object(r3, "read_store", return_value=b"store"), \
                patch.object(r3.tls, "read_file", return_value=json.dumps(profile)), \
                patch.object(r3, "docker", return_value=inspect) as docker, \
                patch.object(r3.os.path, "samefile", side_effect=[False, True, True, True]), \
                patch.object(change, "docker", return_value=Mock(stdout=json.dumps([change.GATED_ENTRYPOINT, True, 17, "2026-12-27T00:00:00Z"]).encode())), \
                patch.object(change, "wait_application", side_effect=[Crash(), None]) as wait:
            with self.assertRaises(Crash):
                owner.remount(tx, "dual")
            owner.remount(self.saved[r3.CA_PENDING], "dual")
            self.assertEqual(wait.call_count, 2)
            self.assertEqual(wait.call_args.args[2], "2026-12-27T00:00:00Z")
            self.assertEqual([c.args[1] for c in docker.call_args_list].count("restart"), 1)

    def test_discovery_store_group_and_rebind(self):
        tx = dict(phase="verify-dual", runId="rotation-abcd1234", scope=self.tx["scope"],
                  files=self.tx["old"], store="/fixture", semantic="a"*64)
        tx["stores"] = dict(old=r3.tls.digest(b"old"), dual=r3.tls.digest(b"dual"))
        with patch.object(r3, "read_store", return_value=b"old"), \
                patch.object(r3.tls, "read_file", return_value=b"dual"), patch.object(r3, "atomic_bytes") as write:
            r3.publish_client(tx, Path("window"), "dual", self.owner)
            write.assert_called_once_with(Path("/fixture"), b"dual", mode=0o440, gid=10001)
            self.owner.remount.assert_called_once_with(tx, "dual")
        self.confirm.side_effect = r3.flow.NegativeAck
        self.owner.remount.side_effect = BlockingIOError
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "publish_trust"), self.assertRaises(BlockingIOError):
            r3.ca_step(tx, self.owner, self.now)
        self.owner.verify.assert_not_called()
        self.assertEqual(tx["phase"], "verify-dual")

    def test_no_ca_mutation_with_a_legacy_observer(self):
        self.owner.base = Path("fixture")
        with patch.object(r3.tls, "read_file", return_value=b"old"), patch.object(r3, "read_json", return_value=None), \
                patch.object(r3.certs, "create_authority") as create, self.assertRaisesRegex(r3.Held, "SIGNED_CA"):
            r3.authority_window(self.owner, dict(pins=dict(ca=r3.tls.digest(b"old"))), self.old, self.now, {})
        create.assert_not_called()

    def test_semantic_cannot_vote_at_an_armed_gate(self):
        cid = "a"*64
        tx = dict(semantic=cid, store=str(Path("/trusted")), stores=dict(dual=r3.tls.digest(b"store")))
        with patch.object(r3, "read_store",return_value=b"store"), \
                patch.object(r3.tls, "read_file",return_value=json.dumps(dict(trust="/client",store=tx["store"]))), \
                patch.object(r3, "epoch",return_value=1), patch.object(r3.change, "java_pids",return_value=[]), \
                self.assertRaises(r3.ack.Reload):
            r3.semantic_sample(tx, "dual")

    def test_r3_quorum_brackets_live_checks_including_semantic(self):
        owner = object.__new__(r3.Owner)
        owner.provider_sample = Mock(return_value=1)
        owner.verify = Mock()
        with patch.object(r3, "semantic_sample", side_effect=[2,3]), \
                patch.object(r3.tls,"read_file",return_value=b"fixture"), \
                patch.object(r3.certs,"fingerprint",return_value="new"), self.assertRaises(r3.flow.MissingAck):
            owner.quorum(self.tx["new"], ["old","new"], {})
        owner.verify.assert_called_once_with(self.tx["new"])
        self.assertEqual(owner.provider_sample.call_count,4)

    def test_ca_retirement_requires_fresh_live_proof(self):
        self.owner.version, self.owner.sha = 1, "head"
        tx = dict(phase="overlap", runId="rotation-abcd1234", scope=self.tx["scope"],
                  leaf=self.tx, current=self.tx["new"], until=(self.now+timedelta(seconds=1)).isoformat())
        with patch.object(r3, "private_dir"), patch.object(r3, "scope_for", return_value=tx["scope"]), \
                patch.object(r3, "publish_trust") as publish:
            self.assertIsNone(r3.ca_step(tx, self.owner, self.now))
            self.owner.verify.assert_not_called()
            self.owner.verify.side_effect = OSError
            with self.assertRaises(OSError):
                r3.ca_step(tx, self.owner, self.now+timedelta(seconds=1))
            self.owner.close.assert_not_called()
            publish.assert_not_called()
            self.assertEqual(tx["phase"], r3.m.PROVE)

    def test_pending_scope_cannot_wait_on_a_different_head(self):
        with patch.object(r3, "run"), patch.object(r3, "PENDING", Mock()), patch.object(
                r3, "read_json", return_value={"scope": {"version": 41}}):
            with self.assertRaisesRegex(r3.Held, "R3_PENDING_SCOPE"):
                r3.cutover({}, "stage", 45, self.now)

    def test_book_collision_is_transient_but_head_refusal_is_final(self):
        class Denied(Exception):
            pass
        owner = object.__new__(r3.Owner)
        owner.cfg, owner.version = {}, 45
        owner.books = Mock(Held=Denied, RENEWAL_OBSERVATION_REASONS={"C_R3_G3_PUBLICATION_CHANGED"})
        owner.books.observation_seconds.return_value = 30
        book = Mock()
        book.call.side_effect = [Denied("C_R3_G3_PUBLICATION_CHANGED"), Denied("R3_HEAD_DRIFT")]
        with patch.object(owner, "book", return_value=book):
            with self.assertRaises(BlockingIOError):
                owner.idle()
            with self.assertRaises(Denied):
                owner.idle()

    def test_tls_exit(self):
        import subprocess
        held = r3.Held
        for error in (TimeoutError(), BlockingIOError(), subprocess.TimeoutExpired([], 2),
                      held("RENEWAL_BUSY"), held("R3_RENEWAL_PENDING"), held("TLS_CONNECTION_REFUSED"),
                      held("JVM_CONFIG_EXIT_1"), held("JSSE_HANDSHAKE_TIMEOUT")):
            with patch.object(r3, "notify") as notify:
                self.assertEqual(r3.failure(error), 75)
                self.assertEqual(notify.call_args.args[0], "RETRY")
        for error in (ValueError("private"), PermissionError(), held("R3_HEAD_DRIFT"), held("R3_POLICY_DRIFT"),
                      held("R3_SIGNED_OBSERVER_REQUIRED"), held("R3_CA_DRIFT"), held("R3_TLS_SCOPE"),
                      held("R3_CLIENT_PROFILE"), held("R3_ISSUER_CUSTODY"), held("R3_PAIR_CHANGED")):
            with patch.object(r3, "notify") as notify:
                self.assertEqual(r3.failure(error), 2)
                self.assertEqual(notify.call_args.args[0], "REFUSED")
                self.assertNotIn("private", str(notify.call_args))

    def setUp(self):
        self.now = datetime(2026, 12, 27, tzinfo=timezone.utc)
        self.old = [b"a", b"b", b"c"]
        self.new = [b"d", b"e", b"f"]
        self.live = self.old.copy()
        self.owner = Mock()
        self.tx = dict(old=r3.hashes(self.old), new=r3.hashes(self.new),
                       scope=dict(files=[dict(source=str(i), uid=0) for i in range(3)], pins={}),
                       started=self.now.isoformat(), phase="switch")
        self.saved = {}
        self.enterContext(patch.object(r3, "select_issuer", return_value=self.tx["scope"]))
        self.enterContext(patch.object(r3, "ca_anchors", return_value=["old", "new"]))
        self.confirm = self.enterContext(patch.object(r3.ack, "confirm"))

        def save(path, data, mode):
            self.assertEqual(mode, 0o600)
            self.saved[path] = json.loads(json.dumps(data))

        self.enterContext(patch.multiple(r3, snapshot=lambda tx, side: getattr(self, side),
            live=lambda files: self.live, atomic_json=save, validate=Mock(),
            atomic_bytes=self.write, expiry=lambda raw: self.now + timedelta(days=60)))

    def write(self, path, value, uid):
        self.live[int(path.name)] = value

    def resume(self):
        tx = self.saved.get(r3.PENDING, self.tx)
        return r3.resume(json.loads(json.dumps(tx)), self.owner, self.now)

    def test_partial_pair(self):
        for slot in range(3):
            self.saved.clear()
            self.live = self.old.copy()

            def crash(path, value, uid):
                self.write(path, value, uid)
                if int(path.name) == slot:
                    raise Crash

            with patch.object(r3, "atomic_bytes", crash), self.assertRaises(Crash):
                self.resume()
            self.assertNotIn(r3.ACTIVE, self.saved)
            self.assertEqual(self.resume(), "RINNOVATO")
            self.assertEqual(self.live, self.new)
            self.assertEqual(self.saved[r3.ACTIVE], self.tx["new"])

    def test_probe_return_and_reboot(self):
        self.owner.verify.side_effect = [r3.flow.NegativeAck(), Crash(), None]
        with self.assertRaises(Crash):
            self.resume()
        self.assertEqual(self.live, self.old)
        self.assertEqual(self.resume(), "RITORNO")
        self.assertEqual(self.resume(), "RITORNO")
        self.assertEqual(self.owner.verify.call_count, 3)

    def test_return_preserves_failure_across_every_checkpoint(self):
        for phase in ("verify", "return", "verify-return", "returned"):
            with self.subTest(phase=phase):
                self.saved.clear()
                self.live = self.old.copy()
                self.owner.verify.side_effect = [r3.flow.NegativeAck(), None]
                save = r3.atomic_json
                def interrupt(path, data, mode):
                    save(path, data, mode)
                    if path == r3.PENDING and data["phase"] == phase:
                        raise Crash
                with patch.object(r3, "atomic_json", interrupt), self.assertRaises(Crash):
                    self.resume()
                self.assertEqual(self.resume(), "RITORNO")
                self.assertEqual(self.saved[r3.PENDING]["failure"], "REFUSED")
                self.assertEqual(self.live, self.old)
    def test_local_errors_cannot_trigger_return(self):
        for error in (TimeoutError(), PermissionError(), ValueError(), r3.Held("R3_PAIR_CHANGED")):
            self.owner.verify.side_effect = error
            with self.assertRaises(type(error)):
                self.resume()
            self.assertEqual(self.saved[r3.PENDING]["phase"], r3.m.ACK)
            self.assertEqual(self.live, self.new)

    def test_provider_and_clock_wait(self):
        self.owner.close.side_effect = [OSError(), None]
        with self.assertRaises(OSError):
            self.resume()
        with self.assertRaisesRegex(Exception, "CLOCK_REGRESSED"):
            r3.resume(self.tx, self.owner, self.now - timedelta(seconds=1))
        self.assertEqual(self.live, self.old)
        self.assertEqual(self.resume(), "RINNOVATO")

    def test_no_return_to_expired_pair(self):
        self.owner.verify.side_effect = [OSError(), None]
        with patch.object(r3, "expiry", return_value=self.now), self.assertRaises(OSError):
            self.resume()
        self.assertEqual(self.live, self.new)
        self.assertEqual(self.resume(), "RINNOVATO")

    def test_unrelated_file_drift_blocks_all_writes(self):
        self.live[-1] = b"unexpected"
        with self.assertRaisesRegex(Exception, "R3_TLS_DRIFT"):
            self.resume()
        self.assertEqual(self.live[:2], self.old[:2])


    def test_expired_candidate_after_long_outage(self):
        self.live[0] = self.new[0]
        self.tx["runId"] = "rotation-previous"
        with patch.object(r3, "expiry", return_value=self.now), patch.object(
                r3, "prepare", return_value=dict(runId="rotation-next0000")) as issue:
            fresh = r3.refresh_expired(self.tx, self.now)
        issue.assert_called_once_with(self.tx["scope"], self.live, self.now)
        self.assertTrue(fresh["forwardOnly"])
        self.assertEqual(self.saved[r3.PENDING]["previousRun"], self.tx["runId"])

    def test_corrected_time_replaces_future_window_before_resume(self):
        corrected = self.now - timedelta(days=120)
        fresh = dict(self.tx, started=corrected.isoformat(), runId="rotation-next0000")
        with patch.object(r3, "replacement", return_value=fresh):
            self.assertEqual(r3.refresh_expired(self.tx, corrected), fresh)
        self.assertEqual(self.saved[r3.PENDING]["started"], corrected.isoformat())

    def test_expired_after_return_started(self):
        tx = dict(self.tx, phase="return")
        with patch.object(r3, "expiry", return_value=self.now):
            self.assertEqual(r3.resume(tx, self.owner, self.now), "RINNOVATO")
        self.assertEqual(self.live, self.new)

    def test_restart_after_lost_success_acknowledgement(self):
        self.owner.verify.side_effect = [Crash(), None]
        with self.assertRaises(Crash):
            self.resume()
        self.assertEqual(self.saved[r3.PENDING]["phase"], "verify")
        self.assertEqual(self.resume(), "RINNOVATO")
        self.owner.close.assert_called_once()

    def test_threshold_uses_the_first_expiry(self):
        now = self.now
        for days, expected in ((31, False), (30, True), (0, True), (-1, True)):
            ends = [(now, now + timedelta(days=i)) for i in (84, days)]
            with patch.object(r3, "pairs", return_value=[(b"a", b"b"), (b"c", b"d")]), \
                    patch.object(r3.certs, "dates", side_effect=ends):
                end = pair_expiry(self.old)
            self.assertEqual(r3.renewal.due((None, end, now + timedelta(days=180)), now, 30, 0),
                             (expected, False))


class Observer(unittest.TestCase):
    def test_two_roles_share_the_same_selection_but_only_tls_hashes_change(self):
        from tools.semantic_provider_r3 import renewable_tls as t
        ca, cert, key = b"ca", b"adapter", b"key"
        ssl = dict(snis=["ouf-semantic-southbound-v2"], type="server", status=1, cert="south", key="sk")
        routes = json.dumps(dict(ssls=[ssl], routes=["fixed"])).encode() + b"\n#END\n"
        raw = [cert, key, routes]
        files = [dict(source=str(i), uid=1, mode=384, maxBytes=4096, sha256="0"*64) for i in range(3)]
        anchor = dict(ca=t.digest(ca), routes=t.routes(routes)[0], files=files)
        marker = json.dumps(r3.hashes(raw)).encode()
        extra = dict(source="fixed", sha256="f"*64)

        def read(path, *_):
            if path.endswith("active-ca.json"):
                raise FileNotFoundError
            if path.endswith("ca.crt"):
                return ca
            if path.endswith("active.json"):
                return marker
            return raw[int(path)]

        with patch.object(t, "read_file", read), patch.object(t, "verify_leaf") as verify:
            for slots in ((0, 1), (2,)):
                policy = dict(sources=[files[i].copy() for i in slots] + [extra.copy()])
                t.admitted(policy, anchor)
                self.assertEqual(policy["sources"][-1], extra)
                self.assertEqual([row["sha256"] for row in policy["sources"][:-1]],
                                 [t.digest(raw[i]) for i in slots])
            self.assertEqual(verify.call_count, 4)
            raw[2] = routes.replace(b"fixed", b"changed")
            with self.assertRaises(ValueError):
                t.admitted(dict(sources=[files[2].copy()]), anchor)
            marker = json.dumps(r3.hashes(raw)).encode()
            with self.assertRaises(ValueError):
                t.admitted(dict(sources=[files[2].copy()]), anchor)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0,
                     "Linux root needed for actual 10006/636 ownership")
class PrivateFiles(unittest.TestCase):
    def test_native_install_return_and_permissions(self):
        from types import SimpleNamespace
        # The custody checks intentionally reject /tmp and writable ancestors.
        with TemporaryDirectory(dir="/var/lib") as d:
            window = Path(d)
            mask = os.umask(0o077)
            self.addCleanup(os.umask, mask)
            first, second = window / "first", window / "second"
            first.mkdir()
            second.mkdir()
            ca, issuer = first / "ca.pem", first / "issuer.key"
            profile = SimpleNamespace(TARGETS={"issuer.key": (None,)}, P256=True,
                                      CA_NAME="test only", HOST=r3.HOSTS[0], CA_DAYS=365, LEAF_DAYS=90)
            r3.certs.prepare_pair(first, True, profile=profile)
            profile.TARGETS = {"ca.pem": (ca,), "issuer.key": (issuer,)}
            profile.HOST = r3.HOSTS[1]
            r3.certs.prepare_pair(second, False, profile=profile)
            ssl = dict(type="server", snis=[profile.HOST], status=1,
                       cert=(second / "server.pem").read_text(), key=(second / "server.key").read_text())
            raw = [(first / name).read_bytes() for name in ("server.pem", "server.key")]
            raw.append(json.dumps(dict(ssls=[ssl], routes=["immutable"])).encode() + b"\n#END\n")
            files = [dict(source=str(window / str(i)), mode=0o600, uid=uid, maxBytes=131072)
                     for i, uid in enumerate((10006, 10006, 636))]
            for value, row in zip(raw, files):
                r3.atomic_bytes(Path(row["source"]), value, row["uid"])
            pins = dict(ca=r3.tls.digest(ca.read_bytes()), routes=r3.tls.routes(raw[2])[0])
            with patch.multiple(r3, WORK=window, CONFIG=first, CA=ca, ISSUER=issuer, ACTIVE=window / "active"):
                tx = r3.prepare(dict(files=files, pins=pins), raw, r3.utc_now())
                r3.install(tx, "new")
                self.assertEqual(r3.hashes(r3.live(files)), tx["new"])
                self.assertEqual(r3.read_json(r3.ACTIVE), tx["new"])
                self.assertTrue(all(a != b for a, b in zip(tx["old"], tx["new"])))
                r3.install(tx, "old")
                self.assertEqual(r3.live(files), raw)
                Path(files[0]["source"]).chmod(0o640)
                with self.assertRaises(ValueError):
                    r3.install(tx, "new")
