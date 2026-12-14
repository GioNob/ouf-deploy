"""D-142. Exercise the common transitions without SQL, a site or a network."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tools/privileged_executor")]
import store
from change_frame.__main__ import main
from change_frame.contract import VERSION, digest, from_profile
from change_frame.engine import Engine, Ledger, State


EXAMPLE = ROOT / "tools/change_frame/example.json"
STAGE = digest("isolated")


def profile():
    return json.loads(EXAMPLE.read_bytes())


class Offline(unittest.TestCase):
    def test_example_and_reverse(self):
        args = ["--module", "semantic", "--target", "next", "--profile", str(EXAMPLE)]
        with redirect_stdout(io.StringIO()) as out:
            main(args + ["--plan"])
            main(args + ["--verify"])
        plan, verified = map(json.loads, out.getvalue().splitlines())
        self.assertEqual(plan["changeSha256"], verified["changeSha256"])
        self.assertEqual(plan["states"][-3:], ["SUCCESSOR_ISOLATED", "SECOND_PROOF", "ACTIVATED"])
        self.assertTrue(verified["offline"])
        reverse = from_profile(dict(profile(), current="next"), "semantic", "previous")
        self.assertTrue(reverse.returning)
        self.assertEqual(reverse.source, plan["targetSha256"])

    def test_closed_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile"
            path.write_text('{"module": "other", ' + EXAMPLE.read_text()[1:])
            args = ["--module", "semantic", "--target", "next", "--profile", str(path)]
            for mode in ([], ["--execute"], ["--plan", "--verify"], ["--verify"]):
                with self.subTest(mode=mode), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    main(args + mode)
                self.assertEqual(exc.exception.code, 2)

    def test_no_arbitrary_release_or_data_restore(self):
        for mutation in (
                lambda p: p.pop("maxSeconds"),
                lambda p: p.update(contract="unknown"),
                lambda p: p.update(restoreData=True),
                lambda p: p["qualification"].pop("urgentReturnSha256"),
                lambda p: p["qualification"].update(compatibilitySha256="0"*64),
                lambda p: p["qualification"].update(module="other"),
                lambda p: p["releases"]["previous"].update(image="latest"),
                lambda p: p["releases"]["next"].update(configurationSha256="d"*64),
                lambda p: p["releases"]["next"].update(switches={"enabled": True}),
                lambda p: p["releases"]["next"].update(expectedSchema="V32"),
                lambda p: p["releases"]["next"].update(restore="backup")):
            p = profile()
            mutation(p)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                from_profile(p, "semantic", "next")
        for value in (True, 1.5, None, "17", 0, -1, 2**31):
            with self.subTest(value=value), self.assertRaises(ValueError):
                from_profile(dict(profile(), maxSeconds=value), "semantic", "next")
        for module, target in (("other", "next"), ("semantic", "previous"), ("semantic", "older")):
            with self.assertRaises(ValueError):
                from_profile(profile(), module, target)


class Transitions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: path))
        self.enterContext(patch.object(store, "sync_dir"))
        self.adapter = Mock(contract=VERSION, module="fixture")
        self.adapter.verifyFrame.return_value = True
        self.adapter.proveQuiet.return_value = True
        self.adapter.beginDrain.return_value = {"generation": 7, "state": "DRAINING"}
        self.adapter.activateFrame.return_value = {"generation": 8, "state": "ACTIVE"}
        self.adapter.authorizeUrgentReturn.side_effect = self.authorization

    def authorization(self, initial, failed):
        self.assertEqual(initial["decision"], failed["decision"])
        return dict(failedRun=failed["run"], stopProofSha256="6"*64,
                    event=digest(dict(failure=failed, stopProofSha256="6"*64)))

    def engine(self, run, *states, returning=True):
        p = profile()
        p["module"] = p["qualification"]["module"] = "fixture"
        if returning:
            p["current"] = "next"
        change = from_profile(p, "fixture", "previous" if returning else "next")
        observations = iter(states)
        def status(*, successor, deadline):
            value = next(observations)
            if isinstance(value, Exception):
                raise value
            row = dict(generation=7, urgent=False, state="DRAINED",
                       configurationDigest=change.target_digest if successor else change.source_digest)
            return dict(row, **value) if isinstance(value, dict) else dict(row, state=value)
        self.adapter.status.side_effect = status
        ledger = Ledger(change, store.Journal(self.root / str(run)), store.read, store.save)
        return Engine(change, digest(run), self.adapter, ledger)

    def test_77e_urgent_across_runs(self):
        first = self.engine(106, "ACTIVE", OSError())
        self.assertEqual(first.state(), State.NOT_STARTED)
        with self.assertRaises(OSError):
            first.outgoing()
        failure = self.engine(107, "DRAIN_FAILED")
        self.assertEqual(failure.state(), State.BEGUN)
        with self.assertRaisesRegex(ValueError, "URGENT_RETURN_REQUIRED"):
            failure.outgoing()
        self.assertEqual(failure.state(), State.DRAIN_FAILED)
        self.assertEqual(store.read(failure.book.failure)["decision"], digest(106))
        self.adapter.verifyFrame.side_effect = ValueError("unapproved")
        with self.assertRaisesRegex(ValueError, "unapproved"):
            self.engine(108, dict(urgent=True)).outgoing()
        self.assertFalse(failure.book.first.exists())
        self.adapter.verifyFrame.side_effect = None
        retry = self.engine(109, dict(urgent=True), dict(urgent=True))
        retry.outgoing()
        self.assertEqual(retry.state(), State.URGENT)
        proof = retry.stopped()
        self.assertEqual(retry.state(), State.STOPPED)
        self.assertEqual(proof["decision"], digest(106))
        self.assertEqual(retry.book.urgent(proof)["failedRun"], "107")
        retry.activate(digest(proof), STAGE, time.monotonic()+10)
        self.assertEqual(retry.state(), State.ACTIVATED)
        self.adapter.beginDrain.assert_called_once()
        self.assertEqual(self.adapter.activateFrame.call_args.args[2], retry.book.urgent(proof)["event"])
        self.assertEqual(self.adapter.proveQuiet.call_count, 3)

    def test_77e_drained_before_stop_both_directions(self):
        for offset, returning in enumerate((True, False)):
            original = self.engine(10+offset, "ACTIVE", "DRAINED", returning=returning)
            original.outgoing()
            first = original.frozen()
            again = self.engine(20+offset, "DRAINED", "DRAINED", returning=returning)
            self.assertEqual(again.state(), State.DRAINED)
            again.outgoing()
            self.assertEqual(again.stopped(), first)
            self.assertEqual(self.adapter.beginDrain.call_count, offset+1)
            again.activate(digest(first), STAGE, time.monotonic()+10)
            self.assertEqual(again.state(), State.ACTIVATED)
            self.assertEqual(self.adapter.activateFrame.call_args.args[0]["decision"], digest(10+offset))

    def test_timeout_does_not_authorize_or_restart(self):
        engine = self.engine(1, "ACTIVE", OSError())
        with self.assertRaises(OSError):
            engine.outgoing()
        then = time.time_ns()+18*10**9
        with patch("time.time_ns", return_value=then), self.assertRaisesRegex(ValueError, "TIMEOUT"):
            self.engine(2, "DRAINING").outgoing()
        self.assertEqual(engine.state(), State.BEGUN)
        self.adapter.beginDrain.assert_called_once()
        self.adapter.authorizeUrgentReturn.assert_not_called()
        self.adapter.activateFrame.assert_not_called()

    def test_bound_receipts_and_second_proof(self):
        engine = self.engine(1, "ACTIVE", "DRAINED")
        engine.outgoing()
        first = engine.frozen()
        for key in ("contract", "siteSha256", "module", "role", "configurationDigest",
                    "generation", "decision", "changeSha256"):
            forged = dict(first, **{key: 8 if key == "generation" else "e"*64})
            for path in (engine.book.first, engine.book.record("outgoing")):
                store.save(path, forged, replace=True)
            with self.subTest(key=key), self.assertRaises(ValueError):
                engine.stopped()
        for path in (engine.book.first, engine.book.record("outgoing")):
            store.save(path, first, replace=True)
        engine.stopped()
        for run, change in enumerate((dict(generation=8), dict(urgent=True), dict(configurationDigest="e"*64),
                                     dict(state="ACTIVE"), dict(state="DRAIN_FAILED")), 2):
            retry = self.engine(run, change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                retry.activate(digest(first), STAGE, time.monotonic()+10)
            self.assertEqual(retry.state(), State.SUCCESSOR_ISOLATED)
        self.adapter.activateFrame.assert_not_called()

    def test_isolation_and_module_proof_required_before_activation(self):
        engine = self.engine(1, "ACTIVE", "DRAINED")
        engine.outgoing()
        stamp = digest(engine.frozen())
        with self.assertRaises(ValueError):
            engine.successor_isolated(stamp, STAGE)
        engine.stopped()
        engine.successor_isolated(stamp, STAGE)
        retry = self.engine(1, "DRAINED")
        self.assertEqual(retry.state(), State.SUCCESSOR_ISOLATED)
        with self.assertRaises(ValueError):
            retry.activate(stamp, digest("other stage"), time.monotonic()+10)
        self.adapter.proveQuiet.return_value = False
        with self.assertRaises(ValueError):
            retry.activate(stamp, STAGE, time.monotonic()+10)
        self.adapter.activateFrame.assert_not_called()

    def test_urgent_requires_bound_failure_and_authorization(self):
        engine = self.engine(1, "ACTIVE", "DRAIN_FAILED")
        with self.assertRaisesRegex(ValueError, "URGENT_RETURN_REQUIRED"):
            engine.outgoing()
        self.adapter.authorizeUrgentReturn.side_effect = None
        self.adapter.authorizeUrgentReturn.return_value = dict(failedRun="1", stopProofSha256="6"*64, event="f"*64)
        with self.assertRaises(ValueError):
            self.engine(2, dict(urgent=True)).outgoing()
        with self.assertRaises(ValueError):
            self.engine(3, "DRAINED").outgoing()
        self.assertEqual(engine.state(), State.DRAIN_FAILED)

    def test_corrupted_activation_receipt_cannot_certify_active(self):
        engine = self.engine(1, "ACTIVE", "DRAINED", "DRAINED")
        engine.outgoing()
        engine.activate(digest(engine.stopped()), STAGE, time.monotonic()+10)
        again = self.engine(1)
        self.assertEqual(again.state(), State.ACTIVATED)
        path = again.book.record("activate.receipt")
        receipt = store.read(path)
        receipt["result"]["generation"] += 1
        store.save(path, receipt, replace=True)
        with self.assertRaises(ValueError):
            again.state()
        self.adapter.activateFrame.assert_called_once()

    def test_contract_and_module_must_match(self):
        for field in ("contract", "module"):
            with self.subTest(field=field), patch.object(self.adapter, field, "other"), self.assertRaises(ValueError):
                self.engine(1)
        self.adapter.status.assert_not_called()

    def test_unconfirmed_activation_never_replayed(self):
        engine = self.engine(1, "ACTIVE", "DRAINED", "DRAINED")
        engine.outgoing()
        first = engine.stopped()
        self.adapter.activateFrame.side_effect = OSError()
        with self.assertRaises(OSError):
            engine.activate(digest(first), STAGE, time.monotonic()+10)
        self.assertEqual(engine.state(), State.SECOND_PROOF)
        for retry in (engine, self.engine(2, "DRAINED")):
            with self.assertRaises(ValueError):
                retry.activate(digest(first), STAGE, time.monotonic()+10)
        self.adapter.activateFrame.assert_called_once()
