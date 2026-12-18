"""R3 lifecycle contracts; optional Linux/root real-wrapper integration."""
from contextlib import contextmanager, nullcontext, redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tarfile
import threading
import time
import re
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools.semantic_provider_r3 import operate as O
from tools.semantic_provider_r3.driver_denial_overlay_v16 import EPOCHS, sources_v16
import test_semantic_provider_r3_install as F

NATIVE = os.environ.get("OUF_R3_OPERATE_NATIVE") == "1"
DOCKER_NATIVE = os.environ.get("OUF_R3_RESTART_POLICY_DOCKER_NATIVE") == "1"
if (NATIVE or DOCKER_NATIVE) and (sys.platform != "linux" or os.geteuid() != 0 or os.getegid() != 0):
    raise RuntimeError("R3 native gates require Linux root:root; refusing to skip")


def arguments(action="start", output="/var/lib/operate-result", **changes):
    value = dict(action=action, role="adapter" if action == "restart-one" else None,
        install_root="/etc/ouf/r3", wrapper="/usr/local/sbin/ouf-semantic-admitted-v2",
        wrapper_sha256="a"*64, docker="/usr/bin/docker", docker_sha256="b"*64,
        docker_socket="unix:///var/run/docker.sock", systemctl="/usr/bin/systemctl",
        systemctl_sha256="c"*64, nft="/usr/sbin/nft", nft_sha256="d"*64,
        output_directory=output, timeout_seconds=1, plan_sha256=None)
    return SimpleNamespace(**{**value, **changes})


def observation(live=False, policy="no"):
    rows = {}
    for n, role in enumerate(O.ROLES):
        rows[role] = {"cid": str(n+1)*64, "epoch": ({"epoch": 1, "state": "STARTED", "bootId": "boot",
            "failure": None, "live": True} if live else None), "previousEpoch": None,
            "docker": {"Status": "running" if live else "created", "Running": live,
                "Pid": 100+n if live else 0, "StartedAt": "2026-11-15T00:00:00Z", "RestartCount": 0,
                "Runtime": "ouf-semantic-admitted-v2", "RestartPolicy": policy}}
    return {"configurationSha256": "f"*64, "authorization": {"sha256": "e"*64, "sequence": 1, "decision": "OPERATE"},
        "candidates": rows, "supervisor": {"unit": {"ActiveState": "active", "SubState": "running", "NRestarts": 0},
            "state": "ACTIVE" if live else "WAITING", "reason": None if live else "EPOCH_NOT_LIVE",
            "epochs": dict.fromkeys(O.ROLES, 1 if live else None), "activationsLastHour": 1 if live else 0,
            "authorizationSequence": 1}, "lease": {"state": "LEASE_READY" if live else "QUIESCED", "leaseAuthorized": live},
        "tables": {r: {"tableName": "ouf_r3_"+r, "inet": live, "bridge": live} for r in O.ROLES}}


def successful(action, before):
    after = copy.deepcopy(before)
    if action == "start":
        after = observation(True)
        for r in O.ROLES:
            old = before["candidates"][r]["epoch"]
            number = old["epoch"] + 1 if old else 1
            after["candidates"][r]["epoch"]["epoch"] = number
            after["supervisor"]["epochs"][r] = number
    elif action == "restart-one":
        row = after["candidates"]["adapter"]
        row["epoch"]["epoch"] += 1
        row["previousEpoch"] = {"epoch": 1, "state": "DELETED"}
        row["docker"]["Pid"] += 10
        row["docker"]["RestartCount"] += 1
        after["supervisor"]["epochs"]["adapter"] = 2
    else:
        for r in O.ROLES:
            row = after["candidates"][r]
            row["epoch"].update(state="DELETED", live=False)
            row["docker"].update(Status="exited", Running=False, Pid=0)
            after["tables"][r].update(inet=False, bridge=False)
        after["supervisor"].update(state="WAITING", reason="EPOCH_NOT_LIVE")
        after["lease"].update(state="QUIESCED", leaseAuthorized=False)
    return after


class FailedRoleStop(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = arguments("stop", str(root / "result"))
        self.current = observation(True)
        self.current["authorization"]["sequence"] = 38
        self.current["lease"].update(state="QUIESCED", leaseAuthorized=False)
        self.current["supervisor"].update(state="WAITING", reason="EPOCH_NOT_LIVE")
        for row in self.current["candidates"].values():
            row["epoch"]["epoch"] = 41
        failed = self.current["candidates"]["southbound"]
        failed["epoch"].update(state="FAILED", live=False, failure="TWO_PHASE_BROKER_DENIED")
        failed["docker"].update(Status="exited", Running=False, Pid=0)
        self.cid = failed["cid"]
        stable = {"sourceRoot": "/source", "sourceHashes": {}}
        admitted = {"sha256": "a" * 64}
        self.cfg = {"registryRoot": str(root), "admissionConfigurations": {self.cid: admitted}}
        folder = root / self.cid / "epochs" / "41"
        folder.mkdir(parents=True)
        self.denial_path = folder / "broker-denial-prepare.json"
        self.denial = dict(schema=O.C.B.DENIAL_SCHEMA, containerId=self.cid, epoch=41,
                           mode="prepare", reason="COMMON_LOCK_TIMEOUT", at=1, cohort=None)
        self.denial_path.write_bytes(O.canonical(self.denial))
        self.head = {**self.current["authorization"], "authorization": {"roles": {"southbound": {
            "containerId": self.cid, "tableName": "ouf_r3_southbound", "admissionConfigurationSha256": admitted["sha256"]}}}}
        binding = dict(authorizationSha256=self.head["sha256"], configurationHash=admitted["sha256"],
                       epoch=41, containerId=self.cid)
        self.epoch = dict(failed["epoch"], authorizationSha256=self.head["sha256"], driverHash=None,
                          configurationHash=self.current["configurationSha256"], bundleHash="b" * 64,
                          runtimeRoot="/runc")
        self.template = dict(kernel={}, dns={}, coordinationBinding={}, budgetSeconds=5,
                             lockFile="/guard", coordinationJournal="/lease")
        nft = {"path": self.args.nft, "sha256": self.args.nft_sha256}
        self.sup = {"coordinator": dict(commonLockPath="/guard", journalPath="/lease", nftBinding=nft)}
        self.profile = dict(policy={"tableName": "ouf_r3_southbound",
                                   "attachments": [{"ifindex": 749, "interface": "veth-test"}]},
                            namespaceLinks=[{"interface": "eth0", "ifindex": 2, "hostIfindex": 749}],
                            bundleHash=self.epoch["bundleHash"],
                            expectedFootprint="f" * 64)
        grant = {**stable, **self.template, "operationBinding": binding, "evidenceBinding": {},
                 "profile": self.profile, "runtimeBinding": {"root": "/runc"},
                 "preexecJournal": str(folder / "preexec.json"), "commands": {"nft": self.args.nft}}
        raw = O.canonical(grant)
        generation = {"pid": 101, "startTicks": 25, "namespaceInode": 90}
        record = dict(state="PROTECTED", transactionId="txn", sharedStructureHash="e" * 64,
                      containerGeneration=None)
        worker = SimpleNamespace(stable=Mock(), cfg=stable, command=lambda _: nft, template=self.template,
            request=dict(binding=binding, configurationBinding=admitted, evidenceBinding={}),
            record=lambda: dict(record, state="FAILED", driverHash=O.sha(raw), containerGeneration=generation))
        module = SimpleNamespace(Worker=lambda _: worker)
        self.enterContext(patch.dict(sys.modules, {"fixture_r3.preparer_v2": module}))
        path = O.I.ROOT / "tools/semantic_cohort_admission/cohort-draft/tools/semantic_provider_preexec.py"
        compiler = SimpleNamespace(materialize=None, validate_global_guard=Mock())
        with patch.dict(sys.modules, {"tools.materialize_semantic_shared_faces": compiler}):
            preexec = runpy.run_path(str(path))["Preexec"]
        self.gate = preexec.__new__(preexec)
        self.gate.profile = self.profile
        self.gate.coord = SimpleNamespace(hold_lock=nullcontext, owner=SimpleNamespace(configuration={}),
            journal=lambda: self.current["lease"], sets=lambda: ())
        self.gate.record = lambda: record.copy()
        self.publish = self.gate.publish = Mock(side_effect=lambda old, new: record.update(new))
        self.gate.backend = self.backend = Mock()
        self.backend.generation_alive.return_value = False
        self.backend.footprint.return_value = self.profile["expectedFootprint"]
        self.backend.structure_hash.return_value = record["sharedStructureHash"]
        self.kernel_tables = {f: {"nftables": [{"table": {"family": f, "name": "ouf_r3_southbound"}}]}
                              for f in ("inet", "bridge")}
        self.backend.tables.side_effect = lambda: self.kernel_tables
        self.backend.remove.side_effect = self.remove_tables
        driver = SimpleNamespace(__package__="fixture_r3", validate=lambda _: grant,
                                 components=lambda _: (self.gate, self.backend))
        self.runtime = SimpleNamespace(
            read=lambda path: raw if path == folder / "driver.json" else path.read_bytes(),
            driver_validator=lambda *_: (driver, stable))
        self.epochs = SimpleNamespace(current=lambda *_: self.epoch)

    def remove_tables(self):
        self.assertEqual(self.gate.record()["state"], "REMOVING")
        self.current["tables"]["southbound"].update(inet=False, bridge=False)
        self.kernel_tables = None

    def observe(self, args, *, stop_cleanup=None, **_):
        snapshot = copy.deepcopy(self.current)
        snapshot["candidates"]["southbound"]["denials"] = O.broker_denials(
            self.runtime, self.cfg["registryRoot"], self.cid, 41)
        O.observe_stop_residue(args, self.runtime, self.cfg, self.head, self.epochs, self.sup,
                              "boot", snapshot, lambda: self.head, stop_cleanup)
        return snapshot

    def numeric_ifindexes(self):
        matches = [{"match": {"left": {"meta": {"key": key}}, "op": "==", "right": "veth-test"}}
                   for key in ("iif", "oif")]
        self.kernel_tables["bridge"]["nftables"].append({"rule": {"chain": "guard_forward", "expr": matches}})
        named = copy.deepcopy(self.kernel_tables)
        self.backend.footprint.side_effect = lambda value: self.profile["expectedFootprint"] if value == named else "0" * 64
        matches[0]["match"]["right"] = "749"
        matches[1]["match"]["right"] = 749
        self.backend.run.return_value = '[{"ifindex":1,"ifname":"lo"}]'
        return [expr["match"] for expr in matches]

    def approved_stop(self):
        before = self.observe(self.args)
        stopped = successful("stop", self.current)
        for key in ("tables", "candidates"):
            self.current[key]["adapter"] = stopped[key]["adapter"]
        return before

    def approved_stop_with_numeric_ifindexes(self):
        self.numeric_ifindexes()
        return self.approved_stop()

    def cleanup_with_second_lock(self, before, on_enter):
        acquisitions = 0

        @contextmanager
        def lock():
            nonlocal acquisitions
            acquisitions += 1
            if acquisitions == 2:
                on_enter()
            yield

        with patch.object(self.gate.coord, "hold_lock", lock):
            return self.observe(self.args, stop_cleanup=before)

    def test_normalizes_missing_ifindexes_during_plan_and_owner_rollback(self):
        before = self.approved_stop_with_numeric_ifindexes()
        self.assertIs(before["failedRoleTables"]["normalizationRequired"], True)
        self.assertEqual(self.kernel_tables["bridge"]["nftables"][-1]["rule"]["expr"][0]["match"]["right"], "749")
        observed = self.observe(self.args, stop_cleanup=before)
        self.assertEqual(observed["failedRoleTables"], before["failedRoleTables"])
        self.assertEqual(self.backend.run.call_count, 3)
        self.backend.run.assert_called_with("ip", ["-j", "link", "show"])
        self.backend.remove.assert_called_once_with()
        self.assertEqual(self.gate.record()["state"], "ROLLED_BACK")

    def test_numeric_ifindexes_do_not_explain_other_table_drift(self):
        self.numeric_ifindexes()[0]["op"] = "!="
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.observe(self.args)
        self.backend.remove.assert_not_called()

    def test_unregistered_ifindex_is_held(self):
        self.numeric_ifindexes()[0]["right"] = "750"
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.observe(self.args)
        self.backend.run.assert_not_called()
        self.backend.remove.assert_not_called()

    def test_live_registered_name_or_index_is_held(self):
        self.numeric_ifindexes()
        for link in ({"ifindex": 900, "ifname": "veth-test"}, {"ifindex": 749, "ifname": "veth-other"}):
            with self.subTest(link=link):
                self.backend.run.return_value = json.dumps([link])
                with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
                    self.observe(self.args)
        self.backend.remove.assert_not_called()

    def test_unproven_interface_listing_is_held(self):
        self.numeric_ifindexes()
        self.backend.run.side_effect = RuntimeError("NATIVE_OPERATION_UNPROVEN")
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.observe(self.args)
        self.backend.remove.assert_not_called()

    def test_rollback_rechecks_ifindex_absence_before_removal(self):
        before = self.approved_stop_with_numeric_ifindexes()
        self.backend.run.side_effect = [self.backend.run.return_value, '[{"ifindex":749,"ifname":"veth-test"}]']
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.observe(self.args, stop_cleanup=before)
        self.backend.remove.assert_not_called()
        self.assertEqual(self.gate.record()["state"], "PROTECTED")

    def test_rollback_checks_approved_absence_even_when_nft_renders_names_again(self):
        matches = self.numeric_ifindexes()
        before = self.approved_stop()

        def reuse_host_interface():
            for match in matches:
                match["right"] = "veth-test"
            self.backend.run.return_value = '[{"ifindex":749,"ifname":"veth-test"}]'

        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.cleanup_with_second_lock(before, reuse_host_interface)
        self.assertEqual(self.backend.run.call_count, 3)
        self.publish.assert_not_called()
        self.backend.remove.assert_not_called()

    def test_rollback_accepts_name_rendering_if_interfaces_remain_absent(self):
        matches = self.numeric_ifindexes()
        before = self.approved_stop()
        for match in matches:
            match["right"] = "veth-test"

        observed = self.observe(self.args, stop_cleanup=before)
        self.assertEqual(observed["failedRoleTables"], before["failedRoleTables"])
        self.assertEqual(self.backend.run.call_count, 2)
        self.backend.remove.assert_called_once_with()

    def test_rollback_holds_if_both_tables_vanish_between_locks(self):
        before = self.approved_stop()

        def lose_table_pair():
            self.kernel_tables = None

        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.cleanup_with_second_lock(before, lose_table_pair)
        self.publish.assert_not_called()
        self.backend.remove.assert_not_called()
        self.assertEqual(self.gate.record()["state"], "PROTECTED")

    def test_rollback_rejects_record_drift_between_locks(self):
        before = self.approved_stop()
        changed = dict(self.gate.record(), state="REMOVING")

        def change_record():
            self.gate.record = lambda: changed.copy()

        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.cleanup_with_second_lock(before, change_record)
        self.publish.assert_not_called()
        self.backend.remove.assert_not_called()

    def test_rollback_rejects_record_drift_since_approval(self):
        before = self.approved_stop()
        changed = dict(self.gate.record(), state="REMOVING")
        self.gate.record = lambda: changed.copy()

        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.observe(self.args, stop_cleanup=before)
        self.publish.assert_not_called()
        self.backend.remove.assert_not_called()

    def test_apply_stops_only_adapter_then_rolls_back_southbound_with_its_owner(self):
        before = self.observe(self.args)
        self.assertEqual(before["failedRoleTables"]["role"], "southbound")
        self.backend.remove.assert_not_called()
        plan = O.proposal(self.args, before)
        self.args.plan_sha256 = plan["planSha256"]
        report = {**O.COUNTERS}

        def stop_adapter(*_):
            self.backend.remove.assert_not_called()
            stopped = successful("stop", self.current)
            for key in ("tables", "candidates"):
                self.current[key]["adapter"] = stopped[key]["adapter"]
            self.current["tables"]["adapter"]["bridge"] = True

        def read(*args, **kwargs):
            snapshot = self.observe(*args, **kwargs)
            if snapshot["candidates"]["adapter"]["docker"]["Pid"] == 0:
                self.current["tables"]["adapter"]["bridge"] = False
            return snapshot

        with patch.object(O, "observe", side_effect=read), patch.object(O, "docker", side_effect=stop_adapter) as docker, \
                patch.object(O.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), patch.object(O.I, "write_once"):
            O.apply(self.args, plan, report)
        docker.assert_called_once_with(self.args, "stop", "--time", "30", "1" * 64)
        self.backend.remove.assert_called_once_with()
        self.assertEqual(self.gate.record()["state"], "ROLLED_BACK")
        self.assertEqual(report["status"], O.SUCCESS["stop"])
        self.assertEqual(report["dockerStopRequests"], 1)
        self.assertEqual(report["lastObservation"]["candidates"]["southbound"], before["candidates"]["southbound"])
        self.assertNotIn("failedRoleTables", report["lastObservation"])

    def test_nonempty_foreign_or_partial_tables_are_held_before_stop(self):
        self.kernel_tables["bridge"]["nftables"].append({"set": {"name": "provider_0", "elem": ["192.0.2.1"]}})
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLE_MEMBERS"):
            self.observe(self.args)
        self.kernel_tables["bridge"]["nftables"].pop()
        with patch.object(self.backend.footprint, "return_value", "0" * 64):
            with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
                self.observe(self.args)
        self.current["tables"]["southbound"]["bridge"] = False
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_CLEANUP_SCOPE"):
            self.observe(self.args)
        self.backend.remove.assert_not_called()

    def test_requires_exact_prepare_denial_before_stop(self):
        self.denial_path.unlink()
        historical = self.denial_path.parents[1] / "40" / self.denial_path.name
        historical.parent.mkdir()
        historical.write_bytes(O.canonical(dict(self.denial, epoch=40)))
        with patch.object(O, "failed_role_gate") as gate:
            with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_CLEANUP_SCOPE"):
                self.observe(self.args)
            for drift in ({"reason": "UNEXPECTED"}, {"mode": "cleanup"}, {"epoch": 40},
                          {"containerId": "1" * 64}):
                with self.subTest(drift=drift):
                    self.denial_path.write_bytes(O.canonical({**self.denial, **drift}))
                    with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_CLEANUP_SCOPE"):
                        self.observe(self.args)
            wrong_name = self.denial_path.with_name("broker-denial-cleanup.json")
            self.denial_path.unlink()
            wrong_name.write_bytes(O.canonical(self.denial))
            with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_CLEANUP_SCOPE"):
                self.observe(self.args)
            gate.assert_not_called()

    def test_requires_live_supervisor_reason_for_residue_cleanup(self):
        self.observe(self.args)
        self.current["supervisor"]["reason"] = "LEASE_RENEWED"
        with patch.object(O, "failed_role_gate") as gate:
            with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_CLEANUP_SCOPE"):
                self.observe(self.args)
            gate.assert_not_called()

    def test_requires_both_live_adapter_tables_before_stop(self):
        with patch.object(O, "failed_role_gate") as gate:
            for inet, bridge in ((False, True), (True, False), (False, False)):
                with self.subTest(inet=inet, bridge=bridge):
                    self.current["tables"]["adapter"].update(inet=inet, bridge=bridge)
                    with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_CLEANUP_SCOPE"):
                        self.observe(self.args)
            gate.assert_not_called()

    def test_rechecks_approved_residue_after_adapter_stop(self):
        before = self.observe(self.args)
        stopped = successful("stop", self.current)
        for key in ("tables", "candidates"):
            self.current[key]["adapter"] = stopped[key]["adapter"]
        before["failedRoleTables"]["structureSha256"] = "0" * 64
        with self.assertRaisesRegex(O.A.OperationDenied, "R3_FAILED_ROLE_TABLES_DRIFT"):
            self.observe(self.args, stop_cleanup=before)
        self.backend.remove.assert_not_called()


class PortableTests(unittest.TestCase):
    def setUp(self):
        # This suite isolates lifecycle orchestration. The separate D-047 suite
        # tests the real planner, descriptor removals and real-overlay gate.
        self.enterContext(patch.object(O.VR, "plan", return_value={"fixture": "volatile-plan"}))
        self.enterContext(patch.object(O.VR, "apply"))

    def test_volatile_restore_is_bound_and_precedes_both_starts(self):
        before = observation()
        with tempfile.TemporaryDirectory() as folder:
            args = arguments(output=str(Path(folder)/"out"))
            plan = O.proposal(args, before)
            self.assertEqual(plan["volatileRestore"], {"fixture": "volatile-plan"})
            args.plan_sha256 = plan["planSha256"]
            events = []
            def restore(*argv):
                events.append("restore")
                argv[3]["volatileEntriesRemoved"] = 24
            with patch.object(O.VR, "apply", side_effect=restore), \
                    patch.object(O, "observe", side_effect=[before, successful("start", before)]), \
                    patch.object(O, "docker", side_effect=lambda *_: events.append("start")), \
                    patch.object(O.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), \
                    patch.object(O.I, "write_once"):
                report = {"status": "HELD", **O.COUNTERS}
                O.apply(args, plan, report)
            self.assertEqual(events, ["restore", "start", "start"])
            self.assertEqual(report["volatileEntriesRemoved"], 24)

    def test_volatile_failure_is_held_with_zero_start_and_partial_evidence(self):
        before = observation()
        with tempfile.TemporaryDirectory() as folder:
            args = arguments(output=str(Path(folder)/"out"))
            plan = O.proposal(args, before); args.plan_sha256 = plan["planSha256"]
            def restore(*argv):
                argv[3].update(volatileEntriesRemoved=1, volatileRemovals=[dict(path="usr/local/apisix/conf/nginx.conf", kind="file")])
                raise O.A.OperationDenied(O.VR.MISMATCH)
            report = {"status": "HELD", **O.COUNTERS}
            with patch.object(O.VR, "apply", side_effect=restore), patch.object(O, "observe", return_value=before), \
                    patch.object(O, "docker") as docker, patch.object(O.I, "write_once"), \
                    patch.object(O.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)):
                with self.assertRaisesRegex(O.A.OperationDenied, O.VR.MISMATCH): O.apply(args, plan, report)
            self.assertEqual(report["status"], "HELD"); self.assertEqual(report["dockerStartRequests"], 0)
            self.assertEqual(report["volatileEntriesRemoved"], 1); docker.assert_not_called()

    def test_d107_start_requires_staged_window_at_plan_and_after_restore(self):
        from tools.semantic_provider_routes import quota_migration as M, quota_window as W
        from tools.semantic_provider_routes import routes as R

        before = observation()
        prior = {r: row['cid'] for r, row in before['candidates'].items()}
        before['candidates']['southbound']['cid'] = '3' * 64
        head = {'sequence': 26, 'supersedes': 'e' * 64,
                'roles': {r: {'containerId': row['cid']} for r, row in before['candidates'].items()}}
        before['authorization'].update(sequence=26, compositionCeiling=25)
        before['supervisor']['authorizationSequence'] = 26
        window_raw = R.canonical({'schema': 'ouf.semantic-provider-quota-window.v1',
                                  'opensAt': 100, 'closesAt': 200})
        window = {'path': '/private/window.json', 'sha256': R.sha(window_raw)}
        staged = {'schema': M.SCHEMA, 'window': window,
                  'predecessor': {'cids': prior, 'r3': {'version': 25, 'authorization': {'sha256': 'e' * 64}}}}
        migration = R.canonical({'status': 'QUOTA_MIGRATION_STAGED', 'plan': staged,
                                 'planSha256': R.sha(R.canonical(staged))})

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'migration.json').write_bytes(migration)
            (root / 'window.json').write_bytes(window_raw)
            args = arguments(output=str(root / 'out'))

            def read(path, expected=None, **_):
                raw = (root / Path(path).name).read_bytes()
                self.assertIn(expected, (None, R.sha(raw)))
                return raw

            with patch.object(M.Q, 'ROOT', root), patch.object(M.C, 'read', side_effect=read):
                before['authorization']['quotaWindow'] = M.start_window(head, root)
                self.assertEqual(before['authorization']['quotaWindow'], window)
                returned = {'sequence': 27, 'supersedes': R.sha(R.canonical(head)),
                            'roles': {r: {'containerId': cid} for r, cid in prior.items()}}
                (root / '26.json').write_bytes(R.canonical(head))
                self.assertEqual(M.start_window(returned, root), window)
                self.assertIsNone(M.start_window(head | {'sequence': 28}, root))
                for now in (99, 200):
                    with self.subTest(now=now), patch.object(W.time, 'time', return_value=now):
                        with self.assertRaisesRegex(R.Held, 'QUOTA_WINDOW_CLOSED'):
                            O.proposal(args, before)
                with patch.object(W.time, 'time', return_value=100):
                    plan = O.proposal(args, before)
                args.plan_sha256 = plan['planSha256']
                report = {**O.COUNTERS}
                with (patch.object(W.time, 'time', side_effect=[199, 200]),
                      patch.object(O, 'observe', return_value=before),
                      patch.object(O.VR, 'apply') as restore,
                      patch.object(O.I, 'native_switch', return_value=SimpleNamespace(sync=lambda _: None)),
                      patch.object(O.I, 'write_once'), patch.object(O, 'docker') as docker):
                    with self.assertRaisesRegex(R.Held, 'QUOTA_WINDOW_CLOSED'):
                        O.apply(args, plan, report)
                restore.assert_called_once()
                docker.assert_not_called()
                self.assertEqual(report['dockerStartRequests'], 0)

    def test_terminal_history_binds_to_authenticated_original_entry(self):
        from test_semantic_provider_r3_compose import fixture
        initial = O.C.compose(fixture())
        payload = O.A.validate(initial["authorization"])
        cfg = {"operation": {"authorizationRoot": "/install/authorization"}}
        runtime = SimpleNamespace(read=lambda _: initial["authorization"])
        head = {"sequence": 2}
        row = {"state": "DELETED", "authorizationSha256": O.sha(initial["authorization"]),
               "configurationHash": payload["runtimeConfigurationSha256"]}
        O.terminal_binding(runtime, cfg, head, row)
        for change in ({"state": "STARTED"}, {"configurationHash": "0"*64}, {"authorizationSha256": "0"*64}):
            with self.subTest(change=change), self.assertRaisesRegex(O.A.OperationDenied, "R3_EPOCH_AUTHORIZATION_DRIFT"):
                O.terminal_binding(runtime, cfg, head, {**row, **change})

    def test_wrapper_selects_only_root_or_numeric_versions(self):
        from pathlib import PurePosixPath
        root = PurePosixPath("/install")
        for suffix in ("", "/versions/2", "/versions/12"):
            code_root = PurePosixPath(str(root)+suffix)
            self.assertEqual(O.I.wrapper_code_root(root, O.I.wrapper_bytes("/usr/bin/python3", code_root)), code_root)
        for suffix in ("/versions/1", "/versions/02", "/versions/current", "/elsewhere", "/versions/2/extra"):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(O.A.OperationDenied, "R3_WRAPPER_DRIFT"):
                O.I.wrapper_code_root(root, O.I.wrapper_bytes("/usr/bin/python3", PurePosixPath(str(root)+suffix)))

    def test_each_precondition_success_and_violation(self):
        for action in ("start", "stop", "restart-one"):
            args = arguments(action)
            good = observation(action != "start")
            O.preconditions(args, good)
            bad = observation(action == "start")
            with self.subTest(action=action), self.assertRaises(O.A.OperationDenied):
                O.preconditions(args, bad)

    def test_start_terminal_and_individual_denials(self):
        args, before = arguments(), observation()
        for terminal in O.TERMINAL:
            row = before["candidates"]["adapter"]
            row["epoch"] = {"epoch": 3, "state": terminal, "live": False}
            row["docker"]["Status"] = "exited"
            O.preconditions(args, before)
            self.assertTrue(O.reached(args, before, successful("start", before)))
        for area, key, value in (("supervisor", "state", "FAILED"), ("lease", "state", "LEASE_READY"),
                                  ("lease", "leaseAuthorized", True), ("supervisor", "authorizationSequence", 2)):
            bad = observation()
            bad[area][key] = value
            with self.subTest(key=key), self.assertRaises(O.A.OperationDenied):
                O.preconditions(args, bad)
        bad = observation()
        bad["supervisor"]["unit"]["ActiveState"] = "inactive"
        with self.assertRaisesRegex(O.A.OperationDenied, "SUPERVISOR_NOT_WAITING"):
            O.preconditions(args, bad)

    def test_running_requires_exact_live_started_epoch(self):
        for action in ("restart-one",):
            for field, value in (("state", "FAILED"), ("live", False)):
                before = observation(True)
                before["candidates"]["southbound"]["epoch"][field] = value
                with self.assertRaisesRegex(O.A.OperationDenied, "RUNNING_EPOCHS_REQUIRED"):
                    O.preconditions(arguments(action), before)
        before = observation(True)
        before["supervisor"]["epochs"]["adapter"] = 2
        with self.assertRaisesRegex(O.A.OperationDenied, "SUPERVISOR_NOT_ACTIVE"):
            O.preconditions(arguments("restart-one"), before)

    def test_all_readbacks_and_negative_deltas(self):
        for action in ("start", "stop", "restart-one"):
            before = observation(action != "start")
            after = successful(action, before)
            args = arguments(action)
            self.assertTrue(O.reached(args, before, after), action)
            bad = copy.deepcopy(after)
            bad["authorization"]["sequence"] = 2
            self.assertFalse(O.reached(args, before, bad))
            bad = copy.deepcopy(after)
            bad["candidates"]["adapter"]["cid"] = "0"*64
            self.assertFalse(O.reached(args, before, bad))
            bad = copy.deepcopy(after)
            if action == "stop":
                bad["tables"]["southbound"]["bridge"] = True
            else:
                bad["supervisor"]["epochs"]["adapter"] += 1
            self.assertFalse(O.reached(args, before, bad))

    def test_restart_one_requires_old_deleted_and_sibling_unchanged(self):
        before = observation(True)
        for kind in ("old", "pid", "epoch", "live", "lease", "tables"):
            bad = successful("restart-one", before)
            if kind == "old": bad["candidates"]["adapter"]["previousEpoch"]["state"] = "FAILED"
            if kind == "pid": bad["candidates"]["southbound"]["docker"]["Pid"] += 1
            if kind == "epoch": bad["candidates"]["southbound"]["epoch"]["epoch"] += 1
            if kind == "live": bad["candidates"]["adapter"]["epoch"]["live"] = False
            if kind == "lease": bad["lease"]["leaseAuthorized"] = False
            if kind == "tables": bad["tables"]["adapter"]["inet"] = False
            self.assertFalse(O.reached(arguments("restart-one"), before, bad), kind)

    def test_parallel_start_and_stop_and_all_apply_successes(self):
        for action in ("start", "stop", "restart-one"):
            before = observation(action != "start")
            after = successful(action, before)
            barrier = threading.Barrier(2)
            calls = []
            def fake_docker(args, *argv):
                calls.append(argv)
                if argv[0] in {"start", "stop"}:
                    barrier.wait(timeout=3)  # both requests MUST enter before either returns
                return b""
            with tempfile.TemporaryDirectory() as folder:
                args = arguments(action, str(Path(folder)/"result"))
                plan = O.proposal(args, before)
                args.plan_sha256 = plan["planSha256"]
                report = {"status": "HELD", "doNotRerunApply": False, **O.COUNTERS}
                observations = [before, after]
                with patch.object(O, "observe", side_effect=observations), \
                        patch.object(O, "docker", side_effect=fake_docker), \
                        patch.object(O.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), \
                        patch.object(O.I, "write_once"):
                    O.apply(args, plan, report)
                self.assertEqual(report["status"], O.SUCCESS[action])
                self.assertTrue(report["doNotRerunApply"])
                self.assertEqual(report["lastObservation"], after)
                counter = {"start":"dockerStartRequests", "stop":"dockerStopRequests",
                           "restart-one":"dockerRestartRequests"}[action]
                self.assertEqual(report[counter], 1 if action == "restart-one" else 2)
                self.assertEqual(sum(report[k] for k in O.COUNTERS if k.startswith("docker")), len(calls))
                if action == "start":
                    self.assertEqual(report["dockerUpdateRequests"], 0)
                    self.assertEqual([c[0] for c in calls], ["start", "start"])
                self.assertEqual((report["signaturesIssued"], report["privateKeysRead"]), (0, 0))
                if action != "stop": self.assertFalse(any(c[0] == "stop" for c in calls))

    def test_timeout_preserves_latest_complete_observation_for_each_action(self):
        for action in ("start", "stop", "restart-one"):
            before = observation(action != "start")
            latest = copy.deepcopy(before)
            latest["candidates"]["adapter"]["epoch"] = {
                "epoch": 2, "state": "FAILED", "failure": "ADMISSION_OR_DRIVER_FAILED", "bootId": "boot", "live": False}
            report = {"lastObservation": before}
            with patch.object(O, "observe", return_value=latest), \
                    patch.object(O.time, "monotonic", side_effect=[0, 2]):
                with self.assertRaisesRegex(O.A.OperationDenied, "R3_READBACK_TIMEOUT"):
                    O.poll(arguments(action), before, report)
            self.assertEqual(report["lastObservation"], latest)
        with patch.object(O, "observe", side_effect=O.A.OperationDenied("EPOCH_POINTER_JOURNAL_DRIFT")), \
                patch.object(O.time, "monotonic", side_effect=[0, 2]):
            with self.assertRaises(O.A.OperationDenied): O.poll(arguments(), before, report)
        self.assertEqual(report["lastObservation"], latest)
        self.assertEqual(report["observationError"]["reason"], "EPOCH_POINTER_JOURNAL_DRIFT")

    def test_start_policy_denied_in_plan_and_before_effects(self):
        for role in O.ROLES:
            for policy in ("unless-stopped", "always", "on-failure"):
                with self.subTest(role=role, policy=policy), tempfile.TemporaryDirectory() as folder:
                    args = arguments(output=str(Path(folder)/"out"))
                    before = observation()
                    plan = O.proposal(args, before)
                    args.plan_sha256 = plan["planSha256"]
                    bad = copy.deepcopy(before)
                    bad["candidates"][role]["docker"]["RestartPolicy"] = policy
                    report = {**O.COUNTERS}
                    with patch.object(O, "observe", return_value=bad), \
                            patch.object(O, "docker") as docker, patch.object(O.I, "write_once") as write:
                        with self.assertRaisesRegex(O.A.OperationDenied, "R3_RESTART_POLICY_MUST_BE_NO"):
                            O.proposal(args, bad)
                        with self.assertRaisesRegex(O.A.OperationDenied, "R3_RESTART_POLICY_MUST_BE_NO"):
                            O.apply(args, plan, report)
                    docker.assert_not_called()
                    write.assert_not_called()
                    self.assertFalse(Path(args.output_directory).exists())
                    self.assertEqual({k: report[k] for k in O.COUNTERS}, O.COUNTERS)

    def test_final_start_readback_requires_policy_on_both_roles(self):
        before = observation()
        for role in O.ROLES:
            after = successful("start", before)
            after["candidates"][role]["docker"]["RestartPolicy"] = "unless-stopped"
            self.assertFalse(O.reached(arguments(), before, after))

    def test_restart_policy_always_denied_without_effects(self):
        for status, live, pid in (("created", False, 0), ("exited", False, 0),
                                  ("running", True, 42), ("paused", True, 42),
                                  ("restarting", True, 42), ("removing", False, 0), ("dead", False, 0)):
            for policy in ("no", "unless-stopped", "always", "on-failure"):
                with self.subTest(status=status, policy=policy), tempfile.TemporaryDirectory() as folder:
                    args = arguments("restart-policy", str(Path(folder)/"out"), plan_sha256="0"*64)
                    before = observation(live, policy)
                    for row in before["candidates"].values():
                        row["docker"].update(Status=status, Running=live, Pid=pid)
                    report = {**O.COUNTERS}
                    with patch.object(O, "observe", return_value=before), \
                            patch.object(O, "docker") as docker, patch.object(O.I, "write_once") as write:
                        with self.assertRaisesRegex(O.A.OperationDenied, "R3_RESTART_POLICY_DISABLED_D045"):
                            O.proposal(args, before)
                        with self.assertRaisesRegex(O.A.OperationDenied, "R3_RESTART_POLICY_DISABLED_D045"):
                            O.apply(args, {"planSha256": "0"*64}, report)
                    docker.assert_not_called()
                    write.assert_not_called()
                    self.assertFalse(Path(args.output_directory).exists())
                    self.assertEqual(report["dockerUpdateRequests"], 0)
                    self.assertFalse(O.reached(args, before, before))

    def test_stop_and_restart_one_observe_and_readback_accept_policies(self):
        for action in ("stop", "restart-one"):
            for policy in ("no", "unless-stopped"):
                with self.subTest(action=action, policy=policy):
                    before = observation(True, policy)
                    O.preconditions(arguments(action), before)
                    self.assertTrue(O.reached(arguments(action), before, successful(action, before)))
                    for row in before["candidates"].values():
                        d = row["docker"]
                        raw = json.dumps([{"Id": row["cid"], "State": d, "RestartCount": d["RestartCount"],
                            "HostConfig": {"Runtime": d["Runtime"], "RestartPolicy": {"Name": policy}}}])
                        self.assertEqual(O.docker_fields(raw, row["cid"])["RestartPolicy"], policy)

    def test_failed_start_never_stops_and_retains_failure(self):
        before = observation()
        latest = successful("start", before)
        latest["candidates"]["adapter"]["epoch"].update(state="FAILED", live=False, failure="ADMISSION_OR_DRIVER_FAILED")
        with tempfile.TemporaryDirectory() as folder:
            args = arguments(output=str(Path(folder)/"out"))
            plan = O.proposal(args, before)
            args.plan_sha256 = plan["planSha256"]
            report = {"doNotRerunApply": False, **O.COUNTERS}
            with patch.object(O, "observe", side_effect=[before, latest]), \
                    patch.object(O, "docker", side_effect=subprocess.TimeoutExpired("PRIVATE", 1)) as docker, \
                    patch.object(O.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), \
                    patch.object(O.I, "write_once"), patch.object(O.time, "monotonic", side_effect=[0, 2]):
                with self.assertRaisesRegex(O.A.OperationDenied, "READBACK_TIMEOUT"): O.apply(args, plan, report)
            self.assertEqual(report["dockerStartRequests"], 2)
            self.assertEqual(report["dockerStopRequests"], 0)
            self.assertEqual(len(report["requestErrors"]), 2)
            self.assertEqual(report["lastObservation"], latest)
            self.assertTrue(all(c.args[1] == "start" for c in docker.call_args_list))
            self.assertNotIn("PRIVATE", O.canonical(report).decode())

    def test_digest_or_drift_blocks_before_output_or_docker(self):
        for drift in (False, True):
            before = observation()
            with tempfile.TemporaryDirectory() as folder:
                args = arguments(output=str(Path(folder)/"out"))
                plan = O.proposal(args, before)
                args.plan_sha256 = plan["planSha256"] if drift else "0"*64
                after = copy.deepcopy(before)
                after["supervisor"]["unit"]["NRestarts"] = 1
                with patch.object(O, "observe", return_value=after), patch.object(O, "docker") as docker:
                    with self.assertRaisesRegex(O.A.OperationDenied, "PLAN_DIGEST_CHANGED"):
                        O.apply(args, plan, {})
                docker.assert_not_called()
                self.assertFalse(Path(args.output_directory).exists())

    def test_stop_plan_accepts_supervisor_renewal(self):
        before = observation(True)
        renewed = copy.deepcopy(before)
        renewed["supervisor"].update(reason="LEASE_RENEWED", activationsLastHour=2)
        after = successful("stop", renewed)
        with tempfile.TemporaryDirectory() as folder:
            args = arguments("stop", str(Path(folder) / "result"))
            plan = O.proposal(args, before)
            self.assertEqual(O.proposal(args, renewed)["planSha256"], plan["planSha256"])
            args.plan_sha256 = plan["planSha256"]
            report = dict(O.COUNTERS)
            with patch.object(O, "observe", side_effect=[renewed, after]), \
                    patch.object(O, "preconditions", wraps=O.preconditions) as preconditions, \
                    patch.object(O, "docker"), \
                    patch.object(O.I, "native_switch", return_value=SimpleNamespace(sync=lambda _: None)), \
                    patch.object(O.I, "write_once"):
                O.apply(args, plan, report)
            preconditions.assert_called_once_with(args, renewed)
            self.assertEqual(renewed["supervisor"]["reason"], "LEASE_RENEWED")
            self.assertEqual(report["status"], O.SUCCESS["stop"])
            self.assertEqual(report["dockerStopRequests"], 2)

    def test_stop_rejects_stable_supervisor_drift(self):
        before = observation(True)
        before["supervisor"]["semanticEpoch"] = "a" * 64
        drift = {
            "state": "WAITING",
            "epochs": {"adapter": 2, "southbound": 1},
            "authorizationSequence": 2,
            "semanticEpoch": "b" * 64,
        }
        with tempfile.TemporaryDirectory() as folder:
            args = arguments("stop", str(Path(folder) / "result"))
            plan = O.proposal(args, before)
            args.plan_sha256 = plan["planSha256"]
            for key, value in drift.items():
                with self.subTest(field=key):
                    current = copy.deepcopy(before)
                    current["supervisor"][key] = value
                    with patch.object(O, "observe", return_value=current), patch.object(O, "docker") as docker:
                        with self.assertRaisesRegex(O.A.OperationDenied, "R3_PLAN_DIGEST_CHANGED"):
                            O.apply(args, plan, {})
                    docker.assert_not_called()
                    self.assertFalse(Path(args.output_directory).exists())

    def test_stop_targets_only_running_role(self):
        before = observation(True)
        before["candidates"]["southbound"]["docker"].update(Status="exited", Running=False, Pid=0)
        args = arguments("stop")
        O.preconditions(args, before)
        self.assertEqual(O.requests(args, before), [("adapter", ["stop", "--time", "30", "1"*64])])

    def test_cli_arguments_and_redaction(self):
        base = ["--plan", "--action", "start"]
        for k, v in vars(arguments()).items():
            if k not in {"action", "role", "timeout_seconds", "plan_sha256"}:
                base += ["--"+k.replace("_", "-"), v]
        self.assertEqual(O.arguments(base).timeout_seconds, 180)
        for extra in (["--timeout-seconds", "601"], ["--timeout-seconds", "0"], ["--role", "adapter"],
                      ["--plan-sha256", "0"*64]):
            with self.assertRaises(O.A.OperationDenied): O.arguments(base+extra)
        disabled = base.copy()
        disabled[disabled.index("start")] = "restart-policy"
        self.assertEqual(O.arguments(disabled).action, "restart-policy")
        restart = base.copy()
        restart[restart.index("start")] = "restart-one"
        with self.assertRaises(O.A.OperationDenied): O.arguments(restart)
        self.assertEqual(O.arguments(restart+["--role", "southbound"]).role, "southbound")
        out = io.StringIO()
        with redirect_stdout(out): self.assertEqual(O.main(["--PRIVATE"]), 1)
        self.assertEqual(json.loads(out.getvalue())["reason"], "INVALID_ARGUMENTS")
        self.assertNotIn("PRIVATE", out.getvalue())

    def test_command_environment_and_hash_checks_even_after_timeout(self):
        for error in (None, subprocess.TimeoutExpired("PRIVATE", 1), OSError(13, "PRIVATE")):
            with patch.object(O.V, "executable_hash", return_value="/binary") as verify, \
                    patch.object(O.subprocess, "run", return_value=SimpleNamespace(returncode=0), side_effect=error) as run:
                if error:
                    with self.assertRaises(type(error)): O.command("/binary", "a"*64, ["inspect"], 7)
                else:
                    self.assertEqual(O.command("/binary", "a"*64, ["inspect"], 7), b"")
                self.assertEqual(verify.call_count, 2)
                self.assertEqual(run.call_args.kwargs["env"], O.I.ENV)
                self.assertEqual(run.call_args.kwargs["timeout"], 7)
                self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_inspect_sanitizes_and_requires_runtime(self):
        row = {"Id": "1"*64, "State": {"Status": "running", "Running": True, "Pid": 42,
            "StartedAt": "2026-11-15T00:00:00Z", "Secret": "PRIVATE"}, "RestartCount": 0,
            "HostConfig": {"Runtime": "ouf-semantic-admitted-v2", "RestartPolicy": {"Name": "no"}},
            "Config": {"Env": ["PRIVATE"]}}
        fields = O.docker_fields(json.dumps([row]).encode(), "1"*64)
        self.assertNotIn("PRIVATE", json.dumps(fields))
        row["HostConfig"]["Runtime"] = "runc"
        with self.assertRaisesRegex(O.A.OperationDenied, "DOCKER_RUNTIME_DRIFT"):
            O.docker_fields(json.dumps([row]).encode(), "1"*64)

    def test_main_saves_held_result_and_readonly_plan(self):
        for apply in (False, True):
            args = arguments()
            args.apply, args.plan = apply, not apply
            out = io.StringIO()
            def failed_apply(args, plan, report):
                report.update(outputCreated=True, doNotRerunApply=True, dockerStartRequests=2)
                raise OSError(5, "PRIVATE")
            with patch.object(O, "arguments", return_value=args), \
                    patch.object(O.sys, "platform", "linux"), \
                    patch.object(O.os, "geteuid", return_value=0, create=True), \
                    patch.object(O.os, "getegid", return_value=0, create=True), \
                    patch.object(O.sys, "flags", SimpleNamespace(isolated=True, dont_write_bytecode=True)), \
                    patch.object(O, "observe", return_value=observation()), \
                    patch.object(O, "apply", side_effect=failed_apply) as mutate, \
                    patch.object(O.I, "write_once") as write, redirect_stdout(out):
                self.assertEqual(O.main([]), int(apply))
            result = json.loads(out.getvalue())
            if apply:
                self.assertEqual(result["status"], "HELD")
                self.assertEqual(result["errno"], 5)
                self.assertTrue(result["doNotRerunApply"])
                self.assertEqual(write.call_args.args[0].name, "result.json")
                self.assertEqual(json.loads(write.call_args.args[1]), result)
            else:
                self.assertEqual(result["status"], "PLAN_READY")
                mutate.assert_not_called()
                write.assert_not_called()
            self.assertNotIn("PRIVATE", out.getvalue())

    def test_observer_uses_installed_readers_and_selects_public_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)/"install"
            args = arguments(install_root=str(root), wrapper_sha256=O.sha(b"wrapper"))
            cfg = {"registryRoot":str(root/"registry"), "operation":{"authorizationRoot":str(root/"authorization")},
                "pythonPath":"/python", "candidates":{str(i+1)*64:{"role":r} for i,r in enumerate(O.ROLES)},
                "leaseQuiesce":{"configuration":{"path":"sup", "sha256":"0"*64}}}
            head = {**observation()["authorization"], "authorization":{"roles":{
                r:{"tableName":"ouf_r3_"+r, "private":"PRIVATE"} for r in O.ROLES}}}
            epoch = {"epoch":1,"state":"STARTED","bootId":"boot","failure":None,"generation":{"pid":42},
                "authorizationSha256":head["sha256"],"configurationHash":O.sha(b"cfg"),"private":"PRIVATE"}
            readers = SimpleNamespace(boot_id=lambda:"boot", current=lambda *_:epoch, live=lambda *_:True)
            sup = {"registryRoot":cfg["registryRoot"],"authorizationRoot":cfg["operation"]["authorizationRoot"],
                "statusPath":"status", "coordinator":{"journalPath":"journal"}}
            status = {"schema":"ouf.semantic-provider-lease-supervisor-status.v1", **observation(True)["supervisor"],
                      "private":"PRIVATE"}
            status.pop("unit")
            custody = lambda path, mode: ({"status":O.canonical(status), "journal":O.canonical({
                "state":"LEASE_READY","leaseAuthorized":True,"private":"PRIVATE"})}.get(str(path), b"wrapper"), ())
            runtime = SimpleNamespace(load_configuration=lambda _:(cfg,b"cfg"), verify_files=lambda _:None,
                operation_modules=lambda _:(object(),readers), authorization_head=lambda *_:head,
                bound_bytes=lambda _:O.canonical(sup), read=lambda p:p.read_bytes())
            for cid in cfg["candidates"]:
                folder = root / "registry" / cid / "epochs/1"
                folder.mkdir(parents=True)
                (folder / "broker-denial-prepare.json").write_bytes(O.canonical(dict(
                    schema=O.C.B.DENIAL_SCHEMA, containerId=cid, epoch=1, mode="prepare",
                    reason="PEER_MAC_IP_DRIFT", at=1500, cohort=None)))
                (folder / "broker-denial-cleanup.json").write_bytes(b"PRIVATE")
            inspect = json.dumps([{"Id":"1"*64,"State":{"Status":"running","Running":True,"Pid":42,
                "StartedAt":"2026-11-15T00:00:00Z"},"RestartCount":0,"HostConfig":{
                "Runtime":"ouf-semantic-admitted-v2","RestartPolicy":{"Name":"no"}},"private":"PRIVATE"}]).encode()
            def fake_docker(args, verb, cid, **_):
                return inspect.replace(b'1'*64, cid.encode())
            def fake_command(path, *_):
                if path == args.systemctl: return b"ActiveState=active\nSubState=running\nNRestarts=0\n"
                return json.dumps({"nftables":[{"table":{"family":f,"name":"ouf_r3_"+r}}
                    for r in O.ROLES for f in ("inet","bridge")]}).encode()
            delivery = {path: (O.I.ROOT / path).read_bytes() for path in (O.C.RUNTIME, EPOCHS)}
            base = delivery[O.C.RUNTIME]
            overlay = sources_v16(delivery, {path: path for path in delivery})[O.C.RUNTIME]
            source = root / 'source' / O.C.RUNTIME
            installed = base

            def installed_custody(path, mode):
                return (installed, ()) if path == source else custody(path, mode)

            with patch.object(O.I,"native_switch",return_value=SimpleNamespace(custody=installed_custody)), \
                    patch.object(O.V,"absolute",side_effect=Path), patch.object(O.V,"private_directory"), \
                    patch.object(O.I,"output_directory"), patch.object(O.I,"compiled",return_value=runtime) as load, \
                    patch.object(O.I,"wrapper_bytes",return_value=b"wrapper"), \
                    patch.object(O.I,"wrapper_code_root",return_value=root), \
                    patch.object(O,"docker",side_effect=fake_docker), patch.object(O,"command",side_effect=fake_command):
                result = O.observe(args)
                self.assertEqual(result["authorization"], observation()["authorization"])
                self.assertTrue(result["candidates"]["adapter"]["epoch"]["live"])
                self.assertEqual(result["candidates"]["adapter"]["denials"][0], {"invalid":"BROKER_DENIAL_INVALID"})
                self.assertEqual(result["candidates"]["adapter"]["denials"][1]["reason"], "PEER_MAC_IP_DRIFT")
                self.assertNotIn("PRIVATE", O.canonical(result).decode())
                self.assertEqual(load.call_args.args[3], O.sha(base))
                installed = overlay
                self.assertEqual(O.observe(args), result)
                self.assertEqual(load.call_args.args[3], O.sha(overlay))
                self.assertTrue({O.sha(base), O.sha(overlay)} < O.I.installed_runtime_hashes())
                self.assertEqual(len(O.I.installed_runtime_hashes()), 3)
                installed += b'\n# altered\n'
                load.reset_mock()
                with self.assertRaisesRegex(O.A.OperationDenied, '^R3_SOURCE_HASH_DRIFT$'):
                    O.observe(args)
                load.assert_not_called()
                installed = base
                epoch["authorizationSha256"] = "0"*64
                with self.assertRaisesRegex(O.A.OperationDenied,"EPOCH_AUTHORIZATION_DRIFT"): O.observe(args)
                epoch["authorizationSha256"] = head["sha256"]
                args.action = "stop"  # abandonment belongs only to a start plan
                epoch["bootId"] = "other"
                with self.assertRaisesRegex(O.A.OperationDenied,"EPOCH_BOOT_DRIFT"): O.observe(args)

    def test_native_programs_compile_without_execution(self):
        for source in (DOCKER, SYSTEMCTL, QUIESCE):
            compile(F.F.render(source, BASE="/var/lib/fixture"), "<fake-native-command>", "exec")


# This fake Engine invokes the actual installed wrapper for create/start/delete.
# State is per CID to keep the two Engine requests genuinely independent.
DOCKER = r'''
import json,os,pathlib,subprocess,sys,time
base=pathlib.Path(BASE); args=sys.argv[1:]
assert args[:2]==['--host','unix:///fixture/docker.sock']
mode=args[2]; cid=args[-1]; runtime=base/'runtime/owned'
assert len(cid)==64
marker=base/('engine-'+cid+'.json')
entry=json.loads(marker.read_bytes()) if marker.exists() else {'status':'created','restart':'no','count':0,'started':'0001-01-01T00:00:00Z'}
def save():
    marker.write_text(json.dumps(entry)); marker.chmod(0o600)
def wrapper(*argv):
    p=subprocess.run([str(base/'ouf-semantic-admitted-v2'),'--root',str(runtime),*argv,cid],timeout=120)
    if p.returncode: raise SystemExit(p.returncode)
def start():
    wrapper('create','--bundle',str(base/'bundles'/cid))
    wrapper('start')
    entry.update(status='running',started=str(time.time_ns())+'Z'); save()
if mode=='inspect':
    row=json.loads((runtime/(cid+'.json')).read_bytes()) if entry['status']=='running' else None
    print(json.dumps([{'Id':cid,'State':{'Status':entry['status'],'Running':entry['status']=='running',
        'Pid':row['pid'] if row else 0,'StartedAt':entry['started']},'RestartCount':entry['count'],
        'HostConfig':{'Runtime':'ouf-semantic-admitted-v2','RestartPolicy':{'Name':entry['restart']}}}]))
elif mode=='start':
    assert args[2:]==['start',cid]; start()
elif mode=='restart':
    assert args[2:]==['restart','--time','30',cid]
    wrapper('delete','--force'); entry['count']+=1; start()
elif mode=='stop':
    assert args[2:]==['stop','--time','30',cid]
    wrapper('delete','--force'); entry['status']='exited'; save()
else: raise SystemExit(2)
'''

# Explicit supervisor/lease simulator, like 41b. It does not pretend to test
# systemd, DNS, real lease activation or recovery; runtime/broker/hook are real.
SYSTEMCTL = r'''
import json,os,pathlib,sys
base=pathlib.Path(BASE); args=sys.argv[1:]
assert args==['show','ouf-semantic-lease-supervisor-v2.service','--property=ActiveState','--property=SubState','--property=NRestarts']
install=base/'install'; cfg=json.loads((install/'runtime-configuration.json').read_bytes())
sup=json.loads((install/'supervisor/configuration.json').read_bytes())
epochs={}; alive=True
for cid,item in cfg['candidates'].items():
    pointer=install/'registry'/cid/'current'
    row=None
    if pointer.exists():
        n=json.loads(pointer.read_bytes())['epoch']
        row=json.loads((install/'registry'/cid/'epochs'/str(n)/'adapter.json').read_bytes())
    live=bool(row and row['state']=='STARTED' and pathlib.Path('/proc/'+str(row['generation']['pid'])+'/stat').exists())
    alive=alive and live; epochs[item['role']]=row['epoch'] if live else None
def write(path,row):
    path=pathlib.Path(path); tmp=path.with_name(path.name+'.fixture-tmp')
    tmp.write_text(json.dumps(row,sort_keys=True,separators=(',',':'))); tmp.chmod(0o600); os.replace(tmp,path)
status={'schema':'ouf.semantic-provider-lease-supervisor-status.v1','state':'ACTIVE' if alive else 'WAITING',
    'reason':None if alive else 'EPOCH_NOT_LIVE','epochs':epochs,'activationsLastHour':1 if alive else 0,
    'authorizationSequence':1,'renewals':0,'updatedAt':0}
write(sup['statusPath'],status)
path=sup['coordinator']['journalPath']; row=json.loads(pathlib.Path(path).read_bytes())
row.update(state='LEASE_READY' if alive else 'QUIESCED',leaseAuthorized=alive,startAuthorized=False)
write(path,row)
print('ActiveState=active\nSubState=running\nNRestarts=0')
'''

QUIESCE = r'''
import hashlib,json,os,pathlib,sys
base=pathlib.Path(BASE)
assert len(sys.argv)==6 and sys.argv[1]=='--configuration' and sys.argv[3]=='--configuration-sha256'
assert sys.argv[5]=='--quiesce-only'
raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()==sys.argv[4]
if (base/'quiesce-fail').exists(): raise SystemExit(1)
cfg=json.loads(raw); path=pathlib.Path(cfg['coordinator']['journalPath'])
row=json.loads(path.read_bytes()); row.update(state='QUIESCED',leaseAuthorized=False,startAuthorized=False)
# Serialize concurrent create/delete quiescence as the real common lock does.
import fcntl
with open(base/'common.lock','r+') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX)
    tmp=path.with_name(path.name+'.fixture-quiesce-tmp')
    tmp.write_text(json.dumps(row,sort_keys=True,separators=(',',':'))); tmp.chmod(0o600); os.replace(tmp,path)
'''


class OperateFixture(F.InstallFixture):
    __unittest_skip__ = False

    def make_inputs(self):
        super().make_inputs()
        self.inputs['sources']['scripts/semantic-provider-lease-supervisor-v2.py'] = F.F.render(QUIESCE, BASE=str(self.root))

    def script(self, name, source, executable=True, **values):
        if name == "nft":
            # The inherited fake nft's read/modify/write needs serialization
            # when two independent stop/rollback requests run concurrently.
            source = ("import fcntl,pathlib\nlock=open(pathlib.Path(BASE)/'fixture-nft.lock','a')\n"
                      "fcntl.flock(lock,fcntl.LOCK_EX)\n" + source)
        return super().script(name, source, executable=executable, **values)

    def operate_args(self, action, mode="--plan", digest=None):
        nft = json.loads((self.install/'supervisor/configuration.json').read_bytes())['coordinator']['nftBinding']
        args = [mode, '--action', action, '--install-root', str(self.install), '--wrapper', str(self.wrapper),
            '--wrapper-sha256', O.sha(self.wrapper.read_bytes()), '--docker', self.docker['path'],
            '--docker-sha256', self.docker['sha256'], '--docker-socket', 'unix:///fixture/docker.sock',
            '--systemctl', self.systemctl['path'], '--systemctl-sha256', self.systemctl['sha256'],
            '--nft', nft['path'], '--nft-sha256', nft['sha256'], '--timeout-seconds', '120',
            '--output-directory', str(self.root/('operate-'+action))]
        if action == 'restart-one': args += ['--role','adapter']
        return args + (['--plan-sha256', digest] if digest else [])

    def operate_cli(self, args):
        # This inherited Engine simulator has no overlay snapshot. Keep the
        # existing real wrapper/broker lifecycle proof; D-047 has its own native
        # overlay gate. No bypass is exposed by the production CLI.
        out = io.StringIO()
        with O.I.module_scope(), patch.object(O.VR, "plan", return_value={"fixture": "no-overlay"}), \
                patch.object(O.VR, "apply"), redirect_stdout(out):
            code = O.main(args)
        self.assertEqual(code, 0, out.getvalue()+self.diagnostic())
        return json.loads(out.getvalue())

    def scenario_operate(self):
        self.assertTrue(str(self.root).startswith('/var/lib/'))
        self.installed()
        self.docker = self.script('docker', DOCKER)
        self.systemctl = self.script('systemctl', SYSTEMCTL)
        for action in ('start','restart-one','stop'):
            plan = self.operate_cli(self.operate_args(action))
            self.assertEqual(plan, self.operate_cli(self.operate_args(action)))
            result = self.operate_cli(self.operate_args(action,'--apply',plan['planSha256']))
            self.assertEqual(result['status'], O.SUCCESS[action])
            self.assertTrue(result['doNotRerunApply'])
            self.assertEqual((result['signaturesIssued'],result['privateKeysRead']), (0,0))
            self.assertEqual(json.loads((self.root/('operate-'+action)/'result.json').read_bytes()), result)
            self.assertEqual({p.name:p.read_bytes() for p in self.chain.iterdir()}, self.authority_bytes)
            self.assertEqual(result['dockerUpdateRequests'], 0)
            for row in result['lastObservation']['candidates'].values():
                self.assertEqual(row['docker']['RestartPolicy'], 'no')
            if action == 'start':
                for role in O.ROLES:
                    self.assertEqual((self.row(role)['state'],self.row(role)['epoch']), ('STARTED',1))
                self.assertEqual(result['lastObservation']['lease']['state'], 'LEASE_READY')
                self.assertEqual(result['lastObservation']['supervisor']['state'], 'ACTIVE')
            if action == 'restart-one':
                self.assertEqual((self.row()['state'],self.row()['epoch']), ('STARTED',2))
                self.assertEqual(json.loads((self.folder(epoch=1)/'adapter.json').read_bytes())['state'], 'DELETED')
                self.assertEqual((self.row('southbound')['state'],self.row('southbound')['epoch']), ('STARTED',1))
            if action in ('start', 'restart-one'):
                for role in O.ROLES:
                    self.assertTrue(result['lastObservation']['tables'][role]['inet'])
                    self.assertTrue(result['lastObservation']['tables'][role]['bridge'])
            if action == 'stop':
                self.assertEqual(result['lastObservation']['lease']['state'], 'QUIESCED')
                self.assertFalse(result['lastObservation']['lease']['leaseAuthorized'])
                for role in O.ROLES:
                    self.assertFalse(result['lastObservation']['tables'][role]['inet'])
                    self.assertFalse(result['lastObservation']['tables'][role]['bridge'])
        for role in O.ROLES: self.assertEqual(self.row(role)['state'], 'DELETED')


@unittest.skipUnless(NATIVE, 'set OUF_R3_OPERATE_NATIVE=1 under Linux root:root')
class NativeTests(unittest.TestCase):
    def test_real_wrapper_start_restart_stop(self):
        for name in ('unshare','mount','umount','ip','openssl'):
            self.assertIsNotNone(shutil.which(name), 'native prerequisite: '+name)
        result = subprocess.run([shutil.which('unshare'),'--mount','--net','--fork',sys.executable,'-I','-B',
            str(Path(__file__).resolve()),'--native-child'], capture_output=True, timeout=700)
        for line in result.stderr.decode('utf-8','replace').splitlines():
            if line.startswith('FIXTURE_EXEC_DIAGNOSTIC='): print(line, file=sys.stderr)
        self.assertEqual(result.returncode, 0, result.stdout.decode()+result.stderr.decode())


# Historical Engine behavior evidence retained under D-045; operate never updates policy.
@unittest.skipUnless(DOCKER_NATIVE, 'set OUF_R3_RESTART_POLICY_DOCKER_NATIVE=1 under Linux root:root')
class DockerRestartPolicyTests(unittest.TestCase):
    def test_stopped_update_bypasses_runtime_but_running_update_is_rejected(self):
        for name in ('docker', 'dockerd', 'runc', 'sleep', 'ldd'):
            self.assertIsNotNone(shutil.which(name), 'native prerequisite: '+name)
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='ouf-r3-policy-', dir='/var/lib')))
        trace = root/'runtime-requests.jsonl'
        wrapper = root/'reject-update'
        wrapper.write_text(
            f'#!{sys.executable}\nimport json,os,sys\n'
            f'fd=os.open({str(trace)!r},os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)\n'
            'os.write(fd,(json.dumps(sys.argv[1:])+"\\n").encode()); os.close(fd)\n'
            'if "update" in sys.argv[1:]: raise SystemExit(42)\n'
            f'os.execv({shutil.which("runc")!r},[{shutil.which("runc")!r},*sys.argv[1:]])\n')
        wrapper.chmod(0o755)
        config = root/'daemon.json'
        config.write_text('{}')
        socket = 'unix://'+str(root/'docker.sock')
        # No host socket/config, registry, external network, or runner daemon mutation.
        log = self.enterContext((root/'dockerd.log').open('wb'))
        daemon = subprocess.Popen([shutil.which('dockerd'), '--config-file='+str(config),
            '--host='+socket, '--data-root='+str(root/'data'), '--exec-root='+str(root/'exec'),
            '--pidfile='+str(root/'daemon.pid'), '--storage-driver=vfs', '--bridge=none',
            '--iptables=false', '--ip6tables=false', '--ip-forward=false', '--ip-masq=false',
            '--add-runtime=r3-reject-update='+str(wrapper)], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        def shutdown():
            daemon.terminate()
            try:
                daemon.wait(timeout=30)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
        self.addCleanup(shutdown)
        def engine(*argv, check=True):
            result = subprocess.run([shutil.which('docker'), '--config', str(root/'client'), '--host', socket, *argv],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
            if check:
                self.assertEqual(result.returncode, 0, result.stdout.decode()+result.stderr.decode())
            return result
        end = time.monotonic()+45
        while engine('info', check=False).returncode:
            self.assertIsNone(daemon.poll(), (root/'dockerd.log').read_text())
            self.assertLess(time.monotonic(), end, 'private dockerd readiness timeout')
            time.sleep(.1)
        print('R3_RESTART_POLICY_DOCKER_VERSION='+engine('version', '--format', '{{json .}}').stdout.decode())
        sleep = Path(shutil.which('sleep')).resolve()
        linked = subprocess.run([shutil.which('ldd'), str(sleep)], capture_output=True, check=True).stdout.decode()
        libraries = set(re.findall(r'/[^\s()]+', linked))
        self.assertTrue(libraries, 'sleep dynamic libraries required')
        archive = root/'rootfs.tar'
        with tarfile.open(archive, 'w', dereference=True) as tar:
            tar.add(sleep, arcname='sleep')
            for library in sorted(libraries):
                tar.add(library, arcname=library.lstrip('/'))
        engine('import', str(archive), 'r3-policy-local:fixture')
        cid = engine('create', '--runtime=r3-reject-update', '--network=none',
                     'r3-policy-local:fixture', '/sleep', '300').stdout.decode().strip()
        self.addCleanup(lambda: engine('rm', '--force', cid))
        def inspect():
            return json.loads(engine('inspect', cid).stdout)[0]
        def updates():
            return [row for row in map(json.loads, trace.read_text().splitlines()) if 'update' in row] if trace.exists() else []
        def stopped_policy(status):
            row = inspect()
            self.assertEqual((row['State']['Status'], row['State']['Running'], row['State']['Pid']), (status, False, 0))
            count = len(updates())
            engine('update', '--restart', 'unless-stopped', cid)
            self.assertEqual(inspect()['HostConfig']['RestartPolicy']['Name'], 'unless-stopped')
            self.assertEqual(len(updates()), count, 'stopped update must not reach OCI runtime')
        stopped_policy('created')
        engine('start', cid)
        self.assertTrue(inspect()['State']['Running'])
        self.assertTrue(trace.exists(), 'registered runtime must have handled start')
        self.assertEqual(len(updates()), 0)
        # The identical command must still reach the runtime on a running CID.
        result = engine('update', '--restart', 'unless-stopped', cid, check=False)
        self.assertNotEqual(result.returncode, 0, result.stdout.decode()+result.stderr.decode())
        self.assertEqual(len(updates()), 1, trace.read_text())
        engine('stop', '--time', '1', cid)
        stopped_policy('exited')


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(loader.loadTestsFromTestCase(case) for case in (
        FailedRoleStop, PortableTests, NativeTests, DockerRestartPolicyTests))


if __name__ == '__main__':
    if sys.argv[1:] == ['--native-child']:
        if not NATIVE: raise RuntimeError('disabled native scenario')
        result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([OperateFixture('scenario_operate')]))
        raise SystemExit(0 if result.wasSuccessful() else 1)
    unittest.main()

