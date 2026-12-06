"""Recover failed starts through the reviewed cutover controller and durable runtime journal."""
from contextlib import contextmanager, nullcontext
import copy
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import time
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from test_privileged_executor import ROOT, mandate, pipeline, store
import test_runtime_v52_epochs as v52

sys.path.insert(0, str(ROOT))
from tools.semantic_provider_r3.driver_denial_overlay_v16 import EPOCHS, RUNTIME, sources_v16
from tools.semantic_provider_r3.runtime_absent_overlay_v19 import sources_v19

netns = pipeline.netns
BOOT = "29302ec3-75b2-4c52-853b-4aad56fa95b9"
RESIDUAL_CID = "9" * 64
FAILED_EPOCHS = {"adapter": 42, "southbound": 41}
INIT = {"pid": 77211, "startTicks": 391455}
SHIM = {"pid": 77189, "startTicks": 391410}
CONTAINER_CREATED = "2026-09-10T11:02:59.137629006Z"
RUNTIME_ROOT = "/run/docker/runtime-runc/moby"


class FailedStartRecovery(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root, self.install = self.home / "state", self.home / "r3"
        self.root.mkdir()
        self.cids = {"adapter": "a" * 64, "southbound": RESIDUAL_CID}
        self.tables = {role: "ouf_r3_" + role for role in self.cids}
        self.sup = {"statusPath": str(self.home / "status"), "coordinator": {
            "journalPath": str(self.home / "lease"), "commonLockPath": str(self.home / "common-lock"),
            "nftBinding": {"path": "/sbin/nft", "sha256": "a" * 64}},
            "semanticIngress": {"table": self.tables["adapter"], "profile": {"semantic": "original"}}}
        self.cfg = {"installRoot": str(self.install), "socket": "/docker.sock",
                    "originalProfile": {"containerName": "semantic"}, "roleCids": list(self.cids.values()),
                    "roleTables": list(self.tables.values()), "leaseJournal": self.sup["coordinator"]["journalPath"],
                    "queue": {}, "commit": "f" * 40, "semanticBackendAliases": []}
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(pipeline, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(netns, "trusted", side_effect=lambda path, **_: Path(path)))
        self.enterContext(patch.object(netns, "private_bytes", side_effect=lambda path: Path(path).read_bytes()))
        self.enterContext(patch.object(netns, "locked", side_effect=self.locked))
        self.probe_runtime = netns.runtime_absent
        self.enterContext(patch.object(netns, "runtime_absent"))
        self.alive = self.enterContext(patch.object(netns, "generation_dead", return_value=True))
        self.enterContext(patch.object(netns, "semantic_executable"))
        self.enterContext(patch.object(netns, "semantic_command", side_effect=self.command))
        self.enterContext(patch.object(netns, "unmount", wraps=netns.unmount))
        real_delete = netns.delete_command

        def delete_command(binding, args, deadline, reason):
            if reason == "R3_NETNS_UNMOUNT":
                self.command(binding, args)
                return 0
            return real_delete(binding, args, deadline, reason)

        self.enterContext(patch.object(netns, "delete_command", side_effect=delete_command))
        self.enterContext(patch("semantic_identity_v25.semantic_command", side_effect=self.nft))
        self.enterContext(patch.object(pipeline, "r3_window", return_value={"window": "approved"}))
        self.enterContext(patch.object(pipeline, "check_r3_window", return_value=300))

        self.boot = self.home / "boot"
        self.boot.write_text(BOOT, encoding="ascii")
        self.enterContext(patch.object(netns, "BOOT", self.boot))
        self.proc = self.home / "proc"
        self.views = tuple(self.proc / pid for pid in ("self", "1", "101", "102"))
        for view in self.views:
            (view / "ns").mkdir(parents=True)
            ns = view / "ns" / "mnt"
            if view == self.views[0]:
                ns.touch()
            else:
                os.link(self.views[0] / "ns" / "mnt", ns)
        self.mountinfo = self.views[0] / "mountinfo"
        self.enterContext(patch.object(netns, "PROC", self.proc))
        daemons = {service: self.home / name for service, name in
                   (("docker.service", "dockerd"), ("containerd.service", "containerd"))}
        self.daemon_pids = dict(zip(daemons, (b"101\n", b"102\n")))
        for executable, view in zip(daemons.values(), self.views[2:]):
            executable.touch()
            os.link(executable, view / "exe")
        self.enterContext(patch.object(netns, "DAEMONS", daemons))
        self.max_epoch = None
        load_runtime = netns.installed_runtime

        def installed_runtime(version, config):
            with patch.dict(sys.modules, {"fcntl": ModuleType("fcntl")}):
                runtime = load_runtime(version, config)
            runtime.read = netns.private_bytes
            runtime.private_directory = lambda path: self.assertTrue(path.is_dir())
            load_operation = runtime.operation_modules

            def operation_modules(config):
                auth, epochs = load_operation(config)
                if self.max_epoch is not None:
                    epochs.MAX_EPOCH = self.max_epoch
                return auth, epochs

            runtime.operation_modules = operation_modules
            return runtime

        self.enterContext(patch.object(netns, "installed_runtime", side_effect=installed_runtime))
        self.enterContext(patch.object(os, "major", lambda _: 0, create=True))
        self.enterContext(patch.object(os, "minor", lambda _: 4, create=True))
        self.old = self.root / "81002202000"
        self.origin = self.root / "81002202003"
        self.comp = self.root / "81002202001"
        self.out = self.home / "start-book"
        self.folders = {role: self.install / "registry" / cid / "epochs" / str(FAILED_EPOCHS[role])
                        for role, cid in self.cids.items()}
        self.folder = self.folders["southbound"]
        self.folder.mkdir(parents=True)
        self.namespace = self.folder / "netns"
        self.namespace.touch()
        self.inode = 4026533431
        self.mount = {"namespaceInode": self.inode, "namespaceDevice": 4, "mountId": 614}
        native_lstat = Path.lstat

        def lstat(path, *args, **kwargs):
            if path == self.namespace:
                return SimpleNamespace(st_mode=0o100400, st_ino=self.inode, st_dev=4)
            return native_lstat(path, *args, **kwargs)

        self.enterContext(patch.object(Path, "lstat", lstat))
        self.mount_fixture()
        self.unmounts = []
        self.held_locks = False
        self.fail_umount = False
        self.retained_views = set()
        self.table_present = False
        self.service_running = True
        self.docker = {"State": {"Status": "exited", "Pid": 0, "Running": False, "StartedAt": "time"},
                       "HostConfig": {"Runtime": "ouf-semantic-admitted-v2", "RestartPolicy": {"Name": "no"}}}
        self.put(Path(self.sup["coordinator"]["journalPath"]), {"state": "QUIESCED", "leaseAuthorized": False,
                                                                 "startAuthorized": False})
        self.put(Path(self.sup["statusPath"]), {"state": "WAITING"})
        self.seed()

    @staticmethod
    def put(path, row):
        path.parent.mkdir(parents=True, exist_ok=True)
        store.save(path, row, replace=path.exists())
        return mandate.digest(row)

    @contextmanager
    def locked(self, *_, **_options):
        self.assertFalse(self.held_locks)
        self.held_locks = True
        try:
            yield self.install
        finally:
            self.held_locks = False

    def mount_fixture(self, *, fs="nsfs", inode=None, mount_id=614):
        target = os.fsencode(self.namespace).replace(b"\\", rb"\134").replace(b" ", rb"\040")
        raw = b"%d 30 0:4 net:[%d] %s rw shared:471 - %s nsfs rw\n" % (
            mount_id, self.inode if inode is None else inode, target, fs.encode())
        for view in self.views:
            (view / "mountinfo").write_bytes(raw)

    def command(self, binding, argv, **_):
        self.assertTrue(self.held_locks)
        if argv[0] == "show":
            if argv[1] in self.daemon_pids:
                self.assertEqual(argv[2:], ["--property=MainPID", "--value"])
                return self.daemon_pids[argv[1]]
            return b"ActiveState=active\nSubState=running\n" if self.service_running else b"ActiveState=inactive\n"
        self.assertEqual(binding["path"], "/usr/bin/umount")
        self.assertEqual(argv, ["--internal-only", "--no-mtab", "--", str(self.namespace)])
        self.unmounts.append(argv[-1])
        if not self.fail_umount:
            for view in set(self.views) - self.retained_views:
                (view / "mountinfo").write_bytes(b"")

    def nft(self, *_):
        return json.dumps({"nftables": [{"table": {"name": self.tables["southbound"]}}] if self.table_present else []})

    def observation(self, version, auth, cfg, epochs, *, live=False):
        candidates = {}
        for role, number in epochs.items():
            state = "STARTED" if live and role == "adapter" else "DELETED" if number == 40 else "FAILED"
            candidates[role] = {"cid": self.cids[role], "epoch": {"epoch": number, "bootId": BOOT, "state": state,
                                "live": state == "STARTED", "failure": netns.FAILED if state == "FAILED" else None},
                                "docker": {"Running": state == "STARTED", "Status": "running" if state == "STARTED"
                                           else "exited", "Pid": 21 if state == "STARTED" else 0, "StartedAt": "time"}}
        return {"authorization": {"sequence": version, "decision": "OPERATE", "sha256": auth},
                "configurationSha256": cfg, "candidates": candidates, "lease": pipeline.PARTIAL_STOP_CLOSED,
                "tables": {role: {"tableName": name, "inet": False, "bridge": False}
                           for role, name in self.tables.items()},
                "supervisor": {"state": "WAITING", "reason": "EPOCH_NOT_LIVE",
                               "unit": {"ActiveState": "active", "SubState": "running"}}}

    def seed(self):
        runtime = {"root": RUNTIME_ROOT, "path": "/usr/sbin/runc", "sha256": "e" * 64}
        template = {"commands": {"umount": "/usr/bin/umount"}, "commandHashes": {"umount": "e" * 64},
                    "lockFile": self.sup["coordinator"]["commonLockPath"],
                    "coordinationJournal": self.sup["coordinator"]["journalPath"]}

        def write_binding(path, value):
            return {"path": str(path), "sha256": self.put(path, value)}

        binding = write_binding(self.install / "stable.json", {"containerId": self.cids["southbound"],
            "registryRoot": str(self.install / "registry"),
            "preparerTemplate": write_binding(self.install / "template.json", template)})
        role_bindings = {role: {"containerId": cid, "tableName": self.tables[role],
                                "admissionConfigurationSha256": binding["sha256"]} for role, cid in self.cids.items()}
        version = self.install / "versions" / "69"
        sources = sources_v16({path: (v52.ROOT / path).read_bytes() for path in (RUNTIME, EPOCHS)},
                              {path: path for path in (RUNTIME, EPOCHS)})
        sources = sources_v19(sources, {RUNTIME: RUNTIME})

        def source_binding(relative, raw):
            path = version / "source" / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            return {"path": str(path), "sha256": netns.hash_bytes(raw)}

        auth_source = "tools/semantic_provider_operation/authorization.py"
        runtime_source = source_binding(RUNTIME, sources[RUNTIME])
        cfg68 = "3" * 64
        cfg69 = self.put(version / "runtime-configuration.json", {"registryRoot": str(self.install / "registry"),
             "candidates": {cid: {"role": role} for role, cid in self.cids.items()},
             "runtimePath": runtime["path"], "runtimeSha256": runtime["sha256"], "sourceHash": runtime_source["sha256"],
             "runtimeStateRoot": "/run/docker/runtime-runc", "limits": {"maxEpochsPerHour": 6},
             "authorizationModule": source_binding(auth_source, (v52.ROOT / auth_source).read_bytes()),
             "epochsModule": source_binding(EPOCHS, sources[EPOCHS]),
             "leaseQuiesce": {"configuration": write_binding(version / "supervisor" / "configuration.json", self.sup)}})
        heads = {n: self.put(self.install / "authorization" / f"{n}.json",
                            {"sequence": n, "decision": "OPERATE", "roles": role_bindings,
                             "runtimeConfigurationSha256": cfg}) for n, cfg in ((68, cfg68), (69, cfg69))}
        self.journals = {}
        for role, folder in self.folders.items():
            n = 68 if role == "southbound" else 69
            epoch = FAILED_EPOCHS[role]
            row = {"schema": "ouf.semantic-docker-runtime-journal.v3", "containerId": self.cids[role], "epoch": epoch,
                   "bootId": BOOT, "state": "FAILED", "failure": netns.FAILED, "generation": None, "driverHash": None,
                   "authorizationSha256": heads[n], "configurationHash": cfg68 if n == 68 else cfg69,
                   "runtimeRoot": runtime["root"], "bundleHash": "b" * 64, "openedAt": 100, "driverDenial": None}
            self.journals[role] = row
            self.write_epoch(role, row)
            legacy = {key: value for key, value in row.items() if key != "driverDenial"}
            for previous in range(1, epoch):
                previous_folder = folder.parent / str(previous)
                previous_folder.mkdir()
                (previous_folder / "adapter.json").write_bytes(mandate.canonical(
                    {**legacy, "schema": "ouf.semantic-docker-runtime-journal.v2", "epoch": previous,
                     "state": "DELETED", "failure": None}))
            mode, reason = netns.PEER_DENIAL if role == "adapter" else netns.PREPARE_DENIAL
            self.put(folder / f"broker-denial-{mode}.json", {"schema": "ouf.semantic-deployment-broker-denial.v1",
                      "containerId": self.cids[role], "epoch": epoch, "mode": mode, "reason": reason})
        self.put(self.folders["adapter"] / "runtime-cleanup.json", {"schema": "ouf.semantic-docker-runtime-cleanup.v1",
                 "operation": "delete", "epoch": 42, "at": 200, "runcStatusBefore": "created"})

        scope = {"authorizationSha256": heads[68], "containerId": self.cids["southbound"], "epoch": 41,
                 "configurationHash": binding["sha256"]}
        tx = mandate.digest({k: scope[k] for k in ("containerId", "epoch", "authorizationSha256")})
        profile = {"containerId": self.cids["southbound"], "namespacePath": str(self.namespace),
                   "namespaceInode": self.inode, "transactionId": tx, "bundleHash": "b" * 64,
                   "policy": {"tableName": self.tables["southbound"]}}
        driver_hash = self.put(self.folder / "driver.json", {"schema": "ouf.semantic-preexec-driver.v7",
            "profile": profile, "operationBinding": scope, "preexecJournal": str(self.folder / "preexec.json"),
            "lockFile": template["lockFile"], "coordinationJournal": template["coordinationJournal"],
            "runtimeBinding": runtime})
        request_hash = self.put(self.folder / "preparer.json", {"configurationBinding": binding, "epoch": 41,
            "epochRoot": str(self.folder), "binding": scope, "runtimeRoot": runtime["root"], "template": template})
        self.put(self.folder / "admission.json", {"schema": "ouf.semantic-admission-journal.v1", "state": "PROTECTED",
            "driverHash": driver_hash, "configurationHash": request_hash, "namespaceOwned": True,
            "namespaceInode": self.inode, "transactionId": tx,
            "containerGeneration": {"pid": 77211, "startTicks": 391455, "namespaceInode": self.inode}})
        preexec = {"schema": "ouf.semantic-preexec-journal.v1", "state": "ROLLED_BACK", "transactionId": tx,
                   "sharedStructureHash": "b" * 64, "configurationHash": mandate.digest(profile),
                   "containerGeneration": None}
        self.put(self.folder / "preexec.json", preexec)
        proof = {"role": "southbound", "driverSha256": driver_hash, "structureSha256": preexec["sharedStructureHash"],
                 "preexecRecordSha256": mandate.digest({**preexec, "state": "PROTECTED"}), "normalizationRequired": True}
        before = self.observation(68, heads[68], cfg68, dict.fromkeys(self.cids, 41), live=True)
        stopped = copy.deepcopy(before)
        stopped["candidates"]["adapter"]["epoch"].update(state="DELETED", live=False)
        stopped["candidates"]["adapter"]["docker"].update(Pid=0, Running=False, Status="exited")
        stop_claim = {"action": "stop", "installRoot": str(self.install), "observation": before}
        self.put(self.root / "forward-stage", {"run": self.old.name})
        forward = dict(run=self.old.name, attempt="1", direction="forward", release="next", queue="empty",
                       commit=self.cfg["commit"])
        forward_plan = {"sequence": 68, "intent": mandate.intent(forward), "profileSha256": mandate.digest(self.cfg)}
        forward_parent = self.put(self.old / "plan", forward_plan)
        forward_stage = {"parent": forward_parent, "issue": None}
        forward_stamp = self.put(self.old / "stage", forward_stage)
        for phase, stamp in (("apply", forward_parent), ("sign", forward_stamp)):
            self.put(self.old / (phase + ".review"), {"request": dict(forward, phase=phase, digest=stamp)})
        stop_stamp = self.put(self.old / "failure-stop.claim", stop_claim)
        self.put(self.old / "failure-stop.failure", {"planSha256": stop_stamp, "reason": "RENEWAL_TIMEOUT"})
        scope = {"run": self.old.name, "claimSha256": stop_stamp, "head": 68, "epoch": 41,
                 "stopRoles": ["adapter"], "cids": self.cids, "failedRoleTables": proof}
        stop_book = {"planSha256": "e" * 64, "observation": {**before, "failedRoleTables": proof}}
        stop_plan = self.put(self.comp / "plan", {"scope": scope, "book": stop_book})
        self.put(self.comp / "apply.review", {"request": {"digest": stop_plan}, "review": "stop"})
        rollback = self.put(self.old / "failure-stop.reconciliation", {"run": self.comp.name, "planSha256": stop_plan,
                    "scope": scope, "status": "RECONCILED", "review": "stop", "observation": stopped})
        effect = {"run": self.comp.name, "planSha256": stop_plan}
        self.put(self.old / "failure-stop-compensation.claim", effect)
        self.put(self.old / "failure-stop-compensation.receipt", {"planSha256": mandate.digest(effect),
                 "result": {"status": pipeline.SUCCESS["stop"], "planSha256": stop_book["planSha256"],
                            "dockerStopRequests": 1, "lastObservation": stopped}})

        self.cid = "d" * 64
        returning = dict(run=self.origin.name, attempt="1", direction="return", release="next", queue="empty",
                         commit="c" * 40)
        first = {"old": self.cid, "head": 68, "sequence": 69, "failureStopReconciliation": rollback, "queue": [],
                 "intent": mandate.intent(returning), "profileSha256": mandate.digest({**self.cfg, "commit": "c" * 40})}
        parent = self.put(self.origin / "plan", first)
        self.put(self.root / "return", {"run": self.origin.name, "plan": parent})
        self.put(self.root / "return-stage", {"run": self.origin.name})
        reconnect = {"parent": parent, "old": self.cid}
        self.put(self.origin / "reconnect.claim", reconnect)
        self.put(self.origin / "reconnect.receipt", {"planSha256": mandate.digest(reconnect), "result": self.cid})
        self.gated = {"kind": "GATE_WAITING"}
        stage = {"parent": parent, "cid": self.cid, "profile": self.sup["semanticIngress"]["profile"],
                 "issue": {"payloadSha256": heads[69], "payload": {"sequence": 69}, "planSha256": "2" * 64},
                 "epoch": {"containerId": self.cid}, "generation": self.gated}
        stamp = self.put(self.origin / "stage", stage)
        issue = {"parent": stamp, "plan": stage["issue"]["planSha256"]}
        self.put(self.origin / "issue.claim", issue)
        for phase, approved in (("apply", parent), ("sign", issue["plan"])):
            self.put(self.origin / (phase + ".review"), {"request": dict(returning, phase=phase, digest=approved)})
        upgrade = {"parent": stamp, "plan": {"planSha256": "5" * 64}}
        self.put(self.origin / "upgrade.claim", upgrade)
        self.put(self.origin / "upgrade.receipt", {"planSha256": mandate.digest(upgrade), "result": {
                 "versionBefore": 68, "versionAfter": 69, "authorization": {"sha256": heads[69]}}})
        initial = self.observation(69, heads[69], cfg69, dict.fromkeys(self.cids, 41))
        last = self.observation(69, heads[69], cfg69, FAILED_EPOCHS)
        self.claim = {"parent": stamp, "plan": {"planSha256": "9" * 64, "action": "start",
                      "observation": initial, "installRoot": str(self.install), "outputDirectory": str(self.out),
                      "bindings": {"systemctl": "/usr/bin/systemctl", "systemctl_sha256": "d" * 64,
                                   "wrapper": netns.WRAPPER, "wrapper_sha256": ("d" * 64)}}}
        self.stamp = self.put(self.origin / "start.claim", self.claim)
        self.put(self.origin / "start.failure", {"planSha256": self.stamp, "reason": "RUNBOOK_HELD"})
        failed = {"status": "HELD", "action": "start", "planSha256": self.claim["plan"]["planSha256"],
                  "dockerStartRequests": 2, "reason": "R3_READBACK_TIMEOUT", "doNotRerunApply": True,
                  "requestErrors": [{"role": role, "reason": "R3_COMMAND_FAILED"} for role in self.cids],
                  "lastObservation": last}
        self.put(self.out / "result.json", failed)
        self.put(self.origin / "book-start", {"operation": "start", "version": 69, "mode": "apply", "returncode": 1,
                                             "approved": failed["planSha256"], "result": failed})

    def write_epoch(self, role, row):
        folder = self.folders[role]
        stamp = self.put(folder / "adapter.json", row)
        self.put(folder.parent.parent / "current", {"epoch": FAILED_EPOCHS[role], "journalSha256": stamp})

    def cutover(self, *, phase="plan", stamp=None, direction="compensate", run=None):
        req = {"run": run or ("123" if direction == "compensate" else "124"), "phase": phase, "direction": direction,
               "release": "next", "queue": "empty", "commit": self.cfg["commit"], "attempt": "1"}
        if direction == "compensate":
            req.update(failureRun=getattr(self, "failure_origin", self.origin).name, claimSha256=self.stamp)
        req["digest"] = stamp or mandate.intent(req)
        mandate.validate(req, self.cfg)
        cut = pipeline.Cutover(self.cfg, self.root, req)
        self.enterContext(patch.object(cut, "current_version", return_value=69))
        self.enterContext(patch.object(cut, "original", return_value={"head": 67, "old": self.cid}))
        self.enterContext(patch.object(cut, "observe", return_value={"containerId": self.cid}))
        self.enterContext(patch.object(cut.queue, "snapshot", return_value=[]))
        self.enterContext(patch.object(cut.engine, "process", return_value=self.gated))
        self.enterContext(patch.object(cut.engine, "inspect", side_effect=lambda cid: {"Id": cid, **self.docker}))
        return cut

    def plan(self):
        return self.cutover().execute_phase("plan")

    def apply(self, plan):
        return self.cutover(phase="apply", stamp=plan["digest"]).execute_phase("apply")

    def test_stage_lineage_accepts_historical_reconciliation_checkpoints(self):
        returning = self.cutover(direction="return", run="880")
        first = store.read(self.origin / "plan")
        original_request = store.read(self.origin / "sign.review")["request"]
        parent = self.origin
        lineage = [parent]
        for run in ("881", "882"):
            receipt_sha = self.put(parent / "start.reconciliation", {"run": run, "status": "RECONCILED"})
            successor = self.root / run
            request = {**original_request, "run": run}
            plan = {**first, "intent": mandate.intent(request), "checkpoint": {"start.reconciliation": receipt_sha}}
            stamp = self.put(successor / "plan", plan)
            stage = {**store.read(parent / "stage"), "parent": stamp, "issue": None}
            stage_sha = self.put(successor / "stage", stage)
            for phase, digest in (("apply", stamp), ("sign", stage_sha)):
                self.put(successor / (phase + ".review"), {"request": dict(request, phase=phase, digest=digest)})
            self.put(parent / "start-retry.claim", {"run": run, "planSha256": stamp, "reconciliation": receipt_sha})
            lineage.append(successor)
            parent = successor
        self.assertEqual(pipeline.stage_lineage(returning, "return"), lineage)

    def review_retry(self, returning, plan, stage):
        parent = self.put(returning.path / "plan", plan)
        stamp = self.put(returning.path / "stage", stage)
        for phase, approved in (("apply", parent), ("sign", stamp)):
            self.put(returning.path / (phase + ".review"),
                     {"request": dict(returning.req, phase=phase, digest=approved)})
        return stamp

    def runtime_check(self):
        runtime = v52.PortableContracts().runtime()
        broker = v52.grant_fixture.d.broker
        with patch.object(runtime, "read", side_effect=lambda path: Path(path).read_bytes()), \
                patch.object(runtime, "driver_validator", return_value=(SimpleNamespace(broker=broker), {})), \
                patch.object(broker, "open", side_effect=lambda *args: self.mountinfo.open("rb"), create=True):
            runtime.failed_namespace_cleanup({}, self.cids["southbound"], PurePosixPath(RUNTIME_ROOT),
                                             self.folder, self.journals["southbound"])

    def test_plan_apply_runtime_and_committed_return(self):
        with self.assertRaisesRegex(RuntimeError, "FAILED_EPOCH_NAMESPACE_REQUIRES_RECOVERY"):
            self.runtime_check()
        returning = self.cutover(direction="return")
        with self.assertRaisesRegex(mandate.Held, "RUNBOOK_RESULT_DRIFT|FAILED_START_RECONCILIATION_REQUIRED|RECOVERY_REVIEW_DRIFT"):
            returning.committed_plan()
        frozen = {p: p.read_bytes() for p in (self.origin / "start.claim", self.folder / "preexec.json",
                  self.folder / "admission.json", self.folder / "driver.json", self.folder / "adapter.json")}
        plan = self.plan()
        self.assertEqual(plan["compensation"]["namespaceCleanup"]["mount"], self.mount)
        self.assertEqual(self.unmounts, [])
        self.assertFalse((self.folder / netns.RECEIPT).exists())
        result = self.apply(plan)
        self.assertEqual(result["status"], "RECONCILED")
        self.assertEqual(self.unmounts, [str(self.namespace)])
        self.assertTrue(self.namespace.is_file())
        self.runtime_check()
        self.assertEqual({p: p.read_bytes() for p in frozen}, frozen)
        committed = returning.committed_plan()
        self.assertEqual(committed["sequence"], 69)
        self.assertEqual(committed["checkpoint"]["start.reconciliation"], result["digest"])
        self.assertEqual(committed["profileSha256"], mandate.digest(self.cfg))
        returning.window = {"window": "approved"}
        invoked = []

        def runbook(op, version, approved=None):
            self.assertEqual(version, 69)
            invoked.append((op, approved))
            observation = {"authorization": {"sequence": 69}, "semantic": {"containerId": self.cid}}
            return {"observation": observation, "planSha256": "9" * 64}

        reviewed = returning.with_window(committed)
        with patch.object(returning.books, "call", side_effect=runbook), patch.object(returning, "ready"), \
                patch.object(returning, "check_verified", return_value=True), \
                patch.object(pipeline, "verified", return_value=nullcontext(None)), \
                patch.object(pipeline, "signal_once") as signal:
            stage = returning.prepare_stage(reviewed)
            self.assertIsNone(stage["issue"])
            stage_stamp = self.review_retry(returning, reviewed, stage)
            self.assertEqual(stage["parent"], mandate.digest(reviewed))
            result = returning.finish(reviewed, returning.record("stage"))
        self.assertEqual(result["readiness"], "UP")
        self.assertEqual(invoked, [("start", None), ("start", "9" * 64), ("probe", None), ("probe", "9" * 64)])
        for operation in ("start", "probe"):
            self.assertEqual(returning.record(operation + ".claim")["parent"], stage_stamp)
        self.assertEqual(returning.books.probe_source, self.origin)
        signal.assert_called_once()
        self.assertEqual(returning.committed_plan()["checkpoint"]["effectRun"], returning.path.name)

    def test_forward_start_cut_before_native_claim_proves_zero(self):
        request = store.read(self.origin / "sign.review")["request"]
        request["direction"] = "forward"
        first = store.read(self.origin / "plan")
        first["intent"] = mandate.intent(request)
        parent = self.put(self.origin / "plan", first)
        stage = store.read(self.origin / "stage")
        stage["parent"] = parent
        stamp = self.put(self.origin / "stage", stage)
        for key in ("issue", "upgrade"):
            claim = store.read(self.origin / (key + ".claim"))
            claim["parent"] = stamp
            self.put(self.origin / (key + ".claim"), claim)
            if key == "upgrade":
                receipt = store.read(self.origin / "upgrade.receipt")
                self.put(self.origin / "upgrade.receipt", {**receipt, "planSha256": mandate.digest(claim)})
        self.put(self.origin / "sign.review", {"request": request})
        self.put(self.origin / "apply.review", {"request": dict(request, phase="apply", digest=parent)})
        self.put(self.root / "forward", {"run": self.origin.name, "plan": parent})
        self.put(self.root / "forward-stage", {"run": self.origin.name})
        self.put(self.origin / "create.receipt", {"result": self.cid})
        (self.root / "return").unlink()
        last = store.read(self.out / "result.json")["lastObservation"]
        for path in (self.out / "result.json", self.origin / "book-start", self.origin / "start.failure"):
            path.unlink()
        self.out.rmdir()
        claim = {**self.claim, "parent": stamp, "lockedBook": True,
                 "plan": {**self.claim["plan"], "observation": last}}
        self.stamp = self.put(self.origin / "start.claim", claim)
        plan = self.plan()
        self.assertIn("zeroEffects", plan["compensation"])
        self.assertEqual(self.apply(plan)["status"], "RECONCILED")
        self.assertEqual(self.unmounts, [])

    def test_start_result_lost_and_mount_removed_before_receipt(self):
        from interruption_sweep import ProcessLost

        for path in (self.out / "result.json", self.origin / "book-start", self.origin / "start.failure"):
            path.unlink()
        plan = self.plan()
        self.assertIn("startReadback", plan["compensation"])
        save = netns.save

        def lose_after_unmount(path, row, **kw):
            if path.name == netns.RECEIPT:
                raise ProcessLost()
            return save(path, row, **kw)

        with patch.object(netns, "save", side_effect=lose_after_unmount), self.assertRaises(ProcessLost):
            self.apply(plan)
        cut = self.cutover(run="127")
        observed = cut.execute_phase("new plan")
        self.assertIn("namespaceRecovery", observed["compensation"])
        apply = self.cutover(run="127", phase="apply", stamp=observed["digest"])
        self.assertEqual(apply.execute_phase("approved")["status"], "RECONCILED")
        self.assertEqual(self.unmounts, [str(self.namespace)])

    def test_gate_generation_lost_after_review(self):
        plan = self.plan()
        applying = self.cutover(phase="apply", stamp=plan["digest"])
        with patch.object(applying.engine, "process", return_value={"kind": "GATE_WAITING", "pid": 99}), \
                self.assertRaisesRegex(mandate.Held, "FAILED_START_GENERATION_DRIFT"):
            applying.execute_phase("approved")
        self.assertEqual(self.unmounts, [])

    def test_different_mount_id_requires_new_plan(self):
        plan = self.plan()
        self.mount_fixture(mount_id=615)
        with self.assertRaisesRegex(mandate.Held, "FAILED_START_RECOVERY_PLAN_DRIFT"):
            self.apply(plan)
        self.assertEqual(self.unmounts, [])

    def test_apply_refuses_live_or_divergent_state(self):
        plan = self.plan()
        self.docker["State"]["Pid"] = 42
        with self.assertRaises(mandate.Held):
            self.apply(plan)
        self.assertEqual(self.unmounts, [])

    def test_plan_rejects_mount_inode_and_filesystem_drift(self):
        for inode, fs in ((self.inode + 1, "nsfs"), (self.inode, "ext4")):
            with self.subTest(inode=inode, fs=fs):
                self.mount_fixture(inode=inode, fs=fs)
                with self.assertRaisesRegex(mandate.Held, "R3_NETNS_MOUNT_DRIFT"):
                    self.plan()
        self.assertEqual(self.unmounts, [])

    def test_apply_requires_shared_mount_namespace_with_host_and_daemons(self):
        plan = self.plan()
        for view in self.views[1:]:
            with self.subTest(view=view.name):
                ns = view / "ns" / "mnt"
                ns.unlink()
                ns.touch()
                try:
                    with self.assertRaisesRegex(mandate.Held, "R3_NETNS_MOUNT_NAMESPACE_UNPROVEN"):
                        self.apply(plan)
                finally:
                    ns.unlink()
                    os.link(self.views[0] / "ns" / "mnt", ns)
        self.assertEqual(self.unmounts, [])

    def test_plan_refuses_wrong_daemon_executable(self):
        executable = self.views[2] / "exe"
        executable.unlink()
        os.link(self.views[3] / "exe", executable)
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_MOUNT_NAMESPACE_UNPROVEN"):
            self.plan()

    def test_plan_requires_mount_visible_in_runtime_mountinfo(self):
        (self.views[2] / "mountinfo").write_bytes(b"")
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_MOUNT_DRIFT"):
            self.plan()

    def test_unmount_cannot_reconcile_when_pid_one_still_sees_mount(self):
        self.retained_views = {self.views[1]}
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_UNMOUNT_UNPROVEN"):
            self.apply(self.plan())
        self.assertEqual(self.unmounts, [str(self.namespace)])
        self.assertFalse((self.folder / netns.RECEIPT).exists())
        self.assertFalse((self.origin / "start.reconciliation").exists())

    def test_plan_refuses_extra_admission_keys_before_unmount(self):
        admission = self.folder / "admission.json"
        self.put(admission, {**store.read(admission), "extra": True})
        with self.assertRaisesRegex(RuntimeError, "FAILED_EPOCH_ADMISSION_DRIFT"):
            self.runtime_check()
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_ADMISSION_DRIFT"):
            self.plan()
        self.assertEqual(self.unmounts, [])

    def test_return_requires_exact_receipt_types(self):
        self.apply(self.plan())
        returning = self.cutover(direction="return")
        path = self.folder / netns.RECEIPT
        receipt = store.read(path)
        for invalid in ({**receipt, "epoch": 41.0},
                        {**receipt, "mount": {**receipt["mount"], "mountId": 614.0}}):
            with self.subTest(invalid=invalid):
                self.put(path, invalid)
                with self.assertRaisesRegex(RuntimeError, "FAILED_EPOCH_NAMESPACE_RECEIPT_DRIFT"):
                    self.runtime_check()
                with self.assertRaisesRegex(mandate.Held, "R3_NETNS_RECEIPT_DRIFT"):
                    returning.committed_plan()

    def test_apply_refuses_epoch_inventory_gap_before_unmount(self):
        plan = self.plan()
        for folder in self.folders.values():
            with self.subTest(role=folder.parent.parent.name):
                epoch = folder.parent / "1"
                missing = self.home / "missing-epoch"
                epoch.rename(missing)
                try:
                    with self.assertRaisesRegex(mandate.Held, "R3_NETNS_EPOCH_INVENTORY_DRIFT"):
                        self.apply(plan)
                finally:
                    missing.rename(epoch)
        self.assertEqual(self.unmounts, [])

    def test_return_refuses_malformed_historical_journal(self):
        self.apply(self.plan())
        path = self.folder.parent / "1" / "adapter.json"
        self.put(path, {**store.read(path), "openedAt": 100.0})
        returning = self.cutover(direction="return")
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_EPOCH_INVENTORY_DRIFT"):
            returning.committed_plan()

    def test_apply_refuses_epoch_rate_limit_before_unmount(self):
        plan = self.plan()
        now = int(time.time())
        for number in range(1, 7):
            path = self.folder.parent / str(number) / "adapter.json"
            self.put(path, {**store.read(path), "openedAt": now})
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_EPOCH_RATE_EXCEEDED"):
            self.apply(plan)
        self.assertEqual(self.unmounts, [])

    def test_apply_refuses_epoch_exhaustion_before_unmount(self):
        plan = self.plan()
        self.max_epoch = FAILED_EPOCHS["adapter"]
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_EPOCH_NUMBER_EXHAUSTED"):
            self.apply(plan)
        self.assertEqual(self.unmounts, [])

    def test_plan_rejects_boot_and_live_generation(self):
        self.boot.write_text("00000000-0000-0000-0000-000000000001", encoding="ascii")
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_CID_BOOT_EPOCH_DRIFT"):
            self.plan()
        self.boot.write_text(BOOT, encoding="ascii")
        self.alive.return_value = False
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_GENERATION_LIVE"):
            self.plan()

    def test_closed_tables_and_supervisor_required_on_return(self):
        self.apply(self.plan())
        returning = self.cutover(direction="return")
        self.table_present = True
        with self.assertRaisesRegex(mandate.Held, "ROLE_TABLES_PRESENT"):
            returning.committed_plan()
        self.table_present = False
        self.service_running = False
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_COHORT_NOT_CLOSED"):
            returning.committed_plan()

    def test_apply_refuses_divergent_receipt_and_epoch(self):
        plan = self.plan()
        receipt = self.folder / netns.RECEIPT
        self.put(receipt, netns.cleanup_record({**self.mount, "mountId": 999}, 200, FAILED_EPOCHS["southbound"]))
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_CLEANUP_PRECONDITION"):
            self.apply(plan)
        receipt.unlink()
        self.write_epoch("southbound", {**self.journals["southbound"], "state": "DELETED"})
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_EPOCH_DRIFT"):
            self.apply(plan)
        self.assertEqual(self.unmounts, [])

    def test_uncertain_unmount_cannot_be_retried_or_reconciled(self):
        plan = self.plan()
        self.fail_umount = True
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_UNMOUNT_UNPROVEN"):
            self.apply(plan)
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_UNMOUNT_UNPROVEN"):
            self.apply(plan)
        returning = self.cutover(direction="return")
        with self.assertRaisesRegex(mandate.Held, "RUNBOOK_RESULT_DRIFT|FAILED_START_RECONCILIATION_REQUIRED|RECOVERY_REVIEW_DRIFT"):
            returning.committed_plan()
        self.assertFalse((self.folder / netns.RECEIPT).exists())
        self.assertEqual(self.unmounts, [str(self.namespace)])

    def prepare_stale_task(self, *, historical=False):
        self.apply(self.plan())
        self.failure_origin = self.root / "81002202024"
        retry = self.cutover(direction="return", run=self.failure_origin.name)
        retry.path.mkdir(exist_ok=True)
        retry.window = {"window": "approved"}
        first = retry.with_window(retry.committed_plan())
        stage = retry.prepare_stage(first)
        if historical:
            del first["checkpoint"]["startRecoveryRun"]
            del first["checkpoint"]["startReconciliationRun"]
            stage["parent"] = mandate.digest(first)
        first_sha = self.put(retry.path / "plan", first)
        stage_sha = self.put(retry.path / "stage", stage)
        for phase, stamp in (("apply", first_sha), ("sign", stage_sha)):
            self.put(retry.path / (phase + ".review"), {"request": {**retry.req, "phase": phase, "digest": stamp}})
        retry_proposal = {**self.claim["plan"], "planSha256": "a" * 64,
                          "observation": store.read(self.out / "result.json")["lastObservation"],
                          "outputDirectory": str(self.home / "retry-book")}
        last = copy.deepcopy(retry_proposal["observation"])
        last["candidates"]["adapter"]["epoch"]["epoch"] = 43
        failed = {**store.read(self.out / "result.json"), "planSha256": retry_proposal["planSha256"],
                  "lastObservation": last}

        def start(op, seq, approved=None):
            self.assertEqual((op, seq), ("start", 69))
            if approved is None:
                return retry_proposal
            adapter = self.folders["adapter"]
            folder = adapter.with_name("43")
            row = self.put(folder / "adapter.json", {**self.journals["adapter"], "epoch": 43})
            self.put(adapter.parent.parent / "current", {"epoch": 43, "journalSha256": row})
            for name in ("runtime-cleanup.json", "broker-denial-cohort-ready.json"):
                self.put(folder / name, {**store.read(adapter / name), "epoch": 43})
            self.put(Path(retry_proposal["outputDirectory"]) / "result.json", failed)
            self.put(retry.path / "book-start", {"operation": "start", "version": 69, "mode": "apply",
                     "returncode": 1, "approved": approved, "result": failed})
            raise mandate.Held("RUNBOOK_HELD")

        with patch.object(retry.books, "call", side_effect=start):
            with self.assertRaisesRegex(mandate.Held, "RUNBOOK_HELD"):
                if historical:
                    # The R-069 executor bound the retry to the parent claim.
                    self.put(self.origin / "start-retry.claim", {"run": retry.path.name, "planSha256": first_sha,
                             "reconciliation": first["checkpoint"]["start.reconciliation"]})
                    retry.books.probe_source = self.origin
                    retry.finish_issued(first, stage, retry.log, retry.books)
                else:
                    retry.finish(first, stage)
        self.stamp = netns.hash_bytes((retry.path / "start.claim").read_bytes())
        self.comp_run = "125"
        self.task = {"pid": INIT["pid"], "status": "STOPPED"}
        self.deletes = []
        self.exit_code = 0
        self.runtime_exit = 0
        self.task_disappears_on_failure = False
        self.shim = self.proc / str(SHIM["pid"])
        self.shim.mkdir()
        self.shim_exe = self.home / "containerd-shim-runc-v2"
        self.shim_exe.touch()
        os.link(self.shim_exe, self.shim / "exe")
        (self.shim / "ns").mkdir()
        os.link(self.views[-1] / "ns" / "mnt", self.shim / "ns" / "mnt")
        ctr = self.home / "ctr"
        ctr.write_bytes(b"fixture ctr")
        self.enterContext(patch.object(netns, "SHIM", self.shim_exe))
        self.enterContext(patch.object(netns, "CTR", ctr))
        address = os.fsencode(netns.CONTAINERD_SOCKET)
        (self.views[2] / "cmdline").write_bytes(b"dockerd\0-H\0fd://\0--containerd=" + address + b"\0")
        (self.shim / "cmdline").write_bytes(b"\0".join([os.fsencode(self.shim_exe), b"-namespace", b"moby", b"-id",
                                                      RESIDUAL_CID.encode(), b"-address", address, b""]))
        self.enterContext(patch.object(netns, "process_ticks", side_effect=lambda pid: {
            101: 1, 102: 2, SHIM["pid"]: SHIM["startTicks"] if self.task else None}[pid]))
        self.alive.side_effect = lambda generation: self.task is None if generation == SHIM else True
        self.enterContext(patch.object(netns, "socket_identity", return_value={"device": 8, "inode": 127}))
        self.south_locked = False

        @contextmanager
        def operation_lock(path, *, empty):
            self.assertTrue(self.held_locks)
            self.assertEqual(path, self.folder.parent.parent / "operation.lock")
            self.assertTrue(empty)
            self.assertFalse(self.south_locked)
            self.south_locked = True
            try:
                yield
            finally:
                self.south_locked = False

        self.enterContext(patch.object(netns, "lock", side_effect=operation_lock))

        def ctr_read(binding, args, **kwargs):
            if binding["path"] != str(ctr):
                return self.command(binding, args, **kwargs)
            self.assertTrue(self.south_locked or self.task is None)
            self.assertEqual(args[:4], netns.ctr_args(netns.CONTAINERD_SOCKET, "moby"))
            if args[4:] == ["containers", "info", RESIDUAL_CID]:
                return json.dumps({"ID": RESIDUAL_CID, "CreatedAt": CONTAINER_CREATED,
                                   "UpdatedAt": CONTAINER_CREATED,
                                   "Spec": {"linux": {"namespaces": [{"type": "pid"}]}},
                                   "Runtime": {"Name": "io.containerd.runc.v2", "Options": self.runtime_options}}).encode()
            self.assertEqual(args[4:], ["tasks", "list"])
            header = "TASK                                                                PID        STATUS    \n"
            others = f"{'f' * 64}    1497900    RUNNING\n"
            target = f"{RESIDUAL_CID}    {self.task['pid']}    {self.task['status']}\n" if self.task else ""
            return (header + others + target).encode()

        self.runtime_options = netns.RUNC_OPTIONS
        self.enterContext(patch.object(netns, "semantic_command", side_effect=ctr_read))

        def delete(argv, **kwargs):
            self.assertTrue(self.held_locks)
            self.assertFalse(self.south_locked)
            self.deletes.append(argv)
            receipt = self.folder / "runtime-cleanup.json"
            if argv[0] == netns.WRAPPER:
                self.assertEqual(argv, [netns.WRAPPER, "--root", RUNTIME_ROOT, "delete", "--force", RESIDUAL_CID])
                self.assertFalse(receipt.exists())
                if self.runtime_exit == 0:
                    self.put(receipt, {"schema": "ouf.semantic-docker-runtime-cleanup.v1", "epoch": 41,
                                       "operation": "delete", "at": int(time.time()), "runcStatusBefore": "absent"})
                return subprocess.CompletedProcess(argv, self.runtime_exit)
            self.assertEqual(argv, [str(ctr), *netns.ctr_args(netns.CONTAINERD_SOCKET, "moby",
                                                             "tasks", "delete", RESIDUAL_CID)])
            self.assertTrue(receipt.is_file())
            if self.exit_code == 0 or self.task_disappears_on_failure:
                self.task = None
                (self.shim / "cmdline").unlink()
            return subprocess.CompletedProcess(argv, self.exit_code)

        self.enterContext(patch.object(netns.subprocess, "run", side_effect=delete))

    def stale_plan(self):
        return self.cutover(run=self.comp_run).execute_phase("plan")

    def stale_apply(self, plan):
        return self.cutover(run=self.comp_run, phase="apply", stamp=plan["digest"]).execute_phase("apply")

    def test_stale_stopped_task_readback_and_next_return(self):
        self.prepare_stale_task()
        returning = self.cutover(direction="return")
        with self.assertRaisesRegex(mandate.Held, "RUNBOOK_RESULT_DRIFT|FAILED_START_RECONCILIATION_REQUIRED|RECOVERY_REVIEW_DRIFT"):
            returning.committed_plan()
        frozen = {path: path.read_bytes() for path in self.folder.iterdir() if path.is_file() and path != self.namespace}
        plan = self.stale_plan()
        self.assertEqual(plan["compensation"]["claimSha256"], self.stamp)
        self.assertEqual(plan["compensation"]["run"], "81002202024")
        self.assertEqual(self.deletes, [])
        result = self.stale_apply(plan)
        self.assertEqual(result["status"], "RECONCILED")
        self.assertEqual(len(self.deletes), 2)
        self.assertIsNone(self.task)
        self.assertEqual({path: path.read_bytes() for path in frozen}, frozen)
        self.assertEqual(self.unmounts, [str(self.namespace)])
        self.assertEqual(store.read(self.folder / "runtime-cleanup.json")["runcStatusBefore"], "absent")
        returning.window = {"window": "approved"}
        committed = returning.with_window(returning.committed_plan())
        stage = returning.prepare_stage(committed)
        self.review_retry(returning, committed, stage)
        self.assertEqual(committed["checkpoint"]["start.reconciliation"], result["digest"])
        with patch.object(returning, "finish_issued", return_value="SUCCESS") as finish:
            self.assertEqual(returning.finish(committed, stage), "SUCCESS")
            self.assertEqual(finish.call_args.args[1], stage)
        self.assertEqual(returning.books.probe_source, self.origin)
        self.assertTrue((self.failure_origin / "start-retry.receipt").exists())
        self.assertEqual(returning.committed_plan()["checkpoint"]["startReconciliationRun"], self.failure_origin.name)

    def test_stale_task_recovery_from_historical_reconciliation_checkpoint(self):
        self.prepare_stale_task(historical=True)
        plan = self.stale_plan()
        receipt = store.read(self.origin / "start.reconciliation")
        self.assertEqual(plan["compensation"]["namespaceReconciliationSha256"], mandate.digest(receipt))
        self.assertEqual(plan["compensation"]["taskRecovery"]["effect"], pipeline.STALE_TASK_RECOVERY_EFFECT)
        self.assertEqual(self.stale_apply(plan)["status"], "RECONCILED")
        self.assertIsNone(self.task)

    def test_stale_task_revalidates_plan_before_delete(self):
        self.prepare_stale_task()
        plan = self.stale_plan()
        for key, value in (("status", "RUNNING"), ("pid", INIT["pid"] + 1)):
            with self.subTest(key=key):
                original = self.task[key]
                self.task[key] = value
                with self.assertRaisesRegex(mandate.Held, "R3_TASK_NOT_EXPECTED_STOPPED"):
                    self.stale_apply(plan)
                self.task[key] = original
        for path, match in ((self.folder / netns.RECEIPT, "R3_NETNS"),
                            (self.folder / "runtime-cleanup.json", "R3_TASK_RUNTIME_CLEANUP_EXISTS"),
                            (self.boot, "R3_NETNS_CID_BOOT_EPOCH_DRIFT")):
            with self.subTest(path=path):
                original = path.read_bytes() if path.exists() else None
                if path.name == netns.RECEIPT:
                    path.unlink()
                else:
                    path.write_bytes(b"00000000-0000-0000-0000-000000000001")
                with self.assertRaisesRegex(mandate.Held, match):
                    self.stale_apply(plan)
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)
        live_shim = self.alive.side_effect
        self.alive.side_effect = lambda generation: live_shim(generation) if generation == SHIM else False
        with self.assertRaisesRegex(mandate.Held, "R3_NETNS_GENERATION_LIVE"):
            self.stale_apply(plan)
        self.alive.side_effect = live_shim
        with patch.object(netns, "runtime_absent", wraps=self.probe_runtime), \
                patch.object(netns.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(mandate.Held, "R3_NETNS_RUNTIME_ABSENCE_UNPROVEN"):
                self.stale_apply(plan)
        duplicate = self.proc / "10000" / "cmdline"
        duplicate.parent.mkdir()
        duplicate.write_bytes((self.shim / "cmdline").read_bytes())
        with self.assertRaisesRegex(mandate.Held, "R3_TASK_SHIM_DRIFT"):
            self.stale_apply(plan)
        duplicate.unlink()
        self.runtime_options = {**self.runtime_options, "value": "changed"}
        with self.assertRaisesRegex(mandate.Held, "R3_TASK_RUNTIME_BINDING_DRIFT"):
            self.stale_apply(plan)
        self.assertEqual(self.deletes, [])

    def test_uncertain_stale_task_delete_keeps_the_claim_and_blocks_return(self):
        self.prepare_stale_task()
        self.exit_code = 1
        self.task_disappears_on_failure = True
        plan = self.stale_plan()
        with self.assertRaisesRegex(mandate.Held, "R3_TASK_NOT_EXPECTED_STOPPED"):
            self.stale_apply(plan)
        self.task = {"pid": INIT["pid"], "status": "STOPPED"}
        (self.shim / "cmdline").write_bytes(b"\0".join([
            os.fsencode(self.shim_exe), b"-namespace", b"moby", b"-id", RESIDUAL_CID.encode(),
            b"-address", os.fsencode(netns.CONTAINERD_SOCKET), b""]))
        self.comp_run = "126"
        with self.assertRaisesRegex(mandate.Held, "FAILED_START_RECOVERY_ALREADY_CLAIMED"):
            self.stale_plan()
        with self.assertRaisesRegex(mandate.Held, "RUNBOOK_RESULT_DRIFT|FAILED_START_RECONCILIATION_REQUIRED|RECOVERY_REVIEW_DRIFT"):
            self.cutover(direction="return").committed_plan()
        self.assertFalse((self.failure_origin / "start.reconciliation").exists())
        self.assertEqual(len(self.deletes), 2)

    def test_proven_failures_allow_new_approved_plans(self):
        self.prepare_stale_task()
        self.runtime_exit = 1
        plan = self.stale_plan()
        with self.assertRaisesRegex(mandate.Held, "R3_RUNTIME_DELETE_NO_EFFECT"):
            self.stale_apply(plan)
        self.assertEqual(len(self.deletes), 1)
        self.assertFalse((self.folder / "runtime-cleanup.json").exists())

        self.comp_run = "127"
        self.runtime_exit, self.exit_code = 0, 1
        plan = self.stale_plan()
        with self.assertRaisesRegex(mandate.Held, "R3_TASK_DELETE_PENDING"):
            self.stale_apply(plan)
        receipt = self.folder / "runtime-cleanup.json"
        frozen = receipt.read_bytes()
        self.assertEqual(len(self.deletes), 3)

        self.comp_run = "128"
        verified = store.read(receipt)
        self.put(receipt, {**verified, "at": verified["at"] + 1})
        with self.assertRaisesRegex(mandate.Held, "R3_TASK_RUNTIME_CLEANUP_DRIFT"):
            self.stale_plan()
        receipt.write_bytes(frozen)
        self.exit_code = 0
        plan = self.stale_plan()
        recovery = plan["compensation"]["taskRecovery"]
        self.assertEqual(recovery["runtimeCleanup"]["runtimeCleanupSha256"], netns.hash_bytes(frozen))
        self.assertEqual(self.stale_apply(plan)["status"], "RECONCILED")
        self.assertEqual(len(self.deletes), 4)
        self.assertEqual(receipt.read_bytes(), frozen)
        returning = self.cutover(direction="return")
        self.assertTrue(returning.committed_plan()["checkpoint"]["start.reconciliation"])

    def test_task_phase_one_effect_before_executor_receipt(self):
        from interruption_sweep import ProcessLost

        self.prepare_stale_task()
        plan = self.stale_plan()
        save = pipeline.save

        def lose_after_runtime_delete(path, row, **kw):
            if path.name.endswith(".runtime-cleanup"):
                raise ProcessLost()
            return save(path, row, **kw)

        with patch.object(pipeline, "save", side_effect=lose_after_runtime_delete), self.assertRaises(ProcessLost):
            self.stale_apply(plan)
        self.assertEqual(len(self.deletes), 1)
        self.comp_run = "129"
        resumed = self.stale_plan()
        self.assertIsNotNone(resumed["compensation"]["taskRecovery"]["runtimeCleanup"])
        self.assertEqual(self.stale_apply(resumed)["status"], "RECONCILED")
        self.assertEqual(len(self.deletes), 2)

    def test_task_phase_two_effect_before_executor_receipt(self):
        from interruption_sweep import ProcessLost

        self.prepare_stale_task()
        plan = self.stale_plan()
        save = store.save

        def lose_after_task_delete(path, row, **kw):
            if path.name == pipeline.STALE_TASK_RECOVERY_EFFECT + ".receipt":
                raise ProcessLost()
            return save(path, row, **kw)

        with patch.object(store, "save", side_effect=lose_after_task_delete), self.assertRaises(ProcessLost):
            self.stale_apply(plan)
        self.assertEqual(len(self.deletes), 2)
        self.comp_run = "129"
        resumed = self.stale_plan()
        self.assertTrue(resumed["compensation"]["taskRecovery"]["taskDeleted"])
        self.assertEqual(self.stale_apply(resumed)["status"], "RECONCILED")
        self.assertEqual(len(self.deletes), 2)

    def test_window_expiring_after_phase_one_records_the_receipt_before_held(self):
        self.prepare_stale_task()
        plan = self.stale_plan()
        apply = self.cutover(run=self.comp_run, phase="apply", stamp=plan["digest"])
        original = type(apply).check_window

        def expiring(executor):
            if self.deletes:
                raise mandate.Held("R3_WINDOW_EXPIRED")
            return original(executor)

        with patch.object(type(apply), "check_window", expiring):
            with self.assertRaisesRegex(mandate.Held, "R3_TASK_DELETE_PENDING"):
                apply.execute_phase("apply")
        self.assertEqual(len(self.deletes), 1)
        self.assertTrue((self.folder / "runtime-cleanup.json").exists())
        name = plan["compensation"]["taskRecovery"]["effect"]
        readback = store.read(self.failure_origin / (name + ".readback"))
        self.assertEqual(readback["reason"], "R3_TASK_DELETE_PENDING")
        self.assertIsNotNone(readback["runtimeCleanup"])

    def test_window_closing_before_ctr_starts_records_the_pending_phase_two(self):
        self.prepare_stale_task()
        plan = self.stale_plan()
        apply = self.cutover(run=self.comp_run, phase="apply", stamp=plan["digest"])
        original = netns.delete_task

        def closed(*args):
            raise mandate.Held("R3_TASK_DELETE_WINDOW_CLOSED")

        with patch.object(netns, "delete_task", closed):
            with self.assertRaisesRegex(mandate.Held, "R3_TASK_DELETE_PENDING"):
                apply.execute_phase("apply")
        self.assertIs(netns.delete_task, original)
        self.assertEqual(len(self.deletes), 1)
        name = plan["compensation"]["taskRecovery"]["effect"]
        readback = store.read(self.failure_origin / (name + ".readback"))
        self.assertEqual(readback["reason"], "R3_TASK_DELETE_PENDING")
        self.assertIsNotNone(readback["runtimeCleanup"])


class NativeNamespaceRecovery(unittest.TestCase):
    def test_native_workflow_enables_nsfs_check_under_sudo(self):
        workflow = (v52.ROOT / ".github/workflows/privileged-executor-native.yml").read_text(encoding="utf-8")
        self.assertRegex(workflow, r"sudo env [^\n]*\bOUF_R3_NETNS_NATIVE=1\s")

    @unittest.skipUnless(os.getenv("OUF_R3_NETNS_NATIVE") == "1", "Linux nsfs opt-in")
    def test_native_unmount_accepted_by_v52(self):
        self.assertEqual(sys.platform, "linux")
        # Isolate the network namespace. The recovery must share the installed
        # daemons' mount namespace, so give the test mount a private target.
        subprocess.run(["unshare", "--net",
                        sys.executable, "-B", "-c",
                        "from test_privileged_executor_start_recovery import native_namespace; native_namespace()"],
                       env={**os.environ, "PYTHONPATH": str(Path(__file__).parent)}, check=True, timeout=30)

    @unittest.skipUnless(os.getenv("OUF_R3_NETNS_NATIVE") == "1", "Linux containerd opt-in")
    def test_native_stale_task_delete_calls_wrapper_and_allows_create(self):
        self.assertEqual(sys.platform, "linux")
        self.assertEqual(os.geteuid(), 0)
        ctr, runc = (Path(shutil.which(name)).resolve(strict=True) for name in ("ctr", "runc"))
        ctr_binding = {"path": str(ctr), "sha256": netns.hash_bytes(ctr.read_bytes())}
        socket = netns.CONTAINERD_SOCKET
        namespace, cid = "ouf-r3-test-" + uuid4().hex, v52.CID
        fixture = self.runtime_fixture(namespace, runc)
        wrapper = fixture.pin(fixture.root / "ouf-semantic-admitted-v2")

        def cli(*args, check=True):
            result = subprocess.run([str(ctr), *netns.ctr_args(socket, namespace, *args)],
                                    capture_output=True, timeout=25)
            if check:
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            return result

        def stopped():
            end = time.monotonic() + 10
            while time.monotonic() < end:
                task = netns.listed_task(cli("tasks", "list").stdout, cid)
                if task and task["status"] == "STOPPED":
                    return task
                time.sleep(0.1)
            self.fail("native task did not reach STOPPED")

        rootfs = fixture.root / "rootfs"
        program = Path("/usr/bin/sleep")
        ldd = subprocess.check_output(["/usr/bin/ldd", str(program)], timeout=5)
        for path in [program, *(Path(os.fsdecode(value)) for value in re.findall(rb"(/[^\s]+) \(", ldd))]:
            target = rootfs / path.relative_to("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            target.chmod(0o755)
        cli("namespaces", "create", namespace)
        try:
            cli("run", "--detach", "--rootfs", "--runtime", "io.containerd.runc.v2",
                "--runc-binary", wrapper["path"], str(rootfs), cid, str(program), "3")
            task = stopped()
            shim, = netns.shim_inventory(cid)
            pid = int(shim[0].name)
            generation = {"pid": pid, "startTicks": netns.process_ticks(pid)}
            self.assertIsInstance(generation["startTicks"], int)
            self.assertGreater(task["pid"], 1)
            row, folder = fixture.row(), fixture.folder()
            self.assertEqual(row["generation"]["pid"], task["pid"])
            runtime_root = row["runtimeRoot"]
            subprocess.run([str(runc), "--root", runtime_root, "delete", "--force", cid], check=True, timeout=10)
            netns.runtime_absent({**fixture.pin(runc), "root": runtime_root}, [cid])
            self.assertEqual(stopped(), task)
            self.assertTrue(netns.generation_dead(row["generation"]))

            # Seed the rolled-back epoch after external runc reaping. The
            # namespace receipt describes a real nsfs mount and unmount.
            failed = {**row, "state": "FAILED", "driverHash": None,
                      "generation": None, "failure": "TWO_PHASE_BROKER_DENIED"}
            seed_failed_nsfs(fixture, folder, failed, row["generation"])
            fixture.r.publish_epoch(folder.parent.parent, row, failed, fixture.e)
            receipt = folder / "runtime-cleanup.json"
            bare = subprocess.run([wrapper["path"], "--root", runtime_root, "delete", cid],
                                  capture_output=True, timeout=15)
            self.assertEqual(bare.returncode, 1)
            self.assertIn(b"RUNTIME_DELETE_DENIED", bare.stderr)
            self.assertFalse(receipt.exists())

            self.assertEqual(netns.force_runtime_delete(wrapper, runtime_root, cid, time.monotonic() + 20), 0)
            cleanup = fixture.r.cleanup_receipt(folder, failed, None)
            self.assertEqual(cleanup["runcStatusBefore"], "absent")
            forwarded = subprocess.run([wrapper["path"], "--root", runtime_root, "delete", cid],
                                       capture_output=True, timeout=15)
            self.assertEqual(forwarded.returncode, 1)
            self.assertIn(b"container does not exist", forwarded.stderr)
            self.assertNotIn(b"SEMANTIC_DOCKER_RUNTIME", forwarded.stderr)
            self.assertEqual(stopped(), task)
            self.assertFalse(netns.generation_dead(generation))
            self.assertEqual(fixture.row(), failed)
            self.assertEqual(netns.delete_task(ctr_binding, socket, namespace, cid, time.monotonic() + 20), 0)
            self.assertIsNone(netns.listed_task(cli("tasks", "list").stdout, cid))
            end = time.monotonic() + 5
            while not netns.generation_dead(generation) and time.monotonic() < end:
                time.sleep(0.05)
            self.assertTrue(netns.generation_dead(generation))
            self.assertEqual(netns.shim_inventory(cid), [])
            self.assertEqual(fixture.r.cleanup_receipt(folder, failed, None), cleanup)
            netns.runtime_absent({**fixture.pin(runc), "root": runtime_root}, [cid])
            cli("tasks", "start", "--detach", cid)
            self.assertEqual(fixture.row()["epoch"], failed["epoch"] + 1)
            self.assertEqual(fixture.row()["state"], "STARTED")
            self.assertGreater(stopped()["pid"], 1)
        finally:
            cli("tasks", "delete", "--force", cid, check=False)
            cli("containers", "delete", cid, check=False)
            cli("namespaces", "remove", namespace, check=False)

    def runtime_fixture(self, namespace, runc):
        from tools.semantic_provider_r3.install_common import wrapper_bytes

        # Reuse signed fixture authorization. The deployed OCI runtime and
        # epoch reader run byte-for-byte; only the VPS collaborators for
        # admission and lease revocation are fixture inputs.
        fixture = v52.NativeEpochs()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root = fixture.root
        sources = {path: (ROOT / path).read_bytes() for path in (RUNTIME, EPOCHS)}
        mapping = {path: path for path in sources}
        emitted = sources_v19(sources_v16(sources, mapping), mapping)
        for path, raw in emitted.items():
            target = root / "source" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            fixture.write(target, raw)
        fixture.source = root / "source" / RUNTIME
        fixture.r = v52.load(fixture.source, "native_composed_v52")
        fixture.configuration = root / "runtime-configuration.json"
        auth = root / "source/tools/semantic_provider_operation/authorization.py"
        driver = root / "source/scripts/semantic-provider-preexec-hook-v2.py"
        driver.parent.mkdir()
        fixture.write(auth, fixture.auth_module.read_bytes())
        fixture.write(driver, NATIVE_DRIVER.encode())
        fixture.write(fixture.broker, (f"REPO = {str(ROOT)!r}\n" + NATIVE_ADMISSION).encode())
        cfg = fixture.cfg
        cfg.update(sourceHash=v52.sha(emitted[RUNTIME]), runtimePath=str(runc),
                   runtimeSha256=fixture.pin(runc)["sha256"], runtimeStateRoot="/run",
                   authorizationModule=fixture.pin(auth), epochsModule=fixture.pin(root / "source" / EPOCHS),
                   driverPath=str(driver), driverSha256=fixture.pin(driver)["sha256"],
                   admissionSha256=fixture.pin(fixture.broker)["sha256"])
        for cid, binding in fixture.admissions.items():
            fixture.write(binding["path"], v52.encoded({"sourceRoot": str(root / "source"), "sourceHashes": {
                path.relative_to(root / "source").as_posix(): fixture.pin(path)["sha256"]
                for path in (auth, root / "source" / EPOCHS, driver)}}))
            binding.update(fixture.pin(Path(binding["path"])))
            cfg["candidates"][cid]["bundleParents"] = [f"/run/containerd/io.containerd.runtime.v2.task/{namespace}"]
        fixture.write(fixture.configuration, v52.encoded(cfg))
        fixture.authorize()
        _, fixture.e = fixture.r.operation_modules(cfg)
        fixture.write(root / "ouf-semantic-admitted-v2", wrapper_bytes(fixture.python, root), mode=0o755)
        return fixture


NATIVE_ADMISSION = """\
import argparse
import json
from pathlib import Path
import sys
from types import SimpleNamespace

def load_sources(path):
    return Path(path), None

def execute(path, _):
    sys.path.insert(0, REPO)
    from tools.semantic_provider_admission_v2 import broker_v2
    sys.modules['tools.semantic_provider_admission_v2.driver_v7'] = SimpleNamespace(
        broker=broker_v2, validate=json.loads)
    return SimpleNamespace(validate=json.loads)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for arg in ('configuration', 'container-id', 'bundle', 'runtime-root', 'epoch', 'mode'):
        parser.add_argument('--' + arg, required=True)
    args = parser.parse_args()
    assert args.mode in ('authorize-create', 'record-created', 'cohort-ready', 'prepare', 'cleanup')
    if args.mode == 'prepare':
        admission = json.loads(Path(args.configuration).read_bytes())
        runtime = json.loads(Path(__file__).with_name('runtime-configuration.json').read_bytes())
        stable = runtime['admissionConfigurations'][args.container_id]
        folder = Path(args.bundle).parent
        row = json.loads((folder / 'adapter.json').read_bytes())
        grant = {**admission, 'operation': {**runtime['operation'], 'opensslBinding': runtime['opensslBinding']},
                 'operationBinding': {'containerId': args.container_id, 'epoch': int(args.epoch),
                                      'authorizationSha256': row['authorizationSha256'],
                                      'configurationHash': stable['sha256']},
                 'profile': {'containerId': args.container_id, 'bundlePath': args.bundle,
                             'bundleHash': row['bundleHash']},
                 'runtimeBinding': {'path': runtime['runtimePath'], 'sha256': runtime['runtimeSha256'],
                                    'root': args.runtime_root}}
        (folder / 'driver.json').write_text(json.dumps(grant))
"""

NATIVE_DRIVER = """\
import argparse
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--configuration', type=Path, required=True)
parser.add_argument('--mode', choices=('hook', 'start', 'rollback'), required=True)
args = parser.parse_args()
if args.mode == 'start':
    grant = json.loads(args.configuration.read_bytes())
    runtime = grant['runtimeBinding']
    subprocess.run([runtime['path'], '--root', runtime['root'], 'start', grant['profile']['containerId']],
                   check=True)
"""


def seed_failed_nsfs(fixture, folder, failed, generation):
    target = folder / "netns"
    target.touch(mode=0o600)
    inode = Path("/proc/self/ns/net").stat().st_ino
    subprocess.run(["mount", "--bind", "/proc/self/ns/net", str(target)], check=True, timeout=5)
    try:
        proof = netns.mount_proof(target, inode)
    finally:
        subprocess.run(["umount", str(target)], check=True, timeout=5)
    fixture.write(folder / "runtime-netns-cleanup.json",
                  v52.encoded(netns.cleanup_record(proof, int(time.time()), failed["epoch"])))
    fixture.write(folder / "admission.json", v52.encoded({
        "schema": "ouf.semantic-admission-journal.v1", "state": "PROTECTED", "driverHash": "d" * 64,
        "configurationHash": failed["configurationHash"], "namespaceOwned": True, "namespaceInode": inode,
        "transactionId": "a" * 64, "containerGeneration": {**generation, "namespaceInode": inode}}))


def native_namespace():
    if os.geteuid() != 0:
        raise RuntimeError("native nsfs qualification requires root")
    mount = Path(shutil.which("mount")).resolve()
    umount = Path(shutil.which("umount")).resolve()
    systemctl = Path(shutil.which("systemctl")).resolve()
    with tempfile.TemporaryDirectory(dir="/root") as tmp:
        folder = Path(tmp) / "41"
        folder.mkdir(mode=0o700)
        namespace = folder / "netns"
        namespace.touch(mode=0o600)
        runtime = v52.PortableContracts().runtime()
        inode = Path("/proc/self/ns/net").stat().st_ino
        runtime_root = Path(RUNTIME_ROOT)
        admission = {"schema": "ouf.semantic-admission-journal.v1", "state": "PROTECTED",
                     "driverHash": "d" * 64, "configurationHash": "c" * 64, "namespaceOwned": True,
                     "namespaceInode": inode, "transactionId": "a" * 64,
                     "containerGeneration": {"pid": 42, "startTicks": 1, "namespaceInode": inode}}
        store.save(folder / "admission.json", admission)
        store.save(folder / "driver.json", {})
        store.save(folder / "preexec.json", {"state": "ROLLED_BACK"})
        operation_lock = folder / "operation.lock"
        operation_lock.touch(mode=0o600)
        record = {"state": "FAILED", "driverHash": None, "runtimeRoot": str(runtime_root), "epoch": 41}
        subprocess.run([str(mount), "--bind", "/proc/self/ns/net", str(namespace)], check=True)
        try:
            proof = netns.mount_proof(namespace, inode)
            binding = {"path": str(umount), "sha256": netns.hash_bytes(umount.read_bytes())}
            service = {"path": str(systemctl), "sha256": netns.hash_bytes(systemctl.read_bytes())}
            broker = v52.grant_fixture.d.broker
            with netns.lock(operation_lock, empty=True):
                receipt = netns.unmount(namespace, {"umount": binding, "mount": proof, "systemctl": service, "epoch": record["epoch"]},
                                        time.monotonic() + 10)
            if store.read(folder / netns.RECEIPT) != receipt or not namespace.is_file():
                raise AssertionError("native cleanup must persist the receipt and retain the target file")
            with patch.object(runtime, "driver_validator", return_value=(SimpleNamespace(broker=broker), {})):
                runtime.failed_namespace_cleanup({}, "b" * 64, runtime_root, folder, record)
        finally:
            if netns.mount_proof(namespace, inode) is not None:
                subprocess.run([str(umount), str(namespace)], check=True)
