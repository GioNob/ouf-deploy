"""Bind the reviewed A2 entrypoint to the D-107 disposable host."""

from contextlib import ExitStack, contextmanager, redirect_stdout
from http.client import HTTPConnection
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from tools.semantic_provider_r3 import operate
from tools.semantic_provider_routes import custody as C, routes as R


REPO = Path(__file__).resolve().parents[1]


class AliasLauncher:
    def __init__(self, case):
        self.case = case
        self.root = case.root / "alias"
        self.root.mkdir(mode=0o700)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        C.write_once(self.root / "lock", b"")
        entry = REPO / "scripts/ouf-a2-executor"
        source = entry.read_text(encoding="utf-8")
        binding = 'ROOT = Path("/opt/ouf-a2")'
        case.assertEqual(source.count(binding), 1)
        self.entry = compile(source.replace(binding, f"ROOT = Path({str(self.root)!r})"), str(entry), "exec")
        self.commit = (case.alias_source / ".git/HEAD").read_text(encoding="ascii").strip()
        case.assertRegex(self.commit, r"^[0-9a-f]{40}$")
        self.return_run = "2"
        self.environment = {"name": "d107-fixture", "id": 1}
        self.runner = "d107-fixture"
        self.cids = {"adapter": case.adapter, "southbound": case.old_southbound}
        self.tables = {role: {"tableName": "d107_" + role} for role in self.cids}
        self.epochs = {role: [] for role in self.cids}
        self.books = {}
        self.operate_outputs = {}
        runbooks = {}
        for version in range(36, 41):
            bindings = [("start", "r3-operate.sh"), ("stop", "r3-operate.sh"), ("probe", "c-probe.sh"),
                        ("issue", f"r3-issue-v{version}.sh"), ("upgrade", f"r3-upgrade-v{version}.sh")]
            for op, filename in bindings:
                path = self.root / f"{op}-{version}"
                raw = (REPO / "ops/vps" / filename).read_bytes()
                pin, = re.findall(rb"^C=([0-9a-f]{40})$", raw, re.M)
                C.write_once(path, raw)
                runbooks[path.name] = {"path": str(path), "sha256": R.sha(raw), "sourceCommit": pin.decode()}
                self.books[path] = (op, version)
        self.install = case.install
        self.lease = case.closure.journal
        self.status = self.root / "supervisor-status.json"
        self.profile = case.alias_cfg | {
            "commit": self.commit, "repository": "fixture/deploy", "repositoryId": 1,
            "runner": self.runner, "branch": "d107-fixture", "environment": self.environment["name"],
            "environmentId": self.environment["id"], "reviewerIds": [1],
            "installRoot": str(self.install), "leaseJournal": str(self.lease),
            "roleCids": list(self.cids.values()), "roleTables": [row["tableName"] for row in self.tables.values()],
            "runbooks": runbooks, "probe": dict.fromkeys(("C_R3_INPUTS", "C_R3_INPUTS_SHA256",
                "C_INSTALLATION_PROFILE", "C_INSTALLATION_PROFILE_SHA256"), "fixture"),
        }
        C.write_once(self.root / "profile.json", R.canonical(self.profile))
        self.seed_completed_forward()
        self.supervisor(36, case.original)
        self.set_active(True)

    def seed_completed_forward(self):
        from mandate import digest
        from store import save

        baseline = self.state / "100"
        baseline.mkdir(mode=0o700)
        plan = {"successorImage": {"ci": {"imageId": self.case.original["image"]},
                                  "migrations": self.case.migration_manifest[:1]}}
        archive = {"head": 36, "pointers": {"forward": {"run": baseline.name, "plan": digest(plan)},
                                            "forward-stage": {"run": baseline.name}}}
        save(baseline / "plan", plan)
        save(baseline / "stage", {"cid": self.case.old_semantic, "profile": self.case.original})
        save(baseline / "closed-forward", archive)
        save(self.state / "completed-forward", {"run": baseline.name, "archive": digest(archive)})

    def supervisor(self, version, profile):
        path = self.install / "versions" / str(version) / "supervisor" / "configuration.json"
        path.parent.mkdir(mode=0o700, parents=True)
        commands = {"socket": self.case.socket}
        for name in ("docker", "ip", "nsenter"):
            binary = Path(shutil.which(name)).resolve(strict=True)
            commands[name] = {"path": str(binary), "sha256": R.sha(binary.read_bytes())}
        C.write_once(path, R.canonical({"coordinator": {"journalPath": str(self.lease), "nftBinding": "fixture"},
            "statusPath": str(self.status), "semanticIngress": {"profile": profile, "commands": commands,
                                                                "table": self.tables["adapter"]["tableName"]}}))
        self.active_profile = profile

    def set_active(self, active):
        from store import read, save
        save(self.status, {"state": "ACTIVE" if active else "WAITING"}, replace=True)
        save(self.lease, read(self.lease) | {"state": "LEASE_READY" if active else "QUIESCED",
                                          "leaseAuthorized": active, "startAuthorized": active}, replace=True)

    @contextmanager
    def verified(self, sup, profile, cid, version):
        from mandate import check_r3_window
        from pipeline import semantic_observe
        from store import read
        case = self.case
        case.assertEqual(case.chain.count, version)
        case.assertTrue(sup["semanticIngress"]["profile"] == profile, "installed alias profile drift")
        case.assertEqual(read(self.status)["state"], "ACTIVE")
        case.assertTrue(read(self.lease)["leaseAuthorized"])
        case.assertTrue(all(case.engine.inspect(role_cid)["State"]["Running"] for role_cid in self.cids.values()))
        epoch, _ = semantic_observe(profile, sup["semanticIngress"]["commands"])
        case.assertEqual(epoch["containerId"], cid)
        yield time.monotonic() + check_r3_window()

    def observe_r3(self, args, *, output_exists=False, deadline=None):
        case = self.case
        case.check_window()
        candidates = {}
        for role, cid in self.cids.items():
            case.assertEqual(case.chain.payload["roles"][role]["containerId"], cid)
            frame = case.engine.inspect(cid)
            state = frame["State"]
            generations = self.epochs[role]
            if state["Running"] and state["StartedAt"] not in generations:
                generations.append(state["StartedAt"])
            frame_state = {key: state[key] for key in ("Status", "Running", "Pid")}
            frame_state["RestartPolicy"] = frame["HostConfig"]["RestartPolicy"]["Name"]
            candidates[role] = {"cid": cid, "docker": frame_state, "epoch": {
                "epoch": len(generations), "live": state["Running"],
                "state": "STARTED" if state["Running"] else "DELETED",
            } if generations else None}
        active = all(row["docker"]["Running"] for row in candidates.values())
        return {"candidates": candidates, "tables": {role: row | {"inet": active, "bridge": active}
                 for role, row in self.tables.items()}, "lease": {
                     "state": "LEASE_READY" if active else "QUIESCED", "leaseAuthorized": active},
                "authorization": {"sequence": case.chain.count, "sha256": case.chain.digest,
                                  "decision": "OPERATE"},
                "configurationSha256": case.closure.observed["r3-configuration-sha256"],
                "supervisor": {"state": "ACTIVE" if active else "WAITING",
                    "authorizationSequence": case.chain.count,
                    "unit": {"ActiveState": "active", "SubState": "running"},
                    "epochs": {role: len(generations) for role, generations in self.epochs.items()}}}

    def invoke_book(self, books, path, argv, env, approved):
        from mandate import digest
        from runbooks import SUCCESS
        from store import read

        op, version = self.books[path]
        case = self.case
        chain = case.chain
        case.check_window()
        if op in ("start", "stop"):
            case.assertEqual(env["AZIONE"], op)
            case.assertEqual(version, chain.count)
            key = books.home, op, version
            # Each plan gets its own output. Apply uses the path sealed by that plan.
            if not approved:
                self.operate_outputs[key] = books.home / f"{op}-r3-{uuid4().hex}"
            args = SimpleNamespace(action=op, role=None, install_root=str(self.install),
                output_directory=str(self.operate_outputs[key]), timeout_seconds=55,
                wrapper=str(case.closure.wrapper), wrapper_sha256=case.closure.observed["r3-wrapper-sha256"],
                docker=C.DOCKER, docker_sha256=C.DOCKER_SHA, docker_socket=C.DOCKER_SOCKET,
                systemctl="fixture", systemctl_sha256=None, nft="fixture", nft_sha256=None,
                plan_sha256=approved)
            observed = self.observe_r3(args)
            row = operate.proposal(args, observed)
            row["lastObservation"] = observed
            if approved:
                plan = dict(row)
                del plan["lastObservation"]
                with operate.I.module_scope():
                    operate.apply(args, plan, row)
                self.set_active(op == "start")
        elif op == "issue":
            if not approved:
                plan = read(books.home / "plan")
                case.assertEqual(version, chain.count + 1)
                if plan["old"] == plan["source"]:
                    cid = read(books.home / "create.receipt")["result"]
                    profile = case.semantic.allocated_profile(plan, cid)
                else:
                    cid, profile = plan["old"], plan["original"]
                self.selection = case.prepare_r3(case.old_southbound, case.old_routes, peer=cid)
                self.target = profile
                head = chain.digest
                payload = dict(self.selection[-1], sequence=version, decision="OPERATE", supersedes=head)
                self.issue = {"previousHead": {"sequence": version - 1, "sha256": head}, "payload": payload,
                              "payloadSha256": R.sha(R.canonical(payload)), "privateKeysRead": 0,
                              "compositionInputHashes": {"semanticProfile": digest(profile)}}
                self.issue["planSha256"] = digest(self.issue)
            row = dict(self.issue)
            if approved:
                case.assertEqual(approved, row["planSha256"])
                case.sign_r3(self.selection)
                case.assertEqual(chain.digest, row["payloadSha256"])
                row.update(sequence=version, signaturesIssued=1, decision="OPERATE")
        elif op == "upgrade":
            row = {"versionBefore": version - 1, "versionAfter": version,
                   "authorization": {"sha256": chain.digest},
                   "compositionInputHashes": self.issue["compositionInputHashes"]}
            row["planSha256"] = digest(row)
            if approved:
                case.assertEqual(approved, row["planSha256"])
                case.publish_r3(self.selection)
                self.supervisor(version, self.target)
        else:
            cid = case.engine.inspect(self.active_profile["containerName"])["Id"]
            row = {"observation": {"semantic": {"containerId": cid},
                                   "r3": {"authorization": {"sequence": version}}}, "secretsRead": 0}
            row["planSha256"] = digest(row)
            if approved:
                case.assertEqual(approved, row["planSha256"])
                case.engine.process(cid, self.active_profile, "APPLICATION_RUNNING")
        row["status"] = SUCCESS[op] if approved else "PLAN_READY"
        return SimpleNamespace(returncode=0, stdout=R.canonical(row))

    def github(self, request, approvals):
        from mandate import WORKFLOW

        repo = {"id": self.profile["repositoryId"]}
        path = "/actions/runs/" + request["run"]
        return {
            path: {"id": request["run"], "run_attempt": 1, "event": "workflow_dispatch", "status": "in_progress",
                   "path": WORKFLOW, "head_sha": self.commit, "head_branch": self.profile["branch"],
                   "repository": repo, "head_repository": repo},
            path + "/attempts/1/jobs?per_page=100": {"jobs": [{"status": "in_progress", "runner_name": self.runner,
                "name": request["phase"] + " " + request["digest"]}]},
            "/branches/" + self.profile["branch"]: {"protected": True, "commit": {"sha": self.commit}},
            "/environments/" + self.environment["name"]: self.environment | {"protection_rules": [
                {"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": {"id": 1}}]}]},
            path + "/approvals": [{"state": "approved", "user": {"id": 1, "type": "User"},
                                    "environments": [self.environment]}] * approvals,
        }.__getitem__

    def run(self, direction, *, plan_only=False):
        import mandate
        import pipeline
        import runbooks
        import semantic_identity_v25
        from store import read

        case = self.case
        run = "1" if direction == "forward" else self.return_run
        req = {"commit": self.commit, "run": run, "attempt": "1", "direction": direction, "queue": "empty",
               "release": "next"}
        digest = mandate.intent(req)
        phases = ("plan", "apply", "migrate", "sign") if direction == "forward" else ("plan", "apply", "sign")

        class FixtureHealth(HTTPConnection):
            def request(self, method, url, *args, **kwargs):
                case.assertEqual(url, "/actuator/health/readiness")
                return super().request(method, "/ready", *args, **kwargs)

            def connect(self):
                gateway = case.engine.inspect(case.gateway_cid)
                with case.container_network(gateway["State"]["Pid"]):
                    super().connect()

        # Replace only the connection factory in the launcher's HTTP namespace.
        fixture_http = SimpleNamespace(**vars(pipeline.http))
        fixture_http.client = SimpleNamespace(**vars(pipeline.http.client))
        fixture_http.client.HTTPConnection = FixtureHealth

        def renew(books, *, required=True):
            lease = read(self.lease)
            case.assertEqual((lease["state"], lease["leaseAuthorized"]), ("LEASE_READY", True))

        def invoke(books, *args, deadline=None):
            return self.invoke_book(books, *args)

        def closed_tables(binding, argv):
            case.assertEqual((binding, argv), ("fixture", ["-j", "list", "tables"]))
            return b'{"nftables":[]}'

        cwd, umask = Path.cwd(), os.umask(0o077)
        try:
            with ExitStack() as host:
                overrides = (
                    (pipeline, "http", fixture_http), (pipeline, "D107_QUOTA_ROOT", case.quota_root),
                    (pipeline, "verified", self.verified), (pipeline.Queue, "snapshot", lambda *_a, **_kw: []),
                    (runbooks, "issued_probe_inputs", lambda *_a: {"C_R3_INPUTS": "fixture"}),
                    (runbooks.Books, "invoke", invoke), (runbooks.Books, "wait_renewal", renew),
                    (semantic_identity_v25, "semantic_command", closed_tables),
                    (operate, "observe", self.observe_r3),
                    (operate.VR, "plan", lambda *_a: {}), (operate.VR, "apply", lambda *_a: None),
                )
                for module, name, value in overrides:
                    host.enter_context(patch.object(module, name, value))
                host.enter_context(patch.dict(operate.I.ENV, DOCKER_API_VERSION="1.44"))
                for index, phase in enumerate(phases):
                    request = req | {"phase": phase, "digest": digest}
                    receipt = self.invoke(request, self.github(request, index))
                    digest = receipt["digest"]
                    os.chdir(cwd)
                    if plan_only:
                        return receipt
                    if phase == "apply" and direction == "forward":
                        case.assertEqual(receipt["pending"], case.migration_rows[1:])
        finally:
            os.chdir(cwd)
            os.umask(umask)
            # Clean up a CREATE even if a later phase fails.
            created = self.state / run / "create.receipt"
            if created.exists():
                case.addCleanup(case.engine.call, "DELETE", f"containers/{read(created)['result']}?force=1")
        case.assertEqual((receipt["ingress"], receipt["readiness"], receipt["worker"]),
                         ("VERIFIED", "UP", "on"))
        journal = self.state / run
        case.assertEqual(read(journal / "approvals"), list(phases[1:]))
        case.assertTrue(all(read(journal / f"{phase}.review")["request"]["release"] == "next" for phase in phases))
        ops = ("stop", "start") if read(journal / "plan")["stop"] else ("start",)
        for op in ops:
            result = read(journal / (op + ".receipt"))["result"]
            case.assertEqual(result["docker" + op.title() + "Requests"], len(self.cids))
        return read(journal / "stage")

    def invoke(self, request, github):
        import mandate

        stdin = SimpleNamespace(buffer=BytesIO(R.canonical({"request": request, "token": ""})))
        stdout = StringIO()
        entry = {"__name__": "__main__", "__file__": self.entry.co_filename}
        with redirect_stdout(stdout), patch.dict(os.environ), patch.object(sys, "path", sys.path[:]), \
                patch.object(sys, "stdin", stdin), patch.object(sys, "argv", ["ouf-a2-executor"]), \
                patch.object(mandate, "github_reader", return_value=github):
            try:
                exec(self.entry, entry)
            finally:
                if "installation" in entry:
                    os.close(entry["installation"])
        return json.loads(stdout.getvalue())
