"""Offline D-213 pipeline regressions."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_privileged_executor import mandate
import test_site_generation as fixtures
from test_platform_restart import configuration, Engine, Controller, Clock
from tools.site_profile import d213, window
from tools.module_release import transport, contract
from tools.platform_restart import profile


class Pipeline(unittest.TestCase):
    def test_window_workflows(self):
        import re
        import yaml
        from tools.site_profile import operations
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        batch = f.build()
        batch.update(ontopia=dict(phase="BASE", policy={}, frame="a"*64), access=dict(files={}, gatewayCI=dict(
            runId=1, pullRequest=2, sourceCommit="a"*40, artifactId=3)))
        state = f.root / "state"
        state.mkdir()
        flow = window.window(batch, state)
        rows = operations.plan(batch, state)["steps"]
        self.assertIn("detach_guard", str(rows[8]["commands"]))
        self.assertIn("restore", rows[8]["return"])
        summary = Path(".github/workflows/d213-databases.yml").read_text(encoding="utf-8")
        self.assertNotIn("Firma R3", summary)
        self.assertIn("detachPredecessor", summary)
        fresh = dict(batch, origin={k:batch["origin"][k] for k in ("image", "networkId")})
        self.assertNotIn("detach_guard", str(operations.plan(fresh, state)))
        available = set()
        reviews = []

        def dispatch(name, args):
            wf = yaml.safe_load((Path(".github/workflows") / name).read_text(encoding="utf-8"))
            group = wf.get("concurrency", {}).get("group")
            if name != flow["transportWorkflow"]:
                self.assertEqual(group, "ouf-vps-privileged-operations")
                self.assertFalse(wf["concurrency"]["cancel-in-progress"])
            inputs = (wf[True]["workflow_dispatch"] or {}).get("inputs", {})
            self.assertLessEqual(args.keys(), inputs.keys())
            values = {"github.ref_protected": True, "github.run_attempt": "1",
                      "github.ref_name": "main", "github.event.repository.default_branch": "main",
                      "needs.apply.outputs.migration": "true", "needs.intent.outputs.phase": "plan",
                      "needs.plan.outputs.phase": "return" if args.get("action") == "return" else "apply"}
            for key, spec in inputs.items():
                value = args.get(key, spec.get("default", ""))
                if spec.get("required"):
                    self.assertTrue(value)
                self.assertIn(value, spec.get("options", [value]))
                values["inputs."+key] = value
            active = []
            for job, spec in wf["jobs"].items():
                needs = spec.get("needs", [])
                if isinstance(needs, str):
                    needs = [needs]
                expr = str(spec.get("if", "true")).removeprefix("${{").removesuffix("}}").strip()
                enabled = "!cancelled()" in expr or all(n in active for n in needs)
                expr = expr.replace("!cancelled()", "true")
                expr = re.sub(r"(?:inputs|github|needs)[.\w]+", lambda m: repr(values[m[0]]), expr)
                # Only the small boolean grammar used by these jobs. Unknown conditions fail closed.
                def condition(s):
                    for op, combine in (("||", any), ("&&", all)):
                        if op in s:
                            return combine(condition(x.strip()) for x in s.split(op))
                    for op in (" == ", " != "):
                        if op in s:
                            a, b = s.split(op)
                            return (a == b) == (op == " == ")
                    return {"true": True, "false": False, "True": True, "False": False}[s]
                while "(" in expr:
                    expr = re.sub(r"\(([^()]*)\)", lambda m: str(condition(m[1].strip())), expr)
                if enabled and condition(expr):
                    active.append(job)
                    if "environment" in spec:
                        reviews.append(job)
                values["needs."+job+".result"] = "success" if job in active else "skipped"
            return active

        def save(path, data):
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(data))

        def install(module, run):
            p = batch["modules"][module]
            plan = fixtures.install_plan(p, batch, f.root)
            stamp = contract.digest(plan)
            save(state/("module-"+module+".installed"), dict(run=run, phase="apply", planSha256=stamp))
            save(state/run/"plan", dict(plan=plan))
            save(state/run/"approvals", [])
            save(state/run/"apply.review", dict(request=dict(windowRun="17", run=run, module=module, digest=stamp)))
            save(state/"17"/(module+".plan"), dict(run=run, digest=stamp))
            data = dict(planSha256=stamp, cid="1"*64, frameSha256="2"*64)
            save(state/run/"apply.result", dict(data, status="READY", imageId=p["ci"]["imageId"],
                                                 readyHttp=p["readiness"]["acceptStatus"][0]))
            if module == "mcp":
                save(state/run/"maintenance.proof", dict(data, status="SUCCEEDED"))

        def advance(expected, **args):
            step = window.window(batch, state)["next"]
            self.assertEqual(step["workflow"], expected)
            self.assertEqual(dict(step["inputs"], **args), step["inputs"])
            self.assertIn(operations.dispatch(step), row["commands"])
            return dispatch(expected, step["inputs"])

        for number in range(1, 21):
            row = operations.plan(batch, state)["steps"][number-1]
            self.assertEqual(row["number"], number)
            commands = row["commands"]
            if number < 18:
                self.assertFalse(any("ontopia_check" in c for c in commands))
            if number == 3:
                self.assertIn("deposit", dispatch(flow["transportWorkflow"], dict(site_sha256="b"*64)))
            elif number == 4:
                self.assertIn("iam-additions.json", commands[0])
                self.assertIn("iamAfterAccess", commands[1])
            elif number == 6:
                available.update(advance("d213-databases.yml"))
            elif number == 7:
                self.assertIn("bootstrap", available)
                batch = dict(f.complete(), access=batch["access"], ontopia=batch["ontopia"])
                batch["access"]["files"]["gateway.json"] = "a"*64
                save(state/"17"/"approvals", ["apply"])
                save(state/"17"/"bootstrap.result", dict(instanceReceipt=batch["instanceReceipt"],
                                                        bootstrapReceipts=batch["receipts"]))
            elif number in (10, 14, 16):
                if number == 16:
                    self.assertTrue({"udp", "ingestion", "semantic"} <= available)
                    self.assertIn("--semantic-service", commands[1])
                    self.assertIn('"$BATCH/a2.json"', commands[1])
                    self.assertIn("catalogo vivo", window.window(batch, state)["next"]["step"])
                    batch["ontopia"]["phase"] = "ACKED"
                for module in {10:["onboarding"], 14:["udp", "ingestion"], 16:["mcp"]}[number]:
                    self.assertIn("apply", advance("module-install.yml", module=module))
                    install(module, str(100+len(available)))
                    available.add(module)
            elif number == 11:
                self.assertIn("apply", advance("gateway-release.yml", action="release", window_run="17"))
                save(state/"17/gateway-AVVIO.run", dict(run="80"))
                save(state/"80/gateway.plan.held", dict(reason="GATEWAY_WINDOW_DRIFT_SEPARATE_REVIEW_REQUIRED"))
                fallback = window.window(batch, state)
                self.assertEqual(fallback["githubApprovals"], 3)
                self.assertNotIn("window_run", fallback["next"]["inputs"])
                (state/"80/gateway.plan.held").unlink()
                save(state/"gateway-head", dict(status="PENDING", phase="apply", run="80"))
                pending = operations.plan(batch, state)["nextA2"]
                self.assertEqual(pending["run"], "80")
                self.assertIsNone(pending["inputs"])
                save(state/"80/gateway.apply.held", dict(reason="GATEWAY_RECONCILIATION_REQUIRED"))
                for field in ("windowSnapshot", "returnBaseline"):
                    save(state/"80/gateway.snapshot", {field: "b"*64})
                    recovery = window.window(batch, state)["next"]
                    self.assertEqual(recovery["approvals"], 1)
                    self.assertEqual(recovery["inputs"]["action"], "release")
                    self.assertNotIn("window_run", recovery["inputs"])
                (state/"80/gateway.apply.held").unlink()
                save(state/"80/approvals", [])
                private = dict(stage="AVVIO", projectionSha256="a"*64)
                head = dict(status="APPLIED", run="80", digest=contract.digest(dict(
                    phase="return", snapshot=contract.digest(private))))
                save(state/"gateway-head", head)
                save(state/"80"/"gateway.plan", private)
                save(state/"80"/"gateway.snapshot", private)
                save(state/"80"/"gateway.apply.result", head)
                save(state/"80"/"gateway.snapshot", dict(private, stage="APERTO"))
                with self.assertRaises((ValueError, contract.Held)):
                    window.window(batch, state)
                save(state/"80"/"gateway.snapshot", private)
                available.add("private")
            elif number == 12:
                self.assertIn("private", available)
                self.assertIn("--active", commands[-1])
            elif number == 13:
                self.assertIn("apply", advance("module-install.yml", module="semantic"))
                install("semantic", "71")
                available.add("semantic")
                tip = json.loads((state/"module-semantic.installed").read_bytes())
            elif number == 15:
                self.assertNotIn("mcp", available)
                self.assertIn("--active", commands[0])
            elif number == 17:
                self.assertEqual(batch["ontopia"]["phase"], "ACKED")
            elif number == 18:
                mcp = state/json.loads((state/"module-mcp.installed").read_bytes())["run"]
                proof = dict(semantic=tip, discoverySha256="a"*64, profileSha256="b"*64,
                    frame=dict(generation=0, digest=batch["ontopia"]["frame"]),
                    maintenance=contract.digest(json.loads((mcp/"maintenance.proof").read_bytes())))
                row = operations.plan(batch, state)["steps"][17]
                self.assertIn("apply", advance("gateway-release.yml", action="open-chatbot"))
                self.assertIn("ontopia_check", row["commands"][-1])
                opened = dict(private, stage="APERTO", parent=head, opening=proof)
                successor = dict(status="APPLIED", run="91", digest=contract.digest(dict(
                    phase="return", snapshot=contract.digest(opened))))
                save(state/"gateway-head", successor)
                save(state/"91"/"gateway.plan", opened)
                save(state/"91"/"gateway.snapshot", opened)
                save(state/"91"/"gateway.apply.result", successor)
                save(state/"91"/"approvals", ["apply"])
                self.assertIsNone(window.window(batch, state)["next"]["workflow"])
            elif number == 19:
                self.assertIn("Internet", row["change"])
            elif number == 20:
                self.assertIn("--proof", commands[0])
        self.assertEqual(len(reviews), 2)
        self.assertNotIn("review_sign", reviews)
        self.assertNotIn("review_migrate", reviews)
        self.assertEqual(window.window(batch, state)["githubApprovals"], len(reviews))
        self.assertIn("review_apply", dispatch("module-install.yml", dict(module="udp")))
        self.assertEqual(len(reviews), 3)
        self.assertIn("review_apply", dispatch("gateway-release.yml", dict(action="release")))
        self.assertIn("review_return", dispatch("gateway-release.yml", dict(action="return")))
        self.assertIn("review", dispatch(flow["transportWorkflow"], dict(source_run="1", source_artifact="2")))
        for direction in ("forward", "return"):
            jobs = dispatch("semantic-a2-cutover.yml", dict(direction=direction, queue="empty", release="next"))
            self.assertTrue({"review_apply", "review_migrate", "review_sign"} <= set(jobs))

    def test_catalogue_cannot_wait_for_mcp_permissions(self):
        from test_site_authorization import Authorization
        case = Authorization()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.published()
        self.assertEqual(case.advance()["method"], "POST")
        from tools.site_profile.authorization import ROW
        case.published(1)
        self.assertTrue(any(g["capabilityId"] == ROW and g.get("servicePrincipalId") ==
                            case.plan["clients"]["onboarding"] for g in case.db["active"]["grants"]))

    def test_installed_tls_timer_runs_after_mcp(self):
        from tools.site_profile import operations
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        batch = f.build()
        state = f.root/"state"
        state.mkdir()
        flow = window.window(batch, state)
        batch["access"] = dict(files={"ouf-certificati.timer":"a"*64})
        with patch.object(window, "window", return_value=flow):
            steps = operations.plan(batch, state)["steps"]
        self.assertIn("MCP", steps[15]["change"])
        self.assertEqual(steps[16]["commands"][:2], [
            "systemctl enable --now ouf-certificati.timer", "systemctl start ouf-certificati.service"])

    def test_operational(self):
        from tools.site_profile import operations
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        batch = f.build()
        state = f.root / "state"
        state.mkdir()
        plan = operations.plan(batch, state)
        self.assertEqual([s["number"] for s in plan["steps"]], list(range(1, 21)))
        self.assertEqual(plan["github"], dict(before=4, after=2))
        for row in plan["steps"]:
            for key in ("owner", "change", "commands", "gate", "receipt", "return", "resume"):
                self.assertTrue(row[key])
        report = operations.receipt(batch, state)
        self.assertNotIn(f.site["domain"], json.dumps(report))
        self.assertFalse(report["returnAvailable"])
        self.assertEqual(report["steps"][12]["status"], "PLAN")

    def test_rehearsal(self):
        from tools.site_profile import operations
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        batch = f.complete()
        batch["ontopia"] = dict(phase="ACKED", policy={})
        for k, profile in batch["modules"].items():
            stamp = contract.digest(k)
            approval = dict(stamp=stamp, profile=contract.digest(profile))
            result = dict(status="READY", planSha256=stamp, imageId=profile["ci"]["imageId"],
                          operation="module-install", frameSha256=stamp, cid=stamp,
                          readyHttp=profile["readiness"]["acceptStatus"][0], private="https://192.0.2.1")
            (f.root/(k+".approval")).write_text(json.dumps(approval))
            (f.root/(k+".receipt")).write_text(json.dumps(result))
        close = "Fine "+contract.digest(batch)+" "+contract.digest("lot")
        lines = ["Misura %d 40 3" % i for i in range(1,20)] + ["Misura 18 2 6", close]
        def replay():
            return operations.receipt(batch, f.root, lab=f.root, timings=lines)
        result = replay()
        self.assertEqual(result, replay())
        self.assertNotIn("192.0.2", json.dumps(result))
        self.assertEqual(result["steps"][12]["status"], "READY")
        self.assertEqual(result["steps"][17]["machineMs"], 42)
        self.assertEqual(result["steps"][17]["waitMs"], 9)
        self.assertIsNone(result["steps"][19]["machineMs"])
        lines[-1] = "Fine "+"0"*64+" "+contract.digest("lot")
        with self.assertRaises(ValueError):
            replay()
        lines[-1] = close
        (f.root/"udp.receipt").write_text(json.dumps(result))
        with self.assertRaises((ValueError, KeyError)):
            replay()

    def test_limits(self):
        from tools.site_profile import operations, expiry
        end = "1970-01-01T00:02:00Z"
        report = dict(checkedAt="1970-01-01T00:00:00Z",
                      items=dict.fromkeys(expiry.IMPACT, dict(level=7, until=end)))
        artifact = dict(expired=False, expires_at=end)
        def check(margin):
            operations.deadlines(report, {"sha256:x":artifact}, ["x"], 1, 100, margin)
        check(19)
        with self.assertRaises(ValueError):
            check(20)
        artifact["expired"] = True
        with self.assertRaises(ValueError):
            check(1)
        artifact["expired"] = False
        report["items"]["permesso-1"] = dict(level=0, until=report["checkedAt"], temporaryPermission=True)
        check(1)
        report["items"]["gateway"] = dict(level=expiry.UNKNOWN)
        with self.assertRaises(TimeoutError):
            check(1)
        del report["items"]["gateway"]
        with self.assertRaises(ValueError):
            check(1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"zip"
            path.write_bytes(b"test")
            operations.check_file(path, d213.sha(b"test"))
            with self.assertRaises(ValueError):
                operations.check_file(path, "0"*64)
            with self.assertRaises(ValueError):
                operations.check_file(path.parent/"missing", "0"*64)
            with patch.object(operations.shutil, "disk_usage") as disk:
                disk.return_value.free = 20
                with self.assertRaises(ValueError):
                    operations.capacity([(tmp, 11), (tmp, 10)])

    def test_return_and_times(self):
        from tools.site_profile import operations
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        batch = f.complete()
        proof = fixtures.return_proof(batch, f.root)
        review = dict(batchSha256=contract.digest(batch),
                      observations={k:contract.digest(v) for k,v in proof.items()})
        report = operations.receipt(batch, f.root, proof=proof, review=review)
        self.assertTrue(report["returnAvailable"])
        review["batchSha256"] = "0"*64
        with self.assertRaises(ValueError):
            operations.receipt(batch, f.root, proof=proof, review=review)
        def job(name, start, end):
            return dict(name=name, conclusion="success", startedAt=f"2026-12-27T00:00:0{start}Z",
                        completedAt=f"2026-12-27T00:00:0{end}Z")
        jobs = [job("apply",1,2), job("review bootstrap",5,6), job("bootstrap",7,9)]
        (f.root/"17.json").write_text(json.dumps(dict(databaseId=17, jobs=jobs)))
        operations.job_times(report["steps"], f.root, "17", 6, {"bootstrap":7})
        self.assertEqual(report["steps"][6]["machineMs"], 2000)
        self.assertEqual(report["steps"][6]["waitMs"], 5000)

    def test_code_root_permissions(self):
        from tools.site_profile import operations
        from types import SimpleNamespace
        import stat
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            folder = root / "tools"
            folder.mkdir()
            source = folder / "module.py"
            source.touch()
            modes = {folder: stat.S_IFDIR | 0o755, source: stat.S_IFREG | 0o644}
            # Simulate Unix permission bits also on Windows and under a private test home.
            with patch.object(Path, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)), \
                    patch.object(Path, "lstat", lambda p: SimpleNamespace(st_mode=modes.get(p, stat.S_IFDIR | 0o755))):
                operations.check_code_root(str(root))
                for path, mask in ((folder, 0o004), (folder, 0o001), (source, 0o004), (source, 0o040)):
                    modes[path] ^= mask
                    with self.assertRaisesRegex(ValueError, "access.codeRoot"):
                        operations.check_code_root(str(root))
                    modes[path] ^= mask

    def test_sizes(self):
        from tools.site_profile import operations
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spaces = {}
            site = dict(root=tmp, access=dict(storage=dict(root=tmp, spaces=spaces)))
            for role in ("onboarding", "udp", "ingestion"):
                spaces[role+".config"] = dict(name=role)
                (root/role).mkdir()
                (root/role/"owner").write_bytes(bytes(64))
            for name in ("csv-semantic","udp-private-value","semantic-proposal","mcp-fingerprint","onboarding/cursors"):
                (root/name).write_bytes(bytes({"csv-semantic":32,"udp-private-value":44}.get(name,64)))
            with patch.object(Path,"open",side_effect=AssertionError):
                operations.check_sizes(site)
            (root/"udp-private-value").write_bytes(bytes(43))
            with self.assertRaisesRegex(ValueError,"udp-private-value.*44"):
                operations.check_sizes(site)

    def test_preflight_materials(self):
        from types import SimpleNamespace
        import test_site_access
        import test_site_authorization
        from tools.site_profile import operations, expiry
        f = test_site_authorization.Authorization()
        self.addCleanup(f.doCleanups)
        f.setUp()
        site, root, folder = f.site, f.root, f.stage
        roles = site.pop("authorization")
        batch = test_site_access.Access.build(f)
        site["authorization"] = roles
        batch["authorizationSha256"] = contract.digest(roles)
        batch["ontopia"] = dict(phase="BASE", policy={})
        def save(path, data):
            path.write_text(json.dumps(data), encoding="utf-8")
            return path
        a2 = save(folder/"a2.json", dict(repository="fixture/deploy", branch="main"))
        auth = dict(f.plan, iamAfterAccess=dict(additions=[]))
        path = save(folder/"authorization.json", auth)
        batch["access"]["files"][path.name] = operations.ontopia.file_hash(path)
        save(folder/"instance.json", batch["instance"])
        for k in d213.MODULES:
            save(folder/("bootstrap-"+k+".json"), batch["databases"][k])
            if k != "mcp":
                save(folder/(k+".json"), batch["modules"][k])
        until = "2099-01-01T00:00:00Z"
        report = dict(checkedAt="2026-12-27T00:00:00Z",
                      items=dict.fromkeys(expiry.IMPACT, dict(level=None, until=until)))
        artifacts = {"sha256:"+p.stem:dict(expired=False, expires_at=until) for p in root.glob("*.zip")}
        args = SimpleNamespace(batch=folder, state=root, site=save(root/"site.json", site), inbox=root,
            origin=save(root/"origin.json", site["origin"]), approved=contract.digest(batch),
            deadlines=save(root/"dates.json", report), expires=save(root/"expires.json", artifacts),
            until="2026-12-28T00:00:00Z", margin=3600, space=[(root,1)], a2_sha=operations.ontopia.file_hash(a2))
        # The offline fixture stores ZIPs in its temporary source directory.
        self.enterContext(patch.object(operations, "Path", side_effect=lambda value:
            root if value == batch["transport"]["inbox"] else Path(value)))
        args.site_sha = operations.ontopia.file_hash(args.site)
        self.enterContext(patch.object(operations.ontopia, "snapshot"))
        self.enterContext(patch.object(operations.time, "time", return_value=expiry.instant(report["checkedAt"])))
        before = set(root.rglob("*"))
        self.enterContext(patch.object(operations, "check_sizes"))
        with self.assertRaisesRegex(ValueError, "access.codeRoot"):
            operations.preflight(args, batch)
        with patch.object(operations, "check_code_root") as check:
            with patch.object(args, "inbox", folder), self.assertRaisesRegex(ValueError, "Trasporto"):
                operations.preflight(args, batch)
            check.reset_mock()
            preflight = operations.preflight(args, batch)
            self.assertEqual(preflight["status"], "VERIFIED")
            check.assert_called_once_with(site["access"]["codeRoot"])
        for result in (preflight, operations.plan(batch, root, folder=folder),
                       operations.receipt(batch, root, folder=folder),
                       operations.receipt(batch, root, folder=folder, lab=root)):
            self.assertEqual(result["thsPermissions"], 1)
            self.assertEqual(result["technicalMinimum"] - result["iamApprovals"], 6)
            self.assertNotIn("logout", str(result.get("blockers")))
        with patch.object(operations, "load", side_effect=TimeoutError), patch("builtins.print"):
            self.assertEqual(operations.main(["receipt",str(folder),str(root)]), 75)
        self.assertEqual(before, set(root.rglob("*")))
        next((folder/"sql").glob("*.sql")).write_bytes(b"changed")
        with patch.object(operations, "check_code_root"), self.assertRaises(contract.Held):
            operations.preflight(args, batch)

    def test_receipts(self):
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        draft = f.build()
        final = f.complete()
        site = dict(f.site)
        del site["instanceReceipt"], site["bootstrapReceipts"]
        records = dict(batchSha256=d213.digest(draft), instanceReceipt=final["instanceReceipt"],
                       bootstrapReceipts=final["receipts"])
        self.assertEqual(d213.with_receipts(site, draft, records), f.site)
        state = f.root / "state"
        run = state / "17"
        run.mkdir(parents=True)
        for key, value in (("bootstrap.result", records), ("approvals", ["apply"])):
            (run / key).write_text(json.dumps(value))
        self.assertEqual(d213.database_result(state, draft), records)
        self.assertEqual(window.window(final, state)["next"]["step"], "onboarding")
        self.assertEqual(window.window(final, state, routes=dict(hosts=[dict(
            instances={"city-" + k: k for k in d213.MODULES})]))["next"]["inputs"], dict(module="city-onboarding", window_run="17"))
        self.assertIsNone(window.window(final, state, returning=True)["next"])
        plan = fixtures.install_plan(final["modules"]["onboarding"], final, f.root)
        stamp = d213.digest(plan)
        app = state / "19"
        app.mkdir()
        (state / "module-onboarding.installed").write_text(json.dumps(dict(run="19", planSha256=stamp, phase="apply")))
        (app / "plan").write_text(json.dumps(dict(plan=plan)))
        (app / "approvals").write_text('["apply"]')
        (app / "apply.result").write_text(json.dumps(dict(planSha256=stamp, cid="1"*64, status="READY",
                imageId=final["modules"]["onboarding"]["ci"]["imageId"])))
        self.assertEqual(window.window(final, state)["next"]["step"], "Gateway AVVIO")
        self.assertNotIn("worker_proof", window.window(final, state)["steps"][5]["inputs"])
        self.assertEqual(window.window(final, state, returning=True)["next"]["inputs"]["return_plan"], stamp)
        self.assertEqual(window.window(draft, state)["githubApprovals"], 2)
        (f.root / "site.json").write_text(json.dumps(site))
        self.assertEqual(d213.main([str(f.root / "site.json"), str(f.root / "out"), "--database-state", str(state)]), 0)
        self.assertEqual(json.loads((f.root / "out/d213.json").read_bytes()), final)
        records["batchSha256"] = "0"*64
        with self.assertRaises(ValueError):
            d213.with_receipts(site, draft, records)

    def test_chatbot_waits_for_live_catalogue(self):
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.build()
        final = f.complete()
        base = dict(socket=final["instance"]["dockerSocket"], modules={})
        state = f.root / "state"
        state.mkdir()
        for phase, chatbot in (("BASE", False), ("ACKED", True)):
            batch = dict(final, ontopia=dict(phase=phase))
            self.assertEqual("mcp" in d213.executor_profile(base, batch, f.root, f.root)["modules"], chatbot)
            step = [s for s in window.window(batch, state)["steps"] if "catalogo vivo" in s["step"]]
            self.assertEqual([s["done"] for s in step], [chatbot])

        from tools.site_profile import ontopia
        policy = dict(manifestSha256="a"*64, commit="c"*40, search=dict(kind="CLASS", intent="Indirizzo", iri="https://w3id.org/italia/onto/CLV/Address"))
        _, release = ontopia.base("city", policy["manifestSha256"])
        final["access"] = dict(files={"gateway.json": "1"*64})
        (f.root/"gateway-materialized.json").write_text("{}")
        delivery = final["ontopia"] = dict(phase="BASE", policy=policy, tenant="city", destinationSha256="d"*64,
            frame="a"*64, catalogHash=release["catalogHash"])
        entry = dict(name="OUF_ANALYSIS_TABLE_CATALOG_HASH", value=delivery["catalogHash"])
        final["modules"]["mcp"]["install"]["env"].append(entry)
        first = d213.executor_profile(base, final, f.root, f.root)
        self.assertEqual(first["d213Gateway"]["catalogue"]["search"], policy["search"])
        self.assertFalse(any("fingerprintKeyFile" in p for p in first["modules"].values()))
        for profile in first["modules"].values():
            if "install" in profile:
                d213.install_contract.validate(profile)
        self.assertEqual(first["fingerprintKeyFile"], final["modules"]["mcp"]["fingerprintKeyFile"])
        # Same live catalogue as test_site_ontopia, independently pinned with Java SHA-256.
        delivery.update(phase="ACKED", publicationSetId="new",
                        catalogHash="sha256:c7b6ea6fe2df87bbc3f8bcd00b908fe80d4aa18ae077519a1a0cb4633bd22390")
        with self.assertRaises(ValueError):
            d213.executor_profile(first, final, f.root, f.root/"live")
        entry["value"] = delivery["catalogHash"]
        second = d213.executor_profile(first, final, f.root, f.root/"live")
        second["modules"].pop("mcp")
        self.assertEqual(mandate.canonical(first), mandate.canonical(second))

    def test_active_frame_waits(self):
        # V33__discovery_frame.sql:234-252, DiscoveryFrame.java:138-150.
        from test_privileged_executor import pipeline
        from unittest.mock import Mock
        db = Mock()
        frame = dict(oid="42", generation=7, digest="a"*64)
        for state, quiet in (("ACTIVE", False), ("DRAINED", True), ("DRAINING", False)):
            db.query.return_value = [dict(frame, state=state, quiet=quiet)]
            with self.assertRaises(TimeoutError):
                pipeline.database.active_frame(db, "42")
        db.query.return_value = [dict(frame, state="DRAIN_FAILED", quiet=False)]
        with self.assertRaisesRegex(mandate.Held, "FRAME_DRIFT"):
            pipeline.database.active_frame(db, "42")
        db.query.return_value = [dict(frame, state="ACTIVE", quiet=True)]
        self.assertEqual(pipeline.database.active_frame(db, "42"), frame)

    def test_selfcheck(self):
        from test_privileged_executor import queue
        reader = queue.Queue({}, "")
        pin = dict(tenant="city", mirror="b"*64, search=dict(kind="CLASS", intent="Indirizzo",
                   iri="https://w3id.org/italia/onto/CLV/Address"))
        frame = dict(oid="42", generation=7, digest="a"*64)
        with patch.object(reader, "query") as query:
            # DiscoverySelfcheck.java:155-166 schedules another attempt after FAILED/CANCELLED.
            for rows, reason in (([], "PENDING"), *(
                    ([[state, "r", 1, 1, True, None, False]], "PENDING")
                    for state in ("PENDING", "RUNNING", "FAILED", "CANCELLED")),
                    ([["FAILED", "r", 1, 1, False, None, False]], "REQUEST_DRIFT"),
                    ([["UNKNOWN", "r", 1, 1, True, None, False]], "REQUEST_FAILED")):
                query.return_value = rows
                with self.assertRaisesRegex(mandate.Held, reason):
                    reader.worker(pin, frame)
            sql = query.call_args.args[0]
            # DiscoverySelfcheck.java:129-144, sia con il solo mirror sia con cataloghi misti.
            for fragment in ("discovery_attempt", "request_generation=r.worker_generation",
                             "a.outcome='SUCCESS'", "a.completed_at IS NOT NULL", "a.scope_subject=r.created_by_subject",
                             "discovery_job_traffic", "sourceProviderIds", "provider_id <> 'ONTOPIA_MIRROR'"):
                self.assertIn(fragment, sql)
            with self.assertRaisesRegex(mandate.Held, "REQUEST_FAILED"):
                reader.worker(pin, frame, mixed=True)
            guard = query.call_args.args[0]
            self.assertIn("ouf_sem.discovery_attempt a WHERE a.request_id=r.request_id", guard)
            self.assertIn("a.provider_id <> 'ONTOPIA_MIRROR'", guard)
            import re
            binding = json.loads(bytes.fromhex(re.search(r"decode\('([a-f0-9]+)'", sql)[1]))
            self.assertEqual(binding["identity"], "2fede7334551972710263cc5cb9b3584ec32f16e87a6be445310522edc097e1f")
            # Same vector as DiscoverySelfcheckRuntimeTest in Semantic, which writes this row.
            self.assertEqual(binding["current"], "81be63ca2eee6578e5da907b494a8d37bafe6c662aa8c9a933559dd60cf78174")

    def test_live_manifest_bytes(self):
        # LiveCatalog.java:159-174,201-226. Il testo in banca è già canonico UTF-8.
        from test_privileged_executor import queue
        from tools.row_model_profiles import H, canonical
        publication = "02345678-0000-4000-8000-000000000001"
        definition = dict(targetVocabulary="urn:demo:città@02345678-0000-4000-8000-000000000003",
                              entries=[dict(code="01", concept="urn:demo:one")])
        item = dict(valueMapRef="urn:demo:map@"+publication, revisionId=publication,
                    targetVocabulary=definition["targetVocabulary"], definitionSha256=H(definition)[7:],
                    definition=definition)
        catalog = dict(publicationSetId=publication, version="1", turtle="", valueMaps=[item])
        reader = queue.Queue({}, "")
        live = ["42", H(catalog), publication, "ACKED", None, canonical(catalog).decode()]
        with patch.object(reader, "query", return_value=[live]) as query:
            reader.catalogue({"base":"other"}, H(catalog), "42")
            self.assertIn("o.last_error", query.call_args.args[0])
            self.assertIn("l.manifest", query.call_args.args[0])
            live[-1] = canonical(dict(catalog, valueMaps=[])).decode()
            with self.assertRaisesRegex(mandate.Held, "MCP_CATALOGUE_DRIFT"):
                reader.catalogue({"base":"other"}, H(catalog), "42")

    def test_worker_postgresql(self):
        """Opt-in, read-only on a separate PostgreSQL 17 with Semantic migrations."""
        import os
        import subprocess
        from test_privileged_executor import queue
        service = os.environ.get("OUF_D213_TEST_PGSERVICE")
        if not service:
            self.skipTest("PostgreSQL riservato alla prova dell’architetto")
        self.assertRegex(service, r"^[A-Za-z0-9_-]+$")
        reader = queue.Queue({}, "")
        pin = dict(tenant="city", mirror="b"*64, search=dict(kind="CLASS", intent="Indirizzo",
                   iri="https://w3id.org/italia/onto/CLV/Address"))
        def query(sql):
            proc = subprocess.run(["psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
                "-d", "service="+service+" sslmode=verify-full connect_timeout=5"],
                input="BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+sql+"; ROLLBACK;",
                text=True, capture_output=True, timeout=15, check=True)
            return [json.loads(row) for row in proc.stdout.splitlines()]
        # Check names, types and SELECT rights without fetching application data.
        def explain(sql):
            query("SELECT * FROM ("+sql+") AS q LIMIT 0")
            return []
        reader.query = explain
        with self.assertRaisesRegex(mandate.Held, "MCP_CATALOGUE_DRIFT"):
            reader.catalogue({}, "", "")
        oid, = query("SELECT to_json(oid::text) FROM pg_database WHERE datname=current_database()")
        frame = dict(oid=oid, generation=7, digest="a"*64)
        with self.assertRaisesRegex(mandate.Held, "PENDING"):
            reader.worker(pin, frame)

    def sql_reader(self):
        """PostgreSQL vuoto della suite installatore. Le righe di prova restano nella SELECT."""
        import os
        import subprocess
        dsn = os.environ.get("OUF_TEST_SQL")
        if not dsn:
            self.skipTest("Serve un PostgreSQL vuoto in OUF_TEST_SQL")
        def query(sql):
            proc = subprocess.run(["psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", dsn],
                input="BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+sql+"; ROLLBACK;",
                text=True, capture_output=True, timeout=15, check=True)
            return [json.loads(row) for row in proc.stdout.splitlines()]
        return query

    def test_mcp_incidents_sql(self):
        from tools.site_health import owners
        query = self.sql_reader()
        # MCP b718b311 csv_live_delivery.go:369-373,427-440, csv_pipeline.go:93.
        incident = dict(ID="00000000-0000-4000-8000-000000000001", Since="2026-12-30T00:00:00Z",
                        Due="2026-12-30T00:00:30Z", Failures=1, Affected=2)
        pipeline = dict(LiveIncidents={"PIN":incident})
        for payload, state, terminal, count in (({}, "IN_REVIEW", False, 0),  # MCP 9dc4ee0c
                (pipeline,"IN_REVIEW",False,1), (pipeline,"IN_REVIEW",True,0), (pipeline,"HELD",False,0)):
            checkpoint = dict(State=state,Continuation=dict(terminal=terminal))
            tables = f"""
                with profile_analysis as (select 1 analysis_id),
                analysis_table_draft as (select 1 analysis_id,'DRAFT' phase,'' reason_code,
                  '{json.dumps(dict(pipeline=payload))}'::jsonb row_class),
                csv_row_revision as (select 1 analysis_id,2 revision,'{json.dumps(checkpoint)}'::jsonb checkpoint
                  union all select 1,1,'{{"State":"IN_REVIEW"}}'::jsonb)
            """
            sql = owners.probes("mcp")["CSV_DISCOVERY_WAIT"].replace("ouf_mcp.", "")
            self.assertEqual(query(tables+"select to_json(count(*)) from ("+sql+") signals"), [count])

    def test_consumers_sql(self):
        from tools.site_profile import ontopia_check
        query = self.sql_reader()
        # UDP LotCompatibility.java:169-172,801-814, CodelistValueVerifier.java:40.
        # Ingestion CodelistIndexCache.java:185-194 skips leaves with no rule.
        pub = json.loads((Path(__file__).parent/"fixtures/onboarding-hashes.json").read_bytes())["3"]["published"]
        bundle = dict(include=[dict(valueMapRef="urn:demo:map", codelist=dict(sentinels=["ND"])),
                               dict(codelist=pub), dict(field="free")])
        literal = json.dumps(bundle).replace("'", "''")
        tables = f"""with lot_profile as (select 'tenant' tenant_id,'source' source_id,'bundle' bundle_ref,
          true enabled,false revoked,'{literal}'::jsonb bundle), lot_installation as (select 'bundle' bundle_ref)"""
        sql = ontopia_check.UDP.replace("ouf_udp.", "").replace(":'", "'")
        self.assertEqual(query(tables+sql), [[pub]])

    def test_worker_rows(self):
        from test_privileged_executor import queue
        reader = queue.Queue({}, "")
        pin = dict(tenant="city", mirror="b"*64, search=dict(kind="CLASS", intent="Indirizzo",
                   iri="https://w3id.org/italia/onto/CLV/Address"))
        query = self.sql_reader()
        oid, = query("SELECT to_json(oid::text) FROM pg_database WHERE datname=current_database()")
        frame = dict(oid=oid, generation=7, digest="a"*64)
        args = ["CLASS", "Indirizzo", ["it", "en"]]
        policy = dict(frameDigest=frame["digest"], frameGeneration=7, admittedProviderIds=["ONTOPIA_MIRROR"],
                      requestFingerprint=dict(version=2, sha256=mandate.digest(args)),
                      selfcheck=dict(tenant="city", attempt=1,
                          digest="2fede7334551972710263cc5cb9b3584ec32f16e87a6be445310522edc097e1f"))
        samples = {
            "discovery_frame": "SELECT 'ACTIVE' state, false urgent, NULL deadline, repeat('a',64) configuration_digest, 7 generation",
            "discovery_request": f"""SELECT 'r' request_id, 'ouf-discovery-selfcheck' created_by_subject,
                'SUCCEEDED' state, 1 worker_generation, 'CLASS' requested_artifact_type, 'Indirizzo' intent,
                ARRAY['it','en'] preferred_languages, '{json.dumps(policy)}'::jsonb provider_policy,
                '{mandate.digest(args)}' request_fingerprint,
                '4f8f195a370ff18988fd90323f62d83dfddced3e92b35e67ebf0646e021dc0de' idempotency_key_hash""",
            "discovery_candidate": f"""SELECT 'r' request_id, 'ONTOPIA_MIRROR' provider_id,
                'CLASS' artifact_type, '{pin["search"]["iri"]}' canonical_uri,
                'rdf'::bytea content_bytes, encode(sha256('rdf'::bytea),'hex') content_hash""",
            # DiscoveryRecovery.java:757, V56__catalog_provenance.sql:50-70, V24:21.
            "discovery_attempt": """SELECT 'r' request_id, 'ouf-discovery-selfcheck' scope_subject,
                'ONTOPIA_MIRROR' provider_id, 1 request_generation, 'SUCCESS' outcome, now() completed_at""",
            "discovery_job_traffic": "SELECT 'r' request_id WHERE false",
            # DiscoveryService.java:1302-1309 (9bd3b15a).
            "audit_event": """SELECT 'r' event_id, '{"completedCandidateCount":1,"sourceProviderIds":["ONTOPIA_MIRROR"]}'::jsonb detail_json, 'DISCOVERY_COMPLETED' event_type, 'DISCOVERY_REQUEST' resource_type,
                'r' resource_id, 'ouf-discovery-selfcheck' subject_ref"""}
        def sample(sql):
            for name, body in samples.items():
                sql = sql.replace("ouf_sem."+name, "("+body+")")
            return query(sql)
        reader.query = sample
        self.assertEqual(len(reader.worker(pin, frame)), 64)
        request = samples["discovery_request"]
        import hashlib
        retry = hashlib.sha256(("selfcheck:v1:"+policy["selfcheck"]["digest"]+":2").encode()).hexdigest()
        newer = request.replace("'SUCCEEDED'", "'RUNNING'").replace('"attempt": 1', '"attempt": 2').replace(
            "4f8f195a370ff18988fd90323f62d83dfddced3e92b35e67ebf0646e021dc0de", retry)
        with patch.dict(samples, discovery_request=request+" UNION ALL "+newer), self.assertRaisesRegex(mandate.Held, "PENDING"):
            reader.worker(pin, frame)
        for table, old, new, cause in (
                ("request", "4f8f195a", "ffffffff", "REQUEST_DRIFT"),
                ("request", "'it','en'", "'en','it'", "REQUEST_DRIFT"),
                ("request", '"frameGeneration"', '"legacyProviderIds": [], "frameGeneration"', "REQUEST_DRIFT"),
                ("request", '"frameGeneration"', '"discoveryContext": {}, "frameGeneration"', "REQUEST_DRIFT"),
                ("request", "'SUCCEEDED'", "'FAILED'", "PENDING"),
                ("request", "1 worker", "0 worker", "WORKER_INVALID"),
                ("candidate", "ONTOPIA_MIRROR", "other", "RDF"),
                ("candidate", "CLASS", "PROPERTY", "RDF"),
                ("candidate", "Address", "Other", "RDF"),
                ("candidate", "'rdf'::bytea content", "'bad'::bytea content", "RDF"),
                ("candidate", "'rdf'", "''", "RDF"),
                ("frame", "7 generation", "8 generation", "PENDING"),
                ("attempt", "1 request_generation", "2 request_generation", "AUDIT"),
                ("attempt", "now()", "NULL::timestamptz", "AUDIT"),
                ("attempt", "SUCCESS", "TRANSIENT", "AUDIT"),
                ("attempt", "ouf-discovery-selfcheck", "other", "AUDIT"),
                ("job_traffic", "WHERE false", "WHERE true", "AUDIT"),
                ("audit_event", "ONTOPIA_MIRROR", "other", "AUDIT"),
                ("audit_event", "'r' resource_id", "'other' resource_id", "AUDIT")):
            key = table if table == "audit_event" else "discovery_"+table
            with self.subTest(old=old), patch.dict(samples, {key:samples[key].replace(old, new)}):
                with self.assertRaisesRegex(mandate.Held, cause):
                    reader.worker(pin, frame)

    def test_window_one_review_and_same_run_retry(self):
        self.ordinary_window(fresh=False)

    def test_fresh_window_has_no_retirement_dependency(self):
        self.ordinary_window(fresh=True)

    def ordinary_window(self, *, fresh):
        import copy
        import hashlib
        from unittest.mock import Mock
        import d213 as executor
        from test_privileged_executor import Review, store
        from module_operation import ModuleInstall
        from module_release import install_operation as install

        f = fixtures.Generation()
        github = Review()
        for case in (f, github):
            self.addCleanup(case.doCleanups)
            case.setUp()
        self.enterContext(patch.object(store, "trusted", side_effect=lambda p, **kw: Path(p)))
        state, cfg = github.state, github.cfg
        if fresh:
            f.site["origin"] = {k:f.site["origin"][k] for k in ("image","networkId")}
        draft, final = f.build(), f.complete()
        draft["access"] = dict(files={"gateway.json": "d"*64, "gateway-return.json": "e"*64},
                               gatewayCI=dict(runId=1, pullRequest=2, sourceCommit="a"*40, artifactId=3, zipSha256="b"*64))
        self.enterContext(patch("gateway_operation.window_snapshot", return_value=dict(projection="d"*64)))
        ids = {k:str(i)*64 for i,k in enumerate(draft["origin"].get("modules", {}), 1)}
        self.enterContext(patch.object(executor.instance, "source_ids", return_value=ids))
        self.enterContext(patch.object(executor.instance, "verify_stopped"))
        source = f.root / "batch"
        source.write_bytes(mandate.canonical(draft))
        cfg["d213"] = dict(path=str(source), sha256=mandate.digest(draft))
        github.run["path"] = ".github/workflows/d213-databases.yml"
        def planned(body):
            return dict(status="PLANNED", planSha256=mandate.digest(body), plan=body)
        self.enterContext(patch.object(executor.instance, "plan", return_value=planned(draft["instancePlan"])))
        for method in ("apply", "approved"):
            self.enterContext(patch.object(executor.instance, method, return_value=final["instanceReceipt"]))
        self.enterContext(patch.object(executor.bootstrap, "plan", side_effect=lambda db:
            planned(executor.bootstrap.proposal(db, final["instanceReceipt"]))))
        self.enterContext(patch.object(executor.bootstrap, "apply", side_effect=lambda db, pin:
            final["receipts"][db["module"]]))
        req = dict(operation="d213-databases", run="123", commit=cfg["commit"], attempt="1",
                   until="2099-01-01T00:00:00Z")
        stamp = mandate.intent(req)
        for phase in ("plan", "apply", "bootstrap"):
            req.update(phase=phase, digest=stamp)
            review = github.invoke(req)
            if phase == "bootstrap":
                sql = Mock(side_effect=AssertionError("expired SQL dispatch"))
                def late_ddl(db, pin):
                    native = executor.bootstrap
                    with patch.object(native, "inspect", return_value=dict(roleOid=None, databaseOid=None)), \
                            patch.object(native, "check_source"), patch.object(native.instance, "password"), \
                            patch.object(native, "confirm"), patch.object(native, "sync_dir"), \
                            patch.object(native, "Path", return_value=f.root), \
                            patch.object(native, "reconcile", side_effect=lambda *args: args[-1]()), \
                            patch("time.time", return_value=5000000000):
                        native.provision(db, pin, sql, final["instanceReceipt"])
                with self.subTest("expired DDL"), patch.object(executor.bootstrap, "apply", side_effect=late_ddl), \
                        self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
                    executor.execute(cfg, state, req, review)
                with self.subTest("no DDL"):
                    sql.assert_not_called()
            result = executor.execute(cfg, state, req, review)
            stamp = result["digest"]
            if phase == "plan":
                self.assertEqual(result["detachPredecessor"], not fresh)
                if not fresh:
                    with patch.object(executor,"STATE",state), patch("time.time",return_value=4102444800):
                        executor.reopen(cfg,state,"123",stamp,"2101-01-01T00:00:00Z")
                        self.assertEqual(store.read(state/"123/approvals"),[])
                        executor.check_deadline(req)
            if phase == "apply":
                with self.subTest("apply reply lost"), patch.dict(github.run, run_attempt=2), \
                        patch.object(executor.instance, "apply", side_effect=AssertionError("replayed")):
                    self.assertEqual(executor.execute(cfg, state, req, github.invoke(req))["digest"], stamp)
        self.assertEqual(store.read(state/"123/approvals"), ["apply"])
        with self.subTest("bootstrap reply lost"), patch.dict(github.run, run_attempt=2), \
                patch.object(executor.bootstrap, "apply", side_effect=AssertionError("replayed")):
            self.assertEqual(executor.execute(cfg, state, req, github.invoke(req))["digest"], stamp)
        if fresh:
            plan = store.read(state/"123/plan")
            pin = mandate.digest(plan)
            with patch.object(executor, "STATE", state, create=True), patch("time.time", return_value=4102444800):
                with self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
                    executor.active(state, state/"123", plan)
                with self.assertRaises(mandate.Held):
                    executor.reopen(cfg, state, "123", "0"*64, "2101-01-01T00:00:00Z")
                executor.reopen(cfg, state, "123", pin, "2101-01-01T00:00:00Z")
                executor.active(state, state/"123", plan)
                executor.check_deadline(req)
                self.assertEqual(store.read(state/"123/approvals"), ["apply"])
                self.assertIn("onboarding, avviare un run nuovo con window_run 123", executor.next_step(state, "123"))
                self.assertEqual(mandate.digest(store.read(state/"123/bootstrap.result")), stamp)
                with patch("time.time", return_value=4200000000), self.assertRaises(mandate.Held):
                    executor.active(state, state/"123", plan)
        with patch.dict(draft["transport"], inbox="/other"), self.assertRaisesRegex(mandate.Held, "TRANSPORT"):
            executor.verify_transport(draft)
        parent = dict(github.run, conclusion="success", actor=dict(id=7), updated_at="2026-01-01T10:00:00Z")
        del cfg["d213"]
        cfg["modules"] = copy.deepcopy(final["modules"])
        profile = cfg["modules"]["onboarding"]
        for installed in cfg["modules"].values():
            if "fingerprintKeyFile" in installed:
                cfg["fingerprintKeyFile"] = installed.pop("fingerprintKeyFile")
        req = dict(operation="module-install", module="onboarding", windowRun="123", run="124",
                   schema="ouf.module-install.v1", phase="plan", commit=cfg["commit"], attempt="1")
        req["digest"] = mandate.intent(req)
        def invoke(request, attempt=1):
            run = dict(github.run, path=".github/workflows/module-install.yml", id=int(request["run"]),
                       actor=dict(id=7), created_at="2026-01-01T11:00:00Z", run_attempt=attempt)
            binding = mandate.digest([hashlib.sha256(b"vps").hexdigest(), request["run"], "1",
                                      cfg["commit"], request["module"]])
            job = dict(id=800+attempt, status="in_progress", runner_name="vps",
                       name=request["phase"]+" "+request["digest"]+" "+binding)
            get = Mock(side_effect=[run, dict(jobs=[job]), dict(protected=True, commit=dict(sha=cfg["commit"])),
                                    github.env, parent, []])
            review = mandate.authorize(request, cfg, get, state)
            return ModuleInstall(cfg, state, request).execute(review)
        if "modules" in draft["origin"]:
            with self.assertRaisesRegex(mandate.Held, "PREDECESSOR_NOT_DETACHED"):
                invoke(req)
            work = state/"123/guard-retirement"
            work.mkdir()
            saved = dict(evidence=dict(window=mandate.digest(store.read(state/"123/plan")),
                                       source={k:dict(cid=v) for k,v in ids.items()}))
            store.save(work/"backup.json", saved)
            store.save(work/"detached.json", dict(plan=mandate.digest(saved)))
        body = fixtures.install_plan(final["modules"]["onboarding"], final, f.root)
        self.enterContext(patch.object(install, "engine"))
        self.enterContext(patch.object(install.public_output, "fingerprint", return_value="1"*64))
        self.enterContext(patch.object(install, "plan", return_value=planned(body)))
        apply = self.enterContext(patch.object(install, "apply", return_value=dict(status="RETRY", reason="WAIT")))
        original = store.read(state / "123/plan")
        store.save(state / "123/plan", dict(original, order=original["order"][::-1]), replace=True)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_CLOSED"):
            invoke(req)
        store.save(state / "123/plan", original, replace=True)
        with patch.dict(parent, actor=dict(id=8)), self.assertRaisesRegex(mandate.Held, "WINDOW_RUN_DRIFT"):
            invoke(req)
        with patch("time.time", return_value=5000000000), self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
            invoke(req)
        with patch.object(store, "begin_plan", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            invoke(req)
        with self.subTest("slot only"), patch.object(store, "begin_plan", side_effect=InterruptedError), \
                self.assertRaises(InterruptedError):
            invoke(req, 2)
        store.begin_plan(state/"124")
        save = store.save
        def lose_execution(path, value):
            if path.name == "plan.execution":
                raise InterruptedError
            save(path, value)
        with patch.object(store, "save", side_effect=lose_execution), self.assertRaises(InterruptedError):
            invoke(req, 3)
        self.assertTrue((state/"124/plan.host").is_file())
        with patch.object(install, "plan", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            invoke(req, 4)
        self.assertTrue((state/"124/plan.execution").is_file())
        result = invoke(req, 5)
        with self.subTest("plan reply lost"), patch.object(install, "plan", side_effect=AssertionError("replanned")):
            self.assertEqual(invoke(req, 6), result)
        other = dict(req, run="125")
        other["digest"] = mandate.intent(other)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_RUN_DRIFT"):
            invoke(other)
        req.update(phase="apply", digest=result["digest"])
        with patch.dict(profile["ci"], imageId="changed"), self.assertRaisesRegex(mandate.Held, "WINDOW_PROFILE"):
            invoke(req)
        apply.assert_not_called()
        with patch("module_operation.operation.confirm", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            invoke(req)
        with self.subTest("execution without review"):
            self.assertEqual(invoke(req, 2)["status"], "RETRY")
        apply.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            invoke(req)
        apply.side_effect = None
        for effect in ("create", "start", "migration"):
            def expired(p, stamp, rt):
                with patch("time.time", return_value=5000000000), patch.object(install, "confirm"), \
                        patch.object(install, "record"), patch.object(install, "read", return_value={}), \
                        patch("module_release.generation.review", return_value=dict(mode="dedicated")), \
                        patch("module_release.generation.backup_empty"), patch("module_release.generation.complete_dedicated"):
                    if effect == "create":
                        install.dispatch_create(p, rt, {})
                    elif effect == "start":
                        install.start_once(rt, f.root, "cid")
                    else:
                        dedicated = dict(p, migration=dict(mode="dedicated", command=["migrate"]))
                        install.prepare_signal(dedicated, rt, f.root, Mock(), dict(cid="cid", generation="g"))
                return dict(status="RETRY", reason="WAIT")
            with self.subTest(effect), patch.object(install, "apply", side_effect=expired), \
                    self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
                invoke(req, 2)
        for action in ("create", "start", "migrate"):
            with self.subTest(action):
                getattr(install.engine.return_value, action).assert_not_called()
        with patch.object(executor,"STATE",state), patch("time.time",return_value=4200000000):
            claim = store.read(state/"123/onboarding.run")
            with self.assertRaisesRegex(mandate.Held,"WINDOW_EXPIRED"):
                invoke(req, 2)
            with patch.dict(cfg,commit="0"*40), self.assertRaisesRegex(mandate.Held,"WINDOW_PARENT_DRIFT"):
                executor.reopen(cfg,state,"123",claim["window"],"2105-01-01T00:00:00Z")
            executor.reopen(cfg,state,"123",claim["window"],"2105-01-01T00:00:00Z")
            self.assertIn("onboarding, riprendere i job falliti del run 124", executor.next_step(state, "123"))
            self.assertEqual(invoke(req, 2)["status"], "RETRY")
            self.assertEqual(store.read(state/"123/onboarding.run"),claim)
        self.assertEqual(invoke(req, 3)["status"], "RETRY")
        self.assertEqual(store.read(state/"124/approvals"), [])
        store.save(state/"124/apply.result", dict(status="READY"))
        with self.assertRaisesRegex(mandate.Held, "WINDOW_ALREADY_USED"):
            invoke(req)
        with self.subTest("missing installed pointer"), patch("module_operation.Path", return_value=f.root), \
                patch.object(install, "snapshot", return_value="b"*64):
            ready = dict(status="READY", planSha256=req["digest"], cid="a"*64, frameSha256="b"*64)
            store.save(state/"124/apply.result", ready, replace=True)
            native = f.root / req["digest"]
            native.mkdir()
            store.save(native/"plan.json", body)
            store.save(native/"receipt.json", ready)
            install.engine.return_value.inspect.return_value = dict(Id="a"*64, State=dict(Running=True))
            apply.return_value = ready
            with patch.object(install.engine.return_value, "inspect", return_value=dict(Id="c"*64)), \
                    self.assertRaisesRegex(mandate.Held, "INSTALL_POINTER_DRIFT"):
                invoke(req, 4)
            self.assertFalse((state/"module-onboarding.installed").exists())
            with self.subTest("temporary inspection failure"), \
                    patch.object(install.engine.return_value, "inspect", side_effect=TimeoutError):
                self.assertEqual(invoke(req, 5)["status"], "RETRY")
            self.assertEqual(invoke(req, 5)["receipt"], ready)
            self.assertEqual(store.read(state/"module-onboarding.installed")["run"], "124")
            with self.subTest("ready reply lost"):
                self.assertEqual(invoke(req, 7)["receipt"], ready)
        self.semantic_chain(f, github, final, parent, invoke)
        store.save(state/"d213-active", None, replace=True)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_CLOSED"):
            invoke(req)

    def semantic_chain(self, f, github, final, parent, invoke):
        import copy
        import d213 as executor
        import pipeline
        from gateway_operation import GatewayRelease
        from test_privileged_executor import store
        from unittest.mock import Mock
        state, cfg = github.state, github.cfg
        # Before publication the ordinary A2 profile does not include MCP.
        deferred = cfg["modules"].pop("mcp")
        cfg["gateway"] = {}
        cfg["d213Gateway"] = dict(sha256="d"*64, zipSha256="b"*64)
        req = dict(operation="module-install", module="semantic", schema="ouf.module-install.v1",
                   run="126", windowRun="123", attempt="1", commit=cfg["commit"], phase="plan")
        req["digest"] = mandate.intent(req)
        def authorize():
            return invoke(req)
        stamp = mandate.digest(store.read(state/"124/plan")["plan"])
        journal = f.root/stamp
        self.enterContext(patch.object(executor, "Path", return_value=f.root))
        ready = store.read(state/"124/apply.result")
        self.assertEqual(ready, store.read(journal/"receipt.json"))
        self.assertEqual(store.read(state/"module-onboarding.installed"),
                         dict(run="124", phase="apply", planSha256=stamp))
        with self.assertRaisesRegex(mandate.Held, "WINDOW_ORDER"):
            authorize()
        gateway = dict(operation="gateway-release", run="125", windowRun="123", attempt="1",
                       sourceRun="1", sourcePr="2", sourceCommit="a"*40, artifact="3", phase="plan", commit=cfg["commit"])
        gateway["digest"] = mandate.intent(gateway)
        def grant(request, actor=7):
            mandate.validate(request, cfg)
            run = dict(github.run, path=".github/workflows/gateway-release.yml", id=int(request["run"]),
                       actor=dict(id=actor), created_at="2026-01-01T11:00:00Z")
            job = dict(status="in_progress", runner_name="vps", name=request["phase"]+" "+request["digest"])
            get = Mock(side_effect=[run, dict(jobs=[job]), dict(protected=True, commit=dict(sha=cfg["commit"])),
                                    github.env, parent, []])
            return mandate.authorize(request, cfg, get, state)
        with patch("time.time", return_value=5000000000), self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
            grant(gateway)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_RUN_DRIFT"):
            grant(gateway, 8)
        active = store.read(state/"d213-active")
        store.save(state/"d213-active", None, replace=True)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_CLOSED"):
            grant(gateway)
        store.save(state/"d213-active", active, replace=True)
        review = grant(gateway)
        other = dict(gateway, run="127")
        other["digest"] = mandate.intent(other)
        with self.assertRaisesRegex(mandate.Held, "WINDOW_RUN_DRIFT"):
            grant(other)
        snapshot = dict(projectionSha256="d"*64, stage="AVVIO", onboarding=executor.gateway_onboarding(state, cfg),
                        generation="same", profile="same", ci=dict(runId=1),
                        scope=gateway["digest"], windowSnapshot=mandate.digest(store.read(state/"123/plan")["gateway"]))
        store.save(state/"125/gateway.plan", snapshot)
        store.save(state/"125/gateway.plan.review", dict(request=gateway, review=review))
        apply = dict(gateway, phase="apply", digest=mandate.digest(snapshot))
        # A skipped Gateway review must still be backed by the exact D213 approval.
        altered = store.read(state / "123/apply.review")
        altered["request"]["digest"] = "0"*64
        for name, invalid in (("approvals", []), ("apply.review", altered)):
            path = state / "123" / name
            original = store.read(path)
            store.save(path, invalid, replace=True)
            try:
                with self.assertRaisesRegex(mandate.Held, "WINDOW_PARENT_DRIFT"):
                    grant(apply)
            finally:
                store.save(path, original, replace=True)
        grant(apply)
        self.assertEqual(store.read(state/"125/approvals"), [])
        head = dict(status="APPLIED", run="125", digest=GatewayRelease.return_stamp(snapshot))
        for path, obj in (("gateway-head", head), ("125/gateway.snapshot", snapshot),
                          ("125/gateway.apply.result", head)):
            store.save(state/path, obj)
        with patch.dict(cfg["modules"]["semantic"]["generation"], role="other"), self.assertRaisesRegex(mandate.Held, "WINDOW_PROFILE"):
            authorize()
        with patch.dict(parent, actor=dict(id=8)), self.assertRaisesRegex(mandate.Held, "WINDOW_RUN"):
            authorize()
        from module_release import install_operation as install
        plan = fixtures.install_plan(final["modules"]["semantic"], final, f.root)
        digest = mandate.digest(plan)
        candidate = dict(status="READY", operation="module-install", cid="e"*64, planSha256=digest,
                         imageId=final["modules"]["semantic"]["ci"]["imageId"], frameSha256="f"*64, readyHttp=200)
        install.plan.return_value = dict(status="PLANNED", plan=plan, planSha256=digest)
        self.assertEqual(authorize()["digest"], digest)
        req.update(phase="apply", digest=digest)
        install.apply.return_value = candidate
        install.engine.return_value.inspect.return_value = dict(Id=candidate["cid"], State=dict(Running=True))
        with patch.object(install, "snapshot", return_value=candidate["frameSha256"]):
            self.assertEqual(authorize()["receipt"], candidate)
        self.assertEqual(store.read(state/"126/approvals"), [])
        self.assertEqual(store.read(state/"module-semantic.installed")["planSha256"], digest)
        (f.root/digest).mkdir()
        store.save(f.root/digest/"receipt.json", candidate)
        store.save(f.root/digest/"plan.json", plan)
        # The opening must refer to the same live ordinary installation.
        import gateway_operation
        cfg["modules"]["mcp"] = deferred
        self.enterContext(patch("module_release.operation.ready_status", return_value=200))
        bound = store.read(state/"123/gateway.binding")["head"]
        with patch.object(install, "snapshot", return_value=candidate["frameSha256"]), \
                patch.object(executor, "previous_steps", wraps=executor.previous_steps) as earlier:
            with self.assertRaisesRegex(mandate.Held, "WINDOW_ORDER"):
                gateway_operation.installed_semantic(state, cfg, bound)
            earlier.side_effect = lambda state, parent, module, cfg: None
            self.assertEqual(gateway_operation.installed_semantic(state, cfg, bound), plan)
            if "modules" in final["origin"]:
                work = state/"123/guard-retirement"
                marker = work/"restoring.json"
                store.save(marker, store.read(work/"detached.json"))
                try:
                    with self.assertRaisesRegex(mandate.Held, "PREDECESSOR_NOT_DETACHED"):
                        gateway_operation.installed_semantic(state, cfg, bound)
                finally:
                    marker.unlink()
            with patch.dict(install.engine.return_value.inspect.return_value, Id="c"*64), \
                    self.assertRaisesRegex(mandate.Held, "WORKER_PROOF_DRIFT"):
                gateway_operation.installed_semantic(state, cfg, bound)
            with patch.dict(cfg["modules"]["semantic"]["generation"], role="changed"), \
                    self.assertRaisesRegex(mandate.Held, "PARENT_MANDATE_DRIFT"):
                gateway_operation.installed_semantic(state, cfg, bound)
        udp = dict(operation="module-install", module="udp", windowRun="123", run="128",
                   phase="plan", commit=cfg["commit"], attempt="1")
        udp["digest"] = mandate.intent(udp)
        def next_module():
            return executor.derive(cfg, state, udp, dict(actor=dict(id=7), created_at="2026-01-02"), lambda _: parent)
        (state/"127").mkdir()
        store.save(state/"127/approvals", ["apply"])
        followup = dict(gateway, run="127", phase="apply")
        del followup["windowRun"]
        second = dict(snapshot, parent=head, scope=mandate.intent(followup))
        del second["windowSnapshot"]
        for change in (dict(parent=None), dict(onboarding="other"), dict(generation="other"),
                       dict(stage="APERTO"), dict(projectionSha256="a"*64), {}):
            current = dict(second, **change)
            followup["digest"] = mandate.digest(current)
            store.save(state/"127/gateway.apply.review", dict(request=followup, review="b"*64), replace=True)
            new = dict(status="APPLIED", run="127", digest=GatewayRelease.return_stamp(current))
            for name, value in (("gateway-head", new), ("127/gateway.snapshot", current),
                                ("127/gateway.apply.result", new)):
                store.save(state/name, value, replace=True)
            if change:
                with self.assertRaises(mandate.Held):
                    next_module()
            else:
                store.save(state/"127/approvals", [], replace=True)
                with self.assertRaisesRegex(mandate.Held, "WINDOW_GATEWAY_DRIFT"):
                    next_module()
                store.save(state/"127/approvals", ["apply"], replace=True)
                self.assertTrue(next_module())

    def test_window_profile_derivation(self):
        import d213 as executor
        import copy
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        draft, final = f.build(), f.complete()
        from module_release import public_output
        from test_privileged_executor import store
        self.enterContext(patch.object(store, "trusted", side_effect=lambda p, **kw: Path(p)))
        self.enterContext(patch.object(public_output, "fingerprint", return_value="1"*64))
        source = f.root / "batch"
        source.write_bytes(mandate.canonical(draft))
        (f.root / "plan").write_text(json.dumps(dict(draft=dict(path=str(source), sha256=mandate.digest(draft)))))
        (f.root / "bootstrap.result").write_text(json.dumps(dict(bootstrapReceipts=final["receipts"])))
        cfg = dict(modules=copy.deepcopy(final["modules"]))
        for profile in cfg["modules"].values():
            if "fingerprintKeyFile" in profile:
                cfg["fingerprintKeyFile"] = profile.pop("fingerprintKeyFile")
        for module in d213.MODULES:
            receipt = final["receipts"][module]
            profile = cfg["modules"][module]
            executor.verify_profile(draft, cfg, module, receipt)
            body = fixtures.install_plan(final["modules"][module], final, f.root)
            with public_output.scope(profile):
                executor.verify_install(f.root, profile, body)
                for section, key, reason in ((body["artifact"], "archiveSha256", "ARTIFACT"),
                                             (body["generation"]["destination"], "databaseOid", "DESTINATION"),
                                             (body["generation"], "migrationMode", "DESTINATION"),
                                             (body["preconditions"], "networks", "PLAN"), (body, "extra", "PLAN")):
                    with self.subTest(module=module, key=key), patch.dict(section, {key:"changed"}):
                        with self.assertRaisesRegex(mandate.Held, "WINDOW_"+reason+"_DRIFT"):
                            executor.verify_install(f.root, profile, body)
            for section, key in (("ci", "imageId"), ("migration", "mode"), ("networks", "apps"),
                                 ("generation", "database"), ("install", "env")):
                with self.subTest(module=module, key=key), patch.dict(profile[section], {key:"changed"}):
                    with self.assertRaisesRegex(mandate.Held, "WINDOW_PROFILE_DRIFT"):
                        executor.verify_profile(draft, cfg, module, receipt)

    def test_window_container_interruptions(self):
        from unittest.mock import Mock
        import pipeline
        from test_privileged_executor import store
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **kw: path))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(pipeline, "verify_stage_inputs"))
        for effect in ("detach", "create", "start-gate"):
            for after in (False, True):
                with self.subTest(effect=effect, after=after):
                    root = Path(self.enterContext(tempfile.TemporaryDirectory()))
                    cut = Mock(root=root, path=root/"2", cfg={}, forward=True, req=dict(
                        direction="forward", phase="apply", windowRun="1", run="2"))
                    cut.log = store.Journal(cut.path)
                    cut.create_successor = pipeline.Cutover.create_successor.__get__(cut)
                    cut.start_stage = pipeline.Cutover.start_stage.__get__(cut)
                    cid = "c"*64
                    cut.cfg.update(modules=dict(semantic=dict(generation=dict(bootstrapSha256="b"*64))))
                    cut.forward_creation.return_value = cut.path
                    cut.queue.snapshot.return_value = []
                    cut.engine.inspect.return_value = dict(Id=cid, Config=dict(Labels={"ouf.semantic.bootstrap":"b"*64}),
                        State=dict(Status="created", Pid=0, Running=False, StartedAt="0001-01-01T00:00:00Z"))
                    if effect == "create" and not after:
                        cut.engine.inspect.return_value = None
                    if effect == "start-gate" and after:
                        cut.engine.inspect.return_value["State"] = dict(Running=True)
                    cut.engine.detach.return_value = "old"
                    cut.engine.create.return_value = cid
                    cut.engine.start_gate.return_value = None
                    cut.issuance_stage.return_value = "stage"
                    cut.before_create.return_value = dict(parked=after, remainingNetworks={})
                    cut.created_plan.return_value = dict(source=cid)
                    cut.resume_gated.return_value = dict(resume=dict(cid=cid, target={}))
                    plan = dict(head=1, authority="authority", source="old", old="old", request={}, target=dict(image="image"))
                    plan.update(semanticGeneration={}, profileSha256=mandate.digest(cut.cfg))
                    store.save(cut.path/"plan", plan)
                    store.save(root/"forward", dict(run="2", plan=mandate.digest(plan)))
                    cut.pointer.return_value = dict(run="2", plan=mandate.digest(plan))
                    cut.owner.return_value = "2"
                    cut.current_version.return_value = 1
                    cut.authority.return_value = "authority"
                    cut.effect_result = pipeline.Cutover.effect_result
                    store.save(cut.path/"stop.claim", {})
                    claims = {"detach":dict(cid="old"), "create":dict(request=mandate.digest({})),
                              "start-gate":dict(cid=cid)}
                    for name, body in claims.items():
                        claim = dict(body, parent=mandate.digest(plan))
                        store.save(cut.path/(name+".claim"), claim)
                        if name == effect:
                            break
                        store.save(cut.path/(name+".receipt"), dict(planSha256=mandate.digest(claim),
                                   result={"detach":"old", "create":cid, "start-gate":None}[name]))
                    if effect == "create" and not after:
                        cut.engine.call.return_value = [dict(Id=cid)]
                        with self.subTest("renamed"), self.assertRaises(mandate.Held):
                            pipeline.reconcile_generation_gate(cut, 1)
                        cut.engine.call.return_value = []
                        with self.subTest("separate return"), patch.object(cut, "forward", False), \
                                patch.object(cut, "req", dict(run="3", direction="return", phase="plan")):
                            self.assertTrue(pipeline.Cutover.before_creation_allowed(cut, cut.path, plan))
                    with patch.object(pipeline, "allocated_profile", return_value={}):
                        self.assertEqual(pipeline.Cutover.resume_generation_stage(cut, plan), "stage")
                    self.assertTrue((cut.path/(effect+".receipt")).exists())
                    self.assertEqual(getattr(cut.engine, effect.replace("-", "_")).call_count, int(not after))

    def test_expired_effects(self):
        from unittest.mock import Mock
        import pipeline
        from module_release import operation
        deny = Mock(side_effect=mandate.Held("WINDOW_EXPIRED"))
        with patch.object(pipeline, "trusted"), patch.object(pipeline.subprocess, "run") as run:
            with self.subTest("TLS"), self.assertRaises(mandate.Held):
                pipeline.generation_tls("stage", 1, guard=deny)
            run.assert_not_called()
        for running, connected in ((True, True), (False, True), (False, False)):
            rt = Mock()
            rt.inspect.return_value = dict(Id="x", Name="/old", State=dict(Running=running, Pid=0),
                HostConfig={}, NetworkSettings=dict(Networks={"n": dict(NetworkID="id")} if connected else {}))
            with self.subTest(running=running, connected=connected), patch.object(operation, "before_effect", deny):
                with self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
                    operation.park(rt, "x", "failed", {"n": dict(NetworkID="id")})
                for action in (rt.stop, rt.disconnect, rt.rename):
                    action.assert_not_called()

    def test_window_expiry_and_order(self):
        import d213 as executor
        req = dict(run="123", commit="a"*40, until="2026-12-28T00:00:00Z")
        with patch("time.time", return_value=1):
            executor.check_deadline(req)
        with patch("time.time", return_value=2000000000), self.assertRaisesRegex(mandate.Held, "WINDOW_EXPIRED"):
            executor.check_deadline(req)
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(mandate.Held, "WINDOW_ORDER"):
                executor.previous_steps(Path(root), Path(root)/"123", "udp", {})

    def test_mandate(self):
        req = dict(operation="d213-databases", until="2099-01-01T00:00:00Z", run="18", attempt="1", commit="a"*40, phase="plan")
        req["digest"] = mandate.intent(req)
        mandate.validate(req, dict(commit=req["commit"], d213={"path": "/x", "sha256": "a"*64}))

    def test_ordinary_install_cannot_skip_window(self):
        cfg = dict(commit="a"*40, modules=dict(semantic=dict(install={})), d213Gateway={})
        req = dict(run="124", attempt="1", commit=cfg["commit"], operation="module-install", module="semantic",
                   schema="ouf.module-install.v1", phase="plan")
        with self.assertRaisesRegex(mandate.Held, "WINDOW_REQUIRED"):
            mandate.validate(dict(req, digest=mandate.intent(req)), cfg)
        req.update(phase="rollback", digest="b"*64)
        mandate.validate(req, cfg)

    def test_semantic_window_scope(self):
        cfg = dict(commit="a"*40, modules=dict(semantic=dict(generation=dict(mode="new"))))
        req = dict(run="124", attempt="1", commit=cfg["commit"], direction="forward", release="next",
                   queue="empty", windowRun="123", phase="plan")
        with self.assertRaises(mandate.Held):
            mandate.validate(dict(req, digest=mandate.intent(req)), cfg)
        for change in (dict(queue="inventory"), dict(direction="return"), dict(direction="compensate"),
                       dict(release="a2"), dict(windowRun="124"), dict(commit="b"*40)):
            other = dict(req, **change)
            with self.assertRaises(mandate.Held):
                mandate.validate(dict(other, digest=mandate.intent(other)), cfg)

    def test_transport_collision(self):
        import hashlib
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        src = root / "source"
        src.write_bytes(b"expected")
        pin = hashlib.sha256(src.read_bytes()).hexdigest()
        with self.assertRaises(contract.Held):
            transport.publish_zip(src, root, "a"*64)
        final = root / (pin + ".zip")
        final.write_bytes(b"other")
        with self.assertRaises(contract.Held):
            transport.publish_zip(src, root, pin)
        self.assertEqual(final.read_bytes(), b"other")

    def test_transport(self):
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        row = f.site["modules"]["mcp"]
        ci = row["ci"]
        inbox = f.root / "inbox"
        f.site["root"] = str(f.root)
        inbox.mkdir()
        def api(path, out=None):
            if out is None:
                self.assertTrue(path.endswith("/runs/5/artifacts"))
                return dict(artifacts=[dict(id=10, name="mcp-release-evidence-5")], total_count=1)
            key = "evidenceSha256" if "/10/" in path else "zipSha256"
            out.write((f.root / ((row if key in row else ci)[key] + ".zip")).read_bytes())
        def selected(spec, run, artifact, get, **kwargs):
            if artifact == 10:
                self.assertEqual(kwargs["artifact_prefix"], "mcp-release-evidence")
                return dict(ci, zipSha256=row["evidenceSha256"], artifactId=10)
            return ci
        with patch.object(transport, "transport", side_effect=lambda spec, run, artifact, folder: spec["ci"]) as grouped:
            with self.assertRaisesRegex(contract.Held, "INBOX"):
                transport.site_transport(f.site, f.root)
            grouped.assert_not_called()
            self.assertEqual(set(transport.site_transport(f.site, inbox)), set(d213.MODULES))
            self.assertEqual(grouped.call_count, 5)
            self.assertEqual(grouped.call_args.args[0]["evidenceSha256"], row["evidenceSha256"])
        p = dict(module="mcp", ci=ci, evidenceSha256=row["evidenceSha256"])
        with patch.object(transport, "github", api), patch.object(transport, "select", selected), patch.object(
                transport, "verify_tested_tree"):
            for _ in range(2):
                result = transport.transport(p, 5, 5, inbox)
                self.assertEqual(result["sqlCount"], 42)
                self.assertEqual(result["evidenceSha256"], row["evidenceSha256"])
            with self.assertRaises(contract.Held):
                transport.transport(dict(p, evidenceSha256="a"*64), 5, 5, inbox)
            (inbox / (row["evidenceSha256"] + ".zip")).write_bytes(b"changed")
            with self.assertRaises(contract.Held):
                transport.transport(p, 5, 5, inbox)

    def test_restart(self):
        with self.assertRaises(profile.Held):
            profile.validate_generation({"levels": [], "generation": {}})
        cfg = configuration()
        roles = "postgres storage iam onboarding semantic udp ingestion gateway mcp m8".split()
        cfg["levels"] = []
        for role in roles:
            item = dict(containerName=role, readiness=dict(type="healthy"))
            if role in d213.MODULES:
                identity = dict(source="module-install", module=role, executorRoot="/opt/a2", journalRoot="/new")
                item["gate"] = dict(identity=identity, entrypoint=contract.ENTRY)
                item["readiness"] = dict(type="actuator", port=8080, address="127.0.0.1", path="/health",
                                         acceptStatus=[200], timeoutSeconds=1, budgetSeconds=2)
            cfg["levels"].append(dict(timeoutSeconds=3, containers=[item]))
        engine = Engine(cfg)
        cfg["generation"] = dict(strategy="D-213", roles={k:k for k in roles},
                                 active={k:engine.rows[k]["cid"] for k in roles},
                                 retained={k:engine.rows[k]["cid"] for k in cfg["governedElsewhere"]})
        raw = profile.canonical(cfg)
        profile.load_profile(raw, profile.sha(raw))
        cfg["levels"].reverse()
        with self.assertRaises(profile.Held):
            profile.validate_generation(cfg)
        cfg["levels"].reverse()
        cfg["receipts"] = self.enterContext(tempfile.TemporaryDirectory())
        controller = Controller(cfg, "a"*64, engine)
        with patch("tools.platform_restart.identity.resolve", return_value=dict(imageId="test")):
            self.assertFalse(controller.plan("start")["reasons"])
            old = cfg["governedElsewhere"][0]
            engine.rows[old]["running"] = True
            self.assertIn(["RETAINED_WRITER_ENABLED", old], controller.plan("start")["reasons"])
            engine.rows["postgres"]["cid"] = "9"*64
            self.assertIn(["GENERATION_CID_DRIFT", "postgres"], controller.plan("start")["reasons"])
        engine = Engine(cfg)
        clock = Clock()
        controller = Controller(cfg, "a"*64, engine, clock=lambda: clock.now, sleep=clock.sleep)
        with patch("tools.platform_restart.identity.resolve", return_value=dict(imageId="test", command=["app"])), \
                patch.object(controller, "open_gate", return_value=("1", 1)), \
                patch.object(controller, "gated_ready", return_value=True):
            plan = controller.plan("start")
            report = dict(plan=plan, events=[])
            controller.execute(plan, report, True)
            self.assertEqual(engine.changes, [("start", role) for role in roles])
            self.assertFalse(any(engine.rows[name]["running"] for name in cfg["governedElsewhere"]))
            plan = controller.plan("stop")
            controller.execute(plan, dict(plan=plan, events=[]), False)
            self.assertEqual(engine.changes[len(roles):], [("stop", role) for role in reversed(roles)])
        with patch.object(controller, "_attempt", side_effect=[dict(status="RETRY"), dict(status="SUCCEEDED")]) as run:
            self.assertEqual(controller.run("boot", "start")["status"], "SUCCEEDED")
            self.assertEqual([x.args[-1] for x in run.call_args_list], [False, True])
