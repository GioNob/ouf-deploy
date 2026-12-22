"""Exercise the sealed T2 compiler with D-107 and A2's image-change fixture."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import os
import runpy
import sys
import unittest
from unittest.mock import Mock, patch

import test_privileged_executor as executor
import test_semantic_t2_any_origin as t
from tools.semantic_provider_routes import quota_migration as migration


class QuotaPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        t.AnyOrigin.setUpClass()
        cls.fixture = t.AnyOrigin()
        cls.previous, cls.inputs = list(cls.fixture.publications())[1]

    def test_roundtrip(self):
        def exercise(f):
            for number in (46, 51):
                with self.subTest(origin=number):
                    self.roundtrip(number, f)
            f.scenario("105", "forward", 47, f.new, release_next=True)
            advanced = executor.row_rules.sql_rows(f.model["imageChange"]["target"])
            self.assertEqual(advanced[-1]["version"], "38")
            self.assertEqual(f.db.history.return_value["history"], advanced)
            f.scenario("106", "return", 48, f.old, release_next=True)
            self.assertEqual(executor.store.read(f.root / "106/plan")["rowDatabase"]["rows"], advanced)
            self.assertEqual(f.db.apply_one.call_count, 5)
            self.assertEqual([v for op, v in f.counts if op == "signal"], [f.new, f.old])

        executor.RoundTrip().round_trip(signed=True, migrations=[], source_sequence=46,
                                        exercise=exercise, change=True, tail_size=5)

    def roundtrip(self, n, f, lifecycle=None):
        x = self.fixture
        C = x.C
        model = deepcopy(f.model)
        model.update(origin=n, forward=n + 1, **{"return": n + 2})
        src = {k: self.inputs['files'][k] for k in C.DATA_INPUTS_V25}
        old = C.document(src['semanticProfile'])
        old.update(image=model["sourceImage"], configurationSha256=model["sourceSha256"])
        target = dict(old, image=model["targetImage"], configurationSha256=model["targetSha256"])
        src['semanticProfile'] = C.canonical(old)
        inputs = {**self.inputs, 'files': src}
        base = C.compose(inputs, n, sequence=n, supersedes=C.sha(self.previous['authorization']))
        auth = C.document(base['authorization'])
        fw, bw, receipt, _, _ = t.d115.quota_fixture.Migration().quota_inputs(inputs, base)
        # Every input that carries the new southbound must be able to wait for it.
        changed = {key for key in fw if fw[key] != src.get(key)}
        self.assertIn('identityProviderPeer', changed)
        self.assertEqual({key for key in changed if not x.book['quota_deferred'](key)}, set())
        retained = fw | {'identityProviderPeer': src['identityProviderPeer']}
        with self.assertRaisesRegex(Exception, 'R3_IDENTITY_PROVIDER_SOUTHBOUND_DRIFT'):
            C.compose({**inputs, 'files': retained}, n + 1, sequence=n + 1, supersedes=C.sha(base['authorization']))
        for key in ('settings', 'coordinator', 'semanticPeer', 'adapter/policy', 'other'):
            self.assertFalse(x.book['quota_deferred'](key))
        source = dict(count=20, timeWindowSeconds=60)
        target_rate = dict(count=200, timeWindowSeconds=60)
        window = dict(path="/fixture/window", sha256="d"*64)
        receipt["plan"].update(lease=auth["lease"], window=window, initial={"quota": target_rate},
                               routes=[dict(method=verb, quota=source) for verb in ("GET", "POST")])
        receipt["planSha256"] = C.sha(C.canonical(receipt["plan"]))
        pair = dict(migrationSha256=C.sha(C.canonical(receipt)),
                    southbound=C.document(fw['acceptance'])['roles']['southbound']['containerId'],
                    acceptanceSha256=C.sha(fw['acceptance']))
        result = None
        for direction, side in (("forward", fw), ("return", bw)):
            forward = direction == "forward"
            data = x.selected(base, inputs, result)['files']
            files = side | {k: v for k, v in data.items() if k.startswith('semanticOrigin/') or k == 'settings'}
            selection = C.document(data[t.T2.INPUT])
            selection.update(schema=t.T2.ROW_RELEASE, rowModel=model, siteSha256="8"*64,
                             direction=direction, role=t.STEP_B[direction], originalCid=f.old,
                             selectedCid=f.new if forward else f.old, quotaPair=pair,
                             forwardProfile=None if forward else target)
            files.update(semanticT2=C.canonical(selection), quotaMigration=C.canonical(receipt),
                         semanticProfile=C.canonical(target if forward else old))
            result = x.issue(dict(files=files, sources=inputs['sources']), result or base)
            signed = C.document(result['authorization'])
            self.assertEqual(signed['sequence'], model[direction])
            self.assertEqual(signed['lease'], auth['lease'])
            chosen = C.document(files["quotaMigration"])["plan"]
            rates = dict(window=window, source=source, target=target_rate)
            x.book["quota_rates"](rates, chosen)
            with self.assertRaises(t.T2.A.OperationDenied):
                x.book["quota_rates"](dict(rates, target=source), chosen)
            if lifecycle:
                lifecycle(auth, signed, receipt)
            role = signed['roles']['southbound']
            prefix = f"versions/{signed['sequence']}/"
            policy = C.document(result['documents'][prefix + 'documents/southbound/frame-policy.json'])
            sup = C.document(result['documents'][prefix + t.T2.SUPERVISOR])
            self.assertEqual(sup['semanticIngress']['profile'], target if forward else old)
            for key in ('dataMount', 'stateMount'):
                self.assertEqual(receipt['plan'][key] in policy['manifest']['mounts'], forward)
            if forward:
                self.assertEqual(role['containerId'], pair['southbound'])
                self.assertEqual(signed['acceptanceSha256'], pair['acceptanceSha256'])
            else:
                self.assertEqual(role['containerId'], auth['roles']['southbound']['containerId'])
                self.assertEqual(signed['acceptanceSha256'], auth['acceptanceSha256'])
                self.assertEqual(selection['selectedCid'], selection['originalCid'])
                selection['quotaPair'] = dict(pair, southbound='f'*64)
                with self.assertRaises(t.T2.A.OperationDenied):
                    t.T2.selection(C.canonical(selection), C.document)

    def test_installed_start_pair_and_boot_roundtrip(self):
        import test_semantic_provider_r3_operate as operate
        import io
        from contextlib import redirect_stdout
        from pathlib import PurePosixPath
        from test_semantic_pair import PairPreparation, d080, row_transport_profile
        from test_semantic_provider_r3_volatile_restore import D042
        from test_semantic_provider_r3_autostart import InstallerTests, OLD_BOOKS, PIN, generation, receipt as history

        # Overlay the uncommitted candidate in memory. No Git writes and no
        # modification of the published delivery pins.
        O = operate.O
        C, books, p = self.fixture.C, executor.runbooks, executor.pipeline
        case = PairPreparation()
        self.addCleanup(case.doCleanups)
        case.setUp()
        candidate = {f"tools/semantic_provider_r3/{name}.py": (t.ROOT / f"tools/semantic_provider_r3/{name}.py")
                     .read_bytes().replace(b"\r\n", b"\n") for name in ("autostart", "operate")}
        steps = case.procedure(candidate)
        def step(expected):
            self.assertEqual(next(steps), expected)

        step("Prova D-080")
        sealed = case.root / "sealed"
        dispatch = d080.load(sealed / "dispatch.json")
        spec = d080.load(sealed / "pair.json")
        d080.candidate_pins({"D080_" + k.upper(): str(v) for k, v in dispatch.items()},
                            d080.validate_change(spec, {}))
        step("Trasporto")
        transported = row_transport_profile((sealed / "row_model_ci.json").read_bytes())
        for key, value in spec["imageChange"]["target"]["ci"].items():
            self.assertEqual(transported["ci"][key], value)
        step("Kit privato")
        for role, pin in d080.load(sealed / "pins.json")["runbooks"].items():
            op, seq = role.split("-")
            self.assertEqual(C.sha((sealed / "books" / f"r3-{op}-v{seq}.sh").read_bytes()), pin["sha256"])
        platform = sys.platform
        installer = InstallerTests()
        self.addCleanup(installer.doCleanups)
        installer.setUp()
        installer.install_previous()
        root, unit = installer.ns["DEST"], installer.ns["UNIT"]
        mapped = installer.base / "mapped.service"
        mapped.write_bytes(unit.read_bytes().replace(b"/etc/ouf/semantic-provider-r3-autostart", root.as_posix().encode()))
        rev = installer.ns["PIN"]
        self.assertEqual(rev, case.deploy)
        with generation.git_sources(OLD_BOOKS) as src:
            previous = src.read("ops/vps/r3-operate.sh")
        for name, raw in candidate.items():
            installer.payload[name] = raw
            (installer.ns["SOURCE"] / name).write_bytes(raw)
            installer.ns["MANIFEST"][name] = C.sha(raw)
        paths = (*generation.current_books(), generation.RUNBOOK_DIR / generation.AUTOSTART)
        with generation.git_sources(rev) as src:
            rendered = generation.render(generation.OverlaySources(src, candidate),
                                         {path.name: path.read_text(encoding="utf-8") for path in paths})
        current = rendered["r3-operate.sh"].encode()
        sources = {key: C.sha((sealed / "delivery" / key).read_bytes())
                   for key in ("tools/semantic_provider_r3/operate.py", "tools/semantic_provider_routes/quota_migration.py")}
        review = dict(status="QUOTA_PREFLIGHT_READY", inputsSha256="a"*64, pending=[], startSources=sources)
        def exercise(f):
            pair = dict(origin=46)
            f.cfg["semanticT2Base"]["releases"]["46"]["quotaPair"] = pair
            cut, _, _ = f.make_cutover("105", "forward", f.new, True)
            installed = books.Books(f.cfg, f.root)
            def install(seq, raw):
                path = f.root / f"start-{seq}"
                path.write_bytes(raw)
                f.cfg.setdefault("runbooks", {})[path.name] = dict(path=str(path), sha256=C.sha(raw),
                                                                  sourceCommit=PIN.search(raw.decode())[1])
            install(47, previous)
            install(48, current)
            cut.books.binding.side_effect = lambda op, seq: installed.binding(op, seq) if op == "start" and seq > 46 else None
            def mapped_receipt(path):
                report = json.loads(path.read_bytes())
                report["installedSha256"][str(unit)] = C.sha(mapped.read_bytes())
                return report
            with patch.object(books, "quota_effect", return_value=review), patch.multiple(
                    books, AUTOSTART_UNIT=unit, AUTOSTART_ROOT=root, trusted=Mock(return_value=mapped),
                    read=mapped_receipt, autostart_link=Mock(return_value=str(unit))):
                with self.assertRaisesRegex(executor.mandate.Held, "INSTALL_R3_OPERATE_WITH_QUOTA_PAIR"):
                    books.quota_preflight(installed, 47)
                install(47, current)
                with self.assertRaisesRegex(executor.mandate.Held, "INSTALL_R3_AUTOSTART_WITH_QUOTA_PAIR"):
                    books.quota_preflight(installed, 47)
                self.assertFalse(f.head.waiting)
                step("Autostart")
                plan = installer.change("replace-plan")
                installer.change("replace", plan["planSha256"])
                step("Libri A2")
                for seq in (47, 48):
                    install(seq, current)
                    self.assertEqual(installed.binding("start", seq).read_bytes(), current)
                sequence, operation, mode = case.instructions["Libri A2"].split("`")[1].split()
                with executor.preparation_book(f, int(sequence), operation, mode) as (command, args, publish):
                    self.assertIsNone(command(args))
                    publish.assert_called_once()
                    stamp = C.document(publish.call_args.args[1])
                    self.assertEqual(stamp["preparedManifestSha256"], f.model["programs"]["manifestSha256"])
                step("Piano a caldo")
                cut.execute("review-plan")
                preflight = cut.record("plan")["quotaPreflight"]
                self.assertEqual(preflight["inputsSha256"], review["inputsSha256"])
                self.assertEqual(preflight["autostart"], "INSTALLED")
                self.assertFalse(f.head.waiting)
            migration_root = f.root / "migration"
            migration_root.mkdir()
            (migration_root / "migration.json").touch()
            self.enterContext(patch.object(sys, "platform", platform))
            # Load the actual installed driver. Only the native runtime,
            # clock, custody and external effects are fixture boundaries.
            driver = runpy.run_path(str(root / "source/tools/semantic_provider_r3/autostart.py"))
            cfg = driver["config"]((root / "config.json").read_bytes())
            output = installer.base / "receipts"
            output.mkdir()
            cfg.update(outputRoot=str(output))
            install_root = PurePosixPath(cfg["installRoot"])
            chain = Path(f.cfg["installRoot"]) / "authorization"
            starts, epochs = [], {}
            evidence, proofs = D042(), {}
            self.enterContext(evidence.native())
            runtime, switch = Mock(), Mock()
            native = SimpleNamespace(platform="linux", flags=SimpleNamespace(isolated=True, dont_write_bytecode=True))
            self.enterContext(patch.object(O, "sys", native))
            self.enterContext(patch.object(O.os, "umask"))
            self.enterContext(patch.object(O.I, "native_switch", return_value=switch))
            self.enterContext(patch.object(O.V, "absolute", return_value=install_root))
            self.enterContext(patch.object(O.V, "private_directory"))
            self.enterContext(patch.object(O.I, "output_directory"))
            self.enterContext(patch.object(O.I, "installed_runtime_hashes", return_value={C.sha(b"runtime")}))
            self.enterContext(patch.object(O.I, "compiled", return_value=runtime))
            self.enterContext(patch.object(O.I, "write_once", side_effect=lambda path, raw, _: path.write_bytes(raw)))
            self.enterContext(patch.object(O.VR, "apply"))
            docker = self.enterContext(patch.object(O, "docker"))
            journal = Mock()
            journal.current.return_value = None
            runtime.operation_modules.return_value = (Mock(), journal)
            runtime.bound_bytes.return_value = b"{}"
            def read(path):
                path = Path(path)
                if path.as_posix() in evidence.docs:
                    return evidence.raw(path)
                return ((chain / path.name) if path.parent.name == "authorization" else path).read_bytes()
            self.enterContext(patch.dict(driver["run"].__globals__, read=read, custody=Mock(),
                                         sys=SimpleNamespace(platform="fixture")))
            def d042(name, cids):
                row = evidence.result(name, cids)
                return dict(result=row["path"], sha256=row["sha256"], source="/historical/source")

            def select(args, chosen):
                args = list(args)
                for name, key in (("rootfs-result", "result"), ("rootfs-result-sha256", "sha256"), ("source", "source")):
                    args[args.index("--volatile-" + name) + 1] = chosen[key]
                return args

            def live_wrapper(seq):
                return O.I.wrapper_bytes("/usr/bin/python3.13", install_root / "versions" / str(seq))

            def start(signed, plan, stage, *, reboot=False):
                seq = signed["sequence"]
                stamp = C.sha(C.canonical(signed))
                wrapper = live_wrapper(seq)
                switch.custody.side_effect = lambda path, mode: (wrapper if mode == 0o755 else b"runtime",)
                rows = {row["containerId"]: dict(role=role) for role, row in signed["roles"].items()}
                runtime.load_configuration.return_value = (dict(candidates=rows, pythonPath="/usr/bin/python3.13",
                    registryRoot=str(install_root / "registry"), operation=dict(authorizationRoot=str(install_root / "authorization")),
                    leaseQuiesce=dict(configuration={})), b"configuration")
                runtime.authorization_head.return_value = dict(sequence=seq, sha256=stamp,
                                                               decision="OPERATE", authorization=signed)
                before = operate.observation()
                before["authorization"].update(sequence=seq, sha256=stamp)
                before["supervisor"]["authorizationSequence"] = seq
                cids = {role: row["containerId"] for role, row in signed["roles"].items()}
                before["configurationSha256"] = evidence.install(install_root / "versions" / str(seq), cids)
                for cid, item in rows.items():
                    row = before["candidates"][item["role"]]
                    row["cid"] = cid
                    if cid in epochs:
                        row["epoch"] = dict(epoch=epochs[cid], live=False, state="DELETED")
                gate = migration.start_window(signed, chain)
                if gate:
                    before["authorization"]["quotaWindow"] = gate
                after = operate.successful("start", before)
                after["authorization"] = before["authorization"]
                after["configurationSha256"] = before["configurationSha256"]
                after["supervisor"]["authorizationSequence"] = seq
                for role in before["candidates"]:
                    after["candidates"][role]["cid"] = before["candidates"][role]["cid"]
                def invoke(args):
                    out = io.StringIO()
                    with redirect_stdout(out):
                        code = O.main(args)
                    result = C.document(out.getvalue().strip().encode())
                    self.assertEqual(code, int(result["status"] == "HELD"))
                    return result
                docker.reset_mock()
                with patch.object(O, "observe_operation", side_effect=lambda *a, **k: after if docker.call_count == 2 else before):
                    if reboot:
                        boot = f"00000000-0000-0000-0000-{seq:012d}"
                        # Repeat the old install-time binding against the live
                        # wrapper, then require the driver to select the right one.
                        stale = O.arguments(["--plan", *driver["argv"](cfg, output / "stale",
                                            dict(wrapperSha256=cfg["bindings"]["wrapper"]["sha256"],
                                                 volatileRestore=proofs[seq]))])
                        with self.assertRaisesRegex(O.A.OperationDenied, "R3_WRAPPER_DRIFT"):
                            O.observe(stale)
                        code, result = driver["run"](cfg, boot, operate=invoke, sleep=lambda _: None, emit=Mock())
                        self.assertEqual((code, result["status"]), (0, O.SUCCESS["start"]), result)
                    else:
                        args = driver["argv"](cfg, output / f"semantic-provider-r3-operate-start-{seq}",
                                              dict(wrapperSha256=C.sha(wrapper), volatileRestore=proofs[seq]))
                        if not plan:
                            # Same loader as the boot, but evidence of another cohort.
                            wrong = select(args, d042("foreign", dict(cids, southbound="8"*64)))
                            with self.assertRaisesRegex(O.A.OperationDenied, "R3_VOLATILE_ACCEPTANCE_DRIFT"):
                                O.VR.plan(O.arguments(["--plan", *wrong]), before)
                        # A2 passes the evidence of the selected cohort to the start book.
                        args = select(args, proofs[seq])
                        proposal = invoke(["--plan", *args])
                        self.assertEqual(proposal["status"], "PLAN_READY", proposal)
                        if plan:
                            p.pair_reopen(cut, plan, stage, proposal)
                        result = invoke(["--apply", "--plan-sha256", proposal["planSha256"], *args])
                        self.assertEqual(result["status"], O.SUCCESS["start"], result)
                self.assertEqual(docker.call_count, 2)
                for row in after["candidates"].values():
                    epochs[row["cid"]] = row["epoch"]["epoch"]
                starts.append(seq)

            def lifecycle(base, signed, receipt):
                seq = signed["sequence"]
                original = {key: row["containerId"] for key, row in base["roles"].items()}
                active = {key: row["containerId"] for key, row in signed["roles"].items()}
                pair["headSha256"] = C.sha(C.canonical(base))
                f.cfg["roleCids"] = list(original.values())
                if seq == 47:
                    step("Andata")
                    ids = tuple(original[role] for role in O.ROLES)
                    chain.mkdir(exist_ok=True, parents=True)
                    (chain / "46.json").write_bytes(C.canonical(base))
                    # The install-time pin belongs to a cohort that no head selects any more.
                    cfg["volatileRestore"] = d042("installed", dict(original, adapter="6"*64))
                    proofs[46] = proofs[48] = d042("original", original)
                    proofs[47] = d042("successor", active)
                    with patch.object(migration, "start_window", return_value=None):
                        start(base, None, None)
                        start(base, None, None, reboot=True)
                    history(cfg, "stop", [epochs[cid] for cid in ids], cids=ids, sequence=46,
                            stamp=pair["headSha256"], wrapper=C.sha(live_wrapper(46)))
                else:
                    step("Rientro")
                (chain / f"{seq}.json").write_bytes(C.canonical(signed))
                window = receipt["plan"]["window"]
                predecessor = dict(cids=original, r3=dict(version=46, authorization=dict(sha256=pair["headSha256"])))
                plan = dict(rowModel=f.model, sequence=seq, old=f.old, head=seq-1)
                stamp = C.sha(C.canonical(signed))
                auth = dict(sequence=seq, sha256=stamp)
                hashes = dict(acceptance=signed["acceptanceSha256"], quotaMigration=C.sha(C.canonical(receipt)))
                issue = dict(payload=signed, payloadSha256=stamp, compositionInputHashes=hashes)
                claim = dict(versionAfter=seq, authorization=auth, wrapperProposed=dict(sha256=C.sha(live_wrapper(seq))),
                             quotaOperationLocks=sorted(active.values()), compositionInputHashes=hashes)
                cut.forward = seq == 47
                cut.forward_creation = lambda: cut.path
                cut.books.call.return_value = issue
                cut.books.call.side_effect = None
                with patch.object(migration, "staged_plan", return_value=dict(predecessor=predecessor, window=window)):
                    if cut.forward:
                        issue["windowSha256"] = claim["windowSha256"] = window["sha256"]
                        self.assertEqual(migration.start_window(signed, chain), window)
                    stage = dict(issue=p.pair_issue(cut, plan, f.new if cut.forward else f.old, seq))
                    claim["planSha256"] = C.sha(C.canonical(claim))
                    if cut.forward:
                        (migration_root / "upgrade-claim.json").write_bytes(C.canonical(claim))
                        result = dict(versionAfter=seq, authorization=auth, status="SEMANTIC_PROVIDER_R3_UPGRADED_WAITING",
                                      switchOutcome="REPLACED", wrapperAfter=C.sha(live_wrapper(seq)), planSha256=claim["planSha256"])
                        raw = C.canonical(result)
                        path = migration_root / "result.json"
                        path.write_bytes(raw)
                        proof = dict(status="QUOTA_ACTIVATED", cids=active, migrationSha256=hashes["quotaMigration"],
                                     r3HeadSha256=stamp, upgrade=dict(path=str(path), sha256=C.sha(raw)))
                        (migration_root / "active.json").write_bytes(C.canonical(proof))
                    status = "QUOTA_ACTIVATED" if cut.forward else "QUOTA_PREDECESSOR_VERIFIED"
                    readback = dict(status=status, r3HeadSha256=stamp, planSha256=claim["planSha256"])
                    with patch.object(p, "quota_readback", return_value=readback):
                        p.pair_upgrade(cut, plan, stage, lambda *args: claim, cut.books, None)
                    with patch.object(migration.W, "check", side_effect=migration.R.Held("QUOTA_WINDOW_CLOSED")):
                        start(signed, plan, stage)
                        p.pair_complete(cut, plan, stage, cut.authority())
                        if cut.forward:
                            step("Riavvio")
                        start(signed, plan, stage, reboot=True)
                    self.assertTrue((cut.path / f"quota-{seq}-OPERATE").is_file())
            with patch.object(migration.Q, "ROOT", migration_root), \
                    patch.object(migration.C, "read", side_effect=lambda path, *a, **kw: Path(path).read_bytes()):
                self.roundtrip(46, f, lifecycle)
            self.assertEqual(starts, [46, 46, 47, 47, 48, 48])
            with patch.dict(driver["run"].__globals__, read=lambda path: b"{}" if path.name == "47.json" else read(path)):
                with self.assertRaisesRegex(driver["Denied"], "HISTORY_CHAIN_DRIFT"):
                    driver["desired"](cfg)
            self.assertEqual(list(steps), [])
        executor.RoundTrip().round_trip(signed=True, migrations=[], source_sequence=46,
                                        exercise=exercise, change=True, tail_size=5)

    def test_interruption_during_acceptance_and_emergency_return(self):
        def exercise(f):
            books = f.cfg["semanticT2Base"]["releases"]["46"]
            books["quotaPair"] = dict(origin=46)
            c, _, call = f.make_cutover("105", "forward", f.new, True)

            self.enterContext(patch.object(executor.pipeline, "quota_preflight", return_value="d"*64))

            def interrupt(op, version, approved=None):
                if op == "issue":
                    raise InterruptedError
                return call(op, version, approved)

            c.books.call.side_effect = interrupt
            review = c.execute("review-plan")
            c.req.update(phase="apply", digest=review["digest"])
            with self.assertRaises(InterruptedError):
                c.execute("review-apply")
            self.assertTrue((c.path / "quota-47-RENEWING_ACCEPTANCE").exists())
            self.assertFalse((c.path / "issue.claim").exists())
            self.assertTrue(f.head.waiting)
            f.scenario("108", "return", 46, f.old, release_next=True)
            self.assertNotIn(("issue", 47), f.counts)
            self.assertEqual([v for op, v in f.counts if op == "signal"], [f.old])

        executor.RoundTrip().round_trip(signed=True, migrations=[], source_sequence=46,
                                        exercise=exercise, change=True, tail_size=5)

    def test_sequences_and_collision(self):
        generator = runpy.run_path(str(t.ROOT / 'scripts/gen_r3_runbook_delivery.py'))
        for n in (46, 51):
            books = generator['quota_wrappers']((t.ROOT / 'ops/vps/r3-quota-v40.sh').read_bytes(),
                                                'a'*40, b'manifest', n)
            self.assertEqual(set(books), {f'r3-{op}-v{seq}.sh' for op in ('issue', 'upgrade')
                                          for seq in (n+1, n+2)})
            self.assertFalse(migration.valid_book_sequence(n, n+3))
            with self.assertRaises(executor.mandate.Held):
                executor.row_rules.check_quota_reservation(
                    {"releases": {str(n): {"quotaPair": {}}, str(n+1): {}}}, executor.mandate.need)

    def test_resume_under_lock_after_each_checkpoint(self):
        for forward in (True, False):
            with self.subTest(forward=forward):
                self.exercise_checkpoints(forward)

    def exercise_checkpoints(self, forward):
        pipeline, store = executor.pipeline, executor.store
        model = {"origin": 46, "forward": 47, "return": 48}
        seq = model["forward" if forward else "return"]
        plan = dict(rowModel=model, head=seq - 1, sequence=seq, old="1"*64)
        pair = dict(origin=46, headSha256="a"*64)
        cfg = {"semanticT2Base": {"releases": {"46": {"quotaPair": pair}}}}
        accepted, migration_sha, head = "b"*64, "c"*64, "d"*64
        issue = dict(payloadSha256=head, payload=dict(acceptanceSha256=accepted), windowSha256="e"*64,
                     compositionInputHashes=dict(acceptance=accepted, quotaMigration=migration_sha))
        upgrade = dict(planSha256="a"*64, quotaOperationLocks=["a", "b"])
        if forward:
            upgrade["windowSha256"] = issue["windowSha256"]
        else:
            del issue["windowSha256"]
        stage = {"issue": issue}
        proposal = {"observation": {"authorization": {"sha256": head},
                                    "candidates": {"adapter": {"cid": "a"}, "southbound": {"cid": "b"}}}}
        for stop in pipeline.pair_states(forward):
            with self.subTest(stop=stop), TemporaryDirectory() as home, \
                    patch.object(store, "trusted", side_effect=lambda p, **_: Path(p)), \
                    patch.object(store, "sync_dir"), patch.object(pipeline, "pair_roles", return_value={"a", "b"}):
                root = Path(home)
                run = SimpleNamespace(root=root, cfg=cfg, forward=forward, books=Mock(), authority=lambda: "chain")
                run.forward_creation = lambda: root
                run.books.call.return_value = issue
                readback = self.enterContext(patch.object(pipeline, "quota_readback"))
                expected = "QUOTA_ACTIVATED" if forward else "QUOTA_PREDECESSOR_VERIFIED"
                readback.return_value = dict(status=expected, r3HeadSha256=head, planSha256="a"*64)
                applied = Mock(return_value=upgrade)
                opened = Mock(return_value=True)
                save = pipeline.save

                def interrupt(path, value, **kw):
                    save(path, value, **kw)
                    if value.get("state") == stop:
                        raise InterruptedError

                def resume():
                    with (root / "lock").open("a+b") as lock:
                        if os.name == "nt":
                            import msvcrt
                            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        log = store.Journal(root)
                        pipeline.pair_issue(run, plan, "2"*64, seq)
                        pipeline.pair_upgrade(run, plan, stage,
                            lambda *args: log.effect("upgrade", stage, applied), run.books, None)
                        pipeline.pair_reopen(run, plan, stage, proposal)
                        log.effect("start", stage, opened)
                        pipeline.pair_complete(run, plan, stage, "chain")

                with patch.object(pipeline, "save", side_effect=interrupt), self.assertRaises(InterruptedError):
                    resume()
                if stop == "SWITCHED":
                    readback.side_effect = executor.mandate.Held("QUOTA_LOCK_BUSY")
                    with self.assertRaisesRegex(executor.mandate.Held, "QUOTA_LOCK_BUSY"):
                        resume()
                    opened.assert_not_called()
                    self.assertTrue((root / "upgrade.receipt").exists())
                    self.assertFalse((root / f"quota-{seq}-READ_BACK").exists())
                    readback.side_effect = None
                resume()
                self.assertEqual(store.read(root / f"quota-{seq}-OPERATE")["evidence"], head)
                applied.assert_called_once()
                self.assertEqual(readback.call_count, 2 if stop == "SWITCHED" else 1)
                opened.assert_called_once()
                with self.assertRaises(executor.mandate.Held):
                    pipeline.pair_checkpoint(run, plan, "OPENING", "f"*64)

    def test_signed_ancestry_and_recipe_revision(self):
        C = self.fixture.C
        adapter = C.document(self.previous["authorization"])
        parent = C.document(self.inputs["files"][t.T2.D115.INPUT])["origin"]
        chain = {parent["sequence"]: parent, adapter["sequence"]: adapter}
        for number in range(adapter["sequence"] + 1, 52):
            previous = chain[number - 1]
            chain[number] = dict(previous, sequence=number, supersedes=C.sha(C.canonical(previous)))

        def read(path, digest):
            raw = C.canonical(chain[int(path.stem)])
            self.assertEqual(C.sha(raw), digest)
            return raw

        with patch.object(migration.C, "read", side_effect=read):
            for number in (46, 51):
                head = chain[number]
                migration.require_migration_origin(number, head, Path("authorization"))
                plan = {}
                pins = SimpleNamespace(r3_version=number, predecessor_recipe_revision=11)
                migration.migration_digest(pins, plan, head)
                self.assertEqual(plan, {"lease": head["lease"], "predecessorRecipeRevision": 11})
                with self.assertRaises(migration.R.Held):
                    migration.require_migration_origin(number, dict(head, lease={}), Path("authorization"))

    def test_start_selects_d042_from_each_issued_cohort(self):
        books = executor.runbooks
        cfg = {"installRoot": "/r3"}
        release = {"site": {"path": "site"}, "quotaPair": {"origin": 46}}
        for version, south in ((47, "new"), (48, "original")):
            roles = {"adapter": {"containerId": "retained"}, "southbound": {"containerId": south}}
            head = dict(sequence=version, acceptanceSha256="a"*64, roles=roles)
            files = dict(rootfs={"path": south}, quotaMigration={}, acceptance={"sha256": "a"*64})
            docs = {"site": {"custody": "/home"}, "index": {"files": files},
                    south: {"rule": "D-042", "roles": deepcopy(roles)}, f"{version}.json": head}
            pins = {"C_R3_INPUTS": "index", "C_R3_INPUTS_SHA256": "d"*64}
            with patch.object(books, "release_probe_inputs", return_value=pins), \
                    patch.object(books, "bound", side_effect=lambda pin: Path(pin["path"])), \
                    patch.object(books, "read", side_effect=lambda path: docs[path.name]):
                self.assertEqual(books.quota_start(cfg, release, version, "start")["d042"], files["rootfs"])
                docs[south]["roles"]["southbound"]["containerId"] = "foreign"
                with self.assertRaises(executor.mandate.Held):
                    books.quota_start(cfg, release, version, "start")

    def test_switch_receipt_precedes_independent_readback(self):
        variant = runpy.run_path(str(t.ROOT / 'scripts/semantic_t2_book_sources.py'))['variant']
        sources = variant(t.d115.candidate_sources(), release=True, combined=True)
        upgrade = sources['tools/semantic_provider_r3/upgrade.py'].decode()
        self.assertNotIn('T2.quota_readback(', upgrade)
        self.assertIn('    I.write_once(output / receipt, canonical(report), report)', upgrade)
        self.assertIn('READ_BACK', executor.pipeline.pair_states(True))
        controller = t.historical.load_controller(sources, 'tools/semantic_provider_r3/upgrade.py',
                                                  'tools.semantic_provider_r3.quota_test_upgrade')
        args = SimpleNamespace(install_root='/install', output_directory='/out', wrapper='/wrapper',
                               current_wrapper_sha256='a'*64, lock='/lock')
        proposal = dict(versionBefore=51, versionAfter=52, wrapperProposed=dict(text='test', sha256='d'*64),
                        quotaOperationLocks=['adapter'], windowSha256='b'*64, lock=dict(identity=[1, 2]), authorization={},
                        configurationSha256='e'*64, unit={}, semanticT2={})
        composed = dict(documents={'versions/52/supervisor/configuration.json': b'{}'})
        effects = []
        native = Mock()
        native.switch_existing_wrapper.side_effect = lambda *a: effects.append('switch')
        def write(path, raw, report):
            effects.append((path.name, self.fixture.C.document(raw)['status']))
        with patch.object(migration.W, 'check', side_effect=migration.R.Held('QUOTA_WINDOW_CLOSED')), \
                patch.object(controller.I, 'native_switch', return_value=native), \
                patch.object(controller.I, 'systemctl'), patch.object(controller.I, 'service_readback'), \
                patch.object(controller.I, 'command', side_effect=InterruptedError), \
                patch.object(controller.I, 'write_once', side_effect=write):
            controller.finish_upgrade(args, proposal, composed, {})
        self.assertEqual(effects, ['switch', ('result.json', 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING')])

    def test_interrupted_upgrade_states(self):
        from contextlib import nullcontext
        variant = runpy.run_path(str(t.ROOT / 'scripts/semantic_t2_book_sources.py'))['variant']
        sources = variant(t.d115.candidate_sources(), release=True, combined=True)
        U = t.historical.load_controller(sources, 'tools/semantic_provider_r3/upgrade.py',
                                         'tools.semantic_provider_r3.recovery_test_upgrade')
        C, I = self.fixture.C, U.I
        steps = ('SIGNED', 'CLAIMED', 'PUBLISHING', 'PUBLISHED', 'STOPPED', 'UNIT', 'SWITCHING',
                 'AFTER_RENAME', 'HELD', 'RECEIPT')
        for stop in steps:
            with self.subTest(stop=stop), TemporaryDirectory() as home:
                root = Path(home)
                output, wrapper, unit = root / 'upgrade', root / 'wrapper', root / 'unit'
                wrapper.write_bytes(b'old')
                unit.write_bytes(b'old-unit')
                args = SimpleNamespace(install_root=home, output_directory=str(output), wrapper=str(wrapper),
                                       current_wrapper_sha256=C.sha(b'old'), lock='lock', plan=True)
                def pin(raw):
                    return dict(sha256=C.sha(raw), text=raw.decode())
                state = dict(versionBefore=51, versionAfter=52, authorization=dict(sequence=52, sha256='d'*64),
                             configurationSha256='e'*64, lock=dict(identity=[1, 2]), wrapperIdentity=[3],
                             unitIdentity=[4], wrapperBefore=pin(b'old'), wrapperProposed=pin(b'new'),
                             unitBefore=pin(b'old-unit'), unit=pin(b'new-unit'), semanticT2=dict(containerId='c'),
                             stoppedProvider={'a': {}, 'b': {}}, quotaOperationLocks=['a','b'],
                             compositionInputHashes=dict(quotaMigration='a'*64), windowSha256='f'*64,
                             writes=dict(directories=[dict(path=str(root / 'versions'))]))
                proposal = I.digest_plan(state)
                composed = dict(documents={'versions/data': b'bytes', 'versions/52/supervisor/configuration.json': b'{}'})
                native = Mock()
                def custody(path, mode):
                    return Path(path).read_bytes(), (4 if Path(path) == unit else 3,)
                native.custody.side_effect = custody
                def halt(step):
                    if stop == step and not args.plan and not resumed:
                        raise InterruptedError(step)
                def publish(path, raw, **kwargs):
                    if path.exists():
                        self.assertEqual(path.read_bytes(), raw)
                        return
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(raw)
                    halt({'upgrade-claim.json':'CLAIMED', 'data':'PUBLISHING', 'configuration.json':'PUBLISHED',
                          'result.json':'RECEIPT'}.get(path.name))
                def switch(path, prior, raw, evidence, *rest):
                    self.assertEqual(wrapper.read_bytes(), b'old')
                    claim = evidence / 'runtime-switch-claim.json'
                    self.assertFalse(claim.exists())
                    claim.write_bytes(C.canonical(dict(schema='ouf.semantic-provider-runtime-switch-claim.v1',
                        state='SWITCHING', priorWrapperHash=prior, proposedWrapperHash=C.sha(raw),
                        containerLifecycleOperations=0, notReleaseAcceptance=True)))
                    halt('SWITCHING')
                    wrapper.write_bytes(raw)
                    if stop == 'HELD':
                        (output / 'result.json').write_bytes(C.canonical(dict(status='HELD', planSha256=args.plan_sha256)))
                        halt('HELD')
                    halt('AFTER_RENAME')
                    return {}
                native.switch_existing_wrapper.side_effect = switch
                def systemctl(args, action, *rest):
                    if action == 'stop':
                        halt('STOPPED')
                    if action == 'daemon-reload' and unit.read_bytes() == b'new-unit':
                        halt('UNIT')
                def observe(args, **kw):
                    self.assertEqual(kw.get('switched', False), wrapper.read_bytes() == b'new')
                    self.assertEqual(kw.get('unit_switched', False), unit.read_bytes() == b'new-unit')
                    return state, composed
                resumed = False
                upgrade = self.fixture.book['quota_upgrade']
                with patch.dict(upgrade.__globals__, U=U, durable_file=publish,
                                durable_directory=lambda path: path.mkdir(exist_ok=True)), \
                        patch.object(I, 'UNIT_PATH', unit), patch.object(I, 'native_switch', return_value=native), \
                        patch.object(I, 'guard', return_value=nullcontext()), patch.object(I.V, 'private_directory'), \
                        patch.object(I, 'operation_locks', return_value=nullcontext()), \
                        patch.object(I, 'systemctl', side_effect=systemctl), patch.object(I, 'service_readback'), \
                        patch.object(I, 'verify_publication', return_value=dict(pythonPath='py', pythonSha256='a'*64)), \
                        patch.object(I, 'command'), patch.object(U, 'observe', side_effect=observe), \
                        patch.object(migration.W, 'check', side_effect=migration.R.Held('QUOTA_WINDOW_CLOSED')):
                    self.assertEqual(upgrade(args)['planSha256'], proposal['planSha256'])
                    args.plan, args.plan_sha256 = False, proposal['planSha256']
                    with self.assertRaises(InterruptedError):
                        halt('SIGNED')
                        upgrade(args)
                    resumed = True
                    args.plan = True
                    # Exercise the actual A2 claim paths. A return must recover
                    # the same plan, even if the native result was HELD.
                    p, store = executor.pipeline, executor.store
                    run = SimpleNamespace(cfg={'semanticT2Base': {'releases': {'51': {'quotaPair': {'origin': 51}}}}})
                    stage = dict(cid='c')
                    claim = p.lifecycle_book_claim(p.digest(stage), upgrade(args), 'upgrade')
                    books = Mock()
                    def dispatch(op, version, approved=None):
                        args.plan, args.plan_sha256 = approved is None, approved
                        return upgrade(args)
                    books.call.side_effect = dispatch
                    with patch.object(store, 'trusted', side_effect=lambda path, **_: Path(path)), \
                            patch.object(store, 'sync_dir'):
                        store.save(root / 'plan', dict(head=51, sequence=52, rowModel=dict(forward=52)))
                        store.save(root / 'stage', stage)
                        store.save(root / 'upgrade.claim', claim)
                        self.assertFalse(p.legacy_pending_upgrade(run, root, 52))
                        self.assertEqual(p.reviewed_upgrade(books, root, 52), claim['plan'])
                        self.assertFalse((root / 'upgrade.receipt').exists())
                        result = p.finish_book_claim(run, store.Journal(root), books, 'upgrade', 52, claim)
                        self.assertEqual(store.read(root / 'upgrade.receipt')['result'], result)
                    self.assertEqual(result['status'], executor.runbooks.SUCCESS['upgrade'])
                    self.assertEqual(result['wrapperAfter'], C.sha(b'new'))
                    self.assertEqual(upgrade(args), result)
                    self.assertEqual(native.switch_existing_wrapper.call_count, 2 if stop == 'SWITCHING' else 1)
                    for path in (wrapper, unit):
                        original = path.read_bytes()
                        path.write_bytes(b'foreign')
                        with self.assertRaises(C.A.OperationDenied):
                            upgrade(args)
                        path.write_bytes(original)
                    with patch.dict(state, quotaOperationLocks=['a', 'other']):
                        with self.assertRaises(C.A.OperationDenied):
                            upgrade(args)
                    primitive = output / 'runtime-switch-claim.json'
                    primitive.write_bytes(C.canonical(dict(state='SWITCHING')))
                    with self.assertRaises(C.A.OperationDenied):
                        upgrade(args)

    def test_return_interrupted_during_reconciliation(self):
        p, store = executor.pipeline, executor.store
        with TemporaryDirectory() as home, patch.object(store, 'trusted', side_effect=lambda path, **_: Path(path)), \
                patch.object(store, 'sync_dir'):
            root = Path(home)
            run = Mock(root=root, window_guard=None)
            run.cfg = dict(semanticT2Base=dict(releases={'51': dict(quotaPair=dict(origin=51))}))
            run.effect_result = p.Cutover.effect_result
            run.issuing_run.return_value = root / 'forward'
            run.supervisor.side_effect = lambda v: {51: 'previous', 52: 'published'}[v]
            book = Mock()
            upgrade = dict(authorization=dict(sha256='b'*64), planSha256='a'*64)
            plan = dict(head=52, installed=51, reconcileUpgrade=upgrade, returnFrom='return')
            folder = root / 'return'
            folder.mkdir()
            store.save(folder / 'reconcile-upgrade.claim', upgrade)
            p.restore_stop_verified(run, folder, plan, 52)
            run.closed.assert_called_once_with('previous')
            book.call.side_effect = [upgrade, dict(upgrade, status=p.SUCCESS['upgrade'])]
            with patch.object(p, 'return_upgrade_book', return_value=book):
                for _ in range(2):
                    self.assertEqual(p.restore_pair_upgrade(run, plan, 'previous'), 'published')
            self.assertEqual(book.call.call_count, 2)

    def test_expired_after_claim(self):
        with TemporaryDirectory() as home, patch.object(migration.Q, 'ROOT', Path(home)), \
                patch.object(migration.W, 'check', side_effect=migration.R.Held('QUOTA_WINDOW_CLOSED')):
            pins = SimpleNamespace(upgrade_receipt={'path': '/proof', 'sha256': 'd'*64},
                                   r3_version=52, r3_head_sha256='e'*64, adapter_cid='a'*64, southbound_cid='b'*64)
            with self.assertRaisesRegex(migration.R.Held, 'QUOTA_ACTIVATION_DRIFT'):
                migration.publish_activation(pins, {})
            with self.assertRaisesRegex(migration.R.Held, 'QUOTA_WINDOW_CLOSED'):
                migration.publish_activation(SimpleNamespace(), {})

    def test_semantic_only_after_abandoned_quota(self):
        prior = dict(adapter='a', southbound='b')
        plan = dict(window={'path': '/expired'}, predecessor=dict(cids=prior, r3=dict(
            version=51, authorization=dict(sha256='e'*64))))
        with TemporaryDirectory() as home, patch.object(migration.Q, 'ROOT', Path(home)), \
                patch.object(migration, 'staged_plan', return_value=plan):
            (Path(home) / 'migration.json').touch()
            for seq in (52, 53):
                with self.subTest(sequence=seq):
                    head = dict(sequence=seq, supersedes='e'*64,
                                roles={k: dict(containerId=v) for k, v in prior.items()})
                    self.assertIsNone(migration.start_window(head, home))

    def test_plan_rejects_stale_start_before_stop(self):
        books = executor.runbooks
        name = 'tools/semantic_provider_routes/quota_migration.py'
        raw = (t.ROOT / name).read_bytes().replace(b'\r\n', b'\n')
        stamp = self.fixture.C.sha(raw)
        review = dict(status='QUOTA_PREFLIGHT_READY', inputsSha256='a'*64, pending=[],
                      startSources={name: stamp, 'tools/semantic_provider_r3/operate.py':
                                    self.fixture.C.sha((t.ROOT / 'tools/semantic_provider_r3/operate.py').read_bytes())})
        def exercise(f):
            f.cfg['semanticT2Base']['releases']['46']['quotaPair'] = dict(origin=46)
            c, _, _ = f.make_cutover('105', 'forward', f.new, True)
            fresh = f.root / 'operate'
            fresh.write_bytes(''.join(f'  fetch {k} {v}\n' for k, v in review['startSources'].items()).encode())
            stale = f.root / 'stale'
            stale.write_bytes(fresh.read_bytes().replace(stamp.encode(), b'0'*64))
            c.books.binding.return_value = stale
            with patch.object(books, 'quota_effect', return_value=review):
                with self.assertRaisesRegex(executor.mandate.Held, 'INSTALL_R3_OPERATE'):
                    c.execute('review-plan')
                self.assertFalse(f.head.waiting)
                c.books.binding.side_effect = [fresh, stale]
                with self.assertRaisesRegex(executor.mandate.Held, 'INSTALL_R3_OPERATE'):
                    books.quota_preflight(c.books, 47)
                c.books.binding.side_effect = None
                c.books.binding.return_value = fresh
                with patch.object(books, 'autostart_absent', return_value=False), patch.object(
                        books, 'trusted', side_effect=FileNotFoundError), self.assertRaisesRegex(
                        executor.mandate.Held, 'INSTALL_R3_AUTOSTART'):
                    books.quota_preflight(c.books, 47)
                unit = t.ROOT / 'ops/vps/systemd/ouf-semantic-r3-autostart.service'
                home = books.AUTOSTART_ROOT
                pins = {str(home / 'source' / k): v for k,v in review['startSources'].items()}
                pins.update({str(books.AUTOSTART_UNIT): self.fixture.C.sha(unit.read_bytes()),
                             str(home / 'config.json'): 'c'*64,
                             str(home / 'source/scripts/autostart-semantic-provider-r3.py'): 'd'*64})
                receipt = dict(status='R3_AUTOSTART_INSTALLED_ENABLED', installedSha256=pins)
                with patch.multiple(books, autostart_absent=Mock(return_value=False), trusted=Mock(return_value=unit),
                                    read=Mock(return_value=receipt), bound=Mock()):
                    books.quota_preflight(c.books, 47)
                    for key, source_hash in review['startSources'].items():
                        self.assertEqual(self.fixture.C.sha((t.ROOT / key).read_bytes()), source_hash)
                        books.bound.assert_any_call(dict(path=str(home / 'source' / key), sha256=source_hash))
                    receipt['installedSha256'][str(home / 'source' / name)] = '0'*64
                    with self.assertRaisesRegex(executor.mandate.Held, 'INSTALL_R3_AUTOSTART'):
                        books.quota_preflight(c.books, 47)
        executor.RoundTrip().round_trip(signed=True, migrations=[], source_sequence=46,
                                        exercise=exercise, change=True, tail_size=5)

    def test_restart_and_return_outside_window(self):
        C = self.fixture.C
        prior = dict(adapter='a'*64, southbound='b'*64)
        def roles(ids):
            return {k: dict(containerId=v) for k, v in ids.items()}
        head = dict(sequence=52, supersedes='e'*64, roles=roles(dict(prior, southbound='c'*64)))
        window = dict(path='/window', sha256='d'*64)
        plan = dict(window=window, predecessor=dict(cids=prior, r3=dict(version=51,
                    authorization=dict(sha256=head['supersedes']))))
        with TemporaryDirectory() as home, patch.object(migration, 'staged_plan', return_value=plan), \
                patch.object(migration.C, 'read', side_effect=lambda path, *a, **kw: Path(path).read_bytes()):
            root = Path(home)
            (root / 'migration.json').touch()
            (root / '52.json').write_bytes(C.canonical(head))
            stamp = C.sha(C.canonical(head))
            with patch.object(migration.Q, 'ROOT', root):
                self.assertEqual(migration.start_window(head, root), window)
                returned = dict(sequence=53, supersedes=stamp, roles=roles(prior))
                self.assertIsNone(migration.start_window(returned, root))
                auth = dict(sequence=52, sha256=stamp)
                claim = dict(versionAfter=52, authorization=auth, wrapperProposed=dict(sha256='f'*64),
                             quotaOperationLocks=['a'*64, 'b'*64], compositionInputHashes=dict(quotaMigration='a'*64))
                receipt = dict(versionAfter=52, authorization=auth, status='SEMANTIC_PROVIDER_R3_UPGRADED_WAITING',
                               switchOutcome='REPLACED', wrapperAfter='f'*64, planSha256=C.sha(C.canonical(claim)))
                (root / 'upgrade-claim.json').write_bytes(C.canonical(dict(claim, planSha256=receipt['planSha256'])))
                raw = C.canonical(receipt)
                (root / 'result.json').write_bytes(raw)
                active = dict(status='QUOTA_ACTIVATED', cids=dict(prior, southbound='c'*64), migrationSha256='a'*64,
                              r3HeadSha256=stamp, upgrade=dict(path=str(root / 'result.json'), sha256=C.sha(raw)))
                pins = SimpleNamespace(upgrade_receipt=active['upgrade'], r3_version=52, r3_head_sha256=stamp,
                                       adapter_cid=prior['adapter'], southbound_cid='c'*64)
                with patch.object(migration.W, 'check', side_effect=migration.R.Held('QUOTA_WINDOW_CLOSED')), \
                        patch.object(migration.C, 'write_document', side_effect=lambda p, d: p.write_bytes(C.canonical(d))):
                    migration.publish_activation(pins, active)
                self.assertIsNone(migration.start_window(head, root))
                self.assertEqual(migration.start_window(dict(head, roles=roles(dict(prior, southbound='x'))), root), window)
                receipt['versionAfter'] += 1
                (root / 'result.json').write_bytes(C.canonical(receipt))
                self.assertEqual(migration.start_window(head, root), window)

    def test_new_attempt_after_pending(self):
        p, store = executor.pipeline, executor.store
        model = dict(origin=51, forward=52, **{'return': 53})
        plan = dict(rowModel=model, head=51, sequence=52, old='1'*64)
        cfg = {'semanticT2Base': {'releases': {'51': {'quotaPair': dict(origin=51)}}}}
        with TemporaryDirectory() as home, patch.object(store, 'trusted', side_effect=lambda p, **_: Path(p)), \
                patch.object(store, 'sync_dir'):
            run = SimpleNamespace(root=Path(home), cfg=cfg, forward=True, books=Mock())
            run.books.call.side_effect = executor.mandate.Held('ACCEPTANCE_PENDING')
            for attempt, cid in (('101', '2'), ('102', '3')):
                folder = run.root / attempt
                folder.mkdir()
                run.forward_creation = lambda: folder
                with self.assertRaisesRegex(executor.mandate.Held, 'ACCEPTANCE_PENDING'):
                    p.pair_issue(run, plan, cid*64, 52)
                archive = p.pair_archive(run, dict(plan, sequence=model['origin']), {})
                self.assertEqual(archive['quota']['attempt'], attempt)
                self.assertIn('quota-52-RENEWING_ACCEPTANCE', archive['quota']['checkpoints'])
            self.assertFalse(list(run.root.glob('quota-*')))

    def test_failed_start_locks_current_pair(self):
        from contextlib import nullcontext
        p = executor.pipeline
        current = {'a'*64, 'c'*64}
        run = SimpleNamespace(cfg=dict(installRoot='/fixture', roleCids=['a'*64, 'b'*64]), current_version=lambda: 52)
        with patch.object(p, 'pair_roles', return_value=current), \
                patch.object(p.netns, 'lock', return_value=nullcontext()) as lock:
            with p.netns.locked(run, dict(coordinator=dict(commonLockPath='/lock'))):
                self.assertEqual({call.args[0].parent.name for call in lock.call_args_list[:2]}, current)

    def test_plan_refuses_missing_index_before_stop(self):
        def exercise(f):
            f.cfg['semanticT2Base']['releases']['46']['quotaPair'] = dict(origin=46)
            c, _, _ = f.make_cutover('105', 'forward', f.new, True)
            self.enterContext(patch.object(executor.pipeline, 'quota_preflight',
                                          side_effect=executor.mandate.Held('R3_D107_ACCEPTANCE_PENDING')))
            with self.assertRaisesRegex(executor.mandate.Held, 'R3_D107_ACCEPTANCE_PENDING'):
                c.execute('review-plan')
            self.assertFalse(f.head.waiting)
        executor.RoundTrip().round_trip(signed=True, migrations=[], source_sequence=46,
                                        exercise=exercise, change=True, tail_size=5)

    def test_quota_plan_margin_and_stopped_inputs(self):
        C, book = self.fixture.C, self.fixture.book
        reader = Mock()
        raw = C.canonical(dict(schema='ouf.semantic-provider-quota-window.v1', opensAt=100, closesAt=200))
        reader.bound.return_value = raw
        pins = SimpleNamespace(window='/window', window_sha256=C.sha(raw))
        with patch.object(migration.C, 'read', return_value=raw):
            for now in (99, 150, 183, 200):
                with patch('time.time', return_value=now):
                    if now == 150:
                        book['quota_margin'](pins, reader, dict(window={}), 17)
                    else:
                        with self.assertRaises((migration.R.Held, C.A.OperationDenied)):
                            book['quota_margin'](pins, reader, dict(window={}), 17)
        bundle = dict(files=dict(acceptance=dict(path='/proof', sha256=None),
                                 coordinator=dict(path='/owner', sha256='d'*64)))
        review = dict(inputsSha256=C.sha(C.canonical(bundle)), pending=['acceptance'])
        with self.assertRaises(C.A.OperationDenied):
            book['check_quota_review'](bundle, review)
        bundle['files']['acceptance']['sha256'] = 'b'*64
        book['check_quota_review'](bundle, review)
        bundle['files']['coordinator']['sha256'] = 'c'*64
        with self.assertRaises(C.A.OperationDenied):
            book['check_quota_review'](bundle, review)

    def test_idle_return_observes_without_start_or_forward_readback(self):
        p = executor.pipeline
        cfg = dict(installRoot='/fixture', semanticT2Base=dict(releases={'51':dict(quotaPair=dict(origin=51))}))
        run = SimpleNamespace(cfg=cfg, forward=False, books=Mock())
        obs = dict(authorization=dict(sequence=52, decision='OPERATE'), lease=p.PARTIAL_STOP_CLOSED,
                   supervisor=dict(state='WAITING'))
        run.books.call.return_value = dict(reason='R3_STOP_NO_RUNNING_CANDIDATE', lastObservation=obs)
        self.assertEqual(p.pair_observation(run, 'start', 52)['observation'], obs)
        run.books.call.assert_called_once_with('stop', 52, observe_stopped=True)
