"""Exercise the sealed T2 compiler with D-107 and A2's image-change fixture."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import os
import runpy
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

    def roundtrip(self, n, f):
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
        pipeline, store = executor.pipeline, executor.store
        model = {"origin": 46, "forward": 47, "return": 48}
        plan = dict(rowModel=model, head=46, sequence=47, old="1"*64)
        pair = dict(origin=46, headSha256="a"*64)
        cfg = {"semanticT2Base": {"releases": {"46": {"quotaPair": pair}}}}
        accepted, migration_sha, head = "b"*64, "c"*64, "d"*64
        issue = dict(payloadSha256=head, payload=dict(acceptanceSha256=accepted), windowSha256="e"*64,
                     compositionInputHashes=dict(acceptance=accepted, quotaMigration=migration_sha))
        stage = {"issue": issue}
        proposal = {"observation": {"authorization": {"sha256": head},
                                    "candidates": {"adapter": {"cid": "a"}, "southbound": {"cid": "b"}}}}
        for stop in pipeline.pair_states(True):
            with self.subTest(stop=stop), TemporaryDirectory() as home, \
                    patch.object(store, "trusted", side_effect=lambda p, **_: Path(p)), \
                    patch.object(store, "sync_dir"), patch.object(pipeline, "pair_roles", return_value={"a", "b"}):
                root = Path(home)
                run = SimpleNamespace(root=root, cfg=cfg, forward=True, books=Mock(), authority=lambda: "chain")
                run.forward_creation = lambda: root
                run.books.call.return_value = issue
                readback = self.enterContext(patch.object(pipeline, "quota_readback"))
                readback.return_value = dict(status="QUOTA_ACTIVATED", r3HeadSha256=head, planSha256="a"*64)
                applied = Mock(return_value=dict(planSha256="a"*64, windowSha256=issue["windowSha256"], quotaOperationLocks=["a", "b"]))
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
                        pipeline.pair_issue(run, plan, "2"*64, 47)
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
                    self.assertFalse((root / "quota-47-READ_BACK").exists())
                    readback.side_effect = None
                resume()
                self.assertEqual(store.read(root / "quota-47-OPERATE")["evidence"], head)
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
                        quotaOperationLocks=['adapter'], lock=dict(identity=[1, 2]), authorization={},
                        configurationSha256='e'*64, unit={}, semanticT2={})
        composed = dict(documents={'versions/52/supervisor/configuration.json': b'{}'})
        effects = []
        native = Mock()
        native.switch_existing_wrapper.side_effect = lambda *a: effects.append('switch')
        def write(path, raw, report):
            effects.append((path.name, self.fixture.C.document(raw)['status']))
        with patch.object(controller.I, 'native_switch', return_value=native), \
                patch.object(controller.I, 'systemctl'), patch.object(controller.I, 'service_readback'), \
                patch.object(controller.I, 'command', side_effect=InterruptedError), \
                patch.object(controller.I, 'write_once', side_effect=write):
            controller.finish_upgrade(args, proposal, composed, {})
        self.assertEqual(effects, ['switch', ('result.json', 'SEMANTIC_PROVIDER_R3_UPGRADED_WAITING')])

    def test_restart_and_return_outside_window(self):
        C = self.fixture.C
        prior = dict(adapter='a', southbound='b')
        def roles(ids):
            return {k: dict(containerId=v) for k, v in ids.items()}
        head = dict(sequence=52, supersedes='e'*64, roles=roles(dict(prior, southbound='c')))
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
                             quotaOperationLocks=['a', 'b'], compositionInputHashes=dict(quotaMigration='a'*64))
                receipt = dict(versionAfter=52, authorization=auth, status='SEMANTIC_PROVIDER_R3_UPGRADED_WAITING',
                               switchOutcome='REPLACED', wrapperAfter='f'*64, planSha256=C.sha(C.canonical(claim)))
                (root / 'upgrade-claim.json').write_bytes(C.canonical(dict(claim, planSha256=receipt['planSha256'])))
                raw = C.canonical(receipt)
                (root / 'result.json').write_bytes(raw)
                active = dict(status='QUOTA_ACTIVATED', cids=dict(prior, southbound='c'), migrationSha256='a'*64,
                              r3HeadSha256=stamp, upgrade=dict(path=str(root / 'result.json'), sha256=C.sha(raw)))
                (root / 'active.json').write_bytes(C.canonical(active))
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
