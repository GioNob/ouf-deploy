"""Private C7 fixtures. Exercise the seed, locked installer and installed entry."""
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

import test_a2_bootstrap as initial
from site_profile_fixture import c4_bytes, sha, v2, v3

with patch.object(sys, "path", [str(initial.ROOT), *sys.path]):
    from tools.privileged_executor import bootstrap, promotion
    from tools.site_profile.projections import normalize


HOST = ("host-inventory", "edge")
DB = ("database-check", "mcp")
GATEWAY = ("gateway-check", "mcp")
START, END = "2000-01-01T00:00:00Z", "2099-01-01T00:00:00Z"


class Promotion(unittest.TestCase):
    def setUp(self):
        f = self.fixture = initial.Initial()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.inst, self.journal = f.inst, f.journal
        site = v2(remote_db=True)
        site["iam"]["kind"] = "existing-iam"
        cfg = bootstrap.initial_profile(f.batch(site), "edge")
        self.site = normalize(site)
        self.assertEqual(cfg["profileSha256"], sha(self.site))
        cfg["paths"] = f.cfg["paths"]  # Same temporary POSIX adapter as 06.
        f.cfg = self.cfg = cfg
        f.hostname = cfg["dnsName"]
        self.write(f.path, cfg)
        self.seed = f.apply_reviewed()
        self.entry = runpy.run_path(str(self.inst.ENTRY))

        def blob(argv, **kwargs):
            if argv[-1] == f.head + ":tools/privileged_executor/promotion.py":
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                return (initial.ROOT / "tools/privileged_executor/promotion.py").read_bytes()
            return f.blob(argv, **kwargs)

        f.git.side_effect = blob
        self.enterContext(patch.dict(os.environ, SUDO_USER=cfg["runnerAccount"], SUDO_UID=str(f.uid)))
        self.write(self.journal / "a2-site.json", self.site)
        self.inbox = Path(cfg["paths"]["inbox"]) / "retained"
        self.inbox.write_bytes(b"fixture")
        self.proofs = {}
        for op in (HOST, DB, GATEWAY):
            self.prepare(op)

    def write(self, path, doc):
        path.write_bytes(c4_bytes(doc))
        path.chmod(0o600)
        return path

    def prepare(self, op, *, proof_bytes=None, **changes):
        operation, target = op
        facts = sha(self.seed)
        subject = promotion.resource(self.site, "edge", operation, target)
        if subject:
            owner = subject["hostId"]
            cid, frame = sha(subject), changes.get("frameSha256", sha("frame"))
            if proof_bytes is None:
                proof_bytes = c4_bytes({"contract": "ouf.a2-readback.v1", "operation": operation,
                                       "native": subject, "status": "READY", "cid": cid, "frameSha256": frame})
            receipt = bootstrap.sha(proof_bytes)
            path = self.journal / ("a2-proof-" + receipt)
            path.write_bytes(proof_bytes)
            path.chmod(0o600)
            fact = {"contract": "ouf.a2-observation.v1", **promotion.identity(self.cfg, self.site, owner),
                    **subject, "status": "READY", "observedAt": START, "validUntil": END,
                    "cid": cid, "frameSha256": frame, "receiptSha256": receipt,
                    "runId": 2, "runAttempt": 1, "jobId": 3, **changes}
            self.proofs[op] = self.write(self.journal / f"a2-fact-{sha(subject)}.json", fact)
            facts = sha(fact)
        scope = {"operation": operation, "targetId": target}
        mandate = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                   **promotion.identity(self.cfg, self.site, "edge"), **scope, "phase": "proof",
                   "seedReceiptSha256": sha(self.seed), "factsSha256": facts,
                   "validFrom": START, "validUntil": END}
        return self.write(self.journal / f"a2-mandate-{sha(scope)}.json", mandate)

    def cli(self, op, digest=None):
        args = ["apply" if digest else "plan", str(self.inst.ROOT / "profile.json"),
                "--profile-kind", "promotion", "--operation", op[0], "--target-id", op[1]]
        if digest:
            args.extend(["--plan-sha256", digest])
        with redirect_stdout(io.StringIO()) as out:
            self.inst.main(args)
        return json.loads(out.getvalue())

    def approve(self, plan, **changes):
        overrides = {"contract": promotion.REVIEW_CONTRACT, "jobId": 20 + plan["attempt"], **changes}
        return self.fixture.approve(plan, **overrides)

    def promote(self, op):
        plan = self.cli(op)
        self.approve(plan)
        result = self.cli(op, plan["planSha256"])
        self.assertEqual(result["status"], "VERIFIED")
        return result

    def use(self, op, plan, **changes):
        request = {"hostId": "edge", "runnerName": self.cfg["runnerName"], "operation": op[0],
                   "targetId": op[1], "planSha256": plan["planSha256"], **changes}
        return self.entry["dispatch"](c4_bytes(request), self.cfg, self.inst.ROOT, self.inst.ENTRY,
                                      self.seed["preconditionsSha256"], self.inst.RULE)

    def test_from_06_only_reviewed_scope_and_idempotent_retry(self):
        before = self.fixture.snapshot()
        plan = self.cli(HOST)
        self.assertEqual(sha({k: v for k, v in plan.items() if k != "planSha256"}), plan["planSha256"])
        self.assertEqual(plan["add"]["operation"], HOST[0])
        with self.assertRaisesRegex(ValueError, "PROMOTION_REVIEW"):
            self.cli(HOST, plan["planSha256"])
        with self.assertRaises(ValueError):
            self.use(HOST, plan)
        self.assertEqual(before, self.fixture.snapshot())
        result = self.promote(HOST)
        self.assertEqual(self.use(HOST, result)["status"], "VERIFIED")
        for op in (DB, GATEWAY, ("r3-create", "edge"), ("module-install", "mcp")):
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.use(op, result)
        after = self.fixture.snapshot()
        self.assertEqual(before, {p: after[p] for p in before})
        for pin in (None, plan["planSha256"]):
            self.assertEqual(self.cli(HOST, pin)["status"], "UNCHANGED")
        self.assertEqual(after, self.fixture.snapshot())
        second = self.promote(DB)
        self.assertEqual(second["previousReceiptSha256"], sha(result))
        self.assertEqual(self.use(HOST, result)["status"], "VERIFIED")
        self.assertEqual(self.use(DB, second)["status"], "VERIFIED")
        self.assertEqual(self.inbox.read_bytes(), b"fixture")
        with self.assertRaisesRegex(ValueError, "INITIAL_ROOT_OCCUPIED"):
            self.fixture.cli()

    def test_reserved_and_wrong_host_never_planned(self):
        self.assertEqual({row[0] for row in promotion.RESERVED.values()},
                         {str(n) for n in (*range(10, 16), *range(22, 28))})
        for op in [*((name, "edge") for name in promotion.RESERVED), ("sign", "edge"),
                   (DB[0], "udp"), (HOST[0], "core"), ("cutover", "mcp")]:
            with self.subTest(op=op), self.assertRaisesRegex(ValueError, "PROMOTION_SCOPE"):
                self.cli(op)

    def test_c7_owner_matrix(self):
        for site in v3():
            local = site["modules"]["mcp"]["hostId"]
            for op, endpoint in ((DB, "db"), (GATEWAY, "gateway")):
                subject = promotion.resource(site, local, *op)
                self.assertEqual(subject["hostId"], site["endpoints"][endpoint]["hostId"])
            self.assertIsNone(promotion.resource(site, local, HOST[0], local))

    def test_wrong_db_runner_a2_revision_clock_or_document_even_with_matching_mandate(self):
        for change in ({"runnerName": self.cfg["runnerName"]}, {"hostId": "edge"},
                       {"a2Ref": self.cfg["a2Ref"]}, {"revision": True}, {"revision": 2},
                       {"deployCommit": "d" * 40}, {"observedAt": END}, {"validUntil": START},
                       {"status": "UNKNOWN"}, {"jobId": False}, {"command": "SYNTHETIC_PRIVATE_INPUT"}):
            self.prepare(DB, **change)
            with self.subTest(field=next(iter(change))), self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
                self.cli(DB)

    def native_path(self, op):
        fact = json.loads(self.proofs[op].read_bytes())
        return self.journal / ("a2-proof-" + fact["receiptSha256"])

    def test_swapped_native_receipts_refused_even_with_matching_mandate(self):
        db, gateway = (self.native_path(op).read_bytes() for op in (DB, GATEWAY))
        for op, raw in ((GATEWAY, db), (DB, gateway)):
            self.prepare(op, proof_bytes=raw)
            with self.subTest(operation=op[0]), self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
                self.cli(op)
        self.assertFalse(list(self.journal.glob("a2-promotion-*")))

    def test_native_receipt_must_prove_each_binding(self):
        proof = json.loads(self.native_path(GATEWAY).read_bytes())
        for key, value in (("contract", "unknown"), ("operation", DB[0]), ("status", "ROLLED_BACK"),
                           ("cid", sha("other")), ("frameSha256", sha("other")),
                           ("kind", "database"), ("resourceId", "other"), ("hostId", "edge")):
            change = {"native": {**proof["native"], key: value}} if key in proof["native"] else {key: value}
            self.prepare(GATEWAY, proof_bytes=c4_bytes({**proof, **change}))
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
                self.cli(GATEWAY)

    def test_native_receipt_exact_bytes_and_closed_shape(self):
        raw = self.native_path(DB).read_bytes()
        proof = json.loads(raw)
        for invalid in (b"opaque", b'{"status":"READY",' + raw[1:], c4_bytes({**proof, "extra": 1}),
                        c4_bytes({"native": proof["native"], "cid": proof["cid"]})):
            self.prepare(DB, proof_bytes=invalid)
            with self.subTest(size=len(invalid)), self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
                self.cli(DB)
        self.prepare(DB, proof_bytes=raw + b"\n")
        result = self.promote(DB)
        path = self.native_path(DB)
        self.assertEqual(self.use(DB, result)["status"], "VERIFIED")
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
            self.use(DB, result)

    def test_fact_expiring_during_read_denies_installed_dispatch(self):
        deadline = datetime(2050, 1, 1, tzinfo=timezone.utc)
        mandate = self.prepare(GATEWAY, validUntil=deadline.isoformat())
        result = self.promote(GATEWAY)
        read = Path.read_bytes

        class Clock(datetime):
            @classmethod
            def now(cls, tz):
                return instant.astimezone(tz)

        def delayed(path):
            nonlocal instant
            raw = read(path)
            if path == delayed_path:
                instant = deadline
            return raw

        for delayed_path in (self.native_path(GATEWAY), mandate):
            instant = deadline - timedelta(microseconds=1)
            with self.subTest(document=delayed_path.name.split("-")[1]), patch("datetime.datetime", Clock), \
                    patch.object(Path, "read_bytes", delayed), self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
                self.use(GATEWAY, result)
            self.assertEqual(instant, deadline)

    def test_fact_and_mandate_share_one_utc_instant(self):
        with patch.object(promotion, "datetime", wraps=datetime) as clock:
            promotion.capability(self.cfg, self.journal, sha(self.seed), *DB)
            clock.now.assert_called_once_with(timezone.utc)

    def test_gateway_drift_and_missing_proof_block_use(self):
        result = self.promote(GATEWAY)
        path = self.proofs[GATEWAY]
        original = json.loads(path.read_bytes())
        self.assertEqual(self.use(GATEWAY, result)["status"], "VERIFIED")
        self.write(path, dict(original, cid=sha("changed")))
        with self.assertRaisesRegex(ValueError, "PROMOTION_MANDATE"):
            self.use(GATEWAY, result)
        self.write(path, original)
        (self.journal / ("a2-proof-" + original["receiptSha256"])).unlink()
        with self.assertRaisesRegex(ValueError, "PROMOTION_FACT"):
            self.use(GATEWAY, result)

    def test_mandate_and_review_revocation_are_effective_on_use(self):
        mandate = self.prepare(DB)
        result = self.promote(DB)
        original = json.loads(mandate.read_bytes())
        for change in ({"decision": "REVOKED"}, {"validUntil": START}, {"phase": "apply"}):
            self.write(mandate, {**original, **change})
            with self.assertRaisesRegex(ValueError, "PROMOTION_MANDATE"):
                self.use(DB, result)
        self.write(mandate, original)
        (self.journal / ("a2-review-" + result["planSha256"] + ".json")).unlink()
        with self.assertRaisesRegex(ValueError, "PROMOTION_REVIEW"):
            self.use(DB, result)

    def test_no_review_transfer_and_seed_evidence_required(self):
        plan = self.cli(DB)
        for change in ({"planSha256": sha("other")}, {"hostId": "store"},
                       {"reviewRef": self.seed["reviewRef"]}, {"jobId": self.seed["jobId"]},
                       {"contract": "ouf.a2-initial-review.v1"}, {"decision": "DENIED"}):
            self.approve(plan, **change)
            with self.assertRaisesRegex(ValueError, "PROMOTION_REVIEW"):
                self.cli(DB, plan["planSha256"])
        self.approve(plan)
        (self.journal / ("a2-review-" + self.seed["planSha256"] + ".json")).unlink()
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli(DB, plan["planSha256"])

    def test_replacement_does_not_reactivate_an_older_grant(self):
        first = self.promote(DB)
        self.prepare(DB, frameSha256=sha("next"))
        with self.assertRaisesRegex(ValueError, "PROMOTION_DRIFT"):
            self.use(DB, first)
        plan = self.cli(DB)
        self.approve(plan, jobId=first["jobId"])
        with self.assertRaisesRegex(ValueError, "PROMOTION_REVIEW"):
            self.cli(DB, plan["planSha256"])
        second = self.promote(DB)
        self.assertEqual(self.use(DB, second)["status"], "VERIFIED")
        self.prepare(DB)
        for result in (first, second):
            with self.assertRaises(ValueError):
                self.use(DB, result)

    def test_seed_custody_and_closed_manifest_are_rechecked_by_installed_entry(self):
        plan = self.promote(DB)
        for path in (self.proofs[DB], self.inst.RULE, self.journal / "a2-site.json",
                     self.inst.ROOT / "a2-initial-00000001.closed.json"):
            with patch.dict(self.fixture.owners, {path: self.fixture.uid}), self.assertRaises(ValueError):
                self.use(DB, plan)
        path = self.inst.ROOT / "a2-capabilities-00000001.json"
        manifest = json.loads(path.read_bytes())
        manifest["grants"][0]["operation"] = GATEWAY[0]
        self.write(path, manifest)
        with self.assertRaisesRegex(ValueError, "PROMOTION_RECONCILIATION"):
            self.use(GATEWAY, plan)

    def test_v6_loss_after_intent_denies_promotion_and_seed_replay(self):
        plan = self.cli(DB)
        self.approve(plan)
        with patch.object(self.inst, "sync_dir", side_effect=OSError), self.assertRaises(OSError):
            self.cli(DB, plan["planSha256"])
        self.assertTrue((self.journal / "a2-promotion-00000001.intent.json").is_file())
        with self.assertRaisesRegex(ValueError, "PROMOTION_RECONCILIATION"):
            self.cli(DB)
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.fixture.cli()

    def test_two_promoters_same_base_lock_contention_and_stale_review(self):
        one, two = self.cli(HOST), self.cli(DB)
        self.approve(one)
        self.approve(two)
        self.fixture.lock.side_effect = BlockingIOError
        with self.assertRaises(BlockingIOError):
            self.cli(DB, two["planSha256"])
        self.fixture.lock.side_effect = None
        self.cli(HOST, one["planSha256"])
        before = self.fixture.snapshot()
        with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            self.cli(DB, two["planSha256"])
        self.fixture.lock.assert_called_with(nonblocking=True)
        self.assertNotEqual(self.cli(DB)["planSha256"], two["planSha256"])
        self.assertEqual(self.fixture.snapshot(), before)
        with self.assertRaises(ValueError):
            self.use(DB, two)

    def test_changed_observation_and_mandate_under_lock_require_fresh_review(self):
        plan = self.cli(DB)
        self.approve(plan)

        @contextmanager
        def drift(**kwargs):
            self.prepare(DB, frameSha256=sha("next"))
            yield
        self.fixture.lock.side_effect = drift
        with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            self.cli(DB, plan["planSha256"])
        self.assertFalse(list(self.journal.glob("a2-promotion-*")))

    def test_v6_torn_manifest_stops_every_grant_without_touching_previous(self):
        first = self.promote(HOST)
        previous = self.inst.ROOT / "a2-capabilities-00000001.json"
        saved = previous.read_bytes()
        plan = self.cli(DB)
        self.approve(plan)
        torn = self.inst.ROOT / "a2-capabilities-00000002.json"
        native = Path.open

        def interrupt(path, *args, **kwargs):
            if path == torn and args == ("xb",):
                path.write_bytes(b"{")
                raise OSError()
            return native(path, *args, **kwargs)

        with patch.object(Path, "open", interrupt), self.assertRaises(OSError):
            self.cli(DB, plan["planSha256"])
        for op, grant in ((HOST, first), (DB, plan)):
            with self.assertRaisesRegex(ValueError, "PROMOTION_RECONCILIATION"):
                self.use(op, grant)
        with self.assertRaisesRegex(ValueError, "PROMOTION_RECONCILIATION"):
            self.cli(DB)
        self.assertEqual(previous.read_bytes(), saved)
        self.assertEqual(torn.read_bytes(), b"{")

    def test_v6_intent_without_result_and_lost_tail(self):
        self.promote(DB)
        (self.journal / "a2-promotion-00000001.result.json").unlink()
        with self.assertRaisesRegex(ValueError, "PROMOTION_RECONCILIATION"):
            self.cli(DB)

    def test_no_additional_document_or_wrong_uid_in_request(self):
        plan = self.promote(HOST)
        for changes in ({"token": "fixture"}, {"operation": "exec"}, {"targetId": "core"},
                        {"runnerName": "other"}, {"planSha256": sha("other")}):
            with self.assertRaises(ValueError):
                self.use(HOST, plan, **changes)
        with patch.dict(os.environ, SUDO_UID="0"), self.assertRaisesRegex(ValueError, "INITIAL_RUNNER"):
            self.use(HOST, plan)
