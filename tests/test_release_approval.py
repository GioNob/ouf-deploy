"""Run the checked-in workflow clients with public executor fixtures, entirely offline."""
from contextlib import chdir, nullcontext, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

import yaml


ROOT = Path(__file__).resolve().parents[1]
STAMP = "a" * 64
SECRET = "private-fixture-marker"
ROW = dict(version="21", script="V21__change.sql", type="SQL", checksum=-7, success=True)
SUFFIX = "… vedi il riepilogo del job"
RETENTION = dict(imageDigest="sha256:" + "a"*64, databaseRef="b"*64, sqlSha256="c"*64, ownerAclSha256="d"*64)


class Approval(unittest.TestCase):
    def client(self, workflow, phase, result=None, *, expected_exit=0, **env):
        spec = yaml.safe_load((ROOT / ".github/workflows" / (workflow + ".yml")).read_text(encoding="utf-8"))
        steps = spec["jobs"][phase]["steps"]
        command = next(step["run"] for step in steps if step.get("id") in ("intent", "call"))
        env = dict(GITHUB_RUN_ID="70", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="b" * 40,
                   DIGEST=STAMP, PHASE=phase, REVIEW_TOKEN=SECRET, RETENTION_PLAN="") | env
        with tempfile.TemporaryDirectory() as tmp, chdir(ROOT):
            summary, output = Path(tmp, "summary"), Path(tmp, "output")
            env.update(GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(output))
            response = CompletedProcess([], 0, json.dumps(result).encode())
            with patch.dict(os.environ, env, clear=True), redirect_stdout(StringIO()) as log, \
                    patch("subprocess.run", return_value=response) as call:
                if "<<'PY'" in command:
                    code = command.split("<<'PY'\n")[1].rsplit("\nPY", 1)[0]
                    exec(compile(code, workflow, "exec"), {})
                else:
                    args = shlex.split(command)
                    script = next(i for i, arg in enumerate(args) if arg.endswith(".py"))
                    exit_check = self.assertRaises(SystemExit) if expected_exit else nullcontext()
                    with patch.object(sys, "argv", args[script:]), exit_check as exited:
                        runpy.run_path(args[script], run_name="__main__")
                    if expected_exit:
                        self.assertEqual(exited.exception.code, expected_exit)
            if phase == "intent":
                call.assert_not_called()
            else:
                call.assert_called_once()
                self.assertEqual(call.call_args.args[0], ["/usr/bin/sudo", "-n", "--", "/usr/local/sbin/ouf-a2"])
            report = summary.read_text(encoding="utf-8") if summary.exists() else ""
            outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
            self.assertNotIn(SECRET, log.getvalue() + report + str(outputs))
            return log.getvalue().splitlines(), report, outputs

    def review(self, run, phase, *facts):
        notices, report, outputs = run
        self.assertEqual(len(notices), 1)
        prefix = f"::notice title=Da approvare: {phase}::"
        self.assertTrue(notices[0].startswith(prefix))
        self.assertTrue(report.startswith(f"**Cosa approvi con il job {phase}**\n"))
        self.assertIn("%0A", notices[0])
        self.assertIn(outputs["digest"], notices[0])
        self.assertLessEqual(len(notices[0].encode()), 4096)
        for fact in facts:
            self.assertIn(fact, notices[0])
            self.assertIn(fact, report)
        return outputs

    def test_command_encoding_and_utf8_boundary(self):
        approval = runpy.run_path(str(ROOT / ".github/scripts/release_review.py"))["approval"]
        for payload, truncated in [("%0A\r\n::error::", False), ("%0A\r\n::error::" + "è%" * 4096, True)]:
            with self.subTest(truncated=truncated), redirect_stdout(StringIO()) as log:
                summary = StringIO()
                approval(summary, "apply", STAMP, [payload, "ULTIMA"])
                line, = log.getvalue().splitlines()
                self.assertTrue(line.startswith("::notice title=Da approvare: apply::Job apply " + STAMP))
                self.assertIn("%0A%250A%0D%0A%3A%3Aerror%3A%3A", line)
                self.assertLessEqual(len(line.encode()), 4096)
                self.assertEqual(line.endswith(SUFFIX), truncated)
                self.assertTrue(summary.getvalue().startswith("**Cosa approvi con il job apply**"))
                self.assertIn("ULTIMA", summary.getvalue())

    def test_gateway_release_and_return(self):
        wf = "gateway-release"
        inputs = dict(action="release", sourceRun="11", sourcePr="7", artifact="12", sourceCommit="c"*40)
        changes = [dict(kind="routes", id="a", action="create"),
                   dict(kind="routes", id="b", action="update", paths=["upstream.nodes"]),
                   dict(kind="routes", id="c", action="unchanged")]
        result = dict(digest=STAMP, status="PLANNED", counts=dict(create=1, update=1, unchanged=1),
                      changes=changes, private=SECRET)
        self.review(self.client(wf, "plan", result, DISPATCH_INPUTS=json.dumps(inputs), DIGEST=""), "apply",
                    "routes/a: nuova", "routes/b: modificata (upstream.nodes)", "routes/c: invariata")
        back = dict(action="return", releaseRun="65", receipt=STAMP)
        self.review(self.client(wf, "intent", DISPATCH_INPUTS=json.dumps(back)), "return",
                    "Ripristino dello snapshot del rilascio 65")
        self.assertEqual(self.client(wf, "return", dict(digest=STAMP, status="RETURNED"),
                                     DISPATCH_INPUTS=json.dumps(back))[0], [])

    def test_module_release_gates(self):
        for module in ("onboarding", "mcp", "udp", "ingestion"):
            with self.subTest(module=module):
                wf = module + "-module-release"
                plan = dict(status="PLANNED", digest=STAMP, private=SECRET,
                            databaseReview=dict(migrations=[dict(version=21, checksum=STAMP, body=SECRET)], migrationsSha256=STAMP),
                            candidateReview=dict(candidateCmdSha256="c"*64, predecessorCmdSha256="d"*64,
                                                 removedArgs=[], envOperations={"OTHER": SECRET}, account=SECRET))
                if module == "mcp":
                    plan["retentionReview"] = RETENTION
                outputs = self.review(self.client(wf, "plan", plan, MODULE=module), "apply",
                                      f"Modulo {module} · stato PLANNED", "version=21", "c"*64, "d"*64,
                                      "ID immagine candidata e predecessore: non esposti")
                stage = dict(status="GATED", digest=STAMP, databaseReview=dict(before="f"*64, pending=[ROW]))
                self.review(self.client(wf, "apply", stage, MODULE=module, PLAN_MIGRATIONS=outputs["migrations"]),
                            "migrate", "stato GATED", "Migrazioni nuove: 1", ROW["script"], "checksum=-7", "f"*64)
                stage.pop("databaseReview")
                self.review(self.client(wf, "apply", stage, MODULE=module, PLAN_MIGRATIONS=outputs["migrations"]),
                            "migrate", "version=21", "checksum=" + STAMP)
                self.review(self.client(wf, "apply", stage, MODULE=module), "migrate",
                            "Elenco delle migrazioni non esposto")
                self.assertEqual(self.client(wf, "apply", dict(status="READY", digest=STAMP), MODULE=module)[0], [])
                facts = ["Modulo " + module, "Ritorno al predecessore del piano " + STAMP]
                if module == "onboarding":
                    facts.append("Le migrazioni applicate restano in vigore (D-080)")
                outputs = self.review(self.client(wf, "intent", MODULE=module, RETURN_PLAN=STAMP), "rollback", *facts)
                self.assertEqual(outputs["digest"], STAMP)
                self.assertEqual(self.client(wf, "intent", MODULE=module, RETURN_PLAN="")[0], [])
                rolled = dict(status="ROLLED_BACK", digest=STAMP)
                self.assertEqual(self.client(wf, "rollback", rolled, MODULE=module)[2], rolled)

    def test_onboarding_rejects_malformed_return_plan(self):
        for value in (STAMP[:-1], STAMP.upper(), STAMP + "\n"):
            with self.subTest(value=value), self.assertRaisesRegex(SystemExit, "INVALID_RETURN_PLAN"):
                self.client("onboarding-module-release", "intent", MODULE="onboarding", RETURN_PLAN=value)

    def test_module_replay_reports_terminal_restoration_and_fails_job(self):
        wf = "mcp-module-release"
        for phase in ("apply", "migrate"):
            for status in ("HELD", "ROLLED_BACK"):
                with self.subTest(phase=phase, status=status):
                    receipt = dict(status=status, planSha256=STAMP, restoredCid="b"*64, predecessorReadyHttp=200)
                    if status == "HELD":
                        receipt.update(rollback="ROLLED_BACK", reason="PREDECESSOR_CHANGED")
                    result = dict(status=status, digest=STAMP, receipt=receipt)
                    notices, summary, outputs = self.client(wf, phase, result, MODULE="mcp", expected_exit=1)
                    self.assertEqual(notices, [])
                    self.assertEqual(outputs, {"digest": STAMP, "status": status})
                    if status == "HELD":
                        self.assertIn(f"PREDECESSOR_CHANGED rollback=ROLLED_BACK cid={'b'*64} HTTP=200", summary)
                    else:
                        direct = self.client(wf, "rollback", result, MODULE="mcp")[1]
                        self.assertIn(direct.strip(), summary)
                    self.assertIn(f"mcp {status}", summary)

    def test_mcp_retention_client_and_approval_paths(self):
        wf, admin, batch = "mcp-module-release", "mcp-retention-admin-032", "analysis-retention-once"
        env = dict(MODULE="mcp")
        facts = [f"{key} = {value}" for key, value in RETENTION.items()]
        plan = dict(status="PLANNED", digest=STAMP, retentionReview=RETENTION,
                    databaseReview=dict(migrations=[dict(version=i, checksum=STAMP) for i in range(30, 35)]))
        self.assertEqual(self.client(wf, "plan", plan, **env)[2]["retention"], "true")
        train_plan = dict(status="PLANNED", digest=STAMP,
                          databaseReview=dict(migrations=[dict(version=i, checksum=STAMP) for i in (28, 29)]))
        self.assertEqual(self.client(wf, "plan", train_plan, **env)[2]["retention"], "false")
        for phase in ("apply", "migrate"):
            ready = dict(status="READY", digest=STAMP, retentionReview=RETENTION)
            self.review(self.client(wf, phase, ready, **env), admin, "DELETE e TRUNCATE", *facts)
        self.review(self.client(wf, "intent", RETURN_PLAN="", RETENTION_PLAN=STAMP, **env), admin, STAMP, "DELETE e TRUNCATE")
        receipt = dict(**RETENTION, status="VERIFIED", planSha256=STAMP)
        response = dict(digest=STAMP, status="VERIFIED", retentionReview=receipt)
        self.review(self.client(wf, admin, response, **env), batch, "Un solo batch di retention", *facts)
        done = dict(response, status="SUCCEEDED")
        self.assertEqual(self.client(wf, batch, done, **env)[2], {"digest": STAMP, "status": "SUCCEEDED"})
        for phase, result in (("plan", dict(plan, retentionReview=None)), (admin, dict(response, status="UNVERIFIED")),
                              (admin, dict(response, retentionReview=dict(receipt, planSha256="f"*64))),
                              (batch, dict(done, retentionReview=dict(receipt, status="HELD")))):
            with self.subTest(phase=phase), self.assertRaises(SystemExit):
                self.client(wf, phase, result, **env)

    def test_module_image_ids_in_approval_and_summary(self):
        images = dict(candidateImageId="sha256:" + "1" * 64, predecessorImageId="sha256:" + "2" * 64)
        labels = ("Immagine candidata: " + images["candidateImageId"],
                  "Immagine in esercizio da sostituire: " + images["predecessorImageId"])
        for module in ("onboarding", "mcp", "udp", "ingestion"):
            wf = module + "-module-release"
            for phase, status, gate in (("plan", "PLANNED", "apply"), ("apply", "GATED", "migrate"),
                                        ("apply", "READY", None)):
                with self.subTest(module=module, status=status):
                    run = self.client(wf, phase, dict(status=status, digest=STAMP, **images), MODULE=module)
                    if gate:
                        self.review(run, gate, *labels)
                    else:
                        self.assertEqual(run[0], [])
                        for label in labels:
                            self.assertIn(label, run[1])

    def test_mcp_batch_return_preserves_human_status_read_until_drained(self):
        run = self.client("mcp-module-release", "intent", MODULE="mcp", RETURN_PLAN=STAMP)
        facts = (
            "chiudere gli ingressi batch sul Gateway che ammettono nuovo lavoro",
            "source.analysis.plan con mode=BATCH_V1 e source.analysis.decide",
            "Durante il drenaggio, mantenere disponibile sul Gateway source.analysis.read con view=STATUS",
            "Rinnovare la delega HUMAN ripetendo la lettura prima della scadenza",
            "A coda drenata, chiudere anche la lettura di stato batch sul Gateway",
        )
        self.review(run, "rollback", *facts)
        for notice_or_summary in (run[0][0], run[1]):
            positions = [notice_or_summary.index(fact) for fact in facts]
            self.assertEqual(positions, sorted(positions))

    def test_mcp_batch_return_approval_and_receipt(self):
        wf = "mcp-module-release"
        self.review(self.client(wf, "intent", MODULE="mcp", RETURN_PLAN=STAMP), "rollback",
                    "ingressi batch sul Gateway", "INSERT effettivi", "coda vuota e fence")
        proof = dict(restoredCid="1"*64, predecessorImageId="sha256:" + "2"*64, predecessorReadyHttp=204,
                     targetSchemaSha256="3"*64, receiptSha256="4"*64, batchAdmissionsClosed=True,
                     batchQueueDrained=True, batchWriterFenced=True, private=SECRET)
        result = dict(status="ROLLED_BACK", digest=STAMP, returnReceipt=proof)
        _, summary, output = self.client(wf, "rollback", result, MODULE="mcp")
        self.assertEqual(output["status"], "ROLLED_BACK")
        for expected in (proof["restoredCid"], proof["predecessorImageId"], proof["targetSchemaSha256"],
                         proof["receiptSha256"], "Readiness HTTP 204"):
            self.assertIn(expected, summary)
        proof["batchWriterFenced"] = False
        with self.assertRaisesRegex(SystemExit, "Ricevuta ritorno MCP non valida"):
            self.client(wf, "rollback", result, MODULE="mcp")

    def test_module_image_ids_reject_malformed_or_incomplete_pair(self):
        valid = "sha256:" + "a" * 64
        plan = dict(status="PLANNED", digest=STAMP, candidateImageId=valid, predecessorImageId=valid)
        for key in ("candidateImageId", "predecessorImageId"):
            for value in (None, 42, STAMP, "sha256:" + "A" * 64, valid[:-1], valid + "a", valid + "\n"):
                with self.subTest(key=key, value=value):
                    result = {**plan, key: value}
                    with self.assertRaisesRegex(SystemExit, key):
                        self.client("udp-module-release", "plan", result, MODULE="udp")
            with self.assertRaisesRegex(SystemExit, key):
                partial = {k: v for k, v in plan.items() if k != key}
                self.client("udp-module-release", "plan", partial, MODULE="udp")

    def test_legacy_module_executor_reports_missing_images(self):
        message = "ID immagine candidata e predecessore: non esposti dall’esecutore"
        for phase, status, gate in (("plan", "PLANNED", "apply"), ("apply", "GATED", "migrate")):
            run = self.client("udp-module-release", phase, dict(status=status, digest=STAMP), MODULE="udp")
            self.review(run, gate, message)
        run = self.client("udp-module-release", "apply", dict(status="READY", digest=STAMP), MODULE="udp")
        self.assertIn(message, run[1])

    def test_semantic_cutover_all_gates(self):
        wf = "semantic-a2-cutover"
        env = dict(RELEASE="next", DIRECTION="forward", QUEUE="inventory", WORKER_PROOF="true")
        image = "sha256:" + "c"*64
        plan = dict(digest=STAMP, migrationMode="governed-sql", imageId=image, zipSha256="d"*64,
                    inventorySha256="e"*64, queueCount=1, queueDigest=STAMP,
                    queue=[dict(ref=STAMP, state="PENDING", tenant=SECRET)], returnAfterIssue="available", returnSequence=32)
        outputs = self.review(self.client(wf, "plan", plan, **env), "apply", image, "d"*64, "e"*64,
                              "governed-sql", "PENDING", "emissione 32")
        env["PLAN_REVIEW"] = outputs["context"]
        stage = dict(digest=STAMP, migrationCount=1, migrationsSha256="f"*64, pending=[ROW], imageId=image)
        outputs = self.review(self.client(wf, "apply", stage, **env), "migrate", image, "d"*64, "governed-sql",
                              "Migrazioni nuove: 1", "f"*64, ROW["script"])
        self.review(self.client(wf, "apply", dict(digest=STAMP), **env), "sign", image)
        env["PLAN_REVIEW"] = outputs["context"]
        self.review(self.client(wf, "migrate", dict(digest=STAMP), **env), "sign", image, "f"*64)
        done = dict(digest=STAMP, ingress="VERIFIED", readiness="UP", worker="on")
        self.review(self.client(wf, "sign", done, **env), "proof", "Ingresso VERIFIED", "worker on")
        env["WORKER_PROOF"] = "false"
        self.assertEqual(self.client(wf, "sign", done, **env)[0], [])

    def test_semantic_database_migration(self):
        wf = "semantic-database-migration"
        result = dict(digest=STAMP, pending=[ROW], head=29)
        self.review(self.client(wf, "plan", result, OPERATION=wf), "apply", ROW["script"],
                    "migrazioni pendenti: 1", "CRC32 Flyway -7", "testa R3 29")
        result = dict(digest=STAMP, lastVersion=21, head=29, readiness="UP")
        self.assertEqual(self.client(wf, "apply", result, OPERATION=wf)[0], [])

    def test_partial_stop_review_ends_at_apply(self):
        wf = "semantic-a2-cutover"
        env = dict(RELEASE="next", DIRECTION="compensate", QUEUE="empty", WORKER_PROOF="false",
                   FAILURE_RUN="47090705786", FAILURE_CLAIM_SHA256="f" * 64)
        cids = dict(adapter="1" * 64, southbound="2" * 64)
        scope = dict(run=env["FAILURE_RUN"], claimSha256=env["FAILURE_CLAIM_SHA256"], head=38,
                     epoch=41, cids=cids, stopRoles=["adapter"])
        plan = dict(digest=STAMP, compensation=scope)
        self.review(self.client(wf, "plan", plan, **env), "apply", scope["run"], scope["claimSha256"],
                    *cids.values(), "OPERATE 38", "epoca 41", "stop R3 del solo adapter")
        notices, summary, outputs = self.client(wf, "apply", dict(plan, status="RECONCILED"), **env)
        self.assertEqual(notices, [])
        self.assertEqual(outputs["migration"], "false")
        self.assertIn("Ricevuta RECONCILED", summary)

    def test_clients_bound_notice_and_keep_full_summary(self):
        # CR/LF cannot appear in a validated Gateway field path. The JSON key
        # itself can contain percent and double colon, even in a valid plan.
        key = '["x%::"]'
        paths = [key] + ["x" * 75 + str(i) for i in range(60)] + ["ULTIMA"]
        result = dict(digest=STAMP, status="PLANNED", counts=dict(create=0, update=1, unchanged=0),
                      changes=[dict(kind="routes", id="a", action="update", paths=paths)])
        inputs = dict(action="release", sourceRun="11", sourcePr="7", artifact="12", sourceCommit="c"*40)
        gateway = self.client("gateway-release", "plan", result, DISPATCH_INPUTS=json.dumps(inputs), DIGEST="")
        self.review(gateway, "apply", "routes/a: modificata")
        self.assertIn("x%25%3A%3A", gateway[0][0])
        self.assertTrue(gateway[0][0].endswith(SUFFIX))
        self.assertIn("ULTIMA", gateway[1])

        first = dict(ROW, script="A%\r\n::B")
        rows = [first, *[ROW] * 180, dict(ROW, script="ULTIMA")]
        for module in ("onboarding", "mcp", "udp", "ingestion"):
            with self.subTest(module=module):
                stage = dict(status="GATED", digest=STAMP, databaseReview=dict(pending=rows))
                run = self.client(module+"-module-release", "apply", stage, MODULE=module)
                self.check_long_review(run, "migrate")
        semantic = dict(digest=STAMP, pending=rows, migrationCount=len(rows), migrationsSha256=STAMP)
        run = self.client("semantic-a2-cutover", "apply", semantic, DIRECTION="forward", QUEUE="empty",
                          RELEASE="next", WORKER_PROOF="false")
        self.check_long_review(run, "migrate")
        wf = "semantic-database-migration"
        self.check_long_review(self.client(wf, "plan", dict(digest=STAMP, pending=rows, head=29), OPERATION=wf), "apply")

    def check_long_review(self, run, phase):
        self.review(run, phase)
        self.assertIn("A%25%0D%0A%3A%3AB", run[0][0])
        self.assertTrue(run[0][0].endswith(SUFFIX))
        self.assertIn("ULTIMA", run[1])
