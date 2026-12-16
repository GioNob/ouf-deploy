"""Exercise the reviewed batch using real publisher ZIPs and an offline GitHub double."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_module_release import ROOT, TESTED, artifact, sha
from test_mcp_image_swap import bundle
from tools.module_release import transport, transport_batch as batch
from tools.module_release.contract import CI_COORDINATES


MODULES = ("udp", "ingestion", "gateway-analysis-batch", "onboarding", "mcp", "semantic")


class BatchTransport(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inbox = self.root / "inbox"
        self.inbox.mkdir()
        self.receipts = self.root / "receipts"
        self.receipts.mkdir()
        self.manifest = self.root / "transport.json"
        self.pair = self.root / "pair.json"
        self.enterContext(patch.multiple(batch, MANIFEST=self.manifest, PROFILES=self.root, PAIR=self.pair))
        self.env = dict(MODULE_RELEASE_INBOX=str(self.inbox), RECEIPTS=str(self.receipts),
                        GITHUB_OUTPUT=str(self.root / "output"), GITHUB_STEP_SUMMARY=str(self.root / "summary"))
        self.api, self.zips, self.downloads, self.entries = {}, {}, [], []
        for index, module in enumerate(MODULES):
            self.publisher(index, module)
        self.enterContext(patch.dict(os.environ, self.env))
        self.github = self.enterContext(patch.object(transport, "github", side_effect=self.request))

    def publisher(self, index, module):
        filename = ("semantic-successor" if module == "semantic" else module) + ".example.json"
        ci = json.loads((ROOT / "config/module-release" / filename).read_bytes())["ci"]
        ci.update(runId=200 + index, artifactId=300 + index, runAttempt=1, pullRequest=10 + index,
                  sourceCommit="a"*40, sourceTree="b"*40)
        profile = dict(module=module, ci=ci)
        tested = TESTED
        if module == "mcp":
            path = self.root / "mcp.zip"
            pins = bundle(path)
            ci.update({k: pins[k] for k in pins if k in ci})
            ci.pop("transportSha256")
            tested = ci["publisherCommit"]
            profile = {"ci": ci}
        else:
            fields = {}
            if module == "gateway-analysis-batch":
                gateway = json.loads((ROOT / "config/module-release/gateway-authority.example.json").read_bytes())
                ci.update(repository=gateway["ci"]["repository"], imageName="listener", manifestSchema="gateway.fixture.v1")
            if module == "semantic":
                migrations = [dict(name=f"V{i}__fixture.sql", sha256=str(i)*64) for i in (1, 2)]
                fields = dict(qualifiedInCiOnly=True, targetApplyAuthorized=False, humanBudgetGranted=False,
                              releaseAcceptance=False, flywayMigrations=migrations)
                ci["sourceBranch"] = "candidate"
            image = artifact(profile, self.root, **fields)
            path = self.root / (ci["zipSha256"] + ".zip")
            if module == "semantic":
                target = dict(ci={k: ci[k] for k in CI_COORDINATES}, testedCommit=tested, sourceBranch="candidate",
                              archiveSha256=sha(image), harnessSha256="7"*64,
                              migrations=[dict(m, checksum=1) for m in migrations])
                source = dict(target, ci=dict(target["ci"], runId=1, artifactId=2, sourceCommit="5"*40,
                              sourceTree="6"*40, imageId="sha256:"+"4"*64, zipSha256="9"*64),
                              archiveSha256="3"*64, migrations=target["migrations"][:1])
                self.pair.write_text(json.dumps(dict(imageChange=dict(source=source, target=target))))
        if module != "semantic":
            (self.root / filename).write_text(json.dumps(profile))
            self.env[module.upper().replace("-", "_") + "_RELEASE_TRANSPORT_PROFILE"] = str(self.root / filename)
        keys = ("pullRequest", "runId", "runAttempt", "artifactId", "zipSha256")
        self.entries.append({"module": module, **{k: ci[k] for k in keys}})
        repo = {"full_name": ci["repository"]}
        base = "repos/" + ci["repository"]
        run, ident, head = ci["runId"], ci["artifactId"], ci["sourceCommit"]
        self.api[base + f"/actions/runs/{run}"] = dict(id=run, status="completed", conclusion="success",
            event="pull_request", path=".github/workflows/" + ci["workflow"], run_attempt=1,
            repository=repo, head_repository=repo, head_sha=head, pull_requests=[
                dict(number=ci["pullRequest"], head=dict(sha=head, ref=ci.get("sourceBranch")))])
        prefix = ci.get("artifactPrefix", "source-onboarding-governed-image")
        self.api[base + f"/actions/artifacts/{ident}"] = dict(id=ident, expired=False,
            workflow_run=dict(id=run, head_sha=head), name=f"{prefix}-{run}", digest="sha256:" + ci["zipSha256"])
        self.api[base + "/git/commits/" + tested] = dict(sha=tested, tree=dict(sha=ci["sourceTree"]),
                                                      parents=[dict(sha=head)])
        self.api[base + "/git/commits/" + head] = dict(sha=head, tree=dict(sha=ci["sourceTree"]))
        self.zips[ident] = path.read_bytes()

    def request(self, path, out=None):
        if out is None:
            return self.api[path]
        ident = int(path.split("/")[-2])
        self.downloads.append(ident)
        out.write(self.zips[ident])

    def deliver(self, rows):
        self.manifest.write_bytes(json.dumps(rows).encode())
        os.environ["REVIEWED_SHA256"] = sha(self.manifest.read_bytes())
        batch.main(["transport"])

    def test_summary_binds_exact_order_and_bytes(self):
        rows = self.entries[2:] + self.entries[:2]
        self.manifest.write_bytes(json.dumps(rows).encode())
        batch.main(["plan"])
        summary = (self.root / "summary").read_text(encoding="utf-8")
        lines = [line for line in summary.splitlines() if line.startswith("| ")]
        self.assertEqual(lines[1:], [
            f"| {r['module']} | {r['pullRequest']} | {r['runId']} | {r['runAttempt']} | "
            f"{r['artifactId']} | `{r['zipSha256']}` |" for r in rows])
        stamp = sha(self.manifest.read_bytes())
        self.assertIn("sha256=" + stamp, (self.root / "output").read_text())
        os.environ["REVIEWED_SHA256"] = stamp
        self.manifest.write_text(json.dumps(rows[::-1]))
        with self.assertRaisesRegex(SystemExit, "BATCH_CHANGED"):
            batch.main(["transport"])
        self.github.assert_not_called()

    def test_six_publishers_and_separate_receipts(self):
        self.deliver(self.entries)
        self.assertEqual(self.downloads, [e["artifactId"] for e in self.entries])
        for entry in self.entries:
            receipt = json.loads((self.receipts / (entry["module"] + ".json")).read_bytes())
            self.assertTrue(all(receipt[k] == entry[k] for k in batch.PINS))
            self.assertTrue(receipt["verifiedImageIds"])
            self.assertEqual((self.inbox / (entry["zipSha256"] + ".zip")).read_bytes(),
                             self.zips[entry["artifactId"]])
            if entry["module"] == "mcp":
                self.assertIn("transportSha256", receipt)
            if entry["module"] == "semantic":
                self.assertEqual(receipt["ci"]["sourceBranch"], "candidate")

    def test_closed_manifest_and_profile_pins_before_any_download(self):
        first, last = self.entries[:2]
        for bad in ([], [dict(last, module="gateway")], [dict(last, path="bad")],
                    [dict(last, pullRequest=True)], [dict(last, runAttempt=0)], [dict(last, zipSha256="x"*64)],
                    *([first, dict(last, **{key: value})] for key, value in
                      dict(runId=42, artifactId=42, pullRequest=42, runAttempt=2, zipSha256="5"*64).items())):
            with self.subTest(rows=bad), self.assertRaises(SystemExit):
                self.deliver(bad)
        self.manifest.write_text(json.dumps([first]).replace('"module":', '"module":"udp","module":'))
        with self.assertRaises(SystemExit):
            batch.main(["plan"])
        self.github.assert_not_called()
        self.assertFalse(list(self.inbox.iterdir()))

    def test_plan_rejects_each_duplicate_independently(self):
        first, second = self.entries[:2]
        for key in ("module", "runId", "artifactId", "zipSha256"):
            rows = [first, dict(second, **{key: first[key]})]
            self.manifest.write_text(json.dumps(rows))
            with self.subTest(key=key), self.assertRaisesRegex(SystemExit, "^BATCH_DUPLICATE$"):
                batch.main(["plan"])
        self.assertFalse((self.root / "summary").exists())

    def test_final_api_pins_must_match_even_without_mcp_profile_pins(self):
        mcp = self.entries[4]
        path = self.root / "mcp.example.json"
        doc = json.loads(path.read_bytes())
        for key in ("runId", "runAttempt", "artifactId", "zipSha256"):
            del doc["ci"][key]
        path.write_text(json.dumps(doc))
        for key, value in (("runAttempt", 2), ("zipSha256", "5"*64)):
            with self.subTest(key=key), self.assertRaisesRegex(SystemExit, "^TRANSPORT_PIN_CHANGED$"):
                self.deliver([self.entries[0], dict(mcp, **{key: value})])
        self.assertFalse(self.downloads)
        self.assertFalse(list(self.receipts.iterdir()))

    def check_late_change(self, *, cached=False, staged=False):
        rows = self.entries[:2]
        second = self.inbox / (rows[1]["zipSha256"] + ".zip")
        if cached:
            second.write_bytes(self.zips[301])
        verify = transport.verified_receipt

        def mutate(profile, ci, pinned, directory):
            receipt = verify(profile, ci, pinned, directory)
            if ci["artifactId"] == 301:
                target = directory / (rows[0]["zipSha256"] + ".zip") if staged else second
                target.write_bytes(b"changed")
            return receipt

        reason = "ARTIFACT_DIGEST_CHANGED" if staged else "EXISTING_TRANSPORT_CHANGED"
        with patch.object(transport, "verified_receipt", side_effect=mutate), self.assertRaisesRegex(SystemExit, reason):
            self.deliver(rows)
        self.assertEqual(list(self.inbox.iterdir()), [] if staged else [second])
        if not staged:
            self.assertEqual(second.read_bytes(), b"changed")
        self.assertFalse(list(self.receipts.iterdir()))

    def test_second_destination_appears_during_verification(self):
        self.check_late_change()

    def test_cached_second_destination_changes_during_verification(self):
        self.check_late_change(cached=True)

    def test_first_staged_zip_changes_during_second_verification(self):
        self.check_late_change(staged=True)

    def test_link_does_not_publish_mutable_download(self):
        row = self.entries[0]
        final = self.inbox / (row["zipSha256"] + ".zip")
        link = os.link
        staged = []
        download = transport.download

        def capture(ci, directory):
            staged.append(download(ci, directory))
            return staged[-1]

        def change_at_link(src, dst, **kwargs):
            staged[0].write_bytes(b"changed")
            link(src, dst, **kwargs)

        with patch.object(transport, "download", side_effect=capture), patch.object(os, "link", side_effect=change_at_link):
            self.deliver([row])
        self.assertEqual(sha(final.read_bytes()), row["zipSha256"])

    def test_conflict_during_publication_records_stop_and_skips_rest(self):
        rows = self.entries[:3]
        first, second, third = [self.inbox / (row["zipSha256"] + ".zip") for row in rows]
        link = os.link

        def clash(src, dst, **kwargs):
            if dst == second:
                second.write_bytes(b"conflict")
            link(src, dst, **kwargs)

        with patch.object(os, "link", side_effect=clash), self.assertRaisesRegex(SystemExit, "EXISTING_TRANSPORT_CHANGED"):
            self.deliver(rows)
        self.assertEqual(first.read_bytes(), self.zips[300])
        self.assertEqual(second.read_bytes(), b"conflict")
        self.assertFalse(third.exists())
        self.assertEqual({p.name for p in self.receipts.iterdir()}, {"udp.json", "publication-stopped.json"})
        stop = json.loads((self.receipts / "publication-stopped.json").read_bytes())
        self.assertEqual(stop["reason"], "EXISTING_TRANSPORT_CHANGED")
        self.assertEqual(stop["completed"], ["udp"])
        self.assertEqual(stop["stoppedAt"], "ingestion")
        self.assertEqual(stop["notAttempted"], ["gateway-analysis-batch"])

    def replaced_while_hashing(self, calls):
        """Another process swaps the cached second ZIP while its old bytes are being hashed."""
        rows = self.entries[:3]
        second = self.inbox / (rows[1]["zipSha256"] + ".zip")
        second.write_bytes(self.zips[301])
        inode = os.stat(second).st_ino
        checksum, seen = batch.checksum, []

        def swap(stream, copy_to=None):
            digest = checksum(stream, copy_to)
            if os.fstat(stream.fileno()).st_ino == inode:
                seen.append(digest)
                if len(seen) == calls:
                    replaced.append(second)
            return digest

        # Windows cannot replace an open file: lstat reports the replacement instead.
        replaced = []
        other = self.root / "other.zip"
        other.write_bytes(b"replacement")
        lstat = os.lstat
        with patch.object(batch, "checksum", side_effect=swap), \
                patch.object(batch.os, "lstat", side_effect=lambda p, **kw: lstat(other if replaced and Path(p) == second else p, **kw)), \
                self.assertRaisesRegex(SystemExit, "EXISTING_TRANSPORT_CHANGED"):
            self.deliver(rows)
        self.assertEqual(len(seen), calls)
        return rows

    def test_destination_replaced_during_collective_recheck_publishes_nothing(self):
        rows = self.replaced_while_hashing(2)
        self.assertEqual([p.name for p in self.inbox.iterdir()], [rows[1]["zipSha256"] + ".zip"])
        self.assertFalse(list(self.receipts.iterdir()))

    def test_destination_replaced_during_its_own_check_stops_the_rest(self):
        rows = self.replaced_while_hashing(3)
        self.assertFalse((self.inbox / (rows[2]["zipSha256"] + ".zip")).exists())
        self.assertEqual({p.name for p in self.receipts.iterdir()}, {"udp.json", "publication-stopped.json"})

    def test_unreadable_concurrent_destination_records_stop(self):
        for error in (FileNotFoundError, PermissionError):
            with self.subTest(error=error.__name__):
                for path in (*self.inbox.iterdir(), *self.receipts.iterdir()):
                    path.unlink()
                rows = self.entries[:3]
                second = self.inbox / (rows[1]["zipSha256"] + ".zip")
                link, opened = os.link, os.open

                def clash(src, dst, **kwargs):
                    if dst == second:
                        second.write_bytes(b"conflict")
                    link(src, dst, **kwargs)

                def deny(path, *args, **kwargs):
                    if path == second:
                        raise error(path)
                    return opened(path, *args, **kwargs)

                with patch.object(os, "link", side_effect=clash), patch.object(os, "open", side_effect=deny), \
                        self.assertRaisesRegex(SystemExit, "EXISTING_TRANSPORT_CHANGED"):
                    self.deliver(rows)
                self.assertEqual({p.name for p in self.receipts.iterdir()}, {"udp.json", "publication-stopped.json"})

    def test_late_api_digest_or_existing_conflict_prevents_first_write(self):
        rows = self.entries[:2]
        key = next(k for k in self.api if k.endswith("/actions/artifacts/301"))
        with patch.dict(self.api[key], digest="sha256:"+"6"*64), self.assertRaises(SystemExit):
            self.deliver(rows)
        self.assertFalse(list(self.inbox.iterdir()))
        stale = self.inbox / (rows[1]["zipSha256"] + ".zip")
        stale.write_bytes(b"other")
        with self.assertRaises(SystemExit):
            self.deliver(rows)
        self.assertEqual(list(self.inbox.iterdir()), [stale])
        self.assertEqual(stale.read_bytes(), b"other")
        self.assertFalse(self.downloads)

    def test_corrupt_second_zip_stops_before_third_and_before_publication(self):
        self.zips[301] += b"changed"
        with self.assertRaisesRegex(SystemExit, "ARTIFACT_DIGEST_CHANGED"):
            self.deliver(self.entries)
        self.assertEqual(self.downloads, [300, 301])
        self.assertFalse(list(self.inbox.iterdir()))
        self.assertFalse(list(self.receipts.iterdir()))

    def test_publisher_digest_drift_before_publication(self):
        for path, key, module in ((self.root / "mcp.example.json", "transportSha256", "mcp"),
                                  (self.pair, "archiveSha256", "semantic")):
            doc = json.loads(path.read_bytes())
            target = doc["ci"] if module == "mcp" else doc["imageChange"]["target"]
            target[key] = "1" * 64
            path.write_text(json.dumps(doc))
            with self.subTest(module=module), self.assertRaisesRegex(SystemExit, "TRANSPORT_PIN_CHANGED"):
                self.deliver([self.entries[0], self.entries[MODULES.index(module)]])
            self.assertFalse(list(self.inbox.iterdir()))

    def test_mcp_only_uses_reviewed_pins_with_minimal_profile(self):
        path = self.root / "mcp.example.json"
        doc = json.loads(path.read_bytes())
        for key in ("runId", "runAttempt", "artifactId", "zipSha256", "imageId"):
            del doc["ci"][key]
        path.write_text(json.dumps(doc))
        with patch.object(batch, "PAIR", self.root / "absent.json"):
            self.deliver([self.entries[4]])
        self.assertEqual(self.downloads, [self.entries[4]["artifactId"]])
        self.assertEqual(list(self.receipts.iterdir()), [self.receipts / "mcp.json"])

    def test_publication_interruption_and_subset_resume_reverify_cached_zip(self):
        rows = self.entries[:3]
        link = os.link

        def interrupted(src, dst, **kwargs):
            if Path(dst).name == rows[1]["zipSha256"] + ".zip":
                raise OSError()
            link(src, dst, **kwargs)

        with patch.object(os, "link", side_effect=interrupted), self.assertRaises(SystemExit):
            self.deliver(rows)
        self.assertEqual([p.name for p in self.receipts.iterdir()], ["udp.json"])
        self.assertEqual(len(list(self.inbox.iterdir())), 1)
        self.receipts = self.root / "retry"
        self.receipts.mkdir()
        os.environ["RECEIPTS"] = str(self.receipts)
        self.downloads.clear()
        source = next(k for k in self.api if k.endswith("/git/commits/" + TESTED))
        with patch.dict(self.api[source], tree={"sha": "0"*40}), self.assertRaisesRegex(SystemExit, "TESTED_TREE_CHANGED"):
            self.deliver(rows)
        self.assertFalse(self.downloads)
        self.deliver(rows)
        self.assertEqual(self.downloads, [301, 302])
        self.assertEqual({p.stem for p in self.receipts.iterdir()}, set(MODULES[:3]))
        self.assertEqual(len(list(self.inbox.iterdir())), 3)

    def test_one_gate_after_summary_and_receipts_on_failure(self):
        workflow = (ROOT / ".github/workflows/module-artifact-transport.yml").read_text()
        plan, protected = workflow.split("  transport:\n")
        self.assertIn("transport_batch plan", plan)
        self.assertNotIn("self-hosted", plan)
        self.assertNotIn("inputs:", workflow)
        self.assertIn("needs: plan", protected)
        self.assertIn("needs.plan.outputs.sha256", protected)
        self.assertEqual(workflow.count("environment:"), 1)
        self.assertIn("environment: ouf-vps-privileged", protected)
        self.assertIn("github.ref_protected", workflow)
        self.assertIn("github.run_attempt == '1'", workflow)
        self.assertIn("transport_batch transport", protected)
        self.assertIn("always()", protected)
        self.assertNotIn("matrix:", workflow)
