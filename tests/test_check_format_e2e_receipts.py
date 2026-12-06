import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "tests" / "fixtures" / "e2e-formats" / "manifest.json"
MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def sha256(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def evidence(case):
    fixture = MANIFEST[case]
    asset_id, job_id, profile_id = (f"{case}-{kind}" for kind in ("asset", "job", "profile"))
    source_id, run_id = f"{case}-source", f"{case}-run"
    configuration_hash = sha256(f"{case}-configuration")
    identity = {"sourceId": source_id, "onboardingVersionId": f"{case}-version"}
    bundle = {
        "bundleId": f"{case}-bundle", "bundleVersion": "1",
        "semanticPublicationSetRef": "fixture-semantic-publication",
        "publicationId": f"{case}-publication",
    }
    columns = [{"name": column} for column in fixture["columns"]]
    candidates = {"columns": columns, "candidateKeys": [fixture["keyField"]]}
    if fixture["format"] == "XLSX":
        metadata = {
            "sheet": fixture["member"], "rows": len(fixture["rows"]), "headerRow": 1,
            "workbookSheets": 2,
        }
    else:
        metadata = {"layers": [
            {"layer": fixture["member"], "featureCount": len(fixture["rows"]),
             "geometryColumn": "geom", "geometryType": "POINT", "srsId": 4326,
             "sourceCrs": "EPSG:4326", **candidates},
            {"layer": fixture["otherMember"], "featureCount": 1},
        ]}
    mappings = [
        {"sourceField": column, "targetPropertyIri": f"urn:fixture:{column}",
         "transform": "IDENTITY"}
        for column in fixture["columns"] if column != "fid"
    ]
    policies = [
        {"target": mapping["targetPropertyIri"], "label": "OPEN", "scope": "PROPERTY"}
        for mapping in mappings
    ]
    objects, acks, udp_items = [], [], []
    for row in fixture["rows"]:
        code = row["codice"]
        lineage_id, object_id = f"{code}-lineage", f"{code}-object"
        handoff = {
            "handoffId": f"{code}-handoff", "lineageId": lineage_id, "contentHash": sha256(code),
        }
        acks.append({**handoff, "state": "ACKED"})
        udp_items.append({
            **handoff, "jobState": "SUCCEEDED", "urbanObjectId": object_id,
            "durableIntakeRecorded": True, "materializationObserved": True,
            "propertiesTruncated": False, "properties": [
                {"propertyIri": policy["target"], "accessLabel": policy["label"],
                 "contributionId": f"{code}-{index}", "valueHash": sha256(f"{code}-{index}"),
                 "lineageRef": lineage_id, "provenanceRunId": run_id}
                for index, policy in enumerate(policies)
            ],
        })
        fields = {key: value for key, value in row.items() if key not in {"lat", "lon"}}
        obj = {"urbanObjectId": object_id, "status": "ACTIVE", "fields": fields}
        if "lon" in row:
            obj["point"] = {
                "type": "Point", "crs": "EPSG:4326", "coordinates": [row["lon"], row["lat"]],
            }
        objects.append(obj)
    closed = {"partial": False, "nextCursor": None}
    target_class = "urn:fixture:class"
    file_facts = {"sizeBytes": fixture["bytes"], "contentHash": fixture["sha256"]}
    return {
        "case": case,
        # Also supply the earlier aliases to isolate the negative cases on the old reader.
        "upload": {"tool": "source.file.upload.status", "status": "STAGED", "assetId": asset_id,
                   "handoffId": f"{case}-upload", "state": "STAGED", **file_facts},
        "asset": {"assetId": asset_id, "jobId": job_id, **file_facts},
        "profileJob": {"tool": "source.file.preview", "assetId": asset_id, "jobId": job_id,
                       "status": "SUCCEEDED", "resultRef": profile_id, "profileId": profile_id},
        "profile": {"tool": "source.file.preview", "assetId": asset_id, "profileId": profile_id,
                    "format": fixture["format"], "metadata": metadata, **candidates},
        "draft": {"tool": "source.onboarding.create", **identity, "assetId": asset_id,
                  "profileId": profile_id, "state": "DRAFT"},
        "proposal": {
            "tool": "source.onboarding.review.prepare", **identity, "assetId": asset_id,
            "profileId": profile_id, "state": "IN_REVIEW", "format": fixture["format"],
            "member": fixture["member"], "keyFields": [fixture["keyField"]],
            "contentHash": fixture["sha256"],
            "acquisitionMode": f"INTERNAL_MANAGED_{fixture['format']}",
            "configurationHash": configuration_hash, "commandKey": f"{case}-command",
            "targetClassIri": target_class, "propertyMappings": mappings, "vocabularyMappings": [],
            "dataAccessPolicies": policies,
        },
        "approval": {"tool": "THS", **identity, "status": "CONFIRMED",
                     "configurationHash": configuration_hash},
        "active": {"tool": "source.onboarding.read", **identity, **bundle, "state": "ACTIVE",
                   "configurationHash": configuration_hash},
        "ingestion": {
            "tool": "ouf.ingestion.acquisition.read", "sourceId": source_id, "runId": run_id,
            **bundle, **closed, "state": "SUCCEEDED",
            "snapshotMatchesRun": True, "items": acks,
            "dispatch": {
                "event": "INGESTION_RUN_STARTED", "sourceId": source_id, "runId": run_id,
                "history": {
                    "tool": "ouf.ingestion.history", "sourceId": source_id, "runId": run_id,
                    "publicationId": bundle["publicationId"],
                },
            },
        },
        "udp": {"tool": "urban.acquisition.read", "sourceId": source_id, "runId": run_id,
                **closed, "items": udp_items},
        "graph": {"tool": "urban.object.search", "type": target_class,
                  **closed, "objects": objects},
    }


class FormatReceiptTests(unittest.TestCase):
    def run_reader(self, fmt, change=lambda a, b: None):
        a, b = evidence(f"{fmt}-a"), evidence(f"{fmt}-b")
        b["graph"]["objects"].extend(a["graph"]["objects"])
        change(a, b)
        with tempfile.TemporaryDirectory() as directory:
            path_a, path_b = Path(directory) / "a.json", Path(directory) / "b.json"
            for path, packet in ((path_a, a), (path_b, b)):
                path.write_text(json.dumps(packet), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / "check-format-e2e-receipts.py"),
                 "--format", fmt, "--manifest", str(MANIFEST_PATH),
                 "--receipt-a", str(path_a), "--receipt-b", str(path_b)],
                capture_output=True, text=True, encoding="utf-8", check=False,
                env={**os.environ, "PYTHONUTF8": "1"},
            )

    def assert_pass(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "PASS")

    def assert_held(self, result, reason):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "HELD")
        self.assertIn(reason, report["reason"])

    def test_upload_status_and_owner_file_facts(self):
        def copy_status_shape(a, b):
            for packet in (a, b):
                for key in ("state", "sizeBytes", "contentHash"):
                    del packet["upload"][key]
        self.assert_pass(self.run_reader("xlsx", copy_status_shape))

    def test_asset_facts_must_belong_to_same_asset_and_job(self):
        for field in ("assetId", "jobId", "sizeBytes", "contentHash"):
            with self.subTest(field=field):
                def change(a, b):
                    a["asset"][field] = b["asset"][field]
                self.assert_held(self.run_reader("xlsx", change), "asset:")

    def test_profile_job_uses_result_ref(self):
        def copy_job_shape(a, b):
            for packet in (a, b):
                del packet["profileJob"]["profileId"]
        self.assert_pass(self.run_reader("xlsx", copy_job_shape))

    def test_profile_job_requires_terminal_success_for_exact_result(self):
        for key, value in (("status", "RUNNING"), ("status", "FAILED"),
                           ("status", None), ("resultRef", "other-profile")):
            with self.subTest(key=key, value=value):
                def change(a, _):
                    a["profileJob"][key] = value
                self.assert_held(self.run_reader("xlsx", change), "job profilo:")

    def test_acquisition_modes_are_exact(self):
        for fmt, wrong_mode in (("xlsx", "SHAPEFILE"), ("gpkg", "XLSX")):
            with self.subTest(fmt=fmt):
                def change(a, b):
                    for packet in (a, b):
                        packet["proposal"]["acquisitionMode"] = f"INTERNAL_MANAGED_{wrong_mode}"
                self.assert_held(self.run_reader(fmt, change), "modo di esecuzione incompatibile")

    def test_run_requires_coherent_snapshot_and_exact_publication(self):
        for key, value in (("publicationId", "other-publication"), ("snapshotMatchesRun", False)):
            with self.subTest(key=key, value=value):
                def change(a, _):
                    a["ingestion"][key] = value
                self.assert_held(self.run_reader("xlsx", change), "Ingestion: attivazione")

    def test_run_requires_owner_dispatch_and_matching_publication_history(self):
        cases = (
            ("dispatch", None), ("event", "MANUAL"), ("sourceId", "other-source"),
            ("runId", "other-run"), ("history", None),
            ("history.tool", "ouf.ingestion.acquisition.read"),
            ("history.sourceId", "other-source"), ("history.runId", "other-run"),
            ("history.publicationId", "other-publication"),
        )
        for field, value in cases:
            with self.subTest(field=field):
                def change(a, _):
                    ingestion = a["ingestion"]
                    ingestion["trigger"] = "ACTIVE_BUNDLE"
                    if field == "dispatch":
                        del ingestion["dispatch"]
                    elif field.startswith("history."):
                        ingestion["dispatch"]["history"][field.split(".")[1]] = value
                    else:
                        ingestion["dispatch"][field] = value
                self.assert_held(self.run_reader("xlsx", change), "Ingestion: dispatch")

    def test_udp_requires_durable_intake_and_complete_contributions(self):
        for key, value in (("properties", []), ("propertiesTruncated", True),
                           ("durableIntakeRecorded", False), ("materializationObserved", False)):
            with self.subTest(key=key, value=value):
                def change(a, _):
                    a["udp"]["items"][0][key] = value
                self.assert_held(self.run_reader("xlsx", change), "UDP:")

    def test_udp_checks_each_contribution_against_the_run_and_approval(self):
        for key in ("propertyIri", "lineageRef", "provenanceRunId", "accessLabel"):
            with self.subTest(key=key):
                def change(a, _):
                    a["udp"]["items"][0]["properties"][0][key] = "different"
                self.assert_held(self.run_reader("xlsx", change), "UDP: contribut")

    def test_comparison_rejects_different_approved_mapping(self):
        def change(_, b):
            b["proposal"]["propertyMappings"][0]["transform"] = "TRIM"
        self.assert_held(self.run_reader("xlsx", change), "confronto: mapping approvato")

    def test_comparison_requires_matching_approved_transform_params(self):
        def change(a, b, first_ref, second_ref):
            for packet, ref in ((a, first_ref), (b, second_ref)):
                mapping = packet["proposal"]["propertyMappings"][1]
                mapping["transform"] = "VALUE_MAP_V1"
                if ref is not None:
                    mapping["transformParams"] = {"valueMapRef": ref}

        same = self.run_reader("xlsx", lambda a, b: change(a, b, "map-a", "map-a"))
        self.assert_pass(same)
        different = self.run_reader("xlsx", lambda a, b: change(a, b, "map-a", "map-b"))
        self.assert_held(different, "confronto: mapping approvato")
        missing = self.run_reader("xlsx", lambda a, b: change(a, b, None, None))
        self.assert_held(missing, "valueMapRef:")

    def test_comparison_rejects_different_approved_access(self):
        def change(_, b):
            b["proposal"]["dataAccessPolicies"][0]["label"] = "RESTRICTED"
            for item in b["udp"]["items"]:
                item["properties"][0]["accessLabel"] = "RESTRICTED"
        self.assert_held(self.run_reader("xlsx", change), "confronto: accesso approvato")

    def test_complete_comparable_runs_allow_different_decision_order(self):
        def change(_, b):
            b["proposal"]["propertyMappings"].reverse()
            b["proposal"]["dataAccessPolicies"].reverse()
        for fmt in ("xlsx", "gpkg"):
            with self.subTest(fmt=fmt):
                self.assert_pass(self.run_reader(fmt, change))


if __name__ == "__main__":
    unittest.main()
