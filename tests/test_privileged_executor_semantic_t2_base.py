"""The A2 base handoff binds the prior return to the exact D-115 cohort."""
import hashlib
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_privileged_executor import mandate, pipeline, store


class SemanticT2Base(unittest.TestCase):
    def setUp(self):
        self.cutover = pipeline.Cutover.__new__(pipeline.Cutover)
        self.cutover.root = Path("state")
        self.cutover.authority = lambda: "a" * 64
        self.raw_head = b"signed payload 40"
        self.peer = {"image": "sha256:" + "a" * 64}
        self.cutover.supervisor = lambda head: {"semanticIngress": {"profile": self.peer}}
        self.semantic = {"Id": "c" * 64, "Image": self.peer["image"]}
        self.release = {"ci": {"imageId": "sha256:" + "b" * 64}, "predecessorMigrations": []}
        old_plan = {"successorImage": {"migrations": []}}
        return_plan = {"sequence": 39, "old": self.semantic["Id"]}
        result = {"readiness": "UP", "ingress": "VERIFIED", "probe": "C_PROBE_PASSED"}
        archive = {"result": mandate.digest(result),
                   "pointers": {"forward": {"run": "10", "plan": mandate.digest(old_plan)}}}
        self.roles = {"adapter": "d" * 64, "southbound": "e" * 64}
        self.cutover.cfg = {"installRoot": "r3", "roleCids": list(self.roles.values()),
                            "semanticT2Base": {
                                "authoritySha256": self.cutover.authority(),
                                "returnArchiveSha256": mandate.digest(archive),
                                **{key: {"path": key} for key in
                                   ("wrapper", "upgradeReceipt", "startReceipt", "d042")},
                            }}
        self.files = {
            "state/last-closed": {"run": "20", "archive": mandate.digest(archive)},
            "state/20/closed-transaction": archive,
            "state/20/plan": return_plan,
            "state/20/stage": {"parent": mandate.digest(return_plan), "cid": self.semantic["Id"],
                               "profile": self.peer},
            "state/20/result": result,
            "state/10/plan": old_plan,
            "upgradeReceipt": {"status": pipeline.SUCCESS["upgrade"], "versionBefore": 39, "versionAfter": 40},
            "startReceipt": {"status": pipeline.SUCCESS["start"], "lastObservation": {
                "authorization": {"sequence": 40, "decision": "OPERATE",
                                  "sha256": hashlib.sha256(self.raw_head).hexdigest()},
                "candidates": {role: {"cid": cid} for role, cid in self.roles.items()},
            }},
            "d042": {"rule": "D-042", "roles": {role: {"containerId": cid} for role, cid in self.roles.items()}},
        }

    def handoff(self):
        with patch.object(pipeline, "read", side_effect=lambda path: self.files[Path(path).as_posix()]), \
             patch.object(pipeline, "trusted", return_value=SimpleNamespace(read_bytes=lambda: self.raw_head)), \
             patch.object(store, "bound", side_effect=lambda binding: binding["path"]), \
             patch.object(pipeline, "semantic_profile", side_effect=lambda profile: profile), \
             patch.object(pipeline, "inventory", side_effect=lambda rows: rows):
            return self.cutover.semantic_t2_base(self.semantic, self.release)

    def test_selects_peer_from_exact_return_and_switch(self):
        self.assertEqual(self.handoff(), self.peer)

    def test_refuses_d042_from_retained_adapter(self):
        self.files["d042"]["roles"]["adapter"]["containerId"] = "f" * 64
        with self.assertRaisesRegex(mandate.Held, "SEMANTIC_T2_D042_COHORT_DRIFT"):
            self.handoff()

    def test_refuses_different_published_head(self):
        self.raw_head = b"another payload 40"
        with self.assertRaisesRegex(mandate.Held, "SEMANTIC_T2_SWITCH_HEAD_DRIFT"):
            self.handoff()

    def test_refuses_different_semantic_generation(self):
        self.semantic["Id"] = "9" * 64
        with self.assertRaisesRegex(mandate.Held, "SEMANTIC_T2_RETURN_ARCHIVE_DRIFT"):
            self.handoff()

    def test_refuses_release_baseline_other_than_archived_image_migrations(self):
        # The archived forward plan stores the admitted image under successorImage.migrations.
        self.release["predecessorMigrations"] = [{"name": "V1__init.sql", "sha256": "0" * 64}]
        with self.assertRaisesRegex(mandate.Held, "PREDECESSOR_MIGRATIONS_CHANGED"):
            self.handoff()
