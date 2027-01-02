"""Journal publication boundaries independent of engine effects."""
from pathlib import Path
import unittest
from unittest.mock import patch

from test_module_release_generation import generations, operation, return_operation


class Journal(unittest.TestCase):
    def plan(self, p, rt):
        result = operation.plan(p, rt)
        self.assertEqual(result["status"], "PLANNED", result)
        self.assertEqual(result["plan"]["generation"]["mode"], "new")
        return result["planSha256"]

    def test_journal_boundaries(self):
        phases = {
            "apply": ("plan", "baseline.private", "return-frame", "stop-intent", "create-intent",
                      "created", "create-proof", "start-intent", "candidate-epoch", "start-generation",
                      "migration-plan", "stage"),
            "migrate": ("migration-review-consumed", "release-signal-prepared", "release-signal",
                        "release-signal-sent", "receipt"),
            "return": ("return-intent", "park-epoch", "restore-stop-epoch", "restore-start",
                       "restore-generation", "restore-signal", "restore-dispatch", "return-receipt"),
        }
        for command, markers in phases.items():
            for marker in markers:
                with self.subTest(command=command, marker=marker), generations() as (p, rt, *_):
                    stamp = self.plan(p, rt)
                    root = Path(p["journal"]) / stamp
                    action = lambda: operation.apply(p, stamp, rt)
                    if command != "apply":
                        stage = action()
                        action = lambda: operation.migrate(p, stamp, stage["migrationSha256"], rt)
                        if command == "return":
                            self.assertEqual(action()["status"], "READY")
                            action = lambda: return_operation.run(p, stamp, rt)
                    record = operation.record

                    def interrupt(directory, name, data):
                        record(directory, name, data)
                        if directory == root and name == marker + ".json":
                            raise KeyboardInterrupt

                    with patch.object(operation, "record", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
                        action()
                    final = action()
                    self.assertIn(final.get("rollback", final["status"]), ("GATED", "READY", "ROLLED_BACK"), final)
                    self.assertEqual(action(), final)
