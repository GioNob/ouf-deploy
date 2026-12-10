import runpy
import unittest
from pathlib import Path

C = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/module_release/contract.py"))
required = C["mcp_retention_required"]
D129 = [{"version": v, "checksum": c} for v, c in C["MCP_D129_MIGRATIONS"]]
T2 = [{"version": v, "checksum": c} for v, c in C["MCP_T2_MIGRATIONS"]]
CI = {"publisherFormat": "acquisition-mcp", "sourceBranch": "main"}


class RetentionTrigger(unittest.TestCase):
    def test_d129_from_029_needs_no_retention(self):
        self.assertFalse(required(CI, 29, D129))

    def test_d129_031_from_030_needs_no_retention(self):
        self.assertFalse(required(CI, 30, D129[1:]))

    def test_release_after_d129_needs_no_retention(self):
        self.assertFalse(required(CI, 31, []))
        self.assertFalse(required(CI, 31, [{"version": 32, "checksum": "0" * 64}]))

    def test_t2_requires_retention(self):
        self.assertTrue(required(CI, 29, T2))
        self.assertTrue(required({**CI, "sourceBranch": "release/d091-t2-mcp"}, 31, []))

    def test_unknown_crossing_requires_retention(self):
        self.assertTrue(required(CI, 29, [{"version": 30, "checksum": "a" * 64},
                                          {"version": 31, "checksum": "b" * 64}]))
        self.assertTrue(required({"sourceBranch": "main"}, 29, D129))

    def test_below_031_never_requires(self):
        self.assertFalse(required(CI, 29, D129[:1]))


if __name__ == "__main__":
    unittest.main()
