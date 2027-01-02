import subprocess
import unittest
from pathlib import Path


class RepositoryHygieneTest(unittest.TestCase):
    def test_no_compiled_python_is_tracked(self):
        root = Path(__file__).resolve().parents[1]
        if not (root/".git").exists():
            self.skipTest("Copia senza storia Git")
        tracked = subprocess.run(["git", "ls-files", "*.pyc", "*__pycache__*"], cwd=root, check=True,
                                 capture_output=True, text=True).stdout.split()
        self.assertEqual(tracked, [])


if __name__ == "__main__":
    unittest.main()
