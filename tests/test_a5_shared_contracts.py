import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from tools.site_profile import shared_contracts


class SharedContracts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sources = {role: Path(tmp.name)/role for role in ("uno", "due")}
        for root in self.sources.values():
            (root/"contracts/esempio.v1").mkdir(parents=True)

    def pair(self, left, right, path="esempio.v1/file.json"):
        for root, data in zip(self.sources.values(), (left, right)):
            file = root/"contracts"/path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        shared_contracts.check(self.sources)

    def test_equal(self):
        self.pair(b"{}", b"{}")

    def test_line_endings(self):
        self.pair(b"{}\r\n", b"{}\n")

    def test_private_file(self):
        (self.sources["uno"]/"contracts/esempio.v1/solo").write_bytes(b"x")
        shared_contracts.check(self.sources)

    def test_first_field_only(self):
        with self.assertRaises(ValueError) as error:
            self.pair(b'{"righe":[{"limite":1,"dopo":"privato"}]}',
                      b'{"righe":[{"limite":2,"dopo":"altro"}]}')
        self.assertEqual(str(error.exception),
                         "Contratto esempio.v1, file file.json, moduli due e uno, campo righe[0].limite")

    def test_new_contract(self):
        with self.assertRaisesRegex(ValueError, "nuovo.v42, file dati/a.md"):
            self.pair(b"x", b"y", "nuovo.v42/dati/a.md")

    def test_unreadable_module(self):
        self.sources["due"] /= "assente"
        with self.assertRaisesRegex(ValueError, "illeggibile.*due"):
            shared_contracts.check(self.sources)

    def test_json_spacing_is_content(self):
        with self.assertRaisesRegex(ValueError, "rappresentazione diversa"):
            self.pair(b'{"x":1}', b'{"x": 1}')

    def test_ci_checks_pinned_sources_before_lab(self):
        from scripts.a5 import artifacts
        runs = {"uno": ["repo-a", "rev-a"], "due": ["repo-b", "rev-b"]}

        def checkout(repo, commit, dest):
            self.assertEqual((repo, commit), ("org/"+runs[dest.name][0], runs[dest.name][1]))
            (dest/"contracts/esempio.v1/verifica.mjs").write_text(commit)

        with patch.object(artifacts, "LOCK", {"runs": runs}), \
                patch.object(artifacts, "first_site_owner", return_value="org"), \
                patch.object(artifacts, "checkout", side_effect=checkout), \
                self.assertRaisesRegex(ValueError, "verifica.mjs"):
            artifacts.check_contracts(self.sources["uno"].parent)

    def test_missing_checkout_blocks_collection(self):
        from scripts.a5 import artifacts
        with patch.object(artifacts, "LOCK", {"runs": {"uno": [], "altro": []}}), \
                self.assertRaisesRegex(ValueError, "illeggibile.*altro"):
            artifacts.collect(None, None, {"sources": self.sources})
