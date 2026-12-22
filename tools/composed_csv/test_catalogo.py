import sys
import unittest
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

import banco


class Catalogo(unittest.TestCase):
    def setUp(self):
        persona = Mock(P={"pubblica": "https://banco"})
        moduli = patch.dict(sys.modules, persona=persona, prova=Mock())
        moduli.start()
        self.addCleanup(moduli.stop)
        sys.modules.pop("catalogo", None)
        sys.modules.pop("adotta", None)
        with patch.object(sys, "path", [str(Path(__file__).parent / "servizi"), *sys.path]):
            import catalogo
            import adotta
        self.pubblica = catalogo.pubblica
        self.voce = dict(semanticId="urn:City", labels={"it": "citta"}, artifactType="CLASS")
        self.mcp = adotta.client().chiama
        invia = patch.object(catalogo.Responsabile, "invia")
        self.invia = invia.start()
        self.addCleanup(invia.stop)
        self.ths = [(200, {"decisionId": "d"}), (200, {"publicationSetId": "set"})]
        self.rifiuto = (409, {"code": "SEMANTIC_MIRROR_ADOPTION_REQUIRED"})

    def test_mirror(self):
        self.invia.side_effect = [self.rifiuto, *self.ths]
        self.mcp.side_effect = [(True, r) for r in [
            {"requestId": "r", "state": "SUCCEEDED"},
            [{"canonical_uri": "urn:City", "candidate_id": "c"}],
            {"revisionId": "rev", "expectedRowVersion": 0},
            {"validated_row_version": 1, "validation_run_id": "v", "validated_content_hash": "h"},
            {"challenge_id": "s"}]]
        self.assertEqual(self.pubblica("sito", [self.voce]), "set")
        nome, args = self.mcp.call_args_list[2].args
        self.assertEqual(nome, "semantic.discovery.adopt")
        self.assertEqual((args["requestId"], args["candidateId"]), ("r", "c"))
        self.assertTrue(self.invia.call_args_list[1].args[0].endswith("/s/decision"))
        self.assertEqual(self.invia.call_args.args[1], {"approvalDecisionId": "d", "contentHash": "h"})

    def test_iri_diverso(self):
        self.invia.side_effect = [self.rifiuto]
        self.mcp.side_effect = [(True, {"requestId": "r", "state": "SUCCEEDED"}),
                                (True, [{"canonical_uri": "urn:Other", "candidate_id": "c"}])]
        with self.assertRaisesRegex(SystemExit, "non propone"):
            self.pubblica("ontopia", [self.voce])

    def test_nativo(self):
        self.invia.side_effect = [(201, {"revisionId": "rev"}), (200, {"status": "PASS",
                                  "validated_content_hash": "h"}), (201, {"challengeId": "s"}), *self.ths]
        self.assertEqual(self.pubblica("sito", [self.voce]), "set")
        self.mcp.assert_not_called()

    def test_conflitto(self):
        self.invia.return_value = (409, {"code": "OTHER"})
        with self.assertRaisesRegex(SystemExit, "incompleta"):
            self.pubblica("sito", [self.voce])
        self.mcp.assert_not_called()

    def test_primo_errore(self):
        self.invia.return_value = self.rifiuto
        self.mcp.return_value = False, {"code": "ERRORE_ORIGINALE"}
        with self.assertRaisesRegex(SystemExit, "ERRORE_ORIGINALE"):
            self.pubblica("sito", [self.voce])
        self.mcp.assert_called_once()

    def test_log_catalogo(self):
        with tempfile.TemporaryDirectory() as dati, patch.object(banco, "strumento", return_value=Mock(returncode=1)), patch.object(
                banco, "compose", side_effect=lambda *args, stdout, **kw: stdout.write("diagnosi")) as logs:
            with self.assertRaisesRegex(SystemExit, "passo fallito"):
                banco._passo(Mock(dati=Path(dati)), "/servizi/catalogo.py", "sito")
            self.assertIn("semantic-tls", logs.call_args.args)
            self.assertEqual(next(Path(dati).glob("log/catalogo-*.log")).read_text(), "diagnosi")

    def test_attesa(self):
        with patch.object(banco, "sonda", return_value={"semantic": "HTTP 503"}), patch.object(
                banco, "compose", return_value=Mock(stdout="")), patch.object(banco.time, "sleep",
                side_effect=RuntimeError("attesa")):
            banco.attendi(None, ["semantic"], 300, primo_catalogo=True)
            with self.assertRaisesRegex(RuntimeError, "attesa"):
                banco.attendi(None, ["semantic"], 300)
