"""Il collegamento del chatbot sopravvive a un token scaduto durante la sospensione del computer."""
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[2] / "tools/composed_csv/servizi"))


class PonteTest(unittest.TestCase):
    def carica(self, risposte):
        accessi = []

        class Mcp:
            def __init__(self, persona):
                accessi.append(persona)

            def rpc(self, metodo, **parametri):
                return risposte.pop(0)

        finti = {"persona": types.SimpleNamespace(P={"pubblica": "https://api.banco.test"}, Persona=lambda nome: nome),
                 "prova": types.SimpleNamespace(Mcp=Mcp)}
        with patch.dict(sys.modules, finti):
            sys.modules.pop("ponte", None)
            import ponte
            sys.modules.pop("ponte")
        return ponte.Ponte(), accessi

    def test_token_scaduto_nuovo_accesso(self):
        ponte, accessi = self.carica([(401, ""), (200, {"result": {}})])
        self.assertEqual(ponte.rpc("tools/list"), {"result": {}})
        self.assertEqual(accessi, ["titolare", "titolare"])

    def test_rifiuto_ripetuto_non_insiste(self):
        ponte, accessi = self.carica([(401, ""), (401, "")])
        with self.assertRaises(RuntimeError):
            ponte.rpc("tools/list")
        self.assertEqual(len(accessi), 2)


if __name__ == "__main__":
    unittest.main()
