"""Census of operator stops. New literal codes need an explicit public explanation."""
import ast
from pathlib import Path
import unittest

from tools.module_release import messages


class OperatorMessages(unittest.TestCase):
    def test_all_stop_codes_are_catalogued(self):
        missing = []
        paths = [*Path("tools/platform_restart").glob("*.py"),
                 *Path("tools/module_release").glob("*.py"), *Path("scripts").glob("ouf-*")]
        def inspect_code(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                code = node.value
                if code.isupper() and " " not in code and code not in messages.CATALOG:
                    missing.append((str(path), node.lineno, code))
            if isinstance(node, ast.IfExp):
                inspect_code(node.body)
                inspect_code(node.orelse)

        for path in paths:
            if path.name == "messages.py":
                continue
            tree = ast.parse(path.read_bytes())
            for call in ast.walk(tree):
                if isinstance(call, ast.Dict):
                    for key, value in zip(call.keys, call.values):
                        if isinstance(key, ast.Constant) and key.value in ("reason", "rollbackReason", "releaseReason"):
                            inspect_code(value)
                if isinstance(call, ast.Assign):
                    for target in call.targets:
                        if isinstance(target, ast.Subscript) and getattr(target.slice, "value", None) == "reason":
                            inspect_code(call.value)
                if not isinstance(call, ast.Call):
                    continue
                for item in call.keywords:
                    if item.arg in ("reason", "rollbackReason", "releaseReason"):
                        inspect_code(item.value)
                name = getattr(call.func, "id", getattr(call.func, "attr", ""))
                if name not in ("require", "need", "check", "gate_check", "Held", "GateHeld",
                                "Retry", "Unavailable", "GateFailure", "RuntimeError", "ValueError",
                                "exit", "SystemExit", "OpenTransaction", "print", "say", "SpecHeld"):
                    continue
                for arg in call.args[1 if name in ("require", "need", "check", "gate_check") else 0:]:
                    inspect_code(arg)
        self.assertEqual(missing, [])
        for code in messages.CATALOG:
            item = messages.explain(code)
            self.assertTrue(all(item[k] for k in ("soggetto", "motivo", "azione")), code)
            self.assertNotEqual(item["motivo"], code)

    def test_unknown_diagnostic_never_echoes_values(self):
        for value in ("PRIVATE_FIXTURE", "RELEASE_IO_OR_INPUT_ERROR/ValueError@private:22", None):
            self.assertNotIn("private", str(messages.explain(value)).lower())
