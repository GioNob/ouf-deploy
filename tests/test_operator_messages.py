"""Census of operator stops. New literal codes need an explicit public explanation."""
import ast
from pathlib import Path
import unittest

from scripts.a5 import diagnostics
from tools.module_release import messages


class OperatorMessages(unittest.TestCase):
    def test_all_stop_codes_are_catalogued(self):
        missing = set()
        roots = ("tools/platform_restart", "tools/module_release", "tools/privileged_executor",
                 "tools/capture", "scripts/a5")
        paths = [path for root in roots for path in Path(root).rglob("*.py")]
        paths.extend(Path("scripts").glob("ouf-*"))

        def inspect_code(node, *, label=False):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                code = node.value
                if label and code in {"HTTP", "SHA256SUMS", "ACTIVE", "ATTESA", "STOP", "ZIP"}:
                    return
                if code.isupper() and " " not in code and code not in diagnostics.CODES:
                    missing.add((str(path), node.lineno, code))
            if isinstance(node, ast.IfExp):
                inspect_code(node.body, label=label)
                inspect_code(node.orelse, label=label)

        for path in paths:
            if path.name == "messages.py":
                continue
            tree = ast.parse(path.read_bytes())
            for call in ast.walk(tree):
                if isinstance(call, ast.Dict):
                    for key, value in zip(call.keys, call.values):
                        if isinstance(key, ast.Constant) and key.value in ("reason", "rollbackReason", "releaseReason"):
                            inspect_code(value)
                if isinstance(call, ast.Raise) and isinstance(call.exc, ast.Call) and call.exc.args:
                    # DeliveryError fornisce già file e azione a diagnostics.notice.
                    func = call.exc.func
                    if getattr(func, "id", getattr(func, "attr", "")) != "DeliveryError":
                        inspect_code(call.exc.args[0])
                if isinstance(call, ast.arguments):
                    positional = call.posonlyargs + call.args
                    for arg, default in zip(reversed(positional), reversed(call.defaults)):
                        if arg.arg == "reason":
                            inspect_code(default)
                    for arg, default in zip(call.kwonlyargs, call.kw_defaults):
                        if arg.arg == "reason":
                            inspect_code(default)
                if isinstance(call, ast.Assign):
                    for target in call.targets:
                        if isinstance(target, ast.Name) and target.id in ("code", "reason"):
                            inspect_code(call.value)
                        if isinstance(target, ast.Subscript) and getattr(target.slice, "value", None) in ("reason", "rollbackReason", "releaseReason"):
                            inspect_code(call.value)
                if not isinstance(call, ast.Call):
                    continue
                for item in call.keywords:
                    if item.arg in ("reason", "rollbackReason", "releaseReason"):
                        inspect_code(item.value)
                name = getattr(call.func, "id", getattr(call.func, "attr", ""))
                if name == "get" and len(call.args) == 2 and getattr(call.args[0], "value", None) == "reason":
                    inspect_code(call.args[1])
                if name == "add" and call.args and getattr(getattr(call.func, "value", None), "id", None) == "reasons":
                    inspect_code(call.args[0])
                if name not in ("diagnostic", "require", "need", "check", "gate_check", "Held", "GateHeld",
                                "Retry", "Unavailable", "GateFailure", "RuntimeError", "ValueError",
                                "exit", "SystemExit", "OpenTransaction", "print", "say", "SpecHeld",
                                "Stop", "TimeoutError"):
                    continue
                index = int(name in ("require", "need", "check", "gate_check"))
                if len(call.args) > index:
                    inspect_code(call.args[index], label=name == "print" and len(call.args) > 1)
        self.assertFalse(missing, sorted(missing))
        for code in messages.CATALOG:
            item = messages.explain(code)
            self.assertTrue(all(item[k] for k in ("soggetto", "motivo", "azione")), code)
            self.assertNotEqual(item["motivo"], code)

    def test_a5_uses_public_explanation(self):
        message = diagnostics.stop("copia", ValueError("SITE_EXISTS/private"))
        for part in messages.CATALOG["SITE_EXISTS"]:
            self.assertIn(part, message)
        self.assertNotIn("private", message)

    def test_unknown_diagnostic_never_echoes_values(self):
        for value in ("PRIVATE_FIXTURE", "RELEASE_IO_OR_INPUT_ERROR/ValueError@private:22", None):
            self.assertNotIn("private", str(messages.explain(value)).lower())
