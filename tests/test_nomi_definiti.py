"""A name used inside a function but never defined shows up only when that line runs,
often while a real fault is being reported. Find it before it hides the fault."""
import builtins
import dis
from pathlib import Path
import types
import unittest
import warnings

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ("tools", "scripts", "ops", "config", "tests/integration")
ALWAYS = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__spec__", "__package__", "__loader__",
                               "__path__", "__builtins__", "__annotations__", "WindowsError"}
# Installed after another program, in the same file: the missing names are defined there.
FRAGMENTS = {
    "tools/ingestion_owner_recovery/human_extension.py",
    "tools/ingestion_read_owner_reference/human_extension.py",
    "tools/ingestion_read_owner_reference/predecessor_extension.py",
    "tools/installation_route_reconcile/human_extension.py",
    "tools/managed_file_owner_inputs/capture.py",
    "tools/managed_file_ownership/reader.py",
    "ops/vps/readers/r3-epoch-timeline.py",
    "ops/vps/readers/r3-status.py",
    "ops/vps/readers/r3-supervisor-journal.py",
    "ops/vps/readers/r3-watch.py",
    # Programs of past recoveries, outside the installer.
    "tools/ingestion_owner_recovery/confirmation_patch.py",
    "tools/semantic_lease_recovery/r11_entry_native.py",
    "tools/semantic_lease_recovery/r12_entry_native.py",
    "tools/semantic_registry_recovery_execution/postboot_prepare.py",
    "tools/storage_planning/target_plan_20261102.py",
}


def undefined(source, name="<source>"):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        module = compile(source, name, "exec", dont_inherit=True)
    defined, used, star = set(ALWAYS), {}, False
    pending = [(module, True)]
    while pending:
        code, top = pending.pop()
        line = code.co_firstlineno
        for item in dis.get_instructions(code):
            line = getattr(item.positions, "lineno", None) or line
            if item.opname in ("STORE_GLOBAL", "DELETE_GLOBAL") or top and item.opname == "STORE_NAME":
                defined.add(item.argval)
            elif item.opname == "LOAD_GLOBAL":
                used.setdefault(item.argval, line)
            # IMPORT_STAR is an opcode up to Python 3.11, an intrinsic afterwards.
            star |= item.opname == "IMPORT_STAR" or item.argrepr == "INTRINSIC_IMPORT_STAR"
        pending.extend((c, False) for c in code.co_consts if isinstance(c, types.CodeType))
    return [] if star else sorted((line, name) for name, line in used.items() if name not in defined)


class DefinedNames(unittest.TestCase):
    def test_detects_a_missing_import(self):
        self.assertEqual(undefined("def f():\n    return traceback.format_exc()\n"), [(2, "traceback")])
        self.assertEqual(undefined("import traceback\ndef f():\n    return traceback.format_exc()\n"), [])
        self.assertEqual(undefined("def f():\n    global x\n    x = 1\ndef g():\n    return x, len([])\n"), [])

    def test_a_with_block_is_not_a_star_import(self):
        self.assertEqual(undefined("def f():\n    with open('x') as y:\n        return y, missing\n"), [(3, "missing")])

    def test_every_program(self):
        found, fragments, count = [], set(), 0
        for folder in FOLDERS:
            for path in sorted((ROOT/folder).rglob("*.py")):
                count += 1
                name = path.relative_to(ROOT).as_posix()
                missing = undefined(path.read_bytes(), name)
                if missing and name in FRAGMENTS:
                    fragments.add(name)
                else:
                    found += [f"{name}:{line} {word}" for line, word in missing]
        self.assertGreater(count, 300)
        self.assertEqual(found, [])
        self.assertEqual(fragments, FRAGMENTS)


if __name__ == "__main__":
    unittest.main()
