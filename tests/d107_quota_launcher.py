"""Bind the quota launcher to the disposable CI profile."""

from hashlib import sha256
from pathlib import Path
from shlex import quote
import sys


REPO = Path(__file__).resolve().parents[1]
LAUNCHER = Path("ops/vps/semantic-provider-quota-d107.sh")
CONTROLLER = Path("scripts/semantic-provider-quota.py")
PYTHON_PIN = "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"


def quota_launcher(root, substitutions):
    from tools.semantic_provider_routes import custody

    python = Path(sys.executable).resolve(strict=True)
    launcher = (REPO / LAUNCHER).read_text(encoding="utf-8")
    for original, fixture in (("python=/usr/bin/python3.13", "python=" + quote(str(python))),
                              (PYTHON_PIN, sha256(python.read_bytes()).hexdigest())):
        if launcher.count(original) != 1:
            raise AssertionError("quota launcher interpreter binding changed")
        launcher = launcher.replace(original, fixture)
    path = root / LAUNCHER
    path.parent.mkdir(mode=0o700, parents=True)
    custody.write_once(path, launcher.encode())

    # Adapt install-time bindings inside the isolated subprocess. The launcher
    # still checks the interpreter hash and hands its original argv to the CLI.
    controller = root / CONTROLLER
    controller.parent.mkdir(mode=0o700)
    bindings = [(module.__name__, key, str(value), isinstance(value, Path))
                for module, key, value in substitutions]
    source = f"""from importlib import import_module
from pathlib import Path
from runpy import run_path
import sys

sys.path.insert(0, {str(REPO)!r})
for module, key, value, is_path in {bindings!r}:
    setattr(import_module(module), key, Path(value) if is_path else value)
run_path({str(REPO / CONTROLLER)!r}, run_name="__main__")
"""
    custody.write_once(controller, source.encode())
    return path
