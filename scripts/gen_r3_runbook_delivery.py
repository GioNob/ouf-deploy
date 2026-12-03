#!/usr/bin/env python3
"""Render the current R3 books offline from a reviewed Git commit's LF blobs.

Run python -B scripts/gen_r3_runbook_delivery.py <source-commit> from any directory.
The current shell bodies serve as templates. Only their pins and delivery
blocks are rendered, in the same fetch format as gen_r3_runbooks.py.
"""

import argparse
import ast
from contextlib import contextmanager
from functools import cached_property
from hashlib import sha256
from importlib.util import resolve_name
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK_DIR = ROOT / "ops/vps"
AUTOSTART = "r3-autostart-install.sh"
AUTOSTART_ENTRY = "scripts/autostart-semantic-provider-r3.py"
AUTOSTART_UNIT = "ops/vps/systemd/ouf-semantic-r3-autostart.service"
PIN = re.compile(r"^C=([0-9a-f]{40})$", re.M)
FETCH = re.compile(r"^  fetch (\S+) ([0-9a-f]{64})$", re.M)
DELIVERY = re.compile(r"(^[ ]*# BEGIN DELIVERY[^\n]*\n).*?(?=^[ ]*# END DELIVERY$)", re.M | re.S)

# Shared controllers invoked by older books or loaded by filename instead of import.
FILE_ENTRIES = {
    "scripts/install-semantic-provider-r3.py",
    "scripts/migrate-semantic-lease-kernel.py",
    "scripts/prepare-semantic-provider-b1-rootfs-v3.py",
    "scripts/prepare-semantic-provider-b1-rootfs.py",
    "scripts/restore-semantic-provider-r3.py",
    "tools/semantic_lease_kernel_migration/boot_runner_v2.py",
}
SHELL_ENTRY = re.compile(r'\$D/([\w./-]+\.py)"')
PYTHON_HEREDOC = re.compile(r"<<'PY'\n(.*?)^PY$", re.M | re.S)
DATA_INPUTS = {"ops/vps/r3-" + name + ".json" for name in (
    "settings", "driver-budget", "lease-renewal", "lease-renewal-v22",
    "lease-renewal-v25", "lease-renewal-v26", "lease-renewal-v27",
)}

# native_switch extends sys.path and tools.__path__. Installed sources may also
# import the historical cohort names from their published tools/ aliases.
COHORT = "tools/semantic_cohort_admission/cohort-draft/tools/"
BARE_ROOTS = tuple(f"tools/{name}/" for name in (
    "semantic_frame_compiler", "semantic_transaction_profiles", "semantic_image_rootfs",
    "semantic_stopped_rootfs", "semantic_lease_recovery", "semantic_provider_operation",
))
SEALED_OBSERVERS = {"tools/semantic_frame_compiler/frame-observer.py",
                    "tools/semantic_frame_compiler/frame-observer-v2.py"}


def current_books():
    paths = [RUNBOOK_DIR / "r3-operate.sh"]
    for action in ("issue", "upgrade"):
        versioned = re.compile(rf"r3-{action}-v([0-9]+)\.sh")
        _, latest = max((int(match[1]), path) for path in RUNBOOK_DIR.glob(f"r3-{action}-v*.sh")
                        if (match := versioned.fullmatch(path.name)))
        paths.append(latest)
    return tuple(paths)


class GitSources:
    def __init__(self, revision, process):
        self.revision = revision
        self.process = process
        self.blobs = {}

    @cached_property
    def paths(self):
        raw = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", "-z", self.revision], cwd=ROOT)
        return set(raw.decode().rstrip("\0").split("\0"))

    def read(self, path):
        if path not in self.blobs:
            process = self.process
            process.stdin.write(f"{self.revision}:{path}\n".encode())
            process.stdin.flush()
            fields = process.stdout.readline().split()
            if len(fields) != 3 or fields[1] != b"blob":
                raise ValueError(f"Not a Git blob at {self.revision}: {path}")
            self.blobs[path] = process.stdout.read(int(fields[2]))
            if process.stdout.read(1) != b"\n":
                raise ValueError(f"Incomplete Git blob at {self.revision}: {path}")
        return self.blobs[path]


@contextmanager
def git_sources(revision):
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            yield GitSources(revision, process)
        finally:
            process.stdin.close()


class ImportClosure:
    def __init__(self, sources):
        self.sources = sources
        self.packages = {parent.as_posix() for path in sources.paths if path.endswith(".py")
                         for parent in PurePosixPath(path).parents}
        self.parsed = {}

    def locate(self, name):
        stem = name.replace(".", "/")
        candidates = [stem]
        if stem.startswith("tools/"):
            candidates.append(COHORT + stem.removeprefix("tools/"))
        candidates.extend(root + stem for root in BARE_ROOTS)
        for candidate in candidates:
            if candidate + "/__init__.py" in self.sources.paths:
                return candidate + "/__init__.py"
            if candidate + ".py" in self.sources.paths:
                return candidate + ".py"
            if candidate in self.packages:
                return None  # namespace package
        raise LookupError(name)

    def imports(self, tree, path, embedded=()):
        package = str(PurePosixPath(path).parent).replace("/", ".")
        if path.startswith(COHORT):
            package = "tools"
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [(alias.name, ()) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                name = resolve_name("." * node.level + (node.module or ""), package)
                names = [(name, tuple(alias.name for alias in node.names))]
            else:
                continue
            for name, members in names:
                if name in embedded or name.split(".", 1)[0] in sys.stdlib_module_names:
                    continue
                try:
                    source = self.locate(name)
                except LookupError as error:
                    raise ValueError(f"{path}:{node.lineno}: unresolved import {name}") from error
                if source:
                    yield source
                for member in members:
                    if f"{name}.{member}" in embedded:
                        continue
                    try:
                        child = self.locate(f"{name}.{member}")
                    except LookupError:
                        # A from-list item can be an attribute of a module or regular package.
                        if source is None and member != "*":
                            raise ValueError(f"{path}:{node.lineno}: unresolved import {name}.{member}") from None
                    else:
                        if child:
                            yield child

    def dependencies(self, path):
        if path not in self.parsed:
            self.parsed[path] = self.parse_dependencies(path)
        return self.parsed[path]

    def parse_dependencies(self, path):
        tree = ast.parse(self.sources.read(path), filename=path)
        # These stand-alone observers install their own sealed tools modules.
        embedded = {}
        if path in SEALED_OBSERVERS:
            embedded = {f"tools.{name}": raw for node in tree.body if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "SOURCES" for target in node.targets)
                        for name, raw in ast.literal_eval(node.value).items()}
        imports = set(self.imports(tree, path, embedded))
        for name, raw in embedded.items():
            imports.update(self.imports(ast.parse(raw, filename=name), name.replace(".", "/") + ".py", embedded))
        return (imports | {
            parent.as_posix() + "/__init__.py" for parent in PurePosixPath(path).parents
            if parent.as_posix() + "/__init__.py" in self.sources.paths
        }) - {path}

    def close(self, roots):
        pending = set(roots)
        reached = set()
        while pending:
            path = pending.pop()
            reached.add(path)
            if path.endswith(".py"):
                pending.update(self.dependencies(path) - reached)
        return reached


def declared_inputs(closure):
    """Use the pinned composer's existing declarations for source-as-data inputs."""
    modules = ("tools/semantic_provider_r3/compose.py", "tools/semantic_provider_r3/lease_transition_overlay.py")
    with TemporaryDirectory() as directory:
        for path in closure.close(modules):
            target = Path(directory) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(closure.sources.read(path))
        raw = subprocess.check_output([sys.executable, "-I", "-B", "-c", """
import json
import sys
sys.path.insert(0, sys.argv[1])
from tools.semantic_provider_r3 import compose, lease_transition_overlay
inputs = set(lease_transition_overlay.INPUTS)
for name, paths in vars(compose).items():
    if name == 'SOURCE_INPUTS' or name.startswith('SOURCE_INPUTS_V'):
        inputs.update(paths)
print(json.dumps(sorted(inputs)))
""", directory], cwd=directory)
    return set(json.loads(raw))


def manifest(sources, paths):
    return {path: sha256(sources.read(path)).hexdigest() for path in sorted(paths)}


def replace_once(pattern, replacement, text):
    result, count = pattern.subn(replacement, text)
    if count != 1:
        raise ValueError(f"Expected a single match for {pattern.pattern}")
    return result


def render(sources, texts):
    closure = ImportClosure(sources)
    roots = FILE_ENTRIES | DATA_INPUTS | declared_inputs(closure)
    boot_roots = {AUTOSTART_ENTRY}
    for name, text in texts.items():
        entries = boot_roots if name == AUTOSTART else roots
        body = replace_once(DELIVERY, r"\1", text)
        entries.update(SHELL_ENTRY.findall(body))
        for raw in PYTHON_HEREDOC.findall(body):
            tree = ast.parse(raw, filename=name)
            entries.update(closure.imports(tree, name))
            entries.update(node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                           and isinstance(node.value, str) and node.value.startswith(("scripts/", "tools/"))
                           and node.value.endswith(".py"))
    common = closure.close(roots)
    fetches = "".join(f"  fetch {path} {digest}\n" for path, digest in manifest(sources, common).items())
    boot = manifest(sources, closure.close(common | boot_roots))
    rows = "".join(f"    {path!r}: {digest!r},\n" for path, digest in boot.items())
    result = {}
    for name, text in texts.items():
        text = replace_once(PIN, f"C={sources.revision}", text)
        block = "MANIFEST = {\n" + rows + "}\n" if name == AUTOSTART else fetches
        text = replace_once(DELIVERY, lambda match: match[1] + block, text)
        if name == AUTOSTART:
            unit = sha256(sources.read(AUTOSTART_UNIT)).hexdigest()
            text = replace_once(re.compile(r"^UNIT_SHA = '[0-9a-f]{64}'$", re.M), f"UNIT_SHA = '{unit}'", text)
        result[name] = text
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", help="full reviewed source commit SHA")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit) or args.commit == "0" * 40:
        parser.error("a nonzero 40-digit commit SHA is required")
    paths = (*current_books(), RUNBOOK_DIR / AUTOSTART)
    texts = {path.name: path.read_text(encoding="utf-8") for path in paths}
    with git_sources(args.commit) as sources:
        output = render(sources, texts)
    for name, text in output.items():
        raw = text.encode("utf-8")
        (RUNBOOK_DIR / name).write_bytes(raw)
        print(f"{sha256(raw).hexdigest()}  {name}")


if __name__ == "__main__":
    main()
