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
import os
from pathlib import Path, PurePosixPath
import re
import runpy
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
HISTORICAL_T2 = {
    'scripts/semantic-t2-r3-book.py': 'cb02a696066f0cc916f6d6396061714211ea827e',
    'tools/semantic_provider_r3/semantic_t2.py': '37393b9888a4bdcaa98bd479038793929fdbae2a',
}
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
                        if (match := versioned.fullmatch(path.name))
                        and DELIVERY.search(path.read_text(encoding="utf-8")))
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
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1"}) as process:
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


def render(sources, texts, extra_entries=()):
    closure = ImportClosure(sources)
    roots = FILE_ENTRIES | DATA_INPUTS | declared_inputs(closure) | set(extra_entries)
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


class OverlaySources:
    def __init__(self, base, overrides):
        self.base, self.overrides = base, overrides
        self.revision = base.revision
        self.paths = base.paths | overrides.keys()

    def read(self, path):
        return self.overrides[path] if path in self.overrides else self.base.read(path)


def d115_sources(base):
    stage = runpy.run_path(str(ROOT / 'scripts/stage-r3-v40-adapter-controllers.py'))
    pins = json.loads(stage['PINS'].read_bytes())
    for path, spec in pins['controllers'].items():
        stage['check_lf'](base.read(path), path, spec['baseSha256'])
    for path, digest in pins['sources'].items():
        stage['check_lf'](base.read(path), path, digest)
    return stage['candidate_sources']()


def semantic_t2_delivery(base, additions, *, release=False):
    """Render a closed delivery over the sealed D-115 variant."""
    variant = runpy.run_path(str(ROOT / 'scripts/semantic_t2_book_sources.py'))['variant']
    combined = release and b'def quota_pair_origin(' in additions['tools/semantic_provider_r3/semantic_t2.py']
    sources = OverlaySources(base, variant(d115_sources(base), release=release, combined=combined) | additions)
    entry = 'scripts/semantic-t2-r3-book.py'
    names = ('r3-operate.sh', 'r3-issue-v40.sh', 'r3-upgrade-v40.sh')
    texts = {name: (RUNBOOK_DIR / name).read_text(encoding='utf-8') for name in names}
    rendered = render(sources, texts, extra_entries=(entry,))
    paths = dict(FETCH.findall(rendered['r3-operate.sh']))
    manifest_raw = ''.join(f'{digest}  {path}\n' for path, digest in sorted(paths.items())).encode('ascii')
    delivery = {path: sources.read(path) for path in paths}
    delivery['SHA256SUMS'] = manifest_raw
    return delivery


def semantic_t2_books(base):
    """Render the published T2 books using the two historical Git blobs."""
    env = {**os.environ, 'GIT_NO_LAZY_FETCH': '1', 'GIT_NO_REPLACE_OBJECTS': '1'}
    additions = {
        path: subprocess.check_output(['git', 'cat-file', 'blob', blob], cwd=ROOT, env=env)
        for path, blob in HISTORICAL_T2.items()
    }
    delivery = semantic_t2_delivery(base, additions)
    template = (RUNBOOK_DIR / 'r3-semantic-t2.sh.in').read_text(encoding='utf-8')
    books = {}
    for sequence in (41, 42):
        for operation in ('issue', 'upgrade'):
            name = f'r3-{operation}-v{sequence}.sh'
            books[name] = (template.replace('@SOURCE_COMMIT@', base.revision)
                           .replace('@MANIFEST_SHA256@', sha256(delivery['SHA256SUMS']).hexdigest())
                           .replace('@SEQUENCE@', str(sequence)).replace('@OPERATION@', operation)).encode('utf-8')
    return books, delivery


def quota_books(base, origin=42):
    """Render the D-107 books and their closed delivery from reviewed LF blobs."""
    sources = OverlaySources(base, d115_sources(base))
    roots = {
        'scripts/semantic-provider-quota-r3-book.py',
        'scripts/semantic-provider-quota.py',
        'scripts/create-semantic-provider-d107-southbound.py',
        'scripts/prepare-semantic-provider-d107-rootfs-input.py',
        'scripts/issue-semantic-provider-acceptance-v51.py',
        'scripts/issue-semantic-provider-operation-authorization.py',
        'scripts/upgrade-semantic-provider-r3.py',
        'scripts/operate-semantic-provider-r3.py',
    }
    closure = ImportClosure(sources)
    paths = closure.close(roots | FILE_ENTRIES | DATA_INPUTS | declared_inputs(closure))
    shell = 'ops/vps/r3-quota-v40.sh'
    launchers = {shell, 'ops/vps/semantic-provider-quota-d107.sh',
                 'ops/vps/r3-issue-v40.sh', 'ops/vps/r3-upgrade-v40.sh'}
    files = manifest(sources, paths | launchers)
    delivery = {name: sources.read(name) for name in files}
    sums = ''.join(f'{digest}  {name}\n' for name, digest in files.items()).encode('ascii')
    delivery['SHA256SUMS'] = sums
    books = quota_wrappers(sources.read(shell), base.revision, sums, origin)
    return books, delivery


def quota_wrappers(shell, revision, sums, origin=42):
    template = shell.decode('utf-8')
    marker = 'set -euo pipefail\n'
    if template.count(marker) != 1:
        raise ValueError('D-107 book template drift')
    books = {}
    if type(origin) is not int or not 0 < origin <= 254:
        raise ValueError('D-107 pair outside chain')
    for sequence in (origin + 1, origin + 2):
        for operation in ('issue', 'upgrade'):
            body = template.replace(marker, marker +
                '# shellcheck disable=SC2034  # provenance pin read by the A2 installer\n'
                f'C={revision}\n'
                f'OUF_R3_QUOTA_MANIFEST_SHA256={sha256(sums).hexdigest()}\n'
                f'set -- {operation} {sequence} "$@"\n', 1)
            books[f'r3-{operation}-v{sequence}.sh'] = body.encode('utf-8')
    return books


def write_delivery(directory, delivery):
    directory.mkdir(mode=0o700)
    for name, raw in delivery.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", help="full reviewed source commit SHA")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--semantic-t2', action='store_true', help='render the historical Semantic T2 books')
    modes.add_argument('--quota', action='store_true', help='render the four D-107 books')
    parser.add_argument('--origin', type=int, default=42)
    parser.add_argument('--books', type=Path, help='new directory for the rendered books and pins')
    parser.add_argument('--delivery', type=Path, help='new directory for the controller closure')
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit) or args.commit == "0" * 40:
        parser.error("a nonzero 40-digit commit SHA is required")
    if (args.delivery or args.books) and not (args.semantic_t2 or args.quota):
        parser.error('--delivery and --books require a book mode')
    if args.quota:
        if not (args.books and args.delivery):
            parser.error('--quota requires --books and --delivery')
        books_dir, delivery_dir = args.books.resolve(), args.delivery.resolve()
        if (books_dir.is_relative_to(delivery_dir) or delivery_dir.is_relative_to(books_dir)
                or books_dir.exists() or delivery_dir.exists()):
            parser.error('book and delivery directories must be new and separate')
        with git_sources(args.commit) as sources:
            books, delivery = quota_books(sources, args.origin)
        pins = {}
        for name, raw in books.items():
            operation, sequence = re.fullmatch(r'r3-(issue|upgrade)-v([1-9][0-9]*)\.sh', name).groups()
            digest = sha256(raw).hexdigest()
            pins[f'{operation}-{sequence}'] = {'sourceCommit': args.commit, 'sha256': digest}
            print(f'{digest}  {name}')
        write_delivery(args.delivery, delivery)
        write_delivery(args.books, books | {f'r3-runbook-pins-v{args.origin+1}-v{args.origin+2}-quota.json':
            (json.dumps(pins, sort_keys=True, indent=2) + '\n').encode('ascii')})
        return
    if args.semantic_t2:
        with git_sources(args.commit) as sources:
            books, delivery = semantic_t2_books(sources)
        if args.delivery:
            write_delivery(args.delivery, delivery)
        directory = args.books or RUNBOOK_DIR
        if args.books:
            directory.mkdir(mode=0o700)
        pins = {}
        for name, raw in books.items():
            (directory / name).write_bytes(raw)
            digest = sha256(raw).hexdigest()
            role = re.fullmatch(r'r3-(issue|upgrade)-v(41|42)\.sh', name)
            pins[f'{role[1]}-{role[2]}'] = {'sourceCommit': args.commit, 'sha256': digest}
            print(f'{digest}  {name}')
        (directory / 'r3-runbook-pins-v41-v42.json').write_text(
            json.dumps(pins, sort_keys=True, indent=2) + '\n', encoding='ascii', newline='\n')
        return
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
