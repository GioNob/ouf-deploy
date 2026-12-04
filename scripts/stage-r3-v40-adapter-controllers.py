#!/usr/bin/env python3
"""Stage the pinned D-115 controllers in a new delivery directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / 'releases/provider-r3-v40-adapter-controllers.json'
PATCH = ROOT / 'patches/r3-v40-adapter-transition.patch'


def check_lf(raw, name, expected):
    if b'\r' in raw or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError(f'LF source SHA-256 mismatch for {name}')
    return raw


def pinned_blob(path, expected):
    return check_lf(path.read_bytes().replace(b'\r\n', b'\n'), path.name, expected)


def write_sources(root, sources):
    for path, raw in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


def candidate_sources():
    pins = json.loads(PINS.read_bytes())
    patch = pinned_blob(PATCH, pins['patchSha256'])
    # Apply only in scratch space, independently of the index and worktree.
    env = {key: value for key, value in os.environ.items()
           if key.upper() not in {'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_PREFIX'}}
    env['GIT_NO_LAZY_FETCH'] = '1'
    git = ['git', '--no-replace-objects', '-c', 'protocol.allow=never']
    baseline = [*git, '-c', f'safe.directory={ROOT.as_posix()}', '-C', str(ROOT), 'cat-file', 'blob']
    sources = {}
    for path, spec in pins['controllers'].items():
        raw = subprocess.check_output([*baseline, f"{pins['baselineCommit']}:{path}"], env=env)
        sources[path] = check_lf(raw, path, spec['baseSha256'])
    with tempfile.TemporaryDirectory(prefix='ouf-r3-d115-') as scratch:
        directory = Path(scratch)
        write_sources(directory, sources)
        subprocess.run([*git, '-c', 'apply.ignoreWhitespace=no',
                        'apply', '--no-index', '--whitespace=nowarn', '-'],
                       input=patch, cwd=directory, env=env, check=True, capture_output=True)
        sources = {path: pinned_blob(directory / path, spec['candidateSha256'])
                   for path, spec in pins['controllers'].items()}
    sources.update({path: pinned_blob(ROOT / path, digest) for path, digest in pins['sources'].items()})
    return sources


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='New directory for the D-115 source files')
    args = parser.parse_args(argv)
    try:
        sources = candidate_sources()
        args.output.mkdir()
        write_sources(args.output, sources)
    except subprocess.CalledProcessError as error:
        parser.exit(1, error.stderr.decode('utf-8', errors='replace'))
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
