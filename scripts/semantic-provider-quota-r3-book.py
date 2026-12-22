#!/usr/bin/env python3
"""Dispatch a governed D-107 R3 book inside its verified delivery."""

from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.semantic_provider_routes import publication as P, quota_migration as Q, routes as R


def load_controller(operation):
    script = {'issue': 'issue-semantic-provider-operation-authorization.py',
              'upgrade': 'upgrade-semantic-provider-r3.py'}[operation]
    spec = spec_from_file_location('_d107_r3_book', ROOT / 'scripts' / script)
    entry = module_from_spec(spec)
    spec.loader.exec_module(entry)
    if operation == 'issue':
        return entry, entry.arguments
    from tools.semantic_provider_r3.upgrade import arguments
    return entry, arguments


def main(argv):
    try:
        operation, sequence, *options = argv
        R.require(sys.flags.isolated and sys.flags.dont_write_bytecode
                  and os.geteuid() == os.getegid() == 0
                  and operation in {'issue', 'upgrade'} and sequence.isascii() and sequence.isdecimal() and str(int(sequence)) == sequence,
                  'QUOTA_BOOK_ARGUMENTS_INVALID')
        entry, parse = load_controller(operation)
        if operation == 'issue' and '--supersede' not in options:
            options = ['--supersede', *options]
        Q.check_book(parse(options), int(sequence))
    except (Exception, KeyboardInterrupt) as error:
        print(R.canonical({'status': 'HELD', 'reason': P.public_error(error)}).decode(), flush=True)
        return 1
    return entry.main(options)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
