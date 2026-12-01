#!/usr/bin/env python3
"""Create one stopped D-107 southbound from a reviewed plan."""

import argparse
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.semantic_b1_acceptance.acceptance import AcceptanceDenied
from tools.semantic_provider_routes import custody as C, publication as P, quota_create as D, routes as R


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--apply', action='store_true')
    for field in ('window', 'window-sha256', 'migration-sha256', 'acceptance', 'acceptance-sha256',
                  'name', 'transaction', 'docker', 'docker-sha256', 'docker-socket', 'output-directory'):
        parser.add_argument('--' + field, required=True)
    parser.add_argument('--plan-sha256')
    args = parser.parse_args(argv)
    if args.apply != (args.plan_sha256 is not None):
        parser.error('--plan-sha256 is required with --apply and excluded with --plan')
    for field in ('window_sha256', 'migration_sha256', 'acceptance_sha256', 'docker_sha256', 'plan_sha256'):
        value = getattr(args, field)
        if value is not None and not re.fullmatch(r'[0-9a-f]{64}', value):
            parser.error('--' + field.replace('_', '-') + ' requires a lowercase SHA-256 digest')
    return args


def main(argv=None):
    args = arguments(argv)
    try:
        R.require(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0
                  and sys.flags.isolated and sys.dont_write_bytecode, 'ISOLATED_ROOT_REQUIRED')
        os.umask(0o077)
        for field in ('window', 'acceptance', 'docker', 'output_directory'):
            setattr(args, field, C.absolute(getattr(args, field)))
        R.require(args.docker_socket.startswith('unix:///'), 'D107_CREATE_LOCAL_SOCKET_REQUIRED')
        result = D.execute(args)
    except (Exception, KeyboardInterrupt) as error:
        reason = error.args[0] if isinstance(error, (D.CandidateHeld, AcceptanceDenied)) else P.public_error(error)
        result = {'status': 'HELD', 'reason': reason}
        if isinstance(error, D.CandidateHeld):
            result['newCid'] = error.cid
        print(R.canonical(result).decode(), flush=True)
        return 1
    print(R.canonical(result).decode(), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
