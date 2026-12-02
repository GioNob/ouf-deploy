#!/usr/bin/env python3
"""Operator entry point for D-107 staging, ordinary publication and return."""

import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.semantic_provider_config.observation import RUNTIME_PINS
from tools.semantic_provider_r3.read_routes_v15 import ARGUMENTS as ROUTE_ARGUMENTS
from tools.semantic_provider_routes import publication as P, quota_migration as M, quota_release as Q
from tools.semantic_provider_routes import custody as C, quota_window as W
from tools.semantic_provider_routes.routes import canonical, require, sha


PREPARATION_ACTIONS = ('a2-plan', 'a2-stage', 'b1-plan', 'b1-stage')
MIGRATION_ACTIONS = ('plan', 'stage', *PREPARATION_ACTIONS, 'projection', 'activate', 'verify-return')


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='action', required=True)
    for name in (*MIGRATION_ACTIONS, 'read', 'apply', 'return', 'reconcile'):
        command = commands.add_parser(name, allow_abbrev=False)
        if name in MIGRATION_ACTIONS:
            command.add_argument('--window', required=True)
            command.add_argument('--window-sha256', required=True)
        if name in ('plan', 'stage', *PREPARATION_ACTIONS, 'activate', 'verify-return'):
            command.add_argument('--r3-version', type=int, required=True)
            command.add_argument('--adapter-cid', required=True)
            command.add_argument('--southbound-cid', required=True)
            for key in RUNTIME_PINS:
                command.add_argument('--' + key.replace('_', '-'), required=True)
        if name in ('plan', 'stage', 'apply'):
            command.add_argument('--profile', required=True)
            command.add_argument('--profile-sha256', required=True)
        if name in ('plan', 'stage'):
            command.add_argument('--routes-sha256', required=True)
        if name in ('stage', 'a2-stage', 'b1-stage'):
            command.add_argument('--plan-sha256', required=True)
        if name in PREPARATION_ACTIONS:
            command.add_argument('--inputs', required=True)
            command.add_argument('--inputs-sha256', required=True)
        if name in (*PREPARATION_ACTIONS, 'activate', 'verify-return', 'projection'):
            command.add_argument('--migration-sha256', required=True)
        if name in ('activate', 'verify-return'):
            command.add_argument('--acceptance-sha256', required=True)
        if name == 'projection':
            for key in (*ROUTE_ARGUMENTS, 'output'):
                command.add_argument('--' + key, required=True)
        if name in ('apply', 'return', 'reconcile'):
            command.add_argument('--release', required=True)
        if name in ('apply', 'return'):
            command.add_argument('--current-sha256', required=True)
        if name == 'return':
            command.add_argument('--from-release', required=True)
    args = parser.parse_args(argv)
    if any(not Q.HEX.fullmatch(value) for key, value in vars(args).items() if key.endswith('_sha256')):
        parser.error('expected SHA-256 bindings')
    return args


def private_projection(args):
    raw = canonical(M.project(args)) + b'\n'
    path = C.absolute(args.output)
    C.directory(path.parent, private=True)
    W.check(args)
    C.write_once(path, raw)
    return {'status': 'QUOTA_PROJECTION_WRITTEN', 'projectionSha256': sha(raw)}


def public_result(action, output):
    if action in ('plan', 'stage'):
        plan = output['plan']
        return {'status': output['status'], 'planSha256': output['planSha256'],
                'predecessorRoutesSha256': plan['predecessorRoutes']['sha256'],
                'candidateRoutesSha256': plan['candidateRoutes']['sha256'],
                'readerSha256': plan['readerSha256'], 'gatewayArtifactSha256': plan['gatewayArtifactSha256'],
                'initial': plan['initial'],
                'routes': [{key: row[key] for key in ('method', 'quota', 'readerSha256')}
                           for row in plan['routes']]}
    if action == 'verify-return':
        return {**output, 'routes': [{key: row[key] for key in ('method', 'quota')}
                                     for row in output['routes']]}
    return output


def main(argv=None):
    args = arguments(argv)
    try:
        require(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0
                and sys.flags.isolated and sys.dont_write_bytecode, 'ISOLATED_ROOT_REQUIRED')
        os.umask(0o077)
        if args.action in MIGRATION_ACTIONS:
            W.check(args)
        if args.action in ('plan', 'stage'):
            output = M.prepare(args)
        elif args.action in PREPARATION_ACTIONS:
            from tools.semantic_provider_routes import quota_b1
            output = quota_b1.execute(args)
        elif args.action == 'projection':
            output = private_projection(args)
        elif args.action == 'activate':
            output = M.activate(args)
        elif args.action == 'verify-return':
            output = M.verify_return(args)
        else:
            output = Q.execute(args.action, release=getattr(args, 'release', None),
                               expected=getattr(args, 'current_sha256', None),
                               profile_path=getattr(args, 'profile', None),
                               profile_sha=getattr(args, 'profile_sha256', None),
                               returned=getattr(args, 'from_release', None), readback=Q.mounted_readback)
        print(canonical(public_result(args.action, output)).decode(), flush=True)
        return 0
    except (Exception, KeyboardInterrupt) as error:
        print(canonical({'status': 'HELD', 'reason': P.public_error(error)}).decode(), flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
