#!/usr/bin/env python3
"""Freeze one Semantic T2 input index and invoke its sealed R3 controller."""

import argparse
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.semantic_provider_r3 import compose as C, install_common as I
from tools.semantic_provider_r3 import semantic_identity_v25 as S, semantic_t2 as T2
from tools.semantic_provider_r3.operate import error_fields


def binding(path, raw):
    return {'path': str(path), 'sha256': C.sha(raw)}


def options(**values):
    return [part for key, value in values.items() for part in ('--' + key.replace('_', '-'), str(value))]


def pinned(name, value):
    return options(**{name: value['path'], name + '_sha256': value['sha256']})


def freeze(args, site, directory, reader, index, base, settings):
    native = I.native_switch()
    fields = index['files']
    original = C.document(reader.bound(fields['semanticProfile']))
    door = C.document(reader.bound(fields['southbound/historicalTemplate']))
    docker = site['docker']
    commands = {'docker': {key: docker[key] for key in ('path', 'sha256')},
                'socket': docker['socket'].removeprefix('unix://'),
                **{name: {'path': door['commands'][name], 'sha256': door['commandHashes'][name]}
                   for name in ('ip', 'nsenter')}}
    current, = json.loads(S.semantic_command(commands['docker'], [
        '--host', docker['socket'], 'container', 'inspect', original['containerName']]))
    profile = {**original, 'image': current['Image'], 'configurationSha256': S.semantic_configuration(current)}
    observed, _ = S.semantic_observe(profile, commands)
    C.require(observed['containerId'] == current['Id'], T2.PEER)
    require_base = {'schema': 'ouf.semantic-provider-r3-semantic-t2.v1', 'sequence': args.sequence,
                    'base': base, 'originalProfile': original, 'originalCid': site['originalCid'],
                    'selectedCid': current['Id']}
    C.require((profile == original if args.sequence == 42 else profile['image'] != original['image'])
              and (site['originalCid'] == current['Id']) == (args.sequence == 42), T2.PEER)
    owner = C.document(reader.bound(fields['coordinator']))
    journal, _ = native.custody(owner['journalFile'], 0o600)
    I.coordinator_state(settings, {'coordinationJournal': journal, 'coordinator': reader.bound(fields['coordinator'])}, reader)
    wrapper, _ = native.custody(site['wrapper'], 0o755)
    state = {'issuedAt': int(time.time()), 'wrapperSha256': C.sha(wrapper), 'siteSha256': args.site_sha256}
    reader.verify()
    directory.mkdir(mode=0o700)
    changes = {}
    for name, value in (('semanticProfile', profile), (T2.INPUT, require_base), ('metadata', state)):
        raw = C.canonical(value)
        path = directory / (name + '.json')
        I.write_once(path, raw, {})
        changes[name] = binding(path, raw)
    changes.pop('metadata')
    changes['coordinationJournal'] = binding(owner['journalFile'], journal)
    I.write_once(directory / 'inputs.json', C.canonical({**index, 'files': {**fields, **changes}}), {})


def command(args):
    native = I.native_switch()
    reader = I.Reader()
    site = C.document(reader.read(args.site, args.site_sha256))
    C.require(site.keys() == {'schema', 'baseInputs', 'baseAuthorization', 'originalCid', 'authorityProfile',
                             'wrapper', 'docker', 'systemctl'}
              and site['schema'] == 'ouf.semantic-provider-r3-t2-book-site.v1', 'R3_SEMANTIC_T2_SITE_DRIFT')
    index = C.document(reader.bound(site['baseInputs']))
    C.require(index.keys() == {'schema', 'files', 'sources'}
              and index['schema'] == 'ouf.semantic-provider-r3-inputs.v1'
              and T2.INPUT not in index['files'] and T2.D115.INPUT in index['files']
              and C.input_set(index['files'], index['sources']), T2.DRIFT)
    raw_base = reader.bound(site['baseAuthorization'])
    base = C.A.validate(raw_base)
    settings = C.document(reader.bound(index['files']['settings']))
    install = Path(settings['installRoot'])
    C.require(base['sequence'] == 40 and raw_base == reader.read(str(install / 'authorization/40.json'),
                                                             C.sha(raw_base)), T2.DRIFT)
    home = I.V.absolute(os.environ['HOME'])
    I.V.private_directory(home)
    work = home / f'semantic-t2-{args.sequence}'
    if args.operation == 'issue' and args.mode == 'plan' and not os.path.lexists(work):
        freeze(args, site, work, reader, index, base, settings)
    I.V.private_directory(work)
    stored = C.document(native.custody(work / 'metadata.json', 0o600)[0])
    C.require(stored['siteSha256'] == args.site_sha256, 'R3_SEMANTIC_T2_SITE_DRIFT')
    path = work / 'inputs.json'
    raw = native.custody(path, 0o600)[0]
    common = [*pinned('inputs', binding(path, raw)),
              *options(install_root=install, issued_at=stored['issuedAt'], output_directory=work / args.operation),
              '--table-name', *(f"{r}={base['roles'][r]['tableName']}" for r in C.ROLES)]
    if args.operation == 'issue':
        authority = C.document(reader.bound(site['authorityProfile']))
        specific = ['--supersede', *pinned('authority_profile', site['authorityProfile']),
                    *(part for value in authority['keyBindings'].values()
                      for part in options(private_key_path=value['path']))]
        entry = 'issue-semantic-provider-operation-authorization.py'
    else:
        docker = site['docker']
        owner = C.document(reader.bound(index['files']['coordinator']))
        specific = [*options(wrapper=site['wrapper'], current_wrapper_sha256=stored['wrapperSha256'],
                             lock=owner['commonLockFile'], docker_socket=docker['socket']),
                    *pinned('docker', docker), *pinned('systemctl', site['systemctl'])]
        entry = 'upgrade-semantic-provider-r3.py'
    mode = ['--plan'] if args.mode == 'plan' else ['--apply', '--plan-sha256', args.digest]
    return [sys.executable, '-I', '-B', str(ROOT / 'scripts' / entry), *mode, *common, *specific]


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--site', required=True)
    parser.add_argument('--site-sha256', required=True)
    parser.add_argument('sequence', type=int, choices=(41, 42))
    parser.add_argument('operation', choices=('issue', 'upgrade'))
    parser.add_argument('mode', choices=('plan', 'apply'))
    parser.add_argument('digest', nargs='?')
    args = parser.parse_args()
    try:
        C.require(sys.flags.isolated and sys.flags.dont_write_bytecode and os.geteuid() == os.getegid() == 0
                  and (args.mode == 'plan' and args.digest is None or
                       args.mode == 'apply' and T2.D115.hashed(args.digest)), 'R3_SEMANTIC_T2_BOOK_ARGUMENTS')
        os.umask(0o077)
        argv = command(args)
        os.execv(argv[0], argv)
    except Exception as error:
        print(C.canonical({'status': 'HELD', **error_fields(error)}).decode('ascii'), flush=True)
        return 1


if __name__ == '__main__':
    sys.exit(main())
