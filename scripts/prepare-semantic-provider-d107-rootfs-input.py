#!/usr/bin/env python3
"""Produce the D-042 input for the staged D-107 southbound and retained adapter.

Use the plan/apply and input flags from prepare-semantic-provider-b1-rootfs-v3.py,
with the predecessor's result and the new A2 successors, policy and OCI files.
Supply the returned result binding as --previous-result to v3.
"""

import argparse
import importlib.util
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from tools.semantic_b1_acceptance import acceptance as A
from tools.semantic_provider_routes import custody as C, publication as P, quota_b1 as B
from tools.semantic_provider_routes import quota_migration as M, quota_release as Q, quota_window as W
from tools.semantic_provider_routes import routes as R

_spec = importlib.util.spec_from_file_location('d042_rootfs', HERE / 'prepare-semantic-provider-b1-rootfs-v3.py')
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--window', type=D.V1.absolute, required=True)
    for field in ('window', 'migration'):
        parser.add_argument('--' + field + '-sha256', type=D.V1.matching('[0-9a-f]{64}'), required=True)
    extra, rest = parser.parse_known_args(argv)
    return SimpleNamespace(**vars(D.arguments(rest)), **vars(extra))


def stage_bindings(args, migration, inputs):
    folder = Q.ROOT / 'a2'
    successors = P.binding(args.a_successors, args.a_successors_sha256)
    R.require(args.a_successors == folder / 'successors.json', 'QUOTA_ROOTFS_A2_DRIFT')
    wrapper = R.decode(C.read(folder / 'manifest.json'))
    manifest = wrapper['manifest']
    R.require(wrapper['planSha256'] == R.sha(R.canonical(manifest))
              and R.decode(C.read(folder / 'result.json')) == wrapper | {
                  'status': 'SEMANTIC_PROVIDER_PREPARATION_A_STAGED', 'replayAllowed': False}
              and manifest['directory'] == {'path': str(folder)}
              and manifest['schema'] == 'ouf.semantic-provider-preparation-a.manifest.v1', 'QUOTA_ROOTFS_A2_DRIFT')
    artifacts = {row['path']: row for row in manifest['filesCreated']}
    R.require(artifacts[successors['path']] == successors
              and D.binding_document(successors, inputs) == manifest['successors'], 'QUOTA_ROOTFS_A2_DRIFT')
    for role, name in (('adapter', 'adapter-oci.json'), ('southbound', 'southbound-oci.json')):
        oci = P.binding(getattr(args, role + '_oci_config'), getattr(args, role + '_oci_config_sha256'))
        R.require(oci == artifacts[str(folder / name)], 'QUOTA_ROOTFS_A2_DRIFT')
    south = P.binding(args.southbound_frame_policy, args.southbound_frame_policy_sha256)
    R.require(south == artifacts[str(folder / 'southbound-policy.json')], 'QUOTA_ROOTFS_A2_DRIFT')
    binding = manifest['previousAcceptance']
    R.require(binding['sha256'] == migration['predecessorAcceptanceSha256'], 'QUOTA_ACCEPTANCE_DRIFT')
    accepted = A.decode_manifest(C.read(binding['path'], binding['sha256']))
    R.require(manifest['previousPreparation'] == accepted['preparationA'], 'QUOTA_ROOTFS_A2_DRIFT')
    candidate = D.binding_document(artifacts[str(folder / 'candidate.json')], inputs)
    R.require(candidate == manifest['successors']['lineage'] and candidate['schema'] == B.CANDIDATE_SCHEMA
              and candidate['status'] == B.CANDIDATE_STATUS and candidate['migrationSha256'] == args.migration_sha256,
              'QUOTA_ROOTFS_A2_DRIFT')
    return successors, manifest['successors']['containers'], accepted, candidate


def observe(args, docker, migration, output):
    R.require(not os.path.lexists(output), 'QUOTA_ROOTFS_INPUT_ALREADY_PREPARED')
    inputs = {}
    old = D.bound(args.previous_result, args.previous_result_sha256, inputs)
    engine, prior = old['engine'], migration['predecessor']['cids']
    R.require(old['schema'] == D.SCHEMA and old['status'] == D.PREPARED
              and old['sourceManifestSha256'] == args.source_manifest_sha256
              and set(old['roles']) == set(D.ROLES), 'PREVIOUS_ROOTFS_RESULT_REQUIRED')
    args.docker_root = D.V1.absolute(engine['dockerRoot'])
    args.docker_socket = engine['dockerSocket']
    R.require(args.docker_socket.startswith('unix:///'), 'LOCAL_DOCKER_SOCKET_REQUIRED')
    D.V1.absolute(args.docker_socket[len('unix://'):])
    docker.socket = args.docker_socket
    info = D.decode(docker.read('info', '--format', '{{json .}}'))
    version = D.decode(docker.read('version', '--format', '{{json .Server}}'))
    R.require(info['DockerRootDir'] == str(args.docker_root)
              and info['Driver'] == engine['storageDriver'] == 'overlayfs'
              and info['ServerVersion'] == version['Version'] == engine['version'] == '29.8.1'
              and version['GitCommit'] == engine['serverGitCommit'] == D.V1.SUPPORTED_INIT_COMMIT[:7]
              and engine['commit'] == D.V1.SUPPORTED_INIT_COMMIT, 'ENGINE_BINDING_DRIFT')
    binaries = {}
    for name in ('docker', 'mount', 'umount'):
        path, digest = getattr(args, name), getattr(args, name + '_sha256')
        D.program(path, digest)
        binaries[name] = P.binding(path, digest)
    views = [getattr(args, role + '_' + kind + '_view') for role in D.ROLES for kind in ('image', 'container')]
    offline = [D.V1.absolute(old['roles'][role]['offlineDockerReceipt']['path']).parent for role in D.ROLES]
    protected = [args.source, args.previous_result.parent, args.docker_root, Q.ROOT, *offline]
    R.require(len(set(views)) == 4 and all(not any(view == p or p in view.parents or view in p.parents
              for p in protected + [other for other in views if other != view]) for view in views), 'VIEW_PATH_OVERLAP_DENIED')
    for view in views:
        D.empty_mountpoint(view)
    successors, rows, accepted, candidate = stage_bindings(args, migration, inputs)
    R.require(old['aSuccessors'] == accepted['preparationA']['files']['successors'], 'QUOTA_ROOTFS_PREDECESSOR_DRIFT')
    states = docker.states()
    for cid in prior.values():
        D.stopped(states[cid])
    retained = accepted['roles']['adapter']
    R.require(len(rows) == 2 and rows[0]['containerId'] == retained['containerId'] == prior['adapter']
              and rows[1]['containerId'] == candidate['newCid'] and candidate['newCid'] not in prior.values()
              and candidate['predecessorCid'] == prior['southbound'], 'QUOTA_ROOTFS_A2_DRIFT')
    working = {'engine': engine, 'roles': {}}
    baselines = {}
    for role, row in zip(D.ROLES, rows):
        historical, accepted_role = old['roles'][role], accepted['roles'][role]
        cid, image = row['containerId'], row['image']
        R.require(C.CID.fullmatch(cid) and historical['containerId'] == accepted_role['containerId'] == prior[role]
                  and historical['imageId'] == accepted_role['imageId'] == image
                  and {key: historical[key] for key in accepted_role['rootfs']} == accepted_role['rootfs'],
                  'QUOTA_ROOTFS_PREDECESSOR_DRIFT')
        for key, value in {'container_id': cid, 'image_id': image, 'archive': None,
                           'archive_sha256': None, 'config_digest': None}.items():
            setattr(args, role + '_' + key, value)
        working['roles'][role] = historical | {'containerId': cid}
        baselines[role] = docker.selected(D.V1.spec(args, role))
        R.require({key: baselines[role]['State'][key] for key in D.V1.LIFECYCLE} == states[cid]
                  and baselines[role]['Name'] == row['name'], 'QUOTA_ROOTFS_CANDIDATE_DRIFT')
    adapter_policy = P.binding(args.adapter_frame_policy, args.adapter_frame_policy_sha256)
    R.require(adapter_policy == retained['recipe']['policy'], 'QUOTA_ADAPTER_NOT_RETAINED')
    transaction = accepted['creation']['roles']['adapter']['transactionRef']
    R.require(rows[0]['transaction'] == transaction, 'QUOTA_ADAPTER_NOT_RETAINED')
    B.retained_adapter(baselines['adapter'], retained, D.binding_document(adapter_policy, inputs), transaction)
    policy = D.bound(args.southbound_frame_policy, args.southbound_frame_policy_sha256, inputs)
    M.signed_mounts(policy, migration)
    R.require(B.observe_candidate(baselines['southbound'], policy, accepted['roles']['southbound'],
                                  candidate['newCid'], args.migration_sha256) == candidate
              and rows[1]['transaction'] == candidate['newTransaction'], 'QUOTA_ROOTFS_CANDIDATE_DRIFT')

    sealer = D.load_sealer(args.source, args.source_manifest_sha256)
    try:
        comparisons = {role: D.compare_role(args, docker, role, working, inputs, baselines, sealer)
                       for role in D.ROLES}
    finally:
        R.require(docker.states() == states, 'EXISTING_CONTAINER_STATES_CHANGED')
        for role in D.ROLES:
            D.V1.unchanged_candidate(docker, D.V1.spec(args, role), baselines[role])
    comparison = comparisons['adapter']
    R.require(comparison['currentSeal'] == working['roles']['adapter']['effectiveSeal']
              and comparison['expectedSeal'] == comparison['currentSeal'], 'QUOTA_ADAPTER_ROOTFS_DRIFT')
    for path, digest in inputs.items():
        R.require(R.sha(D.private(Path(path))) == digest, 'INPUT_CHANGED_DURING_OBSERVATION')
    D.load_sealer(args.source, args.source_manifest_sha256)
    return {'aSuccessors': successors, 'engine': engine, 'roles': working['roles'], 'comparisons': comparisons,
            'predecessorResult': P.binding(args.previous_result, args.previous_result_sha256),
            'binaries': binaries, 'source': str(args.source), 'views': [str(view) for view in views],
            'inputs': inputs, 'sourceManifestSha256': args.source_manifest_sha256,
            'migrationSha256': args.migration_sha256, 'containerStatesSha256': R.sha(R.canonical(states)),
            'output': str(output), 'window': migration['window']}


def execute(args, docker):
    W.check(args)
    migration = M.staged_plan(args.migration_sha256)
    R.require(migration['window'] == P.binding(args.window, args.window_sha256), 'QUOTA_WINDOW_STAGING_DRIFT')
    prior = migration['predecessor']
    r3 = prior['r3']
    pins = SimpleNamespace(r3_version=r3['version'], r3_wrapper_sha256=r3['wrapperSha256'],
                           r3_runtime_sha256=r3['runtimeSha256'], r3_configuration_sha256=r3['configurationSha256'],
                           r3_head_sha256=r3['authorization']['sha256'])
    output = Q.ROOT / 'rootfs-input'
    with M.O.fenced(prior['cids']), C.locked(Q.ROOT / 'lock'):
        C.directory(Q.ROOT, private=True)
        R.require(M.O.observe_r3(pins, cids=prior['cids']) == r3, 'QUOTA_ROOTFS_HEAD_DRIFT')
        # Stopped export checks the config's ancestors before the output exists.
        with TemporaryDirectory(prefix='docker-config.', dir=Q.ROOT) as config_dir:
            docker.config = Path(config_dir) / 'config'
            plan = observe(args, docker, migration, output)
        digest = R.sha(R.canonical(plan))
        if args.plan:
            return {'status': 'QUOTA_ROOTFS_INPUT_PLANNED', 'planSha256': digest}
        R.require(digest == args.plan_sha256, 'QUOTA_ROOTFS_INPUT_PLAN_DRIFT')
        W.check(args)
        output.mkdir(mode=0o700)
        C.sync_dir(output.parent)
        roles = plan['roles']
        for role, comparison in plan['comparisons'].items():
            # Record what was measured before D-042. V3 plans the correction independently.
            path = output / (role + '-comparison.json')
            raw = R.canonical(comparison) + b'\n'
            C.write_once(path, raw)
            roles[role] |= {'comparison': P.binding(path, R.sha(raw)),
                            'effectiveSeal': D.V1.effective_seal(comparison['currentSeal'])}
        path = output / 'result.json'
        result = {key: plan[key] for key in ('aSuccessors', 'engine', 'sourceManifestSha256', 'migrationSha256',
                                            'window', 'predecessorResult')}
        result |= {'schema': D.SCHEMA, 'status': D.PREPARED, 'planSha256': digest, 'roles': roles,
                   'containerLifecycleOperations': 0, 'dockerStartRequests': 0, 'stoppedContainerExports': 2,
                   'startAuthorized': False, 'acceptanceGranted': False, 'doNotRerunApply': True}
        raw = R.canonical(result) + b'\n'
        C.write_once(path, raw)
        return {'status': D.PREPARED, 'planSha256': digest, 'result': P.binding(path, R.sha(raw))}


def main(argv=None):
    args = arguments(argv)
    try:
        R.require(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0
                  and sys.flags.isolated and sys.dont_write_bytecode, 'ISOLATED_ROOT_REQUIRED')
        os.umask(0o077)
        args.docker_socket = None  # Populated from the verified engine before any Docker read.
        args.output_root, args.output_name = Q.ROOT, 'rootfs-input'
        docker = D.Docker(args)
        print(R.canonical(execute(args, docker)).decode(), flush=True)
        return 0
    except (Exception, KeyboardInterrupt) as error:
        print(R.canonical({'status': 'HELD', 'reason': P.public_error(error)}).decode(), flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
