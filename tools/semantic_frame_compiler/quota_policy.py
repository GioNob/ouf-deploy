"""Compile the existing file-bind frame plus the two dedicated D-107 binds."""

from copy import deepcopy

from .compile_creation_frame_policy import compile_policy, require


D107_ROOT = '/etc/ouf/deploy-snapshots/semantic-provider-quota-d107'
D107_DIRECTORY_BINDS = {
    '/run/ouf-semantic-provider/quota': (D107_ROOT + '/data', True),
    '/run/ouf-semantic-provider/quota-state': (D107_ROOT + '/state', False),
}
BIND = {'source', 'target', 'readOnly'}
DIRECTORY = {'kind': 'directory', 'uid': 0, 'gid': 0, 'mode': 0o755}


def directory_sources(sources):
    return [source for source in sources if source.get('kind') == 'directory']


def compile_quota_policy(template, launch, context):
    directories = directory_sources(launch['sources'])
    require(len(directories) == 2 and len(launch['sources']) <= 32
            and {row['target']: (row['source'], row['readOnly']) for row in directories} == D107_DIRECTORY_BINDS
            and all(type(row['readOnly']) is bool and {k: v for k, v in row.items() if k not in BIND} == DIRECTORY
                    for row in directories), 'D107_DIRECTORY_BINDS_REQUIRED')
    require(sum(row['source'] == D107_ROOT + '/candidate-apisix.yaml' and
                row['target'] == '/run/ouf-semantic-provider/historical-apisix.yaml' for row in launch['sources']) == 1,
            'D107_ROUTES_BIND_REQUIRED')
    mounts = template['expectedOci']['mounts']
    declared = launch['manifest']['mounts']
    targets = set(D107_DIRECTORY_BINDS)
    for row in directories:
        target = row['target']
        declaration, = (item for item in declared if item['target'] == target)
        require(declaration == {key: row[key] for key in BIND} and type(declaration['readOnly']) is bool
                and sum(item['target'] == target for item in launch['sources']) == 1, 'D107_DIRECTORY_BINDS_REQUIRED')
        mount, = (item for item in mounts if item['destination'] == target)
        options = set(mount['options'])
        require(set(mount) == {'source', 'destination', 'type', 'options'}
                and mount['source'] == row['source'] and mount['type'] == 'bind'
                and len(options) == len(mount['options']) and {'rbind', 'rprivate'} <= options
                and options <= {'rbind', 'rprivate', 'nosuid', 'nodev', 'noexec', 'ro', 'rro', 'rw'}
                and bool(options & {'ro', 'rro'}) is row['readOnly']
                and (not row['readOnly'] or 'rw' not in options), 'SOURCE_MOUNT_DRIFT')
    # Use the existing compiler for every prior field and bind, then restore
    # the explicitly validated directory slots in the template's OCI order.
    retained_template = template | {'expectedOci': template['expectedOci'] | {
        'mounts': [row for row in mounts if row['destination'] not in targets]}}
    retained_launch = launch | {'sources': [row for row in launch['sources'] if row not in directories],
        'manifest': launch['manifest'] | {'mounts': [row for row in declared if row['target'] not in targets]}}
    policy = compile_policy(retained_template, retained_launch, context)
    files = iter(policy['expectedOci']['mounts'])
    policy['expectedOci']['mounts'] = [deepcopy(row) if row['destination'] in targets else next(files) for row in mounts]
    return policy | {'manifest': deepcopy(launch['manifest']), 'sources': deepcopy(launch['sources'])}
