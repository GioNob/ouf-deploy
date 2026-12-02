"""Governed, stopped-provider R3 upgrade; no signing or container mutations."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import sys

from tools.semantic_provider_r3 import install_common as I

A, C, V = I.A, I.C, I.V
require, canonical, sha = I.require, I.canonical, I.sha
SCHEMA = "ouf.semantic-provider-r3-upgrade.v1"
STOPPED = "R3_UPGRADE_REQUIRES_STOPPED_PROVIDER"
STOP_EPOCH = "R3_STOP_RECEIPT_EPOCH_CHANGED"


def version_root(root, version):
    require(type(version) is int and version >= 1, "R3_VERSION_REQUIRED")
    return root if version == 1 else root / "versions" / str(version)


def terminal_epoch(row):
    require(row is not None, STOP_EPOCH)
    return {key: row[key] for key in ("epoch", "state", "bootId", "failure")}


def stopped_provider(runtime, cfg, args, *, expected_epochs=None):
    """Use the installed epoch reader, including all retained historical journals."""
    S = I.native_switch()
    _, epochs = runtime.operation_modules(cfg)
    observations = {}
    if expected_epochs is not None:
        require(expected_epochs.keys() == cfg["candidates"].keys(), STOP_EPOCH)
    for cid in sorted(cfg["candidates"]):
        base = Path(cfg["registryRoot"]) / cid
        V.private_directory(base)
        V.private_directory(base / "epochs")
        current = epochs.current(cfg["registryRoot"], cid)
        require(current is None or current["state"] in epochs.TERMINAL, STOPPED)
        history = {}
        for folder in sorted((base / "epochs").iterdir()):
            require(re.fullmatch(r"[1-9][0-9]{0,9}", folder.name) is not None, STOPPED)
            V.private_directory(folder)
            raw = S.custody(folder / "adapter.json", 0o600)[0]
            row = epochs.validate_journal(raw, cid, int(folder.name))
            require(row["state"] in epochs.TERMINAL, STOPPED)
            history[folder.name] = sha(raw)
        require(current is not None or not history, STOPPED)
        if expected_epochs is not None:
            require(terminal_epoch(current) == expected_epochs[cid] and str(current["epoch"]) in history, STOP_EPOCH)
        # Only Docker State is read; no Config/NetworkSettings comparison and no
        # lifecycle request. Previously started, now exited CIDs are admissible.
        frame = V.docker_inspect(args.docker, args.docker_sha256, args.docker_socket, cid)
        state = frame.get("State") or {}
        require(state.get("Status") in {"created", "exited", "dead"}
                and state.get("Running") is False and type(state.get("Pid")) is int
                and state["Pid"] == 0, STOPPED)
        observations[cid] = {"current": current, "journalHashes": history,
                             "dockerState": {k: state[k] for k in ("Status", "Running", "Pid")}}
    return observations


def read_inputs(args):
    reader = I.Reader()
    index = C.document(reader.read(args.inputs, args.inputs_sha256))
    require(set(index) == {"schema", "files", "sources"}
            and index["schema"] == "ouf.semantic-provider-r3-inputs.v1"
            and C.input_set(index["files"], index["sources"]),
            "R3_EXACT_INPUT_MANIFEST_REQUIRED")
    files = {k: reader.bound(v) for k, v in index["files"].items()}
    sources = {k: reader.bound(v) for k, v in index["sources"].items()}
    settings = C.document(files["settings"])
    tables = {}
    for item in args.table_name:
        role, sep, name = item.partition("=")
        require(sep and role in A.ROLES and role not in tables, "R3_EXACT_TABLE_ARGUMENTS_REQUIRED")
        tables[role] = name
    settings.update(installRoot=args.install_root, issuedAt=args.issued_at, tableNames=tables)
    files["settings"] = canonical(settings)
    return reader, files, sources, settings


def installed_runtime(root, code_root, payload):
    """Authenticate configuration BEFORE executing its runtime source bytes."""
    S = I.native_switch()
    V.private_directory(code_root)
    raw = S.custody(code_root / "runtime-configuration.json", 0o600)[0]
    require(sha(raw) == payload["runtimeConfigurationSha256"], "R3_INSTALLED_CONFIGURATION_DRIFT")
    cfg = C.document(raw)
    path = code_root / "source" / C.RUNTIME
    runtime = I.compiled(S.custody(path, 0o600)[0], path, "r3_upgrade_previous_runtime", cfg["sourceHash"])
    loaded, loaded_raw = runtime.load_configuration(code_root / "runtime-configuration.json")
    runtime.verify_files(loaded)
    require(loaded_raw == raw and loaded == cfg and cfg["registryRoot"] == str(root / "registry")
            and cfg["operation"]["authorizationRoot"] == str(root / "authorization"), "R3_INSTALLED_ROOT_DRIFT")
    return runtime, cfg, raw


def verify_lease_generation(head, owner_raw, coordinator):
    """Verify the successor and selected boot generation as one binding."""
    from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
    from tools.semantic_lease_kernel_migration import transition_g3 as transition

    owner = C.document(owner_raw)
    generation = transition.generation(owner)
    signed_generation = A.lease_generation(head['authorization']['lease'])
    if generation != 3 and signed_generation != 3 and 'bootPointer' not in coordinator:
        return
    transition.check_head(head, sha(owner_raw), owner)
    code = 'R3_UPGRADE_LEASE_GENERATION_MISMATCH'
    require(coordinator['ownerConfiguration']['sha256'] == sha(owner_raw)
            and 'bootPointer' in coordinator, code)
    _, receipt = boot.sealed_receipt(coordinator['bootPointer'])
    require(type(receipt['generation']) is int and receipt['generation'] == generation
            and receipt['configurationHash'] == sha(owner_raw), code)
    if generation != 3:
        return
    profile = C.document(boot.private(receipt['bootProfile']['path'], receipt['bootProfile']['sha256']))
    binding = {'path': profile['coordinatedConfiguration'], 'sha256': profile['coordinatedConfigurationHash']}
    require(coordinator['ownerConfiguration'] == binding, code)
    configured = C.document(boot.private(profile['bootConfiguration'], profile['bootConfigurationHash']))
    require(configured['head'] == head['sha256']
            and configured['expectedFootprint'] == head['authorization']['lease']['footprint']
            and configured['projection'] == head['authorization']['lease']['projection'], code)


def quota_pair(receipt, previous, selected, version):
    """Permit one southbound replacement and its immediate D-080 return."""
    plan = receipt['plan']
    prior = plan['predecessor']['cids']
    start = plan['predecessor']['r3']
    current = {role: row['containerId'] for role, row in previous['roles'].items()}
    require(current['adapter'] == selected['adapter'] == prior['adapter'] and current != selected,
            'R3_D107_CANDIDATES_DRIFT')
    if current == prior:
        require(version == start['version'] + 1 and sha(canonical(previous)) == start['authorization']['sha256'],
                'R3_D107_PREDECESSOR_DRIFT')
        return 'forward'
    require(selected == prior and version == start['version'] + 2
            and previous['supersedes'] == start['authorization']['sha256'], 'R3_D107_RETURN_DRIFT')
    return 'return'


def quota_transition(args, files, receipt, previous, cfg, version):
    from tools.semantic_provider_routes import quota_migration as Q, quota_window as W

    W.check(args)
    selected = {row['role']: cid for cid, row in cfg['candidates'].items()}
    mode = quota_pair(receipt, previous, selected, version)
    policy = C.document(files['southbound/policy'])
    if mode == 'forward':
        from tools.semantic_b1_acceptance.acceptance import decode_manifest
        from tools.semantic_provider_routes.quota_b1 import accepted_candidate
        accepted_candidate(decode_manifest(files['acceptance']), sha(files[C.QUOTA_INPUT]))
    frame = V.docker_inspect(args.docker, args.docker_sha256, args.docker_socket, selected['southbound'])
    Q.live_mounts(frame, policy)
    require(frame['Id'] == selected['southbound']
            and (mode == 'return' or frame['State']['Status'] == 'created'), 'R3_D107_FRAME_DRIFT')
    return mode, selected['southbound']


def observe(args, *, published=False, unit_switched=False, switched=False):
    S = I.native_switch()
    root = V.absolute(args.install_root)
    V.private_directory(root)
    V.private_directory(root / "authorization")
    I.output_directory(args.output_directory, root, S, absent=not published)
    reader, files, sources, settings = read_inputs(args)
    require('leaseTransitionPlan' not in files, 'R3_LEASE_TRANSITION_OPTION_REQUIRED')
    receipt = None
    if C.QUOTA_INPUT in files:
        from tools.semantic_provider_routes import quota_migration as Q
        try:
            receipt = Q.check_staged_window(args, files[C.QUOTA_INPUT])
        except Q.R.Held as error:
            raise A.OperationDenied(str(error)) from None
    _, head = I.authorization(settings, sources, root)
    require(head["decision"] == "OPERATE" and head["sequence"] >= 2, "R3_UPGRADE_SUCCESSOR_OPERATE_REQUIRED")
    version = head["sequence"]
    composition = C.composition_version(version, head["authorization"])
    require(C.composition_version(version, settings) == composition, "R3_AUTHORIZATION_PAYLOAD_MISMATCH")
    if composition >= 25:
        from .semantic_identity_v25 import semantic_kernel
        semantic_kernel()
    old_root, new_root = version_root(root, version - 1), version_root(root, version)
    if os.path.lexists(root / "versions"):
        V.private_directory(root / "versions")
    previous_raw = S.custody(root / "authorization" / f"{version-1}.json", 0o600)[0]
    previous = A.validate(previous_raw)
    require(previous["sequence"] == version - 1 and previous["decision"] == "OPERATE"
            and head["authorization"]["supersedes"] == sha(previous_raw), "R3_UPGRADE_PREVIOUS_AUTHORIZATION_DRIFT")
    composed = C.compose({"files": files, "sources": sources}, version=version,
                         sequence=version, supersedes=sha(previous_raw))
    raw = S.custody(root / "authorization" / f"{version}.json", 0o600)[0]
    auth = I.payload_match(composed, head, raw)
    runtime, old_cfg, _ = installed_runtime(root, old_root, previous)
    cfg = C.document(composed["documents"][f"versions/{version}/runtime-configuration.json"])
    stopped = stopped_provider(runtime, old_cfg, args)
    added = None
    locks = set(stopped)
    if cfg['candidates'] != old_cfg['candidates']:
        require(receipt is not None, 'R3_UPGRADE_CANDIDATES_DRIFT')
        mode, incoming = quota_transition(args, files, receipt, previous, cfg, version)
        if mode == 'forward':
            added = root / 'registry' / incoming
            if published:
                I.no_epochs(root, [incoming])
            else:
                require(not os.path.lexists(added), 'R3_D107_REGISTRY_ALREADY_EXISTS')
        else:
            retained = dict(old_cfg, candidates={incoming: cfg['candidates'][incoming]})
            stopped.update(stopped_provider(runtime, retained, args))
            locks.add(incoming)
    coordinator = I.coordinator_state(settings, files, reader)
    old_sup = C.document(runtime.bound_bytes(old_cfg["leaseQuiesce"]["configuration"]))
    new_sup = C.document(composed["documents"][f"versions/{version}/supervisor/configuration.json"])
    verify_lease_generation(head, files['coordinator'], new_sup['coordinator'])
    shared_state(version, old_sup, new_sup, files, previous)
    old_wrapper = I.wrapper_bytes(old_cfg["pythonPath"], old_root)
    proposed = I.wrapper_bytes(cfg["pythonPath"], new_root)
    require(sha(old_wrapper) == args.current_wrapper_sha256, "R3_CURRENT_WRAPPER_BINDING_DRIFT")
    wrapper, wrapper_identity = S.custody(args.wrapper, 0o755)
    require(wrapper == (proposed if switched else old_wrapper), "R3_WRAPPER_DRIFT")
    old_unit = I.unit_bytes(root, old_cfg, old_sup, old_root)
    unit = I.unit_bytes(root, cfg, new_sup, new_root)
    unit_raw, unit_identity = S.custody(I.UNIT_PATH, 0o600)
    require(unit_raw == (unit if unit_switched else old_unit), "R3_UNIT_DRIFT")
    properties = I.systemctl(args, "show", I.UNIT, "--property=FragmentPath",
                            "--property=NeedDaemonReload", "--property=DropInPaths", "--property=LoadState")
    rows = dict(line.split("=", 1) for line in properties.decode("ascii").splitlines())
    require(rows.get("FragmentPath") == str(I.UNIT_PATH) and rows.get("NeedDaemonReload") == "no"
            and rows.get("DropInPaths") == "" and rows.get("LoadState") == "loaded", "R3_UNIT_DRIFT")
    if not published:
        require(not os.path.lexists(new_root), "R3_UPGRADE_VERSION_ALREADY_EXISTS")
    else:
        V.private_directory(new_root)
    lock = V.guard_lock(S, args.lock)
    reader.verify()
    dirs = [root / p for p in composed["layout"]["directories0700"]
            if p == "versions" or p.startswith(f"versions/{version}/") or p == f"versions/{version}"]
    if added is not None:
        dirs.extend((added, added / 'epochs'))
        composed['documents'][str((added / 'operation.lock').relative_to(root))] = b''
    state = {"schema": SCHEMA, "installRoot": str(root), "outputDirectory": args.output_directory,
        "versionBefore": version - 1, "versionAfter": version, "authorization": auth,
        "previousAuthorizationSha256": sha(previous_raw), "inputHashes": reader.hashes,
        "compositionInputHashes": composed["inputHashes"], "stoppedProvider": stopped,
        "coordinator": coordinator, "lock": lock,
        "configurationSha256": sha(composed["documents"][f"versions/{version}/runtime-configuration.json"]),
        "wrapperBefore": {"path": args.wrapper, "sha256": sha(old_wrapper)},
        "wrapperProposed": {"text": proposed.decode("ascii"), "sha256": sha(proposed)},
        "unitBefore": {"sha256": sha(old_unit), "text": old_unit.decode("ascii")},
        "unit": {"path": str(I.UNIT_PATH), "mode": "0600", "sha256": sha(unit), "text": unit.decode("ascii")},
        "systemctl": {"path": args.systemctl, "sha256": args.systemctl_sha256},
        "docker": {"path": args.docker, "sha256": args.docker_sha256, "socket": args.docker_socket},
        "writes": {"directories": [{"path": str(p), "mode": "0700"} for p in sorted(dirs)],
                   "files": [{"path": str(root / p), "mode": "0600", "sha256": sha(b)}
                             for p, b in sorted(composed["documents"].items())]}, **I.COUNTERS}
    if not switched:
        state["wrapperIdentity"] = list(wrapper_identity)
    if not unit_switched:
        state["unitIdentity"] = list(unit_identity)
    if C.QUOTA_INPUT in files:
        state['quotaOperationLocks'] = sorted(locks)
        state['windowSha256'] = args.window_sha256
    return state, composed


def shared_state(version, old, new, files, previous):
    """Only 11 -> 12 may select the owner published by the migration."""
    code = 'R3_UPGRADE_SHARED_STATE_DRIFT'
    require(old['statusPath'] == new['statusPath']
            and old['recoveryJournalRoot'] == new['recoveryJournalRoot'], code)
    if old['coordinator'] == {**new['coordinator'], 'dnsProfile': old['coordinator']['dnsProfile']}:
        return
    require(version == 12 and 'migrationReceipt' in files, code)
    C.migration_bindings(files)
    plan = C.document(files['migrationPlan'])
    prior = plan['context']['owner']
    settings, owner = C.document(files['settings']), C.document(files['coordinator'])
    require(old['coordinator']['ownerConfiguration']['sha256'] == sha(canonical(prior))
            and old['coordinator']['ownerConfiguration']['path'] == plan['context']['profile']['coordinatedConfiguration']
            and old['coordinator']['journalPath'] == prior['journalFile']
            and old['coordinator']['commonLockPath'] == prior['commonLockFile']
            and new['coordinator']['ownerConfiguration'] == settings['coordinatorBinding']
            and new['coordinator']['journalPath'] == owner['journalFile']
            and new['coordinator']['commonLockPath'] == owner['commonLockFile']
            and old['coordinator']['nftBinding'] == new['coordinator']['nftBinding']
            and plan['observation']['authorization']['sha256'] == sha(canonical(previous))
            and previous['lease']['ownerConfigurationSha256'] == sha(canonical(prior))
            and previous['lease']['leaseStructureHash'] == prior['expectedStructureHash'], code)


def comparable(state):
    return {k: v for k, v in state.items() if k not in {"planSha256", "wrapperIdentity", "unitIdentity"}}


def transition_observation(args, claim=None):
    from tools.semantic_lease_kernel_migration import boot_dispatcher as boot, g3_journal as J, migration, transition_g3 as T
    from tools.semantic_provider_operation import supersede_gate as gate
    from . import lease_transition as L

    S = I.native_switch()
    root = V.absolute(args.install_root)
    V.private_directory(root)
    output = I.output_directory(args.output_directory, root, S, absent=args.plan)
    reader, files, sources, settings = read_inputs(args)
    change = L.from_files(files, C.document)
    require(args.wrapper == change['wrapper'] and args.lock == change['forward']['bindings']['r3']['lock'],
            L.DRIFT)
    L.verify_staging(change, files)
    _, head = I.authorization(settings, sources, root)
    number = head['sequence']
    raw = S.custody(root / 'authorization' / f'{number}.json', 0o600)[0]
    target = change['stage']
    T.successor(change['plan'], head, target)
    require(C.composition_version(number, settings) == C.composition_version(number, head['authorization']),
            'R3_AUTHORIZATION_PAYLOAD_MISMATCH')
    composed = C.compose({'files': files, 'sources': sources}, number, sequence=number,
                         supersedes=change['previous']['sha256'])
    auth = I.payload_match(composed, head, raw)
    new_root = version_root(root, number)
    prefix = f'versions/{number}/'
    cfg = C.document(composed['documents'][prefix + 'runtime-configuration.json'])
    sup = C.document(composed['documents'][prefix + 'supervisor/configuration.json'])
    coordinator = sup['coordinator']
    verify_lease_generation(head, files['coordinator'], coordinator)
    owner = target['owner']
    pointer_path = coordinator['bootPointer']
    pointer, receipt = boot.sealed_receipt(pointer_path)
    require(receipt['migrationPlanSha256'] == change['plan']['planSha256'], L.DRIFT)
    for relative, expected in receipt['closure'].items():
        require(not Path(relative).is_absolute() and '..' not in Path(relative).parts, L.DRIFT)
        boot.private(Path(receipt['directory']) / relative, expected)
    if claim is None or os.path.lexists(T.fence_path(pointer_path)):
        token = boot.document(boot.private(T.fence_path(pointer_path)))
        require(T.matches_fence(token, change['plan']), L.DRIFT)
    row = boot.document(boot.private(owner['journalFile']))
    if T.generation(owner) == 3:
        from tools.semantic_lease_kernel_migration import g3_contract as G
        state = J.BootState(receipt, boot)
        require(G.classify_journal(row, state.boot_id) == G.QUIESCENT
                and row['bootId'] == state.boot_id and G.policy_footprint(state.tables(), state.profile) ==
                state.footprint, 'R3_COORDINATOR_NOT_QUIESCED')
    else:
        pair = boot.tables(coordinator['nftBinding'], owner['kernel']['tableName'])
        require(pair is not None, T.STALE_SEAL)
        boot.empty(pair)
        require(I.lease_structure_hash(pair) == owner['expectedStructureHash'], T.STALE_SEAL)
        migration.quiesced(owner, row)
    chain = gate.chain_bindings(root / 'authorization', head)
    by_sequence = {payload['sequence']: payload for payload in chain.values()}
    if claim is None:
        active = gate.active_head(root, head, Path(args.wrapper))
        old_version = active['sequence']
    else:
        old_version = claim['versionBefore']
    earliest = change['forward']['source']['head']['sequence']
    require(earliest <= old_version < number
            and (change['plan']['schema'] == T.RETURN or old_version == number - 1), L.DRIFT)
    previous = by_sequence[old_version]
    old_root = version_root(root, old_version)
    runtime, old_cfg, _ = installed_runtime(root, old_root, previous)
    old_sup = C.document(runtime.bound_bytes(old_cfg['leaseQuiesce']['configuration']))
    require(old_cfg['candidates'] == cfg['candidates'] and old_sup['statusPath'] == sup['statusPath']
            and old_sup['recoveryJournalRoot'] == sup['recoveryJournalRoot']
            and old_sup['coordinator']['commonLockPath'] == owner['commonLockFile']
            and old_sup['coordinator']['nftBinding'] == coordinator['nftBinding'], L.DRIFT)
    stopped = stopped_provider(runtime, old_cfg, args)
    old_wrapper = I.wrapper_bytes(old_cfg['pythonPath'], old_root)
    proposed = I.wrapper_bytes(cfg['pythonPath'], new_root)
    wrapper = S.custody(args.wrapper, 0o755)
    require(sha(old_wrapper) == args.current_wrapper_sha256
            and wrapper[0] in ((old_wrapper,) if claim is None else (old_wrapper, proposed)), 'R3_WRAPPER_DRIFT')
    if claim is not None and wrapper[0] == old_wrapper:
        require(list(wrapper[1]) == claim['wrapperIdentity'], 'R3_WRAPPER_IDENTITY_DRIFT')
    unit_raw, unit_identity = S.custody(I.UNIT_PATH, 0o600)
    old_unit = I.unit_bytes(root, old_cfg, old_sup, old_root)
    unit = I.unit_bytes(root, cfg, sup, new_root)
    if claim is not None:
        old_unit = claim['unitBefore']['text'].encode('ascii')
    elif unit_raw != old_unit and change['plan']['schema'] == T.RETURN:
        # A previous upgrade can have published the unit before switching wrapper.
        for sequence in range(old_version + 1, number):
            folder = version_root(root, sequence)
            if not os.path.lexists(folder / 'runtime-configuration.json'):
                continue
            candidate, candidate_cfg, _ = installed_runtime(root, folder, by_sequence[sequence])
            candidate_sup = C.document(candidate.bound_bytes(candidate_cfg['leaseQuiesce']['configuration']))
            if unit_raw == I.unit_bytes(root, candidate_cfg, candidate_sup, folder):
                old_unit = unit_raw
                break
    require(unit_raw in ((old_unit,) if claim is None else (old_unit, unit)), 'R3_UNIT_DRIFT')
    props = dict(line.split('=', 1) for line in I.systemctl(args, 'show', I.UNIT, '--property=FragmentPath',
        '--property=LoadState', '--property=DropInPaths', '--property=NeedDaemonReload').decode('ascii').splitlines())
    require(props.get('FragmentPath') == str(I.UNIT_PATH) and props.get('LoadState') == 'loaded'
            and props.get('DropInPaths') == '' and props.get('NeedDaemonReload') in ('no', 'yes'), 'R3_UNIT_DRIFT')
    if claim is None:
        require(not os.path.lexists(new_root), 'R3_UPGRADE_VERSION_ALREADY_EXISTS')
    lock = V.guard_lock(S, args.lock)
    boot_id = J.current_boot_id()
    if claim is not None:
        require(claim['lock']['path'] == lock['path'] and
                (boot_id != claim['bootId'] or lock == claim['lock']), 'R3_BORROWED_GUARD_DRIFT')
        lock, boot_id = claim['lock'], claim['bootId']
    reader.verify()
    dirs = sorted(root / p for p in composed['layout']['directories0700']
                  if p == 'versions' or p == f'versions/{number}' or p.startswith(prefix))
    state = {'schema': SCHEMA, 'installRoot': str(root), 'outputDirectory': str(output), 'versionBefore': old_version,
        'versionAfter': number, 'authorization': auth, 'inputHashes': reader.hashes,
        'leaseTransitionPlanSha256': change['plan']['planSha256'], 'bootPointer': pointer_path,
        'selectionSha256': boot.digest(pointer), 'commonLock': owner['commonLockFile'], 'lock': lock, 'bootId': boot_id,
        'stoppedProvider': stopped, 'configurationSha256': head['authorization']['runtimeConfigurationSha256'],
        'wrapperBefore': {'path': args.wrapper, 'sha256': sha(old_wrapper)},
        'wrapperBeforeText': old_wrapper.decode('ascii'),
        'wrapperProposed': {'text': proposed.decode('ascii'), 'sha256': sha(proposed)},
        'wrapperIdentity': claim['wrapperIdentity'] if claim is not None else list(wrapper[1]),
        'unitBefore': {'text': old_unit.decode('ascii'), 'sha256': sha(old_unit)},
        'unitIdentity': claim['unitIdentity'] if claim is not None else list(unit_identity),
        'unit': {'path': str(I.UNIT_PATH), 'mode': '0600', 'text': unit.decode('ascii'), 'sha256': sha(unit)},
        'docker': {'path': args.docker, 'sha256': args.docker_sha256, 'socket': args.docker_socket},
        'systemctl': {'path': args.systemctl, 'sha256': args.systemctl_sha256},
        'writes': {'directories': [str(p) for p in dirs], 'files': composed['hashes']}, **I.COUNTERS}
    return state, composed


@contextmanager
def transition_lock(args, claim, boot):
    from tools.semantic_lease_kernel_migration.g3_journal import current_boot_id

    with ExitStack() as locks:
        lock = claim['lock']
        if current_boot_id() != claim['bootId']:
            lock = V.guard_lock(I.native_switch(), lock['path'])
        locks.enter_context(I.guard(args, lock))
        first, second = Path(args.lock), Path(claim['commonLock'])
        if not os.path.samestat(first.lstat(), second.lstat()):
            locks.enter_context(boot.lock(second))
        yield


def replace_transition_file(S, boot, T, path, mode, old, identity, new, digest):
    current = S.custody(path, mode)
    if current[0] == new:
        boot.sync(path.parent)
        return
    require(current == (old, tuple(identity)), 'R3_UPGRADE_PUBLICATION_DRIFT')
    temp = path.with_name('.ouf-lease-upgrade-' + digest + '-' + path.name)
    if not os.path.lexists(temp) or mode == 0o600:
        T.durable_file(temp, new)
    else:
        try:
            S.custody(temp, mode)
        except Exception:
            T.durable_file(temp, new)
    if mode != 0o600:
        os.chmod(temp, mode)
        fd = os.open(temp, os.O_RDWR | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    require(S.custody(temp, mode)[0] == new and S.custody(path, mode) == current,
            'R3_UPGRADE_PUBLICATION_DRIFT')
    os.replace(temp, path)
    boot.sync(path.parent)
    require(S.custody(path, mode)[0] == new, 'R3_UPGRADE_PUBLICATION_DRIFT')


def transition_upgrade(args, proposal, report):
    from tools.semantic_lease_kernel_migration import boot_dispatcher as boot, g3_journal as J, transition_g3 as T

    digest = proposal['planSha256']
    require(args.plan_sha256 == digest, 'R3_PLAN_DIGEST_CHANGED')
    root, output = Path(args.install_root), Path(args.output_directory)
    claim_path = output / 'upgrade-claim.json'
    new_root = version_root(root, proposal['versionAfter'])
    S = I.native_switch()

    def recheck(*, claimed=True):
        state, composed = transition_observation(args, proposal if claimed else None)
        require(I.digest_plan(state) == proposal, 'R3_OBSERVATION_DRIFT')
        return composed

    with I.operation_locks(root, proposal['stoppedProvider']), boot.directory_lock(root / 'authorization'):
        with transition_lock(args, proposal, boot):
            claimed = os.path.lexists(claim_path)
            if claimed:
                J.sync_verified(boot, claim_path, canonical(proposal), 'R3_PLAN_DIGEST_CHANGED')
            composed = recheck(claimed=claimed)
            T.durable_directory(output)
            T.durable_file(claim_path, canonical(proposal))
            report.update(phase='PUBLISH', planSha256=digest, outputCreated=True)
            for name in sorted(proposal['writes']['directories'], key=lambda p: (p.count('/'), p)):
                T.durable_directory(Path(name))
            for relative, raw in sorted(composed['documents'].items()):
                T.durable_file(root / relative, raw)
            cfg = I.verify_publication(root, composed, code_root=new_root, require_no_epochs=False)
            I.command(cfg['pythonPath'], cfg['pythonSha256'],
                      ['-I', '-B', str(new_root / 'source' / C.RUNTIME), '--configuration',
                       str(new_root / 'runtime-configuration.json'), '--version'], 'R3_DIRECT_SMOKE_FAILED')

        old_unit = proposal['unitBefore']['text'].encode('ascii')
        unit = proposal['unit']['text'].encode('ascii')
        if S.custody(I.UNIT_PATH, 0o600)[0] != unit:
            report['phase'] = 'STOP_SUPERVISOR'
            I.systemctl(args, 'daemon-reload')
            I.systemctl(args, 'stop', I.UNIT)
            I.service_readback(args, 'inactive')
        with transition_lock(args, proposal, boot):
            recheck()
            replace_transition_file(S, boot, T, I.UNIT_PATH, 0o600, old_unit, proposal['unitIdentity'], unit, digest)

        report['phase'] = 'START_SUPERVISOR'
        I.systemctl(args, 'daemon-reload')
        I.systemctl(args, 'start', I.UNIT)
        sup = C.document(composed['documents'][f"versions/{proposal['versionAfter']}/supervisor/configuration.json"])
        I.service_readback(args, 'active', sup, proposal['versionAfter'], retained_history=True)
        with transition_lock(args, proposal, boot):
            recheck()
            wrapper = Path(args.wrapper)
            after = proposal['wrapperProposed']['text'].encode('ascii')
            old = proposal['wrapperBeforeText'].encode('ascii')
            require(sha(old) == args.current_wrapper_sha256, 'R3_CURRENT_WRAPPER_BINDING_DRIFT')
            report.update(phase='SWITCH', switchOutcome='UNPROVEN')
            replace_transition_file(S, boot, T, wrapper, 0o755, old, proposal['wrapperIdentity'], after, digest)
            report['switchOutcome'] = 'REPLACED'
            I.command(args.wrapper, sha(after), ['--version'], 'R3_WRAPPER_SMOKE_FAILED')
            recheck()
            report.update(status='SEMANTIC_PROVIDER_R3_UPGRADED_WAITING', phase='COMPLETE',
                          switchOutcome='REPLACED', versionBefore=proposal['versionBefore'],
                          versionAfter=proposal['versionAfter'], authorization=proposal['authorization'],
                          wrapperAfter=sha(after), configurationSha256=proposal['configurationSha256'])
            result = {k: v for k, v in report.items() if k != 'outputCreated'}
            T.durable_file(output / 'result.json', canonical(result))


def apply(args, proposal, composed, report):
    require(args.plan_sha256 == proposal["planSha256"], "R3_PLAN_DIGEST_CHANGED")
    S = I.native_switch()
    root, output = Path(args.install_root), Path(args.output_directory)
    new_root = version_root(root, proposal["versionAfter"])
    # Same order as runtime/restore: per-CID locks first, then wrapper guard.
    # Keep CID locks through publication, systemd and wrapper CAS; never run a
    # container command, and release the guard before restarting the supervisor.
    with I.operation_locks(root, proposal.get('quotaOperationLocks', proposal['stoppedProvider'])):
        with I.guard(args, proposal["lock"]):
            fresh, composed = observe(args)
            require(I.digest_plan(fresh) == proposal, "R3_OBSERVATION_DRIFT")
            I.mkdir_once(output, report)
            report.update(outputCreated=True, planSha256=proposal["planSha256"], phase="PUBLISH")
            I.write_once(output / "upgrade-claim.json", canonical(proposal), report)
            for row in sorted(proposal["writes"]["directories"], key=lambda r: (r["path"].count("/"), r["path"])):
                path = Path(row["path"])
                if path == root / "versions" and os.path.lexists(path):
                    V.private_directory(path)
                else:
                    I.mkdir_once(path, report)
            for relative, raw in sorted(composed["documents"].items()):
                I.write_once(root / relative, raw, report)
            report["phase"] = "VERIFY_PUBLICATION"
            cfg = I.verify_publication(root, composed, code_root=new_root, require_no_epochs=False)
            I.command(cfg["pythonPath"], cfg["pythonSha256"], ["-I", "-B", str(new_root / "source" / C.RUNTIME),
                      "--configuration", str(new_root / "runtime-configuration.json"), "--version"], "R3_DIRECT_SMOKE_FAILED")
            fresh, _ = observe(args, published=True)
            require(comparable(fresh) == comparable(proposal), "R3_OBSERVATION_DRIFT")
        if 'quotaOperationLocks' in proposal:
            from tools.semantic_provider_routes import quota_window as W
            W.check(args)
        report["phase"] = "STOP_SUPERVISOR"
        I.systemctl(args, "stop", I.UNIT)
        I.service_readback(args, "inactive")
        with I.guard(args, proposal["lock"]):
            fresh, _ = observe(args, published=True)
            require(comparable(fresh) == comparable(proposal), "R3_OBSERVATION_DRIFT")
            old_unit = proposal["unitBefore"]["text"].encode("ascii")
            expected = (old_unit, tuple(proposal["unitIdentity"]))
            require(S.custody(I.UNIT_PATH, 0o600) == expected, "R3_UNIT_DRIFT")
            temporary = I.UNIT_PATH.with_name("." + I.UNIT + ".r3-upgrade-" + proposal["planSha256"])
            I.write_once(temporary, proposal["unit"]["text"].encode("ascii"), report)
            require(S.custody(I.UNIT_PATH, 0o600) == expected, "R3_UNIT_DRIFT")
            os.replace(temporary, I.UNIT_PATH)
            S.sync(I.UNIT_PATH.parent)
        report["phase"] = "START_SUPERVISOR"
        if 'quotaOperationLocks' in proposal:
            W.check(args)
        I.systemctl(args, "daemon-reload")
        I.systemctl(args, "start", I.UNIT)
        sup = C.document(composed["documents"][f"versions/{proposal['versionAfter']}/supervisor/configuration.json"])
        I.service_readback(args, "active", sup, proposal["versionAfter"], retained_history=True)

        def verify_locked(fd, phase):
            switched = phase == "AFTER_RENAME"
            fresh, recomposed = observe(args, published=True, unit_switched=True, switched=switched)
            require(comparable(fresh) == comparable(proposal), "R3_OBSERVATION_DRIFT")
            require((os.fstat(fd).st_dev, os.fstat(fd).st_ino) == tuple(proposal["lock"]["identity"][:2]),
                    "R3_BORROWED_GUARD_DRIFT")
            if not switched:
                require(list(S.custody(args.wrapper, 0o755)[1]) == proposal["wrapperIdentity"], "R3_WRAPPER_IDENTITY_DRIFT")
            I.verify_publication(root, recomposed, code_root=new_root, require_no_epochs=False)
            I.service_readback(args, "active", sup, proposal["versionAfter"], retained_history=True)

        report["phase"] = "SWITCH"
        result = S.switch_existing_wrapper(args.wrapper, args.current_wrapper_sha256,
            proposal["wrapperProposed"]["text"].encode("ascii"), output, args.lock,
            proposal["lock"]["identity"], verify_locked)
        report.update(switchOutcome="REPLACED", primitiveResult=result, phase="READBACK")
        require(sha(S.custody(args.wrapper, 0o755)[0]) == proposal["wrapperProposed"]["sha256"], "R3_WRAPPER_READBACK_DRIFT")
        I.command(args.wrapper, proposal["wrapperProposed"]["sha256"], ["--version"], "R3_WRAPPER_SMOKE_FAILED")
        with I.guard(args, proposal["lock"]) as fd:
            verify_locked(fd, "AFTER_RENAME")
        report.update(status="SEMANTIC_PROVIDER_R3_UPGRADED_WAITING", phase="COMPLETE",
            installRoot=str(root), versionBefore=proposal["versionBefore"], versionAfter=proposal["versionAfter"],
            wrapperBefore=args.current_wrapper_sha256, wrapperAfter=proposal["wrapperProposed"]["sha256"],
            authorization=proposal["authorization"], configurationSha256=proposal["configurationSha256"],
            unit=proposal["unit"], documentHashes={p: sha(b) for p, b in composed["documents"].items()})
        I.write_once(output / "result.json", canonical(report), report)


def arguments(argv=None):
    parser = I.Arguments(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--plan-sha256")
    parser.add_argument('--lease-transition', action='store_true')
    parser.add_argument('--window')
    parser.add_argument('--window-sha256')
    for name in ("install-root", "wrapper", "current-wrapper-sha256", "lock", "docker", "docker-sha256",
                 "docker-socket", "systemctl", "systemctl-sha256", "output-directory", "inputs", "inputs-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--issued-at", type=int, required=True)
    parser.add_argument("--table-name", nargs=2, required=True)
    args = parser.parse_args(argv)
    require(all(not name.endswith("sha256") or value is None or V.hashed(value)
                for name, value in vars(args).items()), "INVALID_ARGUMENTS")
    require(args.apply == (args.plan_sha256 is not None)
            and re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", args.docker_socket), "INVALID_ARGUMENTS")
    return args


def main(argv=None):
    report = {"schema": SCHEMA, "status": "HELD", "switchOutcome": "UNCHANGED", "doNotRerunApply": False, **I.COUNTERS}
    args = None
    try:
        args = arguments(argv)
        require(sys.platform == "linux" and os.geteuid() == os.getegid() == 0, "ROOT_CUSTODY_REQUIRED")
        require(sys.flags.isolated and sys.flags.dont_write_bytecode, "ISOLATED_PYTHON_REQUIRED")
        os.umask(0o077)
        if args.apply and not getattr(args, 'lease_transition', False) and os.path.lexists(args.output_directory):
            report["doNotRerunApply"] = True
        with I.module_scope():
            if getattr(args, 'lease_transition', False):
                from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
                claim = Path(args.output_directory) / 'upgrade-claim.json'
                if args.apply and os.path.lexists(claim):
                    proposal = boot.document(boot.private(claim))
                    require(I.digest_plan({k: v for k, v in proposal.items() if k != 'planSha256'}) == proposal,
                            'R3_PLAN_DIGEST_CHANGED')
                else:
                    state, _ = transition_observation(args)
                    proposal = I.digest_plan(state)
                if args.plan:
                    report.update(proposal, status='PLAN_READY')
                else:
                    transition_upgrade(args, proposal, report)
            else:
                state, composed = observe(args)
                proposal = I.digest_plan(state)
                if args.plan:
                    report.update(proposal, status="PLAN_READY")
                else:
                    apply(args, proposal, composed, report)
    except Exception as error:
        # Same public error, errno, primitive and partial-result discipline as
        # install_common; never expose exception messages or command output.
        from tools.semantic_provider_r3.operate import error_fields
        report.update(status="HELD", **error_fields(error))
        primitive = getattr(error, "diagnosis", None)
        if type(primitive) is dict:
            if "errno" in primitive:
                report["errno"] = primitive["errno"]
            report["primitive"] = {k: primitive[k] for k in ("stage", "switchOutcome", "wrapperReplaced",
                                   "renameAttempted", "errorType") if k in primitive}
            report["switchOutcome"] = primitive.get("switchOutcome", report["switchOutcome"])
            report["doNotRerunApply"] |= bool(primitive.get("doNotRerunApply"))
        if report.get("outputCreated") and args is not None and not getattr(args, 'lease_transition', False):
            try:
                I.write_once(Path(args.output_directory) / "result.json", canonical(report), report)
            except Exception:
                report["diagnosisSaved"] = False
    print(canonical(report).decode("ascii"), flush=True)
    return int(report["status"] == "HELD")
