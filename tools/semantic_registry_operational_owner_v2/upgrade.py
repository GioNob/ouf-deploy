"""Governed upgrade of the same logical Registry credential owner (task-30b, D-031; task-155, D-155).

The predecessor is the installation named by the global fence: the first one
(v1 receipt) or an earlier attempt of this package (dated v2 receipt). In the
names below "v1" is that predecessor and "v2" the installation replacing it.

The predecessor is bound by hash and read only until the approved install. The
install is one transaction, carried out by a temporary systemd unit enabled
before the first change: it stops the predecessor, reads its final counter under
both locks, writes the new ledger, signs a dated v2 receipt (attestor), switches
the fences by exact compare-and-swap, starts the new unit and waits for its
first publication. Whatever happens on the way (refusal, kill, lost session,
reboot) the same unit runs settle(): either v2 has published and stays, or the
predecessor goes back in service. The unit removes itself only after that.
No container, IAM permission or database change; no automatic replay.
"""
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from .core import require, digest, encoded, Denied, LedgerUnusable

UPGRADE_REVIEW_SCHEMA = 'ouf.registry-operational-upgrade-review.v1'
UPGRADE_PROPOSAL_SCHEMA = 'ouf.registry-operational-upgrade-proposal.v1'
UPGRADE_RESULT_SCHEMA = 'ouf.registry-operational-upgrade-result.v1'
OUTCOME_SCHEMA = 'ouf.registry-operational-upgrade-outcome.v1'
V1_RECEIPT_SCHEMA = 'ouf.registry-operational-token-installation-receipt.v1'
V2_RECEIPT_SCHEMA = 'ouf.registry-operational-token-installation-receipt.v2'
CONFIG_KEYS = ('schema', 'proposalHash', 'sourceManifest', 'sources', 'ownerInputs', 'policy', 'destinations',
               'priorControlledAttempts', 'predecessorInputsHash', 'fenceBinding', 'commonLockIdentity',
               'verification', 'tlsCa', 'serviceUnitPath', 'hostBootIdPath')
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
CONTROL_ROOT = '/etc/systemd/system.control'
PROJECTION_DROPIN = '50-IPAddressAllow.conf'
# The predecessor is back in service when one process has held the common lock
# this long: more than a start that fails on its first online check.
IN_SERVICE_SECONDS = 20
IN_SERVICE_WAIT_SECONDS = 90
# Read by the capsule bootstrap to say whether a refusal left effects behind.
effects_begun = False


def projection_allowlist(unit_path, profile_peers, control_root=CONTROL_ROOT):
    """The predecessor's IPAddressAllow projection (October repair), bound by hash.

    It is a persistent drop-in of the first installation, or lines of the unit
    written by an earlier upgrade. Returns {'path', 'sha256', 'extra'}: the extra
    single-host networks beyond the profile peers, or None. The upgrade must
    reproduce exactly these egress permissions, never widen them.
    """
    import ipaddress
    from .guard import protected_file
    path = Path(control_root) / (Path(unit_path).name + '.d') / PROJECTION_DROPIN
    if os.path.lexists(path):
        raw = protected_file(path, 4096, modes=(0o644, 0o600, 0o400))
        lines = [line.strip() for line in raw.decode('ascii').splitlines() if line.strip() and not line.startswith('#')]
        require(lines[:1] == ['[Service]'] and len(lines) >= 2, 'EXACT_V1_IP_PROJECTION_REQUIRED')
        lines = lines[1:]
    else:
        path = Path(unit_path)
        raw = protected_file(path, 65536, modes=(0o644, 0o600))
        lines = [line for line in raw.decode('ascii').splitlines() if line.startswith('IPAddressAllow=')]
        if not lines:
            return None
    networks = []
    for line in lines:
        require(line.startswith('IPAddressAllow='), 'EXACT_V1_IP_PROJECTION_REQUIRED')
        for word in line.split('=', 1)[1].split():
            try:
                network = ipaddress.ip_network(word, strict=True)
            except ValueError:
                require(False, 'EXACT_V1_IP_PROJECTION_REQUIRED')
            require(network.prefixlen == network.max_prefixlen, 'SINGLE_HOST_V1_IP_PROJECTION_REQUIRED')
            networks.append(str(network))
    peers = {str(ipaddress.ip_network(ip + '/' + str(ipaddress.ip_address(ip).max_prefixlen))) for ip in profile_peers}
    extra = sorted(set(networks) - peers)
    require(set(networks) >= peers and len(extra) <= 4, 'BOUNDED_V1_IP_PROJECTION_REQUIRED')
    if not extra:
        return None
    return {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(), 'extra': extra}


def projected_unit(c, review_executables, projection):
    """v2 unit body: the reviewed service unit plus v1's exact IP projection."""
    from .installation import service_unit
    body = service_unit(c, digest(c), review_executables['python']['path'], c['destinations']['installationRoot'] + '/capsule.py')
    if projection is None:
        return body
    lines = body.decode('ascii').split('\n')
    last = max(i for i, line in enumerate(lines) if line.startswith('IPAddressAllow='))
    lines[last + 1:last + 1] = ['IPAddressAllow=' + network for network in projection['extra']]
    return '\n'.join(lines).encode('ascii')


def systemctl(review, args, runner=subprocess.run, check=True, timeout=60):
    program = review['executables']['systemctl']['path']
    result = runner([program, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=timeout, env=ENV)
    if check:
        require(result.returncode == 0, 'UPGRADE_MANAGER_COMMAND_REQUIRES_RECONCILIATION')
    out = result.stdout if isinstance(result.stdout, bytes) else (result.stdout or '').encode()
    require(len(out) <= 4096, 'BOUNDED_MANAGER_OBSERVATION_REQUIRED')
    return result.returncode, out.decode('ascii', 'replace')


def unit_state(review, unit, runner=subprocess.run):
    _, out = systemctl(review, ['show', Path(unit).name, '--property=ActiveState,UnitFileState', '--no-pager'], runner)
    values = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    require(set(values) == {'ActiveState', 'UnitFileState'}, 'EXACT_NATIVE_MANAGER_PROPERTIES_REQUIRED')
    return values


# --- predecessor binding --------------------------------------------------------

def installed_now(global_fence_path):
    """(configuration path, sha256) of the installation that the global fence names."""
    from .installation import read_object, absolute
    root = read_object(global_fence_path).get('installationRoot')
    path = Path(absolute(root)) / 'configuration.json'
    return str(path), digest(read_object(path))


def predecessor(v1_configuration_path, v1_configuration_sha256, global_fence_path, control_root=CONTROL_ROOT):
    """Bind the live installation by hash. Read only."""
    from .installation import read_object
    from .guard import protected_file, authenticator, lock_custody
    require(re.fullmatch('[a-f0-9]{64}', v1_configuration_sha256) is not None, 'EXACT_PREDECESSOR_CONFIGURATION_REQUIRED')
    c1 = read_object(v1_configuration_path, expected=v1_configuration_sha256)
    require(tuple(sorted(c1)) == tuple(sorted(CONFIG_KEYS)) and c1['schema'] == 'ouf.registry-operational-token-configuration.v1'
            and c1['priorControlledAttempts'] == 321
            and set(c1['verification']) - {'mandateLedgerRoot'} == {'trustPolicy', 'openssl', 'context'},
            'EXACT_V1_CONFIGURATION_REQUIRED')
    dated = 'mandateLedgerRoot' in c1['verification']
    root = Path(c1['destinations']['installationRoot'])
    require(Path(v1_configuration_path) == root / 'configuration.json', 'V1_CONFIGURATION_IN_ITS_INSTALLATION_ROOT_REQUIRED')
    receipt_raw = protected_file(root / 'installed.json', 1048576, modes=(0o400, 0o600))
    receipt = json.loads(receipt_raw)
    require(encoded(receipt) == receipt_raw and receipt.get('schema') == (V2_RECEIPT_SCHEMA if dated else V1_RECEIPT_SCHEMA)
            and receipt.get('complete') is True and receipt.get('configurationHash') == v1_configuration_sha256
            and receipt.get('serviceUnitPath') == c1['serviceUnitPath'], 'COMPLETED_V1_INSTALLATION_REQUIRED')
    unit_raw = protected_file(c1['serviceUnitPath'], 65536, expected=receipt['serviceUnitHash'], modes=(0o600, 0o644))
    require(('--configuration-sha256 ' + v1_configuration_sha256 + '\n').encode() in unit_raw,
            'V1_UNIT_PINS_ITS_CONFIGURATION_REQUIRED')
    ctx = c1['verification']['context']
    if dated:
        from .durable import verify_receipt
        verifier = authenticator(c1['verification'], root / 'receipt-signatures')
        signed = verify_receipt(receipt_raw, receipt.get('attestedAt'), c1['verification'], root / 'receipt-signatures', verifier)
    else:
        # Only the undated v1 predecessor retains its original current-key check.
        # It has no signed instant from which to establish historical validity.
        from .guard import observed_openssl
        from tools.semantic_provider_deployment_authentication import DetachedAuthenticator
        verifier = DetachedAuthenticator(c1['verification']['trustPolicy'], str(root / 'receipt-signatures'),
                                         observed_openssl(c1['verification']), clock=time.time)
        signed = verifier(receipt_raw, 'CREATION_ATTESTATION', ctx['attestorRef'], ctx['installationRef'], ctx['entityRef'])
    require(signed is True, 'CURRENT_V1_RECEIPT_SIGNATURE_REQUIRED')
    fence = c1['fenceBinding']
    require(type(fence['value']) is dict and fence['value'].get('active') is True
            and read_object(fence['path']) == fence['value'], 'ACTIVE_V1_FENCE_REQUIRED')
    require(read_object(global_fence_path) == fence['value'], 'GLOBAL_FENCE_NAMES_V1_REQUIRED')
    lock_custody(Path(c1['destinations']['commonInvocationLock']).lstat())
    projection = projection_allowlist(c1['serviceUnitPath'], c1['ownerInputs']['iamProfile']['peer_addresses'], control_root)
    return {'configuration': c1, 'configurationPath': str(v1_configuration_path), 'configurationSha256': v1_configuration_sha256,
            'ipProjection': projection, 'controlRoot': str(control_root),
            'receiptSha256': hashlib.sha256(receipt_raw).hexdigest(),
            'unit': {'path': c1['serviceUnitPath'], 'sha256': receipt['serviceUnitHash']},
            'fence': copy.deepcopy(fence), 'globalFence': {'path': str(global_fence_path), 'value': copy.deepcopy(fence['value'])}}


def retained_counter(c1):
    """(cumulative attempts, predecessor able to renew) from its real ledger.

    Damaged content cannot stop the upgrade that repairs it: the counter then
    restarts from the signed receipt, as the worker itself does. Wrong custody
    is a refusal, found by preflight before the attempt is used.
    """
    from .core import migrate, validate
    from .installation import read_object
    from .store import Store
    policy = renewal_policy(c1)
    store = Store(c1['destinations']['ledgerRoot'])
    try:
        for name in ('invocation.lock', 'cas.lock'):
            try:
                os.close(store.open_file(name, os.O_RDONLY))
            except FileNotFoundError:
                require(False, 'PREDECESSOR_LEDGER_LOCK_MISSING')
        for remaining in range(9, -1, -1):
            try:
                raw = store.read()
                row = validate(migrate(raw), policy)
                require(row['installationHash'] == digest(c1), 'V1_LEDGER_BINDING_REQUIRED', LedgerUnusable)
                return row['cumulativeAttempts'], raw['state'] not in ('BLOCKED', 'REVOKED')
            except LedgerUnusable:
                receipt = read_object(Path(c1['destinations']['installationRoot']) / 'installed.json')
                return receipt['priorControlledAttempts'], False
            except Denied as error:
                # A live predecessor may replace its ledger during the read.
                if str(error) != 'OPERATIONAL_LEDGER_CHANGED_DURING_READ' or not remaining:
                    raise
                time.sleep(0.1)
    finally:
        store.close()


def renewal_policy(c):
    from .core import RenewalPolicy
    return RenewalPolicy(**dict(c['policy'], failure_delays=tuple(c['policy']['failure_delays'])))


# --- review ------------------------------------------------------------------

def compose(pred, manifest, capsule_source, authority_inputs, *, attempt, unit_parent, mandate_ledger_root,
            authority_public):
    """Exact v2 configuration, unit and review for one upgrade attempt. No writes."""
    from .core import recovering_policy
    from .installation import service_unit, absolute
    require(type(attempt) is int and 1 <= attempt <= 9, 'BOUNDED_UPGRADE_ATTEMPT_REQUIRED')
    c1 = pred['configuration']
    logical = c1['fenceBinding']['value']['logicalOwnerScopeHash']
    require(re.fullmatch('[a-f0-9]{64}', logical) is not None, 'EXACT_LOGICAL_REGISTRY_OWNER_REQUIRED')
    parent = str(Path(c1['destinations']['installationRoot']).parent)
    absolute(unit_parent)
    suffix = 'v2-' + str(attempt) + '-' + logical
    root = parent + '/semantic-registry-operational-' + suffix
    destinations = {'installationRoot': root, 'ledgerRoot': parent + '/semantic-registry-operational-state-' + suffix,
                    'commonInvocationLock': c1['destinations']['commonInvocationLock']}
    proposal = {'schema': UPGRADE_PROPOSAL_SCHEMA, 'predecessorConfigurationHash': pred['configurationSha256'],
                'sourceManifest': manifest, 'policy': recovering_policy(c1['policy']), 'ownerInputs': c1['ownerInputs'],
                'destinations': destinations, 'attempt': attempt}
    old_capsule = c1['destinations']['installationRoot'] + '/capsule.py'
    sources = [{'path': root + '/capsule.py', 'sha256': capsule_source['sha256'], 'maximumBytes': 2097152}]
    sources.extend(copy.deepcopy(s) for s in c1['sources'] if s['path'] != old_capsule)
    require(len(sources) == len(c1['sources']), 'SAME_V1_EXECUTION_BINDINGS_REQUIRED')
    fence = {'path': root + '/fence/fence.json', 'value': {
        'schema': 'ouf.registry-operational-owner-fence.v1', 'logicalOwnerScopeHash': logical,
        'proposalHash': digest(proposal), 'sourceManifestHash': digest(manifest), 'journalPath': destinations['ledgerRoot'],
        'installationRoot': root, 'predecessorWorkerHash': pred['configurationSha256'], 'priorControlledAttempts': 321,
        'operationalFencePath': root + '/fence/fence.json', 'active': True}}
    verification = dict(copy.deepcopy(c1['verification']), mandateLedgerRoot=absolute(mandate_ledger_root))
    c2 = {'schema': c1['schema'], 'proposalHash': digest(proposal), 'sourceManifest': manifest, 'sources': sources,
          'ownerInputs': copy.deepcopy(c1['ownerInputs']), 'policy': copy.deepcopy(proposal['policy']),
          'destinations': destinations, 'priorControlledAttempts': 321,
          'predecessorInputsHash': pred['configurationSha256'], 'fenceBinding': fence,
          'commonLockIdentity': list(c1['commonLockIdentity']), 'verification': verification,
          'tlsCa': {'path': root + '/iam-ca.pem', 'sha256': c1['tlsCa']['sha256']},
          'serviceUnitPath': unit_parent + '/ouf-registry-token-v2-' + str(attempt) + '-' + logical[:24] + '.service',
          'hostBootIdPath': c1['hostBootIdPath']}
    body = projected_unit(c2, authority_inputs['executables'], pred['ipProjection'])
    public = {k: v for k, v in pred.items() if k != 'configuration'}
    review = {'schema': UPGRADE_REVIEW_SCHEMA, 'predecessor': public, 'proposal': proposal, 'configuration': c2,
              'serviceUnit': {'path': c2['serviceUnitPath'], 'sha256': hashlib.sha256(body).hexdigest(),
                              'body': body.decode('ascii')},
              'capsuleSource': capsule_source,
              'publicCaSource': {'path': c1['tlsCa']['path'], 'sha256': c1['tlsCa']['sha256']},
              'verification': verification, 'executables': authority_inputs['executables'],
              'authorityProfile': authority_inputs['authorityProfile'], 'stdlibHash': authority_inputs['stdlibHash'],
              'stdlibFileCount': authority_inputs['stdlibFileCount'], 'logicalOwnerScopeHash': logical,
              'attempt': attempt, 'maximumInstallationSeconds': 900, 'maximumInitialPublicationWaitSeconds': 45,
              'retainedCounterReadUnderLocksAtInstall': True, 'runtimeAuthorityIssued': False,
              'targetApplyAuthorized': False, 'releaseAcceptance': False, 'authorityInputs': authority_public}
    upgrade_scope(review)
    return review


def upgrade_scope(review):
    """Approval scope of one upgrade review; same shape as the installation scope."""
    from .installation import service_unit
    require(type(review) is dict and review.get('schema') == UPGRADE_REVIEW_SCHEMA, 'COMPLETE_UPGRADE_REVIEW_REQUIRED')
    c, proposal, unit, pred = review['configuration'], review['proposal'], review['serviceUnit'], review['predecessor']
    require(c['proposalHash'] == digest(proposal) and c['sourceManifest'] == proposal['sourceManifest']
            and c['policy'] == proposal['policy'] and c['ownerInputs'] == proposal['ownerInputs']
            and c['destinations'] == proposal['destinations']
            and c['predecessorInputsHash'] == proposal['predecessorConfigurationHash'] == pred['configurationSha256']
            and c['priorControlledAttempts'] == 321 and review['maximumInstallationSeconds'] == 900
            and review['runtimeAuthorityIssued'] is False and review['targetApplyAuthorized'] is False
            and review['releaseAcceptance'] is False and review['verification'] == c['verification'],
            'EXACT_COMPLETE_UPGRADE_REVIEW_BINDINGS_REQUIRED')
    require(unit['path'] == c['serviceUnitPath'] and unit['sha256'] == hashlib.sha256(unit['body'].encode('ascii')).hexdigest()
            and unit['body'].encode('ascii') == projected_unit(c, review['executables'], pred['ipProjection']),
            'EXACT_RECOMPILED_UPGRADE_SERVICE_UNIT_REQUIRED')
    return {'schema': 'ouf.registry-operational-installation-scope.v1', 'reviewHash': digest(review),
            'configurationHash': digest(c), 'sourceManifestHash': digest(c['sourceManifest']),
            'serviceUnitHash': unit['sha256'], 'policyHash': digest(c['policy']),
            'predecessorInputsHash': c['predecessorInputsHash'], 'priorControlledAttempts': 321,
            'normalRenewalAfterInstallation': True, 'sameAttemptRedispatchAllowed': False,
            'legacyFiniteBudgetExtended': False, 'nativeRecoveryReplayAllowed': False,
            'containerLifecycleOperationsAllowed': False, 'iamPermissionChangesAllowed': False}


def rebind(review):
    """Recompose the review from the live predecessor; any drift stops."""
    pred = predecessor(review['predecessor']['configurationPath'], review['predecessor']['configurationSha256'],
                       review['predecessor']['globalFence']['path'], review['predecessor']['controlRoot'])
    authority_inputs = {'executables': review['executables'], 'authorityProfile': review['authorityProfile'],
                        'stdlibHash': review['stdlibHash'], 'stdlibFileCount': review['stdlibFileCount']}
    expected = compose(pred, review['configuration']['sourceManifest'], review['capsuleSource'], authority_inputs,
                       attempt=review['attempt'], unit_parent=str(Path(review['serviceUnit']['path']).parent),
                       mandate_ledger_root=review['verification']['mandateLedgerRoot'],
                       authority_public=review['authorityInputs'])
    require(expected == review, 'UPGRADE_PREDECESSOR_OR_REVIEW_CHANGED')
    return pred


# --- install -----------------------------------------------------------------

def cas(path, expected, value):
    """Exact compare-and-swap of one canonical fence file, same directory."""
    from .installation import directory, new_file, read_object
    from .store import file_identity
    path = Path(path)
    with directory(path.parent) as parent:
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(read_object(path) == expected, 'FENCE_CAS_EXPECTED_VALUE_REQUIRED')
        temporary = 'upgrade-' + hashlib.sha256(encoded(value)).hexdigest()[:16] + '.tmp'
        try:
            os.unlink(temporary, dir_fd=parent)  # left by an interrupted swap
        except FileNotFoundError:
            pass
        new_file(parent, temporary, encoded(value))
        require(file_identity(before) == file_identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False))
                and read_object(path) == expected, 'FENCE_CAS_CONFLICT')
        os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    require(read_object(path) == value, 'FENCE_CAS_READBACK_REQUIRED')


def wait_inactive(review, unit, runner, sleep=time.sleep, timeout=60):
    deadline = time.monotonic() + timeout
    while unit_state(review, unit, runner)['ActiveState'] not in ('inactive', 'failed'):
        require(time.monotonic() < deadline, 'V1_WORKER_DID_NOT_STOP')
        sleep(0.5)


def claim_name(review, action=''):
    return 'operational-upgrade-' + action + review['logicalOwnerScopeHash'] + '-' + str(review['attempt']) + '.claim.json'


def install(review, authority, attestor, runner=subprocess.run, sleep=time.sleep):
    """Files, ledger, receipt and fences of one approved attempt. The claim is the
    first write and survives every failure: no replay. Runs inside transaction()."""
    from .installation import (SignedInstallation, directory, new_file, read_object, key_isolation)
    from .guard import protected_file
    from .core import initial
    from .store import Store
    from tools.semantic_provider_deployment_signing import ExistingEd25519Signer
    require(type(authority) is SignedInstallation and authority.review == review and type(attestor) is ExistingEd25519Signer
            and attestor.verifier is authority.verifier, 'ACTUAL_SIGNED_UPGRADE_AND_EXISTING_ATTESTOR_REQUIRED')
    ctx = review['verification']['context']
    require(attestor.scope == dict(role='CREATION_ATTESTATION', issuerRef=ctx['attestorRef'],
                                   installationRef=ctx['installationRef'], entityRef=ctx['entityRef']),
            'EXACT_EXISTING_UPGRADE_ATTESTOR_REQUIRED')
    c = review['configuration']
    key_isolation(c, [attestor.key['path']])
    authority.check()
    pred = rebind(review)
    c1 = pred['configuration']
    root, ledger, unit = Path(c['destinations']['installationRoot']), Path(c['destinations']['ledgerRoot']), Path(c['serviceUnitPath'])
    require(root.parent == ledger.parent == Path(c1['destinations']['installationRoot']).parent, 'SIBLING_UPGRADE_ROOTS_REQUIRED')
    capsule = protected_file(review['capsuleSource']['path'], 2097152, expected=review['capsuleSource']['sha256'], modes=(0o400, 0o600))
    ca = protected_file(review['publicCaSource']['path'], 4194304, expected=review['publicCaSource']['sha256'], modes=(0o400, 0o600))
    policy = renewal_policy(c)
    claim = claim_name(review)
    with directory(root.parent) as parent, directory(unit.parent) as unit_parent:
        new_file(parent, claim, encoded({'schema': 'ouf.registry-operational-upgrade-claim.v1', 'reviewHash': digest(review),
                                         'authorityHash': hashlib.sha256(authority.raw).hexdigest(),
                                         'automaticReplayAllowed': False, 'budgetReset': False}))
        for target in (root, ledger):
            os.mkdir(target.name, 0o700, dir_fd=parent)
        os.fsync(parent)
        with directory(root) as files:
            os.mkdir('sandbox', 0o700, dir_fd=files)
            os.mkdir('fence', 0o700, dir_fd=files)
            os.mkdir('receipt-signatures', 0o700, dir_fd=files)
            os.fsync(files)
            with directory(root / 'sandbox') as sandbox:
                for name in ('usr', 'lib', 'lib64', 'etc', 'run', 'proc', 'dev'):
                    os.mkdir(name, 0o755, dir_fd=sandbox)
                os.mkdir('tmp', 0o1777, dir_fd=sandbox)
                os.fsync(sandbox)
            with directory(root / 'fence') as fence_files:
                new_file(fence_files, 'fence.json', encoded(dict(c['fenceBinding']['value'], active=False)))
            new_file(files, 'capsule.py', capsule, 0o400)
            new_file(files, 'iam-ca.pem', ca, 0o600)
            new_file(files, 'configuration.json', encoded(c), 0o600)
        authority.check()
        new_file(unit_parent, unit.name, review['serviceUnit']['body'].encode('ascii'), 0o644)
        # Stop v1 inside the HUMAN window: it holds the common lock for its whole life.
        new_file(parent, claim + '.stop-v1.json', encoded({'unit': pred['unit']['path'], 'attemptNotCompletion': True}))
        systemctl(review, ['stop', Path(pred['unit']['path']).name], runner)
        wait_inactive(review, pred['unit']['path'], runner, sleep)
        authority.check()
        from .installation import existing_lock
        v1_store = Store(c1['destinations']['ledgerRoot'])
        try:
            with existing_lock(c['destinations']['commonInvocationLock']), v1_store.invocation():
                # Any state is accepted, blocked or interrupted too: its owner is
                # stopped, both locks are held and the attempt is already counted.
                prior, _ = retained_counter(c1)
                boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                state = initial(digest(c), c['predecessorInputsHash'], prior, policy, boot, (time.time(), time.monotonic()))
                with directory(ledger) as files:
                    new_file(files, 'state.json', encoded(state))
                    new_file(files, 'invocation.lock', b'')
                    new_file(files, 'cas.lock', b'')
                attested = int(time.time())
                authority.check()
                human = json.loads(protected_file(authority.human['path'], 131072, expected=authority.approved_human, modes=(0o600,)))
                require(human['issuedAt'] <= attested < human['expiresAt'], 'ATTESTATION_INSIDE_HUMAN_WINDOW_REQUIRED')
                receipt = {'schema': V2_RECEIPT_SCHEMA, 'complete': True, 'attestedAt': attested,
                           'configurationHash': digest(c), 'proposalHash': c['proposalHash'],
                           'sourceManifestHash': digest(c['sourceManifest']), 'operationalRenewalInstalled': True,
                           'priorControlledAttempts': prior, 'serviceUnitPath': str(unit),
                           'serviceUnitHash': review['serviceUnit']['sha256'], 'reviewHash': digest(review),
                           'authorityHash': hashlib.sha256(authority.raw).hexdigest(),
                           'installationClaimHash': digest(read_object(root.parent / claim))}
                signature = attestor.sign(encoded(receipt))
                authority.check()
                with directory(root / 'receipt-signatures') as signatures:
                    new_file(signatures, digest(receipt) + '.CREATION_ATTESTATION.json', signature)
                from .durable import verify_receipt
                verify_receipt(encoded(receipt), attested, c['verification'], root / 'receipt-signatures', authority.verifier)
                authority.check()
                with directory(root) as files:
                    new_file(files, 'installed.json', encoded(receipt))
                # Commit order: global fence names v2, then v1's own fence stops v1,
                # then v2's fence is activated. Each step is an exact CAS.
                cas(pred['globalFence']['path'], pred['globalFence']['value'], c['fenceBinding']['value'])
                cas(pred['fence']['path'], pred['fence']['value'], dict(pred['fence']['value'], active=False))
                cas(c['fenceBinding']['path'], dict(c['fenceBinding']['value'], active=False), c['fenceBinding']['value'])
        finally:
            v1_store.close()
        result = {'schema': UPGRADE_RESULT_SCHEMA, 'status': 'V2_INSTALLED_V1_FENCED_NOT_STARTED', 'complete': True,
                  'reviewHash': digest(review), 'configurationHash': digest(c), 'retainedCumulativeAttempts': prior,
                  'predecessorConfigurationHash': pred['configurationSha256'], 'tokenGrants': 0,
                  'automaticReplayAllowed': False, 'budgetReset': False, 'releaseAcceptance': False}
        with directory(root) as files:
            new_file(files, 'installation-result.json', encoded(result))
        return result


# --- transaction -------------------------------------------------------------

def put(directory_path, name, raw, mode=0o600):
    """Whole file or nothing, whatever interrupts it; repeatable."""
    from .installation import directory, new_file
    with directory(directory_path) as parent:
        temporary = name + '.tmp'
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        new_file(parent, temporary, raw, mode)
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)


def transaction_unit(review, review_path):
    """(path, body) of the temporary unit. It runs the sealed capsule kept with the review."""
    from .installation import unit_word
    unit = Path(review['serviceUnit']['path'])
    path = unit.with_name('ouf-registry-token-upgrade-' + str(review['attempt']) + '-' + review['logicalOwnerScopeHash'][:24] + '.service')
    lines = ['[Unit]', 'Description=OUF Registry credential owner upgrade, temporary: completes it or restores, then removes itself',
             'After=network-online.target', 'Wants=network-online.target', 'StartLimitIntervalSec=0', '',
             '[Service]', 'Type=exec', 'User=root', 'Group=root', 'UMask=0077',
             'ExecStart=:' + unit_word(review['executables']['python']['path']) + ' -I -B -S '
             + unit_word(review['capsuleSource']['path']) + ' upgrade-transaction ' + unit_word(str(review_path)) + ' ' + digest(review),
             'Restart=on-failure', 'RestartForceExitStatus=SIGTERM SIGHUP', 'RestartSec=5', '',
             '[Install]', 'WantedBy=multi-user.target', '']
    return path, '\n'.join(lines).encode('ascii')


def persist_enablement(unit_path):
    """systemctl does not flush the links it changes; a power loss must not undo them."""
    from .installation import directory
    with directory(Path(unit_path).parent / 'multi-user.target.wants') as links:
        os.fsync(links)


def claimed(review):
    parent = Path(review['configuration']['destinations']['installationRoot']).parent
    return os.path.lexists(parent / claim_name(review))


def unused_attempt(review):
    """Refuse a number already used, or lower than one used, and name the next free one."""
    parent = Path(review['configuration']['destinations']['installationRoot']).parent
    used = [number for number in range(1, 10) for action in ('', 'issue-')
            if os.path.lexists(parent / claim_name(dict(review, attempt=number), action))]
    last = max(used, default=0)
    require(last < 9, 'NO_UPGRADE_ATTEMPT_NUMBER_LEFT')
    require(review['attempt'] > last, 'UPGRADE_ATTEMPT_ALREADY_USED_PREPARE_ATTEMPT_' + str(last + 1))


def keep_named_owner(review, runner):
    """This attempt has nothing to settle: the installation that the global fence
    names must be enabled and running, unless its own transaction is at work."""
    from .installation import read_object
    path, _ = installed_now(review['predecessor']['globalFence']['path'])
    unit = Path(read_object(path)['serviceUnitPath'])
    own, _ = transaction_unit(review, '/unused/review.json')
    enabled = unit.parent / 'multi-user.target.wants'
    others = [p for p in enabled.glob('ouf-registry-token-upgrade-*-' + review['logicalOwnerScopeHash'][:24] + '.service')
              if p.name != own.name]
    if not others:
        systemctl(review, ['daemon-reload'], runner)
        systemctl(review, ['enable', '--now', unit.name], runner)
        persist_enablement(unit)


def read_outcome(review, review_path):
    from .installation import read_object
    path = Path(review_path).parent / 'outcome.json'
    if not os.path.lexists(path):
        return None
    value = read_object(path)
    require(value.get('schema') == OUTCOME_SCHEMA and value.get('reviewHash') == digest(review), 'EXACT_UPGRADE_OUTCOME_REQUIRED')
    return value


def published(review):
    """v2 has put its own token on disk, even if killed before recording it."""
    from .guard import protected_file
    c = review['configuration']
    try:
        row = _read(c['destinations']['ledgerRoot'])
        if row['publications'] >= 1:
            return True
        binding = c['ownerInputs']['binding']
        raw = protected_file(Path(binding['output_directory']) / binding['output_member'], 16384, modes=(0o440,))
        return row['candidateHash'] is not None and row['candidateHash'] == hashlib.sha256(raw).hexdigest()
    except (FileNotFoundError, Denied):
        return False  # never started, or a ledger that v2 would rebuild from zero


def _read(path):
    from .store import Store
    store = Store(path)
    try:
        return store.read()
    finally:
        store.close()


def switch(review, to_v2):
    """Bring the three fences to one side from any point of the other direction.
    The side being left is closed before the other one is opened."""
    from .installation import read_object
    c, pred = review['configuration'], review['predecessor']
    old, new = pred['fence']['value'], c['fenceBinding']['value']
    steps = [(pred['globalFence']['path'], pred['globalFence']['value'], new),
             (pred['fence']['path'], old, dict(old, active=False)),
             (c['fenceBinding']['path'], dict(new, active=False), new)]
    for path, before, after in steps if to_v2 else reversed(steps):
        source, target = (before, after) if to_v2 else (after, before)
        if not to_v2 and path == c['fenceBinding']['path']:
            try:
                current = read_object(path)
            except (OSError, ValueError, Denied):
                continue  # interrupted while being created: v2 cannot have started
        else:
            current = read_object(path)
        if current != target:
            cas(path, source, target)


def in_service(review, runner, sleep=time.sleep):
    """One predecessor process keeps the common lock: its guard passed and it works."""
    c = review['configuration']
    unit = Path(review['predecessor']['unit']['path']).name
    inode = str(os.stat(c['destinations']['commonInvocationLock']).st_ino)
    deadline, since, owner = time.monotonic() + IN_SERVICE_WAIT_SECONDS, None, None
    while time.monotonic() < deadline:
        _, out = systemctl(review, ['show', unit, '--property=MainPID', '--value', '--no-pager'], runner)
        pid = out.strip()
        rows = [line.split() for line in Path('/proc/locks').read_text().splitlines()]
        held = pid != '0' and any(len(r) >= 6 and r[1] == 'FLOCK' and r[4] == pid and r[5].split(':')[-1] == inode for r in rows)
        if not held or pid != owner:
            since, owner = time.monotonic() if held else None, pid if held else None
        elif time.monotonic() - since >= IN_SERVICE_SECONDS:
            return True
        sleep(1)
    return False


def forward(review, runner):
    v1, v2 = review['predecessor']['unit']['path'], review['serviceUnit']['path']
    systemctl(review, ['disable', '--now', Path(v1).name], runner)
    switch(review, True)
    systemctl(review, ['enable', '--now', Path(v2).name], runner)
    persist_enablement(v2)


def settle(review, runner, sleep=time.sleep):
    """Status of the attempt once one owner, and only one, is in service.

    Repeatable from every point: it looks at what is on disk, never at how far
    the interrupted run had gone. Raising means "not yet": the unit runs again.
    """
    from .installation import read_object
    c, pred = review['configuration'], review['predecessor']
    v1, v2 = pred['unit']['path'], review['serviceUnit']['path']
    if not claimed(review):
        keep_named_owner(review, runner)
        return 'REFUSED_NOTHING_CHANGED'
    if read_object(pred['globalFence']['path']) not in (pred['globalFence']['value'], c['fenceBinding']['value']):
        keep_named_owner(review, runner)
        return 'SUPERSEDED_BY_A_LATER_ATTEMPT'
    systemctl(review, ['daemon-reload'], runner)
    if not published(review):
        if os.path.lexists(v2):
            systemctl(review, ['disable', '--now', Path(v2).name], runner, check=False)
            wait_inactive(review, v2, runner, sleep)
    if published(review):
        forward(review, runner)
        return 'V2_ACTIVE_PUBLISHED'
    switch(review, False)
    systemctl(review, ['reset-failed', Path(v1).name], runner, check=False)
    systemctl(review, ['enable', Path(v1).name], runner)
    persist_enablement(v1)
    systemctl(review, ['start', Path(v1).name], runner, check=False)
    c1 = read_object(pred['configurationPath'], expected=pred['configurationSha256'])
    if retained_counter(c1)[1] and in_service(review, runner, sleep) and retained_counter(c1)[1]:
        return 'PREDECESSOR_BACK_IN_SERVICE'
    # It cannot serve (blocked or damaged ledger, or it does not stay up). A
    # complete v2 is better: it keeps trying by itself until it publishes.
    try:
        complete = read_object(Path(c['destinations']['installationRoot']) / 'installation-result.json')['complete'] is True
    except (OSError, ValueError, Denied):
        complete = False
    if complete:
        forward(review, runner)
        return 'V2_KEPT_NOT_YET_PUBLISHED'
    # Nobody renews: never a final outcome. The unit tries again until the
    # predecessor serves or a later attempt takes over.
    require(False, 'PREDECESSOR_NOT_YET_BACK_IN_SERVICE')


def first_publication(review, runner, sleep=time.sleep):
    systemctl(review, ['daemon-reload'], runner)
    systemctl(review, ['start', Path(review['serviceUnit']['path']).name], runner)
    deadline = time.monotonic() + review['maximumInitialPublicationWaitSeconds']
    while not published(review):
        require(time.monotonic() < deadline, 'V2_NOT_YET_PUBLISHED')
        sleep(0.5)


def transaction(review, review_path, signers, runner=subprocess.run, sleep=time.sleep):
    """Body of the temporary unit. `signers` loads the approved authority and the attestor.

    Without a claim nothing has been touched yet and the approved install runs;
    with a claim a previous run was interrupted and only settle() is allowed.
    """
    global effects_begun
    from .installation import directory
    from .durable import public_code
    parent = Path(review['configuration']['destinations']['installationRoot']).parent
    with directory(parent) as files:
        # Two attempts never act together; a later one waits here for the earlier.
        lock = os.open('operational-upgrade-' + review['logicalOwnerScopeHash'] + '.lock',
                       os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=files)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        outcome = read_outcome(review, review_path)
        if outcome is None:
            effects_begun, reason = True, 'UPGRADE_INTERRUPTED'
            if not claimed(review):
                try:
                    install(review, *signers(), runner=runner, sleep=sleep)
                    first_publication(review, runner, sleep)
                    reason = 'PUBLISHED'
                except Exception as error:
                    reason = public_code(error, 'UPGRADE_FAILED_PRIVATE_DETAILS_REDACTED')
            status = settle(review, runner, sleep)
            outcome = {'schema': OUTCOME_SCHEMA, 'status': status, 'complete': status == 'V2_ACTIVE_PUBLISHED',
                       'reason': reason, 'reviewHash': digest(review), 'attempt': review['attempt'],
                       'runtimeEffectsMayBePartial': False, 'automaticReplayAllowed': False, 'releaseAcceptance': False}
            put(Path(review_path).parent, 'outcome.json', encoded(outcome))
        remove_transaction_unit(review, review_path, runner)
        return outcome
    finally:
        os.close(lock)


def remove_transaction_unit(review, review_path, runner):
    from .installation import directory
    path, _ = transaction_unit(review, review_path)
    systemctl(review, ['disable', path.name], runner, check=False)
    with directory(path.parent) as units:
        try:
            os.unlink(path.name, dir_fd=units)
        except FileNotFoundError:
            pass
        os.fsync(units)
    systemctl(review, ['daemon-reload'], runner)


def launch(review, review_path, check_authority, runner=subprocess.run, sleep=time.sleep):
    """Operator side: hand the approved attempt to the temporary unit, then only watch.

    Losing this process changes nothing. Running it again reports the outcome.
    """
    global effects_begun
    outcome = read_outcome(review, review_path)
    if outcome is None:
        if not claimed(review):
            check_authority()
            effects_begun = True
            path, body = transaction_unit(review, review_path)
            put(path.parent, path.name, body, 0o644)
            systemctl(review, ['daemon-reload'], runner)
            systemctl(review, ['enable', path.name], runner)
            persist_enablement(path)
            systemctl(review, ['start', '--no-block', path.name], runner)
        effects_begun = True
        while outcome is None:
            sleep(0.5)
            outcome = read_outcome(review, review_path)
    effects_begun = False
    return outcome


# --- capsule actions ---------------------------------------------------------

ACTIONS = ('upgrade-prepare', 'upgrade-preflight', 'upgrade-issue', 'upgrade-install', 'upgrade-transaction')


def preflight(review, review_path):
    """Everything that can be refused later, checked now. Reads only.

    The approved window lasts 900 seconds and an attempt is used only once: no
    foreseeable refusal may come after the approval.
    """
    from .guard import authenticator
    from .installation import source_custody, key_isolation
    from .authority import authority_metadata, ROLES
    from tools.semantic_provider_deployment_authentication import DER_PREFIX
    from tools.semantic_provider_deployment_signing import ExistingEd25519Signer
    pred = rebind(review)
    source_custody(review)
    retained, able = retained_counter(pred['configuration'])
    profile, policy = authority_metadata(review['authorityInputs'], review['verification'])
    key_isolation(review['configuration'], [v['path'] for v in profile['keyBindings'].values()])
    c, root = review['configuration'], Path(review_path).parent
    unused_attempt(review)
    ctx = review['verification']['context']
    installed = Path(c['destinations']['installationRoot'])
    used = (installed, c['destinations']['ledgerRoot'], c['serviceUnitPath'], root / 'authority',
            transaction_unit(review, review_path)[0], root / 'outcome.json')
    require(not any(os.path.lexists(path) for path in used), 'UPGRADE_ATTEMPT_ALREADY_USED')
    verifier = authenticator(review['verification'], root)
    expiry = []
    require(verifier.read_policy() == encoded(policy), 'SIGNING_MANDATE_CHANGED')
    for owner, role, issuer in ROLES:
        key = [k for k in policy['keys'] if k['keyRef'] == profile['keyRefs'][owner]][0]
        require(role in key['roles'] and key['issuerRef'] == ctx[issuer]
                and key['expiresAt'] >= time.time() + 2 * review['maximumInstallationSeconds'], 'SIGNING_MANDATE_EXPIRES_TOO_SOON')
        signer = ExistingEd25519Signer(profile['keyBindings'][owner], profile['keyRefs'][owner], verifier,
                                       {'role': role, 'issuerRef': ctx[issuer], 'installationRef': ctx['installationRef'],
                                        'entityRef': ctx['entityRef']})
        signer.key_raw()
        require(signer.native(['pkey', '-in', signer.key['path'], '-pubout', '-outform', 'DER'], 52)
                == DER_PREFIX + bytes.fromhex(key['publicKey']), 'SIGNING_KEY_PUBLIC_MANDATE_DRIFT')
        expiry.append(key['expiresAt'])
    unit = unit_state(review, review['predecessor']['unit']['path'])
    require(verifier.read_policy() == encoded(policy), 'SIGNING_MANDATE_CHANGED')
    require(min(expiry) >= time.time() + 2 * review['maximumInstallationSeconds'], 'SIGNING_MANDATE_EXPIRES_TOO_SOON')
    return {'schema': 'ouf.registry-operational-upgrade-preflight.v1', 'status': 'UPGRADE_PREFLIGHT_PASSED',
            'reviewHash': digest(review), 'attempt': review['attempt'], 'signingMandateExpiresAt': min(expiry),
            'predecessorCumulativeAttempts': retained, 'predecessorAbleToRenew': able,
            'predecessorUnit': unit, 'runtimeEffectsDispatched': 0}


def issue(review, review_path):
    """The HUMAN approval is the exact review hash given as argument, compared by
    operator() with the prepared review. Then the installer's two roles sign it."""
    from .guard import authenticator
    from .installation import (AUTHORITY_SCHEMA, HUMAN_SCHEMA, DECISION, SignedInstallation, directory, new_file,
                               review_scope)
    from .authority import authority_metadata
    from tools.semantic_provider_deployment_signing import ExistingEd25519Signer
    global effects_begun
    preflight(review, review_path)
    effects_begun = True
    profile, _ = authority_metadata(review['authorityInputs'], review['verification'])
    now = int(time.time())
    ctx = review['verification']['context']
    value = {'schema': AUTHORITY_SCHEMA, 'scope': review_scope(review), 'issuedAt': now, 'expiresAt': now + 900,
             'installationRef': ctx['installationRef'], 'entityRef': ctx['entityRef'],
             'automaticReplayAllowed': False, 'budgetReset': False, 'releaseAcceptance': False}
    raw = encoded(value)
    human = {'schema': HUMAN_SCHEMA, 'reviewHash': digest(review), 'authorityHash': hashlib.sha256(raw).hexdigest(),
             'decision': DECISION, 'state': 'ACTIVE', 'issuedAt': now, 'expiresAt': now + 900}
    root = Path(review_path).parent
    parent = Path(review['configuration']['destinations']['installationRoot']).parent
    with directory(parent) as files:
        new_file(files, claim_name(review, 'issue-'), encoded({'reviewHash': digest(review), 'authorityHash': hashlib.sha256(raw).hexdigest(),
                                           'automaticReplayAllowed': False}))
    with directory(root) as files:
        os.mkdir('authority', 0o700, dir_fd=files)
        os.fsync(files)
    with directory(root / 'authority') as files:
        new_file(files, 'authority.json', raw)
        new_file(files, 'human.json', encoded(human))
        verifier = authenticator(review['verification'], root / 'authority')
        verifier.check_window(now, now + 900)
        for role, key in (('DEPLOYMENT_INTENT', 'intentIssuerRef'), ('FINAL_DEPLOYMENT_APPROVAL', 'approvalIssuerRef')):
            require(time.time() < now + 900, 'FINITE_UPGRADE_ISSUANCE_WINDOW_EXPIRED')
            signer = ExistingEd25519Signer(profile['keyBindings']['installer'], profile['keyRefs']['installer'], verifier,
                                           {'role': role, 'issuerRef': ctx[key], 'installationRef': ctx['installationRef'],
                                            'entityRef': ctx['entityRef']})
            new_file(files, hashlib.sha256(raw).hexdigest() + '.' + role + '.json', signer.sign(raw))
        SignedInstallation(review, raw, {'path': str(root / 'authority' / 'human.json'), 'sha256': digest(human)},
                           digest(human), verifier)
        receipt = {'schema': 'ouf.registry-operational-installation-issued.v1', 'reviewHash': digest(review),
                   'authorityHash': hashlib.sha256(raw).hexdigest(), 'humanHash': digest(human),
                   'runtimeEffectsDispatched': 0, 'installationAuthorityIssued': True, 'tokenGrants': 0,
                   'automaticReplayAllowed': False, 'budgetReset': False, 'releaseAcceptance': False}
        new_file(files, 'issued.json', encoded(receipt))
        return receipt


def operator(delivery, argv, capsule_path):
    import sys
    from .installation import (directory, new_file, read_object, load_installation_authority, key_isolation,
                               MANDATE_LEDGER_ROOT)
    from .guard import protected_file
    from .authority import authority_metadata
    require(bool(argv) and argv[0] in ACTIONS, 'ONE_EXACT_UPGRADE_ACTION_REQUIRED')
    if argv[0] == 'upgrade-prepare':
        from tools.semantic_policy_token_owner.iam_governance_intake import executable
        from tools.semantic_policy_token_owner.iam_owner_action import stdlib_binding
        require(len(argv) == 2 and re.fullmatch('[1-9]', argv[1]) is not None, 'EXACT_UPGRADE_ATTEMPT_REQUIRED')
        binding = delivery['case']['inputs']
        inputs = read_object(binding['path'], expected=binding['sha256'])
        public = inputs['review']['authorityInputs']
        python = executable(str(Path(sys.executable).resolve(strict=True)))
        require(python['path'] == public['executables']['python']['path'], 'SAME_UPGRADE_PYTHON_PATH_REQUIRED')
        library = stdlib_binding()  # custody of every file; its hash is recorded, not compared
        logical = inputs['review']['scopes']['semanticRegistryPostbootOwner']['logicalOwnerScopeHash']
        parent = Path(binding['path']).parent.parent
        config_path, config_sha = installed_now(inputs['retainedFence']['path'])
        pred = predecessor(config_path, config_sha, inputs['retainedFence']['path'])
        verification = dict(pred['configuration']['verification'])
        verification.setdefault('mandateLedgerRoot', MANDATE_LEDGER_ROOT)
        profile, _ = authority_metadata(public, verification)
        require(Path(config_path).parent.parent == parent
                and pred['fence']['value']['logicalOwnerScopeHash'] == logical, 'SAME_LOGICAL_REGISTRY_OWNER_REQUIRED')
        capsule = protected_file(capsule_path, 2097152, modes=(0o400, 0o600))
        executables = {'python': python, 'openssl': executable(public['executables']['openssl']['path'])}
        executables['systemctl'] = executable(str(Path('/usr/bin/systemctl').resolve(strict=True)))
        authority_inputs = {'executables': executables, 'authorityProfile': public['authorityProfile'],
                            'stdlibHash': digest(library), 'stdlibFileCount': len(library['fileHashes'])}
        root = parent / ('semantic-registry-operational-upgrade-review-' + digest(
            {'predecessor': config_sha, 'sourceManifestHash': digest(delivery['sourceManifest']), 'attempt': argv[1]}))
        with directory(parent) as files:
            os.mkdir(root.name, 0o700, dir_fd=files)
            os.fsync(files)
        with directory(root) as files:
            new_file(files, 'capsule.py', capsule, 0o400)
            review = compose(pred, delivery['sourceManifest'], {'path': str(root / 'capsule.py'),
                             'sha256': hashlib.sha256(capsule).hexdigest()}, authority_inputs, attempt=int(argv[1]),
                             unit_parent='/etc/systemd/system', mandate_ledger_root=MANDATE_LEDGER_ROOT,
                             authority_public=public)
            key_isolation(review['configuration'], [v['path'] for v in profile['keyBindings'].values()])
            new_file(files, 'review.json', encoded(review), 0o600)
        return {'schema': 'ouf.registry-operational-upgrade-prepared.v1', 'status': 'UPGRADE_REVIEW_PREPARED',
                'privateReviewPath': str(root / 'review.json'), 'reviewHash': digest(review),
                'predecessorConfigurationHash': config_sha, 'attempt': int(argv[1]), 'runtimeEffectsDispatched': 0,
                'approving': {'newUnit': Path(review['serviceUnit']['path']).name,
                              'replacesUnit': Path(pred['unit']['path']).name,
                              'temporaryUnit': transaction_unit(review, root / 'review.json')[0].name,
                              'policy': review['configuration']['policy'],
                              'iamPermissionsOrEgressChanged': False, 'containersGatewayOrDatabaseChanged': False,
                              'windowSeconds': review['maximumInstallationSeconds']}}
    require(len(argv) == 3 and re.fullmatch('[a-f0-9]{64}', argv[2]) is not None, 'EXACT_PRIVATE_UPGRADE_REVIEW_REQUIRED')
    require(digest(read_object(argv[1])) == argv[2], 'APPROVED_HASH_IS_NOT_THE_PREPARED_REVIEW')
    review = read_object(argv[1], expected=argv[2])
    require(review['configuration']['sourceManifest'] == delivery['sourceManifest'], 'SAME_SEALED_UPGRADE_DELIVERY_REQUIRED')
    if argv[0] == 'upgrade-preflight':
        return preflight(review, argv[1])
    if argv[0] == 'upgrade-issue':
        return issue(review, argv[1])
    if argv[0] == 'upgrade-install':
        return launch(review, argv[1], lambda: load_installation_authority(review, argv[1]))
    return transaction(review, argv[1], lambda: signers(review, argv[1]))


def signers(review, review_path):
    """The approved authority and the existing attestor, loaded only to install."""
    from .installation import load_installation_authority, key_isolation
    from .authority import authority_metadata
    from tools.semantic_provider_deployment_signing import ExistingEd25519Signer
    profile, _ = authority_metadata(review['authorityInputs'], review['verification'])
    authority = load_installation_authority(review, review_path)
    key_isolation(review['configuration'], [v['path'] for v in profile['keyBindings'].values()])
    ctx = review['verification']['context']
    attestor = ExistingEd25519Signer(profile['keyBindings']['attestor'], profile['keyRefs']['attestor'], authority.verifier,
                                     {'role': 'CREATION_ATTESTATION', 'issuerRef': ctx['attestorRef'],
                                      'installationRef': ctx['installationRef'], 'entityRef': ctx['entityRef']})
    return authority, attestor
