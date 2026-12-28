"""Base mandates for installation only. No key reads, ledger writes or new signature format."""
import copy
from pathlib import Path
import re
import time

from tools.semantic_authority_mandates import mandates as M
from tools.semantic_provider_deployment_authentication import DetachedAuthenticator
from .core import encoded, require
from .contract import MANDATE_LEDGER_ROOT

ROLES = (('installer', 'DEPLOYMENT_INTENT', 'intentIssuerRef'),
         ('installer', 'FINAL_DEPLOYMENT_APPROVAL', 'approvalIssuerRef'),
         ('attestor', 'CREATION_ATTESTATION', 'attestorRef'))


def base_ledger(verification, now):
    ctx = verification['context']
    ledger = M.MandateLedger(verification['trustPolicy'], verification['mandateLedgerRoot'],
                             ctx['installationRef'], ctx['entityRef'], time.time).refresh(now)
    require(ledger.view()['anchor']['schema'] == M.BASE_ANCHOR_SCHEMA, 'BASE_MANDATE_ANCHOR_REQUIRED')
    return ledger


def current_policy(ledger, ctx, now):
    """In-memory input for the sealed signer and governance checks. Identity always comes from the anchor."""
    anchor = ledger.view()['anchor']
    keys = {}
    for owner, role, issuer in ROLES:
        matches = [k for k in anchor['keys'] if role in k['roles'] and k['issuerRef'] == ctx[issuer]]
        require(len(matches) == 1, 'UNIQUE_EXISTING_ROLE_KEY_REQUIRED')
        key = matches[0]
        ref = key['keyRef']
        require(not ledger.ever_revoked(ref), 'INSTALLATION_KEY_REVOKED')
        mandate = ledger.current(ref, role, now)
        current = dict(key, notBefore=mandate['notBefore'], expiresAt=mandate['expiresAt'])
        require(keys.setdefault(owner, current) == current, 'UNIQUE_EXISTING_ROLE_KEY_REQUIRED')
    require(len(anchor['keys']) == len(keys) == 2 and keys['installer']['keyRef'] != keys['attestor']['keyRef'],
            'EXACT_EXISTING_PUBLIC_POLICY_REQUIRED')
    return dict(anchor, keys=list(keys.values()))


def site_profile(inputs, verification):
    """Preserve postboot input pins and exact profile checks, using the current mandate windows."""
    from tools.semantic_policy_token_owner import iam_governance_intake as governance
    require(type(inputs) is dict and set(inputs) == {'authorityProfile', 'trustPolicy', 'context',
            'executables', 'stdlibHash', 'stdlibFileCount'}
            and inputs['authorityProfile'] == governance.PROFILE
            and inputs['trustPolicy'] == verification['trustPolicy'] == governance.POLICY
            and inputs['context'] == verification['context'] == governance.CONTEXT
            and verification['mandateLedgerRoot'] == MANDATE_LEDGER_ROOT
            and M.hashed(inputs['stdlibHash']) and type(inputs['stdlibFileCount']) is int
            and 1 <= inputs['stdlibFileCount'] <= 4096, 'EXACT_EXISTING_POSTBOOT_AUTHORITY_INPUTS_REQUIRED')
    programs = inputs['executables']
    require(type(programs) is dict and set(programs) == {'python', 'docker', 'openssl'},
            'COMPLETE_POSTBOOT_EXECUTABLE_BINDINGS_REQUIRED')
    for name, program in programs.items():
        fields = {'path', 'sha256', 'version'} if name == 'openssl' else {'path', 'sha256'}
        require(type(program) is dict and set(program) == fields and M.hashed(program['sha256'])
                and type(program['path']) is str and Path(program['path']).is_absolute()
                and '..' not in Path(program['path']).parts, 'EXACT_POSTBOOT_EXECUTABLE_BINDING_REQUIRED')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+[a-z]?', programs['openssl']['version']) is not None
            and verification['openssl']['path'] == programs['openssl']['path'], 'EXACT_POSTBOOT_OPENSSL_VERSION_REQUIRED')
    raw = governance.public_input(inputs['authorityProfile'])
    profile = M.decode(raw, 131072)
    require(encoded(profile) == raw, 'CANONICAL_POSTBOOT_AUTHORITY_JSON_REQUIRED')
    anchor_raw = governance.public_input(inputs['trustPolicy'])
    require(encoded(M.decode(anchor_raw)) == anchor_raw, 'CANONICAL_POSTBOOT_AUTHORITY_JSON_REQUIRED')
    return profile, governance.authority_metadata


def authority_metadata(inputs, verification=None):
    if verification is None:
        verification = dict(trustPolicy=inputs['trustPolicy'], context=inputs['context'],
                            openssl=inputs['executables']['openssl'], mandateLedgerRoot=MANDATE_LEDGER_ROOT)
    profile, validate = site_profile(inputs, verification)
    now = time.time()
    ledger = base_ledger(verification, now)
    policy = current_policy(ledger, verification['context'], now)
    validate(profile, policy, int(now))
    return profile, policy


class InstallationAuthenticator(DetachedAuthenticator):
    """Both sealed primitives read_policy before and after each signature.

    Pin the entire chain across those reads, including changes with identical
    effective windows. Durable receipt checks use only verify(), never this
    current view, so a missed renewal cannot invalidate a dated receipt.
    """
    def __init__(self, verification, directory, openssl):
        super().__init__(verification['trustPolicy'], str(directory), openssl, clock=time.time)
        self.verification = copy.deepcopy(verification)
        self.snapshot = None

    def ledger(self, now):
        ledger = base_ledger(self.verification, now)
        snapshot = ledger.snapshot()
        require(self.snapshot is None or self.snapshot == snapshot, 'MANDATE_LEDGER_CHANGED_DURING_INSTALLATION')
        self.snapshot = snapshot
        return ledger

    def read_policy(self):
        now = self.clock()
        return encoded(current_policy(self.ledger(now), self.verification['context'], now))

    def check_window(self, issued, expires):
        now = self.clock()
        require(issued <= now < expires and expires - issued == 900,
                'FRESH_EXACT_FINITE_OPERATIONAL_INSTALLATION_MANDATE_REQUIRED')
        ledger = self.ledger(now)
        ctx = self.verification['context']
        policy = current_policy(ledger, ctx, now)
        for key in policy['keys']:
            then = ledger.at(key['keyRef'], issued)
            require(then['state'] == 'ACTIVE' and then['notBefore'] <= issued
                    and min(then['expiresAt'], key['expiresAt']) >= expires,
                    'WHOLE_INSTALLATION_WINDOW_WITHIN_CURRENT_SCOPED_KEY_AUTHORITY_REQUIRED')
