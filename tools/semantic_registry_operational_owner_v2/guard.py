"""Operational root configuration and a shared lifetime publication fence.

A completed installation is durable configuration, not an extension of its
finite HUMAN execution window. Only the installer may create it. Runtime never
opens signing keys, initializes journals or changes a predecessor fence.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from .core import require, encoded, digest
from .store import identity, file_identity


RECEIPT_FIELDS={'schema','complete','configurationHash','proposalHash','sourceManifestHash',
    'operationalRenewalInstalled','priorControlledAttempts','serviceUnitPath','serviceUnitHash',
    'reviewHash','authorityHash','installationClaimHash','attestedAt'}


def protected_file(path, maximum, *, expected=None, modes=(0o400,0o600)):
    path=Path(path);fds=[];pins=[]
    require(path.is_absolute() and '..' not in path.parts and len(path.parts)<=48,'EXACT_OPERATIONAL_INPUT_PATH_REQUIRED')
    try:
        fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);fds.append(fd)
        for part in path.parts[1:-1]:
            info=os.fstat(fd);require(info.st_uid==0 and not info.st_mode&0o022,'ROOT_OPERATIONAL_INPUT_ANCESTRY_REQUIRED')
            parent=fd;fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            fds.append(fd);pins.append((parent,part,fd,identity(os.fstat(fd))))
        leaf=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd);fds.append(leaf)
        before=os.fstat(leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1
                and stat.S_IMODE(before.st_mode) in modes and 0<before.st_size<=maximum,
                'CUSTODIED_OPERATIONAL_INPUT_REQUIRED')
        chunks=[];count=0
        while count<before.st_size:
            block=os.read(leaf,min(65536,before.st_size-count));require(bool(block),'COMPLETE_OPERATIONAL_INPUT_REQUIRED')
            chunks.append(block);count+=len(block)
        raw=b''.join(chunks)
        require(file_identity(before)==file_identity(os.fstat(leaf))
                ==file_identity(os.stat(path.name,dir_fd=fd,follow_symlinks=False)), 'OPERATIONAL_INPUT_CHANGED')
        for parent,part,child,pin in pins:
            require(pin==identity(os.fstat(child))==identity(os.stat(part,dir_fd=parent,follow_symlinks=False)),
                    'OPERATIONAL_INPUT_ANCESTRY_CHANGED')
        require(expected is None or hashlib.sha256(raw).hexdigest()==expected,'OPERATIONAL_INPUT_HASH_CHANGED')
        return raw
    finally:
        for fd in reversed(fds):os.close(fd)


def private_json(path, expected=None):
    raw=protected_file(path,1048576,expected=expected)
    value=json.loads(raw);require(type(value) is dict and encoded(value)==raw,'CANONICAL_OPERATIONAL_INPUT_REQUIRED')
    return value


def system_program(path):
    """A program of the operating system as it is NOW: root's, writable by root only.

    Its hash is an observation, never a pin. Whoever can replace it is already
    root, and a normal security update must not stop the owner (D-155).
    """
    raw=protected_file(path,67108864,modes=(0o755,0o555))
    return {'path':str(path),'sha256':hashlib.sha256(raw).hexdigest()}


def observed_openssl(verification):
    """The sealed signature primitives, bound to the OpenSSL observed now.

    It still refuses a program that changes while in use: an update during the
    life of the process ends it, and the next start observes the new program.
    """
    program=system_program(verification['openssl']['path'])
    result=subprocess.run([program['path'],'version'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=5,env={'PATH':'/usr/bin:/bin','LC_ALL':'C','OPENSSL_CONF':'/dev/null'})
    version=re.match(rb'OpenSSL ([0-9]+[.][0-9]+[.][0-9]+[a-z]?)\b',result.stdout)
    require(result.returncode==0 and version is not None,'SYSTEM_OPENSSL_VERSION_UNPROVEN')
    return dict(program,version=version.group(1).decode('ascii'))


def authenticator(verification, signature_directory):
    from .authority import InstallationAuthenticator
    require('mandateLedgerRoot' in verification,'BASE_MANDATE_LEDGER_REQUIRED')
    return InstallationAuthenticator(verification,signature_directory,observed_openssl(verification))


def lock_custody(info):
    """The common lock is recognized by its path and custody. Device, inode and
    times may change across a reboot or a restore: they bind one process only."""
    require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
            and stat.S_IMODE(info.st_mode)==0o600,'CURRENT_LOGICAL_OWNER_COMMON_LOCK_REQUIRED')


class InstalledGuard:
    """The process manager pins configurationHash in its protected command line.

    root-only source/configuration custody is the ordinary operating-service
    trust boundary. The installation receipt records the finite authenticated
    deployment. Receipt v2 is dated: its signature stays valid if the attestor
    held the mandate at attestedAt and was never revoked (D-029, D-031).
    """
    def __init__(self, configuration_path, configuration_hash):
        self.path=Path(configuration_path);self.hash=configuration_hash
        self.configuration=private_json(self.path,configuration_hash)
        c=self.configuration
        require(set(c)=={'schema','proposalHash','sourceManifest','sources','ownerInputs','policy','destinations',
                         'priorControlledAttempts','predecessorInputsHash','fenceBinding','commonLockIdentity','verification','tlsCa','serviceUnitPath','hostBootIdPath'}
                and c['schema']=='ouf.registry-operational-token-configuration.v1'
                and c['priorControlledAttempts']==321, 'EXACT_INSTALLED_OPERATIONAL_CONFIGURATION_REQUIRED')
        self.fd=None;self.pid=None;self.prior=None;self.output=None
        v=c['verification']
        require(type(v) is dict and set(v)=={'trustPolicy','openssl','context','mandateLedgerRoot'}
                and type(v['mandateLedgerRoot']) is str and v['mandateLedgerRoot'].startswith('/'),
                'PUBLIC_INSTALLATION_VERIFICATION_PROFILE_REQUIRED')
        self.verifier=authenticator(v,self.path.parent/'receipt-signatures')
        self.metadata_guard()

    def metadata_guard(self):
        c=self.configuration
        require(private_json(self.path,self.hash)==c,'OPERATIONAL_CONFIGURATION_CHANGED')
        receipt=private_json(self.path.parent/'installed.json')
        require(receipt.get('schema')=='ouf.registry-operational-token-installation-receipt.v2'
                and set(receipt)==RECEIPT_FIELDS and type(receipt.get('attestedAt')) is int,
                'DATED_INSTALLATION_RECEIPT_REQUIRED')
        require(receipt.get('schema')=='ouf.registry-operational-token-installation-receipt.v2'
                and receipt.get('complete') is True and receipt.get('configurationHash')==self.hash
                and receipt.get('proposalHash')==c['proposalHash']
                and receipt.get('sourceManifestHash')==digest(c['sourceManifest'])
                and receipt.get('operationalRenewalInstalled') is True
                and type(receipt.get('priorControlledAttempts')) is int
                and 321<=receipt['priorControlledAttempts']<=1000000000, 'COMPLETED_OPERATIONAL_INSTALLATION_REQUIRED')
        # The retained counter is signed in the dated receipt (task-30b): the
        # configuration keeps the logical owner's 321 baseline, never the live count.
        require(self.prior in(None,receipt['priorControlledAttempts']),'SIGNED_RETAINED_COUNTER_CHANGED')
        self.prior=receipt['priorControlledAttempts']
        from .durable import verify_receipt
        require(verify_receipt(encoded(receipt),receipt['attestedAt'],c['verification'],
                               self.path.parent/'receipt-signatures',self.verifier) is True,
                'DURABLE_SCOPED_INSTALLATION_RECEIPT_SIGNATURE_REQUIRED')
        require(receipt.get('serviceUnitPath')==c['serviceUnitPath']
                and type(receipt.get('serviceUnitHash')) is str and len(receipt['serviceUnitHash'])==64,
                'SIGNED_OPERATIONAL_MANAGER_UNIT_BINDING_REQUIRED')
        protected_file(c['serviceUnitPath'],65536,expected=receipt['serviceUnitHash'],modes=(0o600,0o644))
        from .contract import SOURCE_NAMES
        manifest=c['sourceManifest']
        require(set(manifest['sourceHashes'])==SOURCE_NAMES,'COMPLETE_EXECUTING_OPERATIONAL_SOURCE_MANIFEST_REQUIRED')
        for name,sha in manifest['sourceHashes'].items():
            module=sys.modules.get(name)
            require(module is not None,'OPERATIONAL_SOURCE_MODULE_NOT_PRELOADED')
            qualified=getattr(module,'__qualified_source_sha256__',None)
            if qualified is not None:require(qualified==sha,'OPERATIONAL_EXECUTING_SOURCE_HASH_CHANGED')
            else:protected_file(module.__file__,1048576,expected=sha,modes=(0o400,0o600,0o644))
        require(private_json(c['fenceBinding']['path'])==c['fenceBinding']['value'],'OPERATIONAL_OWNER_FENCE_CHANGED')
        for source in c['sources']:
            require(type(source) is dict and set(source)=={'path','sha256','maximumBytes'},'EXACT_OPERATIONAL_SOURCE_BINDING_REQUIRED')
            require(type(source['maximumBytes']) is int and 1<=source['maximumBytes']<=67108864,'BOUNDED_OPERATIONAL_SOURCE_REQUIRED')
            own=Path(c['destinations']['installationRoot']) in Path(source['path']).parents
            # Our files are pinned; system programs only have to be root's.
            if own:protected_file(source['path'],source['maximumBytes'],expected=source['sha256'],modes=(0o400,0o600,0o644,0o755))
            else:protected_file(source['path'],source['maximumBytes'],modes=(0o755,0o555))
        owner=c['ownerInputs'];credential=Path(owner['credentialPath'])
        from tools.semantic_policy_token_owner.producer import protected_directory
        with protected_directory(credential.parent) as parent:
            info=os.stat(credential.name,dir_fd=parent,follow_symlinks=False)
            # A rotated credential is another file in the same root-only place;
            # it is read again at every attempt. Only its custody is required.
            require(info.st_uid==info.st_gid==0 and info.st_nlink==1
                    and stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o400,
                    'EXISTING_SERVICE_CREDENTIAL_CUSTODY_CHANGED')
        binding=owner['binding']
        with protected_directory(binding['output_directory'],gid=binding['output_gid'],mode=0o750) as directory:
            s=os.fstat(directory)
            # Path without links, owner, group and mode are checked just above.
            # Device and inode are observed at start and held for this process:
            # the installed numbers (outputDirectoryIdentity) are history, they
            # are not stable across reboots.
            observed=(s.st_dev,s.st_ino)
            require(self.output in(None,observed),'OPERATIONAL_TOKEN_OUTPUT_DIRECTORY_CHANGED')
            self.output=observed

    @contextmanager
    def invocation(self):
        require(self.fd is None,'NESTED_OPERATIONAL_COMMON_FENCE')
        from .installation import directory
        self.metadata_guard();path=Path(self.configuration['destinations']['commonInvocationLock'])
        with directory(path.parent) as parent:
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            lock_custody(os.fstat(fd))
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:require(False,'ANOTHER_LOGICAL_TOKEN_OWNER_IS_RUNNING')
            self.fd,self.pid=fd,os.getpid()
            self.guard();yield self
        finally:self.fd=None;self.pid=None;os.close(fd)

    def guard(self):
        require(self.fd is not None and self.pid==os.getpid(),'SAME_PROCESS_LOGICAL_OWNER_LIFETIME_FENCE_REQUIRED')
        self.metadata_guard()
        require(file_identity(os.fstat(self.fd))==file_identity(os.stat(self.configuration['destinations']['commonInvocationLock'],follow_symlinks=False)),
                'LOGICAL_OWNER_LOCK_REPLACED')
