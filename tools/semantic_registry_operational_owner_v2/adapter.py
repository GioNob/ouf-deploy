"""Actual existing-IAM transport and atomic publisher; no credential provisioning.

The sealed dependency closure stops on any refusal. This adapter only decides
WHICH failure it was, temporary or refused; core decides when to ask again.
"""
from contextlib import contextmanager
import copy
import hashlib
import http.client
import os
import re
import ssl
import stat
import urllib.parse
from pathlib import Path
from .core import require, Denied, Rejected, Unavailable, number
from .guard import InstalledGuard, protected_file
from .store import Store
from tools.semantic_policy_token_owner.producer import (Binding, CredentialFile, HttpsGrant, AtomicTokenFile,
                                                       protected_directory, token_response)
from tools.semantic_policy_token_owner.iam_admission import (IamProfile, PinnedIamOpener, OnlineIamAdmission,
                                                             _Connection, _Deadline, _Response)
from tools.semantic_lease_recovery.bounded_recovery import Permanent, Temporary


class IamTransport(PinnedIamOpener):
    """Same pinned peer, hostname, CA and deadline; failures are told apart.

    4xx and redirects: the IAM understood and refused. 408, 425, 429, 5xx, a
    reply that is not JSON, or a broken connection: the IAM is not answering now.
    `failure` is a fixed code for the public status, never a message.
    """
    failure=None;turn=0

    def unavailable(self,reason,retry_after=0):
        self.failure=reason;return Temporary('SERVICE_UNAVAILABLE',retry_after=retry_after)

    def refused(self,reason):
        self.failure=reason;return Permanent('PERMANENT_FAILURE')

    def open(self,request,timeout):
        self.failure=None;self.trust_digest();p=self.profile;url=request.full_url;method=request.get_method()
        require((url==p.issuer+'/.well-known/openid-configuration' and method=='GET' and request.data is None)
                or (url in(p.token_endpoint,p.introspection_endpoint) and method=='POST'),'EXACT_IAM_REQUEST_REQUIRED')
        parts=urllib.parse.urlsplit(url);deadline=_Deadline(self.clock,timeout)
        address=p.peer_addresses[self.turn%len(p.peer_addresses)]
        connection=_Connection(parts.hostname,parts.port or 443,address,self.context,deadline);response=None
        try:
            connection.connect()
            headers={'Host':parts.netloc,'Accept':'application/json','Connection':'close'}
            if method=='POST':headers['Content-Type']='application/x-www-form-urlencoded'
            connection.request(method,parts.path,body=request.data,headers=headers)
            response=connection.getresponse();deadline.remaining();code=response.status
            if code!=200:
                if 300<=code<500 and code not in(408,425,429):raise self.refused('IAM_REFUSED_HTTP_'+str(code))
                wait=response.getheader('Retry-After','').strip()
                raise self.unavailable('IAM_UNAVAILABLE_HTTP_'+str(code),int(wait) if re.fullmatch('[0-9]{1,9}',wait) else 0)
            if response.getheader('Content-Type','').split(';',1)[0].strip().lower()!='application/json':
                raise self.unavailable('IAM_REPLY_IS_NOT_JSON')
            return _Response(connection,response,deadline,False)
        except BaseException as error:
            try:
                if response is not None:response.close()
            finally:connection.close()
            if isinstance(error,ssl.SSLCertVerificationError):raise self.refused('IAM_CERTIFICATE_NOT_TRUSTED') from None
            if isinstance(error,(OSError,http.client.HTTPException)):
                self.turn+=1 # A later attempt may use another approved address.
                raise self.unavailable('IAM_UNREACHABLE') from None
            raise


class ExpiryAdmission(OnlineIamAdmission):
    """Retain only exp after the unchanged online validator accepts the response."""
    def __init__(self,profile,credential,transport,clock):
        # The sealed constructor accepts only its own exact transport class.
        require(type(transport) is IamTransport and transport.profile==profile,'PINNED_IAM_TRANSPORT_REQUIRED')
        super().__init__(profile,credential,PinnedIamOpener(profile,clock,context=transport.context),clock)
        self.transport=transport;self.response_expiry=None;self.verified_expiry=None

    def request(self,url,deadline,data=None):
        value=super().request(url,deadline,data)
        if url==self.profile.introspection_endpoint:
            self.response_expiry=value.get('exp') if type(value) is dict else None
        return value

    def admit(self,token,valid_until_monotonic,deadline):
        self.response_expiry=self.verified_expiry=None
        result=super().admit(token,valid_until_monotonic,deadline)
        require(result is True and type(self.response_expiry) is int,'AUTHENTICATED_TOKEN_EXPIRY_REQUIRED')
        self.verified_expiry=self.response_expiry
        return result


class NativeAdapter:
    def __init__(self,guard,store,clock):
        require(type(guard) is InstalledGuard and type(store) is Store,'ACTUAL_INSTALLED_GUARD_AND_LEDGER_REQUIRED')
        self.owner,self.store,self.clock=guard,store,clock
        inputs=guard.configuration['ownerInputs']
        self.binding=Binding(**inputs['binding']);p=copy.deepcopy(inputs['iamProfile'])
        for name in ('required_scopes','allowed_scopes','peer_addresses'):p[name]=tuple(p[name])
        self.profile=IamProfile(**p);self.profile.match(self.binding)
        self.credential=CredentialFile(Path(inputs['credentialPath']))
        self.pair_clock=lambda:self.clock()[1:]
        ca=guard.configuration['tlsCa']
        require(type(ca) is dict and set(ca)=={'path','sha256'},'EXACT_OPERATIONAL_PUBLIC_CA_BINDING_REQUIRED')
        ca_raw=protected_file(ca['path'],4194304,expected=ca['sha256'],modes=(0o400,0o440,0o444,0o600,0o640,0o644))
        context=ssl.create_default_context(cadata=ca_raw.decode('ascii'))
        self.transport=IamTransport(self.profile,self.pair_clock,context=context)
        require(self.transport.trust_digest()==inputs['tlsTrustHash'],'EXISTING_IAM_CA_TRUST_CHANGED')
        self.grant_transport=HttpsGrant(self.pair_clock,opener=self.transport)
        self.admission=ExpiryAdmission(self.profile,self.credential,self.transport,self.pair_clock)
        self.writer=AtomicTokenFile(self.binding);self.pending=None
        self.remove_unfinished()

    def remove_unfinished(self):
        """A killed writer leaves a private temporary that no consumer reads.

        Both lifetime locks are held, so nobody is writing it; while it exists
        the sealed publisher refuses the directory, and would do so forever.
        """
        self.store.assert_invocation();b=self.binding
        with protected_directory(b.output_directory,gid=b.output_gid,mode=0o750) as directory:
            for name in os.listdir(directory):
                if re.fullmatch('[.]token-[0-9a-f]{32}',name) is None:continue
                info=os.stat(name,dir_fd=directory,follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1,'OWN_UNFINISHED_TOKEN_REQUIRED')
                os.unlink(name,dir_fd=directory);os.fsync(directory)

    @contextmanager
    def outcomes(self):
        """Translate the sealed closure's failures into the two that core knows."""
        self.transport.failure=None
        try:yield
        except Temporary as error:raise Unavailable(self.transport.failure or error.code,error.retry_after) from None
        except Permanent as error:raise Rejected(self.transport.failure or error.code) from None

    def authority_guard(self):
        self.owner.guard();self.store.assert_invocation()
        require(self.transport.trust_digest()==self.owner.configuration['ownerInputs']['tlsTrustHash'],
                'OPERATIONAL_IAM_TRUST_CHANGED')

    def guard(self):
        self.authority_guard()
        try:self.writer.check_custody()
        except Permanent:raise Denied('TOKEN_OUTPUT_CUSTODY_CHANGED') from None

    def grant_and_admit(self,deadline):
        self.guard();self.pending=None
        with self.outcomes():
            self.admission.prepare(deadline)
            secret=self.credential.read();self.guard()
            _,wall,mono=self.clock()
            response=self.grant_transport.request(self.binding,secret,deadline)
            token,seconds=token_response(response,self.binding)
            self.admission.admit(token,mono+seconds,deadline)
        expiry=min(wall+seconds,self.admission.verified_expiry)
        self.guard()
        require(number(expiry),'VERIFIED_OPERATIONAL_TOKEN_WINDOW_REQUIRED')
        self.pending={'hash':hashlib.sha256(token.encode()).hexdigest(),'expiresWall':expiry,
                      'expiresMono':mono+seconds,'deadline':deadline,'startedWall':wall,'startedMono':mono}
        return token,expiry

    def publish(self,token,attempt_id,token_hash):
        self.guard();value=self.pending;self.pending=None
        require(type(value) is dict and value['hash']==token_hash==hashlib.sha256(token.encode()).hexdigest()
                and type(attempt_id) is str and len(attempt_id)==64,'ONE_ADMITTED_PUBLICATION_ONLY')
        def before_replace():
            # AtomicTokenFile owns and checks its exact temporary FD/name and
            # old destination around this callback. Its normal idle-directory
            # check must not reject the publisher's own in-flight temporary.
            # Authority, source, credentials, fence and ledger stay checked.
            self.authority_guard();_,wall,mono=self.clock()
            if not (value['startedWall']<=wall and value['startedMono']<=mono<value['deadline']
                    and min(value['expiresWall']-wall,value['expiresMono']-mono)>=self.binding.minimum_remaining):
                raise Unavailable('TOKEN_PUBLICATION_WINDOW_ELAPSED')
        before_replace()
        with self.outcomes():self.writer.publish(token,before_replace)

    def published(self):
        """Hash of the complete token now on disk, or None. Core compares it with its ledger."""
        self.guard()
        try:raw=protected_file(Path(self.binding.output_directory)/self.binding.output_member,16384,modes=(0o440,))
        except FileNotFoundError:return None
        return hashlib.sha256(raw).hexdigest()
