import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[3]))
from tools.semantic_registry_operational_owner_v2 import core as c
from tools.semantic_registry_operational_owner_v2.service import Reporter


POLICY=c.RenewalPolicy(60,90,15,60,7,30,(1,2,4,8,16,32,60))


class Memory:
    def __init__(self,row):self.value=copy.deepcopy(row);self.saved=[];self.damage=None
    def read(self):
        if self.damage:raise c.LedgerUnusable(self.damage)
        return copy.deepcopy(self.value)
    def assert_invocation(self):pass  # Explicit store collaborator; real flocks tested separately.
    def cas(self,before,after):
        if before!=self.value:raise c.Denied('CAS_CONFLICT')
        self.value=copy.deepcopy(after);self.saved.append(copy.deepcopy(after))
    def rebuild(self,value):self.value=copy.deepcopy(value);self.damage=None


class Clock:
    def __init__(self):self.boot='boot-a';self.wall=10000;self.mono=1000
    def __call__(self):return self.boot,self.wall,self.mono
    def advance(self,n):self.wall+=n;self.mono+=n


class Adapter:
    def __init__(self,clock):self.clock=clock;self.grants=0;self.publications=0;self.token_hash=None;self.error=None;self.guard_error=None;self.life=300
    def guard(self):
        if self.guard_error:raise self.guard_error
    def grant_and_admit(self,deadline):
        self.grants+=1
        if self.error:raise self.error
        return 'fixture-token-'+str(self.grants),self.clock.wall+self.life
    def publish(self,token,attempt_id,token_hash):self.publications+=1;self.token_hash=token_hash
    def published(self):return self.token_hash


class Core(unittest.TestCase):
    def setUp(self):
        self.clock=Clock();self.store=Memory(c.initial('a'*64,'b'*64,321,POLICY,'boot-a',(10000,1000)))
        self.adapter=Adapter(self.clock);self.worker=self.build()
    def build(self):return c.Worker(self.store,self.adapter,POLICY,'a'*64,'b'*64,321,self.clock,jitter=lambda:1)
    def active(self):self.worker.start();return self.worker.step()
    def restart(self):self.worker=self.build();self.worker.start();return self.worker.step()

    def test_complete_table_state_by_event(self):
        V,O,T,C,R=c.STATES
        expected={ # STARTED CLOCK DUE LEASE_CURRENT RESERVED UNAVAILABLE REJECTED
            V:(V,V,V,O,R,T,C), O:(V,V,V,O,R,T,C), T:(T,T,V,O,R,T,C), C:(V,V,V,O,R,T,C), R:(R,R,V,O,R,T,C)}
        self.assertEqual({s:tuple(c.TRANSITIONS[s][e] for e in c.EVENTS) for s in c.STATES},expected)
        self.assertEqual(set(c.TRANSITIONS),set(c.STATES))
        for state in c.STATES:
            self.assertEqual(set(c.TRANSITIONS[state]),set(c.EVENTS))
            self.assertEqual(c.TRANSITIONS[state]['DUE'],V)  # no terminal state
    def test_reserve_durable_before_one_grant_and_before_publication(self):
        r=self.active();self.assertEqual((r['cumulativeAttempts'],r['attempts']),(322,1))
        self.assertEqual([(x['state'],x['candidateHash'] is None) for x in self.store.saved],
                         [('VERIFY',True),('RECONCILE',True),('RECONCILE',False),('OPERATIONAL',True)])
        self.assertEqual((self.adapter.grants,self.adapter.publications),(1,1));self.assertEqual(r['nextWall'],10210)
    def test_continuous_renewal_is_new_attempt_preserving_prior_and_counts(self):
        first=self.active();self.clock.advance(210);r=self.worker.step()
        self.assertEqual((r['cumulativeAttempts'],r['priorControlledAttempts'],r['publications']),(323,321,2))
        self.assertNotEqual(first['attemptId'],r['attemptId'])
    def test_refused_token_is_never_published_and_is_asked_again_every_five_minutes(self):
        self.adapter.error=c.Rejected('IAM_REFUSED_HTTP_403');r=self.active()
        self.assertEqual((r['state'],r['reason'],r['nextWall']),('CONFIGURATION_INVALID','IAM_REFUSED_HTTP_403',10300))
        self.clock.advance(299);self.worker.step();self.assertEqual(self.adapter.grants,1)
        self.clock.advance(1);self.adapter.error=None;self.assertEqual(self.worker.step()['state'],'OPERATIONAL')
    def test_refusal_is_checked_sooner_while_the_previous_token_still_serves(self):
        first=self.active();self.clock.advance(210);self.adapter.error=c.Rejected('IAM_REFUSED_HTTP_401');r=self.worker.step()
        self.assertEqual((r['tokenHash'],self.adapter.token_hash),(first['tokenHash'],first['tokenHash']))
        self.assertEqual(r['nextWall'],10270)
    def test_restart_after_refusal_asks_at_once(self):
        self.adapter.error=c.Rejected('IAM_REFUSED_HTTP_401');self.active();self.clock.advance(1);self.adapter.error=None
        self.assertEqual(self.restart()['state'],'OPERATIONAL')
    def test_growing_waits_with_jitter_up_to_sixty_seconds(self):
        self.adapter.error=c.Unavailable('IAM_UNREACHABLE');self.worker.start();waits=[]
        for _ in range(9):
            r=self.worker.step();self.assertEqual(r['state'],'TEMPORARY_WAIT')
            waits.append(r['nextWall']-self.clock.wall);self.clock.advance(waits[-1])
        self.assertEqual(waits,[1,2,4,8,16,32,60,60,60]);self.worker.jitter=lambda:0
        self.assertEqual(self.worker.step()['nextWall']-self.clock.wall,45)
        self.adapter.error=None;self.clock.advance(60);self.assertEqual(self.worker.step()['consecutiveFailures'],0)
    def test_retry_after_is_respected_also_across_restart_and_bounded(self):
        self.adapter.error=c.Unavailable('IAM_UNAVAILABLE_HTTP_429',120);self.assertEqual(self.active()['nextWall'],10120)
        self.clock.advance(119);self.restart();self.assertEqual(self.adapter.grants,1)
        self.clock.advance(1);self.adapter.error=c.Unavailable('IAM_UNAVAILABLE_HTTP_503',999999999)
        self.assertEqual(self.worker.step()['nextWall']-self.clock.wall,3600)
    def test_hourly_limit_does_not_reset_total_and_ends_by_itself(self):
        self.store.value['hourlyAttemptsWall']=[10000]*60;self.worker.start();r=self.worker.step()
        self.assertEqual((r['state'],r['reason'],r['cumulativeAttempts'],self.adapter.grants),('TEMPORARY_WAIT','HOURLY_ATTEMPT_RATE_LIMIT',321,0))
        self.clock.advance(3600);self.assertEqual(self.worker.step()['state'],'OPERATIONAL')
    def test_interrupted_publication_is_completed_from_disk_without_a_new_request(self):
        self.active();row=self.store.saved[-2];self.assertEqual(row['state'],'RECONCILE');self.store.value=row
        r=self.restart();self.assertEqual((r['state'],r['reason']),('OPERATIONAL','INTERRUPTED_PUBLICATION_COMPLETED'))
        self.assertEqual((self.adapter.grants,r['tokenHash']),(1,self.adapter.token_hash))
    def test_interrupted_before_publication_requests_a_new_token(self):
        self.active();self.store.value=self.store.saved[-2];self.adapter.token_hash=None
        self.assertEqual(self.restart()['state'],'OPERATIONAL');self.assertEqual(self.adapter.grants,2)
    def test_restart_keeps_the_same_valid_token_and_needs_no_iam(self):
        first=self.active();self.clock.advance(5);self.adapter.error=c.Unavailable('IAM_UNREACHABLE');r=self.restart()
        self.assertEqual((r['state'],r['tokenHash'],r['nextWall']),('OPERATIONAL',first['tokenHash'],first['nextWall']))
        self.assertEqual(self.adapter.grants,1)
    def test_small_backward_step_keeps_hourly_attempts_ordered(self):
        self.store.value['hourlyAttemptsWall']=[10003];self.assertEqual(self.active()['state'],'OPERATIONAL')
    def test_legacy_rows_of_every_state_restart_by_themselves(self):
        for state in c.LEGACY_STATES:
            with self.subTest(state=state):
                self.setUp();row={k:v for k,v in self.store.value.items() if k not in('candidateHash','candidateExpiresWall')}
                row.update(schema=c.LEGACY_SCHEMA,state=state,attempts=4,cumulativeAttempts=325,hourlyAttemptsWall=[9000])
                row['attemptId']=c.attempt_id(row)
                if state in('BLOCKED','REVOKED'):row.update(nextWall=None,nextMono=None)
                if state=='ACTIVE':row.update(tokenHash='d'*64,tokenExpiresWall=10200,tokenExpiresMono=1200,nextWall=10100,nextMono=1100)
                self.store.value=row;r=self.restart()
                self.assertEqual((r['schema'],r['state'],r['cumulativeAttempts']),(c.LEDGER_SCHEMA,'OPERATIONAL',326))
    def test_damaged_ledger_is_set_aside_and_rebuilt_from_the_signed_installation(self):
        for damage in('missing','field','foreign'):
            with self.subTest(damage=damage):
                self.setUp()
                if damage=='missing':self.store.damage='OPERATIONAL_LEDGER_MISSING'
                elif damage=='field':self.store.value['attempts']=False
                else:self.store.value['installationHash']='c'*64
                r=self.restart();self.assertEqual((r['state'],r['installationHash']),('OPERATIONAL','a'*64))
    def test_unproven_custody_neither_writes_nor_requests(self):
        self.active();before=self.store.read();self.adapter.guard_error=c.Denied('OPERATIONAL_OWNER_FENCE_CHANGED')
        with self.assertRaises(c.Denied):self.worker.step()
        with self.assertRaises(c.Denied):self.build().start()
        self.assertEqual((self.store.read(),self.adapter.grants),(before,1))
    def test_too_short_token_is_refused_before_publication(self):
        self.adapter.life=70;r=self.active()
        self.assertEqual((r['reason'],self.adapter.publications),('ISSUED_TOKEN_LIFETIME_TOO_SHORT',0))
    def test_public_status_separates_process_from_token_and_hides_fingerprints(self):
        r=self.active();value=c.public_status(r,10000)
        self.assertEqual((value['processLive'],value['tokenUsable'],value['tokenRemainingSeconds'],value['nextAttemptInSeconds']),(True,True,300,210))
        self.assertEqual((value['state'],value['reason']),('OPERATIONAL','TOKEN_ATOMICALLY_PUBLISHED'))
        for secret in('a'*64,'b'*64,r['tokenHash'],r['attemptId']):self.assertNotIn(secret,json.dumps(value))
        self.assertEqual(c.public_status(r,10301)['tokenUsable'],False)
    def test_reporter_writes_changes_and_a_line_every_five_minutes(self):
        lines=[];now=[0];report=Reporter(lambda text,flush:lines.append(json.loads(text)),lambda:now[0]);r=self.active()
        for at,wall,count in((0,10000,1),(5,10005,1),(299,10299,1),(300,10299,2),(301,10300,3)):
            now[0]=at;report(r,wall);self.assertEqual(len(lines),count,at)
        self.assertFalse(lines[-1]['tokenUsable'])

if __name__=='__main__':unittest.main()
