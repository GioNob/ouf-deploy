"""D-155: every failure ends with a renewed token and nobody touching the host.

The host below does only what systemd does: it starts the worker again fifteen
seconds after it ended. Nothing else resets, edits or approves anything.
"""
import copy
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[3]))
from tools.semantic_registry_operational_owner_v2 import core as c

POLICY=c.RenewalPolicy(60,120,15,120,7,15,(1,2,4,8,16,32,60))
LIFE=300
Rejected=getattr(c,'Rejected',PermissionError)
Unavailable=getattr(c,'Unavailable',TimeoutError)


class Kill(BaseException):pass


class Host:
    """Clock, disk, IAM and process manager; `point` is where a kill can happen."""
    def __init__(self):
        self.wall=100000.0;self.mono=1000.0;self.boot='boot-1';self.disk=None;self.iam=None;self.iam_calls=[]
        self.guard_error=None;self.sequence=0;self.expiry={};self.worker=None;self.ended=-15.0
        self.points=0;self.kill_at=None;self.killed=False
        self.row=c.initial('a'*64,'b'*64,321,POLICY,self.boot,(self.wall,self.mono))
    def point(self):
        self.points+=1
        if self.points==self.kill_at:self.killed=True;raise Kill()
    # store
    def read(self):return copy.deepcopy(self.row)
    def assert_invocation(self):pass
    def cas(self,before,after):
        assert before==self.row
        self.point();self.row=copy.deepcopy(after);self.point()
    def rebuild(self,value):self.row=copy.deepcopy(value)
    # adapter
    def guard(self):
        if self.guard_error:raise self.guard_error
    def grant_and_admit(self,deadline):
        self.iam_calls.append(self.mono)
        if self.iam:raise self.iam
        self.point();self.sequence+=1;token='token-%d'%self.sequence
        self.expiry[hashlib.sha256(token.encode()).hexdigest()]=self.wall+LIFE
        self.point();return token,self.wall+LIFE
    def publish(self,token,attempt,token_hash):self.point();self.disk=token_hash;self.point()
    def published(self):return self.disk
    def verify_publication(self,token_hash):  # previous version's adapter contract
        if self.disk!=token_hash:raise c.Denied('OPERATIONAL_INPUT_HASH_CHANGED')
    def readmit_existing(self,token_hash):
        self.verify_publication(token_hash);return self.row['tokenExpiresWall']
    # process manager and time
    def tick(self,seconds=1):
        self.wall+=seconds;self.mono+=seconds
        try:
            if self.worker is None:
                if self.mono-self.ended<15:return
                worker=c.Worker(self,self,POLICY,'a'*64,'b'*64,321,lambda:(self.boot,self.wall,self.mono))
                worker.start();self.worker=worker
            self.worker.step()
        except (Exception,Kill):self.worker=None;self.ended=self.mono
    def run(self,seconds):
        for _ in range(int(seconds)):self.tick()
    def reboot(self,seconds=60):
        self.worker=None;self.wall+=seconds;self.mono=20.0;self.boot+='x';self.ended=self.mono-15
    def usable(self):return self.disk is not None and self.expiry[self.disk]>self.wall


class Recovery(unittest.TestCase):
    def setUp(self):self.h=Host()
    def renewed(self,within):
        """A NEW token is published within the given seconds, and renewal then goes on."""
        before=self.h.sequence;self.h.run(within)
        self.assertGreater(self.h.sequence,before,self.h.row['state']+' '+self.h.row['reason'])
        self.assertTrue(self.h.usable());self.h.run(1200);self.assertTrue(self.h.usable())
        self.assertGreater(self.h.sequence,before+4)
    def test_iam_refuses_for_an_hour_then_accepts(self):
        self.h.run(30);self.h.iam=Rejected('IAM_REFUSED_HTTP_401');self.h.run(3600)
        self.assertFalse(self.h.usable());self.h.iam=None;self.renewed(305)
    def test_killed_while_the_request_is_in_flight_or_the_token_is_being_published(self):
        total=0
        while True:
            h=self.h=Host();h.kill_at=total+1;h.run(400)
            if not h.killed:break
            total+=1
            with self.subTest(point=total):self.assertTrue(h.usable());self.renewed(250)
        self.assertGreaterEqual(total,20)
    def test_iam_off_for_three_hours_then_back(self):
        self.h.run(30);self.h.iam=Unavailable('IAM_UNREACHABLE');self.h.run(3*3600);self.h.iam=None
        self.renewed(61)
    def test_single_refusal_never_leaves_the_consumer_without_a_token(self):
        self.h.run(30);self.h.iam=Rejected('IAM_REFUSED_HTTP_403');self.h.run(160);self.h.iam=None
        for _ in range(300):self.h.tick();self.assertTrue(self.h.usable())
    def test_wall_clock_goes_back_or_forward(self):
        for jump in (-7200,-60,60,7200):
            with self.subTest(jump=jump):
                self.h=Host();self.h.run(30);self.h.wall+=jump;self.renewed(20)
    def test_wall_clock_goes_back_during_an_outage(self):
        self.h.iam=Unavailable('IAM_UNREACHABLE');self.h.run(3000);self.h.wall-=86400;self.h.run(600)
        self.h.iam=None;self.renewed(61)
    def test_host_reboot_also_with_a_wrong_clock(self):
        for jump in (60,-86400,86400):
            with self.subTest(jump=jump):
                self.h=Host();self.h.run(400);self.h.reboot(jump);self.renewed(250)
    def test_custody_broken_for_two_hours_then_restored(self):
        self.h.run(30);self.h.guard_error=c.Denied('OPERATIONAL_OWNER_FENCE_CHANGED');calls=len(self.h.iam_calls)
        self.h.run(7200);self.assertEqual(len(self.h.iam_calls),calls)  # revoked: nothing is requested
        self.h.guard_error=None;self.renewed(20)
    def test_replaced_or_removed_token_is_not_used_and_is_issued_again(self):
        for value in (None,'f'*64):
            with self.subTest(value=value):
                self.h=Host();self.h.run(30);self.h.disk=value;self.h.expiry['f'*64]=0;self.renewed(3)
    def test_unexpected_error_is_retried(self):
        self.h.iam=ValueError('https://private.invalid secret');self.h.run(600)
        self.assertNotIn('secret',c.encoded(self.h.row).decode());self.h.iam=None;self.renewed(61)


if __name__=='__main__':unittest.main()
