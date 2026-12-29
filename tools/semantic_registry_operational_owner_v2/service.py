"""Foreground credential worker.

Whatever concerns the IAM is a state in the ledger and is waited for here, in a
live process. Whatever concerns local custody (installation, fence, mandates,
locks, files) ends the process: the manager starts it again after RestartSec,
for as long as it takes, with a fresh view of the bound files. No container
orchestration, Docker socket, endpoint discovery, policy change or activation.
"""
import os
from pathlib import Path
import signal
import threading
import time
from .core import Worker, RenewalPolicy, require, encoded, public_status
from .guard import InstalledGuard
from .store import Store
from .adapter import NativeAdapter

STATUS_SECONDS=300


def clocks(boot_id_path):
    return Path(boot_id_path).read_text().strip(),time.time(),time.monotonic()


class Reporter:
    """One public line at every change, and at least every five minutes."""
    def __init__(self,emit,monotonic=time.monotonic):
        self.emit,self.monotonic,self.last,self.at=emit,monotonic,None,0

    def __call__(self,row,wall):
        value=public_status(row,wall);key=(row['state'],row['reason'],row['version'],value['tokenUsable'])
        if key==self.last and self.monotonic()-self.at<STATUS_SECONDS:return
        self.emit(encoded(value).decode(),flush=True);self.last,self.at=key,self.monotonic()


def run(configuration_path,configuration_hash,emit=print):
    require(os.geteuid()==os.getegid()==0,'ROOT_OPERATIONAL_OWNER_REQUIRED')
    stop=threading.Event();handlers={};store=None
    for sig in(signal.SIGTERM,signal.SIGINT):handlers[sig]=signal.signal(sig,lambda *_:stop.set())
    try:
        guard=InstalledGuard(configuration_path,configuration_hash)
        c=guard.configuration;policy=dict(c['policy']);policy['failure_delays']=tuple(policy['failure_delays'])
        clock=lambda:clocks(c['hostBootIdPath'])
        policy=RenewalPolicy(**policy);store=Store(c['destinations']['ledgerRoot']);report=Reporter(emit)
        with guard.invocation(),store.invocation():
            adapter=NativeAdapter(guard,store,clock)
            worker=Worker(store,adapter,policy,configuration_hash,c['predecessorInputsHash'],guard.prior,clock)
            worker.start()
            while not stop.is_set():
                row=worker.step();report(row,time.time())
                # Five seconds between custody checks; sooner only when an attempt is due.
                stop.wait(min(5,max(0.2,row['nextMono']-time.monotonic())))
    finally:
        # Stopping never removes a valid token.
        if store is not None:store.close()
        for sig,handler in handlers.items():signal.signal(sig,handler)
