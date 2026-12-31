"""Synthetic custody and process interruptions on the dedicated D-213 runner."""
import contextlib
import io
import os
from pathlib import Path
import re
import sys

import custode_macchina as custode
from scripts.a5 import local_a2, services
from tools.module_release.contract import digest
from tools.row_model_profiles import load, require
from tools.site_profile import foundation, window


class AvvioComplete(Exception):
    """The next operation needs the HUMAN identity in the permessi step."""


def approved(host, action):
    """Only repeat a request after the custodian independently bound its vote."""
    while True:
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                return action()
        except TimeoutError:
            request = custode.request(output.getvalue(), host.work, host.state["pending"])
            if not request:
                raise
            name, _ = custode.approve(host, request)
            if name == "rilascio-banche":
                cut(host, "gateway")
        finally:
            for line in output.getvalue().splitlines():
                if re.fullmatch(local_a2.CODE, line) or re.fullmatch("Contesto "+local_a2.CONTEXT, line):
                    print("Motivo", line, flush=True)


class Host(services.Host):
    """A5 with the runner's paths, private networks and laboratory identities."""
    def __init__(self, lab, site, cfg, label, engine, issue):
        from prova_iam import RETURN
        self.lab, self.root, self.site = lab, lab/"new", site
        self.work = self.root/"servizi"
        self.work.mkdir(mode=0o700, exist_ok=True)
        self.users = self.root/"clients"
        self.draft, self.created, self.live = (lab/name for name in ("draft","created","live"))
        self.local = True
        self.c = dict(network=site["postgres"]["network"], generation=lab.name,
                      iamKind=site["access"]["iamKind"], custodian="laboratorio")
        self.r = dict(mode="locale", ambiente="laboratorio", custode="laboratorio", windowHours=3)
        self.inputs = dict(routes=None)
        self.cfg = cfg
        self.cfg["iam"] = dict(callback=RETURN, admin="lab")
        self.docker, self.issue = engine, issue
        self.machine_done = dict(reti=load(lab/"networks.json"))
        self.a2 = load(cfg["a2Base"])
        self.plan = digest([label, site, self.a2, self.r, self.machine_done])
        self.journal = self.work/"prova.json"
        self.state = load(self.journal) if self.journal.exists() else dict(plan=self.plan,done={},pending=None)
        require(self.state["plan"] == self.plan, "Piano del laboratorio cambiato")

    def compile(self, folder):
        return super().compile(folder, bench=True)

    def verify_draft(self):
        require(digest(self.compile(self.draft)) == self.state["done"]["distinta"], "Distinta cambiata")

    def next_job(self, batch, *, flow=None):
        if flow is None:
            flow = window.window(batch, services.A2/"state", routes=self.inputs["routes"])
        name, _ = local_a2.job(batch, flow, self.plan)
        dispatch = super().next_job
        with observe(self, name):
            approved(self, lambda: dispatch(batch, flow=flow))
        if name in ("onboarding", "semantic", "mcp"):
            cut(self, name)

    def authorization(self, final):
        if getattr(self,"step",None) == "accendi":
            raise AvvioComplete
        target = self.work/("human-active.sha256" if final else "human-bootstrap.sha256")
        if not target.exists():
            require(getattr(self, "step", None) == "permessi", "Manca la decisione HUMAN")
            review = self.work/"pubblica.review.json"
            first = not final and not review.exists()
            name = target.stem
            source = self.created/"authorization.json"
            request = name, source, custode.calculate(self, name, source)
            try:
                custode.approve(self, request)
            except TimeoutError:
                if not first or not review.exists():
                    raise
                custode.approve(self, request)
        super().authorization(final)

    def stage(self, name, action=None):
        done = self.state["done"]
        if name in done:
            return done[name]
        require(self.state["pending"] in (None,name), "Fase interrotta diversa")
        self.state["pending"] = name
        services.profile.save(self.journal, self.state)
        perform = action or (lambda: self.reconcile(name, None))
        result = approved(self, perform) if name in ("a2","banche","iam","catalogo") else perform()
        require(result is not None, "Ricevuta di fase mancante")
        done[name] = result
        self.state["pending"] = None
        services.profile.save(self.journal, self.state)
        return result

    def resume_opening(self):
        if self.state["pending"] == "apertura":
            # A5 must pass through the previous phase even with APERTO pending.
            expected = self.state["done"]["moduli"]
            require(self.reconcile("moduli", expected) == expected, "M8 cambiato")
        self.stage("apertura")


CUTS = ("gateway","onboarding","semantic","udp","mcp","apertura")


def interrupt(host, event, frame):
    # Observe the installed store, never replace save, its locks or its fsync.
    if frame.f_code.co_name != "save" or event not in ("call","return"):
        return
    if Path(frame.f_code.co_filename) != services.A2/"lib/store.py":
        return
    state = services.A2/"state"
    path, value = frame.f_locals["path"], frame.f_locals["value"]
    if event == "call" and path == state/"module-udp.installed" and value["run"] == local_a2.number(host.plan,"udp"):
        cut(host, "udp")
    if event == "return" and path == state/"gateway-head" and value == dict(
            phase="apply",status="PENDING",run=local_a2.number(host.plan,"apertura")):
        cut(host, "apertura")


@contextlib.contextmanager
def observe(host, name):
    if name not in ("udp","apertura") or marker(host,name).exists():
        yield
        return
    require(sys.getprofile() is None, "Osservatore di processo occupato")
    sys.setprofile(lambda frame,event,arg: interrupt(host,event,frame))
    try:
        yield
    finally:
        sys.setprofile(None)


def marker(host, name):
    return host.work/("stacco-"+name+".json")


def evidence(host, name):
    state = services.A2/"state"
    job = "banche" if name == "gateway" else name
    run = local_a2.number(host.plan,job)
    folder = state/run
    vote = (host.work/("rilascio-"+job+".sha256")).read_text().strip()
    if name == "apertura":
        plan = load(folder/"gateway.plan")
        require(plan.get("stage") == "APERTO" and plan == load(folder/"gateway.snapshot")
                and load(folder/"approvals") == ["apply"] and digest(plan) == vote, "Piano APERTO diverso")
        return dict(run=run, vote=vote)
    if name == "gateway":
        plan = load(folder/"plan")
        cid = plan["gateway"]["generation"]["cid"]
        require(digest(plan) == vote and cid == host.state["done"]["gateway"], "Fotografia Gateway diversa")
        return dict(run=run, vote=vote, cid=cid)
    batch = load((host.live if name == "mcp" else host.created)/"d213.json")
    ready = window.install_receipt(batch, state, name) or window.native_ready(batch, state, name)
    require(ready and ready == load(folder/"apply.result") and ready["planSha256"] == vote
            and digest(load(folder/"plan")["plan"]) == vote and load(folder/"approvals") == [],
            "Ricevuta READY diversa")
    return dict(run=run, vote=vote, cid=ready["cid"], receipt=digest(ready))


def started(host, cid):
    require(re.fullmatch("[a-f0-9]{64}", cid), "CID non valido")
    value = host.docker("inspect","--type","container","-f","{{.State.Running}} {{.State.StartedAt}}",cid)
    running, since = value.split()
    require(running == "true", "Servizio fermo")
    return since


def cut(host, name):
    state = services.A2/"state"
    record = evidence(host,name)
    if name == "apertura":
        require(load(state/"gateway-head") == dict(status="PENDING",phase="apply",run=record["run"]),
                "Apertura non pendente")
    else:
        if name == "udp":
            require(not (state/"module-udp.installed").exists(), "Puntatore già pubblicato")
        if name in ("gateway","onboarding"):
            require(not (state/"gateway-head").exists(), "AVVIO già pubblicato")
        cid = record["cid"]
        record["started"] = started(host,cid)
        if name == "mcp":
            host.health(0)
        host.docker("stop","--time","40",cid)
        if name == "mcp":
            host.health(2)
    foundation.put(marker(host,name), services.profile.canonical(record))
    print("Stacco", name, file=sys.stderr, flush=True)
    os._exit(76)


def verify_cut(host, name):
    record = load(marker(host,name))
    previous = record.pop("started",None)
    require(record == evidence(host,name), "Run, voto o ricevuta cambiati")
    state = services.A2/"state"
    if name == "apertura":
        head = load(state/"gateway-head")
        require(head["run"] == record["run"] and head["status"] == "APPLIED", "APERTO non ripreso")
    else:
        require(previous and previous != started(host,record["cid"]), "Riavvio non osservato")
        if name != "gateway":
            require(load(state/("module-"+name+".installed"))["run"] == record["run"], "Run modulo diverso")


def verify_window(host):
    state = services.A2/"state"
    batch = load(host.live/"d213.json")
    flow = window.window(batch,state)
    require(all(row["done"] for row in flow["steps"][:-1]) and
            digest(batch) == host.state["done"]["apertura"], "Finestra D-213 incompleta")
    for name in CUTS:
        verify_cut(host,name)
    for name in (*services.d213.MODULES,"gateway","apertura","banche","bootstrap"):
        job = "banche" if name == "bootstrap" else name
        folder = state/local_a2.number(host.plan,job)
        source = ("apply.result" if name == "bootstrap" else
                  "gateway.plan" if name in ("gateway","apertura") else "plan")
        vote = "rilascio-"+name
        require(custode.calculate(host,vote,folder/source) == (host.work/(vote+".sha256")).read_text().strip(),
                "Approvazione diversa")
    print("OK finestra",flush=True)
