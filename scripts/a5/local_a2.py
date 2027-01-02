"""Root-only, single-host lab custodian for the installed D-213 executor."""
import contextlib
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import sys

from scripts.a5 import diagnostics, machine as m
from scripts.a5.machine import require
from tools.module_release.contract import diagnostic, digest
from tools.module_release.messages import ROUTE_DENIALS
from tools.module_release.install_contract import SCHEMA
from tools.site_profile import foundation


def vote(work, name, pin, plan):
    path = work/("rilascio-"+name+".sha256")
    if not path.exists():
        print("Custode locale, esaminare", plan, "e depositare", pin, "in", path)
        raise TimeoutError
    m.checked_file(path, mode=0o600)
    require(path.read_text().strip() == pin, "Riesaminare piano e impronta in "+str(path))


LOCATION = r"/[A-Za-z]{1,40}@[a-z0-9_]{1,40}(?:[.]py)?:[0-9]{1,5}"
REFUSAL = rf"([A-Z][A-Z0-9_]{{1,59}})(?:{LOCATION})?"
PUBLIC_REASONS = "|".join(map(re.escape, sorted(ROUTE_DENIALS)))
CODE = rf"Codice (?:{REFUSAL}|{PUBLIC_REASONS})"
# Which Gateway resource, HTTP status and field names. The executor builds it without values.
GATEWAY_CONTEXT = (r"stage=[a-z-]{1,40} resource=[a-z_]{1,30}/[A-Za-z0-9._-]{1,120}(?: http=[0-9]{3})?"
                   r"(?: fields=[A-Za-z0-9_.$,\[\]-]{1,340})?")
JOURNAL_CONTEXT = (r"journal=[A-Za-z]{1,40} source=[a-z0-9_]{1,40}[.]py:[0-9]{1,5}"
                   r"(?: missing=(?![a-f0-9]{12,})[a-z][a-z0-9_.-]{0,47})?")
IDENT = r"[A-Za-z0-9._-]{1,64}"
RESOURCE = rf"[a-z_]{{1,30}}/{IDENT}"
RESIDUAL = (rf"(?:no-head|journal-unobserved|(?:PENDING|APPLIED)/run-[1-9][0-9]{{0,19}}"
            rf"(?:/{RESOURCE}=(?:read-back|unconfirmed))?)")
PAIR = rf"{IDENT}~{IDENT}"
DETAIL = (rf"(?:{GATEWAY_CONTEXT}|resource={RESOURCE}|retirement={IDENT}(?:~{IDENT})?"
          rf"|conflicts={PAIR}(?:,{PAIR}){{0,9}} remaining=[0-9]+)")
OWNER = (rf"owner=gateway residual={RESIDUAL}"
         rf"(?: GATEWAY_(?:ADMIN_REQUEST|EVIDENCE_UNPROVEN){LOCATION})?(?: {DETAIL})?")
CONTEXT = rf"(?:{OWNER}|{GATEWAY_CONTEXT}|{JOURNAL_CONTEXT})"


def show_context(context):
    if isinstance(context, str) and re.fullmatch(CONTEXT, context):
        print("Contesto "+context, flush=True)


def journal_context(error):
    point = getattr(error, "refused", None)
    if point:
        kind, _, source = point.partition(" ")
        missing = getattr(error, "missing", None)
        show_context(f"journal={kind} source={source}" + (" missing="+missing if missing else ""))


def refused(state, reason, context=None, *, locate=diagnostic):
    """The executor's codes hold no values: show them now and at every later attempt."""
    value = str(reason) if isinstance(reason, Exception) else reason
    value = value if isinstance(value, str) else ""
    if value in ROUTE_DENIALS:
        code = "A2_REFUSED"
    elif re.fullmatch(REFUSAL, value) and diagnostics.code(value):
        code = diagnostics.code(value)
    else:
        code = "A2_REFUSED"
        # Older records may have no traceback. Identify the reader, never guess the origin.
        value = f"{code}/Held@local_a2.py:{sys._getframe().f_lineno}"
        if isinstance(reason, Exception):
            located = locate(code, reason)
            if re.fullmatch(REFUSAL, located) and not located.endswith("@unknown:0"):
                value = located
    print("Codice "+value, flush=True)
    show_context(context)
    error = m.Stop("A2 locale — controllare il giornale "+str(state))
    error.code = code
    return error


def gateway_fields(batch):
    ci = batch["access"]["gatewayCI"]
    return dict(operation="gateway-release", sourceRun=str(ci["runId"]), sourcePr=str(ci["pullRequest"]),
                sourceCommit=ci["sourceCommit"], artifact=str(ci["artifactId"]))


def job(batch, flow, plan):
    step = flow["next"]
    if step["workflow"] == "d213-databases.yml":
        return "banche", dict(operation="d213-databases")
    if step["workflow"] == "module-install.yml":
        return step["step"], dict(operation="module-install", module=step["step"], schema=SCHEMA)
    require(step["workflow"] == "gateway-release.yml", "Completare "+step["step"])
    fields = gateway_fields(batch)
    if flow["steps"][4]["done"] or step.get("run") == number(plan, "apertura"):
        return "apertura", dict(fields, opening="chatbot")
    return "gateway", fields


def number(plan, name):
    # Disjoint from normal run names in this empty, local-only installation.
    return str(10**19 + int(digest([plan,name])[:15], 16))


def private_opening(host, state):
    """Under the A2 lock, admit only this custodian's interrupted APERTO."""
    from tools.platform_restart import identity
    head = identity.read(state/"gateway-head")
    if not head or head.get("status") != "PENDING":
        return None
    run = number(host.plan, "apertura")
    require(head == dict(status="PENDING", phase="apply", run=run),
            "Riconciliare la transazione Gateway con il suo proprietario")
    sys.path.insert(0, str(state.parent/"lib"))
    try:
        import gateway_operation as gateway
        import mandate
        import store
        cfg = store.complete_policy(state.parent)
        done = host.state["done"]
        require(cfg == store.read(host.live/"a2.json") and digest(cfg) == done["catalogo"],
                "Profilo di apertura cambiato")
        batch = store.read(host.live/"d213.json")
        directory = state/run
        binding = dict(installation=host.plan, custode=host.c["custodian"], commit=cfg["commit"])
        require(store.read(directory/"custode") == binding, "Custode di apertura discordante")
        pin = digest(store.read(directory/"gateway.plan"))
        vote(host.work, "apertura", pin, directory/"gateway.plan")
        req = dict(gateway_fields(batch), opening="chatbot", commit=cfg["commit"],
                   attempt="1", run=run, phase="apply", digest=pin)
        mandate.validate(req, cfg)
        owner = gateway.GatewayRelease(cfg, state, req)
        plan = owner.opening_snapshot(digest([binding, req]))
        require(gateway.same_gateway(plan["generation"], dict(cid=done["gateway"]))
                and plan["ci"] == batch["access"]["gatewayCI"] and plan.get("ingress"),
                "Generazione Gateway di apertura discordante")
        with gateway.connect(cfg["gateway"]) as (_, live):
            require(gateway.same_gateway(plan["generation"], live), "Identità Gateway cambiata")
        owner.close_ingress(plan)
        return run
    except mandate.Held as exc:
        raise refused(state, exc) from None
    finally:
        sys.path.pop(0)


@contextlib.contextmanager
def locked():
    """Same installation and executor locks for both local owners."""
    import fcntl
    from scripts.a5.services import A2
    with contextlib.ExitStack() as stack:
        installation = os.open(A2.parent, os.O_DIRECTORY)
        stack.callback(os.close, installation)
        fcntl.flock(installation, fcntl.LOCK_SH | fcntl.LOCK_NB)
        sys.path.insert(0, str(A2/"lib"))
        stack.callback(sys.path.pop, 0)
        import mandate
        import store
        try:
            lock = stack.enter_context(store.trusted(A2/"lock", private=True).open("rb"))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            cfg = store.complete_policy(A2)
        except mandate.Held as exc:
            raise refused(A2/"state", exc) from None
        yield cfg, A2/"state"


def advance(host, batch, flow):
    require(host.local and host.c["custodian"] == host.r["custode"]
            and os.geteuid() == 0 and sys.flags.isolated, "Richiesto custode locale")
    with locked() as (cfg, state):
        import mandate
        import store
        phase = host.draft if batch["status"] == "DRAFT" else (
            host.live if batch["ontopia"]["phase"] == "ACKED" else host.created)
        require(cfg == store.read(phase/"a2.json") and batch == store.read(phase/"d213.json"),
                "Verificare il profilo A2 installato e la distinta")
        try:
            execute(host, cfg, batch, flow, state)
        except mandate.Held as exc:
            # Only the installed contract recognizes frames under A2/lib.
            from module_release.contract import diagnostic as installed_location
            context = getattr(exc, "public_context", None)  # Already free of values.
            raise refused(state, exc, context, locate=installed_location) from None


def execute(host, cfg, batch, flow, state):
    import d213
    import gateway_bundle
    import gateway_operation
    import mandate
    import module_operation
    import store
    from module_release.operation import confirm

    name, fields = job(batch, flow, host.plan)
    run = number(host.plan, name)
    parent = number(host.plan, "banche")
    directory = state/run
    binding = dict(installation=host.plan, custode=host.c["custodian"], commit=cfg["commit"])
    require(flow["next"].get("run", run) == run, "Riconciliare la finestra A2 esistente")
    if name == "banche":
        path = host.work/"finestra.json"
        if not path.exists():
            end = datetime.now(timezone.utc)+timedelta(hours=host.r["windowHours"])
            foundation.put(path, m.seed.canonical(dict(binding, until=end.strftime("%Y-%m-%dT%H:%M:%SZ"))))
        record = store.read(path)
        fields["until"] = record["until"]
        require(record == dict(binding, until=fields["until"]), "Riesaminare la finestra locale")
    elif name != "apertura":
        fields["windowRun"] = parent
    request = dict(fields, commit=cfg["commit"], attempt="1", run=run, phase="plan")
    request["digest"] = mandate.intent(request)
    gateway = fields["operation"] == "gateway-release"
    plan = directory/("gateway.plan" if gateway else "plan")

    def origin(path, req):
        require(path.name == parent and store.read(path/"custode") == binding and
                req["operation"] == "d213-databases" and req["until"] == store.read(host.work/"finestra.json")["until"],
                "Finestra locale di un altro custode")
        vote(host.work, "banche", digest(store.read(path/"plan")), path/"plan")
        vote(host.work, "bootstrap", digest(store.read(path/"apply.result")), path/"apply.result")

    class LocalGateway(gateway_operation.GatewayRelease):
        def publisher(self, profile, req, token):
            # The authority artifact identifies M8. The release ZIP is produced
            # from that same checkout and pinned independently by the D-213 plan.
            ci = batch["access"]["gatewayCI"]
            require(profile["source"] == {k:ci[k] for k in ("repository","workflow")}
                    and ci == host.site["access"]["gateway"]["ci"], "Verificare provenienza Gateway")
            archive = store.trusted(host.root/"inbox"/(ci["zipSha256"]+".zip"), private=True)
            require(archive.stat().st_size <= gateway_bundle.LIMIT, "Verificare archivio Gateway")
            return ci, gateway_bundle.verify(archive.read_bytes(), ci, profile["values"])

    def dispatch(req):
        mandate.validate(req, cfg)
        review = digest([binding, req])
        if "windowRun" in req:
            review = d213.bind_window(cfg, state, req, origin)
        if not directory.exists():
            require(req["phase"] == "plan", "Manca la pianificazione A2")
            store.begin_plan(directory)
        elif not any(directory.iterdir()):
            store.save(directory/"approvals", [])
        confirm(directory, "custode", binding)
        ledger = store.read(directory/"approvals")
        if req["phase"] != "plan" and "windowRun" not in req:
            if ledger == [] and req["phase"] == "apply":
                if name == "apertura":
                    require(not (directory/"gateway.snapshot").exists()
                            and not any(directory.glob("gateway.apply.*")), "Voto di apertura discordante")
                store.consume_approval(directory, "apply", 1)
            else:
                require(ledger == ["apply"], "Verificare l'approvazione A2")
        else:
            require(ledger == [], "Approvazione già consumata")
        if name == "banche":
            result = d213.execute(cfg, state, req, review)
        elif gateway:
            result = LocalGateway(cfg, state, req).execute(review, None)
        else:
            runner = cfg["runnerName"]
            identity = mandate.install_host(req, cfg, runner, state)
            if req["phase"] == "plan":
                confirm(directory, "plan.host", identity)
            else:
                confirm(state, "install-host-"+req["digest"], identity)
            confirm(directory, req["phase"]+".execution",
                    mandate.install_execution(req, runner, int(run), review))
            result = module_operation.ModuleInstall(cfg, state, req).execute(review)
        if result["status"] == "RETRY":
            raise TimeoutError
        return result

    for path in sorted(directory.glob("*.held")):
        row = store.read(path)
        context = row.get("public_context")
        if context is None and row.get("owner") == "gateway" and isinstance(row.get("residual"), str):
            # Previous versions saved these two parts separately, without the resource.
            context = "owner=gateway residual=" + row["residual"]
            if isinstance(row.get("diagnostic"), str):
                context += " " + row["diagnostic"]
        raise refused(directory, row.get("reason"), context)
    if not plan.exists():
        require(dispatch(request)["status"] == "PLANNED", "Verificare piano "+name)
    record = store.read(plan)
    if name == "apertura":
        require(store.read(directory/"gateway.plan.review") == dict(request=request, review=digest([binding, request])),
                "Piano di apertura di un altro custode")
    pin = digest(record if gateway or name == "banche" else record["plan"])
    vote(host.work, name, pin, plan)
    result = dispatch(dict(request, phase="apply", digest=pin))
    require(result["status"] == ("APPLIED" if gateway else "READY"), "Verificare esito "+name)
    if name == "banche":
        vote(host.work, "bootstrap", result["digest"], directory/"apply.result")
        result = dispatch(dict(request, phase="bootstrap", digest=result["digest"]))
        require(result["status"] == "CREATED", "Verificare bootstrap")
    print("Ricevuta A2 locale", name, result["status"])
