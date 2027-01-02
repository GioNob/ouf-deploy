"""Controlli del primo sito. Nessun identificativo o corpo HTTP nella ricevuta."""
from copy import deepcopy
import json
import subprocess
import time
from uuid import uuid4

from tools.site_profile import access, human, recovery, surfaces
from .readers import read
from .report import Drift, OK, expect


def inspect(src, report, plan, active):
    doc = src.document("pagine.json")
    tools = src.document("strumenti.json")
    expected = deepcopy(tools)
    try:
        surfaces.tool_pages(expected)
    except (ValueError, KeyError):
        raise Drift("strumenti o rinvii mancanti") from None
    report.compare(1, "strumenti e rinvii", expected == tools and doc["policyVersion"] == 2
                   and doc["pages"].keys() == human.MATRIX.keys(), "inventario incompleto")
    from tools.site_profile import continuity
    # A proposal is never evidence of a published permission.
    from tools.site_profile.authorization_step import compact
    current = dict(plan, bundle=compact(active), proposals=[dict(members=[])])
    for name, tool in tools.items():
        if name == "ouf.wait":
            continue
        client = "ths" if tool["permission"] in human.PROPOSALS.values() else "human"
        expect(tool.get("client", "human") == client, "Client diverso dalla matrice")
        actors = continuity.roles(current, tool["permission"], client=client)
        report.compare(1, name+" — accesso", active["version"] == 2 and bool(tool["roles"])
                       and set(tool["roles"]) <= actors, "ruolo dello strumento assente dalla policy pubblicata")
    for name in human.MATRIX:
        with report.reading(1, name):
            try:
                card = human.rights(name, plan, active)
            except (ValueError, KeyError, TypeError):
                raise Drift("manca il ruolo, il permesso o lo scope previsto") from None
            if name in human.PAGES:
                card["path"] = "/trusted-human/"+name+"/"
            report.compare(1, name, card == doc["pages"].get(name), "scheda diversa dai permessi pubblicati")
    off = set(surfaces.OUTSIDE)
    if src.site["access"]["control"]["nativeMode"] == "disabled":
        off.update(access.NATIVE)
    report.compare(2, "funzioni spente", set(doc["disabled"]) == off, "elenco non coerente")
    for name, why in surfaces.OUTSIDE.items():
        report.compare(2, name+" spento", doc["disabled"].get(name) == why, "funzione fuori perimetro")


def healthy(state, result, last, now):
    return state == "active" and result == "success" and last > 0 and 0 <= now-last <= 90


def maintenance(report, clock=time.monotonic, pause=time.sleep):
    from hashlib import sha256
    from pathlib import Path
    meta = json.loads(read(recovery.DEST/"installation.json"))
    source = Path(recovery.__file__).with_name("mcp_maintenance.py")
    expect(read(recovery.STATE/source.name) == source.read_bytes(), "Manutenzione MCP diversa dalla consegna")
    units = recovery.maintenance_units(meta["python"], sha256(source.read_bytes()).hexdigest())

    def prop(unit, key):
        return subprocess.check_output(["systemctl", "show", "ouf-mcp-maintenance."+unit,
                                        "--property", key, "--value"], timeout=10, stderr=subprocess.PIPE,
                                       text=True).strip()

    for name, body in units.items():
        path = recovery.UNITS/name
        suffix = path.suffix[1:]
        expect(read(path) == body.encode("ascii") and prop(suffix, "FragmentPath") == str(path)
               and prop(suffix, "NeedDaemonReload") == "no" and not prop(suffix, "DropInPaths"),
               "unità di manutenzione MCP diversa dalla generazione")

    def cycled():
        return prop("timer", "UnitFileState") == "enabled" and healthy(
            prop("timer", "ActiveState"), prop("service", "Result"),
            int(prop("service", "ExecMainExitTimestampMonotonic"))/1e6, time.monotonic())
    # After a start the first cycle may still wait for MCP or for the guardian's lock. The next ones come every minute.
    end = clock()+150
    while not (well := cycled()) and clock() < end:
        pause(5)
    report.compare(5, "manutenzione MCP abilitata e ultimo ciclo riuscito", well,
                   "timer spento, ciclo fallito o troppo vecchio")


def round_trip(current, save):
    version, original = current()
    trial = deepcopy(original)
    defaults = trial["defaults"]
    defaults["frequencyMinutes"] = 120 if defaults.get("frequencyMinutes") == 60 else 60
    try:
        save(version, trial)
        expect(current() == (version+1, trial), "modifica dei tempi non confermata")
    finally:
        observed = current()
        if observed != (version, original):
            expect(observed == (version+1, trial), "tempi modificati da altri, ripristino sospeso")
            save(version+1, original)
            expect(current() == (version+2, original), "ripristino dei tempi non confermato")


def certificates(person, url, bench):
    headers = {"Origin":person.public, "Referer":url}

    def current():
        doc = person.send(url+"api/settings").json()
        headers[doc["csrfHeader"]] = doc["csrfToken"]
        changes = doc["page"]["changes"]
        return (changes[0]["version"], changes[0]["to"]) if changes else (0, dict(defaults={}, rows={}))

    def submit(action, payload, status):
        response = person.send(url+"api/"+action, "POST", expected=(403, 422), headers=headers, json=payload)
        expect(response.status_code == status, "esito inatteso sui tempi dei certificati")

    def save(version, settings):
        submit("settings", dict(settings=settings, commandKey=str(uuid4()), expectedVersion=version, confirmed=True), 204)

    version, settings = current()
    submit("preview", settings, 204)
    invalid = deepcopy(settings)
    invalid["defaults"]["frequencyMinutes"] = 0
    submit("preview", invalid, 422)
    expect(current() == (version, settings), "anteprima con effetti persistenti")
    if bench:
        round_trip(current, save)


def session_rights(session, user):
    """Gli scope del client sono comuni. Sono i ruoli effettivi che distinguono le persone."""
    from .prove_access import NOBODY
    managed = set(session.plan["roles"].values())
    requested = set(session.plan["scopes"]["ths"])
    doc = session.people.document(session.users[user], "ths", requested)
    _, claims = session.parts(doc["access_token"])
    expected = set() if user == NOBODY else {user}
    refs = claims.get("externalRoleRefs", [])
    return (claims.get("tenant_id") == session.plan["tenant"] and claims.get("ouf_actor_type") == "HUMAN"
            and isinstance(refs, list) and managed.intersection(refs) == expected
            and requested-{"profile"} <= set(claims.get("scope", "").split()))


def review_denials(session):
    """No mutation, no identifiers from a practice, no response bodies in the log."""
    from .prove_access import NOBODY
    person, plan = session.people, session.plan
    scopes = set(plan["scopes"]["ths"])
    reserved = set(surfaces.NEW_SCOPES.values()) | {
        "ouf.semantic.approve", "ouf.semantic.reject", "ouf.semantic.publish", "ouf.semantic.review",
        "codelist.doubt.read", "codelist.doubt.decide", "ouf.ingestion.quarantine.retry",
        "ouf.analysis.mandate.revoke"}
    expect(reserved <= scopes and not reserved.intersection(plan["scopes"]["human"]),
           "Scope della pagina mancante o offerto alla chat")
    expect(access.quarantine_scopes_reserved(plan["scopes"]), "Riepiloghi non riservati a Onboarding")
    for scope in sorted(reserved | set(access.QUARANTINE_ROUTES.values())):
        session.patience(lambda: person.authorize(["mcp.connect", scope], session.users[NOBODY], reject=True))
    session.report.add(1, "permessi delle pagine e dei riepiloghi negati alla chat", OK)


def review_routes(session):
    from .prove_access import NOBODY
    person, report = session.people, session.report
    base = person.public+"/trusted-human/onboarding/"
    challenge = str(uuid4())
    term = base+"api/"+challenge+"/term-plan"
    recovery = base+"recoveries/api/"

    def as_user(user):
        person.http.cookies.clear()
        callback = person.login(person.public+"/oauth2/authorization/ouf-ths",
                                person.public+"/login/oauth2/code/ouf-ths", session.users[user])
        person.send(callback)

    def rejected(url):
        response = person.send(url, "POST", expected=(403,), headers={"Origin":person.public}, json={})
        expect(response.status_code == 403, "scrittura senza CSRF non rifiutata")

    as_user(NOBODY)
    for kind in ("discovery", "quarantine"):
        expect(person.send(recovery+kind, expected=(403,)).status_code == 403,
               "elenco accessibile senza ruolo operatore")
    # UDP decides row by row: without the role the list is empty and offers nothing.
    jobs = person.send(recovery+"materialization", expected=(403,))
    expect(jobs.status_code == 403 or jobs.status_code == 200 and jobs.json().get("items") == []
           and jobs.json().get("canWrite") is False, "elenco accessibile senza ruolo operatore")
    # Everyone can see their own mandates. Only the operator can revoke them.
    own = person.send(recovery+"mandates")
    expect(own.status_code == 200 and own.json().get("canWrite") is False,
           "revoca mandati accessibile senza ruolo")
    report.add(2, "recuperi negati senza ruolo", OK)
    as_user(session.plan["roles"]["operatore"])
    for kind in ("discovery", "quarantine", "mandates", "materialization"):
        page = person.send(recovery+kind)
        expect(page.status_code == 200 and isinstance(page.json().get("items"), list),
               "elenco recuperi non disponibile")
        expect(page.json().get("canWrite") is (kind != "materialization" or bool(page.json()["items"])),
               "operatore senza permesso di intervento")
        rejected(recovery+kind+"/"+challenge)
    report.add(2, "recuperi operatore e diniego senza CSRF", OK)
    as_user(session.plan["roles"]["titolare"])
    # The synthetic holder has no quarantines.
    expect(person.send(recovery+"reminders", expected=(403,)).status_code == 403,
           "promemoria accessibili a un titolare senza pratiche")
    report.add(2, "promemoria negati al titolare senza pratiche", OK)
    # The closed browser selector rejects queries. A random challenge has no practice.
    expect(person.send(term+"?probe=1", expected=(400,)).status_code == 400, "query inattesa ammessa")
    probe = person.send(term, expected=(403, 404))
    expect(probe.status_code in (403, 404) and probe.json().get("code") in ("CSV_TERM_NOT_VISIBLE", "REVOKED"),
           "diniego del piano dei significati non riconosciuto")
    for suffix in ("", "/advance", "/decision"):
        rejected(term+suffix)
    report.add(2, "piano dei significati e diniego senza CSRF", OK)
    if "table-review" in human.PAGES:
        table = person.public+"/trusted-human/table-review/api/"+challenge
        for action in ("patch", "submit", "confirm", "semantic/decision"):
            rejected(table+"/"+action)
        report.add(2, "revisione tabelle negata senza CSRF", OK)


def probe(session):
    person, report = session.people, session.report
    roles = session.plan["roles"]

    def login(role):
        callback = person.login(person.public+"/oauth2/authorization/ouf-ths",
                                person.public+"/login/oauth2/code/ouf-ths", session.users[roles[role]])
        person.send(callback)

    from .prove_access import NOBODY
    try:
        for i, user in enumerate([NOBODY, *session.refs], 1):
            with report.reading(1, f"sessione THS {i}"):
                report.compare(1, f"sessione THS {i}", session_rights(session, user),
                               "ruolo, ente, attore o scope diverso dalla matrice")
        with report.reading(1, "separazione chatbot e pagine"):
            review_denials(session)
        with report.reading(2, "nuovi significati e recuperi"):
            review_routes(session)
        for name, page in human.PAGES.items():
            url = person.public+"/trusted-human/"+name+"/"
            with report.reading(2, name):
                person.http.cookies.clear()
                unauth = person.send(url, expected=(401, 403))
                expect(unauth.status_code in (302, 303, 401, 403), "pagina aperta senza sessione")
                if human.MANAGE in page.decide:
                    login("titolare")
                    expect(person.send(url+"api/settings", expected=(403,)).status_code == 403,
                           "tempi accessibili senza ruolo amministrativo")
                login(page.role)
                for asset in [""]+[a for a in surfaces.ACTIONS[name][0].split() if a.endswith((".js", ".css"))]:
                    response = person.send(url+asset, expected=(401, 403, 404))
                    expect(response.status_code == 200 and response.content, "pagina o risorsa non disponibile")
                report.add(2, name+" con e senza sessione", OK)
                if name == "table-review":
                    # A 404 from APISIX alone does not demonstrate a working owner connection.
                    reply = person.send(url+"api/"+str(uuid4()), expected=(404,))
                    expect(reply.status_code == 404 and reply.json().get("code") == "TABLE_REVIEW_NOT_FOUND",
                           "verificare la rotta interna e la delega verso MCP")
                    report.add(2, "revisione tabelle raggiunge MCP", OK)
                if human.MANAGE in page.decide:
                    certificates(person, url, session.src.bench)
                    report.add(3, "tempi, anteprime e ripristino" if session.src.bench else "tempi e anteprime", OK)
    finally:
        person.http.cookies.clear()
