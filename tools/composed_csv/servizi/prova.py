"""Prove brevi dentro la rete del banco, sempre dall'ingresso pubblico.

strumenti                     elenco degli strumenti MCP con il token di una persona
chiama NOME JSON              un solo strumento
caricamento FILE              CSV -> caricamento dalla THS -> profilo, seguendo `next`
regole                        attiva le due regole dei CSV, come amministratore sintetico
proposte                      ruolo, permessi e regole nell'ordine previsto per un'installazione vera
ruolo                         aggiunge al titolare la scoperta tabellare con REPLACE_ROLES e conferma in THS
permessi [capability…]        propone e conferma i permessi stabili dei servizi, come amministratore sintetico
sessioni [MODELLO]            configurazione e sessioni per il driver del task 113
ritrova [TIPO]                sessione nuova del titolare: che cosa ritrova del suo caricamento senza identificativi
negative                      dinieghi attesi all'ingresso
"""
import datetime
import hashlib
import json
import re
import shutil
import sys
import time
import urllib.parse
import uuid
from pathlib import Path

from persona import P, SESSIONI, Persona, carico, conserva

META = "io.modelcontextprotocol/"
VERSIONE = "2026-07-28"


class Mcp:
    def __init__(self, persona, token=None):
        self.persona, self.token = persona, token or persona.token()

    def rpc(self, metodo, **parametri):
        parametri["_meta"] = {META + "protocolVersion": VERSIONE, META + "clientCapabilities": {},
                              META + "clientInfo": {"name": "banco", "version": "1"}}
        corpo = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": metodo, "params": parametri}
        intestazioni = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream", "Mcp-Method": metodo, "Mcp-Protocol-Version": VERSIONE}
        if "name" in parametri:
            intestazioni["Mcp-Name"] = parametri["name"]
        risposta = self.persona.apri(P["pubblica"] + "/mcp", json.dumps(corpo).encode(), intestazioni)
        testo = risposta.read().decode("utf-8", "replace")
        if risposta.status != 200:
            return risposta.status, testo
        if "event-stream" in risposta.headers.get("Content-Type", ""):
            testo = "".join(r[5:] for r in testo.splitlines() if r.startswith("data:"))
        return 200, json.loads(testo)

    def strumenti(self):
        elenco, cursore = [], None
        while True:
            stato, corpo = self.rpc("tools/list", **({"cursor": cursore} if cursore else {}))
            if stato != 200 or "error" in corpo:
                raise SystemExit(f"tools/list: {stato} {corpo}")
            elenco += corpo["result"]["tools"]
            cursore = corpo["result"].get("nextCursor")
            if not cursore:
                return elenco

    def chiama(self, nome, argomenti):
        stato, corpo = self.rpc("tools/call", name=nome, arguments=argomenti)
        if stato != 200 or "error" in corpo:
            raise SystemExit(f"{nome}: {stato} {corpo}")
        esito = corpo["result"]
        contenuto = esito.get("structuredContent")
        if contenuto is None:
            contenuto = esito["content"][0]["text"]
            try:
                contenuto = json.loads(contenuto)
            except ValueError:
                pass
        return not esito.get("isError"), contenuto


def mostra(titolo, valore, limite=900):
    testo = valore if isinstance(valore, str) else json.dumps(valore, ensure_ascii=False)
    print(f"{titolo}: {testo[:limite]}", flush=True)


def caricamento(percorso):
    titolare = Persona("titolare")
    mcp = Mcp(titolare)
    nome, argomenti = "source.file.upload", {}
    for _ in range(12):  # MCP può chiedere di attendere la finestra di spesa: si segue `next` anche qui
        ammesso, corpo = mcp.chiama(nome, argomenti)
        mostra("richiesta di caricamento", corpo)
        link = next((parte for parte in json.dumps(corpo).split('"') if "handoff=" in parte), None)
        passo = corpo.get("next") or {} if isinstance(corpo, dict) else {}
        if link or not passo.get("tool"):
            break
        time.sleep(min(passo.get("pollAfterSeconds", 0), 15))
        nome, argomenti = passo["tool"], passo.get("arguments", {})
    if not link:
        raise SystemExit(1)
    consegna = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["handoff"][0]
    cookie = titolare.sessione_ths()
    base, dati = P["pubblica"] + "/trusted-human/managed-files/", Path(percorso).read_bytes()
    sessione = json.loads(titolare.apri(base + "session", None, {"Cookie": cookie, "Accept": "application/json"}).read())
    risposta = titolare.apri(base + "upload?handoff=" + consegna, dati, {
        "Cookie": cookie, sessione["csrfHeader"]: sessione["csrfToken"], "Origin": P["pubblica"], "Content-Type": "text/csv",
        "X-OUF-File-Name": urllib.parse.quote(Path(percorso).name), "X-Content-SHA256": "sha256:" + hashlib.sha256(dati).hexdigest(),
        "Accept": "application/json"})
    mostra(f"caricamento dalla THS: HTTP {risposta.status}", risposta.read().decode())
    if risposta.status != 201:
        raise SystemExit(1)
    # Da qui si segue soltanto `next`, come deve poter fare un chatbot che non conosce ouf.
    passo, percorso = corpo["next"], ["source.file.upload"]
    for _ in range(60):
        nome = passo.get("tool")
        if not nome:
            break
        time.sleep(min(passo.get("pollAfterSeconds", 0), 15))
        ammesso, corpo = mcp.chiama(nome, passo.get("arguments", {}))
        mostra(("ok " if ammesso else "NO ") + nome, corpo, 1500)
        if nome != "ouf.wait":
            percorso.append(nome)
        corpo = corpo if isinstance(corpo, dict) else {"code": str(corpo)[:300]}
        passo = corpo.get("next") or {}  # anche un rifiuto può indicare un'attesa da seguire
    print("ESITO " + json.dumps({
        "percorso": percorso, "ammesso": ammesso, "ultimo": nome or percorso[-1], "codice": corpo.get("code"),
        "azione": passo.get("action"), "motivo": passo.get("reasonCode"), "attore": passo.get("actor")}))


# Identificatore -> capability guida, risorsa e stato della fonte. Authorization compila da sé le concessioni.
REGOLE = {"csv-draft-v2": ("ouf.semantic.row-model.assess", "semantic.row-model", "DRAFT"),
          "csv-execution-v2": ("ouf.ingestion.lot-preflight.write", "source", "APPROVED")}


def regole():
    """Le due regole dei CSV (D-147 e convenzione 48), proposte dal chatbot e confermate dalla THS.

    La conferma è di un amministratore sintetico: prova il meccanismo, non la decisione di una persona vera.
    """
    admin = Persona("admin")
    concesse = [g["grantId"] for g in _concessioni(admin)]
    for nome, (capability, risorsa, stato) in REGOLE.items():
        if any(g.startswith(nome + ":") for g in concesse):
            print(f"regola {nome} già attiva")
        else:
            _regola(admin, nome, capability, risorsa, stato)


def _regola(admin, nome, capability, risorsa, stato):
    inizio = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    forma = lambda quando: quando.strftime("%Y-%m-%dT%H:%M:%SZ")
    proponi(admin, nome, {
        "operation": "UPSERT", "grantId": nome, "reason": "Verifica del percorso CSV nel banco", "grant": {
            "grantId": nome, "capabilityId": capability, "tenantId": P["tenant"],
            "servicePrincipalId": "ouf-onboarding", "validFrom": forma(inizio),
            "validUntil": forma(inizio + datetime.timedelta(days=90)), "constraints": {
                "effect": "ALLOW", "resourceType": risorsa,
                "resourceAttributes": {"sourceMode": "CSV", "sourceState": stato}}}})


# Permessi stabili che le regole dei CSV non comprendono: tabella di docs/CSV_EXECUTION.md di Onboarding (difetto 77).
# Le capability le registra Onboarding all'avvio: qui si prova la strada del sito, proposta dal chatbot e conferma in THS.
STABILI = {"ouf.udp.lot.ingestion.head.read": ("ouf-ingestion", "ingestion-intake", {"module": "UDP"}),
           "ouf.udp.lot-outcome.write": ("ouf-ingestion", "ingestion-intake", {"module": "UDP"}),
           "ouf.semantic.row-model.read": ("ouf-onboarding", "semantic.row-model", {"module": "SEMANTIC"}),
           "ouf.onboarding.row-model.invalidate": ("ouf-semantic", "source", {})}


def revoca(capability):
    admin = Persona("admin")
    servizio = STABILI[capability][0]
    nome = f"stabile-{servizio}-{capability}"
    candidati = [g["grantId"] for g in _concessioni(admin)
                 if g["capabilityId"] == capability and g.get("servicePrincipalId") == servizio]
    if candidati != [nome]:
        raise SystemExit("concessione stabile non univoca")
    proponi(admin, nome, {"operation": "REVOKE", "grantId": nome, "reason": "Ripresa CSV D-166"})
    if any(g["grantId"] == nome for g in _concessioni(admin)):
        raise SystemExit("revoca non pubblicata")


def permessi(*richiesti):
    """Propone e conferma i permessi stabili indicati; senza argomenti, tutti."""
    admin = Persona("admin")
    concessi = {(g["capabilityId"], g.get("servicePrincipalId")) for g in _concessioni(admin)}
    inizio = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    forma = lambda quando: quando.strftime("%Y-%m-%dT%H:%M:%SZ")
    for capability in richiesti or STABILI:
        servizio, risorsa, attributi = STABILI[capability]
        if (capability, servizio) in concessi:
            print(f"permesso {capability} già attivo")
            continue
        nome = f"stabile-{servizio}-{capability}"
        proponi(admin, nome, {
            "operation": "UPSERT", "grantId": nome, "reason": "Permesso stabile del percorso CSV nel banco", "grant": {
                "grantId": nome, "capabilityId": capability, "tenantId": P["tenant"], "servicePrincipalId": servizio,
                "validFrom": forma(inizio), "validUntil": forma(inizio + datetime.timedelta(days=90)), "constraints": {
                    "effect": "ALLOW", "resourceType": risorsa, **({"resourceAttributes": attributi} if attributi else {})}}})


DEL_RUOLO = ["ouf.semantic.discovery.row-classes", "ouf.semantic.discovery.assess"]


def ruolo():
    """Aggiunge al titolare un ruolo con le due capability della scoperta tabellare, come si farebbe sul sito."""
    admin = Persona("admin")
    bene, corpo = Mcp(admin).chiama("authorization.permissions.read", {"view": "ROLES"})
    mostra("ruoli attuali", corpo, 1200)
    attuale = corpo if bene and "roles" in corpo else None
    if attuale is None:
        raise SystemExit("catalogo dei ruoli non letto")
    inizio = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    forma = lambda quando: quando.strftime("%Y-%m-%dT%H:%M:%SZ")
    nome = "operatore-csv"
    if any(r["roleId"] == nome for r in attuale["roles"]):
        print(f"ruolo {nome} già attivo")
        return
    prima = _dirette(admin)
    altri = lambda elenco: [v for v in attuale.get(elenco) or [] if v["roleId"] != nome]
    proponi(admin, "ruolo " + nome, {
        "operation": "REPLACE_ROLES", "reason": "Scoperta tabellare per chi carica un CSV, nel banco", "roleCatalogue": {
            "issuer": attuale.get("issuer") or P["emittente"],
            "roles": [*altri("roles"), {"roleId": nome, "displayName": "Operatore CSV", "permissions": [
                {"capabilityId": c} for c in DEL_RUOLO]}],
            "assignments": [*altri("assignments"), {
                "assignmentId": nome + "-titolare", "roleId": nome, "subjectId": carico(Persona("titolare").token())["sub"],
                "validFrom": forma(inizio), "validUntil": forma(inizio + datetime.timedelta(days=90))}]}})
    dopo = _dirette(admin)
    print(f"concessioni dirette: {len(prima)} prima, {len(dopo)} dopo, {'identiche' if prima == dopo else 'CAMBIATE'}")
    if prima != dopo:
        raise SystemExit(1)


def _dirette(admin):
    return sorted((g for g in _concessioni(admin) if not g["grantId"].startswith("ouf-role:")), key=lambda g: g["grantId"])


def proposte():
    """Le proposte che accendono il CSV, nell'ordine previsto per il sito."""
    ruolo()
    permessi("ouf.semantic.row-model.read")
    regole()
    permessi("ouf.udp.lot.ingestion.head.read", "ouf.udp.lot-outcome.write", "ouf.onboarding.row-model.invalidate")


def _concessioni(admin):
    attiva = admin.apri(P["pubblica"] + "/api/trusted-human/v1/authorization/policies/active", None, {
        "Authorization": "Bearer " + admin.token("authorization.policy.admin")})
    return json.loads(attiva.read())["policy"]["grants"]


def proponi(admin, nome, argomenti):
    """Proposta dal chatbot e conferma dalla THS, entrambe dell'amministratore sintetico: non è una decisione umana."""
    _, corpo = Mcp(admin).chiama("authorization.permissions.propose", argomenti | {"commandKey": str(uuid.uuid4())})
    mostra("proposta di " + nome, corpo, 1200)
    trovata = re.search(r"[?]proposal=([0-9a-f-]{36})", json.dumps(corpo))
    if not trovata:
        raise SystemExit(1)
    base = f"{P['pubblica']}/trusted-human/authorization/api/proposals/{trovata[1]}"
    cookie = {"Cookie": admin.sessione_ths(), "Accept": "application/json"}
    risposta = admin.apri(base, None, cookie)
    testo = risposta.read().decode("utf-8", "replace")
    if risposta.status != 200:
        raise SystemExit(f"scheda THS: HTTP {risposta.status} {testo[:400]}")
    vista = json.loads(testo)
    scheda = vista["card"]
    conserva("scheda-" + re.sub("[^a-z0-9.-]+", "-", nome.lower()) + ".json", json.dumps(scheda, indent=1, ensure_ascii=False))
    for voce in (scheda.get("csvExecution") or scheda.get("csvDraft") or {}).get("after", []):
        print("  concede", voce["capabilityId"], "a", voce["servicePrincipalId"])
    risposta = admin.apri(base + "/confirm", json.dumps({"expectedHash": scheda["proposedHash"]}).encode(), {
        **cookie, vista["csrfHeader"]: vista["csrfToken"], "Origin": P["pubblica"], "Content-Type": "application/json",
        "If-Match": f'"{scheda["revision"]}"'})
    mostra(f"conferma sintetica dalla THS: HTTP {risposta.status}", risposta.read().decode("utf-8", "replace"))
    if risposta.status != 200:
        raise SystemExit(1)


def sessioni(modello="registro"):
    conserva("mcp", Persona("titolare").token())
    conserva("caricamento", Persona("titolare").sessione_ths())
    conserva("revisore", Persona("titolare").sessione_ths())
    shutil.copyfile("/materiale/tls/ca.pem", SESSIONI / "ca.pem")
    conserva("driver.json", json.dumps({
        "gateway": P["pubblica"], "caFile": "ca.pem", "bearerFile": "mcp", "reviewCookieFile": "revisore",
        "upload": {"pickerCookieFile": "caricamento"}, "model": modello,
        "limits": {"requests": 400, "seconds": 3400, "timeout": 65, "responseBytes": 8388608, "csvBytes": 10485760,
                   "lineBytes": 262144}}, indent=1))
    print("sessioni aperte: titolare (MCP e caricamento), revisione dalla THS")


def ritrova(tipo=None):
    """Accesso nuovo, nessun dato della pratica. TIPO è l'unica cosa che la persona deve già sapere."""
    mcp = Mcp(Persona("titolare"))
    presenti = {s["name"] for s in mcp.strumenti()}
    prove = [("ouf.ingestion.history", {}), ("ouf.ingestion.status", {}), ("source.onboarding.notices.read", {})]
    if tipo:
        prove.append(("urban.object.search", {"type": tipo}))
    esiti = []
    for nome, argomenti in prove:
        if nome not in presenti:
            esiti.append({"strumento": nome, "offerto": False})
        else:
            ammesso, corpo = mcp.chiama(nome, argomenti)
            esiti.append({"strumento": nome, "offerto": True, "argomenti": argomenti, "ok": ammesso, "risposta": corpo})
        mostra(nome, esiti[-1], 3000)
    quando = datetime.datetime.now(datetime.timezone.utc).strftime("%H%M%S")
    conserva(f"ritrova-{quando}.json", json.dumps(esiti, ensure_ascii=False, indent=1))


def negative():
    persona = Persona("titolare")
    buono = Mcp(persona)
    risposta = persona.apri(P["pubblica"] + "/mcp", b"{}", {"Content-Type": "application/json"})
    stato, _ = Mcp(persona, buono.token[:-6] + "AAAAAA").rpc("tools/list")
    print(f"senza token -> {risposta.status} (atteso 401)\nfirma alterata -> {stato} (atteso 401)")
    raise SystemExit((risposta.status, stato) != (401, 401))


if __name__ == "__main__":
    comando, *resto = sys.argv[1:] or ["strumenti"]
    if comando == "strumenti":
        nomi = sorted(s["name"] for s in Mcp(Persona("titolare")).strumenti())
        print(len(nomi), "strumenti:", ", ".join(nomi))
    elif comando == "chiama":
        ammesso, corpo = Mcp(Persona("titolare")).chiama(resto[0], json.loads(resto[1] if len(resto) > 1 else "{}"))
        mostra("ok" if ammesso else "ERRORE", corpo, 6000)
        raise SystemExit(not ammesso)
    else:
        {"caricamento": caricamento, "regole": regole, "permessi": permessi, "revoca": revoca, "ruolo": ruolo, "proposte": proposte, "sessioni": sessioni, "ritrova": ritrova, "negative": negative}[comando](*resto)
