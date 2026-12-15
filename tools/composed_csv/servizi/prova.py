"""Prove brevi dentro la rete del banco, sempre dall'ingresso pubblico.

strumenti                     elenco degli strumenti MCP con il token di una persona
chiama NOME JSON              un solo strumento
caricamento FILE              CSV -> caricamento dalla THS -> profilo, seguendo `next`
regola                        attiva la regola delle bozze CSV, come amministratore sintetico
sessioni [MODELLO]            configurazione e sessioni per il driver del task 113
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

from persona import P, SESSIONI, Persona, conserva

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


def regola():
    """D-147: una sola regola per le bozze CSV, proposta dal chatbot e confermata dalla THS.

    La conferma è di un amministratore sintetico: prova il meccanismo, non la decisione di una persona vera.
    """
    admin = Persona("admin")
    attiva = admin.apri(P["pubblica"] + "/api/trusted-human/v1/authorization/policies/active", None, {
        "Authorization": "Bearer " + admin.token("authorization.policy.admin")})
    if any(g["grantId"].startswith("csv-draft-v2:") for g in json.loads(attiva.read())["policy"]["grants"]):
        print("regola delle bozze CSV già attiva")
        return
    inizio = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    forma = lambda quando: quando.strftime("%Y-%m-%dT%H:%M:%SZ")
    _, corpo = Mcp(admin).chiama("authorization.permissions.propose", {
        "operation": "UPSERT", "grantId": "csv-draft-v2", "reason": "Verifica delle bozze CSV nel banco",
        "commandKey": str(uuid.uuid4()), "grant": {
            "grantId": "csv-draft-v2", "capabilityId": "ouf.semantic.row-model.assess", "tenantId": P["tenant"],
            "servicePrincipalId": "ouf-onboarding", "validFrom": forma(inizio),
            "validUntil": forma(inizio + datetime.timedelta(days=90)), "constraints": {
                "effect": "ALLOW", "resourceType": "semantic.row-model",
                "resourceAttributes": {"sourceMode": "CSV", "sourceState": "DRAFT"}}}})
    mostra("proposta della regola", corpo, 1200)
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
    for voce in scheda["csvDraft"]["after"]:
        print("  concede", voce["capabilityId"], "a", voce["servicePrincipalId"])
    risposta = admin.apri(base + "/confirm", json.dumps({"expectedHash": scheda["proposedHash"]}).encode(), {
        **cookie, vista["csrfHeader"]: vista["csrfToken"], "Origin": P["pubblica"], "Content-Type": "application/json",
        "If-Match": f'"{scheda["revision"]}"'})
    mostra(f"conferma dalla THS: HTTP {risposta.status}", risposta.read().decode("utf-8", "replace"))
    raise SystemExit(risposta.status != 200)


def sessioni(modello="registro"):
    conserva("mcp", Persona("titolare").token())
    conserva("caricamento", Persona("titolare").sessione_ths())
    conserva("revisore", Persona("titolare").sessione_ths())
    shutil.copyfile("/materiale/tls/ca.pem", SESSIONI / "ca.pem")
    conserva("driver.json", json.dumps({
        "gateway": P["pubblica"], "caFile": "ca.pem", "bearerFile": "mcp", "reviewCookieFile": "revisore",
        "upload": {"pickerCookieFile": "caricamento"}, "model": modello,
        "limits": {"requests": 400, "seconds": 1800, "timeout": 65, "responseBytes": 8388608, "csvBytes": 10485760,
                   "lineBytes": 262144}}, indent=1))
    print("sessioni aperte: titolare (MCP e caricamento), revisione dalla THS")


def negative():
    persona = Persona("titolare")
    buono = Mcp(persona)
    risposta = persona.apri(P["pubblica"] + "/mcp", b"{}", {"Content-Type": "application/json"})
    stato, _ = Mcp(persona, buono.token[:-6] + "AAAAAA").rpc("tools/list")
    print(f"senza token -> {risposta.status} (atteso 401)\nfirma alterata -> {stato} (atteso 401)")
    raise SystemExit((risposta.status, stato) != (401, 401))


comando, *resto = sys.argv[1:] or ["strumenti"]
if comando == "strumenti":
    nomi = sorted(s["name"] for s in Mcp(Persona("titolare")).strumenti())
    print(len(nomi), "strumenti:", ", ".join(nomi))
elif comando == "chiama":
    ammesso, corpo = Mcp(Persona("titolare")).chiama(resto[0], json.loads(resto[1] if len(resto) > 1 else "{}"))
    mostra("ok" if ammesso else "ERRORE", corpo, 6000)
    raise SystemExit(not ammesso)
else:
    {"caricamento": caricamento, "regola": regola, "sessioni": sessioni, "negative": negative}[comando](*resto)
