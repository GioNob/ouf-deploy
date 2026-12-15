"""Diritti correnti e orologio per i mandati di analisi.

SOSTITUTO DICHIARATO: nessun modulo contiene un produttore di questo contratto.
La risposta è calcolata, mai fissa:
- persona attiva: letta da Keycloak a ogni richiesta;
- permessi: valutati sul bundle ACTIVE letto da Authorization a ogni richiesta;
- revoca: identità ricavata dall'introspezione del token presentato;
- orologio: confrontato con quello dichiarato dal Gateway.
Non prova: la sincronizzazione NTP dell'installazione (i contenitori condividono
l'orologio dell'host) e l'acr della sessione originaria, che la richiesta non porta.
"""
import email.utils
import hashlib
import json
import ssl
import sys
import time
import urllib.error
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from comune import chiama, segreto, token_servizio

P = json.loads(Path(sys.argv[1]).read_text())
CLIENT = "ouf-diritti"


def impronta(valore):
    return hashlib.sha256(json.dumps(valore, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def istante(testo):
    return datetime.fromisoformat(testo.replace("Z", "+00:00")).timestamp()


def orologio():
    prima = time.time()
    _, intestazioni = chiama(P["orologio"])
    remoto = email.utils.parsedate_to_datetime(intestazioni["Date"]).timestamp()
    return prima - 2 <= remoto <= time.time() + 1


def persona(soggetto):
    token, _ = token_servizio(P["token"], CLIENT)
    try:
        return chiama(f"{P['amministrazione']}/users/{soggetto}", bearer=token)[0]
    except urllib.error.HTTPError as errore:
        if errore.code == 404:
            return None
        raise


def permessi(bundle, domanda, ruoli):
    """Per ogni operazione del mandato: impronta dei permessi applicabili, o None se negata."""
    adesso, descrittori, esito = time.time(), {c["capabilityId"]: c for c in bundle["capabilities"]}, {}
    for operazione in P["operazioniTabella" if domanda.get("tableDiscoveryVersion") else "operazioni"]:
        capability, classe = P["capability"][operazione]
        descrittore = descrittori.get(capability)
        concessi, negato = [], False
        for grant in bundle["grants"]:
            vincoli = grant.get("constraints") or {}
            if (grant["capabilityId"] != capability or grant["tenantId"] != domanda["tenant"]
                    or grant.get("subjectId") not in (None, "", domanda["subject"])
                    or grant.get("servicePrincipalId") not in (None, "", domanda["workload"])
                    or vincoli.get("externalRoleRef") not in (None, *ruoli)
                    or not istante(grant["validFrom"]) <= adesso < istante(grant["validUntil"])):
                continue
            negato |= vincoli.get("effect") == "DENY"
            concessi.append(grant)
        ammesso = (descrittore is not None and descrittore["operation"] == classe and concessi and not negato
                   and "HUMAN" in descrittore["allowedActors"] and descrittore["requiredScope"] in domanda["scope"])
        esito[operazione] = impronta([descrittore, concessi]) if ammesso else None
    return esito


def evidenza(domanda, bearer):
    if domanda["action"] == "clock":
        return {}
    if domanda["installation"] != P["installazione"] or domanda["issuer"] != P["emittente"]:
        return {"active": False, "allowed": False}
    if domanda["action"] == "revoke":
        token = (bearer or "").removeprefix("Bearer ")
        stato, _ = chiama(P["token"] + "/introspect", {"token": token}, basic=(CLIENT, segreto(CLIENT)))
        umano = bool(stato.get("active")) and stato.get("ouf_actor_type") == "HUMAN"
        return {"active": umano, "allowed": umano and stato.get("sub") == domanda["subject"],
                "actorType": stato.get("ouf_actor_type"), "issuer": stato.get("iss"), "tenant": stato.get("tenant_id"),
                "subject": stato.get("sub"), "client": stato.get("azp")}
    utente = persona(domanda["subject"])
    attributi = (utente or {}).get("attributes", {})
    ruoli = attributi.get("externalRoleRefs", [])
    attivo = bool(utente and utente["enabled"] and attributi.get("tenant_id") == [domanda["tenant"]])
    token, _ = token_servizio(P["token"], CLIENT, "authorization.bundle.read")
    registro, _ = chiama(P["policy"], bearer=token)
    grants = permessi(registro["bundle"], domanda, ruoli)
    return {"active": attivo, "allowed": attivo and all(grants.values()), "grants": {k: v or "0" * 64 for k, v in grants.items()},
            # Stessa definizione di epoca usata da MCP: identità e versione del bundle attivo.
            "policyEpoch": hashlib.sha256(json.dumps([registro["bundleId"], registro["bundleVersion"]],
                                                     separators=(",", ":")).encode()).hexdigest(),
            "policyBundleHash": registro["contentHash"].removeprefix("sha256:"), "acr": P["acr"],
            "decisionRef": f"{registro['bundleId']}:{registro['bundleVersion']}",
            "scope": " ".join(domanda["scope"]), "roles": ruoli}


class Diritti(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        corpo = self.rfile.read(min(int(self.headers["Content-Length"]), 65536))
        try:
            domanda = json.loads(corpo)
            risposta = evidenza(domanda, self.headers.get("Authorization"))
            adesso = int(time.time() * 1000)
            risposta.update(requestHash=hashlib.sha256(corpo).hexdigest(), clockSynchronized=orologio(),
                            observedAtMs=adesso, validUntilMs=adesso + 10_000)
            stato = 200
            if domanda["action"] != "clock":
                print(domanda["action"], risposta.get("active"), risposta.get("allowed"), flush=True)
        except (OSError, KeyError, ValueError) as errore:
            print("evidenza non disponibile:", type(errore).__name__, errore, flush=True)
            stato, risposta = 503, {"code": "EVIDENZA_NON_DISPONIBILE"}
        dati = json.dumps(risposta).encode()
        self.send_response(stato)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(dati)))
        self.end_headers()
        self.wfile.write(dati)

    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


server = ThreadingHTTPServer(("0.0.0.0", P["porta"]), Diritti)
tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="/materiale/tls/ca.pem")
tls.verify_mode = ssl.CERT_REQUIRED
tls.load_cert_chain("/materiale/tls/diritti.pem", "/materiale/tls/diritti.key")
server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
server.serve_forever()
