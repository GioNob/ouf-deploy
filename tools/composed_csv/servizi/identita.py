"""Client di identità del profilo M8 v3: legge persona, ruoli e stato del token, e non può fare altro."""
import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from persona import Persona

P = json.loads(Path("/generati/strumenti.json").read_text())
CONTESTO = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
EMITTENTE = P["emittente"]
GESTIONE = EMITTENTE.replace("/realms/", "/admin/realms/")


def chiama(indirizzo, modulo=None, token=None, metodo=None, corpo=None):
    testate = {}
    if token:
        testate["Authorization"] = "Bearer " + token
    else:
        chiave = Path("/materiale/client/ouf-identita").read_text()
        testate["Authorization"] = "Basic " + base64.b64encode(f"ouf-identita:{chiave}".encode()).decode()
    dati = urllib.parse.urlencode(modulo).encode() if modulo else None
    if corpo is not None:
        dati, testate["Content-Type"] = json.dumps(corpo).encode(), "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(indirizzo, dati, testate, method=metodo), context=CONTESTO,
                                    timeout=20) as risposta:
            testo = risposta.read()
            return risposta.status, json.loads(testo) if testo else None
    except urllib.error.HTTPError as errore:
        return errore.code, None


def caso(nome, stato, atteso, vero=True):
    buono = stato == atteso and vero
    print(f"{nome} -> {stato} {'ok' if buono else f'INATTESO, atteso {atteso}'}")
    return not buono


token = chiama(EMITTENTE + "/protocol/openid-connect/token", {"grant_type": "client_credentials"})[1]["access_token"]
stato, trovati = chiama(GESTIONE + "/users?exact=true&username=titolare", token=token)
esito = caso("cerca la persona", stato, 200, len(trovati or []) == 1)
persona = GESTIONE + "/users/" + trovati[0]["id"]
stato, scheda = chiama(persona, token=token)
esito |= caso("legge stato e tenant", stato, 200, scheda["enabled"] is True and bool(scheda["attributes"]["tenant_id"]))
stato, ruoli = chiama(persona + "/role-mappings/realm/composite", token=token)
esito |= caso("legge i ruoli correnti", stato, 200, isinstance(ruoli, list))
stato, vista = chiama(EMITTENTE + "/protocol/openid-connect/token/introspect", {"token": Persona("titolare").token()})
# Come sul sito: verificabile è solo il token chiesto con lo scope di revoca, che il chatbot non ha.
esito |= caso("token senza scope di revoca non verificabile", stato, 200, vista["active"] is False)
stato, vista = chiama(EMITTENTE + "/protocol/openid-connect/token/introspect", {"token": "non-valido"})
esito |= caso("token falso risulta non attivo", stato, 200, vista["active"] is False)
esito |= caso("non può disattivare la persona", chiama(persona, token=token, metodo="PUT", corpo={"enabled": False})[0], 403)
esito |= caso("non può leggere i client", chiama(GESTIONE + "/clients", token=token)[0], 403)
raise SystemExit(esito)
