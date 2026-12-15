"""Chiamate HTTPS comuni ai servizi ausiliari del banco (solo libreria standard)."""
import base64
import json
import os
import ssl
import urllib.parse
import urllib.request
from pathlib import Path

CONTESTO = ssl.create_default_context(cafile=os.environ.get("BANCO_CA", "/materiale/tls/ca.pem"))


def chiama(url, dati=None, bearer=None, basic=None, metodo=None):
    """Restituisce (corpo JSON, intestazioni). Gli errori HTTP diventano urllib.error.HTTPError."""
    richiesta = urllib.request.Request(url, method=metodo, headers={"Accept": "application/json"},
                                       data=urllib.parse.urlencode(dati).encode() if dati is not None else None)
    if bearer:
        richiesta.add_header("Authorization", "Bearer " + bearer)
    if basic:
        richiesta.add_header("Authorization", "Basic " + base64.b64encode(":".join(basic).encode()).decode())
    with urllib.request.urlopen(richiesta, timeout=10, context=CONTESTO) as risposta:
        return json.loads(risposta.read()), risposta.headers


def segreto(client):
    return Path("/materiale/client", client).read_text().strip()


def token_servizio(endpoint, client, scope=None):
    dati = {"grant_type": "client_credentials", "client_id": client, "client_secret": segreto(client)}
    if scope:
        dati["scope"] = scope
    corpo, _ = chiama(endpoint, dati)
    return corpo["access_token"], corpo["expires_in"]
