"""Invia i documenti preparati da mappe.py (lato host) a un data plane privato, con le identità sintetiche del banco.

mappe.py <contenitore del Gateway> <documenti.json>. Ogni richiesta porta il proprio nome in User-Agent: se è arrivata al titolare
lo dice il registro degli accessi di APISIX, non la risposta.
"""
import hashlib
import http.client
import json
import socket
import ssl
import sys
import urllib.parse
import uuid
from pathlib import Path

from comune import token_servizio
from persona import P, Persona, carico, delega

PROPOSTA = "ouf.managed-source.onboarding.review.prepare"
contenitore, file = sys.argv[1:3]
privata = urllib.parse.urlsplit(P["privata"])
udienza = json.loads(Path("/generati/onboarding/application.yml").read_text())["ouf"]["iam"]["audience"]
persona = Persona("titolare").token(PROPOSTA)
token = {}


def invia(nome, d):
    certificato, client, scope = d["identita"]
    if (client, scope) not in token:
        token[client, scope] = token_servizio(P["emittente"] + "/protocol/openid-connect/token", client, scope)[0]
    contesto = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
    contesto.load_cert_chain(f"/materiale/tls/{certificato}.pem", f"/materiale/tls/{certificato}.key")
    testate = {"Content-Type": "application/json", "User-Agent": nome, "Authorization": "Bearer " + token[client, scope]}
    corpo = d["corpo"]
    if d["azione"] == "propose":
        c = carico(persona)
        corrente, tentativo = str(uuid.uuid4()), str(uuid.uuid4())
        corpo = {"GatewayBindingRef": "capability://" + PROPOSTA, "CapabilityID": PROPOSTA, "Owner": "onboarding",
                 "OperationClass": "COMMAND", "Arguments": corpo, "Identity": {
                     "ServicePrincipalID": c["azp"], "PrincipalID": c["sub"], "TenantID": c["tenant_id"],
                     "ActorType": c["ouf_actor_type"], "AuthenticationContextRef": c["acr"]},
                 "AuthorizationDecisionRef": "bundle:1:" + PROPOSTA, "CorrelationID": corrente,
                 "IdempotencyKey": corpo["commandKey"], "AttemptID": tentativo, "MaxResultBytes": 65536,
                 "RequestHash": hashlib.sha256(json.dumps(corpo, sort_keys=True, separators=(",", ":"),
                                                          ensure_ascii=False).encode()).hexdigest()}
        testate |= {"X-OUF-Delegation": delega(persona, udienza), "X-Correlation-ID": corrente,
                    "Idempotency-Key": corpo["IdempotencyKey"], "X-Tool-Attempt-Id": tentativo}
    elif d["azione"] == "install":
        testate["Idempotency-Key"] = corpo["eventId"]
    # Il nome verificato nel certificato resta quello del data plane; cambia solo il contenitore che risponde.
    presa = contesto.wrap_socket(socket.create_connection((contenitore, privata.port), 10), server_hostname=privata.hostname)
    linea = http.client.HTTPSConnection(privata.hostname, privata.port, timeout=60)
    linea.sock = presa
    linea.request("POST", d["percorso"], json.dumps(corpo, ensure_ascii=False).encode(), testate)
    risposta = linea.getresponse()
    return risposta.status, " ".join(risposta.read(400).decode("utf-8", "replace").split())


for nome, d in json.loads(Path(file).read_text(encoding="utf-8")).items():
    print(json.dumps([nome, *invia(nome, d)], ensure_ascii=False))
