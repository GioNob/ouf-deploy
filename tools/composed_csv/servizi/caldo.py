"""Pubblicazione singola e letture attraverso il Gateway privato."""
import json
import ssl
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from catalogo import P, pubblica
from persona import Persona
from prova import Mcp


def sonda():
    ctx = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
    ctx.load_cert_chain("/materiale/tls/onboarding.pem", "/materiale/tls/onboarding.key")
    req = urllib.request.Request(P["privata"] + "/api/internal/v1/semantic/row-model/catalog", b"", {
        "Content-Type": "application/json", "Authorization": "Bearer " + Path("/token/onboarding-catalogo").read_text().strip()})
    try:
        risposta = urllib.request.urlopen(req, context=ctx, timeout=30)
    except urllib.error.HTTPError as e:
        risposta = e
    with risposta:
        raw = risposta.read()
        body = json.loads(raw) if raw.lstrip().startswith(b"{") else {}
        return dict(status=risposta.status, retryAfter=risposta.headers.get("Retry-After"),
                    catalogHash=body.get("catalog", {}).get("hash"),
                    **{k: body.get(k) for k in ("code", "reason", "reasonCode", "capabilityId")})


def caldo():
    nome = "Ripresa" + uuid.uuid4().hex
    ns = "https://banco.test/termini/"
    insieme = pubblica("singolo", [dict(semanticId=ns+nome, artifactType="CLASS", namespace=ns,
        localName=nome, ownerRef="banco", authorityRef=ns, semanticVersion="1.0.0",
        labels={"it": nome}, definition={})])
    return dict(termine=nome, uri=ns+nome, insieme=insieme)


def cerca(nome):
    ok, risposta = Mcp(Persona("titolare")).chiama("semantic.search", {"q": nome, "limit": 1})
    righe = risposta if isinstance(risposta, list) else next((v for v in risposta.values() if isinstance(v, list)), [])
    return {"uri": righe[0]["semantic_id"] if ok and righe else None}


def stato(source, pratica):
    ok, risposta = Mcp(Persona("titolare")).chiama("source.onboarding.read", {
        "sourceId": source, "onboardingVersionId": pratica})
    if not ok:
        raise ValueError("stato non leggibile")
    return {"stato": risposta.get("state"), "codice": (risposta.get("next") or {}).get("reasonCode"),
            "messaggio": risposta.get("message")}


def scoperta():
    nome = "Vocabolario sintetico " + uuid.uuid4().hex
    ok, risposta = Mcp(Persona("titolare")).chiama("semantic.discovery.request", {
        "requestedArtifactType": "CLASS", "intent": nome, "preferredLanguages": ["it"],
        "idempotencyKey": "banco:"+str(uuid.uuid4())})
    if not ok or not risposta.get("requestId"):
        raise ValueError("scoperta non accettata")
    return {"richiesta": risposta["requestId"]}


if __name__ == "__main__":
    print(json.dumps({"stato": stato, "scoperta": scoperta, "sonda": sonda, "pubblica": caldo, "cerca": cerca}[sys.argv[1]](*sys.argv[2:])))
