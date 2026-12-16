"""Fa firmare al codice Lua vero del Gateway le ricevute di lettura delle sue due rotte, quella pubblica e quella privata dei CSV.

Usa il motore di prova del Gateway, che sostituisce ngx e crittografia con Python. "ignota" è la funzione privata con uno
scopo inventato dalla prova: Semantic deve rifiutarla anche se la firma è giusta.
"""
import base64
import json
import re
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, ".")
from tests.test_execute_delegation import INSTALL, KEY, Engine, envelope, human, workload
from tools.delegation_functions import function
from tools.release_family_row_model import private_get_signer

ATTESI = {"ordinaria": "semantic-read-owner", "riservata": "semantic-row-model-read-owner"}
adesso = int(time.time())
persona = {**human(), "exp": adesso + 300, "scope": "mcp.connect ouf.semantic.read ouf.semantic.consultation.read"}
servizio = {**workload(), "exp": adesso + 300}

delega = Engine(persona, now=adesso)
delega.run("issue_delegation")
busta = envelope()
CAPABILITY = "ouf.semantic.consultation.read"
busta.update(CapabilityID=CAPABILITY, GatewayBindingRef="capability://" + CAPABILITY, Owner="semantic", OperationClass="READ",
             Arguments={"semanticId": "urn:fixture:prisma:titolo", "revisionId": str(uuid.uuid4()), "publicationSetId": str(uuid.uuid4())})
pubblica = function("execute_semantic_read", INSTALL, "DELEGATION_KEY", "SEMANTIC_OWNER_KEY", use_route_labels=True, read_mode="get")
privata = private_get_signer(pubblica)
ignota, quante = re.subn(r"purpose\s*=\s*(['\"])[a-z-]+\1", "purpose='scopo-inventato-dalla-prova'", privata)

ricevute = {}
for nome, codice in (("ordinaria", pubblica), ("riservata", privata), ("ignota", ignota)):
    passo = f"Gateway firma la ricevuta {nome}"
    try:
        motore = Engine(servizio, {"X-OUF-Delegation": delega.headers[b"x-ouf-delegation"].decode(),
                                   "X-Correlation-ID": busta["CorrelationID"], "Idempotency-Key": busta["IdempotencyKey"],
                                   "X-Tool-Attempt-ID": busta["AttemptID"]}, busta, now=adesso,
                        uri="/internal/capabilities/v1/execute/semantic/get")
        tabella = motore.lua.table_from
        rotta = tabella({
            b"labels": tabella({b"ouf-audience": INSTALL["gatewayAudience"].encode(), b"ouf-mcp-workload": INSTALL["mcpServiceIdentity"].encode(),
                                b"ouf-delegation-key-env": b"DELEGATION_KEY", b"ouf-owner-key-env": b"SEMANTIC_OWNER_KEY"}),
            b"plugins": tabella({b"openid-connect": tabella({b"claim_validator": tabella({b"issuer": tabella({
                b"valid_issuers": tabella([INSTALL["issuerUrl"].encode()])})})})})})
        motore.lua.execute(codice.encode())(None, tabella({b"matched_route": tabella({b"value": rotta})}))
        prova = motore.headers[b"x-ouf-semantic-read-receipt"].decode()
        ricevute[nome] = {"prova": prova, "corpo": motore.body.decode()}
        if nome in ATTESI:
            parte = prova.split(".")[0]
            scopo = json.loads(base64.urlsafe_b64decode(parte + "=" * (-len(parte) % 4)))["purpose"]
            if scopo != ATTESI[nome]:
                raise ValueError(f"scopo {scopo}, atteso {ATTESI[nome]}")
        elif quante != 1:
            raise ValueError(f"lo scopo compare {quante} volte: la prova va adeguata")
        print("OK", passo)
    except Exception as errore:
        print("FAIL", passo, "|", " ".join(f"{type(errore).__name__}: {errore}".split()))
Path("/scambio/ricevute.json").write_text(json.dumps({
    "ricevute": ricevute, "chiave": KEY, "emittente": INSTALL["issuerUrl"], "udienza": INSTALL["gatewayAudience"],
    "workload": INSTALL["mcpServiceIdentity"], "tenant": persona["tenant_id"], "persona": persona["sub"]}))
