"""Passi a termine dell'accensione: `oggetti`, `emittente`, `permessi`."""
import datetime
import hashlib
import hmac
import json
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from comune import CONTESTO, chiama
from persona import P, Persona


def oggetti():
    """Crea i contenitori di staging e Data Lake."""
    for nome in P["contenitori"]:
        _contenitore(nome)


def _contenitore(nome):
    """Richiesta S3 firmata (v4)."""
    accesso, chiave = (Path("/materiale/chiavi", n).read_text().strip() for n in ("s3-accesso", "s3-segreto"))
    adesso, vuoto = datetime.datetime.now(datetime.timezone.utc), hashlib.sha256(b"").hexdigest()
    giorno, momento = adesso.strftime("%Y%m%d"), adesso.strftime("%Y%m%dT%H%M%SZ")
    ospite, percorso = urllib.parse.urlsplit(P["oggetti"]).netloc, "/" + nome
    nomi = "host;x-amz-content-sha256;x-amz-date"
    canonica = f"PUT\n{percorso}\n\nhost:{ospite}\nx-amz-content-sha256:{vuoto}\nx-amz-date:{momento}\n\n{nomi}\n{vuoto}"
    ambito = f"{giorno}/us-east-1/s3/aws4_request"
    testo = f"AWS4-HMAC-SHA256\n{momento}\n{ambito}\n{hashlib.sha256(canonica.encode()).hexdigest()}"
    firma = b"AWS4" + chiave.encode()
    for parte in (giorno, "us-east-1", "s3", "aws4_request", testo):
        firma = hmac.new(firma, parte.encode(), hashlib.sha256).digest()
    richiesta = urllib.request.Request(P["oggetti"] + percorso, method="PUT", headers={
        "x-amz-date": momento, "x-amz-content-sha256": vuoto,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={accesso}/{ambito}, SignedHeaders={nomi}, Signature={firma.hex()}"})
    try:
        urllib.request.urlopen(richiesta, timeout=10)
        print("contenitore creato:", nome)
    except urllib.error.HTTPError as errore:
        if errore.code != 409:
            raise
        print("contenitore già presente:", nome)


def emittente():
    chiave = chiama(P["emittente"])[0]["public_key"]
    Path("/generati/emittente.pem").write_text(
        "-----BEGIN PUBLIC KEY-----\n" + "\n".join(textwrap.wrap(chiave, 64)) + "\n-----END PUBLIC KEY-----\n")
    print("chiave pubblica dell'emittente scritta")


# Concessioni nate da una proposta confermata in THS: una riaccensione le conserva.
_PROPOSTE = ("csv-draft-v2:", "csv-execution-v2:", "stabile-", "ouf-role:")


def _sostanza(bundle):
    descrittori = {c["capabilityId"]: (c["operation"], c["requiredScope"], tuple(sorted(c["allowedActors"])))
                   for c in bundle["capabilities"]}
    livelli = lambda g: tuple((g.get("constraints") or {}).get("allowedDetailLevels") or ())
    return descrittori, sorted((g["capabilityId"], g.get("subjectId") or "", g.get("servicePrincipalId") or "", livelli(g))
                               for g in bundle["grants"]
                               if not g["grantId"].startswith(_PROPOSTE))


def permessi():
    """Pubblica il primo bundle come amministratore, dalle API di Authorization e attraverso il Gateway."""
    token = Persona("admin").token("authorization.bootstrap", "authorization.policy.admin")
    base = P["pubblica"] + "/api/trusted-human/v1/authorization"

    def invia(percorso, corpo=None, **intestazioni):
        richiesta = urllib.request.Request(base + percorso, method="GET" if corpo is None else "POST",
                                           data=None if corpo is None else json.dumps(corpo).encode(), headers={
                                               "Authorization": "Bearer " + token, "Content-Type": "application/json",
                                               **{k.replace("_", "-"): v for k, v in intestazioni.items()}})
        try:
            with urllib.request.urlopen(richiesta, timeout=30, context=CONTESTO) as risposta:
                return risposta.status, risposta.read().decode()
        except urllib.error.HTTPError as errore:
            return errore.code, errore.read().decode("utf-8", "replace")

    for _ in range(60):
        stato, testo = invia("/policies/active")
        if stato < 500:
            break
        time.sleep(2)
    documento = json.loads(Path("/generati/permessi.json").read_text())
    atteso = documento["bundle"]
    if stato == 200:  # riaccensione: si pubblica una nuova versione solo se i permessi sono cambiati
        attivo = json.loads(testo)["policy"]
        # Le proposte aggiungono al bundle anche la loro capability.
        proprie = {c["capabilityId"] for c in atteso["capabilities"]}
        usate = {g["capabilityId"] for g in attivo["grants"] if g["grantId"].startswith(_PROPOSTE)}
        atteso["capabilities"] += [c for c in attivo["capabilities"] if c["capabilityId"] in usate - proprie]
        if _sostanza(attivo) == _sostanza(atteso):
            print("permessi già pubblicati, versione", attivo["version"])
            return
        atteso["version"] = attivo["version"] + 1
        atteso["grants"] += [g for g in attivo["grants"] if g["grantId"].startswith(_PROPOSTE)]
    for voce in documento["capability"]:
        stato, testo = invia("/capabilities", voce)
        if stato not in (200, 201, 409):
            raise SystemExit(f"capability {voce['descriptor']['capabilityId']}: {stato} {testo[:400]}")
        if stato == 409:
            print("capability già registrata in altra forma:", voce["descriptor"]["capabilityId"], testo[:200])
    stato, testo = invia("/policies", documento["bundle"])
    print("bundle proposto:", stato, testo[:200])
    if stato not in (200, 201):
        raise SystemExit(1)
    proposta = json.loads(testo)
    stato, testo = invia(f"/policies/{proposta['id']}:publish", {}, If_Match=f'"{proposta["revision"]}"')
    print("bundle pubblicato:", stato, testo[:200])
    if stato != 200:
        raise SystemExit(1)


{"oggetti": oggetti, "emittente": emittente, "permessi": permessi}[sys.argv[1]]()
