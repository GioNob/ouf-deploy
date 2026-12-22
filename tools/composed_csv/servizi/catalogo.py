"""Pubblica nel catalogo Semantic i termini del mirror OntoPiA, dalle sole API governate.

catalogo.py sito       pochi termini nativi e completi; i sette del sito li aggiunge adotta.py, con l'impronta della fonte
catalogo.py ontopia    tutte le classi, proprietà e relazioni del mirror, qualunque sia il CSV

ECCEZIONE DEL BANCO (difetto 31): propone il titolare e approva il revisore, entrambi SINTETICI: non è una decisione umana,
e il rilascio viene poi aggiornato dal banco. Nessuna scrittura diretta nel database.
"""
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from persona import P, SESSIONI, Persona

RDFS = "http://www.w3.org/2000/01/rdf-schema#"
COSA = "http://www.w3.org/2002/07/owl#Thing"  # dominio delle proprietà generiche, per esempio nome e descrizione
CLASSE_DEL_SITO = "https://w3id.org/italia/onto/POI/PointOfInterest"
NATIVI = {"https://w3id.org/italia/onto/CLV/" + t for t in ("Address", "City", "hasCity", "Geometry", "alt")}
LOTTO = 100  # solo per le misure: il lotto vero di Semantic si apre soltanto dentro l'analisi di un file
API = P["pubblica"] + "/api/semantic/v1"


def termini(stato):
    """Definizioni native: i vincoli espressi con nodi anonimi (unioni) non hanno forma in questo contratto."""
    risorse = {}
    for voce in json.loads(Path("/ontopia/resources.json").read_text(encoding="utf-8")):
        # Il mirror elenca le proprietà a oggetto due volte: vale la forma più precisa.
        if voce["type"] in ("CLASS", "RELATIONSHIP") or voce["type"] == "PROPERTY" and voce["uri"] not in risorse:
            risorse[voce["uri"]] = voce
    if stato == "sito":
        risorse = {iri: risorse[iri] for iri in NATIVI}
    classi = {iri for iri, v in risorse.items() if v["type"] == "CLASS"}
    for iri, voce in sorted(risorse.items(), key=lambda p: (p[1]["type"] != "CLASS", p[0])):
        def valori(nome):
            return re.findall("^" + re.escape(f"<{iri}> <{RDFS}{nome}> ") + r"<([^>]+)> \.$", voce["rdf"], re.M)
        domini, codominii = valori("domain"), valori("range")
        definizione = {}
        if voce["type"] != "CLASS":
            noti = lambda elenco: [x for x in elenco if x in classi]
            definizione = {"domainRefs": [x for x in domini if x in classi or x == COSA], "rangeRefs": noti(codominii)}
            tipi = [x for x in codominii if "XMLSchema#" in x or x == RDFS + "Literal"]
            if tipi and voce["type"] == "PROPERTY":
                definizione = {"domainRefs": definizione["domainRefs"], "datatype": tipi[0]}
            definizione = {k: v for k, v in definizione.items() if v}
            if (COSA in domini or voce["type"] == "RELATIONSHIP"
                                       and not {"domainRefs", "rangeRefs"} <= definizione.keys()):
                # Proposto a mano non si valida (VAL-002, VAL-003), e la bozza occuperebbe il nome: la strada è l'adozione, adotta.py.
                continue
        taglio = max(iri.rfind("/"), iri.rfind("#")) + 1
        yield {"semanticId": iri, "artifactType": voce["type"], "namespace": iri[:taglio], "localName": iri[taglio:],
               "ownerRef": "banco", "authorityRef": voce["ontology"] or iri[:taglio], "semanticVersion": "1.0.0",
               "labels": {k: v[0] for k, v in voce["labels"].items() if k in ("it", "en") and v}, "definition": definizione}


class Responsabile:
    """Persona sintetica del banco: rinnova il token prima che scada."""

    def __init__(self, nome, *ambiti):
        self.persona, self.ambiti, self.preso = Persona(nome), ambiti, 0

    def rinnova(self):
        if time.monotonic() - self.preso > 120:
            self.token, self.preso = self.persona.token(*self.ambiti), time.monotonic()

    def invia(self, url, corpo=None, metodo="POST"):
        risposta = self.persona.apri(url, None if metodo == "GET" else json.dumps(corpo or {}).encode(), {
            "Authorization": "Bearer " + self.token, "Content-Type": "application/json",
            "Idempotency-Key": str(uuid.uuid4())}, metodo)
        testo = risposta.read().decode("utf-8", "replace")
        return risposta.status, json.loads(testo) if testo.startswith("{") else testo


def cerca(valore, chiave):
    if isinstance(valore, dict):
        if valore.get(chiave) is not None:
            return valore[chiave]
        valore = list(valore.values())
    return next((t for v in valore for t in [cerca(v, chiave)] if t is not None), None) if isinstance(valore, list) else None


def a_gruppi(chi, elenco, lavoro):
    with ThreadPoolExecutor(4) as squadra:
        for i in range(0, len(elenco), 200):
            chi.rinnova()
            yield from squadra.map(lavoro, elenco[i:i + 200])


def pubblica(stato, voci=None):
    chi = Responsabile("titolare", "ouf.semantic.propose", "ouf.semantic.review.prepare", "ouf.semantic.approval.request")
    revisore = Responsabile("revisore", "ouf.semantic.approve", "ouf.semantic.publish")
    misure, inizio = {"stato": stato, "lotti": []}, time.monotonic()
    elenco, scartati, bozze, pronte = list(termini(stato) if voci is None else voci), {}, [], []

    mirror = []

    def scarta(motivo, iri):
        scartati.setdefault(motivo, []).append(iri)

    for voce, (codice, corpo) in zip(elenco, a_gruppi(chi, elenco, lambda v: chi.invia(API + "/artifacts", v))):
        if codice in (200, 201):
            bozze.append((voce["semanticId"], corpo["revisionId"]))
        elif codice == 409 and cerca(corpo, "code") == "SEMANTIC_MIRROR_ADOPTION_REQUIRED":
            mirror.append(voce)
        else:
            scarta(f"proposta {codice} {cerca(corpo, 'code') or str(corpo)[:120]}", voce["semanticId"])
    misure["proposti"], misure["secondiProposte"] = len(elenco), round(time.monotonic() - inizio, 1)
    print(f"proposti {len(elenco)}, accettati {len(bozze)} in {misure['secondiProposte']} s", flush=True)
    adesso = time.monotonic()
    for (iri, revisione), (codice, corpo) in zip(bozze, a_gruppi(
            chi, bozze, lambda b: chi.invia(f"{API}/revisions/{b[1]}:validate"))):
        if codice == 200 and corpo.get("status") == "PASS":
            pronte.append((iri, revisione, corpo["validated_content_hash"]))
        else:
            codici = sorted({i.get("code") or i.get("rule_id") or "?" for i in (corpo.get("issues") or [])
                             if i.get("severity") == "ERROR"}) if isinstance(corpo, dict) else [str(corpo)[:120]]
            scarta(f"validazione {codice} {','.join(codici)}", iri)
    misure["validati"], misure["secondiValidazione"] = len(pronte), round(time.monotonic() - adesso, 1)
    print(f"validati {len(pronte)} in {misure['secondiValidazione']} s", flush=True)
    insieme, riusciti = None, 0
    for i in range(0, len(pronte), LOTTO):
        chi.rinnova()
        revisore.rinnova()
        adesso, prima = time.monotonic(), riusciti
        for iri, revisione, impronta in pronte[i:i + LOTTO]:
            codice, sfida = chi.invia(API + "/approval-challenges", {"revisionId": revisione, "contentHash": impronta})
            if codice != 201:
                scarta(f"revisione {codice} {cerca(sfida, 'code')}", iri)
                continue
            base = f"{P['pubblica']}/api/trusted-human/v1/semantic-approval-challenges/{sfida['challengeId']}"
            codice, scheda = revisore.invia(base + "/decision", {"decision": "APPROVED"})
            if codice != 200:
                raise SystemExit(f"decisione: {codice} {str(scheda)[:600]}")
            codice, esito = revisore.invia(base + "/publish", {
                "approvalDecisionId": scheda["decisionId"], "contentHash": impronta})
            if codice != 200:
                raise SystemExit(f"pubblicazione: {codice} {str(esito)[:600]}")
            insieme, riusciti = esito["publicationSetId"], riusciti + 1
        misure["lotti"].append({"termini": riusciti - prima, "secondi": round(time.monotonic() - adesso, 1)})
        print(f"lotto {len(misure['lotti'])}: {misure['lotti'][-1]}", flush=True)
    if mirror:
        from adotta import adotta
        for voce in mirror:
            etichette = voce["labels"]
            testo = etichette.get("it") or etichette.get("en") or voce["localName"]
            insieme = adotta("-", voce["semanticId"], testo, voce["artifactType"], iniziale=True)
            riusciti += 1
        misure["adottati"] = len(mirror)
        misure["validati"] += len(mirror)
    misure.update(publicationSetId=insieme, secondiTotali=round(time.monotonic() - inizio, 1),
                  pubblicati=riusciti,
                  scartati={k: {"quanti": len(v), "esempi": v[:3]} for k, v in sorted(scartati.items())})
    if voci is not None:
        if riusciti != len(voci):
            raise SystemExit("pubblicazione incompleta")
        return insieme
    (SESSIONI / "catalogo.json").write_text(json.dumps(misure, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(misure, ensure_ascii=False)[:3000])
    if not insieme:
        raise SystemExit("nessun termine pubblicato")


def attendi(atteso):
    """Secondi fino a quando Semantic serve il nuovo catalogo, letto come fa Onboarding."""
    contesto = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
    contesto.load_cert_chain("/materiale/tls/onboarding.pem", "/materiale/tls/onboarding.key")
    inizio, visti = time.monotonic(), []
    while time.monotonic() - inizio < 600:
        richiesta = urllib.request.Request(P["privata"] + "/api/internal/v1/semantic/row-model/catalog", b"", {
            "Content-Type": "application/json", "Authorization": "Bearer " + Path("/token/onboarding-catalogo").read_text().strip()})
        try:
            with urllib.request.urlopen(richiesta, context=contesto, timeout=60) as risposta:
                esito = json.loads(risposta.read())["catalog"]["hash"]
        except urllib.error.HTTPError as errore:
            esito = errore.code
        if not visti or visti[-1][1] != esito:
            visti.append((round(time.monotonic() - inizio, 1), esito))
        if esito == atteso:
            print("catalogo servito dopo", visti[-1][0], "s; risposte viste:", visti)
            return
        time.sleep(0.5)
    raise SystemExit(f"catalogo non servito in 600 s: {visti}")


if __name__ == "__main__":
    attendi(sys.argv[2]) if sys.argv[1] == "attendi" else pubblica(sys.argv[1])
