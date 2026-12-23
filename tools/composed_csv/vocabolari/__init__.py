"""D-158, dati sintetici e mirror privato."""
from collections import Counter
import hashlib
import json
import uuid

BASE = "https://w3id.org/italia/onto/"
ONTO = BASE + "BancoSintetico/"
CV = "https://w3id.org/italia/controlled-vocabulary/"
SCHEMA = CV + "banco-sintetico/finiture"
PROP = ONTO + "finitura"
CLASSE = ONTO + "Campione"
SKOS = "http://www.w3.org/2004/02/skos/core#"
RDFS = "http://www.w3.org/2000/01/rdf-schema#"
OWL = "http://www.w3.org/2002/07/owl#"
VOCI = {"FVQ01": "Satinatura lunare", "FVQ02": "Lucidatura marina", "FVQ03": "Velatura alpina",
        "FVQ04": "Brunitura solare", "FVQ05": "Smaltatura polare"}
IGNOTO = "FVQ99"
PACCHETTO = "ouf.codelist-exchange.v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def scrivi(file, obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    file.write_bytes(raw)
    return sha(raw)


def mirror(cartella):
    cartella.mkdir(parents=True, exist_ok=True)
    risorse = []
    tipo = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
    ontologia = ONTO.rstrip("/")
    # Come nel mirror vero: senza un editore dichiarato Semantic non ammette l'adozione.
    dichiarazione = "".join(f"<{ontologia}> <{p}> {v} .\n" for p, v in (
        ("http://purl.org/dc/terms/publisher", "<urn:ouf:banco:editore-sintetico>"),
        (RDFS + "label", '"Ontologia sintetica del banco"@it')))

    def voce(uri, kind, label, classe, *relazioni):
        pred = SKOS + "prefLabel" if kind in ("CONCEPT", "VOCABULARY") else RDFS + "label"
        triple = [(tipo, f"<{classe}>"), (pred, f'"{label}"@it'), *relazioni]
        if kind in ("CLASS", "PROPERTY"):
            triple.append((RDFS + "isDefinedBy", f"<{ontologia}>"))
        rdf = "".join(f"<{uri}> <{p}> {v} .\n" for p, v in triple)
        risorse.append(dict(uri=uri, type=kind, labels={"it": [label]}, comments={}, ontology=ontologia,
                            sourceFile="Ontologie/BancoSintetico.ttl", rdf=rdf, ontologyRdf=dichiarazione))

    voce(CLASSE, "CLASS", "Campione", OWL + "Class")
    voce(ONTO + "identificativo", "PROPERTY", "Identificativo", OWL + "DatatypeProperty",
         (RDFS + "domain", f"<{CLASSE}>"), (RDFS + "range", "<http://www.w3.org/2001/XMLSchema#string>"))
    voce(ONTO + "denominazione", "PROPERTY", "Denominazione", OWL + "DatatypeProperty",
         (RDFS + "domain", f"<{CLASSE}>"), (RDFS + "range", "<http://www.w3.org/2001/XMLSchema#string>"))
    voce(PROP, "PROPERTY", "Finitura", OWL + "ObjectProperty", (RDFS + "domain", f"<{CLASSE}>"),
         (RDFS + "range", f"<{SKOS}Concept>"), (ONTO + "controlledVocabulary", f"<{SCHEMA}>"))
    voce(SCHEMA, "VOCABULARY", "Finiture", SKOS + "ConceptScheme")
    for codice, label in VOCI.items():
        voce(SCHEMA + "/" + codice, "CONCEPT", label, SKOS + "Concept",
             (SKOS + "notation", f'"{codice}"'), (SKOS + "inScheme", f"<{SCHEMA}>"))
    raw = (dichiarazione + "".join(v["rdf"] for v in risorse)).encode()
    file = cartella / risorse[0]["sourceFile"]
    file.parent.mkdir(exist_ok=True)
    file.write_bytes(raw)
    for v in risorse:
        v["fileSha256"] = sha(raw)
    artifact = scrivi(cartella / "resources.json", risorse)
    counts = Counter(v["type"] for v in risorse)
    return scrivi(cartella / "manifest.json", dict(
        formatVersion=1, commit=sha(raw)[:40], date="2026-12-01T00:00:00Z", artifactSha256=artifact,
        files={risorse[0]["sourceFile"]: sha(raw)}, counts=dict(counts, RELATIONSHIP=0, ONTOLOGY=0),
        excludedFiles={}, topConceptLinksPreserved=True))


def rilascio(cartella, catalog_hash):
    # OntopiaIndex:87, OntopiaMirrorProvider:140, DiscoveryLexicalRanking.Settings.
    manifest = (cartella / "manifest.json").read_bytes()
    index = sha(("ontopia-index-v2\n" + json.loads(manifest)["artifactSha256"]).encode())
    ranking = ("Settings[threshold=0.59, labelWeight=0.9, localNameWeight=0.81, commentWeight=0.04, "
               "descriptionWeight=0.045, sampleWeight=0.05, domainWeight=0.06]")
    generation = sha("\n".join([sha(manifest), index, ranking, CV, BASE]).encode())
    return {"catalog-hash": catalog_hash, "generation": generation, "property-iri": PROP,
            "range-iri": SKOS + "Concept", "scheme-iri": SCHEMA, "edition": "1.0.0",
            "revision-id": str(uuid.uuid5(uuid.NAMESPACE_URL, SCHEMA + generation))}


def proposta():
    return dict(contract="ouf.codelist.proposal.v1", field="finitura", propertyIri=PROP, node="record",
                rangeIri=SKOS + "Concept", schemeIri=SCHEMA, match=dict(criterion="NOTATION"),
                normalization=dict(spaces="TRIM_ASCII", case="UPPER_ASCII", leadingZeros="PRESERVE"),
                validity=dict(clock="OBSERVED_AT"), dependsOn=[])


def dati(cartella, seme):
    cartella.mkdir(parents=True, exist_ok=True)
    for nome in ("V", "W"):
        righe = ["identificativo;finitura;denominazione"]
        for n in range(24):
            codice = IGNOTO if nome == "W" and n == 23 else list(VOCI)[n % len(VOCI)]
            righe.append(f"R{seme}-{n:02};{codice};  Campione {seme}-{n:02}  ")
        raw = ("\r\n".join(righe) + "\r\n").encode()
        (cartella / (nome + ".csv")).write_bytes(raw)
        scrivi(cartella / (nome + ".oracle.json"), dict(rows=24, represented=24, count=24, excluded=[],
               delimiter=";", fileHash="sha256:" + sha(raw), vocabolari=nome))
        scrivi(cartella / (nome + ".human.json"), [dict(section="FIELD", target="denominazione",
               comment="Togli gli spazi superflui dalla denominazione.")])
        eventi = [dict(event="class", intent="Campione", acceptable=["Campione"],
                       search=["Campione"], reason="Ogni riga rappresenta un campione.")]
        for revisione in (1, 2):
            piano = dict(grain="Un campione per riga", key=["identificativo"], reason="Identificativo interno al lotto.",
                         fields=dict(finitura=dict(codelist=proposta())))
            if revisione == 2:
                piano["answer"] = "Ho tolto gli spazi superflui dalla denominazione."
                piano["fields"]["denominazione"] = dict(reader="TEXT_NFC_TRIM_V1", reason="Elimino gli spazi.")
            eventi.append(dict(event="plan", revision=revisione, csvPlan=piano,
                               meaning=dict(identificativo="Identificativo", finitura="Finitura",
                                            denominazione="Denominazione")))
        (cartella / (nome + ".jsonl")).write_bytes("".join(json.dumps(e) + "\n" for e in eventi).encode())
    return cartella
