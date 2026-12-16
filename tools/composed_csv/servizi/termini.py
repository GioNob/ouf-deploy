"""Un termine trovato nel catalogo si apre con gli stessi campi dall'insieme corrente e da uno precedente (difetto 59).

termini.py <testo da cercare>     a banco acceso, con il modello a righe v2 acceso
La ricerca propone sempre l'insieme più recente. Quello precedente è il più vecchio che contiene la stessa revisione: lo legge
banco.py dal database sintetico di Semantic (insiemi.json), perché nessuno strumento del chatbot elenca gli insiemi.
"""
import json
import sys
from pathlib import Path

from persona import Persona
from prova import Mcp

# La consultazione ordinaria, come risponde con v2 spento (SemanticReadService.resolve).
CAMPI = {"semantic_id", "revision_id", "artifact_type", "semantic_version", "lifecycle_status", "label", "description", "definition",
         "canonical_uri", "publication_set_id", "publication_checksum", "dependencies", "dependencies_partial", "rdf_snapshot"}
DELL_INSIEME = {"publication_set_id", "publication_checksum"}

mcp = Mcp(Persona("titolare"))
bene, corpo = mcp.chiama("semantic.search", {"q": sys.argv[1], "limit": 1})
righe = corpo if isinstance(corpo, list) else next((v for k, v in corpo.items() if k != "next" and isinstance(v, list)), [])
if not bene or not righe:
    raise SystemExit(f"ricerca senza risultati: {str(corpo)[:400]}")
riga = righe[0]
corrente, primi = riga["publication_set_id"], json.loads(Path("/sessioni/insiemi.json").read_text(encoding="utf-8"))
precedente = primi.get(riga["revision_id"])
if precedente in (None, corrente):
    raise SystemExit("NON ESEGUITA: nessun insieme precedente contiene questo termine")
aperti, falliti = {}, 0
for nome, insieme in (("corrente", corrente), ("precedente", precedente)):
    bene, corpo = mcp.chiama("semantic.get", {"semanticId": riga["semantic_id"], "revisionId": riga["revision_id"],
                                              "publicationSetId": insieme})
    mancanti = sorted(CAMPI - corpo.keys()) if bene else []
    if bene and not (corpo.get("rdf_snapshot") or {}).get("statements"):
        mancanti.append("rdf_snapshot.statements")
    falliti += not bene or bool(mancanti)
    aperti[nome] = {k: v for k, v in corpo.items() if k in CAMPI - DELL_INSIEME} if bene else None
    print("ok     " if bene and not mancanti else "FALLITO", riga["semantic_id"], "dall'insieme", nome,
          f"mancano {mancanti}" if bene and mancanti else "" if bene else str(corpo)[:300])
# Difetto 60: lo strumento è nel manifesto, ma il Gateway pretende uno scope che il manifesto non dichiara.
lettore = Mcp(Persona("lettore"))
visibile = "semantic.get" in {s["name"] for s in lettore.strumenti()}
bene, corpo = lettore.chiama("semantic.get", {"semanticId": riga["semantic_id"], "revisionId": riga["revision_id"],
                                              "publicationSetId": corrente})
print("nota   ", "persona con il solo scope del manifesto: strumento", "visibile," if visibile else "non visibile,",
      "lettura riuscita" if bene else f"lettura negata {corpo.get('reasonCode') if isinstance(corpo, dict) else corpo}")
if None not in aperti.values():
    uguali = aperti["corrente"] == aperti["precedente"]
    falliti += not uguali
    print("ok     " if uguali else "FALLITO", "stesso contenuto dai due insiemi")
raise SystemExit(falliti > 0)
