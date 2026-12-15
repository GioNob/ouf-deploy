"""Mappe di valori attraverso un APISIX vero: proposta, verifica, attestazione, controlli di compatibilità e installazione.

Accende un data plane privato temporaneo accanto a quello del banco: stessa rete, stessi certificati, stesse identità e stessi
titolari, ma rotte generate dal commit del Gateway da provare. Il banco non cambia. I documenti sono quelli scritti dai moduli
nell'ultimo giro di `contratti`, caso `tipi`; non appartengono a nessuna pratica, quindi il titolare li rifiuta sempre:
la prova dice solo se il Gateway li lascia passare.
"""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import time
import uuid

import configura
import sorgenti
from config import Banco

CODICI = {"B": True, "u0-9f": True, "Sì": True, "°C": True, "ß": True, "a b": True, "中": True, "😀": True,
          "a\tb": False, "a\x85b": False, "a\n": False}
INTERNO = "/api/internal/v1/"
ROTTE = {  # azione -> percorso, identità (certificato, client, scope)
    "propose": ("/api/internal/v2/onboarding/row-model/propose",
                ("mcp", "ouf-mcp-server", "ouf.managed-source.onboarding.review.prepare")),
    "assess": (INTERNO + "semantic/row-model/assess", ("onboarding", "ouf-onboarding", "ouf.semantic.row-model.assess")),
    "attest": ("/api/internal/v2/onboarding/row-model/attest", ("semantic", "ouf-semantic", "ouf.onboarding.row-model.attest")),
    "check-ingestion": (INTERNO + "ingestion/mapping-compatibility", ("onboarding", "ouf-onboarding", "ouf.ingestion.mapping.check")),
    "check-udp": (INTERNO + "udp/mapping-compatibility", ("onboarding", "ouf-onboarding", "ouf.udp.mapping.check")),
    "install": (INTERNO + "udp/lot-control/ONBOARDING/install", ("onboarding", "ouf-onboarding", "ouf.udp.lot.onboarding.install")),
}
# Solo queste rotte conoscono la forma del modello. Le altre lasciano aperti i documenti del candidato, per scelta del Gateway
# (candidate_schema): un codice con caratteri di controllo lo deve rifiutare il titolare, e qui non si prova.
CHIUSE = ("propose", "assess", "attest")


class _Prova(Banco):
    """Il banco acceso, con sorgenti e file generati del solo Gateway in una cartella propria."""
    @property
    def generati(self):
        return self.dati / "gateway-vero" / "generati"

    def sorgente(self, modulo):
        return self.dati / "gateway-vero" / "sorgenti" / modulo


def _mappe(nodo):
    """Tutte le mappe di valori di un documento, ovunque siano."""
    if isinstance(nodo, dict):
        if isinstance(nodo.get("entries"), list) and "targetVocabulary" in nodo:
            yield nodo
        nodo = list(nodo.values())
    for figlio in nodo if isinstance(nodo, list) else ():
        yield from _mappe(figlio)


def documenti(caso: dict, ente: str) -> dict:
    """I documenti che i moduli si scambiano per la stessa pratica, ricavati dal candidato scritto da Onboarding."""
    caso = json.loads(json.dumps(caso).replace(json.dumps(caso["check"]["mapping"]["scope"]["tenant"]), json.dumps(ente)))
    candidato = caso["check"]
    mappatura, prove = candidato["mapping"], candidato["evidence"]
    modello = prove["model"]
    comune = {"practiceRef": mappatura["onboardingVersionId"], "analysisId": modello["analysisId"], "expectedVersion": 1}
    base = {k: v for k, v in modello.items() if k != "result"}
    # La ricevuta THS entra nel risultato solo dopo la conferma: Semantic attesta un modello che non ce l'ha ancora.
    attestato = {**modello, "result": {k: v for k, v in modello["result"].items() if k != "approval"}}
    return {"propose": {**comune, "basis": base, "commandKey": str(uuid.uuid4()), "batchId": "a" * 64},
            "assess": {**comune, "basis": base},
            "attest": {**comune, "model": attestato, "manifest": prove["manifest"], "generation": mappatura["generation"]},
            "check-ingestion": candidato, "check-udp": candidato, "install": caso["install"]}


def prova(banco: Banco, rif: str | None, strumento) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    origine = banco.dati / "contratti" / "scambio" / "caso-tipi.json"
    if not origine.is_file():
        raise SystemExit("manca il caso tipi: lanciare prima `contratti`")
    richieste, attese = {}, {}
    for azione, corpo in documenti(json.loads(origine.read_text(encoding="utf-8")), banco.parametri["tenant"]).items():
        if not any(True for _ in _mappe(corpo)):
            raise SystemExit(f"{azione}: il documento non ha mappe di valori, la prova non direbbe nulla")
        for n, (codice, ammesso) in enumerate(CODICI.items()):
            if not ammesso and azione not in CHIUSE:
                continue
            variante = copy.deepcopy(corpo)
            for mappa in _mappe(variante):
                mappa["entries"][0]["code"] = codice
            percorso, identita = ROTTE[azione]
            nome = f"{azione}-{n}"
            richieste[nome] = {"azione": azione, "percorso": percorso, "identita": identita, "corpo": variante}
            attese[nome] = (azione, codice, ammesso)
    file = banco.dati / "sessioni" / "mappe.json"
    file.write_text(json.dumps(richieste), encoding="utf-8")

    vero = _Prova(banco.parametri, banco.dati)
    if rif:
        vero.moduli["gateway"].update(rif=rif, intatto=True)
    sorgenti.copia(vero, "gateway", "gateway-vero/sorgenti")
    configura.gateway(vero, configura.bundle(vero))
    nome = f"{banco.progetto}-gateway-vero"
    contenitore = json.loads(subprocess.run(["docker", "inspect", f"{banco.progetto}-gateway-privato-1"], check=True,
                                            capture_output=True).stdout)[0]
    subprocess.run(["docker", "rm", "-f", nome], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", nome, "--memory", "1g", "--network", next(iter(contenitore["NetworkSettings"]["Networks"])),
                    *(v for g in contenitore["HostConfig"]["GroupAdd"] for v in ("--group-add", g)),
                    "--env-file", str(vero.generati / "gateway.env"), "-e", "APISIX_STAND_ALONE=true",
                    "-v", f"{banco.progetto}_materiale:/materiale:ro", "-v", f"{vero.generati / 'gateway-privato'}:/usr/local/apisix/conf-banco:ro",
                    "--entrypoint", "bash", contenitore["Config"]["Image"], *contenitore["Config"]["Entrypoint"][1:]],
                   check=True, capture_output=True)
    try:
        time.sleep(12)
        uscita = strumento(banco, "/servizi/mappe.py", nome, "/sessioni/mappe.json", capture_output=True)
        time.sleep(5)  # APISIX scrive gli accessi a blocchi
        registro = subprocess.run(["docker", "logs", nome], capture_output=True)
        righe = (registro.stdout + registro.stderr).decode("utf-8", "replace")
    finally:
        subprocess.run(["docker", "rm", "-f", nome], capture_output=True)
    (banco.dati / "gateway-vero" / "registro.log").write_text(righe, encoding="utf-8")
    if uscita.returncode:
        raise SystemExit(f"invio non riuscito: {uscita.stderr[-1500:]}")
    # Il Gateway toglie User-Agent solo quando inoltra: chi è fermato resta nel registro con il proprio nome e senza titolare.
    fermati = {chi for chi in attese if re.search(rf'"{chi}" - - ', righe)}
    for azione, (percorso, _) in ROTTE.items():
        inoltrate = len(re.findall(rf'"POST {re.escape(percorso)} HTTP/1.1" \d+ \d+ \S+ "-" "-" \d+\.\S+ \d+ ', righe))
        if inoltrate != sum(a[0] == azione and chi not in fermati for chi, a in attese.items()):
            raise SystemExit(f"{azione}: il registro di APISIX non conferma le risposte, vedi {banco.dati / 'gateway-vero/registro.log'}")
    errori = 0
    for riga in uscita.stdout.splitlines():
        chi, stato, testo = json.loads(riga)
        azione, codice, ammesso = attese[chi]
        passato = chi not in fermati
        errori += passato != ammesso
        print(f"{'OK  ' if passato == ammesso else 'FAIL'} {azione:15} codice {codice!r:9} "
              f"{'arriva al titolare' if passato else 'fermato dal Gateway'} ({stato}) {testo[:160]}")
    print(f"prova del solo passaggio dal Gateway {vero.moduli['gateway']['rif']}, non passo E2E: {len(attese) - errori} su {len(attese)} come atteso")
    return int(errori > 0)
