"""Banco composto CSV: costruisci, accendi, salute, spegni."""
from __future__ import annotations

import argparse
import codecs
import csv
import hashlib
import io
import json
import re
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import attese
import catena
import mirror
import sorgenti
import frame
from config import MODULI, QUI, Banco, esegui

# Ogni gruppo parte quando il precedente è pronto.
GRUPPI = (
    ("pg-iam", "pg-mcp", "pg-onboarding", "pg-semantic", "pg-ingestion", "pg-udp", "oggetti", "iam"),
    ("credenziali",),  # Onboarding pretende i token dei comandi già all'avvio
    ("onboarding", "gateway"),
    ("semantic",),
    ("onboarding-tls", "semantic-tls", "ingestion", "udp", "gateway-privato"),
    ("ingestion-tls", "udp-tls"),
    ("mcp", "mcp-manutenzione", "m8"),  # M8 v3 è pronto solo se raggiunge MCP
)
SERVIZI_DEL_MODULO = {
    "mcp": [("mcp", "mcp-manutenzione")], "gateway": [("gateway", "gateway-privato", "m8")],
    **{m: [(m,), (m + "-tls",)] for m in ("onboarding", "semantic", "ingestion", "udp")}}
# Sonde eseguite dentro la rete del banco, con la CA del banco e i nomi veri.
SONDE = {
    "iam": "{iam}/.well-known/openid-configuration", "oggetti": "http://oggetti:9000/minio/health/ready",
    "onboarding": "http://onboarding:8080/actuator/health/readiness",
    "gateway": "{api}/.well-known/oauth-protected-resource", "credenziali": "file:///token/pronto",
    "semantic": "http://semantic:8080/actuator/health/readiness",
    "onboarding-tls": "https://onboarding.{dominio}:8443/actuator/health/readiness",
    "semantic-tls": "https://semantic.{dominio}:8443/actuator/health/readiness",
    **{s + suffisso: f"{base}/actuator/health/readiness" for s in ("ingestion", "udp") for suffisso, base in (
        ("", f"http://{s}:8080"), ("-tls", f"https://{s}.{{dominio}}:8443"))},
    "gateway-privato": "https://interno.{dominio}:19443/",
    "m8": "https://m8.{dominio}:19444/health/ready", "mcp": "http://mcp:8080/health/ready",
}


def compose(banco: Banco, *argomenti: str, **opzioni):
    return subprocess.run(["docker", "compose", "--env-file", str(banco.generati / "compose.env"), "-f",
                           str(QUI / "compose.yaml"),
                           *(("-f", str(banco.generati / "vocabolari.json")) if banco.vocabolari else ()),
                           *argomenti], text=True, encoding="utf-8", **opzioni)


def strumento(banco: Banco, *argomenti: str, **opzioni):
    return compose(banco, "--progress", "quiet", "run", "--rm", "--no-deps", "-T", "strumenti", *argomenti, **opzioni)


def _passo(banco: Banco, *argomenti: str) -> None:
    if strumento(banco, *argomenti).returncode:
        raise SystemExit(f"passo fallito: {' '.join(argomenti)}")


def sonda(banco: Banco, servizi) -> dict:
    valori = {"iam": banco.emittente, "api": banco.pubblica, "dominio": banco.parametri["dominio"]}
    domande = {s: SONDE[s].format(**valori) for s in servizi if s in SONDE}
    esito = strumento(banco, "/servizi/sonda.py", json.dumps(domande), capture_output=True)
    if esito.returncode:
        return {s: esito.stderr.strip()[-200:] for s in domande}
    return json.loads(esito.stdout)


def attendi(banco: Banco, servizi, secondi: int) -> None:
    scadenza, stato = time.monotonic() + secondi, {}
    while time.monotonic() < scadenza:
        stato = sonda(banco, servizi)
        if all(v == "pronto" for v in stato.values()):
            print("pronti:", ", ".join(stato), flush=True)
            return
        caduti = compose(banco, "ps", "-a", "--status", "exited", "--format", "{{.Service}}", *servizi,
                         capture_output=True).stdout.split()
        if caduti:
            for servizio in caduti:
                compose(banco, "logs", "--no-log-prefix", "--tail", "25", servizio)
            raise SystemExit("servizi terminati: " + ", ".join(caduti))
        time.sleep(3)
    raise SystemExit("servizi non pronti: " + json.dumps(stato, indent=1, ensure_ascii=False))


def accendi(banco: Banco, proposte: bool = True) -> None:
    import configura
    import materiale

    sorgenti.minio(banco)
    for modulo in MODULI:
        if modulo not in banco.immagini():
            raise SystemExit(f"manca l'immagine di {modulo}: eseguire prima `costruisci`")
    materiale.prepara(banco)
    realm = banco.generati / f"realm/{banco.parametri['realm']}-realm.json"
    precedente = realm.read_bytes() if realm.exists() else None
    configura.tutto(banco)
    if precedente not in (None, realm.read_bytes()):  # realm cambiato: si importa in un archivio nuovo
        compose(banco, "--progress", "quiet", "rm", "-sf", "iam", "keycloak", "pg-iam")
    if compose(banco, "--progress", "quiet", "run", "--rm", "custodia").returncode:
        raise SystemExit("custodia del materiale non riuscita")
    for indice, gruppo in enumerate(GRUPPI):
        # I moduli rinascono sempre: leggono la configurazione appena generata. I dati restano nei volumi.
        opzioni = ["--no-deps", "--force-recreate"] if indice else ["--quiet-pull"]
        if compose(banco, "--progress", "quiet", "up", "-d", *opzioni, *gruppo).returncode:
            raise SystemExit("avvio non riuscito: " + ", ".join(gruppo))
        attendi(banco, gruppo, 300)
        if indice == 0:
            _passo(banco, "/servizi/prepara.py", "oggetti")
            _passo(banco, "/servizi/prepara.py", "emittente")
        if indice == 2:
            _passo(banco, "/servizi/prepara.py", "permessi")
        if indice == 4 and compose(banco, "run", "--rm", "-T", "mcp-migrazione").returncode:
            raise SystemExit("migrazione di MCP fallita")
    if proposte:
        _passo(banco, "/servizi/prova.py", "proposte")
    # Dopo le proposte: Onboarding legge il catalogo e Semantic lo notifica solo con quei permessi.
    if banco.vocabolari and not (banco.generati / "semantic/pubblicato.json").exists():
        catalogo(banco, "ontopia")


def _riavvia(banco: Banco, modulo: str) -> None:
    servizi = SERVIZI_DEL_MODULO[modulo]
    if compose(banco, "--progress", "quiet", "stop", *(nome for gruppo in servizi for nome in gruppo)).returncode:
        raise SystemExit("arresto non riuscito: " + modulo)
    for gruppo in servizi:
        if compose(banco, "--progress", "quiet", "up", "-d", "--no-deps", "--force-recreate", *gruppo).returncode:
            raise SystemExit("avvio non riuscito: " + ", ".join(gruppo))
        attendi(banco, gruppo, 300)


def sostituisci(banco: Banco, moduli: list[str], timeout: int = 300) -> None:
    """Riavvia con immagine e configurazione nuove i soli servizi dei moduli indicati. Permessi e realm non cambiano."""
    import configura

    sorgenti.attuali(banco, moduli)
    configura.tutto(banco)
    for modulo in moduli:
        if modulo == "semantic":
            frame.cambia(banco, compose, timeout, lambda: _riavvia(banco, "semantic"))
        else:
            _riavvia(banco, modulo)
    pubblicato = banco.generati / "semantic/pubblicato.json"
    if "semantic" in moduli and pubblicato.exists() and "stato" in json.loads(pubblicato.read_text()):
        _attendi_catalogo(banco, banco.catalogo_vivo)  # finché Onboarding non conferma il rilascio, MCP rimanda ogni pratica nuova


def _attendi_catalogo(banco: Banco, vivo: bool = False) -> None:
    # Con il catalogo vivo ogni termine approvato ne cambia l'impronta: quella del rilascio iniziale non torna più.
    _passo(banco, "/servizi/catalogo.py", "attendi",
           "vivo" if vivo else json.loads((banco.generati / "semantic/rilascio.json").read_text())["catalogHash"])
    # Cambiare modalità con un avviso ancora da consegnare a Onboarding blocca il catalogo (difetto 81).
    for _ in range(60):
        letto = compose(banco, "exec", "-T", "pg-semantic", "sh", "-c", 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -qAt',
                        input="select state from ouf_sem.row_model_catalog_outbox where state not in ('BASELINE','ACKED')",
                        capture_output=True)
        if letto.returncode == 0 and not letto.stdout.strip():
            return
        time.sleep(2)
    raise SystemExit("avviso di catalogo non consegnato a Onboarding: " + (letto.stdout or letto.stderr).strip())


def catalogo(banco: Banco, stato: str) -> None:
    """Porta il catalogo Semantic a uno stato noto. Eccezione del banco: vedi servizi/catalogo.py."""
    import configura

    scelto = banco.generati / "semantic/pubblicato.json"
    precedente = json.loads(scelto.read_text()) if scelto.exists() else {
        "epoch": 1, "publicationSetId": str(uuid.uuid4())}
    if scelto.exists():  # gli insiemi sono cumulativi: si riparte da un archivio vuoto
        compose(banco, "--progress", "quiet", "rm", "-sf", "semantic", "semantic-tls", "pg-semantic")
        esegui("docker", "volume", "rm", f"{banco.progetto}_pg-semantic")
        precedente.pop("stato", None)
        scelto.write_text(json.dumps(precedente))  # senza stato il catalogo è da popolare; l'epoca non torna mai indietro
        compose(banco, "--progress", "quiet", "up", "-d", "--no-deps", "pg-semantic")
        configura.tutto(banco)
        _riavvia(banco, "semantic")  # volume appena creato, V33 e frame ancora assenti
    if banco.vocabolari:  # un indirizzo del mirror si adotta, non si propone a mano
        _passo(banco, "/servizi/adotta.py", "vocabolari")
    else:
        _passo(banco, "/servizi/catalogo.py", stato)
    pubblicazione = json.loads((banco.dati / "sessioni/catalogo.json").read_text(encoding="utf-8"))
    if banco.vocabolari and (pubblicazione.get("pubblicati") != 4 or pubblicazione.get("scartati")):
        raise SystemExit("Catalogo D-158 incompleto: attesi la classe Campione e i tre campi")
    insieme = pubblicazione["publicationSetId"]
    scelto.write_text(json.dumps({"stato": stato, "epoch": precedente["epoch"] + 1, "publicationSetId": insieme}))
    configura.tutto(banco)  # Semantic rilegge il rilascio da sé; MCP lo riceve nell'ambiente
    _attendi_catalogo(banco)
    sostituisci(banco, ["semantic", "mcp"] if banco.catalogo_vivo else ["mcp"])
    if stato == "sito":
        _passo(banco, "/servizi/adotta.py", "sito")


def spegni(banco: Banco, tutto: bool) -> None:
    """Ferma i soli contenitori del progetto; con --tutto elimina anche volumi, chiavi e configurazioni."""
    import configura

    if not (banco.materiale / "completo").exists():
        raise SystemExit("niente da spegnere: il banco non è mai stato acceso")
    configura.compose(banco)  # il file compose può essere cambiato dall'ultima accensione
    if compose(banco, "down", "--remove-orphans", *(["--volumes"] if tutto else [])).returncode:
        raise SystemExit("spegnimento non riuscito")
    if tutto:
        for cartella in (banco.generati, banco.materiale, banco.dati / "sessioni"):
            shutil.rmtree(cartella, ignore_errors=True)


def giro(banco: Banco, argomenti) -> int:
    cartella = banco.dati / "sessioni"
    _passo(banco, "/servizi/prova.py", "sessioni", argomenti.modello)
    nome = f"{argomenti.csv.stem}-{time.strftime('%H%M%S')}"
    (cartella / nome).mkdir()
    for origine, copia in ((argomenti.csv, "dati.csv"), (argomenti.umano, "umano.json"), (argomenti.registro, "registro.jsonl"),
                          (argomenti.csv.with_suffix(".oracle.json"), "dati.oracle.json")):
        shutil.copy(origine, cartella / nome / copia)
    print("rapporto:", cartella / nome / "esito.json", flush=True)
    interno = f"/sessioni/{nome}/"
    comando = ("run", "--rm", "--no-deps", "-T", "driver", "-m", "tools.composed_csv.driver",
               "/sessioni/driver.json", interno + "dati.csv", interno + "umano.json", interno + "esito.json", "--session-log", interno + "registro.jsonl",
               "--oracle", interno + "dati.oracle.json", "--open", str(argomenti.apri),
               *(f"--declare={colonna}" for colonna in argomenti.dichiara))
    if banco.vocabolari and argomenti.csv.stem == "V":
        from vocabolari.esame import giro as giro_v
        return giro_v(banco, comando, interno + "registro.jsonl", compose, strumento)
    if argomenti.guasto:
        return _giro_con_guasto(banco, comando, cartella / nome / "registro.jsonl")
    return compose(banco, "--progress", "quiet", *comando, "--registry", interno + "registro.jsonl").returncode


def _giro_con_guasto(banco: Banco, comando, registro: Path) -> int:
    """Alla scelta della classe M8 perde Authorization e risponde davvero 503; appena l'ha fatto, la ritrova.

    Riproduce a comando l'attesa che l'orologio della macchina virtuale produce per caso (voci 23 e 53).
    """
    via = attese.Via(banco)
    risposte = [r for r in registro.read_text(encoding="utf-8").splitlines() if r]
    processo = subprocess.Popen(
        ["docker", "compose", "--env-file", str(banco.generati / "compose.env"), "-f", str(QUI / "compose.yaml"),
         "--progress", "quiet", *comando, "--external"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    dinieghi = lambda da: sum('"outcome":"DENIED"' in r for r in compose(
        banco, "logs", "--no-log-prefix", "--since", da, "m8", capture_output=True).stdout.splitlines())
    prodotto = data = None
    for domanda in processo.stdout:
        evento, guasto = json.loads(domanda)["event"], False
        if evento == "class" and prodotto is None:
            guasto, inizio = True, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            via.togli()
        # La scelta rifiutata dal 503 non è stata registrata: alla stessa domanda il chatbot ripete la stessa risposta.
        ripete = evento == "class" and data is not None
        risposta = data if ripete else risposte.pop(0)
        data = risposta if evento == "class" else data
        processo.stdin.write(risposta + "\n")
        processo.stdin.flush()
        if guasto:
            scadenza = time.monotonic() + 20
            while not (prodotto := dinieghi(inizio) > 0) and time.monotonic() < scadenza:
                time.sleep(0.2)
            via.rimetti()
            print("M8 ha risposto 503 durante la scelta della classe:", "sì" if prodotto else "NO, prova non valida", flush=True)
    return processo.wait() | (not prodotto)


def percorso(banco: Banco, argomenti) -> int:
    """Giro con il driver, poi due prove indipendenti: nessun estraneo legge la pratica, ogni riga è pubblicata intera."""
    esito = giro(banco, argomenti)
    ultima = max((banco.dati / "sessioni").glob(argomenti.csv.stem + "-*/esito.json"), key=lambda p: p.stat().st_mtime)
    passi = json.loads(ultima.read_text(encoding="utf-8"))["steps"]
    unita = next((p["unit"] for p in passi if "unit" in p), None)
    if banco.vocabolari and argomenti.csv.stem == "W":
        if esito != 2 or not any(p.get("decisioneW") and p["outcome"] == "BLOCKED" for p in passi):
            return 1
        print("W: copertura parziale, una riga irrisolta. Decisione richiesta alla persona in THS.")
        esito = 0
    if unita:
        esito |= strumento(banco, "/servizi/estraneo.py", unita["profileId"], str(unita["profileVersion"])).returncode
    if banco.vocabolari and argomenti.csv.stem == "V" and not (
            any(p.get("copertura") == "V" for p in passi) and any("canonicalType" in p for p in passi)):
        return 1
    if any("canonicalType" in p for p in passi):
        esito |= righe(banco, ultima.parent.name)
    return esito


ARCHIVIO = """
begin read only;
select json_build_object('mapping', p.bundle, 'oggetti', (
  select json_agg(json_build_object('body', v.body)) from ouf_udp.lot_visible_object v where v.bundle_ref = p.bundle_ref))
from ouf_udp.lot_profile p
where 'sha256:' || encode(sha256(convert_to(to_json(p.bundle_ref)::text, 'UTF8')), 'hex') = :'impronta';
"""


def righe(banco: Banco, nome: str) -> int:
    """Copia dal database sintetico di UDP la generazione visibile del giro, poi la confronta con il CSV. Vedi servizi/righe.py."""
    cartella = banco.dati / "sessioni" / nome
    passi = json.loads((cartella / "esito.json").read_text(encoding="utf-8"))["steps"]
    impronta = next((p["fingerprints"]["publication"] for p in passi if "publication" in p["fingerprints"]), None)
    if not impronta:
        raise SystemExit("il giro non ha una pubblicazione")
    if banco.vocabolari and nome.startswith("V-"):
        from vocabolari.esame import verifica as verifica_v
        if not any(o.get("state") == "VISIBLE" and o.get("count") == 24
                   for p in passi for o in p["observed"] if isinstance(o, dict)):
            return 1
        sql = """begin read only;
select urban_object_id from ouf_udp.codelist_visible_object
where 'sha256:' || encode(sha256(convert_to(to_json(bundle_ref)::text,'UTF8')), 'hex') = :'impronta';"""
        ids = compose(banco, "exec", "-T", "pg-udp", "psql", "-U", "udp", "-d", "udp", "-qAt",
                      "-v", "ON_ERROR_STOP=1", "-v", "impronta=" + impronta, input=sql, capture_output=True)
        return ids.returncode or verifica_v(cartella, ids.stdout.splitlines(), banco, strumento)
    letto = compose(banco, "exec", "-T", "pg-udp", "psql", "-U", "udp", "-d", "udp", "-qAt", "-v", "ON_ERROR_STOP=1",
                    "-v", "impronta=" + impronta, input=ARCHIVIO, capture_output=True)
    if letto.returncode or not letto.stdout.strip() or json.loads(letto.stdout)["oggetti"] is None:
        print("nessuna generazione visibile in UDP per questo giro", letto.stderr.strip()[-300:])
        return 1
    (cartella / "archivio.json").write_text(letto.stdout, encoding="utf-8")
    esito = strumento(banco, "/servizi/righe.py", f"/sessioni/{nome}").returncode
    return 1 if registri(banco, cartella) else esito


def registri(banco: Banco, cartella: Path) -> int:
    """Nessun valore del CSV nei registri dei servizi, dall'inizio del giro.

    Si cercano solo i valori che identificano una riga: presenti una volta sola nella colonna e più lunghi di quattro caratteri.
    Quelli ripetuti o brevi (un comune, SI e NO) comparirebbero per caso: la prova dice in quali colonne non può giudicare.
    """
    oracolo = json.loads((cartella / "dati.oracle.json").read_bytes())
    testo = (cartella / "dati.csv").read_bytes().decode("utf-8-sig")
    tutte = list(csv.DictReader(io.StringIO(testo, newline=""), delimiter=oracolo["delimiter"]))
    colonne = {c: {v for v, n in Counter(r[c] for r in tutte).items() if n == 1 and len(v) > 4} for c in tutte[0]}
    inizio = datetime.fromtimestamp((cartella / "dati.csv").stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    usciti, lette = {}, {}
    for servizio in compose(banco, "ps", "--services", capture_output=True).stdout.split():
        righe = compose(banco, "logs", "--no-log-prefix", "--since", inizio, servizio, capture_output=True).stdout
        lette[servizio] = righe.count("\n")
        for colonna, valori in colonne.items():
            # Anche nella forma ASCII di JSON, dove gli accenti diventano \\uXXXX.
            if n := sum(v in righe or json.dumps(v)[1:-1] in righe for v in valori):
                usciti[f"{servizio}/{colonna}"] = n
    # Un servizio può non avere nulla da scrivere durante il giro: è illeggibile solo se il registro è vuoto fin dall'avvio.
    zitti = [s for s in ("mcp", "onboarding", "semantic", "ingestion", "udp", "gateway", "gateway-privato")
             if not lette.get(s, 0) + lette.get(s + "-tls", 0)]
    muti = [s for s in zitti if not compose(banco, "logs", "--no-log-prefix", s, capture_output=True).stdout.strip()]
    print(json.dumps({"registri": {
        "dal": inizio, "righeLette": sum(lette.values()), "serviziSenzaRighe": zitti, "registriIlleggibili": muti, "valoriUsciti": usciti,
        "colonneNonGiudicabili": sorted(c for c, v in colonne.items() if not v),
        "esito": "FAIL" if usciti or muti else "PASS"}}, ensure_ascii=False, indent=1), flush=True)
    return int(bool(usciti or muti))


def termini(banco: Banco, testo: str) -> int:
    """Insieme più vecchio di ogni revisione, letto dal database sintetico di Semantic. Vedi servizi/termini.py."""
    letto = compose(banco, "exec", "-T", "pg-semantic", "sh", "-c", 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -qAt -v ON_ERROR_STOP=1',
                    input="""set default_transaction_read_only=on;
select json_object_agg(revision_id,publication_set_id) from (
 select distinct on (m.revision_id) m.revision_id,m.publication_set_id from ouf_sem.semantic_publication_member m
 join ouf_sem.semantic_publication_set s using(publication_set_id) where s.status='PUBLISHED' order by m.revision_id,s.created_at) p;
""", capture_output=True)
    if letto.returncode or not letto.stdout.strip():
        raise SystemExit("insiemi non letti: " + letto.stderr.strip()[-300:])
    (banco.dati / "sessioni" / "insiemi.json").write_text(letto.stdout, encoding="utf-8")
    return strumento(banco, "/servizi/termini.py", testo).returncode


def dati_sintetici(banco: Banco, seme: int, righe: int) -> Path:
    """CSV mai visti di domini diversi. A porta anche il BOM: il suo oracolo segue i nuovi byte."""
    dati = banco.dati / "verifiche" / f"dati-{seme}-{righe}"
    if not dati.exists():
        esegui(sys.executable, "-B", banco.parametri["driver"] / "tests/composed_csv/datasets/generate.py", dati,
               "--seed", seme, "--rows", righe)
        contenuto = codecs.BOM_UTF8 + (dati / "A.csv").read_bytes()
        (dati / "A.csv").write_bytes(contenuto)
        oracolo = json.loads((dati / "A.oracle.json").read_text(encoding="utf-8"))
        oracolo["fileHash"] = "sha256:" + hashlib.sha256(contenuto).hexdigest()
        (dati / "A.oracle.json").write_text(json.dumps(oracolo), encoding="utf-8")
    return dati


def esame(banco: Banco, argomenti) -> int:
    """Percorso intero con il driver per ogni CSV richiesto."""
    if set(argomenti.csv) & {"V", "W"}:
        if not banco.vocabolari or set(argomenti.csv) - {"V", "W"} or argomenti.guasto:
            raise SystemExit("V e W richiedono il banco vocabolari e un esame dedicato")
        from vocabolari import dati as dati_v
        dati = dati_v(banco.dati / "verifiche" / f"vocabolari-{argomenti.seme}", argomenti.seme)
        argomenti.apri = 3
    else:
        dati = dati_sintetici(banco, argomenti.seme, argomenti.righe)
    esiti = {}
    for nome in argomenti.csv:
        esiti[nome] = percorso(banco, argparse.Namespace(csv=dati / f"{nome}.csv", umano=dati / f"{nome}.human.json",
                                                     registro=dati / f"{nome}.jsonl", modello="registro",
                                                     apri=argomenti.apri, dichiara=argomenti.dichiara,
                                                     guasto=argomenti.guasto))
    print("esito per CSV (0 superato, 2 blocco semantico motivato):", esiti)
    return int(any(esiti.values()))


def contratti(banco: Banco) -> int:
    """Risposte vere di Semantic lette dal codice di MCP in uso nel banco, compilato dalla sua copia dei sorgenti."""
    if codice := strumento(banco, "/servizi/risposte.py", "/sessioni/contratti").returncode:
        return codice
    return subprocess.run([
        "docker", "run", "--rm", "--memory", "2g", "-v", f"{banco.dati / 'sorgenti' / 'mcp'}:/copia:ro",
        "-v", f"{QUI / 'contratti'}:/prove:ro", "-v", f"{banco.dati / 'sessioni' / 'contratti'}:/risposte:ro",
        "-v", "ouf-banco-csv-go:/go/pkg", "-e", "GOCACHE=/go/pkg/compilati", "golang:1.27.5-alpine", "sh", "-c",
        "cp -r /copia /src && cp /prove/banco_test.go /src/internal/analysis/ && cd /src && "
        "go test -count=1 -run TestBanco -v ./internal/analysis"]).returncode


def verifica(banco: Banco, seme: int) -> int:
    """Quattro CSV mai visti seguiti fino al primo blocco; il confronto è con la verifica precedente."""
    dati = banco.dati / "verifiche" / f"dati-{seme}"
    if not dati.exists():
        esegui(sys.executable, "-B", banco.parametri["driver"] / "tests/composed_csv/datasets/generate.py", dati, "--seed", seme)
    (banco.dati / "sessioni").mkdir(exist_ok=True)
    precedenti = sorted((banco.dati / "verifiche").glob("*.json"))
    rapporto = {"immagini": banco.immagini(), "seme": seme, "csv": {}}
    for nome in ("A", "B", "C", "A-comma-bom"):
        shutil.copy(dati / f"{nome}.csv", banco.dati / "sessioni")
        inizio = time.time()
        uscita = strumento(banco, "/servizi/prova.py", "caricamento", f"/sessioni/{nome}.csv", capture_output=True)
        righe = [r for r in uscita.stdout.splitlines() if r.startswith("ESITO ")]
        esito = json.loads(righe[-1][6:]) if righe else {"codice": "PROVA_INTERROTTA", "dettaglio": (uscita.stdout + uscita.stderr).strip()[-900:]}
        time.sleep(3)  # i data plane scrivono il registro degli accessi a blocchi
        esito["gateway"] = _rifiuti(banco, int(time.time() - inizio) + 2)
        rapporto["csv"][nome] = esito
        print(f"{nome}: {' > '.join(esito.get('percorso', []))} | {esito.get('azione')} {esito.get('codice') or ''}"
              f" {esito.get('motivo') or ''}", *(f"\n    {r}" for r in esito["gateway"]), flush=True)
    chiave = lambda r: {n: [e.get(c) for c in ("ultimo", "azione", "codice", "motivo")] for n, e in r["csv"].items()}
    if precedenti:
        prima = json.loads(precedenti[-1].read_text(encoding="utf-8"))
        print("rispetto alla verifica precedente:", "nessun cambiamento" if chiave(prima) == chiave(rapporto) else
              "CAMBIATO, prima era " + json.dumps(chiave(prima), ensure_ascii=False))
    percorso = banco.dati / "verifiche" / time.strftime("%Y%m%d-%H%M%S.json")
    percorso.write_text(json.dumps(rapporto, indent=1, ensure_ascii=False), encoding="utf-8")
    print("rapporto:", percorso)
    # Un blocco del percorso è un risultato; l'errore è solo non aver potuto provare.
    return int(any(e["codice"] == "PROVA_INTERROTTA" for e in rapporto["csv"].values()))


def _rifiuti(banco: Banco, secondi: int) -> list[str]:
    """Risposte di errore e rifiuti di schema registrati dai due data plane durante la prova."""
    trovati = []
    for servizio in ("gateway", "gateway-privato"):
        testo = compose(banco, "logs", "--no-log-prefix", "--since", f"{secondi}s", servizio, capture_output=True).stdout
        for riga in testo.splitlines():
            risposta = re.search(r'"([A-Z]+ /[^ "?]*)[^"]*" ([45]\d\d) ', riga)
            schema = re.search(r"schema validation failed: (.*?), client:", riga)
            if risposta:
                trovati.append(f"{servizio}: {risposta[1]} {risposta[2]}")
            elif schema:
                trovati.append(f"{servizio}: schema: {schema[1][:300]}")
    return list(dict.fromkeys(trovati))[:12]


def misura(sessioni, config):
    print("THS = revisore sintetico incluse verifiche locali, escluse pause e richieste HTTP")
    print("Righe  Fase             Tot ms   MCP ms  Pausa ms   THS ms  HTTP THS ms  Chiamate  POLL")
    for sessione in sessioni:
        percorso = sessione
        if not percorso.exists():
            dati = json.loads(config.read_text(encoding="utf-8"))["dati"]
            percorso = config.parent / dati / "sessioni" / sessione
        if percorso.is_dir():
            percorso /= "esito.json"
        rapporto = json.loads(percorso.read_text(encoding="utf-8"))
        fasi = rapporto.get("phases")
        if not fasi:
            raise SystemExit(f"{sessione} senza misure per fase")
        campi = ("elapsedMs", "callMs", "machineWaitMs", "humanWaitMs", "thsHttpMs", "calls", "polls")
        totale = {k: sum(f[k] for f in fasi) for k in campi}
        if abs(totale["elapsedMs"] - rapporto["totalMs"]) > rapporto["toleranceMs"]:
            raise SystemExit(f"{sessione} con tempi incoerenti")
        print(sessione)
        for fase in [*fasi, dict(name="Totale", **totale)]:
            print(f"{rapporto.get('rows', '-'):>6}  {fase['name']:<14}",
                  " ".join(f"{fase[k]:>{w}}" for k, w in zip(campi, (8, 8, 9, 8, 12, 9, 5))))


def main() -> None:
    analisi = argparse.ArgumentParser(description=__doc__)
    analisi.add_argument("--config", type=Path, default=QUI / "banco.json")
    comandi = analisi.add_subparsers(dest="comando", required=True)
    mirror.opzioni(comandi.add_parser("mirror", help="genera e verifica il mirror OntoPiA da Semantic"))
    comando = comandi.add_parser("misura", help="confronta esiti locali per nome, cartella o file")
    comando.add_argument("sessioni", type=Path, nargs="+")
    comando = comandi.add_parser("costruisci", help="copia i sorgenti e costruisce le immagini")
    comando.add_argument("moduli", nargs="*", default=list(MODULI), choices=[*MODULI, []])
    comando.add_argument("--rif", help="commit da usare al posto dell'albero di lavoro")
    comando = comandi.add_parser("accendi", help="genera materiale e configurazione e avvia tutto, fino ai permessi pubblicati")
    comando.add_argument("--senza-proposte", action="store_true", help="solo i permessi di partenza, come prima delle conferme in THS")
    comando = comandi.add_parser("verifica", help="segue quattro CSV e riporta il primo blocco di ciascuno")
    comando.add_argument("--seme", type=int, default=None, help="dati sintetici; se manca, sempre nuovi")
    comando = comandi.add_parser("ciclo", help="costruisci, accendi e verifica in un solo comando")
    comando.add_argument("moduli", nargs="*", default=list(MODULI), choices=[*MODULI, []])
    comando = comandi.add_parser("esame", help="percorso intero con il driver, da CSV mai visti a VISIBLE")
    comando.add_argument("csv", nargs="+", choices=["A", "B", "C", "V", "W"])
    comando.add_argument("--seme", type=int, default=secrets.randbelow(10**6))
    comando.add_argument("--righe", type=int, default=240)
    comando.add_argument("--apri", type=int, default=0, metavar="N", help="colonne che la persona rende pubbliche nella scheda")
    comando.add_argument("--dichiara", action="append", default=[], metavar="COLONNA",
                         help="colonna con avviso che la persona sintetica dichiara senza dati personali")
    comando.add_argument("--guasto", action="store_true", help="M8 risponde 503 una volta durante la scelta della classe")
    comando = comandi.add_parser("sostituisci", help="riavvia i servizi dei moduli appena ricostruiti, senza toccare il resto")
    comando.add_argument("moduli", nargs="+", choices=MODULI)
    ripara = comandi.add_parser("frame-ripara", help="riallinea discovery a Semantic in esercizio solo su base quieta")
    for azione in (comando, ripara):
        azione.add_argument("--timeout-drain", type=int, default=300, help="secondi per lo svuotamento discovery")
    comando = comandi.add_parser("catalogo", help="pubblica i termini OntoPiA con titolare e revisore sintetici")
    comando.add_argument("stato", choices=["sito", "ontopia"], help="i sette termini del sito per adozione e pochi nativi, oppure l'intero mirror come termini nativi")
    comando = comandi.add_parser("contratti", help="fa parlare fra loro i moduli senza accendere il banco: da eseguire prima di costruisci")
    comando.add_argument("--rif", action="append", default=[], metavar="MODULO=COMMIT", help="versione da provare al posto di quella in banco.json")
    comando.add_argument("--csv130", type=Path, metavar="CARTELLA", help="prova anche gli esempi comuni csv-130, con le opzioni nuove accese")
    comandi.add_parser("salute", help="interroga ogni servizio")
    comando = comandi.add_parser("spegni", help="ferma i contenitori del banco")
    comando.add_argument("--tutto", action="store_true", help="elimina anche volumi, chiavi e configurazioni")
    comando = comandi.add_parser("umano", help="apre chatbot e browser dedicati per una persona vera")
    comando.add_argument("--cancella", action="store_true", help="elimina browser e chatbot dedicati; servizi e dati caricati restano (si eliminano con spegni --tutto)")
    comando = comandi.add_parser("prova", help="esegue una prova dentro la rete del banco")
    comando.add_argument("argomenti", nargs=argparse.REMAINDER)
    comando = comandi.add_parser("giro", help="driver del task 113 su un CSV, con sessioni appena aperte")
    comando.add_argument("csv", type=Path)
    comando.add_argument("umano", type=Path, help="rettifiche chieste dal revisore")
    comando.add_argument("registro", type=Path, help="letture del modello, una per riga")
    comando.add_argument("--modello", default="registro")
    comando.add_argument("--apri", type=int, default=0)
    comando.add_argument("--dichiara", action="append", default=[], metavar="COLONNA")
    comando.add_argument("--guasto", action="store_true")
    argomenti = analisi.parse_args()
    if argomenti.comando == "misura":
        try:
            return misura(argomenti.sessioni, argomenti.config)
        except (OSError, ValueError, KeyError, TypeError) as error:
            analisi.error(f"misure non leggibili ({error})")
    banco = Banco.carica(argomenti.config)
    if banco.vocabolari and argomenti.comando != "contratti":
        banco.dati.mkdir(parents=True, exist_ok=True)
    if argomenti.comando == "umano":
        import umano

    if argomenti.comando == "mirror":
        print(mirror.genera(banco, argomenti))
    elif argomenti.comando == "costruisci":
        for modulo in argomenti.moduli or MODULI:
            if argomenti.rif:
                banco.moduli[modulo]["rif"] = argomenti.rif
        sorgenti.costruisci(banco, list(argomenti.moduli or MODULI))
    elif argomenti.comando == "contratti":
        for scelta in argomenti.rif:
            modulo, _, rif = scelta.partition("=")
            if modulo not in catena.COPIE or not rif:
                analisi.error(f"--rif {scelta}: atteso MODULO=COMMIT con un modulo fra {', '.join(catena.COPIE)}")
            banco.moduli[modulo].update(rif=rif, intatto=True)
        if banco.vocabolari:
            from vocabolari.contratti import prova
            raise SystemExit(prova(banco))
        raise SystemExit(catena.prova(banco, argomenti.csv130))
    elif argomenti.comando == "accendi":
        accendi(banco, not argomenti.senza_proposte)
    elif argomenti.comando == "sostituisci":
        sostituisci(banco, argomenti.moduli, argomenti.timeout_drain)
    elif argomenti.comando == "frame-ripara":
        frame.cambia(banco, compose, argomenti.timeout_drain)
    elif argomenti.comando == "catalogo":
        catalogo(banco, argomenti.stato)
    elif argomenti.comando == "ciclo":
        sorgenti.costruisci(banco, list(argomenti.moduli or MODULI))
        accendi(banco)
        raise SystemExit(verifica(banco, secrets.randbelow(10**6)))
    elif argomenti.comando == "verifica":
        raise SystemExit(verifica(banco, argomenti.seme if argomenti.seme is not None else secrets.randbelow(10**6)))
    elif argomenti.comando == "salute":
        stato = sonda(banco, SONDE)
        print(json.dumps(stato, indent=1, ensure_ascii=False))
        raise SystemExit(any(v != "pronto" for v in stato.values()))
    elif argomenti.comando == "spegni":
        spegni(banco, argomenti.tutto)
    elif argomenti.comando == "umano" and argomenti.cancella:
        umano.pulisci(banco)
    elif argomenti.comando == "umano":
        # m8 ritira la prontezza per qualche secondo ogni 30 (voce 107): una sola sonda non basta.
        for _ in range(12):
            if all(v == "pronto" for v in sonda(banco, SONDE).values()):
                break
            time.sleep(5)
        else:
            raise SystemExit("il banco non è pronto: python banco.py salute")
        raise SystemExit(umano.apri(banco))
    elif argomenti.comando == "esame":
        raise SystemExit(esame(banco, argomenti))
    elif argomenti.comando == "giro":
        raise SystemExit(percorso(banco, argomenti))
    elif argomenti.argomenti[:1] == ["righe"] and len(argomenti.argomenti) == 2:
        raise SystemExit(righe(banco, argomenti.argomenti[1]))
    elif argomenti.argomenti[:1] == ["termini"] and len(argomenti.argomenti) == 2:
        raise SystemExit(termini(banco, argomenti.argomenti[1]))
    elif argomenti.argomenti == ["attese"]:
        raise SystemExit(attese.misura(banco))
    elif argomenti.argomenti == ["contratti"]:
        raise SystemExit(contratti(banco))
    elif argomenti.argomenti[:1] == ["mappe"]:
        import mappe

        raise SystemExit(mappe.prova(banco, (argomenti.argomenti[1:] or [None])[0], strumento))
    elif argomenti.argomenti[:1] and argomenti.argomenti[0] in ("identita", "private", "estraneo", "cerca", "adotta", "concessione"):
        nome, *resto = argomenti.argomenti
        raise SystemExit(strumento(banco, f"/servizi/{nome}.py", *resto).returncode)
    else:
        # I file dell'utente entrano nella rete del banco attraverso la cartella delle sessioni.
        for indice, valore in enumerate(argomenti.argomenti[1:], 1):
            if Path(valore).is_file():
                (banco.dati / "sessioni").mkdir(exist_ok=True)
                shutil.copy(valore, banco.dati / "sessioni")
                argomenti.argomenti[indice] = "/sessioni/" + Path(valore).name
        raise SystemExit(strumento(banco, "/servizi/prova.py", *argomenti.argomenti).returncode)


if __name__ == "__main__":
    main()
