"""Banco composto CSV: costruisci, accendi, salute, spegni."""
from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

import configura
import materiale
import sorgenti
from config import MODULI, QUI, Banco, esegui

# Ogni gruppo parte quando il precedente è pronto.
GRUPPI = (
    ("pg-iam", "pg-mcp", "pg-onboarding", "pg-semantic", "pg-ingestion", "pg-udp", "oggetti", "iam"),
    ("onboarding", "gateway", "credenziali"),
    ("semantic", "diritti"),
    ("onboarding-tls", "semantic-tls", "ingestion", "udp", "gateway-privato", "m8"),
    ("ingestion-tls", "udp-tls"),
    ("mcp", "mcp-manutenzione"),
)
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
    "diritti": "https://diritti.{dominio}:19446/", "gateway-privato": "https://interno.{dominio}:19443/",
    "m8": "https://m8.{dominio}:19444/health/ready", "mcp": "http://mcp:8080/health/ready",
}


def compose(banco: Banco, *argomenti: str, **opzioni):
    return subprocess.run(["docker", "compose", "--env-file", str(banco.generati / "compose.env"), "-f",
                           str(QUI / "compose.yaml"), *argomenti], text=True, encoding="utf-8", **opzioni)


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


def accendi(banco: Banco) -> None:
    sorgenti.minio(banco)
    for modulo in MODULI:
        if modulo not in banco.immagini():
            raise SystemExit(f"manca l'immagine di {modulo}: eseguire prima `costruisci`")
    materiale.prepara(banco)
    realm = banco.generati / f"realm/{banco.parametri['realm']}-realm.json"
    precedente = realm.read_bytes() if realm.exists() else None
    configura.tutto(banco)
    if precedente not in (None, realm.read_bytes()):  # realm cambiato: si importa in un archivio nuovo
        compose(banco, "--progress", "quiet", "rm", "-sf", "iam", "pg-iam")
    if compose(banco, "--progress", "quiet", "run", "--rm", "custodia").returncode:
        raise SystemExit("custodia del materiale non riuscita")
    for indice, gruppo in enumerate(GRUPPI):
        if banco.diritti_locali:
            gruppo = tuple(s for s in gruppo if s != "diritti") + (("orologio",) if indice == 0 else ())
        # I moduli rinascono sempre: leggono la configurazione appena generata. I dati restano nei volumi.
        opzioni = ["--no-deps", "--force-recreate"] if indice else ["--quiet-pull"]
        if compose(banco, "--progress", "quiet", "up", "-d", *opzioni, *gruppo).returncode:
            raise SystemExit("avvio non riuscito: " + ", ".join(gruppo))
        attendi(banco, gruppo, 300)
        if indice == 0:
            _passo(banco, "/servizi/prepara.py", "oggetti")
            _passo(banco, "/servizi/prepara.py", "emittente")
        if indice == 1:
            _passo(banco, "/servizi/prepara.py", "permessi")
        if indice == 3 and compose(banco, "run", "--rm", "-T", "mcp-migrazione").returncode:
            raise SystemExit("migrazione di MCP fallita")
    _passo(banco, "/servizi/prova.py", "regola")
    _passo(banco, "/servizi/private.py", "scalda")


def spegni(banco: Banco, tutto: bool) -> None:
    """Ferma i soli contenitori del progetto; con --tutto elimina anche volumi, chiavi e configurazioni."""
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
    for origine, copia in ((argomenti.csv, "dati.csv"), (argomenti.umano, "umano.json"), (argomenti.registro, "registro.jsonl")):
        shutil.copy(origine, cartella / nome / copia)
    print("rapporto:", cartella / nome / "esito.json", flush=True)
    interno = f"/sessioni/{nome}/"
    return compose(banco, "--progress", "quiet", "run", "--rm", "--no-deps", "-T", "driver", "-m", "tools.composed_csv.driver",
                   "/sessioni/driver.json", interno + "dati.csv", interno + "umano.json", interno + "esito.json",
                   "--registry", interno + "registro.jsonl").returncode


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


def main() -> None:
    analisi = argparse.ArgumentParser(description=__doc__)
    analisi.add_argument("--config", type=Path, default=QUI / "banco.json")
    comandi = analisi.add_subparsers(dest="comando", required=True)
    comando = comandi.add_parser("costruisci", help="copia i sorgenti e costruisce le immagini")
    comando.add_argument("moduli", nargs="*", default=list(MODULI), choices=[*MODULI, []])
    comando.add_argument("--rif", help="commit da usare al posto dell'albero di lavoro")
    comandi.add_parser("accendi", help="genera materiale e configurazione e avvia tutto, fino ai permessi pubblicati")
    comando = comandi.add_parser("verifica", help="segue quattro CSV e riporta il primo blocco di ciascuno")
    comando.add_argument("--seme", type=int, default=None, help="dati sintetici; se manca, sempre nuovi")
    comando = comandi.add_parser("ciclo", help="costruisci, accendi e verifica in un solo comando")
    comando.add_argument("moduli", nargs="*", default=list(MODULI), choices=[*MODULI, []])
    comandi.add_parser("salute", help="interroga ogni servizio")
    comando = comandi.add_parser("spegni", help="ferma i contenitori del banco")
    comando.add_argument("--tutto", action="store_true", help="elimina anche volumi, chiavi e configurazioni")
    comando = comandi.add_parser("prova", help="esegue una prova dentro la rete del banco")
    comando.add_argument("argomenti", nargs=argparse.REMAINDER)
    comando = comandi.add_parser("giro", help="driver del task 113 su un CSV, con sessioni appena aperte")
    comando.add_argument("csv", type=Path)
    comando.add_argument("umano", type=Path, help="rettifiche chieste dal revisore")
    comando.add_argument("registro", type=Path, help="letture del modello, una per riga")
    comando.add_argument("--modello", default="registro")
    argomenti = analisi.parse_args()
    banco = Banco.carica(argomenti.config)
    if argomenti.comando == "costruisci":
        for modulo in argomenti.moduli or MODULI:
            if argomenti.rif:
                banco.moduli[modulo]["rif"] = argomenti.rif
        sorgenti.costruisci(banco, list(argomenti.moduli or MODULI))
    elif argomenti.comando == "accendi":
        accendi(banco)
    elif argomenti.comando == "ciclo":
        sorgenti.costruisci(banco, list(argomenti.moduli or MODULI))
        accendi(banco)
        raise SystemExit(verifica(banco, secrets.randbelow(10**6)))
    elif argomenti.comando == "verifica":
        raise SystemExit(verifica(banco, argomenti.seme if argomenti.seme is not None else secrets.randbelow(10**6)))
    elif argomenti.comando == "salute":
        stato = sonda(banco, [s for s in SONDE if not (banco.diritti_locali and s == "diritti")])
        print(json.dumps(stato, indent=1, ensure_ascii=False))
        raise SystemExit(any(v != "pronto" for v in stato.values()))
    elif argomenti.comando == "spegni":
        spegni(banco, argomenti.tutto)
    elif argomenti.comando == "giro":
        raise SystemExit(giro(banco, argomenti))
    elif argomenti.argomenti == ["identita"]:
        raise SystemExit(strumento(banco, "/servizi/identita.py").returncode)
    elif argomenti.argomenti == ["private"]:
        raise SystemExit(strumento(banco, "/servizi/private.py").returncode)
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
