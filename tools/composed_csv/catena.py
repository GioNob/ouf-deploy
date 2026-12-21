"""Prove di contratto fra moduli: ogni passaggio ha chi scrive davvero e chi legge davvero, con le fixture dei moduli.

Non accende il banco e non usa le immagini: compila i sorgenti indicati in banco.json. Non è un passo E2E.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

import sorgenti
from config import QUI, Banco

PROVE = QUI / "contratti" / "catena"
MODULI = ("mcp", "onboarding", "semantic", "ingestion", "udp")
MAVEN, GO = "maven:3.9-eclipse-temurin-21", "golang:1.27.5-alpine"
CSV130 = ("128-01-local", "128-02-composite", "128-03-property")
# Dove ogni modulo tiene le copie degli esempi comuni, e quali schemi nuovi (README di csv-130).
COPIE = {"mcp": ["contracts/ouf.row-model.v2"], "onboarding": ["contracts/ouf.row-model.v2"], "semantic": ["contracts/ouf.row-model.v2"],
         "gateway": ["contracts/ouf.row-model.v2"], "ingestion": ["src/main/resources/ondata2"], "udp": ["src/test/resources/giro25/v2"]}
# Opzioni spente per difetto nei moduli (contratti 128 e 129): si accendono solo per gli esempi csv-130.
OPZIONI = ("banco.opzioni",  # letta da Passo.opzioni: accende le stesse funzioni dove il modulo le riceve come argomento
           "ouf.onboarding.row-model.csv-column-access-v1", "ouf.onboarding.row-model.csv-local-key-enabled",
           "ouf.semantic.row-model.csv-local-key-enabled", "ouf.ingestion.mapping-bundle.csv-local-key-enabled",
           "ouf.udp.deferred-visibility.csv-local-key-enabled")
CASI = ("mcp", "semplice", "celle", "fine-riga", "emoji", "tipi", "nodo", "nodi", "italiano")


def _docker(*argomenti, **opzioni):
    return subprocess.run(["docker", *map(str, argomenti)], text=True, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **opzioni)


def _sha(file: Path) -> str:
    return "sha256:" + hashlib.sha256(file.read_bytes()).hexdigest()


class Catena:
    def __init__(self, banco: Banco):
        self.banco = banco
        self.radice = banco.dati / "contratti"
        self.scambio = self.radice / "scambio"
        self.nome = f"{banco.progetto}-contratti"
        self.esiti: list[dict] = []
        self.ambiente: dict[str, str] = {}
        shutil.rmtree(self.scambio, ignore_errors=True)
        self.scambio.mkdir(parents=True)
        (self.radice / "log").mkdir(exist_ok=True)

    def annota(self, esito: str, passo: str, dettaglio: str = "") -> None:
        self.esiti.append({"esito": esito, "passo": passo, "dettaglio": dettaglio})
        print(f"{esito:4} {passo}" + (f"\n     {dettaglio}" if dettaglio else ""), flush=True)

    def registra(self, nome: str, testo: str) -> str:
        percorso = self.radice / "log" / f"{nome}.log"
        percorso.write_text(testo, encoding="utf-8")
        return f"vedi {percorso}"

    def prepara(self) -> bool:
        pronti = True
        self.versioni = {}
        for modulo in MODULI:
            impronta = sorgenti.copia(self.banco, modulo, "contratti/sorgenti")
            self.versioni[modulo] = {"rif": self.banco.moduli[modulo]["rif"], "impronta": impronta}
            if modulo == "mcp":
                continue
            esito = _docker("run", "--rm", "--memory", "3g", "-v", f"{self.nome}:/lavoro", "-v", f"{PROVE}:/prove:ro",
                            "-v", f"{self.radice / 'sorgenti' / modulo}:/copia:ro", MAVEN,
                            "sh", "/prove/compila.sh", modulo, impronta)
            if esito.returncode:
                pronti = False
                self.annota("FAIL", f"{modulo}: il codice o la prova non si compilano", self.registra(f"compila-{modulo}", esito.stdout))
        return pronti

    def java(self, modulo: str, classe: str, *argomenti: str, rete: str = "none", ambiente: dict | None = None) -> None:
        variabili = [v for k, x in {**self.ambiente, **(ambiente or {})}.items() for v in ("-e", f"{k}={x}")]
        esito = _docker("run", "--rm", "--memory", "2g", "--network", rete, *variabili, "-v", f"{self.nome}:/lavoro:ro",
                        "-v", f"{PROVE}:/prove:ro", "-v", f"{self.scambio}:/scambio", MAVEN,
                        "sh", "/prove/esegui.sh", modulo, classe, *argomenti)
        dove = self.registra("-".join([classe, *argomenti[:1]]), esito.stdout)
        righe = re.findall(r"^(OK|FAIL) ([^|\n]+?)(?: \| (.*))?$", esito.stdout, re.M)
        caso = f" [{argomenti[0]}]" if classe == "udp.CatenaLettura" else ""
        for stato, passo, dettaglio in righe:
            self.annota(stato, passo + caso, dettaglio[:600])
        if esito.returncode or not righe:
            self.annota("FAIL" if esito.returncode else "SALTATO", f"{classe.rsplit('.', 1)[-1]} {' '.join(argomenti[:1])}".strip(),
                        dove if esito.returncode else "manca il documento del passo precedente")

    def go(self, pacchetto: str, prova: str, *file: str) -> None:
        esito = _docker("run", "--rm", "--memory", "2g", "-v", f"{self.radice / 'sorgenti' / 'mcp'}:/copia:ro",
                        "-v", f"{PROVE / 'mcp'}:/prove:ro", "-v", f"{self.scambio}:/scambio",
                        "-v", f"{self.banco.progetto}-go:/go/pkg", "-e", "GOCACHE=/go/pkg/compilati", GO, "sh", "-c",
                        "cp -r /copia /src && cd /src && " + "".join(f"cp /prove/{f} internal/{pacchetto}/banco_{f} && " for f in file) +
                        f"go test -count=1 -v -run '^{prova}$' ./internal/{pacchetto}")
        dove = self.registra(prova, esito.stdout)
        risultati = re.findall(r"^\s*--- (PASS|FAIL): (\S+) ", esito.stdout, re.M)
        foglie = [(s, n) for s, n in risultati if not any(m.startswith(n + "/") for _, m in risultati)]
        for stato, nome in foglie:
            perche = re.search(rf"(?:=== RUN|--- FAIL:)\s+{re.escape(nome)}\b.*?\n(.*?)(?=\n\s*(?:===|---)|\Z)", esito.stdout, re.S)
            self.annota("OK" if stato == "PASS" else "FAIL", "MCP " + nome.replace("TestCatena", "").replace("/", ": ").replace("_", " "),
                        "" if stato == "PASS" else " ".join((perche.group(1) if perche else dove).split())[:600])
        if not foglie:
            self.annota("FAIL", f"MCP {prova}", dove)

    def ricevute(self) -> None:
        """Le ricevute di lettura: le firma il codice del Gateway, le legge Semantic. Durano 30 secondi."""
        sorgenti.copia(self.banco, "gateway", "contratti/sorgenti")
        esito = _docker("run", "--rm", "--memory", "1g", "-v", f"{self.radice / 'sorgenti' / 'gateway'}:/copia:ro",
                        "-v", f"{PROVE / 'gateway'}:/prove:ro", "-v", f"{self.scambio}:/scambio",
                        "-v", f"{self.nome}-pip:/root/.cache/pip", self.banco.parametri["immagini"]["python"], "sh", "-c",
                        "cp -r /copia /src && cd /src && grep -E '^(pytest|jsonschema|PyYAML|lupa)==' requirements-dev.txt > /tmp/lettura.txt "
                        "&& pip install -q --root-user-action=ignore -r /tmp/lettura.txt "
                        "&& python -B /prove/ricevute.py")
        dove = self.registra("ricevute", esito.stdout)
        righe = re.findall(r"^(OK|FAIL) ([^|\n]+?)(?: \| (.*))?$", esito.stdout, re.M)
        for stato, passo, dettaglio in righe:
            self.annota(stato, passo, dettaglio[:600])
        if esito.returncode or not righe:
            self.annota("FAIL", "Gateway firma le ricevute di lettura", dove)
        self.java("semantic", "semantic.api.CatenaRicevute")

    def copie(self, esempi: Path) -> None:
        """Schemi ed esempi comuni devono essere identici, byte per byte, in ogni modulo."""
        attese = json.loads((esempi / "impronte.json").read_text(encoding="utf-8"))
        for modulo, cartelle in COPIE.items():
            base = self.radice / "sorgenti" / modulo
            if modulo == "gateway":
                sorgenti.copia(self.banco, modulo, "contratti/sorgenti")
            diverse = []
            for cartella in cartelle:
                for nome, impronta in {**attese, "impronte.json": _sha(esempi / "impronte.json")}.items():
                    file = base / cartella / ("" if nome.endswith(".schema.json") else "csv-130") / nome
                    if not file.is_file() or _sha(file) != impronta:
                        diverse.append(f"{cartella}/{nome} {'diverso' if file.is_file() else 'assente'}")
            self.annota("FAIL" if diverse else "OK", f"copie degli esempi csv-130 in {modulo}", ", ".join(diverse)[:600])

    def csv130(self, esempi: Path) -> None:
        shutil.copytree(esempi, self.scambio / "csv-130")
        self.copie(esempi)
        self.ambiente = {"JAVA_TOOL_OPTIONS": " ".join(f"-D{o}=true" for o in OPZIONI)}
        casi = [f"{v}-r{r}" for v in CSV130 for r in (1, 2)]
        self.java("onboarding", "onboarding.application.CatenaCsv130", *CSV130)
        self.java("ingestion", "ingestion.CatenaLotto", *casi)
        self.java("udp", "udp.CatenaLotto", *casi)
        for caso in casi:
            self.lettura(caso)

    def lettura(self, caso: str) -> None:
        """UDP con il suo database vero, che nasce e sparisce con la prova."""
        rete, pg, parola = self.nome, f"{self.nome}-pg", secrets.token_hex(16)
        _docker("network", "create", rete)
        try:
            avvio = _docker("run", "-d", "--rm", "--name", pg, "--network", rete, "--memory", "1g", "--tmpfs", "/var/lib/postgresql/data",
                            "-e", "POSTGRES_USER=udp", "-e", "POSTGRES_DB=udp", "-e", f"POSTGRES_PASSWORD={parola}",
                            self.banco.parametri["immagini"]["postgis"])
            scadenza = time.monotonic() + 90
            # Il primo avvio dell'immagine prepara il database e riparte: conta solo l'ascolto sulla rete.
            while not avvio.returncode and _docker("exec", pg, "pg_isready", "-h", pg, "-U", "udp").returncode:
                if time.monotonic() > scadenza:
                    break
                time.sleep(1)
            self.java("udp", "udp.CatenaLettura", caso, rete=rete, ambiente={
                "OUF_UDP_DB_URL": f"jdbc:postgresql://{pg}:5432/udp", "OUF_UDP_DB_USER": "udp", "OUF_UDP_DB_PASSWORD": parola,
                "OUF_UDP_LAKE_REQUIRED": "false"})
        finally:
            _docker("rm", "-f", pg)
            _docker("network", "rm", rete)


def prova(banco: Banco, csv130: Path | None = None) -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # anche quando l'uscita va in un file su Windows
    inizio, c = time.monotonic(), Catena(banco)
    if c.prepara():
        c.go("analysis", "TestCatenaProposta", "proposta_test.go")
        c.java("semantic", "semantic.application.CatenaPin", "catalogo")
        c.java("onboarding", "onboarding.application.CatenaPin")
        c.java("semantic", "semantic.application.CatenaPin", "lettura")
        c.go("analysis", "TestCatenaPin", "pin_test.go")
        c.java("onboarding", "onboarding.application.CatenaProposta", "proposta")
        c.java("semantic", "semantic.application.CatenaVerifica", "proposta")
        c.java("onboarding", "onboarding.application.CatenaProposta", "verifica")
        c.java("semantic", "semantic.application.CatenaVerifica", "termini")
        c.go("analysis", "TestCatenaPropostaLocale", "proposta_test.go")
        for modulo, classe in (("onboarding", "CatenaProposta"), ("semantic", "CatenaVerifica"), ("onboarding", "CatenaProposta")):
            c.java(modulo, f"{modulo}.application.{classe}", "locale")
        # Buste della verifica: richiesta, due pagine di valori, attestazione, ricevuta e risposta finale.
        for caso in ("aperta", "locale"):
            for modulo in ("onboarding", "semantic") * 4 + ("onboarding",):
                c.java(modulo, f"{modulo}.application.CatenaBuste", caso)
        # Colonna a elenco chiuso, con un pin preparato dalla prova (difetto 56).
        for modulo in ("onboarding", "semantic", "onboarding"):
            c.java(modulo, f"{modulo}.application.CatenaElenchi")
        # La scelta delle colonne nella THS: la applica Onboarding, la ricostruisce MCP.
        c.java("onboarding", "onboarding.application.CatenaAccesso")
        c.go("analysis", "TestCatenaAccesso", "accesso_test.go", "proposta_test.go")
        c.ricevute()
        c.java("onboarding", "onboarding.application.CatenaCandidato")
        c.java("onboarding", "onboarding.application.CatenaNodi", "bozza")
        c.java("semantic", "semantic.application.CatenaVerifica", "nodi")
        c.java("onboarding", "onboarding.application.CatenaNodi", "candidato")
        for modulo, pacchetto in (("onboarding", "onboarding.application"), ("ingestion", "ingestion"), ("udp", "udp")):
            c.java(modulo, f"{pacchetto}.CatenaCodici")
        c.java("ingestion", "ingestion.CatenaLotto", *CASI)
        c.java("udp", "udp.CatenaLotto", *CASI)
        c.java("onboarding", "onboarding.application.CatenaEsito", *CASI)
        c.java("onboarding", "onboarding.application.CatenaPratica")
        c.go("analysis", "TestCatenaPratica", "pratica_test.go", "proposta_test.go")
        c.go("nextstep", "TestCatenaSeguito", "seguito_test.go")
        c.lettura("mcp")
        c.lettura("tipi")
        c.lettura("nodo")
        c.lettura("nodi")
        c.lettura("italiano")
        c.go("kernel", "TestCatenaRicevuta", "ricevuta_test.go")
        if csv130:
            c.csv130(csv130)
    conteggio = {s: sum(e["esito"] == s for e in c.esiti) for s in ("OK", "FAIL", "SALTATO")}
    rapporto = c.radice / "esito.json"
    rapporto.write_text(json.dumps({"versioni": c.versioni, "conteggio": conteggio, "passi": c.esiti}, indent=1, ensure_ascii=False),
                        encoding="utf-8")
    print(f"prova di contratto, non passo E2E: {conteggio} in {time.monotonic() - inizio:.0f} s; rapporto {rapporto}")
    return int(conteggio["FAIL"] + conteggio["SALTATO"] > 0)
