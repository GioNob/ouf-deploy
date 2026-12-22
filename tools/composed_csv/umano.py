"""Una persona vera prova il banco: chatbot e browser dedicati, separati da quelli di ogni giorno.

Il banco non legge, non copia e non registra i file caricati. La conversazione non viene salvata da Claude Code. Il collegamento
toglie dalle risposte i valori delle celle (servizi/oscura.py): al fornitore del modello arrivano titoli, tipi e conteggi.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from config import QUI, Banco

ISTRUZIONI = """Rispondi in italiano.
Lavori solo con gli strumenti ouf. Se non li vedi, di' che il collegamento al banco non è attivo e fermati: non chiedere file, percorsi o dati.
In questa installazione i valori delle celle sono oscurati: ricevi titoli, tipi e conteggi. Dillo alla persona nel tuo primo messaggio. \
Non chiederle di incollare valori o righe in chat e non citare esempi inventati. Se una scelta dipende dai valori, spiega quale e \
chiedile il significato della colonna; i valori li controlla lei nel suo file.
Se nessuna classe offerta descrive la riga, non scegliere la meno sbagliata: ripeti la ricerca con source.analysis.decide, \
rowClassChoice ABSTAIN e reason con una breve descrizione della riga o il nome trovato con semantic.search.
Parla a chi non conosce ouf: niente nomi di strumenti, codici di errore o identificativi. Fai una domanda per volta, breve, con la \
risposta che consigli. Non dire che una strada funzionerà finché una risposta di ouf non lo conferma.
Non creare termini nuovi per una colonna del file: l'analisi in corso non li può usare. Se una colonna non ha una proprietà adatta \
proponi di lasciarla fuori; se è quella che distingue le righe, proponi di usarla solo per questo, senza pubblicarla.
La prima proposta con csvPlan va senza nodes. Collega indirizzi, luoghi o altri oggetti solo con le alternative offerte da next. Se una \
proposta con nodes torna ANALYSIS_PROFILE_CHANGED il file è a posto: non farlo ricaricare. Spiega che per ora quei collegamenti non \
riescono e, se la persona accetta, lascia fuori le loro colonne e ripresenta la proposta senza nodes.
Quando la persona accetta di lasciare fuori delle colonne, registra subito le esclusioni con source.analysis.decide (EXCLUDE per ognuna) e \
solo dopo presenta la proposta con csvPlan: altrimenti ouf cerca a lungo altri collegamenti proprio per quelle colonne.
Se una risposta di ouf dice che la pratica non è ferma, continua a rileggere anche se il conteggio non cambia: non dire che è bloccata e \
non mandare la persona da chi gestisce il banco.
Se la verifica finale torna PROPERTY_UNRESOLVED e nella proposta c'è una proprietà creata in locale (IRI che comincia con urn:), la causa \
probabile è quella, non le proprietà del catalogo nazionale: proponi di tenere la colonna solo per distinguere le righe, o fuori.
Quando dai il link della scheda del file spiega che tutte le colonne partono riservate. Per leggere i dati e il conteggio la persona \
deve, prima di approvare, spuntare «Rendi pubblica questa proprietà» sulle colonne da mostrare, aspettare «Verifica riuscita» e poi \
premere «Approva la configurazione». Se la casella è spenta, prima va spuntata «Ho verificato: non contiene dati personali» sulla stessa colonna, solo se è vero. Dopo l'approvazione non può più aprirle. Non dire che una colonna sarà pubblicata: lo decide lei lì.
Se dopo l'approvazione il caricamento è bloccato, chiedi di premere «Aggiorna lo stato» nella scheda e di riportarti la frase che compare: \
il motivo è scritto lì.
Prima di un'attesa lunga scrivi che cosa stai aspettando e che può durare alcuni minuti.
Ogni volta che dai un link, ricorda che va copiato nella finestra del browser del banco: in un altro browser non si apre.
Dopo una conferma nella pagina non arriva alcun avviso in chat: chiedi alla persona di scrivere «fatto», poi controlla da solo."""
MODELLO = "opus"  # senza le impostazioni personali Claude Code sceglierebbe da sé
BROWSER = ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")


def cartella(banco: Banco) -> Path:
    return banco.dati / "umano"


def _certificati(banco: Banco) -> str:
    """Il browser dedicato accetta solo queste due chiavi; l'autorità del banco non entra fra quelle di Windows."""
    impronte = []
    for nome in ("gateway", "iam"):
        chiave = x509.load_pem_x509_certificate((banco.materiale / f"tls/{nome}.pem").read_bytes()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        impronte.append(base64.b64encode(hashlib.sha256(chiave).digest()).decode())
    return ",".join(impronte)


def browser(banco: Banco) -> list[str]:
    radici = [Path(os.environ[v]) for v in ("ProgramFiles", "ProgramFiles(x86)") if v in os.environ]
    programma = next((r / b for b in BROWSER for r in radici if (r / b).is_file()), None)
    if programma is None:
        raise SystemExit("serve Chrome oppure Edge")
    return [str(programma), f"--user-data-dir={cartella(banco) / 'browser'}", "--no-first-run", "--no-default-browser-check",
            "--disable-sync", f"--host-resolver-rules=MAP *.{banco.parametri['dominio']} 127.0.0.1",
            f"--ignore-certificate-errors-spki-list={_certificati(banco)}"]


def chatbot(banco: Banco) -> tuple[list[str], dict]:
    lavoro = cartella(banco) / "chatbot"
    lavoro.mkdir(parents=True, exist_ok=True)
    (lavoro / "mcp.json").write_text(json.dumps({"mcpServers": {"ouf": {"type": "stdio", "command": "docker", "args": [
        "compose", "--progress", "quiet", "--env-file", str(banco.generati / "compose.env"), "-f", str(QUI / "compose.yaml"),
        "run", "--rm", "--no-deps", "-T", "strumenti", "/servizi/ponte.py"]}}}, indent=1), encoding="utf-8")
    programma = shutil.which("claude")
    if programma is None:
        raise SystemExit("serve Claude Code")
    # Solo gli strumenti del banco: niente file, comandi, altre connessioni o istruzioni di questo computer.
    return [programma, "--model", MODELLO, "--strict-mcp-config", "--mcp-config", str(lavoro / "mcp.json"), "--tools", "", "--allowedTools", "mcp__ouf",
            "--setting-sources", "", "--disable-slash-commands", "--no-chrome", "--append-system-prompt", ISTRUZIONI], {
        **os.environ, "MCP_TIMEOUT": "60000", "MCP_TOOL_TIMEOUT": "120000", "MAX_MCP_OUTPUT_TOKENS": "100000",
        "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1", "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
        "ENABLE_CLAUDEAI_MCP_SERVERS": "false"}


def apri(banco: Banco) -> int:
    comando, ambiente = chatbot(banco)
    subprocess.Popen([*browser(banco), banco.pubblica + "/oauth2/authorization/ouf-ths"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("Browser del banco aperto. Utente: titolare. Password nel file", banco.materiale / "password/utente-titolare")
    print("I link del chatbot vanno copiati in quella finestra del browser.", flush=True)
    return subprocess.run(comando, cwd=cartella(banco) / "chatbot", env=ambiente).returncode


def pulisci(banco: Banco) -> None:
    """Browser e tracce del chatbot dedicato. I dati nei servizi restano: per quelli c'è `spegni --tutto`."""
    progetto = re.sub(r"[^A-Za-z0-9]", "-", str(cartella(banco) / "chatbot"))
    tracce = [cartella(banco), Path.home() / ".claude/projects" / progetto]
    if "LOCALAPPDATA" in os.environ:
        tracce.append(Path(os.environ["LOCALAPPDATA"]) / "claude-cli-nodejs/Cache" / progetto)
    for traccia in tracce:
        if traccia.exists():
            try:
                shutil.rmtree(traccia)
            except OSError:
                raise SystemExit(f"chiudi la finestra del browser e del chatbot, poi ripeti: {traccia}")
    print("cancellati browser e chatbot del banco. Servizi e dati caricati restano: per eliminarli usare spegni --tutto")
