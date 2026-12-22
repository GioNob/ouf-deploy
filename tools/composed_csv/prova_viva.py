"""Prova generale del banco dalla parte della persona: chatbot vero e pagine vere, un passo per comando.

Il chatbot è quello di `umano.chatbot()`, stesse opzioni e stesse istruzioni, tenuto aperto da `chat` per l'intera conversazione.
Il browser è quello di `umano.browser()`, senza finestra e con un profilo proprio: si legge e si preme soltanto ciò che la pagina mostra.
Le decisioni non sono scritte qui: le prende chi lancia i comandi. Usare solo con dati sintetici: tutto finisce in trascrizione.jsonl.

    python -B prova_viva.py chat CARTELLA                       (resta in esecuzione: lanciarlo in background)
    python -B prova_viva.py di CARTELLA "Voglio caricare un file con le scuole"
    python -B prova_viva.py apri CARTELLA LINK                  accede se serve e stampa la pagina con i suoi comandi
    python -B prova_viva.py carica CARTELLA FILE.csv            sceglie il file nella pagina aperta e preme «Carica file»
    python -B prova_viva.py segna CARTELLA "Rendi pubblica questa proprietà · cap"
    python -B prova_viva.py scrivi CARTELLA "Commento per …" "testo"
    python -B prova_viva.py premi CARTELLA "Approva la configurazione"
    python -B prova_viva.py leggi CARTELLA [--foto]             la pagina com'è adesso
    python -B prova_viva.py tempi CARTELLA                      un turno per riga: durata, strumenti, silenzio più lungo
    python -B prova_viva.py chiudi CARTELLA                     ferma chatbot e browser e cancella il profilo del browser

Serve il pacchetto websocket-client.
"""
from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

import umano
from config import QUI, Banco

# Ciò che una persona vede: testo, comandi e collegamenti visibili, con lo stato di ciascuno.
VISTA = """(() => {
  const visibile = e => e.checkVisibility({visibilityProperty: true});
  const nome = e => e.getAttribute('aria-label') || [...(e.labels || [])].map(l => l.innerText.trim()).join(' ') || e.innerText?.trim() || e.id || e.name;
  return {titolo: document.title, indirizzo: location.origin + location.pathname, testo: document.body.innerText,
    comandi: [...document.querySelectorAll('button, input, select, textarea, summary')].filter(visibile).map(e => ({
      tipo: e.type || e.tagName.toLowerCase(), nome: nome(e), attivo: !e.matches(':disabled') && !e.closest('[inert]'),
      ...(e.type === 'checkbox' || e.type === 'radio' ? {segnato: e.checked} : {}),
      ...(e.tagName === 'SELECT' ? {scelta: e.value, opzioni: [...e.options].map(o => o.text)} : {})}))};
})()"""
TROVA = """(nome, tipi) => {
  const pulito = t => (t || '').replace(/\\s+/g, ' ').trim();
  const trovati = [...document.querySelectorAll(tipi)].filter(e => e.checkVisibility({visibilityProperty: true}) &&
    [e.getAttribute('aria-label'), e.innerText, ...[...(e.labels || [])].map(l => l.innerText)].some(t => pulito(t) === pulito(nome)));
  if (trovati.length !== 1) return 'trovati ' + trovati.length + ' comandi con questo nome';
  if (trovati[0].matches(':disabled') || trovati[0].closest('[inert]')) return 'il comando è spento';
  trovati[0].scrollIntoView({block: 'center'});
  return trovati[0];
}"""


def annota(cartella: Path, **voce) -> None:
    with (cartella / "trascrizione.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({"quando": round(time.time(), 1), **voce}, ensure_ascii=False) + "\n")


# ---- chatbot ----

def chat(banco: Banco, cartella: Path) -> int:
    """Tiene aperta una sola conversazione: `umano.chatbot()` non la salva, quindi non si può riprendere da un altro processo."""
    for nome in ("ingresso", "uscita"):
        (cartella / nome).mkdir(parents=True, exist_ok=True)
    comando, ambiente = umano.chatbot(banco)
    errori = (cartella / "chatbot.err").open("w", encoding="utf-8")
    processo = subprocess.Popen(
        [*comando, "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"], cwd=umano.cartella(banco) / "chatbot",
        env=ambiente, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errori, text=True, encoding="utf-8")
    fine = threading.Event()
    turno = {}

    def ascolta():
        for riga in processo.stdout:
            try:
                evento = json.loads(riga)
            except ValueError:
                continue
            blocchi = (evento.get("message") or {}).get("content") if evento.get("type") in ("assistant", "user") else None
            for blocco in blocchi if isinstance(blocchi, list) else []:
                if blocco["type"] == "text" and evento["type"] == "assistant":
                    annota(cartella, chi="chatbot", testo=blocco["text"])
                    turno["testi"].append(blocco["text"])
                elif blocco["type"] == "tool_use":
                    annota(cartella, chi="strumento", nome=blocco["name"], argomenti=blocco["input"])
                    turno["strumenti"].append(blocco["name"])
                elif blocco["type"] == "tool_result":
                    annota(cartella, chi="risposta", errore=bool(blocco.get("is_error")), contenuto=blocco.get("content"))
            if evento.get("type") == "system" and evento.get("subtype") == "init":
                annota(cartella, chi="avvio", modello=evento.get("model"), collegamenti=evento.get("mcp_servers"),
                       strumenti=len(evento.get("tools") or []))
            if evento.get("type") == "result":
                turno["esito"] = {k: evento.get(k) for k in ("subtype", "is_error", "num_turns", "result", "permission_denials")}
                fine.set()
        fine.set()

    threading.Thread(target=ascolta, daemon=True).start()
    numero = 0
    while processo.poll() is None:
        if (cartella / "fine").exists():
            processo.stdin.close()
            return processo.wait()
        messaggio = cartella / "ingresso" / f"{numero:03}.txt"
        if not messaggio.exists():
            time.sleep(0.3)
            continue
        testo, inizio = messaggio.read_text(encoding="utf-8"), time.time()
        turno.clear()
        turno.update(testi=[], strumenti=[], esito=None)
        fine.clear()
        annota(cartella, chi="persona", testo=testo)
        processo.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": testo}]}}) + "\n")
        processo.stdin.flush()
        fine.wait()
        esito = {**turno, "secondi": round(time.time() - inizio)}
        annota(cartella, chi="fine turno", secondi=esito["secondi"], esito=esito["esito"])
        provvisorio = cartella / "uscita" / f"{numero:03}.tmp"
        provvisorio.write_text(json.dumps(esito, ensure_ascii=False), encoding="utf-8")
        provvisorio.replace(provvisorio.with_suffix(".json"))
        numero += 1
    return processo.returncode


def di(cartella: Path, testo: str, attesa: int) -> int:
    numero = len(list((cartella / "ingresso").glob("*.txt")))
    provvisorio = cartella / "ingresso" / f"{numero:03}.tmp"
    provvisorio.write_text(testo, encoding="utf-8")
    provvisorio.replace(provvisorio.with_suffix(".txt"))
    risposta, limite = cartella / "uscita" / f"{numero:03}.json", time.time() + attesa
    while not risposta.exists():
        if time.time() > limite:
            print(f"nessuna risposta dopo {attesa} s; il turno continua, l'esito arriverà in {risposta}")
            return 1
        time.sleep(0.5)
    turno = json.loads(risposta.read_text(encoding="utf-8"))
    print(f"[{turno['secondi']} s, {len(turno['strumenti'])} chiamate]")
    print("\n---\n".join(turno["testi"]))
    if not turno["esito"] or turno["esito"]["is_error"] or turno["esito"]["permission_denials"]:
        print("ESITO:", json.dumps(turno["esito"], ensure_ascii=False))
        return 1
    return 0


def tempi(cartella: Path) -> None:
    turno, ultimo = None, 0.0
    for riga in (cartella / "trascrizione.jsonl").read_text(encoding="utf-8").splitlines():
        voce = json.loads(riga)
        if voce["chi"] == "persona":
            turno, ultimo = {"testo": voce["testo"], "strumenti": 0, "silenzio": 0.0}, voce["quando"]
        elif turno and voce["chi"] == "strumento":
            turno["strumenti"] += 1
        elif turno and voce["chi"] in ("chatbot", "fine turno"):
            turno["silenzio"], ultimo = max(turno["silenzio"], voce["quando"] - ultimo), voce["quando"]
            if voce["chi"] == "fine turno":
                print(f"{voce['secondi']:>5} s  {turno['strumenti']:>3} strumenti  silenzio {turno['silenzio']:>4.0f} s  «{turno['testo'][:90]}»")
                turno = None


# ---- browser ----

class Pagina:
    """La scheda aperta, attraverso il protocollo di controllo di Chrome su questo computer."""

    def __init__(self, banco: Banco, cartella: Path):
        import websocket

        self.banco, self.cartella, self.numero = banco, cartella, 0
        porta = self._porta()
        schede = [s for s in self._chiedi(porta, "/json") if s["type"] == "page"]
        self.presa = websocket.create_connection(schede[0]["webSocketDebuggerUrl"], timeout=60, suppress_origin=True)
        self.invia("Page.enable")

    def _porta(self) -> int:
        profilo = self.cartella / "browser"
        annuncio = profilo / "DevToolsActivePort"
        if annuncio.exists():
            porta = int(annuncio.read_text().split()[0])
            try:
                self._chiedi(porta, "/json/version")
                return porta
            except OSError:
                annuncio.unlink()
        programma, *opzioni = umano.browser(self.banco)
        opzioni = [o for o in opzioni if not o.startswith("--user-data-dir=")]
        subprocess.Popen([programma, *opzioni, f"--user-data-dir={profilo}", "--headless=new", "--remote-debugging-port=0",
                          "--window-size=1280,1000", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if annuncio.exists() and annuncio.read_text().strip():
                return int(annuncio.read_text().split()[0])
            time.sleep(0.2)
        raise SystemExit("il browser non si è aperto")

    @staticmethod
    def _chiedi(porta, percorso):
        with urllib.request.urlopen(f"http://127.0.0.1:{porta}{percorso}", timeout=5) as risposta:
            return json.loads(risposta.read())

    def invia(self, metodo, **parametri):
        self.numero += 1
        self.presa.send(json.dumps({"id": self.numero, "method": metodo, "params": parametri}))
        while True:
            messaggio = json.loads(self.presa.recv())
            if messaggio.get("id") == self.numero:
                if "error" in messaggio:
                    raise SystemExit(f"{metodo}: {messaggio['error']['message']}")
                return messaggio["result"]

    def valuta(self, espressione, valore=True):
        esito = self.invia("Runtime.evaluate", expression=espressione, returnByValue=valore, awaitPromise=True)
        if "exceptionDetails" in esito:
            raise SystemExit("la pagina ha rifiutato il comando")
        return esito["result"].get("value") if valore else esito["result"]

    def ferma(self, secondi=20.0):
        """Aspetta che la pagina smetta di cambiare, come farebbe chi la legge."""
        prima, uguali, limite = None, 0, time.time() + secondi
        while time.time() < limite and uguali < 4:
            time.sleep(0.5)
            try:
                adesso = self.valuta("document.readyState + location.href + (document.body?.innerText ?? '')")
            except SystemExit:  # il documento sta cambiando
                adesso = None
            uguali = uguali + 1 if adesso and adesso == prima and adesso.startswith("complete") else 0
            prima = adesso

    def apri(self, link):
        self.invia("Page.navigate", url=link)
        self.ferma()
        if self.valuta("location.href").startswith(self.banco.emittente) and self.valuta("!!document.querySelector('input[type=password]')"):
            segreto = (self.banco.materiale / "password/utente-titolare").read_text(encoding="utf-8").strip()
            self.valuta("(([nome, segreto]) => { document.querySelector('input[name=username]').value = nome;"
                        " const p = document.querySelector('input[type=password]'); p.value = segreto; p.form.submit(); })("
                        + json.dumps(["titolare", segreto]) + ")")
            annota(self.cartella, chi="pagina", passo="accesso richiesto e concluso dalla persona")
            self.ferma()

    def trova(self, nome, tipi):
        oggetto = self.valuta(f"({TROVA})({json.dumps(nome)}, {json.dumps(tipi)})", valore=False)
        if "objectId" not in oggetto:
            raise SystemExit(f"«{nome}»: {oggetto.get('value')}")
        return oggetto["objectId"]

    def premi(self, nome, tipi="button, summary"):
        posto = self.invia("Runtime.callFunctionOn", objectId=self.trova(nome, tipi), returnByValue=True,
                           functionDeclaration="function () { const r = this.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }")
        x, y = posto["result"]["value"]
        for tipo in ("mousePressed", "mouseReleased"):
            self.invia("Input.dispatchMouseEvent", type=tipo, x=x, y=y, button="left", clickCount=1)

    def scrivi(self, nome, testo):
        self.invia("Runtime.callFunctionOn", objectId=self.trova(nome, "textarea, input:not([type=checkbox])"), functionDeclaration="function () { this.focus(); }")
        self.invia("Input.insertText", text=testo)

    def carica(self, file):
        campo = self.valuta("document.querySelector('input[type=file]')", valore=False)
        if "objectId" not in campo:
            raise SystemExit("nella pagina aperta non si può scegliere un file")
        self.invia("DOM.setFileInputFiles", files=[str(file.resolve())], objectId=campo["objectId"])
        self.premi("Carica file")

    def mostra(self, passo, foto=False):
        vista = self.valuta(VISTA)
        annota(self.cartella, chi="pagina", passo=passo, vista=vista)
        if foto:
            misure = self.invia("Page.getLayoutMetrics")["cssContentSize"]
            immagine = self.invia("Page.captureScreenshot", captureBeyondViewport=True, clip={
                "x": 0, "y": 0, "width": misure["width"], "height": min(misure["height"], 8000), "scale": 1})
            percorso = self.cartella / time.strftime("pagina-%H%M%S.png")
            percorso.write_bytes(base64.b64decode(immagine["data"]))
            print("foto:", percorso)
        print(f"# {vista['titolo']} — {vista['indirizzo']}\n{vista['testo']}\n\n# comandi")
        for c in vista["comandi"]:
            print(f"- [{c['tipo']}] {c['nome']}" + ("" if c["attivo"] else " (spento)") + (" (segnato)" if c.get("segnato") else ""))


def chiudi(cartella: Path) -> None:
    annuncio = cartella / "browser/DevToolsActivePort"
    if annuncio.exists():
        import websocket

        porta, percorso = annuncio.read_text().split()[:2]
        try:
            presa = websocket.create_connection(f"ws://127.0.0.1:{porta}{percorso}", timeout=10, suppress_origin=True)
            presa.send(json.dumps({"id": 1, "method": "Browser.close"}))
            presa.recv()
        except (OSError, websocket.WebSocketException):
            pass
    (cartella / "fine").touch()
    for _ in range(20):  # il profilo contiene la sessione di accesso: non deve restare
        shutil.rmtree(cartella / "browser", ignore_errors=True)
        if not (cartella / "browser").exists():
            return
        time.sleep(0.5)
    raise SystemExit(f"profilo del browser non cancellato: {cartella / 'browser'}")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    analisi = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    analisi.add_argument("--config", type=Path, default=QUI / "banco.json")
    analisi.add_argument("passo", choices=["chat", "di", "apri", "carica", "segna", "scrivi", "premi", "leggi", "tempi", "chiudi"])
    analisi.add_argument("cartella", type=Path, help="una per conversazione")
    analisi.add_argument("argomenti", nargs="*")
    analisi.add_argument("--foto", action="store_true", help="salva anche l'immagine della pagina")
    analisi.add_argument("--attesa", type=int, default=3600, help="secondi concessi a un turno del chatbot")
    scelte = analisi.parse_args()
    attesi = {"di": 1, "apri": 1, "carica": 1, "segna": 1, "premi": 1, "scrivi": 2}.get(scelte.passo, 0)
    if len(scelte.argomenti) != attesi:
        analisi.error(f"{scelte.passo}: servono {attesi} argomenti dopo la cartella")
    cartella = scelte.cartella.resolve()
    cartella.mkdir(parents=True, exist_ok=True)
    if scelte.passo == "di":
        return di(cartella, scelte.argomenti[0], scelte.attesa)
    if scelte.passo == "tempi":
        return tempi(cartella) or 0
    if scelte.passo == "chiudi":
        return chiudi(cartella) or 0
    banco = Banco.carica(scelte.config)
    if scelte.passo == "chat":
        return chat(banco, cartella)
    pagina = Pagina(banco, cartella)
    if scelte.passo == "apri":
        # Un link relativo vale per l'indirizzo pubblico del banco, come lo leggerebbe la persona accanto agli altri.
        pagina.apri(urllib.parse.urljoin(banco.pubblica, scelte.argomenti[0]))
    elif scelte.passo == "carica":
        pagina.carica(Path(scelte.argomenti[0]))
    elif scelte.passo == "segna":
        pagina.premi(scelte.argomenti[0], "input[type=checkbox], input[type=radio]")
    elif scelte.passo == "scrivi":
        pagina.scrivi(*scelte.argomenti)
    elif scelte.passo == "premi":
        pagina.premi(scelte.argomenti[0])
    pagina.ferma()
    pagina.mostra(" ".join([scelte.passo, *scelte.argomenti]), scelte.foto)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
