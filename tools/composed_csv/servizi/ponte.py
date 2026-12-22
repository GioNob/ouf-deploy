"""Collega un chatbot vero, via stdio, all'ingresso MCP pubblico del banco.

Fa la parte del connettore remoto: accesso OIDC del titolare sintetico, rinnovo del token, trasporto. Dalle risposte toglie
i valori delle celle (oscura.py), quindi qui il chatbot vede meno che nel prodotto. Non decide nulla e non scrive nulla:
stdout è il canale, stderr dice solo nomi ed esiti.
"""
import json
import sys
import time

from oscura import SPIEGAZIONE, Oscuramento
from persona import P, Persona
from prova import Mcp

RINNOVO = 40 * 60  # il token del chatbot nel banco dura un'ora


class Ponte:
    def __init__(self):
        self.mcp, self.aperto = None, 0.0
        self.velo = Oscuramento(P["pubblica"])

    def rpc(self, metodo, **parametri):
        if self.mcp is None or time.monotonic() - self.aperto > RINNOVO:
            self.mcp, self.aperto = Mcp(Persona("titolare")), time.monotonic()
        stato, corpo = self.mcp.rpc(metodo, **parametri)
        if stato == 401:  # il computer si è sospeso: il token è scaduto senza che l'orologio lo dicesse, nulla è stato eseguito
            self.mcp, self.aperto = Mcp(Persona("titolare")), time.monotonic()
            stato, corpo = self.mcp.rpc(metodo, **parametri)
        if stato != 200:
            raise RuntimeError(f"HTTP {stato} dall'ingresso MCP")
        return corpo

    def rispondi(self, messaggio):
        metodo, parametri = messaggio["method"], messaggio.get("params") or {}
        if metodo == "initialize":
            scoperta = self.rpc("server/discover").get("result", {})
            return {"result": {
                "protocolVersion": parametri.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "ouf-banco", "version": "1"},
                "instructions": " ".join(filter(None, (scoperta.get("instructions"), SPIEGAZIONE)))}}
        if metodo == "ping":
            return {"result": {}}
        if metodo == "tools/list":
            corpo = self.rpc(metodo, **({"cursor": parametri["cursor"]} if parametri.get("cursor") else {}))
        elif metodo == "tools/call":
            argomenti = parametri.get("arguments") or {}
            self.velo.ascolta(argomenti)
            corpo = self.rpc(metodo, name=parametri["name"], arguments=argomenti)
            esito = "errore" if "error" in corpo or corpo["result"].get("isError") else "ok"
            print(parametri["name"], esito, file=sys.stderr, flush=True)
            return {"error": self.velo.errore(corpo["error"])} if "error" in corpo else {"result": self.velo.risposta(corpo["result"])}
        else:
            return {"error": {"code": -32601, "message": "metodo non disponibile"}}
        return {chiave: corpo[chiave] for chiave in ("result", "error") if chiave in corpo}


def main():
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    ponte = Ponte()
    for riga in sys.stdin:
        messaggio = json.loads(riga)
        if "id" not in messaggio or "method" not in messaggio:
            continue  # le notifiche non hanno risposta
        try:
            risposta = ponte.rispondi(messaggio)
        except (Exception, SystemExit) as errore:  # un guasto di rete non deve chiudere la conversazione
            print(messaggio["method"], type(errore).__name__, file=sys.stderr, flush=True)
            risposta = {"error": {"code": -32000, "message": f"banco non raggiungibile: {type(errore).__name__}"}}
        print(json.dumps({"jsonrpc": "2.0", "id": messaggio["id"], **risposta}), flush=True)


if __name__ == "__main__":
    main()
