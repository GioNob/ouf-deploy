"""Endpoint SPARQL sintetico. Nei log solo tempi e natura della richiesta."""
import json
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs


class Fornitore(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/semantic-providers/schema-gov/sparql":
            return self.send_error(404)
        n = int(self.headers.get("Content-Length", "0"))
        if not 0 < n <= 1048576:
            return self.send_error(400)
        query = parse_qs(self.rfile.read(n).decode()).get("query", [""])[0]
        sonda = " ".join(query.split()) == "SELECT (1 AS ?ok) WHERE {} LIMIT 1"
        sano = Path("/tempo/fornitore").read_text() == "ok"
        print(json.dumps(dict(istante=time.time(), sonda=sonda, status=200 if sano else 503,
                              retryAfter=None if sano else 60)), flush=True)
        righe = [{"ok": {"type":"literal", "value":"1"}}] if sonda else []
        data = json.dumps({"head":{"vars":["ok"] if sonda else []}, "results":{"bindings":righe}}).encode() if sano else b""
        self.send_response(200 if sano else 503)
        if not sano:
            self.send_header("Retry-After", "60")
        self.send_header("Content-Type","application/sparql-results+json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    server = HTTPServer(("",8443), Fornitore)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/materiale/tls/fornitore.pem","/materiale/tls/fornitore.key")
    server.socket = ctx.wrap_socket(server.socket,server_side=True)
    server.serve_forever()
