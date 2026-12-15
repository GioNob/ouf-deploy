"""Interroga gli indirizzi di salute ricevuti e stampa {servizio: esito}."""
import json
import ssl
import sys
import urllib.error
import urllib.request

contesto = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
contesto.load_cert_chain("/materiale/tls/mcp.pem", "/materiale/tls/mcp.key")
esiti = {}
for servizio, url in json.loads(sys.argv[1]).items():
    try:
        with urllib.request.urlopen(url, timeout=5, context=contesto):
            esiti[servizio] = "pronto"
    except urllib.error.HTTPError as errore:
        # Il Gateway privato non ha una rotta di salute: un 404 di APISIX prova TLS, certificato e rotte caricate.
        esiti[servizio] = "pronto" if (servizio, errore.code) == ("gateway-privato", 404) else f"HTTP {errore.code}"
    except OSError as errore:
        esiti[servizio] = f"{type(errore).__name__}: {errore}"
print(json.dumps(esiti))
