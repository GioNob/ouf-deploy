"""Data plane privato: ogni identità raggiunge il proprio titolare e nessun altro.

Nessuna chiamata ha effetti. Le rotte verso UDP pretendono una fonte nel token anche per i CSV (difetto 10):
il Gateway nega prima di arrivare a UDP, quindi i certificati in uscita verso UDP restano da provare.
"""
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

P = json.loads(Path("/generati/strumenti.json").read_text())
TLS = Path("/materiale/tls")
CATALOGO = ("POST", "/api/internal/v1/semantic/row-model/catalog")
TESTA = ("POST", "/api/internal/v1/udp/lot-head/INGESTION")
PUBBLICAZIONI = ("GET", "/api/onboarding/v1/runtime/publications?limit=1&after=")


def chiama(rotta, certificato, voce):
    metodo, percorso = rotta
    contesto = ssl.create_default_context(cafile=TLS / "ca.pem")
    if certificato:
        contesto.load_cert_chain(TLS / f"{certificato}.pem", TLS / f"{certificato}.key")
    corpo = None if metodo == "GET" else b"" if rotta == CATALOGO else b"{}"
    testate = {"Content-Type": "application/json"}
    if voce:
        testate["Authorization"] = "Bearer " + Path("/token", voce).read_text().strip()
    richiesta = urllib.request.Request(P["privata"] + percorso, corpo, testate, method=metodo)
    try:
        with urllib.request.urlopen(richiesta, context=contesto, timeout=90) as risposta:
            return risposta.status, risposta.read(300).decode()
    except urllib.error.HTTPError as errore:
        return errore.code, errore.read(300).decode()
    except OSError as errore:
        return 0, str(errore)


ONBOARDING, TESTA_INGESTION = "onboarding-catalogo", "ingestion/csv/ouf.udp.lot.ingestion.head.read"
casi = [("Onboarding legge il catalogo di Semantic", CATALOGO, "onboarding", ONBOARDING, {200}),
        ("  senza certificato", CATALOGO, None, ONBOARDING, {0, 400, 401, 403}),
        ("  con il certificato di un altro servizio", CATALOGO, "semantic", ONBOARDING, {401, 403}),
        ("  senza token", CATALOGO, "onboarding", None, {401}),
        ("Ingestion legge le pubblicazioni", PUBBLICAZIONI, "ingestion", "ingestion/csv/ouf.onboarding.configuration.read", {200}),
        ("UDP legge le pubblicazioni", PUBBLICAZIONI, "udp", "udp/csv/ouf.onboarding.configuration.read", {200}),
        ("Ingestion interroga UDP senza fonte nel token", TESTA, "ingestion", TESTA_INGESTION, {403}),
        ("  con il certificato di un altro servizio", TESTA, "udp", TESTA_INGESTION, {401, 403}),
        ("  con uno scope diverso", TESTA, "ingestion", "ingestion/csv/ouf.onboarding.configuration.read", {401, 403})]
if sys.argv[1:] == ["scalda"]:  # difetto 8: il primo catalogo dopo l'avvio supera l'attesa del Gateway
    for _ in range(6):
        if (stato := chiama(CATALOGO, "onboarding", ONBOARDING)[0]) == 200:
            print("catalogo di Semantic pronto")
            raise SystemExit(0)
        print("catalogo di Semantic: HTTP", stato, flush=True)
    raise SystemExit(1)
esito = 0
for nome, rotta, certificato, voce, attesi in casi:
    stato, testo = chiama(rotta, certificato, voce)
    esito |= stato not in attesi
    print(f"{nome} -> {stato} {'ok' if stato in attesi else 'INATTESO, attesi ' + str(sorted(attesi))}: {" ".join(testo.split())[:200]}")
raise SystemExit(esito)
