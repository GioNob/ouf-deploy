"""Una seconda persona con lo stesso permesso di anteprima non legge la pratica di un'altra.

estraneo.py <profileId> <profileVersion>. Parla con Onboarding attraverso il data plane privato, con certificato e token di MCP.
La delega è quella che il Gateway firma per ogni persona, costruita qui con la chiave sintetica del banco: così il
diniego atteso è quello di Onboarding, non un rifiuto anticipato di MCP. Il titolare fa da controllo positivo.
"""
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

from comune import token_servizio
from persona import P, Persona, carico, delega

PIN, ANTEPRIMA = "ouf.onboarding.row-model.pin.read", "ouf.managed-source.preview"

profilo, versione = sys.argv[1:3]
udienza = json.loads(Path("/generati/onboarding/application.yml").read_text())["ouf"]["iam"]["audience"]
contesto = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
contesto.load_cert_chain("/materiale/tls/mcp.pem", "/materiale/tls/mcp.key")
token, _ = token_servizio(P["emittente"] + "/protocol/openid-connect/token", "ouf-mcp-server", PIN)
esito, chiusa = 0, False
for nome, ammesso in (("titolare", True), ("revisore", False)):
    token_persona = Persona(nome).token()
    if ANTEPRIMA not in carico(token_persona)["scope"].split() or PIN in carico(token_persona)["scope"].split():
        raise SystemExit(f"{nome}: la prova richiede l'anteprima e non lo scope del pin")
    firmata = delega(token_persona, udienza)
    for lettura in ("pin", "source"):
        richiesta = urllib.request.Request(
            f"{P['privata']}/api/internal/v2/onboarding/row-model/{lettura}?profileId={profilo}&profileVersion={versione}",
            headers={"Authorization": "Bearer " + token, "X-OUF-Delegation": firmata})
        try:
            with urllib.request.urlopen(richiesta, context=contesto, timeout=60) as risposta:
                stato, testo = risposta.status, f"{len(risposta.read())} byte"
        except urllib.error.HTTPError as errore:
            stato, testo = errore.code, errore.read(300).decode()
        # Dopo la conferma la pratica è chiusa: al titolare spetta 409, all'estraneo sempre il diniego.
        # Dopo l'attivazione Onboarding rifiuta chiunque: senza il controllo positivo la prova non dice nulla.
        chiusa |= ammesso and stato == 403
        corretto = stato in ((200, 409) if ammesso else (403, 404))
        esito |= not corretto
        print(f"{nome}, {lettura} -> {stato} {'ok' if corretto else 'INATTESO'}: {' '.join(testo.split())}")
if chiusa:
    print("NON PROVATO: la lettura è chiusa anche al titolare. Ripetere con la pratica ancora in bozza.")
    esito = 4
raise SystemExit(esito)
