"""Segnalazione IAM del servizio sintetico autorizzato, con mTLS e scope dedicato."""
import datetime
import json
import ssl
import sys
import urllib.request
import uuid

from comune import token_servizio
from persona import P

evento = json.load(sys.stdin)
evento.update(eventId=str(uuid.uuid4()), effectiveAt=datetime.datetime.now(
    datetime.timezone.utc).isoformat().replace("+00:00", "Z"))
token, _ = token_servizio(P["emittente"]+"/protocol/openid-connect/token", "ouf-identita",
                          "ouf.authorization.row-revocations.write")
ctx = ssl.create_default_context(cafile="/materiale/tls/ca.pem")
ctx.load_cert_chain("/materiale/tls/revoche.pem", "/materiale/tls/revoche.key")
req = urllib.request.Request(P["revoche"], json.dumps(evento).encode(),
                             {"Content-Type": "application/json", "Authorization": "Bearer "+token})
with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
    if r.status != 204:
        raise SystemExit("revoca non registrata")
    print(json.dumps({"evento": evento["eventId"], "istante": evento["effectiveAt"]}))
