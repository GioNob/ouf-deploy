"""Banco isolato. Uso con le tre immagini locali della prova banca e il gateway.json composto.

python3 -B tests/integration/prova_keycloak_chatbot.py POSTGRES KEYCLOAK PYTHON gateway.json
Il solo dato portato nel banco dal pacchetto è la lista degli scope pubblicati.
"""
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import secrets
import ssl
import sys
from urllib import error, parse, request

ISSUER = "https://iam.ouf.test:8443/realms/prova"
PUBLIC = "https://api.ouf.test"
CALLBACK = "https://chat.ouf.test/return"
RESERVED = "codelist.doubt.decide"


class Chatbot:
    def __init__(self, gateway):
        from tools.site_profile import access
        resources = gateway["resources"]
        self.scopes = access.published(resources)
        local, = [r["body"] for r in resources if r["id"] == "public-mcp-oauth-protected-resource"]
        metadata = json.loads(local["plugins"]["mocking"]["response_example"])
        if metadata["scopes_supported"] != self.scopes or len(self.scopes) <= 1:
            raise ValueError("Metadati MCP incompleti")

    def realm(self, folder):
        from tools.site_profile import access, foundation
        from tools.site_profile.generate import _write
        facts = dict(issuer=ISSUER, facts={"client/chat/flow": "authorization_code"})
        site = dict(realm="prova", access=dict(observation=facts))
        clients = dict(human="chat", ths="pagine")
        scopes = dict(human=self.scopes, ths=[RESERVED, "authorization.policy.admin"])
        delta = access.plan.csv_additions("keycloak-ouf", ISSUER, facts, clients, scopes, "api", "lab",
                                         PUBLIC+"/login/oauth2/code/ouf-ths")
        _write(folder/"iam-additions.json", delta)
        _write(folder/"authorization.json", dict(tenant="lab", roles=dict(lettore="legge"), clients=clients,
               scopes=scopes, audience="api", iamAfterAccess=dict(additions=[])))
        endpoint = dict(uri="/mcp", plugins={"openid-connect": dict(scope=" ".join(self.scopes))})
        _write(folder/"gateway.json", dict(resources=[dict(kind="routes", id="public-mcp-endpoint", body=endpoint)]))
        return foundation.realm(site, folder, lambda _: secrets.token_hex(32), CALLBACK)

    def program(self):
        return b"SCOPES = "+json.dumps(self.scopes).encode()+b"\n"+Path(__file__).read_bytes()


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def require(condition):
    if not condition:
        raise ValueError("Esito OIDC inatteso")


def encode(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def inside(scopes):
    realm = json.loads(Path("/m/realm.json").read_bytes())
    client, = [c for c in realm["clients"] if c["clientId"] == "chat"]
    user, = [u for u in realm["users"] if u["username"] == "lettore"]
    tls = ssl.create_default_context(cafile="/m/iam/ca.pem")
    for reject in (False, False, True):
        # New browser each time. No cached consent, redirects to the callback are never followed.
        browser = request.build_opener(request.ProxyHandler({}), request.HTTPSHandler(context=tls),
                                       NoRedirect(), request.HTTPCookieProcessor())
        def send(url, data=None):
            require(url.startswith(ISSUER+"/"))
            try:
                return browser.open(url, parse.urlencode(data).encode() if data else None, timeout=8)
            except error.HTTPError as response:
                require(response.code in (302, 303))
                return response
        discovery = json.load(send(ISSUER+"/.well-known/openid-configuration"))
        require(discovery["issuer"] == ISSUER)
        state, verifier = secrets.token_hex(16), secrets.token_urlsafe(48)
        wanted = ["openid", *scopes] + ([RESERVED] if reject else [])
        url = discovery["authorization_endpoint"]+"?"+parse.urlencode(dict(client_id="chat", response_type="code",
            redirect_uri=CALLBACK, state=state, scope=" ".join(wanted), code_challenge_method="S256",
            code_challenge=encode(hashlib.sha256(verifier.encode()).digest())))
        data, logged = None, False
        for _ in range(12):
            with send(url, data) as response:
                data = None
                if response.code in (302, 303):
                    url = parse.urljoin(url, response.headers["Location"])
                    if url.split("?")[0] == CALLBACK:
                        break
                    continue
                page = response.read().decode()
                form = re.search(r'<form[^>]*action="([^"]+)"', page)
                require(not logged and form and 'name="password"' in page and "oauth-grant" not in page)
                url = html.unescape(form[1])
                data = dict(username=user["username"], password=user["credentials"][0]["value"])
                logged = True
        else:
            raise ValueError("Ritorno OAuth assente")
        reply = parse.parse_qs(parse.urlsplit(url).query)
        require(reply.get("state") == [state])
        if reject:
            require(reply.get("error") == ["invalid_scope"] and "code" not in reply)
            continue
        require(logged and "error" not in reply)
        token = json.load(send(discovery["token_endpoint"], dict(grant_type="authorization_code",
            client_id="chat", client_secret=client["secret"], code=reply["code"][0],
            redirect_uri=CALLBACK, code_verifier=verifier)))
        payload = token["access_token"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)))
        require(claims["iss"] == ISSUER and claims["azp"] == "chat")
        require(set(claims["scope"].split()) - {"openid"} == set(scopes))
    print("OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        inside(SCOPES)
    else:
        import prova_keycloak_banca as bank
        postgres, keycloak, python, source = sys.argv[1:]
        bank.main(postgres, keycloak, python, chatbot=Chatbot(json.loads(Path(source).read_bytes())))
