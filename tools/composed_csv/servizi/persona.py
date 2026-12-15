"""Una persona con il browser: accesso Keycloak, token del chatbot e sessione della THS."""
import base64
import hashlib
import hmac
import html
import http.cookiejar
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from comune import CONTESTO, chiama, segreto

P = json.loads(Path("/generati/strumenti.json").read_text())
SESSIONI = Path("/sessioni")


class _Fermo(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


class Persona:
    def __init__(self, nome):
        self.nome, self.cookie = nome, http.cookiejar.CookieJar()
        self.rete = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=CONTESTO), urllib.request.HTTPCookieProcessor(self.cookie), _Fermo())

    def apri(self, url, dati=None, intestazioni=None, metodo=None):
        richiesta = urllib.request.Request(url, data=dati, headers=intestazioni or {}, method=metodo)
        try:
            return self.rete.open(richiesta, timeout=75)
        except urllib.error.HTTPError as risposta:
            return risposta

    def _accedi(self, url, arrivo):
        """Segue i rinvii, compila il modulo di accesso e si ferma all'indirizzo `arrivo`."""
        dati = None
        for _ in range(12):
            if url.startswith(arrivo) and dati is None:
                return url
            risposta = self.apri(url, dati)
            dati, corpo = None, risposta.read().decode("utf-8", "replace")
            if risposta.status in (301, 302, 303):
                url = urllib.parse.urljoin(url, risposta.headers["Location"])
                continue
            modulo = re.search(r'<form[^>]*action="([^"]+)"', corpo)
            if risposta.status != 200 or not modulo or "password" not in corpo:
                raise SystemExit(f"accesso di {self.nome}: HTTP {risposta.status} su {urllib.parse.urlsplit(url).path}: "
                                 + re.sub(r"\\s+", " ", re.sub("<[^>]+>", " ", corpo))[:400])
            url = html.unescape(modulo.group(1))
            dati = urllib.parse.urlencode({
                "username": self.nome, "password": Path(f"/materiale/password/utente-{self.nome}").read_text().strip()}).encode()
        raise SystemExit("accesso non concluso")

    def token(self, *facoltativi):
        """Codice di autorizzazione con PKCE, come il connettore del chatbot."""
        verifica, client = secrets.token_urlsafe(48), P["chatbot"]
        sfida = base64.urlsafe_b64encode(hashlib.sha256(verifica.encode()).digest()).rstrip(b"=").decode()
        base = P["emittente"] + "/protocol/openid-connect/"
        arrivo = self._accedi(base + "auth?" + urllib.parse.urlencode({
            "client_id": client["client"], "redirect_uri": client["ritorno"], "response_type": "code",
            "scope": " ".join(["openid", *facoltativi]), "state": "s", "code_challenge": sfida,
            "code_challenge_method": "S256"}), client["ritorno"])
        codice = urllib.parse.parse_qs(urllib.parse.urlsplit(arrivo).query)
        if "code" not in codice:
            raise SystemExit(f"codice negato: {codice}")
        corpo, _ = chiama(base + "token", {
            "grant_type": "authorization_code", "code": codice["code"][0], "redirect_uri": client["ritorno"],
            "client_id": client["client"], "client_secret": segreto(client["client"]), "code_verifier": verifica})
        return corpo["access_token"]

    def sessione_ths(self):
        """Accesso alla THS attraverso il Gateway; restituisce l'intestazione Cookie."""
        prima = P["pubblica"] + "/oauth2/authorization/ouf-ths"
        ritorno = P["pubblica"] + "/login/oauth2/code/ouf-ths"
        arrivo = self._accedi(prima, ritorno)
        risposta = self.apri(arrivo)
        if risposta.status not in (200, 302, 303):
            raise SystemExit(f"ritorno THS: HTTP {risposta.status} {risposta.read()[:300]}")
        dominio = urllib.parse.urlsplit(P["pubblica"]).hostname
        return "; ".join(f"{c.name}={c.value}" for c in self.cookie if c.domain.lstrip(".") == dominio)


def conserva(nome, valore):
    SESSIONI.mkdir(exist_ok=True)
    (SESSIONI / nome).write_text(valore)


def _base64(dati):
    return base64.urlsafe_b64encode(dati).rstrip(b"=").decode()


def carico(token):
    parte = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(parte + "=" * (-len(parte) % 4)))


def delega(token, udienza):
    """Quella che il Gateway firma per ogni persona: stessi campi di issue_delegation.lua, presi dal token vero.

    La chiave è quella sintetica del banco. Nessun permesso aggiunto.
    """
    c, adesso = carico(token), int(time.time())
    prova = _base64(json.dumps({
        "v": 1, "purpose": "mcp-execute", "aud": udienza, "iss": c["iss"], "workload": "ouf-mcp-server", "iat": adesso,
        "exp": min(c["exp"], adesso + 60), "principal": c["sub"], "tenant": c["tenant_id"], "actor": c["ouf_actor_type"],
        "acr": c["acr"], "client": c.get("azp"), "scope": c["scope"],
        "roles": " ".join(sorted(c.get("externalRoleRefs") or []))}).encode())
    chiave = Path("/materiale/chiavi/delega").read_text().strip().encode()
    return prova + "." + _base64(hmac.new(chiave, b"ouf-mcp-delegation-v1." + prova.encode(), hashlib.sha256).digest())
