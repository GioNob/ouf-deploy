"""IAM sessions for the acceptance checks, and the temporary users they need."""
import base64
from contextlib import contextmanager
import hashlib
import html
import re
import secrets
import time
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

from tools.row_model_profiles import require, uuid
from scripts.a5.diagnostics import MODULE_CODE
from tools.site_profile import access, authorization_step as step
from .readers import read
from .report import BAD, Drift, expect


def refusal(response):
    status = f"HTTP {response.status_code}"
    try:
        body = response.json()
    except (AttributeError, ValueError, RecursionError):
        return status
    if isinstance(body, dict):
        # ProblemDetail can wrap the specific refusal in a generic bad-request code.
        fields = ("detail", "code") if body.get("code") == "ONB_BAD_REQUEST" else ("code", "detail", "title")
        for field in fields:
            value = body.get(field)
            if isinstance(value, str) and re.fullmatch(MODULE_CODE, value):
                return status + " " + value
    return status


class Session:
    def __init__(self, base, site, *, admin, callback=None):
        import requests
        self.base, self.site = base, site
        self.username, self.callback = admin, callback
        urls = access.origins(site)
        self.public, self.issuer = urls["public"], urls["issuer"]
        # Administrative routes never cross the public entrance. The service entrance admits only the module
        # addresses, so this program uses the private one and identifies itself with a certificate.
        self.internal = urls["private"]
        self.identity = tuple(str(base/"gateway"/("gateway."+part)) for part in ("pem", "key"))
        self.iam = self.issuer.split("/realms/")[0]
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.verify = str(self.base/"ca.pem")
        self.clients = site["access"]["clients"]
        self.expiry = 0

    def guard(self, url):
        require(any(url.startswith(origin+"/") for origin in (self.iam, self.public, self.internal)),
                "Destinazione estranea")

    def mount_edge(self, origin, peer, *, anchor=None):
        """Keep the URL and cookies public while connecting to the installed listener."""
        import ssl
        from requests.adapters import HTTPAdapter

        target = urlsplit(origin)
        require(target.scheme == "https" and target.hostname == peer.host and
                (target.port or 443) == peer.port, "Ingresso pubblico discordante")
        ca = anchor or peer.ca or ssl.get_default_verify_paths().cafile

        class Edge(HTTPAdapter):
            def send(self, request, **kwargs):
                request.headers["Host"] = target.netloc
                kwargs["verify"] = str(ca) if ca else True
                return super().send(request, **kwargs)

            def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
                return self.get_connection(request.url, proxies)

            def get_connection(self, url, proxies=None):
                require(not proxies and url.startswith(origin+"/"), "Destinazione estranea")
                return self.poolmanager.connection_from_host(peer.address, peer.port, scheme="https",
                    pool_kwargs=dict(server_hostname=peer.host, assert_hostname=peer.host))

        self.http.mount(origin+"/", Edge())

    observe = None  # A test may look at every response, refusals included.

    def send(self, url, method="GET", accept=(), *, expected=(), **kwargs):
        import requests
        self.guard(url)
        if url.startswith(self.internal+"/"):
            kwargs["cert"] = self.identity
        try:
            r = self.http.request(method, url, timeout=60, allow_redirects=False, **kwargs)
        except requests.exceptions.SSLError:
            raise ValueError("TLS") from None
        except requests.RequestException:
            raise TimeoutError("HTTP_CONNECTION_FAILED") from None
        if self.observe:
            self.observe(url, r)
        if r.status_code >= 500 and r.headers.get("X-OUF-Retryable") == "false":
            raise Drift(refusal(r))
        if r.status_code in expected and not (r.status_code in (401, 403, 404) and "Retry-After" in r.headers):
            return r
        try:
            step.http_result(r.status_code, r.headers.get("Retry-After"))
        except TimeoutError as error:
            if 400 <= r.status_code < 500:
                error.args = (refusal(r),)
            raise
        if r.status_code in accept or r.status_code == 409 and url.startswith(self.internal+step.CARDS):
            return r
        if r.status_code in (409, 412) or (url.startswith(self.iam+"/") and r.status_code in (401, 404)):
            raise TimeoutError(refusal(r))
        if r.status_code >= 400:
            raise ValueError(refusal(r))
        return r

    def read(self, role):
        return (self.base/"clients"/role).read_text()

    def password(self, user):
        return self.read("user-"+user)

    def admin(self, path, method="GET", **kwargs):
        if time.monotonic() >= self.expiry:
            r = self.send(self.iam+"/realms/master/protocol/openid-connect/token", "POST",
                          data=dict(grant_type="password", client_id="admin-cli", username=self.username,
                                    password=self.read("master"))).json()
            self.expiry = time.monotonic() + r["expires_in"] - 10
            self.auth = {"Authorization": "Bearer "+r["access_token"]}
        return self.send(self.iam+"/admin/realms/"+self.site["realm"]+"/"+path, method,
                         headers=self.auth, **kwargs)

    def login(self, url, callback, user="amministratore"):
        """Return the callback address without following it."""
        self.http.cookies.clear()
        data = None
        for _ in range(14):
            if url.split("?")[0] == callback:
                return url
            response = self.send(url, "POST" if data else "GET", data=data)
            data = None
            if response.is_redirect:
                url = urljoin(url, response.headers["Location"])
                continue
            form = re.search(r'<form[^>]*action="([^"]+)"', response.text)
            expect("oauth-grant" not in response.text, "Keycloak chiede il consenso al client fidato")
            require(form and "password" in response.text, "Login")
            url = html.unescape(form[1])
            require(url.startswith(self.issuer+"/"), "Form esterno")
            data = dict(username=user, password=self.password(user))
        raise TimeoutError

    def registered(self):
        """The chat's own return address. Keycloak refuses any other one before it looks at the scopes."""
        if not self.callback:
            row, = self.admin("clients?clientId="+quote(self.clients["human"], safe="")).json()
            self.callback = next(u for u in row["redirectUris"] if "*" not in u)
        return self.callback

    def authorize(self, scopes, user="amministratore", client="human", callback=None, *, reject=False):
        state = secrets.token_hex(16)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        base = self.issuer+"/protocol/openid-connect/"
        callback, ident = callback or self.registered(), self.clients[client]
        args = dict(client_id=ident, response_type="code", redirect_uri=callback, state=state,
                    scope=" ".join(["openid", *scopes]), code_challenge=challenge, code_challenge_method="S256")
        reply = parse_qs(urlsplit(self.login(base+"auth?"+urlencode(args), callback, user)).query)
        require(reply.get("state") == [state], "OAuth state")
        if reject:
            expect(reply.get("error") == ["invalid_scope"] and "code" not in reply,
                   "Keycloak non ha respinto lo scope THS con invalid_scope")
            return
        require("code" in reply and "error" not in reply, "OAuth")
        return self.send(base+"token", "POST", data=dict(grant_type="authorization_code", client_id=ident,
                         code=reply["code"][0], client_secret=self.read(client), redirect_uri=callback,
                         code_verifier=verifier)).json()

    def bearer(self, scopes, user="amministratore"):
        return {"Authorization": "Bearer "+self.authorize(scopes, user)["access_token"]}


PREFIX = "ouf-collaudo-"
MARK = "Utente temporaneo del collaudo"
DOMAIN = "collaudo.invalid"


def ours(row):
    name = row.get("username", "")
    return (name.startswith(PREFIX) and row.get("email") == name+"@"+DOMAIN and row.get("lastName") == MARK)


class People(Session):
    """Users of this run only. Passwords and tokens never leave the memory."""
    def __init__(self, src, plan, patience):
        try:
            env = dict(line.split("=", 1) for line in read(src.iam_environment(), 65536).decode().splitlines() if line)
        except FileNotFoundError:
            raise NotImplementedError from None
        super().__init__(src.base, src.site, admin=env["KC_BOOTSTRAP_ADMIN_USERNAME"])
        if "caddy" in src.site.get("recovery", {}):
            self.mount_edge(self.public, src.ingress("public"))
            self.mount_edge(self.issuer, src.ingress("iam"))
        self.plan, self.patience = plan, patience
        self.passwords, self.tokens, self.issued = {}, {}, []

    def password(self, user):
        return self.passwords[user]

    def found(self):
        rows = self.admin("users?max=1000&briefRepresentation=true&search="+PREFIX).json()
        return [row for row in rows if row["username"].startswith(PREFIX)]

    def sweep(self):
        """Leftovers of an interrupted run carry the same mark. Nothing else is touched."""
        for row in self.found():
            if ours(row):
                self.admin("users/"+str(uuid(row["id"])), "DELETE", accept=(404,))
        if any(map(ours, self.found())):
            raise TimeoutError

    def create(self, name, roles, tenant):
        name = PREFIX+name
        record = dict(username=name, firstName="Collaudo", lastName=MARK, email=name+"@"+DOMAIN,
                      emailVerified=True, enabled=True,
                      attributes={"tenant_id": [tenant], "ouf_actor_type": ["HUMAN"]})

        def account():
            rows = [r for r in self.found() if r["username"] == name]
            expect(all(map(ours, rows)), "nome di prova già usato da un utente estraneo, nessuna modifica eseguita")
            return "users/"+str(uuid(rows[0]["id"])) if rows else None

        def make():
            if not account():
                self.passwords[name] = secrets.token_urlsafe(32)
                self.admin("users", "POST", json=dict(record, credentials=[
                    dict(type="password", value=self.passwords[name], temporary=False)]))
            path = account()
            if not path:
                raise TimeoutError
            rows = [self.admin("roles/"+quote(role, safe="")).json() for role in sorted(roles)]
            if rows:
                self.admin(path+"/role-mappings/realm", "POST", json=rows)
            actual = self.admin(path).json()
            expect(actual.get("attributes", {}).get("tenant_id") == [tenant],
                   "IAM non conserva l'ente dell'utente di prova, verificare il profilo utente")
            return path
        self.patience(make)
        return name

    def known(self):
        """For the scan of the logs only."""
        return [("password di prova", v) for v in self.passwords.values()]+[("token di prova", v) for v in self.issued]

    def account(self, name):
        row, = [r for r in self.found() if r["username"] == name and ours(r)]
        return "users/"+str(uuid(row["id"]))

    def revoke_role(self, name, role):
        self.admin(self.account(name)+"/role-mappings/realm", "DELETE",
                   json=[self.admin("roles/"+quote(role, safe="")).json()])
        self.tokens = {key: value for key, value in self.tokens.items() if key[0] != name}

    def logout(self, name):
        self.admin(self.account(name)+"/logout", "POST")

    def document(self, user, client, scopes):
        if client == "ths":
            callback = self.public+"/login/oauth2/code/ouf-ths"
        else:
            callback = self.registered()
        doc = self.authorize(sorted(scopes), user, client, callback)
        self.issued.append(doc["access_token"])
        return doc

    def renew(self, client, document):
        """None when IAM closes the session."""
        r = self.send(self.issuer+"/protocol/openid-connect/token", "POST", accept=(400,), data=dict(
            grant_type="refresh_token", client_id=self.clients[client], client_secret=self.read(client),
            refresh_token=document["refresh_token"]))
        if r.status_code == 400:
            expect(r.json().get("error") == "invalid_grant", "rinnovo respinto per un altro motivo, verificare IAM")
            return None
        self.issued.append(r.json()["access_token"])
        return r.json()

    def token(self, user, client, scopes):
        key = user, client, frozenset(scopes)
        value, until = self.tokens.get(key, (None, 0))
        if time.monotonic() >= until:
            doc = self.patience(self.document, user, client, scopes)
            value = doc["access_token"]
            self.tokens[key] = value, time.monotonic()+doc["expires_in"]*2/3
        return value

    def workload(self, role, scope=None):
        """Client credentials of an installed service. None when IAM itself refuses the scope."""
        def ask():
            data = dict(grant_type="client_credentials", client_id=self.clients[role], client_secret=self.read(role))
            if scope:
                data["scope"] = scope
            r = self.send(self.issuer+"/protocol/openid-connect/token", "POST", accept=(400,), data=data)
            if r.status_code == 400:
                expect(r.json().get("error") == "invalid_scope", "client di servizio respinto, verificare IAM")
                return None
            self.issued.append(r.json()["access_token"])
            return r.json()["access_token"]
        return self.patience(ask)

    @contextmanager
    def temporary(self, report):
        self.patience(self.sweep)
        try:
            yield self
        finally:
            try:
                self.patience.renew()
                self.patience(self.sweep)
            except (Exception, KeyboardInterrupt):
                report.add(1, "rimozione utenti di prova", BAD,
                           "utenti temporanei ancora presenti, ripetere prova per rimuoverli")
                raise Drift("rimozione degli utenti di prova non confermata, ripetere prova") from None
