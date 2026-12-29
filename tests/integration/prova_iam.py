"""Synthetic users on an isolated .test realm. No direct grants for the OUF clients."""
import base64
import hashlib
import html
import json
import re
import secrets
import time
from urllib.parse import urlsplit, parse_qs, urlencode, urljoin

from tools.row_model_profiles import load, require, uuid
from tools.site_profile import access, authorization_step as step
from site_authorization_iam import project

RETURN = "http://127.0.0.1/return"


def realm(site, out, read):
    from tools.site_profile.foundation import realm as build
    result = build(site, out, read, RETURN)
    users = result["users"]
    plan = load(out/"authorization.json")
    return result


class Lab:
    def __init__(self, root, site):
        import requests
        self.root = root
        self.site = site
        urls = access.origins(site)
        self.public = urls["public"]
        self.issuer = urls["issuer"]
        self.iam = self.issuer.split("/realms/")[0]
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.verify = str(root/"new/ca.pem")
        self.clients = site["access"]["clients"]
        self.expiry = 0

    def send(self, url, method="GET", *, expected=(), **kwargs):
        import requests
        require(any(url.startswith(origin+"/") and urlsplit(origin).hostname.endswith(".test")
                    for origin in (self.iam, self.public)), "Destinazione fuori laboratorio")
        try:
            r = self.http.request(method, url, timeout=60, allow_redirects=False, **kwargs)
        except requests.exceptions.SSLError:
            raise ValueError("TLS laboratorio") from None
        except requests.RequestException:
            raise TimeoutError("HTTP_CONNECTION_FAILED") from None
        # Observe even refusals and transient responses before the retry policy.
        observer = getattr(self, "observe", None)
        if observer:
            observer(url, r)
        if r.status_code in expected:
            return r
        step.http_result(r.status_code, r.headers.get("Retry-After"))
        if r.status_code == 409 and url.startswith(self.public+step.CARDS):
            return r
        if r.status_code in (409,412) or (url.startswith(self.iam+"/") and r.status_code in (401,404)):
            raise TimeoutError
        require(r.status_code < 400, f"HTTP {r.status_code} {urlsplit(url).path}")
        return r

    def read(self, role):
        return (self.root/"new/clients"/role).read_text()

    def admin(self, path, method="GET"):
        # Temporary Keycloak administrator of the disposable master realm only.
        if time.monotonic() >= self.expiry:
            r = self.send(self.iam+"/realms/master/protocol/openid-connect/token", "POST",
                          data=dict(grant_type="password", client_id="admin-cli", username="lab",
                                    password=self.read("master"))).json()
            self.expiry = time.monotonic() + r["expires_in"] - 10
            self.auth = {"Authorization":"Bearer "+r["access_token"]}
        return self.send(self.iam+"/admin/realms/"+self.site["realm"]+"/"+path, method,
                         headers=self.auth)

    def iam_state(self, plan):
        def get(path, fields, query=None):
            return self.admin(path+("?"+query if query else "")).json()
        return project(plan, get)

    def remove_scope(self):
        client, = self.admin("clients?clientId="+self.clients["human"]).json()
        path = "clients/"+client["id"]
        scopes = self.admin(path+"/optional-client-scopes").json()
        target, = [s for s in scopes if s["name"] == step.BOOT]
        self.admin(path+"/optional-client-scopes/"+target["id"], "DELETE")
        user, = self.admin("users?exact=true&username=amministratore").json()
        self.admin("users/"+user["id"]+"/logout", "POST")

    def login(self, url, callback, user="amministratore"):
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
            require(form and "password" in response.text, "Login laboratorio")
            url = html.unescape(form[1])
            require(url.startswith(self.issuer+"/"), "Form esterno")
            data = dict(username=user, password=self.read("user-"+user))
        raise TimeoutError

    def bearer(self, scopes, user="amministratore"):
        state = secrets.token_hex(16)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        base = self.issuer+"/protocol/openid-connect/"
        client = self.clients["human"]
        args = dict(client_id=client, response_type="code", redirect_uri=RETURN, state=state,
                    scope=" ".join(["openid", *scopes]), code_challenge=challenge, code_challenge_method="S256")
        reply = parse_qs(urlsplit(self.login(base+"auth?"+urlencode(args), RETURN, user)).query)
        require(reply.get("state") == [state] and "code" in reply, "OAuth")
        token = self.send(base+"token", "POST", data=dict(grant_type="authorization_code", client_id=client,
                          code=reply["code"][0], client_secret=self.read("human"), redirect_uri=RETURN,
                          code_verifier=verifier)).json()["access_token"]
        return {"Authorization":"Bearer "+token}

    def execute(self, action, plan):
        op = action["action"]
        if op == "REMOVE_TEMPORARY_SCOPE":
            self.remove_scope()
        elif op == "HUMAN_THS":
            # The administrator of the disposable laboratory decides on the real page's API.
            # send() refuses every address outside it: on a site only a person can confirm.
            step_, = plan["proposals"]
            callback = self.public+"/login/oauth2/code/ouf-ths"
            self.send(self.login(self.public+"/oauth2/authorization/ouf-ths", callback))
            ident = uuid(action["approvalPath"].split("proposal=")[1])
            url = self.public+"/trusted-human/authorization/api/proposals/"+ident
            view = self.send(url, headers={"Accept":"application/json"}).json()
            card = view["card"]
            require(card["revision"] == action["revision"] and card["proposedHash"] == action["proposedHash"]
                    and len(card["entries"]) == len(step_["arguments"]["entries"]), "THS cambiata")
            self.send(url+"/confirm", "POST",
                      json={"expectedHash":action["proposedHash"], "shownEntries":len(card["entries"])},
                      headers={"Origin":self.public, "If-Match":'"'+str(action["revision"])+'"',
                               view["csrfHeader"]:view["csrfToken"]})
        else:
            require(op in ("REGISTER","CREATE_DRAFT","HUMAN_PUBLISH"), "Azione sconosciuta")
            headers = self.bearer([step.BOOT,"authorization.policy.admin"]) | action.get("headers", {})
            for body in action.get("bodies", [action.get("body")]):
                self.send(self.public+action["path"], "POST", headers=headers, json=body)
