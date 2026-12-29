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


def mapper(name, kind, **settings):
    return dict(name=name, protocol="openid-connect", protocolMapper="oidc-"+kind+"-mapper",
                config={"access.token.claim":"true", "introspection.token.claim":"true", **settings})


def audience(value):
    return mapper(value, "audience", **{"included.custom.audience":value})


def realm(site, out, read):
    plan = load(out/"authorization.json")
    facts = dict(site["access"]["observation"]["facts"])
    for delta in (load(out/"iam-additions.json"), plan["iamAfterAccess"]):
        for item in delta["additions"]:
            require(item["path"] not in facts, "IAM duplicate")
            facts[item["path"]] = item["value"]
    clients, users, mappings = [], [], {}
    scopes = {step.BOOT}
    for role, name in plan["clients"].items():
        prefix = "client/"+name+"/"
        entries = {k[len(prefix):]:v for k,v in facts.items() if k.startswith(prefix)}
        human = entries["flow"] == "authorization_code"
        optional = sorted(k[9:] for k in entries if k.startswith("optional/"))
        require(set(optional) == set(plan["scopes"].get(role, [])), "IAM scope "+role)
        if role == "identity":
            require(not human and entries["fullScopeAllowed"] is False
                    and entries["role/realm-management/view-users"] is True
                    and entries["scope-mapping/realm-management/view-users"] is True, "IAM identity")
            mappings["realm-management"] = [dict(client=name, roles=["view-users"])]
        if role == "human":
            optional.append(step.BOOT)
        scopes.update(optional)
        maps = [mapper("sub","sub"), mapper("acr","acr")]
        for k, v in entries.items():
            field, _, claim = k.partition("/")
            if field == "audience":
                maps.append(audience(claim))
            if field != "claim":
                continue
            require(claim.split(".")[0] != "cnf", "Mapper token vincolato")
            attrs = {"claim.name":claim, "jsonType.label":"String"}
            if v.startswith("constant:"):
                kind = "hardcoded-claim"
                attrs["claim.value"] = v[9:]
            elif v.startswith("attribute:"):
                kind = "usermodel-attribute"
                attrs["user.attribute"] = v[10:]
            elif role == "identity" and v == "client-roles:realm-management":
                kind = "usermodel-client-role"
                attrs.update({"usermodel.clientRoleMapping.clientId":"realm-management", "multivalued":"true"})
            elif v == "realm-roles":
                kind = "usermodel-realm-role"
                attrs["multivalued"] = "true"
            else:
                require(v == "session:AUTH_TIME", "IAM claim")
                kind = "usersessionmodel-note"
                attrs.update({"user.session.note":"AUTH_TIME", "jsonType.label":"long"})
            maps.append(mapper(claim, kind, **attrs))
        redirects = [RETURN] if role == "human" else [k[9:] for k in entries if k.startswith("redirect/")]
        clients.append(dict(clientId=name, enabled=True, protocol="openid-connect", publicClient=False,
            secret=read(role), standardFlowEnabled=human, serviceAccountsEnabled=not human,
            directAccessGrantsEnabled=False, implicitFlowEnabled=False, fullScopeAllowed=human,
            attributes={"pkce.code.challenge.method":"S256"} if human else {},
            redirectUris=redirects, defaultClientScopes=[], optionalClientScopes=optional, protocolMappers=maps))
        if not human:
            grants = {"realm-management":["view-users"]} if role == "identity" else {}
            users.append(dict(username="service-account-"+name, enabled=True, serviceAccountClientId=name, clientRoles=grants))
    # Baseline confidential audience client for the gateway. No login or service account.
    clients.append(dict(clientId=plan["audience"], enabled=True, secret=read("gateway"), standardFlowEnabled=False,
                        directAccessGrantsEnabled=False, serviceAccountsEnabled=False, defaultClientScopes=[]))
    for role, assignment in plan["roles"].items():
        users.append(dict(username=role, firstName=role, lastName="Lab", email=role+"@lab.test",
                          emailVerified=True, enabled=True, realmRoles=[assignment],
                          attributes={"tenant_id":[plan["tenant"]], "ouf_actor_type":["HUMAN"]},
                          credentials=[dict(type="password", value=read("user-"+role))]))
    attrs = [dict(name=k, permissions=dict(view=["admin","user"], edit=["admin"] if k.startswith(("ouf","tenant"))
                  else ["admin","user"])) for k in ("username","email","firstName","lastName","tenant_id","ouf_actor_type")]
    profile = {"providerId":"declarative-user-profile", "config":{"kc.user.profile.config":[json.dumps({"attributes":attrs})]}}
    scope_rows = []
    for name in sorted(scopes):
        maps = []
        if name == "ouf.analysis.mandate.revoke":
            maps.append(audience(plan["clients"]["identity"]))
        if name == "profile":
            maps.append(mapper("name", "full-name", **{"id.token.claim":"true","userinfo.token.claim":"true"}))
        scope_rows.append(dict(name=name, protocol="openid-connect", protocolMappers=maps,
                          attributes={"include.in.token.scope":"true"}))
    return dict(realm=site["realm"], enabled=True, sslRequired="all", accessTokenLifespan=900,
                clients=clients, clientScopeMappings=mappings, clientScopes=scope_rows, users=users,
                components={"org.keycloak.userprofile.UserProfileProvider":[profile]},
                roles=dict(realm=[dict(name=k) for k in sorted(set(plan["roles"].values()))]))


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

    def send(self, url, method="GET", **kwargs):
        import requests
        require(any(url.startswith(origin+"/") and urlsplit(origin).hostname.endswith(".test")
                    for origin in (self.iam, self.public)), "Destinazione fuori laboratorio")
        try:
            r = self.http.request(method, url, timeout=60, allow_redirects=False, **kwargs)
        except requests.exceptions.SSLError:
            raise ValueError("TLS laboratorio") from None
        except requests.RequestException:
            raise TimeoutError from None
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
