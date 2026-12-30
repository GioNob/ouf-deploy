"""Synthetic users on an isolated .test realm. No direct grants for the OUF clients."""
from urllib.parse import urlsplit

from tools.row_model_profiles import require, uuid
from tools.collaudo.people import Session
from tools.site_profile import authorization_step as step
from site_authorization_iam import project

RETURN = "http://127.0.0.1/return"


class Lab(Session):
    """The product session, closed to every address outside the laboratory."""
    def __init__(self, root, site, *, base=None, admin="lab", callback=RETURN):
        super().__init__(base or root/"new", site, admin=admin, callback=callback)
        self.root = root

    def guard(self, url):
        require(any(url.startswith(origin+"/") and urlsplit(origin).hostname.endswith(".test")
                    for origin in (self.iam, self.public, self.internal)), "Destinazione fuori laboratorio")

    def iam_state(self, plan):
        def get(path, fields, query=None):
            return self.admin(path+("?"+query if query else "")).json()
        return project(plan, get)

    def bearer(self, scopes, user="amministratore"):
        if step.ADMIN not in scopes:
            return super().bearer(scopes, user)
        doc = self.authorize(scopes, user, "ths", self.public+"/login/oauth2/code/ouf-ths")
        return {"Authorization": "Bearer "+doc["access_token"]}

    def remove_scope(self):
        client, = self.admin("clients?clientId="+self.clients[step.BOOT_CLIENT]).json()
        path = "clients/"+client["id"]
        scopes = self.admin(path+"/optional-client-scopes").json()
        target, = [s for s in scopes if s["name"] == step.BOOT]
        self.admin(path+"/optional-client-scopes/"+target["id"], "DELETE")

    def close_session(self):
        user, = self.admin("users?exact=true&username=amministratore").json()
        self.admin("users/"+uuid(user["id"])+"/logout", "POST")

    def execute(self, action, plan):
        op = action["action"]
        if op == "REMOVE_TEMPORARY_SCOPE":
            self.remove_scope()
        elif op == "CLOSE_BOOTSTRAP_SESSION":
            self.close_session()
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
            headers = self.bearer([step.BOOT, step.ADMIN]) | action.get("headers", {})
            for body in action.get("bodies", [action.get("body")]):
                self.send(self.internal+action["path"], "POST", headers=headers, json=body)
