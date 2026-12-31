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

    def execute(self, action, plan):
        require(action["action"] == "HUMAN_THS", "Azione sconosciuta")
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
