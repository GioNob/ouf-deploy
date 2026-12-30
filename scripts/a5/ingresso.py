"""Primo ingresso A5. Solo sul server, dal checkout approvato."""
import argparse
import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import ipaddress
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parents[1]))

from scripts.a5 import diagnostics, endpoints, iam_read, lettura, services
from scripts.a5.machine import Stop, checked_file, seed
from tools.collaudo.people import Session
from tools.collaudo.prove_access import Access
from tools.module_release.contract import digest
from tools.row_model_profiles import uuid
from tools.site_profile import access, authorization_step as step, foundation, ontopia_check, window


REVIEW_REQUIRED = "esaminare revisione-*.json prima di usare --sostituisce"


class ReviewRequired(Stop):
    pass


class Check(Stop):
    """Only fixed, local remediation messages can reach the console."""


def require(condition, message):
    if not condition:
        raise Check(message)


def save(path, doc):
    foundation.put(path, json.dumps(doc, sort_keys=True, indent=2).encode()+b"\n")


def vote(host, name, data, pin):
    view = dict(installation=host.plan, action=name, request=data)
    target = host.work/(name+".review.json")
    presented = target.exists()
    save(target, view)
    expected = digest(view)
    receipt = host.work/(name+".decision.json")
    if not presented or (pin is None and not receipt.exists()):
        print("Esaminare", target, "e ripetere con --conferma", expected)
        raise TimeoutError
    require(pin is None or pin == expected, "Impronta diversa, riesaminare la richiesta")
    save(receipt, dict(view=view, sha256=expected))


def login_redirect(location, issuer, public, client):
    target = urlsplit(location)
    params = parse_qs(target.query)
    return (not target.fragment and location.split("?")[0] == issuer+"/protocol/openid-connect/auth"
            and params.get("client_id") == [client] and params.get("response_type") == ["code"]
            and params.get("redirect_uri") == [public+"/login/oauth2/code/ouf-ths"])


def probe(host):
    site = host.site
    names = [(site["domain"], "public")]
    if site["access"]["iamKind"] == "keycloak-ouf":
        names.append((site["iamHost"], "iam"))
    for name, role in names:
        if {row[4][0] for row in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)} != {
                host.cfg["addresses"][role]}:
            return False
    endpoints.issuer_key(site, site["iamHost"])
    session = Session(host.root, site, admin=host.cfg["iam"]["admin"])
    try:
        reply = session.send(session.public+"/oauth2/authorization/ouf-ths", accept=(404,))
        return reply.status_code in (302,303,307) and login_redirect(
            reply.headers.get("Location",""), session.issuer, session.public, session.clients["ths"])
    finally:
        session.http.close()


def prepare(host):
    try:
        ready = probe(host)
    except socket.gaierror:
        ready = False
    if not ready:
        print("Ingresso amministrativo in attesa. Verificare DNS interno, TLS, IAM e Gateway AVVIO")
        raise TimeoutError
    save(host.work/"ingresso.json", dict(installation=host.plan, realm=host.site["realm"],
         api=host.site["domain"], iam=host.site["iamHost"], transport="SSH SOCKS5h"))


def user(plan, person):
    require(isinstance(person, dict) and set(person) == {"username","email","firstName","lastName","roles"}
            and all(isinstance(v,str) and v.strip() == v and v and v.isprintable()
                    for k,v in person.items() if k != "roles")
            and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}", person["username"])
            and re.fullmatch(r"[^\s@]+@[^\s@]+", person["email"]) and person["email"].islower()
            and isinstance(person["roles"], list) and person["roles"]
            and all(isinstance(k,str) and k in plan["roles"] for k in person["roles"]),
            "Persona, controllare anagrafica e nomi dei ruoli della politica")
    return dict({k:v for k,v in person.items() if k != "roles"}, enabled=True, emailVerified=False,
                attributes={"tenant_id":[plan["tenant"]], "ouf_actor_type":["HUMAN"]},
                requiredActions=["VERIFY_EMAIL","UPDATE_PASSWORD"])


def enrol(host, session, plan, person):
    record = user(plan, person)
    intent = host.work/"creazione.json"
    target = host.work/"identita.json"
    query = "users?exact=true&username="+quote(record["username"])
    rows = session.admin(query).json()
    require(not rows or intent.exists(), "Persona preesistente, verificare con il gestore IAM")
    save(intent, record)
    if not rows:
        require(not target.exists(), "Persona non più presente, riconciliare IAM")
        session.admin("users","POST",json=record)
        rows = session.admin(query).json()
        if not rows:
            raise TimeoutError
    row, = rows
    path = "users/"+uuid(row["id"])
    actual = session.admin(path).json()
    require(all(actual[k] == record[k] for k in ("enabled","username","firstName","lastName","email"))
            and all(actual["attributes"].get(k) == v for k,v in record["attributes"].items())
            and not actual.get("federationLink") and not actual.get("serviceAccountClientId"),
            "Persona diversa, verificare identità e attributi IAM")
    save(target, dict(id=row["id"], roles=person["roles"]))
    url = path+"/role-mappings/realm"
    expected = {plan["roles"][key] for key in person["roles"]}

    def current():
        return {r["name"] for r in session.admin(url).json()} & set(plan["roles"].values())

    present = current()
    require(present <= expected, "Ruoli inattesi, riesaminare le assegnazioni IAM")
    if expected != present:
        missing = [session.admin("roles/"+quote(name,safe="")).json() for name in sorted(expected-present)]
        require({r["name"] for r in missing} == expected-present, "Verificare il catalogo ruoli IAM")
        session.admin(url,"POST",json=missing)
        if current() != expected:
            raise TimeoutError
    return path, actual


def watch_password(host, config):
    # Arm before writing any secret. Retry across process failure and reboot.
    unit = "ouf-primo-accesso-"+host.plan[:16]+".service"
    script = services.trusted(str(HERE/"ingresso.py"))
    config = services.trusted(config)
    body = f"""[Unit]
Description=Verifica password iniziale OUF
ConditionPathExists={host.work}/scadenza.json
[Service]
ExecStart=/usr/bin/python3 -I -B {script} {config} verifica
Restart=on-failure
RestartSec=10
UMask=0077
[Install]
WantedBy=multi-user.target
"""
    foundation.put(Path("/etc/systemd/system")/unit, body.encode())
    services.run("systemctl","daemon-reload")
    services.run("systemctl","enable","--now",unit)


def passwords(session, path):
    return [c for c in session.admin(path+"/credentials").json() if c["type"] == "password"]


def verify_password(host, session, path):
    deadline = host.work/"scadenza.json"
    secret = host.work/"password-iniziale"
    if not deadline.exists():
        if (host.work/"cambio.json").exists():
            return True
        print("Nessuna password iniziale in corso")
        return False
    state = json.loads(deadline.read_bytes())
    require(state["path"] == path and state["installation"] == host.plan,
            "Verificare installazione e destinatario della password iniziale")
    expired = time.time() >= state["expires"]
    if expired:
        secret.unlink(missing_ok=True)
    credentials = passwords(session,path)
    actions = session.admin(path).json().get("requiredActions",[])
    if "UPDATE_PASSWORD" not in actions and credentials:
        save(host.work/"cambio.json",dict(path=path))
        secret.unlink(missing_ok=True)
        deadline.unlink()
        return True
    if expired:
        if credentials:
            credential, = credentials
            session.admin(path+"/credentials/"+uuid(credential["id"]),"DELETE")
        deadline.unlink()
        print("Password iniziale scaduta. Ripetere persona con --senza-posta")
        return False
    return None


def temporary(host, session, path, config):
    require(host.c["iamKind"] == "keycloak-ouf" and not (host.work/"invito.json").exists(),
            "Password iniziale riservata a IAM locale senza invito")
    deadline = host.work/"scadenza.json"
    secret = host.work/"password-iniziale"
    if deadline.exists():
        if verify_password(host,session,path):
            return
        if deadline.exists() and passwords(session,path):
            print("Cambiare la password iniziale tramite il login del bootstrap. File privato",secret)
            raise TimeoutError
    if (host.work/"cambio.json").exists():
        return
    realm = session.admin("").json()
    require(not realm.get("smtpServer") and not realm.get("verifyEmail")
            and not realm.get("adminEventsDetailsEnabled"),
            "Verificare SMTP, verifica email obbligatoria e registrazione dettagli IAM")
    require(not passwords(session,path), "Credenziale già presente, verificare IAM")
    actions = session.admin(path).json()["requiredActions"]
    require(set(actions) in ({"VERIFY_EMAIL","UPDATE_PASSWORD"},{"UPDATE_PASSWORD"}),
            "Verificare le azioni obbligatorie IAM")
    if "VERIFY_EMAIL" in actions:
        session.admin(path,"PUT",json=dict(requiredActions=["UPDATE_PASSWORD"]))
    if not deadline.exists():
        save(deadline,dict(path=path,expires=int(time.time())+900,installation=host.plan))
    watch_password(host,config)
    # A retry after an ambiguous PUT must use exactly the same value.
    value = ""
    if secret.exists():
        checked_file(secret,mode=0o600)
        value = secret.read_text(encoding="ascii")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{43}aA1!",value):
            secret.unlink()  # interrupted before fsync and before the PUT
            value = ""
    if not value:
        value = secrets.token_urlsafe(32)+"aA1!"
        with os.fdopen(os.open(secret,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as stream:
            stream.write(value.encode())
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            seed.sync_directory(host.work)
    if time.time() >= json.loads(deadline.read_bytes())["expires"]:
        raise TimeoutError
    session.admin(path+"/reset-password","PUT",json=dict(type="password",temporary=True,value=value))
    print("Cambiare la password iniziale tramite il login del bootstrap. File privato",secret)
    raise TimeoutError


def invite(host, session, path, actual, smtp, *, email_only=False):
    if actual["emailVerified"] and not actual.get("requiredActions") and any(
            c["type"] == "password" for c in session.admin(path+"/credentials").json()):
        return
    marker = host.work/("verifica-email.json" if email_only else "invito.json")
    if not marker.exists():
        realm = session.admin("").json()
        if not realm.get("smtpServer"):
            require(smtp and host.c["iamKind"] == "keycloak-ouf", "Configurare SMTP in IAM o fornire --smtp")
            config = services.private(smtp)
            require(config.get("host") and config.get("from") and
                    (config.get("ssl") == "true" or config.get("starttls") == "true"),
                    "Verificare mittente e TLS del relay SMTP")
            session.admin("", "PUT", json=dict(smtpServer=config))
            if not session.admin("").json().get("smtpServer"):
                raise TimeoutError
        # The mail API has no idempotency key. Retain the intent even on lost reply.
        save(marker, dict(path=path))
        actions = ["VERIFY_EMAIL"] if email_only else ["VERIFY_EMAIL","UPDATE_PASSWORD"]
        session.admin(path+"/execute-actions-email","PUT",json=actions)
    if email_only:
        print("Aprire il messaggio IAM per verificare l'indirizzo di posta")
        raise TimeoutError
    print("Attesa persona. Aprire il messaggio IAM nel browser amministrativo e impostare la password."
          " Se manca, verificare la consegna e richiedere un nuovo invito al gestore IAM.")
    raise TimeoutError


class Identity(Session):
    def __init__(self, host, token):
        super().__init__(host.root, host.site, admin=host.cfg["iam"]["admin"])
        self.external = host.c["iamKind"] == "existing-iam"
        if self.external:
            require(token, "IAM esterno, fornire il file privato --iam-token del gestore")
            self.auth = {"Authorization":"Bearer "+services.private(token)["access_token"]}
            self.expiry = float("inf")

    def send(self, url, method="GET", **kwargs):
        if self.external and url.startswith(self.iam+"/"):
            kwargs["verify"] = self.site["access"]["certificates"]["iam"]["chain"]
        response = super().send(url, method, **kwargs)
        require(not response.is_redirect, "Reindirizzamento inatteso, verificare destinazione HTTPS")
        return response

    def project(self, plan):
        require((self.public,self.issuer,self.clients) == (plan["publicOrigin"],plan["issuer"],plan["clients"]),
                "Verificare emittente e client con la distinta")
        return iam_read.project(plan, lambda path, fields, query=None:
                                self.admin(path+("?"+query if query else "")).json())


def client_path(session, role):
    row, = session.admin("clients?clientId="+quote(session.clients[role],safe="")).json()
    require(row["clientId"] == session.clients[role], "Client IAM diverso")
    return "clients/"+uuid(row["id"])


@contextmanager
def callback(host, session, role, original, port, *, cleanup=False):
    """Only allow an exact loopback callback during a local PKCE login."""
    path = client_path(session, role)
    redirect = f"http://localhost:{port}/ritorno"
    mark = host.work/("ritorno-"+role+".json")
    save(mark, dict(client=path, original=original, redirect=redirect))

    def read():
        doc = session.admin(path).json()
        require(doc["clientId"] == session.clients[role] and doc["enabled"] and doc["standardFlowEnabled"]
                and not doc["publicClient"] and not doc["directAccessGrantsEnabled"]
                and doc["attributes"]["pkce.code.challenge.method"] == "S256"
                and set(doc["redirectUris"]) in ({original}, {original,redirect}),
                "Verificare callback e PKCE del client riservato")
        return doc

    def change(add):
        doc = read()
        if (redirect in doc["redirectUris"]) != add:
            doc["redirectUris"] = [original,redirect] if add else [original]
            doc.pop("secret", None)
            doc.pop("registrationAccessToken", None)
            session.admin(path, "PUT", json=doc)
            if (redirect in read()["redirectUris"]) != add:
                raise TimeoutError

    try:
        if not cleanup:
            change(True)
        yield redirect
    finally:
        change(False)
        mark.unlink()
        if os.name == "posix":
            seed.sync_directory(host.work)


def reconcile_callbacks(host, session):
    for role in ("ths","human"):
        mark = host.work/("ritorno-"+role+".json")
        if mark.exists():
            data = services.private(str(mark))
            original = (session.public+"/login/oauth2/code/ouf-ths" if role == "ths"
                        else host.cfg["iam"]["callback"])
            with callback(host,session,role,original,urlsplit(data["redirect"]).port,cleanup=True):
                pass

class Listener(HTTPServer):
    def handle_error(self, *args):
        pass

    def get_request(self):
        conn, peer = super().get_request()
        conn.settimeout(5)
        return conn, peer


def login(host, session, role, scopes, port):
    state = secrets.token_hex(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    base = session.issuer+"/protocol/openid-connect/"
    original = host.cfg["iam"]["callback"] if role == "human" else session.public+"/login/oauth2/code/ouf-ths"
    ident = session.clients[role]
    codes = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.headers.get("Host") != f"localhost:{port}":
                return self.send_error(400)
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", url)
            else:
                reply = urlsplit(self.path)
                query = parse_qs(reply.query)
                if (reply.path != "/ritorno" or query.get("state") != [state]
                        or len(query.get("code", [])) != 1 or "error" in query):
                    return self.send_error(400)
                codes.append(query["code"][0])
                self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()

    loopback = socket.gethostbyname("localhost")
    require(ipaddress.ip_address(loopback).is_loopback, "Correggere la risoluzione di localhost")
    with Listener((loopback, port), Handler) as listener, callback(host,session,role,original,port) as redirect:
        listener.timeout = 2
        url = base+"auth?"+urlencode(dict(client_id=ident, redirect_uri=redirect, response_type="code",
            state=state, scope=" ".join(["openid",*scopes]), code_challenge_method="S256", code_challenge=challenge))
        print(f"Accesso IAM nel browser del tunnel su http://localhost:{port}/", flush=True)
        end = time.monotonic()+300
        while not codes:
            if time.monotonic() > end:
                raise TimeoutError
            listener.handle_request()
        secret = session.read(role)
        token = session.send(base+"token","POST",data=dict(grant_type="authorization_code",
            client_id=ident,client_secret=secret,code=codes[0],code_verifier=verifier,redirect_uri=redirect)).json()
        result = session.send(base+"token/introspect","POST",data=dict(client_id=ident,
                             client_secret=secret,token=token["access_token"])).json()
        require(result.get("active") is True and result["sub"] == services.private(str(host.work/"identita.json"))["id"]
                and result["iss"] == session.issuer and result["client_id"] == ident
                and set(result["scope"].split())-{"openid"} == set(scopes),
                "Controllare persona, client e ambiti concessi da IAM")
        return token["access_token"]


def bootstrap(host, plan, action, pin, send):
    op = action["action"]
    require(op in ("REGISTER","CREATE_DRAFT","HUMAN_PUBLISH"), "Azione iniziale non prevista")
    if op == "HUMAN_PUBLISH":
        vote(host,"pubblica",dict(bundle=plan["bundle"], action=action),pin)
    for body in action.get("bodies",[action.get("body")]):
        send(action["path"], body, action.get("headers",{}))


def retire(session, op, person):
    client = client_path(session, step.BOOT_CLIENT)
    if op == "REMOVE_TEMPORARY_SCOPE":
        url = client+"/optional-client-scopes"
        target, = [s for s in session.admin(url).json() if s["name"] == step.BOOT]
        session.admin(url+"/"+uuid(target["id"]), "DELETE")
    else:
        for row in session.admin(client+"/user-sessions").json():
            require(row["userId"] == person["id"], "Chiudere le altre sessioni THS prima di procedere")
            session.admin("sessions/"+uuid(row["id"]), "DELETE")


def authorize(host, batch, plan, session, args, final):
    stage = "active" if final else "bootstrap"
    approval = host.work/("human-"+stage+".sha256")
    pin = digest(dict(stage=stage,installation=host.plan,authorization=plan))
    if approval.exists():
        require(checked_file(approval,mode=0o600) and approval.read_text().strip() == pin,
                "Verificare la ricevuta della fase già completata")
        print("Fase già verificata", stage)
        return
    person = services.private(str(host.work/"identita.json"))
    require("amministratore" in person["roles"], "Assegnare il ruolo amministratore prima della pubblicazione")
    tokens = {}

    def bearer(scopes):
        key = tuple(scopes)
        if key not in tokens:
            tokens[key] = login(host, session, "ths", scopes, args.porta)
        return {"Authorization":"Bearer "+tokens[key]}

    def post(path, body, headers):
        session.send(session.public+path,"POST",json=body,headers=bearer([step.BOOT,step.ADMIN]) | headers)

    def request(action):
        return step.administrative(action, session.public, bearer, session.send)

    def snapshot():
        return ontopia_check.query("onboarding",batch["receipts"]["onboarding"],
                                   (HERE/"permessi.sql").read_text(encoding="utf-8"))

    with step.wait_budget(host.work/"authorization.wait"), lettura.service(
            host.root, batch, "onboarding", "onboarding"):
        for _ in range(2*plan["confirmations"]+9):
            iam = session.project(plan)
            if final:
                verified = host.work/"bootstrap-session.verified"
                require(verified.read_bytes() == digest([host.plan,plan]).encode() and not iam["bootstrap"],
                        "Riprendere l'installazione e verificare la chiusura del bootstrap")
                # Keep the live observation intact. Later logins do not undo a verified closure.
                action = step.advance(plan,snapshot,dict(iam, bootstrapSessionClosed=True),
                                      request,prepare_after=args.sostituisce)
            else:
                action = step.next_action(plan,snapshot(),iam)
            op = action["action"]
            if not final and op in ("REGISTER","CREATE_DRAFT","HUMAN_PUBLISH"):
                bootstrap(host, plan, action, args.conferma, post)
            elif not final and op in ("REMOVE_TEMPORARY_SCOPE","CLOSE_BOOTSTRAP_SESSION"):
                retire(session,op,person)
            elif (not final and op == "PREPARE") or (final and op == "ALIGNED"):
                if final:
                    save(host.work/"attiva.json",dict(installation=host.plan, result=action,
                         proposal=snapshot()["proposals"][-1]))
                else:
                    require((host.work/"pubblica.decision.json").exists(), "Riconciliare la decisione di pubblicazione")
                foundation.put(approval,(pin+"\n").encode())
                print("Verificata fase",stage,"Riprendere l'installazione")
                return
            elif op == "HUMAN_THS":
                save(host.work/("scheda-"+digest(action)+".json"),action)
                print("Aprire",action["approvalPath"],"e verificare le undici voci, revisione",
                      action["revision"],"impronta",action["proposedHash"],"prima di confermare in THS")
                raise TimeoutError
            elif op in ("NEW_PREPARATION_REQUIRED","CHANGES_REQUESTED"):
                save(host.work/("revisione-"+digest(action)+".json"),action)
                raise ReviewRequired(REVIEW_REQUIRED)
            else:
                raise Stop("Stato incompatibile, verificare la fase di pubblicazione")
        raise TimeoutError


class Chat(Access):
    def __init__(self, session):
        self.public = self
        self.session = session

    def patience(self, fn, *args):
        return fn(*args)

    def call(self, method, path, headers, body):
        response = self.session.send(self.session.public+path,method,headers=headers,data=body)
        return SimpleNamespace(status=response.status_code, body=response.content)


def read_chat(client, token, tool, arguments):
    row, = [item for item in client.list_tools(token) if item["name"] == tool]
    require(row.get("annotations",{}).get("readOnlyHint") is True, "Scegliere uno strumento di lettura")
    status, result = client.rpc(token,"tools/call",name=tool,arguments=arguments)
    require(status == 200 and not result.get("isError") and (result.get("content") or result.get("structuredContent")),
            "Lettura MCP negata o vuota, verificare ruolo e argomenti")


def chat(host, plan, session, args):
    metadata = session.send(session.public+"/.well-known/oauth-protected-resource").json()
    scopes = host.site["access"]["humanScopes"]
    access.same_scopes(scopes, plan["scopes"]["human"], "Politica e chatbot")
    require(metadata == json.loads(access.oauth(session.issuer,session.public,scopes)[access.META]),
            "Metadati diversi, verificare Gateway e ambiti chatbot")
    doc = dict(url=metadata["resource"],issuer=session.issuer,client_id=session.clients["human"],
               client_secret=session.read("human"),redirect_uri=host.cfg["iam"]["callback"],
               scope=" ".join(["openid",*scopes]),response_type="code",code_challenge_method="S256")
    save(host.work/"connettore.json",doc)
    token = login(host,session,"human",scopes,args.porta)
    read_chat(Chat(session),token,args.strumento,services.private(args.argomenti) if args.argomenti else {})
    save(host.work/"chatbot.verificato.json",dict(installation=host.plan, tool=args.strumento))
    print("Configurazione privata in connettore.json. Elenco e lettura MCP riusciti")

def graph(host, args):
    path = host.live/"d213.json"
    batch = services.private(str(path))
    require(digest(batch) == host.state["done"].get("apertura"), "Riconciliare la distinta di apertura")
    names = {role:role for role in ("semantic","udp","ingestion")}
    with lettura.services(host.root,batch,names):
        count = ontopia_check.verify(SimpleNamespace(batch=path,source=args.source,bundle=args.bundle,**names))
    print("Doppia lettura confermata, artefatti per consumatore",count)


def first_person(host, session, plan, args):
    person = services.private(args.file)
    record = user(plan,person)
    local = host.c["iamKind"] == "keycloak-ouf"
    changed = (host.work/"cambio.json").exists()
    pending = (host.work/"scadenza.json").exists()
    command = shlex.join(["python3","-I","-B",str(HERE/"ingresso.py"),args.servizi,"persona",args.file])
    if args.senza_posta:
        require(local, "Per IAM esterno configurare la posta con il gestore")
        if not changed and not pending:
            require(not session.admin("").json().get("smtpServer"), "Posta configurata, usare "+command)
    elif local and not changed and (pending or (not args.smtp and not session.admin("").json().get("smtpServer"))):
        raise Check("Per il primo accesso senza posta eseguire "+command+" --senza-posta")
    vote(host,"persona",dict(record=record,roles={k:plan["roles"][k] for k in person["roles"]}),args.conferma)
    if changed:
        # A later email verification must never restore revoked roles.
        path = "users/"+uuid(services.private(str(host.work/"identita.json"))["id"])
        actual = session.admin(path).json()
        require(actual["username"] == record["username"] and actual["email"] == record["email"]
                and actual["enabled"] and passwords(session,path) and not actual.get("requiredActions"),
                "Verificare la persona e la credenziale IAM")
    else:
        path, actual = enrol(host,session,plan,person)
    if args.senza_posta:
        temporary(host,session,path,args.servizi)
    if (host.work/"cambio.json").exists():
        if not actual["emailVerified"]:
            if args.senza_posta or not (args.smtp or session.admin("").json().get("smtpServer")):
                print("Indirizzo non verificato. Quando la posta sarà disponibile eseguire",command)
            else:
                invite(host,session,path,actual,args.smtp,email_only=True)
    else:
        invite(host,session,path,actual,args.smtp)
    print("Credenziale verificata")


def operate(host, args):
    if args.phase == "verifica":
        require(not host.errors and host.c["iamKind"] == "keycloak-ouf", "Verificare IAM locale")
        services.m.private_directory(host.work)
        path = "users/"+uuid(services.private(str(host.work/"identita.json"))["id"])
        result = verify_password(host,Identity(host,None),path)
        if result is None:
            print("Cambio password in attesa")
            raise TimeoutError
        if result:
            print("Cambio password verificato")
        return
    require(not host.errors and services.journal_state(host)["done"], "Ripristinare configurazione e giornale A5")
    host.bindings()
    host.code_root()
    require(services.m.verify_root(host.c, host.ca, host.root, host.owner) == host.machine_done["materiali"],
            "Verificare i materiali della generazione")
    if args.phase == "grafo":
        return graph(host,args)
    batch = services.private(str(host.created/"d213.json"))
    path = host.created/"authorization.json"
    require(digest(batch) == host.state["done"].get("banche")
            and checked_file(path,mode=0o600) == batch["access"]["files"][path.name],
            "Riconciliare la distinta e le autorizzazioni della generazione")
    plan = services.private(str(path))
    session = Identity(host,args.iam_token)
    reconcile_callbacks(host,session)
    require(1024 <= args.porta <= 65535, "Indicare una porta locale non privilegiata")
    if args.phase == "chatbot":
        require("apertura" in host.state["done"], "Completare prima l'apertura del Gateway")
        return chat(host,plan,session,args)
    if "moduli" in host.state["done"]:
        if args.phase == "persona" and (host.work/"cambio.json").exists():
            return first_person(host,session,plan,args)
        print("Fase iniziale conclusa, accesso di bootstrap ritirato")
        return
    if host.state["pending"] != "moduli":
        print("Attendere la fase moduli dell'installatore")
        raise TimeoutError
    if not (host.work/"ingresso.json").exists():
        print("Ingresso in attesa. Riprendere l'installatore dopo Gateway AVVIO")
        raise TimeoutError
    prepare(host)
    if args.phase == "persona":
        return first_person(host,session,plan,args)
    steps = window.window(batch,services.A2/"state",routes=host.inputs["routes"])["steps"]
    final = args.phase == "attiva"
    if not steps[4]["done"] or final and not all(row["done"] for row in steps
            if row["workflow"] == "module-install.yml" and row["step"] != "mcp"):
        print("Attendere le ricevute Gateway e moduli prima della pubblicazione")
        raise TimeoutError
    authorize(host,batch,plan,session,args,final)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("servizi")
    commands = cli.add_subparsers(dest="phase",required=True)
    commands.add_parser("verifica")
    for name in ("persona","bootstrap","attiva","chatbot","grafo"):
        cmd = commands.add_parser(name)
        if name != "grafo":
            cmd.add_argument("--iam-token")
            cmd.add_argument("--porta",type=int,default=8765)
        if name in ("persona","bootstrap"):
            cmd.add_argument("--conferma")
        if name == "persona":
            cmd.add_argument("file")
            delivery = cmd.add_mutually_exclusive_group()
            delivery.add_argument("--smtp")
            delivery.add_argument("--senza-posta",action="store_true")
        elif name == "attiva":
            cmd.add_argument("--sostituisce")
        elif name == "chatbot":
            cmd.add_argument("--strumento",required=True)
            cmd.add_argument("--argomenti")
        elif name == "grafo":
            cmd.add_argument("--source",required=True)
            cmd.add_argument("--bundle",required=True)
    args = cli.parse_args(argv)
    try:
        require(sys.platform == "linux" and sys.flags.isolated and os.geteuid() == 0,
                "Usare root e Python isolato sul server")
        import fcntl
        os.umask(0o077)
        def interrupt(signum, frame):
            raise KeyboardInterrupt
        for signum in (signal.SIGTERM,signal.SIGHUP):
            signal.signal(signum,interrupt)
        fd = os.open(services.m.STATE.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            # Bootstrap may hold the installation lock throughout a browser login.
            if args.phase != "verifica":
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            cfg = services.private(args.servizi)
            require(not services.parameters(cfg),"Verificare il profilo dei servizi")
            host = services.Host(cfg)
            if args.phase in ("persona","verifica"):
                guard = os.open(host.work,os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    operate(host,args)
                finally:
                    os.close(guard)
            else:
                operate(host,args)
        finally:
            os.close(fd)
        return 0
    except (TimeoutError,ConnectionError,BlockingIOError,socket.gaierror,subprocess.TimeoutExpired,KeyboardInterrupt):
        print(diagnostics.notice("A5_WAIT",args.phase,"ingresso.py",
              "verificare disponibilità, tunnel e richiesta pendente, poi ripetere"),file=sys.stderr)
        return 75
    except ReviewRequired:
        print(diagnostics.notice("A5_THS_REVIEW",args.phase,"revisione-*.json",REVIEW_REQUIRED),file=sys.stderr)
        return 2
    except Exception as exc:
        # Never echo HTTP, libpq, JSON or OAuth exceptions.
        tip = {"verifica":"controllare la password temporanea in IAM",
               "persona":"controllare anagrafica, ruoli e relay IAM",
               "bootstrap":"controllare client THS, bozza e decisione",
               "attiva":"controllare la scheda THS e la versione attiva",
               "chatbot":"controllare callback, ambiti e lettura richiesta",
               "grafo":"controllare ricevute del lotto, lettori e accesso TLS"}
        if isinstance(exc, Check):
            print(args.phase, exc, file=sys.stderr)
        print(diagnostics.notice("A5_ACCESS",args.phase,"ingresso.py",tip[args.phase]),file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
