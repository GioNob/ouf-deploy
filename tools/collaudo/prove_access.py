"""Roles, actors, tenants and tokens, through the public ingress only."""
import base64
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Callable, NamedTuple
from uuid import uuid4

from tools.site_profile import access
from tools.site_profile.authorization import ADMIN
from . import gateway, samples
from .prove_network import reach
from .readers import decode
from .report import Drift, OK, UNKNOWN, expect
from .wire import ADMITTED, REFUSED, UNCLEAR, ResumeLater, entitled, outsider, twin

PROTOCOL = "2026-07-28"
READING = ("READ", "SEARCH")
NOBODY, FOREIGN = "senza-ruolo", "altro-ente"
SKEW = 150
FAMILIES = {
    "semantica": ("semantic.search", "semantic.get"),
    "discovery": ("semantic.discovery.status", "semantic.discovery.candidates"),
    "file": ("source.file.upload.status", "source.file.preview"),
    "analisi": ("source.analysis.read",),
    "onboarding": ("source.onboarding.read", "source.onboarding.revision.read"),
    "stato": ("ouf.system.status", "ouf.operations.summary"),
    "incidenti": ("ouf.operations.incidents", "ouf.operations.explain"),
    "storico": ("ouf.ingestion.history", "ouf.ingestion.status"),
    "ricerca urbana": ("urban.object.search", "urban.object.related_search"),
    "acquisizioni": ("ouf.ingestion.acquisition.read", "urban.acquisition.read"),
    "permessi": ("authorization.permissions.read", "authorization.proposal.read"),
    "dubbi": ("source.values.doubts.read",),
}


class Probe(NamedTuple):
    way: str
    client: str
    scopes: frozenset
    ask: Callable  # token or None -> HTTP status, None when the outcome cannot be attributed


def refusal(result):
    """The decision returned by MCP. Only its own admission counts, not the owner's later answer."""
    rows = [result.get("structuredContent")]
    for item in result.get("content", []):
        try:
            rows.append(json.loads(item.get("text", "")))
        except ValueError:
            pass
    rows = [row for row in rows if isinstance(row, dict)]
    for row in rows:
        if row.get("authorizationPhase") == "MCP_PRE_ADMISSION":
            return 403, row
    for row in rows:
        step = row.get("next")
        if row.get("retryable") is True or isinstance(step, dict) and (
                step.get("action") == "POLL" or
                step.get("action") == "BLOCKED" and step.get("reasonCode") == "WAIT_BACKGROUND"):
            # A question repeated within the minute is refused with the seconds to wait, not with a 429.
            later = ResumeLater(*([row["code"]] if isinstance(row.get("code"), str) else []))
            later.retry_after = row.get("retryAfterSeconds")
            raise later
    if any("authorizationPhase" in row or row.get("code") == "INVALID_TOOL_ARGUMENTS" for row in rows):
        return None, {}
    return 200, {}


def chat_tools(src):
    """MCP shows a client only the tools its scopes can reach. Those reserved to the pages stay out of the chat."""
    return {name: row for name, row in src.document("strumenti.json").items() if row.get("client", "human") == "human"}


def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def altered(token):
    head, body, signature = token.split(".")
    middle = len(signature)//2
    other = "A" if signature[middle] != "A" else "B"
    return ".".join((head, body, signature[:middle]+other+signature[middle+1:]))


@contextmanager
def stranger():
    """Signs with a key that exists only inside this block. The issuer's key is never read."""
    with tempfile.TemporaryDirectory() as folder:
        key = Path(folder)/"prova.key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(key)], check=True, capture_output=True, timeout=60)

        def sign(header, claims):
            text = encoded(json.dumps(header).encode())+"."+encoded(json.dumps(claims).encode())
            signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key)], input=text.encode(),
                                       check=True, capture_output=True, timeout=10).stdout
            return text+"."+encoded(signature)
        yield sign


class Access:
    def __init__(self, src, report, patience):
        self.src, self.report, self.patience = src, report, patience
        self.plan = src.document("authorization.json")
        self.public = src.ingress("public")
        self.routes = [r for r in gateway.declared(src.document("gateway.json"), src.site) if r.human]
        self.people = src.people(self.plan, patience)
        self.declared = None
        roles = self.plan["roles"]
        self.refs = sorted(set(roles.values()))
        self.names = {ref: "/".join(sorted(k for k, v in roles.items() if v == ref)) for ref in self.refs}
        self.users, self.tools, self.canaries, self.session = {}, None, {}, None
        self.capabilities = {c["capabilityId"]: c for c in self.plan["bundle"]["capabilities"]
                             if "HUMAN" in c["allowedActors"]}
        card, = self.plan["proposals"]
        self.holders = {cap: set() for cap in self.capabilities}
        for grant in self.plan["bundle"]["grants"]+card["members"]:
            ref = grant.get("constraints", {}).get("externalRoleRef")
            if ref and grant["capabilityId"] in self.holders and grant["tenantId"] == self.plan["tenant"]:
                self.holders[grant["capabilityId"]].add(ref)
        # Held through the protected designation, not through a grant.
        if ADMIN in self.holders:
            self.holders[ADMIN].add(roles["amministratore"])

    @contextmanager
    def open(self):
        with stranger() as self.foreign, self.people.temporary(self.report):
            for i, ref in enumerate(self.refs, 1):
                self.users[ref] = self.people.create(str(i), [ref], self.plan["tenant"])
            self.users[NOBODY] = self.people.create(NOBODY, [], self.plan["tenant"])
            self.users[FOREIGN] = self.people.create(FOREIGN, self.refs, "ouf-collaudo-altro-ente")
            yield self

    def scopes(self, client, reading=False):
        """What each session asks. The same set for every user, so only role, tenant or actor can differ."""
        offered = set(self.plan["scopes"].get(client, []))
        if reading and client == "human":
            if self.declared is None:
                reply = self.patience(self.public.call, "GET", "/.well-known/oauth-protected-resource")
                expect(reply.status == 200, "Metadati MCP indisponibili")
                metadata = json.loads(reply.body)
                expected = access.oauth(self.people.issuer, self.people.public,
                                        access.published(self.src.document("gateway.json")["resources"]))
                expect(metadata == json.loads(expected[access.META]), "Metadati MCP diversi dal Gateway")
                scopes = frozenset(metadata["scopes_supported"])
                expect(scopes == offered, "Scope di Keycloak diversi dagli strumenti pubblicati")
                self.declared = scopes
            return self.declared
        return frozenset({s for r in self.routes for s in r.scopes} & offered)

    def connector_token(self, role):
        scopes = self.scopes("human", reading=True)
        token = self.people.token(self.users[role], "human", scopes)
        _, claims = self.parts(token)
        expect(set(claims.get("scope", "").split()) - {"openid"} == scopes,
               "Il token della chat non contiene esattamente gli scope pubblicati")
        return token

    def connector(self):
        """Use the installed tool census, independent of the denial returned by MCP."""
        self.scopes("human", reading=True)  # Reads the declared scopes used below.
        private = "codelist.doubt.decide"
        expect(private in self.plan["scopes"]["ths"], "Scope della pagina dei dubbi assente")
        with self.report.reading(1, "scope THS richiesto dal chatbot"):
            self.patience(lambda: self.people.authorize([*sorted(self.declared), private],
                          self.users[NOBODY], reject=True))
            self.report.add(1, "scope THS richiesto dal chatbot", OK)
        census = chat_tools(self.src)
        listed = self.list_tools(self.connector_token(NOBODY))
        rows = {r["name"]: r for r in listed}
        expect(len(listed) == len(rows) and rows.keys() == census.keys(), "Inventario MCP diverso da quello pubblicato")
        for family, names in FAMILIES.items():
            present = [name for name in names if name in census]
            if not present:
                continue
            with self.report.reading(1, "chatbot "+family):
                for name in present:
                    row, expected = rows[name], census[name]
                    if not self.reads(row, expected):
                        continue
                    given = samples.instance(row["inputSchema"])
                    if given and given.get("view") == "NOTICE":
                        # A courtesy read answers everybody "nothing to say". Only the full one shows the permission.
                        given = dict(given, view="SUMMARY")
                    if given is None:
                        continue
                    permission = expected["permission"]
                    holder = expected["roles"][0]
                    params = dict(name=name, arguments=given)
                    token = self.connector_token(holder)
                    status, result = self.patience(lambda: self.rpc(token, "tools/call", **params))
                    outcome = refusal(result)[0] if status == 200 else status
                    expect(outcome not in (401, 403), "Lettura MCP negata al ruolo previsto")
                    if outcome != 200 or result.get("isError") or not (result.get("content") or
                                                                     "structuredContent" in result):
                        continue
                    status, denial = self.patience(self.invoke, self.connector_token(NOBODY), name, given)
                    self.report.compare(1, "chatbot "+family+" "+name+" richiede "+permission,
                        status == 403 and denial.get("requiredCapability") in (permission, expected.get("capability"))
                        and denial.get("reasonCode") == "NO_APPLICABLE_GRANT",
                        "Manca il rifiuto MCP con il permesso richiesto")
                    break
                else:
                    self.report.add(1, "chatbot "+family, UNKNOWN, "nessuna lettura riuscita con dati sintetici")

    def reads(self, row, expected):
        """MCP says so, or its permission does: an answer alone never proves that a tool changes nothing."""
        hint = row.get("annotations", {}).get("readOnlyHint")
        return hint is True or hint is None and (
            self.capabilities.get(expected["permission"], {}).get("operation") in READING)

    def http(self, cap):
        """Declared routes for the capability, reads first."""
        rows = [r for r in self.routes if r.capability == cap or not r.capability
                and [c for c, d in self.capabilities.items() if [d["requiredScope"]] == r.scopes] == [cap]]
        reading = self.capabilities[cap]["operation"] in READING
        rows = [r for r in rows if r.harmless or reading]
        for route in sorted(rows, key=lambda r: not set(r.methods) & set(gateway.READS)):
            method = next((m for m in route.methods if m in gateway.READS), route.methods[0])
            path, message = route.path(), route.message(method)
            if path is None or message is None:
                continue

            def ask(token, method=method, path=path, message=message):
                headers = dict(message[0], **({"Authorization": "Bearer "+token} if token else {}))
                return self.patience(self.public.call, method, path, headers, message[1]).status
            for client in ("human", "ths"):
                scopes = self.scopes(client)
                if set(route.scopes) <= scopes:
                    yield Probe("Gateway", client, scopes, ask)

    def rpc(self, token, method, **params):
        meta = {"io.modelcontextprotocol/"+k: v for k, v in dict(protocolVersion=PROTOCOL, clientCapabilities={},
                clientInfo=dict(name="ouf-collaudo", version="1")).items()}
        body = dict(jsonrpc="2.0", id=str(uuid4()), method=method, params=dict(params, _meta=meta))
        headers = {"Content-Type": "application/json", "Mcp-Method": method, "Mcp-Protocol-Version": PROTOCOL,
                   "Accept": "application/json, text/event-stream"}
        if "name" in params:
            headers["Mcp-Name"] = params["name"]
        if token:
            headers["Authorization"] = "Bearer "+token
        reply = self.patience(self.public.call, "POST", "/mcp", headers, json.dumps(body).encode())
        if reply.status != 200:
            return reply.status, {}
        try:
            text = reply.body.decode()
            document = json.loads("".join(s[5:] for s in text.splitlines() if s.startswith("data:")) or text)
        except ValueError:
            raise Drift("risposta MCP non decodificabile") from None
        expect(isinstance(document, dict) and document.get("jsonrpc") == "2.0"
               and document.get("id") == body["id"] and ("result" in document) != ("error" in document),
               "risposta JSON-RPC incompatibile con la richiesta MCP")
        if "error" in document:
            return None, {}
        expect(isinstance(document["result"], dict), "risultato MCP non valido")
        return 200, document["result"]

    def list_tools(self, token):
        rows, seen, args = [], set(), {}
        while True:
            status, page = self.rpc(token, "tools/list", **args)
            expect(status == 200, "elenco degli strumenti respinto a una sessione valida, verificare MCP")
            rows += page["tools"]
            if not page.get("nextCursor"):
                return rows
            expect(page["nextCursor"] not in seen, "paginazione MCP ripetuta")
            seen.add(page["nextCursor"])
            args = dict(cursor=page["nextCursor"])

    def tool_map(self):
        """Only a refusal naming the required capability identifies a read."""
        tools = {}
        rows = self.list_tools(self.connector_token(NOBODY))
        if "nativeMode" in self.src.site.get("access", {}).get("control", {}):
            self.report.compare(1, "strumenti pubblicati e pagine",
                                sorted(row["name"] for row in rows) == sorted(chat_tools(self.src)),
                                "strumento assente, duplicato o senza censimento")
        for row in rows:
            given = samples.instance(row["inputSchema"]) if (
                row.get("annotations", {}).get("readOnlyHint") is True) else None
            if given is None:
                continue
            # Fifteen calls a minute: the census may outlive one token.
            status, denial = self.patience(self.invoke, self.connector_token(NOBODY), row["name"], given)
            if denial.get("requiredCapability"):
                tools.setdefault(denial["requiredCapability"], (row["name"], given))
        self.report.coverage.update(strumentiMCP=len(rows), strumentiProvati=len(tools))
        return tools

    tools_pending = False

    def tool(self, cap):
        if self.tools_pending:
            raise ResumeLater
        scopes = self.scopes("human", reading=True)
        if self.tools is None:
            try:
                self.tools = self.tool_map()
            except TimeoutError:
                # The matrix iterates over capabilities. Resume the census on a new run.
                self.tools_pending = True
                raise
        if cap in self.tools:
            name, given = self.tools[cap]
            yield Probe("MCP", "human", scopes, lambda token: self.patience(self.invoke, token, name, given)[0])

    def invoke(self, token, name, given):
        status, result = self.rpc(token, "tools/call", name=name, arguments=given)
        return refusal(result) if status == 200 else (status, {})

    def status(self, probe, user):
        return probe.ask(self.people.token(self.users[user], probe.client, probe.scopes))

    def choose(self, cap, holder):
        """The probe with the two answers already seen: MCP stops a person who repeats the same question."""
        kept = None
        for source in (self.http, self.tool):
            for probe in source(cap):
                found = probe, self.status(probe, NOBODY), self.status(probe, holder)
                nobody, own = outsider(found[1]), entitled(found[2])
                if nobody == ADMITTED or (nobody, own) == (REFUSED, ADMITTED):
                    return found
                if own == REFUSED:
                    kept = found
        return kept

    def matrix(self):
        report, cases = self.report, len(self.refs)+4
        report.coverage["combinazioniRuoli"] = len(self.capabilities)*cases
        for cap in sorted(self.capabilities):
            point, before = "capacità "+cap, len(report.rows)
            with report.reading(1, point):
                holders = sorted(self.holders[cap])
                if not holders:
                    report.add(1, point, UNKNOWN, "nessun ruolo dichiarato la possiede, manca la prova positiva", cases)
                    continue
                found = self.choose(cap, holders[0])
                if not found:
                    if self.capabilities[cap]["operation"] not in READING:
                        report.limit(1, point, "nessuna lettura pubblica la raggiunge, la prova positiva "
                                     "creerebbe dati", cases)
                    else:
                        report.add(1, point, UNKNOWN,
                                   "nessuna rotta o strumento di lettura isola questa autorizzazione", cases)
                    continue
                probe, denied, answer = found
                nobody, positive = outsider(denied), entitled(answer)
                for ref in self.refs:
                    label = f"{point} ruolo {self.names[ref]}"
                    if ref in holders:
                        twin(report, 1, label, nobody,
                             positive if ref == holders[0] else entitled(self.status(probe, ref)))
                    else:
                        twin(report, 1, label, outsider(self.status(probe, ref)), positive)
                twin(report, 1, point+" altro ente", outsider(self.status(probe, FOREIGN)), positive)
                twin(report, 1, point+" account di servizio", outsider(probe.ask(self.service(probe))), positive)
                twin(report, 1, point+" senza token", outsider(probe.ask(None)), positive)
                header, claims = self.parts(self.people.token(self.users[holders[0]], probe.client, probe.scopes))
                forged = outsider(probe.ask(self.foreign(header, claims)))
                twin(report, 1, point+" token di una chiave estranea", forged, positive)
                # A full answer is the best comparison for the tokens. After a 404 an accepted token looks unclear.
                known = self.canaries.get(probe.way)
                if cap != ADMIN and (nobody, positive) == (REFUSED, ADMITTED) and (not known or answer < 300 <= known[2]):
                    self.canaries[probe.way] = probe, holders[0], answer
            # An interrupted capability still accounts for the pairs it did not reach.
            missing = cases-sum(r["casi"] for r in report.rows[before:])
            if missing > 0:
                report.add(1, point, UNKNOWN, "combinazioni non raggiunte per l'esito precedente", missing)

    def service(self, probe):
        """The service with most of the requested scopes. IAM may refuse the rest before the Gateway."""
        offered = {role: set(self.plan["scopes"].get(role, [])) for role in self.plan["clients"]
                   if role not in ("human", "ths", "identity")}
        role = max(sorted(offered), key=lambda r: len(offered[r] & probe.scopes))
        token = self.people.workload(role, " ".join(sorted(offered[role] & probe.scopes)) or None)
        expect(token, "scope dichiarati non concessi al client di servizio, verificare IAM")
        return token

    def workloads(self):
        """The Gateway ties the token of a service to its own certificate. Reads only."""
        report, table = self.report, self.src.tls_table()
        rows, proved = table["rows"], set()
        for route in gateway.declared(self.src.document("gateway.json"), self.src.site):
            method = next((m for m in route.methods if m in gateway.READS), None)
            path = route.path()
            for caller in (route.caller or "").split("-or-"):
                if (not method or not path or caller in proved or not route.scopes or caller not in rows
                        or not set(route.scopes) <= set(self.plan["scopes"].get(caller, []))):
                    continue
                point = f"rotta {route.id} certificato di "+caller
                other = next(r for r in sorted(self.src.batch["modules"]) if r != caller)
                with report.reading(3, point):
                    token = self.people.workload(caller, " ".join(route.scopes))
                    expect(token, "scope dichiarati non concessi al client di servizio, verificare IAM")

                    def ask(owner):
                        call = reach(self.src, self.src.listener(table, "gateway", owner), route.host)
                        return self.patience(call, method, path, {"Authorization": "Bearer "+token}).status
                    crossed, own = ask(other), ask(caller)
                    # The owner can refuse an empty question, so a refusal here does not blame the certificate.
                    twin(report, 3, f"{point} usato da {other}", outsider(crossed),
                         ADMITTED if entitled(own) == ADMITTED else UNCLEAR)
                    if outsider(crossed) == REFUSED and entitled(own) == ADMITTED:
                        proved.add(caller)
        for caller in sorted({c for r in gateway.declared(self.src.document("gateway.json"), self.src.site)
                              for c in (r.caller or "").split("-or-") if c in rows}-proved):
            report.add(3, "legame token e certificato di "+caller, UNKNOWN,
                       "nessuna lettura di servizio distingue il certificato")

    @staticmethod
    def parts(token):
        header, claims = (json.loads(decode(part)) for part in token.split(".")[:2])
        return {k: header[k] for k in ("alg", "typ", "kid") if k in header}, claims

    def tokens(self):
        report = self.report
        report.limit(5, "emittente diverso con firma valida",
                   "richiederebbe la chiave privata dell'emittente, provato solo con una chiave estranea")
        for way in ("Gateway", "MCP"):
            if way in self.canaries:
                self.invalid(way, *self.canaries[way][:2])
            else:
                report.add(5, "token non validi su "+way, UNKNOWN, "nessuna lettura ammessa da usare come confronto")
        if not self.canaries:
            report.add(1, "revoca del permesso di prova", UNKNOWN, "manca una lettura autorizzata per ruolo")
            return
        probe, holder, _ = min(self.canaries.values(), key=lambda c: c[2])
        self.closing(probe, holder)

    def invalid(self, way, probe, holder):
        report, user = self.report, self.users[holder]

        def valid():
            return entitled(probe.ask(self.people.token(user, probe.client, probe.scopes)))
        token = self.people.token(user, probe.client, probe.scopes)
        header, claims = self.parts(token)
        now = int(time.time())
        cases = {"token mancante": None, "firma alterata": altered(token)}
        for name, change in {
                "chiave estranea": {},
                "chiave estranea, scaduto": dict(iat=now-7200, exp=now-3600),
                "chiave estranea, altro destinatario": dict(aud="ouf-collaudo"),
                "chiave estranea, altro emittente": dict(iss="https://iam.collaudo.invalid/realms/prova")}.items():
            cases[name] = self.foreign(header, dict(claims, **change))
        for name, value in cases.items():
            with report.reading(5, f"{name} su {way}"):
                twin(report, 5, f"{name} su {way}", outsider(probe.ask(value)), valid())
        name = "destinatario diverso, emesso da IAM, su "+way
        with report.reading(5, name):
            other = self.people.workload("identity")
            audience = self.parts(other)[1].get("aud", [])
            if self.plan["audience"] in ([audience] if isinstance(audience, str) else audience):
                report.add(5, name, UNKNOWN, "ogni client installato ha lo stesso destinatario")
            elif (status := probe.ask(other)) == 403:
                report.add(5, name, UNKNOWN, "respinto con 403, ma il token differisce anche per attore e scope")
            else:
                twin(report, 5, name, outsider(status), valid())

    def closing(self, probe, holder):
        report = self.report
        with report.reading(5, "ruolo revocato"):
            person = self.people.create("revoca", [holder], self.plan["tenant"])
            def read():
                return probe.ask(self.people.token(person, probe.client, probe.scopes))
            before = read()
            self.patience(self.people.revoke_role, person, holder)
            after = read()
            twin(report, 5, "ruolo revocato, nuovo accesso", outsider(after), entitled(before))
            # The same operation must still work for a second holder. A 401 alone proves nothing about grants.
            control = self.status(probe, holder)
            positive = ADMITTED if before == control and before is not None and 200 <= before < 300 else UNCLEAR
            twin(report, 1, "revoca del permesso di prova", UNCLEAR if after == 401 else outsider(after), positive,
                 accepted="accesso ancora consentito dopo la revoca del ruolo di prova")
        with report.reading(5, "uscita"):
            person = self.people.create("uscita", [holder], self.plan["tenant"])
            document = self.patience(self.people.document, person, probe.client, probe.scopes)
            renewed = self.patience(self.people.renew, probe.client, document)
            self.patience(self.people.logout, person)
            again = self.patience(self.people.renew, probe.client, renewed or document)
            twin(report, 5, "uscita, rinnovo della sessione", ADMITTED if again else REFUSED,
                 ADMITTED if renewed else REFUSED, accepted="sessione rinnovata dopo l'uscita, verificare IAM")
            self.session = probe, person, document["access_token"]

    def expiry(self, sleep=time.sleep):
        """The Gateway verifies tokens offline. After logout the access token ends with its declared lifetime."""
        point = "token dopo uscita e scadenza"
        if not self.session:
            self.report.add(5, point, UNKNOWN, "manca il token della sessione chiusa")
            return
        probe, person, token = self.session
        claims = self.parts(token)[1]
        self.report.coverage["durataTokenSecondi"] = claims["exp"]-claims["iat"]
        with self.report.reading(5, point):
            if claims["exp"]-time.time() > 1800:
                self.report.add(5, point, UNKNOWN, "durata oltre il tempo della prova")
                return
            while time.time() < claims["exp"]:
                sleep(min(15, max(0.1, claims["exp"]-time.time())))
            # A small clock tolerance is normal. It is measured and reported, never assumed.
            while (seen := outsider(probe.ask(token))) != REFUSED and time.time() < claims["exp"]+SKEW:
                sleep(10)
            self.report.coverage["tolleranzaScadenzaSecondi"] = int(time.time()-claims["exp"])
            fresh = entitled(probe.ask(self.people.token(person, probe.client, probe.scopes)))
            twin(self.report, 5, point, ADMITTED if seen != REFUSED else seen, fresh,
                 accepted="token accettato oltre la durata dichiarata, verificare Gateway e orologi")
