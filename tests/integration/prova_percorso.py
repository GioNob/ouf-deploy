"""D-213 synthetic owner. Only public Gateway routes, plus read-only receipt checks."""
import csv
import hashlib
import html
import io
import json
import os
import re
import subprocess
import tempfile
import time
from contextlib import ExitStack
from types import SimpleNamespace
from urllib.parse import unquote
from uuid import uuid4, UUID
from xml.etree import ElementTree

from prova_iam import Lab
from tools.row_model_profiles import load, require
from tools.site_profile import first_features, ontopia, ontopia_check

PICKER = "/trusted-human/managed-files/"
REVIEW = "/trusted-human/onboarding/"
DATA = "/trusted-human/published-data/"
OPEN = DATA+"api/open-data"
UPLOAD = "source.file.upload"
READ = "source.analysis.read"
DECIDE = "source.analysis.decide"
SEARCH = "urban.object.search"
WAIT = "ouf.wait"
TOOLS = {UPLOAD, UPLOAD+".status", "source.file.profile", "source.file.preview", "source.analysis.plan",
         READ, DECIDE, "source.onboarding.review.prepare", "source.onboarding.read", SEARCH, WAIT}
ADDRESS = ontopia.ONTO+"CLV/Address"
KEY, LABEL, CITY, DATE, PRIVATE, OMIT = HEADER = [
    "codice_lotto", "indirizzo", "comune", "data_inizio", "cap", "scarto_interno"]
PUBLIC = HEADER[1:4]
NOTE = "Questa annotazione di servizio va lasciata fuori."
INVALID = "31/02/2025"
# Explicit owner decision: never publish the lot-specific key, even if an identifier is offered.
PLAN = dict(fields={KEY:dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))},
            grain="Un indirizzo sintetico per riga", key=[KEY],
            reason="Codice locale assegnato dalla fonte. Le collisioni devono restare fuori.")
LIMIT = 1800


class Sample:
    header = HEADER
    mime = "text/csv"

    @property
    def filename(self):
        return self.name+".csv"

    def __init__(self):
        # ISTAT codes only. No person, street or municipality names.
        self.name = "prova-"+uuid4().hex
        cities = "001272 015146 032006 058091 037006 048017".split()
        self.rows = []
        for i in range(26):
            tag = self.name[6:]+f"{i:02}"
            self.rows.append(["k"+self.name+str(min(i,24)), "via"+tag, cities[i%6],
                              INVALID if not i else f"{i:02}/03/2025", "cap"+tag, "extra"+tag])
        stream = io.StringIO(newline="")
        csv.writer(stream).writerows([HEADER, *self.rows])
        self.raw = stream.getvalue().encode()
        self.digest = "sha256:"+hashlib.sha256(self.raw).hexdigest()
        self.table_digest = self.digest
        self.hidden = [OMIT, INVALID, "2025-02-31", *[r[1] for r in self.rows[-2:]],
                       *(r[i] for r in self.rows for i in (0,4,5))]

    def clean(self, text):
        decoded = html.unescape(unquote(text)).casefold()
        require(not re.search(r"\b"+PRIVATE+r"\b",decoded) and not any(value in decoded for value in self.hidden), "Valore riservato o scartato")

    def contents(self, rows):
        require(len(rows) == len(self.rows)-2, "Conteggio righe")
        lines = [json.dumps(row, ensure_ascii=False) for row in rows]
        for i, row in enumerate(self.rows[:-2]):
            found = [line for line in lines if row[1] in line]
            require(len(found) == 1 and (not i or f"2025-03-{i:02}" in found[0] or row[3] in found[0]),
                    "Indirizzo o data discordanti")


def feedback(obs, omitted=OMIT):
    data = obs.get("data") or {}
    entries = list(obs.get("reviewFeedback") or []) + list(data.get("reviewFeedback") or [])
    # ROW_MODEL projects reviewFeedback into paginated data.items.
    if data.get("status") == "CHANGES_REQUESTED":
        entries.extend(data.get("items") or [])
    return any(item.get("section") == "FIELD" and item.get("target") == omitted
               and item.get("note") == NOTE for item in entries)


def choose(step, previous):
    """Only complete offered templates. Never derive an operation from free text."""
    options = step.get("alternatives") or [step]
    calls = [o for o in options if o.get("tool") and isinstance(o.get("arguments"), dict)]
    decisions = [o for o in calls if o["tool"] == DECIDE]
    reason = step.get("reasonCode")

    def one(items):
        require(len(items) == 1, "Alternativa assente o ambigua")
        return items[0]

    if reason == "CSV_OTHER_WORDS":
        # Synonyms are based on headings only. Never feed a cell or the review note to search.
        synonyms = {LABEL:"indirizzo completo", CITY:"comune italiano", DATE:"data di inizio", PRIVATE:"codice postale"}
        for o in decisions:
            a = o["arguments"]
            changes = [dict(c, intent=synonyms[c["intent"]]) for c in a.get("decisions", [])
                       if c["action"] == "REFORMULATE" and c.get("intent") in synonyms]
            if changes:
                return dict(o, arguments=dict(a, decisions=changes))
    if reason == "TABLE_ROW_CLASS_REQUIRED":
        # The file describes addresses. Only this class was pinned in the closure.
        classes = [o for o in decisions if "rowClassChoice" in o["arguments"]]
        for o in classes:
            if o["arguments"]["rowClassChoice"].get("classRef") == ADDRESS:
                return o
        o = one([o for o in classes if o["arguments"]["rowClassChoice"]["action"] == "ABSTAIN"])
        a = o["arguments"]
        return dict(o, arguments=dict(a, rowClassChoice=dict(a["rowClassChoice"], reason="Address")))
    plans = [o for o in decisions if o["arguments"].get("rowAction") in
             ("PROPOSE", "PROPOSE_LOCAL", "CONTINUE_REVIEW")]
    if plans:
        # A repeated source code is still the key. MCP offers confirmation first.
        local = [o for o in plans if o["arguments"]["rowAction"] == "PROPOSE_LOCAL" or
                 o["arguments"].get("csvPlan", {}).get("fields", {}).get(KEY, {}).get("target", {}).get("role") == "LOCAL_KEY"]
        o = plans[0] if reason == "CSV_KEY_NOT_UNIQUE" else one(local or plans)
        a = o["arguments"]
        if a["rowAction"] == "CONTINUE_REVIEW":
            require(reason == "CSV_REVIEW_COLUMNS", "Riesame inatteso")
            return o
        if "csvPlan" in a:
            require(a["csvPlan"].get("key") == [KEY], "Chiave cambiata")
            return o
        require(previous or reason in ("CSV_PLAN_REQUIRED","CSV_OTHER_WORDS"), "Piano non richiesto")
        return dict(o, arguments=dict(a, csvPlan=previous or PLAN))
    # No new commands on a human handoff. Prefer the full current projection.
    if len(calls) > 1:
        reads = [o for o in calls if o["tool"] == READ and o["arguments"].get("view") == "TABLE_DRAFT"]
        if reads:
            return one(reads)
    return one(calls)


def selections(card, saved=None, header=HEADER):
    columns = card["meaningReview"]["columns"]
    require([c["title"] for c in columns] == header, "Intestazioni scheda")
    result = []
    for i, col in enumerate(columns):
        field = header[i]
        require(col["ordinal"] == i and col["use"] == ("KEY" if not i else "VALUE"), "Ruolo colonna")
        if saved and field != header[-1]:
            require(col.get("choice") == saved[i], "Scelta persa al riesame")
            result.append(dict(ordinal=i, **saved[i]))
            continue
        opened = field in PUBLIC
        choice = dict(open=opened, checked=bool(opened and (card.get("personalWarnings") or {}).get(field)))
        if field in (KEY, header[-1]):
            choice.update(action="KEEP" if not i else "EXCLUDE")
        else:
            # Follow the catalog's first compatible proposal. Check the effective leaf before approval.
            options = [opt for opt in col["options"] if (not opened or opt["openable"])
                       and (field != CITY or opt.get("vocabulary") == ontopia.CITIES)
                       and (field != DATE or opt["reader"] == "DATE_DMY_V1")
                       and (field != LABEL or opt["describesRecord"])]
            require(options, "Significato non offerto")
            choice.update(action="SELECT", optionId=options[0]["optionId"])
        result.append(dict(ordinal=i, **choice))
    return result


class Pilot:
    def __init__(self, root, site, refresh):
        self.started = self.last = time.monotonic()
        self.end = self.started + LIMIT
        self.refresh = lambda: refresh(root/"live")
        self.renew = 0
        self.keys = {}
        self.sample = Sample()
        self.chat, self.ths, self.anonymous = (Lab(root, site) for _ in range(3))
        self.base = self.chat.public
        self.batch = load(root/"live/d213.json")
        path = root/"live/authorization.json"
        require(ontopia.file_hash(path) == self.batch["access"]["files"]["authorization.json"], "Piano")
        plan = load(path)
        from tools.site_profile import access
        metadata = self.chat.send(self.base+"/.well-known/oauth-protected-resource").json()
        expected = access.oauth(self.chat.issuer, self.base, access.published(load(root/"live/gateway.json")["resources"]))
        require(metadata == json.loads(expected[access.META]), "Metadati MCP")
        self.scopes = metadata["scopes_supported"]
        access.same_scopes(self.scopes, plan["scopes"]["human"], "Scope CSV")
        self.upload_started = False
        self.asset = self.practice = self.analysis = self.saved = self.plan = self.receipt = None
        self.noted = self.approved = False

    def mark(self, stage):
        now = time.monotonic()
        print("Percorso", stage, round(now-self.last, 2), "s", flush=True)
        self.last = now

    def pause(self, delay):
        require(delay >= 0, "Intervallo attesa")
        if delay >= self.end-time.monotonic():
            raise TimeoutError("Tempo percorso esaurito")
        if delay:
            print("Attesa", str(int(delay))+"s", flush=True)
            started = time.monotonic_ns()
            time.sleep(delay)
            if getattr(self, "waits", None) is not None:
                self.waits[0] += time.monotonic_ns() - started

    def retry(self, operation):
        delay = 2
        while True:
            self.pause(0)
            try:
                result = operation()
                self.pause(0)
                return result
            except (TimeoutError, subprocess.TimeoutExpired) as exc:
                frame = exc.__traceback__
                while frame.tb_next:
                    frame = frame.tb_next
                print("Posizione", os.path.basename(frame.tb_frame.f_code.co_filename), frame.tb_lineno,
                      "TimeoutError", flush=True)
                print("Motivo Attesa servizio", operation.__name__ if hasattr(operation,"__name__") else "richiesta", flush=True)
                self.pause(delay)
                delay = min(30, 2*delay)

    def login(self):
        if time.monotonic() >= self.renew:
            self.refresh()
            self.auth = self.chat.bearer(self.scopes, "titolare")
            self.ths.send(self.ths.login(self.base+"/oauth2/authorization/ouf-ths",
                                         self.base+"/login/oauth2/code/ouf-ths", "titolare"))
            self.renew = time.monotonic()+600

    def rpc(self, method, *, expect_error=False, **params):
        version = "2026-07-28"
        meta = {"io.modelcontextprotocol/"+k:v for k,v in dict(protocolVersion=version, clientCapabilities={},
                clientInfo=dict(name="lab",version="1")).items()}
        body = dict(jsonrpc="2.0", id=str(uuid4()), method=method, params=dict(params, _meta=meta))
        headers = {"Mcp-Method":method, "Mcp-Protocol-Version":version, "Accept":"application/json, text/event-stream"}
        if "name" in params:
            headers["Mcp-Name"] = params["name"]

        def send():
            self.login()
            r = self.chat.send(self.base+"/mcp", "POST", json=body, headers=self.auth | headers)
            raw = "".join(s[5:] for s in r.text.splitlines() if s.startswith("data:")) or r.text
            result = json.loads(raw)
            if not first_features.enabled("tableReview"):
                require("/trusted-human/table-review/" not in json.dumps(result), "Rinvio MCP a table-review")
            if expect_error:
                require(result.get("id") == body["id"] and
                        (result.get("error", {}).get("code") == -32602 or
                         result.get("result", {}).get("isError") is True), "Errore MCP atteso")
                return result
            require(result.get("id") == body["id"] and "result" in result, "Risposta RPC")
            return result["result"]
        return self.retry(send)

    def discover(self):
        self.tools = set()
        args, seen = {}, set()
        while True:
            page = self.rpc("tools/list", **args)
            for tool in page["tools"]:
                if tool["name"] == UPLOAD:
                    require("file" not in tool["inputSchema"].get("properties", {}), "Picker")
                self.tools.add(tool["name"])
            cursor = page.get("nextCursor")
            if not cursor:
                break
            require(cursor not in seen, "Cursore MCP")
            seen.add(cursor)
            args = dict(cursor=cursor)
        require({UPLOAD, READ, DECIDE, SEARCH, WAIT} <= self.tools, "Manifesto CSV")
        self.mark("login")

    def get(self, path, page=False):
        def read():
            self.login()
            r = self.ths.send(self.base+path, headers={"Accept":"text/html" if page else "application/json"})
            require(r.status_code == 200, "Pagina THS")
            if page:
                require("text/html" in r.headers["Content-Type"] and r.content, "HTML THS")
                return
            return r.json()
        return self.retry(read)

    def post(self, path, view, body, upload=False, *, preview=False, excel_choice=None):
        headers = {"Origin":self.base, view["csrfHeader"]:view["csrfToken"], "Accept":"application/json"}
        args = dict(json=body)
        if upload or preview:
            headers.update({"Content-Type":self.sample.mime, "X-File-Name":self.sample.filename,
                            "X-Content-SHA256":self.sample.digest})
            if upload and self.sample.mime == "text/csv":
                headers["X-Confirmed-CSV"] = self.sample.digest
            elif upload:
                require(excel_choice, "Scelta Excel assente")
                headers["X-Excel-Choice"] = excel_choice
            args = dict(data=body)

        def send():
            r = self.ths.send(self.base+path, "POST", headers=headers, **args)
            require(r.status_code in ((201,) if upload else (200,202)), "Risposta THS")
            return r.json()
        # The picker is single use. Recover an uncertain upload via its offered status.
        if upload:
            try:
                return send()
            except TimeoutError:
                print("Motivo Attesa stato upload", flush=True)
                self.pause(2)
                return None
        if path.endswith(("/changes", "/confirm")):
            # These decisions have no commandKey. Read the challenge after a lost response.
            def decide():
                try:
                    return send()
                except TimeoutError:
                    current = self.get(path.rsplit("/",1)[0])["card"]
                    progress = current["progress"]
                    if progress["state"] == "IN_REVIEW" and current["lockVersion"] == body["expectedVersion"]:
                        raise
                    require(current["challenge_id"] == view["card"]["challenge_id"]
                            and current["configuration_hash"] == body["configurationHash"], "Decisione cambiata")
                    return progress
            return self.retry(decide)
        return self.retry(send)

    def preview(self, ref, session):
        path = PICKER+"upload?preview=1&handoff="+ref
        preview = self.post(path, session, self.sample.raw, preview=True)
        if self.sample.mime == "text/csv":
            require(preview["columns"] == self.sample.header, "Intestazioni anteprima CSV")
            return None

        # The synthetic workbook has a known sheet and its header is on row one.
        sheets = [s["index"] for s in preview["sheets"]
                  if s["selectable"] and s["name"] == self.sample.markers["foglio"]]
        require(len(sheets) == 1, "Foglio della prova non disponibile")
        index, = sheets
        selected = self.post(path+f"&sheet={index}&header=1", session, self.sample.raw, preview=True)
        choice = selected.get("choice") or {}
        require(not selected.get("rejection") and selected["sheetIndex"] == choice.get("sheetIndex") == index
                and selected["headerRow"] == choice.get("headerRow") == 1
                and re.fullmatch("sha256:[0-9a-f]{64}", choice.get("fingerprint", ""))
                and [c["name"] for c in selected["columns"]] == self.sample.header, "Anteprima Excel cambiata")
        return f"{index}:1:"+choice["fingerprint"]

    def human(self, human):
        picker = human["decisionKind"] == "CHOOSE_FILE"
        require(picker or human["decisionKind"] == "APPROVE_OR_REJECT", "Azione THS")
        prefix = PICKER+"?handoff=" if picker else REVIEW+"?challenge="
        url = human["reviewUrl"]
        require(url.startswith(self.base+prefix), "Origine THS")
        ref = str(UUID(url[len(self.base+prefix):]))
        self.get(prefix+ref, page=True)
        if picker:
            require(not self.upload_started, "Secondo upload")
            self.upload_started = True
            self.mark("selettore")
            path = PICKER+"upload?handoff="+ref
            session = self.get(PICKER+"session")
            choice = self.preview(ref, session)
            answer = self.post(path, session, self.sample.raw, upload=True, excel_choice=choice)
            if answer:
                require(answer["status"] == "STAGED" and answer["mediaType"] == "text/csv", "Staging CSV")
                self.asset = str(UUID(answer["assetId"]))
            self.mark("upload")
        else:
            self.review(ref)

    def card(self, ref):
        while True:
            view = self.get(REVIEW+"api/"+ref)
            card = view["card"]
            if not card["progress"].get("termVerificationWaiting"):
                break
            self.pause(5)
        model, progress = card["rowModel"], card["progress"]
        source = model["source"]
        require(card["challenge_id"] == ref == progress["challengeId"] and card["status"] == "CREATED"
                and not progress["challengeExpired"] and progress["state"] == "IN_REVIEW"
                and card["configuration_hash"] == progress["configurationHash"]
                and card["lockVersion"] == progress["lockVersion"], "Sfida THS")
        require(card["reviewSnapshot"]["file"]["assetId"] == self.asset
                and source["unitProfileRef"] == self.unit
                and source["observed"]["fileHash"] == self.sample.table_digest
                and source["observed"]["rowCount"] == len(self.sample.rows)
                and source["projection"]["header"] == self.sample.header, "Profilo CSV")
        require((card["source_id"],card["onboarding_version_id"]) == self.practice
                and model["plan"]["roots"]["record"] == ADDRESS
                and model["catalog"]["hash"].removeprefix("sha256:") ==
                self.batch["ontopia"]["catalogHash"].removeprefix("sha256:"), "Pratica o catalogo")
        return view

    def review(self, ref):
        view = self.card(ref)
        card = view["card"]
        first = self.saved is None
        require(first or self.noted and ref != self.first and not self.approved, "Riesame senza nota")
        columns = selections(card, self.saved, self.sample.header)
        if first:
            self.mark("analisi")
            # Save the other five decisions before asking about the service annotation.
            columns = columns[:-1]
            self.first = ref
        command = dict(contract="ouf.csv-meaning-selection.v1", configurationHash=card["configuration_hash"],
                       expectedVersion=card["lockVersion"], commandKey=str(uuid4()), complete=not first, columns=columns)
        while True:
            reply = self.post(REVIEW+"api/"+ref+"/meanings", view, command)
            if reply["state"] != "VERIFYING":
                break
            self.pause(max(5, reply.get("retryAfter",0)))
        if first:
            require(reply["state"] == "SAVED" and reply["confirmed"] == len(columns), "Scelte parziali")
            self.saved = [{k:v for k,v in c.items() if k != "ordinal"} for c in columns]
        else:
            require(reply["state"] == "IN_REVIEW", "Verifica significati")
            ref = str(UUID(reply["challengeId"]))
        view = self.card(ref)
        card = view["card"]
        require(card["lockVersion"] == reply["version"], "Versione scheda")
        proof = dict(configurationHash=card["configuration_hash"], expectedVersion=card["lockVersion"])
        if first:
            selections(card, self.saved, self.sample.header)
            note = dict(section="FIELD", target=self.sample.header[-1], comment=NOTE)
            result = self.post(REVIEW+"api/"+ref+"/changes", view, dict(proof, reviewFeedback=[note]))
            require(result["state"] == "CHANGES_REQUESTED" and result["onboardingVersionId"] == self.practice[1]
                    and result["lockVersion"] == card["lockVersion"]+1 and feedback(result, self.sample.header[-1]),
                    "Modifica non registrata")
            self.mark("modifiche")
            return
        model = card["rowModel"]
        leaves = {leaf["field"]:leaf for leaf in model["plan"]["leaves"]}
        require([c.get("choice") for c in card["meaningReview"]["columns"]] ==
                [dict((k,v) for k,v in c.items() if k != "ordinal") for c in columns], "Scelte confermate")
        require(card["meaningReview"]["settled"] and model["result"]["status"] == "PASS"
                and card["configuration_hash"] == reply["configurationHash"]
                and leaves[KEY]["target"]["role"] == "LOCAL_KEY" and leaves[self.sample.header[-1]]["action"] == "EXCLUDE"
                and leaves[PRIVATE]["action"] != "EXCLUDE" and leaves[PRIVATE]["dataAccessLabel"] == "RESTRICTED"
                and {k for k,v in leaves.items() if v["dataAccessLabel"] == "OPEN"} == set(PUBLIC)
                and leaves[LABEL]["target"]["propertyIri"] == ontopia.ONTO+"CLV/fullAddress"
                and leaves[PRIVATE]["target"]["propertyIri"] == ontopia.ONTO+"CLV/postCode"
                and leaves[CITY]["target"]["propertyIri"] == ontopia.ONTO+"CLV/hasCity"
                and leaves[DATE]["reader"] == "DATE_DMY_V1" and leaves[CITY]["codelist"], "Piano finale")
        outcome = card["progress"]["rowOutcome"]
        require(outcome["entered"] == len(self.sample.rows)-2 and outcome["held"] == 2 and
                dict(code="KEY_REPEATED", count=2) in outcome["reasons"], "Collisioni")
        ready = {f for c in card.get("linksChoice",[]) if not c["local"] and not c["missing"] for f in c["fields"]}
        if ready:
            proof["shownLinkOrdinals"] = [i for i,f in enumerate(self.sample.header) if f in ready]
        require(card.get("termVerification") == "COMPLETE"
                and re.fullmatch("sha256:[0-9a-f]{64}",card.get("termReviewFingerprint","")), "Termini")
        proof["termReviewFingerprint"] = card["termReviewFingerprint"]
        self.mark("riesame")
        result = self.post(REVIEW+"api/"+ref+"/confirm", view, dict(proof, consentExpiresAt=None))
        require(result["state"] == "APPROVED" and result["lockVersion"] == card["lockVersion"]+1
                and all(result[k] == card["progress"][k] for k in
                        ("sourceId","onboardingVersionId","basisHash","configurationHash","receiptRef","revision","profileHash")),
                "Ricevuta conferma")
        self.challenge = ref
        self.approved = True
        self.mark("conferma")


    def follow(self, reopen=False):
        step = (dict(tool=READ, arguments=dict(analysisId=self.analysis, view="ROW_MODEL")) if reopen
                else dict(tool=UPLOAD, arguments={}))
        selector = pending = None
        while True:
            name, args = step["tool"], step["arguments"]
            require(name in self.tools & TOOLS, "Strumento fuori manifesto")
            if name == UPLOAD:
                require(not self.upload_started, "Handoff gia aperto")
            if name in (DECIDE, "source.file.profile", "source.analysis.plan", "source.onboarding.review.prepare"):
                key = args["commandKey"]
                require(key and self.keys.setdefault(key, (name,args)) == (name,args), "Comando cambiato")
            if reopen:
                require(name in (READ, WAIT, SEARCH), "Scrittura alla riapertura")
            if name in ("source.file.profile","source.analysis.plan"):
                require(self.asset in (None, args["assetId"]), "File cambiato")
                self.asset = args["assetId"]
            if name == "source.analysis.plan":
                self.unit = args["unitProfileRef"]
                require(self.unit["unitRef"] == "table:0", "Attesa la tabella CSV della pratica")
                self.mark("profilo")
            if name == "source.onboarding.review.prepare":
                # V2 hides practice IDs on ROW_MODEL. The offered command binds them to the analysis.
                pair = args["sourceId"], args["onboardingVersionId"]
                require((not self.saved or self.noted) and self.practice in (None,pair) and self.analysis in (None,args["analysisId"])
                        and self.unit == args["unitProfileRef"], "Preparazione di altra pratica")
                self.practice, self.analysis = pair, args["analysisId"]
            if name == DECIDE and "csvPlan" in args:
                self.plan = args["csvPlan"]
            if name == SEARCH:
                require(selector in (None,args), "Selettore cambiato")
                require(self.approved and (args["sourceId"],args["practiceRef"]) == self.practice
                        and args["canonicalType"] and args["publicationRef"], "Selettore UDP")
                self.selector = selector = args
            result = self.rpc("tools/call", name=name, arguments=args)
            body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
            obs = (body.get("observation") or {}) if name == WAIT else body
            data = obs.get("data") or {}
            if data.get("practiceRef") and data.get("sourceId"):
                pair = data["sourceId"], data["practiceRef"]
                require(self.practice in (None,pair) and self.analysis in (None,obs["analysisId"]),
                        "Identita pratica")
                self.practice, self.analysis = pair, obs["analysisId"]
            if self.saved and not self.noted and feedback(obs, self.sample.header[-1]):
                require(obs.get("analysisId",self.analysis) == self.analysis, "Nota di altra analisi")
                self.noted = True
                self.mark("nota")
            nxt = body["next"]
            if nxt["action"] == "DONE":
                require(not result.get("isError") and selector and nxt["outcome"] == "SUCCEEDED", "Fine prematura")
                if name == WAIT and "lotId" not in obs:
                    # As in the pilot, a wait can announce availability without the six-field receipt.
                    step = dict(tool=SEARCH, arguments=selector)
                    continue
                require(obs["publicationRef"] == selector["publicationRef"] and obs["state"] == "VISIBLE"
                        and obs["count"] == len(self.sample.rows)-2 and obs["sequenceNo"] > 0
                        and re.fullmatch("sha256:[0-9a-f]{64}", obs["visibleHash"]), "Ricevuta UDP")
                receipt = (selector["sourceId"], obs["publicationRef"], str(UUID(obs["lotId"])),
                           obs["sequenceNo"], obs["visibleHash"], obs["count"])
                require(self.receipt in (None,receipt), "Lotto cambiato alla riapertura")
                self.receipt = receipt
                self.mark("riapertura" if reopen else "visibile")
                return
            step = choose(nxt, self.plan)
            if result.get("isError") and step["tool"] == DECIDE:
                require(step["arguments"] != args and nxt.get("alternatives"), "Ripetizione comando rifiutato")
            elif result.get("isError"):
                require(body.get("retryable") and step["tool"] == WAIT, "Rifiuto MCP")
                if name not in (WAIT, READ, SEARCH):
                    pending = (name,args)
            if pending:
                if step["tool"] == WAIT:
                    require(step["arguments"].get("resumeArguments",pending[1]) == pending[1], "Ripresa cambiata")
                else:
                    require(name == WAIT and (step["tool"],step["arguments"]) == pending, "Comando cambiato")
                    pending = None
            humans = [o["human"] for o in [nxt, *nxt.get("alternatives",[])] if o.get("human")]
            if humans:
                require(len(humans) == 1 and not reopen and step["tool"] in (WAIT,READ,UPLOAD+".status",
                        "source.onboarding.read"), "Continuazione THS")
                self.human(humans[0])
            self.pause(step.get("pollAfterSeconds",nxt.get("pollAfterSeconds",0)))

    def protected(self):
        query = "?practice="+str(UUID(self.practice[1]))
        self.get(DATA+query, page=True)
        page = self.get(DATA+"api/rows"+query)
        require(page["count"] == self.receipt[-1] and page["identity"] and not page.get("nextCursor")
                and len(page["columns"]) == len(page["verified"]), "Pagina protetta")
        rows = page["rows"]
        if page.get("groups"):
            require(len(rows) == len(page["groups"]), "Gruppi protetti")
            rows = list(zip(rows,page["groups"]))
        self.sample.contents(rows)
        self.sample.clean(json.dumps(rows))
        self.mark("protetta")

    def state(self, expected):
        while True:
            page = self.get(OPEN+"?practice="+self.practice[1]+"&refresh=true")
            require(page.get("result") != "REFUSED", "Bozza rifiutata")
            if not page.get("pending") and not page.get("waiting") and page.get("form"):
                require(page["state"]["bundleRef"] == self.receipt[1], "Bundle internet")
                if expected(page):
                    return page
            self.pause(5)

    def publish(self):
        practice = self.practice[1]
        page = self.state(lambda p: True)
        form, state = page["form"], page["state"]
        require(not state.get("published") and not page.get("cardHash") and not form["person"]
                and not form["organization"], "Pubblicazione inattesa")
        columns, accepted = [], []
        for c in form["columns"]:
            if c["field"] not in PUBLIC:
                require(not c["open"], "Apertura inattesa")
                continue
            require(c["open"] and not c["personal"], "Colonna non pubblicabile")
            key = dict(node=c["node"], iri=c["iri"])
            columns.append(dict(key, header=c["field"]))
            # Only the generated, non-personal address fields can be cleared.
            for flag, signal in (("location","LOCATION"),("warning","HEADER")):
                if c[flag]:
                    accepted.append(dict(key, signal=signal))
        require([c["header"] for c in columns] == PUBLIC, "Colonne internet")
        require("REGI" in form["themes"] and "IRREG" in form["frequencies"]
                and len(form["offices"]) == 1, "Metadati catalogo")
        answers = dict(title=self.sample.name, name=self.sample.name, description="Indirizzi artificiali di prova",
                       office=next(iter(form["offices"])), frequency="IRREG", theme="REGI",
                       territorial="YES", hvd="NO", category="", answer="THINGS",
                       reason="Solo indirizzi sintetici senza persone", rows=[], columns=columns, accepted=accepted)
        command = str(uuid4())
        prepared = self.post(OPEN+"/prepare", page, dict(practice=practice, commandId=command, input=answers,
                  removed=[], draftVersion=page["draftVersion"], baseHash=state["stateHash"],
                  baseNumber=state["number"], visibilityHash=page["visibilityHash"]))
        require(prepared["commandId"] == command, "Ricevuta bozza")
        page = self.state(lambda p: p.get("cardHash"))
        draft = page["state"]["draft"]
        require(page["ready"] and page["input"] == answers and draft["rows"] == self.receipt[-1]
                and not draft["toDecide"], "Bozza internet")
        preview = self.post(OPEN+"/preview", page, dict(practice=practice, cardHash=page["cardHash"],
                            draftHash=draft["draftHash"], part="FILE", cursor=None))
        require(not preview["nextCursor"] and preview["draftHash"] == draft["draftHash"], "Anteprima")
        self.preview = [preview["header"], *[[i["id"],*i["values"]] for i in preview["items"]]]
        require(LABEL in preview["header"] and DATE in preview["header"] and CITY+"_uri" in preview["header"],
                "Colonne anteprima")
        for row in self.preview[1:]:
            require(row[preview["header"].index(CITY+"_uri")], "Comune non riconosciuto")
            if row[preview["header"].index(LABEL)] == self.sample.rows[0][1]:
                require(not row[preview["header"].index(DATE)], "Data non valida")
        self.sample.contents(self.preview[1:])
        self.sample.clean(json.dumps(self.preview))
        self.mark("anteprima")
        command = str(uuid4())
        approved = self.post(OPEN+"/decide", page, dict(practice=practice, commandId=command,
                                           cardHash=page["cardHash"], decision="APPROVE"))
        require(approved["commandId"] == command, "Ricevuta pubblicazione")
        live = self.state(lambda p: p["state"].get("published"))["state"]
        require(live["status"] == "ACTIVE" and live["published"]["rows"] == self.receipt[-1]
                and live["published"]["url"] == self.base+"/opendata/"+self.sample.name, "Stato internet")
        self.mark("pubblicazione")

    def public(self):
        name = self.sample.name
        media = {"csv":"text/csv", "jsonld":"application/ld+json", "ttl":"text/turtle", "rdf":"application/rdf+xml"}
        for path in ("",name,name+"/dati.csv",name+"/dati.jsonld",name+"/dati.ttl",
                     "catalogo.rdf","catalogo.jsonld","catalogo.ttl"):
            kind = path.split(".")[-1]
            mime = media.get(kind,"text/html")

            def read():
                self.anonymous.http.cookies.clear()
                response = self.anonymous.send(self.base+"/opendata/"+path, headers={"Accept":mime})
                require(response.status_code == 200 and response.headers["Content-Type"].split(";")[0] == mime,
                        "Formato pubblico")
                if kind == "csv":
                    self.public_digest = hashlib.sha256(response.content).hexdigest()
                return response.content.decode("utf-8-sig")
            text = self.retry(read)
            self.sample.clean(text)
            if kind == "jsonld":
                self.sample.clean(json.dumps(json.loads(text), ensure_ascii=False))
            if kind == "rdf":
                ElementTree.fromstring(text)
            if "/dati." in path:
                require(all(row[1] in text for row in self.sample.rows[:-2]), "Contenuto pubblico incompleto")
                if kind == "csv":
                    rows = list(csv.reader(io.StringIO(text)))
                    require(rows == self.preview and len(rows) > 1, "CSV diverso dalla bozza")
            else:
                require(name in text, "Voce pubblica assente")
                if path == name or path.startswith("catalogo."):
                    require(all(name+"/dati."+ext in text for ext in ("csv","jsonld","ttl")), "Distribuzioni")
                if path == name:
                    require(DATE+" (1 cella non riconosciuta)" in text, "Conteggio data")
            self.mark(("catalogo" if path.startswith("catalogo.") else "")+(kind if kind in media else "pagina"))


def receipts(root, reader, pilot, observe=None):
    receipt = pilot.receipt
    # ontopia_check.verify reads all three services twice under the same pins.
    out = root/"live"
    roles = ("semantic","udp","ingestion","csv")
    with ExitStack() as stack:
        for role in roles:
            stack.enter_context(reader(root,out,role))
        with tempfile.NamedTemporaryFile(dir=root) as config:
            for role in roles:
                config.write((root/(role+".conf")).read_bytes())
            config.flush()
            os.environ["PGSERVICEFILE"] = config.name
            args = SimpleNamespace(batch=out/"d213.json", source=receipt[0], bundle=receipt[1],
                                   **{role:"lab_"+role for role in roles})
            require(ontopia_check.verify(args, observe=observe) > 0, "Ricevute vocabolari")
            pins = pilot.batch["receipts"]
            params = dict(tenant=pilot.batch["ontopia"]["tenant"], source=args.source, bundle=args.bundle)
            execution = ontopia_check.query(args.csv, pins["onboarding"], EXECUTION, observe=observe,
                                           practice=pilot.practice[1], challenge=pilot.challenge, lot=receipt[2],
                                           seq=receipt[3], **params)
            generations = ontopia_check.query(args.udp, pins["udp"], GENERATION, observe=observe, **params)
            reconcile(receipt, execution, generations)


def run(root, site, reader, refresh, phase):
    pilot = Pilot(root, site, refresh)
    with phase(18) as pilot.waits:
        pilot.discover()
        pilot.follow()
    with phase(17) as pilot.waits:
        pilot.retry(lambda: receipts(root,reader,pilot))
        pilot.mark("vocabolari")
    with phase(18) as pilot.waits:
        pilot.protected()
    with phase(19) as pilot.waits:
        pilot.publish()
        pilot.public()
        from scripts.a5 import campione
        require(pilot.retry(lambda: campione.public(site, pilot.sample.name)) == pilot.public_digest,
                "CSV diverso nella lettura di ripristino")
        pilot.follow(reopen=True)
    return pilot.receipt


# Return only aggregates and hashes. The execution cannot reach CHECK without
# PREFLIGHT_ACK. Link both compatible CHECKs to the frozen candidate and scope.
EXECUTION = """
select json_build_object(
 'install',exists(select from ouf_onboarding.row_lot_command j
    join ouf_onboarding.row_lot_delivery d using(event_id)
    join ouf_onboarding.csv_delivery_receipt r using(event_id,recipient)
    where j.operation='INSTALL' and j.bundle_ref=:'bundle' and j.source_id=:'source'
      and j.tenant_id=:'tenant' and d.state='ACK' and d.receipt_ref=r.receipt_ref and d.recipient='UDP'
      and not exists(select from ouf_onboarding.row_lot_command n where n.replaces=j.event_id)),
 'publish',exists(select from ouf_onboarding.row_control_event e
    join ouf_onboarding.row_control_delivery d using(event_id)
    join ouf_onboarding.csv_delivery_receipt r using(event_id,recipient)
    where e.operation='PUBLISH' and e.allowed and e.version_id=:'practice' and e.bundle_ref=:'bundle' and e.source_id=:'source'
      and e.tenant_id=:'tenant' and d.state='ACK' and d.receipt_ref=r.receipt_ref group by e.event_id having count(distinct d.recipient)=2),
 'outcome',(select o.outcome_hash from ouf_onboarding.csv_execution x
    join ouf_onboarding.row_lot_outcome o using(receipt_id)
    where x.practice_id=:'practice' and x.challenge_id=:'challenge' and x.phase='VISIBLE'
      and x.incident is null and o.bundle_ref=:'bundle' and o.lot_id=:'lot'
      and x.visible_head::jsonb->>'outcomeHash'=o.outcome_hash
      and x.visible_head::jsonb->>'lotId'=:'lot'
      and x.visible_head::jsonb->>'sequenceNo'=:'seq'
      and x.facts::jsonb->'scope'=x.candidate::jsonb#>'{mapping,scope}'
      and x.facts::jsonb->'bundleHash'=x.candidate::jsonb#>'{mapping,bundleHash}'
      and x.facts::jsonb->'generation'=x.candidate::jsonb#>'{mapping,generation}'
      and x.facts::jsonb#>>'{scope,bundleRef}'=:'bundle'
      and (select count(*)=2 and count(distinct p->>'consumer')=2
           from jsonb_array_elements(x.proofs::jsonb->'items') p
           where (p->>'consumer'<>'INGESTION_RUNTIME' or
                  p->>'attestationRef'='ingestion:'||substr(x.facts::jsonb->>'candidateHash',8))
             and p->>'consumer' in ('INGESTION_RUNTIME','UDP') and p->>'compatible'='true'
             and p->>'bundleHash'=x.candidate::jsonb#>>'{mapping,bundleHash}'
             and p->>'configurationHash'=x.candidate::jsonb#>>'{mapping,configurationHash}'
             and p->>'configRevision'=x.candidate::jsonb#>>'{mapping,configRevision}')))
"""

GENERATION = """
select json_agg(json_build_object('hash',g.visible_hash,'seq',g.seq,'held',g.held_rows,
    'lot',c.lot->>'lotId','outcome',c.outcome->>'outcomeHash','rows',c.outcome->'rows',
    'represented',c.outcome->'represented','excluded',c.outcome->'excluded'))
 from ouf_udp.lot_candidate c join ouf_udp.lot_generation g on c.id=g.candidate_id
 where c.bundle_ref=:'bundle' and c.state='PROMOTED' and c.receipt is not null
   and c.lot=c.outcome->'lot' and c.outcome->>'status'='COMPLETE'
   and c.lot#>>'{scope,sourceId}'=:'source' and c.lot#>>'{scope,tenant}'=:'tenant'
"""


def reconcile(receipt, execution, generations):
    _, _, lot, seq, visible, count = receipt
    require(execution["install"] and execution["publish"] and execution["outcome"], "Ricevute esecuzione")
    # ouf.csv-version.v1 ?6. The pilot creates a new source and checks its
    # first promotion before any visibility edits (readNumber 1, implicit state).
    head = ontopia.hash_json(["visible", execution["outcome"]])
    read_hash = "sha256:" + hashlib.sha256(f"ouf.read.v1|{head}|1|".encode()).hexdigest()
    require(seq == 1 and visible == read_hash, "Impronta della prima lettura UDP diversa")
    require(generations == [dict(hash=head, seq=seq, held=2, lot=lot, outcome=execution["outcome"],
                                 rows=count+2, represented=count, excluded=[dict(reason="!KEY_REPEATED",count=2)])],
            "Esito UDP discordante o duplicato")

