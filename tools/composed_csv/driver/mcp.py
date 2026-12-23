"""Streamable HTTP stateless e API browser THS. Nessun redirect o retry."""
import http.client
import json
import re
import ssl
import time
from datetime import datetime
from urllib.parse import quote, urlsplit
from uuid import uuid4

from ..servizi.oscura import Oscuramento
from .common import digest, fingerprint, parse, require, uuid


PROTOCOL = "2026-07-28"
PREFIX = "io.modelcontextprotocol/"
PICKER = "/trusted-human/managed-files/"
REVIEW = "/trusted-human/onboarding/"
SEMANTIC = "/trusted-human/semantic/"
UPLOAD = "source.file.upload"
PROFILE = "source.file.profile"
PREVIEW = "source.file.preview"
PLAN = "source.analysis.plan"
READ = "source.analysis.read"
DECIDE = "source.analysis.decide"
PREPARE = "source.onboarding.review.prepare"
SEARCH = "urban.object.search"
WAIT = "ouf.wait"
COMMANDS = {UPLOAD, PROFILE, PLAN, DECIDE, PREPARE}
TOOLS = COMMANDS | {UPLOAD + ".status", PREVIEW, READ, "source.onboarding.read", SEARCH, WAIT}


def instant(date):
    when = datetime.fromisoformat(date)
    require(when.tzinfo, "scadenza senza fuso")
    return when.timestamp()


def material(path):
    value = path.read_text(encoding="utf-8").strip()
    require(value and value.isprintable(), "materiale di sessione non valido")
    return value


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def https(cfg, method, path, headers, body, timeout):
    target = urlsplit(cfg["gateway"])
    tls = ssl.create_default_context(cafile=str(cfg["caFile"]))
    conn = http.client.HTTPSConnection(target.hostname, target.port, context=tls, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        if path.endswith("/access") and response.status in (202, 503):
            # Verifica della nuova revisione in corso: si ripete lo stesso comando, come fa la pagina THS.
            return dict(state="VERIFYING", retryAfter=int(response.headers.get("Retry-After") or 0))
        if path.endswith("/access") and response.status == 422:
            return dict(state="REFUSED", code=parse(response.read(cfg["limits"]["responseBytes"])).get("title"))
        require(response.status == 200 or (path != "/mcp" and response.status == 201),
                f"Gateway HTTP {response.status}")
        limit = cfg["limits"]["responseBytes"]
        mime = response.headers.get_content_type()
        if mime == "text/event-stream" and path == "/mcp":
            # Stateless MCP: una risposta, senza dover attendere EOF.
            data = []
            while limit > 0:
                line = response.readline(limit + 1)
                limit -= len(line)
                require(line and limit >= 0, "SSE incompleto o troppo grande")
                if line.startswith(b"data:"):
                    data.append(line[5:].strip())
                elif not line.strip() and data:
                    event = parse(b"\n".join(data))
                    if "id" in event:
                        return event
                    data.clear()
            require(False, "limite SSE")
        require(mime == "application/json", "tipo di risposta inatteso")
        raw = response.read(limit + 1)
        require(len(raw) <= limit, "limite risposta")
        return parse(raw)
    finally:
        conn.close()


class Gateway:
    def __init__(self, cfg, report, transport=https):
        self.cfg, self.report, self.transport = cfg, report, transport
        self.limits = cfg["limits"]
        self.end = time.monotonic() + self.limits["seconds"]
        self.tools = set()
        self.count = 0
        self.pending = None
        self.read_args = {}
        self.expiries = {}
        self.resuming = False
        self.paused = None
        self.veil = Oscuramento(cfg["gateway"])

    def request(self, method, path, headers, body=None):
        self.count += 1
        left = self.end - time.monotonic()
        require(self.count <= self.limits["requests"] and left > 0, "budget esaurito")
        with self.report.measure("callMs" if path == "/mcp" else "thsHttpMs"):
            result = self.transport(self.cfg, method, path, headers, body, min(left, self.limits["timeout"]))
        require(time.monotonic() <= self.end, "tempo esaurito")
        return result

    def rpc(self, method, **params):
        rid = str(uuid4())
        params["_meta"] = {PREFIX + "protocolVersion": PROTOCOL, PREFIX + "clientCapabilities": {},
                           PREFIX + "clientInfo": {"name": "ouf-composed-csv", "version": "1"}}
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
                   "Mcp-Protocol-Version": PROTOCOL, "Mcp-Method": method,
                   "Authorization": "Bearer " + material(self.cfg["bearerFile"])}
        if "name" in params:
            headers["Mcp-Name"] = params["name"]
        self.report.exchange(params.get("name", method), "MCP", "driver", rid)
        if getattr(self, "vocabolari", None) in ("V", "W"):
            from .vocabolari import riservato
            riservato(msg)
        res = self.request("POST", "/mcp", headers, wire(msg))
        if getattr(self, "vocabolari", None) in ("V", "W"):
            riservato(res)
        require(res["jsonrpc"] == "2.0" and res["id"] == rid and "error" not in res
                and isinstance(res.get("result"), dict), "risposta JSON-RPC non valida")
        return res["result"]

    def discover(self):
        seen = set()
        args = {}
        while True:
            page = self.rpc("tools/list", **args)
            for tool in page["tools"]:
                name = tool["name"]
                if name in TOOLS:
                    self.tools.add(name)
                    if name == UPLOAD:
                        attachment = "file" in tool["inputSchema"].get("properties", {})
            if "nextCursor" not in page:
                break
            cursor = page["nextCursor"]
            require(cursor and cursor not in seen, "cursore manifesto invalido")
            seen.add(cursor)
            args = {"cursor": cursor}
        require(UPLOAD in self.tools, "upload assente dal manifesto")
        supplied = self.cfg["upload"]
        if attachment:
            require("fileId" in supplied, "allegato richiesto dal manifesto")
            link = material(supplied["downloadUrlFile"])
            require(urlsplit(link).scheme == "https", "allegato non HTTPS")
            return {"file": {"file_id": supplied["fileId"], "download_url": link, "mime_type": "text/csv"}}
        require("pickerCookieFile" in supplied, "sessione picker richiesta")
        return {}

    def call(self, name, args):
        require(name in self.tools, "strumento assente o fuori perimetro")
        self.read_args = args.get("resumeArguments", {}) if name == WAIT else args
        result = self.rpc("tools/call", name=name, arguments=args)
        body = result.get("structuredContent")
        if body is None:
            body = parse(result["content"][0]["text"])
        # Il chatbot del banco riceve la risposta filtrata: un campo mai esaminato lo ferma, anche se qui si prosegue.
        self.veil.corpo(body)
        self.report.hidden = sorted(self.veil.ignoti)
        step = body.get("next")
        require(isinstance(step, dict), "next mancante")
        obs = (body.get("observation") or {}) if name == WAIT else body
        self.report.mcp_response(self.read_args, obs, step)
        self.report.record(body, obs, obs.get("data", {}), step)
        self.envelope = body
        error = result.get("isError", False)
        self.resuming = False
        if name in COMMANDS:
            # Un comando rinviato senza errore può tornare dopo l'attesa, identico e con la stessa chiave.
            self.paused = (name, fingerprint(args)) if step.get("tool") == WAIT else None
        elif name == WAIT and not self.pending and self.paused == (step.get("tool"), fingerprint(step.get("arguments", {}))):
            self.resuming, self.paused = True, None
        if error:
            # Una lettura può proseguire con una nuova proiezione. Un comando
            # incerto si riprende solo su indicazione esplicita, senza modificarlo.
            if name in COMMANDS:
                require(step.get("tool") not in COMMANDS, "ripetizione diretta del comando")
                if step.get("tool") == WAIT:
                    self.pending = (name, fingerprint(args))
            if self.pending:
                require(body.get("retryable") is True and step.get("tool") == WAIT,
                        "comando senza attesa autorizzata")
            if "resumeArguments" in step.get("arguments", {}):
                require(step["arguments"]["resumeArguments"] == self.read_args,
                        "argomenti di ripresa diversi dalla richiesta")
        if self.pending:
            offered = step.get("arguments", {})
            if step.get("tool") == WAIT:
                if "resumeArguments" in offered:
                    require(fingerprint(offered["resumeArguments"]) == self.pending[1],
                            "ripresa con argomenti diversi")
            else:
                require(name == WAIT and (step.get("tool"), fingerprint(offered)) == self.pending,
                        "ripresa di un comando diverso")
                self.pending = None
                self.resuming = True
        return obs, step, error

    def challenge(self, link, picker=False):
        prefix, key = (PICKER, "handoff") if picker else (REVIEW, "challenge")
        start = self.cfg["gateway"] + prefix + "?" + key + "="
        require(link.startswith(start), "link THS estraneo al Gateway")
        return uuid(link[len(start):])

    def require_live(self, challenge):
        expiry = self.expiries[challenge]
        require(expiry is not None and expiry > time.time(), "sfida THS scaduta o senza scadenza")

    def browser(self, route, path, csrf=None, data=None, filename=None, extra=None):
        picker = path.startswith(PICKER)
        cookie = self.cfg["upload"]["pickerCookieFile"] if picker else self.cfg["reviewCookieFile"]
        self.report.exchange(route, "THS", "driver")
        headers = {"Cookie": material(cookie), "Accept": "application/json", "Cache-Control": "no-store", **(extra or {})}
        if csrf is not None:
            header = csrf["csrfHeader"]
            require(re.fullmatch("X-(X?CSRF)-TOKEN", header, re.I) and csrf["csrfToken"], "CSRF non valido")
            headers[header] = csrf["csrfToken"]
            headers["Origin"] = self.cfg["gateway"]
            if filename:
                headers.update({"Content-Type": "text/csv", "X-OUF-File-Name": quote(filename, safe=""),
                                "X-Content-SHA256": digest(data)})
            else:
                headers["Content-Type"] = "application/json"
                data = wire(data)
        if csrf and not picker:
            self.require_live(csrf["card"]["challenge_id"])
        result = self.request("POST" if csrf else "GET", path, headers, data)
        require(isinstance(result, dict), "risposta THS non valida")
        self.report.record(result, result.get("card", {}), result.get("card", {}).get("progress", {}))
        return result

    def upload(self, handoff, filename, raw):
        csrf = self.browser("picker.session", PICKER + "session")
        result = self.browser("picker.upload", PICKER + "upload?handoff=" + handoff, csrf, raw, filename)
        uuid(result["assetId"])
        return result

    def card(self, challenge):
        return self.browser("review.card", REVIEW + "api/" + challenge)

    def approve_terms(self, link, deadline):
        prefix = self.cfg["gateway"] + SEMANTIC + "?challenge="
        require(link.startswith(prefix), "link termini estraneo al Gateway")
        challenge = uuid(link[len(prefix):])
        require(challenge not in self.expiries, "sfida termini già gestita")
        path = SEMANTIC + "api/" + challenge
        session = self.browser("terms.card", path)
        card = session["card"]
        rows = card.get("items")
        require(card.get("challenge_id") == challenge and card.get("kind") == "REVIEW_BATCH"
                and card.get("status") == "OPEN" and isinstance(rows, list) and rows
                and len(rows) == card.get("itemCount") and card.get("target_content_hash"),
                "scheda termini discordante o incompleta")
        items = [dict(position=row["position"], revisionId=uuid(row["revision_id"]), decision="APPROVED")
                 for row in rows]
        positions = {item["position"] for item in items}
        require(len(positions) == len(items) == len({item["revisionId"] for item in items})
                and all(positions.issuperset(row.get("dependsOnPositions", [])) for row in rows),
                "righe termini ambigue o dipendenze mancanti")
        self.expiries[challenge] = min(deadline, instant(card["expires_at"]))
        receipt = self.browser("terms.decision", path + "/decision", session,
                               dict(expectedContentHash=card["target_content_hash"], items=items))
        require(receipt.get("counts", {}).get("published") == len(items), "pubblicazione termini incompleta")

    def changes(self, challenge, session, notes):
        card = session["card"]
        return self.browser("review.changes", REVIEW + "api/" + challenge + "/changes", session,
                            dict(configurationHash=card["configuration_hash"],
                                 expectedVersion=card["lockVersion"], reviewFeedback=notes))

    def access(self, challenge, session, ordinals, checked=()):
        """Apre le sole colonne indicate, poi attende la verifica ripetendo lo stesso comando.

        `checked` è la dichiarazione «Ho verificato: non contiene dati personali» della scheda.
        """
        extra = {"X-OUF-CSV-Personal-Checked": ",".join(map(str, checked))} if checked else None
        card = session["card"]
        body = dict(configurationHash=card["configuration_hash"], expectedVersion=card["lockVersion"],
                    commandKey=str(uuid4()), openOrdinals=ordinals)
        while True:
            reply = self.browser("review.access", REVIEW + "api/" + challenge + "/access", session, body, extra=extra)
            if reply["state"] != "VERIFYING":
                return reply
            delay = max(5, reply.get("retryAfter", 0))
            require(delay < self.end - time.monotonic(), "verifica dell'accesso non conclusa")
            self.report.sleep(delay)

    def confirm(self, challenge, session):
        """Conferma come workflow-review.js: le impronte della scheda letta legano la decisione a ciò che si è visto."""
        card = session["card"]
        require(card.get("termVerification", "COMPLETE") == "COMPLETE", "termini della scheda non verificati")
        body = dict(configurationHash=card["configuration_hash"], expectedVersion=card["lockVersion"])
        body.update({k: card[k] for k in ("comparisonFingerprint", "termReviewFingerprint") if card.get(k)})
        if card.get("csvPractice"):
            body["consentExpiresAt"] = None  # come la pagina quando la persona non indica una scadenza
        return self.browser("review.confirm", REVIEW + "api/" + challenge + "/confirm", session, body)
