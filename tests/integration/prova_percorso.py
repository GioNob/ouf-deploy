"""D-213 synthetic owner. Public Gateway routes and synthetic, private lab state."""
from contextlib import redirect_stdout
import csv
import hashlib
import html
import io
import json
import os
import re
import subprocess
import time
from datetime import datetime
from urllib.parse import unquote
from uuid import uuid4, UUID, uuid5, NAMESPACE_URL
from xml.etree import ElementTree

from prova_iam import Lab
from tools.collaudo.sentinelle import Finder
from tools.row_model_profiles import load, require, fields, uuid, digest as hash_ref
from tools.site_profile.generate import _json
from tools.platform_restart.profile import save as save_private
from tools.site_profile import first_features, ontopia, public_objects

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
LABEL_PROPERTY = ontopia.ONTO+"CLV/fullAddress"
KEY, LABEL, CITY, DATE, PRIVATE, OMIT = HEADER = [
    "codice_lotto", "indirizzo", "comune", "data_inizio", "cap", "scarto_interno"]
PUBLIC = HEADER[1:4]
NOTE = "Questa annotazione di servizio va lasciata fuori."
INVALID = "31/02/2025"
# Explicit owner decision: never publish the lot-specific key, even if an identifier is offered.
PLAN = dict(fields={KEY:dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))},
            grain="Un indirizzo sintetico per riga", key=[KEY],
            reason="Codice locale assegnato dalla fonte. Le collisioni devono restare fuori.")
SAME_KEY = "Solo se la persona conferma, presenta di nuovo la stessa proposta."
SAME_KEY_MANUAL = "Solo se la persona conferma, aggiungi il csvPlan precedente invariato."
CONFIRM_KEY = "Solo se la persona conferma la chiave proposta, aggiungi il csvPlan precedente invariato."
LIMIT = 1800
REFERENCE_LIMIT = 20
SEPARATOR = "|"
TERM_PLAN = "ouf.csv.term-plan.v1"
INTEGER = "http://www.w3.org/2001/XMLSchema#integer"
QUANTITY, DURATION, ENUM = NEW = ("ampiezza_lunaria", "durata_lunaria", "fascia_lunaria")
LABELS = {field:field.replace("_"," ") for field in NEW}
ENTRIES = ("Alba", "Vespro")
GENERIC = "Proposta generica · "  # Words that fit any record: shown last, never a meaning found for the column.
UNITS = {QUANTITY:"metri", DURATION:"ore"}
# One letter away from an entry: a person must decide. A word unlike any entry is refused without a question.
UNKNOWN = "Vespra"
COMMENT = "http://www.w3.org/2000/01/rdf-schema#comment"
RDFS_LABEL = "http://www.w3.org/2000/01/rdf-schema#label"
MEASURE = ontopia.ONTO+"MU/hasMeasurementUnit"
CELL_LIMIT = 1_000_000
FORMATS = ("000000", "dd/mm/yyyy", '"€"0.00', "0.00%")


MAX_COUNT = 9_007_199_254_740_991


def positive(n):
    return type(n) is int and 1 <= n <= MAX_COUNT


def fresh(instant):
    return bool(isinstance(instant,str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z",instant)
                and datetime.fromisoformat(instant[:-1]+"+00:00").timestamp() > time.time())


def digest(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def csv_bytes(sample, *, derived=False):
    stream = io.StringIO(newline="")
    csv.writer(stream).writerows([sample.header, *sample.rows])
    raw = stream.getvalue().encode()
    # Commons CSV RFC4180 quotes the empty first field of a record.
    return raw.replace(b'\r\n,', b'\r\n"",') if derived else raw



class Sample:
    header = HEADER
    mime = "text/csv"
    sheet = None
    terms = restricted = False
    public_fields = PUBLIC
    held = 2
    date_reader = "DATE_DMY_V1"
    faults = False

    @property
    def accepted(self):
        return self.rows[:len(self.rows)-self.held]

    @property
    def reason(self):
        return "KEY_MISSING" if self.held == 1 or self.terms else "KEY_REPEATED"

    @property
    def table_hash(self):
        return digest(csv_bytes(self, derived=True)) if self.sheet else self.digest

    def __init__(self, *, tag=None, terms=False, single=False, faults=False):
        # ISTAT codes only. No person, street or municipality names.
        self.name = "prova-"+(tag or uuid4().hex)
        self.filename = self.name+".csv"
        self.terms, self.faults = terms, faults
        if terms:
            self.header = [*HEADER[:-1], *NEW, OMIT]
            self.public_fields = [*PUBLIC, *NEW]
        if single or terms or tag:
            self.held = 1
        cities = "001272 015146 032006 058091 037006 048017".split()
        # UDP scans LOCAL_KEY too. After a separator, two letters and two digits
        # can start an IBAN whose checksum is completed by the row number.
        key_prefix = "k"+self.name
        if re.match(r"[a-f]{2}[0-9]{2}", self.name[6:]):
            key_prefix = key_prefix.replace("-", "", 1)
        self.rows = []
        for i in range(26):
            tag = self.name[6:]+f"{i:02}"
            self.rows.append([key_prefix+str(min(i,24)), "via"+tag, cities[i%6],
                              INVALID if not i else f"{i:02}/03/2025", "cap"+tag, "extra"+tag])
            if terms:
                self.rows[-1][5:5] = [str(140+i), str(72-i), ENTRIES[i%2]]
        if self.held == 1:
            self.rows[-1][0] = ""
        if faults:
            require(terms, "Campione di riuso")
            # An unknown concept leaves just that cell empty. An oversized
            # identity is absent to the classifier, unlike the literal marker.
            self.rows[0][self.header.index(ENUM)] = UNKNOWN
            self.rows[-2][0] = "x" * (CELL_LIMIT+1)
            self.held = 2
        self.freeze()

    def references(self):
        # One multivalued citation exercises a real page boundary. Keep
        # the source key, the public row and its date independently visible.
        # A digits-only code would read as a phone number.
        values = ["v"+digest((self.name+str(i)).encode())[7:20] for i in range(REFERENCE_LIMIT+1)]
        self.rows[2][self.header.index(LABEL)] = SEPARATOR.join(values)
        self.freeze()
        return self

    def successor(self):
        # Omit the missing key as well. Otherwise a disappeared row could be
        # retained as uncertain. Keep a distinct, recognized row for exclusion.
        result = Sample(single=True, tag=self.name[6:])
        result.header = [*self.header[:-1], "nota_interna"]
        result.rows = [row.copy() for row in self.accepted[:-1]]
        result.rows[1][result.header.index(LABEL)] += "bis"
        if hasattr(self, "identity"):
            result.identity = self.identity
            result.public_fields = self.public_fields
        result.held = 0
        result.freeze()
        result.hidden.append(result.header[-1])
        return result

    def corrected(self, tag=None):
        require(self.faults, "Correzione senza anomalie")
        result = Sample(terms=True,tag=tag)
        result.rows = [row.copy() for row in self.rows]
        result.rows[0][self.header.index(ENUM)] = ENTRIES[0]
        for i in (-2,-1):
            result.rows[i][0] = "k"+self.name+"nuova"+str(-i)
        result.held = 0
        result.freeze()
        return result

    def freeze(self):
        self.raw = csv_bytes(self)
        self.digest = digest(self.raw)
        self.hidden = [self.header[-1], INVALID, "2025-02-31", *[r[1] for r in self.rows[len(self.rows)-self.held:]],
                       *(r[i][:128] for r in self.rows for i in (0,self.header.index(PRIVATE),-1) if r[i])]
        if self.faults:
            self.hidden.append(UNKNOWN)

    def private(self, data):
        if not hasattr(self,"finder"):
            self.finder = Finder({str(i):row[self.header.index(PRIVATE)] for i,row in enumerate(self.rows)})
        require(not self.finder.find(data), "Valore riservato. Verificare i permessi della colonna")

    def clean(self, text):
        self.private(text)
        decoded = html.unescape(unquote(text)).casefold()
        require(not re.search(r"\b"+PRIVATE+r"\b",decoded)
                and not any(value.casefold() in decoded for value in self.hidden if value),
                "Valore riservato o scartato")

    def contents(self, rows, *, excluded=False):
        accepted = self.accepted[:-1] if excluded else self.accepted
        require(len(rows) == len(accepted), "Conteggio righe")
        lines = [json.dumps(row, ensure_ascii=False) for row in rows]
        for i, row in enumerate(accepted):
            found = [line for line in lines if row[1] in line]
            iso = "-".join(reversed(row[3].split("/")))
            require(len(found) == 1 and (not i or iso in found[0] or row[3] in found[0]),
                    "Indirizzo o data discordanti")


def sheets(fmt, tag=None):
    # The same content is published only once on a site: the seed of the run makes it new.
    from tools.collaudo.sentinelle import xlsx
    from prova_xls import xls
    mime, encode = {"xls": ("application/vnd.ms-excel", xls),
                    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", xlsx)}[fmt]
    samples, tables = [], []
    for i, name in enumerate(("Alfa", "Beta")):
        sample = Sample(tag=tag(fmt+name) if tag else fmt+name.lower())
        prefix = [["Esempio sintetico"], ["Seconda tabella"]] if i else []
        sample.sheet = (i, len(prefix)+1)
        sample.sheet_count = 2
        sample.sheet_name = name
        sample.filename = "tabelle."+fmt
        sample.mime = mime
        sample.date_reader = "DATE_ISO_V1"
        numeric = []
        for j, row in enumerate(sample.rows):
            # The independent expected table is exactly what THS must hash.
            cells = row.copy()
            cells[2] = (int(row[2]), 1)
            if j:
                row[3] = f"2025-03-{j:02}"
                cells[3] = ((datetime(2025,3,j)-datetime(1899,12,30)).days, 2)
            else:
                cells[3] = row[3] = "2025-02-31"
            # Exercise unscaled decimals in the service column before exclusion.
            if j < 2:
                cells[-1] = ((12.75,3), (0.125,4))[j]
                row[-1] = ("12.75","0.125")[j]
            numeric.append(cells)
        sample.freeze()
        tables.append((name, [*prefix, sample.header, *numeric]))
        samples.append(sample)
    raw = encode(tables, FORMATS)
    for sample in samples:
        sample.raw, sample.digest = raw, digest(raw)
    return samples


def excel_choice(sample, preview):
    index, header = sample.sheet
    choice = preview.get("choice") or {}
    fingerprint = choice.get("fingerprint", "")
    sheets = preview["sheets"]
    require(not preview.get("rejection") and not preview.get("issues")
            and [s["index"] for s in sheets] == list(range(sample.sheet_count))
            and sheets[index]["name"] == sample.sheet_name and sheets[index]["selectable"]
            and not sheets[index]["hidden"]
            and preview["sheetIndex"] == choice.get("sheetIndex") == index
            and preview["headerRow"] == choice.get("headerRow") == header
            and [col["name"] for col in preview["columns"]] == sample.header
            and re.fullmatch("sha256:[a-f0-9]{64}", fingerprint), "Anteprima Excel")
    return f"{index}:{header}:{fingerprint}"


def proposals(sample, col):
    n = sample.header.index(ENUM)
    expected = [[name, sum(row[n] == name for row in sample.rows)] for name in ENTRIES]
    require(col["ordinal"] == n and col["distinct"] == len(expected) and not col["empty"]
            and col["values"] == expected, "Elenco incompleto o diverso")
    quantities = [dict(ordinal=sample.header.index(field), kind="QUANTITY", label=LABELS[field],
                       description=LABELS[field]+" della fascia sintetica", datatype=INTEGER, unit=dict(label=unit))
                  for field,unit in UNITS.items()]
    return [*quantities,
            dict(ordinal=n, kind="ENUM", label=LABELS[ENUM], vocabularyLabel="Fasce lunarie sintetiche",
                 # The code is optional and starts empty. With a code, one different letter is another code.
                 entries=[dict(sourceIndex=i,label=name) for i,name in enumerate(ENTRIES)])]


def term_action(plan, decided):
    """The page advances the journal. Once MCP owns the refresh, only observe."""
    state = plan["state"]
    marks = [k for k in ("correction","detached","targetStop","reconfirm","pendingDuplicate","publishedDuplicates")
             if plan.get(k)]
    if marks or plan.get("reason") not in (None,"WAITING"):
        # Codes only: the journal also holds labels and definitions.
        codes = [plan.get("reason"), plan.get("correction")]
        print("Motivo Piano significati", state, *(c for c in codes if re.fullmatch("[A-Z][A-Z0-9_]{1,79}",str(c or ""))),
              *marks, flush=True)
    require(plan["contract"] == TERM_PLAN and not marks
            and plan.get("reason") in (None,"WAITING") and plan["itemCount"] == len(NEW)+1+len(ENTRIES),
            "Piano dei significati non utilizzabile")
    require(state in (("PUBLISHING","REFRESHING","DONE") if decided else ("EDITING","PREPARING","READY")),
            "Transizione o seconda decisione")
    if state == "DONE":
        require(plan.get("published") and plan.get("choice") == "APPROVED" and not plan.get("reason")
                and plan["replacementChallengeId"] != plan["originalChallenge"], "Gruppo non pubblicato")
        return "done", {}
    # A worker that stopped leaves its deadline behind. After it, the page may advance again.
    if plan.get("busyUntil") and datetime.fromisoformat(plan["busyUntil"]).timestamp() > time.time():
        return "get", {}
    if plan.get("awaitingCsv"):
        require(state == "REFRESHING", "Attesa motore inattesa")
        return "get", {}
    if state == "EDITING":
        require(plan["canPropose"], "Proposta non autorizzata")
        return "/advance", dict(start=True)
    if state == "READY":
        require(plan["canDecide"] and plan["canPublish"] and not plan.get("reason")
                and plan["completedCount"] == plan["itemCount"] and re.fullmatch("[a-f0-9]{64}",plan["hash"]),
                "Gruppo incompleto")
        return "/decision", dict(decision="APPROVED",expectedContentHash=plan["hash"],refresh=True)
    return "/advance", {}


def empty_plan(plan):
    require(plan["contract"] == TERM_PLAN and plan["state"] == "EDITING" and plan["version"] == 0
            and plan["itemCount"] == 0 and not plan.get("columns") and not plan.get("choice"),
            "Bozza o decisione inattesa")


def verified_terms(card, leaves):
    result = {}
    catalog = card["rowModel"]["catalog"]
    for field in NEW:
        leaf = leaves[field]
        iri = leaf["target"]["propertyIri"]
        term = card["verifiedTerms"][iri]
        require(leaf["target"]["node"] == "record" and term["artifactType"] == "PROPERTY"
                and term["labelIt"] == LABELS[field] and term["publicationSetId"] == catalog["publicationSetId"]
                and term["semanticVersion"] == "1.0.0", "Riferimento pubblicato diverso")
        metadata = dict(revisionId=str(UUID(term["revisionId"])), semanticVersion=term["semanticVersion"],
                        label=term["labelIt"], publicationSetId=term["publicationSetId"])
        if field in UNITS:
            require(term["datatype"] == INTEGER and term["unit"]["label"] == UNITS[field], "Unita di misura")
            metadata.update(datatype=INTEGER,unit=term["unit"])
        else:
            require(term["vocabularyRef"] and term["vocabularyRef"] == leaf["codelist"]["rule"]["target"]["schemeIri"],
                    "Vocabolario diverso")
            metadata.update(vocabularyRef=term["vocabularyRef"])
        result[field] = dict(iri=iri,node="record",header=field,term=metadata)
    require(len({t["iri"] for t in result.values()}) == len({t["term"]["revisionId"] for t in result.values()}) == len(NEW),
            "Proprieta non distinte")
    return result


def check_rule(rule, terms):
    for field in NEW:
        require([column for column in rule["columns"] if column["header"] == field] == [terms[field]],
                "Metadati del significato diversi nella bozza")


def term_values(sample, preview):
    header = preview[0]
    expected = {r[1]:r for r in sample.accepted}
    concepts = {}
    require(len(header) == len(set(header)), "Intestazione duplicata")
    for row in preview[1:]:
        require(len(row) == len(header), "Larghezza CSV")
        values = dict(zip(header,row))
        source = expected.pop(values[LABEL],None)
        require(source and all(values[k] == source[sample.header.index(k)] for k in UNITS),
                "Quantita scambiate o riga duplicata")
        code = source[sample.header.index(ENUM)]
        iri = values[ENUM+"_uri"]
        if code == UNKNOWN:
            require(not values[ENUM] and not iri, "Voce sconosciuta trasformata in concetto")
        else:
            require(values[ENUM] == code and iri and concepts.setdefault(code,iri) == iri, "Voce di elenco diversa")
    require(not expected and set(concepts) == set(ENTRIES) and len(set(concepts.values())) == len(ENTRIES),
            "Concetti o righe mancanti")
    return concepts


def feedback(obs, omitted=OMIT):
    data = obs.get("data") or {}
    entries = list(obs.get("reviewFeedback") or []) + list(data.get("reviewFeedback") or [])
    # ROW_MODEL projects reviewFeedback into paginated data.items.
    if data.get("status") == "CHANGES_REQUESTED":
        entries.extend(data.get("items") or [])
    return any(item.get("section") == "FIELD" and item.get("target") == omitted
               and item.get("note") == NOTE for item in entries)


def reopened_draft(name, nxt, step):
    args = step["arguments"]
    return (name in (WAIT, READ) and nxt.get("action") == "CALL_TOOL" and nxt.get("reasonCode") == "ANALYSIS_CURSOR_EXPIRED"
            and step["tool"] == READ and args.get("view") in ("TABLE_DRAFT", "ROW_MODEL") and set(args) == {"analysisId", "view"})


def same_handoff(name, body, human, answered):
    return (name == WAIT and body.get("code") == "ADMISSION_WINDOW_BUDGET_EXHAUSTED"
            and answered is not None and human["reviewUrl"] == answered)


def same_unit(card, chat):
    """The chatbot gets its own schema fingerprint. The card keeps the private one."""
    names = {"profileId", "profileVersion", "unitRef", "schemaHash"}
    return (set(card) == set(chat) == names and all(card[k] == chat[k] for k in names-{"schemaHash"})
            and all(re.fullmatch("sha256:[0-9a-f]{64}", unit["schemaHash"]) for unit in (card, chat)))


def cited(args):
    """MCP may cite the saved plan instead of repeating it. The reference travels unchanged."""
    return (args.get("csvPlan") or {}).get("key") == ["csvPlan"]


def offer_shape(name, step):
    """Closed codes of an offer that the pilot cannot answer. Never words, names or arguments."""
    def code(value, form="[A-Z][A-Z0-9_]{1,63}"):
        return value if isinstance(value, str) and re.fullmatch(form, value) else "-"
    def kind(option):
        args = option.get("arguments") or {}
        known = [k for k in ("rowClassChoice","decisions","csvPlan","csvChoice","destination","view","waitRef") if k in args]
        choice = args.get("rowClassChoice")
        return ":".join([code(option.get("tool"), "[a-z]+(?:[._][a-z]+){1,5}"), code(args.get("rowAction")),
                         code(choice.get("action")) if isinstance(choice, dict) else "-", *known])
    return (code(name, "[a-z]+(?:[._][a-z]+){1,5}"), code(step.get("action")), code(step.get("reasonCode")),
            *[kind(o) for o in step.get("alternatives") or [step]])


def rejected_arguments(name, args, result):
    """Mirror nextstep.ArgumentProblems. Never interpolate a value or a diagnostic message."""
    body = result.get("structuredContent")
    error = result.get("error")
    if isinstance(error,dict) and error.get("code") == -32602:
        detail = error.get("data")
        body = dict(code="INVALID_TOOL_ARGUMENTS",
                    invalidArguments=detail.get("invalidArguments") if isinstance(detail,dict) else None)
    if not body and result.get("content"):
        try:
            body = json.loads(result["content"][0]["text"])
        except (ValueError, KeyError, TypeError):
            return
    if not isinstance(body,dict):
        return
    nxt = body.get("next") if isinstance(body.get("next"),dict) else {}
    if "INVALID_TOOL_ARGUMENTS" not in (body.get("code"),body.get("Code"),nxt.get("reasonCode")):
        return
    def names(values):
        return sorted({v for v in values if isinstance(v,str) and re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,63}",v)})[:64]
    invalid = body.get("invalidArguments")
    problems = {kind:names(invalid[kind]) for kind in ("missing","invalid","unexpected")
                if isinstance(invalid,dict) and isinstance(invalid.get(kind),list)}
    tool = name if name in TOOLS | {"urban.object.related_search","semantic.propose",
                                    "semantic.review.prepare","semantic.approval.request","codelist.doubt.count"} else "-"
    print("Motivo INVALID_TOOL_ARGUMENTS",json.dumps(dict(tool=tool,fields=names(args),invalidArguments=problems)),flush=True)


def poll_delay(*sources):
    return max((d for source in sources for key in ("pollAfterSeconds","retryAfterSeconds")
                if type(d := source.get(key)) is int and d > 0),default=0)


def choose(step, previous, *, replace=False, identity=None):
    """Only complete offered templates. Never derive an operation from free text."""
    options = step.get("alternatives") or [step]
    calls = [o for o in options if o.get("tool") and isinstance(o.get("arguments"), dict)]
    decisions = [o for o in calls if o["tool"] == DECIDE]
    reason = step.get("reasonCode")

    def one(items):
        require(len(items) == 1, "Alternativa assente o ambigua")
        return items[0]

    if reason == "DESTINATION_REQUIRED":
        choices = [o for o in calls if o["tool"] == "source.analysis.plan" and o["arguments"].get("csvChoice")
                   and "destination" not in o["arguments"]]
        page = [o for o in choices if o.get("userMessage") == "Mostra gli elenchi nella pagina riservata"]
        if page:
            return one(page)
        # Legacy offers. The D-245 run also requires a THS receipt before approval.
        new = one([o for o in choices if o.get("userMessage") == "Crea un elenco distinto"])
        if replace:
            require(len(choices) == 2, "Destinazione di aggiornamento assente o ambigua")
            return one([o for o in choices if o.get("userMessage", "").startswith("Aggiorna elenco ")])
        return new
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
    if reason == "KEY_UNIQUENESS_OR_MINIMALITY":
        # Some rows lack the source key on purpose. The person confirms that key, those rows stay in quarantine.
        o = one([o for o in plans if "csvPlan" in o["arguments"] and o.get("userMessage", "").startswith(SAME_KEY)
                 or "csvPlan" not in o["arguments"] and o.get("userMessage") == SAME_KEY_MANUAL])
        if "csvPlan" not in o["arguments"]:
            require(previous, "Piano precedente assente")
            o = dict(o,arguments=dict(o["arguments"],csvPlan=previous))
        require(cited(o["arguments"]) or o["arguments"]["csvPlan"].get("key") == (identity or PLAN)["key"], "Chiave cambiata")
        return o
    if identity and reason in ("CSV_KEY_PROPERTY_REQUIRED","CSV_KEY_EXCLUDED"):
        # A local alternative cannot produce an offer in UDP. Only search the key column.
        options = [o for o in decisions if any(c.get("ordinal") == 0 and c.get("action") == "REFORMULATE"
                                               for c in o["arguments"].get("decisions",[]))]
        # MCP can offer both an open search template and a single suggested search.
        o = one([opt for opt in options if any(c["ordinal"] == 0 and not c.get("intent")
                 for c in opt["arguments"]["decisions"])] or options)
        change = one([c for c in o["arguments"]["decisions"] if c["ordinal"] == 0])
        return dict(o,arguments=dict(o["arguments"],decisions=[dict(change,intent="indirizzo completo")]))
    if plans:
        confirm = [o for o in plans if o.get("userMessage") == CONFIRM_KEY]
        if confirm:
            # MCP asks which column is the source's code: this one, another one, or numbered rows.
            require(reason == "CSV_PLAN_REQUIRED" and "csvPlan" not in confirm[0]["arguments"], "Conferma della chiave inattesa")
            o = one(confirm)
        elif identity:
            o = one([o for o in plans if o["arguments"]["rowAction"] in ("PROPOSE","CONTINUE_REVIEW")])
        else:
            # Keep the source key, including when a row lacks it.
            local = [o for o in plans if o["arguments"]["rowAction"] == "PROPOSE_LOCAL" or
                     o["arguments"].get("csvPlan", {}).get("fields", {}).get(KEY, {}).get("target", {}).get("role") == "LOCAL_KEY"]
            o = plans[0] if reason == "CSV_KEY_NOT_UNIQUE" else one(local or plans)
        a = o["arguments"]
        if a["rowAction"] == "CONTINUE_REVIEW":
            require(reason == "CSV_REVIEW_COLUMNS", "Riesame inatteso")
            return o
        if cited(a):
            return o
        plan = a.get("csvPlan") or previous or identity or PLAN
        require(plan.get("key") == (identity or PLAN)["key"], "Chiave cambiata")
        if identity:
            require(not (plan.get("fields") or {}).get(LABEL,{}).get("target"), "Chiave materiale cambiata")
        if "csvPlan" in a:
            return o
        require(previous or reason in ("CSV_PLAN_REQUIRED","CSV_OTHER_WORDS"), "Piano non richiesto")
        return dict(o, arguments=dict(a, csvPlan=plan))
    # No new commands on a human handoff. Prefer the full current projection.
    if len(calls) > 1:
        reads = [o for o in calls if o["tool"] == READ and o["arguments"].get("view") == "TABLE_DRAFT"]
        if reads:
            return one(reads)
    return one(calls)


def selections(card, saved=None, header=HEADER, public=PUBLIC, reuse=None, date_reader="DATE_DMY_V1"):
    columns = card["meaningReview"]["columns"]
    require([c["title"] for c in columns] == header, "Intestazioni scheda")
    result = []
    for i, col in enumerate(columns):
        field = header[i]
        require(col["ordinal"] == i and col["use"] == ("KEY" if not i else "VALUE"), "Ruolo colonna")
        if not i and field == LABEL:
            options = col["options"]
            require(len(options) == 1 and options[0].get("propertyIri") == LABEL_PROPERTY
                    and options[0].get("openable") is True, "Proprietà della chiave materiale non verificata")
        if saved and field != header[-1]:
            require(col.get("choice") == saved[i], "Scelta persa al riesame")
            result.append(dict(ordinal=i, **saved[i]))
            continue
        opened = field in public
        choice = dict(open=opened, checked=bool(opened and (card.get("personalWarnings") or {}).get(field)))
        if not i or field == header[-1]:
            choice.update(action="KEEP" if not i else "EXCLUDE")
        else:
            # Follow the catalog's first compatible proposal. Check the effective leaf before approval.
            options = [opt for opt in col["options"] if (not opened or opt["openable"])
                       and (field != CITY or opt.get("vocabulary") == ontopia.CITIES)
                       and (field != DATE or opt["reader"] == date_reader)
                       and (field != LABEL or opt["describesRecord"] and opt["propertyIri"] == LABEL_PROPERTY)]
            if field in NEW:
                options = [opt for opt in options if opt["describesRecord"] and opt["label"] == LABELS[field]
                           and (not reuse or opt["propertyIri"] == reuse[field]["iri"])]
                require(len(options) == 1, "Proprieta nuova assente o ambigua")
            require(options, "Significato non offerto")
            choice.update(action="SELECT", optionId=options[0]["optionId"])
        result.append(dict(ordinal=i, **choice))
    return result


def sample_tag(root,kind):
    seed = root/"seme.json"
    return digest((load(seed if seed.exists() else root/"owner")+":"+kind).encode())[7:39]


class Pilot:
    # Private lab directory under the existing exclusive lock. No HTTP session,
    # credentials, original rows or THS views in the checkpoint.
    fields = ("asset practice analysis unit plan saved first noted approved upload_started "
              "selector challenge receipt next_step pending handoff chat_rows row_sheet told_rows told_pending "
              "continuation catalog published_terms concepts lost_decision restarts "
              "meaning term_job publication preview finished").split()
    recoveries = False
    progress_file = next_step = handoff = pending = meaning = term_job = publication = None
    fields += ["selection","rename_command","renamed"]
    fields += ["exclusion","file_preview","observed","rule_command","rule_receipt","pair"]
    fields += ["ordinary_reviews","discovery"]
    discovery = None
    rule_command = rule_receipt = pair = None
    selection = rename_command = renamed = exclusion = file_preview = None
    predecessor = None
    finished = lost_decision = told_rows = told_pending = False

    def resume(self,root,kind):
        self.progress_file = root/("percorso-"+kind+".json")
        self.binding = [ontopia.hash_json(self.batch),self.sample.digest,self.sample.table_hash,self.sample.name]
        if self.predecessor:
            self.binding.extend([*self.predecessor.practice, *self.predecessor.receipt])
        if self.progress_file.exists():
            state = load(self.progress_file)
            require(state["binding"] == self.binding and set(state["pilot"]) <= set(self.fields),
                    "Ripresa di altro campione o installazione")
            for field,value in state["pilot"].items():
                if field in ("practice","receipt","pending") and value:
                    value = tuple(value)
                setattr(self,field,value)

    def remember(self):
        if self.progress_file:
            state = {k:vars(self)[k] for k in self.fields if k in vars(self)}
            self.sample.private(json.dumps(state,ensure_ascii=False))
            save_private(self.progress_file,dict(binding=self.binding,pilot=state))

    def command_id(self,operation):
        return str(uuid5(NAMESPACE_URL,self.sample.digest+"/"+self.sample.name+"/"+operation))

    def attachment(self):
        # The picker manifest forbids file descriptors. Never send a download
        # capability in this mode. This probes only the public input boundary.
        descriptor = dict(file_id="file_"+hashlib.shake_256(self.sample.raw).hexdigest(62)[:123],
                          download_url=self.base+"/opendata/"+self.sample.name+"/dati.csv",mime_type="text/csv")
        self.rpc("tools/call",name=UPLOAD,arguments=dict(file=descriptor),expect_error=True)

    def __init__(self, root, site, refresh, *, sample=None, reuse=None, deadline=None):
        self.started = self.last = time.monotonic()
        self.end = deadline if deadline is not None else self.started + LIMIT
        self.refresh = lambda: refresh(root/"live")
        self.renew = 0
        self.keys = {}
        self.tenant = site.get("tenant")
        self.sample = sample or Sample(single=True,tag=sample_tag(root,"base"))
        self.reuse = reuse

        self.chat, self.ths, self.anonymous = (Lab(root, site) for _ in range(3))
        self.base = self.chat.public
        self.batch = load(root/"live/d213.json")
        self.catalog = None if self.recoveries else self.batch["ontopia"]
        catalog_file = root/"catalogo-collegamenti.json"
        if not self.recoveries and catalog_file.exists():
            acknowledged = load(catalog_file)
            require(acknowledged["binding"] == ontopia.hash_json(self.batch),"Catalogo di altra installazione")
            pin = acknowledged["pin"]
            fields(pin,"publicationSetId catalogHash")
            self.catalog = dict(self.catalog,publicationSetId=uuid(pin["publicationSetId"]),
                                catalogHash=hash_ref(pin["catalogHash"]))
        path = root/"live/authorization.json"
        require(ontopia.file_hash(path) == self.batch["access"]["files"]["authorization.json"], "Piano")
        plan = load(path)
        from tools.site_profile import access
        metadata = self.retry(lambda: self.chat.send(self.base+"/.well-known/oauth-protected-resource").json())
        expected = access.oauth(self.chat.issuer, self.base, access.published(load(root/"live/gateway.json")["resources"]))
        require(metadata == json.loads(expected[access.META]), "Metadati MCP")
        self.scopes = metadata["scopes_supported"]
        access.same_scopes(self.scopes, plan["scopes"]["human"], "Scope CSV")
        self.upload_started = False
        self.asset = self.practice = self.analysis = self.saved = self.plan = self.receipt = None
        self.noted = self.approved = False

    def mark(self, stage):
        if not hasattr(self,"observed"):
            self.observed = []
        if stage not in self.observed:
            self.observed.append(stage)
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
        from tools.site_profile import authorization_step
        delay, conflict = 5, None
        while True:
            self.pause(0)
            try:
                result = operation()
                self.pause(0)
                return result
            except ValueError as exc:
                if str(exc) != "TLS":
                    raise
                self.pause(delay)
                delay = min(30, 2*delay)
            except (TimeoutError, subprocess.TimeoutExpired) as exc:
                frame = exc.__traceback__
                while frame.tb_next:
                    frame = frame.tb_next
                print("Posizione", os.path.basename(frame.tb_frame.f_code.co_filename), frame.tb_lineno,
                      "TimeoutError", flush=True)
                # Only the status and a declared code. Never the text of the reply.
                known = re.fullmatch(r"HTTP \d{3}( [A-Z][A-Z0-9_]{1,79})?|HTTP_CONNECTION_FAILED", str(exc))
                print("Motivo Attesa servizio", operation.__name__ if hasattr(operation,"__name__") else "richiesta",
                      *([known[0]] if known else []), flush=True)
                # A request overtaken by another change is refused forever: say so, instead of using up the whole run.
                if known and known[0].startswith(("HTTP 409","HTTP 412")):
                    conflict = conflict or time.monotonic()
                    require(time.monotonic()-conflict < 1200, "Richiesta superata: "+known[0])
                else:
                    conflict = None
                self.pause(max(delay, authorization_step.delay(getattr(exc, "retry_after", None), time.time())))
                delay = min(30, 2*delay)

    def login(self):
        if time.monotonic() >= self.renew:
            self.refresh()
            self.auth = self.chat.bearer(self.scopes, "titolare")
            self.ths.send(self.ths.login(self.base+"/oauth2/authorization/ouf-ths",
                                         self.base+"/login/oauth2/code/ouf-ths", "titolare"))
            self.renew = time.monotonic()+600

    def rpc(self, method, *, expect_error=False, reader=None, **params):
        version = "2026-07-28"
        meta = {"io.modelcontextprotocol/"+k:v for k,v in dict(protocolVersion=version, clientCapabilities={},
                clientInfo=dict(name="lab",version="1")).items()}
        body = dict(jsonrpc="2.0", id=str(uuid4()), method=method, params=dict(params, _meta=meta))
        headers = {"Mcp-Method":method, "Mcp-Protocol-Version":version, "Accept":"application/json, text/event-stream"}
        if "name" in params:
            headers["Mcp-Name"] = params["name"]

        def send():
            if reader is None:
                self.login()
                r = self.chat.send(self.base+"/mcp", "POST", json=body, headers=self.auth | headers)
            else:
                auth = reader.bearer(self.scopes, "lettore")
                r = reader.send(self.base+"/mcp", "POST", json=body, headers=auth | headers, expected=(403,404))
                self.sample.private(r.text)
                if r.status_code in (403,404):
                    return
            raw = "".join(s[5:] for s in r.text.splitlines() if s.startswith("data:")) or r.text
            result = json.loads(raw)
            if method == "tools/call":
                rejected_arguments(params["name"],params.get("arguments",{}),result.get("result") or result)
            # Even errors and the unstructured half of an MCP reply are chat.
            self.sample.private(raw)
            if not first_features.enabled("tableReview"):
                require("/trusted-human/table-review/" not in json.dumps(result), "Rinvio MCP a table-review")
            if reader is not None:
                told = result.get("result",{})
                seen = told.get("structuredContent") or {}
                if params["name"] == DECIDE and params["arguments"].get("stopConfirmed"):
                    require(result.get("id") == body["id"] and seen.get("outcome") == "UNAVAILABLE"
                            and set(seen) == {"outcome","next"}, "Fermata non negata al lettore")
                    return
                # A refusal may repeat the identifier that the reader sent, and nothing else of the analysis.
                # Only names and codes in the message. Never the text of the reply.
                require(result.get("id") == body["id"] and told.get("isError") is True
                        and set(seen) <= {"analysisId","code","next","retryable"}
                        and seen.get("analysisId") in (None,params["arguments"].get("analysisId"))
                        and (not seen or seen["code"] == "ANALYSIS_NOT_FOUND_OR_SCOPE_CHANGED"),
                        "Il lettore ha aperto l'analisi del titolare: "
                        + json.dumps(dict(isError=told.get("isError"),error=(result.get("error") or {}).get("code"),
                                          fields=sorted(seen),reasonCode=(seen.get("next") or {}).get("reasonCode"))))
                return
            if expect_error:
                require(result.get("id") == body["id"] and
                        (result.get("error", {}).get("code") == -32602 or
                         result.get("result", {}).get("isError") is True), "Errore MCP atteso")
                return result
            require(result.get("id") == body["id"] and "result" in result, "Risposta RPC")
            return result["result"]
        if params.get("arguments",{}).get("stopConfirmed"):
            return send()  # Never replay a revocation after a transport timeout.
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
        missing = sorted({UPLOAD, READ, DECIDE, SEARCH, WAIT} - self.tools)
        if missing:
            print("Motivo Strumenti assenti", *missing, "su", len(self.tools), flush=True)
        require(not missing, "Manifesto CSV")
        self.mark("login")

    def get(self, path, page=False):
        def read():
            self.login()
            reserved = path.startswith(REVIEW+"api/destinations/") or path.endswith("/references")
            options = dict(expected=(409,412)) if reserved else {}
            r = self.ths.send(self.base+path, headers={"Accept":"text/html" if page else "application/json"}, **options)
            require(r.status_code == 200, "Pagina THS")
            if page:
                require("text/html" in r.headers["Content-Type"] and r.content, "HTML THS")
                return r.text
            if reserved:
                return _json(r.content,"destinations")
            return r.json()
        return self.retry(read)

    def post(self, path, view, body, upload=False, *, preview=False):
        headers = {"Origin":self.base, view["csrfHeader"]:view["csrfToken"], "Accept":"application/json"}
        args = dict(json=body)
        if upload or preview:
            headers.update({"Content-Type":self.sample.mime, "X-File-Name":self.sample.filename,
                            "X-Content-SHA256":self.sample.digest})
            if upload and self.sample.mime == "text/csv":
                headers["X-Confirmed-CSV"] = self.sample.digest
            elif upload:
                headers["X-Excel-Choice"] = self.choice
            args = dict(data=body)

        reserved = any(part in path for part in ("/csv-version/","/destinations/","/references/"))
        if reserved:
            # A stale THS decision requires review, not a replay with an obsolete version.
            args["expected"] = (409,412)

        def send():
            r = self.ths.send(self.base+path, "POST", headers=headers, **args)
            require(r.status_code in ((201,) if upload else (200,202)), "Risposta THS")
            if reserved:
                if r.status_code == 202:
                    if "/references/" in path:
                        reply = _json(r.content,"THS")
                        fields(reply,"contract ruleId optionId state reviewBatchId reviewHash expiresAt")
                        require(reply["contract"] == "ReferencePreparationV1" and reply["ruleId"] == body["ruleId"]
                                and all(reply[k] is None for k in ("reviewBatchId","reviewHash","expiresAt"))
                                and (path.endswith("/prepare") and reply["state"] == "PREPARING"
                                     and reply["optionId"] == body["optionId"]
                                     or path.endswith("/decide") and reply["state"] in ("PUBLISHING","RECONCILING")),
                                "REFERENCE_PREVIEW_CHANGED")
                    pending = TimeoutError()
                    pending.retry_after = r.headers.get("Retry-After")
                    raise pending
                return _json(r.content,"THS")
            if path.endswith("/term-plan/decision") and self.sample.terms:
                # The server accepted the request. Lose its answer before decoding
                # any body and take the same recovery branch as a transport loss.
                self.lost_decision = True
                self.remember()
                raise TimeoutError
            return r.json()
        # The picker is single use. Recover an uncertain upload via its offered status.
        if upload:
            try:
                return send()
            except TimeoutError:
                print("Motivo Attesa stato upload", flush=True)
                self.pause(2)
                return None
        if path.startswith("/trusted-human/semantic/api/") and path.endswith(("/decision","/publish")):
            # No command key. The caller must reconcile the challenge before any other action.
            return send()
        if path.endswith("/term-plan/advance"):
            # As the page does: whatever the answer was, the saved plan says how to go on. The old version never returns.
            try:
                return send()
            except TimeoutError as exc:
                known = re.fullmatch(r"HTTP \d{3}( [A-Z][A-Z0-9_]{1,79})?|HTTP_CONNECTION_FAILED", str(exc))
                print("Motivo Rileggo il piano dei significati", *([known[0]] if known else []), flush=True)
                self.pause(5)
                return dict(self.get(path.rsplit("/",1)[0]), reread=True)
        if path.endswith("/term-plan/decision"):
            # Never repeat a human approval after a lost response.
            try:
                return send()
            except TimeoutError:
                return self.get(path.rsplit("/",1)[0])
        if path.endswith("/continue-visible"):
            try:
                return send()
            except TimeoutError:
                url = path.rsplit("/",1)[0]
                card = self.get(url)["card"]
                progress = card["progress"]
                require(card["challenge_id"] == url.rsplit("/",1)[1] and
                        all(progress[k] == v for k,v in self.continuation.items() if k != "anomalyReviewPending"),
                        "Ricevuta delle anomalie cambiata")
                if progress["anomalyReviewPending"]:
                    raise
                return {k:progress[k] for k in self.continuation}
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
        if "/references/" in path and path.endswith(("/prepare","/decide")):
            reconcile = False
            def recover():
                nonlocal reconcile
                if reconcile:
                    # retry() has now respected Retry-After. Check the same rule before resubmitting.
                    current = self.references.questions(self)
                    require(current["expectedVersion"] == body["expectedVersion"]
                            and current["revision"] == body["revision"]
                            and any(q["ruleId"] == body["ruleId"] for q in current["items"]),
                            "REFERENCE_PREVIEW_CHANGED")
                reconcile = True
                return send()
            return self.retry(recover)
        return self.retry(send)

    def csv_context(self, query):
        raw = self.get(REVIEW+"?view="+query, page=True)
        meta = re.findall(r'<meta name="csv-review" content="([^"]+)">',raw)
        require(len(meta) == 1, "CSV_REF")
        view = _json(html.unescape(meta[0]).encode(), "csv-review")
        require(view["csrfHeader"] and view["csrfToken"], "CSV_AUTHORITY")
        return view

    def destination(self, nxt, args):
        # One link in the protected MCP question. The line that says whose turn it is comes after it.
        url, = [word for word in nxt["userMessage"].split() if "://" in word] or [""]
        prefix = self.base+REVIEW+"?view=destinations&selectionRef="
        require(url.startswith(prefix), "CSV_REF")
        ref = uuid(url[len(prefix):])
        step, = nxt["alternatives"]
        original = {k:v for k,v in args.items() if k != "csvChoice"}
        require(step["tool"] == "source.analysis.plan" and step["arguments"] == original
                and "destination" not in original, "CSV_DRIFT")
        view = self.csv_context("destinations&selectionRef="+ref)
        path = REVIEW+"api/destinations/"+ref
        mode = "REPLACE" if self.predecessor else "NEW"
        if not self.selection:
            offset, version, matches = 0, None, []
            seen = set()
            while True:
                page = self.get(path+"?offset="+str(offset)+"&limit=25")
                fields(page,"selectionRef version items nextOffset")
                require(page["selectionRef"] == ref and positive(page["version"]) and
                        version in (None,page["version"]) and isinstance(page["items"],list)
                        and len(page["items"]) <= 25, "CSV_DRIFT")
                version = page["version"]
                for row in page["items"]:
                    fields(row,"optionId name visibleSince visibleRows reasonCode")
                    require(isinstance(row["name"],str) and 0 < len(row["name"]) <= 512
                            and uuid(row["optionId"]) not in seen, "CSV_REF")
                    seen.add(row["optionId"])
                    if row["reasonCode"] == "CSV_BEFORE_VERSIONS":
                        continue
                    require(row["reasonCode"] is None and type(row["visibleRows"]) is int
                            and 0 <= row["visibleRows"] <= MAX_COUNT, "CSV_REF")
                    datetime.strptime(row["visibleSince"],"%Y-%m-%dT%H:%M:%SZ")
                    if self.predecessor and row["name"] == self.predecessor.sample.filename:
                        require(row["visibleRows"] == self.predecessor.receipt[-1], "CSV_BASE_CHANGED")
                        matches.append(row["optionId"])
                if page["nextOffset"] is None:
                    break
                after = page["nextOffset"]
                require(positive(after) and offset < after == offset+len(page["items"]) <= 1_000_000, "CSV_REF")
                if not self.predecessor:
                    break
                offset = after
            require(len(matches) == int(bool(self.predecessor)), "CSV_BASE_CHANGED")
            self.selection = dict(expectedVersion=version,commandKey=self.command_id("destination/"+ref),
                                  mode=mode,optionId=matches[0] if matches else None)
            self.remember()
        require(self.selection["commandKey"] == self.command_id("destination/"+ref)
                and self.selection["mode"] == mode, "CSV_REF")
        reply = self.post(path+"/choose",view,self.selection)
        fields(reply,"selectionRef state destination expiresAt")
        expected = dict(mode=mode)
        if self.predecessor:
            expected.update(sourceId=self.predecessor.receipt[0],basePracticeRef=self.predecessor.practice[1],
                            basePublicationRef=self.predecessor.receipt[1])
        require(reply["selectionRef"] == ref and reply["state"] == "SELECTED"
                and reply["destination"] == expected and fresh(reply["expiresAt"]), "CSV_BASE_CHANGED")
        self.mark("aggiorna" if self.predecessor else "nuovo")
        return step

    def rename(self, card):
        practice = uuid(self.practice[1])
        if not self.rename_command:
            revision = card["rowModel"]["revision"]
            require(positive(revision) and revision < 2**31-1 and card["listVersion"]["mode"] == "REPLACE",
                    "CSV_RENAME")
            view = self.csv_context("rename&practice="+practice+"&revision="+str(revision))
            info = view["rename"]
            before, after = self.predecessor.sample.header, self.sample.header
            require(info["previous"] == before and info["current"] == after and before[:-1] == after[:-1]
                    and before[-1] != after[-1] and 1 <= len(after) <= 512
                    and hash_ref(info["configurationHash"]) == card["configuration_hash"], "CSV_RENAME")
            self.rename_command = dict(revision=revision, configurationHash=info["configurationHash"],
                                       commandKey=self.command_id("rename/"+practice),
                                       pairs=[dict(fromOrdinal=len(before)-1,toOrdinal=len(after)-1)])
            self.remember()
        else:
            # A committed rename already invalidated the old challenge.
            view = self.get(PICKER+"session")
        result = self.post(REVIEW+"api/"+practice+"/csv-version/rename",view,self.rename_command)
        fields(result,"decisionRef revision")
        require(UUID(uuid(result["decisionRef"])).int and positive(result["revision"])
                and result["revision"] == self.rename_command["revision"]+1, "CSV_RENAME")
        self.renamed = result["revision"]
        self.handoff = None
        self.mark("rinomina")
        self.remember()

    # Compatibility vector for the historical preview receipt.
    def validate_preview(self, page, binding, version):
        fields(page,"binding examples snapshotHash previewHash expectedVersion expiresAt")
        doc = {k:page[k] for k in ("binding","examples","snapshotHash")}
        require(binding["tenant"] == self.tenant and
                (binding["sourceId"],binding["practiceRef"]) == self.practice, "REFERENCE_AUTHORITY")
        require(positive(page["expectedVersion"]) and page["expectedVersion"] == version
                and ontopia.hash_json(binding) == ontopia.hash_json(page["binding"])
                and hash_ref(page["snapshotHash"]) and ontopia.hash_json(doc) == page["previewHash"],
                "REFERENCE_PREVIEW_CHANGED")
        require(fresh(page["expiresAt"]), "REFERENCE_PREVIEW_EXPIRED")
        examples = page["examples"]
        require(isinstance(examples,list) and 1 <= len(examples) <= 20, "REFERENCE_COMPONENT_INVALID")
        previous = -1
        for item in examples:
            fields(item,"row values effects")
            n = item["row"]
            require(type(n) is int and previous < n < len(self.sample.accepted)
                    and item["values"] == [self.sample.rows[n][1]]
                    and isinstance(item["effects"],list) and item["effects"]
                    and set(item["effects"]) <= {"OPEN","MATCH","TYPE","CONTRADICTED","MULTIPLE","IGNORED"},
                    "REFERENCE_PREVIEW_CHANGED")
            previous = n

    def reference(self, view):
        if self.predecessor:
            self.references.delivered(self, self.predecessor.rule_receipt)
            self.rule_receipt = self.predecessor.rule_receipt
            self.mark("riuso_regola")
        elif self.target and self.target.finished:
            self.references.confirm_reference(self, view)
        else:
            self.references.no_questions(self)
            self.mark("senza_regole")
        self.remember()

    def differences(self, view, revision, version):
        practice = uuid(self.practice[1])
        path = REVIEW+"api/"+practice+"/csv-version/"
        state = self.post(path+"lookup",view,dict(revision=revision))
        fields(state,"practiceRef revision version state comparisonRef comparisonHash expiresAt renewable retryAt code")
        require(positive(revision) and revision < 2**31 and positive(state["revision"])
                and state["revision"] == revision and state["practiceRef"] == practice
                and state["state"] == "READY" and uuid(state["comparisonRef"]) and fresh(state["expiresAt"]),
                "CSV_REF")
        pin = hash_ref(state["comparisonHash"])
        # Derive the entire expected transition from the two input keys.
        # A changes a property. B changes a material key, so one identity
        # ceases and another appears, even at the same row number.
        before = {row[0]:i for i,row in enumerate(self.predecessor.sample.accepted)}
        after = {row[0]:i for i,row in enumerate(self.sample.accepted)}
        require(len(before) == len(self.predecessor.sample.accepted) and len(after) == len(self.sample.accepted),
                "CSV_KEY_NOT_UNIQUE")
        counts = dict(represented=len(after),recognized=len(before.keys() & after.keys()),
                      returned=0,new=len(after.keys()-before.keys()),kept=0,ceased=len(before.keys()-after.keys()))
        require(type(version["uncertain"]) is int and version["uncertain"] == 0 and
                all(type(version["counts"][k]) is int and version["counts"][k] == v for k,v in counts.items()),
                "CSV_REF")
        remaining = {("RECOGNIZED" if key in after else "CEASED", old, after.get(key))
                     for key,old in before.items()}
        remaining.update(("NEW",None,after[key]) for key in after.keys()-before.keys())
        offset = 0
        while remaining:
            request = dict(revision=revision,comparisonHash=pin,offset=offset,limit=25)
            page = self.post(path+"differences",view,request)
            fields(page,"revision comparisonHash offset items nextOffset")
            require(positive(page["revision"]) and page["revision"] == revision and page["comparisonHash"] == pin
                    and type(page["offset"]) is int and page["offset"] == offset and isinstance(page["items"],list)
                    and 1 <= len(page["items"]) <= 25, "CSV_DRIFT")
            for item in page["items"]:
                fields(item,"action ordinal previousOrdinal previousSequenceNo uncertain")
                old, current = item["previousOrdinal"], item["ordinal"]
                change = item["action"], old, current
                seq = item["previousSequenceNo"]
                require(item["uncertain"] is False and all(n is None or type(n) is int for n in (old,current))
                        and (seq is None if old is None else positive(seq) and seq == self.predecessor.receipt[3])
                        and change in remaining, "CSV_DRIFT")
                remaining.remove(change)
            offset += len(page["items"])
            require((positive(page["nextOffset"]) and page["nextOffset"] == offset) if remaining
                    else page["nextOffset"] is None, "CSV_REF")
        self.mark("differenze")

    def human(self, human):
        picker = human["decisionKind"] == "CHOOSE_FILE"
        require(picker or human["decisionKind"] in ("APPROVE_OR_REJECT","RECHECK"), "Azione THS")
        prefix = PICKER+"?handoff=" if picker else REVIEW+"?challenge="
        url = human["reviewUrl"]
        require(url.startswith(self.base+prefix), "Origine THS")
        ref = str(UUID(url[len(self.base+prefix):]))
        self.get(prefix+ref, page=True)
        if human["decisionKind"] == "RECHECK":
            require(self.approved and ref == self.challenge, "Riesame di altra pratica")
            path = REVIEW+"api/"+ref
            view = self.get(path)
            progress = visible_progress(self,view)
            if getattr(self,"continuation",None) and progress.get("anomalyReviewPending") is False:
                require(all(progress[k] == v for k,v in self.continuation.items()), "Ripresa anomalie diversa")
                return
            require(progress.get("anomalyReviewPending") is True, "Nessuna anomalia da riesaminare")
            self.continuation = dict(practiceRef=self.practice[1],revision=progress["revision"],
                                     outcomeReceiptRef=str(UUID(progress["outcomeReceiptRef"])),
                                     anomalyReviewPending=False)
            self.remember()
            reply = self.post(path+"/continue-visible",view,dict(expectedVersion=progress["lockVersion"],
                              revision=progress["revision"],outcomeReceiptRef=progress["outcomeReceiptRef"]))
            require(reply == self.continuation, "Ricevuta riesame anomalie")
            self.mark("anomalie")
            return
        if picker:
            require(not self.upload_started, "Secondo upload")
            self.mark("selettore")
            path = PICKER+"upload?handoff="+ref
            session = self.get(PICKER+"session")
            sheet = self.sample.sheet
            query = "&sheet=%d&header=%d" % sheet if sheet else ""
            preview = self.post(PICKER+"upload?preview=1&handoff="+ref+query, session, self.sample.raw, preview=True)
            if sheet:
                self.choice = excel_choice(self.sample, preview)
            else:
                require(preview["columns"] == self.sample.header, "Intestazioni anteprima CSV")
            self.upload_started = True
            self.handoff = None
            self.remember()  # after an interruption read the offered status, never reuse the picker
            answer = self.post(path, session, self.sample.raw, upload=True)
            if answer:
                require(answer["status"] == "STAGED" and answer["mediaType"] == "text/csv", "Staging CSV")
                self.asset = str(UUID(answer["assetId"]))
            self.mark("upload")
            self.remember()
        else:
            self.review(ref)

    def card(self, ref, *, new_catalog=False):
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
                and same_unit(source["unitProfileRef"], self.unit)
                and source["observed"]["fileHash"] == self.sample.table_hash
                and source["observed"]["rowCount"] == len(self.sample.rows)
                and source["projection"]["header"] == self.sample.header, "Profilo CSV")
        if self.catalog is None:
            # Recuperi follows the current THS catalogue, including earlier journeys' changes.
            pin = model["catalog"]
            self.catalog = dict(publicationSetId=uuid(pin["publicationSetId"]), catalogHash=hash_ref("sha256:"+pin["hash"].removeprefix("sha256:")))
        if new_catalog:
            # Follow only the replacement offered on the page.
            pin = model["catalog"]
            require(pin["publicationSetId"] != self.catalog["publicationSetId"]
                    and pin["hash"].removeprefix("sha256:") != self.catalog["catalogHash"].removeprefix("sha256:"),
                    "Catalogo precedente alla pubblicazione")
            self.catalog = dict(publicationSetId=str(UUID(pin["publicationSetId"])), catalogHash=pin["hash"])
        require((card["source_id"],card["onboarding_version_id"]) == self.practice
                and model["plan"]["roots"]["record"] == ADDRESS
                and model["catalog"]["hash"].removeprefix("sha256:") ==
                self.catalog["catalogHash"].removeprefix("sha256:"), "Pratica o catalogo")
        if self.sample.terms or self.catalog.get("liveFiles") or self.recoveries:
            require(model["catalog"]["publicationSetId"] == self.catalog["publicationSetId"], "Pubblicazione catalogo")
        return view

    def form_token(self, ref):
        """While a group is published the card is closed, but the answer renews the token of the page."""
        def read():
            self.login()
            r = self.ths.send(self.base+REVIEW+"api/"+ref, headers={"Accept":"application/json"}, expected=(200,412))
            body = r.json()
            require(r.status_code == 200 or (body.get("code") or body.get("detail")) == "THS_REVIEW_STALE_CARD"
                    # No state: the checks are over and the chat has yet to prepare the new card.
                    and body.get("state") in (None,"VERIFYING") and not body.get("closed"),
                    f"Scheda chiusa durante la pubblicazione: {body.get('state')} {body.get('closed')}")
            require(body.get("csrfHeader") and body.get("csrfToken"), "Pagina senza chiave di invio")
            return body
        return self.retry(read)

    def reopen(self, ref):
        """The card while its choices are verified: still open, being checked, or replaced."""
        def read():
            self.login()
            r = self.ths.send(self.base+REVIEW+"api/"+ref, headers={"Accept":"application/json"}, expected=(200,409,412))
            body = r.json()
            if r.status_code == 200:
                return body, None
            require(r.status_code == 412 and (body.get("code") or body.get("detail")) == "THS_REVIEW_STALE_CARD"
                    and not body.get("closed") and body.get("state") != "STALE", "Scheda chiusa durante la verifica")
            following = body.get("replacementChallengeId")
            return None, str(UUID(following)) if following else None
        return self.retry(read)

    def review(self, ref):
        if self.predecessor and not self.renamed and self.rename_command:
            return self.rename(None)
        if not self.meaning:
            if self.term_job:
                ref, view = self.terms(ref,None)
            else:
                view = self.card(ref)
                if self.predecessor and not self.renamed:
                    return self.rename(view["card"])
                if self.sample.terms:
                    require(not self.approved and self.saved is None, "Seconda revisione dei termini")
                    ref, view = self.terms(ref, view)
            card = view["card"]
            first = self.saved is None and not self.sample.terms
            require(first or self.sample.terms or self.noted and ref != self.first and not self.approved,
                    "Riesame senza nota")
            columns = selections(card,self.saved,self.sample.header,self.sample.public_fields,
                                 self.reuse,self.sample.date_reader)
            if first:
                self.first = ref
                self.mark("analisi")
                columns = columns[:-1]
            command = dict(contract="ouf.csv-meaning-selection.v1", configurationHash=card["configuration_hash"],
                           expectedVersion=card["lockVersion"], commandKey=self.command_id(ref+"/meanings"),
                           complete=not first, columns=columns)
            self.meaning = dict(ref=ref,command=command)
            self.remember()
        else:
            ref, command = self.meaning["ref"], self.meaning["command"]
            first,columns = not command["complete"],command["columns"]
            view = None
        reply = self.meaning.get("reply")
        while reply is None:
            if view is None:
                view, following = self.reopen(ref)
                if following:
                    reply = dict(state="IN_REVIEW",challengeId=following)
                    break
                if view is None:
                    self.pause(5)
                    continue
            reply = self.post(REVIEW+"api/"+ref+"/meanings", view, command)
            if reply["state"] != "VERIFYING":
                break
            # As the page does, read the card before sending again: the read opens the next one.
            self.pause(max(5, reply.get("retryAfter",0)))
            view = reply = None
        self.meaning["reply"] = reply
        self.remember()
        if first:
            require(reply["state"] == "SAVED" and reply["confirmed"] == len(columns), "Scelte parziali")
            self.saved = [{k:v for k,v in c.items() if k != "ordinal"} for c in columns]
        else:
            require(reply["state"] == "IN_REVIEW", "Verifica significati")
            ref = str(UUID(reply["challengeId"]))
        # A previous process may have sent the one human decision.
        if "decision" in self.meaning:
            view = self.get(REVIEW+"api/"+ref)
            card = view["card"]
            progress = card["progress"]
            if progress["state"] != "IN_REVIEW":
                proof = self.meaning["decision"]
                require(card["challenge_id"] == ref and card["configuration_hash"] == proof["configurationHash"]
                        and progress["revision"] == self.meaning["revision"]
                        and (progress["sourceId"],progress["onboardingVersionId"]) == self.practice
                        and progress["lockVersion"] >= proof["expectedVersion"]+1, "Ripresa di altra decisione")
                if first:
                    require(progress["state"] == "CHANGES_REQUESTED" and feedback(progress,self.sample.header[-1]),
                            "Nota non recuperata")
                else:
                    require(progress["challengeStatus"] == "CONFIRMED", "Conferma non recuperata")
                    self.challenge, self.approved = ref,True
                    self.mark("conferma")
                self.meaning = None
                return
        view = self.card(ref)
        card = view["card"]
        # The answer to the choices names the card. A card reached by reading names itself.
        require(card["lockVersion"] == reply.get("version",card["lockVersion"]), "Versione scheda")
        proof = dict(configurationHash=card["configuration_hash"], expectedVersion=card["lockVersion"])
        if first:
            selections(card, self.saved, self.sample.header, self.sample.public_fields)
            # The person shares this note with the assistant. A plain comment would stay private.
            note = dict(section="FIELD", target=self.sample.header[-1], agentNote=NOTE)
            self.meaning.update(decision=proof,revision=card["progress"]["revision"])
            self.remember()
            result = self.post(REVIEW+"api/"+ref+"/changes", view, dict(proof, reviewFeedback=[note]))
            require(result["state"] == "CHANGES_REQUESTED" and result["onboardingVersionId"] == self.practice[1]
                    and result["lockVersion"] == card["lockVersion"]+1 and feedback(result, self.sample.header[-1]),
                    "Modifica non registrata")
            self.meaning = None
            self.mark("modifiche")
            return
        model = card["rowModel"]
        leaves = {leaf["field"]:leaf for leaf in model["plan"]["leaves"]}
        require([c.get("choice") for c in card["meaningReview"]["columns"]] ==
                [dict((k,v) for k,v in c.items() if k != "ordinal") for c in columns], "Scelte confermate")
        key = leaves[self.sample.header[0]]["target"]
        if hasattr(self.sample,"identity"):
            require(key["role"] == "IDENTITY" and key["node"] == "record"
                    and key["propertyIri"] == LABEL_PROPERTY, "Chiave materiale non pubblicata")
        else:
            require(key["role"] == "LOCAL_KEY", "Chiave locale cambiata")
        plan = dict(
            settled=card["meaningReview"]["settled"] and model["result"]["status"] == "PASS",
            hash=card["configuration_hash"] == reply.get("configurationHash",card["configuration_hash"]),
            excluded=leaves[self.sample.header[-1]]["action"] == "EXCLUDE" and leaves[PRIVATE]["action"] != "EXCLUDE",
            restricted=leaves[PRIVATE]["dataAccessLabel"] == "RESTRICTED",
            open={k for k,v in leaves.items() if v["dataAccessLabel"] == "OPEN"} == set(self.sample.public_fields),
            label=leaves[LABEL]["target"]["propertyIri"] == LABEL_PROPERTY,
            postcode=leaves[PRIVATE]["target"]["propertyIri"] == ontopia.ONTO+"CLV/postCode",
            city=leaves[CITY]["target"]["propertyIri"] == ontopia.ONTO+"CLV/hasCity" and bool(leaves[CITY]["codelist"]),
            date=leaves[DATE]["reader"] == self.sample.date_reader)
        if not all(plan.values()):
            print("Motivo Piano finale", *(k for k,v in plan.items() if not v), flush=True)
        require(all(plan.values()), "Piano finale")
        if self.sample.restricted:
            require(all(v["dataAccessLabel"] == "RESTRICTED" for v in leaves.values()
                        if v["action"] != "EXCLUDE"), "Accesso non riservato")
        if self.sample.terms:
            self.published_terms = verified_terms(card, leaves)
            if self.reuse:
                require(self.published_terms == self.reuse, "Revisione non riutilizzata")
                empty_plan(self.get(REVIEW+"api/"+ref+"/term-plan"))
        outcome = card["progress"]["rowOutcome"]
        reasons = [dict(code=self.sample.reason,count=self.sample.held)] if self.sample.held else []
        require(outcome["rows"] == len(self.sample.rows) and outcome["entered"] == len(self.sample.accepted)
                and outcome["held"] == self.sample.held and outcome["reasons"] == reasons, "Quarantena")
        if self.sample.terms:
            sheet = self.get(REVIEW+"api/"+ref+"/rows")
            self.row_sheet = {k:sheet[k] for k in ("rows","held","entered","relations") if k in sheet}
            if self.sample.faults:
                cells = {item["row"]:item["cells"][0] for group in sheet["groups"] if group["held"]
                         for item in group["shown"]}
                require(cells[len(self.sample.rows)-1] == "" and cells[len(self.sample.rows)-2].endswith("…"),
                        "Chiave vuota o cella oltre misura non riconosciuta")
            actual = {item["row"] for group in sheet["groups"] if group["held"]
                      for item in group["shown"]}
            require(actual == set(range(len(self.sample.accepted),len(self.sample.rows))), "Righe in quarantena diverse")
        ready = {f for c in card.get("linksChoice",[]) if not c["local"] and not c["missing"] for f in c["fields"]}
        if ready:
            proof["shownLinkOrdinals"] = [i for i,f in enumerate(self.sample.header) if f in ready]
        require(card.get("termVerification") == "COMPLETE"
                and re.fullmatch("sha256:[0-9a-f]{64}",card.get("termReviewFingerprint","")), "Termini")
        proof["termReviewFingerprint"] = card["termReviewFingerprint"]
        if first_features.enabled("csvVersion"):
            mode = "REPLACE" if self.predecessor else "NEW"
            version = card.get("listVersion") or {}
            require(version.get("mode") == mode and version.get("confirmReplacement") is False,
                    "Versione o conferma di sostituzione inattesa")
            if self.predecessor:
                require(self.practice[0] == self.predecessor.practice[0]
                        and self.practice[1] != self.predecessor.practice[1], "Pratica di aggiornamento discordante")
                require(self.renamed and card["rowModel"]["revision"] >= self.renamed, "CSV_RENAME")
                self.differences(view,card["rowModel"]["revision"],version)
        if getattr(self,"exercise_references",False):
            self.reference(view)
        if self.catalog.get("liveFiles") and not self.predecessor:
            self.mark("locale")
        self.mark("riesame")
        self.meaning.update(decision=proof,revision=card["progress"]["revision"])
        self.remember()
        result = self.post(REVIEW+"api/"+ref+"/confirm", view, dict(proof, consentExpiresAt=None))
        require((result["state"] == "APPROVED" and result["lockVersion"] == card["lockVersion"]+1
                 or result.get("challengeStatus") == "CONFIRMED" and result["lockVersion"] >= card["lockVersion"]+1)
                and all(result[k] == card["progress"][k] for k in
                        ("sourceId","onboardingVersionId","basisHash","configurationHash","receiptRef","revision","profileHash")),
                "Ricevuta conferma")
        self.meaning = None
        self.challenge = ref
        self.approved = True
        self.mark("conferma")


    def reserved(self, nxt, selector, reopen):
        """No column is open: the chat gives neither data nor count, and says where the person can open them."""
        message = nxt.get("userMessage") or ""
        require(nxt["action"] == "BLOCKED" and nxt["reasonCode"] == "CSV_DATA_RESERVED"
                and self.base+DATA+"?practice="+self.practice[1] in message
                and all("«"+k+"»" in message for k in self.sample.header[:-1]), "Dati riservati in chat")
        progress = visible_progress(self, self.get(REVIEW+"api/"+self.challenge))
        receipt = (selector["sourceId"], selector["publicationRef"], None, 1, None, progress["represented"])
        require(progress["publicationRef"] == receipt[1] and receipt[-1] == len(self.sample.accepted)
                and self.receipt in (None,receipt), "Ricevuta del campione riservato")
        self.receipt = receipt
        self.next_step = None
        self.mark("riapertura" if reopen else "visibile")
        self.remember()

    def chat_counts(self, message):
        # MCP can shorten the message. Keep evidence of the counts only.
        for entered,held in re.findall(r"Righe(?: del file)?: (\d+) caricat[ae], (\d+) ferm[ae]\.",message):
            require((int(entered),int(held)) == (len(self.sample.accepted),self.sample.held),
                    "Conteggio delle righe in chat diverso dal campione")
            self.told_rows = True
        for entered,held in re.findall(r"[Pp]uoi leggere (\d+) oggett[oi]; (\d+) rig(?:a è|he sono) in attesa di correzione\.",message):
            require((int(entered),int(held)) == (len(self.sample.accepted),self.sample.held),
                    "Conteggio delle righe in chat diverso dal campione")
            self.told_rows = True
        for long,short in re.findall(r"Valori dubbi al caricamento: (\d+)\.|\b(\d+) valor[ei] dubb(?:io|i)\.",message):
            require(int(long or short) == int(self.sample.faults), "Conteggio dei valori dubbi in chat")
            self.told_pending = True

    open_chat = None
    told_step = None

    def keep_chat(self):
        """The open chat waits while the person is on the page. The mandate moves only with a chat that asks."""
        card = "source.onboarding.review.prepare"
        steps = (WAIT,READ,"source.onboarding.read",card)
        step = self.open_chat or self.next_step
        require(step and step["tool"] in steps, "La chat non aspetta la scheda")
        if step["tool"] == card:
            args = step["arguments"]
            require((args["sourceId"],args["onboardingVersionId"]) == self.practice and args["analysisId"] == self.analysis
                    and args["unitProfileRef"] == self.unit, "Scheda di altra pratica")
        result = self.rpc("tools/call", name=step["tool"], arguments=step["arguments"])
        body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        nxt = body.get("next") or {}
        print("Motivo Chat", step["tool"], *(body.get("code"),nxt.get("action"),nxt.get("reasonCode"),nxt.get("tool")), flush=True)
        # Only the offered reads and the new card. Anything else belongs to the main loop, after the person's choice.
        self.open_chat = nxt if nxt.get("tool") in steps and isinstance(nxt.get("arguments"),dict) else None
        return poll_delay(body,nxt)

    def follow(self, reopen=False, *, until_started=False):
        step = (dict(tool=READ, arguments=dict(analysisId=self.analysis, view="ROW_MODEL")) if reopen
                else dict(tool=UPLOAD, arguments={}))
        selector = pending = None
        if not reopen and self.next_step:
            step, pending = self.next_step, self.pending
            selector = getattr(self,"selector",None)
            if self.handoff:
                self.human(self.handoff)
                self.handoff = None
                self.remember()
        while True:
            name, args = step["tool"], step["arguments"]
            require(name in self.tools & TOOLS, "Strumento fuori manifesto")
            if name == UPLOAD:
                require(not self.upload_started, "Handoff gia aperto")
            if name in (DECIDE, "source.file.profile", "source.analysis.plan", "source.onboarding.review.prepare"):
                key = args["commandKey"]
                # The answer uses the same command key as the question. It may add only csvChoice.
                identity = (key, name == "source.analysis.plan" and "csvChoice" in args)
                require(key and self.keys.setdefault(identity, (name,args)) == (name,args), "Comando cambiato")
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
            if name == DECIDE and "csvPlan" in args and not cited(args):
                self.plan = args["csvPlan"]
            if name == SEARCH:
                require(selector in (None,args), "Selettore cambiato")
                require(self.approved and (args["sourceId"],args["practiceRef"]) == self.practice
                        and args["canonicalType"] and args["publicationRef"], "Selettore UDP")
                self.selector = selector = args
            result = self.rpc("tools/call", name=name, arguments=args)
            body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
            obs = (body.get("observation") or {}) if name == WAIT else body
            if (until_started and name in ("source.analysis.plan", WAIT, READ)
                    and obs.get("analysisId") and not result.get("isError")):
                require(self.upload_started and self.asset and body["next"]["action"] != "DONE",
                        "Analisi non avviata")
                self.analysis = obs["analysisId"]
                return
            data = obs.get("data") or {}
            for part in (obs,data):
                if "rowOutcome" in part:
                    self.chat_rows = part["rowOutcome"]
                if self.sample.faults and (part.get("loadOutcome") or {}).get("hasPending"):
                    # The chat knows the column that waits for a person, never the value or how many.
                    require(self.sample.header.index(ENUM) in part["loadOutcome"]["pendingOrdinals"], "Colonna dubbia in chat")
                    self.told_pending = True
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
            seen = ("riapertura" if reopen else "chat", name, body.get("code"), nxt.get("action"), nxt.get("reasonCode"))
            if seen != self.told_step:
                # Names and codes only, once per change: an endless wait must say what it waits for.
                print("Motivo Chat", *seen, flush=True)
                self.told_step = seen
            if self.sample.terms and self.approved:
                self.chat_counts(nxt.get("userMessage") or "")
            if self.sample.restricted and name == SEARCH:
                self.reserved(nxt, selector, reopen)
                return
            if nxt["action"] == "BLOCKED" and nxt.get("reasonCode") in (
                    "CSV_RUN_HELD","CSV_INVALID","CSV_BLOCKED","CSV_LOT_STOPPED",
                    "EXECUTION_BLOCKED","HELD","REJECTED","REVOKED","CANCELLED"):
                # B134. Do not follow a stale tool alternative or echo untrusted text.
                message = nxt.get("userMessage")
                require(isinstance(message,str) and len(message.split()) >= 5 and message != message.upper(),
                        "Fermo definitivo senza motivo leggibile. Verificare la scheda THS")
                invalid = "contenuto non" in message.casefold() and "valid" in message.casefold()
                if nxt["reasonCode"] in ("CSV_INVALID","CSV_RUN_HELD"):
                    require(invalid, "Contenuto non valido senza motivo leggibile. Verificare la scheda THS")
                if nxt["reasonCode"] == "EXECUTION_BLOCKED":
                    require(invalid or any(cause in message.casefold() for cause in (
                        "conflitto","rifiutato","cambiato","diverso","scaduto","revocata",
                        "non sono coerenti","sostituito","non è più")),
                        "Fermo definitivo senza motivo leggibile. Verificare la scheda THS")
                if invalid:
                    raise ValueError("Caricamento fermo. Il contenuto non e valido. Verificare il file")
                raise ValueError("Caricamento fermo. Consultare il motivo in chat e verificare la scheda THS")
            if nxt["action"] == "DONE":
                require(not result.get("isError") and selector and nxt["outcome"] == "SUCCEEDED", "Fine prematura")
                if name == WAIT and "lotId" not in obs:
                    # As in the pilot, a wait can announce availability without the six-field receipt.
                    step = dict(tool=SEARCH, arguments=selector)
                    continue
                require(obs["publicationRef"] == selector["publicationRef"] and obs["state"] == "VISIBLE"
                        and type(obs["count"]) is int and obs["count"] == len(self.sample.accepted)
                        and type(obs.get("heldRows")) is int and obs["heldRows"] == self.sample.held
                        and type(obs["sequenceNo"]) is int
                        and obs["sequenceNo"] == (self.predecessor.receipt[3]+1 if self.predecessor else 1)
                        and re.fullmatch("sha256:[0-9a-f]{64}", obs["visibleHash"]), "Ricevuta UDP")
                receipt = (selector["sourceId"], obs["publicationRef"], str(UUID(obs["lotId"])),
                           obs["sequenceNo"], obs["visibleHash"], obs["count"])
                require(self.receipt in (None,receipt), "Lotto cambiato alla riapertura")
                if self.sample.terms:
                    require(not self.sample.faults or self.told_pending, "Valori dubbi non detti in chat")
                    check_quarantine(self.sample,self.chat_rows,self.row_sheet,obs)
                    require(not self.sample.held or self.told_rows, "Righe caricate e ferme non dette in chat")
                self.receipt = receipt
                self.next_step = None
                self.mark("riapertura" if reopen else "visibile")
                self.remember()
                return
            if (nxt.get("reasonCode") == "DESTINATION_REQUIRED"
                    and "?view=destinations" in nxt.get("userMessage","")):
                require(name == "source.analysis.plan" and not reopen, "CSV_REF")
                step = self.destination(nxt,args)
            else:
                try:
                    step = choose(nxt, self.plan, replace=bool(self.predecessor), identity=getattr(self.sample,"identity",None))
                except ValueError:
                    print("Motivo scelta", *offer_shape(name, nxt), flush=True)
                    raise
            if "csvChoice" in step["arguments"] and step["arguments"] != args and not pending:
                answer = step["arguments"]
                require(nxt.get("reasonCode") == "DESTINATION_REQUIRED" and name == "source.analysis.plan"
                        and "csvChoice" not in args and answer == dict(args, csvChoice=answer["csvChoice"]),
                        "Scelta di un altro piano")
            if result.get("isError") and step["tool"] == DECIDE:
                require(step["arguments"] != args and nxt.get("alternatives"), "Ripetizione comando rifiutato")
            elif reopened_draft(name,nxt,step):
                pass  # The draft moved during a read. MCP asks to read it again from the start.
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
            if not reopen:
                self.next_step = dict(tool=step["tool"],arguments=step["arguments"])
                self.pending = pending
            if humans:
                require(len(humans) == 1 and not reopen and step["tool"] in (WAIT,READ,UPLOAD+".status",
                        "source.onboarding.read"), "Continuazione THS")
                if same_handoff(name,body,humans[0],getattr(self,"answered",None)):
                    # The minute is spent, so MCP repeats the link without reading the decision.
                    self.remember()
                    self.pause(max(20,poll_delay(body,nxt,step)))
                    continue
                self.handoff = humans[0]
                if self.recoveries and self.handoff["decisionKind"] != "CHOOSE_FILE":
                    expected = "CSV_VISIBLE_ANOMALIES" if self.approved else "CSV_PARTIAL_REVIEW"
                    require(nxt.get("reasonCode") == expected, "Passo di quarantena assente")
                self.remember()
                self.human(self.handoff)
                self.answered = humans[0]["reviewUrl"]
                self.handoff = None
            if not reopen:
                self.remember()
            self.pause(poll_delay(body,nxt,step))

    def denied_chat(self):
        self.rpc("tools/call",reader=Lab(self.ths.root,self.ths.site),name=READ,
                 arguments=dict(analysisId=self.analysis,view="ROW_MODEL"))

    def denied_reader(self):
        reader = Lab(self.ths.root,self.ths.site)
        reader.send(reader.login(self.base+"/oauth2/authorization/ouf-ths",
                                 self.base+"/login/oauth2/code/ouf-ths","lettore"))
        response = reader.send(self.base+REVIEW+"api/"+self.challenge+"/values?from=0",
                               headers={"Accept":"application/json"},expected=(403,404))
        self.sample.private(response.content)
        self.sample.private(json.dumps(dict(response.headers)))
        require(response.status_code in (403,404), "Il lettore ha aperto le celle del titolare")

    def protected(self):
        query = "?practice="+str(UUID(self.practice[1]))
        self.get(DATA+query, page=True)
        if self.sample.restricted:
            # Nothing is open, so there are no rows to show. The same page still
            # says what is closed and lets the approver change it or withdraw.
            self.login()
            r = self.retry(lambda: self.ths.send(self.base+DATA+"api/rows"+query, headers={"Accept":"application/json"},
                                                 expected=(404,)))
            require(r.status_code == 404 and _json(r.content,"rows")["code"] == "CSV_GENERATION_NOT_VISIBLE",
                    "Righe riservate esposte")
            page = self.withdrawal_page()
            require(not page["selected"] and page["state"]["bundleRef"] == self.receipt[1], "Colonne aperte")
            self.mark("protetta")
            return
        page = self.get(DATA+"api/rows"+query)
        require(page["count"] == self.receipt[-1] and page["identity"] and not page.get("nextCursor")
                and len(page["columns"]) == len(page["verified"]), "Pagina protetta")
        rows = page["rows"]
        if page.get("groups"):
            require(len(rows) == len(page["groups"]), "Gruppi protetti")
            rows = list(zip(rows,page["groups"]))
        if not self.sample.restricted:
            self.sample.contents(rows)
        self.sample.private(json.dumps(page))
        self.sample.clean(json.dumps(rows))
        self.mark("protetta")

    def withdrawal_page(self):
        page = self.get(DATA+"api/visibility?practice="+str(UUID(self.practice[1])))
        card = page["withdrawal"]
        require(card["practice"] == self.practice[1] and card["bundleRef"] == self.receipt[1]
                and card["rows"] == self.receipt[-1], "Scheda di ritiro")
        self.sample.private(json.dumps(page))
        return page

    def state(self, expected):
        # As in the browser, only the first read asks for a new verification.
        # Asking again at every poll would restart it before it can end.
        refresh = "&refresh=true"
        while True:
            page = self.get(OPEN+"?practice="+self.practice[1]+refresh)
            refresh = ""
            require(page.get("result") != "REFUSED", "Bozza rifiutata")
            if page.get("form") and not any(page.get(k) for k in ("pending","waiting","verifying","stopping")):
                require(page["state"]["bundleRef"] == self.receipt[1], "Bundle internet")
                if expected(page):
                    return page
            print("Motivo Dati aperti", " ".join(k for k in ("pending","waiting","verifying","stopping","reason","state","form")
                                                  if page.get(k)) or "vuoto", flush=True)
            self.pause(5)

    @property
    def public_name(self):
        return self.sample.name + ("-bis" if self.predecessor and first_features.enabled("csvPublicLinks") else "")

    @property
    def included(self):
        return self.sample.accepted[:-1] if self.exclusion else self.sample.accepted

    @property
    def outside(self):
        return self.sample.held + int(bool(self.exclusion))

    def continuity(self, rows):
        old = self.predecessor
        require(len(rows)-1 == len(self.included), "CSV_REF")
        before = {r[0]:r[1] for r in old.sample.accepted}
        for key,label,*_ in self.included:
            first = public_objects.sample_row(old.preview,LABEL,before[key])
            current = public_objects.sample_row(rows,LABEL,label)
            require(first[:2] == current[:2], "CSV_DRIFT")

    def unavailable(self):
        old = self.predecessor
        dataset = self.base+"/opendata/"+old.public_name
        ceased = public_objects.sample_row(old.preview,LABEL,old.sample.accepted[-1][1])
        excluded = public_objects.sample_row(old.preview,LABEL,self.sample.accepted[-1][1])
        require(excluded[0] == self.exclusion["id"], "CSV_DRIFT")
        key = self.command_id("absent")
        require(all(r[0] != key for r in old.preview[1:]), "CSV_DRIFT")
        missing = [key,ceased[1].rsplit("/",1)[0]+"/"+key,*ceased[2:]]
        baseline = None
        for row,stage in ((missing,"inesistente"),(excluded,"escluso"),(ceased,"ritirato")):
            reply = self.retry(lambda: public_objects.check(self.anonymous,dataset,old.preview[0],row,withdrawn=True))
            if baseline is None:
                baseline = reply
            require(reply == baseline, "OPEN_DATA_DRAFT_CHANGED")
            self.mark(stage)

    @staticmethod
    def _check_open(stage, **conditions):
        # Only literal labels, booleans and (actual, expected) counts. The CI
        # exception handler suppresses free text, so emit the diagnosis here.
        failed = []
        for name, check in conditions.items():
            if isinstance(check, tuple):
                actual, expected = check
                if type(actual) is not int or not 0 <= actual < 2**63:
                    failed.append(f"{name}=INVALID/{expected}")
                elif actual != expected:
                    failed.append(f"{name}={actual}/{expected}")
            elif check is not True:
                failed.append(name)
        if failed:
            print("Motivo Dati aperti", stage, *failed, flush=True)
            require(False, stage)

    def _check_draft(self, page, answers):
        # A card already names a sealed edition. HELD rows need a decision,
        # not another read of the same draft.
        draft = page["state"].get("draft") or {}
        self._check_open("draft", ready=page.get("ready") is True, input=page.get("input") == answers,
                         rows=(draft.get("rows"),len(self.included)),
                         notIncluded=(draft.get("notIncluded"),self.outside), toDecide=(draft.get("toDecide"),0))
        return draft

    def publish(self):
        practice = self.practice[1]
        page = self.state(lambda p: True)
        form, state = page["form"], page["state"]
        previous = self.predecessor and self.base+"/opendata/"+self.predecessor.public_name
        published = (state.get("published") or {}).get("url")
        if self.publication and self.publication.get("approvedHash"):
            if not published or published == previous and page.get("cardHash"):
                require(page.get("cardHash") == self.publication["approvedHash"], "Bozza cambiata alla ripresa")
                self._check_draft(page, self.publication["input"])
                self.approve_open(page)
            return self.verify_live()
        self._check_open("publication", published=not published or published == previous,
                         cardHash=bool(self.publication) or not page.get("cardHash"),
                         person=not form["person"], organization=not form["organization"])
        columns, accepted = [], []
        for c in form["columns"]:
            if c["field"] not in self.sample.public_fields:
                require(not c["open"], "Apertura inattesa")
                continue
            self._check_open("column", open=c["open"] is True, personal=not c["personal"])
            key = dict(node=c["node"], iri=c["iri"])
            columns.append(dict(key, header=c["field"]))
            # Only the generated, non-personal address fields can be cleared.
            for flag, signal in (("location","LOCATION"),("warning","HEADER")):
                if c[flag]:
                    accepted.append(dict(key, signal=signal))
        require([c["header"] for c in columns] == self.sample.public_fields, "Colonne internet")
        self._check_open("catalog", theme="REGI" in form["themes"], frequency="IRREG" in form["frequencies"],
                         offices=(len(form["offices"]),1))
        answers = dict(title=self.public_name, name=self.public_name, description="Indirizzi artificiali di prova",
                       office=next(iter(form["offices"])), frequency="IRREG", theme="REGI",
                       territorial="YES", hvd="NO", category="", answer="THINGS",
                       reason="Solo indirizzi sintetici senza persone", rows=[], columns=columns, accepted=accepted)
        if not self.publication:
            self.publication = dict(practice=practice, commandId=self.command_id("prepare"), input=answers,
                                    removed=[],draftVersion=page["draftVersion"],baseHash=state["stateHash"],
                                    baseNumber=state["number"],visibilityHash=page["visibilityHash"])
            self.remember()
        if self.exclusion:
            answers["rows"] = [self.exclusion]
        # A lost response to the second preparation may leave either draft visible.
        old_card = page.get("cardHash") if self.exclusion and page.get("input") != answers else None
        if not page.get("cardHash") or old_card:
            self._check_open("CSV_DRIFT", input=self.publication["input"] == answers,
                             draftVersion=page["draftVersion"] == self.publication["draftVersion"])
            prepared = self.post(OPEN+"/prepare",page,self.publication)
            require(prepared["commandId"] == self.publication["commandId"], "Ricevuta bozza")
        page = self.state(lambda p: p.get("cardHash") and p["cardHash"] != old_card)
        if self.sample.terms:
            check_rule(page["rule"],self.published_terms)
        draft = self._check_draft(page, answers)
        preview = self.post(OPEN+"/preview", page, dict(practice=practice, cardHash=page["cardHash"],
                            draftHash=draft["draftHash"], part="FILE", cursor=None))
        self._check_open("preview", nextCursor=not preview["nextCursor"], draftHash=preview["draftHash"] == draft["draftHash"])
        header = preview["header"]
        self._check_open("header", label=LABEL in header, date=DATE in header, cityUri=CITY+"_uri" in header)
        if first_features.enabled("csvPublicLinks"):
            self.preview = public_objects.preview(self.base+"/opendata/"+self.public_name, preview)
        else:
            self.preview = [preview["header"], *[[i["id"],*i["values"]] for i in preview["items"]]]
        for row in self.preview[1:]:
            require(row[preview["header"].index(CITY+"_uri")], "Comune non riconosciuto")
            if row[preview["header"].index(LABEL)] == self.sample.rows[0][1]:
                require(not row[preview["header"].index(DATE)], "Data non valida")
        if self.sample.terms:
            self.concepts = term_values(self.sample,self.preview)
            if self.reuse:
                require(self.concepts == self.previous_concepts, "Concetti diversi al riuso")
        self.sample.contents(self.preview[1:], excluded=bool(self.exclusion))
        self.sample.clean(json.dumps(self.preview))
        if first_features.enabled("csvPublicLinks"):
            if self.predecessor:
                self.continuity(self.preview)
                if not self.exclusion:
                    # Use the actual FILE preview proof, just like "Lascia fuori".
                    row = public_objects.sample_row(self.preview,LABEL,self.sample.accepted[-1][1])
                    item, = [i for i in preview["items"] if i["id"] == row[0]]
                    self.exclusion = dict(id=row[0],valueHash=item["valueHash"],publish=False)
                    self.publication = dict(practice=practice, commandId=self.command_id("exclude"),
                                            input=dict(answers,rows=[self.exclusion]),removed=[],
                                            draftVersion=page["draftVersion"],baseHash=page["state"]["stateHash"],
                                            baseNumber=page["state"]["number"],visibilityHash=page["visibilityHash"])
                    self.remember()
                    return self.publish()
            self.file_preview = preview
        self.mark("anteprima")
        self.publication["approvedHash"] = page["cardHash"]
        self.remember()
        self.approve_open(page)
        self.verify_live()

    def approve_open(self,page):
        command = self.command_id("decide")
        practice = self.practice[1]
        approved = self.post(OPEN+"/decide", page, dict(practice=practice, commandId=command,
                                           cardHash=page["cardHash"], decision="APPROVE"))
        require(approved["commandId"] == command, "Ricevuta pubblicazione")

    def verify_live(self):
        previous = self.predecessor and self.base+"/opendata/"+self.predecessor.public_name
        live = self.state(lambda p: p["state"].get("published")
                          and p["state"]["published"]["url"] != previous)["state"]
        published = live["published"]
        self._check_open("live", status=live["status"] == "ACTIVE", rows=(published.get("rows"),len(self.included)),
                         notIncluded=(published.get("notIncluded"),self.outside),
                         url=published["url"] == self.base+"/opendata/"+self.public_name)
        self.live = live
        self.mark("pubblicazione")

    def rdf(self, graph):
        by_id = {node["@id"]:node for node in graph}
        require(len(by_id) == len(graph), "Oggetto RDF duplicato")
        for field,unit in UNITS.items():
            term = self.published_terms[field]
            prop, published = by_id[term["iri"]], term["term"]["unit"].get("iri")
            if published:
                require([v["@id"] for v in prop[MEASURE]] == [published]
                        and [v["@value"] for v in by_id[published][RDFS_LABEL]] == [unit], "Unita RDF scambiata")
            else:
                require([v["@value"] for v in prop[COMMENT]] == ["Unità di misura in "+unit],
                        "Unita RDF scambiata")
        expected = {r[1]:r for r in self.sample.accepted}
        for node in graph:
            addresses = node.get(ontopia.ONTO+"CLV/fullAddress")
            if not addresses:
                continue
            row = expected.pop(addresses[0]["@value"],None)
            require(row and len(addresses) == 1, "Indirizzo RDF inatteso")
            for field in UNITS:
                values = node[self.published_terms[field]["iri"]]
                require(values == [{"@type":INTEGER,"@value":row[self.sample.header.index(field)]}],
                        "Quantita RDF diversa")
            concept = self.concepts.get(row[self.sample.header.index(ENUM)])
            require(node.get(self.published_terms[ENUM]["iri"],[]) == ([{"@id":concept}] if concept else []),
                    "Concetto RDF diverso")
        require(not expected, "Righe RDF mancanti")

    def public(self):
        name = self.public_name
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
                    if self.file_preview:
                        from scripts.a5 import ingresso
                        ingresso.verify_csv(self.live,self.file_preview,self.receipt[1],self.base+"/opendata/"+name,
                                            len(self.included),self.outside,response.content,objects=True)
                return response.content.decode("utf-8-sig")
            text = self.retry(read)
            self.sample.clean(text)
            if kind == "jsonld":
                graph = json.loads(text)
                self.sample.clean(json.dumps(graph,ensure_ascii=False))
                if self.sample.terms and "/dati." in path:
                    self.rdf(graph)
            if kind == "rdf":
                ElementTree.fromstring(text)
            if "/dati." in path:
                require(all(row[1] in text for row in self.included), "Contenuto pubblico incompleto")
                if self.exclusion:
                    require(self.sample.accepted[-1][1] not in text and
                            self.predecessor.sample.accepted[-1][1] not in text, "OPEN_DATA_DRAFT_CHANGED")
                if kind == "csv":
                    rows = list(csv.reader(io.StringIO(text)))
                    require(rows == self.preview and len(rows) > 1, "CSV diverso dalla bozza")
                    if first_features.enabled("csvPublicLinks"):
                        dataset = self.base+"/opendata/"+name
                        public_objects.distribution(dataset, rows[0], rows[1:])
                        if self.predecessor:
                            self.continuity(rows)
                            self.unavailable()
                            previous = self.predecessor
                            row = public_objects.changed(previous.preview, rows, LABEL,
                                                         previous.sample.rows[1][1], self.sample.rows[1][1])
                        else:
                            row = public_objects.sample_row(rows, LABEL, self.sample.rows[1][1])
                        self.retry(lambda: public_objects.check(self.anonymous, dataset, rows[0], row))
                        self.mark("indirizzo")
            else:
                require(name in text, "Voce pubblica assente")
                if path == name or path.startswith("catalogo."):
                    require(all(name+"/dati."+ext in text for ext in ("csv","jsonld","ttl")), "Distribuzioni")
                if path == name:
                    require(f"{len(self.included)} righe, {self.outside} righe non incluse" in text,
                            "Conteggio esportazione")
                    if self.sample.terms:
                        check_fields(text,self.sample,self.published_terms)
                    else:
                        # The page lists the columns, or describes them in a table when a meaning was verified.
                        rows = re.findall(r'<li>'+re.escape(DATE)+r'\b(.*?)</li>|<th scope="row">'+re.escape(DATE)
                                          +r'</th>(.*?)</tr>',text,re.S)
                        require(len(rows) == 1 and "(1 cella non riconosciuta)" in "".join(rows[0]), "Conteggio data")
            self.mark(("catalogo" if path.startswith("catalogo.") else "")+(kind if kind in media else "pagina"))


def installed_module(folder, name, doc):
    from scripts.a5.services import A2
    from tools.site_profile import window
    batch = load(folder/"d213.json")
    plan = batch["modules"][name]
    proof = window.install_receipt(batch, A2/"state", name)
    require(proof and plan == load(folder/(name+".json")) and plan["module"] == name
            and doc["Id"] == proof["cid"] and doc["Image"] == proof["imageId"] == plan["ci"]["imageId"]
            and doc["Config"]["Labels"]["ouf.install.plan"] == proof["planSha256"], "Servizio estraneo")
    return batch


def resume_module(batch, name, rt, before):
    from scripts.a5.services import A2
    from tools.site_profile import recovery
    # On a real machine the periodic maintenance holds the same lock for a few seconds.
    end = time.monotonic()+120
    while True:
        try:
            recovery.resume_modules(batch, A2/"state", roles={name})
            break
        except BlockingIOError:
            if time.monotonic() > end:
                raise
            time.sleep(2)
    current = rt.inspect(batch["modules"][name]["container"])
    require(current["Id"] == before[0] and current["State"]["Running"]
            and current["State"]["StartedAt"] != before[1], "Riavvio")
    return current["State"]["StartedAt"]


def restart_service(pilot, root, lab, name, containers):
    require(name in ("onboarding","mcp"), "Servizio inatteso")
    folder = root/("live" if name == "mcp" else "created")
    plan = load(folder/(name+".json"))
    rt = lab.instance.Docker(plan)
    doc = rt.inspect(plan["container"])
    batch = installed_module(folder,name,doc)
    cid = doc["Id"]
    if not hasattr(pilot,"restarts"):
        pilot.restarts = {}
    if name not in pilot.restarts:
        require(cid in containers and doc["State"]["Running"], "Servizio fermo prima della prova")
        pilot.restarts[name] = [cid,doc["State"]["StartedAt"]]
        pilot.remember()
    before = pilot.restarts[name]
    require(before[0] == cid, "Container cambiato durante la ripresa")
    if doc["State"]["Running"] and before[1] == doc["State"]["StartedAt"]:
        lab.docker("stop", "--time", "15", cid, timeout=30)
    since = resume_module(batch,name,rt,before)
    pilot.retry(lambda: lab.health(folder, name))
    current = rt.inspect(plan["container"])
    require(current["Id"] == cid and current["State"]["StartedAt"] == since, "Riavvio")


class TermPilot(Pilot):
    def __init__(self, root, site, lab, previous=None, *, sample=None, deadline=None):
        super().__init__(root, site, lab.refresh, sample=sample or Sample(terms=True,faults=bool(previous)),
                         reuse=previous.published_terms if previous else None, deadline=deadline)
        self.root, self.lab = root, lab
        if previous:
            self.catalog = previous.catalog
            self.previous_concepts = previous.concepts

    def terms(self, ref, view):
        url = REVIEW+"api/"+ref+"/term-plan"
        plan = self.get(url)
        if self.term_job:
            require(self.term_job["ref"] == ref, "Sfida dei significati diversa")
            if plan["state"] != "DONE":
                view = self.form_token(ref)
        else:
            empty_plan(plan)
        if self.reuse:
            return ref, view
        def command(path, payload):
            key = url+path+"/"+str(plan["version"])+"/"+json.dumps(payload,sort_keys=True)
            return self.post(url+path, view, dict(contract=TERM_PLAN, requestId=self.command_id(key),
                             expectedVersion=plan["version"], **payload))

        if not self.term_job:
            offered = view["card"]["meaningReview"]["columns"]
            require([c["title"] for c in offered] == self.sample.header
                    and all(o["label"].startswith(GENERIC) for c in offered if c["title"] in NEW for o in c["options"])
                    and any(c["options"] for c in offered if c["title"] in PUBLIC),
                    "Servono tre colonne senza proposta e una scheda esistente")
            require(plan["canPropose"] and plan["canSearch"] and plan["canReview"] and plan["canPublish"],
                    "Permessi proposta")
            for label in LABELS.values():
                result = command("",dict(query=label))
                empty_plan(result)
                require(not any(item["label"].casefold() == label for item in result["results"]["items"]),
                        "Significato gia pubblicato")
            values = self.get(REVIEW+"api/"+ref+"/values?from="+str(self.sample.header.index(ENUM)))
            self.term_job = dict(ref=ref,columns=proposals(self.sample,values["columns"][0]))
            self.remember()
        columns = self.term_job["columns"]
        if not plan["version"]:
            empty_plan(plan)
            plan = command("",dict(columns=columns))
        identity = self.term_job.setdefault("id",str(UUID(plan["planId"])))
        decided = plan["state"] in ("PUBLISHING","REFRESHING","DONE")
        if decided:
            require(plan.get("choice") == "APPROVED" and plan["hash"] == self.term_job["hash"],
                    "Decisione ripresa diversa")
            if not self.term_job.get("restarted"):
                self.interrupt()
                self.term_job["restarted"] = True
                self.remember()
                view = self.form_token(ref)
                plan = self.get(url)
        while True:
            require(plan["planId"] == identity and plan["originalChallenge"] == ref
                    and (plan["state"] == "DONE" or plan["columns"] == columns), "Gruppo cambiato")
            action, payload = term_action(plan, decided)
            if action == "done":
                replacement = str(UUID(plan["replacementChallengeId"]))
                self.term_job = None
                self.mark("significati")
                return replacement, self.card(replacement,new_catalog=True)
            if action == "get":
                delay = self.keep_chat() if plan.get("awaitingCsv") else 0
                self.pause(max(5,delay))
                plan = self.get(url)
                continue
            if plan.get("reason") == "WAITING":
                self.pause(max(1,datetime.fromisoformat(plan["retryAt"]).timestamp()-time.time()))
            previous = plan["version"]
            if action == "/decision":
                self.term_job["hash"] = payload["expectedContentHash"]
            self.remember()
            plan = command(action,payload)
            if plan.pop("reread",False):
                continue
            require(plan["version"] > previous or plan.get("reason") == "WAITING"
                    or action == "/decision" and plan["state"] == "READY", "Piano fermo")
            if action == "/decision":
                if plan["state"] == "READY" and plan["version"] == previous:
                    # No effect on the page. A new process can reconcile the same request ID.
                    raise TimeoutError("Attesa decisione del gruppo")
                require(plan["state"] == "PUBLISHING" and plan["choice"] == "APPROVED"
                        and plan["hash"] == payload["expectedContentHash"], "Decisione non acquisita")
                decided = True
                self.interrupt()
                # Login and CSRF are fresh. Only the server knows the next operation.
                view = self.form_token(ref)
                restored = self.get(url)
                require(restored["planId"] == identity and restored["hash"] == plan["hash"]
                        and restored["choice"] == "APPROVED" and restored["version"] >= plan["version"],
                        "Decisione persa al riavvio")
                self.term_job["restarted"] = True
                self.remember()
                plan = restored
                self.mark("ripresa")

    def human(self,human):
        publication = self.sample.faults and human["decisionKind"] == "APPROVE_OR_REJECT"
        if not (publication and self.approved):
            super().human(human)
        if publication and self.approved:
            # Restart between confirmation and visibility.
            # The next operation is the already offered wait, with no new approval.
            containers = set(self.lab.docker("ps","-q","--no-trunc").splitlines())
            restart_service(self,self.root,self.lab,"onboarding",containers)
            self.ths = Lab(self.root,self.ths.site)
            self.renew = 0

    def interrupt(self):
        containers = set(self.lab.docker("ps","-q","--no-trunc").splitlines())
        for name in ("onboarding","mcp"):
            restart_service(self,self.root,self.lab,name,containers)
        self.chat = Lab(self.root,self.chat.site)
        self.ths = Lab(self.root,self.ths.site)
        self.renew = 0
        self.discover()


def check_fields(text,sample,terms):
    for field in (DATE,*NEW):
        rows = re.findall(r'<th scope="row">'+re.escape(field)+r'</th>(.*?)</tr>',text,re.S)
        require(len(rows) == 1, "Campo assente dal catalogo")
        row = html.unescape(rows[0])
        unread = field == DATE or field == ENUM and sample.faults
        counts = re.findall(r"\(([0-9]+) cell[ae] non riconosciut[ae]\)",row)
        require(counts == (["1"] if unread else []), "Conteggio celle non riconosciute")
        if field in UNITS:
            # A unit already published in the catalog is a link to it.
            require(terms[field]["iri"] in row and re.search(r"<td>(?:<a [^>]*>)?"+UNITS[field]+r"(?:</a>)?</td>",row),
                    "Unita nel catalogo")


def check_quarantine(sample,summary,rows,receipt,*,udp=0,links=0):
    # The THS count precedes delivery. A rejected row reduces visibility,
    # a missing relation does not. A count alone cannot identify the cause.
    total = len(sample.rows)
    require(rows["rows"] == total and rows["entered"] == total-sample.held and rows["held"] == sample.held
            and summary["status"] == ("PARTIAL" if sample.held else "NONE")
            and summary["reasons"] == ([sample.reason] if sample.held else []), "Quarantena chat e THS")
    relations = rows.get("relations",{})
    require(summary.get("heldRelations",0) == relations.get("held",0) == links and
            (not links or [(g["code"],g["count"]) for g in relations["groups"]] == [("NO_MATCH",links)]),
            "Collegamenti mancanti")
    require(receipt["count"] == rows["entered"]-udp and receipt["heldRows"] == rows["held"]+udp,
            "Conteggi UDP diversi dalla scheda")


def visible_progress(pilot,view):
    card = view["card"]
    progress = card["progress"]
    require(card["challenge_id"] == pilot.challenge and progress["challengeStatus"] == "CONFIRMED"
            and (progress["sourceId"],progress["practiceRef"]) == pilot.practice
            and progress["state"] == "VISIBLE", "Identita della ricevuta THS")
    sample = pilot.sample
    outcome = progress["rowOutcome"]
    require(progress["rowCount"] == outcome["rows"] == len(sample.rows)
            and outcome["entered"] == progress["represented"] == len(sample.accepted)
            and outcome["held"] == progress["heldRows"] == progress["excluded"] == sample.held
            and outcome["reasons"] == ([dict(code=sample.reason,count=sample.held)] if sample.held else []),
            "Conteggi della ricevuta THS")
    if sample.faults:
        require(progress["pendingSummary"] == dict(codes=1,occurrences=1)
                and sample.header.index(ENUM) in progress["loadOutcome"]["pendingOrdinals"],
                "Dubbio sul vocabolario assente o diverso")
    return progress


def receipts(pilot):
    progress = visible_progress(pilot,pilot.get(REVIEW+"api/"+pilot.challenge))
    require(progress["publicationRef"] == pilot.receipt[1] and progress["represented"] == pilot.receipt[-1]
            and progress["terminal"] is True and not progress.get("anomalyReviewPending"), "Ricevuta finale THS")
    if pilot.sample.faults:
        require(getattr(pilot,"continuation",None), "Manca la ripresa delle anomalie in chat")
    if getattr(pilot,"continuation",None):
        require(all(progress[k] == v for k,v in pilot.continuation.items()), "Revisione o ricevuta cambiata")
    return progress


class RecoveryPilot(Pilot):
    recoveries = True

    def call(self, name, args):
        result = self.rpc("tools/call", name=name, arguments=args)
        require(not result.get("isError"), "Richiesta di recupero rifiutata")
        return result["structuredContent"]

    def mine(self, analysis):
        args, seen = dict(view="MINE"), set()
        while True:
            page = self.call(READ, args)
            require(page["outcome"] in ("LIST","MORE","EMPTY"), "Elenco analisi non disponibile")
            if page["outcome"] == "EMPTY":
                require(not page.get("items"), "Elenco incoerente")
                return None
            require(page.get("items"), "Pagina analisi vuota")
            for item in page["items"]:
                if item["analysisId"] == analysis:
                    return dict(args, analysisId=analysis)
            if page["outcome"] != "MORE":
                return None
            cursor = page["nextAfterAnalysisId"]
            require(cursor and cursor not in seen, "Cursore analisi")
            seen.add(cursor)
            args = dict(view="MINE", afterAnalysisId=cursor)

    def stop(self, original):
        analysis = original.analysis
        require(analysis and not original.approved, "Analisi da fermare assente")
        selected = self.mine(analysis)
        require(selected, "Analisi assente dalla nuova chat")
        choice = self.call(READ, selected)
        require(choice["outcome"] == "CONFIRM", "Conferma assente")
        option, = choice["next"]["alternatives"]
        args = choice["confirmation"]
        require(option["action"] == "WAIT_FOR_HUMAN" and option["tool"] == DECIDE
                and option["arguments"] == args and args["analysisId"] == analysis
                and set(args) == {"analysisId","confirmUntil","commandKey"}, "Conferma discordante")
        command = dict(args, stopConfirmed=True)
        self.rpc("tools/call", reader=Lab(self.ths.root,self.ths.site), name=DECIDE, arguments=command)
        require(self.mine(analysis), "Fermata dal lettore")
        try:
            result = self.call(DECIDE, command)
        except (TimeoutError, subprocess.TimeoutExpired):
            result = self.call(READ, dict(view="MINE",analysisId=analysis))
        require(result["outcome"] in ("REVOKED","ALREADY_REVOKED"), "Fermata non confermata")
        for delay in (0, max(5,poll_delay(result,result["next"]))):
            self.pause(delay)
            require(self.call(READ, dict(view="MINE",analysisId=analysis))["outcome"] == "ALREADY_REVOKED"
                    and self.mine(analysis) is None, "Mandato ancora attivo")
            status = original.call(READ, dict(view="STATUS",analysisId=analysis))
            require(status["analysisId"] == analysis and status["next"]["action"] == "BLOCKED"
                    and status["next"]["reasonCode"] in ("MANDATE_REVOKED","ANALYSIS_MANDATE_REVOKED"),
                    "Analisi non ferma nella chat originale")


def recuperi(root, site, refresh):
    # The bench also traces whole THS pages. Emit only fixed stage names here.
    def start(sample):
        pilot = RecoveryPilot(root,site,refresh,sample=sample)
        pilot.discover()
        return pilot

    stage = "quarantena"
    before = time.monotonic()
    try:
        with redirect_stdout(None):
            pilot = start(Sample(single=True))
            pilot.follow()
            require(pilot.approved and getattr(pilot,"continuation",None) and pilot.receipt,
                    "Riesame delle anomalie assente")
            receipts(pilot)
        print("Percorso quarantena",round(time.monotonic()-before,2),"s",flush=True)
        stage = "promemoria"
        before = time.monotonic()
        with redirect_stdout(None):
            notice = pilot.get(REVIEW+"recoveries/api/reminders")
            require(isinstance(notice["items"],list) and notice["month"], "Promemoria assente")
        print("Percorso promemoria",round(time.monotonic()-before,2),"s",flush=True)
        stage = "fermata"
        before = time.monotonic()
        with redirect_stdout(None):
            original = start(Sample(single=True))
            original.follow(until_started=True)
            start(original.sample).stop(original)
        print("Percorso fermata",round(time.monotonic()-before,2),"s",flush=True)
    except Exception as exc:
        frame = exc.__traceback__
        while frame.tb_next and frame.tb_next.tb_frame.f_code.co_filename == __file__:
            frame = frame.tb_next
        print("Motivo Recuperi",stage,"riga",frame.tb_lineno,flush=True)
        raise ValueError("Recuperi") from None


def extended(root, site, lab):
    import prova_sentinelle
    start = time.monotonic()
    end = start + 110*60  # Eight practices. Measured on the installed site: up to twelve minutes each.
    private = root/"percorso-riservato.json"
    stamp = digest((root/"live/d213.json").read_bytes())
    if private.exists():
        require(load(private) == stamp,"Pratica riservata di altra installazione")
    else:
        prova_sentinelle.run(root, site, lab, restricted=True, deadline=end)
        save_private(private,stamp)
    seen = set()

    def exercise(pilot,kind):
        pilot.resume(root,kind)
        started = time.monotonic()
        exercise_public(site, lab.phase, pilot)
        print("Percorso",kind.lower(),round(time.monotonic()-started,2),"s",flush=True)
        for key in enumerate((pilot.asset, pilot.practice[0], pilot.practice[1], pilot.receipt[2], pilot.receipt[1])):
            require(key not in seen, "Tabella, pratica o lotto riutilizzato")
            seen.add(key)
        pilot.mark("completo")

    for fmt in ("xlsx","xls"):
        for sample in sheets(fmt, lambda kind: sample_tag(root,kind)):
            exercise(Pilot(root,site,lab.refresh,deadline=end,sample=sample),fmt+sample.sheet_name)
    first = TermPilot(root,site,lab,deadline=end,sample=Sample(terms=True,tag=sample_tag(root,"termini")))
    exercise(first,"termini")
    require(first.lost_decision, "Perdita della risposta non esercitata")
    second = TermPilot(root,site,lab,first,deadline=end,sample=Sample(terms=True,faults=True,tag=sample_tag(root,"riuso")))
    exercise(second,"riuso")
    # This fixture tests term reuse on a distinct list. Replacement runs with a single eligible base.
    corrected = second.sample.corrected(sample_tag(root,"correzione"))
    exercise(TermPilot(root,site,lab,first,deadline=end,sample=corrected),"correzione")
    print("Percorso estensioni",round(time.monotonic()-start,2),"s",flush=True)


def discovery_sample(root, scenarios):
    sample = Sample(single=True, tag=sample_tag(root,"discovery"))
    # Both labels of the verified row class must differ from every complete heading.
    sample.citation = scenarios["citation"]
    sample.header = [KEY,sample.citation,*HEADER[2:],*scenarios["headings"]]
    sample.sensitive_columns = [-2]
    for i, row in enumerate(sample.rows):
        row.extend(["serie"+str(314000+i),"luna"+str(i),"p"+str(i)+scenarios["emailSuffix"],"cifrariservata"+str(i)])
    sample.freeze()
    return sample


def external_review(root, site, refresh, lab, deadline, catalog):
    """Reuse the ordinary handoff and stop at the newly verified, unselected offer."""
    import prova_catalogo
    from prova_sentinelle import observe_versions, version_logs
    scenarios = load(lab.REPO/"tests/fixtures/catalog-lab.json")
    sample = discovery_sample(root,scenarios)

    class Reviewed(Exception):
        pass

    class DiscoveryPilot(Pilot):
        def review(self, ref):
            # Once adoption starts the original card can be closed or replaced.
            card = None if self.discovery and self.discovery.get("plan") else self.card(ref)["card"]
            self.proof = prova_catalogo.review(self,ref,card,scenarios,lab,started)
            raise Reviewed

    pilot = DiscoveryPilot(root,site,refresh,sample=sample,deadline=deadline)
    pilot.catalog = catalog
    pilot.resume(root,"discovery")
    if pilot.finished:
        return set(pilot.observed)
    since = int(time.time())-1
    started = prova_catalogo.timestamp()
    markers = observe_versions(pilot)
    pilot.discover()
    try:
        if pilot.discovery:
            pilot.review(pilot.discovery["ref"])
        else:
            pilot.follow()
    except Reviewed:
        version_logs(lab,pilot,markers,since)
        pin = dict(publicationSetId=pilot.catalog["publicationSetId"],
                   catalogHash=hash_ref(pilot.catalog["catalogHash"]))
        save_private(root/"catalogo-collegamenti.json",dict(binding=ontopia.hash_json(pilot.batch),pin=pin))
        pilot.observed = sorted(pilot.proof)
        pilot.finished = True
        pilot.remember()
        return pilot.proof
    raise ValueError("Manca la revisione nella pagina THS")
def application_receipt(batch, practice, lot):
    from tools.module_release.contract import digest
    return dict(distinta=digest(batch), practiceRef=practice, publicationRef=lot[1],
                lotId=lot[2], sequenceNo=lot[3], visibleHash=lot[4])


def replace_list(root, site, pilot, phase, refresh, lab, *, target=False):
    from prova_sentinelle import observe_versions
    first = pilot.receipt
    sample = pilot.sample.successor()
    update = Pilot(root, site, refresh, sample=sample, deadline=pilot.end)
    update.predecessor = pilot
    if lab:
        update.exercise_references = not target and pilot.exercise_references
        update.references = lab
        observe_versions(update)
    update.resume(root, "aggiornamento-destinazione" if target else "aggiornamento")
    if not update.finished:
        with phase(18) as update.waits:
            update.discover()
            if not update.receipt:
                update.follow()
            require(pilot.selection and update.selection and update.renamed, "CSV_RENAME")
            receipts(update)
            if not target:
                update.protected()
                if first_features.enabled("csvPublicLinks"):
                    update.publish()
                    update.public()
            update.follow(reopen=True)
            require(update.asset != pilot.asset and update.receipt[0] == first[0]
                    and all(update.receipt[i] != first[i] for i in (1, 2, 4))
                    and update.receipt[3] == first[3]+1, "Ricevuta aggiornamento discordante")
            update.finished = True
            update.remember()
    return update


def path_minutes(site):
    # ReferenceWork.backoff: (5 + 15 + 60 + 300) seconds plus up to 20% jitter.
    references = first_features.enabled("references")
    versions = first_features.enabled("csvVersion")
    lists = 2 if references else 1
    practices = lists * (2 if versions else 1)
    if versions and first_features.discovery_v2(first_features.live_catalog(site)):
        practices += 1
    return 12 * practices + (8 if references else 0)


def run(root, site, refresh, phase, *, lab=None, links_only=False):
    from prova_sentinelle import observe_versions, version_logs
    if links_only:
        # The published lists link without the external door.
        require(lab and first_features.enabled("references")
                and first_features.enabled("csvVersion"), "Collegamenti non installati")
    since = int(time.time())-1
    pilot = Pilot(root, site, refresh,deadline=time.monotonic()+60*path_minutes(site) if lab else None)
    if lab and first_features.enabled("references"):
        pilot.sample.references()
    pilot.resume(root,"base")
    if lab:
        pilot.exercise_references = first_features.enabled("references")
        if pilot.exercise_references:
            pilot.references = lab
            pilot.target = lab.companion(root,site,pilot)
        private = observe_versions(pilot)
    first = exercise_public(site,phase,pilot,initial=True)
    if lab and pilot.exercise_references:
        lab.installed_pair(root,site,pilot)
    proof = application_receipt(pilot.batch, pilot.practice[1], first)
    if not first_features.enabled("csvVersion"):
        return first, proof
    if lab and pilot.exercise_references:
        update = lab.recompose(root, site, pilot, phase)
    else:
        update = replace_list(root, site, pilot, phase, refresh, lab)
    if lab:
        if pilot.exercise_references:
            version_logs(lab,pilot,pilot.target.private_markers,since)
        version_logs(lab,pilot,private,since)
        checked = set(pilot.observed) & {"nuovo","locale","pubblicazione","indirizzo",
                                          "proposta","anteprima_regola","conferma_regola"}
        checked.update(set(update.observed) & {"aggiorna","rinomina","differenze","inesistente",
                                             "escluso","ritirato","riapertura","riuso_regola"})
        if pilot.exercise_references:
            checked.update(set(pilot.observed) & {"catalogo_relazioni","saturazione","ripresa_graduale","senza_regole","consegna","andata","ritorno","rottura",
                                                  "ricomposizione","matrice","diniego_dubbio","dubbio","revoche","attesa_chiavi",
                                                  "dubbio_sospeso","ambiguita","pagine","attiva","seconda_sorgente","seconda_destinazione"})
            if "senza_regole" in pilot.target.observed:
                checked.add("senza_regole")
        if "indirizzo" in update.observed and update.exclusion:
            checked.add("continuita")
        if "pubblicazione" in update.observed:
            checked.add("ripubblicazione")
        if not links_only and first_features.discovery_v2(first_features.live_catalog(site)):
            checked.update(external_review(root,site,refresh,lab,pilot.end,update.catalog))
        lab.save(root/"funzioni.json",dict(binding=ontopia.hash_json(pilot.batch),checks=sorted(checked)))
    # The public reopening recorded by the audit belongs to the HUMAN-approved first lot.
    return first, proof


def exercise_public(site, phase, pilot, *, initial=False):
    if pilot.finished:
        return pilot.receipt
    with phase(18) as pilot.waits:
        pilot.discover()
        if not pilot.receipt:
            pilot.follow()
    with phase(17) as pilot.waits:
        receipts(pilot)
        pilot.mark("ricevuta")
    with phase(18) as pilot.waits:
        pilot.protected()
        if pilot.sample.faults:
            pilot.retry(pilot.denied_reader)
            pilot.denied_chat()
    with phase(19) as pilot.waits:
        if initial and not (pilot.publication or {}).get("approvedHash"):
            from site_access import empty_catalogue
            url = pilot.base+site["access"]["openData"]["path"]+"/catalogo.rdf"
            pilot.anonymous.http.cookies.clear()
            empty_catalogue(pilot.retry(lambda: pilot.anonymous.send(url)).content)
        pilot.publish()
        pilot.public()
        if pilot.sample.faults:
            pilot.attachment()
        from scripts.a5 import campione
        require(pilot.retry(lambda: campione.public(site, pilot.sample.name)) == pilot.public_digest,
                "CSV diverso nella lettura di ripristino")
        pilot.follow(reopen=True)
        pilot.finished = True
        pilot.remember()
    return pilot.receipt
