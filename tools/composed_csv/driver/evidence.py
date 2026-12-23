"""Verifiche indipendenti sui dati visibili, senza serializzare risposte private."""
from contextlib import contextmanager
import copy
import csv
import io
import re
import time
from collections import Counter
from datetime import datetime

from .common import digest, fingerprint, require, sha, uuid
from .decisions import NoFitBlocked, matches_meaning, meaning_text


def check_meanings(plan, items, expected, offers, report, required, exclusions=None, same=None):
    """Ricostruisce il termine effettivo dalla proprietà THS, senza fidarsi del FIT."""
    verified, missing = [], []
    report["columns"] = columns = dict(published={}, localKeys=[], excluded={})
    for leaf in plan["leaves"]:
        name = leaf["field"]
        target = leaf.get("target") or {}
        if leaf["action"] == "EXCLUDE":
            columns["excluded"][name] = (exclusions or {}).get(name) or leaf.get("reason")
        elif target.get("role") == "LOCAL_KEY":
            columns["localKeys"].append(name)
        elif target.get("propertyIri"):
            columns["published"][name] = target["propertyIri"]
    report["meaning"] = result = dict(status="NON ESEGUITO", verified=verified, unavailable=missing)
    for leaf, item in zip(plan["leaves"], items, strict=True):
        target = leaf.get("target") or {}
        iri = target.get("propertyIri")
        if leaf["action"] != "INCLUDE" or not iri:
            continue
        name = leaf["field"]
        disp = item["disposition"]
        preferred = disp.get("preferred") or {}
        sources = [target, leaf, disp.get("publicationRef") or {}, disp]
        if preferred.get("termRef", iri) == iri:
            sources.append(preferred)
        sources.append(offers.get((name, iri), {}))
        term = {}
        for key in ("label", "definition"):
            for source in sources:
                text = meaning_text(source.get(key) or source.get("property" + key.title()))
                if text and not source.get("truncated"):
                    term[key] = text
                    break
        if not term and disp.get("reasonCode") == "CSV_LABEL_MATCH" and preferred.get("termRef") == iri:
            # MCP l'ha scelta perché l'etichetta è uguale al nome della colonna, senza riportarla.
            term["label"] = name.replace("_", " ")
        if not term:
            missing.append(name)
            continue
        wanted = expected.get(name)
        if not matches_meaning([wanted, *(same or {}).get(name, [])], term):
            result["status"] = "FAIL"
            label = term.get("label") or "etichetta non disponibile"
            require(False, f"{name} — termine «{label}», significato atteso «{wanted or 'non dichiarato'}»")
        verified.append(name)
    if required and missing:
        result["status"] = "FAIL"
        require(False, "Significato non verificabile per " + ", ".join(
            f"{name} (etichetta non disponibile, atteso «{expected.get(name)}»)" for name in missing))
    # Il solo codice che distingue le righe non racconta l'oggetto. Una colonna di una chiave
    # composta sì: per esempio la denominazione del plesso con l'ordine di scuola.
    codes = {g["key"][0] for g in plan["groups"] if len(g.get("key", [])) == 1}
    if not columns["published"].keys() - codes:
        result["status"] = "FAIL"
        require(False, "Nessuna proprietà pubblicata oltre alla chiave")
    if verified and not missing:
        result["status"] = "PASS"

# Unicode White_Space di CellWhitespace, senza i separatori U+001C–001F di str.strip().
WHITESPACE = ("\t\n\v\f\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000"
              + "".join(map(chr, range(0x2000, 0x200b))))

# Costante del contratto: la scrive MCP, il chatbot non la propone.
DATASET_CLASS = "http://www.w3.org/ns/dcat#Dataset"

CHECKS = (
    ("profilo e proposta", "verifica R1"),
    ("scheda R1", "rettifica e riesame", "confronto R2", "righe del piano"),
    ("approvazione", "installazione"),
    ("visibilità", "selettore della pubblicazione"),
    ("ricevuta UDP", "esecuzione ed esclusioni effettive", "generazione"),
)


PHASES = ("analisi", "revisione", "pubblicazione", "esecuzione", "UDP")


class Report:
    def __init__(self):
        self.steps = [dict(step=i, expected=goal, observed=[], outcome="NON ESEGUITO",
                           fingerprints={}, decisions=[], exchanges=[], firstDivergence=None)
                      for i, goal in enumerate((
                          "CSV e modello v2 con PASS o BLOCKED motivato",
                          "Rettifica THS, R2 verificata e confronto con R1",
                          "Pubblicazione", "Esecuzione", "Lettura UDP"), 1)]
        for step, names in zip(self.steps, CHECKS, strict=True):
            step["checks"] = dict.fromkeys(names, "NON ESEGUITO")
        self.term_refs = {}
        self.hidden = []
        self.origin = time.monotonic()
        self.end_ms = 0
        self.phases = []
        self.human_since = None
        self.start(1)

    def now(self):
        return round((time.monotonic() - self.origin) * 1000)

    def close_interval(self):
        self.end_ms = self.now()
        self.current["elapsedMs"] = self.phase["elapsedMs"] = self.end_ms - self.started

    @contextmanager
    def human(self):
        # Persona sintetica: finestra THS al netto di trasporto e retry.
        self.human_since = self.now()
        try:
            yield
        finally:
            self.phase["humanWaitMs"] += self.now() - self.human_since
            self.human_since = None

    @contextmanager
    def measure(self, key):
        entry = self.current["exchanges"][-1]
        start = self.now()
        try:
            yield
        finally:
            duration = self.now() - start
            entry[key] = duration
            self.phase[key] += duration
            if self.human_since is not None:
                self.human_since += duration
            if key == "callMs":
                self.phase["calls"] += 1

    def sleep(self, seconds):
        with self.measure("machineWaitMs"):
            time.sleep(seconds)

    def summary(self):
        return dict(totalMs=self.end_ms, toleranceMs=0, phases=self.phases,
                    humanWaitMode="syntheticTHS", hiddenFromChat=self.hidden)

    def start(self, number):
        if self.phases:
            self.close_interval()
            if self.human_since is not None:
                self.phase["humanWaitMs"] += self.end_ms - self.human_since
                self.human_since = self.end_ms
        self.started = self.end_ms
        self.current = self.steps[number - 1]
        self.phase = dict(name=PHASES[number - 1], elapsedMs=0, callMs=0, thsHttpMs=0,
                          machineWaitMs=0, humanWaitMs=0, calls=0, polls=0)
        self.phases.append(self.phase)
        self.exchange("input", "banco", "driver")

    def exchange(self, name, producer, consumer, rpc_id=None):
        entry = dict(phase=self.phase["name"], operation=name, producer=producer, consumer=consumer)
        if rpc_id:
            entry["rpcId"] = rpc_id
            entry.update(action=None, reasonCode=None, revision=None)
        self.current["exchanges"].append(entry)

    def mcp_response(self, args, obs, step):
        entry = self.current["exchanges"][-1]
        if step.get("action") == "POLL":
            self.phase["polls"] += 1
        for key in ("action", "reasonCode"):
            value = step.get(key)
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,95}", value):
                entry[key] = value
        for key, source in (("revision", obs), ("expectedRevision", args)):
            if type(source.get(key)) is int:
                entry[key] = source[key]
        if args.get("view") in ("TABLE_DRAFT", "ROW_MODEL", "STATUS"):
            entry.update(view=args["view"], cursor=bool(args.get("cursor")))
        target = step.get("arguments") or {}
        if step.get("tool") == "source.analysis.read" and target.get("view") in ("TABLE_DRAFT", "ROW_MODEL", "STATUS"):
            entry["nextView"] = target["view"]
        if obs.get("revisionScope") in ("TABLE_DRAFT", "ROW_MODEL", "ANALYSIS"):
            entry["revisionScope"] = obs["revisionScope"]
        draft = obs.get("tableDraft") or {}
        if draft and not args.get("cursor"):
            self.term_refs.clear()
        for item in draft.get("items") or []:
            disposition = item.get("disposition") or {}
            self.term_refs[item["ordinal"]] = (
                (disposition.get("publicationRef") or {}).get("semanticId"),
                {a.get("assessRef"): a.get("termRef") for a in disposition.get("alternatives") or []})
        if step.get("reasonCode") in ("CSV_TERM_UNVERIFIABLE", "CSV_TERMS_REJECTED", "CSV_RECORD_PROPERTY_REQUIRED",
                                      "CSV_LINKED_PROPERTY_CHOICE", "NO_FIT_CANDIDATE"):
            entry["termAlternatives"] = []
            for opt in step.get("alternatives", []):
                if opt.get("tool") != "source.analysis.decide":
                    continue
                for d in opt["arguments"].get("decisions", []):
                    if type(d.get("ordinal")) is not int or d.get("action") not in ("ADOPT", "REFORMULATE", "EXCLUDE"):
                        continue
                    alt = dict(ordinal=d["ordinal"], action=d["action"])
                    uri, refs = self.term_refs.get(d["ordinal"], (None, {}))
                    ref = d.get("assessRef")
                    if isinstance(ref, str) and re.fullmatch(r"[a-zA-Z0-9_.:-]+", ref):
                        alt["assessRef"] = ref
                    for key, value in (("termUri", uri), ("alternativeUri", refs.get(ref) if ref else None)):
                        if isinstance(value, str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*:\S+", value):
                            alt[key] = value
                    entry["termAlternatives"].append(alt)
        choice = args.get("rowClassChoice") or {}
        if choice.get("action") in ("SELECT", "ABSTAIN"):
            entry["classAction"] = choice["action"]
        # Solo le SELECT di next sono offerte. La bozza può elencare altre
        # classi. Non copiare userMessage, reason, evidenze o definizioni.
        choices = [(opt.get("arguments") or {}).get("rowClassChoice")
                   for opt in step.get("alternatives", []) if opt.get("tool") == "source.analysis.decide"]
        if any(choices) or step.get("reasonCode") == "TABLE_ROW_CLASS_REQUIRED":
            row = (obs.get("tableDraft") or {}).get("rowClass") or {}
            candidates = [row.get("preferred"), *(row.get("alternatives") or [])]
            labels = {c["classRef"]: c["label"] for c in candidates if c and "classRef" in c
                      and isinstance(c.get("label"), str)}
            entry["classes"] = []
            for option in choices:
                ref = (option or {}).get("classRef")
                if isinstance(ref, str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*:\S+", ref):
                    entry["classes"].append(dict(iri=ref, label=labels.get(ref) or re.split(r"[/#:]", ref)[-1]))

    def record(self, *objects):
        # Solo etichette tecniche. Testi liberi, link, token e valori CSV non vanno nel rapporto.
        entry = self.current["exchanges"][-1]
        for obj in objects:
            for key in ("workflowState", "state", "status", "phase", "station", "code", "reasonCode",
                        "decisionKind", "unitKind", "challengeStatus", "action", "outcome", "kind", "verdict"):
                if key in obj:
                    value = obj[key]
                    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,95}", value):
                        value = fingerprint(value)
                    pair = {key: value}
                    seen = entry.setdefault("observations", [])
                    if pair not in seen:
                        seen.append(pair)

    def passed(self, name, number=None):
        step = self.steps[number - 1] if number else self.current
        require(name in step["checks"], "verifica sconosciuta")
        step["checks"][name] = "PASS"
        if all(v == "PASS" for v in step["checks"].values()):
            step["outcome"] = "PASS"

    def finish(self, status=None, failure=None):
        checks = self.current["checks"]
        missing = next((k for k, v in checks.items() if v == "NON ESEGUITO"), None)
        if status in ("ERROR", "BLOCKED"):
            checks[missing or next(reversed(checks))] = "FAIL"
        else:
            status = "PASS" if all(v == "PASS" for v in checks.values()) else "NON ESEGUITO IN PARTE"
        self.current["outcome"] = status
        self.close_interval()
        if failure:
            self.current["firstDivergence"] = dict(self.current["exchanges"][-1], reason=failure)


def csv_rows(raw, delimiter):
    require(len(delimiter) == 1, "separatore inatteso")
    reader = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), delimiter=delimiter, strict=True)
    header = next(reader)
    require(header and all(header) and len(set(header)) == len(header), "intestazioni ambigue")

    def records():
        while True:
            line = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                return
            if not row or (len(header) > 1 and not any(cell.strip(WHITESPACE) for cell in row)):
                continue
            require(len(row) >= len(header) and not any(cell.strip(WHITESPACE) for cell in row[len(header):]),
                    f"numero di celle errato alla riga {line}")
            yield dict(zip(header, row))
    return header, records()


def profile(raw, delimiter):
    header, rows = csv_rows(raw, delimiter)
    counts = {name: Counter() for name in header}
    n = 0
    for n, row in enumerate(rows, 1):
        for field, cell in row.items():
            if cell:
                counts[field][cell] += 1
    require(n, "CSV vuoto")
    stats = {k: dict(nullCount=n - sum(v.values()), distinctCount=len(v), frequenciesHash=fingerprint(v))
             for k, v in counts.items()}
    return header, dict(fileHash=digest(raw), rowCount=n, columns=stats)


def challenge_expiry(progress, card=None, previous=None):
    flags = {"challengeExpired": False, "challengeStatus": "CREATED", "humanReviewPending": True}
    dates = [] if previous is None else [previous]
    for obj in (progress, card or {}):
        for key, expected in flags.items():
            if key in obj:
                require(type(obj[key]) is type(expected) and obj[key] == expected, "sfida THS scaduta o non pendente")
        for name in ("challengeExpiresAt", "expiresAt", "expires_at", "challenge_expires_at"):
            if name in obj:
                instant = datetime.fromisoformat(obj[name])
                require(instant.tzinfo, "scadenza THS senza fuso")
                dates.append(instant.timestamp())
    return min(dates, default=None)


def verificato(plan):
    return any("rule" in leaf.get("codelist", {}) for leaf in plan["leaves"])


def decisioni(plan):
    """Il piano senza ciò che ogni verifica rigenera: ricevuta, versione della regola e impronta che ne deriva."""
    plan = copy.deepcopy(plan)
    for leaf in plan["leaves"]:
        if "rule" in leaf.get("codelist", {}):
            for key in ("verification", "evidenceRef", "ruleHash"):
                leaf["codelist"].pop(key, None)
            leaf["codelist"]["rule"].pop("ruleVersion", None)
    return plan


def inspect_card(card, raw, asset, unit, station, challenge, proposal, items, owner_version, *,
                 compact_local=False, terms_published=False, diagnostics=None):
    data = station["data"]
    model, progress = card["rowModel"], card["progress"]
    version = card["lockVersion"]
    revision = station["revision"]
    require(card["csvPractice"] is True and card["challenge_id"] == progress["challengeId"] == challenge
            and card["status"] == "CREATED" and card["onboardingState"] == progress["state"] == "IN_REVIEW"
            and card["onboarding_version_id"] == progress["onboardingVersionId"] == data["practiceRef"]
            and card["source_id"] == progress["sourceId"] == data["sourceId"]
            and card["reviewSnapshot"]["file"]["assetId"] == asset
            and progress["humanReviewPending"] is True and progress["challengeExpired"] is False
            and progress["challengeStatus"] == "CREATED"
            and version == progress["lockVersion"] == owner_version
            and sha(card["configuration_hash"]) == progress["configurationHash"], "scheda THS discordante")
    require(model["analysisId"] == data["modelId"]
            and model["revision"] == progress["revision"] == revision and model["result"]["status"] == "PASS"
            and "approval" not in model["result"], "modello non verificato o già approvato")
    source, plan = model["source"], model["plan"]
    projection = source["projection"]
    header, observed = profile(raw, projection["delimiter"])
    require(source["mode"] == "CSV" and source["sourceId"] == data["sourceId"]
            and source["unitProfileRef"] == unit and projection["header"] == header
            and all(source["observed"][k] == v for k, v in observed.items()) and set(projection["columns"]) == set(header),
            "profilo o file discordante")
    schema = fingerprint(dict(schemaVersion=source["schemaVersion"], projection=projection))
    require(source["schemaHash"] == schema, "schemaHash discordante")
    binding = dict(planHash=fingerprint(plan), profileHash=fingerprint(source),
                   basisHash=fingerprint({k: v for k, v in model.items() if k != "result"}))
    confronti = {"modello " + k: model["result"]["binding"][k] == v for k, v in binding.items()}
    confronti["scheda profileHash"] = progress["profileHash"] == binding["profileHash"]
    # Con un vocabolario stato e chat riportano l'impronta della proposta, il modello quella verificata.
    confronti["scheda basisHash"] = (progress["basisHash"] == binding["basisHash"]) != verificato(plan)
    confronti["chat basisHash"] = station["basisHash"] == progress["basisHash"]
    discordi = [k for k, uguale in confronti.items() if not uguale]
    require(not discordi, "binding discordante: " + ", ".join(discordi))
    rules = model["result"]["rules"]
    require(rules and all(r["status"] == "PASS" for r in rules)
            and any(r.get("owner") == "SEMANTIC" for r in rules), "verifica Semantic non positiva")
    require([leaf["field"] for leaf in plan["leaves"]] == [i["name"] for i in items] == header
            and plan["grain"] == proposal["grain"] and plan["roots"]["dataset"] == DATASET_CLASS,
            "copertura o interpretazione discordante")
    keys = [g["key"] for g in plan["groups"] if g["action"] == "INCLUDE"]
    if "key" in proposal:
        require(keys == [proposal["key"]], "chiave discordante")
    else:
        require(plan["groups"] == proposal["groups"], "gruppi discordanti")
    comparisons = []
    for leaf, item in zip(plan["leaves"], items, strict=True):
        field = leaf["field"]
        spec = proposal["fields"].get(field, {})
        disp = item["disposition"]
        key = any(field in group for group in keys)
        iri = (disp.get("publicationRef") or {}).get("semanticId")
        local = "target" in spec or (compact_local and key and disp.get("kind") in ("OPEN", "CANDIDATE")
                                     and not disp.get("publicationRef"))
        if terms_published and disp.get("kind") == "CANDIDATE" and not disp.get("publicationRef"):
            iri = (disp.get("preferred") or {}).get("termRef")
        role = "IDENTITY" if key else "METADATA" if spec.get("node") == "dataset" else "PROPERTY"
        if spec.get("codelist"):
            iri = iri or (disp.get("preferred") or {}).get("termRef")
            require(leaf.get("reader") == "VALUE_MAP_V2" and iri == spec["codelist"]["propertyIri"],
                    "D-158: proprietà o lettore discordante")
        if disp.get("kind") == "CODELIST" or spec.get("nativeList") or spec.get("codelist"):
            role = "CONCEPT"
        excluded = not local and disp.get("kind") in ("EXCLUDE", "OPEN", "PROPOSE", "CANDIDATE") and not iri
        expected = dict(action="EXCLUDE" if excluded else "INCLUDE",
                        node=None if excluded else spec.get("node", "record"),
                        role=None if excluded else "LOCAL_KEY" if local else role,
                        propertyIri=None if local or excluded else iri)
        target = leaf.get("target") or {}
        received = dict(action=leaf.get("action"), **{k: target.get(k) for k in ("node", "role", "propertyIri")})
        comparisons.append(dict(field=field, disposition=disp.get("kind"), expected=expected, received=received,
                                differences=[k for k in expected if expected[k] != received[k]]))
    abstained = 0
    confirmed = 0
    if diagnostics is not None:
        diagnostics["columnMismatch"] = dict(event="columnMismatch", revision=revision,
                                             termsObserved=terms_published, columns=comparisons)
    for leaf, item, comparison in zip(plan["leaves"], items, comparisons, strict=True):
        field = leaf["field"]
        spec = proposal["fields"].get(field, {})
        require(leaf["dependsOn"] == spec.get("dependsOn", [])
                and all(leaf.get(k) == spec[k] for k in ("reader", "transformations") if k in spec),
                "lettura del campo diversa dalla proposta")
        disp = item["disposition"]
        if (compact_local and any(field in key for key in keys)
                and disp.get("kind") in ("OPEN", "CANDIDATE") and not disp.get("publicationRef")):
            require(leaf["action"] == "INCLUDE" and leaf["dataAccessLabel"] == "RESTRICTED"
                    and leaf["target"] == dict(node="record", role="LOCAL_KEY", direction="FORWARD"),
                    "chiave locale discordante o non riservata")
            confirmed += 1
        elif leaf["action"] == "EXCLUDE":
            require(not disp.get("publicationRef"),
                    "esclusione inattesa")
            abstained += 1
        elif "target" in spec:
            require(leaf["action"] == "INCLUDE" and leaf["target"] == spec["target"] and spec["target"]["role"] == "LOCAL_KEY"
                    and leaf["dataAccessLabel"] == "RESTRICTED" and any(field in key for key in keys),
                    "chiave locale discordante o non riservata")
        else:
            iri = comparison["expected"]["propertyIri"]
            if spec.get("node") and spec["node"] not in ("record", "dataset"):
                require(leaf["target"].get("node") == spec["node"], "oggetto collegato discordante")
                if not iri:
                    raise NoFitBlocked(f"Proprietà collegata di {field} non verificabile nella bozza MCP")
            require(isinstance(iri, str) and iri and leaf["action"] == "INCLUDE" and leaf["target"].get("propertyIri") == iri
                    and leaf["target"].get("role") == comparison["expected"]["role"],
                    "proprietà o ruolo discordante")
    require(not compact_local or confirmed, "chiave locale assente")
    if diagnostics is not None:
        diagnostics.pop("columnMismatch")
    catalog = model["catalog"]
    return dict(**binding, fileHash=digest(raw), schemaHash=schema, unitSchemaHash=unit["schemaHash"], rulesHash=fingerprint(rules),
                catalogHash=sha(catalog["hash"]), receipt=fingerprint(uuid(progress["receiptRef"])),
                challenge=fingerprint(challenge), configurationHash=card["configuration_hash"],
                coverage=[len(header), len(header)], abstentions=abstained, ownerVersion=version)


def openable(card, count, declared=()):
    """Le prime colonne che la persona può rendere pubbliche: con proprietà, senza dipendenze e senza avvisi.

    Una colonna con avviso entra solo se `declared` la nomina: per quelle la persona dichiara che non ha dati personali.
    """
    model = card["rowModel"]
    leaves = {leaf["field"]: leaf for leaf in model["plan"]["leaves"]}
    chosen = []
    for i, field in enumerate(model["source"]["projection"]["header"]):
        leaf = leaves[field]
        target = leaf.get("target") or {}
        if (leaf["action"] == "INCLUDE" and target.get("propertyIri") and target["role"] not in ("LOCAL_KEY", "RELATIONSHIP")
                and not leaf["dependsOn"] and "constructor" not in leaf and (field not in card["personalWarnings"] or field in declared)):
            chosen.append(i)
    require(len(chosen) >= count, "colonne apribili insufficienti")
    return chosen[:count]


def inspect_access(before, after, reply, ordinals, *, vocabolari=False):
    """La nuova revisione cambia soltanto l'accesso delle colonne scelte e ha una propria verifica."""
    old, new = before["rowModel"], after["rowModel"]
    header = old["source"]["projection"]["header"]
    opened = {header[i] for i in ordinals}
    access = ("dataAccessLabel", "accessReason")
    def rest(model):
        source = model["plan"]
        for leaf in source["leaves"] if vocabolari else ():
            c = leaf.get("codelist", {})
            if "rule" in c:
                sha(c["verification"]["receiptHash"])
                uuid(c["verification"]["assessmentRef"])
                require(c["ruleHash"] == fingerprint(c["rule"]), "regola D-158 discordante")
        source = decisioni(source) if vocabolari else source
        plan = {k: v for k, v in source.items() if k not in ("leaves", "change")}
        leaves = [{k: v for k, v in leaf.items() if k not in access} for leaf in source["leaves"]]
        return {k: v for k, v in model.items() if k not in ("plan", "result", "revision")}, plan, leaves
    require(rest(old) == rest(new) and new["revision"] == old["revision"] + 1 == reply["revision"],
            "l'apertura cambia anche altre scelte")
    require(all(leaf["dataAccessLabel"] == ("OPEN" if leaf["field"] in opened else "RESTRICTED")
                for leaf in new["plan"]["leaves"]), "colonne aperte diverse dalla scelta della persona")
    result, progress = new["result"], after["progress"]
    binding = dict(planHash=fingerprint(new["plan"]), profileHash=fingerprint(new["source"]),
                   basisHash=fingerprint({k: v for k, v in new.items() if k != "result"}))
    require(result["status"] == "PASS" and all(r["status"] == "PASS" for r in result["rules"])
            and all(result["binding"][k] == v for k, v in binding.items())
            and (progress["basisHash"] == binding["basisHash"]) != verificato(new["plan"])
            and progress["receiptRef"] != before["progress"]["receiptRef"], "apertura senza nuova verifica")
    require(after["challenge_id"] == reply["challengeId"] != before["challenge_id"]
            and after["status"] == "CREATED" and after["onboardingState"] == "IN_REVIEW"
            and after["configuration_hash"] == reply["configurationHash"] != before["configuration_hash"]
            and after["lockVersion"] == reply["version"] == progress["lockVersion"], "nuova scheda discordante")


def same_notes(received, notes):
    """Confronta le segnalazioni. Con i vocabolari Onboarding toglie il commento libero, che può contenere valori."""
    # La serializzazione del record Java può esplicitare il null.
    def normalize(note):
        return {k: v for k, v in note.items() if k != "comment" or v is not None}

    def projected(note):
        return dict(section=note["section"], target=note["target"], reason="CHANGES_REQUESTED")
    received = list(map(normalize, received))
    return received in (list(map(normalize, notes)), list(map(projected, notes)))


def compare(first, second, notes, answer, feedback):
    a, b = first["rowModel"], second["rowModel"]
    old, new = a["plan"], b["plan"]
    change = new["change"]
    require(a["source"] == b["source"] and a["tenant"] == b["tenant"] and a["catalog"] == b["catalog"]
            and first["progress"].get("generation") == second["progress"].get("generation")
            and first["progress"]["receiptRef"] != second["progress"]["receiptRef"]
            and first["configuration_hash"] != second["configuration_hash"]
            and first["challenge_id"] != second["challenge_id"], "continuità o nuova attestazione assente")
    require(second["previousPlan"] == old and same_notes(second["previousFeedback"], notes), "storico THS discordante")
    require(change["previousRevision"] == a["revision"] == b["revision"] - 1
            and change["previousBasisHash"] == a["result"]["binding"]["basisHash"], "revisione precedente discordante")
    # Con un vocabolario il commento libero non arriva a MCP, che scrive una domanda per ogni segnalazione.
    question = (all(n["section"] != "FIELD" or n["target"] in change["question"] for n in notes)
                if verificato(old) else change["question"] == " ".join(n["comment"] for n in feedback))
    require(change["event"] == "CHANGES_REQUESTED" and change["channel"] == "THS" and question
            and change["answer"] == answer, "risposta THS discordante")
    old, new = decisioni(old), decisioni(new)
    header = a["source"]["projection"]["header"]
    fields = set(header)
    def substance(leaf):
        return {k: sorted(v) if k == "dependsOn" else v for k, v in leaf.items()
                if k in {"action", "target", "reader", "constructor", "transformations", "dependsOn",
                         "nativeList", "codelist", "valueMapRef", "accessLabel"}}

    changed = {x["field"] for x, y in zip(old["leaves"], new["leaves"], strict=True)
               if substance(x) != substance(y)}
    old_keys, new_keys = ({g["id"]: g.get("key") for g in p["groups"]} for p in (old, new))
    for note in notes:
        target = note["target"]
        if note["section"] == "IDENTITY":
            require(target in old_keys and target in new_keys and old_keys[target] != new_keys[target],
                    "identità segnalata non rettificata")
        else:
            require(target in changed, "nessuna rettifica sostanziale sul campo segnalato")
    declared = targets(notes, fields)
    if any(old[k] != new[k] for k in ("nodes", "groups", "grain", "roots", "valueMaps")):
        declared = fields.copy()
    require(change["fields"] == [name for name in header if name in declared],
            "campi di rettifica discordanti")
    # Anche una motivazione diversa invalida la verifica della foglia intera.
    affected = declared | {x["field"] for x, y in zip(old["leaves"], new["leaves"], strict=True)
                           if fingerprint(x) != fingerprint(y)}
    check_recheck(fields, (old, new), affected, change["recheck"])
    return dict(identityChanged=old_keys != new_keys, leavesChanged=len(changed),
                generationCompared="generation" in first["progress"],
                changedOrdinals=[i for i, leaf in enumerate(new["leaves"]) if leaf["field"] in changed],
                rechecked=len(set(change["recheck"])), answerHash=fingerprint(answer))


def targets(notes, fields):
    if any(n["section"] != "FIELD" for n in notes):
        return fields.copy()
    return {n["target"] for n in notes}


def check_feedback(first, notes, recheck):
    plan = first["rowModel"]["plan"]
    fields = {leaf["field"] for leaf in plan["leaves"]}
    check_recheck(fields, (plan,), targets(notes, fields), recheck)


def check_recheck(fields, plans, affected, recheck):
    adjacency = {field: set() for field in fields}
    keys = set()
    for plan in plans:
        for group in plan["groups"]:
            keys.update(group.get("key", []))
        for node in plan["nodes"]:
            for part in node["path"]:
                keys.update(part.get("key", []))
        for leaf in plan["leaves"]:
            field = leaf["field"]
            for other in leaf["dependsOn"]:
                adjacency[field].add(other)
                adjacency[other].add(field)
    pending = list(affected)
    while pending:
        for neighbor in adjacency[pending.pop()] - affected:
            affected.add(neighbor)
            pending.append(neighbor)
    if affected & keys:
        affected = fields
    require(recheck == [leaf["field"] for leaf in plans[0]["leaves"] if leaf["field"] in affected],
            "riesame delle dipendenze incompleto o discordante")


def reasons(items):
    codes = [item["reasonCode"] for item in items if "reasonCode" in item]
    require(codes, "BLOCKED senza motivazioni")
    return [c if isinstance(c, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,95}", c)
            else fingerprint(c) for c in codes]
