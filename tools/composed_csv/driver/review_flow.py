"""Passi 1–5. Solo l'upload è un ingresso spontaneo nel workflow MCP."""
import csv
import http.client
import re
import sys
import time
import traceback
from enum import Enum

from .common import Divergence, digest, fingerprint, require, sha, uuid
from .decisions import (NoFitBlocked, after_exclusions, key_fields, linked_choice, local_fields, local_key,
                        meaning_batch, no_fit, plan_offer_matches, proposal, row_class, search_again)
from .evidence import (Report, challenge_expiry, check_feedback, check_meanings, compare, inspect_access,
                       inspect_card, openable, reasons, same_notes)
from .publication import HIDDEN, Publication
from .mcp import COMMANDS, DECIDE, PLAN, PREPARE, PREVIEW, PROFILE, READ, SEARCH, UPLOAD, WAIT, Gateway, https, instant


class Sequence(Enum):
    ANALYSIS = "analysis_revision"
    TABLE_DRAFT = "draft_revision"
    ROW_MODEL = "model_revision"


class Flow:
    def __init__(self, gateway, filename, raw, decisions, notes, oracle, outcome_file, opening=0, declared=()):
        self.caso = (oracle or {}).get("vocabolari")
        if self.caso:
            require(self.caso in ("V", "W") and oracle["fileHash"] == digest(raw), "oracolo D-158 errato")
            gateway.vocabolari = self.caso
        self.opening, self.declared = opening, declared
        self.gateway, self.report = gateway, gateway.report
        self.filename, self.raw, self.decisions, self.notes = filename, raw, decisions, notes
        self.refs = {"fileHash": digest(raw)}
        self.proposal_key = None
        self.expired_plan = False
        self.proposal_action = "PROPOSE"
        self.compact_reading = None
        self.bases = {}
        self.unit = self.identity = self.station = self.catalog = None
        self.first = self.prepared = self.handoff = None
        self.draft = self.reading = self.chosen = self.draft_revision = None
        self.items, self.fragments, self.feedback, self.recheck = [], [], [], []
        self.revision = self.version = 0
        self.model_revision = None
        self.opened_from = None  # revisione superata dall'apertura in THS, finché MCP non rilegge quella nuova
        self.awaiting_draft_page = False
        self.analysis_revision = None
        self.terms = False
        self.terms_version = 0
        self.terms_read = None
        self.terms_revision = None
        self.link_attempts, self.link_roots = set(), {}
        self.link_pages, self.link_offset = [], 0
        self.keys, self.cycles = {}, {}
        self.taken = self.again = self.searching = None
        self.pending_plan = None
        self.exclusions = {}
        self.reopened = set()
        self.proposed = 0  # ultima revisione il cui piano è stato davvero inviato a MCP
        self.meaning_terms = {}
        self.meaning_required = False
        self.searched, self.asked, self.postponed = set(), None, None  # ultimo comando rimandato da MCP
        self.started_upload = self.checking_first = False
        self.publication = Publication(self.report, oracle, outcome_file)

    @property
    def step(self):
        return self.report.current

    def bind(self, obj, *, plan_basis=True):
        # Anche una proiezione parziale può smentire un'identità già acquisita.
        for key in ("assetId", "fileHash", "jobId", "profileId", "profileVersion", "unitRef",
                    "handoffId", "analysisId", "sourceId", "practiceRef", "modelId", "publicationRef",
                    "lotId", "visibleHash"):
            if key in obj:
                value = obj[key]
                require(value and self.refs.setdefault(key, value) == value, key + " discordante")
        if "onboardingVersionId" in obj:
            self.bind({"practiceRef": obj["onboardingVersionId"]})
        if "unitProfileRef" in obj:
            self.bind(obj["unitProfileRef"])
        if self.unit and "unitProfileRef" in obj:
            require(obj["unitProfileRef"] == self.unit, "unità diversa dal piano")
        if plan_basis and self.revision and "basisHash" in obj:
            basis_revision = self.model_revision or self.revision
            require(self.bases.setdefault(basis_revision, obj["basisHash"]) == obj["basisHash"],
                    "base cambiata sulla stessa revisione")
        if self.prepared:
            for k in ("challengeId", "configurationHash", "profileHash", "receiptRef"):
                require(k not in obj or obj[k] == self.prepared[k], "ricevuta o sfida discordante")

    @staticmethod
    def labelled(draft):
        # Con altre pagine da leggere, la colonna appena completata può essere in una di quelle.
        return bool((draft or {}).get("nextCursor")) or any(
            i.get("disposition", {}).get("reasonCode") in ("CSV_LABEL_MATCH", "CSV_MEANING_REQUIRED")
            for i in (draft or {}).get("items") or [])

    def track_revision(self, sequence, value, *, pinned=False, labels=False):
        """Con `labels` una pagina della bozza può avanzare di uno: MCP completa alla lettura le etichette mancanti."""
        previous = getattr(self, sequence.value)
        require(type(value) is int and (previous is None or value >= previous)
                and (not pinned or value == previous or labels and value == previous + 1),
                "osservazione di altra revisione")
        setattr(self, sequence.value, value)

    @staticmethod
    def read_sequence(view):
        if view in ("TABLE_DRAFT", "TABLE_DETAIL"):
            return Sequence.TABLE_DRAFT
        if view == "ROW_MODEL":
            return Sequence.ROW_MODEL
        require(view in ("STATUS", "SUMMARY", "BATCH"), "vista di revisione sconosciuta")
        return Sequence.ANALYSIS

    def observation_sequence(self, obs, tool, args, target):
        # La vista di destinazione non identifica la risposta corrente.
        if "revisionScope" in obs:
            scope = obs["revisionScope"]
            require(isinstance(scope, str) and scope in Sequence.__members__, "revisionScope sconosciuto")
            # csvStation usa l'involucro ROW_MODEL anche per CSVTerms.progress,
            # che restituisce la revisione della bozza.
            if (scope == "ROW_MODEL" and obs.get("station") == "TERMS" and "tableDraft" not in obs
                    and (obs.get("data") or {}).get("status") == "CSV_TERMS"):
                return Sequence.TABLE_DRAFT
            if "tableDraft" in obs or obs.get("station") == "TERMS":
                require(scope == "TABLE_DRAFT", "revisionScope discordante")
            return Sequence[scope]
        if "station" in obs:
            return Sequence.TABLE_DRAFT if obs["station"] == "TERMS" else Sequence.ROW_MODEL
        if "tableDraft" in obs:
            return Sequence.TABLE_DRAFT
        if "view" in obs:
            return self.read_sequence(obs["view"])
        if tool == PREPARE:
            return Sequence.ROW_MODEL
        if tool in (PLAN, DECIDE):
            return Sequence.TABLE_DRAFT
        if tool == WAIT:
            # wait.go batchStatus proietta la fase di tableBody, ma la perde
            # quando STATUS restituisce csvStation. In quel caso manca lo scope.
            if "phase" in obs:
                return Sequence.TABLE_DRAFT if obs["phase"] is not None else None
            if target and "expectedRevision" in target:
                return self.read_sequence(target.get("view"))
            if "view" in args:
                return self.read_sequence(args["view"])
            return None
        return self.read_sequence(args.get("view"))

    def before(self, tool, args):
        if tool in (PROFILE, PLAN):
            require(args["assetId"] == self.refs.get("assetId"), "asset diverso dal caricamento")
        self.bind(args)
        projected = args.get("resumeArguments", args)
        if projected is not args:
            self.bind(projected)
        view = projected.get("view")
        if "expectedRevision" in projected:
            require(projected.get("analysisId"), "analisi assente")
            decision = any(k in projected for k in ("decisions", "rowAction", "rowClassChoice"))
            if tool == DECIDE or (tool == WAIT and decision):
                sequence = Sequence.TABLE_DRAFT
            elif projected == self.terms_read:
                # Continuazione della stazione TERMS (csv_terms.go).
                sequence = Sequence.TABLE_DRAFT
            else:
                sequence = self.read_sequence(view)
            self.track_revision(sequence, projected["expectedRevision"],
                                pinned=bool(projected.get("cursor") or projected.get("offset")))
        if tool == SEARCH:
            self.publication.search(args, self.identity)
        if tool not in COMMANDS or self.gateway.resuming:
            return
        if tool == UPLOAD:
            require(not self.started_upload, "secondo caricamento vietato")
            self.started_upload = True
            return
        key = args.get("commandKey")
        require(key, "commandKey mancante")
        # MCP può riproporre PROPOSE con la stessa chiave dopo la rilettura.
        if not (tool == DECIDE and args.get("rowAction") == "PROPOSE"):
            require(self.keys.get(key) in (None, fingerprint(args)), "commandKey già consumata")
            self.keys[key] = True
        if tool == PROFILE:
            require(not self.unit, "profilazione dopo il piano")
        if tool == PLAN:
            require(not self.unit, "piano ripetuto")
            self.unit = args["unitProfileRef"]
            # Identificatori opachi: servono alle prove successive del banco.
            self.report.current["unit"] = {k: self.unit[k] for k in ("profileId", "profileVersion")}
            require(self.unit["schemaHash"] == self.refs.get("unitSchema", self.unit["schemaHash"]),
                    "schema unità cambiato")
        if tool == PREPARE:
            require(self.station and self.station["revision"] == self.model_revision
                    and args["analysisId"] == self.refs["analysisId"] and args["unitProfileRef"] == self.unit
                    and (args["sourceId"], args["onboardingVersionId"]) == self.identity[:2]
                    and args["expectedVersion"] == self.version and not self.publication.approved,
                    "preparazione THS di altra pratica o versione")
        if tool == DECIDE:
            require("expectedRevision" in args, "decisione senza revisione")
            if "rowClassChoice" in args:
                require(not self.revision and args["batchId"] == self.refs["review"], "scelta di altra bozza")
                self.chosen = args["rowClassChoice"].get("classRef")
            elif "decisions" in args:
                require(self.searching and args == self.searching, "ricerca non richiesta al chatbot")
                self.searching = None
            else:
                require(self.reading and key == self.proposal_key and plan_offer_matches(args.get("csvPlan"), self.reading)
                        and args.get("rowAction") == self.proposal_action,
                        "decisione non richiesta al chatbot")
                self.step["fingerprints"]["command"] = fingerprint(key)

    def page(self, obs, args):
        draft = obs["tableDraft"]
        self.bind(draft)
        review = draft["tableReviewId"]
        require(self.refs.setdefault("review", review) == review
                and draft["revision"] == obs["revision"] and draft["profileRef"] == self.unit,
                "pagina della bozza incoerente")
        catalog = sha("sha256:" + draft["catalogHash"])
        require(self.catalog in (None, catalog), "catalogo cambiato nella discovery")
        self.catalog = catalog
        if not args.get("cursor"):
            self.items = []
            self.terms_revision = None
        else:
            require(draft["revision"] - self.draft["revision"] in ((0, 1) if self.labelled(draft) else (0,))
                    and self.draft["rowClass"].get("classRef") == draft["rowClass"].get("classRef"),
                    "bozza cambiata fra pagine")
        self.draft = draft
        for item in draft.get("items") or []:
            self.report.record(item.get("disposition", {}))
            self.items.append(item)
            self.searched.update((item["ordinal"], " ".join(t.split()).casefold())
                                 for t in item.get("searchedIntents", []))
            for term in item["disposition"].get("meaningOptions", []):
                self.meaning_terms[item["name"], term["termRef"]] = term

    def model(self, obs, args, step):
        data = obs.get("data")
        status = (data or obs).get("status")
        if self.terms:
            # La base dei termini dipende da lotto e fase, la revisione è quella della bozza.
            require(self.revision and status == "CSV_TERMS" and not self.prepared, "stazione TERMS incoerente")
            # CSVTerms.Install conclude anche senza scheda HUMAN se tutti
            # i termini sono già pubblicati. inspect_card richiede comunque PASS.
            self.terms_revision = self.revision
            if "basisHash" in obs or data is not None:
                sha(obs["basisHash"])
        if data is not None:
            self.bind(data, plan_basis=not self.terms)
            identity = data["sourceId"], uuid(data["practiceRef"]), uuid(data["modelId"])
            # CSVTerms.progress espone PracticeVersion del piano, che può
            # precedere il lock THS. Non arretrare il lock della pratica.
            version = data["version"]
            minimum = self.version
            if self.terms and self.revision == 2 and self.feedback:
                minimum = self.terms_version
            require(self.identity in (None, identity) and data["batchId"] == obs["analysisId"]
                    and type(version) is int and version > 0 and version >= minimum,
                    "pratica, modello, batch o versione discordante")
            self.identity = identity
            self.version = max(self.version, version)
            if self.terms:
                self.terms_version = version
                return
            if self.revision == 2:
                require(obs["basisHash"] != self.first["progress"]["basisHash"], "base R1 riutilizzata")
            offset = args.get("offset", 0)
            # ouf.wait restituisce lo stato senza pagine: restano valide quelle già lette.
            if data.get("items"):
                if not offset:
                    self.fragments = []
                require(offset == len(self.fragments), "pagina ROW_MODEL incompleta")
            self.station = obs
            self.fragments.extend(data.get("items", []))
            for item in data.get("items", []):
                self.report.record(item)
        if step.get("tool") == PREPARE and not self.prepared:
            if not data:
                version = step["arguments"]["expectedVersion"]
                require(type(version) is int and version >= self.version, "versione THS regredita")
                self.version = version
            if self.caso:
                from .vocabolari import riepilogo
                riepilogo(self.caso, self.fragments, step)
                self.step["copertura"] = self.caso
            self.verdict()
        if not data or data.get("hasMore") or step.get("tool") == WAIT:
            return
        if status == "BLOCKED" and step.get("arguments", {}).get("view") == "TABLE_DRAFT":
            self.step["semanticReasons"] = reasons(self.fragments)
            self.report.finish("BLOCKED", "R2 bloccata dalla verifica" if self.revision == 2 else None)
        elif self.first and self.revision == 1 and any("section" in item for item in self.fragments):
            self.changes_read()

    def changes_read(self):
        feedback = [f for f in self.fragments if "section" in f]
        require(len(feedback) == len(self.notes) and all(
            f["section"] == n["section"] and f["target"] == n["target"] and f["comment"].strip()
            and (not n.get("comment", "").strip() or f["comment"] == n["comment"]
                 or self.caso and f["comment"] == "Quale modifica richiede questa parte della proposta?")
            for f, n in zip(feedback, self.notes)), "segnalazione MCP discordante")
        self.feedback = feedback
        self.recheck = [f["field"] for f in self.fragments if "field" in f and f.get("contract") != "ouf.codelist.summary.v1"]
        check_feedback(self.first, self.notes, self.recheck)
        self.report.passed("rettifica e riesame")

    def verdict(self):
        require(self.station and self.station["revision"] == self.model_revision, "base della revisione assente")
        self.step["fingerprints"].update(basisHash=sha(self.station["basisHash"]), model=fingerprint(self.identity[2]),
                                         fileHash=self.refs["fileHash"], catalogHash=self.catalog,
                                         asset=fingerprint(self.refs["assetId"]), unit=fingerprint(self.unit),
                                         practice=fingerprint(self.identity[1]), batch=fingerprint(self.refs["analysisId"]))
        if self.revision == 1 and self.step["step"] == 1:
            self.report.finish()
            self.report.start(2)

    def observe(self, obs, step, args, *, tool=READ):
        waiting = tool == WAIT
        # BLOCKED/HELD può riguardare sia i termini sia il modello. La
        # proiezione ridotta di wait.go non conserva missingTerms.
        if (obs.get("station") == "BLOCKED" and (obs.get("data") or obs).get("status") == "HELD"
                and step.get("action") == "BLOCKED"):
            self.bind(obs, plan_basis=False)
            if obs.get("revisionScope") == "TABLE_DRAFT" or "missingTerms" in (obs.get("data") or {}):
                self.track_revision(Sequence.TABLE_DRAFT, obs["revision"])
                raise Divergence("termini sospesi da MCP: " + reasons([step])[0])
            if "revisionScope" not in obs and "data" not in obs:
                raise Divergence("HELD senza risorsa di revisione: " + reasons([step])[0])
        draft = model = False
        if "revision" in obs or "station" in obs or "tableDraft" in obs:
            target = step["arguments"] if step.get("tool") == READ and step.get("action") == "CALL_TOOL" else None
            sequence = self.observation_sequence(obs, tool, args, target)
            self.terms = obs.get("station") == "TERMS"
            self.terms_read = None
            if self.terms:
                offered = target or (step.get("arguments") or {}).get("resumeArguments", {})
                if offered.get("view") == "ROW_MODEL" and "expectedRevision" in offered:
                    self.terms_read = offered.copy()
            draft = sequence == Sequence.TABLE_DRAFT and not self.terms
            model = sequence == Sequence.ROW_MODEL or self.terms
            if waiting and target:
                self.bind(target)
                if "expectedRevision" in target and (self.terms or self.read_sequence(target.get("view")) == sequence):
                    require(target["expectedRevision"] == obs["revision"], "lettura di altra revisione")
                if sequence is None:
                    # STATUS -> csvStation -> TABLE_DRAFT dopo CHANGES_REQUESTED.
                    # Il journal conserva il numero. Solo la lettura ha uno scope.
                    require(obs.get("analysisId") == target.get("analysisId") and obs.get("analysisId")
                            and type(obs.get("revision")) is int and target.get("view") in ("TABLE_DRAFT", "ROW_MODEL")
                            and "expectedRevision" not in target and not target.get("cursor") and not target.get("offset"),
                            "attesa senza risorsa di revisione")
                    self.bind(obs, plan_basis=False)
                    self.awaiting_draft_page = False
                    return
            require(sequence is not None, "attesa senza risorsa di revisione")
            if "analysisId" in obs or draft or "station" in obs:
                require(obs.get("analysisId") and args.get("analysisId", obs["analysisId"]) == obs["analysisId"],
                        "lettura di altra analisi")
            poll = step.get("action") == "POLL"
            pinned = bool(args.get("cursor") or args.get("offset"))
            if draft and "tableDraft" in obs and not waiting:
                pinned |= self.awaiting_draft_page
            value = obs["revision"]
            if "view" in args and "expectedRevision" in args:
                expected = args["expectedRevision"]
                require(type(value) is int and (value >= expected if poll else value == expected),
                        "lettura di altra revisione")
            if sequence == Sequence.ROW_MODEL:
                if waiting and poll and self.opened_from is not None and value == self.opened_from:
                    # MCP attende ancora sulla revisione che THS ha appena superato: nessun dato da leggere.
                    self.bind(obs, plan_basis=False)
                    return
                if value == self.model_revision:
                    self.opened_from = None
            self.track_revision(sequence, value, pinned=pinned and not poll, labels=draft and self.labelled(obs.get("tableDraft")))
        self.bind(obs, plan_basis=not (draft or self.terms))
        self.bind(obs.get("origin", {}))
        if obs.get("unitSummary", {}).get("singleReadyUnitRef"):
            self.bind({"unitRef": obs["unitSummary"]["singleReadyUnitRef"]})
        if self.revision and "tableDraft" not in obs and "phase" not in obs:
            self.publication.observe(obs)
        if self.prepared and obs is not self.prepared and obs.get("challengeId"):
            key = self.prepared["challengeId"]
            self.gateway.expiries[key] = challenge_expiry(obs, previous=self.gateway.expiries[key])
        if "unitRef" in obs and "schemaHash" in obs:
            require(self.refs.setdefault("unitSchema", obs["schemaHash"]) == obs["schemaHash"], "schema unità cambiato")
        if draft:
            self.awaiting_draft_page = "tableDraft" not in obs
            if "tableDraft" in obs:
                self.page(obs, args)
            else:
                self.draft = None
        elif model:
            self.awaiting_draft_page = False
            self.model(obs, args, step)
        if "batchId" in obs:
            expected = self.refs.get("review") if "tableDraft" in obs or "phase" in obs else self.refs["analysisId"]
            require(obs["batchId"] == expected, "batch discordante")

    def preparation(self, body):
        challenge = uuid(body["challengeId"])
        require(body["lockVersion"] == self.version + 1
                and (body["sourceId"], body["onboardingVersionId"]) == self.identity[:2]
                and body["basisHash"] == self.station["basisHash"] and body["revision"] == self.model_revision
                and challenge not in self.gateway.expiries, "ricevuta review.prepare negativa o incoerente")
        if self.prepared:
            require(all(body[k] == self.prepared[k] for k in ("receiptRef", "configurationHash", "profileHash")),
                    "rinnovo su altra ricevuta")
        self.version = body["lockVersion"]
        self.prepared = body
        self.gateway.expiries[challenge] = challenge_expiry(body)

    def texts(self):
        return self.taken.get("search", {})

    def next_search(self, options, refused=True, reason=None, suggestions=False):
        # Una ricerca rimandata da MCP non è stata registrata: la bozza ha ancora la stessa revisione e si ripete.
        if options and self.postponed == "search" and options[0]["expectedRevision"] == self.asked[0]:
            self.searched -= self.asked[1]
        before = set(self.searched)
        chosen = search_again(self.report, options, self.items, self.texts(), self.searched, refused,
                              local_fields(self.reading or {}), reason, suggestions)
        if chosen:
            self.asked = chosen["expectedRevision"], self.searched - before
        return chosen

    def defer_proposal(self):
        # La proposta non è stata registrata: dopo la ricerca si ripresenta la stessa lettura.
        self.previous_reading = self.reading
        self.previous_class = (self.draft or {}).get("rowClass", {}).get("classRef", self.chosen)
        self.revision, self.reading, self.again = self.revision - 1, None, self.taken

    def record_exclusions(self, args):
        names = {i["ordinal"]: i["name"] for i in self.items}
        for change in args["decisions"]:
            if change["action"] == "EXCLUDE":
                self.exclusions[names[change["ordinal"]]] = change["reason"]

    def adapt_groups(self):
        plan = self.reading
        groups = plan.get("groups", [])
        excluded = {i["name"] for i in self.items if i.get("disposition", {}).get("kind") == "EXCLUDE"}
        invalid = sorted({c["field"] for g in groups for c in g["when"]} & excluded)
        if not invalid:
            return
        included = [g for g in groups if g["action"] == "INCLUDE"]
        if not included or any(g.get("scope") != "LOT" or not g.get("key")
                               or g["key"] != included[0]["key"]
                               or g.get("classIri") != self.draft["rowClass"]["classRef"] for g in included):
            raise NoFitBlocked("Condizione esclusa e gruppi senza classe e chiave comuni")
        self.reading = dict(plan, key=included[0]["key"])
        del self.reading["groups"]
        self.report.current["singleUnit"] = dict(
            fields=invalid, reason="Una sola unità perché le colonne escluse non possono determinare i gruppi.")

    def search(self, args):
        self.record_exclusions(args)
        self.searching = args
        self.defer_proposal()
        return DECIDE, args

    def propose(self, plans, searches, reason=None):
        require(self.revision == int(bool(self.feedback)), "manca la rilettura ROW_MODEL della rettifica")
        selected = self.draft["rowClass"]["classRef"]
        require(selected and (not self.chosen or selected == self.chosen), "classe discordante")
        self.revision += 1
        self.reading, self.local_answer, self.taken = proposal(
            self.gateway, self.decisions, self.items, selected, self.revision, self.feedback, self.recheck,
            self.again or self.pending_plan)
        self.again = self.pending_plan = None
        # Se MCP accetta il piano con la nota ancora aperta, il significato resta quello:
        # le segnalazioni del driver riguardano chiave, lettore e dipendenze.
        optional = None if plans and reason == "CSV_REVIEW_COLUMNS" else self.next_search(
            searches, refused=not plans, reason=reason)
        if optional:
            return self.search(optional)
        self.adapt_groups()
        matching = [args for args in plans if args.get("csvPlan", self.reading) == self.reading]
        require(len(matching) == 1, "proposta assente o ambigua")
        args = matching[0]
        self.proposal_key = args.get("commandKey")
        self.proposal_action, self.proposed = "PROPOSE", self.revision
        if self.revision == 1:
            self.report.passed("profilo e proposta")
        return DECIDE, dict(args, csvPlan=self.reading)

    def unverifiable(self, offers):
        changes = [d for a in offers for d in a["decisions"]]
        ordinals = {d["ordinal"] for d in changes}
        names = [i["name"] for i in self.items if i["ordinal"] in ordinals]
        if not self.reading or len(names) != 1 or len(ordinals) != 1 or len(changes) != len(offers):
            raise NoFitBlocked("CSV_TERM_UNVERIFIABLE: proposta assente o colonna ambigua")
        name = names[0]
        if name in local_fields(self.reading):
            raise NoFitBlocked(f"CSV_TERM_UNVERIFIABLE: {name} è una chiave locale")
        def alternatives(action):
            return [a for a in offers if a["decisions"][0]["action"] == action]

        adopt = [a for a in alternatives("ADOPT") if a["decisions"][0].get("assessRef")]
        if len(adopt) == 1 and (name in self.taken.get("meaning", {}) or self.texts().get(name)):
            args = adopt[0]
            self.report.exchange("adopt", "chatbot", "driver")
        else:
            search = self.next_search(alternatives("REFORMULATE"), refused=False)
            if search:
                return self.search(search)
            intent = self.taken.get("noFit", {}).get(name, {})
            exclude = alternatives("EXCLUDE")
            if not exclude or name in key_fields(self.reading) or not (
                    intent or self.taken.get("meaning", {}).get(name)
                    or self.taken.get("csvPlan", {}).get("fields", {}).get(name, {}).get("reason")):
                why = "testi esauriti" if self.texts().get(name) else "testi assenti"
                if not alternatives("REFORMULATE"):
                    why = "ricerca non offerta"
                raise NoFitBlocked(f"CSV_TERM_UNVERIFIABLE: {name}, {why}, nessuna alternativa autorizzata")
            args = no_fit(exclude, self.items, self.reading, self.taken, self.searched)
            self.reading = after_exclusions(self.reading, {name})
            self.report.exchange("exclude", "chatbot", "driver")
        self.asked = args["expectedRevision"], set()
        return self.search(args)

    def choose(self, options, reason=None, action=None):
        calls = [(a["tool"], a["arguments"]) for a in options if a.get("tool") in self.gateway.tools]
        if reason == "CSV_MEANING_REQUIRED":
            require(action == "BLOCKED" and self.draft, "scelta di significato senza bozza")
            # La domanda può riguardare una colonna di una pagina non ancora letta.
            asked = {c["ordinal"] for t, a in calls if t == DECIDE for c in a.get("decisions", [])}
            if asked - {i["ordinal"] for i in self.items} and self.draft.get("nextCursor"):
                return READ, {"analysisId": self.draft["analysisId"], "view": "TABLE_DRAFT",
                              "cursor": self.draft["nextCursor"]}
            seen = dict(self.draft, items=self.items)
            self.meaning_required = True
            if self.reading and self.revision > int(bool(self.feedback)):
                self.defer_proposal()
            if not self.again and not self.pending_plan:
                # La richiesta può precedere la prima pagina completa della proposta.
                self.pending_plan = self.decisions.choose(
                    self.gateway, "plan", revision=self.revision + 1, rowClass=self.draft["rowClass"]["classRef"],
                    columns=[dict(name=i["name"], meaningOptions=i["disposition"].get("meaningOptions", []))
                             for i in seen["items"]], feedback=self.feedback, recheck=self.recheck)
            choice = self.again or self.pending_plan
            require(choice["revision"] == self.revision + 1, "revisione della decisione errata")
            if self.postponed == "search" and self.asked and self.draft["revision"] == self.asked[0]:
                self.searched -= self.asked[1]
            before = self.searched.copy()
            self.searching = meaning_batch(seen, [a for t, a in calls if t == DECIDE], choice, self.searched)
            self.asked = self.draft["revision"], self.searched - before
            self.record_exclusions(self.searching)
            self.report.exchange("meaning", "chatbot", "driver")
            return DECIDE, self.searching
        # Una ricerca TERMS può restituire la lettura già concordata, anche
        # citata. Rigenerarla dai candidati perderebbe esclusioni e chiavi locali.
        # Dopo una segnalazione MCP offre invece il piano della revisione precedente:
        # se quello nuovo non è ancora stato inviato, vale la risposta della persona.
        fresh = bool(self.feedback) and self.proposed != self.revision + 1
        if reason == "CSV_PLAN_REQUIRED" and self.again and not fresh and self.draft and not self.draft.get("nextCursor"):
            offers = [a for tool, a in calls if tool == DECIDE and a.get("rowAction") == "PROPOSE"
                      and "csvPlan" in a]
            if offers:
                require(self.draft["rowClass"]["classRef"] == self.previous_class, "classe discordante")
                saved = self.compact_reading if self.proposal_action == "PROPOSE_LOCAL" else self.previous_reading
                require(saved, "chiave locale non ricostruibile")
                # MCP stacca tutte le colonne escluse, anche quelle di un giro precedente.
                saved = after_exclusions(saved, {
                    i["name"] for i in self.items if i.get("disposition", {}).get("kind") == "EXCLUDE"})
                matches = [a for a in offers if a["expectedRevision"] == self.draft["revision"]
                           and plan_offer_matches(a["csvPlan"], saved)]
                require(len(matches) == 1, "ripresa del piano assente o ambigua")
                self.revision += 1
                self.reading, self.again = saved, None
                self.proposal_key, self.proposal_action = matches[0].get("commandKey"), "PROPOSE"
                self.adapt_groups()
                if self.reading != saved:
                    key = self.draft.get("proposalKey")
                    require(key, "Piano conservato con condizione esclusa, manca una nuova proposta")
                    self.proposal_key = key
                    return DECIDE, dict(analysisId=self.draft["analysisId"], expectedRevision=self.draft["revision"],
                                        commandKey=key, rowAction="PROPOSE", csvPlan=self.reading)
                return DECIDE, matches[0]
        local = [args for tool, args in calls if tool == DECIDE and "rowClassChoice" not in args and (
            args.get("rowAction") == "PROPOSE_LOCAL" or
            args.get("rowAction") == "PROPOSE" and local_fields(args.get("csvPlan") or {}))]
        searches = [args for tool, args in calls if tool == DECIDE and "rowClassChoice" not in args
                    and {d.get("action") for d in args.get("decisions", [])} == {"REFORMULATE"}]
        missing = reason == "NO_FIT_CANDIDATE" or any(a.get("reasonCode") == "NO_FIT_CANDIDATE" for a in options)
        linked = reason == "CSV_LINKED_PROPERTY_CHOICE" or any(
            a.get("reasonCode") == "CSV_LINKED_PROPERTY_CHOICE" for a in options)
        term = reason == "CSV_TERM_UNVERIFIABLE" or any(
            a.get("reasonCode") == "CSV_TERM_UNVERIFIABLE" for a in options)
        offers = [a for tool, a in calls if tool == DECIDE and a.get("decisions")] if term else []
        reopen = [args for tool, args in calls if tool == DECIDE and [
            d.get("action") for d in args.get("decisions", [])] == ["REOPEN"]]
        if (offers or local or missing or linked or reopen) and not self.reading and self.again:
            # MCP può chiedere la scelta successiva senza una nuova TABLE_DRAFT.
            self.revision += 1
            self.reading, self.again = self.previous_reading, None
        if offers:
            return self.unverifiable(offers)
        if reopen:
            # La persona ha chiesto come chiave una colonna esclusa in un giro precedente.
            names = {i["ordinal"]: i["name"] for i in self.items}
            name = names.get(reopen[0]["decisions"][0]["ordinal"])
            if len(reopen) != 1 or not self.reading or name not in key_fields(self.reading) or name in self.reopened:
                raise NoFitBlocked(f"{reason}: riapertura di {name} non prevista o ripetuta")
            self.reopened.add(name)
            self.exclusions.pop(name, None)
            self.report.exchange("reopen", "chatbot", "driver")
            self.asked = reopen[0]["expectedRevision"], set()
            return self.search(reopen[0])
        if local and self.reading:
            excluded = {i["name"] for i in self.items if i.get("disposition", {}).get("kind") == "EXCLUDE"}
            args = local_key(self.report, local, self.reading, self.local_answer, excluded)
            self.reading, self.proposal_key = args["csvPlan"], args["commandKey"]
            self.proposal_action = args["rowAction"]
            if self.proposal_action == "PROPOSE_LOCAL":
                # withLocalKeys usa la bozza della conferma, prima della ricerca.
                fields = self.reading["fields"].copy()
                keys = key_fields(self.reading)
                for item in self.items:
                    name = item["name"]
                    if (name in keys and "target" not in fields.get(name, {})
                            and item.get("disposition", {}).get("kind") in ("OPEN", "CANDIDATE")):
                        fields[name] = dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))
                self.compact_reading = dict(self.reading, fields=fields) if fields != self.reading["fields"] else None
            return DECIDE, args
        if missing or linked:
            if not self.reading:
                raise NoFitBlocked("NO_FIT_CANDIDATE: manca la proposta da correggere")
            intents = self.taken.get("noFit", {})
            offered = [a for a in options if a.get("tool") == DECIDE and DECIDE in self.gateway.tools]
            pages = [args for tool, args in calls if tool == READ and args.get("view") == "ROW_MODEL"]
            if pages:
                require(len(pages) == 1 and pages[0].get("offset", 0) > self.link_offset,
                        "pagina dei collegamenti non progressiva")
                self.link_offset = pages[0]["offset"]
                self.link_pages.extend(offered)
                return READ, pages[0]
            offered = self.link_pages + offered
            if self.link_pages:
                require(len({(a["arguments"]["expectedRevision"], d["ordinal"] if linked else None)
                             for a in offered for d in a["arguments"].get("decisions", [])}) == 1,
                        "colonna o revisione cambiata fra pagine dei collegamenti")
            self.link_pages, self.link_offset = [], 0
            args = linked_choice(offered, self.items, self.reading, intents, self.link_attempts, self.link_roots)
            if args:
                self.report.exchange("link", "chatbot", "driver")
                self.asked = args["expectedRevision"], set()
                # Una selezione di catalogo continua TERMS sulla stessa proposta.
                if args["decisions"][0].get("reason"):
                    self.searching = args
                    return DECIDE, args
                return self.search(args)
            searches = [a["arguments"] for a in offered if any(
                d["action"] == "REFORMULATE" for d in a["arguments"].get("decisions", []))]
            if searches:
                search = self.next_search(searches, refused=False, suggestions=True)
                if search:
                    return self.search(search)
            args = no_fit([a["arguments"] for a in offered], self.items, self.reading, self.taken, self.searched)
            names = {item["ordinal"]: item["name"] for item in self.items}
            self.reading = after_exclusions(self.reading, {names[c["ordinal"]] for c in args["decisions"]})
            self.report.exchange("exclude", "chatbot", "driver")
            self.asked = args["expectedRevision"], set()
            return self.search(args)
        # Solo dopo una proposta rifiutata: prima della proposta, anche per la rettifica, la ricerca è facoltativa.
        plans = [args for tool, args in calls if tool == DECIDE and args.get("rowAction") == "PROPOSE"]
        if fresh and reason == "CSV_PLAN_REQUIRED":
            plans = [{k: v for k, v in args.items() if k != "csvPlan"} for args in plans]
        if self.postponed == "plan" and self.reading and self.draft and self.items and not self.draft.get("nextCursor"):
            # Proposta rimandata da MCP, non rifiutata: non è stata registrata e si ripresenta la stessa lettura.
            self.defer_proposal()
        if searches and self.reading and self.revision != int(bool(self.feedback)):
            return self.search(self.next_search(searches, reason=reason))
        choices = [args for tool, args in calls if tool == DECIDE and "rowClassChoice" in args]
        # Nella bozza MCP offre anche «cerca un'altra classe» (ABSTAIN): non è una scelta da fare se la classe c'è già.
        if (self.draft or {}).get("rowClass", {}).get("classRef") and self.draft.get("phase") != "CLASS_CHOICE" and all(
                a["rowClassChoice"].get("action") == "ABSTAIN" for a in choices):
            choices = []
        if choices:
            row = (self.draft or {}).get("rowClass", {})
            return DECIDE, row_class(self.gateway, self.decisions, choices, row, [i["name"] for i in self.items])
        if self.draft and self.items and not self.draft.get("nextCursor"):
            if self.draft.get("proposalKey") and not plans and any(
                    tool == READ and a.get("view") == "TABLE_DRAFT" for tool, a in calls):
                plans.append(dict(analysisId=self.draft["analysisId"], commandKey=self.draft["proposalKey"],
                                  expectedRevision=self.draft["revision"], rowAction="PROPOSE"))
            # Senza nessuna proprietà pubblicabile MCP non offre la proposta, soltanto una nuova ricerca.
            if plans or searches:
                return self.propose(plans, searches, reason)
        reads = [(tool, args) for tool, args in calls if tool not in COMMANDS]
        if len(reads) > 1:
            view = "ROW_MODEL" if self.first and not self.feedback else "TABLE_DRAFT"
            reads = [(t, a) for t, a in reads if (t == READ and a.get("view") == view)
                     or (t == PREVIEW and a.get("unitRef") == self.refs.get("unitRef"))]
        if len(reads) != 1:
            shape = []
            for opt in options:
                args = opt.get("arguments") or {}
                shape.append(dict(tool=opt.get("tool"), keys=sorted(args), action=opt.get("action"),
                                  rowAction=args.get("rowAction"), argumentAction=args.get("action")))
            print("next action=", action, "reasonCode=", reason, "alternatives=", shape, file=sys.stderr)
            if action == "BLOCKED" and not calls and all(
                    opt.get("action") == "WAIT_FOR_HUMAN" and not opt.get("tool") for opt in options):
                raise Divergence(f"MCP BLOCKED {reason}: intervento manuale richiesto")
            raise Divergence("alternativa next assente o ambigua")
        return reads[0]

    def review(self, challenge, deadline):
        require(self.prepared and challenge == self.prepared["challengeId"]
                and self.version == self.prepared["lockVersion"], "THS senza preparazione coerente")
        self.checking_first = not self.first
        session = self.gateway.card(challenge)
        card = session["card"]
        expiry = self.gateway.expiries[challenge]
        if deadline is not None:
            expiry = min(expiry, deadline) if expiry is not None else deadline
        self.gateway.expiries[challenge] = challenge_expiry(card["progress"], card, previous=expiry)
        self.gateway.require_live(challenge)
        self.bind(card["progress"])
        self.bind(card["reviewSnapshot"]["file"])
        self.report.record(*card["rowModel"]["result"].get("rules", []))
        details = inspect_card(card, self.raw, self.refs["assetId"], self.unit, self.station, challenge,
                               self.reading, self.items, self.version, compact_local=self.proposal_action == "PROPOSE_LOCAL",
                               terms_published=self.terms_revision == self.revision, diagnostics=self.step)
        if self.terms_revision == self.revision:
            # La pubblicazione dei termini approvati in questa revisione fa avanzare il catalogo:
            # la scheda è legata a quello nuovo, che vale anche per la revisione successiva.
            self.catalog = details["catalogHash"]
        require(details["catalogHash"] == self.catalog
                and card["rowModel"]["plan"]["roots"]["record"] == self.draft["rowClass"]["classRef"],
                "revisione, catalogo o classe discordante dalla preparazione")
        target = self.report.steps[self.revision - 1]
        check_meanings(card["rowModel"]["plan"], self.items, self.taken.get("meaning", {}),
                       self.meaning_terms, target, self.meaning_required, self.exclusions,
                       self.taken.get("sameMeaning"))
        self.checking_first = False
        target["receiptEvidence"] = "ricevuta Onboarding riletta in THS"
        target["fingerprints"].update(details)
        if self.first:
            self.step["difference"] = compare(self.first, card, self.notes, self.reading["answer"], self.feedback)
            require(set(self.recheck) <= set(card["rowModel"]["plan"]["change"]["recheck"]),
                    "riesame MCP non conservato")
            self.report.passed("confronto R2")
            self.step["observed"].append("R2 confrontata in THS")
            if self.opening:
                challenge, session = self.open_columns(challenge, session)
            if self.caso == "V":
                from .vocabolari import permessi
                permessi(session["card"])
            reply = self.publication.confirm(self.gateway, challenge, session, self.raw)
            self.bind(reply)
            self.version = reply["lockVersion"]
            return
        self.report.passed("verifica R1", 1)
        self.report.passed("scheda R1")
        if self.caso == "W":
            require(any(s.get("copertura") == "W" for s in self.report.steps),
                    "W: manca la copertura parziale")
            self.step["decisioneW"] = True
            raise NoFitBlocked("Copertura parziale. La persona decide in THS se accettare la riga irrisolta.")
        self.first = card
        self.step["observed"].append("R1 verificata in THS")
        self.report.exchange("feedback", "revisore", "driver")
        groups = {g["id"] for g in card["rowModel"]["plan"]["groups"]}
        header = card["rowModel"]["source"]["projection"]["header"]
        require(self.notes and all(
            (n["section"] == "IDENTITY" and n["target"] in groups)
            or (n["section"] == "FIELD" and n["target"] in header) for n in self.notes),
            "segnalazione non applicabile alla scheda")
        result = self.gateway.changes(challenge, session, self.notes)
        self.bind(result)
        require(result.get("revision", 1) == 1 and result["state"] == "CHANGES_REQUESTED"
                and same_notes(result["reviewFeedback"], self.notes)
                and result["onboardingVersionId"] == self.identity[1] and result["sourceId"] == self.identity[0]
                and result["lockVersion"] == card["lockVersion"] + 1
                and result["basisHash"] == self.station["basisHash"], "richiesta modifiche non registrata")
        self.version = result["lockVersion"]
        self.step["fingerprints"]["feedback"] = fingerprint(self.notes)
        # Rilettura senza ripetere il comando umano.
        closed = self.gateway.card(challenge)["card"]
        self.bind(closed)
        progress = closed.get("progress", {})
        self.bind(progress)
        require(progress.get("revision", 1) == 1 and progress.get("lockVersion", self.version) == self.version,
                "ricevuta di modifica di altra revisione")
        require(closed.get("source_id", self.identity[0]) == self.identity[0]
                and closed.get("onboarding_version_id", self.identity[1]) == self.identity[1]
                and closed["challenge_id"] == challenge and closed["status"] == "CANCELLED"
                and closed["onboardingState"] == "CHANGES_REQUESTED", "sfida R1 ancora valida")

        self.prepared = None
        # Dopo la rettifica resta il limite inferiore, senza una fase da completare.
        self.awaiting_draft_page = False
        self.draft = None

    def open_columns(self, challenge, session):
        """La persona rende pubbliche alcune colonne nella scheda. La nuova verifica dà una nuova scheda da confermare."""
        card = session["card"]
        require(card["columnAccess"] is True and all(
            leaf["dataAccessLabel"] == "RESTRICTED" for leaf in card["rowModel"]["plan"]["leaves"]),
            "la scheda non parte con tutte le colonne riservate")
        ordinals = openable(card, self.opening, self.declared)
        header = card["rowModel"]["source"]["projection"]["header"]
        checked = [i for i in ordinals if header[i] in card["personalWarnings"]]
        if checked:
            refused = self.gateway.access(challenge, session, ordinals)
            require((refused["state"], refused.get("code")) == ("REFUSED", "CSV_PERSONAL_REVIEW_REQUIRED"),
                    "colonna con avviso aperta senza dichiarazione")
            self.step["observed"].append(dict(
                refusedWithoutDeclaration=refused["code"], syntheticDeclaration=checked,
                note="Dichiarazione sintetica su dati inventati: prova il meccanismo, non una decisione umana."))
        reply = self.gateway.access(challenge, session, ordinals, checked)
        require(reply["state"] == "IN_REVIEW", "apertura delle colonne non accettata")
        fresh = self.gateway.card(uuid(reply["challengeId"]))
        inspect_access(card, fresh["card"], reply, ordinals, vocabolari=self.caso == "V")
        self.gateway.expiries[reply["challengeId"]] = challenge_expiry(fresh["card"]["progress"], fresh["card"])
        # inspect_access ha verificato la revisione successiva nella scheda THS.
        self.opened_from = self.model_revision
        self.track_revision(Sequence.ROW_MODEL, reply["revision"])
        self.revision = reply["revision"]
        self.version = reply["version"]
        self.prepared = {k: fresh["card"]["progress"][k]
                         for k in ("challengeId", "configurationHash", "profileHash", "receiptRef")}
        self.bind(fresh["card"]["progress"])
        self.step["observed"].append(dict(openedOrdinals=ordinals, revision=reply["revision"]))
        return reply["challengeId"], fresh

    def human(self, human, deadline):
        self.report.record(human)
        self.bind(human)
        if human["decisionKind"] == "CHOOSE_FILE":
            handoff = self.gateway.challenge(human["reviewUrl"], True)
            self.bind({"handoffId": handoff})
            if self.handoff is None:
                require("assetId" not in self.refs and (deadline is None or deadline > time.time()),
                        "asset già caricato o selettore scaduto")
                receipt = self.gateway.upload(handoff, self.filename, self.raw)
                self.bind(receipt)
                self.handoff = handoff
        else:
            require(human["decisionKind"] == "APPROVE_OR_REJECT", "richiesta HUMAN fuori perimetro")
            challenge = self.gateway.challenge(human["reviewUrl"])
            if self.publication.approved:
                # Un'attesa può finire prima che MCP rilegga la decisione: il link è lo stesso e la persona ha già deciso.
                require(self.prepared and challenge == self.prepared["challengeId"], "richiesta HUMAN fuori perimetro")
                return
            self.review(challenge, deadline)

    def guard(self, tool, args, obs, step):
        if tool == DECIDE:
            expired = (step.get("reasonCode") == "ANALYSIS_CURSOR_EXPIRED"
                       and step.get("action") == "CALL_TOOL" and step.get("tool") == READ
                       and step.get("arguments", {}).get("view") == "TABLE_DRAFT")
            later = (step.get("reasonCode") == "TRANSIENT_OWNER_WAIT" or expired) and args is not None
            self.postponed = ("search" if "decisions" in args else "plan" if args.get("rowAction") in ("PROPOSE", "PROPOSE_LOCAL") else None) if later else None
            if expired and self.postponed == "plan" and self.reading:
                self.expired_plan = True
                # La nuova bozza può offrire direttamente il piano concordato.
                self.defer_proposal()
                self.postponed = None
        if step.get("action") == "POLL" or tool == WAIT:
            return  # un'attesa chiesta da MCP può durare minuti: la limitano tempo e richieste del giro
        # I token, le chiavi e i codici diagnostici non rappresentano progressi.
        state = {k: obs[k] for k in ("phase", "revision", "counts", "station", "status", "state") if k in obs}
        if obs.get("station") == "TERMS":
            # Il numero di termini preparati è esposto solo nel messaggio di avanzamento.
            state.update(basis=obs.get("basisHash"), verified=obs.get("data", {}).get("columnsVerified"),
                         progress=step.get("userMessage"))
        state.update(owner=self.version, modelState=obs.get("data", {}).get("status"), changes=bool(self.feedback),
                     proposals=self.revision, human=bool(self.first), approved=self.publication.approved)
        page = {k: args[k] for k in ("view", "offset", "jobId", "unitRef") if k in args}
        if tool == DECIDE:
            page["draftRevision"] = args.get("expectedRevision")
        page["columns"] = [i.get("ordinal") for i in obs.get("tableDraft", {}).get("items") or []]
        key = fingerprint([tool, page, state, step.get("tool")])
        self.cycles[key] = self.cycles.get(key, 0) + 1
        require(self.cycles[key] <= 4, "ciclo next senza progressi dopo " + tool)

    def follow(self, step):
        options = step.get("alternatives", [])
        if step.get("reasonCode") == "CSV_MEANING_REQUIRED":
            require(step.get("actor") == "AGENT" and options, "scelta di significato non offerta al chatbot")
        human = step.get("human")
        if step.get("action") == "WAIT_FOR_HUMAN":
            require(human or any(opt.get("human") for opt in options),
                    f"WAIT_FOR_HUMAN {step.get('reasonCode')}: azione assente dal copione")
        dates = [step.get("deadline")]
        if self.expired_plan and step.get("reasonCode") == "CSV_PLAN_REQUIRED":
            if step.get("tool") == DECIDE:
                options = [step]
            require(any(opt.get("tool") == DECIDE and opt.get("arguments", {}).get("rowAction") == "PROPOSE"
                        for opt in options), "MCP CSV_PLAN_REQUIRED: next senza PROPOSE e commandKey dopo la rilettura")
        if options:
            humans = [opt for opt in options if opt.get("human")]
            if humans:
                require(not human and len(humans) == 1, "sfida THS ambigua")
                human = humans[0]["human"]
                dates.append(humans[0].get("deadline"))
                options = [opt for opt in options if not opt.get("human")] or humans
            tool, args = self.choose(options, step.get("reasonCode"), step.get("action"))
            step = next((opt for opt in options if opt.get("arguments") is args), step)
        else:
            if step.get("reasonCode") in ("NO_FIT_CANDIDATE", "CSV_TERM_UNVERIFIABLE") and not step.get("tool"):
                raise NoFitBlocked(step["reasonCode"] + ": nessuna alternativa offerta da MCP")
            tool, args = step.get("tool"), step.get("arguments")
        require(tool in self.gateway.tools and isinstance(args, dict), "next senza strumento pubblicato o argomenti")
        if self.expired_plan and tool == DECIDE and args.get("rowAction") == "PROPOSE":
            self.expired_plan = False
        dates.extend([step.get("deadline"), (human or {}).get("expiresAt")])
        deadline = min((instant(t) for t in dates if t), default=None)
        if human:
            require(human.get("decisionKind") in ("CHOOSE_FILE", "APPROVE_OR_REJECT", "APPROVE_EACH_ROW")
                    and human.get("reviewUrl"), "WAIT_FOR_HUMAN: azione non prevista dal copione o link THS assente")
            require(tool not in COMMANDS, "continuazione THS con comando estraneo")
            self.bind(args)
            self.bind(args.get("resumeArguments", {}))
            if self.terms and human.get("decisionKind") == "APPROVE_EACH_ROW":
                require(tool in (WAIT, READ), "continuazione termini inattesa")
                require(deadline and deadline > time.time(), "scadenza termini assente o superata")
                self.before(tool, args)
                self.bind(human)
                self.report.record(human)
                with self.report.human():
                    self.gateway.approve_terms(human["reviewUrl"], deadline)
            else:
                with self.report.human():
                    self.human(human, deadline)
        elif "pollAfterSeconds" in step:
            delay = step.get("pollAfterSeconds", 0)
            require(0 <= delay < self.gateway.end - time.monotonic(), "tempo di attesa esaurito")
            if delay:
                self.report.sleep(delay)
        if not human and deadline is not None and tool in COMMANDS | {WAIT}:
            require(deadline > time.time(), "attesa scaduta")
        return tool, args

    def run(self):
        tool, args = UPLOAD, self.gateway.discover()
        while True:
            self.before(tool, args)
            obs, step, error = self.gateway.call(tool, args)
            if step.get("reasonCode") == "TRANSIENT_OWNER_WAIT" and step.get("tool") == WAIT and args.get("commandKey") in self.keys:
                self.keys[args["commandKey"]] = fingerprint(args)
            if tool == WAIT:
                self.bind(self.gateway.envelope)
            self.guard(tool, args, obs, step)
            # Una preparazione rimandata da MCP non porta ricevuta: si attende e si ripete.
            if tool == PREPARE and not error and step.get("reasonCode") != "TRANSIENT_OWNER_WAIT":
                self.preparation(obs)
            self.observe(obs, step, self.gateway.read_args, tool=tool)
            if self.step["outcome"] == "BLOCKED":
                return
            if self.publication.approved:
                self.publication.quiet(self.gateway.envelope)
            if error and self.publication.readable == 0 and self.publication.selector and obs.get("code") == HIDDEN:
                self.publication.hidden(obs)
                return
            if step.get("action") == "DONE":
                require(not error and self.publication.selector and tool in (SEARCH, WAIT),
                        "next terminato prima della lettura UDP")
                self.publication.receipt(obs, step)
                return
            tool, args = self.follow(step)


def run(cfg, filename, raw, decisions, notes, transport=https, *, oracle=None, outcome_file=None, opening=0, declared=(), report=None):
    report = report or Report()
    flow = None
    try:
        require(0 < len(raw) <= cfg["limits"]["csvBytes"], "dimensione CSV fuori limite")
        report.current["fingerprints"]["fileHash"] = digest(raw)
        gateway = Gateway(cfg, report, transport)
        flow = Flow(gateway, filename, raw, decisions, notes, oracle, outcome_file, opening, declared)
        flow.run()
        require(time.monotonic() <= gateway.end, "tempo esaurito")
    except NoFitBlocked as error:
        report.finish("BLOCKED", str(error))
    except Divergence as error:
        report.finish("ERROR", str(error))
    except (OSError, http.client.HTTPException):
        report.finish("ERROR", "trasporto o materiale di sessione indisponibile")
    except (csv.Error, re.error, ValueError, KeyError, TypeError, IndexError, AttributeError,
            StopIteration, RecursionError, OverflowError):
        # La traccia va solo su stderr: serve a capire se il difetto è del driver o del documento.
        traceback.print_exc(limit=6, file=sys.stderr)
        report.finish("ERROR", "documento non conforme")
    if flow and flow.checking_first and report.current["outcome"] != "BLOCKED":
        report.steps[0]["checks"]["verifica R1"] = "FAIL"
        report.steps[0].update(outcome="ERROR", firstDivergence=report.current["firstDivergence"],
                               receiptEvidence="ricevuta R1 non valida")
    return report.steps
