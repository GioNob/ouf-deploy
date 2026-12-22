"""Doppio del Gateway senza socket. Sequenze osservabili dal client CSV."""
import csv
import hashlib
import io
import json
from collections import Counter
from uuid import UUID, uuid4


VERSION = "2026-07-28"
PREFIX = "io.modelcontextprotocol/"
BASE = "https://gateway.invalid"
BATCH = "a" * 64
CATALOG = "sha256:" + "c" * 64
TRAP = "synthetic-never-log-me"


def exact(obj, keys):
    if set(obj) != set(keys.split()):
        raise ValueError("unexpected fields")


def h(value):
    # Le chiavi delle fixture del server sono ASCII.
    if not isinstance(value, bytes):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(value).hexdigest()


def uid():
    return str(uuid4())


def step(action, **kw):
    return {"contract": "ouf.next-step.v1", "action": action, "reasonCode": "TEST",
            "userMessage": TRAP, **kw}


def call(name, **args):
    return step("CALL_TOOL", tool="source." + name, arguments=args)


def wait(kind, url):
    return step("WAIT_FOR_HUMAN", tool="ouf.wait", arguments=WAIT.copy(), deadline="2099-01-01T00:00:00Z",
                human={"reviewUrl": BASE + url, "decisionKind": kind})


WAIT = {"waitRef": TRAP + "_synthetic_wait_reference"}


def alternative(step):
    return {k: v for k, v in step.items() if k != "contract"}


def poll():
    return step("POLL", pollAfterSeconds=1, terminalStates=["VISIBLE", "EXECUTION_BLOCKED", "REJECTED", "REVOKED", "CANCELLED"],
                tool="ouf.wait", arguments=WAIT.copy())


def read_model():
    return call("analysis.read", analysisId=BATCH, view="ROW_MODEL")


def impact(header, notes, old, new):
    """Il server ricalcola l'impatto sui due piani fino a stabilizzazione."""
    whole = any(n["section"] != "FIELD" for n in notes) or any(
        old[k] != new[k] for k in ("grain", "roots", "groups", "nodes", "valueMaps"))
    fields = [k for k in header if whole or any(n["target"] == k for n in notes)]
    touched = set(fields)
    for before, after in zip(old["leaves"], new["leaves"], strict=True):
        if before != after:
            touched.add(after["field"])
    size = -1
    while size != len(touched):
        size = len(touched)
        for plan in (old, new):
            for entry in plan["groups"] + [s for node in plan["nodes"] for s in node["path"]]:
                if touched.intersection(entry.get("key", [])):
                    return fields, header[:]
            for leaf in plan["leaves"]:
                related = {leaf["field"], *leaf["dependsOn"]}
                if touched & related:
                    touched.update(related)
    return fields, [k for k in header if k in touched]


class StrictServer:
    def __init__(self, raw, delimiter=";", attachment=False):
        self.raw = raw
        self.draft_revision = 17
        self.meaning_rounds = {}  # ordinal -> pagine successive di candidati
        self.meaning_commands = []
        self.published = {}
        self.class_queries = []
        self.class_query = None
        self.no_fit = set()
        self.no_fit_commands = []
        self.no_fit_offers = {}
        self.labels = {}
        self.asset, self.practice, self.model, self.handoff = uid(), uid(), uid(), uid()
        self.source = "synthetic"
        self.catalog = dict(version="one", hash=CATALOG, publicationSetId=uid())
        self.revision = self.posts = 0
        self.calls, self.cards, self.commands = [], [], []
        self.attachment = attachment
        self.local_key = None  # colonna chiave senza proprietà pubblicata
        self.compact_local = False
        self.reopen_key, self.reopened = None, []
        self.pending_local = None
        self.governed = False  # accesso per colonna: ogni foglia nasce riservata
        self.opened, self.verifying, self.shift = [], 1, 0
        self.tools = dict.fromkeys(("source.file.profile", "source.file.preview", "source.analysis.plan",
                                    "source.analysis.read", "source.analysis.decide", "source.file.upload.status",
                                    "source.onboarding.review.prepare", "source.onboarding.read",
                                    "urban.object.search", "ouf.wait"), {})
        self.tools["source.file.upload"] = {"properties": {"file": {}} if attachment else {}}
        self.projections = []
        self.receipts = [uid(), uid(), uid()]
        self.lot = uid()
        self.publication = uid() + ":1:" + h("bundle")
        self.lifecycle = iter(["PUBLISHED", "INSTALLED", "RUNNING", "DELIVERED", "VISIBLE"])
        self.status = None
        self.warnings = {}
        self.confirmed = False
        self.class_read = True
        reader = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), delimiter=delimiter, strict=True)
        self.header = next(reader)
        self.rows = []
        width = len(self.header)
        for record in reader:
            populated = [i for i, value in enumerate(record) if any(
                not c.isspace() or 28 <= ord(c) <= 31 for c in value)]
            if not record or (width > 1 and not populated):
                continue
            if len(record) < width or any(i >= width for i in populated):
                raise ValueError("invalid row width")
            self.rows.append(dict(zip(self.header, record)))
        projection = dict(delimiter=delimiter, quote='"', encoding="UTF-8", header=self.header, columns={})
        observed = dict(fileHash=h(raw), rowCount=len(self.rows), columns={})
        for name in self.header:
            counts = Counter(r[name] for r in self.rows if r[name])
            missing = len(self.rows) - counts.total()
            projection["columns"][name] = dict(type="string", description=name, nullable=missing > 0)
            observed["columns"][name] = dict(distinctCount=len(counts), nullCount=missing, frequenciesHash=h(counts))
        base = dict(schemaVersion="prisma-projection-1", projection=projection)
        self.unit = dict(unitRef="table:0", profileId=uid(), profileVersion=1, schemaHash=h(self.header))
        self.src = dict(**base, sourceId=self.source, unitProfileRef=self.unit, mode="CSV",
                        schemaHash=h(base), observed=observed)
        self.review_id, self.tenant = uid(), uid()
        self.class_ref = "urn:fixture:" + ("PuntoDiErogazioneDelServizio" if "codice_plesso" in self.header
                                           else "Accommodation" if "codice_struttura" in self.header
                                           else "PointOfInterest")
        labels = {"comune": "Denominazione del comune", "nome": "Nome della struttura ricettiva",
                  "intitolazione": "Denominazione", "indirizzo": "Indirizzo completo"}
        self.labels = {i: labels[name] for i, name in enumerate(self.header) if name in labels}
        self.chosen = False
        self.changed = False

    def __call__(self, cfg, method, path, headers, body, timeout):
        self.calls.append(path)
        if path != "/mcp":
            assert "Authorization" not in headers and "Mcp-Method" not in headers
            return self.ths(method, path, headers, body)
        assert method == "POST" and "Cookie" not in headers and headers["Authorization"] == "Bearer " + TRAP
        req = json.loads(body)
        exact(req, "jsonrpc id method params")
        assert req["jsonrpc"] == "2.0" and headers["Mcp-Protocol-Version"] == VERSION
        assert headers["Mcp-Method"] == req["method"] and headers["Accept"] == "application/json, text/event-stream"
        params = req["params"]
        assert params["_meta"] == {PREFIX + "protocolVersion": VERSION, PREFIX + "clientCapabilities": {},
                                   PREFIX + "clientInfo": {"name": "ouf-composed-csv", "version": "1"}}
        if req["method"] == "tools/list":
            assert "Mcp-Name" not in headers
            exact(params, "_meta cursor" if "cursor" in params else "_meta")
            names = list(self.tools)
            if "cursor" in params:
                assert params["cursor"] == TRAP
                result = {"tools": [dict(name=n, inputSchema=self.tools[n]) for n in names[2:]]}
            else:
                result = {"tools": [dict(name=n, inputSchema=self.tools[n]) for n in names[:2]],
                          "nextCursor": TRAP}
        else:
            assert req["method"] == "tools/call"
            exact(params, "_meta name arguments")
            name = params["name"]
            assert name == headers["Mcp-Name"]
            args = params["arguments"]
            self.calls.append(name)
            try:
                if name == "source.file.upload" and not self.attachment:
                    exact(args, "")
                body = self.invoke(name, args)
                result = {"structuredContent": body}
            except ValueError:
                return dict(jsonrpc="2.0", id=req["id"], error={"code": -32602, "message": TRAP})
        return {"jsonrpc": "2.0", "id": req["id"], "result": result}

    def invoke(self, tool, args):
        if tool == "source.file.upload":
            if self.attachment:
                exact(args["file"], "file_id download_url mime_type")
                return self.uploaded()
            return dict(status="AWAITING_FILE_SELECTION", handoffId=self.handoff, next=wait("CHOOSE_FILE", "/trusted-human/managed-files/?handoff=" + self.handoff))
        if tool == "urban.object.search":
            exact(args, "sourceId canonicalType publicationRef practiceRef limit")
            assert self.confirmed and args == self.selector
            if self.governed and not self.opened:
                return dict(code="CSV_GENERATION_NOT_VISIBLE", retryable=True, next=poll())
            return dict(publicationRef=self.publication, lotId=self.lot, sequenceNo=3,
                        visibleHash=h(["visible", self.outcome["outcomeHash"]]), count=self.outcome["represented"],
                        state="VISIBLE", next=step("DONE", reasonCode="READ_VERIFIED", outcome="SUCCEEDED"))
        if tool == "ouf.wait":
            assert args == WAIT
            if self.confirmed:
                self.status = next(self.lifecycle)
                result = self.station(self.status)
            elif self.changed:
                self.status = "CHANGES_REQUESTED"
                self.changed = False
                result = self.station(self.status)
            elif self.revision:
                self.status = "PASS" if self.status == "VERIFYING" else "VERIFYING"
                result = self.station(self.status)
            elif self.chosen:
                return dict(changed=True, observation=dict(analysisId=BATCH, phase="DRAFT", revision=self.draft_revision, counts={}),
                            next=call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))
            elif not getattr(self, "planned", False):
                return dict(changed=True, observation=dict(assetId=self.asset, status="STAGED"),
                            next=self.uploaded()["next"])
            else:
                result = self.page({})
                result["counts"] = {}
            kind = "phase" if "phase" in result else "status"
            if kind == "status":
                result["status"] = result["data"]["status"]
            projection = ("phase", "counts") if kind == "phase" else ("station", "status")
            obs = {k: result[k] for k in ("analysisId", "revision", *projection)}
            self.projections.append(obs)
            nxt = result["next"]
            # La proiezione corta non contiene note o motivi. Rileggere dalla prima pagina.
            if obs.get("status") in ("CHANGES_REQUESTED", "BLOCKED", "PASS"):
                nxt = read_model()
                nxt["arguments"]["expectedRevision"] = obs["revision"]
            if obs.get("phase") == "CLASS_CHOICE" and self.class_read:
                nxt = call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT")
            return dict(changed=True, observation=obs, next=nxt)
        if tool == "source.file.profile":
            exact(args, "assetId commandKey")
            assert args["assetId"] == self.asset
            ref, profile = self.unit["unitRef"], self.unit["profileId"]
            return dict(profileId=profile, unitSummary=dict(readyUnits=1, singleReadyUnitRef=ref),
                        next=call("file.preview", view="UNIT", unitRef=ref, profileId=profile))
        if tool == "source.file.preview":
            if args.get("view") != "UNIT":
                return dict(profileId=self.unit["profileId"], status="PROFILE_AVAILABLE",
                            unitSummary=dict(readyUnits=1, singleReadyUnitRef=self.unit["unitRef"]),
                            next=call("file.preview", view="UNIT", unitRef=self.unit["unitRef"],
                                      profileId=self.unit["profileId"]))
            assert args["profileId"] == self.unit["profileId"] and args["unitRef"] == self.unit["unitRef"]
            return dict(**self.unit, workflowState="PROFILE_COLUMNS", status="READY", unitKind="TABLE", origin=dict(assetId=self.asset),
                        next=call("analysis.plan", mode="BATCH_V1", assetId=self.asset, commandKey=uid(),
                                  unitProfileRef=self.unit.copy(), tableDiscoveryVersion=1))
        if tool == "source.analysis.plan":
            exact(args, "assetId mode tableDiscoveryVersion unitProfileRef commandKey")
            assert args["tableDiscoveryVersion"] == 1 and args["unitProfileRef"] == self.unit
            self.planned = True
            draft = dict(phase="ROW_CLASSES", analysisId=BATCH, revision=16, profileRef=self.unit,
                         catalogHash=CATALOG[7:], tableReviewId=self.review_id, rowClass={}, items=[])
            return dict(analysisId=BATCH, phase="ROW_CLASSES", revision=16, next=poll(),
                        mode="BATCH_V1", view="TABLE_DRAFT", state="RUNNING", counts={},
                        batchId=self.review_id, observationVersion=h(draft), tableDraft=draft)
        assert args["analysisId"] == BATCH
        if tool == "source.analysis.read":
            if args["view"] == "ROW_MODEL":
                exact(args, "analysisId view" + (" expectedRevision" if "expectedRevision" in args else "")
                      + (" offset" if "offset" in args else ""))
                assert args.get("expectedRevision", self.revision) == self.revision
                return self.station(self.status, args.get("offset", 0))
            assert args["view"] in ("TABLE_DRAFT", "BATCH")
            exact(args, "analysisId view cursor" if "cursor" in args else "analysisId view")
            return self.page(args)
        if tool == "source.analysis.decide":
            assert UUID(args["commandKey"]).version == 4
            if not self.chosen:
                exact(args, "analysisId commandKey batchId expectedRevision rowClassChoice")
                if args["rowClassChoice"]["action"] == "ABSTAIN":
                    assert args["commandKey"] == self.abstain_key
                    self.class_queries.append(args["rowClassChoice"]["reason"])
                    return self.refresh()
                assert args["rowClassChoice"] == self.choice
                assert args["rowClassChoice"]["classRef"] == self.class_ref and args["commandKey"] == self.offered
                self.chosen = True
                return dict(analysisId=BATCH, revision=self.draft_revision, phase="DRAFT", batchId=self.review_id,
                            decisions=[dict(ordinal=0, action="ADOPT", status="RECORDED")],
                            next=call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))
            if "decisions" in args:
                if args["commandKey"] in self.no_fit_offers:
                    i, action = self.no_fit_offers[args["commandKey"]]
                    change, = args["decisions"]
                    assert (change["ordinal"], change["action"]) == (i, action)
                    self.no_fit_commands.append(change)
                    if action == "EXCLUDE":
                        assert change["reason"].strip()
                        self.published[i] = None
                        self.no_fit.remove(i)
                    self.no_fit_offers.clear()
                    return self.refresh()
                if args["commandKey"] == self.reopen_key:
                    change, = args["decisions"]
                    assert change["action"] == "REOPEN" and self.published[change["ordinal"]] is None
                    self.reopened.append(change["ordinal"])
                    del self.published[change["ordinal"]]
                    self.local_key = self.header[change["ordinal"]]
                    return self.refresh()
                return self.record_meanings(args)
            exact(args, "analysisId commandKey expectedRevision rowAction csvPlan")
            assert args["expectedRevision"] == self.draft_revision
            assert args["commandKey"] == self.offered
            plan = args["csvPlan"]
            if self.pending_local:
                previous, completed = self.pending_local
                assert args["rowAction"] == "PROPOSE_LOCAL" and plan == previous
                plan, self.pending_local = completed, None
            else:
                assert args["rowAction"] == "PROPOSE"
            left = [i for i, name in enumerate(self.header)
                    if self.published.get(i, "") is None and name in plan.get("key", [])]
            if left:
                self.reopen_key = uid()
                option = alternative(call("analysis.decide", analysisId=BATCH, expectedRevision=self.draft_revision,
                                          batchId=self.review_id, commandKey=self.reopen_key,
                                          decisions=[dict(ordinal=left[0], action="REOPEN",
                                                          reason="La colonna serve a distinguere le righe.")]))
                return dict(code="CSV_KEY_EXCLUDED", next=step("BLOCKED", reasonCode="CSV_KEY_EXCLUDED",
                                                              actor="AGENT", alternatives=[option]))
            if self.local_key and not any("target" in f for f in plan["fields"].values()):
                fields = {k: v for k, v in plan["fields"].items() if k != self.local_key}
                fields[self.local_key] = dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))
                self.offered = uid()
                option = alternative(call("analysis.decide", analysisId=BATCH, expectedRevision=self.draft_revision, rowAction="PROPOSE",
                                          commandKey=self.offered, csvPlan=dict(plan, fields=fields)))
                if self.compact_local:
                    self.pending_local = plan, option["arguments"].pop("csvPlan")
                    option["arguments"]["rowAction"] = "PROPOSE_LOCAL"
                other = alternative(call("analysis.decide", analysisId=BATCH, expectedRevision=self.draft_revision, batchId=self.review_id,
                                         commandKey=uid(), decisions=[dict(ordinal=0, action="REFORMULATE", intent="identificativo")]))
                return dict(code="CSV_KEY_PROPERTY_REQUIRED", next=step("BLOCKED", reasonCode="CSV_KEY_PROPERTY_REQUIRED",
                                                                        actor="AGENT", alternatives=[option, other]))
            if self.no_fit:
                options = []
                for i in sorted(self.no_fit):
                    for action in ("REFORMULATE", "EXCLUDE"):
                        key = uid()
                        self.no_fit_offers[key] = i, action
                        options.append(alternative(call("analysis.decide", analysisId=BATCH,
                            expectedRevision=self.draft_revision, commandKey=key, batchId=self.review_id,
                            decisions=[dict(ordinal=i, action=action)])))
                return dict(code="NO_FIT_CANDIDATE", next=step("BLOCKED", reasonCode="NO_FIT_CANDIDATE",
                                                              actor="AGENT", alternatives=options))
            self.commands.append(args["commandKey"])
            self.revision += 1
            self.build(plan)
            self.status = "PREPARED"
            return self.station("VERIFYING")
        assert tool == "source.onboarding.review.prepare"
        exact(args, "analysisId sourceId onboardingVersionId expectedVersion commandKey unitProfileRef")
        assert args == self.prepare
        self.challenge = uid()
        self.status = "IN_REVIEW"
        return dict(**self.progress(), next=read_model())

    def progress(self):
        version = self.prepare["expectedVersion"] + 1 + self.shift
        return dict(onboardingVersionId=self.practice, challengeId=self.challenge, sourceId=self.source,
                    state="IN_REVIEW", lockVersion=version, version=version, receiptRef=self.receipts[self.revision-1],
                    revision=self.revision, humanReviewPending=True, challengeStatus="CREATED", challengeExpired=False,
                    challengeExpiresAt="2099-01-01T00:00:00Z",
                    profileHash=h(self.src), basisHash=self.basis, configurationHash=h(self.document))

    def uploaded(self):
        return dict(assetId=self.asset, status="STAGED", fileHash=h(self.raw),
                    next=call("file.profile", assetId=self.asset, commandKey=uid()))

    def meaning_page(self, draft):
        options = []
        self.templates = {}
        for i, rounds in list(self.meaning_rounds.items())[:8]:
            draft["items"].append(dict(ordinal=i, name=self.header[i], remainingAttempts=len(rounds)-1,
                disposition=dict(kind="CANDIDATE", reasonCode="CSV_MEANING_REQUIRED", meaningOptions=rounds[0])))
        for action in ("ADOPT", "REFORMULATE", "EXCLUDE"):
            changes = [dict(ordinal=item["ordinal"], action=action) for item in draft["items"]
                       if (action != "ADOPT" or item["disposition"]["meaningOptions"])
                       and (action != "REFORMULATE" or item["remainingAttempts"])]
            if changes:
                key = uid()
                self.templates[key] = changes
                options.append(dict(action="WAIT_FOR_HUMAN", tool="source.analysis.decide",
                    reasonCode="CSV_MEANING_REQUIRED", arguments=dict(analysisId=BATCH, batchId=self.review_id,
                    commandKey=key, expectedRevision=self.draft_revision, decisions=changes)))
        return step("BLOCKED", reasonCode="CSV_MEANING_REQUIRED", actor="AGENT", alternatives=options)

    def record_meanings(self, args):
        exact(args, "analysisId batchId expectedRevision commandKey decisions")
        assert (args["analysisId"], args["batchId"], args["expectedRevision"]) == (BATCH, self.review_id, self.draft_revision)
        assert args["commandKey"] in self.templates and 1 <= len(args["decisions"]) <= 8
        for change in args["decisions"]:
            i, action = change["ordinal"], change["action"]
            assert any(dict(ordinal=i, action=action) in changes for changes in self.templates.values())
            assert change["reason"].strip()
            rounds = self.meaning_rounds[i]
            if action == "REFORMULATE":
                assert change["intent"].strip()
                rounds.pop(0)
                continue
            if action == "ADOPT":
                selected, = [c for c in rounds[0] if c["assessRef"] == change["assessRef"]]
                self.published[i] = selected["termRef"]
            else:
                self.published[i] = None
            del self.meaning_rounds[i]
        self.meaning_commands.append(args)
        return self.refresh()

    def refresh(self):
        self.draft_revision += 1
        return dict(analysisId=BATCH, batchId=self.review_id, phase="DRAFT", revision=self.draft_revision,
                    next=call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))

    def page(self, args):
        row = dict(preferred=dict(classRef=self.class_ref), alternatives=[])
        draft = dict(phase="DRAFT" if self.chosen else "CLASS_CHOICE", analysisId=BATCH, profileRef=self.unit,
                     catalogHash=CATALOG[7:], revision=self.draft_revision, rowClass=row, tableReviewId=self.review_id, items=[])
        if not self.chosen:
            self.offered = uid()
            def option(key, **choice):
                return alternative(call("analysis.decide", analysisId=BATCH, batchId=self.review_id,
                                        commandKey=key, expectedRevision=self.draft_revision, rowClassChoice=choice))
            self.choice = dict(action="SELECT", classRef=self.class_ref)
            self.abstain_key = uid()
            options = [option(self.abstain_key, action="ABSTAIN")]
            if self.class_query and self.class_query not in self.class_queries:
                options.extend(option(uid(), action="SELECT", classRef=ref) for ref in ("CLV/Feature", "l0/Location"))
            else:
                options.append(option(self.offered, **self.choice))
            nxt = step("BLOCKED", reasonCode="TABLE_ROW_CLASS_REQUIRED", actor="AGENT", alternatives=options)
        elif self.meaning_rounds:
            row["classRef"] = self.class_ref
            nxt = self.meaning_page(draft)
        else:
            row["classRef"] = self.class_ref
            start = 3 if args.get("cursor") else 0
            for i in range(start, start + 3):
                iri = self.published.get(i, f"urn:fixture:f{i}")
                d = dict(kind="PUBLISHED", publicationRef=dict(semanticId=iri)) if iri else dict(kind="EXCLUDE")
                if i in self.labels:
                    d["preferred"] = dict(termRef=iri, label=self.labels[i])
                if self.header[i] == self.local_key or i in self.no_fit:
                    d = dict(kind="OPEN")
                draft["items"].append(dict(ordinal=i, name=self.header[i], disposition=d))
            if start == 0:
                draft["nextCursor"] = uid()
                nxt = call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT", cursor=draft["nextCursor"])
            else:
                self.offered = uid()
                draft["proposalKey"] = self.offered
                options = [alternative(call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT"))]
                nxt = step("BLOCKED", reasonCode="CSV_PLAN_REQUIRED", actor="AGENT", alternatives=options)
        return dict(tableDraft=draft, mode="BATCH_V1", view="TABLE_DRAFT", counts={}, batchId=self.review_id,
                    state="COMPLETE" if self.chosen else "READY_FOR_DECISION", observationVersion=h(draft), revision=self.draft_revision, phase=draft["phase"], analysisId=BATCH, next=nxt)

    def build(self, p):
        exact(p, "grain reason fields " + ("groups" if "groups" in p else "key") +
              (" answer" if self.revision == 2 else ""))
        for name, spec in p["fields"].items():
            if "target" in spec:
                assert name in (p.get("key") or p["groups"][0]["key"]) and spec == dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))
                assert not self.local_key or self.local_key == name
            else:
                assert spec.keys() <= {"reason", "dependsOn", "reader"}
            assert spec.get("reader", "TEXT_NFC_TRIM_V1") == "TEXT_NFC_TRIM_V1"
        for group in p.get("groups", []):
            exact(group, "id action reason when" + (" scope key classIri" if group["action"] == "INCLUDE" else ""))
            for condition in group["when"]:
                exact(condition, "field in")
        groups = p.get("groups") or [dict(id="all", action="INCLUDE", reason=p["reason"], key=p["key"],
                                          when=[], scope="LOT", classIri=self.class_ref)]
        leaves = []
        for i, name in enumerate(self.header):
            role = "IDENTITY" if name in groups[0]["key"] else "PROPERTY"
            leaves.append(dict(field=name, action="INCLUDE", reason=p["fields"].get(name, {}).get("reason", "published"), verdict="FIT",
                               target=dict(node="record", role=role, propertyIri=self.published.get(i, f"urn:fixture:f{i}")),
                               dependsOn=p["fields"].get(name, {}).get("dependsOn", [])))
            if self.published.get(i, True) is None:
                leaves[-1].pop("target")
                leaves[-1].update(action="EXCLUDE")
            if "reader" in p["fields"].get(name, {}):
                leaves[-1]["reader"] = p["fields"][name]["reader"]
            if "target" in p["fields"].get(name, {}):
                leaves[-1].update(target=p["fields"][name]["target"], dataAccessLabel="RESTRICTED", reason="Solo uso locale.")
            if self.governed:
                leaves[-1].update(dataAccessLabel="RESTRICTED", accessReason="Riservata finché la persona non la apre.")
        plan = dict(roots=dict(dataset="http://www.w3.org/ns/dcat#Dataset", record=self.class_ref), grain=p["grain"],
                    groups=groups, leaves=leaves, nodes=[], valueMaps=[])
        if self.revision == 2:
            fields, recheck = impact(self.header, self.notes, self.cards[0]["rowModel"]["plan"], plan)
            plan["change"] = dict(event="CHANGES_REQUESTED", channel="THS", previousRevision=1,
                                  previousBasisHash=self.basis, fields=fields, recheck=recheck,
                                  source="THS", kind="ERROR", newCollisions=[],
                                  question=" ".join(n["comment"] for n in self.feedback), answer=p["answer"])
        self.seal(plan)

    def seal(self, plan):
        self.document = dict(analysisId=self.model, revision=self.revision, tenant=self.tenant,
                             contract="ouf.row-model.v2", source=self.src, plan=plan, catalog=self.catalog)
        self.basis = h(self.document)
        self.document["result"] = dict(status="PASS", rules=[dict(owner="SEMANTIC", status="PASS", code="CSV_MAPPING")],
                                       binding=dict(planHash=h(plan), profileHash=h(self.src), basisHash=self.basis))

    def access(self, req, declaration):
        """Revisione dell'accesso: stesso comando fino alla verifica, poi una nuova scheda."""
        exact(req, "configurationHash expectedVersion commandKey openOrdinals")
        checked = {int(i) for i in (declaration or "").split(",") if i}
        assert checked <= set(req["openOrdinals"])
        if any(self.header[i] in self.warnings and i not in checked for i in req["openOrdinals"]):
            return dict(state="REFUSED", code="CSV_PERSONAL_REVIEW_REQUIRED")
        if not self.opened:
            assert self.governed and self.revision == 2 and not self.confirmed
            assert req["configurationHash"] == h(self.document) and req["expectedVersion"] == 8
            assert req["openOrdinals"] == sorted(set(req["openOrdinals"])) != []
            self.command, self.opened = req, req["openOrdinals"]
        assert req == self.command
        if self.verifying:
            self.verifying -= 1
            return dict(state="VERIFYING", revision=3, version=9)
        plan = json.loads(json.dumps(self.document["plan"]))
        del plan["change"]
        for i in self.opened:
            assert plan["leaves"][i]["target"]["role"] != "LOCAL_KEY"
            plan["leaves"][i].update(dataAccessLabel="OPEN", accessReason="Aperta dalla persona.")
        self.revision, self.shift, self.challenge = 3, 2, uid()
        self.seal(plan)
        return dict(state="IN_REVIEW", revision=3, version=10, challengeId=self.challenge, configurationHash=h(self.document))

    def station(self, status, offset=0):
        version = (3 if self.revision == 1 else 7) + self.shift
        data = dict(status=status, sourceId=self.source, modelId=self.model, practiceRef=self.practice,
                    batchId=BATCH, version=version, items=[], hasMore=False)
        station = "THS"
        if status == "VERIFYING":
            data["version"] -= 1
            station = "VERIFY"
            nxt = poll()
        elif status == "IN_REVIEW":
            data["version"] += 1
            nxt = wait("APPROVE_OR_REJECT", "/trusted-human/onboarding/?challenge=" + self.challenge)
        elif self.confirmed:
            data["version"] = 9 + self.shift
            station = "ATTESA_LOTTO"
            nxt = poll()
            if status == "VISIBLE":
                self.selector = dict(sourceId=self.source, practiceRef=self.practice, publicationRef=self.publication,
                                     canonicalType="CSV", limit=1)
                nxt = step("CALL_TOOL", tool="urban.object.search", arguments=self.selector)
        elif status == "CHANGES_REQUESTED":
            data["version"] = 5
            station = "PROPOSE"
            if not offset:
                data.update(items=self.feedback, hasMore=True)
                nxt = call("analysis.read", analysisId=BATCH, view="ROW_MODEL", offset=len(self.feedback), expectedRevision=1)
            else:
                plan = self.document["plan"]
                _, review = impact(self.header, self.notes, plan, plan)
                data["items"] = [{"field": n} for n in review]
                nxt = call("analysis.read", analysisId=BATCH, view="TABLE_DRAFT")
        else:
            self.prepare = dict(analysisId=BATCH, sourceId=self.source, onboardingVersionId=self.practice,
                                expectedVersion=version, commandKey=uid(), unitProfileRef=self.unit)
            nxt = call("onboarding.review.prepare", **self.prepare)
        return dict(mode="BATCH_V1", analysisId=BATCH, revision=self.revision, basisHash=self.basis, data=data, station=station, next=nxt)

    def ths(self, method, path, headers, body):
        csrf = dict(csrfHeader="X-CSRF-TOKEN", csrfToken=TRAP)
        if method == "POST":
            assert headers["X-CSRF-TOKEN"] == TRAP and headers["Origin"] == BASE
        if "/managed-files/" in path:
            assert headers["Cookie"] == "picker=" + TRAP
            if method == "GET":
                assert path == "/trusted-human/managed-files/session"
                return csrf
            assert path == "/trusted-human/managed-files/upload?handoff=" + self.handoff
            assert body == self.raw and headers["X-Content-SHA256"] == h(body)
            self.posts += 1
            return dict(assetId=self.asset, status="STAGED", mediaType="text/csv")
        assert headers["Cookie"] == "review=" + TRAP
        base = "/trusted-human/onboarding/api/" + self.challenge
        if method == "POST":
            if path == base + "/access":
                return self.access(json.loads(body), headers.get("X-OUF-CSV-Personal-Checked"))
            if path == base + "/confirm":
                request = json.loads(body)
                exact(request, "configurationHash expectedVersion termReviewFingerprint")
                assert not self.confirmed and self.revision == (3 if self.opened else 2)
                assert request == dict(configurationHash=h(self.document), expectedVersion=8 + self.shift,
                                       termReviewFingerprint=h([self.document, 8 + self.shift]))
                self.confirmed = True
                self.execute()
                reply = self.progress()
                reply.update(state="APPROVED", lockVersion=9 + self.shift, version=9 + self.shift)
                for k in ("challengeId", "humanReviewPending", "challengeStatus", "challengeExpired"):
                    del reply[k]
                return reply
            assert path == base + "/changes"
            req = json.loads(body)
            exact(req, "configurationHash expectedVersion reviewFeedback")
            assert req["expectedVersion"] == 4 and req["configurationHash"] == h(self.document)
            self.notes = req["reviewFeedback"]
            self.feedback = []
            for n in self.notes:
                exact(n, "section target comment" if "comment" in n else "section target")
                question = f"Come va corretta la scelta nella sezione {n['section']} per l’elemento {n['target']}?"
                self.feedback.append(dict(n, comment=n.get("comment") or question))
            self.changed = True
            return dict(state="CHANGES_REQUESTED", lockVersion=5, reviewFeedback=self.notes,
                        onboardingVersionId=self.practice, sourceId=self.source, basisHash=self.basis)
        assert path == base
        if self.changed:
            return dict(card=dict(challenge_id=self.challenge, status="CANCELLED", onboardingState="CHANGES_REQUESTED"))
        progress = self.progress()
        version = progress["lockVersion"]
        card = dict(challenge_id=self.challenge, source_id=self.source, onboarding_version_id=self.practice,
                    csvPractice=True, onboardingState="IN_REVIEW", lockVersion=version, status="CREATED",
                    termVerification="COMPLETE", termReviewFingerprint=h([self.document, version]),
                    configuration_hash=h(self.document), rowModel=self.document, progress=progress,
                    reviewSnapshot={"file": {"assetId": self.asset}})
        if self.governed:
            card.update(columnAccess=True, personalWarnings=self.warnings)
        if self.cards:
            card.update(previousPlan=self.cards[0]["rowModel"]["plan"], previousFeedback=self.notes)
        self.cards.append(card)
        return dict(card=card, **csrf)

    def execute(self):
        groups = self.document["plan"]["groups"]
        exclusions = Counter()
        represented = []
        for row in self.rows:
            matches = [g for g in groups if g["when"] and all(
                row[c["field"]] in c["in"] for c in g["when"])]
            group, = matches or [g for g in groups if not g["when"]]
            if group["action"] == "EXCLUDE":
                exclusions[group["reason"]] += 1
            else:
                represented.append(row)
        measures = []
        for leaf in self.document["plan"]["leaves"]:
            if leaf["action"] != "INCLUDE":
                continue
            field = leaf["field"]
            counts = Counter(h(r[field].strip()) for r in represented if r[field].strip())
            n = counts.total()
            measures.append(dict(field=field, observations=n, missing=len(represented)-n, distinct=len(counts),
                                 distribution=[dict(bucketHash=k, count=v) for k, v in sorted(counts.items())],
                                 coverage=dict(matched=len(counts), unmatched=0, ambiguous=0,
                                               matchedRows=n, unmatchedRows=0, ambiguousRows=0)))
        scope = dict(tenant=self.tenant, sourceId=self.source, typeCode="CSV",
                     bundleRef=self.publication, bundleVersion="1")
        self.outcome = dict(contract="ouf.lot-outcome.v1", status="COMPLETE", blocks=[],
                            lot=dict(scope=scope, lotId=self.lot, sequenceNo=3, revision=self.revision,
                                     bundleHash=h("bundle"), partitionKey="all", ingestionRunId=uid(),
                                     baseVisibleHash=None),
                            rows=len(self.rows), represented=len(represented), handoffCount=len(represented),
                            handoffsHash=h(represented), duplicateRows=0, results=[], measures=measures,
                            anomalies=[], reviews=[], excluded=[dict(reason=k, count=n) for k, n in exclusions.items()])
        self.outcome["outcomeHash"] = h(self.outcome)
