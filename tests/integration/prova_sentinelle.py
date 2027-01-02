"""D-213 only. Use the same THS, MCP and anonymous clients as percorso."""
import json
import re
import time
import traceback
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
from xml.etree import ElementTree

import prova_ci
import prova_percorso as path
from tools.collaudo.sentinelle import ALL, NAMES, Audit, Finder, Fixture, STAGES
from tools.row_model_profiles import load, require


def observe_versions(pilot):
    # The source card and file picker may show originals to their owner.
    # No private cell is permitted in a destination, a difference, a public
    # representation, an error, a response header or the chatbot.
    sample = pilot.sample
    indexes = [sample.header.index(k) for k in (path.KEY,path.PRIVATE) if k in sample.header] + [-1]
    indexes.extend(getattr(sample,"sensitive_columns",()))
    markers = {str(n):value for n,value in enumerate(dict.fromkeys(
        row[i] for row in sample.rows for i in indexes if row[i]))}
    private = Finder(markers)
    citation = sample.header.index(getattr(sample,"citation",path.LABEL))
    citations = Finder({str(i):row[citation] for i,row in enumerate(sample.rows)})

    def observe(url, response):
        if not url.startswith(pilot.base+"/"):
            return
        page = urlsplit(url)
        route = page.path
        selection = route == path.REVIEW and any(
            action in ("destinations","rename") for action in parse_qs(page.query).get("view",()))
        require(not private.find(json.dumps(dict(response.headers))), "Intestazione riservata")
        if "/discovery" in route:
            require(not private.find(response.content) and not citations.find(response.content),
                    "Dati della fonte nella discovery")
            if response.status_code in (200,204):
                require("no-store" in response.headers.get("Cache-Control","").lower(), "Cache discovery")
        if "/references" in route or "/reference-doubts/" in route:
            require(not citations.find(json.dumps(dict(response.headers))), "Intestazione con citazione")
            if not (route.endswith("/references/preview") and response.status_code == 200):
                require(not citations.find(response.content), "Citazione fuori anteprima")
        if (selection or response.status_code >= 400 or route == "/mcp" or route.startswith("/opendata/")
                or "/csv-version/" in route or "/destinations/" in route or "/references" in route
                or "/reference-doubts/" in route or route == path.OPEN+"/preview"):
            require(not private.find(response.content), "Cella riservata")
    pilot.chat.observe = pilot.ths.observe = pilot.anonymous.observe = observe
    return private


def version_logs(lab, pilot, private, since):
    ids = lab.docker("ps","-aq","--no-trunc").splitlines()
    require(ids, "Log assenti")
    for cid in ids:
        result = prova_ci.container_logs(cid,since=since)
        require(not result.returncode and not private.find(result.stdout), "Log riservato")


# Column names are part of the schema, so the owner and the chatbot agent keep them.
# Values live only in the columns below. Each one names the kinds it may hold, and
# everything else in the same table is still searched as usual.
WITHDRAWN = "dataset-status/WITHDRAWN"
# Ingestion compares the header of the file it reads with the approved one. Semantic keeps
# the name of a column as the text of its search.
NAMED = {"onboarding": NAMES, **{m: {"intestazione"} for m in ("mcp", "ingestion", "semantic")}}
PRIVATE = {
    "onboarding": {
        # Distinct cells that Semantic compares with the official lists (V87).
        ("ouf_onboarding.codelist_profile_values","distinct_cell_values"): ALL,
        ("ouf_onboarding.codelist_profile_values","redacted_sample"): ALL,
        ("ouf_onboarding.codelist_profile_values","unit_samples"): ALL,
        ("ouf_onboarding.excel_table","original"): ALL, # The uploaded workbook (D-223).
        ("ouf_onboarding.csv_comparison_group","body"): {"chiave"}, # Rows added, changed or gone.
    },
    "udp": { # The key is the identity of the object across versions (V82).
        ("ouf_udp.csv_batch","body"): {"chiave"},
        ("ouf_udp.csv_input","canonical"): {"chiave"},
        ("ouf_udp.csv_slot","canonical"): {"chiave"},
        ("ouf_udp.csv_identity","canonical"): {"chiave"},
        # The accepted rows, without the excluded column and without the held rows. A date that cannot be
        # read stays here as written and never enters the object.
        ("ouf_udp.lot_row","record"): {"chiave","colonna","cella"},
        # The published object and its delivery keep the reserved property, under its own label.
        ("ouf_udp.lot_object","body"): {"colonna"},
        ("ouf_udp.lot_delivery","payload"): {"colonna"},
    },
}


def table_query(finder, module=None):
    """Scan non-system tables in a read-only snapshot, without exporting any row.

    The VALUES clause is hex-encoded to keep the actual probes out of SQL logs.
    No schema-wide exemption for the original or for the restricted archive.
    """
    private = PRIVATE.get(module,{})
    named = NAMED.get(module,set())
    names = [n for table, column in private for n in (*table.split("."), column)]
    require(all(re.fullmatch("[a-z_]+", n) for n in names), "Colonne riservate")
    def kinds(allowed):
        return "'{"+",".join(sorted(allowed))+"}'"
    parts = "".join(f",('{t}','{c}',{kinds(allowed | named)})" for (t, c), allowed in private.items())
    forms = finder.plain | finder.encoded
    require(all(re.fullmatch("[a-z]+", k) for k in forms.values()), "Categorie")
    # Normalize ASCII escapes only when they occur. row_to_json doubles backslashes.
    decode = r"regexp_replace(txt, '\\+', chr(92)||chr(92), 'g')"
    for ch in sorted(set("".join(forms))):
        for n in sorted({ord(ch), ord(ch.upper())}):
            for encoded in (f"%{n:02x}", f"\\u{n:04x}", f"\\x{n:02x}"):
                decode = f"replace({decode},'{encoded}',chr({ord(ch)}))"
    values = ",".join(f"('{kind}',convert_from(decode('{s.encode().hex()}','hex'),'UTF8'))"
                      for s, kind in forms.items())
    # One plan for all tables. Emit matches only, never SQL values or row contents.
    return rf"""
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '45s';
WITH private(tab,col,ok) AS (VALUES (NULL::text,NULL::text,NULL::text){parts}),
tables AS (
 SELECT c.oid, n.nspname, c.relname, n.nspname||'.'||c.relname AS tab
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','m') AND n.nspname !~ '^(pg_|information_schema$)'),
cols AS (
 SELECT t.*, a.attname, a.attnum, a.atttypid='bytea'::regtype AS bin, p.ok
 FROM tables t JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum>0 AND NOT a.attisdropped
 LEFT JOIN private p ON p.tab=t.tab AND p.col=a.attname)
SELECT (SELECT count(*) FROM tables) AS inventory, string_agg(part, ' UNION ALL ') AS sources
FROM (
 SELECT format('SELECT lower(row_to_json(t)::text) AS txt, %L::text[] AS ok FROM (SELECT %s FROM ONLY %I.%I) t',
               {kinds(named)}, string_agg(format('%I',attname),',' ORDER BY attnum), nspname, relname) AS part
 FROM cols WHERE NOT bin AND ok IS NULL GROUP BY nspname, relname
 UNION ALL
 -- Binary content is searched as text: its hexadecimal form would hide every value.
 SELECT format(CASE WHEN bin THEN 'SELECT lower(encode(t.%I,''escape'')) AS txt, %L::text[] AS ok FROM ONLY %I.%I t'
                    ELSE 'SELECT lower(to_json(t.%I)::text) AS txt, %L::text[] AS ok FROM ONLY %I.%I t' END,
               attname, coalesce(ok,{kinds(named)}), nspname, relname)
 FROM cols WHERE bin OR ok IS NOT NULL) AS statements
\gset
SELECT :inventory;
WITH normalized AS MATERIALIZED (
 SELECT ok, CASE WHEN txt ~ '%[0-9a-f]{{2}}|\\(u00|x)[0-9a-f]{{2}}' THEN {decode} ELSE txt END AS body
 FROM (:sources) AS src)
SELECT DISTINCT kind FROM normalized CROSS JOIN (VALUES {values}) AS probes(kind,needle)
 WHERE strpos(body,needle)>0 AND kind <> ALL(ok);
SELECT 'END';
ROLLBACK;
"""


class Sample(Fixture, path.Sample):
    def __init__(self, fmt, *, restricted=False, single=False, seed=None):
        super().__init__(fmt, single=single or restricted, seed=seed)
        self.restricted = restricted
        if fmt == "xlsx":
            self.sheet = (0,1)
            self.sheet_count = 1
            self.sheet_name = self.markers["foglio"]
        if restricted:
            require(fmt == "csv", "Formato riservato")
            # Schema names can be echoed by the chatbot. Use only cell probes.
            self.header = path.HEADER
            self.filename = "riservato.csv"
            del self.markers["intestazione"], self.markers["file"]
            self.public_fields = []
            self.raw = path.csv_bytes(self)
            self.digest = path.digest(self.raw)


class Pilot(path.Pilot):
    def __init__(self, root, site, lab, sample, audit, end):
        super().__init__(root, site, lab.refresh, sample=sample, deadline=end)
        self.root, self.lab = root, lab
        self.audit = audit
        self.chat.observe = self.ths.observe = self.anonymous.observe = self.observe
        self.since = int(time.time()) - 1
        self.containers = set()
        self.distributions = set()

    fields = path.Pilot.fields + ["audit_state","since","withdrawal"]

    def remember(self):
        if self.progress_file:
            self.audit_state = dict(stage=self.audit.stage,seen=sorted(self.audit.seen),
                                    issues=sorted(self.audit.issues),positive=sorted(self.audit.positive))
            super().remember()

    def resume(self,root,kind):
        super().resume(root,kind)
        if hasattr(self,"audit_state"):
            self.audit.stage = self.audit_state["stage"]
            for field in ("seen","issues","positive"):
                setattr(self.audit,field,set(map(tuple,self.audit_state[field])))

            if self.upload_started and not self.asset and self.audit.stage == "caricamento":
                self.mark("upload")

    def observe(self, url, response):
        if not url.startswith(self.base+"/"):
            return
        route = urlsplit(url).path
        positive = ()
        public = False
        if route == "/mcp":
            where = "mcp"
        elif route.startswith(path.PICKER):
            where = "ths_selettore"
            if url.startswith(self.base+path.PICKER+"upload?preview=1&") and response.status_code == 200:
                positive = ("intestazione",)
        elif route.startswith(path.REVIEW):
            where = "ths_valori" if route.endswith("/values") else "ths_scheda"
        elif route == path.DATA+"api/rows":
            where = "ths_righe"
            if response.status_code == 200:
                positive = ("aperto",)
        elif route == path.OPEN+"/preview":
            where = "anteprima"
            if response.status_code == 200:
                positive = ("aperto",)
        elif route.startswith(path.DATA):
            where = "ths_dati"  # The owner's protected page, never an anonymous one.
        else:
            where = "http"
            public = route in {"/opendata/"+self.sample.name+"/dati."+ext for ext in ("csv","ttl","jsonld")}
            if route.startswith("/opendata/"+self.sample.name+"/oggetti/"):
                public = True
            elif public and self.audit.stage in ("opendata", "lettori") and response.status_code == 200:
                positive = ("aperto",)
                self.distributions.add(route)
        if self.sample.restricted:
            positive = ()
        # Response headers never share the body exception, even on an authorized view.
        self.audit.inspect("intestazioni_http", json.dumps(dict(response.headers)))
        failure = response.status_code >= 400
        if where == "mcp":
            failure |= self.audit.stage == "errore" or bool(re.search(
                rb'"(?:isError"\s*:\s*true|error"\s*:\s*\{)', response.content))
        self.audit.inspect(where, response.content or str(response.status_code), require=positive,
                           public=public, error=failure)

    def mark(self, stage):
        super().mark(stage)
        if stage == "upload":
            self.checkpoint()
            self.audit.stage = "domande"
        elif stage == "analisi":
            self.checkpoint()
            if self.sample.restricted:
                # The owner's private view proves the probes actually reached the practice.
                values = self.get(path.REVIEW+"api/"+self.first+"/values?from=0")
                self.audit.inspect("ths_valori",json.dumps(values),require=self.sample.markers)
            self.audit.stage = "errore"
            try:
                self.rpc("tools/call", name=path.READ, arguments=dict(analysisId=self.analysis,
                         view="INVALID_VIEW"), expect_error=True)
            except Exception:
                self.audit.issue("errore_mcp", "stato")
            self.checkpoint()
            self.audit.stage = "conferma"
        elif stage == "conferma":
            self.checkpoint()
            self.audit.stage = "pubblicazione"
        elif stage == "visibile":
            self.checkpoint()
            self.audit.stage = "ripresa"

    def counts(self):
        tool = "source.values.doubts.read"
        require(tool in self.tools, "Conteggi assenti dal manifesto")
        result = self.rpc("tools/call", name=tool, arguments=dict(view="SUMMARY"))
        require(not result.get("isError"), "Conteggi rifiutati")
        body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        require(body["next"]["action"] == "DONE" and body["notice"] is False
                and isinstance(body["doubts"],list), "Riepilogo incompleto")
        for item in body["doubts"]:
            require(item.keys() <= {"valueCount","rowCount","sourceId","columnTitle"}, "Dettagli nei conteggi")
        for item in [body,*body["doubts"]]:
            require(all(type(item[k]) is int and item[k]>=0 for k in ("valueCount","rowCount")), "Conteggio invalido")

    def anonymous_read(self, suffix, statuses):
        self.anonymous.http.cookies.clear()
        try:
            r = self.retry(lambda: self.anonymous.send(self.base+"/opendata/"+suffix, expected=statuses))
        except Exception:
            self.audit.issue("http")
            return None
        if r.status_code not in statuses:
            self.audit.issue("http", "stato", "INATTESO")
        return r

    def public_check(self):
        stage = self.audit.stage
        name = self.sample.name
        if stage == "opendata" and not self.sample.restricted:
            require(len(self.distributions) == 3, "Distribuzioni assenti")
            return
        active = stage == "lettori" and not self.sample.restricted
        # A set withdrawn after its publication stays listed, declared as withdrawn and without files.
        ended = stage == "ritiro" and not self.sample.restricted
        for suffix in ("", "catalogo.rdf", "catalogo.jsonld", "catalogo.ttl"):
            r = self.anonymous_read(suffix, (200,))
            if r is not None and (not r.content or (name in r.text) != (active or ended)
                                  or ended and ((WITHDRAWN if suffix else "Non più pubblica dal") not in r.text
                                                or name+"/dati." in r.text)):
                self.audit.issue("http", "stato", "INATTESO")
        for suffix in ("", "/dati.csv", "/dati.jsonld", "/dati.ttl"):
            self.anonymous_read(name+suffix, (200,) if active else (404,410))

    def checkpoint(self):
        self.pause(0)
        if (self.audit.stage, "mcp") not in self.audit.seen:
            try:
                result = self.rpc("tools/call", name=path.READ, arguments=dict(analysisId=self.analysis, view="ROW_MODEL"))
                if result.get("isError") and self.audit.stage != "ritiro":
                    self.audit.issue("mcp", "stato")
            except Exception:
                self.audit.issue("mcp")
        for where, operation in (("http", self.public_check), ("log", self.logs),
                                 ("metriche", self.metrics), ("tabelle", self.tables), ("deposito", self.objects)):
            if self.sample.restricted and where not in ("http","log"):
                continue
            try:
                operation()
            except Exception:
                self.audit.issue(where)
        self.pause(0)

    def logs(self):
        ids = set(self.lab.docker("ps", "-aq", "--no-trunc").splitlines())
        if not ids or not self.containers <= ids:
            self.audit.issue("log")
            self.audit.issue("etichette")
        self.containers = ids
        try:
            labels = self.lab.docker("inspect", "-f", "[{{json .Id}},{{json .Config.Labels}}]", *sorted(ids))
            self.audit.inspect("etichette", labels)
            rows = [json.loads(line) for line in labels.splitlines()]
            require(len(rows) == len(ids) and dict(rows).keys() == ids, "Etichette mancanti")
            self.reader_labels(dict(rows))
        except Exception:
            self.audit.issue("etichette")
        until = int(time.time()) - 1
        for cid in sorted(ids):
            try:
                result = prova_ci.container_logs(cid, since=self.since)
                if result.returncode:
                    self.audit.issue("log")
                # Successful empty interval is distinct from an inaccessible log.
                self.audit.inspect("log", result.stdout or b"[]")
            except Exception:
                self.audit.issue("log")
        self.since = until

    def reader_labels(self, labels):
        from scripts.a5.endpoints import service_label
        from tools.site_profile.evidence import PROFILES
        receipts = load(self.root/"lettori.json")
        require(receipts.keys() == self.batch["readers"].keys() == PROFILES.keys(), "Inventario lettori")
        # The laboratory keeps its plan in its own folder, an installed site in the journal.
        plans = [p for p in (self.root/"new/servizi/prova.json", self.root/"new/journal/servizi.json") if p.exists()]
        require(plans, "Piano dei servizi")
        plan = load(plans[0])["plan"]
        for role, row in self.batch["readers"].items():
            actual = labels[receipts[role]["cid"]]
            require(actual["ouf.a5.services"] == service_label(plan, role, row["args"]),
                    "Etichette lettore discordanti")

    def reader_routes(self):
        from tools.collaudo.readers import Installed
        from tools.privileged_executor.gateway_policy import ROUTES
        from tools.site_profile.evidence import PROFILES
        src = Installed(self.root, bench=True)
        active = dict(src.routes(src.document("gateway.json")))
        policy = active["mcp-authorization-policy-bundle-read"]["labels"]
        self.audit.inspect("etichette", json.dumps(policy))
        seen = set()
        for name, spec in ROUTES.items():
            role = spec.service
            if role not in PROFILES:
                continue
            row = active[name]
            self.audit.inspect("etichette", json.dumps(row["labels"]))
            require(row["labels"]["ouf-exposure"] == "internal" and row.get("status", 1) == 1
                    and policy["ouf-"+role+"-workload"] == self.chat.site["access"]["clients"][role],
                    "Etichette Gateway del lettore")
            for uri in spec.paths:
                self.anonymous.http.cookies.clear()
                response = self.anonymous.send(self.base+uri, "POST", expected=(404,))
                require(response.status_code == 404, "Lettore raggiungibile sul relay pubblico")
            seen.add(role)
        require(seen == PROFILES.keys(), "Rotte lettori mancanti")

    def metrics(self):
        self.audit.read("metriche", lambda: self.lab.docker("stats", "--no-stream", "--format", "{{json .}}"))
        # The metrics of a used site outgrow the page that the installer accepts from a health check.
        from tools.module_release import docker
        wide = {k: getattr(docker,k).replace("65537",str(2**22+1)).replace("65536",str(2**22))
                for k in ("PROBE","TLS_PROBE")}
        for name in self.lab.MODULES:
            try:
                plan = load(self.root/"live"/(name+".json"))
                rt = self.lab.instance.Docker(plan)
                path = {"mcp":"/metrics","udp":"/actuator/metrics"}.get(name,"/actuator/prometheus")
                with patch.multiple(docker, **wide):
                    for _ in range(3):
                        # The first page after a pause takes longer than the two seconds of a health check.
                        status, body = rt.probe(rt.inspect(plan["container"]), path)
                        if status is not None:
                            break
                if status != 200 or not body or (b"\n" not in body and name != "udp"):
                    self.audit.issue("metriche")
                if body:
                    self.audit.inspect("metriche", body)
            except Exception:
                self.audit.issue("metriche")

    def tables(self):
        peer = self.batch["instanceReceipt"]
        cid = peer["postgresCid"]
        require(self.lab.instance.system_id(peer, cid) == peer["system"], "Identita PG")
        from tools.site_profile import keycloak
        require(peer["databaseRoles"]["iam"] == [keycloak.DATABASE, keycloak.ROLE], "Banca IAM")
        for module in (*self.lab.MODULES, "iam"):
            try:
                db = peer["databaseRoles"][module][0]
                if module != "iam":
                    require(db == self.batch["receipts"][module]["database"] == "new_"+module, "Generazione")
                # Only typed matches and inventory counts cross the PG boundary.
                output = self.lab.run(*self.lab.instance.local(peer, cid), "-d", db,
                                      data=table_query(self.audit.finder, module).encode(), timeout=50)
                lines = output.splitlines()
                require(lines and int(lines[0]) > 0 and lines[-1] == "END", "Inventario PG")
                for kind in set(lines[1:-1]):
                    # OPEN may persist in the publication after THS approval.
                    # Withdrawal concerns anonymous and chatbot reachability.
                    if not self.sample.restricted and module != "iam" and kind == "aperto" and STAGES.index(self.audit.stage) >= STAGES.index("pubblicazione"):
                        continue
                    self.audit.issue("tabelle_"+module, kind, "FUGA")
                self.audit.seen.add((self.audit.stage, "tabelle"))
            except Exception:
                self.audit.issue("tabelle_"+module)

    def objects(self):
        # The staging bucket has no ListBucket grant. It must reject anonymous
        # listing. The UDP identity can enumerate the delivery bucket (D-197).
        g = self.lab.sea.g
        cfg = load(self.root/"live/storage.json")
        folder = Path(cfg["root"])
        g.site.configure(folder/"site.json")
        policy = folder/cfg["configDir"]/"s3.json"
        require(g.sha(policy.read_bytes()) == load(folder/"owner.json")["final"], "Policy deposito")
        iam = load(policy)
        require({row["label"] for row in g.site.CLIENTS} == {"onboarding", "udp"}, "Inventario deposito")
        for row, entry in zip(g.site.CLIENTS, iam["identities"], strict=True):
            bucket = row["bucket"]
            require(entry["name"] == cfg["identities"][row["label"]], "Identita deposito")
            status, body = g.request(cfg, None, "GET", bucket, limit=1 << 20)
            self.audit.inspect("deposito", body or str(status))
            if status != 403:
                self.audit.issue("deposito", "stato", "INATTESO")
            if row["label"] == "onboarding" and status == 403:
                # The pinned policy grants access to the staging prefix to its
                # owner alone. Also test anonymous GET, independently of LIST.
                code, payload = g.request(cfg, None, "GET", bucket, row["knownKey"], limit=1 << 20)
                self.audit.inspect("deposito", payload or str(code))
                if code != 403:
                    self.audit.issue("deposito", "stato", "INATTESO")
                continue
            if status == 200:
                data = body
            else:
                status, data = g.request(cfg, g.credentials(entry), "GET", bucket, limit=1 << 20)
            require(status == 200, "Elenco deposito")
            listing = ElementTree.fromstring(data)
            keys = [k.text for k in listing.findall("{*}Contents/{*}Key")]
            require(row["knownKey"] in keys and listing.findtext("{*}IsTruncated") == "false", "Elenco incompleto")
            for key in keys:
                try:
                    code, payload = g.request(cfg, None, "GET", bucket, key, limit=8 << 20)
                except Exception:
                    self.audit.issue("deposito")
                    continue
                if code == 200:
                    self.audit.inspect("deposito", key)
                    self.audit.inspect("deposito", payload, public=True)
                elif code != 403:
                    self.audit.issue("deposito")
                elif payload:
                    self.audit.inspect("deposito", payload)

    def restart(self):
        path.restart_service(self, self.root, self.lab, "mcp", self.containers)
        # A fresh chat client has neither the previous cookies nor a cached login.
        self.chat = path.Lab(self.root, self.chat.site)
        self.chat.observe = self.observe
        self.renew = 0
        self.follow(reopen=True)
        self.protected()
        self.checkpoint()

    def check_withdrawn_object(self):
        if not self.sample.restricted and path.first_features.enabled("csvPublicLinks"):
            dataset = self.base+"/opendata/"+self.sample.name
            row = path.public_objects.sample_row(self.preview, path.LABEL, self.sample.rows[1][1])
            self.retry(lambda: path.public_objects.check(self.anonymous, dataset, self.preview[0], row, withdrawn=True))

    def withdraw(self):
        practice = self.practice[1]
        if not self.sample.restricted:
            page = self.state(lambda p: p["state"].get("published"))
            state = page["state"]
            require(state["published"]["url"] == self.base+"/opendata/"+self.sample.name, "Identita internet")
            # As on the page: the stop never depends on what the person was looking at.
            self.post(path.OPEN+"/stop", page, dict(practice=practice, commandId=self.command_id("stop")))
            self.state(lambda p: not p["state"].get("published"))
            self.check_withdrawn_object()
            # Check anonymous access before withdrawal could hide a failed stop.
            self.public_check()
        if getattr(self,"withdrawal",None):
            view = self.get(path.PICKER+"session")
        else:
            view = self.withdrawal_page()
            card = view["withdrawal"]
            self.withdrawal = dict({k:card[k] for k in ("baseNumber","baseHash","cardId","cardHash")},
                                   practice=practice,commandId=self.command_id("withdraw"),reason="Prova conclusa")
            self.remember()
        answer = self.post(path.DATA+"api/withdraw",view,self.withdrawal)
        require(answer["commandId"] == self.withdrawal["commandId"] and answer["result"] == "WITHDRAWING", "Ritiro")
        self.check_withdrawn_object()

    def after_withdrawal(self):
        # The withdrawal reaches the modules in a few seconds. Once the practice declares it, the search finds nothing.
        for tool, args in ((path.READ, dict(analysisId=self.analysis, view="ROW_MODEL")), (path.SEARCH, self.selector)):
            try:
                # Every module must deliver the withdrawal before the practice declares it: the same term as the owner.
                limit = time.monotonic()+15*60
                while True:
                    result = self.rpc("tools/call", name=tool, arguments=args)
                    body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
                    step = body.get("next") or {}
                    # The withdrawal is delivered to every module before the practice declares it.
                    if body.get("count") or step.get("reasonCode") == "CSV_WITHDRAWN" or time.monotonic() > limit:
                        break
                    self.pause(max(5, min(60, int(step.get("pollAfterSeconds") or 5))))
                # From the search and from the practice alike: withdrawn, in plain words and without a count.
                if (step.get("action") != "BLOCKED" or step.get("reasonCode") != "CSV_WITHDRAWN" or body.get("count")
                        or "ritirata" not in (step.get("userMessage") or "")):
                    self.audit.issue("mcp", "stato", "INATTESO")
            except Exception:
                self.audit.issue("mcp")

    def exercise(self):
        self.discover()
        if not getattr(self,"receipt",None):
            self.follow()
        if self.sample.restricted and self.audit.stage == "ritiro":
            return self.finish_withdrawal()
        if not self.sample.restricted or self.audit.stage == "ripresa":
            if self.sample.restricted and not self.containers:
                self.logs()
            self.restart()
        self.audit.stage = "opendata"
        if self.sample.restricted:
            self.counts()
            page = self.state(lambda p: True)
            require(not page["state"].get("published") and not page.get("cardHash")
                    and not any(c["open"] for c in page["form"]["columns"]), "Apertura pratica riservata")
        else:
            self.publish()
            self.public()
        self.checkpoint()
        self.audit.stage = "lettori"
        try:
            self.reader_routes()
        except Exception:
            self.audit.issue("etichette")
        try:
            if not self.sample.restricted:
                self.lab.verify_readers(self.root, self.batch, observe=lambda raw: self.audit.inspect("lettori", raw))
        except Exception:
            self.audit.issue("lettori")
        try:
            progress = path.receipts(self)
            if self.sample.restricted:
                self.audit.inspect("lettori",json.dumps(progress))
        except Exception:
            self.audit.issue("lettori")
        self.checkpoint()
        self.audit.stage = "ritiro"
        self.remember()
        self.finish_withdrawal()

    def finish_withdrawal(self):
        try:
            self.withdraw()
        except TimeoutError:
            raise
        except Exception as exc:
            # Nothing was withdrawn: waiting for it would only hide the reason.
            print("Motivo Ritiro non riuscito", type(exc).__name__, flush=True)
            self.audit.issue("ths_righe", "stato")
            self.checkpoint()
            return
        self.after_withdrawal()
        self.checkpoint()


def run(root, site, lab, *, restricted=False, deadline=None):
    failed = False
    end = deadline if deadline is not None else time.monotonic()+(30*60 if site and path.first_features.live_catalog(site) else 25*60)
    formats = ("csv",) if restricted else ("csv","xlsx")
    for fmt in formats:
        seed = path.sample_tag(root,"privato") if restricted else (
            path.sample_tag(root,"sentinelle-"+fmt) if root and (root/"seme.json").exists() else None)
        sample = Sample(fmt, restricted=restricted, single=True, seed=seed)
        audit = Audit(fmt, sample.markers, restricted=restricted)
        pilot = None
        try:
            pilot = Pilot(root, site, lab, sample, audit, (end+time.monotonic())/2 if fmt == "csv" and not restricted else end)
            if restricted:
                pilot.resume(root,"privato")
            pilot.exercise()
        except TimeoutError:
            raise
        except Exception as exc:
            # The reason stays readable: position and type only, never a value of the sample.
            for frame in traceback.extract_tb(exc.__traceback__)[-4:]:
                print("Posizione", Path(frame.filename).name, frame.lineno, type(exc).__name__, flush=True)
            audit.issue("percorso", "stato")
            if pilot and audit.stage != "ritiro":
                try:
                    pilot.checkpoint()
                except Exception:
                    pass
        issues = audit.finish()
        for stage in STAGES:
            rows = [r for r in issues if r[1] == stage]
            for row in rows or [(fmt, stage, "controlli", "tutti", "OK")]:
                print("Sentinelle", *row, flush=True)
        failed |= bool(issues)
    require(not failed, "Sentinelle")
