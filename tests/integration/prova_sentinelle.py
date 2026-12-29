"""D-213 only. Use the same THS, MCP and anonymous clients as percorso."""
import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
from xml.etree import ElementTree

import prova_ci
import prova_percorso as path
from tools.collaudo.sentinelle import Audit, Fixture, STAGES
from tools.row_model_profiles import load, require


def table_query(finder):
    """Scan non-system tables in a read-only snapshot, without exporting any row.

    The VALUES clause is hex-encoded to keep the actual probes out of SQL logs.
    No schema-wide exemption for the original or for the restricted archive.
    """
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
SET LOCAL statement_timeout = '9s';
SELECT count(*) AS inventory,
 string_agg(format('SELECT lower(row_to_json(t)::text) AS txt FROM ONLY %I.%I t',
                   n.nspname,c.relname), ' UNION ALL ') AS sources
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind IN ('r','m') AND n.nspname !~ '^(pg_|information_schema$)'
\gset
SELECT :inventory;
WITH normalized AS MATERIALIZED (
 SELECT CASE WHEN txt ~ '%[0-9a-f]{{2}}|\\(u00|x)[0-9a-f]{{2}}' THEN {decode} ELSE txt END AS body
 FROM (:sources) AS src)
SELECT DISTINCT kind FROM normalized CROSS JOIN (VALUES {values}) AS probes(kind,needle)
 WHERE strpos(body,needle)>0;
SELECT 'END';
ROLLBACK;
"""


class Sample(Fixture):
    contents = path.Sample.contents
    clean = path.Sample.clean


class Pilot(path.Pilot):
    def __init__(self, root, site, lab, sample, audit, end):
        super().__init__(root, site, lab.refresh)
        self.root, self.lab, self.end = root, lab, end
        self.sample, self.audit = sample, audit
        self.chat.observe = self.ths.observe = self.anonymous.observe = self.observe
        self.since = int(time.time()) - 1
        self.containers = set()
        self.distributions = set()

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
            where = "ths_scheda"
        elif route == path.DATA+"api/rows":
            where = "ths_righe"
            if response.status_code == 200:
                positive = ("aperto",)
        elif route == path.OPEN+"/preview":
            where = "anteprima"
            if response.status_code == 200:
                positive = ("aperto",)
        else:
            where = "http"
            public = route in {"/opendata/"+self.sample.name+"/dati."+ext for ext in ("csv","ttl","jsonld")}
            if public and self.audit.stage in ("opendata", "lettori") and response.status_code == 200:
                positive = ("aperto",)
                self.distributions.add(route)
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

    def anonymous_read(self, suffix, statuses):
        self.anonymous.http.cookies.clear()
        try:
            r = self.anonymous.send(self.base+"/opendata/"+suffix, expected=statuses)
        except Exception:
            self.audit.issue("http")
            return None
        if r.status_code not in statuses:
            self.audit.issue("http", "stato", "INATTESO")
        return r

    def public_check(self):
        stage = self.audit.stage
        name = self.sample.name
        if stage == "opendata":
            require(len(self.distributions) == 3, "Distribuzioni assenti")
            return
        active = stage == "lettori"
        for suffix in ("", "catalogo.rdf", "catalogo.jsonld", "catalogo.ttl"):
            r = self.anonymous_read(suffix, (200,))
            if r is not None and (not r.content or (name in r.text) != active):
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
                # instance.request deliberately disables the Docker log driver for this one CID.
                if cid == getattr(self, "batch", {}).get("instanceReceipt", {}).get("postgresCid"):
                    require(self.lab.docker("inspect", "-f", "{{.HostConfig.LogConfig.Type}}", cid) == "none",
                            "Log PostgreSQL inatteso")
                    continue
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
        from tools.module_release.contract import digest
        from tools.site_profile.evidence import PROFILES
        receipts = load(self.root/"lettori.json")
        require(receipts.keys() == self.batch["readers"].keys() == PROFILES.keys(), "Inventario lettori")
        owner = load(self.root/"owner")
        plan = digest(["ouf.lab="+owner, self.chat.site])
        for role, row in self.batch["readers"].items():
            actual = labels[receipts[role]["cid"]]
            require(actual["ouf.lab"] == owner and actual["ouf.a5.services"] == service_label(plan, role, row["args"]),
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
        for name in self.lab.MODULES:
            try:
                plan = load(self.root/"live"/(name+".json"))
                rt = self.lab.instance.Docker(plan)
                status, body = rt.probe(rt.inspect(plan["container"]), "/actuator/prometheus")
                if status != 200 or not body or b"\n" not in body:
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
                                      data=table_query(self.audit.finder).encode(), timeout=12)
                lines = output.splitlines()
                require(lines and int(lines[0]) > 0 and lines[-1] == "END", "Inventario PG")
                for kind in set(lines[1:-1]):
                    # OPEN may persist in the publication after THS approval.
                    # Withdrawal concerns anonymous and chatbot reachability.
                    if module != "iam" and kind == "aperto" and STAGES.index(self.audit.stage) >= STAGES.index("pubblicazione"):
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
        plan = load(self.root/"live/mcp.json")
        rt = self.lab.instance.Docker(plan)
        doc = rt.inspect(plan["container"])
        cid = doc["Id"]
        require(cid in self.containers and doc["Image"] == plan["ci"]["imageId"] and
                doc["Config"]["Labels"]["ouf.install.plan"] == load(self.root/"mcp.approval")["stamp"],
                "MCP estraneo")
        self.lab.docker("restart", "--time", "15", cid, timeout=30)
        self.retry(lambda: self.lab.health(self.root/"live", "mcp"))
        current = rt.inspect(plan["container"])
        require(current["Id"] == cid and current["State"]["StartedAt"] != doc["State"]["StartedAt"], "Riavvio")
        # A fresh chat client has neither the previous cookies nor a cached login.
        self.chat = path.Lab(self.root, self.chat.site)
        self.chat.observe = self.observe
        self.renew = 0
        self.follow(reopen=True)
        self.protected()
        self.checkpoint()

    def withdraw(self):
        practice = self.practice[1]
        page = self.state(lambda p: p["state"].get("published"))
        state = page["state"]
        require(state["published"]["url"] == self.base+"/opendata/"+self.sample.name, "Identita internet")
        self.post(path.OPEN+"/stop", page, dict(practice=practice, commandId=str(uuid4()),
                  baseHash=state["stateHash"], baseNumber=state["number"]))
        self.state(lambda p: not p["state"].get("published"))
        view = self.get(path.DATA+"api/rows?practice="+practice)
        self.post(path.DATA+"api/withdraw", view, dict(practice=practice, commandId=str(uuid4()),
                  identity=view["identity"]))

    def after_withdrawal(self):
        for tool, args in ((path.SEARCH, self.selector), (path.READ, dict(analysisId=self.analysis, view="ROW_MODEL"))):
            try:
                result = self.rpc("tools/call", name=tool, arguments=args)
                body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
                if tool == path.SEARCH and (body.get("state") not in ("WITHDRAWN", "NOT_FOUND") or body.get("count")):
                    self.audit.issue("mcp", "stato", "INATTESO")
            except Exception:
                self.audit.issue("mcp")

    def exercise(self):
        self.discover()
        self.follow()
        self.restart()
        self.audit.stage = "opendata"
        self.publish()
        self.public()
        self.checkpoint()
        self.audit.stage = "lettori"
        try:
            self.reader_routes()
        except Exception:
            self.audit.issue("etichette")
        try:
            self.lab.verify_readers(self.root, self.batch, observe=lambda raw: self.audit.inspect("lettori", raw))
        except Exception:
            self.audit.issue("lettori")
        try:
            path.receipts(self.root, self.lab.reader, self, observe=lambda raw: self.audit.inspect("lettori", raw))
        except Exception:
            self.audit.issue("lettori")
        self.checkpoint()
        self.audit.stage = "ritiro"
        try:
            self.withdraw()
        except Exception:
            self.audit.issue("ths_righe", "stato")
        finally:
            self.after_withdrawal()
            self.checkpoint()


def run(root, site, lab):
    failed = False
    end = time.monotonic()+260
    for fmt in ("csv", "xlsx"):
        sample = Sample(fmt)
        audit = Audit(fmt, sample.markers)
        pilot = None
        try:
            pilot = Pilot(root, site, lab, sample, audit, (end+time.monotonic())/2 if fmt == "csv" else end)
            pilot.exercise()
        except Exception:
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
