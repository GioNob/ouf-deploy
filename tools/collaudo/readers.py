"""Lettori locali. Le connessioni sono quelle della generazione installata."""
import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

from scripts.a5 import evidence
from scripts.a5.lettura import reader_name
from tools.cert_autorenew import authority, flow, identity, runtime
from tools.module_release import flyway, instance, postgres
from tools.module_release.contract import Held, digest
from tools.site_profile import access, d213, renew
from tools.site_health import owners
from .report import Drift, expect
from .wire import Endpoint


def read(path, limit=32 << 20):
    info = path.lstat()
    expect(stat.S_ISREG(info.st_mode) and info.st_size <= limit and path.resolve() == path,
           "file fuori contratto, verificare origine e permessi")
    with path.open("rb") as stream:
        expect(os.path.samestat(info, os.fstat(stream.fileno())), "file sostituito, verificare la generazione")
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise TimeoutError
    return data


def permissions(path, uid, mode, gid=None):
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and path.resolve() == path and info.st_nlink == 1 and info.st_uid == uid
            and (gid is None or info.st_gid == gid) and stat.S_IMODE(info.st_mode) == mode)


# Nessun accesso alle righe applicative. Inventario aggregato per non esportare nomi.
ACL = """
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
WITH objects AS (
 SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND c.relkind IN ('r','p','v','m','f','S')
)
SELECT json_build_object(
 'hba',encode(sha256(pg_read_binary_file(current_setting('hba_file'))),'hex'),
 'hbaValid',NOT EXISTS(SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL),
 'ownerOnly',d.datallowconn AND d.datacl IS NOT NULL AND
   (SELECT array_agg(privilege_type ORDER BY privilege_type COLLATE "C")
    FROM aclexplode(d.datacl) WHERE grantee=d.datdba) = ARRAY['CONNECT','CREATE','TEMPORARY']
   AND NOT EXISTS (SELECT FROM aclexplode(d.datacl) WHERE grantee<>d.datdba),
 'readerOff',NOT EXISTS(SELECT FROM pg_roles WHERE rolname=:'reader' AND
  (rolcanlogin OR has_database_privilege(oid,d.oid,'CONNECT'))),
 'tables',(SELECT count(*) FROM objects WHERE relkind IN ('r','p','f')),
 'views',(SELECT count(*) FROM objects WHERE relkind IN ('v','m')),
 'schemas',(SELECT count(*) FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'),
 'functions',(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
              WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'),
 'sequences',(SELECT count(*) FROM objects WHERE relkind='S'),
 'defaults',(SELECT count(*) FROM pg_default_acl))
FROM pg_database d WHERE d.datname=current_database() AND d.oid=:'oid';
ROLLBACK;
"""

ACTIVE = """
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog,ouf_authorization;
SELECT json_build_object('policy',(SELECT bundle_payload::jsonb
  FROM active_policy_bundle JOIN policy_bundle USING (bundle_id,version)),
  'closed',(SELECT completed FROM bootstrap_latch WHERE singleton_key),
  'bindings',ARRAY(SELECT json_build_object('tenant',tenant_id,'issuer',issuer,'role',role_ref,
                  'revision',revision) FROM superadmin_binding),
  'registered',ARRAY(SELECT json_build_object('ownerRef',owner_ref,'descriptor',descriptor)
                     FROM capability_descriptor_registry),
  'catalogues',ARRAY(SELECT json_build_object('tenant',tenant_id,'payload',payload) FROM role_catalogue))
FROM pg_database d WHERE d.datname=current_database() AND d.oid=:'oid';
ROLLBACK;
"""


def health_grants(statement, module, receipt):
    # Il marker è quello del bootstrap salute di questa banca. Non esentare
    # privilegi di tabella, grant option, altri ruoli o altre colonne.
    if module not in owners.MODULES or (statement not in (ACL, postgres.GENERATION_SQL)
                                        and "/* reader grants */" not in statement):
        return statement
    user = "ouf_salute_"+module
    pin = digest([user, receipt])
    reader = f"""(SELECT oid FROM pg_roles h WHERE rolname='{user}'
        AND shobj_description(h.oid,'pg_authid')='{pin}' AND NOT rolsuper AND NOT rolcreatedb
        AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit
        AND rolconnlimit=1 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=h.oid OR roleid=h.oid))"""
    if "/* reader grants */" in statement:
        spec = owners.SOURCES[module]["incidents"]
        schema = spec["table"].split(".")[0]
        columns = ",".join("'"+k+"'" for k in owners.shape(spec))
        allowed = f"""/* reader grants */
         AND NOT (g.grantee IS NOT DISTINCT FROM {reader} AND NOT g.is_grantable
          AND ((g.class='pg_namespace'::regclass AND g.privilege='USAGE'
                AND g.nspname IN ('{schema}','ouf_health'))
           OR (g.class='pg_proc'::regclass AND g.privilege='EXECUTE'
            AND g.oid=to_regprocedure('{owners.FUNCTION}'))
           OR (g.class='pg_class'::regclass AND g.privilege='SELECT' AND g.sub>0
            AND EXISTS(SELECT FROM pg_attribute a WHERE a.attrelid=g.oid AND a.attnum=g.sub
             AND NOT a.attisdropped AND (
              (g.oid=to_regclass('{spec["table"]}') AND a.attname IN ({columns}))
              OR (g.oid=to_regclass('{owners.projection(module)}') AND a.attname IN ('code','affected','oldest')))))))"""
        return statement.replace("/* reader grants */", allowed)
    owner = "d.datdba" if statement == ACL else "r.oid"
    permit = f"grantee IS NOT DISTINCT FROM {reader} AND privilege_type='CONNECT' AND NOT is_grantable"
    return statement.replace(f"grantee<>{owner})", f"NOT ({permit}) AND grantee<>{owner})")


class Installed:
    def __init__(self, root, bench=False):
        self.base = root/"new" if bench else root
        self.out = root/"live" if bench else root/"servizi/live"
        self.bench = bench
        self.site = json.loads(read(self.base/"inbox/sito.json"))
        raw = read(self.out/"d213.json")
        self.batch = json.loads(raw)
        self.bench_health = False
        if bench:
            from tools.site_health import cli
            if cli.CONFIG.exists():
                cfg = json.loads(read(cli.CONFIG))
                expect(cfg["root"] == str(self.base) and cfg["batchSha256"] == d213.sha(raw),
                       "configurazione salute di un'altra generazione")
                self.bench_health = True
        try:
            d213.require_current(self.batch)
        except ValueError:
            raise Drift("formato della distinta non corrente, verificare il rilascio D-213") from None
        site, batch = self.site, self.batch
        expect(batch["strategy"] == "D-213" and batch["status"] == "CREATED"
               and site["root"] == str(self.base)
               and digest(site["access"]) == batch["access"]["inputSha256"]
               and digest(site["authorization"]) == batch["authorizationSha256"]
               and site["modules"].keys() == batch["modules"].keys() == batch["receipts"].keys()
               and batch["instanceReceipt"]["dockerSocket"] == site["dockerSocket"],
               "sito e distinta discordanti, selezionare la generazione installata")
        self.files = batch["access"]["files"]

    def document(self, name):
        data = read(self.out/name)
        expect(d213.sha(data) == self.files[name], "impronta diversa, riconciliare il file con D-213")
        return json.loads(data)

    def sql(self, module, statement):
        batch = self.batch
        peer, rec = batch["instanceReceipt"], batch["receipts"][module]
        cid, db, role = peer["postgresCid"], rec["database"], rec["role"]
        expect(rec["status"] == "CREATED" and rec["module"] == module and rec["postgresCid"] == cid
               and re.fullmatch("[0-9a-f]{64}", cid) and rec["system"] == peer["system"]
               and rec["instanceSha256"] == peer["planSha256"]
               and all(re.fullmatch("[a-z_][a-z0-9_]{0,62}", name) for name in (db, role))
               and (db, role) == tuple(self.site["modules"][module][k] for k in ("database", "role")),
               "destinazione SQL discordante, verificare istanza e ricevute")
        spec = self.batch.get("readers", {}).get(module+"-acquisition-reader")
        original = statement
        if not self.bench or self.bench_health:
            statement = health_grants(statement, module, rec)
        if spec:
            username, _, schema, tables = evidence.binding(batch, module)
            # Only the CONNECT granted to the exact attested read-only role
            # is compatible with owner isolation. Never exempt PUBLIC.
            permitted = (f"grantee=(SELECT oid FROM pg_roles WHERE rolname='{username}') "
                         "AND privilege_type='CONNECT' AND NOT is_grantable")
            if original == postgres.GENERATION_SQL:
                statement = statement.replace("AND grantee<>r.oid)", "AND grantee<>r.oid AND NOT ("+permitted+"))")
            elif original == ACL:
                statement = statement.replace("grantee<>d.datdba)", "grantee<>d.datdba AND NOT ("+permitted+"))"
                                              +" AND "+evidence.predicate(batch, module))
            else:
                from .prove_data import GRANTS
                if original == GRANTS:
                    allowed = f"""AND NOT (g.grantee=(SELECT oid FROM pg_roles WHERE rolname='{username}')
                      AND NOT g.is_grantable AND g.nspname='{schema}' AND g.sub=0
                      AND ((g.class='pg_namespace'::regclass AND g.privilege='USAGE') OR
                      (g.class='pg_class'::regclass AND g.privilege='SELECT'
                       AND g.oid IN (SELECT oid FROM pg_class WHERE relname IN {tables}))))"""
                    statement = statement.replace("/* reader grants */", allowed)
        reader = reader_name(module, rec)
        args = [*instance.local(peer, cid), "-d", db, "-v", "VERBOSITY=verbose", "-v", "role="+role,
                "-v", "reader="+reader, "-v", "oid="+str(rec["databaseOid"])]
        if statement == flyway.SQL:
            args += ["-v", "schema="+batch["modules"][module]["migration"]["flyway"]["schema"]]
        result = subprocess.run(args, input=statement.encode(), capture_output=True, timeout=15)
        if result.returncode and (postgres.reading_wait(result) or b"starting up" in result.stderr):
            raise TimeoutError
        if result.returncode or len(result.stdout) > 4 << 20:
            raise ValueError
        if not result.stdout.strip():
            raise Drift("identità SQL assente, controllare banca, ruolo e istanza primaria")
        return json.loads(result.stdout)

    def iam_database(self):
        from tools.site_profile import keycloak
        from tools.module_release.contract import Held
        try:
            keycloak.verify(self.site, self.batch["instanceReceipt"])
        except (ValueError, Held):
            raise Drift("verificare identità, isolamento e sessione TLS della banca IAM") from None

    def database(self, module):
        facts = self.sql(module, postgres.GENERATION_SQL)
        expect(facts["system"] == self.batch["instanceReceipt"]["system"],
               "istanza SQL diversa, verificare la generazione")
        acl = self.sql(module, ACL)
        pg = self.site["postgres"]
        expected = instance.hba_rules(dict(pg, **d213.database_roles(self.site)))+"\n"
        expect(acl.pop("hba") == d213.sha(expected.encode()) and acl.pop("hbaValid") is True,
               "pg_hba diverso dal profilo o non valido, controllare le coppie banca e ruolo")
        return facts, acl

    def schema_matches(self, module):
        if (not self.bench or self.bench_health) and module in owners.MODULES:
            role = self.batch["receipts"][module]["roleOid"]
            guard = owners.verified(module, role)
            expect(self.sql(module, "BEGIN READ ONLY; SET LOCAL search_path=pg_catalog; "
                            f"SELECT to_json({guard}); ROLLBACK;") is True,
                   "vista salute, proprietari o privilegi diversi, verificare A5")
        migration = self.batch["modules"][module]["migration"]
        oid = str(self.batch["receipts"][module]["databaseOid"])
        if "flyway" in migration:
            observed = self.sql(module, flyway.SQL)
            rows = observed["history"]
            return (observed["databaseOid"] == oid and bool(rows)
                    and all(r["success"] is True and r["type"] in ("SQL", "SCHEMA") for r in rows)
                    and [r for r in rows if r["type"] == "SQL"] == self.batch["inventories"][module]["history"])
        sql = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"+postgres.SQL+");\nROLLBACK;"
        raw = self.sql(module, sql)
        try:
            observed = postgres.observed_state(raw)
        except Held:
            return False
        return (observed["databaseOid"] == oid and digest(observed["schema"]) == migration["targetSchemaSha256"]
                and [dict(version=v, checksum=c) for v, c, _ in observed["history"]] == migration["migrations"])

    def application(self, practice):
        from uuid import UUID
        from scripts.a5 import campione

        def observe(module, statement, identifier):
            # Solo UUID canonici. La distinta vincola anche l'istanza e la banca.
            oid = int(self.batch["receipts"][module]["databaseOid"])
            selector = "'"+str(UUID(identifier))+"'"
            sql = statement.replace(":sample", selector)
            rows = self.sql(module, f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SELECT coalesce(json_agg(t.item),'[]'::json) FROM ({sql}) t(item)
 WHERE EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND oid={oid});
ROLLBACK;""")
            if not rows:
                raise TimeoutError
            expect(len(rows) == 1, "ricevuta ambigua, verificare la pratica e il lotto")
            return campione.witness(module, rows[0], expect)

        visible = observe("onboarding", campione.PRACTICE, practice)
        lot, outcome, publication, sequence = visible
        generation = observe("udp", campione.PROMOTED, lot)
        if observe("onboarding", campione.PRACTICE, practice) != visible:
            raise TimeoutError
        expect(generation[:3] == [outcome, publication, sequence] and generation[3],
               "esito, pubblicazione o sequenza UDP diversi dalla pratica")
        return dict(distinta=digest(self.batch), practiceRef=str(UUID(practice)),
                    publicationRef=publication, lotId=str(UUID(lot)),
                    sequenceNo=int(sequence), visibleHash=generation[3])

    def policy(self):
        return self.sql("onboarding", ACTIVE)

    def routes(self, bundle):
        from tools.site_profile.foundation import ingress_rows
        _, public, _ = runtime.apisix_document(self.base/"public/apisix.yaml", "public")

        def check_public():
            expect(set(public) == {"routes", "ssls"} and public["routes"] == ingress_rows(self.site, bundle["resources"]),
                   "filtro pubblico diverso dal catalogo, verificare anche host, metodi e destinazione")
        # A2 ha import assoluti come programma autonomo.
        tools = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(tools/"privileged_executor"), str(tools)]
        try:
            from gateway_admin import AdminRequestError, connect
            from gateway_operation import body_of, chatbot_routes, unavailable
            from gateway_policy import valid_profile
            from mandate import Held as GatewayHeld
        finally:
            del sys.path[:2]
        cfg = json.loads(read(self.out/"a2.json"))
        profile = cfg["gateway"]
        expect(cfg["d213Gateway"]["sha256"] == self.files["gateway.json"],
               "profilo Gateway diverso, controllare A2")
        try:
            chatbot_routes(bundle, profile["values"], "APERTO")
        except GatewayHeld:
            raise Drift("rotte non coperte dal contratto A2, verificare la fase di apertura") from None
        expect(valid_profile(profile) and profile["dockerSocket"] == self.site["dockerSocket"],
               "profilo Gateway diverso, controllare A2")
        self.disabled_routes = {r["id"] for r in bundle["resources"]
                                if r["kind"] == "routes" and r["body"].get("status") == 0}
        check_public()
        try:
            with connect(profile) as (admin, _):
                return [(key, body_of(body)) for key, body in admin.list_routes().items()]
        except (GatewayHeld, OSError) as exc:
            if unavailable(exc):
                raise TimeoutError from None
            if isinstance(exc, AdminRequestError):
                raise Drift(f"lettura rotte APISIX respinta, HTTP {exc.status}") from None
            if isinstance(exc, GatewayHeld):
                raise Drift("inventario o identità APISIX discordante, verificare la generazione") from None
            raise

    def tls_table(self):
        table = self.document("tls.json")
        inv = table["inventory"]
        expect(inv["root"] == str(self.base) and inv["socket"] == self.site["dockerSocket"]
               and inv["networkId"] == self.site["origin"]["networkId"],
               "inventario TLS discordante, controllare sito e distinta")
        journal = Path("/var/lib")/("ouf-"+inv["generation"]+"-tls")/"giornale.json"
        if journal.exists():
            inv["caSha256"] = authority.active_pin(json.loads(read(journal)), inv)
        expect(d213.sha(read(self.base/"ca.pem")) == inv["caSha256"],
               "CA installata diversa, riconciliare il rinnovo")
        return table

    def certificate(self, row):
        files = row["files"]
        key = Path(files[1]["path"]) if row["adapter"] == "internal" else None
        try:
            return identity.validate(row, Path(row["certificate"]), key)
        except (ValueError, subprocess.CalledProcessError):
            raise Drift("certificato non valido, controllare CA, date, nomi, uso e coppia") from None

    def served(self, table, role):
        try:
            return runtime.probe(table, role)
        except flow.Blocked as exc:
            if exc.args[-1] in ("TLS", "CA", "PIN"):
                raise Drift("validazione TLS fallita, verificare catena e identità") from None
            raise

    def network(self, table, role):
        inv = table["inventory"]
        fmt = ("[{{json .State.Running}},{{json .NetworkSettings.Networks}},"
               "{{json .HostConfig.PortBindings}}]")
        running, networks, ports = json.loads(runtime.docker(
            inv, "inspect", "-f", fmt, inv["docker"][role]["name"]))
        if running is not True:
            raise TimeoutError
        expected = {inv["network"]}
        if role == "gateway":
            expected.add(self.site["recovery"]["etcd"]["network"])
        net = networks.get(inv["network"], {})
        if role in self.batch.get("readers", {}):
            spec = self.batch["readers"][role]
            if net.get("IPAddress") != spec["ip"] or spec["container"] not in (net.get("Aliases") or []):
                return False
            mounts = json.loads(runtime.docker(inv, "inspect", "-f", "{{json .Mounts}}", spec["container"]))
            if not evidence.readonly(mounts, spec):
                return False
        if role in self.batch["modules"]:
            storage = self.site["access"]["storage"]
            if role in ("onboarding", "udp"):
                private = storage["renewal"]["network"]
                expected.add(private)
                binding = d213.storage_endpoint(storage, role, self.site["modules"][role]["container"])
                other = networks.get(private, {})
                if (other.get("NetworkID") != storage["networkId"] or other.get("IPAddress") != binding["ipv4"]
                        or not set(binding["aliases"]) <= set(other.get("Aliases") or [])):
                    return False
            if self.batch["modules"][role]["networks"].keys() != expected:
                return False
            wanted = self.batch["modules"][role]["networks"][inv["network"]]
            if not set(wanted["aliases"]) <= set(net.get("Aliases") or []):
                return False
        return (not ports and networks.keys() == expected
                and networks[inv["network"]]["NetworkID"] == inv["networkId"]
                and (role not in self.site["modules"] or
                     networks[inv["network"]]["IPAddress"] == self.site["modules"][role]["ip"]))

    def storage(self, cfg):
        return json.loads(read(Path(cfg["root"])/cfg["configDir"]/"s3.json"))

    def m8(self, target):
        return json.loads(read(Path(target["root"])/"config/m8.json"))

    def discovery(self):
        urls = access.origins(self.site)
        for role, url, fields in (
            ("iam", urls["issuer"]+"/.well-known/openid-configuration",
             {"issuer": urls["issuer"], "token_endpoint": urls["issuer"]+"/protocol/openid-connect/token"}),
            ("public", urls["public"]+"/.well-known/oauth-protected-resource", None)):
            if role == "public":
                scopes = access.published(self.document("gateway.json")["resources"])
                fields = json.loads(access.oauth(urls["issuer"], urls["public"], scopes)[access.META])
            parsed = urlsplit(url)
            if "caddy" in self.site.get("recovery", {}):
                reply = self.ingress(role).call("GET", parsed.path)
                expect(reply.status == 200, "Metadati pubblici OAuth non disponibili")
                actual = json.loads(reply.body)
                expect(all(actual.get(k) == v for k, v in fields.items()) and
                       (role == "iam" or actual == fields), "Metadati pubblici OAuth diversi")
                continue
            ca = self.site["access"]["certificates"][role]["chain"]
            context = ssl.create_default_context(cafile=ca)
            conn = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=8, context=context)
            try:
                conn.request("GET", parsed.path)
                response = conn.getresponse()
                if response.status >= 500 or response.status in (408, 425, 429):
                    raise TimeoutError
                expect(response.status == 200, "metadati non pubblicati, verificare gli ingressi")
                actual = json.loads(response.read(1 << 20))
                expect(all(actual.get(k) == v for k, v in fields.items()) and
                       (role == "iam" or actual == fields), "metadati diversi, verificare profilo OAuth")
            except ssl.SSLCertVerificationError:
                raise Drift("certificato non valido, controllare catena e nome") from None
            finally:
                conn.close()

    def storage_leaf(self, row, cfg):
        context = ssl.create_default_context(cafile=row["chain"])
        try:
            with socket.create_connection((cfg["ip"], cfg["renewal"]["port"]), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=row["names"][0]) as channel:
                    return d213.sha(channel.getpeercert(binary_form=True))
        except ssl.SSLCertVerificationError:
            raise Drift("certificato del deposito non valido, controllare catena e nome") from None

    def token(self, profile, member, scope):
        token = read(Path(profile["directory"])/member, 65536).decode("ascii")
        cfg = self.site["access"]["storage"]
        key = Path(cfg["root"])/cfg["spaces"]["onboarding.config"]["name"]/"issuer.pem"
        # A partial cycle can legitimately contain two kids. The catalog
        # grant itself must always verify against the installed PEM.
        current = self.document("tokens-onboarding.json")
        catalog = read(Path(current["directory"])/"catalog", 65536).decode("ascii")
        signing = json.loads(decode(catalog.split(".")[0]))["kid"]
        verify_token(token, profile, scope, key, time.time(), current_kid=signing)

    # Used by prova only. Nothing below runs in leggi.
    def ingress(self, role):
        parsed = urlsplit(access.origins(self.site)["issuer" if role == "iam" else role])
        if role in ("public", "iam") and "caddy" in self.site.get("recovery", {}):
            # The host resolves these names internally for token producers.
            public = json.loads(read(self.base/"servizi/caddy.json"))
            expect(public["tls"]["profilo"] in ("acme", "catena-fornita"), "Profilo pubblico discordante")
            if role == "iam" and self.site["access"].get("iamKind") == "existing-iam":
                chain = self.site["access"]["certificates"]["iam"]["chain"]
                expect(public["tls"]["iam"] == "" and public.get("externalIam") == dict(
                    host=parsed.hostname, chain=chain), "Profilo IAM esterno discordante")
                return Endpoint(parsed.hostname, parsed.port or 443, parsed.hostname, chain)
            expect(public["tls"]["api" if role == "public" else "iam"] == parsed.hostname,
                   "Profilo pubblico discordante")
            return Endpoint(public["address"], 443, parsed.hostname, None)
        return Endpoint(parsed.hostname, parsed.port or 443, parsed.hostname,
                        self.site["access"]["certificates"][role]["chain"])

    def pair(self, table, role):
        return tuple(spec["path"] for spec in table["rows"][role]["files"][:2])

    def listener(self, table, role, owner):
        row = table["rows"][role]
        return Endpoint(runtime.inspect(table, role)[2], table["inventory"]["docker"][role]["port"], row["names"][0],
                        str(self.base/"ca.pem"), self.pair(table, owner) if owner else ())

    def store_listener(self, rows):
        cfg, row = self.document("storage.json"), rows["storage"]
        return Endpoint(cfg["ip"], cfg["renewal"]["port"], row["names"][0], rows[row["authority"]]["files"][0]["path"])

    def deposit(self, cfg, auth, method, bucket, key, body):
        from tools.storage import generation
        generation.site.configure(Path(cfg["root"])/"site.json")
        return generation.request(cfg, auth, method, bucket, key, body)

    def optional_certificate(self, role):
        name = role+".properties"
        if name not in self.files:
            return False
        data = read(self.out/name)
        expect(d213.sha(data) == self.files[name], "impronta diversa, riconciliare il file con D-213")
        return re.search(rb"(?m)^server\.ssl\.client-auth\s*=\s*want\s*$", data) is not None

    def iam_environment(self):
        return self.base/"servizi/iam.env"

    def people(self, plan, patience):
        from .people import People
        return People(self, plan, patience)

    def service(self, role, *args):
        name = self.batch["recovery"]["services"][role]["name"]
        return runtime.docker(dict(socket=self.site["dockerSocket"]), *args, name)

    def isolated_storage(self):
        from .storage_network import check
        return check(self, self.document("storage.json"))

    def isolated_etcd(self):
        services = self.batch["recovery"]["services"]
        network = services["etcd"]["network"]
        if network != self.site["recovery"]["etcd"]["network"] or network == services["gateway"]["network"]:
            return False
        fmt = ("[{{json .Id}},{{json .Name}},{{json .Driver}},{{json .Internal}},"
               "{{json .Containers}}]")
        ident, name, driver, internal, members = json.loads(runtime.docker(
            dict(socket=self.site["dockerSocket"]), "network", "inspect", "-f", fmt, network))
        if (name != network or driver != "bridge" or internal is not True
                or not re.fullmatch("[0-9a-f]{64}", ident) or len(members) != 2):
            return False
        for role in ("gateway", "etcd"):
            fmt = ("[{{json .Id}},{{json .State.Running}},{{json .NetworkSettings.Networks}},"
                   "{{json .HostConfig.PortBindings}},{{json .HostConfig.PublishAllPorts}}]")
            cid, running, networks, ports, publish = json.loads(self.service(role, "inspect", "-f", fmt))
            expected = {network} if role == "etcd" else {network, services["gateway"]["network"]}
            if (not running or ports or publish or networks.keys() != expected
                    or networks[network]["NetworkID"] != ident
                    or members.get(cid, {}).get("Name") != services[role]["name"]):
                return False
        return True

    def declared_ports(self):
        ssh = subprocess.run(["/usr/sbin/sshd", "-T"], capture_output=True, check=True, timeout=10).stdout.decode()
        host = {"ssh": int(re.search(r"(?m)^port (\d+)$", ssh)[1]), "public": self.site["gatewayPort"]}
        services = {role: {row["port"]} for role, row in self.batch["recovery"]["services"].items() if "port" in row}
        for role, row in self.document("tls.json")["inventory"]["docker"].items():
            services.setdefault(role, set()).add(row["port"])
            if role == "mcp":
                services[role].add(row["gatewayPort"])
        if "gateway" in services:
            services["gateway"].add(self.site["gatewayPort"])
        if "caddy" in services:
            services["caddy"].update((80, 443))
            host["http"] = 80
        elif "iam" in services:
            host["iam"] = self.site["iamPort"]
        cfg = self.document("storage.json")
        services.setdefault("storage", set()).add(cfg["renewal"]["port"])
        return dict(host=host, services=services)

    def listeners(self, role=None):
        pid = "self" if role is None else str(int(self.service(role, "inspect", "-f", "{{.State.Pid}}")))
        if pid == "0":
            raise TimeoutError
        first_free = int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
        folder = Path("/proc")/pid/"net"
        return {row for name in ("tcp", "tcp6", "udp", "udp6") if (folder/name).exists()
                for row in sockets(name, (folder/name).read_text(), first_free)}

    def secret_folders(self):
        cfg, m8 = self.document("storage.json"), self.document("m8-init.json")
        return sorted({self.base, Path(cfg["root"]), Path(m8["root"])}), {Path(cfg["root"])/cfg["dataDir"]}

    def identifiers(self):
        inv = dict(socket=self.site["dockerSocket"])
        return set(runtime.docker(inv, "ps", "-aq", "--no-trunc").split())

    def logs(self):
        return [*sorted(self.batch["recovery"]["services"]), *([] if self.bench else ["sistema"])]

    def log(self, name):
        if name != "sistema":
            yield from self.container_log(self.batch["recovery"]["services"][name]["name"])
            return
        args = ["journalctl", "--boot", "--no-pager", "--output=cat", "--unit=ouf-*"]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            limit = threading.Timer(300, process.kill)
            limit.start()
            try:
                yield from iter(lambda: process.stdout.readline(1 << 20), b"")
            finally:
                limit.cancel()
                process.stdout.close()
        if process.returncode:
            raise TimeoutError

    def container_log(self, name):
        """After a power cut Docker stops at the first damaged line and still reports success. The files have it all."""
        path = Path(runtime.docker(dict(socket=self.site["dockerSocket"]), "inspect", "-f", "{{.LogPath}}", name).decode().strip())
        parts = sorted(path.parent.glob(path.name+"*"), reverse=True)
        expect(path in parts, "registro del servizio assente")
        for part in parts:
            with part.open("rb") as stream:
                for line in iter(lambda: stream.readline(1 << 20), b""):
                    line = line.replace(b"\0", b"")
                    try:
                        yield json.loads(line)["log"].encode(errors="replace")
                    except (ValueError, KeyError, TypeError, AttributeError):
                        yield line  # Damaged, but its bytes are searched all the same.

    def commands(self):
        for path in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                yield path.read_bytes().replace(b"\0", b" ")
            except (FileNotFoundError, ProcessLookupError):
                pass

    def variable_inputs(self, role):
        """Only the exact assignment for the original service may be reported as expected."""
        from tools.module_release import generation
        if role in self.batch["modules"]:
            profile = self.batch["modules"][role]
            stamp = profile["generation"]["bootstrapSha256"]
            expect(re.fullmatch("[a-f0-9]{64}", stamp) and stamp == self.batch["receipts"][role]["planSha256"],
                   "riferimento bootstrap diverso")
            value = read(self.base/"journal"/("bootstrap-"+stamp)/"password").decode("ascii")
            projected = generation.project_environment(profile, value)
            return [k+"="+v for k, v in projected.items() if value and value in v]
        folder = self.iam_environment().parent
        files = {"iam": ["iam.env"], "gateway": ["gateway.env", "admin.env"]}
        return [line for name in files.get(role, ()) for line in read(folder/name).decode().splitlines()
                if line.partition("=")[0] in ("KC_BOOTSTRAP_ADMIN_PASSWORD", "OIDC_SECRET", "OUF_ADMIN")
                or role == "gateway" and line.partition("=")[0].endswith("_KEY")]

    def variables(self, role):
        fmt = "[{{json .Config.Env}},{{json .Config.Cmd}},{{json .Config.Labels}},{{json .Args}}]"
        env, *other = json.loads(self.service(role, "inspect", "-f", fmt))
        expected = {digest(line) for line in self.variable_inputs(role)}
        remaining, matched = [], 0
        for line in env or []:
            stamp = digest(line)
            if stamp in expected:
                matched += 1
                expected.remove(stamp)
            else:
                remaining.append(line)
        return json.dumps([remaining, *other]).encode(), matched


def sockets(name, table, first_free):
    """Listeners in a kernel table, whose addresses are 32-bit words in host order."""
    rows = set()
    for line in table.splitlines()[1:]:
        fields = line.split()
        if fields[3] == ("0A" if name.startswith("tcp") else "07"):
            host, port = fields[1].split(":")
            raw = bytes.fromhex(host)
            address = ipaddress.ip_address(b"".join(raw[i:i+4][::-1] for i in range(0, len(raw), 4)))
            # An unbound UDP client looks like a listener on a temporary port.
            if name.startswith("tcp") or int(port, 16) < first_free:
                rows.add((name[:3], getattr(address, "ipv4_mapped", None) or address, int(port, 16)))
    return rows


def decode(value):
    return base64.b64decode(value+"="*(-len(value) % 4), altchars=b"-_", validate=True)


def verify_token(token, profile, scope, key, now, *, current_kid=None):
    try:
        header, payload, signature = token.split(".")
        meta, claims = json.loads(decode(header)), json.loads(decode(payload))
        expect(meta["alg"] == "RS256" and claims.get("typ") == "Bearer",
               "algoritmo o tipo inatteso, verificare il produttore")
        aud = claims["aud"]
        expect(aud == profile["audience"] or aud == [profile["audience"]],
               "destinatario diverso, controllare il client IAM")
        # La soglia del produttore vale all'emissione. Qui interessa la validità adesso.
        renew.check_claims(token, profile, scope, now, at_issue=False)
        raw = decode(signature)
        if not 128 <= len(raw) <= 1024:
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError):
        raise Drift("token non valido, verificare emittente, tipo, tempi, tenant e scope") from None
    if current_kid is not None and meta.get("kid") != current_kid:
        from tools.issuer_public_key import Keeper, Wait
        keeper = Keeper(dict(issuer=profile["issuer"], caFile=profile["ca"],
                             publicKeyFile=str(key), tokenFile=None))
        try:
            keeper.verified_key(token)
        except Wait as exc:
            if exc.state == "REFUSED":
                raise Drift("firma non confermata durante la rotazione IAM") from None
            raise TimeoutError from None
        return
    # OpenSSL riceve i dati soltanto via descrittori. Nessun file temporaneo.
    r, w = os.pipe()
    with os.fdopen(r, "rb") as source:
        with os.fdopen(w, "wb") as target:
            target.write(raw)
        proc = subprocess.run(["openssl", "dgst", "-sha256", "-verify", key, "-signature",
                               "/proc/self/fd/"+str(r)], input=(header+"."+payload).encode("ascii"),
                              pass_fds=(r,), capture_output=True, timeout=5)
    if proc.returncode and b"Verification failure" not in proc.stdout:
        raise ValueError
    expect(proc.returncode == 0, "firma non confermata, controllare la chiave pubblica installata")
