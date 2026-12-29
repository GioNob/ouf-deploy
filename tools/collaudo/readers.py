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


class Installed:
    def __init__(self, root, bench=False):
        self.base = root/"new" if bench else root
        self.out = root/"live" if bench else root/"servizi/live"
        self.bench = bench
        self.site = json.loads(read(self.base/"inbox/sito.json"))
        self.batch = json.loads(read(self.out/"d213.json"))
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
        if spec:
            username, _, schema, tables = evidence.binding(batch, module)
            # Only the CONNECT granted to the exact attested read-only role
            # is compatible with owner isolation. Never exempt PUBLIC.
            permitted = (f"grantee=(SELECT oid FROM pg_roles WHERE rolname='{username}') "
                         "AND privilege_type='CONNECT' AND NOT is_grantable")
            if statement == postgres.GENERATION_SQL:
                statement = statement.replace("AND grantee<>r.oid)", "AND grantee<>r.oid AND NOT ("+permitted+"))")
            elif statement == ACL:
                statement = statement.replace("grantee<>d.datdba)", "grantee<>d.datdba AND NOT ("+permitted+"))"
                                              +" AND "+evidence.predicate(batch, module))
            else:
                from .prove_data import GRANTS
                if statement == GRANTS:
                    allowed = f"""AND NOT (g.grantee=(SELECT oid FROM pg_roles WHERE rolname='{username}')
                      AND NOT g.is_grantable AND g.nspname='{schema}' AND g.sub=0
                      AND ((g.class='pg_namespace'::regclass AND g.privilege='USAGE') OR
                      (g.class='pg_class'::regclass AND g.privilege='SELECT'
                       AND g.oid IN (SELECT oid FROM pg_class WHERE relname IN {tables}))))"""
                    statement = statement.replace("/* reader grants */", allowed)
        reader = "read_"+module if self.bench else reader_name(module, rec)
        args = [*instance.local(peer, cid), "-d", db, "-v", "role="+role,
                "-v", "reader="+reader, "-v", "oid="+str(rec["databaseOid"])]
        if statement == flyway.SQL:
            args += ["-v", "schema="+batch["modules"][module]["migration"]["flyway"]["schema"]]
        result = subprocess.run(args, input=statement.encode(), capture_output=True, timeout=15)
        if result.returncode == 2 or b"starting up" in result.stderr:
            raise TimeoutError
        if result.returncode or len(result.stdout) > 4 << 20:
            raise ValueError
        if not result.stdout.strip():
            raise Drift("identità SQL assente, controllare banca, ruolo e istanza primaria")
        return json.loads(result.stdout)

    def database(self, module):
        facts = self.sql(module, postgres.GENERATION_SQL)
        expect(facts["system"] == self.batch["instanceReceipt"]["system"],
               "istanza SQL diversa, verificare la generazione")
        return facts, self.sql(module, ACL)

    def schema_matches(self, module):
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

    def policy(self):
        return self.sql("onboarding", ACTIVE)

    def routes(self, bundle):
        if self.bench:
            rows = []
            for role in ("public", "gateway"):
                _, config, _ = runtime.apisix_document(self.base/role/"apisix.yaml", role)
                allowed = ({self.site["domain"]} if role == "public" else
                           {self.site["access"][key] for key in ("privateHost", "exchangeHost")})
                for body in config["routes"]:
                    expect(body.get("host", self.site["domain"]) in allowed,
                           "rotta sull'ingresso diverso, verificare la configurazione del banco")
                    rows.append((body["id"], {k: v for k, v in body.items() if k != "id"}))
            return rows

        # A2 ha import assoluti come programma autonomo.
        tools = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(tools/"privileged_executor"), str(tools)]
        try:
            from gateway_admin import connect
            from gateway_operation import body_of, chatbot_routes
            from gateway_policy import valid_profile
            from mandate import Held as GatewayHeld
        finally:
            del sys.path[:2]
        cfg = json.loads(read(self.out/"a2.json"))
        profile = cfg["gateway"]
        expect(valid_profile(profile) and profile["dockerSocket"] == self.site["dockerSocket"]
               and cfg["d213Gateway"]["sha256"] == self.files["gateway.json"],
               "profilo Gateway diverso, controllare A2")
        try:
            chatbot_routes(bundle, profile["values"], "APERTO")
        except GatewayHeld:
            raise Drift("rotte non coperte dal contratto A2, verificare la fase di apertura") from None
        with connect(profile) as (admin, _):
            return [(key, body_of(body)) for key, body in admin.list_routes().items()]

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
        if role == "gateway" and not self.bench:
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
            ("public", urls["public"]+"/.well-known/oauth-protected-resource",
             json.loads(access.oauth(urls["issuer"], urls["public"])["gateway.publicMcpMetadataJson"]))):
            parsed = urlsplit(url)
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
        verify_token(token, profile, scope, key, time.time())

    # Used by prova only. Nothing below runs in leggi.
    def ingress(self, role):
        parsed = urlsplit(access.origins(self.site)["issuer" if role == "iam" else role])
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
        return self.base.parent/"iam.env" if self.bench else self.base/"servizi/iam.env"

    def people(self, plan, patience):
        from .people import People
        return People(self, plan, patience)

    def service(self, role, *args):
        name = self.batch["recovery"]["services"][role]["name"]
        return runtime.docker(dict(socket=self.site["dockerSocket"]), *args, name)

    def declared_ports(self):
        ssh = subprocess.run(["/usr/sbin/sshd", "-T"], capture_output=True, check=True, timeout=10).stdout.decode()
        host = {"ssh": int(re.search(r"(?m)^port (\d+)$", ssh)[1]), "public": self.site["gatewayPort"]}
        services = {role: {row["port"]} for role, row in self.batch["recovery"]["services"].items() if "port" in row}
        for role, row in self.document("tls.json")["inventory"]["docker"].items():
            services.setdefault(role, set()).add(row["port"])
        if "iam" in services:
            host["iam"] = self.site["iamPort"]
        cfg = self.document("storage.json")
        services.setdefault("storage", set()).update(
            [cfg["renewal"]["port"], *(cfg[k] for k in ("master", "volume", "filer"))])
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
        args = (["journalctl", "--boot", "--no-pager", "--output=cat", "--unit=ouf-*"] if name == "sistema" else
                ["/usr/bin/docker", "--host", "unix://"+self.site["dockerSocket"], "logs",
                 self.batch["recovery"]["services"][name]["name"]])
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

    def commands(self):
        for path in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                yield path.read_bytes().replace(b"\0", b" ")
            except (FileNotFoundError, ProcessLookupError):
                pass

    def variables(self, role):
        return self.service(role, "inspect", "-f",
                            "{{json .Config.Env}} {{json .Config.Cmd}} {{json .Config.Labels}} {{json .Args}}")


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


def verify_token(token, profile, scope, key, now):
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
