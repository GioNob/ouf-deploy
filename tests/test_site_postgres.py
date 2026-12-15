"""C7. Pinned A2 with synthetic host adapters, plus optional isolated PostgreSQL 17."""
from contextlib import contextmanager
from copy import deepcopy
from ipaddress import ip_network, IPv4Address
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_site_pki as prior
from site_profile_fixture import approved, sha, v2, v3
from tools.privileged_executor import site_postgres as pg


def profile(site):
    site["release"]["versions"].update(postgresql="17.4", postgresqlImage="sha256:" + sha("image"),
                                       pgcrypto="1.3", pg_trgm="1.6", postgis="3.5.2")
    for key, row in site["storage"]["databases"].items():
        row["schema"] = pg.SCHEMAS[key]
    host = site["endpoints"]["db"]["hostId"]
    site["storage"]["volumes"]["cluster"] = {
        "hostId": host, "path": f"/fixture/{host}/data/cluster", "uid": 1201, "gid": 1202,
        "mode": "0700", "backupRef": "ref:backup/cluster"}
    return site


def policy(site, endpoint="db"):
    return {"volumeId": "cluster", "endpointId": endpoint, "container": "fixture-pg", "mount": "/fixture/data",
            "schemaCreation": {k: "prepare" if k == "semantic" else "migration"
                               for k, r in site["storage"]["databases"].items() if r["endpointId"] == endpoint},
            "tools": {k: {"path": "/fixture/" + k, "sha256": sha(k)} for k in ("docker", "psql")}}


def compile_site(site, host=None):
    host = host or site["endpoints"]["db"]["hostId"]
    net, _ = pg.pki.desired(site, approved(site), host)
    return pg.desired(site, net, host, policy(site))


class Projection(unittest.TestCase):
    def test_v1_v2_v3_host_and_iam(self):
        for site in v3():
            profile(site)
            baseline = deepcopy(site["iam"])
            spec = compile_site(site)
            self.assertEqual(len(spec["databases"]), 5)
            self.assertEqual(spec, compile_site(dict(reversed(list(site.items())))))
            self.assertEqual(site["iam"], baseline)
            self.assertEqual(spec["databases"]["mcp"]["clientHostId"], site["modules"]["mcp"]["hostId"])
            if len(site["hosts"]) == 3:
                with self.assertRaises(ValueError):
                    compile_site(site, "edge")
                self.assertEqual(spec["endpoint"]["hostId"], "store")
                self.assertNotIn("socket", str(spec).lower())

    def test_v4_reject_alias_role_injection_pins_and_wide_access(self):
        for field, value in (("appRole", "migration_mcp"), ("ownerRole", "owner_udp"),
                             ("ownerRole", "pg_monitor"), ("name", "a;select"), ("schema", "public"),
                             ("secretRef", "ref:db/udp"), ("extensions", ["pgcrypto"])):
            site = profile(v2(True))
            site["storage"]["databases"]["mcp"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                compile_site(site)
        for key, version in (("postgresql", "16.2"), ("postgis", "3.3.8"), ("postgresqlImage", "1.0")):
            site = profile(v2(True))
            site["release"]["versions"][key] = version
            with self.assertRaises(ValueError):
                compile_site(site)
        site = profile(v2(True))
        site["endpoints"]["db"]["tlsName"] = "local-mcp"
        with self.assertRaises(ValueError):
            compile_site(site)

    def test_sql_roles_schema_and_mcp(self):
        spec = compile_site(profile(v2(True)))
        sql = pg.role_sql(spec)
        self.assertEqual(sql.count("NOLOGIN"), 15)
        self.assertEqual(sql.count("NOSUPERUSER"), 15)
        for key, row in spec["databases"].items():
            sql = pg.prepare_sql(spec, row)
            self.assertNotIn("DEFAULT PRIVILEGES", sql)
            self.assertNotIn("GRANT ALL", sql)
            self.assertNotIn("TABLE", sql)
            self.assertIn("FROM PUBLIC", sql)
            if key == "semantic":
                self.assertIn('AUTHORIZATION "migration_semantic"', sql)
                self.assertIn('GRANT USAGE ON SCHEMA "ouf_sem" TO "app_semantic"', sql)
            else:
                self.assertNotIn("CREATE SCHEMA", sql)
                self.assertIn(f'GRANT CREATE ON DATABASE "{row["name"]}" TO "{row["migrationRole"]}"', sql)
            for ext in row["extensions"]:
                self.assertIn(f'CREATE EXTENSION "{ext}"', sql)
        canary = secrets.token_hex(24)
        login = pg.login_sql(spec, lambda *args: canary.encode())
        self.assertNotIn(canary, login)
        self.assertEqual(login.count("SCRAM-SHA-256$"), 10)
        self.assertNotIn("owner_", login)
        hba = pg.hba(spec)
        self.assertTrue(all("hostssl" in line and "scram-sha-256" in line for line in hba[1:]))
        self.assertNotIn("postgres", str(hba[1:]))
        self.assertNotIn("migration_mcp", "".join(r for r in hba if "fixture_udp" in r))

    def test_client_no_credential_in_argv_or_env(self):
        spec = compile_site(profile(v2(True)))
        row = spec["databases"]["udp"]
        dsn = pg.connection(spec, row, "appRole", Path("fixture-ca"), Path("fixture-file"))
        self.assertIn("sslmode='verify-full'", dsn)
        self.assertIn("channel_binding='require'", dsn)
        with patch.object(subprocess, "run") as call:
            call.return_value.returncode = 1
            call.return_value.stderr = b"PRIVATE_CANARY"
            with self.assertRaisesRegex(ValueError, "^POSTGRES_SQL_UNPROVEN$"):
                pg.run_psql(["fixture", "-d", dsn], "PRIVATE_CANARY")
            self.assertNotIn("PRIVATE_CANARY", str(call.call_args.args))
            self.assertNotIn("PRIVATE_CANARY", str(call.call_args.kwargs["env"]))


class Double:
    """Catalog double. The installer, grants, reviews, evidence and checks are real Python."""
    def __init__(self):
        self.done = []
        self.failure = None
        self.binding = sha("custody")
        self.cid = sha("fixture")
        self.system = "12001"
        self.data = []

    def engine(self, live, done):
        pg.require(list(done) == self.done, pg.DRIFT)
        if not done:
            return {}
        return {"cid": self.cid, "imageId": self.spec["imageId"], "frameSha256": sha("frame")}

    def tls(self):
        pg.require(self.failure != "tls", pg.TLS)

    def mutate(self, action):
        assert action not in self.done
        self.done.append(action)
        if self.failure == action:
            raise OSError("PRIVATE_CANARY")
        if self.failure == "crash:" + action:
            raise KeyboardInterrupt
        if action == "create":
            return self.cid

    def admin(self, db, statement):
        dbs = self.spec["databases"]
        if db == "postgres":
            roles, databases = {}, {}
            for key, row in dbs.items():
                if "roles" in self.done:
                    for field in pg.ROLES:
                        roles[row[field]] = {"safe": self.failure != "superuser", "oid": sha(row[field]),
                                             "login": field in pg.LOGINS and "login" in self.done}
                if "database:" + key in self.done:
                    databases[row["name"]] = {"oid": sha(key), "utf8": True, "open": True,
                                              "owner": "alien" if self.failure == "owner" else row["ownerRole"]}
            return {"systemIdentifier": self.system, "primary": True, "maintenanceClosed": True,
                    "capacity": {"maxConnections": 100, "maxLocksPerTransaction": 64},
                    "available": {} if self.failure == "missing" else {k: [v] for k, v in self.spec["extensions"].items()},
                    "roles": roles, "databases": databases, "version": 160000 if self.failure == "version" else 170004}
        key, = [k for k, r in dbs.items() if db == r["name"]]
        row = dbs[key]
        public = {"owner": "pg_database_owner", "oid": "2200", "access": []}
        raw = {"oid": sha(key), "owner": row["ownerRole"], "schemas": {"public": public},
               "extensions": None, "settings": None}
        if "prepare:" + key in self.done:
            roles = [row["migrationRole"], row["appRole"]]
            raw["access"] = [[r, "CONNECT", False] for r in roles]
            raw["settings"] = {r: ["search_path=" + row["schema"] + ", public"] for r in roles}
            if row["schemaCreation"] == "prepare":
                raw["schemas"][row["schema"]] = {"owner": roles[0], "oid": sha("schema"),
                                                  "access": [[roles[1], "USAGE", False]]}
            else:
                raw["access"].append([roles[0], "CREATE", False])
            if row["extensions"]:
                public["access"] = [[r, "USAGE", False] for r in roles]
                raw["extensions"] = {k: {"version": self.spec["extensions"][k], "schema": "public",
                                         "owner": "postgres", "oid": sha(k)} for k in row["extensions"]}
            if self.failure == "wide":
                raw["access"].append([roles[1], "CREATE", False])
        return raw

    def login(self, row, field, statement):
        prepared = row["schemaCreation"] == "prepare"
        key, = [k for k, r in self.spec["databases"].items() if row == r]
        return {"role": row[field], "session": row[field], "oid": sha(key), "temp": False,
                "tls": self.failure != "client-tls", "publicCreate": False, "extensions": True,
                "create": field == "migrationRole" and not prepared, "schemaUsage": prepared,
                "schemaCreate": field == "migrationRole" and prepared}


def split_site(**kwargs):
    site = profile(v2(True))
    net = site["networks"]["net-3-core"]
    name = "data." + site["site"]["domains"][0]
    site["endpoints"]["data"] = dict(site["endpoints"]["db"], hostId="core", tlsName=name,
                                     internalOrigin=f"postgresql://{name}:15001", listenPort=15001,
                                     listenAddress=str(ip_network(net["cidr"])[50]))
    site["pki"]["certificates"]["data"] = {"hostId": "core", "sans": [name],
                                          "certRef": "ref:cert/data", "keyRef": "ref:key/data"}
    for key in ("udp", "semantic", "mcp"):
        site["storage"]["databases"][key]["endpointId"] = "data"
    net["flows"].append({"fromHostId": "edge", "endpointId": "data", "protocol": "postgresql"})
    site["storage"]["volumes"]["cluster"].update(hostId="core", path="/fixture/core/data/cluster")
    return site


class GovernedFixture(unittest.TestCase):
    site_factory = staticmethod(split_site)

    def setUp(self):
        fixture = self.prior = prior.Governed()
        self.addCleanup(fixture.doCleanups)
        with patch.object(prior.prior, "v2", self.site_factory):
            fixture.setUp()
        self.site = fixture.prior.site
        issuance = json.loads(fixture.mandate.read_bytes())
        issuance["owners"]["data"] = [1201, 1202]
        fixture.prior.write(fixture.mandate.name, issuance)
        fixture.step("issue")
        installed = fixture.step("install")
        self.f = fixture.f
        self.journal = fixture.journal
        self.mandate = fixture.prior.install_mandate(
            pg.OP, phase="apply", networksReceiptSha256=sha(fixture.network),
            pkiReceiptSha256=sha(installed), **policy(self.site, "data"))
        self.db = Double()
        original = self.f.inst.exec

        def execute(source, namespace):
            original(source, namespace)
            if namespace["__name__"] == "a2_site_postgres":
                def local(journal, spec, *args):
                    self.db.spec = spec
                    return self.db
                namespace["Local"] = local

        self.enterContext(patch.object(self.f.inst, "exec", execute))

    def cli(self, plan=None, resume=None):
        return self.prior.prior.cli(plan, pg.OP, resume=resume)

    def approve(self, plan):
        return self.f.approve(plan, contract=pg.REVIEW_CONTRACT, jobId=100 + plan["attempt"])

    def step(self, resume=None):
        plan = self.cli(resume=resume)
        self.approve(plan)
        return self.cli(plan, resume)

class DatabaseIds(GovernedFixture):
    @staticmethod
    def site_factory(**kwargs):
        site = split_site(**kwargs)
        dbs = site["storage"]["databases"]
        for module, key in (("mcp", "login"), ("udp", "prelogin")):
            dbs[key] = dbs.pop(module)
            site["modules"][module]["databaseId"] = key
        return site

    def test_only_login_completes_setup_in_apply_and_replay(self):
        self.cli()
        sequence = pg.actions(self.db.spec)
        for action in sequence:
            if action in ("database:prelogin", "prepare:prelogin", "login"):
                plan = self.cli()
                self.approve(plan)
                self.db.failure = "crash:" + action
                with self.assertRaises(KeyboardInterrupt):
                    self.cli(plan)
                result = self.step(plan["planSha256"])
                self.assertEqual(result["action"], "reconcile:" + action)
            else:
                result = self.step()
                self.assertEqual(result["action"], action)
            if action != "login":
                self.assertEqual(result["status"], "ISOLATED")
                self.assertEqual(result["probes"], [])
                self.assertNotIn("readbacks", result)
        self.assertEqual(result["status"], "READY")
        self.assertEqual(set(result["readbacks"]), {"login", "prelogin", "semantic"})
        self.assertEqual(len(result["probes"]), 6)
        self.assertEqual(self.cli()["status"], "UNCHANGED")
        self.assertEqual(self.db.done, sequence)


class Governed(GovernedFixture):
    def test_pet_semantic_139_udp_035_prerequisites_and_restart_double(self):
        self.cli()
        last = None
        for action in pg.actions(self.db.spec):
            result = self.step()
            self.assertEqual(result["action"], action)
            if last:
                self.assertEqual(result["previousReceiptSha256"], sha(last))
            last = result
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["migrations"], [])
        self.assertEqual(len(result["probes"]), 6)
        self.assertNotIn("secretRef", str(result))
        self.assertNotIn("socket", str(result))
        dbs = result["resources"]["catalog"]["databases"]
        self.assertEqual(dbs["mcp"]["clientHostId"], "edge")
        proof = result["readbacks"]["mcp"]
        self.assertEqual(proof["native"], {"hostId": "core", "kind": "database", "resourceId": "mcp"})
        self.prior.prior.write("a2-proof-" + sha(proof), proof)
        pg.promotion.verify_readback(self.journal, "database-check", proof["native"],
                                     dict(proof, receiptSha256=sha(proof)))
        self.assertTrue(dbs["mcp"]["migrationCreatesSchema"])
        self.assertFalse(dbs["mcp"]["schemaPresent"])
        self.assertEqual(dbs["semantic"]["schemaOwner"], "migration_semantic")
        self.assertEqual(set(dbs["semantic"]["extensions"]), {"pgcrypto", "pg_trgm"})
        self.assertEqual(set(dbs["udp"]["extensions"]), {"pgcrypto", "postgis"})
        self.db.data.append("preserved")
        saved = self.f.snapshot()
        self.db = deepcopy(self.db)
        for request in (None, result):
            again = self.cli(request)
            self.assertEqual(again["status"], "UNCHANGED")
            self.assertEqual(again["previousReceiptSha256"], sha(result))
        self.assertEqual(self.f.snapshot(), saved)
        self.assertEqual(self.db.data, ["preserved"])
        count = len(self.db.done)
        for fault in ("tls", "client-tls", "missing", "version", "owner", "wide", "superuser"):
            self.db.failure = fault
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.cli()
            self.assertEqual(len(self.db.done), count)
        self.db.failure = None
        self.db.system = "3456"
        with self.assertRaises(ValueError):
            self.cli()

    def test_drift_under_lock_and_review(self):
        plan = self.cli()
        self.assertEqual(self.cli(), plan)
        with self.assertRaisesRegex(ValueError, pg.REVIEW):
            self.cli(plan)
        self.approve(plan)

        @contextmanager
        def drift(**kwargs):
            self.assertTrue(kwargs["nonblocking"])
            self.db.binding = sha("another")
            yield

        self.f.lock.side_effect = drift
        with self.assertRaisesRegex(ValueError, pg.DRIFT):
            self.cli(plan)
        self.assertFalse(self.db.done)

    def test_uncertain_and_new_review_without_duplicate(self):
        self.db.failure = "create"
        original = self.cli()
        self.approve(original)
        with self.assertRaisesRegex(ValueError, pg.RECONCILE):
            self.cli(original)
        result = json.loads(pg.path_for(self.journal, 1, "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertNotIn("PRIVATE_CANARY", str(result))
        with self.assertRaises(ValueError):
            self.cli()
        resume = original["planSha256"]
        plan = self.cli(resume=resume)
        self.assertEqual(plan["action"], "reconcile:create")
        with self.assertRaisesRegex(ValueError, pg.REVIEW):
            self.cli(plan, resume)
        result = self.step(resume)
        self.assertEqual(result["status"], "ISOLATED")
        self.assertEqual(self.db.done, ["create"])
        self.assertEqual(self.step()["action"], "start")

    def test_wrong_returned_identity_cannot_be_adopted(self):
        plan = self.cli()
        self.approve(plan)
        real = self.db.mutate

        def mismatch(action):
            real(action)
            return sha("other")

        with patch.object(self.db, "mutate", mismatch), self.assertRaisesRegex(ValueError, pg.RECONCILE):
            self.cli(plan)
        with self.assertRaisesRegex(ValueError, pg.RECONCILE):
            self.cli(resume=plan["planSha256"])
        self.assertEqual(self.db.done, ["create"])

    def test_unavailable_extension_and_revoked_prerequisite_before_ddl(self):
        self.step()
        self.step()
        plan = self.cli()
        self.approve(plan)
        for failure in ("version", "missing", "tls"):
            self.db.failure = failure
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                self.cli(plan)
        self.db.failure = None
        record = json.loads(self.mandate.read_bytes())
        self.prior.prior.write(self.mandate.name, dict(record, pkiReceiptSha256=sha("foreign")))
        with self.assertRaisesRegex(ValueError, pg.CUSTODY):
            self.cli(plan)
        self.assertEqual(self.db.done, ["create", "start"])

    def test_revocation_in_last_tls_probe_prevents_ddl(self):
        self.step()
        self.step()
        plan = self.cli()
        self.approve(plan)
        intent = pg.path_for(self.journal, plan["attempt"], "intent")
        policy = json.loads(self.mandate.read_bytes())

        def revoke():
            if intent.exists():
                self.prior.prior.write(self.mandate.name, dict(policy, decision="REVOKED"))

        with patch.object(self.db, "tls", revoke), self.assertRaisesRegex(ValueError, pg.RECONCILE):
            self.cli(plan)
        self.assertEqual(self.db.done, ["create", "start"])
        result = json.loads(pg.path_for(self.journal, plan["attempt"], "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertEqual(result["resources"], plan["before"])
        self.assertEqual(result["probes"], [])

    def test_revocation_during_readback_preserves_observed_roles(self):
        self.step()
        self.step()
        plan = self.cli()
        self.approve(plan)
        policy = json.loads(self.mandate.read_bytes())

        def revoke():
            if "roles" in self.db.done:
                self.prior.prior.write(self.mandate.name, dict(policy, decision="REVOKED"))

        with patch.object(self.db, "tls", revoke), self.assertRaisesRegex(ValueError, pg.RECONCILE):
            self.cli(plan)
        result = json.loads(pg.path_for(self.journal, plan["attempt"], "result").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertEqual(len(result["resources"]["catalog"]["roles"]), 9)
        self.assertEqual(result["readbackSha256"], sha(result["resources"]))
        self.prior.prior.write(self.mandate.name, policy)
        self.assertEqual(self.step(plan["planSha256"])["action"], "reconcile:roles")
        self.assertEqual(self.db.done, ["create", "start", "roles"])

    def test_kill_after_roles_and_tampered_seal(self):
        self.step()
        self.step()
        self.db.failure = "crash:roles"
        plan = self.cli()
        self.approve(plan)
        with self.assertRaises(KeyboardInterrupt):
            self.cli(plan)
        with self.assertRaises(ValueError):
            self.cli()
        self.assertEqual(self.step(plan["planSha256"])["action"], "reconcile:roles")
        self.assertEqual(self.db.done, ["create", "start", "roles"])
        pg.seal_path(self.f.inst.ROOT, 4).write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.cli()


NATIVE_TOOLS = ("initdb", "pg_ctl", "postgres", "psql", "openssl")


@unittest.skipUnless(os.name == "posix" and all(shutil.which(n) for n in NATIVE_TOOLS),
                     "requires isolated POSIX PostgreSQL 17 server, psql and OpenSSL")
class Native(unittest.TestCase):
    """Never use an external DSN, local service or inherited libpq settings."""

    def admin(self, db, statement, *, write=False):
        return pg.run_psql([self.psql, "-h", str(self.tmp), "-p", str(self.port),
                            "-U", "postgres", "-d", db], statement, write=write)

    def password(self, row, field):
        return self.passwords[row[field]]

    def login(self, row, field, statement):
        conn = pg.connection(self.spec, row, field, self.ca, pg.passfile(self.tmp, row, field))
        return pg.run_psql([self.psql, "-d", conn], statement)

    def command(self, name, *args):
        return subprocess.run([shutil.which(name), *args], env={"PATH": os.environ["PATH"], "LC_ALL": "C",
                              "HOME": str(self.tmp)}, cwd=self.tmp, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60, check=True).stdout

    def control(self, action):
        self.command("pg_ctl", "-D", self.data, "-l", self.tmp / "server.log", "-w", action)

    def setUp(self):
        import pwd
        if os.geteuid() == 0:
            self.skipTest("initdb needs an unprivileged user")
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.psql = shutil.which("psql")
        if b" 17." not in self.command("postgres", "--version"):
            self.skipTest("PostgreSQL 17 required")
        self.data, self.ca = self.tmp / "data", self.tmp / "server.pem"
        self.loop = str(IPv4Address(bytes((127, 0, 0, 1))))
        with socket.socket() as sock:
            sock.bind((self.loop, 0))
            self.port = sock.getsockname()[1]
        self.spec = compile_site(profile(v2(True)))
        self.spec["endpoint"].update(listenAddress=self.loop, listenPort=self.port)
        self.spec["gateway"] = self.loop
        for row in self.spec["databases"].values():
            row["addresses"] = [self.loop]
        self.command("initdb", "-D", self.data, "-U", "postgres", "--auth-local=peer",
                     "--auth-host=scram-sha-256", "--encoding=UTF8", "--locale=C")
        key = self.tmp / "server.key"
        dns = self.spec["endpoint"]["tlsName"]
        self.command("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                     "-keyout", key, "-out", self.ca, "-subj", "/CN=fixture", "-addext",
                     "subjectAltName=DNS:" + dns)
        key.chmod(0o600)
        lines = pg.hba(self.spec)
        lines[0] += " map=fixture"
        (self.data / "pg_hba.conf").write_text("\n".join(lines) + "\n")
        (self.data / "pg_ident.conf").write_text(f"fixture {pwd.getpwuid(os.geteuid()).pw_name} postgres\n")
        with (self.data / "postgresql.conf").open("a") as out:
            out.write(f"\nlisten_addresses='{self.loop}'\nport={self.port}\nunix_socket_directories='{self.tmp}'\n"
                      f"ssl=on\nssl_cert_file='{self.ca}'\nssl_key_file='{key}'\n")
        self.control("start")
        self.addCleanup(self.control, "stop")
        cluster = self.admin("postgres", pg.CLUSTER)
        self.spec["version"] = "17." + str(cluster["version"] - 170000)
        installed = self.admin("postgres", "SELECT json_object_agg(name,default_version) FROM "
                               "pg_available_extensions WHERE name IN ('postgis','pgcrypto','pg_trgm');") or {}
        if set(installed) != set(self.spec["extensions"]):
            self.skipTest("PostGIS, pgcrypto and pg_trgm required in the isolated distribution")
        self.assertGreaterEqual(tuple(map(int, installed["postgis"].split("."))), (3, 4))
        self.spec["extensions"] = installed
        self.passwords = {}
        for row in self.spec["databases"].values():
            for field in pg.LOGINS:
                pwd_bytes = self.passwords[row[field]] = secrets.token_hex(24).encode()
                path = pg.passfile(self.tmp, row, field)
                path.write_bytes(f"{dns}:{self.port}:{row['name']}:{row[field]}:".encode() + pwd_bytes + b"\n")
                path.chmod(0o600)

    def test_pet_semantic_139_udp_035_native_sql_tls_restart(self):
        done = []
        pg.sql_facts(self.spec, self, done)
        for action in pg.actions(self.spec)[2:]:
            pg.effect_sql(self.spec, action, self)
            done.append(action)
            facts, probes = pg.sql_facts(self.spec, self, done)
        self.assertEqual(len(probes), 10)
        dbs = self.spec["databases"]
        for key, row in dbs.items():
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.login(row, "appRole", "CREATE SCHEMA forbidden; SELECT to_json(1);")
                with self.assertRaises(ValueError):
                    self.login(row, "appRole", "CREATE TABLE public.forbidden(n int); SELECT to_json(1);")
                if row["schemaCreation"] == "migration":
                    self.login(row, "migrationRole", f'BEGIN; CREATE SCHEMA "{row["schema"]}"; '
                               'SELECT to_json(1); ROLLBACK;')
                foreign = dbs["mcp" if key != "mcp" else "udp"]["name"]
                for field in pg.LOGINS:
                    self.assertFalse(self.login(row, field,
                                     f"SELECT to_json(has_database_privilege('{foreign}','CONNECT'));"))
                    denied = dict(row, name=foreign)
                    path = pg.passfile(self.tmp, row, field)
                    old = path.read_bytes()
                    try:
                        path.write_bytes(old.replace(row["name"].encode(), foreign.encode(), 1))
                        with self.assertRaises(ValueError):
                            self.login(denied, field, "SELECT to_json(1);")
                    finally:
                        path.write_bytes(old)
        row = dbs["semantic"]
        self.login(row, "migrationRole",
                   f'CREATE TABLE ouf_sem.fixture(n int); INSERT INTO ouf_sem.fixture VALUES (7); '
                   f'GRANT SELECT ON ouf_sem.fixture TO "{row["appRole"]}"; SELECT to_json(1);')
        with self.assertRaises(ValueError):
            self.login(row, "appRole", "CREATE TABLE ouf_sem.forbidden(n int); SELECT to_json(1);")
        self.control("restart")
        self.assertEqual(self.login(row, "appRole", "SELECT to_json(n) FROM ouf_sem.fixture;"), 7)
        self.assertEqual(pg.sql_facts(self.spec, self, done)[0], facts)


class Engine(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        self.spec = spec = compile_site(profile(v2(True)))
        self.cid = cid = sha("container")
        net, addr, nid = spec["network"], spec["endpoint"]["listenAddress"], sha("net")
        self.request = req = pg.frame(spec, Path("fixture"), nid)
        mounts = [{"Type": m["Type"], "Destination": m["Target"], "RW": not m.get("ReadOnly"),
                   "Name" if m["Type"] == "volume" else "Source": m["Source"]}
                  for m in req["HostConfig"]["Mounts"]]
        self.endpoint = endpoint = {"NetworkID": nid, "IPAddress": addr, "IPPrefixLen": 24,
                                    "IPAMConfig": {"IPv4Address": addr}, "EndpointID": sha("endpoint"),
                                    "Aliases": [], "DNSNames": [spec["container"], cid[:12]]}
        doc = {"name": spec["container"], "id": cid, "running": True, "mounts": mounts,
               "networks": {net: endpoint}}
        member = {"Name": spec["container"], "IPv4Address": addr + "/24", "EndpointID": sha("endpoint")}
        self.live = {"containers": [doc], "networks": {net: {"Id": nid, "Containers": {cid: member},
                     "IPAM": {"Config": [{"Subnet": str(ip_network(addr + "/24", strict=False))}]}}}}
        self.native = {"Id": cid, "Name": "/" + spec["container"], "Image": spec["imageId"],
                       "HostConfig": dict(req["HostConfig"], Privileged=False, CapAdd=None),
                       "Config": {k: req[k] for k in ("Image", "Cmd", "Entrypoint", "User")},
                       "State": {"Status": "running"}, "Mounts": mounts,
                       "NetworkSettings": {"Networks": doc["networks"]}}
        self.adapter = SimpleNamespace(engine=SimpleNamespace(inspect=lambda cid: self.native))

    def observe(self):
        return pg.engine_facts(self.adapter, deepcopy(self.live), self.spec, self.request, True)

    def test_docker_list_order_does_not_change_frame(self):
        initial = self.observe()
        self.native = deepcopy(self.native)
        for records in (self.native["Mounts"], self.live["containers"][0]["mounts"],
                        self.native["HostConfig"]["Mounts"],
                        self.native["NetworkSettings"]["Networks"][self.spec["network"]]["DNSNames"]):
            records.reverse()
            self.assertEqual(self.observe(), initial)
        self.native["Mounts"][0]["RW"] = True
        with self.assertRaisesRegex(ValueError, pg.DRIFT):
            self.observe()

    def test_virtual_mac_is_not_an_identity(self):
        self.assertNotIn("MacAddress", str(self.request))
        initial = self.observe()
        self.endpoint["MacAddress"] = "synthetic"
        self.native["Config"]["MacAddress"] = "legacy"
        self.assertEqual(self.observe(), initial)

    def test_writable_key_foreign_volume_privileges_and_address(self):
        for record, field, value in ((self.native["Mounts"][1], "RW", True),
                                     (self.native["Mounts"][0], "Name", "other"),
                                     (self.native["HostConfig"], "Privileged", True),
                                     (self.endpoint, "IPAddress", self.spec["gateway"]),
                                     (self.endpoint, "Aliases", ["other"])):
            with self.subTest(field=field), patch.dict(record, {field: value}), self.assertRaises(ValueError):
                self.observe()
