"""Solo doppi in memoria. Nessuna credenziale, richiesta o motore."""
import base64
from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from tools.collaudo import checks, main, readers
from tools.collaudo.report import BAD, OK, UNKNOWN, Report, display
from tools.module_release.contract import digest
from tools.site_profile import access
from tools.storage.generation import policy


class ApplicationReadback(unittest.TestCase):
    def test_owner_recovery(self):
        # RowCsvExecution.java:296,882-885,898-904, LotPromotion.java:197-215,250-255,
        # LotRetry.java:27-41, LotPlace.java:8-11. Exercise the predicates in memory.
        from tools.platform_restart.profile import Held
        import sqlite3
        from contextlib import closing
        from scripts.a5 import campione
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                ATTACH DATABASE ':memory:' AS ouf_onboarding;
                CREATE TABLE ouf_onboarding.csv_execution(practice_id,publication_id,phase,incident,
                   visible_head,facts,proofs,lease_until);
                CREATE TABLE ouf_onboarding.row_mapping_bundle(publication_id);
                INSERT INTO ouf_onboarding.csv_execution VALUES ('p','b','INSTALLING','BUDGET',NULL,'{}','{}',NULL);
                ATTACH DATABASE ':memory:' AS ouf_udp;
                CREATE TABLE ouf_udp.lot_candidate(id,bundle_ref,partition_id,receipt,outcome,state,reason,lot,refused_hash);
                INSERT INTO ouf_udp.lot_candidate VALUES ('c','b','p',NULL,NULL,'HELD','EXHAUSTED',
                    '{"lotId":"p","sequenceNo":1}',NULL);
                CREATE TABLE ouf_udp.lot_generation(candidate_id,seq,visible_hash);
                CREATE TABLE ouf_udp.lot_profile(bundle_ref,tenant_id,source_id,enabled,revoked);
                INSERT INTO ouf_udp.lot_profile VALUES ('b','city','s',true,false);
                CREATE TABLE ouf_udp.lot_conflict(candidate_id);
                CREATE TABLE ouf_udp.lot_control(kind,tenant_id,source_id,bundle_ref);
                CREATE TABLE ouf_udp.lot_authority_event(denied,tenant_id,source_id,bundle_ref);
                CREATE TABLE ouf_udp.lot_authority_fault(cause,tenant_id,source_id,bundle_ref);
                CREATE TABLE ouf_udp.lot_stream_fault(tenant_id,source_id);
                CREATE TABLE ouf_udp.lot_human_approval(decision_ref,handoff_id);
                CREATE TABLE ouf_udp.governance_audit(audit_id,action,outcome);
                CREATE TABLE ouf_udp.lot_delivery(candidate_id,handoff_id);
            """)
            def verify(module, expected):
                sql = campione.PRACTICE if module == "onboarding" else campione.PROMOTED
                sql = (sql.replace("::text","").replace("::bigint","").replace("::jsonb","")
                       .replace("facts#>>'{scope,bundleRef}'","NULL")
                       .replace("json_build_", "json_").replace("clock_timestamp()", "CURRENT_TIMESTAMP"))
                row, = db.execute(sql, {"sample":"p"}).fetchone()
                item = json.loads(row)
                if "resume" in item:  # SQLite represents SQL booleans as integers.
                    item["resume"] = bool(item["resume"])
                with self.assertRaises(expected):
                    campione.witness(module, item)
            for reason in ("BUDGET", "INTERVENTION", "VETO", "EXPIRED"):
                db.execute("UPDATE ouf_onboarding.csv_execution SET incident=?", (reason,))
                verify("onboarding", TimeoutError)
            # A lease defers maintain() until expiry, without changing the technical incident.
            db.execute("UPDATE ouf_onboarding.csv_execution SET lease_until='2099-12-31'")
            verify("onboarding", TimeoutError)
            db.execute("UPDATE ouf_onboarding.csv_execution SET proofs=NULL")
            verify("onboarding", Held)
            db.execute("INSERT INTO ouf_onboarding.row_mapping_bundle VALUES ('b')")
            for reason in ("VETO", "VETO_CONFIRMED", "REVOKED", "CONSENT_EXPIRED"):
                db.execute("UPDATE ouf_onboarding.csv_execution SET incident=?", (reason,))
                verify("onboarding", Held)
            verify("udp", TimeoutError)
            for sql in ("UPDATE ouf_udp.lot_profile SET revoked=true",
                        "UPDATE ouf_udp.lot_candidate SET refused_hash='refused'",
                        "UPDATE ouf_udp.lot_candidate SET reason='UDP_LOT_DATA_REJECTED'",
                        "INSERT INTO ouf_udp.lot_conflict VALUES ('c')",
                        """INSERT INTO ouf_udp.lot_candidate VALUES ('d','b','p',NULL,NULL,'WAITING',NULL,
                           '{"lotId":"q","sequenceNo":1}',NULL)"""):
                db.execute("SAVEPOINT change")
                db.execute(sql)
                verify("udp", Held)
                db.execute("ROLLBACK TO change")
            db.execute("INSERT INTO ouf_udp.lot_human_approval VALUES ('d','h')")
            db.execute("INSERT INTO ouf_udp.lot_delivery VALUES ('c','h')")
            db.execute("INSERT INTO ouf_udp.governance_audit VALUES ('d','TERMINAL_DISCARD','APPROVED')")
            verify("udp", Held)

    def test_wait_and_refusal(self):
        # RowCsvFlow.java:8-16 e V47__deferred_visibility.sql:33-49.
        from tools.collaudo.report import Drift
        practice = "00000000-0000-4000-8000-000000000001"
        batch = dict(receipts=dict.fromkeys(("onboarding","udp"),dict(databaseOid=42)))
        visible = [practice,"hash","bundle","1"]
        promoted = ["hash","bundle","1","sha256:"+"a"*64]
        src = Mock(batch=batch)
        for rows, error in (([[{"state":"PROMOTING"}]], TimeoutError),
                            ([[{"state":"BLOCKED"}]], Drift),
                            ([[visible],[{"state":"READY"}]], TimeoutError),
                            ([[visible],[{"state":"HELD"}]], Drift),
                            ([[visible],[{"state":"INVALID"}]], Drift)):
            src.sql.side_effect = rows
            with self.subTest(rows=rows), self.assertRaises(error):
                readers.Installed.application(src, practice)
        src.sql.side_effect = [[visible],[promoted],[visible]]
        self.assertEqual(readers.Installed.application(src, practice)["visibleHash"], promoted[3])


class Site:
    bench = False

    def __init__(self):
        a = dict(privateHost="private.test", privatePort=1, exchangeHost="exchange.test",
                 m8Host="state.test", m8Port=2, certificates={"test": {}})
        a["eligibleFrom"] = "2020-01-01T00:00:00Z"
        roles = dict(amministratore="one", guest="two")
        self.site = dict(access=a, authorization=dict(roles=roles), tenant="A", audience="app",
                         iamHost="id.test", iamPort=443, domain="example.test", gatewayPort=443, realm="site")
        issuer = access.origins(self.site)["issuer"]
        self.batch = dict(modules={"m": dict(migration={})}, inventories={"m": dict(final={})},
                          receipts={"m": dict(system="S", roleOid=1, databaseOid=2, planSha256="P")})
        grant = dict(grantId="g", tenantId="A", capabilityId="read", validFrom="2020-01-01T00:00:00Z",
                     validUntil="UNTIL_REVOKED", constraints=dict(externalRoleRef="one"))
        caps = [dict(capabilityId=k) for k in ("read", "write")]
        registrations = [dict(ownerRef="m", descriptor=c) for c in caps]
        released = [dict(ownerRef="m", descriptor=dict(capabilityId="off"))]
        bundle = dict(bundleId="b", version=1, publishedAt=a["eligibleFrom"], capabilities=caps, grants=[grant])
        catalogue = dict(assignments=[dict(validFrom=grant["validFrom"], validUntil=grant["validUntil"])], roles=[])
        card = dict(arguments=dict(entries=[dict(operation="REPLACE_ROLES", roleCatalogue=catalogue)]), members=[])
        plan = dict(tenant="A", issuer=issuer, audience="app", bundle=bundle, roles=roles,
                    target={}, registrations=registrations, released=released, proposals=[card])
        self.snapshot = copy.deepcopy(dict(policy=dict(bundle, version=2), closed=True, registered=registrations+released,
            bindings=[dict(tenant="A", issuer=issuer, role="one", revision=0)],
            catalogues=[dict(tenant="A", payload=catalogue)]))
        route = dict(uri="/a", methods=["GET"], plugins=dict(identity={}), upstream=dict(id="one"))
        self.actual = [("a", copy.deepcopy(route))]
        tls = dict(inventory=dict(docker={"test": {}}), rows={"test": dict(adapter="internal",
                   usage=["server"], files=[dict(path="tls", uid=1, mode="0600")])})
        storage = dict(root="base", configDir="dir", identities={"m": "module"}, prefixes={"m": "x/"},
                       renewal=dict(server=dict(uid=1), clients={"m": dict(credentialFiles=[], bucket="bucket", knownKey="marker")}))
        self.iam = dict(identities=[dict(name="module", policyNames=["module"], credentials=[{}])],
            policies=[dict(name="module", content=json.dumps(policy(dict(label="m", bucket="bucket", knownKey="marker"), "x/")))])
        self.docs = {"authorization.json": plan, "tls.json": tls, "storage.json": storage,
                     "gateway.json": dict(resources=[dict(kind="routes", id="a", body=route)]),
                     "tokens-m.json": dict(issuer=issuer, tenant="A", audience="app", directory="test",
                                           gid=1, files={"base": "scope"}),
                     "m8-init.json": dict(root="example", profileSha256=digest({})), "m8.json": {}}
        self.files = self.docs.keys()
        self.acl = dict(ownerOnly=True, readerOff=True, tables=4, views=1, schemas=1, functions=1, sequences=0, defaults=0)
        self.leaf = "same"

    def document(self, name):
        return self.docs[name]

    def database(self, module):
        return dict(system="S", roleOid="1", databaseOid="2", marker="module-bootstrap/P",
                    exclusive=True, extensions={}), self.acl

    def schema_matches(self, module):
        return True

    def policy(self):
        return self.snapshot

    def routes(self, bundle):
        return self.actual

    def storage(self, cfg):
        return self.iam

    def tls_table(self):
        return self.document("tls.json")

    def certificate(self, row):
        return "same"

    def served(self, table, role):
        return self.leaf

    def network(self, table, role):
        return True

    def m8(self, target):
        return {}

    def token(self, profile, member, scope):
        pass

    def discovery(self):
        pass


class Audit(unittest.TestCase):
    def setUp(self):
        self.src = Site()

    def audit(self, mode="leggi", permissions=True):
        with patch("tools.collaudo.checks.clock_margin"), \
             patch("tools.collaudo.checks.permissions", return_value=permissions), \
             patch("tools.site_profile.minima.installed", return_value=15):
            return main.run(None, mode, factory=lambda *_: self.src)

    def drift(self, message, **kwargs):
        doc = self.audit(**kwargs)
        self.assertEqual(doc["codice"], 2, doc)
        errors = [r for r in doc["controlli"] if r["esito"] == BAD]
        self.assertIn(message, json.dumps(errors, ensure_ascii=False))
        self.assertNotIn("NEVER_RENDER", json.dumps(doc))

    def test_conformity_and_new_capability(self):
        doc = self.audit()
        self.assertEqual(doc["codice"], 0, doc)
        self.assertEqual(doc["copertura"]["coppie"], 4)
        self.assertEqual(doc["copertura"]["senzaGrant"], 3)
        self.src.snapshot["registered"].append(dict(ownerRef="m", descriptor={"capabilityId":"NEVER_RENDER"}))
        self.drift("capacità mancante o in più")

    def test_same_permission_in_different_zones(self):
        self.src.site["access"]["eligibleFrom"] = "2019-12-31T19:00:00-05:00"
        self.src.snapshot["policy"]["grants"][0]["validFrom"] = "2020-01-01T01:00:00+01:00"
        assignment = self.src.snapshot["catalogues"][0]["payload"]["assignments"][0]
        assignment["validFrom"] = "2020-01-01T02:00:00.000+02:00"
        self.assertEqual(self.audit()["codice"], 0)
        assignment["validFrom"] = "2020-01-01T02:00:00.000000001+02:00"
        self.drift("termine inatteso")

    def test_unwanted_deadline_even_if_plan_matches(self):
        plan = self.src.document("authorization.json")
        for item, active in ((plan["bundle"]["grants"][0], self.src.snapshot["policy"]["grants"][0]),
                             (plan["proposals"][0]["arguments"]["entries"][0]["roleCatalogue"]["assignments"][0],
                              self.src.snapshot["catalogues"][0]["payload"]["assignments"][0])):
            for value in ("2099-01-01T00:00:00Z", None, "", "never"):
                item["validUntil"] = active["validUntil"] = value
                self.drift("termine inatteso")
            del item["validUntil"], active["validUntil"]
            self.drift("termine inatteso")
            item["validUntil"] = active["validUntil"] = "UNTIL_REVOKED"

    def test_permission_revocation_needs_a_live_control(self):
        from tools.collaudo.prove_access import Access, Probe
        for after, control, result in ((403, 200, OK), (200, 200, BAD), (401, 200, UNKNOWN),
                                       (403, 403, UNKNOWN), (None, 200, UNKNOWN)):
            access = Access.__new__(Access)
            access.report = Report("prova")
            access.plan = dict(tenant="A")
            access.users = {"role": "control"}
            access.people = Mock()
            access.people.create.return_value = "test"
            access.people.token.side_effect = lambda name, *_: name
            access.people.document.side_effect = TimeoutError
            access.patience = lambda action, *args: action(*args)
            probe = Probe("MCP", "human", frozenset(), Mock(side_effect=[200, after, control]))
            access.closing(probe, "role")
            access.people.revoke_role.assert_called_once_with("test", "role")
            self.assertEqual([r["esito"] for r in access.report.rows if r["punto"] == "revoca del permesso di prova"],
                             [result])

    def test_grant_not_removed(self):
        grants = self.src.snapshot["policy"]["grants"]
        grants.append(dict(grants[0], grantId="new", constraints=dict(externalRoleRef="two")))
        self.drift("verificare revoca")

    def test_route_extra_missing_duplicate_and_plugin(self):
        self.src.actual.append(("NEVER_RENDER", {}))
        self.drift("rotta in più")
        self.src.actual = [self.src.actual[-1]]
        self.drift("rotta mancante")
        self.src.actual *= 2
        self.drift("duplicato")
        self.src = Site()
        self.src.actual[0][1]["plugins"]["NEVER_RENDER"] = {}
        self.drift("rotta diversa")

    def test_certificate_change_during_read_is_pending(self):
        self.src.leaf = "new"
        installed = iter(("before", "new"))
        self.src.certificate = lambda row: next(installed)
        self.assertEqual(self.audit()["codice"], 75)

    def test_installed_layout_and_site_drift(self):
        for bench in (True, False):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work).resolve()
                base = root/"new" if bench else root
                out = root/"live" if bench else root/"servizi/live"
                out.mkdir(parents=True)
                (base/"inbox").mkdir(parents=True)
                site = dict(self.src.site, root=str(base), modules={"semantic": {}}, dockerSocket="local")
                batch = dict(strategy="D-213", status="CREATED", instanceReceipt=dict(dockerSocket="local"),
                             inventories={"semantic": {"artifact":{}}}, modules={"semantic": {"install":{}}},
                             receipts={"semantic": {}}, authorizationSha256=digest(site["authorization"]),
                             access=dict(inputSha256=digest(site["access"]), files={}))
                (out/"d213.json").write_text(json.dumps(batch))
                path = base/"inbox/sito.json"
                path.write_text(json.dumps(site))
                self.assertEqual(readers.Installed(root, bench).batch, batch)
                site["access"]["privateHost"] = "changed.test"
                path.write_text(json.dumps(site))
                self.assertEqual(main.run(root, "leggi", bench)["codice"], 2)

    def test_database(self):
        self.src.acl["ownerOnly"] = False
        self.drift("grant database")
        self.src.acl["readerOff"] = False
        self.drift("lettore ancora abilitato")
        self.src.schema_matches = lambda _: False
        self.drift("schema o migrazioni")

    def test_certificate(self):
        self.src.leaf = "NEVER_RENDER"
        self.drift("certificato servito diverso")

    def test_audience_check_before_signature(self):
        def encoded(data):
            return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
        def wrong(profile, member, scope):
            parts = [encoded(dict(alg="RS256")), encoded(dict(typ="Bearer", aud="NEVER_RENDER")), "dummy"]
            readers.verify_token(".".join(parts), profile, scope, None, 100)
        self.src.token = wrong
        with patch("subprocess.run", side_effect=AssertionError) as proc:
            self.drift("destinatario diverso")
            proc.assert_not_called()

    def test_storage_and_network(self):
        self.src.iam["identities"][0]["actions"] = ["NEVER_RENDER"]
        self.drift("grant deposito diversi")
        self.src.network = lambda *_: False
        self.drift("rete o pubblicazione")

    def test_file_permissions(self):
        self.drift("permessi diversi", permissions=False)

    def test_wait_never_passes_and_no_exception_leaks(self):
        def pending(*_):
            raise TimeoutError("NEVER_RENDER")
        self.src.served = pending
        doc = self.audit()
        self.assertEqual(doc["codice"], 75)
        self.assertEqual(doc["aree"]["Certificati"][UNKNOWN], 1)
        with redirect_stdout(io.StringIO()) as stream:
            display(doc)
        self.assertNotIn("NEVER_RENDER", stream.getvalue()+json.dumps(doc))
        self.src.acl["ownerOnly"] = False
        self.drift("grant database")

    def test_prova_does_not_certify_an_unobserved_path(self):
        doc = self.audit("prova")
        self.assertEqual(doc["codice"], 3)
        self.assertEqual(doc["aree"]["Percorso umano"][UNKNOWN], 1)
        self.assertEqual(doc["aree"]["Percorso umano"]["provato"], 0)

    def test_installazione_limits_only_application(self):
        with patch.object(main, "prove") as exercise:
            doc = self.audit("installazione")
            self.assertEqual((doc["codice"], doc["incomplete"]), (0, 0))
            exercise.assert_called_once()
            row, = [r for r in doc["controlli"] if r["area"] == "Percorso umano"]
            self.assertTrue(row["limite"])
            self.assertEqual(row["esito"], UNKNOWN)
            self.assertNotIn("lotto", doc["impronte"])
            self.assertEqual(self.audit("prova")["codice"], 3)
            self.src.discovery = Mock(side_effect=TimeoutError)
            self.assertEqual(self.audit("installazione")["codice"], 75)
            self.src.discovery.side_effect = ValueError
            self.assertEqual(self.audit("installazione")["codice"], 3)
            self.src.acl["ownerOnly"] = False
            self.assertEqual(self.audit("installazione")["codice"], 2)

    def test_health_grants_after_bench_configuration(self):
        from tools.collaudo import prove_data
        from tools.site_health import cli
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            site = dict(self.src.site, root=str(root/"new"), dockerSocket="local",
                        modules=dict(semantic=dict(database="db", role="app")))
            peer = dict(dockerSocket="local", system="S", postgresCid="a"*64, planSha256="P")
            rec = dict(site["modules"]["semantic"], status="CREATED", module="semantic", databaseOid=1,
                       roleOid=2, system="S", instanceSha256="P", postgresCid="a"*64)
            batch = dict(strategy="D-213", status="CREATED", instanceReceipt=peer, receipts=dict(semantic=rec),
                         inventories=dict(semantic=dict(artifact={})), modules=dict(semantic=dict(install={})),
                         authorizationSha256=digest(site["authorization"]),
                         access=dict(inputSha256=digest(site["access"]), files={}))
            for file, value in (("live/d213.json",batch), ("new/inbox/sito.json",site)):
                (root/file).parent.mkdir(parents=True)
                (root/file).write_text(json.dumps(value))
            config = root/"salute.json"
            with patch.object(cli, "CONFIG", config), patch.object(readers.instance, "local", return_value=[]), \
                    patch("subprocess.run", return_value=Mock(returncode=0, stdout=b"{}")) as run:
                def query(src, sql):
                    src.sql("semantic", sql)
                    return run.call_args.kwargs["input"].decode()
                self.assertEqual(query(readers.Installed(root, True), readers.ACL), readers.ACL)
                self.assertIn("reader="+readers.reader_name("semantic",rec),run.call_args.args[0])
                config.write_text(json.dumps(dict(root=site["root"],
                    batchSha256=readers.d213.sha((root/"live/d213.json").read_bytes()))))
                src = readers.Installed(root, True)
                for sql in (readers.ACL, readers.postgres.GENERATION_SQL, prove_data.GRANTS):
                    actual = query(src, sql)
                    self.assertIn(digest(["ouf_salute_semantic", rec]), actual)
                    self.assertIn("rolname='ouf_salute_semantic'", actual)
                    self.assertIn("IS NOT DISTINCT FROM", actual)
                    self.assertIn("NOT rolsuper", actual)
                    self.assertNotIn(digest(["ouf_salute_semantic", dict(rec,roleOid=3)]), actual)
                    if sql != prove_data.GRANTS:
                        self.assertIn("privilege_type='CONNECT' AND NOT is_grantable", actual)
                with patch.object(src, "sql", return_value=False), self.assertRaises(readers.Drift):
                    src.schema_matches("semantic")
                config.write_text(json.dumps(dict(root=site["root"], batchSha256="other")))
                with self.assertRaises(readers.Drift):
                    readers.Installed(root, True)

    def test_human_receipt(self):
        report = Report("percorso")
        lot = ("NEVER_RENDER", "publication", "lot", 1, "sha256:"+"a"*64, 3)
        checks.human(report, lot)
        self.assertEqual(report.result()["codice"], 0)
        self.assertNotIn("NEVER_RENDER", json.dumps(report.result()))
        checks.human(report, lot[:-1]+(0,))
        self.assertEqual(report.result()["codice"], 2)

    def test_iam_projection(self):
        report = Report("IAM")
        plan = self.src.document("authorization.json")
        observed = dict(issuer=plan["issuer"], roles=list(plan["roles"].values()), bootstrap=False)
        checks.iam(plan, observed, report)
        self.assertEqual(report.result()["codice"], 0)
        checks.iam(plan, dict(observed, bootstrap=True), report)
        self.assertEqual(report.result()["codice"], 2)
        self.assertIn("scope di avvio", report.rows[-2]["motivo"])

    def test_discovery_transient_and_mismatch(self):
        actual = readers.Installed.__new__(readers.Installed)
        actual.site = self.src.site
        actual.site["access"]["certificates"] = dict.fromkeys(("iam", "public"), {"chain":"fake"})
        self.src.discovery = actual.discovery
        with patch("ssl.create_default_context"), patch("http.client.HTTPSConnection") as https:
            response = https.return_value.getresponse.return_value
            response.status = 503
            doc = self.audit("prova")
            self.assertTrue(any("temporaneamente" in r["motivo"] for r in doc["controlli"]))
            response.status = 200
            response.read.return_value = b'{"issuer":"NEVER_RENDER"}'
            self.drift("metadati diversi", mode="prova")

    def test_read_only_sql_and_schema(self):
        actual = readers.Installed.__new__(readers.Installed)
        actual.batch = self.src.batch
        actual.bench = False
        actual.site = dict(modules={"m": dict(database="db", role="user")})
        actual.batch["instanceReceipt"] = dict(system="S", postgresCid="a"*64, planSha256="P")
        actual.batch["receipts"]["m"].update(database="db", role="user", status="CREATED", module="m",
                                              instanceSha256="P", postgresCid="a"*64)
        actual.batch["modules"]["m"]["migration"] = dict(flyway=dict(schema="schema"))
        history = [dict(success=True, type="SQL", version="1", checksum=123)]
        actual.batch["inventories"]["m"]["history"] = history
        with patch.object(readers.instance, "local", return_value=["fake"]), patch("subprocess.run") as proc:
            proc.return_value.returncode = 0
            proc.return_value.stderr = b""
            proc.return_value.stdout = json.dumps(dict(databaseOid="2", history=history)).encode()
            self.assertTrue(actual.schema_matches("m"))
            history[0]["checksum"] += 1
            self.assertFalse(actual.schema_matches("m"))
            for statement in (readers.ACTIVE, readers.ACL, readers.postgres.GENERATION_SQL, readers.flyway.SQL):
                actual.sql("m", statement)
                sql = proc.call_args.kwargs["input"].decode()
                self.assertIn("READ ONLY", sql.split(";")[0])
                self.assertTrue(sql.strip().endswith("ROLLBACK;"))

    def test_cli_missing_installation_and_pin_mismatch(self):
        with tempfile.TemporaryDirectory() as work:
            with redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(main.main(["leggi", work, "--json"]), 3)
            self.assertEqual(json.loads(stream.getvalue())["codice"], 3)
            src = readers.Installed.__new__(readers.Installed)
            src.out = Path(work).resolve()
            src.files = {"gateway.json": "0"*64}
            (src.out/"gateway.json").write_text("{}")
            self.src.document = src.document
            self.drift("impronta diversa")
