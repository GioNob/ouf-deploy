"""M5 quota contract, journal and optional PostgreSQL integration."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools/privileged_executor"), str(ROOT / "tools")]

import mandate
import source_api_quota as quota
import store


PIN = "31a0e4806ac808fd2916f5e124e36e8cb5ec83f9fe1fcbc01e8f308a9f4a9275"


def fixture_facts(*, installed=False):
    return {
        "identity": {"databaseOid": 1, "adminOid": 2, "ownerOid": 3, "adapterOid": 4},
        "roles": dict.fromkeys((*quota.ROLE_CHECKS, "ownerCreate"), True),
        "schema": {"schemaOid": 5, "tableOid": 6, "functionOid": 7, "indexOid": 8,
                   "definitionSha256": quota.definition_hash(quota.script_body(quota.SCRIPT.read_bytes())),
                   "checks": dict.fromkeys(quota.CHECKS, True)} if installed else None,
    }


class Fixture(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.state = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(store, "trusted", side_effect=lambda path, **kw: path))
        stack.enter_context(patch.object(quota, "trusted", side_effect=lambda path, **kw: path))
        if os.name == "nt":
            stack.enter_context(patch.object(store, "sync_dir"))
        self.profile = {"postgresCid": "c" * 64, "socket": "/fixture/pgsocket", "adminUser": "test_admin",
                        "database": "test_database", "ownerRole": "test_owner", "adapterRole": "test_adapter"}
        self.cfg = {"sourceApiQuota": self.profile, "socket": "/fixture/docker.sock",
                    "commit": "a" * 40, "branch": "main", "runner": "fixture",
                    "repositoryId": 10, "environmentId": 11, "reviewerIds": [12],
                    "environment": "ouf-vps-privileged"}

    def request(self, run, stamp=None):
        req = {"operation": "source-api-quota", "run": str(run), "commit": self.cfg["commit"],
               "attempt": "1", "phase": "apply" if stamp else "plan"}
        return {**req, "digest": stamp or mandate.intent(req)}

    def plan(self, run):
        req = self.request(run)
        store.begin_plan(self.state / req["run"])
        return quota.execute(self.cfg, self.state, req, "plan review")

    def apply(self, run, plan):
        return quota.execute(self.cfg, self.state, self.request(run, plan["digest"]), "apply review")


class SourceApiQuota(Fixture):
    def setUp(self):
        super().setUp()
        self.facts = fixture_facts()
        self.transactions = []
        self.install_outcome = "CREATE"

        def psql(args, *, input, stdout, stderr, timeout):
            self.assertEqual(args[:6], ["/usr/bin/docker", "--host", "unix://" + self.cfg["socket"],
                                       "exec", "-i", self.profile["postgresCid"]])
            self.assertIn("ON_ERROR_STOP=1", args)
            self.assertIn("-X", args)
            self.assertIn(self.profile["socket"], args)
            self.assertNotIn(self.profile["ownerRole"], args)
            self.assertEqual(stderr, subprocess.DEVNULL)
            sql = input.decode()
            self.assertIn("pg_advisory_xact_lock", sql)
            self.transactions.append(sql)
            if "READ ONLY" in sql:
                self.assertNotIn("CREATE SCHEMA", sql)
                result = self.facts
            else:
                self.assertTrue(list(self.state.glob("source-api-quota/install-*.claim")))
                self.assertIn(quota.sql_json(self.facts), sql)
                if self.install_outcome == "CREATE":
                    self.facts = fixture_facts(installed=True)
                if self.install_outcome == "LOST":
                    self.facts = fixture_facts(installed=True)
                    raise subprocess.TimeoutExpired(args, timeout)
                if self.install_outcome == "TIMEOUT":
                    raise subprocess.TimeoutExpired(args, timeout)
                result = self.install_outcome
            return subprocess.CompletedProcess(args, 0, json.dumps(result).encode())

        self.enterContext(patch("semantic_database.subprocess.run", side_effect=psql))

    def test_pinned_script_and_exact_envelope(self):
        raw = quota.SCRIPT.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), PIN)
        self.assertEqual(quota.SCRIPT_SHA256, PIN)
        self.assertEqual(quota.script_body(raw).encode(), raw[len(b"BEGIN;\n"):-len(b"COMMIT;\n")])
        for altered in (b" " + raw, raw.replace(b"BEGIN;", b"begin;", 1), raw[:-1], raw + b"\n"):
            with self.subTest(altered=altered[:8]):
                with self.assertRaisesRegex(mandate.Held, "SCRIPT_SHA256_DRIFT"):
                    quota.script_body(altered)
                with patch.object(quota, "SCRIPT_SHA256", hashlib.sha256(altered).hexdigest()):
                    with self.assertRaisesRegex(mandate.Held, "SCRIPT_ENVELOPE_DRIFT"):
                        quota.script_body(altered)

    def test_closed_profile_and_distinct_identities(self):
        self.assertTrue(quota.valid_source_api_quota(self.profile))
        for delta in ({"sql": "unexpected"}, {"socket": "tcp"}, {"adminUser": "quoted name"},
                      {"postgresCid": "ab12"}, {"adapterRole": "host=example"}):
            self.assertFalse(quota.valid_source_api_quota(self.profile | delta))
        self.profile["adapterRole"] = self.profile["ownerRole"]
        report = self.plan(1)
        self.assertEqual(report["status"], "HELD")
        self.assertEqual(report["reason"], quota.PREFIX + "DISTINCT_ROLES_REQUIRED")
        self.assertFalse(self.transactions)

    def test_role_requirements(self):
        failures = [("identity", role + "Oid", role.upper() + "_ROLE_REQUIRED")
                    for role in ("admin", "owner", "adapter")]
        failures += [("roles", key, code) for key, code in quota.ROLE_CHECKS.items()]
        failures.append(("roles", "ownerCreate", "OWNER_DATABASE_CREATE_REQUIRED"))
        for run, (section, key, code) in enumerate(failures, 1):
            with self.subTest(code=code):
                self.facts = fixture_facts()
                self.facts[section][key] = False
                report = self.plan(run)
                self.assertEqual(report["status"], "HELD")
                self.assertEqual(report["reason"], quota.PREFIX + code)
        sql = self.transactions[0]
        self.assertIn("WITH RECURSIVE", sql)
        self.assertIn("m.member=c.target", sql)
        self.assertIn("rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls", sql)
        self.assertNotIn("inherit_option", sql)
        self.assertNotIn("admin_option", sql)
        self.assertNotIn("set_option", sql)

    def test_create_and_unchanged(self):
        report = self.plan(1)
        self.assertEqual(report["status"], "CREATE")
        result = self.apply(1, report)
        self.assertEqual(result["status"], "CREATE")
        self.assertEqual(set(result), {"status", "digest", "scriptSha256", "definitionSha256",
                                      "adminUser", "ownerRole", "adapterRole"})
        self.assertEqual(result["digest"], report["digest"])
        self.assertEqual(list(self.state.glob("source-api-quota/install-*.receipt"))[0].name, "install-1.receipt")
        write = self.transactions[-1]
        with self.subTest("DDL and verification ordering"):
            markers = ("pg_advisory_xact_lock", r"\if :same", 'SET LOCAL ROLE :"owner";',
                       quota.script_body(quota.SCRIPT.read_bytes()), quota.DDL,
                       r"\if :verified", "COMMIT;", "SELECT '\"CREATE\"';")
            indexes = [write.index(marker) for marker in markers]
            self.assertEqual(indexes, sorted(set(indexes)))
        self.facts["roles"]["ownerCreate"] = False
        report = self.plan(2)
        self.assertEqual(report["status"], "UNCHANGED")
        self.assertEqual(self.apply(2, report)["status"], "UNCHANGED")
        self.assertEqual(sum("READ WRITE" in sql for sql in self.transactions), 1)

    def test_catalog_drift_is_held_without_ddl(self):
        for run, check in enumerate(("table", "owners", "acl", "attachments", "inventory", "routine", "columns"), 1):
            with self.subTest(check=check):
                self.facts = fixture_facts(installed=True)
                self.facts["schema"]["checks"][check] = None if check == "table" else False
                report = self.plan(run)
                self.assertEqual(report["status"], "DRIFT")
                self.assertEqual(report["reason"], quota.PREFIX + "SCHEMA_DRIFT")
                self.assertFalse((self.state / str(run) / "plan").exists())
        self.facts = fixture_facts(installed=True)
        self.facts["schema"]["definitionSha256"] = "0" * 64
        self.assertEqual(self.plan(run + 1)["status"], "DRIFT")

    def test_plan_rejects_identity_change_and_in_transaction_drift(self):
        report = self.plan(1)
        self.facts["identity"]["ownerOid"] += 1
        with self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT"):
            self.apply(1, report)
        self.assertTrue(all("READ ONLY" in sql for sql in self.transactions))
        report = self.plan(2)
        self.install_outcome = "PLAN_DRIFT"
        with self.assertRaisesRegex(mandate.Held, "PLAN_DRIFT"):
            self.apply(2, report)
        self.assertTrue(list(self.state.glob("source-api-quota/install-2.rollback")))
        self.assertEqual(self.plan(3)["status"], "CREATE")

    def test_lost_confirmation_reconciles_matching_claim(self):
        report = self.plan(1)
        self.install_outcome = "LOST"
        with self.assertRaisesRegex(mandate.Held, "OUTCOME_UNPROVEN"):
            self.apply(1, report)
        self.assertFalse(list(self.state.glob("source-api-quota/*.receipt")))
        next_plan = self.plan(2)
        self.assertEqual(next_plan["status"], "UNCHANGED")
        saved = store.read(list(self.state.glob("source-api-quota/install-1.receipt"))[0])
        self.assertEqual(saved["reconcilesClaim"], "install-1.claim")
        self.assertEqual(saved["result"]["digest"], report["digest"])
        self.assertEqual(saved["result"]["status"], "UNCHANGED")
        self.assertEqual(self.apply(2, next_plan)["status"], "UNCHANGED")
        self.assertEqual(sum("READ WRITE" in sql for sql in self.transactions), 1)

    def test_uncertain_absent_schema_stays_held(self):
        report = self.plan(1)
        self.install_outcome = "TIMEOUT"
        with self.assertRaisesRegex(mandate.Held, "OUTCOME_UNPROVEN"):
            self.apply(1, report)
        held = self.plan(2)
        self.assertEqual(held["status"], "HELD")
        self.assertEqual(held["reason"], quota.PREFIX + "CLAIM_OUTCOME_UNPROVEN")
        self.assertEqual(sum("READ WRITE" in sql for sql in self.transactions), 1)


class QuotaMandate(Fixture):
    def github(self, req, *, default="main", approve=False):
        path = "/actions/runs/" + req["run"]
        cfg = self.cfg
        env = {"id": cfg["environmentId"], "name": cfg["environment"]}
        reviewer = {"id": 12, "type": "User"}
        repo = {"id": cfg["repositoryId"]}
        return {
            "": {"default_branch": default},
            path: {"id": int(req["run"]), "run_attempt": 1, "event": "workflow_dispatch", "status": "in_progress",
                   "path": ".github/workflows/source-api-quota.yml", "head_sha": cfg["commit"],
                   "head_branch": cfg["branch"], "repository": repo, "head_repository": repo},
            path + "/attempts/1/jobs?per_page=100": {"jobs": [
                {"status": "in_progress", "runner_name": "fixture", "name": req["phase"] + " " + req["digest"]}]},
            "/branches/main": {"protected": True, "commit": {"sha": cfg["commit"]}},
            "/environments/" + cfg["environment"]: {**env, "protection_rules": [
                {"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": reviewer}]}]},
            path + "/approvals": [{"state": "approved", "user": reviewer, "environments": [env]}] if approve else [],
        }.__getitem__

    def test_branch_and_attempt_guards(self):
        req = self.request(1)
        with self.assertRaisesRegex(mandate.Held, "PROTECTED_REF_DRIFT"):
            mandate.authorize(req, self.cfg, self.github(req, default="different"), self.state)
        with self.assertRaisesRegex(mandate.Held, "MANDATE_SCOPE"):
            mandate.authorize(dict(req, attempt="2"), self.cfg, self.github(req), self.state)
        mandate.authorize(req, self.cfg, self.github(req), self.state)
        self.assertEqual(store.read(self.state / "1/approvals"), [])

    def test_apply_requires_approval_and_exact_saved_digest(self):
        plan = self.request(1)
        mandate.authorize(plan, self.cfg, self.github(plan), self.state)
        stored = {"status": "CREATE"}
        store.save(self.state / "1/plan", stored)
        req = self.request(1, mandate.digest(stored))
        with self.assertRaisesRegex(mandate.Held, "EXACT_HUMAN_REVIEW_REQUIRED"):
            mandate.authorize(req, self.cfg, self.github(req), self.state)
        other = self.request(1, "f" * 64)
        with self.assertRaisesRegex(mandate.Held, "APPROVED_PLAN_DRIFT"):
            mandate.authorize(other, self.cfg, self.github(other, approve=True), self.state)
        mandate.authorize(req, self.cfg, self.github(req, approve=True), self.state)
        self.assertEqual(store.read(self.state / "1/approvals"), ["apply"])


@unittest.skipUnless(os.environ.get("OUF_SOURCE_API_QUOTA_TEST_DSN"), "serve un database PostgreSQL di prova")
class PostgresIntegration(Fixture):
    def test_create_idempotence_privileges_and_rollback(self):
        psql = shutil.which("psql")
        self.assertIsNotNone(psql, "Serve psql nel PATH per la prova PostgreSQL")
        args = [psql, "-X", "-wqAt", "-v", "ON_ERROR_STOP=1", "-d", os.environ["OUF_SOURCE_API_QUOTA_TEST_DSN"]]

        def sql(statement, *, denied=False):
            try:
                result = subprocess.run(args, input=statement.encode(), capture_output=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                self.fail("Connessione del banco PostgreSQL senza esito")
            if denied:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"42501", result.stderr)
            else:
                self.assertEqual(result.returncode, 0, "Comando del banco PostgreSQL fallito")
            return result.stdout.decode().strip()

        self.assertEqual(sql("SELECT to_regnamespace('ouf_source_api') IS NULL;"), "t",
                         "Serve un database isolato con ouf_source_api assente")
        database, admin = json.loads(sql("SELECT json_build_array(current_database(), session_user);"))
        suffix = uuid4().hex[:12]
        owner, adapter = ("quota_owner_" + suffix, "quota_adapter_" + suffix)
        self.profile.update(database=database, adminUser=admin, ownerRole=owner, adapterRole=adapter)
        self.assertTrue(quota.valid_source_api_quota(self.profile))
        sql(f'BEGIN; CREATE ROLE "{owner}" NOLOGIN; CREATE ROLE "{adapter}" LOGIN;'
            f'GRANT "{owner}", "{adapter}" TO "{admin}";'
            f'GRANT CREATE ON DATABASE "{database}" TO "{owner}"; COMMIT;')
        self.addCleanup(sql, f'DROP SCHEMA IF EXISTS ouf_source_api CASCADE;'
                            f'DROP OWNED BY "{owner}", "{adapter}"; DROP ROLE "{adapter}", "{owner}";')

        # Exercise the production SQL with real psql, replacing only Docker transport.
        original_init = quota.Database.__init__

        def local_init(instance, cfg, profile):
            original_init(instance, cfg, profile)
            instance.args = args + instance.args[-8:]

        self.enterContext(patch.object(quota.Database, "__init__", local_init))
        sql(f'GRANT pg_read_all_data TO "{adapter}" WITH INHERIT FALSE;')
        held = self.plan(4)
        self.assertEqual((held["status"], held["reason"]), ("HELD", "SOURCE_API_QUOTA_ADAPTER_MEMBERSHIP_FORBIDDEN"))
        sql(f'REVOKE pg_read_all_data FROM "{adapter}";')
        sql(f'ALTER DEFAULT PRIVILEGES FOR ROLE "{owner}" GRANT SELECT ON TABLES TO "{adapter}";')
        plan = self.plan(1)
        self.assertEqual(plan["status"], "CREATE")
        with self.assertRaisesRegex(mandate.Held, "POST_STATE_DRIFT"):
            self.apply(1, plan)
        self.assertEqual(sql("SELECT to_regnamespace('ouf_source_api') IS NULL;"), "t")
        sql(f'ALTER DEFAULT PRIVILEGES FOR ROLE "{owner}" REVOKE SELECT ON TABLES FROM "{adapter}";')

        self.assertEqual(self.apply(2, self.plan(2))["status"], "CREATE")
        before_charge = self.plan(3)
        self.assertEqual(before_charge["status"], "UNCHANGED")
        sql(f'\\set VERBOSITY verbose\nSET ROLE "{adapter}"; SELECT * FROM ouf_source_api.binding_rate;', denied=True)
        self.assertEqual(sql(f'SET ROLE "{adapter}"; SELECT ouf_source_api.charge(repeat(\'a\', 64), 1);'), "0")
        self.assertEqual(self.apply(3, before_charge)["status"], "UNCHANGED")


if __name__ == "__main__":
    unittest.main()
