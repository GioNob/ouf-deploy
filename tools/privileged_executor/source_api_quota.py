"""Install the pinned Gateway quota coordinator under the dedicated SQL owner."""

import hashlib
import json
from pathlib import Path

from mandate import Held, canonical, digest, intent, need
from module_release.contract import matches, valid_semantic_database
from semantic_database import Database as SemanticDatabase
from store import Journal, read, save, trusted


# GioNob/ouf-api-gateway, 46977c2566b6be2041b62ed08c9e77c8ea8e61b1,
# ops/source-api-rate-quota.sql (raw LF Git blob).
SCRIPT_SHA256 = "31a0e4806ac808fd2916f5e124e36e8cb5ec83f9fe1fcbc01e8f308a9f4a9275"
SCRIPT = Path(__file__).with_name("source-api-rate-quota.sql")
PREFIX = "SOURCE_API_QUOTA_"
QUOTA_KEYS = {"postgresCid", "socket", "adminUser", "database", "ownerRole", "adapterRole"}


def valid_source_api_quota(db):
    # Kept out of module_release.contract, whose blob is pinned by the platform restart launcher.
    return (isinstance(db, dict) and db.keys() == QUOTA_KEYS
            and valid_semantic_database({"postgresCid": db["postgresCid"], "socket": db["socket"],
                                         "user": db["adminUser"], "database": db["database"],
                                         "schema": db["ownerRole"]})
            and matches(r"[a-z_][a-z0-9_]{0,62}", db["adapterRole"]))


def script_body(raw):
    need(hashlib.sha256(raw).hexdigest() == SCRIPT_SHA256, PREFIX + "SCRIPT_SHA256_DRIFT")
    start, end = b"BEGIN;\n", b"COMMIT;\n"
    need(raw.startswith(start) and raw.endswith(b"\n" + end)
         and len(raw) > len(start) + len(end), PREFIX + "SCRIPT_ENVELOPE_DRIFT")
    return raw[len(start):-len(end)].decode("ascii")


def definition_hash(body):
    # Canonical pg_get_functiondef header after hardening. The pinned
    # dollar-quoted source includes its leading and trailing newlines.
    source = body.split("$$")[1]
    header = (
        "CREATE OR REPLACE FUNCTION ouf_source_api.charge(p_key text, p_limit integer)\n"
        " RETURNS integer\n LANGUAGE plpgsql\n SECURITY DEFINER\n"
        " SET search_path TO 'pg_catalog', 'pg_temp'\n"
    )
    return hashlib.sha256((header + "AS $function$" + source + "$function$").encode("ascii")).hexdigest()


OBSERVE = """
WITH RECURSIVE
db AS (SELECT oid,datdba FROM pg_database WHERE datname=current_database()),
admin AS (SELECT oid FROM pg_roles WHERE rolname=:'admin'),
owner AS (SELECT oid,rolcanlogin FROM pg_roles WHERE rolname=:'owner'),
adapter AS (SELECT oid,rolcanlogin FROM pg_roles WHERE rolname=:'adapter'),
role_edges(member, roleid) AS (
  SELECT member,roleid FROM pg_auth_members
  UNION ALL
  SELECT db.datdba,r.oid FROM db CROSS JOIN pg_roles r WHERE r.rolname='pg_database_owner'
),
members(origin, target) AS (
  SELECT m.member, m.roleid FROM role_edges m
  WHERE m.member IN (SELECT oid FROM owner UNION ALL SELECT oid FROM adapter)
  UNION
  SELECT c.origin, m.roleid FROM members c JOIN role_edges m ON m.member=c.target
),
privileged AS (
  SELECT oid FROM pg_roles
  WHERE rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls
),
ns AS (SELECT * FROM pg_namespace WHERE nspname='ouf_source_api'),
tab AS (SELECT c.* FROM pg_class c JOIN ns ON c.relnamespace=ns.oid WHERE c.relname='binding_rate'),
pk AS (SELECT k.* FROM pg_constraint k JOIN tab ON k.conrelid=tab.oid WHERE k.contype='p'),
row_type AS (SELECT t.* FROM pg_type t JOIN tab ON t.oid=tab.reltype),
fn AS (
  SELECT p.* FROM pg_proc p JOIN ns ON p.pronamespace=ns.oid
  WHERE p.proname='charge' AND p.pronargs=2 AND p.prokind='f'
    AND p.proargtypes[0]='pg_catalog.text'::regtype AND p.proargtypes[1]='pg_catalog.int4'::regtype
),
acl(kind, actual, principal) AS (
  SELECT 'n'::"char",nspacl,nspowner FROM ns UNION ALL
  SELECT 'r',relacl,relowner FROM tab UNION ALL SELECT 'f',proacl,proowner FROM fn
),
actual_acl AS (
  SELECT kind, a.* FROM acl CROSS JOIN LATERAL aclexplode(coalesce(actual,acldefault(kind,principal))) a
),
expected_acl AS (
  SELECT kind, a.* FROM acl CROSS JOIN owner CROSS JOIN LATERAL aclexplode(acldefault(kind,owner.oid)) a
  WHERE a.grantee=owner.oid
  UNION ALL SELECT 'n',owner.oid,adapter.oid,'USAGE',false FROM owner CROSS JOIN adapter
  UNION ALL SELECT 'f',owner.oid,adapter.oid,'EXECUTE',false FROM owner CROSS JOIN adapter
)
SELECT jsonb_build_object(
  'identity', jsonb_build_object('databaseOid',(SELECT oid FROM db),
    'adminOid',(SELECT oid FROM admin), 'ownerOid',(SELECT oid FROM owner),
    'adapterOid',(SELECT oid FROM adapter)),
  'roles', jsonb_build_object(
    'session',current_user=:'admin' AND session_user=:'admin' AND current_database()=:'database',
    'ownerNoLogin',(SELECT NOT rolcanlogin FROM owner),
    'adapterLogin',(SELECT rolcanlogin FROM adapter),
    'ownerUnprivileged',NOT EXISTS (SELECT FROM privileged JOIN owner USING (oid)),
    'adapterUnprivileged',NOT EXISTS (SELECT FROM privileged JOIN adapter USING (oid)),
    'adminSetOwner',(SELECT CASE WHEN current_setting('server_version_num')::integer >= 160000
      THEN pg_has_role(admin.oid,owner.oid,'SET') ELSE pg_has_role(admin.oid,owner.oid,'MEMBER') END
      FROM admin CROSS JOIN owner),
    'ownerCreate',(SELECT has_database_privilege(owner.oid,db.oid,'CREATE') FROM owner CROSS JOIN db),
    'ownerMembership',NOT EXISTS (SELECT FROM members JOIN owner ON origin=owner.oid
      JOIN privileged ON target=privileged.oid),
    -- Any assumable role (also predefined roles without attributes, e.g. pg_read_all_data) could reach the table.
    'adapterMembership',NOT EXISTS (SELECT FROM members JOIN adapter ON origin=adapter.oid)),
  'schema', (SELECT jsonb_build_object(
    'schemaOid',ns.oid, 'tableOid',tab.oid, 'functionOid',fn.oid, 'indexOid',pk.conindid,
    'definitionSha256',encode(sha256(convert_to(rtrim(pg_get_functiondef(fn.oid),E'\\n'),'UTF8')),'hex'),
    'checks',jsonb_build_object(
      'owners',ns.nspowner=owner.oid AND tab.relowner=owner.oid AND fn.proowner=owner.oid,
      'table',tab.relkind='r' AND tab.relpersistence='p' AND NOT tab.relispartition
        AND NOT tab.relrowsecurity AND NOT tab.relforcerowsecurity,
      'columns',(SELECT jsonb_agg(jsonb_build_array(a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),
          a.attnotnull,pg_get_expr(d.adbin,d.adrelid),a.attidentity,a.attgenerated,a.attisdropped,
          coalesce(cardinality(a.attacl),0)=0,a.attcollation) ORDER BY a.attnum)
        FROM pg_attribute a LEFT JOIN pg_attrdef d ON (a.attrelid,a.attnum)=(d.adrelid,d.adnum)
        WHERE a.attrelid=tab.oid AND a.attnum>0) = jsonb_build_array(
          jsonb_build_array(1,'binding_key','text',true,NULL,'','',false,true,'pg_catalog."default"'::regcollation::oid),
          jsonb_build_array(2,'calls','timestamp with time zone[]',true,
            '''{}''::timestamp with time zone[]','','',false,true,0::oid)),
      'primaryKey',pk.conname='binding_rate_pkey' AND pk.convalidated AND NOT pk.condeferrable
        AND pg_get_constraintdef(pk.oid)='PRIMARY KEY (binding_key)'
        AND (SELECT pg_get_indexdef(i.indexrelid)=
          'CREATE UNIQUE INDEX binding_rate_pkey ON ouf_source_api.binding_rate USING btree (binding_key)'
          AND i.indisvalid AND i.indisready AND i.indislive
          FROM pg_index i WHERE i.indexrelid=pk.conindid AND i.indrelid=tab.oid AND i.indisprimary)
        AND NOT EXISTS (SELECT FROM pg_index i WHERE i.indrelid=tab.oid AND i.indexrelid<>pk.conindid)
        AND NOT EXISTS (SELECT FROM pg_constraint k
          WHERE (k.connamespace=ns.oid OR k.conrelid=tab.oid)
          AND k.oid<>pk.oid AND NOT (k.conrelid=tab.oid AND k.contype='n'
            AND k.convalidated AND k.conkey IN (ARRAY[1]::smallint[], ARRAY[2]::smallint[]))),
      'attachments',NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid=tab.oid)
        AND NOT EXISTS (SELECT FROM pg_rewrite WHERE ev_class=tab.oid)
        AND NOT EXISTS (SELECT FROM pg_policy WHERE polrelid=tab.oid)
        AND NOT EXISTS (SELECT FROM pg_inherits WHERE tab.oid IN (inhrelid,inhparent)),
      'routine',fn.prosecdef AND fn.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
        AND fn.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
        AND fn.prosupport=0,
      'inventory',NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace=ns.oid
          AND (c.oid IN (tab.oid,pk.conindid)) IS NOT TRUE)
        AND NOT EXISTS (SELECT FROM pg_proc p WHERE p.pronamespace=ns.oid AND p.oid IS DISTINCT FROM fn.oid)
        AND NOT EXISTS (SELECT FROM pg_type t WHERE t.typnamespace=ns.oid
          AND (t.oid IN (row_type.oid,row_type.typarray)) IS NOT TRUE)
        AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.refclassid='pg_namespace'::regclass
          AND d.refobjid=ns.oid AND (
            (d.classid='pg_class'::regclass AND d.objid IN (tab.oid,pk.conindid)) OR
            (d.classid='pg_type'::regclass AND d.objid IN (row_type.oid,row_type.typarray)) OR
            (d.classid='pg_proc'::regclass AND d.objid=fn.oid) OR
            (d.classid='pg_constraint'::regclass AND d.objid IN
              (SELECT oid FROM pg_constraint WHERE conrelid=tab.oid))
          ) IS NOT TRUE),
      'acl',NOT EXISTS ((SELECT * FROM actual_acl EXCEPT ALL SELECT * FROM expected_acl)
        UNION ALL (SELECT * FROM expected_acl EXCEPT ALL SELECT * FROM actual_acl))
        AND has_schema_privilege(adapter.oid,ns.oid,'USAGE')
        AND NOT has_schema_privilege(adapter.oid,ns.oid,'CREATE,USAGE WITH GRANT OPTION')
        AND has_function_privilege(adapter.oid,fn.oid,'EXECUTE')
        AND NOT has_function_privilege(adapter.oid,fn.oid,'EXECUTE WITH GRANT OPTION')
        AND NOT has_table_privilege(adapter.oid,tab.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
        AND NOT has_any_column_privilege(adapter.oid,tab.oid,'SELECT,INSERT,UPDATE,REFERENCES')
        AND CASE WHEN current_setting('server_version_num')::integer >= 170000
          THEN NOT has_table_privilege(adapter.oid,tab.oid,'MAINTAIN') ELSE true END
    )) FROM ns LEFT JOIN tab ON true LEFT JOIN pk ON true LEFT JOIN row_type ON true
       LEFT JOIN fn ON true CROSS JOIN owner CROSS JOIN adapter)
) AS facts
"""

CHECKS = {"owners", "table", "columns", "primaryKey", "attachments", "routine", "inventory", "acl"}
ROLE_CHECKS = {
    "session": "ADMIN_SESSION_REQUIRED",
    "ownerNoLogin": "OWNER_NOLOGIN_REQUIRED",
    "adapterLogin": "ADAPTER_LOGIN_REQUIRED",
    "ownerUnprivileged": "OWNER_ATTRIBUTES_FORBIDDEN",
    "adapterUnprivileged": "ADAPTER_ATTRIBUTES_FORBIDDEN",
    "adminSetOwner": "ADMIN_SET_OWNER_REQUIRED",
    "ownerMembership": "OWNER_MEMBERSHIP_FORBIDDEN",
    "adapterMembership": "ADAPTER_MEMBERSHIP_FORBIDDEN",
}

# The 2-int advisory namespace is local to the database. Take a new snapshot
# after waiting for the lock, including on uncertain-outcome reconciliation.
TRANSACTION = r"""
SET LOCAL lock_timeout='3s';
SET LOCAL statement_timeout='5s';
SET LOCAL idle_in_transaction_session_timeout='10s';
SET LOCAL standard_conforming_strings=on;
SET LOCAL quote_all_identifiers=off;
SET LOCAL search_path=pg_catalog, pg_temp;
SELECT pg_advisory_xact_lock(1330988544, 5) AS quota_lock \gset
"""
DDL = r"""
ALTER FUNCTION "ouf_source_api"."charge"(text, integer) SET search_path=pg_catalog, pg_temp;
REVOKE ALL ON SCHEMA "ouf_source_api" FROM PUBLIC;
REVOKE ALL ON TABLE "ouf_source_api"."binding_rate" FROM PUBLIC;
GRANT USAGE ON SCHEMA "ouf_source_api" TO :"adapter";
GRANT EXECUTE ON FUNCTION "ouf_source_api"."charge"(text, integer) TO :"adapter";
RESET ROLE;
"""


def sql_json(value):
    return f"convert_from(decode('{canonical(value).hex()}','hex'),'UTF8')::jsonb"


def conforming(facts, definition):
    schema = facts["schema"]
    return (schema is not None and schema["definitionSha256"] == definition
            and schema["checks"] == dict.fromkeys(CHECKS, True))


def classify(facts, definition):
    for role, code in (("admin", "ADMIN"), ("owner", "OWNER"), ("adapter", "ADAPTER")):
        need(facts["identity"][role + "Oid"], PREFIX + code + "_ROLE_REQUIRED")
    for check, code in ROLE_CHECKS.items():
        need(facts["roles"][check] is True, PREFIX + code)
    if facts["schema"] is None:
        need(facts["roles"]["ownerCreate"] is True, PREFIX + "OWNER_DATABASE_CREATE_REQUIRED")
        return "CREATE"
    return "UNCHANGED" if conforming(facts, definition) else "DRIFT"


class Database(SemanticDatabase):
    def __init__(self, cfg, profile):
        # Reuse the installed executor's local-socket psql transport and bounds.
        binding = dict(postgresCid=profile["postgresCid"], socket=profile["socket"],
                       user=profile["adminUser"], database=profile["database"], schema="ouf_source_api")
        super().__init__({**cfg, "semanticDatabase": binding})
        # An inherited libpq hostaddr would override the socket.
        self.args[6:6] = ["env", "-u", "PGHOSTADDR", "-u", "PGSERVICE", "-u", "PGSERVICEFILE", "-u", "PGOPTIONS"]
        self.args[-2:] = [item for name, value in (
            ("admin", profile["adminUser"]), ("owner", profile["ownerRole"]),
            ("adapter", profile["adapterRole"]), ("database", profile["database"])
        ) for item in ("-v", f"{name}={value}")]

    def query(self, sql, *, writing=False):
        try:
            return self.psql(sql, observe=True)
        except (Held, ValueError):
            raise Held(PREFIX + ("OUTCOME_UNPROVEN" if writing else "ADMIN_SOCKET_OR_READ_UNPROVEN")) from None

    def observe(self):
        return self.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;\n" + TRANSACTION
                          + OBSERVE + ";\nROLLBACK;\n")

    def install(self, before, body, definition):
        # psql receives the verified blob body, fixed DDL and encoded JSON.
        # The final predicate is independent of the catalog produced by the DDL.
        sql = "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;\n" + TRANSACTION + f"""
SELECT facts={sql_json(before)} AS same FROM ({OBSERVE}) AS observed \\gset
\\if :same
SET LOCAL ROLE :"owner";
-- Fails on a schema created by a session outside the advisory lock: no IF NOT EXISTS collision.
CREATE SCHEMA "ouf_source_api";
{body}
{DDL}
SELECT (facts->'identity'={sql_json(before["identity"])}
    AND facts->'roles'={sql_json(before["roles"])}
    AND facts->'schema'->'definitionSha256'={sql_json(definition)}
    AND facts->'schema'->'checks'={sql_json(dict.fromkeys(CHECKS, True))}) IS TRUE AS verified
  FROM ({OBSERVE}) AS observed \\gset
\\if :verified
COMMIT;
SELECT '"CREATE"';
\\else
ROLLBACK;
SELECT '"POST_STATE_DRIFT"';
\\endif
\\else
ROLLBACK;
SELECT '"PLAN_DRIFT"';
\\endif
"""
        return self.query(sql, writing=True)


def receipt(profile, stamp, status, definition):
    return {"status": status, "digest": stamp, "scriptSha256": SCRIPT_SHA256,
            "definitionSha256": definition, **{k: profile[k] for k in ("adminUser", "ownerRole", "adapterRole")}}


def reconcile(journal, facts, profile, binding, definition):
    pending = [claim for claim in journal.path.glob("*.claim")
               if not claim.with_suffix(".receipt").exists() and not claim.with_suffix(".rollback").exists()]
    need(len(pending) <= 1, PREFIX + "CLAIM_DRIFT")
    if not pending:
        return None
    claim = pending[0]
    effect = read(claim)
    need(effect["binding"] == binding and effect["identity"] == facts["identity"]
         and effect["scriptSha256"] == SCRIPT_SHA256, PREFIX + "CLAIM_DRIFT")
    need(classify(facts, definition) == "UNCHANGED", PREFIX + "CLAIM_OUTCOME_UNPROVEN")
    result = receipt(profile, effect["planSha256"], "UNCHANGED", definition)
    save(claim.with_suffix(".receipt"), {"planSha256": digest(effect), "reconcilesClaim": claim.name,
                                       "result": result})
    return effect["planSha256"]


def execute(cfg, root, req, review):
    profile = cfg.get("sourceApiQuota")
    need(valid_source_api_quota(profile), PREFIX + "PROFILE_REQUIRED")
    phase = req["phase"]
    directory = root / req["run"]
    context = {"intent": intent(req), "profileSha256": digest(cfg),
               "postgresCid": profile["postgresCid"], "scriptSha256": SCRIPT_SHA256}
    expected_plan = None
    if phase == "apply":
        expected_plan = read(directory / "plan")
        need(req["digest"] == digest(expected_plan)
             and all(expected_plan.get(k) == v for k, v in context.items()), PREFIX + "PLAN_DRIFT")
        need(read(directory / "plan.review")["request"] == dict(req, phase="plan", digest=intent(req)),
             PREFIX + "PLAN_DRIFT")
    save(directory / (phase + ".review"), {"request": req, "review": review})
    facts = None
    try:
        need(len({profile["adminUser"], profile["ownerRole"], profile["adapterRole"]}) == 3,
             PREFIX + "DISTINCT_ROLES_REQUIRED")
        try:
            raw = trusted(SCRIPT, private=True).read_bytes()
        except (Held, OSError):
            raise Held(PREFIX + "SCRIPT_UNPROVEN") from None
        body = script_body(raw)
        definition = definition_hash(body)
        database = Database(cfg, profile)
        facts = database.observe()
        binding = digest([cfg["socket"], profile])
        # One journal per installation: a renamed database or profile cannot hide a pending claim.
        journal = Journal(root / "source-api-quota")
        recovered = reconcile(journal, facts, profile, binding, definition)
        status = classify(facts, definition)
        need(status != "DRIFT", PREFIX + "SCHEMA_DRIFT")
    except Held as error:
        if phase != "plan":
            raise
        code = str(error)
        status = "DRIFT" if code == PREFIX + "SCHEMA_DRIFT" else "HELD"
        held = {**context, "observation": facts, "status": status, "reason": code}
        save(directory / "plan.held", held)
        schema = facts and facts["schema"]
        return {**receipt(profile, digest(held), status, schema and schema["definitionSha256"]),
                "database": profile["database"], "reason": code}

    proposal = {**context, "observation": facts, "status": status}
    stamp = digest(proposal)
    if phase == "plan":
        save(directory / "plan", proposal)
        return {**receipt(profile, stamp, status, definition), "database": profile["database"]}

    if recovered == req["digest"]:
        result = receipt(profile, req["digest"], "UNCHANGED", definition)
        save(directory / "result", result)
        return result
    need(proposal == expected_plan, PREFIX + "PLAN_DRIFT")
    result = receipt(profile, stamp, status, definition)
    if status == "UNCHANGED":
        save(directory / "result", result)
        return result

    effect = {"binding": binding, "identity": facts["identity"], "scriptSha256": SCRIPT_SHA256,
              "planSha256": stamp, "run": req["run"]}
    name = "install-" + req["run"]

    def install():
        outcome = database.install(facts, body, definition)
        if outcome in ("PLAN_DRIFT", "POST_STATE_DRIFT"):
            save(journal.path / (name + ".rollback"), {"claim": digest(effect), "reason": outcome})
            raise Held(PREFIX + outcome)
        need(outcome == "CREATE", PREFIX + "OUTCOME_UNPROVEN")
        return result

    return journal.effect(name, effect, install)
