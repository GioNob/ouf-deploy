"""Lettura aggregata con i servizi libpq dell'ente, senza credenziali nell'invocazione."""
import hashlib
import json
import ipaddress
import re
import subprocess

from tools.module_release import postgres
from .checks import Result, fresh

IDENT = r"[a-z_][a-z0-9_]{0,62}"
MODULES = ("onboarding", "semantic", "ingestion", "udp", "mcp")

# Proiezioni operative, senza contenuti, identità o dettagli di incidente.
# MCP 003 e 012 distinguono l'esito ancora incerto da quello non riconciliato.
SOURCES = {
    "onboarding": dict(incidents=dict(table="ouf_onboarding.row_delivery_incident",
                                      since="opened_at", closed="resolved_at")),  # V63
    "semantic": dict(incidents=dict(table="ouf_sem.discovery_incident",
                                    since="first_seen_at", closed="resolved_at")),  # V12
    "ingestion": dict(incidents=dict(table="ouf_ingestion.runtime_issue",
                                     since="created_at", state="status", values=["OPEN"])),  # V8
    "udp": dict(incidents=dict(table="ouf_udp.lot_issue",
                               since="opened_at", closed="resolved_at")),  # V48
    "mcp": dict(incidents=dict(table="ouf_mcp.tool_attempt", since="unknown_since", fallback="admitted_at",
                               state="state", values=["UNRESOLVED"]),
                queue=dict(table="ouf_mcp.tool_attempt", since="unknown_since", fallback="admitted_at",
                           state="state", values=["UNKNOWN"])),
}


def shape(spec):
    columns = {spec["since"]: "timestamptz"}
    if "fallback" in spec:
        columns[spec["fallback"]] = "timestamptz"
    if "state" in spec:
        columns[spec["state"]] = "text"
    if "closed" in spec:
        columns[spec["closed"]] = "timestamptz"
    return columns


def compatible(spec):
    # Anche una tabella vuota con un tipo cambiato deve dare un avviso.
    relation = (f"EXISTS (SELECT FROM pg_class WHERE oid=to_regclass('{spec['table']}') "
                "AND relkind IN ('r','p'))")
    return relation+" AND "+" AND ".join(
        f"EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('{spec['table']}') "
        f"AND attname='{col}' AND atttypid='{kind}'::regtype AND NOT attisdropped)"
        for col, kind in shape(spec).items())


def identifier(text):
    if not re.fullmatch(IDENT, text):
        raise ValueError
    return '"'+text+'"'


def query(spec, seconds):
    schema, name = spec["table"].split(".")
    table = identifier(schema)+"."+identifier(name)
    stamp = identifier(spec["since"])
    if "fallback" in spec:
        stamp = f"coalesce({stamp},{identifier(spec['fallback'])})"
    if type(seconds) is not int or not 1 <= seconds <= 365*86400:
        raise ValueError
    filters = []
    if "closed" in spec:
        filters.append(identifier(spec["closed"])+" IS NULL")
    if "state" in spec:
        values = spec["values"]
        if not isinstance(values, list) or not 1 <= len(values) <= 32 or not all(
                re.fullmatch("[a-zA-Z0-9_-]{1,64}", v) for v in values):
            raise ValueError
        filters.append(identifier(spec["state"])+" IN ("+",".join("'"+v+"'" for v in values)+")")
    if not filters or spec.keys() - {"table", "since", "fallback", "closed", "state", "values", "seconds"}:
        raise ValueError
    # Un orologio incoerente o la data mancante non valgono zero incidenti.
    return f"""SELECT CASE WHEN count(*) FILTER (WHERE {stamp} IS NULL OR {stamp}>now())>0
                THEN NULL ELSE json_build_array(count(*),extract(epoch FROM min({stamp}))) END
        FROM {table} WHERE {" AND ".join(filters)}
        AND ({stamp} IS NULL OR {stamp}>now() OR {stamp} <= now()-interval '{seconds} seconds')"""


def result(pair, now, kind):
    count, at = pair
    if type(count) is not int or count < 0:
        raise ValueError
    if count == 0 and at is None:
        return Result(0, "nessun elemento oltre soglia")
    fresh(at, now, now)
    return Result(1, f"{count} {kind} oltre soglia", "il modulo mantiene i tentativi e la storia",
                  "consultare gli incidenti del modulo e verificare la dipendenza", at)


def database(module, receipt, sql, hostaddr=None):
    """Stesso binding al bootstrap usato dal lettore A5. Nessun GRANT."""
    if module not in MODULES or receipt["module"] != module or receipt["status"] != "CREATED":
        raise ValueError
    name = receipt["database"]
    oid, role, pin = receipt["databaseOid"], receipt["roleOid"], receipt["planSha256"]
    if (not re.fullmatch(IDENT, name) or not re.fullmatch("[a-f0-9]{64}", pin)
            or not all(re.fullmatch("[1-9][0-9]*", str(v)) for v in (oid, role))):
        raise ValueError
    binding = f"""DO $$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND datname='{name}'
          AND oid={oid} AND datdba={role}
          AND shobj_description(datdba,'pg_authid')='module-bootstrap/{pin}')
        OR current_user <> 'ouf_salute_{module}'
        OR EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
          (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication OR rolinherit
           OR oid={role} OR EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid)))
        THEN RAISE EXCEPTION 'binding'; END IF; END $$;"""
    override = "" if hostaddr is None else " hostaddr="+str(ipaddress.IPv4Address(hostaddr))
    cmd = ["/usr/bin/psql", "-XqAtw", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
           "-d", "service=ouf_salute_"+module+" connect_timeout=3 sslmode=verify-full"+override,
           "-c", "BEGIN READ ONLY; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; "
           "SET LOCAL TIME ZONE 'UTC'; SET LOCAL search_path=pg_catalog; "+binding+sql+"; ROLLBACK;"]
    output = subprocess.run(cmd, check=True, timeout=6, capture_output=True, stdin=subprocess.DEVNULL,
                            env={"PGSERVICEFILE": "/etc/ouf/salute/pg_service.conf", "LC_ALL": "C"})
    return json.loads(output.stdout)


def observe(module, receipt, spec, kind, now, hostaddr=None):
    sql = query(spec, spec.get("seconds", 900))
    if spec in SOURCES[module].values():
        sql = (f"DO $$ BEGIN IF to_regclass('{spec['table']}') IS NULL THEN "
               "RAISE EXCEPTION USING ERRCODE='42P01'; END IF; "
               f"IF NOT ({compatible(spec)}) THEN RAISE EXCEPTION USING ERRCODE='42804'; "
               "END IF; END $$; "+sql)
    try:
        return result(database(module, receipt, sql, hostaddr), now, kind)
    except subprocess.CalledProcessError as error:
        # Solo SQLSTATE. Lo stderr può contenere dati della connessione.
        match = re.search(rb"\b([0-9][0-9A-Z]{4}):", error.stderr or b"")
        code = match[1] if match else None
        reason = {b"42P01": "tabella assente", b"3F000": "schema assente",
                  b"42703": "colonna assente", b"42804": "colonne o tipi cambiati",
                  b"42501": "lettura non autorizzata", b"57014": "tempo di lettura superato"}
        return Result(1, spec["table"]+" · "+reason.get(code, "lettura PostgreSQL fallita"),
                      human="verificare migrazione e lettore della banca",
                      status=sql_status(error))


def sql_status(error):
    if isinstance(error, subprocess.CalledProcessError):
        return 75 if postgres.reading_wait(error) else 3
    return 75 if isinstance(error, (TimeoutError, subprocess.TimeoutExpired, ConnectionError)) else 3


def catalogue(module, receipt):
    """Solo nomi di colonne già leggibili. Mai valori o righe applicative."""
    sql = """SELECT json_agg(x) FROM (
        SELECT table_schema,table_name,column_name FROM information_schema.columns
        WHERE table_schema NOT IN ('information_schema','pg_catalog')
          AND table_name ~ '(incident|queue|claim|job|recovery|attempt|outbox|run|request|work)'
          AND (data_type LIKE 'timestamp%' OR column_name ~ '(state|status|phase|closed|resolved)')
          AND has_column_privilege(format('%I.%I',table_schema,table_name),column_name,'SELECT')
        ORDER BY 1,2,3 LIMIT 500) x"""
    for row in database(module, receipt, sql) or []:
        names = [row[k] for k in ("table_schema", "table_name", "column_name")]
        if all(re.fullmatch(IDENT, name) for name in names):
            yield ".".join(names)


# Proiezione di sito di operational_awareness.go. Solo la revisione corrente,
# nessuna identità o porzione di JSON concessa al ruolo di monitoraggio.
MCP_PLANS = """
with plans as (
 select analysis_id from ouf_mcp.profile_analysis
)"""
MCP_HEADS = MCP_PLANS + """, heads as (
 select r.checkpoint c from plans p
 cross join lateral (select checkpoint from ouf_mcp.csv_row_revision
 where analysis_id=p.analysis_id order by revision desc limit 1) r
)"""
MCP_WORK = MCP_HEADS + """, work as (
 select w.payload j from plans p join ouf_mcp.analysis_table_draft d using(analysis_id)
 cross join lateral (values
 (d.row_work,d.due_at),(d.semantic_work,d.semantic_due),
 (d.csv_terms,nullif(d.csv_terms->>'Due','0001-01-01T00:00:00Z')::timestamptz)
 ) w(payload,due) where w.due is not null and d.phase<>'BLOCKED'
 union all
 select w.payload from plans p join ouf_mcp.analysis_table_draft d using(analysis_id)
 cross join lateral (values (case when d.row_class#>>'{pipeline,Stage}' is distinct from '8' then d.row_class#>'{pipeline,Retry}' end),
 (d.row_class->'classRetry'),(d.row_class->'meaningRetry')) w(payload)
 where d.phase='DRAFT' and d.reason_code='' and coalesce(w.payload->>'Stop','')=''
 and (coalesce(w.payload->>'Attempts','0')<>'0' or w.payload ? 'WaitSince')
 and nullif(w.payload->>'Due','0001-01-01T00:00:00Z') is not null
 union all
 select w.payload from plans p join ouf_mcp.analysis_table_draft d using(analysis_id)
 join ouf_mcp.analysis_table_item i using(analysis_id)
 cross join lateral (values (i.work,i.due_at),(i.effect,i.effect_due)) w(payload,due)
 where w.due is not null and i.claim_reason='' and d.phase<>'BLOCKED'
 union all
 select t.task || jsonb_build_object('started',t.task->'firstAttemptAt') from plans p
 join ouf_mcp.profile_analysis_task t using(analysis_id) where t.task->>'state'='WAITING'
 union all
 select c from heads where c->>'Due'<>'0001-01-01T00:00:00Z' and c->>'State'<>'HELD'
 and not (c ? 'TargetWaitSince' or c ? 'TargetIncident' or c ? 'VocabularyIncident')
 and coalesce(c->>'ConsecutiveFailures','0')<>'0'
)"""

LATEST = """
with latest as (
 select publication_set_id from ouf_sem.ontopia_release join ouf_sem.semantic_publication_set using(publication_set_id)
 where status='PUBLISHED' order by publication_no desc limit 1
)
"""


def clock(sql, prefix=""):
    return (prefix+", " if prefix else "with ")+"""clocks(code,since,attempts) as (
"""+sql+"""
) select code,since from clocks
where since is not null and (attempts>=128 or since<=now()-interval '24 hours')"""


PROBES = {
    "onboarding": {
        **{name: f"select operation,now() from ouf_onboarding.wait_attention where operation='{name}'"
           for name in ['DISCOVERY', 'LOG_EXPORT', 'PROFILE', 'VALUE_MAP', 'READINESS', 'STAGING', 'TERM_PLAN']},
        **{name: f"select operation,first_at from ouf_onboarding.csv_visibility_pauses where alert and operation='{name}'"
           for name in ("VISIBILITY", "WITHDRAW")},
        "OPEN_DATA": """select 'OPEN_DATA',first_at from ouf_onboarding.csv_open_data_attention where alert""",
        "PERIODIC": """select 'PERIODIC',first_at from ouf_onboarding.row_periodic_pauses where alert""",
        "API_FETCH": """select 'API_FETCH',opened_at from ouf_onboarding.api_fetch_incident where resolved_at is null""",
        "SCHEMA": """select 'SCHEMA',created_at from ouf_onboarding.schema_surveillance_issue where state<>'RESOLVED'""",
        "CSV_EXECUTION": """select 'CSV_EXECUTION',started_at from ouf_onboarding.csv_execution where incident is not null""",
        "CSV_COMPARISON": """select 'CSV_COMPARISON',(checkpoint::jsonb#>>'{budget,since}')::timestamptz
 from ouf_onboarding.csv_comparison where checkpoint::jsonb#>>'{budget,alertOpen}'='true'
 and checkpoint::jsonb->>'state'='WAITING'""",
    },
    "semantic": {
        "CSV_READER": """select 'CSV_READER' as code,exhausted_at as since from ouf_sem.csv_reader_window
 where recovered_at is null and superseded_at is null""",
        "CSV_CHECKPOINT": """select 'CSV_CHECKPOINT',now() from ouf_sem.row_model_csv_status s
 where phase in ('BLOCKED','EXHAUSTED','RECONCILE')
 and not exists(select from ouf_sem.csv_reader_window w where w.scope_hash=s.scope_hash
                and w.recovered_at is null and w.superseded_at is null)""",
        "CATALOG_OUTBOX": """select 'CATALOG_OUTBOX',coalesce(failing_since,created_at) from ouf_sem.row_model_catalog_outbox
 where state in ('BLOCKED','EXHAUSTED') or state not in ('ACKED','BASELINE')
 and (attempts>=128 or failing_since<=now()-interval '24 hours')""",
        "CATALOG": """select 'CATALOG',failing_since from ouf_sem.row_model_catalog_load
 where state in ('BLOCKED','EXHAUSTED') or state='PAUSED' and (attempts>=128 or deadline<=now())""",
        "ONTOPIA": """select 'ONTOPIA',failing_since from ouf_sem.ontopia_publication_attempt
 where frame_generation=(select generation from ouf_sem.discovery_frame where state='ACTIVE')
 and (failing_since<=now()-interval '24 hours' or rejected_pin in
 ('ONTOPIA_ABNORMAL_LOSS','ONTOPIA_REMOVAL_UNPROVEN','ONTOPIA_AMBIGUOUS_IDENTITY'))""",
        "RETAINED": LATEST + """select 'RETAINED',now() from ouf_sem.ontopia_result join latest using(publication_set_id)
 where outcome='RETAINED'""",
        "CODELIST": """select 'CODELIST',started_at from ouf_sem.codelist_session
 where state='OPEN' or state in ('PAUSED','RUNNING') and (session_no>1 or attempts>=128 or deadline<=now())""",
        "CODELIST_V2": LATEST + """select 'CODELIST_V2',r.started_at from ouf_sem.codelist_v2_run r join latest using(publication_set_id)
 where r.is_current and (r.state in ('BUILDING','PAUSED') and
 (r.reason='CLOSURE_INVALID' or r.attempts>=128 or r.started_at<=now()-interval '24 hours')
 or exists(select from ouf_sem.codelist_v2_scheme s where s.run_id=r.id and s.reason='INTEGRITY'))""",
    },
    "ingestion": {
        **{name: f"select operation,started_at from ouf_ingestion.periodic_retry_alert where operation='{name}'"
           for name in ['VERIFICATION', 'SLOT']},
        "DISCOVERY": """select 'DISCOVERY',started_at from ouf_ingestion.discovery_retry where incident_open""",
        "CODELIST_READ": """select 'CODELIST_READ',started_at from ouf_ingestion.codelist_read where incident_open""",
        "CODELIST_STORAGE": """select 'CODELIST_STORAGE',waiting_since from ouf_ingestion.codelist_practice where waiting_since is not null""",
    },
    "udp": {
        "CODELIST": """select 'CODELIST' as code,opened_at as since from ouf_udp.codelist_incident where status='OPEN'""",
        "OPEN_DATA": """select 'OPEN_DATA',opened_at from ouf_udp.open_data_issue where resolved_at is null""",
        "LOT_REFERENCE": """select 'LOT_REFERENCE',issue_opened from ouf_udp.lot_reference_install where issue_opened is not null""",
    },
    "mcp": {
        # MCP operational_awareness.go. An absent LiveIncidents (older checkpoint)
        # yields no rows. The owner has already opened these incidents.
        "CSV_DISCOVERY_WAIT": MCP_PLANS + """
 select 'CSV_DISCOVERY_WAIT',(incident->>'Since')::timestamptz
 from plans p join ouf_mcp.analysis_table_draft d using(analysis_id)
 cross join lateral (select checkpoint from ouf_mcp.csv_row_revision
   where analysis_id=d.analysis_id order by revision desc limit 1) r
 cross join lateral jsonb_each(d.row_class#>'{pipeline,LiveIncidents}') live(dependency,incident)
 where d.phase='DRAFT' and d.reason_code='' and r.checkpoint->>'State'='IN_REVIEW'
 and coalesce(r.checkpoint#>>'{Continuation,terminal}','false')<>'true'
 and incident ? 'ID' and incident ? 'Since'""",
        "CSV_TARGET_WAIT": clock("""select 'CSV_TARGET_WAIT' code,coalesce((c->>'TargetWaitSince')::timestamptz,transaction_timestamp()-interval '24 hours') since,
 case when c->>'TargetIncident'='true' then 128 else 0 end attempts
 from heads where (c->>'TargetIncident'='true' or c ? 'TargetWaitSince') and coalesce(c->>'TargetHeld','false')<>'true' and coalesce(c->>'State','')<>'HELD'""", MCP_HEADS),
        "CSV_VOCABULARY_WAIT": clock("""select 'CSV_VOCABULARY_WAIT',(c->>'VocabularyIncident')::timestamptz,128
 from heads where c ? 'VocabularyIncident' and not (c ? 'TargetWaitSince' or c ? 'TargetIncident') and coalesce(c->>'State','')<>'HELD'""", MCP_HEADS),
        "MCP_ANALYSIS_WAIT": clock("""select 'MCP_ANALYSIS_WAIT',nullif(coalesce(j->>'WaitSince',j->>'started',j->>'Started'),'0001-01-01T00:00:00Z')::timestamptz,
 case when coalesce(j->>'attempts',j->>'Attempts') ~ '^[0-9]{1,9}$' then coalesce(j->>'attempts',j->>'Attempts')::int else 0 end from work""", MCP_WORK),
        "MCP_BATCH_WAIT": clock("""select 'MCP_BATCH_WAIT',retry_started_at,retry_attempts
 from plans join ouf_mcp.analysis_batch_column using(analysis_id) where state in ('PENDING','RUNNING') and due_at is not null""", MCP_PLANS),
        "MCP_CLAIM_WAIT": clock("""select 'MCP_CLAIM_WAIT',claim_started,claim_failures
 from plans join ouf_mcp.analysis_batch_mandate using(analysis_id) where claim_after is not null""", MCP_PLANS),
        "MCP_MANDATE_WAIT": clock("""select 'MCP_MANDATE_WAIT',control_started,control_attempts
 from plans join ouf_mcp.analysis_batch_mandate using(analysis_id) where control_due is not null and reason_code<>'HUMAN_PROOF_REQUIRED'
""", MCP_PLANS),
        "MCP_RECEIPT_WAIT": clock("""select 'MCP_RECEIPT_WAIT',coalesce(unknown_since,admitted_at),
 case when coalesce(unknown_since,admitted_at)<=now()-interval '900 seconds' then 128
      when recovery_reason not in ('INVALID_OWNER_EVIDENCE','INVALID_RECOVERY_IDENTITY')
      then recovery_attempts else 0 end from ouf_mcp.tool_attempt where state='UNKNOWN'"""),
        "MCP_SOURCE_READ_WAIT": clock("""select 'MCP_SOURCE_READ_WAIT',deadline-interval '24 hours',attempts from ouf_mcp.source_api_read_budget
 where not exhausted
 union all select 'MCP_SOURCE_READ_WAIT',i.deadline-interval '24 hours',i.generation
 from ouf_mcp.source_api_intent i where i.generation>1
 and not exists(select from ouf_mcp.tool_attempt a where a.tenant_id=i.tenant_id
 and a.service_principal_id=i.service_principal_id and a.principal_id=i.principal_id
 and a.capability_id='ouf.source.api.prepare' and a.idempotency_key=i.admission_key::text
 and a.state in ('SUCCEEDED','FAILED'))"""),
        "EXPIRED_RUNNING": """select 'EXPIRED_RUNNING',lease_until from ouf_mcp.tool_attempt where state='RUNNING' and lease_until<now()""",
        "ACTIVE_DEBT": """select 'ACTIVE_DEBT',created_at from ouf_mcp.budget_object_debt where debt_state='ACTIVE'""",
        "VERIFIED_BACKLOG": """select 'VERIFIED_BACKLOG',verified_at from ouf_mcp.owner_evidence_inbox where evidence_state='VERIFIED'""",
        "SECURITY": """select 'SECURITY',created_at from ouf_mcp.security_incident""",
    },
}


def probes(module):
    return PROBES[module]


def signals(module):
    return list(probes(module))


def projection(module):
    return "ouf_health.ouf_health_attention"


# Le funzioni chiamate da una vista girano con i permessi di chi legge. Questa gira
# con quelli del modulo, così il lettore non riceve alcun accesso alle tabelle.
FUNCTION = "ouf_health.ouf_health_signals()"


def aggregates(module):
    for name, sql in probes(module).items():
        yield name, f"""SELECT code::text AS code,count(*) AS affected,
 min(coalesce(since,now()))::timestamptz AS oldest
 FROM ({sql}) signals(code,since) GROUP BY code"""


def view_sql(module, strict=False):
    # Risolvere i rami separatamente anche a tabelle vuote. -1 indica copertura mancante.
    parts = []
    for name, sql in aggregates(module):
        missing = f"SELECT '{name}'::text,-1::bigint,NULL::timestamptz"
        fallback = "RAISE;" if strict else f"branch := $probe$ {missing} $probe$;"
        parts.append(f"""BEGIN
 branch := $probe$ {sql} $probe$;
 EXECUTE branch || ' LIMIT 0';
 EXCEPTION WHEN undefined_table OR undefined_column OR invalid_schema_name OR
                datatype_mismatch OR undefined_function THEN
  {fallback}
 END;
 branches := array_append(branches,branch);""")
    return f"""DO $health$
DECLARE branches text[] := ARRAY[]::text[]; branch text;
BEGIN
 {chr(10).join(parts)}
 EXECUTE 'CREATE OR REPLACE FUNCTION {FUNCTION} RETURNS TABLE(code text,affected bigint,oldest timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS '
         || quote_literal(array_to_string(branches,' UNION ALL '));
END $health$;
REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC;
CREATE OR REPLACE VIEW {projection(module)} (code,affected,oldest) WITH (security_barrier=true) AS
 SELECT s.code,s.affected,s.oldest FROM {FUNCTION} s;"""


def seal(module):
    # Il proprietario della vista non può riscrivere il sigillo sullo schema.
    source = hashlib.sha256(view_sql(module).encode()).hexdigest()
    return f"'{source}:'||encode(sha256(convert_to(pg_get_viewdef('{projection(module)}'::regclass,false)||pg_get_functiondef('{FUNCTION}'::regprocedure),'UTF8')),'hex')"


def verified(module, role):
    user = "ouf_salute_"+module
    return f"""EXISTS (
 SELECT FROM pg_namespace n JOIN pg_roles o ON o.oid=n.nspowner
 JOIN pg_class c ON c.relnamespace=n.oid JOIN pg_roles r ON r.rolname='{user}'
 WHERE n.nspname='ouf_health' AND o.rolname='{user}_owner'
 AND NOT (o.rolcanlogin OR o.rolsuper OR o.rolcreaterole OR o.rolcreatedb OR o.rolreplication OR o.rolbypassrls)
 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=o.oid OR roleid=o.oid)
 AND c.relname='ouf_health_attention' AND c.relkind='v' AND c.relowner={int(role)}
 AND c.reloptions=ARRAY['security_barrier=true']
 AND obj_description(n.oid,'pg_namespace')=({seal(module)})
 AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace=n.oid AND oid<>c.oid)
 AND (SELECT count(*)=1 AND bool_and(p.prosecdef AND p.proowner=c.relowner
       AND (SELECT array_agg(grantee) FROM aclexplode(p.proacl) WHERE grantee<>p.proowner)=ARRAY[r.oid]
       AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) WHERE grantee<>p.proowner AND is_grantable))
      FROM pg_proc p WHERE p.pronamespace=n.oid)
 AND (SELECT array_agg(privilege_type) FROM aclexplode(n.nspacl) WHERE grantee<>o.oid)=ARRAY['USAGE']
 AND EXISTS (SELECT FROM aclexplode(n.nspacl) WHERE grantee=r.oid AND NOT is_grantable)
 AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) WHERE grantee<>c.relowner)
 AND (SELECT array_agg(a.attname::text ORDER BY attnum) FROM pg_attribute a
      CROSS JOIN LATERAL aclexplode(a.attacl) g WHERE attrelid=c.oid AND g.grantee=r.oid
      AND NOT g.is_grantable AND g.privilege_type='SELECT')=ARRAY['code','affected','oldest']
 AND NOT EXISTS (SELECT FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) g
      WHERE attrelid=c.oid AND (g.grantee<>r.oid OR g.is_grantable OR g.privilege_type<>'SELECT'))
)"""


def attention(module, receipt, now, hostaddr=None):
    fresh(now, now, now)
    sql = f"""SELECT coalesce(json_object_agg(code,json_build_array(affected,
        extract(epoch FROM oldest-now())+{float(now)})),'{{}}'::json) FROM {projection(module)}"""
    if receipt and "roleOid" in receipt:
        check = verified(module, receipt["roleOid"])
        sql = f"DO $$ BEGIN IF NOT ({check}) THEN RAISE EXCEPTION 'vista'; END IF; END $$; "+sql
    values = database(module, receipt, sql, hostaddr)
    names = set(signals(module))
    if not isinstance(values, dict) or not values.keys() <= names:
        raise ValueError
    return {code: (Result(1, "segnale non disponibile", human="verificare la migrazione", status=3)
                   if values.get(code) == [-1, None] else
                   result(values.get(code, [0, None]), now, "segnalazioni"))
            for code in sorted(names)}
