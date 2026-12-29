"""Lettura aggregata con i servizi libpq dell'ente, senza credenziali nell'invocazione."""
import json
import ipaddress
import re
import subprocess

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
                      human="verificare migrazione e lettore della banca")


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
