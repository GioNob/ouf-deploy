-- Invoke with ON_ERROR_STOP and the approved system_identifier and database_oid.
-- The attempted insert must raise before constraints are checked. Always roll back.
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '8s';
SELECT NOT pg_catalog.pg_is_in_recovery()
       AND (SELECT system_identifier::text FROM pg_catalog.pg_control_system()) = :'system_identifier'
       AND (SELECT oid::text FROM pg_catalog.pg_database WHERE datname = current_database()) = :'database_oid'
       AS approved_writer
\gset
\if :approved_writer

LOCK TABLE ouf_mcp.profile_analysis, ouf_mcp.analysis_batch_mandate,
    ouf_mcp.d104_preexisting_batch IN SHARE ROW EXCLUSIVE MODE;

WITH gate_table AS (
    SELECT c.oid
    FROM pg_catalog.pg_class AS c
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname = 'ouf_mcp' AND c.relname = 'd104_preexisting_batch' AND c.relkind = 'r'
), gate_function AS (
    SELECT p.oid
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
    WHERE n.nspname = 'ouf_mcp' AND p.proname = 'd104_require_new_analysis'
      AND p.pronargs = 0 AND p.prokind = 'f' AND p.prosecdef
      AND p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype
      AND p.prolang = (SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')
      AND p.proconfig = ARRAY['search_path=pg_catalog']
      AND btrim(p.prosrc, E'\n\r ') = btrim($gate$
BEGIN
    IF EXISTS (SELECT 1 FROM ouf_mcp.d104_preexisting_batch WHERE analysis_id = NEW.analysis_id) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'D104_REQUIRES_NEW_ANALYSIS';
    END IF;
    RETURN NEW;
END;
$gate$, E'\n\r ')
), gate_trigger AS (
    SELECT t.oid
    FROM pg_catalog.pg_trigger AS t
    JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    JOIN gate_function AS f ON f.oid = t.tgfoid
    WHERE n.nspname = 'ouf_mcp' AND c.relname = 'analysis_batch_mandate'
      AND t.tgname = 'd104_new_analysis' AND t.tgenabled = 'A' AND NOT t.tgisinternal
      AND t.tgtype = 7 AND t.tgqual IS NULL
)
SELECT (SELECT count(*) FROM gate_table) = 1
   AND (SELECT count(*) FROM gate_function) = 1
   AND (SELECT count(*) FROM gate_trigger) = 1 AS approved_definition
\gset
\if :approved_definition
DO $trial$
DECLARE
    excluded_id char(64);
    denial text;
BEGIN
    SELECT excluded.analysis_id INTO excluded_id
    FROM ouf_mcp.d104_preexisting_batch AS excluded
    ORDER BY excluded.analysis_id LIMIT 1;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    BEGIN
        INSERT INTO ouf_mcp.analysis_batch_mandate (analysis_id) VALUES (excluded_id);
        RAISE EXCEPTION 'D104_EXCLUDED_BATCH_ACCEPTED';
    EXCEPTION WHEN SQLSTATE '55000' THEN
        GET STACKED DIAGNOSTICS denial = MESSAGE_TEXT;
        IF denial <> 'D104_REQUIRES_NEW_ANALYSIS' THEN
            RAISE EXCEPTION 'D104_EXCLUDED_BATCH_DENIAL_UNPROVEN';
        END IF;
    END;
END;
$trial$;
SELECT true AS d104_new_analyses_gate;
\else
SELECT false AS d104_new_analyses_gate;
\endif
\else
SELECT false AS d104_new_analyses_gate;
\endif

ROLLBACK;
