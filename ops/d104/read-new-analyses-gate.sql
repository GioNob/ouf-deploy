-- Read catalog evidence only, on the MCP writer.
BEGIN READ ONLY;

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
), gate_trigger AS (
    SELECT t.oid
    FROM pg_catalog.pg_trigger AS t
    JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    JOIN gate_function AS f ON f.oid = t.tgfoid
    WHERE n.nspname = 'ouf_mcp' AND c.relname = 'analysis_batch_mandate'
      AND t.tgname = 'd104_new_analysis' AND t.tgenabled = 'A' AND NOT t.tgisinternal
      AND t.tgtype = 7 AND t.tgqual IS NULL -- ROW | BEFORE | INSERT, unconditional
), counts AS (
    SELECT (SELECT count(*) FROM gate_table) AS table_count,
           (SELECT count(*) FROM gate_function) AS function_count,
           (SELECT count(*) FROM gate_trigger) AS trigger_count
)
SELECT NOT pg_catalog.pg_is_in_recovery()
           AND table_count = 1 AND function_count = 1 AND trigger_count = 1 AS d104_new_analyses_gate,
       table_count, function_count, trigger_count
FROM counts;

COMMIT;
