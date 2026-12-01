-- Read back the committed fence on the current writer.
SELECT NOT pg_catalog.pg_is_in_recovery() AND count(*) = 5 AS d104_batch_fenced
FROM pg_catalog.pg_trigger AS t
JOIN pg_catalog.pg_class AS c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = 'ouf_mcp' AND t.tgname = 'd104_batch_fenced'
  AND t.tgenabled = 'A' AND NOT t.tgisinternal AND (
      (c.relname IN ('analysis_batch_offer', 'analysis_batch_column', 'analysis_batch_mandate')
       AND t.tgtype = 62 AND t.tgfoid = 'ouf_mcp.d104_block_batch_write()'::regprocedure)
      OR (c.relname = 'profile_analysis_task' AND t.tgtype = 31
          AND t.tgfoid = 'ouf_mcp.d104_block_batch_legacy_task()'::regprocedure)
      OR (c.relname = 'profile_analysis' AND t.tgtype = 7 AND t.tgqual IS NOT NULL
          AND t.tgfoid = 'ouf_mcp.d104_block_batch_write()'::regprocedure)
  );
