-- Separate approved forward window, with both network fences still active.
BEGIN;
SET LOCAL lock_timeout = '5s';
DROP TRIGGER d104_batch_fenced ON ouf_mcp.analysis_batch_offer;
DROP TRIGGER d104_batch_fenced ON ouf_mcp.analysis_batch_column;
DROP TRIGGER d104_batch_fenced ON ouf_mcp.analysis_batch_mandate;
DROP TRIGGER d104_batch_fenced ON ouf_mcp.profile_analysis_task;
DROP TRIGGER d104_batch_fenced ON ouf_mcp.profile_analysis;
DROP FUNCTION ouf_mcp.d104_block_batch_write();
DROP FUNCTION ouf_mcp.d104_block_batch_legacy_task();
COMMIT;
