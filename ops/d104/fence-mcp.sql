-- Execute on the MCP primary after isolating the batch listeners and draining workers.
BEGIN;
SET LOCAL lock_timeout = '5s';

CREATE FUNCTION ouf_mcp.d104_block_batch_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'D104_BATCH_FENCED';
END;
$$;

CREATE FUNCTION ouf_mcp.d104_block_batch_legacy_task() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    before_id ouf_mcp.profile_analysis_task.analysis_id%TYPE;
    after_id ouf_mcp.profile_analysis_task.analysis_id%TYPE;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        before_id := OLD.analysis_id;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        after_id := NEW.analysis_id;
    END IF;
    IF EXISTS (
        SELECT 1 FROM ouf_mcp.profile_analysis
        WHERE analysis_id IN (before_id, after_id) AND profile->>'mode' = 'BATCH_V1'
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'D104_BATCH_FENCED';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER d104_batch_fenced BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON ouf_mcp.analysis_batch_offer FOR EACH STATEMENT EXECUTE FUNCTION ouf_mcp.d104_block_batch_write();
CREATE TRIGGER d104_batch_fenced BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON ouf_mcp.analysis_batch_column FOR EACH STATEMENT EXECUTE FUNCTION ouf_mcp.d104_block_batch_write();
CREATE TRIGGER d104_batch_fenced BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON ouf_mcp.analysis_batch_mandate FOR EACH STATEMENT EXECUTE FUNCTION ouf_mcp.d104_block_batch_write();
CREATE TRIGGER d104_batch_fenced BEFORE INSERT OR UPDATE OR DELETE
ON ouf_mcp.profile_analysis_task FOR EACH ROW EXECUTE FUNCTION ouf_mcp.d104_block_batch_legacy_task();
CREATE TRIGGER d104_batch_fenced BEFORE INSERT ON ouf_mcp.profile_analysis FOR EACH ROW
WHEN (NEW.profile->>'mode' = 'BATCH_V1') EXECUTE FUNCTION ouf_mcp.d104_block_batch_write();

ALTER TABLE ouf_mcp.analysis_batch_offer ENABLE ALWAYS TRIGGER d104_batch_fenced;
ALTER TABLE ouf_mcp.analysis_batch_column ENABLE ALWAYS TRIGGER d104_batch_fenced;
ALTER TABLE ouf_mcp.analysis_batch_mandate ENABLE ALWAYS TRIGGER d104_batch_fenced;
ALTER TABLE ouf_mcp.profile_analysis_task ENABLE ALWAYS TRIGGER d104_batch_fenced;
ALTER TABLE ouf_mcp.profile_analysis ENABLE ALWAYS TRIGGER d104_batch_fenced;
COMMIT;
