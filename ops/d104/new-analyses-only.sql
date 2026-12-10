-- Run once on the writer after D-104 migrations 025–027, with all BATCH_V1 starts gated.
BEGIN;
SET LOCAL lock_timeout = '5s';
LOCK TABLE ouf_mcp.profile_analysis, ouf_mcp.analysis_batch_mandate IN SHARE ROW EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM ouf_mcp.analysis_batch_mandate) THEN
        RAISE EXCEPTION 'D104_NEW_ANALYSIS_GATE_REQUIRES_UNENROLLED_INSTALLATION';
    END IF;
END;
$$;

CREATE TABLE ouf_mcp.d104_preexisting_batch (analysis_id char(64) PRIMARY KEY);
REVOKE ALL ON TABLE ouf_mcp.d104_preexisting_batch FROM PUBLIC;
INSERT INTO ouf_mcp.d104_preexisting_batch
SELECT analysis_id FROM ouf_mcp.profile_analysis WHERE profile->>'mode' = 'BATCH_V1';

CREATE FUNCTION ouf_mcp.d104_require_new_analysis() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM ouf_mcp.d104_preexisting_batch WHERE analysis_id = NEW.analysis_id) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'D104_REQUIRES_NEW_ANALYSIS';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER d104_new_analysis BEFORE INSERT ON ouf_mcp.analysis_batch_mandate
FOR EACH ROW EXECUTE FUNCTION ouf_mcp.d104_require_new_analysis();
ALTER TABLE ouf_mcp.analysis_batch_mandate ENABLE ALWAYS TRIGGER d104_new_analysis;
COMMIT;
