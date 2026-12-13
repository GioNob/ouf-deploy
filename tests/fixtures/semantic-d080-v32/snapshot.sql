-- One snapshot while both application containers are stopped. Include all rows,
-- ciphertext, leases, deadlines, retry counters and the complete Flyway history.
WITH events AS (SELECT * FROM ouf_sem.row_model_catalog_outbox),
     checkpoints AS (SELECT * FROM ouf_sem.row_model_csv_checkpoint),
     pending AS (SELECT * FROM events WHERE epoch=2 AND state='READY' AND catalog_version='release-2'),
     revoked AS (SELECT * FROM checkpoints WHERE scope_hash='revoked' AND state='BLOCKED' AND page_count=0),
     baseline AS (SELECT * FROM events WHERE epoch=1 AND state='BASELINE' AND catalog_version='release-1')
SELECT jsonb_build_object(
    'pendingEvent', (SELECT event_id FROM pending),
    'attempts', (SELECT attempts FROM pending),
    'due', (SELECT next_at <= now() AND deadline > now() + interval '30 seconds' FROM pending),
    'counts', jsonb_build_object(
        'baseline', (SELECT count(*) FROM baseline),
        'pending', (SELECT count(*) FROM pending),
        'revoked', (SELECT count(*) FROM revoked),
        'paused', (SELECT count(*) FROM checkpoints WHERE scope_hash='paused' AND state='PAUSED' AND page_count=1),
        'proof', (SELECT count(*) FROM ouf_sem.row_model_codelist_proof),
        'pages', (SELECT count(*) FROM ouf_sem.row_model_csv_page WHERE scope_hash='paused' AND page_index=0)),
    'catalog', (SELECT jsonb_agg(to_jsonb(t)) FROM baseline t),
    'outbox', (SELECT jsonb_agg(to_jsonb(t) ORDER BY epoch) FROM events t),
    'revocations', (SELECT jsonb_agg(to_jsonb(t)) FROM revoked t),
    'csv', (SELECT jsonb_agg(to_jsonb(t) ORDER BY scope_hash) FROM checkpoints t),
    'proof', (SELECT jsonb_agg(to_jsonb(t)) FROM ouf_sem.row_model_codelist_proof t),
    'pages', (SELECT jsonb_agg(to_jsonb(t) ORDER BY scope_hash,page_index) FROM ouf_sem.row_model_csv_page t),
    'recovery', (SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]') FROM ouf_sem.row_model_catalog_recovery t),
    'flyway', (SELECT jsonb_agg(to_jsonb(t) ORDER BY installed_rank) FROM ouf_sem.flyway_schema_history t))
WHERE (SELECT count(*) FROM events)=2 AND (SELECT count(*) FROM checkpoints)=2
  AND (SELECT count(*) FROM ouf_sem.row_model_csv_page)=1
  AND (SELECT catalog_hash FROM baseline) <> (SELECT catalog_hash FROM pending);
