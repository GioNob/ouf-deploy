-- Read after reconciliation, then again after the return. Never log the raw request or key.
SELECT jsonb_object_agg(r.request_id, jsonb_build_object(
    'state', r.state, 'recovery', r.recovery_state, 'subject', r.created_by_subject,
    'intent', r.intent, 'keyHash', r.idempotency_key_hash, 'legacy', r.request_fingerprint,
    'v2', r.provider_policy->'requestFingerprint', 'rollback', r.provider_policy->'legacyProviderIds',
    'mirrorResult', r.provider_policy#>>'{mirrorResidual,diagnostics,code}',
    'providers', r.provider_policy->'admittedProviderIds', 'generation', r.provider_policy->'frameGeneration',
    'digest', r.provider_policy->'frameDigest', 'attempts', r.attempt_count,
    'rowHash', encode(sha256(convert_to(to_jsonb(r)::text,'UTF8')), 'hex'),
    'terminal', CASE WHEN e.request_id IS NOT NULL AND i.state='OPEN'
      AND e.worker_generation+1=r.worker_generation AND r.completed_at IS NOT NULL
      AND r.attempt_count=e.attempt_count AND r.budget_deadline=e.budget_deadline
      AND r.last_error_code=e.last_error_code AND r.lease_until IS NULL
      AND e.state='PENDING' AND i.scope_subject=r.created_by_subject
      AND EXISTS (SELECT FROM ouf_sem.discovery_attempt a
                  WHERE a.request_id=r.request_id AND a.incident_id=e.incident_id
                    AND a.provider_id=i.provider_id AND a.completed_at IS NOT NULL AND a.outcome IS NOT NULL)
      THEN jsonb_build_object('generation',e.frame_generation,'from',e.recovery_state,
                              'incidentId',e.incident_id,'provider',i.provider_id,'code',i.code) END))
FROM ouf_sem.discovery_request r
LEFT JOIN ouf_sem.discovery_terminal_evidence e USING(request_id)
LEFT JOIN ouf_sem.discovery_incident i ON i.incident_id=e.incident_id
WHERE r.requested_artifact_type='CLASS' AND to_jsonb(r.preferred_languages)='["it"]'::jsonb;
