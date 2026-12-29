-- Run via the existing read-only observer on the new Onboarding database.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, ouf_authorization;
SET LOCAL timezone = 'UTC';
SET LOCAL statement_timeout = '10s';
WITH active AS (
    SELECT bundle_id, version, bundle_payload::jsonb AS policy
    FROM active_policy_bundle JOIN policy_bundle USING (bundle_id, version)
), dates AS (
    SELECT 'grant' AS kind, item->>'validUntil' AS expiry
    FROM active, jsonb_array_elements(policy->'grants') AS item
    UNION ALL
    SELECT 'assignment', item->>'validUntil'
    FROM role_catalogue, jsonb_array_elements(payload::jsonb->'assignments') AS item
)
SELECT jsonb_build_object(
    'completedAt', statement_timestamp(),
    'target', jsonb_build_object('database', current_database(), 'databaseOid', d.oid::text,
        'roleOid', d.datdba::text, 'marker', shobj_description(d.datdba, 'pg_authid')),
\if :{?verify_policy}
    'active', (SELECT policy FROM active),
    'roles', ARRAY(SELECT jsonb_build_object('tenant',tenant_id,'payload',payload) FROM role_catalogue),
    'bindings', ARRAY(SELECT jsonb_build_object('tenant',tenant_id,'issuer',issuer,'role',role_ref,
                 'revision',revision) FROM superadmin_binding),
\endif
    'bundle', (SELECT bundle_id FROM active),
    'version', (SELECT version FROM active),
    'grants', (SELECT count(*) FROM dates WHERE kind='grant'),
    'assignments', (SELECT count(*) FROM dates WHERE kind='assignment'),
    'complete', (SELECT count(*) = count(expiry) AND count(DISTINCT expiry) = 1 FROM dates),
    'until', (SELECT min(expiry) FROM dates))
FROM pg_database AS d WHERE d.datname=current_database();
COMMIT;
