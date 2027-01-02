-- Run via the existing read-only observer on the new Onboarding database.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, ouf_authorization;
SET LOCAL timezone = 'UTC';
SET LOCAL statement_timeout = '10s';
WITH active AS (
    SELECT bundle_id, version, content_hash, bundle_payload::jsonb AS policy
    FROM active_policy_bundle JOIN policy_bundle USING (bundle_id, version)
)
SELECT jsonb_build_object(
    'completedAt', statement_timestamp(),
    'target', jsonb_build_object('database', current_database(), 'databaseOid', d.oid::text,
        'roleOid', d.datdba::text, 'marker', shobj_description(d.datdba, 'pg_authid')),
    'closed', (SELECT completed FROM bootstrap_latch WHERE singleton_key),
    'contentHash', (SELECT content_hash FROM active),
    'latest', (SELECT max(version) FROM policy_bundle WHERE bundle_id=(SELECT bundle_id FROM active)),
    'active', (SELECT policy FROM active),
    'roles', ARRAY(SELECT jsonb_build_object('tenant',tenant_id,'payload',payload) FROM role_catalogue),
    'bindings', ARRAY(SELECT jsonb_build_object('tenant',tenant_id,'issuer',issuer,'role',role_ref,
                 'revision',revision) FROM superadmin_binding),
    'bundle', (SELECT bundle_id FROM active),
    'version', (SELECT version FROM active))
FROM pg_database AS d WHERE d.datname=current_database();
COMMIT;
