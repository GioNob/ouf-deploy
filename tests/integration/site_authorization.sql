-- psql -X -qAt -v ON_ERROR_STOP=1. One snapshot on the NEW application database.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog, ouf_authorization;
SELECT jsonb_build_object(
  'database', current_database(), 'databaseOid', d.oid::text, 'roleOid', d.datdba::text,
  'marker', shobj_description(d.datdba, 'pg_authid'),
  'closed', (SELECT completed FROM bootstrap_latch WHERE singleton_key),
  'bindings', ARRAY(SELECT jsonb_build_object('tenant',tenant_id,'issuer',issuer,'role',role_ref,
                  'revision',revision) FROM superadmin_binding),
  'registered', ARRAY(SELECT jsonb_build_object('ownerRef',owner_ref,'descriptor',descriptor)
                      FROM capability_descriptor_registry),
  'versions', (SELECT count(*) FROM policy_bundle),
  'active', (SELECT bundle_payload FROM active_policy_bundle JOIN policy_bundle USING(bundle_id,version)),
  'roles', ARRAY(SELECT jsonb_build_object('tenant',tenant_id,'payload',payload) FROM role_catalogue),
  'drafts', ARRAY(SELECT jsonb_build_object('id',draft_id,'revision',revision,'tenant',tenant_id,
                  'base',base_active_ref,'policy',payload) FROM policy_draft WHERE state='DRAFT'),
  'proposals', ARRAY(SELECT jsonb_build_object('id',proposal_id,'tenant',tenant_id,'base',base_active_ref,
                  'revision',revision,'hash',proposed_hash,'change',change_payload,'policy',proposed_policy,
                  'state',CASE WHEN state='PENDING' AND expires_at <= now() THEN 'EXPIRED' ELSE state END)
                  FROM permission_proposal WHERE state <> 'PUBLISHED' ORDER BY created_at,proposal_id)
) FROM pg_database d WHERE d.datname=current_database();
COMMIT;
