"""PostgreSQL readback. The private subject directory maps every pending row to its tenant."""
import hashlib
import json
import re
from pathlib import Path
import subprocess
import time

from mandate import digest, need

# Exact registry PR 48 projection (Git blob e8efb79269e4a9435e2b708edece0d4e097e4e36).
QUERY = Path(__file__).with_name("discovery-queue.sql").read_text(encoding="ascii").strip().removesuffix(";")
COLUMNS = ("owner_scope", "request_id", "state", "recovery_state", "attempt_count", "worker_generation",
           "lease_until", "next_attempt_at", "budget_started_at", "budget_deadline")
FIELDS = ("requestId", "state", "recoveryState", "attempts", "claimGeneration",
          "leaseUntil", "nextAttemptAt", "budgetStartedAt", "budgetDeadline")


def inventory(rows, tenants):
    result = []
    for subject, *values in rows:
        need(subject in tenants and len(values) == len(FIELDS), "QUEUE_SCOPE_UNPROVEN")
        result.append(dict(tenant=tenants[subject], **dict(zip(FIELDS, values))))
    return result


def review_rows(rows):
    return [{"ref": digest([row["tenant"], row["requestId"]]), **{k: row[k] for k in FIELDS if k != "requestId"}}
            for row in rows]


def permit(rows, policy, approved):
    need(rows == approved and (policy == "inventory" or not rows), "QUEUE_APPROVAL_DRIFT")
    need(all(row["state"] != "RUNNING" for row in rows), "CLAIM_IN_FLIGHT")


class Queue:
    def __init__(self, profile, docker_socket, *, peer=False):
        self.cfg = profile
        self.socket = docker_socket
        self.peer = peer

    def query(self, statement, *, deadline=None):
        c = self.cfg
        args = ["/usr/bin/docker", "exec", "-i", "-e", "PGOPTIONS=-cdefault_transaction_read_only=on",
                c["container"], "psql", "-X", "-w", "-q", "-P", "pager=off", "-v", "ON_ERROR_STOP=1",
                "-h", c["socket"], "-U", c["role"], "-d", c["database"], "-A", "-t"]
        if self.peer:
            # The separate cluster accepts only local postgres peer. Drop
            # privileges before reading any application tables.
            need(re.fullmatch("[a-z_][a-z0-9_]{0,62}", c["role"]), "QUEUE_PROFILE")
            args[3:3] = ["-u", "postgres"]
            args.extend(["-v", "VERBOSITY=verbose"])
            args[args.index("-U") + 1] = "postgres"
            statement = 'SET LOCAL ROLE "' + c["role"] + '";\n' + statement
        timeout = 15 if deadline is None else min(15, deadline - time.monotonic())
        need(timeout > 0, "INGRESS_WINDOW_EXPIRED")
        sql = ("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSET LOCAL row_security=off;\n"
               "SET LOCAL statement_timeout='5s';\nSET LOCAL timezone='UTC';\n" + statement + ";\nCOMMIT;\n")
        try:
            run = subprocess.run(args, input=sql.encode(), stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE if self.peer else subprocess.DEVNULL,
                                 env={"PATH": "/usr/bin:/bin", "DOCKER_HOST": "unix://" + self.socket},
                                 timeout=timeout, check=True)
        except subprocess.CalledProcessError as error:
            diagnostic, error.stderr = error.stderr, None
            if self.peer and re.search(rb"\b(08...|40...|53...|55P03|57014|57P0[123]):", diagnostic or b""):
                raise TimeoutError from None
            raise
        return [json.loads(line) for line in run.stdout.splitlines()]

    def snapshot(self, *, deadline=None):
        sql = (f"SELECT row_to_json(q) FROM ({QUERY}) AS q WHERE state IN ('PENDING','RUNNING') "
               "ORDER BY owner_scope, request_id")
        rows = self.query(sql, deadline=deadline)
        need(all(isinstance(r, dict) and set(r) == set(COLUMNS) for r in rows), "QUEUE_PROJECTION_DRIFT")
        return inventory(([r[k] for k in COLUMNS] for r in rows), self.cfg["subjectTenants"])

    def catalogue(self, pin, catalog_hash, oid):
        # Same head and ACK as site_profile.ontopia_check, on the new database only.
        binding = json.dumps(pin).encode().hex()
        rows = self.query(f"""
        WITH input AS (SELECT convert_from(decode('{binding}', 'hex'), 'UTF8')::jsonb AS p),
        head AS (SELECT publication_set_id FROM ouf_sem.semantic_publication_set
                 WHERE status='PUBLISHED' ORDER BY publication_no DESC LIMIT 1),
        live AS (SELECT tenant_id, epoch, publication_set_id, base_epoch, base_hash, mirror_hash, manifest
                 FROM ouf_sem.row_model_live_catalog l, input
                 WHERE l.tenant_id=(p->>'tenant') ORDER BY epoch DESC LIMIT 1)
        SELECT json_build_array(d.oid::text, o.catalog_hash, l.publication_set_id, o.state, o.last_error, l.manifest)
        FROM live l JOIN head USING(publication_set_id)
        JOIN ouf_sem.row_model_catalog_outbox o USING(tenant_id,epoch,publication_set_id)
        JOIN ouf_sem.ontopia_release r USING(publication_set_id), input, pg_database d
        WHERE d.datname=current_database() AND l.base_epoch=1 AND l.base_hash=(p->>'base')
          AND l.mirror_hash=(p->>'mirror') AND r.manifest_sha256=l.mirror_hash
          AND r.source_commit=(p->>'commit') AND o.destination_hash=(p->>'destination')
        """)
        need(len(rows) == 1 and len(rows[0]) == 6, "MCP_CATALOGUE_DRIFT")
        database, live, publication, state, error, raw = rows[0]
        # LiveCatalog stores the canonical UTF-8 manifest, including local value maps.
        # Its digest must also match the independently pinned MCP configuration.
        need(isinstance(raw, str) and database == oid and live != pin["base"]
             and live == catalog_hash == "sha256:" + hashlib.sha256(raw.encode()).hexdigest(),
             "MCP_CATALOGUE_DRIFT")
        manifest = json.loads(raw)
        need(isinstance(manifest, dict) and isinstance(manifest.get("valueMaps"), list)
             and manifest == dict(publicationSetId=publication, version="1", turtle="", valueMaps=manifest["valueMaps"])
             and state in ("READY", "CLAIMED", "BLOCKED", "EXHAUSTED", "ACKED")
             and not (state == "BLOCKED" and (error or "").startswith("HELD_")), "MCP_CATALOGUE_DRIFT")
        need(state == "ACKED", "MCP_WORKER_PROOF_PENDING")

    def worker(self, pin, frame, *, mixed=False):
        # Jackson serializes these arrays as compact UTF-8 (DiscoveryJobService).
        def fingerprint(values):
            return hashlib.sha256(json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()

        search = pin["search"]
        args = [search["kind"], search["intent"], ["it", "en"]]
        identity = fingerprint([frame["generation"], frame["digest"], pin["mirror"], *args[:2], search["iri"]])
        spec = dict(search, tenant=pin["tenant"], identity=identity, frame=frame, current=fingerprint(args))
        binding = json.dumps(spec).encode().hex()
        # DiscoverySelfcheck.observe requires local evidence even on a mixed site.
        # Recheck the active frame in the same snapshot as the latest attempt.
        rows = self.query(f"""
        WITH input AS (SELECT convert_from(decode('{binding}', 'hex'), 'UTF8')::jsonb AS p),
        latest AS (
          SELECT request_id, created_by_subject, state, worker_generation, requested_artifact_type,
                 intent, preferred_languages, request_fingerprint, idempotency_key_hash,
                 p, provider_policy AS policy, provider_policy->'selfcheck' AS check_info
          FROM ouf_sem.discovery_request r CROSS JOIN input
          WHERE created_by_subject='ouf-discovery-selfcheck'
            AND provider_policy->>'frameDigest'=p#>>'{{frame,digest}}'
            AND provider_policy->'frameGeneration'=p#>'{{frame,generation}}'
            AND provider_policy->'selfcheck'->>'digest'=p->>'identity'
          ORDER BY (provider_policy->'selfcheck'->>'attempt')::bigint DESC LIMIT 1)
        SELECT json_build_array(state, request_id, worker_generation, check_info->'attempt',
          requested_artifact_type=p->>'kind' AND intent=p->>'intent' AND preferred_languages=ARRAY['it','en']
          AND check_info->>'tenant'=p->>'tenant' AND check_info->>'digest'=p->>'identity'
          AND NOT (policy ? 'discoveryContext') AND policy->'admittedProviderIds'='["ONTOPIA_MIRROR"]'::jsonb
          AND NOT (policy ?| ARRAY['legacyProviderIds','v32ProviderId']) AND request_fingerprint=p->>'current'
          AND policy->'requestFingerprint'=jsonb_build_object('version',2,'sha256',p->>'current')
          AND idempotency_key_hash=encode(sha256(convert_to('selfcheck:v1:'||(p->>'identity')||':'||
              (check_info->>'attempt'),'UTF8')),'hex'),
          (SELECT min(c.content_hash) FROM ouf_sem.discovery_candidate c WHERE c.request_id=r.request_id
            AND c.provider_id='ONTOPIA_MIRROR' AND c.artifact_type=p->>'kind' AND c.canonical_uri=p->>'iri'
            AND octet_length(c.content_bytes)>0 AND c.content_hash=encode(sha256(c.content_bytes),'hex')),
          EXISTS(SELECT FROM ouf_sem.discovery_attempt a WHERE a.request_id=r.request_id
            AND a.scope_subject=r.created_by_subject AND a.provider_id='ONTOPIA_MIRROR'
            AND a.request_generation=r.worker_generation AND a.outcome='SUCCESS' AND a.completed_at IS NOT NULL)
          AND NOT EXISTS(SELECT FROM ouf_sem.discovery_attempt a WHERE a.request_id=r.request_id
            AND a.provider_id <> 'ONTOPIA_MIRROR')
          AND NOT EXISTS(SELECT FROM ouf_sem.discovery_candidate c WHERE c.request_id=r.request_id
            AND c.provider_id <> 'ONTOPIA_MIRROR')
          AND NOT EXISTS(SELECT FROM ouf_sem.discovery_job_traffic t WHERE t.request_id=r.request_id)
          AND EXISTS(SELECT FROM ouf_sem.audit_event e WHERE e.event_id=r.request_id
            AND e.detail_json->'sourceProviderIds'='["ONTOPIA_MIRROR"]'::jsonb
            AND e.event_type='DISCOVERY_COMPLETED' AND e.resource_type='DISCOVERY_REQUEST'
            AND e.resource_id=r.request_id::text AND e.subject_ref=r.created_by_subject))
        FROM latest r WHERE EXISTS(SELECT FROM ouf_sem.discovery_frame f
          WHERE f.state='ACTIVE' AND NOT f.urgent AND f.deadline IS NULL
          AND f.configuration_digest=p#>>'{{frame,digest}}' AND f.generation=(p#>>'{{frame,generation}}')::bigint
          AND (SELECT oid::text FROM pg_database WHERE datname=current_database())=p#>>'{{frame,oid}}')
        """)
        need(rows, "MCP_WORKER_PROOF_PENDING")
        need(len(rows) == 1 and len(rows[0]) == 7, "SELFCHECK_REQUEST_DRIFT")
        state, request, worker, attempt, valid, rdf, audit = rows[0]
        need(valid is True and request and type(attempt) is int and attempt > 0, "SELFCHECK_REQUEST_DRIFT")
        # DiscoverySelfcheck.observe schedules a new attempt after a failed or cancelled job.
        need(state not in ("PENDING", "RUNNING", "FAILED", "CANCELLED"), "MCP_WORKER_PROOF_PENDING")
        need(state == "SUCCEEDED", "SELFCHECK_REQUEST_FAILED")
        need(type(worker) is int and worker > 0, "SELFCHECK_WORKER_INVALID")
        need(rdf and re.fullmatch("[0-9a-f]{64}", rdf), "SELFCHECK_RDF_INVALID")
        need(audit is True, "SELFCHECK_AUDIT_MISSING")
        return digest([spec, rows[0]])
