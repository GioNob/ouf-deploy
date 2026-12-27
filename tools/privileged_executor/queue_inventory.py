"""PostgreSQL readback. The private subject directory maps every pending row to its tenant."""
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
        live AS (SELECT tenant_id, epoch, publication_set_id, base_epoch, base_hash, mirror_hash
                 FROM ouf_sem.row_model_live_catalog l, input
                 WHERE l.tenant_id=(p->>'tenant') ORDER BY epoch DESC LIMIT 1)
        SELECT json_build_array(d.oid::text, o.catalog_hash, l.publication_set_id, o.state)
        FROM live l JOIN head USING(publication_set_id)
        JOIN ouf_sem.row_model_catalog_outbox o USING(tenant_id,epoch,publication_set_id)
        JOIN ouf_sem.ontopia_release r USING(publication_set_id), input, pg_database d
        WHERE d.datname=current_database() AND l.base_epoch=1 AND l.base_hash=(p->>'base')
          AND l.mirror_hash=(p->>'mirror') AND r.manifest_sha256=l.mirror_hash
          AND r.source_commit=(p->>'commit') AND o.destination_hash=(p->>'destination')
        """)
        need(len(rows) == 1, "MCP_CATALOGUE_DRIFT")
        database, live, publication, state = rows[0]
        manifest = dict(publicationSetId=publication, version="1", turtle="", valueMaps=[])
        need(database == oid and live == catalog_hash == "sha256:" + digest(manifest)
             and live != pin["base"] and state not in ("BLOCKED", "EXHAUSTED"), "MCP_CATALOGUE_DRIFT")
        need(state == "ACKED", "MCP_WORKER_PROOF_PENDING")

    def worker(self, since, *, expected=None):
        need("proof" in self.cfg, "WORKER_PROOF_PROFILE_REQUIRED")
        spec = self.cfg["proof"]
        # Only hex enters SQL text. The private proof stays on stdin, including for Docker exec events.
        binding = json.dumps(dict(spec, since=since), allow_nan=False).encode().hex()
        sql = f"""
        WITH input AS (SELECT convert_from(decode('{binding}', 'hex'), 'UTF8')::jsonb AS proof)
        SELECT to_json(r.request_id) FROM ouf_sem.discovery_request r CROSS JOIN input
        WHERE r.created_by_subject=(proof->>'subject') AND r.idempotency_key_hash=(proof->>'keyHash')
          AND r.request_fingerprint=(proof->>'fingerprint')
          AND extract(epoch from r.created_at) * 1000000 > (proof->>'since')::numeric
          AND r.state='SUCCEEDED' AND r.worker_generation>0
          AND EXISTS (SELECT 1 FROM ouf_sem.discovery_candidate c WHERE c.request_id=r.request_id
              AND c.provider_id=(proof->>'provider') AND c.canonical_uri=(proof->>'uri')
              AND octet_length(c.content_bytes)>0)
        """
        end = time.monotonic() + self.cfg["proofWaitSeconds"]
        while time.monotonic() < end:
            ids = self.query(sql)
            if expected is not None:
                need(ids == [expected], "WORKER_PROOF_DRIFT")
            if len(ids) == 1:
                return {"requestId": ids[0], "state": "SUCCEEDED"}
            time.sleep(2)
        need(False, "MCP_WORKER_PROOF_PENDING")
