-- Exercise the V29 owner and capacity functions on the populated database.
-- Roll back only the two probe requests and their reservations.
BEGIN;
CREATE TEMP TABLE d080_slot_result (
    position integer GENERATED ALWAYS AS IDENTITY, observation jsonb
) ON COMMIT DROP;
DO $$
DECLARE
    job ouf_sem.discovery_request;
    request uuid;
    reservation_id uuid;
    first_reservation uuid;
    dependency jsonb;
    slot record;
    provider constant text := 'SCHEMA_GOV_IT';
    capacity ouf_sem.discovery_provider_capacity;
    config ouf_sem.discovery_capacity_version;
    subject text;
BEGIN
    IF NOT EXISTS (SELECT FROM ouf_sem.flyway_schema_history WHERE version = '29' AND success)
        OR NOT EXISTS (SELECT FROM ouf_sem.artifact_active_revision)
        OR NOT EXISTS (SELECT FROM ouf_sem.discovery_request WHERE state = 'SUCCEEDED')
        OR to_regclass('ouf_sem.discovery_assessment') IS NULL THEN
        RAISE EXCEPTION 'D080 populated V29 required';
    END IF;
    -- The V29 worker has already registered the adapter. A different
    -- installation or logical provider would be rejected as DRIFT.
    SELECT * INTO STRICT capacity FROM ouf_sem.discovery_provider_capacity
        WHERE adapter = provider;
    SELECT * INTO STRICT config FROM ouf_sem.discovery_capacity_version
        WHERE adapter = provider AND profile_version = capacity.profile_version;
    IF config.max_in_flight <> 1 THEN
        RAISE EXCEPTION 'D080 V29 expected a single fixture slot';
    END IF;
    FOR attempt IN 1..2 LOOP
        request := gen_random_uuid();
        reservation_id := gen_random_uuid();
        subject := 'd080-slot-probe-' || attempt;
        INSERT INTO ouf_sem.discovery_request
            (request_id, requested_artifact_type, intent, state, created_by_subject)
            VALUES (request, 'CLASS', 'D-080 slot probe', 'PENDING', subject);
        SELECT * INTO STRICT job FROM ouf_sem.claim_discovery_owner_job(ARRAY[provider], 120, 3600, 128);
        IF job.recovery_state IS DISTINCT FROM 'ACTIVE' OR job.recovery_attempt_limit IS DISTINCT FROM 128
            OR job.budget_deadline IS NULL OR NOT isfinite(job.budget_deadline) THEN
            RAISE EXCEPTION 'D080 V29 recovery budget missing';
        END IF;
        IF job.request_id <> request
            OR NOT ouf_sem.bind_discovery_owner(request, subject, provider) THEN
            RAISE EXCEPTION 'D080 V29 owner not bound to the probe request';
        END IF;
        dependency := ouf_sem.reserve_owner_dependency(request, job.worker_generation, provider, config.profile_version, 3600, 128);
        IF dependency->>'admitted' IS DISTINCT FROM 'true' THEN
            RAISE EXCEPTION 'D080 V29 provider dependency not admitted';
        END IF;
        SELECT * INTO STRICT slot FROM ouf_sem.acquire_discovery_slot(
            request, job.worker_generation, provider, (dependency->>'generation')::bigint,
            capacity.installation, capacity.logical_provider, config.profile_version,
            config.max_in_flight, config.slot_seconds, config.reconcile_seconds,
            config.wait_seconds, reservation_id, true);
        IF attempt = 1 THEN
            first_reservation := reservation_id;
            IF slot.status IS DISTINCT FROM 'ACQUIRED' THEN
                RAISE EXCEPTION 'D080 V29 first slot not acquired';
            END IF;
        ELSIF slot.status IS DISTINCT FROM 'WAIT' OR slot.remaining_ms <= 0 THEN
            RAISE EXCEPTION 'D080 V29 occupied slot did not defer the second request';
        END IF;
        INSERT INTO d080_slot_result (observation)
            SELECT jsonb_build_object('requestId', request, 'reservationId', reservation_id,
                'admission', slot.status, 'remainingMs', slot.remaining_ms);
    END LOOP;
    INSERT INTO d080_slot_result (observation)
        SELECT jsonb_build_object('occupancy', amount, 'firstReservation', first_reservation)
        FROM ouf_sem.discovery_slot_metrics
        WHERE metric = 'slotOccupancy' AND amount = 1
            AND EXISTS (SELECT FROM ouf_sem.discovery_provider_slot
                WHERE reservation = first_reservation AND outcome = 'RESERVED')
            AND (SELECT count(*) FROM ouf_sem.discovery_slot_waiter WHERE id = reservation_id) = 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'D080 V29 expected one reserved slot and one waiter';
    END IF;
END $$;
SELECT jsonb_agg(observation ORDER BY position) FROM d080_slot_result;
ROLLBACK;
