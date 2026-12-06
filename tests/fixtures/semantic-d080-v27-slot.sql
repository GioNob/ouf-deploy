-- Exercise the V27 owner and capacity functions on the populated database.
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
    installation constant text := 'd080-slot-probe';
    subject text;
BEGIN
    FOR attempt IN 1..2 LOOP
        request := gen_random_uuid();
        reservation_id := gen_random_uuid();
        subject := installation || '-' || attempt;
        INSERT INTO ouf_sem.discovery_request
            (request_id, requested_artifact_type, intent, state, created_by_subject)
            VALUES (request, 'CLASS', 'D-080 slot probe', 'PENDING', subject);
        SELECT * INTO STRICT job FROM ouf_sem.claim_discovery_owner_job(ARRAY[provider]);
        IF job.request_id <> request
            OR NOT ouf_sem.bind_discovery_owner(request, subject, provider) THEN
            RAISE EXCEPTION 'D080 V27 owner not bound to the probe request';
        END IF;
        dependency := ouf_sem.reserve_owner_dependency(request, job.worker_generation, provider, 'd080');
        IF dependency->>'admitted' IS DISTINCT FROM 'true' THEN
            RAISE EXCEPTION 'D080 V27 provider dependency not admitted';
        END IF;
        SELECT * INTO STRICT slot FROM ouf_sem.acquire_discovery_slot(
            request, job.worker_generation, provider, (dependency->>'generation')::bigint,
            installation, provider, 'd080', 1, 60, 300, 30, reservation_id, true);
        IF attempt = 1 THEN
            first_reservation := reservation_id;
            IF slot.status IS DISTINCT FROM 'ACQUIRED' THEN
                RAISE EXCEPTION 'D080 V27 first slot not acquired';
            END IF;
        ELSIF slot.status IS DISTINCT FROM 'WAIT' OR slot.remaining_ms <= 0 THEN
            RAISE EXCEPTION 'D080 V27 occupied slot did not defer the second request';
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
        RAISE EXCEPTION 'D080 V27 expected one reserved slot and one waiter';
    END IF;
END $$;
SELECT jsonb_agg(observation ORDER BY position) FROM d080_slot_result;
ROLLBACK;
