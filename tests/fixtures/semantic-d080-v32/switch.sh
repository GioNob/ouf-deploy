#!/usr/bin/env bash
# Sourced by the reviewed driver after fixture startup and function definitions.
set -euo pipefail

source "$here/row-model.sh"
create_app "$previous" "$old_id" -e OUF_SEM_REVIEW_BATCH_ENABLED=false \
  -e OUF_SEM_ROW_MODEL_ENABLED=false -e OUF_SEM_ROW_MODEL_REMOTE_ENABLED=false -e OUF_SEM_ROW_MODEL_V2_ENABLED=false
create_app "$candidate" "$new_id" -e OUF_SEM_REVIEW_BATCH_ENABLED=true \
  "${row_args[@]}"

observe() {
  local phase="$1" name="$2"
  [[ "$(docker inspect --format '{{.State.Running}}' "$name")" == false ]]
  checkpoint "$phase" "$name" "$old_history"
  docker inspect --format '{{json .Config.Env}}' "$name" | \
    jq -ce '[.[] | select(test("^OUF_SEM_ROW_MODEL_(REMOTE_|V2_)?ENABLED=")) | split("=")] |
      select(length == 3) | map({key:.[0],value:.[1]}) | from_entries' > "$trace/$phase.env.json"
  observe_rows "$phase"
  if [[ "$phase" != baseline ]]; then
    exhausted_retry_after > "$trace/$phase.incident.json"
  fi
}

migrate "$tmp/old-sql" "$old_id"
old_history="$(history)"
[[ "$(tail -1 <<<"$old_history")" == 32:V32__row_model_csv_checkpoint.sql:*:true ]]
checkpoint migrate-v32 "" "$old_history"
exercise "$previous" "$old_id" baseline
docker stop "$previous" >/dev/null
observe baseline "$previous"
for table in catalog_outbox catalog_recovery csv_checkpoint csv_page codelist_proof; do
  [[ "$(sql "select count(*) from ouf_sem.row_model_$table")" == 0 ]]
done

exercise "$candidate" "$new_id" candidate
wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=1 and state='BASELINE'"
docker exec "$candidate" java "${writer[@]}"
retry_after_request="$(docker exec "$fixture" node -p "require('/state/retry-after.json').requestId")"
[[ "$retry_after_request" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
publish_catalog 2
wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=2 and state='READY' and attempts>0"
docker stop "$candidate" >/dev/null
# Let the real backoff expire before #85 starts. No clock override or database repair.
wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=2 and state='READY' and next_at<=now()"
observe candidate "$candidate"

exercise "$previous" "$old_id" return 32
sleep 11  # Keep the application up for two additional five-second worker intervals.
[[ "$(docker inspect --format '{{.State.Running}}' "$previous")" == true ]]
docker stop "$previous" >/dev/null
observe return "$previous"
note "D-139 V32 return scenario finished. Receipt verification pending."
