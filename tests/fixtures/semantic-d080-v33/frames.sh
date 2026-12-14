#!/usr/bin/env bash
# Sourced after the isolated database, provider, issuer and both admitted images are ready.
set -euo pipefail
step="$D080_PREDECESSOR_PR"
urgent="${D080_URGENT:-false}"
[[ "$step" == 88a || ( "$step" == 88b && "$urgent" == false ) ]]
[[ "$D080_DRAIN_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]]
if [[ "$urgent" == true ]]; then [[ "$D080_URGENT_SECONDS" =~ ^[1-3]$ ]]; fi

scenario() { docker exec "$fixture" node /driver/scenario.mjs "$@"; }
stopped() { [[ "$(docker inspect --format '{{.State.Status}}' "$1")" == exited ]]; }
stop_app() {
  docker stop "$1" >/dev/null
  stopped "$1"
}
control() {
  local name="$1" worker="$2"
  [[ "$(docker inspect --format '{{.Image}}' "$name")" == "$new_id" ]]
  docker inspect --format '{{json .Config.Env}}' "$name" |
    jq -e --arg expected "OUF_DISCOVERY_WORKER_ENABLED=$worker" \
      'map(select(startswith("OUF_DISCOVERY_WORKER_ENABLED="))) == [$expected]' >/dev/null
  docker start "$name" >/dev/null
  scenario control
}
observe() {
  local phase="$1" name="$2" history="$3"
  stopped "$name"
  checkpoint "$phase" "$name" "$history"
  docker inspect --format '{{json .Config.Env}}' "$name" | jq -ce '
    [.[] | select(test("^OUF_(SEM_ROW_MODEL_(REMOTE_|V2_)?ENABLED|SEM_REVIEW_BATCH_ENABLED|ONTOPIA_MIRROR_ENABLED|DISCOVERY_WORKER_ENABLED|SCHEMA_GOV_ENABLED|SEM_DISCOVERY_SOURCE_POLICY)="))
      | split("=")] | select(length == 8) | map({key:.[0],value:.[1]}) | from_entries' > "$trace/$phase.env.json"
  if [[ "$step" == 88b && "$phase" != seed ]]; then
    observe_rows "$phase"
  else
    [[ "$(sql 'select count(*) from ouf_sem.row_model_catalog_outbox')" == 0 ]]
  fi
  if [[ "$phase" == candidate || "$phase" == return ]]; then
    exhausted_retry_after > "$trace/$phase.incident.json"
  fi
}
read_frame() {
  docker exec "$fixture" node /driver/drain.mjs "$1" "$g" "$2" "$D080_DRAIN_SECONDS"
}
calls() { docker exec "$fixture" sh -ec 'wc -l < /state/provider-calls'; }
quiet() {
  [[ "$(db_identity)" == "$database" && "$(sql "select ouf_sem.discovery_quiescent()
    from ouf_sem.discovery_drain_status where generation=$g and state='DRAINED' and urgent=$failed")" == t ]]
}
# One genuinely retryable request. Its next attempt becomes due with the failed poller still running.
pending_retry() {
  scenario urgent
  job="$(docker exec "$fixture" node -p "require('/state/urgent.json').requestId")"
  [[ "$job" =~ ^[0-9a-f-]{36}$ ]]
  for ((i=0;i<60;i++)); do
    if [[ "$(sql "select count(*) from ouf_sem.discovery_request where request_id='$job'
      and created_by_subject='urgent-agent' and state='PENDING' and recovery_state='RETRY_WAIT'
      and last_error_code='PROVIDER_HTTP_429' and attempt_count=1 and next_attempt_at>clock_timestamp()+interval '5 seconds'")" == 1 ]]; then
      before="$(calls)"
      return
    fi
    sleep 0.3
  done
  return 1
}
urgent_return() {
  local failure due
  failure="$(read_frame DRAIN_FAILED false)"
  [[ "$(sql "select deadline<=clock_timestamp() from ouf_sem.discovery_drain_status
    where generation=$g and state='DRAIN_FAILED' and not urgent")" == t ]]
  scenario freeze "$origin"
  [[ "$(sql "select ouf_sem.activate_discovery_frame($g,'LEGACY','ci-premature')")" == f ]]
  for ((i=0;i<45;i++)); do
    due="$(sql "select next_attempt_at+interval '2 seconds'<=clock_timestamp() from ouf_sem.discovery_request
      where request_id='$job' and state='PENDING' and recovery_state='RETRY_WAIT' and attempt_count=1")"
    [[ "$due" == t ]] && break
    sleep 1
  done
  [[ "$due" == t && "$(read_frame DRAIN_FAILED false)" == "$failure" ]]
  stop_app "$out"
  [[ "$(docker inspect --format '{{.Id}}' "$out")" == "$cid" ]]
  [[ "$before" == "$(calls)" ]]
  jq -e --argjson deadline "$deadline" --arg digest "$source" \
    '.deadline == $deadline and .configurationDigest == $digest' <<<"$failure" >/dev/null
  proof="$(printf 'ci-only:%s:%s:%s:%s:%s' "$g" "$deadline" "$source" "$cid" "$job" | sha256sum | cut -d' ' -f1)"
  [[ "$(sql "select ouf_sem.authorize_discovery_return($g,'$proof')")" == t ]]
  # Same isolated poller, no new producers. The service alone reconciles the job.
  control "$out" true
  jq -n --argjson failure "$failure" --arg proof "$proof" --arg job "$job" --argjson calls "$before" \
    '{failure:$failure,stopProof:$proof,requestId:$job,callsBefore:$calls}' > "$trace/failure.json"
}

# V33 owns the lock, absolute deadline, producer fence, quiescence predicate and events.
# The LEGACY generation has no HTTP endpoint of its own. Use #88 for both readings.
transition() {
  local role="$1" g="$2" out="$3" incoming="$4" seconds="$D080_DRAIN_SECONDS"
  local origin=candidate control_id
  if [[ "$role" == 46 ]]; then origin="$seed"; fi
  if [[ "$role" == 48 ]]; then origin=baseline; fi
  local failed=false initial first second target source cid deadline job before events proof=ordinary after=null
  cid="$(docker inspect --format '{{.Id}}' "$out")"
  initial="$(read_frame ACTIVE false)"
  source="$(jq -er .configurationDigest <<<"$initial")"
  if [[ "$role" == 46 ]]; then source=LEGACY; fi
  if [[ "$role" == 47 && "$urgent" == true ]]; then
    failed=true
    seconds="$D080_URGENT_SECONDS"
    pending_retry
  fi
  [[ "$(db_identity)" == "$database" ]]
  if [[ "$role" != 46 ]]; then
    local previous_role=46
    if [[ "$role" == 49 ]]; then previous_role=48; fi
    [[ "$source" == "$(jq -r .target "$trace/$previous_role.json")" ]]
  fi
  [[ "$(sql "select ouf_sem.begin_discovery_drain($g,$seconds,'ci-$role')
    from ouf_sem.discovery_frame where generation=$g and configuration_digest='$source' and state='ACTIVE'")" == t ]]
  deadline="$(sql "select floor(extract(epoch from deadline)*1000)::bigint from ouf_sem.discovery_frame where generation=$g")"
  if [[ "$role" == 46 ]]; then
    # V33 has installed the fence before the maintenance poller can start.
    [[ "$(sql "select count(*) from ouf_sem.discovery_drain_status where generation=0 and state='DRAINING'")" == 1 ]]
    stop_app "$out"
    out="$db-poller"
    control "$out" true
    cid="$(docker inspect --format '{{.Id}}' "$out")"
  fi
  if [[ "$failed" == true ]]; then urgent_return; fi
  first="$(read_frame DRAINED "$failed")"
  quiet
  scenario freeze "$origin"
  stop_app "$out"
  control "$incoming" false
  control_id="$(docker inspect --format '{{.Id}}' "$incoming")"
  [[ "$control_id" != "$cid" ]]
  second="$(read_frame DRAINED "$failed")"
  quiet
  jq -e --argjson first "$first" --argjson deadline "$deadline" --argjson initial "$initial" \
    '.deadline == $deadline and $first.deadline == $deadline and
      $first.configurationDigest == $initial.configurationDigest' <<<"$second" >/dev/null
  target="$(jq -er .configurationDigest <<<"$second")"
  if [[ "$role" == 47 ]]; then target=LEGACY; fi
  if [[ "$role" == 46 || "$role" == 47 ]]; then
    [[ "$(jq -r .configurationDigest <<<"$second")" == "$(jq -r .configurationDigest <<<"$first")" ]]
  elif [[ "$role" == 49 ]]; then
    [[ "$target" == "$(jq -r .target "$trace/46.json")" ]]
  else
    [[ "$target" != "$source" ]]
  fi
  stopped "$out"
  [[ "$(sql "select ouf_sem.activate_discovery_frame($g,'$target','ci-$role')
    from ouf_sem.discovery_frame f where generation=$g and urgent=$failed and configuration_digest='$source'
    and exists(select from ouf_sem.discovery_frame_event e where e.generation=f.generation
      and e.action='BEGIN' and e.decision_ref='ci-$role' and e.deadline=f.deadline)
    and (not urgent or exists(select from ouf_sem.discovery_frame_event e where e.generation=f.generation
      and e.action='URGENT' and e.decision_ref='$proof'))")" == t ]]
  stop_app "$incoming"
  [[ "$(sql "select ouf_sem.discovery_quiescent() from ouf_sem.discovery_frame
    where generation=$g+1 and state='ACTIVE' and not urgent and configuration_digest='$target'")" == t ]]
  events="$(sql "select jsonb_object_agg(action,decision_ref) from ouf_sem.discovery_frame_event where generation=$g")"
  if [[ "$failed" == true ]]; then after="$(calls)"; [[ "$after" == "$before" ]]; fi
  jq -n --argjson initial "$initial" --argjson first "$first" --argjson second "$second" \
    --argjson deadline "$deadline" --argjson seconds "$seconds" --argjson events "$events" \
    --arg source "$source" --arg target "$target" --arg stopped "$cid" --arg control "$control_id" --argjson callsAfter "$after" \
    '{initial:$initial,first:$first,second:$second,deadline:$deadline,maxSeconds:$seconds,events:$events,
      source:$source,target:$target,stopped:$stopped,control:$control,callsAfter:$callsAfter}' > "$trace/$role.json"
  note "D-141 $role generation $g DRAINED twice, urgent=$failed, successor activated"
}

legacy_empty() {
  [[ "$(sql "begin; select count(*) from ouf_sem.claim_discovery_owner_job(array['SCHEMA_GOV_IT']::text[]);
    select count(*) from ouf_sem.claim_discovery_job('ci-predecessor',120); rollback")" == $'0\n0' ]]
}
snapshot_frame_jobs() {
  sql "$(cat "$here/jobs.sql")"
}
common=(-e OUF_SEM_REVIEW_BATCH_ENABLED=true -e OUF_SEM_DISCOVERY_SOURCE_POLICY=MIRROR_THEN_NATIONAL)
off=(-e OUF_ONTOPIA_MIRROR_ENABLED=false -e OUF_SEM_ROW_MODEL_ENABLED=false
     -e OUF_SEM_ROW_MODEL_REMOTE_ENABLED=false -e OUF_SEM_ROW_MODEL_V2_ENABLED=false)
worker=(-e OUF_DISCOVERY_WORKER_ENABLED=true)
off_frame=(-e OUF_DISCOVERY_WORKER_FRAME_ID=ci-88-off "${common[@]}" "${off[@]}")
create_app "$previous" "$old_id" "${common[@]}" "${off[@]}" "${worker[@]}"
create_app "$db-control" "$new_id" "${off_frame[@]}" -e OUF_DISCOVERY_WORKER_ENABLED=false
create_app "$db-poller" "$new_id" "${off_frame[@]}" "${worker[@]}"
seed=baseline
if [[ "$step" == 88b ]]; then
  seed=seed
  source "$here/row-model.sh"
  create_app "$db-off" "$new_id" "${off_frame[@]}" "${worker[@]}"
  create_app "$db-mirror" "$new_id" "${common[@]}" -e OUF_DISCOVERY_WORKER_FRAME_ID=ci-88-on \
    -e OUF_DISCOVERY_WORKER_ENABLED=false -v "$switch_dir:/switch:ro" \
    -e OUF_ONTOPIA_MIRROR_ENABLED=true -e OUF_ONTOPIA_SNAPSHOT_DIRECTORY=/switch/mirror \
    -e OUF_ONTOPIA_MANIFEST_SHA256="$mirror_pin"
  create_app "$candidate" "$new_id" "${common[@]}" -e OUF_DISCOVERY_WORKER_FRAME_ID=ci-88-on \
    "${worker[@]}" "${row_args[@]}"
else
  create_app "$candidate" "$new_id" "${off_frame[@]}" "${worker[@]}"
fi

migrate "$tmp/old-sql" "$old_id"
old_history="$(history)"
[[ "$(tail -1 <<<"$old_history")" == 32:V32__row_model_csv_checkpoint.sql:*:true ]]
checkpoint migrate-v32 "" "$old_history"
exercise "$previous" "$old_id" "$seed" 32
stop_app "$previous"
observe "$seed" "$previous" "$old_history"
# Only the exhausted V28 pause remains. V33 bootstraps LEGACY for this case.
[[ "$(sql "select count(*) from ouf_sem.discovery_request where state in ('PENDING','RUNNING')")" == 1 ]]
migrate "$tmp/new-sql" "$new_id"
new_history="$(history)"
[[ "$new_history" == "$old_history"* && "$(tail -1 <<<"$new_history")" == 33:V33__discovery_frame.sql:*:true ]]
checkpoint migrate-v33 "" "$new_history"
control "$db-control" false
transition 46 0 "$db-control" "$db-control"
if [[ "$step" == 88b ]]; then
  exercise "$db-off" "$new_id" baseline 33
  transition 48 1 "$db-off" "$db-mirror"
  observe baseline "$db-off" "$new_history"
fi
exercise "$candidate" "$new_id" candidate 33
retry_after_request="$(docker exec "$fixture" node -p "require('/state/retry-after.json').requestId")"
[[ "$retry_after_request" =~ ^[0-9a-f-]{36}$ ]]
incident="$(exhausted_retry_after)"
[[ -n "$incident" ]]
if [[ "$step" == 88b ]]; then
  wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=1 and state='BASELINE'"
  docker exec "$candidate" java "${writer[@]}"
  publish_catalog 2
  wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=2 and state='READY' and attempts>0"
  transition 49 2 "$candidate" "$db-control"
  wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=2 and state='READY' and next_at<=now()"
else
  transition 47 1 "$candidate" "$db-control"
  legacy_empty
fi
[[ "$incident" == "$(exhausted_retry_after)" ]]
observe candidate "$candidate" "$new_history"
snapshot_frame_jobs > "$trace/candidate.jobs.json"
if [[ "$step" == 88b ]]; then
  exercise "$db-off" "$new_id" return 33
  sleep 11
  stop_app "$db-off"
  observe return "$db-off" "$new_history"
else
  exercise "$previous" "$old_id" return 32
  stop_app "$previous"
  legacy_empty
  observe return "$previous" "$new_history"
fi
[[ "$(sql 'select ouf_sem.discovery_quiescent()')" == t ]]
snapshot_frame_jobs > "$trace/return.jobs.json"
