#!/usr/bin/env bash
# Sourced after the isolated database, provider, issuer and both admitted images are ready.
set -Eeuo pipefail
# Any failure prints where it happened and the observed frame, drain and request
# state, so a red run is diagnosable from its log alone (no silent exit 1).
d080_diagnose() {
  local rc=$? line=$1 cmd=$2 query
  trap - ERR; set +e
  echo "::error::D-080 frames.sh line $line (rc $rc): $cmd" >&2
  if declare -F sql >/dev/null; then
    for query in \
      "select row_to_json(f) from ouf_sem.discovery_frame f" \
      "select row_to_json(s) from ouf_sem.discovery_drain_status s" \
      "select jsonb_build_object('id',request_id,'subject',created_by_subject,'state',state,
         'recovery',recovery_state,'code',last_error_code,'attempts',attempt_count,
         'next',next_attempt_at) from ouf_sem.discovery_request"; do
      echo "-- $query" >&2; sql "$query" >&2 2>&1
    done
  fi
  docker ps -a --format '{{.Names}} {{.Image}} {{.Status}}' >&2
  exit "$rc"
}
trap 'd080_diagnose "$LINENO" "$BASH_COMMAND"' ERR
step="$D080_PREDECESSOR_PR"
urgent="${D080_URGENT:-false}"
base_id="$new_id"
base_sql="$tmp/new-sql"
forward_b=48
return_b=49
changing=false
if [[ "$step" == pair ]]; then
  changing=true
  step=88b
  forward_b=47
  return_b=48
  base_sql="$tmp/base-sql"
  mkdir "$base_sql"
  base_id="$(python3 "$here/images.py" "$root/target/baseline" "$base_sql" candidate)"
  [[ "$base_id" != "$new_id" && "$base_id" != "$old_id" ]]
fi
[[ "$step" == 88a || ( "$step" == 88b && "$urgent" == false ) ]]
[[ "$D080_DRAIN_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]]
[[ "$D080_TEST_TIMEOUT_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]]
[[ "$D080_RECOVERY_BUDGET_SECONDS" =~ ^[1-9][0-9]{0,4}$ ]]
[[ "$D080_RETRY_AFTER_SECONDS" =~ ^[1-9][0-9]{0,4}$ && "$D080_DISCOVERY_RETRY_AFTER_SECONDS" =~ ^[1-9][0-9]?$ ]]
(( D080_DISCOVERY_RETRY_AFTER_SECONDS < D080_RECOVERY_BUDGET_SECONDS &&
   5 < D080_RETRY_AFTER_SECONDS && D080_RETRY_AFTER_SECONDS < D080_RECOVERY_BUDGET_SECONDS &&
   D080_RETRY_AFTER_SECONDS < D080_DRAIN_SECONDS ))
if [[ "$urgent" == true ]]; then
  [[ "$D080_URGENT_SECONDS" =~ ^[1-3]$ && "$D080_URGENT_TEST_TIMEOUT_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]]
  [[ "$D080_RECONCILE_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]]
  [[ "$D080_RETRY_OBSERVATION_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]]
fi

scenario() { docker exec "$fixture" node /driver/scenario.mjs "$@"; }
stopped() { [[ "$(docker inspect --format '{{.State.Status}}' "$1")" == exited ]]; }
stop_app() {
  docker stop "$1" >/dev/null
  stopped "$1"
}
control() {
  local name="$1" worker="$2" expected="$base_id"
  if [[ "$name" == "$db-mirror" ]]; then expected="$new_id"; fi
  [[ "$(docker inspect --format '{{.Image}}' "$name")" == "$expected" ]]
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
# Epoch microseconds stay exact through PostgreSQL, jq and the receipt.
epoch_us="(extract(epoch from clock_timestamp())*1000000)::bigint"
pg_now() { sql "select $epoch_us"; }
read_frame() {
  docker exec "$fixture" node /driver/drain.mjs "$1" "$g" "$2"
}
# Stop even when the first matching GET is late. The HTTP transport also has
# a per-request abort, independent of all PostgreSQL acceptance bounds.
wait_frame() {
  local expected="$1" urgent_flag="$2" limit="$3" state
  while :; do
    observation="$(read_frame "$expected" "$urgent_flag")"
    observed_us="$(pg_now)"
    (( observed_us <= limit )) || { echo "D-141 $expected timeout" >&2; return 1; }
    state="$(jq -er .state <<<"$observation")"
    if [[ "$state" == "$expected" ]]; then return 0; fi
    sleep 0.35
  done
}
calls() { docker exec "$fixture" sh -ec 'wc -l < /state/provider-calls'; }
quiet() {
  [[ "$(db_identity)" == "$database" && "$(sql "select ouf_sem.discovery_quiescent()
    from ouf_sem.discovery_drain_status where generation=$g and state='DRAINED' and urgent=$failed")" == t ]]
}
# Use the same transient provider as the normal phase, but leave enough time
# to perform the replay and admission check before the second attempt.
pending_retry() {
  local phase=pending subject="$D080_PENDING_SUBJECT" limit now
  if [[ "$failed" == true ]]; then phase=urgent; subject="$D080_URGENT_SUBJECT"; fi
  [[ "$subject" =~ ^mcp-discovery-v1:[0-9a-f]{64}$ ]]
  scenario "$phase"
  job="$(docker exec "$fixture" node -p "require('/state/pending.json').requestId")"
  [[ "$job" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
  note "D-141 $role waiting for RETRY_WAIT request_id=$job created_by_subject=$subject"
  now="$(pg_now)"
  limit=$(( now + test_timeout * 1000000 ))
  while :; do
    retry="$(sql "select jsonb_build_object('requestId',request_id,'state',state,
      'subject',created_by_subject,'budgetUs',(extract(epoch from budget_deadline)*1000000)::bigint,
      'recovery',recovery_state,'code',last_error_code,'attempts',attempt_count,
      'dueUs',(extract(epoch from next_attempt_at)*1000000)::bigint)
      from ouf_sem.discovery_request where request_id='$job' and created_by_subject='$subject'
      and state='PENDING' and recovery_state='RETRY_WAIT' and last_error_code='PROVIDER_HTTP_429'
      and attempt_count=1 and next_attempt_at<budget_deadline
      and next_attempt_at>clock_timestamp()+interval '5 seconds'")"
    now="$(pg_now)"
    (( now <= limit )) || return 1
    if [[ -n "$retry" ]]; then break; fi
    sleep 0.3
  done
  due_us="$(jq -er .dueUs <<<"$retry")"
  [[ "$due_us" =~ ^[1-9][0-9]+$ ]]
  if [[ "$failed" == true ]]; then before="$(calls)"; fi
  # Only immutable fields: the pending attempt and paused rows will change.
  pre="$(sql "select jsonb_build_object('atUs',$epoch_us,'generation',generation,'state',state,
    'jobs',(select jsonb_object_agg(request_id,jsonb_build_object(
      'keyHash',idempotency_key_hash,'legacy',request_fingerprint,
      'v2',provider_policy->'requestFingerprint','rollback',provider_policy->'legacyProviderIds',
      'generation',provider_policy->'frameGeneration','digest',provider_policy->'frameDigest'))
      from ouf_sem.discovery_request))
    from ouf_sem.discovery_frame where generation=$g and configuration_digest='$source' and state='ACTIVE'")"
  jq -e --arg id "$job" '.jobs[$id] != null' <<<"$pre" >/dev/null
}
freeze_draining() {
  local start end checked condition=true
  start="$(read_frame DRAINING false)"
  scenario freeze "$origin"
  end="$(read_frame DRAINING false)"
  if [[ "$role" != 46 ]]; then
    condition="exists(select from ouf_sem.discovery_request where request_id='$job' and state='PENDING'
      and recovery_state='RETRY_WAIT' and attempt_count=1
      and (extract(epoch from next_attempt_at)*1000000)::bigint=$due_us)"
  fi
  checked="$(sql "select $epoch_us from ouf_sem.discovery_drain_status
    where generation=$g and state='DRAINING' and not urgent and $condition")"
  [[ "$checked" =~ ^[1-9][0-9]+$ ]]
  if [[ "$role" != 46 ]]; then (( checked < due_us )); fi
  freeze="$(docker exec "$fixture" cat /state/freeze.json |
    jq -ce --argjson start "$start" --argjson finish "$end" --argjson checked "$checked" \
      '. + {before:$start,after:$finish,checkedUs:$checked}')"
}
urgent_return() {
  local failure due_checked reconcile_start
  wait_frame DRAIN_FAILED false "$test_limit"
  failure="$observation"
  local failed_us="$observed_us"
  local observation_limit=$(( failed_us + D080_RETRY_OBSERVATION_SECONDS * 1000000 ))
  (( deadline_us <= failed_us && failed_us < due_us ))
  (( due_us + 2000000 <= observation_limit ))
  [[ "$(sql "select deadline<=clock_timestamp() from ouf_sem.discovery_drain_status
    where generation=$g and state='DRAIN_FAILED' and not urgent")" == t ]]
  scenario freeze "$origin"
  [[ "$(sql "select ouf_sem.activate_discovery_frame($g,'LEGACY','ci-premature')")" == f ]]
  while :; do
    due_checked="$(sql "select $epoch_us from ouf_sem.discovery_request
      where request_id='$job' and state='PENDING' and recovery_state='RETRY_WAIT' and attempt_count=1
      and (extract(epoch from next_attempt_at)*1000000)::bigint=$due_us")"
    [[ "$due_checked" =~ ^[1-9][0-9]+$ ]]
    (( due_checked <= observation_limit ))
    if (( due_checked >= due_us + 2000000 )); then break; fi
    sleep 0.5
  done
  [[ "$(read_frame DRAIN_FAILED false)" == "$failure" ]]
  stop_app "$out"
  [[ "$(docker inspect --format '{{.Id}}' "$out")" == "$cid" ]]
  [[ "$before" == "$(calls)" ]]
  jq -e --argjson deadline "$deadline" --arg digest "$source" \
    '.deadline == $deadline and .configurationDigest == $digest' <<<"$failure" >/dev/null
  proof="$(printf 'ci-only:%s:%s:%s:%s:%s' "$g" "$deadline" "$source" "$cid" "$job" | sha256sum | cut -d' ' -f1)"
  reconcile_start="$(pg_now)"
  [[ "$(sql "select ouf_sem.authorize_discovery_return($g,'$proof')")" == t ]]
  first_limit=$(( reconcile_start + D080_RECONCILE_SECONDS * 1000000 ))
  urgent_timing="$(jq -n --argjson failed "$failed_us" --argjson checked "$due_checked" \
    --argjson start "$reconcile_start" --argjson seconds "$D080_RECONCILE_SECONDS" \
    --argjson window "$D080_RETRY_OBSERVATION_SECONDS" \
    '{failedUs:$failed,dueCheckedUs:$checked,retryObservationSeconds:$window,
      reconcileStartUs:$start,reconcileSeconds:$seconds}')"
  # Same isolated poller, no new producers. The service alone reconciles the job.
  control "$out" true
  jq -n --argjson failure "$failure" --arg proof "$proof" --arg job "$job" --argjson calls "$before" \
    '{failure:$failure,stopProof:$proof,requestId:$job,callsBefore:$calls}' > "$trace/failure.json"
}

# Reuse A2's SELECT verbatim. Compare both independent reads with the fixture
# oracle before activation, including the original BEGIN and the optional URGENT.
sql_observation() {
  sql "$drain_query" | jq -ce --argjson generation "$g" --argjson urgent "$failed" \
    --argjson deadline "$deadline_us" --arg decision "ci-$role" --arg proof "$proof" --arg db "$source" '
      select(.state == "DRAINED" and .generation == $generation and .urgent == $urgent
         and .deadlineUs == $deadline and .databaseConfigurationDigest == $db
         and .beginDecision == $decision and .urgentEvent == (if $urgent then $proof else null end))'
}

# V33 owns the lock, absolute deadline, producer fence, quiescence predicate and events.
# The LEGACY generation has no HTTP endpoint of its own. Use #88 for both readings.
transition() {
  local role="$1" g="$2" out="$3" incoming="$4" seconds="$D080_DRAIN_SECONDS"
  local origin=candidate control_id first_sql second_sql calculation
  if [[ "$role" == 46 ]]; then origin="$seed"; fi
  if [[ "$role" == "$forward_b" ]]; then origin=baseline; fi
  local failed=false initial first second target source cid deadline job before events proof=ordinary after=null
  cid="$(docker inspect --format '{{.Id}}' "$out")"
  initial="$(read_frame ACTIVE false)"
  source="$(jq -er .configurationDigest <<<"$initial")"
  if [[ "$role" == 46 ]]; then source=LEGACY; fi
  local test_timeout="$D080_TEST_TIMEOUT_SECONDS" test_limit first_limit first_us second_us
  local before_us after_us deadline_us due_us observed_us observation freeze=null urgent_timing='{}'
  local retry=null pre=null stamps
  if [[ "$role" == 47 && "$urgent" == true ]]; then
    failed=true
    seconds="$D080_URGENT_SECONDS"
    test_timeout="$D080_URGENT_TEST_TIMEOUT_SECONDS"
  fi
  [[ "$(db_identity)" == "$database" ]]
  if [[ "$role" != 46 ]]; then
    local previous_role=46
    if [[ "$role" == "$return_b" ]]; then previous_role="$forward_b"; fi
    [[ "$source" == "$(jq -r .target "$trace/$previous_role.json")" ]]
    pending_retry
  fi
  # The same psql command brackets BEGIN on the server, excluding client latency.
  stamps="$(sql "select (extract(epoch from statement_timestamp())*1000000)::bigint;
    select ouf_sem.begin_discovery_drain($g,$seconds,'ci-$role')
      from ouf_sem.discovery_frame where generation=$g and configuration_digest='$source' and state='ACTIVE';
    select $epoch_us;
    select (extract(epoch from deadline)*1000000)::bigint
      from ouf_sem.discovery_frame where generation=$g and configuration_digest='$source'")"
  local -a lines
  mapfile -t lines <<<"$stamps"
  [[ "${#lines[@]}" == 4 && "${lines[1]}" == t ]]
  before_us="${lines[0]}"
  after_us="${lines[2]}"
  deadline_us="${lines[3]}"
  (( before_us + seconds * 1000000 <= deadline_us && deadline_us <= after_us + seconds * 1000000 ))
  deadline=$(( deadline_us / 1000 ))
  test_limit=$(( before_us + test_timeout * 1000000 ))
  if [[ "$failed" == true ]]; then
    urgent_return
  else
    first_limit=$deadline_us
    if (( test_limit < first_limit )); then first_limit=$test_limit; fi
    freeze_draining
  fi
  if [[ "$role" == 46 ]]; then
    # The LEGACY pause keeps the generation open until the maintenance poller starts.
    stop_app "$out"
    out="$db-poller"
    control "$out" true
    cid="$(docker inspect --format '{{.Id}}' "$out")"
  fi
  wait_frame DRAINED "$failed" "$first_limit"
  first="$observation"
  first_sql="$(sql_observation)"
  first_us="$observed_us"
  quiet
  scenario freeze "$origin"
  stop_app "$out"
  if [[ "$changing" == true && "$role" == "$forward_b" ]]; then
    observe baseline "$db-off" "$new_history"
    # migrate compiles its helper in place. Keep the measured B mounts immutable.
    mkdir "$tmp/target-sql"
    cp -R "$tmp/new-sql/sql" "$tmp/new-sql/lib" "$tmp/target-sql/"
    migrate "$tmp/target-sql" "$new_id"
    new_history="$(history)"
    checkpoint migrate-target "" "$new_history"
  elif [[ "$changing" == true && "$role" == "$return_b" ]]; then
    case "$D080_MATERIALS" in
      missing) mv "$switch_dir" "$tmp/unavailable" ;;
      corrupt) printf '%s' broken > "$switch_dir/mirror/manifest.json"
               [[ "$(sha256sum "$switch_dir/mirror/manifest.json" | cut -d' ' -f1)" != "$mirror_pin" ]] ;;
      *) exit 1 ;;
    esac
    printf '%s\n' "$D080_MATERIALS" > "$trace/materials"
  fi
  control "$incoming" false
  control_id="$(docker inspect --format '{{.Id}}' "$incoming")"
  [[ "$control_id" != "$cid" ]]
  second="$(read_frame DRAINED "$failed")"
  second_us="$(pg_now)"
  second_sql="$(sql_observation)"
  [[ "$first_sql" == "$second_sql" ]]
  calculation="$(cat "$tmp/$incoming.digest")"
  jq -e --arg cid "$control_id" --argjson http "$second" '
    .cid == $cid and .localConfigurationDigest == $http.configurationDigest' <<<"$calculation" >/dev/null
  if [[ "$failed" == false ]]; then (( second_us <= test_limit )); fi
  jq -e '.state == "DRAINED"' <<<"$second" >/dev/null
  quiet
  jq -e --argjson first "$first" --argjson deadline "$deadline" --argjson initial "$initial" \
    '.deadline == $deadline and $first.deadline == $deadline and
      $first.configurationDigest == $initial.configurationDigest' <<<"$second" >/dev/null
  target="$(jq -er .configurationDigest <<<"$second")"
  if [[ "$role" == 47 && "$step" == 88a ]]; then target=LEGACY; fi
  if [[ "$role" == 46 || "$step" == 88a ]]; then
    [[ "$(jq -r .configurationDigest <<<"$second")" == "$(jq -r .configurationDigest <<<"$first")" ]]
  elif [[ "$role" == "$return_b" ]]; then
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
    --argjson firstSQL "$first_sql" --argjson secondSQL "$second_sql" --argjson calculation "$calculation" \
    --argjson deadline "$deadline" --argjson seconds "$seconds" --argjson events "$events" \
    --arg source "$source" --arg target "$target" --arg stopped "$cid" --arg control "$control_id" --argjson callsAfter "$after" \
    --argjson start "$before_us" --argjson finish "$after_us" --argjson deadlineUs "$deadline_us" \
    --argjson timeout "$test_timeout" --argjson firstUs "$first_us" --argjson secondUs "$second_us" \
    --argjson urgentTiming "$urgent_timing" --argjson freeze "$freeze" --argjson retry "$retry" --argjson pre "$pre" \
    '{initial:$initial,first:$first,second:$second,firstSQL:$firstSQL,secondSQL:$secondSQL,
      calculation:$calculation,deadline:$deadline,maxSeconds:$seconds,events:$events,
      timing:({beforeUs:$start,afterUs:$finish,deadlineUs:$deadlineUs,testTimeoutSeconds:$timeout,
        firstUs:$firstUs,secondUs:$secondUs} + $urgentTiming),freeze:$freeze,retry:$retry,preDrain:$pre,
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
common=(-e OUF_SEM_REVIEW_BATCH_ENABLED=true -e OUF_SEM_DISCOVERY_SOURCE_POLICY=MIRROR_THEN_NATIONAL
        -e "OUF_SEM_DISCOVERY_RECOVERY_BUDGET=${D080_RECOVERY_BUDGET_SECONDS}s")
rows_off=(-e OUF_SEM_ROW_MODEL_ENABLED=false -e OUF_SEM_ROW_MODEL_REMOTE_ENABLED=false
          -e OUF_SEM_ROW_MODEL_V2_ENABLED=false)
off=(-e OUF_ONTOPIA_MIRROR_ENABLED=false "${rows_off[@]}")
worker=(-e OUF_DISCOVERY_WORKER_ENABLED=true)
off_frame=(-e OUF_DISCOVERY_WORKER_FRAME_ID=ci-88-off "${common[@]}" "${off[@]}")
create_app "$previous" "$old_id" "${common[@]}" "${off[@]}" "${worker[@]}"
# The digest controls use the A2 channels, including the mandatory file secret.
mkdir "$tmp/tree"
printf '%s' ci-only > "$tmp/tree/OUF_SEM_DB_PASSWORD"
printf '%s\n' '-Djavax.net.ssl.trustStore=/fixture/trust.p12' \
  '-Djavax.net.ssl.trustStorePassword=fixture-only' '-DD144_OPTION=fixture' '-Dd144.option=fixture' > "$tmp/control.args"
control_channels=(-e OUF_SEM_DB_URL=jdbc:postgresql://127.0.0.1:5432/semantic -e OUF_SEM_DB_USER=semantic
  -e SPRING_CONFIG_IMPORT=configtree:/run/tree/ -v "$tmp/tree:/run/tree:ro"
  -e JDK_JAVA_OPTIONS=@/run/launch.args
  -v "$tmp/fixture/application.properties:/app/application.properties:ro")
printf '%s\n' 'ouf.semantic.discovery-worker.frame-id=${SITE_FRAME:${OTHER_FRAME:}}' > "$tmp/application-prod.properties"
create_app "$db-control" "$base_id" "${common[@]}" "${off[@]}" -e OUF_DISCOVERY_WORKER_ENABLED=false \
  -e SITE_FRAME=ci-88-off -e SPRING_PROFILES_ACTIVE=prod -v "$tmp/control.args:/run/launch.args:ro" \
  -v "$tmp/application-prod.properties:/app/application-prod.properties:ro"
create_app "$db-poller" "$base_id" "${off_frame[@]}" "${worker[@]}"
seed=baseline
if [[ "$step" == 88b ]]; then
  seed=seed
  source "$here/row-model.sh"
  # Both origins have the same baseline channels. The JVM trusts the lab
  # issuer before B, without reserving the optional B client argfile on A.
  java_home="$(docker image inspect "$base_id" | jq -er '.[0].Config.Env[] | select(startswith("JAVA_HOME=")) | split("=")[1]')"
  [[ "$java_home" == /* ]]
  "$keytool" -importcert -noprompt -alias fixture -storetype JKS -storepass fixture-only \
    -file "$tmp/private/tls.crt" -keystore "$tmp/jssecacerts" >/dev/null
  printf '%s\n' '-Djavax.net.ssl.keyStore=/switch/sender.p12' \
    '-Djavax.net.ssl.keyStorePassword=fixture-only' > "$switch_dir/client.args"
  mkdir "$tmp/base-tree"
  "$JAVA_HOME_21_X64/bin/java" "$here/FixtureTree.java" "$tmp/fixture/application.properties" "$tmp/base-tree"
  cp "$tmp/tree/OUF_SEM_DB_PASSWORD" "$tmp/base-tree/"
  control_channels=(-e OUF_SEM_DB_URL=jdbc:postgresql://127.0.0.1:5432/semantic -e OUF_SEM_DB_USER=semantic
    -e SPRING_CONFIG_IMPORT=configtree:/run/tree/ -v "$tmp/base-tree:/run/tree:ro"
    -v "$tmp/jssecacerts:$java_home/lib/security/jssecacerts:ro")
  # create_app selects the control channels by name in the upstream fixture.
  create_app "$db-mirror-origin" "$base_id" "${off_frame[@]}" "${worker[@]}"
  docker rename "$db-mirror-origin" "$db-off"
  create_app "$db-mirror-origin" "$base_id" "${off_frame[@]}" -e OUF_DISCOVERY_WORKER_ENABLED=false
else
  create_app "$candidate" "$new_id" "${off_frame[@]}" "${worker[@]}"
fi

# Compile only the harness, against the classes and libraries extracted by
# images.py. Runtime classpath and build-info come from the original Boot JAR.
mkdir "$tmp/digest"
"$JAVA_HOME_21_X64/bin/javac" --release 21 -proc:none -parameters -g:none \
  -cp "$tmp/new-sql/classes:$tmp/new-sql/lib/*" -d "$tmp/digest" "$D144_SOURCE"
jar="$tmp/discovery-digest.jar"
"$JAVA_HOME_21_X64/bin/jar" --create --no-manifest --date=2026-01-01T00:00:00Z \
  --file "$jar" -C "$tmp/digest" .
chmod 0644 "$jar"
if [[ "$urgent" == true ]]; then
  cmp "$jar" "$D144_JAR"
else
  cp "$jar" "$D144_JAR"
fi
digest_path="$D144_TOOLS/privileged_executor:$D144_TOOLS/semantic_application_cutover:$D144_TOOLS"
digest_driver() { PYTHONPATH="$digest_path" python3 -B "$here/digest.py" "$@"; }
drain_query="$(digest_driver sql "${database##* }")"
# Hash the entire fixture, including root:10001 files, without changing permissions.
digest_endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
digest_frame() {
  sudo -n env PYTHONPATH="$digest_path" \
    python3 -B "$here/digest.py" "$digest_endpoint" "$@"
}
base_jar="$jar"
if [[ "$changing" == true ]]; then
  mkdir "$tmp/base-digest"
  "$JAVA_HOME_21_X64/bin/javac" --release 21 -proc:none -parameters -g:none \
    -cp "$base_sql/classes:$base_sql/lib/*" -d "$tmp/base-digest" "$D144_SOURCE"
  base_jar="$tmp/source-discovery-digest.jar"
  "$JAVA_HOME_21_X64/bin/jar" --create --no-manifest --date=2026-01-01T00:00:00Z \
    --file "$base_jar" -C "$tmp/base-digest" .
  chmod 0644 "$base_jar"
  cp "$base_jar" "$D144_SOURCE_JAR"
fi
digest_frame "$db-control" "$base_id" "$base_jar" "$old_id" > "$tmp/$db-control.digest"
if [[ "$step" == 88b ]]; then
  digest_frame "$db-mirror" "$new_id" "$jar" "$db-mirror-origin" "$db-off" "$candidate" \
    "$switch_dir" "$classes" "$endpoint" "$mirror_pin" > "$tmp/$db-mirror.digest"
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
migrate "$base_sql" "$base_id"
new_history="$(history)"
[[ "$new_history" == "$old_history"* && "$(tail -1 <<<"$new_history")" == 33:V33__discovery_frame.sql:*:true ]]
checkpoint migrate-v33 "" "$new_history"
control "$db-control" false
transition 46 0 "$db-control" "$db-control"
if [[ "$step" == 88b ]]; then
  exercise "$db-off" "$base_id" baseline 33
  transition "$forward_b" 1 "$db-off" "$db-mirror"
  if [[ "$changing" == false ]]; then observe baseline "$db-off" "$new_history"; fi
fi
exercise "$candidate" "$new_id" candidate 33
retry_after_request="$(docker exec "$fixture" node -p "require('/state/retry-after.json').requestId")"
[[ "$retry_after_request" =~ ^[0-9a-f-]{36}$ ]]
incident="$(exhausted_retry_after)"
[[ -n "$incident" ]]
if [[ "$step" == 88b ]]; then
  wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=1 and state='BASELINE'"
  # The auxiliary writer expects the DB password in its process environment.
  docker exec "$candidate" /bin/sh -ec '
    OUF_SEM_DB_PASSWORD="$(cat /run/tree/OUF_SEM_DB_PASSWORD)"
    export OUF_SEM_DB_PASSWORD
    exec java "$@"
  ' sh "${writer[@]}"
  publish_catalog 2
  wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=2 and state='READY' and attempts>0"
  transition "$return_b" 2 "$candidate" "$db-control"
  wait_for_one "select count(*) from ouf_sem.row_model_catalog_outbox where epoch=2 and state='READY' and next_at<=now()"
else
  transition 47 1 "$candidate" "$db-control"
  legacy_empty
fi
[[ "$incident" == "$(exhausted_retry_after)" ]]
observe candidate "$candidate" "$new_history"
snapshot_frame_jobs > "$trace/candidate.jobs.json"
if [[ "$step" == 88b ]]; then
  # Leave the B material unavailable for the entire restart of the retained CID.
  if [[ "$changing" == false ]]; then mv "$switch_dir" "$tmp/unavailable"; fi
  exercise "$db-off" "$base_id" return 33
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
