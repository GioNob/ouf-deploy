#!/usr/bin/env bash
# Sourced by the reviewed driver after fixture startup and function definitions.
set -euo pipefail

switch_dir="$tmp/switch"
mkdir "$switch_dir"
classes="$tmp/new-sql"
"$JAVA_HOME_21_X64/bin/javac" -proc:none -cp "$classes/classes:$classes/lib/*" \
  -d "$classes/classes" "$here/SwitchMirror.java" "$here/SwitchWrites.java"
writer=(-cp '/migration/classes:/migration/lib/*' it.comune.trieste.ouf.semantic.application.SwitchWrites)
docker run --rm --pull=never --network none --user "$(id -u):$(id -g)" \
  -v "$classes:/migration:ro" -v "$switch_dir:/switch" \
  -v "$root/contracts/ouf.row-model.v1/catalogo.json:/catalogo.json:ro" \
  --entrypoint java "$new_id" "${writer[@]}" prepare
chmod -R a+rX "$switch_dir/mirror"
chmod 0644 "$switch_dir"/{catalog,release}-{1,2}
mirror_pin="$(sha256sum "$switch_dir/mirror/manifest.json" | cut -d' ' -f1)"
publish_catalog() {
  local epoch="$1"
  mv "$switch_dir/catalog-$epoch" "$switch_dir/catalog"
  mv "$switch_dir/release-$epoch" "$switch_dir/release"
}
publish_catalog 1

# Only disposable CI material. The observer remains live across both stops.
openssl rand -out "$switch_dir/csv.key" 32
keytool="$JAVA_HOME_21_X64/bin/keytool"
"$keytool" -genkeypair -alias sender -dname CN=semantic-ci -keyalg RSA -validity 1 \
  -keystore "$switch_dir/sender.p12" -storetype PKCS12 -storepass fixture-only >/dev/null
"$keytool" -exportcert -alias sender -keystore "$switch_dir/sender.p12" -storepass fixture-only \
  -rfc | docker exec -i "$fixture" sh -c 'cat > /state/client.crt'
sudo -n chown root:10001 "$switch_dir"/{csv.key,sender.p12}
sudo -n chmod 0440 "$switch_dir"/{csv.key,sender.p12}
docker exec -d "$fixture" node /driver/callbacks.mjs
for ((i=0; i<30; i++)); do
  if docker exec "$fixture" test -s /state/row-callbacks.json; then break; fi
  sleep 1
done
endpoint="$(docker exec "$fixture" cat /state/row-endpoint)"
callback="$endpoint/api/internal/v2/onboarding/row-model"

create_app "$previous" "$old_id" -e OUF_SEM_REVIEW_BATCH_ENABLED=false \
  -e OUF_SEM_ROW_MODEL_ENABLED=false -e OUF_SEM_ROW_MODEL_REMOTE_ENABLED=false -e OUF_SEM_ROW_MODEL_V2_ENABLED=false
create_app "$candidate" "$new_id" -e OUF_SEM_REVIEW_BATCH_ENABLED=true \
  -e OUF_SEM_ROW_MODEL_ENABLED=true -e OUF_SEM_ROW_MODEL_REMOTE_ENABLED=true -e OUF_SEM_ROW_MODEL_V2_ENABLED=true \
  -v "$switch_dir:/switch:ro" -v "$classes:/migration:ro" \
  -e OUF_ONTOPIA_MIRROR_ENABLED=true -e OUF_ONTOPIA_SNAPSHOT_DIRECTORY=/switch/mirror \
  -e OUF_ONTOPIA_MANIFEST_SHA256="$mirror_pin" \
  -e OUF_SEM_ROW_MODEL_RELEASE_FILE=/switch/release -e OUF_SEM_ROW_MODEL_CATALOG_FILE=/switch/catalog \
  -e OUF_SEM_ROW_MODEL_TENANT=tenant-a -e OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT=onboarding-fixture \
  -e OUF_SEM_ROW_MODEL_CLIENT_ID=semantic-ci -e OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE=/fixture/provider \
  -e OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT="$endpoint/token" -e OUF_SEM_ROW_MODEL_ATTEST_URI="$callback/attest" \
  -e OUF_SEM_ROW_MODEL_INVALIDATE_URI="$callback/catalog-changed" -e OUF_SEM_ROW_MODEL_CSV_KEY_FILE=/switch/csv.key \
  -e 'SPRING_APPLICATION_JSON={"ouf.semantic.row-model.sources[0].unit-ref":"table:0"}' \
  -e 'JDK_JAVA_OPTIONS=-Djavax.net.ssl.keyStore=/switch/sender.p12 -Djavax.net.ssl.keyStorePassword=fixture-only'

wait_for_one() {
  local query="$1"
  for ((i=0; i<90; i++)); do
    if [[ "$(sql "$query")" == 1 ]]; then return; fi
    sleep 1
  done
  echo "HELD D080 expected one row for $query" >&2
  exit 1
}
observe() {
  local phase="$1" name="$2"
  [[ "$(docker inspect --format '{{.State.Running}}' "$name")" == false ]]
  checkpoint "$phase" "$name" "$old_history"
  docker inspect --format '{{json .Config.Env}}' "$name" | \
    jq -ce '[.[] | select(test("^OUF_SEM_ROW_MODEL_(REMOTE_|V2_)?ENABLED=")) | split("=")] |
      select(length == 3) | map({key:.[0],value:.[1]}) | from_entries' > "$trace/$phase.env.json"
  docker exec "$fixture" sh -ec 'kill -0 "$(cat /state/row-pid)" && cat /state/row-callbacks.json' \
    > "$trace/$phase.callbacks.json"
  if [[ "$phase" != baseline ]]; then
    sql "$(cat "$here/snapshot.sql")" | python3 -c '
import hashlib, json, sys
state = json.load(sys.stdin)
for key in ("catalog", "outbox", "proof", "csv", "revocations", "pages", "recovery", "flyway"):
    rows = state[key]
    if not isinstance(rows, list) or not rows and key != "recovery":
        raise SystemExit("HELD D080_EMPTY_STATE " + key)
    state[key] = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
json.dump(state, sys.stdout)' > "$trace/$phase.row-model.json"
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
