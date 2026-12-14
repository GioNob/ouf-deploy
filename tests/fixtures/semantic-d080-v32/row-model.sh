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

row_args=(
  -e OUF_SEM_ROW_MODEL_ENABLED=true -e OUF_SEM_ROW_MODEL_REMOTE_ENABLED=true -e OUF_SEM_ROW_MODEL_V2_ENABLED=true
  -v "$switch_dir:/switch:ro" -v "$classes:/migration:ro"
  -e OUF_ONTOPIA_MIRROR_ENABLED=true -e OUF_ONTOPIA_SNAPSHOT_DIRECTORY=/switch/mirror
  -e OUF_ONTOPIA_MANIFEST_SHA256="$mirror_pin"
  -e OUF_SEM_ROW_MODEL_RELEASE_FILE=/switch/release -e OUF_SEM_ROW_MODEL_CATALOG_FILE=/switch/catalog
  -e OUF_SEM_ROW_MODEL_TENANT=tenant-a -e OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT=onboarding-fixture
  -e OUF_SEM_ROW_MODEL_CLIENT_ID=semantic-ci -e OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE=/fixture/provider
  -e OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT="$endpoint/token" -e OUF_SEM_ROW_MODEL_ATTEST_URI="$callback/attest"
  -e OUF_SEM_ROW_MODEL_INVALIDATE_URI="$callback/catalog-changed" -e OUF_SEM_ROW_MODEL_CSV_KEY_FILE=/switch/csv.key
  -e 'SPRING_APPLICATION_JSON={"ouf.semantic.row-model.sources[0].unit-ref":"table:0"}'
  -e 'JDK_JAVA_OPTIONS=-Djavax.net.ssl.keyStore=/switch/sender.p12 -Djavax.net.ssl.keyStorePassword=fixture-only'
)

wait_for_one() {
  local query="$1"
  for ((i=0; i<90; i++)); do
    if [[ "$(sql "$query")" == 1 ]]; then return; fi
    sleep 1
  done
  echo "HELD D080 expected one row for $query" >&2
  exit 1
}
observe_rows() {
  local phase="$1"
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
  fi
}
