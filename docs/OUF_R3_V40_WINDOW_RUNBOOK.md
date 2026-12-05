# Finestra R3 v40 · solo adapter

La 40 seleziona il nuovo adapter keyword e conserva il southbound della 39. La lettura del 5 dicembre riportava 36–39 installate, wrapper alla 39 e nessun bind D-107. Prima dello stop verificare di nuovo questi dati, compresa la disponibilità della 41 per il ritorno. Il codice di questo pacchetto è preparato offline. Le osservazioni del sito, il trasporto, le firme e gli apply spettano all'operatore. [Contratto D-115](OUF_R3_V40_ADAPTER_CANDIDATE.md#prima-della-finestra)

| Ruolo | Identità di origine | Reti e bind da ritrovare |
|---|---|---|
| Adapter | `85b5302f6dbc3e9a24ace904b8d8a2d43bc5185e340c1bfe5474c723a6b640ef`, immagine `277dcefd…` | Egress `172.22.0.3`, internal `172.21.0.3`, alias `ouf-semantic-provider-v2`. Cinque bind file firmati: adapter.json, chiave ricevuta, server.crt, server.key, trust bundle. |
| Southbound | `622a150067244ae8dbb4ac0f1889bc9e4b9823ed761820495f5c0849738dbc0d`, immagine `c1554103…` | `ouf-backend` `172.18.0.14`, egress `172.22.0.2`, internal `172.21.0.2`, alias `ouf-semantic-southbound-v2` secondo profilo. Quattro bind file firmati: apisix.yaml, config.yaml, chiave ricevuta e trust bundle. Conservare il tmpfs già dichiarato. |

Le reti provider attese sono `ouf-semantic-provider-egress` e `ouf-semantic-provider-internal`. Confermare nomi e ID completi dal profilo e dagli inspect a API 1.44. Le MAC virtuali sono allocate da Docker. Riservare `ouf-semantic-provider-v2-v40` o un nome conforme approvato e una transazione nuova con `openssl rand -hex 16`. Custodire la corrispondenza col CID fino alla chiusura del ritorno. Conservare entrambi i CID adapter, il southbound e i registry. [Regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026)

## 1. Provenienza e byte · postazione operatore

In Bash, in una directory privata nuova `$E`, con il checkout revisionato in `$checkout`. Il run è fissato al tentativo 1. La prova in immagine è separata dalla qualifica G3. Lo SHA e il ref del produttore vengono dai metadati autenticati del tentativo fissato e vanno confrontati con la revisione autorizzata al dispatch. La testa usata per l'esecutore può nel frattempo essere avanzata. Il checkout offline del 5 dicembre parte da `d0af62106772ddf053415b9df364180bf9ee0fc0`. La corrispondenza fra quel commit e il run va confermata con la ricevuta GitHub.

```bash
set -euo pipefail
umask 077
repo=GioNob/ouf-deploy
workflow=.github/workflows/r3-v40-adapter-image.yml
run=47499566843
artifact=r3-v40-adapter-47499566843-1
gh api "repos/$repo/actions/runs/$run/attempts/1" > "$E/run.json"
jq -e --arg repo "$repo" --arg workflow "$workflow" '
  .id == 47499566843 and .run_attempt == 1 and .conclusion == "success"
  and .event == "workflow_dispatch" and .path == $workflow
  and .head_repository.full_name == $repo
' "$E/run.json"
source_sha=$(jq -er '.head_sha | select(test("^[0-9a-f]{40}$"))' "$E/run.json")
source_ref="refs/heads/$(jq -er .head_branch "$E/run.json")"
gh api "repos/$repo/actions/runs/$run/artifacts" > "$E/artifacts.json"
jq -e --arg name "$artifact" '
  [.artifacts[] | select(.name == $name and .expired == false)] | select(length == 1) | .[0]
' "$E/artifacts.json" > "$E/artifact-row.json"
artifact_id=$(jq -er .id "$E/artifact-row.json")
zip_sha=$(jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$")) | ltrimstr("sha256:")' "$E/artifact-row.json")
gh run download "$run" -R "$repo" -n "$artifact" -D "$E/artifact"
```

Il responsabile del rilascio conferma `source_sha`, `source_ref`, run e nome dell'artefatto con la review della build e il risultato G3 D-115. Questi sono i valori letterali con cui viene verificato il firmatario, indipendenti dal `producer.json` scaricato.

```bash
A="$E/artifact"
flags=(--repo "$repo" --signer-workflow "$repo/$workflow"
       --source-ref "$source_ref" --source-digest "$source_sha"
       --deny-self-hosted-runners --format json)
for subject in SHA256SUMS adapter.image.tar.gz; do
  gh attestation verify "$A/$subject" "${flags[@]}" --predicate-type https://slsa.dev/provenance/v1 \
    --bundle "$A/attestations/provenance.json" > "$E/$subject.slsa.json"
  jq -e 'type == "array" and length > 0' "$E/$subject.slsa.json"
done
gh attestation verify "$A/adapter.image.tar.gz" "${flags[@]}" \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --bundle "$A/attestations/adapter-sbom.json" > "$E/adapter.spdx.attested.json"
jq -e 'type == "array" and length > 0' "$E/adapter.spdx.attested.json"
sums_sha=$(sha256sum "$A/SHA256SUMS" | cut -d' ' -f1)
python3 -I -B "$checkout/scripts/r3-v40-artifact.py" verify "$A" "$sums_sha" "$source_sha" "$source_ref" \
  > "$E/image-verified.json"
jq -e '.status == "V40_BYTES_VERIFIED" and .tests == 44' "$E/image-verified.json"
jq -n --arg repo "$repo" --arg workflow "$workflow" --arg sha "$source_sha" \
  --arg ref "$source_ref" --arg zipSha256 "$zip_sha" --arg sumsSha256 "$sums_sha" \
  --arg artifactId "$artifact_id" '{$repo,$workflow,$sha,$ref,$zipSha256,$sumsSha256,$artifactId}' \
  > "$E/producer-pins.json"
```

**Decisione 1.** Approvare SHA dello ZIP e di SHA256SUMS, SHA dell'archivio, manifest, config, diff ID e prova keyword. Conservare il file verificato. Il caricamento sul VPS deve produrre l'ID del manifest nello store containerd del sito. La qualifica del runner può aver osservato l'ID config.

## 2. Trasporto, esecutore, stop e candidato fermo

### 2.1 Trasportare e preparare con la 39 ancora in servizio

Integrare il workflow dedicato sul `main` protetto per poterlo avviare. Usa l'inbox e il job protetto della procedura esistente, con il client di trasporto condiviso e una selezione del produttore specifica per D-115. I workflow dei moduli Java o Semantic hanno altri schemi e pin. [Procedura §1.3](PROCEDURE_RILASCIO.md#13-trasportare-lartefatto) · [Workflow v40](../.github/workflows/r3-v40-adapter-transport.yml)

```bash
gh workflow run r3-v40-adapter-transport.yml -R "$repo" --ref main \
  -f artifact_id="$artifact_id" -f zip_sha256="$zip_sha" \
  -f source_commit="$source_sha" -f source_ref="$source_ref"
```

**Decisione 2a.** Approvare il job `transport` su `ouf-vps-privileged` per quei quattro input e la testa protetta che contiene il workflow. Conservare la ricevuta `r3-v40-transport-<run>-1` con `V40_ZIP_TRANSPORTED`, coordinate del produttore e ZIP nell'inbox. Il job pubblica lo ZIP verificato.

Fissare il commit dell'esecutore dopo i merge dalla postazione operatore.

```bash
gh api "repos/$repo/branches/main" > "$E/main-protected.json"
main_sha=$(jq -er 'select(.protected == true) | .commit.sha | select(test("^[0-9a-f]{40}$"))' \
  "$E/main-protected.json")
```

Sul VPS, usare una shell Bash root con `umask 077`, `set -euo pipefail` e una directory nuova `$W` root:root `0700` sotto `/etc/ouf/deploy-snapshots`. Usare un checkout dedicato, pulito e verificato sulla testa protetta `$main_sha`. Riportare i pin approvati dal blocco 1 e il percorso esatto `$zip` dalla ricevuta del trasporto. Mettere i report in `$W`.

```bash
p=/usr/bin/python3.13
h() { sha256sum -- "$1" | cut -d' ' -f1; }
eq() { test "$1" = "$2"; }
record() (
  local file=$1 status=$2
  shift 2
  set -o noclobber
  "$@" > "$W/$file.json" 2> "$W/$file.stderr" || exit $?
  jq -e --arg status "$status" '.status == $status' "$W/$file.json" >/dev/null
)
plan_id() {
  jq -er 'select(.status == "PLAN_READY") | .planSha256 | select(test("^[0-9a-f]{64}$"))' "$W/$1.json"
}
bound() { jq -nc --arg path "$1" --arg sha256 "$(h "$1")" '{$path,$sha256}'; }
eq "$(git -C "$checkout" rev-parse HEAD)" "$main_sha"
record extract V40_ZIP_EXTRACTED "$p" -I -B "$checkout/scripts/r3-v40-artifact.py" \
  extract "$zip" "$zip_sha" "$W/transport"
A="$W/transport/artifact"
record image-verified V40_BYTES_VERIFIED "$p" -I -B "$checkout/scripts/r3-v40-artifact.py" \
  verify "$A" "$sums_sha" "$source_sha" "$source_ref"
eq "$(jq -er .archiveSha256 "$W/image-verified.json")" "$approved_archive_sha"
```

**Decisione 2b.** Il proprietario dell'esecutore conferma la testa protetta corrente dopo i merge e la conclusione dei job privilegiati. Per #272 verificare l'ascendenza del commit dei book `2df57942183078d68c1ad9af479ac80b1e815c13` sulla nuova testa. Includere `--with-272` in entrambe le chiamate dopo quel merge. Se #272 è integrata con SHA riscritti, confrontare i blob reviewati prima di usare un nuovo pin. Il branch locale del pacchetto conserva ancora la separazione fra le due PR.

```bash
flags272=(--with-272)  # #272 unita su main (00f18fd9); ascendenza di 2df57942 verificata in 2b.
G="$checkout/scripts/gen_r3_v40_window.py"
"$p" -I -B "$G" profile-pins "$main_sha" "${flags272[@]}" > "$W/executor-pins.json"
record delivery V40_DELIVERY_SEALED "$p" -I -B "$G" delivery "$main_sha" \
  "$A/controllers" "$W/delivery" "${flags272[@]}"
D="$W/delivery"
delivery_sha=$(jq -er .sha256 "$W/delivery.json")
closure() {
  eq "$(h "$D/SHA256SUMS")" "$delivery_sha" || return 1
  (cd "$D" && sha256sum --check --strict --status SHA256SUMS) || return 1
}
closure
```

La consegna verifica i controller originali nello ZIP del produttore con i loro digest e sigilla i controller operativi corretti, ricostruiti dalla patch e verificati contro i pin del checkout revisionato. Conservare il manifesto della consegna insieme ai pin dello ZIP.

Nel profilo privato A2 aggiornare `commit` con `executor-pins.json`. Quando include `runbooks.stop-38`, sostituire quella voce con i tre valori emessi. Per la revisione approvata di #272 sono `artifactCommit=2df57942183078d68c1ad9af479ac80b1e815c13`, `sourceCommit=a2efdf8268602e35bb97c31577e74ac28f6f9ff1` e `sha256=43d3f1c1e78686f0f5c49fa83b404787dd6ceeeb59abe9bfa88dae20e6469a1b`. Il clone deve possedere entrambi gli oggetti. Verificare che il commit del workflow, il profilo e il checkout coincidano. Applicare la copia verificata e la reinstallazione A2 previste al §1.2. Salvare `install-ouf-a2.py plan "$executor_profile"` in `executor.plan.json`, far approvare il suo `planSha256` e salvare l'apply con quel digest in `executor.apply.json`. Richiedere `OUF_A2_INSTALLED` e verificare lo SHA del book installato `/opt/ouf-a2/books/stop-38` contro il pin atteso. [Installazione esecutore](PROCEDURE_RILASCIO.md#12-aggiornare-il-profilo-privato-e-installare-lesecutore)

**Decisione 2c.** L'operatore autorizza il solo caricamento dell'archivio con SHA approvato. Verificare lo store Docker e la disponibilità del tag di trasporto `ouf-r3-v40-adapter:ci` prima del load. Se il tag punta già all'ID atteso, rileggere l'immagine in luogo del load. Un tag occupato da un altro ID richiede riconciliazione.

```bash
engine=(/usr/bin/docker --host unix:///var/run/docker.sock)
export DOCKER_API_VERSION=1.44
manifest=$(jq -er .manifestDigest "$W/image-verified.json")
config=$(jq -er .configDigest "$W/image-verified.json")
eq "$(h "$A/adapter.image.tar.gz")" "$approved_archive_sha"
# Solo se il tag è libero:
"${engine[@]}" image load -i "$A/adapter.image.tar.gz" > "$W/load.txt"
"${engine[@]}" image inspect "$manifest" > "$W/site-image.json"
"$p" -I -B - "$checkout" "$A" "$W/site-image.json" "$manifest" "$config" > "$W/site-image-id.txt" <<'PY'
import json, pathlib, runpy, sys
root, artifact, inspect = map(pathlib.Path, sys.argv[1:4])
tool = runpy.run_path(str(root / "scripts/build-r3-v40-adapter-image.py"))
identity = tool["verify"](artifact)
row, = json.loads(inspect.read_bytes())
assert (identity["manifestDigest"], identity["configDigest"]) == tuple(sys.argv[4:])
assert tool["checked_image_id"](row, identity) == identity["manifestDigest"]
print(row["Id"])
PY
eq "$(cat "$W/site-image-id.txt")" "$manifest"
```

Preparare anche le due aspettative D-042 fuori dal fermo, con `umoci`, Docker-init e chiusura sealer custoditi, verificati per SHA. Il Docker-init deve provenire da Engine `464cd50c3d9e92877d56940ea160de6fca7bea23`. Usare il percorso di sito degli offline code inputs, di norma `/etc/ouf/deploy-snapshots/semantic-provider-v2-offline-rootfs-s3BU0nDX/source`. L'owner conferma sorgenti e strumenti, spazio per l'unpack e compatibilità di Docker 29.8.1/containerd `overlayfs`. Le variabili dei binari e dei digest provengono da quei pin, verificati prima dell'uso.

```bash
install -d -m 0700 "$W/offline" "$W/d042-image-view" "$W/d042-container-view"
"$p" -I -B "$D/tools/semantic_image_rootfs/prepare_provider_image_rootfs.py" \
  --archive "$A/adapter.image.tar.gz" --archive-sha256 "$approved_archive_sha" \
  --manifest-digest "$manifest" --config-digest "$config" \
  --umoci "$umoci" --umoci-sha256 "$umoci_sha" --source "$sealer" --source-manifest-sha256 "$sealer_sha" \
  --docker-init-tool "$init_tool" --docker-init-sha256 "$init_sha" \
  --engine-commit 464cd50c3d9e92877d56940ea160de6fca7bea23 \
  --output "$W/offline" > "$W/offline-prepare.txt"
for receipt in expected-rootfs.json expected-docker-rootfs.json; do
  for tree in "$A" "$W/offline"; do
    jq -S '{archiveSha256,manifestDigest,configDigest,diffIds,rootfsLimits,rootfsSeal}' \
      "$tree/$receipt" > "$W/$(basename "$tree").$receipt.compare"
  done
  cmp "$W/artifact.$receipt.compare" "$W/offline.$receipt.compare"
done
```

### 2.2 Fissare gli input custoditi e fermare la 39

Preparare `$W/site.draft.json` con modo `0600`. Ogni binding della tabella è un oggetto `{"path": "/percorso/assoluto", "sha256": "<64 hex>"}`. Calcolare i digest dai file revisionati con `bound`, mantenendo il JSON soltanto sotto `$W`. Usare per `originInputs` l'indice dell'emissione o upgrade della 39 con i suoi byte vincolati. Se va ricostruito, recuperare dai fascicoli 39 gli input del [book di emissione](../ops/vps/r3-issue-v39.sh) e le proiezioni correnti già revisionate. Verificare l'acceptance con la testa firmata. Il journal coordinatore viene riletto a fine stop e indicizzato dal preparatore. Sigillare ogni selezione dal suo draft con i byte canonici prima di calcolare `site_sha`.

| Campo in site.json | Valore da custodire |
|---|---|
| `work`, `installRoot`, `wrapper` | `$W`, `/etc/ouf/deploy-snapshots/semantic-provider-r3-install-v1`, `/usr/local/sbin/ouf-semantic-admitted-v2` |
| `originInputs`, `originB1` | Binding all'indice 39 e al `result.json` B1 che corrisponde all'acceptance della 39. I percorsi di sito B1 di g7 partono da `/etc/ouf/deploy-snapshots/semantic-provider-b1-recipes-v4` e `/etc/ouf/deploy-snapshots/semantic-provider-acceptance-v51-g7`. Controllare i byte sulla testa. |
| `previousAcceptanceSignature` | Binding al file `<sha256-byte-manifest>.ARTIFACT_ACCEPTANCE.json` nella custodia dell'acceptance originaria. Usare l'hash del file intero, con l'eventuale newline. |
| `authorityProfile` | Binding al profilo autorità dichiarato dall'anchor, di norma `/etc/ouf/deploy-snapshots/semantic-creation-issuer-install-USjonf22/installation-authority-profile.json`. Il generatore passa all'issuer i percorsi delle chiavi dichiarate come esclusioni di lettura. Il custode abilita la sola chiave installer al momento della firma. |
| `originSouthboundTransport`, `commonLock`, `tableNames` | Binding a `$installRoot/versions/39/documents/southbound/transport.json`, percorso lock dal coordinatore vincolato, mappa `{"adapter":"ouf_r3_adapter","southbound":"ouf_r3_southbound"}` da confermare sul sito. |
| `adapterName`, `transaction`, `adapterNetworks` | Nome e transazione nuovi approvati. Mappa dai nomi delle due reti ai campi `networkId`, `bridge`, `ipv4`, `aliases`, confrontata col template storico e con gli endpoint 39. |
| `verifiedImage`, `hostedImageReceipt`, `hostedDockerReceipt` | Binding a `$W/image-verified.json` e ai due file `expected-rootfs.json`, `expected-docker-rootfs.json` nello ZIP verificato. |
| `offlineImageReceipt`, `offlineDockerReceipt`, `offline`, `d042Views` | Binding ai due file corrispondenti sotto `$W/offline`; `offline` contiene `source` e `sourceManifestSha256`; `d042Views` contiene `image` e `container` con i due mountpoint vuoti preparati sopra. |
| `python`, `docker`, `systemctl`, `mount`, `umount`, `peerCommands` | Binding ai binari custoditi. In `docker` aggiungere `socket: "unix:///var/run/docker.sock"`. In `peerCommands` mettere i binding `docker` (solo path e sha256), `ip`, `nsenter` per la rilettura Semantic v25. |
| `transitionSources` | Mappa dei binding di `SOURCE_INPUTS_V25` della consegna. Generarla con il blocco seguente. |
| `candidateAcceptance`, `candidateAcceptanceSignature`, `wrapperSha256` | Popolare quando disponibili dopo la firma v5.1 e prima di produrre i book. Per i book 41 usare un file site successivo con l'hash del wrapper 40. |

```bash
closure
"$p" -I -B - "$D" > "$W/source-bindings.json" <<'PY'
from hashlib import sha256
import pathlib, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
from tools.semantic_provider_r3.compose import SOURCE_INPUTS_V25, canonical
sys.stdout.buffer.write(canonical({name: {"path": str(root / name), "sha256": sha256((root / name).read_bytes()).hexdigest()}
                                    for name in SOURCE_INPUTS_V25}) + b"\n")
PY
seal_site() (
  closure || exit 1
  set -o noclobber
  "$p" -I -B - "$D" "$1" > "$2" <<'PY'
import json, pathlib, sys
sys.path.insert(0, sys.argv[1])
from tools.semantic_provider_r3.compose import canonical, document
raw = canonical(json.loads(pathlib.Path(sys.argv[2]).read_bytes()))
document(raw)
sys.stdout.buffer.write(raw + b"\n")
PY
)
site="$W/site.json"
seal_site "$W/site.draft.json" "$site"
site_sha=$(h "$site")
prepare() {
  closure || return 1
  "$p" -I -B "$D/scripts/prepare-r3-v40-window.py" "$site" "$site_sha" "$@"
}
install_root=$(jq -er .installRoot "$site")
wrapper=$(jq -er .wrapper "$site")
nft=/usr/sbin/nft
# Confrontare nft_sha con il binario del book approvato.
operate() {
  local action=$1 sequence=$2 wrapper_sha=$3
  shift 3
  closure || return 1
  "$p" -I -B "$D/scripts/operate-semantic-provider-r3.py" --action "$action" \
    --install-root "$install_root" --wrapper "$wrapper" --wrapper-sha256 "$wrapper_sha" \
    --docker /usr/bin/docker --docker-sha256 "$(jq -er .docker.sha256 "$site")" \
    --docker-socket unix:///var/run/docker.sock \
    --systemctl /usr/bin/systemctl --systemctl-sha256 "$(jq -er .systemctl.sha256 "$site")" \
    --nft "$nft" --nft-sha256 "$nft_sha" --output-directory "$W/operate-$action-$sequence" "$@"
}
```

**Decisione 2d.** L'owner apre la finestra, sospende gli altri dispatch e conferma coda drenata, disponibilità della 40 e della 41 e rollback praticabile. Acquisire `r3-status.py`, `r3-epoch-diag.py`, lettura wrapper e journal supervisore con i [lettori R3](OUF_R3_READERS.md), su file prima e dopo lo stop. Verificare testa autorizzata 39 e CID esatti nel piano, poi approvare lo stop.

```bash
wrap39=$(h "$wrapper")
record stop39.plan PLAN_READY operate stop 39 "$wrap39" --plan
plan_id stop39.plan
# Dopo la decisione umana, approved contiene il digest approvato.
eq "$approved" "$(plan_id stop39.plan)"
record stop39.apply SEMANTIC_PROVIDER_R3_STOPPED operate stop 39 "$wrap39" --apply --plan-sha256 "$approved"
```

Confermare `exited`, PID 0 per i due ruoli, epoche terminali e lease quiescente con set vuoti. Approvare a parte il piano CREATE con immagine, nome, transazione, reti e CID originari. Il preparatore autentica la 39, confronta il comando Docker con gli argomenti OCI firmati e preserva `--configuration /run/ouf-semantic-provider/adapter.json` nella richiesta. Usa API 1.44 con claim esclusivo e rilegge comando e stato sul nuovo CID. Il risultato atteso è `created`, PID 0, mai avviato.

```bash
record create.plan PLAN_READY prepare create plan
plan_id create.plan
# Approvazione CREATE.
eq "$approved" "$(plan_id create.plan)"
record create.apply ADAPTER_CREATED_STOPPED prepare create apply "$approved"
cmp <(jq -S . "$W/create.apply.json") <(jq -S . "$W/create/result.json")
cid40=$(jq -er .newCid "$W/create/result.json")
"${engine[@]}" container inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.State.Pid}}' \
  "$cid40" > "$W/created-state.txt"
eq "$(cat "$W/created-state.txt")" "$cid40 $manifest created 0"
```

### 2.3 A2 e D-042 sul CID esatto

L'A2 di novembre impone due CID mai partiti e la discendenza D-022. Qui si riusano il writer A2 e il lettore Semantic v25 su aspettative indipendenti. La riga `created` del southbound è la riga **storica firmata**, conservata con il suo certificato. Il readback corrente del southbound rimane fermo. Il preparatore ricompila la ricetta per il CID nuovo e passa policy e OCI attesa al comparatore D-042 v3. D-042 usa l'export fermo e la vista Engine effettiva del solo adapter, più il sigillo firmato del southbound. [A2](OUF_SEMANTIC_PROVIDER_A2_20261113.md) · [D-042](OUF_SEMANTIC_PROVIDER_B1_ROOTFS_20261113.md)

Ripetere queste due chiamate per **una fase per volta** con la relativa decisione umana.

| `phase` | `expected` dopo apply | Verifica prima di approvare |
|---|---|---|
| `a2` | `SEMANTIC_PROVIDER_PREPARATION_A_STAGED` | Nuovo CID, transazioni distinte, peer Semantic osservato sul profilo previsto, riga southbound firmata e conservata. |
| `recipe` | `V40_RECIPE_PREPARED` | Quattro hash di ricetta, CID nuovo, hash policy uguale alla ricevuta CREATE. |
| `mountpoints` | `V40_MOUNTPOINTS_PREPARED` | Necessario sul CID nuovo con upper intatto e destinazioni OCI assenti. Verificare snapshot, sigillo iniziale e soli nodi previsti dalla ricetta. |
| `d042` | `SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED` | Due aspettative offline coincidenti con CI, CID e image ID fissati, `nodeViewMatches`, elenco dei soli ancestor approvati per l'eventuale correzione a 0711. Conservare `adapter-comparison.json` con sigillo effettivo uguale al sigillo letto. |

```bash
record "$phase.plan" PLAN_READY prepare "$phase" plan
plan_id "$phase.plan"
eq "$approved" "$(plan_id "$phase.plan")"
record "$phase.apply" "$expected" prepare "$phase" apply "$approved"
```

Con `HELD` o risposta incerta conservare claim, ricevute, partial e log. Se la CREATE può essere partita, rileggere il **nome riservato** e confrontare CID, label, stato e immagine col claim. Una creazione osservata senza ricevuta richiede riconciliazione del responsabile prima di un altro plan. La fase D-042 può aver corretto modi prima di un errore, quindi rileggere anche mount e file incrementali `chmod-*.json`.

#### Ripresa del 5 dicembre dopo `POST_CREATE_MOUNTPOINT_NOT_IN_UPPER`

Il CREATE Docker storico usa `--mount`, la forma CLI di `HostConfig.Mounts`.
A2 rilegge la coppia e B1 v1 legge lo snapshot via export. Il runbook v2
del 15 novembre usa invece i bundle OCI conservati nell'epoca 2 di entrambi
i CID. Il runtime passa da `runc create` e osserva il task prima di
`runc start`. Perciò `StartedAt` a zero è compatibile con uno snapshot
già popolato. La fixture storica riproduce esattamente questa transizione
con uno start Docker respinto dopo `runc create` e la rimozione del task.
Il codice prova il meccanismo. La causale esatta del diniego VPS di novembre
richiede il journal privato dell'epoca. [Ricevuta operatore del cutover iniziale](../evidence/semantic-provider-cutover-d-operator-20261111.json) · [CREATE storico](../scripts/create-provider-v2-stopped.py) · [A2](OUF_SEMANTIC_PROVIDER_A2_20261113.md) · [B1 v1](OUF_SEMANTIC_PROVIDER_B1_ROOTFS_20261113.md) · [D-040, bundle epoca 2](../ops/vps/b1-rootfs-v2.sh) · [Runtime](../tools/semantic_runtime_v52/semantic_provider_docker_runtime_v52.py) · [Fixture nativa](../tests/test_prepare_semantic_provider_b1_rootfs_v3.py)

Nella v40 sospesa il CID è rimasto al solo CREATE Docker. La diagnosi
dell'operatore ha rilevato i cinque target e l'antenato assenti da
immagine, vista Engine e upper. `mountpoints` materializza sullo snapshot
gli stessi nodi vuoti prima di D-042, con i modi finali approvati
(`root:root`, file 0600, directory antenata 0711). Il plan verifica
immagine, vista Engine, upper intatto e ricetta vincolata al CID.
`mountpoints` e `d042` acquisiscono il lock sull'inode della directory
privata `$W`. Gli apply acquisiscono anche i lock v52 dei due CID 39 e
quello del coordinatore, poi verificano testa 39, quiescenza e assenza di
`registry/<CID40>`. L'apply `mountpoints` legge il mount ID
dal descrittore della radice e lo confronta con il mount esposto
dall'Engine. Mantiene aperto il descrittore fino all'ultima verifica,
attraversa gli antenati con `O_NOFOLLOW` e crea i nodi in modo esclusivo
e relativo al descrittore. Verifica che la vista sia scrivibile e priva
di submount e consuma il claim prima della prima creazione.
Un nuovo export passa al `compare_role` D-042 v3 integrale. I tre sigilli
del nodo, della vista e del risultato effettivo devono coincidere. La
preparazione lascia `ReadonlyRootfs=true` e il CID `created`, PID 0 e
`StartedAt` a zero. [Regola D-042](OUF_SEMANTIC_PROVIDER_MOUNTPOINT_0711.md) · [Preparatore v40](../scripts/prepare-r3-v40-window.py)

1. Ripetere solo il comando di consegna del §2.1 dal checkout approvato
   con la correzione, usando `record delivery-d042` e destinazione nuova
   `$W/delivery-d042`. Usare gli stessi controller dello ZIP già verificato
   e gli stessi flag del book di stop. Verificare che `controllerBaseCommit`
   coincida con quello della consegna originale. Impostare
   `D="$W/delivery-d042"` e `delivery_sha` dalla nuova ricevuta, poi eseguire
   `closure`. Conservare la consegna precedente, `W`, `site`, `site_sha` e
   gli input originari.
2. Rileggere testa e wrapper 39, due epoche terminali e lease
   `QUIESCED/false`. Verificare il CID e l'immagine in `$W/create/result.json`
   e il legame con `$W/a2` e `$W/recipe`. Conservare il log del primo plan
   D-042 e verificare che `$W/mountpoints` e `$W/d042` siano assenti. Le
   ricevute di stop, CREATE, A2 e ricetta sono il punto di ripresa.
3. Eseguire il nuovo plan `mountpoints` e verificare esattamente
   `run/ouf-semantic-provider` a 0711 e i cinque file a 0600
   (`adapter.json`, `provider-receipt.key`, `server.crt`, `server.key`,
   `trust-bundle.pem`). Approvare il digest e applicare una volta.
4. Verificare `$W/mountpoints/result.json` e il relativo confronto, poi
   eseguire un nuovo plan D-042 con un nome di log libero. Approvare quel
   digest, verificare il sigillo finale e riprendere da B1 al §3.

```bash
record mountpoints.plan PLAN_READY prepare mountpoints plan
plan_id mountpoints.plan
# Approvazione della materializzazione sul CID già creato.
eq "$approved" "$(plan_id mountpoints.plan)"
record mountpoints.apply V40_MOUNTPOINTS_PREPARED prepare mountpoints apply "$approved"
record d042-resume.plan PLAN_READY prepare d042 plan
plan_id d042-resume.plan
# Approvazione separata del nuovo piano D-042.
eq "$approved" "$(plan_id d042-resume.plan)"
record d042-resume.apply SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED prepare d042 apply "$approved"
```

Con un parziale `$W/mountpoints`, conservare la directory e riconciliare il
claim, lo stato Docker e lo snapshot. Un apply senza ricevuta di successo
blocca D-042. Il precedente digest del piano non è riutilizzabile.
I lock coordinano v52 e i controller R3. Le operazioni Docker eseguite
direttamente da un amministratore restano fuori da questa esclusione.

#### Prova G3 dei mountpoint

Il workflow **G3 VM qualification** include `g3/adapter-switch-mountpoints`.
Per eseguire il solo caso dalla revisione pubblicata, scegliere
`mountpoints_only` nel dispatch oppure lanciare il comando seguente.

```bash
gh workflow run g3-vm-qualification.yml --ref <ramo> -f mountpoints_only=true
```

Il job usa l'archivio ufficiale Docker 29.8.1 verificato per SHA-256, con
containerd e runc inclusi, e compila `docker-initlayer` dal commit Moby
`464cd50c3d9e92877d56940ea160de6fca7bea23`. Nel guest scrive
`"features": {"containerd-snapshotter": true}` in `/etc/docker/daemon.json`.
Pre e post verificano Engine `29.8.1/464cd50`, driver `overlayfs` di
containerd e corrispondenza tra runc su disco e il componente dichiarato
dall'Engine. Le ricevute registrano versione, commit e hash osservati.

Per una prova senza rete serve una base qcow2 standalone amd64 già
preparata con gli stessi componenti, l'opzione snapshotter attiva,
BusyBox, OpenSSL, iproute2, util-linux, nftables, Python 3 e il
`docker-initlayer` fissato.
Il banco richiede QEMU, cloud-localds e OpenSSH.

```bash
VM_WORK=/path/to/work VM_RESULTS=/path/to/receipts \
VM_LIFECYCLE_IMAGE=/path/to/containerd.qcow2 VM_LIFECYCLE_IMAGE_SHA256=SHA256_ATTESO \
bash tests/vm/run-scenario.sh g3/adapter-switch-mountpoints
```

In `post.json` verificare sullo stesso CID il diniego iniziale
`POST_CREATE_MOUNTPOINT_NOT_IN_UPPER`, i risultati
`V40_MOUNTPOINTS_PREPARED` e `SEMANTIC_PROVIDER_B1_ROOTFS_EVIDENCE_PREPARED`.
Il check `D115-D042-RUNTIME-STAGED` registra verifica di configurazione,
testa firmata, CID selezionati ed epoche inizialmente assenti prima di
`docker start`. Attendere l'epoca 1 `STARTED` del runtime v52. In caso di
errore, `firstStart.v52Denials` riporta i codici emessi dal runtime anche
quando containerd perde `log.json`.
`firstStart.nodeObservation.rootfsSeal` deve essere uguale al sigillo
D-042. L'applicazione BusyBox verifica la lettura del bind sintetico e
riporta UID 10006. Il broker e il driver del guest vincolano il sigillo
alla firma e al task creato. Il test copre mountpoint, sigillo e primo
avvio OCI. Peer, rete, lease applicativo e switch di produzione restano
fuori dal perimetro di questo caso. La ricevuta nativa è ancora da acquisire.
[Caso G3](../tests/vm/g3/adapter_switch_mountpoints.py) · [Runtime del guest](../tests/vm/g3/mountpoints_runtime.py)

## 3. B1 rev. 6 e firma v5.1

Eseguire lo stesso blocco plan/apply con `phase=b1`, `expected=SEMANTIC_PROVIDER_B1_RECIPES_PREPARED`. Approvare i quattro binding ricompilati, A2, D-042, acceptance e firma del predecessore e i binding southbound conservati. Verificare `recipeRevision == 6` nel risultato. L'assemblatore scrive in custodia root i file di ricetta e il profilo candidato. Il profilo di sito ha un percorso fisso nel compositore. Approvare separatamente il CAS **quando** il piano `profile-forward` riporta il digest firmato della 39 prima e il profilo reviewato della 40 dopo.

```bash
jq -e '.recipeRevision == 6' "$W/b1/result.json"
record profile-forward.plan PLAN_READY prepare profile-forward plan
plan_id profile-forward.plan
eq "$approved" "$(plan_id profile-forward.plan)"
record profile-forward.apply V40_INSTALLATION_PROFILE_PUBLISHED prepare profile-forward apply "$approved"
eq "$(h "$(jq -er .profile.path "$W/profile-forward.apply.json")")" \
  "$(jq -er .profile.sha256 "$W/profile-forward.apply.json")"
```

**Decisione 3.** Il custode autorizza la firma `ARTIFACT_ACCEPTANCE` con la chiave installer sul ledger e mandato correnti. Sceglie `generation` superiore alla generazione dell'acceptance precedente e libera nel fascicolo. Impostare `issued_at` una sola volta prima del plan. Usare il profilo fisso pubblicato e `controller_base` dalla ricevuta di consegna per la chiusura v5.1, le cui tre sorgenti vengono verificate sotto `$D`.

```bash
origin_index=$(jq -er .originInputs.path "$site")
settings=$(jq -er .files.settings.path "$origin_index")
eq "$(h "$settings")" "$(jq -er .files.settings.sha256 "$origin_index")"
trust=$(jq -er .anchorBinding.path "$settings")
openssl_p=$(jq -er .opensslBinding.path "$settings")
profile=$(jq -er .profile.path "$W/profile-forward.apply.json")
authority=$(jq -er .authorityProfile.path "$site")
controller_base=$(jq -er .controllerBaseCommit "$W/delivery.json")
accept_args=(
  --installation-profile "$profile" --installation-profile-sha256 "$(jq -er .profile.sha256 "$W/profile-forward.apply.json")"
  --authority-profile "$authority" --authority-profile-sha256 "$(jq -er .authorityProfile.sha256 "$site")"
  --trust-policy "$trust" --trust-policy-sha256 "$(jq -er .anchorBinding.sha256 "$settings")"
  --openssl "$openssl_p" --openssl-sha256 "$(jq -er .opensslBinding.sha256 "$settings")"
  --openssl-version "$(jq -er .opensslBinding.version "$settings")"
  --mandate-root "$(jq -er .mandateRoot "$settings")"
  --recreation-receipt "$W/create/result.json" --recreation-receipt-sha256 "$(h "$W/create/result.json")"
  --rootfs-result "$W/d042/result.json" --rootfs-result-sha256 "$(h "$W/d042/result.json")"
  --recipes-result "$W/b1/result.json" --recipes-result-sha256 "$(h "$W/b1/result.json")"
  --a2-root "$W/a2" --a2-plan-sha256 "$(jq -er .planSha256 "$W/a2/result.json")"
  --a2-successors-sha256 "$(h "$W/a2/successors.json")"
  --adapter-transaction "$(jq -er .roles.adapter.transaction "$W/b1/result.json")"
  --southbound-transaction "$(jq -er .roles.southbound.transaction "$W/b1/result.json")"
  --output-root "$W" --output-name acceptance --generation "$generation" --issued-at "$issued_at"
  --closure-source-commit "$controller_base"
)
for rel in tools/semantic_runtime_v51/semantic_provider_docker_runtime_v51.py \
           tools/semantic_runtime_v51/arming_verifier_v51.py tools/semantic_authority_mandates/mandates.py; do
  accept_args+=(--closure-file "$rel=$(h "$D/$rel")")
done
closure
accept=("$p" -I -B "$D/scripts/issue-semantic-provider-acceptance-v51.py")
record acceptance.plan PLAN_READY "${accept[@]}" --plan "${accept_args[@]}"
plan_id acceptance.plan
# Il custode confronta payload, generazione, ruoli, mandato, firma prevista e approva il digest.
eq "$approved" "$(plan_id acceptance.plan)"
closure
record acceptance.apply SEMANTIC_PROVIDER_ACCEPTANCE_V51_ISSUED \
  "${accept[@]}" --apply --plan-sha256 "$approved" "${accept_args[@]}"
acceptance_sha=$(h "$W/acceptance/manifest.json")
signature="$W/acceptance/$acceptance_sha.ARTIFACT_ACCEPTANCE.json"
eq "$acceptance_sha" "$(jq -er .payloadSha256 "$W/acceptance.plan.json")"
jq -e --arg sha "$acceptance_sha" '.payloadHash == $sha and .role == "ARTIFACT_ACCEPTANCE"' "$signature"
```

Preparare `site-forward.draft.json` dal file iniziale, aggiungendo `candidateAcceptance`, `candidateAcceptanceSignature` e `wrapperSha256=$wrap39`. Usare `site="$W/site-forward.json"`, `seal_site "$W/site-forward.draft.json" "$site"` e `site_sha=$(h "$site")`. Conservare la selezione iniziale con il suo hash.

## 4. Book D-115, andata e ritorno

### 4.1 Emettere e selezionare la 40

Produrre l'indice con il blocco plan/apply del §2.3 usando `phase=forward` ed `expected=V40_INPUTS_PREPARED`. Il piano lega testa firmata 39 e journal quiescente al nuovo pacchetto v5.1. Il generatore riusa il template D-115 per l'issuer e l'upgrade con gli stessi input e hash della consegna.

```bash
record books40 V40_BOOKS_RENDERED "$p" -I -B "$G" books "$site" "$site_sha" "$D" "$delivery_sha" \
  forward "$issued_at" "$W/books40"
(cd "$W/books40"; sha256sum --check --strict SHA256SUMS)
record issue40.plan PLAN_READY bash "$W/books40/issue-40.sh" plan
plan_id issue40.plan
# Approvazione OPERATE 40. Il custode abilita la chiave installer per il mandato OPERATE.
eq "$approved" "$(plan_id issue40.plan)"
record issue40.apply SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED \
  bash "$W/books40/issue-40.sh" apply "$approved"
jq -e '.sequence == 40 and .decision == "OPERATE"' "$W/issue40.apply.json"
eq "$(h "$install_root/authorization/40.json")" "$(jq -er .payloadSha256 "$W/issue40.apply.json")"
eq "$(h "$wrapper")" "$wrap39"
record upgrade40.plan PLAN_READY bash "$W/books40/upgrade-40.sh" plan
plan_id upgrade40.plan
# Approvazione switch 39 → 40 sullo specifico piano dopo la firma.
eq "$approved" "$(plan_id upgrade40.plan)"
record upgrade40.apply SEMANTIC_PROVIDER_R3_UPGRADED_WAITING bash "$W/books40/upgrade-40.sh" apply "$approved"
jq -e '.versionAfter == 40 and .switchOutcome == "REPLACED"' "$W/upgrade40.apply.json"
wrap40=$(h "$wrapper")
eq "$wrap40" "$(jq -er .wrapperAfter "$W/upgrade40.apply.json")"
```

**Decisione 4a.** Prima della firma verificare nuova coppia, origine 39, payload, scope, ledgers e digest D-042. Prima dell'upgrade verificare la 40 pubblicata, wrapper 39, southbound preservato, ruoli fermi e CAS previsto. Firma e switch hanno due digest e due approvazioni distinte. Dopo lo switch i lettori devono mostrare 40 selezionata, supervisore `WAITING` e lease `QUIESCED/false`. Lo switch non parte con uno `start` già autorizzato.

### 4.2 Ripresa e ritorno

- **Prima della firma OPERATE 40.** Se la testa e il wrapper sono ancora 39 e la finestra viene chiusa, approvare `profile-cancel` se il profilo è già stato pubblicato. Rileggerne l'hash originario, mantenere il candidato fermo e usare il plan/start 39 con l'evidenza D-047 originaria. L'eventuale acceptance della 40 resta custodita.
- **40 pubblicata, wrapper ancora 39.** Conservare claim e stage. Se l'upgrade riporta `HELD` in `START_SUPERVISOR` e `switchOutcome=UNCHANGED`, generare con gli stessi input della 40 `books … forward "$issued_at" "$W/books40-resume" --resume`. Verificare il manifesto, eseguire il plan di `upgrade-40-resume.sh`, approvare il nuovo digest, applicare una volta e richiedere readback `WAITING`. Per ulteriori tentativi usare il nuovo plan previsto dal controller dopo la riconciliazione del claim. Negli altri casi l'owner riconcilia testa, versione pubblicata e wrapper prima di ogni decisione. [Ripresa D-115](OUF_R3_V40_ADAPTER_CANDIDATE.md#riprendere-lo-switch-dopo-il-fallimento-del-supervisore)
- **40 selezionata.** L'owner decide se tornare alla 41. Se la 40 è partita, fermarla con plan/apply `operate stop 40 "$wrap40"`. Se lo start è parziale, usare il percorso governato di stop/riconciliazione degli epoch e conservare il claim originale. Verificare entrambi i PID a zero, supervisore `WAITING`, lease `QUIESCED/false`, set vuoti, assenza di residui e registri terminali. Se la 40 è già ferma e riconciliata, usare il readback al posto di un nuovo stop. [Riconciliazione R3](OUF_SEMANTIC_PROVIDER_R3_RECONCILE.md)

**Decisione 4b.** Con testa 40 selezionata e quiescente approvare `profile-return` per ripristinare per CAS i byte originali. Nel nuovo `site-return.draft.json` conservare l'acceptance della 40 e impostare `wrapperSha256=$wrap40`. Usare `site="$W/site-return.json"`, `seal_site "$W/site-return.draft.json" "$site"` e `site_sha=$(h "$site")`. Preparare `phase=return`, `expected=V40_INPUTS_PREPARED`, usando il plan/apply del §2.3. Verificare l'indice rilegato al journal di stop 40, all'acceptance, A2, B1 e D-042 originali della 39. Scegliere `return_issued_at` per la firma nuova e mantenerlo identico in plan e apply.

```bash
record books41 V40_BOOKS_RENDERED "$p" -I -B "$G" books "$site" "$site_sha" "$D" "$delivery_sha" \
  return "$return_issued_at" "$W/books41"
(cd "$W/books41"; sha256sum --check --strict SHA256SUMS)
record issue41.plan PLAN_READY bash "$W/books41/issue-41.sh" plan
plan_id issue41.plan
# Approvazione OPERATE 41. Verificare supersedes=SHA della 40 e CID/acceptance della 39.
eq "$approved" "$(plan_id issue41.plan)"
record issue41.apply SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED \
  bash "$W/books41/issue-41.sh" apply "$approved"
jq -e '.sequence == 41 and .decision == "OPERATE"' "$W/issue41.apply.json"
eq "$(h "$install_root/authorization/41.json")" "$(jq -er .payloadSha256 "$W/issue41.apply.json")"
record upgrade41.plan PLAN_READY bash "$W/books41/upgrade-41.sh" plan
plan_id upgrade41.plan
# Approvazione switch 40 → 41. Verificare i tre CID coperti dai lock e il registro conservato.
eq "$approved" "$(plan_id upgrade41.plan)"
record upgrade41.apply SEMANTIC_PROVIDER_R3_UPGRADED_WAITING bash "$W/books41/upgrade-41.sh" apply "$approved"
jq -e '.versionAfter == 41 and .switchOutcome == "REPLACED"' "$W/upgrade41.apply.json"
eq "$(h "$wrapper")" "$(jq -er .wrapperAfter "$W/upgrade41.apply.json")"
```

La 41 seleziona il CID e l'acceptance originali sotto una nuova testa. Il digest del suo plan nasce dopo lo stop 40 perché lega journal, wrapper, testa, epoche e output di quel momento. Conservare i digest dei book e dei plan effettivamente approvati nel fascicolo.

**41 pubblicata, wrapper ancora 40.** Se la ricevuta custodita riporta `HELD` in `START_SUPERVISOR` e `switchOutcome=UNCHANGED`, usare la stessa selezione di ritorno, lo stesso indice e `return_issued_at`. Il controller verifica la pubblicazione, il wrapper e i tre registry fermi sotto i lock previsti. Il nuovo digest vincola il claim originale, la ricevuta del guasto e gli eventuali tentativi precedenti.

```bash
jq -e '.status == "HELD" and .phase == "START_SUPERVISOR" and .switchOutcome == "UNCHANGED"' \
  "$W/upgrade-41/result.json"
eq "$(h "$wrapper")" "$wrap40"
record books41.resume V40_BOOKS_RENDERED "$p" -I -B "$G" books "$site" "$site_sha" "$D" "$delivery_sha" \
  return "$return_issued_at" "$W/books41-resume" --resume
(cd "$W/books41-resume"; sha256sum --check --strict SHA256SUMS)
record upgrade41.resume.plan PLAN_READY bash "$W/books41-resume/upgrade-41-resume.sh" plan
plan_id upgrade41.resume.plan
# Approvazione del nuovo digest di ripresa.
eq "$approved" "$(plan_id upgrade41.resume.plan)"
record upgrade41.resume.apply SEMANTIC_PROVIDER_R3_UPGRADED_WAITING \
  bash "$W/books41-resume/upgrade-41-resume.sh" apply "$approved"
jq -e '.versionAfter == 41 and .switchOutcome == "REPLACED"' "$W/upgrade-41/adapter-resume-result.json"
eq "$(h "$wrapper")" "$(jq -er .wrapperAfter "$W/upgrade-41/adapter-resume-result.json")"
```

Conservare il claim e la prima ricevuta di guasto. Se una ripresa consuma il claim e fallisce ancora prima del CAS, riconciliare il guasto prima di approvare un nuovo plan, usando nomi nuovi per i report. Uno stato diverso richiede la riconciliazione di testa, pubblicazione e wrapper prima di proseguire.

### Consegna al passo 5

Lo start richiede un'altra decisione. Per 40 usare la ricevuta D-042 nuova, per 39 o 41 quella originale vincolata dall'acceptance della 39. Passare `--volatile-rootfs-result "$rf" --volatile-rootfs-result-sha256 "$(h "$rf")" --volatile-source "$sealer"` a `operate start <sequenza> <wrapper-sha>` in plan e apply. Salvare `start.plan.json` e `start.apply.json` con `record` e verificare `SEMANTIC_PROVIDER_R3_STARTED`. Leggere su file CID selezionati, epoche, rinnovo delle scadenze nft nelle due famiglie e sonda C. La query multi-parola di Semantic #75 con provenienza dei risultati resta la verifica applicativa, quando quella release è selezionata. In ritorno verificare anche la sonda della baseline con il CID originario. [Procedura rilascio e sonda C](PROCEDURE_RILASCIO.md)

## Tempo da riservare

Stima da validare con l'operatore, senza misure VPS per questa consegna. Riservare **45–90 minuti prima del fermo** con custodie disponibili, per attestazioni, inbox, profilo e unpack D-042. Riservare **60–120 minuti di finestra**, con 15–25 per stop/CREATE/A2, 15–35 per il confronto D-042 e i suoi eventuali modi 0711, 15–25 per B1/firma/andata e il resto per readback, start e sonde. Tenere **30–60 minuti di margine** per ripresa o ritorno. Rinviare lo stop se mancano il custode, i pin privati o la conferma della compatibilità Engine e della disponibilità delle sequenze 40 e 41.
