# Attivazione Semantic T2 del 7 dicembre 2026

## Sequenza dopo D-107

| Testa | Selezione |
| --- | --- |
| 40 | Semantic #75 e coppia R3 v40 |
| 41 | Semantic T2 e coppia R3 v40 |
| 42 | Andata D-107 con Semantic T2, adapter conservato e southbound quota |
| 43 | Ritorno D-107 con Semantic T2 e southbound originale |
| 44 | Prima sequenza disponibile per un ritorno Semantic T2 dopo la 43, da qualificare e autorizzare |

Il ritorno T2 dopo D-107 richiede una nuova verifica A2 della catena e del CID
#75 custodito. V27 e V28 restano committate. Se la quota resta selezionata
sulla 42, la 43 resta riservata al suo ritorno e non si salta una sequenza.
[Procedura D-107](OUF_SEMANTIC_PROVIDER_QUOTA_D107.md)

## Procedura storica qualificata prima di D-107

I blocchi seguenti documentano la qualifica 40 → 41 → 42 precedente alla
riallocazione. I book di ritorno T2 con numero 42 sono conservati come blob
della PR #283 e come copie `*-v42-t2-historical.sh`. Le istruzioni di
dispatch di ritorno qui sotto valgono per la sola riproduzione storica in
laboratorio.

Avanzamento da Semantic #75 con R3 40 a T2 con R3 41. Dopo la firma della 41,
il ritorno su 42 riusa lo stesso CID di #75 e la coppia R3 della 40. V27 e V28
committate restano nel database. Prima della firma, il piano di ritorno può
proporre la 40 se A2 riconcilia gli effetti già registrati.

**Finestra da autorizzare.** Il GO tecnico è dato dalle run CI [G3 47686690102][g3]
(40→41→42) e [D-080 47680645644][d080] (#75 dopo V27/V28 con scritture T2,
PR #282/#283). La review indipendente successiva al NO-GO ha dato GO al merge
della PR #283 (riferimento custodito `sprint-03/parere-sem2-go2.md`, commit
`404681f` del fascicolo privato). Il GO alla finestra resta subordinato al
preflight del §5. Il documento del 6 dicembre registra il NO-GO di allora.
[Decisione del 6 dicembre e prove richieste](OUF_SEMANTIC_T2_GO_20261206.md)

Prima di aprire, il custode deve avere la chiusura del ritorno 39, le ricevute
D-115 della 40, la consegna T2 ammessa, il profilo A2 installato, i reviewer
abilitati e una finestra approvata con tempo sufficiente per eseguire il ritorno.

[g3]: https://github.com/GioNob/ouf-deploy/actions/runs/47686690102/job/146199702353
[d080]: https://github.com/GioNob/ouf-deploy/actions/runs/47680645644

Eseguire i blocchi in Bash dopo aver valorizzato i segnaposto dal fascicolo
privato. I risultati grezzi, i percorsi di sito, i digest di sito e gli estratti
di log restano in custodia D-058. Usare Bash senza tracing e sessioni già
autenticate. Registrare nel verbale pubblico gli esiti e i riferimenti ammessi.

## 1. Valori di sito da leggere

L'account non privilegiato autorizzato può leggere lo stato e le epoche con i
grant esatti dei lettori. La riga `authorization` dà lo SHA dei byte di `40.json`
quando la sequenza è 40. `verified=false` indica che la verifica della catena
firmata spetta al custode. Il digest dell'intera directory si calcola da root.
[Lettori R3](OUF_R3_READERS.md) · [Grant consegnati](../ops/vps/readers/91-ouf-r3-readers)

```bash
set -euo pipefail
r3=/usr/local/libexec/ouf-readers/r3
reader=(sudo -n /usr/bin/python3.13 -I -B)
"${reader[@]}" "$r3/r3-status.py"
"${reader[@]}" "$r3/r3-supervisor-journal.py"
```

I comandi seguenti sono per il custode root. `d115_site` è il site approvato
usato per l'andata D-115. `start_receipt` è la ricevuta dello start 40 in
esercizio. La procedura D-115 propone `start.apply.json`, ma il percorso esatto
proviene dal verbale dello start. In caso di upgrade ripreso usare la ricevuta
del CAS riuscito. Acquisire separatamente lo SHA approvato di ciascuna fonte.
[Finestra D-115](OUF_R3_V40_WINDOW_RUNBOOK.md#41-emettere-e-selezionare-la-40)

```bash
set -euo pipefail
d115_site='<site-D115-forward-approvato>'
upgrade_receipt='<ricevuta-D115-del-CAS-riuscito>'
start_receipt='<ricevuta-D115-dello-start-40-riuscito>'
a2state=/opt/ouf-a2/state
install_root=$(jq -er .installRoot "$d115_site")
w=$(jq -er .work "$d115_site")
wrapper=$(jq -er .wrapper "$d115_site")
base_inputs="$w/forward/inputs.json"
base_authorization="$install_root/authorization/40.json"
d042="$w/d042/result.json"
volatile_source=$(jq -er .offline.source "$d115_site")
sha() { sha256sum -- "$1" | cut -d ' ' -f1; }
binding() { jq -cn --arg path "$1" --arg sha256 "$(sha "$1")" '{$path,$sha256}'; }
jq -e '.sequence == 40 and .decision == "OPERATE"' "$base_authorization"
test "$(sha "$base_authorization")" = "$(jq -er .payloadSha256 "$w/issue40.apply.json")"
jq -e '.versionBefore == 39 and .versionAfter == 40 and .switchOutcome == "REPLACED"' \
  "$upgrade_receipt"
test "$(sha "$wrapper")" = "$(jq -er .wrapperAfter "$upgrade_receipt")"
jq -e '.status == "SEMANTIC_PROVIDER_R3_STARTED"
  and .lastObservation.authorization.sequence == 40' "$start_receipt"
test "$(sha "$base_authorization")" = \
  "$(jq -er .lastObservation.authorization.sha256 "$start_receipt")"
jq -e '.rule == "D-042"' "$d042"
for role in adapter southbound; do
  cid=$(jq -er --arg r "$role" '.lastObservation.candidates[$r].cid' "$start_receipt")
  test "$cid" = "$(jq -er --arg r "$role" '.roles[$r].containerId' "$d042")"
done
test -d "$volatile_source"
test "$(jq -er .sourceManifestSha256 "$d042")" = \
  "$(jq -er .offline.sourceManifestSha256 "$d115_site")"
jq -e '.schema == "ouf.semantic-provider-r3-inputs.v1"' "$base_inputs"
for field in wrapper upgradeReceipt startReceipt d042 baseInputs baseAuthorization; do
  case "$field" in
    wrapper) path=$wrapper ;;
    upgradeReceipt) path=$upgrade_receipt ;;
    startReceipt) path=$start_receipt ;;
    d042) path=$d042 ;;
    baseInputs) path=$base_inputs ;;
    baseAuthorization) path=$base_authorization ;;
  esac
  printf '%s ' "$field"
  binding "$path"
done
printf 'volatileSource %s\n' "$volatile_source"

for field in authorityProfile python systemctl docker; do
  path=$(jq -er --arg k "$field" '.[$k].path' "$d115_site")
  test "$(sha "$path")" = "$(jq -er --arg k "$field" '.[$k].sha256' "$d115_site")"
  printf '%s ' "$field"
  jq -ec --arg k "$field" '.[$k]' "$d115_site"
done
socket=$(jq -er '.docker.socket | select(startswith("unix:///"))' "$d115_site")
test -S "${socket#unix://}"
docker=$(jq -er .docker.path "$d115_site")
export DOCKER_API_VERSION=1.44

/usr/bin/python3 -I -B - "$install_root" "$a2state" <<'EOF'
from hashlib import sha256
from pathlib import Path
import re
import sys

sys.path.insert(0, '/opt/ouf-a2/lib')
from mandate import digest
from store import read, trusted

authorization = Path(sys.argv[1]) / 'authorization'
state = Path(sys.argv[2])
pointer = read(state / 'last-closed')
if not re.fullmatch(r'[1-9][0-9]*', pointer['run']):
    raise SystemExit('HELD LAST_CLOSED')
run = state / pointer['run']
archive = read(run / 'closed-transaction')
plan = read(run / 'plan')
stage = read(run / 'stage')
result = read(run / 'result')
if not (digest(archive) == pointer['archive'] and archive['result'] == digest(result)
        and stage['parent'] == digest(plan) and plan['sequence'] == 39
        and stage['cid'] == plan['old'] and result['readiness'] == 'UP'
        and result['ingress'] == 'VERIFIED' and result['probe'] == 'C_PROBE_PASSED'):
    raise SystemExit('HELD RETURN_ARCHIVE')
hashes = {p.name: sha256(trusted(p, private=True).read_bytes()).hexdigest()
          for p in authorization.iterdir()}
print('authoritySha256', digest(hashes))
print('returnArchiveSha256', digest(archive))
print('originalCid', stage['cid'])
EOF

return_run=$(jq -er '.run | select(test("^[1-9][0-9]*$"))' "$a2state/last-closed")
original_cid=$(jq -er '.cid | select(test("^[0-9a-f]{64}$"))' "$a2state/$return_run/stage")
semantic_profile=$(jq -er '.files.semanticProfile.path' "$base_inputs")
test "$(sha "$semantic_profile")" = "$(jq -er .files.semanticProfile.sha256 "$base_inputs")"
semantic_name=$(jq -er .containerName "$semantic_profile")
format='{{.Id}} {{.Name}} {{.Image}} {{.State.Status}} {{.State.Pid}} {{.State.StartedAt}}'
test "$("$docker" --host "$socket" inspect --format '{{.Id}}' "$semantic_name")" = "$original_cid"
"$docker" --host "$socket" inspect --format "$format" "$original_cid"
jq -er .image "$semantic_profile"
```

| Campo | Valore e lacuna da risolvere |
| --- | --- |
| `semanticT2Base.wrapper`, `upgradeReceipt`, `startReceipt`, `d042` | Usare i quattro binding `{path, sha256}` sopra. Confrontare con il fascicolo D-115, compreso lo SHA indipendente di D-042. Se manca la ricevuta approvata, lo stato live da solo non consente di ricostruirla. |
| `semanticT2Base.volatileSource` | Directory `.offline.source` del site D-115, da confrontare con l'argomento `--volatile-source` dello start 40 custodito. Il risultato D-042 conserva il digest del manifesto, senza attestare da solo il percorso usato. |
| `semanticT2Base.authoritySha256`, `returnArchiveSha256` | Digest JSON canonici dell'esecutore. Il primo copre la mappa nome file → SHA dei byte della directory `authorization`. Il secondo copre il contenuto canonico di `closed-transaction`. Confrontare con la catena autenticata e la chiusura approvata. |
| `site.baseInputs`, `site.baseAuthorization` | I due binding sopra. `baseInputs` deve coincidere con `inputs` e `inputs_sha256` del book D-115 `books40/issue-40.sh`, da leggere come testo senza eseguirlo. Usare gli stessi `path` e `sha256` in `probe.C_R3_INPUTS` e `probe.C_R3_INPUTS_SHA256`. |
| `site.originalCid`, `site.wrapper`, `site.authorityProfile` | CID dello `stage` di ritorno 39, confrontato con nome e image ID di #75 restituiti dall'inspect e dal profilo D-115. `wrapper` è il solo percorso. Per `authorityProfile` riusare il binding approvato del site D-115, verificato con l'anchor. Leggere i digest senza aprire le chiavi. |
| `site.systemctl`, `site.docker`, `semanticT2Base.books.python` | Riutilizzare i binding dei binari D-115 dopo la verifica dei byte. `docker` contiene anche `socket` in forma `unix:///…`, da verificare contro il socket del profilo A2 e l'Engine effettivo. |
| `semanticT2Base.books.delivery`, `semanticT2Base.books.site` | Il percorso della consegna e il binding del nuovo site si ottengono al §3. Un lettore R3 non li produce. Se il fascicolo non identifica base inputs, ricevute o sorgente volatile, il custode deve recuperare la consegna originale prima del GO. |

Leggere le due righe del book D-115 e controllare il sigillo della sorgente
volatile nella sessione root, con le variabili del blocco precedente.

```bash
issue_book="$w/books40/issue-40.sh"
issue_inputs=$(sed -n "s/^inputs='\(.*\)'$/\1/p" "$issue_book")
issue_inputs_sha=$(sed -n "s/^inputs_sha256='\(.*\)'$/\1/p" "$issue_book")
test "$base_inputs" = "$issue_inputs"
test "$(sha "$base_inputs")" = "$issue_inputs_sha"
test "$(sha "$volatile_source/sources.json")" = "$(jq -er .sourceManifestSha256 "$d042")"
jq -er '.sourceHashes | to_entries[] | "\(.value)  \(.key)"' "$volatile_source/sources.json" | \
  (cd -- "$volatile_source" && sha256sum --check --strict --status)
```

## 2. Pubblicazione dei book 41/42 e `artifactCommit`

La pubblicazione dei quattro book avviene **via Git**. La PR #283 li ha già
integrati in `3ebfbf25ad6aa4a659d1a6a6882dbfb9a13fcd64`, antenato di `3adb0b70`.
Usare il merge #283 come `artifactCommit` per `issue-41`, `upgrade-41`,
`issue-42` e `upgrade-42`, dopo aver verificato i blob qui sotto. Il `sourceCommit`
di quei quattro wrapper è il loro `C=`. Il workflow `semantic-a2-cutover.yml`
consuma i book installati. La qualifica G3 prova i book e pubblica ricevute.

Per `start`, `stop` e `probe` di 40, 41 e 42, il merge #283 contiene anche i blob
generici approvati per questo profilo. Le nove voci puntano rispettivamente a
`ops/vps/r3-operate.sh` per `start`/`stop` e `ops/vps/c-probe.sh` per `probe`.
Confrontare ciascun ruolo con il fascicolo di qualifica. Il `sourceCommit` di
ciascun blob viene dal suo `C=`. Conservare dal draft le voci storiche.

Eseguire da Git Bash nel clone Deploy. `deploy_commit` è lo SHA approvato per
installazione e dispatch, con questo ramo partito da `3adb0b70`. Verificare che
coincida con la testa protetta `main` prima di preparare il profilo e di aprire
la finestra. Se è avanzata, serve revisione della nuova testa e un profilo
allineato a quella revisione. Un candidato di book con byte diversi richiede
una PR approvata, la qualifica dei nuovi byte e il nuovo SHA del merge.
Con `origin` SSH, usare credenziali già disponibili alla sessione e la host key
già approvata e registrata nel `known_hosts` usato da OpenSSH.

```bash
set -euo pipefail
export GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never GH_PROMPT_DISABLED=1
export GIT_SSH_COMMAND='ssh -o BatchMode=yes -o StrictHostKeyChecking=yes'
repo=GioNob/ouf-deploy
deploy_clone='/c/dev/ouf/<clone-deploy>'
artifact_commit=3ebfbf25ad6aa4a659d1a6a6882dbfb9a13fcd64
deploy_commit='<sha-integrale-Deploy-approvato>'
pins=ops/vps/r3-runbook-pins-v41-v42.json
cd -- "$deploy_clone"
git fetch --no-tags origin main </dev/null
test "$(git rev-parse FETCH_HEAD)" = "$deploy_commit"
test "$(gh api "repos/$repo/branches/main" --jq '.protected')" = true
git merge-base --is-ancestor "$artifact_commit" "$deploy_commit"
git --no-pager show -s --format='%H %s' "$artifact_commit"
git cat-file blob "$artifact_commit:$pins"
for head in 41 42; do
  for op in issue upgrade; do
    path="ops/vps/r3-$op-v$head.sh"
    git cat-file blob "$artifact_commit:$path" | grep '^C='
    git cat-file blob "$artifact_commit:$path" | sha256sum
  done
done
for path in ops/vps/r3-operate.sh ops/vps/c-probe.sh; do
  git cat-file blob "$artifact_commit:$path" | grep '^C='
  git cat-file blob "$artifact_commit:$path" | sha256sum
done
```

Se le qualifiche mancano, usare i seguenti dispatch con gli input approvati.
Confrontare le ricevute G3 con i book e i pin della finestra. Per D-080 usare
le coordinate dell'immagine ammessa dal publisher. Se GitHub attesta la
scadenza di un artefatto, il percorso di ricostruzione ammesso e i suoi campi
aggiuntivi sono nel GO. Il trasporto serve solo se manca la ricevuta d'inbox
per lo stesso candidato. Approvare il job di trasporto sull'environment
`ouf-vps-privileged` dopo aver confrontato publisher, artifact e digest attesi.

```bash
set -euo pipefail
export GH_PROMPT_DISABLED=1
repo=GioNob/ouf-deploy
ref=main
t2_commit='<commit-Semantic-T2-approvato>'
t2_run='<run-CI-Semantic-T2>'
t2_artifact='<artifact-ID-Semantic-T2>'
t2_zip='<sha256-ZIP-originale-T2>'
t2_image='<image-ID-T2-con-prefisso-sha256>'
gh workflow run g3-vm-qualification.yml -R "$repo" --ref "$ref" \
  -f semantic_t2_only=true </dev/null
gh workflow run semantic-t2-d080.yml -R "$repo" --ref "$ref" \
  -f candidate_commit="$t2_commit" -f candidate_run="$t2_run" \
  -f candidate_artifact="$t2_artifact" -f candidate_zip_sha256="$t2_zip" \
  -f candidate_image_id="$t2_image" </dev/null
```

```bash
set -euo pipefail
export GH_PROMPT_DISABLED=1
repo=GioNob/ouf-deploy
ref=main
t2_run='<run-CI-Semantic-T2-qualificato>'
t2_artifact='<artifact-ID-Semantic-T2-qualificato>'
gh workflow run semantic-release-artifact-transport.yml -R "$repo" --ref "$ref" \
  -f source_run="$t2_run" -f source_artifact="$t2_artifact" </dev/null
```

## 3. Profilo A2 e consegna

Il custode prepara sul VPS il JSON `site` nuovo, in custodia root, dai binding
verificati al §1. Usare una directory nuova per la consegna sigillata. La
generazione locale parte da un checkout dedicato e pulito del commit approvato.
I nomi sotto `C:\dev\ouf\ouf-installation-lab` sono percorsi di esempio per
i due input privati esistenti. Il preparatore li usa in ingresso e scrive un
profilo nuovo. L'operatore compila i campi con i riscontri approvati:

- `commit` uguale a `deploy_commit`. `runbooks` completo da 27 a 40 per
  `start`, `stop`, `probe` e da 28 a 40 per `issue`, `upgrade`.
- `semanticT2Base` con i campi del §1 e `books` con `delivery`, `python`, `site`.
  `site` ha `schema` uguale a `ouf.semantic-provider-r3-t2-book-site.v1` e solo
  `baseInputs`, `baseAuthorization`, `authorityProfile`, `wrapper`,
  `originalCid`, `systemctl`, `docker` oltre allo schema.
- `nextSuccessorImage` con `ci`, `inbox`, `migrationsField`,
  `predecessorMigrations` approvati da publisher e DBA. `semanticDatabase`,
  `queue`, `probe`, `roleCids` e gli altri binding installativi devono
  corrispondere al sito. Per la prova worker configurare anche `queue.proof`
  con `subject`, `keyHash`, `fingerprint`, `provider`, `uri` e
  `queue.proofWaitSeconds` secondo il profilo approvato.
- La mappa dei soli 13 ruoli dei §§1–2 associa ogni chiave `start-N`, `stop-N`,
  `probe-N`, `issue-N`, `upgrade-N` pertinente a uno SHA Git integrale. I tre
  ruoli della 40 e i cinque per ciascuna delle 41 e 42 formano le 13 chiavi.

Per sigillare `site`, proseguire nella stessa shell root del §1. Il percorso
è scelto dal custode e deve essere nuovo.

```bash
set -euo pipefail
umask 077
set -o noclobber
site='<nuovo-site-T2-VPS>'
python=$(jq -er .python.path "$d115_site")
jq -cn --arg schema ouf.semantic-provider-r3-t2-book-site.v1 \
  --argjson baseInputs "$(binding "$base_inputs")" \
  --argjson baseAuthorization "$(binding "$base_authorization")" \
  --arg wrapper "$wrapper" --arg originalCid "$original_cid" \
  --slurpfile d115 "$d115_site" '
    {$schema,$baseInputs,$baseAuthorization,$wrapper,$originalCid} +
    ($d115[0] | {authorityProfile,systemctl,docker})' | \
  "$python" -I -B -c 'import json,sys
print(json.dumps(json.load(sys.stdin),sort_keys=True,separators=(",",":")))' > "$site"
binding "$site"
```

In Git Bash su Windows usare Python nativo già installato, dichiarato come
percorso dell'eseguibile. Dalla radice del clone, verificare i book generati
contro il merge pubblicato prima di usare la consegna. L'hash del manifesto è
anche il valore `manifest=` richiesto dai quattro wrapper.

```bash
set -euo pipefail
umask 077
export GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never GIT_NO_REPLACE_OBJECTS=1
clone='/c/dev/ouf/<clone-deploy-dedicato>'
python='/c/<percorso-Python-Windows>/python.exe'
lab=/c/dev/ouf/ouf-installation-lab
draft="$lab/<draft-A2-privato>.json"
mapping="$lab/<mappa-privata-book-artifactCommit>.json"
profile="$lab/<nuovo-profilo-Semantic-T2>.json"
delivery="$lab/<nuova-consegna-Semantic-T2>"
bundle="$lab/<nuovo-archivio-Semantic-T2>.tar"
deploy_commit='<sha-integrale-Deploy-approvato>'
artifact_commit=3ebfbf25ad6aa4a659d1a6a6882dbfb9a13fcd64
pins=ops/vps/r3-runbook-pins-v41-v42.json
cd -- "$clone"
test "$(git rev-parse HEAD)" = "$deploy_commit"
test -z "$(git status --porcelain)"
test ! -e "$delivery"
test ! -e "$bundle"
source_commit=$(git cat-file blob "$artifact_commit:$pins" | "$python" -B -c \
  'import json,sys; print(json.load(sys.stdin)["issue-41"]["sourceCommit"])')
"$python" -B scripts/gen_r3_runbook_delivery.py "$source_commit" \
  --semantic-t2 --books "$delivery-books" --delivery "$delivery"
git cat-file blob "$artifact_commit:$pins" | cmp - "$delivery-books/${pins##*/}"
for head in 41 42; do
  for op in issue upgrade; do
    path="ops/vps/r3-$op-v$head.sh"
    git cat-file blob "$artifact_commit:$path" | cmp - "$delivery-books/${path##*/}"
  done
done
(cd -- "$delivery" && sha256sum --check --strict --status SHA256SUMS)
tar -C "$delivery" -cf "$bundle" .
"$python" -B scripts/pin-semantic-t2-a2.py --repo "$clone" --draft "$draft" \
  --artifacts "$mapping" --deploy-commit "$deploy_commit" --output "$profile"
sha256sum -- "$bundle" "$delivery/SHA256SUMS" "$profile"
```

Trasferire TAR e profilo sul canale privato autorizzato. Se il sito usa SCP,
usare la sessione autorizzata già configurata con host key nota e staging
privato già creato. Rieseguire da Git Bash con i percorsi della postazione.

```bash
set -euo pipefail
vps='<alias-SSH-approvato>'
staging='<staging-privato-VPS-gia-pronto>'
bundle='<tar-generato-al-passo-precedente>'
profile='<profilo-generato-al-passo-precedente>'
scp -B -o StrictHostKeyChecking=yes -- "$bundle" "$profile" "$vps:$staging/" </dev/null
```

Per la consegna copiare soltanto il contenuto del TAR verificato. Sul VPS il
custode root esegue il blocco con i digest dalla postazione.

```bash
set -euo pipefail
umask 077
bundle='<tar-in-staging-VPS>'
bundle_sha='<sha256-tar-dalla-postazione>'
manifest_sha='<sha256-manifesto-dalla-postazione>'
delivery='<directory-VPS-nuova-in-semanticT2Base.books.delivery>'
printf '%s  %s\n' "$bundle_sha" "$bundle" | sha256sum --check --strict --status
mkdir -m 0700 -- "$delivery"
tar -xf "$bundle" -C "$delivery" --no-same-owner --no-same-permissions
cd -- "$delivery"
printf '%s  %s\n' "$manifest_sha" SHA256SUMS | sha256sum --check --strict --status
sha256sum --check --strict --status SHA256SUMS
```

## 4. Reinstallazione A2 sul VPS

Sospendere i dispatch privilegiati e attendere che i job in corso terminino.
Usare il clone dedicato in custodia root, con tutti gli oggetti dei pin, anche
quelli storici. Controllare i cambiamenti del plan contro la distinta approvata
per la revisione A2 effettivamente installata.
[Copia e reinstallazione](PROCEDURE_RILASCIO.md#copia-verifica-sha-256-e-reinstallazione)

```bash
set -euo pipefail
umask 077
set -o noclobber
export GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND='ssh -o BatchMode=yes'
checkout='<clone-Deploy-VPS-root>'
profile_stage='<profilo-in-staging-VPS>'
profile='<nuovo-profilo-VPS-root>'
profile_sha='<sha256-profilo-dalla-postazione>'
deploy_commit='<sha-integrale-Deploy-approvato>'
receipt_dir='<directory-custodia-A2-gia-pronta>'
cd -- "$checkout"
git fetch --no-tags origin main </dev/null
test "$(git rev-parse FETCH_HEAD)" = "$deploy_commit"
test -z "$(git status --porcelain)"
git checkout --detach "$deploy_commit"
test ! -e "$profile"
test ! -L "$profile"
printf '%s  %s\n' "$profile_sha" "$profile_stage" | sha256sum --check --strict --status
install -o root -g root -m 0600 -- "$profile_stage" "$profile"
printf '%s  %s\n' "$profile_sha" "$profile" | sha256sum --check --strict --status
test "$(jq -er .commit "$profile")" = "$deploy_commit"
/usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$profile" \
  > "$receipt_dir/executor.plan.json"
jq '.files | with_entries(select(.value.action != "unchanged"))' \
  "$receipt_dir/executor.plan.json" > "$receipt_dir/executor.changed.json"
jq -er '.planSha256 | select(test("^[0-9a-f]{64}$"))' "$receipt_dir/executor.plan.json"
```

Il delta dei book atteso su una base fino a 40 è `create` per
`/opt/ouf-a2/books/{issue,upgrade,start,stop,probe}-{41,42}`. Per la 40,
`/opt/ouf-a2/books/{start,stop,probe}-40` cambia solo se il pin o il modo
installato differisce. Aspettarsi anche `/opt/ouf-a2/profile.json` e la
manutenzione di `/opt/ouf-a2/managed-files.json`, gestita dall'installatore
come inventario, fuori da `.files`. `issue-40` e `upgrade-40` restano pin storici.
Se l'installazione precedente termina alla 39, il plan deve creare anche i
cinque ruoli della 40. In quel caso verificare i pin storici di `issue-40` e
`upgrade-40` nel draft prima di approvare il delta.

Al cambio di revisione Deploy, includere il delta del bootstrap
`/usr/local/sbin/ouf-a2`, dei file sotto `/opt/ouf-a2/lib` e del pacchetto
`/opt/ouf-a2/books/seaweedfs-cert-renewal/<commit>` previsto dalla base
`3adb0b70`, compreso `TlsProbe.class`. In quella base il pacchetto comprende
lo script di installazione, due unità systemd e le sorgenti del rinnovo. Il plan
può includere la rimozione della vecchia consegna di rinnovo gestita. Il delta
esatto dipende dal checkout A2 installato. Confrontare i byte `before` e `after`
e i modi con la distinta del custode. Cambi a sudoers, lock, book storici o stato
operativo fuori dal delta approvato bloccano l'apply. Il journal A2 è protetto.

Dopo la review del plan, continuare con il digest approvato dal custode.

```bash
set -euo pipefail
umask 077
set -o noclobber
checkout='<clone-Deploy-VPS-root>'
profile='<nuovo-profilo-VPS-root>'
receipt_dir='<stessa-directory-custodia-A2>'
approved='<planSha256-approvato>'
cd -- "$checkout"
test "$approved" = "$(jq -er .planSha256 "$receipt_dir/executor.plan.json")"
/usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$profile" --plan-sha256 "$approved" \
  > "$receipt_dir/executor.apply.jsonl"
test "$(tail -n 1 "$receipt_dir/executor.apply.jsonl")" = OUF_A2_INSTALLED
test "$(git rev-parse HEAD)" = "$(jq -er .commit /opt/ouf-a2/profile.json)"
```

## 5. Preflight in sola lettura a ridosso della finestra

Eseguire una volta in Bash root con `psql` in sola lettura, `PGSERVICE` e CA
già in custodia. Il blocco scrive solo il nuovo report. `private_sums` è la
distinta di sito approvata indipendentemente, con profilo installato, wrapper,
catena, ricevute, fonti, binari, trasporto T2 e byte della finestra. Usare SHA-256
per i file ammessi dalla D-058. `frame40`
contiene il frame atteso dal fascicolo, proiettato con lo stesso formato sotto.
I CID attesi vengono dal D-115 e dal ritorno 39, l'adapter custodito dallo stop
D-115. `failed_cid` è vuoto se il nome è libero. Se occupato va valorizzato solo
con il CID fermo già riconciliato dal custode. Evitare la stampa degli env e
dei bind integrali. Il confronto esclude le MAC. Il plan R3 legge la MAC viva
quando costruisce le regole ARP. [Regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026)

```bash
set -euo pipefail
umask 077
set -o noclobber
out='<nuovo-file-preflight-privato>'
private_sums='<distinta-sha256-approvata>'
frame40='<frame-40-atteso-in-custodia>'
deploy_commit='<sha-integrale-Deploy-approvato>'
semantic_cid='<cid-75-da-ritorno-39>'
adapter_cid='<cid-adapter-40>'
southbound_cid='<cid-southbound-40>'
retained_adapter_cid='<cid-adapter-39-custodito>'
failed_cid='' # valorizzare solo con il CID di archivio già riconciliato
pgservice='<servizio-PostgreSQL-in-sola-lettura>'
readiness_url='<url-https-readiness-Semantic>'
ca='<file-CA-approvato>'
p=/opt/ouf-a2/profile.json
window=/etc/ouf/r3-release-window.json
r3=/usr/local/libexec/ouf-readers/r3
reader=(sudo -n /usr/bin/python3.13 -I -B)
(
  trap 'rc=$?; if (( rc != 0 )); then printf "HELD PRECHECK rc=%s\n" "$rc"; fi' EXIT
  test "$EUID" -eq 0
  date -u +%FT%TZ
  sha256sum --check --strict --status "$private_sums"
  test "$(jq -er .commit "$p")" = "$deploy_commit"
  now=$(date +%s)
  jq -e --argjson now "$now" '
    .schema == "ouf.semantic-provider-quota-window.v1" and
    .opensAt > 0 and .opensAt < .closesAt and $now < .closesAt' "$window"
  install_root=$(jq -er .installRoot "$p")
  auth="$install_root/authorization"
  test -s "$auth/40.json"
  for head in 41 42; do test ! -e "$auth/$head.json"; done
  find "$auth" -maxdepth 1 -type f -printf '%f\n' | sort -V
  for head in 40 41 42; do
    ops=(start stop probe)
    if (( head != 40 )); then ops+=(issue upgrade); fi
    for op in "${ops[@]}"; do
      role="$op-$head"
      file=$(jq -er --arg r "$role" '.runbooks[$r].path' "$p")
      hash=$(jq -er --arg r "$role" '.runbooks[$r].sha256' "$p")
      source=$(jq -er --arg r "$role" '.runbooks[$r].sourceCommit' "$p")
      printf '%s  %s\n' "$hash" "$file" | sha256sum --check --strict --status
      test "$(grep '^C=' "$file")" = "C=$source"
    done
  done
  delivery=$(jq -er .semanticT2Base.books.delivery "$p")
  for role in issue-41 upgrade-41 issue-42 upgrade-42; do
    file=$(jq -er --arg r "$role" '.runbooks[$r].path' "$p")
    manifest=$(sed -n 's/^manifest=//p' "$file")
    printf '%s  %s\n' "$manifest" "$delivery/SHA256SUMS" | \
      sha256sum --check --strict --status
  done
  (cd -- "$delivery" && sha256sum --check --strict --status SHA256SUMS)
  site=$(jq -er .semanticT2Base.books.site.path "$p")
  socket=$(jq -er .docker.socket "$site")
  test "${socket#unix://}" = "$(jq -er .socket "$p")"
  docker=$(jq -er .docker.path "$site")
  systemctl=$(jq -er .systemctl.path "$site")
  engine=(env DOCKER_API_VERSION=1.44 "$docker" --host "$socket")
  ver='{{.Server.Version}} {{range .Server.Components}}{{if eq .Name "containerd"}}'
  ver+='{{.Version}}{{end}}{{end}}'
  "${engine[@]}" version --format "$ver"
  "$systemctl" show containerd.service --property=ActiveState,SubState,MainPID
  status=$("${reader[@]}" "$r3/r3-status.py")
  printf '%s\n' "$status"
  jq -se '
    any(.[]; .step == "authorization" and .sequence == 40 and .decision == "OPERATE")
    and any(.[]; .step == "lease" and .state == "LEASE_READY" and .leaseAuthorized)
    and any(.[]; .step == "supervisor" and .state == "ACTIVE")
    and ([.[] | select(.step == "role" and .epoch.live == true)] | length == 2)
  ' <<< "$status"
  "${reader[@]}" "$r3/r3-supervisor-journal.py"
  "${reader[@]}" "$r3/r3-epoch-diag.py" 40
  for role in adapter southbound; do
    epoch=$(jq -er --arg r "$role" 'select(.step == "role" and .role == $r).epoch.epoch' \
      <<< "$status")
    "${reader[@]}" "$r3/r3-epoch-timeline.py" "$role" "$epoch"
  done
  fmt='{{.Id}} {{.Name}} {{.Image}} {{.State.Status}} {{.State.Pid}} {{.State.StartedAt}}'
  fmt+=' {{json .HostConfig.OomKillDisable}} {{range $n,$e := .NetworkSettings.Networks}}'
  fmt+='{{$n}} {{$e.NetworkID}} {{$e.IPAddress}} {{json $e.Aliases}} {{end}}'
  frame=$("${engine[@]}" container inspect --format "$fmt" \
    "$semantic_cid" "$adapter_cid" "$southbound_cid" "$retained_adapter_cid")
  printf '%s\n' "$frame"
  printf '%s\n' "$frame" | cmp - "$frame40"
  reserved="$(jq -er .retainedName "$p")-v40"
  failed=$(jq -er .failedName "$p")
  names=$("${engine[@]}" container ls -a --format '{{.Names}}')
  if grep -Fxq -- "$reserved" <<< "$names"; then exit 2; fi
  if grep -Fxq -- "$failed" <<< "$names"; then
    test -n "$failed_cid"
    test "$("${engine[@]}" inspect --format '{{.Id}} {{.State.Status}}' "$failed")" = \
      "$failed_cid exited"
  else
    test -z "$failed_cid"
  fi
  find /opt/ouf-a2/state -maxdepth 2 -type f \
    \( -name '*.claim' -o -name '*.receipt' -o -name '*.failure' \
       -o -name 'last-closed' -o -name 'completed-forward' -o -name 'forward*' \
       -o -name 'return*' \) -printf '%P\n' | sort
  export PGSERVICE="$pgservice" PGCONNECT_TIMEOUT=5
  export PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=5000'
  psql -X -w -v ON_ERROR_STOP=1 <<'EOF'
BEGIN READ ONLY;
SET LOCAL lock_timeout = '1500ms';
SELECT oid FROM pg_database WHERE datname=current_database();
SELECT installed_rank, version, script, checksum, success
  FROM ouf_sem.flyway_schema_history ORDER BY installed_rank;
SELECT state, count(*) FROM ouf_sem.discovery_request GROUP BY state ORDER BY 1;
SELECT NOT EXISTS (SELECT 1 FROM ouf_sem.discovery_request
  WHERE state IN ('PENDING','RUNNING')) AS queue_empty
\gset
\if :queue_empty
\echo QUEUE_EMPTY
\else
\echo HELD_QUEUE_NOT_EMPTY
SELECT 1 / 0;
\endif
SELECT relation::regclass, mode, granted, count(*) FROM pg_locks
  WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
  GROUP BY 1, 2, 3 ORDER BY 1, 2, 3;
SELECT state, wait_event_type, count(*) FROM pg_stat_activity
  WHERE datname=current_database() GROUP BY 1, 2 ORDER BY 1, 2;
SELECT format('SELECT %L, state::text, count(*) FROM %I.%I GROUP BY state ORDER BY 2',
              table_name, table_schema, table_name)
  FROM information_schema.columns WHERE table_schema='ouf_sem' AND column_name='state'
  AND table_name IN ('discovery_dependency','discovery_incident','discovery_provider_slot')
  ORDER BY table_name
\gexec
COMMIT;
EOF
  http=$(curl --silent --show-error --fail --max-time 10 --proto '=https' \
    --cacert "$ca" --output /dev/null --write-out '%{http_code}' -- "$readiness_url")
  test "$http" = 200
  printf 'HTTP %s\nPREFLIGHT_COLLECTED\n' "$http"
) > "$out" 2>&1
```

`PREFLIGHT_COLLECTED` conclude la raccolta. Prima del GO il custode deve
confermare catena firmata e rinnovi, tabelle per ruolo, epoche e PID/startTicks,
wrapper, mount/modi e la riconciliazione di tutti i claim, compresi quelli D-115.
Il DBA confronta OID, prefisso Flyway, lock e code con gli stati ammessi. Il
responsabile acquisisce il riscontro Semantic/MCP esistente con provenienza
e verifica il tempo residuo. `HELD`, esiti mancanti o autorizzazioni 41/42 già
presenti fermano l'apertura fino alla riconciliazione. Il plan del workflow è
separato dalla raccolta e registra lo scope del run in A2.

## 6. Finestra, prova e ritorno

Prima dell'orario di apertura il custode pubblica i byte della finestra
approvata in `/etc/ouf/r3-release-window.json`, root `0600`, secondo la
procedura di rilascio. Il preflight verifica quegli stessi byte. Chiudere gli
ingressi e gli enqueue previsti dal mandato e verificare la coda vuota. Usare
`worker_proof=true` solo con prova qualificata e dati della richiesta di
chatbot già concordati. Questa procedura usa la coda `empty` per entrambi i
versi. [Mandato e finestra](PROCEDURE_RILASCIO.md#prerequisiti-e-preflight-in-sola-lettura)

### Dispatch forward verso 41

Usare una sessione GitHub già autenticata. Prendere il run dall'URL del
dispatch o da Actions e verificare commit, tentativo, evento e workflow prima
della review. Le approvazioni in **Review deployments** sono decisioni umane
distinte, senza prompt da terminale. Passare alla fase successiva dopo aver
confrontato **Cosa approvi** con il digest e i risultati del job precedente.

```bash
set -euo pipefail
export GH_PROMPT_DISABLED=1
repo=GioNob/ouf-deploy
ref=main
workflow=semantic-a2-cutover.yml
deploy_commit='<sha-integrale-Deploy-installato-e-approvato>'
test "$(gh api "repos/$repo/branches/$ref" --jq '.commit.sha')" = "$deploy_commit"
gh workflow run "$workflow" -R "$repo" --ref "$ref" \
  -f release=next -f direction=forward -f queue=empty -f worker_proof=true </dev/null
```

Il blocco di verifica del run vale anche per il ritorno. Usare il run esatto e
una directory privata già preparata. Rileggere la coda delle approvazioni dopo
ogni fase, con lo stesso run e digest del job in attesa.

```bash
set -euo pipefail
umask 077
export GH_PROMPT_DISABLED=1
repo=GioNob/ouf-deploy
run='<id-run-restituito-dal-dispatch>'
deploy_commit='<sha-integrale-Deploy-installato-e-approvato>'
evidence='<directory-custodia-run-gia-pronta>'
gh api "repos/$repo/actions/runs/$run/attempts/1" > "$evidence/run-attempt-1.json"
jq -e --arg sha "$deploy_commit" --arg repo "$repo" --arg run "$run" '
  (.id | tostring) == $run and .run_attempt == 1 and .head_sha == $sha
  and .head_branch == "main" and .head_repository.full_name == $repo
  and .event == "workflow_dispatch" and .path == ".github/workflows/semantic-a2-cutover.yml"
' "$evidence/run-attempt-1.json"
gh run view "$run" -R "$repo" --attempt 1 --json status,conclusion,jobs
gh api "repos/$repo/actions/runs/$run/pending_deployments" \
  --jq '.[].environment.name'
```

| Ordine | Cosa verificare prima di avanzare |
| --- | --- |
| `plan` automatico | Testa 40, #75 e image ID T2 approvato, coda vuota, finestra e `returnSequence=42`. Conservare il digest del piano. |
| Approva `apply <digest>` su `ouf-vps-privileged` | Stop R3 40 e custodia #75. A2 prepara T2 fermo al gate USR1 e il piano `issue-41`. Verificare CID, generazione, ingressi chiusi, lease quiescente e piano delle migrazioni. |
| Approva `migrate <digest>` quando presente | Confrontare delta residuo V27/V28, OID, prefisso e checksum Flyway, prova D-080 e mandato residuo. Verificare gli script effettivamente committati prima della firma. Se il job è saltato, riconciliare il prefisso già applicato e il motivo attestato dal piano. |
| Approva `sign <digest>` | Il singolo job governa `issue-41` → `upgrade-41` → `start-41`, poi USR1, readiness, sonda C e readback finale. Verificare scope, digest del payload, `supersedes` della 40 e coppia R3 preservata. La review copre anche gli effetti successivi della fase `sign`. |
| Verifica USR1 e `Started` | Richiedere ricevute di issue, upgrade, start, signal e probe, R3 41/lease attivo, readiness `UP` e `C_PROBE_PASSED`. Verificare Java sulla stessa generazione del claim USR1. Per altri moduli Java entrati in una nuova generazione durante la finestra, verificare nel journal del rispettivo owner l'USR1 e il `Started` di quella generazione. |

Usare questo blocco root per leggere una transizione con firma conclusa.
Impostare `journal_run` al run che possiede `issue.receipt` e `upgrade.receipt`,
`effects_run` a quello che possiede start, USR1 e probe e `result_run` a quello
che contiene `result`. Nel percorso normale i tre ID coincidono. Dopo il
recupero di uno start fallito, usare il run originario per `journal_run` e
il run di ripresa riuscito per `effects_run` e `result_run`.
Per il ritorno diretto alla 40, impostare `journal_run` come `effects_run`.
Il filtro dei log emette il solo esito `JAVA_STARTED` dalla generazione
registrata. La prova chatbot è una verifica funzionale separata.

```bash
set -euo pipefail
umask 077
journal_run='<run-di-issue-e-upgrade>'
effects_run='<run-di-start-usr1-e-probe>'
result_run='<run-che-chiude-lesito>'
head=41 # 42 dopo la firma della 41, 40 solo per il ritorno prima della firma
expected_cid='<cid-T2-o-CID-75-originario-per-42>'
p=/opt/ouf-a2/profile.json
state=/opt/ouf-a2/state
issuance="$state/$journal_run"
effects="$state/$effects_run"
result="$state/$result_run/result"
site=$(jq -er .semanticT2Base.books.site.path "$p")
socket=$(jq -er .docker.socket "$site")
docker=$(jq -er .docker.path "$site")
engine=(env DOCKER_API_VERSION=1.44 "$docker" --host "$socket")
r3=/usr/local/libexec/ouf-readers/r3
reader=(sudo -n /usr/bin/python3.13 -I -B)
if (( head != 40 )); then
  jq -e --argjson head "$head" '.result.sequence == $head and .result.decision == "OPERATE"
    and .result.status == "SEMANTIC_PROVIDER_OPERATION_AUTHORIZATION_ISSUED"' \
    "$issuance/issue.receipt"
  jq -e --argjson head "$head" '.result.versionAfter == $head
    and .result.status == "SEMANTIC_PROVIDER_R3_UPGRADED_WAITING"' "$issuance/upgrade.receipt"
fi
jq -e --argjson head "$head" '.result.lastObservation.authorization.sequence == $head
  and .result.status == "SEMANTIC_PROVIDER_R3_STARTED"' "$effects/start.receipt"
jq -e --slurpfile profile "$p" '
  ([.result.lastObservation.candidates[].cid] | sort) == ($profile[0].roleCids | sort)
' "$effects/start.receipt"
jq -e '.result.sent == 1' "$effects/signal.receipt"
jq -e '.result.status == "C_PROBE_PASSED"' "$effects/probe.receipt"
jq -e '.ingress == "VERIFIED" and .readiness == "UP" and .probe == "C_PROBE_PASSED"' "$result"
pid=$(jq -er .pid "$effects/signal.claim")
since=$(jq -er .startedAt "$effects/signal.claim")
fmt='{{.Id}} {{.State.Status}} {{.State.Pid}} {{.State.StartedAt}}'
test "$("${engine[@]}" inspect --format "$fmt" "$expected_cid")" = \
  "$expected_cid running $pid $since"
test "$(ps -p "$pid" -o comm=)" = java
"${engine[@]}" logs --since "$since" "$expected_cid" 2>&1 | \
  awk '/Started [[:alnum:]_.$]+ in [0-9.]+ seconds/ {found=1}
       END {if (found) print "JAVA_STARTED"; else exit 1}'
test "$("${engine[@]}" inspect --format "$fmt" "$expected_cid")" = \
  "$expected_cid running $pid $since"
status=$("${reader[@]}" "$r3/r3-status.py")
printf '%s\n' "$status"
jq -se --argjson head "$head" '
  any(.[]; .step == "authorization" and .sequence == $head and .decision == "OPERATE")
  and any(.[]; .step == "lease" and .state == "LEASE_READY" and .leaseAuthorized)
  and any(.[]; .step == "supervisor" and .state == "ACTIVE")
  and ([.[] | select(.step == "role" and .epoch.live == true)] | length == 2)
' <<< "$status"
```

Per il forward, dopo `sign` e il readback sopra, l'operatore riapre
l'ammissione MCP per l'enqueue della sola discovery di prova autorizzata.
Con l'enqueue abilitato, approvare `proof <digest>` sul risultato di `sign`
e inviare subito dal chatbot la richiesta concordata, con lo stesso soggetto,
chiave di idempotenza e fingerprint del profilo `queue.proof`. Il proprietario
della prova fornisce la richiesta esatta e i riferimenti. Attendere `SUCCEEDED`,
verificare candidato e provenienza attesi e custodire `worker-proof` del run
approvato.

```bash
set -euo pipefail
run='<id-run-con-proof-approvato>'
jq -e '.state == "SUCCEEDED" and (.requestId != null)' \
  "/opt/ouf-a2/state/$run/worker-proof"
```

### Dispatch return verso 42

Fermare le prove e far confermare nuovamente coda vuota e tempo per il
ritorno. Determinare dai journal se `issue-41` ha pubblicato. Dopo firma,
riconciliare prima un eventuale CAS parziale della 41. Il ritorno deve legare
la 42 al CID #75 custodito e alla stessa coppia R3. Prima della firma, il piano
può selezionare la 40 e saltare issue/upgrade, secondo l'esito A2. Se la finestra
è scaduta, pubblicare i byte di una nuova finestra autorizzata prima del nuovo
dispatch. [Recupero A2](PROCEDURE_RILASCIO.md#semantic-t2--recupero-a2-di-un-run-interrotto)

```bash
set -euo pipefail
export GH_PROMPT_DISABLED=1
repo=GioNob/ouf-deploy
ref=main
workflow=semantic-a2-cutover.yml
deploy_commit='<sha-integrale-Deploy-installato-e-approvato>'
test "$(gh api "repos/$repo/branches/$ref" --jq '.commit.sha')" = "$deploy_commit"
gh workflow run "$workflow" -R "$repo" --ref "$ref" \
  -f release=next -f direction=return -f queue=empty -f worker_proof=false </dev/null
```

Verificare il nuovo run con il blocco precedente. Approvare `apply` sul plan
che conserva T2 fermo e ripristina #75 al gate. Verificare l'inventario Flyway
conservato e, nel percorso normale di ritorno, `migrate` saltato. Approvare
`sign` sul piano del ritorno. Nel percorso dopo la firma della 41, attendere
`issue-42`, `upgrade-42`, `start-42`, USR1 e sonda C nello stesso job. Ripetere
il blocco di verifica con `head=42`, CID originario #75 e journal del ritorno.
Per il ritorno prima della firma, impostare `head=40` dopo che il piano e i
lettori hanno confermato il percorso senza nuova autorizzazione.
Prima di riaprire gli ingressi confermare i due CID R3, lease, epoche, rete e
alias, il CID T2 conservato fermo e lo stesso OID e storia Flyway del DBA.
Riprovare dal chatbot la ricerca di riferimento di #75 con provenienza. Il
record di chiusura richiede esito e ricevute nel fascicolo privato.

### Esito incerto o recupero

Un claim consumato richiede riconciliazione prima di ogni nuovo dispatch.
Conservare il claim originale e lo SHA dei byte. Per stop/start sospeso usare
`compensate`, per la sonda usare `retry-probe`, solo se il caso corrisponde alla
review di recupero. Se la catena, il CID o l'epoca divergono, il proprietario
deve riconciliare prima di autorizzare il passo. Lo stesso vale se `proof`
fallisce dopo un `sign` riuscito. In quel caso verificare la testa firmata e
trattare l'esito chatbot come prova separata.

```bash
set -euo pipefail
export GH_PROMPT_DISABLED=1
repo=GioNob/ouf-deploy
ref=main
workflow=semantic-a2-cutover.yml
deploy_commit='<sha-integrale-Deploy-installato-e-approvato>'
direction='<compensate-oppure-retry-probe>'
failure_run='<run-originale>'
failure_claim_sha256='<sha256-byte-claim-originale>'
test "$(gh api "repos/$repo/branches/$ref" --jq '.commit.sha')" = "$deploy_commit"
gh workflow run "$workflow" -R "$repo" --ref "$ref" \
  -f release=next -f direction="$direction" -f queue=empty -f worker_proof=false \
  -f failure_run="$failure_run" -f failure_claim_sha256="$failure_claim_sha256" </dev/null
```

Verificare il nuovo run e approvare solo `apply` sul digest di recupero.
Dopo `RECONCILED` rileggere il sito e ripartire dal checkpoint riconciliato
con una nuova review. Se l'owner attesta `STOP_NOT_EXECUTED` con zero richieste
Docker, usare un nuovo piano sullo stato riletto e una nuova approvazione.
I book e il gate USR1 restano sotto l'esecutore A2.

### Verifica dell'assenza di prompt

Da Git Bash, dalla radice del clone, cercare anche le letture interne dei
wrapper. Il `read -r` dei quattro book legge il risultato di `stat`. I due
`read -r` di `r3-operate.sh` e `c-probe.sh` leggono file di stato con
redirezione esplicita. Il nome `read` nel lettore Python è un alias di
funzione. Queste letture funzionano con lo stdin chiuso. L'esempio di
reinstallazione nella procedura generale usa un digest dichiarato prima
dell'apply in luogo del prompt da terminale.

```bash
set -euo pipefail
pattern='input\(|(^|[[:space:]])read[[:space:]]|/dev/tty|getpass'
audit=(scripts/pin-semantic-t2-a2.py scripts/gen_r3_runbook_delivery.py
  scripts/semantic-t2-r3-book.py scripts/install-ouf-a2.py scripts/ouf-a2-executor
  ops/vps/r3-{issue,upgrade}-v{41,42-t2-historical}.sh ops/vps/r3-semantic-t2.sh.in
  ops/vps/r3-operate.sh ops/vps/c-probe.sh ops/vps/readers/r3-*.py
  .github/workflows/semantic-a2-cutover.yml)
grep -nE "$pattern" "${audit[@]}" || test "$?" -eq 1
```
