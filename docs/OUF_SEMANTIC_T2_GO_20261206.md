# Semantic T2 · 40 → 41 → 42 · 6 dicembre 2026

**NO-GO per il cutover.** L’owner riporta la 40 in esercizio con l’adapter keyword e l’adapter 39 fermo in custodia. La 41 è riservata al forward Semantic. La 42 ripristina lo stesso CID Semantic #75 con la coppia R3 della 40. V27 e V28 committate restano nel database. Prima della firma, il ritorno può avvenire sulla 40 quando le prove A2 riconciliano gli effetti. Il percorso riprende le PR #277 e #279 e la [finestra v40](OUF_R3_V40_WINDOW_RUNBOOK.md).

## Custodia e pin

| Testa | Book | Input e riscontro |
|---|---|---|
| 40 | stop, start, probe | Chiusura A2 del ritorno 39, catena firmata fino alla 40, ricevute D-115 di upgrade e start, wrapper 40, Semantic #75 e inventario predecessore. |
| 41 | issue, upgrade, start, stop, probe | OPERATE che succede alla 40, profilo Semantic del CID T2 gated, acceptance e ricette della coppia R3 v40. |
| 42 | issue, upgrade, start, stop, probe | OPERATE che succede alla 41, profilo del CID #75 ripristinato, medesima coppia R3. |

Per tutti e tre gli start, D-047 usa risultato D-042 della coppia 40 con digest indipendente e directory della sorgente volatile corrispondente. Acquisire in custodia il D-042 effettivo della 40. Conservare il southbound firmato, le ricette B1 rev. 6 e l’acceptance v5.1. Ogni book deve provare il proprio runtime effettivo. Il profilo A2 mantiene i ruoli contigui da 27 e lega ciascuna consegna a `artifactCommit`, `sourceCommit` e SHA-256. Il workflow e l’installatore usano il commit Deploy approvato. I pin privati sono input dell’operatore, custoditi fuori da Git. [Loader](../tools/privileged_executor/runbooks.py) · [Installatore](../scripts/install-ouf-a2.py)

Il preparatore deriva i pin dai blob Git locali approvati e scrive un profilo privato nuovo. Il draft porta i book storici fino a 40, il blocco `semanticT2Base` con `authoritySha256`, `returnArchiveSha256`, i binding `wrapper`, `upgradeReceipt`, `startReceipt`, `d042` e la directory `volatileSource`. La mappa privata associa ciascuno dei 13 ruoli in tabella al commit dell'artefatto. L'installatore convalida poi i byte e i binding di sito.

```bash
python3 -B scripts/pin-semantic-t2-a2.py \
  --repo "$DEPLOY_CLONE" --draft "$A2_PRIVATE_DRAFT" --artifacts "$A2_BOOK_COMMITS" \
  --deploy-commit "$REVIEWED_DEPLOY_COMMIT" --output "$A2_PRIVATE_PROFILE"
```

I quattro book 41/42 sono generati nel worktree. Il compositore ricostruisce i byte dell’autorizzazione 40 a partire dal suo indice D-115 e dal profilo Semantic originario. Le autorizzazioni successive mantengono acceptance, lease, CID, ricette e sigilli della coppia e selezionano il solo profilo Semantic. Il ritorno richiede lo stesso CID Semantic custodito. Il controller di upgrade riusa i due registri previa lettura delle epoche terminali e pubblica wrapper e configurazione per la nuova testa. [Composizione](../tools/semantic_provider_r3/semantic_t2.py) · [Pin SHA-256](../ops/vps/r3-runbook-pins-v41-v42.json)

Generare la consegna locale sigillata con `python3 -B scripts/gen_r3_runbook_delivery.py "$BASE_SOURCE_COMMIT" --semantic-t2 --delivery "$NEW_DELIVERY_DIR"`. Usare lo `sourceCommit` riportato nei pin. Lo `artifactCommit` va compilato dopo la pubblicazione approvata dei quattro book. Il draft privato aggiunge `semanticT2Base.books` con la directory assoluta `delivery` e due binding `{path, sha256}`, `python` e `site`. Il sito `ouf.semantic-provider-r3-t2-book-site.v1` contiene i binding `baseInputs`, `baseAuthorization`, `authorityProfile`, `systemctl`, il `docker` con socket, il percorso `wrapper` e `originalCid` del Semantic #75 custodito. `baseInputs` è l’indice esatto dell’issue D-115 della 40. [Contratto del book](../scripts/semantic-t2-r3-book.py) · [Preparatore dei pin](../scripts/pin-semantic-t2-a2.py)

## Preflight VPS in sola lettura

Eseguire ciascun blocco col rispettivo account già autorizzato. Passare i valori di sito tramite l’ambiente della shell chiamante. L’output privato va acquisito in custodia secondo la procedura del sito.

```bash
set -euo pipefail
: "${ADAPTER_EPOCH:?HELD EPOCA_ADAPTER}" "${SOUTHBOUND_EPOCH:?HELD EPOCA_SOUTHBOUND}"
[[ $ADAPTER_EPOCH =~ ^[0-9]+$ && $SOUTHBOUND_EPOCH =~ ^[0-9]+$ ]] ||
  { printf '%s\n' 'HELD EPOCHE_R3'; exit 2; }
reader=(sudo -n /usr/bin/python3.13 -I -B)
r3=/usr/local/libexec/ouf-readers/r3
"${reader[@]}" "$r3/r3-status.py"
"${reader[@]}" "$r3/r3-supervisor-journal.py"
"${reader[@]}" "$r3/r3-epoch-timeline.py" adapter "$ADAPTER_EPOCH"
"${reader[@]}" "$r3/r3-epoch-timeline.py" southbound "$SOUTHBOUND_EPOCH"
# Eseguire la forma esplicita col grant installato per la testa corrente.
"${reader[@]}" "$r3/r3-epoch-diag.py" 40
```

Il custode confronta testa e wrapper 40, PID/startTicks ed epoche, rinnovi, tabelle per ruolo, supervisore e lease `ACTIVE / LEASE_READY / true` con i file D-115. I lettori sono diagnostici e riportano `verified=false`. [Lettori](OUF_R3_READERS.md) · [Grant](../ops/vps/readers/91-ouf-r3-readers)

```bash
set -euo pipefail
: "${DOCKER_SOCKET:?HELD SOCKET}" "${SEMANTIC_CID:?HELD CID_SEMANTIC}" \
  "${ADAPTER_CID:?HELD CID_ADAPTER}" "${SOUTHBOUND_CID:?HELD CID_SOUTHBOUND}" \
  "${RETAINED_ADAPTER_CID:?HELD CID_ADAPTER_CUSTODITO}" \
  "${RETAINED_NAME_40:?HELD NOME_RISERVATO}" "${FAILED_NAME:?HELD NOME_ARCHIVIO}"
engine=(env DOCKER_API_VERSION=1.44 docker --host "unix://$DOCKER_SOCKET")
"${engine[@]}" version --format '{{.Server.Version}} {{range .Server.Components}}{{if eq .Name "containerd"}}{{.Version}}{{end}}{{end}}'
systemctl show containerd.service --property=ActiveState,SubState,MainPID
"${engine[@]}" container inspect --format \
  '{{.Id}} {{.Name}} {{.Image}} {{.State.Status}} {{.State.Pid}} {{.State.StartedAt}} {{json .HostConfig.OomKillDisable}} {{range $n,$e := .NetworkSettings.Networks}}{{$n}} {{$e.NetworkID}} {{$e.IPAddress}} {{json $e.Aliases}} {{end}}' \
  "$SEMANTIC_CID" "$ADAPTER_CID" "$SOUTHBOUND_CID" "$RETAINED_ADAPTER_CID"
"${engine[@]}" container ls -a --filter "name=$RETAINED_NAME_40" --filter "name=$FAILED_NAME" \
  --format '{{.ID}} {{.Names}} {{.State}}'
```

Confrontare nome, CID, immagine, stato, rete/IP/alias, mount e modi con i valori approvati. Verificare che ogni nome riservato libero sia assente e che un eventuale `failedName` corrisponda esattamente all’archivio A2. Acquisire la MAC viva quando il plan R3 costruisce le regole ARP. La verifica D-042 su un CID mai partito richiede anche il confronto sul banco della vista Engine e dei mountpoint. [MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026) · [D-042](OUF_R3_V40_WINDOW_RUNBOOK.md#23-a2-e-d-042-sul-cid-esatto)

```bash
set -euo pipefail
: "${A2_PROFILE:?HELD PROFILO}" "${A2_BOOKS:?HELD BOOK}" "${A2_STATE:?HELD JOURNAL}" \
  "${R3_INSTALL:?HELD INSTALLAZIONE_R3}" "${R3_WRAPPER:?HELD WRAPPER}" \
  "${D042_RESULT:?HELD D042}" "${PRIVATE_CHECKSUMS:?HELD PIN}"
sudo -n sha256sum --check --strict --status "$PRIVATE_CHECKSUMS"
sudo -n sha256sum -- "$A2_PROFILE" "$R3_WRAPPER" "$D042_RESULT"
sudo -n find "$R3_INSTALL/authorization" -maxdepth 1 -type f -printf '%f\n' | sort -V
sudo -n find "$A2_BOOKS" -maxdepth 1 -type f -exec sha256sum -- '{}' +
sudo -n find "$A2_STATE" -maxdepth 2 -type f \
  \( -name '*.claim' -o -name '*.receipt' -o -name 'last-closed' -o -name 'completed-forward' -o -name 'forward*' -o -name 'return*' \) \
  -printf '%P\n' | sort
```

La distinta privata contiene anche i digest di runtime, sorgenti D-047, artifact e ricevute. Per il probe 40, C_R3_INPUTS e relativo SHA-256 puntano all'indice autenticato della 40. Verificare la dismissione della finestra D-115 e la disponibilita delle sequenze 41/42. Il custode verifica la catena firmata e riconcilia ogni claim con il rispettivo esito, compresi i claim D-115. Il manifest A2 deve corrispondere al workflow protetto. L’elenco di file da solo certifica soltanto la presenza di coppie e checkpoint.

```bash
set -euo pipefail
: "${PGSERVICE:?HELD SERVIZIO_POSTGRES_LETTURA}" "${SEMANTIC_READINESS_URL:?HELD URL}" \
  "${SEMANTIC_CA:?HELD CA}"
PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=1500' \
  psql -X -w -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT oid FROM pg_database WHERE datname=current_database();
SELECT installed_rank, version, script, checksum, success
  FROM ouf_sem.flyway_schema_history ORDER BY installed_rank;
SELECT relation::regclass, mode, granted, count(*)
  FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
  GROUP BY relation, mode, granted ORDER BY 1, 2, 3;
SELECT state, wait_event_type, count(*) FROM pg_stat_activity
  WHERE datname=current_database() GROUP BY state, wait_event_type ORDER BY 1, 2;
SELECT format('SELECT %L AS relation, state::text, count(*) FROM %I.%I GROUP BY state ORDER BY 2',
              table_name, table_schema, table_name)
  FROM information_schema.columns
  WHERE table_schema='ouf_sem' AND column_name='state'
    AND table_name IN ('discovery_request','discovery_dependency','discovery_incident','discovery_provider_slot')
  ORDER BY table_name
\gexec
SELECT tablename FROM pg_tables WHERE schemaname='ouf_sem'
  AND tablename LIKE 'discovery%' ORDER BY tablename;
COMMIT;
SQL
curl --silent --show-error --fail --max-time 10 --proto '=https' --cacert "$SEMANTIC_CA" \
  --output /dev/null --write-out '%{http_code}\n' -- "$SEMANTIC_READINESS_URL"
```

Il DBA confronta il prefisso SQL con gli inventari ammessi e legge conteggi di coda, incidenti e slot con le query della versione rilevata. Il custode acquisisce una lettura Semantic/MCP esistente con provenienza. Un plan A2 è una fase governata e può consumare claim.

## Prove richieste

Il caso ospitato `g3/adapter-switch-semantic-t2` usa Docker 29.8.1 e containerd 2.3.5 di sistema. Riprende la 40 con D-042 e attraversa i book effettivi con il Semantic di fixture. Rileva diniego sul common lock, finestra scaduta, assenza di replay, preservazione dei registri, avvio delle due teste, USR1 e ritorno allo stesso CID. Le ricevute native sono attese.

```bash
gh workflow run g3-vm-qualification.yml --ref sprint-03/task-sem2-prep -f semantic_t2_only=true
```

**G3.** Usare un guest isolato con Docker 29.8.1 e containerd 2.3.5 di sistema. Il caso D-042 esistente verifica lo store e il motore. La prova Semantic deve esercitare i book reali, dall’issue al CAS e fino a start, USR1 e `Started`, prima sulla 41 e poi sulla 42. Dopo qualsiasi `docker restart` di un applicativo `ouf-*`, verificare la generazione e riaprire il cancello USR1 secondo R-072 prima di attendere `Started`. Osservare scope di claim e assenza di replay con contesa del common lock e scadenza, compresi stop compensativo, namespace e retry C di #279. Conservare ricevute del motore, testa, lease, epoche, tabelle, CID, profilo e sonde a ogni checkpoint. [Harness G3](../tests/vm/harness.py) · [Caso D-042](../tests/vm/g3/adapter_switch_mountpoints.py)

**D-080.** Usare lo stesso PostgreSQL popolato per ogni singolo caso. Partire da #75 con V26, provare #75 dopo la sola V27 e ripetere sullo stesso schema dopo V28. Il caso di ritorno completo deve includere scritture T2 prima di riavviare il CID #75. Attestare stesso database/OID, storia e checksum conservati, ricerca e scrittura, worker precedente su coda con retry/dedup, slot occupato e incidente/backoff rappresentativi. Acquisire le due immagini esatte da artifact ammessi. [Regola D-080](PROCEDURE_RILASCIO.md#qualifica-d-080-prima-di-abilitare-il-ritorno)

Il workflow `semantic-t2-d080.yml` usa un runner GitHub ospitato. Fissa #75 al commit `ffa81696`, run `46394630601`, artifact `15365885230`, SHA ZIP e digest OCI già ammessi. Per T2 richiede i pin della consegna approvata. Verifica commit e albero, run del publisher, SHA ZIP, archivio interno, identità dell'immagine e inventario SQL. Se il publisher indica che un artifact è scaduto, `rebuild_expired=true` abilita la ricostruzione dal Dockerfile della revisione CI esatta. La ricevuta distingue i due percorsi e indica se i byte ZIP originali sono stati verificati. La ricostruzione deve riprodurre gli ID ammessi. Un errore di accesso o un artefatto irreperibile senza metadati verificabili blocca la prova.

La fixture parte da `f7c04b6`. L'applicazione e il database condividono una rete locale isolata. La prova avvia #75 su V26, ripete lettura e scrittura su V27 sullo stesso CID, osserva uno slot V27 riservato e un secondo richiedente in attesa, quindi fa scrivere T2 su V27 col worker disattivato. Dopo V28 avvia il worker T2, esegue le scritture e apre un incidente 429 con Retry-After oltre il budget. Il ritorno riavvia #75 sullo stesso database, legge le scritture T2, esegue una nuova discovery con adozione e verifica l'incidente e il backoff conservati. In entrambi i ritorni #75 riprova e completa lo stesso job dopo un 429 transitorio. La sonda dello slot usa le funzioni PostgreSQL V27 e annulla la sola transazione dei due job sintetici. Il profilo del banco usa credenziali effimere, il worker attivo su #75 e T2/V28 e il mirror spento.

Dopo la pubblicazione del workflow sul ramo predefinito, usare i cinque valori della consegna T2 ammessa.

```bash
gh workflow run semantic-t2-d080.yml --repo GioNob/ouf-deploy --ref sprint-03/task-sem2-prep \
  -f candidate_commit="$T2_COMMIT" -f candidate_run="$T2_RUN" \
  -f candidate_artifact="$T2_ARTIFACT" -f candidate_zip_sha256="$T2_ZIP_SHA256" \
  -f candidate_image_id="$T2_IMAGE_ID"
```

Il job pubblica `semantic-t2-d080-<run>-<attempt>` dopo verifica dell'attestazione GitHub della ricevuta JSON. Ogni checkpoint riporta database/OID, storia con checksum Flyway e SHA SQL, ID e osservazioni applicative dove pertinenti. La qualifica applicativa ospitata è pendente. [Workflow](../.github/workflows/semantic-t2-d080.yml) · [Patch](../patches/semantic-t2-d080-v27-v28.patch)

Per un artefatto marcato scaduto, aggiungere `-f rebuild_expired=true` e il commit del checkout CI per il ruolo interessato tramite `predecessor_tested_commit` o `candidate_tested_commit`. I pin del run, dello ZIP originale e dell'immagine ammessa restano obbligatori.

## Registro del 6 dicembre

Integrato il delta locale di #279. Suite esecutore 184 passati e 9 saltati, handoff 4 passati, matrice interruzioni 18 passati e 1 saltato. Verifiche di sintassi shell e argomenti obbligatori concluse. Docker locale risponde accesso negato sul socket e WSL rifiuta l'elenco delle distribuzioni. Lo stato 40 proviene dall'owner. Il banco G3 di sito e l'esecuzione di D-080 restano aperti.

## Consegne umane

- **Custode D-115.** Consegnare un fascicolo privato con chiusura 39, ricevute 40, catena, wrapper, D-042 e sorgenti volatili. Verificare la distinta per digest e disponibilità di 41 e 42. La 40 resta il percorso di ritorno prima della firma, secondo le prove A2.
- **Publisher Semantic.** Consegnare i due artifact ammessi e la prova D-080 sui loro image ID. Verificare SHA ZIP, commit/run e history V27/V28. In ritorno si riusa il CID #75 custodito.
- **Operatore.** Consegnare le ricevute G3 dal guest con i pin del motore. Verificare la 42 attiva, #75 e il lease della coppia R3 della 40. Un esito incerto resta in custodia per riconciliazione.
