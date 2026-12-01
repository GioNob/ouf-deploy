# Procedure operative di rilascio OUF

Procedure basate sui rilasci eseguiti il 30 novembre e il 1º dicembre 2026.

Il repository del componente pubblica il candidato dalla CI della pull request (PR).
`ouf-deploy` governa la consegna e l'attivazione sul VPS. Il profilo privato lega
l'esecutore alla revisione di `ouf-deploy` e ai valori dell'installazione.

Eseguire i comandi in Bash, sostituendo i segnaposto tra `< >`. Usare `gh` con
accesso ai repository coinvolti. Inizializzare nella shell locale il riferimento
a `ouf-deploy` usato dai dispatch.

```bash
deploy='<namespace>/ouf-deploy'
```

Per ogni operazione usare il `main` protetto e un nuovo run di GitHub Actions.
Concordare la sequenza con il revisore abilitato all'environment
`ouf-vps-privileged`. Per ciascun job protetto aprire **Review deployments**,
leggere **Da approvare** nelle annotazioni o **Cosa approvi** nel riepilogo del job
precedente e scegliere **Approve and deploy** dopo il confronto dei dati e del digest.
Conservare run, digest e ricevute nel registro operativo riservato.

## 1. Rilasciare UDP, Ingestion, Onboarding o MCP

### 1.1 Fissare il candidato della CI e pubblicare i pin

1. Partire dalla testa approvata della PR del modulo e dal relativo run CI riuscito.
   Acquisire numero della PR, SHA della testa e dell'albero, filename del workflow,
   ID del run, tentativo, ID e nome dell'artefatto. Il commit testato può essere
   il merge di prova della CI. Verificare che includa la testa approvata e che il
   suo albero coincida con quello richiesto dal profilo.
2. Prendere `zipSha256` dal digest GitHub dello ZIP originale, togliendo il
   prefisso `sha256:`. Aprire il pacchetto qualificato e ricavare nome e ID
   dell'immagine dai metadati del publisher. Per Java leggere `imageTag` e
   `imageId` in `manifest.json`. Per MCP usare `image-id.txt`,
   `image-config.json` e `source-commit.txt`.
   Verificare i checksum dell'archivio. Per `ci.imageId` usare l'ID completo
   `sha256:…` idoneo allo store Docker di destinazione tra quelli verificati.
3. Riportare i valori nel blocco `ci` di
   `config/module-release/<modulo>.example.json`. Compilare `repository`, `workflow`,
   `pullRequest`, `sourceCommit`, `sourceTree`, `runId`, `runAttempt`, `artifactId`,
   `zipSha256`, `imageName` e `imageId`. Usare i campi del rispettivo esempio
   per `manifestSchema` e `artifactPrefix` dove presenti. Per MCP compilare anche
   `publisherFormat`, `publisherCommit`, `sourceBranch`, `tag` e `transportSha256`.
   Quest'ultimo è il digest attestato dalla ricevuta del trasporto MCP. Se
   occorre ancora ricavarlo, predisporre il JSON del runner del passo 1.2 e
   acquisire la ricevuta con un trasporto preliminare approvato (passo 1.3).
   [Metadati MCP](../tools/module_release/mcp_artifact.py)
4. Aprire in `ouf-deploy` una PR verso `main` con i pin e le coordinate CI della
   sorgente. Verificare che il check **VPS workflows manual only** sia verde.
   Controllare i trigger `push`, i filtri di ramo e percorso, i selettori
   `runs-on` e gli eventuali workflow riusati per il diff destinato a `main`.
   Il push deve avviare zero job self-hosted. Ottenere l'approvazione e fare il
   merge della PR dei pin. Verificare i check sullo SHA risultante e tenere aperta
   la PR del modulo fino alla verifica in esercizio (R-032).
   [Controllo dei workflow](../.github/workflows/vps-workflows-manual-only.yml) ·
   [Regola R-032](OUF_VPS_WORKFLOWS_MANUAL_ONLY.md)

Per leggere i metadati dalla sorgente e confrontarli con l'esempio del modulo:

```bash
repo_modulo='<repository-modulo>'
pr_modulo='<numero-pr-modulo>'
source_run='<id-run-ci>'
source_artifact='<id-artefatto>'

gh pr view "$pr_modulo" -R "$repo_modulo" --json headRefOid,headRefName,reviewDecision
source_commit=$(gh pr view "$pr_modulo" -R "$repo_modulo" --json headRefOid --jq '.headRefOid')
gh api "repos/$repo_modulo/git/commits/$source_commit" --jq '.tree.sha'
gh api "repos/$repo_modulo/actions/runs/$source_run" \
  --jq '{id, path, event, head_sha, run_attempt, conclusion, pull_requests}'
gh api "repos/$repo_modulo/actions/artifacts/$source_artifact" \
  --jq '{id, name, digest, expired, workflow_run}'
```

### 1.2 Aggiornare il profilo privato e installare l'esecutore

Impostare `commit` allo SHA completo del `main` di `ouf-deploy` dopo il merge.
Aggiornare `modules.<modulo>` con gli stessi pin, l'immagine in esercizio, il
comando, le reti e gli alias funzionali, la readiness, l'inbox e il journal
dell'installazione. Per una migrazione fissare il database, lo stato iniziale
e le modifiche previste secondo il profilo del modulo.
[Contratto dei profili](OUF_MODULE_RELEASE.md)

Onboarding legge l'esempio versionato per il trasporto. Per gli altri moduli
aggiornare anche il JSON di trasporto leggibile dal runner, con i soli blocchi
`module` e `ci`, nel percorso indicato dalla variabile corrispondente:

- UDP usa `UDP_RELEASE_TRANSPORT_PROFILE`.
- Ingestion usa `INGESTION_RELEASE_TRANSPORT_PROFILE`.
- MCP usa `MCP_RELEASE_TRANSPORT_PROFILE`.

Verificare che `MODULE_RELEASE_INBOX` corrisponda all'`inbox` del modulo.
Per MCP, riportare nel profilo privato lo stesso `ci.transportSha256` dei pin.

#### Qualifica D-080 prima di abilitare il ritorno

1. Preparare un PostgreSQL popolato con dati rappresentativi e la storia di
   partenza del rilascio, in un ambiente di qualifica. Usare l'immagine esatta
   del predecessore e quella del candidato, con la configurazione reale di
   esercizio dei due, inclusi gli argomenti di avvio e i binding effettivi.
2. Avviare il candidato, applicare le migrazioni previste e verificare una
   scrittura tramite il normale percorso applicativo. Registrare storia e
   schema risultanti.
3. Riavviare il predecessore sullo stesso PostgreSQL, con lo schema risultante
   e i dati scritti dal candidato. Verificare che superi le letture di quei dati,
   le nuove scritture e i retry con l'esito applicativo atteso.
4. Custodire la prova documentata con i due image ID, i riferimenti alla
   configurazione effettiva, la storia e lo schema prima e dopo, e gli esiti
   delle operazioni. Con il profilo di qualifica, ripetere il rilascio da una
   copia della stessa baseline fino a `READY` ed eseguire anche il ritorno
   governato del passo 1.5 sullo schema risultante, con le approvazioni e la
   ricevuta `ROLLED_BACK`.
   Nel profilo destinato al rilascio impostare `migration.rollbackCompatible`
   a `true` solo dopo il completamento di entrambe le prove.

#### Copia, verifica SHA-256 e reinstallazione

Attendere la fine dei job privilegiati e sospendere i nuovi dispatch durante
l'installazione. Usare un clone dedicato di proprietà di root sul VPS, con gli
oggetti Git approvati, e una directory di staging privata con modo `0700`.
Usare percorsi assoluti. Dalla postazione che custodisce il profilo:

```bash
(
  set -euo pipefail
  vps='<VPS>'
  profilo='<profilo>'
  staging='<profilo-staging-vps>'

  chmod 0600 -- "$profilo"
  sha256sum -- "$profilo"
  scp -- "$profilo" "$vps:$staging"
)
```

Sul VPS, in una shell Bash con privilegi di root, usare lo stesso percorso di
staging e lo SHA-256 calcolato prima della copia. `<profilo-vps>` è il percorso
in custodia root del JSON di input. Prima di confermare l'apply, leggere il
`plan`, controllare azioni, hash e permessi `before` e `after`, poi trascrivere
il suo `planSha256`.

```bash
(
  set -euo pipefail
  umask 077
  staging='<profilo-staging-vps>'
  profilo='<profilo-vps>'
  profilo_sha='<sha256-profilo>'
  checkout='<clone-deploy-vps>'
  commit='<commit>'

  cd -- "$checkout"
  git fetch origin main
  test "$(git rev-parse FETCH_HEAD)" = "$commit"
  test -z "$(git status --porcelain --untracked-files=no)"
  printf '%s  %s\n' "$profilo_sha" "$staging" | sha256sum --check
  install -m 0600 -- "$staging" "$profilo"
  printf '%s  %s\n' "$profilo_sha" "$profilo" | sha256sum --check
  git checkout --detach "$commit"

  /usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$profilo"
  read -r -p 'SHA-256 del plan approvato: ' plan_sha
  /usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$profilo" --plan-sha256 "$plan_sha"
)
```

Attendere `OUF_A2_INSTALLED`. Verificare che lo SHA del checkout, il campo
`commit` nel profilo e il commit del successivo dispatch coincidano. Il digest
del file copiato e il `planSha256` dell'installer attestano due oggetti diversi.
[Installer](../scripts/install-ouf-a2.py)

### 1.3 Trasportare l'artefatto

Usare `source_run` e `source_artifact` della PR del modulo, inizializzati al
passo 1.1. Eseguire il solo comando relativo al modulo da rilasciare.
Per un MCP già trasportato nel passo preliminare, riusare la ricevuta se
corrisponde ai pin e lo ZIP verificato è già nell'inbox prevista.

```bash
gh workflow run onboarding-release-artifact-transport.yml -R "$deploy" --ref main \
  -f source_run="$source_run" -f source_artifact="$source_artifact"

gh workflow run mcp-release-artifact-transport.yml -R "$deploy" --ref main \
  -f source_run="$source_run" -f source_artifact="$source_artifact"

modulo='<udp-o-ingestion>'
gh workflow run java-module-artifact-transport.yml -R "$deploy" --ref main \
  -f module="$modulo" -f source_run="$source_run" -f source_artifact="$source_artifact"
```

Approvare il job `transport` nell'environment protetto dopo aver confrontato
gli input con i pin. Attendere il successo e conservare l'artefatto di ricevuta
`<modulo>-transport-<run>-<tentativo>`. Controllare coordinate della CI,
`zipSha256`, `testedCommit` e `verifiedImageIds`, oltre a `transportSha256` per
MCP. Il trasporto pubblica nell'inbox lo ZIP col nome `<zipSha256>.zip`.
[Verifica del trasporto](../tools/module_release/transport.py)

### 1.4 Eseguire il rilascio e verificare prima del merge del modulo

Impostare `modulo` secondo il workflow da avviare. Per il rilascio lasciare
vuoto `return_plan` dove previsto.

| `modulo` | Workflow di rilascio | Input di dispatch |
| --- | --- | --- |
| `udp` | `udp-module-release.yml` | `return_plan` facoltativo |
| `ingestion` | `ingestion-module-release.yml` | `return_plan` facoltativo |
| `onboarding` | `onboarding-module-release.yml` | `return_plan` facoltativo (disponibile con il task 82d) |
| `mcp` | `mcp-module-release.yml` | `return_plan` facoltativo |

```bash
modulo='<modulo>'
gh workflow run "${modulo}-module-release.yml" -R "$deploy" --ref main
```

1. Il job `plan` parte automaticamente. Con `PLANNED`, confrontare l'ID
   dell'immagine candidata con `ci.imageId` e quello del predecessore con
   l'immagine in esercizio. Controllare la baseline database e il delta
   previsto quando il profilo prevede migrazioni. Custodire il digest del plan
   originale.
2. Approvare `apply` per il digest del plan. Con `GATED` il candidato è trattenuto
   al cancello e il predecessore è fermo e custodito. Verificare CID, generazione,
   digest e migrazioni attese, con ordine e checksum esposti dalla review.
   Approvare quindi `migrate`. In modalità `none`, `apply` arriva a `READY`
   direttamente.
3. Attendere `READY`. Sul VPS confrontare ID del container e immagine effettiva
   con la ricevuta e con il pin. Verificare la readiness prevista dal profilo,
   la storia delle migrazioni quando applicabile e un'operazione sul normale
   percorso applicativo. Custodire la ricevuta e il riferimento al predecessore.
4. Solo a verifica riuscita, autorizzare il merge su `main` della PR del
   modulo la cui testa è stata rilasciata (R-032). Il merge della PR software
   chiude il passaggio sul sorgente.

```bash
container='<container-in-servizio>'
sudo docker inspect --type container --format '{{.Id}} {{.Image}} {{.State.Running}}' \
  "$container"
```

### 1.5 Tornare al predecessore

Per un rilascio arrivato a `READY` usare lo stesso workflow dedicato in un
nuovo run, passando il digest del **plan originale** in `return_plan`.
Prima del ritorno verificare stato del database, predecessore e qualifica D-080.

- **MCP.** Per un rilascio con migrazioni, qualificare prima del rilascio questo
  dispatch sullo schema post-migrazione. Verificare la coda esatta per versione
  e checksum, la storia preesistente, `targetSchemaSha256` e il ripristino del
  predecessore con HTTP 204. L'esecutore verifica lo stato risultante prima di
  fermare il candidato e alla readiness del predecessore. Se il database
  diverge, il ritorno si ferma con `HELD / DATABASE_CHANGED`. Con `mode: none`
  il riferimento resta la fotografia iniziale.
- **Onboarding.** Prima del rilascio compilare il binding `migration.flyway`
  del profilo privato con `postgresCid`, `socket`, `database`, `schema`,
  `urlEnv` e `userEnv` corrispondenti al datasource effettivo. Qualificare il
  dispatch da `READY` con la storia Flyway risultante e verificare HTTP 200
  con `status: UP` sul predecessore. [Workflow Onboarding](../.github/workflows/onboarding-module-release.yml)

```bash
modulo='<udp-ingestion-onboarding-o-mcp>'
plan_originale='<sha256-plan-modulo>'
gh workflow run "${modulo}-module-release.yml" -R "$deploy" --ref main \
  -f return_plan="$plan_originale"
```

Approvare il job `rollback`. Attendere `ROLLED_BACK` e verificare CID e image
ID del predecessore, readiness, compatibilità con lo schema effettivo e sonda
applicativa. Il ritorno riguarda la generazione in esercizio. Trattare eventuali
interventi sui dati con la procedura del database.

## 2. Rilasciare un bundle Gateway

### 2.1 Avviare il piano

Acquisire dalla PR Gateway approvata il suo numero e lo SHA completo della
testa, l'ID del run CI riuscito e l'ID dell'artefatto
`gateway-release-bundle-<run>`. Verificare il digest GitHub dello ZIP originale.
Il profilo privato deve puntare al publisher approvato in `gateway.source` e
contenere in `gateway.values` i valori richiesti dal bundle.

```bash
source_pr='<numero-pr-gateway>'
source_run='<id-run-ci-gateway>'
source_commit='<commit-pr-gateway>'
artifact='<id-artefatto-gateway>'

gh workflow run gateway-release.yml -R "$deploy" --ref main \
  -f action=release -f sourcePr="$source_pr" -f sourceRun="$source_run" \
  -f sourceCommit="$source_commit" -f artifact="$artifact"
```

Nel `plan` automatico verificare `PLANNED` e leggere la tabella **Risorsa /
Azione / Campi che cambiano**. Confrontare con la review gli ID delle rotte
nuove, modificate e invariate e i campi modificati. Per il rilascio qui descritto
le rimozioni attese sono zero. Se il riepilogo riporta la voce **da rimuovere**,
deve essere zero. Il piano deve completarsi senza conflitti. Se compare
`GATEWAY_ROUTE_CONFLICT`, fermare il rilascio e verificare le rotte indicate.
[Workflow Gateway](../.github/workflows/gateway-release.yml)

### 2.2 Correggere un valore d'installazione mancante

`GATEWAY_INSTALLATION_VALUE` può indicare che un segnaposto usato dal bundle
manca in `gateway.values` oppure ha un tipo errato. Nel bundle approvato,
`bundle.json` dichiara nomi e tipi in `placeholders`. Per elencarli localmente
senza mostrare i valori del profilo:

```bash
bundle='<zip-gateway-verificato>'
unzip -p "$bundle" bundle.json | jq -r '.placeholders[] | [.name, .type] | @tsv'
```

Aggiungere in `gateway.values` la chiave esatta e il valore autorizzato per
l'installazione. Rispettare il tipo dichiarato, per esempio un numero JSON per
`integer`. Custodire il profilo aggiornato, ripetere copia, confronto SHA-256
e reinstallazione come al passo 1.2. Avviare un nuovo `action=release` con
gli stessi quattro riferimenti CI e leggere il nuovo piano.
[Sostituzione dei segnaposto](../tools/privileged_executor/gateway_bundle.py)

### 2.3 Approvare, verificare e custodire la ricevuta

Approvare il job `apply` col digest del piano verificato. Attendere `APPLIED`.
L'esecutore rilegge le risorse del bundle. Provare le rotte coinvolte tramite
il normale ingresso del Gateway. Dal riepilogo dell'apply, alla voce
**Return inputs**, custodire la coppia `releaseRun` e `receipt`, insieme
alla revisione del profilo usato. `receipt` è il digest di ritorno prodotto
dall'apply riuscito.

### 2.4 Tornare allo snapshot precedente

Per il rilascio applicato che risulta corrente, usare la coppia custodita.
`releaseRun` è il run di deploy Gateway che ha pubblicato `APPLIED`.

```bash
release_run='<id-run-deploy-gateway>'
receipt='<digest-ricevuta-gateway>'
gh workflow run gateway-release.yml -R "$deploy" --ref main \
  -f action=return -f releaseRun="$release_run" -f receipt="$receipt"
```

Verificare nel riepilogo che il run e lo snapshot siano quelli da ripristinare.
Approvare il job `return` e attendere `RETURNED`. Rileggere le risorse rilevanti
e ripetere la sonda sulle rotte ripristinate. Custodire l'esito del ritorno.
[Verifica dello snapshot](../tools/privileged_executor/gateway_operation.py)

## Errori noti e cosa fare

- **Workflow self-hosted su push o controllo VPS rosso.** Fermare merge e
  dispatch. Correggere trigger, filtri o chiamate riusate e verificare i check
  sullo SHA esatto. Se un job VPS è partito, accertarne gli effetti prima di
  riprendere.
- **`SUCCESSFUL_APPROVED_PR_RUN_REQUIRED`, `CI_ARTIFACT_CHANGED` o
  `TRANSPORT_PIN_CHANGED`.** Riconciliare testa e albero approvati, run,
  tentativo, appartenenza e scadenza dello ZIP, digest e profilo di trasporto.
  Se serve una nuova pubblicazione, verificare la CI e aggiornare i pin in review.
- **SHA-256 della copia errato, `CHECKOUT_COMMIT_DRIFT` o
  `INSTALL_PLAN_DRIFT`.** Rifare la copia se i byte differiscono. Allineare il
  checkout e il campo `commit` se divergono. Se il piano è cambiato, leggere
  e approvare un nuovo `planSha256` prima dell'apply.
- **`HELD`, `DATABASE_CHANGED` o segnale di avvio incerto.** Custodire
  journal e ricevute e riconciliare CID, generazione e storia database con il
  responsabile del rilascio. Riprendere o tornare tramite un nuovo run
  autorizzato dopo la riconciliazione. Evitare il replay della fase consumata.
- **`GATEWAY_INSTALLATION_VALUE`.** Correggere `gateway.values` e reinstallare
  l'esecutore prima di richiedere un nuovo piano (passo 2.2).
- **`GATEWAY_ROUTE_CONFLICT` o `GATEWAY_PLAN_DRIFT`.** Verificare le risorse
  correnti e il delta approvato. Risolvere il conflitto con chi governa le
  rotte o rivalutare la deriva, poi sottoporre un nuovo piano.
- **`GATEWAY_RETURN_RECEIPT` o `GATEWAY_RETURN_DRIFT`.** Confrontare
  `releaseRun` e `receipt` con la ricevuta di `APPLIED` e verificare testa
  corrente, generazione Gateway e profilo associati allo snapshot. Sospendere
  il ritorno finché la corrispondenza è stata verificata.
