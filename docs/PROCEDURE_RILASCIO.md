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
  scp -B -- "$profilo" "$vps:$staging"
)
```

Sul VPS, in una shell Bash con privilegi di root, usare lo stesso percorso di
staging e lo SHA-256 calcolato prima della copia. `<profilo-vps>` è il percorso
in custodia root del JSON di input. Eseguire prima il plan e sottoporre a
review azioni, hash, permessi `before` e `after` e `planSha256`.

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
  GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND='ssh -o BatchMode=yes' git fetch origin main </dev/null
  test "$(git rev-parse FETCH_HEAD)" = "$commit"
  test -z "$(git status --porcelain --untracked-files=no)"
  printf '%s  %s\n' "$profilo_sha" "$staging" | sha256sum --check
  install -m 0600 -- "$staging" "$profilo"
  printf '%s  %s\n' "$profilo_sha" "$profilo" | sha256sum --check
  git checkout --detach "$commit"

  /usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$profilo" </dev/null
)
```

Dopo aver controllato azioni, hash e permessi `before` e `after`, usare il
`planSha256` approvato come argomento dell'apply. In una shell Bash root sul
VPS, usare lo stesso clone, commit e profilo.

```bash
(
  set -euo pipefail
  checkout='<clone-deploy-vps>'
  commit='<commit>'
  profilo='<profilo-vps>'
  plan_sha='<sha256-piano-approvato>'

  cd -- "$checkout"
  test "$(git rev-parse HEAD)" = "$commit"
  /usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$profilo" \
    --plan-sha256 "$plan_sha" </dev/null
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

### 2.5 Chiudere R-050 sulla linea 3

Il 17/19 del 4 dicembre conta task. Le due righe senza esercizio sono 60w e
60w-c, entrambe del lettore della revisione ACTIVE. Il residuo di rotte del
piano originario della linea 3 riguarda due percorsi della famiglia F3.

- `urban.object.related_search` usa la rotta `mcp-related-search` con
  `POST /internal/capabilities/v1/execute/urban.object.related_search`.
  UDP espone `/api/udp/v1/objects/related-search` al HUMAN delegato con il
  permesso `urban.object.related_search` e la ricevuta C-RS.
- `ouf.operations.explain` usa la rotta `mcp-operations-explain` con
  `POST /internal/capabilities/v1/execute/ouf.operations.explain`.
  Ingestion espone `/api/internal/v1/ingestion/operations/incidents/explain`
  con il permesso `operations.incident.explain` sulla risorsa `operational`
  e la ricevuta C-EX.

Il 60v del 26 novembre aveva lasciato fuori #129. La ripresa 60m-b-c
richiedeva il confronto con le 97 risorse del 60v e l'export successivo
alla rimozione delle due obsolete. Il treno Gateway #142 ha integrato
#129. Il generatore richiama la famiglia F3 e contiene entrambi gli ID al
commit applicato `f8e302e61520154f562a3705bb5da2ff716be347`. L'handoff
del 1° dicembre registra l'apply con run `46600583226` e il rebinding
Semantic del medesimo bundle con run `46675458439`. Registra anche UDP
#67, Ingestion #66 e MCP #135. Sono riferimenti storici per il confronto.
I vecchi pin del 60v e delle PR isolate servono a leggere la cronologia.
Per il rilascio o la verifica usare il bundle e le immagini dei treni effettivi.

Il log operativo del 1° dicembre registra `explain` riuscito dal chatbot
con policy 80 dopo la correzione di client scope e grant `TENANT_OPERATIONAL`.
Riutilizzare l'esito con lo stesso perimetro verificato e conservare il
diniego fuori perimetro. Il prospetto del 4 dicembre registra in esercizio
i tre task D-113 per `related_search` (UDP #70, Onboarding #106 e
`onb-descrittori`). Verificare la ricevuta ALLOW della sessione sulla fixture
scelta e riscontrare il descrittore HUMAN e il grant nella policy ACTIVE.

**Blocco 1 · Preflight in sola lettura.** Eseguire sul VPS dal checkout in
custodia root. Usare il run e il digest `receipt` del riepilogo Gateway
`APPLIED` corrente, alla voce **Return inputs**. Copiare in custodia root lo
ZIP originale dell'artefatto CI, senza estrarlo o ricomprimerlo. Il digest
`receipt` vincola lo snapshot del rilascio. Lo SHA-256 dello ZIP è
`ci.zipSha256` nello snapshot. Il token HUMAN già emesso deve consentire la
lettura della proiezione e della policy ACTIVE. Fornirlo in un file root
`0600`. Usare l'origine HTTPS approvata con la CA di sistema.

```bash
set +x
script='<percorso-assoluto-checkout-root>/scripts/r050-preflight.py'
release_run='<run-deploy-gateway-APPLIED-corrente>'
receipt='<digest-receipt-dal-riepilogo-APPLIED>'
bundle='<percorso-assoluto-ZIP-originale-in-custodia-root>'
installation='<id-installazione>'
origin='<origine-HTTPS-approvata>'
token_file='<percorso-assoluto-file-token-HUMAN-root-0600>'
evidence='<percorso-assoluto-prove-reviewate-root-0600>'
evidence_sha='<sha256-approvato-del-file-prove>'
decision_receipt='<percorso-assoluto-ricevuta-ALLOW-root-0600>'
out=$(sudo -n /usr/bin/mktemp -d /root/ouf-r050.XXXXXXXX) || exit 1

sudo -n /usr/bin/python3 -I -B "$script" preflight \
  --release-run "$release_run" --receipt "$receipt" --bundle "$bundle" \
  --readback "$out/apisix.json" --report "$out/preflight.json" \
  --installation-id "$installation" --origin "$origin" --token-file "$token_file" \
  --evidence "$evidence" --evidence-sha256 "$evidence_sha" \
  --decision-receipt "$decision_receipt" </dev/null
```

`apisix.json` contiene tutte le collezioni del contratto Gateway
(`routes`, `upstreams`, `services`, `plugin_configs`, `plugin_metadata`,
`global_rules`). Il comando salva export e report come file root `0600`.
Su terminale scrive solo `PASS` o `HELD`. In caso di `HELD` restituisce
codice 1. Custodire il motivo in `preflight.json` e tenere l'export fuori
da log e chat.

Il file delle prove reviewate riporta le qualifiche delle immagini effettive,
la sessione e gli argomenti JSON da usare nel Blocco 4.

```json
{
  "schema": "ouf.r050.reviewed-evidence.v2",
  "modules": {
    "udp": {"contract": "C-RS", "imageId": "sha256:<digest>", "ref": "<qualifica>"},
    "ingestion": {"contract": "C-EX", "imageId": "sha256:<digest>", "ref": "<qualifica>"},
    "mcp": {
      "contract": "DEDICATED_DISPATCH",
      "imageId": "sha256:<digest>",
      "ref": "<qualifica>",
      "dispatch": {
        "urban.object.related_search":
          "/internal/capabilities/v1/execute/urban.object.related_search",
        "ouf.operations.explain": "/internal/capabilities/v1/execute/ouf.operations.explain"
      }
    }
  },
  "smoke": {
    "urban.object.related_search": {
      "sessionRef": "<sessione-HUMAN>", "tenantId": "<tenant>", "subjectId": "<subject-HUMAN>",
      "arguments": {
        "anchorObjectId": "<oggetto>", "anchorTypeCode": "<tipo>",
        "relationIri": "<relazione>", "direction": "OUTBOUND",
        "targetTypeCodes": ["<tipo-collegato>"], "limit": 10
      }
    },
    "operations.incident.explain": {
      "sessionRef": "<sessione-HUMAN>", "tenantId": "<tenant>", "subjectId": "<subject-HUMAN>",
      "arguments": {"incidentId": "<incidente>"}
    }
  }
}
```

L'owner che custodisce le evidenze di autorizzazione consegna una ricevuta
privata che riconcilia ogni ALLOW con il singolo tentativo MCP. L'owner
ricava `attemptId`, sessione, attore, argomenti e risorsa dalle evidenze del
tentativo effettivamente valutato. `attemptId` è l'UUID del tentativo MCP.
Dopo la verifica di provenienza, l'owner fa custodire lo SHA-256 dei byte
esatti della ricevuta in `r050-decision-anchor.json` nella radice A2
(`{"sha256":"<sha256-approvato-della-ricevuta>"}`, root `0600`). L'ancora è
approvata sulla ricevuta acquisita prima di preparare gli input del preflight.
In caso di evidenza incompleta o ancora mancante il preflight restituisce
`HELD`. Conservare ricevuta, ancora ed evidenze nella custodia privata.

La ricevuta riporta la policy e il grant della decisione, l'istante della
decisione e la scadenza della prova. Per i grant vincolati alle credenziali
della sessione, includere in `claims` gli attributi valutati tra
`externalRoleRefs`, `acr`, `amr` e `authenticatedAt`. Il preflight verifica
il digest della ricevuta contro l'ancora, confronta sessione, fixture e
argomenti con `smoke`, e verifica grant e scadenze contro la policy ACTIVE.
Per `related_search` l'anchor appartiene agli argomenti dello smoke; il
contesto MCP è `capability` senza ID, organizzazione o attributi.

```json
{
  "schema": "ouf.r050.human-allow-receipt.v1",
  "installationId": "<id-installazione>",
  "decisions": {
    "urban.object.related_search": {
      "attemptId": "<uuid-tentativo-MCP-per-related-search>",
      "capabilityId": "urban.object.related_search", "actorType": "HUMAN", "decision": "ALLOW",
      "policyRef": "<policyRef>", "contentHash": "<contentHash>", "grantId": "<grant-id>",
      "decidedAt": "<data-ora-ISO-8601-UTC>", "validUntil": "<data-ora-ISO-8601-UTC>",
      "tenantId": "<tenant>", "subjectId": "<subject-HUMAN>",
      "sessionRef": "<sessione-della-decisione>", "fixtureRef": "<oggetto-valutato>",
      "arguments": {
        "anchorObjectId": "<oggetto-valutato>", "anchorTypeCode": "<tipo>",
        "relationIri": "<relazione>", "direction": "OUTBOUND",
        "targetTypeCodes": ["<tipo-collegato>"], "limit": 10
      },
      "resource": {"resourceType": "capability", "tenantId": "<tenant>", "attributes": {}}
    },
    "operations.incident.explain": {
      "attemptId": "<uuid-tentativo-MCP-per-explain>",
      "capabilityId": "operations.incident.explain", "actorType": "HUMAN", "decision": "ALLOW",
      "policyRef": "<policyRef>", "contentHash": "<contentHash>", "grantId": "<grant-id>",
      "decidedAt": "<data-ora-ISO-8601-UTC>", "validUntil": "<data-ora-ISO-8601-UTC>",
      "tenantId": "<tenant>", "subjectId": "<subject-HUMAN>",
      "sessionRef": "<sessione-della-decisione>", "fixtureRef": "<incidente-valutato>",
      "arguments": {"incidentId": "<incidente-valutato>"},
      "resource": {
        "resourceType": "operational", "resourceId": "<incidente-valutato>", "tenantId": "<tenant>",
        "attributes": {"module": "INGESTION", "detailLevel": "TENANT_OPERATIONAL"}
      }
    }
  }
}
```

Il preflight confronta già bundle e readback. Per ripetere il solo confronto
sullo stesso export, usare gli stessi argomenti e un nuovo report. Il
comando legge il journal e il profilo A2 e confronta i file senza contattare
APISIX, Docker o Authorization.

```bash
sudo -n /usr/bin/python3 -I -B "$script" compare \
  --release-run "$release_run" --receipt "$receipt" --bundle "$bundle" \
  --readback "$out/apisix.json" --report "$out/confronto.json" </dev/null
```

Il confronto apre `bundle.json` solo dopo aver verificato il digest dello
ZIP contro lo snapshot `APPLIED`. Risolve i binding del profilo usato per
l'apply e verifica che le righe risolte siano quelle dello snapshot.
Controlla la generazione APISIX, lo stato, `POST`, URI, binding e plugin delle
due rotte. Il report registra le impronte dei due corpi per rotta. Applica
le stesse regole del rilascio per i default APISIX e i campi cifrati.
Verifica la copertura di tutte le rotte e delle regole globali e l'assenza di
`ouf-5708b3900d0f-001` e `ouf-6f5155e48422-001`.
Se il preflight restituisce `PASS`, proseguire al blocco 4.
[Script R-050](../scripts/r050-preflight.py) · [Test](../tests/test_r050_preflight.py)

**Task di codice solo in caso di difformità confermata.** In
`ouf-api-gateway`, portare il delta delle due rotte sul predecessore
effettivo e qualificare parità delle risorse preservate, isolamento delle
ricevute e conflitto con le obsolete. In `ouf-udp-object-resolution`,
riconciliare #59 col treno corrente se manca C-RS. In
`ouf-ingestion-runtime`, riconciliare #58 col treno corrente se manca C-EX.
In `ouf-mcp-server`, riprendere #116 solo se il dispatch effettivo è privo
dei percorsi dedicati. In `ouf-source-onboarding`, riconciliare il ponte e
la registrazione versionata D-113 se il descrittore HUMAN manca dal
rilascio effettivo. Per un descrittore già registrato con grant mancante,
usare la pubblicazione con THS e ritorno della policy in §3.
In `ouf-deploy` aggiornare i pin solo per eventuali nuovi candidati owner.

**Blocco 2 · Owner, solo se manca un contratto.** Un modulo per volta,
UDP prima di Ingestion. Usare §1 con testa, artefatto e ritorno qualificati
rispetto all'immagine effettiva. Se serve reinstallare il profilo, eseguire
il plan e l'apply separati di §1.2 e passare il digest già approvato con
`--plan-sha256`. Sul file del plan del rilascio controllare predecessore,
digest, migrazioni attese e percorso di ritorno prima dell'approvazione.
Dopo `READY` custodire ricevuta e prova di non regressione dal chatbot
(`urban.object.search` e acquisizione per UDP, stato e storia per Ingestion).
Per un riavvio di un container applicativo `ouf-*`, aprire il cancello con
USR1 sul CID verificato e attendere un nuovo `Started` prima del readback.
Ritorno del modulo con §1.5 e smoke sul predecessore. Per le qualifiche
G3 verificare Docker 29.8.1 con il containerd di sistema 2.3.5 usato da
Docker e custodire le due versioni con l'esito.

**Blocco 3 · Gateway, solo se il readback rileva rotte mancanti.** Usare §2
con testa approvata, run e artefatto della CI, digest dello ZIP e profilo
privato validato contro quel bundle e la proiezione ACTIVE. Verificare su
file che il plan del singolo rilascio crei solo gli ID mancanti, con tutte
le altre risorse invariate, zero rimozioni e zero conflitti. L'atteso storico
di due `create` e 97 `unchanged` vale sopra il 60v. Approvarne il digest
nel job protetto e custodire `APPLIED`, `releaseRun` e `receipt`. In caso
di difformità prima dell'apply, `HELD` con il delta rilevato. Dopo l'apply,
se la nuova configurazione deve rientrare, usare §2.4 e verificare
`RETURNED` e il readback dello snapshot. Se occorre tornare anche con gli
owner, ripristinare il Gateway prima dei moduli. Usare il percorso D-100
per ciascun rilascio, con verifica in esercizio prima del merge.

**Blocco 4 · Chatbot e chiusura.** Per le prove ancora aperte, usare le
sessioni HUMAN indicate in `smoke` e passare al chatbot gli stessi oggetti
JSON `arguments` del file approvato. Usare un oggetto già pubblicato con una
relazione nota e un incidente leggibile già censito da
`ouf.operations.incidents`. Se cambiano sessione, fixture o argomenti,
acquisire la ricevuta ALLOW corrispondente, aggiornare l'ancora e le prove
reviewate e ripetere il preflight. Conservare una trascrizione
sanificata con esito strutturato, identificativi attesi ed effettivi,
revisione della policy e riferimenti
alle ricevute. Accettare la relazione attesa e la spiegazione dello stesso
incidente. Richiesta negata, risposta vuota sulla fixture nota o mancato
riscontro della rotta producono `HELD` con il motivo. Per chiudere R-050
allegare il readback di copertura o rimozione governata e i due esiti dal
chatbot. Inviare all'operatore un blocco alla volta. Valori, percorsi e
riferimenti alle approvazioni entrano esplicitamente nei runbook esistenti
e restano nei file privati.

## 3. Dichiarare una capability nuova

Per una capability HUMAN `<capability>` del modulo `<modulo>`, concordare con il proprietario operazione, scope richiesto, attori ammessi e risorse della prova. Verificare che la versione `<versione>` del modulo, la rotta Gateway e il tool MCP espongano lo stesso contratto. Il nome del tool MCP può differire dall’ID che Authorization valuta.

1. **Rilevare il prima.** Prima della conferma THS, invocare `<tool-mcp>` su una fixture con il client MCP autorizzato. Registrare `CAPABILITY_NOT_DECLARED` per `<capability>` e il riferimento alla policy valutata, se restituito. Se il tool viene introdotto con il treno, eseguire questo controllo appena il tool è invocabile e prima della conferma. Leggere il registro immutabile dal client amministrativo HUMAN con `GET /api/trusted-human/v1/authorization/capabilities`, scorrendo le pagine con `limit` e `offset`. La vista MCP `CAPABILITIES` mostra i descrittori HUMAN della policy ACTIVE. Usare il registro per confrontare anche le voci già registrate e ancora da pubblicare.

   Generare la chiamata da inviare nel client MCP usando il nome del tool e un file JSON con l’oggetto degli argomenti della fixture. Riutilizzare la stessa chiamata per la verifica finale.

   ```bash
   jq -n --arg tool '<tool-mcp>' --slurpfile args '<file-argomenti-fixture>' \
     '{jsonrpc:"2.0",id:10,method:"tools/call",params:{name:$tool,arguments:$args[0]}}'
   ```
2. **Versionare il descrittore nell’artefatto Onboarding.** Aggiungere una sola voce all’array del manifest appropriato tra `catalogue/chatbot-source-review-capabilities.json` e `catalogue/r4a-semantic-human-capabilities.json`, inclusi nell’artefatto. `ReleaseCapabilityRegistration` li legge all’avvio di Onboarding, nel runtime Authorization.

   ```json
   {
     "ownerRef": "<modulo>",
     "descriptor": {
       "capabilityId": "<capability>",
       "operation": "<operazione>",
       "requiredScope": "<scope>",
       "allowedActors": ["HUMAN"]
     }
   }
   ```

   Se l’ID è nuovo, l’avvio inserisce il descrittore con provenienza e data. Se owner, operazione, scope e insieme degli attori coincidono con la voce esistente, la registrazione è idempotente e preserva la riga storica. Una differenza per lo stesso ID genera `AUTH_RELEASE_CAPABILITY_COLLISION`, interrompe l’avvio e annulla gli inserimenti di quel tentativo. Fermare il rilascio e concordare con il proprietario un nuovo ID per la nuova semantica o una decisione versionata. L’avvio registra la voce. La pubblicazione in ACTIVE avviene al punto 6.

3. **Rilasciare Onboarding.** Fissare la testa CI, l’artefatto della versione `<versione-onboarding>`, i pin, il profilo e il ritorno secondo la procedura del modulo. Attendere la ricevuta del trasporto prima di avviare il rilascio. Il revisore approva i digest di `apply` e, se il profilo prevede migrazioni, di `migrate` dopo `GATED`. Proseguire con `READY`, readiness e smoke verdi e corrispondenza del descrittore nel registro.

   ```bash
   deploy='<repository-deploy>'
   gh workflow run onboarding-release-artifact-transport.yml -R "$deploy" --ref main \
     -f source_run='<run-ci-onboarding>' -f source_artifact='<artefatto-ci-onboarding>'
   # Dopo la verifica della ricevuta e del profilo installato.
   gh workflow run onboarding-module-release.yml -R "$deploy" --ref main
   ```

4. **Predisporre lo scope OAuth nel token.** Dopo i controlli del descrittore e dell’attore, il valutatore verifica `requiredScope` nel token prima di valutare i grant. Per far arrivare lo scope `<scope>` nel token, assegnarlo come scope predefinito ai soli client approvati per il rilascio. Elencare in `client_approvati` i loro `clientId` esatti, includendo i client dei chatbot o della THS secondo il perimetro approvato. Registrare realm, scope e delta nella voce IAM del registro della configurazione (D-009, D-065).

   Eseguire il blocco in una shell Bash root sul VPS, con una directory di custodia root `0700` già predisposta e sotto esclusione operativa per le scritture sulle coppie client/scope interessate. Il blocco salva tutti gli scope predefiniti dei soli client elencati in un nuovo file root `0600` prima di qualsiasi modifica IAM. Nello stesso file registra ogni assegnazione aggiunta con successo, dopo averne verificato l’assenza subito prima della scrittura. Conservare il percorso mostrato. Se lo scope è già opzionale per uno dei client, fermarsi e sottoporre la promozione a un delta esplicito.

   ```bash
   (
     set -euo pipefail
     umask 077
     test "$EUID" -eq 0
     azione=apply
     cattura='' # Per restore, impostare il percorso della cattura originale.
     custodia='<directory-root-0700>'
     container='<container-keycloak>'
     realm='<realm>'
     scope='<scope>'
     client_approvati=('<clientId-approvato-1>') # Aggiungere qui gli altri client approvati.
     test "${#client_approvati[@]}" -gt 0

     sessione=$(docker exec "$container" mktemp -d /tmp/kcadm-scope.XXXXXXXX)
     aggiornamento=''
     trap 'if [[ -n "$aggiornamento" ]]; then rm -f -- "$aggiornamento"; fi
       docker exec "$container" rm -f -- "$sessione/config"
       docker exec "$container" rmdir -- "$sessione"' EXIT
     trap 'exit 1' HUP INT TERM
     kcadm=/opt/keycloak/bin/kcadm.sh
     docker exec -it "$container" "$kcadm" config credentials --config "$sessione/config" \
       --server '<url-amministrativa-keycloak>' --realm '<realm-amministrativo>' --user '<utente-amministrativo>'
     kc() { docker exec "$container" "$kcadm" "$@" -r "$realm" --config "$sessione/config"; }

     leggi_client() {
       local client id defaults
       for client in "${client_approvati[@]}"; do
         id=$(kc get clients -q "clientId=$client" -q exact=true --fields id,clientId |
           jq -er --arg client "$client" 'map(select(.clientId == $client)) |
             if length == 1 then .[0].id | select(test("^[A-Za-z0-9_-]+$"))
             else error("client approvato assente o ambiguo") end') || return 1
         defaults=$(kc get "clients/$id/default-client-scopes" --fields id,name |
           jq -ec 'sort_by(.id)') || return 1
         jq -cn --arg client "$client" --arg id "$id" --argjson defaults "$defaults" \
           '{clientId:$client,id:$id,defaults:$defaults}' || return 1
       done | jq -ecs --arg realm "$realm" --arg scope "$scope" '
         if length == (map(.id) | unique | length) then {realm:$realm,scope:$scope,clients:.}
         else error("client approvati duplicati") end'
     }
     leggi_scope() {
       kc get client-scopes --fields 'id,name,protocol,attributes(*)' | jq -er --arg scope "$scope" '
         map(select(.name == $scope)) |
         if length == 0 then ""
         elif length != 1 then error("scope ambiguo")
         else .[0] |
           if .protocol == "openid-connect" and .attributes["include.in.token.scope"] == "true"
           then .id | select(test("^[A-Za-z0-9_-]+$"))
           else error("scope \($scope) incompatibile: richiesti protocol=openid-connect e include.in.token.scope=true")
           end
         end'
     }
     ha_scope() {
       jq -e --arg id "$1" --arg scope "$scope_id" \
         'any(.clients[] | select(.id == $id) | .defaults[]; .id == $scope)' >/dev/null <<< "$2"
     }

     corrente=$(leggi_client)
     ids=$(jq -er '.clients[].id' <<< "$corrente")
     scope_id=$(leggi_scope)
     case "$azione" in
       apply)
         # Gli scope standard portano i dati con i loro mapper: crearne uno vuoto non li darebbe.
         if [[ -z "$scope_id" && "$scope" =~ ^(profile|email|address|phone)$ ]]; then
           printf 'Scope standard assente nel realm: ripristinarlo con i suoi mapper.\n' >&2
           exit 1
         fi
         cattura=$(mktemp -- "$custodia/scope-defaults.XXXXXXXX")
         jq -c '. + {scopeId:null,aggiunti:[]}' <<< "$corrente" > "$cattura"
         printf 'Cattura IAM: %s\n' "$cattura"
         while IFS= read -r id; do
           kc get "clients/$id/optional-client-scopes" --fields name |
             jq -e --arg scope "$scope" '
               if any(.[]; .name == $scope) then error("scope opzionale: serve un delta approvato")
               else true end' >/dev/null
         done <<< "$ids"
         if [[ -z "$scope_id" ]]; then
           kc create client-scopes -s "name=$scope" -s protocol=openid-connect \
             -s 'attributes."include.in.token.scope"=true' -s 'attributes."display.on.consent.screen"=false'
           scope_id=$(leggi_scope)
         fi
         test -n "$scope_id"
         while IFS= read -r id; do
           if ha_scope "$id" "$corrente"; then continue; fi
           presente=$(kc get "clients/$id/default-client-scopes" --fields id |
             jq -er --arg scope "$scope_id" 'any(.[]; .id == $scope) | tostring')
           if [[ "$presente" == true ]]; then continue; fi
           aggiornamento=$(mktemp -- "$cattura.XXXXXXXX")
           jq -c --arg id "$id" --arg scope "$scope_id" \
             '.scopeId = $scope | .aggiunti += [$id]' "$cattura" > "$aggiornamento"
           kc update "clients/$id/default-client-scopes/$scope_id"
           mv -fT -- "$aggiornamento" "$cattura"
           aggiornamento=''
         done <<< "$ids"
         atteso=$(jq -c --arg id "$scope_id" --arg name "$scope" \
           '.clients[].defaults |= (. + [{id:$id,name:$name}] | unique_by(.id))' <<< "$corrente")
         ;;
       restore)
         [[ -f "$cattura" && ! -L "$cattura" && $(stat -c '%u:%a' -- "$cattura") == 0:600 ]]
         registro=$(jq -ec --arg scope "$scope_id" --argjson corrente "$corrente" '
           def identita: {realm,scope,clients:[.clients[] | {clientId,id}]};
           if identita != ($corrente | identita) then error("realm, scope o client diversi dalla cattura")
           elif (.aggiunti | type) != "array" then error("elenco delle assegnazioni aggiunte assente")
           elif (.aggiunti | length) > 0 and ($scope == "" or .scopeId != $scope)
           then error("ID dello scope diverso dal registro")
           elif (.aggiunti - [.clients[] | select(all(.defaults[]; .id != $scope)) | .id]) != []
           then error("assegnazioni registrate incompatibili con la cattura")
           else . end' "$cattura")
         atteso=$(jq -c --arg scope "$scope_id" --argjson registro "$registro" '
           .clients |= map(.id as $id |
             if ($registro.aggiunti | index($id)) != null
             then .defaults |= map(select(.id != $scope)) else . end)' <<< "$corrente")
         ids_aggiunti=$(jq -r '.aggiunti[]' <<< "$registro")
         while IFS= read -r id; do
           if [[ -n "$id" ]] && ha_scope "$id" "$corrente"; then
             kc delete "clients/$id/default-client-scopes/$scope_id"
           fi
         done <<< "$ids_aggiunti"
         ;;
       *) exit 2 ;;
     esac
     test "$(leggi_client)" = "$atteso"
   )
   ```

   Per ripristinare, rieseguire lo stesso blocco con `azione=restore` e `cattura='<percorso-stampato-dal-blocco-apply>'`, mantenendo realm, scope e lista approvata. Il ramo `restore` verifica le identità e rimuove solo le assegnazioni ancora presenti che `apply` ha registrato in `aggiunti`. La definizione dello scope nel realm resta disponibile. Il confronto finale parte dagli scope predefiniti riletti prima del ripristino e verifica il solo delta registrato. Keycloak identifica un’assegnazione con la coppia client/scope. Se una coppia registrata è stata rimossa e riassegnata, o se una scrittura ha avuto esito incerto, riconciliare l’evento nel registro IAM prima di usare `restore`.

   Dopo l’assegnazione, riemettere i token via riautenticazione dei chatbot o nuovo login THS, secondo i client coinvolti. Per un diniego seguire la diagnosi in **Errori noti e cosa fare**. [Lettura e assegnazione degli scope](../tools/chatbot_file_cohort/authorization.py)

   **Scope `profile` per la sessione THS.** Serve quando si accende la visibilità dopo la pubblicazione: la THS salva il nome di chi chiude o approva accanto al suo identificativo. È uno scope standard, non un permesso di ouf, quindi non ha una capability. Vale per il Keycloak installato con ouf e per uno preesistente. Se il blocco non può raggiungerlo con `docker exec`, chiedere a chi gestisce l’IAM di assegnare lo scope al solo client della sessione THS e di confermarlo, poi continuare dal punto 2.

   1. Eseguire il blocco con `scope='profile'` e il solo client della sessione THS in `client_approvati`. Se lo scope è già predefinito il blocco non cambia nulla. Se è opzionale il blocco si ferma: basta il punto 2, senza promuoverlo. Se manca dal realm il blocco si ferma prima di scrivere: ripristinare la definizione standard con i suoi mapper insieme a chi gestisce l’IAM.
   2. Dopo l’IAM, aggiungere `profile` all’elenco esistente in `spring.security.oauth2.client.registration.ouf-ths.scope`, nella configurazione privata di Onboarding, senza togliere gli altri. Con l’ordine inverso Keycloak può rifiutare l’accesso alla THS con `invalid_scope`.
   3. Accedere di nuovo alla THS e verificare che la scheda mostri il nome. Onboarding legge gli attributi della sessione elencati in `OUF_ONB_ROW_MODEL_VISIBILITY_NAME_CLAIMS`, di serie `name,preferred_username`. Se l’IAM usa altri nomi, cambiare questo parametro. Se il nome manca, la pagina mostra solo l’identificativo e tutto il resto funziona.

   Per tornare indietro, togliere prima `profile` dalla richiesta di Onboarding, poi usare `restore`. I nomi già salvati restano nella storia delle decisioni.
5. **Proporre i permessi via MCP.** Nell’ordine, leggere `ROLES` e `CAPABILITIES`.

   ```jsonl
   {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"authorization.permissions.read","arguments":{"view":"ROLES"}}}
   {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"authorization.permissions.read","arguments":{"view":"CAPABILITIES"}}}
   ```

   Preparare in custodia il `roleCatalogue` completo (`issuer`, `roles`, `assignments`) a partire da ACTIVE. Aggiungere al ruolo previsto un permesso con `capabilityId` uguale a `<capability>` e vincoli coerenti con la `ResourceContext` inviata dal tool. Un elenco `allowedDataLabels` o `allowedDetailLevels` non vuoto richiede rispettivamente `dataAccessLabel` o `detailLevel` a runtime. Un grant che richiede un attributo assente viene scartato.

   Nella proposta, Onboarding emette l’avviso `UNVERIFIABLE` quando il catalogo degli attributi non ha una voce per la capability e quindi non sa quali attributi fornisca il tool. Se il catalogo conosce la capability e l’attributo richiesto manca, un vincolo nuovo o modificato è una violazione e blocca la proposta con `AUTH_GRANT_CONSTRAINTS_INAPPLICABLE`. Un permesso storico identico con quel vincolo produce l’avviso `INERT_UNCHANGED` (Onboarding, `PermissionConstraintCatalogue.java` e `PermissionProposalService.java`).

   Leggere gli attributi effettivi nel codice prima di riusare i vincoli di un altro permesso. Per gli strumenti operativi di Ingestion, `internal/kernel/ingestion_read_authorization.go` imposta `detailLevel=TENANT_OPERATIONAL` e omette `dataAccessLabel`. Per `operations.incident.explain` usare `allowedDataLabels: []` e `allowedDetailLevels: ["TENANT_OPERATIONAL"]`. Il valutatore MCP richiede un vincolo esplicito per un livello di dettaglio diverso da `PUBLIC_OPERATIONAL` e per etichette diverse da `OPEN` o `ANONYMOUS` (`internal/authorization/cache.go`, `evaluate`). Per un’assegnazione usare un solo selettore, `subjectId` o `externalRoleRef`, con `validFrom` e `validUntil` espliciti. Preservare tutti i ruoli, permessi e assegnazioni estranei al delta. Un descrittore HUMAN già registrato è utilizzabile per ID nella proposta anche prima che compaia in `CAPABILITIES`.

   Generare la richiesta dal catalogo completo e inviarla nella sessione MCP amministrativa. Usare una `commandKey` UUID v4 per la proposta e conservarla per il retry equivalente. Omettere `grantId` e `grant`.

   ```bash
   jq -n --slurpfile catalogue '<file-catalogo-ruoli-completo>' \
     --arg key '<uuid-v4>' --arg reason '<motivazione>' \
     '{jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"authorization.permissions.propose",arguments:{operation:"REPLACE_ROLES",commandKey:$key,reason:$reason,roleCatalogue:$catalogue[0]}}}'
   ```

6. **Confermare in THS.** L’amministratore apre il link della proposta e confronta prima e dopo, descrittore, operazione, scope, attori, ruoli, destinatari, vincoli e validità. Conferma nella sessione autenticata entro 15 minuti con hash e revisione della proposta. La conferma pubblica insieme descrittore, catalogo, grant compilati e nuova versione di policy. Se ACTIVE è cambiata o la proposta è scaduta, rileggere il catalogo e riproporre con una nuova `commandKey`.
7. **Verificare via MCP.** Dopo l’aggiornamento della policy nei runtime, rileggere `CAPABILITIES` e `ROLES`. Ripetere la chiamata iniziale sulla stessa fixture con scope, assegnazione e vincoli previsti. Attendere la risposta applicativa attesa di `<tool-mcp>` e verificare anche un caso fuori perimetro con diniego. Registrare versione e pin Onboarding, riscontro di registrazione, riferimento alla proposta e alla conferma THS, revisioni di policy prima e dopo, esiti MCP e riferimenti alle ricevute.

## 4. Finestra R3 a cancelli

### Prerequisiti e preflight in sola lettura

- Delimitare il mandato e il presidio. Il nucleo D-107 comprende il cutover Semantic con alias, l’adozione del binding nel Gateway e la migrazione della quota. Includere i treni applicativi successivi soltanto se approvati e qualificati sulla stessa composizione. Fissare apertura e scadenza, operatore, autorità di firma, proprietari di ingressi e lease, revisore disponibile e ultimo avvio compatibile con il tempo misurato per i ritorni. Custodire il documento di finestra root `0600`, schema `ouf.semantic-provider-quota-window.v1`, con `opensAt` e `closesAt` Unix interi e SHA-256 dei byte approvati.
- Partire dalla testa R3 autenticata effettiva. Per ogni transizione che cambia la testa, compreso un ritorno dopo firma, prevedere un’autorizzazione di esercizio `OPERATE` firmata per la sequenza successiva, collegata alla testa che sostituisce e al frame effettivo. Fissare i ruoli `issue-<versione>` e `upgrade-<versione>` per ogni sequenza da emettere e installare, e `start-<versione>`, `stop-<versione>` e `probe-<versione>` per tutte le generazioni da operare. Fissare anche `operate` e `c-probe`. Per la baseline 36, la consegna 82b fissa `issue`, `upgrade`, `start`, `stop` e `probe` per 37 e 38. Conservare i pin precedenti, compresi quelli operativi della 36. Dal piano composto di avanzamento e ritorno ricavare le eventuali sequenze ulteriori e qualificarle prima dell’apertura. Verificare che `artifactCommit`, `sourceCommit`, SHA-256 dei blob LF e pin interni `C=` risolvano i byte revisionati.
- Per ogni `<modulo>` fissare la versione `<versione>` e il predecessore effettivi. Acquisire commit e albero, PR, run, tentativo, artefatto, digest dello ZIP originale, ricevuta e digest di trasporto, digest dell’archivio immagine e image ID nello store di destinazione. Custodire anche il profilo privato, il bundle Gateway, lo ZIP interno del lettore quota qualificato e l’immagine del predecessore. Qualificare sulla composizione di sito l’intera catena alias → quota → ritorni, compresi i cambi di generazione e i percorsi governati da `READY` dei moduli inclusi.
- Prima di ogni apply, rileggere senza modifiche testa, journal, lease, acceptance, frame, CID, image ID, rete e alias consumati, storia Flyway o SQL, binding, generazione e corpi APISIX, quota e policy ACTIVE. L’operatore confronta ACTIVE e la sua proiezione con il profilo effettivo. Verificare i digest e il delta esatto contro gli snapshot. Usare `plan` e le sonde di lettura. Il cancello è verde con baseline e profilo concordanti, provenienza verificata, delta autorizzato, zero conflitti e ritorno già qualificato. Una deriva richiede un nuovo piano e una nuova approvazione.
- Per le capability già autorizzate da esporre, usare il [preflight di attivazione](ACTIVATION_PREFLIGHT.md) contro le sorgenti fissate, il `bundle.json` effettivo, il profilo e la vista `ROLES` riletta via MCP. Attendere `PASS` per configurazione owner, descrittore nei sorgenti, grant applicabile, Gateway, MCP e profilo. Se il rilascio include un descrittore da attivare con THS, usare il controllo statico durante la preparazione e completare la verifica di grant con ACTIVE aggiornata prima di dichiarare verde l’esposizione della capability.

Prima del dispatch, pubblicare sul VPS gli stessi byte approvati per esecutore e quota. L’esecutore del workflow legge il percorso fisso `/etc/ouf/r3-release-window.json` (`R3_WINDOW_PATH` in [mandate.py](../tools/privileged_executor/mandate.py)). Usare quel file anche come input del controller quota e passargli il digest approvato. Verificare lo SHA-256 prima e dopo la pubblicazione, senza ricodificare il JSON.

```bash
(
  set -euo pipefail
  finestra_approvata='<file-finestra-approvato-in-custodia>'
  finestra_sha='<sha256-finestra-approvata>'
  finestra_r3=/etc/ouf/r3-release-window.json
  printf '%s  %s\n' "$finestra_sha" "$finestra_approvata" | sha256sum --check
  sudo install -o root -g root -m 0600 -- "$finestra_approvata" "$finestra_r3"
  printf '%s  %s\n' "$finestra_sha" "$finestra_r3" | sudo sha256sum --check
)
```

Dalla radice del commit `ouf-deploy` fissato, con PyYAML qualificato già disponibile, eseguire il preflight con file in custodia. Ogni `--source` associa un nome di modulo a un albero estratto dal commit approvato. Aggiungere una coppia per ogni ulteriore owner richiesto, usando ogni nome una sola volta.

```bash
python3 -I -B scripts/activation-preflight.py \
  --request '<file-richiesta-preflight>' --profile '<file-profilo-privato>' \
  --gateway-bundle '<file-bundle-json>' \
  --source 'onboarding=<albero-onboarding>' --source 'semantic=<albero-semantic>' \
  --source 'mcp=<albero-mcp>' --source 'gateway=<albero-gateway>' \
  --role-catalogue '<file-vista-roles>' --require-runtime
```

### Ordine di esecuzione e criteri per avanzare

Eseguire i comandi in Bash, sostituendo i segnaposto e seguendo i singoli cancelli. Accodare un workflow applicativo alla volta sul `main` protetto. L’operatore esegue i passi locali sotto esclusione operativa e lock nativi. Prima di tornare ai workflow rilascia l’esclusione incompatibile con i loro lock. Il revisore confronta il digest di ogni fase protetta in **Review deployments** prima di scegliere **Approve and deploy**. Usare il primo tentativo del run approvato. A ogni cancello rosso o con evidenza incompleta, sospendere il passo successivo.

| Passo | Azione e cancello verde |
|---|---|
| **0 · Preparazione Deploy** | Integrare esecutore, launcher, runbook e pin con review e CI sullo SHA effettivo di ogni merge. Controllare diff, trigger, filtri e runner, con zero job self-hosted da push su `main`. |
| **1 · Trasporti e installazione** | Approvare i trasporti Semantic, Onboarding e MCP inclusi nel mandato. Verificare ricevute e artefatti custoditi. Dal checkout root approvato applicare il plan dell’installer con il suo digest. Attendere `OUF_A2_INSTALLED` e verificare ref, profilo, launcher, manifest installato e pin. Completare il preflight di sito prima del cutover. |
| **2 · Cutover Semantic** | Quiescenza e coda vuota. Prima di `apply` confrontare digest, CID, image ID, journal, inventario, frame CREATE e lista degli alias conservati. L’alias stabile è assegnato al solo endpoint backend nella stessa CREATE del successore. Prima di `migrate` validare storia, ordine, script e checksum del manifesto e CRC Flyway. Per la baseline 36/V24, il piano qualificato aggiunge V25 e V26 sopra la storia attestata. Prima di `sign` verificare l’impronta dell’emittente. Avanzare con testa R3 successiva autenticata, CID previsto, storia attesa, readiness, sonda C e discovery/candidati legacy verdi. |
| **3 · Adozione dell’alias in Gateway** | Sotto esclusione verificare rete per ID, lease riconciliato, frame firmato e un solo proprietario dell’alias sulle reti condivise con APISIX. Provare risoluzione e sonda dal namespace APISIX. Il plan deve cambiare solo i binding autorizzati del bundle in servizio. Attendere `APPLIED`, rileggere corpi e generazione, riprovare la sonda via binding pubblicato e custodire run, digest della ricevuta e snapshot per il ritorno. |
| **4 · Migrazione quota southbound** | Fermare la coppia con il runbook della testa appena accettata. Attestare lease `QUIESCED`, epoche terminali e processi fermi. Creare un solo southbound candidato con lo stesso image ID, conservando adapter, peer e southbound precedente. Verificare digest dei plan e degli stage, prova D-042, acceptance, proiezione, autorizzazione firmata e upgrade alla testa successiva. Dopo `activate` e `start` verificare CID, testa firmata, mount dati RO e stato condiviso RW, byte APISIX, file e quota effettivi. Provare POST SPARQL e GET fetch. Per il valore D-107 `200/60` per rotta, verificare `429` alla 201ª richiesta, `Retry-After`, reset e origine del diniego. In qualifica APISIX reale verificare il `503` su entrambe le rotte con file quota assente e con file invalido. |
| **5 · Bundle Gateway applicativo** | Per i treni approvati, partire dallo snapshot post-quota e verificare owner già in esercizio, grant, eventuale ponte CSV/XLSX, ACTIVE, bundle, binding, digest e delta senza conflitti. Attendere `APPLIED`, rileggere corpi e generazione, verificare alias e quota e provare rotte esposte e legacy. Custodire run e ricevuta distinti da quelli del binding. |
| **6 · Onboarding** | Approvare `apply`, poi `migrate` su `GATED` con CID, generazione e digest previsti. Validare il binding Flyway e la storia effettiva. Per la baseline V48 il delta qualificato è V49. Attendere `READY`, HTTP `200` con `UP`, storia Flyway attesa e smoke di lettura, scrittura, retry, upload CSV/XLSX e THS nel perimetro approvato. |
| **7 · MCP** | Attestare `batchOptIn=false` e impostazioni effettive MCP, Gateway e Authorization. Approvare `apply`, poi `migrate` con CID, generazione e digest previsti. Da baseline 026 verificare SQL 027–031 nell’ordine, checksum e digest dello schema di arrivo. Attendere `READY`, HTTP `204` su `/health/ready`, storia e immagine attese, legacy verde, diniego batch e zero nuovi invii. Custodire il digest del plan originale. |
| **8 · Verifica integrata** | Dal chatbot usare fixture autorizzate. Verificare ripresa con `next`, letture e dinieghi attesi, CSV/XLSX e THS dove previsti, retry con un solo effetto e legacy dopo il diniego batch. Confermare alias, quota, testa R3 e corpi APISIX riletti sullo stato finale. |

#### Semantic T2 · riassegnazione della riserva di ritorno

Quando la testa firmata `N` è l'andata conclusa della release precedente,
seguire la [procedura di ritiro](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ritirare-il-ritorno-precedente)
prima di installare il profilo. Con D-136 verificare `OPERATE 44` e #81,
la review Deploy e la prova D-080 sugli artefatti esatti. #81 deve
superare letture, scritture e retry sul database popolato dopo le
scritture di #85, conservando V30–V32.

Usare `--origin 44 --retire-return "$retirement_evidence"`. Nel solo
delta A2 per #85 conservare `retiredReturn44`, verificare i wrapper 45
invariati e aggiungere i 46. Approvare `semanticT2Retirement` solo se
le prove si riferiscono alla 44 e 45/46 sono libere. Dopo l'apply
`retiredReturn45` esclude il ritorno #81 → #79. Preparare l'origine
44 e attendere `SEMANTIC_T2_ORIGIN_PREPARED` prima del dispatch.
L'andata porta #85 sulla 45. Dopo firma e installazione, il ritorno
autorizzato ripristina #81 sulla 46 con V32 conservata. Se la testa
cambia o una posizione risulta occupata, fermarsi e ripianificare.

#### Semantic T2 · D-140 dopo la 45

Prima del ritiro verso #81 seguire il [book D-140](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140).
Passare `-f row_model_ci="$reviewed_ci_json"` al trasporto Semantic con i
pin completi del task 80, gli stessi ID di run e artefatto e lo ZIP #85
conservato separatamente. D-136 copre una coppia diversa.
Qualificare A (46/47) e B (47/48) su V32 popolata con retry prima e durante
l’andata, batch acceso e continuità dei job pendenti. In assenza delle
prove e delle approvazioni restare sulla 45.

A firma la 46 e mantiene l’ENV della 45. Se A fallisce il ritorno firma
la 47, ripristina il CID #85 e chiude il percorso. Con A verificata si
ritira il ritorno inutilizzato e B firma la 47 sulla stessa immagine con
tripla e mirror accesi. Solo se B fallisce il ritorno firma la 48 e
riavvia il CID della 46. Nessuna retrocessione SQL.

#### Approvazioni e comandi di rilascio

Prima di approvare `apply` del cutover, confrontare `r3Window.sha256` nel plan custodito dall’esecutore con il digest approvato. Il guard di `migrate` rilegge la finestra, la confronta con quella del plan e ne verifica la validità immediatamente prima di inviare ogni `COMMIT` SQL (D-108). Un `COMMIT` inviato in tempo può completarsi dopo la scadenza. [Guard del cutover](../tools/privileged_executor/pipeline.py) · [Controllo prima del COMMIT](../tools/privileged_executor/semantic_database.py)

Secondo D-100, dopo lo smoke del singolo treno applicativo unire la sua PR con la testa esatta rilasciata e verificare l’albero risultante prima di passare al treno seguente.

```bash
deploy='<repository-deploy>'
gh workflow run semantic-release-artifact-transport.yml -R "$deploy" --ref main \
  -f source_run='<run-ci-semantic>' -f source_artifact='<artefatto-ci-semantic>'
gh workflow run onboarding-release-artifact-transport.yml -R "$deploy" --ref main \
  -f source_run='<run-ci-onboarding>' -f source_artifact='<artefatto-ci-onboarding>'
gh workflow run mcp-release-artifact-transport.yml -R "$deploy" --ref main \
  -f source_run='<run-ci-mcp>' -f source_artifact='<artefatto-ci-mcp>'
```

```bash
a2_profile='<file-profilo-privato>'
sudo /usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$a2_profile"
sudo /usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$a2_profile" \
  --plan-sha256 '<sha256-plan-installer-approvato>'
```

```bash
gh workflow run semantic-a2-cutover.yml -R "$deploy" --ref main \
  -f release=next -f direction=forward -f queue=empty -f worker_proof=false

# Eseguire al passo 3 per il solo rebinding e al passo 5 per il bundle applicativo.
# Impostare per ciascun run le coordinate del relativo artefatto approvato.
gh workflow run gateway-release.yml -R "$deploy" --ref main \
  -f action=release -f sourcePr='<pr-gateway>' -f sourceRun='<run-ci-gateway>' \
  -f sourceCommit='<commit-gateway>' -f artifact='<artefatto-ci-gateway>'

# Eseguire separatamente ai passi 6 e 7.
gh workflow run onboarding-module-release.yml -R "$deploy" --ref main
gh workflow run mcp-module-release.yml -R "$deploy" --ref main

# Dopo lo smoke del singolo treno e la review della testa rilasciata.
gh pr merge '<pr-modulo>' -R '<repository-modulo>' --merge \
  --match-head-commit '<sha-testa-approvata-modulo>'
```

### Comandi del cancello quota

Lo strumento di creazione governata del solo southbound candidato è in sviluppo. Finché non è rilasciato e qualificato sul Docker di sito, il cancello quota non è eseguibile: fermarsi prima dello stop R3.

Sul VPS usare la consegna approvata. Il fascicolo privato deve contenere il comando CREATE del proprietario, i binding D-042, i riferimenti per la firma e le invocazioni di avanzamento e ritorno provate sulla testa effettiva. I valori e i digest `R3` sono quelli riletti dopo il binding. Tra un `plan` e la relativa azione usare il digest appena approvato. Nei comandi quota che ricevono `W`, usare lo stesso file dell’esecutore e lo SHA-256 approvato. Il controller verifica il digest dei byte letti prima di valutare l’intervallo. [Controllo finestra quota](../tools/semantic_provider_routes/quota_window.py) · [Verifica SHA-256](../tools/semantic_provider_routes/custody.py)

```bash
delivery='<radice-consegna-d107>'
quota="$delivery/ops/vps/semantic-provider-quota-d107.sh"
operate='<runbook-operate-qualificato>'
W=(--window /etc/ouf/r3-release-window.json --window-sha256 '<sha256-finestra-approvata>')
R3=(--r3-version '<versione>' --r3-head-sha256 '<sha256-testa>'
    --r3-wrapper-sha256 '<sha256-wrapper>' --r3-configuration-sha256 '<sha256-configurazione>'
    --r3-runtime-sha256 '<sha256-runtime>' --adapter-cid '<cid-adapter>'
    --southbound-cid '<cid-southbound-predecessore>')
IN=(--routes-sha256 '<sha256-corpi-apisix>' --profile '<file-profilo-privato>'
    --profile-sha256 '<sha256-profilo>')

AZIONE=stop bash "$operate" plan
AZIONE=stop bash "$operate" apply '<sha256-plan-stop>'
bash "$quota" plan "${W[@]}" "${R3[@]}" "${IN[@]}"
bash "$quota" stage "${W[@]}" "${R3[@]}" "${IN[@]}" --plan-sha256 '<sha256-plan-quota>'
# Eseguire la CREATE approvata del solo southbound candidato, fermo in stato created.
A2=("${W[@]}" "${R3[@]}" --migration-sha256 '<sha256-migrazione-quota>'
    --inputs '<file-indice-a2>' --inputs-sha256 '<sha256-indice-a2>')
bash "$quota" a2-plan "${A2[@]}"
bash "$quota" a2-stage "${A2[@]}" --plan-sha256 '<sha256-plan-a2>'
```

Dal checkout della consegna usare gli array di argomenti completi approvati in qualifica. `ROOTFS_ARGS` lega frame, viste immagine e container, strumenti e prove D-042. `ACCEPTANCE_ARGS` lega profilo, autorità, ricreazione, rootfs e transazioni delle due parti. `ISSUE_ARGS` lega indice di proiezione, acceptance, migrazione quota, journal e riferimenti di firma. `UPGRADE_ARGS` lega gli input della transizione, wrapper corrente, strumenti, lock e socket. `SUCCESSOR_R3` riprende le opzioni di `R3` con la nuova testa e i CID accettati. Eseguire ciascuna azione solo dopo il riscontro del relativo cancello.

```bash
py=(/usr/bin/python3 -I -B)
"${py[@]}" scripts/prepare-semantic-provider-b1-rootfs-v3.py --plan "${ROOTFS_ARGS[@]}"
"${py[@]}" scripts/prepare-semantic-provider-b1-rootfs-v3.py --apply \
  --plan-sha256 '<sha256-plan-rootfs>' "${ROOTFS_ARGS[@]}"
B1=("${W[@]}" "${R3[@]}" --migration-sha256 '<sha256-migrazione-quota>'
    --inputs '<file-indice-b1>' --inputs-sha256 '<sha256-indice-b1>')
bash "$quota" b1-plan "${B1[@]}"
bash "$quota" b1-stage "${B1[@]}" --plan-sha256 '<sha256-plan-b1>'

ACC=("${ACCEPTANCE_ARGS[@]}" --recipes-result '<file-risultato-b1>'
     --recipes-result-sha256 '<sha256-risultato-b1>' "${W[@]}")
"${py[@]}" scripts/issue-semantic-provider-acceptance-v51.py --plan "${ACC[@]}"
"${py[@]}" scripts/issue-semantic-provider-acceptance-v51.py --apply \
  --plan-sha256 '<sha256-plan-acceptance>' "${ACC[@]}"
bash "$quota" projection "${W[@]}" --migration-sha256 '<sha256-migrazione-quota>' \
  --output '<file-proiezione>' --routes '<file-corpi-apisix-candidato>' \
  --routes-sha256 '<sha256-corpi-candidato>' --southbound-launch '<file-launch-southbound>' \
  --southbound-launch-sha256 '<sha256-launch-southbound>' \
  --southbound-policy '<file-policy-southbound>' --southbound-policy-sha256 '<sha256-policy-southbound>' \
  --adapter-launch '<file-launch-adapter>' --adapter-launch-sha256 '<sha256-launch-adapter>' \
  --openssl '<percorso-openssl>' --openssl-sha256 '<sha256-openssl>'

"${py[@]}" scripts/issue-semantic-provider-operation-authorization.py --plan --supersede \
  "${W[@]}" "${ISSUE_ARGS[@]}"
"${py[@]}" scripts/issue-semantic-provider-operation-authorization.py --apply \
  --plan-sha256 '<sha256-plan-issue>' --supersede "${W[@]}" "${ISSUE_ARGS[@]}"
"${py[@]}" scripts/upgrade-semantic-provider-r3.py --plan "${W[@]}" "${UPGRADE_ARGS[@]}"
"${py[@]}" scripts/upgrade-semantic-provider-r3.py --apply \
  --plan-sha256 '<sha256-plan-upgrade>' "${W[@]}" "${UPGRADE_ARGS[@]}"
bash "$quota" activate "${W[@]}" "${SUCCESSOR_R3[@]}" \
  --migration-sha256 '<sha256-migrazione-quota>' --acceptance-sha256 '<sha256-acceptance>'
AZIONE=start bash "$operate" plan
AZIONE=start bash "$operate" apply '<sha256-plan-start>'
bash "$quota" read
```

### Ritorno al predecessore e verbale

D-080 richiede una prova sullo stesso PostgreSQL popolato. Il candidato applica le migrazioni e scrive, poi riparte il predecessore effettivo con la sua configurazione e con tutte le migrazioni conservate. Verificare letture, scritture e retry. Attestare `rollbackCompatible=true` solo con prova positiva e ritorno governato qualificato per lo stato risultante. Per il ritorno in esercizio riavviare il CID custodito con l’immagine esatta. Conservare la storia Flyway o SQL.

L’operatore decide il rientro e chiude gli ingressi previsti. Fermare le prove del chatbot e registrare ricevute ed effetti già confermati. Percorrere in ordine inverso soltanto i passi raggiunti. Dopo ciascun ritorno confrontare CID, image ID, digest, journal, readiness e sonda della baseline attesa prima di proseguire.

1. **MCP, poi Onboarding.** Per MCP chiudere gli avvii batch, drenare, verificare il fence durevole sul writer e conservare checkpoint e schema qualificato. Per Onboarding usare il ritorno volontario provato da `READY`, con la storia Flyway risultante. Usare `return_plan` sulle revisioni che lo espongono e per le quali il percorso è qualificato con il DB post-migrazione. Approvare `rollback`, attendere `ROLLED_BACK` e verificare readiness e legacy del predecessore. Per MCP confermare anche zero dispatch batch.
2. **Bundle Gateway applicativo.** Tornare con la ricevuta del passo 5. Approvare `return`, attendere `RETURNED` e verificare snapshot post-quota, journal e rotte.
3. **Quota.** Fermare il candidato e riconciliare sotto lock. Comporre la sequenza successiva sul journal corrente `QUIESCED` con southbound e acceptance originali. Ripetere `issue` e `upgrade` con gli input di ritorno approvati. Prima dello start eseguire `verify-return` con la nuova testa. Rileggere CID, byte APISIX e quota precedente, poi riprovare POST e GET.
4. **Binding Gateway e Semantic.** Usare la ricevuta del passo 3 e coordinare il ripristino dei corpi e del binding storico con CID, endpoint e frame precedenti di Semantic. Prima della firma, ripristinare il CID custodito sulla testa originaria. Dopo la firma, riconciliare l’upgrade e firmare la sequenza successiva per il frame del predecessore. Usare il dispatch standard solo se il plan accetta testa e journal effettivi. Verificare DNS, readiness, sonda C e legacy sul predecessore con Flyway conservata prima di riaprire gli ingressi.
5. **Esecutore.** Dopo i ritorni applicativi, riconciliare il profilo con i binding ripristinati e con la testa protetta corrente di `main`. Reinstallare il profilo precedente con il suo vecchio `commit` lascia bloccati i dispatch se `main` è avanzato. Per riabilitarli, impostare `commit` allo SHA della nuova testa e reinstallare dal checkout di quello SHA (sezione 1.2). Se occorre ripristinare anche il codice dell’esecutore, integrare il ritorno via PR e usare lo SHA della testa risultante. Verificare `OUF_A2_INSTALLED` e la corrispondenza fra testa protetta, profilo e nuovo dispatch.

```bash
modulo='<modulo>' # onboarding oppure mcp, se il ritorno da READY è qualificato
gh workflow run "${modulo}-module-release.yml" -R "$deploy" --ref main \
  -f return_plan='<sha256-plan-originale-modulo>'

# Usare il run e la ricevuta del singolo apply da annullare, passo 5 o passo 3.
gh workflow run gateway-release.yml -R "$deploy" --ref main \
  -f action=return -f releaseRun='<run-apply-gateway>' -f receipt='<digest-ricevuta-gateway>'

# RETURN_R3 usa le opzioni di R3 con testa e CID risultanti dal ritorno quota.
bash "$quota" verify-return "${W[@]}" "${RETURN_R3[@]}" \
  --migration-sha256 '<sha256-migrazione-quota>' \
  --acceptance-sha256 '<sha256-acceptance-predecessore>'

gh workflow run semantic-a2-cutover.yml -R "$deploy" --ref main \
  -f release=next -f direction=return -f queue=empty -f worker_proof=false
```

In caso di `HELD`, esito `COMMIT` incerto o scadenza, sospendere l’avanzamento. Se la finestra scade prima del `COMMIT`, il guard di `migrate` trattiene la migrazione. Avvisare l’operatore, conservare intenti, journal e snapshot, poi rileggere Flyway o SQL, CID e testa firmata. L’operatore decide fra ripresa e ritorno. A finestra scaduta serve una nuova finestra autorizzata per entrambe le azioni.

Nel verbale registrare orari, mandato, decisioni GO/NO-GO e approvazioni per fase. Per ogni passo riportare `<modulo>`, `<versione>`, SHA Deploy e teste dei treni, run, tentativo, digest di piani e artefatti, riferimenti alle ricevute, CID e image ID, versione e impronta delle teste R3, journal e acceptance, storia delle migrazioni e risultati delle sonde. Riportare binding e quota prima e dopo, esiti MCP/THS, `batchOptIn`, stato finale dei cancelli ed eventuali ritorni. Conservare gli snapshot e i dettagli di installazione nel fascicolo riservato e riportarne nel verbale i riferimenti.

### Semantic T2 · D-080 con #88 (D-140 e D-141)

<a id="semantic-t2-d080-88-dispatch"></a>Dopo la review lanciare prima `88a`, poi `88b`, dal ref approvato (il workflow
gira su runner GitHub, nessun deploy). Con `auto` serve un unico run PR verde di
`module-ci.yml` per lo SHA del candidato e un unico archivio governato; in caso
di ambiguità passare insieme le quattro coordinate verificate.

```bash
deploy=GioNob/ouf-deploy
ref=sprint-05/task-79-d080-ritorno-85
predecessor_tested=e6d72cdcc59b2846c360d45fc62bc72865a5f338
candidate=2f3c3a8187feb2ef8684a9899316082d991caef0
for profile in 88a 88b; do
  gh workflow run semantic-t2-d080.yml -R "$deploy" --ref "$ref" \
    -f predecessor_pr="$profile" \
    -f predecessor_tested_commit="$predecessor_tested" \
    -f candidate_commit="$candidate" \
    -f candidate_run=auto -f candidate_artifact=auto \
    -f candidate_zip_sha256=auto -f candidate_image_id=auto \
    -f rebuild_expired=false
done
```

Per `88a` verificare nel JSON anche `urgent47`; per `88b` le transizioni 46,
48 e 49, confrontando run, tentativo, ZIP e immagine #88 con `88a`.
Conservare il JSON e il bundle Sigstore di entrambi i run. Confrontare i pin
di #85 e le identità verificate di #88 tra ricevute e con la release prevista.

1. [88a](../config/semantic-d080/88a.json) prova 46 e 47 con tripla 000.
   Verificare anche `urgent47`, con timeout breve, DRAIN_FAILED, arresto
   prima dell’autorizzazione, contatore degli invii invariato e ritorno su #85.
2. [88b](../config/semantic-d080/88b.json) prepara V32, ripete 46, poi
   prova 48 con mirror e 111 e ritorna al CID #88 con 000 sulla 49.
   Verificare i replay su entrambi i cambi di provider e le righe dell’outbox.

Per ciascuna transizione controllare i due DRAINED sulla stessa generazione,
la scadenza, i digest e gli eventi. In ogni passaggio ordinario `freeze`
racchiude replay e rifiuto della nuova richiesta tra due GET DRAINING.
Sulla 46 il poller parte solo dopo questa prova. Sulle 47, 48 e 49
controllare `preDrain` in ACTIVE, le impronte storica e v2 e il retry
ancora pendente durante il blocco, poi riuscito. Nella 47 urgente il retry
resta fermo oltre la data prevista e viene riconciliato dopo l'autorizzazione.

I campi `*Us` di `timing` sono istanti PostgreSQL in microsecondi Unix.
Sottraendo `maxSeconds` da `deadlineUs`, a parità di unità, si deve ricadere
fra `beforeUs` e `afterUs`. Nel giro ordinario il primo DRAINED deve arrivare
entro la scadenza di 120 s e la seconda lettura entro 150 s dall'inizio.
Nella 47 urgente verificare la scadenza di 1 s e DRAIN_FAILED entro 8 s.
Da DRAIN_FAILED il driver ha 45 s per verificare che il retry resti
pendente almeno fino a due secondi dopo il momento previsto per l'invio.
Il limite di 60 s per il primo DRAINED urgente parte da `reconcileStartUs`,
prima dell'autorizzazione e dopo aver osservato il retry scaduto senza invii.

Le sonde batch restano attive. Il profilo
85 conserva la prova storica con batch spento al ritorno. Il suo comando
sotto non qualifica #88. Nessun dispatch autorizza l’installazione.

### Semantic T2 · ritorno 47 (D-139)

Dopo la review del commit Deploy su `main`, eseguire il dispatch manuale
con [questo profilo](../config/semantic-d080/85.json). Lasciare vuoto
`candidate_tested_commit`. Il checkout della fixture usa la testa di #87.

```bash
gh workflow run semantic-t2-d080.yml -R GioNob/ouf-deploy --ref main \
  -f predecessor_pr=85 \
  -f predecessor_tested_commit=e6d72cdcc59b2846c360d45fc62bc72865a5f338 \
  -f candidate_commit=99c0de62b738d7832f9911ebe0796485a5e61c05 \
  -f candidate_run=auto -f candidate_artifact=auto \
  -f candidate_zip_sha256=auto -f candidate_image_id=auto \
  -f rebuild_expired=false
```

#85 conserva i pin del candidato D-136. Il profilo richiede le PR aperte
#85 sulla base task-13 e #87 sulla base task-31. Per #87 i quattro `auto`
richiedono un unico run PR verde di `module-ci.yml` per lo SHA indicato e
un solo archivio governato in quel run. In alternativa fornire insieme ID
run, ID artefatto, SHA-256 ZIP e ID configurazione Docker approvati.
In entrambi i casi verificare nella ricevuta firmata run, tentativo, ZIP,
checkout, albero e identità Docker e OCI rispetto alla qualificazione della 46.
Se gli ZIP sono scaduti o i riferimenti divergono, fermare la prova.

Il driver migra una sola volta a V32. #85 scrive la baseline v1 con 000.
Su #87 con 111 il worker osserva due release del catalogo. Il destinatario
di prova mTLS risponde 503 e registra l'evento. Un helper Java nel CID #87
usa le classi del JAR verificato per salvare prova, revoca BLOCKED e checkpoint
PAUSED con pagina cifrata. La sonda SQL legge soltanto. Dopo lo stop di #87
il driver aspetta che il tentativo sia di nuovo ammesso, poi riavvia #85.
Confrontare CID, database, storia Flyway, impronte delle righe, contatori
del destinatario e replay v1 con retry dopo 429. Conservare JSON e bundle
Sigstore. La prova in CI non autorizza il passaggio alla 46.

### Semantic T2 · dispatch D-080 prima del ritiro della 45

DBA e owner eseguono `semantic-t2-d080.yml` su GitHub Actions
(`ubuntu-24.04`, solo dispatch manuale) dopo la review su `main`.
L'input `predecessor_pr` seleziona un file in `config/semantic-d080/`.
Verificare il commit Deploy del dispatch e usare la stessa revisione per
leggere i pin. Per D-136 la coppia è #81 → #85 → #81.

```bash
pin=config/semantic-d080/81.json
gh workflow run semantic-t2-d080.yml -R GioNob/ouf-deploy --ref main \
  -f predecessor_pr="$(jq -r .predecessor.pullRequest "$pin")" \
  -f predecessor_tested_commit="$(jq -r .predecessor.testedCommit "$pin")" \
  -f candidate_commit="$(jq -r .candidate.sourceCommit "$pin")" \
  -f candidate_tested_commit="$(jq -r .candidate.testedCommit "$pin")" \
  -f candidate_run="$(jq -r .candidate.runId "$pin")" \
  -f candidate_artifact="$(jq -r .candidate.artifactId "$pin")" \
  -f candidate_zip_sha256="$(jq -r .candidate.zipSha256 "$pin")" \
  -f candidate_image_id="$(jq -r .candidate.imageId "$pin")" \
  -f rebuild_expired=false
```

Il predecessore deve essere unito a `main` (run `48294134713`, tentativo 4,
artefatto `16285532243`). Per #85 si verifica la PR aperta dell'ondata 3
(run `49035049021`, tentativo 1, artefatto `16642018991`). Il campo
`imageId` indica la configurazione Docker del publisher. Il digest OCI
`deployedManifestDigest` deve riferirsi alla stessa configurazione.
Il commit testato è il checkout CI nel manifest dello ZIP originale,
che può differire dalla testa della PR a parità di albero. Arrestarsi se
un artefatto è scaduto, irreperibile o discorde. Vietata la ricostruzione
per questa coppia.

Conservare la ricevuta e il bundle Sigstore di `semantic-t2-d080-<run>-<tentativo>`.
Prima del ritiro verificare firma, commit Deploy, scenario `v29-v32`,
`PASS` e `originalZipVerified=true` per entrambi. Controllare nelle sei
tappe lo stesso PostgreSQL, V29 popolata da #81, la sonda slot con rollback
dei soli job sintetici, V30–V32 e le scritture di #85. Il CID iniziale
di #81 deve ripartire con V32 intatta, leggere e ripetere la pubblicazione,
creare una nuova revisione e completare il retry dopo un 429 transitorio.
Confrontare incidente esaurito, outbox, prova e checkpoint CSV prima e
dopo il ritorno. La ricevuta del banco isolato richiede review DBA/owner
e non autorizza da sola il ritiro, il ritorno governato o il cutover.

Per ripetere la prova storica usare `predecessor_pr=75` (default),
i cinque campi `candidate_*` della consegna T2 e la
[procedura V26–V28](OUF_SEMANTIC_T2_GO_20261206.md). Solo questo percorso
ammette `rebuild_expired=true` con il commit testato del ruolo scaduto.

### Semantic T2 · riconciliare lo stop parziale prima del ritorno

Per il run `47090705786` mantenere il cutover in `HELD` finché lo stop R3 è riconciliato. Rileggere `r3-status.py`, `r3-epoch-diag.py 38 41` e `r3-supervisor-journal.py`. Correlare gli orari di avvio, diniego e stop con i riscontri disponibili sul lock comune. `COMMON_LOCK_TIMEOUT` lascia indeterminato chi lo deteneva. Confrontare `issue`, `upgrade`, `start` e `failure-stop` in `/opt/ouf-a2/state/47090705786`, inclusi claim, failure, ricevute e risultati `book-*`. `failure-stop.claim` precede la richiesta Docker. Verificare che `failure-stop.failure` leghi il suo digest a `RENEWAL_TIMEOUT` e acquisire con `sha256sum` l'impronta del file `failure-stop.claim` originale.

Con il workflow e l'esecutore aggiornati allo stesso `main` protetto e una finestra R3 autorizzata valida, avviare un nuovo dispatch manuale. La finestra osservata durante l'incidente (`43c650af…`) scadeva alle 14:52. Dopo la scadenza usare una nuova finestra autorizzata.

```bash
gh workflow run semantic-a2-cutover.yml -R "$deploy" --ref main \
  -f release=next -f direction=compensate -f queue=empty -f worker_proof=false \
  -f failure_run=47090705786 -f failure_claim_sha256='<sha256-di-failure-stop.claim>'
```

In **Cosa approvi** confrontare il run, l'hash del claim, la testa `OPERATE` 38, l'epoca 41 e i CID completi con i lettori. Approvare il solo job `apply <digest>` su `ouf-vps-privileged` se il piano mostra lo stop del solo adapter vivo con lease `QUIESCED/false`, oppure la sola verifica se entrambi i ruoli sono già fermi. Se il journal prova che il digest è cambiato prima dello stop con zero richieste Docker, usare un nuovo dispatch con piano e approvazione nuovi. Un claim con esito incerto blocca un altro stop. Un nuovo dispatch può comunque registrare la riconciliazione se trova la coppia già ferma e supera i controlli.

Attendere `RECONCILED` e ripetere i lettori. Verificare entrambi i CID `exited`, PID 0, tabelle nft di ruolo assenti, servizio supervisore `ActiveState=active` e `SubState=running`, journal `WAITING` e lease `QUIESCED/false`. Custodire `failure-stop.reconciliation` nel run originale insieme ai claim e alle ricevute. Mantenere lock e lease sotto i rispettivi owner ed evitare replay, lifecycle manuale o downgrade Flyway V27.

Dopo la verifica, per il ritorno Semantic del passo 4 confermare la testa 38, il CID custodito `655c63f8…`, la coda vuota e la qualifica D-080 di #75 sul DB popolato con V27 conservata. Verificare la validità della finestra autorizzata e l'allineamento di `main` con il profilo installato. Usare il dispatch `direction=return` indicato sopra. Plan e apply confrontano le epoche correnti di entrambi i CID con quelle della ricevuta. Approvare il piano che riconcilia l'upgrade 38 se necessario e vincola `OPERATE` 39 al frame di #75. Verificare CID, DNS, readiness e sonda C sul predecessore prima di riaprire gli ingressi.

## 5. Regole permanenti

### Numerazione delle migrazioni

I numeri delle migrazioni si assegnano **all'integrazione**, non quando si apre il ramo. Nel ramo di integrazione di un modulo i numeri sono contigui e senza buchi. Una prenotazione fatta in un ramo di lavoro è solo provvisoria: prima del merge si rinumera sul primo numero libero del ramo di destinazione. I lettori dello stato osservato (per esempio quello del MCP) rifiutano una storia con buchi e possono fallire **dopo** il commit SQL. Per questo la qualifica locale dello schema, dalla base in esercizio al candidato, si esegue prima del rilascio. Il treno successivo parte dal numero dopo l'ultimo integrato.

### Commit del profilo dell'esecutore uguale alla testa di `main`

L’esecutore verifica prima che lo SHA del dispatch coincida con il campo `commit` del profilo installato. Una differenza produce `MANDATE_SCOPE`. Superata la validazione della richiesta e verificato il run, controlla che `main` sia protetto e che la sua testa coincida con lo SHA del dispatch. Una protezione mancante o una testa diversa produce `PROTECTED_REF_DRIFT`. Dopo un merge su `main`, riabilitare i dispatch aggiornando `commit` alla nuova testa protetta e reinstallando (sezione 1.2). Durante una finestra di rilascio, coordinare ogni merge su `main` con la reinstallazione immediata. Unire le PR di sola documentazione a fine finestra e reinstallare sulla testa risultante. [Validazione e autorizzazione del dispatch](../tools/privileged_executor/mandate.py)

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


Per i dinieghi di autorizzazione, rileggere prima su ACTIVE le viste
`ROLES` e `GRANTS` di `authorization.permissions.read` e la
`ResourceContext` costruita dal tool. Per `GRANTS` indicare un solo
selettore fra `subjectId` ed `externalRoleRef` e scorrere le pagine con
`after` e il `policyRef` della prima risposta. Confrontare assegnazioni,
soggetto, tenant, validità e attributi con la chiamata effettiva.
Intervenire su IAM, assegnazioni o vincoli dopo aver identificato la causa.

- **`SCOPE_MISSING`.** Il controllo dello scope precede quello dei grant.
  Verificare il `requiredScope` nel token del client che ha fatto la chiamata
  e, se necessario, correggere l’assegnazione approvata e riemettere il token
  (sezione 3, passo 4). La verifica del grant va fatta separatamente.
- **`NO_APPLICABLE_GRANT`.** Lo scope è presente, ma il valutatore non trova
  un grant applicabile. Verificare grant assente, scaduto o non ancora
  valido, assegnato a un altro soggetto o tenant, oppure vincoli non
  soddisfatti dalla chiamata. Correggere l’assegnazione o i vincoli secondo
  la causa accertata (sezione 3, passo 5).

Per i dinieghi dell’esecutore privilegiato:

- **`MANDATE_SCOPE`.** Se lo SHA del dispatch differisce dal `commit` del
  profilo installato, allineare il profilo alla nuova testa protetta,
  reinstallare e avviare un nuovo dispatch (sezioni 1.2 e 5).
- **`PROTECTED_REF_DRIFT`.** Verificare protezione e testa corrente di
  `main`. Ripristinare la protezione se manca. Se la testa è avanzata,
  aggiornare `commit` e reinstallare prima del nuovo dispatch (sezione 5).

### Semantic T2 · recupero A2 di un run interrotto

Custodire il journal del run e calcolare lo SHA-256 dei byte del claim originale. Avviare un nuovo dispatch di Semantic A2 sulla testa protetta con lo stesso `release` del run originale, `queue=empty`, `worker_proof=false`, `failure_run` e `failure_claim_sha256`. Approvare `apply` sul digest del piano entro la finestra R3. La review mostra la testa, le epoche e l’azione proposta.

| Claim | Direzione del dispatch | Evidenza richiesta |
|---|---|---|
| `stop.claim` o `failure-stop.claim` | `compensate` | La stessa coppia e le stesse epoche. Readback dello stop oppure prova dei soli ruoli ancora vivi a lease quiescente. Un eventuale residuo nft richiede il binding e la prova del proprietario preexec. |
| `start.claim` | `compensate` | La stessa generazione Semantic in attesa al gate. Lo zero effetti richiede il readback dei journal. Per un namespace residuo servono l?ammissione e il rollback dell’epoca, il mount e la generazione terminata. La cancellazione del task richiede la prova della pulizia runtime e il readback di task e shim. |
| `probe.claim` | `retry-probe` | Entrambi i ruoli R3 ancora vivi nelle epoche originali, supervisore attivo, lease autorizzato, stessa generazione Semantic e coda vuota. Una sonda già riuscita consente la chiusura dal risultato custodito. |

Dopo `RECONCILED` usare un nuovo dispatch forward o return secondo il checkpoint e riesaminare il piano. Una testa, un?epoca o una generazione divergente richiede riconciliazione del sito. Conservare il claim anche quando il risultato · `HELD`.
