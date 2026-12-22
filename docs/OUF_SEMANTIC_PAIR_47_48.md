# Semantic 47 e ritorno 48

Preparazione offline per #92 sulla 47 e ritorno al CID originale della 46
con #88 sulla 48. La [bozza](../config/semantic-d080/pair.json) contiene
i due inventari sotto `imageChange.{source,target}.migrations`. Sono ricavati
dai blob Git in `src/main/resources/db/migration` dei commit indicati in
`ci.sourceCommit`. V1–33 coincidono byte per byte. La coda di #92 è V34
dynamic row model, V35 CSV delivery, V36 ammissione CSV e caricamento
catalogo, V37 catalogo vivo e V38 asserzioni mirror. SHA-256 copre i byte
originali. Il checksum Flyway è il CRC32 con segno calcolato da
`tools.module_release.flyway`. I due JAR devono confermare tutti i valori.

## 1. Materiali da raccogliere

Usare una copia di `pair.json` come `spec.json` fuori dal repository.
I `null` bloccano il profilo D-080 prima dell'acquisizione. Per ogni lato
selezionare il run **pull_request** verde di Semantic `module-ci.yml`
che ha pubblicato l'immagine approvata. Per #88 deve corrispondere alla
chiusura A della 46. Un dispatch manuale di quel workflow non pubblica
lo ZIP governato. Verificare anche la disponibilità dello ZIP originale
del seed #85 fissato da [88b](../config/semantic-d080/88b.json).

| Campo per lato | Origine |
|---|---|
| `baseBranches`, `sourceBranch`, `ci.pullRequest`, `ci.sourceCommit`, `ci.sourceTree` | PR, `base.ref`, `head.ref`, numero e `head.sha`, albero Git della testa. Confermare la base di #92 dalla PR. |
| `ci.runId`, `ci.runAttempt` | Actions, run selezionato, `id` e `run_attempt`. |
| `ci.artifactId`, `ci.zipSha256` | Artefatto `semantic-registry-governed-image-<runId>`, `id` e `digest` senza prefisso. Controllare tentativo e scadenza. |
| `testedCommit`, `archiveSha256`, config ID per il dispatch | Il comando legge `testedCommit`, SHA di `image.tar.gz` e `imageId` nel `manifest.json` dello ZIP. |
| `ci.imageId` | Il comando verifica il digest del manifesto OCI in `index.json` dell'archivio e il collegamento al config ID. Conserva il prefisso `sha256:`. |
| `harnessSha256` | Il comando compila `DiscoveryDigest.java` dal commit Deploy indicato contro ciascun JAR, con le opzioni di `frames.sh`. D-080 ricompila dalle immagini e confronta i digest. |

Compilare le prime tre righe e i cinque limiti `drain` della prova
concordati per la coppia. Vale `check_drain_limits(..., False)`.
I limiti della prova e la finestra operativa con recupero sono decisioni
distinte. Non ereditare i 120 secondi della 46. Lasciare al comando i
campi derivati. Ogni valore già presente è vincolante.

Preparare in `$CI/source` e `$CI/target` i file seguenti dello stesso
run e tentativo per ciascun lato.

- `<zipSha256>.zip` è lo ZIP governato originale, rinominato senza ricomprimerlo.
- `application.jar` e `SHA256SUMS` sono estratti dall'artefatto
  `semantic-registry-tested-application-<runId>-<runAttempt>`. Verificare il
  digest dell'artefatto prima di estrarlo. Semantic confronta il JAR con
  quello nell'immagine. Il comando confronta il JAR con `SHA256SUMS`,
  con la bozza e con `flywayMigrations` del manifesto in ordine lessicografico.

## 2. Un comando offline

Dalla radice Deploy, con Python 3, Git locale e JDK 21 come nel runner,
usare il commit integrale della consegna Deploy revisionata in `$DEPLOY`.
`--origin` è la testa prima del cambio. `--output` deve essere una directory
nuova in una cartella di lavoro privata esistente.

```bash
python3 -B -m tools.semantic_pair --spec "$CI/spec.json" --ci "$CI" \
  --origin 46 --deploy-commit "$DEPLOY" --output "$OUT"
```

Per altre coppie usare i loro metadati e la loro origine. Con
`migrations: null` il comando ricava la lista dal JAR. Per la 47 conservare
entrambe le liste revisionate. Si applicano i vincoli del driver D-080
vigente, che per `pair` ammette la fixture 88b con A = #88 su V33.
Una diversa baseline richiede una fixture ammessa dal driver.

Il risultato comprende `pair.json`, `source-inventory.json` e
`target-inventory.json` in ordine numerico, i due `*-discovery-digest.jar`,
`dispatch.json`, `row_model_ci.json`, `books/`, `delivery/` e `pins.json`.
Il renderer è quello di `scripts/pin-semantic-t2-a2.py`. I quattro
`issue` e `upgrade` hanno SHA-256 e commit sorgente. `artifactCommit`
rimane nullo fino al commit dei libri. `manifestSha256` copre
`delivery/SHA256SUMS`. Nessun profilo A2 è emesso.

## 3. Composizione con la quota D-107 (D-172)

La 46 è la testa OPERATE di partenza. La 47 seleziona insieme Semantic
#92, configurazione 111 e il nuovo southbound con quota 200 richieste
in 60 secondi per ciascuna rotta. La 48 riprende dalla 46 i CID di
Semantic e southbound, l'acceptance e le rotte con limite 20/60.
L'adapter rimane lo stesso. La dichiarazione del suo peer segue CID e
hash OCI del southbound. Il database conserva la coda fino a V38.

Usare i quattro libri T2 generati dalla revisione che include la composizione.
Il parametro privato `quotaPair` appartiene alla voce di `--release-books`
di B. La modalità autonoma `--quota` rimane per le consegne storiche.
Non installare due famiglie sulle stesse revisioni. L'installazione richiede
il ritiro documentato del precedente ritorno e riserva anche N+2.

| Campo di `quotaPair` | Vincolo |
|---|---|
| `origin` e `headSha256` | N e hash dei byte di `baseAuthorization`, verificati contro la catena |
| `source` e `target` | Oggetti con `count` e `timeWindowSeconds`. Verificare entrambe le rotte originarie e il profilo iniziale |
| `window` | Binding privato `path`, `sha256` della finestra D-107 verificata dai controller |

La preparazione D-107 riceve `--r3-version` dalla testa e
`--predecessor-recipe-revision` dalla ricevuta B1 conservata.
La verifica risale ai ruoli D-115 tramite i digest `supersedes`.
Il piano conserva il lease e gli hash delle epoche osservate a fermo.
Il cambio di generazione del lease resta fuori da questa coppia.
Con boot g3 legato alla testa occorre la procedura di rebind.

### Passaggi del kit privato ancora da predisporre

1. Prima del fermo depositare in custody `quota-forward.json` in formato
   `ouf.semantic-provider-r3-inputs.v1`, modo 0600. Servono tutti i
   `SOURCE_INPUTS_V25`, i `DATA_INPUTS_V25` senza `semanticProfile` e
   `quotaMigration`. Preparare già percorsi, sorgenti e materiali statici.
   Solo per dati prodotti a fermo il piano ammette `sha256: null` su
   `acceptance`, `rootfs`, `a2Manifest`, `successors`, `coordinationJournal`,
   `quotaMigration` e `southbound/*`. Senza migrazione anche l'acceptance
   deve essere in attesa. Preparare separatamente il ritorno con i
   materiali conservati della 46.
2. Il piano A2 usa il libro issue in sola lettura. Verifica la testa
   firmata, l'ascendenza D-115, il lease, i materiali e la finestra
   D-107. Il margine residuo deve superare `discoveryDrain.maxSeconds`.
   Ripete i controlli prima e dopo il drain. Un diniego del piano
   lascia il servizio acceso. La finestra A2 di esercizio resta distinta.
3. Nel fermo rilevare le epoche terminali e il journal quiescente.
   Completare migrazione, candidato, mount, D-042, ricette B1 e
   acceptance firmata. Riempire solo gli hash sospesi nell'indice
   approvato. Prima di issue occorrono tutti gli hash. Il ritorno usa
   `quota-return.json` completo con l'acceptance originale e la stessa
   ricevuta di migrazione.
4. Sotto lock A2 ogni tentativo conserva nella directory della creazione
   i checkpoint per sequenza. L'ordine è `QUIESCED`, `RENEWING_ACCEPTANCE`
   (al ritorno `RESTORING_ACCEPTANCE`), `ACCEPTANCE_READY`, `SIGNED`,
   `SWITCHED`, `READ_BACK`, `OPENING`, `OPERATE`. Alla chiusura l'archivio
   lega run e impronte. La ripresa ritrova il tentativo originale.
   Una nuova andata usa una directory propria anche dopo un rientro
   da `ACCEPTANCE_PENDING`.
5. Lo switch pubblica subito `upgrade/result.json`. La rilettura separata
   verifica claim, wrapper, pubblicazione, supervisor, testa e mount.
   Se fallisce, riprendere con un nuovo run o rientrare senza ripetere
   lo switch. Solo la rilettura positiva consente apertura e accettazione.
   La prima attivazione avviene in finestra. Per il riavvio il controller
   segue il riferimento in `active.json` alla ricevuta di upgrade privata
   e ne verifica claim, digest della testa, sequenza e CID. Conservare
   questi file sul disco persistente. Se la prova manca o diverge serve
   la finestra. Il ritorno autenticato è indipendente dalla scadenza D-107.
6. In urgenza prima della firma riaprire N con il CID trattenuto,
   seguendo i vincoli SQL del paragrafo seguente. Dopo la firma usare
   N+2, vincolata alla ricevuta di emissione N+1. Se un claim ha esito
   ignoto riconciliare il relativo effetto prima della ripresa. Non
   ripetere una firma, uno switch o un avvio già consumati.

Le prove offline usano fixture e sostituti degli effetti esterni. Restano
da verificare sul sito la produzione degli indici, il rinnovo firmato,
le interruzioni interne ai controller, il reboot, la riapertura e le
risposte effettive di search e fetch. Nessuna installazione è attestata.

## 4. Ordine dopo la preparazione

1. Sottoporre a review il diff di `config/semantic-d080/pair.json` e dei
   quattro libri generati per `ops/vps/`. Dopo il commit dei file ripetere
   lo stesso comando con `--artifact-commit "$BOOKS_COMMIT"` e un altro
   `--output`, mantenendo `$DEPLOY`. Controlla coppia e blob dei libri e
   aggiunge `artifacts.json` per il pin privato A2. Riusa i ruoli generici
   della 47 già presenti. Mantenere in custodia separata i materiali di sito.
2. Sulla ref Deploy revisionata lanciare **semantic-t2-d080.yml** con
   gli input esatti di `dispatch.json`. Usare `predecessor_pr=pair`,
   `candidate_commit`, `candidate_run`, `candidate_artifact`,
   `candidate_zip_sha256` di #92, `candidate_image_id` uguale al **config ID**
   pubblicato da #92, `rebuild_expired=false` e i due
   `predecessor_tested_commit` (#88) e `candidate_tested_commit` (#92).
   Niente `auto`. L'artefatto `semantic-t2-d080-<run>-<attempt>` deve contenere
   `semantic-t2-d080.json`, `semantic-t2-d080.sigstore.json` e i due JAR dei
   calcolatori. Verificare attestazione sulla ref e SHA attesi, PASS,
   `imageChange`, transizioni 46/47/48, ritorno allo stesso CID A su V38,
   prove `missing` e `corrupt` su DB distinti e hash dei JAR.
3. Prima delle operazioni sul sito acquisire la decisione sul cambio
   immagine e sulla coda V34–38. Dopo ogni merge Deploy su main reinstallare
   A2 e rileggere il profilo. Lanciare **semantic-release-artifact-transport.yml**
   su main protetto al primo tentativo, con `source_run` e `source_artifact`
   di #92 e `row_model_ci` uguale al contenuto JSON di `row_model_ci.json`
   (solo involucro `imageChange`). Approvare il trasporto. Confrontare lo
   ZIP in inbox e la ricevuta `semantic-transport-<run>-<attempt>` con i pin.
4. Adattare il kit privato a due immagini, due calcolatori e V38. Confermare
   OPERATE 46, lease, assenza di run pendenti e disponibilità di 47/48.
   Custodire origine, CID, profilo, ritorno precedente e rapporti. Preparare
   mirror, catalogo, release separata, canali e binding applicativi. Seguire
   i [vincoli di qualification.json](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#opzione-b-con-cambio-immagine)
   inclusi `d080Sha256`, `returnAdvancedSha256`, `missingMaterialsSha256`
   e `corruptMaterialsSha256`. La ricevuta D-080 è solo una delle evidenze.
5. Blocchi umani 4–11 in ordine. Sincronizzare, controllare, calcolare sulle
   due immagini, ricontrollare, depositare rapporti e finestra con review
   per ultima. Comporre il profilo privato con `pin-semantic-t2-a2.py`,
   ricevuta e profilo installati, `--origin 46`, `--artifacts` dal punto 1,
   binding `--release-books` e prova `--retire-return`. Fare il plan A2,
   approvare esplicitamente il ritiro del vecchio ritorno 47 verso #85
   sul digest del piano, applicare e rileggere mantenendo la 46. Eseguire
   prepare della 47. Nessuna accensione CSV senza le decisioni e verifiche
   di integrazione ancora aperte.
6. Nella finestra autorizzata lanciare **semantic-a2-cutover.yml** sulla
   ref protetta, primo tentativo, `release=next`, `direction=forward`,
   `queue=empty`, `worker_proof=false`, campi failure assenti.
   Controllare intent e plan, poi approvare separatamente apply, migrate
   e sign. Verificare OPERATE 47, #92, 111, V38, lease, worker, catalogo e
   callback. Per rientrare dopo firma aprire un nuovo run con gli stessi
   input e `direction=return`. Verificare OPERATE 48, CID della 46, #88,
   000 e V38 conservata. Prima della firma seguire la
   [tabella di ripresa](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ripresa-e-ritorno-della-coda-sql).
   Con prefisso parziale completare solo la coda mancante e fermarsi prima
   di sign per il ritorno. Non annullare la storia SQL.
