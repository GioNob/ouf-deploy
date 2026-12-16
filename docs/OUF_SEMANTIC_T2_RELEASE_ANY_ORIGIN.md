# Rilascio applicativo Semantic T2 da una testa R3

## Opzione B con cambio immagine

Solo preparazione offline, subordinata a decisione umana. Senza
`rowModel.imageChange` il percorso B resta D-146 a immagine invariata.
Non valorizzare il campo con `null`. Non esiste un profilo preapprovato.

### Compilazione dopo la pubblicazione Semantic

1. Recuperare dalla chiusura di A il CID originale, la consegna e i pin
   CI dell'immagine spenta. Conservare `closedA` e `retiredPins`. Verificare
   anche la disponibilità delle posizioni di andata e ritorno e il ritiro
   autorizzato del vecchio ritorno prima di riutilizzare la posizione.
2. Preparare `imageChange` con due oggetti `source` (A) e `target` (B).
   In ciascuno inserire `sourceBranch`, `testedCommit`, `archiveSha256`
   di image.tar.gz, `harnessSha256`, `migrations` e `ci`. Quest'ultimo
   contiene `repository`, `workflow`, `imageName`, `manifestSchema`,
   `pullRequest`, `sourceCommit`, `sourceTree`, `runId`, `runAttempt`,
   `artifactId`, `zipSha256` e `imageId` (digest del manifesto OCI usato
   a runtime, con prefisso `sha256:`). Distinguere il commit testato
   dall'head della PR e l'archivio immagine dallo ZIP originale.
3. Per ciascun JAR elencare tutti gli SQL in ordine numerico, ciascuno
   con `name`, `sha256` dei byte e `checksum` Flyway intero con segno.
   Il prefisso deve coincidere integralmente. Approvare esplicitamente
   ogni voce della coda prima di firmare. Non derivare la coda dai file
   presenti nel worktree. Il trasporto CI conserva l'ordine lessicografico.
4. Compilare il calcolatore contro ciascuna immagine e vincolare i due
   JAR `source-discovery-digest.jar` e `target-discovery-digest.jar`
   accanto al site. I campi storici `discoveryDrain.harnessSha256`,
   `v33Sha256` e `v33Checksum` descrivono A e il suo ultimo SQL.
5. Nella ref Deploy revisionata preparare `config/semantic-d080/pair.json`
   con i soli campi `fixture` (`88b`), `imageChange`, `baseBranches`
   (rami base `source` e `target`) e `drain` (limiti in secondi come in
   `88b.json`). Usare `predecessor_pr=pair`, i cinque input `candidate_*`
   di commit, run, artefatto, ZIP e immagine esatti e `rebuild_expired=false`.
   Per `pair`, `candidate_image_id` è il **Docker config ID** pubblicato
   come `imageId` nel manifest dello ZIP. D-080 verifica il suo SHA-256
   sui byte della configurazione e verifica separatamente il digest
   runtime `imageChange.target.ci.imageId` sul manifesto OCI collegato
   a quella configurazione. Il controllo vale anche per lo ZIP di A.
   Nella ricevuta sono rispettivamente `publisherImageId` e `runtimeImageId`.
   La fixture storica popola il DB prima di A. Ogni prova usa un solo DB
   per A, migrazione, B e riavvio del CID A. La seconda ripete il ciclo
   su un DB indipendente. Verificare l'attestazione della ricevuta e
   confrontare la coppia con quella destinata alla firma.
6. Nel trasporto riga usare il solo involucro `{"imageChange": ...}`.
   Riportare la stessa coppia nel modello di sito e nel profilo A2
   derivato da A. Aggiornare CI, archivio, consegna Deploy, configurazione,
   programmi, binding, digest di quiete e materiali per B. Servono tutti
   i canali remoti, compresa la chiave CSV anche senza fonti statiche.
   In `qualification.json` riportare anche `imageChange` e sostituire
   `returnV33Sha256` con `returnAdvancedSha256`, `d080Sha256`,
   `missingMaterialsSha256` e `corruptMaterialsSha256`. Riportare nel
   modello l'hash del file finale. Le evidenze restano in custodia.

### Ripresa e ritorno della coda SQL

Il profilo firmato include gli inventari completi degli artefatti pubblicati.
Per la coppia D-080 legge le versioni dai nomi delle risorse in ordine
numerico strettamente crescente, anche con salti. Controlla ogni nome,
checksum Flyway, hash SQL, posizione e numero di righe di ogni fase.

Sia **N** il numero di SQL di B dopo il prefisso comune con A e **k** il
numero di questi SQL già presenti. Con Flyway automatico disabilitato,
A2 congela nel piano il prefisso osservato e mostra `sqlQueue` con
`applied` e `total`. Il conteggio esclude il marker e la storia di A.
Il confronto include OID, marker, storia ordinata e riuscita, checksum
e claim legato ai byte SQL e alla storia precedente. Solo la prima riga
mancante può avere un claim ancora senza commit. Una ricevuta discordante,
una riga della coda senza claim o una storia estranea fermano la procedura
prima di modificare il sito. Conservare le prove e verificare la discordanza.

| Stato accertato | Ripresa verso B | Ritorno al CID originale di A |
|---|---|---|
| k = 0, anche con primo tentativo interrotto | Approvare le N migrazioni | Direttamente sulla 46 |
| 0 < k < N | Approvare solo le N − k mancanti | Compatibilità intermedia non provata. Completare la coda e tornare prima della firma |
| k = N, prima di `migrate.complete` o della firma | Nuova verifica con zero SQL pendenti, poi firma | Direttamente sulla 46 con schema completo qualificato |
| Commit con ricevuta persa, per qualsiasi k | Ricostruire la ricevuta dal claim e dallo stato verificato durante `migrate`, poi proseguire da k | Stessa regola del relativo k. Nel ritorno diretto `apply` ricostruisce la ricevuta |
| B già firmata | Riconciliare la firma esistente, con storia completa | Ritorno alla configurazione della 46 tramite la 48, anche senza materiali applicativi B |

Aprire un nuovo run di `semantic-a2-cutover` nella finestra R3 con
`release=next` e coda applicativa vuota. In caso di
`SEMANTIC_RETURN_PREFIX_NOT_QUALIFIED` il tentativo di ritorno non
occupa il puntatore. Scegliere `forward`, verificare k e la lista residua,
approvare `apply` e `migrate`, **rifiutare il job sign** e aprire un nuovo
run `return`. Se si interrompe di nuovo, ripartire dallo stato osservato.
Nessun rollback SQL, riuso di approvazioni o avvio di B nel percorso
di completamento per il ritorno. La qualifica del ritorno a schema completo
resta subordinata alla D-080 della coppia e alla custodia della catena.

## Sequenze e custodia

La testa R3 `OPERATE` autenticata determina l'origine `N`. L'andata
usa `N+1`. Il ritorno dopo firma e installazione dell'andata usa `N+2`.
La coppia richiede due posizioni disponibili nella catena e nel filesystem
delle versioni. Il limite corrente della catena è 256.

Il book custodisce il CID e il profilo Semantic dell'origine prima dello
stop. In andata osserva il nuovo CID in esecuzione al gate A2, con
l'immagine approvata e il nome, la rete e l'indirizzo del profilo autentico.
In ritorno verifica `issue/result.json` della N+1 nella custodia della
finestra. L'issuer scrive questa ricevuta dopo la rilettura della catena
firmata. La ricevuta lega il digest del payload, il CID osservato al gate
e il digest dell'indice `inputs.json` della finestra. Il book ricompone
l'andata e seleziona il CID e il profilo custoditi all'origine.

Il controllo confronta i byte canonici dei campi R3 ereditati. Sequenza,
data di emissione e supersessione seguono la nuova voce di catena. Gli
hash del runtime e dei due broker seguono i riferimenti della nuova
directory. Nel transport cambia soltanto la dichiarazione
`peerIngress/SEMANTIC_PROFILE` di southbound. CID, immagine e acceptance
dell'adapter, identità di southbound, lease, tabelle e policy di frame
provengono dalla testa d'origine. Le ricette e i mount D-107 restano
quelli impegnati da quella testa.

Il lease kernel di generazione 3 autentica nel boot il digest esatto della
testa. Il book si ferma prima della firma con
`R3_SEMANTIC_T2_G3_BOOT_REBIND_REQUIRED` finché manca una procedura
governata per associare il boot alla nuova testa.

## Comporre i pin A2

Partire dal profilo A2 installato e dalla finestra scelta dall'owner.

| Modalità | Base | Risultato |
|---|---|---|
| Storica | R3 40 | Attivazione Semantic 41 e ritorno Semantic 42 |
| `--adapter-window` | R3 41 Semantic T2 | Adapter in 42 e ritorno adapter in 43. I book privati D-115 governano issue e upgrade |
| `--quota` | R3 42 con adapter D-115 | D-107 in 43 e ritorno quota in 44 |
| `--origin N` | Testa `N` autenticata, con start, stop e probe già nel profilo | Book Semantic per `N+1` e `N+2` |

Comporre prima l'adapter e poi la quota quando previste. Sul sito
le posizioni 43 e 44 sono riservate a D-107. Attendere la testa quota 44
autenticata prima di assegnare la coppia Semantic successiva. Le modalità
sono invocazioni distinte. `--origin` legge il profilo risultante e
riutilizza gli eventuali pin generici di start, stop e probe già presenti.
Un pin issue o upgrade presente segnala una prenotazione da riconciliare.
Con il profilo storico installato, `--origin 41` è quindi bloccato dai pin
della 42, anche se le posizioni 42 e 43 sono libere in R3. I pin storici
della 42 governano il ritorno Semantic della finestra iniziata sulla 40.
Il profilo adapter rimuove quei ruoli quando l'owner sceglie la finestra
D-115. Da quel profilo `--origin 41` può comporre 42/43 solo se la coppia
è libera e assegnata al rilascio Semantic.

Dopo la review dei sorgenti, produrre la consegna dal commit esatto.
Usare una bozza del profilo installato già aggiornata con la specifica
applicativa `nextSuccessorImage` approvata per questa finestra.
Usare directory nuove e distinte. Pubblicare i quattro wrapper come
`ops/vps/r3-{issue,upgrade}-v<sequenza>.sh` in un commit di artefatti
reviewato. Fissare start e stop a `r3-operate.sh` e probe a
`c-probe.sh` già qualificati per l'installazione.

```bash
python3 -I -B scripts/pin-semantic-t2-a2.py render \
  --source-commit "$source_commit" --origin "$N" \
  --books "$new_books" --delivery "$new_delivery"

python3 -I -B scripts/pin-semantic-t2-a2.py \
  --repo "$repo" --draft "$profile_draft" --artifacts "$artifact_commits" \
  --deploy-commit "$deploy_commit" --origin "$N" --release-books "$book_bindings" \
  --output "$new_private_profile"
```

`artifact_commits` associa i ruoli ai commit Git integrali. I ruoli
generici già presenti possono essere omessi e vengono riutilizzati.
`book_bindings` contiene `site`, `python` e `d042` come binding
`path` e `sha256`, più le directory assolute `delivery` e
`volatileSource`. La prova D-042 e la sorgente volatile devono
corrispondere alla coppia R3 correntemente selezionata. Il pin riporta
i precedenti hash, commit di artefatto e commit di sorgente. L'installer
ricava i percorsi dei ruoli al momento dell'installazione.

### Ripartire dalla base A2 installata

Custodire lo stdout completo dell'apply di `install-ouf-a2.py` in un
file privato. La ricevuta comprende il manifest con il digest approvato
e termina con `OUF_A2_INSTALLED`. Verificare il digest del manifest con
quello approvato e conservare lo SHA-256 dei byte della ricevuta.
Per partire da quella base, sostituire `--draft` nel comando di pin
con questi argomenti ed eseguirlo nel perimetro root della stessa installazione.

```bash
--installed-receipt "$installer_apply_receipt" \
--installed-receipt-sha256 "$installer_apply_receipt_sha256" \
--installed-profile "$installed_a2_profile"
```

Il pin apre il profilo installato su Linux senza seguire link simbolici
e verifica modo e contenuto sullo stesso descrittore. Se il manifest
contiene un HMAC, usa la stessa chiave di impronta dell'installer nel
perimetro root. Con `--installed-receipt`, lo stdout riporta solo
`PROFILE_PREPARED` a esito positivo. Una ricevuta senza esito
positivo o un profilo cambiato richiedono la ricevuta dell'ultimo apply
riuscito. Il profilo prodotto rimane una bozza privata da installare
con il consueto plan/apply. Usare `--draft` per comporre variazioni
intenzionali del profilo, ad esempio un nuovo pin di immagine.

<a id="ritirare-il-ritorno-79-e-ammettere-4445-per-81"></a>

### Ritirare il ritorno precedente

Se l'andata da `N-1` ha raggiunto `OPERATE N`, la versione `N+1` resta
riservata al suo ritorno anche a disco vuoto. Il custode può riassegnarla
solo con una decisione esplicita, dopo la prova D-080 e la review Deploy.
La nuova coppia deve rientrare nella catena R3 fino a 256.

| Decisione | Andata conclusa | Riserva ritirata | Nuova origine | Andata / ritorno | Prove nel profilo |
|---|---|---|---|---|---|
| Deploy #309 | #79 su 43 | 44 | 43 | #81 su 44 / #79 su 45 | `retiredReturn44` |
| D-136 | #81 su 44 | 45 | 44 | #85 su 45 / #81 su 46 | `retiredReturn45` |
| D-140, primo passo | #85 su 45, 000 | 46 verso #81 | 45 | task 80 su 46, 000 / CID #85 di 45 su 47, 000 | `retiredReturn46` e `rowModelReplacement` |
| D-140, andata B | task 80 su 46, 000 | 47 verso #85 | 46 | 47, 111 e mirror / CID di 46 su 48, 000 | `retiredReturn47` e `closedA` |

Per il secondo passo seguire la [procedura dedicata](#d-140).
La riassegnazione della 47 richiede che la posizione sia ancora libera.

Per D-136 provare gli ZIP esatti #81 e #85 sullo stesso PostgreSQL
popolato. Dopo le migrazioni e le scritture di #85, riavviare #81
con V30–V32 conservate e verificare letture, scritture e retry. Fermarsi
se manca la prova o se la testa firmata, il CID e l'archivio divergono.

1. Partire dall'ultimo profilo installato verificato. Conservare tutti i book
   storici, le prove precedenti e `semantic.reviewBatch`. Preparare un file
   privato con i cinque campi seguenti.

   | Campo | Provenienza |
   |---|---|
   | `completedForwardSha256` | Campo `archive` di `state/completed-forward` per l'andata conclusa su `N` |
   | `authorizationSha256` | SHA-256 dei byte di `authorization/N.json` |
   | `signatureSha256` | SHA-256 dei byte di `authorization/N.signature.json` |
   | `inputs`, `metadata` | Due binding `path`, `sha256` per `inputs.json` e `metadata.json` in `semantic-t2-N` nella custodia del sito di `N-1` |

2. Eseguire il render sopra. Fornire i quattro commit di artefatto
   issue/upgrade di `N+1` e `N+2`. Per `N+1` riusare i generici start,
   stop e probe. Verificare anche l’identità dei byte e del commit sorgente
   dei due wrapper salvo i ritiri espliciti di A e B descritti sotto. Per
   `N+2` aggiungere anche i generici. Verificare il manifest della consegna.
3. Allineare `baseAuthorization` a `N`, `baseInputs` e la sonda C allo
   stesso indice, `image` a `nextSuccessorImage.ci.imageId` e
   `predecessorMigrations` all'archivio del predecessore (V29 per #81).
   Comporre un unico delta A2. Aggiungere al comando di pin con
   `--origin "$N"` l'opzione `--retire-return "$retirement_evidence"`.
   Per D-136 il pin conserva le origini 42 e 43 e `retiredReturn44`,
   aggiunge `releases["44"]` e `retiredReturn45`.
4. Verificare nel plan dell'installer `semanticT2Retirement` con origine
   ritirata, emissione conservata, nuova coppia e cinque digest. Il
   `planSha256` vincola entrambi i cambiamenti. L'installer ricontrolla
   sotto lock archivio, risultato della sonda, claim issue, review di firma,
   payload, firma, `issuedAt`, sito e indice. Per il nuovo ritiro esige
   catena continua fino a `N`, nessun puntatore forward/return o relativo
   stage e assenza di payload, firme e directory delle versioni `N+1` e
   `N+2`. Su deriva o occupazione fermarsi e riconciliare i journal.
5. Dopo l'apply il vecchio ritorno è negato. Per la sonda e lo start
   su `N` A2 usa ancora custodia, D-042 e sorgente volatile di `N-1`.
   Solo dopo l'andata firmata e installata su `N+1` il ritorno della
   nuova release usa `N+2`. Una reinstallazione conserva le prove
   storiche senza richiedere che le posizioni già emesse siano libere.

<a id="d-139--andata-46-su-87-e-ritorno-47-su-85"></a>
<a id="d-140"></a>
### D-140 · Immagine in A, attivazione in B

D-140 sostituisce D-139. Seguire la [matrice dei frame](design/SEMANTIC_ROW_MODEL_SWITCHES.md)
e il [drain D-141](design/SEMANTIC_ROW_MODEL_SWITCHES.md#svuotamento-della-discovery-d-141)
in entrambe le direzioni di A e B.
D-146 separa le finestre. Per ogni passo servono artefatto esatto, prove
del passo, review Deploy e approvazioni D-072. Il limite di 120 secondi
e la finestra di D-145 riguardano la sola andata A del 15 dicembre. Verificare testa
`OPERATE`, lease supportato, CID, profilo del supervisor e archivio.
Congelare ingressi, opt-in e produttori, svuotare la coda, verificare la
sonda C e preservare v1. Confermare i passi 0–2, Gateway privato, UDP,
Ingestion, callback, epoch, generation, tenant, IAM, recovery trusted e
chiave CSV comune RO distinta da #317 su tutte le repliche.

**Trasporto.** Conservare #85. Dal run della futura PR task 80 su
`sprint-05/task-80-idempotenza-discovery` ricavare l’oggetto completo
`nextSuccessorImage.ci`. Usare `repository` (`GioNob/ouf-semantic-registry`),
`workflow` (`module-ci.yml`), `pullRequest`, `runId`, `runAttempt`, `artifactId`,
`zipSha256`, `sourceCommit`, `sourceTree`, `imageName` (`ouf-semantic-registry`),
`imageId` e `manifestSchema` (`ouf.semantic-tested-image.v1`). Il numero
della PR è un parametro della consegna. Nessun tag mobile o pin #87.
In `semantic-release-artifact-transport.yml` passare questo JSON come
`row_model_ci` con gli stessi `source_run` e `source_artifact`. L’input
vuoto seleziona il percorso storico. Conservare ricevuta e ZIP, confrontare
commit testato, albero e ID Docker/OCI. A2 riverifica l’archivio interno
prima del caricamento. Usare `flywayMigrations` e l’inventario completo
della 45 fino a V32, nello stesso ordine e con gli stessi checksum, più
`V33__discovery_frame.sql` già applicata dal DBA e vincolata al manifest.
Conservare lo stesso `predecessorMigrations` fino a V33 in entrambi i passi.

**Profilo privato.** Conservare `semantic.reviewBatch`. Impegnare
`rowModel.discoveryDrain` con i [campi obbligatori](design/SEMANTIC_ROW_MODEL_SWITCHES.md#prerequisiti).
Il generatore lo trasferisce in `semantic.discoveryDrain`. Preparare una
custodia distinta per passo. Il sito `ouf.semantic-provider-r3-t2-book-site.v5`
ha i campi v2, `rowModel` e, solo per il secondo passo, `closedA`.
La selezione firmata è `ouf.semantic-provider-r3-semantic-t2.v5`.

* `operation` vale `rowModel`. Indicare in `rowModel.roles` e nel file
  `--release-books` sotto `rowRoles` la stessa coppia di ruoli.
  Per A usare `{"forward":"forward-A","return":"return-A-to-85"}`.
  Per B usare `{"forward":"forward-B","return":"return-B-to-A"}`.
  La selezione espone `direction` e il corrispondente `role`.
  `origin` è la testa firmata, `forward` la posizione successiva e `return`
  quella dopo l’andata, da firmare solo in caso di ritorno.
  `before`, `after`, `present` hanno
  i booleani `enabled`, `remoteEnabled`, `v2Enabled`. Origine 000, destinazione
  000 nel primo passo e 111 nel secondo. `present` riporta le presenze
  originali. Il pin riporta `after` in `semantic.rowModel`.
* `sourceImage` e `targetImage` impegnano gli ID completi, `image` del sito
  coincide con il secondo. `originalCid` e `sourceSha256` sono quelli del peer
  firmato di origine. Calcolare `targetSha256` sulla copia del frame con i soli
  delta ammessi tramite `semantic_configuration(row_projection(frame))`.
  Escludere solo l’alias breve Docker del CID osservato, preservare ogni
  alias funzionale. `allocationSha256` lega la proiezione al profilo allocato
  se i digest differiscono.
* `sourceCiSha256`, `ciSha256` coprono il JSON canonico A2 dei pin CI,
  esclusi `sourceBranch` e `artifactPrefix`. `sourceArchiveSha256` e
  `archiveSha256` coprono `image.tar.gz`. Per B le tre coppie di
  identità immagine, CI e archivio coincidono con la 46 verificata.
* Solo per B aggiungere tre oggetti a `rowModel`. In `programs` fissare
  `sourceCommit` della consegna Deploy e `manifestSha256` dei byte di
  `SHA256SUMS`. Scegliere in `programs.binding` il nome di una variabile nuova
  riservata all’impronta di B. In `ontopia` dichiarare separatamente `enabled: true`,
  `snapshotDirectory` e `manifestSha256`. Custodire il manifesto originale
  in `ontopia-manifest.json`. Escludere `NATIONAL_ONLY` anche nei default.
* In `additions.env` elencare le sole variabili nuove come mappa di stringhe.
  In `additions.mounts` elencare in ordine i bind con `source` assoluta host,
  `target` assoluta nel contenitore, `readOnly: true` e `sha256` uguale a
  `material_frame(..., pending=set())["contents"][target]` del lato B.
  Dopo i digest dei bind e prima del digest complessivo, inserire in
  `additions.env[programs.binding]` il valore di `program_stamp(rowModel, originalCid)`
  del modulo `semantic_t2_install_books.py`. Il pin copia `ontopia` e `additions`
  in `semantic`. Usare soltanto percorsi
  per i segreti. [Regole di proiezione](design/SEMANTIC_ROW_MODEL_SWITCHES.md#delta-di-configurazione).
  Qualificare sul sito snapshot, indice, catalogo, release, identità, callback,
  fonti CSV e chiave. Conservare separatamente i materiali di A.

**Qualifiche.** `qualificationSha256` vincola `qualification.json`.
Ripetere le due immagini, i sei digest di configurazione, CI e archivio
e `discoveryDrain`, più `ontopia`, `programs` e `additions` per B. Aggiungere i digest SHA-256 esadecimali minuscoli
dei rapporti revisionati. Le verifiche di struttura e integrità non
sostituiscono la valutazione degli owner.

| Campo | Evidenza richiesta |
|---|---|
| `defaultsSha256` | Assenze, default immagine, batch, file Spring, argomenti, mount e configurazione effettiva |
| `startupSha256` | Avvio e riavvio, nessuna callback senza catalogo locale valido, v1 conservato |
| `returnV33Sha256` | D-080 del passo su DB popolato dopo scritture, CID originale riavviato, letture, scritture, outbox, revoche e checkpoint |
| `batchOnRetriesSha256` | Batch attivo in entrambe le fasi, retry riusciti per richieste nate prima e durante l’andata. Conservare separatamente il caso batch spento |
| `idempotencySha256` | Impronta indipendente dai provider, compatibilità storica #85, conflitti reali e casi ambigui |
| `drainSha256` | Svuotamento con due prove sulla stessa generazione, isolamento dei controlli e ripresa solo a configurazione stabile |
| `urgentReturnSha256` | Fallimento, prova dello stop, decisione HUMAN, riconciliazione e ritorno sicuro, inclusa la prova 47 verso #85 per A |
| `prerequisitesSha256` | Binding, quiescenza, review e finestra di ritorno |
| `mirrorMaterialsSha256` | Solo B, qualificazione dei materiali e corrispondenza del manifest allo snapshot e alla release |

**Canali di configurazione ereditati.** In `prepare` il book verifica il CID
e l’impronta del frame di origine, inclusi ENV e mount. Sono ammessi solo
`SPRING_CONFIG_IMPORT=configtree:/<directory>/` e
`JDK_JAVA_OPTIONS=@/<file>` già presenti con la stessa grafia e lo stesso
valore. Ciascun canale può essere assente. B può dichiarare un argfile
nuovo in `additions.env` se il canale JDK era assente. Anche questo file
deve superare gli stessi controlli. Prima di leggere gli argfile, verificare
che nessuna credenziale del profilo risultante coincida con un argfile o
ricada nel configtree. Considerare anche i percorsi host condivisi fra bind.
I default dell’immagine candidata
non possono dichiararli, neppure con lo stesso valore.

Il book e A2 risolvono ogni percorso nel bind in sola lettura registrato
nel frame. In caso di `SEMANTIC_ROW_MODEL_DRIFT`, verificare il percorso
assoluto, l’assenza di link o mount sovrapposti e i soli nomi delle proprietà
secondo la [regola ENV](design/SEMANTIC_ROW_MODEL_SWITCHES.md#canali-di-configurazione).
Non copiare credenziali, contenuti del configtree o argomenti Java nei log.
A2 ripete il controllo prima del drain, della CREATE e del rilascio del gate,
anche in ripresa. L’impronta del frame vincola i percorsi, mentre i file
sull’host possono cambiare. Mantenerli stabili durante il passaggio.

**Andata A e possibile ritorno a #85.** Dopo review generare i wrapper dalla stessa sorgente
revisionata, pubblicarli LF in consegna separata. Usare `--origin 45` e
`--retire-return` con le cinque prove della 45. Conservare `releases["44"]`,
riusare start/stop/probe 46, aggiungere quelli per 47. Verificare
`retiredReturn46` e `rowModelReplacement` in `releases["45"]` con entrambe
le terne di pin sostituite, i manifest e la famiglia `t2-release-45`.
L’installer ricontrolla anche alla reinstallazione. Il ritorno verso #81 è
ritirato all’apply. La 46 cambia solo immagine. Un ritorno 47 riavvia
il CID #85 della 45 e termina la procedura.

**Andata B e possibile ritorno ad A.** Procedere solo con la 46 firmata,
`completed-forward` di A, sonda C superata, readiness UP, ingress VERIFIED,
worker on, claim di emissione e review di firma coerenti. Verificare che
non ci siano run attivi. Fermarsi se 47 o 48 sono occupate. Una 47 di
ritorno a #85 conclude il percorso.

Usare `--installed-receipt` con il profilo installato, `--origin 46` e
`--retire-return` con le cinque prove della **46**. `closedA` lega percorso
e SHA-256 del `closed-forward` originale. `baseAuthorization`, `baseInputs`
e `originalCid` provengono direttamente dall’andata A verificata.
D-146 ammette una consegna propria di B. Eseguire il render dalla sua
sorgente per entrambe le posizioni. Il pin conserva in `retiredPins` i
due wrapper di ritorno di A tramite commit artefatto, sorgente e digest.
L’installer riproduce A dai suoi pin storici e B dai suoi `programs`.
Controllare `retiredReturn47`, `retiredPins`, `rowRoles`, famiglia
`t2-release-46` e disponibilità di 47/48. Ottenere la decisione esplicita
sul ritiro del ritorno a #85 prima della finestra B. L’apply effettua il
ritiro. L’andata B firma la 47 con il profilo completo. Per il ritorno
firmare la 48 e riavviare il CID della 46 con ENV e mount originali.
Il ritorno verifica i materiali di A anche se quelli aggiunti in B sono
assenti o corrotti. Conservare le prove firmate e la qualifica di B.

**Esecuzione e arresto.** Seguire la [procedura §4](PROCEDURE_RILASCIO.md)
e D-072. Attendere `SEMANTIC_T2_ORIGIN_PREPARED` prima dello stop.
A2 controlla i byte canonici di `origin.json` al plan e di nuovo in apply
prima dello stop di ciascuna origine. La ricevuta vincola sito, autorizzazione di
origine e modello. Solo per B, `prepare` verifica il proprio `SHA256SUMS`
contro `programs.manifestSha256`, controlla i file della consegna e registra
l’impronta in `preparedManifestSha256`. Una ricevuta B priva del campo non
è valida. Il formato di A resta invariato.
Ogni ripresa in entrambe le direzioni richiede `queue=empty`.
Per la 46 chiudere gli ingressi e far smaltire a #85 il lavoro prima del
drain. A2 [conferma la quiete](design/SEMANTIC_ROW_MODEL_SWITCHES.md#conferma-della-quiete-in-a2)
sotto lock. Nessun poller #88 accanto a #85. Con #88 uscente, incluso il
ritorno 47, lasciare il suo poller operativo fino alla prima prova.
Conservare `drained-<ruolo>.json` nella custodia per issue e upgrade.
Anche dopo la firma A2 confronta OID e storia Flyway con la prova V33
approvata. Ripete il controllo e legge la coda entro la finestra di
rilascio prima di registrare il tentativo di USR1.

Coordinatore per dispatch e plan `release=next`, revisore A2
per apply sul digest, DBA per storia e checksum V33. Nessun SQL pendente.
Approvare separatamente `migrate` anche a zero se richiesto. Autorità per
sign sul digest di issue. Dopo upgrade, start e USR1 verificare testa,
profilo, CID, lease, alias, readiness, `C_PROBE_PASSED` e archivio.
Provare binding locali, callback controllate, dinieghi, revoche, outbox,
checkpoint su altra replica, origine, CSRF, v1 e isolamento dei CID trattenuti.

Su `DRAIN_FAILED` o generazione diversa conservare la ricevuta e seguire il
[ritorno urgente](design/SEMANTIC_ROW_MODEL_SWITCHES.md#ritorno-urgente-a-85).
Su deriva tenere chiusi gli ingressi, bloccare nuove callback e conservare
pratiche legate, checkpoint, outbox e revoche. Prima della firma usare il
recupero A2 sulla testa di origine. Su esito incerto riconciliare claim, ricevute e
journal. Se B ha già firmato la 47 e mancano sia `upgrade.claim` sia
`upgrade.receipt`, usare `direction=return`. Conservare l’indice congelato,
la selezione, il profilo, la ricevuta di emissione e le prove del drain.
A2 riconcilia la 47 con queste prove anche se manca il manifesto OntoPiA
o se i suoi byte sono corrotti. La ripresa dell’andata richiede ancora
il manifesto integro. Dopo l’installazione usare `direction=return` con
nuove approvazioni per la 47 da A o la 48 da B. Il book verifica la ricevuta e ricompone
l'andata. Riavviare il CID custodito di origine con la sua ENV originale, incluse
le assenze. Rileggere `completed-forward` ripristinato sulla testa di ritorno. Nessun replay
o downgrade SQL. Ingresso pubblico e grant restano separati.

Per D-082 collegare continuità e v1 a `PET-semantic-168`, dipendenze locali
mancanti a `PET-semantic-287`, arresto e ritorno a `PET-semantic-327`.
Trasmettere al coordinatore data, revisione ed evidenza CI quando disponibili.
Restano da qualificare DB, job, PublicationSet e readiness sul banco.

### Abilitare il lotto di revisione Semantic

Nel profilo A2 da installare, impostare `semantic.reviewBatch.enabled`
al booleano desiderato.

```json
{
  "semantic": {
    "reviewBatch": {
      "enabled": true
    }
  },
  "r3RenewalWaitSeconds": 15,
  "r3ObservationSeconds": 180
}
```

Il preflight segnala `SEMANTIC_REVIEW_BATCH_NOT_CONFIGURED` se manca il
parametro. Nei rilasci ordinari il lotto è allora spento. In D-140 resta invariato. Controllare `reviewBatch`
nel piano e `OUF_SEM_REVIEW_BATCH_ENABLED` in `request.Env` prima
dell'apply. L'impronta R3 della configurazione Semantic comprende
`Config.Env` e la verifica al gate confronta l'ambiente risultante con
il CREATE approvato. Il ritorno usa il CID e l'ambiente originali.

## Preparare la finestra

1. Verificare la testa firmata, il wrapper installato e l'archivio della
   generazione applicativa. Confermare la coppia disponibile con gli owner
   adapter e quota, l'immagine ammessa dal profilo `nextSuccessorImage`,
   la compatibilità Flyway e il tempo di ritorno.
2. Preparare il sito privato in custodia root con schema
   `ouf.semantic-provider-r3-t2-book-site.v2` oppure v5 per D-140.
   `baseInputs` lega l'indice dell'origine e `baseAuthorization` i
   byte della sua autorizzazione. `originalCid` è il CID integrale del
   Semantic in esercizio. `image` è l'ID immagine ammesso. Completano
   il profilo `authorityProfile`, `wrapper`, `docker` con il socket,
   `systemctl` e `custody`. La directory `custody` è privata,
   dedicata alla coppia e disponibile per entrambe le direzioni.
3. Verificare la consegna root e `SHA256SUMS` e installare il profilo A2
   con i binding della coppia. Aggiornare `roleCids`, `roleTables` e il
   profilo installativo della sonda C per la coppia in esercizio su `N`.
   L'origine più alta tra le coppie configurate identifica la coppia per
   `nextSuccessorImage` all'installazione. Il plan A2 verifica il sito
   della coppia selezionata dalla testa corrente prima dello stop.
4. Se la testa è avanzata fuori da A2, completare l'adozione descritta sotto.
5. Mentre Semantic originale è ancora in esercizio, preparare l'origine
   con la consegna fissata. Attendere `SEMANTIC_T2_ORIGIN_PREPARED` prima
   di fermare la coppia.

```bash
"$reviewed_python" -I -B "$new_delivery/scripts/semantic-t2-r3-book.py" \
  --site "$site" --site-sha256 "$site_sha256" "$N" prepare plan
```

## Adottare una testa esterna in A2

Se `completed-forward` è già sulla testa `N`, il cutover usa il percorso
ordinario. Per una testa avanzata fuori da A2, custodire in un file JSON
privato root il campo `steps`. Il suo valore è un array ordinato con un
oggetto per ciascun passaggio dopo `completed-forward`, fino a `N`
incluso. Ogni oggetto contiene in `inputs` il binding `path` e `sha256`
all'indice di composizione. L'andata D-107 contiene anche il binding
`quotaB1` al risultato B1 della ricetta quota. L'ultimo `inputs` coincide
con `baseInputs` nel sito del book. Per adottare 42 dopo l'andata Semantic
41 serve l'indice adapter 42. Per adottare 44 dalla stessa 41 servono gli
indici adapter 42, quota 43 e ritorno quota 44.

Con Semantic ancora in esercizio e le due posizioni disponibili, eseguire
come amministratore root sul sito. Rivedere `origin`, `headSha256`, il
profilo e il digest firmato di ciascun passo restituito da `plan`.
Riportare il `planSha256` approvato nell'apply.

```bash
/usr/local/sbin/ouf-a2 adopt plan "$adoption_inputs"
/usr/local/sbin/ouf-a2 adopt apply "$adoption_inputs" "$approved_adoption_sha256"
```

Il book verifica l'intera catena, la chiusura di ogni pubblicazione e la
ricomposizione di ciascun passo con i controlli D-115 o D-107. Per D-115
riusa il controllo del runtime condiviso e verifica le firme distaccate
dell'acceptance candidata e dell'acceptance precedente indicata da B1.
Per ciascuna firma valuta il mandato alla data `issuedAt` contenuta
nell'acceptance firmata. Come per la catena R3, la revoca permanente della
chiave invalida la verifica anche se registrata dopo l'emissione.
Il peer in esercizio deve corrispondere al profilo firmato di `N` e al CID
custodito da A2. L'apply ripete le letture prima di scrivere `EXTERNAL_HEAD_ADOPTED`
nello stato privato A2. Il digest lega l'archivio applicativo, il profilo
A2 installato, la catena, il peer, gli indici e la coppia disponibile.
Il puntatore `completed-forward` conserva la provenienza applicativa
e le evidenze Flyway. La ricevuta autorizza la partenza da `N` e
fornisce l'indice di quella testa alla sonda C. Se cambia la catena o il
profilo A2, serve un nuovo plan/apply sulla situazione verificata.

Se i puntatori forward appartengono a un tentativo con una ricevuta
`stop-no-effect` verificabile, il plan di adozione mostra
`noEffectDispatch` con il run e il digest della prova. Approvare il
nuovo digest di adozione che include tale prova. Una transazione con
effetti o con esito incerto resta bloccata.

## Ordine con il cutover applicativo A2

Seguire l'ordine del [cutover del 7 dicembre](OUF_SEMANTIC_T2_ACTIVATION_20261207.md).
Con la ricevuta di adozione quando richiesta e l'origine preparata,
avviare `semantic-a2-cutover.yml` con `release=next`.
Verificare la coda e approvare il piano applicativo. L'apply
ferma R3 su `N`, custodisce Semantic originale e avvia il candidato
al gate. Si eseguono i passi DBA previsti dal piano. L'immagine può
essere allestita con il container fermo. Il book issue richiede
l'osservazione della generazione avviata al gate.

Dopo l'approvazione del job `sign`, A2 esegue `issue` e `upgrade` su
`N+1` con i rispettivi digest. A2 avvia R3, apre il gate Semantic con
USR1 e completa la sonda C per la stessa generazione. Verificare il
digest della testa, i due CID R3, il CID Semantic, le epoche, il lease e
l'esito della sonda prima della prova applicativa.

Per il ritorno dopo l'andata, avviare lo stesso workflow con
`release=next` e `direction=return`. L'apply ferma la coppia R3,
custodisce il candidato Semantic fermo e avvia al gate il CID originario
con il nome previsto. Dopo l'approvazione di `sign`, A2 usa i book
`N+2` e ripete start, USR1 e sonda C. Prima della firma dell'andata
usare il recupero del cutover sulla testa `N`. Se firma, installazione
o switch restano parziali, custodire i claim e riconciliare i journal
prima di un altro dispatch.

### Ripartire dopo uno stop senza effetti

Il preflight della sonda C e il ripiano dello stop dopo una collisione
attendono `LEASE_READY` entro `r3RenewalWaitSeconds`. Il profilo A2
accetta da 1 a 60 secondi interi, con default 15. Ogni osservazione
nativa ha una propria scadenza, impostata da `r3ObservationSeconds`
tra 30 e 600 secondi interi, con default 180. Dopo un'osservazione
riuscita, A2 rilegge il lease anche a finestra di rinnovo scaduta.
Accetta il risultato se il lease è `LEASE_READY` e autorizzato e se
il risultato soddisfa i controlli previsti. Un nuovo tentativo richiede
tempo residuo nella finestra di rinnovo.

Un motivo transitorio come `G3_JOURNAL_DENIED` consente di riprovare
entro la finestra anche se G3 ha già ripubblicato lo stesso documento
`LEASE_READY`. Alla scadenza della finestra emerge l'ultima diagnosi
nativa di rinnovo, se presente. Allo scadere di un'osservazione, o
della finestra in assenza di una diagnosi di rinnovo, A2 restituisce
`HELD` con `R3_ORIGIN_NOT_OPERATING` per la sonda C e `RENEWAL_TIMEOUT`
per il ripiano dello stop. Una diagnosi estranea al rinnovo, come
`C_SEMANTIC_CONFIGURATION_DRIFT`, emerge subito.

Quando A2 registra `stop-no-effect`, conservare il journal e avviare
un nuovo dispatch con un nuovo plan e una nuova approvazione A2.
L'esecutore verifica claim, digest, ricevute del book e assenza di
effetti del cutover prima di sostituire i puntatori del run fallito.
In Semantic T2 la coppia `load-image.claim` e `load-image.receipt`
attesta l'ammissione dell'immagine nel plan. A2 la verifica contro
l'immagine di quel piano prima di ammettere un nuovo dispatch. Una
coppia mancante o divergente richiede riconciliazione.
Il tentativo precedente e le sue approvazioni restano nel journal.
Un risultato privo di prova o una richiesta Docker non nulla richiedono
la riconciliazione prevista dalla procedura A2. Se il coordinatore usa
un kit con una claim propria, il suo rilascio dipende dall'integrazione
del kit con la ricevuta A2.

### Chiusura del ritorno

Dopo la verifica di `N+2`, A2 pubblica in `completed-forward` il riferimento
all'archivio privato del ritorno. L'archivio conserva la testa firmata,
la generazione applicativa ripristinata e l'inventario delle migrazioni
dell'immagine ripristinata. `release=next` usa questa base per la coppia
successiva. Un'eventuale adozione successiva si ancora al payload firmato
del ritorno e al peer ripristinato.

