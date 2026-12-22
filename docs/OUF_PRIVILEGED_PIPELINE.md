# Cutover A2 del Semantic

Il workflow manuale governa il cutover A2 27→28 e i rilasci Semantic successivi con `release=next`. Ogni transazione identifica il proprio predecessore tramite CID. Il plan effettivo identifica l’installazione. La riuscita dell’andata richiede una ricevuta della firma, l’upgrade, lo start R3, un ingresso `VERIFIED`, Java PID 1, readiness HTTP 200 con `status=UP`, sonda C e worker abilitato nel frame verificato. L’owner riferisce A2 completato nel run 44882047892 e la testa 29 raggiunta nel run 44909669060.

## Migrazione online del database Semantic

Il 21 novembre l’operatore ha osservato la testa R3 29 con Flyway disabilitato, storia a V12 e immagine fino a V16. Per il recupero usare il solo dispatch manuale `Semantic database migration`. Il plan legge il profilo della testa R3 e il JAR del processo Semantic vivo, verifica nomi e SHA-256 con il manifest dello ZIP fissato nel profilo e confronta la storia PostgreSQL in sola lettura. Prima di approvare, leggere **Da approvare: apply** in **Annotations** in cima alla pagina del run. Il riepilogo identifica testa, digest approvabile, file pendenti e CRC32 Flyway. Per il caso osservato sono attese V13–V16.

L’unica approvazione è sul job `apply` dell’environment `ouf-vps-privileged`. Ogni script prende un lock sulla tabella di storia, ricontrolla OID e prefisso, esegue SQL e inserisce la riga Flyway nella stessa transazione. Il timeout del lock è 5 secondi e quello dello statement 60 secondi. Un errore conserva le versioni già committate. Dopo un’interruzione, un nuovo dispatch legge la storia e presenta il residuo per una nuova approvazione. L’apply ricostruisce la ricevuta di uno script già committato dal claim e dalla riga esatta. La verifica conclusiva richiede l’intera storia, HTTP 200 con stato `UP` e la stessa generazione di PID 1 sulla stessa testa.

**Domande aperte per il profilo privato.** Claude deve inserire la sezione facoltativa `semanticDatabase` con i seguenti valori prima dell’installazione dell’esecutore aggiornato.

| Campo | Valore da inserire |
|---|---|
| `postgresCid` | CID completo a 64 cifre esadecimali del PostgreSQL identificato da `queue.container`, lo stesso di `modules.<modulo>.migration.flyway.postgresCid` |
| `socket` | Directory del socket Unix PostgreSQL **dentro il container**, da confermare con `queue.socket` e il binding del modulo |
| `user` | `ouf_semantic` |
| `database` | `ouf_semantic` |
| `schema` | `ouf_sem` |

Conservare nell’inbox lo ZIP originale del profilo che identifica l’immagine viva (`nextSuccessorImage` per la 29). I valori d’ambiente restano nel perimetro privato dell’esecutore.

## Rilascio Semantic dalla testa 28

Per il task-09 selezionare `release=next`, `direction=forward`. La forma precedente del mandato rimane il default `a2`. Il plan controlla la catena 1…28, la ricevuta terminale del forward A2, il CID corrente, il profilo installato nel supervisore e il frame della linea C con worker acceso. La sonda preflight usa gli input dell’emissione 28 dal run che l’ha completata.

Aggiungere al profilo privato `nextSuccessorImage` con gli stessi campi di `successorImage`. Servono i pin del PR Semantic task-09, workflow, commit e tree provati, run e tentativo CI, ID artefatto, SHA-256 dello ZIP originale, image ID, nome immagine, schema manifest, inbox e campo Flyway. `predecessorMigrations` deve riprodurre l’inventario completo dell’immagine A2 ammessa. Il trasporto pubblico di esempio fissa ancora il PR 49. Chi prepara lo ZIP per il task-09 deve usare le coordinate revisionate del nuovo publisher. L’esecutore verifica di nuovo CI, ZIP, manifest, immagine e inventario prima del fermo.

Il dispatch non chiede `confirm_no_return`. Per `release=next` l’esecutore verifica tutti e cinque i runbook del ritorno prima del fermo e della firma: se manca un binding o un digest non coincide, il forward si ferma. Il profilo storico a 13 binding rimane valido per A2, non abilita questo forward. Apply conserva la linea C in `<retainedName>-v28`; il CID storico A2 resta in `retainedName`. La review Flyway del delta (V14 per il task-09) precede sign e USR1.

**Profilo privato.** Per ogni chiave in tabella inserire `artifactCommit`, `sourceCommit` e `sha256`. `artifactCommit` è lo SHA Git completo del commit revisionato che contiene il rispettivo file: Claude lo completa dopo il commit di 10b. Non usare `HEAD`, un branch o lo SHA del sorgente come sostituto. Per tutte le righe `sourceCommit` è il `C=` del runbook: `c58515e8d4567742fc9dad988b4871966ce49563`. Gli SHA-256 si riferiscono ai blob Git LF, non al checkout CRLF. L’installatore verifica i blob dal clone locale e aggiunge `path` al profilo installato.

| Chiave in `runbooks` | File in `ops/vps/` | `sha256` |
|---|---|---|
| `issue-30` | `r3-issue-v30.sh` | `8f6da4c76baf0fcdd9ec7ca356076f087512b68434c47c790f40ea4e74d04564` |
| `upgrade-30` | `r3-upgrade-v30.sh` | `e465df555805ca0b5edeac8bc6885bf41b7c767a176b7c74a2b533969276e53b` |
| `start-30` | `r3-operate.sh` | `5c1da7b2c8d1c37cc2a83e612faf38b70645e09b67830860355c62d5a99326f6` |
| `stop-30` | `r3-operate.sh` | `5c1da7b2c8d1c37cc2a83e612faf38b70645e09b67830860355c62d5a99326f6` |
| `probe-30` | `c-probe.sh` | `5287ef8a820ef8c1216c29e65ed7ff0a8612d729473db1d757bd4fd06570ca70` |

**Ritorno.** Selezionare `release=next`, `direction=return` in un nuovo dispatch. Prima della firma di 29 si torna al CID della linea C sulla testa 28 senza firmare. Dopo la firma di 29 si conserva il Semantic nuovo fermo, si ricollega lo stesso CID della linea C e si firma la 30 per il suo profilo. Se la 29 è firmata ma non installata, l’upgrade 29 viene prima riconciliato con il piano e gli input dell’emittente. La 30 richiede upgrade, start, ingresso verificato, USR1, readiness e sonda sugli input della **30**, con worker acceso. Questo è un ritorno applicativo, non un downgrade del database: compatibilità della linea C con V14 e qualifica nativa restano da verificare. Non cancellare claim né rigiocare comandi ambigui: riprendere con un nuovo dispatch di ritorno e nuove review.

L’esecutore richiede tutte le coppie payload/firma dalla 1 alla testa e una testa coperta dal profilo installato. L’installatore richiede ruoli contigui dalla 27 per start, stop e probe e dalla 28 per issue e upgrade, fino alla versione massima del profilo. Verifica i blob e i pin per ciascun ruolo. L’autorità R3 ammette fino a 256 emissioni. La composizione continua a usare l’overlay e gli input di rinnovo v27. Operate e sonda C leggono la testa autenticata.

**Journal e interruzioni.** Il forward concluso salva i due puntatori in `<run>/closed-forward` e pubblica `completed-forward`. La rimozione dei puntatori attivi termina con `forward-stage`. Un nuovo dispatch completa una chiusura interrotta, anche per un successo A2 prodotto dalla 17u. L’archivio conserva la provenienza per proof e ritorno. La transazione nuova pubblica i propri puntatori all’apply. Se il ritorno si interrompe durante il ricollegamento, il plan identifica i CID e le reti residue e l’apply completa i collegamenti mancanti. Prima della CREATE, una ricevuta di stop e il frame del CID identificano il distacco da completare. Un claim CREATE con esito privo di CID resta HELD. Al gate la ripresa riusa il CID registrato e richiede le review del nuovo run. Dopo la firma, un nuovo forward confronta il payload 29, lo stage approvato, la generazione e i claim. Per upgrade, start e sonda recupera anche un `result.json` dell’owner con stato e digest attesi. In presenza di un claim USR1 serve Java nella stessa generazione. La ripresa verifica readiness, ingresso e sonda senza un altro segnale. Effetti ambigui privi di riscontro restano HELD.

## Rilascio Semantic dalla testa 29

Per il forward 29→30 del task-16 usare `release=next`, `direction=forward`. Nel profilo privato fissare in `nextSuccessorImage` le coordinate CI e lo ZIP dell’immagine corretta. Impostare `predecessorMigrations` all’inventario completo dell’immagine rilasciata sulla 29. Il plan verifica il journal del forward concluso sulla 29, il relativo CID, il profilo del supervisore e l’immagine del container in esecuzione. La sonda preflight usa gli input del run che ha emesso la 29.

Aggiungere queste cinque voci ai 18 binding fino alla 30. Per ogni voce impostare `sourceCommit` a `c58515e8d4567742fc9dad988b4871966ce49563` e `artifactCommit` allo SHA Git completo del commit revisionato che contiene il file. Per i due nuovi wrapper l’`artifactCommit` sarà disponibile dopo il commit del task-17. I digest si riferiscono ai blob LF.

| Chiave in `runbooks` | File in `ops/vps/` | `sha256` |
|---|---|---|
| `issue-31` | `r3-issue-v31.sh` | `424bb1588dd7e543264f17d8599273ee17e05f9191f46e11ab3cf799199e9ccc` |
| `upgrade-31` | `r3-upgrade-v31.sh` | `2ea6239a2b80bd1f32813c171b83305a8e63595620f1db57e52517c60c7c3532` |
| `start-31` | `r3-operate.sh` | `5c1da7b2c8d1c37cc2a83e612faf38b70645e09b67830860355c62d5a99326f6` |
| `stop-31` | `r3-operate.sh` | `5c1da7b2c8d1c37cc2a83e612faf38b70645e09b67830860355c62d5a99326f6` |
| `probe-31` | `c-probe.sh` | `5287ef8a820ef8c1216c29e65ed7ff0a8612d729473db1d757bd4fd06570ca70` |

Il forward verifica i cinque binding della 31 al plan, prima del fermo e prima della firma. Conserva il CID della 29 in `<retainedName>-v29`. Per il ritorno usare `release=next`, `direction=return`. Prima della firma della 30 si ripristina il predecessore sulla 29. Dopo la firma si riconcilia l’eventuale upgrade 30 pendente, si ricollega lo stesso CID e si emette la 31 per il suo profilo. Upgrade, start e sonda qualificano la 31 con il worker acceso. Le migrazioni del database restano applicate.

### Domande aperte

Una coppia stabile `issue`/`upgrade` potrebbe ricevere dal piano approvato la sequenza richiesta, il digest della testa autenticata e il manifest dei sorgenti fissati. Al plan e all’apply l’emittente verificherebbe `sequenza = testa + 1` e il digest del predecessore. La sequenza determinerebbe i percorsi di stato e di output. L’upgrade consumerebbe gli input e la ricevuta della stessa emissione. Resta da decidere come esprimere nel profilo l’intervallo autorizzato per ciascun manifest. Questa proposta riguarda un task successivo.

## Mandato e approvazione

Claude configura `ouf-vps-privileged` con il reviewer umano, il ref di distribuzione protetto e le restrizioni di deployment. Il profilo di root fissa repository, commit, ref, ID dell’environment e ID dei reviewer individuali ammessi. La concorrenza di Actions serializza i dispatch. Un secondo lock, locale all’installazione, serializza le chiamate all’esecutore.

1. Avviare `Semantic A2 cutover` sul ref approvato. Scegliere `forward` o `return` e la decisione sulla coda. Il job `intent` calcola l’impronta del mandato senza accedere all’host privilegiato. Confrontare l’impronta del riepilogo con quella nel nome del job `plan`. Il plan parte automaticamente sul runner VPS dopo il dispatch. Per autorizzare `apply`, `migrate`, `sign` e `proof`, scegliere **Review deployments → Approve and deploy** sull’environment protetto (D-074, 20 novembre 2026). Il commento è facoltativo.
2. In **Annotations**, in cima alla pagina del run, leggere **Da approvare** per la fase in attesa. Se compare «… vedi il riepilogo del job», aprire **Cosa approvi** nel job precedente per leggere l’elenco completo. Confrontare commit, verso, impronta e inventario con la decisione operativa. Il registro privato contiene tenant e requestId. Nel riepilogo pubblico ogni coppia è rappresentata da SHA-256 del JSON canonico ASCII `[tenant,requestId]`, accompagnata da stato, tentativi, generazione del claim e scadenze. Il JSON usa separatori compatti, chiavi ordinate e nessuna terminazione di riga. Con `empty` il plan esige coda vuota. Con `inventory` l’apply autorizza tutte le righe esatte del plan. Se una riga va trattenuta, lasciare in attesa la review. Una coda cambiata o un claim in corso impediscono il rilascio. Approvare il job `apply` con l’impronta pubblicata da `plan`.
3. Il job `apply` conserva il vecchio CID, verifica il successore avviato al cancello e prepara l’emissione. Il nome del job `sign` contiene il **planSha256 effettivo dell’emittente**. Questa review autorizza la firma e le operazioni successive vincolate al payload, al profilo e alla generazione registrata. Nel ritorno su testa 27 compare invece il digest della preparazione al rilascio del vecchio CID. In quel caso il percorso salta l’emissione.
4. Il job `sign` pubblica la ricevuta del cutover. Per predisporre la verifica della linea B nello stesso run, scegliere `worker_proof=true` al dispatch forward. Dopo la disponibilità della discovery autorizzata, inviare dal chatbot la richiesta MCP concordata, verificare l’idempotenza e leggere status e candidates. La review separata di `proof` riporta l’impronta della ricevuta di cutover. Il job legge il riscontro persistito da PostgreSQL e salva una propria ricevuta. Un timeout della prova lascia valido il cutover completato. Con il valore predefinito il workflow termina a `sign`.

Il token temporaneo viaggia su stdin. Root interroga direttamente l’API HTTPS GitHub all’origine fissa. Verifica il run in corso, il primo tentativo, l’evento, il file workflow, repository di origine, branch protetto e HEAD. Anche per il plan verifica nome, ID e regola dei reviewer dell’environment, con almeno un utente ammesso dal profilo. Per le sole fasi soggette ad approvazione legge le review da `actions/runs/{id}/approvals`. Conta le review con stato `approved` per ID e nome dell’environment, espresse da utenti umani presenti sia tra i reviewer dell’environment sia in `reviewerIds` del profilo. Ignora il testo del commento. Il job usa permessi in lettura su contents, actions e deployments. Un token senza visibilità sufficiente produce un diniego. Il token vive solo nel processo.

Per una run `queued` o `in_progress`, root consulta anche `actions/runs/{id}/attempts/1/jobs`. Il job deve risultare `in_progress`, avere il nome `<fase> <digest>` del mandato ed essere assegnato al runner GitHub indicato nel profilo. Una run `completed` viene rifiutata prima di accedere al journal.

Sotto il lock dell’entrypoint, il plan riserva una nuova directory di run e inizializza a zero il contatore. Il digest del mandato lega richiesta, ID dell’environment e campo `approval` con valore `none`. Per ogni fase protetta l’esecutore legge le approvazioni già consumate in `/opt/ouf-a2/state/<run>/approvals`. La fase protetta deve essere nuova e il conteggio delle review qualificanti deve superare di uno il numero di fasi registrate. Prima di eseguire la fase, l’esecutore aggiunge il nome al journal con pubblicazione atomica e sincronizza file e directory con `fsync`. L’impronta restituita lega mandato, environment, indice progressivo dell’approvazione e insieme ordinato degli ID dei reviewer qualificanti. La fase resta consumata anche se l’esecuzione si interrompe o il controllo del digest precedente fallisce. Ogni nuovo dispatch ha un contatore indipendente. Se la directory di un run esiste già e manca il journal delle approvazioni, l’esecutore rifiuta di inizializzare il contatore per quel run.

### Effetti dei quattro plan (D-074, punto 2)

Tutti e quattro i workflow partono solo con `workflow_dispatch`. Il plan usa il runner VPS e conserva nel journal privato l’impronta del mandato e il piano da confrontare all’apply.

| Plan | Letture e preparazione |
|---|---|
| Onboarding | Verifica lo ZIP e la provenienza, osserva container, PID 1 e readiness. Calcola la richiesta di creazione del successore. L’importazione dell’immagine e il fermo iniziano in `apply`. |
| MCP | Esegue le stesse verifiche e legge storia Flyway e schema PostgreSQL. Il ritorno da `READY` passa dal job protetto `rollback`. |
| UDP e Ingestion | Il plan fissa il database del modulo e la storia Flyway. Dopo la CREATE, il job apply presenta il delta del JAR per la review di migrate. |
| Gateway | Verifica il bundle, legge le risorse APISIX con GET e calcola creazioni, aggiornamenti e risorse invariate. Le scritture APISIX appartengono ai job protetti `apply` e `return`. |
| Semantic A2 | Osserva coda, generazione e ingresso. Invoca i runbook in modalità `plan`, che prepara fotografie e stato privato. Se il profilo forward prevede un’immagine successore, ne verifica i byte e la carica nello store Docker. Questi effetti additivi lasciano invariate la configurazione viva e i container in esercizio. Anche nel verso di ritorno il fermo e il ricollegamento richiedono `apply`. |

## Primo avvio di un host senza predecessori

Il custode esegue il bootstrap dal clone root. Il profilo `initial` è esplicito.
Il selettore omesso equivale a `--profile-kind complete`, anche quando mancano campi
obbligatori. Il comando storico `bootstrap` resta riservato al percorso completo.

1. Partire dal risultato in memoria di `tools.site_profile.generate.build` con
   profilo, distinta approvata e fatti C4 verificati per tutti gli host.
   `tools.privileged_executor.bootstrap.initial_profile(batch, host_id)` estrae
   `ouf.a2-initial.v1` per il singolo host. Richiede `ABSENT` esplicito per le
   istanze locali e nessun rilascio o riavvio precedente. Il piano preliminare
   resta inapplicabile. Il custode salva i byte restituiti da `canonical` sul
   profilo estratto in un file privato root 0600. Nessuna proiezione IAM o di
   modulo entra nella policy. Ripetere per ciascun host, anche con IAM esistente.
2. Verificare che il nome locale del kernel coincida con `dnsName` e che
   `paths.rootClone` sia il clone root fissato a `deployCommit`. Preparare
   l'account Unix non root indicato da `runnerAccount`, le directory
   `paths.runner` e `paths.inbox` di quell'account e `paths.journal` di root,
   tutte 0700, disgiunte e con antenati in custodia root. Il seed identifica
   l'host tramite `seedRef`. Il piano non registra il runner e non legge dati
   dall'inbox. Nel journal legge soltanto lo storico riservato al bootstrap
   iniziale (`a2-initial-*`). Riservare il journal a un solo host e installazione.
3. Eseguire il solo piano nel contesto privato del custode.

```sh
/usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$A2_PROFILE" --profile-kind initial
```

Il JSON canonico elenca identità, impronte, capacità e per ogni file azione,
stato iniziale, SHA-256 e modo attesi. Include anche `root` con percorso,
azione, stato iniziale (assente oppure UID e modo) e destinazione root 0700,
`attempt` progressivo e, dalla seconda applicazione, `previousReceiptSha256`.
Calcolare `planSha256` su tutti i campi escluso il digest stesso.

Conservare il piano in privato. Dopo aver verificato la review protetta
del job fuori dal runner, il custode del seed deposita in `paths.journal`
il file `a2-review-<planSha256>.json` di proprietà root, regolare 0600,
senza link, in formato canonico C4. Il documento ha esattamente questi campi.

| Campi | Contenuto |
|---|---|
| `contract`, `decision` | `ouf.a2-initial-review.v1`, `APPROVED` |
| `hostId`, `deployCommit`, `planSha256` | Valori esatti del piano sottoposto a review |
| `reviewRef` | Riferimento privato alla review protetta, stessa sintassi di `seedRef` |
| `runId`, `runAttempt`, `jobId` | Interi positivi del job operativo approvato |

Il custode garantisce la provenienza del documento mediante il canale
fidato del seed. L'installer verifica localmente custodia, formato, decisione
e corrispondenza sotto lock. Non interroga il servizio di review. In assenza
di evidenza fermarsi al piano. Nessun comando di installazione è delegato via sudoers.

```sh
/usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$A2_PROFILE" --profile-kind initial --plan-sha256 "$APPROVED_PLAN_SHA256"
```

Il lock esclusivo non bloccante protegge il secondo calcolo, la verifica
della review, la pubblicazione e le scritture nel journal.
Il manifesto contiene solo lock, profilo, eseguibile autonomo ricavato dal blob
Git di `bootstrap.py` e regola sudoers senza argomenti. L'installer verifica
sudoers con `visudo`, pubblica la regola per ultima e rilegge file, modi,
clone e precondizioni prima di rilasciare il lock.

Prima di installare, l'installer salva piano originale, review e inizio UTC
in `a2-initial-<tentativo>.intent.json` nel journal. Il progressivo parte da
`00000001`. Prima dello stdout salva l'esito in `a2-initial-<tentativo>.result.json`
con hash dell'intento, digest approvato, fine UTC e durata. Entrambi i file
sono creati in esclusiva 0600, sincronizzati insieme alla directory e riletti.

Dopo la rilettura conforme e il salvataggio dell'esito, ancora sotto lock,
l'installer crea nella radice privata A2 un file separato per ogni successo,
`a2-initial-<tentativo>.closed.json`. Contiene solo `attempt` e `receiptSha256`,
SHA-256 dei byte canonici dell'esito. Applica la stessa custodia root 0600,
creazione esclusiva, sincronizzazione e rilettura prima dello stdout.
Se si perde lo stdout, verificare anche questa chiusura prima di usare l'esito.

Il piano e il ricalcolo sotto lock esigono corrispondenza esatta fra le
chiusure e la sequenza completa delle coppie nel journal, compresa l'ultima.
Verificano inizio e fine UTC RFC 3339, ordine temporale e durata non negativa.
Se la fine precede l'inizio, l'installer registra `UNCERTAIN` senza chiusura.
Ogni ripetizione richiede una rilettura conforme, un nuovo piano con azioni
`unchanged` e una review sul suo digest.

In caso di errore dopo l'intento, anche con rollback, l'installer tenta
di registrare `UNCERTAIN`. Se manca l'esito o una chiusura, il journal è
arretrato o le impronte divergono, fermarsi. Conservare i parziali e
riconciliare con il custode stato effettivo, piano originale, journal e
chiusure prima di una ripresa con nuova review. Non ricostruire le chiusure
dal journal, neppure per uno storico precedente privo di queste prove.
Il minimo non esegue riparazioni o riprese automatiche.

L'unica richiesta via stdin è un oggetto JSON UTF-8 di massimo 8192 byte
con i tre campi `operation` uguale a `bootstrap-check`, `hostId` e `runnerName`.
L'eseguibile rilegge sotto lock il profilo fissato e verifica account sudo,
UID, host, clone e directory. Restituisce solo operazione, esito di verifica e
impronta delle precondizioni. Il nome dichiarato non attesta un job Actions.
La verifica esterna del job e del runner effettivo resta al passo 08.
Non sono disponibili adozione, firme, cutover, moduli, comandi liberi o scritture.

**Fatti per 09 e C6.** Conservare separatamente il piano `PLANNED` e
l'evidenza nativa di rilettura `VERIFIED` (esito `UNCHANGED` alla ripetizione),
legati da `planSha256`. Entrambi
riportano installazione, revisione, host, riferimenti A2 e seed, passo,
operazione, fase, runner atteso, commit, impronte di profilo, distinta, fatti
per host, configurazione e precondizioni. L'owner del seed conserva anche
la prova esterna del job e della review per tentativo. L'owner di 09
deve riconciliare queste prove con lo stato riletto e ottenere una nuova
review prima di promuovere capacità. Nessun CID, stato `READY` o ricevuta
aggregata viene dedotto dal bootstrap. Vedere il [registro D-065](CONFIGURATION_REGISTER.md#bootstrap-a2-iniziale).

## Promozione di A2 per operazione

Dopo 06, il custode può aggiungere **una coppia di operazione e destinazione**
per piano. La destinazione è un ID logico C1. Il runner conserva lo stesso
comando sudoers senza argomenti. La promozione lascia intatti eseguibile,
profilo, lock, delega, inbox e cronologia del seed. Le nuove verifiche in
lettura rispondono solo con operazione, stato `VERIFIED` e digest approvato.

| Capacità 09 | Host esecutore e `targetId` | Evidenza richiesta a ogni uso |
|---|---|---|
| `host-inventory` | A2 dell'host indicato | Inventario locale di 06 riletto, clone, account, directory e ultima ricevuta chiusa. Nessun CID richiesto. |
| `database-check` | A2 del modulo consumatore abilitato, ID dell'istanza | Da `databaseId` al database e al suo endpoint. Prova di lettura dell'A2 dell'host DB, anche remoto. |
| `gateway-check` | A2 del modulo consumatore abilitato, ID dell'istanza | Da `endpointIds.gateway` al listener di un Gateway abilitato. Prova del suo A2, anche quando MCP è su un altro host. |

### Documenti privati di 09

Usare `paths.journal` di 06 e file regolari root 0600 senza link. Per i
nuovi JSON usare byte canonici C4 e chiavi esatte. `H(x)` indica SHA-256
esadecimale minuscolo dei byte canonici. La sorgente `a2-site.json` è il
profilo normalizzato da `tools.site_profile.projections.normalize` nel lotto
verificato da 03. Il digest deve coincidere con `profileSha256` già installato.
Il profilo contiene soltanto riferimenti alle credenziali.

Il gruppo di identità di un host comprende `installationId`, `revision`,
`deployCommit`, `profileSha256`, `manifestSha256`, `hostId`, `a2Ref`,
`runnerName` e `runnerRepository`. Risolvere gli ultimi quattro dal profilo
per l'host responsabile. A ogni ammissione, dopo aver letto le prove, A2
campiona una sola volta l'ora UTC. Lo stesso istante deve rientrare sia
nell'intervallo del mandato sia in quello del fatto, se richiesto. Per
entrambi gli intervalli RFC 3339 l'inizio è incluso e la fine esclusa.
Il tempo corrente resta fuori dal calcolo del digest.

* Il custode verifica alla fonte provenienza, job, firma quando prevista,
  ricevuta nativa, journal e rilettura corrente. Conserva i byte originali
  senza segreti in `a2-proof-<receiptSha256>`. Non ricodificare la ricevuta.
  Deposita `a2-fact-<H(soggetto)>.json` dove il soggetto contiene `kind`
  (`database` o `gateway`), `resourceId` (ID database o endpoint Gateway)
  e `hostId` del produttore. Il documento contiene questi campi, l'identità
  del produttore, `contract` uguale a `ouf.a2-observation.v1`, `status`
  uguale a `READY`, `cid`, `frameSha256`, `receiptSha256`, `observedAt`,
  `validUntil`, `runId`, `runAttempt` e `jobId`. I tre ID del job sono
  interi positivi.
* Per le sole riletture di 09 il formato ammesso del produttore A2 è un
  oggetto JSON UTF-8 con sei campi esatti. `contract` vale
  `ouf.a2-readback.v1`, `operation` vale `database-check` o `gateway-check`
  secondo l'operazione richiesta e `native` è il soggetto risolto dal
  profilo. `status` deve essere `READY`, `cid` e `frameSha256` devono
  coincidere con il fatto. A2 calcola il digest sui byte originali e
  verifica il contenuto della stessa lettura. Rifiuta anche chiavi
  duplicate, campi mancanti e ricevute di altri formati, pure se il
  mandato vincola il fatto. Il formato è provato con produttori sintetici.
  Per integrare altri owner occorre verificare i rispettivi contratti
  nativi. La verifica di provenienza e delle firme alla fonte resta al
  custode. Il controllo locale non contatta il servizio remoto.
* Per l'ambito formato da `operation` e `targetId`, il custode pubblica
  `a2-mandate-<H(ambito)>.json`. Contiene l'ambito, l'identità locale,
  `contract` uguale a `ouf.a2-capability-mandate.v1`, `decision` uguale
  a `APPROVED`, `phase` uguale a `proof`, `validFrom`, `validUntil`,
  `seedReceiptSha256` dell'ultimo risultato chiuso di 06 e `factsSha256`
  del fatto autorizzato. Per l'inventario locale l'ultimo campo coincide
  con il digest della ricevuta di 06.
* Aggiornare le proiezioni correnti con la stessa esclusione dei dispatch,
  conservando le versioni precedenti in custodia. Ritirare subito la prova
  o il mandato quando manca un prerequisito. Il diniego opera dalla revoca
  locale o dalla scadenza. La freschezza fra due osservazioni dipende
  dal canale fidato del custode. Una ricevuta aggregata non concede accesso.

### Piano, approvazione e uso

Sul clone root fissato, `A2_PROFILE` identifica esattamente il `profile.json`
installato da 06. Usare il percorso protetto dell'installer per il piano.

```sh
/usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$A2_PROFILE" --profile-kind promotion --operation "$OPERATION" --target-id "$TARGET_ID"
```

Per un piano `PLANNED`, verificare `beforeSha256`, `previousReceiptSha256`
e il singolo oggetto `add`. La review protetta sul nuovo `planSha256` segue
lo schema e la collocazione di 06 con `contract` uguale a
`ouf.a2-promotion-review.v1`. Serve un riferimento di review distinto e
una nuova terna di run, tentativo e job. Il custode verifica anche la
selezione del runner effettivo di 08. Il digest da solo non basta.

```sh
/usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$A2_PROFILE" --profile-kind promotion --operation "$OPERATION" --target-id "$TARGET_ID" --plan-sha256 "$APPROVED_PLAN_SHA256"
```

Piano e applicazione acquisiscono il lock esclusivo di installazione e
quello locale. A2 ricalcola il delta dalla catena installata e verifica
sotto lock le prove di 06, inclusi i documenti originali di review.
Un altro promotore deve ripianificare se la base cambia. La ripetizione
identica restituisce `UNCHANGED` dopo la verifica, senza scritture.

Ogni nuovo tentativo crea in esclusiva `a2-promotion-<n>.intent.json` nel
journal, poi `a2-capabilities-<n>.json` nella radice A2 e infine
`a2-promotion-<n>.result.json` nel journal. Il progressivo parte da
`00000001`. Il manifesto contiene la sequenza cumulativa e vincola il digest
del risultato. Ogni file viene sincronizzato e riletto. Solo la catena intera
è utilizzabile. Qualsiasi parziale blocca tutte le capacità aggiunte.
Conservare le prove e riconciliare in isolamento prima della ripresa.
Non rigenerare un elemento mancante o ripetere una pubblicazione incerta.

Per l'uso, inviare su stdin i tre campi di 06 più `targetId` e
`planSha256` della promozione. L'entrypoint risolve il codice dal blob Git
fissato di `promotion.py` e verifica nuovamente host, account Unix, catena,
review, mandato e fatti della coppia. Vale soltanto l'ultima autorizzazione
di ciascuna coppia. Il nome dichiarato non prova da solo un job Actions.
Nessun parametro di shell, percorso di prova o token è ammesso.

### Registrazioni successive e manifesto completo

`RESERVED` in `promotion.py` descrive i passi futuri. Resta separato dalle
operazioni eseguibili. Ogni owner deve integrare il proprio validatore,
la selezione dell'host, le fasi protette e la rilettura nativa prima
dell'ammissione. Nessuna promozione di 09 abilita mutazioni dei servizi.

| Passo | Host, documenti e prerequisiti per l'owner |
|---|---|
| 10–11 | Inventario locale per creare reti e volumi, reti osservate per la PKI dell'host del certificato. Review distinta per la firma. |
| 12–13 | Reti e PKI sul proprietario dell'endpoint DB o S3. Solo dopo la creazione i consumatori richiedono le prove DB o S3. |
| 14–15 | Creazione IAM solo con `keycloak-ouf` e DB pronto. Con `existing-iam` sola verifica. Ingresso sul Gateway con PKI, DB e IAM verificati. |
| 22–24 | Profilo d'installazione e CI sull'host dell'istanza, senza predecessore inventato. Migrazione separata con nuova review su istanza trattenuta e DB osservato dal suo A2. Formato editore MCP distinto. |
| 25–27 | PKI e Gateway per l'autorità. Firma separata. Il primo R3 richiede opzione attiva, Semantic e autorità, senza CID del futuro R3. T2 e verticale richiedono opzioni esplicite e prove dei servizi coinvolti. |

Quando tutti i dati del profilo completo sono disponibili, eseguire il
`plan` completo descritto sotto. L'installer applica i controlli nativi di
runbook, moduli, binding e manifesto. Il piano non trasferisce permessi.
Sopra un seed o una catena di promozioni, `apply` e `bootstrap` completi
sono bloccati, come il dispatch della pipeline completa. Restano disponibili
le installazioni complete indipendenti e gli aggiornamenti di quelle esistenti.

### Evidenza per D-082

* **A2, CI**. La suite `test_privileged_executor_install.py` include
  `test_a2_promotion.py` tramite `load_tests`. Il workflow
  `privileged-executor-native.yml` raccoglie `test_privileged_executor*.py`.
  Per isolare 09 usare `python -B -m unittest discover -s tests -p "test_a2_promotion.py"`.
  Le prove A2 includono lo scambio di ricevute tra DB e Gateway, la
  verifica dei singoli campi e la scadenza durante la lettura al dispatch.
  Conservare separatamente il risultato del run CI sulla revisione approvata.
* **PET-gateway-012, esercizio**. Solo la deriva del Gateway è pertinente.
  `Promotion.test_gateway_drift_and_missing_proof_block_use` simula il
  cambio di CID e la perdita della ricevuta. L'esercizio resta aperto fino
  alla prova sul banco con release, data e ricevuta di diniego. Nessuna
  chiusura PET dalla simulazione.

Vedere il [registro D-065](CONFIGURATION_REGISTER.md#promozione-a2-per-operazione).

## Reti e volumi per host

Il passo 10 prepara un host prima dei servizi. Il custode usa il ramo
`promotion` dell'installer isolato con profilo 06 già installato. Il solo
slot `site-networks` usa il blob del commit fissato e i due lock di 09.
Il dispatch sudo del runner e il manifesto completo restano invariati.
La promozione `host-inventory` dello stesso host deve essere valida e
rileggibile. Il mandato di inventario da solo non autorizza creazioni.

### Piano e applicazione

Nel journal privato di 09 conservare anche `a2-site-ci.json`, la distinta
C4 del lotto 03 con impronta `manifestSha256`. Il mandato nel file
`a2-mandate-<H(scope)>.json` ha lo scope composto da `operation` uguale a
`site-networks` e `targetId` uguale all'ID locale. Deve contenere esattamente
lo scope, il gruppo di identità 09, `contract` uguale a
`ouf.a2-capability-mandate.v1`, `decision` uguale a `APPROVED`, `phase`
uguale ad `apply`, `seedReceiptSha256`, `inventoryPlanSha256` dell'ultima
promozione locale di inventario, `validFrom`, `validUntil` e `dockerSocket`
assoluto, canonico e in custodia root. Conservare output e documenti
nel contesto privato. Il piano contiene percorsi e coordinate di rete.

Per i flussi verso altri host includere nel mandato anche `dnsObservers`.
Per ogni rete sorgente dei consumatori locali indicare un osservatore
dedicato già in esecuzione con `cid` completo, `ipv4` libera nella subnet
e `connect` booleano. Il custode prepara gli osservatori senza override DNS,
uno per rete, senza altre reti oltre all'eventuale bridge predefinito.
Con `connect: false` l'osservatore deve essere già collegato. Solo con
`connect: true` il piano può includere l'azione `observer`, che collega quel
CID all'ID verificato della rete locale sull'IPv4 indicata. Il collegamento
rimane disponibile per le riletture. A2 non crea, esegue comandi dentro
o rimuove container. Servono `nsenter`, `ip` e `dig` sull'host.

```sh
/usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$A2_PROFILE" --profile-kind promotion --operation site-networks --target-id "$HOST_ID"
```

Verificare il delta `before.pending` contro `target`. Il custode verifica
il job protetto e deposita `a2-review-<planSha256>.json` nel formato
della review 09 con contratto `ouf.site-networks-review.v1`, riferimento e
terna del job nuovi. Il piano e le sonde non creano risorse. Applicare
solo il digest confermato dal job.

```sh
/usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$A2_PROFILE" --profile-kind promotion --operation site-networks --target-id "$HOST_ID" --plan-sha256 "$APPROVED_PLAN_SHA256"
```

* Il profilo v1 descrive un solo dominio di routing. Il nome della rete
  è la chiave C2. A2 sceglie la prima IPv4 utilizzabile libera da
  allocazioni e listener e deriva il nome del bridge dall'impronta di
  installazione, host, owner e rete. Verifica Engine locale API 1.44,
  IPAM, interfacce, rotte, listener TCP, pubblicazioni configurate e
  assegnazioni effettive anche dinamiche. Incrocia CID, identità degli
  endpoint, nomi, indirizzi e prefissi. Confronta alias e nomi DNS fra
  le viste che li espongono. IPv6 resta in attesa di
  `22:IPV6_FRAME`. Docker assegna le MAC.
* Ogni volume C2 è una directory sotto una radice autorizzata. Il volume
  Docker locale con nome `volumeId` usa un bind della stessa directory.
  Per il frame si usa il percorso host. Gli antenati sopra la radice
  devono esistere. Dalla radice inclusa A2 crea solo gli antenati
  necessari mancanti, root 0700, e la foglia con UID, GID e modo C2.
  Verifica i componenti senza seguire link, confronta dispositivo e inode,
  applica i permessi solo su directory appena create e conserva i dati.
  I percorsi di policy devono coincidere con la forma assoluta risolta.
  Per le collisioni si risolvono anche le sorgenti estranee di bind e
  volumi, inclusi link, risalite e barre iniziali multiple. A2 confronta
  dispositivo e inode di `Mounts.Source`, `Options.device` e `Mountpoint`
  con le directory gestite, anche se un bind espone un percorso diverso.
* La rete di destinazione dichiara il flusso. Solo il mittente locale
  risolve il DNS e prova TCP verso indirizzo e porta ammessi. Predisporre
  destinazioni di prova raggiungibili prima di eseguire il piano.
  Il passo non cambia DNS, firewall, reti estranee o IAM. Gli alias
  rimangono nella rete Docker. Prima di ogni creazione il piano confronta
  per rete i nomi e gli alias dei moduli, dei container presenti e
  dell'osservatore anche se ancora scollegato. Esclude le collisioni con
  il DNS remoto anche nella forma `alias.rete`.
  L'host verifica DNS e rotta. Finché manca la rete o il collegamento
  autorizzato il flusso resta `PREFLIGHT`. A2 interroga il resolver Docker
  per A e AAAA dal namespace di rete dell'osservatore. Verificato l'unico
  indirizzo ammesso, usa lo stesso descrittore di namespace per aprire
  la connessione TCP sull'interfaccia e sull'IPv4 della rete sorgente.
  Per `READY` e `UNCHANGED` tutte le reti sorgenti devono superare la
  sonda e la verifica della coppia di interfacce. Nessun dato applicativo.
  La verifica dei certificati e TLS spetta al passo 11.

### Rilettura e ripresa

Nel journal `site-networks-<tentativo>.intent.json` conserva piano,
review e avvio. Ogni `.effect-<indice>.json` precede un solo effetto.
Il record `.returned-<indice>.json` fissa l'identità restituita dalla CREATE
prima dei controlli, anche per risposte incomplete o con avvisi. Un avviso
interrompe l'applicazione dopo la rilettura. La ricevuta `UNCERTAIN`
conserva in `lastEffect` l'identità restituita e quella osservata, se
disponibile, senza il testo diagnostico di Engine.
I progressivi hanno almeno otto cifre, a partire da uno per il tentativo
e da zero per l'effetto. La rilettura deve mostrare esattamente l'aggiunta
prevista. La ricevuta privata C6 `.result.json` lega l'intento a risorse,
flussi e sonde. Solo con `READY` usare `networks` come inventario per
`frame_spec.validate_networks` con `target.bindings` dell'istanza. Prima
del CREATE del modulo rileggere le occupazioni. `UNCHANGED` rinvia alla
ricevuta verificata senza scrivere. Il risultato riguarda solo l'host.

Ogni ricevuta, anche `UNCERTAIN`, richiede un sigillo separato in
`<ROOT>-site-networks-<tentativo>.closed.json`, accanto alla directory
privata di A2 sotto il lock del padre. Il formato di 06 vincola
`attempt` e `receiptSha256`. Assenza, alterazione o sigillo orfano
bloccano la catena. Preservare anche i file parziali.

Se l'intento resta aperto o la ricevuta indica `UNCERTAIN`, sospendere i
dipendenti, preservare i parziali e confrontare journal, Engine e filesystem.
Per riconciliare aggiungere a entrambi i comandi
`--resume-plan-sha256 "$ORIGINAL_PLAN_SHA256"`. Il piano di ripresa lega
l'intento precedente, la ricevuta se presente e le sole creazioni residue.
Serve una nuova review del nuovo digest. Se un effetto iniziato manca,
l'identità diverge o la catena è incompleta, isolare e conservare i dati.
Nessuna riparazione automatica o rimozione.

Se `lastEffect.returned` e `lastEffect.observed` divergono, il solo
digest originale non abilita la ripresa. Dopo il riscontro indipendente
del custode, per accettare esattamente l'identità riletta depositare
nel journal privato `a2-reconcile-<intentSha256>.json` in C4, root 0600.
I soli campi sono `contract` uguale a `ouf.site-networks-reconciliation.v1`,
`decision` uguale ad `ACCEPT_OBSERVED`, `hostId`, `planSha256` del tentativo
incerto, `receiptSha256` della ricevuta ed `effect` con `intentSha256`,
`action`, `returned` e `observed` esatti. Se il processo si è interrotto
prima della ricevuta usare `receiptSha256` nullo e il record della risposta
con l'identità riletta. La nuova review vincola anche questa decisione.
In assenza di decisione mantenere l'isolamento.

**D-082**. Per PET-gateway-012, livello esercizio, il caso
`Governed.test_gateway_network_drift_under_lock` della suite
`python -B -m unittest discover -s tests -p "test_site_networks.py"`
simula la deriva di interfaccia dell'host Gateway e verifica il diniego
prima dell'intento. La prova sul banco resta aperta. Non si introduce
un PET autonomo di provisioning. Vedere il
[registro D-065](CONFIGURATION_REGISTER.md#reti-e-volumi-per-host).

## Installazione e aggiornamento in sito

Il pacchetto di consegna comprende un clone dedicato di root con gli oggetti Git delle revisioni approvate e un JSON privato del profilo in modalità 0600. Servono Linux con pidfd, Python di sistema 3.11+, Docker CLI, psql nel container PostgreSQL, nsenter, Git, sudo/visudo e i prerequisiti dei runbook fissati. La directory del clone e i suoi antenati devono essere protetti dalle scritture del runner. Prima dell’aggiornamento portare il checkout e il campo `commit` del profilo alla revisione approvata. Se il nome del runner nelle impostazioni GitHub Actions differisce dall’account Unix `runner`, impostare `runnerName` nel profilo. L’installatore verifica il proprio blob Git e legge i file da consegnare dai commit fissati.

```sh
sudo /usr/bin/python3 -I -B scripts/install-ouf-a2.py plan "$A2_PROFILE"
sudo /usr/bin/python3 -I -B scripts/install-ouf-a2.py apply "$A2_PROFILE" --plan-sha256 '<planSha256>'
```

Eseguire i comandi dalla radice del clone. Per il primo aggiornamento da un esecutore precedente, attendere la fine dei job privilegiati e tenere sospesi i nuovi dispatch durante l’apply. Leggere per ogni file l’azione e i campi `before` e `after` con SHA-256 e modo Unix. Il valore `null` indica un file assente. Sostituire `<planSha256>` nel secondo comando con il digest del plan appena esaminato. In caso di `INSTALL_PLAN_DRIFT`, rileggere il plan e verificare la differenza. Anche il comando storico `bootstrap` richiede `--plan-sha256` senza prompt.

L’apply ricalcola il plan sotto lock e valida la regola sudoers candidata con `visudo` prima della prima sostituzione. Pubblica ogni file da un temporaneo sincronizzato nella sua directory e sostituisce sudoers per ultima. In caso di errore durante la pubblicazione ripristina i file già modificati. Il primo aggiornamento registra i percorsi consegnati in `/opt/ouf-a2/managed-files.json`. I successivi plan dichiarano `delete` per i percorsi registrati e poi ritirati da `lib` o `books`. Lo stato delle run, i contatori, `gateway-head` e i journal dei moduli restano nella loro sede.

La regola installata è `<runner> ALL=(root) NOPASSWD: NOSETENV: /usr/local/sbin/ouf-a2 ""`. Le virgolette vuote limitano sudo all’invocazione senza argomenti. Il workflow esegue solo questo comando privilegiato. Il protocollo su stdin distingue il cutover nei due versi, la sua prova facoltativa e il rilascio tipizzato di Onboarding. Operazioni Engine, verbi R3, SQL e destinazioni di scrittura sono definiti nell’esecutore. I nomi dell’installazione provengono dal profilo o dalla fotografia verificata.

### Campi del profilo privato

| Campi | Origine e vincolo |
|---|---|
| `runner`, `repository`, `repositoryId`, `branch`, `commit`, `environment`, `environmentId`, `reviewerIds` | Account locale della consegna, slug e identificativi GitHub verificati dall’owner, ref autorizzato, SHA Git completo e reviewer individuali. |
| `runnerName` | Nome registrato in GitHub Actions. In sua assenza l’esecutore usa il valore di `runner`. |
| `installRoot`, `leaseJournal`, `socket`, `roleCids`, `roleTables` | Root dell’installazione R3, journal coordinatore, percorso del socket Unix, i due CID e i due nomi tabella del provider. Il plan li confronta con il supervisore e l’osservazione R3. |
| `originalProfile` | Dichiarazione Semantic autenticata della v27. Include role, containerName, image, configurationSha256, network, networkId, bridge, ipv4, destination, port, protocol e direction. |
| `successorImage` | Facoltativo. Contiene i pin CI, l’inbox assoluta dello ZIP, il nome del campo del manifest con l’intero inventario Flyway e l’inventario del predecessore fissato da `originalProfile.image`. Omettere la sezione per il cutover con la sola abilitazione del worker. |
| `retainedName`, `failedName`, `readinessPort` | Due nomi liberi e distinti dal nome di servizio, porta HTTP di readiness del Semantic sulla rete del profilo. |
| `runbooks` | Mappa per `stop-N`, `start-N`, `probe-N` con N uguale a 27, 28 e 29, più `issue-N` e `upgrade-N` per 28 e 29. Ogni valore contiene `artifactCommit` del runbook, `sourceCommit` interno e `sha256` del blob LF. Per avere anche il ritorno con un solo bootstrap, consegnare entrambi i versi. |
| `probe` | I quattro binding privati `C_R3_INPUTS`, `C_R3_INPUTS_SHA256`, `C_INSTALLATION_PROFILE`, `C_INSTALLATION_PROFILE_SHA256` usati da c-probe. |
| `queue` | Nome o CID del container PostgreSQL in `container`, directory del socket Unix interno in `socket`, `role`, `database` e mappa IAM privata `subjectTenants`. Predisporre nel container l’accesso locale senza password per il ruolo di lettura con visibilità completa della coda. |
| `queue.proof`, `queue.proofWaitSeconds` | Facoltativi in coppia. Per la prova chatbot fissare la finestra in secondi e un oggetto con `subject`, `keyHash`, `fingerprint`, `provider` e `uri`. Il soggetto deve avere un tenant registrato. |
| `modules.onboarding` | Profilo completo del rilascio con artefatto, socket, journal e sonda. Il bootstrap crea il journal privato nella directory padre in custodia root. Il trasporto pubblica nell’inbox indicata nel profilo. |

Compilare i segnaposto e gli ID numerici nel documento privato. L’esempio copre entrambi i versi A2, i tredici binding dei runbook e Onboarding. [Profilo per l’handoff](privileged-executor.example.json)

La V12 registra il soggetto del richiedente. La corrispondenza soggetto→tenant deve provenire dall’owner IAM dell’installazione. Un soggetto pendente sconosciuto impedisce di dichiarare completo l’inventario. Il lettore richiede visibilità senza filtro RLS e seleziona solo metadati delle richieste pendenti o in esecuzione. Il riscontro del candidato restituisce solo l’identificativo del job.

## Consegna dei runbook per Claude

Usare il generatore dell’handoff `sprint-01/tools/gen_r3_runbooks.py` e la distinta `r3_union.txt` riconciliata con i blob della revisione sorgente. Il generatore prende come argomenti il percorso della distinta e il commit della consegna. Per la 28 selezionare `LATEST=28`, codice e composizione della 27, stesso input di rinnovo della 27 (SHA-256 `a829c0ba2a5fca451d9065bbf108b4e0bdd4bb8550f46f5f73a09931461a34d5`). Conservare l’operate della 27 per lo stop e fissare issue-28, upgrade-28, operate e sonda ai rispettivi blob. Preparare nello stesso modo la distinta separata della 29 per il ritorno. I runbook condivisi come `r3-operate.sh` sono selezionati dal commit del blob per quella versione.

Il preparatore eseguito dal runbook usa `--v24-inputs` e `--v24-inputs-sha256`. L’indice contiene esattamente `DATA_INPUTS_V24` e `SOURCE_INPUTS_V24` verificati. Il modo `profile` combina installationProfile, identityProviderPeer, semanticPeer e southbound/historicalTemplate, esamina il Semantic e ripete l’osservazione d’epoca. Il modo `inputs` riceve `--profile`, `--profile-sha256`, `--source-sha256` di semantic_identity_v25.py, `--lease-renewal` e `--lease-renewal-sha256`. Il risultato include `files.semanticProfile`, il rinnovo vincolato e la sorgente di identità. Ogni hash riguarda i byte canonici del preparatore.

La CREATE è fissata prima del fermo. Nel profilo senza `successorImage`, l’immagine, il cancello, i bind, la configurazione host, le reti con IP espliciti e gli alias derivano dalla baseline. Cambia la sola variabile `OUF_DISCOVERY_WORKER_ENABLED`. Docker assegna CID, endpoint e MAC. Appena noto il CID, il verificatore deriva dal frame approvato l’hostname automatico e l’alias breve di API 1.44, poi confronta l’intero hash R3. L’emissione richiede la stessa impronta in `compositionInputHashes.semanticProfile`, sequenza successiva e predecessore atteso. L’emittente rilegge il mandato, usa la chiave Ed25519 nella custodia esistente e verifica la testa pubblicata. L’upgrade ricompone gli stessi input. La 29 ripete la procedura sul vecchio CID riavviato, con il profilo originario.

### Immagine Semantic del task-24c e V13

Per la PR Semantic 49, configurare la variabile di environment `MODULE_RELEASE_INBOX` con la directory assoluta di `successorImage.inbox`, già esistente e scrivibile dal runner. Avviare **Transport Semantic release image** sul branch predefinito protetto. Il run sorgente è `44796175289`. In `source_artifact` inserire l’ID numerico dell’artefatto `semantic-registry-governed-image-44796175289`. Dopo la verifica del manifest, dei byte immagine e della relazione fra testa revisionata, merge provato e albero fissato, il trasporto deposita lo ZIP originale come `<zipSha256>.zip`. La ricevuta è l’artefatto `semantic-transport-<run di trasporto>-1`. [Workflow manuale](../.github/workflows/semantic-release-artifact-transport.yml) · [Pin del publisher](../config/module-release/semantic-successor.example.json)

Per il plan A2 compilare `successorImage.ci` con i pin del publisher e i valori verificati di run, tentativo, ID artefatto e digest ZIP della ricevuta. Scegliere l’`imageId` approvato per lo store di destinazione tra i `verifiedImageIds`. Il prefisso dell’artefatto appartiene al profilo di trasporto. Impostare `migrationsField` a `flywayMigrations`. Per `predecessorMigrations` usare l’inventario verificato dell’immagine v27, nello stesso formato `{name, sha256}` del publisher. Una migrazione storica rimossa o modificata blocca il plan.

Al plan il lettore GitHub deve poter leggere i metadati pubblici del repository del modulo. L’esecutore confronta workflow, PR, testa, run e tentativo con i pin privati, verifica appartenenza, nome e digest GitHub dell’artefatto, quindi verifica ZIP, manifest, parentela e albero testato con i lettori del rilascio moduli. Dopo la verifica registra il claim di import e carica nel Docker locale i byte verificati. Rilegge tag, label e image ID dello store. La ricevuta privata del plan lega provenienza, inventario completo e aggiunte alla richiesta di CREATE. Il riepilogo per la review di apply mostra image ID, digest ZIP e digest dell’inventario.

La CREATE usa l’image ID approvato. Nel rilascio con immagine, il plan dichiara la modalità ricavata dal frame del candidato. Con `spring-flyway` il job `migrate` revisiona le aggiunte del manifest e Spring migra all’avvio. Con `SPRING_FLYWAY_ENABLED=false` la modalità è `governed-sql`. Apply calcola le pendenti dal JAR del candidato al cancello e dall’intera storia del database, comprese le migrazioni di rilasci precedenti ancora da applicare. Il job protetto `migrate` usa lo stesso esecutore SQL del recupero online e verifica il predecessore fermo. Prima della firma, `sign` richiede la ricevuta di completamento, la storia completa e la generazione approvata al cancello. Una ripresa prima della firma richiede una review del nuovo stage.

Il ritorno v29 ricollega lo stesso CID conservato e usa l’image ID e il riferimento Docker originali. **V13 resta applicata al database.** L’immagine precedente ignora le aggiunte introdotte da V13. La verifica applicativa di questa compatibilità sulle immagini effettive appartiene al task-24c. La prova nativa A2 con due immagini distinte verifica l’identità e il rilascio al cancello in entrambe le direzioni. [Suite Engine](../tests/test_privileged_executor_native.py)

## Quiescenza, rilascio e ritorno

Il plan verifica Java PID 1 e la readiness corrente, risolve il riferimento immagine e prepara la sonda C sul CID originale. La prova MCP usa l’identità concordata per il chatbot. I wrapper R3 esistenti scrivono fotografie e stato privato di preparazione già in modo `plan`. L’esecutore riserva uno HOME di root per run e conserva il `planSha256` originale per l’apply. Il solo retry automatico dello stop richiede il diniego strutturato pre-effetto `R3_PLAN_DIGEST_CHANGED`, zero richieste Docker e un successivo rinnovo osservato. Sono ammessi tre tentativi complessivi. La nuova directory di evidenza e il relativo digest possono cambiare. Tutto il resto del sottopiano, inclusa l’osservazione, deve coincidere.

L’apply rilegge la coda prima del fermo. Lo stop verifica ruoli e tabelle, supervisore in attesa e lease chiuso. Il vecchio CID viene scollegato e rinominato. Ogni effetto ha un claim privato sincronizzato su disco prima dell’invocazione. La preparazione termina con shell PID 1, handler pronto ed epoca uguale in due osservazioni. PostgreSQL vieta il lock `SHARE` in una transazione read-only. Root esegue la proiezione SQL della PR 48 con `docker exec -i` e `psql -X -w` sul socket locale del container. Prima del segnale confronta due snapshot indipendenti in `REPEATABLE READ READ ONLY` con l’intero inventario approvato. Il secondo controllo avviene sotto il lock del coordinatore, entro la scadenza verificata per SIGUSR1. Una differenza osservata o un job in esecuzione impediscono il segnale. Le letture rilevano le differenze osservabili tra snapshot. Rimane una finestra per nuovi enqueue dopo l’ultima lettura, perché PostgreSQL consente le scritture concorrenti. [Proiezione della coda](../tools/privileged_executor/discovery-queue.sql)

Lo start usa il runbook con ripristino D-047. Prima del segnale, sotto il lock del coordinatore, l’esecutore verifica il tick, l’epoca, il lease autorizzato, l’indice del veth, i set `semantic_open` bridge/inet e gli elementi a scadenza del lease. Il pidfd vincola SIGUSR1 al processo osservato. Un claim con esito incerto impedisce un secondo segnale. Dopo lo start confermato, un controllo funzionale fallito avvia lo stop governato dello stesso profilo e registra il readback di chiusura. La perdita del processo esecutore richiede la lettura dei claim e dello stato vivo.

Con `direction=return` il workflow identifica il successore dalla ricevuta di CREATE e ripristina nome e reti sul CID conservato. A testa 27 usa l’autorità originaria dopo riosservazione. A testa 28 prepara la successione distinta 29. Se la 28 è firmata e l’upgrade deve ancora iniziare, il plan di ritorno comprende la riconciliazione del wrapper e dell’unità tramite il runbook di upgrade. Un upgrade reclamato e privo di ricevuta ferma il percorso per riconciliazione. Il ritorno passa dagli stessi controlli di ingresso, processo, readiness e sonda; l’ENV approvato riporta il worker a false.

Per riprovare una fase già autorizzata serve un nuovo dispatch. Un nuovo run può riprendere la preparazione d’emissione al cancello dopo verifica di CID, epoca, chiusura e coda. Un diniego esplicito pre-firma può provare l’assenza di effetti. Un journal parziale resta disponibile per l’owner. Un rollback o un’interruzione conservano richieste, claim e candidati applicativi.

## Custodia e qualifica

Il modello considera sostituzione del commit, confusione fra le review sullo stesso environment, replay, deriva dell’immagine o del processo, job concorrenti e perdita della risposta dopo un effetto. La regola dedicata riduce il mandato di questo workflow. La garanzia di custodia sull’intero nodo dipende dai privilegi effettivi dell’identità runner. R-007 copre i privilegi equivalenti a root ottenibili indipendentemente da questo entrypoint. D-073 accetta R-007 per la prova in laboratorio e richiede un’identità runner isolata prima della produzione.

Il registro di componente D-065 descrive esecutore, profilo, giornali, sudoers e binding dell’unità R3 con metodi di cattura, ordine e prova di ripristino. [Voci del registro host](../tools/privileged_executor/host-register.json)

I test portabili esercitano la macchina delle fasi 27→28→29→30 e il ritorno 30→31 con confini host simulati. Il test Linux con `OUF_A2_NATIVE=1` usa una shell e un pidfd reali. La suite `test_privileged_executor_native.py` con `OUF_A2_NATIVE_ENGINE=1` richiede un daemon locale usa e getta etichettato `ouf.a2.fixture=true`, il percorso `OUF_A2_FIXTURE_SOCKET` e l’image ID locale `OUF_A2_FIXTURE_IMAGE` con il JAR di prova persistente. Crea una rete interna, due container e verifica gate, segnale e ritorno. Per qualificare l’installazione servono inoltre le prove native R3/D-047, le review reali, il giro integrato coda e sonda, la prova MCP e l’osservazione di almeno 60 minuti con rollover. [Suite pipeline](../tests/test_privileged_executor.py) · [Suite Engine](../tests/test_privileged_executor_native.py) · [Qualifica R3](OUF_SEMANTIC_PROVIDER_R3_V27.md)

Il workflow delle PR esercita il pidfd, il ritorno Docker A2, la coda su PostgreSQL con grant per colonna, il bootstrap e il rilascio di un modulo su una VM GitHub effimera. Le immagini a cancello derivano dal JDK del runner. La prova della coda usa i binari PostgreSQL locali individuati con `pg_config --bindir` in un container con rete disabilitata. [Prove native](../.github/workflows/privileged-executor-native.yml)

## Matrice delle interruzioni di A2 e del rilascio Semantic

Ogni riga segue una transazione dal digest approvato alla prova osservabile dal dispatch successivo. Il ritorno sulla testa 27 riattiva il predecessore senza firmare. Per `release=next` il ritorno precedente alla firma conserva la testa vigente. Dopo la firma, il ritorno usa la sequenza successiva autorizzata.

| Fase, claim → effetto → ricevuta | Dopo il claim | Dopo l’effetto, prima della ricevuta | Dopo la ricevuta |
|---|---|---|---|
| Plan · `approvals`, `plan.review` → preflight e ammissione immagine → `plan` | Il nuovo run prepara il proprio piano | L’import additivo usa archivio e identità CI verificati. Il nuovo plan rilegge il predecessore | L’apply consuma la review del digest |
| Apply · pubblicazione dei puntatori → `stop.claim` → stop R3 → `stop.receipt` | Il run verifica owner, stop approvato e quiescenza | Può acquisire il risultato dell’owner vincolato a digest e stato. Esito incerto → HELD | La testa e il frame del CID delimitano il distacco |
| Rinnovo · collisione prima dello stop → nuovo piano → `stop-retry-1` o `stop-retry-2` | Ogni retry richiede scope invariato e lease fresco | Il recupero cerca il risultato nella directory del piano registrato | Uno stop comprovato consente di proseguire |
| Apply · `detach.claim` → stop, scollegamento e rename del predecessore → `detach.receipt` | Ricostruisce CID, reti presenti e nome dal piano originale | Il frame vivo identifica il distacco da completare o già concluso | Con nome libero, quiescenza provata e nessuna claim CREATE può creare il successore |
| Apply · `create.claim` → CREATE → `create.receipt` | Esito privo di CID comprovato → HELD | Il solo nome del candidato lascia HELD | Un CID mai avviato può essere riusato dopo verifica del frame e dei binding |
| Apply o return · `start-gate.claim` → start → `start-gate.receipt`, poi `stage` | Il run verifica il CID e le prove di avvii precedenti | Una generazione priva del riscontro necessario resta HELD | Il processo al gate e la generazione vincolano migrate e sign |
| Migrazione online · claim SQL e tentativo del run → transazione → ricevuta SQL | Il nuovo piano verifica inventario e prefisso Flyway | Storia esatta con riga committata chiude la ricevuta. Per una riga assente serve un nuovo tentativo approvato | La storia completa e il PID 1 applicativo con HTTP 200 UP chiudono l’apply |
| Sign · `sign.review`, `issue.claim` → firma → `issue.receipt` | Firma incerta → riconciliazione del payload e della testa | La ripresa post-firma di `next` verifica stage, review e payload della sequenza | Il successivo upgrade resta vincolato al profilo firmato |
| Avvio R3 · claim upgrade/start → runbook → ricevuta | Il nuovo piano distingue operazione pianificata e applicata | Il risultato durevole del runbook deve avere digest e stato previsti | Il rilascio del gate richiede l’ingresso verificato |
| Rilascio · `signal.claim` → USR1 al PID 1 → `signal.receipt` | Un segnale reclamato esclude il reinvio | Per la ripresa serve il processo applicativo della stessa generazione | Readiness HTTP, sonda e verifica finale di ingresso attestano il servizio |
| Return · claim detach/reconnect → isolamento del candidato e ricollegamento del predecessore → ricevute | Si confrontano i CID personali con il piano | Su `next` il nuovo piano registra nome e reti mancanti. Una generazione incerta resta HELD | Anche il predecessore passa da gate, segnale, readiness e ingresso |
| Chiusura · `result` → archivio dei puntatori → `completed-forward` o `last-closed` | Il nuovo dispatch controlla il risultato della direzione | La chiusura riprende dai puntatori e dall’archivio immutabile | Il riscontro finale lega l’archivio alla generazione verificata |

In HELD il contesto pubblico riporta owner, CID e stato Docker osservati per i tre nomi di custodia e la claim più recente disponibile. Per il Gateway il residuo identifica la risorsa APISIX e lo stato della rilettura.

La fonte vincolante per ogni scenario è [interruption_matrix.json](../tests/interruption_matrix.json). Ogni riga riporta percorso relativo, funzione che pubblica, posizione `prima` o `dopo`, esito e, per `HELD`, codice pubblico. L’ordine distingue pubblicazioni ripetute dello stesso percorso. `<plan>` indica un digest di directory e `<uuid>` l’identificatore di un’invocazione runbook. Per aggiornare la matrice, eseguire `python -I -B tests/test_interruption_matrix.py --write`, verificare nel diff ogni variazione di esito e ripetere la discovery unittest. La CI confronta il file versionato con le pubblicazioni osservate sulle fixture. Quando si introduce un ramo condizionale, aggiungere lo scenario che lo percorre e verificare anche il recupero sul nuovo run.

## Matrice delle interruzioni di moduli e Gateway

Il nuovo dispatch parte da `plan`. L'esecutore serializza i job con il lock host. Ogni job protetto consuma la propria review nel ledger `approvals` prima di poter produrre effetti. Se il processo muore, il riscontro viene pubblicato dal dispatch successivo. Le colonne della matrice descrivono tre momenti distinti. Quando più effetti condividono un intento, la tabella indica quale osservazione permette di distinguerli.

### Rilascio moduli

Il journal del modulo usa il digest del plan originale come directory. Il lock del modulo contiene `owner.json` con quel digest. Un plan di recupero congela profilo, frame dei tre nomi e impronte dei record della transazione. L'apply approvato li rilegge prima di agire. `HELD` espone owner, CID, stato Docker e numero di reti per servizio, predecessore conservato e candidato isolato. Una lettura Engine fallita compare come `unobserved`. La ricevuta privata del run è `<fase>.held`.

| Fase, claim → effetto → ricezione | Dopo il claim | Dopo l'effetto, prima della ricevuta | Dopo la ricevuta |
|---|---|---|---|
| Plan · prenotazione run, `plan.review` → lettura ZIP, predecessore, PID 1, HTTP e database se previsto → `plan` | Nuovo run di sola lettura | Stesse letture, senza effetti applicativi | L'apply richiede il digest approvato |
| Apply · `apply.review` → riserva lock, directory, `owner.json`, `plan.json` e `baseline.private.json` | Nuovo plan se manca il lock | Lock senza owner o baseline verificabile → HELD | La baseline ricostruita dal CID deve avere il digest originale |
| Apply · baseline → import immagine, controllo tag/image ID e frame prima dello stop → `database.private.json` se prevista, poi `stop-intent.json` | Il predecessore serve ancora | L'import è additivo. Se il database necessario al ritorno non è documentato, HELD | Il claim di stop identifica il solo CID interessato |
| Apply · `stop-intent` → stop → detach di ciascuna rete → rename al nome conservato | Se il CID serve ancora, verifica frame, processo e HTTP | Ritorno dal CID fermo: controlla reti residue, ripristina nome e reti mancanti, poi gate, segnale unico e HTTP | La verifica del predecessore fermo e isolato precede `create-intent.json` |
| Apply · `create-intent` con digest della richiesta → CREATE → `created.json` | Esito senza CID comprovato → HELD | Anche con il nome occupato, esito senza CID → HELD. Entrambi gli oggetti restano all'owner | Il recupero usa il CID registrato e confronta immagine, configurazione risultante, mount, comando e reti |
| Apply · `start-intent.json` → start del CID → `start-generation.json`, prova gate, `migration-plan.json` e `stage.json`, oppure rilascio diretto | Un CID ancora `created`, PID zero, tempi di start/fine nulli e zero restart può partire dopo il controllo del frame | Un CID running senza generazione registrata resta HELD. Con generazione confermata ammette la shell identificata nel rootfs, con argv e handler USR1 atteso | `GATED` richiede review migrate. In modalità `none` si arriva al segnale durante apply |
| Migrate · `migrate.review`, `migration-review-consumed.json` → verifica CID/generazione | Nuovo plan, apply e review migrate sullo stage originale | Digest o generazione diversi → HELD | I claim delle operazioni successive determinano quali effetti restano autorizzabili |
| Dedicated · `migration-intent.json` → exec/create, exec/start e osservazione esito → `migration-complete.json` | Se l'exec potrebbe essere in corso, nessun secondo comando | MCP verifica in sola lettura OID, intera storia preesistente, versioni e checksum aggiunti e impronta schema. Il target esatto consente la ricevuta mancante. Storia incerta o migrazione priva di osservatore → HELD | Successo verificato consente il segnale. Un exit fallito comprovato permette compensazione solo con DB compatibile |
| Spring · `flyway-plan.json` se acquisibile, `release-signal.json` → USR1, exec Java e Flyway → readiness | Il segnale reclamato si riconcilia in sola lettura | Servono stessa generazione, processo applicativo, HTTP e confronto con `ouf_onboarding.flyway_schema_history`. Prova mancante o diversa → HELD | `receipt.json` con `READY` e HTTP chiude il rilascio |
| Moduli · `release-signal.json` o `restore-signal.json` → USR1 → PID 1 applicativo e HTTP | Una claim esistente esclude un secondo invio | Attesa entro il budget del profilo, controllo dell'epoch e nuova verifica dopo HTTP. Nel forward con migrazione si applicano anche i controlli DB della riga pertinente | `receipt.json` o `return-receipt.json` attesta la direzione e il CID |
| Ritorno · `rollback-intent.json` su errore, oppure `rollback.review` e `return-intent.json` per MCP READY → stop/detach/rename del successore | Verifica CID personale, custodia e DB richiesto | Se la compensazione è interrotta, un nuovo apply di recupero la completa. Per il ritorno esplicito si usa un nuovo rollback approvato sul digest originale. Oggetto, DB o generazione incerti → HELD | Il candidato deve risultare fermo, isolato e nel nome previsto prima del ritorno in servizio |
| Ritorno · stesso intento → rename predecessore e reconnect per rete → `restore-start.json`, start, `restore-generation.json` | Il CID originale e i binding del plan guidano il ritorno | Ricollega solo le reti mancanti. Uno start con generazione successiva non identificabile lascia HELD | Gate, `restore-signal`, processo e HTTP del predecessore. MCP richiede 204 |
| Chiusura · ricevuta privata → rilascio lock → `apply.result`, `migrate.result` o `rollback.result` del run | Una ricevuta di rilascio terminale con lock residuo richiede una nuova verifica del servizio | Lock ambiguo, return già consumato o installazione già attiva → HELD con stato residuo | La review è consumata. Il ritorno da READY per MCP usa il digest del plan di rilascio originale |

Per Spring il lettore usa il CID PostgreSQL e il socket Unix del binding MCP installato sullo stesso Engine, verifica la rete condivisa e la destinazione JDBC di Onboarding e interroga la tabella in una transazione `READ ONLY`. Il checkpoint precede USR1 e confronta i checksum Flyway degli script nel JAR del candidato al gate con la storia iniziale. Se manca un binding verificabile, il percorso ordinario mantiene il contratto di avvio del profilo. Un esito Spring incerto resta all'owner. Per MCP la tabella dell'applicazione è `ouf_mcp.schema_migration`. Le due verifiche usano i checksum dei rispettivi owner.

I vecchi lock privi di un collegamento dimostrabile al plan e i claim CREATE privi di CID restano HELD. Nessuna procedura di recupero richiede di correggere il journal a mano. [Recupero dei moduli](../tools/module_release/recovery.py) · [Fasi applicative](../tools/module_release/operation.py) · [Ritorno MCP](../tools/module_release/return_operation.py)

### Gateway

La readiness della transazione Gateway consiste nella rilettura Admin API di tutte le risorse della release, sotto guardia di generazione. Il ritorno verifica anche l'assenza per le risorse create. I corpi e gli eventuali valori opachi restano nel journal privato.

Per il rilascio governato del Gateway (D-081), `plan` e `apply` leggono l'inventario completo delle rotte APISIX dopo i GET per ID. Il confronto usa le URI letterali, compresi eventuali caratteri jolly, e richiede che anche metodi e host si intersechino. Metodi assenti o vuoti e host assenti ammettono qualsiasi valore. Il confronto prescinde da `vars`, `priority`, `status` e `filter_func`.

I bundle e i manifest v2 aggiungono `retiredSha256`, il digest del JSON canonico di `retired`. Il bundle elenca in `retired` soltanto rotte, con ID univoci ordinati e distinti dagli ID delle risorse. Ogni voce indica in `supersededBy` l'ID di una rotta desiderata nello stesso bundle. La v1 equivale a una lista di rimozioni vuota e conserva il formato del plan e il relativo digest.

La rotta da rimuovere viene letta per ID. Se presente, deve sovrapporsi alla sostitutiva secondo le regole sopra e avere gli stessi `vars` in JSON canonico. Altrimenti la fase si ferma con `GATEWAY_RETIRE_MISMATCH` e la coppia di ID. Le rotte con azione `delete` sono escluse dal controllo delle rotte non gestite. Una sovrapposizione con un'altra rotta non gestita interrompe la fase con `GATEWAY_ROUTE_CONFLICT` prima di ogni scrittura su APISIX. Il contesto pubblico contiene fino a dieci coppie `idBundle~idEsercizio` e il conteggio delle altre. L'inventario resta fuori dal digest del plan.

Il plan v2 mostra quante rotte sono da rimuovere, la sostitutiva di ciascuna e quali rotte sono già assenti. `apply` ricalcola le righe e verifica il digest approvato. Dopo creazioni e aggiornamenti, esegue `DELETE` per ogni rimozione e ne rilegge l'assenza. `return` e compensazione ricreano le rotte rimosse con il corpo `before` del journal e lo verificano con una rilettura esatta. La ripresa da `PENDING` riconcilia ogni rimozione con l'assenza o con il corpo precedente conservato nello snapshot e mantiene la baseline per il ritorno.

**Ordine di rilascio (D-087).** Installare prima l’esecutore compatibile con v1, v2 e v3. Aggiornare quindi il binding DNS di Semantic nel profilo privato e avviare il plan del primo bundle v3. Il controllo sugli upstream si applica anche ai bundle v1 e v2.

La v3 accetta nello stesso elenco ordinato le sostitutive v2 e le obsolete. Per un’obsoleta sono obbligatori `supersededBy: null`, un motivo pubblico e il `match` completo. Lo schema del bundle, il manifest e le dichiarazioni di ritiro hanno rispettivamente i codici `GATEWAY_BUNDLE_SCHEMA`, `GATEWAY_MANIFEST` e `GATEWAY_RETIRED`. Il digest canonico di `retired` comprende anche motivo e match.

Per ogni obsoleta presente, il GET deve coincidere con tutti gli undici campi dichiarati. Un valore nullo nel match richiede l’assenza della chiave. Il confronto conserva tipi e ordine dei `vars` e verifica tutte le etichette. Una differenza dà `GATEWAY_RETIRE_MISMATCH` con l’ID. Un selettore uguale a quello di una rotta governata corrente o desiderata dà `GATEWAY_RETIRE_SUPERSEDED`. Il confronto considera URI, metodi, host, indirizzi remoti, `vars` e `filter_func`, anche per rotte disattivate.

Il plan annota `routes/<id>: da rimuovere (obsoleta: <reason>)` oppure `routes/<id>: già assente`. Prima del DELETE l’apply confronta l’intero corpo con quello approvato. Ritorno e compensazione controllano che l’ID sia libero prima del PUT e rileggono il corpo ripristinato. Se un altro corpo occupa l’ID, `GATEWAY_RECONCILIATION_REQUIRED` conserva lo stato trovato. La catena degli snapshot permette di tornare al corpo del primo plan anche dopo più riprese.

**Upstream (R-050).** Dopo la sostituzione dei segnaposto, plan e apply verificano gli host degli upstream incorporati e delle risorse `upstreams`, sia nella lista di nodi sia nella mappa `host:porta`. L’esecutore riconosce prima gli IP letterali, con codice `GATEWAY_UPSTREAM_LITERAL_IP` per IPv4 nelle grafie accettate dalla libc, anche con punto finale, e per IPv6 con o senza parentesi quadre. `GATEWAY_UPSTREAM_INVALID_NAME` indica un nome DNS non valido, un host mancante o di tipo errato, un `upstream` incorporato che non è un oggetto, oppure `nodes` con un tipo diverso da lista o mappa. Per i nomi DNS valgono i limiti di 63 caratteri per etichetta e 253 per il nome senza il punto finale facoltativo. Il contesto pubblico dell’errore riporta `resource=<kind>/<id>` per identificare la risorsa (D-058). Per un nome a etichetta singola l’esecutore legge dall’Engine i container in esecuzione sulle reti della generazione APISIX indicata nel profilo. Conta i CID distinti che espongono il nome del container, un alias o un `DNSNames` su un endpoint condiviso. Zero corrispondenze danno `GATEWAY_UPSTREAM_UNRESOLVED`, più CID danno `GATEWAY_UPSTREAM_AMBIGUOUS`.

Per `services.bindings.ouf-semantic-registry`, il proprietario locale deve coincidere con il container attivo individuato da `originalProfile.containerName`. Il suo IPv4 su ciascun endpoint corrispondente deve coincidere con la riserva `IPAMConfig.IPv4Address` della stessa rete. Una discordanza dà `GATEWAY_UPSTREAM_MISMATCH`. Il plan annota i nomi con più etichette come «risoluzione esterna». Le osservazioni Docker e l’annotazione restano fuori dal digest. Il ritorno usa la generazione e lo snapshot approvati senza ripetere la verifica degli upstream.

| Fase, claim → effetto → ricezione | Dopo il claim | Dopo l'effetto, prima della ricevuta | Dopo la ricevuta |
|---|---|---|---|
| Plan · prenotazione run → verifica bundle e GET di ogni risorsa → `gateway.plan.review`, `gateway.plan` | Nuovo plan | Ripete le letture, verifica generazione, package e stato rispetto a prima/dopo | Snapshot approvabile con nonce, parent e digest |
| Apply · review del digest → nuova lettura e `gateway.snapshot` → `gateway.apply.review` e testa `PENDING` | Senza testa PENDING, un nuovo plan trova il precedente stato | Dopo PENDING recupera lo snapshot tramite run, fase e review. I digest della catena devono corrispondere | Ogni modifica passa per intent per indice |
| Apply/return · `gateway.<fase>.<i>.intent` → PUT o DELETE, ACK, GET → `<i>.receipt` | GET sul nuovo plan distingue prima e dopo | Nessun replay basato sul solo ACK. Prima compatibile → effetto mancante, dopo conforme → già effettuato, terzo stato → HELD | Nuova verifica complessiva anche per le righe invariate |
| Compensazione · intent delle righe tentate → GET, scrittura inversa e GET in ordine inverso → `gateway.<fase>.failure` | La testa rimane PENDING | Anche se la lista in memoria è persa, il nuovo plan riconcilia tutta la release dai journal. Stato non identificabile → HELD | `RESTORED` precede il ripristino della testa parent della transizione tentata |
| Chiusura apply · GET di tutte le righe → `gateway.apply.result` → testa `APPLIED` | PENDING conserva la provenienza | Un altro run verifica anche le risorse già scritte e può pubblicare la propria testa | Il digest di ritorno lega lo snapshot verificato |
| Return · verifica testa APPLIED, releaseRun e digest → `gateway.return.review`, PENDING → effetti inversi | Prima di PENDING resta valida la testa APPLIED | Da PENDING, un nuovo plan/apply può ricostruire la release. Una nuova review return risale fino allo snapshot precedente al primo run interrotto, anche attraverso più riprese | `gateway.return.result` segue tutti i GET di ritorno. Viene ripubblicata la testa originaria, anche se nulla |
| Perdita dopo la ricevuta finale e prima della testa | La ricevuta resta immutabile | Finché la testa è PENDING, il nuovo plan riconcilia le risorse sulla stessa generazione | Dopo la pubblicazione la testa determina la transizione disponibile |

La compensazione di un apply di recupero riporta al punto di partenza di quell'apply. Il ritorno approvato di una release recuperata usa la baseline completa autenticata da `returnBaseline`. Il diniego pubblico riporta `owner=gateway`, stato della testa e, se disponibile, l'ultima risorsa reclamata e la presenza della sua rilettura registrata. Gli errori inattesi di moduli e Gateway riportano tipo, basename del file e riga. [Transizioni Gateway](../tools/privileged_executor/gateway_operation.py) · [Prova di interruzione APISIX](../tests/test_gateway_release_native.py)

Nel PET del rilascio governato del Gateway (D-081, D-082), `Phases.test_plan_digest_matches_original_snapshot_contract` verifica il digest v1 e `PublishedBundle.test_verified_fixture_has_seven_plugin_routes_and_integer_ports` verifica la fixture del publisher.

| Verifica | ID dei test |
|---|---|
| Bundle e manifest | `Contract.test_v2_bundle_binds_retirements_and_preserves_resources`, `Contract.test_v2_bundle_rejects_malformed_retired` |
| Rimozione, ritorno, assenza e annotazioni | `Phases.test_v2_deletes_after_updates_and_return_restores_exact_body`, `Phases.test_v2_requires_absence_after_delete_ack`, `Phases.test_v2_absent_retirement_is_visible_and_never_written`, `Phases.test_v2_plan_reports_retirements_in_summary_and_annotation` |
| Selettori e `vars`, deriva tra plan e apply, conflitto estraneo | `Phases.test_v2_retirement_rejects_disjoint_selectors_and_different_vars`, `Phases.test_v2_apply_rechecks_retirement_before_any_writes`, `Phases.test_v2_keeps_conflict_for_undeclared_legacy_route` |
| Compensazione e ripresa | `Phases.test_v2_failed_second_delete_compensates_first_delete`, `Phases.test_v2_pending_apply_resumes_after_delete_and_keeps_return_baseline`, `Phases.test_v2_pending_return_redeletes_restored_route_on_recovery` |
| Rilettura nell'APISIX usa e getta | `NativeRelease.test_v2_delete_and_return_on_apisix` (`OUF_GATEWAY_RELEASE_NATIVE=1`) |
| Schema v3 e compatibilità del digest v2 | `Contract.test_v3_closed_bundle_manifest_and_retirements`, `Phases.test_v2_plan_digest_matches_original_retirement_contract` |
| Obsoleta presente o assente, motivo, deriva fuori dal match, ritorno e ID rioccupato | `Phases.test_v3_delete_absent_annotation_and_exact_return` |
| Undici chiavi del match, selettori governati e conflitto estraneo | `Phases.test_v3_literal_match_each_key_and_absence`, `Phases.test_v3_superseded_live_or_desired_and_undeclared_conflict` |
| Snapshot, PENDING, intent, DELETE, risposta, GET, ricevuta e risultato | `Phases.test_v3_crash_boundaries_recover_first_snapshot` |
| Seconda interruzione, ritorno fra due ID e compensazione con ID rioccupato | `Phases.test_v3_second_interruption_and_partial_return`, `Phases.test_v3_compensates_lost_delete_response_and_preserves_occupied_id`, `Phases.test_v3_interrupted_compensation_checks_package_and_generation` |
| Host materializzati, DNS esterno, proprietà Docker e riserva Semantic | `Phases.test_upstream_literals_and_external_resolution`, `Phases.test_upstream_docker_ownership_and_semantic_reservation`, `Phases.test_upstream_map_form_keeps_addresses_private` |
| DELETE e ripristino integrale su APISIX usa e getta | `NativeRelease.test_v3_obsolete_delete_and_return_on_apisix` (`OUF_GATEWAY_RELEASE_NATIVE=1`) |

## Rilascio di UDP e Ingestion

Ogni modulo ha un profilo facoltativo in `modules`. Copiare il relativo esempio nel profilo privato dell’esecutore e completare tutti i segnaposto. La compatibilità del predecessore con le migrazioni proposte richiede una verifica umana prima di impostare `migration.rollbackCompatible`. [UDP](../config/module-release/udp.example.json) · [Ingestion](../config/module-release/ingestion.example.json)

1. Dal PR del modulo acquisire repository, nome del workflow, numero del PR, commit e tree revisionati, ID del run, tentativo, ID e prefisso dell’artefatto, SHA-256 dello ZIP, schema del manifest, nome e ID dell’immagine qualificata. Il formato supportato contiene `manifest.json`, `SHA256SUMS` e `image.tar.gz` con le coordinate del tested-image. Confrontare il formato con il publisher del PR.
2. Per il trasporto preparare una copia leggibile dal runner con le sole chiavi `module` e `ci`. Impostare `UDP_RELEASE_TRANSPORT_PROFILE` o `INGESTION_RELEASE_TRANSPORT_PROFILE` al suo percorso e `MODULE_RELEASE_INBOX` alla directory di arrivo. Avviare il workflow manuale di trasporto con modulo, run e artifact ID. Il trasporto confronta i pin, verifica il commit testato e pubblica lo ZIP per digest. [Workflow di trasporto](../.github/workflows/java-module-artifact-transport.yml)
3. Avviare il workflow di rilascio del modulo. Il plan controlla la readiness del predecessore e fissa peer, database e storia Flyway. Il primo clic autorizza il passaggio al candidato trattenuto al cancello. La sintesi del job espone i nomi e i checksum Flyway degli script pendenti letti dal JAR indicato da `gate.command`, insieme ai digest della storia iniziale e attesa. Il secondo clic autorizza quel digest. La riconciliazione usa una transazione PostgreSQL read-only sulla tabella qualificata `flyway_schema_history` e la readiness HTTP della stessa generazione.
4. Dopo un’interruzione, un nuovo dispatch senza input propone la ripresa. Per tornare al predecessore, fornire a `return_plan` il digest del plan originale. Il ritorno verifica la storia attesa e il CID di proprietà prima di parcheggiare il candidato. Dopo un segnale incerto il lettore deve poter riconciliare la storia completa. Una CREATE senza CID registrato o uno start senza generazione attestata restano HELD secondo la matrice.

Sul VPS ricavare nome e image ID del predecessore con `docker inspect --format '{{.Name}} {{.Image}}'`. Per ciascuna rete leggere soltanto nome, IPv4 e alias funzionali. Confrontare localmente entrypoint, comando e nome dell’eseguibile con il gate R-039. Acquisire nomi di custodia, inbox, journal privato, socket Docker, nsenter e contratto di readiness dal profilo installato. Per PostgreSQL verificare CID, directory del socket, nomi delle variabili JDBC e utente, database e schema della history. Confermare i binding sulla configurazione applicativa revisionata e con una SELECT in transazione read-only. Conservare i valori delle variabili d’ambiente sul VPS.

### Argomenti di Ingestion e verifica di V21

In `modules.ingestion`, `gate.command` deve coincidere con il comando completo del predecessore. L’esempio recepisce il comando osservato il 21 novembre e dichiara il seguente delta. [Profilo Ingestion](../config/module-release/ingestion.example.json) · [Profilo dell’esecutore](privileged-executor.example.json)

| Campo | Valore nell’esempio | Effetto |
|---|---|---|
| `gate.command` | `["java","-jar","/app/app.jar","--spring.flyway.enabled=false","--ouf.ingestion.startup.schema-mode=VALIDATE_ONLY"]` | Identifica il processo originale anche durante il ritorno |
| `candidate.removeArgs` | `["--spring.flyway.enabled=false","--ouf.ingestion.startup.schema-mode=VALIDATE_ONLY"]` | Il candidato esegue `java -jar /app/app.jar` |
| `candidate.enableFlyway` | `true` | Imposta `SPRING_FLYWAY_ENABLED` sul candidato dopo il merge con i default dell’immagine |

Il blocco `candidate` è facoltativo per i profili Java con `migration.mode` uguale a `spring-flyway`. Ogni rimozione identifica una sola opzione completa `--nome=valore` dopo il JAR. Il riepilogo del plan mostra le rimozioni, le impronte dei due argv e l’operazione sull’ambiente. Per opzioni diverse dalle due costanti documentate espone solo il nome. Il digest approvato copre il delta e la richiesta CREATE. Il ritorno riavvia il CID trattenuto con argv e ambiente originali.

Per UDP completare `gate.command` nel profilo privato con tutti gli argomenti osservati, compresi quelli del lake S3. Il profilo UDP d’esempio eredita il comando completo.

Per l’immagine del task-12c, verificare nella review di `migrate` che la lista degli script pendenti contenga V21 con il checksum atteso. Con il candidato ancora al gate, la storia deve coincidere con la baseline del plan. Dopo il segnale, `READY` richiede sia la storia attesa sul database fissato sia la readiness HTTP dello stesso processo. Il ritorno richiede la compatibilità del predecessore con V21 già applicata.

### Dichiarazione del datasource effettivo

Per UDP e Ingestion gli esempi adottano l’opzione 1. Nel blocco `migration.flyway`, `effectiveDatasource` uguale a `profile-env` dichiara che applicazione e Flyway usano effettivamente URL e utente identificati da `urlEnv` e `userEnv`, e la history nel database e nello schema dichiarati. Nel profilo privato inserire i **nomi** delle variabili `OUF_*_DB_URL` e `OUF_*_DB_USER` del modulo. Chi firma il profilo deve verificare questa corrispondenza anche per le sorgenti caricate da `SPRING_CONFIG_ADDITIONAL_LOCATION` e per entrambe le immagini durante il rilascio. Il contenuto dei file esterni è coperto dalla dichiarazione dell’operatore. Il lettore non interpreta quei file.

Il lettore controlla `SPRING_APPLICATION_JSON` in memoria, dal `Config.Env` del predecessore, dalla configurazione prevista nel plan e dal candidato effettivo prima del segnale. JSON malformato, chiavi duplicate, override del datasource o di Flyway (anche annidati, puntati o con grafia alternativa) e selettori di configurazione ambigui portano a `HELD`. Il plan e i messaggi di errore omettono i valori dell’ambiente. Senza la dichiarazione rimangono i controlli restrittivi del lettore.

Per Onboarding si può dichiarare lo stesso binding dopo aver verificato la configurazione esterna. Il suo profilo esistente senza blocco `migration.flyway` mantiene il percorso del 20 novembre, con avvio Spring e readiness. In quel percorso un esito incerto del segnale richiede comunque una prova Flyway per la riconciliazione.

### Location Flyway dichiarate dal modulo

Con `effectiveDatasource` impostato a `profile-env`, il campo facoltativo `migration.flyway.locations` fissa **l’intera stringa** di `SPRING_FLYWAY_LOCATIONS`. Il plan confronta il valore dopo il merge con i default dell’immagine. Il lettore ripete il controllo sul candidato al cancello e durante la verifica della storia. Ordine, maiuscole e separatori devono coincidere byte per byte. Il predecessore può omettere la variabile. Se presente, deve rispettare lo stesso vincolo. Senza dichiarazione il lettore rifiuta la variabile e usa solo `classpath:db/migration`.

Ogni voce separata da virgole inizia con `classpath:` e indica una directory relativa sotto `BOOT-INF/classes/`. Ogni segmento ammette lettere ASCII, cifre, trattino e trattino basso. Sono escluse radici ripetute o sovrapposte, directory esterne, glob e sostituzioni. Una seconda definizione, anche identica, in ambiente, `SPRING_APPLICATION_JSON`, argomenti, `-D` o opzioni JVM come `JAVA_TOOL_OPTIONS` blocca il piano. I controlli sulle altre proprietà Flyway rimangono in vigore.

Il controllo delle opzioni JVM rimuove apici e virgolette anche dentro i nomi delle proprietà. Nel comando e in `JDK_JAVA_OPTIONS`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS` e `JAVA_OPTS` rifiuta i riferimenti a file di opzioni (`@argfile`, `-XX:VMOptionsFile`, `-XX:Flags`) con `FLYWAY_DATASOURCE_UNPROVEN`, senza aprire i file.

Prima del segnale il lettore ricompone le righe di `Class-Path` nella sezione principale di ogni manifest e segue i riferimenti transitivi. Ogni percorso è relativo all’archivio che lo dichiara. Sul filesystem il lettore parte dal descrittore di `/app` e apre un componente alla volta senza seguire link simbolici. Per le librerie in `BOOT-INF/lib/` cerca gli archivi referenziati nello stesso ZIP. Legge una sola volta ogni percorso condiviso. Percorsi assoluti, segmenti `..`, URL, escape percentuali, cicli e archivi mancanti o illeggibili comportano `HELD`. Valgono i limiti di 1 MiB per la sezione principale di ciascun manifest e di 512 MiB complessivi per le dipendenze, incluse le librerie dopo la decompressione dal JAR esterno.

Gli script nelle location selezionate degli archivi referenziati partecipano allo stesso inventario, con versione, byte e checksum. Restano esclusi i file aggiuntivi alla radice dell’eseguibile, quelli delle librerie implicite di Boot prive di riferimento nel manifest e le varianti sotto `META-INF/versions/<numero>/` nelle location selezionate. Questi controlli valgono anche per la directory predefinita.

Al cancello ogni directory deve contribuire script SQL versionati direttamente contenuti nella directory stessa. Il limite complessivo resta di 256 script e 8 MiB. L’inventario unico è ordinato per versione numerica e rifiuta duplicati anche tra archivi. Il campo facoltativo `migration.flyway.expectedTail` fissa le ultime righe ordinate dell’inventario. Ogni riga richiede `version` come stringa e può fissare `checksum` come intero Flyway. Una discordanza blocca la review con `FLYWAY_INVENTORY_CHANGED`. La storia SQL deve coincidere con il prefisso dell’inventario, checksum inclusi. Le righe rimanenti formano il delta approvato. Dopo l’avvio serve la storia completa attesa sul database fissato. [Applicazione al profilo row-model](OUF_ROW_MODEL_PROFILES.md#flyway-per-il-candidato-udp)

## Stop R3 durante il rinnovo e successione dei moduli

Prima del primo apply, lo stop attende la pubblicazione atomica del lease con `state=LEASE_READY` e `leaseAuthorized=true`. La finestra del profilo `r3RenewalWaitSeconds` è di 15 secondi per default. Alla scadenza, il primo tentativo può usare il digest approvato se il lease risulta ancora autorizzato e pronto. Dopo una collisione attestata con zero effetti, A2 rilegge il piano con un lease pronto e usa subito il nuovo digest esatto. Il confronto con la review conserva testa firmata, configurazione, candidati, epoche, immagini e binding. La claim conserva il primo piano, mentre `stop-retry-1` e `stop-retry-2` conservano i due piani eventualmente ammessi. Ogni invocazione resta in `book-*`. [Ripartenza e profilo](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ripartire-dopo-uno-stop-senza-effetti)

Il runbook `r3-operate.sh` chiama `operate.observe`. Sia `observation.lease` sia `lastObservation.lease` contengono esattamente `state` e `leaseAuthorized`. La scadenza `leaseDeadlineMonotonic` appartiene allo scheduler. Il segnale di pubblicazione è la coppia `st_ino`, `st_mtime_ns` del journal. Nessuno di questi tre valori entra nel piano di stop. Nel confronto tra piani possono variare soltanto `outputDirectory` e il digest complessivo `planSha256`. Le epoche correnti e precedenti dei candidati, `supervisor.epochs` e il digest d’identità `supervisor.semanticEpoch` restano vincolanti in entrambe le osservazioni.

Per abilitare il predecessore da ricevuta, il profilo privato del modulo accetta questo binding opzionale per una chiave Ed25519 dedicata, custodita dall’installazione. La chiave pubblica è in formato DER SubjectPublicKeyInfo. Il pin è lo SHA-256 del file DER. La chiave privata deve essere accessibile solo a root e utilizzabile da OpenSSL senza interazione.

```json
{
  "receiptSigning": {
    "publicKey": {"path": "<percorso-assoluto-DER>", "sha256": "<sha256-DER>"},
    "privateKey": "<percorso-assoluto-chiave-privata>"
  }
}
```

A completamento `READY`, l’esecutore conserva run, fase e digest in `module-<modulo>.ready`. Con il binding configurato, firma i byte di `receipt.json` in `receipt.ed25519`. Il plan successivo risale dalla ricevuta al piano approvato e al suo `ci.imageId`. Verifica firma, review consumata, completamento della fase, CID e frame vivo. L’apply ripete il controllo sotto lock. Un ritorno avviato, una firma assente o una ricevuta diversa fermano questo percorso. Il percorso da `oldImage` resta disponibile anche per le installazioni con ricevute storiche prive di firma. Ogni candidato richiede i propri pin CI e nomi di custodia disponibili.

## Mandato di prima installazione

Il bootstrap A2 installa anche `module_release/frame_spec.py`, `install_contract.py` e `install_operation.py`. La validazione usa i blob del commit approvato. L’entrypoint `ouf-a2` riceve su stdin la richiesta `ouf.module-install.v1` e verifica modulo abilitato, workflow `module-install.yml`, run e digest. Il plan è automatico. Apply e rollback consumano la review dell’environment protetto sotto il lock comune. Il replay verifica la stessa richiesta e la stessa review.

Aggiornare clone root e profilo alla revisione integrata, esaminare il plan del bootstrap e applicare il digest approvato come descritto in «Installazione e aggiornamento in sito». Il trasporto dello ZIP precede il dispatch. [Prima installazione](OUF_MODULE_RELEASE.md#prima-installazione-module-install)
