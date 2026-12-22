# Rilascio governato di un modulo

La pipeline di deploy approva il profilo di un modulo e sostituisce l'immagine su un servizio già avviato a cancello. Il profilo corrente riguarda il ramo di rilascio di Onboarding, PR 64 (PR 59, 61, 63, 65 e 66), commit `3b4f3f7fb179aa846b3a6fe51d27d825d636a9a9`, albero `894cdf31c512a0cefe0dd9f6eb3eacc91f5c21cb`. Il profilo MCP riguarda la PR 90, commit `1b086e66273ce040f4c74eaf35ede160efaf3dfe`, provata dalla CI sul commit `609051427d827b2b5d3dd6851d84f6a87c581b84`. Il CID del predecessore resta disponibile per il ritorno. [Profilo di esempio](../config/module-release/onboarding.example.json)

## Prerequisiti PostgreSQL per la prima installazione

L'operazione `site-postgresql` del passo 12 usa il profilo iniziale installato
e la promozione 09 di `host-inventory` sull'host del DB. Il target è l'ID
dell'host. La CLI root è `scripts/install-ouf-a2.py`, con `--profile-kind promotion`,
`--operation site-postgresql` e `--target-id <hostId>`. Il runner non riceve
un comando SQL, il socket Docker o una credenziale amministrativa. Il profilo
completo di rilascio resta separato.

### Ingressi privati e ordine

- Fissare in `release.versions` la patch esatta `postgresql` della serie 17,
  `postgresqlImage` come ID locale `sha256:<digest>` e le versioni esatte delle
  estensioni richieste. L'immagine qualificata deve essere già presente.
  Deve offrire `/bin/sh`, `initdb`, `postgres`, `psql` e un utente di sistema
  postgres corrispondente a UID e GID non privilegiati del volume.
  L'avvio usa un filesystem root in sola lettura. Nessun pull o hook di migrazione.
- Usare un listener PostgreSQL per host, DNS TLS esplicito, porta, indirizzo
  riservato sulla rete IPv4 di 10, CA e SAN di 11. I client devono arrivare
  con gli indirizzi allocati nel profilo. L'A2 del DB usa il gateway del
  bridge per le sonde. Tra host servono flussi C3 e routing coerente.
  La prova dall'host del client e l'integrazione con le proiezioni di avvio
  restano distinte dalla prova SQL dell'A2 del DB.
- Richiedere la ricevuta `READY` di 10 e il digest della ricevuta di pubblicazione
  `install` o `reconcile-install` di 11. Quest'ultima è `ISOLATED`. I file già
  pubblicati si verificano prima della creazione. Le sonde globali di 11
  richiedono i servizi in ascolto. Il passo 12 verifica separatamente la
  foglia e le connessioni PostgreSQL. Non chiude la verifica globale di 11.
- Nel mandato privato `ouf.a2-capability-mandate.v1` usare identità, pin, seed,
  validità e scope locale di 09, `phase=apply`, `networksReceiptSha256`,
  `pkiReceiptSha256`, `endpointId`, `container`, `volumeId`, `mount`,
  `schemaCreation` per ID di database e `tools` con `path` e `sha256` dei
  binari root di Docker CLI e psql con supporto SCRAM e channel binding.
  Il volume locale di 10 è dedicato, inizialmente vuoto, modo 0700,
  con `backupRef` proprio. Il mount coincide con l'eventuale volume dichiarato
  dall'immagine. Chiave e certificato del listener sono due bind ro separati.
- Il custode risolve `migrationSecretRef` e `secretRef` in passfile distinti,
  solo sull'host DB per le sonde A2. Nella directory privata del journal,
  `a2-postgresql-<digest>.pass` usa il digest C4 del riferimento. Una sola
  riga libpq con nome TLS, porta, DB, ruolo e password casuale di 24–128
  caratteri ASCII alfanumerici, trattino o underscore. File regolare root
  0600 senza link. Escludere questi file dalle copie del journal.
  L'amministratore locale usa peer nel container. La password in chiaro
  non entra nel piano, nel comando, nell'ambiente o nello SQL.

### Confine con 23 e 24

Ogni servizio ha database UTF-8 da template0, proprietario NOLOGIN,
migratore e applicazione indipendenti, senza membership o privilegi di
amministrazione. La configurazione revoca gli accessi PUBLIC a DB e schema
pubblico. I ruoli accedono solo al proprio archivio. Il runtime non ha
CREATE o TEMP. Solo i due ruoli dei DB con estensioni ricevono USAGE su
`public`. L'A2 installa le estensioni come amministratore e prova le funzioni
da entrambe le sessioni autenticate.

| Modulo | Schema | Estensioni | Passo successivo |
|---|---|---|---|
| UDP | `ouf_udp` | PostGIS almeno 3.4 e pgcrypto | 23, incluse le verifiche di SRID e griglia del modulo |
| Semantic | `ouf_sem` | pg_trgm e pgcrypto | 23 |
| Onboarding | `ouf_onboarding` | Nessuna | 23 |
| Ingestion | `ouf_ingestion` | Nessuna | 23 |
| MCP | `ouf_mcp` | Nessuna | 24 |

Concordare `schemaCreation` con la versione del modulo. Con `migration`
lo schema deve essere assente e solo il migratore tra i due login può
crearlo nel proprio DB. Dopo la creazione, 23/24 devono rimuovere CREATE
sul DB e verificare proprietario e USAGE. Con `prepare` lo schema appartiene
già al migratore e l'applicazione ha USAGE. Nessun grant automatico sulle
tabelle future. Prima dello sblocco, 23/24 devono verificare i grant puntuali
degli oggetti migrati, la lettura protetta della storia e i dinieghi.
Per MCP distinguere le due proiezioni private di `MCP_DATABASE_URL_FILE`,
preservare la proprietà del migratore su `ouf_mcp.schema_migration` e le
restrizioni del modulo sulle operazioni amministrative. Nessuna modifica
alle migrazioni o alla procedura di compatibilità D-080.

### Ricevute e ripresa

Ogni effetto ha un piano e una review `ouf.site-postgresql-review.v1` propri.
Il piano successivo segue la rilettura di quello precedente. Prima si crea
il container, poi si avvia, quindi si preparano i ruoli senza login,
i singoli DB e i loro prerequisiti. L'ultima transazione abilita i login.
Lo stato intermedio rimane `ISOLATED`. Attendere fuori dal lock la
disponibilità SQL prima del piano dei ruoli.

A2 rilegge i mandati dopo le sonde e prima di ogni mutazione. Se la revoca
interviene durante la verifica di un effetto già eseguito, la ricevuta
`UNCERTAIN` conserva l'ultima lettura completa. La riconciliazione verifica
che quella lettura coincida con lo stato corrente. Il confronto e l'impronta
dei mount Docker prescindono dall'ordine e conservano i record completi.
Solo `login` e `reconcile:login` consentono il passaggio a `READY` dopo le
sonde per ruolo, qualunque sia l'identificativo dei database.

La ricevuta privata C6 `READY` conserva CID, immagine, impronta del frame,
volume e backup, endpoint, impronta TLS, system identifier, capacità,
OID e proprietà di DB, ruoli e schemi, versioni e sonde SQL/TLS per ruolo.
La mappa `readbacks` contiene un documento nativo `ouf.a2-readback.v1`
per database, nel formato richiesto da `database-check` di 09. Il custode
può estrarre i byte C4 della sola voce destinata al consumatore e usarne
il digest per il riferimento alla prova di 09. La ricevuta del passo 12
resta separata. Il consumatore verifica la provenienza dell'A2 indicato
dal profilo, la revisione, la validità, i digest e la corrispondenza col
journal prima di usare i fatti. Il successo riguarda i prerequisiti precedenti alle
migrazioni. Una rilettura conforme restituisce `UNCHANGED` e il digest
dell'ultima ricevuta. Le migrazioni cambiano la baseline dei passi 23/24.

Dopo intento aperto o `UNCERTAIN`, sospendere i dipendenti. Confrontare
sigilli, journal, volume, Engine e cataloghi. Usare `--resume-plan-sha256`
con il digest originale in plan e apply, con nuova review sul digest di
riconciliazione. La riconciliazione attesta solo un effetto già presente.
Se manca, è parziale o diverge, conservare l'isolamento per un piano
separato. Non ripetere una creazione dubbia.

Prove locali con `python -B -m unittest discover -s tests -p "test_site_postgres.py"`.
La classe Native usa esclusivamente un cluster temporaneo su loopback con
PostgreSQL 17, PostGIS, contrib, OpenSSL e utente POSIX non root. Registrare
gli skip. I doppi non chiudono PET-semantic-139 o PET-udp-035. Le migrazioni
e il riavvio applicativo restano da qualificare nei moduli.

## Artefatto e installazione

1. Selezionare il run riuscito di `module-ci.yml` per la PR e l'ID dell'artefatto `source-onboarding-governed-image-<runId>`. Il publisher costruisce e prova l'immagine nella CI del modulo. Nel workflow di trasporto indicare i due ID numerici. La variabile di environment `MODULE_RELEASE_INBOX` indica una directory assoluta predisposta nell'installazione. Il runner richiede Python 3.10+ e GitHub CLI.
2. Il trasporto legge da GitHub repository, workflow, esito, PR, SHA di testa, tentativo e appartenenza dell'artefatto al run. Verifica lo SHA-256 dello ZIP originale contro i metadati GitHub. Controlla il manifest del publisher, lo SHA-256 dei byte di `image.tar.gz`, tag, label di provenienza e identità dell'immagine. Per il merge di prova verifica il genitore revisionato e l'albero testato. Pubblica lo ZIP per digest nell'inbox e una ricevuta con le coordinate CI. [Workflow di trasporto](../.github/workflows/onboarding-release-artifact-transport.yml)
2b. **Conservare l'artefatto fuori da GitHub prima della scadenza.** GitHub Actions conserva artefatti e log per un periodo limitato (al massimo 90 giorni nei repository pubblici; i workflow possono fissarne meno). Per ogni artefatto selezionato per un rilascio, il custode ne scarica lo ZIP in un archivio dell'ente fuori da GitHub, con un file di metadati (repository, run, ID e digest dell'artefatto, SHA di testa, data di scadenza) e un indice. Verifica che lo SHA-256 dello ZIP coincida con il digest GitHub. Il ritorno a un predecessore e la reinstallazione dopo la scadenza usano la copia archiviata, pubblicata nell'inbox per digest come al punto 2. Un profilo non deve riferire un artefatto scaduto senza copia archiviata verificata.
3. Preparare il profilo privato dell'installazione a partire dall'esempio. Il custode seleziona il digest GitHub dell'artefatto approvato e l'image ID per lo store Docker di destinazione. Il formato Docker classico identifica il config, containerd può identificare il manifest. Il plan verifica sui byte entrambe le identità ammesse dall'archivio. L'ID di un altro run, un artefatto scaduto o un albero difforme richiedono una nuova selezione verificabile.
4. Completare `oldImage`, nome di servizio, nomi liberi per predecessore e candidato ritirato, tutte le reti, IPv4, alias funzionali, comando applicativo completo con gli argomenti nell'ordine effettivo e contratto HTTP. Le destinazioni di bind e le opzioni provengono dall'inspect del predecessore, vincolato al plan. I percorsi assoluti di inbox, journal, socket Docker ed eseguibile nsenter appartengono al profilo dell'ente. Usare una directory di journal privata del custode, separata dall'inbox scrivibile dal trasporto.
5. Qualificare la compatibilità del predecessore con lo schema e gli effetti di avvio del candidato esatto. Solo dopo questa verifica il custode può impostare `migration.rollbackCompatible` a `true`. Con `false`, plan e apply restituiscono `HELD / MIGRATION_ROLLBACK_BLOCKED` prima del caricamento o del fermo. Nel profilo pubblico i pin di esercizio e la compatibilità restano da compilare.

## Rilascio tramite esecutore

Il bootstrap A2 installa anche `module-release` dai blob dello stesso commit. Compilare `modules.onboarding` nel profilo privato. L’esecutore risolve ogni modulo dalla mappa installata e verifica il workflow dedicato `.github/workflows/<modulo>-module-release.yml`. Predisporre una directory padre di root per il journal, l’inbox del trasporto e l’eseguibile nsenter in custodia root. L’artefatto ZIP viene verificato al plan e di nuovo all’apply. [Profilo completo](privileged-executor.example.json) · [Bootstrap comune](OUF_PRIVILEGED_PIPELINE.md)

1. Avviare il workflow manuale sul branch predefinito protetto. Il job `intent` pubblica l’impronta della prima fase. Per ogni review scegliere **Review deployments → Approve and deploy** (D-074).
2. Il `plan` parte automaticamente. In **Annotations**, in cima alla pagina del run, leggere **Da approvare: apply**. Lo stesso riquadro mostra **Da approvare: migrate** al cancello e **Da approvare: rollback** per un ritorno. Se il testo è troncato, leggere **Cosa approvi** in testa al riepilogo del job precedente. Prima di approvare `apply`, confrontare l’impronta nel nome del job e verificare le righe **Immagine candidata** e **Immagine in esercizio da sostituire**. Il client segnala esplicitamente quando una versione precedente dell’esecutore omette entrambi gli ID. L’entrypoint di root verifica workflow, repository, ref, run, reviewer, fase e digest e ricalcola il piano sotto lock. I workflow invocano `sudo -n -- /usr/local/sbin/ouf-a2` e condividono il lock dell’installazione.
3. Con migrazione `dedicated` o `spring-flyway`, l’apply lascia il successore al cancello. La ricevuta `GATED` identifica CID, generazione, modalità di migrazione, piano e profilo. Il job `migrate` richiede una review con l’impronta di questa preparazione. Dopo la verifica della generazione esegue la migrazione dedicata oppure rilascia Spring, poi attesta la readiness. Con modalità `none` l’apply arriva direttamente a `READY`. [Workflow di rilascio](../.github/workflows/onboarding-module-release.yml)

Durante l’attesa della review di `migrate` il predecessore è fermo e conservato. Una review rifiutata, una generazione diversa o un’interruzione lasciano il journal all’owner per la riconciliazione. Il bootstrap conserva la regola sudoers unica per l’entrypoint senza argomenti.

## Contratto del plan e dell'apply

Per Onboarding, MCP, UDP e Ingestion, l’esecutore pubblica `candidateImageId` e `predecessorImageId` con il `plan` in stato `PLANNED` e con l’`apply` in stato `GATED` o `READY`. I valori provengono da `ci.imageId` e `oldImage` del piano di rilascio e hanno il formato `sha256:` seguito da 64 cifre esadecimali minuscole. Nei rilasci consecutivi, `oldImage` identifica il predecessore verificato tramite la ricevuta firmata del rilascio precedente quando il pin iniziale è superato. In recupero gli ID provengono dal piano originario identificato da `sourcePlan`.

Il plan effettua letture locali di archivio, Engine, PID 1 e readiness, senza scritture del modulo. La risposta `PLANNED` contiene `planSha256` e il piano redatto. L'impronta copre profilo, provenienza CI, digest del frame del predecessore, generazione e richiesta di creazione. L'apply ricalcola il piano sotto lock. Copia il payload in un file temporaneo privato verificato sullo stesso stream, carica l'immagine e rilegge image ID e label prima dello stop.

L'apply ferma il vecchio CID, scollega le reti e lo rinomina. Crea una sola volta il candidato con nome di servizio, Config, HostConfig, bind mount, comando e binding di rete del predecessore. Imposta l'image ID verificato. Confronta l'inspect con la baseline prima dello start e verifica reti e configurazione al cancello. Mantiene ENV e label del container anche quando l'immagine ha nuovi valori predefiniti. Ogni delta applicativo causa `HELD`.

La prima versione supporta il cancello storico con trap USR1, restart policy `no`, bind mount espliciti e IPv4 su ogni rete. Per una riallocazione, richiede gli IP originari e conserva gli alias. Docker assegna MAC, identificativi di collegamento e nome DNS breve del nuovo CID. Il passaggio `OomKillDisable` da default nullo a `false` nella CREATE viene controllato per fase con API 1.44. [Regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md) · [Precedente del confronto per fase](OUF_MCP_IMAGE_SWAP.md)

| Modalità | Comportamento |
|---|---|
| `none` | Verifica il gate e rilascia il processo applicativo. |
| `dedicated` | Esegue nel candidato l'argv approvato con Docker exec. Richiede exit code zero e ricontrolla PID 1 e handler prima del segnale. |
| `spring-flyway` | Onboarding esegue Flyway durante l'avvio Spring, dopo il segnale. La transizione a readiness completa la verifica di avvio. |

Prima di ogni rilascio il modulo verifica CID, image ID, frame, argomenti del PID 1, eseguibile della shell e handler USR1. Registra l'intento durevole prima dell'unico segnale alla generazione. Per Onboarding verifica quindi Java con comando esatto e `GET /actuator/health/readiness` con HTTP 200 e `status` di primo livello uguale a `UP`, nello stesso namespace di rete e sulla stessa generazione. Come nel task-20c, `acceptStatus` definisce i codici accettati e `jsonStatus` è opzionale per servizi con risposta vuota. [Upgrade storico Onboarding](../scripts/upgrade-onboarding-wide-20261108.py)

## Readiness HTTP e HTTPS

Senza `readiness.tls` la sonda esegue la GET HTTP su `127.0.0.1` nel namespace di rete del container. Per un listener HTTPS, aggiungere al profilo privato l'oggetto `readiness.tls` con questi campi.

| Campo | Significato |
|---|---|
| `address` | IPv4 assegnato al modulo in una delle voci `networks` del profilo. La sonda apre qui la connessione TCP sulla porta `readiness.port`. |
| `serverName` | Nome DNS atteso nel certificato del server, usato anche per SNI e per l'intestazione HTTP `Host`. La connessione per IP evita la dipendenza dal DNS del container. |
| `caFile` | Percorso assoluto sull'host del file PEM delle CA fidate per questa sonda. |
| `clientCertFile`, `clientKeyFile` | Per mTLS, indicare entrambi i percorsi assoluti sull'host della catena client PEM e della relativa chiave PEM leggibile senza passphrase. Per la sola autenticazione del server, omettere entrambi. |

L'esecutore passa i riferimenti via stdin. Poiché `nsenter --net` conserva il filesystem dell'host, il processo della sonda apre direttamente i file con i permessi dell'esecutore. La chiave resta sull'host e il suo contenuto non passa negli argomenti, nell'ambiente o nei log.

La sonda richiede TLS 1.3 o successivo e verifica catena e nome prima di inviare la GET a `readiness.path`. Ogni tentativo ha un timeout socket di 2 secondi e un limite complessivo di 4 secondi. Un errore TLS, file illeggibili o un corpo superiore a 65.536 byte danno esito non pronto. Un redirect restituisce il primo stato 3xx e fallisce il controllo `acceptStatus`. I criteri `acceptStatus`, `jsonStatus` e il numero di tentativi valgono per entrambi i trasporti.

## Ricevute e ritorno

Una ricevuta `READY` identifica piano, entrambi i CID e readiness. Un errore dopo l'intento di stop mantiene lo stato di rilascio `HELD`. Il modulo ferma e isola il successore conosciuto, riconcilia anche distacchi parziali, ripristina nome, reti, IP e alias sul CID originario e controlla configurazione e readiness. Il predecessore riavviato ha una propria generazione al cancello e riceve un proprio segnale. La ricevuta riporta `rollback: ROLLED_BACK`, `restoredCid` e `predecessorReadiness: UP` solo a ripristino verificato. I dati applicativi e le registrazioni già persistite seguono la compatibilità qualificata nel profilo.

Il journal conserva baseline privata, intenti, CID creato e `receipt.json` nella directory del digest consumato. L'esecutore conserva anche le risposte di rifiuto antecedenti al consumo. Un crash, un nome occupato da un CID incerto o un ritorno incompleto richiedono riconciliazione del journal con lo stato Docker. In questi casi mantenere l'esclusione e sottoporre il recupero all'owner. Un segnale dall'esito incerto non viene ripetuto. La prova funzionale D-071 di cataloghi, proposta MCP e conferma THS segue il rilascio. [Registro della configurazione](CONFIGURATION_REGISTER.md)

## Prova portabile

```text
python -B -m unittest discover -s tests -p test_module_release.py -v
python -I -B tests/test_vps_workflows_manual_only.py -v
```

Le fixture costruiscono un archivio sintetico e simulano Engine, processo e HTTP. La suite opt-in con `OUF_MODULE_RELEASE_NATIVE=1` verifica in CI il pacchetto Docker locale, il fermo al cancello, la migrazione dedicata e la readiness HTTP di un processo Java. [Suite nativa](../tests/test_module_release_native.py)

## MCP e ritorno governato

Per R-059 la lista chiusa degli argv `dedicated` contiene solo `["/usr/local/bin/ouf-mcp","migrate"]` per il modulo `mcp`. Per ogni altro modulo è vuota. Il confronto comprende eseguibile, numero, ordine e contenuto degli argomenti. Estendere la lista richiede una modifica di codice con review. Il processo di migrazione eredita dal candidato la connessione individuata da `migration.database.urlEnv` (`MCP_DATABASE_URL` nel profilo MCP). Per avviare il comando con Docker exec l'esecutore usa solo l'argv ammesso, senza leggere il valore della variabile.

Con l'esecutore aggiornato, avviare la sola fase `plan` del workflow di rilascio del modulo per verificare il profilo installato sul VPS. Un argv fuori lista dà `MIGRATION_COMMAND_NOT_ALLOWED` prima della produzione del piano, anche senza delta. Il diagnostico contiene solo il codice. Questo rifiuto è l'unica eccezione di parità del 58q-i rispetto a `6ae7001a`.

Il profilo MCP identifica il PID 1 con `gate.executable` e l'intero argv con `gate.command`. Per la PR #90 il processo atteso è `/usr/local/bin/ouf-mcp server` e la readiness è un GET di `/health/ready` con stato 204. Le label di revisione del publisher e della sorgente seguono i commit verificati. Le altre label provengono dal predecessore. [Profilo MCP](../config/module-release/mcp.example.json)

1. Nel profilo di trasporto compilare la sezione `ci` con la testa revisionata di `release/mcp-sprint-02`, il suo albero e il commit del publisher. La variabile di environment `MCP_RELEASE_TRANSPORT_PROFILE` indica il percorso assoluto del JSON leggibile dal trasporto. È sufficiente un JSON con la sola sezione `ci`. Eseguire il trasporto manuale indicando run e artifact ID. La pipeline verifica la PR #90, il workflow `ci.yml`, l'appartenenza di `acquisition-mcp-image-<runId>` al run riuscito, l'albero del commit testato e quello della testa revisionata. [Workflow di trasporto](../.github/workflows/mcp-release-artifact-transport.yml)
2. Il lettore comune verifica il digest GitHub dello ZIP e l'identità Docker/OCI. L'adattatore legge i cinque payload R-033, controlla `SHA256SUMS`, associa `source-commit.txt` al commit testato e verifica i blob dell'immagine. Conservare la ricevuta del trasporto protetto. Copiarne `transportSha256`, run, tentativo, artifact ID e digest ZIP nel profilo privato `modules.mcp` e selezionare l'image ID dello store fra quelli verificati. Il digest del trasporto lega i byte anche alle coordinate che il publisher omette nello ZIP.
3. Compilare reti, alias, indirizzi, CID PostgreSQL atteso, socket Unix **nel container PostgreSQL**, versione iniziale e percorsi dell'installazione. Ruolo, database e porta si ricavano dalla URL dichiarata dal servizio. Il lettore verifica l'host su una rete condivisa con quel CID ed esegue `psql` in una transazione repeatable-read, read-only, con orario UTC. Il journal MCP conserva storia SQL e impronte degli oggetti di schema. I campi immutabili del container vengono riletti dal predecessore e verificati attraverso il digest del frame originale.
4. Per la PR #90 configurare `mode: none` e `migrations: []`. Dopo la qualifica privata di compatibilità, impostare `rollbackCompatible` a `true`. Avviare il workflow con `return_plan` vuoto. Il riepilogo del plan espone l'elenco ordinato delle migrazioni, il suo SHA-256 e le impronte di schema e database. L'apply approvato ricontrolla il database prima dello stop, al cancello e dopo il 204. [Workflow MCP](../.github/workflows/mcp-module-release.yml)
5. Per un rilascio additivo con nuove versioni configurare `mode: dedicated`, l'argv MCP indicato sopra e `migrations` come lista di oggetti con `version` consecutiva e `checksum` SHA-256 della migrazione revisionata. Acquisire `targetSchemaSha256` dalla qualifica della stessa immagine sullo schema di partenza, con lo stesso lettore. Il digest è calcolato sull'array ordinato dei digest delle descrizioni di relazioni, colonne, vincoli, indici, viste, trigger e routine. L'apply lascia il candidato al cancello. La review `migrate` è legata anche a CID, generazione e plan. Prima del comando si verifica la fotografia iniziale. Prima di USR1 e alla readiness devono risultare presenti gli oggetti precedenti, l'intera storia iniziale con i timestamp, la coda esatta di versioni e checksum e lo schema finale qualificato.
6. Per il ritorno da `READY` avviare un nuovo dispatch con `return_plan` uguale al digest del plan originale e approvare il job `rollback` del nuovo run. Il mandato verifica il predecessore conservato e il frame della generazione immediatamente successiva. Prima di fermare il candidato, il lettore confronta di nuovo storia e schema con la fotografia iniziale. Se differiscono, la ricevuta riporta `HELD / DATABASE_CHANGED`, il lock resta acquisito e decide l'owner. La stessa condizione protegge il ritorno automatico dopo un errore. Il ritorno riuscito registra `ROLLED_BACK` dopo il controllo del PID 1 e del 204 sul CID originale. Backup e restore dei dati seguono R-041. [Precedente R-033](OUF_MCP_IMAGE_SWAP.md)

La suite portabile usa lo ZIP nel formato R-033 e verifica i mandati sulle fasi. Il job nativo opt-in usa un processo Go al cancello e un PostgreSQL temporaneo per verificare variazioni della storia e dello schema. [Qualifica GitHub-hosted](../.github/workflows/privileged-executor-native.yml)

## Delta di configurazione

Il custode abilita il ritorno approvato per un rilascio con migrazione `none` impostando `readyReturn: true` nel profilo, oppure approvando un `configDelta` effettivo. Il piano lega il CID del predecessore, la baseline e la richiesta CREATE. La label `ouf.release.plan` usa uno slot di 64 zeri nel calcolo del digest e contiene il digest approvato nella CREATE. Il ritorno usa un nuovo dispatch con `return_plan` e la review del job rollback. Sotto il lock comune ogni digest consumato da `apply` o `migrate` identifica un solo run. L'intento di ritorno chiude la migrazione e il segnale forward. Nei profili con questo contratto l'esecutore verifica identità del predecessore, generazione e isolamento del candidato, e compatibilità dichiarata se lo schema può essere cambiato. Con il binding `database` in modalità `none`, il confronto con la fotografia iniziale precede lo stop. Durante la ripubblicazione l’esecutore conserva una copia privata di READY prima della firma e verifica la firma sulla ricevuta recuperata. La ricevuta di ritorno conserva il primo HTTP approvato del predecessore.

Il ritorno cerca il CID approvato al nome del servizio e al nome di custodia. Confronta il frame con il digest del piano e riconcilia i candidati tramite la label del run e i nomi riservati. Prima dello stop verifica di nuovo il CID, il frame stabile e la generazione. Se un riavvio avviene tra l’ultimo inspect e lo stop per CID, il controllo successivo dà `HELD`. I nuovi apply conservano anche gli endpoint originali nel record privato `return-frame.json`. Questa seconda copia permette di ricostruire il frame approvato se si perde la baseline privata dopo un distacco. Le prove di generazione e di invio servono a distinguere i riavvii e a limitare il segnale a uno per epoca.

`configDelta.env` applica il confronto fra `before` e il valore del predecessore per i nomi in `envAllowlist`. I bind aggiunti richiedono sola lettura e SHA-256, gli alias una rete già presente. Al cancello l’esecutore verifica il digest del file montato dal candidato. Il piano e la ricevuta includono `configDeltaSha256`. La review identifica per digest gli alias, le reti e le destinazioni dei bind. Per ogni ENV mostra il nome validato e il digest del valore precedente. Quando `SPRING_FLYWAY_ENABLED` è l’unica variabile del delta ed è inclusa in `showValues`, la review può mostrare per il solo valore successivo l’assenza oppure uno dei letterali pubblici `true`, `false`, `enabled`, `disabled`.

DN-L1-6 valuta la derivazione di ciascun campo pubblicato. La classificazione usa i nomi di campi credenziali, le grammatiche dichiarate di parametri, ENV e opzioni, i riferimenti `*_FILE`, i bind con pin privato e i file di chiavi. Usa HMAC-SHA-256 anche per i documenti composti che includono questi input. Una struttura ambigua è privata. L’ammissione rifiuta credenziali inline nel delta con `CONFIG_DELTA_INLINE_SECRET`. Nomi ENV approvati, CID, nomi dei job e codici diagnostici restano pubblicabili in base alla loro origine. Il digest pubblico del piano copre la proiezione già protetta da HMAC, indicata da `fingerprintRun` nei piani di modulo. I piani senza segreti conservano i digest di riferimento.

| Eccezione alla parità byte per byte | Prova |
| --- | --- |
| `requestSha256`, `oldFrameSha256`, `profileSha256` e il conseguente digest del piano con una credenziale nel predecessore, anche in `HostConfig.LogConfig` | `DEP-58QL-01` |
| Pin di `READ_TOKEN_FILE` e degli altri file con pin privato in `installReview.binds`, più il corrispondente `bindCustody` | `DEP-58QL-02` |
| Lati `before` e `after` del manifesto dell’installer per i profili che includono segreti o pin privati | `DEP-58QL-04` |
| Impronte degli argv del predecessore e candidato nella review di `removeArgs` con input privati | `DEP-58QL-06` |
| Digest di approvazione del piano di migrazione che include input privati | `DEP-58QL-07` |
| Impronte dei record del journal nella proposta di recupero, incluso il frame privato storico | `DEP-58QL-08` |
| `configDeltaSha256`, impronte della review del delta e del frame successore nelle ricevute con input privati | `DEP-58QL-09` |
| Impronta di un file gestito che è anche una sorgente dichiarata di segreti o chiavi, indipendentemente dal nome del file | `DEP-58QL-10` |
| Digest di profilo, CREATE e frame della prima installazione con un riferimento `*_FILE`, compresi intent e prova di isolamento | `DEP-58QL-12` |
| `requestSha256` dei worker MCP di retention nel journal di un rilascio con input privati, anche quando il recupero lo include nella review | `DEP-58QL-15` |
| Prima installazione, eccezione rispetto al 61e. Un `readiness.path` fuori dalla grammatica `^/[A-Za-z0-9._~/-]*$` dà `READINESS_PATH_INVALID` prima del piano. Il diagnostico omette il valore. Rimane il controllo sul prefisso `//`. | `DEP-58QM-04` |

Il confronto con il frame del predecessore usa l’algoritmo del piano che ha emesso la ricevuta. Per `6ae7001a` e le ricevute storiche prive di `fingerprintRun` verifica lo SHA-256 originale. Nei nuovi piani con input privati usa HMAC legato al run. Un flag `--password` isolato conserva la parità senza chiave. Se un file gestito è dichiarato in `readiness.tls.clientKeyFile`, il manifesto protegge con HMAC entrambi i lati presenti. Prove `DEP-58QM-01`, `02` e `03`.

D-080 e D-082 conservano gli algoritmi dei pin di filiera per ID e digest delle immagini, digest di artefatti e archivi (incluso `archiveSha256`) e checksum Flyway. L’origine di filiera giustifica l’esclusione. Un file proveniente da un bind di segreti o da `*_FILE` usa HMAC anche se il campo porta il nome di un pin di filiera. Una credenziale nei default OCI o nell’archivio è un difetto di filiera D-058. `DEP-58QL-03` verifica l’identità dei pin con un archivio sintetico.

Il custode preleva dal deposito dei segreti una chiave da 32 byte casuali per installazione e imposta `fingerprintKeyFile` alla radice del profilo privato A2. Installer e dispatcher usano lo stesso file regolare di root con modo 0600 in una directory privata 0700. Il percorso e la chiave restano nella custodia privata. La lettura avviene solo quando serve un HMAC. L’esecutore lega l’impronta a modulo, run e campo, con nome e lato per le ENV. Recupero e ritorno riusano il run approvato. L’invocazione diretta lega repository, run e tentativo CI. Il manifesto dell’installer lega commit, run CI e percorso relativo del file gestito.

Per ruotare la chiave, concludere i piani e i ritorni pendenti che la usano, verificare il predecessore per la nuova baseline e registrare nel deposito privato la corrispondenza fra chiave e journal. Sostituire il file con rinomina atomica sotto lock esclusivo dell’installazione. Ricalcolare e approvare i nuovi piani. Usare la chiave in custodia per la verifica storica. I journal approvati con le precedenti chiavi per modulo richiedono la custodia della chiave originaria e dell’esecutore che li ha emessi.

Con binding `database`, dopo una ricevuta `READY` la perdita di `database.private.json` dà `HELD / DATABASE_BASELINE_MISSING` prima di altri effetti Docker. Prima di `READY` il ritorno approvato verifica identità del predecessore, recinzione del candidato e compatibilità con un’eventuale migrazione anche quando manca la baseline.

Il comando di migrazione rimane in `migration-plan.json`. Questo file, `baseline.private.json` e `return-frame.json` restano nella custodia di root (file 0600, directory 0700). La review della migrazione pubblica versioni, checksum e digest. Risultati e ricevute trasmessi dal dispatcher, stdout/stderr, riepilogo, notice e artefatti dei workflow sono output pubblicati.

## Prima installazione (`module-install`)

Il custode completa `modules.<modulo>.install` nel profilo A2 privato. La voce del modulo fornisce nome del container, gate, readiness, reti, socket, nsenter, CI, inbox e journal. Usare un UID numerico positivo, ed eventualmente un GID e gruppi supplementari numerici. Ogni dato persistente richiede un bind. Ogni destinazione dichiarata in `Config.Volumes`, compreso `/tmp`, richiede un bind o un tmpfs esplicito. [Sezione di esempio](module-install.example.json)

Gli antenati delle sorgenti sono directory in custodia root. Il mount RO ordinario richiede una sorgente di root. Per le directory condivise scritte dallo stesso UID del servizio usare la custodia esplicita `dirRo` descritta nella procedura Gateway. Un bind RW ammette anche l’UID del servizio e la scrittura di gruppo con un GID dichiarato. Per i file RO fissati per contenuto indicare `sha256`. Il valore di una variabile `*_FILE` coincide con la destinazione di un bind RO. Il custode inserisce solo configurazione pubblicabile nelle altre variabili. Prima dell’apply acquisisce una copia coerente dello store, inclusi i writer che lo condividono. [Registro di custodia](CONFIGURATION_REGISTER.md)

1. Dopo il trasporto dello ZIP per digest, avviare il workflow manuale con il solo `module`. Il plan legge il pacchetto locale e verifica l’assenza del servizio, la disponibilità dei binding e la custodia dei file. Il riepilogo mostra destinazioni e modalità dei bind, i digest dichiarati e i nomi delle variabili.
2. Confrontare l’annotazione **Da approvare: apply** con il job protetto. Il digest copre l’intera richiesta CREATE con 64 zeri nella sola label autoreferenziale `ouf.install.plan`. L’apply sostituisce gli zeri con il digest approvato e registra l’impronta della richiesta effettiva prima della CREATE. La ricevuta READY lega CID, immagine, generazione e risposta HTTP. Il puntatore storico è `module-<modulo>.installed`.
3. Per un’interruzione prima dell’intento usare un plan nuovo. Dopo l’intento indicare `resume_plan` con il digest originale. Il plan verifica il CID per nome, immagine e label. Un esito `CREATE_UNCERTAIN` richiede riconciliazione in lettura nel journal e nell’Engine. Con CID riconciliato, una nuova review consente l’avvio al cancello o la verifica della readiness. Il claim durevole precede il segnale.
4. Per isolare il candidato indicare `return_plan` con il digest originale e approvare `rollback`. Il journal conserva il CID anche dopo il fermo, il distacco delle reti e la rinomina in `install.failedName`. Dopo un errore di readiness l’apply registra il fallimento e tenta lo stesso isolamento. Il recupero dei dati applicativi usa la cattura dello store.
5. Per il primo aggiornamento ordinario fissare `oldImage` a `imageId` della ricevuta, preparare i pin del nuovo ZIP e i nomi di custodia liberi e usare il workflow `module-release` del modulo. La linea A inserisce il nuovo servizio nella guardia di boot coordinata, con gate, dipendenze e sonda del relativo profilo.

Per il 58q, il contratto della libreria richiede di passare le radici del delta e i percorsi privati del modulo a `validate_bind(entry, roots, profile=profile)`. La forma a due argomenti accetta una mappa con `bindRoots`, `journal`, `inbox` e `dockerSocket`. Una lista priva del contesto privato dà `BIND_POLICY_REQUIRED` per una sorgente altrimenti ammessa. Dopo la composizione del delta, `check_file_env(env, mounts)` verifica i riferimenti `*_FILE` contro le destinazioni RO del frame risultante.

La verifica della CREATE precede la registrazione del CID, anche nel recupero dalla label. Config eredita i default dell’immagine verificata. L’inspect Linux API 1.44 può materializzare l’hostname dal CID breve, il conteggio zero dei tentativi di restart, raccolte vuote o nulle, la propagazione privata dei bind e i default Engine elencati in `HOST_DEFAULTS`. I mount si confrontano per destinazione e gli alias per nome. A container fermo il NetworkID può essere vuoto. Dopo lo start si verificano ID della rete e IPv4 assegnata. Docker alloca le MAC. Un limite risorse diverso, un’opzione host sconosciuta o un default del daemon fuori dal profilo riconosciuto danno `HELD`.

Un diniego sul frame o sulla generazione lascia il candidato nella posizione osservata. Per isolare dopo il fallimento del gate o della readiness, l’esecutore rilegge intento, CID, frame e generazione prima di registrare l’intento di isolamento. La readiness del modulo passa da `contract.validate(profile)` sia nel bootstrap sia nel mandato. Il contratto e la sonda comuni del 58k introducono insieme la validazione e l’esecuzione TLS.

Prima del claim `USR1`, il cancello registra in `gate-run.json` il CID, `StartedAt`, il contatore di restart, il digest completo della generazione e il digest dei campi del frame che sopravvivono allo stop. Se il processo esce dopo il segnale, l’apply restituisce `HELD`. Il rollback approvato verifica quelle prove, il claim del segnale e gli endpoint previsti dalla CREATE. Se coincidono, scollega il CID già fermo e lo rinomina in `install.failedName`, conservando il bind dati.

Anche alla ripresa da `park-intent.json`, il primo inspect interno a `park` verifica la generazione prima di decidere lo stop. Un cambio già visibile in quella lettura dà `HELD` prima di ogni effetto Docker. Resta una finestra tra l’inspect e il successivo comando per CID, perché l’API Engine esegue le due chiamate separatamente.

## Storage SeaweedFS e staging mediato · passo 13

Il [passo 13](../tools/privileged_executor/site_seaweedfs.py) usa
`scripts/install-ouf-a2.py`, profilo iniziale installato, `--profile-kind promotion`,
`--operation site-seaweedfs` e `--target-id` dell'host. Il processo root prende
i lock di 09. Il runner non riceve un comando amministrativo. Per ogni piano
conservare in privato input, digest e decisione. L'applicazione richiede
`--plan-sha256` e una review `ouf.site-seaweedfs-review.v1` dedicata al job,
al commit, all'host e al digest. Non riutilizzare i job dei predecessori.

### Profilo e mandato

1. Dichiarare il ruolo host `seaweedfs` e l'impronta esatta `sha256:…` nella
   voce `release.versions.seaweedfs`. Il mandato privato di 09 con fase
   `apply` lega seed, `networksReceiptSha256` di 10 e `pkiReceiptSha256`
   della pubblicazione installata di 11. Al primo avvio, 11 pubblica i file
   prima che il listener possa rispondere. Verificare storia, sigilli,
   CA, certificato, chiave e generazione installata. La prova completa
   `verify` di 11 resta necessaria per dichiarare READY il passo 11.
2. `volumeIds` associa `master`, `filer` e `volume` a tre volumi persistenti
   dedicati di 10, locali, con proprietario di servizio comune, modo 0700,
   percorsi e `backupRef` del profilo. Nessun altro writer o bind di modulo.
   `endpointId` individua il listener S3 interno HTTPS alla radice. Usare
   regione comune e `pathStyle` di ciascuna voce `storage.s3`. In modalità
   virtual host occorre anche il SAN esatto del bucket.
3. Per ogni ID S3 del listener, `policies` dichiara `instanceId`, `tenantId`,
   `actions` ordinate e `deleteOnly`. Associare un bucket a un solo client
   e tenant. Per UDP usare `s3Id` e GetObject, ListBucket e PutObject.
   Per lo staging identificare il Gateway dal bind esclusivo del riferimento
   S3 e dalla rotta di Onboarding, con GetObject e PutObject. Limitare
   DeleteObject alla sola chiave restituita da `probe_key`. Il profilo
   supportato colloca servizio S3 e client diretti sullo stesso host.
   MCP e Gateway possono risiedere su host diversi. Nessuna scrittura IAM.
4. Il custode prepara una radice `sessionRoot` dedicata tra i bind root,
   root 0700, separata da PKI e dati. Per ogni riferimento S3 depositare
   `<SHA-256 C4 del secretRef>.properties` con UID e GID del client, 0400.
   Formato locale proposto per l'integrazione con 16 e 20, quattro righe
   ASCII `nome=valore` per `accessKeyId`, `secretAccessKey`, `sessionToken`
   ed `expiresAt` UTC. Nessuna sessione condivisa. Proiettare il file solo
   sul target ro già dichiarato. `caTargets` indica per ID S3 la destinazione
   ro della CA del client di 11. Per i container già presenti verificare
   i mount effettivi. Per quelli da creare provare i mount all'installazione.
   Non montare radici, altre sessioni o chiavi del server.

### Interfaccia di custodia e prove

Sul nodo Linux predisporre `sessionRoot/weed` root 0555 con il digest
del profilo. Servono Python con `os.unshare`, procfs e la possibilità di
creare un namespace di rete e attivarne il loopback con `/usr/sbin/ip`.
Il piano a freddo verifica binario e volumi vuoti. Non crea il socket.
Con volumi occupati, directory privata preesistente o socket non
raggiungibile conservare lo stato per la riconciliazione.

Lo `start` approvato crea il custode locale e il socket Unix
`a2-seaweedfs.sock` nel journal, root 0600 con verifica del peer root in
entrambe le direzioni. Il listener TLS usa l'IP riservato da 10 in un
namespace separato. Una coppia veth lo collega al bridge verificato del
profilo senza aggiungere indirizzi al bridge. Nome del link, bridge,
prefisso e gateway sono vincolati nel digest della configurazione.
Nel namespace isolato avvia `weed server` come UID e GID dei volumi e
passa il binario verificato, certificato e chiave tramite descrittori.
Master, filer LevelDB e volume hanno directory distinte. La configurazione
privata `sessionRoot/a2-seaweedfs-private/s3.json` contiene chiavi interne
generate localmente e policy IAM per la coppia client e bucket. Il custode
usa l'identità di bootstrap solo sul backend privato.

Il protocollo C4 `ouf.site-seaweedfs-control.v1` confronta lo stato atteso
con l'inventario e lega ogni effetto a mandato, review, intento e marcatore.
Il custode serializza le richieste. `create` richiede assenza confermata da
HeadBucket e rilegge il bucket dopo la creazione. `policy` attiva il
collegamento tra sessione e identità IAM del solo bucket posseduto.
Ogni risorsa conserva in `createdBy` il digest dell'intento. Il custode
verifica la configurazione nativa e rifiuta sostituzioni o adozioni.

Il listener verifica token, scadenza, firma SigV4 e hash del corpo prima
di firmare la richiesta interna con l'identità confinata. Supporta GET,
HEAD, PUT e DELETE su oggetto e le letture di bucket per UDP. La prima
implementazione accetta PUT a corpo singolo fino a 64 MiB, chiavi con
caratteri URI non riservati e slash, senza multipart o firma streaming.
Verificare sul banco la compatibilità con le richieste dei client reali.

Per ogni effetto rileggere i vincoli sotto lock e registrare il marcatore
prima della richiesta. Su S3 usare SigV4 e TLS con CA, nome e leaf verificati
sulla stessa connessione. Per UDP verificare la regione con HeadBucket.
Verificare l'assenza della chiave, PUT con `If-None-Match: *`, GET con
confronto dei byte, SHA-256 e metadati, poi GET negato con `AccessDenied`
a ogni altro client. Rileggere l'oggetto prima della DELETE condizionata
all'ETag. Confermare l'assenza. Richiedere al provider la semantica delle
precondizioni e l'esclusività sulle chiavi di prova prima della qualifica.

La ricevuta privata C6 READY consegna in `dependencies` i parametri S3 di
16, il binding del Gateway e per 18 solo rotta Gateway, percorso, CA
e destinazione del token. Verificare separatamente il transito applicativo
e la precedenza delle proprietà al passo 22. Un passaggio conforme rilegge
le risorse e rinvia alla ricevuta senza ripetere il PUT.

Su interruzione conservare journal, sigilli e oggetti. Per piano e
applicazione di ripresa usare `--resume-plan-sha256` con il digest originale
e nuova review sul piano residuo. Accettare solo la transizione prevista.
La catena ricostruisce ogni tentativo con il suo `sessionsSha256` approvato.
Il piano residuo vincola le sessioni correnti anche dopo una riemissione.
Le identità di risorsa e sonda dipendono dal profilo e dalla configurazione
stabile. Un cambiamento delle sessioni tra piano e apply blocca l'effetto.
La ricevuta `UNCERTAIN` distingue rilettura completa, solo controllo
amministrativo e ultimo stato confermato. Conservare anche i sigilli.
Se un PUT ha perso la risposta, rileggere contenuto e metadati prima di
proseguire. Identità ambigua, effetto mancante dopo il marcatore o risposta
incompatibile richiedono riconciliazione del custode. Nessun retry cieco.

La suite `test_site_seaweedfs.py` esegue piano, review, applicazione,
custode e listener su loopback con backend simulato e, se presente,
con `weed` locale e gli stessi grant. In entrambi i casi simula il confine
privilegiato del sistema operativo. Il riavvio nativo del solo backend
su volumi temporanei lascia aperta la prova di ripristino congiunto.
Vedere il [registro D-065](CONFIGURATION_REGISTER.md).

## MCP D-129

Per MCP #143 usare la base osservata 029 e la coppia esatta `030_analysis_batch_usage.sql` e `031_analysis_table_draft.sql`. I due SHA-256 sono fissati nel contratto. Il profilo usa `mode: dedicated`, l'inventario contiguo e `targetSchemaSha256` dello schema qualificato. Il piano pubblica la coppia per la review di migrazione. Il workflow apre automaticamente la fase amministrativa di retention solo se l'esecutore pubblica una `retentionReview` valida. [Contratto](../tools/module_release/contract.py)

## T2 D-091

Per l'integrazione storica dopo il treno V, il profilo MCP T2 partiva dalla 029 e indicava in ordine 030–034. D-126 rinvia T2 a dopo l'E2E. Prima della ripresa, rinumerare le migrazioni T2 sopra la 031 di D-129 e qualificare di nuovo inventario, schema finale e binario. Il marker T2 `ci.sourceBranch: release/d091-t2-mcp` è vincolato dalla provenienza CI. Dalla 031 in avanti, quel marker richiede `migration.retentionAdmin032`. Anche le altre storie MCP dalla 031 mantengono l'obbligo, con la sola eccezione della coppia D-129 qualificata dalla base 029.

Compilare `migration.retentionAdmin032` con i ruoli, i passfile e i digest verificati per il binario MCP T2. Usare `ouf_mcp_maintenance_role` come `maintenanceRole`. La validazione richiede la storia contigua e i due overload governati. Semantic usa V27 dopo V25–V26. Eventuali migrazioni Onboarding T2 partono da V56 dopo V52–V55.

1. Completare prima i rilasci T2 di Semantic e Onboarding/THS. Predisporre il profilo privato dell’esecutore A2, il manifest MCP approvato, gli store e le identità TLS. Sostituire i segnaposto nei profili, rispettando i tipi richiesti (GID come stringa decimale, porte e coordinate numeriche CI come interi). Impostare `fingerprintKeyFile` alla radice della policy per i pin dei file privati. [Esempio di policy](privileged-executor.example.json)
2. Trasportare lo ZIP comune `gateway-authority-image-<run>` dal run CI revisionato. Il workflow accetta `gateway-iam-adapter` e `gateway-authority`. Le variabili `GATEWAY_IAM_ADAPTER_RELEASE_TRANSPORT_PROFILE` e `GATEWAY_AUTHORITY_RELEASE_TRANSPORT_PROFILE` indicano i profili di trasporto nell’environment protetto. Per entrambi i moduli usare gli stessi pin dello ZIP e una inbox comune. Copiare `manifestSchema` e `imageName` dal manifest governato del publisher. Il contratto comune verifica `manifest.json`, `SHA256SUMS`, `image.tar.gz`, provenienza e ID immagine. [Trasporto](../.github/workflows/java-module-artifact-transport.yml)
3. Con `module-install` installare prima l’adattatore IAM, poi l’autorità con `dispatchEnabled: false` nel suo JSON. Montare le due directory SQLite in RW con i gruppi effettivi degli store e usare file RO per JSON, manifest, TLS, `delegationKeyFile` e `secretFile`. Completare i riferimenti ai file del listener e dei client TLS secondo il contratto del publisher. Per l’eventuale mTLS verso Keycloak usare la coppia indicata nel JSON 55h. Riservare al probe una propria identità TLS. Il suo indirizzo è l’IPv4 del profilo, mentre il nome verificato coincide con il SAN DNS del listener. Attendere entrambe le ricevute `READY` con HTTPS 204 su `/health/ready`. [Adattatore IAM](../config/module-release/gateway-iam-adapter.example.json) · [Autorità](../config/module-release/gateway-authority.example.json) · [Prima installazione](../.github/workflows/module-install.yml)
4. Materializzare il bundle T2 con i due nuovi valori `services.bindings.ouf-gateway-analysis-mandates` e `services.ports.ouf-gateway-analysis-mandates`. Ricavare alias DNS e porta HTTPS intera dal piano legato da `planSha256` alla ricevuta `READY` dell’autorità. Verificare il binding sul CID della ricevuta, il SAN del certificato e la coincidenza con i valori in `gateway.values` della policy A2 installata. In caso di scostamento riconciliare la policy con il percorso di installazione governato prima dell’apply. Rilasciare il bundle con `gateway-release` e conservare la ricevuta per il ritorno. [Workflow Gateway](../.github/workflows/gateway-release.yml)
5. Trasportare MCP e integrare il [delta T2 spento](../config/module-release/mcp.t2.example.json) nel profilo MCP privato. Per ogni `before`, `null` richiede che la variabile sia assente. Se esiste, inserire il valore osservato sul predecessore. Nel valore JSON di `OUF_ANALYSIS_RUN_LIMITS` sostituire i segnaposto numerici con interi JSON e usare l’identità di installazione già approvata. Il manifest deve avere gli stessi byte del file montato dall’autorità. Usare `OUF_ANALYSIS_RUN_ENABLED=false` e `OwnerDedupQualified=false`. Con i pin di migrazione e la compatibilità D-080 del predecessore verificati, procedere con `plan`, `apply`, `migrate`, `mcp-retention-admin-032` e `analysis-retention-once` secondo il piano MCP approvato. [Workflow MCP](../.github/workflows/mcp-module-release.yml)
   La fase amministrativa esegue `migrate-analysis-retention-032`. L’installer revoca e verifica l’assenza di `DELETE` e `TRUNCATE` per il ruolo applicativo sulle tre tabelle di retention. Se il ruolo applicativo è proprietario dello schema e delle tabelle, serve un amministratore con i diritti necessari alla revoca e alla verifica. L’esito `UNVERIFIED` blocca la fase e il batch. Conservare il journal e il CID per la riconciliazione con il DBA. Approvare `analysis-retention-once` solo dopo `VERIFIED` e la ricevuta `retention-admin-032.json` legata al digest del piano.
6. Eseguire la qualifica IAM e il PET C. Dopo l’approvazione del profilo misurato e delle verifiche D-098, applicare il [delta di attivazione](../config/module-release/mcp.t2-activation.example.json) con la stessa immagine. Aggiornare in sede `ci.imageId` e `oldImage` all’ID T2 verificato, conservare gli altri pin CI e usare nomi di custodia liberi. Il `before` di `OUF_ANALYSIS_RUN_LIMITS` deve coincidere byte per byte con il valore in esercizio. L’`after` cambia solo `OwnerDedupQualified` a `true`, insieme a `OUF_ANALYSIS_RUN_ENABLED=true` nell’altra ENV. Basare la migrazione di questa sostituzione sullo schema già applicato, con inventario di migrazioni vuoto. Coordinare l’apertura dei worker e di `dispatchEnabled` sul Gateway con l’attivazione MCP.

Per successivi rilasci dei servizi privati, completare `oldImage` con l’ID dalla ricevuta d’installazione e qualificare la compatibilità dello store prima di impostare `migration.rollbackCompatible: true`. I workflow espongono `plan`, `apply`, `migrate` se il candidato è `GATED`, e `rollback` con `return_plan`. [Workflow adattatore](../.github/workflows/gateway-iam-adapter-module-release.yml) · [Workflow autorità](../.github/workflows/gateway-authority-module-release.yml)

Per il ritorno chiudere dispatch e ammissioni e recintare i worker, mantenendo status e revoca durante la riconciliazione. Usare il digest approvato per il ritorno MCP e la ricevuta del bundle per il ritorno Gateway. Dopo il ripristino delle rotte, isolare le prime installazioni da ritirare con `module-install` e `return_plan`, prima l’autorità e poi l’adattatore. Conservare gli store e verificare il frame ripristinato. La [fixture offline](../tests/test_module_release_t2.py) prova l’ordine delle fasi, la risoluzione dei due placeholder, i delta MCP e il ritorno con Engine e APISIX simulati.

Il listener `gateway-analysis-batch` usa il quarto comando dell’immagine comune Gateway. Seguire il [runbook di laboratorio D-116/D-131](OUF_D104_MANDATE_INSTALLATION.md#laboratorio-d-116-prima-del-pet-c) per la prima installazione con `module-install`, il ritorno con `return_plan` del piano di installazione e l’opt-in del mandato. Per i successivi aggiornamenti usare [il workflow di rilascio del listener](../.github/workflows/gateway-analysis-batch-module-release.yml) e qualificare il ritorno al predecessore secondo il runbook.

## Adattatore southbound Gateway (D-115, M5–M6)

Il modulo `gateway-source-api` avvia il terzo comando dell'immagine governata del Gateway. Il punto d'uscita verso i verticali è `POST /internal/sources/v1/fetch`. Il percorso seguente usa sempre il branch predefinito protetto del repository deploy e un nuovo dispatch al primo tentativo. Nei comandi Bash impostare `DEPLOY_REF` a quel branch e le variabili `IMAGE_RUN`, `IMAGE_ARTIFACT`, `BUNDLE_RUN`, `BUNDLE_PR`, `BUNDLE_COMMIT` e `BUNDLE_ARTIFACT` alle coordinate revisionate.

1. Preparare [il profilo privato A2 `modules.gateway-source-api`](../config/module-release/gateway-source-api.example.json) e il profilo di trasporto. Usare nomi liberi, rete privata, IPv4 e alias riservati. Usare lo stesso UID:GID non root dell'owner Onboarding e percorsi assoluti. Sostituire i segnaposto di porte, tentativi e coordinate CI con interi JSON. Configurare il `fingerprintKeyFile` nella policy A2. Lo store dell'adattatore è RW. I file RO con pin sono in custodia root, leggibili dall'UID o GID del servizio. La CA di `readiness.tls` serve alla sonda sull'host. La sonda usa la porta HTTPS del listener e verifica il nome DNS del certificato. Preparare la quota PostgreSQL e i binding Onboarding descritti sotto prima dell'apply. In caso di nuovo esecutore o nuovo profilo A2, usare il bootstrap governato prima dell'installazione.
2. Nell'environment `ouf-vps-privileged`, `GATEWAY_SOURCE_API_RELEASE_TRANSPORT_PROFILE` indica il profilo di trasporto e `MODULE_RELEASE_INBOX` l'inbox comune. Fissare `manifestSchema`, `imageName` e le coordinate allo ZIP `gateway-authority-image-<run>` revisionato, come per authority e IAM adapter. Dopo l'approvazione del job `transport`, conservare la ricevuta e lo ZIP per digest. Confrontare i pin del profilo A2 con la ricevuta e l'ID Engine in `verifiedImageIds`.
3. Lanciare `module-install`. Controllare il plan con i bind, l'UID, il comando selezionato nel profilo e il digest. Approvare `apply <digest>` nell'environment protetto. Attendere la ricevuta `READY` e conservare CID, image ID, plan e frame. Verificare HTTPS 204 su `/health/ready` e il corpo vuoto. `migration.mode: none` riguarda il modulo. La quota condivisa è un prerequisito separato.
4. Materializzare il bundle APISIX dal publisher Gateway revisionato con `--include-source-api` e, per la linea conversazione, anche `--include-source-api-conversation`. Questi flag appartengono alla preparazione del bundle. Il dispatch di `gateway-release.yml` riceve le coordinate dell'artefatto CI già composto. Controllare che i valori privati del bundle risolvano l'alias e la porta del CID `READY`, con il trust TLS corrispondente. Approvare `apply <digest>` dopo il plan e conservare la ricevuta del bundle per il ritorno.
5. Con il frame Onboarding predisposto come sotto, rilasciare la configurazione M6. Verificare nel plan l'immagine, i binding ereditati o aggiunti e le proprietà abilitate. Approvare `apply <digest>` e l'eventuale `migrate <digest>` solo secondo il contratto della revisione Onboarding. Dopo `READY`, verificare la prova prodotta da Onboarding alla revisione corrente del registro, il rinnovo e il riferimento alla credenziale in custodia. Il 204 da solo attesta la readiness. La prova funzionale V2 richiede una chiamata governata attraverso APISIX e il riscontro del verticale.

```bash
gh workflow run java-module-artifact-transport.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
  -f module=gateway-source-api -f source_run="$IMAGE_RUN" -f source_artifact="$IMAGE_ARTIFACT"

gh workflow run module-install.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
  -f module=gateway-source-api

gh workflow run gateway-release.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
  -f action=release -f sourceRun="$BUNDLE_RUN" -f sourcePr="$BUNDLE_PR" \
  -f sourceCommit="$BUNDLE_COMMIT" -f artifact="$BUNDLE_ARTIFACT"

gh workflow run onboarding-module-release.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF"
```

Per gli aggiornamenti dell'adattatore impostare `oldImage` dalla ricevuta del predecessore e i nuovi pin CI. Verificare la compatibilità dello store e della quota prima di un ritorno D-080. Il workflow ordinario ha un plan, un apply protetto e un rollback protetto per digest originale.

```bash
gh workflow run gateway-source-api-module-release.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF"
gh workflow run gateway-source-api-module-release.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
  -f return_plan="$SOURCE_API_RELEASE_PLAN"
```

Per predisporre la quota condivisa prima dell'apply, seguire [l'operazione governata `source-api-quota`](OUF_SOURCE_API_QUOTA.md).

### JSON privato dell'adattatore

Montare questo JSON come file RO fissato per SHA-256 e usare la stessa destinazione assoluta in `OUF_SOURCE_API_CONFIGURATION`. La sezione illustrativa `admission` del profilo di esempio va trasferita in questo JSON privato. Sostituire i segnaposto con i valori approvati e usare interi JSON per i parametri numerici. Usare percorsi assoluti interni al container. `activePublicationsFile` è un file dentro la directory condivisa, così il mount vede le sostituzioni atomiche. Per la modalità conversazione, predisporre anche il JSON della configurazione conversazione come file RO fissato e impostare `OUF_SOURCE_API_CONVERSATION_CONFIGURATION` alla sua destinazione assoluta.

```json
{
  "listenAddress": "<IPv4 privata del listener>",
  "listenPort": "<porta HTTPS come intero JSON>",
  "maxWorkers": "<numero di worker come intero JSON>",
  "requestTimeoutSeconds": "<timeout in secondi come intero JSON>",
  "fetchPath": "/internal/sources/v1/fetch",
  "admission": {
    "installation": "<identità installazione>",
    "issuer": "<issuer approvato>",
    "audience": "<audience dell’adattatore>",
    "scope": "<scope di ammissione dell’adattatore>",
    "workloads": {
      "INGESTION": "<client workload Ingestion>",
      "ONBOARDING": "<client workload Onboarding>"
    }
  },
  "receiptKeyFile": "<file container chiave HMAC delle ricevute>",
  "registryFile": "<file container registro dei binding>",
  "secretsDirectory": "<directory container custodia credenziali>",
  "trustDirectory": "<directory container trust store delle fonti>",
  "stateDirectory": "<directory container stato adattatore>",
  "tlsCertificateFile": "<file container certificato TLS del listener>",
  "tlsPrivateKeyFile": "<file container chiave TLS del listener>",
  "rateDatabaseFile": "<file container conninfo PostgreSQL della quota>",
  "activePublicationsFile": "<directory container prova di pubblicazione attiva>/<nome file prova>"
}
```

### Frame e proprietà Onboarding

| Sorgente host | Adattatore | Onboarding |
|---|---|---|
| Directory custodia credenziali | `dirRo` a `secretsDirectory` | RW alla destinazione di `custody-directory`. Onboarding scrive le credenziali per riferimento. |
| Directory prova di pubblicazione attiva | `dirRo` alla directory contenente `activePublicationsFile` | RW alla directory contenente `active-publications.output-file`. Usare lo stesso nome file sui due lati. |
| File registro dei binding | RO fissato, `registryFile` | Stesso file host in RO fissato, `active-publications.registry-file`. Onboarding legge solo `revision`. |

Le directory condivise hanno come owner l'UID Onboarding e antenati di root senza scrittura di gruppo o di altri. Usare directory in radici dichiarate, senza link simbolici nei percorsi di mount. `dirRo` abilita la custodia della directory con lo stesso UID dell'adattatore e crea un bind Docker RO che esclude i sottomount (`BindOptions.NonRecursive`). Il plan lega identità e permessi della radice del bind. Onboarding può aggiornare i file al suo interno, secondo il contratto del publisher. Il trust store delle fonti usa la normale custodia RO di root. Sostituire un registro fissato per contenuto richiede nuovi pin e la riconciliazione di entrambi i mount.

`configDelta` ammette aggiunte di file RO fissati per contenuto e modifiche ENV ammesse dal profilo. Il rilascio ordinario eredita i bind RW dal predecessore. Se mancano le directory RW, predisporre un nuovo frame Onboarding con un profilo di creazione aggiornato, attraverso il percorso governato dell'owner, prima di applicare il delta M6. `module-install` richiede un nome di servizio libero. La sezione `install` di un profilo di rilascio ordinario non modifica il frame del predecessore. L'esempio Onboarding resta quello del rilascio con predecessore. Per le installazioni dove i due RW sono già presenti, il delta revisionato può aggiungere il registro RO, il file token RO se assente e la configurazione Spring, con preimmagine osservata e allowlist.

Comporre le proprietà nella configurazione Spring privata revisionata. Nelle proprietà che rappresentano file o directory usare le destinazioni dei bind nel container Onboarding. Rendere il file token leggibile all'owner e custodirlo come segreto.

| Proprietà Spring | Valore per V2 |
|---|---|
| `ouf.onboarding.source-api.conversation-enabled` | `true` per la linea conversazione dopo il bundle con entrambe le inclusioni |
| `ouf.onboarding.source-api.time-zero-publication-enabled` | `true` per la pubblicazione time-zero |
| `ouf.onboarding.source-api.custody-directory` | Destinazione interna della custodia RW |
| `ouf.onboarding.source-api.workload-tenant` | Tenant workload approvato |
| `ouf.onboarding.source-api.gateway-base-url` | Origine HTTPS di APISIX prevista per Onboarding |
| `ouf.onboarding.source-api.token-file` | Percorso interno del file token RO |
| `ouf.onboarding.source-api.ingestion-service-principal` | Principal di servizio Ingestion approvato |
| `ouf.onboarding.source-api.schema-change-v4-enabled` | `true` per il percorso V4 |
| `ouf.onboarding.default-owner` | Owner applicativo predefinito approvato |
| `ouf.onboarding.source-api.active-publications.enabled` | `true` per la produzione della prova |
| `ouf.onboarding.source-api.active-publications.output-file` | File interno nella directory prova RW |
| `ouf.onboarding.source-api.active-publications.registry-file` | File interno del registro RO |
| `ouf.onboarding.source-api.active-publications.installation` | La stessa installazione di `admission.installation` |
| `ouf.onboarding.source-api.active-publications.refresh-seconds` | Intervallo approvato di al massimo 10 secondi |
| `ouf.onboarding.source-api.active-publications.lease-seconds` | Durata della prova in secondi secondo il contratto Onboarding, coordinata con il rinnovo e l'adattatore |

### Quota PostgreSQL condivisa

Revisionare la versione di `ops/source-api-rate-quota.sql` corrispondente all'immagine Gateway. La quota richiede un owner dedicato e i grant `USAGE` sullo schema ed `EXECUTE` sulle funzioni previste per il ruolo dell'adattatore. Verificare con l'owner database schema, funzioni, owner e grant prima dell'apply. Montare il conninfo privato nel solo adattatore con pin di contenuto. Conservare il riferimento all'approvazione e all'esito della verifica.

L'operazione `source-api-quota` usa il mandato dedicato e lo SQL fissato per digest. Il plan legge il catalogo. Approvare `apply` per il digest del piano e verificare la ricevuta prima dell'installazione dell'adattatore. [Prerequisiti, esiti e riconciliazione](OUF_SOURCE_API_QUOTA.md)

## Verticale mockup

1. Selezionare la PR revisionata di `GioNob/ouf-vertical-mock` e il run riuscito di `module-ci.yml`. Nel profilo privato di trasporto impostare `module: vertical-mock` e compilare `ci` con PR, commit, albero, run, tentativo, artifact ID, SHA-256 dello ZIP e image ID approvato. Nell’environment protetto, `VERTICAL_MOCK_RELEASE_TRANSPORT_PROFILE` indica il percorso del profilo e `MODULE_RELEASE_INBOX` la directory di pubblicazione. Avviare il trasporto manuale sul branch predefinito protetto e selezionare modulo, run e artifact ID. Dopo l’approvazione, il trasporto verifica l’artefatto `vertical-mock-governed-image-<runId>`, i due alberi, il manifest v1, i checksum, le label e l’identità Docker/OCI. Conservare lo ZIP originale per digest e la ricevuta. [Trasporto](../.github/workflows/java-module-artifact-transport.yml)
2. In `modules["vertical-mock"].ci` copiare dalla ricevuta `repository`, `workflow`, `pullRequest`, `sourceCommit`, `sourceTree`, `runId`, `runAttempt`, `artifactId` e `zipSha256`. Per `imageId` scegliere l’identità dello store di destinazione da `verifiedImageIds`. Conservare anche `publisherImageId`, `testedCommit`, `imageTag` e `archiveSha256` come evidenza. Usare la stessa inbox e un journal privato distinto. [Profilo di esempio](../config/module-release/vertical-mock.example.json)
3. Per la prima installazione con `module-install` (61e), completare `install` nel profilo privato. L’utente `10008:10008` accede alla directory dati tramite un bind RW e al dominio e ai due file token tramite tre bind RO. Il contratto v1 del mock non dichiara `VOLUME`, quindi l’esempio usa `tmpfs: []`. Se l’immagine qualificata dichiara una destinazione volatile, coprirla con un tmpfs esplicito. Dalla ricevuta del primo 204 acquisire il CID e l’image ID per `oldImage`. [Profilo di installazione](privileged-executor.example.json)
   Per il rilascio ordinario, completare nomi di ritenzione e binding di rete. Il plan e il ricalcolo dell’apply leggono dal predecessore le variabili elencate in `persistentPathEnv`. Per il mock è obbligatoria `OUF_MOCK_DATA_DIR`. Il percorso deve essere **la destinazione stessa** di un bind RW: una sottodirectory può essere, nel container, un link a uno storage volatile che l’inspect non vede, e dà `PERSISTENT_PATH_NOT_BIND_ROOT`. L’assenza di mount dà `PERSISTENT_MOUNTS_REQUIRED`, un percorso scoperto dà `PERSISTENT_PATH_UNCOVERED`, un bind RO dà `PERSISTENT_BIND_RW_REQUIRED` e un volume nominato dà `EXPLICIT_BIND_MOUNTS_REQUIRED`. Tutti fermano il rilascio prima dello stop.
4. Qualificare la compatibilità del journal e degli effetti d’avvio fra le due immagini prima di impostare `rollbackCompatible: true` nel profilo privato. L’esempio mantiene `false`. Avviare il rilascio manuale. Dopo `intent` e `plan`, confrontare le due immagini e approvare `apply <digest>`. Con `migration.mode: none`, l’apply trasferisce il servizio al candidato, apre il cancello per `/usr/local/bin/ouf-vertical-mock serve` e registra `READY` al 204 di `GET /health/ready` sulla porta 8080. [Rilascio ordinario](../.github/workflows/vertical-mock-module-release.yml)

Il binding di lettura `gateway-rest-json-v1` richiede upstream e rotta nel bundle revisionato di `ouf-api-gateway`. Il profilo privato risolve host e porta, il rilascio Gateway applica il bundle approvato e l’Ingestion usa il bearer di lettura tramite `credentialRef`. Token e rotte amministrative restano in custodia del banco di prova. Il rilascio del modulo abilita le prove V3 e V5 sul verticale. La loro esecuzione e la chiusura PET restano distinte dalla readiness. [Registro D-065](CONFIGURATION_REGISTER.md)
