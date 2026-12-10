# Installazione del mandato D-104 e finestra D-080

Il profilo versionato parte con `batchOptIn=false`. I binding privati vengono risolti sul nodo di preparazione con l’ambiente dell’installazione. Questo runbook prepara il rilascio Gateway, MCP e Authorization usando le rispettive procedure governate. L’installazione e la prova su infrastruttura richiedono la finestra operativa.

## Binding privati

Copiare [il profilo a riferimenti](../profiles/analysis-mandate-d104/references.json) nella custodia dell’installazione. Il profilo conserva solo nomi di riferimenti, secondo D-062 e D-058. Per ciascuna chiave di firma (`startKey`, `bindingKey`, `semanticReadKey`, `semanticDiscoveryKey`) scegliere esattamente un suffisso tra `Env` e `File`. Il formato `*KeyEnv` conserva nel JSON il nome della variabile del runtime. Con `module-install` usare le voci `*KeyFile` dell’esempio. Ciascuna punta a una variabile dell’ambiente di preparazione il cui valore è il percorso assoluto del file **nel container**. Usare quattro destinazioni distinte tra loro e dagli altri file. Il compilatore emette nomi o percorsi e il runtime legge il materiale di firma. Custodire chiavi e certificati fuori da PostgreSQL, dagli artefatti di rilascio e dalla telemetria. Passare a ogni servizio soltanto il proprio artefatto e i propri mount RO.

| Binding | Uso |
| --- | --- |
| `gatewayUrl` | Origine HTTPS del listener dedicato. MCP vi aggiunge il prefisso `/internal/analysis-batch/v1/`. |
| `mcpCertFile`, `mcpKeyFile`, `mcpCertSha256` | Identità client MCP. Il pin della foglia va al listener Gateway. `gatewayClientCaFile` contiene la CA che la verifica. |
| `authorizationUrl` | Origine HTTPS del servlet privato. Gateway vi aggiunge `/api/internal/v1/authorization/analysis-mandates/`. |
| `authorizationCertFile`, `authorizationKeyFile`, `authorizationGatewayCertSha256` | Identità client Gateway. Il pin va ad Authorization. Il bundle server `authorizationServerSslBundle` contiene l’identità server e la CA dei client Gateway. |
| `mcpGatewayCaFile`, `authorizationCaFile` | CA server usate rispettivamente da MCP e Gateway. Verificare i nomi DNS dei server sui certificati. |
| `mcpState*`, `rights*`, `semantic*` | Binding esistenti per prova MCP, autorità e Semantic. La prova MCP usa un’identità Gateway dedicata con il proprio pin. |
| `authorizationRights*` | Endpoint e bundle client per la valutazione dei diritti correnti dal servlet. Impostare il datasource del servlet sul writer autorevole. |
| `humanRelayCertSha256` | Pin distinto richiesto dal profilo Gateway v2. La rete concede accesso soltanto a MCP. La revoca usa il percorso MCP con bearer HUMAN previsto dal contratto. |

Il profilo produce i valori per il listener Gateway, l’ambiente MCP e le proprietà Spring dell’istanza privata Authorization. Per questa istanza usare l’overlay come `SPRING_APPLICATION_JSON` oppure integrarlo nella configurazione privata esistente. Il listener privato Authorization deve essere l’unico servlet con la proprietà del mandato abilitata. Il TLS termina nel servlet con `client-auth=need` e il pin viene verificato sul certificato fornito dal container TLS. Usare l’IPv4 privata per il listener Gateway. Le origini hanno un nome DNS coerente con il SAN e la porta del listener. Verificare la risoluzione DNS dai client e il binding ai soli indirizzi ACL.

```sh
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" validate
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" gateway --output "$D104_GATEWAY_CONFIG"
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" mcp --output "$D104_MCP_ENV_JSON"
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" authorization --output "$D104_AUTH_CONFIG"
```

Usare una directory POSIX di custodia privata esterna al repository. Il JSON MCP è una mappa di variabili per l’avviatore. Con opt-in disabilitato emette nove valori vuoti per cancellare eventuali configurazioni precedenti. Per la **prima attivazione** lasciare assenti dal frame MCP spento tutte le nove ENV `MCP_ANALYSIS_BATCH_*` elencate al passo 5. Tenere l’overlay vuoto fuori dalla configurazione MCP fino all’attivazione. Verificare l’assenza in ogni `docker inspect` raccolto al passo 5. Un valore vuoto già presente richiede una transizione governata fuori dal perimetro di questo rilascio. Fermarsi in quel caso. Il validatore verifica forma, completezza e separazione dei riferimenti risolti. Il preflight nella finestra verifica i file montati, le catene, i pin effettivi e i peer osservati.

## Emissione e rotazione

Usare OpenSSL 3 su POSIX. Generare la chiave sul lato che la usa, con generazione mai riutilizzata, e trasferire alla CA soltanto il CSR. Ripetere per `mcp-to-gateway` sul lato MCP e per `gateway-to-authorization` sul lato Gateway. Il parametro `--installation` è un’etichetta DNS breve approvata per il soggetto del certificato e va registrato insieme all’ID di installazione.

```sh
python -m tools.analysis_mandate_deploy.pki prepare --custody "$D104_WORKLOAD_CUSTODY" \
  --installation "$D104_INSTALLATION_CERT_LABEL" --role "$D104_ROLE" --generation "$D104_GENERATION"
python -m tools.analysis_mandate_deploy.pki issue --issuer-custody "$D104_ISSUER_CUSTODY" \
  --csr "$D104_CSR" --ca "$D104_ISSUING_CA" --ca-key "$D104_CA_PRIVATE_KEY" \
  --installation "$D104_INSTALLATION_CERT_LABEL" --role "$D104_ROLE" \
  --generation "$D104_ISSUER_GENERATION" --days "$D104_CLIENT_CERT_DAYS"
python -m tools.analysis_mandate_deploy.pki verify --key "$D104_CLIENT_KEY" \
  --cert "$D104_CLIENT_CHAIN" --ca "$D104_RECEIVER_CLIENT_CA" \
  --installation "$D104_INSTALLATION_CERT_LABEL" --role "$D104_ROLE"
```

L’emissione avviene sulla CA approvata, o tramite il suo normale servizio se la chiave è custodita in HSM. Richiedere la stessa estensione `clientAuth`, con `digitalSignature` e `CA:FALSE`. Riportare al workload la foglia e le eventuali intermedie in ordine PEM, con la foglia per prima. Il comando di verifica calcola lo SHA-256 DER della foglia. Inserire il pin risultante nel riferimento del ricevente, con la CA e i percorsi della generazione approvata. Conservare le due identità in custodie separate e verificare anche i certificati server dai chiamanti. Con più repliche usare la foglia approvata per la rispettiva identità per installazione, secondo il limite di un pin per ruolo.

Per ruotare, preparare una generazione nuova e ripetere la verifica con `--previous-cert "$D104_OLD_CERT"`, che rifiuta il riuso della chiave. Chiudere il dispatch batch e drenare le chiamate ammesse. Cambiare insieme i mount del chiamante e il pin del ricevente su tutte le repliche. Verificare hostname, catena e pin su ciascun collegamento, compreso il diniego con la foglia precedente. Riaprire dopo la verifica dell’ammissione corrente e della riconciliazione. Lasciare stabile la chiave di binding del Gateway durante questa rotazione TLS. La sua rotazione richiede un fence e la riconciliazione del lavoro a cui è ancora associata. Ritirare il materiale precedente secondo la policy della CA dopo la chiusura della finestra.

Il file `startKeyFile` del listener e la variabile privata selezionata da `--analysis-start-key-env` nel runtime APISIX devono avere lo stesso valore. Per ruotarli, bloccare nuovi avvii, drenare le prove di avvio pendenti e sostituire insieme file ed ENV prima di riaprire. Ruotare la chiave di binding solo dopo la chiusura delle ammissioni e la riconciliazione del lavoro legato alla chiave corrente.

## ACL dei due ricevitori

Applicare un frammento nftables sul ricevente di ciascun collegamento, anche per ogni replica. I peer sono indirizzi privati individuali osservati sull’interfaccia d’ingresso autorizzata. Per il Gateway sono gli indirizzi sorgente di MCP. Per Authorization sono gli indirizzi sorgente del Gateway. Garantire l’anti-spoofing sul segmento o sull’overlay, collegare solo i workload ammessi e preservare gli indirizzi sorgente. Usare porte e indirizzi dedicati senza pubblicazione Docker o wildcard di proxy. Installare il frammento nel namespace che vede tutte le connessioni al listener e verificare anche il percorso da altri workload sullo stesso host. Conservare i controlli dell’host e la verifica mTLS del ricevente.

Ogni frammento contiene una tabella `inet` per il traffico IP locale o instradato e una tabella `bridge` per i frame inoltrati fra porte della stessa bridge. Quando i container condividono la bridge, il traffico commutato a livello 2 può raggiungere il ricevente senza passare dagli hook `inet`. La catena con hook `forward` della famiglia `bridge` filtra quel percorso indipendentemente da `br_netfilter` e dai relativi sysctl. Per un percorso sulla stessa bridge impostare `*IngressInterface` al nome della bridge logica, letto da `meta ibrname`. Per un percorso instradato impostarlo all’interfaccia IP d’ingresso, letta da `iifname`.

Configurare, aprire e chiudere le due tabelle di ciascun ricevente applicando il frammento completo in una singola transazione nftables. La verifica richiede la stessa modalità per entrambe, oltre alle catene e alle regole previste. Se è installato un frammento precedente con la sola tabella `inet`, rigenerare il frammento di diniego, caricarlo con la procedura del passo 2 e verificare entrambe le tabelle prima di aprire la finestra.

```sh
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" gateway-acl --output "$D104_GATEWAY_ACL"
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" authorization-acl --output "$D104_AUTH_ACL"
nft --check --file "$D104_RECEIVER_ACL"
```

Inserire ciascun frammento privato nel ruleset caricato al boot con una direttiva `include` che usa il percorso assoluto esatto tra virgolette. Il caricatore del firewall deve precedere listener e container, con una verifica che ricarichi lo stesso frammento e con dipendenze di avvio che bloccano il servizio se il firewall fallisce. Verificare che anche gli applicatori della rete esistente preservino le tabelle D-104. Effettuare la prima prova con l’opt-in spento e entrambi i frammenti in modalità di diniego.

## Laboratorio D-116 (prima del PET C)

1. **T2 spenta e PKI.** Partire dalle ricevute T2 con l’autorità D-091 a `dispatchEnabled=false` e tutte le repliche MCP a `OUF_ANALYSIS_RUN_ENABLED=false`. Mantenere `batchOptIn=false`. Eseguire `pki prepare`, `pki issue` e `pki verify` per entrambe le identità seguendo la procedura sopra. Riportare i pin `mcpCertSha256` e `authorizationGatewayCertSha256` nei riferimenti privati e verificare SAN, catene e custodia degli altri canali TLS. Verificare che gli ingressi pubblici escludano listener D-104 e servlet privato, compresi prefissi e default backend.

2. **Recinti iniziali e gate SQL.** Bloccare gli avvii batch su tutte le repliche. Generare i due frammenti di diniego, verificarli con `nft --check` e installarli sui rispettivi riceventi con il caricatore nftables del sito. Usare un `include` assoluto per ciascun frammento nel ruleset di boot. Verificare il ruleset completo con `nft --check --file "$D104_BOOT_RULESET"` sul ricevente, poi usare `firewall verify` come sotto per rileggere il diniego persistente e quello vivo. Dopo le migrazioni additive MCP D-104 025–027, verificare l’identità del writer MCP e applicare il gate una sola volta prima di qualsiasi mandato. Conservare la ricevuta e rileggere la definizione. Richiedere `d104_new_analyses_gate = t`. La lettura confronta writer e definizione del gate e prova il diniego su un batch preesistente registrato. Predisporre tale caso sul writer di qualifica. La transazione della sonda termina con rollback. I piani legacy conservano la propria modalità.

   ```bash
   python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" gateway-fence --output "$D104_GATEWAY_FENCE"
   python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" authorization-fence --output "$D104_AUTH_FENCE"
   nft --check --file "$D104_GATEWAY_FENCE"
   nft --check --file "$D104_AUTH_FENCE"
   psql "service=$D104_MCP_WRITER" -X -v ON_ERROR_STOP=1 -f ops/d104/new-analyses-only.sql
   psql "service=$D104_MCP_WRITER" -X -v ON_ERROR_STOP=1 \
     -v system_identifier="$D104_MCP_SYSTEM_ID" -v database_oid="$D104_MCP_DATABASE_OID" \
     -f ops/d104/read-new-analyses-gate.sql
   ```

3. **Trasporto e prima installazione.** Usare lo ZIP `gateway-authority-image-<run>` pubblicato dalla CI Gateway qualificata con il quarto comando `analysis-batch`. Predisporre la policy A2 privata `modules.gateway-analysis-batch` e il profilo di trasporto a partire dall’[esempio](../config/module-release/gateway-analysis-batch.example.json). Registrare la policy col bootstrap governato se il modulo o il verificatore sono nuovi. Sostituire tutti i segnaposto con i valori approvati, convertendo porte, tentativi e coordinate CI in interi JSON. Usare la rete privata con IPv4 dedicata e alias nel SAN. Il comando è `python /app/entrypoint.py analysis-batch`. L’unica ENV del profilo di installazione, `OUF_ANALYSIS_BATCH_PROFILE`, punta al JSON Gateway compilato e montato RO. Montare con SHA-256 anche le quattro chiavi di firma e tutti i file TLS del listener e dei quattro canali. Usare file in custodia root leggibili dal servizio non root. Nella policy predisporre `fingerprintKeyFile` per la protezione dei pin nelle ricevute e in `readiness.tls` la CA server e l’identità TLS di sonda in custodia host. La sonda usa il namespace di rete del candidato e verifica il nome nel certificato. Verificare la compatibilità della sonda con il contratto TLS del listener pubblicato.

   Lo SQLite locale `store` è facoltativo e l’esempio lo omette. Se serve l’audit locale, configurare `store` nel JSON privato secondo il contratto del publisher, predisporre il DB operativo e montarne la directory in RW con permessi per l’UID:GID del servizio e per i file SQLite ausiliari. Approvare anche quel bind nel plan. L’audit autorevole del mandato risiede sul writer Authorization.

   Impostare `DEPLOY_REF` al branch predefinito protetto del deploy, `IMAGE_RUN` e `IMAGE_ARTIFACT` agli ID CI revisionati. Nell’environment `ouf-vps-privileged`, `GATEWAY_ANALYSIS_BATCH_RELEASE_TRANSPORT_PROFILE` indica il profilo di trasporto e `MODULE_RELEASE_INBOX` l’inbox condivisa. Approvare il job `transport` e conservare ricevuta e ZIP per digest. Confrontare i pin CI e l’ID immagine con il profilo A2.

   ```bash
   gh workflow run java-module-artifact-transport.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
     -f module=gateway-analysis-batch -f source_run="$IMAGE_RUN" -f source_artifact="$IMAGE_ARTIFACT"
   ```

   Con `batchOptIn=false`, tenere entrambi i recinti batch in diniego, nel
   kernel e al boot. Predisporre sul piano di controllo un endpoint
   Authorization mTLS dedicato, su una coppia indirizzo e porta distinta
   da quelle dei due listener batch. Esporre solo `GET /health/d104-readiness` con esito
   204 e verifica della credenziale client di sonda. Il percorso termina
   nel servizio di readiness. Il JSON privato di sonda contiene `url`
   HTTPS con quel path e nome nel SAN, `address` privato approvato e
   percorsi in custodia `ca`, `cert`, `key`. Eseguire la sonda dalla
   rete di controllo approvata. Il modulo apre una connessione TLS verso
   il solo endpoint di readiness.

   ```bash
   python -m tools.analysis_mandate_deploy.readiness_acl --profile "$D104_PROFILE" --probe "$D104_AUTH_READINESS_PROBE"
   ```

   Avviare quindi l’installazione.

   ```bash
   gh workflow run module-install.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
     -f module=gateway-analysis-batch
   ```

   Controllare il plan e approvare `apply <digest>` nell’environment protetto al primo tentativo. Conservare `READY`, digest del plan, CID, ID immagine e frame. L’installazione recintata usa `GET /health/live` su HTTPS con esito 204. La sonda mTLS Authorization dedicata deve essere positiva. `GET /health/ready` sul listener batch richiede i gate applicativi in fase di attivazione, compresa la verifica d’orologio sul canale `rights`. Verificare l’assenza di porte pubblicate.

4. **Prova del ritorno D-080 prima dell’opt-in.** Alla prima installazione non esiste la terna di immagini predecessore richiesta dal piano di finestra di `firewall close`. Chiudere quindi i due riceventi reinstallando con il caricatore nftables del sito, nel ruleset di boot e nel kernel, gli stessi frammenti di diniego `gateway-fence` e `authorization-fence` del passo 2, già verificati con `nft --check`. `firewall close` con piano e approvazione resta la procedura dei rilasci successivi. Mantenere gli avvii disabilitati in configurazione persistente e drenare o riconciliare il lavoro in volo. Applicare `fence-mcp.sql` sul writer MCP verificato. Usare `firewall verify` per rileggere i recinti vivi e di boot su tutti i riceventi e verificare `d104_batch_fenced = t` da `read-mcp-fence.sql`. Con il ruolo runtime, provare il claim worker e quello legacy sullo stesso ID batch di qualifica e registrare entrambi i dinieghi e zero fallback interattivi. Attendere zero lavoro in volo.

   ```bash
   psql "service=$D104_MCP_WRITER" -X -v ON_ERROR_STOP=1 -f ops/d104/fence-mcp.sql
   psql "service=$D104_MCP_WRITER" -X -v ON_ERROR_STOP=1 -f ops/d104/read-mcp-fence.sql
   ```

   Solo dopo questi riscontri usare il digest originale in `return_plan` e approvare `rollback <digest>` nell’environment protetto.

   ```bash
   gh workflow run module-install.yml --repo GioNob/ouf-deploy --ref "$DEPLOY_REF" \
     -f module=gateway-analysis-batch -f return_plan="$D104_INSTALL_PLAN"
   ```

   Alla prima installazione il listener non ha un predecessore. Verificare `ROLLED_BACK` sul CID della ricevuta `READY`, fermo, scollegato e conservato in `install.failedName`, con il nome del servizio libero. Il controller `rollback_window.py` verifica il ripristino di tre immagini predecessore e si applica ai rilasci successivi. Nella finestra approvata di ripresa conservare il CID ritirato e riservare un nuovo `install.failedName` libero. Ripetere la sonda mTLS dedicata del passo 3. Con entrambi i recinti batch ancora chiusi, ripetere `module-install` con un nuovo plan.

   Dopo il nuovo `READY`, riconciliare lo stato e le revoche sul writer. Reinstallare il frammento `authorization-fence` del passo 2 nel ruleset di boot e nel kernel. Usare `firewall verify` come sotto su entrambi i riceventi, Gateway e Authorization. Solo dopo l’esito positivo di entrambe le verifiche applicare `unfence-mcp.sql` sul writer MCP verificato e rileggere il gate delle nuove analisi. Mantenere bloccati gli avvii fino al passo di attivazione.

5. **Attivazione governata.** [Preparare il piano, ottenere l?approvazione e acquisire il lock](OUF_D131_AUTHORITY_ABSENCE.md). Raccogliere un `docker inspect` senza filtro per ogni singola replica MCP, comprese quelle fuori bilanciatore destinate a servire. Raccogliere anche il JSON effettivamente montato da ogni autorit? D-091 installata. Se la finestra usa D-131, produrre la ricevuta di assenza con il lettore governato. Usare file privati. Gli esempi mostrano due repliche MCP.

   ```bash
   d104_mcp=(--mcp-inspect "$MCP_INSPECT_JSON_1" --mcp-inspect "$MCP_INSPECT_JSON_2")
   python -m tools.analysis_mandate_deploy.activation_check "${d104_scope[@]}" "${d104_mcp[@]}" \
     --authority-config "$D091_AUTHORITY_JSON_1" --authority-config "$D091_AUTHORITY_JSON_2"
   ```

   Per la finestra D-131 usare il comando seguente.

   ```bash
   python -m tools.analysis_mandate_deploy.activation_check "${d104_scope[@]}" "${d104_mcp[@]}" \
     --authority-absence-evidence "$D104_ABSENCE_RECEIPT"
   ```

   Prima di impostare `batchOptIn=true` richiedere codice 0 e `D104_ACTIVATION_PRECHECK_OK`, rilettura positiva del gate SQL sul writer e ritorno D-080 documentato. Un flag mancante blocca l’attivazione. Dalle stesse catture `docker inspect` verificare l’assenza di ognuna delle nove ENV nel frame MCP spento. Fermarsi se una ENV è già presente, anche con valore vuoto. Quel frame richiede una transizione governata fuori dal perimetro del rilascio. Ricompilare i profili MCP e Authorization con l’opt-in attivo. Inserire le nove ENV MCP nell’`envAllowlist` della policy privata e applicarle tramite `configDelta`. Usare `before: null` solo per assenza osservata e prendere ogni `after` dal JSON compilato. Usare bind RO approvati con SHA-256 per i file.

   - `MCP_ANALYSIS_BATCH_GATEWAY_ENDPOINT`, `MCP_ANALYSIS_BATCH_GATEWAY_CA_FILE`, `MCP_ANALYSIS_BATCH_WORKLOAD_CERT_FILE`, `MCP_ANALYSIS_BATCH_WORKLOAD_KEY_FILE`
   - `MCP_ANALYSIS_BATCH_STATE_LISTEN`, `MCP_ANALYSIS_BATCH_STATE_CA_FILE`, `MCP_ANALYSIS_BATCH_STATE_CERT_FILE`, `MCP_ANALYSIS_BATCH_STATE_KEY_FILE`, `MCP_ANALYSIS_BATCH_STATE_GATEWAY_CERT_SHA256`

   Applicare al servlet privato i binding e le proprietà `ouf.authorization.analysis-mandate.*` e `server.*` emesse da `profile authorization`. Verificare il datasource del writer Authorization, mTLS e pin. Materializzare la consegna della prova di avvio sul percorso MCP autenticato, con la chiave APISIX coordinata. Raccogliere catture fresche dopo gli apply. Per D-131 emettere una nuova ricevuta sul frame risultante.

   Con `batchOptIn=true`, generare `profile ... authorization-acl` come nella sezione ACL, verificare il frammento e installarlo sul ricevente Authorization nel ruleset di boot e nel kernel con il caricatore del sito. Verificare il collegamento Gateway→Authorization. Per D-131 aprire **per ultimo MCP→Gateway** con `activation_check --before-open`, che completa la rilettura e pubblica il frammento sotto lock. Usare [la procedura D-131](OUF_D131_AUTHORITY_ABSENCE.md) anche per i due giri e la chiusura. Per D-116 con T2 installata resta il percorso governato associato al precheck del JSON effettivo. Verificare accesso dalle identità attese e diniego da MCP verso Authorization, dagli altri workload e dagli ingressi pubblici. Provare il diniego con catena valida e foglia diversa sulla rete ammessa. Mantenere le deleghe interattive legacy entro 60 secondi.

6. **Accettazione D-116.** Richiedere `source.analysis.plan` con `mode=BATCH_V1` e prova HUMAN per una nuova analisi. Verificare un mandato per una sola analisi. Il replay di `issue` con la stessa chiave e analisi conserva l’esito e il mandato esistente anche a stato terminale. La stessa chiave con un’altra analisi è respinta. Sul writer Authorization conservare la prova di emissione, ammissione e stato terminale. Esercitare revoca e scadenza in prove distinte, anche da una seconda replica se presente. Dopo ciascun evento verificare sul writer **zero nuove ammissioni e zero nuove letture di risultati**. `/read` dello **stato** del mandato resta disponibile per riconciliazione. Le GET pubbliche già accettate da Semantic possono terminare (D-104). Con failover o ripristino riaprire solo dopo aver verificato sul writer le revoche confermate e riconciliato le tombstone.

## Ritorno al predecessore nei rilasci successivi

Usare un database di qualifica popolato con piani legacy e batch, e la stessa istanza DB durante il percorso predecessore → candidato → predecessore. Osservare gli ID effettivi delle tre immagini e verificare i pin approvati. Provare letture, scritture e retry legacy, più l’avvio esplicito di un nuovo batch. Lasciare un effetto batch in volo mentre si chiude la rete e verificarne la riconciliazione durante il drain.

1. Chiudere le due ACL su tutti i riceventi con lo strumento sotto. Aggiornare la configurazione persistente di avvio per disabilitare nuovi batch, drenare ogni worker e attendere la conclusione o la riconciliazione delle chiamate già ammesse. Il controllo copre anche le repliche e le revisioni fuori dal bilanciatore.
2. Eseguire [il recinto MCP](../ops/d104/fence-mcp.sql) sul writer con `psql -X -v ON_ERROR_STOP=1`. Conservare le migrazioni additive e i checkpoint. Le scritture batch sono respinte anche dal predecessore e i task legacy sono respinti se appartengono a un piano `BATCH_V1`.
3. Rileggere gli ACL persistenti e vivi su tutti i riceventi, provare il caricamento di boot nella fixture e usare [la query del recinto](../ops/d104/read-mcp-fence.sql) sul writer. Provare con il ruolo runtime senza facoltà di disabilitare trigger o eseguire DDL. Esercitare sia il claim worker sia il claim legacy su un ID batch e accertare zero fallback. Far fallire il gate se resta lavoro in volo.
4. Usare il ritorno governato dei rilasci per ripristinare le immagini predecessore esatte. Tenere chiusi entrambi gli ACL, conservare il recinto sul writer e riprovare i 60 secondi legacy, i dati e i dinieghi batch. Per una futura ripresa riattivare il candidato con i fence di rete ancora chiusi, riconciliare stato e revoche sul writer, poi usare [lo sblocco MCP](../ops/d104/unfence-mcp.sql) in una finestra approvata. Aprire il percorso batch con verifica di autorità fresca e dei vincoli D-104.

```sh
python -m tools.analysis_mandate_deploy.firewall close "$D104_RECEIVER" --profile "$D104_PROFILE" \
  --fragment "$D104_RECEIVER_ACL" --boot-ruleset "$D104_BOOT_RULESET" \
  --plan "$D104_WINDOW_PLAN" --approval "$D104_WINDOW_APPROVAL"
python -m tools.analysis_mandate_deploy.firewall verify "$D104_RECEIVER" --profile "$D104_PROFILE" \
  --fragment "$D104_RECEIVER_ACL" --boot-ruleset "$D104_BOOT_RULESET"
```

Il comando `close` richiede il ricevente nel piano approvato e verifica la finestra sotto il lock del frammento prima di ogni scrittura. Sincronizza su disco il frammento chiuso prima di applicarlo al kernel e verifica le tre chain dalla vista JSON di nftables. Se la finestra scade dopo la scrittura del frammento o l’applicazione al kernel fallisce, il file resta chiuso. Riconciliare il firewall e il caricatore prima del rollback. Il comando di sola lettura `verify` è disponibile anche a finestra chiusa.

## Script della finestra

Preparare un JSON privato con `contract` uguale a `ouf.deploy.analysis-mandate.rollback-window.v1` e i campi seguenti.

| Campo | Valore |
| --- | --- |
| `installation`, `databaseFixtureSha256`, `runnerSha256` | ID di installazione, SHA-256 del dataset popolato attestato e SHA-256 dell’eseguibile privato di rilascio e prova applicativa. |
| `predecessor`, `candidate` | Oggetti con `mcp`, `gateway` e `authorization`. Per ciascuno usare l’ID effettivo in forma `sha256:` seguito da 64 esadecimali minuscoli. |
| `writer` | Oggetto con `service` del servizio libpq privato e i valori decimali testuali `systemIdentifier` di `pg_control_system()` e `databaseOid` del database di qualifica. Il ruolo di operazione deve poter leggere l’identità e applicare il recinto sul writer. |
| `containers` | Oggetto con `mcp`, `gateway` e `authorization`. Per ciascuno elencare tutte le repliche soggette alla prova con `context` Docker e `name` del container. |
| `receivers` | Elenco di tutti i riceventi con `role` (`gateway` o `authorization`), i percorsi assoluti `profile`, `fragment` e `bootRuleset`, e `transport`. Usare `[]` in locale oppure un prefisso argv privato con eseguibile assoluto che inoltra il comando successivo al ricevente. Il ricevente remoto deve avere il modulo, l’ambiente del profilo e le copie private del piano e dell’approvazione ai medesimi percorsi. |

Il controller accetta anche il formato v1 originale, composto dalle prime due righe della tabella e da `contract`. L’anteprima mostra le stesse fasi. In esecuzione, il runner v1 restituisce l’intero oggetto di osservazioni per ogni fase e resta richiesta l’approvazione per il piano esatto. Per `firewall close` usare il piano con tutti i binding della tabella, che vincola i riceventi all’approvazione.

L’owner consegna nella custodia POSIX privata un secondo JSON con `contract` uguale a `ouf.deploy.analysis-mandate.window-approval.v1`, `planSha256` calcolato con `approval.plan_pin` sul JSON del piano, `operation` uguale a `rollback` o `resume`, e `opensAt` e `closesAt` come secondi UTC Unix interi. L’intervallo include l’apertura ed esclude la chiusura. Il controller rilegge l’approvazione e il piano prima di ogni comando. Custodire l’approvazione con l’account operativo autorizzato e usare un’approvazione distinta per la ripresa.

Il controller chiude e rilegge i firewall dichiarati, usa `psql` per applicare e rileggere il recinto MCP e interroga Docker per gli ID delle immagini in esecuzione. Prima di chiamare il ritorno governato rilegge entrambi i recinti e verifica le immagini candidate. Dopo il ritorno verifica recinti, writer e immagini predecessore prima di passare alle prove applicative sul predecessore. Il controllo d’identità del writer precede il SQL del recinto nella stessa connessione.

L’eseguibile privato riceve fase e percorso del piano e collega le procedure già governate del sito. `install-candidate`, `install-candidate-fenced` e `rollback` eseguono le rispettive operazioni e restituiscono `{}` dopo il successo. Nelle fasi applicative restituisce un solo oggetto JSON con le osservazioni di [rollback_window.py](../tools/analysis_mandate_deploy/rollback_window.py) sotto `EXPECTATIONS`. I campi di fase, identità della fixture, immagini e recinti di rete e PostgreSQL sono prodotti dal controller. Nelle fasi con immagini l’eseguibile restituisce anche `runtimeWriters`, indicizzato per `context/name` di ogni MCP, con `systemIdentifier` e `databaseOid` osservati sulla connessione del runtime.

Per il limite legacy l’eseguibile restituisce `legacyDelegationLifetimesSeconds` con le durate effettive `iam` e `gateway`, ottenute dalle deleghe emesse durante la prova. Per `read-fences` e `predecessor` esercita entrambi i claim con il ruolo runtime e restituisce `batchClaimTrials` con `worker` e `legacy` (ciascuno con `analysisId` e `outcome`) e il conteggio `interactiveDispatches` osservato durante i tentativi. Il controller usa queste misure per verificare durata, diniego sullo stesso piano batch e zero fallback. Le prove applicative devono fallire su evidenza assente o ambigua.

```sh
python -m tools.analysis_mandate_deploy.rollback_window --plan "$D104_WINDOW_PLAN"
python -m tools.analysis_mandate_deploy.rollback_window --plan "$D104_WINDOW_PLAN" \
  --runner "$D104_WINDOW_RUNNER" --journal "$D104_WINDOW_JOURNAL" \
  --approval "$D104_WINDOW_APPROVAL" --execute
```

Il primo comando mostra le fasi senza invocare il runner. Il secondo registra ciascuna fase prima di invocarla e dopo aver verificato le osservazioni. Il journal è privato ed esclusivo. In caso di interruzione, usare le procedure di ripresa del rilascio governato e l’ultima fase persistita per riconciliare gli esiti incerti. L’ultima fase verificata richiesta è `predecessor`, con i due fence ancora attivi.

Eseguire la prova successiva di ripresa nella fixture con la stessa istanza DB e un nuovo journal. Lo script richiede il journal completo del rollback vincolato allo stesso piano. `resume-baseline` verifica di nuovo il predecessore e i fence. `resume-candidate-fenced` riporta il candidato mantenendo i fence e i checkpoint. `resume-authority` riconcilia le revoche, apre secondo la procedura di ripresa e dimostra zero invii senza nuova ammissione, poi un invio autorizzato dal checkpoint conservato. Usare le approvazioni previste per questa seconda finestra.

```sh
python -m tools.analysis_mandate_deploy.rollback_window --plan "$D104_WINDOW_PLAN" \
  --runner "$D104_WINDOW_RUNNER" --journal "$D104_RESUME_JOURNAL" \
  --resume-from "$D104_WINDOW_JOURNAL" --approval "$D104_RESUME_APPROVAL" --execute
```
