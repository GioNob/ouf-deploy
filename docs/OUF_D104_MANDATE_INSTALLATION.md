# Installazione del mandato D-104 e finestra D-080

Il profilo versionato parte con `batchOptIn=false`. I binding privati vengono risolti sul nodo di preparazione con l’ambiente dell’installazione. Questo runbook prepara il rilascio Gateway, MCP e Authorization usando le rispettive procedure governate. L’installazione e la prova su infrastruttura richiedono la finestra operativa.

## Binding privati

Copiare [il profilo a riferimenti](../profiles/analysis-mandate-d104/references.json) nella custodia dell’installazione. Il profilo conserva solo nomi di riferimenti, secondo D-062 e D-058. L’ambiente privato fornisce i valori puntati da `references`. Le quattro voci `*KeyEnv` nominano le variabili che Gateway e APISIX leggono nei rispettivi runtime. Il compilatore scrive i nomi e lascia il materiale di firma al proprietario. Usare i mount di sola lettura del servizio e custodire chiavi e certificati fuori da PostgreSQL, dagli artefatti di rilascio e dalla telemetria. Passare a ogni servizio soltanto il proprio artefatto e i propri mount.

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

Usare una directory POSIX di custodia privata esterna al repository. Il JSON MCP è una mappa di variabili per l’avviatore. Con opt-in disabilitato le nove variabili MCP vengono emesse vuote, così l’overlay cancella configurazioni precedenti. Il validatore verifica forma, completezza e separazione dei riferimenti risolti. Il preflight nella finestra verifica i file montati, le catene, i pin effettivi e i peer osservati.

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

## ACL e opt-in

Applicare un frammento nftables sul ricevente di ciascun collegamento, anche per ogni replica. I peer sono indirizzi privati individuali osservati sull’interfaccia d’ingresso autorizzata. Per il Gateway sono gli indirizzi sorgente di MCP. Per Authorization sono gli indirizzi sorgente del Gateway. Garantire l’anti-spoofing sul segmento o sull’overlay, collegare solo i workload ammessi e preservare gli indirizzi sorgente. Usare porte e indirizzi dedicati senza pubblicazione Docker o wildcard di proxy. Installare il frammento nel namespace che vede tutte le connessioni al listener e verificare anche il percorso da altri workload sullo stesso host. Le chain filtrano connessioni terminate sull’host, inoltrate al workload o originate localmente. Conservare i controlli dell’host e la verifica mTLS del ricevente.

```sh
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" gateway-acl --output "$D104_GATEWAY_ACL"
python -m tools.analysis_mandate_deploy.profile --profile "$D104_PROFILE" authorization-acl --output "$D104_AUTH_ACL"
nft --check --file "$D104_RECEIVER_ACL"
```

Inserire ciascun frammento privato nel ruleset caricato al boot con una direttiva `include` che usa il percorso assoluto esatto tra virgolette. Il caricatore del firewall deve precedere listener e container, con una verifica che ricarichi lo stesso frammento e con dipendenze di avvio che bloccano il servizio se il firewall fallisce. Verificare che anche gli applicatori della rete esistente preservino le tabelle D-104. Effettuare la prima prova con l’opt-in spento e entrambi i frammenti in modalità di diniego.

Dopo la migrazione additiva MCP 030, mantenere bloccati gli avvii batch su tutte le repliche. Eseguire [il gate delle nuove analisi](../ops/d104/new-analyses-only.sql) una volta sul writer con `psql -X -v ON_ERROR_STOP=1`. Il gate registra gli identificativi dei piani batch già presenti e impedisce di collegarvi un mandato D-104. I piani legacy conservano la loro modalità. La richiesta `source.analysis.plan` deve scegliere esplicitamente `mode=BATCH_V1` per una nuova analisi con prova HUMAN. Mantenere la delega interattiva esistente a 60 secondi al massimo, inclusi i controlli IAM e la durata della busta Gateway. Materializzare la sola consegna della prova di avvio sul percorso MCP autenticato con `--analysis-start-key-env` usando la stessa variabile del listener. La rotta D-104 e il servlet privato devono restare esclusi da tutti gli ingressi pubblici, compresi gli inoltri per prefisso e i default backend.

**Passo bloccante prima dell’attivazione D-104.** Nella finestra approvata, collegare l’adattatore di sito alle procedure governate e alle verifiche applicative della prova D-080 descritte sotto. Mantenere `batchOptIn=false` finché il collegamento non è verificato.

Dopo le verifiche e la review, impostare `batchOptIn=true` nel profilo privato e caricare gli ACL e le configurazioni attive. Usare l’avviatore Gateway `python -m tools.analysis_batch_service --profile "$D104_GATEWAY_CONFIG"`. Eseguire i controlli positivi dalle due identità ammesse e quelli negativi da MCP verso Authorization, da un altro workload verso ogni listener e dagli ingressi pubblici. Provare anche il diniego con la catena valida e una foglia diversa, sul percorso di rete ammesso. Almeno due Gateway su host distinti e con store locali distinti devono osservare la revoca già confermata. Misurare le nuove ammissioni e gli inoltri successivi alla revoca, tenendo conto delle chiamate ammesse prima del commit. Con failover o ripristino lasciare chiuse le ammissioni finché il writer conserva le revoche confermate e le tombstone sono riconciliate.

## Ritorno al predecessore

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
