# Sprint 05 · 45 · Profili spenti e prova composta

## Open data

La sezione facoltativa `openData` di `ouf.site-profile.v1` segue lo
[schema](../config/site-profile/profile.schema.json). Copiare la sezione
dell'[esempio sintetico](../profiles/row-model/open-data-settings.example.json)
nel profilo privato. Usare l'origine HTTPS senza percorso, un prefisso in
minuscolo senza barra finale, come lo accetta il Gateway, e solo caselle funzionali degli uffici. Ogni elenco in `roots`
sostituisce la corrispondente [famiglia di serie](../profiles/row-model/open-data-roots.json).
La generazione preliminare include la sezione risolta nelle proiezioni degli
host interessati. Immagini e pacchetti di trasporto restano identici.
Senza sezione la generazione conserva anche i byte del piano precedente.

Nel fascicolo riportare la sezione risolta in `approved.openData`, coperta
dall'impronta di approvazione. Impostare `stableRowIds` a `true` solo dopo
la verifica degli identificativi stabili delle righe CSV (514, fetta 2).
Gli interruttori descrivono il passo previsto. Si accendono nell'ordine
Semantic, UDP, Gateway, MCP, Onboarding. Dal passo Gateway il confronto
del bundle verifica i due POST privati open data, la lettura delle famiglie
e una sola rotta pubblica con URI, filtro del prefisso e nome file coerenti.

### Compilazione di openData

| Campo | A che cosa serve | Chi lo decide |
|---|---|---|
| publicOrigin, path | Origine HTTPS e percorso del catalogo | Gestore del sito |
| tenant, publisher, ipaCode | Identificativo già in tenants, denominazione e codice IPA | Ente |
| offices, catalog | Nomi e caselle funzionali, titolo e descrizione anche su più righe | Ente |
| language, license | Lingua UE e licenza completa di URI, nome, tipo italiano ed etichetta | Ente, partendo dai valori italiani |
| themes, frequencies, hvdCategories | Associare codici ufficiali a nomi leggibili | Responsabile catalogo |
| national, roots | Riconoscere possibili dati personali e relative classi | Responsabile dati |
| fileStem | Nome dei file senza estensione, condiviso con Gateway | Gestore |
| limits.editionIntervalSeconds, draftHours, maxWorkers | Cadenza, scadenza bozze e capacità di calcolo | Gestore UDP |
| limits.maxHeldPercent, concurrentDownloads | Soglia percentuale e download per replica | Ente e gestore UDP |
| limits.requestsPerMinute, downloadsPerAddress, downloadsTotal, maxDurationSeconds | Frequenza, simultaneità per indirizzo e totale, durata in secondi | Gestore Gateway |
| udpPublicBaseUrl, mcpPublicBaseUrl | Verificare eventuali URL già previsti contro publicOrigin + path | Gestore, facoltativi |
| includeTerritorial, stableRowIds, switches | Politica territoriale, dichiarazione sulle righe e passi previsti | Ente e responsabile installazione |

I [valori italiani](../profiles/row-model/open-data-defaults.json) si applicano
alle proprietà omesse. Per sostituire una mappa, una licenza o il gruppo
national fornire l’intero gruppo. Nei profili precedenti sostituire la stringa
license con l’oggetto completo o ometterla se vale la licenza di serie.
Compilare tenant e i tre nuovi limiti Gateway. Il [riepilogo dei parametri](OUF_OPEN_DATA_PARAMETERS.md)
elenca formati e limiti. In ogni proiezione interessata openData.bindings
mostra i parametri pianificati. Escludere bindings dalla sezione di ingresso
e dal fascicolo. La generazione preliminare non attiva servizi.
Prima di quel passo, o senza la sezione, un bundle che apre gli open data è rifiutato.
Spegnendo Onboarding si fermano le nuove regole. Spegnendo UDP o Gateway
si sospendono gli scarichi. Alla ripresa verificare le approvazioni in vigore.

### Strumenti di controllo

| Comando | Uso |
|---|---|
| `& $python -B -m tools.row_model_profiles open-data profiles/row-model/open-data-settings.example.json` | Controlla il frammento di configurazione. Il rifiuto indica il campo interessato. |
| `& $python -B -m tools.row_model_profiles.public --base "$Base" --file "$Tabella=$Impronta" --draft "$Bozza" --removed "$Tolta"` | Lettura HTTPS anonima dopo l'accensione. Usare come base l'origine e il prefisso. |

Ripetere `--file` per ogni tabella attiva a catalogo, con il nome pubblico
e lo SHA-256 approvato del CSV in formato `sha256:…`. Usare
`--outside-catalog` con lo stesso formato per una tabella territoriale
esclusa. Il controllo confronta i dataset e le distribuzioni del catalogo
RDF/XML, i dati dell'editore, l'identificativo IPA, il collegamento al CSV,
l'impronta dei byte, ETag e la risposta parziale al primo byte. Per la bozza
richiede 404 e per il file tolto 410 con scheda mantenuta.
`--timeout` sono i secondi di silenzio ammessi, `--max-seconds` la durata
massima di ogni risposta, `--max-catalog-bytes` la dimensione massima del
catalogo. Un catalogo con DTD è rifiutato. `--file-stem` indica il nome dei
file, se diverso da `dati`. Per DCAT-AP 3.0.1 usare
`--shacl "$FormeLocali"` con le forme Turtle e le librerie locali
`rdflib` e `pyshacl`. L'esito distingue il controllo SHACL richiesto.

## Perimetro e riproduzione

Preparazione offline per sei moduli e V. Nessun ingresso nell'esecutore, nessun invio al sito. Il [profilo](../profiles/row-model/profile.json) elenca proprietà esatte, sorgenti e riferimenti per installazione. Il [piano](../releases/row-model-plan.json) è chiuso con `apply=false` e `rollbackCompatible=false`. Il [registro D-065](../contracts/row-model-register.json) usa il formato del registro di configurazione. Il profilo host operativo rimane invariato.

Dalla radice del checkout, Python 3.12 e libreria standard per le prove nuove.

```powershell
python -B -m unittest discover -s tests -p "test_analysis_mandate_deploy.py"
python -B -m unittest discover -s tests -p "test_module_release.py"
python -B -m unittest discover -s tests -p "test_platform_restart.py"
python -B -m unittest discover -s tests -p "test_d104_authority_inventory.py"
python -B -m unittest discover -s tests -p "test_row_model_profiles*.py"
python -B -m tools.row_model_profiles reference "$ContrattoV2"
python -B -m tools.row_model_profiles vectors profiles/row-model
python -B -m tools.row_model_profiles integrated "$EsportazioniSintetiche" --approval-hash "$ImprontaApprovazione"
python -B -m tools.row_model_profiles load "$CampioniSintetici"
```

`reference` confronta l'inventario dei 51 JSON v2 e H di ciascuno. I validatori originali v1/v2 richiedono anche jsonschema. `integrated` confronta esportazioni già prodotte in ambiente isolato. Non scarica immagini e non avvia PostgreSQL. `test_integrated_export_doubles` verifica lo scarto di un export volutamente incompleto. Nessuna ricevuta A2 è generata dal banco. H usa UTF-8, chiavi in ordine UTF-16 unsigned, interi sicuri, array ordinati e prefisso sha256. Il digest dello ZIP usa i byte originali.

### Formato di scambio proposto per la qualifica

* `approved.json` viene dal coordinatore. Passare H del file JSON canonico dal canale di approvazione indipendente. Contiene pin di piano, profilo, A2, manifest pubblico, parametri, valori previsti della visibilità, selezione, catalogo, checksum nativi, candidato, istanti, ambiti già legati e archi D-080. Ogni arco indica previous, candidate, previousConfig, candidateConfig, database, sql, migrations, states e ciHash della prova del modulo. Ogni `<modulo>-ci.json` riporta gli stessi dati, immagine, configurazione e database al riavvio, dipendenze conservate, controlli superati, fault e v1. Vedere [confronto per salto](../tools/row_model_profiles/release.py).
* `observed.json` contiene sequenza, eventi A2, bindings estratti dagli artefatti candidati per le sole proprietà in matrice, switches osservati, delta, parametri, opzioni Gateway e osservazioni del bundle. Gli export devono essere indipendenti dal profilo atteso. Includere `a2.zip` originale, `gateway-qualification.json` con le quattro generazioni off, dual, signed ed exchange e `gateway-routes.json` con i gruppi routes, gateway.rowModel.catalogMethod, catalogBodyBytes e limits osservati. L'autenticità del canale CI e delle ricevute è a carico della pipeline esistente. Una simulazione con i due lati prodotti dalla stessa fixture prova il confronto soltanto.
* `manifest.json`, `release.json`, `semantic-view.json` di 31, `profiles.json` dai byte del file O, `sources.json`, `pairs.json` e `approval32.json` di 32. Le ultime tre liste (per l'approvazione il membro selection) seguono l'ordine delle sole regole v2. Le impronte delle singole PAIR sono parte dell'approvazione. I campi di prova locali non si aggiungono al comando firmato.
* `candidate.json` è la busta pubblicata da 32. `runtime.json` è la risposta runtime con il documento nativo in bundle. Confrontare anche le ricevute originali dei consumatori fuori da questa sintesi. La qualifica incrociata sulle revisioni finali 31–36 è pendente.

* `qualification.json` è vincolato da `approved.qualificationHash`. Contiene routes (documento RowControlGateway), identities indicizzate per scope, origin privata, recovery e trustedOrigin Semantic, udpReplicas e flyway per start/restart, semanticReplicas, csv e rotation, packageHash di `exchange-bundle.json`. Le attestazioni di sessione confrontano hash, mai cookie in chiaro. `receipts.json` contiene le risposte I e U con pin esterni `approved.ownerPins`, digest immagine, istante, H candidato ed evidence, configurazione materializzata e job U ripreso dal grant I. Il confronto dipende dalla provenienza autenticata degli export a monte. Non firma e non emette ricevute.
* `--vectors <directory>` permette di confrontare le sei copie esterne con i pin integrali incorporati in [vectors.py](../tools/row_model_profiles/vectors.py). Le copie locali sono sufficienti. L'archivio THS passa la prova di forma. Il preflight rimuove soltanto `evidence.attestations`, anche da H(evidence). Il candidato `sha256:7cd717aca936de7a3a444cbf9bad0e27c6c436e049aac600f361d304a20f7379` manca di pin nativi di esecuzione e regole richieste da U. Il suo esempio di installazione resta inammissibile. Occorre la pubblicazione completa di O con pin ricalcolati e controlli reali, decisioni correnti, job U INSTALLED e grant I confermato prima dell'installazione I. L'attivazione è distinta.

## Banco locale e riferimento Lab

Il [piano, campo lab](../releases/row-model-plan.json) registra la base Deploy `f46e9f7a`, task 45 non committato, H profilo, revisioni e prove disponibili. Il coordinatore dovrà sostituire la base con la revisione risultante dopo review. Nessun dato del sito e nessuna chiusura E2E. La prova Mock 39 è separata dai CSV. Alfa sportelli, beta recapiti, seme 73. In Lab resta il DELETE beta. In CURSOR/1 la descrizione cambia la proiezione espansa e conserva il pin nativo.

`bench` estrae con git archive il commit locale in una directory temporanea e usa solo cache locali. Non cambia checkout. La revisione predefinita è quella della decisione 40. Per ripetere su un candidato corretto passare `--revision <SHA Git completo>`. Selezionare un proprietario alla volta. Python 3.12, Go 1.27.5 per 33, 1.27.4 per 39, dipendenze Python locali di Gateway per 36. Per compilazioni dei proprietari servono Java 21 e Maven offline con cache preparata. Nessun pull o build di immagini nel driver.

```powershell
python -B -m tools.row_model_profiles.bench mcp "$Repo33"
python -B -m tools.row_model_profiles.bench mock "$Repo39"
python -B -m tools.row_model_profiles.bench gateway "$Repo36" --dependencies "$CachePython36"
python -B -m tools.row_model_profiles.bench ingestion "$Repo34" --profile "$Banco34" --profile-hash "$H34"
python -B -m tools.row_model_profiles.bench udp "$Repo35" --profile "$Banco35" --profile-hash "$H35"
python -B -m tools.row_model_profiles.bench apisix "$Repo36" --profile "$Banco36" --profile-hash "$H36"
python -B -m tools.row_model_profiles.bench iam "$Repo36" --profile "$BancoIAM" --profile-hash "$HIAM"
```

| Proprietario | Input del driver e immagini locali | Stato osservato |
|---|---|---|
| MCP 33 | `TestRowProfileExchange` con `MCP_TEST_ROW_EXCHANGE=1`, JSON canonico e H di 32. GOTOOLCHAIN local, GOPROXY off, moduli readonly. | 24a2839 fermo prima della compilazione con Go 1.27.4. |
| Mock 39 | `TestSchemaV5Pair` e `TestSchemaProjection` via Go. Confronto di entrambi i corpi, H nativo e H delle proiezioni espanse con il vettore Gateway. | PASS su 5158e85. |
| Packaging 36 | CLI --help e generatore del commit su directory temporanea, v2 più exchange. Verificare URI, POST, scope, esposizione interna, TLS e retry zero nel bundle finale. | a28aa4c espone l'opzione, 6/16 percorsi. Mancano gli otto lookup e i due POST lot-control. HELD. |
| Ritorno 34 | Node, psql, PostgreSQL 17 sintetico vuoto. images contiene postgres, predecessor e candidate. parameters contiene PGHOST 127.0.0.1, PGPORT, PGUSER, PGDATABASE, LOT_TEST_PORT, LOT_TEST_NAME come stringhe. Il DB usa il solo segnaposto synthetic del banco. | Driver `scripts/test-lot-return.mjs` predisposto, non eseguito. Usa network host, solo su VM isolata. |
| Ritorno 35 | PostgreSQL/PostGIS sintetico vuoto in rete internal. images contiene postgres, predecessor, candidate e driver nativo per le tre fasi. parameters contiene network, app, role, database, previousSchema (<48), predecessorProfile, candidateProfile, driverProfile. | `scripts/test-lot-return.py` più verifica SELECT della vista predisposti, non eseguiti. |
| APISIX 36 | images contiene apisix e iam. fixture punta al profilo `tests/row_model_native.py` con isolatedSynthetic, timeoutSeconds, ca, clients e phases. phase vale before o after, HTTPS su loopback con porte esplicite. | Non eseguito. La sonda di a28aa4c muta il vecchio header. Attendere la correzione per la prova CSRF. |
| IAM | images contiene apisix, iam e driver. network internal e driverProfile privato. Invocazione del driver locale con argomento iam. Attese JSON issuer, audience, certificateClient, trustedSession, csrf, revokedInFlight e deniedAfterRestart. | Interfaccia proposta, immagine del proprietario e prove assenti. |

I quattro profili nativi richiedono VM Linux dedicata senza uplink, Docker locale e dipendenze sintetiche già predisposte. Ogni file JSON ha `isolatedSynthetic=true`, `images` con riferimenti `<repository>@sha256:<64 hex>` e i nomi dei container preesistenti nelle chiavi postgres oppure apisix e iam. Verificare label ouf.synthetic=true e ID immagine. Percorsi relativi alla directory del profilo isolato. I digest effettivi non sono stati forniti. Nessun valore di installazione predefinito. Il driver esegue le prove dei proprietari, non prepara IAM, certificati o database. In assenza dei prerequisiti mantenere chiuso lo scope.

## Matrice di preparazione

Ogni chiave sotto `bindings.<modulo>` è la proprietà consumata o l'opzione di generazione. Il valore ne indica la sorgente. Per Ingestion le proprietà Spring senza alias sono passate direttamente. Le righe seguenti raggruppano le proprietà con uguale trattamento. Il delta di una nuova installazione rende esplicito false anche in assenza della variabile. Una chiave storica già attiva è esclusa dal delta. Una nuova richiesta di accensione o un valore diverso da quelli ammessi ferma la preparazione.

| Proprietà o gruppo | Sorgente | Consumatore | Default | Prerequisito | Ritorno |
|---|---|---|---|---|---|
| ouf.semantic.row-model.enabled, remote-enabled, v2-enabled | OUF_SEM_ROW_MODEL_ENABLED, OUF_SEM_ROW_MODEL_REMOTE_ENABLED, OUF_SEM_ROW_MODEL_V2_ENABLED | 31 | false | locale prima di remoto, pubblicazione e IAM | fermare callback nuove e conservare outbox |
| catalog-hash, remote.catalog-file, remote.release-file e altri remote.* | OUF_SEM_ROW_MODEL_* di matrice | 31 | assenti | H manifest, mirror, epoch, generation, tenant, client, token e URI via G | ripristinare insieme i pin e invalidare ricevute superate |
| csv-key-file | OUF_SEM_ROW_MODEL_CSV_KEY_FILE | 31 | assente | custodia e mount RO | procedura chiavi sotto |
| Revisione batch | OUF_SEM_REVIEW_BATCH_ENABLED | 31 | storico o false | assenso THS | mantenere storico |
| ouf.onboarding.row-model.enabled, v2-enabled | OUF_ONB_ROW_MODEL_ENABLED, OUF_ONB_ROW_MODEL_V2_ENABLED | 32 | false | Semantic, Authorization, IAM e THS | isolare pratiche legate, mantenere revoche |
| profiles-file, token-file, workload-tenant, client e URL | OUF_ONB_ROW_MODEL_* di matrice | 32 | assenti | regola univoca, delega distinta, I/U compatibili | custodire regole e ricevute V61 |
| Regia, v2 e batch file | OUF_ANALYSIS_ROW_MODEL_ENABLED, OUF_ANALYSIS_ROW_MODEL_V2_ENABLED, OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED | 33 | false o ambito storico | selezione approvata, M8 | chiudere per primo, preservare intenti |
| Catalogo e unità | OUF_ANALYSIS_TABLE_CATALOG_HASH, OUF_ANALYSIS_ROW_MODEL_V2_UNITS e suffisso _HASH | 33 | assenti | H catalogo di 31, H selezione di 32 | mantenere terna e pratica già fissate |
| ouf.ingestion.mapping-bundle.enabled e ouf.ingestion.vertical.enabled | proprietà diretta e OUF_ING_VERTICAL_ENABLED | 34 | false o V storica | riserva prima della rilevabilità, poi attivazione separata | drenare con lock, trattenere riserva |
| directory, publication-checksums, max-partition-bytes, poll-ms | ouf.ingestion.mapping-bundle.* | 34 | richiesti per la prova | volume privato assoluto, lock esclusivo, fsync e sostituzione atomica, token e certificato client | riagganciare journal e checkpoint senza doppio writer |
| ouf.udp.visibility.enabled | OUF_UDP_VISIBILITY_ENABLED | UDP | false | [controllo delle combinazioni](#visibilità-dopo-la-pubblicazione), permesso di servizio e rotte Gateway | spegnere non riapre nulla, lo stato salvato resta |
| ouf.udp.permits-not-before, ouf.onboarding.row-model.permits-not-before | OUF_UDP_PERMITS_NOT_BEFORE, OUF_ONB_ROW_MODEL_PERMITS_NOT_BEFORE | UDP, Onboarding | assenti (nessun limite) | solo dopo il ripristino di un database, stesso istante nei due moduli e su tutte le repliche | mantenerli finché esistono permessi più vecchi |
| ouf.onboarding.row-model.visibility-enabled | OUF_ONB_ROW_MODEL_VISIBILITY_ENABLED | Onboarding | false | ultimo ad accendersi | primo a spegnersi, mantenendo la rotta per le consegne già salvate |
| --publishedData | OUF_GATEWAY_INCLUDE_PUBLISHED_DATA | Gateway | assente | solo true letterale nella variabile di CI, poi pubblicare il bundle. Con --include-row-model-exchange aggiunge le due rotte private della visibilità | bundle precedente dopo i moduli |
| OUF_DISPLAY_TIME_ZONE | OUF_DISPLAY_TIME_ZONE | MCP | assente (decide il modulo) | nome IANA, uguale su tutte le repliche | togliere la variabile |
| ouf.udp.deferred-visibility.enabled, ouf.udp.materialization-recovery.enabled | OUF_UDP_DEFERRED_VISIBILITY_ENABLED, OUF_UDP_MATERIALIZATION_RECOVERY_ENABLED | 35 | false o recovery storica | policy, storico OUF_UDP_HISTORICAL_CONTRACT_CATALOG_PATH, profili e worker | isolare candidate e conservare ACK |
| ouf.onboarding.row-model.units-hash e row-control.enabled, routes-file, poll-ms | OUF_ONB_ROW_MODEL_V2_UNITS_HASH e OUF_ONB_ROW_CONTROL_* | 32 | controllo spento | canali dello [schema condiviso delle rotte](../profiles/row-model/row-control-routes.schema.json), URL lookup con medesimo scope | preservare outbox e audit |
| authority-directory, token-directory, withdrawal-client, pin SHA-256 client e Gateway, decision-path | ouf.ingestion.mapping-bundle.* e activation.tenant-id | 34 | percorsi espliciti | IAM, due GET e H del grant integrale | riconciliare autorità e journal |
| IAM e workload O, Authorization, I | OUF_ING_IAM_*, OUF_UDP_IAM_*, OUF_UDP_TENANT_ID, OUF_UDP_*_WORKLOAD | 34/35 | storico preservato | issuer, audience, client e certificato attestati | isolare permessi e storico |
| Client dei servizi per i CSV | OUF_ONB_ROW_MODEL_WORKLOAD_CLIENT, OUF_ONB_ROW_MODEL_INGESTION_CLIENT, OUF_ONB_ROW_MODEL_UDP_CLIENT, ouf.udp.mapping-reader | Onboarding, UDP | assenti | uno diverso per ogni servizio. `ouf.udp.mapping-reader` è il client di UDP: senza, UDP con i lotti accesi non si avvia | ripristinare insieme in Onboarding e UDP |
| Secondo client durante la rotazione | OUF_ONB_ROW_MODEL_INGESTION_NEXT_CLIENT, OUF_ONB_ROW_MODEL_UDP_NEXT_CLIENT | Onboarding | vuoti | client nuovo dello stesso servizio, diverso da tutti gli altri. UDP può usare il client attuale o quello nuovo | svuotarli a rotazione conclusa |
| spring.flyway.locations | SPRING_FLYWAY_LOCATIONS | 35 | classpath:db/migration,classpath:db/lot | tutte le repliche candidate e ogni riavvio | predecessore con propria configurazione |
| --include-row-model-exchange | OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE | 36 | assente | solo con v2, artefatto completo, nessun grant | preservare lookup durante il drenaggio |
| --include-row-model, --include-row-model-v2 | OUF_GATEWAY_INCLUDE_ROW_MODEL, OUF_GATEWAY_INCLUDE_ROW_MODEL_V2 | 36 | assenti | solo true letterale, firma v1 richiede --include-analysis-batch-start | mantenere rotte per drenaggio |
| --include-source-api, --include-source-api-conversation, --include-schema-change, --include-handoff-outcome-read | OUF_GATEWAY_INCLUDE_SOURCE_API, OUF_GATEWAY_INCLUDE_SOURCE_API_CONVERSATION, OUF_GATEWAY_INCLUDE_SCHEMA_CHANGE, OUF_GATEWAY_INCLUDE_HANDOFF_OUTCOME_READ | 36 | indipendenti | bundle verificato e grant distinti | bundle precedente dopo i moduli |
| gateway.rowModel.catalogMethod, routes e limits | profilo e riferimenti privateRoutes, serviceLimits | 36 | POST, corpo vuoto | mediazione privata, manifest pubblico identico | conservare listener fino alla fine |
| batchOptIn, dispatchEnabled, OUF_ANALYSIS_RUN_ENABLED | D-104, T2, ENV MCP | 32/33/36 | false | M8 sotto lock | chiudere e rileggere |
| verticalMock, projection e sourceQuota | riferimenti vertical | 39 | spento | D-119/126, D-117 | isolare il mock e preservare cursore |

Gli slot `installationRefs` sono riferimenti logici `ref:…` della preparazione privata. Ripetere perHost per ogni modulo, Authorization, verticale e IAM esterno. Host, domini, IP, CIDR, rete, porta, container, identità, trust, registri, release e quote possono differire. Il piano non risolve segreti. Fornire al processo solo il suo mount o percorso e il relativo client. Riutilizzare i [binding D-104](OUF_D104_MANDATE_INSTALLATION.md) per issuer, listener e le due identità. Nessuna eredità di grant fra fonti.

### Visibilità dopo la pubblicazione

Una persona può chiudere o aprire una colonna di un file già pubblicato solo se quattro moduli sono d'accordo. Il controllo confronta i valori insieme, prima di toccare un modulo. Non accende nulla e non legge l'installazione.

Il controllo fa parte della verifica del fascicolo: `integrated` richiede `visibility.json`, con i valori previsti **dopo** l'accensione, vincolato da `approved.visibilityHash`. Una combinazione sbagliata ferma il fascicolo con il motivo, prima dell'approvazione. Con la visibilità accesa in UDP legge le rotte da `exchange-bundle.json`. Per provare i valori da soli, o ripetere il controllo a ogni passo dell'accensione:

1. Copiare i [valori di serie](../profiles/row-model/visibility-settings.json) in un file privato e scrivere i valori che i moduli avranno **dopo** la modifica. Tutti i nomi devono esserci.
2. Con la visibilità accesa in UDP aggiungere il `bundle.json` del Gateway installato. Le variabili dicono che cosa si è chiesto, il bundle dice quali rotte esistono davvero.
3. Ripetere prima di ogni passo di accensione o di spegnimento. Proseguire solo con `SETTINGS OK / NO APPLY`.

```powershell
python -B -m tools.row_model_profiles visibility "$ValoriPrivati" --bundle "$BundleGateway"
```

Prima di ogni interruttore preparare il permesso `ouf.udp.onboarding.visibility.write` del servizio Onboarding e, nell’IAM installato con ouf o preesistente, lo [scope `profile` della sessione THS](PROCEDURE_RILASCIO.md#3-dichiarare-una-capability-nuova). Solo dopo aggiungere `profile` alla configurazione di Onboarding: con l’ordine inverso Keycloak può rifiutare l’accesso alla THS.

Ordine di accensione: righe CSV in Onboarding e lotti in UDP, lettura dei dati pubblicati in UDP, rotte Gateway, visibilità in UDP, pagina in Onboarding, visibilità in Onboarding. Per spegnere, l'ordine inverso. L'uscita riporta il motivo e i nomi da correggere, mai i valori.

| Motivo | Combinazione rifiutata | Che cosa succederebbe |
|---|---|---|
| `EXCHANGE_REQUIRES_V2` | Scambio privato senza v2 | Il Gateway non genera il bundle |
| `UDP_LOTS_OFF` | Visibilità o lettura dei dati pubblicati in UDP senza lotti | UDP non registra le rotte |
| `UDP_PUBLISHED_DATA_OFF`, `GATEWAY_PUBLISHED_DATA_OFF` | Pagina o rotte dei dati pubblicati senza chi risponde | La pagina si apre e non mostra i dati |
| `GATEWAY_VISIBILITY_ROUTES_OFF`, `GATEWAY_BUNDLE_WITHOUT_VISIBILITY` | Visibilità in uso senza le due rotte del Gateway | Le decisioni non arrivano. In UDP una colonna pubblica nuova nasce chiusa e nessuno può aprirla |
| `GATEWAY_BUNDLE_REQUIRED` | Visibilità accesa in UDP senza il bundle da controllare | Le rotte non sono verificate |
| `UDP_VISIBILITY_OFF` | Visibilità accesa, o data del ripristino, in Onboarding con UDP spento | UDP risponde 503 e Onboarding ripete senza fine |
| `ONBOARDING_CONTROL_OFF`, `ONBOARDING_PAGE_OFF`, `ONBOARDING_VISIBILITY_INCOMPLETE` | Visibilità o pagina in Onboarding senza consegna, righe CSV, sessione THS o scelta delle colonne | Mancano la pagina o l'invio delle decisioni |
| `PERMITS_NOT_BEFORE_DIFFERENT` | Date del ripristino diverse fra UDP e Onboarding | Un modulo considera validi permessi che l'altro rifiuta |
| `PERMITS_NOT_BEFORE_FORMAT` | Data senza secondi o senza fuso | Il modulo non si avvia |
| `TIME_ZONE_UNKNOWN`, `TIME_ZONE_DATABASE_REQUIRED` | Fuso sconosciuto, oppure postazione senza l'elenco dei fusi | MCP non si avvia. Nel secondo caso ripetere il controllo su Linux o con il pacchetto `tzdata` |
| `SETTINGS_NAMES`, `SETTINGS_LITERAL` | Nome mancante o sconosciuto, interruttore diverso da `true` e `false` | Il confronto non sarebbe completo |

Il file delle rotte di Onboarding si controlla con lo schema copiato dal modulo e con il vettore degli scambi: nessun elenco di canali è scritto nel codice. Il file può contenere il modello `$CSV` oppure i canali di una sola fonte API. Per D-244 la rotta `PREFLIGHT` del modello `$CSV` omette `policyUntil`. Per la rotta `PREFLIGHT` di una fonte API resta obbligatorio un istante. Le prove di lettura durano al massimo 24 ore e terminano prima se scadono autenticazione, consenso o un permesso temporaneo. Con la visibilità in uso la voce `VISIBILITY` del modello è obbligatoria, altrimenti è ammessa e può mancare.

L'esecutore dei rilasci vede un modulo alla volta e non legge il fascicolo: un `configDelta` preparato senza fascicolo non passa da questo controllo.

Il permesso di servizio e lo scope `profile` stanno in un altro servizio: questo controllo non li vede e vanno verificati a parte.

### Flyway per il candidato UDP

Integrare il [frammento module-release](../profiles/row-model/udp-module-release.json) nel profilo privato del modulo, conservando i binding del database, le altre variabili autorizzate e i delta esistenti. Il campo `migration.flyway.locations` e il valore `after` devono riprodurre esattamente `udpCandidate.SPRING_FLYWAY_LOCATIONS` della [matrice](../profiles/row-model/profile.json), cioè `classpath:db/migration,classpath:db/lot`. La sola `envAllowlist` permette di proporre il delta. L’ammissione della variabile richiede anche il [binding Flyway](OUF_PRIVILEGED_PIPELINE.md#location-flyway-dichiarate-dal-modulo).

Il frammento usa `before` nullo per la prima aggiunta a un predecessore senza la variabile. Se il valore esatto è già presente, mantenere il binding e omettere l’operazione già soddisfatta, eliminando un eventuale `configDelta` vuoto. Il ritorno conserva l’ambiente originario. Verificare su ogni replica sia l’avvio sia il riavvio.

Per questo salto mantenere `expectedTail` con V47, V48 (`188485382`) e V49 (`989364107`). Da una storia a V47 la review deve mostrare entrambe le pendenti in quest’ordine. V48 isolata, script mancanti e checksum divergenti bloccano il rilascio. La verifica della vista `ouf_udp.lot_control_ready` e la prova di ritorno sul database popolato restano separate.

### Verifiche ai confini

1. **31/32/33**. Confrontare versione, publicationSetId, H(manifest), generation corrente e pin di release. Tenere separati H(regola), H(source), schemaHash e H({units}). La terna ordinata di Onboarding diventa contracts con model, bundle e outcome. Vietati ambiguità, scambio table:0/collection:0, deriva e cambio di terna su una pratica esistente. L'avvio API_SCHEMA/1 conserva mode, discoveryKind, discoveryVersion, commandKey e unitProfileRef. Onboarding risolve la fonte. La PAIR sintetica copre proprietà dirette dello schema, enum completo, dipendenza INCLUDE, descriptionField, evidenceRef e pairsHash. La chiave univoca è tenant/profileId. Confrontare pairRelations[field] di 32 e Classification.relation di 31 con H dell'oggetto ATTESTED, ref, evidenceRef, versione e contesto. Due enum non attestano una relazione. Per CSV il formato di prova locale richiede rows con ordinal, profileHash e values della stessa riga, ref uguale a H(rows), frequenze values e classification senza count. Da confermare con 31/32. Per 33 conservare attesa poi esclusione, pin `sha256:72582ed8c8e44c943dfe689e9de75963e08672b21061c1e9df1e673226139a89`. L'esempio liste di MCP è distinto.
2. **Chiave CSV**. AES-256-GCM, 32 byte binari in file regolare senza link. Il custode verifica mount RO effettivo, stessa versione e materiale fra repliche, chiave #317 separata. Bloccare sessioni, drenare o isolare checkpoint per generazione, custodire la precedente e cambiare insieme. Riautorizzare sulla seconda replica, riprendere da offset e snapshot verificati una volta sola. Per tornare ripetere blocco e isolamento, rimontare la precedente ovunque e riprovare la ripresa. Ritirare solo a drenaggio dimostrato. Il test locale controlla file temporanei e ordine, la prova crittografica del servizio rimane a 31.
3. **32/34/35**. Fissare publication nativa, mapping ed evidence. Escludere attestations dal calcolo di candidateHash e richiedere entrambi i destinatari con riferimenti distinti e validi. Confrontare bundle runtime con publication. La forma osservata per CSV lega configurationHash alla decisione nativa. Per API il consumatore 35 in task 27 verifica insieme version della scheda e configurationHash con decisione THS autonoma. La decisione 40 conferma cinque campi API e quattro CSV. Verificare anche politica corrente, storico accessibile, proiezioni, ricevuta RAW estesa, file indipendente, conclusioni e checkpoint contiguo. Promuovere solo dopo COMPLETE. Un diniego resta efficace anche su cache e replay.
4. **36**. Generare prima spento, poi solo v2 per mediazione duale senza firma, poi v1 con firma separata senza grant. Qualificare catalog, assess, attest, catalog-changed, project, read, propose, reconcile, codelist, csv-evidence e retry HUMAN. Sessione trusted, stessa origine, cookie `__Host-OUF-SEM-XSRF` uguale a `X-XSRF-TOKEN`. Rifiutare X-CSRF-TOKEN. Confrontare 64 KiB HUMAN, retry 8192 byte, pagine CSV 2 MiB e read a 1 MiB meno uno, esatto e più uno senza troncamento. Verificare 429 e Retry-After, rifiuto anonimo, mTLS e limiti SERVICE sulle rotte private. I flag di generazione non concedono permessi.
5. **Ritiri**. [Vettore comune](../profiles/row-model/withdrawals.json). V61 ha sette campi, sequence contigua per tenant e fonte anche cambiando bundle, version UUID opaco. Solo V62 ha authorityVersion numerica crescente per produttore, tenant, fonte e scope immutato. Entrambi i lettori registrano PUBLISH e MAPPING_READ, ciascuno applica il proprio grant. Il terzo campo dello scope MAPPING_READ è il ruolo, `UDP` o `INGESTION_RUNTIME`, mai il client. Testa ignota, buco, scadenza, deriva o revoca bloccano gli assensi. TTL massimo 24 ore. ACK per destinatario dopo commit. Su incertezza solo lookup, reinvio ammesso dopo ABSENT 200 esatto e autorità corrente. Diniego prioritario anche su buco, mai reinviare l'assenso superato. Il simulatore in memoria non prova durabilità o disponibilità del feed IAM.

## Sequenza protetta e D-080

**Merge del coordinatore.** Verificare ascendenza Gateway #154 → #153 con lab #16 senza duplicare il packaging e ricalcolare la base di #155. Per ciascun repository seguire merge nel piano, riallineare il figlio dopo il padre e ricontrollare diff, review e CI. MCP #147 già unita. Congelare 31–36 sulle rispettive teste, ripetere conformità e prove del predecessore. Verificare i percorsi dei workflow e i due launcher platform-restart, pin comune `4c7d515e03906bce5d1093374bd1bec4ca071347` nella base locale. Integrare Deploy #316 → #317 → 37 senza apply intermedi. Riallineare lab #18 e 38. Fermarsi su PROTECTED_REF_DRIFT.

**Rilascio.** Una sola reinstallazione umana A2 alla revisione protetta finale. La pipeline verifica ZIP originale, provenienza, digest, manifest, immagine e ricevuta. Approvazione protetta umana per ciascun apply, migrazione e ritorno. Usare [module-release](OUF_MODULE_RELEASE.md) e [chiave APISIX](OUF_APISIX_RUNTIME_KEY.md). Verificare custodia dei predecessori, chiave #317, Gateway #154/#153 con lab #16, listener privato recintato e APISIX separatamente. Prima del porting eseguire la coppia D-129 lab #18 o riconciliare le ricevute dello stesso rilascio. Nessun comando durante l'E2E.

| Ordine a funzioni spente | Dipendenze e stati da coprire nel salto esatto | Primo momento ammesso |
|---|---|---|
| UDP #73 + 35 | storico v1, revisioni candidate nascoste, promozione, revoca e ACK | visibilità dopo esiti completi e lettura autorizzata |
| Ingestion #71 + 34 | pubblicazioni riservate, journal, fencing, checkpoint e ACK | riserva prima della rilevabilità, poi attivazione esplicita |
| Semantic #83/#84 + 31 | catalogo, outbox, pagine e checkpoint cifrati | dopo IAM, release e chiave comuni |
| Onboarding e Authorization #115/#116 + 32 | dipendenze in uso, mandati attivi V59, issue/read/expire, revoca, outbox V61 e ACK | pratiche nuove dopo preflight I/U e conferme THS |
| Gateway #155/#156 + 36 | rotte private e firma, nessuno schema applicativo in questo salto | mediazione prima dei produttori, ingresso MCP ultimo |
| MCP #146/#148 + 33 | intenti, revisione, pratica, riconciliazione e retry | solo a terna fissata e gate superati |

Per ogni riga conservare il digest **in esercizio** e quello candidato con configurazioni e lista concreta delle dipendenze SQL esportate dal modulo. La tabella indica gli scenari, i nomi SQL e i digest reali restano da acquisire. Nessuna migrazione introdotta in Deploy. Per U il piano fissa i byte SQL di 27c6606. V47 precede V48 lot_alignment (checksum 188485382) e V49 lot_control (989364107), da applicare prima di altre migrazioni. Dipendenze incluse lot_install_request, lot_attestation, lot_control e vista ouf_udp.lot_control_ready. V48 isolata è rifiutata. Qualificare anche il backfill e i vincoli di V48 sullo storico popolato. Il vincolo additive nel piano è un requisito da dimostrare. Sul PostgreSQL popolato sintetico fissare lo storico v1, applicare solo espansioni additive, far scrivere il candidato, fermare avvii, drenare o isolare gli stati incompatibili e riavviare l'immagine precedente esatta con la sua configurazione sullo stesso DB. Eseguire lettura, scrittura, retry e diniego persistente, compresi timeout, crash prima/dopo commit e replay. Se il predecessore non interpreta V59 provare isolamento o scadenza senza riarmo. Senza prova mantenere chiuso e qualificare un ponte spento come salto distinto. Verificare v1 a ogni passo.

**M8.** Registrare automaticamente i descrittori a permessi invariati. Proposta MCP e conferma umana THS sul diff. Verificare immagine governata, autorità revocabile del lettore ACTIVE, due identità mTLS, nftables vivi e di boot, SQL sul writer, un mandato per analisi con audit. Richiedere le nove MCP_ANALYSIS_BATCH_* assenti, anche vuote sono vietate. Applicare [D-116/131](OUF_D131_AUTHORITY_ABSENCE.md) sotto lock. Tutte le repliche T2 con dispatchEnabled=false. Solo per i due CSV D-129, alternativa esplicita di assenza attestata da 38 su tutti i nodi inclusi inattivi, servizi, avvii, profili A2 e rotte. Nessun ripiego automatico. Rileggere la topologia immediatamente prima di aprire MCP→Gateway per ultimo. Chiudere al primo fallimento o dopo la coppia. Ripetere sul porting fuori deroga. V è separata e segue entrambi i CSV con tutti i riferimenti V del piano, T2 installata spenta, singolo writer D-117 e mock 39. In SCHEMA zero ITEMS e run fino all'attivazione distinta.

**Ritorno.** Chiudere avvii e opt-in, preservare revoche e ACK, drenare o isolare. Invertire solo il prefisso effettivamente installato. MCP → Gateway applicativo → Onboarding/Authorization → Semantic → Ingestion → UDP. Mantenere le rotte necessarie al drenaggio, poi ripristinare bundle e listener precedenti. Controllare CID, nome, arresto, assenza di reti e restart disabilitato dei predecessori in custodia anche dopo inversione. Qualificare le sole repliche operative e riconciliare ogni stop parziale prima del passo successivo. Nessun SQL inverso o restore.

## Carico e raccordo PET

[Profilo isolato per 33](../profiles/row-model/load.json). Due tracce v1-off e v2-on. Ciascuna mantiene profile e samples di `internal/analysis/rowload/report.go` di 24a2839. Scope local o composed separati, versione v1 o v2, stesso seme 33, RTT e jitter, warmup, hardware e snapshot. 3.000 processi, 100 utenti e 1.000 campi. Un solo osservatore per durata. Campioni con process, class, sequence, outcome, elapsedNs e pollNs per visibility. Usare decision per THS senza attesa umana. Correlare la prima lettura autorizzata dalla partenza del lotto. Le sequenze degli ACK dei due destinatari sono distinte.

* controls indica hardwareRef, databaseSnapshotRef, pollMs, dbCapacityBytes.
* observations indica queuePeak, drainQueue, restartNs, dbUsedBytes, poolCapacity, poolPeak, contentionTimeouts, otherRequestsOk, acks indicizzato per `process/sequence` (recipient, durable e receiptRef per i completati) e authorized con le chiavi delle prime letture autorizzate. Questi dati di banco completano i campioni MCP, senza modificare il formato nativo.
* Il comando load riporta per classe conteggi, processi scoperti, throughput e rango ceil(0,99 × N) dei completati. Nessuna somma di quantili. Una durata mancante produce null (N/D). Le misure di esercizio delle due configurazioni sono tutte N/D. Nessuna soglia p99. Perdite, accessi indebiti e duplicati richiedono indagine funzionale.

Per provare i comandi su input deterministici si può usare una nuova directory temporanea. La fixture genera 36.000 campioni aritmetici e omette deliberatamente le prove protette. Attesi HELD / QUALIFICATION_REQUIRED e un riepilogo load. Nessuna delle durate così generate è una misura del prodotto.

```powershell
$EsportazioniSintetiche = Join-Path $env:TEMP ("row45-" + [guid]::NewGuid())
$CampioniSintetici = Join-Path $EsportazioniSintetiche "samples.json"
$ImprontaApprovazione = python -B -c "import sys; sys.path.insert(0,'tests'); from test_row_model_profiles_exchange import export_fixture; print(export_fixture(sys.argv[1]))" "$EsportazioniSintetiche"
python -B -m tools.row_model_profiles integrated "$EsportazioniSintetiche" --approval-hash "$ImprontaApprovazione"
python -B -m tools.row_model_profiles load "$CampioniSintetici"
```

Per il coordinatore di sprint-03/pet-matrix valgono i comandi completi del banco sopra. Nessun aggiornamento dello stato delle righe sulla base di simulazioni.

| ID e livello | Comando e prova disponibile | Evidenza ancora necessaria |
|---|---|---|
| PET-gateway-005 · integrazione | bench gateway e bench apisix, test_control. Packaging 6/16. | Controllo positivo e rifiuto mTLS del client non fidato sul profilo installato. |
| PET-authorization-086 · integrazione | bench iam, test_readers_and_revocation e test_crisis_supersedes in memoria. | Contratto ordinario approvato e autorità ACTIVE esplicita, revocata anche in volo e dopo riavvio. |
| PET-udp-122 · integrazione | bench ingestion e bench udp, test_withdrawal per il solo ACK di ritiro. | Guasti DB, storage e perdita ACK di handoff, replay, watermark, job, revisione e lineage sul DB popolato. |
| PET-mcp-068 · esercizio | load e test_p99 sul riduttore. | Traccia di contesa reale del banco, limite di attesa, disponibilità del pool e delle altre richieste durante il carico. |
