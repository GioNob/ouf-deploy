# Task 1326 — Letture dell’installatore e scritture dei moduli

31 dicembre 2026 · ouf-deploy a partire da `656696e6`. Confronto statico e prove locali. Nessuna interrogazione di un sito. Le versioni chiamate “installate” sono quelle dichiarate in `tests/integration/prova-generale.json`.

## Revisioni di riferimento

Ogni sigla nelle tabelle indica **entrambi** i commit della sua riga. Due numeri separati da / indicano riga installata e riga alla testa. I numeri dopo la virgola individuano altri punti nello stesso file. Dove un comportamento esiste solo alla testa lo indico esplicitamente. I nomi di file Go che esistono anche nel kernel indicano `internal/adapter/postgres` per le scritture SQL.

| Sigla | Modulo e worktree | Installata | Testa letta |
|---|---|---|---|
| G | Gateway 1254 | `c3d51177c302155c5d144b9533754a8241d06a95` | `550b84a5e1d6b8b058eeea91b7e2dd2340aa3747` |
| O | Onboarding 1273 | `e411be61d9b812f7556520895cf7e867cda07ac5` | `b50c1a2e438cce787d5aae47b97314a8374277fb` |
| S | Semantic 1270 | `8fe39c4c71e4a12bc1d3eb0655fe949c6682e73a` | `0926a0a63e773be3bae69d411d4b001218879125` |
| U | UDP 1271 | `a7c2d48f8260612f3db7084b62a33de092b20341` | identica |
| M | MCP 1269 | `9dc4ee0c8c254b9889261ccbadfb63ad3ce9dc99` | `b718b311c3f65c932606cf686b8eabad679c1494` |
| I | Ingestion 1256 | `7afff4b9c59d6af18bc2d49a042646b206972af5` | identica |

Durante la lettura le teste G, S e M sono avanzate da `9ff0a7b8`, `9bd3b15a` e `18b09258`. Ricontrollati i cambiamenti fino alle teste sopra. O aggiunge le migrazioni V141–143 rispetto a V140. La cronologia va confrontata con l’artefatto corrispondente. S cambia alcune posizioni e il percorso di discovery con cataloghi esterni. L’autoverifica locale ha lo stesso contratto nelle due versioni. M aggiunge gli incidenti per dipendenza nel JSON della pipeline. Il produttore precedente omette il campo. Nessun difetto attribuito con certezza ai sei moduli.

## Confronti per lettore

Il percorso seguito è `scripts/a5/services.py:1099-1140` (catalogo, apertura, avvio e salute, compreso il ramo con Caddy), con i controlli di bootstrap, riavvio, ripristino e collaudo richiamati. Le righe di ouf-deploy si riferiscono ai file modificati nella worktree. L’appendice dettaglia relazioni, viste e scritture anche per le interrogazioni composte. “Uguale” indica compatibilità della proiezione esaminata. I dati e i permessi della macchina restano da misurare.

### Coda, prova del worker e cambio generazione

| Lettore | Scrittore o contratto verificato | Esito e confronto |
|---|---|---|
| tools/privileged_executor/queue_inventory.py:43,72-77 e discovery-queue.sql:1-5 | S DiscoveryJobService.java:80/92, DiscoveryRecovery.java:390/395, V3__discovery_jobs.sql:1, V12__discovery_durable_recovery.sql:4 | uguale. Soggetto come owner_scope, request_id, contatori interi, tempi UTC anche nulli. PENDING e RUNNING ordinati per soggetto e richiesta. Un claim in corso impedisce la presa in carico dell’inventario. |
| tools/privileged_executor/queue_inventory.py:79-109 e gateway_operation.py:332-349 | S LiveCatalog.java:159-174,201-226, V37__live_catalog.sql:2-13, RowModelOutbox.java:118-150,201-228,258/259, RowModelRemoteConfiguration.java:49-51 | corretto. SHA-256 del testo canonico UTF-8 salvato, compresi i valueMaps. Confronto con outbox e impronta MCP, stessa pubblicazione, base, mirror, commit e destinazione. Solo ACKED conclude. BLOCKED con HELD_ rifiutato. |
| tools/privileged_executor/queue_inventory.py:111-142 | S DiscoverySelfcheck.java:107-108,121-128,146-166, DiscoveryService.java:217/252,239/277, DiscoveryJobService.java:67/78,80/92,123/135 | uguale per la forma già corretta in 656696e6. Impronta v2 di tipo, intento e lingue it,en in ordine. Unico provider ONTOPIA_MIRROR. Assenti discoveryContext, legacyProviderIds e v32ProviderId. Tentativo intero positivo, chiave selfcheck:v1, digest del frame e generazione numerica. |
| tools/privileged_executor/queue_inventory.py:143-174 e gateway_operation.py:352-379 | S DiscoveryRecovery.java:752/757, V28__governed_discovery_recovery.sql:370, V56__catalog_provenance.sql:57-74, JobDiscoveryTraffic.java:208,231, V24__discovery_traffic.sql:21, DiscoveryService.java:1211/1302, DiscoverySelfcheck.java:129-166 | corretto. Occorrono tentativo SUCCESS completato nello stesso scope e generazione, RDF non vuoto con hash dei byte, audit del soggetto con sourceProviderIds locale, nessun altro provider né traffico. Vale anche in modalità mista. FAILED e CANCELLED a identità verificata attendono un nuovo tentativo come PENDING e RUNNING. Una prova SUCCEEDED incoerente viene respinta. |
| tools/privileged_executor/semantic_database.py:326-343,373,386,396 | S V33__discovery_frame.sql:2,210,234-241, DiscoveryFrame.java:46,138-150 | corretto. Usa discovery_frame_state anche per scadenza o perdita della quiescenza. DRAINING e DRAINED ordinari e attività ancora in corso quando è richiesta quiete danno attesa. Stato fallito, urgenza o identità inattesa restano errori. Ritorno limitato a oid testuale, generation intera e digest esadecimale. |
| tools/privileged_executor/semantic_discovery_drain.py:693-716,720-768,812-875 e tools/platform_restart/mirror.py:75-113,119-155 | S V33__discovery_frame.sql:2,12,230,234-287, DiscoveryFrame.java:46,138-150 | uguale. Frame singolo, eventi BEGIN, URGENT e ACTIVATE sulla generazione di partenza, riferimento decisione, digest, deadline opzionale confrontata in microsecondi Unix. Attivazione incrementa la generazione e azzera la scadenza. Rilettura con vincolo sul database. |
| tools/privileged_executor/semantic_database.py:124,169-195,206-274,345-372 e tools/module_release/flyway.py:14-34 | S migrazioni V1–V63, O V1–V140/V143, U V1–V99, I V1–V41. Per l’inserimento diretto semantic_database.py:169-195. Altrimenti scrive Flyway | uguale per nomi, versioni, ordine per installed_rank, checksum SQL e successo. Eventuale marcatore SCHEMA iniziale con checksum nullo. Non verificabile qui la tabella popolata dal motore esterno. |

### Pubblicazione OntoPiA e consumatori

| Lettore | Scrittore o contratto verificato | Esito e confronto |
|---|---|---|
| tools/site_profile/ontopia_check.py:29-72,206-248,304-330 | S OntopiaPublication.java:254-262, V45__ontopia_publication.sql:3, ontopia-publication.sql:59-75,109-126,150-152, V33__discovery_frame.sql:234-241, DiscoveryRecovery.java:360/363 | corretto. Distingue la testa PUBLISHED dall’ultimo rilascio, le revisioni conservate e l’ACK precedente. Durante il cambio del frame atteso si riprova, a scadenza DRAINING fallisce. In modalità mista i tentativi esterni sono ammessi solo fuori dall’autoverifica e per i cataloghi previsti. Due letture stabili. |
| tools/site_profile/ontopia_check.py:33-36,65-70,235-247 | S RowModelOutbox.java:21-27,105-106,201-228,258/259, V39__unattended_recovery.sql:9 | corretto. READY, CLAIMED, BLOCKED recuperabile ed EXHAUSTED storico attendono. HELD_ blocca, BASELINE ammesso solo per il ritorno o il riferimento già dimostrato. Destinazione verificata sull’ACK. |
| tools/site_profile/ontopia_check.py:74-87,250-260 | S LiveCatalog.java:65-82,159-174,201-226, RowModelJson.java:196-215, V22__published_value_maps.sql:38-55,83-130 | corretto. VALUE_MAP attive ordinate per unità UTF-16 come String.compareTo. Riferimento IRI@pubblicazione, UUID di revisione, targetVocabulary con pin, definitionSha256 senza prefisso. JSON e hash ricalcolati. Termini confrontati come insieme. |
| tools/site_profile/ontopia_check.py:40-43,88-100,261-284 | S CodelistV2Worker.java:39-50,70-92,191,227-230,270-306, CodelistEvidenceReader.java:57-59, CodelistV2Index.java:58-99, CodelistV2Store.java:335 | corretto. Solo run corrente. BLOCKED riacquisibile attende come PENDING, BUILDING e PAUSED. Richiesti includes_v3, DONE, serving e generazione con prefisso sha256:. Manifesto verificato senza indexHash, hash dei byte delle pagine per ordinal, conteggi, versioni 2 e 3. INTEGRITY attende ricostruzione. |
| tools/site_profile/ontopia_check.py:93-97,158-195,282-283 | S OntopiaValuesV2.java:110-117,170-185, CodelistV2Contract.java:49-75 | corretto. Estremi nulli, formato YYYY-MM-DD e calendario gregoriano, compreso anno zero. Inizio incluso, fine esclusa. Un intervallo vuoto non conta, un estremo invalido o un intervallo invertito scarta la voce. Per il campione serve un solo periodo utile con almeno un estremo. |
| tools/site_profile/ontopia_check.py:103-109,343-363 | U LotCompatibility.java:169-172,801-814, CodelistValueVerifier.java:40, CodelistV2Cache.java:167-196, CodelistIndexCache.java:81. S CodelistV2Verification.java:384,545-549, CodelistV2Resolver.java:268-277, CodelistV2Exchange.java:209 | corretto. Si leggono le foglie con codelist.rule. Le sole sentinelle di una mappa locale non sono pubblicazioni. Restano obbligatori tutti gli schemi, ruleHash, versione da engineHash, indice, generazione, pubblicazione, ricevuta ed evidenza con tenant e sorgente. |
| tools/site_profile/ontopia_check.py:110-115,364-372 | I CodelistIndexCache.java:185-194, CodelistStorage.java:186-192, V39__codelist_storage.sql:42-46 | uguale. Regole per bundle e artefatti disponibili della sorgente, digest ricalcolato su bytea. Assenza temporanea attende, digest diverso rifiutato. |
| tools/platform_restart/mirror.py:160-189 | S LiveCatalog.java:222, RowModelOutbox.java:105, CodelistV2Worker.java:70-92, OntopiaPublication.java:254-262 | uguale. Prima del cambio verifica epoca, evento, generazione, run corrente DONE in servizio e assenza di testa o epoca successiva. |
| tools/site_profile/ontopia_refresh.py:196-226 | S OntopiaRelease.java:21-24, OntopiaPublication.java:45-53, RowModelCatalogAttempts.java:33-34,76,151-161, V58__ontopia_frame_generation.sql:22-31 | uguale. operation_id su tenant, pin, namespace filtrati distinti e ordinati in JSON compatto e D-187/v1 divisi da LF. BLOCKED della generazione attiva oppure SUPERSEDED dopo ritorno, evento ACTIVATE, motivo esplicito e nessun rilascio corrispondente. |
### Pratica, lotto, testimoni del ripristino

| Lettore | Scrittore o contratto verificato | Esito e confronto |
|---|---|---|
| scripts/a5/campione.py:76-77,103-115,150-177 e tools/collaudo/readers.py:252-281 | O V70__csv_execution.sql:6-20, RowCsvFlow.java:8-16, RowCsvExecution.java:575,778,1343-1344,1859,1902, RowCsvGrant.java:183-193 | corretto. Per il campione più recente VISIBLE senza incidente, spareggio per UUID. Da visible_head si estraggono lotId, outcomeHash e sequenceNo, da facts.scope il bundleRef. I quattro valori testuali restano nello stesso ordine. Le fasi da APPROVED a PROMOTING attendono, incidente e blocco sono distinti dall’assenza di progresso. |
| scripts/a5/campione.py:118-177 e tools/collaudo/readers.py:272-281 | U V47__deferred_visibility.sql:33-49,95-103, LotIntake.java:309-311,438, LotBuild.java:639, LotPromotion.java:683,715-719 | corretto. LEFT JOIN consente di vedere WAITING e READY prima della generazione. PROMOTED richiede ricevuta, esito COMPLETE, hash, bundle, seq come testo e visible_hash. Il collaudo rilegge la pratica per rilevare cambiamenti durante la lettura. Nessuna impronta di ripristino su una fase intermedia. |
| scripts/a5/campione.py:103-115,150-164 | O RowCsvExecution.java:277-281,296,878-904, RowPublication.java:616 | corretto. BUDGET e INTERVENTION storici attendono manutenzione, VETO solo in assenza del bundle pubblicato. EXPIRED tecnico è riprendibile nelle cinque fasi previste con facts e proofs, anche se la lease ritarda la manutenzione. CONSENT_EXPIRED rimane un rifiuto. |
| scripts/a5/campione.py:118-147,150-164 | U LotPromotion.java:194-215,237-255, LotRetry.java:24-41, LotPlace.java:8-11 | corretto. Per HELD storico si attende soltanto nei casi RESUMABLE previsti dal modulo, con profilo abilitato, posizione libera e senza rifiuto, conflitto, revoca o scarto umano. Vietato dedurre una promozione dalla possibilità di ripresa. |
| scripts/a5/campione.py:78-81,197-218 | O ManagedFileService.java:268,377, MinioManagedFileStagingStore.java:28,146, CanonicalHash.java:25 | uguale. STAGED o PROFILED, object://managed-files/, dimensione in byte e hash del contenuto. Scelta per created_at e asset_id. Il limite del campione è locale. |
| scripts/a5/campione.py:82-84,179-194 | U V40__identity_category_scope.sql:4,68-82, GovernedIdentityResolutionService.java:72, CanonicalMaterializer.java:126,137 | corretto. La vista legacy urban_object può nascondere oggetti con categoria. Scelta e rilettura usano urban_object_record ACTIVE con revisione corrente dello stesso oggetto. Per la categoria nulla si sottrae la sola chiave category_iri dal JSON prima dell’hash per conservare le vecchie impronte. |
| scripts/a5/campione.py:85-93,220-255 | U OpenDataState.java:241-255,366-384, OpenDataWorker.java:326-330,348, OpenDataPublic.java:128,175 | corretto. APPROVE può lasciare draft=true sulla versione pubblicata. Servono partizione ACTIVE, stato PUBLISHED, published_at valorizzato e file csv non obsoleto. Ordinamento per pubblicazione decrescente poi id. |

### Permessi, osservatori e salute

| Lettore | Scrittore o contratto verificato | Esito e confronto |
|---|---|---|
| scripts/a5/attese.py:56-63 e tools/module_release/bootstrap.py:224-228 | M 042_iam_probe.sql:2-12, probe.go:27 | uguale. Singleton booleano, generation incrementale, failures azzerato, outage_since, not_before e lease_until nullable. La riapertura con UPDATE è codice preesistente, qui solo letto. |
| scripts/a5/ingresso.py:578-580, scripts/a5/permessi.sql:1-19, tools/collaudo/readers.py:76-89,283 e checks.py:36-95 | O AuthorizationPolicyRegistry.java:127-140,162, AuthorizationAdminService.java:58,83,120, SuperadminAuthority.java:65,126, CapabilityRevisionRegistry.java:85-89, V50__authorization_capability_revisions.sql:18-24, OufRoleCatalogueStore.java:32 | uguale. Policy attiva per coppia bundle_id/version, latch singleton, binding per tenant/issuer/role con revisione, registro base e revisioni, payload dei cataloghi. JSON già decodificato oppure cast esplicito a jsonb secondo la query. |
| scripts/a5/permessi.sql:13-19 | O AuthorizationAdminService.java:83,120, PermissionProposalService.java:221,388,487 | uguale. Bozze DRAFT, proposte per created_at e proposal_id, chiave idempotente e base. PENDING scaduta resa EXPIRED rispetto all’orologio SQL. |
| scripts/a5/policy.py:44-73,95-114, tools/site_profile/expiry.sql:6-23 e permission.py:41-87 | O AuthorizationPolicyRegistry.java:127-140,162, AuthorizationPolicy.java:12,38,71,100, PermissionValidity.java:59, CanonicalHash.java:12-14 | uguale. Ultima versione nello stesso bundle, attributi ordinati UTF-16, campi record in ordine di dichiarazione, revision e constraints opzionali, ordine degli array preservato. Instant UTC con 0/3/6/9 cifre frazionarie, validUntil speciale conservato letteralmente. |
| tools/site_profile/control.py:106-120 | G tools/operational_incidents.py:70,93,271-281 e tools/gateway_operational_collector.py:61,142 | uguale. SQLite gateway_operational_collector_state, source ETCD/APISIX e last_observed_at con zona, confronto UTC con la finestra. Tabella assente, contesa o campione vecchio danno attesa. |
| scripts/a5/lettura.py:19-27,37-87 e tools/site_profile/ontopia_check.py:16-28,119-151 | O oggetti di permessi sopra. S, U, I proiezioni HEAD, UDP e INGESTION sopra. Ruoli creati da lettura.py:73-86 | uguale. Proiezione delle relazioni distinte per schema, OID e marcatore di generazione, ruolo temporaneo a scadenza, revoca vincolata al marcatore. L’effettiva ACL richiede PostgreSQL. |
| scripts/a5/evidence.py:32-91, tools/site_profile/evidence.py:24-34, tools/collaudo/readers.py:161-207 | I e U relazioni di acquisizione in appendice, CREATE e GRANT in scripts/a5/evidence.py:78-91 | uguale per nomi e perimetro SELECT dei due ruoli. Queste liste di concessioni non interpretano il contenuto delle righe. ACL effettive non verificabili qui. |
| scripts/a5/salute.py:16-76, tools/site_health/owners.py:16-28,43-84,96,151 e tools/collaudo/readers.py:93-122 | O RowDelivery.java:519, S DiscoveryRecovery.java:153, I DurablePipelineRepository.java:156, U LotPromotion.java:163, M store.go:409,645,766 e evidence.go:133 | uguale. Timestamp con zona, chiusura nulla per gli aperti, status OPEN in Ingestion, UNKNOWN e UNRESOLVED distinti per MCP con ripiego su admitted_at. Controllo di forma anche a tabella vuota. |
| tools/site_health/owners.py:219-233 | O V132__continuous_waits.sql:31-55, V105__csv_visibility.sql:51, V120__periodic_install.sql:258, CsvComparisons.java:249-255,434, CsvComparisonStore.java:44,92, RowCsvExecution.java:778 | uguale. Operazioni dalle viste, alert e first_at, incidenti ancora aperti. Confronto CSV in WAITING con budget.alertOpen e budget.since dal checkpoint. |
| tools/site_health/owners.py:204-209,234-258 | S CsvReaderRecovery.java:84,156, V43__csv_reader_proofs.sql:42, RowModelCsvStore.java:166,411, RowModelOutbox.java:258/259, RowModelCatalogAttempts.java:70,76, ontopia-publication.sql:126, CodelistSessions.java:82,163,266, CodelistV2Worker.java:70-92 | uguale. Lettori esauriti senza recupero o sostituzione, checkpoint senza doppio conteggio, attese outbox e caricamento, rifiuto della generazione attiva, RETAINED, sessioni e run corrente. Una segnalazione di salute non chiude il lavoro del modulo. |
| tools/site_health/owners.py:259-264 | I V37__codelist_exchange.sql:45, DiscoveryRetry.java:18-45, CodelistSemanticClient.java:176,240,328, CodelistStorage.java:93,242 | uguale. VERIFICATION e SLOT, incident_open booleano, waiting_since nullo fuori attesa. |
| tools/site_health/owners.py:265-270 | U CodelistFetch.java:108, CodelistRecoveryStore.java:197, OpenDataWorker.java:102,503, LotReferenceInstallation.java:166-179 | uguale. OPEN, resolved_at nullo oppure issue_opened presente secondo la relazione. |
| tools/site_health/owners.py:168-202,212-217,283-314 | M operational_awareness.go:37-98, analysis_batch_worker.go:165,244,492, analysis_batch_mandate.go:36,133,178, store.go:409,417,495,645,766,780,943-949, evidence.go:43,127-133,204,254, source_api.go:30,130 | uguale per campi e stati. Ultima revisione, chiavi Go con maiuscole e varianti started/Started, attempts/Attempts, tempo zero 0001-01-01T00:00:00Z, due e lease nullable. Soglia aggiuntiva di sito di 900 secondi per UNKNOWN lasciata invariata, distinta dalla soglia del modulo. |
| tools/site_health/owners.py:272-282 | M solo testa csv_live_delivery.go:369-373,427-440, csv_pipeline.go:93, table_draft.go:61, analysis_table_draft.go:396, csv_revision.go:180, operational_awareness.go:100-106 | corretto. CSV_DISCOVERY_WAIT da row_class.pipeline.LiveIncidents per dipendenza, ID e Since. DRAFT senza motivo, ultima revisione IN_REVIEW, Continuation.terminal diverso da true. Campo omesso da omitempty o versione installata senza campo produce zero righe. L’incidente è già aperto dal modulo. |

### Migrazioni, ammissione e dati di sistema

| Lettore | Scrittore o contratto verificato | Esito e confronto |
|---|---|---|
| tools/module_release/postgres.py:25-67, instance.py:120-158, bootstrap.py:159-234, tools/collaudo/readers.py:228-248 | M migrate.go:67-98, 001_mcp_lifecycle.sql:7 fino a 043_wait_start.sql, bootstrap.py:209-234 per il percorso locale | uguale. schema_migration con versione intera in ordine, checksum esadecimale SHA-256 dei byte senza prefisso e applied_at timestamptz. Le proiezioni per la provenienza usano solo versione e checksum. |
| tools/module_release/postgres.py:73-107,131-186 e instance.py:129-148 | M analysis_batch.go:241,327, analysis_batch_decision.go:101,260, analysis_batch_effect.go:78,91, analysis_batch_worker.go:165,244,492, analysis_batch_mandate.go:36,133,178, store.go:409,417,645,766, evidence.go:127-133. S DiscoveryJobService.java:80/92 | uguale. RESERVED, completed_at nullo o UNKNOWN, colonna PENDING/RUNNING, effetto e mandato PENDING, controllo pianificato o con fence. La barriera attiva riprova e verifica sei lock. PREDECESSOR_BUSY riguarda invece una sorgente dichiarata isolata con writer già spenti. |
| tools/module_release/retention.py:21-63 e bootstrap.py:215-232 | M 006_audit_retention.sql:21, 007_referential_retention_chain.sql:23,102-104, 012_operational_audit_capture.sql:13,52,76-78, 013_semantic_reprocessing_session.sql:33,113-115 | uguale per nomi, proprietari attesi e definizioni di migrazione. Privilegi effettivi non verificabili offline. |
| tools/module_release/postgres.py:25-63,73-107,166-179,253-320, instance.py:93,140-142,379-393, bootstrap.py:16-53,88,140-158,194-213,259-271 | PostgreSQL, DDL del bootstrap locale, migrazioni dei moduli di cui sopra | non verificabile per i valori live. pg_control_system, OID, pg_settings, ruoli e appartenenze, database, estensioni, sessioni, transazioni preparate, lock, dipendenze, oggetti grandi, ACL, RLS e forma schema. Confrontati i produttori dei marcatori module-bootstrap/ e inventory/ e l’ordine COLLATE C dell’impronta. |
| tools/collaudo/readers.py:48-72,93-122,161-248, tools/collaudo/prove_data.py:15-119 e checks.py:138-167 | PostgreSQL e DDL locali di bootstrap.py, lettura.py, salute.py, evidence.py | non verificabile senza istanza. ACL di database, schemi, oggetti, colonne e default, HBA, ruoli raggiungibili, eccezioni per osservatori, prove di permesso ed EXPLAIN. Nessun valore applicativo dedotto dal solo conteggio di oggetti. |
| tools/site_profile/keycloak.py:82-102 e tools/collaudo/readers.py:209-216 | Keycloak scrive public.realm, esterno alle sei worktree | non verificabile. Mancano sorgenti della versione Keycloak e istanza. |

## Dettaglio delle relazioni

Nomi brevi dei lettori come nelle tabelle sopra. `evidence.py` nelle liste di tabelle indica tools/site_profile/evidence.py. La colonna SQL riporta la definizione o il cambio di nome. Per una vista la SELECT nella migrazione definisce la forma letta. Le 122 relazioni di questa appendice escludono cataloghi di sistema, Flyway e database esterni. Le scritture sono riferimenti puntuali, anche a più produttori della stessa relazione. La tabella per lettore individua il ramo specifico quando più eventi condividono una tabella. L’esito “corretto” indica che almeno una lettura di quella relazione è cambiata.

| Modulo / relazione | Lettore | SQL o creazione | Scritture o vista | Esito |
|---|---|---|---|---|
| I / codelist_target | ontopia_check.py:114 | V37__codelist_exchange.sql:10 | CodelistIndexCache.java:189 | uguale |
| I / codelist_artifact | ontopia_check.py:113 | V35__codelist_execution.sql:2, V39__codelist_storage.sql:42 | CodelistStorage.java:186 | uguale |
| I / runtime_issue | owners.py:21 | V8__schema_surveillance.sql:18 | DurablePipelineRepository.java:156, OnboardingReviewRepository.java:48, QuarantineService.java:24 | uguale |
| I / periodic_retry_alert | owners.py:260 | V37__codelist_exchange.sql:45 | Vista SQL | uguale |
| I / discovery_retry | owners.py:262 | V41__recovery_history_and_incidents.sql:96 | DiscoveryRetry.java:18 | uguale |
| I / codelist_read | owners.py:263 | V37__codelist_exchange.sql:22 | CodelistIndexReading.java:46, CodelistSemanticClient.java:176 | uguale |
| I / codelist_practice | owners.py:264 | V39__codelist_storage.sql:7 | CodelistStorage.java:87, V39__codelist_storage.sql:21 | uguale |
| I / api_time_zero | evidence.py:28 | V28__vertical_time_zero.sql:6 | ActivationRepository.java:87, PeriodicRunRepository.java:288, PeriodicScheduleRepository.java:100 | uguale |
| I / ing_run | evidence.py:28 | V1__ingestion_runtime_core.sql:2 | ActivationRepository.java:34, PeriodicRunRepository.java:269, RunExecutionRepository.java:205 | uguale |
| I / runtime_configuration_snapshot | evidence.py:28 | V7__execution_worker_and_snapshot.sql:1 | ActivationRepository.java:54, RunStateRepository.java:280 | uguale |
| I / periodic_slot | evidence.py:28 | V32__periodic_slot.sql:11 | PeriodicRunRepository.java:283, PeriodicSlotRepository.java:275 | uguale |
| I / api_copy | evidence.py:28 | V40__vertical_copy.sql:3 | VerticalCopy.java:101 | uguale |
| I / api_cursor | evidence.py:28 | V26__vertical_cursor.sql:3 | PeriodicReservationRepository.java:126, RunLifecycleService.java:68, RunRecoveryBudget.java:91 | uguale |
| I / ing_lineage | evidence.py:29 | V1__ingestion_runtime_core.sql:5 | DurablePipelineRepository.java:54, VerticalCursorRepository.java:1502 | uguale |
| I / handoff_outbox | evidence.py:29 | V1__ingestion_runtime_core.sql:6 | DurablePipelineRepository.java:38, RunLifecycleService.java:19, V21__repeatable_managed_publication.sql:50 | uguale |
| I / api_event | evidence.py:29 | V26__vertical_cursor.sql:55 | VerticalCursorRepository.java:593 | uguale |
| I / api_delivery | evidence.py:29 | V26__vertical_cursor.sql:75 | RunLifecycleService.java:20, VerticalCursorRepository.java:196, VerticalDeliveryDispatcher.java:76 | uguale |
| I / ing_partition | evidence.py:29 | V1__ingestion_runtime_core.sql:3 | ActivationRepository.java:35, DurablePipelineRepository.java:60, PeriodicReservationRepository.java:123 | uguale |
| I / ing_watermark | evidence.py:29 | V2__durable_ack_and_replay.sql:9 | DurablePipelineRepository.java:146 | uguale |
| I / processing_attempt | evidence.py:30 | V1__ingestion_runtime_core.sql:4 | DurablePipelineRepository.java:52, VerticalCursorRepository.java:1496 | uguale |
| I / ing_quarantine | evidence.py:30 | V1__ingestion_runtime_core.sql:8 | DurablePipelineRepository.java:152, QuarantineService.java:24, ReplayRepository.java:58 | uguale |
| M / iam_probe | attese.py:59,61, bootstrap.py:226,227 | 042_iam_probe.sql:2 | 042_iam_probe.sql:12, probe.go:27 | uguale |
| M / schema_migration | postgres.py:67, instance.py:125, bootstrap.py:209,233 | migrate.go:67 | migrate.go:98, semantic_reprocessing_migration.go:128 | uguale |
| M / analysis_batch_choice | postgres.py:81,100,136,142,179, instance.py:131 | 025_analysis_batch_decision.sql:18 | analysis_batch_decision.go:260, analysis_batch_effect.go:91, analysis_batch_review.go:87 | uguale |
| M / analysis_batch_receipt | postgres.py:77,80,137,180 | 025_analysis_batch_decision.sql:4 | analysis_batch_decision.go:101 | uguale |
| M / budget_reservation | postgres.py:135,139,178 | 002_governed_admission.sql:24 | evidence.go:127, semantic_reprocessing.go:109, store.go:417 | uguale |
| M / analysis_batch_hold | postgres.py:81 | 024_analysis_batch_worker.sql:40 | analysis_batch_effect.go:99, analysis_batch_worker.go:505 | uguale |
| M / analysis_batch_offer | postgres.py:81 | 023_analysis_batch_offer.sql:8 | analysis_batch_decision.go:134, analysis_batch_offer.go:327, analysis_batch_review.go:239 | uguale |
| M / analysis_batch_review_item | postgres.py:82 | 027_analysis_batch_review.sql:26 | analysis_batch_effect.go:107, analysis_batch_review.go:135 | uguale |
| M / analysis_batch_route_pause | postgres.py:82 | 024_analysis_batch_worker.sql:26 | analysis_batch_mandate.go:215, analysis_batch_worker.go:21 | uguale |
| M / analysis_batch_traffic | postgres.py:82 | 024_analysis_batch_worker.sql:31 | analysis_batch_worker.go:476 | uguale |
| M / tool_attempt | owners.py:25,27,300,305,309, postgres.py:135,140,178 | 001_mcp_lifecycle.sql:7 | analysis_replan.go:85, evidence.go:133, row_stations.go:180 | uguale |
| M / profile_analysis | owners.py:170, postgres.py:63 | 014_profile_analysis.sql:1 | analysis_batch.go:168, analysis_batch_decision.go:123, analysis_epoch.go:51 | uguale |
| M / csv_row_revision | owners.py:174,277 | 032_csv_row_revision.sql:3 | analysis_epoch.go:108, csv_revision.go:180 | corretto |
| M / analysis_table_draft | owners.py:178,184,191,276 | 031_analysis_table_draft.sql:4 | analysis_epoch.go:81, analysis_table_assess.go:35, analysis_table_draft.go:33 | corretto |
| M / analysis_table_item | owners.py:192 | 031_analysis_table_draft.sql:32 | analysis_table_assess.go:213, analysis_table_draft.go:36, analysis_table_review.go:18 | uguale |
| M / profile_analysis_task | owners.py:197, postgres.py:64 | 014_profile_analysis.sql:12 | analysis_published.go:131, profile_analysis.go:304 | uguale |
| M / analysis_batch_column | owners.py:291, postgres.py:77,80,99,136,141,179, instance.py:130 | 023_analysis_batch_offer.sql:19 | analysis_batch.go:327, analysis_batch_decision.go:138, analysis_batch_effect.go:78 | uguale |
| M / analysis_batch_mandate | owners.py:293,295, postgres.py:77,80,101,137,143,180, instance.py:132 | 026_analysis_batch_mandate.sql:2 | analysis_batch.go:241, analysis_batch_mandate.go:36, analysis_batch_worker.go:456 | uguale |
| M / source_api_read_budget | owners.py:301 | 028_source_api_intent.sql:17 | 041_source_api_read_reconciliation.sql:17, source_api.go:130, store.go:495 | uguale |
| M / source_api_intent | owners.py:304 | 028_source_api_intent.sql:3 | row_stations.go:150, source_api.go:30 | uguale |
| M / budget_object_debt | owners.py:310 | 004_evidence_compensation.sql:25 | evidence.go:254, store.go:776 | uguale |
| M / owner_evidence_inbox | owners.py:311 | 004_evidence_compensation.sql:12 | evidence.go:43 | uguale |
| M / security_incident | owners.py:312 | 004_evidence_compensation.sql:47 | evidence.go:204 | uguale |
| O / csv_execution | campione.py:76,115, owners.py:229 | V70__csv_execution.sql:6 | CsvExecutionAccess.java:301, OpenDataDelivery.java:106, RowCsvExecution.java:575 | corretto |
| O / managed_file_asset | campione.py:78,201 | V5__managed_file_profiles.sql:1 | ManagedFileService.java:268, UploadedFileExpiryWorker.java:159 | uguale |
| O / policy_bundle | lettura.py:26, permessi.sql:10,11, expiry.sql:8,16, readers.py:81 | V15__authorization_policy_registry.sql:3 | AuthorizationPolicyRegistry.java:130 | uguale |
| O / active_policy_bundle | lettura.py:26, permessi.sql:11, expiry.sql:8, readers.py:81 | V15__authorization_policy_registry.sql:14 | AuthorizationPolicyRegistry.java:162 | uguale |
| O / superadmin_binding | lettura.py:25, permessi.sql:7, expiry.sql:20, readers.py:84 | V26__protected_superadmin_role.sql:2 | SuperadminAuthority.java:65 | uguale |
| O / policy_draft | lettura.py:26, permessi.sql:14 | V16__authorization_admin_lifecycle.sql:5 | AuthorizationAdminService.java:83, V26__protected_superadmin_role.sql:45 | uguale |
| O / permission_proposal | lettura.py:26, permessi.sql:18 | V27__authorization_permission_proposals.sql:1 | PermissionProposalService.java:388 | uguale |
| O / bootstrap_latch | lettura.py:25, permessi.sql:5, expiry.sql:14, readers.py:82 | V20__authorization_bootstrap_latch.sql:1 | AuthorizationAdminService.java:58, V20__authorization_bootstrap_latch.sql:9 | uguale |
| O / role_catalogue | lettura.py:26, permessi.sql:12, expiry.sql:18, readers.py:87 | V29__ouf_role_catalogue.sql:2 | OufRoleCatalogueStore.java:32 | uguale |
| O / capability_descriptor_registry | lettura.py:25, permessi.sql:9, readers.py:86 | V50__authorization_capability_revisions.sql:18 | CapabilityRevisionRegistry.java:85 | uguale |
| O / row_delivery_incident | owners.py:17 | V63__row_authority.sql:138 | RowDelivery.java:519, VisibilityWithdrawals.java:105, V120__periodic_install.sql:96 | uguale |
| O / wait_attention | owners.py:221 | V132__continuous_waits.sql:31 | Vista SQL | uguale |
| O / csv_visibility_pauses | owners.py:223 | V105__csv_visibility.sql:51 | Vista SQL | uguale |
| O / csv_open_data_attention | owners.py:225 | V111__csv_open_data.sql:40, V132__continuous_waits.sql:55 | Vista SQL | uguale |
| O / row_periodic_pauses | owners.py:226 | V115__periodic_continuity.sql:176, V120__periodic_install.sql:258 | Vista SQL | uguale |
| O / api_fetch_incident | owners.py:227 | V52__api_unit_registration.sql:84 | SourceApiRecovery.java:290, V87__codelist_exchange.sql:48 | uguale |
| O / schema_surveillance_issue | owners.py:228 | V10__runtime_projection_schema_surveillance.sql:12 | SchemaSurveillanceService.java:39 | uguale |
| O / csv_comparison | owners.py:231 | V114__csv_version_comparison.sql:2 | CsvComparisonStore.java:44 | uguale |
| O / row_mapping_bundle | campione.py:108 | V60__row_model_v2.sql:25 | RowPublication.java:616 | corretto |
| S / semantic_publication_set | ontopia_check.py:31,39, owners.py:206, queue_inventory.py:84, mirror.py:168,177 | V1__semantic_registry.sql:37 | OntopiaPublication.java:254, V16__semantic_repeatability.sql:78, V1__semantic_registry.sql:90 | uguale |
| S / semantic_publication_member | ontopia_check.py:57,60,75,81,85 | V1__semantic_registry.sql:42 | V16__semantic_repeatability.sql:80, V1__semantic_registry.sql:91, V26__semantic_review_batch.sql:163 | corretto |
| S / ontopia_release | ontopia_check.py:39, ontopia_refresh.py:220, owners.py:206, queue_inventory.py:92 | V45__ontopia_publication.sql:3 | OntopiaPublication.java:259 | uguale |
| S / ontopia_revision | ontopia_check.py:58 | V45__ontopia_publication.sql:17 | ontopia-publication.sql:75 | uguale |
| S / artifact_revision | ontopia_check.py:61,76,82 | V1__semantic_registry.sql:13 | ArtifactService.java:91, CandidateAdoptionService.java:155/167, GovernanceService.java:47 | uguale |
| S / semantic_artifact | ontopia_check.py:78 | V1__semantic_registry.sql:5 | ArtifactService.java:89, CandidateAdoptionService.java:218/230, InterchangeService.java:25 | uguale |
| S / artifact_active_revision | ontopia_check.py:62,77,83 | V1__semantic_registry.sql:24 | V16__semantic_repeatability.sql:84, V1__semantic_registry.sql:93, V26__semantic_review_batch.sql:160 | uguale |
| S / row_model_live_catalog | ontopia_check.py:35,52, queue_inventory.py:87, mirror.py:166,179 | V37__live_catalog.sql:2 | LiveCatalog.java:222 | corretto |
| S / row_model_catalog_outbox | ontopia_check.py:35,53,69, owners.py:241, queue_inventory.py:91, mirror.py:167 | V30__row_model_catalog_outbox.sql:2 | RowModelOutbox.java:105 | corretto |
| S / discovery_drain_status | semantic_discovery_drain.py:710,750 | V33__discovery_frame.sql:240-241 | Vista SQL con discovery_frame_state a riga 234 | uguale |
| S / discovery_frame | ontopia_check.py:48, ontopia_refresh.py:212, owners.py:247, queue_inventory.py:158, semantic_database.py:332, semantic_discovery_drain.py:711,724,765,861, mirror.py:120,129,132,153,165 | V33__discovery_frame.sql:2 | DiscoveryFrame.java:46, V33__discovery_frame.sql:230 | corretto |
| S / discovery_frame_event | ontopia_refresh.py:213, semantic_discovery_drain.py:697,712,713, mirror.py:121 | V33__discovery_frame.sql:12 | V33__discovery_frame.sql:252 | uguale |
| S / discovery_attempt | ontopia_check.py:49, queue_inventory.py:146,149 | V12__discovery_durable_recovery.sql:22 | DiscoveryRecovery.java:752/757 | corretto |
| S / discovery_request | queue_inventory.py:129, instance.py:135, discovery-queue.sql:4 | V3__discovery_jobs.sql:1 | FrameCandidate.java:51, CandidateAdoptionService.java:58, DiscoveryJobService.java:80/92 | corretto |
| S / discovery_candidate | queue_inventory.py:143,151 | V3__discovery_jobs.sql:18 | CandidateAdoptionService.java:64, V12__discovery_durable_recovery.sql:136, V13__governed_discovery_adoption.sql:84 | corretto |
| S / audit_event | queue_inventory.py:154 | V2__governed_publication.sql:22 | DiscoveryService.java:1211/1302 | corretto |
| S / discovery_job_traffic | queue_inventory.py:153 | V24__discovery_traffic.sql:21 | JobDiscoveryTraffic.java:200/208, JobDiscoveryTraffic.java:223/231 | corretto |
| S / codelist_v2_run | ontopia_check.py:42, owners.py:254, mirror.py:173 | V49__codelist_v2.sql:3 | CodelistRetention.java:221, CodelistV2Worker.java:70, V51__codelist_v2_rebuild.sql:21 | corretto |
| S / codelist_v2_scheme | ontopia_check.py:99, owners.py:257 | V49__codelist_v2.sql:31 | CodelistV2Store.java:335, CodelistV2Worker.java:191, V51__codelist_v2_rebuild.sql:17 | uguale |
| S / codelist_v2_page | ontopia_check.py:92,95 | V49__codelist_v2.sql:45 | CodelistV2Worker.java:284 | corretto |
| S / ontopia_publication_attempt | ontopia_refresh.py:211, owners.py:246 | V46__ontopia_publication_attempt.sql:2 | RowModelCatalogAttempts.java:76, V58__ontopia_frame_generation.sql:9 | uguale |
| S / discovery_incident | owners.py:19 | V12__discovery_durable_recovery.sql:16 | DiscoveryRecovery.java:153, V12__discovery_durable_recovery.sql:97, V14__discovery_candidate_resilience.sql:121 | uguale |
| S / csv_reader_window | owners.py:235,239 | V43__csv_reader_proofs.sql:18 | CsvReaderRecovery.java:47, RowModelCsvStore.java:550 | uguale |
| S / row_model_csv_status | owners.py:237 | V35__csv_delivery.sql:11, V36__csv_admission_and_catalog_load.sql:36, V43__csv_reader_proofs.sql:42 | Vista SQL | uguale |
| S / row_model_catalog_load | owners.py:244 | V36__csv_admission_and_catalog_load.sql:12 | RowModelCatalogAttempts.java:70 | uguale |
| S / ontopia_result | owners.py:250 | V45__ontopia_publication.sql:25 | ontopia-publication.sql:126 | uguale |
| S / codelist_session | owners.py:252 | V41__codelist_verification.sql:22 | CodelistSessions.java:82 | uguale |
| U / lot_profile | campione.py:135, ontopia_check.py:104 | V47__deferred_visibility.sql:3 | LotCompatibility.java:801, LotControl.java:358 | corretto |
| U / lot_installation | ontopia_check.py:105 | V48__lot_alignment.sql:21 | LotCompatibility.java:813, V91__codelist_idle.sql:18 | uguale |
| U / lot_generation | campione.py:146 | V47__deferred_visibility.sql:95 | LotBuild.java:639, LotPromotion.java:715 | corretto |
| U / lot_candidate | campione.py:128,146 | V47__deferred_visibility.sql:33 | CsvVersionSql.java:251, LotClosure.java:53, LotGroupIntake.java:173 | corretto |
| U / urban_object_record | campione.py:82,190, evidence.py:33 | V40__identity_category_scope.sql:4 | ApiSourceObjects.java:164, CanonicalMaterializer.java:137, GovernedIdentityResolutionService.java:72 | corretto |
| U / object_revision | campione.py:190 | V2__canonical_revision_authority.sql:1 | CanonicalMaterializer.java:126 | uguale |
| U / open_data | campione.py:86 | V79__open_data.sql:6 | OpenDataParts.java:117, OpenDataState.java:199, OpenDataWorker.java:445 | corretto |
| U / open_data_edition | campione.py:85 | V79__open_data.sql:53 | OpenDataState.java:267, OpenDataWorker.java:280 | corretto |
| U / open_data_file | campione.py:89 | V79__open_data.sql:106 | OpenDataState.java:299, OpenDataWorker.java:326 | corretto |
| U / lot_issue | owners.py:23 | V48__lot_alignment.sql:182 | LotPromotion.java:163, V48__lot_alignment.sql:190 | uguale |
| U / codelist_incident | owners.py:267 | V55__codelist_pending_recovery.sql:83 | CodelistFetch.java:108, CodelistRecheck.java:335, CodelistRecoveryStore.java:197 | uguale |
| U / open_data_issue | owners.py:268 | V79__open_data.sql:121 | OpenDataState.java:287, OpenDataWorker.java:102 | uguale |
| U / lot_reference_install | owners.py:269 | V88__lot_references.sql:51 | LotReferenceInstallation.java:57, ReferenceDoubts.java:283, ReferenceRules.java:120 | uguale |
| U / api_source_block | evidence.py:32 | V42__api_source_object_state.sql:39 | ApiConflictOccurrences.java:265, ApiSourceObjects.java:267 | uguale |
| U / source_binding | evidence.py:32 | V1__handoff_and_resolution_core.sql:45 | ApiSourceObjects.java:210, GovernedIdentityResolutionService.java:74, IdentityGovernanceService.java:26 | uguale |
| U / resolution_issue | evidence.py:32 | V1__handoff_and_resolution_core.sql:71 | GovernedIdentityPreflight.java:106, GovernedIdentityResolutionService.java:204, GovernedIdentityReviewRepository.java:63 | uguale |
| U / handoff_intake | evidence.py:32 | V1__handoff_and_resolution_core.sql:3 | ApiConflictOccurrences.java:275, ApiQuarantineService.java:258, HandoffIntakeService.java:82 | uguale |
| U / materialization_job | evidence.py:32 | V1__handoff_and_resolution_core.sql:19 | ApiConflictOccurrences.java:273, ApiQuarantineService.java:252, ApiSourceObjects.java:51 | uguale |
| U / resolution_decision | evidence.py:33 | V1__handoff_and_resolution_core.sql:55 | GovernedIdentityResolutionService.java:103, GovernedIdentityReviewRepository.java:60, ObjectResolutionService.java:169 | uguale |
| U / materialization_observation | evidence.py:33 | V2__canonical_revision_authority.sql:61 | CanonicalMaterializer.java:364 | uguale |
| U / lake_object | evidence.py:33 | V10__lake_object_lifecycle.sql:1 | HandoffIntakeService.java:485, HistoricalReplayService.java:53, LakeCatalogRepository.java:110 | uguale |
| U / property_value | evidence.py:34 | V2__canonical_revision_authority.sql:40 | CanonicalMaterializer.java:128 | uguale |
| U / property_contribution_record | evidence.py:34 | V41__row_provenance_rollback.sql:4 | CanonicalMaterializer.java:233, V41__row_provenance_rollback.sql:8 | uguale |
| U / handoff_event | evidence.py:34 | V1__handoff_and_resolution_core.sql:82 | ApiQuarantineService.java:243, HandoffIntakeService.java:489, HistoricalReplayService.java:55 | uguale |
| U / lot_conflict | campione.py:127 | V47__deferred_visibility.sql:80 | LotIntake.java:531 | corretto |
| U / lot_human_approval | campione.py:131 | V50__lot_exchange.sql:65 | ApiQuarantineService.java:85 | corretto |
| U / governance_audit | campione.py:132 | V5__human_resolution_merge_split.sql:84 | ApiQuarantineService.java:76 | corretto |
| U / lot_delivery | campione.py:133 | V47__deferred_visibility.sql:55 | LotGroupIntake.java:579, LotIntake.java:298 | corretto |
| U / lot_control | campione.py:137 | V49__lot_control.sql:3 | LotControl.java:363 | corretto |
| U / lot_authority_event | campione.py:139 | V48__lot_alignment.sql:30 | LotControl.java:326 | corretto |
| U / lot_authority_fault | campione.py:141 | V48__lot_alignment.sql:41 | LotControl.java:401 | corretto |
| U / lot_stream_fault | campione.py:143 | V49__lot_control.sql:24 | LotControl.java:398 | corretto |

## Correzioni e prove

Ho aggiunto prima i casi che riproducono gli scarti, poi modificato i lettori. Le righe di prova riprendono le proiezioni degli scrittori indicati sopra, con identificativi e contenuti di esempio. Le prove con risposte simulate verificano il lettore Python. Quelle SQLite esercitano i predicati con adattamenti di sintassi e tipi. Le prove PostgreSQL condizionali non sono state eseguite.

| Scarto riprodotto | Prova in tests/ e controllo negativo |
|---|---|
| Catalogo ricreato con mappe vuote, ordine diverso da Java, ACK ancora recuperabile | test_d213_pipeline.py `test_live_manifest_bytes`, test_gateway_release.py `test_d213_open_requires_current_proofs`, test_site_ontopia.py `test_catalogue_keeps_local_maps_and_their_revision`, `test_live_catalog_java_order`, `test_outbox_and_index_resume`. Test su byte sostituiti, ordine inverso e HELD_. Corretto anche il campione della mappa per includere voci e targetVocabulary con revisione come in V22. |
| Autoverifica senza prova completa, stato ritentabile trattato come chiusura, cambio frame | test_d213_pipeline.py `test_selfcheck`, `test_active_frame_waits`, test_site_ontopia.py `test_frame_in_transition`. I casi per tentativo estraneo, traffico e audit alterato sono anche in `test_worker_rows` per PostgreSQL. |
| Run corrente riacquisibile, date non valide o intervalli vuoti, codici locali trattati come indici | test_site_ontopia.py `test_outbox_and_index_resume`, `test_intervals_like_semantic`, `test_local_codes_are_not_index_publications`, `test_semantic_checkout` sui vettori del checkout. test_d213_pipeline.py `test_consumers_sql` richiede PostgreSQL. |
| Pratica o lotto rimossi dal risultato proprio durante un cambio di stato | test_collaudo.py `ApplicationReadback.test_wait_and_refusal` e `test_owner_recovery`. Provati ripresa, scadenza tecnica, prove mancanti, veto confermato, posizione già presa, conflitto, profilo revocato e scarto approvato. |
| Oggetto categorizzato invisibile e CSV approvato escluso per il flag draft | test_a5_salute_copie.py `test_categorized_udp_witness` e `test_published_draft_is_a_witness`. Provate anche edizione non pubblicata e copia obsoleta. |
| Incidente discovery assente dal monitoraggio MCP | test_salute_soccorso.py `test_csv_discovery_wait`. test_d213_pipeline.py `test_mcp_incidents_sql` copre anche il vecchio checkpoint senza campo e la revisione terminale, con PostgreSQL. |

### Comandi eseguiti

Letture locali con `git status --short`, `git rev-parse HEAD`, `git grep -n`, `git diff`, `git diff --stat`, `git diff --check`. Per ciascun modulo ho usato `git -c safe.directory=… -C … rev-parse HEAD`, `diff --name-only`, `ls-tree -r --name-only` e `show COMMIT:percorso`, anche su più file per invocazione. Ho estratto e confrontato i sorgenti in file temporanei con Python. Il flag safe.directory era limitato alla singola invocazione per la diversa proprietà delle worktree.

PowerShell usa il punto e virgola nel percorso di ricerca. L’interprete è quello locale di Codex. Dopo l’errore di import di yaml ho incluso la directory locale che contiene PyYAML. Di seguito le invocazioni di prova principali, omettendo la redirezione dei log temporanei.

```powershell
$env:PYTHONPATH="tests/integration;tests;tools;.;../_corsie/venv-gateway/Lib/site-packages"
$env:PYTHONUTF8="1"
$env:OUF_SEMANTIC_CHECKOUT=(Resolve-Path ../wt-1270).Path
$py="C:/Users/NOBILI/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe"
& $py -B -m unittest test_d213_pipeline.Pipeline.test_selfcheck test_site_ontopia.Delivery.test_live_catalog_java_order test_site_ontopia.Delivery.test_outbox_and_index_resume test_gateway_release.Phases.test_d213_open_requires_current_proofs test_salute_soccorso.Operazioni.test_csv_discovery_wait test_a5_salute_copie -k "test_"
& $py -B -m unittest test_d213_pipeline.Pipeline.test_live_manifest_bytes test_gateway_release.Phases.test_d213_open_requires_current_proofs
& $py -B -m unittest test_collaudo.ApplicationReadback test_site_ontopia.Delivery.test_frame_in_transition test_site_ontopia.Delivery.test_intervals_like_semantic test_a5_salute_copie.Automatic.test_published_draft_is_a_witness
& $py -B -m unittest test_site_ontopia.Delivery.test_semantic_checkout test_site_ontopia.Delivery.test_local_codes_are_not_index_publications test_d213_pipeline.Pipeline.test_selfcheck test_d213_pipeline.Pipeline.test_active_frame_waits
& $py -B -m unittest test_d213_pipeline test_site_ontopia test_gateway_release test_salute_soccorso test_a5_salute_copie test_ripristina_a5 test_site_health_sources test_collaudo
& $py -B -m unittest test_ontopia_refresh test_first_install_checks test_module_release_instance test_module_release_flyway test_module_release_generation_mcp test_module_release_retention_032 test_module_release_t2 test_collaudo_accessi test_collaudo_human test_collaudo_mcp_tls test_collaudo_prova test_site_authorization test_site_expiry test_privileged_executor
& $py -B -m unittest test_d213_pipeline test_site_ontopia test_gateway_release test_salute_soccorso test_a5_salute_copie test_ripristina_a5 test_site_health_sources test_collaudo test_privileged_executor.SeparateSemantic test_privileged_executor.Protocol.test_worker_proof_is_private_and_only_reads
& $py -B -m unittest test_d213_pipeline test_site_ontopia test_gateway_release test_salute_soccorso test_a5_salute_copie test_ripristina_a5 test_site_health_sources test_collaudo test_ontopia_refresh test_first_install_checks test_module_release_instance test_module_release_flyway test_module_release_generation_mcp test_module_release_retention_032 test_module_release_t2 test_collaudo_accessi test_collaudo_human test_collaudo_mcp_tls test_collaudo_prova test_site_authorization test_site_expiry test_privileged_executor
& $py -B -m unittest test_collaudo.ApplicationReadback.test_owner_recovery
& $py -B -m unittest test_collaudo.ApplicationReadback
& $py -B -m unittest test_collaudo test_ripristina_a5 test_a5_salute_copie test_collaudo_prova test_collaudo_accessi test_collaudo_human test_collaudo_mcp_tls
```

La selezione congiunta ha eseguito **656 prove, 639 superate e 17 saltate**. Dopo l’ultima modifica alla ripresa delle righe storiche, la selezione di collaudo, copie e ripristino ha eseguito **127 prove, 126 superate e una saltata**. I due conteggi si sovrappongono. Prima della correzione la prova di ripresa si fermava con Held su BUDGET e poi con lease attiva su EXPIRED. Nessun errore nelle due esecuzioni conclusive.

### Limiti e verifiche sul sito

- Mancano psql e banche di prova configurate. Servono PostgreSQL con le migrazioni delle due revisioni, `OUF_TEST_SQL` e il servizio di prova `OUF_D213_TEST_PGSERVICE` per i casi condizionali. Verificare anche la resa JSONB delle impronte per gli oggetti con e senza categoria e la lettura delle relazioni di recupero con i ruoli installati.
- Provare il ciclo catalogo → ACK → worker → apertura con i servizi reali, il passaggio tra frame e la ripresa durante la promozione. La prima installazione D-213 crea una base vuota in tools/platform_restart/mirror.py:40-43 e tools/site_profile/d213.py:743-755 ricontrolla quella forma al primo ACK. Ho mantenuto questo vincolo. La verifica del lettore con mappe locali non dimostra l’apertura iniziale su una banca prepopolata. Il percorso di aggiornamento gestisce separatamente le pubblicazioni HUMAN.
- La nuova sonda cambia il sigillo di tools/site_health/owners.py:368-371. Per un sito esistente occorre aggiornare vista e sigillo insieme con scripts/a5/salute.py:51-76 e verificarli con i privilegi effettivi. Nessuna vista o autorizzazione è stata modificata sul sito.
- Restano da verificare Keycloak, ACL, HBA, lettura SQLite del Gateway attivo, indici e ricevute su disco, copia e ripristino con gli stessi testimoni e collaudo fino al grafo UDP. Nessun uso di rete o Docker, nessun intervento sulle sei worktree, nessuno staging o commit.
