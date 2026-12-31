# Task 1356 · Impostazioni della prima installazione

La prima tabella è l’elenco unico letto da `tests/test_install_settings.py`. Ogni riga raggruppa solo chiavi con la stessa decisione. MANCA indica un blocco ancora aperto. Il test richiede l’uguaglianza esatta con i vuoti generati per modulo, quindi una nuova lettura, una rimozione o una nuova copertura impone di aggiornare la decisione. Le righe di codice si riferiscono ai worktree indicati nel task.

## Registro dei vuoti

| Modulo | Chiavi | Classe | Motivo e lettore | Effetto del vuoto |
|---|---|---|---|---|
| onboarding ingestion udp semantic gateway | `ouf.authorization.bundle-file` `ouf.authorization.bundle-id` `ouf.authorization.bundle-version` `ouf.authorization.bundle-sha256` | SPENTA | Nessun bundle statico primario. AuthorizationAutoConfiguration.java:16-20 | Aggiornamento dal registro o sincronizzatore locale. |
| onboarding | `ouf.authorization.registry-url` `ouf.authorization.registry-token-file` | SPENTA | Onboarding sincronizza la propria policy. AuthorizationRuntimeSynchronizer.java:51, AuthorizationAutoConfiguration.java:24-29 | Nessun polling remoto del proprio registro. |
| onboarding | `ouf.authorization.analysis-mandate.local.keycloak.scopes-attribute` | FACOLTATIVA | Attributo aggiuntivo non configurato nel realm. KeycloakMandateIam.java:166-167 | Nessun filtro attributi aggiuntivo sugli scope. |
| onboarding | `ouf.authorization.analysis-mandate.rights-uri` `ouf.authorization.analysis-mandate.rights-ssl-bundle` | SPENTA | LOCAL vieta entrambi i parametri del servizio diritti esterno. AnalysisMandateSettings.java:26 | Nessun effetto sui mandati locali. |
| onboarding | `ouf.authorization.bootstrap.superadmin-subject` | FACOLTATIVA | Il ruolo amministratore esclude un soggetto nominativo. BootstrapAdministrator.java:23,45-55 | Vale la designazione per ruolo. |
| onboarding | `ouf.authorization.row-control.revocation-client` `ouf.authorization.row-control.revocation-scope` | MANCA | Occorrono mittente SERVICE dedicato e scope esclusivo anche a periodicità spenta. RowAuthorityApi.java:174-207, PolicyRowAuthority.java:48-50 | Rifiuto della revoca IAM di riga. |
| onboarding | `ouf.onboarding.files.gpkg.geometry-access-label` | SPENTA | La prima installazione offre CSV ed Excel, senza autorizzazione geometrie. ManagedGeometryPreview.java:43 | Anteprima GPKG negata. |
| onboarding | `ouf.onboarding.open-data.hvd-categories` `ouf.onboarding.open-data.indexed-choices` | FACOLTATIVA | Mappe iniziali vuote, nessuna categoria HVD o scelta indicizzata fornita. OpenDataSettings.java:43-44 | Nessuna voce aggiuntiva nel selettore. |
| onboarding | `ouf.onboarding.row-model.csv-module-max-rows` | FACOLTATIVA | Il minimo usa il limite locale. Gateway controlla i byte, manca un massimale di righe attestato per tutti. CsvChainRows.java:18-43 | Riepilogo INCOMPLETE, limite locale applicato. |
| onboarding | `ouf.onboarding.row-model.discovery-proof-url` | SPENTA | Il sito senza liveCatalog non propone discovery esterna. Con liveCatalog il generatore passa la URL privata via ambiente. RowSemantic.java:126-132 | Senza URL a funzione accesa la prova viene rifiutata. |
| onboarding | `ouf.onboarding.row-model.ingestion-next-client` `ouf.onboarding.row-model.udp-next-client` | FACOLTATIVA | Nessuna rotazione in corso. CsvExecutionRule.java:60-61,149-154 | Restano i lettori correnti. |
| onboarding | `ouf.onboarding.row-model.profiles-file` `ouf.onboarding.row-model.units-hash` | SPENTA | Nessun profilo statico di unità approvato. Le pratiche CSV seguono il percorso dedicato. RowDraft.java:66-78,96-104 | Indisponibili le aperture da profilo statico. |
| onboarding | `ouf.onboarding.row-model.token-file` | SPENTA | V2 separa token di catalogo e valutazione. RowSemantic.java:289-301 | Solo V1 richiede il token comune. |
| onboarding | `ouf.onboarding.source-api.binding-titles` `ouf.onboarding.source-api.snapshot-guarantees` | SPENTA | Nessun gestionale registrato. SourceApiInstallation.java:13-17 | Nessun titolo o garanzia di snapshot API. |
| onboarding | `ouf.onboarding.source-api.custody-directory` `ouf.onboarding.source-api.workload-tenant` | SPENTA | sourceApi disattivata. SourceApiFileCustody.java:19-28 | Nessuna custodia di credenziali API. |
| onboarding | `ouf.onboarding.source-api.gateway-base-url` `ouf.onboarding.source-api.token-file` | SPENTA | Nessuna acquisizione da gestionali. SourceApiTransport.java:16-19 | Trasporto API assente. |
| onboarding | `ouf.onboarding.source-api.ingestion-service-principal` | SPENTA | Avvisi di cambio schema API spenti. SourceApiSchemaNotices.java:42 | Nessun avviso API accettato. |
| onboarding | `ouf.workflow.table-review.mcp-url` | SPENTA | tableReview disattivata da D-223. I fogli seguono il CSV. TableReviewOwner.java:32-33 | Pagina storica assente. |
| onboarding | `ouf.workflow.ths.mandate-owner-path` | FACOLTATIVA | Collegamento personale solo se specificato dal sito. RecoveriesThs.java:147-148 | Nessun link personale nei recuperi in sola lettura. |
| ingestion | `ouf.ingestion.codelist-first-lot-sources` | MANCA | La sonda confronta lo scope con ID espliciti. La distinta non contiene gli ID delle future pratiche. CodelistIngress.java:59-68,135-145 | Dopo indisponibilità non si conferma la capacità della fonte. |
| ingestion | `ouf.ingestion.codelist-v2-identity-rule-hashes` | FACOLTATIVA | Nessuna regola di identità approvata. CodelistIndexCache.java:48,62 | Nessuna promozione dei codici a identità. |
| ingestion | `ouf.ingestion.gateway.base-url` | SPENTA | Trasporto per fonti API spento. Il CSV usa exchange-gateway-url. HttpGatewaySourceClient.java:19,35 | Nessun fetch da gestionale. |
| ingestion | `ouf.ingestion.mapping-bundle.fetch-scope` `ouf.ingestion.mapping-bundle.periodic-assignments` | SPENTA | Acquisizione esplicita, senza periodicità. MappingInstallation.java:320-333, PeriodicProfile.java:17-21 | Nessun fetch pianificato. |
| ingestion | `ouf.ingestion.mapping-bundle.publication-checksums` | FACOLTATIVA | Nessuna prenotazione preventiva di bundle nativi. MappingReservation.java:10-16, MappingInstallation.java:345,792 | Nessun checksum riservato. |
| ingestion | `ouf.ingestion.startup.schema-mode` `spring.flyway.enabled` | SPENTA | L’avvio usa le migrazioni Flyway. IngestionValidateOnlyStartup.java:14-19 | Nessun avvio VALIDATE_ONLY. |
| udp | `ouf.udp.deferred-visibility.periodic-authorization-certificate-sha256` `ouf.udp.deferred-visibility.periodic-ingestion-certificate-sha256` `ouf.udp.deferred-visibility.periodic-onboarding-certificate-sha256` `ouf.udp.deferred-visibility.periodic-partition-key` | SPENTA | periodic disattivata. RuntimeIntakeAuthorization.java:24-26, LotHead.java:24-38 | Nessuna partizione periodica ammessa. |
| udp | `ouf.udp.historical-contracts.catalog-path` | SPENTA | Nessun catalogo storico da ripristinare. HistoricalContractCatalog.java:29 | Contratti storici non risolti. |
| udp | `ouf.udp.lake.maintenance.worker-id` `ouf.udp.lake.shadow.worker-id` | FACOLTATIVA | I worker generano UUID. LakeMaintenanceWorker.java:14, LakeShadowRebuildWorker.java:12 | Nessun ID persistente imposto. |
| udp | `ouf.udp.open-data.hvd-categories` | FACOLTATIVA | Il sito non fornisce categorie HVD. OpenDataConfig.java:34 | Nessuna categoria HVD selezionabile. |
| udp | `ouf.udp.permits-not-before` | FACOLTATIVA | Soglia di invalidazione dopo ripristino, assente su database nuovo. LotControl.java:34,50 | Nessun taglio temporale aggiuntivo. |
| udp | `ouf.udp.references.configuration` | FACOLTATIVA | Il flusso Onboarding prosegue anche senza esportazione statica. LotReferenceFeed.java:35-38,49-70 | Nessun evento precaricato. |
| udp | `ouf.udp.spatial.grid-manifest` | SPENTA | Nessuna trasformazione con griglia predisposta. GovernedCrsTransform.java:63-64 | Trasformazioni che richiedono griglie negate. |
| semantic | `ouf.semantic.discovery-worker.v32-provider-id` | FACOLTATIVA | Nessun provider storico v32 da migrare. DiscoveryService.java:202-206 | Nessuna associazione retroattiva. |
| semantic | `ouf.semantic.providers.live.gateway-auth.client-id` `ouf.semantic.providers.live.gateway-auth.client-secret-file` `ouf.semantic.providers.live.gateway-auth.scope` `ouf.semantic.providers.live.gateway-auth.token-endpoint` | SPENTA | Profilo mirror con autenticazione live spenta. GatewayOAuthProperties.java:8-12, ontopia.py:141 | Nessuna richiesta OAuth esterna. |
| semantic | `ouf.semantic.providers.live.origin-attestation.installation-id` `ouf.semantic.providers.live.origin-attestation.public-key` | SPENTA | Il mirror non attesta risposte esterne. LiveCatalogRegistry.java:63-65 | Nessuna attestazione live. |
| semantic | `ouf.semantic.providers.ontopia-mirror.provenance-base-url` | FACOLTATIVA | Base pubblica aggiuntiva facoltativa. OntopiaMirrorProperties.java:31-35 | Nessun URL di provenienza costruito dalla base. |
| semantic | `ouf.semantic.row-model.catalog-hash` | SPENTA | Il catalogo remoto risolve il proprio pin. RowModelAssessmentService.java:18-19,64, RowModelCatalog.java:243 | Il valutatore locale richiederebbe un hash statico. |
| semantic | `ouf.semantic.row-model.codelist-v2-identities-file` | FACOLTATIVA | Senza policy approvate il registro è vuoto. RowModelRemoteConfiguration.java:141-145, CodelistV2Identities.java:21,61-63 | Regole con identityPolicy non autorizzate. |
| semantic | `ouf.semantic.row-model.sources` | FACOLTATIVA | Le sorgenti possono essere risolte dal registro e dai pin. CodelistSessions.java:38-52 | Nessun elenco statico di riserva. |
| semantic | `ouf.semantic.row-model.vocabularies` | FACOLTATIVA | Nessuna revisione amministrata aggiuntiva. Restano gli schemi del catalogo. RowModelNegotiation.java:21-24, CodelistV2Worker.java:55, RowModelCatalog.java:78-91 | Nessun predicato di livello aggiunto dal profilo. |
| semantic | `ouf.semantic.tls.renewer-sha256` | SPENTA | Nessun chiamante della challenge HTTP dedicata nel profilo iniziale. StartupAvailability.java:23-36 | Challenge HTTP dedicata negata. |
| mcp | `HOSTNAME` | FACOLTATIVA | Nome fornito dal runtime. main.go:243 | Il worker perde il suffisso identificativo se manca anche nel runtime. |
| mcp | `MCP_AUTHORIZATION_BUNDLE_REFRESH` `MCP_AUTHORIZATION_MAX_STALENESS` | FACOLTATIVA | Aggiornamento a 30 secondi e anzianità massima di 300 secondi. main.go:342,352 | Restano i limiti interni. |
| mcp | `MCP_FINGERPRINT_KEY` `MCP_WORKLOAD_TOKEN` | SPENTA | OIDC e chiave su file sostituiscono i segreti in ambiente. main.go:135-147,175-186 | Nessun segreto inline. |
| mcp | `MCP_HOST_FILE_ORIGINS` | SPENTA | Il selettore gestito esclude origini host. main.go:398-412 | Assente il caricamento da origini host. |
| mcp | `MCP_MAINTENANCE_BATCH` `MCP_MAX_UNKNOWN_HOLD` | FACOLTATIVA | Manutenzione con 50 elementi e attesa di 24 ore. main.go:198,225-226 | Rimangono i valori interni. |
| mcp | `MCP_MIGRATION_APPLICATION_ROLE` `MCP_MIGRATION_DATABASE_OID` `MCP_MIGRATION_RETENTION_FUNCTION_SHA256` | SPENTA | Migrazione amministrativa di reprocessing separata. main.go:92-104 | Nessun reprocessing amministrativo. |
| mcp | `MCP_OIDC_BASE_SCOPES` `MCP_OIDC_RECOVERY_SCOPES` | FACOLTATIVA | Il client aggiunge gli scope obbligatori. BASE è scritto vuoto. main.go:132-145,215 | Nessuno scope supplementare. |
| mcp | `MCP_REPROCESSING_EXISTING_POLICY_FILE` `MCP_REPROCESSING_KEY_PROFILE_FILE` `MCP_REPROCESSING_KEY_PROFILE_SHA256` `MCP_REPROCESSING_PERMIT_FILE` | SPENTA | Manca un permesso separato per reprocessing. main.go:500-506 | Rielaborazione non abilitata. |
| mcp | `OUF_ADMISSION_CALLS_PER_MINUTE` `OUF_WAIT_DURATION_SECONDS` `OUF_WAIT_INTERVAL_SECONDS` `OUF_WAIT_MAX_ACTIVE` `OUF_WAIT_MAX_SECONDS` `OUF_WAIT_NO_PROGRESS_SECONDS` `OUF_WAIT_OWNER_READS_PER_SECOND` `OUF_WAIT_PER_PRINCIPAL` | FACOLTATIVA | La funzione setting usa i limiti interni quando la variabile è assente. wait.go:148-168 | Attesa e ammissione mantengono le soglie del modulo. |
| mcp | `OUF_WAIT_KEY_BASE64` | FACOLTATIVA | Il firmatario usa la chiave di installazione con separazione di dominio. wait.go:178-190 | Nessuna chiave separata. |
| mcp | `OUF_ANALYSIS_BATCH_PAGE_BYTES` `OUF_ANALYSIS_BATCH_PROVIDER_DISPATCHES` `OUF_ANALYSIS_CURSOR_SECONDS` `OUF_ANALYSIS_MAX_COLUMN_REFORMULATIONS` `OUF_ANALYSIS_PREVIEW_PAGE_SIZE` `OUF_ANALYSIS_SUMMARY_PAGE_BYTES` | FACOLTATIVA | Limiti iniziali passati a setting. analysis_summary.go:546-551 | Nessuna personalizzazione delle pagine, dei cursori e delle chiamate. |
| mcp | `OUF_ANALYSIS_DISCOVERY_DESCRIPTION` | FACOLTATIVA | Solo false esclude la descrizione. batch.go:231 | Descrizione inclusa. |
| mcp | `OUF_ANALYSIS_LIVE_CATALOGS_ENABLED` `OUF_CSV_EXTERNAL_DISCOVERY_V2_ENABLED` | SPENTA | Il sito di prova è senza liveCatalog. Con catalogo esterno il generatore accende entrambe. csv.go:14,20 | Discovery esterna non offerta nel profilo mirror. |
| mcp | `OUF_ANALYSIS_ROW_MODEL_V2_UNITS` `OUF_ANALYSIS_ROW_MODEL_V2_UNITS_HASH` | SPENTA | Il CSV e le aperture con prova di lettura seguono rami dedicati. row_profile.go:36-42,73-83 | Selezione statica delle unità non disponibile. |
| mcp | `OUF_DISPLAY_TIME_ZONE` | FACOLTATIVA | Il modulo dispone di un fuso di presentazione predefinito. zone.go:16-23 | Nessuna personalizzazione della visualizzazione. |
| mcp | `OUF_MCP_CSV_LINK_MAX_DEPTH` | FACOLTATIVA | Il modulo limita già la profondità dei collegamenti. csv_catalog_terms.go:219 | Resta la profondità interna. |
| gateway | `OUF_CODELIST_CLIENT_CERT` `OUF_CODELIST_CLIENT_KEY` | FACOLTATIVA | Senza entrambe le variabili il worker rilegge i file montati. codelist_client.lua:1-14 | Resta attiva la rotazione su file. |
| gateway | `OUF_CODELIST_NATIVE_BINDINGS` | SPENTA | nativeMode disabled, nessuna sorgente nativa registrata. codelist_exchange.lua:667, foundation.py:309-313 | Nessun inoltro a sorgenti native. |

## Correzioni e risultati del confronto iniziale

Il confronto fornito trova 175 nomi in Onboarding, 99 in Ingestion, 98 in UDP e 65 in Semantic. Il file di prova fotografa una configurazione precedente. Il controllo eseguibile confronta i sorgenti con una nuova generazione offline. Di seguito le chiavi corrette e i principali casi già coperti, esclusi dal registro dei vuoti.

| Modulo e chiave | Classe | Motivo e righe | Effetto se manca |
|---|---|---|---|
| Onboarding e Ingestion `ouf.protected-log.tenant-id` | MANCA, corretta | Il tenant viene dal sito in csv_config.py:132. ProtectedLogApi.java:30 e ProtectedLogTrustedHumanApi.java:20-22 richiedono un proprietario. | Accesso ai log protetti negato. |
| Semantic `ouf.authorization.ths.public-origin` | MANCA, corretta | csv_config.py:143 usa la medesima origine pubblica HTTPS di Onboarding. GovernanceService.java:202-205 costruisce il link. | La risposta omette il collegamento alla revisione HUMAN. |
| Onboarding `ouf.authorization.row-control.revocation-gateway-sha256` | MANCA, corretta | csv_config.py:207 usa l’impronta del peer Gateway con il prefisso richiesto da RowAuthority.java:21-24. | Verifica del peer impossibile. Restano necessari i due binding IAM nel registro. |
| Onboarding `ouf.onboarding.row-control.periodic-gateway-sha256` | MANCA nel campione, già corretta | CsvBinding.java:41-47 e RowAuthorityApi.java:30 usano il pin anche senza pianificazione. csv_config.py:224 lo scrive. | Acquisizione respinta. |
| Onboarding `ouf.onboarding.source-time-zone` | MANCA, corretta | csv_config.py scrive il campo facoltativo `sourceTimeZone` della distinta, in assenza Europe/Rome come le date mostrate in chat. XlsxUnitReader.java:180 | Ogni foglio Excel con data e ora veniva rifiutato. |
| Onboarding `ouf.onboarding.wait-max-seconds`, `ouf.onboarding.handoff-retention-seconds` | FACOLTATIVA | ManagedFileChatHandoff.java:37-38 legge i valori di application.yml:146-147. | Rimangono 3.600 e 86.400 secondi. |
| Onboarding `ouf.onboarding.row-model.csv-max-cells` | FACOLTATIVA | CsvLimits.java:21-26 e application.yml prevedono 2.000.000 di celle, come csv_limits.py:9. | Rimane lo stesso limite. |
| Onboarding `ouf.onboarding.row-model.discovery-v2-enabled` e Semantic `ouf.semantic.csv-external-discovery-v2-enabled` | SPENTA senza liveCatalog | RowCsvPractice.java:220 e DiscoveryService.java:42. first_features.py:130-148 e d213.py:297-300 proiettano i nomi ambiente di application.yml con liveCatalog. | Senza questi flag manca l’offerta esterna. Il test copre anche il profilo acceso e la URL di prova. |
| UDP `ouf.udp.codelist-identity-key`, `ouf.udp.materialization-recovery.cursor-key` | Già scritte | d213.py:305-311 monta i valori privati, csv_config.py:135-136 importa la directory. CodelistPendingRepository.java:15 e PageCursor.java:22-31. | Si perdono le chiavi di sito per identità e continuità dei cursori. |
| UDP `spring.datasource.password` | Già scritta | d213.py:282-287 e generation.py:15-17 montano la foglia richiesta da StartupAvailability.java:55-56. | Avvio rifiutato. |
| Semantic `ouf.semantic.published-batch.max-intents`, `max-hits`, `max-request-bytes`, `max-response-bytes` | FACOLTATIVA | PublishedBatchApi.java:49-52 e application.yml:86-91. | Rimangono 64 intenti, 3 risultati, 65.536 byte in ingresso e 262.144 in uscita. |
| Semantic `ouf.semantic.reference-batch.max-items`, `max-request-bytes` | FACOLTATIVA | ReferenceBatchBody.java:23-24 e application.yml:83-85. | Rimangono 1.024 elementi e 262.144 byte. |
| Semantic `ouf.semantic.column-meaning.name`, `identifier` | FACOLTATIVA | ColumnSearch.java:66-67 e application.yml:37-39. | Restano le proprietà L0 del modulo. |

Il valore `ouf.semantic.read` in ArtifactApi.java:28 è un nome di autorizzazione. Le tre URL `ingestion-check-url`, `udp-check-url` e `distinct-url` in application.yml:103-105 di Onboarding non hanno un lettore Java trovato nel modulo. La revisione usa un predefinito annidato in ReviewCardLifetime.java:6. Il valore finale è PT8H.

## Interventi aperti

* **Revoche di riga.** Onboarding, docs/CONFIGURATION_REGISTER.md:101 e docs/ROW_QUALIFICATION.md:59, richiede un client SERVICE dedicato, uno scope esclusivo e l’esposizione concordata della POST. La distinta iniziale non identifica quel produttore. Occorre definire il binding nel contratto Gateway e IAM, poi passarlo alla generazione. La revoca dei mandati di analisi usa un altro scope. Il pin da solo non abilita la revoca.
* **Recupero del primo lotto.** Ingestion, CodelistIngress.java:59-68 e 135-145, deve poter risolvere lo scope dalle sorgenti ammesse anche dopo l’installazione. La mappa nativa di access.py:54-62 contiene digest e destinazioni, non gli ID di sorgente. Serve una risoluzione governata nel modulo oppure la consegna degli ID al momento della registrazione. Non rimuovere i controlli su tenant e certificato.
* **Date Excel.** Serve un fuso IANA esplicito del titolare dei dati nella distinta o per singola sorgente. Onboarding, ManagedFileContentInspector.java:72-74 e XlsxUnitReader.java:180, non può dedurlo dall’offset della data di installazione. Il fuso di presentazione MCP non costituisce un'autorizzazione a interpretare le celle con quel fuso.

## Verifica riproducibile

Da root con `tests`, `tests/integration`, `tools` e la root in PYTHONPATH, eseguire `python -X utf8 -B -m unittest -v test_install_settings`. Le variabili `OUF_ONBOARDING_SOURCE`, `OUF_INGESTION_SOURCE`, `OUF_UDP_SOURCE`, `OUF_SEMANTIC_SOURCE`, `OUF_MCP_SOURCE` e `OUF_GATEWAY_SOURCE` prevalgono sui worktree fratelli. Solo il confronto dei moduli assenti viene saltato.

La prova riutilizza la distinta di test A5, la configurazione di bootstrap, il profilo TLS, d213.application, la proiezione database, ontopia.properties e gli argomenti Gateway. Il controllo statico riconosce le forme di lettura presenti nei moduli, incluse costanti Go, wrapper, record Spring annidati e chiavi composte di CodelistGateway. Non esegue Spring, Go o Lua. Per Lua verifica i nomi letterali e i riferimenti alle chiavi nelle etichette delle rotte generate dalla fixture. Nuove forme dinamiche richiedono di estendere il lettore.

Le prove sui quattro valori hanno fallito prima della modifica e sono passate dopo. Sette prove di test_install_settings superate con i sei worktree. Eseguite anche test_a5_evidence, test_d213_pipeline, test_site_access, test_a5_human e test_prove_in_ci. Cinque salti nelle suite esistenti. L’unico errore di import di PyYAML è stato risolto rieseguendo test_window_workflows con la libreria locale. Nessuna prova runtime o su dati reali.
