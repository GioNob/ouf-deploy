# Sprint 05 · 37 · Profili e ritorni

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
python -B -m tools.row_model_profiles integrated "$EsportazioniSintetiche" --approval-hash "$ImprontaApprovazione"
python -B -m tools.row_model_profiles load "$CampioniSintetici"
```

`reference` confronta l'inventario dei 51 JSON v2 e H di ciascuno. I validatori originali v1/v2 richiedono anche jsonschema. `integrated` confronta esportazioni già prodotte in ambiente isolato. Non scarica immagini e non avvia PostgreSQL. `test_integrated_export_doubles` crea in una directory temporanea un esempio eseguibile di tutti gli input. H usa UTF-8, chiavi in ordine UTF-16 unsigned, interi sicuri, array ordinati e prefisso sha256. Il digest dello ZIP usa i byte originali.

### Formato di scambio proposto per la qualifica

* `approved.json` viene dal coordinatore. Passare H del file JSON canonico dal canale di approvazione indipendente. Contiene pin di piano, profilo, A2, manifest pubblico, parametri, selezione, catalogo, checksum nativi, candidato, istanti, ambiti già legati e archi D-080. Ogni arco indica previous, candidate, previousConfig, candidateConfig, database, sql, migrations, states e ciHash della prova del modulo. Ogni `<modulo>-ci.json` riporta gli stessi dati, immagine, configurazione e database al riavvio, dipendenze conservate, controlli superati, fault e v1. Vedere [confronto per salto](../tools/row_model_profiles/release.py).
* `observed.json` contiene sequenza, eventi A2, bindings estratti dagli artefatti candidati per le sole proprietà in matrice, switches osservati, delta, parametri, opzioni Gateway e osservazioni del bundle. Gli export devono essere indipendenti dal profilo atteso. Includere `a2.zip` originale, `gateway-qualification.json` con le tre generazioni off, dual e signed e `gateway-routes.json` con i gruppi routes, gateway.rowModel.catalogMethod, catalogBodyBytes e limits osservati. L'autenticità del canale CI e delle ricevute è a carico della pipeline esistente. Una simulazione con i due lati prodotti dalla stessa fixture prova il confronto soltanto.
* `manifest.json`, `release.json`, `semantic-view.json` di 31, `profiles.json` dai byte del file O, `sources.json`, `pairs.json` e `approval32.json` di 32. Le ultime tre liste (per l'approvazione il membro selection) seguono l'ordine delle sole regole v2. Le impronte delle singole PAIR sono parte dell'approvazione. I campi di prova locali non si aggiungono al comando firmato.
* `candidate.json` è la busta pubblicata da 32. `runtime.json` è la risposta runtime con il documento nativo in bundle. Confrontare anche le ricevute originali dei consumatori fuori da questa sintesi. La qualifica incrociata sulle revisioni finali 31–36 è pendente.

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
| ouf.udp.deferred-visibility.enabled, ouf.udp.materialization-recovery.enabled | OUF_UDP_DEFERRED_VISIBILITY_ENABLED, OUF_UDP_MATERIALIZATION_RECOVERY_ENABLED | 35 | false o recovery storica | policy, storico OUF_UDP_HISTORICAL_CONTRACT_CATALOG_PATH, profili e worker | isolare candidate e conservare ACK |
| --include-row-model, --include-row-model-v2 | OUF_GATEWAY_INCLUDE_ROW_MODEL, OUF_GATEWAY_INCLUDE_ROW_MODEL_V2 | 36 | assenti | solo true letterale, firma v1 richiede --include-analysis-batch-start | mantenere rotte per drenaggio |
| --include-source-api, --include-source-api-conversation, --include-schema-change, --include-handoff-outcome-read | OUF_GATEWAY_INCLUDE_SOURCE_API, OUF_GATEWAY_INCLUDE_SOURCE_API_CONVERSATION, OUF_GATEWAY_INCLUDE_SCHEMA_CHANGE, OUF_GATEWAY_INCLUDE_HANDOFF_OUTCOME_READ | 36 | indipendenti | bundle verificato e grant distinti | bundle precedente dopo i moduli |
| gateway.rowModel.catalogMethod, routes e limits | profilo e riferimenti privateRoutes, serviceLimits | 36 | POST, corpo vuoto | mediazione privata, manifest pubblico identico | conservare listener fino alla fine |
| batchOptIn, dispatchEnabled, OUF_ANALYSIS_RUN_ENABLED | D-104, T2, ENV MCP | 32/33/36 | false | M8 sotto lock | chiudere e rileggere |
| verticalMock, projection e sourceQuota | riferimenti vertical | 39 | spento | D-119/126, D-117 | isolare il mock e preservare cursore |

Gli slot `installationRefs` sono riferimenti logici `ref:…` della preparazione privata. Ripetere perHost per ogni modulo, Authorization, verticale e IAM esterno. Host, domini, IP, CIDR, rete, porta, container, identità, trust, registri, release e quote possono differire. Il piano non risolve segreti. Fornire al processo solo il suo mount o percorso e il relativo client. Riutilizzare i [binding D-104](OUF_D104_MANDATE_INSTALLATION.md) per issuer, listener e le due identità. Nessuna eredità di grant fra fonti.

### Verifiche ai confini

1. **31/32/33**. Confrontare versione, publicationSetId, H(manifest), generation corrente e pin di release. Tenere separati H(regola), H(source), schemaHash e H({units}). La terna ordinata di Onboarding diventa contracts con model, bundle e outcome. Vietati ambiguità, scambio table:0/collection:0, deriva e cambio di terna su una pratica esistente. L'avvio API_SCHEMA/1 conserva mode, discoveryKind, discoveryVersion, commandKey e unitProfileRef. Onboarding risolve la fonte. La PAIR sintetica copre proprietà dirette dello schema, enum completo, dipendenza INCLUDE, descriptionField, evidenceRef e pairsHash. PAIR CSV resta chiusa in attesa di frequenze sulla stessa riga da 31/32.
2. **Chiave CSV**. AES-256-GCM, 32 byte binari in file regolare senza link. Il custode verifica mount RO effettivo, stessa versione e materiale fra repliche, chiave #317 separata. Bloccare sessioni, drenare o isolare checkpoint per generazione, custodire la precedente e cambiare insieme. Riautorizzare sulla seconda replica, riprendere da offset e snapshot verificati una volta sola. Per tornare ripetere blocco e isolamento, rimontare la precedente ovunque e riprovare la ripresa. Ritirare solo a drenaggio dimostrato. Il test locale controlla file temporanei e ordine, la prova crittografica del servizio rimane a 31.
3. **32/34/35**. Fissare publication nativa, mapping ed evidence. Escludere attestations dal calcolo di candidateHash e richiedere entrambi i destinatari con riferimenti distinti e validi. Confrontare bundle runtime con publication. La forma osservata per CSV lega configurationHash alla decisione nativa. Per API il consumatore 35 in task 27 verifica insieme version della scheda e configurationHash con decisione THS autonoma. Confermare questa forma con la busta effettiva di 32 prima del congelamento. Verificare anche politica corrente, storico accessibile, proiezioni, ricevuta RAW estesa, file indipendente, conclusioni e checkpoint contiguo. Promuovere solo dopo COMPLETE. Un diniego resta efficace anche su cache e replay.
4. **36**. Generare prima spento, poi solo v2 per mediazione duale senza firma, poi v1 con firma separata senza grant. Qualificare catalog, assess, attest, catalog-changed, project, read, propose, reconcile, codelist, csv-evidence e retry HUMAN. Sessione, cookie __Host- e X-CSRF-TOKEN. Confrontare 64 KiB HUMAN, retry 8192 byte, pagine CSV 2 MiB e read a 1 MiB meno uno, esatto e più uno senza troncamento. Verificare 429 e Retry-After, rifiuto anonimo, mTLS e limiti SERVICE sulle rotte private. I flag di generazione non concedono permessi.
5. **Ritiri**. [Vettore proposto](../profiles/row-model/withdrawals.json) per 32/34/35/36/37. Version è UUID opaco anche in ordine inverso. Via Gateway privato, mTLS, autenticazione e scope per produttore, destinatario, tenant e fonte. Separare feed Onboarding, Authorization e conclusioni UDP. Conservare sequenza e versione numeriche per autorità e ambito al di fuori del corpo V61. Il destinatario persiste diniego e deduplica prima di restituire eventId, bodyHash, receiptRef e duplicate. Chiusura dopo entrambi gli ACK. Incertezza, buco o conflitto bloccano lo scope, riconciliare prima di proseguire. Il simulatore in memoria copre la consegna Onboarding, senza creare rotte.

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

Per ogni riga conservare il digest **in esercizio** e quello candidato con configurazioni e lista concreta delle dipendenze SQL esportate dal modulo. La tabella indica gli scenari, i nomi SQL e i digest reali restano da acquisire. Nessuna migrazione introdotta in Deploy. Sul PostgreSQL popolato sintetico fissare lo storico v1, applicare solo espansioni additive, far scrivere il candidato, fermare avvii, drenare o isolare gli stati incompatibili e riavviare l'immagine precedente esatta con la sua configurazione sullo stesso DB. Eseguire lettura, scrittura, retry e diniego persistente, compresi timeout, crash prima/dopo commit e replay. Se il predecessore non interpreta V59 provare isolamento o scadenza senza riarmo. Senza prova mantenere chiuso e qualificare un ponte spento come salto distinto. Verificare v1 a ogni passo.

**M8.** Registrare automaticamente i descrittori a permessi invariati. Proposta MCP e conferma umana THS sul diff. Verificare immagine governata, autorità revocabile del lettore ACTIVE, due identità mTLS, nftables vivi e di boot, SQL sul writer, un mandato per analisi con audit. Richiedere le nove MCP_ANALYSIS_BATCH_* assenti, anche vuote sono vietate. Applicare [D-116/131](OUF_D131_AUTHORITY_ABSENCE.md) sotto lock. Tutte le repliche T2 con dispatchEnabled=false. Solo per i due CSV D-129, alternativa esplicita di assenza attestata da 38 su tutti i nodi inclusi inattivi, servizi, avvii, profili A2 e rotte. Nessun ripiego automatico. Rileggere la topologia immediatamente prima di aprire MCP→Gateway per ultimo. Chiudere al primo fallimento o dopo la coppia. Ripetere sul porting fuori deroga. V è separata e segue entrambi i CSV con tutti i riferimenti V del piano, T2 installata spenta, singolo writer D-117 e mock 39. In SCHEMA zero ITEMS e run fino all'attivazione distinta.

**Ritorno.** Chiudere avvii e opt-in, preservare revoche e ACK, drenare o isolare. Invertire solo il prefisso effettivamente installato. MCP → Gateway applicativo → Onboarding/Authorization → Semantic → Ingestion → UDP. Mantenere le rotte necessarie al drenaggio, poi ripristinare bundle e listener precedenti. Controllare CID, nome, arresto, assenza di reti e restart disabilitato dei predecessori in custodia anche dopo inversione. Qualificare le sole repliche operative e riconciliare ogni stop parziale prima del passo successivo. Nessun SQL inverso o restore.

## Carico e raccordo PET

[Profilo isolato per 33](../profiles/row-model/load.json). 3.000 processi, 100 utenti concorrenti, 1.000 campi, stesso seme, hardware, DB popolato e rete lenta. Il comando load legge un oggetto indicizzato per v1-off e v2-on. Ciascun valore contiene controls, durationMs, queuePeak, drainMs, restartMs e samples. Un campione contiene id correlato, metric, outcome e ms da orologio monotono. Usare richiesta→risposta per stato e pagina, invio→ricevuta per decisione senza attesa umana, invio→ACK durevole e lotto→prima lettura autorizzata. Separare tratti locali e composti in file distinti. Rango ceil(0,99 × N) dei soli completati per classe. Segnalare perdite, duplicati e accessi indebiti come difetti funzionali. Nessuna soglia, calendario o condizione di apply.

| Versione | Stato p99 | Pagine p99 | Decisione p99 | ACK p99 | Visibilità p99 | Errori, 429 e drenaggio |
|---|---|---|---|---|---|---|
| v1-off | N/D | N/D | N/D | N/D | N/D | campioni di 33 assenti |
| v2-on | N/D | N/D | N/D | N/D | N/D | campioni di 33 assenti |

| Matrice sprint-03 in sola lettura | Evidenza locale e residuo operativo |
|---|---|
| PET-gateway-005 · matrix-gateway.md r. 19 | test_m8_and_retained e suite D-104. Serve controllo positivo e rifiuto reale del client non fidato sul profilo installato da 36/38. |
| PET-authorization-086 · matrix-authorization.md r. 132 | Gate active-reader e IAM della prova M8. Servono contratto ordinario, lettore autorizzato e revocato verificati da 32/38. |
| PET-udp-122 · matrix-udp.md r. 153 | test_withdrawal copre ACK di ritiro, distinto dall'handoff. 34/35 devono iniettare guasto DB, storage e perdita ACK di handoff, riconciliare watermark, job, revisione e lineage. |

Il coordinatore mantiene gli stati delle tre righe fino alle relative evidenze.
