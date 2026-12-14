# Report sprint-05 / task-79 — D-080 e composizione della 46

## Esito

`BLOCKED` per l'allineamento e la qualificazione della 47. Analisi offline conclusa.

## Sintesi

Semantic #87 richiede un mirror OntoPiA abilitato e verificato per validare il catalogo e produrre l'outbox.
Deploy conserva i provider e il batch della 45. I sorgenti non attestano i valori del sito.
Se si aggiunge il mirror solo sulla 46 con la policy predefinita, il 409 si riproduce anche in esercizio.
Se il mirror è già attivo, la sola tripla lascia invariati i provider. Il run 49157174481 non distingue questi casi sul sito.
Scenario e verifiche conservati come richiesto al punto 3.

## Branch e commit

- Branch `sprint-05/task-79-d080-ritorno-85`, HEAD `e7680df27da556c513e94b60d9860e4cae88ef5e`
- Commit — modifiche non committate
- Deploy 77b in sola lettura, `wt-77a` a `15365bb6a7fc3f9420d1f05981030f8ef609acf1`
- Semantic in sola lettura, `wt-78` a `99c0de62b738d7832f9911ebe0796485a5e61c05` (#87), confronto con `6fe26f97a59b585d77bab32e5798b0bd2365dd6b` (#85)

## File modificati

| File | Tipo (A/M/D) | Descrizione |
|---|---|---|
| `docs/report-fix-79b.md` | A | Confronto dei frame e verifica di ciascuna variabile |
| `docs/STATE.md` | M | Condizioni del blocco e prossima verifica |
| `docs/OUF_M2_CHECKPOINT_LOG.md` | M | Seconda analisi dopo la diagnosi del run |
| `releases/storage-functional-status-20261107.json` | M | Distinzione tra errore osservato e configurazione del sito |

## Comandi eseguiti

| Comando | Esito |
|---|---|
| `git status -sb`, `git rev-parse HEAD`, `git grep`, `git diff --name-only 6fe26f9 99c0de6 -- src/main` in Semantic | Cambiano solo RowModelCatalog, RowModelOutbox e RowModelRemoteConfiguration |
| Python locale con `-B` e `runpy.run_path` sul book Deploy | 72 casi sintetici superati e quattro override respinti |
| Python locale con `json.dumps` compatto e `hashlib.sha256` | Riprodotte le due impronte distinte |
| `python -B -m unittest discover -s tests -p test_semantic_d080.py` | 36/36 superati |
| Validazione JSON e `git -c core.whitespace=cr-at-eol diff --check` | Superati |

## Criteri di accettazione

- [x] Determinati i vincoli 45/46/47 e distinti i default dalle osservazioni.
- [x] Verificata la necessità del mirror, con prova del conflitto se cambia la lista dei provider.
- [x] Classificate tutte le variabili e i mount aggiunti al candidato.
- [x] Test locali verdi, nessuna verifica indebolita.
- [ ] Valori effettivi della 45 e scenario aderente al sito. Manca l'attestazione della configurazione di origine. La fixture verifica anche una transizione batch distinta da D-139.

## Decisioni prese

Conservo il caso fallito. Accendere il mirror anche su #85 senza prova della 45 presupporrebbe la condizione da verificare. Spegnerlo su #87 impedirebbe le scritture richieste. Il solo run non giustifica ancora la correzione di Semantic proposta nella prima diagnosi per sbloccare D-139.

## Domande aperte

Quali sono presenza e valore effettivo di mirror, policy di selezione e batch nella 45 qualificata? Serve un riscontro privo di segreti sul piano chiuso e sui prerequisiti della 45, incluse eventuali configurazioni Spring da file. La disponibilità di snapshot, pin e materiali remoti va attestata prima della 46.

## Note per il reviewer

### Cosa garantisce Deploy

I riferimenti di questa sezione sono relativi a `wt-77a`. In `tools/privileged_executor/pipeline.py:3221–3244` la preparazione controlla il CID e il digest del frame fornito. Il book riceve la configurazione originale come input. Il digest da solo non rivela i valori.

| Impostazione | 45 e 47, #85 | 46, #87 |
|---|---|---|
| `OUF_SCHEMA_GOV_ENABLED`, `OUF_DISCOVERY_WORKER_ENABLED` | Entrambi `true` richiesti dal ramo row-model | Invariati |
| `OUF_ONTOPIA_MIRROR_ENABLED`, directory, pin | Ereditati. Senza binding il mirror è spento | Invariati. Per qualificare il catalogo devono essere già disponibili |
| `OUF_SEM_DISCOVERY_SOURCE_POLICY` | Ereditata, default applicativo `MIRROR_THEN_NATIONAL` | Invariata |
| `OUF_SEM_REVIEW_BATCH_ENABLED` | Valore storico del profilo oppure assente. Default applicativo `false` | Identico, anche se assente |
| Tripla row-model | `000`, ciascuna chiave assente o `false` | `111`, sostituzione in posizione o aggiunta delle sole mancanti |

- `tools/privileged_executor/semantic.py:22–23,83–118,397–416` legge `old.Config.Env`, verifica worker e provider nazionale, controlla il batch configurato e confronta tutta la Config dopo il merge dei default immagine.
- `tools/privileged_executor/semantic_t2_install_books.py:15–17,86–107,254` conserva la presenza, cambia solo la tripla e impone lo stesso profilo batch. La prova in memoria incrocia mirror e batch assenti, falsi o veri con le otto maschere di presenza. Verifica input intatto, valori preservati e tre flag veri in uscita. Prova la trasformazione ENV, senza attestare la validità dei materiali.
- `tools/semantic_provider_r3/semantic_t2.py:139–155` ricalcola il digest variando solo immagine ed ENV derivata. `scripts/semantic-t2-r3-book.py:374–389` verifica il profilo e il CID originale al ritorno.
- `docs/OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md:173–179,206–211,219–239,285–307` richiede i prerequisiti prima della finestra e il blocco se servono altri cambi al frame. L'esempio con batch attivo non è una ricevuta. I materiali CI necessari alla prova non autorizzano ulteriori ENV o mount su R3.

### Perché il mirror è necessario e quando si verifica il 409

Riferimenti Semantic #87 sotto `src/main/java/it/comune/trieste/ouf/semantic/`, con classi in `application/` o `adapters/discovery/`. I default e i binding sono in `src/main/resources/application.yml:29–46,59–69`, invariati da #85.

1. `RowModelRemoteConfiguration.java:22–24,41–43,83–95` usa le stesse proprietà del mirror della discovery. Il worker tenta lo snapshot e consegna solo con revisione validata. `RowModelCatalog.java:48–65,69–85,89–97` solleva `Unavailable` con `!mirror.enabled()` prima di `outbox.observe(next)`. `RowModelIndex.java:25–29` richiede indice e generazione. Senza mirror la prova si arresterebbe già alla prima attesa `BASELINE` in [switch.sh](../tests/fixtures/semantic-d080-v32/switch.sh#L100), anche con readiness UP.
2. `scripts/predecessor-return/run.sh:70–84` abilita in comune Schema.gov e worker. [switch.sh:42–55](../tests/fixtures/semantic-d080-v32/switch.sh#L42) attiva il mirror solo su #87. `DiscoveryService.java:60–71`, `DiscoverySourcePolicy.java:12–18`, `OntopiaMirrorProvider.java:50–51` e `DiscoveryJobService.java:44–51,66–72` spiegano il risultato. Con la policy predefinita entra nell'impronta il mirror abilitato. Il replay ritrova la riga per soggetto e hash della chiave e respinge un'impronta diversa.
3. Ricalcolo per `scripts/predecessor-return/fixture.mjs:15` e `scenario.mjs:80–88,115,358–362` prima delle patch. SHA-256 del JSON UTF-8 compatto `["CLASS","retryafterd080",["it"],providerOrdinati]`, senza contesto.

| Provider ordinati | SHA-256 |
|---|---|
| `["ONTOPIA_MIRROR","SCHEMA_GOV_IT"]` su #87 nella fixture | `4afbc781c9321b817a044bc082a4d8f3540e1e520f0311e2cf0eed60029bb223` |
| `["SCHEMA_GOV_IT"]` su #85 nella fixture | `b08d29ad4b179d44a1c8698cfc21ec47fad0308a1bafa9e7b74c2c3c7bf7616e` |

**Se la 45 ha il mirror spento**, la 46 conforme conserva il mirror spento e non può qualificare l'outbox. Aggiungerlo solo sulla 46 viola il delta e crea un'incompatibilità reale al ritorno con la policy della fixture. **Se è già acceso e verificato sulla 45**, la 46 conserva la stessa lista a parità di policy. Questo specifico conflitto non deriva dai tre interruttori. Una policy come `NATIONAL_ONLY` esclude il mirror dalla discovery, ma non elimina il requisito del catalogo. Nessuna policy è stata cambiata.

### Audit del candidato in switch.sh

Ogni riga indica il requisito di #87 o l'origine nella prova. I nomi Java rimandano alle classi sopra indicate.

| Riga | Variabile o mount | Necessità e riferimento |
|---|---|---|
| 44 | `OUF_SEM_REVIEW_BATCH_ENABLED` | Estranea alla tripla. Serve alla prova batch ereditata, descritta sotto. |
| 45 | `OUF_SEM_ROW_MODEL_ENABLED` | Attiva il modello, `RowModelRemoteConfiguration:22–24`. |
| 45 | `OUF_SEM_ROW_MODEL_REMOTE_ENABLED` | Attiva il ramo remoto con IAM già attivo, stessa condizione. |
| 45 | `OUF_SEM_ROW_MODEL_V2_ENABLED` | Seleziona v2, `RowModelNegotiation:9–11`, `RowModelRemoteConfiguration:28–31,50–51`. |
| 46 | `/switch:ro` | Materiali sintetici del catalogo, mirror, CSV e TLS. `RowModelCatalog:39–64`, `RowModelRemoteConfiguration:50–58`, `RowModelGatewayClient:42–62`. |
| 46 | `/migration:ro` | Classi del writer CI eseguito alla riga 102. Estraneo al servizio. |
| 47 | `OUF_ONTOPIA_MIRROR_ENABLED` | Requisito per validare il catalogo, `RowModelCatalog:60–64`. Cambia anche il provider v1. |
| 47 | `OUF_ONTOPIA_SNAPSHOT_DIRECTORY` | Snapshot leggibile per costruire l'indice, `OntopiaMirrorProvider:30–37`, `RowModelIndex:25–29`. |
| 48 | `OUF_ONTOPIA_MANIFEST_SHA256` | Pin obbligatorio per il mirror acceso, `OntopiaMirrorProperties:26–30`. La release porta anche il proprio pin, `RowModelCatalog:51–63`. |
| 49 | `OUF_SEM_ROW_MODEL_RELEASE_FILE` | Percorso assoluto dei pin e dell'epoca, `RowModelRemoteProperties:13`, `RowModelCatalog:48–54`. |
| 49 | `OUF_SEM_ROW_MODEL_CATALOG_FILE` | Percorso assoluto del catalogo verificato per hash, `RowModelRemoteProperties:13`, `RowModelCatalog:71–74`. |
| 50 | `OUF_SEM_ROW_MODEL_TENANT` | Tenant obbligatorio dell'outbox, `RowModelRemoteProperties:11`, `RowModelRemoteConfiguration:38`. |
| 50 | `OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT` | Identità distinta del destinatario, `RowModelRemoteProperties:11–12`, `RowModelRemoteConfiguration:36–37`. |
| 51 | `OUF_SEM_ROW_MODEL_CLIENT_ID` | Identità OAuth del mittente, `RowModelRemoteProperties:12`, `RowModelGatewayClient:25–27`. |
| 51 | `OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE` | Percorso assoluto del materiale OAuth, `RowModelRemoteProperties:13`, `RowModelGatewayClient:25–27`. |
| 52 | `OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT` | Endpoint HTTPS distinto, `RowModelRemoteProperties:14–17`, `RowModelGatewayClient:25–27`. |
| 52 | `OUF_SEM_ROW_MODEL_ATTEST_URI` | URI HTTPS di attestazione obbligatorio anche in questa prova, `RowModelRemoteProperties:14–17`, `RowModelRemoteConfiguration:28–30`. |
| 53 | `OUF_SEM_ROW_MODEL_INVALIDATE_URI` | Destinazione v2 della notifica, `RowModelRemoteConfiguration:28–30,36–37`, `RowModelGatewayClient:38–40`. |
| 53 | `OUF_SEM_ROW_MODEL_CSV_KEY_FILE` | Percorso assoluto e 32 byte richiesti per la sorgente v2 `table:0`, `RowModelRemoteConfiguration:50–58`. |
| 54 | `SPRING_APPLICATION_JSON` | Mezzo CI per dichiarare `sources[0].unit-ref=table:0` e attivare il controllo CSV. `RowModelNegotiation:9–12` e `RowModelRemoteConfiguration:50–51` richiedono il binding per questo ramo, senza imporre JSON. |
| 55 | `JDK_JAVA_OPTIONS` | Mezzo CI per fornire il certificato client. V2 richiede il certificato TLS valido, `RowModelGatewayClient:42–50,61–62` e [callbacks.mjs:17–20](../tests/fixtures/semantic-d080-v32/callbacks.mjs#L17). |

Il book respinge le ultime due variabili e anche `JAVA_TOOL_OPTIONS` e `SPRING_CONFIG_ADDITIONAL_LOCATION` comuni al driver CI con `SEMANTIC_ROW_MODEL_DRIFT`. I nomi usati dalla fixture non sono una ricetta di installazione.

### Vincolo batch indipendente

Nel driver Semantic prima delle patch, `scripts/predecessor-return/scenario.mjs:277–295,344–349` richiede l'aggiunta e il replay di lotti su #87. `ProposalCommandService.java:203–207` li vieta con batch spento. Al ritorno `scenario.mjs:390–395` richiede proprio `403 SEM_REVIEW_BATCH_DISABLED` per quattro comandi. Anche [semantic_d080.py:376](../tools/semantic_d080.py#L376) richiede le scritture batch. Un valore costante non può soddisfare entrambi i lati della prova attuale. Occorre isolare questa transizione in una prova distinta conservandone tutte le asserzioni, dopo aver accertato il profilo della 45.
