# Task 1294 · Cataloghi esterni nella pagina di revisione

31 dicembre 2026 · Verifica offline dell’installatore

## Esito e correzione richiesta

Il produttore nella worktree Gateway 1302, interrogato localmente con le opzioni della prova,
genera le rotte interne V2. Il selettore di `trusted-human-onboarding-review` esclude
i tre percorsi seguenti. La raccolta deve fermarsi con il nome del modulo e le rotte mancanti.

| Metodo | Percorso sotto `/trusted-human/onboarding/api/{challengeId}/` |
|---|---|
| GET | `discovery?after=…` |
| POST | `discovery-meaning` |
| POST | `discovery-decision` |

La correzione proposta al Gateway è estendere, solo con la V2 attiva, sia il selettore
sia la verifica di metodo, percorso e parametri, mantenendo sessione, CSRF e vincolo UUID.
La 1293 incorpora `discovery-offers.js` in `review.js`. Non occorre pubblicare un altro file.
La prova sul produttore controlla anche il rifiuto di un pacchetto parziale.
Il superamento di questa prova è compatibile con un pacchetto respinto.
La selezione delle versioni in `prova-generale.json` resta a cura dell’owner.

## Composizione

* `tools/site_profile/first_features.py` decide `discoveryV2` insieme alla presenza di
  `liveCatalog` e all’abilitazione del canale esterno. Filtra anche le opzioni provenienti
  dalla distinta. Senza V2 omette il nuovo argomento del produttore e le variabili V2.
* `d213.py`, `catalogues.py`, `endpoints.py`, `continuity.py`, `surfaces.py` e `access.py`
  verificano la configurazione distribuita, il materiale MCP, i due JAR e i percorsi pubblicati.
  Il profilo genera `OUF_CSV_EXTERNAL_DISCOVERY_V2_ENABLED`,
  `OUF_ONB_ROW_MODEL_DISCOVERY_V2_ENABLED`, `OUF_ONB_ROW_MODEL_DISCOVERY_PROOF_URL`
  sul Gateway privato e `OUF_SEM_CSV_EXTERNAL_DISCOVERY_V2_ENABLED`.
  La selezione SQL accetta l’inventario precedente V140 solo a V2 spenta. La V2 richiede V141–143.
* `scripts/a5/artifacts.py` e `consegna.py` verificano e trasportano i sorgenti necessari.
  `tools/privileged_executor/gateway_policy.py`, `gateway_operation.py` e
  `tests/integration/site_access.py` tengono coerenti i selettori e l’apertura delle rotte.
  L’installatore non riscrive il pacchetto per aggiungere i percorsi mancanti.

## Contratto

| Punto | Controllo |
|---|---|
| A | Rotta privata current, chiamante Semantic, scope esistente, limite 1 KiB e fixture di autorità. Rilettura dopo la pausa e arresto per revoca nelle prove Semantic. |
| B | Identificativo e versione scelti tra le voci mostrate da Onboarding. Il campione deve produrre una proprietà specifica, una generica e una colonna priva di opzioni con voce confermabile. Se il catalogo pubblicato non le offre, la prova fallisce. |
| C | Percorso proof sul Gateway privato, identità Onboarding, scope Row Model, limite 64 KiB. Impronte delle richieste di candidato e completamento ricalcolate sulle fixture. |
| D | Rotta di adozione THS e capacità esistente. Pulsanti reali, ricevuta, approvazione HUMAN del gruppo, nuova scheda verificata e opzione ancora da selezionare. |
| E | Confronto di consegna, RECORDED, UNKNOWN, riconciliazione PROPOSE, NO_MATCH e rientro nei target. |
| F | CANCEL_SEARCH senza offerta e decisioni con offerId nelle fixture. Prova di annullamento nel proprietario Onboarding. |

I documenti in `tests/fixtures/csv-discovery/` derivano dai vettori di Onboarding, MCP e Semantic.
`hashes.json` contiene le impronte dei documenti canonici. La ricerca D-235 e le decisioni
di autorizzazione rimangono nei rispettivi moduli. La prova non introduce parole autorizzate,
ruoli o deroghe di rete.

## Prova funzionale su macchina usa e getta

Il workflow `prova-generale.yml` usa il profilo `funzionale` e il lanciatore `prova_step.sh`.
La preparazione in `prova_catalogo.py` controlla il contrassegno del motore dedicato,
il proprietario e i permessi della directory privata. La VM conserva una rotta blackhole
e un blocco nft in uscita anche in caso di errore. Un collegamento virtuale porta al namespace
senza rotta predefinita. Il solo indirizzo globale del catalogo appartiene alla dummy.
Il DNS del laboratorio risponde alla domanda del resolver del filtro. Il relay usa HTTPS con
un certificato di laboratorio. Le barriere durano fino alla distruzione della VM.
Non eseguire questa preparazione su un host condiviso.

`prova_generale.py`, `prova_percorso.py` e `prova_sentinelle.py` riusano il percorso CSV,
le sessioni autenticate e gli osservatori esistenti. Il campione aggiuntivo è descritto in
`tests/fixtures/catalog-lab.json`. Chromium usa le risposte del sito installato tramite la sessione
del laboratorio. La prova controlla divieti, termini, attesa 503 e ripresa della stessa operazione,
testo e comandi visibili, rifiuto del comando concorrente, unicità della decisione e pubblicazione.
Il giornale delle query resta privato. La prova di pagina usa un’interruzione breve.
Le pause lunghe sono simulate con i tempi delle basi isolate e delle prove MCP.

## Verifiche da eseguire con la distinta aggiornata

Eseguire i job `contratti` e `laboratorio` nei due ordini funzionali. I test Java usano
esclusivamente le basi di prova eliminabili verificate dai moduli.

* Semantic — `DiscoveryPressureTest` (512 operazioni con controllo concorrente,
  ripresa del provider oltre 24 ore e 5.000 operazioni sulla stessa dipendenza di autorità),
  `CsvDiscoveryProofTest`, `DiscoveryWorkerFetchRecoveryTest` e `LiveCatalogRuntimeTest`.
  Per le 5.000 operazioni il conteggio confronta l’unico incidente aperto con le richieste distinte
  coinvolte. Non sono 5.000 chiamate al catalogo.
* Onboarding — `CsvDiscoveryEligibilityTest`, `CsvDiscoveryOffersTest`, `CsvDiscoveryThsApiTest`
  e i casi di `RowCsvPersistenceTest` selezionati nel workflow, incluse la conferma della scheda
  durante la consegna, la revoca, l’annullamento e le decisioni concorrenti.
* MCP — `TestExternalV2*`, comprese le 512 colonne in attesa sulla stessa dipendenza.
  Pagina — prove Node di Onboarding e percorso Playwright sulla macchina.
* Le verifiche Python sono in `test_prova_generale.py`, `test_prova_percorso.py`,
  `test_prova_sentinelle.py`, `test_a5_consegna.py`, `test_a5_consegna_operativa.py`,
  `test_a5_evidence.py`, `test_a5_human.py`, `test_gateway_release.py` e `test_site_ontopia.py`.

In locale sono stati eseguiti i test Python offline e la compilazione JDK 21 di
`DiscoveryPressureTest`. Nessuna esecuzione PostgreSQL, rete, Docker o prova E2E.
