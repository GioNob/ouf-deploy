# E2E XLSX e GeoPackage dal chatbot

## Stato e limite

Preparazione offline per F2 XLSX e F3 GeoPackage. D-071 richiede chatbot, capability MCP e conferme
THS. D-078, D-079 e D-092 sono il riferimento per i due giri con file diversi. I precedenti CSV
mostrano le letture distinte di review, ACK, materializzazione UDP e grafo.
[Cronologia CSV][csv] · [Review HUMAN][human] · [Ingestion][ingestion] · [UDP][udp] · [Grafo][graph]

**HELD alla preparazione esecutiva per entrambi i formati.** Nel checkout MCP `e14819f`,
`internal/manifest/capabilities.json` espone `source.onboarding.review.prepare`
(`ouf.managed-source.onboarding.review.prepare`) con `executionProposal` dichiarata per CSV.
In Onboarding `8b1251f`, `ManagedOnboardingReviewService.prepare` invoca
`ManagedFileExecutionProposal.compile`, che richiede `csvDelimiter` e `ONE_ROW_ONE_SOURCE_OBJECT`,
rifiuta `format` e `layer` nel runtime e produce `INTERNAL_MANAGED_CSV`.
`ManagedFileService.createDraft` prepara selezione, proiezione e regole. Per GeoPackage imposta
anche `ONE_FEATURE_ONE_SOURCE_OBJECT`, layer, CRS e colonna geometrica. Manca `runtime.execution`.
`ConfigurationValidator` verifica il binding spaziale con `INTERNAL_MANAGED_GEOPACKAGE`.
`source.onboarding.revision.prepare` aggiorna regole di proprietà su una fonte già attiva.
In questi checkout manca una capability MCP che prepari la configurazione esecutiva di una nuova
bozza XLSX o GeoPackage.

Il percorso preparabile arriva al profilo e, con mapping e decisioni acquisiti, alla bozza.
Per la parte successiva servono la capability pubblicata e i suoi argomenti effettivi. La proposta
dovrà vincolare formato, selezione, chiave, revisione semantica, limiti e policy UDP. Omettere
`executionProposal` lascia la bozza senza il blocco richiesto dal validatore
(`ONB_MANAGED_EXECUTION_REQUIRED`). Inviare la proposta CSV lascia il giro `HELD`. L'audit descrive
il codice locale e il catalogo esposto alla connessione.

## File e parametri

| Giro | File | Selezione | Record | Controllo escluso |
|---|---|---|---:|---|
| XLSX A | [xlsx-a.xlsx][xlsx-a] | primo foglio `panchine_censite` | 3 | foglio `appunti` |
| XLSX B | [xlsx-b.xlsx][xlsx-b] | primo foglio `panchine_verificate` | 4 | foglio `appunti` |
| GeoPackage A | [gpkg-a.gpkg][gpkg-a] | layer `fermate_rilevate` | 3 | layer `appunti` |
| GeoPackage B | [gpkg-b.gpkg][gpkg-b] | layer `fermate_verificate` | 4 | layer `appunti` |

Il [manifest](../tests/fixtures/e2e-formats/manifest.json) contiene hash, byte, colonne, codici,
attributi e punti attesi. Gli XLSX hanno intestazioni alla prima riga, celle letterali e `posti`
intero. I GeoPackage hanno feature `POINT` 2D con SRS 4326, coordinate in ordine
longitudine/latitudine e chiave applicativa `codice`. Classificare esplicitamente ed escludere
dalla proiezione semantica il `fid` tecnico. Ogni `appunti` contiene un proprio codice sentinella.

Fornire per ciascun giro caso, file, nome e `sourceId` nuovo, owner e connessione autorizzati,
classe canonica, riferimenti semantici con versioni, revisione e publication set, proprietà
effettive e policy dei campi, limiti, policy UDP e `commandKey` stabile. Verificare le revisioni
esatte con `semantic.search` e `semantic.get`. I due giri di ogni formato usano la stessa
semantica, mapping logico, decisioni di accesso e criterio d'identità, con chiavi `codice`
disgiunte. Per GeoPackage vincolare anche `layer`, `sourceCrs`, `geometryColumn` e policy
spaziale. Se manca un argomento o una decisione, registrare `HELD` col motivo.

## Sequenza da ripetere

Eseguire A fino alla lettura del grafo, poi B dall'upload. Registrare per ogni azione argomenti
determinanti, risposta owner e ID di ripresa. Su esito ambiguo rileggere il riferimento già emesso
prima di una nuova azione.

1. **Upload.** Chiamare `source.file.upload()` sulla connessione HUMAN. Aprire il picker OUF per
   quel giro, poi chiamare `source.file.upload.status({handoffId})`. Conservare l'ID dagli argomenti
   della lettura e `status: "STAGED"` e `assetId` dalla risposta. `PENDING` attende la selezione.
   Su esito incerto rileggere lo stesso handoff.
2. **Profilo.** Chiamare `source.file.profile({assetId})` una volta. Con il `jobId` restituito
   leggere `source.file.preview({assetId, jobId})`. Verificare che il `jobId` restituito coincida
   e che `status` sia `SUCCEEDED`. Usare `resultRef` come `profileId` per
   `source.file.preview({assetId, profileId})`. Sullo stesso asset e job acquisire dimensione
   e hash dalla lettura owner descritta sotto. XLSX espone il foglio in posizione zero in
   `metadata.sheet`. Il controllo umano conferma quel nome. GeoPackage espone `metadata.layers`
   con conteggio, CRS, colonna e tipo geometrico e chiavi candidate per layer. Se la selezione
   diverge dal manifest, fermarsi prima della bozza.
3. **Bozza.** Chiamare `source.onboarding.create` con `assetId`, `profileId`, `sourceId`, `name`,
   `owner`, `semanticRefs`, `targetClassIri`, `sourceObjectKeyFields: ["codice"]` e `fields`.
   Per GeoPackage passare anche `layer` col nome esatto. Per ogni campo passare `fieldName`,
   `extractionDecision`, `dataAccessLabel` e, per l'inclusione, `targetPropertyIri` e
   trasformazione concordata. Controllare che la `DRAFT` leghi asset e profilo, con classificazioni
   complete, identità, mapping e riferimenti. Rileggere con
   `source.onboarding.read({sourceId, onboardingVersionId})` e conservare la versione concorrente.
4. **Proposta e THS.** **HELD qui nei checkout verificati.** Dopo pubblicazione verificare lo
   schema e fornire gli ID del passo 3, versione attesa, `commandKey` e configurazione del formato.
   Se il rilascio mantiene `source.onboarding.review.prepare`, gli argomenti di base sono
   `sourceId`, `onboardingVersionId`, `expectedVersion` e `commandKey`. Richiedere `IN_REVIEW`
   con versione, `configurationHash` e scheda THS owner. Verificare file, asset, profilo, selezione,
   chiave, publication set, modo, adapter, limiti e UDP. THS conferma l'esatto hash e l'eventuale
   azione di attivazione proposta dal prodotto. Rileggere fino alla versione esatta `ACTIVE` con
   bundle e ID della pubblicazione runtime. `APPROVED` lascia l'attivazione pendente.
5. **Ingestion.** Dopo `ACTIVE`, leggere `ouf.ingestion.status({sourceId})` e
   `ouf.ingestion.history({sourceId, limit})`. Acquisire dall'owner Ingestion l'evento
   `INGESTION_RUN_STARTED` emesso da `RunCoordinator.dispatchOne` nel log applicativo protetto.
   Congiungere fonte e run dell'evento con la riga dello storico per la pubblicazione attivata.
   Leggere `ouf.ingestion.acquisition.read({sourceId, runId, limit})`. Richiedere `SUCCEEDED`,
   snapshot del run coerente, stesso bundle, pubblicazione runtime e semantic publication set.
   Richiedere un `lineageId` distinto e un handoff `ACKED` per record. Paginare con
   `afterLineageId` quando la risposta restituisce `nextLineageId`.
6. **UDP.** Leggere `urban.acquisition.read({sourceId, runId, limit})`, usando `nextHandoffId` come
   `afterHandoffId` per la pagina successiva. Congiungere `handoffId`, `lineageId` e hash del
   contenuto con Ingestion. Richiedere intake persistito, lavoro `SUCCEEDED`, osservazione della
   materializzazione, ID canonico e contributi completi per le proprietà approvate.
7. **Grafo.** Chiamare `urban.object.search({type: targetClassIri, pageSize})` sulla stessa classe
   e proseguire con il `cursor` restituito. Per B raccogliere anche gli oggetti A nella lettura
   dopo B. Richiedere la lettura completa e un oggetto `ACTIVE` per codice atteso, con gli ID
   restituiti da UDP. Verificare attributi e punti del manifest, esclusione delle sentinelle e
   permanenza degli oggetti A. Se geometrie o valori sono redatti, acquisire la lettura governata
   prevista oppure mantenere `HELD`.

Per permessi mancanti trattare la proposta autorizzativa con `authorization.permissions.propose`,
conferma THS sul perimetro esatto e `authorization.proposal.read` fino a `PUBLISHED`. Da un'altra
chat riprendere con gli ID persistiti e l'ultimo esito leggibile. Una lettura incompleta o un
diniego permanente lascia `HELD` con passo e riferimento privato.

## Messaggi all'owner

Inviare un blocco per messaggio, al passo che lo richiede.

> **Upload {caso}.** Confronta nome e SHA-256 di `{file}` col manifest, poi scegli il file nel
> picker OUF. Torna quando compare la ricevuta. Se il file diverge, chiudi il picker e conserva
> l'handoff per la lettura di stato.

> **Selezione {caso}.** Confronta `{selezione}`, `{righe}` e `codice` nel profilo `{profileId}`
> col manifest. Conferma la selezione e le decisioni dei campi. Se qualcosa diverge, lascia
> l'asset staged e torna alla preview.

> **Permessi {caso}, se richiesti.** Verifica in THS fonte, versione della proposta e sole letture
> necessarie. Conferma e conserva la ricevuta. Se il perimetro diverge lascia la proposta senza
> conferma e torna alla lettura MCP.

> **Review {caso}, quando disponibile.** Verifica in THS `{sourceId}`, `{onboardingVersionId}`,
> `{configurationHash}` e selezione del file. Conferma se coincidono col fascicolo. Se divergono,
> lascia la scheda senza conferma e torna alla lettura della versione.

> **Attivazione {caso}, se separata.** Verifica in THS versione approvata, hash e avvio
> dell'acquisizione. Conferma e torna alla lettura MCP della fonte. Se l'esito è incerto rileggi
> la stessa versione, poi cerca il run già persistito.

## Controllo locale delle ricevute

Il [controllo](../scripts/check-format-e2e-receipts.py) usa Python 3.10+ e la libreria standard.
Per ogni giro preparare un JSON locale dalle risposte originali MCP, dalle letture owner e dalla
conferma THS. Custodire originali e JSON fuori dal repository (D-058), senza link THS, credenziali,
indirizzi o payload superflui. Copiare fatti leggibili dalle ricevute. Un dato assente resta
assente e, se necessario al controllo, lascia il giro `HELD`.

- `case` vale `xlsx-a`, `xlsx-b`, `gpkg-a` o `gpkg-b`.
- `upload` usa `tool: "source.file.upload.status"`, `handoffId` dagli argomenti, `status` e
  `assetId` dalla risposta.
- `profileJob` usa `tool: "source.file.preview"`, `assetId` dagli argomenti e `jobId`, `status`
  e `resultRef` dalla risposta del job. Proseguire con `resultRef` solo dopo `SUCCEEDED`.
- `asset` contiene `assetId`, `jobId`, `sizeBytes` e `contentHash` della scheda owner Onboarding.
  La lettura autorizzata è `GET` sul percorso
  `/api/onboarding/v1/managed-files/{assetId}/profile-jobs/{jobId}/recovery`.
  `source.file.preview({view: "ASSETS"})` espone anche
  la dimensione per `assetId`. Usare l'hash SHA-256 attestato per lo stesso asset, con prefisso
  `sha256:` facoltativo.
- `profile` usa `tool: "source.file.preview"` e conserva `assetId`, `profileId`, `format`,
  `metadata`, `columns` e `candidateKeys` della preview del profilo.
- `draft` usa `tool: "source.onboarding.create"`, `state`, `assetId`, `profileId`,
  `sourceId` e `onboardingVersionId`.
- `proposal` usa `tool: "source.onboarding.review.prepare"`, `state`, `sourceId`,
  `onboardingVersionId`, `configurationHash` e `commandKey` dell'azione riconciliata.
  Dal binding owner conservare `assetId`, `profileId`, `contentHash`, `format`,
  `member` (foglio o layer esecutivo), `keyFields`, `acquisitionMode` e `targetClassIri`.
  La modalità prevista è `INTERNAL_MANAGED_XLSX` per XLSX e `INTERNAL_MANAGED_GEOPACKAGE`
  per GeoPackage.
- Nella stessa `proposal` copiare dalla configurazione owner della versione e hash confermati
  in THS le liste `semanticMapping.propertyMappings`, `semanticMapping.vocabularyMappings`
  e `dataAccessPolicies` come `propertyMappings`, `vocabularyMappings` e `dataAccessPolicies`.
  La lettura owner è il `GET` della versione Onboarding esatta sul percorso
  `/api/onboarding/v1/sources/{sourceId}/onboarding-versions/{onboardingVersionId}`.
  Per ogni mapping di proprietà conservare `sourceField`, `targetPropertyIri`, `transform` e
  l'intero oggetto `transformParams` quando presente. `VALUE_MAP_V1` richiede il `valueMapRef`
  approvato in `transformParams` e `WKT_V1` richiede `crs`. Per ogni mapping di vocabolario
  conservare `sourceField`, `vocabularyId`, `vocabularyVersion` e `valueMapRef`. Per ogni policy
  conservare `target`, `label` e `scope`.
  Documentare l'assenza di mapping di vocabolario con `[]` quando la configurazione lo attesta.
  Le mappe coprono le colonne delle fixture, escluso il `fid` tecnico. Per GeoPackage includono
  anche la proprietà geometrica. Il controllo confronta le decisioni effettive fra A e B.
- `approval` usa `tool: "THS"`, `status: "CONFIRMED"` espresso dalla scheda owner, `sourceId`,
  `onboardingVersionId` e `configurationHash` della decisione.
- `active` usa `tool: "source.onboarding.read"`, `sourceId`, `onboardingVersionId`,
  `configurationHash`, `state`, `bundleId`, `bundleVersion` e `semanticPublicationSetRef`.
  Conservare come `publicationId` l'ID attestato dalla pubblicazione runtime Onboarding per
  la stessa fonte, versione e bundle.
- `ingestion` usa `tool: "ouf.ingestion.acquisition.read"`, `sourceId`, `runId`, `state`,
  `bundleId`, `bundleVersion`, `semanticPublicationSetRef`, `partial`, `nextCursor`
  e `items` con `handoffId`, `lineageId`, `contentHash` e `state` dell'ACK. L'hash qui è del
  contenuto del singolo handoff. Conservare `run.publication_id` come `publicationId` e
  `run.snapshot_matches_run` come `snapshotMatchesRun`.
- In `ingestion.dispatch` copiare `event: "INGESTION_RUN_STARTED"`, `sourceId` e `runId`
  dalla lettura owner del log di `RunCoordinator`, filtrata sulla fonte e sul run. In
  `dispatch.history` usare `tool: "ouf.ingestion.history"` e copiare dalla stessa riga dello
  storico owner `source_ref`, `job_ref` e `publication_id` come `sourceId`, `runId` e
  `publicationId`. La pubblicazione dello storico deve coincidere con quella attiva e con
  quella dello snapshot. Se l'evento o la riga con tutti i riferimenti non è disponibile,
  lasciare il giro `HELD`. Conservare gli originali delle due letture in custodia D-058.
- `udp` usa `tool: "urban.acquisition.read"`, `sourceId`, `runId`, `partial`, `nextCursor`
  e `items` con `handoffId`, `lineageId`, `contentHash`, `jobState`, `urbanObjectId`,
  `durableIntakeRecorded`, `materializationObserved`, `propertiesTruncated` e `properties`.
  Per ogni contributo proiettare `contribution_id`, `property_iri`, `access_label`, `value_hash`,
  `lineage_ref` e `provenance_run_id` come `contributionId`, `propertyIri`, `accessLabel`,
  `valueHash`, `lineageRef` e `provenanceRunId`. Servono le proprietà approvate di ogni handoff,
  con lo stesso lineage, run ed etichette di accesso.
- `graph` usa `tool: "urban.object.search"`, `type`, `partial`, `nextCursor` e `objects`
  con `urbanObjectId`, `status`, `fields` indicizzati per colonna secondo le proprietà approvate
  e, per le feature, `point` con `type`, `crs` e `coordinates`. Conservare gli ID estranei
  restituiti con `codice` se presente, per rilevare collisioni.

Raccogliere tutte le pagine nell'ordine dei cursori. Proiettare `partial: false` e
`nextCursor: null` solo dopo una catena completa senza troncamenti. Se il rilascio espone la
futura proposta sotto un altro nome o schema, aggiornare la corrispondenza col contratto
pubblicato e il lettore prima di qualificare la prova.

```powershell
python scripts/check-format-e2e-receipts.py --format $Formato --manifest $Manifest `
  --receipt-a $RicevuteA --receipt-b $RicevuteB
```

Il comando restituisce `PASS` con exit 0 o `HELD` con causa ed exit 2. Verifica file, binding fra
i passi, record attesi, corrispondenza ACK/UDP e confronto A/B. Il controllo misura la coerenza
dei file salvati. L'autenticità deriva dalla custodia delle risposte originali.

## Vincoli operativi

Nessun comando sul VPS durante l'E2E. Un'eventuale qualifica del rilascio sul banco G3 usa Docker
**29.8.1** e containerd **di sistema 2.3.5**. Se una manutenzione indipendente riavvia un container
applicativo `ouf-*`, l'owner applica il gate USR1 e attende `Started` secondo R-072 prima di
riprendere. Prima di THS si può lasciare il draft in attesa. Dopo l'attivazione preservare oggetti e
journal e seguire il percorso governato di riconciliazione se il run ha effetti parziali.

[csv]: CSV_E2E_EXECUTION_CHRONOLOGY_20261020.md
[human]: ../evidence/chatbot-teatri-source-native-human-review-20261017.json
[ingestion]: ../evidence/csv-m1-first-ingestion-owner-read-20261026.json
[udp]: ../evidence/csv-m1-first-udp-owner-read-20261026.json
[graph]: ../evidence/csv-functional-stage4-chat-proof-20261018.json
[xlsx-a]: ../tests/fixtures/e2e-formats/xlsx-a.xlsx
[xlsx-b]: ../tests/fixtures/e2e-formats/xlsx-b.xlsx
[gpkg-a]: ../tests/fixtures/e2e-formats/gpkg-a.gpkg
[gpkg-b]: ../tests/fixtures/e2e-formats/gpkg-b.gpkg
