# E2E XLSX e GeoPackage dal chatbot

## Stato e limite

Preparazione offline per F2 XLSX e F3 GeoPackage. D-071 richiede chatbot, capability MCP e conferme THS. D-078, D-079 e D-092 sono il riferimento per i due giri con file diversi. I precedenti CSV mostrano le letture distinte di review, ACK, materializzazione UDP e grafo. [Cronologia CSV](CSV_E2E_EXECUTION_CHRONOLOGY_20261020.md) · [Review HUMAN](../evidence/chatbot-teatri-source-native-human-review-20261017.json) · [Ingestion](../evidence/csv-m1-first-ingestion-owner-read-20261026.json) · [UDP](../evidence/csv-m1-first-udp-owner-read-20261026.json) · [Grafo](../evidence/csv-functional-stage4-chat-proof-20261018.json)

**HELD alla preparazione esecutiva per entrambi i formati.** Nel checkout MCP `e14819f`, `internal/manifest/capabilities.json` espone `source.onboarding.review.prepare` (`ouf.managed-source.onboarding.review.prepare`) con `executionProposal` dichiarata per CSV. In Onboarding `8b1251f`, `ManagedOnboardingReviewService.prepare` invoca `ManagedFileExecutionProposal.compile`, che richiede `csvDelimiter` e `ONE_ROW_ONE_SOURCE_OBJECT`, rifiuta `format` e `layer` nel runtime e produce `INTERNAL_MANAGED_CSV`. `ManagedFileService.createDraft` prepara selezione, proiezione e regole. Per GeoPackage imposta anche `ONE_FEATURE_ONE_SOURCE_OBJECT`, layer, CRS e colonna geometrica. Manca `runtime.execution`. `ConfigurationValidator` verifica il binding spaziale quando è presente `INTERNAL_MANAGED_GEOPACKAGE`. `source.onboarding.revision.prepare` aggiorna regole di proprietà su una fonte già attiva. In questi checkout manca una capability MCP che prepari la configurazione esecutiva di una nuova bozza XLSX o GeoPackage.

Il percorso preparabile arriva al profilo e, con mapping e decisioni acquisiti, alla bozza. Per la parte successiva servono la capability pubblicata e i suoi argomenti effettivi. La proposta dovrà vincolare formato, selezione, chiave, revisione semantica, limiti e policy UDP. Omettere `executionProposal` lascia la bozza senza il blocco richiesto dal validatore (`ONB_MANAGED_EXECUTION_REQUIRED`). Inviare la proposta CSV lascia il giro `HELD`. L'audit descrive il codice locale e il catalogo esposto alla connessione, senza osservazioni runtime.

## File e parametri

| Giro | File | Selezione | Record | Controllo escluso |
|---|---|---|---:|---|
| XLSX A | [xlsx-a.xlsx](../tests/fixtures/e2e-formats/xlsx-a.xlsx) | primo foglio `panchine_censite` | 3 | foglio `appunti` |
| XLSX B | [xlsx-b.xlsx](../tests/fixtures/e2e-formats/xlsx-b.xlsx) | primo foglio `panchine_verificate` | 4 | foglio `appunti` |
| GeoPackage A | [gpkg-a.gpkg](../tests/fixtures/e2e-formats/gpkg-a.gpkg) | layer `fermate_rilevate` | 3 | layer `appunti` |
| GeoPackage B | [gpkg-b.gpkg](../tests/fixtures/e2e-formats/gpkg-b.gpkg) | layer `fermate_verificate` | 4 | layer `appunti` |

Il [manifest](../tests/fixtures/e2e-formats/manifest.json) contiene hash, byte, colonne, codici, attributi e punti attesi. Gli XLSX hanno intestazioni alla prima riga, celle letterali e `posti` intero. I GeoPackage hanno feature `POINT` 2D con SRS 4326, coordinate in ordine longitudine/latitudine e chiave applicativa `codice`. Classificare esplicitamente ed escludere dalla proiezione semantica il `fid` tecnico. Ogni `appunti` contiene un proprio codice sentinella.

Fornire per ciascun giro caso, file, nome e `sourceId` nuovo, owner e connessione autorizzati, classe canonica, riferimenti semantici con versioni, revisione e publication set, proprietà effettive e policy dei campi, limiti, policy UDP e `commandKey` stabile. Verificare le revisioni esatte con `semantic.search` e `semantic.get`. I due giri di ogni formato usano la stessa semantica, mapping logico, decisioni di accesso e criterio d'identità, con chiavi `codice` disgiunte. Per GeoPackage vincolare anche `layer`, `sourceCrs`, `geometryColumn` e policy spaziale. Se manca un argomento o una decisione, registrare `HELD` col motivo.

## Sequenza da ripetere

Eseguire A fino alla lettura del grafo, poi B dall'upload. Registrare per ogni azione argomenti determinanti, risposta owner e ID di ripresa. Su esito ambiguo rileggere il riferimento già emesso prima di una nuova azione.

| Passo | Chiamata dal chatbot | Evidenza e decisione |
|---|---|---|
| 1. Upload | `source.file.upload()` sulla connessione HUMAN. Aprire il picker OUF per quel giro, poi `source.file.upload.status({handoffId})`. | Nuovo handoff `STAGED`, `assetId`, formato, dimensione e hash file quando esposti. `PENDING` attende la selezione. Su esito incerto rileggere lo stesso handoff. |
| 2. Profilo | `source.file.profile({assetId})` una volta. Con il `jobId` restituito leggere `source.file.preview({assetId, jobId})` fino al risultato persistito, poi `source.file.preview({assetId, profileId})`. | Stesso asset, `profileId` del job e preview coerente col manifest. XLSX espone il foglio in posizione zero in `metadata.sheet`. Il controllo umano conferma quel nome. GeoPackage espone `metadata.layers` con conteggio, CRS, colonna e tipo geometrico e chiavi candidate per layer. Se la selezione diverge, fermarsi prima della bozza. |
| 3. Bozza | `source.onboarding.create({assetId, profileId, sourceId, name, owner, semanticRefs, targetClassIri, sourceObjectKeyFields, fields, layer})`. Omettere `layer` per XLSX. Per GeoPackage passare il nome esatto. Usare `sourceObjectKeyFields: ["codice"]`. Passare `fieldName`, `extractionDecision`, `dataAccessLabel` e, per l'inclusione, `targetPropertyIri` e trasformazione concordata. | `DRAFT` legata ad asset/profilo. Controllare classificazioni complete, identità, mapping e riferimenti. Rileggere con `source.onboarding.read({sourceId, onboardingVersionId})` e conservare la versione concorrente esposta dall'owner. |
| 4. Proposta e THS | **HELD qui nei checkout verificati.** Dopo pubblicazione verificare lo schema e fornire gli ID del passo 3, versione attesa, `commandKey` e configurazione del formato. Se il rilascio mantiene `source.onboarding.review.prepare`, gli argomenti di base sono `sourceId`, `onboardingVersionId`, `expectedVersion` e `commandKey`. | `IN_REVIEW` con versione, `configurationHash` e scheda THS owner. Verificare il binding a file/asset/profilo, selezione, chiave, publication set, modo/adapter, limiti e UDP. THS conferma l'esatto hash e l'eventuale azione di attivazione proposta dal prodotto. Rileggere fino alla versione esatta `ACTIVE` con bundle. `APPROVED` lascia l'attivazione pendente. |
| 5. Ingestion | Dopo `ACTIVE`, `ouf.ingestion.status({sourceId})` e `ouf.ingestion.history({sourceId, limit})`. Individuare il run del bundle attivato. Leggere `ouf.ingestion.acquisition.read({sourceId, runId, limit})`. | Trigger `ACTIVE_BUNDLE`. Richiedere run `SUCCEEDED`, bundle e semantic publication set esatti, un `lineageId` distinto e un handoff `ACKED` per record. Paginare con `afterLineageId` quando restituito. |
| 6. UDP | `urban.acquisition.read({sourceId, runId, limit})`, proseguendo con `afterHandoffId` quando restituito. | Congiungere `handoffId`, `lineageId` e hash del contenuto con Ingestion. Richiedere intake persistito, lavoro UDP `SUCCEEDED`, ID canonico e contributi attesi. |
| 7. Grafo | `urban.object.search({type: targetClassIri, pageSize})` e, se presente, il `cursor` restituito, sulla stessa classe. Per B raccogliere anche gli oggetti A nella lettura dopo B. | Nessun risultato parziale. Un oggetto `ACTIVE` per codice atteso, con gli ID restituiti da UDP. Verificare attributi e punti del manifest, esclusione delle sentinelle e permanenza degli oggetti A. Se geometrie o valori sono redatti, acquisire la lettura governata prevista oppure mantenere `HELD`. |

Per permessi mancanti trattare la proposta autorizzativa con `authorization.permissions.propose`, conferma THS sul perimetro esatto e `authorization.proposal.read` fino a `PUBLISHED`. Da un'altra chat riprendere con gli ID persistiti e l'ultimo esito leggibile. Una lettura incompleta o un diniego permanente lascia `HELD` con passo e riferimento privato.

## Messaggi all'owner

Inviare un blocco per messaggio, al passo che lo richiede.

> **Upload {caso}.** Confronta nome e SHA-256 di `{file}` col manifest, poi scegli il file nel picker OUF. Torna quando compare la ricevuta. Se il file diverge, chiudi il picker e conserva l'handoff per la lettura di stato.

> **Selezione {caso}.** Confronta `{selezione}`, `{righe}` e `codice` nel profilo `{profileId}` col manifest. Conferma la selezione e le decisioni dei campi. Se qualcosa diverge, lascia l'asset staged e torna alla preview.

> **Permessi {caso}, se richiesti.** Verifica in THS fonte, versione della proposta e sole letture necessarie. Conferma e conserva la ricevuta. Se il perimetro diverge lascia la proposta senza conferma e torna alla lettura MCP.

> **Review {caso}, quando disponibile.** Verifica in THS `{sourceId}`, `{onboardingVersionId}`, `{configurationHash}` e selezione del file. Conferma se coincidono col fascicolo. Se divergono, lascia la scheda senza conferma e torna alla lettura della versione.

> **Attivazione {caso}, se separata.** Verifica in THS versione approvata, hash e avvio dell'acquisizione. Conferma e torna alla lettura MCP della fonte. Se l'esito è incerto rileggi la stessa versione, poi cerca il run già persistito.

## Controllo locale delle ricevute

Il [controllo](../scripts/check-format-e2e-receipts.py) usa Python 3.10+ e la libreria standard. Per ogni giro preparare un JSON locale a partire dalle risposte originali MCP e dalla conferma THS. Custodire originali e JSON di esercizio fuori dal repository (D-058), senza link THS, credenziali, indirizzi o payload non necessari. La tabella indica i nomi della proiezione letta dal controllo. Copiare fatti leggibili dalle ricevute, comprese le pagine. Un dato assente resta assente.

| Chiave JSON | Campi da trascrivere |
|---|---|
| `case` | `xlsx-a`, `xlsx-b`, `gpkg-a` o `gpkg-b`. |
| `upload` | `tool: "source.file.upload.status"`, `state`, `handoffId`, `assetId`, `sizeBytes`, `contentHash` (SHA-256 del file, eventualmente prefissato da `sha256:`). |
| `profileJob` | `tool: "source.file.preview"`, `jobId`, `assetId` e `profileId` del job concluso. |
| `profile` | `tool: "source.file.preview"`, `assetId`, `profileId`, `format`, `metadata`, `columns` e `candidateKeys` dalla preview del profilo. |
| `draft` | `tool: "source.onboarding.create"`, `state`, `assetId`, `profileId`, `sourceId` e `onboardingVersionId`. |
| `proposal` | `tool: "source.onboarding.review.prepare"`, `state`, `sourceId`, `onboardingVersionId`, `configurationHash`, `commandKey` dell'azione riconciliata e binding owner `assetId`, `profileId`, `contentHash`, `format`, `member`, `keyFields`, `acquisitionMode`, `targetClassIri`. `member` è il foglio/layer della configurazione esecutiva. |
| `approval` | `tool: "THS"`, `status: "CONFIRMED"` quando espresso dalla scheda owner, `sourceId`, `onboardingVersionId`, `configurationHash` della decisione. |
| `active` | `tool: "source.onboarding.read"`, `sourceId`, `onboardingVersionId`, `configurationHash`, `state`, `bundleId`, `bundleVersion`, `semanticPublicationSetRef`. |
| `ingestion` | `tool: "ouf.ingestion.acquisition.read"`, `sourceId`, `runId`, `state`, `bundleId`, `bundleVersion`, `semanticPublicationSetRef`, `partial`, `nextCursor` e `items` con `handoffId`, `lineageId`, `contentHash`, `state` dell'ACK. L'hash qui è del contenuto del singolo handoff. |
| `udp` | `tool: "urban.acquisition.read"`, `sourceId`, `runId`, `partial`, `nextCursor` e `items` con `handoffId`, `lineageId`, `contentHash`, `jobState`, `urbanObjectId`. |
| `graph` | `tool: "urban.object.search"`, `type`, `partial`, `nextCursor` e `objects` con `urbanObjectId`, `status`, `fields` indicizzati per colonna secondo le proprietà approvate e, per le feature, `point` con `type`, `crs`, `coordinates`. Conservare gli ID estranei restituiti con `codice` se presente, per rilevare collisioni. |

Raccogliere tutte le pagine nell'ordine dei cursori. Proiettare `partial: false` e `nextCursor: null` solo dopo una catena completa senza troncamenti. Se il rilascio espone la futura proposta sotto un altro nome o schema, aggiornare la corrispondenza col contratto pubblicato e il lettore prima di qualificare la prova.

```powershell
python scripts/check-format-e2e-receipts.py --format $Formato --manifest $Manifest --receipt-a $RicevuteA --receipt-b $RicevuteB
```

Il comando restituisce `PASS` con exit 0 o `HELD` con causa ed exit 2. Verifica file, binding fra i passi, record attesi, corrispondenza ACK/UDP e confronto A/B. Il controllo misura la coerenza dei file salvati. L'autenticità deriva dalla custodia delle risposte originali.

## Vincoli operativi

Nessun comando sul VPS durante l'E2E. Un'eventuale qualifica del rilascio sul banco G3 usa Docker **29.8.1** e containerd **di sistema 2.3.5**. Se una manutenzione indipendente riavvia un container applicativo `ouf-*`, l'owner applica il gate USR1 e attende `Started` secondo R-072 prima di riprendere. Prima di THS si può lasciare il draft in attesa. Dopo l'attivazione preservare oggetti e journal e seguire il percorso governato di riconciliazione se il run ha effetti parziali.
