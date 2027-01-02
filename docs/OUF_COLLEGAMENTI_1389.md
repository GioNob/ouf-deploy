# Due elenchi e una chiave materiale

1 gennaio 2027 · Task 1389 · Verifica locale sul ramo da `daec43907`

Il primo elenco della prova GitHub `04891cd3a` era arrivato alla pubblicazione. Il secondo si era fermato su `INVALID_TOOL_ARGUMENTS`. La prova locale con il validatore di MCP ha riprodotto il rifiuto del piano di B e del suo aggiornamento.

| Chiamata | Che cosa inviava o attendeva | Che cosa vuole il servizio | Corretto |
|---|---|---|---|
| `companion` e Semantic | Due relazioni ordinarie, inversa per prima | Classe attiva, proposte col client THS se riservate, decisione e pubblicazione, catalogo corrente `ACKED` | Già coerente |
| `source.analysis.decide` per B | `fields.indirizzo.target.role=IDENTITY` | `PROPOSE` con `grain`, `key` e `reason`. MCP sceglie la proprietà diretta pubblicata e genera il ruolo | Sì |
| Ricerca e riesame | Poteva sostituire il piano citato o scegliere la chiave locale | `REFORMULATE` per la colonna offerta, riferimento invariato, piano precedente solo se richiesto, `CONTINUE_REVIEW` senza piano | Sì |
| THS `meanings` e conferma | `KEEP` senza controllo preventivo della proprietà della chiave | Una sola opzione per `KEY`. Verificare `CLV/fullAddress`, conservare la scelta e verificare il nodo `record` e il ruolo finale | Sì. I valori della chiave di B restano riservati |
| `installed_pair` e `references` | Rilettura immediata dopo 202 e ricerca dell’etichetta originale alla ripresa | Attendere `Retry-After`, riconciliare regola, versione e revisione, riusare il comando conservato dopo `prepare` e `preview` | Sì |
| Interruzione UDP | Cinque minuti aggiuntivi | I quattro rinvii da 5, 15, 60 e 300 secondi possono arrivare a 456 secondi complessivi | Otto minuti aggiuntivi, 68 per il percorso completo, 71 per il passo CI |
| `urban.object.related_search` | Una chiamata per pagina, matrice limitata al diniego iniziale o alla pagina vuota | Stesso IRI nei due versi, cursore invariato alla ripresa, eventuale `ouf.wait`. Un oggetto invisibile può produrre 404 da UDP dentro HTTP 200 di MCP | Sì. Alla revoca resta richiesto il diniego all’ingresso |
| `replace_list` e `recompose` | Scelta della base, rinomina, confronto a pagine, aggiornamento dei due elenchi | Identità di A stabile. La chiave cambiata di B dà una cessazione e una nuova identità. Verificare prima la rottura, poi i due versi | Già coerente nei due ordini |
| `external_review` e `run` | Discovery sulla pagina installata e raccolta delle verifiche | Pulsanti e comandi di Onboarding, catalogo sintetico, porta controllata e browser del laboratorio | Invariato in CI. Il banco può isolare i collegamenti |
| `estensioni` | XLS, XLSX, elenco riservato, termini nuovi e riuso. Chat ogni 5 secondi durante il rinnovo della scheda | Seguire il rinvio MCP anche durante `awaitingCsv`, rileggere il piano dopo la perdita della risposta alla decisione | Sì |

## Riscontri nei sorgenti

- MCP, `internal/analysis/csv_meaning_offers.go:196–217`, `csv_key_search.go:180–201` e `csv_plan.go:623–630`. Dopo una ricerca senza proposte il motore può cercare automaticamente «identificativo». La proprietà effettiva dipende dal catalogo. Il pilota si ferma se la scheda propone una proprietà diversa. Le risposte seguono `internal/nextstep/csv_meaning_review.go:18–42,176–198` e `csv_key_return.go:41–81`.
- Onboarding, `RowCsvMeanings.java:105,222,645–648`, `ReferenceReview.java:503,716–731`, `ReferenceWork.java:172` e `RowRetry.java:125–131`. La risposta di ripresa può indicare «Riprendi la decisione». La consegna richiede `DELIVERED`. Il controllo della decisione sul dubbio senza permesso resta attivo. Il caso positivo richiede il permesso di gruppo della task 1336.
- Semantic, `ReferenceRevisions.java:211–225`. Si riscontrano revisione attiva e `reference_definition.definition_hash`, poi il nuovo insieme pubblicato nel catalogo. In Onboarding `csv_reference_decision.template_hash` identifica la chiave offerta. UDP conserva `reference_plan.key_id` separatamente dall’evento nelle migrazioni V98 e V99. I controlli incrociano installazione attiva, impronte dei due lotti e indici `lot_reference_posting` e `lot_visible_object`.
- Ingestion, `LotCells.java:142–148`. UDP, `LotReferences.java:40`, `CsvVersionSql.java:126–127`, `RelatedSearchService.java:34–58` e `LotReferenceReader.java:415–442`. Le due identità del dubbio restano distinte prima della normalizzazione del confronto. MCP convalida i selettori e proietta i dinieghi in `internal/kernel/kernel.go:829–844,1349–1359`.
- Onboarding, `discovery-offers.js:168,177` e `workflow-review.js:1554`. La prova Gateway usa il produttore locale per verificare le rotte e gli scope, inclusi i comandi riservati al client THS.

## Entrata facoltativa sul banco sintetico

In `D:/dev/ouf/_handoff/tools/banco-wsl/percorso_sito.py`, lasciato invariato, sostituire la riga 114 conservando il corpo esistente.

```python
if KIND in ("percorso", "sentinelle", "estensioni", "collegamenti"):
```

Inserire prima della riga 150, allo stesso livello degli altri rami.

```python
    elif KIND == "collegamenti":
        prova_percorso.run(root, site, lab.refresh, lab.phase, lab=lab, links_only=True)
```

Per mantenere chiusa la diagnosi eliminare le stampe e le intercettazioni di debug alle righe originali 33–38, 44–81 e 158–163. Conservare gli import di `readers` e `prova_percorso`. Usare un banco dedicato con catalogo vivo e senza regole o relazioni di questa prova. Il ramo predefinito `OUF_REFERENCE_ORDER=source` interrompe UDP e riavvia Onboarding. L’ordine `target` richiede un’altra installazione pulita. Per riprendere la stessa prova usare `NUOVO=no` e lo stesso ordine. Il ramo dedicato non attesta la discovery esterna né la qualifica completa CI.

## Portata

Le tre suite richieste hanno eseguito 255 prove. Con il percorso Python indicato ne sono passate 253 e due sono state saltate. Con i sorgenti locali e le dipendenze del Gateway ne sono passate 254. La sola esclusa verifica permessi Linux. Nessuna chiamata di rete, esecuzione Docker o modifica dei servizi.

Con `OUF_MCP_SOURCE`, `ReferenceInstallation.test_pilot_arguments` carica `pilot_schema_test.go` con un overlay Go in sola lettura. Verifica 272 richieste su 16 campioni e varianti, incluse le risposte costruite da `choose`, i piani materiali con entrambe le impostazioni di `ReadingSchema` e i selettori UDP. I comandi conservati e le attese firmate sono verificati con scambi sintetici. Nessun difetto di servizio riprodotto. Restano da provare sul banco le offerte reali, i tempi, le autorizzazioni effettive, le query sulle basi popolate e la ricomposizione.
