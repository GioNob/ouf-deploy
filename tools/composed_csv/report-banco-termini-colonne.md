# Esame A-140906

La sessione si ferma in R1. Il diario `esito.mcp.jsonl` registra revisioni e risposte, senza i testi delle richieste. La sequenza si ricostruisce da `registro.jsonl` riga 2, dall'ordine deterministico di `driver/decisions.py` e dai contatori di `esito.json` righe 10–28. Le risposte alle ricerche collettive riguardano il lotto.

| Colonna e testo ricostruito | Righe del diario | Risposta e seguito |
|---|---|---|
| ordine · ordine di scuola | 20–34 | Attesa transitoria a revisione 36, stessa richiesta ripresentata, poi analisi e piano richiesto a 44. |
| ordine · grado di istruzione | 34–41 | Analisi, poi piano richiesto a 70. Il terzo lotto porta a 78 con altri tre testi. |
| denominazione · denominazione | 69–80 | Rilettura a 81, ripresa del piano, stesso blocco a 82. |
| denominazione · nome | 80–93 | Analisi, ripresa del piano a 88, stesso blocco a 89. |
| denominazione · denominazione (plesso scolastico) | 93–96 | Analisi, poi CSV_RECORD_PROPERTY_REQUIRED a 94. Nessuna proprietà pubblicabile nella bozza. |

Per ordine (5) nessun URI attestato. A 78 MCP offre ricerca per 0, 2, 3, 4, 5 ed esclusione solo per 0, 2, 3, 4. Il driver esclude questi ultimi e accetta la chiave locale a 79 (evento `key` in `esito.json`). La riga 61 mostra solo la ricerca per 5 perché il vecchio diario raccoglieva le decisioni di colonna e ometteva le proposte di piano. L'errore finale elenca anche 5 tra le ricerche generiche della bozza. Non prova una richiesta di verifica di un termine locale.

Per denominazione (1) le righe 69, 80 e 93 mostrano sempre `https://w3id.org/italia/onto/l0/name` e solo REFORMULATE. Il driver ha scelto tutte e tre le volte l'unica azione di colonna disponibile. Nessun ADOPT o EXCLUDE. La chiave composta richiede entrambe le colonne.

## Contratto MCP 217d659

In `internal/analysis/table_confirmation.go` righe 103–123 il dettaglio della pubblicazione deve superare `reviewable()` di `csv_catalog_terms.go` riga 33, con `label.it` valorizzata. Il diario non contiene il dettaglio Semantic. La causa dell'etichetta non verificabile resta aperta. Le righe 184 e 238 scartano il termine segnalato nella ricerca di catalogo. `csv_terms.go` righe 263–265 salta chiavi locali ed esclusioni. `internal/nextstep/csv.go` righe 600–605 controlla invece le proprietà della bozza.

Secondo `internal/nextstep/csv_terms.go` righe 133–157 il chatbot può adottare un FIT offerto con assessRef se il significato corrisponde, riformulare con un testo nuovo o escludere una colonna facoltativa con consenso e opzione esplicita. In mancanza di scelte valide si ferma e chiede chiarimenti. Non basta conoscere un URI.

**Test Go proposto** — `TestCSVReformulationKeepsUnverifiableTermOutAtSamePin`. Partire da una chiave composta con un campo LOCAL_KEY e una proprietà ACTIVE il cui dettaglio ha solo label.en. Verificare che il campo locale non produca verifiche. Dopo REFORMULATE restituire lo stesso URI nella ricerca a generazione e publicationSet invariati. Verificare che non torni alla conferma e che un diverso FIT con label.it sia utilizzabile. Controllare il passaggio da `csv_workflow.go:1177` a `csv_terms_step.go:264–266` e il filtro della nuova ricerca. Il diario da solo non dimostra l'invarianza del catalogo.
