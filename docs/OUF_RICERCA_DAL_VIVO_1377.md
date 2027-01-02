# Task 1377 — Ricerca dal vivo nel laboratorio funzionale

1 gennaio 2027, verifica offline. Il caso con una colonna senza proposte resta **NON PROVATO**. Con le normali ricerche complete di MCP sulle colonne di testo di questa pratica non basta cambiare intestazioni per ottenerlo.

## Verifica su OntoPiA

Java 21, Semantic `aae85f53`, Onboarding `d4629e4d`. Il costruttore `OntopiaSnapshotBuilder` ha letto il checkout locale `696a5b505bb03ae7518e5586350ba0f5713359a8` fissato dal laboratorio. SHA-256 del manifest rigenerato `7a398e4b341823e3cd88190e7c620d1d5324e60de1205bcc06f8eb5bbbf534fd`.

Ho eseguito `OntopiaRelease.prepare`, la proiezione delle etichette di `OntopiaPublication`, `ColumnIndex.project` e `ColumnIndex.search` con `ColumnLexicon` e gli schemi del mirror. L’indice ha 2.047 termini. Ricerca per titolo su CLV Address, lingue it ed en, profondità 3, massimo 5 risultati, lettore data per la quarta colonna. I risultati sotto contano i percorsi restituiti da Semantic prima delle ulteriori ricerche di MCP.

| Colonna iniziale | Risultati | Colonna della prova aggiornata | Risultati |
|---|---:|---|---:|
| codice_lotto | 1 | codice_lotto | 1 |
| indirizzo | 5 | indirizzo_completo | 1 |
| comune | 3 | comune | 3 |
| data_inizio | 2 | data_inizio | 2 |
| cap | 1 | cap | 1 |
| scarto_interno | 0 | scarto_interno | 0 |
| numero_lunare | 0 | address_selenografia_zenitale | 0 |
| colore_lunare | 0 | indirizzo_albedo_lunare | 0 |
| email_privata | 4 | email_privata | 4 |
| misura_riservata | 0 | misura_riservata | 0 |

Tra le 2.072 classi e proprietà ammesse dalla pubblicazione, nessuna ha come etichetta italiana o inglese isolata `numero`, `colore` o `lunare`. Questo controllo serve solo a escludere le vecchie parole.

Per la prova positiva ho dato a `PublishedReviewTerms` un binding locale della sola classe della riga, con le sue etichette reali. Con Turtle vuota, `CsvDiscoveryLexicon.published` e `choices` propongono `Address` e `Indirizzo` alle colonne 6 e 7. Sono due parole distinte della stessa classe. Il titolo `indirizzo_completo` evita la coincidenza con la seconda e conserva la proposta specifica `fullAddress`. Su un modello locale di prova con le 26 righe di `discovery_sample`, `CsvDiscoveryEligibility.classify` passa per entrambe da `NEEDS_MEANING` ad `ALLOWED` alla conferma. La colonna 8 dà `DENIED_PERSONAL`.

## Limite e prova minima

MCP `d1033f76` esegue anche `rowWave` e `rowProbe` in `column_search.go:443` e `csv_row_options.go:139-215`. Cerca proprietà della classe e proprietà generiche. In Semantic `AssessmentRules.evaluate` dà `FIT` a `fullAddress`, `postCode`, `name`, `description` e `identifier` per testo sulla classe della prova. MCP contrassegna le proposte generiche in `csv_pipeline.go:313`. Queste verifiche locali non ricostruiscono una risposta del sito.

Il pilota preferisce una colonna generica e una vuota sulla scheda effettiva. Se entrambe le colonne sintetiche hanno sole proposte generiche, esegue le due conferme, il rifiuto concorrente e l’adozione, registrando `due_generiche`. La qualifica D245 resta incompleta senza `senza_proprieta`. La prima ricerca esercita il 503 sintetico. La seconda inizia a porta spenta e deve riprendere con lo stesso identificativo di operazione. Nessuna prova del riavvio deriva dal CSV locale.

## Controlli

Suite `test_prova_percorso test_prova_sentinelle test_prova_generale` con il produttore Gateway della distinta estratto da Git locale. 241 test superati, uno saltato per i permessi Linux. Nessuna esecuzione integrata, accesso di rete o modifica al prodotto. Il calcolatore del digest e la distinta restano nel lavoro separato.
