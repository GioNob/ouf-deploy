# Task 1335 — Collegamenti, rinnovo CA e lettura dello stato

31 dicembre 2026. Base Git `ccedf1b05268ea9ad021121f948b15d0f3cf651e`. Verifiche locali su Windows, senza rete o Docker. Nessuna modifica installata sul sito.

## D19 e D20 del resoconto 1328

**Rosso.** Ho caricato da Git la versione iniziale di `prova_generale.py` e passato campioni e risposte sintetiche alle sue funzioni. C’era una sola chiave comune. L’assenza del gruppo usciva senza registrare alcuna verifica e una pagina valida con cursore veniva rifiutata con `Consultazione incompleta`. La prova richiedeva una decisione che nessun chiamante eseguiva. La consegna poteva precedere l’attivazione UDP, la ricerca degli indici non selezionava il piano e il secondo aggiornamento ripartiva da A.

**Correzione.**

- `tests/integration/prova_generale.py:1538,1587,1617,1712`. Dopo `DELIVERED` la prova attende la versione della ricevuta. Verifica regola, decisione, tenant, chiave e binding. Segue il criterio di attivazione UDP, in cui il record del piano può restare `PREPARING` dopo la promozione. Rilegge nella stessa query il piano e gli indici vincolati alla sua impronta e alle due pubblicazioni. Se l’installazione si riapre tra le letture, torna in attesa. Una decisione diversa, una versione superata o una revisione obbligatoria fermano la prova. Prima di MCP confronta tutte le chiavi attese per oggetto.
- `tests/integration/prova_percorso.py:145,924,1909,1971` e `tests/integration/prova_generale.py:1747`. La matrice esistente sceglie A2 → B2 oppure B2 → A2. Ciascun elenco passa da REPLACE con la propria pratica e ripresa. Sono controllate le differenze su tutte le pagine, il cambio di identità materiale di B, la continuità di A e la sequenza delle pubblicazioni. Il collegamento singolo deve sparire al primo cambio e ricomparire al secondo, in entrambi i versi.
- `tests/integration/prova_percorso.py:137` e `tests/integration/prova_generale.py:1109,1513,1659`. Una citazione multipla richiede 21 destinazioni con limite 20. Si segue `nextCursor` come `continuation` fino a confrontare l’insieme esatto, rifiutando cursori ripetuti, destinazioni o relazioni duplicate e pagine mancanti.
- `tests/integration/prova_generale.py:1117,1733,1803,1985`. Due chiavi materiali distinte nel CSV, una con U+001F finale, coincidono secondo il confronto dei riferimenti. La prova richiede un gruppo `MULTIPLE` con la riga e le due destinazioni degli indici, nessun arco risolto e un diniego `403 REFERENCE_AUTHORITY` per SELECT. Con `grant=None` l’esito espone `D245 dubbio THS IN_ATTESA_PERMESSO_GRUPPO_1336`. La funzione riceve come parametro opzionale il conferimento circoscritto al gruppo. Con il parametro attivo esegue un nuovo comando, controlla la ricevuta e le righe interessate, rilegge i dubbi e verifica su MCP la scelta e l’esclusione dell’alternativa. Questo ramo è stato eseguito con un sostituto locale del permesso. Nessuna concessione reale.

**Verde locale.** `tests/integration/test_prova_generale.py:184` e `tests/integration/test_prova_percorso.py:97` coprono i due ordini, la ripresa, l’attivazione, gli errori degli indici, la paginazione e i due rami del dubbio. Una verifica separata ha passato i valori generati alle classi Java locali di UDP in `../wt-1332` e riportato le voci d’indice a `index_groups`.

| Pubblicazioni | MATCH | MULTIPLE | Candidati del dubbio | Destinazioni da paginare |
| --- | ---: | ---: | ---: | ---: |
| A1 B1 | 22 | 1 | 2 | 21 |
| A2 B1 | 21 | 1 | 2 | 21 |
| A1 B2 | 21 | 1 | 2 | 21 |
| A2 B2 | 22 | 1 | 2 | 21 |

La verifica Java ha usato `LotValues.keyPart`, `LotReferenceIndex.parse/post` e `LotReferences.Plan.resolve` in memoria. Per il cursore ho confrontato il codice locale UDP e MCP in `../wt-1332` e `../wt-1334`. Le risposte HTTP, SQL e MCP nelle prove Python sono simulate.

## Rinnovo della CA

**Rosso.** Con il campione dello scheduler arretrato di 10 secondi e certificati reali OpenSSL ho riprodotto `TLS riprovo ValueError` e `PowerLoss not raised`. La traccia arriva a `tools/cert_autorenew/adapters.py:130` con `CA interna diversa`. La CA appena emessa aveva `notBefore` successivo al campione già preso. Al ciclo seguente il confronto con quel tempo arretrato avviava una sostituzione superflua. La pubblicazione falliva prima del punto in cui la prova simula la perdita della conferma.

**Correzione e verde.** In `tools/cert_autorenew/authority.py:246` la verifica di `notBefore` usa l’ora di osservazione del certificato. Le scadenze pianificate usano ancora il tempo del ciclo. In `tests/test_authority.py:428,492,496` la regressione impone il ritardo e dimostra che `notBefore` supera anche il secondo campione successivo. La prova originale e quella forzata sono passate nei due ordini, quattro esecuzioni. Una prima esecuzione intermedia ha registrato anche un `Held` in `produce`, senza dettagli sufficienti per attribuirne la causa. Non si è ripetuto nelle verifiche successive.

## Lettura di ouf-stato

**Rosso.** La lettura della sorveglianza già evitava il blocco esclusivo. Ho riprodotto l’uscita 1 mantenendo il blocco del worker durante un rinnovo `REQUESTING` con token ancora valido. La lettura trattava lo stato intermedio come guasto. Ho riprodotto anche un `BlockingIOError` sulla distinta. Il lanciatore riduceva ogni esito diverso da zero a 1. Manca una traccia dell’episodio sul banco per stabilirne la causa precisa.

**Correzione e verde.** `scripts/platform-restart.py:30,82,138` mantiene la lettura senza scritture anche in caso di errore e riprova la contesa. `tools/site_profile/renewal_state.py:207,239,305,336` rilegge le ricevute senza acquisire il blocco del worker. Una richiesta in corso o un ritentativo programmato sono attese solo entro il termine, sullo stesso avvio e con token ancora valido. Sono previste fino a otto pause di 250 ms per lettore, condivise tra tutti i profili dei rinnovi. `tools/site_profile/recovery.py:300` esegue entrambi i lettori. Un guasto prevale con 1, l’attesa residua ha codice 75 e motivo leggibile, due verifiche sane danno 0. Le prove in `tests/test_first_recovery.py:38` e `tests/test_site_token_recovery.py:173` includono blocco, ripresa, scadenze, rifiuto concorrente e le nove combinazioni dei codici sullo script generato. Ho incluso il modulo dei rinnovi in `.github/workflows/suite-installatore.yml:88`. Nessun nuovo file di test.

## Comandi eseguiti e limiti

Ho usato PowerShell e Python locale. I comandi principali delle prove rosse e delle verifiche finali sono riportati qui. Per la suite finale ho indicato esplicitamente le fixture di Onboarding in `../wt-1331` e la copia locale di PyYAML. Il percorso predefinito di questo PC portava al bytecode di `../wt-1273`, incompatibile con `test_effective_producer` anche prima delle modifiche.

```powershell
git rev-parse HEAD
git status --short
$env:PATH="C:\Program Files\Git\usr\bin;"+$env:PATH
$env:PYTHONUTF8='1'
$py="C:\Users\NOBILI\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
$env:PYTHONPATH="tests/integration;tests;tools;."
& $py -B -m unittest test_prova_generale.ReferenceInstallation
& $py -B -m unittest test_site_token_recovery.Recovery.test_status_rereads_in_flight_without_taking_worker_lock test_authority.Authority.test_slow_ca_issue_after_scheduler_sample
$env:OUF_ONBOARDING_SOURCE="../wt-1331"
$env:PYTHONPATH="tests/integration;tests;tools;.;../_corsie/venv-gateway/Lib/site-packages"
& $py -B -m unittest test_site_token_recovery.Recovery.test_retry_with_valid_token_and_busy_manifest
& $py -B -m unittest test_site_token_recovery test_risposte_installatore
& $py -B -m unittest test_prova_generale test_prova_percorso test_prova_sentinelle test_site_token_recovery test_first_recovery test_authority test_risposte_installatore
& $py -B -m unittest test_prove_in_ci
git diff --check
```

Per le diagnosi ho eseguito anche script temporanei con `& $py -B -`. Hanno letto `git show HEAD:tests/integration/prova_generale.py`, forzato il ritardo TLS, ripetuto i due test TLS in ordine inverso e invocato `javac.exe -proc:none -cp <classpath> -d <tmp> <tmp>/Check.java` e `java.exe -cp "<tmp>;<classpath>" it.comune.trieste.ouf.udp.Check`. I segnaposto indicano la directory temporanea e il classpath locale ricavato dai rapporti Surefire di UDP.

**Risultato finale.** 302 prove in 96,470 s, 301 superate e una saltata per permessi Linux (`test_code_readable_by_issuer`). Altre due prove di copertura CI superate separatamente.

**Da verificare dal vivo.** Restano la suite su GitHub Linux e il banco isolato nei due ordini, inclusi il trasporto integrale dei CSV con U+001F, le interrogazioni PostgreSQL, l’attivazione UDP, il gruppo e il diniego THS, i cursori MCP e il comportamento durante manutenzione e rinnovi concorrenti. La decisione autorizzata richiede la scelta del task 1336 e il relativo permesso sul gruppo. Nessuna prova del conferimento è registrata come riuscita.
