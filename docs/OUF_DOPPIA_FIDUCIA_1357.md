# Task 1357 — La prova TLS e la fonte dei tempi di rinnovo

31 dicembre 2026. Base locale `1d4ecf5a9`. Verifica offline su Windows, senza interventi sulla piattaforma installata.

## Evidenza e diagnosi

Nel log di `8330f3fce`, `rinnova` inizia alla riga 635. Al terzo tentativo, alle 18:39:48, termina anche il ritorno PostgreSQL. Seguono 406 osservazioni di `storage-ca concluso` e 406 attese della doppia fiducia, fino al tentativo 408 dopo 2.699 s complessivi. Il file `status.json` descrive i processi e la disponibilità delle applicazioni. Mancano il giornale TLS e la cronologia delle attivazioni di systemd. Le fasi interne qui sotto sono quelle riprodotte localmente.

Il confronto con `8330f3fce` lascia invariati `tools/cert_autorenew` e `tests/integration/prova_generale.py`. Anche fra `c8322cf07` e `8330f3fce` questi percorsi sono identici.

1. Il laboratorio usa il primo sito. La funzione dei certificati è attiva in `tools/site_profile/first_features.py:66` dal commit `07bc6d7e6`. `first_site.py:220-221` e `access.py:999-1003` aggiungono `inventory.certificateSettings`. Anche il log mostra il produttore `tokens-certificates`.
2. Nel commit provato, `tests/integration/prova_generale.py:463-468` valida e scrive i tempi accanto a `tls.json`. Con quella fonte attiva, `tools/cert_autorenew/manager.py:137-159` legge invece la cache nella directory del giornale e interroga Onboarding. Solo il ramo senza fonte usa il file accanto alla tabella. `settings.py:102-126` conserva l’ultima configurazione valida e richiede una data successiva per cambiarla.
3. La versione di Onboarding della distinta, `ebe188dcd`, in `CertificateSettings.java:146-159` restituisce inizialmente valori comuni ed eccezioni vuoti. Le righe 111-112 riservano al custode durata e anticipo di `storage-ca`. La pagina amministrativa non può pubblicare l'accelerazione della prova.
4. Le CA appena emesse valgono 365 giorni, l’anticipo è 120 e la sovrapposizione 91 (`table.py:42-45,128-139`, `tools/site_profile/first_site.py:119,185`). `authority.py:57-66` non avvia il cambio quando restano più di 120 giorni e il certificato è già valido. `manager.py:182-202` conserva `ca.phase = in regola`. Anche al controllo orario successivo la soglia resta la stessa.
5. Il giornale ha una sola transazione `storage` per il delegato. `deposit.py:64-72` risponde `OK` se né la CA né la foglia sono da rinnovare. Solo un cambio di autorità produce `caPhase` alle righe 326-329. `adapters.py:292-294,313-322` accetta la ricevuta ordinaria per una verifica automatica. `manager.py:87-91` conclude la transazione. La prova la mostrava col nome della CA e perdeva `in regola` nei due filtri Python e shell.

## Timer e orologio

`scripts/a5/services.py:331-333` avvia il timer e ne controlla lo stato attivo. Nel vecchio log il codice arriva alla stampa successiva al controllo. Questo attesta l’avvio del timer, senza misurare le singole esecuzioni del servizio.

- Sul sito `table.py:280-285` prevede un minuto dal boot, il calendario ogni 15 minuti, persistenza e accuratezza di 10 s. Il gestore pianifica i controlli in base a `frequencyMinutes`, normalmente 60, e rivaluta al cambio di configurazione.
- Nel laboratorio `prova_generale.py:324-331` sostituisce il primo trigger con 1 s dall’attivazione e 15 s dalla fine del servizio precedente. Restano calendario e accuratezza. I 5 s di `prova_step.sh` sono l’attesa fra osservazioni della prova.
- Il task 1329 persiste la riapertura di una transazione in attesa (`manager.py:41-47`). La correzione di 1335 confronta l’inizio di validità del successore all’ora di osservazione (`authority.py:246`), dopo la creazione. Nessuna delle due cambia la scelta della fonte. La gestione dell’ora arretrata (`manager.py:115-135`) non interviene nella riproduzione con tempo crescente. I 92 giorni simulati modificano solo `common.overlap_time`, dopo l’osservazione della doppia fiducia. Non possono far partire il cambio.

## Modifiche e verifiche

Il solo programma di laboratorio [prova_orologio_tls.py](../tests/integration/prova_orologio_tls.py), installato come `clock.py`, accelera i tempi dopo il GET autenticato del profilo iniziale. Rifiuta una risposta diversa e lascia propagare gli errori di download al gestore. La simulazione modifica il documento consegnato al gestore del laboratorio, quindi anche la sua cache privata. Non scrive su Onboarding. Restano la validazione, la protezione dalle versioni precedenti, la decisione automatica del gestore e le verifiche di pubblicazione, firma, identità e ritiro.

[rotate_authority](../tests/integration/prova_generale.py#L493) legge tutte le fasi da un’unica istantanea e richiede nel giornale la configurazione attesa (3650, 3500, 91 giorni e controlli ogni 15 minuti). Riporta fase, fase CA, esito e motivi da elenchi chiusi. Dopo 60 osservazioni consecutive senza progresso termina con errore definitivo. I progressi parziali contano, i soli orari, i contatori e gli identificativi dei tentativi no. Il limite complessivo di 45 minuti rimane per le rotazioni che avanzano.

**Rosso.** Su file temporanei il primo controllo ordinario ha prodotto `OK`. Dopo la preparazione e il ciclo successivo la coppia delle fasi era `('in regola', None)` contro `('overlap', 'overlap')`. La stampa visibile era la sola `TLS fase storage-ca concluso`. Un blocco interrompeva la stampa prima delle altre righe.

**Verde.** [Cinque nuove prove](../tests/test_tls_rehearsal.py) nella suite installatore. Il caso principale esegue `manager.cycle`, il delegato, `main.run_cycle` e `deposit.cycle` con giornali temporanei, certificati X.509 del deposito e orologio controllato. Simula download, systemd, effetti della CA interna e osservazioni dei processi. Un ciclo ordinario dopo un’ora conferma l’inefficacia del solo file locale. Due cicli accelerati restano in doppia fiducia. Dopo la registrazione di entrambe le autorità, il ciclo successivo conclude il ritiro. Altri casi coprono errori della fonte, riservatezza, blocco e avanzamento parziale.

Python 3.12.14 con PyYAML locale. Comandi principali, contando una volta sola le prove ripetute (129 superate e una saltata per permessi Linux).

```powershell
$env:PYTHONUTF8='1'
$env:PYTHONPATH='tests/integration;tests;tools;.;../_corsie/venv-gateway/Lib/site-packages'
& $py -B -m unittest -v test_authority test_certificati test_certificate_model test_prove_in_ci test_prova_generale.Rehearsal
& $py -B -m unittest -v test_tls_rehearsal
```

Verificato anche il filtro effettivo con `grep -E`. Resta da osservare su GitHub il caso `tls` con timer Linux, download HTTPS e token, ricariche, verifiche TLS e S3 reali e controllo successivo al ritiro. Sul sito installato restano le soglie e la fonte configurate. Una CA valida e ancora lontana dalla scadenza attende normalmente il proprio anticipo.
