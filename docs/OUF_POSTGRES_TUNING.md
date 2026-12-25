# Impostazioni di PostgreSQL nel rilascio

## A che cosa serve

PostgreSQL parte con valori pensati per macchine minime. Caricando 100.000 righe sul banco questo provocava un salvataggio forzato ogni 4 secondi; con valori adeguati i salvataggi forzati sono spariti e la pubblicazione è passata da 158 a 144 secondi. Lo strumento calcola i valori dalla macchina, li mostra con il motivo, li applica dopo l'approvazione e sa tornare indietro. Vale per ogni installazione con PostgreSQL 15 o successivo in un contenitore Docker.

## Come è avviato PostgreSQL

Le evidenze del repository mostrano **un contenitore unico** con immagine `postgis/postgis:17-3.5-alpine`, dati su un volume e nessun file di configurazione montato. **Il comando con cui il contenitore è stato creato non è nel repository**, quindi lo strumento non lo suppone: il `plan` legge dal vivo da dove viene ogni valore. Se un valore è fissato nel comando di avvio si ferma con `SETTING_FIXED_AT_CONTAINER_START`, se il contenitore non esiste con `POSTGRES_CONTAINER_NOT_FOUND`.

Il contenitore non viene mai ricreato: i profili di rilascio dei moduli sono legati al suo ID. Le impostazioni si scrivono nel file `postgresql.auto.conf` dentro il volume dei dati, lo stesso di `ALTER SYSTEM`: il file viene sostituito in un colpo solo, le righe scritte da altri restano, e se qualcuno lo ha cambiato nel frattempo non viene toccato.

## I passi

| Passo | Che cosa fa | Che cosa si ferma |
|---|---|---|
| `plan` | Sola lettura. Valori attuali, proposti, motivo, memoria, disco, lz4, lotti in corso, valori scritti nei file ma non attivi. Scrive solo il piano nella cartella delle ricevute | Niente |
| `apply` | Prova l'avvio su un PostgreSQL temporaneo nello stesso contenitore, poi attiva i valori che non chiedono riavvio (fra cui `max_wal_size`, il più importante) | Niente, **mai**, nemmeno se fallisce |
| `restart` | Riavvia la base dati con i valori rimasti (`shared_buffers`, `wal_buffers`) e verifica | **Tutti i moduli e l'accesso degli utenti restano senza base dati** durante il riavvio: sul banco, con una base vuota, fra 2,5 e 4,7 secondi verifica compresa |
| `verify` | Sola lettura. Valori effettivi a confronto con il piano e con i file | Niente |
| `rollback` | Rimette il file precedente, identico | Niente. Se servirebbe un riavvio si ferma e lo dice: riavvia solo con `--restart` |
| `close` | Chiude un'operazione rimasta aperta senza toccare né PostgreSQL né il contenitore | Niente |

`restart` e `rollback --restart` sono i soli comandi che riavviano una base dati in servizio. Prima provano sia i file nuovi sia quelli a cui si tornerebbe, avviando un PostgreSQL temporaneo con il contenuto vero di `postgresql.conf` e `postgresql.auto.conf`. Non partono se un controllo di `batchChecks` trova lotti in corso o se una transazione è aperta da più di 3 secondi, continuano a guardare per `quietSeconds` e guardano un'ultima volta subito prima del riavvio. Resta un istante in cui un modulo può iniziare un lavoro: la sua transazione viene annullata per intero e il modulo la riprova. Per questo conviene non avviare acquisizioni durante la finestra.

I valori che chiedono il riavvio si scrivono solo dentro `restart`: se la macchina si riavvia fra `apply` e `restart`, PostgreSQL non trova valori mai provati.

## Valori scritti ma non attivi

Se nei file c'è un valore diverso da quello attivo, il piano è `HELD` con `FILE_DIFFERS_FROM_ACTIVE` ed elenca nome, valore attivo e valore nel file (dei testi solo l'impronta, possono contenere password). Un riavvio lo attiverebbe senza che nessuno lo abbia approvato. Chi l'ha scritto lo attiva, se basta con `SELECT pg_reload_conf()`, lo toglie con `ALTER SYSTEM RESET <nome>`, o riscrive il valore attivo con `ALTER SYSTEM SET`; poi si rifà `plan`. Lo stesso controllo si ripete prima di ogni modifica, e dopo si confrontano tutti i valori che vengono dai file, non solo quelli cambiati.

## Come si torna indietro

- **`apply` non riesce.** Il file precedente torna al suo posto e viene ricaricato. Esito `RETURNED_TO_PREVIOUS` con la causa.
- **Dopo il riavvio PostgreSQL non risponde** entro `healthTimeoutSeconds`. Lo strumento rimette il file precedente, il cui avvio è già stato provato, e riavvia una volta. Sul banco un avvio impossibile è tornato in servizio in circa 40 secondi, contando anche i controlli iniziali. Se non basta, l'esito è `RETURN_FAILED`: ogni nuovo comando controlla e fa un solo altro tentativo.
- **Dopo il riavvio PostgreSQL risponde ma un valore non è quello atteso.** Il file precedente torna al suo posto e la base dati resta in servizio. L'esito `RETURN_NEEDS_RESTART` elenca i valori che tornano solo con un riavvio: quando si può, `rollback` con `--restart`.
- **Su richiesta.** `rollback` con lo stesso piano.

## Interruzioni

La caduta della sessione SSH e Ctrl-C non fermano una modifica iniziata. Se il processo viene ucciso o la macchina si spegne, il comando successivo guarda contenitore, file, risposte e valori, e chiude l'operazione prima di proseguire. La via d'uscita dipende da ciò che trova, non dal punto in cui si era fermato.

| Situazione trovata | Operazione aperta | Nessuna operazione aperta |
|---|---|---|
| PostgreSQL risponde, file nuovo e valori nuovi | La modifica era riuscita: si registra e si prosegue | – |
| PostgreSQL risponde, altri valori | Si rimette e si ricarica il file precedente. Se alcuni valori tornano solo con un riavvio: `RETURN_NEEDS_RESTART`, poi `rollback --restart` | `rollback`, con `--restart` se lo chiede |
| Il contenitore è fermo, o riparte di continuo | Lo stesso comando rimette il file precedente e lo avvia, senza `--restart`: non c'è niente in servizio da interrompere | Lo stesso, con `rollback` |
| PostgreSQL tace dopo un riavvio approvato e avvenuto | Si rimette il file precedente e si riavvia una volta | – |
| Contenitore in pausa | `POSTGRES_PAUSED`: non viene toccato, le sue transazioni sono vive. Rilanciare quando chi lo ha messo in pausa lo riattiva | Lo stesso, con `rollback` |
| PostgreSQL tace in ogni altro caso | `POSTGRES_NOT_ANSWERING`: non viene toccato, potrebbe essere al lavoro. Rilanciare quando risponde | Lo stesso, con `rollback` |
| Il file è stato cambiato da altri | `CONFIGURATION_CHANGED`: niente viene sovrascritto. `close`, poi un nuovo `plan` | Un nuovo `plan` |
| Il contenitore è stato ricreato | `OPERATION_ON_REPLACED_CONTAINER`: `close`, poi un nuovo `plan` | Un nuovo `plan` |

Se il contenitore è fermo e il file era stato cambiato da altri, la loro versione resta nelle ricevute come `foreign-*.tar`. Un solo riavvio fatto da altri mentre lo strumento guarda non conta come base dati ferma. Ogni esito, anche negativo, dice in `restarted` se lo strumento ha riavviato il contenitore e in `restartedByOthers` se lo ha fatto qualcun altro. Se lo strumento viene ucciso, il riavvio fatto resta visibile solo nell'ora di avvio del contenitore.

Il riavvio è una sola richiesta a Docker, che la completa anche se lo strumento muore: non esiste un momento in cui la base dati è ferma in attesa di un secondo comando. **Resta un caso:** PostgreSQL non parte con i valori nuovi, il contenitore non ha una politica di riavvio (il piano avvisa con `NO_RESTART_POLICY`) e proprio in quei secondi il processo viene ucciso. Il contenitore resta fermo finché si rilancia lo stesso comando. Con una politica di riavvio Docker continua a riprovare e, appena il file precedente è al suo posto, riparte da solo.

## Lotti in corso

`batchChecks` elenca le domande da fare ai moduli. Quelle dell'[esempio](../config/postgres-tuning/profile.example.json) coprono:

- **Ingestion:** acquisizioni in `PREFLIGHT`, `RUNNING`, `DRAINING`, `VERTICAL_DRAINING`, ripetizioni e lavori sulle codelist presi in carico;
- **UDP:** materializzazioni, pubblicazione dei lotti massivi (`lot_candidate`) e loro preparazione (`lot_ahead`). `lot_build` non ha un controllo suo perché resta `BUILDING` anche a lavoro fermo: chi ci lavora tiene una delle altre due prenotazioni.

`requires` nomina le tabelle che un'installazione può non avere ancora. Se mancano, il controllo non blocca e non passa in silenzio: piano e riavvio lo scrivono come `BATCH_CHECK_NOT_APPLICABLE`. Se manca una tabella senza `requires`, o una che al momento del piano c'era, il riavvio non parte. Un lotto in attesa (`WAITING`, `PAUSED`, in ritardo) non conta come lavoro in corso.

## Regole di calcolo

`host: shared` assegna a PostgreSQL un quarto della memoria, `dedicated` tutta; `memorySharePercent` cambia la quota. Se la memoria libera non basta, la quota scende e il motivo lo dice.

| Impostazione | Regola | Macchina condivisa da 15,6 GiB, 8 CPU |
|---|---|---|
| `shared_buffers` | Un quarto della quota, 128MB–16GB | 1GB |
| `effective_cache_size` | La quota, al massimo tre quarti della macchina | 3968MB |
| `max_wal_size` | Otto volte `shared_buffers`, 1–16GB, al massimo un quinto del disco utilizzabile | 8GB |
| `min_wal_size` | Un ottavo di `max_wal_size` | 1GB |
| `wal_buffers` | Un sedicesimo di `shared_buffers`, 16–64MB | 64MB |
| `work_mem` | Quota divisa per il doppio delle connessioni, 4–64MB, entro `/dev/shm` del contenitore | 16MB, **8MB se `/dev/shm` è di 64 MB** |
| `maintenance_work_mem` | Un dodicesimo della quota, 64MB–1GB | 256MB |
| `checkpoint_timeout`, `jit` | Fissi | 15min, off |
| `wal_compression` | `lz4` se disponibile, altrimenti `pglz` | lz4 |
| `random_page_cost` | 1.1 con disco a stato solido, altrimenti resta quello attuale | 1.1 |

Le query parallele usano `/dev/shm`, che Docker limita a 64 MB se non indicato: con `work_mem` a 16MB una sola può superarlo e fallire. Molti dischi virtuali si dichiarano rotanti: con `storage: auto` il costo cambia solo se il disco si dichiara a stato solido, altrimenti scrivere `ssd`.

Ogni valore si può fissare in `settings`, per esempio `{"shared_buffers": "2GB"}`. Un valore fissato non viene mai corretto: se non è sicuro, se è fuori dai limiti di PostgreSQL o se PostgreSQL lo arrotonderebbe (per esempio `1048577kB` per `shared_buffers`, che va a blocchi di 8 kB) il piano è `HELD`.

## Preparazione e comandi

Il profilo parte da [profile.example.json](../config/postgres-tuning/profile.example.json), [schema](../config/postgres-tuning/profile.schema.json). Va tenuto root 0600, la cartella `receipts` root 0700. `executorRoot` è facoltativo: se presente, un rilascio di modulo in corso e questa procedura si escludono. Dopo la review si compila `C=` nel lanciatore con il commit di consegna.

```bash
P=(<PYTHON> <PROFILO_PRIVATO>)
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" plan
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" apply <DIGEST_PIANO>
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" restart <DIGEST_PIANO>
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" verify <DIGEST_PIANO>
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" rollback <DIGEST_PIANO> --restart
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" close <DIGEST_PIANO>
```

Nessun comando fa domande. Dopo `restart`, `platform-restart.sh plan start` mostra in sola lettura lo stato di tutti i contenitori.

## Limiti

- Lo strumento scrive solo `postgresql.auto.conf`. Se PostgreSQL non parte per un errore di altri in `postgresql.conf` o per un guasto diverso, nessun comando lo ripara: l'esito resta `RETURN_FAILED` e la causa è nei log del contenitore.
- `pg_dumpall` non contiene queste impostazioni: su un host ricostruito si rifanno `plan` e `apply`. Profilo e ricevute vanno aggiunti ai `paths` della cattura con `capture.restart`.
- Un valore proprio di un ruolo o di un database resta in vigore per lui; il piano lo segnala. Un valore che non si può confrontare con quello nel file, perché nascosto così o perché appartiene a un'estensione, è segnalato come `NOT_COMPARABLE`.
- Se la rete Docker non assegna un indirizzo fisso, dopo il riavvio può cambiare: `restart` lo riferisce in `addressChanged`.
- Con `checkpoint_timeout` e `max_wal_size` più grandi, dopo uno spegnimento brusco la ripresa di PostgreSQL può durare di più.

## Prove

```bash
python -B -m unittest discover -s tests -p 'test_postgres_tuning.py'
OUF_POSTGRES_TUNING_NATIVE=1 python -B -m unittest discover -s tests -p 'test_postgres_tuning_native.py'
```

La seconda crea e rimuove contenitori `ouf-471-*` con 1 GiB di memoria al massimo; `OUF_TEST_PG_IMAGE` sceglie l'immagine. In CI girano entrambe su macchine ospitate da GitHub.
