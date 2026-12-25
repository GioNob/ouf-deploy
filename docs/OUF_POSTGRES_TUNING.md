# Impostazioni di PostgreSQL nel rilascio

## A che cosa serve

PostgreSQL parte con valori pensati per macchine minime. Caricando 100.000 righe sul banco questo provocava un salvataggio forzato ogni 4 secondi; con valori adeguati i salvataggi forzati sono spariti e la pubblicazione è passata da 158 a 144 secondi. Lo strumento calcola i valori dalla macchina, li mostra con il motivo, li applica dopo l'approvazione e sa tornare indietro. Vale per ogni installazione con PostgreSQL 15 o successivo in un contenitore Docker.

## Come è avviato PostgreSQL

Le evidenze del repository mostrano **un contenitore unico** con immagine `postgis/postgis:17-3.5-alpine`, dati su un volume e nessun file di configurazione montato. **Il comando con cui il contenitore è stato creato non è nel repository**, quindi lo strumento non lo suppone: il `plan` legge dal vivo da dove viene ogni valore. Se un valore è fissato nel comando di avvio si ferma con `SETTING_FIXED_AT_CONTAINER_START`, se il contenitore non esiste con `POSTGRES_CONTAINER_NOT_FOUND`.

Il contenitore non viene mai ricreato: i profili di rilascio dei moduli sono legati al suo ID. Le impostazioni si scrivono con `ALTER SYSTEM`, cioè nel file `postgresql.auto.conf` dentro il volume dei dati.

## I passi

| Passo | Che cosa fa | Che cosa si ferma | Durata |
|---|---|---|---|
| `plan` | Sola lettura. Valori attuali, proposti, motivo, memoria, disco, lz4, lotti in corso. Scrive solo il piano nella cartella delle ricevute | Niente | Secondi |
| `apply` | Prova i valori su un PostgreSQL temporaneo nello stesso contenitore, poi attiva quelli che non chiedono riavvio (fra cui `max_wal_size`, il più importante) | Niente | Meno di un minuto |
| `restart` | Riavvia la base dati con i valori rimasti (`shared_buffers`, `wal_buffers`) e verifica | **Tutti i moduli e l'accesso degli utenti restano senza base dati** durante il riavvio | Fra 2,5 e 4,7 secondi sul banco con una base vuota, verifica compresa. Prima ci sono la prova dei valori, il salvataggio e `quietSeconds` di osservazione, a servizio attivo |
| `verify` | Sola lettura. Valori effettivi a confronto con il piano | Niente | Secondi |
| `rollback` | Rimette il file precedente, identico | Niente, oppure un riavvio se si aggiunge `--restart` | Come `restart` |

`restart` è un comando a parte: nessun altro passo riavvia la base dati, salvo il `rollback` con `--restart`. Non parte se un controllo di `batchChecks` trova lotti in corso o se una transazione è aperta da più di 3 secondi, e continua a guardare per `quietSeconds`. Fra l'ultimo controllo e lo spegnimento resta un istante in cui un modulo può iniziare un lavoro: la sua transazione viene annullata per intero e il modulo la riprova. Per questo conviene non avviare acquisizioni durante la finestra.

I valori che chiedono il riavvio si scrivono solo dentro `restart`: se la macchina si riavvia fra `apply` e `restart`, PostgreSQL non trova valori mai provati.

## Come si torna indietro

- **Da solo.** Se dopo il riavvio PostgreSQL non risponde entro `healthTimeoutSeconds`, o i valori effettivi non sono quelli attesi, lo strumento rimette il file precedente, riavvia e verifica. Riprova cinque volte con attese crescenti. Esito `RETURNED_TO_PREVIOUS` con la causa. Sul banco un avvio impossibile è tornato in servizio in circa 20 secondi, contando anche i controlli iniziali.
- **Su richiesta.** `rollback` con lo stesso piano.
- **Dopo un'interruzione.** La caduta della sessione SSH e Ctrl-C non fermano una modifica iniziata. Se il processo viene ucciso o la macchina si spegne, il comando successivo trova l'operazione aperta e la chiude prima di proseguire. Lo stesso vale per `RETURN_FAILED`.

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

Ogni valore si può fissare in `settings`, per esempio `{"shared_buffers": "2GB"}`. Un valore fissato non viene mai corretto: se non è sicuro il piano è `HELD`.

## Preparazione e comandi

Il profilo parte da [profile.example.json](../config/postgres-tuning/profile.example.json), [schema](../config/postgres-tuning/profile.schema.json). Va tenuto root 0600, la cartella `receipts` root 0700. `executorRoot` è facoltativo: se presente, un rilascio di modulo in corso e questa procedura si escludono. Dopo la review si compila `C=` nel lanciatore con il commit di consegna.

```bash
P=(<PYTHON> <PROFILO_PRIVATO>)
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" plan
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" apply <DIGEST_PIANO>
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" restart <DIGEST_PIANO>
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" verify <DIGEST_PIANO>
sudo bash ops/vps/postgres-tuning.sh "${P[@]}" rollback <DIGEST_PIANO> --restart
```

Nessun comando fa domande. Dopo `restart`, `platform-restart.sh plan start` mostra in sola lettura lo stato di tutti i contenitori.

## Limiti

- `pg_dumpall` non contiene queste impostazioni: su un host ricostruito si rifanno `plan` e `apply`. Profilo e ricevute vanno aggiunti ai `paths` della cattura con `capture.restart`.
- Un valore proprio di un ruolo o di un database resta in vigore per lui; il piano lo segnala.
- Se la rete Docker non assegna un indirizzo fisso, dopo il riavvio può cambiare: `restart` lo riferisce in `addressChanged`.
- Con `checkpoint_timeout` e `max_wal_size` più grandi, dopo uno spegnimento brusco la ripresa di PostgreSQL può durare di più.

## Prove

```bash
python -B -m unittest discover -s tests -p 'test_postgres_tuning.py'
OUF_POSTGRES_TUNING_NATIVE=1 python -B -m unittest discover -s tests -p 'test_postgres_tuning_native.py'
```

La seconda crea e rimuove contenitori `ouf-471-*` con 1 GiB di memoria al massimo; `OUF_TEST_PG_IMAGE` sceglie l'immagine. In CI girano entrambe su macchine ospitate da GitHub.
