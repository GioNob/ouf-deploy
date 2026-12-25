# Ripartenza automatica e memoria dei servizi

Un servizio che si chiude per errore o per memoria esaurita riparte da solo. Il riavvio governato della piattaforma resta l'unico a decidere quando un contenitore entra in esercizio. La funzione è **spenta** finché il profilo privato del modulo non la richiede: senza la sezione `resilience` la richiesta di creazione resta identica a prima.

## Come funziona

La shell del cancello resta il processo 1 del contenitore. Dopo l'ammissione avvia l'applicazione come processo figlio e la riavvia se termina con un errore.

| Stato | Che cosa succede | Che cosa lo cambia |
|---|---|---|
| In preparazione | La shell installa i gestori dei segnali | Diventa «in attesa» da sola |
| In attesa | Il contenitore è acceso, l'applicazione no | `USR1` dell'esecutore o del riavvio governato |
| In esercizio | L'applicazione è in funzione | Uscita con errore: pausa. Uscita con 0: il contenitore termina |
| In pausa | Attesa prima di un nuovo avvio: 1, 2, 4 secondi e così via fino al massimo | Fine dell'attesa: di nuovo in esercizio, senza un numero massimo di tentativi |

Una richiesta di arresto vale in ogni stato e passa all'applicazione, che può chiudersi in ordine. Se arriva mentre l'applicazione sta ancora partendo, la shell la ripete dopo un secondo: in quell'istante il primo segnale può andare perso. L'ammissione vive solo nella memoria della shell: dopo `docker restart`, un riavvio di Docker o dell'host, la nuova shell torna «in attesa» e serve di nuovo il [riavvio governato](OUF_PLATFORM_RESTART.md).

Codice: [cancello](../tools/module_release/supervised_gate.py), [sezione del profilo](../tools/module_release/resilience.py).

## Perché non la politica `on-failure` di Docker

Prova locale del 25 dicembre 2026 con contenitori usa e getta, Docker Engine 29.10.2, cgroup v2:

| Caso | `on-failure` con il cancello precedente | Cancello con supervisione, politica `no` |
|---|---|---|
| Memoria Java esaurita (uscita 3) | Non riparte: Docker sospende la politica dopo un segnale inviato con `docker kill`, se l'immagine non dichiara `STOPSIGNAL` | Riparte dopo 1, 2, 4, 8 secondi |
| Processo terminato dal kernel per memoria (137) | Come sopra | Riparte, stesso contenitore |
| Immagine con `STOPSIGNAL` dichiarato | Docker riavvia il contenitore, ma l'applicazione resta ferma al cancello | Riparte |
| `docker stop` | Resta fermo (143) | Resta fermo (143), chiusura ordinata, anche durante una pausa |
| `docker start` dopo un arresto | Attesa al cancello | Attesa al cancello |
| Identità osservata (`StartedAt`, `Pid`, `RestartCount`) | Cambia a ogni ripartenza | Non cambia: rilascio successivo e ritorno la riconoscono |
| Riavvio del demone (**solo letto**, non eseguito) | La documentazione lo esclude, ma il sorgente di Docker 29.1.2 riavvia i contenitori `on-failure` con ultima uscita diversa da 0, compresi quelli fermati a mano | Con la politica `no` Docker non riavvia nulla |

Comandi essenziali della prova, da eseguire solo su un Docker di sviluppo. `CANCELLO` contiene il programma `GATE`, `IMMAGINE` un'immagine Java di prova:

```bash
docker run -d --name prova --restart no --read-only --tmpfs /tmp --memory 192m --memory-swap 192m \
  --entrypoint /bin/sh "$IMMAGINE" -c "$CANCELLO" ouf-gated-application java -cp /app Prova heap
docker kill --signal=USR1 prova     # ammissione
docker logs prova                   # "ouf-gate: application exit 3, restart in 1s"
docker inspect -f '{{.State.Status}} {{.State.StartedAt}} {{.State.Pid}} {{.RestartCount}}' prova
docker stop prova && docker start prova   # torna al cancello
docker rm -f prova
```

## Prima di attivare il primo modulo

Installare in quest'ordine, dalla stessa revisione approvata, tutti i programmi che riconoscono il cancello. Una versione precedente rifiuta quello nuovo.

1. **Esecutore dei rilasci.** Una versione precedente ignora la sezione `resilience` senza avvisare: nel plan mancano le due righe su ripartenza e memoria. In quel caso non approvare.
2. **Riavvio governato** della piattaforma.
3. **Rinnovo automatico dei certificati** SeaweedFS, che riavvia Onboarding e UDP. **Finché non è reinstallato è vietato attivare la sezione su questi due moduli**: il rinnovo si fermerebbe con `CLIENT_GATE_ENTRYPOINT_UNPROVEN`, anche nel ritorno, e il certificato arriverebbe a scadenza. Il book non sostituisce da solo un codice già installato: seguire la [finestra governata](../tools/cert_autorenew/README.md#consegna-al-sito), con il timer sospeso, poi verificare che il timer sia attivo.

Per Semantic i cambi di interruttore della pipeline riconoscono il nuovo cancello con l'esecutore del punto 1. Il comando richiede `maxRamPercentage` uguale a 75. Se `JDK_JAVA_OPTIONS` indica un file `@opzioni`, come con il modello delle righe attivo, il rilascio rifiuta la sezione: per ora non è attivabile.

## Attivazione

Aggiungere la sezione al profilo privato del modulo e seguire il [rilascio ordinario](OUF_MODULE_RELEASE.md). La sezione descrive l'intero stato voluto:

```json
"resilience": {
  "restart": true,
  "delaySeconds": 1,
  "maxDelaySeconds": 60,
  "stableSeconds": 300,
  "memory": {"limitBytes": 1610612736, "maxRamPercentage": 60}
}
```

| Campo | Significato | Valore di serie |
|---|---|---|
| `restart` | Ripartenza automatica. Obbligatorio | nessuno |
| `delaySeconds`, `maxDelaySeconds` | Prima attesa e attesa massima, da 1 a 86400. Ammessi solo con `restart: true` | 1 e 60 |
| `stableSeconds` | Durata di un avvio riuscito che riporta l'attesa al minimo | 300 |
| `memory` | `null` per nessun limite. Obbligatorio | nessuno |
| `memory.limitBytes` | Limite del contenitore, senza swap. Almeno 32 MiB | nessuno |
| `memory.maxRamPercentage` | Quota del limite per la memoria Java, da 1 a 90. Obbligatorio per Java, vietato per gli altri | nessuno |

I valori del limite nell'esempio non sono una raccomandazione. Misurare la memoria usata sotto carico e verificare che la somma dei limiti stia nella memoria dell'host.

Per Java il rilascio scrive in `JAVA_TOOL_OPTIONS` le opzioni `-XX:MaxRAM=<limite> -XX:MaxRAMPercentage=<quota> -XX:+ExitOnOutOfMemoryError`. `MaxRAM` è necessario: nella prova Java 21.0.9 non ha riconosciuto il limite del contenitore e con la sola percentuale ha calcolato la memoria sull'intero host. Le opzioni dell'immagine in `JDK_JAVA_OPTIONS` restano intatte.

Per spegnere tutto indicare `{"restart": false, "memory": null}` in un nuovo rilascio. Togliere la sezione, invece, **conserva** ciò che è installato.

## Effetti sul rilascio

- Per attivare, cambiare o spegnere serve un nuovo contenitore, quindi un rilascio con plan e approvazione. L'immagine può restare la stessa.
- Il plan mostra due righe leggibili, una per la ripartenza e una per la memoria. Il ritorno ripristina il predecessore com'era.
- Il modulo passa dal percorso con revisione completa già usato per i [delta di configurazione](OUF_MODULE_RELEASE.md#delta-di-configurazione).
- `RestartPolicy` resta `no`.
- Nel profilo del riavvio governato usare per quel modulo `gate` statico, con l'entrypoint nuovo e `imageId` e `command` del rilascio. L'identità da ricevuta non copre ancora i rilasci con revisione completa e dà `MODULE_CREATE_DRIFT`.
- I [comandi di emergenza](OUF_PLATFORM_RESTART.md#comandi-equivalenti-in-emergenza) dopo il segnale valgono per il cancello precedente. Con la supervisione l'applicazione è figlia del processo 1: usare il controller.

| Rifiuto del plan | Causa e rimedio |
|---|---|
| `INVALID_RESILIENCE` | Campo mancante, estraneo o fuori intervallo |
| `JAVA_OPTIONS_CONFLICT` | `JAVA_TOOL_OPTIONS` contiene già altre opzioni (spostarle in `JDK_JAVA_OPTIONS`), oppure ci sono `-Xmx`, `MaxHeapSize`, una quota diversa, un file `@opzioni` o `-XX:-ExitOnOutOfMemoryError` altrove. Togliere l'opzione o dichiarare la stessa quota |
| `IMAGE_RESERVED_ENV` | L'immagine dichiara una variabile gestita da questa sezione |
| `AMBIGUOUS_ENV` | `configDelta` modifica una variabile gestita da questa sezione |
| `SUPERVISED_STOP_SIGNAL` | L'immagine usa un segnale di arresto diverso da `SIGTERM` |

## Limiti

- Un'applicazione bloccata ma ancora accesa non riparte: la supervisione vede solo le uscite.
- Se l'applicazione muore, i programmi che aveva lanciato restano accesi e si sommano a ogni ripartenza. Spariscono all'arresto del contenitore.
- `/tmp` non viene svuotato fra due avvii dello stesso contenitore.
- Se il candidato si chiude durante le migrazioni all'avvio, le ritenta. Il tempo massimo della prontezza e il ritorno restano quelli del rilascio.
- Una migrazione lanciata con `docker exec` divide lo stesso limite di memoria con il servizio.
- Il comportamento al riavvio del demone è letto nel sorgente, non provato.

## Chiave pubblica di chi emette i token

[issuer_public_key.py](../tools/issuer_public_key.py) tiene aggiornato il file PEM con cui i servizi verificano le firme, per esempio `ouf.onboarding.row-control.issuer-public-key`. Sceglie la chiave in base al token corrente e la scrive solo se ne verifica la firma. Se il servizio di identità non risponde, o risponde con dati illeggibili o enormi, conserva il file, aspetta e riprova senza fine. Nessuna risposta e nessun token possono far terminare il programma o il rinnovo che lo ospita.

Il programma che rinnova i token può chiamare `Keeper(configurazione).step()` nel proprio ciclo, oppure avviare il file accanto a sé:

```bash
python3 -I -B issuer_public_key.py --configuration /percorso/privato/issuer-key.json
```

```json
{
  "issuer": "https://iam.example/realms/esempio",
  "caFile": "/percorso/ca.pem",
  "tokenFile": "/percorso/token/servizio.jwt",
  "publicKeyFile": "/percorso/chiave/emittente.pem",
  "groupId": 10003
}
```

Facoltativi: `certsPath` (`/protocol/openid-connect/certs`), `fileMode` (`0440`), `checkSeconds` (5), `timeoutSeconds` (10), `firstDelaySeconds` (5), `maxDelaySeconds` (300), `maxResponseBytes` (1048576). `--once` esegue un solo controllo ed esce con 0 se la chiave è aggiornata, altrimenti con 75.

| Stato mostrato | Significato |
|---|---|
| `CURRENT` | Il file contiene la chiave del token corrente |
| `WAITING` | Token, rete, servizio di identità o directory non disponibili, oppure token o risposta illeggibili. Il file precedente resta |
| `REFUSED` | La chiave ricevuta non verifica il token o non è ammessa (RSA da 2048 a 16384 bit, algoritmi `RS256`, `RS384`, `RS512`). Il file precedente resta |

Montare nel contenitore la **directory** del file, non il singolo file: la sostituzione atomica crea un file nuovo, che un mount del singolo file non vedrebbe. Il file contiene una sola chiave: durante una rotazione i token firmati con l'altra chiave sono rifiutati finché non vengono rinnovati.

Nulla avvia oggi questo programma. Il rinnovo installato per il token di policy di Semantic è una capsula firmata con un elenco chiuso di sorgenti, quindi il collegamento richiede una nuova installazione approvata.

## Verifiche

```bash
cd tests
python -B -m unittest test_module_release_resilience test_supervised_gate_semantic test_issuer_public_key test_platform_restart -v
python -B -m unittest discover -s ../tools/cert_autorenew -v
```

Le prove della shell richiedono un sistema POSIX, quelle della chiave il comando `openssl`.
