# Ripartenza automatica e memoria dei servizi

## Prima installazione D-213

La distinta con accesso abilita il guardiano per Onboarding, Semantic, UDP, Ingestion e MCP. I profili di rilascio preesistenti conservano la semantica di `resilience`. Per Semantic la proiezione firmata R3 comprende cancello, opzioni Java, limiti e comando. Ricalcolare il digest del target prima della firma. La coppia provider e southbound resta al proprio [avviatore R3](OUF_SEMANTIC_PROVIDER_R3_AUTOSTART.md), che può verificare `platformReceipts=/var/lib/ouf-platform/receipts`. Il controller rifiuta lo spegnimento se la coppia è ancora attiva.

Il passo finale della [finestra](OUF_FINESTRA_TECNICA.md) usa Python 3.13 sul nodo Linux, nella copia root della revisione installata. `BATCH` indica la directory assoluta della distinta ACKED. Eseguire dopo l'apertura verificata, con le versioni precedenti già ferme e il vecchio PostgreSQL recintato.

```bash
sudo python3.13 -I -B scripts/install-ouf-a2.py finish "$BATCH/a2.json"
sudo ouf-stato
```

`finish` verifica il piano approvato, le ricevute e i CID, prepara l'archivio e l'unità disabilitata, poi esegue `ouf-accendi`. Solo una ricevuta di avvio riuscito per quegli stessi byte permette di abilitare `ouf-platform-start.service` e `ouf-guardian.timer`. Se il passo si interrompe, riprenderlo con gli stessi input. Un CID diverso, un ritorno o una sostituzione aperta richiedono la riconciliazione del rilascio. Il profilo resta vincolato alla generazione installata.

Su A2 i comandi `ouf-accendi` e `ouf-spegni` in `/usr/local/sbin` e il boot leggono tutti `/opt/ouf-platform/profile.json`. Il piano parte da `d213.json`, dalla tabella TLS, dal profilo storage e dalle ricevute A2. `--prova` calcola solo il piano. I comandi A2 coprono la piattaforma. Le opzioni del percorso VPS per spegnere la macchina o avviare R3 restano separate. La fotografia dei container accesi sul VPS non alimenta il boot A2. L'installazione rifiuta di sovrascrivere comandi diversi.

| Programmi | Chi interviene |
|---|---|
| Cinque moduli con cancello | Il processo 1 riavvia il figlio ammesso. Se Docker segnala OOM dell'intero container, interviene il controller |
| PostgreSQL, SeaweedFS, IAM, APISIX privato e pubblico, M8 | Il timer richiama il controller per il solo CID terminato per errore |
| etcd e Caddy, se presenti | Stesso timer. Dichiararli in `recovery` solo nei siti che li usano |

Docker deve avere `RestartPolicy=no` sui servizi e sulle copie conservate. Il timer controlla ogni cinque secondi dopo la fine del controllo precedente. Per riaccendere esige un evento di uscita verificabile, assenza di stop, identità e ricevute ancora valide. Una cronologia Docker incompleta può lasciare il servizio fermo. Lo spegnimento ordinato sospende prima il controllo. Una nuova accensione lo riabilita. `ouf-stato` mostra stato, numero di ripartenze osservate e ora dell'ultima. Segnala tre ricadute in cinque minuti, un modulo ancora in pausa dopo 15 secondi e l'assenza di aggiornamenti da oltre un minuto. Il campionamento può accorpare più cadute brevi. Il contatore vale per il boot corrente, comprende anche i riavvii esterni osservati e non certifica la prontezza HTTP.

Nel sito i limiti dei moduli e di PostgreSQL sono in `memoryMiB`, quello di SeaweedFS in `access.storage.memoryBytes`. Il blocco facoltativo seguente mostra i valori predefiniti in MiB per le altre voci.

```json
"recovery": {"reserveMiB": 2048, "iam": 1536, "gateway": 384, "public": 384, "m8": 256}
```

Se presenti, aggiungere `etcd` e/o `caddy` nello stesso blocco, ciascuno con `name`, `network`, `port`, `memoryMiB`. Il provisioning esterno deve applicare i limiti dichiarati. Il preflight Linux e il boot confrontano la somma dei limiti e della riserva con la RAM fisica. Dimensionare la riserva anche per sistema, R3 e servizi fuori distinta. Verificare i consumi sotto carico.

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

## Aggiornamento di installazioni preesistenti

Installare in quest'ordine, dalla stessa revisione approvata, tutti i programmi che riconoscono il cancello. Una versione precedente rifiuta quello nuovo.

1. **Esecutore dei rilasci.** Una versione precedente ignora la sezione `resilience` senza avvisare: nel plan mancano le due righe su ripartenza e memoria. In quel caso non approvare.
2. **Riavvio governato** della piattaforma.
3. **Rinnovo automatico dei certificati** SeaweedFS, che riavvia Onboarding e UDP. **Finché non è reinstallato è vietato attivare la sezione su questi due moduli**: il rinnovo si fermerebbe con `CLIENT_GATE_ENTRYPOINT_UNPROVEN`, anche nel ritorno, e il certificato arriverebbe a scadenza. Il book non sostituisce da solo un codice già installato: seguire la [finestra governata](../tools/cert_autorenew/README.md#consegna-al-sito), con il timer sospeso, poi verificare che il timer sia attivo.

Per Semantic i cambi di interruttore della pipeline riconoscono il nuovo cancello con l'esecutore del punto 1. Il comando richiede `maxRamPercentage` uguale a 75. Il rilascio ordinario rifiuta i file `@opzioni`. Nella nuova generazione Semantic il percorso R3 verifica il mount in sola lettura e ammette solo le proprietà `-D` validate dal lettore esistente.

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
