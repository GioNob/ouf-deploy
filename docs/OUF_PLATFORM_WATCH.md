# Sorvegliante della piattaforma

Un servizio caduto riparte senza una persona (D-155). Il sorvegliante estende il [riavvio governato](OUF_PLATFORM_RESTART.md): stesso profilo, stessi livelli, stesse ricevute. Nasce spento.

## Scelta

| Soluzione | Esito |
| --- | --- |
| Politica di riavvio di Docker | **Non funziona con il cancello.** Docker considera `docker kill --signal=USR1` un arresto voluto e da quel momento non riavvia più il container, nemmeno con `always` (provato su Docker 29.5). Dopo un riavvio di Docker il container torna, ma resta fermo al cancello. Inoltre il rilascio pretende la politica `no`, e cambiarla altera l'impronta del container. |
| Un'unità systemd per container | Avvia al boot e riprova. Serve però lo stesso codice per cancello e rilasci, ripetuto per ogni unità. |
| Processo sempre attivo | Equivale al timer, ma va a sua volta sorvegliato. |
| **Timer systemd e un passaggio breve** | **Scelta.** Ogni passaggio confronta la realtà con il profilo. Se viene ucciso, il successivo riparte da ciò che vede. Boot, crash, memoria esaurita e riavvio di Docker sono lo stesso caso. |

L'unità di boot esistente fa un solo tentativo e si ferma al primo ostacolo. Con il sorvegliante acceso non serve, ma può restare: i due condividono il lock.

## Che cosa protegge il cancello

Il rilascio crea il nuovo container fermo al cancello. L'applicazione parte con `USR1`, dopo l'eventuale approvazione della migrazione. Il cancello impedisce quindi di **avviare una versione non approvata o di migrare il database prima dell'approvazione**. A rilascio concluso non protegge altro: un crash riporta al cancello una versione già approvata e già migrata.

Il sorvegliante apre il cancello solo se il giornale dell'esecutore prova tutte queste condizioni:

1. nessuna transazione aperta per il modulo, secondo la tabella che segue;
2. ricevuta finale valida. Per un rilascio riuscito è legata a piano e approvazioni, con la firma se è configurata;
3. il container è **esattamente** quello nominato dalla ricevuta. Docker non cambia mai immagine e comando di un container, quindi il suo identificativo basta;
4. l'esecutore non sta lavorando: il suo lock resta condiviso dall'ultima verifica al segnale.

Se una condizione manca, il container non si tocca. Un container mai avviato appartiene sempre al rilascio.

### Come può finire una transazione

L'esecutore scrive `stop-intent.json` prima di fermare il predecessore e `return-intent.json` prima di un ritorno richiesto. Toglie il lock del modulo solo dopo la ricevuta. La funzione `outcome` di `watch.py` applica questa tabella alla directory di ogni transazione.

| Lock del modulo | File e ricevuta | In servizio | Esito |
| --- | --- | --- | --- |
| presente | qualsiasi: in corso, in attesa di approvazione, interrotta, ritorno fallito | non si sa | **APERTA** |
| assente | `receipt.json` READY, puntatore `.ready` aggiornato, firma se configurata. Vale anche se un ritorno è stato rifiutato prima di `return-intent.json` | successore | **CONCLUSA** |
| assente | `receipt.json` READY, ma puntatore o firma mancanti | successore, non provato | **APERTA** |
| assente | `receipt.json` HELD con `rollback: ROLLED_BACK`, predecessore `UP` (ritorno automatico o ripresa) | predecessore | **CONCLUSA** |
| assente | `return-intent.json` e `return-receipt.json` ROLLED_BACK, predecessore `UP` | predecessore | **CONCLUSA** |
| assente | `receipt.json` HELD senza `rollback`, e nessun file oltre a piano e rilevazioni iniziali: fallita prima dell'arresto | predecessore, mai toccato | **SENZA EFFETTO** |
| assente | directory vuota: fallita prima di scrivere il piano | predecessore, mai toccato | **SENZA EFFETTO** |
| assente | `receipt.json` HELD senza `rollback`, ma con `stop-intent.json` | non provato | **APERTA** |
| assente | prima installazione (`module-install`) READY, oppure solo il suo piano | container installato | **SENZA EFFETTO**: non è una prova di rilascio |
| assente | prima installazione incompleta, isolata o ritirata | non provato | **APERTA** |
| assente | ogni altra combinazione | non provato | **APERTA** |

Una transazione SENZA EFFETTO si ignora. Se il modulo non ne ha altre, nessun rilascio prova la versione in servizio: il sorvegliante avvisa e non la avvia.

**Una transazione APERTA vecchia non blocca per sempre.** Ogni rilascio parte dal container in servizio. Se l'ultimo esito pubblicato ha messo in servizio X, una transazione successiva può partire solo da X. Quella aperta che è partita da un altro container è quindi più vecchia, e si ignora. Continua a bloccare se:

- il lock è presente, oppure nessun rilascio è mai stato pubblicato;
- è partita da X o ha creato X. Succede quando un ritorno riporta in servizio lo stesso container: il giornale non dice quale delle due è venuta prima;
- è quella indicata dal puntatore, oppure non si sa di quale modulo sia o quale container abbia creato.

Il successivo rilascio READY crea un container nuovo e quindi la supera.

## Comportamento

Il timer lancia un passaggio un minuto dopo il boot e poi 30 secondi dopo la fine del precedente.

| Situazione | Azione |
| --- | --- |
| Container fermo | Avvio e, se previsto, apertura del cancello. Attesa di 10 secondi, per non intralciare un `docker restart` altrui. |
| Container acceso ma al cancello | Apertura dopo 60 secondi, per lasciare spazio a chi lo ha riavviato. |
| Più servizi fermi | Ordine dei livelli. Ogni livello ha il tempo di rispondere prima del successivo. |
| Dipendenza assente | Gli altri servizi vengono comunque riprovati. Quando la dipendenza torna, ripartono senza aspettare il loro turno. |
| Servizio che cade di continuo | Tentativi dopo 30, 60, 120, 240, 480 e poi ogni 900 secondi, senza mai smettere. Le attese si azzerano dopo 15 minuti di funzionamento. |
| Rilascio in corso o in attesa di approvazione | Nessuna azione su quel modulo. Gli altri restano sorvegliati. Durante un'esecuzione, nessuna azione. |
| Manutenzione | Nessuna azione, nemmeno una domanda a Docker. |
| Due sorveglianti | Il secondo termina con `BUSY`. |

**Avvisi.** Journal dell'unità `ouf-platform-watch`: caduta, avvio, ritorno. Dopo 5 minuti di episodio si scrive un solo incidente `PLATFORM_SERVICE_NOT_RECOVERED` nella directory degli incidenti. Per un rilascio aperto il limite è un'ora.

**Manutenzione.** Va dichiarata con una durata, al massimo 24 ore, e scade da sola. Vale anche attraverso un riavvio. Uno stop governato conta come manutenzione fino allo start governato, al riavvio dell'host o a 24 ore. Un semplice `docker stop` non è una dichiarazione: il servizio riparte.

## Che cosa non copre

- **Provider R3**: lease, indirizzi e budget hanno un proprio ciclo di vita. I suoi container restano esclusi con `governedElsewhere`.
- Servizio acceso che non risponde: il passaggio guarda processo e cancello, non la salute.
- Docker che non parte: il sorvegliante avvisa, l'avvio resta a systemd.
- Container mancante o con cancello senza ricevuta di rilascio (`gate` statico): avvisa soltanto.
- Rilascio interrotto a metà, con il lock presente: lo riprende l'esecutore. Fino ad allora il modulo è scoperto.

## Installare

Comandi da root, da una copia verificata del repository. `digest` calcola ovunque l'impronta del programma: va confrontata con quella del commit revisionato. Il profilo è quello del riavvio governato.

```bash
I="$PY -I -B tools/platform_restart/watch_install.py"
$I digest
A="--dest $DEST --profile $PROFILE --profile-sha256 $PROFILE_SHA"
A="$A --unit-dir /etc/systemd/system --checksum /usr/bin/sha256sum"
$I plan $A
$I apply $A --plan-sha256 "$PLAN_SHA"
```

L'installazione lascia il timer spento. Prima di accenderlo, `check` dice in sola lettura quali servizi sarebbero recuperabili e perché gli altri no. Si accende quando ogni servizio previsto ha `recoverable: true`.

```bash
R=$RECEIPTS
W="$PY -I -B $DEST/watch.pyz"
P="--profile $DEST/profile.json --profile-sha256 $PROFILE_SHA --receipts $R"
$W check $P
$I enable --dest "$DEST"
$W maintenance-on $P --minutes 60
$W maintenance-off $P
```

**Ritorno:** `$I disable --dest "$DEST"` ferma il timer, attende la fine del passaggio in corso e spegne. `remove` toglie anche i file. I container restano come sono. Un aggiornamento di Python, Docker o OpenSSL non lo spegne: i programmi di sistema sono verificati per custodia di root, non per impronta. Per cambiare profilo o versione: `remove` e nuova installazione.

Prima di interventi manuali su Docker o sui container, dichiarare la manutenzione. Il comando termina quando nessun passaggio è più in corso.

## Prove

```bash
python -m unittest discover -s tests -p 'test_platform_watch.py' -v
OUF_PLATFORM_WATCH_NATIVE=disposable-host python3 -B tests/test_platform_watch_native.py
```

La seconda riavvia il Docker della macchina in cui gira. Usarla solo su una macchina usa e getta. Rifiuta un Docker che contiene già container.
