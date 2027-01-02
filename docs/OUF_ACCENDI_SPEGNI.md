# Spegnere e riaccendere OUF · D-228

> **Superato per le nuove installazioni.** Il pacchetto `ouf-power` e le sue opzioni riguardano il vecchio avviatore. Per il sito attuale usare [i comandi giornalieri](INSTALLARE_OUF.md#esercizio) e verificare [quale avviatore è installato](#quale-avviatore-è-installato).

Per il VPS Linux con Python 3.13, Docker locale e guard g2. Usare una console presidiata. Sospendere rilasci e altri comandi Docker per tutta la finestra. Verificare l'accesso al pannello del fornitore e la disponibilità della copia dei dati.

## Preparazione una tantum

Copiare solo `ouf-power.tar.gz`. Confrontare il suo SHA-256 con quello della consegna. Estrarre come root in una destinazione nuova. `sudo -v` è l'unico passo di autenticazione, da ripetere nella nuova sessione dopo il boot.

```bash
sha256sum ouf-power.tar.gz
sudo -v
sudo -n test ! -e /opt/ouf-power && sudo -n tar -xzf ouf-power.tar.gz -C /opt
sudo -n /opt/ouf-power/scripts/ouf-spegni --prova --macchina
```

Leggere il piano senza effetti. Per questa finestra attendersi 17 attivi, due CID R3, testa OPERATE 46, cinque cancelli, nessuna copia storica. Verificare sul server il binding A2 di `stop-46` rispetto alla consegna di `r3-operate.sh` (commit e digest in `r3-pins.json`), la generazione g2 del guard, il wrapper e i percorsi R3. I pin di Python, Docker e nft sono controllati dal comando. Controllare timer dei token, eventuali autostart concorrenti, spazio e sonde prima dello stop. In particolare verificare la GET OIDC di Keycloak su loopback, le porte TCP e l'esistenza di pg_isready nel database.

`ops/vps/ouf-power.json` ordina i ruoli per espressioni regolari sul nome completo con prefisso opzionale. Per un altro sito vedere `ouf-power.example.json`. Adattare prima della fotografia, conservare configurazione e archivio per il ritorno. Il runtime ammesso identifica R3 e il piano nativo ne conferma i CID. Un ruolo sconosciuto o ambiguo blocca tutto.

## Prima di riavviare con R3 fermo

Se il sorvegliante ripete `quiesce()` dopo un boot g2, il journal può restare in `QUIESCING`. In quello stato la guardia nega il prossimo avvio di Docker. Con Docker ancora disponibile e i due ruoli R3 fermi, usare la consegna aggiornata anche senza una fotografia.

```bash
sudo -n /opt/ouf-power/scripts/ouf-r3-metti-al-sicuro --prova
sudo -n /opt/ouf-power/scripts/ouf-r3-metti-al-sicuro
```

La prova legge soltanto. Prima di riavviare attendere **«Un riavvio troverà Docker pronto a partire»** dal secondo comando. La conferma riguarda la guardia g2. Se Docker è già fermo, il comando si arresta prima di accedere al socket.

Il comando verifica consegna, ricevuta e legami g2, entrambi i CID del runtime installato, entrambe le autorizzazioni negate, elenchi nft vuoti e impronta stabile. Ferma e disabilita il sorvegliante, poi ripete i controlli sotto il lucchetto comune. Solo da `QUIESCING` pubblica `BLOCKED` con la CAS del dispatcher. Lascia intatti `BLOCKED` e `QUIESCED`. Rilegge il journal e verifica anche che l'unità sia inattiva e disabilitata.

In `/var/lib/ouf-power` (0700) conserva la copia originale `r3-prima-<sha256>.json` prima della modifica e la ricevuta `r3-boot.json` (file 0600). Dopo un'interruzione rilanciare lo stesso comando. Con `verified=false`, errore o lucchetto occupato non riavviare. Non ripristinare la copia a mano.

**Solo nella procedura governata di ripartenza di R3**, dopo la riconciliazione della lease, usare il comando di ritorno riportato anche in `restore` nella ricevuta.

```bash
sudo systemctl enable --now ouf-semantic-lease-supervisor-v2.service
```

## Quale avviatore è installato

Con A5, verificare con `systemctl show ouf-accendi.service -p FragmentPath` che sia in uso
`ouf-platform-start.service`. Gli script generati da `tools/site_profile/recovery.py` accettano
solo l'esecuzione senza argomenti o `--prova` per accendi e spegni. `ouf-stato` non accetta opzioni.
`--fotografa` termina con codice 2. Il profilo viene sigillato da `finish` dopo l'apertura.
Dopo un rilascio ordinario il [lettore di avvio](../tools/platform_restart/identity.py) ricostruisce i CID dalle ricevute firmate a partire dalla prima installazione. Verificare che la storia sia completa. Conservare il profilo sigillato.

## Aggiornare la fotografia a piattaforma accesa con il solo avviatore storico ouf-power

Dopo l'installazione e dopo ogni rilascio o ritorno concluso, eseguire da root

```bash
/opt/ouf-power/scripts/ouf-spegni --fotografa
```

Il comando verifica inventario, unità, journal A2, cancelli già aperti, sonde e processi. Non ferma né avvia servizi. Pubblica prima i nuovi file privati e per ultimo il puntatore. Con `--prova` esegue solo i controlli. La conferma è `OK fotografia aggiornata, nessun servizio arrestato`. Se compare `FERMO`, risolvere la causa indicata prima di riprovare. Non cancellare la fotografia precedente.

### Come riconoscere un rilascio in corso

Per MCP, Onboarding, UDP e Ingestion la fotografia, lo spegnimento, l'accensione e la risoluzione dell'identità in installazione seguono la stessa regola. Anche `--prova` controlla i rilasci. Semantic conserva il suo journal A2 separato.

1. Se l'esecutore è occupato o resta il lock del modulo, attendere o far verificare l'operazione ad A2. Lo spegnimento mantiene l'esclusione fino al termine e controlla i moduli prima di pubblicare la fotografia o fermare servizi.
2. Il CID in servizio, oppure quello della fotografia verificata a modulo spento, deve coincidere con il successore del puntatore READY. Dopo un ritorno concluso conta il CID ripristinato, provato dall'intento, dalla ricevuta `ROLLED_BACK` e dall'esito della run di ritorno. È possibile il ritorno anche prima della pubblicazione di READY.
3. Su un contenitore già acceso deve essere in esecuzione l'applicazione. Un cancello in attesa può appartenere a una migrazione. Power può riprendere un proprio avvio interrotto solo se riconosce la generazione registrata nello stesso boot.
4. Dal puntatore verificato si risale lungo i collegamenti `oldCid` → `successorCid`. Una READY successiva provata supera i tentativi sulla generazione precedente. Gli orari e i numeri delle run non stabiliscono l'ordine. Un'approvazione mai usata non avvia il rilascio. Un `HELD` ancora sulla base corrente può seguire uno stop o una creazione, anche se riporta un ripristino automatico. Resta bloccante, come un `GATED` in attesa di migrazione, un ritorno incompleto o un tentativo che non si riesce a collocare nella catena.

Prima del primo rilascio Power può usare l'identità verificata del contenitore e la propria fotografia. L'installazione con identità dinamica richiede comunque una ricevuta valida per ricostruire il comando di avvio.

Con `RELEASE_TRANSACTION_OPEN` leggere modulo, prefisso del piano o run e azione indicata. Un lock globale può impedire di identificare il piano. Per esempio, `RELEASE_TRANSACTION_OPEN - modulo udp, piano abcdef012345, GATED, completare la migrazione o il ritorno con A2`. Con `RELEASE_JOURNAL_UNVERIFIED` verificare profilo, ricevute, firme e custodia dei file di `/opt/ouf-a2`. Conservare lock e journal.

All'accensione un CID diverso, un rilascio aperto o un servizio mancante lascia fermi il ramo interessato e i dipendenti ancora da avviare. Il comando non invia USR1 al modulo bloccato. Verificare il rilascio, ripristinare il servizio con il suo gestore e aggiornare la fotografia a piattaforma sana.

## Spegnimento e accensione

```bash
sudo -n /opt/ouf-power/scripts/ouf-spegni --macchina
```

Entrambe le modalità mettono in sicurezza R3 anche con journal `QUIESCED` e verificano zero attivi. Con `--macchina` il comando attende anche sync e chiede poweroff a systemd sotto il lucchetto comune solo dopo la verifica finale. Verificare dal pannello lo stato spento. Dopo l'intervento accendere dal pannello, autenticarsi con `sudo -v` ed eseguire

```bash
sudo -n /opt/ouf-power/scripts/ouf-accendi
```

Entrambi accettano `--prova`. Il codice 0 indica riuscita, 1 blocco o unità mancanti, 2 sintassi errata, 130 interruzione. Dopo un'interruzione si può riprendere o invertire il comando. Anche dopo una caduta della macchina, `ouf-accendi` usa l'ultima fotografia completa e verifica i processi già accesi. Se un cancello resta in attesa dopo un segnale incerto di Power sulla propria generazione, il comando può riavviare quel modulo e inviare USR1 solo al nuovo processo verificato. Senza prova dell'avvio lascia il cancello al gestore del rilascio.

Lo stato privato in `/var/lib/ouf-power` lega la fotografia JSON e la lista leggibile al ciclo. Gli argomenti restano in memoria, il file conserva eseguibile e impronta. Non eliminare stato, claim o ricevute. Un'uscita diversa da zero o per OOM viene registrata come «chiuso di forza» e consente di proseguire dopo la verifica di PID zero. Un container ancora acceso impedisce lo spegnimento della macchina.

Il controllo del runner richiede cgroup v2. Un lavoro in corso blocca il comando prima delle modifiche. Lo spegnimento ferma il runner libero e usa il comando governato di R3 prima degli altri container. Se R3 rifiuta, il comando mostra il codice e tenta di ripristinare il runner. Una richiesta già consumata non viene ripetuta. Se lo stop si interrompe prima della richiesta, l'accensione lascia invariata la coppia R3 originale ancora accesa.

Alla fine dell'avvio il comando ripristina i runner prima attivi e confronta stato e abilitazione delle unità fotografate. Attende i timer fino al limite di `runSeconds`. L'esito «piattaforma accesa, mancano» elenca le unità prima attive che mancano, sono inattive o hanno cambiato abilitazione. I container rimangono accesi. Si può rilanciare `ouf-accendi` per ripetere la verifica.

Le attese predefinite sono 120 s per inventario, 30 s per comando Docker oltre alla grazia di 180 s per stop, 240 s per le pubblicazioni in /run e 240 s per la prontezza di ogni servizio. Fino a tre tentativi sulle letture transitorie. R3 ha 120 s per piano e 480 s per apply. Lo stato del guard viene letto prima del socket. In caso di diniego conservare lock, journal e protezioni.

Usare `--con-r3` solo per una richiesta esplicita con entrambi i ruoli fotografati e autorizzazione ancora valida. Se manca corrente con R3 attivo o durante la chiusura del lease, la guardia g2 può negare l'avvio di Docker prima che OUF possa ripartire. Con R3 tenuto spento e messo al sicuro questo caso non si presenta. L'avvio ordinario lascia la discovery esterna ferma.

L'unità `ops/vps/systemd/ouf-accendi.service`, se installata e abilitata, lancia `ouf-accendi --avvio` a ogni accensione della macchina. Se qualcosa manca, compresa la fotografia, ritenta con intervalli crescenti da 5 minuti a un'ora senza limite giornaliero. Verificare che systemd riconosca `RestartSteps` e `RestartMaxDelaySec`. Lo spegnimento generale nello stesso avvio interrompe i tentativi. Un runner già visto attivo e ora inattivo o un processo già osservato nello stesso avvio e uscito con 0 o 143 senza OOM restano fermi. Per riaccenderli usare `ouf-accendi` manualmente.

All'inizio e alla fine dell'accensione ordinaria con R3 fermo il comando controlla il sorvegliante. L'unità disabilitata di proposito è esclusa dai «mancano» dopo la verifica della ricevuta per la stessa generazione e lo stesso runtime. L'accensione ordinaria non la riabilita. Dopo le attese sulle unità ripete sonde e controllo dei processi.

## Prove e confezionamento locali

```bash
python -B -m unittest discover -s tests -p 'test_accendi_spegni*.py'
python -B scripts/build-ouf-power.py /tmp/ouf-power.tar.gz
bash tests/integration/accendi_spegni_docker.sh /usr/bin/docker /usr/bin/python3.13
```

L'ultima prova si esegue dal checkout come root in un container Linux privilegiato con `--pid=host`, socket locale in `/run/docker.sock` e immagine già presente (`python:3.13-slim` o terzo argomento). Crea una rete interna, tre container e una cartella temporanea nel /run del nodo tramite /proc/1/root. Non usa R3 o systemd. La confezione usa gli oggetti Git locali fissati dal runbook.

## Imparato dal primo uso reale (28 dicembre 2026)

Spegnimento in 75 secondi, accensione in 593. Ogni inciampo ha la sua prova automatica.

| Che cosa è successo | Correzione |
|---|---|
| Dopo il riavvio la guardia di R3 restava in `QUIESCING` e l'accensione si fermava subito | Stato ammesso per la piattaforma ordinaria, con autorizzazioni negate ed elenchi vuoti |
| Il rifiuto della guardia non diceva il motivo | Il messaggio riporta lo stato o il codice |
| I produttori di token raggiungono Keycloak passando da Caddy, che partiva dopo: due attese da 240 secondi | Gateway e Caddy prima di chi usa i token, dipendenze dichiarate |
| Un servizio assente dall'installazione (per esempio Keycloak dell'ente) avrebbe bloccato chi lo aspetta | Chi manca dalla fotografia è considerato esterno |
| Una configurazione aggiornata rifiutava la fotografia precedente | L'ordine si ricalcola sulla stessa fotografia |
| L'uscita 143 era chiamata chiusura forzata | È la risposta normale a SIGTERM |
