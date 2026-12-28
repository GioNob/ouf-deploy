# Spegnere e riaccendere OUF · D-228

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

## Spegnimento e accensione

```bash
sudo -n /opt/ouf-power/scripts/ouf-spegni --macchina
```

Senza `--macchina` verifica zero attivi e mette in sicurezza R3 se trova `QUIESCING` o `BLOCKED`. Con l'opzione attende anche sync, mette in sicurezza R3 anche con journal già chiuso e chiede poweroff a systemd sotto il lucchetto comune solo dopo la verifica finale. Verificare dal pannello lo stato spento. Dopo l'intervento accendere dal pannello, autenticarsi con `sudo -v` ed eseguire

```bash
sudo -n /opt/ouf-power/scripts/ouf-accendi
```

Entrambi accettano `--prova`. Il codice 0 indica riuscita, 1 blocco o unità mancanti, 2 sintassi errata, 130 interruzione. Dopo un'interruzione si può riprendere o invertire il comando. Anche dopo una caduta della macchina, `ouf-accendi` usa l'ultima fotografia completa e verifica i processi già accesi. Se un cancello resta in attesa senza prova dell'avvio o dopo un segnale incerto, riavvia quel modulo e invia USR1 solo al nuovo processo verificato.

Lo stato privato in `/var/lib/ouf-power` lega la fotografia JSON e la lista leggibile al ciclo. Gli argomenti restano in memoria, il file conserva eseguibile e impronta. Non eliminare stato, claim o ricevute. Un'uscita diversa da zero o per OOM viene registrata come «chiuso di forza» e consente di proseguire dopo la verifica di PID zero. Un container ancora acceso impedisce lo spegnimento della macchina.

Il controllo del runner richiede cgroup v2. Un lavoro in corso blocca il comando prima delle modifiche. Lo spegnimento ferma il runner libero e usa il comando governato di R3 prima degli altri container. Se R3 rifiuta, il comando mostra il codice e tenta di ripristinare il runner. Una richiesta già consumata non viene ripetuta. Se lo stop si interrompe prima della richiesta, l'accensione lascia invariata la coppia R3 originale ancora accesa.

Alla fine dell'avvio il comando ripristina i runner prima attivi e confronta stato e abilitazione delle unità fotografate. Attende i timer fino al limite di `runSeconds`. L'esito «piattaforma accesa, mancano» elenca le unità prima attive che mancano, sono inattive o hanno cambiato abilitazione. I container rimangono accesi. Si può rilanciare `ouf-accendi` per ripetere la verifica.

Le attese predefinite sono 120 s per inventario, 30 s per comando Docker oltre alla grazia di 180 s per stop, 240 s per le pubblicazioni in /run e 240 s per la prontezza di ogni servizio. Fino a tre tentativi sulle letture transitorie. R3 ha 120 s per piano e 480 s per apply. Lo stato del guard viene letto prima del socket. In caso di diniego conservare lock, journal e protezioni.

Usare `--con-r3` solo per una richiesta esplicita con entrambi i ruoli fotografati e autorizzazione ancora valida. Dopo il boot g2 può essere BLOCKED e richiedere recupero governato. L'avvio ordinario lascia la discovery esterna ferma. L'unità `ops/vps/systemd/ouf-accendi.service`, se installata e abilitata, lancia `ouf-accendi --avvio` a ogni accensione della macchina. Se qualcosa manca ritenta dopo 5 minuti, al massimo 12 volte al giorno. Non riaccende dopo un `ouf-spegni` chiesto nello stesso avvio.

Alla fine dell'accensione ordinaria, se trova R3 in `QUIESCING` o `BLOCKED`, il comando controlla il sorvegliante e segnala in una riga l'eventuale intervento. L'unità disabilitata di proposito è esclusa dai «mancano» dopo la verifica della ricevuta per la stessa generazione e lo stesso runtime. L'accensione ordinaria non la riabilita.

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
