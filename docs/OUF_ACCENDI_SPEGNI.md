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

## Due comandi

```bash
sudo -n /opt/ouf-power/scripts/ouf-spegni --macchina
```

Senza `--macchina` si ferma dopo aver verificato zero attivi. Con l'opzione attende anche sync e chiede poweroff a systemd. Verificare dal pannello lo stato spento. Dopo l'intervento accendere dal pannello, autenticarsi con `sudo -v` ed eseguire

```bash
sudo -n /opt/ouf-power/scripts/ouf-accendi
```

Entrambi accettano `--prova`. Il codice 0 indica riuscita, 1 blocco, 2 sintassi errata, 130 interruzione. Rilanciare lo stesso comando dopo un'interruzione. Lo stato privato in `/var/lib/ouf-power` lega la fotografia JSON e la lista leggibile al ciclo. Gli argomenti restano in memoria, il file conserva eseguibile e impronta. Non eliminare stato, claim o ricevute. Una richiesta R3 consumata senza ricevuta valida, un PID senza prova di avvio o un segnale incerto richiedono riconciliazione se la verifica non si completa.

Le attese predefinite sono 120 s per inventario, 30 s per comando Docker oltre alla grazia di 180 s per stop, 240 s per le pubblicazioni in /run e 240 s per la prontezza di ogni servizio. Fino a tre tentativi sulle letture transitorie. R3 ha 120 s per piano e 480 s per apply. Lo stato del guard viene letto prima del socket. In caso di diniego conservare lock, journal e protezioni.

Usare `--con-r3` solo per una richiesta esplicita con entrambi i ruoli fotografati e autorizzazione ancora valida. Dopo il boot g2 può essere BLOCKED e richiedere recupero governato. L'avvio ordinario lascia la discovery esterna ferma. L'unità facoltativa `ops/vps/systemd/ouf-accendi.service` resta fuori dalle directory systemd e disabilitata.

## Prove e confezionamento locali

```bash
python -B -m unittest discover -s tests -p test_accendi_spegni.py
python -B scripts/build-ouf-power.py /tmp/ouf-power.tar.gz
sudo -n bash tests/integration/accendi_spegni_docker.sh python:3.13-alpine
```

L'ultima prova richiede Linux, Docker già attivo e l'immagine locale indicata. Usa solo due CID temporanei senza rete, senza R3 e senza spegnimento host. La confezione usa gli oggetti Git locali fissati dal runbook.
