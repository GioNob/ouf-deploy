# Dopo lo stacco di corrente · Task 1388

Analisi offline del 1 gennaio 2027 su `cfc7c31eb`. Rispetto a `f6a9e3250`, usato nella prova
segnalata, il confronto Git locale non rileva differenze iniziali nel controller, nel pacchetto
di riavvio, nell'unità, nel generatore D-213 o in `macchina_guest.py`.
Il codice 20 di `tests/integration/macchina_guest.py:532` copre sia lo stato globale diverso da
`running` sia qualsiasi unità fallita. Precede inventario e ricevuta (21), HTTPS (22),
PostgreSQL (23) e gli esiti delle singole sonde. Non identifica l'unità responsabile.

## Dove può fermarsi

L'ordine in `tools/platform_restart/profile.py:256` è PostgreSQL, storage, etcd, IAM,
Onboarding, Semantic, **UDP e Ingestion insieme**, Gateway, Control, lettori, MCP, M8, Public, Caddy
per i ruoli presenti. Il controller verifica due volte il piano prima degli effetti.
Nel livello comune avvia UDP, osserva PID 1, aspetta il gestore e invia USR1 prima di passare a Ingestion.
Verifica la prontezza HTTP dei due dopo gli avvii. Vedere UDP acceso non prova che sia pronto.

Riprodotto con il controller reale e un motore simulato il caso della risposta persa dopo USR1.
Il vecchio codice salvava `held`, usciva con 2 e systemd escludeva quel codice dai riavvii.
Il timer del guardiano trovava il nuovo boot privo di conferma e si limitava ad attendere.
Anche un piano cambiato o una transazione aperta potevano chiudere il ciclo.
Un diniego iniziale globale da solo non spiega il prefisso già acceso.

Nella configurazione D-213 i ritardi interni di 2, 10 e 30 s limitano il singolo ciclo.
Un errore al boot ora rilascia i lock e rinvia a systemd. Avvio e guardiano usano
`Restart=on-failure`, da 5 a 60 s in quattro passi sul banco Debian 13, senza tetto ai tentativi.
Il guardiano campiona ogni 5 s e ritenta il singolo guasto con una pausa da 2 a 60 s.
Il figlio Java che esce con errore ha già una pausa crescente nel PID 1, da 1 a 60 s di default
(`tools/module_release/supervised_gate.py:25`). Se termina anche PID 1, vale la prova
dell'evento Docker `die` senza `stop` o `destroy`, anche per codice diverso da zero senza OOM.
Un'uscita pulita, uno stop esplicito o una cronologia insufficiente non autorizzano quel recupero.

## Scritture possibili nei primi 120 s

La tabella copre i file del percorso di controllo. Dati interni dei motori, WAL, volumi,
log Docker e stato del daemon restano di competenza dei rispettivi processi. Nessun test di
perdita fisica dei dati è stato eseguito. Dove si usa la sostituzione atomica si sincronizza
il temporaneo prima di pubblicarlo, poi la directory. Prima dell'ultima sincronizzazione
può mancare la nuova voce o restare la precedente. Un temporaneo isolato non vale come prova.

| File o gruppo | Interruzione e ripresa |
|---|---|
| `receipts/boot-<uuid>.marker`, `boot-<uuid senza trattini>.json` | Un nuovo boot ha un nuovo ID. Nello stesso boot il profilo e il sorgente devono coincidere. Si ripianifica da `running` o `deferred`. Se il successo è già pubblicato si completa solo la sorveglianza. Un marcatore o successo corrente illeggibile resta un errore visibile. Prima di leggere il profilo non si consuma il boot. |
| `boot-plan-*`, ricevute di tentativo e `incidents/incident-*` | Prima il nome finale poteva indicare un file vuoto o parziale. Ora si crea il nome esclusivo mediante link dopo fsync. Un taglio fra link e rimozione lascia due nomi per gli stessi byte. Questi file storici non sono il consenso del boot. |
| `gate-<cid>.state`, `restart-<piano>.json` | Intento prima di start, PID e generazione prima del segnale. La prova di un vecchio avvio viene sostituita all'avvio autorizzato del contenitore spento. Su processo vivo serve corrispondenza esatta. Un'applicazione già partita passa alle sonde. Non si reinvia USR1 su una prova incerta, troncata o estranea. |
| `guardian.json` | Scrittura atomica. Vuoto o troncato non impedisce un nuovo avvio. Il timer può ricostruirlo con coppia completa di questo boot e nessun arresto. Le date del boot precedente non impongono attese. |
| Lock della directory, A2, `stop-*.request/pending/running/cancelled`, `stopped`, pausa copia | Il kernel rilascia flock. Le richieste non pubblicate non contano. Si annullano solo pending/running senza titolare. Lo stop confermato resta intenzionale. La pausa in /run scade con il boot. |
| Distinte D-213, profilo, checksum, unità, journal A2, `gateway-head`, `module-*.ready` | Le distinte installate sono lette al boot. La sola pubblicazione riparabile dal controller è il puntatore di un rilascio terminale dimostrato sotto lock esclusivo. Un journal troncato o PENDING viene ricontrollato, senza inventare esiti né cancellare claim. La diagnosi tollera un journal A5 troncato. |
| Token, chiave pubblica gestita, `renewals/*.json` e `*.lock` | Timer da 10 s. Scritture separate, controllo di profilo e identità, pubblicazione atomica del token. Il lock è sull'inode dedicato. Stato troncato riletto come mancante, richiesta interrotta `REQUESTING` con attesa di 30 s, nuova emissione e verifica. Dopo reboot l'attesa è limitata alla durata salvata. Vedi `renewal_state.py:121` e `renewal.py:94`. |
| TLS, `giornale.json`, `orologio.json`, cache impostazioni, `*.job`, `scadenze.json`, certificati, chiavi e copie di rotazione | Timer da 1 min o recupero di scadenza. Lock A2 e TLS, pubblicazione atomica per file, ripresa per fase con nuove conferme. Il giornale di rotazione illeggibile non viene azzerato. Un errore può lasciare l'unità failed fino al prossimo ciclo di 15 min. Vedi `cert_autorenew/manager.py:102`, `adapters.py:27` e `flow.py:65`. |
| OntoPiA, `release.json`, pin e `current.properties` | Timer a 2 min o scadenza già maturata. Se c'è SWITCH o RETURN, il boot verifica la selezione con PostgreSQL e riprende dalla prova salvata prima di Semantic. Non è un passo tra UDP e Ingestion. |
| Manutenzione MCP, attese MCP e OIDC | Il wrapper non scrive distinte di avvio. Prende i lock, verifica il CID e la release, delega il lotto al worker. Attesa 20 s, uscita 75 ammessa, timeout unità 45 s, nuovo ciclo dopo 30 s. Le attese appartengono ai moduli. Il piano controlla le directory montate. |
| `salute.json`, lock salute, `gateway-operations.sqlite`, posizioni Control | Salute usa lo stesso salvataggio atomico e conserva la coda. Non azzera una coda corrotta. Il collector e Control gestiscono SQLite e posizioni indipendentemente dal consenso USR1. Ripristino applicativo dei relativi dati non verificato qui. |

## Prossima misura sulla macchina

Conservare la diagnosi dello stesso boot sul primo errore e dopo il tentativo seguente.
Confrontare `unita` per servizio e timer, `ActiveState`, `SubState`, `Result`, `ExecMainStatus`
e `NRestarts`. Quest'ultimo conta i riavvii automatici systemd, non i risvegli del timer.
Il guest legge solo il boot corrente del journal per gli ultimi codici e filtra nuovamente sul destinatario.

* `riavvio` con `role=udp reason=GATE_HELD gateReason=SIGNAL_UNCONFIRMED` confermerebbe il punto di arresto simulato. `guardiano` con `BOOT_UNCONFIRMED` spiegherebbe l'attesa.
* `riavvio` con `RELEASE_TRANSACTION_OPEN` e `residual=restarting`, `gateway-head` o `executor-lock` distingue le attese. `Result=start-limit-hit` indica invece il limite di systemd.
* `uscite.ingestion.FinishedAt` anteriore allo stacco è compatibile con un modulo mai ripartito. Un'ora successiva e `ExitCode` diverso da zero orientano verso una nuova uscita. Il solo 137 non prova OOM. Cercare una vera eccezione o la conferma OOM del runtime.
* Verificare che dopo il recupero le sonde passino e che un modulo già ammesso non riceva un altro USR1. Un vincolo di identità violato o un consenso rimasto incerto possono persistere anche con i tentativi automatici.

## Prove offline

23 suite in `tests` con 560 successi e 12 esclusioni. Sei suite in `tests/integration` con
313 successi e due esclusioni. Conteggio delle esecuzioni principali, senza sommare le suite
annidate. Motore e systemd simulati, file temporanei reali. Nella fixture di ripresa MCP
su Windows il campione dell'orologio Linux è sintetico. Nessuna nuova prova della VM.
