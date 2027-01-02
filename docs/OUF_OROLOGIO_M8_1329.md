# Task 1329 · Orologio di M8 e banco QEMU

31 dicembre 2026 · Verifica locale su Windows · HEAD di partenza `114d9394`

## Margine e ripresa

La soglia di M8 resta 1.000 ms. Con due risposte perse tra due risposte valide trascorrono al massimo tre intervalli ordinari. La crescita di `maxerror` è quindi di 500 µs/s × 3 × 512 s = 768.000 µs. Restano 232.000 µs rispetto al limite, partendo da zero. Con un massimo di 1.024 s la sola crescita arriverebbe a 1.536.000 µs.

La salute espone anche il margine istantaneo, calcolato sottraendo dal limite la misura di `adjtimex`. Per la misura di 277.500 µs fornita nel task restano 722.500 µs. Un errore iniziale, ritardi aggiuntivi o un'interruzione prolungata possono consumare la riserva. Con `STA_UNSYNC` la misura non è utilizzabile. Il controllo resta in attesa, con la stessa soglia e lo stesso `holdoverMs` del Gateway.

## File modificati

| File | Comportamento |
| --- | --- |
| `tools/analysis_mandate_deploy/clock.py` | Riunisce la politica, la lettura Linux LP64 senza regolazione, il controllo dell'intervallo effettivo via `PollIntervalMaxUSec`, il confronto del file OUF e il campione dell'host. |
| `tools/analysis_mandate_deploy/profile.py` | Usa il limite condiviso nel profilo v3. |
| `scripts/a5/destinazione.py` | Mostra la modifica condizionale anche in `--piano-postgres`. |
| `scripts/a5/machine.py` | Mantiene il controllo iniziale con `timedatectl` per tutti. Durante `pacchetti` installa il file OUF solo per timesyncd attivo e controlla proprietà e contenuto. Riprende se il taglio ha preceduto il riavvio. Con altri servizi esclude il pacchetto timesyncd dalla transazione e verifica il kernel. Il ripristino a freddo percorre lo stesso `Host.execute("pacchetti")` da `sito_freddo.prepare_machine`. |
| `scripts/a5/services.py` | Verifica il kernel all'ingresso di `apertura`, prima di riprendere MCP. |
| `scripts/a5/endpoints.py` | Verifica il kernel all'avvio di M8 e a ogni tentativo su `live` e `ready`. |
| `scripts/a5/diagnostics.py` | Conserva il motivo pubblico e la classificazione di attesa anche fra processi. |
| `tools/cert_autorenew/runtime.py` | Controlla il kernel quando una sonda TLS di M8 è in attesa. |
| `tools/cert_autorenew/flow.py` | Trasporta il motivo transitorio `CLOCK` e lo rende leggibile. |
| `tools/collaudo/main.py` | Registra un controllo autonomo per l'orologio. |
| `tools/collaudo/checks.py` | Distingue attesa, difformità e conformità. Il banco generale senza installazione A5 verifica solo il kernel. La VM completa verifica anche la configurazione. |
| `tools/site_health/site.py` | Aggiunge la riga Orologio M8 al riepilogo. Con una fonte diversa da timesyncd indica che l'intervallo non è verificato. |
| `tests/integration/macchina_motori.py` | Solo per QEMU sintetico crea il comando privato, il servizio cloud-init abilitato al boot e l'inoltro TCP a ogni avvio con `restrict=on`. Rimuove l'ora dalla riga SSH. |
| `tests/integration/macchina_guest.py` | Conserva le prove di identità e supporto. Elimina la regolazione diretta e il campione in `/run`. Serve SNTP solo su `127.0.0.2:123`. |
| `tests/integration/prova_macchina.py` | Mantiene il motivo e consente la ripresa della verifica dopo il codice 75. |
| `tests/integration/test_orologio.py` | Verifica formula, soglia, stato del kernel, proprietà del demone, configurazione, interruzione, attese e protocollo del banco. |
| `tests/integration/test_macchina_completa.py` | Esige lo stesso controllo iniziale per VM e server. Verifica l'identità senza campioni o correzioni manuali. |
| `tests/test_a5_consegna.py` | Verifica la voce nel piano in sola lettura. |
| `tests/test_a5_salute_copie.py` | Isola la sonda nei casi con calendario sintetico delle copie. |
| `tests/test_a5_services.py` | Isola l'orologio nelle prove di ordinamento e delle risposte HTTP. |
| `tests/test_collaudo.py` | Isola la lettura del sistema nella distinta fittizia. |
| `tests/test_site_health_sources.py` | Controlla la presenza della riga nel riepilogo con una misura simulata. |
| `.github/workflows/prova-macchina-completa.yml` | Esegue la nuova suite fra i contratti offline. |
| `docs/INSTALLARE_OUF.md` | Spiega il piano e il rientro dopo l'attesa. |
| `docs/STATE.md`, `docs/OUF_M2_CHECKPOINT_LOG.md`, `releases/storage-functional-status-20261107.json` | Registrano il perimetro delle prove e le verifiche ancora aperte. |

## Fonte del banco

Per ogni richiesta SNTP valida il servizio apre una nuova connessione a `10.0.2.100:9123`. QEMU esegue Python sull'host, senza aprire un listener esterno. Il processo scrive otto byte con i nanosecondi Unix solo se il kernel dell'host supera il controllo. L'ora della VM serve a rilevare un salto durante la misura. Il campo origine SNTP riporta il cookie del client, mentre ricezione e trasmissione usano l'ora dell'host meno e più metà del tempo di andata e ritorno.

La singola richiesta è indipendente dalla precedente. Un pacchetto non valido, un errore, una risposta assente o incompleta, un tempo di andata e ritorno oltre 500 ms o una discontinuità locale oltre 100 ms durante lo scambio producono silenzio. Alla richiesta successiva il servizio misura di nuovo. Il banco usa intervalli da 16 a 32 s per recuperare dopo la sospensione. Solo timesyncd disciplina il kernel.

## Prove in locale

Primo giro prima del codice applicativo, 31 prove, due fallimenti, undici errori e un salto. Mancavano la voce del piano, l'inoltro QEMU, il lettore del kernel e il protocollo SNTP. La vecchia sessione esigeva ancora il parametro con l'ora. Ulteriori casi hanno mostrato la perdita del motivo TLS e del motivo alla scadenza del banco, oltre all'ingresso nei passi MCP con l'ora fuori soglia.

In PowerShell ho usato Python 3.12.14 del runtime Codex. Il separatore di `PYTHONPATH` è quello di Windows. Le prime esecuzioni usavano le quattro directory del progetto. Per le suite che richiedono PyYAML e jsonschema ho aggiunto la directory delle dipendenze già presenti in locale.

```powershell
$env:PYTHONUTF8=1
$env:PYTHONPATH="tests/integration;tests;tools;."
python -B -m unittest test_orologio test_macchina_completa.Lab.test_lab_session_checks_identity_without_a_clock_sample test_a5_consegna test_prove_in_ci
$env:PYTHONPATH+=";..\_corsie\venv-gateway\Lib\site-packages"
python -B -m unittest test_orologio
python -B -m unittest discover -s tests/integration -p test_orologio.py
python -B -m unittest test_a5_salute_copie test_orologio test_prove_in_ci
$env:OUF_GATEWAY_SOURCE=(Resolve-Path ../wt-1254).Path
python -B -m unittest -v test_orologio test_a5_machine test_a5_services test_a5_consegna test_macchina_completa test_prova_macchina test_aggiornamenti_macchina test_collaudo test_collaudo_prova test_collaudo_accessi test_site_health test_site_health_sources test_prove_in_ci test_analysis_mandate_deploy.ProfileTests test_certificati test_ripristina_a5 test_a5_salute_copie
python -B -m unittest test_repository_hygiene test_configuration_register
git diff --check
```

Le 17 prove dedicate sono passate. La prima estensione alle copie ha evidenziato 11 fallimenti nei casi di calendario sintetico. La nuova sonda leggeva il sistema reale del PC. Isolata anche questa dipendenza, sono passate le 61 prove mirate su orologio, copie e copertura CI.

Il giro finale con il Gateway in sola lettura ha eseguito 328 prove, 327 superate e una saltata per assenza dei permessi POSIX su Windows. Le cinque prove di igiene del repository e del registro sono passate separatamente. Totale delle due selezioni disgiunte, 332 superate e una saltata. Le ripetizioni mirate sono escluse dal totale.

Ho letto con Python l'immagine QCOW2 locale `debian-13-generic-amd64-20261130-2678.qcow2`. SHA-512 coerente con `tests/vm/fetch-image.sh`, pacchetto `systemd-timesyncd` presente con stato `install ok installed`. Ho eseguito il programma guest generato con socket simulati, verificando indirizzi, cookie e risposta di 48 byte. La struttura LP64 ha dimensione 208 byte, con `maxerror` a 24 e `status` a 40.

## Prove dal vivo ancora aperte

- Su Debian 13 controllare il valore applicato, il massimo di `maxerror` e la disponibilità M8 per tre intervalli con due perdite consecutive. Ripetere l'installazione e provare il ripristino a freddo. Con chrony verificare che file, servizio e pacchetti dell'ora restino invariati.
- Su GitHub Actions e sul banco WSL creare una VM sintetica con il nuovo seed. Verificare sincronizzazione, apertura, riavvio ordinato, taglio e sospensione del PC. Verificare il silenzio della fonte quando il kernel che ospita QEMU perde la sincronizzazione e il recupero al suo ritorno.
- Una VM già creata con il vecchio cloud-init non acquisisce automaticamente la nuova unità. Nessuna modifica al banco WSL, al Gateway o al server. Nessun uso di rete o Docker durante queste verifiche locali.
