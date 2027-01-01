# Task 1387 — Ritiro della CA SeaweedFS

1 gennaio 2027, base locale `cfc7c31eb`. Il registro fornito contiene 700 righe e termina alle 05:59:24 UTC. Le osservazioni successive provengono dal resoconto dell'owner. Manca il motivo originale di `state/status.json` e la fase privata di `state/pending.json` al fallimento.

## Percorso e diagnosi

1. `tests/integration/prova_generale.py:509` avvia il timer. Il laboratorio sostituisce solo i tempi attraverso `prova_orologio_tls.py`. Dopo aver osservato entrambe le doppie fiducie, sposta di 92 giorni il confronto della scadenza di sovrapposizione. Restano reali le date X.509, le sonde e le attese per errore.
2. `tools/site_profile/access.py:990`, `tools/cert_autorenew/table.py:233,279-294` e `tools/site_profile/foundation.py:102` generano e selezionano le unità. `recovery.py:451` collega la lettura dello stato, `surfaces.py:58` censisce la pagina delle impostazioni. Il comando parte da `manager.py <tls.json> <sha256> controlla`. La riga esecutiva è `storage`, mostrata come `storage-ca`. Il suo `switch` è la pubblicazione delegata.
3. `adapters.py:296` scrive il job e avvia `systemctl start ouf-certificati-storage.service`. L'unità esegue `/usr/bin/python3 -I -B …/tools/storage/generation.py renew <storageRoot>`. A riga 626 il programma sceglie la directory di stato e passa `--config <storageRoot>/site.json` a `main.py`. La credenziale `timing` porta tentativo, durata, anticipo, ritardi, parametri CA e impronta del sito. Nella prova automatica `force` e `renewCA` sono falsi. Si riprende la transazione esistente.
4. Sotto il lock del gestore, `authority.py:193-209` e `trust.py:110-152` aggiornano la fiducia del sito prima della delega. I PKCS12 di Onboarding e UDP sono condivisi. Cambiano le ancore del sito, il file e, alla ricarica, la generazione della JVM. `stores.py:100` riconcilia soltanto le impronte di competenza. Il deposito verifica la foglia e la CA SeaweedFS correnti, JSSE e GET S3 da entrambi i client e la stabilità dei processi prima e dopo le prove. Ingestion e lettori non sono votanti del deposito.

**Certezza alta sui difetti del prodotto.** Il vecchio gestore perdeva il motivo al fallimento di systemd. Il deposito poteva ritirare mentre la CA principale attendeva una ricarica e lasciare uno o entrambi i client a fiducia singola dopo un errore. Con il codice precedente, il solo `ca.iam.PROCESS` simulato consentiva perfino al deposito di concludere. Non basta per attribuirgli il guasto.

**Innesco storico indeterminato.** Un processo che cambia tra due letture riproduce `MissingAck`, un campione di processo scomparso produce `FileNotFoundError`. Anche `Reload` o un errore di ispezione con nome del ruolo minuscolo sfuggivano al filtro. I vecchi `TLS_LISTENER`, `CLIENT_TLS` e `STORE_DRIFT` sarebbero stati visibili. Al prossimo giro il codice distingue fase, ruolo e controllo, ad esempio `STORAGE_VERIFY_SINGLE_UDP_PROCESS`, `STORAGE_PROVE_ONBOARDING_CLIENT_JSSE` o `STORAGE_PROVE_ONBOARDING_CLIENT_S3_GET`. Serve il codice del tentativo interessato per discriminare le cause.

## Recupero e tempi

- `manager.py:302` rinvia il ritiro durante la pubblicazione o la verifica della fiducia del sito. Rimane possibile rinnovare la foglia. `deposit.py:158,379` conserva in memoria i PKCS12 verificati immediatamente prima del ritiro. Se la scrittura o la conferma falliscono, ripristina le due ancore, ricarica e verifica i client e richiede un nuovo quorum. Conserva la nuova foglia e il divieto di tornare al vecchio firmatario. Dopo un'interruzione riparte dai file attuali. Se anche il recupero fallisce, l'intenzione resta nel giornale e il timer riprova. Durante un arresto o un guasto persistente di disco o JVM non si può attestare la disponibilità.
- `main.py:171`, `common.py:28`, `adapters.py:313` e `flow.py:12` trasportano un codice chiuso. Il gestore controlla tentativo e ora di esecuzione anche se riusa lo stesso identificativo. Nessuna riga di comando o stderr passa nel motivo.
- `manager.py:83` fa partire il primo ritardo di 900 s dal fallimento del servizio. Il vecchio conteggio dall'inizio del ciclo spiega come fossero possibili 844 s. Il minimo configurabile di 15 minuti è adatto al servizio in doppia fiducia. Il timer esegue al primo giro utile successivo. Il laboratorio controlla ogni 5 s e non conta un'attesa programmata come stallo. Il passo ha 2.700 s interni e 50 minuti in Actions. Con i tempi riportati entra il secondo tentativo. Un ulteriore ritardo di 30 minuti supera il tempo rimasto.

## Verifiche locali

Python 3.12.14, `PYTHONUTF8=1 python -B -m unittest discover -s <directory> -p test_<nome>.py`, un modulo per invocazione. 813 prove in 31 moduli, 799 superate e 14 saltate. Le prove usano X.509 temporanei e simulano systemd, Docker e le osservazioni delle applicazioni. La suite S3 esistente usa un server temporaneo sul loopback 127.0.0.1. Nessun servizio esterno o Docker.

| Directory | Moduli senza prefisso test_ | Totale | Saltate |
|---|---|---:|---:|
| tools/cert_autorenew | deposit, autorenew, rotation, s3get | 56 | 1 |
| tests | tls_rehearsal, authority, certificate_model, certificate_programs, certificate_quorum, certificate_renewal, certificati, tls_initial, r3_renewal, site_expiry, site_access, install_settings, prove_in_ci | 199 | 3 |
| tests/integration | prova_generale, prova_percorso, prova_sentinelle, orologio, postgres_generation | 271 | 6 |
| tests | a5_consegna, a5_human, a5_ingresso, a5_machine, a5_services, collaudo_mcp_tls, copie_1098, live_egress, privileged_executor_install | 287 | 4 |

Le regressioni sono in `tools/cert_autorenew/test_deposit.py:52` e `tests/test_tls_rehearsal.py:73,176`. Da confermare nella prova generale la sequenza reale di ricariche, le verifiche di rete e il ritiro concluso con `caPhase finished`.
