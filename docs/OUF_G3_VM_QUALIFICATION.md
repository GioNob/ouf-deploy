# Banco VM per R-058

Il passo 4 di D-096 misura l'effetto di un guard di boot sul vero daemon Docker. Ogni caso riceve un runner GitHub ospitato, una VM Debian 13 e un overlay dedicato. Pre e post condividono disco e chiave host SSH. Il confronto riguarda i due boot dello stesso caso. D-097 rinvia reboot e kernel del VPS fino alla qualifica della generazione completa.

| Caso | Stato durevole | Evento richiesto dall'host | Evidenza attesa nel secondo boot |
|---|---|---|---|
| `r058/a` | `quiescent`, ID del primo boot | Reboot pulito con systemd | Guard riuscito, Docker attivo |
| `r058/b` | `active`, ID del primo boot | Reset QEMU | Guard fallito, Docker mai avviato, job con risultato `dependency` |
| `r058/c` | `active`, ID del primo boot | Reset QEMU | Il modello riconosce il residuo, scrive `blocked` con ID corrente e Docker parte |

Il guard è una fixture shell. Il drop-in di `docker.service` carica `Requires=` e `After=`. Il pre avvia guard e daemon da quiescente, prepara lo stato del caso, crea una tabella nft di prova, salva la ricevuta e sincronizza il disco. Il post attende la fine della transazione systemd e legge il journal del boot corrente. La scomparsa della tabella volatile attesta l'uso del kernel guest. I valori numerici degli handle possono ripetersi fra boot.

## Avvio, provenienza e durata

Avviare **G3 VM qualification** manualmente oppure con una PR che modifica i percorsi del banco. La matrice esegue i casi su runner indipendenti. Un caso fallito lascia proseguire gli altri.

Il job scarica l'immagine Debian 13 generic di una **cartella datata** del [canale ufficiale Debian trixie](https://cloud.debian.org/images/cloud/trixie/), fissata in `tests/vm/fetch-image.sh` insieme al suo SHA-512 (oggi `20261130-2678`). Il kernel generic offre i moduli necessari a Docker e nft. Debian pubblica per le immagini cloud solo `SHA512SUMS` via HTTPS, senza firma OpenPGP (verificato nel primo giro CI): per questo il banco non usa `latest` né `gpgv`, ma confronta l'immagine scaricata, solo via HTTPS anche sui redirect, con lo SHA-512 revisionato nel repository, prima di creare l'overlay. Digest diverso interrompe la preparazione. Per aggiornare l'immagine si sceglie una nuova cartella datata e si copia nello script lo SHA-512 del file dal suo `SHA512SUMS`, con una PR revisionata (decisione D-114).

APT verifica firme degli indici e hash dei pacchetti sia sul runner sia nel guest. Le Actions sono fissate a commit completi. Il runner calcola il manifesto SHA-256 degli script e il guest lo verifica dopo la copia. Cloud-init configura l'utente temporaneo `vmtest` con la chiave pubblica generata nel job. SSH usa una porta loopback e conserva la chiave host tra le fasi. La chiave privata, il seed e il disco restano sul runner effimero.

L'entry point è `bash tests/vm/run-scenario.sh r058/b`. Il workflow prepara due directory temporanee vuote, `VM_WORK` per i file della VM e `VM_RESULTS` per l'artefatto, e invoca prima `bash tests/vm/fetch-image.sh`. Il guest riceve 2 vCPU e 2 GiB.

**Primo giro CI.** Stima per caso di 5–12 minuti con KVM e 12–25 con TCG, da verificare sul runner assegnato. Il job accede a KVM quando il device è disponibile. Ogni attesa SSH usa un termine monotono di 150 secondi con KVM o 330 con TCG, condiviso dai tentativi di connessione. Il budget è di 6 minuti per la preparazione, 20 per lo scenario e 29 per l'intero job. I tre casi possono procedere contemporaneamente. La matrice mantiene anche il caso pulito su TCG.

## Ricevute e controlli PET del banco

`pre.json` e `post.json` riportano caso, fase, boot ID, versioni di kernel, systemd, daemon Docker, nft e Python, osservazioni e controlli booleani. `ssh-boots.json` contiene le letture indipendenti dell'host. `vm.json` registra commit, run, istante UTC, immagine, QEMU, acceleratore e durata della VM. `result.json` e la tabella del job riportano gli esiti. Un errore di preparazione o timeout conserva le prove già disponibili. Una fase mancante fa fallire il caso.

| ID | Linea | Verifica |
|---|---|---|
| A3-VM-ENV | A3 | Debian trixie con systemd PID 1 |
| A3-VM-NFT | A3 | Tabella kernel presente nel pre e assente nel post |
| A3-VM-UNITS | A3 | Dipendenze caricate dal manager systemd |
| A3-VM-STATE | A3 | Stato durevole e boot ID dello scrittore |
| A3-VM-GUARD | A3 | Stato e risultato del guard |
| A3-VM-DOCKER | A3 | Stato daemon e timestamp di avvio di ExecMain |
| A3-VM-JOB | A3 | Risultato del job Docker nel journal di PID 1 |
| A4-VM-BOOT | A4, banco CI | Due UUID kernel canonici distinti per caso |
| A4-VM-SSH | A4, banco CI | Corrispondenza fra ricevute e letture SSH |

Per D-082 registrare nella matrice ID, caso, fase, data UTC, commit, link al run e artefatto. I risultati portabili riguardano parsing, esito e scadenze. I controlli A3/A4 del banco richiedono le ricevute CI. La prova operativa A4 segue il runbook del reboot presidiato.

## Aggancio per il task successivo

Dopo i passi 2 e 3 aggiungere una suite sotto `tests/vm/` con `scenario.json` (mappa caso → `clean` o `reset` e controlli richiesti per fase), `pre.sh` e `post.sh`. Aggiungere i casi alla matrice. Gli script ricevono il nome del caso, lavorano nella directory della suite copiata nel guest e scrivono il JSON di fase con il formato documentato sopra.

Preparare la closure di test nella suite. Nel pre verificare i digest contro il riferimento della generazione, installare dispatcher e runner v3 sigillati, guard e drop-in reali (incluso `ExecStartPre`) e il supervisore finto. Predisporre testa, owner, journal, coorte e politica esclusivamente di test. Salvare i binding e lo stato pre necessari al confronto. Il banco riusa la stessa copia dopo il reboot.

| Caso futuro del parere 63h, risposta 4 | Verifica da portare nel guest |
|---|---|
| Stop governato | Stato quiescente, ricostruzione della coppia nft vuota, R3 chiuso |
| Reboot pulito da `ACTIVE` | Chiusura del supervisore e lettura del journal durevole al boot |
| Reset da `LEASE_READY` | Residuo del boot precedente, Docker disponibile e R3 bloccato |
| Doppia invocazione | Guard e precomando Docker convergono |
| Caduta fra nft e CAS | Interruzione al punto controllato e ripresa coerente |
| Replay | Diniego della ricevuta di altro boot e del residuo attivo con ID corrente |
| Lock occupato | Diniego con conservazione dell'evidenza |
| Testa revocata | Rifiuto della riapertura e conservazione della lineage |

Coprire anche coppia parziale e sostituzione identica con handle nuovi nello stesso boot, rilevata prima del rinnovo. Nel positivo osservare readiness di un servizio ordinario, entrambi i CID R3 chiusi anche allo start diretto, poi riconciliazione e start governato sulla stessa testa con rinnovo del lease.
