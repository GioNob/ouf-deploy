# Banco VM per R-058 e kernel g3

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

**Primo giro CI.** Stima per caso di 5–12 minuti con KVM e 12–25 con TCG, da verificare sul runner assegnato. Il job accede a KVM quando il device è disponibile. Ogni attesa SSH usa un termine monotono di 150 secondi con KVM o 330 con TCG, condiviso dai tentativi di connessione. Il budget è di 6 minuti per la preparazione, 20 per lo scenario e 29 per l'intero job. I casi possono procedere contemporaneamente. La matrice mantiene anche il caso pulito su TCG.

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

## Scenari del kernel g3

I sei casi abilitati eseguono il dispatcher sigillato, il runner v3, la riconciliazione plan/apply e il tick g3 del ramo. Il servizio guard e `ExecStartPre` di Docker chiamano lo stesso dispatcher. Il disco conserva la stessa selezione fra i boot. Le due chiamate systemd devono riuscire entrambe e la ricevuta del guard deve legare il nuovo boot alla copia esatta del journal precedente.

Il setup pubblica una generazione 3 già selezionata con `initialSeal` sul primo boot reale. Una fixture fornisce la testa e la successione per digest, gli adattatori di apertura e stop, le epoche di test e le risoluzioni DNS. La verifica della firma di produzione e il lifecycle R3 installato appartengono alla qualifica dell’integrazione 63l. L’immagine locale dei container nasce da BusyBox statico installato via APT. Docker crea due CID con restart policy `no` e rete `none`. Il runtime OCI dei due CID invoca il gate g3 di test prima di `runc create`. Il guard osserva i loro cgroup reali. Un terzo container con il runtime ordinario verifica la readiness via HTTP sulla propria loopback.

| Caso | Prima del reboot | Dopo il reboot, prima degli effetti di ripresa | Asserzione specifica |
|---|---|---|---|
| `g3/governed-stop` | Avvio, lease popolato, stop governato dalla fixture. `QUIESCING/false/false` precede stop e svuotamento. `QUIESCED/false/false` lega sigillo e set vuoti. | Reboot pulito. Archivio del journal quiescente, coppia ricostruita vuota e gate chiuso. | Stessi CID, stessa testa e sigillo per il boot nuovo dopo riconciliazione. Start e tick riescono. |
| `g3/active-reboot` | Supervisore della fixture `ACTIVE`, entrambi i CID in esecuzione e journal `LEASE_READY`. | Reboot pulito. `ExecStop` del supervisore chiude il lease prima dello stop di Docker. L’archivio deve coincidere con il journal finale della ricevuta di shutdown. | Docker e container ordinario disponibili. Riconciliazione, start e tick sulla stessa testa. |
| `g3/lease-ready-reset` | Entrambi i CID in esecuzione, membri a scadenza nelle due famiglie e `LEASE_READY/true/false`. | Reset QMP. L’archivio è il journal attivo originale. Nessuno shutdown ha chiuso il lease. Docker parte con `BLOCKED/false/false` e set vuoti. | I due start diretti sono negati. Riconciliazione, start e tick sulla stessa testa. |
| `g3/double-invocation` | Generazione g3 quiescente. | Reboot pulito. systemd esegue il guard unit e il precomando Docker. Entrambi attestano l’esito chiuso. | Una rilettura tramite lo stesso dispatcher preserva journal, claim, ricevuta e handle. Poi riconciliazione, start e tick. |
| `g3/revoked-head` | Testa di test OPERATE e selezione g3 quiescente. | Reboot pulito. Si prepara il plan di riconciliazione e si pubblica una testa di test STOP con `supersedes` uguale al digest OPERATE. | L’apply del plan e il gate rifiutano la riapertura. La selezione, i journal, le tabelle e le ricevute rimangono verificabili. |
| `g3/same-boot-replacement` | Generazione g3 quiescente. | Reboot pulito, ricostruzione e riconciliazione. Si apre il lease e un tick popola la coppia. | Nello stesso secondo boot si ricrea la coppia con la stessa politica e handle nuovi. Il tick rifiuta con `G3_SEAL_DRIFT` prima del batch di rinnovo, conserva sigillo e ammissione e registra `BLOCKED`. |

Per ogni caso il runner salva `ssh-state.json` con tre letture su connessioni SSH distinte. `pre` precede il reboot, `boot` precede ogni azione post e `post` segue l’azione post. Il lettore interroga kernel, systemd, Docker e file durevoli senza leggere i JSON delle fasi. `A3-VM-SSH-STATE` confronta tutte e tre le letture con le ricevute e le vincola ai due UUID osservati via SSH. Memorizza indirizzi ammessi e handle nft. Il tick applica anche i limiti di scadenza ai valori correnti.

| ID g3 | Verifica |
|---|---|
| A3-VM-G3-BASELINE | Prima selezione quiescente, set vuoti e due invocazioni systemd |
| A3-VM-G3-PRECONDITION | Stato pre richiesto dal caso |
| A3-VM-G3-RESIDUE | Archivio esatto, claim di ricostruzione, coppia vuota, journal chiuso e selezione coerente |
| A3-VM-G3-DOCKER | Guard e precomando riusciti, daemon e container ordinario disponibili |
| A3-VM-G3-CLOSED | Stessi CID fermi, start diretto e gate governato negati mentre il journal è BLOCKED |
| A3-VM-G3-CASE | Esito specifico del caso, compresa la riconciliazione quando ammessa |
| A3-VM-SSH-STATE | Tre osservazioni indipendenti e confronto con le ricevute |

### Aggancio al 63l per il taglio nft → CAS

`g3/nft-before-pointer-cas` ha fasi e modalità QMP dichiarate. La chiave `pending` in `scenario.json` blocca l’avvio manuale e il caso è escluso anche dalla matrice. `migration-63l.sh` è il punto di innesto. Al merge del 63l aggiungere a `sources.txt` i file esatti della migrazione e collegare le fasi al percorso plan/apply reale.

1. Nel pre partire da g2 quiescente con N corrente. Applicare il plan approvato. Con N+1 durevole e autenticata con `supersedes = hash(N)`, fermare il processo dopo l’ultimo readback qualificante della coppia nft candidata e la verifica dei binding durevoli, immediatamente prima del CAS che sostituisce i byte del puntatore g2. Usare il punto di interruzione del writer 63l sotto i lock della migrazione. Far terminare la fase dopo avere letto e conservato i digest di puntatore g2, ricevuta g3, claim e testa N+1 e il diniego di start/rinnovo. Il runner esegue il reset QMP a quel punto.
2. Sul secondo boot osservare g2 selezionata, guard g2 ed esito Docker, stato chiuso e rifiuto della combinazione testa g3 con kernel g2. Riprendere lo stesso claim e digest attraverso il 63l. Rileggere N+1, riqualificare i binding del boot e completare lo stesso CAS senza emettere un’altra testa. Verificare anche la combinazione kernel g3 con testa g2, poi completare upgrade e finalize. Dopo N+1 il ritorno segue D-080 con N+2.
3. Estendere il lettore SSH alla selezione e alle due coppie, confrontare archivi, journal e ricevute delle due generazioni. Togliere `pending` e aggiungere la riga in matrice quando pre e post chiamano il writer reale.

## Test locali senza guest

```sh
python3 -I -B -m unittest discover -s tests -p 'test_g3_vm_harness.py'
```

La suite controlla il protocollo, il manifesto delle sorgenti, la matrice e il confronto con le letture SSH. I risultati con Docker, systemd e nft reali si registrano dopo il giro ospitato.
