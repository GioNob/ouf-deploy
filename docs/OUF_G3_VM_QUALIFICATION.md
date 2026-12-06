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

### Qualifica reboot sul motore del sito

Per A3/A4 conservare le ricevute di `g3/governed-stop`, `g3/active-reboot`,
`g3/window-reboot`, `g3/window-reboot-signed`, `g3/window-reboot-post-cas`,
`g3/same-boot-replacement` e `g3/adapter-switch-mountpoints` dal workflow G3
al commit approvato. Questi scenari usano Docker 29.8.1 e containerd di
sistema 2.3.5. Il banco installa i due archivi verificati e usa il `runc`
di Docker in `/usr/local/bin`. `g3/window-live-lifecycle` verifica le stesse
versioni nella sua base offline già preparata. Le prove V5 e Semantic T2
che toccano reboot, avvio governato, cancello USR1 o mountpoints/D-042 usano
il motore del sito sui rispettivi rami.

Gli altri scenari storici usano il banco standard con `docker.io` di Debian
e `overlay2`, inclusi gli switch adapter storici. La loro migrazione al motore
del sito è rinviata a un task dedicato.

Per ogni caso sul motore del sito esigere
`checks["A4-VM-SITE-ENGINE"] == true` in `result.json`. Il controllo lega
`site-engine.json` alle ricevute pre/post e ai boot letti via SSH, incluso
il caso in cui entrambe le fasi condividono il boot. Nei casi con osservatore, `ssh-state.json` registra anche lo stato
intermedio prima della ripresa. Conservare commit, tentativo del workflow,
artefatto per scenario ed esito del controllo di ciascuna fase. Un caso
saltato, un artefatto incompleto o un motore differente tengono A4 in `HELD`.

Nel run `47669064780`, `adapter-switch-return` ha restituito
`VM_D042_OVERLAY2_REQUIRED` e il log di `governed-stop` ha mostrato il socket
Docker assente durante l'installazione della fixture. La correzione locale
attende la notifica di Docker anche dopo il riavvio del servizio. La fixture
verifica l'API sullo stesso socket prima di importare e riporta lo stderr
se l'import fallisce. La conferma nel guest richiede un nuovo run.

Lo stop governato copre il percorso operativo della prima finestra. Il
reboot da ACTIVE copre la chiusura del supervisore durante lo shutdown.
I tre tagli della finestra verificano l'inibizione o la ripresa al confine
del claim e della testa firmata. La base e le risposte applicative del
banco hanno i limiti indicati sotto. Console, ripristino APISIX e lettura
MCP del sito fanno parte delle ricevute della finestra.

I nove casi di base eseguono il dispatcher sigillato. Il servizio guard e `ExecStartPre` di Docker chiamano lo stesso dispatcher e devono riuscire entrambi. Otto casi conservano la selezione g3 fra i boot. Il caso del CAS parte con g2 e cambia la selezione durante la ripresa nel secondo boot.

`g3/compose-site` verifica il composer 63q prima del normale percorso di
reboot g3. Usa una testa g2 firmata con una chiave effimera, una closure g2
completa, i due ingressi systemd e due CID Docker vivi su cgroup v2. Confronta
le foglie con `/proc`, verifica i due JSON e l'impronta mostrata all'operatore.
Prova i dinieghi per claim duplicato, closure incompleta, contesa dei lock,
drift di `ExecStartPre`, gerarchia cgroup nascosta e directory di generazione
protetta. Un proxy Unix conta le
richieste al vero Engine e `strace` verifica i percorsi scritti dal composer,
compresi i temporanei previsti dalla verifica delle firme. Le prove di
sostituzione controllano il binario e la directory già aperti. Si avvia con
`bash tests/vm/run-scenario.sh g3/compose-site`.
I test portabili del composer sono in
`tests/test_semantic_lease_kernel_g3_site_composer.py`.

Nei casi con g3 già selezionata, la fixture pubblica `initialSeal` sul primo boot e fornisce epoche di test e risoluzioni DNS. `g3/live-observer` usa una catena firmata. Gli altri casi usano testa e successione per digest. Il servizio R3 pubblica lo stato persistente. Il tick g3 apre il lease e il coordinatore R3 lo chiude. L’immagine locale dei container nasce da BusyBox statico installato via APT. Docker crea due CID con restart policy `no` e rete `none`. Il runtime OCI dei due CID invoca il gate prima di `runc create`. Il guard osserva i loro cgroup reali. Un terzo container con il runtime ordinario verifica la readiness via HTTP sulla propria loopback.

| Caso | Prima del reboot | Dopo il reboot, prima degli effetti di ripresa | Asserzione specifica |
|---|---|---|---|
| `g3/governed-stop` | La CLI C esegue plan con il lock comune occupato e apply sul lease attivo. `operate` invia i due stop. Il supervisore pubblica `QUIESCING/false/false` prima del batch nft e `QUIESCED/false/false` dopo la rilettura dei set vuoti. | Reboot pulito. Archivio del journal quiescente, coppia ricostruita vuota e supervisore `WAITING`. | Riconciliazione, start e tick sulla stessa testa e sugli stessi CID. La CLI C rifiuta indice e digest pre-reboot, poi esegue plan e apply con gli input del nuovo boot. |
| `g3/active-reboot` | Supervisore R3 `ACTIVE`, entrambi i CID in esecuzione e journal `LEASE_READY`. | Reboot pulito. SIGTERM al supervisore prima dello stop di Docker. Il runner archivia il journal finale della quiescenza e il supervisore riparte in `WAITING`. | Docker e container ordinario disponibili. Riconciliazione, start e tick sulla stessa testa. |
| `g3/lease-ready-reset` | Entrambi i CID in esecuzione, membri a scadenza nelle due famiglie e `LEASE_READY/true/false`. | Reset QMP. L’archivio è il journal attivo originale. Nessuno shutdown ha chiuso il lease. Docker parte con `BLOCKED/false/false` e set vuoti. | I due start diretti sono negati. Riconciliazione, start e tick sulla stessa testa. |
| `g3/double-invocation` | Generazione g3 quiescente. | Reboot pulito. systemd esegue il guard unit e il precomando Docker. Entrambi attestano l’esito chiuso. | Una rilettura tramite lo stesso dispatcher preserva journal, claim, ricevuta e handle. Poi riconciliazione, start e tick. |
| `g3/nft-before-pointer-cas` | g2 quiescente, N+1 firmata e autenticata, coppia candidata g3 vuota e ricevuta durevole. Il writer si interrompe all’ingresso del CAS. | Reset QMP. Il dispatcher ricostruisce solo g2, con journal `BLOCKED/false/false`. Docker parte e la coorte resta ferma. | Lo stesso plan e la stessa testa completano il CAS. Riconciliazione, binding R3 della fixture e finalize ritirano la coppia g2. |
| `g3/revoked-head` | Testa di test OPERATE e selezione g3 quiescente. | Reboot pulito e riconciliazione. Con journal `QUIESCED` si qualifica il contesto di invio, poi si pubblica la testa STOP successiva. | Il gate di `operate` rilegge STOP e restituisce `OPERATION_NOT_OPERATE` con zero POST. CID fermi, journal, tabelle e ricevute coincidono con l’osservazione prima della revoca. |
| `g3/live-observer` | Firma Ed25519 effimera, avvio dei due CID, riscontro delle foglie vive e stop governato. La fixture conserva le epoche terminali dei PID osservati. | Reboot pulito e supervisore `WAITING`. Verifica il diniego con il guard distinto occupato, poi lancia l'osservatore direttamente e da `g3_reconcile` con i lock ereditati. | Confronta il JSON con testa, owner, impronta e boot attesi, verifica gli effetti del plan e l'apply. Pubblica lo STOP firmato e verifica il diniego `OPERATION_NOT_OPERATE` con stdout vuoto e stato osservato invariato a parte la testa. |
| `g3/same-boot-replacement` | Generazione g3 quiescente. | Reboot pulito, ricostruzione e riconciliazione. Si apre il lease e un tick popola la coppia. | Nello stesso secondo boot si ricrea la coppia con la stessa politica e handle nuovi. Il tick rifiuta con `G3_SEAL_DRIFT` prima del batch di rinnovo, conserva sigillo e ammissione e registra `BLOCKED`. |
| `g3/compose-site` | Verifica del composer su una fixture g2 firmata, poi selezione g3 quiescente. | Reboot pulito con g3 selezionata, ricostruzione a set vuoti e supervisore `WAITING`. | Riconciliazione, start e tick sulla stessa testa. La ricevuta post verifica l'esito del composer registrato in pre. |

Nel caso `g3/live-observer`, `strace` segue il processo del `plan` e i figli. La ricevuta include i conteggi delle due GET `inspect` per CID, delle richieste di metadati Docker e delle aperture temporanee dei lettori già installati. Il controllo richiede snapshot uguali, nessun'altra richiesta all'Engine e nessuna scrittura di file fuori dalle operazioni temporanee attese, comprese quelle del verificatore di firma. La traccia grezza resta effimera nel guest.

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

Il caso `governed-stop` avvia l'entry point della CLI C come sottoprocesso.
Verifica claim e risultato su disco, selezione, journal e nft reali, e il
passaggio del figlio nel namespace di un CID della fixture. L'adattatore
fornisce l'inventario R3 del banco, il peer e le risposte applicative sintetiche.
TLS/JWT con i servizi effettivi restano nella finestra A4.
[Blocchi A4 g3](OUF_PLATFORM_REBOOT.md#a4-g3--sonda-c)

### Caduta fra nft e CAS del puntatore

`bash tests/vm/run-scenario.sh g3/nft-before-pointer-cas` usa le fasi in `migration-63l.sh` e il manifesto delle sorgenti del banco. Il runner usa lo stesso disco nei due boot e verifica che gli UUID kernel letti via SSH siano distinti.

Prima del caso, l'host prepara un clone locale superficiale del commit del runner e vincola copia e pin al manifesto di trasporto. Nel guest il wrapper 63o pubblica la consegna root per quel commit. La fase pre ripete la consegna, confronta file e digest con i blob Git, verifica i permessi e carica le CLI dal solo albero consegnato. Il digest del manifesto compare in `pre.json` sotto `details.sourceDelivery`.

1. Il writer 63l pianifica e prepara g3 da una g2 quiescente. Il banco verifica il rifiuto del CAS mentre N è corrente. Poi pubblica N+1 con una chiave Ed25519 effimera, rilegge la catena con l’autenticatore di produzione e verifica `supersedes = hash(N)`. Dopo il readback nft, la verifica della ricevuta durevole e la rilettura di N+1 sotto lock, l’adattatore interrompe `cas_pointer` prima della scrittura. Start e rinnovo sono inibiti. Il runner salva la ricevuta pre sull’host e invia il reset QMP. Le sincronizzazioni del writer garantiscono la persistenza dei file della migrazione. I file iniziali della fixture sono sincronizzati prima del plan.
2. Nel secondo boot il lettore SSH osserva il puntatore g2 invariato e la sola coppia g2 ricostruita vuota. Il banco verifica journal `BLOCKED/false/false`, due invocazioni riuscite del guard, readiness Docker e rifiuto di testa g3 con kernel g2. Il writer rilegge N+1, riqualifica le tabelle nel nuovo boot e pubblica il puntatore candidato con lo stesso digest previsto prima del reset. La catena, incluse entrambe le firme, è identica. Una seconda chiamata a switch conferma l’idempotenza.
3. Con g3 selezionata, il banco verifica il diniego di testa g2 con kernel g3 e l’archiviazione esatta del journal g3 del primo boot. Applica la riconciliazione, verifica il binding di upgrade con il controllo R3 e lo pubblica nella fixture. Il finalize del 63l rimuove la coppia g2 e rilascia l’inibizione. Il supervisore della fixture resta in attesa con gli stessi CID fermi.

Il caso usa nft, systemd, Docker, il dispatcher, i runner g2 e g3, i lock e il writer 63l reali. La chiave, l’anchor e i binding R3 appartengono alla VM. La pubblicazione del runtime della fixture esercita il controllo offerto dall’upgrade e la verifica richiesta da finalize. La composizione, l’emittente CLI e la sostituzione di unit e wrapper R3 restano coperti dalle prove 63l. Dopo N+1 il ritorno segue D-080 con N+2.

### Driver dalla consegna sigillata fino allo staging D-050

`g3/window-native-stage` usa il clone locale del pin già previsto dal banco.
Il wrapper 63o consegna il driver e i controller. Il driver ripete la consegna
del pin nella propria custodia e il banco confronta i digest dei due manifesti.
Eseguire il caso da un commit che include il manifesto aggiornato.

| Fase | Verifica |
|---|---|
| Pre | Il driver esegue preflight, consegna, composer nativo, approvazioni del sito e di nft, stop R3 e staging D-050. I listati contengono l'indirizzo di test nelle due famiglie, lo stop registra due richieste Docker e il profilo lega le foglie cgroup dei due CID. Dopo lo staging il fence e la coppia candidata sono presenti, mentre testa e puntatore conservano i digest iniziali. |
| Reset QMP e post | Il guard ricostruisce la sola g2 con set vuoti e journal `BLOCKED`. Il banco verifica la conservazione del fence e di `staged.json`, gli stessi CID fermi e Docker disponibile. Un nuovo piano di emissione avanti riceve `FORWARD_BOOT_CHANGED`. |

`g3/window-native-signed` riusa lo stesso avvio. Il driver prepara il piano
di emissione con la fixture di composizione v25 vincolata ai CID della VM e
un?autorit? Ed25519 effimera. Il banco arresta il driver con SIGKILL appena
l?issuer consegnato rende durevole il claim. L?issuer termina la pubblicazione.
Il driver recupera firma e risultato senza invocare di nuovo l?issuer. Un
secondo SIGKILL lascia la ricevuta durevole fuori dall?indice e il reset QMP
verifica la ripresa con il digest originale.

Dopo il reset, R2 usa staging inverso, issuer, CAS, upgrade e finalize
della consegna.

`g3/window-reboot-post-cas` invia il reset QMP dopo il CAS g3 e prima
dell'upgrade. Sul secondo boot verifica N+1, puntatore g3, wrapper N,
fence e CID fermi, con guard `BLOCKED/false/false`. Il retry avanti
restituisce `HELD` e lascia invariati host e custodia. Il piano R2 lega
il guard nuovo e percorre la stessa sequenza inversa.

Entrambi i casi terminano al finalize. Il banco verifica che N+2 sia
l'unica nuova testa, firmata, autenticata e corrente, che il puntatore e
il wrapper selezionino g2, che il fence sia rimosso e che gli stessi CID
siano fermi. La custodia deve essere priva di claim di start e il
`status` del driver deve restituire `READY` con `next=start`.

La run 46931281173 su `93767791` ha passato 34 casi su 36. Nei due R2
il driver è uscito da `apply start` con `HELD R3_READBACK_TIMEOUT`.
Una regressione offline separata esercita lo stesso `apply start` con
due POST all'Engine di fixture, entrambi accettati con HTTP 204, e senza
nuove epoche o lease. Verifica il motivo `R3_READBACK_TIMEOUT` entro il
budget driver di 100 s, i contatori delle due sole richieste e l'assenza
di una ricevuta di successo. Il readback ha un limite di 35 s. Le nuove
ricevute VM a due boot restano pendenti.

Il banco nativo 63s registra runc sotto il nome di R3 e usa un cohort
BusyBox con rete `none`. Lo stop chiude le epoche con un writer del banco
e la quiescenza iniziale è pubblicata da un supervisore di fixture.
Al ritorno R2 il supervisore di fixture avviato dall'unità aggiornata
pubblica il readback `WAITING/EPOCH_NOT_LIVE` per N+2, con epoche assenti
e zero rinnovi. L'upgrade verifica l'unità systemd e il file di stato con
lo stesso controllo usato sul VPS.
La qualifica dello start reale e dello smoke dopo N+2 combina il finalize
R2 con la prova VPS stop → R1, che esercita lo stesso `operate start`,
e il [ciclo di vita reale](#ciclo-di-vita-ammesso-e-ritorno-r1), che
verifica nuove epoche, lease attivo e smoke applicativo. La prova VPS
opera sulla testa N e il caso live resta da eseguire su una base ammessa.
Il generatore dell'unità apre già in scrittura lo stato del supervisore,
il parent del journal e il common lock sotto `ProtectSystem=full`.
Per la qualifica con lifecycle reale occorrono anche il wrapper ammesso
come runtime Docker, bundle OCI e rootfs conformi ai sigilli, broker e
driver operativi, reti e peer previsti dal profilo v25. Il banco usa invece
fixture anche per il ripristino volatile e il peer Semantic allo start.
La sola modifica dei mount systemd non attiverebbe questi percorsi.
[Scenari](../tests/vm/g3/native_window.py) · [Unità](../tools/semantic_provider_r3/install_common.py)

Il caso `g3/window-qualification-r1` usa i controller di fixture. Nello stesso
boot esegue stop, verifica il rifiuto di `plan stage`, seleziona R1 e completa
start e smoke sulla stessa N/g2. Verifica uno stop, uno start e zero emissioni
o cambi del puntatore. Il caso figura nella matrice ospitata.

```bash
bash tests/vm/run-scenario.sh g3/window-qualification-r1
```

### Ciclo di vita ammesso e ritorno R1

`g3/window-live-lifecycle` apre la finestra su una coorte g2 attiva in un
guest Debian dedicato. Il driver consegnato esegue preflight, consegna,
composizione e approvazioni, poi misura solo `apply stop` con un limite
di 80 secondi. Il banco richiede due richieste stop, `DELETED` nei due
journal del runtime, `CLEANED` nei due journal del broker, entrambi i CID
fermi e `WAITING` del supervisore con journal `QUIESCED` e set provider
vuoti per entrambe le famiglie nft.

Una lettura SSH indipendente precede il ritorno. R1 opera nello stesso
boot su N e sulla stessa selezione g2, prima di ogni staging D-050. Il
driver deve inviare due richieste start. Gli stessi CID devono pubblicare
due nuove epoche `STARTED` e il supervisore deve tornare `ACTIVE` con
lease autorizzato. Il client consegnato interroga una fixture MCP HTTPS
locale con verifica del certificato. La fixture controlla lo stato live
prima di ogni risposta. La ricevuta richiede `APPLICATION_PASS` e
`COMPLETE`. Il banco verifica il percorso del runtime registrato in
Docker, il comando effettivo del supervisore e la stessa invocazione
systemd lungo tutto il ciclo. [Scenario](../tests/vm/g3/live_lifecycle.py)

**Prerequisito aperto.** Manca una base qcow2 commissionata con il percorso
di ammissione completo. I dati v25 di `window-native-signed` forniscono
profili di composizione con CID ribindati a BusyBox. Servono invece i bundle
OCI effettivi dell’Engine per quei CID, le policy di creazione e i sigilli
rootfs corrispondenti. D-047 verifica anche la prova D-042, la vista offline
del rootfs e lo snapshot overlay al percorso
`<DockerRootDir>/rootfs/overlayfs/<CID>`. Il profilo di fixture del guest
standard usa un adattatore per D-047. La base di questo caso deve avere
uno store qualificato per quel layout con Docker 29.8.1 e containerd di
sistema 2.3.5 già in servizio. Servono inoltre broker v2, driver v7, due reti/endpoint di ruolo
coerenti con la policy, peer IdP/Semantic e risolutore del lease nella VM.
Il servizio usa l’unità generata da R3 con `ProtectSystem=full` e le
eccezioni `ReadWritePaths` di stato, journal e lock. Il guard mantiene le
proprie eccezioni secondo i controlli del composer. Il collaudo di questo
assieme nel guest resta aperto. [D-047](../tools/semantic_provider_r3/volatile_restore.py)

La base deve avviarsi con i pacchetti già disponibili, accettare il seed
NoCloud del banco e portare la coorte ad `ACTIVE` nel boot corrente tramite
i controller nativi. Deve esporre `/var/lib/g3-live-fixture/inputs.json`
root:root `0600` con i riferimenti `{path,sha256}` di `baseline` e
`autostartConfig`, più `claimRoots` contenente le radici dei claim del
composer. `baseline` fissa sequenza ed epoche iniziali.
Usare autorità, credenziali e peer effimeri dedicati alla VM.

Sul runner Linux, con QEMU, cloud-localds e OpenSSH già disponibili e due
directory nuove per lavoro e ricevute, eseguire il caso da un checkout del
pin che include il driver.

```sh
VM_WORK=/path/to/work VM_RESULTS=/path/to/receipts \
VM_LIFECYCLE_IMAGE=/path/to/fixture.qcow2 VM_LIFECYCLE_IMAGE_SHA256=SHA256_ATTESO \
bash tests/vm/run-scenario.sh g3/window-live-lifecycle
```

Il runner verifica l’hash della base standalone, usa un overlay effimero,
avvia QEMU con rete esterna isolata e forwarding SSH e omette l’installazione
APT dal seed. Lo scenario rimane eseguibile localmente e fuori dalla CI,
dove manca un runner con la base ammessa. Senza la base il caso è
bloccato prima di avviare QEMU. La prova sostitutiva per il lifecycle e
il readback del supervisore reale è la finestra VPS stop → R1.
Il NO-GO allo stop sul VPS resta aperto.

## Test locali senza guest

```sh
python3 -I -B -m unittest discover -s tests -p 'test_g3_vm_harness.py'
python3 -I -B -m unittest discover -s tests -p 'test_g3_window_driver.py'
python3 -I -B -m unittest discover -s tests -p 'test_r3_g3_delivery.py'
python3 -I -B -m unittest discover -s tests -p 'test_semantic_lease_kernel_g3_observer.py'
python3 -I -B -m unittest discover -s tests -p 'test_semantic_lease_kernel_g3_site_composer.py'
```

Le suite controllano il protocollo, il manifesto delle sorgenti, la matrice, le letture SSH e i dinieghi dell'osservatore. Il test di passaggio dei descrittori flock richiede Linux con UID root. I risultati con Docker, systemd e nft reali si registrano dopo il giro ospitato.
