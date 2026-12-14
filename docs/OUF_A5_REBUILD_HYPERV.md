# A5 — backup fuori VPS e ricostruzione su Hyper-V

A5/D-120 prova la ricostruzione di OUF su una VM locale e usa la distinta D-065 per stabilire che cosa deve essere disponibile fuori dal VPS. La VM proposta è Debian 13 generic amd64, generazione 2, 8 vCPU, 16 GiB di RAM fissa e VHDX dinamico da 200 GiB su D:. Adeguare lo spazio alla distinta effettiva prima della prova.

D-120 colloca la prova dopo R3 v40 e il rilascio Semantic, con le finestre A3/A4.

## Ruoli

L'umano aggiunge una tantum il proprio account al gruppo locale Hyper-V Administrators, SID `S-1-5-32-578`, in una sessione amministrativa e apre una nuova sessione Windows per acquisire il gruppo. Interviene per le eventuali approvazioni del backup, del trasferimento e delle operazioni previste dai runbook.

Claude prepara i binari locali, verifica immagine e pacchetto di backup, crea la VM, ricostruisce con i meccanismi di installazione esistenti, raccoglie gli esiti e distrugge la VM dopo la prova. I riferimenti a chiavi, configurazioni e ricevute private puntano a directory esterne al worktree.

## Seed di un host da inventario

Per una nuova installazione usare il percorso seguente, una volta per host. Il percorso di ricostruzione D-120 descritto più sotto conserva i propri default di laboratorio. Entrambi controllano lo SHA-512 del qcow2 e usano NoCloud su CIDATA.

Il custode seleziona il profilo [C1](../config/site-profile/README.md), la distinta approvata, i fatti iniziali e il documento privato che risolve il singolo `seedRef`. Trasmette l'impronta SHA-256 dei byte di quest'ultimo sul canale fidato dopo aver verificato rete, uscite necessarie e protezione dell'ambiente GitHub con il reviewer richiesto. Usare strumenti e sorgenti A5 del commit approvato. Non archiviare il documento o gli output nel repository pubblico.

```powershell
$params = @{
    SeedContext = $PrivateContext
    SeedSha256 = $ApprovedContextSha256
    HostId = $SelectedHost
    Python = $LocalPython
}
& .\scripts\a5\New-OufRebuildVm.ps1 @params -SeedOnly
```

`-SeedOnly` costruisce in memoria i dati cloud-init, controlla il workspace e l'immagine e restituisce `OFFLINE`, capacità, digest dichiarativo e un nuovo ID NoCloud. Non importa Hyper-V. Gli override del profilo sono rifiutati. Il generatore usa la validazione dell'intero lotto e `initial_profile` del passo 06. Il guest riceve solo la proiezione locale. A parità di dati e codice il digest di user-data è stabile. L'ID in meta-data cambia sempre.

Il compilatore rifiuta credenziali riconoscibili in ogni valore testuale del binding. Prima di generare lo user-data controlla anche la presenza di token GitHub nel binding e nel profilo iniziale A2. Richiede Git locale e i blob di `installer-seed.guest.py` e `install-docker.sh` al `deployCommit` approvato. Confronta i file locali con quei blob, ammettendo solo la conversione da CRLF a LF. Inserisce in user-data i byte Git verificati e in `seed.json` le due impronte `scriptSha256`. Un oggetto mancante o un file difforme interrompe la generazione offline.

In caso di errore il compilatore scrive su stderr un oggetto JSON con `status` uguale a `HELD`, `code` e `field`. PowerShell mostra solo codice e percorso pubblico, per esempio `SEED_BINDING $.binding.address` o `INVALID_FORMAT $.release.versions.openssl`. Le chiavi private restano mascherate. Se il diagnostico non è riconoscibile PowerShell mostra solo il rifiuto generico.

### Contratto privato del riferimento

JSON UTF-8 senza BOM, campi chiusi, chiavi uniche. L'esempio eseguibile sintetico è `fixture` in [test_installer_seed.py](../tests/test_installer_seed.py). I percorsi di input relativi partono dalla directory del documento.

| Gruppo | Campi e controlli |
|---|---|
| Radice | `contract` uguale a `ouf.a5-seed.v1`, `profile`, `profileSha256` normalizzato C4, `manifest`, `facts` elenco di oggetti con `path` e `sha256`, `binding`. Per più host aggiungere la mappa privata `macAddresses` descritta sotto. Solo per T2 aggiungere `t2` con i cinque valori ordinati riferimento, file, digest, file binding, digest binding. |
| VM in `binding` | `hostId`, `seedRef`, `switchName`, `runRoot` locale esistente fuori Git, `imagePath` locale e `imageSha512` indipendente. Il nome breve DNS identifica la VM e deve essere univoco. CPU, RAM e disco derivano da `capacity` con conversione esatta a core e GiB nei limiti A5. |
| Rete e tempo in `binding` | `macAddress` obbligatorio, unicast non nullo, sei ottetti esadecimali minuscoli separati da due punti, univoco nel lotto. `timeSyncSeconds` obbligatorio, intero da 1 a 600 inclusi. Dimensionarlo per il primo aggancio NTP e per il controllo DNS. Prevedere nella finestra autorizzata il tempo per entrambi i controlli consecutivi. |
| Accesso in `binding` | `custodian`, `custodianKey` pubblica SSH Ed25519 senza commenti, `sshPort`, `seedRoot` directory dedicata sotto `/opt`, disgiunta dai percorsi di A2 e dai bind. Il custode ha sudo. L'account runner è distinto. |
| Fiducia in `binding` | `address` IPv4 riservato da DHCP, `cidr` del segmento di provisioning, `networkAuthorized` e `protected` veri, `environment`, `environmentId`, `reviewerId`, `reviewKey` pubblica SSH Ed25519 distinta, `validFrom` e `validUntil` in secondi Unix UTC. Il pin del custode vincola queste attestazioni iniziali. Il seed non interroga le API GitHub. |
| Provenienza in `binding` | `cloneUrl` HTTPS leggibile senza credenziali con percorso corrispondente a `runnerRepository`, `dockerUrl`, `dockerSha256`, `containerdUrl`, `containerdSha256`. URL HTTPS senza credenziali, query o frammenti. Archivi statici Linux amd64 nel formato A5. |
| Pin del profilo C1 | In `release.versions` fornire `python` 3.13 con patch esatta, `git`, `gh`, `openssl`, `sudo` e `util-linux` nelle versioni complete dei pacchetti Debian (anche con epoca e `~`, come `1:2.47.3-0+deb13u1` e `3.5.10-1~deb13u1`), `docker` e `containerd` nelle versioni a tre componenti. `release.deployCommit` identifica il checkout. |

Prima di creare la VM, riservare `address` sul DHCP per `macAddress`. Per un solo host basta il binding. Per più host inserire alla radice di ogni contesto la stessa mappa `macAddresses` da ID host a MAC, approvata con il lotto. Il compilatore richiede copertura esatta del profilo, formato canonico, assenza di duplicati e corrispondenza col binding selezionato. Il custode verifica che la mappa sia identica tra i contesti prima di approvarne i digest. Il guest riceve solo il proprio MAC. Hyper-V lo imposta come statico prima di `Start-VM` nel solo percorso con seed.

### Avvio e arresto per review

Solo nella finestra autorizzata del banco, sostituire `-SeedOnly` con `-QemuImg $QemuImgPath -Oscdimg $OscdimgPath`. Il risultato `BOOT_PENDING` identifica la VM e la generazione. Richiede ancora la verifica del boot. Usare un'immagine Debian con cloud-init, Python, OpenSSH, iproute2, configurazione dei server DNS del link leggibile dal guest, sincronizzazione oraria e sorgenti APT firmate. Predisporre DHCP, record A per il nome completo, accesso ai server DNS sulla porta 53 UDP e TCP e regole di uscita per i repository autorizzati. Verificare la chiave host generata nel guest sul canale indipendente del custode prima dell'accesso SSH con pin. Nessuna chiave privata in questo seed.

Il comando `boot` di cloud-init verifica Linux, pidfd, Python, nome completo, IP/prefisso, risoluzione e sincronizzazione. Installa e controlla i pacchetti, verifica i due archivi prima dell'estrazione e rilegge le versioni dal daemon. Prepara il clone root e le directory di 06. Il passo 08 trova account senza login, directory runner e inbox 0700, journal di root e identità in `initial.json`. Non avviene registrazione. Non assegnare al runner socket Docker, chiavi o sudo generico.

A ogni preflight il guest attende `NTPSynchronized=yes` fino a `timeSyncSeconds` usando un orologio monotono. Un timeout dà `SEED_TIME`. Verifica la validità temporale del binding dopo l'aggancio e di nuovo dopo il DNS. Il DNS ha un limite monotono autonomo di `timeSyncSeconds`, così un aggancio NTP tardivo lascia intatto il tempo per verificare la rete senza introdurre un altro parametro.

In `boot`, `status` e `apply` il guest legge i server con `resolvectl dns <uplink>`. Se il comando è indisponibile o fallisce, legge le righe `nameserver` di `/run/systemd/resolve/resolv.conf`. Prima di aprire un socket confronta i resolver con tutti gli indirizzi IPv4 e IPv6 di `ip -j addr show`, incluse le interfacce inattive e `docker0`. Un resolver locale, compreso il loopback, o un inventario illeggibile produce `SEED_DNS`. Interroga direttamente il server per il record A del FQDN, senza NSS o sintesi locale. Il limite include la ricerca dei server. Il tempo residuo si divide tra i server distinti ancora da provare, con una domanda UDP per server e ripetizione su TCP allo stesso server solo in caso di troncamento.

Se un server non risponde, il guest passa al successivo. Nessun server utilizzabile o nessuna risposta produce `SEED_DNS_UNAVAILABLE`. Un pacchetto malformato, un errore DNS o una risposta difforme ferma subito il seed con `SEED_DNS`. La sezione Answer deve contenere almeno un record A del nome richiesto. Per quel nome è ammesso il solo IPv4 `address` anche in Authority e Additional. Il guest rifiuta anche i CNAME ben formati. Il server del link può essere ricorsivo, quindi il bit AA non è obbligatorio.

Su UDP e TCP il guest legge la domanda e tutti i record fino all’ultimo byte, rispettando i conteggi delle quattro sezioni. Ogni puntatore deve riferirsi all’inizio di un nome o suffisso già decodificato nello stesso pacchetto. Il limite è di 63 ottetti per etichetta e 255 per nome espanso, radice inclusa. Il guest verifica `RDLENGTH` per A e AAAA, legge un solo nome per NS, CNAME e PTR, due nomi e cinque interi a 32 bit per SOA e opzioni complete per OPT. Per i tipi sconosciuti verifica che i dati rientrino nel pacchetto e li esclude dalle destinazioni dei puntatori.

Al primo controllo deve esserci una sola interfaccia attiva con IPv4 globale, con il solo indirizzo e prefisso autorizzati. Il guest confronta il MAC della scheda con `macAddress` e segnala `SEED_MAC` in caso di difformità. Dopo il provisioning e a ogni rilettura il nome dell'interfaccia deve restare uguale. In questa fase A5 avvia un daemon nuovo. L'unico altro indirizzo ammesso è il gateway del bridge predefinito Docker. Il guest confronta tipo e nome dell'interfaccia, gateway e prefisso con `docker network inspect bridge` e rifiuta sovrapposizioni con la rete di provisioning. Le reti applicative si creano nelle fasi successive.

Il custode usa il percorso `seedRoot` selezionato e il canale root autenticato. Eseguire i due comandi in fasi separate.

```sh
sudo -n /usr/bin/python3 -I -B "$seedRoot/installer-seed.guest.py" status
```

`status` richiede il marcatore di fine boot e un esito cloud-init pulito. Confrontare `instanceId` con il risultato A5. Scollegare il DVD e rimuovere l'ISO privata dopo la verifica. Presentare al reviewer il piano nativo `plan.json` e la correlazione `planned.json`. L'attestatore fidato dell'ambiente deve verificare il job autorizzato al commit indicato, il tentativo e l'approvazione umana sul digest esatto. Non accettare commenti. Il produttore della prova resta esterno al seed.

La prova è un oggetto JSON canonico C4, senza newline finale, fino a 16 KiB, con i soli campi `review` e `signature`. Copiare nella review i campi di `planned.json`, impostare `phase` a `apply` e aggiungere `decision` uguale ad `approved`, `repository`, `environment`, `environmentId`, `protected` vero, `reviewerId`, `runId`, `runAttempt` pari a 1, `jobId`, `approvedAt` ed `expiresAt`. ID numerici e tempi Unix sono interi positivi. Firmare i byte C4 della sola review in formato SSHSIG con namespace `ouf-a2-initial`. `signature` è la codifica base64 del file di firma ASCII. Custodire la privata fuori dal guest. Consegnare la prova su stdin solo dopo la review.

```sh
sudo -n /usr/bin/python3 -I -B "$seedRoot/installer-seed.guest.py" apply < "$proofFile"
```

Il lock non bloccante del seed protegge rilettura di host, generazione, clone, piano e review. Nessun lock durante l'attesa umana. Durante `runcmd` il comando `boot` accetta cloud-init in stato `running`. Solo dopo il preflight in lettura il seed riserva la generazione in `reserved.json` prima del provisioning.

L'installer ricava gli SHA-256 degli otto binari dagli archivi verificati e installa `/etc/a5-runtime.sha256`. Con `sync -f` sincronizza i filesystem dei binari, del manifesto e delle unità systemd, verifica le copie installate e sincronizza anche i collegamenti di abilitazione prima di avviare i servizi. Pubblica `/run/a5-docker-ready` solo dopo il controllo delle versioni. Il seed verifica di nuovo i binari e registra in `boot.json` l'impronta del manifesto restituita dall'installer.

A ogni avvio le due unità verificano manifesto e binari con `ExecCondition`. Una difformità impedisce l'esecuzione senza innescare riavvii a ciclo. Il seed segnala `SEED_RUNTIME_DIGEST` anche alla rilettura di una generazione già verificata. Conservare i parziali e le prove, senza rigenerare le impronte sul guest.

**Se il preflight del primo boot fallisce, correggere la causa e creare una nuova VM con una nuova generazione NoCloud.** Conservare la diagnosi. Anche se manca `reserved.json`, il fallimento di `runcmd` lascia cloud-init in errore. Un `boot` manuale in questo stato restituisce subito `SEED_CLOUD`, prima del preflight e di qualsiasi scrittura. `status` e `apply` continuano a richiedere la conclusione pulita di cloud-init tramite `cloud_ready()`.

Con cloud-init regolare e riserva presente il boot rilegge il piano conservato. Se manca `boot.json`, `plan.json` o `planned.json` prima dell’intento, `SEED_INCOMPLETE` impone di fermarsi e riconciliare i parziali senza ripetere il provisioning.

La review firmata include `uplink`, `scriptSha256` e `seedSha256` da `planned.json`. Confrontare le impronte con i blob approvati. Il guest ricontrolla i due file prima del provisioning, di `status` e di `apply`. Usare un commit che includa il formato 06 con `attempt`, `root` e journal nativo. Il seed ammette solo il primo tentativo di creazione della radice e dei quattro file previsti.

`intent.json` registra la prova prima dell'applicazione. Solo dopo la verifica della firma il seed deposita una volta in `paths.journal` il file root 0600 `a2-review-<planSha256>.json` del contratto `ouf.a2-initial-review.v1`. Il riferimento `ref:review/<sha256>` identifica i byte canonici della prova completa conservata nell'intento. Il passo 06 ricalcola il piano sotto il proprio lock. Prima di dichiarare `VERIFIED`, il seed rilegge la review, `a2-initial-00000001.intent.json` e `a2-initial-00000001.result.json` nel journal privato. Verifica piano, tempi, digest dell'intento, job, review ed esatta corrispondenza del risultato con la risposta di 06.

Il commit di 06 deve includere anche la chiusura del tentativo. Sia prima di `VERIFIED` sia alla ripresa il seed rilegge `/opt/ouf-a2/a2-initial-00000001.closed.json` sotto custodia root (directory 0700, file regolare 0600 con un solo link). Richiede esattamente `attempt` uguale al tentativo del piano e `receiptSha256` uguale allo SHA-256 dei byte canonici del risultato nativo.

Alla ripresa `SEED_CONSUMED` richiede la rilettura di `verified.json`, del collegamento all'intento, della firma storica e delle prove native. Dopo la registrazione dell'intento, un errore nella pubblicazione della review o nell'invocazione di A2 produce subito `SEED_UNCERTAIN`, come una prova assente, troncata o incoerente. In entrambi gli stati il seed impedisce una seconda applicazione. Per gli esiti incerti riconciliare i file e il journal e richiedere nuova review di ripresa. Conservare i parziali. La verifica del seed non attesta la readiness del sito.

Le prove locali in [test_capture_a5_hyperv.py](../tests/test_capture_a5_hyperv.py), [test_installer_seed.py](../tests/test_installer_seed.py) e [test_a2_bootstrap.py](../tests/test_a2_bootstrap.py) coprono compilazione, firma, dinieghi e ripresa simulata. La prova VM di 31 e la custodia operativa **PET-authorization-033** restano distinte. Vedere il [registro D-065](CONFIGURATION_REGISTER.md#seed-vm-a5).

## Preparare la VM di ricostruzione D-120

Usare Windows PowerShell 5.1 a 64 bit, i cmdlet Hyper-V, OpenSSH Client, `qemu-img.exe` e `oscdimg.exe` (Windows ADK Deployment Tools). Precreare la cache e la directory locale delle VM. Scegliere uno switch con DHCP e accesso host→guest e con l'uscita necessaria ai repository dei pacchetti durante il provisioning. Prima di introdurre i dati OUF, usare un segmento di laboratorio con accesso dal solo host e le destinazioni di prova previste dal profilo.

Eseguire i quattro file PowerShell in una sessione autorizzata dalla policy del PC. Se `Get-ExecutionPolicy -List` mostra tutti gli scope `Undefined` e la policy effettiva è `Restricted`, aggiungere `-ExecutionPolicy RemoteSigned` ai comandi `powershell.exe` per i soli processi figli, come nella verifica offline. Se il PC richiede la firma, Claude prepara la consegna firmata tramite il canale approvato.

Acquisire l'URL Debian per un build numerato e il SHA-512 atteso del suo file `debian-13-generic-amd64-<build>.qcow2` dal manifesto ufficiale con provenienza verificata. Il downloader parte da `cloud.debian.org` e segue fino a cinque reindirizzamenti, anche verso un mirror, verificando che ogni destinazione usi HTTPS prima di contattarla. Salva l'immagine nella cache solo dopo la verifica del SHA-512 atteso. Passare lo stesso digest a entrambi gli script. La cache si può prepopolare con l'immagine già acquisita.

```powershell
powershell.exe -NoProfile -NonInteractive -File scripts/a5/Get-OufDebianImage.ps1 -ImageUri $DebianImageUri -ExpectedSha512 $DebianSha512 -Destination $ImagePath

powershell.exe -NoProfile -NonInteractive -File scripts/a5/New-OufRebuildVm.ps1 -VmName $VmName -RunRoot $VmRoot -SwitchName $ProvisionSwitch -ImagePath $ImagePath -ExpectedSha512 $DebianSha512 -QemuImg $QemuImgPath -Oscdimg $OscdimgPath -CpuCount 8 -MemoryGiB 16 -DiskGiB 200
```

`$VmRoot` è una directory preesistente, ad esempio su D:. Ogni esecuzione crea una sottodirectory protetta. Il seed NoCloud `CIDATA` configura un utente SSH con sudo e password bloccata. Le chiavi della prova nascono in locale, e il client apre la prima sessione solo con la chiave host attesa. Cloud-init usa gli archivi ufficiali verificati del banco D-115, avvia Docker 29.8.1 con il socket di containerd di sistema 2.3.5 e controlla le versioni riportate dal daemon. In caso di timeout o errore lo script conserva la VM per la diagnosi. A provisioning riuscito scollega e rimuove il seed. [Pin della prova VM D-115](../.github/workflows/g3-vm-qualification.yml)

Il risultato contiene percorso `SshConfig` e alias `SshHost`. Usarli con `ssh.exe -F $SshConfig $SshHost`. Se il laboratorio assegna un IP noto al guest, si può passarlo come `-GuestIpAddress`. Dopo lo spostamento sul segmento di prova aggiornare il solo `HostName` nel file SSH con l'IP assegnato dalla rete locale e verificare di nuovo l'accesso con la stessa chiave.

Per riprendere da un'altra sessione PowerShell leggere la ricevuta locale.

```powershell
$RunDir = Join-Path $VmRoot $VmName
$Run = Get-Content -LiteralPath (Join-Path $RunDir 'a5-vm.json') -Raw | ConvertFrom-Json
$SshConfig = Join-Path $RunDir 'ssh_config'
$SshHost = 'a5-' + $Run.RunId
ssh.exe -F $SshConfig $SshHost 'sudo -n systemctl is-active docker.service containerd.service'
```

## Acquisire e verificare la copia indipendente

Usare il commit e il registro della consegna. Claude compila in custodia il profilo `capture-profile-v1` usando le letture sul VPS e le decisioni dell'operatore indicate nella checklist. La distinta privata associa ogni file a famiglia, modulo e revisione. [Checklist del profilo A5](OUF_A5_CAPTURE_PROFILE_CHECKLIST.md) · [Registro D-065](CONFIGURATION_REGISTER.md) · [Schema del profilo](../contracts/capture-profile-v1.schema.json)

| Famiglia | Materiale da poter recuperare |
|---|---|
| Host e piattaforma | Versioni e pacchetti, Docker e inventario di reti/IPAM/alias e mount, asset di consegna con commit e digest, archivi delle immagini locali e riferimenti per digest a quelle pubblicate. |
| Configurazione e autorità | Profili e binding, Caddy/TLS, IAM e Gateway, unità e drop-in compreso il guard, sudoers, esecutori, puntatore/dispatcher e closure R3, journal e ricevute. Le righe di custodia indicano come riemettere i segreti esclusi. |
| Stato persistente ammesso | PostgreSQL per via logica, inclusi ruoli e privilegi, database IAM e schema delle tabelle escluse. Snapshot autenticato etcd. Definizioni dei volumi ricreabili. D-064 esclude oggetti/payload, risultati e staging sacrificabili, cache, sessioni e token secondo la distinta. |
| Pubblicazioni semantiche | Artefatti, revisioni, set, checksum, URI canonici e versioni esatte dei candidati OntoPiA adottati. Gli endpoint di trasporto seguono il profilo di laboratorio. Gli URI di identità delle pubblicazioni restano quelli della distinta. |

Prima del primo plan Claude prepara la consegna sul commit approvato. Nel launcher versionato la costante `C` è ancora il segnaposto a zero. La consegna la fissa al commit dei blob che il launcher confronta. Claude concorda la finestra con gli owner e usa i meccanismi approvati di quiescenza per sospendere rilasci e writer incompatibili con la cattura. Usa il checkout custodito da root, Python 3.13, il profilo privato e il launcher così fissato. Procede all'apply con il digest del piano valido e conserva i parziali per la riconciliazione prevista dal launcher.

```sh
export OUF_PYTHON OUF_CAPTURE_PROFILE
bash ops/vps/capture.sh --measure
bash ops/vps/capture.sh plan
bash ops/vps/capture.sh apply "$PLAN_SHA256"
```

Il custode estrae dal manifest finale la distinta dei cifrati, manda il SHA-256 del manifest sul canale operatore e conserva la chiave privata age separata dalla copia. Claude scarica in una nuova directory privata Windows, esterna alla VM e indipendente dal VPS, con l'alias SSH custodito e la chiave host già verificata. Copia manifest e cifrati, conserva il tag D-070 e usa il repository **privato** d'installazione per la release prevista dal runbook. La pubblicazione e il riscaricamento usano il tag e il repository della consegna approvata. Se la release contiene asset divisi, verificare digest e ordine delle parti e ricomporre i byte prima di `verify`. [Cattura e custodia D-066/D-070](OUF_CAPTURE_AND_REBUILD.md#misura-acquisizione-e-custodia-d-066d-070)

Dopo ogni trasferimento confrontare il digest del manifest con il valore del canale operatore. Il verificatore esistente controlla presenza, dimensione e hash dei cifrati. La seconda esecuzione usa l'identità age in custodia per verificare anche il contenuto. Eseguire i due controlli sulla copia destinata al ripristino e su quella riscaricata secondo D-070.

```powershell
if ((Get-FileHash -LiteralPath (Join-Path $Copy 'manifest.json') -Algorithm SHA256).Hash -ne $ExpectedManifestSha256) {
    throw 'Digest del manifest diverso dalla ricevuta del produttore.'
}
& $Python -I -B scripts/capture.py verify $Copy
if ($LASTEXITCODE -ne 0) { throw 'Verifica dei cifrati fallita.' }
& $Python -I -B scripts/capture.py verify $Copy --identity $AgeIdentity --age $Age
if ($LASTEXITCODE -ne 0) { throw 'Verifica in custodia fallita.' }
```

`$Copy`, `$AgeIdentity`, `$Age` e `$Python` sono percorsi locali. Usare l'identità attraverso il meccanismo approvato di custodia. Registrare tag, digest, dimensioni ed esiti e lasciare la copia indipendente fuori dal ciclo di distruzione della VM.

## Ricostruire OUF e provare la lettura

Claude compila i profili privati dagli archivi verificati e dalla distinta. I parametri da risolvere sono commit e immagini per digest, topologia laboratorio e DNS/TLS, elenco di moduli e unità con readiness attese, sorgenti e destinazioni dei mount, database/tablespace, membro e indirizzi etcd, endpoint IAM/Gateway/MCP, fixture di lettura e applicabilità R3. I riferimenti a identità, token e TLS usano la custodia di prova. Registrare quale profilo e digest sono stati usati.

1. Provare isolamento e accesso SSH con host key fissata. Scaricare le immagini approvate e verificare per digest, oppure caricare con `docker image load` i tar verificati in custodia. Preparare reti e storage locali. Usare gli IP e gli alias del profilo di prova.
2. Decrittare solo in staging privato del custode e trasferire alla VM isolata gli artefatti ammessi. Validare manifest, proprietari, modi, link e destinazioni prima di estrarre sotto una radice di staging. Ripristinare con il contratto del singolo componente. Usare cluster PostgreSQL vuoto della major catturata con ruolo bootstrap distinto, tablespace preparati e `psql -X -v ON_ERROR_STOP=1`. Verificare lo snapshot etcd con `etcdutl snapshot status` e ripristinarlo su data-dir e token cluster nuovi. Confrontare database, owner, ruoli e vincoli. Verificare la salute di etcd e lettura/scrittura di un oggetto sintetico sullo storage di prova. [Comandi e dieci livelli di ricostruzione](OUF_CAPTURE_AND_REBUILD.md#ricostruzione-sullhost-di-prova)
3. Configurare IAM e proxy/Gateway sul dominio di laboratorio con credenziali nuove. Installare i moduli e le migrazioni tramite gli owner di rilascio, collegare i DB restaurati e riaprire i cancelli nell'ordine previsto. Confrontare configurazione attiva, versioni e schema dalla distinta. Verificare che container e unità attesi siano in esecuzione e che ciascuna readiness dia il codice previsto dal proprio contratto. Validare unità, drop-in e destinazioni prima dei timer. [Rilasci](OUF_MODULE_RELEASE.md) · [Procedura di riavvio](OUF_PLATFORM_RESTART.md)
4. Se la distinta include R3, trattare i journal originali come evidenza e ricomporre le identità vive del guest. La nuova generazione usa nuove chiavi e approvazioni della prova. Verificare guard, dispatcher, testa, firme, stato iniziale e lease. Ammettere e avviare con i runbook degli owner. Usare la MAC viva dove richiesta dalle regole ARP R3. Annotare l'evidenza dell'ammissione e dello start, oppure il motivo di inapplicabilità o blocco. [Composizione ed emissione](OUF_SEMANTIC_PROVIDER_R3_COMPOSE_AND_ISSUE.md) · [Autostart](OUF_SEMANTIC_PROVIDER_R3_AUTOSTART.md) · [Regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md)
5. Sul solo endpoint MCP del guest, con TLS valido e credenziali di prova, chiamare `ouf.system.status` e una lettura puntuale sulla fixture nota. Usare nome del tool, argomenti ed esito atteso del profilo privato. Verificare una risposta riuscita del tool e l'identificatore e il contenuto attesi. Per il livello finale seguire il CSV sintetico fino al grafo UDP e confrontare conteggi, URI e lineage tramite lettura. Verificare anche il diniego con credenziali invalide. [Accettazione A5](OUF_CAPTURE_AND_REBUILD.md#pet-a5--d-082)

Fermarsi al primo disallineamento e registrarne livello, evidenza e custode. Per R-041 usare i dieci livelli, compresi login fixture e prova di rilascio con ritorno. Registrare tempi UTC ed esito secondo il runbook. I comandi di questo documento sono per una futura finestra autorizzata.

## Chiudere la prova

Conservare il backup verificato e le ricevute fuori dalla directory della VM. Registrare build Debian, digest del backup, ID della VM e esiti dei controlli. Distruggere la VM identificata dalla ricevuta locale con il comando seguente.

```powershell
powershell.exe -NoProfile -NonInteractive -File scripts/a5/Remove-OufRebuildVm.ps1 -VmName $VmName -RunRoot $VmRoot -Destroy
```

Il comando controlla nome, ID e contrassegno della VM e rimuove la relativa directory con VHDX e chiavi. Verificare che l'ID non sia più in `Get-VM` e che la sottodirectory della VM sia stata rimossa.

## Registro della prova

Il 6 dicembre 2026 è stata predisposta la procedura A5/D-120 nel worktree. Le verifiche offline hanno coperto sintassi PowerShell 5.1 e shell, hash della cache, rifiuto di URL e digest errati, radice della VM esterna a Git e richiesta esplicita di distruzione. La prima cattura verificata e la ricostruzione sulla VM restano da eseguire nella finestra autorizzata. R-041 resta aperto.
