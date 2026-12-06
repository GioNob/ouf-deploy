# A5 — backup fuori VPS e ricostruzione su Hyper-V

A5/D-120 prova la ricostruzione di OUF su una VM locale e usa la distinta D-065 per stabilire che cosa deve essere disponibile fuori dal VPS. La VM proposta è Debian 13 generic amd64, generazione 2, 8 vCPU, 16 GiB di RAM fissa e VHDX dinamico da 200 GiB su D:. Adeguare lo spazio alla distinta effettiva prima della prova.

D-120 colloca la prova dopo R3 v40 e il rilascio Semantic, con le finestre A3/A4.

## Ruoli

L'umano aggiunge una tantum il proprio account al gruppo locale Hyper-V Administrators, SID `S-1-5-32-578`, in una sessione amministrativa e apre una nuova sessione Windows per acquisire il gruppo. Interviene per le eventuali approvazioni del backup, del trasferimento e delle operazioni previste dai runbook.

Claude prepara i binari locali, verifica immagine e pacchetto di backup, crea la VM, ricostruisce con i meccanismi di installazione esistenti, raccoglie gli esiti e distrugge la VM dopo la prova. I riferimenti a chiavi, configurazioni e ricevute private puntano a directory esterne al worktree.

## Preparare la VM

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
