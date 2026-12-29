# A5 · Servizi della prima installazione

Il comando si esegue nella Debian 13 amd64 preparata da [machine.py](../scripts/a5/machine.py).
Serve un host dedicato con systemd e motore Docker locale. Usare la VM Hyper-V per provare anche
l'avvio del kernel, i mount e la ripresa dopo una perdita di alimentazione. Un container applicativo
ordinario non offre questi controlli.

## Vincolo per il server

Secondo D-238 completare prima la VM con due riavvii e uno spegnimento improvviso. Prima della
cancellazione servono l'elenco approvato dei salvataggi, la custodia cifrata delle ricevute e
della configurazione scelta, l'istantanea nel pannello e l'approvazione finale dell'umano.
Le chiavi delle autorità restano sul server. L'umano esegue la reinstallazione dal pannello.
Questa procedura non cancella una macchina e non autorizza quel passaggio.

## Preparare la consegna

Lavorare da root in un clone Git locale fidato, completo di `.git`, sul commit revisionato
del deploy. I programmi sotto `tools` devono essere leggibili anche dal firmatario dinamico.
Tenere gli input privati fuori dal clone. Non usare dati di produzione nella VM.

```sh
umask 077
python3 -I -B scripts/a5/services.py --help
python3 -I -B scripts/a5/services.py modello
```

Per creare il modello su una VM nuova, una sola volta, senza sovrascrivere un piano esistente

```sh
(set -C; python3 -I -B scripts/a5/services.py modello > /root/servizi-vm.json)
```

Compilare il modello. Per il server usare un file separato `/root/servizi-server.json`.
Tutti i file JSON di ingresso del comando sono assoluti, root:root 0600, senza link.
Le stringhe vuote sono ammesse solo nelle opzioni del ramo IAM non scelto.

| Campo | Contenuto |
| --- | --- |
| `machine` | Lo stesso JSON di `machine.py prepara`. Servono la rete interna dei moduli e una seconda rete interna riservata a etcd e Gateway. |
| `site` | Distinta privata D-213 in `ROOT/inbox/sito.json`, completa di `access`, `authorization.roles` e `recovery`. ROOT è `paths.root` di A5. |
| `snapshot`, `policy` | Directory locale del mirror OntoPiA e perimetro D-180 con impronte approvate. Omettere `access.catalogHash`, calcolato dal compilatore. |
| `sources` | Directory delle sorgenti revisionate di Onboarding, MCP e Gateway con i contratti e il costruttore SQLite M8. |
| `a2Base` | JSON del custode per `--a2-base`, con repository, repositoryId, environmentId, reviewerIds, environment, branch, commit, runner, runnerName, socket, gateway e modules vuoto. |
| `routes` | Proiezione privata `ouf.install-routes.v1` di `tools.site_profile.runner.routes`. Usare gli stessi ID logici dei workflow e gli stessi nomi ed etichette dei runner per ciascun host. |
| `semanticService` | Nome del servizio libpq di sola lettura per il catalogo vivo. Predisporre la connessione con verifica completa di CA e nome e ruolo distinto dal proprietario, prima del passo catalogo. |
| `images` | ID locali completi `sha256:…` di APISIX, etcd, M8 e, se gestito da OUF, Keycloak. Nessun pull automatico. |
| `addresses` | IP statici liberi per gateway, public e iam sulla rete dei moduli, etcd sulla rete dedicata. Per IAM esterno lasciare vuoti indirizzo e immagine di Keycloak. |
| `runner` | Percorsi dell'archivio Linux x64 fissato da `bootstrap-runner.sh` e di `tokenFile`, etichetta `label-…` e nome univoco di unità terminante in `.service`. L'archivio deve essere leggibile dall'account runner. |
| `iam` | Per Keycloak indicare `admin` e `callback` HTTPS del client umano. Per IAM esterno indicare file `profile`, `snapshot`, `receipt` qualificati con `tools.iam_profile`, della stessa installazione e issuer. |

Riportare da `ROOT/machine.json` root, dominio, iamHost, file pubblici e relativi pin,
nomi dei materiali e identità della rete. Usare la stessa generazione in `access.installationId`
e `access.storage.generation`. `origin` contiene solo `image` di PostgreSQL 17 e `networkId`.
In `access.storage` dichiarare `"previous": {"absent": true}`, radice dedicata sotto ROOT,
server e due client con inventari JDK e credenziali per ruolo secondo
[il contratto del deposito](../tools/storage/generation.py). Non creare a mano il deposito.
Inserire nell'inbox gli ZIP nominati per SHA-256 dei cinque moduli, Gateway, evidenza SQL MCP,
prova dello schema MCP e matrice degli scambi. Usare i contratti di
[distinta](../tools/site_profile/d213.py) e [accesso](../tools/site_profile/access.py).
La sola consegna di machine.py non contiene questi artefatti.

In `recovery` impostare i MiB per reserveMiB, iam, gateway, public, m8 e l'oggetto
`etcd` con name, port, network e memoryMiB. L'immagine etcd deve eseguire il binario
come entrypoint e poter scrivere in `/data`. Il Gateway tradizionale usa etcd sulla rete
riservata. La connessione HTTP interna è isolata per rete e non va esposta all'esterno.
Il proxy è un secondo APISIX con un solo inoltro HTTPS sul dominio pubblico.
Le rotte applicative restano di competenza della finestra A2.

Impostare `access.codeRoot` sul clone. In `access.certificates` dichiarare tutte le righe
del gestore unico, con `chain` uguale a `ROOT/ca.pem` per i certificati interni.
Per PostgreSQL indicare l'UID postgres dell'immagine. Per gateway, public e iam locale usare
`ROOT/<ruolo>/<ruolo>.pem` e l'UID reale del processo. Le due istanze APISIX hanno lo stesso UID.
Per IAM esterno fornire certificato e catena pubblici sorvegliati, i client già configurati
e l'osservazione completa senza aggiunte pendenti. Assicurare risoluzione DNS e raggiungibilità
dell'issuer sia dall'host sia dai client, con fiducia TLS predisposta sui client.
Per Keycloak locale usare una porta diversa dall'ingresso pubblico, configurare il DNS
e limitare l'accesso amministrativo al personale autorizzato. L'import crea client e ruoli
senza persone fittizie. L'amministratore associa le identità umane e verifica le revoche.
Il database integrato di Keycloak è persistente sotto `ROOT/servizi/iam-data`.

In `a2Base.gateway` usare source del publisher, values, container `<generazione>-gateway`,
dockerSocket locale, keyFile `ROOT/servizi/admin`, host IPv4 di loopback, port e adminPath
`/apisix/admin`. I nomi delle variabili del bundle devono corrispondere a
[foundation.gateway_env](../tools/site_profile/foundation.py). Se dichiarato,
`gateway.analysisStartKeyFile` punta a `ROOT/m8-<generazione>/config/startKey`.
Il runner è effimero. Il custode deposita il token nel file indicato, root:root 0600,
senza inserirlo nel JSON, in argv o nella cronologia. Usare un nuovo file allo stesso percorso
dopo ogni job, solo se è richiesta un'altra registrazione. Il runner non riceve accesso al socket.

## Esecuzione e ripresa

Se la macchina è già preparata, partire dal controllo dei servizi. Da Debian vuota preparare
prima la macchina e solo dopo caricare le immagini da archivi verificati, con il motore ancora
privo di container e volumi. La directory degli archivi dell'esempio deve contenere solo le immagini approvate.

```sh
# VM, una sola preparazione
python3 -I -B scripts/a5/machine.py controlla /root/vm.json
python3 -I -B scripts/a5/machine.py prepara /root/vm.json
for file in /root/immagini-vm/*.tar; do docker image load --input "$file" || exit 1; done
# Dopo la consegna privata
python3 -I -B scripts/a5/services.py controlla /root/servizi-vm.json
python3 -I -B scripts/a5/services.py prepara /root/servizi-vm.json
```

```sh
# Solo sul server già reinstallato e autorizzato
python3 -I -B scripts/a5/machine.py controlla /root/server.json
python3 -I -B scripts/a5/machine.py prepara /root/server.json
for file in /root/immagini-server/*.tar; do docker image load --input "$file" || exit 1; done
python3 -I -B scripts/a5/services.py controlla /root/servizi-server.json
python3 -I -B scripts/a5/services.py prepara /root/servizi-server.json
```

`controlla` raccoglie i problemi osservabili senza installare nulla. La compilazione completa,
le verifiche delle ricevute e le sonde avvengono in `prepara`. Il giornale
`ROOT/journal/servizi.json` conserva piano, fase pendente ed esiti.
**75** significa attesa. Ripetere lo stesso `prepara` dopo la disponibilità del servizio o la decisione.
**2** richiede di verificare la causa. Conservare file, volumi, ricevute e giornale.
**0** su `prepara` attesta la conclusione della sequenza. Non rilanciare machine.py a sito avviato.

### Decisioni e ricevute

1. SeaweedFS verifica motore vuoto, PUT/GET e dinieghi incrociati. Il riavvio dopo la revoca
   del principal di bootstrap produce un'attesa normale. Il gestore unico emette e verifica le
   coppie iniziali e abilita il timer. Prima dell'import Keycloak esaminare `iam-additions.json`
   e `authorization.json` in `ROOT/servizi/draft`. Depositare il digest stampato in
   `ROOT/servizi/iam.sha256` solo dopo la decisione IAM.
2. Per ogni modifica di A2, esaminare il piano con il comando sotto. Scegliere la fase indicata
   da `prepara` tra draft, created e live. Il responsabile deposita solo il digest approvato in
   `ROOT/servizi/a2-<fase>.sha256`, root:root 0600. A parità di file non viene chiesto un voto.
3. Il comando indica il prossimo workflow. Eseguirlo dalla postazione autorizzata.
   Per `d213-databases.yml` impostare END con il termine UTC approvato. In caso di RETRY
   riprendere i job dello stesso run. Rilanciare `prepara` anche per registrare il runner
   del job successivo. La ricezione delle cinque CREATED fa rigenerare il profilo BASE.
4. Seguire `module-install.yml` e `gateway-release.yml` nell'ordine indicato da D-213.
   Dopo Onboarding e AVVIO usare la procedura HUMAN di pubblicazione dei permessi, rimuovere
   lo scope temporaneo e controllare ACTIVE. Dopo Semantic, UDP e Ingestion servono M8,
   pubblicazione del catalogo con ACK e profilo live prima di MCP. L'apertura resta una decisione separata.
5. Con apertura verificata, `finish` installa l'avvio ordinato e il guardiano. `ouf-accendi.service`
   è un alias dell'unica unità `ouf-platform-start.service`. Evitare due avviatori concorrenti.
   Prima di finish il recupero dell'installazione richiede il rilancio. Il guardiano copre i
   servizi della generazione attiva dopo finish. Per host distinti servono i rispettivi runner,
   connettività, trust e ricevute. La verifica di avvio esistente controlla i CID sul motore locale.

```sh
# ROOT, ROUTES, DB_SNAPSHOT e IAM_SNAPSHOT sono percorsi della consegna privata
fase=draft
BATCH="$ROOT/servizi/$fase"
python3 -I -B scripts/install-ouf-a2.py plan "$BATCH/a2.json"
python3 -B -m tools.site_profile.window "$BATCH" /opt/ouf-a2/state --routes "$ROUTES"
python3 -B -m tools.site_profile.authorization_step "$ROOT/servizi/created" "$DB_SNAPSHOT" "$IAM_SNAPSHOT" --journal /opt/ouf-a2/state/authorization.wait
```

## Collaudo sulla VM isolata

Dopo finish eseguire questi controlli e conservare le ricevute fuori dal clone. Ripeterli
dopo ogni riavvio. Confrontare CID, database, storico delle migrazioni, dinieghi S3 e scadenze.
Verificare il rinnovo reale del listener privato su etcd e del proxy, la catena e i permessi.

```sh
systemctl is-enabled ouf-platform-start.service ouf-guardian.timer ouf-certificati.timer
systemctl is-active ouf-guardian.timer ouf-certificati.timer
systemctl show ouf-accendi.service -p FragmentPath -p Result
ouf-stato
ouf-certificati stato
python3 -B -m tools.site_profile.operations receipt "$ROOT/servizi/live" /opt/ouf-a2/state
python3 -B -m tools.storage.generation prepare "$ROOT/servizi/live/storage.json"
journalctl -b -u ouf-platform-start.service -u ouf-guardian.service --no-pager
```

Per ciascuno dei due riavvii ordinati eseguire nella VM `systemctl reboot`.
Poi dalla console PowerShell dell'host Hyper-V, esclusivamente sulla VM di prova accesa

```powershell
Stop-VM -Name $NomeVmDiProva -TurnOff
Start-VM -Name $NomeVmDiProva
```

Verificare che nessun intervento manuale sia necessario per riaprire la generazione.
Per la prova del guardiano scegliere un singolo servizio della VM, ad esempio il proxy,
fermarlo con `docker stop "$PROXY"`, poi verificare con `ouf-stato` e il giornale che
si sia rialzato con lo stesso CID. Concludere il percorso CSV sintetico fino a UDP
senza aprire Internet automaticamente.
