# Installare OUF e mantenerlo in esercizio

Questa guida parte da un server vuoto. Il traguardo è un accesso personale, un chatbot che legge gli strumenti autorizzati, un file di prova verificato nel grafo e una copia aperta su un altro computer.

**Prima di prenotare il fermo** assicurati di avere chi gestisce identità, permessi, DNS, GitHub e copie. Con i soli sorgenti oggi ci si ferma. Servono anche gli artefatti della versione, un canale amministrativo per pubblicare i primi permessi e un connettore del chatbot. La guida indica dove interviene ciascuno.

| Se devi… | Parti da qui |
|---|---|
| Preparare una nuova macchina | [Requisiti](#requisiti) → [versione](#versione) → [consegna](#consegna) → [installazione](#installazione) |
| Far entrare le persone | [Permessi](#permessi) → [apertura](#apertura) → [collaudo](#collaudo) |
| Gestire un sito installato | [Esercizio](#esercizio) · [aggiornamento](#aggiornamento) |
| Proteggere i dati o recuperare il sito | [Copia](#copia) · [ricostruzione](#ricostruzione) |
| Capire il perimetro | [Esclusioni](#esclusioni) · [glossario](#glossario) |

I blocchi sono comandi di shell Linux, salvo indicazione diversa. Esegui una riga alla volta. Fermati al primo errore. I comandi per i repository partono dalla radice di `ouf-deploy`. Le variabili in maiuscolo sono valori da impostare nella stessa sessione. I nomi e i percorsi di esempio sono fittizi. Conserva file privati e ricevute fuori dal repository.

## Requisiti

| Cosa preparare | Perché |
|---|---|
| Server dedicato o macchina virtuale Debian 13 amd64, accesso root e console di soccorso | L'installazione crea account, reti, servizi di sistema e un motore Docker locale. Parti senza installazioni precedenti, contenitori o volumi da conservare. |
| Python 3.13, systemd, `ip`, utilità GNU, orologio sincronizzato, directory standard `/opt`, `/srv` e `/home` | Servono già per avviare la consegna. L'installatore verifica i pacchetti e la versione puntuale di Python. Porta anche Git, Java, client PostgreSQL, Docker e containerd. |
| Nome completo della macchina, IPv4 stabile con prefisso e tre sottoreti private libere | Il nome di sistema deve coincidere con `dnsName`. Riserva almeno una /24 per ciascuna rete di moduli, deposito ed etcd. Evita sovrapposizioni fra loro e con reti e rotte esistenti. |
| DNS per `nodo.ouf.example`, `api.ouf.example` e `iam.ouf.example` | Per l'installazione con Keycloak locale il DNS visto dal server deve restituire per ciascuno il solo IPv4 dichiarato. Il controllo interroga il DNS. Le voci locali di `hosts` da sole non bastano. |
| Memoria e disco | Con Keycloak locale e cataloghi dal vivo servono 15.744 MiB visibili al processo, 15.936 con Caddy. Con la sola copia locale servono rispettivamente 14.592 e 14.784 MiB. Sono inclusi 2.048 MiB di riserva il minimo di 1.024 per PostgreSQL e 128 di scarto, perché un aggiornamento del kernel può togliere qualche MiB. Un server da 16 GB, con circa 15.990 MiB visibili, basta per tutto. La memoria in più va a PostgreSQL. Il calcolo considera anche i limiti della macchina virtuale o del gruppo di processi. |
| Postazione Linux con clone completo pulito, Git, Python 3.12 o successivo, JDK 21, `gh` autenticato e SSH | Il workflow raccoglie i materiali con accesso ai repository e ai lavori di compilazione. Importazione e controllo locale usano il kit estratto senza Docker né accesso ai produttori. Per registrare il runner serve un alias SSH verificato con sudo senza richieste interattive, come al passo 6. |
| Custode delle copie con postazione indipendente, Python, age e SSH con sudo | La chiave privata resta separata dalla consegna. Il custode verifica che la copia si apra fuori macchina. Prevedi un disco cifrato. |

Non c'è una capacità disco universale. Misura su una macchina di prova lo spazio della consegna, della seconda copia locale dei materiali, delle immagini estratte, dei dati e dei giornali. Aggiungi crescita, copie conservate e spazio per un'altra copia completa più 2 GiB liberi. Per ricostruire serve spazio anche per l'estrazione. [Calcolo della memoria](../tools/site_profile/postgres.py) · [Limiti dei servizi](OUF_SERVICE_SELF_RECOVERY.md) · [Controlli della macchina](../scripts/a5/machine.py).

**Accesso da Internet.** Fai puntare i nomi pubblici gestiti da Caddy all'ingresso del sito. Predisponi TCP 80 e 443 e le regole del filtro esterno. Per `tls.profilo=acme` Caddy richiede e rinnova i certificati. Servono DNS e HTTPS in uscita. Per `catena-fornita` l'ente prepara sul server due file PEM separati, catena valida per i nomi gestiti e chiave privata protetta. Nei parametri vanno solo i percorsi assoluti. L'ente dovrà fornire anche i rinnovi. Il profilo `interno` è riservato al laboratorio. Usa la CA interna sui dispositivi autorizzati e la porta 8443 per IAM. [Profili e diagnosi TLS](OUF_A5_TLS_PUBBLICO.md).

**Account.** Il custode Linux e il runner devono avere due nomi nuovi e distinti. Li crea l'installatore. Mantieni un accesso amministrativo indipendente. Per un sito operativo servono il repository di distribuzione con ramo predefinito protetto, l'ambiente GitHub `ouf-vps-privileged`, i revisori autorizzati e chi registra i runner. Prepara una persona amministratrice dei permessi e una persona per la prova applicativa. Chiedi al gestore del chatbot il suo indirizzo HTTPS di ritorno OAuth esatto e verifica che supporti un client riservato con PKCE S256.

### Scegli il gestore delle identità

La consegna automatica installa **Keycloak locale**. PostgreSQL ospita le cinque banche applicative e quella delle identità. Per questa scelta prosegui alla [versione](#versione).

**IAM esistente.** Imposta `iamKind` a `existing-iam` e `tls.iam` al nome del gestore, raggiungibile in HTTPS sulla porta 443. Caddy serve soltanto il nome API. Il gestore conserva DNS, TLS e recupero di IAM. Per questo percorso servono le API amministrative e OAuth compatibili con Keycloak.

Prepara il modello del passo 1 e compila generazione, zona, nomi TLS, realm, tenant, callback e ruoli prima di compilare `iamExternal`. Dalla radice del clone genera la tabella per il gestore anche se mancano ancora profilo e fotografia.

```sh
python3 -B -m scripts.a5.iam_esterno "$PARAMETRI"
```

Usa `generation` come `installationId`. Confronta issuer, origine e audience del Gateway, tutti gli ID `client.*`, flussi, ruoli e callback. Rigenera la tabella se cambi i parametri. Prima della raccolta ottieni i JSON privati del profilo e della fotografia, poi verifica la ricevuta.

```sh
umask 077
python3 -B -m tools.iam_profile plan "$PROFILO" "$OSSERVATO"
python3 -B -m tools.iam_profile receipt "$PROFILO" "$OSSERVATO" > "$RICEVUTA"
python3 -B -m tools.iam_profile gate "$PROFILO" "$OSSERVATO" "$RICEVUTA"
```

Con `HELD` fai correggere le differenze autorizzate al gestore e ripeti la lettura. Con `VERIFIED` compila `iamExternal` nei parametri del passo 1.

* Inserisci i contenuti JSON come oggetti `profile`, `snapshot` e `receipt`. Verifica installazione, issuer del realm, origine API, audience e ID di MCP e THS.
* Usa in `observation` l'oggetto con `issuer` e `facts` rilevato dal gestore. Segui i [campi CSV](../tools/iam_profile/plan.py) e i [controlli del compositore](../scripts/a5/iam_esterno.py). Occorrono tutti i flussi, mapper e scope, `role/<ruolo-di-realm>` vero per ogni ruolo della politica, `client/<human>/pkce` uguale a `S256`, `client/<human>/redirect/<callback>` vero e `client/<ths>/optional/authorization.bootstrap` vero soltanto per THS. Sostituisci i segnaposto con gli ID effettivi. La composizione si ferma se restano aggiunte. Non copiare segreti nell'osservazione.
* Indica i percorsi assoluti sul server di `chain` e `certificate`, CA e certificato pubblico IAM root 0444, e di `clientDir`, directory root 0700 fuori dalla consegna. Per ogni nome sotto `clients/` in [material_groups](../scripts/a5/machine.py) il custode deposita qui un file root 0400 con quel nome breve, 64 caratteri esadecimali minuscoli senza a capo. I valori devono coincidere con quelli registrati. Il profilo esterno esclude `master`. Il gestore deve rendere il servizio raggiungibile anche dalle reti applicative e predisporre la fiducia TLS.
* Prima di avviare A5 deposita in `clientDir/lettura.json` un JSON root 0600 con il campo `access_token`. Il processo automatico usa il client HTTP di A5 e la CA `chain`. Il controllo preliminare dei servizi legge nel realm il client THS, i suoi scope predefiniti e opzionali e le sessioni utente del client. Concedi solo queste letture. Mantieni valida la sessione fino alla fine della fase moduli. Se scade, rinnova il file allo stesso percorso e riprendi.
* Per `persona`, `bootstrap`, `attiva`, `aggiungi` e `chatbot` usa una sessione distinta. Aggiungi `--iam-token "$TOKEN_IAM"` con il percorso assoluto di un JSON root 0600 dello stesso formato. Servono lettura del realm e operazioni autorizzate su persone, credenziali, ruoli, client, scope e sessioni. Senza posta il servizio di verifica rilegge questo file per controllare il cambio ed eventualmente revocare la password. Rinnovalo allo stesso percorso fino all’esito. Non inserire token nei comandi o nel kit.

Prosegui con la stessa raccolta e composizione del ramo locale. Il ramo locale usa `iamKind` uguale a `keycloak-ouf` e `iamExternal` vuoto, anche se omessi.

## Versione

Sulla postazione di preparazione controlla la revisione scelta.

```sh
git rev-parse HEAD
git status --porcelain
git rev-parse --is-shallow-repository
```

Confronta il primo risultato con il commit approvato. Il secondo deve essere vuoto, il terzo `false`. Le righe `runs` di [prova-generale.json](../tests/integration/prova-generale.json) identificano i prodotti. Se manca un artefatto o compare `SCADUTO`, serve una nuova pubblicazione qualificata e una revisione aggiornata della selezione.

**Kit di versione.** Per conservare anche la consegna server, usa il riferimento Git approvato in `RIF`. Imposta `REPO` al nome completo del repository approvato (`proprietario/repository`) e controlla se esiste già il kit di quel commit.

```sh
gh workflow run kit-versione.yml -R "${REPO:?}" --ref "$RIF"
```

Prima di scaricare i prodotti, il preliminare legge gli alberi Git ai commit della distinta. Elenca insieme i moduli incompatibili con la dicitura `SQL`. Verifica numero e ultima versione delle migrazioni Java, i nomi obbligatori di UDP e Semantic e l’inventario MCP per numero, ordine e impronta. Le prove sul pacchetto e sulla banca restano necessarie. Il controllo cerca anche i cinque moduli, le prove MCP, M8, il bundle Gateway pubblicato e SeaweedFS. Se un prodotto manca, è scaduto o ha impronta diversa, fai correggere la selezione prima della raccolta. In Actions attendi il successo di `registra` e `verifica`. Conserva l'artefatto `kit-<commit>` fuori da Actions e l'impronta di `SHA256SUMS` in custodia separata. Il workflow imposta sette giorni di conservazione. Il secondo lavoro ricompila senza rete. Se si interrompe segui [raccolta, verifica e ripresa del kit](OUF_KIT_VERSIONE.md). Il suo `--prepara` crea un banco di laboratorio.

Per ripetere la verifica, usa la cartella estratta su una macchina di prova Linux amd64 isolata con Python da 3.12 in poi. Serve un motore Docker nuovo, vuoto e senza rete esterna. Usa l'impronta custodita in `IMPRONTA_VERSIONE`. La directory di arrivo deve essere assente.

```sh
printf '%s  SHA256SUMS\n' "${IMPRONTA_VERSIONE:?}" | sha256sum --check
sha256sum --quiet --check SHA256SUMS
python3 -I -B ouf-kit.pyz verifica --kit . --prepara /var/lib/ouf-lab-kit
```

Attendi `Verificato` per ogni prodotto e uscita 0. Le immagini restano nel motore di prova. Dopo un'interruzione riparti con un motore vuoto.

**Per il server** usa la versione `ouf.release-kit.v2` con `INSTALLARE_OUF.md` in radice. Il kit contiene anche la distinta A5, il bundle Git completo, gli indici e pacchetti Debian, il runner, le immagini compresa Caddy, la prova dello schema e lo ZIP pubblicato del Gateway. Trattalo come materiale privato. Una versione v1 resta utilizzabile per il laboratorio. Per ottenere i materiali mancanti occorre produrre una v2. La verifica del kit conserva i prodotti disponibili alla creazione. Al rilascio il workflow GitHub del Gateway ricontrolla la pubblicazione e riscarica lo ZIP. Esegui quel passo prima della scadenza.

## Consegna

### 1. Prepara i parametri

Sulla postazione di preparazione scegli una directory privata esistente fuori dal clone. Nell'esempio la generazione si chiama `enteuno`. Mantieni questo valore negli esempi successivi, oppure sostituiscilo ovunque.

```sh
umask 077
LAVORO=/dati/privati/enteuno
PARAMETRI="$LAVORO/parametri.json"
KIT="$LAVORO/consegna"
python3 -I -B scripts/a5/consegna.py funzioni
if [ ! -e "$PARAMETRI" ]; then
  python3 -I -B scripts/a5/consegna.py modello produzione --cataloghi > "$PARAMETRI.part" 2> "$LAVORO/origini.txt" &&
    mv -n "$PARAMETRI.part" "$PARAMETRI"
fi
```

`funzioni` stampa le scelte `ON` e `OFF`. Leggi `origini.txt` per la provenienza di ogni campo, compresi quelli annidati. Il modello di produzione ha i campi specifici del sito da completare e gli ID da sostituire. Per una prova isolata usa `modello laboratorio`. Se il file esiste, riprendi quello in corso.

Con `--cataloghi` la porta è attiva dalla prima installazione. Sostituisci i quattro esempi in `liveCatalog` con i dati del sito. Usa un ponte IPv4 privato libero `/29` separato dalle altre reti, il nome Linux dell’interfaccia di uscita in `uplink`, l’IP del DNS in `resolver` e la lista delle reti IPv4 escluse in `exclude_cidrs` (anche `[]`). Con IAM esterno aggiungi `issuerAddress`, l’IPv4 privata dell’emittente. Per la sola copia locale ometti `--cataloghi` e il blocco `liveCatalog`.

Il kit determina ambito, quota, sonde e limiti. Dopo la copia locale viene il catalogo nazionale, prima di proporre termini locali. Il catalogo europeo non è compreso: il suo servizio rifiuta l’ordinamento usato oggi dalla ricerca di Semantic. Si può ancora fornire la configurazione completa con `scope`, `quota`, `semantic` ed eventuali `catalogs` e `settings`. Il collaudo controlla la porta privata e indica le destinazioni in attesa. Il DNS esterno indisponibile lascia utilizzabile la copia locale. La coppia aggiunge 1.152 MiB al piano di memoria.

| Campi | Da chi prenderli |
|---|---|
| `ambiente`, `runner`, `generation`, `custode`, `runnerAccount` | Per il sito usa `produzione`, un nome nuovo e i due account concordati. Con `runner` a `false` le impronte le deposita il custode sul server: bastano nove depositi e non serve alcun lavoro GitHub. Con `true` ogni fase passa da GitHub Actions. Il custode `laboratorio` vale solo per una prova isolata. La modalità scelta resta fissa. In produzione con `runner=false` il custode può anche [rilasciare un modulo](#rilascio-locale-senza-runner). `windowHours` è un numero intero positivo. Regola solo la finestra locale. |
| `zone`, `dnsName`, `address`, `subnet`, `storageSubnet`, `etcdSubnet`, `tls` | Piano di rete e certificati. Con `zone` uguale a `ouf.example` i nomi predefiniti sono `api.ouf.example` e `iam.ouf.example`. |
| `deploy` | Dall'amministratore GitHub ottieni repository, ramo, ID numerici del repository, dell'ambiente e dei revisori. Sostituisci tutti gli ID di prova. |
| `tenant`, `realm`, `admin`, `adminRole`, `operatorRole`, `callback` | Gestori IAM e chatbot. Distingui l'account di amministrazione Keycloak dal ruolo della persona che decide i permessi. Scegli due ruoli distinti, diversi da quelli riservati e da `csv`, `esperto`, `lettore` e `scadenza`. |
| Uffici, editore, contatti, catalogo, `decisionRef`, `ontopia`, `rawRetentionDays` | Il responsabile dell'ente indica dati, durata di conservazione di almeno 90 giorni, decisione sulla copia del catalogo e fonte degli aggiornamenti. |
| `observer`, `semanticService`, `postgres` | Nomi tecnici concordati con il gestore della banca. Per il dimensionamento automatico usa `{}`. Per `observer` scegli un ruolo distinto da `postgres`, dai ruoli con prefisso `pg_`, dai ruoli applicativi e dei lettori di evidenze e, con Keycloak locale, da `ouf_keycloak`. |
| `backupRecipient`, `backupNightly` | La chiave **pubblica** age del custode permette le [copie su richiesta](#copia). Lascia `backupNightly` a `false`. |
| `smtp` | Lascia `{}` per tenere spenti gli avvisi di salute. Puoi attivarli dopo la consegna. |

I nomi pubblici si impostano con `tls.api` e `tls.iam`. Se vuoti si ricavano da `zone`. Con ACME puoi indicare l’indirizzo per l’autorità in `tls.contatto` oppure lasciarlo vuoto. Sul solo sito HTTPS dell’API, Caddy scrive su stdout il registro `ouf_api_latency`. Il filtro elimina richiesta, intestazioni di risposta e identificativo utente. Docker ruota il registro del contenitore su cinque file da 10 MB.

Per il solo percorso file conserva `nativeMode` a `disabled`, `nativeSources` vuoto e il ritrattamento disabilitato. Non mettere password o token in questi campi.

Per ricavare il destinatario da un'identità age già custodita, sul PC del custode imposta `IDENTITA` al file privato ed esegui

```sh
age-keygen -y "$IDENTITA"
```

Passa solo la riga pubblica a chi compila i parametri. Se non hai previsto le copie, salta il controllo del destinatario al passo 2.

Dopo aver compilato `generation` e `deploy.repository`, l'amministratore può leggere gli ID e il ramo con il comando seguente dalla revisione del kit. Richiede `gh` con lettura di repository, ramo, ambienti, variabili e metadati dei segreti Actions. Per ricavare l'ID di un nuovo revisore imposta il suo login in `LOGIN`.

```sh
gh api "users/$LOGIN" --jq .id
python3 -I -B scripts/a5/consegna.py github "$PARAMETRI"
```

Il primo controllo può terminare con 2 finché mancano i valori. Riporta gli ID e il ramo in `deploy`. Se l'ambiente manca, compila prima `reviewerIds` con le persone autorizzate e ripeti il controllo. Esamina i comandi proposti con l'amministratore prima di applicarli. Conserva le eventuali altre protezioni già presenti sull'ambiente. Imposta le rotte solo dopo il passo 2. Con runner locale salta il controllo GitHub.

```sh
python3 -I -B scripts/a5/consegna.py parametri "$PARAMETRI"
```

Il controllo applica gli stessi valori predefiniti di composizione e importazione. Omettendo `iamKind` e `iamExternal` scegli IAM locale. Correggi insieme i campi segnalati e ripeti fino a `Parametri verificati`. Il controllo locale non prova DNS o risorse della macchina.

### 2. Importa e controlla

Torna alla radice del clone pulito della stessa revisione. Imposta `VERSIONE` alla directory estratta del kit verificato, `IMPRONTA_VERSIONE` alla somma di `SHA256SUMS` custodita separatamente. Scegli per `KIT` una directory nuova, esterna a `VERSIONE`.

```sh
python3 -I -B scripts/a5/consegna.py importa "$PARAMETRI" "$VERSIONE" "$KIT" --sha256 "${IMPRONTA_VERSIONE:?}"
python3 -I -B scripts/a5/consegna.py controlla "$KIT"
```

Confronta le impronte della consegna stampate dai due comandi. L'importazione verifica tutti gli oggetti prima di copiarli e compone `installa.sh`, `macchina.json`, `servizi.json`, la guida e `ingressi/`. Per riprendere conserva la cartella nascosta accanto alla destinazione e ripeti lo stesso comando con gli stessi parametri. Con 75 attendi. Con 2 leggi codice, fase, file e azione. Per `A5_PARAMETERS` correggi i campi elencati. Per `A5_IAM` verifica `iamExternal` in `parametri.json`. Per `A5_TOOLS` verifica catalogo e permessi degli strumenti ACTIVE. Per `A5_ARTIFACT` confronta `raccolta.json` e i prodotti del kit. Per `A5_VERSION_PIN` confronta l’impronta di `SHA256SUMS` con quella della versione verificata. Per `A5_VERSION` ripristina il kit verificato. Per `A5_IMPORT` controlla parametri, revisione e distinta del kit. Se devi cambiare i parametri, scegli una destinazione nuova e ripeti l'importazione dalla stessa versione. Non occorre eseguire `raccogli`. Conserva solo l'impronta della consegna definitiva.

Sul PC del custode, dalla stessa revisione, `KIT` indica la copia della consegna e `IDENTITA` il file privato age esterno alla cartella.

```sh
python3 -I -B scripts/a5/ripristina.py verifica-prelievo "$KIT" "$IDENTITA"
```

Attendi `Destinatario del kit verificato`. Se il confronto fallisce correggi il destinatario prima di ricomporre.

Trasferisci la cartella intera al server per il canale amministrativo dell'ente. Comunica separatamente l'impronta al sistemista. Prima di eseguire il kit, da root nella cartella ricevuta, copia in una destinazione nuova e privata. Usa una sorgente senza collegamenti simbolici.

```sh
umask 077 && CONSEGNA=$(mktemp -d /root/consegna.XXXXXXXX) && cp -R --no-preserve=mode,ownership -- . "$CONSEGNA" && cd "$CONSEGNA" && pwd
```

La cartella, `SHA256SUMS`, `installa.sh` e tutti i percorsi superiori devono appartenere a root, senza collegamenti simbolici né scrittura per gruppo o altri. Se la cartella è appena arrivata sotto una directory privata di root, prima di attivare la ripresa il programma può correggere proprietà e permessi della cartella e dei due file. Con `RESUME_CUSTODY` verifica il percorso e ripeti la copia in una destinazione nuova prima del primo avvio. Durante una ripresa conserva il percorso registrato.

### 3. Collega il repository al server

Per il runner GitHub, dalla postazione di preparazione esegui

```sh
REPO=$(python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["deploy"]["repository"])' "$PARAMETRI")
python3 -I -B scripts/a5/consegna.py github "$PARAMETRI" --consegna "$KIT"
```

Mantieni `REPO` in questa sessione per tutti gli invii e le letture di Actions. In una nuova sessione ricavalo di nuovo dai parametri verificati. Il comando fa solo letture. Controlla commit sul ramo predefinito protetto, ID, ambiente, revisori, `OUF_RUNNER_LABEL`, `OUF_INSTALL_ROUTES_SHA256` e presenza di `OUF_INSTALL_ROUTES`. Fai eseguire dall'amministratore i comandi correttivi mostrati, poi ripeti fino a `configurazione leggibile coerente`. Per una consegna nuova riallinea anche il segreto già presente usando il comando indicato. Il file `ingressi/routes.json` va passato integralmente su ingresso standard. GitHub nasconde il contenuto del segreto. Solo il lavoro [intent](../.github/workflows/module-install.yml) confronta i byte.

## Installazione

### 4. Controlla la macchina e avvia

Sul server, da root, imposta `CONSEGNA` al percorso privato della consegna. Se devi ancora metterla sotto custodia, usa il comando di copia del passo 2. Imposta `IMPRONTA` al valore custodito della **consegna**. L'impronta del kit di versione è diversa.

```sh
cd "${CONSEGNA:?}"
printf '%s  SHA256SUMS\n' "${IMPRONTA:?}" | sha256sum --check
sha256sum --strict --quiet -c SHA256SUMS
sh installa.sh --piano-postgres
```

Il piano mostra anche la modifica all'orologio. Se `systemd-timesyncd` è attivo, A5 prepara `/etc/systemd/timesyncd.conf.d/90-ouf.conf` con `PollIntervalMaxSec=512` e verifica il massimo applicato dal servizio. Un file diverso nello stesso percorso richiede una verifica. Con chrony o altri servizi A5 legge la sincronizzazione del kernel e lascia la gestione dell'intervallo all'amministratore.

Entrambi i controlli devono uscire con 0. Cerca `Piano PostgreSQL`. Confronta `reservedMiB`, `values` e `reasons` con le risorse disponibili. Questa opzione si ferma prima dell'installazione. Se manca memoria aumenta le risorse e ripeti il piano. Se cambia la consegna verifica da capo le impronte.

```sh
sh installa.sh
```

Il programma verifica nuovamente la consegna, prepara pacchetti, utenti, motore, reti, autorità e materiali locali. Installa il codice, carica le immagini e avvia i servizi per fasi. Vedrai `Fase` e il nome della fase corrente. Per seguire il lavoro apri una seconda console root.

Se leggi `Attesa sincronizzazione orologio` (75), verifica la fonte dell'ora e riprendi la stessa consegna. A installazione conclusa, `ouf-salute leggi` mostra la misura del kernel e il margine per M8. Il [calcolo e i controlli](OUF_OROLOGIO_M8_1329.md) distinguono il margine attuale da quello previsto dopo due risposte perse.

```sh
GEN=enteuno
SITO="/srv/$GEN"
CODICE="/opt/$GEN-deploy"
MEDIA="/opt/$GEN-media"
SERVIZI="$MEDIA/servizi.json"
STATO=/opt/ouf-a2/state
journalctl -u ouf-salvataggio-ripresa.service -b --no-pager
```

* **75** indica attesa. Con `A5_WAIT` segui l’indicazione `attendere la dipendenza e riprendere con gli stessi input`. Leggi anche le righe precedenti. Distingui una decisione, un runner e un servizio ancora in avvio.
* **2** richiede una correzione. Per ogni controllo preliminare dei servizi leggi codice, componente e azione. Le righe `A5_WAIT` segnalano dipendenze in attesa anche quando un altro controllo richiede una correzione. Conserva la prima causa, la fase e il giornale `$SITO/journal/servizi.json` quando presente. Se il controllo iniziale è fallito prima dell'installazione, correggi e ripeti quel controllo.
* Dopo l'attivazione della ripresa, systemd ritenta ogni minuto in caso di errore e riprende anche al riavvio. Lascia la consegna allo stesso percorso. Evita un secondo lancio in parallelo. Conserva le directory, i volumi e i giornali. Non ripetere la preparazione della macchina.
* **0** per l'installazione completa viene dopo `Avvio e guardiano abilitati`. Verifica anche salute, accesso e copie.

### 5. Approva solo il piano in attesa

Sul server, dopo la preparazione, entra in `CODICE`. Quando la richiesta inizia con `Verificare il piano`, imposta `FASE` alla directory indicata, prima `draft`, poi `created`, infine `live`. Ricalcola `BATCH` ogni volta.

```sh
cd "$CODICE"
FASE=draft
BATCH="$SITO/servizi/$FASE"
python3 -I -B scripts/install-ouf-a2.py plan "$BATCH/a2.json"
python3 -B -m tools.site_profile.window "$BATCH" "$STATO" --routes "$MEDIA/ingressi/routes.json"
```

Il primo comando mostra i file interessati e `planSha256`. Il secondo legge le ricevute e indica `next`. Esamina il piano con il responsabile. Solo dopo la sua decisione usa il valore approvato in `DIGEST` e il percorso esatto stampato in `DESTINAZIONE`. Da root, per un file ancora assente, scrivi

```sh
(umask 077; set -C; printf '%s\n' "${DIGEST:?}" > "${DESTINAZIONE:?}")
```

La stessa modalità vale per le richieste successive di deposito di un'impronta. I file devono essere root, modo 0600. Se un file esiste già confronta il piano e l'esito precedente. Non sovrascriverlo. Il programma riprende, ricalcola l'impronta e applica il piano. Con `runner` a `false` attendi le richieste `Custode locale` al posto dei lavori GitHub e salta le parti del passo 6 e seguenti che li avviano. Anche con TLS interno e senza runner segui i passi 7–9 per le decisioni personali. La consegna installa la risoluzione interna di API e IAM locale sul server. Per IAM esterno resta il DNS del gestore.

### 6. Crea le banche e l'accesso riservato

Per il primo lavoro attendi la fase `runner` dopo l'approvazione A2. Controlla `next` come al passo 5. Avvia il workflow indicato una sola volta e, appena il lavoro è in coda, registra il runner come descritto qui sotto. Per ogni fase successiva dello stesso run ripeti **solo la registrazione** dopo l'eventuale approvazione. La macchina riprende l'installazione in automatico.

Sulla postazione GitHub, nel clone di distribuzione, usa il ramo predefinito protetto alla revisione della consegna. Se `next` indica `d213-databases.yml` e non c'è già un run da riprendere, imposta `END` alla fine approvata in UTC, formato `AAAA-MM-GGThh:mm:ssZ`. Per gli invii successivi segui `Prossimo passo` e `Comando per il responsabile autorizzato`.

```sh
gh workflow run d213-databases.yml -R "${REPO:?}" -f until="${END:?}"
```

**Registrazione assistita.** Sulla postazione GitHub usa `ALIAS` per un account amministrativo con chiave host già verificata, autenticazione non interattiva e `sudo -n`. Non occorre il login SSH di root. Per il runner e per il custode autorizza separatamente con `visudo` solo i comandi necessari, come root con `NOPASSWD` e `NOSETENV`, senza terminale obbligatorio né registrazione degli ingressi. I percorsi e il codice devono essere di root e non modificabili dall’account. Sostituisci letteralmente `GEN` e `DIGEST` con la generazione e l’`Impronta A2 per sudo` stampata al passo 3. Ogni riga indica il comando completo da autorizzare, senza caratteri jolly.

```text
/usr/bin/python3 -I -B /opt/GEN-deploy/scripts/a5/services.py runner /opt/GEN-media/servizi.json DIGEST
/usr/bin/python3 -I -B /opt/GEN-deploy/scripts/a5/ripristina.py ultima
/usr/bin/python3 -I -B /opt/GEN-deploy/scripts/a5/ripristina.py esporta
/usr/bin/python3 -I -B /opt/GEN-deploy/scripts/a5/ripristina.py conferma
```

La prima riga serve alla registrazione. Le altre tre servono al custode. Verifica le autorizzazioni con `sudo -n -l`. Per la registrazione serve un account GitHub autorizzato a registrare runner del repository. Leggi l'ID in Actions o con `gh run list`, verifica il run appena inviato e imposta `RUN` a quell'ID.

```sh
gh run list -R "${REPO:?}" --json databaseId,workflowName,headSha,status
python3 -I -B scripts/a5/consegna.py runner "$KIT" --run "${RUN:?}" --ssh "${ALIAS:?}"
```

Controlla run, tentativo, workflow, ID e fase del lavoro stampati. Il comando cerca un solo lavoro compatibile, riconosce un runner già attivo e passa il token di registrazione direttamente al server per SSH. Il runner è effimero e serve la coda dell'etichetta. GitHub decide l'assegnazione effettiva. Con 75 verifica coda, approvazioni e connessione, quindi ripeti con lo stesso run. Con 2 verifica configurazione, archivio e stato A2. Non inviare un altro workflow per riprovare la registrazione. Dopo il tentativo il server ritira il token e conserva `servizi/registrazione.json`. Il token è escluso dalle copie.

* Con `RUNNER_BUSY` attendi la fine del lavoro. Controlla le pagine del run e le ricevute prima di riprovare.
* Con `RUNNER_OFFLINE` annota l’ID. Confronta repository, nome, etichetta e macchina con l’inventario. Se la macchina esiste controlla rete, orologio e `systemctl status "$GEN-runner.service"`. Attendi la riconnessione o la fine del servizio effimero. Se la registrazione resta inattiva verifica che il servizio sia fermo e che nessun lavoro sia in corso prima di farla rimuovere.
* **Macchina perduta o sostituita.** Il solo stato offline non dimostra la perdita. Fai isolare la vecchia macchina e revocare i suoi accessi. Riconcilia i lavori interrotti con le ricevute A2. Solo dopo conferma del responsabile fai rimuovere all’amministratore in Settings → Actions → Runners la registrazione inattiva dell’ID verificato. Verifica il ripristino, la chiave host e le regole sudo sul nuovo server. Ripeti la registrazione per il lavoro ancora in coda. Se il run è concluso esamina le ricevute prima di decidere il passo successivo.

Confronta il riepilogo di `plan` con la distinta, il trasporto, il Gateway e la scadenza. Approva `apply` sulla stessa impronta. Attendi `READY` e poi `CREATED` per le cinque banche. Imposta `WINDOW_RUN` all'ID numerico di questa esecuzione. Mantieni lo stesso account per i lavori che ne dipendono.

Sul server il programma prepara `created`. Esamina il nuovo piano come al passo 5. Solo con Keycloak locale, alla richiesta IAM controlla `iam-additions.json` e `authorization.json` in `$SITO/servizi/draft`. Dopo l'approvazione deposita l'impronta richiesta in `$SITO/servizi/iam.sha256`. Nel ramo locale il programma prepara la banca di Keycloak, importa ruoli e client, verifica l'emittente e avvia i servizi di accesso.

Sulla postazione GitHub installa Onboarding. Attendi `READY`. Poi attiva il Gateway in `AVVIO`. Per il secondo comando copia i valori di `sourceRun`, `sourcePr`, `sourceCommit` e `artifact` da `next.inputs` nelle rispettive variabili. Sono quelli del pacchetto Gateway.

```sh
gh workflow run module-install.yml -R "${REPO:?}" -f module=onboarding -f window_run="${WINDOW_RUN:?}"
gh workflow run gateway-release.yml -R "${REPO:?}" -f action=release -f window_run="${WINDOW_RUN:?}" \
  -f sourceRun="${SOURCE_RUN:?}" -f sourcePr="${SOURCE_PR:?}" \
  -f sourceCommit="${SOURCE_COMMIT:?}" -f artifact="${ARTIFACT:?}"
```

In `AVVIO` si amministrano i permessi. Chatbot e pagine complete restano chiusi. Se compare una richiesta di revisione separata del Gateway, verifica le differenze nella [procedura tecnica](OUF_FINESTRA_TECNICA.md#gateway-privato-al-passo-11).

**In caso di interruzione, per tutti i lavori GitHub** leggi prima il run in Actions. Se esiste già usa il suo ID in `RUN`. La seconda riga vale per `RETRY` sul piano valido o dopo la riapertura confermata della stessa installazione.

```sh
gh run view -R "${REPO:?}" "${RUN:?}"
gh run rerun -R "${REPO:?}" "${RUN:?}" --failed
```

Se il lavoro è in coda, controlla il runner. Se compare `WINDOW_EXPIRED`, il custode apre la [finestra successiva](OUF_FINESTRA_TECNICA.md#finestra-successiva) con il run delle banche, l'impronta del piano e la nuova fine UTC. Il comando di apertura dice se riprendere i job falliti di un run o avviarne uno nuovo. Con stato incerto o rifiuto conserva ricevute e giornali e verifica gli effetti. Non inviare un duplicato. [Decisioni della finestra](OUF_FINESTRA.md).

## Permessi

### 7. Fai entrare la prima persona

Alla richiesta `Ingresso amministrativo verificato` la macchina ha già la risoluzione interna dei nomi e ha controllato TLS, issuer e avvio del login THS su Gateway AVVIO. Il comando usa il canale SSH amministrativo già autorizzato. Non richiede una porta pubblica aggiuntiva. Sulla postazione amministrativa imposta `SERVER` all'alias SSH verificato e avvia

```sh
ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes -D localhost:1080 -L localhost:8765:localhost:8765 "$SERVER"
```

Usa un profilo browser dedicato con proxy SOCKS5 su localhost porta 1080 e risoluzione dei nomi sul proxy. Escludi localhost dal proxy. Importa la CA pubblica `$SITO/ca.pem` per il sito dopo verifica indipendente dell'impronta. Con IAM esterno serve anche la sua CA. Se cambi porta di ritorno, modifica entrambe le porte 8765 e passa `--porta` ai comandi. Il programma registra temporaneamente un solo ritorno esatto su localhost per OAuth con PKCE S256. Dopo il login lo ritira. Se interrotto, rilancialo per completare il ritiro.

Sul server usa root, file privati 0600 e percorsi assoluti. Prepara `PERSONA` come JSON con `username` ed `email` minuscoli, `firstName`, `lastName` e `roles` come elenco di chiavi di `roles` in `$SITO/servizi/created/authorization.json`. Per chi pubblicherà i permessi scegli `amministratore`. Riserva la prova CSV a un’altra persona al passo 11. Usa un nome nuovo. Il programma rifiuta una persona preesistente. Non inserire password.

Prima di confermare leggi `request.effective` nella revisione indicata. Per ogni ruolo IAM controlla tutte le chiavi associate e ogni concessione con i suoi vincoli. Nel profilo iniziale `titolare`, `openData` e `recuperoFile` condividono il ruolo `csv`. Sceglierne una abilita tutte e tre, compresa la decisione THS sulla pubblicazione. Pubblicare i dati richiede comunque una decisione esplicita. Se l’insieme supera il mandato, fermati.

#### Primo avvio senza posta

Se il realm locale o esterno non ha ancora SMTP, scegli esplicitamente la password temporanea. Il realm deve consentire l'accesso prima della verifica email e avere disattivata la registrazione dei dettagli degli eventi amministrativi.

```sh
INGRESSO="$CODICE/scripts/a5/ingresso.py"
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA" --senza-posta
```

Esamina `$SITO/servizi/persona.review.json`. Verifica tenant, account, indirizzo e corrispondenza dei ruoli. Solo se approvi, imposta `IMPRONTA_PERSONA` al valore mostrato e invia

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA" --senza-posta --conferma "${IMPRONTA_PERSONA:?}"
```

Il comando stampa il nome completo dell’unità e termina con **75** dopo aver predisposto la password. Entro 15 minuti fai importare alla persona il contenuto di `$SITO/servizi/password-iniziale` dal server tramite un canale riservato, per esempio direttamente in un gestore di password con importazione da SSH. Il file appartiene a root e ha modo 0600. Evita terminale, chat, cronologia e copie permanenti. **Avvia subito il comando bootstrap del passo 8** e apri il login nel browser dedicato. La persona usa la password iniziale e deve sostituirla per completare l'accesso. Elimina la voce temporanea dal gestore.

Il servizio systemd `ouf-primo-accesso-<primi 16 caratteri dell’impronta del piano>.service` controlla il cambio e cancella il file. Alla scadenza elimina anche la credenziale ancora temporanea da IAM. Puoi controllare subito da un secondo terminale sul server con

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" verifica
```

Per `verifica`, 0 indica cambio verificato, 3 password iniziale revocata, 4 nessuna procedura e 75 attesa. Se IAM è irraggiungibile, il servizio ritenta la verifica o la revoca.

Ogni attesa del browser dura **5 minuti**. Se termina con 75, chiudi la vecchia pagina, controlla il tunnel e ripeti lo stesso comando di accesso (`bootstrap` o `chatbot`). Apri il nuovo login senza rigenerare la password. I **15 minuti** decorrono dalla prima emissione e non ripartono. Con 0 usa la password scelta dalla persona. Con 75 e credenziale ancora valida usa quella iniziale. Alla scadenza attendi la verifica della revoca. Con 3 ripeti `persona --senza-posta` o `aggiungi --senza-posta` con lo stesso file anagrafico. L'indirizzo resta da verificare. Quando il relay è pronto, anche dopo l'installazione, ripeti `persona` come sotto per inviare solo la verifica dell'indirizzo.

#### Con la posta

Se il realm locale non ha ancora un relay, prepara `SMTP` con l'oggetto Keycloak `smtpServer`, mittente `from`, `host`, porta e `ssl` o `starttls` impostato alla stringa `true`. Per un relay autenticato indica `"auth":"true"`, `user` e il percorso assoluto `passwordFile` nel file privato. Conserva la password su una sola riga in un file root 0600 sul server. Aggiungi `--smtp "$SMTP"` ai comandi. Con IAM esterno il gestore configura il relay. Esempio del file `SMTP` locale con le proprietà direttamente alla radice dell’oggetto.

```json
{"host":"inviti.example.invalid","from":"accesso@example.invalid","port":"587","starttls":"true"}
```

Questo relay serve per inviti e verifiche email. Gli avvisi di salute hanno una configurazione separata.

```sh
INGRESSO="$CODICE/scripts/a5/ingresso.py"
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA"
```

Per una nuova persona esamina `persona.review.json` come sopra e conferma con l'impronta mostrata.

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA" --conferma "${IMPRONTA_PERSONA:?}"
```

La persona apre l'invito nel browser dedicato, verifica la posta e imposta la password direttamente su IAM. Ripeti il comando per verificare la credenziale. Se manca il messaggio, ripeti lo stesso comando e leggi `invito.json` o `verifica-email.json`. `INTENT` registra l’intenzione, `ACCEPTED` l’accettazione da parte di IAM, `REJECTED` il rifiuto e `UNCERTAIN` un esito sconosciuto. La ripresa tratta un’intenzione interrotta come incerta e non duplica l’invio.

Verifica con il gestore gli eventi IAM, il relay e la ricezione. L’accettazione non prova la consegna. Solo se autorizzi un altro invio, ripeti il comando con `--riemetti "$IMPRONTA_INVIO"` usando l’impronta dell’ultimo tentativo mostrata in attesa. Un messaggio precedente potrebbe ancora arrivare. Conserva le ricevute.

### 8. Pubblica i permessi iniziali

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" bootstrap
```

Quando compare l'indirizzo locale aprilo nel browser dedicato ed entra come la persona appena creata. Il comando legge Onboarding e IAM, registra le sole capacità mancanti e prepara la bozza. Esamina `$SITO/servizi/pubblica.review.json` con politica, ID della bozza e revisione. Dopo la decisione imposta `IMPRONTA_BOZZA` al valore proposto.

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" bootstrap --conferma "${IMPRONTA_BOZZA:?}"
```

La richiesta conserva `If-Match`. Il comando verifica la versione 1, ritira lo scope di avvio e chiude le sessioni THS della persona. Chiudi separatamente eventuali sessioni altrui. Attendi che l'installatore confermi la chiusura prima di entrare di nuovo. I file `*.decision.json` conservano le decisioni. Lascia al comando la scrittura delle ricevute `human-*.sha256`.

Sulla postazione GitHub esegui in ordine i tre lavori seguenti. Attendi ogni volta la richiesta dell'installatore e la ricevuta `READY` prima di passare al successivo.

```sh
gh workflow run module-install.yml -R "${REPO:?}" -f module=semantic -f window_run="${WINDOW_RUN:?}"
gh workflow run module-install.yml -R "${REPO:?}" -f module=udp -f window_run="${WINDOW_RUN:?}"
gh workflow run module-install.yml -R "${REPO:?}" -f module=ingestion -f window_run="${WINDOW_RUN:?}"
```

### 9. Conferma la scheda CSV

Solo alla richiesta dell'installatore per la fase `attiva`, usa

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" attiva
```

Entra nel browser quando richiesto. Il comando verifica la politica attiva tramite API e banca, prepara la proposta con chiave stabile e rilegge la scheda. Apri nel browser l'indirizzo THS indicato. Confronta revisione, impronta e undici voci. La conferma spetta alla persona nella pagina THS. Ripeti lo stesso comando dopo la decisione. L'installazione prosegue dopo `PUBLISHED`, versione 2 e `ALIGNED`. Le evidenze restano in `$SITO/servizi`. Prima dell'apertura l'installatore richiede la decisione, la versione pubblicata e il ritiro dell'accesso di bootstrap. Chiudi il tunnel SSH quando hai finito.

Con 75 conserva gli stessi file e ripeti dopo l'attesa, anche se hai perso una risposta. Con `A5_THS_REVIEW` segui l’indicazione `esaminare revisione-*.json prima di usare --sostituisce`. Per una scheda scaduta o respinta esamina `revisione-*.json` come dato non fidato. Se il responsabile richiede una nuova preparazione dello stesso contenuto usa `attiva --sostituisce "$ID_PRECEDENTE"`. Una modifica della politica richiede una nuova revisione. [Scheda dei permessi](OUF_FINESTRA_TECNICA.md#scheda-unica-al-passo-15).

## Apertura

### 10. Apri il chatbot

Il server prepara i lettori e verifica il catalogo locale. Attendi `ACKED` e approva il piano `live` come al passo 5. Sulla postazione GitHub installa MCP. Verifica `READY`, HTTP 204 e la prova di manutenzione `SUCCEEDED`. Quando richiesto rileggi le coordinate Gateway e invia l'apertura.

```sh
gh workflow run module-install.yml -R "${REPO:?}" -f module=mcp -f window_run="${WINDOW_RUN:?}"
gh workflow run gateway-release.yml -R "${REPO:?}" -f action=open-chatbot \
  -f sourceRun="${SOURCE_RUN:?}" -f sourcePr="${SOURCE_PR:?}" \
  -f sourceCommit="${SOURCE_COMMIT:?}" -f artifact="${ARTIFACT:?}"
```

Approva l'apertura dopo la verifica interna di ricerca. Attendi `APERTO`. Con una prova ancora in corso mantieni `AVVIO` e segui lo stesso run. Il server completa l'ingresso pubblico se previsto, l'avviatore, il guardiano e il monitoraggio. Leggi il consuntivo dal clone installato.

```sh
python3 -B -m tools.site_profile.operations receipt "$SITO/servizi/live" "$STATO"
ouf-stato
ouf-certificati stato
```

Nel consuntivo controlla `receiptSha256`, le versioni e le righe `READY`, `AVVIO` e `OPEN`. Con i soli argomenti indicati il consuntivo lascia fuori le decisioni applicative e la prova di ritorno. Il campo `openingAuthorized` resta falso perché il comando fa solo una lettura. Con 75 ripeti la lettura. Con 2 confronta distinta e ricevute.

Con ingresso pubblico verifica anche `phase` in `$SITO/journal/tls-pubblico.json`. Se indica `in attesa` leggi `reason` e controlla DNS, porte e certificati. Attendi `attivo`. Da una postazione esterna apri `https://api.ouf.example/salute`. Controlla la risposta HTTP 204 negli strumenti del browser. Verifica così il certificato e la raggiungibilità di Caddy. I moduli vanno provati a parte.

### 11. Collega il chatbot della persona

Dopo una rotazione della CA interna, `aggiungi`, `chatbot` e `grafo` controllano il giornale del rinnovo, la CA attiva e le ancore del truststore. Lascia intatte le copie iniziali nell’inbox e presso l’autorità. Se il passaggio è in corso e ricevi 75, ripeti lo stesso comando. In caso di discordanza verifica `ouf-certificati stato` e la ricevuta della generazione.

Dopo l’apertura del Gateway riapri il tunnel del passo 7. Prepara `ALTRA_PERSONA` nel formato del passo 7 con username e indirizzo nuovi. Per la prova CSV scegli `titolare` e verifica il gruppo di capacità condivise. Imposta `UTENTE` allo username di questa persona.

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" aggiungi "$ALTRA_PERSONA"
python3 -I -B "$INGRESSO" "$SERVIZI" aggiungi "$ALTRA_PERSONA" --conferma "${IMPRONTA_ALTRA:?}"
```

Tra i due comandi esamina la revisione in `$SITO/servizi/persone/$UTENTE/` e imposta `IMPRONTA_ALTRA` solo se approvi. Qui trovi decisione, `identita.json` e ricevute della singola persona. Con posta fai completare l’invito e ripeti `aggiungi` con lo stesso file. Se serve la riemissione, applica il passo 7 alla ricevuta personale. Senza posta aggiungi `--senza-posta` a entrambi i comandi e segui il passo 7 usando la directory personale. Quando il comando confermato indica il file privato ed esce con 75, usa subito il login `chatbot` qui sotto per cambiare la password. Controlla il cambio con `python3 -I -B "$INGRESSO" "$SERVIZI" verifica --utente "$UTENTE"`. Il nome dell’unità include anche lo username. Ripeti la procedura per ciascuna persona.

Usa un profilo browser dedicato alla persona. Per la prima lettura basta la capacità `codelist.doubt.count`, inclusa nel ruolo `titolare` e anche in `vocabolari`. Verifica in `$SITO/servizi/live/strumenti.json` che la persona possa usare `source.values.doubts.read`. Il comando legge gli argomenti JSON da un file privato.

```sh
LETTURA=source.values.doubts.read
ARGOMENTI=$(mktemp /root/ouf-lettura.XXXXXXXX)
printf '%s\n' '{"view":"SUMMARY"}' > "$ARGOMENTI"
python3 -I -B "$INGRESSO" "$SERVIZI" chatbot --utente "$UTENTE" --strumento "$LETTURA" --argomenti "$ARGOMENTI"
```

Questa è la **prova OAuth/MCP**. Confronta il riepilogo stampato con `summary` in `chatbot.verificato.json`. Trovi i conteggi autorizzati `valueCount` e `rowCount`, senza valori delle celle. Su un sito vuoto entrambi sono zero (`DOUBTS_NONE`). Con 75 ripeti il comando. Una risposta vuota o un errore non conferma la lettura. Non serve decidere nulla in THS.

Il comando confronta i metadati OAuth con il Gateway e la politica, prepara `$SITO/servizi/persone/$UTENTE/connettore.json` e verifica il client tramite accesso personale nel browser, `tools/list` e `tools/call`. Attendi la lettura riuscita e chiudi il tunnel. Questa prova usa il ritorno temporaneo locale. Controlla `chatbot.verificato.json` nella stessa directory. Ometti `--utente` solo per la prima persona, le cui ricevute restano in `$SITO/servizi/`.

**Prova nel chatbot reale.** Completa anche questi passaggi e confronta i due conteggi a parità di persona e dati.

1. Nel pannello amministrativo del chatbot crea un connettore MCP remoto con OAuth 2.0 e client riservato. Assicurati che dal prodotto siano raggiungibili via HTTPS sia il Gateway sia IAM e che le catene TLS siano riconosciute.
2. Importa `connettore.json` nella configurazione protetta del prodotto. Se non supporta l'importazione, usa il gestore dei segreti del prodotto per trasferire `client_secret`. Non stampare il file e non incollarlo nella conversazione.
3. Usa `url` come indirizzo MCP e `issuer` per la discovery OpenID Connect. Associa `client_id` al segreto appena importato. Controlla che l'indirizzo di ritorno HTTPS mostrato dal prodotto coincida esattamente con `redirect_uri`. Se differisce, fermati e allinea la callback con il gestore IAM.
4. Seleziona Authorization Code (`response_type` uguale a `code`) e PKCE con `code_challenge_method` uguale a `S256`. Copia tutti gli ambiti di `scope`, separati da spazi, incluso `openid`. Salva.
5. Dal chatbot avvia la connessione, accedi con la persona autorizzata e completa il ritorno al prodotto. Aggiorna l'elenco degli strumenti, cerca il nome usato in `LETTURA` e richiedi la stessa lettura con gli stessi argomenti. Verifica che il chatbot mostri il risultato atteso prima di procedere.

## Collaudo

Sul server, da root nel clone installato, usa la radice della generazione. Per un nuovo terminale riprendi le variabili del passo 4.

```sh
cd "$CODICE"
python3 -I -B scripts/ouf-collaudo leggi "$SITO"
python3 -I -B scripts/ouf-collaudo prova "$SITO" --json
```

| Prova | Che cosa dimostra | Che cosa rimane |
|---|---|---|
| `leggi` | Confronta profilo e distinta con permessi, rotte, banche, certificati, produttori di token, deposito, contenitori e manutenzione. | Nessun cambiamento ai dati o ai permessi. La ricevuta va sul terminale. Salvala in custodia privata se serve. |
| `prova` | Ripete le letture. Confronta richieste permesse e negate. Verifica ruoli, sessioni, scadenze, reti e accessi al deposito. | Eventi nei registri. Su Keycloak locale crea utenti temporanei e ne controlla la rimozione. Annulla le transazioni di prova e riscrive gli stessi byte dell'oggetto sintetico. |
| Pratica privata | Prova il percorso della persona dal file alla lettura del lotto. | Restano file, pratica, decisioni, ricevute e dati acquisiti secondo la conservazione del sito. Scegli dati sintetici. |

Non eseguire due prove insieme. Attendi la scadenza reale del token. Dopo un'interruzione verifica la pulizia. Una nuova `prova` cerca prima gli utenti temporanei rimasti.

**Leggi il risultato.** Il codice 0 vale per i controlli eseguiti. Con 3 manca copertura, con 75 una dipendenza è in attesa, con 2 c’è una difformità. Controlla `provati`, `attese`, `incomplete`, `controlli` e `limiti`. Un limite dichiarato resta visibile. [Interpretazione e pulizia](OUF_COLLAUDO.md).

Senza ricevuta, `prova` lascia il percorso applicativo incompleto (3). Anche la vecchia riga `Fine` del banco attesta solo un documento. Dopo la prova della persona qui sotto, salva in un nuovo file privato `$RICEVUTA` il JSON seguente, sostituendo i campi con i dati osservati. Prendi `distinta` dalle impronte del collaudo di questo sito, `practiceRef` dalla pratica approvata e gli altri campi dalla ricerca del lotto. Copia il numero di sequenza come intero.

```json
{"distinta":"<64 cifre esadecimali>","practiceRef":"<UUID pratica>","publicationRef":"<pubblicazione>","lotId":"<UUID lotto>","sequenceNo":1,"visibleHash":"sha256:<64 cifre esadecimali>"}
```

Ripeti il collaudo con il file. Verifica la pratica visibile senza incidenti in Onboarding, l’esito e il lotto promosso in UDP e la stabilità della pratica. Se manca ancora la visibilità ripeti la lettura (75). Una discordanza dà 2. `visibleHash` è l'impronta mostrata ai lettori: cambia con chi può vedere i dati, quindi se ne controlla la forma e non si confronta con la chiave interna di UDP. Il confronto non certifica il contenuto della conversazione né le singole decisioni umane.

```sh
python3 -I -B scripts/ouf-collaudo prova "$SITO" --ricevuta-percorso "$RICEVUTA" --json
```

**Prova della persona.** Prepara un CSV con una chiave locale, due righe riconoscibili e una colonna da escludere. Usa il codice ISTAT `001272` del catalogo Comuni del kit. Conserva gli zeri iniziali e salva in UTF-8.

```csv
codice_lotto,indirizzo,comune,scarto_interno
A01,Via Inventata 1,001272,nota uno
A02,Via Inventata 2,001272,nota due
```

1. Dal chatbot chiedi di caricare e analizzare il file. Apri il selettore HTTPS di `source.file.upload`, controlla l'anteprima e conferma una volta. Se perdi la risposta chiedi lo stato con `source.file.upload.status`. Conserva gli identificativi della pratica.
2. Segui i passi proposti. Scegli `CLV/Address`, una riga per indirizzo, `codice_lotto` come chiave locale e `CLV/fullAddress` per l’indirizzo. Associa `comune` a `CLV/hasCity` e al vocabolario `https://w3id.org/italia/controlled-vocabulary/territorial-classifications/cities`. Prima di confermare verifica che il catalogo attivo risolva `001272` in Torino e che il piano includa la regola del vocabolario. Escludi la nota. La persona autorizzata controlla accessi e dati nella scheda di `/trusted-human/onboarding/` e conferma la revisione corrente. Chiedi l'esecuzione e riprendi la stessa pratica se c'è attesa.
3. Chiedi di cercare gli oggetti della sorgente con `urban.object.search`. Verifica `VISIBLE`, due righe accettate, assenza della nota e corrispondenza dei valori. Registra `sourceId`, `publicationRef`, `lotId`, `sequenceNo`, `visibleHash` e `count`. Controlla anche `heldRows`. Se la chat richiede `RECHECK`, verifica le anomalie nella scheda THS e prosegui sulla stessa revisione e ricevuta. Riapri la stessa ricerca e confronta la ricevuta. Se il conteggio cambia verifica gli scarti. Non caricare nuovamente il file.
4. Il lotto è ancora privato. Per fermarti qui chiudi la scheda. Per pubblicarlo segui la procedura separata qui sotto.

**Primo CSV pubblico su Internet.** Usa soltanto dati sintetici autorizzati. Il titolare decide nella pagina THS. Per il confronto finale salva dai dettagli di rete del browser solo i corpi JSON delle risposte indicate, senza intestazioni, cookie o esportazioni della sessione.

1. Apri sul dominio API `/trusted-human/published-data/?practice=<practiceRef>`. Controlla la pratica, le due righe e la corrispondenza di `state.bundleRef` con `publicationRef` nella risposta di `api/open-data?practice=<practiceRef>&refresh=true`. Se è già pubblicata, verifica quella versione.
2. Nella scheda Internet scegli un nome URL libero e stabile, titolo, descrizione, ufficio responsabile, tema territoriale e frequenza irregolare. Valuta destinazione territoriale, dati ad alto valore e rischi per persone e organizzazioni. Scegli solo colonne OPEN non personali, per esempio `indirizzo` e `comune` se autorizzate. Verifica intestazioni e avvisi di localizzazione. Escludi la nota interna. Se una colonna è riservata lascia invariato il suo accesso.
3. Prepara la bozza nella pagina (`api/open-data/prepare`). Conserva la ricevuta con `commandId`. Controlla `ready`, due righe, zero escluse e zero da decidere. Apri l’anteprima del file (`api/open-data/preview`, parte `FILE`). Salva la risposta completa con `nextCursor` vuoto. Confronta `draftHash` con la bozza, poi verifica intestazioni, ID, entrambi gli indirizzi, riferimenti del Comune e assenza delle note.
4. Il titolare può fermarsi. Solo se approva la scheda corrente conferma nella pagina (`api/open-data/decide`). Conserva `cardHash`, `draftHash` e la ricevuta della decisione con il suo `commandId`. Se la scheda cambia rifai l’anteprima. Se perdi la risposta aggiorna la stessa pratica prima di qualsiasi altra azione.
5. Aggiorna la scheda finché lo stato è `ACTIVE`. Salva la risposta completa di `api/open-data` con `state.published`. Da Internet in una finestra senza sessione apri l’URL pubblicato `https://<dominio API>/opendata/<nome>` e scarica `dati.csv` da quel percorso. Controlla HTTP 200 e tipo `text/csv`. Trasferisci in modo riservato sul server i due JSON e il CSV originale, file root 0600. Imposta i tre percorsi assoluti, `NOME` al nome URL e `BUNDLE` alla `publicationRef` del lotto.

Imposta `BOZZA` al `draftHash` annotato al momento della decisione.

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" internet --nome "$NOME" --bundle "$BUNDLE" --bozza "$BOZZA" \
  --stato "$STATO" --anteprima "$ANTEPRIMA" --csv "$CSV" --righe 2 --escluse 0
```

Conserva l’esito `ACTIVE`, URL, conteggi e SHA256 insieme alle ricevute. Il comando confronta intestazione e ogni cella del file scaricato con l’anteprima. Con 75 aggiorna lo stato e ripeti il controllo. Con 2 confronta versione, scarti e file prima di proseguire.

**Distribuzione dei vocabolari.** `grafo` confronta Semantic, UDP e Ingestion. Non conta le righe del lotto. Il kit standard seleziona il solo schema dei Comuni. Se la distinta seleziona altri schemi, la stessa pubblicazione deve avere una regola per ciascuno. In quel caso amplia il campione prima del caricamento. Per verificare la consegna del catalogo, sul server imposta `SOURCE` e `BUNDLE` a `sourceId` e `publicationRef` della ricevuta.

```sh
python3 -I -B "$CODICE/scripts/a5/ingresso.py" "$SERVIZI" grafo --source "$SOURCE" --bundle "$BUNDLE"
```

Il comando verifica la distinta iniziale e la ricevuta corrente `ontopia-updates/release.json`, anche dopo il rinnovo settimanale. Confronta la generazione e la pubblicazione attiva con i dati letti in Semantic, UDP e Ingestion. Cerca `Doppia lettura confermata` dopo il ritiro dei lettori. Con 75 ripeti lo stesso comando. Dopo un arresto forzato ripetilo appena possibile per ritirare eventuali privilegi residui prima della nuova lettura. I login scadono entro 30 minuti. Con 2 esamina input e generazione. [Controllo della ricevuta applicativa](../tests/integration/prova_percorso.py).

### Prova generale nel laboratorio isolato

Nel [workflow di prova](../.github/workflows/prova-generale.yml), dopo `controlla`, i lavori `funzionale` ed `estensioni` hanno laboratori separati. I comandi usati dal runner Actions sono

```sh
# Lavoro funzionale
PROVA=funzionale bash tests/integration/prova_step.sh percorso
PROVA=funzionale bash tests/integration/prova_step.sh sentinelle

# Lavoro estensioni
PROVA=estensioni bash tests/integration/prova_step.sh estensioni
```

Usali solo nel laboratorio predisposto dal workflow. Pubblicano esempi sintetici e riavviano servizi. Il pilota confronta chat, scheda THS, ricevuta UDP e file pubblici. La prova estesa controlla due fogli per formato Excel, sei termini, il riuso e una voce sconosciuta. Una voce senza corrispondenza lascia vuota la cella. Le chiavi mancanti o oltre misura tengono fuori la riga. Il CSV corretto apre una nuova pratica perché il primo profilo disabilita il versionamento. Con il selettore attivo la prova del descrittore di allegato lungo verifica il rifiuto dell’upload diretto.

Con uscita 75 ripeti il passo sullo stesso laboratorio ancora disponibile. Conserva la directory privata e la distinta. Un nuovo runner non ha lo stato precedente. Con uscita 2 verifica fase e controllo indicati da `Motivo` prima di riprendere. Per `estensioni` confronta i tempi `Percorso` con i 48 minuti interni e i 50 minuti del passo.

## Esercizio

Da root sul server verifica la piattaforma e i controlli periodici.

```sh
systemctl show ouf-accendi.service -p FragmentPath -p Result
ouf-stato
ouf-salute leggi
ouf-salute moduli
ouf-certificati stato
systemctl list-timers 'ouf-*'
```

Deve risultare `ouf-platform-start.service`. Il [vecchio avviatore](OUF_ACCENDI_SPEGNI.md) ha opzioni diverse. Verifica i timer di guardiano, salute, manutenzione MCP, certificati e OntoPiA. Controlla anche quelli per ingresso pubblico e copie se previsti.

| Operazione | Comandi in ordine | Controllo e ripresa |
|---|---|---|
| Spegnere OUF lasciando acceso il server | `ouf-spegni --prova` poi `ouf-spegni` | Attendi `PLAN_READY` e poi `SUCCEEDED`. Il fermo esplicito persiste anche al riavvio del server. |
| Accendere OUF | `ouf-accendi --prova` poi `ouf-accendi` | Attendi `PLAN_READY`. Solo l'accensione esplicita rimuove il fermo completato. Verifica `SUCCEEDED`, poi `ouf-stato`. |
| Riavviare OUF | `ouf-spegni` poi, solo a fermo riuscito, `ouf-accendi` | Controlla salute e accesso. Se compare `FERMO` o `HELD` leggi il motivo e il giornale. Conserva le ricevute. |
| Riavviare il server | `ouf-copia riavvia --con-copia` nella finestra concordata | Dopo il ritorno verifica i comandi sopra. Se il fermo era completato, accendi OUF esplicitamente. |

Per spegnere il server usa `ouf-copia spegni --con-copia`. Per fermare solo OUF puoi usare `ouf-spegni --con-copia`. Con l’opzione esplicita il comando prosegue solo se ha pubblicato una nuova copia. Senza l’opzione mostra la data della copia locale recente oppure avvisa che manca una copia verificabile delle ultime 48 ore e procede. In urgenza puoi sempre usare direttamente `systemctl poweroff` o `systemctl reboot`, senza passare dalla copia.

Lo spegnimento passa da **richiesto** durante l'attesa e il piano a **in corso** durante l'esecuzione, poi a **fermo** solo dopo il successo. Un errore porta ad **annullato**. Se il processo muore, al successivo avvio il sistema riconosce le richieste rimaste senza proprietario e le annulla. Un altro spegnimento ancora attivo conserva la precedenza. Dopo un errore verifica il motivo e usa `ouf-accendi` anche se lo spegnimento è rimasto a metà. Con 75 attendi e riprova. Non modificare i marcatori.

Il guardiano controlla le uscite inattese. Per un guasto consulta

```sh
journalctl -b -u ouf-platform-start.service -u ouf-guardian.service -u ouf-salute.service --no-pager
ouf-salute prova
```

`leggi` mostra l'ultimo riepilogo. `prova` esegue una lettura senza salvataggio o invio. `sano`, `da guardare`, `fermo` corrispondono a 0, 1, 2. Durante una manutenzione verifica la causa. 3 indica controllo incompleto. Il timer si ripete due minuti dopo il controllo precedente. Oltre sei minuti il riepilogo è scaduto.

**Avvisi.** La posta di salute parte spenta. Per attivarla nella consegna sostituisci `smtp: {}` con un oggetto come questo, usando i valori del gestore.

```json
{
  "host": "relay.example.invalid",
  "port": 587,
  "encryption": "starttls",
  "From": "salute@example.invalid",
  "To": ["presidio@example.invalid"],
  "substitute": "sostituto@example.invalid"
}
```

`substitute` è facoltativo e riceve gli stessi avvisi in copia. Con autenticazione aggiungi insieme `user` e `passwordFile`. Indica solo il percorso assoluto del file sul server, privato di root, 0600, una riga. Rendilo disponibile anche al ripristino. La connessione verifica il certificato del relay. `tls` usa TLS implicito e porta predefinita 465, `starttls` richiede il passaggio a TLS e usa di norma 587. Il parametro `port` cambia la porta.

Per attivare o modificare la posta in seguito, da root imposta `RELAY`, `MITTENTE` e `DESTINATARIO`. Il primo comando aggiorna `/etc/ouf/salute/sito.json` e abilita l’invio dal timer. Ripeti `--destinatario` per più persone. Sono disponibili `--sostituto`, `--porta`, `--cifratura tls` o `--cifratura starttls` e la coppia `--utente` e `--file-password`. Il secondo comando prova solo la posta di salute.

```sh
ouf-salute configura-posta --host "$RELAY" --mittente "$MITTENTE" --destinatario "$DESTINATARIO"
ouf-salute prova-posta
ouf-salute controlla
ouf-salute leggi
```

Verifica nella casella la ricezione, poi apertura e rientro di un avviso concordato. Con 75 ripeti la prova dopo il ritorno del relay. Se ci sono consegne pendenti attendi prima di cambiare recapito. L’accettazione SMTP non dimostra l’arrivo nella casella.

`ouf-salute controlla` salva il riepilogo, elenca i segnali per modulo e distingue 0 (letture regolari), 2 (anomalie), 3 (copertura incompleta) e 75 (attesa, ripeti lo stesso comando). Controlla il dettaglio anche quando coesistono più esiti. Il timer conferma l’esecuzione del controllo. La copertura si legge nel riepilogo. A5 installa le viste nello schema separato `ouf_health`. Una dipendenza SQL mancante rende indisponibili solo i segnali che la usano.

`ouf-salute moduli` mostra per causa conteggio e data delle attese, comprese quelle dei termini e delle analisi CSV. Una vista assente o illeggibile richiede di verificare le migrazioni e i permessi della fase salute. I lettori usano proiezioni aggregate installate da A5. La coda conserva fino a 16 consegne, con dettaglio per sette giorni. Alla soglia accorpa per causa le variazioni successive alla prima, mantenendo conteggio e stato finale. La prima resta immutata fino alla conferma. Il timer ritenta dopo 15, 30 e poi 60 minuti, al massimo due invii per ciclo. In caso di risposta persa lo stesso `Message-ID` può arrivare due volte. Il server spento richiede un controllo esterno.

**Scadenze.** Per `ouf-certificati stato` il codice 1 indica un avviso, 75 una verifica pendente. Usa per esempio `ouf-certificati spiega postgres` per identificare la riga. `ouf-certificati controlla` può rinnovare. Consulta [certificati](OUF_CERTIFICATI.md) e [rinnovo del catalogo locale](OUF_A5_SERVIZI.md#aggiornamento-settimanale-di-ontopia). Per il catalogo verifica anche `journalctl -u ouf-ontopia.service`.

## Aggiornamento

Chiedi una [copia](#copia) **prima di cambiare revisione** e prima di reinstallare. Se devi sostituire la macchina, preleva e verifica l’archivio fuori macchina prima di procedere. Su un sito esistente puoi aggiungere `--con-copia` a `installa.sh`, a `aggiorna riallinea`, a `aggiorna prepara` o a `install-ouf-a2.py apply` del profilo completo. Scegli un solo punto per evitare fermi ripetuti. Il piano resta in sola lettura. La copia non autorizza la sovrascrittura di un sito esistente.

Esempio per **Onboarding a schema invariato**. Pianifica il fermo, verifica prima una [copia fuori macchina](#copia) e conserva il predecessore. Evita altri rilasci durante il cambio. Per modifiche allo schema, nuove banche e altri tipi di prodotto consulta [rilascio di modulo](OUF_MODULE_RELEASE.md) e [verifica delle modifiche](OUF_MODULE_RELEASE_DOSSIER.md).

### Riallinea il distributore quando avanza il ramo protetto

Prima di aggiornare o ritirare un modulo confronta la revisione installata con quella qualificata sul ramo protetto. Se coincidono passa al pacchetto. Altrimenti completa le operazioni pendenti, sospendi nuovi lavori e concorda una finestra senza copie o rinnovi. Conserva clone, consegna, profilo e ricevute. Prepara una nuova consegna qualificata con i parametri originali ai passi 1 e 2. Usa una cartella separata anche sul server. Non eseguire `installa.sh`.

Sul server imposta `KIT_NUOVO` al percorso assoluto della nuova consegna privata, `IMPRONTA` alla sua impronta ottenuta separatamente, `REV` allo SHA completo approvato e `CAMBIO` a una directory nuova esterna al clone. Verifica che il clone installato sia pulito e che il bundle corrisponda alla consegna prima di eseguirne il codice.

```sh
umask 077
cd "$KIT_NUOVO"
printf '%s  SHA256SUMS\n' "${IMPRONTA:?}" | sha256sum -c - &&
  sha256sum -c SHA256SUMS || exit 2
cd "$CODICE"
test -z "$(git status --porcelain)" || exit 2
git fetch --no-tags "$KIT_NUOVO/codice.bundle" HEAD &&
  test "$(git rev-parse FETCH_HEAD)" = "${REV:?}" &&
  git switch --detach "$REV" || exit 2
python3 -B -m tools.module_release.aggiorna riallinea "$KIT_NUOVO" "$CAMBIO" --sha256 "$IMPRONTA" &&
  python3 -I -B scripts/a5/services.py checkout "${SERVIZI:?}" "$REV" &&
  python3 -I -B scripts/install-ouf-a2.py plan "$CAMBIO/distributore.json"
```

Il passo `checkout` usa il file `SERVIZI` della generazione installata. Ripristina i permessi dei file tracciati e delle loro cartelle, lascia invariati i file privati fuori indice e controlla i cinque pacchetti di `codeRoot`. Se fallisce correggi il percorso o il clone e ripeti prima del piano A2.

Controlla che il profilo conservi moduli, firme e rilasci e cambi solo `commit`. Confronta `$CAMBIO/routes.json` con `$KIT_NUOVO/ingressi/routes.json`. Dopo approvazione usa il `planSha256` in `PIANO`.

```sh
python3 -I -B scripts/install-ouf-a2.py apply "$CAMBIO/distributore.json" --plan-sha256 "${PIANO:?}" &&
  python3 -I -B scripts/install-ouf-a2.py plan "$CAMBIO/distributore.json"
```

Attendi `unchanged`. Sulla postazione usa il nuovo clone e la nuova consegna come `KIT`. Mantieni modalità e custode originali. Con `runner=false` passa al pacchetto. Solo con `runner=true` ripeti il passo 3, aggiorna anche il segreto delle rotte e sostituisci il digest autorizzato al passo 6. Il runner usa la revisione installata in A2. I media e il giornale iniziali restano invariati. Con 75 ripeti il comando interrotto con gli stessi input. Se il cambio si interrompe controlla checkout e piano prima di riprendere. Mantieni sospesi i lavori fino alla concordanza.

### Prepara il pacchetto

Sulla postazione di rilascio usa `GH_TOKEN` di sola lettura fornito dal gestore e la consegna allineata al distributore in `KIT`. Dalla pubblicazione approvata prendi gli ID numerici del run riuscito, dell'artefatto e della pull request in `RUN_CI`, `ID_ZIP` e `PR`. Imposta `COMMIT` allo SHA completo del sorgente revisionato e `DEPOSITO` a una nuova directory assoluta privata.

```sh
umask 077
python3 -B -m tools.module_release.aggiorna acquisisci "$KIT/ingressi/sito.json" onboarding "$DEPOSITO" \
  --run "$RUN_CI" --artefatto "$ID_ZIP" --pr "$PR" --commit "$COMMIT"
```

Controlla origine, tentativo, commit, albero e immagine in `verificato.json`. Trasferisci la ricevuta e lo ZIP verificato con i nomi indicati. Lo ZIP va in `$SITO/inbox` sul server, senza sostituire file discordanti. Metti la ricevuta in una cartella privata del custode e comunica separatamente l'impronta stampata della ricevuta. Con 75 ripeti il comando con gli stessi riferimenti.

### Prepara il profilo e approva il cambio

Da root sul server imposta `RICEVUTA` al file trasferito, `PIN_CI` all'impronta custodita, `USCITA` a una directory nuova per il rilascio e `FIRMA` alla directory privata delle chiavi del custode, per esempio `/opt/ouf-firma`. Conservala: a ogni accensione il server rilegge da lì la chiave pubblica. Con `SIGNATURE_BOOT_HIDDEN` la cartella è in `/root`, `/home`, `/run` o `/tmp`, che l'avvio non può leggere: scegline un'altra. Usa percorsi assoluti esterni al clone e modo 0700. Conferma `--schema-invariato` solo dopo aver verificato compatibilità e possibilità di ritorno.

```sh
cd "$CODICE"
umask 077
python3 -B -m tools.module_release.aggiorna prepara /opt/ouf-a2/profile.json "$RICEVUTA" "$USCITA" \
  --sha256 "${PIN_CI:?}" --firma "$FIRMA" --schema-invariato
python3 -I -B scripts/install-ouf-a2.py plan "$USCITA/aggiornamento.json"
```

Il generatore ricontrolla lo ZIP, mantiene i profili installati e genera `candidato.json`, `aggiornamento.json` e `richiesta-firma.json`. Alla prima esecuzione crea la coppia Ed25519 `firma` e `firma.der`. Con `SIGNATURE_BACKUP_ROOT` scegli una directory privata esterna alle radici della copia. Non includere le private nelle copie. Per un modulo già aggiornato il profilo mantiene l’ancora pubblica originale. Dopo la ricostruzione il generatore usa il giornale A5 come A2 e verifica la nuova coppia locale. Confronta la pubblica attiva in `richiesta-firma.json`. Non reimportare la vecchia privata. Per un primo rilascio usa una directory di firma nuova. La richiesta descrive la firma della futura ricevuta `READY` da parte di A2. Per riprendere usa gli stessi input. Se i file discordano riconcilia la versione prima di proseguire.

Esamina i cambiamenti del piano. Solo dopo l'approvazione imposta `PIANO` al suo `planSha256`.

```sh
python3 -I -B scripts/install-ouf-a2.py apply "$USCITA/aggiornamento.json" --plan-sha256 "${PIANO:?}"
python3 -I -B scripts/install-ouf-a2.py plan "$USCITA/aggiornamento.json"
```

Attendi `unchanged` per tutti i file. Scegli il percorso della macchina installata.

### Rilascio locale senza runner

Per un sito di produzione con `runner=false` servono la consegna originale in `/opt/$GEN-media`, il checkout allineato e A2 aggiornato come sopra. Il comando usa un solo modulo, quello di `candidato.json`. La raccolta del prodotto CI resta sulla postazione. Sul server opera da root in `$CODICE`, senza token GitHub.

1. Confronta `candidato.json` con la ricevuta verificata e controlla la richiesta di firma. La richiesta lega modulo, chiave pubblica, profilo e coordinate CI, compresa l’impronta dello ZIP. Imposta `CHIAVE` alla privata Ed25519 attiva corrispondente alla pubblica indicata, alla prima consegna `CHIAVE="$FIRMA/firma"`. Firma una volta. Questa firma sui materiali è distinta dalla decisione sul piano e dalla firma A2 della ricevuta finale.

```sh
cd "$CODICE"
umask 077
cat "$USCITA/candidato.json" "$USCITA/richiesta-firma.json"
```

```sh
TEMP=$(mktemp "$USCITA/.firma.XXXXXXXX") &&
  openssl pkeyutl -sign -rawin -inkey "${CHIAVE:?}" -in "$USCITA/richiesta-firma.json" -out "$TEMP" &&
  ln "$TEMP" "$USCITA/richiesta-firma.ed25519" && unlink "$TEMP"
python3 -I -B scripts/a5/rilascia.py "$USCITA"
```

2. Attendi la richiesta del custode con uscita 75. Leggi il piano indicato. Confronta modulo, immagini attuale e nuova, migrazione e ritorno. `AVAILABLE` indica che il predecessore è conservato. `IF_DATABASE_UNCHANGED` richiede anche la conferma della banca invariata. Solo se approvi imposta `PIANO_MODULO` all’impronta mostrata per `apply`. È diversa da `PIANO` usata per installare il profilo. Scrivi da root con gruppo root e modo 0600, senza sovrascrivere.

```sh
(umask 077; set -C; printf '%s\n' "${PIANO_MODULO:?}" > "$USCITA/rilascio-apply.sha256")
python3 -I -B scripts/a5/rilascia.py "$USCITA"
```

3. Per MCP (`none`) attendi direttamente `READY`. Solo se A2 si ferma a `GATED`, per esempio per UDP o Onboarding con `spring-flyway`, leggi `migration-plan.json` nel percorso stampato. Il servizio attende con il predecessore fermo. Il rilascio ordinario ammette solo schema invariato, senza SQL pendente e con le impronte prima e dopo uguali. Per una modifica dello schema segui [rilascio di modulo](OUF_MODULE_RELEASE.md). Se approvi questa seconda fase imposta `MIGRAZIONE` alla nuova impronta mostrata per `migrate`.

```sh
(umask 077; set -C; printf '%s\n' "${MIGRAZIONE:?}" > "$USCITA/rilascio-migrate.sha256")
python3 -I -B scripts/a5/rilascia.py "$USCITA"
```

4. Con 0 verifica la ricevuta `READY`, `ouf-rilasci`, `ouf-stato`, `ouf-salute moduli` e una lettura applicativa. Dopo un’interruzione o un’attesa ripeti **solo** `python3 -I -B scripts/a5/rilascia.py "$USCITA"` con gli stessi file. Con 75 deposita l’eventuale decisione richiesta, altrimenti attendi. Con 2 conserva tutti i materiali e leggi il motivo. `ROLLED_BACK` significa che il cambio è fallito e il motore ha ripristinato il predecessore. Verificane la salute. In caso di `HELD` senza ritorno confermato esamina il giornale prima di procedere. Non avviare un altro rilascio durante la ripresa.

### Rilascio con runner GitHub

Con `runner=true` sulla postazione GitHub avvia una volta

```sh
gh workflow run onboarding-module-release.yml -R "${REPO:?}"
```

Ripeti la registrazione assistita del passo 6 per ciascun lavoro in coda, compreso `intent` se usa il runner del server. Confronta immagine attuale, candidata e impronta del piano prima di approvare `apply`. Conserva il **digest del piano del modulo** mostrato per `apply`. È diverso da `PIANO`, usato per il profilo. Se compare `GATED` il servizio attende la fase `migrate`. Verifica che il piano rispetti lo schema previsto e approva solo la fase attesa. Attendi `READY`. Controlla `ouf-stato`, `ouf-salute moduli` e una lettura applicativa. L'avviatore ricava la versione attiva dalle ricevute firmate. Se il lavoro si interrompe, controlla il run e lo stato del modulo prima di decidere il ritorno. Il lavoro `intent` di questo workflow richiede il primo tentativo sul ramo predefinito protetto.

### Torna alla versione precedente

Dopo un errore verifica prima se la ricevuta indica già `ROLLED_BACK`. Se lo stato è incerto o `HELD`, conserva giornale e versioni e riconcilia l'esecuzione. Il ritiro volontario di un rilascio già in `READY` richiede il runner. Dalla postazione GitHub usa il digest originale del piano del modulo in `PIANO_MODULO`.

```sh
gh workflow run onboarding-module-release.yml -R "${REPO:?}" -f return_plan="${PIANO_MODULO:?}"
```

Approva `rollback` sul piano corretto. Verifica `ROLLED_BACK`, `restoredCid` e `predecessorReadiness` uguale a `UP`. Ripeti la lettura applicativa. Il ritorno cambia il programma in esecuzione. Le scritture già avvenute restano nella banca. Per gli altri quattro moduli esistono i workflow `semantic-module-release.yml`, `udp-module-release.yml`, `ingestion-module-release.yml` e `mcp-module-release.yml`. Usa il rispettivo profilo e la stessa opzione `return_plan`.

## Copia

Di norma le copie sono **su richiesta**. Imposta `backupRecipient` nella consegna e lascia `backupNightly` a `false`. Senza chiave il sito funziona, ma non può cifrare una nuova copia. Chiedila quando serve e prima di riavviare il server, reinstallare o aggiornare. **La copia richiede un fermo.** Concordane la durata. Il server riaccende i servizi e verifica i campioni prima di pubblicare la copia. La destinazione è `/var/backups/ouf-a5`. Prima della prima conferma esterna le copie si accumulano. In seguito il server conserva le ultime tre e l'ultima confermata se è più vecchia.

Sul server da root, per la prima prova concordata, esegui

```sh
cd "$CODICE"
ouf-copia salva
```

Il comando usa il profilo installato e non chiede conferme. `ouf-salute leggi` indica «copie su richiesta» e la data UTC dell’ultima copia locale oppure la sua assenza. Annota `folder`, `pin` e `revision`. Controlla che la copia sia nuova. In caso di rinvio o interruzione verifica prima la riaccensione.

```sh
journalctl -u ouf-salvataggio.service -u ouf-salvataggio-ripresa.service --no-pager
```

Con `ATTESA copertura incompleta` il giornale elenca le unità mancanti. La ripresa automatica riprova quelle unità e verifica che siano attive. Controlla `journalctl -u ouf-salvataggio-ripresa.service` e lo stato delle unità indicate. Attendi la conferma prima di usare la copia.

**Solo per attivare in futuro la copia notturna**, usa `backupNightly: true` con `backupRecipient` in una nuova consegna oppure esegui `ouf-copia programma` da root sul sito già predisposto con la chiave. Controlla che `systemctl is-active ouf-salvataggio.timer ouf-salvataggio-controllo.timer ouf-salvataggio-riaccendi.path` dia tre righe `active`. Il server programma la copia alle 02:30 locali e il controllo ogni ora. Il prelievo sul PC richiede un’attivazione separata. I timer già abilitati su vecchie installazioni restano da verificare separatamente.

Solo il servizio programmato riprova dopo 15 minuti per gli esiti 75 e 76. Con 76 controlla se la copia locale di OntoPiA è in fase di cambio o è cambiata durante i controlli. Conserva i parziali e lascia lavorare la ripresa. Per un errore persistente verifica spazio e operazioni concorrenti prima di programmare un altro fermo.

**Fuori macchina**, sul PC del custode nel clone fidato, usa l’alias SSH del custode con le tre autorizzazioni sudo del passo 6. Imposta `CARTELLA` e `PIN` ai valori `folder` e `pin` annotati sul server. `COPIE` è una cartella dedicata esistente. `IDENTITA` è il percorso della chiave privata esterna. Imposta `GEN` anche qui.

```sh
GEN=enteuno
python3 -I -B scripts/a5/ripristina.py controlla-postazione "$ALIAS" "$GEN" "$COPIE" "$IDENTITA"
python3 -I -B scripts/a5/ripristina.py preleva "$ALIAS" "$GEN" "$COPIE" "$IDENTITA" --attesa "${CARTELLA:?}" "${PIN:?}"
```

Per il primo controllo serve una copia pubblicata. Su Linux usa 0700 per la cartella e 0600 per la chiave esterna. Il controllo verifica SSH, esportazione, spazio e apertura dell’inventario cifrato senza confermare il prelievo. Il prelievo manuale confronta cartella e PIN prima del trasferimento. Se cambia la copia, verifica di nuovo i riferimenti sul server. Il programma verifica le impronte, apre gli archivi e controlla la generazione prima della conferma. La prova di apertura passa solo su ingresso standard. Il prelievo programmato usa `--ultima` e segue l’ultima copia della generazione. In caso di interruzione ripeti il prelievo. Con `CARTELLA` uguale a `folder` e `PIN` uguale a `pin` custodito separatamente, verifica anche la copia locale.

```sh
python3 -I -B scripts/a5/ripristina.py verifica "$COPIE/$CARTELLA" "$IDENTITA" "$PIN"
```

Attendi `"OK"`. Conserva insieme i tre file `manifest.json`, `host-files.age` e `docker-inventory.age`. Conserva a parte anche il clone completo alla revisione indicata, la chiave e le istruzioni per la rete. Sul server verifica la conferma con

```sh
python3 -I -B scripts/a5/ripristina.py controlla --attesa "${CARTELLA:?}" "${PIN:?}" &&
  ouf-salute leggi
```

Confronta `folder` e `pin` restituiti con quelli annotati. Il codice 75 rinvia il controllo. Attendi e ripeti con gli stessi riferimenti. Senza `--attesa` il controllo orario verifica la conferma più recente. `OFFHOST_OVERDUE` richiede di verificare la prima conferma o l'età di copia e conferma. La soglia è 48 ore. Ripetere la verifica locale non ringiovanisce una copia.

**Prelievo automatico facoltativo.** Per le sole copie su richiesta fermati alla verifica precedente. Se era già programmato il vecchio comando con il percorso remoto, conserva la configurazione precedente e sostituiscila con quella della nuova revisione. Su Linux disattiva il timer utente e archivia fuori dalla directory delle unità i due file `ouf-prelievo-$GEN.service` e `ouf-prelievo-$GEN.timer` dopo averne verificato la proprietà. Su Windows esporta e ritira la precedente attività `OUF-prelievo-$Generazione`.

Su Windows il custode può programmare il prelievo delle 07:30 dalla propria sessione PowerShell. Definisci le variabili con gli stessi valori del prelievo singolo. L'attività richiede la sessione dell'utente. Se il PC era spento, controlla il recupero del prelievo all'accesso successivo.

```powershell
python -I -B scripts/a5/ripristina.py programma-prelievo "$AliasSSH" "$Generazione" "$Copie" "$Identita"
```

Su Linux, dalla sessione del custode con systemd utente, esegui

```sh
python3 -I -B scripts/a5/ripristina.py programma-prelievo "$ALIAS" "$GEN" "$COPIE" "$IDENTITA"
systemctl --user list-timers "ouf-prelievo-$GEN.timer"
journalctl --user -u "ouf-prelievo-$GEN.service"
```

Controlla `Prelievo programmato alle 07:30` e la prima esecuzione. Il timer persistente recupera un appuntamento perso al ritorno del gestore utente. Per l’esecuzione senza login serve un gestore utente attivo anche fuori sessione. [Conservazione, controlli e ripresa](OUF_CAPTURE_AND_REBUILD.md#pc-del-custode).

## Ricostruzione

1. Isola il vecchio server. Evita che le due macchine ricevano scritture. Per una prova usa una rete separata anche dopo la riapertura automatica.
2. Prepara una nuova Debian 13 amd64 pulita con Python 3.13, Git, age, GNU tar, OpenSSL, nftables, systemd, `ip` e ora sincronizzata. Riproduci nome, indirizzo, DNS e risoluzione locale della consegna. Devono essere disponibili gli identificativi utente e gruppo originari. Prevedi spazio per estrarre l'archivio e destinazioni sul filesystem della radice con attributi estesi.
3. Da root usa il clone completo pulito della revisione `revision`, esterno alle directory da ripristinare. Monta temporaneamente il supporto privato. `COPIA` è il percorso assoluto della cartella verificata. `IDENTITA` indica il file privato protetto con modo 0600. Usa il `PIN` conservato separatamente. Il file della chiave, il programma age e lo script del clone devono essere file regolari di root con un solo collegamento. Tutte le cartelle superiori devono appartenere a root e impedire la scrittura a gruppo e altri. Evita collegamenti simbolici.

4. Con IAM esterno leggi `rescue.iam` nel manifesto verificato. Per catena e certificato, conserva a parte i file con `external=true` e ripristinali ai percorsi originali prima del controllo. Le impronte dei file inclusi vengono confrontate durante la lettura dell'archivio. Il ripristino ricontrolla entrambi i file prima di avviare i servizi.

```sh
git rev-parse HEAD
python3 -I -B scripts/a5/ripristina.py controlla-destinazione "$COPIA" "$IDENTITA" "$PIN"
python3 -I -B scripts/a5/ripristina.py ripristina "$COPIA" "$IDENTITA" "$PIN"
```

Controlla la distinta `rescue` di `manifest.json`. Indica revisione, impronta del destinatario, chiavi pubbliche di verifica e materiali inclusi, esterni o da rigenerare. Le private di firma precedenti restano escluse. Il ripristino genera quelle nuove. Per le copie precedenti usa la relativa revisione e il comando `verifica`.

`controlla-destinazione` apre i due archivi e controlla codice, sistema, nome, rete, ora, account, percorsi e spazio prima di creare il giornale. Verifica a parte il supporto per attributi estesi e la disponibilità dell’eventuale IAM esterno. Confronta la revisione prima di procedere. Attendi `"OK"` per ciascun comando Python. La ricostruzione recupera motore, dati, codice, configurazione, identità locali e giornali. Controlla i servizi e i campioni presenti nella copia prima di riaprire gli ingressi. I campioni assenti alla cattura non sono provati.

Se si interrompe lascia clone, copia e identità agli stessi percorsi. Rimonta il supporto se richiesto. Dopo l'attivazione della ripresa il servizio riparte dal giornale. Con copertura incompleta verifica le unità elencate e attendi la ripresa automatica prima di considerare conclusa la ricostruzione. Per un arresto prima di quella fase correggi la causa e ripeti con gli stessi input. Non eseguire anche l'installazione iniziale.

```sh
journalctl -u ouf-salvataggio-ripresa.service -b --no-pager
ouf-stato
ouf-salute leggi
systemctl list-timers 'ouf-salvataggio*'
```

A conclusione smonta il supporto privato. Verifica login, chatbot e lettura del lotto già annotato. Controlla le scadenze. Ripristina separatamente l’accesso SSH e i file esterni per il prossimo rinnovo TLS. Controlla la continuità delle firme prima del prossimo rilascio. Registra il runner con un nuovo token quando serve. Effettua una nuova copia e aprila sul PC. [Perimetro del recupero](OUF_CAPTURE_AND_REBUILD.md#perimetro).

## Esclusioni

* Le banche nascono vuote. Il trasferimento dei dati di un sito precedente richiede un lavoro separato.
* L'installazione prepara un catalogo locale OntoPiA. La ricerca diretta su fornitori esterni resta spenta. L'aggiornamento settimanale della copia richiede accesso alla fonte.
* Il percorso iniziale riguarda file e acquisizioni esplicite. Restano fuori l'importazione dai gestionali, l'esecuzione periodica, la sostituzione di un CSV pubblicato e i collegamenti fra elenchi. Il ritrattamento richiede un permesso separato.
* I servizi per i dati pubblici sono predisposti. L'apertura del chatbot lascia i dati privati fino alla decisione del titolare.
* L'ente fornisce il prodotto di chat, le persone, il relay di posta, la custodia esterna e il controllo di raggiungibilità dall'esterno. La copia locale da sola non dimostra il recupero su un'altra macchina.

Per la selezione della tua revisione consulta [le funzioni iniziali](../tools/site_profile/first_features.py). [Stato del progetto](STATE.md) raccoglie verifiche e lavori ancora aperti.

## Glossario

| Nome | Significato |
|---|---|
| Generazione | Insieme di servizi, banche e materiali di una installazione. |
| Distinta | Elenco verificabile di cosa installare. `draft` precede le banche, `created` ne include le ricevute, `live` comprende il catalogo confermato. |
| Impronta, digest, pin | Valore usato per confrontare un file o un piano con la versione approvata. |
| Runner e run | Il runner esegue un lavoro GitHub. Il run identifica un'esecuzione del workflow. |
| IAM, Keycloak, realm | Gestore delle identità, programma usato localmente e ambito in cui sono registrati utenti e ruoli. |
| Gateway, Caddy | Il Gateway smista le richieste autorizzate. Caddy gestisce l'ingresso HTTPS pubblico. |
| THS, HUMAN | Pagine riservate e persona che prende una decisione con il proprio accesso. |
| MCP | Protocollo e servizio con cui il chatbot usa gli strumenti di OUF. |
| Onboarding, Semantic, Ingestion, UDP | Preparano la pratica, propongono i significati, eseguono l'acquisizione e rendono interrogabili gli oggetti nel grafo. |
| SeaweedFS | Deposito dei file e degli oggetti del sito. |
| Ricevuta, giornale | Prova di un esito e sequenza delle operazioni che permette di riprendere. |
