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
| Memoria e disco | Con i valori iniziali e Keycloak locale servono 15.744 MiB visibili al processo, 15.936 con Caddy. Sono inclusi 2.048 MiB di riserva e il minimo di 1.024 per PostgreSQL. Lascia margine per il carico. Il calcolo considera anche i limiti della macchina virtuale o del gruppo di processi. |
| Postazione Linux con clone completo pulito, Git, Python 3.12 o successivo, JDK 21, `gh` autenticato e SSH | Il workflow raccoglie i materiali con accesso ai repository e ai lavori di compilazione. Importazione e controllo locale usano il kit estratto senza Docker né accesso ai produttori. Per registrare il runner serve un alias SSH amministrativo verificato, senza richieste interattive. |
| Custode delle copie con postazione indipendente, Python, age, SSH e SCP | La chiave privata resta separata dalla consegna. Il custode verifica che la copia si apra fuori macchina. Prevedi un disco cifrato. |

Non c'è una capacità disco universale. Misura su una macchina di prova lo spazio della consegna, della seconda copia locale dei materiali, delle immagini estratte, dei dati e dei giornali. Aggiungi crescita, copie conservate e spazio per un'altra copia completa più 2 GiB liberi. Per ricostruire serve spazio anche per l'estrazione. [Calcolo della memoria](../tools/site_profile/postgres.py) · [Limiti dei servizi](OUF_SERVICE_SELF_RECOVERY.md) · [Controlli della macchina](../scripts/a5/machine.py).

**Accesso da Internet.** Fai puntare i due nomi pubblici dei servizi all'ingresso del sito. Predisponi TCP 80 e 443 e le regole del filtro esterno. Per `tls.profilo=acme` Caddy richiede e rinnova i certificati. Servono DNS e HTTPS in uscita. Per `catena-fornita` l'ente prepara sul server due file PEM separati, catena valida per entrambi i nomi e chiave privata protetta. Nei parametri vanno solo i percorsi assoluti. L'ente dovrà fornire anche i rinnovi. Il profilo `interno` è riservato al laboratorio. Usa la CA interna sui dispositivi autorizzati e la porta 8443 per IAM. [Profili e diagnosi TLS](OUF_A5_TLS_PUBBLICO.md).

**Account.** Il custode Linux e il runner devono avere due nomi nuovi e distinti. Li crea l'installatore. Mantieni un accesso amministrativo indipendente. Per un sito operativo servono il repository di distribuzione con ramo predefinito protetto, l'ambiente GitHub `ouf-vps-privileged`, i revisori autorizzati e chi registra i runner. Prepara una persona amministratrice dei permessi e una persona per la prova applicativa. Chiedi al gestore del chatbot il suo indirizzo HTTPS di ritorno OAuth esatto e verifica che supporti un client riservato con PKCE S256.

### Scegli il gestore delle identità

La consegna automatica installa **Keycloak locale**. PostgreSQL ospita le cinque banche applicative e quella delle identità. Per questa scelta prosegui alla [versione](#versione).

**IAM esistente.** Decidilo prima della raccolta. La consegna automatica imposta sempre `keycloak-ouf`. Per `existing-iam` serve una preparazione separata. Il gestore IAM deve fornire un servizio compatibile, i client, i ruoli, la fiducia TLS, un profilo e una fotografia corrente. Da un checkout fidato, indicando con `PROFILO` e `OSSERVATO` i due JSON privati e con `RICEVUTA` un nuovo file privato, esegui

```sh
umask 077
python3 -B -m tools.iam_profile plan "$PROFILO" "$OSSERVATO"
python3 -B -m tools.iam_profile receipt "$PROFILO" "$OSSERVATO" > "$RICEVUTA"
python3 -B -m tools.iam_profile gate "$PROFILO" "$OSSERVATO" "$RICEVUTA"
```

Il piano elenca le differenze. Il gestore applica le aggiunte autorizzate e ripete la lettura prima di produrre la ricevuta. Occorre `VERIFIED`, con lo stesso emittente e la stessa installazione. In caso di `HELD` verifica il codice e riallinea le letture. Devono risultare già applicate anche le aggiunte per i CSV.

Sul server, da root nel clone fidato, puoi ottenere i due modelli con

```sh
python3 -I -B scripts/a5/machine.py modello
python3 -I -B scripts/a5/services.py modello
```

**Fermati qui se manca la consegna dedicata.** I modelli richiedono pacchetti, immagini, materiali del sito, riferimenti ai client e profili privati già coordinati. Manca un compositore equivalente a quello per Keycloak. L'ente cura l'ingresso HTTPS e il recupero del gestore esterno. Il profilo Caddy integrato richiede Keycloak locale.

Se hai la [consegna separata](OUF_A5_SERVIZI.md#preparare-la-consegna), usa i percorsi assoluti dei due JSON privati in `MACCHINA` e `SERVIZI`. Da root sul server esegui

```sh
python3 -I -B scripts/a5/machine.py controlla "$MACCHINA"
python3 -I -B scripts/a5/machine.py prepara "$MACCHINA"
```

Dopo `Macchina preparata` carica gli archivi verificati e completa il profilo con i dati di `machine.json` come indicato nella [procedura separata](OUF_A5_SERVIZI.md#esecuzione-e-ripresa). Il gestore predispone una sessione di lettura con `kcadm.sh` per il controllo delle sessioni iniziali. Esegui

```sh
python3 -I -B scripts/a5/services.py controlla "$SERVIZI"
python3 -I -B scripts/a5/services.py prepara "$SERVIZI"
```

Attendi `Avvio e guardiano abilitati`. Con 75 soddisfa la richiesta e ripeti lo stesso `prepara` della fase in corso. Con 2 correggi la causa. Segui i passi dal 5 per le decisioni comuni usando i percorsi del tuo profilo. La procedura separata richiede anche di organizzare le copie. Il resto della guida descrive la consegna automatica.

## Versione

Sulla postazione di preparazione controlla la revisione scelta.

```sh
git rev-parse HEAD
git status --porcelain
git rev-parse --is-shallow-repository
```

Confronta il primo risultato con il commit approvato. Il secondo deve essere vuoto, il terzo `false`. Le righe `runs` di [prova-generale.json](../tests/integration/prova-generale.json) identificano i prodotti. Se manca un artefatto o compare `SCADUTO`, serve una nuova pubblicazione qualificata e una revisione aggiornata della selezione.

**Kit di versione.** Per conservare anche la consegna server, usa il riferimento Git approvato in `RIF`. Prima controlla se esiste già il kit di quel commit.

```sh
gh workflow run kit-versione.yml --ref "$RIF"
```

Il controllo preliminare cerca i cinque moduli, le prove MCP, M8, il bundle Gateway pubblicato e SeaweedFS. Se un prodotto manca, è scaduto o ha impronta diversa, fai correggere la selezione prima della raccolta. In Actions attendi il successo di `registra` e `verifica`. Conserva l'artefatto `kit-<commit>` fuori da Actions e l'impronta di `SHA256SUMS` in custodia separata. Il workflow imposta sette giorni di conservazione. Il secondo lavoro ricompila senza rete. Se si interrompe segui [raccolta, verifica e ripresa del kit](OUF_KIT_VERSIONE.md). Il suo `--prepara` crea un banco di laboratorio.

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
  python3 -I -B scripts/a5/consegna.py modello produzione > "$PARAMETRI.part" 2> "$LAVORO/origini.txt" &&
    mv -n "$PARAMETRI.part" "$PARAMETRI"
fi
```

`funzioni` stampa le scelte `ON` e `OFF`. Leggi `origini.txt` per la provenienza di ogni campo, compresi quelli annidati. Il modello di produzione ha i campi specifici del sito da completare e gli ID da sostituire. Per una prova isolata usa `modello laboratorio`. Se il file esiste, riprendi quello in corso.

| Campi | Da chi prenderli |
|---|---|
| `ambiente`, `runner`, `generation`, `custode`, `runnerAccount` | Per il sito usa `produzione`, il booleano `true`, un nome nuovo e i due account concordati. Il custode locale `laboratorio` senza runner vale solo per una prova isolata. `windowHours` è un numero intero positivo. Regola solo la finestra locale. |
| `zone`, `dnsName`, `address`, `subnet`, `storageSubnet`, `etcdSubnet`, `tls` | Piano di rete e certificati. Con `zone` uguale a `ouf.example` i nomi predefiniti sono `api.ouf.example` e `iam.ouf.example`. |
| `deploy` | Dall'amministratore GitHub ottieni repository, ramo, ID numerici del repository, dell'ambiente e dei revisori. Sostituisci tutti gli ID di prova. |
| `tenant`, `realm`, `admin`, `adminRole`, `operatorRole`, `callback` | Gestori IAM e chatbot. Distingui l'account di amministrazione Keycloak dal ruolo della persona che decide i permessi. |
| Uffici, editore, contatti, catalogo, `decisionRef`, `ontopia`, `rawRetentionDays` | Il responsabile dell'ente indica dati, durata di conservazione di almeno 90 giorni, decisione sulla copia del catalogo e fonte degli aggiornamenti. |
| `observer`, `semanticService`, `postgres` | Nomi tecnici concordati con il gestore della banca. Per il dimensionamento automatico usa `{}`. Il programma crea il lettore temporaneo del catalogo. |
| `backupRecipient` | Aggiungi la chiave **pubblica** age del custode. Senza questo campo le copie restano spente. |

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

Correggi insieme i campi segnalati e ripeti fino a `Parametri verificati`. Il controllo locale non prova DNS o risorse della macchina.

### 2. Importa e controlla

Torna alla radice del clone pulito della stessa revisione. Imposta `VERSIONE` alla directory estratta del kit verificato, `IMPRONTA_VERSIONE` alla somma di `SHA256SUMS` custodita separatamente. Scegli per `KIT` una directory nuova, esterna a `VERSIONE`.

```sh
python3 -I -B scripts/a5/consegna.py importa "$PARAMETRI" "$VERSIONE" "$KIT" --sha256 "${IMPRONTA_VERSIONE:?}"
python3 -I -B scripts/a5/consegna.py controlla "$KIT"
```

Confronta le impronte della consegna stampate dai due comandi. L'importazione verifica tutti gli oggetti prima di copiarli e compone `installa.sh`, `macchina.json`, `servizi.json`, la guida e `ingressi/`. Per riprendere conserva la cartella nascosta accanto alla destinazione e ripeti lo stesso comando con gli stessi parametri. Con 75 attendi. Con 2 correggi la causa. Se devi cambiare i parametri, scegli una destinazione nuova e ripeti l'importazione dalla stessa versione. Non occorre eseguire `raccogli`. Conserva solo l'impronta della consegna definitiva.

Sul PC del custode, dalla stessa revisione, `KIT` indica la copia della consegna e `IDENTITA` il file privato age esterno alla cartella.

```sh
python3 -I -B scripts/a5/ripristina.py verifica-prelievo "$KIT" "$IDENTITA"
```

Attendi `Destinatario del kit verificato`. Se il confronto fallisce correggi il destinatario prima di ricomporre.

Trasferisci la cartella intera al server per il canale amministrativo dell'ente. Comunica separatamente l'impronta al sistemista.

### 3. Collega il repository al server

Per il runner GitHub, dalla postazione di preparazione esegui

```sh
python3 -I -B scripts/a5/consegna.py github "$PARAMETRI" --consegna "$KIT"
```

Il comando fa solo letture. Controlla commit sul ramo predefinito protetto, ID, ambiente, revisori, `OUF_RUNNER_LABEL`, `OUF_INSTALL_ROUTES_SHA256` e presenza di `OUF_INSTALL_ROUTES`. Fai eseguire dall'amministratore i comandi correttivi mostrati, poi ripeti fino a `configurazione leggibile coerente`. Per una consegna nuova riallinea anche il segreto già presente usando il comando indicato. Il file `ingressi/routes.json` va passato integralmente su ingresso standard. GitHub nasconde il contenuto del segreto. Solo il lavoro [intent](../.github/workflows/module-install.yml) confronta i byte.

## Installazione

### 4. Controlla la macchina e avvia

Sul server, da root, nella cartella privata ricevuta, imposta `IMPRONTA` al valore custodito della **consegna**. L'impronta del kit di versione è diversa.

```sh
cd /root/consegna
printf '%s  SHA256SUMS\n' "${IMPRONTA:?}" | sha256sum --check
sha256sum --strict --quiet -c SHA256SUMS
sh installa.sh --piano-postgres
```

Entrambi i controlli devono uscire con 0. Cerca `Piano PostgreSQL`. Confronta `reservedMiB`, `values` e `reasons` con le risorse disponibili. Questa opzione si ferma prima dell'installazione. Se manca memoria aumenta le risorse e ripeti il piano. Se cambia la consegna verifica da capo le impronte.

```sh
sh installa.sh
```

Il programma verifica nuovamente la consegna, prepara pacchetti, utenti, motore, reti, autorità e materiali locali. Installa il codice, carica le immagini e avvia i servizi per fasi. Vedrai `Fase` e il nome della fase corrente. Per seguire il lavoro apri una seconda console root.

```sh
GEN=enteuno
SITO="/srv/$GEN"
CODICE="/opt/$GEN-deploy"
MEDIA="/opt/$GEN-media"
SERVIZI="$MEDIA/servizi.json"
STATO=/opt/ouf-a2/state
journalctl -u ouf-salvataggio-ripresa.service -b --no-pager
```

* **75** indica attesa. Leggi anche le righe precedenti a `In attesa del servizio o della ricevuta`. Distingui una decisione, un runner e un servizio ancora in avvio.
* **2** richiede una correzione. Conserva la prima causa, la fase e il giornale `$SITO/journal/servizi.json` quando presente. Se il controllo iniziale è fallito prima dell'installazione, correggi e ripeti quel controllo.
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

La stessa modalità vale per le richieste successive di deposito di un'impronta. I file devono essere root, modo 0600. Se un file esiste già confronta il piano e l'esito precedente. Non sovrascriverlo. Il programma riprende, ricalcola l'impronta e applica il piano. In laboratorio con runner locale attendi le richieste `Custode laboratorio` al posto dei lavori GitHub. Anche lì rimangono le decisioni delle persone.

### 6. Crea le banche e l'accesso riservato

Per il primo lavoro attendi la fase `runner` dopo l'approvazione A2. Controlla `next` come al passo 5. Avvia il workflow indicato una sola volta e, appena il lavoro è in coda, registra il runner come descritto qui sotto. Per ogni fase successiva dello stesso run ripeti **solo la registrazione** dopo l'eventuale approvazione. La macchina riprende l'installazione in automatico.

Sulla postazione GitHub, nel clone di distribuzione, usa il ramo predefinito protetto alla revisione della consegna. Se `next` indica `d213-databases.yml` e non c'è già un run da riprendere, imposta `END` alla fine approvata in UTC, formato `AAAA-MM-GGThh:mm:ssZ`. Per gli invii successivi segui `Prossimo passo` e `Comando per il responsabile autorizzato`.

```sh
gh workflow run d213-databases.yml -f until="${END:?}"
```

**Registrazione assistita.** Sulla postazione GitHub usa `ALIAS` per la connessione SSH root al server. Serve un account GitHub autorizzato a registrare runner del repository. Leggi l'ID in Actions o con `gh run list`, verifica il run appena inviato e imposta `RUN` a quell'ID.

```sh
gh run list --json databaseId,workflowName,headSha,status
python3 -I -B scripts/a5/consegna.py runner "$KIT" --run "${RUN:?}" --ssh "${ALIAS:?}"
```

Controlla run, tentativo, workflow, ID e fase del lavoro stampati. Il comando cerca un solo lavoro compatibile, riconosce un runner già attivo e passa il token di registrazione direttamente al server per SSH. Il runner è effimero e serve la coda dell'etichetta. GitHub decide l'assegnazione effettiva. Con 75 verifica coda, approvazioni e connessione, quindi ripeti con lo stesso run. Con 2 verifica configurazione, archivio e stato A2. Non inviare un altro workflow per riprovare la registrazione.

Confronta il riepilogo di `plan` con la distinta, il trasporto, il Gateway e la scadenza. Approva `apply` sulla stessa impronta. Attendi `READY` e poi `CREATED` per le cinque banche. Imposta `WINDOW_RUN` all'ID numerico di questa esecuzione. Mantieni lo stesso account per i lavori che ne dipendono.

Sul server il programma prepara `created`. Esamina il nuovo piano come al passo 5. Alla richiesta IAM controlla `iam-additions.json` e `authorization.json` in `$SITO/servizi/draft`. Dopo l'approvazione deposita l'impronta richiesta in `$SITO/servizi/iam.sha256`. Il programma prepara la banca di Keycloak, importa ruoli e client, verifica l'emittente e avvia i servizi di accesso.

Sulla postazione GitHub installa Onboarding. Attendi `READY`. Poi attiva il Gateway in `AVVIO`. Per il secondo comando copia i valori di `sourceRun`, `sourcePr`, `sourceCommit` e `artifact` da `next.inputs` nelle rispettive variabili. Sono quelli del pacchetto Gateway.

```sh
gh workflow run module-install.yml -f module=onboarding -f window_run="${WINDOW_RUN:?}"
gh workflow run gateway-release.yml -f action=release -f window_run="${WINDOW_RUN:?}" \
  -f sourceRun="${SOURCE_RUN:?}" -f sourcePr="${SOURCE_PR:?}" \
  -f sourceCommit="${SOURCE_COMMIT:?}" -f artifact="${ARTIFACT:?}"
```

In `AVVIO` si amministrano i permessi. Chatbot e pagine complete restano chiusi. Se compare una richiesta di revisione separata del Gateway, verifica le differenze nella [procedura tecnica](OUF_FINESTRA_TECNICA.md#gateway-privato-al-passo-11).

**In caso di interruzione, per tutti i lavori GitHub** leggi prima il run in Actions. Se esiste già usa il suo ID in `RUN`. La seconda riga vale solo per un esito `RETRY` dello stesso piano ancora valido.

```sh
gh run view "${RUN:?}"
gh run rerun "${RUN:?}" --failed
```

Se il lavoro è in coda, controlla il runner. Con stato incerto, rifiuto o finestra scaduta conserva ricevute e giornali e fai verificare gli effetti. Non inviare un duplicato. [Decisioni della finestra](OUF_FINESTRA.md).

## Permessi

### 7. Fai entrare la prima persona

**Intervento del gestore IAM.** L'importazione lascia vuoto l'elenco delle persone. Il custode consegna al gestore IAM l'accesso amministrativo creato durante la [preparazione di Keycloak](../tools/site_profile/keycloak.py). Nel realm scelto crea o associa una persona abilitata. Assegna `tenant_id` uguale a `tenant`, `ouf_actor_type` uguale a `HUMAN` e il ruolo di realm indicato da `roles.amministratore` in `$SITO/servizi/created/authorization.json`. Per la prova del file assegna alla persona incaricata il ruolo indicato da `roles.titolare`. È la stessa persona che deve confermare la pratica. Per gli eventuali dubbi sui vocabolari serve `roles.vocabolari`. Concorda le assegnazioni con l'ente.

Da una postazione amministrativa che raggiunge gli ingressi **interni** e riconosce la CA della generazione, apri nel browser `https://api.ouf.example/trusted-human/authorization/`. Il percorso di login è `/oauth2/authorization/ouf-ths`. Attendi il ritorno a `/login/oauth2/code/ouf-ths` e la pagina dei permessi. Se il login non riesce verifica nome, catena, realm, ruolo e ritorno. Con Caddy l'ingresso Internet arriva **dopo** le decisioni. Predisponi prima con il gestore di rete il percorso amministrativo verso i nomi interni indicati in `ingressi/hosts`.

### 8. Pubblica i permessi iniziali

**Punto manuale.** Serve un amministratore con trasporto HTTPS autenticato per le richieste indicate dal programma. Occorrono un servizio PostgreSQL di sola lettura sulla nuova banca Onboarding e una lettura IAM corrente. Il lettore automatico del catalogo Semantic ha un altro scopo. Il repository contiene un esecutore per identità fittizie di laboratorio. Sul sito reale manca un comando equivalente per queste operazioni.

Nel clone fidato su una postazione amministrativa con accesso alla distinta `created`, imposta `BATCH` a quella directory e `LETTURA` al servizio libpq fornito dal gestore della banca, con verifica TLS completa. In una directory privata esistente `PRIVATO` salva la fotografia e la proiezione IAM fornita dal gestore come `iam.json`. Per il formato IAM vedi [i campi restituiti dal lettore di laboratorio](../tests/integration/site_authorization_iam.py).

```sh
umask 077
psql -XwqAt -v ON_ERROR_STOP=1 -d "service=${LETTURA:?}" -f tests/integration/site_authorization.sql > "${PRIVATO:?}/banca.json"
python3 -B -m tools.site_profile.authorization_step "$BATCH" "$PRIVATO/banca.json" "$PRIVATO/iam.json" \
  --journal "$PRIVATO/authorization.wait"
```

Il programma stampa la prossima azione. Non invia le richieste. Aggiorna entrambe le letture dopo ogni operazione. In caso di risposta persa rileggi lo stato prima di decidere.

1. Per `REGISTER` invia con il client amministrativo una POST per ciascun elemento di `bodies` al `path` restituito. Per `CREATE_DRAFT` invia la POST con `body`. Il client delle pagine deve ottenere insieme `authorization.bootstrap` e `authorization.policy.admin`.
2. Per `HUMAN_PUBLISH` la persona verifica la bozza e la sua impronta prima della pubblicazione. Conserva l'intestazione `If-Match` indicata. Verifica la politica attiva alla versione 1.
3. Per `REMOVE_TEMPORARY_SCOPE` il gestore IAM rimuove `authorization.bootstrap` dal client indicato. Per `CLOSE_BOOTSTRAP_SESSION` chiude tutte le sessioni di quel client. Verifica che il permesso temporaneo sia assente e che il client non abbia sessioni aperte. Conserva la lettura IAM. Attesta `bootstrap` sul server con l'impronta richiesta per `human-bootstrap.sha256`. Attendi la verifica prima di aprire un'altra sessione. Dopo la chiusura il comando del passo 8 senza `--active` può rispondere `RETRY`. Per procedere serve la lettura del passo 9.
4. Sulla postazione GitHub esegui in ordine i tre lavori seguenti. Attendi ogni volta la richiesta dell'installatore e la ricevuta `READY` prima di passare al successivo.

```sh
gh workflow run module-install.yml -f module=semantic -f window_run="${WINDOW_RUN:?}"
gh workflow run module-install.yml -f module=udp -f window_run="${WINDOW_RUN:?}"
gh workflow run module-install.yml -f module=ingestion -f window_run="${WINDOW_RUN:?}"
```

### 9. Conferma la scheda CSV

Con lo stesso amministratore acquisisci la GET di `/api/trusted-human/v1/authorization/policies/active` in `$PRIVATO/active.json`. Chiudi la nuova sessione del client prima di rileggere IAM. Ripeti la lettura SQL e quella IAM del passo 8. Servono `bootstrap` falso e `bootstrapSessionClosed` vero. Se la verifica fallisce controlla le sessioni ancora aperte. Lascia intatti i valori osservati. Esegui

```sh
python3 -B -m tools.site_profile.authorization_step "$BATCH" "$PRIVATO/banca.json" "$PRIVATO/iam.json" \
  --journal "$PRIVATO/authorization.wait" --active "$PRIVATO/active.json"
```

Per `PREPARE` il gestore invia la POST con le intestazioni e il corpo prodotti. Conserva la stessa chiave di richiesta. Per `READ_PROPOSAL` leggi la scheda al percorso restituito e salva la risposta in `scheda.json`. Esegui

```sh
python3 -B -m tools.site_profile.authorization_step "$BATCH" "$PRIVATO/banca.json" "$PRIVATO/iam.json" \
  --journal "$PRIVATO/authorization.wait" --active "$PRIVATO/active.json" --status "$PRIVATO/scheda.json"
```

Per `HUMAN_THS` apri `approvalPath` nel browser. Controlla revisione, impronta e undici voci. Dopo la conferma ripeti le letture e l'ultimo comando. Servono `PUBLISHED`, politica attiva versione 2 e `ALIGNED`. Solo allora attesta `active` con l'impronta indicata per `human-active.sha256`. Per attesa, correzioni o risposte perse segui [la scheda dei permessi](OUF_FINESTRA_TECNICA.md#scheda-unica-al-passo-15). Conserva il giornale delle attese.

## Apertura

### 10. Apri il chatbot

Il server prepara i lettori e verifica il catalogo locale. Attendi `ACKED` e approva il piano `live` come al passo 5. Sulla postazione GitHub installa MCP. Verifica `READY`, HTTP 204 e la prova di manutenzione `SUCCEEDED`. Quando richiesto rileggi le coordinate Gateway e invia l'apertura.

```sh
gh workflow run module-install.yml -f module=mcp -f window_run="${WINDOW_RUN:?}"
gh workflow run gateway-release.yml -f action=open-chatbot \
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

Nel connettore MCP del chatbot registra `https://api.ouf.example/mcp`. Verifica nel browser `https://api.ouf.example/.well-known/oauth-protected-resource`. Controlla `resource`, `authorization_servers` e `scopes_supported`. Usa il client `access.clients.human` di `$SITO/inbox/sito.json` e il ritorno HTTPS dichiarato in `callback`. Il custode usa il materiale del client `human` creato dalla [preparazione della macchina](../scripts/a5/machine.py). Configura il segreto nell'archivio riservato del connettore. Non inserirlo nella chat.

Scegli il flusso OAuth con codice di autorizzazione, PKCE S256, `openid` e gli ambiti pubblicati per MCP. Fai accedere la persona nel browser con la propria identità. Verifica che il connettore completi `tools/list` e chiedi una lettura consentita, per esempio il riepilogo operativo con il ruolo amministrativo. L'elenco da solo non prova il diritto di eseguire un'operazione. Se manca la lettura controlla assegnazione e politica attiva. La registrazione nel prodotto di chat dipende dal connettore scelto.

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

**Leggi il risultato.** 2 indica difformità. 75 indica attesa o copertura incompleta. Controlla `attese`, `incomplete`, `controlli` e `limiti`. Correggi il lettore o attendi il servizio prima di ripetere. Con entrambi i contatori a zero può restare un limite dichiarato. `prova` lascia sempre fuori il percorso umano completo e quindi non restituisce 0. Per `leggi`, 0 vale per le letture effettuate. [Interpretazione e pulizia](OUF_COLLAUDO.md).

**Prova della persona.** Prepara un CSV con una chiave locale, due righe riconoscibili e una colonna da escludere. Per esempio

```csv
codice_lotto,indirizzo,comune,scarto_interno
A01,Via Inventata 1,Borgo Esempio,nota uno
A02,Via Inventata 2,Borgo Esempio,nota due
```

1. Dal chatbot chiedi di caricare e analizzare il file. Apri il selettore HTTPS di `source.file.upload`, controlla l'anteprima e conferma una volta. Se perdi la risposta chiedi lo stato con `source.file.upload.status`. Conserva gli identificativi della pratica.
2. Segui i passi proposti. Scegli una riga per indirizzo, la chiave e i significati. Escludi la nota. La persona autorizzata controlla accessi e dati nella scheda di `/trusted-human/onboarding/` e conferma la revisione corrente. Chiedi l'esecuzione e riprendi la stessa pratica se c'è attesa.
3. Chiedi di cercare gli oggetti della sorgente con `urban.object.search`. Verifica `VISIBLE`, due righe accettate, assenza della nota e corrispondenza dei valori. Registra `sourceId`, `publicationRef`, `lotId`, `sequenceNo`, `visibleHash` e `count`. Riapri la stessa ricerca e confronta la ricevuta. Se il conteggio cambia verifica gli scarti. Non caricare nuovamente il file.
4. Mantieni privata la prova. Un'eventuale pubblicazione su Internet richiede una decisione distinta del titolare su `/trusted-human/published-data/`.

Per verificare anche la consegna del catalogo, sul server usa i servizi libpq di sola lettura forniti dal gestore delle tre banche. `SOURCE` e `BUNDLE` corrispondono a `sourceId` e `publicationRef` della ricevuta. Il lettore temporaneo usato in installazione viene revocato.

```sh
python3 -B -m tools.site_profile.ontopia_check "$SITO/servizi/live/d213.json" \
  --semantic "$SEMANTIC_SERVICE" --udp "$UDP_SERVICE" --ingestion "$INGESTION_SERVICE" \
  --source "$SOURCE" --bundle "$BUNDLE" --wait 60
```

Cerca `Confermata doppia lettura, artefatti per consumatore`. Con 75 verifica disponibilità e consegna prima di ripetere. Con 2 esamina input e generazione. [Controllo della ricevuta applicativa](../tests/integration/prova_percorso.py).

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
| Riavviare il server | `systemctl reboot` nella finestra concordata | Dopo il ritorno verifica i comandi sopra. Se avevi chiesto il fermo di OUF, accendilo esplicitamente. |

Il guardiano controlla le uscite inattese. Per un guasto consulta

```sh
journalctl -b -u ouf-platform-start.service -u ouf-guardian.service -u ouf-salute.service --no-pager
ouf-salute prova
```

`leggi` mostra l'ultimo riepilogo. `prova` esegue una lettura senza salvataggio o invio. `sano`, `da guardare`, `fermo` corrispondono a 0, 1, 2. Durante una manutenzione verifica la causa. 3 indica controllo incompleto. Il timer si ripete due minuti dopo il controllo precedente. Oltre sei minuti il riepilogo è scaduto.

**Avvisi.** Controlla la voce `posta`. Per ricevere aperture e rientri, il sistemista aggiunge la sola proprietà `smtp` nel JSON privato `/etc/ouf/salute/sito.json`. Mantiene gli altri campi e i permessi originali. Serve un relay con TLS implicito che accetti l'invio dal sito. Copia solo il campo di questo esempio

```json
{"smtp": {"host":"posta.ouf.example","port":465,"From":"stato@ouf.example","To":"turno@ouf.example"}}
```

Esegui `ouf-salute controlla` per aggiornare il riepilogo e inviare le variazioni. Rileggi con `ouf-salute leggi`. Verifica la ricezione di un avviso e del rientro durante una prova concordata. Il server spento richiede un controllo esterno.

**Scadenze.** Per `ouf-certificati stato` il codice 1 indica un avviso, 75 una verifica pendente. Usa per esempio `ouf-certificati spiega postgres` per identificare la riga. `ouf-certificati controlla` può rinnovare. Consulta [certificati](OUF_CERTIFICATI.md) e [rinnovo del catalogo locale](OUF_A5_SERVIZI.md#aggiornamento-settimanale-di-ontopia). Per il catalogo verifica anche `journalctl -u ouf-ontopia.service`.

## Aggiornamento

Esempio per **Onboarding a schema invariato**. Pianifica il fermo, verifica prima una [copia fuori macchina](#copia) e conserva il predecessore. Evita altri rilasci durante il cambio. Per modifiche allo schema, nuove banche e altri tipi di prodotto consulta [rilascio di modulo](OUF_MODULE_RELEASE.md) e [verifica delle modifiche](OUF_MODULE_RELEASE_DOSSIER.md).

### Prepara il pacchetto

Sulla postazione di rilascio usa `GH_TOKEN` di sola lettura fornito dal gestore e la consegna dell'installazione in `KIT`. Dalla pubblicazione approvata prendi gli ID numerici del run riuscito, dell'artefatto e della pull request in `RUN_CI`, `ID_ZIP` e `PR`. Imposta `COMMIT` allo SHA completo del sorgente revisionato e `DEPOSITO` a una nuova directory assoluta privata.

```sh
umask 077
python3 -B -m tools.module_release.aggiorna acquisisci "$KIT/ingressi/sito.json" onboarding "$DEPOSITO" \
  --run "$RUN_CI" --artefatto "$ID_ZIP" --pr "$PR" --commit "$COMMIT"
```

Controlla origine, tentativo, commit, albero e immagine in `verificato.json`. Trasferisci la ricevuta e lo ZIP verificato con i nomi indicati. Lo ZIP va in `$SITO/inbox` sul server, senza sostituire file discordanti. Metti la ricevuta in una cartella privata del custode e comunica separatamente l'impronta stampata della ricevuta. Con 75 ripeti il comando con gli stessi riferimenti.

### Prepara il profilo e approva il cambio

Da root sul server imposta `RICEVUTA` al file trasferito, `PIN_CI` all'impronta custodita, `USCITA` a una directory nuova per il rilascio e `FIRMA` alla directory privata delle chiavi del custode. Usa percorsi assoluti esterni al clone e modo 0700. Conferma `--schema-invariato` solo dopo aver verificato compatibilità e possibilità di ritorno.

```sh
cd "$CODICE"
umask 077
python3 -B -m tools.module_release.aggiorna prepara /opt/ouf-a2/profile.json "$RICEVUTA" "$USCITA" \
  --sha256 "${PIN_CI:?}" --firma "$FIRMA" --schema-invariato
python3 -I -B scripts/install-ouf-a2.py plan "$USCITA/aggiornamento.json"
```

Il generatore ricontrolla lo ZIP, mantiene i profili installati e genera `candidato.json`, `aggiornamento.json` e `richiesta-firma.json`. Alla prima esecuzione crea la coppia Ed25519 `firma` e `firma.der`. Conserva la privata anche in custodia separata e riusa la directory nei rilasci successivi. La richiesta descrive la firma della futura ricevuta `READY` da parte di A2. Per riprendere usa gli stessi input. Se i file discordano riconcilia la versione prima di proseguire.

Esamina i cambiamenti del piano. Solo dopo l'approvazione imposta `PIANO` al suo `planSha256`.

```sh
python3 -I -B scripts/install-ouf-a2.py apply "$USCITA/aggiornamento.json" --plan-sha256 "${PIANO:?}"
python3 -I -B scripts/install-ouf-a2.py plan "$USCITA/aggiornamento.json"
```

Attendi `unchanged` per tutti i file. Sulla postazione GitHub avvia una volta

```sh
gh workflow run onboarding-module-release.yml
```

Ripeti la registrazione assistita del passo 6 per ciascun lavoro in coda, compreso `intent` se usa il runner del server. Confronta immagine attuale, candidata e impronta del piano prima di approvare `apply`. Conserva il **digest del piano del modulo** mostrato per `apply`. È diverso da `PIANO`, usato per il profilo. Se compare `GATED` il servizio attende la fase `migrate`. Verifica che il piano rispetti lo schema previsto e approva solo la fase attesa. Attendi `READY`. Controlla `ouf-stato`, `ouf-salute moduli` e una lettura applicativa. L'avviatore ricava la versione attiva dalle ricevute firmate. Se il lavoro si interrompe, controlla il run e lo stato del modulo prima di decidere il ritorno. Il lavoro `intent` di questo workflow richiede il primo tentativo sul ramo predefinito protetto.

### Torna alla versione precedente

Dopo un errore verifica prima se la ricevuta indica già `ROLLED_BACK`. Se lo stato è incerto o `HELD`, conserva giornale e versioni e riconcilia l'esecuzione. Per ritirare un rilascio concluso in `READY`, dalla postazione GitHub usa il digest originale del piano del modulo in `PIANO_MODULO`.

```sh
gh workflow run onboarding-module-release.yml -f return_plan="${PIANO_MODULO:?}"
```

Approva `rollback` sul piano corretto. Verifica `ROLLED_BACK`, `restoredCid` e `predecessorReadiness` uguale a `UP`. Ripeti la lettura applicativa. Il ritorno cambia il programma in esecuzione. Le scritture già avvenute restano nella banca. Per gli altri quattro moduli esistono i workflow `semantic-module-release.yml`, `udp-module-release.yml`, `ingestion-module-release.yml` e `mcp-module-release.yml`. Usa il rispettivo profilo e la stessa opzione `return_plan`.

## Copia

Con `backupRecipient` impostato, la consegna automatica programma una copia fisica cifrata alle 02:30 locali e un controllo ogni ora. **La copia richiede un fermo.** Concordane la durata. Il server riaccende i servizi e verifica i campioni prima di pubblicare la copia. La destinazione è `/var/backups/ouf-a5`. Prima della prima conferma esterna le copie si accumulano. In seguito il server conserva le ultime tre e l'ultima confermata se è più vecchia.

Sul server da root, per la prima prova concordata, esegui

```sh
cd "$CODICE"
systemctl is-active ouf-salvataggio.timer ouf-salvataggio-controllo.timer ouf-salvataggio-riaccendi.path
systemctl start ouf-salvataggio.service
python3 -I -B scripts/a5/ripristina.py ultima
ouf-stato
```

Verifica tutte e tre le righe `active`. Annota `folder`, `pin` e `revision`. Controlla che la copia sia nuova. In caso di rinvio o interruzione verifica prima la riaccensione.

```sh
journalctl -u ouf-salvataggio.service -u ouf-salvataggio-ripresa.service --no-pager
```

Il servizio di copia riprova dopo 15 minuti per gli esiti 75 e 76. Con 76 controlla se la copia locale di OntoPiA è in fase di cambio o è cambiata durante i controlli. Conserva i parziali e lascia lavorare la ripresa. Per un errore persistente verifica spazio e operazioni concorrenti prima di programmare un altro fermo.

**Fuori macchina**, sul PC del custode nel clone fidato, usa un alias SSH amministrativo già verificato per SSH e SCP senza richieste interattive. `COPIE` è una cartella dedicata esistente. `IDENTITA` è il percorso della chiave privata esterna. Imposta `GEN` anche qui.

```sh
GEN=enteuno
python3 -I -B scripts/a5/ripristina.py preleva "$ALIAS" "/opt/$GEN-deploy/scripts/a5/ripristina.py" "$COPIE" "$IDENTITA"
```

Confronta il risultato con i valori del server. Il prelievo verifica le impronte, apre gli archivi e conferma al server la lettura riuscita. In caso di interruzione ripeti il prelievo. Con `CARTELLA` uguale a `folder` e `PIN` uguale a `pin` custodito separatamente, verifica anche la copia locale.

```sh
python3 -I -B scripts/a5/ripristina.py verifica "$COPIE/$CARTELLA" "$IDENTITA" "$PIN"
```

Attendi `"OK"`. Conserva insieme i tre file `manifest.json`, `host-files.age` e `docker-inventory.age`. Conserva a parte anche il clone completo alla revisione indicata, la chiave e le istruzioni per la rete. Sul server verifica la conferma con

```sh
python3 -I -B scripts/a5/ripristina.py controlla
ouf-salute leggi
```

`OFFHOST_OVERDUE` richiede di verificare la prima conferma o l'età di copia e conferma. La soglia è 48 ore. Ripetere la verifica locale non ringiovanisce una copia.

Su Windows il custode può programmare il prelievo delle 07:30 dalla propria sessione PowerShell. Definisci le variabili con gli stessi valori del prelievo singolo. L'attività richiede la sessione dell'utente. Se il PC era spento, controlla il recupero del prelievo all'accesso successivo.

```powershell
python -I -B scripts/a5/ripristina.py programma-prelievo "$AliasSSH" "$Generazione" "$Copie" "$Identita"
```

Controlla `Prelievo programmato alle 07:30` e la prima esecuzione. Per gli altri sistemi il prelievo singolo va organizzato separatamente. [Conservazione, controlli e ripresa](OUF_CAPTURE_AND_REBUILD.md#pc-del-custode).

## Ricostruzione

1. Isola il vecchio server. Evita che le due macchine ricevano scritture. Per una prova usa una rete separata anche dopo la riapertura automatica.
2. Prepara una nuova Debian 13 amd64 pulita con Python 3.13, Git, age, GNU tar, systemd, `ip` e ora sincronizzata. Riproduci nome, indirizzo, DNS e risoluzione locale della consegna. Devono essere disponibili gli identificativi utente e gruppo originari. Prevedi spazio per estrarre l'archivio e destinazioni sul filesystem della radice con attributi estesi.
3. Da root usa il clone completo pulito della revisione `revision`, esterno alle directory da ripristinare. Monta temporaneamente il supporto privato. `COPIA` è il percorso assoluto della cartella verificata. `IDENTITA` indica il file privato protetto con modo 0600. Usa il `PIN` conservato separatamente.

```sh
git rev-parse HEAD
python3 -I -B scripts/a5/ripristina.py verifica "$COPIA" "$IDENTITA" "$PIN"
python3 -I -B scripts/a5/ripristina.py ripristina "$COPIA" "$IDENTITA" "$PIN"
```

Confronta la revisione prima di procedere. Attendi `"OK"` per ciascun comando Python. La ricostruzione recupera motore, dati, codice, configurazione, identità locali e giornali. Controlla i servizi e i campioni presenti nella copia prima di riaprire gli ingressi. I campioni assenti alla cattura non sono provati.

Se si interrompe lascia clone, copia e identità agli stessi percorsi. Rimonta il supporto se richiesto. Dopo l'attivazione della ripresa il servizio riparte dal giornale. Per un arresto prima di quella fase correggi la causa e ripeti con gli stessi input. Non eseguire anche l'installazione iniziale.

```sh
journalctl -u ouf-salvataggio-ripresa.service -b --no-pager
ouf-stato
ouf-salute leggi
systemctl list-timers 'ouf-salvataggio*'
```

A conclusione smonta il supporto privato. Verifica login, chatbot e lettura del lotto già annotato. Controlla le scadenze. Ripristina separatamente l'accesso SSH, le chiavi private per firmare nuovi rilasci e i file esterni per il prossimo rinnovo TLS. Registra il runner con un nuovo token quando serve. Effettua una nuova copia e aprila sul PC. [Perimetro del recupero](OUF_CAPTURE_AND_REBUILD.md#perimetro).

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
