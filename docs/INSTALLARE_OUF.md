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
| Postazione di preparazione Linux con Git, Python, `gh` autenticato e Docker capace di eseguire il raccoglitore Linux amd64 dedicato | La raccolta usa un clone completo pulito e scarica pacchetti, immagini, sorgenti e artefatti. Occorre accesso di lettura ai repository e ai relativi lavori di compilazione. |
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

**Kit di versione.** Per conservare e provare la ricompilazione, usa il riferimento Git approvato in `RIF`. Prima controlla se esiste già il kit di quel commit.

```sh
gh workflow run kit-versione.yml --ref "$RIF"
```

In Actions attendi il successo di `registra` e `verifica`. Conserva l'artefatto `kit-<commit>` fuori da Actions e l'impronta di `SHA256SUMS` in custodia separata. Il workflow imposta sette giorni di conservazione. Il secondo lavoro ricompila senza rete. Se si interrompe segui [raccolta, verifica e ripresa del kit](OUF_KIT_VERSIONE.md). Il suo `--prepara` crea un banco di laboratorio.

Per ripetere la verifica, usa la cartella estratta su una macchina di prova Linux amd64 isolata con Python da 3.12 in poi. Serve un motore Docker nuovo, vuoto e senza rete esterna. Usa l'impronta custodita in `IMPRONTA_VERSIONE`. La directory di arrivo deve essere assente.

```sh
printf '%s  SHA256SUMS\n' "${IMPRONTA_VERSIONE:?}" | sha256sum --check
sha256sum --quiet --check SHA256SUMS
python3 -I -B ouf-kit.pyz verifica --kit . --prepara /var/lib/ouf-lab-kit
```

Attendi `Verificato` per ogni prodotto e uscita 0. Le immagini restano nel motore di prova. Dopo un'interruzione riparti con un motore vuoto.

**Per il server** usa la stessa revisione per la raccolta seguente. Il programma non importa il kit di versione. Accede di nuovo alle fonti. Un kit già verificato da solo non consente questa installazione offline.

## Consegna

### 1. Prepara i parametri

Sulla postazione di preparazione scegli una directory privata esistente fuori dal clone. Nell'esempio la generazione si chiama `enteuno`. Mantieni questo valore negli esempi successivi, oppure sostituiscilo ovunque.

```sh
umask 077
LAVORO=/dati/privati/enteuno
PARAMETRI="$LAVORO/parametri.json"
KIT="$LAVORO/consegna"
python3 -I -B scripts/a5/consegna.py funzioni
python3 -I -B scripts/a5/consegna.py modello
cp -n scripts/a5/laboratorio.json "$PARAMETRI"
```

`funzioni` stampa le scelte `ON` e `OFF`. `modello` mostra solo i campi principali. Per il server modifica **la copia completa** di [laboratorio.json](../scripts/a5/laboratorio.json). Se il file esiste, riprendi quello in corso. Controlla ogni valore di laboratorio.

| Campi | Da chi prenderli |
|---|---|
| `ambiente`, `runner`, `generation`, `custode`, `runnerAccount` | Per il sito usa `produzione`, il booleano `true`, un nome nuovo e i due account concordati. Il custode locale `laboratorio` senza runner vale solo per una prova isolata. `windowHours` è un numero intero positivo. Regola solo la finestra locale. |
| `zone`, `dnsName`, `address`, `subnet`, `storageSubnet`, `etcdSubnet`, `tls` | Piano di rete e certificati. Con `zone` uguale a `ouf.example` i nomi predefiniti sono `api.ouf.example` e `iam.ouf.example`. |
| `deploy` | Dall'amministratore GitHub ottieni repository, ramo, ID numerici del repository, dell'ambiente e dei revisori. Sostituisci tutti gli ID di prova. |
| `tenant`, `realm`, `admin`, `adminRole`, `operatorRole`, `callback` | Gestori IAM e chatbot. Distingui l'account di amministrazione Keycloak dal ruolo della persona che decide i permessi. |
| Uffici, editore, contatti, catalogo, `decisionRef`, `ontopia`, `rawRetentionDays` | Il responsabile dell'ente indica dati, durata di conservazione di almeno 90 giorni, decisione sulla copia del catalogo e fonte degli aggiornamenti. |
| `observer`, `semanticService`, `postgres` | Nomi tecnici concordati con il gestore della banca. Per il dimensionamento automatico lascia `postgres` assente o usa `{}`. Il programma crea il lettore temporaneo del catalogo. |
| `backupRecipient` | Aggiungi la chiave **pubblica** age del custode. Senza questo campo le copie restano spente. |

Per il solo percorso file conserva `nativeMode` a `disabled`, `nativeSources` vuoto e il ritrattamento disabilitato. Non mettere password o token in questi campi.

Per ricavare il destinatario da un'identità age già custodita, sul PC del custode imposta `IDENTITA` al file privato ed esegui

```sh
age-keygen -y "$IDENTITA"
```

Passa solo la riga pubblica a chi compila i parametri. Se non hai previsto le copie, salta il controllo del destinatario al passo 2.

### 2. Raccogli, componi e controlla

Sulla stessa postazione, con `KIT` assente o vuota, esegui

```sh
python3 -I -B scripts/a5/consegna.py raccogli "$PARAMETRI" "$KIT"
python3 -I -B scripts/a5/consegna.py componi "$PARAMETRI" "$KIT"
python3 -I -B scripts/a5/consegna.py controlla "$KIT"
```

La raccolta prepara `raccolta.json`, pacchetti, immagini, codice, archivio dei moduli e copia del catalogo. Con runner serve anche il pacchetto Gateway pubblicato dalla compilazione scelta. La composizione aggiunge `installa.sh`, `macchina.json`, `servizi.json` e `ingressi/`. Gli ultimi due comandi devono stampare la stessa impronta dopo `SHA256SUMS`.

Con uscita 75 riprendi la raccolta dopo l'attesa, conservando la directory padre. Se la cartella è già popolata verifica prima se la raccolta è conclusa. Per una raccolta nuova usa una destinazione vuota. Se è fallita la composizione correggi i parametri e ripeti `componi` e `controlla`. Conserva solo l'impronta della consegna definitiva.

Sul PC del custode, dalla stessa revisione, `KIT` indica la copia della consegna e `IDENTITA` il file privato age esterno alla cartella.

```sh
python3 -I -B scripts/a5/ripristina.py verifica-prelievo "$KIT" "$IDENTITA"
```

Attendi `Destinatario del kit verificato`. Se il confronto fallisce correggi il destinatario prima di ricomporre.

Trasferisci la cartella intera al server per il canale amministrativo dell'ente. Comunica separatamente l'impronta al sistemista.

### 3. Collega il repository al server

L'amministratore di GitHub imposta la variabile `OUF_RUNNER_LABEL` al valore di `runner.label` in `servizi.json`. Usa il contenuto esatto di `ingressi/routes.json` come segreto `OUF_INSTALL_ROUTES` e la sua impronta come variabile `OUF_INSTALL_ROUTES_SHA256`. Sulla postazione di preparazione calcolala con

```sh
sha256sum "$KIT/ingressi/routes.json"
```

Conserva anche l'eventuale a capo finale. Il [workflow](../.github/workflows/module-install.yml) confronta i byte, il repository e il commit. Se cambia la revisione verifica nuovamente tutti gli abbinamenti prima di inviare lavori.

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

Per un runner registrato, quando il server chiede un nuovo token, il gestore GitHub procura un token di **registrazione del runner del repository**. Lo deposita tramite il canale riservato in `$SITO/runner.token`, root, modo 0600. Ogni runner esegue un solo lavoro. Per il successivo serve un nuovo file allo stesso percorso. Durante l'installazione la ripresa gestisce la registrazione.

Sulla postazione GitHub, nel clone di distribuzione, esegui solo il comando indicato da `Prossimo passo` e `Comando per il responsabile autorizzato`. Usa il ramo predefinito protetto alla revisione della consegna. Per il primo lavoro imposta `END` alla fine approvata in UTC, formato `AAAA-MM-GGThh:mm:ssZ`.

```sh
gh workflow run d213-databases.yml -f until="${END:?}"
```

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

**Leggi il risultato.** Il codice 0 vale per i controlli eseguiti. Con 3 manca copertura, con 75 una dipendenza è in attesa, con 2 c’è una difformità. Controlla `provati`, `attese`, `incomplete`, `controlli` e `limiti`. Un limite dichiarato resta visibile. [Interpretazione e pulizia](OUF_COLLAUDO.md).

Se hai già la ricevuta del passo `percorso` del banco sulla stessa distinta, conserva in `RICEVUTA` la sola riga finale `Fine <impronta-distinta> <impronta-lotto>`. Usa questo comando al posto della seconda riga di collaudo. Il comando legge il file fidato senza ripetere la pubblicazione. In sua assenza il percorso resta fuori copertura.

```sh
python3 -I -B scripts/ouf-collaudo prova "$SITO" --ricevuta-percorso "$RICEVUTA" --json
```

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

**Avvisi.** La posta parte spenta. Da root, solo dopo la scelta del destinatario, imposta `RELAY`, `MITTENTE` e `DESTINATARIO`. Il relay deve accettare il sito con TLS implicito e certificato verificabile. La porta predefinita è 465, modificabile con `--porta`. Il primo comando abilita anche il timer all’invio. Il secondo invia una prova separata.

```sh
ouf-salute configura-posta --host "$RELAY" --mittente "$MITTENTE" --destinatario "$DESTINATARIO"
ouf-salute prova-posta
ouf-salute controlla
ouf-salute leggi
```

Verifica nella casella la ricezione, poi apertura e rientro di un avviso concordato. Con 75 ripeti la prova dopo il ritorno del relay. Se ci sono consegne pendenti attendi prima di cambiare recapito. L’accettazione SMTP non dimostra l’arrivo nella casella.

`ouf-salute moduli` mostra per causa conteggio e data delle attese, comprese quelle dei termini e delle analisi CSV. Una vista assente o illeggibile richiede di verificare le migrazioni e i permessi della fase salute. I lettori usano proiezioni aggregate installate da A5. La coda conserva fino a 16 consegne, con dettaglio per sette giorni. Alla soglia accorpa per causa le variazioni successive alla prima, mantenendo conteggio e stato finale. La prima resta immutata fino alla conferma. Il timer ritenta dopo 15, 30 e poi 60 minuti, al massimo due invii per ciclo. In caso di risposta persa lo stesso `Message-ID` può arrivare due volte. Il server spento richiede un controllo esterno.

**Scadenze.** Per `ouf-certificati stato` il codice 1 indica un avviso, 75 una verifica pendente. Usa per esempio `ouf-certificati spiega postgres` per identificare la riga. `ouf-certificati controlla` può rinnovare. Consulta [certificati](OUF_CERTIFICATI.md) e [rinnovo del catalogo locale](OUF_A5_SERVIZI.md#aggiornamento-settimanale-di-ontopia). Per il catalogo verifica anche `journalctl -u ouf-ontopia.service`.

## Aggiornamento

Esempio per **Onboarding a schema invariato**. Pianifica il fermo, verifica prima una [copia fuori macchina](#copia) e conserva il predecessore. Evita altri rilasci durante il cambio. Per modifiche allo schema, nuove banche e altri tipi di prodotto consulta [rilascio di modulo](OUF_MODULE_RELEASE.md) e [verifica delle modifiche](OUF_MODULE_RELEASE_DOSSIER.md).

### Prepara il pacchetto

Sulla postazione di rilascio usa un ambiente con `GH_TOKEN` di lettura fornito dal gestore. `CANDIDATO` è un file JSON privato con `module` uguale a `onboarding` e un oggetto `ci` per la compilazione approvata. Per il formato parti da `modules.onboarding.ci` del profilo installato. Aggiorna i riferimenti con quelli pubblicati dal produttore. `RUN_CI` e `ID_ZIP` sono gli ID del lavoro riuscito e del suo artefatto. `DEPOSITO` è una directory assoluta già esistente.

```sh
python3 -B -m tools.module_release.transport "$CANDIDATO" "$RUN_CI" "$ID_ZIP" "$DEPOSITO"
```

Confronta la ricevuta con origine, tentativo, commit, albero, immagine e impronta ZIP. Con 75 riprendi con gli stessi riferimenti. Il custode trasferisce lo ZIP integro con nome `<zipSha256>.zip` nella directory `inbox` del modulo sul server. Controlla la somma con `sha256sum "$SITO/inbox/$ZIP_SHA.zip"`, usando il valore `zipSha256` in `ZIP_SHA`. Non sostituire un file discordante.

### Prepara il profilo e approva il cambio

**Passo manuale.** Sul server il custode prepara una nuova copia privata di `/opt/ouf-a2/profile.json`, per esempio `/root/aggiornamento.json`. Conserva i profili originali in `modules`. Compila `moduleReleases.onboarding` con i cinque campi previsti da [ordinary_release](../tools/module_release/contract.py).

* `ci` contiene le coordinate verificate del candidato. Mantieni produttore, workflow, formato e prefisso dell'installazione.
* `retainedName` e `failedName` sono due nomi liberi e distinti per conservare la versione precedente o quella ritirata.
* `rollbackCompatible` deve essere vero. Procedi solo con compatibilità già verificata a schema invariato.
* `receiptSigning` indica il percorso assoluto `privateKey` e l'oggetto `publicKey` con `path` assoluto e `sha256` della chiave pubblica DER. Serve la coppia di firma Ed25519 del custode. Conserva la stessa chiave pubblica per i rilasci successivi.

Se il custode deve creare la **prima** coppia sul server, usa una nuova directory privata di root fuori dal clone. Imposta `FIRMA` a quella directory. Usa i [comandi di generazione](../tests/integration/aggiornamenti_macchina.py) solo su percorsi ancora liberi.

```sh
umask 077
test ! -e "${FIRMA:?}/firma" && test ! -e "$FIRMA/firma.der" && /usr/bin/openssl genpkey -algorithm ED25519 -out "$FIRMA/firma"
/usr/bin/openssl pkey -in "$FIRMA/firma" -pubout -outform DER -out "$FIRMA/firma.der"
sha256sum "$FIRMA/firma.der"
```

Conserva la chiave privata anche in custodia separata. In caso di interruzione verifica i file prima di proseguire. Per i rilasci successivi riusa i riferimenti già verificati.

Se manca il profilo verificato o la coppia di firma fermati prima dell'applicazione. Da root nel clone installato, leggi il piano. Verifica i file interessati. Solo dopo l'approvazione imposta `PIANO` al suo `planSha256` e applicalo.

```sh
cd "$CODICE"
python3 -I -B scripts/install-ouf-a2.py plan /root/aggiornamento.json
python3 -I -B scripts/install-ouf-a2.py apply /root/aggiornamento.json --plan-sha256 "${PIANO:?}"
python3 -I -B scripts/install-ouf-a2.py plan /root/aggiornamento.json
```

Attendi `unchanged` per tutti i file. Per ogni lavoro che richiede il runner del server deposita un nuovo token come al passo 6 e usa

```sh
python3 -I -B scripts/a5/services.py runner "$SERVIZI"
```

Controlla `Runner attivo`. Con 75 verifica la registrazione e la coda. Sulla postazione GitHub avvia una volta

```sh
gh workflow run onboarding-module-release.yml
```

Confronta immagine attuale, candidata e impronta del piano prima di approvare `apply`. Conserva il **digest del piano del modulo** mostrato per `apply`. È diverso da `PIANO`, usato per il profilo. Se compare `GATED` il servizio attende la fase `migrate`. Verifica che il piano rispetti lo schema previsto e approva solo la fase attesa. Attendi `READY`. Controlla `ouf-stato`, `ouf-salute moduli` e una lettura applicativa. L'avviatore ricava la versione attiva dalle ricevute firmate. Se il lavoro si interrompe, controlla il run e lo stato del modulo prima di decidere il ritorno. Il lavoro `intent` di questo workflow richiede il primo tentativo sul ramo predefinito protetto.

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
python3 -I -B scripts/a5/ripristina.py controlla-postazione "$ALIAS" "$GEN" "$COPIE" "$IDENTITA"
python3 -I -B scripts/a5/ripristina.py preleva "$ALIAS" "/opt/$GEN-deploy/scripts/a5/ripristina.py" "$COPIE" "$IDENTITA"
```

Per il primo controllo serve una copia pubblicata. Su Linux usa 0700 per la cartella e 0600 per la chiave esterna. Il controllo verifica SSH, SCP, spazio e apertura dell’inventario cifrato senza confermare il prelievo. Confronta il risultato del prelievo con i valori del server. Il prelievo verifica le impronte, apre gli archivi e conferma al server la lettura riuscita. In caso di interruzione ripeti il prelievo. Con `CARTELLA` uguale a `folder` e `PIN` uguale a `pin` custodito separatamente, verifica anche la copia locale.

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
3. Da root usa il clone completo pulito della revisione `revision`, esterno alle directory da ripristinare. Monta temporaneamente il supporto privato. `COPIA` è il percorso assoluto della cartella verificata. `IDENTITA` indica il file privato protetto con modo 0600. Usa il `PIN` conservato separatamente.

```sh
git rev-parse HEAD
python3 -I -B scripts/a5/ripristina.py controlla-destinazione "$COPIA" "$IDENTITA" "$PIN"
python3 -I -B scripts/a5/ripristina.py ripristina "$COPIA" "$IDENTITA" "$PIN"
```

Controlla la distinta `rescue` di `manifest.json`. Indica revisione, impronta del destinatario, chiavi pubbliche di verifica e materiali inclusi, esterni o da rigenerare. Le private di firma precedenti restano escluse. Il ripristino genera quelle nuove. Per le copie precedenti usa la relativa revisione e il comando `verifica`.

`controlla-destinazione` apre i due archivi e controlla codice, sistema, nome, rete, ora, account, percorsi e spazio prima di creare il giornale. Verifica a parte il supporto per attributi estesi e la disponibilità dell’eventuale IAM esterno. Confronta la revisione prima di procedere. Attendi `"OK"` per ciascun comando Python. La ricostruzione recupera motore, dati, codice, configurazione, identità locali e giornali. Controlla i servizi e i campioni presenti nella copia prima di riaprire gli ingressi. I campioni assenti alla cattura non sono provati.

Se si interrompe lascia clone, copia e identità agli stessi percorsi. Rimonta il supporto se richiesto. Dopo l'attivazione della ripresa il servizio riparte dal giornale. Per un arresto prima di quella fase correggi la causa e ripeti con gli stessi input. Non eseguire anche l'installazione iniziale.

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
