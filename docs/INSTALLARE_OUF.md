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

**Accesso da Internet.** Fai puntare i nomi pubblici gestiti da Caddy all'ingresso del sito. Predisponi TCP 80 e 443 e le regole del filtro esterno. Per `tls.profilo=acme` Caddy richiede e rinnova i certificati. Servono DNS e HTTPS in uscita. Per `catena-fornita` l'ente prepara sul server due file PEM separati, catena valida per i nomi gestiti e chiave privata protetta. Nei parametri vanno solo i percorsi assoluti. L'ente dovrà fornire anche i rinnovi. Il profilo `interno` è riservato al laboratorio. Usa la CA interna sui dispositivi autorizzati e la porta 8443 per IAM. [Profili e diagnosi TLS](OUF_A5_TLS_PUBBLICO.md).

**Account.** Il custode Linux e il runner devono avere due nomi nuovi e distinti. Li crea l'installatore. Mantieni un accesso amministrativo indipendente. Per un sito operativo servono il repository di distribuzione con ramo predefinito protetto, l'ambiente GitHub `ouf-vps-privileged`, i revisori autorizzati e chi registra i runner. Prepara una persona amministratrice dei permessi e una persona per la prova applicativa. Chiedi al gestore del chatbot il suo indirizzo HTTPS di ritorno OAuth esatto e verifica che supporti un client riservato con PKCE S256.

### Scegli il gestore delle identità

La consegna automatica installa **Keycloak locale**. PostgreSQL ospita le cinque banche applicative e quella delle identità. Per questa scelta prosegui alla [versione](#versione).

**IAM esistente.** Imposta `iamKind` a `existing-iam` e `tls.iam` al nome del gestore, raggiungibile in HTTPS sulla porta 443. Caddy serve soltanto il nome API. Il gestore conserva DNS, TLS e recupero di IAM. Per questo percorso servono le API amministrative e OAuth compatibili con Keycloak. Prima della raccolta ottieni i JSON privati del profilo e della fotografia, poi verifica la ricevuta.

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
* Per le verifiche indipendenti dell'installatore serve la sessione di lettura `kcadm.sh` del gestore. Per i comandi dei passi 7–9 e 11 aggiungi `--iam-token "$TOKEN_IAM"` indicando un JSON root 0600 con il campo `access_token`. Deve consentire le operazioni su persona, ruoli, client e sessioni nel realm. Rinnova il file alla scadenza. Nessuna credenziale va nella riga di comando.

Prosegui con la stessa raccolta e composizione del ramo locale. Il ramo locale usa `iamKind` uguale a `keycloak-ouf` e `iamExternal` vuoto, anche se omessi.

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

Sul server il programma prepara `created`. Esamina il nuovo piano come al passo 5. Solo con Keycloak locale, alla richiesta IAM controlla `iam-additions.json` e `authorization.json` in `$SITO/servizi/draft`. Dopo l'approvazione deposita l'impronta richiesta in `$SITO/servizi/iam.sha256`. Nel ramo locale il programma prepara la banca di Keycloak, importa ruoli e client, verifica l'emittente e avvia i servizi di accesso.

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

Alla richiesta `Ingresso amministrativo verificato` la macchina ha già la risoluzione interna dei nomi e ha controllato TLS, issuer e avvio del login THS su Gateway AVVIO. Il comando usa il canale SSH amministrativo già autorizzato. Non richiede una porta pubblica aggiuntiva. Sulla postazione amministrativa imposta `SERVER` all'alias SSH verificato e avvia

```sh
ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes -D localhost:1080 -L localhost:8765:localhost:8765 "$SERVER"
```

Usa un profilo browser dedicato con proxy SOCKS5 su localhost porta 1080 e risoluzione dei nomi sul proxy. Escludi localhost dal proxy. Importa la CA pubblica `$SITO/ca.pem` per il sito dopo verifica indipendente dell'impronta. Con IAM esterno serve anche la sua CA. Se cambi porta di ritorno, modifica entrambe le porte 8765 e passa `--porta` ai comandi. Il programma registra temporaneamente un solo ritorno esatto su localhost per OAuth con PKCE S256. Dopo il login lo ritira. Se interrotto, rilancialo per completare il ritiro.

Sul server usa root, file privati 0600 e percorsi assoluti. Prepara `PERSONA` come JSON con `username` ed `email` minuscoli, `firstName`, `lastName` e `roles` come elenco di chiavi di `roles` in `$SITO/servizi/created/authorization.json`. Per chi pubblicherà includi `amministratore`. Aggiungi `titolare` o `vocabolari` solo se autorizzati. Usa un nome nuovo. Il programma rifiuta una persona preesistente. Non inserire password.

#### Primo avvio senza posta

Se usi Keycloak di OUF e il realm non ha ancora SMTP, scegli esplicitamente la password temporanea. Il realm deve consentire l'accesso prima della verifica email e avere disattivata la registrazione dei dettagli degli eventi amministrativi.

```sh
INGRESSO="$CODICE/scripts/a5/ingresso.py"
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA" --senza-posta
```

Esamina `$SITO/servizi/persona.review.json`. Verifica tenant, account, indirizzo e corrispondenza dei ruoli. Solo se approvi, imposta `IMPRONTA_PERSONA` al valore mostrato e invia

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA" --senza-posta --conferma "${IMPRONTA_PERSONA:?}"
```

Il comando rimane in attesa. Entro 15 minuti fai importare alla persona il contenuto di `$SITO/servizi/password-iniziale` dal server tramite un canale riservato, per esempio direttamente in un gestore di password con importazione da SSH. Il file appartiene a root e ha modo 0600. Evita terminale, chat, cronologia e copie permanenti. **Avvia subito il comando bootstrap del passo 8** e apri il login nel browser dedicato. La persona usa la password iniziale e deve sostituirla per completare l'accesso. Elimina la voce temporanea dal gestore.

Il servizio systemd `ouf-primo-accesso-…` controlla il cambio e cancella il file. Alla scadenza elimina anche la credenziale ancora temporanea da IAM. Puoi controllare subito da un secondo terminale sul server con

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" verifica
```

Se IAM è irraggiungibile, il servizio ritenta la revoca. Prima di considerarla conclusa controlla l'esito. In caso di interruzione o scadenza ripeti `persona --senza-posta` con lo stesso file anagrafico. L'indirizzo resta da verificare. Quando il relay è pronto, anche dopo l'installazione, ripeti `persona` come sotto per inviare solo la verifica dell'indirizzo.

#### Con la posta

Se il realm locale non ha ancora un relay, prepara `SMTP` con l'oggetto Keycloak `smtpServer`, mittente `from`, `host`, porta e `ssl` o `starttls` impostato alla stringa `true`. Tieni le credenziali tecniche nel file privato e aggiungi `--smtp "$SMTP"` ai comandi. Con IAM esterno il gestore configura il relay.

```sh
INGRESSO="$CODICE/scripts/a5/ingresso.py"
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA"
```

Per una nuova persona esamina `persona.review.json` come sopra e conferma con l'impronta mostrata.

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" persona "$PERSONA" --conferma "${IMPRONTA_PERSONA:?}"
```

La persona apre l'invito nel browser dedicato, verifica la posta e imposta la password direttamente su IAM. Ripeti il comando per verificare la credenziale. Se manca l'invito, verifica `invito.json` e la consegna con il gestore IAM prima di farlo riemettere. L'API di posta non permette di distinguere una risposta persa da un invio mancato.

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
gh workflow run module-install.yml -f module=semantic -f window_run="${WINDOW_RUN:?}"
gh workflow run module-install.yml -f module=udp -f window_run="${WINDOW_RUN:?}"
gh workflow run module-install.yml -f module=ingestion -f window_run="${WINDOW_RUN:?}"
```

### 9. Conferma la scheda CSV

Solo alla richiesta dell'installatore per la fase `attiva`, usa

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" attiva
```

Entra nel browser quando richiesto. Il comando verifica la politica attiva tramite API e banca, prepara la proposta con chiave stabile e rilegge la scheda. Apri nel browser l'indirizzo THS indicato. Confronta revisione, impronta e undici voci. La conferma spetta alla persona nella pagina THS. Ripeti lo stesso comando dopo la decisione. L'installazione prosegue dopo `PUBLISHED`, versione 2 e `ALIGNED`. Le evidenze restano in `$SITO/servizi`. Prima dell'apertura l'installatore richiede la decisione, la versione pubblicata e il ritiro dell'accesso di bootstrap. Chiudi il tunnel SSH quando hai finito.

Con 75 conserva gli stessi file e ripeti dopo l'attesa, anche se hai perso una risposta. Per una scheda scaduta o respinta esamina `revisione-*.json` come dato non fidato. Se il responsabile richiede una nuova preparazione dello stesso contenuto usa `attiva --sostituisce "$ID_PRECEDENTE"`. Una modifica della politica richiede una nuova revisione. [Scheda dei permessi](OUF_FINESTRA_TECNICA.md#scheda-unica-al-passo-15).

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

Riapri il tunnel del passo 7. Scegli in `$SITO/servizi/live/strumenti.json` uno strumento di lettura autorizzato alla persona. Imposta `LETTURA` al nome esatto e `ARGOMENTI` a un JSON privato valido per quello strumento. Per un oggetto vuoto puoi omettere `--argomenti`.

```sh
python3 -I -B "$INGRESSO" "$SERVIZI" chatbot --strumento "$LETTURA" --argomenti "$ARGOMENTI"
```

Il comando confronta i metadati OAuth con il Gateway e la politica, prepara `$SITO/servizi/connettore.json` e verifica il client tramite accesso personale nel browser, `tools/list` e `tools/call`. Attendi la lettura riuscita e chiudi il tunnel. Questa prova usa il ritorno temporaneo locale.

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

Per verificare anche la consegna del catalogo, sul server imposta `SOURCE` e `BUNDLE` a `sourceId` e `publicationRef` della ricevuta.

```sh
python3 -I -B "$CODICE/scripts/a5/ingresso.py" "$SERVIZI" grafo --source "$SOURCE" --bundle "$BUNDLE"
```

Il comando prepara insieme i lettori di Semantic, UDP e Ingestion. Cerca `Doppia lettura confermata` dopo il ritiro. Con 75 ripeti lo stesso comando. Dopo un arresto forzato ripetilo appena possibile per ritirare eventuali privilegi residui prima della nuova lettura. I login scadono entro 30 minuti. Con 2 esamina input e generazione. [Controllo della ricevuta applicativa](../tests/integration/prova_percorso.py).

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
