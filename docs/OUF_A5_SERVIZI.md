# A5 · Servizi della prima installazione

> Per partire da zero usa [Installare OUF](INSTALLARE_OUF.md). Le istruzioni manuali qui sotto servono a chi prepara separatamente macchina e servizi. Con `installa.sh` queste fasi sono già incluse.

Il comando si esegue nella Debian 13 amd64 preparata da [machine.py](../scripts/a5/machine.py).
Serve un host dedicato con systemd e motore Docker locale. Usare la VM Hyper-V per provare anche
l'avvio del kernel, i mount e la ripresa dopo una perdita di alimentazione. Un container applicativo
ordinario non offre questi controlli.

## Promemoria mensile delle quarantene

Per le fonti CSV approvate, solo il servizio Onboarding legge i riepiloghi tramite il Gateway privato.
Il catalogo `catalogue/quarantine-reminder-capabilities.json` dichiara due letture `SERVICE`.
A5 deriva i permessi di esecuzione, gli scope IAM e i file dei token per le due rotte del modello `$CSV`.

| POST interna | Scope |
| --- | --- |
| `/api/internal/v1/ingestion/operations/quarantines` | `ouf.ingestion.onboarding.quarantines.read` |
| `/api/internal/v1/udp/lot-quarantine/ONBOARDING` | `ouf.udp.lot.onboarding.quarantine.read` |

Onboarding richiede `V135__quarantine_reminder.sql`. In THS il titolare consulta
`GET /trusted-human/onboarding/recoveries/api/reminders` con la propria sessione.
Il collaudo si aspetta 403 per il titolare sintetico senza pratiche e verifica il diniego
delle due POST senza credenziali.

I due parametri facoltativi di `ingressi/parametri.json` sono indipendenti.

* `mandateOwnerPath` è il percorso locale della pagina personale dei mandati, da indicare
  solo se disponibile sullo stesso sito. Usare segmenti con lettere ASCII, cifre, trattini o
  trattini bassi, senza query o frammenti. Il valore vuoto omette il collegamento.
* `quarantineChannel` è `false` per impostazione predefinita. Il promemoria rimane in THS
  come **Da consegnare**. Con `true`, il controllo preliminare richiede nel JAR Onboarding
  un solo componente Spring concreto nel pacchetto di Onboarding che implementi direttamente
  `QuarantineChannel`, annotato con `@Service` o `@Component` e
  `@ConditionalOnProperty(name="ouf.onboarding.quarantine-channel.enabled", havingValue="true")`.
  È il contratto di attivazione richiesto da A5 per un adattatore opzionale.
  Il JAR con la sola interfaccia non abilita l’invio. Il controllo statico non prova la consegna.

La posta di salute invia a un indirizzo fisso. Non inoltrare lì i riepiloghi personali.
Il fornitore del canale deve verificare i diritti del destinatario, rispettare la scadenza,
deduplicare per identificativo e impronta e consentire la verifica persistente dell’esito.

## Come entrano gli utenti

Nella consegna unita compilare `tls` nei parametri di `consegna.py`. Con runner o in produzione partire da tutti i campi di `scripts/a5/laboratorio.json`. Il comando `modello` mostra solo un sottoinsieme.
[Guida ai tre profili, al DNS e ai messaggi di attesa](OUF_A5_TLS_PUBBLICO.md).
Con i certificati pubblici Caddy riceve le connessioni Internet. Contatta in HTTPS
il filtro delle rotte o Keycloak. L'autorità interna rimane in uso fra i servizi.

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
| `machine` | Lo stesso JSON di `machine.py prepara`. Servono reti distinte per moduli, deposito ed etcd con Gateway. |
| `site` | Distinta privata D-213 in `ROOT/inbox/sito.json`, completa di `access`, `authorization.roles` e `recovery`. ROOT è `paths.root` di A5. |
| `snapshot`, `policy` | Directory locale del mirror OntoPiA e perimetro D-180 con impronte approvate. Omettere `access.catalogHash`, calcolato dal compilatore. |
| `sources` | Directory delle sorgenti revisionate di Onboarding, MCP e Gateway con i contratti e il costruttore SQLite M8. |
| `a2Base` | JSON del custode per `--a2-base`, con repository, repositoryId, environmentId, reviewerIds, environment, branch, commit, runner, runnerName, socket, gateway e modules vuoto. |
| `routes` | Proiezione privata `ouf.install-routes.v1` di `tools.site_profile.runner.routes`. Usare gli stessi ID logici dei workflow e gli stessi nomi ed etichette dei runner per ciascun host. |
| `semanticService` | Nome del servizio libpq temporaneo per il catalogo vivo. A5 verifica CA e nome e usa un ruolo di sola lettura distinto dal proprietario. |
| `images` | ID locali completi `sha256:…` di APISIX, etcd, M8, control e, se gestito da OUF, Keycloak. Nessun pull automatico. |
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

In `recovery` impostare i MiB per reserveMiB, iam, gateway, public, m8, control e l'oggetto
`etcd` con name, port, network e memoryMiB. L'immagine etcd deve eseguire il binario
come entrypoint e poter scrivere in `/data`. Il Gateway tradizionale usa etcd sulla rete
riservata. La connessione HTTP interna è isolata per rete e non va esposta all'esterno.
Il proxy è un secondo APISIX con un solo inoltro HTTPS sul dominio pubblico.
Le rotte applicative restano di competenza della finestra A2.

Impostare `access.codeRoot` sul clone. In `access.certificates` dichiarare tutte le righe
del gestore unico, con `chain` uguale a `ROOT/ca.pem` per i certificati interni.
Per PostgreSQL indicare l'UID postgres dell'immagine. Per control, gateway, public e iam locale usare
`ROOT/<ruolo>/<ruolo>.pem` e l'UID reale del processo. Le due istanze APISIX hanno lo stesso UID.
Per IAM esterno fornire certificato e catena pubblici sorvegliati, i client già configurati
e l'osservazione completa senza aggiunte pendenti. Assicurare risoluzione DNS e raggiungibilità
dell'issuer sia dall'host sia dai client, con fiducia TLS predisposta sui client.
Nel profilo interno usare per Keycloak una porta diversa dall'ingresso API.
Con Caddy i due nomi usano entrambi la 443 su indirizzi interni distinti.
Limitare l'accesso amministrativo al personale autorizzato. L'import crea client e ruoli
senza persone fittizie. L'amministratore associa le identità umane e verifica le revoche.
Per una nuova installazione D-213, Keycloak usa la banca `ouf_iam` e il ruolo
`ouf_keycloak` dell'unico PostgreSQL 17 dei moduli. Il volume del cluster conserva
realm, utenti e chiavi di firma. Non è prevista la migrazione di un sito H2.
Per `existing-iam` restano la sequenza originale, la verifica della ricevuta esterna
e la sorveglianza della catena dell'ente.

### Banca di Keycloak e ripartenza

La distinta fissa le coppie banca e ruolo in `instancePlan.databaseRoles`.
Controllarle al voto dell'istanza. L'inizializzazione revoca i privilegi pubblici sulle
banche di sistema prima di esporre PostgreSQL. HBA ammette la coppia IAM solo
con TLS e SCRAM. Il bootstrap crea la banca chiusa, toglie i grant pubblici, poi
abilita il login. Il ruolo non può creare altre banche o ruoli. Ogni lettore
temporaneo dei moduli continua a richiedere un grant sulla propria banca.

La consegna assegna 2.048 MiB a Keycloak. La destinazione calcola memoria, buffer e connessioni di PostgreSQL con `sh installa.sh --piano-postgres`.
Il calcolo prevede dieci connessioni per ciascuno degli otto servizi e una riserva di almeno otto.
Contare le connessioni di tutti i moduli e quelle di amministrazione se si ridimensiona il sito.
Si risparmiano un secondo processo PostgreSQL, memoria, volume e certificato.
Un guasto o la saturazione dell'istanza coinvolge anche l'accesso.

Il custode conserva la password SQL nel giornale privato di bootstrap e quella
di avvio in `clients/master`. Il file `servizi/keycloak.conf` è in chiaro e
va protetto come le credenziali. È leggibile solo da root e dal gruppo IAM
(0440), montato in sola lettura nel percorso di configurazione di Keycloak.
`servizi/iam.env` contiene solo il nome amministrativo per il collaudo.
Non distribuire questi file o `servizi/realm.json`. Il driver JDBC usa
`verify-full` sul nome DNS del contenitore PostgreSQL e la CA in `/lab/ca.pem`.
Il rinnovo verifica la nuova foglia anche dalla rete di IAM con quella CA.

Dopo uno stacco conservare volume, contenitori, credenziali e giornali.
L'installatore verifica la ricevuta dell'istanza anche se manca ancora quella
del bootstrap. Alla ripresa riconcilia gli OID e riusa il realm esistente.
All'avvio verifica emittente e indirizzo delle chiavi pubbliche. Dopo l'apertura l'avviatore aspetta PostgreSQL sano prima
di Keycloak, ferma i servizi in ordine inverso e il guardiano usa gli stessi CID.
Per la copia logica indicare `survey.keycloak.mode=postgres` e
`survey.iamDatabase=ouf_iam`. Vedere [salvataggio e limiti](OUF_CAPTURE_AND_REBUILD.md).

In `a2Base.gateway` usare source del publisher, values, container `<generazione>-gateway`,
dockerSocket locale, keyFile `ROOT/servizi/admin`, host IPv4 di loopback, port e adminPath
`/apisix/admin`. I nomi delle variabili del bundle devono corrispondere a
[foundation.gateway_env](../tools/site_profile/foundation.py). Se dichiarato,
`gateway.analysisStartKeyFile` punta a `ROOT/m8-<generazione>/config/startKey`.
Il runner è effimero. Il custode deposita il token nel file indicato, root:root 0600,
senza inserirlo nel JSON, in argv o nella cronologia. Usare un nuovo file allo stesso percorso
dopo ogni job, solo se è richiesta un'altra registrazione. Il runner non riceve accesso al socket.

### Stato e incidenti

Durante la raccolta la revisione Gateway fornisce il componente Java
`operational-owner`, il suo SDK e i due sorgenti Python verificati per impronta.
La distinta lega l'immagine a `access.control.image`. Verificare anche la porta interna,
l'indirizzo libero nella rete dei moduli, l'identità TLS `control` e il client IAM dedicato
alla lettura della policy. Il container legge il deposito SQLite e la chiave di verifica
in sola lettura. I collector osservano APISIX e etcd con i CID della generazione.
Nel banco autonomo senza etcd il riepilogo può giustamente indicare stato ignoto.

Esaminare nella prima pubblicazione HUMAN le letture di stato e incidenti assegnate
al ruolo amministratore dell'ente, incluse aggregazione e letture dei produttori.
Verificare il dettaglio TENANT_OPERATIONAL. Dopo l'apertura provare dal chatbot
riepilogo e incidenti con un amministratore e il diniego con un lettore privo di grant.
Confrontare le osservazioni dei due collector e verificare che una fonte scaduta
non dia stato sano. Ripetere dopo rinnovo e riavvio. La sonda iniziale verifica mTLS,
readiness e rifiuto di entrambe le chiamate senza ricevuta.

### Aggiornamento settimanale di OntoPiA

La prima copia e il perimetro D-180 restano nella consegna. Per scegliere la fonte
delle successive usare il campo `ontopia` di `scripts/a5/laboratorio.json`.
Il valore iniziale `@initial` riprende il repository GitHub del lock di raccolta,
`HEAD` segue il ramo predefinito. Per fissare un altro ramo o repository, per esempio,

```json
{"ontopia": {"repository": "ente-esempio/catalogo-esempio", "branch": "stabile"}}
```

La consegna espande questi valori in `policy.json`, campo `weekly`. Chi prepara
direttamente i materiali per `services.py` deve impostare `weekly.repository`
nella forma `organizzazione/repository` e `weekly.branch` al nome breve del ramo
oppure a `HEAD`. La fonte deve essere pubblica e compatibile con il costruttore
OntoPiA, inclusi i percorsi delle ontologie, dei vocabolari e della licenza.
Non aggiungere URL, credenziali o opzioni Git. Il ramo non modifica i pin iniziali.

La fase `avvio` richiede la distinta di apertura ACKED e installa
`ouf-ontopia.service` e `ouf-ontopia.timer`. Non occorre raggiungere Internet
per avviare i servizi. Conservare il checkout verificato, l'inbox della generazione,
il JDK 21, Git e il client PostgreSQL. Anche con runner registrato, A5
prepara la connessione temporanea con la proiezione `ontopia_check.HEAD`
e revoca il lettore al termine della verifica. Il timer persistente si attiva al boot e ogni ora
dopo l'avvio ordinato D-229. Il limite di sette giorni decorre dalla prima
consegna o dall'ultimo controllo riuscito, anche se il commit era invariato.

| Evento | Comportamento |
|---|---|
| Rete assente, ramo spostato o risposta Git anomala | Fino a tre tentativi brevi per operazione. Le attese successive durano 1, 2, 4, 8, 16 e poi 24 ore, senza scadenza definitiva. |
| Nuovo commit | Clone superficiale senza checkout automatico, verifica di commit, oggetti, percorsi, modi e dimensioni. Il JAR della distinta produce il formato 2. Il lettore verifica licenza, contenuto, chiusura, sorgenti storiche e ricerca locale D-144. |
| Sorgenti incompatibili | Un albero Git non ammesso o una licenza diversa comportano il rifiuto di quel commit. |
| Memoria o spazio insufficienti, processo interrotto, tempo scaduto | Il rinnovatore riprova con le stesse attese crescenti. Registra la prossima scadenza prima della costruzione. |
| Candidata pronta | Attende una finestra di manutenzione, cambia il frame D-141 e riavvia soltanto Semantic tramite D-229. |
| Semantic non parte | Il rinnovatore o D-229 riattiva la copia precedente con una nuova epoca e conserva la candidata per il prossimo tentativo. |
| Pubblicazione, ACK o indici in attesa | La copia rimane selezionata. Il guardiano continua a sorvegliare gli altri servizi. |

La costruzione settimanale richiede almeno 2.048 MiB di memoria disponibile
prima di partire. Il servizio usa priorità ridotta e un limite di 1.536 MiB
senza swap. Le due JVM sequenziali hanno ciascuna un heap massimo di 1.024 MiB:
sulla copia nazionale vera 640 MiB non bastano e 768 MiB non lasciano margine.

#### Selezione della copia e ripresa

La distinta A5 con rinnovo settimanale monta in sola lettura la copia iniziale
e la directory `ontopia-updates`. Spring importa all'avvio il file facoltativo
`current.properties`. Prima del primo cambio valgono i pin della distinta.
Per le installazioni preparate con il vecchio profilo occorre consegnare anche
questa configurazione e i programmi aggiornati di rinnovo TLS e salvataggio.

Il file `release.json` è il giornale del rinnovatore. La ricevuta distingue
l'ultima copia confermata, la precedente e la candidata. Le fasi sono le seguenti.

1. In `PREPARED` la copia è completa e verificata. Prima di prendere i
   blocchi delle ricevute e dell'esecutore A2, il rinnovatore osserva per
   un minuto al massimo se ci sono sessioni applicative impegnate.
   PostgreSQL restituisce un booleano da `pg_stat_activity`. Non si leggono
   query o pratiche. Una pausa tra due transazioni può sembrare un momento
   tranquillo e anche un lavoro periodico può risultare attivo. Alla scadenza
   si procede comunque. Rimangono i vincoli di sicurezza di D-141 e D-229.
2. In `SWITCH` si prepara un nuovo file di pin con epoca crescente, lo stesso
   hash del catalogo di base e il manifesto scelto. Sul PostgreSQL D-213
   identificato dalla ricevuta si usa il canale locale di manutenzione.
   Nel ruolo proprietario si eseguono in una transazione lo svuotamento
   ordinario D-141, la conferma solo a discovery quiescente e l'attivazione
   del digest D-144. Se ci sono lavori discovery pendenti la transazione
   si annulla e si riprova al prossimo giro. L'evento ACTIVATE permette di
   riconoscere una transazione già conclusa dopo la perdita della risposta.
3. Prima del commit il rinnovatore salva l'identificativo di avvio.
   Dopo il commit sostituisce atomicamente `current.properties` con directory,
   manifesto e file dei pin. Al boot, dopo PostgreSQL e prima di Semantic,
   D-229 controlla la generazione. Se il frame precedente risulta ancora attivo,
   avvia quella copia e lascia la candidata pronta. Altrimenti verifica
   l'evento di attivazione e completa la selezione. Se Semantic non parte,
   D-229 esegue il ritorno, verifica la ripartenza e prosegue con gli altri
   livelli. Il completamento dell'avvio abilita il guardiano.
4. Dopo il riavvio il rinnovatore libera entrambi i blocchi e attende fino
   a 15 minuti per due letture concordi di pubblicazione D-180, catalogo,
   termini, ACK e indici v2/v3 con manifesti e pagine. Prima di registrare
   la conferma ricontrolla sotto blocco ricevuta, avvio, selettore, frame,
   epoca e pubblicazione corrente. Se manca la conferma riprova.
5. In `RETURN` il manifesto precedente usa una nuova generazione D-141 e
   una nuova epoca. Serve Semantic con V58 e ripubblicazione governata D-180.
   Se la candidata aveva pubblicato, il ritorno richiede una nuova pubblicazione
   confermata. Se non era arrivata a D-180, la pubblicazione precedente
   resta valida solo con catalogo e generazione degli indici invariati.
   Dopo la verifica il timer riesamina il ramo e riusa la candidata se
   il commit coincide. In `REJECTED` controlla il ramo ogni settimana.

`ouf-stato` e `python3 -I -B scripts/ouf-collaudo leggi "$SITO"` (dalla radice del clone, con `SITO` uguale alla radice della generazione) indicano commit, impronta, date UTC,
motivo dell'attesa e versione rifiutata. Controllare anche
`journalctl -u ouf-ontopia.service`. Il codice 75 indica attesa o avviso.

Per la prova isolata su Linux servono immagini locali PostgreSQL 17 e JDK 21
con Git e sh. Il programma prova A, B, A e ancora B sullo stesso PostgreSQL temporaneo,
usa il costruttore del JAR, pilota i worker di Semantic e simula il destinatario
Onboarding. Non espone porte. Un ritorno D-180 respinto dà esito non riuscito.

```sh
python3 -B tests/integration/prova_ontopia_settimanale.py \
  --postgres "$PG_IMAGE" --java "$JDK_IMAGE" --jar "$SEMANTIC_JAR"
```

### Elenchi delle sorgenti native

`nativeSources` è il registro privato per la mediazione Gateway, fornito nei parametri
di consegna. Per ogni sorgente qualificata, la chiave è `sha256:` seguita dal digest
del JSON canonico di tenant, sourceId, generation e collection secondo il contratto
codelist. Il valore contiene solo `host` DNS e `port` intera. Verificare dalla rete
del Gateway risoluzione, raggiungibilità, fiducia reciproca e il contratto POST
di probe e snapshot per ogni voce. Mantenere il registro fuori dal clone.
Il Gateway sceglie la voce dalle coordinate verificate della richiesta.

Le due rotte sono per Ingestion. La matrice impone il chiamante I e il destinatario
SOURCE. Nessun client umano, THS o MCP riceve i due scope. Una pratica di sorgente
nativa può richiederle indirettamente. Le letture dei vocabolari Semantic usano
altre rotte. Con `nativeMode` uguale a `disabled` e `nativeSources` vuoto le due rotte restano spente anche fuori laboratorio. Con `configured` servono sorgenti reali. Vedere [controllo del registro e delle rotte](../tools/site_profile/access.py).

### Runner per i rilasci

Impostare la variabile di repository `OUF_RUNNER_LABEL` al valore di `runner.label`
nella consegna privata. Controllare che sia univoco. Per `module-install.yml`
mantenere anche `OUF_INSTALL_ROUTES` e la sua impronta `OUF_INSTALL_ROUTES_SHA256`
coerenti con la revisione approvata. Il job intent seleziona la stessa etichetta
dalla mappa verificata. Non assegnare al runner etichette delle qualificazioni storiche.

Per ogni job self-hosted, anche dopo finish, depositare un nuovo file di registrazione
e avviare dal checkout verificato

```sh
python3 -I -B scripts/a5/services.py runner "$SERVIZI"
```

Il comando riconcilia la registrazione sul piano già autorizzato. Durante il cambio
di unità, in assenza del file o con file già consumato restituisce 75. Riprenderlo
senza inviare una seconda volta il workflow. Ogni registrazione usa lo stesso nome
e la stessa etichetta su una nuova directory volatile. Verificare sulla piattaforma
che il job in attesa mantenga run e tentativo e sia preso in carico dopo il ritorno.
Controllare la coda prima delle scadenze del fornitore e della finestra approvata.
Provare due job consecutivi, controllando che il primo runner sia terminato prima
della seconda registrazione.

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
   coppie iniziali. Con IAM locale, `materiali` prepara M8 e i file del Gateway.
   Seguono etcd e Gateway privato per la fotografia richiesta da A2.
2. Per ogni modifica di A2, esaminare il piano con il comando sotto. Scegliere la fase indicata
   da `prepara` tra draft, created e live. Il responsabile deposita solo il digest approvato in
   `ROOT/servizi/a2-<fase>.sha256`, root:root 0600. A parità di file non viene chiesto un voto.
3. Il comando indica il prossimo workflow. Eseguirlo dalla postazione autorizzata.
   Per `d213-databases.yml` impostare END con il termine UTC approvato. In caso di RETRY
   riprendere i job dello stesso run. Rilanciare `prepara` anche per registrare il runner
   del job successivo. La ricezione delle cinque CREATED fa rigenerare il profilo BASE.
   Prima dell'import Keycloak esaminare `iam-additions.json` e `authorization.json`
   in `ROOT/servizi/draft`. Depositare il digest stampato in `ROOT/servizi/iam.sha256`
   solo dopo la decisione IAM. La fase `iam` usa il bootstrap esistente per la banca
   già prevista nel piano, avvia Keycloak, verifica issuer e collegamento SQL,
    verifica gli indirizzi pubblicati dall'emittente e attiva i produttori dei token.
   Seguono proxy e controllo Gateway. Il numero di voti resta invariato.
4. Seguire `module-install.yml` e `gateway-release.yml` nell'ordine indicato. Dopo Onboarding e AVVIO pubblicare i primi permessi, rimuovere lo scope temporaneo e chiudere le sessioni del client THS. Attestare `bootstrap` solo dopo la verifica. Dopo Semantic, UDP e Ingestion confermare la scheda CSV, verificare `ALIGNED` e attestare `active`. Usare i file e le impronte richieste da `Verificare HUMAN`. Seguono M8, lettori, catalogo ACKED e profilo live prima di MCP. L'apertura resta una decisione separata. [Sequenza completa](INSTALLARE_OUF.md)
   Per D-244 i permessi di servizi e persone e le assegnazioni di ruolo valgono fino a revoca.
   La destinazione registra una sola volta l'istante UTC dell'installazione in `eligibleFrom`.
   Alla ripresa conservarlo anche per `validFrom` e `csv_eligible_from`. Il JSON richiede
   `"validUntil": "UNTIL_REVOKED"`. Solo un permesso esplicitamente temporaneo usa un istante
   RFC 3339 come termine. Nessuna conferma periodica. Restano le scadenze di certificati,
   dominio, token, consensi e mandati.
5. Con apertura verificata, `finish` installa l'avvio ordinato e il guardiano. `ouf-accendi.service`
   è un alias dell'unica unità `ouf-platform-start.service`. Evitare due avviatori concorrenti.
   Per l'installazione da kit, `ouf-salvataggio-ripresa.service` riprende automaticamente
   al boot e dopo le attese. Conservare il kit privato allo stesso percorso.
   Il servizio rispetta le approvazioni HUMAN e le ricevute A2. Riparte dai CID
   ammessi e termina quando installazione e programmazione sono concluse. Il guardiano copre i
   servizi della generazione attiva dopo finish. Per host distinti servono i rispettivi runner,
   connettività, trust e ricevute. La verifica di avvio esistente controlla i CID sul motore locale.

Dopo la prima pubblicazione `ouf-permessi-csv.service` legge la politica attiva a ogni
controllo programmato dei certificati. Verificare `ROOT/journal/policy/status.json` e
il journal dell'unità. Le pubblicazioni successive possono cambiare i diritti umani e la
designazione amministrativa. In caso di differenza controllare il motivo e le revoche
in Authorization. Il lettore lascia i servizi in esecuzione e non ripristina i diritti.
Solo i termini espliciti compaiono in `scadenze.json` come `permesso-*`.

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
systemctl is-enabled ouf-platform-start.service ouf-guardian.timer ouf-certificati.timer ouf-ontopia.timer
systemctl is-active ouf-guardian.timer ouf-certificati.timer ouf-ontopia.timer
systemctl show ouf-accendi.service -p FragmentPath -p Result
ouf-stato
ouf-certificati stato
python3 -B -m tools.site_profile.operations receipt "$ROOT/servizi/live" /opt/ouf-a2/state
python3 -B -m tools.storage.generation prepare "$ROOT/servizi/live/storage.json"
journalctl -b -u ouf-platform-start.service -u ouf-guardian.service --no-pager
```

Il banco completo interrompe anche il primo avvio di Keycloak, dopo la creazione
della banca. Dopo ogni ripresa verifica identità della banca e del ruolo, sessione
SQL cifrata, chiave pubblica dell'issuer e accesso umano. La prova generale usa
la stessa configurazione PostgreSQL e ricontrolla la sessione dopo i rinnovi.

Per ciascuno dei due riavvii ordinati eseguire nella VM `systemctl reboot`.
Poi dalla console PowerShell dell'host Hyper-V, esclusivamente sulla VM di prova accesa

```powershell
Stop-VM -Name $NomeVmDiProva -TurnOff
Start-VM -Name $NomeVmDiProva
```

Verificare che nessun intervento manuale sia necessario per riaprire la generazione.
Per il guardiano usare solo il proxy pubblico della VM isolata, senza cancello, con il timer attivo.
Annotare CID e StartedAt. Dopo `docker stop "$PROXY"` attendere più cicli e verificare che
rimanga fermo. Ripartire con `ouf-accendi` e controllare il servizio prima della seconda prova.
Simulare una caduta con `docker kill --signal=KILL "$PROXY"`. Controllare uscita non zero
ed evento die senza stop o destroy. Dopo almeno tre secondi e i cicli di riprova verificare
con `ouf-stato`, StartedAt e giornale la ripartenza dello stesso CID. Con eventi incompleti
la ripartenza non è autorizzata. La regola è in `tools/platform_restart/recovery.py`. Concludere il percorso CSV sintetico fino a UDP
senza aprire Internet automaticamente.

## Workflow esclusi dal runner di rilascio

Queste procedure di diagnosi, transizione e laboratorio conservano la selezione storica.
Non usarle sulla nuova generazione. Anche `release-readiness.yml` osserva la vecchia installazione
con accesso diretto al motore o tramite sudo, privilegi esclusi per il nuovo runner.
Il controllo dei percorsi attivi è in
[test_installer_release_path.py](../tests/test_installer_release_path.py).

- `acquisition-artifact-transport.yml`, `acquisition-redaction-artifact-transport.yml`, `application-runtime-input-preparation.yml`
- `candidate-public-roots.yml`, `channel-check.yml`, `chat-only-recovery-delivery.yml`
- `chat-only-recovery-installed-read.yml`, `chat-recovery-effective-flags-read.yml`, `chat-recovery-executor-delivery.yml`
- `chat-recovery-image-custody.yml`, `chat-recovery-metadata-read.yml`, `chat-recovery-migration-contract.yml`
- `cloud-admission-policy-diagnosis.yml`, `coordinated-boot-failure-diagnosis.yml`, `csv-functional-stage3-read.yml`
- `current-r12-custody-read.yml`, `discovery-installation-bindings.yml`, `discovery-operational-access.yml`
- `discovery-packaged-flyway-recovery.yml`, `discovery-release-plan.yml`, `discovery-rollout-topology-read.yml`
- `discovery-spring-startup-recovery.yml`, `durable-v11-target-stage.yml`, `ingestion-read-transport-candidate.yml`
- `installation-owner-candidate.yml`, `linked-property-config-read.yml`, `linked-property-migration-read.yml`
- `linked-property-runtime-read.yml`, `mounted-configuration-custody-read.yml`, `post-host-network-native-read.yml`
- `preboot-dns-shape-read.yml`, `privileged-discovery-preflight.yml`, `provider-role-accounts.yml`
- `provider-role-artifact-plan.yml`, `provider-v2-admission-manifest-reader.yml`, `provider-v2-creation-topology.yml`
- `provider-v2-frame-context-read.yml`, `provider-v2-image-rootfs.yml`, `provider-v2-network-collisions.yml`
- `provider-v2-network-declarations.yml`, `provider-v2-network-handover.yml`, `provider-v2-semantic-peer-port.yml`
- `provider-v2-target-routing-metadata.yml`, `r12-public-service-read.yml`, `r3-v40-adapter-transport.yml`
- `remediated-discovery-release-plan.yml`, `remediated-discovery-target-stage.yml`, `replacement-configuration-composition.yml`
- `resilient-worker-target-intake.yml`, `retained-network-allocation-read.yml`, `retained-network-dependencies-read.yml`
- `retained-udp-startup-read.yml`, `semantic-current-cutover-host.yml`, `semantic-current-cutover-inputs-target.yml`
- `semantic-current-r9-transition-read.yml`, `semantic-database-cutover-metadata.yml`, `semantic-replacement-configuration.yml`
- `semantic-smoke-quiescence.yml`, `semantic-target-backup.yml`, `semantic-workload-custody-stage.yml`
- `signed-discovery-target-stage.yml`, `source-revision-authorization.yml`, `source-revision-custody.yml`
- `source-revision-delivery.yml`, `source-revision-engine-availability.yml`, `source-revision-governed.yml`
- `source-revision-human-recovery.yml`, `source-revision-native-owner.yml`, `source-revision-postboot.yml`
- `source-revision-preparation-access.yml`, `source-revision-runtime-inventory.yml`, `source-revision-spring-channel-read.yml`
- `v11-image-import-engine-read.yml`, `vertical-mock-admin.yml`, `vertical-mock-module-release.yml`
