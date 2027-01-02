# Cattura fuori host e ricostruzione su un secondo host

> [Percorso dalla prima installazione](INSTALLARE_OUF.md#copia). Per il sito nuovo seguire la prima sezione. Le procedure logiche successive sono superate per il ripristino fisico.

## Sito nuovo A5 con Keycloak locale

Conservare fuori macchina il checkout completo e pulito del deploy, Git,
age verificato e le istruzioni per rete, DNS, ora e accesso amministrativo.
Tenere separata l’identità privata age. Il campo `revision` del manifest
indica il commit Git esatto da usare per il soccorso. Il pin del manifest
va conservato a parte. Le vecchie copie non sono compatibili.

La procedura riguarda le consegne di laboratorio e produzione con Keycloak
del sito, anche con runner registrato. Richiede un motore dedicato, volumi
locali e assenza di R3. Il kit genera sempre Keycloak locale. Per un profilo
servizi con IAM esterno si salvano solo le cinque banche applicative.
Il gestore dell’IAM deve rendere di nuovo disponibili il servizio, le
autorizzazioni e i suoi materiali esterni prima del controllo di accesso.
Concordare il fermo notturno. La durata comprende
la lettura e la cifratura di dati e immagini. Il profilo fisico
`physical=a5` del manifest v2 usa `docker-inventory.age` e
`host-files.age`. Aprirlo con i comandi sotto. Le procedure logiche più
avanti restano per il laboratorio. Possono escludere dati e chiavi e non
sono accettate da `ripristina`.

### Attivazione con il kit

Nel modello di `parametri.json` indicare in `backupRecipient` la sola chiave
pubblica age del custode. Per una chiave age nativa ricavarla sul PC con
`age-keygen -y "$IDENTITA"`. Non portare la chiave privata sul sito.
Prima di trasferire il kit o programmare il prelievo, con la stessa revisione
sul PC del custode e l'identità fuori dalla cartella del kit, eseguire

```powershell
python -I -B scripts/a5/ripristina.py verifica-prelievo "$Kit" "$Identita"
```

Il comando controlla la distinta e confronta il destinatario con la parte
pubblica derivata da `age-keygen -y` o `ssh-keygen -y`. Se il confronto fallisce,
correggere il destinatario, ricomporre il kit e ripetere il controllo.
Senza chiave pubblica le copie rimangono spente. Con la chiave, verificare
a fine installazione che siano attivi i due timer e il servizio di ripresa
su richiesta.

```sh
systemctl is-active ouf-salvataggio.timer ouf-salvataggio-controllo.timer ouf-salvataggio-riaccendi.path
```

Per la prima prova concordare il fermo e usare
`systemctl start ouf-salvataggio.service`. Effettuare subito il prelievo
dal PC. **Fino alla prima apertura confermata il sito non è protetto.**
Se il prelievo fallisce, controllare la chiave e lo spazio disponibile.
Prima della prima conferma non si eliminano copie. In seguito si tengono
le ultime tre e, se più vecchia, l’ultima aperta dal custode. Una cartella
in via di eliminazione scompare subito dall’elenco. Al riavvio o alla
copia successiva il programma completa la pulizia.

Alle 02:30 locali servono spazio per una copia aggiuntiva e almeno 2 GiB
di riserva. Prima del fermo il programma controlla il mirror OntoPiA attivo
e il precedente. Sceglie fra i dati disponibili una pratica visibile, un
oggetto attivo, un originale e un CSV pubblicato. Registra le eventuali
assenze. Controlla sempre accesso, permessi e inventario.

La copia riserva la manutenzione prima del primo arresto. Se trova un
rilascio in corso rinuncia e lo segnala nel giornale. Durante SWITCH o RETURN
di OntoPiA rinvia il fermo e riprova dopo 15 minuti. La salute segnala il
rinvio dopo sei ore dal primo tentativo. Un fallimento della copia apre
subito un episodio distinto dall'età della copia e della conferma del PC. Se la copia fallisce,
la riaccensione ha comunque la precedenza. Riprova dopo 30 secondi, poi
dopo un minuto e così via, fino a 15 minuti fra i tentativi. Se il processo
muore, `ouf-salvataggio-riaccendi.path` attiva la sola riaccensione.
Un arresto esplicito dell’operatore resta valido. Dopo un blackout la pausa
temporanea scompare e interviene l’avvio ordinato. La richiesta di
riaccensione resta su disco fino al successo o allo stop esplicito. Un orario saltato non
provoca un nuovo fermo.

Consultare `journalctl -u ouf-salvataggio.service -u ouf-salvataggio-ripresa.service`.
A sito riacceso si rileggono i cifrati e si confrontano gli stessi campioni.
Solo dopo questi controlli la copia viene pubblicata in `/var/backups/ouf-a5`.

### PC del custode

Usare un alias SSH già verificato per l'accesso amministrativo abilitato
anche a SCP, senza inoltro dell'agente. Sul PC Windows con Python, age e
OpenSSH disponibili, dalla copia fidata del deploy, programmare una volta
il prelievo delle 07:30 nella sessione del custode.

```powershell
python -I -B scripts/a5/ripristina.py programma-prelievo "$AliasSSH" "$Generazione" "$Copie" "$Identita"
```

Per l'esecuzione singola usare il percorso remoto
`A5="/opt/$GENERAZIONE-deploy/scripts/a5/ripristina.py"`. Annotare separatamente
la cartella e il pin restituiti dal prelievo.

```sh
python -I -B scripts/a5/ripristina.py preleva "$ALIAS" "$A5" "$COPIE" "$IDENTITA"
python -I -B scripts/a5/ripristina.py verifica "$COPIE/$CARTELLA" "$IDENTITA" "$PIN"
```

La cartella padre deve già esistere ed essere dedicata a un solo sito.
Usare un disco privato cifrato. La decifratura avviene in flusso.
Il PC sincronizza i tre file e pubblica la cartella prima di scrivere
`verificata.sha256`. Su Windows usa rinomine con scrittura immediata.
Il PC confronta le impronte, apre gli archivi e controlla i membri prima
di confermare via SSH con una prova letta nell’inventario cifrato.
Una chiave errata non aggiorna la conferma. Il PC conserva una copia
al giorno per gli ultimi 14 giorni
disponibili, una per il mese corrente e tre mensili precedenti fra i mesi
disponibili. Elimina solo le cartelle marcate dal prelievo.
Il comando server `controlla` segnala conferma mancante o età di almeno
48 ore della copia o della conferma. Una nuova lettura della stessa copia
non azzera il contatore. Se la copia è in corso il controllo orario viene
rinviato. Una volta al giorno e quando cambia l’elenco, il controllo
rilegge i cifrati di tutte le copie conservate.
In `integrita.json` registra le cartelle e i pin in `copies`, l’ora in
`when` e l’esito in `ok`. Un controllo mancante, vecchio o fallito richiede
una verifica. Il solo avviso locale non rileva un server spento.

Per controllare la postazione sul primo inventario pubblicato e programmare il prelievo anche con systemd utente seguire la [guida operativa](INSTALLARE_OUF.md#copia).

### Dopo la perdita

Isolare la vecchia macchina e preparare una Debian 13 amd64 pulita con
Python 3.13, Git, age, GNU tar, OpenSSL, nftables, systemd, ip, nome e indirizzo coerenti con la
consegna e ora sincronizzata. Riapplicare DNS e `ingressi/hosts` del kit.
Usare la stessa organizzazione dei dischi, con le destinazioni sullo
stesso filesystem della radice, supporto per attributi estesi e spazio
per i dati estratti. Usare un checkout
fidato root esterno alle destinazioni, per esempio sotto `/root`. Da root
con il supporto di soccorso privato e l'identità 0600 montata solo qui

```sh
python3 -I -B scripts/a5/ripristina.py controlla-destinazione "$COPIA" "$IDENTITA" "$PIN"
python3 -I -B scripts/a5/ripristina.py ripristina "$COPIA" "$IDENTITA" "$PIN"
ouf-stato
systemctl list-timers 'ouf-salvataggio*'
```

Usare il pin custodito separatamente. Una copia cifrata per una chiave
pubblica non autentica da sola il mittente. Il comando esegue codice
ripristinato con privilegi di amministrazione. Usare solo una copia fidata.
Prima di scrivere, il programma verifica il commit, i file del programma,
la configurazione macchina e la disponibilità degli UID e GID originali.
L’estrazione rilegge il flusso cifrato. Non viene salvato un tar in chiaro.
I dati già estratti sono privati e restano necessari per la ripresa.

La ripresa è automatica. Prima dell'estrazione il servizio
`ouf-salvataggio-ripresa.service` viene collegato alla stessa operazione
su questa macchina. Lasciare disponibili checkout, copia e identità agli
stessi percorsi. Se manca il supporto protetto, rimontarlo. Il servizio
riprova ogni minuto. Consultare `journalctl -u ouf-salvataggio-ripresa.service`
per distinguere l'attesa da una difformità da correggere.
Non cancellare `/var/lib/ouf-ripristino.json` né spostare i dati.
Il programma riprende dalla prima fase incompleta e riconosce le cartelle
già spostate. Se l’estrazione si interrompe, la ripete in un’area privata.

Durante i controlli un filtro nftables chiude l’ingresso esterno anche
per Caddy. Al riavvio il motore deve ricaricare il filtro prima di partire.
Lasciare intatti il filtro e la configurazione temporanea del servizio.
La verifica comprende la lettura del catalogo vivo attraverso lo stesso
lettore temporaneo usato dal timer OntoPiA. Dopo i controlli il programma abilita le unità, riapre il traffico e salva
nel giornale il legame fra piano originale e nuova macchina. Conservare
il giornale anche per i successivi lanci della stessa consegna.
A giornale concluso, per la stessa macchina e lo stesso pin rimane possibile
solo la pulizia degli avvisi. Rimuovere il
supporto privato e verificare il login HUMAN e l’ingresso dall’esterno.
Se il sito usa un runner registrato, registrarlo di nuovo con un nuovo
token tramite il comando `runner` di `scripts/a5/services.py`. La home
del runner e il file `runner.token` restano fuori dalla copia.

Il controllo automatico effettua un nuovo grant di servizio firmato,
verifica la pratica con la promozione UDP, l'oggetto e la revisione,
l'originale S3 rispetto alla banca, il CSV pubblico e la politica attiva.
Verificare subito una nuova copia fuori macchina.

### Perimetro

Si recuperano lo stato fisico di PostgreSQL 17 (cinque banche applicative
e `ouf_iam`), la directory del deposito SeaweedFS, etcd e la pubblicazione
statica, il mirror iniziale e gli aggiornamenti OntoPiA, giornali, codice,
pacchetti, motore e immagini, unità e materiali TLS compreso Caddy se attivo.
Il ripristino fisico conserva identificatori, ruoli e OID legati alle ricevute.
Non eseguire anche un import logico o un secondo bootstrap IAM.
Sono riservati in particolare `issuer.key`, `postgres.key` o `server.key`,
`truststore`, `clients/*`, `fingerprint`, `mcp-fingerprint`, `csv-semantic`,
`udp-private-value`, `onboarding-private-value`, le credenziali S3 e delle
banche, le chiavi del realm e il materiale ACME. La chiave privata age, le
chiavi SSH, la firma R3 e l'account di un runner esterno rimangono fuori.
Per i rilasci di modulo si recuperano le chiavi pubbliche delle ricevute. Le chiavi private di firma sono escluse. Conservarle separatamente per i prossimi rilasci.
Per TLS fornito dall'ente predisporre anche i file esterni per il prossimo
rinnovo. La copia contiene la coppia attiva installata.


## Profilo v2, ricognizione e copia

Il [modello parametrico](../config/capture-profile-v2.example.json) mostra i campi.
Usare un launcher distribuito con pin qualificato e una directory privata root
0700 fuori dalle radici della cattura. Il pin nullo nel repository rifiuta l'esecuzione.
Il profilo server e il file di collegamento Windows sono distinti.

### Sul server

Dalla radice del checkout custodito, in una shell Bash dell'operatore autorizzato,
con Python isolato e i percorsi predisposti per il sito, eseguire un passo per volta.
Il reindirizzamento conserva la proposta privata. Il lettore non modifica il sistema.

```bash
umask 077
set -o pipefail
export OUF_PYTHON=/usr/bin/python3.13
export OUF_CAPTURE_PROFILE=/root/capture/profilo.json
export OUF_CAPTURE_APPROVED=/root/capture/piano.txt
bash ops/vps/capture.sh propone > "$OUF_CAPTURE_PROFILE"
```

Leggere `proposal.decisions`, completare i campi corrispondenti e rimuovere
solo le decisioni risolte. Il piano richiede il dizionario vuoto. Controllare anche
le regole proposte e la loro precedenza. Per riusare le scelte locali si può
impostare `OUF_CAPTURE_SEED` su un JSON privato 0600 distinto dall'uscita.
Accetta `recipients`, `custodian`, `outputRoot`, soglie, socket, selettori
`postgres` e `etcd`, e un sottoinsieme di `survey` con ambito, radici,
esclusioni motivate, regole, collegamenti SQL, sorgenti, banca IAM, prefisso, destinazione e lettori
proxy e storage. La proposta calcola un nuovo identificativo, le impronte di
docker, nice e age e i selettori deducibili. Preparare la directory padre di
`outputDir` privata. Il passo apply crea la sottodirectory del run.

```bash
bash ops/vps/capture.sh plan | tee "$OUF_CAPTURE_APPROVED"
```

Ogni blocco o avviso indica oggetto, motivo e azione. Configurazioni illeggibili
e ricevute storiche restano byte per byte, salvo le esclusioni di custodia.
Gli oggetti sconosciuti richiedono una decisione. Controllare l'uscita del
comando e l'elenco completo. Usare un percorso nuovo per ogni run. Eseguire
apply solo dopo l'approvazione umana di quel preciso piano.

```bash
bash ops/vps/capture.sh apply
```

Il comando legge l'unica riga finale `Piano SHA256` dal documento approvato
e ripete il censimento sotto lock. L'impronta identifica la decisione.
Le stime nel testo servono a valutare il lavoro e possono cambiare.
La revisione del piano non autorizza la reinstallazione.

### Che cosa richiede una nuova approvazione

- L'impronta comprende versione, commit, avvio del sistema, registro, profilo
  con regole ordinate, radici, destinazione, ambito e run, famiglie di archivio,
  identità e collegamenti dei contenitori, volumi, reti, immagini, banche,
  schemi, tabelle, unità, risorse APISIX e realm per nome. Comprende le classi
  con la motivazione, le esclusioni di custodia, i blocchi e i parametri di
  configurazione, anche riservati. Per i file di configurazione vale l'impronta
  dei byte anche se il formato è sconosciuto. Per i link vale la destinazione.
- La regola approvata copre le singole prove, i dati e i file ricreabili
  o esclusi per profilo. La rotazione di un log e una nuova ricevuta sotto
  una regola di classe `prova` lasciano valida la decisione. Un file sconosciuto,
  la perdita di una famiglia obbligatoria o una nuova esclusione D072 richiedono
  revisione. Restano fuori dall'impronta dimensioni, tempi del filesystem,
  conteggi IAM, righe delle tabelle di prova e tempi di aggiornamento APISIX.
  I limiti e i problemi bloccanti restano vincolanti a ogni lancio.
- Per spiegare le differenze tra processi, la CLI `plan` conserva un indice
  privato 0600 nella directory padre di `outputDir`, con nome
  `.capture-decision-<SHA256>`. Contiene etichette e impronte per oggetto.
  Custodirlo localmente insieme al piano fino al termine delle riprese.
  L'indice serve solo alla diagnosi. Senza di esso una differenza blocca
  comunque la copia, ma il solo SHA256 non permette di ricostruire i nomi.
  `--measure` e la funzione `make_plan` non scrivono questo indice.
  Rigenerare i piani precedenti alla separazione fra decisione e misure.

Ripetere lo stesso apply per riprendere. I cifrati confermati vengono riverificati.
Prima di pubblicare il manifest il lettore ripete il censimento e rilegge i dump.
Confronta per tabella le righe COPY filtrate, per file percorso, metadati e
contenuto, e per chiave o percorso i dati extra etcd e i livelli scrivibili.
Se cambia qualcosa rifà le famiglie interessate, entro tre tentativi. Un cambio
di configurazione o di perimetro richiede un nuovo piano. Una cattura già
pubblicata rimane immutabile. Il controllo finale non è una transazione
distribuita. Per la cancellazione sospendere le scritture interessate e tenerle
sospese fino alla decisione.

- Il solo ambito v2 di scrittura è `completo`. Rigenerare i vecchi profili e
  piani. Il lettore `verify` riconosce ancora gli archivi storici. Ogni banca
  connettibile va nel dump. La proposta legge il catalogo e tratta le nuove
  tabelle applicative come dati. L'inventario IAM PostgreSQL controlla anche
  i conteggi delle tabelle di identità.
- La ricerca unisce `roots`, bind, unità e dipendenze su percorsi assoluti,
  nomi con prefisso ouf e proprietari locali dedicati nelle directory
  amministrative e dei comandi. Aggiungere percorsi non deducibili, inclusi
  archivi non montati, personalizzazioni dell'host e fonti esterne autorizzate.
  Un file privo di destinazione blocca il piano.
- Le regole sono ordinate per prima corrispondenza, con glob che attraversano
  anche più livelli. I tipi sono `file`, `volume`, `table`, `layer` (nome
  contenitore) ed `etcd` (SHA256 della chiave fuori prefisso). Le esclusioni e
  le classi ricreabili scelte dal sito richiedono in `survey.omissions` una
  motivazione per ogni oggetto effettivo, indicizzato con tipo, spazio e nome
  completo, anche per `denied`. Controllarle nel piano prima dell'approvazione.
  Le esclusioni obbligatorie D-072 prevalgono sulle inclusioni. Dichiarare
  esplicitamente le sedi di firma, runner, accessi temporanei e supporti fisici
  sostituiti da dump. Ispezionare a parte archivi annidati e file opachi.
  I filtri automatici non riconoscono ogni possibile formato di chiave.
- Volumi locali anche anonimi, livelli Docker e chiavi extra etcd sono misurati.
  In assenza di regole esplicite la soglia per singolo oggetto è `smallMiB`
  (16 di default). Sopra soglia occorre scegliere destinazione e classe.
  Le regole sui volumi governano i loro file. I cambiamenti esclusivi dei
  livelli sono in `docker-inventory.layers`, con operazione, metadati e
  contenuto in base64. Per SQLite esporre il database in un volume o bind.
  La lettura usa l'API di backup in memoria, controlla l'integrità e include
  il file autonomo senza journal, WAL o SHM originali.
- La lettura etcd richiede il permesso di leggere tutto lo spazio delle chiavi.
  In `etcdExtra` restano le coppie ammesse fuori prefisso anche se manca
  lo snapshot. `logical-d072` segnala la presenza di materiale vietato,
  `logical` la copia logica senza snapshot, per esempio su membri privi
  degli strumenti di staging. Ripristinare esplicitamente le coppie necessarie
  decodificando chiave e valore. Non riattivare lease storici. La copia
  logica non conserva la cronologia interna del membro.
- Per documenti di prova l'indice cifrato separa `fileTimeNs` da `eventAt`
  (null se la data esplicita con fuso manca). Per ogni relazione verificabile
  impostare `survey.links`, ad esempio
  `[["*/receipts/*.json","receiptId","DB/SCHEMA/TABLE","COLUMN"]]`.
  Il secondo campo è una chiave JSON semplice oppure `$sha256` dei byte.
  Usare identificativi testuali senza escape COPY o numeri interi. Il
  confronto richiede la presenza del riferimento nella colonna del dump,
  anche all'apertura. Senza regole restano disponibili gli indici e le
  impronte, senza attestazione di relazione applicativa.
- Le famiglie file richieste sono `approvazioni`, `rilasci`, `profili`,
  `autorizzazioni`, `proxy`, `gateway-file`, `certificati`, `unita`, `timer`,
  `sudoers`, `temi` e `provider`. Conservare i nomi delle famiglie nel modello.
  Per i file YAML occorre PyYAML nell'interprete isolato. Destinare a
  `gateway-file` la proiezione delle risorse APISIX con ID, per esempio un bundle
  con `resources[].kind/id/body`. Dare ai file di servizio senza rotte una famiglia
  separata. Il confronto usa le risorse effettive sotto `gatewayPrefix` in etcd.
- Per Keycloak integrato impostare `keycloak` a
  `{"mode":"iam-data","container":"IAM_CONTAINER"}` e lasciare
  `iamDatabase` vuoto. Il proprietario arresta ordinatamente l'istanza
  prima del piano e la mantiene ferma durante la cattura. Il bind di
  `/opt/keycloak/data` deve essere univoco. La cattura verifica H2 e
  usa l'immagine locale dell'istanza, senza rete, su una copia in tmpfs.
  Conserva solo l'export logico di realm e utenti filtrato in
  `docker-inventory.iamExport`. Prevedere memoria per banca e JSON.
  Le sessioni non sono garantite da questo export.
- Con `keycloak.mode=postgres` il dump logico dell'intera banca preserva
  realm, client, mapper, flussi, ruoli, gruppi, utenti e sessioni persistenti.
  Per una nuova macchina A5 con Keycloak locale usare `survey.iamDatabase=ouf_iam`
  sullo stesso contenitore dei moduli. Controllare `capture.iam` nella famiglia
  PostgreSQL. Il socket privato usa `peer` e identifica gli utenti di sistema
  `postgres` e `root` interni al contenitore come amministratore SQL per i comandi
  locali, inclusi quelli di cattura. L'accesso di rete come `postgres` è respinto.
  Escludere dalla raccolta `servizi/keycloak.conf`, `servizi/realm.json`,
  `clients/master` e le password nel giornale, da tenere in custodia separata.
  Il filtro rimuove materiale di firma dei provider da component_config.
  La continuità delle firme dopo uno stacco dipende dal volume PostgreSQL originale.
  La sola copia filtrata non consente di ripristinare quelle chiavi.
  I conteggi delle tabelle IAM vengono confrontati con le righe COPY.
  Non occorre il token amministrativo né avviare un esportatore sul database
  attivo. Cache, sessioni solo in RAM e directory utenti esterne restano fuori.
  I profili precedenti con token supportano ancora la lettura Admin REST.
  Per proxy e storage indicare un endpoint JSON che restituisca tutta la
  configurazione effettiva in una risposta. Impostare `workflows` sul checkout
  dei workflow di deploy. Si leggono i riferimenti statici ai nomi.
- `sources` associa famiglie a JSON generati dall'installatore. Il confronto
  avviene sulla medesima posizione e valore. Per la lettura REST Keycloak si accettano anche
  profili `keycloak-ouf` con corrispondenza per issuer e clientId. Le posizioni
  mancanti o non confrontabili richiedono revisione. `defaults` associa
  `famiglia/percorso` al predefinito verificato della versione. Per PostgreSQL
  si usa anche `boot_val`. Dichiarare in `public` solo i percorsi esatti dei
  valori che si possono stampare. Per prudenza gli altri restano coperti.
  L'inventario cifrato conserva i valori effettivi e l'origine.
- I parametri riservati dell'applicazione si conservano cifrati con age per
  poter ricostruire gli accessi. Le password dei ruoli PostgreSQL e le chiavi
  di firma dei realm si rigenerano. Le credenziali utente restano nel dump
  IAM. Le chiavi TLS private riconosciute si rigenerano anche se il profilo
  contiene la vecchia regola `tls-private`.
  Le credenziali di lettura restano fuori. Non inserire mai segreti nel JSON,
  nei nomi delle risorse, nei percorsi o nei comandi.

### Operatore Windows

Usare Windows PowerShell 5.1, OpenSSH di Windows, Python e age locali.
Configurare un alias SSH con chiave host già verificata, autenticazione batch
e accesso autorizzato al launcher e in lettura SFTP alla directory di questa
esecuzione. Lo script non cambia permessi, autorizzazioni o impostazioni SSH.
Conservare la privata age sul PC, fuori dalle cartelle condivise. Proteggere
anche TEMP e riservare spazio per tutte le famiglie in chiaro durante la verifica.
Il JSON locale richiede
`minFreeMiB` e `survey.destination` con i campi Windows, SSH e launcher
mostrati nel modello. Sul server basta `destination` uguale a `{"mode":"pull"}`.

```powershell
.\scripts\capture-pull.ps1 -ProfilePath $env:OUF_CAPTURE_PROFILE -Action fetch
```

Il PC ottiene dal launcher run, percorso e impronte del manifest sigillato.
Preleva i cifrati, verifica le impronte, decifra in TEMP e riconcilia archivi,
file e conteggi. Ripetere fetch per riprendere. La copia sul server rimane.
I comandi remoti plan e apply con impronta esplicita restano disponibili
per i profili sincronizzati. Nessun trasporto ritira la sorgente.

### Altre destinazioni e prova isolata

Per la copia locale usare `destination` uguale a `{"mode":"local"}`.
Per l'invio SSH usare `mode` uguale a `ssh`, un alias `host` e la directory
privata POSIX `folder`. La destinazione richiede scp e gli strumenti GNU
df, stat, mv e sha256sum. Si controllano tutte le impronte cifrate da remoto
prima dell'apertura. Sul server il manifest sigillato ha `sealed=true` e
`complete=false`. Solo l'esito del custode sulla copia fuori host conclude
la custodia. Il controllo Linux rifiuta l'identità macchina della sorgente.
Per una copia già scaricata usare l'impronta ricevuta dal canale operatore.
In alternativa `fetch` esegue anche l'apertura. Per `pull verify` indicare
`destination.manifestSha256`. Usare un'identità age locale adatta alla
lettura non interattiva e una directory temporanea privata.

```sh
python -I -B scripts/capture.py open "$COPY" --identity "$IDENTITY" --age "$AGE" --manifest-sha256 "$MANIFEST_SHA256"
```

Conservare la ricevuta del custode. Subito prima della cancellazione sul
server confrontare la stessa impronta del manifest e ripetere il controllo.

```sh
bash ops/vps/capture.sh changes
```

Solo `nulla di nuovo` con uscita zero e la ricevuta corrispondente consentono
di proseguire con la decisione umana. Le differenze sono riferimenti SHA256.
Se compaiono novità conservare il run e ripartire con un nuovo identificativo.

Per ripristinare IAM integrato predisporre su Linux isolato l'immagine
originale per ID e una directory vuota scrivibile dall'utente Keycloak.
Il comando importa, riesporta e confronta realm, client e assegnazioni.
Controllare anche login e autorizzazioni prima di abilitare l'accesso.

```sh
python -I -B scripts/capture.py restore-iam "$COPY" --identity "$IDENTITY" --age "$AGE" --manifest-sha256 "$MANIFEST_SHA256" --target "$NEW_IAM_DATA"
```

Su Linux isolato, predisporre nel profilo `lab` gli ID locali delle immagini
PostgreSQL, Keycloak e etcd con etcdctl ed etcdutl e il percorso `kc` interno.
Usare solo archivi propri con origine verificata. Il dump viene eseguito
con privilegi amministrativi nell'istanza usa e getta. Il confronto usa
i conteggi SQL IAM ripristinati o la reimportazione JSON per i vecchi profili
e le risorse riscritte e rilette in etcd.
Una differenza, anche dovuta alla versione, deve essere esaminata. Questa prova
non esercita il traffico HTTP attraverso APISIX.

```sh
python -B scripts/capture.py verify "$FOLDER" \
  --identity "$IDENTITY" --age "$AGE" \
  --lab-profile "$OUF_CAPTURE_PROFILE" \
  --plan-sha256 "$PLAN_SHA256"
```

Per la prova con traffico APISIX, da root su Linux con Engine locale dedicato
vuoto, immagini già disponibili, Python 3.12+, age e age-keygen, eseguire

```bash
bash tests/integration/salvataggio_docker.sh "$PG_IMAGE" "$KC_IMAGE" "$ETCD_IMAGE" "$APISIX_IMAGE"
```

Richiede PostgreSQL con entrypoint ufficiale, Keycloak con sessioni persistenti,
etcd con etcdctl, APISIX con plugin mocking e accesso dal solo host Linux al
bridge interno. I lettori specifici del sito sono sostituiti da fixture.
La prova usa l'ambito completo, una destinazione PostgreSQL nuova e un
secondo etcd vuoto. Confronta decisioni, client, righe e rotte, interroga entrambi i gateway e prova anche l'export e il ripristino H2.

### Procedura originaria con profilo v1

## Preparazione del custode

Usare il checkout custodito da root del commit di consegna su Linux e Python 3.13.
Dopo la review il manutentore fissa `C` nel launcher al commit dei blob consegnati.
Completare il profilo privato secondo il [contratto](../contracts/capture-profile-v1.schema.json).
Il file ha modalità 0600. Predisporre per la singola cattura una directory vuota 0700,
su un filesystem con spazio disponibile. I suoi antenati e quelli degli eseguibili e
del socket appartengono a root e sono protetti dalla scrittura di terzi. Indicare i
percorsi reali, risolvendo prima i symlink amministrativi. Il gruppo autorizzato del
socket può scrivere. Fissare i byte di `nice`, `docker` e `age` con SHA-256.

Associare ogni istanza al suo ID nel registro del commit. Per PostgreSQL dichiarare anche
i database predefiniti e quello IAM. Individuare nel profilo le tabelle applicative
il cui contenuto è fuori perimetro.
In `postgres.omitTableData` dichiarare database, schema, tabella e
`capture.logical-exclusions` per oggetti, risultati, cache sacrificabili, sessioni
e token. Per questi database il dump conserva schema e vincoli e omette le righe delle
tabelle indicate. Gli altri database e gli oggetti globali passano da pg_dumpall.
Il custode deve confermare le selezioni rispetto alle migrazioni installate e ai
vincoli fra tabelle. Una tabella che richiede un predicato per riga richiede una
regola del suo owner prima di acquisire il database. L'utente deve poter leggere il cluster,
compresi i ruoli. La connessione di backup nel container deve funzionare senza prompt.
Per etcd occorrono un solo endpoint locale, autenticazione del membro, `etcdctl`, una shell
POSIX, `flock` e tmpfs in /dev/shm con capacità sufficiente per lo snapshot.
Verificare in anticipo sulla distribuzione scelta. Il lettore usa il CID osservato nel piano.

Includere le sorgenti dei bind, i profili e la configurazione del demone, le fonti apt,
Caddy, il corredo TLS, i lettori, i sudoers, le ricevute e i journal. Dichiarare i
pattern delle unità, compresi i drop-in Docker del guard. Includere esplicitamente
puntatore, dispatcher e closure della generazione. Per i volumi PostgreSQL ed etcd
associare le rispettive copie logiche. Per storage/staging usare l'esclusione D-064.
Riservare la voce dei volumi ricreabili a volumi di cui serve la sola definizione.
Per un volume locale con file Caddy/TLS scegliere `capture.proxy`; la cattura
percorre il mountpoint osservato. Per un bind di PGDATA o del data-dir etcd indicare
in `excludePaths` il corrispondente archivio logico. La distinta delle istanze e la
corrispondenza fra riferimenti pubblici e percorsi esclusi stanno nell'inventario cifrato.

Indicare tutte le radici di chiavi private R3, registrazione del runner, token,
payload e copie di lavoro tra le esclusioni. L'esclusione di una directory precede
qualsiasi inclusione discendente. Compilare custode, regola di rotazione e consumatori
nelle righe private `secretOwners`. Motivare in `absent` gli elementi opzionali assenti
nella distinta dell'installazione. L'identità privata age rimane con l'umano.
Sono ammessi destinatari pubblici age X25519 e SSH compatibili con la versione installata.

## Misura, acquisizione e custodia D-066/D-070

Concordare con gli owner una finestra coerente tra dump, snapshot e file. Sospendere
rilasci e scritture applicative che renderebbero incompatibili le famiglie. Conservare
le ricevute. Il lock della cattura serializza gli apply nella stessa directory.

```sh
export OUF_PYTHON=<interprete-assoluto>
export OUF_CAPTURE_PROFILE=<profilo-assoluto>
bash ops/vps/capture.sh --measure
bash ops/vps/capture.sh plan
bash ops/vps/capture.sh apply "$PLAN_SHA256"
```

Sostituire i segnaposto prima dell'uso. Valutare dimensioni, spazio libero,
esclusioni e motivi HELD. I riferimenti pubblici alle esclusioni sono SHA-256 dei
nomi UTF-8. Le stime di PostgreSQL, etcd e immagini possono differire dai byte
effettivi. I limiti sui flussi e la riserva disco valgono anche durante la cifratura.
Solo il manifest finale identifica una cattura completa. Dopo un'interruzione,
ripetere l'apply con il digest osservato. Le famiglie confermate vengono rilette
e verificate. Il journal registra la pulizia dei residui. Un cambio inventariale
richiede un nuovo plan e una directory di cattura distinta. Conservare i parziali
per la riconciliazione. Il cambio del solo inode del socket custodito è ammesso.

Dalla postazione di custodia scaricare manifest e cifrati, registrare l'impronta
del manifest tramite il canale operatore e confrontarla dopo ogni trasferimento.
Pubblicare gli asset nella release del repository privato d'installazione.
Per asset oltre il limite della release dividere il solo cifrato in parti numerate,
custodirne ordine e digest e ricomporlo byte per byte prima di verify.

```sh
set -eu
scp "$VPS:$REMOTE/manifest.json" "$COPY/"
scp "$VPS:$REMOTE/*.age" "$COPY/"
test "$(gh repo view "$PRIVATE_REPO" --json visibility -q .visibility)" = PRIVATE
gh release create "$TAG" -R "$PRIVATE_REPO" "$COPY/manifest.json" "$COPY/"*.age
gh release download "$TAG" -R "$PRIVATE_REPO" -D "$DOWNLOADED"
python -I -B scripts/capture.py verify "$DOWNLOADED"
python -I -B scripts/capture.py verify "$DOWNLOADED" --identity "$IDENTITY"
```

Il secondo comando verify è del custode, su Windows o Linux, con spazio privato per
il chiaro della famiglia più grande. Per un eseguibile fuori PATH aggiungere
`--age "$AGE"`. Custodire solo digest, conteggi, istanti ed esiti nel verbale.
Conservare 14 giornaliere, 3 mensili e sempre l'ultima verificata. Eliminare gli
asset scaduti per release. Dopo la doppia verifica della copia riscaricata, l'operatore
confronta tag, directory esatta e digest del manifest e cancella la sola copia
corrispondente sul VPS. Registrare byte liberati e ricevuta D-070.

## Ricostruzione sull'host di prova

L'operatore indica nel verbale commit, tag, versione del registro, baseline privata,
finestra della cattura e host isolato. Per ogni livello registra inizio e fine UTC,
durata, esito, evidenza e custode. L'RTO totale va dall'inizio del livello 1 al
completamento del livello 10. Un controllo fallito interrompe l'avanzamento.

| Livello | Operazione sull'host di prova | Verifica prima del livello successivo |
|---|---|---|
| 1. Host e reti | Predisporre host e DNS separati, bloccare default route verso esercizio, callback, servizi condivisi e writer. Installare versioni compatibili. Ripristinare rete, subnet, IPAM, configurazione Docker e proxy dal materiale privato. | Provare diniego verso le destinazioni d'esercizio e connessioni ammesse solo ai servizi di prova. Confrontare subnet, gateway e alias. Il VPS resta unico writer d'esercizio. |
| 2. Immagini | Recuperare le immagini pubblicate per digest e caricare i tar delle immagini locali verificate con docker load. | Confrontare ID, digest e architettura con l'inventario. |
| 3. PostgreSQL, etcd, storage | Preparare tablespace e cluster vuoto della stessa major. Importare il dump con psql e controllare gli errori. Verificare lo snapshot con etcdutl e ripristinarlo in una nuova directory con un token cluster nuovo. Provisionare backend e staging vuoti. | Confrontare database, owner, ruoli, privilegi e vincoli. Verificare salute del membro etcd e lettura/scrittura di un oggetto sintetico. |
| 4. IAM | Configurare realm, client, mapper e callback sul dominio di prova. Ruotare i segreti condivisi anche nei consumatori, invalidare sessioni/token precedenti. | Login con utente fixture, token nuovo, controllo issuer, subject, firma e audience. |
| 5. Gateway | Ripristinare configurazione locale e TLS per il dominio di prova. Collegare etcd e attivare il Gateway con upstream isolati. | Confrontare rotte, metodi, plugin e upstream con baseline privata dopo la sostituzione autorizzata degli endpoint. |
| 6. Moduli | Installare moduli e collegare i database ripristinati. Applicare migrazioni approvate e ordine di avvio con cancelli chiusi. | Confrontare schema, gate e readiness di ciascun modulo prima di aprire il cancello successivo. |
| 7. MCP | Installare l'immagine approvata, ripristinare binding e materiale persistente d'identità, collegare IAM e Gateway di prova. | Verificare readiness, catalogo, tool disponibili e diniego con credenziali invalide. |
| 8. Unità e timer | Ripristinare file, proprietari e modalità. Validare sudoers, verificare fragment, drop-in, guard Docker e puntatore prima del reload. Riattivare i timer solo dopo il controllo delle destinazioni. | Confrontare comandi effettivi, dipendenze, calendari e stato. Verificare il guard e il dispatcher secondo il runbook del kernel del lease. |
| 9. R3 nuova | Importare le ricevute storiche, ricomporre i binding con le identità vive e svolgere la cerimonia con chiavi generate sul nuovo host. Installare supervisore e autostart secondo l'owner. | Verificare firme, testa, WAITING, set e lease iniziali, poi ammissione e start governati. Provare il rifiuto del vecchio mandato. |
| 10. Accettazione | Eseguire ouf.system.status e un E2E CSV di fixture fino al grafo UDP locale. | Confrontare conteggi, lineage, URI e risultato di lettura. Registrare RTO e conferma di isolamento. |

Decrittare per il restore solo in una directory privata del custode o in streaming.
Verificare proprietari, destinazioni e symlink del tar dei file prima di ripristinare
singoli percorsi sotto una radice di staging. Associare ogni segreto al consumatore
prima dell'avvio. [Guard e dispatcher](OUF_SEMANTIC_LEASE_KERNEL_MIGRATION.md)

Sul secondo host il custode assegna `RESTORE` alla directory privata dei chiari
già verificati e `RTO_LOG` al verbale privato. Per ogni livello usa lo stesso orologio.

```sh
start=$(date +%s)
# Eseguire operazioni e verifica del livello selezionato.
end=$(date +%s)
printf '%s %s %s %s\n' "$LEVEL" "$start" "$end" "$((end-start))" >> "$RTO_LOG"
```

Al livello 2 caricare ogni tar locale e verificarne l'ID per confronto con la distinta.
Al livello 3 inizializzare il cluster con un ruolo di bootstrap distinto dai ruoli
da importare. Preparare i percorsi tablespace. Usare psql con interruzione al primo
errore, in un cluster dedicato vuoto, e un data-dir etcd nuovo.

```sh
docker image load --input "$RESTORE/$IMAGE_TAR"
docker image inspect --format '{{.Id}}' "$EXPECTED_IMAGE"
psql -X -v ON_ERROR_STOP=1 -U "$BOOTSTRAP_ROLE" -d postgres -f "$RESTORE/postgres.sql"
etcdutl snapshot status "$RESTORE/etcd.db" -w table
etcdutl snapshot restore "$RESTORE/etcd.db" --data-dir "$NEW_DATA" \
  --name "$MEMBER" --initial-cluster "$MEMBERS" --initial-cluster-token "$NEW_TOKEN" \
  --initial-advertise-peer-urls "$PEER"
```

Per i livelli 6–9 usare le procedure degli owner con profili e identità di prova.
[Riavvio e cancelli](OUF_PLATFORM_RESTART.md) ·
[Composizione ed emissione R3](OUF_SEMANTIC_PROVIDER_R3_COMPOSE_AND_ISSUE.md) ·
[Autostart R3](OUF_SEMANTIC_PROVIDER_R3_AUTOSTART.md)

## Prova generale dei rilasci privilegiati

Nel perimetro isolato installare esecutore, profilo privato, sudoers e un runner
registrato per la prova. Riprodurre il manifest del bootstrap, verificare il
rifiuto di un commit differente, poi selezionare uno ZIP di modulo con pin CI.
Eseguire plan, approvazione, apply al cancello e readiness. Eseguire il ritorno
governato e confrontare CID, immagine, journal e stato applicativo con il predecessore
di prova. Acquisire i digest delle ricevute e verificare di nuovo la fixture E2E.
[Esecutore privilegiato](OUF_PRIVILEGED_PIPELINE.md) · [Rilascio dei moduli](OUF_MODULE_RELEASE.md)

## PET A5 / D-082

| ID | Dove | Evidenza per R-041 |
|---|---|---|
| A5-REG | CI ospitata, test_configuration_register | Grafo del registro, destinazioni degli installer, unità e schemi. |
| A5-CAP | CI ospitata, test_capture | Host finto, drift, pin, soglie, interruzioni e ripresa per famiglia. |
| A5-VERIFY | CI ospitata, test_capture | Alterazione, famiglia mancante, strutture e coppia age generata nel test. |
| A5-FIRST | Prima cattura in esercizio | Distinta riconciliata, spazio, manifest e doppia verifica della release riscaricata. |
| A5-REBUILD | Secondo host isolato | Dieci livelli con RTO, login, catena nuova, rilascio con ritorno ed E2E di fixture. |

R-041 resta aperto fino alla prova sul secondo host. Dati degli oggetti e copie
di lavoro sono sacrificabili. Sessioni e token si rigenerano, l'autorità R3 si riemette.
