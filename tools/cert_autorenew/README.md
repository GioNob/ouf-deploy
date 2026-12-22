# Rinnovo SeaweedFS stage

Il timer giornaliero persistente legge via TLS il certificato servito dal listener S3, dalla rete del primo client e con verifica di CA e SNI. Con i default, rinnova entro 10 giorni dalla scadenza del leaf e ruota CA e leaf entro 60 giorni dalla scadenza della CA. I nuovi certificati durano rispettivamente 30 e 365 giorni. Per il solo leaf usa la chiave della CA corrente e i truststore in uso. Per il rollover della CA ricostruisce entrambi i truststore dal `cacerts` del JRE dell'immagine, con gli anchor originari e le due CA stage.

Preflight e verifica finale richiedono TLS JSSE e lettura S3 firmata SigV4 con SHA-256 atteso su ciascun client. Dopo il cambio e dopo un ritorno, il job aspetta il listener SeaweedFS, riavvia ciascun client e attende JVM e log `Started` della nuova generazione. Apre con `USR1` soltanto il cancello riconosciuto quando PID 1 ha installato il trap. Riusa i container nella stessa esecuzione. Li identifica per nome, immagine, utente, bind e rete e vincola i CID osservati per il resto della transazione.

## Profilo privato

Preparare `/etc/ouf/seaweedfs-cert-renewal/site.json` in custodia root:root, modo `0600`. Usare i binding osservati e la chiave della CA effettivamente in uso, recuperata dalla custodia privata della rotazione già conclusa. Copiare la chiave in `issuerKey`, root:root `0600`, in una directory root:root `0700` fuori dai bind. Anche `workRoot` deve essere root:root `0700`, fuori dai bind. Deve stare sul filesystem di tutti i file sostituiti per consentire backup con hard link e rename atomici. I file TLS del server sono dell'UID/GID del server con modo `0600`, i truststore dell'UID/GID dei client con modo `0400`. I path host devono essere assoluti e canonici.

| Campo | Valore dal sito |
|---|---|
| `schema` | `ouf.seaweedfs.cert-renewal.site.v1` |
| `host`, `port`, `network`, `region` | SNI e porta S3, rete Docker IPv4 condivisa, regione SigV4 |
| `workRoot`, `issuerKey` | Directory privata di lavoro e file della chiave CA corrente |
| `leafDays`, `caDays`, `leafThresholdDays`, `caThresholdDays`, `caCommonName` | Facoltativi. Soglia leaf inferiore alla durata leaf, soglia CA maggiore della durata leaf e inferiore alla durata CA |
| `server` | Oggetto con `name`, `image` (image ID `sha256:…`), `uid` (intero, anche GID), `source` e `destination` del bind RO, `tlsDir` (nome della sottodirectory con `server.pem`, `server.key`, `ca.pem`) |
| `clients.onboarding`, `clients.udp` | Un oggetto per client, con `name`, `image`, `uid`, `source` e `destination` come per il server. Aggiungere i campi sotto |

Per ciascun client configurare:

- `truststore` è il nome del file PKCS12 nel bind, `java`, `keytool` e `cacerts` sono i path assoluti nell'immagine, `keytoolSha256` e `cacertsSha256` sono i digest dei due file e `trustedEntries` è il numero di anchor pubblici attesi. Il profilo JSSE stage usa il truststore dedicato con il valore convenzionale del PKCS12 di certificati pubblici.
- `application` è il nome esatto nella riga Spring `Started`.
- `bucket`, `knownKey`, `knownSha256` identificano l'oggetto di prova accessibile al client e il digest del corpo. La sonda legge l'oggetto dalla rete del client.
- `credentialFormat` vale `split` per due file (access key, poi secret) oppure `aws-ini` per un file profili AWS. `credentialFiles` è la lista ordinata di oggetti con `env` e `file` per legare ogni variabile del container al file nel bind. Le credenziali rimangono nei file già montati.

## Consegna al sito

Le immagini dei client sono JRE. Gli strumenti JDK, incluso `javac`, sono riservati alla CI. Sul sito la sonda JSSE usa `java` del client e il bytecode già compilato.

1. Preparare il profilo e i file in custodia privata. Sul VPS servono Linux/systemd, Python 3.11+, OpenSSL 3, Docker e `nsenter`. Tenere disponibili i tre container e gli oggetti di prova. La consegna A2 del ref protetto installa nella custodia di root i blob del book, delle unità e del codice, incluso `TlsProbe.class`, per lo SHA registrato nel profilo A2.
2. Sul ramo predefinito protetto avviare **SeaweedFS stage certificate renewal**. Dopo la qualifica, `intent` mostra lo SHA proposto e il digest del job `apply` da approvare in `ouf-vps-privileged`. L'esecutore `ouf-a2` sul runner VPS verifica il run, la testa, il runner e la review. L'approvazione avvia automaticamente il book in custodia per quello SHA.
3. Il book verifica SHA-256, magic `cafebabe` e versione 52 di `TlsProbe.class`, poi verifica il profilo e il binding di Onboarding. Dopo `main.py --check`, il book installa il codice e verifica che il timer sia abilitato e attivo. Il job pubblica la ricevuta con SHA, digest e review. Le unità e lo stato si leggono con `systemctl list-timers ouf-seaweedfs-cert-renewal.timer`, `journalctl -u ouf-seaweedfs-cert-renewal.service` e `/var/lib/ouf-seaweedfs-cert-renewal/status.json` dopo il primo tick.

Un nuovo dispatch approvato della stessa revisione può completare un'installazione interrotta. Per aggiornare in una finestra governata, sospendere il timer, attendere il job attivo e riconciliare un eventuale `pending.json` prima di cambiare codice, profilo o container.

Il timer esegue il rinnovo senza review per ciclo. In caso di errore dopo l'inizio del cambio, ripristina i file precedenti e ripete avvio e verifiche. Dopo una terminazione anomala systemd ritenta il servizio. Il prossimo avvio riconcilia la transazione persistita prima di fare un altro rinnovo. Un ritorno riuscito richiede ancora validità del predecessore e corrispondenza di profilo, CID e file. Un certificato già scaduto, un cambio esterno o un ritorno non verificabile generano `ERRORE` e richiedono riconciliazione dell'owner. I tentativi con ritorno incompleto conservano il backup sotto `workRoot`.

## Esito e avviso a cose fatte

Il servizio pubblica nel journal e sostituisce atomicamente `/var/lib/ouf-seaweedfs-cert-renewal/status.json` (root:root `0644`) al termine. Schema `ouf.seaweedfs.cert-renewal.status.v1`. I campi includono `startedAt`, `completedAt`, `status`, `reason`, `runId`, `caRenewed`, `observedBefore` e `served`. L'osservazione contiene fingerprint SHA-256 e scadenze UTC di leaf e CA. Il file è disponibile dopo il primo tick. `--check` produce il proprio esito di preflight su stdout.

| Esito | Significato |
|---|---|
| `OK` | Certificato servito verificato e soglie regolari |
| `RINNOVATO` | Listener e due client verificati dopo il cambio |
| `RITORNO` | Predecessore ripristinato, listener e due client verificati |
| `ERRORE` | Controllo, preparazione o ritorno falliti. L'eventuale transazione pendente resta protetta |

Il servizio esce con codice 2 su `RITORNO` e `ERRORE`, così la telemetria systemd li rende visibili anche come fallimenti del job. In caso di lock occupato scrive solo il journal, lasciando al titolare del lock la pubblicazione dell'esito. Stato e journal espongono codici, tempi e fingerprint.

**Task separato in `ouf-api-gateway`.** Riutilizzare la proiezione dell'owner operativo che consuma lo stato del rinnovo mandati. Aggiungere per il collector non privilegiato un bind RO della directory di stato, così il reader segue il rename atomico e i file 0600 restano in custodia root e leggere lo schema v1 con controllo di freschezza. Far confluire l'ultimo esito nel riepilogo Gateway, `RINNOVATO` nelle notifiche dopo verifica, `RITORNO` e `ERRORE` negli incidenti owner-local deduplicati. Conservare cronologia e chiusura quando il rinnovo riesce. Dato assente o stantio indica copertura sconosciuta. Verificare poi l'aggregazione MCP di `ouf.operations.summary`, `ouf.operations.incidents` e il dettaglio `ouf.operations.explain`, con gli scope operativi esistenti. [Policy operativa](../../docs/OUF_RESILIENCE_POLICY.md) · [Precedente mandati](../../docs/OUF_SEMANTIC_MANDATE_RENEWAL_20261114.md)

## Test

`python3 -B -m unittest discover -s tools/cert_autorenew -v` verifica rotazione, ritorno, cancello USR1, SigV4, soglie, ripresa persistita, firma CA/leaf e consegna del bytecode a `java`. I test TLS della suite usano un server effimero in loopback.

Il workflow `seaweedfs-cert-renewal-ci.yml` verifica il digest dell'archivio Temurin 21.0.10+7, compila `TlsProbe.java` con `javac --release 8` e confronta i byte con `TlsProbe.class` nel repository. Verifica anche il digest atteso in `java_tls.py`. Se manca la classe o fallisce una verifica, il job pubblica il file ricompilato nell'artefatto `seaweedfs-tls-probe` e la qualifica resta fallita. Per aggiungere o aggiornare la sonda, collocare quel file in `tools/cert_autorenew/TlsProbe.class` e riportare lo SHA-256 stampato dal job in `TLS_PROBE_SHA256`. La revisione include insieme sorgente, classe e digest.

## Prima emissione per host con A2

Il passo 11 usa `site-pki` nell'installer di promozione, sotto gli stessi lock
di 09 e 10. Il custode prepara il profilo normalizzato, la distinta e le
prove di 10 in custodia root. Il runner non sceglie file, eseguibili o CA.
Il passo non attiva il timer e non sostituisce materiale già installato.

### Ingressi privati

- Nel journal, il mandato `a2-mandate-<digest dello scope>.json` segue il
  contratto di 09. Lo scope contiene `operation=site-pki` e `targetId` uguale
  all'host locale. Oltre all'identità, alla decisione e alla validità servono
  `seedReceiptSha256`, `networksReceiptSha256` della chiusura READY del passo 10,
  `phases=["sign","apply"]`, `caRef` di C2, `caSha256` del DER autorizzato
  indipendentemente, `leafDays` maggiore di `renewBeforeDays` e `bindRoot`.
  La radice dedicata deve essere una delle `bindRoots` locali, già privata
  root 0700, separata dai volumi. La mappa `owners` assegna una coppia
  numerica UID/GID ai soli listener senza modulo. Per i moduli vale C2.
  La mappa `tools` è vuota salvo staging o S3 Java, dove contiene `java`
  e `keytool`, ciascuno con `path` assoluto canonico e `sha256` del binario.
- `a2-pki-ca.pem` contiene una sola CA pubblica. Prima della prova TLS
  il custode deposita per ciascun listener remoto il solo certificato pubblico
  verificato dell'owner in `a2-pki-peer-<digest dell'ID listener>.pem`.
  File root 0600, senza link. I digest degli ID usano la stringa JSON C4.
  I riferimenti TLS sono distinti dai quattro riferimenti del passo 25.
- Per gli emittenti, il custode espone nel journal il socket Unix
  `a2-pki-issuer.sock` root 0600 con peer locale root. Il connettore
  del custode deve autorizzare il piano e i SAN per la CA indicata.
  Riceve un documento C4 `ouf.site-pki-csr.v1` fino a EOF con
  `installationId`, `revision`, `hostId`, `planSha256`, `caRef`, `endpointId`,
  `leafDays` e `csr` PEM. Restituisce un solo leaf PEM e chiude.
  La chiave CA rimane al firmatario. La chiave del servizio nasce
  sull'host di destinazione. Il connettore di sito resta da qualificare.
  La CA deve poter firmare certificati e coprirne la durata. Il leaf
  richiede CA falsa, firma digitale, EKU serverAuth e SAN esatti.

### Piano, consegna e prova

Usare `plan` e poi `apply` sul profilo seed installato con
`--profile-kind promotion --operation site-pki --target-id <host>`.
Ogni apply richiede `--plan-sha256 <digest>` e la propria review privata
`ouf.site-pki-review.v1` secondo 09. Ripetere il piano per la fase successiva.
L'azione è determinata dal journal.

Prima di procedere, A2 rilegge la catena e i sigilli del passo 10, confronta
reti, endpoint e osservatori e ripete DNS e TCP dai namespace sorgente
autorizzati. Le porte dei servizi possono essere già in ascolto. Per ogni
nuovo servizio sulle reti del passo 10, A2 confronta nome, reti, IP e alias
con il profilo e il NetworkID con la ricevuta. Verifica anche la coerenza
tra le due viste Docker dell'endpoint.

Prima dell'emissione e della pubblicazione A2 rifiuta i mount Docker
sovrapposti alla radice PKI, anche in sola lettura. Controlla percorsi,
dispositivo e inode, inclusi gli antenati. Dopo la pubblicazione consente
a ogni servizio solo i bind in sola lettura dei singoli file di sua competenza.

1. `issue` richiede la review di firma. A2 ricontrolla l'autorizzazione
   prima di inviare ogni CSR. Se il mandato viene revocato durante il lotto,
   interrompe le richieste e conserva le impronte già ricevute in `UNCERTAIN`.
   Registra l'impronta SHA-256 di ogni
   risposta PEM prima della verifica della coppia e l'identità delle
   directory e dei file prima della rilettura. Prepara e rilegge l'intero lotto
   in `.pki-pending` e vincola l'identità della generazione nel journal.
2. `install` pubblica con un unico rename Linux senza sostituzione in
   `pki` sotto la radice dichiarata. Entrambe le fasi restano ISOLATED.
   Per ogni listener montare solo i file di `server-<digest ID listener>`
   in sola lettura, con `server.pem`, `server.key` e `ca.pem` a 0600.
   A ogni client spettano i file a 0400 di `client-<digest ID istanza>`,
   con la CA pubblica e, per Java, `trust.p12` con il solo anchor autorizzato.
   La convenzione PKCS12 del rinnovo protegge un archivio esclusivamente
   pubblico. Non montare la radice o il journal.
3. `verify` richiede listener disponibili. Verifica dall'host client nome,
   catena e impronta servita, inclusa la negoziazione PostgreSQL e JSSE
   per staging e S3. Usa il bytecode del rinnovo sul JRE indicato.
   Solo le sonde complete danno READY. La verifica del processo Java
   nel container, dei mount e del GET S3 resta al collaudo del servizio.
   Un nuovo passaggio rilegge file e sonde e rinvia alla ricevuta valida.

Ogni ricevuta, anche `UNCERTAIN`, ha un sigillo root 0600 indipendente
`<root>-site-pki-<tentativo a 8 cifre>.closed.json` accanto alla radice
di A2. Se manca una delle due parti o il digest diverge, la ripresa si ferma.
Dopo un'interruzione conservare tutti i parziali. Usare
`--resume-plan-sha256 <digest originale>` per il piano di ripresa e la
relativa applicazione con nuova review. Una pubblicazione già osservata
viene solo riconciliata. Senza prova della firma completata o con materiale
estraneo serve riconciliazione del custode. Non ripetere una firma incerta.

Se il lotto completo supera i controlli PKI ma la sua identità riletta
diverge da quella restituita, il custode deve depositare nel journal
`a2-reconcile-<intentSha256>.json` root 0600 prima della nuova review.
Il documento C4 contiene `contract=ouf.site-pki-reconciliation.v1`,
`decision=ACCEPT_OBSERVED`, `hostId`, `planSha256` originale, `effect`
con entrambe le identità come in `lastEffect` e `receiptSha256` della
ricevuta incerta (null se la chiusura non è mai avvenuta). La decisione
entra nel piano di ripresa. Restano obbligatori il sigillo di staging,
la corrispondenza esatta alla pubblicazione e tutti i controlli TLS.

Il rinnovo successivo mantiene il proprio profilo, le verifiche di
predecessore e il proprio processo di rotazione.

La suite `python -B -m unittest discover -s tests -p "test_site_pki.py"`
distingue gli handshake su loopback dagli host simulati. I test
`test_pet_authorization_033_*` coprono riferimenti, custodia delle review
e riservatezza degli errori. PET-authorization-033 richiede prova operativa.
