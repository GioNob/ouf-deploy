# Rinnovo SeaweedFS stage

Il timer giornaliero persistente legge via TLS il certificato servito dal listener S3, dalla rete del primo client e con verifica di CA e SNI. Con i default, rinnova entro 10 giorni dalla scadenza del leaf e ruota CA e leaf entro 60 giorni dalla scadenza della CA. I nuovi certificati durano rispettivamente 30 e 365 giorni. Per il solo leaf usa la chiave della CA corrente e i truststore in uso. Per il rollover della CA ricostruisce entrambi i truststore dal `cacerts` del JRE dell'immagine, con gli anchor originari e le due CA stage.

Preflight e verifica finale richiedono TLS JSSE e lettura S3 firmata SigV4 con SHA-256 atteso su ciascun client. Dopo il cambio e dopo un ritorno, il job aspetta il listener SeaweedFS, riavvia ciascun client e attende JVM e log `Started` della nuova generazione. Apre con `USR1` soltanto il cancello riconosciuto quando PID 1 ha installato il trap. Riusa i container nella stessa esecuzione. Li identifica per nome, immagine, utente, bind e rete e vincola i CID osservati per il resto dell'esecuzione.

## Rilasci dei client

`image` nel profilo è l'immagine presente quando il profilo è stato preparato. Dopo un rilascio di modulo l'immagine attesa viene dal rilascio stesso, senza modificare il profilo. Il job trova il journal di Onboarding e UDP in `/opt/ouf-a2/profile.json` (`modules.<client>.journal`, stesso `container` del profilo) e cerca la ricevuta che ha messo in servizio quel CID: `READY` per il successore, `ROLLED_BACK` per il predecessore ripristinato. Il piano deve avere il digest della sua directory e la stessa immagine del container. Il journal è una directory di root `0700`. Un'immagine diversa dà `CONTAINER_NOT_FROM_VERIFIED_RELEASE_<client>`.

L'ID dell'immagine fissa già `keytool` e gli anchor pubblici del JRE. I vecchi campi `keytoolSha256`, `cacertsSha256` e `trustedEntries` sono ignorati.

Il rinnovo e i rilasci si escludono con il lock dell'esecutore A2 (`/opt/ouf-a2/lock`), che il kernel libera anche se il job cade. Il job attende fino a 4 minuti un rilascio in corso, poi pubblica `ATTESA` e riprova al giro successivo. Quando al certificato resta metà della soglia o meno (5 giorni con i default), un rilascio rimasto aperto non blocca più il rinnovo. Durante un rinnovo, che dura alcuni minuti ogni 20 giorni circa, un dispatch A2 viene rifiutato senza effetti e va rilanciato.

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

- `truststore` è il nome del file PKCS12 nel bind, `java`, `keytool` e `cacerts` sono i path assoluti nell'immagine. Il profilo JSSE stage usa il truststore dedicato con il valore convenzionale del PKCS12 di certificati pubblici.
- `application` è il nome esatto nella riga Spring `Started`.
- `bucket`, `knownKey`, `knownSha256` identificano l'oggetto di prova accessibile al client e il digest del corpo. La sonda legge l'oggetto dalla rete del client.
- `credentialFormat` vale `split` per due file (access key, poi secret) oppure `aws-ini` per un file profili AWS. `credentialFiles` è la lista ordinata di oggetti con `env` e `file` per legare ogni variabile del container al file nel bind. Le credenziali rimangono nei file già montati.

## Consegna al sito

Le immagini dei client sono JRE. Gli strumenti JDK, incluso `javac`, sono riservati alla CI. Sul sito la sonda JSSE usa `java` del client e il bytecode già compilato.

1. Preparare il profilo e i file in custodia privata. Sul VPS servono Linux/systemd, Python 3.11+, OpenSSL 3, Docker e `nsenter`. Tenere disponibili i tre container e gli oggetti di prova. La consegna A2 del ref protetto installa nella custodia di root i blob del book, delle unità e del codice, incluso `TlsProbe.class`, per lo SHA registrato nel profilo A2.
2. Sul ramo predefinito protetto avviare **SeaweedFS stage certificate renewal**. Dopo la qualifica, `intent` mostra lo SHA proposto e il digest del job `apply` da approvare in `ouf-vps-privileged`. L'esecutore `ouf-a2` sul runner VPS verifica il run, la testa, il runner e la review. L'approvazione avvia automaticamente il book in custodia per quello SHA.
3. Il book verifica SHA-256, magic `cafebabe` e versione 52 di `TlsProbe.class`, poi verifica il profilo e il binding di Onboarding. Dopo `main.py --check`, il book installa o sostituisce codice e unità, riavvia il timer e verifica che sia abilitato e attivo. Il riavvio del timer fa partire subito un primo giro. Il job pubblica la ricevuta con SHA, digest e review. Le unità e lo stato si leggono con `systemctl list-timers ouf-seaweedfs-cert-renewal.timer`, `journalctl -u ouf-seaweedfs-cert-renewal.service` e `/var/lib/ouf-seaweedfs-cert-renewal/status.json` dopo il primo giro.

Un nuovo dispatch approvato della stessa revisione può completare un'installazione interrotta. Per aggiornare il codice si usa lo stesso dispatch dalla nuova revisione: il book attende il giro attivo. Con un `pending.json` aperto installa senza `--check` e il primo giro conclude il ritorno.

Il timer esegue il rinnovo senza review per ciclo. In caso di errore dopo l'inizio del cambio, ripristina i file precedenti e ripete avvio e verifiche. Dopo una terminazione anomala o un ritorno incompleto systemd ritenta il servizio dopo 2 minuti, fino a 5 avvii in 12 ore. Dopo un riavvio dell'host il timer parte entro 5 minuti. Poi resta il giro giornaliero. Ogni avvio conclude la transazione persistita prima di fare un altro rinnovo, anche se nel frattempo il profilo è cambiato o un rilascio verificato ha sostituito i client. Un certificato già scaduto viene sostituito senza le sonde preliminari, che non potrebbe superare. Se quel cambio fallisce, i file precedenti tornano e il tentativo si ripete. Richiedono l'owner solo i cambi esterni: file TLS o backup alterati, bind, utenti o immagini non riconosciuti. I tentativi con ritorno incompleto conservano il backup sotto `workRoot`.

## Esito e avviso a cose fatte

Il servizio pubblica nel journal e sostituisce atomicamente `/var/lib/ouf-seaweedfs-cert-renewal/status.json` (root:root `0644`) al termine. Schema `ouf.seaweedfs.cert-renewal.status.v1`. I campi includono `startedAt`, `completedAt`, `status`, `reason`, `runId`, `caRenewed`, `observedBefore` e `served`. L'osservazione contiene fingerprint SHA-256 e scadenze UTC di leaf e CA. Il file è disponibile dopo il primo tick. `--check` produce il proprio esito di preflight su stdout.

| Esito | Significato |
|---|---|
| `OK` | Certificato servito verificato e soglie regolari |
| `RINNOVATO` | Listener e due client verificati dopo il cambio |
| `ATTESA` | Rilascio di un client in corso. Nessuna modifica, si riprova al giro successivo |
| `RITORNO` | Predecessore ripristinato, listener e due client verificati |
| `ERRORE` | Controllo, preparazione o ritorno falliti. L'eventuale transazione pendente resta protetta |

Il servizio esce con codice 2 su `RITORNO` e `ERRORE`, 3 se serve un nuovo tentativo ravvicinato, così la telemetria systemd li rende visibili anche come fallimenti del job. In caso di lock occupato scrive solo il journal, lasciando al titolare del lock la pubblicazione dell'esito. Stato e journal espongono codici, tempi e fingerprint.

**Task separato in `ouf-api-gateway`.** Riutilizzare la proiezione dell'owner operativo che consuma lo stato del rinnovo mandati. Aggiungere per il collector non privilegiato un bind RO della directory di stato, così il reader segue il rename atomico e i file 0600 restano in custodia root e leggere lo schema v1 con controllo di freschezza. Far confluire l'ultimo esito nel riepilogo Gateway, `RINNOVATO` nelle notifiche dopo verifica, `RITORNO` e `ERRORE` negli incidenti owner-local deduplicati. Conservare cronologia e chiusura quando il rinnovo riesce. Dato assente o stantio indica copertura sconosciuta. Verificare poi l'aggregazione MCP di `ouf.operations.summary`, `ouf.operations.incidents` e il dettaglio `ouf.operations.explain`, con gli scope operativi esistenti. [Policy operativa](../../docs/OUF_RESILIENCE_POLICY.md) · [Precedente mandati](../../docs/OUF_SEMANTIC_MANDATE_RENEWAL_20261114.md)

## Test

`python3 -B -m unittest discover -s tools/cert_autorenew -v` verifica rotazione, ritorno, cancello USR1, SigV4, soglie, ripresa persistita, firma CA/leaf e consegna del bytecode a `java`. I test TLS della suite usano un server effimero in loopback.

Il workflow `seaweedfs-cert-renewal-ci.yml` verifica il digest dell'archivio Temurin 21.0.10+7, compila `TlsProbe.java` con `javac --release 8` e confronta i byte con `TlsProbe.class` nel repository. Verifica anche il digest atteso in `java_tls.py`. Se manca la classe o fallisce una verifica, il job pubblica il file ricompilato nell'artefatto `seaweedfs-tls-probe` e la qualifica resta fallita. Per aggiungere o aggiornare la sonda, collocare quel file in `tools/cert_autorenew/TlsProbe.class` e riportare lo SHA-256 stampato dal job in `TLS_PROBE_SHA256`. La revisione include insieme sorgente, classe e digest.
