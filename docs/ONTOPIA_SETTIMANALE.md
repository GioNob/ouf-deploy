# OntoPiA a cadenza configurabile e controllo immediato · D-162 · R-111

## Attivazione con il rilascio ordinario

Il merge sul ramo predefinito protetto pubblica il workflow. Sui siti con
`semantic.ontopia` il rilascio A2 di ouf-deploy include esecutore, profilo,
due servizi, timer e regola sudoers per il solo avvio del servizio di controllo.
L'installer legge i blob dello stesso commit revisionato, verifica il
manifesto, ricarica systemd, abilita e controlla il timer. Non sono previsti
compilazione, configurazione Actions o avvio manuale.

[Il profilo di installazione](../profiles/ontopia-weekly.json) definisce
`ONTOPIA_RUNNER_LABEL` (`ouf-vps-test`) e `ONTOPIA_UNIT`
(`ouf-ontopia-weekly.service`). Il job hosted legge il profilo al SHA del
run. Il runner del sito non esegue checkout e non riceve credenziali A2.
Solo il timer del sito pianifica i controlli. Il workflow accetta esclusivamente
`workflow_dispatch` per verificare manualmente la scadenza senza forzarla.

## Prerequisiti del sito

* R3 deve avere completato B, con autorizzazione della versione corrente,
  entrambi i ruoli attivi, ingresso verificato e Semantic in esecuzione sul
  CID con gate. Servono `semantic.rowModel` con `enabled`, `remoteEnabled`
  e `v2Enabled` tutti veri, worker discovery in funzione, policy
  `MIRROR_THEN_NATIONAL`, `semantic.discoveryDrain` qualificato con jar
  D-144 della release e frame V33 ACTIVE. `semantic.ontopia` ha esattamente
  `enabled` (booleano true), `snapshotDirectory` (percorso assoluto nel
  container) e `manifestSha256` (64 cifre esadecimali minuscole, diverso da
  zero). Usare lo stesso contratto nella qualifica firmata e in `active.json`.
* Montare in Semantic con bind **in sola lettura la directory padre** delle
  copie, senza montaggi figli. Sul nodo root deve potervi creare directory
  sorelle. L'utente 10001 deve poter attraversare il percorso e leggere
  tutti i file, compresi quelli in `label-sources/`. Il jar dell'immagine deve includere
  builder e ricerca. Verificare che Git del nodo funzioni nel container JRE.
* Importare un solo `SPRING_CONFIG_IMPORT=configtree:/percorso/`, separato
  dalle copie, con bind in sola lettura per Semantic e scrittura per root
  sul nodo. Riservare i quattro nomi descritti sotto. Nessuna proprietà
  concorrente via JVM, ambiente o file.
* Nessun componente crea oggi `/opt/ouf-a2/semantic-discovery.token`.
  Registrare un client tecnico dedicato con audience Semantic e permesso
  `ouf.semantic.discovery`. Estendere al client il produttore
  dei token tecnici (task 147, `tools/service_tokens` sul relativo ramo).
  Usare `client_credentials` su HTTPS con verifica CA, segreto in custodia,
  controllo di issuer, audience, scope e scadenza, rinnovo automatico
  anticipato con ripresa systemd e sostituzione atomica del bearer grezzo
  root:root 0600. A2 rilegge il file a ogni chiamata. Qualificare sul sito
  il percorso HTTP interno verso IP e porta della readiness, compresi
  autenticazione e risoluzione dell'attore.
* L'utente PostgreSQL A2 deve poter leggere in `ouf_sem` le relazioni
  richieste da `usage`. V1 introduce `semantic_publication_set`,
  `semantic_publication_member`, `artifact_revision`, `semantic_dependency`,
  `immutable_semantic_snapshot` ed `external_semantic_origin`. V13 aggiunge
  `revision_adoption`. V41 aggiunge `codelist_receipt` e `codelist_page`
  (D-158). **V41 è il minimo per l'analisi completa.** La sonda legge anche
  `discovery_candidate.ontology_rdf` da V17. Il solo drain V33 non basta.
  `usage` controlla ogni tabella con `to_regclass` prima della query.
  Se ne manca una restituisce `{"schemaUnsupported":true}` e
  interrompe il cambio prima dello svuotamento. `schema_unsupported` viene
  segnalato una volta finché una lettura valida rimuove `unsupported.json`.

## Cadenza e prenotazione

Il timer del sito usa `OnCalendar=hourly` e `Persistent=true`. Sotto lock
A2 riprende `pending.json` a ogni giro, anche se la prossima scadenza è
tra 90 giorni. Finché il ritorno resta aperto, una nuova prenotazione
rimane in attesa. Appena il ritorno si chiude, nello stesso giro il timer
legge `schedule` e serve la richiesta con precedenza sulla scadenza.
Senza richiesta si prende la data più recente fra l'ultimo successo e
l'ultimo ritorno o rinvio per sorgente indisponibile o discovery occupata.
Se mancano entrambi si parte subito. Altrimenti, prima della scadenza,
il timer legge solo l'identità del container Semantic in esecuzione e lo
stato locale. Confronta l'ID dell'immagine e il binding attivo con
`builder.json`. Una nuova immagine, una copia diversa o la prima esecuzione
senza ricevuta anticipano il controllo. Un nuovo CID con la stessa immagine
e la stessa copia non lo anticipa. A parità di condizioni il timer esce
senza scritture, lettura dei mount, avvio di container o accesso a GitHub.
Un lock occupato rinvia il controllo al giro successivo.

Il profilo generato da A2 indica in `scheduleFile` il percorso privato
`/opt/ouf-a2/state/ontopia/schedule.json`. File assente, comando mancante,
errore o risposta non valida danno 604800 secondi e nessuna richiesta.
Il timer limita gli interi a 86400–7776000 secondi e conserva nella prova
anche `requestedIntervalSeconds` quando applica un limite. La gestione
definitiva tramite capability amministrativa e THS rientra in D-163.

Il servizio usa il lock A2 e ricava container, socket, database, limite
di svuotamento e binding iniziale dal profilo privato A2. Lo stato locale
in `/opt/ouf-a2/state/ontopia` conserva il binding attivo in `active.json`
tra rilasci. Il nome della directory è quello visto da Semantic. Il servizio
risolve la directory sorella sul nodo tramite il bind in sola lettura
del padre. L'OID del database viene vincolato al journal.

### Comandi consegnati da A2

L'installer genera gli otto argv in `lib/ontopia-weekly.json` e consegna
[`ontopia_site.py`](../tools/privileged_executor/ontopia_site.py) nella stessa
chiusura dei moduli A2. Il servizio passa il descrittore del lock al figlio,
che verifica l'inode e mantiene il flock. Nessun comando è richiesto al sito.
Il controllo `site_adapter` resta prima del drain per una consegna incompleta.
Ogni comando è un vettore argv
senza shell. Legge JSON da stdin (`null` salvo calculate e ack), restituisce solo
JSON su stdout, fallisce con exit diverso da zero. Stop, stage e start
devono essere idempotenti, serializzati e riconciliare anche timeout ambigui.

| Comando | Risultato e verifica |
|---|---|
| schedule | Restituisce per esempio `{"intervalSeconds":604800,"requestId":null}`. Con una prenotazione restituisce il suo UUID. |
| ack | Riceve `requestId`, `outcome` e `finishedAt` (secondi Unix). Azzera solo la richiesta corrispondente e salva `lastAck` con rename atomico. Una replica identica riesce senza scrivere. |
| usage | `{"complete":true,"publications":[],"rules":[]}` da una lettura coerente. Ogni elemento ha `id`, `release` e `uris` (lista di URI di classe, proprietà, range, vocabolario o concetto). Solo riferimenti, nessun valore sorgente. |
| calculate | Riceve il binding candidato e calcola `configurationDigest` con il calcolatore locale della release e i materiali effettivi. |
| probe | Processo vivo, `manifestSha256` adottato e `configurationDigest`. Richiede `localMirror:true` sulla sorgente e al ritorno, `discovery:true` sul candidato. La sola riserva nazionale non soddisfa la prova. |
| stop | Arresto governato della coorte con verifica `{"workersStopped":true}`. |
| stage | Prepara la coorte dietro il gate sul profilo corrente. Misura nuovamente `configurationDigest` e `manifestSha256` e attesta `workersStopped:true`. |
| start | Rilascia il gate dopo ACTIVE e risponde `{"started":true}`. |

### Vincolo della firma R3

R3 firma anche l'ambiente Docker. Per una nuova attivazione B con
`SPRING_CONFIG_IMPORT=configtree:/.../`, `row_environment` emette riferimenti
Spring alle due chiavi riservate `oufweeklydirectory` e `oufweeklypin`,
con i valori iniziali del profilo come default. La proiezione è soggetta
ai normali hash di qualifica e alla firma della release. Dopo aver abilitato il timer, A2 accoda il servizio di
recupero senza attendere il rilascio del lock. Il primo giro ammesso dalla
cadenza, senza dipendere da GitHub, verifica il processo e il frame.
Se il CID usa i valori letterali esatti della firma, il servizio installa
nel configtree le due proprietà Spring
`ouf.semantic.providers.ontopia-mirror.snapshot-directory` e
`ouf.semantic.providers.ontopia-mirror.manifest-sha256`. Queste prevalgono
sui default di application.yml che leggono le variabili letterali.
CID, ambiente firmato, copia e digest iniziale restano invariati.
Si usa lo stesso ciclo D-141, con una nuova generazione. Il ritorno
rimuove le due proprietà. Dopo il controllo del gate e la prova applicativa
`binding.json` chiude la prima attivazione. Se manca dopo un arresto,
si rileggono entrambe le proprietà e si verifica il processo prima di
registrare il completamento. Serve il configtree importato in sola lettura
da Semantic e scrivibile da root sul nodo, separato dalle copie del mirror.

Prima del clone, durante il controllo iniziale e al ritorno, `probe` verifica
localmente configtree, pin, ricerca isolata, digest, processo, readiness e
ingresso. Solo sul candidato avviato, anche alla ripresa da verified, invia POST
`/api/semantic/v1/discovery-requests` per `CLASS comune`, lingua `it`,
con UUID di idempotenza nuovo. La ricerca crea un job reale e consuma il
relativo budget. Segue con GET `/{requestId}` fino a `SUCCEEDED` entro
`operationSeconds`. L'API HTTP dei candidati omette il pin. Per lo stesso
UUID la sonda legge dal database la provenienza N-Triples del provider
in `ontology_rdf`, con soggetto `source_location` e predicato
`https://w3id.org/ouf/semantic/provenance#manifestSha256`. Serve almeno
un candidato valido. Tutti i candidati non scaduti devono essere CLASS
di ONTOPIA_MIRROR con il pin richiesto. Rifiuto, elenco vuoto, fallback
nazionale, pin assente o diverso fanno fallire la prova. Si ricontrollano
frame e generazione del processo. Nessun candidato viene adottato.

Nel ritorno governato B → A, sotto lock A2, prima del confronto con
`targetMaterialsSha256` si verificano entrambi i file canonici rispetto
ai valori letterali firmati e si rimuovono quelli presenti. Un'interruzione
tra gli unlink è recuperabile. Valori estranei bloccano la rimozione.
La successiva attivazione B respinge anche un solo residuo dei quattro
file. Rimangono obbligatori i digest originali del ritorno governato.

Il piano calcola D-144 con i due valori candidati nell'ambiente del solo
calcolatore isolato. Si usa il jar della release T2 selezionata dalla testa
R3, verificato con `harnessSha256`. Dopo lo stop R3 e di Semantic si
pubblicano le due chiavi con rename separati. Il journal consente il
ritorno anche tra i due rename. Tornando alla versione iniziale si
rimuovono solo le due chiavi gestite dopo averne controllato i contenuti.
Lo stesso CID riparte dietro il gate. Stage misura i materiali anche
tramite la radice del processo ed esegue la ricerca isolata nel jar. Solo
dopo ACTIVE, avvio R3 e verifica dell'ingresso si invia SIGUSR1 alla
generazione osservata. Un timeout del figlio lascia il journal al timer
con codice 75. Il recupero rilegge coorte, processo e frame senza
riemettere claim consumati.

La lettura SQL usa una sola snapshot in transazione READ ONLY. Segue
le revisioni PUBLISHED, le dipendenze e le origini di adozione per revisione.
Per D-158 legge `candidate.rule` nelle ricevute V41 e gli IRI dei concetti
nelle pagine dello stesso tenant e indice. Le proposte restano distinte
dalle pubblicazioni. Il report conserva solo gli identificatori, il
publication set e gli URI coinvolti.

## Sequenza, prove e incidenti

Il timer evita il clone se HEAD coincide con il commit del manifesto
fissato e `builder.json` conferma sia `image` (ID SHA-256 dell'immagine
Semantic) sia `binding` (copia installata con percorso e pin).
Il clone superficiale deve confermare lo stesso commit di HEAD.
`OntopiaSnapshotBuilder` verifica i blob Turtle e produce resources.json e
manifest.json v1 in una directory nuova. Si confrontano SHA-256 dei byte
grezzi e pin del builder. Il servizio legge ID e immagine del container Semantic
in esecuzione e li ricontrolla dopo ogni comando. Il builder e
`OntopiaMirrorSearch` usano `/app/application.jar` con `PropertiesLauncher`
e `loader.main` in container effimeri senza rete, con filesystem in sola
lettura e senza capability. Il builder vede Git del sito e checkout in
sola lettura e scrive in una directory temporanea dedicata. La ricerca
`CLASS comune` passa il pin al provider per entrambe le versioni. Il provider
legge la copia e costruisce l'indice. Copia indisponibile, rifiuto o
risposta incoerente interrompono il cambio.

Il servizio verifica l'intera copia temporanea, esclude collegamenti
simbolici, file speciali e file con più collegamenti, imposta 0440 sui
file e 0550 sulle directory ed esegue fsync dal basso verso l'alto.
Confronta le due copie per percorso relativo e SHA-256 di ogni file,
inclusi i file di `label-sources/` che il manifesto non elenca.
Se coincidono elimina la copia nuova, registra in `builder.json` l'immagine
e la copia rimasta attiva e conclude con `unchanged`. Se differiscono,
il journal conserva l'immagine del costruttore anche durante il recupero.
Solo `confirmed` aggiorna `builder.json` con il nuovo binding.

La prova privata `<id>.impact.json` confronta URI e tipo, ignora i soli
campi di provenienza del file e include nel vocabolario le modifiche ai
concetti. Le pubblicazioni restano legate alla release adottata.

### Journal e recupero

| Stato | Evento | Azione automatica |
|---|---|---|
| Prima della scadenza | Immagine o copia diversa, oppure ricevuta assente | Anticipare il controllo, salvo rinvio già registrato per la stessa immagine e copia. |
| Copia ricostruita | Tutti i percorsi e i digest coincidono | Eliminare il duplicato e aggiornare la ricevuta senza drain o riavvio. |
| Copia ricostruita | Cambiano solo i file delle etichette | Seguire l'installazione ordinaria anche a parità di commit e pin. |
| Sorgente ACTIVE, prima del clone | Prova locale fallita o lavoro oltre il limite | Conservare la sorgente, saltare clone e build, riprovare alla scadenza. |
| prepared | Lavoro arrivato durante la build | Annullare BEGIN, lasciare ACTIVE la sorgente e rinviare. |
| Candidato ACTIVE | Caduta o lavoro lungo durante la prova | Riavviare se necessario sullo stesso frame, tentare il ritorno sotto il vincolo V33 e verificare la copia precedente. |
| Candidato ACTIVE, ritorno negato da V33 | Esecuzione ancora registrata | Riprendere lo stesso piano ogni ora. Lasciare in funzione i worker attivi, senza nuova build o ripetizione dell'incidente. |
| Ritorno in attesa | Semantic cade | Riaprire il gate sullo stesso frame se serve al lavoro pendente e ritentare il ritorno. |
| Ritorno concluso | Richiesta immediata in attesa | Servire la richiesta nello stesso giro e confermare il suo UUID. |
| Ritorno concluso | Candidato rifiutato, nessuna richiesta | Conservare la ricevuta precedente e riprovare alla scadenza ordinaria. Un'altra immagine può anticipare il controllo. |
| Sorgente di nuovo ACTIVE | Caduta o riga residua | Riprendere il gate se necessario e chiudere con prova locale senza attendere la quiete. |
| Nuova scadenza | Rifiuto persistente della discovery | Provare localmente la sorgente, riprovare la discovery solo sul candidato. Al rifiuto tornare alla sorgente, al successo confermare. |

Una riga orfana può sopravvivere al riavvio. V33 controlla la quiete anche
in `activate_discovery_frame`. Se nega il cambio, il timer conserva il frame
effettivo e il journal fino al primo tentativo ammesso. La riconciliazione
della riga spetta a Semantic (task 218). Il timer non modifica le esecuzioni.

`pending.json` conserva identificativo, stato e piano prima degli effetti.
La tabella TRANSITIONS in ontopia_weekly.py ammette il percorso
detected → prepared → drained → stopped → installed → started → verified →
confirmed. Fino a verified incluso si può passare a returning → restored.
Prima del drain si controlla il profilo. Dopo BEGIN si rileggono stato,
generazione, decisione e digest. A coorte chiusa si osservano CID e PID.
Un piano R3 fresco può avere un nuovo journal solo dopo aver osservato
che manca l'effetto. I claim precedenti restano conservati. Con un claim
di segnale e processo già applicativo si verifica la readiness. Con gate
ancora in attesa e frame già quieto si registra una decisione di ritiro
e si prepara un altro PID sotto un nuovo drain. Se il frame è occupato,
`restarting` e `regated` riaprono la stessa generazione con un gate nuovo
e claim separati. Con supervisore non ACTIVE si può partire solo da CLOSED, con
entrambi i ruoli fermi e il PID atteso. In caso di avvio parziale o di
gate cambiato, RETIRE restituisce `retireGate` al journal di ritorno
che ripete stop governato, stage e attivazione. Da ACTIVE si verifica
l'ingresso. Un gate consumato non riceve un secondo segnale.
Alla ripresa da verified si ripete la prova applicativa prima della conferma.
Gli esiti sono `<id>.returned` e `<id>.installed`. Proteggere anche
le copie integrali `.old` e `.new` del profilo.

### Coda locale THS per D-163

Solo dopo confirmed il produttore crea `state/ontopia/ths/<key>.json`.
La chiave è SHA-256 del JSON compatto ASCII di [installation, uri].
Ogni voce contiene key, installation (id del controllo), uri, previous
e manifest (pin SHA-256), changes (tipo, URI e variazione), references
(elenco di source, id, release, uris limitato al termine) e status
`pending`. Il produttore conserva le voci esistenti e completa quelle
mancanti dopo un arresto. Il consumatore D-163 dovrà deduplicare per key,
conservare la ricevuta di presa in carico prima di cambiare stato e
mantenere la chiave durante il recupero. Nessuna voce è marcata consegnata
dal produttore. Nessuna modifica delle regole o delle pubblicazioni.

D-141 usa status, command e same_drain di semantic_discovery_drain con
psql in modalità ON_ERROR_STOP. Prima di preparare la nuova copia attende
che Semantic termini il lavoro corrente entro il minore tra `maxSeconds` e
`operationSeconds`. BEGIN congela i produttori e conferma
DRAINED sotto lock solo se la quiete V33 è completa. Se c'è lavoro pendente
la transazione torna indietro e l'aggiornamento viene rinviato.
Dopo l'arresto e il rename atomico si ricontrollano generazione, decisione,
scadenza e digest prima dell'attivazione. La verifica finale confronta
ACTIVE, generazione, digest di configurazione e pin del mirror.

In caso di errore il journal precede BEGIN. Se il candidato è già ACTIVE
si esegue un altro svuotamento. Se è ancora DRAINED si riattiva direttamente
la sorgente. Si ripristinano i byte originari e si ripete la prova.
Il timer riprende il ritorno anche dopo un crash o un guasto persistente,
senza scaricare dati. Non cancellare il journal né riemettere claim.

Le letture remote fallite hanno tre tentativi a tre secondi di distanza.
Il journal di sistema registra `ONTOPIA_INCIDENT` con fase e motivo.
Codice 10 per scadenza saltata o ritorno concluso, 75 per recupero pendente.
Il job hosted controlla la coda dopo 30, 90 e 180 secondi e segnala
l'indisponibilità. Dopo la finestra il job tardivo non avvia il servizio.
Ogni controllo crea `checking.json`, poi `<id>.check.json`, anche a copia
invariata o in caso di errore. La prova riporta `reason` (`scheduled` o
`immediate`), `requestId`, `intervalSeconds`, inizio, fine ed esito. Lo stesso
id collega impatto e journal. Solo `installed` e `unchanged` aggiornano
`success.json` con l'ora di fine, anche per un controllo immediato.
Il ritorno `restored` dopo uno svuotamento salva `returned.json` prima
di archiviare il journal, anche per la migrazione. La stessa data di
rinvio vale per la prova locale fallita e per `discovery_busy` prima del
cambio. `returned.json` conserva la data `at`, l'immagine tentata e il
binding della sorgente. Il rinvio vale per quella coppia. Le vecchie
ricevute numeriche forniscono solo la data. Un guasto dopo una costruzione
(`build_and_verify`, `impact`, `plan`) aggiunge `wait`, un giorno: nessuna
ricostruzione a ogni ora e un solo incidente per causa in
`build-incident.json`. Un download non riuscito riprova al giro successivo.
Se V33 respinge il ritorno,
il controllo si chiude con `skipped` e il journal resta aperto per il
giro orario successivo. Solo dopo la verifica della sorgente si archivia
`<id>.returned`.
Il controllo conserva il primo incidente tra riprese. I file
`*-incident.json` evitano di ripetere la segnalazione della stessa causa
alle scadenze successive e vengono rimossi al successo. Gli altri errori
prima del drain consentono un tentativo al giro successivo. Se manca la conferma di
`ack`, il timer riusa la prova per lo stesso UUID senza ripetere il controllo.

## Copertura delle prove

Le prove locali eseguono gli adattatori con Docker, systemd, R3 e database simulati. Restano
da verificare sul sito la compatibilità del binario Git con la JRE,
i mount, V33, V41, la provenienza dei candidati, il cambio della coorte e la consegna THS.

```sh
python -m pytest -q tests/test_ontopia_weekly.py tests/test_ontopia_site.py tests/test_semantic_discovery_drain_materials.py
```
