# Semantic R3 in due passi · D-140, D-141, D-144 e D-146

Sprint 05 · task 77e, 90, 91, 94 e 104 · 15 dicembre 2026

D-140 sostituisce D-139. La prova D-080 con #87 ha prodotto un 409 perché
l’impronta delle richieste includeva i provider configurati. Al task 80
è affidata la correzione dell’idempotenza. Il primo passo cambia l’immagine mantenendo i
provider. Il secondo abilita il modello e il mirror sulla stessa immagine.
Il [book operativo](../OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140) descrive
qualifiche, pin e custodia. Il progetto iniziale è conservato in Git a `2ae0c27b`.

## Frame ammessi

| Ruolo | Sequenza dalla 45 | Immagine | ENV rispetto alla 45 | CID |
|---|---|---|---|---|
| Origine | 45 | #85 | 000, mirror spento | origine |
| `forward-A` | 46 | artefatto CI task 80 | identica, incluse le chiavi assenti | nuovo |
| `return-A-to-85` | 47 se A fallisce | #85 | identica | della 45 |
| `forward-B` | 47 se A è verificata | stesso artefatto di A | 111, mirror acceso con snapshot e pin | nuovo |
| `return-B-to-A` | 48 se B fallisce | stesso artefatto di A | identica, mirror spento | della 46 |

### Canali di configurazione

Il digest R3 dell’origine copre l’intera lista ENV e i mount. Il book
`prepare` e A2 verificano il digest prima di risolvere percorsi sull’host.
La proiezione parte da quella lista esatta. A e i ritorni la conservano,
B applica i sei binding e le [aggiunte firmate](#delta-di-configurazione). In assenza di origine verificata
resta il divieto dei canali esterni, anche durante il merge dell’immagine.

* `SPRING_CONFIG_IMPORT` accetta un solo `configtree:` su directory assoluta
  con slash finale. Il controllo compone i nomi delle proprietà dai percorsi
  relativi, incluse le sottodirectory, senza aprire i file.
* `JDK_JAVA_OPTIONS` accetta un solo `@` seguito dal percorso assoluto di
  un file regolare. In ammissione il parser legge meno di 4096 byte, estrae
  esclusivamente i nomi da opzioni `-Dchiave[=valore]` e salta i valori.
  Gli spazi separano gli argomenti fuori dalle virgolette singole o doppie.
  Dentro le virgolette il backslash introduce un escape o continua la riga.
  Un `#` a inizio argomento apre un commento fino a fine riga. Sono vietati
  gli altri tipi di opzioni e i rinvii ad altri file.
* Entrambi richiedono un percorso canonico e un unico bind in sola lettura
  senza link o mount figli. Un file non verificabile blocca il passo.
  Il confronto ignora maiuscole e separatori e riconosce le forme `sem` e
  `semantic`. Anche un override che ribadisce il valore atteso è vietato
  per row-model, mirror e source policy. Restano vietati altri import
  Spring, JSON applicativo e canali alternativi di opzioni Java.

I controlli offline sui soli metadati di rilascio non attestano il contenuto
dei bind. A2 lo ricontrolla sul nodo prima del drain, della CREATE e del
rilascio del gate, ricalcolando anche l’ENV atteso per la direzione scelta.
A ogni verifica confronta le dichiarazioni `Mounts`, `Binds`, `VolumesFrom`
e `Tmpfs` con la proiezione di `HostConfig` dall’origine firmata. Per B
ricostruisce anche la richiesta completa, inclusi utente, comando e rete.
Anche una sola modifica a `ReadOnly` blocca la CREATE prima del journal.

### Continuità R3

R3 firma solo `N+1` con `supersedes` uguale all’hash dell’ultima voce
firmata `N`. Ogni coppia di book descrive un’andata e un ritorno possibile.
Il ritorno si firma solo quando serve e chiude il percorso. Dopo la firma
di A, la posizione successiva può avere un solo ruolo. Se A è verificata
il custode ritira il ritorno A e assegna a B la posizione ancora libera.
Una 47 già firmata impedisce questo passaggio. Nessuna voce intermedia.

Il profilo A2 espone `rowRoles` per ogni coppia. Il sito impegna gli stessi
ruoli in `rowModel.roles` e la selezione vincola `role` alla direzione.
I numeri si ricavano dalla testa firmata. L’immagine e il delta consentito
dipendono dal ruolo. Solo il ritorno A può riavviare #85.

## Svuotamento della discovery (D-141)

La generazione PostgreSQL `g` è indipendente dalla sequenza R3. Il cambio
è autorizzato per ruolo. La ripresa dei job è ammessa solo a configurazione
stabile. Prima del rilascio qualificare i due D-080 e la procedura di
[ritorno urgente](#ritorno-urgente-a-85) su DB popolato. D-146 distingue le
qualifiche e le approvazioni D-072 dei due passi. B richiede anche la
prova con i dati del sito e la decisione esplicita sul ritiro del ritorno A.

### Stato SQL e digest locale (D-144)

La vista V33 decide lo stato effettivo, inclusi scadenza in `DRAINING` e
perdita di quiete in `DRAINED`. Le repliche di controllo avrebbero letto
la stessa vista aggiungendo soltanto il digest della propria JVM. Sul sito
queste repliche sono assenti. D-144 separa le due prove ed elimina tale dipendenza.
A2 usa soltanto psql per lo stato. Il confronto HTTP rimane un riscontro indipendente
nella fixture isolata D-080. In `GATE_WAITING` la JVM entrante è ferma.

| Ruolo | DB prima del cambio | Locale uscente → entrante, calcolato con #88 | Target SQL |
|---|---|---|---|
| forward-A | `LEGACY` oppure A | A → A | A |
| return-A-to-85 | A | A → A | `LEGACY` |
| forward-B | A | A → B | B |
| return-B-to-A | B | B → A | A |

Se l'andata non è stata attivata, il ritorno può ereditare esclusivamente
il suo frame congelato, col digest DB originale e la prova di stop.
`LEGACY` è un valore DB. Su #85 il valore locale è la proiezione degli
stessi materiali nell'immagine #88. Il digest DB rimane identico fra le
due osservazioni, anche quando il digest locale cambia.

### Prerequisiti

* Applicare prima V33 nella finestra DBA autorizzata. Sul sito della 45
  il blocco DBA predispone `ACTIVE/LEGACY` a generazione zero anche a base
  quieta. V33 da sola inserisce `LEGACY` solo se resta lavoro storico.
  Su una base vuota senza riga, il bootstrap di #88 può invece inizializzare
  il digest di A. Chiudere gli ingressi di #85 e lasciargli completare
  il lavoro prima di `forward-A`. Tenere spenti i worker delle altre versioni.
  Nessun avvio di #85 con un digest attivo diverso da `LEGACY`.
* `nextSuccessorImage.predecessorMigrations` contiene l'inventario già
  applicato fino a `V33__discovery_frame.sql`, identico al manifest CI.
  Solo il JAR #85 ha il prefisso V32. A2 verifica OID, storico completo,
  checksum Flyway e SHA-256, e rilegge il JAR entrante al gate in andata.
  Non applicare SQL pendente durante il cambio e non retrocedere lo schema.
* Il [profilo SQL A2](../OUF_PRIVILEGED_PIPELINE.md) usa
  `semanticDatabase.user` (esempio documentato `ouf_semantic`),
  `postgresCid`, `socket`, `database` e schema `ouf_sem`. Verificare con
  il proprietario l'identità nominativa e i diritti effettivi. V33 revoca
  `EXECUTE` a PUBLIC. Le funzioni usano i diritti dell'invocante.
  A2 riusa `semantic_database.Database` e psql sul socket locale, in
  READ COMMITTED, con guardia prima del commit. Nessun grant implicito.
  Sul sito `queue.role` coincide con `semanticDatabase.user`
  (`ouf_semantic`, proprietario di `ouf_sem`): la guardia lo ammette,
  perché lo svuotamento non dipende da ruoli distinti. Un ruolo di sola
  lettura dedicato alla coda è una condizione di chiusura registrata nel
  registro dei rischi (check R3 46 del 14/12).
* Impegnare lo stesso oggetto `discoveryDrain` in `rowModel` del sito,
  `qualification.json` e `semantic` del profilo generato. Sono obbligatori
  esattamente otto campi. `maxSeconds` è un intero positivo PostgreSQL
  senza default, `v33Checksum` il CRC32 Flyway con segno. Sono SHA-256
  esadecimali minuscoli non nulli `v33Sha256`, `harnessSha256`,
  `sourceDigest`, `targetDigest`, `sourceMaterialsSha256` e
  `targetMaterialsSha256`. I digest Java coincidono in A e differiscono
  in B. I pin dei materiali sono distinti in entrambi i passi. In A cambia
  solo l'immagine del lato, da #85 a #88. A2 verifica che sostituendo
  unicamente questo ID nel frame sorgente si ottenga il pin destinazione.
  In ritorno si invertono. Il lato uscente di B eredita digest, materiali
  e harness del lato entrante di A. Rigenerare profilo, book, pin e
  rapporti del kit 46. I vecchi profili e le prove con un solo digest
  non soddisfano il nuovo contratto.

### Vincolo del sito per D-144

La [definizione del gate](../../tools/semantic_application_cutover/gated_creation_plan.py)
genera dalla stessa tabella le assegnazioni della trap e l'ENV del
calcolatore. La shell conserva l'attributo di export delle variabili
ereditate. Ad esempio `OUF_APPLICATION_GATE=0` diventa `1`. Se la chiave
mancava, l'assegnazione resta locale alla shell. Per i CID con gate anche
il calcolatore passa da `/bin/sh` dell'immagine, direttamente alla fase
`exec`. La fixture con ingresso Java diretto conserva il proprio ingresso.

La regola D-144 per Python e Java vale per ogni riferimento `${NOME}`
o `${NOME:default}`, anche nei default annidati inutilizzati. Il nome
deve essere statico. Per i nomi senza punti basta una di queste condizioni.

1. È presente con quel nome esatto nell'ENV effettivo post-USR1.
2. È fornito dal configtree montato revisionato.
3. È assente da entrambi e nessuna opzione `-D` del
   runtime o del calcolatore lo definisce, inclusi gli argfile. In questo
   caso Spring risolve lo stesso default nei due processi, anche quando
   è vuoto. L'ammissione non assegna valori ai riferimenti senza default.

Un nome con punti richiede una definizione esatta nei documenti YAML o
properties attivi oppure nel configtree revisionato, che unisce con punti
i componenti dei percorsi relativi. La sola ENV e il default non bastano.
Sono vietati i prefissi `java.`, `jdk.`, `sun.`, `user.`, `os.`, `file.`,
`line.`, `path.`, `loader.` e `spring.boot.loader.` e ogni nome definito
con `-D` dal runtime o dal calcolatore, anche tramite argfile,
`JAVA_TOOL_OPTIONS` o `JDK_JAVA_OPTIONS`.

La sequenza `#{` è vietata per impedire la valutazione di SpEL. A2 controlla
ENV, opzioni JVM, argfile anche dopo decodifica e configtree. Restano
i vincoli R3 sui canali. Prima del binding l'harness controlla anche
i documenti Spring attivi, inclusi quelli nell'immagine, tramite le chiavi
e i valori grezzi delle sorgenti enumerabili, anche se coperti da altre
sorgenti. Boot seleziona i profili e decodifica YAML e properties.
A2 rifiuta il segnale di diniego. Confronta in memoria gli SHA-256 dei
nomi forniti e assenti con i propri insiemi, così rileva aggiunte di
Docker, export persi dalla shell o `-D` esclusivi del runtime. Nessun
nome o valore privato entra nella ricevuta. Per i riferimenti puntati
che A2 non trova nel configtree, il piano richiede la conferma di Boot
tramite `D144-CONFIG` e vincola l'elenco al digest dei materiali.
Su #85 si esegue anche la
sola verifica delle sorgenti prima della proiezione su #88.

I due `application.yml` ammettono gli undici default vuoti del modello
senza aggiunte all'ENV. La password `OUF_SEM_DB_PASSWORD` proviene dal
configtree. Entrambi gli YAML definiscono `spring.application.name` e lo
richiamano alla riga 17. Il controllo A di D-080 lascia la password nel configtree.
Per B la fixture trasferisce nel configtree anche le proprietà comuni
del banco. Applica la stessa dichiarazione ai due CID di origine, worker
e controllo, tramite `row_profile` e `row_target`. Confronta ENV ordinata,
bind e mount osservati con la proiezione prima di avviare i processi.
La ricevuta lega l’impronta del profilo ai CID del worker spento e acceso
e ai materiali del candidato. La fixture rende indisponibile la directory
aggiunta prima di riavviare il CID di A.

#### Materiali e credenziali runtime (task 94)

`ouf.discovery.materials.v5` mantiene i controlli sui placeholder di v3.
La versione entra nello SHA-256 dei materiali. I campi di profilo, piano
e ricevuta restano invariati. Rigenerare entrambi i pin dei materiali e
la ricevuta di calcolo con lo stesso codice A2 usato al gate. Le ricevute
v3 e v4 non sono riutilizzabili.

In Semantic #88 (`2f3c3a81`), `DiscoveryService` costruisce il digest con
frame, versione, policy, capacità, recovery e inventario dei provider.
`SchemaGovProvider.gatewayIdentity` include il riferimento alla credenziale.
La lettura per l'autenticazione avviene separatamente. L'identità di
`OntopiaMirrorProvider` dipende invece dallo snapshot. Restano vincolati
il percorso della credenziale nell'ENV e i byte dello snapshot referenziato.

**Raccolta.** A ogni passata A2 verifica il lancio Java diretto o tramite
il gate revisionato, l'ENV effettivo, le opzioni JVM e gli argfile decodificati.
Inventaria i mount senza seguire link. Legge tutte le proprietà del configtree
prima di decidere quali file siano opachi. I byte usati per estrarre i
riferimenti del configtree sono quelli vincolati dall'impronta.

**Classificazione.** A2 proietta i percorsi del container sulle sorgenti
host canoniche. Lo stesso file resta materiale in tutte le destinazioni,
anche se una sorgente è contenuta in un'altra. Il configtree, gli argfile,
i trust store e i discendenti dei percorsi di configurazione restano vincolati
per byte. Per decisione del coordinatore (94-b) valgono le seguenti regole.

- Un URL con schema diverso da `file`, anche con prefisso `jdbc:`, non è
  un percorso del filesystem. Il valore resta vincolato nella configurazione.
  I parametri dopo `?`, `&`, `;` o `#`, decodificati, possono però citare un
  file locale (per esempio `sslrootcert`): seguono le regole dei percorsi.
  Per `file:` A2 riconosce solo `file:/…` e `file:///…` con percorso assoluto
  normalizzato e caratteri ASCII alfanumerici o `_./-`. Java può ignorare
  il frammento o decodificare il percorso. Con frammento, query, autorità
  (anche `localhost`), codifica percentuale o altra forma ambigua A2 vincola
  tutti i byte. Lo stesso vale per forme annidate come `jar:file:…`, per
  l'override `-Djava.security.properties==file:…` e per file di sicurezza
  Java relativi, anche se il nome non contiene slash.
- A2 esamina separatamente ogni directory di `PATH`. Un percorso assoluto
  normalizzato esterno ai mount e agli alias del kernel riguarda l'immagine
  qualificata e vincolata per digest. Se è antenato di una o più destinazioni,
  tutti i file dei rispettivi mount restano materiali. I mount disgiunti
  conservano la propria classificazione.
- Per gli alias in `/proc` (incluso `/proc/self/root`), `/dev` e `/sys`,
  i percorsi non normalizzati, dinamici o relativi ambigui A2 conserva
  i byte. Restano i dinieghi sui canali non ammessi.

In una directory montata disgiunta da questi input, A2 vincola i nomi,
il tipo, il mode, UID e GID senza aprire i file. Per un file montato
singolarmente o in una directory mista serve anche un riferimento ENV
esplicito di credenziale (`*_TOKEN_FILE`, `*_SECRET_FILE`, `*_CREDENTIAL_FILE`
e la chiave CSV `OUF_SEM_ROW_MODEL_CSV_KEY_FILE`). In B un riferimento
a credenziale deve risolversi in un file opaco su bind RO. Se la classificazione
è ambigua, il controllo si ferma prima di calcolare l’hash del contenuto.
Prima di aprire il primo argfile, A2 risolve tutti gli argfile e confronta
i percorsi host con le credenziali ereditate e aggiunte. Rifiuta anche le
credenziali con più link o sotto il configtree. La verifica dei materiali
di A protegge i file che B indica su un bind già presente in A.
Un uso come configurazione prevale sempre. La sostituzione atomica di una
credenziale opaca può cambiare inode, dimensione e tempi senza invalidare
la ricevuta. Anche la vista del processo deve conservare struttura e
metadati stabili. Questo controllo non attesta validità o freschezza del token.

**Osservazione completa.** Il digest di ogni mount copre una mappa dei percorsi
relativi e dei rispettivi metadati, con SHA-256 per i file materiali.
Al gate A2 legge anche `/proc/<pid>/root` con la stessa classificazione e
confronta ogni mount. Alla fine di ogni passata ricontrolla i file materiali
e le directory di entrambe le viste, comprese le directory miste.
Ogni materiale deve restare invariato dalla lettura alla sua validazione
finale (`validate_view`). Una sostituzione in questo intervallo invalida
la passata. Le validazioni sono sequenziali. Il gate attesta l'osservazione
completa, senza garantire uno snapshot atomico fra mount. Una sostituzione
dopo la validazione del singolo file, anche mentre A2 valida il mount
successivo, equivale a una modifica successiva al gate. Solo root può
scrivere questi materiali. Cambiare l'ordine o aggiungere una passata
sposterebbe la stessa finestra.

**Calcolo iniziale.** Senza `expected` servono due passate complete consecutive
uguali distanziate di almeno 250 ms. Una sparizione fra elenco e lettura o
una vista instabile interrompe la coppia. Nessun nome temporaneo è escluso.
Un temporaneo presente a 0 ms e pubblicato a 200 ms permette la conferma
a 500 ms. Se rimane invariato per due letture può entrare nell'impronta.

**Conferma.** Con `expected` basta la prima osservazione completa e valida
con SHA-256 uguale al pin. Una vista instabile o un digest diverso richiedono
una nuova osservazione. Due digest diversi dal pin, anche uguali fra loro,
non lo sostituiscono. Fuori dal gate il limite per entrambi i casi resta
di nove passate con otto pause da 250 ms. La tabella riporta le sole attese
programmate, esclusi I/O, calcolo e ritardi dello scheduler.

| Chiamante | Calcoli dell'impronta | Attesa minima per conferma | Attesa massima |
|---|---:|---:|---:|
| `material_frame` o `materials` senza pin | 1 | 250 ms | 2 s |
| `material_frame`, `materials` o `verify_materials` con pin, senza scadenza | 1 | 0 ms | 2 s |
| Kit 46, `discovery_inputs` | 3 | 750 ms | 6 s |
| Piano, `reviewed_calculations` | 4 (prima e dopo per lato) | 0 ms | 8 s |
| `drain_before_stop` prima di `outgoing` | 2 in andata B, altrimenti 1 | 0 ms | 4 s o 2 s |
| Prima della CREATE di B | 1 | 0 ms | 2 s |
| `verify_gate_release` con vista del processo | 1 | 0 ms | Entro il residuo della scadenza condivisa |

Il piano esegue le osservazioni fuori dal timeout di 90 s di ciascun
calcolatore Java. Il controllo uscente precede la finestra del drain.
I 60 s di `pipeline.py` coprono l'acquisizione di `ingress.verified`.
Dopo l'acquisizione vale la scadenza condivisa `semanticTickBudgetSeconds`,
che comprende anche i controlli di ingress, database e coda, l'attivazione
e il segnale. I profili versionati v25 e v27 concedono 700 ms, v26 concede
2,5 s. `verify_gate_release` passa la stessa scadenza monotona alla conferma.
A2 riprova ogni 25 ms solo se la pausa lascia tempo per un'altra lettura.
Verifica la scadenza prima di ogni tentativo e dopo il confronto. Una lettura
I/O già iniziata può terminare oltre il limite. Un risultato tardivo o
la mancata conferma comportano `SEMANTIC_DISCOVERY_MATERIALS_DRIFT`.
Restano i controlli di `Drain.guard` e `signal_once` prima di attivazione
e USR1. Nella prova simulata v27 i primi controlli occupano 150 ms e il
temporaneo resta visibile fino a 350 ms. La conferma avviene entro 400 ms
dall'inizio della finestra, senza misure di I/O sul sito.

L'equivalenza degli input tutela la disponibilità. L'integrità è garantita
da [DiscoveryFrame.enter() di #88](https://github.com/GioNob/ouf-semantic-registry/blob/2f3c3a8187feb2ef8684a9899316082d991caef0/src/main/java/it/comune/trieste/ouf/semantic/application/DiscoveryFrame.java#L60-L73).
Se `configuration_digest` del frame `ACTIVE` diverge dal digest locale
della JVM, #88 nega la produzione con `SEM_DISCOVERY_FRAME_NOT_DRAINED`.
La discovery si ferma in sicurezza e non produce dati nel frame errato.

### Calcolo prima dello stop

1. D-080 compila il solo [harness Java](../../tools/semantic_discovery_digest/DiscoveryDigest.java)
   con JDK 21, classi e librerie estratte dal candidato ammesso. Il JAR
   prodotto ha timestamp fisso. Verificare firma della ricevuta hosted,
   identità dell'immagine, sorgenti e `calculation.harnessSha256` prima
   di consegnare `discovery-digest.jar` accanto al file del sito, fuori
   dalla custodia dei book. File ordinario root, leggibile da UID 10001
   nel bind, senza link o scrittura di gruppo/altri. Conservare il pin
   approvato. Le ricevute pregresse attestano soltanto la prova originale.
2. Ricavare i pin del sito sul nodo dai materiali revisionati prima di
   approvare il piano. Usare [`materials` e `calculate`](../../tools/privileged_executor/semantic_discovery_drain.py)
   sul Config firmato e sulla proiezione CREATE, con i mount di ciascun lato,
   l'ID Docker completo di ciascun lato e il JAR verificato. `materials`
   calcola SHA-256 del JSON canonico A2 con immagine del lato, pin JAR,
   versione del vincolo, Entrypoint, Cmd, liste ENV Docker ed effettiva
   complete in ordine, utente, directory di lavoro e tutti i
   record Mounts ordinati per destinazione, inclusi origine, tipo, modo
   e RW. Ogni sorgente vincola tipo, modo, UID, GID, nomi e impronte
   dei figli. Per i materiali di configurazione include lo SHA-256 dei byte.
   `calculate` esegue sempre il codice #88. Approvare solo gli
   hash aggregati. Nessun valore privato nei rapporti. Il riferimento
   `52e4c639…` appartiene alla sola fixture.
3. Al piano, dopo ammissione dell'immagine PR #88 (`2f3c3a81`), A2
   ripete il calcolo per ogni lato. Invia la CREATE all'Engine locale
   via socket con l'ID esatto, senza pull. `PropertiesLauncher` carica JAR,
   build-info, application.yml e dipendenze originali. Spring risolve
   frame-id, policy, capacità, recovery, Jackson 2, entrambi i provider e
   il verificatore di origine. Il costruttore completo di `DiscoveryService`
   calcola il digest. Il servizio rimane fuori dal ciclo di vita Spring,
   senza inizializzazione frame, datasource, worker o traffico applicativo.
4. Prima dello START, A2 confronta l'inspect del calcolatore con il frame
   di configurazione. Il JSON della CREATE conserva ogni voce dell'ENV post-USR1,
   anche multilinea, e ogni mount. Nessuna selezione per nome di variabile,
   profilo, estensione o destinazione. L'argfile indicato da `JDK_JAVA_OPTIONS`
   è coperto sia dall'ENV sia dai byte del mount. Le regole di ammissione
   R3 restano separate. Percorsi ambigui, mount sovrapposti, JAR coperti,
   link, socket, file speciali e materiali illeggibili fermano il piano.

   | Differenza ammessa nel calcolatore | Motivo |
   |---|---|
   | Rete `none`, nessun datasource, worker o servizio esterno | Isolamento del calcolo |
   | Radice e ogni mount in sola lettura, nessuna capability, privilegi non elevabili | Impedire scritture e privilegi aggiuntivi |
   | Entrypoint e comando Java con il solo bind aggiuntivo del JAR verificato | Invocare il costruttore #88 fuori dal bootstrap applicativo |
   | Logging Docker disabilitato, output letto in memoria | Evitare persistenza di valori e messaggi della JVM |

   D-080 verifica l'ENV di origine e la proiezione di B. Il profilo
   di A esercita i placeholder annidati. La fixture confronta Python e Java sugli stessi casi tramite
   un profilo attivo temporaneo nel solo calcolatore. La prova
   hosted confronta il digest col GET dello stesso CID e conserva il pin
   storico di A. La fixture legge anche i file root del gruppo 10001.
5. Confrontare impronte prima e dopo il calcolo e risultato con i pin
   della review. Il piano impegna `discoveryCalculations` per entrambi i
   lati. Il ritorno usa il piano approvato dell'andata. Prima dello stop
   si ricontrollano i materiali di A e, in andata B, anche quelli di B.
   Il ritorno B usa il digest uscente già qualificato e lo stato SQL.
   Ricontrolla i materiali del CID conservato di A. Al gate, sotto la scadenza di
   ingress, confrontare ID, immagine del lato, PID, ENV, utente, directory
   di lavoro e tutti i mount, inclusi i byte dei materiali di configurazione,
   attraverso la radice del processo entrante, anche per un bind rimasto
   su un inode precedente. A2 ripete i controlli locali dei placeholder.
   Per le sorgenti Spring riusa la verifica del piano solo se coincidono
   l'immagine immutabile e l'intera impronta degli input validati, inclusi
   i profili. Questo evita una JVM aggiuntiva nella finestra di ingress.
   Una divergenza (`SEMANTIC_DISCOVERY_MATERIALS_DRIFT`) blocca
   l'attivazione prima di USR1. La scrittura
   del digest nel DB non fornisce alcuna prova del calcolo.

### Conferma della quiete in A2

La vista SQL applica `discovery_frame_state` al frame. V33 (righe 210–255)
definisce `discovery_quiescent()` e il comando di apertura, senza una
funzione di conferma. In #88 (`2f3c3a81`, `DiscoveryWorker.java` e
`DiscoveryService.java:427-440`) spegnere il worker disabilita anche la
manutenzione periodica. Il poller separato di
[D-080](../../tests/fixtures/semantic-d080-v33/frames.sh#L255-L269)
operava a #85 già fermo. A2 mantiene l'ordine della pipeline reale.

| Stato e condizione | Azione | Esito |
|---|---|---|
| `ACTIVE`, andata A, base occupata | Prima del claim A2 interroga `discovery_quiescent()` | `SEMANTIC_DISCOVERY_LEGACY_NOT_QUIESCENT`. Lasciare #85 attivo, verificare i residui e ripianificare. |
| `ACTIVE`, apertura approvata | A2 blocca il frame e invoca `begin_discovery_drain` | `DRAINING` a generazione invariata, evento `BEGIN` e termine DB. |
| `DRAINING`, ordinario, quiete completa entro il termine | A2 cambia solo `state` sotto lo stesso lock | `DRAINED` al commit. Servono ancora entrambe le letture SQL. |
| Conferma mancata in andata A | Annullare la transazione, incluso `BEGIN` | Nessuno stop. Conservare il claim e riconciliare il fallimento prima di procedere. |
| Conferma mancata con #88 uscente (47 verso #85, B o ritorno B) | Il poller uscente completa il lavoro entro il termine originario | Polling SQL su `DRAINING` fino a `DRAINED` o `DRAIN_FAILED`. |
| `DRAINED` confermato, coorte fermata e seconda prova valida | A2 invoca `activate_discovery_frame` prima di USR1 | `ACTIVE` a generazione successiva, digest di destinazione della tabella sopra. |

Per tutti i ruoli, dopo il successo di `begin_discovery_drain` una nuova
istruzione READ COMMITTED riprende il controllo finale ordinario di
#88 (`DiscoveryFrame.java:101-122`). Sotto il lock esclusivo verifica la
generazione, `DRAINING`, `urgent=false`, la quiete V33 e infine
`deadline > clock_timestamp()`. La coda vuota da sola non basta.
La conferma non modifica job, lease, slot o incidenti. Solo #88 può
riconciliare lavoro storico o un ritorno urgente. Se #85 non può eliminare
i residui, sospendere l'andata e concordare lo smaltimento con l'owner.

### Transizioni A2 e ricevute

1. Il piano espone l'inventario uscente. Con `queue=empty` il revisore
   autorizza il passaggio solo a coda svuotata. Apply ricontrolla lo stesso
   inventario prima del drain. Il [controllore](../../tools/privileged_executor/semantic_discovery_drain.py)
   legge `ouf_sem.discovery_drain_status` con OID atteso e identità SQL
   verificata. La stessa istruzione legge il digest DB e gli eventi,
   collegando il BEGIN a generazione, deadline e digest del frame.
   Da `ACTIVE` registra `discovery-begin.claim` e invoca
   `ouf_sem.begin_discovery_drain(g,maxSeconds,decision)`. La decisione
   è il digest del piano approvato. PostgreSQL congela i produttori.
2. La ricevuta del commit registra `action=BEGIN` e la generazione.
   È ammesso anche `state=DRAINING` per un BEGIN con prove D-144 complete.
   Nessuna delle due prova la quiete. Durante un `DRAINING` persistente
   lasciare operativo il poller uscente #88. Rispettare lease, attese e budget originali.
   Alla prima risposta `DRAINED` registrare `databaseConfigurationDigest`,
   `localConfigurationDigest`, `materialsSha256`, `deadlineUs`, generazione,
   istante Unix in ns, urgenza, riferimento URGENT, decisione BEGIN, run, sito e ruolo in `discovery-outgoing` e in
   `drained-<ruolo>.json` nella custodia del book. A2 riconferma la coda
   vuota, lo storico e le prove prima dello stop. Il book richiede la
   ricevuta per issue e upgrade. La preparazione precede il drain.
3. Fermare la coorte e il peer, conservare il CID e avviare il successore
   al gate. Lo stage impegna il digest della ricevuta. Dopo firma, upgrade
   e start R3, verificare ancora database, coda vuota e ingress. Prima
   del segnale rileggere la vista SQL ed esigere `DRAINED`, stessa generazione,
   urgenza, decisione, evento urgente, scadenza e digest DB. Verificare il
   digest locale del lato entrante. `discovery-activate.claim`
   collega la seconda lettura alla prima. Dopo FOR UPDATE ricontrollare
   vista V33, generazione, deadline, digest DB ed eventi prima di invocare `ouf_sem.activate_discovery_frame(g,target,decision)`.
   Solo `true` e commit confermato producono `discovery-activate.receipt`
   e consentono USR1. La generazione attiva diventa `g+1`.
   Se l'andata si è fermata al gate prima dell'attivazione, il ritorno
   verifica il `DRAINED` ancora in vigore contro la ricevuta dell'andata.
   Conserva il riferimento BEGIN e usa la nuova decisione per l'attivazione.
   Non apre un secondo drain sulla stessa generazione.
4. Su esito incerto conservare claim e parziali. Riconciliare
   `discovery_frame_event`, stato e journal prima di decidere.
   Non reiterare comandi né prolungare il termine. Una generazione diversa
   produce `discovery-generation-drift` e blocca il segnale. Identificare
   il proprietario della generazione osservata prima di qualsiasi ritorno.
   Una scadenza locale senza conferma DB non autorizza il ritorno urgente.

### Ripresa dello stesso ruolo

Il piano impegna il sito con `rowSiteSha256`. Nel journal A2 conservare
insieme ai run i marcatori `discovery-<sha256 del sito>-<ruolo>-` con
suffissi `begin`, `failed` e `stopped`. Il numero di run permette di trovare
la prova. La decisione del drain resta il digest del piano che ha aperto
la generazione. Ogni nuovo apply richiede la propria review.

| Stato registrato | Verifica e passo ammesso |
|---|---|
| `NOT_STARTED` | Su `ACTIVE` aprire una sola volta. Per il ritorno prima dell’attivazione verificare invece lo stop dell’andata e il suo `BEGIN` ancora valido. |
| `BEGUN` | Verificare claim, ricevuta, piano originale ed evento SQL. Continuare il polling entro il termine originario o acquisire l’esito DB già osservabile. Un claim incerto blocca la ripresa. |
| `DRAIN_FAILED` | Conservare la prima osservazione. Solo il ritorno a #85 può passare a `DRAINED` con urgenza e riconciliazione verificata. |
| `DRAINED` | Rileggere la vista SQL con la stessa generazione, digest, decisione ed eventi. Conservare la prima ricevuta del book e registrare la nuova osservazione nel run corrente. |
| `STOPPED` | Dopo la verifica di quiescenza e coorte ferma riprendere dal percorso R3 successivo allo stop. Nessun altro drain del ruolo. |

Se fallisce una verifica prima dello stop, ripianificare a parità di sito,
ruolo e generazione. Se il proprietario era già pubblicato, A2 verifica
anche che lo stop non sia stato inviato o sia documentato senza effetti.
Il digest della prova di stop senza effetto include le evidenze del drain.
Una coppia di claim e ricevuta incompleta o incoerente blocca il riuso.

### Ritorno urgente a #85

Seguire anche la sezione «Ritorno urgente 47 → #85» di
`ouf-semantic-registry/docs/DISCOVERY_RECOVERY.md` (PR #88).

1. `DRAIN_FAILED` produce `discovery-failed` nel run e blocca il passaggio.
   Confermare scadenza DB e generazione originale, mantenere chiusi i
   produttori, fermare e verificare tutte le repliche di lavoro anche
   in caso di partizione. Una lease scaduta è insufficiente. Ottenere
   decisione HUMAN e prova di arresto. Per gli altri ruoli sospendere
   il cambio e riconciliare nel frame di origine senza cambiare la
   destinazione autorizzata o riaprire un ritorno ritirato.
2. Per il drain fallito prima dello stop di `return-A-to-85`, custodire
   `urgent-return.json` con `failedRun` (stringa) e `stopProofSha256`
   della decisione e prova di arresto. `failedRun` indica il run che ha
   osservato il fallimento, anche quando il commit di `BEGIN` appartiene
   a un run precedente. Calcolare `ref` come SHA-256 del
   JSON canonico A2 con `failure` uguale al documento `discovery-failed`
   e `stopProofSha256` uguale al pin. Il DBA con l'identità governata
   esegue una sola volta `select ouf_sem.authorize_discovery_return(g,ref)`
   in READ COMMITTED. Esigere true, commit ed evento URGENT.
3. Riavviare solo il poller aggiornato dello stesso frame, isolato dagli
   ingressi. Attendere la riconciliazione V27 senza claim o invii.
   Conservare token, tentativi, checkpoint, contatori, incidenti V28
   e prove terminali. Vietati reset, cancellazioni, ripristini e modifiche
   manuali. Verificare impronta storica e assenza di job selezionabili
   dalle firme di claim di #85.
4. Solo con `DRAINED` e `urgent=true` avviare un nuovo ritorno approvato.
   A2 verifica fallimento, generazione, sito, digest ed evento URGENT e
   salva `discovery-urgent`. Fermare il poller al passaggio di stop.
   Restano obbligatori seconda prova e attivazione `LEGACY` prima di #85.
   Se la quiete viene meno **dopo** lo stop, tenere il gate chiuso,
   conservare la testa firmata e riconciliare con l'owner. Non rifirmare
   la posizione né simulare una nuova prima prova.

### Controlli prima dello stop

A2 e book chiamano [`verify_row_transition`](../../tools/privileged_executor/semantic_t2_install_books.py)
per i quattro ruoli. A2 passa il sito e i vincoli del profilo installato al
piano e di nuovo in apply, dopo la lettura della coda e prima di pubblicare
i puntatori e fermare il predecessore. Il book esegue il controllo in
`prepare` e a ogni plan e apply di `issue` e `upgrade`. Solo `prepare` crea
`origin.json`. Le altre chiamate ne confrontano i byte. Un ritorno prima
dell’emissione lascia invariata la testa firmata. Dopo l’emissione richiede
la posizione successiva.

L'elenco `row_prerequisites` dichiara le prove per ruolo. Il verificatore
rifiuta letture fuori elenco e controlla la copertura al termine. Per ogni
ruolo rilegge sito, autorizzazione di base, indice `baseInputs`, impostazioni
`settings`, qualifica e, dopo `prepare`, `origin.json`. A2 confronta anche
il pin dell'indice con il ritiro installato. Lo SHA-256 copre i byte esatti
di `inputs.json`, compreso un eventuale LF finale. L'indice deve contenere
i binding dei file e delle sorgenti richiesti dal book. Le impostazioni
devono indicare la stessa radice d'installazione di A2.

Il lettore comune verifica proprietario e gruppo root, link unico e
identità del file prima e dopo la lettura. Richiede modo `0600` per le prove
private. Per `settings` vale il contratto degli input pubblici R3 che vieta
la scrittura a gruppo e altri. Il limite è 128 KiB per ciascuna prova del
journal e per `origin.json`, 8 MiB per gli input del book, la qualifica e
il manifest. Ogni ruolo verifica `qualification.json` contro
`qualificationSha256`. Entrambi i ruoli di B verificano il legame della
qualifica con il mirror. Solo l’andata B richiede i byte del manifesto.
Per riconciliare in ritorno un’andata B firmata prima dell’upgrade, A2
passa al book l’impronta dell’autorizzazione firmata. Il book confronta
la ricevuta di emissione con autorizzazione, indice congelato e CID
selezionato in plan e apply. In questo caso omette il solo manifesto
OntoPiA dai requisiti di `forward-B`.

Per `forward-A`, A2 controlla anche `completed-forward` e la chiusura
dell'origine nel proprio stato locale. Il ritorno a #85 conserva il pin
degli input senza richiedere quel puntatore corrente.

Per `forward-B`, il puntatore corrente deve identificare la chiusura di A
vincolata dal sito. Per `return-B-to-A` il puntatore può essere già passato
a B. In entrambi i casi A2 e il book rileggono la chiusura di A, il risultato,
la catena dei retry e le prove dell’emissione. La richiesta `sign` deve essere
di andata e appartenere al run emittente. Il suo intent deve coincidere con
quello del piano approvato in apply, cui rimanda anche lo stage. La
`issue.claim` lega quello stage al digest dell’emissione. Un retry dello
start può chiudere il percorso in un run diverso senza trasferire la firma.

Anche quando `forward-stage` indica già il run di chiusura, il controllo
parte dal run emittente indicato da `committedFrom`. Ogni `start-retry.claim`
lega il piano del figlio a `start.reconciliation`. Si verificano anche le
review e lo stage del figlio. Sul run emittente e su ciascuna ripresa,
`sign.review` e `apply.review` devono contenere esattamente `request` e
`review`. La richiesta completa vincola anche commit, release e coda.
Il digest di approvazione deve avere 64 cifre esadecimali minuscole e
valore diverso da zero. La verifica offline ne controlla il formato.
Una ripresa dopo firma senza nuovo start
conserva gli effetti del run indicato da `effectRun` o, se assente, del
run emittente. In quel caso si verificano tutti i retry fino a quel run.

## Delta di configurazione

A conserva la codifica storica 000 con mirror assente. B dichiara
`after` 111 e, separatamente, `ontopia.enabled` vero. Ogni altro abbinamento
produce `SEMANTIC_ROW_MODEL_UNQUALIFIED_SWITCHES_OR_MIRROR`.
Il profilo firmato di B conserva `programs.sourceCommit` e
`programs.manifestSha256`. Il pin verifica i quattro wrapper di B contro
questa consegna e conserva in `retiredPins` quelli ritirati da A.
Per B `prepare` controlla il manifesto della consegna in esecuzione e tutti
i file elencati, rifiuta file estranei e vincola `origin.json` al manifesto
verificato mediante `preparedManifestSha256`.
`closedA`, origine firmata, CID, immagine e configurazione allocata di A
restano obbligatori anche al ritorno.

Il sito riserva una variabile nuova indicata da `programs.binding` in
`additions.env`. Il valore è SHA-256 del JSON canonico prodotto da
`program_stamp` con `programs`, `originalCid`, `sourceSha256`, `after`,
`ontopia`, `env` e `mounts`. Gli ultimi due campi provengono da `additions`,
escludendo da `env` la sola variabile di impronta. Calcolarla dopo i digest
dei singoli mount e prima del digest di destinazione. R3 verifica anche
la presenza esatta della variabile nel frame osservato. La firma della
configurazione R3 copre così consegna, origine e aggiunte tramite `Config.Env`.

Le chiavi presenti si sostituiscono in posizione. Le assenti si aggiungono
nell’ordine seguente.

| Variabile | Valore in B |
|---|---|
| `OUF_SEM_ROW_MODEL_ENABLED` | `true` |
| `OUF_SEM_ROW_MODEL_REMOTE_ENABLED` | `true` |
| `OUF_SEM_ROW_MODEL_V2_ENABLED` | `true` |
| `OUF_ONTOPIA_MIRROR_ENABLED` | `true` |
| `OUF_ONTOPIA_SNAPSHOT_DIRECTORY` | `ontopia.snapshotDirectory` assoluta e qualificata |
| `OUF_ONTOPIA_MANIFEST_SHA256` | `ontopia.manifestSha256` verificato sui byte custoditi |

La configurazione spenta accetta assenza qualificata o `false` letterale
per i quattro interruttori. Preservare l’eventuale directory e pin storici
nel frame spento. Nessun cambio della policy di discovery. Sono ammessi il
default verificato o `MIRROR_THEN_NATIONAL` esplicito. `NATIONAL_ONLY`,
alias concorrenti, duplicati, default immagine che aggiungono variabili,
opzioni Java e import Spring fuori dai [canali verificati](#canali-di-configurazione) bloccano la prova.
Batch, worker, Schema.gov e rete restano invariati.

Dopo i sei binding, `additions.env` aggiunge in ordine lessicografico
le variabili assenti dall’origine. I valori sono stringhe letterali.
Il sito dichiara nomi, percorsi e valori pubblici di configurazione. Per
le credenziali dichiara solo riferimenti a file. Se il canale JDK manca
può aggiungere un solo argfile verificato. Il piano pubblico espone
`additionsSha256`. Il profilo, la selezione e la qualifica restano privati.

Ogni voce di `additions.mounts` contiene `source`, `target`, `readOnly`
vero e `sha256`. I due percorsi sono assoluti, canonici e senza alias.
I bind entrano in ordine di dichiarazione come `source:target:ro`. La
proiezione inspect richiede tipo bind, modo ro, RW falso e propagazione
rprivate. Le destinazioni devono essere disgiunte anche da quelle di A.
Il digest per voce è `contents[target]` di v5, calcolato sul frame B
completo. L’impronta aggregata include tutti i mount di quel lato.
Nessuna aggiunta entra nel template di A o nella sua richiesta di ritorno.

## Verifiche

1. Il trasporto e A2 confrontano il pin CI completo col branch del task 80.
   Il secondo passo riusa identici immagine, archivio, inventario V33 e pin.
2. Il generatore e l’installer verificano le prove di ritiro, il render dei
   wrapper e i digest di qualifica. B richiede `completed-forward` di A,
   sonda C superata, readiness, ingress, worker, claim e review di firma.
   Il book parte direttamente dall’autorizzazione e dagli input di A.
3. Il book confronta il frame vivo con l’origine firmata e calcola il target.
   A2 ripete il calcolo prima e dopo l’ammissione. Si proietta solo l’alias
   breve generato da Docker. Il profilo firmato include l’allocazione effettiva.
4. Al ritorno si ricompone l’andata firmata, poi si riavvia esattamente il CID
   conservato. Verificare anche la storia V33, la coda e il puntatore finale.
   Le prove offline non attestano né D-080 né l’esercizio.
