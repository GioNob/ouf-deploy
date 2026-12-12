# D-131 · Prova di assenza dell’autorità D-091

La finestra copre soltanto i due giri D-129, scuole e un CSV di un altro
dominio sullo stesso rilascio. Il listener D-104 può essere installato
recintato con l’opt-in spento. Per aprire MCP→Gateway servono la prova di
autorità, i due collegamenti mTLS, i recinti vivi e di boot, il gate SQL sul
writer e il ritorno D-080. Alla fine del secondo giro o al primo gate fallito
chiudere MCP→Gateway, disattivare l’opt-in, drenare e verificare la chiusura.
[Installazione e ritorno D-104](OUF_D104_MANDATE_INSTALLATION.md)

## Piano e custodia

Root prepara fuori dal checkout, in una directory privata, il piano JSON
`ouf.deploy.analysis-mandate.activation-plan.v1`. Ricava i nodi dalla
topologia approvata del laboratorio e riconcilia tutti i runtime, inclusi
i container fermi e fuori bilanciatore. Custodisce piano, profilo, approvazione,
lock, ricevuta e catture locali con permessi di accesso per il solo owner.
Le catture integrali, inclusi inspect, file montati, unità e configurazione
APISIX, restano nella custodia privata. L’output di qualifica contiene solo
esito, orari, etichette logiche, copertura e digest.

| Campo del piano | Valore |
| --- | --- |
| `contract` | `ouf.deploy.analysis-mandate.activation-plan.v1` |
| `profileSha256`, `lockFile` | SHA-256 dei byte del profilo D-104 approvato per l’attivazione e percorso assoluto del lock di sito preesistente. |
| `nodes` | Oggetto indicizzato per etichetta logica. Una voce per nodo. Esattamente un nodo coordinatore locale. |
| `nodes.*.machineSha256`, `transport` | SHA-256 di `/etc/machine-id` senza newline. `transport` è `null` in locale. Per un nodo remoto contiene `sshConfig`, `host`, `python`, `checkout`. Usare un alias SSH verso root, configurazione privata e host key fissata. `python` e `checkout` sono percorsi assoluti. Il nodo esegue gli stessi byte del lettore verificati per digest. |
| `nodes.*.containers` | Oggetto indicizzato per nome effettivo, senza slash iniziale, con `role`, `imageId` e `commandSha256`. Coprire tutti i container dell’Engine. Ruoli `mcp`, `apisix`, `analysis-batch`, `authority`, `other`. `imageId` è il digest Engine completo. `commandSha256` è `authority_inventory.digest([Path, *Args])` dall’inspect, sulla coppia effettiva di Docker. |
| `nodes.*.retainedPredecessors` | Oggetto facoltativo da CID Docker completo (64 caratteri esadecimali minuscoli) a nome di custodia senza slash iniziale. Il nome deve comparire una sola volta nella mappa e avere una voce `containers` con ruolo `mcp` oppure `other` (per esempio Onboarding). Ricavare CID e nome dal rilascio governato e riconciliare il nome con il suo `retainedName` o `failedName`. Il digest approvato del piano comprende entrambe le voci. |
| `nodes.*.startupPaths`, `a2Profiles`, `startupSha256` | Percorsi assoluti delle radici degli avvii di sito e dei profili A2 applicabili, più digest di sorgenti e riferimenti risolti. Acquisire evidenza indipendente per un nodo senza A2. Il lettore integra le radici con unità installate e caricate, drop-in, generatori, cron/at, SysV e configurazione del daemon. |
| `nodes.*.bundlePaths`, `bundleSha256` | Percorsi assoluti del bundle APISIX installato e digest dei byte osservati. Obbligatori sui nodi APISIX. |
| `publication` | Binding aggiuntivi obbligatori per aprire la finestra D-131, descritti sotto. |
| `nodes.*.apisix` | Oggetto indicizzato per ogni container APISIX dichiarato. Per ciascuno, `mode`, `configPath`, `routingSha256`, `localRoutes`, `externalTargets` e i campi della modalità sotto. |

Il lettore copre un Engine Docker rootful e un manager systemd per nodo.
Root riconcilia il perimetro con gli owner degli avvii del sito prima di
approvare il digest. Il lettore segue argv systemd, file d’ambiente,
wrapper shell statici, riferimenti Compose supportati, moduli A2 e bind
di configurazione di avvio. Includere le radici degli owner aggiuntivi
applicabili, compresi gli avvii utente. Riferimenti mancanti, cicli,
comandi dinamici e formati privi di risolutore producono `HELD`. Un
orchestratore o runtime aggiuntivo richiede un lettore qualificato.
La presenza contemporanea di più Engine, Swarm, kubelet o conmon blocca
la prova.

Il lettore verifica ogni predecessore a entrambe le letture Docker.
Richiede CID e nome esatti, stato `exited` o `created`, `Running=false`,
`Restarting=false`, PID zero, mappa delle reti vuota e policy di
riavvio `no`. Il container resta nell’inventario Docker e nella scansione
degli avvii. Il lettore verifica ruolo, immagine e comando con i pin
di `containers` e vincola la configurazione al digest Docker del frame.
Un predecessore che non soddisfa la prova di custodia o un MCP
fermo privo della dichiarazione produce `HELD`.

Per APISIX usare il percorso effettivo `/usr/local/apisix/conf/config.yaml`
montato RO e PyYAML sui nodi. La modalità `standalone` usa il provider YAML
con `routesPath` pari a `/usr/local/apisix/conf/apisix.yaml`, montato RO e
chiuso da `#END`. Per un container in esecuzione il lettore confronta
l’inode del mount col filesystem effettivo e richiede che il file risalga
a prima dell’avvio. La modalità `admin` legge APISIX traditional con etcd:
`adminPort` è la porta privata nativa e `adminKeyFile` il file root da cui
leggere la chiave. Il lettore effettua GET Admin HTTP sul loopback del
namespace APISIX. Se questa interfaccia di lettura non è disponibile, il gate
resta `HELD`. Si leggono rotte HTTP e stream, servizi, upstream, plugin config, regole
globali, consumer e gruppi. Il lettore risolve anche gli upstream dichiarati
da `traffic-split`. Un inoltro dinamico o un plugin che esegue codice senza
un risolutore qualificato blocca il gate. Gli errori YAML producono un
codice fisso senza estratti.

`localRoutes` elenca le sole rotte approvate che terminano in APISIX, con
chiavi `routes/<id>` o `stream_routes/<id>`.
`externalTargets` associa i soli host esterni approvati a `addresses` e
`ports`, appurandone la proprietà e il ruolo. Il lettore verifica i nomi dal
resolver del container APISIX tramite il `getent` dell’immagine e confronta
gli upstream Docker con gli endpoint sulla stessa rete. Un alias ambiguo,
un endpoint esterno che ricade su un peer locale o una destinazione che
esce dalla topologia approvata richiedono riconciliazione.

Per calcolare i pin osservati, salvare la sola voce del nodo in un file
privato e usare `authority_absence --review-node "$D104_NODE_SPEC"` come
modulo Python su quel nodo. In review si possono inizializzare i pin
`startupSha256`, `bundleSha256` e `routingSha256` con 64 zeri. Verificare
gli input e il materiale nativo prima di riportare i digest osservati nel
piano. Un responso `REVIEW_ONLY` non è una ricevuta D-131.

L’approvazione usa il formato `ouf.deploy.analysis-mandate.window-approval.v1`,
il digest del piano calcolato con `approval.plan_pin`, l’operazione
`d104-activation` e i limiti Unix UTC `opensAt` e `closesAt`. Ogni cambio
dei binding approvati richiede una nuova approvazione. Nessuna scelta di
modalità avviene in base al contenuto di un file.

## Precheck e apertura

Serializzare tutte le mutazioni sul perimetro, comprese quelle remote,
durante la finestra. Collegare l’owner di sito allo stesso lock per piano,
apply, riavvii, modifiche del bundle/profilo e apertura. Conservare il
descrittore nella shell radice per tutta la sequenza. Il checker verifica
che il processo abbia ereditato il lock esclusivo del piano.

```bash
umask 077
exec 9<>"$D104_LOCK_FILE"
flock -xn 9
export D104_WINDOW_LOCK_FD=9
d104_scope=(--plan "$D104_ACTIVATION_PLAN" --approval "$D104_ACTIVATION_APPROVAL" --profile "$D104_ACTIVATION_PROFILE")
```

In una shell che interrompe la sequenza su errore, scegliere una sola modalità.

- **D-116 con autorità installata.** Passare un `--authority-config <file>`
  per ogni replica. Le copie devono avere i byte del JSON effettivamente
  montato. Il lettore confronta l’inventario e le copie con i mount RO
  reali, richiedendo `dispatchEnabled=false` come booleano per ciascuna.
- **D-131 con autorità assente.** Eseguire come root il comando sotto
  con il fence MCP→Gateway chiuso. Usare un nuovo file di ricevuta in
  custodia privata e richiedere codice 0. Passare quel file con
  `--authority-absence-evidence`. Un’autorità ferma, un servizio
  riavviabile o un nodo illeggibile producono `HELD`.

```bash
python3 -m tools.analysis_mandate_deploy.authority_absence "${d104_scope[@]}" >"$D104_ABSENCE_RECEIPT"
```

Passare un `--mcp-inspect <file>` per ogni replica MCP operativa in
entrambi i casi. Prima dell’opt-in `activation_check` richiede
`D104_ACTIVATION_PRECHECK_OK`, una sola `OUF_ANALYSIS_RUN_ENABLED=false`
e tutte le nove ENV batch assenti sulle repliche operative.
La ricevuta D-131 dura 120 secondi dall’inizio della lettura e vincola boot,
generazioni Docker, avvii, profilo, routing, bundle e piano.

## Pubblicazione e chiusura D-131

Preparare un piano per il frame attivo con l’oggetto `publication`. I
digest sono SHA-256 esadecimali e i percorsi sono assoluti.

| Campo | Valore |
| --- | --- |
| `runner`, `runnerSha256` | Eseguibile privato dell’owner del sito e digest dei suoi byte. Collega i comandi governati di PKI, ACL Authorization, apply/rilettura dell’opt-in e D-129. |
| `effectiveProfile` | File privato effettivo del sito, riletto prima della pubblicazione e dopo la chiusura. Conservare una copia immutabile del profilo attivo per `--profile`, con i byte approvati in `profileSha256`. |
| `closedProfileSha256`, `closedNodes` | Pin del profilo con gli stessi riferimenti e `batchOptIn=false`, e inventario approvato del frame chiuso. Conservare identità dei nodi, trasporti, nomi e ruoli dei servizi e i predecessori già dichiarati con i relativi pin. Aggiungere i nuovi predecessori sia a `containers` sia a `retainedPredecessors` del nodo in `closedNodes`. Usare i pin attesi dopo il ripristino per startup, routing e bundle. |
| `bindingsSha256` | Digest canonico `authority_inventory.digest(values)` dei binding compilati da `profile.resolve` con l’ambiente privato atteso. |
| `fragment`, `bootRuleset` | Frammento Gateway e ruleset di boot che lo include esplicitamente sul coordinatore ricevente MCP→Gateway. Il frammento iniziale e il kernel devono contenere il diniego. |
| `writer` | Servizio libpq privato `service`, `systemIdentifier` e `databaseOid` approvati, ultimi due come stringhe decimali. |
| `d080Receipt`, `d080ReceiptSha256` | Ricevuta privata del ritorno D-080 riuscito per la consegna in apertura e pin dei suoi byte. L’owner riconcilia la prova con le immagini e i binding del frame corrente. |
| `journal` | Nuovo percorso in directory privata. Conservare journal e piano per il recupero a finestra scaduta. |

Nel precheck dopo 11e dichiarare il predecessore MCP privo del flag.
Dopo 15 includere nel frame attivo anche i predecessori dei rilasci di
opt-in, con le loro configurazioni di custodia. Prima dell’approvazione
del piano attivo ricavare i nuovi CID da trattenere dopo 19b dalle repliche
vive di MCP e Onboarding. Abbinarli in `closedNodes` ai nomi di custodia
dei piani inversi. Il gate verifica le nove ENV batch attive sulle sole
repliche operative MCP in apertura e la loro assenza sulle repliche
operative dopo gli inversi.

L’eseguibile riceve fase e percorso del piano come argomenti, e JSON con
`phase`, `planSha256` e `frameSha256` su stdin. Eredita il descrittore
del lock. Restituisce un unico JSON che riecheggia quei tre campi e riporta
le osservazioni della fase. Ogni difetto di apply o rilettura esce con
codice diverso da zero.

- `verify-open` rilegge l’effettivo profilo attivo e restituisce
  `activeProfileSha256`, `batchOptIn=true` e `d080ReceiptSha256`.
  Attesta immagine governata (`listenerImageGoverned`), le due identità
  mTLS (`mcpToGatewayMtls`, `gatewayToAuthorizationMtls`), regole
  Authorization vive e di boot (`authorizationBootAndLiveAcl`),
  dinieghi di rete (`networkDenials`) e ritorno (`d080Return`), tutti
  con booleani veri. Esercitare il TLS MCP→Gateway dalla sonda isolata
  sul ricevente con il recinto batch ancora chiuso. Conservare l’evidenza
  originale privata. Il controller verifica direttamente il fence Gateway
  e l’identità del writer, la definizione SQL e il diniego sul batch escluso.
- `schools` e `second-csv` eseguono ciascuna il relativo giro autorizzato
  D-129 tramite gli owner applicativi. Restituiscono `csvSha256` e
  `analysisId` come digest, `mandates=1`, `auditVerified=true` e
  `csvToGraph=true`. Riutilizzare i riferimenti approvati del piano di
  prova. Il controller richiede CSV e analisi distinti tra i due giri.
- `close` ripristina il fence Authorization vivo e di boot, applica
  con gli owner esistenti il profilo spento, rimuove le ENV batch MCP e
  disabilita gli avvii persistenti. Drena o riconcilia il lavoro in volo.
  La fase è ripetibile in recupero e risponde con i soli tre campi comuni.
- `verify-closed` rilegge il frame risultante e riporta `batchOptIn=false`,
  `offProfileSha256` e i booleani veri
  `authorizationBootAndLiveFence`, `authorizationOptInDisabled`,
  `persistentMcpDisabled`, `drained`, `batchClaimsDenied`,
  `legacyClaimsDenied`, `noInteractiveFallback`. Il controller rilegge
  anche il profilo spento, l’assenza di autorità, le ENV MCP e il recinto
  Gateway. Il ripristino SQL e la sua lettura precedono i tentativi di claim.

Dopo gli apply, con Gateway→Authorization qualificato e MCP→Gateway ancora
recintato, raccogliere le catture MCP attive e una ricevuta D-131 per quel
piano. Nella stessa shell radice, con `d104_scope` che indica piano e
profilo attivi e con il lock ancora acquisito, eseguire:

```bash
python3 -m tools.analysis_mandate_deploy.activation_check "${d104_scope[@]}" \
  "${d104_mcp[@]}" --authority-absence-evidence "$D104_ABSENCE_RECEIPT" --before-open
python3 -m tools.analysis_mandate_deploy.activation_check "${d104_scope[@]}" --next-csv
python3 -m tools.analysis_mandate_deploy.activation_check "${d104_scope[@]}" --next-csv
```

Usare una sequenza che si ferma al primo errore. `--before-open` confronta
le nove ENV batch attese su ogni replica con il frame reale, richiede
`OUF_ANALYSIS_RUN_ENABLED=false`, ripete l’inventario sotto lock e lega
ricevuta di assenza, gate, digest del frame e byte nftables. Il caricatore
consuma la verifica nel journal e rilegge boot e kernel prima di emettere
`D104_FINAL_LIVE_CHECK_OK`. Il primo `--next-csv` riuscito restituisce
`D129_FIRST_CSV_VERIFIED`. Il secondo CSV verificato e la chiusura riletta
producono `D104_WINDOW_CLOSED` con codice `0`. Se `--next-csv` chiude la
finestra perché manca un binding, restituisce `D104_WINDOW_CLOSED_INCOMPLETE`
con codice `2` e registra la ricevuta `CLOSED` con motivo `BINDINGS_MISSING`.
Un gate fallito avvia la stessa chiusura e restituisce `HELD`. Il journal
conserva la ricevuta con digest ed esito `CLOSED` o `CLOSURE_HELD`.

In caso di interruzione o `CLOSURE_HELD`, acquisire lo stesso lock ed
eseguire `activation_check "${d104_scope[@]}" --close`. La chiusura resta
eseguibile dopo la scadenza dell’approvazione sul journal di quel piano.
`--close` restituisce `D104_WINDOW_CLOSED` con codice `0` dopo la chiusura
verificata. Per attestare il completamento dei due CSV, verificare la
ricevuta `CLOSED` con motivo `TWO_CSV_COMPLETE`.
