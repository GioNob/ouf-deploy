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
| `nodes.*.startupPaths`, `a2Profiles`, `startupSha256` | Percorsi assoluti per gli avvii di sito e i profili A2 applicabili, più digest del materiale complessivo. Includere gli script eseguiti indirettamente, file `EnvironmentFile`, configurazioni Compose, timer esterni al set standard e i file applicabili di ogni owner A2. Acquisire evidenza indipendente per un nodo senza A2. Il lettore integra i percorsi con unità installate/caricate, drop-in, generatori e directory di avvio standard, cron/at, SysV e configurazione del daemon. |
| `nodes.*.bundlePaths`, `bundleSha256` | Percorsi assoluti di bundle e plugin APISIX installati e digest dei byte osservati. Obbligatori sui nodi APISIX. Includere gli input di plugin che possono cambiare la destinazione effettiva di una rotta. |
| `nodes.*.apisix` | Oggetto indicizzato per ogni container APISIX dichiarato. Per ciascuno, `mode`, `configPath`, `routingSha256`, `localRoutes`, `externalTargets` e i campi della modalità sotto. |

Il lettore copre un Engine Docker rootful e un manager systemd per nodo.
Root riconcilia il perimetro con gli owner degli avvii del sito prima di
approvare il digest. Per avvii indiretti o utente, controlla il contenuto dei
file e include i relativi percorsi. Un orchestratore o un runtime non coperto
richiede un lettore qualificato per quel perimetro. La presenza contemporanea
di più Engine, Swarm, kubelet o conmon blocca la prova.

Per APISIX usare il percorso effettivo `/usr/local/apisix/conf/config.yaml`
montato RO e PyYAML sui nodi. La modalità `standalone` usa il provider YAML
con `routesPath` pari a `/usr/local/apisix/conf/apisix.yaml`, montato RO e
chiuso da `#END`. Per un container in esecuzione il lettore confronta
l’inode del mount col filesystem effettivo e richiede che il file risalga
a prima dell’avvio. La modalità `admin` legge APISIX traditional con etcd:
`adminPort` è la porta privata nativa e `adminKeyFile` il file root da cui
leggere la chiave. Il lettore effettua GET Admin HTTP sul loopback del
namespace APISIX. Se questa interfaccia di lettura non è disponibile, il gate
resta `HELD`. Si leggono rotte HTTP e stream, servizi, upstream e plugin
config/global rules. Una lista incompleta, un riferimento mancante o
un upstream dinamico o irrisolto blocca il gate.

`localRoutes` elenca le sole rotte approvate che terminano in APISIX, con
chiavi `routes/<id>` o `stream_routes/<id>`. Verificare anche la semantica dei
plugin e degli eventuali inoltri indiretti durante la review del bundle.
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

Passare un `--mcp-inspect <file>` per replica in entrambi i casi. Prima
dell’opt-in `activation_check` richiede `D104_ACTIVATION_PRECHECK_OK`, una
sola `OUF_ANALYSIS_RUN_ENABLED=false` e tutte le nove ENV batch assenti.
La ricevuta D-131 dura 120 secondi dall’inizio della lettura e vincola boot,
generazioni Docker, avvii, profilo, routing, bundle e piano.

Dopo gli apply autorizzati, con Gateway→Authorization verificato e il
fence MCP→Gateway ancora chiuso, raccogliere nuove catture. In D-131
emettere una nuova ricevuta e usare immediatamente `activation_check
--before-open`, con gli stessi argomenti di piano, profilo e modalità e
le catture nuove. L’apertura del sito richiede il codice 0 e
`D104_FINAL_LIVE_CHECK_OK` sulla rilettura appena eseguita sotto lo stesso
lock. Aprire MCP→Gateway come operazione successiva, verificando il
recinto persistente e quello vivo. A ogni drift, lettura fallita o
scadenza, mantenere o ripristinare il diniego e riqualificare prima
di una nuova apertura. Conservare il lock anche durante la pubblicazione
e la verifica del frammento di apertura.
