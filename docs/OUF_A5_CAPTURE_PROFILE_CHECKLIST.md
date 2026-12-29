# Checklist del profilo di cattura A5

> **Superata per la copia fisica del sito nuovo.** Questa lista serve per i profili di cattura precedenti. Con la consegna attuale si indica il destinatario con `backupRecipient`. Seguire [copia e controllo fuori macchina](INSTALLARE_OUF.md#copia).

Claude compila il profilo nel checkout di consegna custodito da root, usando le letture del VPS. L'operatore fornisce le decisioni di custodia, spazio ed esclusione prima dell'esecuzione. Le variabili dei comandi indicano riferimenti privati da risolvere nella sessione autorizzata. Conservare profilo, distinta e output di dettaglio in custodia. Consultare solo metadati o campi proiettati dei file privati. [Schema](../contracts/capture-profile-v1.schema.json) · [Registro D-065](CONFIGURATION_REGISTER.md) · [Procedura di cattura](OUF_CAPTURE_AND_REBUILD.md)

## Certificati pubblici di una generazione A5

Se è presente Caddy, la proposta v2 riconosce insieme i due montaggi della
generazione e aggiunge la famiglia `caddy-acme` alle regole dei dati.
Controllare che la radice `/srv/<generazione>/servizi/caddy-data` sia inclusa
e che nessuna esclusione copra i suoi file. Il salvataggio contiene anche
le chiavi dei certificati e dell'utenza ACME. Verificare il destinatario della
copia cifrata e custodire separatamente l'identità di decifratura.
Le altre chiavi private restano escluse. Per la catena fornita dall'ente
resta necessaria la custodia dell'ente.
[Vedi come ripristinare prima di avviare Caddy](OUF_A5_TLS_PUBBLICO.md#ripristino).

## Consegna, spazio e strumenti

| Campo | Fonte e comando in sola lettura | Chi lo fornisce |
|---|---|---|
| `schema` | Costante del contratto, `jq -r '.properties.schema.const' contracts/capture-profile-v1.schema.json`. | Claude, dal contratto. |
| `recipients[]` | Elenco delle chiavi pubbliche age o SSH approvate, consegnato dal custode. Leggere la copia pubblica con `cat -- "$PUBLIC_RECIPIENTS_FILE"`. L'identità privata rimane con l'operatore fuori dal VPS. | Operatore, elenco e abbinamento con la custodia. |
| `outputDir` | Directory assoluta dedicata alla cattura. Verificare `realpath -e -- "$OUTPUT_DIR"`, `namei -l -- "$OUTPUT_DIR"`, `stat -c '%a %u %F' -- "$OUTPUT_DIR"` e `find "$OUTPUT_DIR" -mindepth 1 -maxdepth 1 -print -quit`. Alla prima cattura deve essere vuota, 0700, custodita da root e disgiunta dal profilo e dagli alberi inclusi o esclusi. | Operatore, scelta della destinazione. Claude, verifica. |
| `maxFileMiB` | Limite per singolo file regolare. Misurare i candidati con `stat -c '%s' -- "$SOURCE_FILE"` e riesaminare le esclusioni `MAX_FILE` del piano, perché i file sopra soglia vengono omessi. | Operatore, soglia approvata con le misure di Claude. |
| `maxTotalGiB` | Limite complessivo. Confrontare `df -B1 -- "$OUTPUT_DIR"` con `bash ops/vps/capture.sh --measure` sul profilo di bozza già valido. Considerare la stima delle famiglie, la riserva e lo spazio necessario a cifrati e manifest. | Operatore, limite approvato con le misure di Claude. |
| `minFreeMiB` | Riserva minima da lasciare libera sul filesystem di destinazione. Leggere `df -B1 -- "$OUTPUT_DIR"`; l'operatore definisce la riserva richiesta dal VPS. | Operatore. |
| `docker.path` | Client Docker installato, `realpath -e -- "$(type -P docker)"`. | Claude. |
| `docker.sha256` | Digest del client risolto, `sha256sum -- "$DOCKER"`. | Claude. |
| `dockerSocket` | Socket Unix locale del daemon. Leggere `systemctl show docker.socket -p Listen` e, per un socket personalizzato indicato dal profilo del daemon, confrontare con `ss -xlH`. Verificare `realpath -e -- "$DOCKER_SOCKET"` e `stat -c '%F %a %u %g' -- "$DOCKER_SOCKET"`. | Claude, dal binding in uso. |
| `age.path` | Eseguibile age installato, `realpath -e -- "$(type -P age)"`. | Claude. |
| `age.sha256` | Digest dell'eseguibile risolto, `sha256sum -- "$AGE"`. | Claude. |
| `nice.path` | Eseguibile nice installato, `realpath -e -- "$(type -P nice)"`. | Claude. |
| `nice.sha256` | Digest dell'eseguibile risolto, `sha256sum -- "$NICE"`. | Claude. |

Verificare con `namei -l` anche gli eseguibili, il socket e il file del profilo `OUF_CAPTURE_PROFILE`. Il profilo è 0600. Prima di `--measure` la consegna deve avere `C` fissato al commit approvato, gli eseguibili verificati e `OUF_PYTHON` impostato al percorso assoluto di Python 3.13. Questi sono input del launcher. [Launcher](../ops/vps/capture.sh)

## Letture di riferimento

Eseguire da Bash nel checkout di consegna. Per scegliere gli ID impostare `BINDING` al nome della sezione del profilo, ad esempio `databases`, e confrontare il selettore con l'istanza osservata. Usare il client e il socket risolti sopra.

```bash
REG=tools/privileged_executor/host-register.json
jq --arg binding "$BINDING" '
  .entries[] | select((.selector.bindings // []) | index($binding)) |
  {id, kind, owner, selector}
' "$REG"

D() { "$DOCKER" --host "unix://$DOCKER_SOCKET" "$@"; }
D ps --no-trunc --format '{{.ID}} {{.Names}} {{.Image}}'
D container inspect --format '{{.Id}} {{.Name}} {{.Image}} {{json .Mounts}}' "$CID"
D container inspect --format '{{range $name,$endpoint := .NetworkSettings.Networks}}{{println $name $endpoint.IPAddress $endpoint.Aliases}}{{end}}' "$CID"
D network ls --no-trunc --format '{{.ID}}'
D network inspect --format '{{.Name}} {{.Driver}} {{json .IPAM.Config}}' "$NETWORK"
D image inspect --format '{{.Id}} {{.Size}} {{json .RepoDigests}}' "$IMAGE"
D volume ls --format '{{.Name}}'
D volume inspect --format '{{.Name}} {{.Driver}} {{.Scope}} {{.Mountpoint}}' "$VOLUME"
```

Le letture di `ps` riguardano i container in esecuzione, come il piano. I campi `container` prendono il nome senza slash iniziale. Il piano osserva il CID completo e lo usa per le operazioni nel container. Per `PG_CID`, `PG_USER` e `PG_DATABASE` usare i riferimenti approvati nelle righe PostgreSQL qui sotto. Se il membro etcd usa `ETCDCTL_USER`, predisporre l'autenticazione nel container con `ETCDCTL_PASSWORD` o con la forma combinata supportata da etcdctl. Con il solo nome utente la cattura si ferma prima di avviare etcdctl.

```bash
PG() {
  D exec -e 'PGOPTIONS=-c default_transaction_read_only=on' "$PG_CID" \
    psql -XAtw -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$1" -c "$2" </dev/null
}
PG "$PG_DATABASE" 'SELECT session_user, current_database()'
PG "$PG_DATABASE" 'SELECT datname, datallowconn, pg_database_size(oid)
                   FROM pg_catalog.pg_database ORDER BY datname'
PG "$DB" 'SELECT schemaname, tablename FROM pg_catalog.pg_tables ORDER BY 1, 2'
PG "$DB" "SELECT conrelid::regclass, confrelid::regclass
          FROM pg_catalog.pg_constraint WHERE contype = 'f' ORDER BY 1, 2"

D exec "$ETCD_CID" sh -ec '
  case "${ETCDCTL_USER-}" in
    ""|*:*) ;;
    *) test -n "${ETCDCTL_PASSWORD-}" || exit 2 ;;
  esac
  command -v etcdctl
  command -v flock
  etcdctl endpoint status -w json
  stat -f -c %T /dev/shm
  df -k /dev/shm
' </dev/null
```

## Cluster, inventari e selezione delle tabelle

| Campo | Fonte e comando in sola lettura | Chi lo fornisce |
|---|---|---|
| `postgres.id` | Binding `postgres` del registro, `capture.postgres`, associato al cluster della distinta. | Claude. |
| `postgres.container` | Nome del container PostgreSQL della consegna. Riconciliare la ricevuta con `D ps` e `D container inspect --format '{{.Id}} {{.Name}}' "$PG_CID"`. | Claude. |
| `postgres.user` | Ruolo di backup approvato, abilitato alla lettura del cluster e degli oggetti globali. Verificare l'identità di sessione con la prima query `PG`, usando l'autenticazione già disponibile nel container. | Operatore, ruolo e accesso. Claude, verifica. |
| `postgres.database` | Database di connessione iniziale del binding di backup, presente in `postgres.databases`. Verificare con `current_database()` nella prima query `PG`. | Operatore, binding di backup. Claude, verifica. |
| `postgres.databases[].name` | Tutti i nomi restituiti dalla query a `pg_catalog.pg_database`, inclusi i database predefiniti e quello IAM. | Claude. |
| `postgres.databases[].id` | Binding `databases` del registro. Riconciliare l'elenco della query con la distinta e il binding DB del profilo IAM. Assegnare `capture.iam` al database IAM e `capture.postgres` ai database del cluster secondo la distinta. | Claude. L'operatore indica il profilo IAM autorevole se la relazione è incerta. |
| `postgres.omitTableData[].id` | Costante `capture.logical-exclusions`, leggibile con `jq -r '.properties.postgres.properties.omitTableData.items.properties.id.const' contracts/capture-profile-v1.schema.json`. | Claude. |
| `postgres.omitTableData[].database` | Database applicativo elencato in `postgres.databases`. Verificare con la query a `pg_catalog.pg_database`. | Operatore con l'owner applicativo, selezione D-064. Claude, verifica. |
| `postgres.omitTableData[].schema` | Nome dello schema dalla query a `pg_catalog.pg_tables` nel database selezionato. Confrontare con le migrazioni installate. | Operatore con l'owner applicativo, selezione. Claude, verifica. |
| `postgres.omitTableData[].table` | Nome della tabella dalla stessa query. Consultare anche i vincoli esterni con la query a `pg_catalog.pg_constraint`. La regola omette tutte le righe della tabella e conserva lo schema. | Operatore con l'owner applicativo, approvazione dell'omissione. Claude, verifica. |
| `etcd.id` | Binding `etcd` del registro, `capture.etcd`, associato al membro della distinta. | Claude. |
| `etcd.container` | Nome del membro in esecuzione, verificato con `D ps`, inspect proiettato e la lettura `etcdctl endpoint status` sopra. La lettura deve usare l'unico endpoint locale già configurato nel container. Il controllo di `/dev/shm` verifica il tmpfs e lo spazio per la futura cattura. | Claude, binding osservato. Operatore, autenticazione già predisposta. |
| `inventory.id` | Binding `inventory` del registro, `capture.docker`. Confrontare le letture Docker di container, mount, volumi e reti con la distinta della consegna. | Claude. |
| `images.id` | Binding `images` del registro, `capture.images`. Leggere ID, dimensione e `RepoDigests` delle immagini dei container in esecuzione con l'inspect proiettato. Il piano seleziona per l'archivio le immagini senza digest di repository. | Claude. |

## File, unità, volumi e custodia

Per unità, drop-in e collegamenti di abilitazione usare le directory lette dal piano. Per una unità nota verificare i metadati con `systemctl show --no-pager -p FragmentPath -p DropInPaths "$UNIT"` e confrontarli con l'inventario sul disco. Consultare i profili installati e le ricevute con lettori che proiettano i riferimenti necessari.

```bash
for directory in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system \
                 /usr/lib/systemd/system; do
  if test -d "$directory"; then
    find "$directory" -maxdepth 2 \( -name 'ouf-*' -o -name 'docker.service.d' \) -print
  fi
done
jq -r '.entries[] | select(.kind and .secrets) | [.id, .owner] | @tsv' "$REG"
```

| Campo | Fonte e comando in sola lettura | Chi lo fornisce |
|---|---|---|
| `paths[].id` | Binding `paths` e `installRoots` del registro. Associare i percorsi osservati alle voci per configurazione Docker/apt, proxy/TLS, bind, sudoers, lettori, profili, guard e R3. | Claude, dal registro e dalla distinta. |
| `paths[].path` | Percorso assoluto di ciascuna radice inclusa. Usare la proiezione `.Mounts`, `find /etc/sudoers.d -mindepth 1 -maxdepth 1 -print`, `namei -l -- "$SOURCE_PATH"` e `stat -- "$SOURCE_PATH"`. Verificare dalla consegna anche puntatore attivo, dispatcher, closure, journal e ricevute. | Claude, da mount, file presenti, profili e ricevute in custodia. |
| `excludePaths[].id` | Binding `excludePaths` del registro. Riconciliare ciascun percorso con D-064, la rigenerazione o la copia logica PostgreSQL/etcd. Includere il binding obbligatorio `capture.r3-keys`. | Operatore e owner, decisione di perimetro. Claude, associazione del binding. |
| `excludePaths[].path` | Radici individuate nei profili privati, nei bind e nella distinta D-064. Verificare gli antenati con `namei -l -- "$EXCLUDED_PATH"` e i metadati con `stat -- "$EXCLUDED_PATH"` se presente. Includere i bind dei data-dir logici, storage/staging e le radici di chiavi private R3, registrazione del runner, token e copie di lavoro secondo il perimetro. Le esclusioni prevalgono sulle inclusioni discendenti. | Claude, percorsi dalla distinta e dalle letture. Operatore, conferma delle esclusioni sensibili. |
| `units[].id` | Binding `units` e `unitPatterns` del registro. Riconciliare unità e drop-in osservati con le voci specifiche, compresi guard, riavvio e autostart. | Claude. |
| `units[].pattern` | Nomi o glob del profilo applicabili a una sola voce per unità. Confrontare `find` e `systemctl show` sopra, compresa `docker.service.d` per il guard. | Claude. |
| `volumes[].id` | Binding `volumes` del registro. Confrontare inspect del volume, mount del container e distinta. Usare le voci PostgreSQL/etcd per le copie logiche, storage per le esclusioni, proxy per i file Caddy/TLS e la voce dei volumi ricreabili quando serve la sola definizione. | Claude, dal binding osservato. Operatore, conferma per esclusioni e volumi ricreabili. |
| `volumes[].name` | Tutti i nomi da `D volume ls --format '{{.Name}}'`, confermati con `D volume inspect` proiettato. | Claude. |
| `absent[].id` | Voce opzionale del registro priva di istanze, verificata contro i selettori e la distinta. Usare `find`, `D ps`, `D volume ls` o le query PG secondo il tipo di voce. | Claude, con evidenza di assenza. Operatore, conferma se la distinta è ambigua. |
| `absent[].reason` | `NOT_INSTALLED` se la consegna e le letture di file o unità attestano che il componente è assente. `NO_INSTANCES` se il componente esiste e l'inventario appropriato è vuoto per il suo selettore. Il piano registra già `NO_INSTANCES` per le immagini locali quando applicabile. | Claude, dalle stesse letture e dalle ricevute. |
| `secretOwners[].id` | Un ID per ogni voce del registro con `kind` e `secrets: true`, inclusi gli ID delle famiglie dichiarate assenti. Usare la query `jq` sopra. | Claude. |
| `secretOwners[].custodian` | Custode effettivo indicato dalla distinta di custodia. La colonna `owner` della query identifica il referente del registro da cui ottenere conferma. | Operatore. |
| `secretOwners[].rotation` | Regola di rotazione o riemissione dalla procedura approvata dal custode. Cercare il riferimento nella consegna con `git grep -l -F -e "$REGISTER_ID" -- docs tools/privileged_executor/host-register.json` e riconciliarlo con la distinta di custodia. | Operatore. |
| `secretOwners[].consumers[]` | Elenco dei consumatori attestato dal custode. Verificare i collegamenti con `D container inspect --format '{{.Name}} {{json .Mounts}}' "$CID"`, i profili proiettati e i metadati systemd sopra. | Operatore, elenco approvato. Claude, verifica dei riferimenti. |

Sul profilo compilato eseguire `--measure` e `plan` con il launcher fissato. Riconciliare le voci non classificate, le esclusioni e le soglie prima di usare il digest emesso dal piano. L'operatore concorda la finestra e le approvazioni della cattura prima dell'`apply`. I tre comandi ricevono gli input già predisposti e terminano con un esito. [Runbook Hyper-V](OUF_A5_REBUILD_HYPERV.md) · [Misura e custodia](OUF_CAPTURE_AND_REBUILD.md#misura-acquisizione-e-custodia-d-066d-070)
