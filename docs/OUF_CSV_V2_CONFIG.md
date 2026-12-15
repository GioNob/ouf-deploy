# CSV v2 dinamico · Configurazione permanente

Sprint 05, task 120-f, fotografia dei sorgenti locali del 15 dicembre 2026. **Solo offline.** La versione installata, i diritti THS, la PKI e i volumi del sito non sono stati rilevati. La fotografia dei nomi del sito precede la 46. L'elenco sotto distingue gli input di Deploy dalle operazioni dei moduli.

## Due ingressi

- [CSV dinamico](../profiles/row-model/csv-v2.json) e [esempio completo](../profiles/row-model/csv-v2.example.json). Una configurazione per installazione copre anche il prossimo file sconosciuto. Il pin del contratto è in `tools/row_model_profiles/csv_v2.py`.
- [Profilo storico](../profiles/row-model/profile.json) e [procedura API](OUF_ROW_MODEL_PROFILES.md). Restano selezione, `source_id`, checksum e classificazioni del percorso API. La scelta del ramo precede la validazione. Un errore CSV non abilita l'altro percorso.

Nessun identificativo di fonte, profilo, lotto o file dati, elenco di unità precaricato, hash di catalogo preventivo o checksum di pubblicazione nel ramo CSV. La proiezione, il pin e la revisione nascono in Onboarding. `selection.csv_selection(None, None)` rende vuota la selezione iniziale. Per verificare successivamente il documento congelato si controllano la stessa unità, la stessa fonte e l’impronta dei byte del pin, `H(source)` e `H({schemaVersion,projection})`. Si conservano separatamente l'impronta nativa in `unitProfileRef` e quella del modello in `source`, senza confrontarle fra loro. Riferimenti in wt-125o `RowCsv.java:16-58` e wt-105 `internal/analysis/csv_binding.go:64-105,190-194`. Una classificazione assente non giustifica una chiamata codelist.

## Requisiti di installazione

- Sincronizzare gli orologi di IAM, proxy, Gateway, MCP, Onboarding/Authorization, Semantic, Ingestion e UDP. Verificare lo scarto prima dell'avvio e durante l'esercizio. In M8 v3 il controllo locale Gateway usa `localClock.mode=linux-adjtimex` e `maxErrorMs` entro `clockSkewMs`.
- Nelle risposte IAM di verifica dei diritti, Onboarding deve ricevere **una sola intestazione `Date` attuale** in formato HTTP RFC 1123. La fornisce IAM direttamente oppure il proxy. Evitare la duplicazione quando l'origine la emette già. Se presente, `Age` deve essere zero. Una data assente, duplicata o fuori tolleranza invalida la prova (`KeycloakMandateIam.java:220-231`).
- Per **M8 v3**, avviare le dipendenze IAM e Authorization, predisporre TLS e avviare MCP con il listener di stato raggiungibile da M8. MCP può partire insieme a M8. Non subordinare l'avvio di MCP alla readiness di M8. Attendere la readiness di M8 dopo un ciclo riuscito verso Authorization e `mcpState`, con i controlli dell'orologio. Prevedere nella finestra di attesa l'avvio dei servizi e i successivi tentativi ogni `readinessSeconds`. Un tentativo fallito azzera la readiness (`analysis_batch_service.py:347-353,389-413`). La v3 richiede il mandato LOCAL, senza `rights-uri` e `rights-ssl-bundle` (`AnalysisMandateSettings.java:23-29`). Il compilatore di wt-104 continua a fornire il profilo v2 EXTERNAL.
- L'ente è un testo opaco non vuoto senza spazi, lungo al massimo 256 unità UTF-16. Confrontarlo esattamente in IAM, identità, rotte e proprietà, anche quando ha forma UUID (`PeriodicPreflight.java:43-44`, `release_family_row_model.py:205`).
- Attivare insieme i flag Gateway `OUF_GATEWAY_INCLUDE_ROW_MODEL`, `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` e `OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE`. La firma CSV di avvio richiede i primi due. Allineare issuer, audience e workload fra Gateway, M8 e moduli. I campi `*KeyEnv` contengono esclusivamente nomi di variabili. Predisporli nella base e conservarli al ritorno. La custodia e la verifica delle chiavi competono ai rispettivi titolari.
- Con entrambi i flag row-model attivi Onboarding esige `ouf.onboarding.row-control.csv-gateway-cert-sha256` (`OUF_ONB_ROW_CONTROL_CSV_GATEWAY_CERT_SHA256`). Usare la foglia del Gateway sul data plane, **64 cifre esadecimali minuscole senza prefisso**, distinta dalla foglia M8 in `ouf.authorization.analysis-mandate.gateway-cert-sha256`. Restano i pin propri del canale Onboarding e delle revoche. Per UDP con `OWNER` impostare `ouf.udp.execution.gateway-certificate-sha256` con prefisso `sha256:`. I tre pin periodici restano nel percorso API.

## Riproduzione e fasi

Dalla radice del repository, con Python 3.11 o successivo, senza lettura dell'ambiente dei moduli.

```sh
python -B -m tools.row_model_profiles csv-example profiles/row-model/csv-v2.example.json
```

L'esempio include i sei insiemi `before` e `properties`, le directory, gli identificatori di prova, gli scope e tre viste delle rotte. Gli host fra parentesi angolari sono ammessi solo nella prova. Il comando espone esclusivamente l'esito e i nomi da confermare. Esempio di composizione in memoria per tutte le fasi, senza stampare i delta.

```python
from tools.row_model_profiles import csv_v2, load
from tools.row_model_profiles.profile import csv_delivery

example = load(csv_v2.PROFILE.with_name("csv-v2.example.json"))
plan = csv_v2.prepare(example, synthetic=True)
requests = {
    phase: dict(export=example, phase=phase,
                proposed={m: data[phase] for m, data in plan["modules"].items()})
    for phase in ("install", "activate", "rollback")
}
assert requests["activate"]["proposed"]["mcp"]
assert plan["pending"]

def checked_delivery(request):
    return csv_delivery(request["export"], request["phase"], request["proposed"])
```

In esercizio la richiesta va costruita da esportazioni indipendenti e revisionate. Non ricavare le osservazioni dal contratto. `python -B -m tools.row_model_profiles csv-check richiesta.json` confronta la richiesta chiusa `{export,phase,proposed}`. La funzione `checked_delivery` ripete il controllo prima di produrre qualsiasi frammento. I delta contengono esclusivamente righe ordinate `{name,before,after}`, con `null` per l'assenza. Ogni mismatch riporta il nome fidato della proprietà o la sezione chiusa. Custodire in privato le proiezioni, senza credenziali in chiaro.

1. **Installazione**. Rilevare la preimmagine effettiva del sottoinsieme gestito, compresi i default. `inherit` resta identico, `fixed` viene fissato al valore prescritto, `switch` è falso, `activate` è assente. Una funzione CSV già accesa ferma il piano. I nove campi MCP del mandato sono assenti, RUN rimane falso. Restano i servizi preesistenti, fra cui IAM, recovery ed execution UDP e firma di avvio Gateway. Predisporre i volumi permanenti. Conservare migrazioni e compatibilità di ritorno nei percorsi di rilascio titolari.
2. **Accensione**. Nuovo confronto di tutti e sei i delta dalla base spenta, stesso contratto e stesse attestazioni. I campi di attivazione entrano insieme agli interruttori. Il blocco `pending` è l'unico elenco dei parametri da confermare. Finché è popolato, `pre_apply` nega questa fase anche se tutte le proposte coincidono. Anche A2 respinge una prova CSV in fase `activate` presentata direttamente. Dopo la decisione umana occorrerà riesaminare insieme il blocco A2, le conferme residue e il pin.
3. **Ritorno**. Invertire solo il delta di accensione, con controllo della preimmagine per ogni proprietà. Restano i dati e i mount permanenti. Il ritorno al CID precedente a un rilascio usa il journal A2 e la compatibilità DB del piano originale. Non si rimuovono journal, autorità, credenziali o file creati dal modulo.

Per MCP, Onboarding, Ingestion e UDP unire al profilo privato A2 la prova `csvV2` e il `configDelta` solo se presente. Se la base spenta coincide, non richiedere un rilascio di configurazione. Il solo cambio immagine conserva la prova e le eventuali directory in `csvV2.retained`. Un mount mancante o diverso ferma il piano. I delta vuoti restano vietati. Conservare allowlist e radici del sito indipendenti.

Al plan e al ricalcolo A2 ricompone ENV e comando con i default immagine. Per i moduli Java verifica in ordine argomenti Spring, JSON applicativo, proprietà JVM, ambiente e alias espliciti dello YAML. Il gate esegue letteralmente `exec "$@"`. Solo gli argomenti applicativi successivi al JAR o alla classe principale forniscono opzioni Spring `--`. Le proprietà `-D` provengono dalle opzioni JVM prima del JAR e dalle variabili Java effettive (`JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`). `JAVA_OPTS` resta inerte. Sono ammesse le forme annidate e puntate del JSON. I conflitti riportano solo il nome gestito. Il controllo riguarda le sorgenti dichiarate nel CREATE. Non ispeziona configurazioni esterne o segreti. Restano i vincoli Flyway. Semantic riceve gli input dell'owner R3 B secondo D-146 e richiede la qualificazione R3 separata.

- Gateway riceve booleani JSON per `rowModelEnabled` e `rowModelV2Enabled` del listener M8. Le variabili CI ed ENV restano stringhe.
- MCP mantiene il canale pubblico su `owners.publicGateway`. Il gruppo privato ha endpoint HTTPS sul Gateway interno, CA, certificato e chiave. Senza le quattro variabili MCP usa il canale batch come in wt-105. Una configurazione parziale si ferma.
- Il picker riceve `internal-network` anche a riposo. Vale false per HTTPS e HTTP locale, true solo per il binding legacy HTTP su `ouf-apisix:9080`. Il percorso esatto resta quello di upload.
- Ingestion usa `exchange-gateway-url` per `handoff-read` sul solo host exchange. Si conserva il gateway interno storico per le altre chiamate.

## Directory nei container esistenti

Usare `configDelta.directories` accanto agli eventuali `binds` RO con SHA, che mantengono la grammatica dei file. Esempio completo delle sole directory Ingestion, ripreso dalla fixture.

```json
{
  "configDelta": {
    "directories": [
      {
        "root": "/srv/example",
        "source": "/srv/example/directory",
        "target": "/data/journal",
        "mode": "rw",
        "uid": 2001,
        "gid": 2001,
        "permissions": "0700"
      },
      {
        "root": "/srv/example",
        "source": "/srv/example/authority-directory",
        "target": "/data/authority",
        "mode": "rw",
        "uid": 2001,
        "gid": 2001,
        "permissions": "0700"
      },
      {
        "root": "/srv/example",
        "source": "/srv/example/token-directory",
        "target": "/run/lot",
        "mode": "dirRo",
        "uid": 0,
        "gid": 2001,
        "permissions": "0750"
      },
      {
        "root": "/srv/example",
        "source": "/srv/example/csv-ingestion",
        "target": "/run/csv-ingestion",
        "mode": "dirRo",
        "uid": 0,
        "gid": 2001,
        "permissions": "0750"
      }
    ]
  }
}
```

La dichiarazione è chiusa. `root` deve essere una delle `bindRoots` approvate e `source` una discendente stretta. I genitori appartengono a root senza scrittura di gruppo o pubblica. La foglia è una directory preesistente con UID, GID e modo ottale esatti. Il processo deve avere UID non zero e identità numerica esplicita. Per RW deve essere proprietario, per `dirRo` può anche usare il gruppo con 0750. La modalità del mount limita il lettore anche quando possiede la directory. I bind sono non ricorsivi, senza sovrapposizioni, link simbolici, tmpfs, mount annidati o ACL di accesso sulla foglia. Il controllo Linux ammette ext4, xfs e btrfs scrivibili.

- Ingestion conserva journal e autorità RW e directory RO separate per i token API e CSV. In Onboarding due directory CSV distinguono Onboarding e Authorization. UDP conserva il file API e usa una directory CSV dedicata. Sostituire atomicamente i file per scope mantenendo la directory. I riferimenti ENV rinnovabili sono figli diretti. A2 controlla i metadati senza leggere i token. Il controllo di sovrapposizione include gli inode degli antenati in entrambe le direzioni, anche per gli altri bind del candidato. A2 confronta dispositivo e percorso fisico dei mount discendenti nei bind ricorsivi del candidato e dei vicini. Controlla `NonRecursive` sul mount corrispondente. Un genitore RO può ancora esporre discendenti scrivibili.
- A2 vincola al piano dispositivo, inode, proprietario e modo tramite impronte private. Sotto il lock dell'installazione censisce i mount dei peer Docker, rifiuta altri writer attivi e controlla la generazione fra stop e start. Prima dello start verifica scrittura, lock POSIX e fsync su inode anonimo `O_TMPFILE`. Sul processo avviato controlla UID e GID filesystem, attraversamento, identità dell'inode e bit RO nel namespace via `/proc`, anche al gate e alla readiness. Con delta, con sola immagine e al ritorno A2 ripete la prova delle directory prima di registrare il segnale e dopo le scritture del journal, prima di inviarlo. La prima installazione riconfronta i bind con `bindCustody` del piano. Un predecessore senza queste directory può ripartire senza i materiali nuovi.
- La prova anonima gira con i privilegi dell'esecutore. I controlli sull'identità del processo e sui modi completano la verifica DAC. La prova non attesta le policy LSM, la validità dei token o il comportamento di scrittori host esterni ad A2. Riservare ogni RW al rispettivo modulo e ogni proiezione IAM al suo produttore. Nessuna prova Linux reale è stata eseguita in questo task.

## Riconciliazione dei sei moduli

`owners` raccoglie i riferimenti di IAM, PKI, sito e pubblicazione. `identities` riporta per ciascun ruolo le attestazioni indipendenti di tenant, client, issuer, audience e foglia. I due ruoli di Onboarding e Authorization restano distinti. I sei client e i sei pin in ingresso al Gateway devono essere univoci e corrispondere. I pin in uscita si riferiscono ai peer del rispettivo canale, con prefisso `sha256:` solo dove richiesto. Per entrambi i lettori sono obbligatori, nell'ordine, `ouf.row-model.v2`, `ouf.mapping-bundle.v1`, `ouf.lot-outcome.v1`. I nomi delle identità lettrici in Ingestion e UDP devono corrispondere ai client IAM.

Le 89 righe di `routes` sono tuple ordinate di chiamante, destinatario, metodo, percorso e scope, con host come sesto campo sulle rotte vincolate. Esportare con gli stessi nomi logici le tre viste `caller`, `gateway` e `receiver`. Lo scope nullo indica che la rotta non aggiunge uno scope OAuth tecnico dedicato. Il mandato M8 ha una propria ammissione. `scopes` è l'inventario ordinato dei permessi utilizzati per ruolo, con un solo scope per token tecnico. I controlli confrontano anche le URL derivate, i path delle decisioni e la decorrenza della politica. Sono confronti su dichiarazioni normalizzate. Certificati, rotte effettivamente caricate e autorizzazioni richiedono le prove dei rispettivi titolari.

### Convenzione 48

La matrice registra due POST verso Onboarding. I token CSV hanno un solo scope, con client e certificato propri per ogni chiamante.

| Conferma | Chiamanti | Scope |
|---|---|---|
| `lot-candidates/resolve` | Ingestion per PREFLIGHT e CHECK, UDP per CHECK e INSTALL | `ouf.onboarding.lot-candidate.read` |
| `lot-runs/resolve` | Solo UDP per RAW, HANDOFF, OUTCOME e PROMOTE | `ouf.onboarding.lot-run.read` |

La lettura del file originale usa lo scope OAuth `ouf.internal.object-storage.read` verso Onboarding. Il grant conserva la capability `ouf.object-storage.content.read`. L'approvazione umana della regola THS `csv-execution-v2` resta in `pending`, insieme alla verifica integrata della conferma OWNER per operazione. Nessuna emissione di token o concessione THS.

La proiezione `ingestion.csvCredentials` corrisponde a `credentials.ingestion` nell'esportazione. Montare una directory assoluta `dirRo` rinnovabile, separata dai token API, dal journal e dalle autorità. Il target deve coincidere con `csvDirectory` e `ouf.ingestion.mapping-bundle.csv-token-directory`. Fissare `csv-partition-key` allo stesso valore su tutte le repliche (`part-0` nell'esempio). Tenere l'origine HTTPS exchange distinta da quella interna. Predisporre 12 file, ciascuno con il nome esatto dello scope e un solo token SERVICE senza claim `source_id`.

```text
datalake.write
ouf.authorization.ingestion-decision.read
ouf.internal.object-storage.read
ouf.onboarding.configuration.read
ouf.onboarding.ingestion-decision.read
ouf.onboarding.lot-candidate.read
ouf.onboarding.lot-grant.request
ouf.onboarding.lot-outcome.write
ouf.onboarding.mapping-evidence.read
ouf.udp.lot-outcome.write
ouf.udp.lot.ingestion.head.read
udp.candidate.write
```

Per UDP i tre file sono `ouf.onboarding.configuration.read`, `ouf.onboarding.lot-candidate.read` e `ouf.onboarding.lot-run.read`. Onboarding legge il file prima della pratica su `content-own` con la credenziale pubblica esistente. Solo Ingestion usa `content` sull'host interno. Non includere la credenziale pubblica nella directory CSV di Onboarding.

### Delega della persona e convenzione 54

Le tre viste di `delegatedScopes` riportano i permessi HUMAN richiesti per operazione accanto agli scope tecnici di `routes`. Per `pin` e `source` il servizio MCP chiede solo `ouf.onboarding.row-model.pin.read` e la persona delegata deve avere `ouf.managed-source.preview`. Semantic può leggere il pin con la propria identità SERVICE. Onboarding verifica ente e titolare della pratica. La regola riguarda queste due operazioni. Per `read` e `reconcile` resta `ouf.managed-source.onboarding.read`, per `propose` resta `ouf.managed-source.onboarding.review.prepare` (`csv_owner.go:89-97`, `release_family_row_model.py:589-600`, `PermissionDelegationVerifier.java:100-106`).

Configurare sul client MCP scope opzionali senza default aggiunti dal realm. MCP richiede un token privato per ciascuno dei sei scope CSV (`token_source.go:89-94`). Usa `authorization.bundle.read` per il bundle e riusa il token base per profilo, anteprima e ricerca ordinaria. I permessi di queste tre operazioni appartengono alla persona. Il worker di manutenzione richiede separatamente `mcp.attempt.recover` (`main.go:128-139,199-204`). La proiezione IAM distingue gli scope per ruolo e non emette token.

### File di controllo Onboarding

L'esportazione privata `rowControlRoutes` contiene `path`, uguale a `OUF_ONB_ROW_CONTROL_ROUTES_FILE`, e `document`, il JSON del file nel formato `{"routes": [...]}` di `wt-125o/contracts/row-control-routes.schema.json`. Solo `document` costituisce il contenuto del file RO. Il validatore offline verifica la dichiarazione senza aprire i percorsi indicati. Il file va predisposto separatamente con il binding RO approvato. L'installazione spenta mantiene assente la proprietà. Anche `ouf.onboarding.row-model.csv-environment` entra soltanto all'accensione.

Per il tenant del profilo sono obbligatorie 14 voci `$CSV` univoche, 10 Onboarding e 4 Authorization. `rowControlOperations` associa le operazioni alla matrice. Si confrontano destinatario, URL, lookup, scope, client e bundle TLS separati (`owners.onboardingBundle` e `owners.authorizationBundle`). Il token per scope è figlio diretto della directory CSV del produttore. In tutto il profilo ogni percorso di token identifica un solo scope. Le chiavi private e i segreti dei client hanno file dedicati. Il token pubblico di Onboarding (`ouf.onboarding.object-store.token-file`, scope `ouf.internal.object-storage.read`) deve rimanere fuori da entrambe le directory CSV di Onboarding e Authorization, incluse le sottodirectory. Le eventuali voci API indicano una fonte esplicita e usano la directory API del produttore. DISTINCT e DECISION restano riservate alle API.

PREFLIGHT richiede il pin del Gateway verso Ingestion, la capability del grant in `fetchScope` e `policyUntil` futura in UTC con suffisso Z. Le date e le identità dell'esempio sono sintetiche. La prova offline confronta le 14 combinazioni di produttore, destinatario e operazione con la matrice locale. Non richiede checkout esterni.

| Famiglia | Riferimenti nei sorgenti |
|---|---|
| Selettore e upload HUMAN | Gateway `tools/materialize_managed_file_ths.py:6-30`, MCP `internal/kernel/kernel.go:104`, O/A `ManagedFilePickerPage.java:37-57,72-106` |
| Pratica, pin, documento, proposta, termini e verifica | Gateway `tools/release_family_row_model.py:35-68,357-365,398-505`, MCP `csv_owner.go:134-189`, O/A `RowSemantic.java:71-137`, Semantic `RowModelApi.java:40-129` |
| Controlli, lookup, installazione, letture della testa, decisioni e grant | Gateway `tools/release_family_row_model.py:69-91,129-201,541-589`, O/A `RowControlGateway.java:124-167` e `RowAuthorityApi.java:41-73`, Ingestion `MappingDecisions.java:21-29`, UDP `LotHeadApi.java:26-38` |
| Esecuzione e lettura | Ingestion `CsvPublication.java:12,37-40,82-95`, `LotRuntime.java:11-16`, `ExecutionGatewayClient.java:204-210`, Gateway `gateway_release_bundle.py:181-184`, UDP `LotServing.java:65-100` |
| Mandato e discovery | Gateway `analysis_batch_service.py:26-29,89,264,321-362`, `analysis_batch_protocol.py:188-220`, O/A `AnalysisMandate.java:15-18`, MCP `cmd/ouf-mcp/main.go:145-147` |

D-147 richiede una regola THS per CSV DRAFT, con decisione sulla pratica corrente, dinieghi prevalenti e certificato del workload. Pin tecnico per MCP e Semantic, documento congelato solo a MCP con delega HUMAN del titolare. Per le due GET private MCP la ricevuta copre query originale e corpo vuoto. L'assessment usa il file per scope in `RowSemantic.java:103-116`. La directory per fonte resta API. Vedere anche `CsvDraftRule.java:15-26,51-60`. La conferma THS resta separata.

Il profilo usa il contratto M8 v2 di wt-104. Le chiavi di firma distinte, i bundle TLS e le ACL restano affidati al [contratto M8](../profiles/analysis-mandate-d104/references.json). `rights-uri` e `rights-ssl-bundle` descrivono v2. L'opzione locale v3 della convenzione 47 resta spenta in attesa di decisione. Il materiale Semantic comprende manifest, risorse, catalogo, release e chiave CSV binaria di 32 byte in custodia. Il profilo usa solo riferimenti. Il perimetro D-058 esclude dati d'installazione dagli esempi. La migrazione resta governata, incluso il doppio percorso Flyway UDP. Nessuna deduzione di funzionalità E2E dalla prova offline.

## Matrice delle proprietà

Le righe con stato `prerequisito revoche IAM` servono solo se è previsto il canale di revoca IAM. Configurare insieme il client dedicato, lo scope e il pin del Gateway in Onboarding. Queste tre proprietà restano esterne al profilo CSV.

Per le altre righe, le fasi indicano come Deploy tratta il valore. I riferimenti sono relativi a MCP wt-105, Gateway wt-125g, Onboarding e Authorization wt-125o, Semantic wt-108, Ingestion wt-125i, UDP wt-125u o al repository indicato. I nomi brevi identificano i file del modulo. RUN e le location Flyway sono vincoli di rilascio. La verifica offline confronta nome, modulo e fase di ogni proprietà del profilo con il contratto. Sono inclusi i binding del percorso CSV e i prerequisiti condivisi che il profilo confronta. La configurazione generale di database, storage, OIDC e materiali M8 resta nei contratti di installazione dei moduli.

| Proprietà | Modulo | Produttore | Stato | File e righe |
|---|---|---|---|---|
| `OUF_ANALYSIS_ROW_MODEL_ENABLED` | mcp | Sito | switch | `internal/manifest/row_model.go:9-16` |
| `OUF_ANALYSIS_ROW_MODEL_V2_ENABLED` | mcp | Sito | switch | `internal/manifest/row_model.go:9-16` |
| `OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED` | mcp | Sito | switch | `internal/analysis/batch.go:102,248-256` |
| `OUF_ANALYSIS_RUN_ENABLED` | mcp | Deploy | fixed | `wt-104 activation_check.py:15,29, authority_inventory.py:204` |
| `MCP_TABLE_REVIEW_ORIGIN` | mcp | THS | activate | `internal/analysis/table_draft.go:32-38` |
| `MCP_OIDC_CLIENT_ID` | mcp | IAM | inherit | `cmd/ouf-mcp/main.go:129-147` |
| `MCP_OIDC_TOKEN_ENDPOINT` | mcp | IAM | inherit | `cmd/ouf-mcp/main.go:129-147` |
| `MCP_OIDC_CLIENT_SECRET_FILE` | mcp | IAM | inherit | `cmd/ouf-mcp/main.go:129-147` |
| `MCP_CSV_GATEWAY_AUDIENCE` | mcp | IAM | activate | `cmd/ouf-mcp/main.go:151-158, token_source.go:247-255` |
| `MCP_AUTHORIZATION_BUNDLE_ENDPOINT` | mcp | Gateway | inherit | `cmd/ouf-mcp/main.go:280, policy_bundle.go:41` |
| `MCP_GATEWAY_RECOVERY_ENDPOINT` | mcp | Gateway | inherit | `cmd/ouf-mcp/main.go:199-204, release_family_mcp_recovery.py:15-17` |
| `MCP_GATEWAY_ENDPOINT` | mcp | IAM | inherit | `cmd/ouf-mcp/main.go:129-147` |
| `MCP_MANAGED_UPLOAD_ENABLED` | mcp | Sito | inherit | `cmd/ouf-mcp/main.go:339-345` |
| `MCP_MANAGED_FILE_PICKER_URL` | mcp | Sito | inherit | `cmd/ouf-mcp/main.go:339-345, internal/kernel/kernel.go:104` |
| `MCP_ANALYSIS_BATCH_GATEWAY_ENDPOINT` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_GATEWAY_CA_FILE` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_WORKLOAD_CERT_FILE` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_WORKLOAD_KEY_FILE` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_STATE_LISTEN` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_STATE_CA_FILE` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_STATE_CERT_FILE` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_STATE_KEY_FILE` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_ANALYSIS_BATCH_STATE_GATEWAY_CERT_SHA256` | mcp | M8 / PKI | activate | `cmd/ouf-mcp/batch_mandate.go:19-60` |
| `MCP_GATEWAY_PRIVATE_ENDPOINT` | mcp | Gateway / PKI | activate | `wt-105 cmd/ouf-mcp/main.go` |
| `MCP_GATEWAY_PRIVATE_CA_FILE` | mcp | Gateway / PKI | activate | `wt-105 cmd/ouf-mcp/main.go` |
| `MCP_GATEWAY_PRIVATE_CERT_FILE` | mcp | Gateway / PKI | activate | `wt-105 cmd/ouf-mcp/main.go` |
| `MCP_GATEWAY_PRIVATE_KEY_FILE` | mcp | Gateway / PKI | activate | `wt-105 cmd/ouf-mcp/main.go` |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL` | gateway | CI Gateway | switch | `.github/workflows/ci.yml:182-193, materialize_apisix_execute_runtime.py:63-66` |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` | gateway | CI Gateway | switch | `.github/workflows/ci.yml:182-193` |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE` | gateway | CI Gateway | switch | `.github/workflows/ci.yml:182-193` |
| `OUF_ANALYSIS_BATCH_PROFILE` | gateway | M8 | activate | `.github/workflows/ci.yml:114-117` |
| `gateway.publicApiHost` | gateway | Sito | inherit | `release_family_row_model.py:673, release_family_mcp_recovery.py:52` |
| `gateway.issuerUrl` | gateway | IAM | inherit | `release_family_public_mcp.py:30,42-45` |
| `gateway.requiredAudience` | gateway | IAM | inherit | `release_family_public_mcp.py:30,42-45` |
| `gateway.rowModel.semanticOriginUrl` | gateway | Sito | activate | `release_family_row_model.py:569, admit_row_model_service.lua:28-33` |
| `gateway.delegationKeyEnv` | gateway | IAM | inherit | `release_family_public_mcp.py:30,42-45` |
| `gateway.analysisStartKeyEnv` | gateway | M8 | inherit | `release_family_public_mcp.py:14,34-38` |
| `gateway.sourceApi.onboardingReceiptKeyEnv` | gateway | Custode | inherit | `release_family_source_api.py:192-195, release_family_row_model.py:591-593` |
| `gateway.sourceRevisionOwnerKeyEnv` | gateway | Custode | inherit | `release_family_onboarding_mcp.py:59-60, gateway_release_bundle.py:161-168` |
| `gateway.semanticReadOwnerKeyEnv` | gateway | Custode | inherit | `gateway_release_bundle.py:155-160, release_family_semantic_mcp.py:17` |
| `gateway.semanticDiscoveryOwnerKeyEnv` | gateway | Custode | inherit | `gateway_release_bundle.py:155-160, release_family_semantic_mcp.py:17` |
| `gateway.semanticProposalOwnerKeyEnv` | gateway | Custode | inherit | `gateway_release_bundle.py:155-160, release_family_semantic_mcp.py:17` |
| `gateway.udpReadOwnerKeyEnv` | gateway | Custode | inherit | `release_family_read_operations_mcp.py:122-125,224-225` |
| `gateway.sourceApi.internalHost` | gateway | Sito | activate | `tools/release_family_row_model.py:558,615-621,641` |
| `gateway.rowModel.exchangeHost` | gateway | Sito | activate | `tools/release_family_row_model.py:558,615-621,641` |
| `gateway.sourceApi.fetchScope` | gateway | Sito | activate | `tools/release_family_row_model.py:558,615-621,641` |
| `gateway.sourceApi.readTimeoutSeconds` | gateway | Sito | activate | Secondi interi positivi, `release_family_source_api.py:104, release_family_row_model.py:442,547,626-629` |
| `gateway.rateLimits.rowModel.count` | gateway | Sito | activate | `tools/release_family_row_model.py:558,615-621,641` |
| `gateway.rateLimits.rowModel.timeWindowSeconds` | gateway | Sito | activate | `tools/release_family_row_model.py:558,615-621,641` |
| `iam.workloadClients.mcpServer` | gateway | IAM | activate | `tools/release_family_row_model.py:421-433` |
| `gateway.rowModel.clientCertSha256.mcp` | gateway | PKI | activate | `tools/release_family_row_model.py:421-433, tools/lua/screen_row_model.lua:23-56` |
| `iam.workloadClients.onboarding` | gateway | IAM | activate | `tools/release_family_row_model.py:421-433` |
| `gateway.rowModel.clientCertSha256.onboarding` | gateway | PKI | activate | `tools/release_family_row_model.py:421-433, tools/lua/screen_row_model.lua:23-56` |
| `iam.workloadClients.authorization` | gateway | IAM | activate | `tools/release_family_row_model.py:421-433` |
| `gateway.rowModel.clientCertSha256.authorization` | gateway | PKI | activate | `tools/release_family_row_model.py:421-433, tools/lua/screen_row_model.lua:23-56` |
| `iam.workloadClients.semantic` | gateway | IAM | activate | `tools/release_family_row_model.py:421-433` |
| `gateway.rowModel.clientCertSha256.semantic` | gateway | PKI | activate | `tools/release_family_row_model.py:421-433, tools/lua/screen_row_model.lua:23-56` |
| `iam.workloadClients.ingestion` | gateway | IAM | activate | `tools/release_family_row_model.py:421-433` |
| `gateway.rowModel.clientCertSha256.ingestion` | gateway | PKI | activate | `tools/release_family_row_model.py:421-433, tools/lua/screen_row_model.lua:23-56` |
| `iam.workloadClients.udp` | gateway | IAM | activate | `tools/release_family_row_model.py:421-433` |
| `gateway.rowModel.clientCertSha256.udp` | gateway | PKI | activate | `tools/release_family_row_model.py:421-433, tools/lua/screen_row_model.lua:23-56` |
| `services.bindings.ouf-onboarding` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.ports.ouf-onboarding` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.bindings.ouf-semantic-registry` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.ports.ouf-semantic-registry` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.bindings.ouf-ingestion-runtime` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.ports.ouf-ingestion-runtime` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.bindings.ouf-udp-object-resolution` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `services.ports.ouf-udp-object-resolution` | gateway | Sito | activate | `tools/release_family_row_model.py:627-629` |
| `--include-analysis-batch-start` | gateway | CI Gateway | inherit | `.github/workflows/ci.yml:190` |
| `installationId` | gateway | Compilatore M8 | activate | `analysis_batch_service.py:330-375, Deploy tools/analysis_mandate_deploy/profile.py:181-196` |
| `issuer` | gateway | Compilatore M8 | activate | `analysis_batch_protocol.py:151-154, wt-104 profile.py:184` |
| `audience` | gateway | Compilatore M8 | activate | `analysis_batch_protocol.py:151-154, wt-104 profile.py:184` |
| `workload` | gateway | Compilatore M8 | activate | `analysis_batch_service.py:330-375, Deploy tools/analysis_mandate_deploy/profile.py:181-196` |
| `listen.mcpCertSha256` | gateway | Compilatore M8 | activate | `analysis_batch_service.py:330-375, Deploy tools/analysis_mandate_deploy/profile.py:181-196` |
| `listen.humanRelayCertSha256` | gateway | Compilatore M8 | activate | `analysis_batch_service.py:330-375, Deploy tools/analysis_mandate_deploy/profile.py:181-196` |
| `rowModelEnabled` | gateway | Compilatore M8 | switch | `analysis_batch_service.py:337-341,373-374` |
| `rowModelV2Enabled` | gateway | Compilatore M8 | switch | `analysis_batch_service.py:337-341,373-374` |
| `OUF_ONB_ROW_MODEL_ENABLED` | onboarding | Sito | switch | `application.yml:24,48` |
| `OUF_ONB_ROW_MODEL_V2_ENABLED` | onboarding | Sito | switch | `application.yml:24,48` |
| `ouf.onboarding.row-model.csv-environment` | onboarding | Owner CSV | activate | `RowCsvPractice.java:52` |
| `OUF_ONB_ROW_MODEL_CSV_SCHEMA_VERSION` | onboarding | Owner CSV | activate | `application.yml:30-32, RowCsvPractice.java:50-53` |
| `OUF_ONB_ROW_MODEL_CSV_POLICY_VERSION` | onboarding | Owner CSV | activate | `application.yml:30-32, RowCsvPractice.java:50-53` |
| `OUF_ONB_ROW_MODEL_CSV_ELIGIBLE_FROM` | onboarding | Owner CSV | activate | `application.yml:30-32, RowCsvPractice.java:50-53` |
| `OUF_ONB_ROW_MODEL_INGESTION_READERS` | onboarding | Ingestion / UDP | activate | `application.yml:33-34, RowV2.java:10-13` |
| `OUF_ONB_ROW_MODEL_UDP_READERS` | onboarding | Ingestion / UDP | activate | `application.yml:33-34, RowV2.java:10-13` |
| `OUF_ONB_ROW_MODEL_WORKLOAD_CLIENT` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_GATEWAY_AUDIENCE` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_GATEWAY_ISSUER` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_ISSUER_PUBLIC_KEY` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_INGESTION_CLIENT` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_UDP_CLIENT` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_WORKLOAD_TENANT` | onboarding | IAM | activate | `application.yml:38-43,49-50, RowSemantic.java:26-33` |
| `OUF_ONB_ROW_MODEL_CATALOG_TOKEN_FILE` | onboarding | IAM | activate | `application.yml:35-36, RowSemantic.java:103-116` |
| `OUF_ONB_ROW_MODEL_ASSESS_TOKEN_FILE` | onboarding | IAM | activate | `application.yml:35-36, RowSemantic.java:103-116` |
| `OUF_ONB_ROW_MODEL_CATALOG_URL` | onboarding | Gateway | activate | `application.yml:47,51-53, RowSemantic.java:73-94` |
| `OUF_ONB_ROW_MODEL_ASSESS_URL` | onboarding | Gateway | activate | `application.yml:47,51-53, RowSemantic.java:73-94` |
| `OUF_ONB_ROW_MODEL_TERMS_URL` | onboarding | Gateway | activate | `application.yml:47,51-53, RowSemantic.java:73-94` |
| `OUF_ONB_ROW_MODEL_CODELIST_URL` | onboarding | Gateway | activate | `application.yml:47,51-53, RowSemantic.java:73-94` |
| `OUF_ONB_ROW_CONTROL_ENABLED` | onboarding | Sito | switch | `application.yml:20` |
| `ouf.onboarding.row-control.csv-gateway-cert-sha256` | onboarding | PKI | activate | `application.yml:19, CsvBinding.java:19-27, RowModelApi.java:66-67` |
| `OUF_ONB_ROW_CONTROL_ROUTES_FILE` | onboarding | Onboarding | activate | `application.yml:21, RowControlGateway.java:228` |
| `ouf.onboarding.row-control.issuer` | onboarding | IAM | activate | `RowControlGateway.java:224-228` |
| `ouf.onboarding.row-control.audience` | onboarding | IAM | activate | `RowControlGateway.java:224-228` |
| `ouf.onboarding.row-control.issuer-public-key` | onboarding | IAM | activate | `RowControlGateway.java:224-228` |
| `OUF_IAM_ENABLED` | onboarding | IAM | inherit | `IamSecurityConfiguration.java:39-44,63` |
| `OUF_IAM_ISSUER` | onboarding | IAM | inherit | `IamSecurityConfiguration.java:39-44,63` |
| `OUF_IAM_AUDIENCE` | onboarding | IAM | inherit | `IamSecurityConfiguration.java:39-44,63` |
| `ouf.authorization.delegation.workload` | onboarding | IAM / custode | inherit | `PermissionDelegationVerifier.java:29-31,100-106` |
| `ouf.authorization.delegation.key-file` | onboarding | IAM / custode | inherit | `PermissionDelegationVerifier.java:29-31,100-106` |
| `ouf.onboarding.object-store.gateway-base-url` | onboarding | Gateway / IAM | inherit | `ManagedFileReadTransport.java:16,34-36, GatewayManagedFileObjectStore.java:15` |
| `ouf.onboarding.object-store.token-file` | onboarding | Gateway / IAM | inherit | `ManagedFileReadTransport.java:16,34-36, GatewayManagedFileObjectStore.java:15` |
| `ouf.authorization.ths.public-origin` | onboarding | THS | inherit | `RowCsvPractice.java:55,817` |
| `OUF_RUNTIME_PUBLICATIONS_TENANT_ID` | onboarding | IAM | inherit | `RuntimePublicationEnvelope.java:21` |
| `ouf.onboarding.row-control.periodic-enabled` | onboarding | Sito | fixed | `RowIngestionDecision.java:49-50` |
| `ouf.authorization.row-control.periodic-enabled` | onboarding | Sito | fixed | `RowIngestionDecision.java:49-50` |
| `ouf.authorization.row-control.revocation-client` | onboarding | IAM | prerequisito revoche IAM | `RowAuthorityApi.java:30` |
| `ouf.authorization.row-control.revocation-scope` | onboarding | IAM | prerequisito revoche IAM | `RowAuthorityApi.java:31` |
| `ouf.authorization.row-control.revocation-gateway-sha256` | onboarding | PKI | prerequisito revoche IAM | `RowAuthorityApi.java:32` |
| `ouf.authorization.analysis-mandate.enabled` | onboarding | M8 | switch | `AnalysisMandateApi.java:46` |
| `ouf.authorization.analysis-mandate.installation` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.authorization.analysis-mandate.issuer` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.authorization.analysis-mandate.mcp-workload` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.authorization.analysis-mandate.ths-client` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.authorization.analysis-mandate.gateway-cert-sha256` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.authorization.analysis-mandate.rights-uri` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.authorization.analysis-mandate.rights-ssl-bundle` | onboarding | M8 / IAM | activate | `AnalysisMandateSettings.java:8-29, RowCsvPractice.java:44` |
| `ouf.onboarding.row-control.periodic-gateway-sha256` | onboarding | PKI | activate | `CsvBinding.java:31-37, RowAuthorityApi.java:28,50` |
| `server.ssl.enabled` | onboarding | PKI / M8 | activate | `Deploy tools/analysis_mandate_deploy/profile.py:205-219, AnalysisMandateApi.java:46` |
| `server.ssl.client-auth` | onboarding | PKI / M8 | activate | `Deploy tools/analysis_mandate_deploy/profile.py:205-219, AnalysisMandateApi.java:46` |
| `server.ssl.bundle` | onboarding | PKI / M8 | activate | `Deploy tools/analysis_mandate_deploy/profile.py:205-219, AnalysisMandateApi.java:46` |
| `ouf.managed-file-picker.gateway-upload-url` | onboarding | Gateway / THS | inherit | `ManagedFilePickerPage.java:37-57,72-106` |
| `ouf.managed-file-picker.internal-network` | onboarding | Gateway / THS | fixed | `wt-125o ManagedFilePickerPage.java` |
| `OUF_SEM_ROW_MODEL_ENABLED` | semantic | Sito | switch | `application.yml:30-34, RowModelRemoteConfiguration.java:22-31` |
| `OUF_SEM_ROW_MODEL_REMOTE_ENABLED` | semantic | Sito | switch | `application.yml:30-34, RowModelRemoteConfiguration.java:22-31` |
| `OUF_SEM_ROW_MODEL_V2_ENABLED` | semantic | Sito | switch | `application.yml:30-34, RowModelRemoteConfiguration.java:22-31` |
| `OUF_ONTOPIA_MIRROR_ENABLED` | semantic | Sito | switch | `application.yml:62` |
| `OUF_ONTOPIA_SNAPSHOT_DIRECTORY` | semantic | Builder Semantic | activate | `application.yml:63-64, OntopiaSnapshot.java:159-160` |
| `OUF_ONTOPIA_MANIFEST_SHA256` | semantic | Builder Semantic | activate | `application.yml:63-64, OntopiaSnapshot.java:159-160` |
| `OUF_SEM_ROW_MODEL_RELEASE_FILE` | semantic | Pubblicazione Semantic | activate | `application.yml:38-39, RowModelCatalog.java:50-80` |
| `OUF_SEM_ROW_MODEL_CATALOG_FILE` | semantic | Pubblicazione Semantic | activate | `application.yml:38-39, RowModelCatalog.java:50-80` |
| `OUF_SEM_ROW_MODEL_CSV_KEY_FILE` | semantic | Custode | activate | `application.yml:31, RowModelRemoteConfiguration.java:47-69` |
| `OUF_SEM_ROW_MODEL_TENANT` | semantic | IAM | activate | `application.yml:36-37,42-44, RowModelRemoteProperties.java:8-25` |
| `OUF_SEM_ROW_MODEL_ONBOARDING_CLIENT` | semantic | IAM | activate | `application.yml:36-37,42-44, RowModelRemoteProperties.java:8-25` |
| `OUF_SEM_ROW_MODEL_TOKEN_ENDPOINT` | semantic | IAM | activate | `application.yml:36-37,42-44, RowModelRemoteProperties.java:8-25` |
| `OUF_SEM_ROW_MODEL_CLIENT_ID` | semantic | IAM | activate | `application.yml:36-37,42-44, RowModelRemoteProperties.java:8-25` |
| `OUF_SEM_ROW_MODEL_CLIENT_SECRET_FILE` | semantic | IAM | activate | `application.yml:36-37,42-44, RowModelRemoteProperties.java:8-25` |
| `OUF_SEM_ROW_MODEL_ATTEST_URI` | semantic | Gateway | activate | `application.yml:40-41, RowModelRemoteConfiguration.java:28-31` |
| `OUF_SEM_ROW_MODEL_INVALIDATE_URI` | semantic | Gateway | activate | `application.yml:40-41, RowModelRemoteConfiguration.java:28-31` |
| `OUF_SEM_REVIEW_BATCH_ENABLED` | semantic | Sito | inherit | `application.yml:46,117` |
| `OUF_DISCOVERY_WORKER_ENABLED` | semantic | Sito | inherit | `application.yml:46,117` |
| `OUF_IAM_ENABLED` | semantic | IAM | inherit | `RowModelApi.java:18-19` |
| `OUF_IAM_ISSUER` | semantic | IAM | inherit | `SemanticReadDelegation.java:33-35, SemanticDiscoveryDelegation.java:28-30` |
| `OUF_IAM_AUDIENCE` | semantic | IAM | inherit | `SemanticReadDelegation.java:33-35, SemanticDiscoveryDelegation.java:28-30` |
| `OUF_SEMANTIC_PROPOSAL_RECEIPT_WORKLOAD` | semantic | IAM / custode | inherit | `SemanticProposalReceiptVerifier.java:31-35,71-92, ProposalCommandApi.java:70-72` |
| `OUF_SEMANTIC_PROPOSAL_RECEIPT_ISSUER` | semantic | IAM / custode | inherit | `SemanticProposalReceiptVerifier.java:31-35,71-92, ProposalCommandApi.java:70-72` |
| `OUF_SEMANTIC_PROPOSAL_RECEIPT_AUDIENCE` | semantic | IAM / custode | inherit | `SemanticProposalReceiptVerifier.java:31-35,71-92, ProposalCommandApi.java:70-72` |
| `OUF_SEMANTIC_PROPOSAL_RECEIPT_KEY_FILE` | semantic | IAM / custode | inherit | `SemanticProposalReceiptVerifier.java:31-35,71-92, ProposalCommandApi.java:70-72` |
| `OUF_SEMANTIC_DELEGATION_WORKLOAD` | semantic | M8 / custode | inherit | `SemanticReadDelegation.java:33-41, SemanticDiscoveryDelegation.java:28-36` |
| `OUF_SEMANTIC_DISCOVERY_DELEGATION_WORKLOAD` | semantic | M8 / custode | inherit | `SemanticReadDelegation.java:33-41, SemanticDiscoveryDelegation.java:28-36` |
| `OUF_SEMANTIC_DELEGATION_KEY_FILE` | semantic | M8 / custode | inherit | `SemanticReadDelegation.java:33-41, SemanticDiscoveryDelegation.java:28-36` |
| `OUF_SEMANTIC_DISCOVERY_DELEGATION_KEY_FILE` | semantic | M8 / custode | inherit | `SemanticReadDelegation.java:33-41, SemanticDiscoveryDelegation.java:28-36` |
| `ouf.ingestion.mapping-bundle.enabled` | ingestion | Sito | switch | `MappingWorker.java:22, MappingApi.java:14` |
| `ouf.ingestion.mapping-bundle.controls-enabled` | ingestion | Sito | switch | `MappingWorker.java:22, MappingApi.java:14` |
| `ouf.ingestion.activation.enabled` | ingestion | Sito | switch | `MappingInstallation.java:208-221` |
| `ouf.ingestion.execution.enabled` | ingestion | Sito | switch | `MappingInstallation.java:208-221` |
| `OUF_ING_VERTICAL_ENABLED` | ingestion | Sito | fixed | `MappingInstallation.java:196,210` |
| `ouf.ingestion.mapping-bundle.periodic-enabled` | ingestion | Sito | fixed | `MappingInstallation.java:196,210` |
| `OUF_ING_IAM_ENABLED` | ingestion | IAM | switch | `application.yml:27-30` |
| `OUF_ING_IAM_ISSUER` | ingestion | IAM | activate | `application.yml:27-30` |
| `OUF_ING_IAM_AUDIENCE` | ingestion | IAM | activate | `application.yml:27-30` |
| `ouf.ingestion.activation.gateway-url` | ingestion | IAM | activate | `PublicationGatewayClient.java:88, ExecutionGatewayClient.java:50` |
| `ouf.ingestion.activation.token-file` | ingestion | IAM | activate | `PublicationGatewayClient.java:88, ExecutionGatewayClient.java:50` |
| `ouf.ingestion.activation.tenant-id` | ingestion | IAM | activate | `PublicationGatewayClient.java:88, ExecutionGatewayClient.java:50` |
| `ouf.ingestion.mapping-bundle.directory` | ingestion | Sito | activate | `MappingInstallation.java:185-202` |
| `ouf.ingestion.mapping-bundle.authority-directory` | ingestion | Sito | activate | `MappingInstallation.java:185-202` |
| `ouf.ingestion.mapping-bundle.token-directory` | ingestion | Sito | activate | `MappingInstallation.java:185-202` |
| `ouf.ingestion.mapping-bundle.csv-token-directory` | ingestion | IAM | activate | `MappingInstallation.java:42-50, LotCredentials.java:17-24` |
| `ouf.ingestion.mapping-bundle.csv-partition-key` | ingestion | Sito | activate | `MappingInstallation.java:42-50,233` |
| `ouf.ingestion.mapping-bundle.client-certificate-sha256` | ingestion | PKI | activate | `MappingInstallation.java:189, MappingServiceIdentity.java:23,38-49` |
| `ouf.ingestion.mapping-bundle.gateway-certificate-sha256` | ingestion | PKI | activate | `MappingInstallation.java:189, MappingServiceIdentity.java:23,38-49` |
| `ouf.ingestion.mapping-bundle.onboarding-client` | ingestion | IAM | activate | `MappingServiceIdentity.java:21-24, MappingControlApi.java:25-26` |
| `ouf.ingestion.mapping-bundle.authorization-client` | ingestion | IAM | activate | `MappingServiceIdentity.java:21-24, MappingControlApi.java:25-26` |
| `ouf.ingestion.mapping-bundle.ingestion-reader` | ingestion | IAM | activate | `MappingServiceIdentity.java:21-24, MappingControlApi.java:25-26` |
| `ouf.ingestion.mapping-bundle.udp-reader` | ingestion | IAM | activate | `MappingServiceIdentity.java:21-24, MappingControlApi.java:25-26` |
| `ouf.ingestion.mapping-bundle.onboarding-decision-path` | ingestion | Gateway | activate | `MappingInstallation.java:194-195, MappingDecisions.java:21-29` |
| `ouf.ingestion.mapping-bundle.authorization-decision-path` | ingestion | Gateway | activate | `MappingInstallation.java:194-195, MappingDecisions.java:21-29` |
| `ouf.ingestion.mapping-bundle.exchange-gateway-url` | ingestion | Gateway | activate | `MappingInstallation.java:42-47, release_family_row_model.py:612-617` |
| `OUF_UDP_DEFERRED_VISIBILITY_ENABLED` | udp | Sito | switch | `application.yml:88, LotControl.java:19` |
| `ouf.udp.deferred-visibility.periodic-enabled` | udp | Sito | fixed | `LotHead.java:24, LotControl.java:46` |
| `ouf.udp.deferred-visibility.draining` | udp | Sito | fixed | `LotHead.java:24, LotControl.java:46` |
| `OUF_UDP_IAM_ENABLED` | udp | IAM | inherit | `application.yml:20-29,60-64,67` |
| `OUF_UDP_IAM_ISSUER` | udp | IAM | inherit | `application.yml:20-29,60-64,67` |
| `OUF_UDP_IAM_AUDIENCE` | udp | IAM | inherit | `application.yml:20-29,60-64,67` |
| `OUF_UDP_TENANT_ID` | udp | IAM | inherit | `application.yml:20-29,60-64,67` |
| `OUF_UDP_SEARCH_TENANT_ID` | udp | IAM | inherit | `application.yml:20-29,60-64,67` |
| `OUF_UDP_MATERIALIZATION_RECOVERY_ENABLED` | udp | Sito | inherit | `application.yml:20-29,60-64,67` |
| `OUF_UDP_EXECUTION_ENABLED` | udp | Sito | inherit | `PublishedRuntimeConfiguration.java:19-27` |
| `OUF_UDP_EXECUTION_GATEWAY_URL` | udp | Sito | inherit | `PublishedRuntimeConfiguration.java:19-27` |
| `OUF_UDP_EXECUTION_TOKEN_FILE` | udp | Sito | inherit | `PublishedRuntimeConfiguration.java:19-27` |
| `OUF_UDP_ONBOARDING_WORKLOAD` | udp | IAM | activate | `application.yml:85-87` |
| `OUF_UDP_AUTHORIZATION_WORKLOAD` | udp | IAM | activate | `application.yml:85-87` |
| `OUF_UDP_INGESTION_WORKLOAD` | udp | IAM | activate | `application.yml:85-87` |
| `ouf.udp.mapping-reader` | udp | IAM | activate | `LotControl.java:33-46` |
| `SPRING_FLYWAY_LOCATIONS` | udp | DBA | fixed | `Deploy tools/module_release/flyway.py:247-259` |
| `OUF_UDP_SEARCH_ISSUER` | udp | IAM / custode | inherit | `application.yml:60-64, LotServing.java:65-100` |
| `OUF_UDP_SEARCH_AUDIENCE` | udp | IAM / custode | inherit | `application.yml:60-64, LotServing.java:65-100` |
| `OUF_UDP_SEARCH_WORKLOAD` | udp | IAM / custode | inherit | `application.yml:60-64, LotServing.java:65-100` |
| `OUF_UDP_SEARCH_OWNER_KEY_FILE` | udp | IAM / custode | inherit | `application.yml:60-64, LotServing.java:65-100` |
| `ouf.udp.execution.gateway-certificate-sha256` | udp | PKI | activate | `RuntimeIntakeAuthorization.java:27-34,43-47` |
| `ouf.udp.execution.csv-token-directory` | udp | IAM | activate | `PublishedRuntimeConfiguration.java:22,281-302` |
