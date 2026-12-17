# CSV v2 dinamico · Configurazione permanente

Sprint 05, task 153, 16 dicembre 2026. **Solo offline.** La versione installata, i diritti THS, la PKI e i volumi del sito non sono stati rilevati. La fotografia dei nomi del sito precede la 46. L'elenco sotto distingue gli input di Deploy dalle operazioni dei moduli.

## Due ingressi

- [CSV dinamico](../profiles/row-model/csv-v2.json) e [esempio completo](../profiles/row-model/csv-v2.example.json). Una configurazione per installazione copre anche il prossimo file sconosciuto. Il pin del contratto è in `tools/row_model_profiles/csv_v2.py`.
- [Profilo storico](../profiles/row-model/profile.json) e [procedura API](OUF_ROW_MODEL_PROFILES.md). Restano selezione, `source_id`, checksum e classificazioni del percorso API. La scelta del ramo precede la validazione. Un errore CSV non abilita l'altro percorso.

Nessun identificativo di fonte, profilo, lotto o file dati, elenco di unità precaricato, hash di catalogo preventivo o checksum di pubblicazione nel ramo CSV. La proiezione, il pin e la revisione nascono in Onboarding. `selection.csv_selection(None, None)` rende vuota la selezione iniziale. Per verificare successivamente il documento congelato si controllano la stessa unità, la stessa fonte e l’impronta dei byte del pin, `H(source)` e `H({schemaVersion,projection})`. Si conservano separatamente l'impronta nativa in `unitProfileRef` e quella del modello in `source`, senza confrontarle fra loro. Riferimenti in wt-125o `RowCsv.java:16-58` e wt-105 `internal/analysis/csv_binding.go:64-105,190-194`. Una classificazione assente non giustifica una chiamata codelist.

## Requisiti di installazione

- Sincronizzare gli orologi di IAM, proxy, Gateway, MCP, Onboarding/Authorization, Semantic, Ingestion e UDP. Verificare lo scarto prima dell'avvio e durante l'esercizio. In M8 v3 il controllo locale Gateway usa `localClock.mode=linux-adjtimex` e `maxErrorMs` entro `clockSkewMs`.
- Nelle risposte IAM di verifica dei diritti, Onboarding deve ricevere **una sola intestazione `Date` attuale** in formato HTTP RFC 1123. La fornisce IAM direttamente oppure il proxy. Evitare la duplicazione quando l'origine la emette già. Se presente, `Age` deve essere zero. Una data assente, duplicata o fuori tolleranza invalida la prova (`KeycloakMandateIam.java:220-231`).
- Per **M8 v3**, avviare le dipendenze IAM e Authorization, predisporre TLS e avviare MCP con il listener di stato raggiungibile da M8. MCP può partire insieme a M8. Non subordinare l'avvio di MCP alla readiness di M8. Attendere la readiness di M8 dopo un ciclo riuscito verso Authorization e `mcpState`, con i controlli dell'orologio. Prevedere nella finestra di attesa l'avvio dei servizi e i successivi tentativi ogni `readinessSeconds`. Un tentativo fallito azzera la readiness (`analysis_batch_service.py:347-353,389-413`). La v3 richiede il mandato LOCAL, senza `rights-uri` e `rights-ssl-bundle` (`AnalysisMandateSettings.java:23-29`). Il compilatore M8 mantiene v2 EXTERNAL come scelta predefinita.
- L'ente è un testo opaco non vuoto senza spazi, lungo al massimo 256 unità UTF-16. Confrontarlo esattamente in IAM, identità, rotte e proprietà, anche quando ha forma UUID (`PeriodicPreflight.java:43-44`, `release_family_row_model.py:205`).
- Attivare insieme i flag Gateway `OUF_GATEWAY_INCLUDE_ROW_MODEL`, `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` e `OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE`. La firma CSV di avvio richiede i primi due. Allineare issuer, audience e workload fra Gateway, M8 e moduli. I campi `*KeyEnv` contengono esclusivamente nomi di variabili. Predisporli nella base e conservarli al ritorno. La custodia e la verifica delle chiavi competono ai rispettivi titolari.
- Con entrambi i flag row-model attivi Onboarding esige `ouf.onboarding.row-control.csv-gateway-cert-sha256` (`OUF_ONB_ROW_CONTROL_CSV_GATEWAY_CERT_SHA256`). Usare la foglia del Gateway sul data plane, **64 cifre esadecimali minuscole senza prefisso**, distinta dalla foglia M8 in `ouf.authorization.analysis-mandate.gateway-cert-sha256`. Restano i pin propri del canale Onboarding e delle revoche. Per UDP con `OWNER` impostare `ouf.udp.execution.gateway-certificate-sha256` con prefisso `sha256:`. I tre pin periodici restano nel percorso API.

## Decisioni approvate e scelte del sito

Il 16 dicembre l’owner ha approvato D-148…D-152. Il contratto ha `pending` vuoto. Le opzioni restano **spente per impostazione predefinita**. L’esempio conserva M8 v2 `EXTERNAL` e il catalogo da file. Solo il profilo privato del sito seleziona le opzioni, alla radice dell’esportazione CSV accanto a `contract`.

| Decisione | Scelta esplicita e vincolo |
|---|---|
| D-148 | `mandateMode: "LOCAL"` nel CSV e nella copia privata dei [riferimenti M8](../profiles/analysis-mandate-d104/references.json). Authorization verifica i diritti. |
| D-149 | La [convenzione 48](#convenzione-48) vale per il percorso CSV. Credenziali di servizio per scope, nessuna credenziale per singolo file e nessun selettore aggiuntivo. |
| D-150 | `liveCatalog: true` richiede insieme il catalogo vivo in Semantic e i termini mancanti in MCP. |
| D-151 | `localKey: true` richiede tutte e sei le proprietà. Per usare la chiave nella pratica serve anche la politica di accesso per colonna. |
| D-152 | `columnAccess: true` abilita la scelta in Onboarding. Le colonne partono riservate. |

Le prove offline verificano parametri, riferimenti e proposte. Il sito verifica servizi, contenuto dei materiali, permessi effettivi e ordine di rilascio. Il piano non concede diritti THS.

### Diritti dei mandati senza servizio separato

**Per la persona.** Il consenso continua a riguardare un piano preciso. A ogni nuova emissione o ammissione Authorization consulta l'IAM per verificare la persona e i suoi ruoli e applica la politica attiva. La perdita dei diritti o una verifica incerta fermano l'avanzamento. Per passare da una versione all'altra serve un nuovo consenso.

**Prerequisiti.**

- Predisporre la versione di Authorization con migrazione V72, accesso al writer, policy ACTIVE e mTLS. Allineare installazione, issuer, ente, workload e client. Il Gateway deve verificare e firmare `auth_time`, `acr` e `amr` del consenso. Verificare UTC, scarto dal writer e lettura dell'orologio su entrambi i nodi. Per il Gateway serve Linux LP64 con `adjtimex`. Per Authorization verificare la sonda `kernel` con `/usr/sbin/adjtimex --print` in sola lettura.
- Usare un client IAM **confidenziale e dedicato**, distinto da piano, THS e workload. Abilitare `client_credentials` e introspezione autenticata con `client_secret_basic`. Verificare l'audience per la revoca. Limitare la visibilità alle persone autorizzate del realm e ai relativi ruoli effettivi. Servono solo le letture `GET {users-uri}/{sub}` e `GET {users-uri}/{sub}/role-mappings/realm/composite`. Escludere amministrazione del realm, scrittura, impersonazione e assegnazione di ruoli.
- Usare HTTPS con verifica del nome e un bundle IAM dedicato con radici di fiducia esplicite. Montare un file regolare dedicato in sola lettura, un solo valore ASCII stampabile senza spazi, massimo 4096 byte. Fornire solo il percorso. Richiedere risposte aggiornate senza cache, con le intestazioni temporali indicate sopra.
- Il soggetto deve corrispondere all'identificativo IAM della persona attiva. Proteggere gli attributi da modifiche da parte dell'utente. Ente e tipo di attore hanno un valore ciascuno, con attore `HUMAN`. Verificare al massimo 32 ruoli effettivi distinti. Se gli scope sono revocabili singolarmente, indicare l'attributo multivalore autorevole. Per la revoca da operatore servono client THS, ruolo corrente e scope di revoca verificato.

**Parametri.** Selezionare `"mandateMode": "LOCAL"` in entrambe le copie private. In M8 rimuovere da `references` i quattro riferimenti `rightsUrl`, `rightsCaFile`, `rightsCertFile`, `rightsKeyFile`, oltre a `authorizationRightsUrl` e `authorizationRightsSslBundle`. Inserire le chiavi sotto, ciascuna associata al nome distinto di una variabile. In CSV togliere `owners.rights`. In `properties.onboarding` usare il prefisso `ouf.authorization.analysis-mandate.` per `mode` uguale a `LOCAL` e per le stesse chiavi con valori testuali. Omettere del tutto `rights-uri` e `rights-ssl-bundle`, anche nella base. Il modo `EXTERNAL` richiede i riferimenti esterni ed esclude tutti i campi locali.

| Chiavi relative | Controllo prima della consegna |
|---|---|
| `local.tenant`, `local.plan-client`, `local.audience`, `local.revoke-scope` | Identità ASCII stampabili senza spazi, 1–512 caratteri. Stesso ente della pratica. Client piano e THS diversi dal workload. L'audience è quella della revoca. |
| `local.operator-role`, `local.probe` | Nomi di 1–128 caratteri in `[A-Za-z0-9_:./-]`. Sonda facoltativa, predefinita `kernel`. Una sonda nominata richiede il corrispondente bean `MandateClock.Probe` installato. |
| `local.freshness-ms` | Da 1 a 30000 ms per l'intera prova, inclusa l'attesa dei blocchi. |
| `local.keycloak.realm` | Da 1 a 128 caratteri in `[A-Za-z0-9._-]`, primo carattere diverso dal punto. L'issuer termina in `/realms/{realm}`. |
| `local.keycloak.token-uri`, `local.keycloak.introspection-uri`, `local.keycloak.users-uri` | Come l'issuer, HTTPS normalizzato con nome DNS, senza credenziali, query o frammento. Porta esplicita da 1 a 65535. I primi due sono distinti e contengono `/realms/{realm}/` nel percorso. Il terzo termina in `/realms/{realm}/users`. |
| `local.keycloak.client-id`, `local.keycloak.ssl-bundle`, `local.keycloak.secret-file` | Due identità con i limiti sopra e un percorso assoluto dedicato. Tenere separati il bundle IAM e quello del server. |
| `local.keycloak.tenant-attribute`, `local.keycloak.actor-attribute`, `local.keycloak.scopes-attribute`, `local.keycloak.tenant-claim` | Stesso formato del ruolo. Attributi distinti. Omettere `scopes-attribute` quando la revoca indipendente degli scope non è prevista. |
| `local.keycloak.timeout-ms`, `local.keycloak.max-bytes` | Da 1 a 10000 ms per richiesta, entro `freshness-ms`. Risposta da 512 a 262144 byte come limite configurato. |

**Ordine di accensione.**

1. Sospendere nuovi avvii e inoltri su tutte le repliche. Riconciliare le operazioni incerte nella versione di origine. Risolvere o revocare i mandati aperti con il titolare.
2. Verificare il profilo con il compilatore M8 e confrontare gli export. In `properties.gateway` fornire `--analysis-batch-contract` e `contract` entrambi uguali a `ouf.analysis.batch.installation.v3`, `localClock.mode` uguale a `linux-adjtimex` e `localClock.maxErrorMs` uguale a `"1000"`. Il listener riceve il numero 1000, entro i 2000 ms di `clockSkewMs`, e nessun blocco `rights`. Conservare `--include-analysis-batch-start`.
3. Predisporre insieme Authorization LOCAL, il bundle di firma v3 e il listener v3. Il selettore lascia invariato `batchOptIn`. Seguire l'ordine IAM, Authorization, MCP e Gateway indicato sopra. Riaprire solo dopo readiness e verifica di emissione, ammissione e revoca.

**Ritorno.** Sospendere di nuovo gli invii e riconciliare il lavoro con v3. Applicare il ritorno alla base spenta. Ripristinare insieme bundle di firma, listener v2 con `rights` e Authorization `EXTERNAL` con i due riferimenti esterni e senza `local.*`. Verificare la disponibilità del servizio esterno e la readiness prima di riaprire. Se mancano, mantenere M8 fermo. Conservare le prove e richiedere un nuovo comando con nuovo consenso, senza convertire o rifirmare i mandati.

### Catalogo vivo e termini mancanti

**Per la persona.** Con tutti i termini già pubblicati basta confermare la pratica. Se mancano una classe, proprietà o collegamenti disponibili nel mirror verificato, la persona autorizzata approva prima la pubblicazione condivisa in THS. Ogni lotto contiene al massimo 100 termini. Eventuali altri lotti vengono annunciati prima. La pratica prende il nuovo riferimento di versione e ripete i controlli, conservando le scelte ancora valide. Un termine assente anche dal mirror richiede un chiarimento o un'esclusione motivata e visibile. Nessuna colonna viene scartata in silenzio. Le pratiche confermate conservano versione, revisioni e significato.

**Prerequisiti.** Usare versioni compatibili di Semantic e MCP, con migrazioni per il rilascio durevole e la ripresa della pratica. Verificare mirror, file di catalogo e rilascio di base, insieme pubblicato, notifiche verso Onboarding e permessi THS per la pubblicazione. Il permesso sulle bozze CSV da solo non autorizza la pubblicazione.

**Ordine di accensione.**

1. Sospendere nuove pratiche e pubblicazioni. Conservare i file di base e riconciliare i lotti in corso.
2. Selezionare `"liveCatalog": true` nell'esportazione CSV. Fornire insieme `ouf.semantic.row-model.live-catalog` in `properties.semantic` e `OUF_ANALYSIS_CSV_MISSING_TERMS_ENABLED` in `properties.mcp`, entrambi con valore testuale `"true"`. Il piano li installa spenti e richiede entrambi nello stesso cambio. Una proposta parziale si ferma.
3. A ingressi chiusi, verificare prima il rilascio Semantic derivato dall'ultimo insieme `PUBLISHED`, poi la ripresa MCP sullo stesso riferimento. Riaprire solo con entrambi attivi. Ogni pubblicazione approvata fa avanzare l'epoca una sola volta, anche dopo un riavvio. Il catalogo installato continua a fornire versione di base e `valueMaps`. I file restano invariati.

**Ritorno.** Sospendere gli ingressi, riconciliare i lotti e le notifiche e applicare `rollback` a entrambi i moduli. Verificare entrambi i valori a `false` e il rilascio fissato da file prima di riaprire. Riesaminare le bozze incompatibili. Conservare pubblicazioni, riferimenti delle pratiche confermate e cronologia. Per i successivi piani predefiniti omettere il selettore e le due proprietà.

### Accesso per colonna (`columnAccess`)

**Per la persona.** Le proprietà di una nuova pratica partono riservate. Nella scheda THS la persona autorizzata può aprire singole proprietà ammesse, rivedere la scelta e confermare la revisione aggiornata. Può anche lasciare tutto riservato. Il RAW rimane riservato. La lettura delle proprietà riservate richiede un permesso esplicito. Il chatbot riceve solo il conteggio autorizzato. Esclusioni e codici tecnici restano fuori dalla selezione.

**Prerequisiti.** Qualificare insieme la politica `urn:ouf:csv:access:v1`, i permessi THS e i controlli di lettura. Provare una pratica interamente riservata e una mista con e senza permesso. Fermarsi davanti a dati personali o sensibili da chiarire. Il riferimento alla politica viene congelato nella pratica. I consumatori devono già riconoscerlo prima che Onboarding crei la prima pratica idonea.

**Ordine di accensione.**

1. Sospendere le nuove pratiche. Verificare nel Gateway la rotta THS `api/{challengeId}/access` e gli schemi CSV v2. Qualificare UDP per la lettura filtrata per proprietà e Ingestion per la corrispondenza fra etichette, RAW e consegna.
2. Verificare che Semantic accetti la classificazione riservata nel contesto CSV e che MCP riconosca `accessPolicyRef` nel pin e riprenda la revisione THS. Questi moduli non richiedono un altro interruttore per la politica.
3. Selezionare `"columnAccess": true` e fornire `ouf.onboarding.row-model.csv-column-access-v1` con valore testuale `"true"` in `properties.onboarding`. Solo Onboarding produce il nuovo formato. Il piano installa `OUF_ONB_ROW_MODEL_CSV_COLUMN_ACCESS_V1=false` come previsto da `application.yml`. Accendere il produttore dopo la verifica dei lettori e riaprire a cambio completo.

**Ritorno.** Sospendere le nuove pratiche, riconciliare le revisioni THS e completare o sospendere le pratiche dipendenti, comprese quelle con chiave tecnica. Applicare `rollback` e verificare il valore effettivo `false` in Onboarding. Mantenere i lettori compatibili, i pin e le restrizioni sui lotti esistenti. Nessuna riclassificazione retroattiva.

### Codice tecnico della riga (`localKey`)

**Per la persona.** Un codice può distinguere le righe del CSV senza diventare una proprietà pubblicata. La scheda distingue l'uso tecnico `LOCAL_KEY` dall'identificatore con significato verificato `IDENTITY`. La persona conferma il piano. Il codice tecnico non viene esposto come proprietà né usato per collegare oggetti.

**Prerequisiti.** Qualificare la stessa grammatica CSV v2, il manifesto MCP, la ripresa dei lotti e la compatibilità con i documenti storici. I selettori si possono pianificare separatamente. Per **usare** la chiave tecnica serve anche `columnAccess` su una pratica idonea. Onboarding verifica entrambi gli interruttori e l'idoneità registrata alla creazione (`RowCsvPractice`). MCP verifica la politica nel pin (`CSVBinding.allowsLocal`). Se si preparano entrambi i gruppi, qualificare prima tutti i lettori della politica a ingressi chiusi.

**Ordine di accensione.** Sospendere le ammissioni e riconciliare i batch in corso. Selezionare `"localKey": true` e fornire le sei voci sotto in `properties`, tutte con valore testuale `"true"`. Il piano le installa a `"false"`. L'accensione richiede un unico cambio completo. Una proposta parziale si ferma. Verificare nell'ordine indicato e riaprire solo dopo MCP.

| Ordine e modulo | Voce | Verifica |
|---|---|---|
| 1. `gateway` | `--csv-local-key` | Generare il pacchetto con `--include-row-model-v2` (`OUF_GATEWAY_INCLUDE_ROW_MODEL_V2`). Verificare grammatica CSV e compatibilità API. A spento omettere `--csv-local-key` dal comando. |
| 2. `udp` | `ouf.udp.deferred-visibility.csv-local-key-enabled` | Verificare CHECK, INSTALL, consegna, promozione e lettura. |
| 3. `ingestion` | `ouf.ingestion.mapping-bundle.csv-local-key-enabled` | Verificare compilazione, qualità, RAW e consegna. |
| 4. `semantic` | `ouf.semantic.row-model.csv-local-key-enabled` | Verificare valutazione e callback con il titolare del rilascio. |
| 5. `onboarding` | `ouf.onboarding.row-model.csv-local-key-enabled` | Verificare compilazione, THS, pubblicazione e recupero. |
| 6. `mcp` | `OUF_ANALYSIS_CSV_LOCAL_KEY_ENABLED` | Esporre la scelta solo a catena pronta. |

**Ritorno.** Fermare le nuove scelte, riconciliare gli esiti incerti e completare o sospendere i lavori pendenti. Se letture, pubblicazioni o riprese dipendono ancora dalla grammatica, conservare i lettori abilitati e rinviare il ritorno completo. Applicare `rollback` in ordine inverso, da MCP a Onboarding, Semantic, Ingestion, UDP e Gateway. Verificare lo spento e le impronte storiche. Conservare documenti, ricevute e decisioni senza convertire le chiavi. Per i successivi piani predefiniti omettere il selettore e le proprietà del gruppo tornato a spento.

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
assert plan["pending"] == {}

def checked_delivery(request):
    return csv_delivery(request["export"], request["phase"], request["proposed"])
```

In esercizio la richiesta va costruita da esportazioni indipendenti e revisionate. Non ricavare le osservazioni dal contratto. `python -B -m tools.row_model_profiles csv-check richiesta.json` confronta la richiesta chiusa `{export,phase,proposed}`. La funzione `checked_delivery` ripete il controllo prima di produrre qualsiasi frammento. I delta contengono esclusivamente righe ordinate `{name,before,after}`, con `null` per l'assenza. Ogni mismatch riporta il nome fidato della proprietà o la sezione chiusa. Custodire in privato le proiezioni, senza credenziali in chiaro.

1. **Installazione**. Rilevare la preimmagine effettiva del sottoinsieme gestito, compresi i default. `inherit` resta identico, `fixed` viene fissato al valore prescritto, `switch` è falso, `activate` è assente. Una funzione CSV già accesa ferma il piano. I nove campi MCP del mandato sono assenti, RUN rimane falso. Restano i servizi preesistenti, fra cui IAM, recovery ed execution UDP e firma di avvio Gateway. Predisporre i volumi permanenti. Conservare migrazioni e compatibilità di ritorno nei percorsi di rilascio titolari.
2. **Accensione**. `activate` confronta tutte e sei le proposte dalla base installata e spenta. I campi di attivazione entrano insieme agli interruttori. Una futura voce in `pending` blocca `activate` e `direct` sia in `pre_apply` sia al controllo A2.
3. **Rilascio diretto**. Con `direct: true` il piano calcola anche il passaggio da `before` alla destinazione in un rilascio per modulo. Fornire in `mcpReplicas.expected` l’elenco completo e univoco delle repliche e in `mcpReplicas.observed` le sole voci RUN e batch osservate per ciascuna, conservando eventuali duplicati. Servono RUN esplicitamente falso nella base e su ogni replica e nessuna voce batch. Se `mcpPlan` indica due fasi, seguire `install` e `activate`. La proposta collettiva diretta si ferma.
4. **Ritorno**. `rollback` inverte l’accensione fino alla base installata spenta. `restore` inverte il rilascio diretto fino a `before`, distinguendo valori assenti e falsi espliciti. L’identità riguarda le proprietà gestite. Restano i dati e i mount permanenti. Il ritorno al CID precedente usa il journal A2 e la compatibilità DB del piano originale.

Per MCP, Onboarding, Ingestion e UDP unire al profilo privato A2 la prova `csvV2` e il `configDelta` solo se presente. In ogni fase `csvV2.source` contiene la copia privata dell’esportazione normalizzata, con soli riferimenti ai materiali. A2 ricompila da questa copia l’intero frammento con la stessa funzione di Deploy e richiede l’uguaglianza esatta di fase, modo, impronte, delta e valori attesi. Un frammento ridotto o con la fase cambiata si ferma. Al delta si possono aggiungere soltanto i `binds` RO con SHA, che hanno approvazione propria. Conservare la stessa esportazione per le sei proposte. L’impronta lega i contenuti. La provenienza delle osservazioni resta affidata alla revisione del sito. Usare il pacchetto A2 della stessa revisione, che include il validatore e il contratto CSV. Non pubblicare i frammenti.

**Applicazione e mantenimento.** `csvV2.mode` vale `apply` quando il frammento porta il delta della fase. Vale `retain` quando la fase è già in servizio e cambia soltanto l’immagine. Dopo un’applicazione conservare nel profilo A2 il frammento applicato: il ritorno al CID precedente richiede il profilo esatto del piano approvato. Soltanto quando si prepara un successivo aggiornamento di sola immagine, sostituirlo con quello di `csv_retention(export, phase)`, usando la stessa esportazione e la fase raggiunta. Archiviare il profilo sostituito. Per tornare a un CID rilasciato con quel profilo, ripristinarlo prima del ritorno. Il mantenimento non contiene `configDelta` e conserva le directory in `csvV2.retained`. A2 verifica i valori effettivi sia sul container in servizio sia sulla nuova richiesta, oltre ai mount. Un mantenimento non può quindi accendere un modulo spento. La prima installazione con `module-install` rifiuta le fasi accese, che richiedono un predecessore osservato.

**Scadenze.** `policyUntil` e la data di idoneità si confrontano con l’orologio quando si compila una consegna `install`, `activate` o `direct` e di nuovo quando A2 ne calcola il piano da approvare. Un profilo scaduto si ferma con `CSV_ADMISSION`, prima di leggere Docker. L’applicazione del piano approvato non consulta l’orologio. `rollback`, `restore` e mantenimento si compilano e si applicano anche dopo la scadenza. I moduli conservano i propri controlli in esercizio.

Per Gateway in modo `LOCAL`, verificare anche `csv_gateway_preview` con i riferimenti e i valori privati M8. Consegnare separatamente il bundle e il listener. Semantic segue il percorso del proprio titolare. Se la base spenta coincide, non richiedere un rilascio di configurazione. Un mount mancante o diverso ferma il piano. I delta vuoti restano vietati. Conservare allowlist e radici del sito indipendenti.

Al plan e al ricalcolo A2 ricompone ENV e comando con i default immagine. Per i moduli Java verifica in ordine argomenti Spring, JSON applicativo, proprietà JVM, ambiente e alias espliciti dello YAML. Il gate esegue letteralmente `exec "$@"`. Solo gli argomenti applicativi successivi al JAR o alla classe principale forniscono opzioni Spring `--`. Le proprietà `-D` provengono dalle opzioni JVM prima del JAR e dalle variabili Java effettive (`JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`). `JAVA_OPTS` resta inerte. Sono ammesse le forme annidate e puntate del JSON. I conflitti riportano solo il nome gestito. Il controllo riguarda le sorgenti dichiarate nel CREATE. Non ispeziona configurazioni esterne o segreti. Restano i vincoli Flyway. Semantic riceve gli input dell'owner R3 B secondo D-146 e richiede la qualificazione R3 separata.

- Gateway riceve booleani JSON per `rowModelEnabled` e `rowModelV2Enabled` del listener M8. Le variabili CI ed ENV restano stringhe.
- MCP mantiene il canale pubblico su `owners.publicGateway`. Il gruppo privato ha endpoint HTTPS sul Gateway interno, CA, certificato e chiave. Senza le quattro variabili MCP usa il canale batch come in wt-105. Una configurazione parziale si ferma.
- Il picker riceve `internal-network` anche a riposo. Vale false per HTTPS e HTTP locale, true solo per il binding legacy HTTP su `ouf-apisix:9080`. Il percorso esatto resta quello di upload.
- Ingestion usa `exchange-gateway-url` per `handoff-read` sul solo host exchange. Si conserva il gateway interno storico per le altre chiamate.

## Versioni, ordine e ritorno del rilascio CSV

Questa sezione è l'unico elenco di ciò che resta da fissare. Stato del 17 dicembre 2026, prima dei merge.

### Ordine di installazione

UDP precede Onboarding e Ingestion. Semantic precede MCP. Il Gateway può essere installato prima o dopo Onboarding e Ingestion, perché l'intestazione sullo stato del lotto è facoltativa.

A2 impone le due precedenze quando il profilo contiene `csvV2` in una fase `install`, `activate` o `direct`, anche in modo `retain`. Il profilo privato di Onboarding e Ingestion dichiara UDP, quello di MCP dichiara Semantic:

```json
"releaseAfter": [
  {"module": "udp", "container": "<nome del container>", "imageId": "sha256:<ci.imageId del rilascio UDP>"}
]
```

Al plan e all'apply il container indicato deve essere in esecuzione con quell'immagine e il suo rilascio deve essere chiuso, altrimenti il rilascio si ferma con `RELEASE_ORDER/udp` o `RELEASE_ORDER/semantic`, prima di ogni effetto. Un candidato fermo al cancello (`GATED`) ha già nome e immagine nuovi ma non ha avviato il processo né migrato lo schema: per UDP A2 lo riconosce da `udp.lock` nel `journal` del profilo `udp` della propria policy, e senza quel profilo si ferma; per Semantic dai puntatori `forward`, `forward-stage`, `return` e `return-stage` nella radice di stato comune, presenti finché un avanzamento o un ritorno è aperto. Un prerequisito tornato indietro ha di nuovo l'immagine precedente e viene rifiutato. Il lock dell'host serializza le fasi, non l'intervallo al cancello: il controllo si ripete alla migrate, anche in ripresa, finché il segnale di rilascio (`release-signal.json`) non esiste. Se il campo manca o non nomina il modulo richiesto, l'esito è `RELEASE_ORDER_REQUIRED`. La lista vuota dichiara che il prerequisito si trova su un altro host Docker: A2 non lo può osservare e la verifica spetta a chi approva. Il controllo non si applica al ritorno né alla ripresa di un rilascio interrotto. Un profilo senza `csvV2` è controllato solo se contiene `releaseAfter`. Il ritorno segue l'ordine inverso e non è imposto da A2.

### Lettore UDP su ogni istanza

`ouf.udp.mapping-reader` deve valere il client UDP su tutte le istanze UDP. Un'istanza con un valore diverso o assente nasconde i CSV senza segnalare errori. L'esportazione elenca le istanze, quella che riceve la ricerca del chatbot e il valore proposto per ciascuna:

```json
"udpReplicas": {
  "expected": ["udp-exchange", "udp-search"],
  "search": "udp-search",
  "mappingReader": {"udp-exchange": "<client UDP>", "udp-search": "<client UDP>"}
}
```

`activate` e `direct` rifiutano l'esportazione senza `udpReplicas`. Sono dichiarazioni: prima dell'approvazione confrontare l'elenco con i container del sito e, dopo il riavvio, il valore effettivo di ognuno.

### Migrazioni e ritorno

| Modulo | Schema dopo il rilascio | Dove è fissato |
|---|---|---|
| UDP | `db/lot` V54 | [`expectedTail`](../profiles/row-model/udp-module-release.json), otto voci con checksum |
| Onboarding | V78 | ricavato dal JAR verificato |
| Ingestion | V34 | ricavato dal JAR verificato e mostrato nella review della migrazione |
| Semantic | V39 | `config/semantic-d080/pair.json`, da rigenerare (nei rami task-137 e task-149) |

Con Flyway 11.14.1 e PostgreSQL 17 l'inventario precedente di ciascun modulo è accettato sullo schema nuovo, senza migrazioni. Una riga storica alterata resta rifiutata. La prova riguarda la storia Flyway, non il funzionamento applicativo delle immagini precedenti.

Per Semantic il ritorno confronta la storia con l'inventario completo della coppia firmata, quindi accetta V39 con l'immagine a V33. V39 sostituisce l'indice univoco `discovery_one_probe_per_version` con uno non univoco. Il resto della coda aggiunge oggetti e colonne.

**Ripresa dopo il ritorno di Semantic (D-155).** Dopo un ritorno chiuso l'immagine è a V33 e la storia a V39. Il nuovo rilascio non allenta il prefisso: accetta le righe in più solo se nome e checksum di ogni riga della storia coincidono con l'inventario `target` del piano archiviato dell'andata tornata indietro (`last-closed`, `closed-transaction`, puntatore `forward`, con le impronte verificate), se la nuova immagine ha per quelle righe gli stessi nomi, checksum e SHA-256 e se per ognuna esiste il claim lasciato dall'andata, con la ricevuta coerente o ricostruibile come nella ripresa della coda. Altrimenti resta `FLYWAY_HISTORY_NOT_EXACT_PREFIX`. Il piano parte da quella storia: `sqlQueue` conta solo le righe mancanti, la proposta della nuova immagine non trova SQL pendenti, la ripresa al cancello e il ritorno successivo usano la stessa base.

**Ancora da fare nei libri R3.** Il libro dell'andata A ammette solo un'origine chiusa da un'andata (`closed-forward`, puntatore `completed-forward` senza `restored`). Dopo il ritorno N+2 l'origine è una `closed-transaction` con `restoredImage` e il percorso oggi termina. Servono: in `verify_row_transition` l'ammissione di questa origine per `forward-A`; in `--retire-return` e `validate_completed_forward` la prova di ritiro di un'origine ripristinata; per B dopo questa A, in `check_activation` e nella verifica di `closedA`, la base `rowDatabase` già avanzata. `pair.json` e `tools.semantic_pair` non cambiano: la coppia contiene già nomi, checksum e SHA-256.

### Da fissare dopo i merge

Usare il run `pull_request` verde che ha pubblicato l'immagine e la testa approvata. Un merge che cambia l'albero richiede una nuova immagine e nuovi valori.

| Modulo | Testa approvata | Da compilare |
|---|---|---|
| UDP | `2582f95` | campi `ci` del profilo privato, `oldImage` |
| Onboarding | `99e499f` | campi `ci`, `oldImage`, `releaseAfter` con l'immagine UDP |
| Ingestion | `d6a30ef` | campi `ci`, `oldImage`, `releaseAfter` con l'immagine UDP |
| Semantic | `e9eec83` | lato `target` di `pair.json`, qualifica D-080, quattro libri R3, `nextSuccessorImage` |
| MCP | `f2fe717` | campi `ci`, `oldImage`, `migrations` e `targetSchemaSha256`, `releaseAfter` con l'immagine Semantic |
| Gateway | `e5cabc0` | `sourceCommit`, `runId`, `artifactId` e `zipSha256` del pacchetto nuovo |

1. Compilare `ci` con `sourceCommit`, `sourceTree`, `pullRequest`, `runId`, `runAttempt`, `artifactId`, `zipSha256` e `imageId` dello stesso run.
2. Controllare che l'ultima migrazione di ogni immagine sia quella della tabella precedente. Se cambia quella UDP, aggiornare `expectedTail` e la sua prova.
3. `config/semantic-d080/pair.json` e `tools/semantic_pair.py` non sono in questo ramo: stanno nei rami `sprint-05/task-137-coppia-semantic` e `sprint-05/task-149-deploy-integrato`. Per Semantic portare `pair.json` a V39 partendo dalla coppia 47/48, che si ferma a V38. Nel lato `target` sostituire i dati CI e mettere `migrations: null`, poi eseguire `tools.semantic_pair`, che ricava l'elenco dal JAR. La voce nuova attesa è `V39__unattended_recovery.sql`, checksum `-1164679030`, SHA-256 `a0e48b585806605087a7cfa4ed0227f025e86edb70bb1f3adce8664f006692fe`. Ripetere D-080 e rigenerare i libri.
4. Per il Gateway usare solo il pacchetto del run nuovo. Nessun file di questo repository fissa il digest del precedente.
5. Aggiungere `releaseAfter` e `udpReplicas` dopo aver rilevato i container, reinstallare A2 dalla revisione finale e ricalcolare i piani.
6. Dopo UDP e Onboarding aggiornare il profilo del rinnovo dei certificati, che fissa le loro immagini.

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

La lettura del file originale usa lo scope OAuth `ouf.internal.object-storage.read` verso Onboarding. Il grant conserva la capability `ouf.object-storage.content.read`. Il banco indicato dall’owner ha verificato il controllo OWNER e la conferma per operazione fino alla lettura finale con Onboarding `5f002d9`, Ingestion `26832a6` e UDP `57ce87e`. Deploy non emette token né concede diritti THS.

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

Il profilo predefinito usa il contratto M8 v2. Le chiavi di firma distinte, i bundle TLS e le ACL restano affidati al [contratto M8](../profiles/analysis-mandate-d104/references.json). `rights-uri` e `rights-ssl-bundle` descrivono v2. Per v3 selezionare esplicitamente `LOCAL` come previsto da D-148. Il materiale Semantic comprende manifest, risorse, catalogo, release e chiave CSV binaria di 32 byte in custodia. Il profilo usa solo riferimenti. Il perimetro D-058 esclude dati d'installazione dagli esempi. La migrazione resta governata, incluso il doppio percorso Flyway UDP. Nessuna deduzione di funzionalità E2E dalla prova offline.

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
