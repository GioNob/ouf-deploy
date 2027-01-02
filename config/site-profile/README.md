# Profilo privato di installazione

Per la sezione facoltativa `openData` consultare la [tabella dei campi](../../docs/OUF_ROW_MODEL_PROFILES.md#compilazione-di-opendata) e il [profilo sintetico](../../profiles/row-model/open-data-settings.example.json).

[`ouf.site-profile.v1`](profile.schema.json) è la sorgente desiderata per un solo ente
e una sola installazione. Il custode seleziona il documento nel contesto privato.
Il profilo resta separato dalla baseline osservata, dal registro delle istanze,
dalla [proiezione IAM T2](../iam-profile/profile.schema.json) e dal rinnovo PKI.
In questo repository sono ammessi solo contratto, codice e casi sintetici.

## Lettura

Passare al [lettore](../../tools/site_profile/schema.py) il documento originale,
prima di qualsiasi sostituzione, conversione o deserializzazione in dizionario.

```python
from tools.site_profile import Invalid, read_profile

def load_private_source(private_path):
    try:
        return read_profile(private_path), None
    except Invalid as error:
        return None, {"code": error.code, "field": error.field}
```

`loads(data)` accetta byte UTF-8 senza BOM o testo già decodificato.
`validate(profile)` ricontrolla un oggetto in memoria e lo restituisce invariato.
Solo la lettura del JSON originale rileva chiavi doppie e forme numeriche vietate.
Il lettore non stampa il profilo, non accede all'ambiente, non segue riferimenti
e non interroga il sito. Il chiamante mantiene privati dati, percorso e traceback.

I percorsi partono da `$`. Una chiave di mappa diventa `*`, una proprietà
sconosciuta `?`, un indice parte da zero. Per esempio `OUT_OF_RANGE` su
`$.modules.*.readiness.port` individua la porta della sonda. Errori di lettura
e JSON malformato usano `READ_FAILED` e `INVALID_JSON` sulla radice.
I nomi pubblici dei campi seguono lo schema, anche quando contengono punti.

Nelle mappe `release.versions` e `iam.clients.*.claims` lo schema e il lettore
controllano i nomi delle credenziali, compresi quelli composti con `:`. Dopo la
verifica delle chiavi obbligatorie e della sintassi dei nomi, una chiave
di credenziale produce `INLINE_CREDENTIAL` sul percorso della mappa prima
del controllo dei valori. Per una normale chiave di componente con versione
malformata resta `INVALID_FORMAT` su `$.release.versions.*`.

Il controllo considera sia il nome composto sia ogni segmento separato da
`:`. L'ultimo termine `FILE` esenta solo il nome in esame. Per le chiavi
senza namespace che terminano in `Env`, il riferimento a una variabile
d'ambiente deve rispettare anche il formato del valore della mappa.
Il comando `python -B -m tools.site_profile.credential_schema` stampa
`$defs.credentialKeys.patternProperties` a partire dal vocabolario del
contratto. I test verificano che lo schema pubblicato sia allineato.

## Dati e ordine

- Le undici sezioni e `contract` sono obbligatori. Nessun valore di sito
  predefinito. Oggetti chiusi, chiavi uniche e tipi esatti, senza null.
  La versione è nel discriminatore `ouf.site-profile.v1`. Una modifica
  incompatibile richiede un nuovo contratto. `site.revision` è un intero
  positivo distinto dalle versioni di rilascio.
- Le mappe usano ID logici locali senza separatori di percorso. `secretRef`
  è riservato. Gli ID in `tenantIds`, `networkIds`, `dependsOn`, `endpointIds`,
  `databaseId`, `s3Id`, `clientId` e `volumeId` indicano le rispettive chiavi
  nella stessa installazione. Il `clientId` interno alla voce IAM è il nome
  effettivo del client. `claims` associa nomi logici a stringhe.
- L'ordine delle proprietà è irrilevante. Le liste di ID sono senza ripetizioni.
  Il lettore conserva l'ordine ricevuto. In generazione si ordinano per ID
  gli insiemi, preservando la sequenza di bind e profili Spring. Per i nuovi
  documenti deterministici si ordinano le chiavi per punto di codice e si
  scrive UTF-8 compatto senza BOM, escape ASCII superflui o newline finale.
- CPU in millesimi di core, memoria, disco e soglia CSV in byte, rinnovo in
  giorni, timeout e durata complessiva in secondi. Capacità, concorrenza,
  richieste in corso e tentativi sono interi positivi. UID/GID sono interi
  non negativi, i permessi di volume sono stringhe ottali. Porte da 1 a 65535.
- Un host dichiara runner, A2, capacità e percorsi assoluti. Il custode
  fornisce `seedRef` per VM da preparare. Reti, allocazioni, alias e flussi
  sono espliciti. Le mappe di allocazioni e alias e le liste di flussi,
  dipendenze, bind ed estensioni possono essere vuote se inapplicabili.
- Ogni endpoint separa `internalOrigin` (schema, host, porta eventuale)
  da `path` assoluto. Aggiungere `publicOrigin` se esposto e `hostId` per
  destinazioni gestite. Un listener richiede insieme host, indirizzo e porta.
  Niente credenziali incorporate, query o frammenti. IAM usa URL HTTPS.
  Fra host servono DNS instradabile, TLS e flussi ammessi.
- `release` vincola la distinta con riferimento e SHA-256 esadecimale
  minuscolo di 64 caratteri e il deploy con commit di 40 caratteri.
  La mappa `versions` richiede le tre chiavi `system` (sistema), `tools`
  (strumenti) e `image` (immagini infrastrutturali). Può contenere altri ID
  di componente. Ogni valore indica una versione che inizia con una cifra,
  eventualmente preceduta da `v` o `V` e qualificata con il nome del componente
  (per esempio `component:v3.0`), oppure un digest `sha256:` di 64 cifre
  esadecimali minuscole, anche nella forma `component@sha256:…`. Gli alias
  come `latest` e `stable` sono esclusi. La generazione deve verificare
  copertura e corrispondenza dei singoli componenti con la distinta approvata.

## IAM, PKI e binding

`keycloak-ouf` richiede il realm. Con `existing-iam` il custode indica il realm
quando applicabile e la fase operativa è in sola lettura. `providerId` è
esplicito. `features.t2` richiede `iam.t2ProfileRef` solo se acceso e lo
esclude se spento. La proiezione conserva schema e verifiche propri.

Per gli oggetti custoditi si usa la forma IAM `ref:` seguita da segmenti
logici non vuoti separati da `/`. I quattro riferimenti alle chiavi delle
autorità devono essere distinti. `secretRef` è previsto solo per client IAM
che ne hanno bisogno, accesso applicativo DB, S3 e bind privati. Il ruolo
di migrazione usa `migrationSecretRef`. Un bind sceglie esattamente una
sorgente fra volume e riferimento privato. Quest'ultimo richiede `ro`.
I campi file indicano il percorso di destinazione nel container. Solo root
sull'host destinatario materializza i file ammessi. Nessun contenuto segreto
in Git, profilo, ambiente, argomenti, piano, log o ricevute.

## Selezione dei moduli

Ogni istanza dichiara `module` ed `enabled`. Per una istanza spenta bastano
questi due campi. I dati eventualmente presenti rispettano gli stessi tipi.
Le istanze attive dichiarano collocazione, tenant, reti, dipendenze, container,
UID/GID, bind, sonda, limiti, ruoli endpoint e `settings`. Tutte richiedono
`listen`. Le prime quattro richiedono anche DB e `springProfiles`.

| Modulo | Altri collegamenti | Contenuto di `settings` |
|---|---|---|
| `udp` | S3 e client | Percorsi del catalogo storico e del manifesto griglie |
| `semantic` | `gateway` con provider abilitato | Interruttori schema.gov, worker, `mirror` e file del client solo con schema.gov |
| `onboarding` | `staging`, `semantic`, `udpIdentity` come rotte Gateway | File dei token e del cursore, soglia CSV e percorso di lettura staging |
| `ingestion` | Client e `gateway` | File chiave Gateway, file di attivazione, interruttore verticale |
| `gateway` | Client | Oggetto vuoto. I valori del bundle derivano dai dati tipizzati e dai binding |
| `mcp` | DB, client, `gateway`, `recovery`, `authorizationBundle` | File segreto OIDC e fingerprint, eventuale file URL DB |

I nomi ammessi sono quelli elencati nello schema. Non c'è una mappa libera
di variabili. Le origini, le identità e le porte si proiettano dai rispettivi
record. Gateway e MCP possono stare su host differenti. In `file-first`
schema.gov e worker sono spenti. Il booleano `mirror` è sempre esplicito nelle
impostazioni Semantic e ammette entrambi i valori. Con R3 spento sono esclusi
schema.gov e worker. La verticale spenta esclude l'attivazione in Ingestion.

## Generazione locale per host

Il custode seleziona gli ingressi privati e una directory temporanea con
accesso esclusivo, anche tramite ACL su Windows. Dalla radice del repository
eseguire il comando seguente con percorsi locali. Ripetere `--facts` per
ciascun host, compresi quelli senza moduli applicativi.

```console
python -B -m tools.site_profile generate --profile <profilo> --manifest <distinta> --facts <fatti-host> <sha256-fidato> --output <nuova-directory>
```

Il [generatore](../../tools/site_profile/generate.py) legge il profilo con
`read_profile`, poi la distinta e i fatti. Il percorso di uscita deve essere
libero e il genitore già presente. I file vengono scritti in una directory
temporanea sorella e pubblicati insieme con una rinomina. Su POSIX i permessi
massimi sono 0700 per le directory e 0600 per i file. Il comando termina con
0 in silenzio oppure 2 e un JSON `code` e `field` su stderr. Non interroga
il sito, non legge valori di credenziali e non esegue operazioni A2.

### Ingressi della generazione

Le due forme seguenti sono documenti locali chiusi per il calcolo C4.
Le [fixture sintetiche](../../tests/site_profile_fixture.py) mostrano la
costruzione con `approved`, `facts_by_host` e `ready`. I documenti nuovi
usano il formato deterministico descritto sopra. SHA-256 si calcola sui
byte canonici e si esprime con 64 caratteri esadecimali minuscoli. Nel profilo
si normalizzano gli insiemi, inclusi i flussi per origine, endpoint e protocollo.
Nella distinta l'elenco delle dichiarazioni conserva l'ordine del bundle.
Il digest degli oggetti nativi continua a seguire il rispettivo protocollo.

| Documento | Dati e controlli |
|---|---|
| Distinta `ouf.site-ci.v1` | `contract`, `manifestRef`, `deployCommit`, `packages`, `gateways`. Il riferimento, il commit e l'impronta coincidono con `release` del profilo approvato. Le due mappe coprono esattamente le istanze attive per tipo. |
| `packages.<instanceId>` | Solo `module` e `ci`. Per Java si usano `CI_COORDINATES` e `artifactPrefix` (facoltativo per Onboarding). Per MCP si usano `MCP_CI_COORDINATES` e `transportSha256`. Si applicano i controlli del [contratto CI](../../tools/module_release/contract.py). |
| `gateways.<instanceId>` | Il bundle ha un proprio `source` con `repository`, `workflow`, `pullRequest`, `runId`, `runAttempt`, `artifactId`, `zipSha256` e `sourceCommit`. `placeholders` contiene le dichiarazioni `name` e `type`. `services` associa il suffisso di `services.bindings.*` e `services.ports.*` all'ID di istanza destinatario. |
| Fatti `ouf.site-facts.v1` | `contract`, `installationId`, `revision`, `deployCommit`, `hostId`, `a2Ref` e `instances`. Un documento per host e una voce per ogni istanza attiva locale. Il pin è acquisito separatamente dalla fonte fidata. Un hash calcolato sul solo file ricevuto non ne prova la provenienza. |
| `instances.<instanceId>` | Solo `status` per `ABSENT` (assenza accertata) o `UNKNOWN` (osservazione pendente). Per `READY` aggiungere `hostId`, `instanceId`, `container`, `planSha256`, `receiptSha256`, `nativeReceipt` e `observed` con `cid`, `imageId` e `frameSha256`. |

Il pin A2 presuppone che il custode abbia verificato l'origine dei fatti,
il journal e le eventuali firme. Per il primo READY si conserva in
`nativeReceipt` il testo UTF-8 esatto della [ricevuta di creazione](../../tools/module_release/install_operation.py).
Si verifica il digest dei byte originali, poi operazione, stato, esito HTTP,
piano nativo e corrispondenza delle tre identità osservate. Nessuna
ricostruzione delle firme o del job. I fatti possono attestare un'immagine
precedente diversa da quella candidata. La distinta vincola le coordinate
approvate per il calcolo. Prima dell'uso restano obbligatorie le verifiche
native dell'editore, del run, dello ZIP e delle immagini.

### Lotto privato e fasi in attesa

`preliminary.json` contiene `hosts` per ID, `plan` e `preliminarySha256`.
Il piano è sempre `PLANNED` con `applicable=false`. `inputs` lega profilo,
distinta, commit e impronte A2. `projectionsSha256` individua i singoli
documenti, anche per istanza. `configSha256` è il digest di questa mappa.
`preliminarySha256` è il digest di `plan`. Nessuno dei due sostituisce
il digest del piano nativo approvato. A ogni variazione rigenerare il lotto.

Solo i file `transport/<sha256>.json` sono destinati al runner, uno per
pacchetto distinto. L'impronta è indicata in `projectionsSha256.<hostId>.transport`.
Il bundle Gateway segue il proprio percorso di rilascio. Il piano complessivo,
le proiezioni e i riferimenti di custodia restano al custode.

| Proiezione per host | Significato e limiti |
|---|---|
| `policy`, `iam`, `pki` | Inventario, percorsi e A2 locale, reti e storage. Il DB è osservato dall'A2 dell'endpoint DB. Client e tenant dei consumatori locali, modalità `MANAGED` o `READ_ONLY`. I certificati sono indicizzati per ID dell'endpoint servito. I SAN richiesti derivano dal nome TLS e dalle origini. |
| `modules` | Solo con `ABSENT` si genera `install`. Con `UNKNOWN` o `READY` resta `desired`. Il file Spring è l'unico bind privato ro con suffisso `.properties` libero da altri ruoli. La password resta un riferimento in `privateProperties`. I file dei token Spring restano espliciti. La destinazione OIDC MCP resta in `deferredEnv` in attesa di ammissione nativa. |
| `gateway` | Per ciascun bundle, `values` contiene solo i parametri dichiarati e derivabili, con porte intere, URL, identità e riferimento al segreto del client. I parametri senza sorgente univoca restano in `pending` con tipo dichiarato. I limiti restano tipizzati accanto ai valori in attesa del raccordo con i parametri del bundle. |
| `release`, `restart` | Solo per READY confermati. Per l'immagine successiva `oldImage` proviene da `observed.imageId`. `cid` identifica il container. Il riavvio conserva le dipendenze, la sonda e la prova precedente. |

`pending` distingue la policy A2 di 06,
i profili nativi e i binding di 22, Flyway di 23, editore e migrazione MCP
di 24 e riavvio di 30. R3 resta separato. Per T2 si conserva il riferimento
alla proiezione IAM privata quando previsto. Il generatore non produce una
ricevuta C6 e non trasferisce autorizzazioni.

### Controlli prima della consegna

Sia `build` sia `generate` applicano i [controlli incrociati](../../tools/site_profile/validate.py)
e i [controlli dei consumatori](../../tools/site_profile/consumers.py). La fase
predefinita `--phase preliminary` produce il lotto privato. Chiedere
`--phase install`, `release` o `restart` termina con `PHASE_DEFERRED` su
`$.phase`. Nessun errore di validazione apre la directory di staging.
Per ripetere la verifica scegliere una nuova destinazione e conservare il lotto precedente.

Nel piano, `order` ordina le istanze attive per dipendenze in modo deterministico.
`checks.crossValidation` vale `VERIFIED` solo se tutte le verifiche applicabili
riescono. `checks.instances` elenca per istanza i controlli superati in
`verified` e i vincoli ancora aperti in `deferred`. Restano da consultare anche
i `pending` degli host e dei bundle. L'impronta preliminare copre ordine ed esiti.
Un rifiuto restituisce solo codice e campo strutturale.

- Il grafo usa `dependsOn`. Per host si sommano CPU e memoria richieste.
  Il profilo dichiara la capacità disco ma non quantifica lo spazio richiesto.
  Etichette e nomi dei runner, nomi DNS degli host e riferimenti A2 sono univoci.
  La verifica del runner effettivo compete ad A2.
- Una porta è in conflitto se coincide anche l'host e gli indirizzi di ascolto
  coincidono o uno è generico. Le subnet sullo stesso host sono disgiunte.
  Il listener di un modulo usa la propria assegnazione o un indirizzo generico.
  Un listener infrastrutturale può usare un indirizzo generico o un indirizzo
  utilizzabile della subnet libero da assegnazioni ai moduli. Più listener
  infrastrutturali possono condividere quell'indirizzo su porte diverse.
  Un IP letterale in `internalOrigin` deve coincidere con il bind gestito.
  Con bind generico si verificano l'assegnazione e la raggiungibilità sulla
  rete dell'IP indicato. Gli alias Docker dichiarati nella topologia valgono
  solo sulla rete condivisa, anche per rotte senza `hostId`.
  Anche per issuer, JWKS,
  introspezione e token, ogni modulo con client IAM deve poter risolvere
  l'eventuale alias in una delle sue reti senza ambiguità.
  Dichiarare ogni flusso remoto
  sulla rete del listener destinatario, indicando host sorgente, ID della
  singola rotta e protocollo. Le rotte gestite senza listener condividono
  host e origine con il listener oppure usano un nome alternativo coperto
  dal certificato dello stesso listener TLS univoco. Se manca `hostId` e
  l'origine coincide con un listener gestito, si richiede una corrispondenza
  univoca e si verificano host, flusso, DNS, SAN, CA e protocollo.
  Il confronto usa protocollo, nome normalizzato e porta effettiva. Per
  distinguere le destinazioni MCP si confronta anche il percorso.
  Risoluzione effettiva, catene TLS e connessioni restano prove operative.
- Gli ID tenant delle dipendenze devono coprire quelli del consumatore.
  Le risorse condivise richiedono lo stesso insieme di tenant. Quando presenti,
  `tenant` e `tenant_id` nei claim indicano il tenant assegnato, `iss` e
  `aud` devono coincidere con issuer e audience dichiarati. Listener PostgreSQL
  risolto, nome del database e schema identificano la risorsa anche se cambiano
  l'ID logico o il nome DNS. Per S3, isolamento e collisioni usano il bucket
  insieme al listener risolto o, per destinazioni esterne, all'origine
  normalizzata con porta effettiva.
  Il produttore di una directory condivisa usa `rw`, UID e GID del volume.
  Per ogni lettore `ro` sullo stesso host si applicano i vincoli di `dirRo`.
  La directory deve appartenere a root o all'UID del lettore, consentirgli
  lettura e attraversamento per proprietario o gruppo e vietare la scrittura
  a gruppo e altri.
  Le radici sono distinte e i percorsi dei volumi sono loro discendenti.
  La custodia effettiva dei file richiede la verifica locale al momento dell'uso.
- I controlli nativi coprono trasporto, ambiente e file ro, campi della
  richiesta Gateway, nomi e sonde del riavvio e, se presente, il profilo T2.
  Per la selezione dell'artefatto il prefisso predefinito è ammesso solo per
  Onboarding senza `publisherFormat` e con schema diverso da quello Semantic.
  Le proiezioni di 02 non contengono ancora tutti i dati per approvare i
  profili installazione, rilascio, amministrazione Gateway e riavvio.
  Restano differiti il binding OIDC MCP in 22 e l'ammissione del formato
  editore MCP e della migrazione in 24. Conservare il formato dell'editore.

Con `features.t2` attivo aggiungere al comando
`--t2 <ref> <profilo-iam> <sha256-iam> <binding-gateway> <sha256-binding>`.
Il riferimento coincide con `iam.t2ProfileRef`. Il custode fornisce i due
documenti privati e le impronte fidate ottenute con `tools.iam_profile.profile.digest`.
Il secondo documento contiene solo `gatewayAudience` e `scopeByAction`.
Il lettore IAM verifica anche grant, sessioni e limiti. Si confrontano poi
installazione, provider, fiducia, origine Gateway e client MCP con il sito.
`checks.t2` registra le due impronte e l'esito, oppure `DISABLED` senza ingressi.
Resta pendente la qualifica operativa di 27.

## Limiti della verifica e prove

Lo schema è JSON Schema 2020-12 con soli riferimenti interni. Verifica la
forma degli indirizzi IPv4 e IPv6, i relativi prefissi CIDR e le etichette
DNS nelle URL. Il lettore ricontrolla indirizzi e URL con la libreria standard,
rifiuta i CIDR con bit host impostati e verifica la forma lessicale dei numeri
e la distinzione delle chiavi PKI.
Il task 03 verifica esistenza e coerenza dei riferimenti, grafo, collisioni,
isolamento, radici e destinazioni dei bind, TLS e compatibilità delle proiezioni
native. Una lettura riuscita non autorizza alcuna operazione.

Dalla radice, con la sola libreria standard di Python, eseguire

```console
python -B -m unittest discover -s tests -p "test_site_profile_*.py"
python -B -m unittest discover -s tests -p "test_module_install_frame_spec.py"
python -B -m unittest discover -s tests -p "test_platform_restart.py"
python -B -m unittest discover -s tests -p "test_module_install.py"
python -B -m unittest discover -s tests -p "test_iam_profile_t2.py"
```

Le [fixture](../../tests/site_profile_fixture.py) costruiscono in memoria V1
in IPv6 per i SAN del Gateway e in IPv4 per i controlli nativi del frame,
V2 con MCP separato e poi anche DB remoto, e V3 con entrambe le modalità IAM.
`schema_cases()` nei [test](../../tests/test_site_profile_schema.py) espone
coppie documento ed errore atteso (`None` per i validi) per il confronto con un
validatore indipendente. Per ripetere il confronto offline con PowerShell 7
e `Test-Json` compatibile con il draft 2020-12, usare solo il corpus sintetico.

```powershell
$schema = Get-Content -Raw config/site-profile/profile.schema.json
$count = 0
$bad = 0
@'
import json, sys
sys.path.insert(0, "tests")
from test_site_profile_schema import schema_cases
for document, error in schema_cases():
    print(str(int(error is None)) + json.dumps(document))
'@ | python -B - | ForEach-Object {
    $expected = $_[0] -eq '1'
    $actual = Test-Json -Json $_.Substring(1) -Schema $schema -ErrorAction SilentlyContinue
    $count++
    if ($actual -ne $expected) { $bad++ }
}
if ($LASTEXITCODE -ne 0 -or !$count -or $bad) { throw "Confronto fallito ($bad/$count)" }
"Documenti concordi $count"
```

Per [D-065](../../docs/CONFIGURATION_REGISTER.md#profilo-privato-di-installazione)
le prove sintetiche coprono formato e rigenerazione. V4 verifica il rifiuto
prima della scrittura. V5 documenta localmente la deriva degli ingressi
per PET-gateway-012, da provare in esercizio. Il confronto locale
V5 tra API e CLI integra l'evidenza CI di PET-gateway-081 sulla rigenerazione
del bundle. PET-authorization-033 (SEC-14) richiede
in esercizio evidenza depurata congiunta sui riferimenti nel DB e nelle risposte
di configurazione. Il test locale e la CI del lettore non chiudono il PET.
