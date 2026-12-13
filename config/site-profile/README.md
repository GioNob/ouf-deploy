# Profilo privato di installazione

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
python -B -m unittest discover -s tests -p "test_site_profile_schema.py"
python -B -m unittest discover -s tests -p "test_iam_profile_t2.py"
```

Le [fixture](../../tests/site_profile_fixture.py) costruiscono in memoria V1,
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
la rilettura sintetica copre il formato. PET-authorization-033 (SEC-14) richiede
in esercizio evidenza depurata congiunta sui riferimenti nel DB e nelle risposte
di configurazione. Il test locale e la CI del lettore non chiudono il PET.
