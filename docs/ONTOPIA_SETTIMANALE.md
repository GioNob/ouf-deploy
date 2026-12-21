# OntoPiA settimanale · D-162 · R-111

## Attivazione sul sito

Il workflow parte il martedì alle 03:17 UTC e accetta anche il lancio
manuale dal ramo predefinito protetto. L'unica approvazione prevista da
D-162 è il merge. Il runner avvia esclusivamente l'unità installata.
Non scarica il codice della branch con privilegi e non riceve il profilo.

1. Installare la revisione revisionata di `tools` in sola lettura, con
   Python ≥ 3.11, Git, psql e il JDK della release Semantic. Compilare il
   ponte contro le classi **della stessa release**, comprese le dipendenze
   Jackson e Jena. Usare classi e librerie estratte, fuori dal checkout dati.

   ```sh
   javac -cp "$SEMANTIC_CP" -d "$BRIDGE" "$TOOLS/privileged_executor/OntopiaWeeklyCheck.java"
   ```

2. Configurare il profilo locale sotto descritto e l'unità oneshot.
   Parametrizzare i segnaposto tra parentesi angolari in fase di installazione.
   L'identità di servizio dedicata dispone soltanto delle operazioni descritte.
   Credenziali e TLS provengono dal servizio locale già qualificato.
   Usare il gruppo di sola lettura del mirror e directory snapshot con
   ereditarietà del gruppo. Tenere stato e profilo privati sul filesystem locale.

   ```ini
   [Service]
   Type=oneshot
   User=<identità>
   Group=<gruppo>
   EnvironmentFile=<ambiente-libpq-e-runtime>
   UMask=0077
   PrivateTmp=true
   TimeoutStartSec=<limite-operazione>
   ExecStart=<python> -I -B <tools>/privileged_executor/ontopia_weekly.py <config>
   ```

3. Installare anche una seconda unità identica con `--recover` in coda a
   ExecStart, `SuccessExitStatus=10` e `ConditionPathExists=<stateDirectory>/pending.json`
   nella sezione Unit. Abilitare al boot il relativo timer. La condizione
   impedisce aggiornamenti extra e il lock esclude operazioni concorrenti.

   ```ini
   [Timer]
   OnBootSec=30s
   OnCalendar=*-*-* *:*:00
   AccuracySec=5s
   Unit=<unità-recupero>
   [Install]
   WantedBy=timers.target
   ```

4. Dal profilo di installazione valorizzare le variabili Actions
   `ONTOPIA_RUNNER_LABEL` e `ONTOPIA_UNIT` (nome completo della prima unità).
   Sudoers autorizza solo `/usr/bin/systemctl start <unità>` esatto.
   Mantenere il lock locale comune agli altri cambi di frame e il gruppo
   Actions delle operazioni privilegiate. Nessun input libero al dispatch.

## Configurazione privata

Esempio da parametrizzare. I tempi sono secondi. I percorsi sono assoluti.
Il classpath contiene il ponte e SEMANTIC_CP separati dal separatore di sistema.

```json
{
  "repository": "<URL Git HTTPS pubblico senza credenziali>",
  "classpath": "<classpath installato>",
  "profile": "<profilo JSON attivo>",
  "snapshotRoot": "<directory versioni>",
  "stateDirectory": "<directory journal>",
  "lock": "<file lock esistente>",
  "databaseOid": "<OID decimale>",
  "maxSeconds": 60,
  "operationSeconds": 45,
  "downloadSeconds": 120,
  "buildSeconds": 600,
  "commands": {
    "usage": ["<esportatore>"],
    "calculate": ["<calcolatore>"],
    "probe": ["<sonda>"],
    "stop": ["<arresto>"],
    "stage": ["<preparazione>"],
    "start": ["<avvio>"]
  }
}
```

Il file attivo deve essere un JSON modificabile dal servizio, privato 0600,
senza link, con chiave `ontopia` conforme a `mirror_binding`. Il percorso
deve essere visibile anche da Semantic. Il cambio sostituisce solo
`ontopia.snapshotDirectory` e `ontopia.manifestSha256`. L'avviatore li
proietta in `OUF_ONTOPIA_SNAPSHOT_DIRECTORY` e `OUF_ONTOPIA_MANIFEST_SHA256`,
con `OUF_ONTOPIA_MIRROR_ENABLED=true` e policy `MIRROR_THEN_NATIONAL`
invariata. Non puntare a book firmati o claim A2 consumati.

### Contratto degli adattatori locali

Gli eseguibili sono dipendenze del sito da associare e qualificare. Questo
repository non espone un'interfaccia universale per il riavvio di Semantic,
l'inventario delle pubblicazioni o la THS. Ogni comando è un vettore argv
senza shell. Legge JSON da stdin (`null` salvo calculate), restituisce solo
JSON su stdout, fallisce con exit diverso da zero. Stop, stage e start
devono essere idempotenti, serializzati e riconciliare anche timeout ambigui.

| Comando | Risultato e verifica |
|---|---|
| usage | `{"complete":true,"publications":[],"rules":[]}` da una lettura coerente. Ogni elemento ha `id`, `release` e `uris` (lista di URI di classe, proprietà, range, vocabolario o concetto). Solo riferimenti, nessun valore sorgente. |
| calculate | Riceve il binding candidato e calcola `configurationDigest` con il calcolatore locale della release e i materiali effettivi. |
| probe | Lettura del processo vivo e ricerca effettiva sul mirror. Restituisce `discovery:true`, `manifestSha256` adottato e `configurationDigest`. La sola riserva nazionale non soddisfa la prova. |
| stop | Arresto governato della coorte con verifica `{"workersStopped":true}`. |
| stage | Prepara la coorte dietro il gate sul profilo corrente. Misura nuovamente `configurationDigest` e `manifestSha256` e attesta `workersStopped:true`. |
| start | Rilascia il gate dopo ACTIVE e risponde `{"started":true}`. |

## Sequenza, prove e incidenti

Si confronta HEAD con il commit del manifesto fissato. A parità finisce
senza clonare. Il clone superficiale deve confermare lo stesso commit.
`OntopiaSnapshotBuilder` verifica i blob Turtle e produce resources.json e
manifest.json v1 in una directory nuova. Si confrontano SHA-256 dei byte
grezzi e pin del builder. Il ponte esegue `OntopiaSnapshot.read` e costruisce
`OntopiaIndex` per entrambe le versioni, inclusi i controlli sui conteggi e
sui legami dei concetti di vertice.

La prova privata `<id>.impact.json` confronta URI e tipo, ignora i soli
campi di provenienza del file e include nel vocabolario le modifiche ai
concetti. Il consumatore THS del sito legge `thsReview` solo alla comparsa
di `<id>.installed`, deduplicando per id. Nessuna riscrittura di pubblicazioni,
regole, deleghe o valori irrisolti. I file `.returned` identificano i tentativi
annullati. Proteggere anche le copie integrali `.old` e `.new` del profilo.

D-141 usa status, command e same_drain di semantic_discovery_drain con
psql in modalità ON_ERROR_STOP. Prima attende fino a maxSeconds che
Semantic termini il lavoro corrente. BEGIN congela i produttori e conferma
DRAINED sotto lock solo se la quiete V33 è completa. Se c'è lavoro pendente
la transazione torna indietro e l'aggiornamento salta la settimana.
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
Se GitHub Actions non genera affatto il run, nessun workflow può registrare
l'incidente durante il disservizio. Serve osservazione esterna dello scheduler.

## Verifiche residue in sola lettura

Controllare versione e firme delle funzioni V33, OID, lock comune, profilo,
mount, diritti, classpath, unità e timer, configurazione dei sei adattatori,
consumatore THS e disponibilità del runner. Confrontare pin attivo, stato
del frame e risposta del mirror. Il checkout Semantic consultato arriva a
V32. Le prove locali simulano Java, psql, rete e sito. Non dimostrano un
cambio reale o il recupero sotto carico.

```sh
python -m pytest -q tests/test_ontopia_weekly.py tests/test_semantic_discovery_drain_materials.py
```
