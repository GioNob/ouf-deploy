# Sprint 03 · task-d107-v40-fix · PR #299

## Esito

L'installer A2 verifica due sequenze. Il profilo T2 conserva l'andata 41 e
il ritorno D-080 42. Il profilo con `r3QuotaBooks` conserva la 41 T2 e
richiede l'andata quota 42 e il ritorno quota 43. Per entrambi l'installer
controlla tutti i ruoli contigui, i blob Git, lo SHA dei book e il commit
sorgente. Per i book sigillati confronta anche operazione, sequenza e
SHA del manifesto con la consegna corrispondente. La procedura indica
come ricavare i pin quota da blob approvati. [Procedura D-107](OUF_SEMANTIC_PROVIDER_QUOTA_D107.md#profilo-privato-a2-della-finestra)

## Censimento

| File e riga | Vincolo e decisione |
|---|---|
| `scripts/install-ouf-a2.py:117–122` al commit di partenza | Il campo `semanticT2Base` imponeva `last == 42`. Sostituito dal profilo T2 o quota con testa esatta, insieme completo dei ruoli e convalida separata delle due famiglie. [Installer](../scripts/install-ouf-a2.py#L163) |
| `scripts/install-ouf-a2.py:165–173` al commit di partenza | La verifica del manifesto riconosceva solo il book T2. Ora la famiglia del book deve coincidere con quella attesa per il ruolo. Il controllo include il comando del wrapper e la consegna quota. [Verifica dei book](../scripts/install-ouf-a2.py#L79) |
| `tools/privileged_executor/runbooks.py:126–141` al commit di partenza | 41 e 42 ricevevano i binding T2 per issue/upgrade e per la lettura del probe. Il binding volatile D-042 copriva 40/41/42. La 42 usa questi binding solo nel profilo T2. Nel profilo quota 42 e 43 usano il percorso R3 previsto dal controller D-107. [Esecutore dei book](../tools/privileged_executor/runbooks.py#L125) |
| `ops/vps/r3-operate.sh:226–232` e `ops/vps/c-probe.sh:225–253` | I wrapper condivisi ricevono i binding D-042 e dell'osservazione dal chiamante. Il controllo della testa parte dall'autorizzazione e dagli input, con selezione per ruolo nell'esecutore. [Operate](../ops/vps/r3-operate.sh#L226) · [Probe C](../ops/vps/c-probe.sh#L225) |
| `tools/privileged_executor/pipeline.py:82–92,178–181,493–549,838–840` | L'eccezione T2 parte dalla 40 D-115. La testa corrente è letta dalla catena e il ritorno composto verifica la catena relativa, i CID, l'acceptance e il journal. Il piano Semantic rifiuta i ruoli issue/upgrade quota, il cui contratto richiede gli input della finestra. Dopo il ritorno quota, il percorso composto richiede book per la testa successiva. [Pipeline](../tools/privileged_executor/pipeline.py#L178) |
| `tools/activation_preflight/installation.py:46–56` | Verifica di contiguità dei ruoli con testa derivata dai binding. Accetta la geometria di entrambe le sequenze. La verifica di blob e famiglie risiede nell'installer. [Preflight](../tools/activation_preflight/installation.py#L46) |
| `tools/semantic_provider_r3/semantic_t2.py:17–26,40–62` e `scripts/semantic-t2-r3-book.py:48–49,120` | Il book T2 storico vincola selezione 41 e ripristino del CID originario alla 42. I vincoli di selezione e composizione restano nel book T2 storico. La quota usa un controller distinto. [Composizione T2](../tools/semantic_provider_r3/semantic_t2.py#L17) · [Wrapper T2](../scripts/semantic-t2-r3-book.py#L120) |
| `tools/semantic_provider_routes/quota_migration.py:22–24,111–145,238–250,331–365`, `tools/semantic_provider_r3/adapter_transition.py:38–53,81–114` | Restano i vincoli quota sul predecessore 41 e sui ruoli 42/43 con binding del predecessore e della finestra. Il controller verifica la successione e il ripristino. Resta il gate g3. [Quota](../tools/semantic_provider_routes/quota_migration.py#L111) · [Transizione R3](../tools/semantic_provider_r3/adapter_transition.py#L81) |
| `scripts/semantic-provider-quota-r3-book.py:27–38`, `ops/vps/r3-quota-v40.sh:6–9,27–31`, `ops/vps/r3-issue-v40.sh:7–12`, `ops/vps/r3-upgrade-v40.sh:7–12` | L'ingresso D-107 consente issue/upgrade 42/43 e verifica la consegna. I wrapper v40 delegano al medesimo controller. La procedura root resta l'ingresso operativo quota. [Ingressi quota](../ops/vps/r3-quota-v40.sh#L6) |
| `scripts/pin-semantic-t2-a2.py:14–18,48–89` | Il preparatore T2 produceva solo i ruoli fino a 42. `--quota` parte dal profilo T2 completo e richiede i commit artefatto di tutti i ruoli 42/43. Mantiene i pin fino a 41 e l'installer deriva i percorsi installati. [Preparatore](../scripts/pin-semantic-t2-a2.py#L48) |
| `scripts/gen_r3_runbook_delivery.py:60–67,296–303,333–342,375–401` | La selezione del renderer ordinario escludeva 41/42/43 per numero. Ora seleziona per blocco di consegna ordinaria. I renderer sigillati mantengono le proprie sequenze e i propri file di pin. [Generatore](../scripts/gen_r3_runbook_delivery.py#L60) |
| `scripts/gen_r3_v40_window.py:127–134` e `scripts/prepare-r3-v40-window.py:348–373,844–860` | D-115 conserva 39→40 con ritorno 41, la prenotazione delle directory e la verifica della testa. Questi sono controlli della finestra D-115 precedente. [D-115](../scripts/prepare-r3-v40-window.py#L348) |
| `.github/workflows/semantic-provider-d107.yml:63–84` e `.github/workflows/g3-vm-qualification.yml:10–11` | Il job quota genera 42/43. Lo scenario VM T2 verifica 40→41→42. Entrambi mantengono il proprio contratto. [Quota CI](../.github/workflows/semantic-provider-d107.yml#L63) · [T2 VM](../.github/workflows/g3-vm-qualification.yml#L10) |
| `.github/workflows/semantic-a2-cutover.yml:3–54`, `.github/workflows/semantic-release-artifact-transport.yml:16–37`, `.github/workflows/r3-v40-adapter-transport.yml:26–51` | I dispatch legano review, revisione, coordinate CI e artefatti. La scelta della testa appartiene all'esecutore e al profilo. La CI dell'esecutore ora include tra i trigger il preparatore, il generatore e il launcher quota. [CI A2](../.github/workflows/privileged-executor-native.yml#L8) |
| `ops/vps/r3-runbook-pins-v41-v42.json:2–16` e `releases/storage-functional-status-20261107.json:8–33` | La 42 T2 resta legata ai blob storici del commit artefatto `3ebfbf25`. Per D-107 si usano il manifesto e i pin prodotti da `--quota`. Il registro descrive entrambe le linee. [Pin T2](../ops/vps/r3-runbook-pins-v41-v42.json#L2) · [Registro](../releases/storage-functional-status-20261107.json#L8) |
| `releases/provider-r3-v40-adapter-controllers.json:2–27`, `releases/provider-r3-v40-adapter-d115-handoff.json:27–35`, `releases/provider-r3-v40-adapter-sources.json:2` e `releases/r3-v40-adapter/build-inputs.json:2` | Sono pin di sorgenti, controller, immagini e ricevute D-115. Il riferimento alla testa 39 riguarda la CREATE della consegna D-115. I pin pubblicati conservano quei byte. [Handoff D-115](../releases/provider-r3-v40-adapter-d115-handoff.json#L27) |
| `tests/fixtures/r3-g3-candidate-source-sha256.json:28` | Registrato il digest candidato di `quota_migration.py` del commit `70a2abde`. Il test dei runbook continua a verificare anche la consegna storica contro il suo commit sorgente. [Sigilli candidati](../tests/fixtures/r3-g3-candidate-source-sha256.json#L28) |

## Verifica offline

- Installazione del profilo T2 con i quattro blob storici effettivi e
  reinstallazione nello stesso albero di prova con i quattro book quota
  generati da Git locale. L'installer scrive nel filesystem di prova.
  Sono simulati la custodia root, i blob generici di fixture, il commit
  dell'installer e i controlli sudoers di sistema. [Prova di installazione](../tests/test_privileged_executor_install.py#L525)
- Rifiuti verificati per profilo quota assente, base T2 assente, testa
  oltre 43, ruolo mancante, 42 T2 al posto della 42 quota, manifesto errato
  e sequenza errata con il digest del blob aggiornato. [Prove negative](../tests/test_privileged_executor_install.py#L544)
- Verificato l'ambiente di start/probe e il rifiuto del dispatch Semantic
  dei book quota. [Prova dell'esecutore](../tests/test_privileged_executor_runbooks.py#L73)
- Generati localmente i quattro wrapper quota. Verificati sintassi Bash,
  SHA dei wrapper e tutti i digest della consegna. Passano le suite
  runbook R3, book T2, migrazione e CREATE D-107 sui casi portabili.
- Regressione dell'esecutore su Windows con 192 test passati e 9
  saltati. Il test di parità YAML del workflow è escluso perché
  `PyYAML` manca nel runtime locale. Anche la suite di preflight resta
  da eseguire con `pytest` e `PyYAML`.

## Aperto

La consegna dei book quota deve associare i pin generati ai commit
artefatto approvati. La 44 richiede book e profilo propri, qualificati
sulla 43 verificata. La prova A2 è locale. Restano le prove di CREATE e
ritorno su Docker reale e il rebinding del boot g3.
