# Report sprint-05 / task-77b — Deploy Semantic #87 sulla 46 (D-139)

## Esito

`DONE` per il perimetro offline.

## Sintesi

La 46 usa l'immagine verificata di Semantic #87 e accende insieme i tre interruttori row-model.
La 47 riavvia il CID #85 della 45 con la configurazione originale, incluse le variabili assenti.
La preparazione controlla i pin delle due consegne, lo ZIP, l'archivio e l'inventario Flyway.
La ripetizione del ritiro verso #81 conserva il profilo e le ricevute.
Il controllo delle righe protette richiede una nuova baseline dopo la review.

## Branch e commit

- Branch `sprint-05/task-77a-semantic-rowmodel-r3`
- Commit iniziale `8773e29ff4d150f6fdb3c52a3dabb2269c13927e`
- Modifiche non committate. Indice invariato.

## File modificati

| File | Tipo (A/M/D) | Descrizione |
|---|---|---|
| `.github/workflows/privileged-executor-native.yml` | M | Include il nuovo modulo di trasporto nei percorsi della CI. |
| `.github/workflows/semantic-release-artifact-transport.yml` | M | Accetta i pin CI della 46 e conserva il percorso storico. |
| `docs/CONFIGURATION_REGISTER.md` | M | Registra le due consegne e la custodia del ritorno. |
| `docs/OUF_M2_CHECKPOINT_LOG.md` | M | Aggiunge il checkpoint offline. |
| `docs/OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md` | M | Descrive sito, qualificazione, ritiro e book 46/47. |
| `docs/PROCEDURE_RILASCIO.md` | M | Distingue D-139 dalla finestra storica D-136. |
| `docs/STATE.md` | M | Indica le condizioni per procedere dalla 45. |
| `docs/design/SEMANTIC_ROW_MODEL_SWITCHES.md` | M | Distingue la decisione vigente dal progetto storico. |
| `releases/storage-functional-status-20261107.json` | M | Registra la coppia prevista senza attestare un apply. |
| `scripts/install-ouf-a2.py` | M | Delega la verifica delle due provenienze al validatore dei book. |
| `scripts/pin-semantic-t2-a2.py` | M | Riconosce il ritiro già applicato e ricontrolla i pin. |
| `scripts/semantic-t2-r3-book.py` | M | Associa il sito a #87 e il peer iniziale a #85. |
| `tests/test_module_release_semantic.py` | M | Trasporta uno ZIP sintetico e verifica i rifiuti prima del caricamento. |
| `tests/test_privileged_executor.py` | M | Confronta Config, CID, profili e archivio ripristinato. |
| `tests/test_privileged_executor_install.py` | M | Verifica sostituzione, ripetizione del pin e reinstallazione. |
| `tests/test_semantic_t2_any_origin.py` | M | Prova la coppia firmata e rifiuta immagini divergenti. |
| `tools/module_release/transport.py` | M | Verifica i pin anche nel trasporto Semantic con branch vincolato. |
| `tools/privileged_executor/host-register.json` | M | Aggiorna la voce di custodia alla versione 2. |
| `tools/privileged_executor/pipeline.py` | M | Verifica la 45 chiusa e confronta proiezione e candidato ammesso. |
| `tools/privileged_executor/semantic.py` | M | Limita le variazioni di Config a immagine e tre interruttori. |
| `tools/privileged_executor/semantic_t2_install_books.py` | M | Separa gli ID e le impronte delle due consegne. |
| `tools/privileged_executor/successor_image.py` | M | Verifica branch, archivio e inventario SQL prima del caricamento. |
| `tools/semantic_provider_r3/semantic_t2.py` | M | Ricalcola il frame e controlla i profili dei due versi. |
| `tools/semantic_row_transport.py` | A | Ammette il profilo CI chiuso della PR #87. |
| `report-77b.md` | A | Raccoglie esito e indicazioni per la review. |

## Comandi eseguiti

Python 3.12 con `-B` e `tests` nel percorso dei moduli. Per le prove YAML ho usato PyYAML già presente nell'installazione locale di QGIS.

| Comando | Esito |
|---|---|
| `python -B -m unittest test_module_release_semantic test_privileged_executor test_privileged_executor_install test_privileged_executor_runbooks test_semantic_t2_any_origin -k row_model` | ✅ 10 su 10. Le nuove aspettative hanno fallito prima delle rispettive correzioni. |
| `python -B -m unittest test_module_release_semantic test_privileged_executor test_privileged_executor_install test_privileged_executor_runbooks test_semantic_t2_any_origin test_r3_semantic_t2_books test_configuration_register` | ✅ 183 test, 179 superati e 4 saltati. |
| `python -B -m unittest test_vps_workflows_manual_only` | ✅ 11 superati. |
| `python -B -m unittest test_module_release_config_delta -k transport` | ✅ 3 superati. |
| `python -B -m unittest test_module_release_no_delta` | ❌ 42 test, 1 saltato. Un metodo segnala quattro scostamenti. Ripetuti anche i 39 test esclusi i tre gruppi di iniezione estesa di errori I/O, con lo stesso esito. |
| `git diff -U0` sui quattro riferimenti contro HEAD e worktree | ✅ Stesso primo scostamento per ciascun file. |
| Compilazione Python, lettura JSON e YAML, Git Bash `-n` sul passo di trasporto | ✅ Sintassi valida. |
| `git -c core.whitespace=cr-at-eol diff --check` | ✅ Conservati i terminatori CRLF dei documenti che li usavano già. |

## Criteri di accettazione

- [x] La 46 usa un ID distinto e dichiarato. Il trasporto e A2 verificano PR, branch, albero, commit testato, run, tentativo, artefatto, ZIP e identità dell'immagine. Gli errori di archivio o SQL bloccano il caricamento.
- [x] La 46 conserva l'ENV della 45 salvo i tre valori a true. Il confronto della Config tiene conto del nome host predefinito derivato dal nuovo CID.
- [x] La 47 ripristina CID, immagine, Config canonica byte per byte, profilo, provenienza e inventario di 45. La composizione ricostruisce anche gli stessi byte del trasporto southbound.
- [x] Le sei combinazioni parziali, i valori ambigui e le modifiche estranee sono rifiutati.
- [x] Il pin ripetuto restituisce lo stesso profilo e la reinstallazione non genera un altro ritiro. La vecchia 46 verso #81 resta esclusa.
- [x] Baseline necessaria documentata sotto. Test e riferimenti storici invariati.

## Decisioni prese

Ho mantenuto il profilo storico #85. L'input facoltativo `row_model_ci` del workflow riceve per #87 il solo oggetto `nextSuccessorImage.ci` revisionato. Il trasporto aggiunge branch e prefisso fissi. L'input vuoto seleziona il percorso storico. Il modello v3 distingue ID e digest di entrambe le immagini e la qualificazione li deve ripetere. Il sito predisposto secondo 77a va quindi rigenerato.

## Domande aperte

Nessuna decisione richiesta per il codice offline. I pin completi dell'artefatto reale #87 e le prove di esercizio restano da acquisire.

## Note per il reviewer

`test_DEP_58LO_03_changed_hunks_preserve_release_lines` protegge le posizioni del codice di rilascio. Gli stessi primi scostamenti sono già presenti in `8773e29f`.

| File | Riferimento attuale | Primo scostamento identico in HEAD e worktree |
|---|---|---|
| `scripts/install-ouf-a2.py` | `f9e8fed6` | `@@ -104,0 +105,17 @@` |
| `tools/privileged_executor/host-register.json` | `979def51` | `@@ -47,0 +48,11 @@` |
| `tools/privileged_executor/pipeline.py` | `add6ff53` | `@@ -16,2 +16,3 @@` |
| `tools/privileged_executor/semantic.py` | `119a2f31` | `@@ -19,0 +20 @@` |

Dopo la review serve fissare per questi soli quattro percorsi il commit approvato che comprende 77a e 77b. La sola testa di 77a lascerebbe ulteriori spostamenti di riga. Conservare gli oracoli funzionali e le matrici storiche.

Nessun accesso di rete o al sito. Le prove usano dati sintetici. Restare sulla 45 fino alla qualificazione dell'immagine esatta, alla nuova D-080 su V32 popolata da #87 in 111 con riavvio del CID #85 in 000, alla review Deploy e alle approvazioni D-072. Il workflow D-080 storico non attesta questo ritorno.
