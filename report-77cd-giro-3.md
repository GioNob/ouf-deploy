# Report sprint-05 / task-77c/d — Prerequisiti Semantic R3, giro 3

## Esito

`DONE`

## Sintesi

Riprodotti prima della modifica i due bloccanti della review `review-gpt-77cd-c.md`.
A2 e book ora usano lo stesso elenco di prove per ruolo in `verify_row_transition`.
Prima dello stop A2 rilegge l'indice degli input e verifica i byte contro il pin del sito e del ritiro.
Per entrambi i ruoli di B il controllo riguarda le review di apply e firma di A, dal run emittente a ciascun retry.
La prova di copertura confronta le letture del book con l'elenco dichiarato e con i percorsi riletti da A2.

## Branch e commit

- Branch `sprint-05/task-77a-semantic-rowmodel-r3`
- HEAD `bb50411963b5ab6ed07f507c736316492813c7f1`
- Commit **modifiche non committate**. Indice Git vuoto.

## File modificati

| File | Tipo (A/M/D) | Descrizione |
|---|---|---|
| `tools/privileged_executor/semantic_t2_install_books.py` | M | Prerequisiti dei quattro ruoli, custodia, indice, review, payload e riconciliazioni |
| `tools/privileged_executor/pipeline.py` | M | A2 passa il binding del sito al verificatore comune al piano e prima dello stop |
| `scripts/semantic-t2-r3-book.py` | M | Per D-140 il book usa indice, autorizzazione e impostazioni letti dal verificatore |
| `tests/test_privileged_executor.py` | M | Prove sul percorso di stop simulato, indice reale temporaneo, copertura e parità delle letture |
| `tests/test_privileged_executor_install.py` | M | Fixture di emissione e retry con i campi obbligatori |
| `tests/test_semantic_t2_any_origin.py` | M | Digest malformati, richieste incomplete con intent ricalcolato e payload incompleto |
| `docs/design/SEMANTIC_ROW_MODEL_SWITCHES.md` | M | Contratto delle prove per ruolo e limiti di custodia |
| `docs/STATE.md` | M | Stato del terzo giro |
| `docs/OUF_M2_CHECKPOINT_LOG.md` | M | Evento del 14 dicembre |
| `releases/storage-functional-status-20261107.json` | M | Registro dei controlli offline D-140 |
| `report-77cd-giro-3.md` | A | Questo report |

## Comandi eseguiti

| Comando | Esito |
|---|---|
| `python -B -m unittest test_privileged_executor.RoundTrip.test_row_model_b_rechecks_complete_reviews_before_stop test_privileged_executor.RoundTrip.test_row_model_rechecks_bound_inputs_before_stop` | Rosso iniziale atteso, 12 casi con `Held not raised` |
| `python -B -m unittest -k forward_b_directly -k incomplete_ -k prerequisites_cover test_semantic_t2_any_origin test_privileged_executor` | Prima dei controlli su payload e riconciliazione, 7 ulteriori casi rossi con riferimenti ricalcolati |
| `python -B -m unittest -v` sui 14 moduli sotto indicati | 310 test, 300 superati e 10 saltati. Risolto l'errore di importazione iniziale usando PyYAML locale |
| `python -B -m unittest test_module_release_no_delta` | 42 test, 41 superati, 1 saltato per `flock` Linux. Baseline invariata |
| `git -c core.whitespace=cr-at-eol diff --check` | Superato conservando i terminatori CRLF di STATE e del registro |
| `git rev-parse HEAD`, `git diff --cached --exit-code` e lettura JSON del registro | HEAD invariato, indice vuoto e JSON valido |

Comando Semantic/A2 riproducibile in PowerShell dalla radice del worktree, con Python 3.12 e PyYAML 6.0.1 già presenti sulla macchina.

```powershell
$env:PYTHONPATH = 'tests;C:/Program Files/QGIS 3.40.14/apps/Python312/Lib/site-packages'
& C:/Users/NOBILI/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe -B -m unittest -v `
  test_privileged_executor test_privileged_executor_compensation test_privileged_executor_database `
  test_privileged_executor_install test_privileged_executor_native test_privileged_executor_probe_retry `
  test_privileged_executor_runbooks test_privileged_executor_semantic_t2_base test_privileged_executor_start_recovery `
  test_privileged_executor_successor_image test_r3_semantic_t2_books test_semantic_t2_activation_runbook `
  test_semantic_t2_any_origin test_module_release_semantic
```

## Criteri di accettazione

- [x] Review complete del run emittente e delle riprese. La perdita del campo `review` di apply o firma dopo il piano impedisce pubblicazione e stop.
- [x] Indice riletto dopo l'ultima lettura della coda. Perdita, LF aggiunto e secondo link bloccano A2 prima di `stop.claim`.
- [x] Copertura per ruolo. `test_row_model_prerequisites_cover_every_book_read_by_role` osserva il book fino alla prima operazione successiva al controllo, confronta i file registrati per `Reader.verify()` e verifica la rilettura di ciascun percorso da parte di A2 per plan/apply di issue e upgrade. Include prepare per le andate e due retry per B.
- [x] Parità `test_module_release_no_delta.py` senza modificare gli oracoli.
- [x] Regressione Semantic/A2 verde. I 10 test saltati richiedono primitive Linux, Engine isolato o PostgreSQL di prova.
- [x] Solo lavoro locale sul repository indicato. Nessun accesso a rete, VPS o segreti. Nessun `git add` o commit.

## Decisioni prese

L'elenco include anche `settings`, perché il book ricava da quel file la radice dell'installazione. Per questo input pubblico resta il criterio R3 di scrittura riservata al proprietario. Per l'indice privato vale il modo `0600`. L'A2 autonomo dichiara i nomi richiesti nell'indice e il book ne verifica l'uguaglianza con il contratto di compose.

Il controllo di completezza include il confronto del payload di A con l'autorizzazione e i campi della ricevuta di riconciliazione. Le prove del retry sono richieste a ogni effettivo nuovo tentativo di start. La sola ripresa dopo firma conserva la catena precedente.

## Domande aperte

Nessuna.

## Note per il reviewer

Le prove sono offline con metadati POSIX simulati su Windows e file temporanei reali. Il controllo del digest di approvazione richiede 64 cifre esadecimali minuscole e scarta il valore tutto zero. La verifica della provenienza umana resta in capo al produttore della review. Nessuna emissione, installazione o modifica runtime.
