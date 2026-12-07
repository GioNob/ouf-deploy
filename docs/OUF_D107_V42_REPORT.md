# Sprint 03 · D-107 sulla finestra adapter 42 → 43 → 44

Porting locale dei commit `70a2abde` e `add6ff53` sul ramo
`sprint-03/task-d107-v42`, base `027e88b8`. Il prerequisito operativo è la
finestra adapter chiusa con 42 in esercizio. [Procedura D-107](OUF_SEMANTIC_PROVIDER_QUOTA_D107.md)

| Testa | Selezione |
| --- | --- |
| 42 | Adapter Gateway #152 e Semantic T2. Southbound e quota per rotta della finestra adapter. |
| 43 | Stesso CID e stessa immagine adapter. Nuovo southbound con quota su file. |
| 44 | Stesso adapter. CID southbound, ricette e acceptance della 42, sotto una nuova autorizzazione. |

La 43 di ritorno adapter e la 43 di andata quota sono alternative. Prima
del plan quota, la 42 deve essere autenticata e le sequenze 43 e 44 devono
essere libere. Dopo il ritorno quota la prima sequenza disponibile è la 45.

## Modifiche rispetto alla PR #299

- `quota_b1.py` confronta il binding `predecessorRecipes` rev. 6 con
  l’acceptance della 42. Controlla coppia, transazioni, preparazione A e
  ricette. La ricevuta del successore southbound mantiene il contratto
  D-107 rev. 5. `quota_migration.py` verifica la successione firmata 41→42,
  il cambio di CID e immagine adapter e i campi stabili del southbound.
  Le configurazioni dei documenti ricomposti possono cambiare hash.
  Il runbook lega l’immagine effettiva alla ricevuta D-115 di #301.
- `r3-quota-v40.sh`, `semantic-provider-quota-r3-book.py` e i due wrapper
  v40 delegano issue e upgrade al controller quota con finestra e indice
  sigillati. Il generatore `gen_r3_runbook_delivery.py --quota` emette
  `r3-issue-v43.sh`, `r3-upgrade-v43.sh`, `r3-issue-v44.sh` e
  `r3-upgrade-v44.sh` insieme a `r3-runbook-pins-v43-v44-quota.json`
  e alla consegna con `SHA256SUMS`. Il job D-107 verifica i wrapper
  generati. L’operatore root li invoca dalla consegna e A2 legge i quattro
  blob dal commit artefatto approvato sotto `ops/vps/`. I book 42
  mantengono i percorsi originali, usati dalla G3 e dai pin sigillati.
- `install-ouf-a2.py` e `pin-semantic-t2-a2.py` conservano i profili T2
  (testa 42) e adapter (testa 43). Il profilo quota ha start, stop e probe
  fino a 44, issue e upgrade storici fino a 41 e issue e upgrade sigillati
  a 43 e 44. La verifica di sequenza, famiglia, commit, blob e manifesto
  si applica al ruolo atteso. `tools/activation_preflight/installation.py`
  accetta la stessa geometria. `pipeline.py` e `runbooks.py` riservano
  issue e upgrade quota alla procedura root e mantengono i binding di
  start e probe della finestra adapter.
- La CI ricalcola gli hash LF per `quota_b1.py` e `quota_migration.py`
  con il generatore della consegna. Il test C verifica i blob pubblicati
  e gli hash dei candidati quota. Il test runbook verifica ancora ciascun
  blob storico contro il commit sigillato. `DEP-58LO-03` registra i
  riferimenti immutabili ai due commit sorgente con la procedura già
  usata per gli altri delta approvati. Continuano a valere le regole
  sugli hunk e sulle righe del riferimento.
- `d107_quota_chain_ci.py` verifica la sostituzione del southbound e il
  ritorno 44 con catena firmata e book sigillati. L’identità adapter
  sintetica deriva da `build-inputs-v42.json` e
  `provider-r3-v42-adapter-sources.json`. `g3/adapter-switch-quota`
  prepara gli input per la stessa prova a servizi simulati nel guest.
  La precedente prova HTTP nativa dell’adapter con quota esistente
  resta in matrice come `g3/adapter-switch-retained-quota`. Il solo
  riferimento nella tabella D-115 e il selettore del guest seguono il
  nuovo nome del caso storico.
- `STATE.md`, `OUF_M2_CHECKPOINT_LOG.md` e
  `storage-functional-status-20261107.json` registrano il candidato quota
  accanto alla finestra adapter. `OUF_SEMANTIC_T2_ACTIVATION_20261207.md`
  esplicita l’ordine e usa una directory separata per il rendering T2
  storico.

## File toccati

| Area | File |
| --- | --- |
| Controller quota | `tools/semantic_provider_routes/{quota_b1,quota_migration}.py` · `scripts/semantic-provider-quota-r3-book.py` |
| Generazione e avvio | `scripts/gen_r3_runbook_delivery.py` · `ops/vps/r3-{issue,upgrade,quota}-v40.sh` |
| A2 e preflight | `scripts/{install-ouf-a2,pin-semantic-t2-a2}.py` · `tools/privileged_executor/{pipeline,runbooks}.py` · `tools/activation_preflight/installation.py` |
| CI e catena | `.github/workflows/{semantic-provider-d107,privileged-executor-native,g3-vm-qualification}.yml` · `tests/d107_quota_chain_ci.py` |
| G3 | `tests/vm/harness.py` · `tests/vm/g3/{adapter_switch.py,quota_window_vm.py,scenario.json,pre.sh,post.sh}` · `tests/test_g3_vm_harness.py` |
| Verifiche e pin | `tests/test_{semantic_provider_quota_d107,r3_semantic_t2_books,privileged_executor_install,privileged_executor_runbooks,module_release_no_delta,semantic_provider_c}.py` · `tests/fixtures/r3-g3-candidate-source-sha256.json` |
| Documenti e registro | `docs/{OUF_SEMANTIC_PROVIDER_QUOTA_D107,OUF_SEMANTIC_T2_ACTIVATION_20261207,OUF_R3_V40_ADAPTER_CANDIDATE,STATE,OUF_M2_CHECKPOINT_LOG,OUF_D107_V42_REPORT}.md` · `releases/storage-functional-status-20261107.json` |

## Verifiche locali

- Generati quattro book candidati dal generatore con overlay LF del
  worktree. Tutti passano `bash -n`. Verificati 160 file della consegna
  contro `SHA256SUMS`. I due book 42 coincidono byte per byte con `HEAD`.
- Le suite richieste sono state lanciate con `pytest`. Il runtime
  Python 3.12.14 locale non contiene il modulo. Le stesse suite sono
  state eseguite con `unittest`.
- Suite quota, book T2, runbook, harness G3, C-probe e pin storici
  D-107 con `unittest -I -B`. 148 casi, 144 passati e 4 saltati. Passa
  anche la riprova mirata dell’harness che importa la catena dal payload
  consegnato al guest.
- Suite installer A2, dispatch runbook, preparazione A2 e CREATE D-107 con
  `unittest -I -B`. 76 casi, 73 passati e 3 saltati.
- Suite completa `test_module_release_no_delta.py` nel lotto iniziale, senza errori di parità.
  La verifica `DEP-58LO-03` è stata rieseguita dopo le ultime modifiche
  ai controller e al preflight e passa. Il lotto iniziale aveva un errore
  nel test C che invoca il CLI fuori dalla modalità isolata. La riesecuzione
  con `-I -B` ha superato la suite C.
- Smoke del validatore preflight su ruoli 42, 43 e 44. Passano i tre profili
  attesi e il rifiuto dei ruoli issue/upgrade-42 nel profilo quota. Il
  parsing YAML resta escluso da questo controllo locale.

## Rischi residui e punti aperti

- Le prove VM, la catena Linux con custodia root, il round trip nativo Docker
  e le sonde APISIX restano da eseguire. Il runner Windows non dispone di
  QEMU né di un daemon Docker utilizzabile e WSL restituisce accesso negato.
  I book generati in locale sono candidati. La consegna operativa deve usare
  i blob del commit approvato.
- Quale digest immagine attesta il sito per l’adapter 42? Deve provenire
  dalla ricevuta D-115 `V42_BYTES_VERIFIED` legata al run approvato di #301.
  Il digest sintetico delle fixture serve alla sola riproduzione.
- Quale lease generation risulta dalla 42 autenticata? Il percorso
  qualifica il contratto g2. Su g3 resta il gate
  `QUOTA_G3_BOOT_REBIND_REQUIRED` finché il boot della testa successiva
  dispone di un binding coordinato.
