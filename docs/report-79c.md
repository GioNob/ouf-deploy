# Report sprint-05 / task-79c — D-080 sui due passi R3 con Semantic #88

## Esito

`DONE` per codice e verifiche locali. Restano da eseguire i due dispatch e verificare le ricevute firmate. Restare sulla 45.

## Sintesi

Entrambi i profili popolano V32 con #85 e applicano V33 sullo stesso PostgreSQL della prova.
Il passo A copre 46 e 47, incluso un secondo giro isolato con scadenza del drain e rientro urgente su #85.
Il passo B usa la stessa immagine #88 per 000, 111 con mirror e rientro sul CID 000.
Le ricevute collegano replay HTTP, impronte, incidenti, arresti, doppio DRAINED e attivazioni agli artefatti CI.

## Branch e commit

- Branch `sprint-05/task-79-d080-ritorno-85`
- HEAD iniziale `a3a33682e3754a8e24e4d86ded5701d55a72fa16`
- Commit — modifiche non committate, senza staging

## File modificati

| File | Tipo (A/M/D) | Descrizione |
|---|---|---|
| `.github/workflows/semantic-t2-d080.yml` | M | Selezione, preparazione e seconda esecuzione obbligatoria di A |
| `config/semantic-d080/88a.json`, `88b.json` | A | Pin delle due PR, interruttori e tempi |
| `tools/semantic_d080.py` | M | Ammissione, fasi e controlli prima della firma |
| `patches/semantic-t2-d080-v33.patch` | A | Adattamento del driver di #88, issuer e provider locali, replay e osservazioni |
| `tests/fixtures/semantic-d080-v32/switch.sh` | M | Delega la preparazione e le letture comuni |
| `tests/fixtures/semantic-d080-v32/row-model.sh` | A | Mirror, callback e fotografia delle righe per #85 storico e 88b |
| `tests/fixtures/semantic-d080-v33/frames.sh`, `drain.mjs`, `jobs.sql` | A | Procedura V33, GET autorizzato, prove SQL e urgenza |
| `tests/test_semantic_d080.py` | M | ZIP sintetico, ricevute complete e alterazioni respinte |
| `docs/PROCEDURE_RILASCIO.md`, `docs/STATE.md`, `docs/OUF_M2_CHECKPOINT_LOG.md` | M | Procedura, stato e cronologia |
| `releases/storage-functional-status-20261107.json` | M | Evidenza locale distinta dal run storico |
| `docs/report-79c.md` | A | Questo report |

## Comandi eseguiti

| Comando | Esito |
|---|---|
| `git status --short --branch`, `git rev-parse HEAD` | Branch e testa attesi, nessuna modifica iniziale |
| `python -B -m unittest discover -s tests -p test_semantic_d080.py` | 41 superati. Prima dell’implementazione i due nuovi test iniziali fallivano |
| `python -B -m unittest discover -s tests -p test_module_release_semantic.py` | 4 superati |
| `python -B -m tools.semantic_d080 profile` | 75, 81, 85, 88a e 88b selezionati. Coordinate di esempio per 75 |
| `git apply --check` e `git apply` | Patch V33 applicata alle copie locali dei blob di #88, patch storiche in sequenza sui blob di #87 |
| `bash -n`, `node --check`, `compile` su images.py | Superati con Git Bash, Node e Python locali |
| Validazione JSON e `git -c core.whitespace=cr-at-eol diff --check` | Superati |

## Criteri di accettazione

- [x] A e B usano i pin originali di #85 e unicamente la testa approvata di #88. Il driver controlla ZIP, provenienza, albero del checkout, inventario del JAR e identità OCI/Docker.
- [x] Il driver confronta database, storia Flyway, CID, crescita dei dati e scritture batch. Dopo un 429 transitorio ogni fase deve completare un retry. Le richieste precedenti devono ritrovare lo stesso job. Cambiare intento mantenendo la chiave deve dare 409.
- [x] La ricevuta ricalcola l’impronta storica per Schema.gov e la v2 sui soli argomenti. In B esige la lista dei due provider e l’astensione del mirror prima della lettura nazionale. Verifica outbox dopo 503, revoca e pagina cifrata al ritorno.
- [x] Ogni cambio richiede due GET DRAINED sulla stessa generazione, arresto verificato, controllo senza worker, quiete SQL, eventi e attivazione. La pausa V28 di #85 forza l’ingresso LEGACY e deve risultare riconciliata.
- [x] Il giro urgente di A esige DRAIN_FAILED, diniego dell’attivazione prematura, arresto, autorizzazione CI, riconciliazione e rientro effettivo con prove applicative. La firma richiede entrambi i giri.
- [ ] Esecuzioni hosted, materiali CI effettivamente disponibili e ricevute Sigstore. I dispatch sono riservati all’owner.

## Decisioni prese

Uso `predecessor_pr` come selettore anche per 88a e 88b. In B la fase `seed` prepara V32 con #85, poi il passaggio 46 porta alla baseline #88. Non occorre passare lo stato tra runner.
In A il secondo giro riparte da una base isolata popolata allo stesso modo, così nessun ripristino o azzeramento interviene nella prova ordinaria.
Il limite ordinario è 120 secondi. Il test negativo usa 1 secondo e un 429 con Retry-After di 12 secondi. Lascia trascorrere il momento del retry a poller acceso. Confronta il contatore di token, ricerche e letture del provider da prima del drain fino alla riattivazione LEGACY. Dopo il ritorno #85 deve poter svolgere nuovo lavoro.
Il riferimento di arresto è sintetico e legato a generazione, scadenza, digest, CID e richiesta. La fixture usa le funzioni di V33 e i controlli di 77e senza importarne l’esecutore. Nessun mandato HUMAN reale viene emesso.

## Domande aperte

Nessuna per il dispatch. La disponibilità degli ZIP e l’unicità del run candidato si verificano in CI.

## Note per il reviewer

Dopo la review e l’integrazione su `main`, lasciare `candidate_tested_commit` vuoto in entrambi i dispatch. Eseguire prima A e verificare nel JSON anche `urgent47`.

```bash
gh workflow run semantic-t2-d080.yml -R GioNob/ouf-deploy --ref main \
  -f predecessor_pr=88a \
  -f predecessor_tested_commit=e6d72cdcc59b2846c360d45fc62bc72865a5f338 \
  -f candidate_commit=2f3c3a8187feb2ef8684a9899316082d991caef0 \
  -f candidate_run=auto -f candidate_artifact=auto \
  -f candidate_zip_sha256=auto -f candidate_image_id=auto \
  -f rebuild_expired=false
```

Per B verificare le transizioni 46, 48 e 49 e confrontare con A run, tentativo, ZIP e immagine #88.

```bash
gh workflow run semantic-t2-d080.yml -R GioNob/ouf-deploy --ref main \
  -f predecessor_pr=88b \
  -f predecessor_tested_commit=e6d72cdcc59b2846c360d45fc62bc72865a5f338 \
  -f candidate_commit=2f3c3a8187feb2ef8684a9899316082d991caef0 \
  -f candidate_run=auto -f candidate_artifact=auto \
  -f candidate_zip_sha256=auto -f candidate_image_id=auto \
  -f rebuild_expired=false
```

I quattro `auto` richiedono un unico run PR verde di `module-ci.yml` per lo SHA approvato e un unico archivio governato. #85 e #88 devono essere aperte sulle basi dei profili. In caso di ambiguità servono insieme le quattro coordinate verificate. Gli ZIP scaduti bloccano entrambi i profili.
La prova usa le immagini Semantic solo tramite identità verificate. PostgreSQL e Node seguono la preparazione del workflow preesistente. Nessuna rete, accesso al sito, esecuzione Docker o dispatch durante il lavoro locale. Le prove sintetiche non attestano un cambio R3. Restano necessarie review Deploy e approvazioni D-072.
