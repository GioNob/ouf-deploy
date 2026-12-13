# Semantic #85 · Interruttori row-model nel frame R3

Sprint 05 · task 77 · progetto su `ouf-deploy` a `5b5ad1bb` · 13 dicembre 2026

> **Aggiornamento D-139 del 13 dicembre 2026.** La [procedura vigente](../OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-139--andata-46-su-87-e-ritorno-47-su-85) prevede #87 con 111 sulla 46 e il CID #85 della 45 con 000 sulla 47. D-138 conserva il ritiro verso #81. Le alternative seguenti documentano il progetto iniziale.

**Raccomandazione A — tre cambi di configurazione T2 sulla stessa immagine, con un ritorno qualificato per ogni cambio. Serve una decisione umana prima di riassegnare la 46.** Fino ad allora restano validi la 45 e il ritorno #85 → #81 sulla 46. Si possono sviluppare e provare offline i controlli. Questo documento non prenota sequenze e non autorizza un apply.

## 1. Punto di partenza e decisione richiesta

Il task indica #85 su `OPERATE 45` dopo 44 → 45. È la base di calcolo, da riconfermare sul sito. Il rapporto task 50 in `sprint-05/ondata3/SEMANTIC-T2-RILASCIO.md` descriveva ancora la partenza da 44. D-136 ha poi autorizzato il ritiro del ritorno #81 → #79 sulla 45 e assegnato **45/46** a #85. [Task 53](../STATE.md) e [procedura di ritiro](../OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ritirare-il-ritorno-precedente) documentano il meccanismo. Nessuna osservazione live in questo progetto.

L'owner R3, insieme agli owner Semantic, adapter e quota, deve decidere su tre punti.

1. Rinunciare al ritorno immediato a #81 **dall'apply del nuovo profilo A2**, riassegnando la 46 a #85 locale e la 47 al ritorno a #85 nella configurazione di 45.
2. Autorizzare anche i due ritiri successivi, ciascuno subordinato alla chiusura verificata del passo precedente, e la sostituzione controllata dei pin di issue e upgrade della 46.
3. Accettare che il ritorno immediato ripristini un solo passo e stanziare finestra e sequenze per l'eventuale spegnimento completo.

Una decisione può coprire la sequenza condizionata. Ogni ritiro resta un nuovo plan/apply con prove proprie. D-124 è il precedente per la perdita del ritorno immediato. D-127 rinvia la quota, senza assegnare queste sequenze. D-136 non comprende i tre ritiri. **Se occorre mantenere disponibile il ritorno sulla 46, fermarsi su 45.** Saltare alla 47 lascerebbe un buco nella catena. Un ritorno futuro a #81 richiederà una nuova consegna dalla testa effettiva e una nuova prova D-080 dopo le scritture row-model. Conservare CID, artefatti, pin, book e prove storiche.

## 2. Vincoli verificati nel checkout

| Punto | Conseguenza per il progetto |
|---|---|
| [semantic.py](../../tools/privileged_executor/semantic.py) · `review_batch_enabled`, `prepare`, `configure_environment` e [installer](../../tools/privileged_executor/semantic_t2_install_books.py) · `validate` | Entrambe le validazioni ammettono solo `semantic.reviewBatch.enabled`. La CREATE usa l'ENV di origine e i default immagine. L'assenza del parametro batch può portare a false. Preservare esplicitamente lo stato storico e verificare il diff finale. |
| [Identità Semantic](../../tools/semantic_provider_r3/semantic_identity_v25.py) · `semantic_configuration` | Il digest copre `Config`, incluso `Env`, oltre a rete, mount e altri campi del frame. Cambiare ENV richiede una nuova CREATE e il nuovo profilo del peer nella pubblicazione firmata. Uno stop/start del CID originario conserva il vecchio ENV. |
| [pipeline.py](../../tools/privileged_executor/pipeline.py) · ramo `next` intorno a L801 e `next_release_fields` | A2 richiede immagine diversa dal predecessore, coerenza fra archivio, profilo e CID, inventario migrazioni e immagine del sito. La base storica 40 ha un controllo distinto. |
| [Book](../../scripts/semantic-t2-r3-book.py) · `freeze_release` e [compositore](../../tools/semantic_provider_r3/semantic_t2.py) · `check_profile`, `release_selection`, `compose_release` | Anche il prepare e la ricomposizione R3 esigono immagine diversa in andata. Il ritorno ricontrolla l'andata e richiede il profilo e il CID originali. Modificare soltanto l'allowlist A2 fallirebbe. |
| [Pin](../../scripts/pin-semantic-t2-a2.py) · `pins`, [installer](../../tools/privileged_executor/semantic_t2_install_books.py) · `validate_issuance`, [verifica famiglia](../../scripts/install-ouf-a2.py) | Al ritiro può cambiare `artifactCommit`, restano vincolati `sourceCommit` e `sha256` dei due wrapper riassegnati. I [wrapper 46](../../ops/vps/r3-issue-v46.sh) fissano sorgente `73fc5c3e` e manifest della consegna precedente. Il vecchio book non esegue il nuovo protocollo. |
| [runbooks.py](../../tools/privileged_executor/runbooks.py) · `owns_t2_sequence`, `semantic_t2_release`, `release_probe_inputs` | Una sola origine possiede ogni sequenza. Il ritiro esclude il precedente N+2 e mantiene gli input della sonda dell'andata chiusa. Conservare questa logica e provarla con origini adiacenti. |

Il [profilo offline](../../profiles/row-model/profile.json) dà i binding. Il [piano spento](../../releases/row-model-plan.json) ha `apply=false` e `rollbackCompatible=false`. Nessuno dei due costituisce un profilo operativo o una prova di ritorno.

## 3. Alternative e costo

Stime seriali di sviluppo e verifica. Per ogni unità di lavoro conto 10–25 minuti Codex e 10 minuti CI. Distinguo i numeri **emessi** dalle posizioni **riservate** e dai wrapper da consegnare. Esclusi attese di review, preparazione privata, prove sul banco con dati popolati e durata delle finestre. Le cifre presuppongono che tutti i binding diversi dai tre flag siano già disponibili e qualificati.

| Opzione | File e lavoro | Versioni, book e ritorno | Decisioni e costo |
|---|---|---|---|
| **A · tre CREATE #85**, una per interruttore | File della scheda §6. Quattro unità per contratto A2, book/composizione, pin/ritiro, integrazione e prove. Tre unità per le consegne successive. | Tre andate 46, 47, 48. Riserva finale 49. Tre coppie logiche, quattro numeri distinti, otto wrapper issue/upgrade di cui due sostituiti e sei aggiunti. Ogni ritorno usa il CID del passo precedente. | Decisione §1 e approvazioni §5 per passo. **2,33–4,08 h** per 7 unità, di cui **1,33–2,33 h** per il solo sviluppo con prove. |
| **B · percorso esistente senza emissione** | Verifica di [config_delta.py](../../tools/module_release/config_delta.py), [operation.py](../../tools/module_release/operation.py), profilo, operazioni R3 e adozione T2. Nessun file da modificare per la ricognizione. | **0** versioni e **0** book. 45/46 e ritorno #81 intatti. Nessun cambio ENV governato disponibile. | Nessuna approvazione per l'analisi. **0,17–0,42 h** per una ricognizione senza CI. Tempo di attivazione non stimabile perché il percorso manca. |
| **C · unica CREATE #85 con i tre flag insieme** | Stessi file A, con una sola transizione ammessa e una sola consegna. Aggiornare in una decisione separata l'ordine del piano del passo 3. | Una andata 46 e riserva 47. Quattro wrapper, due sostituiti e due aggiunti. Ritiro del ritorno #81 sulla 46. La 47 ripristina direttamente il CID #85 di 45, compreso l'ENV originale. | Owner R3 per il ritiro, owner applicativi per sostituire i tre passaggi con uno, prove congiunte e approvazioni §5. **1,67–2,92 h** per 5 unità. |

**Perché A.** Il passo 3 di `finestre/interruttori-rowmodel/PIANO.md` e la [matrice di preparazione](../OUF_ROW_MODEL_PROFILES.md#matrice-di-preparazione) richiedono il locale prima del remoto. A permette una prova e un arresto fra le accensioni. C costa meno e offre il ritorno completo in un salto, ma l'ordine delle righe ENV non ordina l'avvio Spring. Non adottare C senza una nuova decisione e prove che nessuna callback parta prima della validazione locale.

**Perché B non risolve il passo 3.** Il rilascio generico ammette la stessa immagine con `configDelta` nei moduli predisposti. Non esiste il corrispondente `modules.semantic.configDelta` che aggiorni anche il peer firmato R3. Un delta generico isolato lascerebbe l'impronta di 45 discordante. `adopt` riconcilia una testa già emessa, la sonda la osserva e USR1 apre il gate. Nessuno cambia l'ENV impegnato. Override Spring esterni, modifiche del container in esercizio e sostituzione di file montati non danno la CREATE verificabile richiesta.

## 4. Contratto proposto per A

### Stato e differenza ammessa

Affiancare a `semantic.reviewBatch` l'oggetto facoltativo chiuso `semantic.rowModel` con **tutti e tre** i booleani JSON nell'ordine indicato in tabella.

| Campo | Proprietà Semantic | ENV della CREATE |
|---|---|---|
| `enabled` | `ouf.semantic.row-model.enabled` | `OUF_SEM_ROW_MODEL_ENABLED` |
| `remoteEnabled` | `ouf.semantic.row-model.remote-enabled` | `OUF_SEM_ROW_MODEL_REMOTE_ENABLED` |
| `v2Enabled` | `ouf.semantic.row-model.v2-enabled` | `OUF_SEM_ROW_MODEL_V2_ENABLED` |

Senza oggetto conservare integralmente il protocollo precedente, incluso il rifiuto della stessa immagine. Con oggetto richiedere un sito e una selezione T2 di nuova versione proposta `v3`, operazione esplicita di sola configurazione, origine e target vincolati. Vietare uso implicito in altre release, campi extra, chiavi duplicate, null, interi, stringhe, valori ENV non letterali, alias concorrenti, no-op e salti. Scrivere solo `true` o `false`. Conservare ordine e valori estranei, sostituire in posizione e aggiungere i flag mancanti in ordine fisso. Un assente vale spento solo con default verificato e nessuna sorgente concorrente, inclusi default immagine, argomenti, JSON e file Spring. Registrare la differenza tra assente e false. Prima CREATE con i tre valori espliciti, un solo cambio **effettivo** per passo.

La tripla segue l'ordine della tabella, 1 indica acceso. La sequenza sotto presuppone che 45 sia effettivamente `000`. In caso di stato diverso o ignoto fermare questo piano e ripartire dalla prova dell'origine.

| Passo | Testa e tripla | Ritiro al nuovo apply A2 | Andata #85 | Ritorno immediato dopo firma e installazione |
|---|---|---|---|---|
| Locale | 45 · 000 | `retiredReturn46`, origine 44 | 46 · 100 | 47 → CID di 45 · 000 |
| Remoto | 46 · 100 | `retiredReturn47`, origine 45 | 47 · 110 | 48 → CID di 46 · 100 |
| V2 | 47 · 110 | `retiredReturn48`, origine 46 | 48 · 111 | 49 → CID di 47 · 110 |

Ogni riga presuppone che la precedente sia chiusa **senza usare il ritorno**. Installare una sola nuova origine per volta. Al ritorno interrompere la tabella e leggere il nuovo `completed-forward`. Nessuna riemissione di una sequenza usata.

**Spegnimento completo da 48.** Bloccare produttori e nuove callback, isolare pratiche legate, conservare outbox, revoche e checkpoint. Il ritorno 49 ripristina solo `110`. Per raggiungere `000` prevedere anche transizioni inverse adiacenti con nuove CREATE autorizzate. Con sequenze disponibili e qualificate si può pianificare da 49 il passaggio 50 → `100` con ritorno 51 → `110`, poi ritiro della riserva 51 e 51 → `000` con ritorno 52 → `100`. Due ulteriori coppie, tre numeri nuovi oltre la 49, sei wrapper aggiuntivi e circa **0,67–1,17 h** per le due consegne. Verificare che il nuovo target spento sia equivalente alla configurazione iniziale anche per i default. Solo il ritorno diretto al CID di 45 ripristina anche le eventuali assenze originali. Qualificare prima della prima finestra l'intero rientro richiesto, inclusa la ripartenza da archivio di ritorno. Se la finestra o il mandato non lo coprono, fermarsi.

### Come vincolare l'eccezione

1. **Origine indipendente.** Confrontare testa firmata, `completed-forward`, profilo del supervisor, CID vivo, immagine e `configurationSha256`. Legare sito, origine, coppia, direzione, tripla prima/dopo, digest del frame atteso e provenienza CI #85 al piano. Riutilizzare l'artefatto esatto tramite `nextSuccessorImage` e l'ammissione verificata di [successor_image.py](../../tools/privileged_executor/successor_image.py). Confrontare commit, albero, run, tentativo, artefatto, ZIP, archivio e image ID con la consegna custodita. Dopo un ritorno `predecessorImage` può contenere solo image ID e migrazioni. Risalire alla ricevuta CI completa e verificarla. Se manca o l'ammissione non riesce, bloccare.
2. **CREATE e review.** Il piano privato conserva la richiesta esatta. Propagare i campi in `semantic_create_options`, nella seconda preparazione con immagine ammessa, nella ripresa e nella risposta di review. La review mostra tripla, presenza, sequenze e digest, senza dump ENV. Ripetere il confronto dopo il merge dei default e al gate. Ammettere esclusivamente le tre chiavi indicate, con digest di configurazione diverso e CID nuovo. Preservare `OUF_SEM_REVIEW_BATCH_ENABLED` anche se assente, worker, provider, comando, alias, mount, rete e tutte le altre proprietà. Rifiutare ogni deriva, anche se dovuta alla normalizzazione del batch o dell'immagine. Applicare la [regola MAC](../OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026).
3. **Book e firma.** Nel prepare verificare origine, disponibilità e digest target ricavato dalla preimmagine e dal solo delta. Inserire l'impegno nella selezione e nell'indice custodito. Il book confronta il peer osservato con quel target indipendente. In fase di ritorno verificare anche `issue/result.json` attraverso `forward_emission` prima di selezionare il peer custodito. Il compositore ricontrolla la transizione in andata e quando ricostruisce l'andata per il ritorno. Legare la selezione al digest di issue e verificare la ricevuta con CID e hash dell'indice. Al ritorno riavviare il CID custodito e pretendere l'esatto profilo originale. Mai dedurre la direzione dall'image ID. Mantenere i controlli v1/v2 e i vincoli su adapter, southbound, lease e acceptance.
4. **Riassegnazione dei book.** Per `--origin 45` e `--retire-return` aggiungere una prova specifica, separata dai cinque binding storici del ritiro. Vincolare nel piano di installazione le due terne vecchie e nuove `artifactCommit/sourceCommit/sha256` per issue e upgrade 46, i due manifest e la nuova famiglia. Verificare i vecchi blob contro il profilo installato e i nuovi contro il render dal commit sorgente revisionato, il dispatch esatto e la consegna sigillata. Ammettere il cambio dei due pin insieme solo nella transizione al nuovo protocollo su riserva mai emessa. Conservare in archivio i pin originali e la prova immutabile, verificabile anche alla reinstallazione. Mantenere i check ordinari per tutti gli altri ritiri. Usare la stessa sorgente qualificata per le coppie successive, così i wrapper sovrapposti 47 e 48 restano identici.
5. **Consegne distinte.** Dopo review del codice, generare con `render` i wrapper `ops/vps/r3-{issue,upgrade}-v<N>.sh` per ciascuna coppia. Prima 46/47, poi 47/48, infine 48/49. Fissare i blob LF in commit di artefatti revisionati. Riusare start/stop/probe già qualificati, aggiungere i pin generici mancanti per 47–49. Siti, custodie e indici separati per origine. Conservare `releases["44"]`, le emissioni e i ritiri storici. Il cambio di proprietario della riserva lascia intatti sonda e start della testa attiva.

## 5. Criteri per la finestra, per ogni passo

* **Prima del ritiro.** Confermare i passi 0–2 del piano, canali Gateway privati, UDP e Ingestion qualificati, destinazioni delle callback già provate, ingressi e opt-in congelati, v1 conservato. Verificare catalogo, hash manifest, release, mirror, epoch, generation, tenant, IAM, destinazioni via Gateway, chiave CSV comune in sola lettura distinta da #317, recovery trusted e binding effettivo su tutte le repliche. Un riferimento mancante richiede un intervento separato. Nessuna estensione libera dell'ENV. Provare D-080 con #85 nelle due configurazioni sullo stesso DB popolato V32 dopo scritture del candidato, inclusi letture, scritture e retry del predecessore.
* **Custode e revisore Deploy.** Confermare mandato, tempo residuo per il ritorno, coda vuota, quiescenza, lease supportato e sonda C. `origin_pair` richiede oggi generazione lease 2. Su generazione 3 rispettare `R3_SEMANTIC_T2_G3_BOOT_REBIND_REQUIRED`. Nel delta A2 unico legare `completedForwardSha256`, `authorizationSha256`, `signatureSha256`, `inputs` e `metadata`, prova dei pin, nuovo sito e profilo. Riverificare sotto lock catena continua, esito e review di firma, claim, assenza di run attivi, payload, firme e directory liberi su N+1/N+2. Approvare il digest installer, rileggere profilo e pin dopo apply e ottenere `SEMANTIC_T2_ORIGIN_PREPARED` prima dello stop.
* **Pipeline protetta.** Seguire [procedura §4](../PROCEDURE_RILASCIO.md) e D-072. Coordinatore per dispatch e plan di `semantic-a2-cutover.yml`, `release=next`, coda vuota. Revisore A2 per apply sul digest. DBA per storia e checksum V32, inventario identico e zero SQL pendente. Se `migration_review` richiede `migrate`, approvarlo separatamente anche a conteggio zero. Qualunque nuova migrazione blocca questa modalità. Autorità per sign sul digest effettivo di issue. Stesse verifiche e nuove approvazioni applicabili per `direction=return`.
* **Dopo issue, upgrade, start e USR1.** Richiedere testa, CID, profilo e digest attesi, alias, lease, readiness, `C_PROBE_PASSED` e archivio chiuso. Per il locale verificare catalogo, hash, discovery e assenza di invii remoti. Per il remoto provare callback controllate, dinieghi fuori scope, revoche e outbox. Per V2 verificare catalogo/release, ripresa checkpoint su altra replica, origine e CSRF. A ogni passo verificare compatibilità v1, assenza di invii inattesi e isolamento dei CID trattenuti. Solo dopo l'ultimo esito passare al passo 4 del piano. Ingresso pubblico e grant restano separati.
* **Arresto.** Su deriva o esito incerto mantenere chiusi gli ingressi. Prima della firma usare il recupero A2 su N. Con firma, upgrade o start parziali riconciliare prima claim, ricevute e journal. Dopo andata firmata e installata usare N+2 con ritorno approvato. Vietati replay, riscrittura dello storico e downgrade SQL.

---

## 6. Scheda pronta per l'implementazione

# Task sprint-05 / task-77a — Deploy · cambi row-model T2 a immagine invariata

> Sei l'implementatore del progetto ouf. Lavora solo nel repository e sul branch indicati. Concludi con il report richiesto.

## Metadati

- **Repository** — `ouf-deploy`
- **Branch proposto** — `sprint-05/task-77a-semantic-rowmodel-r3`, da predisporre e attivare dal coordinatore prima dell'assegnazione. Non cambiare branch.
- **Brief di riferimento** — `sprint-05/brief.md`, task 77, §§1–5 di questo documento e passo 3 di `finestre/interruttori-rowmodel/PIANO.md`.
- **Reasoning effort** — `high`

## Contesto

Semantic #85 ha origine di riferimento R3 45, con ritorno a #81 riservato sulla 46 da D-136.
L'ENV è parte dell'identità R3. Il profilo A2 gestisce il lotto di revisione.
Pipeline, prepare e compositore richiedono un'altra immagine in andata.
Il ritiro ordinario conserva i pin sorgente e hash dei wrapper sovrapposti.

## Obiettivo

Implementare e provare offline l'opzione A, compresa la verifica della sostituzione dei due pin con fixture sintetiche. Lasciare intatti gli artefatti operativi e tutte le riserve.

## Perimetro

**File/cartelle da toccare**

- `tools/privileged_executor/{semantic.py,pipeline.py,semantic_t2_install_books.py,runbooks.py,successor_image.py,host-register.json}` limitatamente alle responsabilità dei §§2–5.
- `scripts/{install-ouf-a2.py,pin-semantic-t2-a2.py,semantic-t2-r3-book.py,semantic_t2_book_sources.py,gen_r3_runbook_delivery.py}` e `tools/semantic_provider_r3/semantic_t2.py`. Aggiornare la generazione solo se serve alla consegna verificata.
- `tests/test_privileged_executor*.py`, `tests/test_semantic_t2_any_origin.py`, `tests/test_r3_semantic_t2_books.py`, `tests/test_configuration_register.py`.
- `docs/OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md`, `docs/CONFIGURATION_REGISTER.md`.

**Da NON toccare**

- Tutto il resto, inclusi workflow, CI/CD, artefatti e wrapper pubblicati, profili operativi, file di ambiente, segreti, matrice offline e piano spento. La generazione dei wrapper reali segue la review in consegne separate.

## Requisiti

1. Implementare la tripla chiusa e le transizioni adiacenti nei due versi del §4. Validare al pin, all'installazione e nel percorso di esecuzione. Rifiutare ogni incoerenza fra sito, profilo, plan e selezione. Nessuna modifica implicita dei rilasci ordinari.
2. Vincolare preimmagine, differenza esatta, provenienza, inventario e target fino alla firma. Verificare la stessa immagine con CID distinti e la ricomposizione del ritorno. Preservare batch e campi estranei. Escludere dati del sito dagli output.
3. Implementare la prova di sostituzione dei pin al ritiro con riverifica sotto lock, storico immutabile e reinstallazione. Preservare il vincolo esistente quando la prova speciale non è applicabile. Provare scelta dei book e input della sonda senza ambiguità.
4. Documentare preparazione, approvazioni, stop, ritorno immediato, spegnimento completo e D-065. Predisporre la qualifica successiva senza effettuare operazioni sul sito.

## Criteri di accettazione

- [ ] Provati con fixture i tre passaggi, il ritorno di ciascuno e il rientro completo da archivio di ritorno. Verificati CID, tripla, digest, assenze originali, batch acceso/spento/assente, sonda e puntatore finale.
- [ ] Rifiutati prima degli effetti non autorizzati campi o tipi errati, duplicati, alias, salti, no-op, differenze estranee, provenienza insufficiente, SQL pendente, CID o digest discordanti, firma/indice alterati e uso della stessa immagine nei percorsi precedenti.
- [ ] Provati ritiro 46 con entrambe le sostituzioni, rifiuto di cambio parziale, sorgente o manifest estranei, occupazione, run attivo e deriva fra plan e apply. Verificati reinstallazione, 44/45 storici, diniego del ritorno ritirato e riuso identico 47/48.
- [ ] Test esistenti e nuovi verdi. Dalla radice eseguire `python -I -B -m unittest discover -s tests -p "test_privileged_executor*.py"` e ripetere con `test_semantic_t2_any_origin.py`, `test_r3_semantic_t2_books.py`, `test_row_model_profiles*.py` e `test_configuration_register.py`. Riportare separatamente gli eventuali test nativi richiesti in CI.
- [ ] Installabilità verificata. Ogni valore del sito proviene da parametri o configurazione privata. Nessun indirizzo, identità, percorso host o materiale riservato nelle fixture.
- [ ] D-065 aggiornato per profilo A2, pin, custodia e ricevute, con tipo, contenuto, sensibilità, cattura e ripristino.
- [ ] D-082, PET Semantic Model Registry v1.3. Collegare le prove di continuità a `PET-semantic-168`, dipendenza locale mancante a `PET-semantic-287`, arresto e ritorno compatibile a `PET-semantic-327`. Fornire al coordinatore evidenza CI, data e revisione per `sprint-03/pet-matrix/`. Le prove di integrazione su DB, job, PublicationSet e readiness restano da qualificare sul banco. Nessuna chiusura PET per sola simulazione.
- [ ] D-080, nessuna migrazione introdotta. Predecessore immediato #85 nella configurazione precedente, SQL e storia V32 invariati. Specificare la prova con DB popolato, scritture, riavvio esatto, letture e retry richiesta prima dell'apply. Distinguere il rientro a #81.

## Vincoli

- Solo lavoro locale, sequenziale e offline. Nessun accesso a rete, VPS, servizi esterni o segreti. Nessun altro repository. D-058, solo esempi sintetici senza dati di installazione.
- Nessun cambio branch, merge, push, `git add` o `git commit`. Lasciare le modifiche non committate per la review D-001.
- Nessun ritiro, emissione, installazione o attivazione. Se un requisito è ambiguo o impossibile, indicare il punto in «Domande aperte» senza inventare esiti.

## Output richiesto

Messaggio finale nel formato `_handoff/templates/report.md` con Esito, Sintesi, Branch e commit, File modificati, Comandi eseguiti, Criteri di accettazione, Decisioni prese, Domande aperte e Note per il reviewer.
