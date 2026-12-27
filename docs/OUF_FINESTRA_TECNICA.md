# Finestra D-213 per il gestore

Dalla radice di ouf-deploy, su file locali già disponibili, con un lettore senza privilegi di scrittura. Il programma stampa JSON su stdout. Conservare solo in custodia esterna. Nessuna modalità esegue i comandi elencati. Il piano contiene coordinate operative private. Il consuntivo espone solo descrizioni fisse, esiti, tempi, versioni e impronte.

## Prima della finestra

Usare la directory prodotta da `tools.site_profile.d213` con accesso, Authorization, OntoPiA e base A2. BATCH contiene d213.json, STATE i giornali privati dell'esecutore, ROUTES la mappa A2 hosts/instances. Usare l'inbox già preparata. Il passo 3 serve a completare il deposito prima del controllo definitivo. Non ripetere un trasporto già concluso.

```sh
python3 -B -m tools.site_profile.operations plan "$BATCH" "$STATE" --routes "$ROUTES"
python3 -B -m tools.site_profile.operations preflight "$BATCH" "$STATE" \
  --site "$SITE" --site-sha "$SITE_SHA" --a2-sha "$A2_SHA" --approved "$BATCH_SHA" \
  --inbox "$INBOX" --origin "$OBSERVED" --expires "$ARTIFACTS" --deadlines "$SCADENZE" \
  --until "$END" --margin "$MARGIN" --space "$DEST" "$BYTES"
```

- Dalla revisione indipendente prendere i SHA-256 dei byte di sito.json e a2.json e il digest canonico di d213.json (`module_release.contract.digest`). OBSERVED è la fotografia corrente nel formato di `origin`, acquisita dal gestore. Non copiarla dalla distinta.
- ARTIFACTS contiene l'elenco GitHub già esportato `{"artifacts":[{"digest":"sha256:…","expired":false,"expires_at":"…"}]}` dei sei ZIP e dell'evidence SQL. Gateway corrente e precedente sono accanto a SITE. Gli altri ZIP sono in INBOX. SCADENZE è lo [stato del gestore certificati](OUF_CERTIFICATI.md) del sito, completo e non più vecchio di 36 ore. Verificare che sia della generazione prevista. Si controllano anche i grant generati. END è la fine ISO 8601 con fuso, MARGIN i secondi di margine positivo. Una scadenza esattamente sul limite blocca.
- Ripetere `--space directory byte` per ogni destinazione. Usare il fabbisogno approvato comprensivo di estrazioni, crescita, conservazione e riserva. Le richieste sul medesimo filesystem si sommano. Non si stima lo spazio dai soli ZIP.
- Il controllo non interroga il sito. Il custode verifica a parte segreti, riferimenti privati R3 e testa autenticata. Il programma verifica presenza e formato dei riferimenti al book senza leggere le credenziali. Il preflight non attesta lo stato dei writer.

## Esecuzione e conferme

Seguire `steps` in ordine, usare `nextA2` per individuare il run e la fase dell'esecutore. Le righe interattive contengono comandi di consultazione e decisioni da dare nel sistema indicato. Non eseguire la lista come script. I passi 4 e 8 richiedono i controlli locali IAM e di isolamento del gestore. Manca un comando unico per applicarli su qualsiasi sito. Non arrestare i predecessori richiesti pronti da apply. Non permettere scritture sui due archivi.

Consultare anche `blockers` prima del cambio. Il preflight sui materiali non dimostra che i percorsi applicativi siano disponibili. Conservare sito, origine, inbox, mirror e politica iniziali. Rileggere IAM dopo il primo delta e verificare la base del secondo. Ritirare lo scope temporaneo dopo la pubblicazione iniziale. Il rinnovo ordinario dei certificati di servizio con la stessa identità SPIFFE mantiene i pin. Una variazione di CA, identità o materiale vincolato richiede un nuovo confronto.

1. Dopo PostgreSQL separato e cinque bootstrap, generare CREATED in una directory distinta. Installare A2 BASE senza MCP. Conservare i file in quella directory anche dopo la generazione successiva. Il riferimento comune alla chiave di impronta appartiene alla radice A2 e deve coincidere con quello delle schede autonome.
2. Installare Onboarding, applicare il Gateway privato e pubblicare la policy iniziale. Il run Semantic del passo 13 usa `release=next direction=forward queue=empty worker_proof=false`. Dopo migrazione e firma verificare `completed-forward`, `closed-forward` e `result`. Attendere la fine del run prima di installare UDP e Ingestion.
3. Al passo 15 usare `--a2-base "$BATCH/a2.json" --semantic-service "$SEMANTIC_SERVICE"` sul BATCH BASE, con OUTPUT distinto. Le due letture della pubblicazione devono concordare. Il profilo ACKED conserva i percorsi BASE di Gateway e book e aggiunge solo MCP. Il modello MCP vincolato in BASE ammette la sola sostituzione del catalogo. Installare A2 ACKED, aggiornare BATCH, installare MCP e verificare maintenance. Completare le proposte THS e controllare il catalogo.
4. Al passo 18 rileggere il piano. La nuova esecuzione Semantic usa `worker_proof=true` e `archive` uguale al digest canonico di `closed-forward`. Confermare una volta in `review_proof`. Attendere `nextA2.requestReady=true` prima della richiesta. Indica che esiste il file privato `STATE/<run-prova>/proof-since`. Usare una chiave mai consumata, il soggetto e la richiesta concordati nel profilo e il provider locale ONTOPIA_MIRROR. Una richiesta precedente o allo stesso microsecondo resta esclusa. Nessun job genera richieste chatbot.
5. In attesa conservare lo stesso run, la stessa chiave e la stessa richiesta. Usare la ripresa dei soli job falliti. Il job verifica la banca nuova, l’ACK vivo e il risultato worker. Rileggere il piano dopo SUCCEEDED. Solo allora compare il comando di apertura. Dopo la pratica privata eseguire `ontopia_check` con source e bundle della pratica per gli ACK UDP e Ingestion. La decisione Internet resta separata.

### Dipendenze applicative ancora aperte

- In `ouf-api-gateway` serve un ingresso di collaudo riservato per il solo operatore autorizzato, con mTLS e controlli HUMAN, delega e scope invariati. Conservare le regole ordinarie disabilitate. Verificare anche la lettura della policy, il bootstrap amministrativo e THS permessi. In `ouf-mcp-server` la creazione discovery passa per l’endpoint ordinario. Occorre instradare la sola prova autorizzata verso la corrispondente rotta privata di esecuzione, vincolata al client MCP. Adeguare la proiezione di sito se cambia l’endpoint. L’apertura ordinaria abilita solo /mcp, THS e metadati. Verificare separatamente tutte le chiamate interne. Il plan privato richiede già la risoluzione di tutti gli upstream locali, anche quelli delle rotte disabilitate.
- L’ACK di Onboarding richiede la lettura del catalogo Semantic anche senza pratiche. Il grant `ouf.semantic.row-model.read` per Onboarding compare nella seconda proposta del passo 16. Le proposte passano dal chatbot che attende l’ACK al 15. Occorre rendere disponibile la decisione su questa lettura prima dell’ACK tramite un percorso governato indipendente dal chatbot. Il piano segnala il ciclo. Non anticipare il permesso senza la relativa decisione.

### Prova PostgreSQL riservata all’architetto

Su PostgreSQL 17 separato, con migrazioni Semantic applicate e un servizio libpq di sola lettura con TLS verificato, eseguire dalla radice del repository. Il test controlla la compatibilità delle query con lo schema tramite LIMIT 0, poi usa righe sintetiche per distinguere una richiesta nuova da una precedente, coeva o pendente. Nessuna scrittura o migrazione.

```sh
OUF_D213_TEST_PGSERVICE="$SEMANTIC_SERVICE" PYTHONPATH=tests python3 -B -m unittest -v test_d213_pipeline.Pipeline.test_worker_postgresql
```

Per la verifica applicativa, dopo il collaudo CSV, usare anche il comando `tools.site_profile.ontopia_check` generato al passo 18. Il test SQL isolato non dimostra la raggiungibilità del Gateway.

| Ambito | Prima | Con A2 | Impronta e sede |
|---|---:|---:|---|
| Trasporto | 1 | 1 | Profilo di trasporto vincolato, ambiente GitHub |
| PostgreSQL | 6 | 2 | GitHub, digest di plan e poi di apply.result coi cinque piani |
| Quattro installazioni | 4 | 4 | GitHub, piano e binding di ciascun modulo |
| Semantic e worker | 4 | 4 | GitHub, digest di plan, apply, migrate e closed-forward |
| Gateway | 2 | 2 | GitHub, piano privato e successivo piano di apertura |
| Bundle e proposte | 12 | 12 | HUMAN_PUBLISH su bundleSha256 e If-Match 0, poi 11 proposedHash THS |
| Scheda CSV e Internet | 2 | 2 | THS, configurationHash con lockVersion, poi cardHash |
| Totale tecnico senza IAM | 31 | 27 | Per una pratica senza revisioni ulteriori |

Il confronto è con cinque bootstrap singoli. Il repository già raggruppava i cinque, quindi **13 approvazioni GitHub prima e dopo questa modifica**. Il minimo tecnico calcolato aggiunge un'approvazione per ciascun delta IAM non vuoto (accesso e iamAfterAccess in sequenza). Le cinque decisioni organizzative del §14 e il verbale finale non sono ulteriori job. Si possono esaminare insieme i materiali iniziali, mantenendo distinte le autorità. Ogni piano derivato richiede l'esito precedente. Un hash di modifica preparata non sostituisce il proposedHash della proposta corrente. Nessuna conferma collettiva di revisioni THS future.

## Ripresa, consuntivo e ritorno

```sh
python3 -B -m tools.site_profile.operations receipt "$BATCH" "$STATE" \
  --permissions "$DB_SNAPSHOT" "$IAM_SNAPSHOT" "$ACTIVE" --jobs "$JOBS" \
  --review "$RETURN_REVIEW" --proof "$RETURN_PROOF"
python3 -B -m tools.site_profile.window "$BATCH" "$STATE" --routes "$ROUTES" --return
```

Le opzioni sono facoltative e indipendenti salvo la coppia review/proof. Usare gli stessi snapshot di authorization_step e la risposta ACTIVE. Per ogni run interessato, JOBS contiene l'export già disponibile di `gh run view "$RUN" --json databaseId,jobs` in `$RUN.json`. Si contano le durate dei job operativi e, separatamente, gli intervalli fra job e i job di revisione, compresa la coda. Non sono minuti di lavoro umano. Senza misure il valore è null. PLAN indica che manca una ricevuta verificata. Il documento non autorizza aperture. Il digest receiptSha256 esclude il campo stesso.

La prova di ritorno usa `release.separate_return` e la revisione indipendente delle osservazioni. `returnAvailable` vale alla data della prova, non garantisce disponibilità in tempo reale. Bloccare ingressi, isolare i nuovi writer, mantenere revoche e ACK. Invertire solo il prefisso installato, rileggendo dopo ogni ritorno. Dopo la firma usare la coppia successiva R3. Ripristinare listener e binding ai vecchi archivi e verificare identità, SQL, permessi e prova applicativa prima di riaprire. Nessun downgrade o cancellazione.

Ogni riga indica la ripresa. Codice 75 significa attesa e nuova lettura con gli stessi input. Codice 2 indica materiali assenti o incoerenti. Non ripetere dispatch o claim. Sono difetti aperti la mancata ripresa automatica del banco dopo interruzione di percorso e l'eventuale necessità di compensazione manuale dopo un guasto transitorio R3. Mancano ricevute uniformi per isolamento, decisioni esterne e pubblicazione reale. Verificarle prima del verbale.

## Prove riservate all'architetto

Su laboratorio Linux dedicato con immagini già disponibili, export dei cinque percorsi SQL generato dal banco e test di ritorno inclusi. CI_INPUT è il ci.json privato della prova generale con i sorgenti locali.

```sh
export PYTHONPATH=.:tests:tests/integration
OUF_SQL_DIRECTORIES=$(python3 -B -c 'import json,sys,prova_generale as p; print(json.dumps(p.sql_directories(p.load(sys.argv[1]))))' "$CI_INPUT")
export OUF_SQL_DIRECTORIES
python3 -B -m unittest -v test_postgres_generation.SeparatePostgres.test_executor_databases \
  test_postgres_generation.SeparatePostgres.test_real_migrations
```

Eseguire il workflow `prova-generale.yml` sulla revisione qualificata. Dopo percorso e prima di spegni esegue in sola lettura l'equivalente di

```sh
python3 -B -m tools.site_profile.operations simulate /var/lib/ouf-lab-csv732/live < "$RUNNER_TEMP/prova.log"
```

Il log temporaneo conserva solo misure numeriche e impronte di chiusura del giro e del lotto. Le misure sommano le porzioni dello stesso passo. Il tempo macchina è quello trascorso nelle funzioni misurate meno le pause esplicite del pilota. Non comprende preparazione del runner, attese esterne della shell o decisioni umane reali. LAB_ONLY distingue gli adattatori, in particolare Semantic senza firma R3. LAB_PUBLIC_REOPENED vale solo per il laboratorio. La simulazione non misura la durata futura del cambio.
