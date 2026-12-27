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
- Il preflight verifica i permessi di `access.codeRoot` senza aprire i file. Usare una copia del solo codice, leggibile da tutti, con cartelle leggibili e attraversabili e antenati attraversabili. Non allargare i permessi di home private, materiale di sito o credenziali.
- Il controllo non interroga il sito. Il custode verifica a parte segreti, riferimenti privati R3 e testa autenticata. Il programma verifica presenza e formato dei riferimenti al book senza leggere le credenziali. Il preflight non attesta lo stato dei writer.

### Formato dei file riservati del custode

Un formato diverso ferma il modulo all'avvio. Il custode controlla solo la dimensione del file, mai il contenuto.

| File | Contenuto | Byte |
|---|---|---|
| `csv-semantic` | 32 byte casuali, senza codifica | 32 |
| `udp-private-value` | 32 byte casuali in base64 | 44 |
| `semantic-proposal`, `mcp-fingerprint`, `cursors`, `onboarding-owner`, `udp-owner`, `ingestion-owner` | 32 byte casuali in esadecimale, senza a capo | 64 |

## Esecuzione e conferme

Seguire `steps` in ordine, usare `nextA2` per individuare il run e la fase dell'esecutore. Le righe interattive contengono comandi di consultazione e decisioni da dare nel sistema indicato. Non eseguire la lista come script. I passi 4 e 8 richiedono i controlli locali IAM e di isolamento del gestore. Manca un comando unico per applicarli su qualsiasi sito. Non arrestare i predecessori richiesti pronti da apply. Non permettere scritture sui due archivi.

Consultare anche `blockers` prima del cambio. Il preflight sui materiali non dimostra che i percorsi applicativi siano disponibili. Conservare sito, origine, inbox, mirror e politica iniziali. Rileggere IAM dopo il primo delta e verificare la base del secondo. Ritirare lo scope temporaneo dopo la pubblicazione iniziale. Il rinnovo ordinario dei certificati di servizio con la stessa identità SPIFFE mantiene i pin. Una variazione di CA, identità o materiale vincolato richiede un nuovo confronto.

1. Dopo PostgreSQL separato e cinque bootstrap, generare CREATED in una directory distinta. Installare A2 BASE senza MCP. Conservare i file in quella directory anche dopo la generazione successiva. Il riferimento comune alla chiave di impronta appartiene alla radice A2 e deve coincidere con quello delle schede autonome.
2. Installare Onboarding, applicare il Gateway in AVVIO e pubblicare la policy iniziale. Il run Semantic del passo 13 usa `release=next direction=forward queue=empty`. Dopo migrazione e firma verificare `completed-forward`, `closed-forward` e `result`. Attendere la fine del run prima di installare UDP e Ingestion.
3. Al passo 15 usare `--a2-base "$BATCH/a2.json" --semantic-service "$SEMANTIC_SERVICE"` sul BATCH BASE, con OUTPUT distinto. Le due letture della pubblicazione devono concordare. Il profilo ACKED conserva i percorsi BASE di Gateway e book e aggiunge solo MCP. Il modello MCP vincolato in BASE ammette la sola sostituzione del catalogo. Installare A2 ACKED, aggiornare BATCH, installare MCP e verificare maintenance. Completare le proposte THS e controllare il catalogo.
4. Al passo 18 avviare il solo workflow Gateway con `action=open-chatbot`. La distinta genera `ouf.semantic.discovery.selfcheck.{kind,intent,iri}` da `policy.search` e `tenant` dal sito. Semantic esegue il lavoro interno per generazione e frame. Il piano controlla la nuova banca, il catalogo ACKED, la richiesta del soggetto riservato, la chiave e le impronte, il candidato RDF del mirror e l’audit. Una prova assente o in corso lascia AVVIO e fa riprovare il job entro 35 minuti. Una prova fallita ferma il piano prima della revisione.
5. Confermare una volta l’impronta del piano. Prima di scrivere, il gestore rilegge distinta, generazione, frame, prova e destinazioni. Una differenza ferma l’apertura. Una scrittura fallita attiva il ripristino di AVVIO tramite il giornale. Un guasto temporaneo mantiene la stessa approvazione durante la ripresa. Dopo la pratica privata eseguire `ontopia_check` con source e bundle della pratica per gli ACK UDP e Ingestion. La decisione Internet resta separata.

### Gateway privato al passo 11

| Stato | Percorso autorizzato nel sito isolato |
|---|---|
| AVVIO (release) | API amministrativa HUMAN con bearer personale, login e callback, sessione e CSRF della THS permessi. Politica attiva e comunicazioni interne dei servizi autorizzati. |
| APERTO (open-chatbot) | Dopo prova interna e conferma unica, anche MCP, metadati OAuth, THS completa, proposte, discovery e pratica privata. |

La pubblicazione anonima dei dati è esclusa in tutti gli stati. L’isolamento di rete è un prerequisito anche per le rotte senza host. La classificazione conserva i plugin del produttore. Una rotta sconosciuta ferma il piano.

Il piano salva lo stato e le destinazioni locali mancanti in `deferredUpstreams`. Al primo AVVIO le comunicazioni verso Semantic, UDP e Ingestion senza ricevuta di installazione rimangono spente. La loro installazione da sola non cambia APISIX. Per attivarne le rotte interne prima dell’apertura occorre un nuovo piano AVVIO approvato. Verificare in particolare la rotta di lettura del catalogo dopo R3 e prima dell’ACK. Ogni piano, applicazione e ripresa controlla le destinazioni necessarie. Una destinazione condivisa con una rotta accesa è obbligatoria. Il ritorno verifica le destinazioni della fotografia precedente prima del ripristino.

Per RETRY riprendere i soli job falliti nello stesso run. Conservare `gateway-head`, piano, snapshot, approvazione, intenti e ricevute. Dopo un’interruzione l’esecutore verifica la generazione e rilegge gli effetti prima di proseguire. Il ritorno da APERTO ripristina AVVIO e la relativa ricevuta.

Prova offline dalla radice di deploy con le dipendenze Python del produttore già installate e il checkout locale indicato da GATEWAY.

```sh
OUF_GATEWAY_SOURCE="$GATEWAY" PYTHONPATH=tests python3 -B -m unittest -v test_gateway_release test_d213_pipeline test_site_ontopia test_interruption_matrix.InterruptionMatrix.test_d213_gateway_wait
```

### Dipendenze applicative ancora aperte

- Manca il logout nel bundle. In `ouf-api-gateway/tools/materialize_permission_proposals.py` riga 31 aggiungere alla lista `('logout', ['/trusted-human/authorization/logout'], ['POST'])`. In `tools/release_family_ths_pages.py` riga 16 includere `'authorization-ths-logout'` in `PAGE_IDS`. Conservare l’inoltro di sessione e CSRF verso Onboarding. In Onboarding, `PermissionThsSecurity.java` righe 126–133, configurare nella catena THS il logout POST su questo stesso percorso, con CSRF e invalidazione della sessione. Verificare la perdita di accesso dopo l’uscita.
- Verificare con accesso personale login, callback, permessi, rifiuto di un soggetto estraneo, pubblicazione e lettura della politica. Il test locale non dimostra l’isolamento né il funzionamento OIDC. MCP e discovery restano indisponibili in AVVIO. Resta da qualificare il percorso delle proposte al passo 16.
- L’ACK di Onboarding richiede la lettura del catalogo Semantic anche senza pratiche. Il grant `ouf.semantic.row-model.read` per Onboarding compare nella seconda proposta del passo 16. Le proposte passano dal chatbot che attende l’ACK al 15. Occorre rendere disponibile la decisione su questa lettura prima dell’ACK tramite un percorso governato indipendente dal chatbot. Il piano segnala il ciclo. Non anticipare il permesso senza la relativa decisione.

### Prova PostgreSQL riservata all’architetto

Su PostgreSQL 17 separato, con migrazioni Semantic applicate e un servizio libpq di sola lettura con TLS verificato, eseguire dalla radice del repository. Il test controlla la compatibilità delle query con lo schema tramite LIMIT 0, poi usa righe sintetiche con il vettore Java di 772 e verifica i rifiuti per chiave, lingue, stato, generazione del worker, frame, candidato, contenuto e audit. Nessuna scrittura o migrazione.

```sh
OUF_D213_TEST_PGSERVICE="$SEMANTIC_SERVICE" PYTHONPATH=tests python3 -B -m unittest -v test_d213_pipeline.Pipeline.test_worker_postgresql
```

Per la verifica applicativa, dopo il collaudo CSV, usare anche il comando `tools.site_profile.ontopia_check` generato al passo 18. Il test SQL isolato non dimostra la raggiungibilità del Gateway.

| Ambito | Prima | Con A2 | Impronta e sede |
|---|---:|---:|---|
| Trasporto | 1 | 1 | Profilo di trasporto vincolato, ambiente GitHub |
| PostgreSQL | 6 | 2 | GitHub, digest di plan e poi di apply.result coi cinque piani |
| Quattro installazioni | 4 | 4 | GitHub, piano e binding di ciascun modulo |
| Semantic | 4 | 3 | GitHub, digest di plan, apply e migrate |
| Gateway | 2 | 2 | GitHub, piano AVVIO e successivo piano APERTO |
| Bundle e proposte | 12 | 12 | HUMAN_PUBLISH su bundleSha256 e If-Match 0, poi 11 proposedHash THS |
| Scheda CSV e Internet | 2 | 2 | THS, configurationHash con lockVersion, poi cardHash |
| Totale tecnico senza IAM | 31 | 26 | Per una pratica senza revisioni ulteriori |

Il confronto è con cinque bootstrap singoli. Il repository già raggruppava i cinque, quindi **13 approvazioni GitHub prima, 12 dopo**. La prova interna elimina una conferma. Il totale senza IAM passa da 27 a 26. Le 7 conferme più IAM di D-217 richiedono anche gli altri accorpamenti. Il minimo tecnico calcolato aggiunge un'approvazione per ciascun delta IAM non vuoto (accesso e iamAfterAccess in sequenza). Le cinque decisioni organizzative del §14 e il verbale finale non sono ulteriori job. Si possono esaminare insieme i materiali iniziali, mantenendo distinte le autorità. Ogni piano derivato richiede l'esito precedente. Un hash di modifica preparata non sostituisce il proposedHash della proposta corrente. Nessuna conferma collettiva di revisioni THS future.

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
