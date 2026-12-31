# Finestra D-213 per il gestore

> Per la prima macchina usare [Installare OUF](INSTALLARE_OUF.md). Questo riferimento descrive anche il cambio da un sito esistente. Con la consegna unita il deposito è già incluso e `services.py` prepara le distinte.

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
- ARTIFACTS contiene l'elenco GitHub già esportato `{"artifacts":[{"digest":"sha256:…","expired":false,"expires_at":"…"}]}` dei sei ZIP e dell'evidence SQL. Gateway corrente e, se c’è un predecessore, quello precedente sono accanto a SITE. Gli altri ZIP sono in INBOX. SCADENZE è lo [stato del gestore certificati](OUF_CERTIFICATI.md) del sito, completo e non più vecchio di 36 ore. Verificare che sia della generazione prevista. Il controllo dei permessi iniziali richiede la decorrenza dell'installazione e la validità fino a revoca (D-244) anche per le assegnazioni di ruolo. Gli avvisi per i permessi temporanei restano separati dai vincoli della finestra. END è la fine in UTC nel formato `AAAA-MM-GGThh:mm:ssZ`, MARGIN i secondi di margine positivo. Una scadenza esattamente sul limite blocca.
- Ripetere `--space directory byte` per ogni destinazione. Usare il fabbisogno approvato comprensivo di estrazioni, crescita, conservazione e riserva. Le richieste sul medesimo filesystem si sommano. Non si stima lo spazio dai soli ZIP.
- Il preflight verifica i permessi di `access.codeRoot` senza aprire i file. Usare una copia del solo codice, leggibile da tutti, con cartelle leggibili e attraversabili e antenati attraversabili. Non allargare i permessi di home private, materiale di sito o credenziali.
- Il preflight legge materiali e risorse locali. Non attesta lo stato dei processi che scrivono. Le distinte con `r3` o `semanticR3` sono superate. Rigenerarle con la procedura corrente.

### Formato dei file riservati del custode

Prima di ogni modifica sul VPS, il preflight controlla le dimensioni con `lstat`, senza aprire i file. Un file mancante, un link o una misura errata ferma la finestra con nome e byte attesi. `csv-semantic`, `udp-private-value`, `udp-recovery-cursor` se dichiarato, `semantic-proposal` e `mcp-fingerprint` sono nella radice di sito. Per `cursors` e i tre `owner` valgono le directory di configurazione dei moduli definite in `access.storage.spaces`. La dimensione non garantisce la codifica.

| File | Contenuto | Byte |
|---|---|---|
| `csv-semantic` | 32 byte casuali, senza codifica | 32 |
| `udp-private-value`, `udp-recovery-cursor` se dichiarato | 32 byte casuali in base64 | 44 |
| `semantic-proposal`, `mcp-fingerprint`, `cursors` nella configurazione di Onboarding, `owner` nelle configurazioni di Onboarding, UDP e Ingestion | 32 byte casuali in esadecimale, senza a capo | 64 |

## Deposito prima del voto

La distinta si costruisce leggendo gli ZIP. Per questo il primo deposito precede il voto. Se manca il materiale, eseguire il comando del passo 3 prima di generare la distinta.

```sh
gh workflow run mcp-release-artifact-transport.yml -f site_sha256="$SITE_SHA"
```

Lasciare vuoti i due ID singoli. Configurare sul repository le variabili D213_SITE, MODULE_RELEASE_INBOX e D213_CODE_ROOT. Quest’ultima indica la copia installata della revisione qualificata, con tools e gli antenati sotto custodia root, senza scrittura per gruppo e altri. Il runner opera senza privilegi. Il job deposit non esegue checkout, installazioni o comandi dagli archivi. Usa solo il profilo fissato per impronta e il deposito canonico `root/inbox` del sito. Verifica provenienza, tentativo CI, ZIP e SQL in una cartella temporanea privata del deposito. Pubblica per impronta con link senza sostituzione. Un file esistente diverso blocca la consegna. A parità di dati si può ripetere il deposito. Senza site_sha256 resta il trasporto con review.

Il piano, il preflight e il consuntivo riportano transportSha256. Confrontare la sezione transport della distinta con i materiali. Prima di procedere controllare i voti GitHub e le decisioni applicative indicati nel piano in aggiunta alle eventuali conferme IAM.

## Esecuzione e conferme

Seguire `steps` in ordine, usare `nextA2` per individuare il run e la fase dell'esecutore. Le righe interattive contengono comandi di consultazione e decisioni da dare nel sistema indicato. Non eseguire la lista come script. I passi 4 e 8 richiedono i controlli locali IAM e di isolamento del gestore. Manca un comando unico per applicarli su qualsiasi sito. Non arrestare i predecessori richiesti pronti da apply. Non permettere scritture sui due archivi.

Consultare anche `blockers` prima del cambio. Il preflight sui materiali non dimostra che i percorsi applicativi siano disponibili. Conservare sito, origine, inbox, mirror e politica iniziali. Rileggere IAM dopo il primo delta e verificare la base del secondo. Ritirare lo scope temporaneo dopo la pubblicazione iniziale. Il rinnovo ordinario dei certificati di servizio con la stessa identità SPIFFE mantiene i pin. Una variazione di CA, identità o materiale vincolato richiede un nuovo confronto.

Al passo 6 usare `gh workflow run d213-databases.yml -f until="$END"` con la stessa scadenza del preflight. Leggere la scheda del job plan e confrontare il digest con quello di review apply. La revisione copre la distinta DRAFT completa, la destinazione A2, la sequenza, i vincoli sui valori ancora ignoti e la scadenza. Conservare il file DRAFT originale sotto custodia A2 al percorso iniziale. Il giornale registra solo `["apply"]`. Prima del primo bootstrap A2 ricostruisce tutti e cinque i piani dalla stessa istanza READY.

Dopo il bootstrap usare i comandi aggiornati di `operations plan`. Il parametro `window_run` delle cinque installazioni e di Gateway AVVIO è l’ID del run PostgreSQL riuscito. Usare lo stesso account GitHub che ha avviato quel run. Il primo run ammesso per ciascun modulo resta vincolato alla distinta. A2 ricalcola il profilo con il CID e l’impronta di bootstrap, confronta rete, inventario, destinazione e piano nativo e verifica nuovamente il catalogo vivo prima di MCP. Il giornale dei moduli ordinari derivati ha `approvals=[]`. Un ritorno chiude la finestra. Per RETRY usare i job falliti dello stesso run entro la scadenza. Senza `window_run` la singola installazione conserva la propria review GitHub. Non usare questa modalità per proseguire una finestra rifiutata.

1. Dopo PostgreSQL separato e cinque bootstrap, generare CREATED in una directory distinta. Installare A2 BASE senza MCP. Conservare i file in quella directory anche dopo la generazione successiva. Il riferimento comune alla chiave di impronta appartiene alla radice A2 e deve coincidere con quello delle schede autonome.
2. Installare Onboarding, applicare il Gateway in AVVIO e pubblicare la politica iniziale. Il passo 13 usa `module-install.yml` con `module=semantic` e lo stesso `window_run`. Verificare `apply.result`, la prontezza e la storia SQL. Attendere la fine del run prima di installare UDP e poi Ingestion. La prova di ricerca usa la copia locale.
3. Al passo 15 completare la scheda CSV come indicato sotto. Solo dopo `ALIGNED`, al passo 16 usare `--a2-base "$BATCH/a2.json" --semantic-service "$SEMANTIC_SERVICE"` sul BATCH BASE, con OUTPUT distinto. Le due letture della pubblicazione devono concordare. Il profilo ACKED conserva i percorsi BASE di Gateway e book e aggiunge solo MCP. Il modello MCP vincolato in BASE ammette la sola sostituzione del catalogo. Installare A2 ACKED, aggiornare BATCH, installare MCP e verificare maintenance. Controllare il catalogo.
4. Al passo 18 avviare il solo workflow Gateway con `action=open-chatbot`. La distinta genera `ouf.semantic.discovery.selfcheck.{kind,intent,iri}` da `policy.search` e `tenant` dal sito. Semantic esegue il lavoro interno per generazione e frame. Il piano controlla la nuova banca, il catalogo ACKED, la richiesta del soggetto riservato, la chiave e le impronte, il candidato RDF del mirror e l’audit. Una prova assente o in corso lascia AVVIO e fa riprovare il job entro 35 minuti. Una prova fallita ferma il piano prima della revisione.
5. Confermare una volta l’impronta del piano. Prima di scrivere, il gestore rilegge distinta, generazione, frame, prova e destinazioni. Una differenza ferma l’apertura. Una scrittura fallita attiva il ripristino di AVVIO tramite il giornale. Un guasto temporaneo mantiene la stessa approvazione durante la ripresa. Dopo la pratica privata eseguire `ontopia_check` con source e bundle della pratica per gli ACK UDP e Ingestion. La decisione Internet resta separata.

### Finestra successiva

Se la scadenza interrompe il lavoro dopo il piano, conserva `WINDOW_RUN` del workflow delle banche e il digest `PIANO` della sua revisione apply. Il custode concorda la nuova fine UTC `END` e sul server, da root, esegue

```sh
python3 -I -B /opt/ouf-a2/lib/d213.py "${WINDOW_RUN:?}" "${PIANO:?}" "${END:?}"
```

A2 prende il blocco dell'esecutore, ricostruisce il piano, confronta le approvazioni presenti, l'attivazione e le ricevute già pubblicate. Registra la scadenza successiva separatamente senza riscrivere il piano. Il comando è ripetibile con gli stessi dati. Con 75 attendi e ripeti. Una finestra chiusa da un ritorno resta chiusa. Se cambia l'oggetto approvato occorrono un nuovo piano e la relativa approvazione.

Il comando dice qual è il primo passo incompleto. Se il passo ha già un run registrato riprendi i soli job falliti con `gh run rerun "$RUN" --failed`. Se il suo piano è scaduto prima della registrazione avvia un run nuovo dello stesso workflow con lo stesso `window_run`. Mantieni l'input originale e `window_run`. Se mancava la prima approvazione, completala. Le approvazioni acquisite rimangono valide per lo stesso piano. Ogni fase riconcilia gli effetti incompleti con il proprio giornale e verifica la scadenza prima di scrivere. Se manca persino il piano, verifica che non esistano effetti prima di iniziare una nuova pianificazione.

### Gateway privato al passo 11

Al passo 6 A2 legge con il canale amministrativo già configurato i sei inventari gestiti da Gateway. Vincola nel piano generazione, profilo, puntatore, impronta delle liste complete, predecessore, proiezione AVVIO e ritiri dichiarati. `gateway-return.json` identifica il predecessore. Possono esistere soltanto sue risorse conformi comprese nella nuova proiezione o nei ritiri. Le altre devono mancare. Le liste includono anche i campi opachi e i tempi restituiti da APISIX. GitHub mostra solo l’impronta. Conservare i file del DRAFT accanto a `d213.json`.

Dopo Onboarding usare `gateway-release.yml` con `action=release` e `window_run=$WINDOW_RUN`. A2 confronta nuovamente liste e letture individuali nel piano e in apply. La distinta autorizza soltanto le modifiche della proiezione AVVIO e i ritiri previsti. In caso di `GATEWAY_WINDOW_DRIFT_SEPARATE_REVIEW_REQUIRED` prima delle scritture, confrontare le differenze e usare un nuovo run `release` senza `window_run` con la propria approvazione. Contare una conferma aggiuntiva. Non aprire un altro run con transazione PENDING.

In ripresa A2 verifica gli intenti e le ricevute. Per APISIX riconosce il corpo precedente o quello atteso, per i contenitori verifica identità, configurazione e stato, per le banche interroga l’istanza separata e verifica proprietario, OID e marcatori. Un’indisponibilità temporanea restituisce RETRY. Serve una verifica umana se l’identità è discordante, un corpo parziale o cifrato impedisce il confronto, manca una prova univoca di consegna di un segnale o di un arresto, oppure la compensazione è incerta. Non ripetere queste emissioni. Una distinta scaduta, ritirata o consumata non autorizza un altro run.

| Stato | Percorso autorizzato nel sito isolato |
|---|---|
| AVVIO (release) | API amministrativa HUMAN con bearer personale, login e callback, sessione, CSRF e logout locale della THS permessi. POST e GET amministrativi della scheda CSV. Politica attiva e comunicazioni interne dei servizi autorizzati. |
| APERTO (open-chatbot) | Dopo prova interna e conferma unica, anche MCP, metadati OAuth, THS completa, proposte, discovery e pratica privata. |

La pubblicazione anonima dei dati è esclusa in tutti gli stati. L’isolamento di rete è un prerequisito anche per le rotte senza host. La classificazione conserva i plugin del produttore. Una rotta sconosciuta ferma il piano.

Il piano salva lo stato e le destinazioni locali mancanti in `deferredUpstreams`. Al primo AVVIO le comunicazioni verso Semantic, UDP e Ingestion senza ricevuta di installazione rimangono spente. La loro installazione da sola non cambia APISIX. Per attivarne le rotte interne prima dell’apertura occorre un nuovo piano AVVIO approvato. Verificare in particolare la rotta di lettura del catalogo dopo l'installazione di Semantic e prima dell’ACK. Ogni piano, applicazione e ripresa controlla le destinazioni necessarie. Una destinazione condivisa con una rotta accesa è obbligatoria. Il ritorno verifica le destinazioni della fotografia precedente prima del ripristino.

Per RETRY riprendere i soli job falliti nello stesso run. Conservare `gateway-head`, piano, snapshot, approvazione, intenti e ricevute. Dopo un’interruzione l’esecutore verifica la generazione e rilegge gli effetti prima di proseguire. Il ritorno da APERTO ripristina AVVIO e la relativa ricevuta.

Prova offline dalla radice di deploy con le dipendenze Python del produttore già installate e il checkout locale indicato da GATEWAY.

```sh
OUF_GATEWAY_SOURCE="$GATEWAY" PYTHONPATH=tests python3 -B -m unittest -v test_gateway_release test_d213_pipeline test_site_ontopia test_interruption_matrix.InterruptionMatrix.test_d213_gateway_wait
```

### Scheda unica al passo 15

Il profilo Onboarding installato al passo 10 abilita row-model v2 e row-control, monta `rotte.json` in sola lettura e imposta i workload, incluso MCP. Le rotte locali identificano ONBOARDING e AUTHORIZATION per l’ente. Al passo 12 registrare i descrittori, pubblicare la prima bozza con decisione HUMAN, verificare ACTIVE e togliere `authorization.bootstrap`. Conservare il profilo fino alla conferma.

La CLI emette la richiesta per il trasporto amministrativo del gestore. Usare lo stesso proponente HUMAN e lo scope `authorization.policy.admin`. Non registrare il bearer.

1. Acquisire la fotografia con `tests/integration/site_authorization.sql` sulla nuova banca e la lettura IAM. Fornire anche la GET di `/api/trusted-human/v1/authorization/policies/active` con `--active`.
2. Per `PREPARE` inviare il POST a `/api/trusted-human/v1/authorization/permission-proposals` con `headers` e `body` prodotti, inclusi `Idempotency-Key` e `Arguments`. Dopo una risposta persa rileggere la fotografia. Con ID usare GET sulla rotta seguita da `/{id}`. Senza ID ripetere solo il POST identico con la stessa chiave.
3. Passare la risposta GET con `--status "$PROPOSAL_STATUS"`. Per `HUMAN_THS` mostrare `approvalPath`. La persona verifica revisione, impronta e undici voci. La seconda voce autorizza la lettura del catalogo prima dell’ACK.
4. Per `CHANGES_REQUESTED` visualizzare posizione da 1 e commento in `untrustedFeedback` come testo non fidato. Non eseguirlo. Dopo la correzione o la scadenza verificare nuovamente piano e ACTIVE, poi usare esplicitamente `--prepare-after` con l’ID concluso per una nuova chiave. Una base superata richiede una nuova preparazione sulla base verificata. Una politica estranea impedisce l’allineamento.
5. Rileggere fotografia, stato e ACTIVE. Solo `PUBLISHED`, riferimento finale e politica completa attesa alla versione 2 consentono `ALIGNED`. Conservare stato GET e ACTIVE per il consuntivo.

Per un errore HTTP fornire la proiezione JSON con `status` numerico, `headers` e `body`. Per IAM assente, 5xx o attesa esplicita, il codice 75 mantiene l’attesa in `$STATE/authorization.wait`. Conservare il giornale privato anche dopo riavvio. Rispettare `Retry-After` e usare cinque secondi se manca o è illeggibile. Riprendere con letture aggiornate. Verificare dal vivo isolamento, login, callback, esclusione dei soggetti estranei e perdita della sessione locale dopo il logout.

Nella prova generale il passo `permessi` riprende dalla distinta CREATED. Un amministratore fittizio conferma sulle stesse rotte della pagina THS. Agisce solo sugli indirizzi `.test` del laboratorio usa e getta. Sul sito conferma sempre una persona.

### Prova PostgreSQL riservata all’architetto

Su una nuova banca Onboarding vuota, dopo le migrazioni e prima della prima registrazione, con servizio libpq di sola lettura e TLS verificato, provare la stessa query del banco.

```sh
OUF_D213_ONBOARDING_PGSERVICE="$ONBOARDING_SERVICE" PYTHONPATH=tests python3 -B -m unittest -v test_site_authorization.Authorization.test_empty_onboarding_postgresql
```

Su PostgreSQL 17 separato, con migrazioni Semantic applicate e un servizio libpq di sola lettura con TLS verificato, eseguire dalla radice del repository. Il test controlla la compatibilità delle query con lo schema tramite LIMIT 0. Nessuna scrittura o migrazione. Le righe sintetiche con la forma scritta da Semantic e i rifiuti per chiave, lingue, stato, generazione del worker, frame, candidato, contenuto e audit sono in `test_worker_rows`, che la CI esegue sempre su un PostgreSQL vuoto.

```sh
OUF_D213_TEST_PGSERVICE="$SEMANTIC_SERVICE" PYTHONPATH=tests python3 -B -m unittest -v test_d213_pipeline.Pipeline.test_worker_postgresql
```

Per la verifica applicativa, dopo il collaudo CSV, usare anche il comando `tools.site_profile.ontopia_check` generato al passo 18. Il test SQL isolato non dimostra la raggiungibilità del Gateway.

| Decisione | Conferme ordinarie | Dove verificare |
|---|---:|---|
| Deposito, cinque moduli e AVVIO derivati | 0 | Confronto con la distinta approvata |
| PostgreSQL e distinta | 1 | GitHub, impronta di plan e scadenza UTC |
| Apertura | 1 | GitHub dopo la prova interna |
| Permessi | 2 | Pubblicazione iniziale e scheda CSV |
| Pratica e pubblicazione | 1 + 1 facoltativa | Scheda della pratica, poi eventuale decisione Internet |

Leggere `github.after`, `iamApprovals` e `technicalMinimum` di `operations plan`. Il minimo include la decisione Internet. Conferme IAM, piani AVVIO separati e richieste locali dell'installatore vanno verificati sul caso concreto. Il verbale finale resta separato.

## Ripresa, consuntivo e ritorno

```sh
python3 -B -m tools.site_profile.operations receipt "$BATCH" "$STATE" \
  --permissions "$DB_SNAPSHOT" "$IAM_SNAPSHOT" "$ACTIVE" "$PROPOSAL_STATUS" --jobs "$JOBS" \
  --review "$RETURN_REVIEW" --proof "$RETURN_PROOF"
python3 -B -m tools.site_profile.window "$BATCH" "$STATE" --routes "$ROUTES" --return
```

Le opzioni sono facoltative e indipendenti salvo la coppia review/proof. Usare gli stessi snapshot di authorization_step e la risposta ACTIVE. Per ogni run interessato, JOBS contiene l'export già disponibile di `gh run view "$RUN" --json databaseId,jobs` in `$RUN.json`. Si contano le durate dei job operativi e, separatamente, gli intervalli fra job e i job di revisione, compresa la coda. Non sono minuti di lavoro umano. Senza misure il valore è null. PLAN indica che manca una ricevuta verificata. Il documento non autorizza aperture. Il digest receiptSha256 esclude il campo stesso.

La prova di ritorno usa `release.separate_return` e la revisione indipendente delle osservazioni. `returnAvailable` vale alla data della prova, non garantisce disponibilità in tempo reale. Bloccare ingressi, isolare i nuovi writer, mantenere revoche e ACK. Invertire solo il prefisso installato, rileggendo dopo ogni ritorno. Ripristinare listener e binding ai vecchi archivi e verificare identità, SQL, permessi e prova applicativa prima di riaprire. Nessun downgrade o cancellazione.

Per RETRY riprendere i soli job falliti con `gh run rerun "$RUN" --failed`. Con `WINDOW_EXPIRED` usa la [finestra successiva](#finestra-successiva). `WINDOW_CLOSED` impedisce di proseguire una finestra ritirata. Non rinnovare il termine modificando il giornale. Se manca la ricevuta di un effetto già richiesto, conservare il giornale e riconciliare il run prima di procedere.

Ogni riga indica la ripresa. Codice 75 significa attesa e nuova lettura con gli stessi input. Codice 2 indica materiali assenti o incoerenti. Non ripetere dispatch o claim. Il percorso applicativo del banco può richiedere una ripresa manuale. Mancano ricevute uniformi per isolamento, decisioni esterne e pubblicazione reale. Verificarle prima del verbale.

## Prove riservate all'architetto

Su laboratorio Linux dedicato con immagini già disponibili, export dei cinque percorsi SQL generato dal banco e test di ritorno inclusi. CI_INPUT è il ci.json privato della prova generale con i sorgenti locali.

```sh
export PYTHONPATH=.:tests:tests/integration
OUF_SQL_DIRECTORIES=$(python3 -B -c 'import json,sys,prova_generale as p; print(json.dumps(p.sql_directories(p.load(sys.argv[1]))))' "$CI_INPUT")
export OUF_SQL_DIRECTORIES
python3 -B -m unittest -v test_postgres_generation.SeparatePostgres.test_executor_databases \
  test_postgres_generation.SeparatePostgres.test_real_migrations
```

Per la prova del JAR Semantic impostare SEMANTIC_JAR e SEMANTIC_JDK_IMAGE con il JAR qualificato e l’immagine JDK locale. Per la lettura del worker indicare con OUF_D213_TEST_PGSERVICE un servizio PostgreSQL 17 separato, con TLS verificato e le migrazioni Semantic applicate.

```sh
python3 -B -m unittest -v test_postgres_generation.SeparatePostgres.test_round_trip
python3 -B -m unittest -v test_d213_pipeline.Pipeline.test_worker_postgresql
```

La prova del JAR verifica la migrazione reale.

Eseguire il workflow `prova-generale.yml` sulla revisione qualificata. Dopo percorso e prima di spegni esegue in sola lettura l'equivalente di

```sh
python3 -B -m tools.site_profile.operations simulate /var/lib/ouf-lab-csv732/live < "$RUNNER_TEMP/prova.log"
```

Il log temporaneo conserva solo misure numeriche e impronte di chiusura del giro e del lotto. Le misure sommano le porzioni dello stesso passo. Il tempo macchina è quello trascorso nelle funzioni misurate meno le pause esplicite del pilota. Non comprende preparazione del runner, attese esterne della shell o decisioni umane reali. LAB_ONLY distingue gli adattatori del banco. LAB_PUBLIC_REOPENED vale solo per il laboratorio. La simulazione non misura la durata futura del cambio.
