# D-163 A · Sorveglianza e consegna THS

Il codice rimane spento. Nessun dato di installazione nel repository. La prima classe prevista
è MCP con `migrationMode=none`, nessuna migrazione e nessuna retention aggiuntiva. Per profili
con impronte dipendenti dal run si richiede coincidenza esatta del piano. Se il sito non può
produrre tale prova, mantenere il candidato bloccato. Non abilitare classi senza prova di
recupero completa, inclusa la perdita del CID alla CREATE.

## Attivazione progressiva

1. Il prossimo install completo A2 consegna i due moduli e le unità sotto la root privata.
   Con `updates.json` predisposto nella root A2 collega le unità e abilita il timer ogni cinque minuti.
   I workflow update-dispatch e update-surveillance accettano solo workflow_dispatch.
   Il timer A2 riconcilia le ricevute. La pianificazione avviene in Actions.
   Il file e i file dei token devono appartenere a root e restare privati. Il servizio usa
   gli stessi lock di installazione ed esecuzione di A2. Nessun nuovo sudoers.
2. Configurare il runner dedicato con `UPDATE_RUNNER` e `UPDATE_PROFILE` (file privato),
   Python 3.11+, jsonschema con controllo date, Trivy, govulncheck e OSV Scanner v2.
   Richiede una directory persistente privata per SQLite, archivi e sorgenti verificati,
   senza accesso al socket Docker. Nessuna esecuzione di script di build dal repository
   osservato. Configurare due segreti Actions per client IAM distinti.
   Il produttore usa `UPDATE_PUBLISH_TOKEN` con `ouf.updates.publish` solo per gli avvisi.
   Il processo di rilascio usa `UPDATE_RELEASE_TOKEN` con `ouf.updates.release` per
   `release/*`. Anche `ownerTokenFile` di A2 richiede il client di rilascio.
   Limitare `UPDATE_SOURCE_TOKEN` alla lettura di CI e repository autorizzati, con
   scrittura di contenuti e PR solo durante la preparazione delle correzioni.
3. `update-schedule.yml` gira su ubuntu-latest con il solo permesso Actions di scrittura.
   Con runner configurato, richiede il dispatch della scansione ogni ora se
   `UPDATE_SCAN_ENABLED` e quello della consegna ogni 15 minuti se
   `UPDATE_DISPATCH_ENABLED` o `UPDATE_RECONCILE_ENABLED`. Tutti spenti per default.
   Il runner legge dal profilo privato `intervalHours` (24-2160, default 168)
   e l'eventuale `reservationRef` univoco per un controllo immediato. Il journal
   SQLite condiviso tra i giri registra il consumo, la copertura e l'ultimo COMPLETE.
   **Limite aperto.** La modifica della cadenza da THS e la prenotazione del controllo
   immediato da THS sono senza proprietario. Claude assegnerà queste funzioni.
   La lettura dei campi del profilo non implementa i comandi THS.
   Le consegne continuano tra scansioni. Il journal registra come SUPERSEDED le revisioni
   superate dello stesso avviso e le elimina dalla coda.
   Qualificazione e PR fallite non invalidano la copertura. SQLite conserva i tentativi
   per avviso e operazione. Si riprova dopo 1, 2, 4, 8, 16 e poi 24 ore, senza nuova
   scansione. Una scansione completa aggiorna le attività ancora pertinenti.
4. `UPDATE_PR_ENABLED` abilita la sostituzione puntuale su manifest consentiti. Verificare
   gli effetti del merge dalla root del repository con il diff completo, inclusi i file nuovi,
   su stdin di `python -m tools.update_surveillance.preflight`. Un risultato non vuoto richiede
   controllo umano. Nessun merge automatico. `UPDATE_NOTICE_PUBLISH_ENABLED` invia osservazioni
   e aggiorna i riferimenti stabili di incidente e rischio. LOW resta solo nello storico.
5. Attivare `UPDATE_RECONCILE_ENABLED` per mantenere la lettura delle consegne anche quando
   si spegne `UPDATE_DISPATCH_ENABLED`. Quest'ultimo deve essere attivo sia in Actions
   sia nel profilo A2 per nuovi effetti. I claim A2 già scritti vengono riconciliati dal timer
   anche dopo lo spegnimento. `THS_RELEASE_MANDATE_ENABLED` in A2 abilita la verifica
   supplementare del mandato v1. Le approvazioni environment restano sempre obbligatorie.

## Materiali privati

Il profilo del runner e quello A2 condividono `owner` (base HTTPS), `tenantId`,
`installationRef`, `issuer`, `mcpInstance`, `repository` sorgente, `publisherWorkflow` e
`updateRoles` da `iam.updateRoles` del profilo sito. Le chiavi sono `ouf.updates.read`
e `ouf.updates.confirm`. I placeholder Gateway sono `iam.<permesso>.externalRole`.
A2 legge inoltre `ownerTokenFile`, `githubApi`, `sourceTokenFile` di sola lettura
e `preMergeQualified`. Il runner legge `deploy`, `branch`, `history`, `components` e `proofs`.

Per ogni istanza in `components` servono la proiezione `release` del generatore sito,
`observed` indipendente (status READY, cid, imageId, frameSha256, observedAt entro un'ora),
`version`, `packageRef`, `archive` Docker save con layer non compressi ed eventualmente
`manifest` OCI con `observed.manifestDigest`. La proiezione deve riferirsi al predecessore
del sito. I materiali di scansione sono `source`, `javaArtifacts` per Maven, `osv` per
altri formati, `assessment` per advisory:pacchetto, `support.revision` e `support.entries`
con campi motivazionali v1, problem, type, evidenceRefs da fonti ufficiali e notifyAt.
Per le PR fornire repository, branch, manifests ed edits per problema (path, blob Git,
before, after). Per casi complessi serve una correzione qualificata nel repository sorgente.

Le prove per dedupKey comprendono candidate (campi aggiuntivi v1), plan A2 completo privato,
testedCommit, effects, eventuale preMergeQualified e recovery (planSha256, status RECOVERED,
imageId e ready). Acquisirle dal qualificatore del sito in sola lettura. Il runner pubblica
solo impronte e campi v1. Gli hash usano SHA-256 del JSON ordinato ASCII compatto Python.
`proposalHash` esclude soltanto i campi mutabili in `core.MUTABLE`. La data di prima osservazione
resta stabile attraverso le revisioni. I riferimenti plan e recovery sono in evidenceRefs.
Conservare il journal e le evidenze private per 24 mesi (D-039).

## Interfacce di integrazione richieste a B, D ed E

Percorsi relativi alla base autenticata, JSON, POST salvo indicazione. Le API tecniche
non sono strumenti MCP. Il server deve verificare identità tecnica, ruolo, tenant,
stato e contenuto per ogni mutazione, rendendo idempotenti le ripetizioni esatte.

- Base `/api/internal/v1/onboarding/updates`. POST `/notices` riceve commandKey, notice
  e per HIGH/CRITICAL overdue. Conferma commandKey dopo il commit. Un errore lascia in
  coda solo le righe senza conferma. Nessuna riapertura implicita di decisioni.
- Per il collector Gateway configurare nel profilo `incidentStatus`, percorso privato
  POSIX condiviso, con directory protetta e UID/GID del produttore attesi dal collector.
  Dopo una scansione completa Deploy pubblica atomicamente il file 0600
  `ouf.update-incident-status.v1`, senza contenuto amministrativo. Dimensionare max-age
  sulla cadenza. La generazione deriva dal journal. Un errore di scrittura permette
  di ritentare al giro successivo senza ripubblicare avvisi confermati. Le scansioni
  parziali preservano il file precedente. Il journal conserva per ogni scansione completa
  le immagini installate dei componenti esaminati. Solo l'assenza del problema sullo
  stesso componente con immagine diversa dall'ultima osservazione verifica il trattamento.
  La ricomparsa anche a gravità inferiore revoca la verifica.
- Il task E aggiorna manualmente RISCHI.md nel registro privato tramite riskRef
  e incidentRef dello storico HIGH/CRITICAL. Nessuna API HTTP di rischio o incidente.
- GET `/release/outbox` restituisce elementi con notice, decision e delivery.
  La decisione include noticeId, revision, proposalHash, decisionRef, action
  CONFIRM_INSTALLATION, revoked, expiresAt e actor verificato con subjectRef, kind HUMAN,
  channel THS, issuer, tenantId, externalRoleRefs, scopes e activeGrants aggiornati.
  PENDING → RESERVED con `/release/reserve`, CAS unico per key (hash di [noticeId,revision])
  e proposalHash. Solo il vincitore riceve reserved=true. `/release/unobserved` registra
  una ricerca negativa, senza autorizzare il replay di un dispatch incerto.
  `/release/run` associa un unico releaseRunRef e porta a RUNNING dopo riscontro GitHub.
  Un run terminato senza effetto va riconciliato con A2 prima di dichiarare fallimento.
- A2 chiama `/release/authorize` con key, releaseRunRef, releasePlanHash, deployCommit.
  B restituisce notice RELEASE_RUNNING, decision ed eventuale mandate da un canale autenticato.
  `/release/consume` ricontrolla revoca, validità, decisionRef, proposalHash e vincolo di run
  sotto lock, confermando lo stesso oggetto con consumed=true. Il claim locale precede l'effetto.
  `/release/receipt` risponde con key e state. Solo ricevuta e osservazione attiva coerenti
  consentono INSTALLED o RECOVERED. Se la risposta si perde, A2 reinvia la ricevuta salvata.
  A2 salva l'intento prima del consumo remoto. Se la risposta si perde, il timer verifica
  il predecessore attivo e segnala RELEASE_FAILED con receiptRef pari al digest del claim, senza avviare un secondo apply.

I test offline usano l'Engine simulato della suite MCP. Restano da qualificare gli endpoint
reali, la custodia dei materiali, l'esecuzione systemd e il banco di prova reversibile.
