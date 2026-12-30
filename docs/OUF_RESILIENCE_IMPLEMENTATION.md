> **Regola vigente per la ripresa (D-155 e D-174).** Le tranche e i budget HUMAN descritti sotto documentano prove storiche. Per i guasti transitori vale la [policy aggiornata](OUF_RESILIENCE_POLICY.md). Una sola sonda alla volta sulla causa, intervalli crescenti, incidente aperto e ripresa automatica senza limite complessivo. Richiedere nuova autorizzazione umana solo per modifica dell’oggetto autorizzato o scadenza del mandato.

> **Policy di piattaforma vigente:** [Resilienza, quarantena, incidenti e alert — v3](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_POLICY.md). Obbligatoria per sviluppo e revisione; [adozione e prove](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_ADOPTION.md).

# Resilienza OUF: implementazione e chiusure residue

## Current target state — R12 operational recovery confirmed, 11 October 2026

The operator supplied a successful VPS activation receipt: `TWO_FLOW_RESILIENT_LEASE_ACTIVE_AND_RENEWED`, worker `ACTIVE / RENEWED`, two renewals, one approved address per flow and exit 0. [Target receipt](../evidence/resilient-r12-active-target-20261011.json). This supersedes historical pending/failed observations below: the R10 lease incident has recovered through R12 at the activation observation, using the existing two flows and configuration.

The source-bound entrypoint requires the actual NET_ADMIN-only production guard to pass before consuming the R12 claim and verifies native lease readiness before reporting success. The successful receipt is operator-reported evidence of that path, not a direct assistant SSH read. The logical incident remains `34b9533ea3d8931bb9971ef7fa3b2ad9f423d5504350faa63421869f79817a73`; one recovery attempt and two renewals are reported. Consumed R10/R11 claims are preserved; cumulative recovery history is retained by the qualified transition. **Do not rerun R10, R11 or R12 applies.**

Service: `ouf-semantic-provider-lease-resilient-r12.service`. Target evidence: `/etc/ouf/deploy-snapshots/semantic-resilient-lease-recovery-r12-y048hyms`. No container lifecycle operations, private-key reads, signatures or provider calls by the worker are reported. Automatic restart and boot enablement remain disabled.

This observation establishes lease readiness at activation. It does not prove continuing availability, application health, application cutover, a fresh CSV end-to-end, release acceptance or whole-platform industrialization. Outage/pause/recovery, exhaustion and revocation are qualified in isolated CI; they have not been deliberately exercised on this target after activation. Future failures remain subject to the bounded resilience policy, with fresh evidence and authority required for restoration.


La [politica v1](OUF_RESILIENCE_POLICY.md) è il default di progetto dal11 ottobre2026. Gli AGENTS.md dei sette repository la richiamano; questo registra una regola di lavoro, non certifica ogni runtime esistente.

## Recupero finito delle lease qualificato

Sorgente587d436b972def56911c01d80d3bb1e0b5611035, [run38102725541](https://github.com/GioNob/ouf-deploy/actions/runs/38102725541), job114361821303 SUCCESS. [Evidenza](../evidence/bounded-resilient-lease-qualified-20261011.json).

- bounded_recovery.py: protocollo prospettico di recupero con deadline per tentativo, doppio budget tempo/tentativi, backoff/jitter/Retry-After, guardia locale durante la pausa, cancellazione, riconciliazione degli esiti incerti. ATTEMPTING/PUBLISHING persistiti prima degli effetti; nessun replay implicito.
- recovery_journal.py: checkpoint privato0700/0600, JSON limitato e senza chiavi duplicate, CAS/flock brevi, fsync e sostituzione atomica; nessun lock del journal durante callback/attese. Un journal già esistente o parzialmente inizializzato non viene ricreato.
- resilient_lease_adapter.py: revoca verificata degli unici set posseduti, nuove osservazioni DNS fuori dal lock condiviso, transazione atomica solo dopo nuova verifica di scope/configurazione/ownership, controllo TTL positivo e deadline in entrambe le famiglie. TTL troppo corto resta un'indisponibilità temporanea solo dopo revoca verificata; identità/integrità ignote bloccano.
-16 test significativi: outage virtuale4ore, limiti finiti, durata dei tentativi, Retry-After, jitter, revoca/cancellazione nella pausa, generazione/custodia/clock drift, esito ambiguo, journal POSIX riaperto, nessun lock sulle callback, errori storage prima del tentativo e dopo la pubblicazione, processo vivo a budget esaurito.
- Prova nativa: DNS UDP e nft effettivi in namespace CI isolato, quattro ore accelerate solo con set vuoti,21 tentativi, journal riaperto; DNS positivo ma finestra troppo corta mantiene la pausa; DNS fresco sufficiente apre entrambe le famiglie; revoca successiva blocca query. Scope, profilo CI e metadata sono sintetici. Vecchie fonti/claim sintetici invariati.

## Condizioni per collegare il prossimo worker

Il controller gestisce un episodio di recupero; ACTIVE restituisce il controllo al normale owner. Non è ancora il servizio di rinnovo target. L'entrypoint deve:

1. Verificare custodia di tutti gli antenati, file/moduli/comandi immutabili, fonte e complete OCI/peer/generazioni reali; costruire un nuovo scope finito per recupero e revoca. Il helper journal non concede questa autorità.
2. Legare policyHash, contextRef, generationRef e journal al nuovo claim proprio; nessun reset di budget, ricreazione automatica del journal o riuso della claim R10 consumata. Stato inflight dopo crash richiede riconciliazione.
3. Richiamare il recupero per guasti transitori nella supervisione di rinnovo; mantenere il loop locale osservabile nei parked state, liveness distinta dalla readiness, cancellazione/revoca verificata, incidentId e dedup persistenti. Nessun lock condiviso durante backoff/DNS.
4. Applicare le deadline nei trasporti e nei comandi: il controller fornisce la deadline ma non può interrompere callback Python arbitrarie. Qualificare guasti e latenze del nuovo servizio reale, non dedurre disponibilità dalla sola prova isolata.
5. Gestire RECOVERY_JOURNAL_OR_STATE_UNPROVEN e SAFE_PAUSE_AND_RECOVERY_STATE_UNPROVEN come blocchi osservabili senza nuovi effetti/retry: la prima prova la pausa; la seconda non la prova. Se la persistenza è inaffidabile non si inventa un checkpoint o un nuovo budget. Il wrapper tenta la revoca indipendente prima di segnalare l'errore.
6. Provare la nuova chiusura completa prima di qualsiasi apply target; il precedente preflight root è sospeso. Nessun R10 restart/enablement, nuova firma, grant HUMAN o cutover implicito.

## Adozione negli altri percorsi

| Owner | Criterio di chiusura per il proprio runtime |
|---|---|
| Ingestion | Ripresa dal checkpoint committed, stesso ingestionRunId/idempotency key, nessun lock/TX nelle attese; outage, dedup e catch-up OA persistenti. PET1.3 §15/§24/§46. |
| UDP/Lake | Pause delle dipendenze senza duplicare materializzazioni/ACK; conservare identità, lineage e budget di risoluzione; riconciliare scritture ambigue. PET1.3. |
| Semantic | Worker/job e dipendenze provider con checkpoint e budget finiti; recovery distinto da approve/publish e da salute applicativa. PET1.3. |
| Onboarding/THS | Conservare versioni ACTIVE e decisioni umane; retry delle sole operazioni sicure, mai duplicare approvazioni/proposte. PET1.6. |
| Gateway | Retry solo read-only/idempotenti o con dedup provata; default deny e allowlist DNS/lease, revoca senza estendere TTLzero. PET1.5 T11/T11.3. |
| MCP | Proiezioni owner/capability/readiness coerenti, OA con incidente deduplicato e catch-up autorizzato; nessun nuovo dominio di autorità. PET1.4. |
| Deploy | Custodia e combinazioni source-bound, prove native/fault della combinazione candidata; nessun retry cieco di apply monouso. Blueprint/Matrix1.7 e PET owner. |

Questi sono criteri da verificare e integrare nei percorsi esistenti, non dichiarazioni di conformità già raggiunta. R3, acceptance completa e residui F0–F11 rimangono aperti; Cinema e Teatri già acquisiti si conservano.


## 11 ottobre2026 — policy di piattaforma v2 e prima tranche HUMAN integrata

L'owner ha confermato quarantena persistente, isolamento dello scope indipendente, budget finiti, nuovi budget concessi da HUMAN, sessioni atomiche/fencing, capacità protetta e recupero graduale. [Policy v2](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_POLICY.md) e AGENTS.md aggiornati nei sette repository; [registro di adozione](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_ADOPTION.md). Riferimenti PET/AWS nominati nel documento, nessun nuovo broker/incident service o grant di dominio implicito.

[Ingestion PR34](https://github.com/GioNob/ouf-ingestion-runtime/pull/34) integrata in main, merge6f583ca6b226a63c4a9b55df19f28728c4fd9348. Candidato qualificato80bcb2f8c1f478c0b6d18c46b9eeff5cede5f68f: [PostgreSQL38104209271](https://github.com/GioNob/ouf-ingestion-runtime/actions/runs/38104209271), job114366142916,35 test PASS inclusi16 nuovi; [module38104209251](https://github.com/GioNob/ouf-ingestion-runtime/actions/runs/38104209251),134 test senza errori/failure e controlli supply-chain/nonroot/DR SUCCESS. Tutti gli altri gate owner/pairwise/serving/publication/GIS/continuity sullo stesso candidato sono SUCCESS. [Evidenza](https://github.com/GioNob/ouf-ingestion-runtime/blob/main/evidence/human-recovery-budget-qualified-20261011.json).

V15 additiva introduce un ledger di sessioni, non reset del budget storico. La ripresa originale del run PAUSED richiede HUMAN+capability+tenant+decisionRef e preflight baseline fuori dalla TX; grant/sessione e cambio stato atomici su control_version. Default versionato128 batch owner/24ore, limite100 record/45secondi del loop per batch, una batch recovery posseduta alla volta; limiti finiti personalizzabili. Non è il conteggio di tutti i retry HTTP. Budget verificato prima I/O e pubblicazione; risultato remoto tardivo non avanza handoff/checkpoint. Scheduler non crea nuovi run intorno all'incidente esaurito OPEN, vecchi claim e percorsi unclaimed non aggirano la sessione. Issue risolta soltanto dopo completamento reale e ACK/drain. Dati/checkpoint/lineage/idempotency e storico fallito preservati.

La prima prova38104025072 fallì soltanto per operatore JSON ? nella query di test con JdbcClient; correzione jsonb_exists, senza modificare quel comportamento produttivo, e riesecuzione PASS. La fixture legacy HUMAN_USER è stata allineata a HUMAN+capability del SDK, non rilassata l'autorizzazione.

Adozione completa ancora aperta: retry automatici del worker, budget iniziali/source/publication/dispatcher/replay storico, circuiti/quote multi-run, capacità/retention/backpressure della quarantena e superfici operatore THS/MCP. I rolling counter circuit esistenti non sono nuove concessioni di budget. Nessuna migration/apply sul VPS, cutover, firma o replay R9/R10; precedente root preflight sospeso. Cinema/Teatri e gap PET/F0–F11 preservati. La suite DR prova la fixture nominata, non il recupero dell'intera piattaforma o dei nuovi ledger popolati sul target.


## 11 ottobre 2026 — resilienza v3 e prima tranche Operational Awareness

[Policy canonica v3](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_POLICY.md) obbligatoria, [registro con prove](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_ADOPTION.md) e [piano di allineamento](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_OPERATIONAL_RESILIENCE_PLAN.md). Comprende retry finiti, quarantena/budget umano, un incidente per dipendenza con lavori coinvolti separati, catch-up persistente, crisi su segnali attuali e alert deduplicati.

Integrate MCP PR51, Ingestion PR35 e Gateway PR59: priorità prima dei limiti, recuperi vecchi visibili nel catch-up supportato, conteggi Gateway dell'intera finestra e troncamento esplicito. Prove: MCP full38105960598/race38105960600 e gate sicurezza con0 vulnerabilità raggiungibili dopo aggiornamento Go/dipendenze; Ingestion native21/module137 test; Gateway229 test + APISIX reale. [Evidenza](https://github.com/GioNob/ouf-deploy/blob/main/evidence/operational-priority-qualified-20261011.json).

Restano OPEN cursor/checkpoint operatore, grouping multirun per dipendenza/contatori impatto, detector/quote/capacità, outbox alert e integrazione target multi-owner/autorizzazioni. Reference/fixture e summary di finestra non provano conformità globale o salute corrente. Nessun deploy VPS o email; R9/R10 consumati e precedente preflight sospeso. Le accettazioni precedenti restano preservate.


## Checkpoint storico: supervisione continua qualificata prima del recupero target

[PR1](https://github.com/GioNob/ouf-deploy/pull/1), candidato da92a02e8fc246dbf77ac0584321039d13d2436a:62 test e collaudo continuo systemd/DNS/nft PASS. Recupero iniziale e rinnovi collegati, budget di recupero cumulativo persistente che non conteggia intervalli sani, esclusione dei worker concorrenti, deadline di trasporto e stati parcheggiati osservabili. [Implementazione, prove e intake operatore](R10_CONTINUOUS_RECOVERY.md), [evidenza](../evidence/continuous-resilient-worker-qualified-20261011.json).

Non è ancora l'entrypoint target source-bound. Il tentativo read-only tramite runner riporta NOT_EXECUTED_ROOT_PERMISSION_UNPROVEN_OPERATOR_REQUIRED; servono i binding protetti correnti prima della chiusura del nuovo entrypoint e della sua applicazione. R10 precedente consumato/QUIESCED resta storico; nessun riavvio o apply. CSV successivo alla risoluzione operativa, come richiesto dall'owner.

## R11: intake corrente acquisito e nuovo entrypoint qualificato

La ricevuta operatore del 11 ottobre, 15:07 CEST conferma binding correnti, vecchio R10 failed/QUIESCED e set vuoti; non concede autorità di apply. Il nuovo R11 sigilla codice, claim esclusivo, configurazione, OCI dei ruoli, peer reciproco, generazioni e comandi. Qualificato al commit d0048f428bbe5bc499c5d5d5e9c3e407b573f835 con 40 test mirati e applicazione/rinnovo/pausa/ripresa/blocco/revoca reali in CI isolata. [Evidenza](../evidence/resilient-r11-entry-qualified-20261011.json) e [consegna](../releases/provider-resilient-r11-approved-20261011.sh). Il controllo runtime del peer conserva NET_ADMIN soltanto; non usa nsenter né aggiunge SYS_ADMIN.

Il recupero usa i due flussi e il Semantic esistenti. Il cambio applicativo Semantic resta distinto. Applicazione target, ricevuta di due cicli attivi/TTL positivi e verifica operativa ancora OPEN. Non riavviare il vecchio R10. La delega di sviluppo non è una decisione semantica THS; questa consegna risponde alla richiesta esplicita di recupero tecnico R10.

## Correzione R12 del guard con privilegi minimi

La diagnosi target prova il difetto R11: errno13 nella lettura /proc namespace con NET_ADMIN soltanto, mentre root passa. [R12 e gate preclaim](R10_CONTINUOUS_RECOVERY.md), [qualificazione](../evidence/resilient-r12-qualified-20261011.json), [consegna](../releases/provider-resilient-r12-approved-20261011.sh). Identità tramite nsfs Docker sigillata; nessun privilegio aggiuntivo. Gate di produzione realmente eseguito con capability ristrette prima del claim; arresto soltanto del predecessore bloccato, incident e budget cumulativi conservati. Parcheggio restituisce exit2 e motivo esplicito. Target apply e recupero operativo sono ora confermati dalla ricevuta R12 dell'operatore, riportata in apertura. Le qualificazioni isolate restano distinte dall'osservazione target e dall'accettazione applicativa.

## Crash reconciliation and newly identified runtime gap — 11 October 2026

[Qualification](../evidence/semantic-transition-crash-qualified-20261011.json): seven journal tests and a real isolated Docker/PostgreSQL crash fixture pass at [run38156389130](https://github.com/GioNob/ouf-deploy/actions/runs/38156389130). Create, pause and release effects reconcile the same container/process after abrupt death; partial start without pause is denied. Committed migrations and later writes survive reconciliation. No previous snapshot is restored automatically. The predecessor incident/history and consumed intents are retained. The production authorization checkpoints in this fixture are synthetic; this is not a qualified production installer, target cutover or application acceptance.

The exact Semantic candidate source622614b0040cf11be2f6c7e3568733a488ca4ca8 has an additional open policy gap: discovery fails after the first provider failure, publishes candidates before fenced completion, and drains an unbounded worker loop. Neither resource-startup qualification nor current artifact scanning establishes resilience. Deployment of this candidate is held pending durable finite retry budgets, shared dependency incident/circuit handling, safe failure classification, bounded scheduling and stale-worker fencing. Its existing private creation plan remains historical preparation; a replacement source/image must receive fresh provenance, security, compatibility and current target bindings before effects. No rerun of R10/R11/R12 or completed preparation is requested.

## Source correction checkpoint: classification and bounded polling

[Source checkpoint](../evidence/semantic-discovery-resilience-source-checkpoint-20261011.json), immutable Semantic source[e5aabd9d4495](https://github.com/GioNob/ouf-semantic-registry/commit/e5aabd9d4495792d244a792e98798b33aef682ba), branches from the exact candidate rather than the diverged main branch. The actual HTTP adapter passes55 checks covering status classification, Retry-After seconds/date, body deadline and preserved interruption. TLS/unknown classification uses exception fixtures and does not claim a live TLS/IAM provider test. [Native run38157944652](https://github.com/GioNob/ouf-semantic-registry/actions/runs/38157944652).

The worker now yields after at most8 claimed jobs by default, configurable1–32, stops claims on thread interruption, and preserves its local single-invocation fence. Six bounded worker tests pass; the full Java/PostgreSQL module job reports96 tests,0 failures,0 errors,2 skipped. [Module run38157944702](https://github.com/GioNob/ouf-semantic-registry/actions/runs/38157944702), job114524703425. The container/security job of this new source is separate and is not promoted from the historical image's scan.

Durable shared dependency budgets/incidents, fenced atomic candidate publication and authorized new HUMAN budget sessions remain open. The previous image and private creation request do not identify this changed source. No target apply or R12 change occurred. CSV/ingestion/ACK/search acceptance remains open.
