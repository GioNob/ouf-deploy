# Worker del registry v2: ricevuta datata e verifica durevole (sprint-01, task-30a)

Riferimenti: D-029, D-031; `_handoff/sprint-01/analysis-task30-registry-receipt.md`; registro dei mandati in `docs/OUF_SEMANTIC_AUTHORITY_MANDATES_20261114.md`; job di rinnovo in `docs/OUF_SEMANTIC_MANDATE_RENEWAL_20261114.md`.

## Perché un pacchetto nuovo
`tools/semantic_registry_operational_owner/` (v1) è fissato per hash nelle closure dell'installazione M2 discovery: `tools/m2_discovery_installation_profile/*_sources.json` e `lease_capsule.py` fissano `core`, `store`, `guard`, `contract` e `installation`. Per questo la v2 è un pacchetto separato, `tools/semantic_registry_operational_owner_v2/`, con un builder dedicato, `scripts/build-registry-operational-owner-v2-capsule.py`. La v1 resta invariata byte per byte, e la CI della v2 lo verifica.

## Differenze v1 → v2
| | v1 | v2 |
|---|---|---|
| Ricevuta | `…installation-receipt.v1`, senza tempo | `…installation-receipt.v2` con `attestedAt` (epoch int) firmato, campi esatti |
| Configurazione | `verification` {trustPolicy, openssl, context} | più `mandateLedgerRoot`, per default `/var/lib/ouf-authority-mandates/base` (task-28) |
| Verifica a ogni ciclo | firma `CREATION_ATTESTATION` nella finestra **corrente** dell'attestor | firma verificata con la chiave dell'ancora base e mandato `at(attestedAt)` dal registro; chiave mai revocata |
| Sandbox systemd | — | il registro della base è montato in sola lettura; `key_isolation` lo esclude per le chiavi |
| Capsula | 8 sorgenti | 10 sorgenti: più `durable` e `tools.semantic_authority_mandates.mandates` (byte identici al file del registro) |

Restano identici:
- la firma (envelope `ouf.semantic-deployment-detached-signature.v1`, dominio `OUF-DEPLOYMENT-EVIDENCE\0V1\0`, OpenSSL vincolato);
- la configurazione fissata per hash nella unit;
- i sorgenti in esecuzione, il fence, la credenziale e l'output.

## Verifica durevole (`durable.verify_receipt`)
1. `attestedAt` è intero e ≤ `now + 300`. Codici: `DATED_INSTALLATION_RECEIPT_REQUIRED`, `RECEIPT_ATTESTED_IN_FUTURE`.
2. Il registro della base si legge in sola lettura con `mandates.MandateLedger`: custodia, catena, invarianti e niente temporanei. Le violazioni restituiscono il codice di `mandates.py`, per esempio `MANDATE_TEMPORARY_ENTRY_PRESENT` o `MANDATE_GENERATION_GAP`.
3. Envelope esatto: ruolo `CREATION_ATTESTATION`, issuer `attestorRef`, scope e `payloadHash`.
4. La chiave non è mai stata revocata, né nell'ancora né nel registro (`ATTESTOR_KEY_REVOKED`).
5. `at(keyRef, attestedAt)`: stato `ACTIVE`, ruolo e issuer concessi dall'ancora, `notBefore ≤ attestedAt < expiresAt` (`ATTESTOR_MANDATE_AT_ATTESTATION_REQUIRED`).
6. Verifica Ed25519 con la chiave pubblica dell'ancora (`DETACHED_SIGNATURE_INVALID`).
7. Alla fine si rileggono il registro e la firma: lo snapshot deve essere identico (`MANDATE_LEDGER_CHANGED_DURING_VERIFICATION`).

Effetto: la scadenza dei mandati non ferma il worker, perché conta solo il mandato in vigore ad `attestedAt`. Una revoca, o un registro corrotto, lo fermano sempre.

## Il rinnovo si riprende da solo (sprint-05, task-155, D-155)
Nessuno stato richiede una persona. La tabella è una sola, `TRANSITIONS` in `core.py`:

| Stato \ Evento | STARTED | CLOCK_CHANGED | DUE | LEASE_CURRENT | ATTEMPT_RESERVED | UNAVAILABLE | REJECTED |
|---|---|---|---|---|---|---|---|
| `VERIFY` (verifica) | VERIFY | VERIFY | VERIFY | OPERATIONAL | RECONCILE | TEMPORARY_WAIT | CONFIGURATION_INVALID |
| `OPERATIONAL` (operativo) | VERIFY | VERIFY | VERIFY | OPERATIONAL | RECONCILE | TEMPORARY_WAIT | CONFIGURATION_INVALID |
| `TEMPORARY_WAIT` (attesa temporanea) | TEMPORARY_WAIT | TEMPORARY_WAIT | VERIFY | OPERATIONAL | RECONCILE | TEMPORARY_WAIT | CONFIGURATION_INVALID |
| `CONFIGURATION_INVALID` (configurazione non valida) | VERIFY | VERIFY | VERIFY | OPERATIONAL | RECONCILE | TEMPORARY_WAIT | CONFIGURATION_INVALID |
| `RECONCILE` (riconciliazione) | RECONCILE | RECONCILE | VERIFY | OPERATIONAL | RECONCILE | TEMPORARY_WAIT | CONFIGURATION_INVALID |

- **Guasto temporaneo** (rete, 408, 425, 429, 5xx, risposta non JSON, errore imprevisto): attese di 1, 2, 4, 8, 16, 32, 60 secondi, accorciate a caso fino a un quarto. `Retry-After` in secondi è rispettato fino a un'ora.
- **Rifiuto dell'IAM** (altri 4xx, redirect, certificato non attendibile, token con attributi diversi da quelli approvati): nuova domanda ogni 5 minuti, oppure a metà del tempo residuo del token precedente (mai prima di 60 secondi), e subito dopo un riavvio.
- **Interruzione**: il tentativo è registrato prima della richiesta e l'impronta del token ammesso prima della pubblicazione. Alla ripartenza decide il disco: se il token pubblicato è quello ammesso lo si adotta, altrimenti se ne chiede uno nuovo. I file temporanei di un processo ucciso si rimuovono tenendo entrambi i lock.
- **Token precedente**: resta al suo posto fino alla scadenza. Un token sostituito da altri non si adotta: se ne pubblica uno nuovo.
- **Orologio**: le attese seguono l'orologio monotòno. Un salto dell'ora civile porta a un rinnovo immediato.
- **Custodia e revoca** (installazione, fence, mandati, credenziale, proprietà dei file): nessuna richiesta e nessuna scrittura. Il processo termina con codice 75 e systemd lo riavvia ogni 15 secondi, senza limite (`Restart=always`, `StartLimitIntervalSec=0`). Riparte quando la condizione è risolta o l'autorizzazione torna.
- **Programmi di sistema** (Python, OpenSSL): devono essere di root e non scrivibili da altri. L'impronta non è più fissa: un aggiornamento di sicurezza non ferma il rinnovo. OpenSSL si osserva a ogni avvio; se cambia mentre il processo gira, il processo termina e riparte da solo. Capsula, configurazione, ricevuta e CA restano fissate per impronta.
- **Riavvio del server**: cartella del token e lock comune si riconoscono da percorso senza collegamenti, tipo, proprietario e permessi. Dispositivo e inode si osservano all'avvio e restano fermi solo durante la vita del processo; i numeri nelle configurazioni già installate sono ignorati, senza modificarle.
- **Rotazione della credenziale**: basta sostituire il file nella stessa directory, con root e modo 0400. È riletto a ogni tentativo.
- **Nuovo indirizzo dell'IAM**: l'indirizzo è firmato nella configurazione e nel filtro di rete dell'unità, quindi richiede una nuova installazione. Nel frattempo lo stato è `TEMPORARY_WAIT`, motivo `IAM_UNREACHABLE`: da qui non si distingue da un IAM spento.
- **Registro danneggiato o mancante**: messo da parte in `state-damaged.json` e ricostruito dall'installazione firmata; il contatore riparte da quello della ricevuta.
- **Limite**: 120 tentativi l'ora nelle nuove installazioni; ogni tentativo può fare fino a 3 richieste all'IAM (configurazione, token, verifica), quindi al massimo 360 richieste l'ora. Serve a non trasformare un guasto lungo in una pausa.

### Stato leggibile
Una riga JSON sul journal a ogni cambiamento e almeno ogni 5 minuti, schema `ouf.registry-operational-token-status.v2`, senza impronte né segreti:
- vita del processo: `processLive`;
- capacità: `tokenUsable`, `tokenRemainingSeconds`;
- andamento: `state`, `reason`, `nextAttemptInSeconds`, `consecutiveFailures` e contatori.

Se la custodia non è provata la riga riporta solo `state` e `reason`; i campi del token sono `null`.

### Registro su disco
Schema `ouf.registry-operational-token-ledger.v2`: i campi precedenti più `candidateHash` e `candidateExpiresWall`. Le righe v1 si leggono e si convertono: `READY` e `RESERVED` → `VERIFY`, `ACTIVE` → `OPERATIONAL`, `RETRY_WAIT` → `TEMPORARY_WAIT`, `DISPATCHING` e `PUBLISHING` → `RECONCILE`, `BLOCKED` e `REVOKED` → `CONFIGURATION_INVALID`, che all'avvio porta a `VERIFY`.

## Installazione
`install_files` scrive la ricevuta v2. Legge `attestedAt` **prima** della firma, dentro la finestra HUMAN dell'autorità d'installazione (`ATTESTATION_INSIDE_HUMAN_WINDOW_REQUIRED`), e quel valore fa parte dei byte firmati.

L'aggiornamento di un'installazione v1 in esercizio a v2 è il task-30b. La cerimonia sul VPS, con la firma dell'attestor, va fatta entro metà dicembre 2026 (D-031).

## CI
`.github/workflows/semantic-registry-operational-owner-v2.yml`:
- componenti, contratto e capsula v2;
- test nativi: TLS IAM, ricevuta datata con Ed25519 reale, installazione e sandbox;
- non regressione della capsula v1;
- verifica che ogni pin della v1 nelle closure M2 corrisponda ai byte di HEAD.
