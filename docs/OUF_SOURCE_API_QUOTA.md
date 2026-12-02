# Quota PostgreSQL dell'adattatore southbound

L'operazione M5 `source-api-quota` prepara il coordinatore condiviso `ouf_source_api` per `gateway-source-api`. Usare il branch predefinito protetto del repository deploy e la stessa revisione per il workflow e per l'esecutore A2 installato.

## Preparazione

- Il custode PostgreSQL crea fuori dal repository due ruoli dedicati. Il proprietario è `NOLOGIN` e il ruolo dell'adattatore è `LOGIN`. Entrambi sono privi di `SUPERUSER`, `CREATEROLE`, `CREATEDB`, `REPLICATION` e `BYPASSRLS`. Nessuno dei due può avere membership verso ruoli con questi attributi. Il ruolo dell'adattatore non può essere membro di alcun ruolo, neppure di quelli predefiniti senza attributi (per esempio `pg_read_all_data`), né essere proprietario del database. Il controllo percorre tutti gli archi diretti e transitivi, incluse le membership con opzioni disabilitate.
- Concedere `CREATE` sul database al proprietario prima della prima installazione. L'account amministrativo è una terza identità distinta, accede al database via socket locale nel container PostgreSQL e può assumere il proprietario con `SET ROLE`.
- Compilare la sezione `sourceApiQuota` del [profilo privato A2](privileged-executor.example.json) con CID completo, directory assoluta del socket PostgreSQL nel container, database e nomi dei tre ruoli. Installare il profilo con il bootstrap governato A2. La credenziale del ruolo `LOGIN` appartiene alla conninfo privata dell'adattatore, custodita nel file RO indicato da `rateDatabaseFile`.
- Se sono attive repliche con quota locale, fermarle e attendere almeno 60 secondi prima di inviare traffico attraverso il coordinatore condiviso, come richiesto dal Gateway.

## Piano e approvazione

Impostare `DEPLOY_REF` al branch predefinito protetto.

```bash
gh workflow run source-api-quota.yml --ref "$DEPLOY_REF"
```

Leggere il riepilogo di `plan`. Controllare esito, database, ruoli, SHA-256 dello script e digest del piano. Su `CREATE` o `UNCHANGED` usare il blocco di approvazione per scegliere il job `apply <digest>` corrispondente nell'environment `ouf-vps-privileged`. Un nuovo tentativo richiede un nuovo dispatch.

| Esito | Significato |
|---|---|
| `CREATE` | Lo schema è assente. Apply verifica di nuovo l'osservazione sotto un lock consultivo transazionale, esegue lo script fissato come proprietario, imposta il `search_path` della funzione, applica i grant e verifica il catalogo prima di confermare la transazione. |
| `UNCHANGED` | Il catalogo è conforme. Apply rileva nuovamente lo stato sotto lo stesso lock, in sola lettura. Le chiamate già registrate nella tabella della quota restano disponibili e sono escluse dal digest. |
| `DRIFT` | Lo schema esiste e il catalogo diverge. Il piano è held con `SOURCE_API_QUOTA_SCHEMA_DRIFT`. Far verificare gli oggetti al custode PostgreSQL prima di un nuovo dispatch. |
| `HELD` | Il riepilogo mostra il codice del requisito che ha fermato l'operazione. |

### Codici held

I codici della quota hanno il prefisso `SOURCE_API_QUOTA_`.

| Suffisso | Requisito |
|---|---|
| `PROFILE_REQUIRED`, `REQUEST_SCOPE` | Profilo installato con la sezione chiusa e richiesta limitata a `plan` o `apply`. |
| `SCRIPT_UNPROVEN`, `SCRIPT_SHA256_DRIFT`, `SCRIPT_ENVELOPE_DRIFT` | File privato installato, SHA del blob e involucro esterno esatto. |
| `DISTINCT_ROLES_REQUIRED`, `ADMIN_ROLE_REQUIRED`, `OWNER_ROLE_REQUIRED`, `ADAPTER_ROLE_REQUIRED` | Tre identità distinte e presenti. |
| `OWNER_NOLOGIN_REQUIRED`, `ADAPTER_LOGIN_REQUIRED`, `OWNER_ATTRIBUTES_FORBIDDEN`, `ADAPTER_ATTRIBUTES_FORBIDDEN` | Attributi e modalità di accesso dei due ruoli dedicati. |
| `OWNER_MEMBERSHIP_FORBIDDEN`, `ADAPTER_MEMBERSHIP_FORBIDDEN` | Membership transitive conformi ai prerequisiti. |
| `ADMIN_SESSION_REQUIRED`, `ADMIN_SET_OWNER_REQUIRED`, `OWNER_DATABASE_CREATE_REQUIRED` | Identità di sessione attesa, possibilità di assumere l'owner e `CREATE` prima dell'installazione. |
| `ADMIN_SOCKET_OR_READ_UNPROVEN` | Connessione amministrativa locale o osservazione SQL senza esito verificabile, anche in caso di timeout di lock. |
| `PLAN_DRIFT`, `POST_STATE_DRIFT` | Osservazione diversa dal piano oppure post-stato difforme. Un confronto negativo dentro la transazione produce un rollback esplicito. |
| `OUTCOME_UNPROVEN`, `CLAIM_OUTCOME_UNPROVEN`, `CLAIM_DRIFT` | Esito dell'apply da riconciliare oppure identità del claim diversa da quella osservata. |

Le guardie A2 possono inoltre restituire `PROTECTED_REF_DRIFT`, `MANDATE_SCOPE`, `RUN_NOT_AUTHORIZED`, `ENVIRONMENT_UNPROTECTED`, `EXACT_HUMAN_REVIEW_REQUIRED` o `APPROVED_PLAN_DRIFT` per il riferimento, la run e l'approvazione.

### Riconciliazione

L'esecutore salva il claim privato prima della scrittura e la ricevuta dopo la conferma del `COMMIT`. Dopo un timeout o la perdita della conferma, un nuovo dispatch verifica il catalogo sotto lo stesso lock. Se l'identità coincide e il post-stato è conforme, registra `UNCHANGED` nel journal con il riferimento al claim precedente. Se la verifica fallisce, l'esito resta held e il claim va conservato per la riconciliazione del custode. Un rollback esplicitamente confermato è registrato nel journal e consente un nuovo piano.

La ricevuta pubblica di apply riporta esito, digest del piano, SHA-256 dello script e della definizione normalizzata e i soli nomi dei ruoli. Conservare journal e ricevuta con la distinta privata. Il ripristino degli oggetti segue il [registro D-065](CONFIGURATION_REGISTER.md#adattatore-southbound-gateway-d-115).

## Prove PET D-082

- In CI, l'operazione deploy è coperta dai [test del catalogo, del mandato e del journal](../tests/test_source_api_quota.py), del [bootstrap](../tests/test_privileged_executor_install.py) e del [dispatch manuale](../tests/test_vps_workflows_manual_only.py). La prova SQL reale si abilita con `OUF_SOURCE_API_QUOTA_TEST_DSN` e `psql` nel PATH. Usare un database isolato con `ouf_source_api` assente e una connessione amministrativa di prova con i privilegi per creare e rimuovere i ruoli temporanei, assegnare i grant e assumere i ruoli del banco.
- P8 del piano E2E della linea V è la prova in esercizio. GW-A14 rimane in carico al Gateway.
