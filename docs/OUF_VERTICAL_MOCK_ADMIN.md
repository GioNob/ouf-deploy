# Amministrazione governata del mock verticale

Il workflow manuale [vertical-mock-admin.yml](../.github/workflows/vertical-mock-admin.yml) comanda il banco del mock verticale per le prove di linea V. Claude avvia il dispatch sul ramo di default protetto al primo tentativo. Il job `intent` mostra il comando, il modulo, il payload JSON validato e il digest. Per `schema`, `inject` e `outage` si approva il job `apply <digest>` nell'environment `ouf-vps-privileged`. `status` è una lettura senza environment. L'esecutore del runner VPS verifica i vincoli del dispatch e l'approvazione per le mutazioni.

| Comando | Richiesta al mock | Uso |
|---|---|---|
| `status` | `GET /admin/status` | Legge lo stato. Lasciare il payload vuoto oppure passare `{}`. |
| `schema` | `POST /admin/schema` | Richiede `collection` e un'azione tra `add`, `remove`, `rename`, `type`, `nullable`, `describe`, `revert`. Sono ammessi `name`, `newName`, `type`, `nullable`, `description`, `generator` e `version`. Per `revert` passare una versione già osservata. |
| `inject` | `POST /admin/inject` | Richiede `collection` e un `kind` tra `create`, `update`, `delete`, `duplicate`, `late`. Sono ammessi `id`, `count` da 1 a 100 e `lateness` da `PT1S` a `PT10M`. Il mock applica il proprio limite `maxLateness`. |
| `outage` | `POST /admin/outage` | Richiede `kind` tra `UNAVAILABLE` e `RATE_LIMITED`, e una durata fino a `PT1H`. `PT0S` chiude il guasto. Sono ammessi `collection` e `retryAfter` come durata positiva o da 1 a 3600 secondi interi. |

`reset`, `clock`, `rate` ed `expected` restano esclusi. Le richieste riguardano il banco e usano il token amministrativo del mock, distinto dal token di lettura. Usare nei payload solo dati di prova destinati al summary di GitHub.

Per lo stimolo V4, con il modulo registrato come `vertical-mock` nel profilo privato:

```sh
gh workflow run vertical-mock-admin.yml -f module=vertical-mock -f command=schema -f payload='{"collection":"edicole","action":"add","name":"orario","type":"string","nullable":true}'
```

Il summary dell'esecuzione mostra comando, collezione se fornita ed esito HTTP se osservato. Riporta, se presenti, `schemaVersion`, `previousSchemaVersion`, `fieldsSha256`, `nextSince` e `expectedRowCount` come conteggio di `rows`. La ricevuta esclude token, corpi HTTP grezzi, righe e item. Il journal privato del modulo conserva la stessa ricevuta con run, commit e digest di revisione. Un esito HTTP negativo o una risposta non valida fanno fallire il job. Se l'esito è incerto, verificare lo stato del banco prima di un nuovo dispatch. Ogni run può inviare al massimo una richiesta.

Prima del primo dispatch, reinstallare l'esecutore privilegiato dal commit revisionato che include il nuovo modulo Python e la regola di mandato. Il profilo installato deve riferirsi al commit autorizzato del ramo protetto. In `modules["vertical-mock"].admin.tokenFile` configurare il percorso assoluto del file privato che contiene lo stesso bearer amministrativo configurato nel mock. Il file lato esecutore deve essere regolare, con un solo link, di proprietà di root, senza permessi per gruppo o altri e di massimo 4096 byte. Conservare il percorso e il valore nella configurazione privata. La rotazione del contenuto sullo stesso percorso viene riletta alla chiamata successiva. Un cambio del percorso richiede la pubblicazione del profilo aggiornato.

L'aggiunta o la modifica del riferimento cambia l'impronta del profilo del modulo. Prima di pubblicarlo, verificare eventuali piani o procedure di ritorno già vincolati all'impronta precedente.

L'esecutore ricava la porta da `readiness.port`. In HTTP il modulo deve avere un solo IPv4 distinto in `networks`. Con `readiness.tls` usa l'IPv4 indicato in quella sezione, la CA, il nome TLS e l'eventuale certificato client configurati per la readiness. La chiamata parte dall'esecutore verso quell'indirizzo e termina entro quattro secondi. Il rilascio del comando amministrativo non richiede una migrazione del mock.
