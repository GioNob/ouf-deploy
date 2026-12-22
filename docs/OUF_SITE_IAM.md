# Passo 14 · site-iam

L'operazione dell'installer isolato usa il lock e la promozione di 09. Il profilo installato deve avere la capacità locale `host-inventory`. Il target è l'host A2 che prepara l'ingresso. Un MCP su un altro host mantiene il suo client e i suoi endpoint. La ricevuta vale per un solo host.

## Ingressi privati

Il custode prepara profilo C3, distinta, seed, promozione e pubblicazione PKI del passo 11. Il mandato `ouf.a2-capability-mandate.v1` si trova nel journal in `a2-mandate-<digest>.json`. Il digest C4 copre l'oggetto con `operation=site-iam` e `targetId=hostId`. Oltre a questa coppia servono l'identità di 09, `decision=APPROVED`, la finestra UTC `validFrom` e `validUntil`, `seedReceiptSha256`, `pkiReceiptSha256`, `phase` e `bindings`. Solo il gestito richiede anche `databaseProofSha256`.

Il profilo fornisce `iam.kind`, `providerId`, issuer, JWKS, introspezione, token endpoint, CA, realm, client, audience, claim, scope e riferimenti ai segreti. La validazione richiede la stessa CA di 11, nomi TLS e URL HTTPS distinti sotto l'issuer. Il primo adattatore è Keycloak. Per un realm esterno omesso nel profilo occorre il suo nome esplicito nel mandato. T2 deve essere spento. La [proiezione T2](IAM_PROFILE_T2.md) e la sua abilitazione restano separate nel passo 27.

| Campo di `bindings` | Contenuto |
|---|---|
| `providerId`, `realm` se necessario | Identità di provider coincidente con il profilo e nome del realm applicabile. |
| `adminRef`, `reader` | Riferimento al bearer amministrativo con visibilità completa dell'inventario, solo lettura sull'esistente. Chiave del client confidenziale incaricato dell'introspezione. |
| `clients.<chiave>` | `callbacks` elenca gli ID degli endpoint. L'URI è l'origine pubblica se presente, altrimenti quella interna, con il percorso dichiarato. `serviceAccount` è booleano. `serviceRoles` contiene solo ruoli espliciti del tenant, lista vuota senza account. |
| `ids` | Oggetto vuoto nel gestito. Sull'esistente UUID canonici dell'inventario custodito alle chiavi `realm`, `client/<chiave>`, `service/<chiave>` per ogni account di servizio abilitato, `scope/<scope>`, `role/<ruolo>`, `mapper/<chiave>/<claim>` incluso `aud`. L'issuer è nativo. |
| `cases.<chiave>` | `tenant`, permesso fuori scope `denied` e sequenza `users` di due righe con `sub`, `mandate`, `tokenRef` distinti. Occorrono tutti i client, almeno due tenant dichiarati e un claim `tenant` o `tenant_id` coerente per client. |
| `decisionEndpointId` | Endpoint privato già disponibile che verifica permessi in sola lettura. Il suo contratto è descritto sotto. |
| `server` solo per il gestito | `endpointId` del listener PKI locale, `databaseId` dedicato, `unit` systemd, percorso `binary` e `binarySha256` del launcher. |

Il journal root 0700 contiene file regolari root 0600 senza hard link. Per ciascun bearer e segreto client il nome è `a2-iam-key-<digest C4 del riferimento>`. Il file contiene un valore ASCII senza spazi con newline finale facoltativa. Il file `a2-iam-db-<digest C4 di migrationSecretRef>` contiene la sola riga `db-password=<valore>` con caratteri alfanumerici o `_~-`. Prima del primo piano gestito materializzare il file DB e i segreti dei client. Il piano lega le identità dei file e i contenuti in un'unica impronta, ricalcolata prima delle mutazioni. Le credenziali temporanee per amministrazione e sonde si preparano per le rispettive fasi. Seguire il [registro D-065](CONFIGURATION_REGISTER.md) per custodia e recupero.

## Collegamento ai passi 10–12

Per un listener IAM di sito dichiarare l'origine HTTPS dell'issuer e un flusso esplicito da ciascun host remoto con client abilitati. Il passo 10 ricava le reti sorgenti dai moduli che usano quei client. Il passo 11 include il listener nelle verifiche TLS di ogni consumatore.

Con `keycloak-ouf` riservare al listener un IPv4 libero nella subnet C3 del suo host, senza altre allocazioni o listener sullo stesso indirizzo. Il passo 10 lo assegna come gateway del bridge. È l'indirizzo che Docker configura sull'host e che l'inventario verifica con prefisso e rotta. L'unità systemd può quindi usarlo sia per HTTPS sia per `localSocketAddress` di pgJDBC. Un bridge preesistente con gateway diverso blocca la procedura. Non aggiungere IP secondari. Per `existing-iam` resta la scelta ordinaria del gateway.

Per il gestito, sul mandato `site-postgresql` dell'host DB impostare `infrastructure[databaseId] = endpointId` usando gli stessi due ID di `bindings.server`. La chiave indica un database dedicato di `storage.databases`, il valore il listener del consumatore con certificato di sito. I due ID possono differire. Il database deve puntare all'endpoint PostgreSQL del mandato e avere `schemaCreation[databaseId] = "prepare"` e `extensions = []`. Se gli host differiscono serve anche il flusso PostgreSQL esplicito.

Sulla rete del DB remoto dichiarare `fromHostId` dell'host IAM, `endpointId` del listener PostgreSQL e `protocol=postgresql`. Per i database non assegnati ai moduli il passo 10 include fra le sorgenti del flusso la rete del listener gestito. Il passo 11 verifica DNS, nome TLS e impronta del peer usando la CA del listener locale. L'associazione al singolo database resta nei mandati 12 e 14. Prima di avviare l'unità, A2 verifica che il DNS risolva solo all'IP previsto e apre e chiude una connessione TCP dalla sorgente JDBC. Il controllo finale del mandato segue la sonda.

Il passo 12 crea lo schema con proprietario `migrationRole` e concede a `appRole` il solo uso dello schema. Verifica entrambi gli accessi TLS e pubblica il `database-check` in `readbacks[databaseId]` solo a sequenza conclusa. L'unità di preparazione usa `migrationRole` per le tabelle del prodotto e vincola JDBC all'indirizzo del listener ammesso da `hostssl` come singolo IPv4. Il passo 14 non commuta automaticamente l'unità su `appRole`.

In entrambi i modi IAM, in presenza di un journal PostgreSQL locale, il passo 11 ricostruisce la catena sigillata fino a `READY`. Sul medesimo inventario verifica CID, frame, rete, volume e mount tramite il passo 12 prima di ricostruire la situazione iniziale del passo 10. Gli altri mount restano soggetti ai controlli di custodia. Per un DB IAM locale la prova delegata deve coincidere con quella del produttore verificato.

## Piano e applicazione

Usare il percorso del profilo installato e l'interprete isolato. Eseguire il piano e l'applicazione in job distinti con review del piano appena emesso. La CLI resta identica per i due modi.

```sh
python3 -I -B scripts/install-ouf-a2.py plan "$PROFILE" --profile-kind promotion --operation site-iam --target-id "$HOST_ID"
python3 -I -B scripts/install-ouf-a2.py apply "$PROFILE" --profile-kind promotion --operation site-iam --target-id "$HOST_ID" --plan-sha256 "$PLAN_SHA256"
```

Per ogni effetto il custode deposita nel journal `a2-review-<planSha256>.json` con contratto `ouf.site-iam-review.v1` e campi di 06. Un riferimento o job consumato è respinto. Prima della mutazione A2 rilegge l'intento, la review, il materiale PKI, il profilo, il mandato e la prova DB applicabile. Il trasporto HTTPS ha timeout, CA esplicita e verifica del nome senza fallback al CN. Non segue redirect.

* Con `keycloak-ouf` la fase protetta è `apply` e la ricevuta riporta `iam-create`. Il custode predispone la distribuzione ottimizzata per PostgreSQL e l'unità inattiva in `/etc/systemd/system`, identica ai byte di `service_bytes` in [site_iam.py](../tools/privileged_executor/site_iam.py). Il passo `start` verifica il binario, l'unità caricata senza override, i proprietari non privilegiati, i file di 11 e la prova delegata `database-check` dell'A2 del DB. systemd consegna chiave TLS e configurazione privata tramite LoadCredential. JDBC usa `verify-full`. Lo schema e gli aggiornamenti di Keycloak appartengono al prodotto.
* Dopo l'avvio, predisporre il bearer amministrativo. Il passo `create` richiede una lettura completa dei realm. Un solo POST di importazione contiene realm, client, scope, mapper, ruoli, account di servizio e callback. Gli UUID sono deterministici per installazione, provider e identità logica. L'attributo `ouf.plan` collega l'importazione al primo piano. La rilettura confronta UUID, appartenenze, ruoli effettivi e configurazione. Collisioni, oggetti parziali o deriva richiedono riconciliazione separata. Il passo non sovrascrive oggetti esistenti.
* Con `existing-iam` la fase protetta è `proof` e la ricevuta riporta `iam-check`. Si parte da `active`. Le sole chiamate sono GET e POST di introspezione. Una divergenza blocca l'operazione con un codice IAM. I soli file scritti da A2 sono le proprie evidenze.

## Prova comune e revoca

Il custode prepara gli utenti sintetici, i mandati e i bearer già emessi. L'endpoint di decisione deve accettare GET con bearer, parametri `mandate`, `tenant`, `permission` e risposta HTTP 200 JSON contenente gli stessi tre valori e `allowed` booleano. Un errore di trasporto o un rifiuto HTTP generico non dimostra l'isolamento. Il servizio non deve registrare i valori privati. Il contratto richiede un lettore disponibile prima dell'ingresso pubblico.

1. Approvare `active`. La [suite](../tools/iam_conformance/suite.py) confronta la discovery OIDC e verifica le firme RS256 con `cryptography` disponibile a Python isolato. Confronta issuer, audience, soggetto, client, validità, claim, tenant e scope con i valori attesi e l'introspezione. Per ogni soggetto prova ogni mandato di tutti i client in ogni tenant dei casi, sia per ciascuno scope del client sia per il permesso estraneo. Solo il mandato proprio nel tenant corretto può concedere gli scope previsti a un soggetto attivo.
2. Dopo la ricevuta `ISOLATED`, il custode revoca dal canale governato il primo incarico di ogni coppia. Lascia attivo il secondo. Non sostituire i bearer.
3. Pianificare e approvare `revoked` prima della scadenza naturale. La prova ripete le letture sugli stessi token, richiede introspezioni inattive e accessi negati per i primi utenti e conferma i controlli positivi dei secondi. Nessuna attesa sotto lock. Una prova incompleta mantiene chiuso il passo.
4. Un successivo piano rilegge configurazione e sonde. Restituisce `UNCHANGED` solo con prova ancora riproducibile, senza nuove scritture. Token scaduti o nuove credenziali richiedono una distinta qualificazione.

## Ricevuta e arresti

Il journal conserva `site-iam-NNNNNNNN.intent.json` e `.result.json`. Il sigillo `<root A2>-site-iam-NNNNNNNN.closed.json` è esterno al journal. La ricevuta `ouf.install-receipt.v1` lega identità e digesti C6, piano approvato, step 14, job e review, tempi UTC, esiti, risorse rilevate e sonde. Gli identificativi di servizio e realm, le impronte delle due osservazioni, i conteggi e `suiteSha256` restano privati. Il digest della suite copre la sequenza C4 di `iamSha256`, `resources.active` e `resources.revoked`. Solo l'ultimo passo rilascia `READY`.

Con intento aperto o esito `UNCERTAIN`, ripetere plan e apply con `--resume-plan-sha256` pari al digest originale e nuova review. `ABSENT` richiede assenza osservata. `CONFIRMED` richiede l'identità e la configurazione attese e vieta una seconda mutazione. Un effetto già confermato non torna assente alla successiva interruzione. Letture incomplete, sigillo mancante su risultato presente e divergenze arrestano la catena. Conservare tutti i parziali.

Il mandato di 15 indica in `iamReceiptSha256` il digest C4 della ricevuta finale. [site_ingress.foundation](../tools/privileged_executor/site_ingress.py) invoca `read_receipt` durante l'ammissione e alla rilettura. Il verificatore ricostruisce i piani e la catena di intenti, review, risultati e sigilli per il medesimo host, profilo, seed e PKI. Una dichiarazione JSON isolata è respinta con `INGRESS_IAM_PROOF_REQUIRED`. Il runtime dei servizi di 15 è un prerequisito distinto, segnalato da `INGRESS_RUNTIME_REQUIRED`.

## Limiti di integrazione

Le prove locali usano firme RSA effettive e simulano host, systemd, Keycloak, lettore di permessi e catalogo SQL. La prova locale consuma il journal e la ricevuta generati dal passo 12. Per la prova nativa impostare `PGJDBC_JAR` al percorso del driver locale e rendere disponibili OpenSSL e Java (JDK 11+ o JRE 8 con `jjs`). Il test `test_native_jdbc_binds_gateway_and_sends_startup_over_tls` traduce gateway e peer in due indirizzi di loopback, esegue pgJDBC con `verify-full` e osserva sorgente e database nel protocollo PostgreSQL fino al messaggio iniziale cifrato. Si ferma prima dell'autenticazione. Restano da qualificare sul banco il percorso di rete reale, l'avvio Keycloak con autenticazione SQL, la conservazione degli UUID degli account nell'importazione, la disponibilità del lettore e la custodia dei bearer. Le prove sintetiche non chiudono PET-authorization-126, PET-semantic-306 o i collaudi 32–33.
