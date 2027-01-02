# Task 1327 · Risposte interpretate dall’installatore

31 dicembre 2026 · Verifica statica nei checkout locali e prove isolate. Nessun servizio interrogato o riavviato. La prova su macchina resta aperta, compresa l’apertura. È emersa una distinzione importante per il task 1326 fra l’impronta delle righe UDP e quella esposta al lettore.

## Versioni e criterio di lettura

L’installato è quello indicato da `tests/integration/prova-generale.json:3-8`. La seconda colonna di commit identifica la fotografia delle teste usata per il confronto. Ogni sigla nelle tabelle indica **entrambi** i commit della riga, salvo indicazione espressa. Le righe di deploy sono quelle del risultato locale, con D come base. Le classi Java sono indicate col nome file, risolvibile per suffisso nel modulo indicato. I riferimenti ai produttori usano la numerazione dell’installato, con la nuova posizione quando indicata.

| Sigla e checkout | Installato o base | Testa confrontata |
|---|---|---|
| D ouf-deploy wt-1327 | 656696e621e04fccb79102c509cef222b155e717 | modifiche locali |
| G Gateway wt-1254 | c3d51177c302155c5d144b9533754a8241d06a95 | 550b84a5e1d6b8b058eeea91b7e2dd2340aa3747 |
| O Onboarding wt-1273 | e411be61d9b812f7556520895cf7e867cda07ac5 | b50c1a2e438cce787d5aae47b97314a8374277fb |
| S Semantic wt-1270 | 8fe39c4c71e4a12bc1d3eb0655fe949c6682e73a | 0926a0a63e773be3bae69d411d4b001218879125 |
| U UDP wt-1271 | a7c2d48f8260612f3db7084b62a33de092b20341 | stesso commit |
| M MCP wt-1269 | 9dc4ee0c8c254b9889261ccbadfb63ad3ce9dc99 | b718b311c3f65c932606cf686b8eabad679c1494 |
| I Ingestion wt-1256 | 7afff4b9c59d6af18bc2d49a042646b206972af5 | stesso commit |

In D, **A/** indica `scripts/a5/`, **L/** `tools/collaudo/`, **P/** `tools/site_profile/`, **E/** `tools/privileged_executor/`, **B/** `tools/platform_restart/`, **R/** `tools/module_release/`, **T/** `tests/integration/`. In M, **K/** indica `internal/kernel/` e **N/** `internal/nextstep/`.

«Uguale» riguarda i dati consumati dal punto indicato. Le righe riuniscono i chiamanti che usano lo stesso contratto. Una configurazione, un altro client e una prova simulata possono documentare un’attesa locale, ma non dimostrano cosa serializzi un server esterno. Le righe «non verificabile» precisano questo limite. Nessun difetto attribuito con certezza al codice dei sei moduli.

## Apertura e controlli dei servizi

| Lettore D | Produttore e commit | Esito e contratto |
|---|---|---|
| A/services.py:967-983,1110-1117, P/window.py:56-86,118,192-270 | D E/module_operation.py:381-457, R/install_operation.py:354-355,590-591, R/operation.py:151-174 | Uguale. Riprende il ruolo MCP dalla distinta d213. Puntatore, piano, approvazioni vuote o con apply, antenato, CID, impronta del frame e ricevuta READY rimangono legati alla stessa operazione. Si ricalcola il digest della distinta. |
| A/local_a2.py:107-149,255-289, A/services.py:1005-1016 | D E/gateway_operation.py:352-363,895-933,1061,1108-1115,1195,1301, E/module_operation.py:521,683-694,739-773 | Uguale. Distinguere PLANNED, READY, CREATED, APPLIED e RETRY secondo il passo. L’operazione Gateway in PENDING si riconcilia con snapshot e digest prima dell’esito APPLIED. Un arresto con motivo resta distinto dalla ripresa. |
| E/queue_inventory.py:104-142 | S DiscoveryJobService.java:43-91, testa 43-103 | Uguale, già corretto in D. Impronte del frame e dell’intento distinte, JSON compatto UTF-8 e ordine dell’array con kind, intent e lingue it, en. La testa gestisce la deduplicazione con origin.operationId. Nessuna chiave storica aggiunta al documento. |
| E/module_operation.py:265-346, P/mcp_maintenance.py:15-41, P/recovery.py:263-278,366-370 | M cmd/ouf-mcp/main.go:209-279, D E/module_operation.py:265-346 | Uguale per l’esito del comando. Ciclo di 5 s e riparazione con altri 5 s. Uscita 0, 1 per mancato completamento, 2 per configurazione. Il record di successo SUCCEEDED conserva cid, planSha256 e frameSha256. La risposta di Docker exec con ID, ContainerID, Running ed ExitCode anche nullo non è verificabile senza Engine. |
| L/pages.py:52-79, tools/site_health/site.py:301-313 | D P/mcp_maintenance.py:15-41, P/recovery.py:263-278,366-370 | Uguale per timer e comando. Avvio dopo 10 s e cadenza 30 s, verifica di freschezza a 90 s nel collaudo e 120 s nella salute. Stato e ultimo risultato effettivi di systemd non verificabili qui. |
| R/docker.py:23-53,220-238, R/operation.py:36-54,420-448, R/generation.py:514-515, B/controller.py:204-230, T/prova_generale.py:688-700, tools/site_health/site.py:38-68, P/d213.py:330,364-368 | O src/main/resources/application.yml:21-31 e StartupAvailability.java:106 nella testa, S src/main/resources/application.yml:17-20 e DiscoveryFrameHealthIndicator.java:20-39, U src/main/resources/application.yml:18-19, I src/main/resources/application.yml:21-28 e IngestionReadinessHealthIndicator.java:80-140 | Uguale per percorso e indicatori. GET /actuator/health/readiness, 200 etichettato UP. Il probe di release limita la lettura a 65536 byte, connessione 2 s e processo 4 s. Il motivo aggiuntivo di Semantic non sostituisce status. O cambia i tentativi iniziali. Risposta aggregata Spring e tempi reali non verificabili dai soli indicatori. |
| Stessi lettori di readiness, L/prove_network.py:288-339 | M cmd/ouf-mcp/main.go:288-302 | Uguale per GET /health/live e /health/ready, 204 senza corpo oppure indisponibilità 503. Distinti il listener locale e quello mTLS. Alert TLS e 400 in chiaro dipendono dal runtime Go, da misurare. |
| A/services.py:1116, A/endpoints.py:23-51,314-332, L/prove_network.py:341-381 | G tools/analysis_batch_service.py:32-34,307-375 e testa 320-385, tools/analysis_batch_mandate.py:16-17,208-217 e testa 211-220, D P/access.py:648-670 | Uguale. GET mTLS /health/live 204, /health/ready 204 o 503 secondo orologio, finestra e MCP. POST /internal/analysis-batch/v1/revoke vuoto con certificato riconosciuto arriva al controllo busta 400, peer estraneo alla verifica umana 403 oppure rifiuto TLS. JSON, Cache-Control no-store. In testa, con discovery v2, errori di verifica del significato arricchiti con status, retryable e ritardo per WAITING. Il probe non legge quel corpo. |
| A/endpoints.py:292-302 | G SummaryReceiptFilter.java:31-81 | Uguale per il filtro. POST /api/internal/v1/gateway/operations/summary e /incidents senza ricevuta devono dare 403. Readiness 200 UP separata. |
| A/services.py:1172-1188, P/control.py:99-120 | G tools/gateway_operational_collector.py:61,113-142 e tools/operational_incidents.py:92-93,271-283 | Uguale per eventi APISIX ed ETCD, last_observed_at in UTC con Z, finestra 90 s. Identità del controllo e unità dei collettori verificate a parte. Query escluse. |
| A/evidence.py:102-128, P/evidence.py:25-34 | U UdpAcquisitionReadApplication.java:34,51-56, AcquisitionEvidenceApi.java:12-25 e ObjectSearchReceiptFilter.java:31,156,173,206-208, I IngestionAcquisitionReadApplication.java:37,55-60, AcquisitionEvidenceApi.java:18-25,79-80 e OwnerReadFilter.java:125-128 | Uguale. Lettori separati, GET readiness 200 UP, POST senza prova d’identità respinto con 401 o 403 secondo il filtro. POST /api/udp/v1/operations/acquisition e /api/internal/v1/ingestion/operations/acquisition con Content-Type application/json. |
| A/endpoints.py:23-51, A/evidence.py:118-128,153 | G SummaryReceiptFilter.java:43, U ObjectSearchReceiptFilter.java:206-208, I OwnerReadFilter.java:125-128 | **Corretto**. Il 503 del filtro contiene Retry-After 5. Il lettore conserva il ritardo, anche quando il corpo di Ingestion riporta WAITING. Il ciclo locale attende entro la finestra di 60 s oppure restituisce attesa. Socket 5 s e lettura fino a 1 MiB. |

## Ingresso, Gateway e IAM

| Lettore D | Produttore e commit | Esito e contratto |
|---|---|---|
| E/gateway_operation.py:136-195,232-248, L/gateway.py:12-71, L/checks.py:103-136 | G tools/gateway_release_bundle.py:100,236,262,596-600 e in testa tools/ths_inventory.py:160, D P/foundation.py:410 e seguenti | Uguale per le risorse selezionate. Identificativo, metodi, selettori, etichette, stato anche disabilitato. Normalizzazione limitata a id, create_time, update_time e default materializzati priority 0, status 1. In testa l’opzione csv_external_discovery_v2 aggiunge adoption_route e l’inventario conosce discovery-offers.js. Opzione non attivata dalla distinta in esame. |
| E/gateway_admin.py:218-310, E/gateway_operation.py:232-248 | APISIX 3.18.0-debian fissato in D P/foundation.py:322-328 e T/prova-generale.json:15. G tools/apisix_admin_http.py:29-40 è un secondo client | Non verificabile per il server. Admin API con X-API-KEY, 10 s, 32 MiB secondo E/gateway_bundle.py:18. GET 200 key e value.id oppure 404 per chiave assente, PUT 200/201, DELETE 200. Per l’elenco, total intero, list della stessa lunghezza, prefisso di key e id coerenti e unici. Da confrontare con l’immagine fissata. |
| L/readers.py:287-327 | D E/gateway_admin.py:274-299 e E/gateway_operation.py:374-379 | **Corretto** per le eccezioni locali. Timeout, 408, 429 e 5xx secondo unavailable danno attesa. Diniego Admin con stato HTTP e inventario incoerente danno difformità. Nessuna deroga al confronto delle rotte. |
| A/ingresso.py:670-690, L/readers.py:403-435, L/prove_access.py:129-144 | D P/access.py:168,185,205 e P/foundation.py:410 e seguenti | Uguale per GET /.well-known/oauth-protected-resource. Confronto del documento OAuth con resource, issuer e ambiti pubblicati. L’ordine nel documento generato resta significativo, il confronto degli scope concessi usa insiemi. La risposta pubblica APISIX resta da provare. |
| L/prove_network.py:58-141 | D L/gateway.py:69 e seguenti, G tools/gateway_release_bundle.py:236,262,596-600 | Non verificabile per le risposte HTTP effettive di APISIX e proxy. GET e HEAD di percorsi esclusi, metodo errato 404/405, credenziale assente 401/403, host estraneo anche 421 dietro Caddy. Il confronto dipende dalla rotta selezionata. |
| A/services.py:1118-1120,1189-1194, A/caddy.py:85-155,179-250 | D A/tls_pubblico.py:14-15,114-172 e A/caddy.py:192-193,237-240 | Uguale per file, CID, timer, marcatore di reload e profilo. DNS con attesa crescente da 60 a 3600 s. Non verificabile il testo dei log e il reload sul socket di Caddy 2.11.4. |
| L/readers.py:458-473, L/prove_network.py:30-54 | D A/caddy.py:142-148,192-193,237-240 e A/tls_pubblico.py:130-133 | **Corretto**. Con existing-iam, tls.iam è vuoto e externalIam contiene host e chain. Si controllano entrambi e si usa il vero endpoint TLS dell’issuer per la discovery. Le prove specifiche del proxy riguardano solo i nomi serviti da Caddy. |
| L/prove_network.py:30-54, A/ingresso.py:77-104 | D A/tls_pubblico.py:130-172, Caddy 2.11.4 | Uguale per la configurazione. GET via HTTP reindirizzato a HTTPS con host e URI, 308 configurato, lettore ammette anche 301. HSTS max-age=31536000, rimozione Forwarded e X-Forwarded-*, /salute 204 no-store, filtri IAM. Non verificabile l’ordine effettivo degli handler e delle intestazioni senza il binario. |
| L/readers.py:403-435, L/people.py:58-143, A/ingresso.py:77-104,399-444,463-529 | Keycloak 26.7.4 fissato in D T/prova-generale.json:16. D P/access.py:168-205 stabilisce le origini | Non verificabile lato server. GET discovery con issuer e token_endpoint, auth con PKCE S256, state e Location, POST token. Login del collaudo con massimo 14 passaggi e timeout HTTP 60 s. In A5, 300 s per il browser. Token ottenuto via TLS, verifica exp, iss, azp o client_id, scope escluso openid e sub atteso. Conservata la correzione che evita l’introspezione dal client non destinatario. |
| A/ingresso.py:155-193,226-305,328-372,539-550, L/people.py:95-103,158-240, L/pages.py:124-153 | Keycloak 26.7.4, D T/prova-generale.json:16 | Non verificabile. POST token master admin-cli con expires_in meno 10 s, GET users, clients, ruoli, credentials e sessions, POST/PUT configurazione e logout, DELETE revoche. Controllo userId, id sessione opaco di 16–64 caratteri e non forzato a UUID. Password iniziale 900 s, requiredActions e credenziale password. Restano da verificare template HTML, redirect, errori e propagazione delle revoche. |
| L/people.py:241-276, L/prove_access.py:353-490, L/rotation.py:58-108, L/readers.py:646-687 | Keycloak 26.7.4, D P/renewal.py:28-74,94-176 e P/renew.py:33,67-95 per il deposito locale | Non verificabile per il server. Refresh respinto 400 invalid_grant, invalid_scope per scope non concesso, client credentials, rotazione kid e JWKS. Token Bearer RS256, aud stringa o lista singola, verifica con chiave pubblica. Il collaudo rinnova la cache ai 2/3 della durata, limita la prova di scadenza a 1800 s con margine 150 s. Rotazione solo sul banco. |
| A/ingresso.py:553-623, P/authorization_step.py:25-74,117-255 | O AuthorizationAdminApi.java:20,57-115 e PermissionProposalService.java:70,222-231 | Uguale. API /api/trusted-human/v1/authorization, POST permission-proposals, GET per id e policy. Risposte 2xx, proposta, revision, state, approvalPath, finalPolicyRef e feedback. Il 409 AUTH_ACTIVE_CHANGED_NEW_PROPOSAL_REQUIRED dà SUPERSEDED. Retry-After numerico o data HTTP, ripresa con rilettura prima di ripetere una proposta incerta. |
| A/policy.py:44-76, L/checks.py:36-100, P/permission.py:17-87, P/authorization_step.py:77-97 | O AuthorizationPolicy.java:14-108, CanonicalHash.java:12-15 e AuthorizationPolicyRegistry.java:125-148 | Uguale per l’impronta confrontata. Selettori null e collezioni vuote omissibili, allowedActors ordinati, resourceAttributes con chiavi ordinate come Java e valori preservati, istanti normalizzati, eccezione validUntil perpetuo. In testa filtro adoptionPolicy separato dalla proiezione verificata. |
| L/pages.py:13-49, L/rotation.py:38-54 | D P/human.py:43,136,164, P/surfaces.py:212 e seguenti, S RowModelApi.java:190-200, O RowSemantic.java:180 | Uguale per inventario delle pagine e POST catalogo con corpo vuoto. La verifica del candidato IAM sul banco passa da un vero consumatore solo in esecuzione live. |

## Copie, riavvio e verifica

| Lettore D | Produttore e commit | Esito e contratto |
|---|---|---|
| A/services.py:1121-1140, L/checks.py:168-216, L/readers.py:329-357 | D tools/cert_autorenew/manager.py:19,37-88,108,217-239,319-344 | Uguale. Giornale items per ruolo, phase concluso per fine prima emissione interna. In attesa e passaggi intermedi non completano avvio. Il processo di controllo ha timeout 900 s. Distinti inventario, certificato su disco e catena effettivamente servita. |
| A/services.py:1143-1151, A/ingresso.py:742-765, L/main.py:122-125 | D P/ontopia_refresh.py:293-330,480,551-602, P/renewal_state.py:258-297, P/ontopia_check.py:372-409 | Uguale per la ricevuta locale. Digest di apertura, distinta CREATED, consegna ACKED, active.baseEpoch e selettore coerenti. Assenza, unpublished, SWITCH e RETURN richiedono ripresa. Doppia lettura SQL esclusa. |
| A/ripristina.py:247-363, A/ripresa.py:23-54, tools/site_health/site.py:121-187,258-298 | D A/ripristina.py:301-363, A/sito_freddo.py:28-62,383-454,511-558,596-725 | Uguale. RUNNING, PUBLISHING, DEFERRED, INTERRUPTED, FAILED e OK distinguono copia, pubblicazione ed esito. Giornale del sito separato, stato inattivo, risveglio pendente e ripresa con ritardi da 30 a 900 s. Nessuna eliminazione di parziali eseguita. |
| A/ripristina.py:164-217,466-528,592-633, A/sito_freddo.py:779-799 | D tools/capture/cold.py:131-208, A/ripristina.py:164-184,340-363,485-500 | Uguale. Canale ultima con folder, pin e revision. Cartella a 20 cifre in microsecondi, SHA-256 sui byte del manifest, rescue.revision, archivi con cipherBytes e plainBytes. Inventario da aprire fino a 16 MiB. ACK vincolato a openingSha256, monotono per cartella, when e captured in secondi. Integrità memorizzata per meno di 86400 s solo a parità di copie. Trasferimento e decifratura reali da provare. |
| A/campione.py:20-55,113-208, A/sito_freddo.py:383-454,725-729 | D A/campione.py:113-208 e tools/storage/generation.py:253-330,458-538 per riferimenti e profilo. Server S3 esterno | Non verificabile per il deposito. Campione prima e dopo, object://managed-files, originale fino a 50 MiB, GET HTTP 200, dimensione e impronta SHA-256. Verifica delle query demandata a 1326. |
| A/services.py:1153-1197, A/salute.py:165 e seguenti | D B/install.py:150-175, B/profile.py:28-39, P/recovery.py:263-278,366-370 | Uguale per installation.json, profileSha256 e unitSha256 ricalcolati sui file. Alias di avvio, FragmentPath, enabled e active, CID e protezioni dei servizi restano da verificare su systemd e Docker. |
| T/macchina_guest.py:292-348,369-454,464-489, T/prova_macchina.py:246-276 | D B/controller.py:87-145,349-386,561-699,732-785, B/profile.py:28-39 | Uguale. Giornale per boot, id univoco, hash del piano e del profilo, stati e sequenza degli eventi pending, issued, skipped, stopped, unconfirmed, UP e verified. Il rapporto SUCCEEDED appartiene al boot controllato. |
| tools/site_health/site.py:341-361, A/sito_freddo.py:511-558 | D B/recovery.py:168-190,229-295 | Uguale per guardian, mappa services e identità del processo con avvio, pid, tempo di partenza e CID. Finestra di freschezza 60 s. Riavvio e processi reali non osservati. |

## Collaudo in modalità leggi e prova

| Lettore D | Produttore e commit | Esito e contratto |
|---|---|---|
| L/main.py:113-156, L/readers.py:127-159 | D A/services.py:1110-1117, P/window.py:192-270, L/report.py:42-76 | Uguale. leggi usa profilo e distinta locali, include l’Admin API del Gateway, i rinnovi, salute MCP e inventari previsti dal profilo. File limitati normalmente a 32 MiB e digest ricalcolati. prova aggiunge discovery, prove con identità e ricevuta del lotto. |
| T/macchina_guest.py:635-650, T/prova_macchina.py:304-337 | D L/main.py:137-153 e L/report.py:42-76 | Uguale. Rapporto ouf.collaudo.v1 con nove aree, controlli, impronte, copertura, attese e incomplete. Precedenza a difformità 2, poi attesa 75, incompletezza 3, conforme per quanto provato 0. Il percorso macchina che usa installazione esclude esplicitamente pratica e lotto. |
| L/checks.py:217-257, L/readers.py:446-457 | D P/renewal_state.py:107-170,193-237, P/renewal.py:28-74,94-176 | **Corretto**. Il lettore ora conserva lo stato strutturato. REQUESTING con intenzione di 30 s e WAITING danno attesa, REFUSED dà difformità. CURRENT richiede exp futuro e ritardo entro 60 s. since e ripresa convertiti in UTC, riferimento monotono sullo stesso boot. Stato mancante o illeggibile resta incompleto. Nessun cambio al formato persistito. |
| L/checks.py:260-302, L/readers.py:358-402,437-445,511-566, L/prove_network.py:144-183,341-420 | D tools/storage/generation.py:253-330,458-538, P/access.py:648-670,851,900, P/foundation.py:160 e A/services.py:1179-1183 | Uguale per le impronte di configurazione e i ruoli. Non verificabile per listener, m8.json effettivo, porte pubblicate, vincoli del motore, trust e certificati presentati. |
| L/prove_data.py:158-211, L/readers.py:483-491 | D tools/storage/generation.py:253-330,458-538 per ubicazioni e credenziali assegnate. SeaweedFS fuori dai checkout | Non verificabile per S3. GET chiave nota, credenziale errata e spazio altrui confrontati con controllo positivo. PUT su chiave di prova, rimozione verificata con GET 404. Nessuna richiesta effettuata. |
| L/prove_data.py:251-290 e seguenti, L/sentinelle.py:158-202,232-280, L/readers.py:566-631 | D L/people.py:158-215, L/main.py:29-83 per valori emessi durante la prova | Uguale per i valori da cercare e perimetro dei file privati. Non verificabili log, variabili, comandi effettivi e permessi POSIX su questa macchina. |
| L/pages.py:82-122 | O CertificateSettingsThsApi.java:54-79 e CertificateSettings.java:62,131-163 | Uguale. Lettura versione e impostazioni, POST settings con commandKey, expectedVersion e confirmed, POST preview 204 o 422 per dati invalidi. Rifiuto CSRF separato, ripristino sul banco. |
| L/pages.py:155-209 | O RecoveriesThs.java:65-154,277-291, QuarantineReminders.java:260-262, RowCsvTermPlanThsApi.java:39-86 e RowCsvValuesThsApi.java:51-57 | Uguale. GET recoveries/api per discovery, quarantine, mandates e materialization. items lista e canWrite booleano, mandati propri leggibili, promemoria limitati. GET term-plan con query 400, sfida senza pratica 403/404 e CSV_TERM_NOT_VISIBLE o REVOKED. POST senza CSRF 403. |
| L/pages.py:203-254, L/people.py:58-87, L/wire.py:16-46,69-100 | O TableReviewThsApi.java:82-126,381-386 e TableReviewOwner.java:62-77,124-129, S RowModelApi.java:331-341 e testa 335-345 | **Corretto**. Il 404 TABLE_REVIEW_NOT_FOUND resta specifico. Un 502 con X-OUF-Retryable false è definitivo. Un 503 con Retry-After e anche il 403 temporaneo del catalogo Semantic richiedono ripresa. Il diniego senza Retry-After rimane confrontabile. In testa O WorkflowThsApi.java:70-102 aggiorna le risorse della pagina di revisione. |
| L/prove_access.py:218-254, A/ingresso.py:630-645 | M K/kernel.go:31-32,206-212,1406-1436 e K/catalogue.go:30-71,114-139 | **Corretto**. POST /mcp, Mcp-Protocol-Version 2026-07-28, Mcp-Method, Mcp-Name per tool, Authorization, Accept JSON o event-stream. Richieste fino a 4 MiB, handler stateless JSON, niente sessione di trasporto. Versione o metodo mancanti 400, identità non autorizzata 401. Al 200, JSON-RPC 2.0 con stesso id e uno solo fra result ed error. Un errore RPC non prova l’ammissione. Il serializzatore SDK non è nel modulo. |
| L/prove_access.py:154-197,245-295 | M K/catalogue.go:30-71,114-139, K/acquisition_denial.go:39-70 e K/workflow.go:1006-1021 | Uguale per tools/list con cursor e nextCursor, nome, annotations.readOnlyHint e inputSchema, tools/call con arguments. Diniego isError in content testuale o proiezione strutturata, authorizationPhase MCP_PRE_ADMISSION prevale. requiredCapability in caso NO_APPLICABLE_GRANT. OWNER o argomento non valido non dimostrano un diniego MCP. |
| L/prove_access.py:46-66,256-295, L/wire.py:16-46, A/ingresso.py:638-655 | M K/workflow.go:512-514,1048, K/semantic_read_budget.go:17-24, N/engine.go:68-80, N/waitref.go:658-674,930-975 | **Corretto**. retryable true, next.action POLL oppure BLOCKED con reasonCode WAIT_BACKGROUND rinviano la prova. Il produttore fornisce pollAfterSeconds, terminalStates oppure retryAfterSeconds, dimension e windowEndsAt UTC RFC3339Nano. Nessuna ripetizione nel ciclo locale di 240 s e nessun nuovo censimento per ogni capacità dopo l’attesa. La ripresa avviene con una nuova esecuzione. |
| A/ingresso.py:638-667,670-690 | M K/codelist_doubts.go:79-113, K/source_api_conversation.go:200-207, K/source_schema_notices.go:28-31, N/codelist_doubts.go:11-40 | **Corretto**. source.values.doubts.read in SUMMARY richiede DONE, notice false, valueCount e rowCount interi da 0 a 9007199254740991, doubts fino a 200, colonne facoltative sourceId e columnTitle non vuote fino a 512 byte UTF-8, columnsTruncated booleano se presente. Nessun dettaglio riportato nella ricevuta. I totali non vengono ricostruiti da un elenco troncato. |
| A/ingresso.py:722-739 | O OpenDataThsApi.java:47-97, OpenDataDelivery.java:82-89, OpenData.java:62-111,371-385 | **Corretto**. Il file esportato dalla pagina può contenere state della precedente edizione ACTIVE durante verifying. Attesa anche con pending o waiting. publishing da solo può essere vero in regime normale. |
| A/ingresso.py:693-719 | U OpenDataState.java:96,144-162,319-320,380-385 e OpenDataPreview.java:32-35,122-146,198-207 | **Corretto**. STOPPED è definitivo anche con waiting per revoca. ACTIVE richiede bundleRef, published.url, righe e scarti interi esatti. Anteprima FILE con partial true e cursore di ripresa non vuoto fino a 4096 caratteri richiede attesa. Una normale pagina successiva non vale come file intero. Esito positivo solo con nextCursor null, massimo 50 elementi e confronto di intestazione, ordine e valori del CSV. |
| A/campione.py:163-197 | U OpenDataPublic.java:181-207,258-281 e OpenDataWorker.java:348 | Uguale. HEAD e GET del file con suffisso .csv, senza query, range o validatori, timeout client 20 s, Accept text/csv. Risposta completa 200 text/csv con charset, HEAD senza corpo. 404 assente, 410 ritirato, 503 temporaneo. Digest sui byte e controllo di lettura completa. |
| T/prova_percorso.py:1290-1309, L/checks.py:22-34 | U LotServing.java:135-138,378, M K/csv_search.go:37-81, D T/prova_percorso.py:1302-1309 | Uguale per il campione. Ricevuta VISIBLE con publicationRef, lotId UUID, sequenceNo positivo, visibleHash prefissato sha256, count e heldRows. MCP legge fino a 4096 byte, con CSVVersion richiede heldRows e sequenza sotto 2^53. Può proiettare truncated. Il risultato in memoria è una tupla di sei valori che include origine e count. |
| L/main.py:86-111 | D T/prova_percorso.py:1885-1888, T/prova_generale.py:919-924 | Uguale per la proiezione su file entro 8192 byte. Esattamente distinta, practiceRef, publicationRef, lotId, sequenceNo e visibleHash. UUID canonici e SHA-256 prefissato. Il formato storico Fine con due hash lascia copertura incompleta. |
| L/readers.py:252-282 e L/main.py:107-110 | U LotServing.java:135-138,154-158,378, D A/campione.py:106-110 | **Non verificabile per il confronto finale nel perimetro di 1327**. Il contratto UDP distingue esplicitamente visibleHash interno e shown. La ricevuta espone pinned.shown(), calcolato con read_hash e dati di visibilità. La proiezione PROMOTED di deploy seleziona g.visible_hash. Quando i due valori differiscono, la ricevuta valida risulta difforme. Riconciliato il 02/01/2027 (1479): il collaudo confronta gli altri cinque campi e controlla solo la forma dell'impronta. |

## Aggiornamenti

Il comando in questo checkout è `tools/module_release/aggiorna.py:263-323`. I cinque moduli ammessi sono quelli elencati a riga 19. Il percorso macchina è in `tests/integration/aggiornamenti_macchina.py`.

| Lettore D | Produttore e commit | Esito e contratto |
|---|---|---|
| R/aggiorna.py:52-113, R/transport.py:30-91 | GitHub REST esterno. D R/aggiorna.py:57-65,72-88,102-113 scrive la ricevuta locale | Non verificabile per GitHub. GET git/commits, actions/artifacts, run e ZIP. Id numerici, tree.sha, workflow_run.id, expired false, nome con prefisso e run, digest sha256, checksum ZIP ricalcolato. File locale verificato.json e ZIP legato alla sua impronta. |
| R/contract.py:372-425,570, R/aggiorna.py:115-132 | O .github/workflows/module-ci.yml:331-351, S .github/workflows/module-ci.yml:268-287,338, U .github/workflows/module-ci.yml:207-222, I .github/workflows/module-ci.yml:251-266 | Uguale per layout e provenienza dichiarati. manifest.json fino a 65536 byte, SHA256SUMS fino a 256 byte, image.tar.gz. Commit di origine e testato, albero, tag e id immagine distinti, run e attempt come stringhe, archiveBytes numerico, SHA sull’archivio. In Semantic qualifiedInCiOnly true, autorizzazioni e accettazione false. Byte degli artefatti remoti non verificati. |
| R/mcp_artifact.py:8-36, R/transport.py:106-129 | M .github/workflows/ci.yml:126-135 | Uguale per layout MCP separato. image-id.txt, image-config.json, source-commit.txt, capabilities.json, SHA256SUMS e image.tar.gz. Totale decompresso fino a 64 MiB e metadati fino a 1 MiB ciascuno. Verifica del publisherCommit e delle impronte per nome senza dipendere dall’ordine delle righe. |
| R/aggiorna.py:197-262,288-323, R/contract.py:707-731, T/aggiornamenti_macchina.py:123-147 | D R/aggiorna.py:22-50,115-132, A/ripristina.py:658 e seguenti | Uguale. Copia prima dell’evento quando prevista, verifica dei byte canonici e SHA di verificato.json, firma precedente coerente. Candidate e precedente devono distinguersi per ZIP e immagine. Aggiornamento ordinario a schema invariato, nomi trattenuto e respinto con primi 16 caratteri del digest ZIP. |
| T/aggiornamenti_macchina.py:168-252,255-270 | D E/module_operation.py:521,683-694,739-773, R/operation.py:650-729 | Uguale per esiti conclusi. PLANNED con digest e immagini, GATED con databaseReview e pending vuoto nel caso a schema invariato, READY con digest e puntatore run, phase migrate, planSha256. La pubblicazione interrotta va provata sulla macchina. |
| T/aggiornamenti_macchina.py:200-235 | D E/module_operation.py:678-681,738-741, E/mandate.py:390-398,520-534, .github/scripts/release_review.py:34-50 | **Corretto**. Il banco riceve ora RETRY direttamente e riprende la medesima fase di plan, apply o migrate dopo 15 s fuori dal lock. Solo per automatic true e digest identico. Il mandato verifica giornale e approvazioni. Una risposta non vincolata viene rifiutata con motivo. |
| T/aggiornamenti_macchina.py:235-249,327-391, B/identity.py:424-528 | D R/reviewed.py:635-658, R/operation.py:420-448,683-729 | Uguale per il candidato guasto del banco. HELD con FLYWAY_OUTCOME_UNCONFIRMED e rollback ROLLED_BACK distinti. restoredCid del predecessore, readiness UP e HTTP 200 per quel modulo, candidato fermo e isolato, returnProofSha256. Il rollback non rende il candidato pronto. |
| B/register.py:33-91, B/identity.py:154-184,424-528, T/aggiornamenti_macchina.py:283-322 | D R/operation.py:151-174, B/controller.py:486-488,561-699,732-785 | Uguale. eventAt ISO 8601 UTC per READY o ROLLED_BACK, assenza ammessa per giornali storici. Il registro conserva la fonte della data, usa il prefisso immagine di 19 caratteri e non ricava una data dalla mtime. Boot, nonce, CID, profilo, piano e puntatore dopo il cambio restano da verificare insieme dal vivo. |

## Correzioni e prove

Ho iniziato dalle prove. I riferimenti ai produttori sono anche nei commenti degli esempi in `tests/test_risposte_installatore.py`. I casi che usano file o HTTP isolano il trasporto. Le varianti con valori illeciti sono mutazioni negative, non esempi attribuiti ai moduli.

| Prova | Prima della modifica | Esito atteso dopo la modifica |
|---|---|---|
| test_risposte_installatore.py:15-35,78-122 | POLL e BLOCKED potevano chiudere una lettura, una finestra esaurita causava nuove invocazioni | Attesa anche dal testo JSON, singola chiamata e censimento sospeso. Il diniego esplicito conserva 403. |
| test_risposte_installatore.py:36-54 | Risultato accettato anche per id diverso, versione errata o risposta ambigua | Rifiuto decifrabile per discordanza JSON-RPC e accettazione del risultato correlato. |
| test_risposte_installatore.py:55-77 | Pagina in verifica interpretata come corrente, STOPPED confuso con attesa e scansione parziale considerata difforme | Ripresa della verifica o della scansione. Rifiuto per pubblicazione fermata o bundle estraneo. |
| test_risposte_installatore.py:123-136 | Passavano anche la colonna 201, il conteggio 2^53, il flag intero e il titolo troppo lungo | Accettazione del limite esatto e dei totali di un elenco troncato. Rifiuto oltre limite e con null esplicito nei campi di testo. |
| test_risposte_installatore.py:137-153 | L’issuer esterno veniva confrontato col nome IAM vuoto del proxy | Verifica di host, porta e CA esterni, rifiuto della catena discordante. |
| test_risposte_installatore.py:154-192,239-261 | Un 403 temporaneo valeva come diniego, il 502 definitivo restava in attesa. Il ciclo ripeteva la richiesta nonostante Retry-After | Attesa distinta dal diniego, motivo HTTP e codice THS filtrati. Il collaudo esce dal ciclo. Nel probe A5, 5 s al posto di 1 s e uscita in attesa per un ritardo maggiore della finestra di 60 s. |
| test_risposte_installatore.py:193-217 | Errori Admin assorbiti come copertura incompleta | Admin simulato, deserializzatore locale reale. 503 produce 75, 403 e inventario con total errato producono 2. |
| test_risposte_installatore.py:218-237 | Il riepilogo perdeva la distinzione tra attesa e rifiuto | Record creati con stamp del produttore. WAITING e REQUESTING producono 75, REFUSED 2, CURRENT valido 0. |
| T/test_aggiornamenti_macchina.py:227-259 | La vecchia prova intercettava RETRY e ripeteva la richiesta autonomamente. Restituire la prima risposta reale al lettore causava ValueError prima di GATED | Ripresa dopo 15 s per ciascuna delle due attese simulate. Un solo create, un solo signal, approvazioni apply e migrate una volta. Rifiuto senza ripetizioni per digest diverso. |

## Comandi ed esecuzione

In PowerShell ho usato il separatore di percorsi Windows equivalente al PYTHONPATH richiesto. Per le letture Git ho usato `git status --short`, `git rev-parse HEAD`, `git diff`, `git diff --stat`, `git grep` e, nei checkout dei moduli, `rev-parse HEAD`, `ls-tree -r --name-only`, `show`, `grep -nE` e `diff`. La configurazione safe.directory è limitata al singolo comando. Esempi delle letture effettuate e comandi di prova, con la selezione finale dei test.

```powershell
git -c safe.directory=D:/dev/ouf/wt-1254 -C ../wt-1254 show c3d51177c302155c5d144b9533754a8241d06a95:tools/analysis_batch_service.py
git -c safe.directory=D:/dev/ouf/wt-1254 -C ../wt-1254 diff -U0 c3d51177c302155c5d144b9533754a8241d06a95 HEAD -- tools/analysis_batch_service.py
git -c safe.directory=D:/dev/ouf/wt-1269 -C ../wt-1269 show 9dc4ee0c8c254b9889261ccbadfb63ad3ce9dc99:internal/kernel/codelist_doubts.go
git -c safe.directory=D:/dev/ouf/wt-1269 -C ../wt-1269 show HEAD:internal/kernel/codelist_doubts.go
$env:PYTHONPATH="tests/integration;tests;tools;."
$py="C:/Users/NOBILI/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe"
& $py -B -m unittest test_risposte_installatore
$env:PYTHONPATH+=";D:/dev/ouf/_strumenti/venv-gateway/Lib/site-packages"
& $py -B -m unittest test_aggiornamenti_macchina.Release.test_transient_flyway_read_reuses_gated_process test_aggiornamenti_macchina.Release.test_automatic_retry_requires_matching_plan
& $py -B -m unittest -v test_risposte_installatore test_a5_ingresso test_collaudo test_collaudo_human test_a5_services test_a5_salute_copie test_aggiornamenti_macchina test_gateway_opening test_collaudo_mcp_tls test_collaudo_prova.Data test_collaudo_prova.Readers test_collaudo_prova.Common test_site_token_recovery test_site_health test_a5_public_objects test_a5_evidence test_a5_issuer_rotation test_a5_human
git -c core.whitespace=cr-at-eol diff --check
```

**Esito finale**. 14 prove mirate superate. Le due prove mirate di aggiornamento sono passate dopo aver riprodotto il fermo prima di GATED e il rifiuto generico del digest diverso. La selezione estesa comprende le prove mirate. Su 304 prove, 303 sono passate e una è stata saltata. Il controllo Git con cr-at-eol conserva le terminazioni CRLF dei file esistenti. Il controllo senza questa opzione segnala il carattere CR come spazio finale.

La prima esecuzione estesa ha segnalato una dipendenza locale mancante, jsonschema. Per la ripetizione ho aggiunto al percorso di ricerca la copia già disponibile nel virtualenv Gateway. Nessuna installazione. Ho filtrato l’output esteso con Select-String e conservato il codice di uscita di Python. Il caso test_only_private_configuration_is_inventoried richiede permessi POSIX. Ho escluso le prove che aprono connessioni, comprese quelle su loopback.

## Da verificare dal vivo

1. Riprendere dall’apertura usando i giornali già esistenti. Verificare readiness dei lettori, manutenzione, durata dell’attesa M8, inventario Admin e valori materializzati da APISIX. Confrontare i temi e le risposte Admin e OAuth di Keycloak 26.7.4 e verificare Caddy con IAM gestito e IAM esterno.
2. Eseguire copia, apertura fuori macchina, riaccensione, controllo guardian e lettura dei testimoni. Ripetere leggi e prova con la ricevuta della pratica. Il modo installazione del banco non copre il lotto. Chiarire con 1326 la proiezione dell’impronta UDP.
3. Controllare una risposta MCP effettiva del server e la ripresa al termine indicato. Provare gli aggiornamenti con artefatti reali, interruzione, rollback e verifica dopo il boot. Nessuna di queste esecuzioni è attestata dai test offline.

## Percorsi delle classi citate

Percorsi Git risolti nei due commit di ciascun modulo.

| Modulo | File |
|---|---|
| G | `operational-owner/src/main/java/it/comune/trieste/ouf/receipt/SummaryReceiptFilter.java` |
| O | `authorization-sdk/src/main/java/it/comune/trieste/ouf/authorization/AuthorizationPolicy.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/AuthorizationAdminApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/CertificateSettingsThsApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/OpenDataThsApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/RecoveriesThs.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/RowCsvTermPlanThsApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/RowCsvValuesThsApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/StartupAvailability.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/TableReviewOwner.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/TableReviewThsApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/api/WorkflowThsApi.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/application/CertificateSettings.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/application/OpenData.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/application/OpenDataDelivery.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/application/QuarantineReminders.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/application/RowSemantic.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/authorization/AuthorizationPolicyRegistry.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/authorization/PermissionProposalService.java` |
| O | `src/main/java/it/comune/trieste/ouf/onboarding/domain/CanonicalHash.java` |
| S | `src/main/java/it/comune/trieste/ouf/semantic/api/RowModelApi.java` |
| S | `src/main/java/it/comune/trieste/ouf/semantic/application/DiscoveryFrameHealthIndicator.java` |
| S | `src/main/java/it/comune/trieste/ouf/semantic/application/DiscoveryJobService.java` |
| U | `src/main/java/it/comune/trieste/ouf/evidence/UdpAcquisitionReadApplication.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/AcquisitionEvidenceApi.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/LotServing.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/ObjectSearchReceiptFilter.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/OpenDataPreview.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/OpenDataPublic.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/OpenDataState.java` |
| U | `src/main/java/it/comune/trieste/ouf/udp/OpenDataWorker.java` |
| I | `src/main/java/it/comune/trieste/ouf/evidence/IngestionAcquisitionReadApplication.java` |
| I | `src/main/java/it/comune/trieste/ouf/ingestion/AcquisitionEvidenceApi.java` |
| I | `src/main/java/it/comune/trieste/ouf/ingestion/IngestionReadinessHealthIndicator.java` |
| I | `src/main/java/it/comune/trieste/ouf/ingestion/OwnerReadFilter.java` |
