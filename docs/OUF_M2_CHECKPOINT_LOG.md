# Log dei checkpoint M2

Il log è append-only e in ordine cronologico. Aggiungere una voce datata in fondo. Se serve correggere una voce, aggiungere un riferimento a quella precedente. Per decidere la prossima azione, leggere [STATE.md](STATE.md).

Le voci fino al 2 novembre sono una sintesi dei checkpoint preesistenti. Il [documento originale integrale](https://github.com/GioNob/ouf-deploy/blob/b8d5b67c1c4d2e42b4eaed1a2c2678806e92624b/docs/OUF_M2_MINIPET_v1_0_20261026.md) conserva il testo esatto, i riferimenti e le istruzioni storiche.

## 26 ottobre 2026 — Baseline e audit

L’audit mappava 63 file, 24 criteri di accettazione e 8 criteri UX. M1 era acquisito per il caso Teatri. Il piano iniziale proponeva di riprendere il job Farmacie allora in errore e comporre i componenti esistenti. La stima da 34 a 58 ore era stata ritirata dopo l’inventario.

- [Audit](OUF_M2_CODE_EVIDENCE_GAP_AUDIT_20261026.md)
- [Tabella di stato del 26 ottobre](https://github.com/GioNob/ouf-deploy/blob/b8d5b67c1c4d2e42b4eaed1a2c2678806e92624b/docs/OUF_M2_MINIPET_v1_0_20261026.md#2-baseline-fonti-e-stato-certo)
- [Primo tratto operativo originario](https://github.com/GioNob/ouf-deploy/blob/b8d5b67c1c4d2e42b4eaed1a2c2678806e92624b/docs/OUF_M2_MINIPET_v1_0_20261026.md#14-primo-tratto-operativo)

## 30 ottobre 2026 — Teatri e Farmacie

Teatri aveva completato M1/G4 a passi singoli. Farmacie conservava lo stesso profilo riuscito, con 61 righe e 10 colonne. Il codice ministeriale era stato confermato come stringa e le 10 colonne come OPEN. M2 restava aperto.

- [Handoff del 30 ottobre](handoffs/OUF_M2_SINGLE_MCP_NATIVE_20261030.md)

## 1 novembre 2026 — Custodia e provenienza delle immagini

1. Catturate 13 immagini, per 2.774.726.144 byte. La verifica privata dei byte era pronta. [Handoff](handoffs/OUF_M2_IMAGE_BYTE_VERIFICATION_20261101.md)
2. La prima verifica si è fermata. La correzione dei metadati opzionali è stata qualificata. [Riconciliazione OCI](handoffs/OUF_M2_IMAGE_BYTE_RECONCILIATION_20261101.md)
3. La seconda verifica si è fermata. È stata preparata la diagnosi della struttura delle immagini. [Diagnosi](handoffs/OUF_M2_IMAGE_GRAPH_DIAGNOSTIC_20261101.md)
4. Collegati 13 ruoli, 10 configurazioni pubbliche e 4 manifesti. Tre origini restavano da confrontare. Il dodicesimo scope era consumato. [Ricevuta](../evidence/m2-runtime-origin-join-target-20261101.json)
5. Collegata la provenienza di Semantic. La scansione osservò 3 HIGH, 56 MEDIUM e 38 LOW. Il gate restava sospeso. [Provenienza e scansione](handoffs/OUF_M2_RUNTIME_PROVENANCE_RECONCILIATION_20261101.md)
6. Il candidato Semantic corretto passò senza HIGH, CRITICAL o UNKNOWN. Restava da sostituire l’immagine installata. [Correzione](handoffs/OUF_M2_SEMANTIC_HIGH_REMEDIATION_20261101.md)
7. Verificato il nuovo candidato Gateway. La scansione dell’immagine MinIO recuperata rilevò 9 CRITICAL, 127 HIGH e 8 UNKNOWN. Serviva una scelta sullo storage. [Decisione storage](handoffs/OUF_M2_STORAGE_SECURITY_DECISION_20261101.md)

## 2 novembre 2026 — Filone MinIO → SeaweedFS

Aperto un MiniPET dedicato alla sostituzione S3. Il piano partiva con 8 gate e 21 criteri di accettazione aperti. M2 conservava il proprio criterio di completamento. [MiniPET SeaweedFS](OUF_MINIO_SEAWEEDFS_MINIPET_v1_0_20261102.md)

## 7 novembre 2026 — Ripartenza e blocco del selettore

1. Il VPS ha avviato lo stack originale su MinIO e SeaweedFS OCI33 sulla rete privata. Il rinnovo dei token host ha ripristinato cinque servizi e cinque timer.
2. MCP è uscito dopo la prima ripartenza. Il successivo avvio mirato ha restituito HTTP 204 su `/health/ready`.
3. La capability di upload ha restituito un handoff. Il browser ha ricevuto HTTP 403 `ONB_CAPABILITY_DENIED` per `ouf.managed-source.file.upload` prima della selezione del file. La policy `ouf-lab-authorization:59` mostra un grant diretto scaduto e un ruolo configurato con la capability per `ouf-admin`. Il permesso effettivo della sessione THS resta da accertare.

- [Procedura di avvio sul VPS](OUF_RUNTIME_RESTART_20261107.md)

## 7 novembre 2026 — Verifica della sessione THS

Il selettore ha restituito lo stesso 403 in InPrivate. Il redirect OIDC effettivo del client THS include lo scope `ouf.managed-source.file.upload`. La lettura della policy `ouf-lab-authorization:59` ha trovato un ruolo con questa capability per `ouf-admin` e nessun grant di upload per `giovanni-chatgpt`. Rimane da identificare il soggetto della sessione browser e verificare il permesso effettivo.

## 7 novembre 2026 — Account THS confermato

L’operatore ha confermato il nome utente `ouf-admin` nella finestra InPrivate. Il login THS richiede già lo scope di upload. Preparata una lettura della configurazione Keycloak sul client `ouf-authorization-ths` per l’utente esatto. Usa un login amministrativo locale e due GET. L’esecuzione sul VPS e il riscontro sui claim restano pendenti. [Comando sorgente](../scripts/read-ouf-ths-upload-scope.py)

## 7 novembre 2026 — Claim Keycloak attesi, decisione Onboarding da osservare

La lettura operatore ha restituito HTTP 200 e quattro riscontri positivi per il token di esempio del client THS. Scope di upload incluso, soggetto `ouf-admin` e tenant attesi, attore HUMAN. Il risultato riguarda la configurazione Keycloak valutata e lascia aperta la decisione presa sulla richiesta browser.

Sul ramo separato Onboarding è disponibile una modifica limitata al log dei rifiuti del selettore. Riporta codice di decisione, versione della policy e correlazione della richiesta. Il contratto HTTP 403 resta quello esistente. Modifica non distribuita sul VPS. [Commit Onboarding](https://github.com/GioNob/ouf-source-onboarding/commit/380e8dcb8f4ff259b3fea6814bb1f6981132f839)


## 7 novembre 2026 — presa in carico unica, difetto del grant upload riprodotto

Giovanni ferma il filone parallelo e affida il seguito al solo agente principale. La build diagnostica 42382365071 è failure a Trivy dopo 281 test applicativi passati; nessuna nuova immagine distribuita. Il ramo diagnostico parte da 194b5865, prima del sorgente conservato 73498c17: non consegnarlo come aggiornamento diretto.

Lettura live GRANTS/ROLES: policy ouf-lab-authorization:59. Il permesso admin di upload richiede dataAccessLabel e detailLevel; il selettore nel sorgente identificato fornisce un ResourceContext capability privo di attributi. Riproduzione locale con il valutatore originale: NO_APPLICABLE_GRANT prima, ALLOW dopo il delta mirato; 13 controlli PASS su fixture sintetica, non prova browser/VPS. Catalogo riletto identico prima della proposta: solo la voce upload cambia a resourceType=capability, allowedDataLabels=[], allowedDetailLevels=[]; altre 65 voci e 13 assegnazioni invariate. Proposta THS preparata PENDING, conferma umana necessaria, scadenza iniziale 15:26:20 UTC. Non è una pubblicazione di policy.

Prossimo passo: leggere esito della conferma e policy risultante, poi riprovare il selettore reale. Il 403 browser e il distinto 502 SeaweedFS restano aperti. [Evidenza](../evidence/ths-upload-role-diagnosis-20261107.json).


## 7 novembre 2026 — correzione upload pubblicata in policy :60

Giovanni riporta la pubblicazione nella THS. Readback MCP conferma proposta PUBLISHED, revisione 1 e finalPolicyRef ouf-lab-authorization:60; la lettura dei grant riporta la stessa versione. Il catalogo ruoli è esattamente quello proposto: sola voce upload admin modificata, 9 ruoli, 13 assegnazioni e altre 65 voci conservati. Nuovo source.file.upload emette handoff 1d3c1a27-5a57-4e81-bbbc-2f6bc606c6ce in AWAITING_FILE_SELECTION. Selettore browser e upload ancora da verificare; nessuna prova storage acquisita. [Ricevuta](../evidence/ths-upload-policy60-published-20261107.json).


## 7 novembre 2026 — selettore aperto, riuso handoff e prossimo passo storage

Dopo policy :60 Giovanni apre il selettore, riferisce primo caricamento Farmacie e secondo tentativo Teatri terminato HTTP_500. source.file.upload.status ritorna STAGED, asset 8061fad3-1a8b-4f65-9e4a-bfead7974cb7; il nome del file non è esposto. Non attribuire il primo asset a Teatri. Riprodotto sul sorgente 73498c17 il rifiuto di completare uno stesso handoff con un asset diverso, mantenendo la prima ricevuta. Il controllo nel picker è dopo la scrittura e il pulsante viene riabilitato: possibile secondo asset persistito, da riconciliare; manca l'eccezione live. Nessun nuovo upload richiesto e nessuna patch distribuita.

Il suggerimento di confrontare client esterno e Java è recepito con stesso contesto e input. Il 502 ONB_STAGING_WRITE_FAILED è generato dal catch dell'adapter MinIO Java: nessuna causa server o SDK dedotta dal solo HTTP status. Prova storica su localhost con CA importata e container rimossi; preparata lettura read-only dei binding attuali per la prova minima sul percorso scelto. Sintassi verificata, esecuzione VPS pendente. [Evidenza e limiti](../evidence/ths-upload-reuse-storage-next-20261107.json).


## 7 novembre 2026 — binding correnti riletti; confronto client pronto

Ricevuta operatore 15:29 UTC: Onboarding su MinIO HTTP, immagine 7b9d3e91…, rete ouf-backend; SeaweedFS d23a50eb… su rete privata distinta, nessuna porta pubblicata. Non è stata provata la connettività. Preparato confronto di curl e del client MinIO dell'adapter installato, in un solo container temporaneo con rete/identità/CA comuni. Una chiave nuova, contenuto sintetico 29 byte, due PUT/GET; nessun database o binding applicativo modificato. Firma SigV4 e corpi verificati su fixture HTTP locale, compilazione Java e sintassi Python PASS; classpath target/TLS/SeaweedFS ancora da verificare sul VPS. [Pacchetto](OUF_STORAGE_CLIENT_COMPARISON_20261107.md). F1/F2 restano aperti.


## 7 novembre 2026 — confronto curl/Java riuscito; file correnti da allineare

Il risultato VPS COMPARISON_COMPLETE conferma entrambi i client PASS sullo stesso endpoint/identità/payload/chiave: curl PUT/GET 200, Java 21.0.12.1 con MinIO 8.6.0 PUT acknowledged e GET con hash coincidente. Immagine Onboarding 7b9d3e91…, CA privata verificata, container temporaneo rimosso, originale ancora running con stessa immagine/avvio. Non è un test HTTP applicativo o DB; non attribuisce la vecchia causa del 502.

Scelta per F1: conservare l'immagine installata appena provata. Il prossimo comando allinea i file attuali Onboarding dopo gli upload recenti, riusando copie identiche e copiando soltanto chiavi mancanti senza sovrascrittura. Fixture HTTP locale PASS su copia/readback, riuso, diniego su differenze/tag nuovi/drift ETag; sintassi PASS. Esecuzione VPS ancora pendente. F1/F2 aperti; nessun binding applicativo cambiato. [Procedura](OUF_ONBOARDING_CURRENT_OBJECT_ALIGNMENT_20261107.md).


## 7 novembre 2026 — elenco corrente negato da MinIO; identità sorgente corretta

Ricevuta 16:05 UTC: LIST_CURRENT_SOURCE restituisce 403 AccessDenied con credenziali applicative Onboarding. Una sola richiesta MinIO; zero richieste SeaweedFS e PUT, nessuna modifica di dati, servizi o binding. Non è il 403 THS né un nuovo fallimento PUT SeaweedFS.

Corretto il comando per usare in sola lettura l'identità di manutenzione dalla configurazione MinIO esistente, mantenendo l'identità target già provata. Riutilizzata la risoluzione ambiente/file del repository, verificata sul sorgente MinIO di riferimento; nessun default o ampliamento di grant. Conservato il motivo S3_REQUEST_NOT_SUCCESSFUL correggendo il filtro dei codici. Sei casi locali di credenziali e fixture HTTP PASS, incluso 403 sorgente senza chiamate target e rifiuto locale di PUT/DELETE sorgente. Accesso effettivo VPS pendente. [Procedura](OUF_ONBOARDING_CURRENT_OBJECT_ALIGNMENT_20261107.md). F1/F2 aperti.


## 7 novembre 2026 — file correnti allineati; passaggio Onboarding pronto

Ricevuta operatore 16:15 UTC: CURRENT_ONBOARDING_OBJECTS_ALIGNED, 12 oggetti/40.709 byte, 10 già coincidenti e 2 copiati/riletti, manifest 9bcfd9b3…, snapshot invariato. Identità MinIO risolta da ambiente + file dichiarato; 16 richieste sorgente e 16 target. Zero fermate, modifiche DB, permessi o binding.

Preparato il cambio del solo Onboarding, stessa immagine, conservando rete backend/mount/risorse e aggiungendo CA, rete privata e binding SeaweedFS. Copia del delta e doppio controllo dello snapshot a writer fermo; ripristino originale soltanto prima dello start del sostituto. Avviatore aggiornato al nuovo riferimento persistito. Sei casi locali di sequenza PASS, merge reale keytool locale PASS con 125 certificati conservati, controlli sul binding dell'avviatore PASS. Nessuna esecuzione VPS del passaggio e nessun upload applicativo provato; F1/F2 aperti. [Procedura](OUF_ONBOARDING_SEAWEEDFS_SWITCH_20261107.md).


## 7 novembre 2026, 17:42 CET — Onboarding collegato a SeaweedFS

Ricevuta operatore ONBOARDING_SEAWEEDFS_READY: stesso JAR/immagine, nuovo container d4f22ff3…, endpoint HTTPS SeaweedFS, readiness UP e TLS dalla rete del container. Originale conservato spento; backend indirizzo/alias preservati. A writer fermo: 12 oggetti/40.709 byte già coincidenti, zero PUT, manifest 9bcfd9b3… invariato. JDK VPS: 118 certificati originali conservati, CA privata aggiunta. Nessun cambio di permessi o binding UDP. Non è ancora una prova di upload HTTP/registrazione asset.

MCP ha creato il nuovo handoff 2de7b988-da47-4231-8443-0e5043214c42, inizialmente AWAITING_FILE_SELECTION, per la prova applicativa dopo il cambio. Nessun nuovo file dichiarato caricato. Dopo la selezione: readback status, profilo dell'asset restituito e lettura governata; F1/F2 aperti. Il vecchio tentativo Teatri rimane separato e da riconciliare.


## 7 novembre 2026 — upload su nuovo binding registrato; correzione profilo proposta

Readback MCP del nuovo handoff `2de7b988-da47-4231-8443-0e5043214c42`: STAGED, asset `c51745c5-1fc0-4d36-bdcf-1e9a8a049c94`; filename/hash non esposti. Richiesta profilo negata dall'autorizzazione, nessuna ricevuta job. Non ripetere l'upload. F1 scrittura/registrazione acquisita; lettura/profilo ancora aperta.

Riletta policy :60 e catalogo completo: 9 ruoli, 13 assegnazioni, 66 permessi; 138 grant in due pagine, 17 managed-source. Contesti profilo/creazione capability e lettura job managed-profile-job incompatibili con i vincoli di etichette admin; coperture temporanee scadute o vincolate a vecchi job. Il valutatore Java originale, con fixture redatta, riproduce il diniego e supera 16 controlli sulla correzione, compresi scope/tenant/soggetto/actor/DENY. Non è una traccia del codice decisione live né una prova del token.

Proposta THS `66ecf0fb-04e8-476b-9ce5-4fdc1dd496fa` PENDING, scadenza 18:15 CET: modificati solo tre permessi admin (profile, preview job, onboarding.create); altri 63 e tutte le assegnazioni identici. I controlli applicativi di proprietario/tenant restano presenti nel sorgente. Nessuna pubblicazione, modifica applicativa o migrazione UDP. Dopo conferma umana, rileggere policy e riprendere lo stesso asset. [Evidenza e limiti](../evidence/onboarding-seaweedfs-upload-profile-authorization-20261107.json).


## 7 novembre 2026 — policy :61 pubblicata, F1 riuscito

Giovanni conferma la pubblicazione; readback MCP: proposta 66ecf0fb-04e8-476b-9ce5-4fdc1dd496fa PUBLISHED rev.1, policy ouf-lab-authorization:61. Il catalogo coincide esattamente con la proposta: tre permessi admin corretti, altri 63 e 13 assegnazioni invariati.

Profilato lo stesso asset c51745c5-1fc0-4d36-bdcf-1e9a8a049c94, senza nuovo upload. Job f460d4d5-c6f7-4b65-b305-08091e9849cf QUEUED, poi SUCCEEDED; preview del profilo da3f17a2-5cbc-4d7d-9ed8-7f4b39a00342 riuscita: CSV UTF-8, separatore punto e virgola, 13 righe/20 colonne. Il codice installato verifica dimensione e hash dei byte letti tramite Gateway prima di salvare il profilo. Hash e nome file non esposti dalla preview; nessun nuovo GET S3 indipendente. F1 PASS nel percorso Onboarding osservato; F2 e l'E2E ancora aperti. Coordinate STRING da interpretare prima del mapping; nessuna fonte/ingestion creata.

Preparata lettura UDP corrente con script fissato e controlli locali PASS (redazione segreti, allowlist, argomenti, sole letture); esecuzione VPS pendente. Nessun cambio UDP né nuova distribuzione. [Evidenza](../evidence/onboarding-seaweedfs-profile-success-20261107.json) · [Comando UDP](OUF_UDP_CURRENT_STORAGE_READ_20261107.md).


## 7 novembre 2026 — lettore UDP corretto dopo assunzione errata sul JAR

Ricevuta operatore READ_INCOMPLETE, KNOWN_UDP_JAR_LAUNCH_REQUIRED, zero modifiche di configurazione e nessuna credenziale emessa. Il lettore fissava /app/application.jar come per Onboarding; il Dockerfile UDP al commit 0d40da05 dichiara /app/app.jar. Non è un guasto UDP/SeaweedFS provato, né una misura del percorso live.

La correzione ricava il percorso dal -jar dell'avvio Java diretto, risolve i relativi contro WorkingDir e non esegue shell. L'ispezione facoltativa del JAR riporta INCOMPLETE senza perdere i binding Docker. Fixture locale della forma UDP e del JAR, percorso Onboarding/relativo, file mancante, wrapper e traversal: PASS, insieme alla redazione segreti. Nessuna nuova esecuzione VPS attestata. F1 resta PASS, F2 aperto. [Comando corretto](OUF_UDP_CURRENT_STORAGE_READ_20261107.md) · [Evidenza](../evidence/udp-storage-read-launch-fix-20261107.json).


## 7 novembre 2026, 18:27 CET — UDP identificato; prova client preparata

Ricevuta UDP_BINDINGS_READ_ONLY: immagine ae78f604…, JAR /app/app.jar, classi S3LakeConfiguration/S3LakeObjectStorageAdapter e SDK 2.54.17 identificati. Env dichiara http://ouf-minio:9000, bucket ouf-udp, path-style true e us-east-1; SPRING_APPLICATION_JSON presente, valori effettivi non ricostruiti. Rete ouf-backend interna, nessuna condivisa con SeaweedFS; target HTTPS privato con credenziali e CA già preparate. Zero richieste S3/DB o modifiche servizi.

Preparato un solo comando per leggere le proprietà storage del JSON e provare factory/adapter originali su SeaweedFS, in un container temporaneo della stessa immagine, senza Spring. Nuova chiave diagnostica; HEAD assenza, PUT+HEAD e GET completo con confronto corpo/hash/metadati, nessuna scrittura MinIO. Compilazione Java e fixture locali di JSON/redazione, successo, drift target, errore trasferimento e timeout cleanup PASS; test SDK/TLS reale non eseguito localmente. Rimane il solo piccolo oggetto diagnostico; rimozione container temporaneo e copia credenziali prevista anche su errore. Nessun cambio UDP o accettazione F2. [Procedura](OUF_UDP_SEAWEEDFS_CLIENT_PROBE_20261107.md) · [Preparazione](../evidence/udp-seaweedfs-client-probe-preparation-20261107.json).

## 7 novembre 2026 — Client UDP verificato, passaggio corrente preparato

Ricevuta operatore terminata alle 17:39:37 UTC / 18:39:37 CET: `UDP_INSTALLED_CLIENT_PUT_HEAD_GET_MATCH`. Factory e adapter originali nell'immagine conservata `ae78f604…`, SDK 2.54.17; PUT/HEAD/GET HTTPS, 33 byte, hash e metadati coincidenti. Nessun avvio Spring, nessun cambio al servizio. Il JSON dichiarato non contiene le proprietà storage selezionate. [Ricevuta](../evidence/udp-seaweedfs-client-success-operator-20261107.json).

Preparato il [passaggio UDP](OUF_UDP_SEAWEEDFS_SWITCH_20261107.md), sorgente `c5957208114803ade86630d0a8ff1d653c77b117`: allineamento del bucket attuale mentre UDP è fermo, stessa immagine, binding target e CA, vecchio container conservato spento. Solo il diagnostico di questa prova viene rimosso dopo hash; altri extra target conservati. Avviatore aggiornato per entrambi i marker. Prove locali di copia, sequenza/restore e ripartenza PASS; non sono prove del cambio sul VPS. Esecuzione operatore pendente, F1 PASS, F2–F6 aperti. Dopo il risultato serve la normale operazione applicativa UDP e il percorso CSV fino al grafo.

## 7 novembre 2026 — UDP passato a SeaweedFS, prosecuzione semantica bloccata

Ricevuta operatore terminata alle 17:59:28 UTC / 18:59:28 CET: `UDP_SEAWEEDFS_READY`. 110 oggetti/181.364 byte coincidenti mentre UDP è fermo, zero copie e sovrascritture, sorgente invariata; diagnostico rimosso, zero oggetti extra target. Stessa immagine, readiness/TLS e conservazione dei 118 certificati JDK più CA privata, vecchio container spento. [Ricevuta](../evidence/udp-seaweedfs-ready-operator-20261107.json).

Capacità successive: preview CSV leggibile; MCP HEALTHY; ricerca semantica `teatro` HTTP 502; lettura stato Ingestion authorization denied non ritentata. Il catalogo include semantic.search per admin ma non ingestion.status. Nessuna causa storage provata per questi errori e nessuna nuova grant proposal. Preparata [lettura mirata](OUF_SEMANTIC_UPSTREAM_READ_20261107.md) della rotta corrente con test locali PASS, esecuzione VPS pendente. F1 PASS, F2 ancora aperto per operazione lake applicativa, E2E fino al grafo non eseguito.

## 7 novembre 2026 — Semantica: DNS corretto, TCP non riuscito

Ricevuta VPS delle 18:10:35 UTC / 19:10:35 CET: container Semantic/APISIX/Gateway owner running, immagini conservate, nome upstream corretto e DNS riferito soltanto all'indirizzo corrente del registro. TCP dalla rete APISIX non riesce neppure verso l'indirizzo diretto. Indizio connectionRefused non correlato nei log APISIX; zero righe Semantic nella finestra di 30 minuti. [Ricevuta](../evidence/semantic-upstream-dns-pass-tcp-fail-operator-20261107.json).

La lettura precedente non esponeva processi e porta numerica. Estesa la [lettura v2](OUF_SEMANTIC_UPSTREAM_READ_20261107.md) con confronto avvio container/immagine, Java e listener/ownership IPv4/IPv6. Il Dockerfile del sorgente conservato eccef11a dichiara java -jar /app/application.jar e application.yml porta ${PORT:8080}; nessuna conclusione sulla configurazione effettiva corrente. Test locali PASS, esecuzione VPS pendente. Nessuna correzione di rotta, riavvio o grant effettuata.

## 7 novembre 2026 — Nessun Java nel registro; avviatore corretto

Ricevuta v2 delle 18:18:23 UTC / 19:18:23 CET: Semantic contiene soltanto sh/sleep, nessun Java, nessun listener 8080. [Ricevuta](../evidence/semantic-no-java-operator-20261107.json). Il comando di attesa nel sorgente richiede SIGUSR1 prima di exec Java. L'avviatore usato per la ripartenza controllava soltanto container running/health assente: difetto identificato.

Preparata correzione in `ouf-runtime-20261107.py`, modo semantic: verifica esatta del comando/processo/UID/privilegi e generazione, singolo segnale registrato, attesa Java nello stesso PID e readiness. In e2e Semantic passa dopo Gateway/APISIX/Caddy. Test locali, fixture shell nativa e regressioni Onboarding/UDP PASS. Nessun avvio VPS ancora eseguito; [comando](OUF_SEMANTIC_APPLICATION_START_20261107.md). Dopo il risultato occorre verificare semantic.search, non attribuire readiness a successo E2E.

## 7 novembre 2026 — Avvio Semantic fermato nel confronto; ambito corretto

Ricevuta `HELD/RETAINED_CONFIGURATION_CHANGED`, nessun ruolo avviato o raggiunto da `start_role`. Dal sorgente, nessun SIGUSR1 inviato. Ruolo/campi diversi non erano riportati; non sono stati dedotti dalla causa precedente. [Ricevuta](../evidence/semantic-start-retained-configuration-held-operator-20261107.json).

Il modo semantic riusava il controllo globale dello stack: separato il controllo dell'azione singola (configurazione Semantic esatta, dipendenze con immagini attese e running) dalla verifica completa e2e, che resta invariata. Aggiunte differenze per ruolo/campi senza segreti. Nessuna impronta aggiornata o normalizzazione arbitraria. Test di ambito, segnale e due marker storage PASS. [Comando aggiornato](OUF_SEMANTIC_APPLICATION_START_20261107.md), esecuzione VPS pendente.


## 7 novembre 2026 — Semantic avviato, ricerca ora negata dalla ricevuta/policy

Ricevuta operatore `OUF_SEMANTIC_APPLICATION_READY`: GATE_WAITING → APPLICATION_RUNNING, singolo segnale confermato, Java init nello stesso container/immagine, readiness 200/UP. Il confronto dello stesso Semantic passa; sulle sostituzioni Onboarding/UDP l'unico campo Config diverso è MacAddress. Il confronto completo e2e resta aperto, senza modifica delle impronte.

La successiva ricerca MCP `teatro`, limit 20, account ouf-admin, termina 403 `SEM_READ_RECEIPT_OR_POLICY_DENIED`; non ripetuta. Il codice installato accorpa verifica della ricevuta e decisione della policy, quindi causa non ancora distinta. Il grant admin è già presente nel catalogo letto. Preparato un controllo delle dichiarazioni selezionate e del token montato, con un solo GET HTTPS al canale policy. Nessun nuovo token, permesso o riavvio. Test locali PASS; esecuzione VPS pendente. Trasporto host e stato della policy in memoria sono distinti.

[Avvio](../evidence/semantic-application-ready-operator-20261107.json) · [403 e sorgenti](../evidence/semantic-ready-search-denial-20261107.json) · [Comando corrente](OUF_SEMANTIC_POLICY_READ_20261107.md).


## 7 novembre 2026 — recuperata la regola permanente MAC indicata dall'owner

Consultati integralmente `docs/OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md`, `docs/handoffs/OUF_ACQUISITION_MAC_LESSON_AND_RETAINED_STATE_20261025.md` e `tools/acquisition_read_native/retained_mac.py`. L'appunto esisteva: l'omissione è dell'assistente. Nei due AGENTS correnti non era richiamato; ripristinato il riferimento nella parte iniziale, senza nuovo checkpoint operativo da eseguire. La regola distingue Config legacy ed endpoint e vieta l'esclusione globale del campo.

L'attuale ricevuta indica il solo nome MacAddress sui sostituti Onboarding/UDP, mentre la primitiva storica riguarda il vecchio CID fermo e senza endpoint dopo STOP/DETACH. Dai sorgenti degli switch, gli snapshot dei sostituti sono salvati dopo avvio/readiness. Non sono ancora noti presenza/tipo prima-dopo e corrispondenza corrente degli endpoint: nessuna equivalenza dichiarata, guard non allentato, impronte non cambiate. Il comando già consegnato per il 403 Semantic rimane valido. Nessun effetto VPS di questo aggiornamento documentale.


## 7 novembre 2026 — token policy Semantic scaduto, rinnovo esistente preparato

Ricevuta operatore delle 18:52:14 UTC: token montato scaduto il 6 novembre alle 23:08:50 UTC, stessa sorgente host, GET configurato policy 401. Java rimane attivo; chiave di delega di forma valida, ricevuta non verificata e policy in memoria non letta. Il dato identifica un guasto da correggere, non prova che sia l'unica causa del 403 di ricerca.

Preparato rinnovo del solo produttore esistente `ouf-policy-token@semantic.service`, condizionato a sorgente SHA storica verificata, unità non mascherata, output esattamente coincidente col token montato e issuer/client/scope coerenti. Singolo tentativo manuale registrato prima del dispatch; token fresco e GET200 richiesti prima di abilitare il timer esistente. Nessun grant, nuovo servizio, riavvio Semantic, SQL diretto o S3. Test offline PASS; systemd/issuer/VPS non eseguiti. Comando pinned `591041c8c546c17cee56b129b1a5c908215cbfc0` nel [runbook](OUF_SEMANTIC_TOKEN_RENEWAL_20261107.md). Dopo esito positivo, ricerca MCP da riprovare. Riferimenti e regola MAC conservati, nessun guard di rete modificato.

## 7 novembre 2026 — Rinnovo fermato senza effetti; corretto il produttore selezionato

Ricevuta operatore 19:06:36 UTC: HELD `EXISTING_UNMASKED_SERVICE_REQUIRED`, coppia legacy Semantic masked/inactive, zero avvii/abilitazioni/GET policy. Correzione della voce precedente: quel produttore era sbagliato. Il metadata reader del 6 novembre documentava già il servizio continuo `ouf-registry-token-7cb59501000058b5dc5030ad.service` active/enabled, mentre il legacy era masked. La cattura ha fermato/disabilitato il servizio operativo; l'avviatore generale non lo ripristina. Nessuno smascheramento da effettuare.

Preparato `resume-current-semantic-operational-owner-20261107.py`, commit `1d0a93a9dbb3dd1a3f26a9fa92c71af841427084`: controlla review/configurazione/unità/output corrente, conserva registri e stati incerti, avvia il produttore esistente, verifica pubblicazione montata e GET policy, abilita il servizio al boot solo dopo successo. 13 scenari offline PASS; VPS pendente. [Istruzioni aggiornate](OUF_SEMANTIC_TOKEN_RENEWAL_20261107.md). F1 resta PASS, F2–F6 aperti; nessun nuovo test MCP/S3/SQL eseguito in questo turno.

## 7 novembre 2026 — Correzione metadati systemd e override di cattura

Ricevuta delle 19:18:38 UTC: HELD/SERVICE_METADATA_INCOMPLETE, servizio operativo corretto loaded/simple/root, inactive/disabled, Restart=no. Zero avvii, abilitazioni e GET policy. La v1 non esponeva i nomi mancanti. Il codice di cattura già usava array D-Bus tipizzati per gli hook vuoti e installava `zzzz-ouf-storage-offline-20261106.conf` con Restart=no: la ripartenza precedente non gestiva queste condizioni.

Commit `099f30a0d38af8170db5a5ddb67a055660bdaf1a`: v2 legge gli hook tipizzati e conserva l'esatto override prima di rimuoverlo dal solo servizio operativo fermo; daemon-reload, verifica impostazioni originali e conservazione altri drop-in, poi avvio e verifica token/policy. Registro incerto e file alterati bloccano prima della modifica; legacy resta masked. 19 scenari locali PASS con systemd/HTTP simulati e override su file temporanei reali. VPS pendente; nessun nuovo credito F2–F6 o test MCP. [Comando](OUF_SEMANTIC_TOKEN_RENEWAL_20261107.md).

## 7 novembre 2026, 20:43 CET — v2 fermata sulla lettura D-Bus

Ricevuta operatore: TYPED_SERVICE_METADATA_READ_FAILED, zero modifiche/avvii/GET policy. Ora verificati path/byte dell'override e i tre nomi omessi (ExecStartPre, ExecStartPost, ExecCondition). La fase D-Bus e il messaggio d'errore non sono conservati dalla v2; causa aperta. Nessun successo operativo deducibile dai 19 scenari simulati.

Preparata [lettura mirata](OUF_SEMANTIC_SYSTEMD_BUS_DIAGNOSTIC_20261107.md), commit `9745f249627469567f4a49d2cc7c3120b9bb4c90`: GetUnit e singole proprietà, exit code/stderr del comando, solo tipo/conteggio dei risultati riusciti. Nessun token, LoadUnit o mutazione. Verifica sintattica locale; VPS pendente. Ripristino v2 sospeso fino alla diagnosi; F1 PASS e F2–F6 invariati.

## 7 novembre 2026, 20:56 CET — GetUnit su unità non caricata; controllo dai file verificati

La diagnosi riporta GET_UNIT exit1, unità non caricata. Nessun effetto e nessuna lettura degli hook. La dipendenza v2 da un'unità già presente in memoria era inappropriata per il produttore inattivo; il preciso momento di scaricamento non è osservato.

Commit `c30f8c287bf4bb78cc07d73e18407eb019eec66e`: v3 controlla il main fragment vincolato all'hash e tutti i drop-in riportati da systemd, con NeedDaemonReload=no. Richiede assenza esplicita di hook nei file, ammette solo direttive previste rete/cattura nei drop-in, rifiuta sintassi non gestita. Nessun busctl, nessuna inferenza di vuoto da proprietà omessa. Conservati controlli su registro, override esatto, token/policy e abilitazione. 25 scenari locali PASS con systemd/HTTP simulati e file temporanei reali. VPS pendente. [Comando v3](OUF_SEMANTIC_TOKEN_RENEWAL_20261107.md). F1 PASS, F2–F6 aperti.

## 7 novembre 2026 — Ripristino produttore Semantic e letture MCP riuscite

Ricevuta operatore delle 21:07:05 CET: `SEMANTIC_OPERATIONAL_OWNER_ACTIVE_TOKEN_FRESH_POLICY_GET_OK`. Esatto override di cattura conservato/rimosso, altri drop-in invariati; un avvio del produttore continuo, ora active/running/enabled. Pubblicazioni 6468→6469; nuovo token montato, GET policy :61 HTTP200, Semantic invariato e legacy masked. Nessun cambiamento dei grant. Il secondo ciclo automatico non è ancora provato.

Le successive chiamate MCP come ouf-admin riescono: `teatro` e `Theatre` danno liste vuote; `Teatri` trova l'ontologia ACTIVE 1.0.0. La lettura della revisione `a1db3912-2b72-42eb-af88-a775fcd0e2ab` / publication set `9fe7d1ee-9e13-40bc-ad50-53e36ea0076b` restituisce 105 statement completi. Il precedente 403 non è osservato. Preview del profilo corrente riletta: 13 righe/20 colonne. Un primo input preview con solo assetId è stato respinto dalla validazione prima del dispatch; la lettura corretta usa assetId e profileId, come nel contratto.

Preparata la proposta di riuso del mapping Teatri per il nuovo asset: tutte le colonne RESTRICTED/IDENTITY, celle lessicali e chiave nome_teatro. Classe/20 proprietà presenti, 18 proprietà locali con range string; i due termini schema.org sono rdf:Property senza range/domain nello snapshot. Manca la scelta dell'owner sul nuovo asset. Nessun draft, approvazione, acquisizione o nuova pubblicazione semantica inviato; sorgente storica invariata. F2–F6 restano aperti.

[Ricevuta operatore](../evidence/semantic-operational-owner-active-operator-20261107.json) · [Risposte MCP](../evidence/semantic-recovery-functional-read-20261107.json) · [Mapping proposto](OUF_TEATRI_SEAWEEDFS_MAPPING_REVIEW_20261107.md).

## 7 novembre 2026 — OPEN acquisito; proprietà condivise per i nomi delle colonne

Giovanni accetta OPEN per le 20 colonne e affida l'analisi semantica all'agente. Chiarisce che interessa associare il nome/significato della colonna a una proprietà di vocabolario/ontologia condivisa per confronti tra oggetti diversi, non enumerare i valori. La richiesta iniziale di vocabolari di valori viene quindi superata.

MCP: ricerca Teatri riuscita; lettura esatta della stessa revisione/pubblicazione, 105 statement completi e risposta coincidente con la precedente conservata. Due termini schema.org presenti; 18 proprietà locali con dominio PerformingArtsTheater e range string. Predisposta analisi di tutte le 20 colonne; nessun IRI esterno inventato. Le ricerche nome(PROPERTY), indirizzo e coordinate restituiscono liste vuote, che non provano assenza dei termini contenuti negli snapshot. La ricerca Cinema viene rifiutata: orchestration budget exhausted, retryable:false; nessun retry/reset/cambio account.

Discovery request/status/candidates non esposte dalla connessione. Letti i candidati MCP PR81, Gateway PR84 e Registry PR41, aperti/non merged: sono riferimenti di sviluppo, non prova di installazione corrente. Nessuna web research/import manuale sostitutiva, pubblicazione o bozza applicativa. Il payload di lavoro è aggiornato OPEN e marcato incompleto per allineamento a proprietà condivise. Restano prova UDP applicativa e E2E.

[Tabella per colonna](OUF_TEATRI_COLUMN_SEMANTIC_REFERENCES_20261107.md) · [Evidenze](../evidence/teatri-column-semantic-reference-review-20261107.json).

## 7 novembre 2026 — Budget: diagnosi del limite e requisito proporzionale

Il sorgente MCP conservato d2454f3c applica una finestra di un minuto, capacità predefinita tre chiamate e ulteriori limiti byte/oggetti. L'errore live generico non consente di attribuire quella specifica saturazione a una dimensione. Preparata MCP PR82, head cdfb850b: profilo semantico separato da 60 chiamate/minuto e risposta temporanea con dimensione/scadenza/retry-after. Qualifica nativa 42413075158 e CI completa 42413075174 PASS, incluse prove PostgreSQL, build immagine, staticcheck e govulncheck. Formattazione iniziale corretta; nove sorgenti riletti coincidenti. Artefatto 13590830257 conservato, non distribuito.

Giovanni precisa che gli oggetti possono avere 50/100/200 colonne e il budget deve seguire la dimensione reale. Requisito acquisito: il valore fisso non è la soluzione finale e la PR resta draft. La preview ha già conteggio e descrittori, ma search/get non hanno riferimento al profilo. Distinguere budget totale dell'analisi, ritmo delle richieste e guard dei tentativi equivalenti. Due interventi: collegamento al profilo/dimensionamento/conservazione del consumo; poi avanzamento per colonna e attesa/ripresa attraverso finestre, con prove 20/50/100/200. Funzione quantitativa e implementazione dinamica non ancora qualificate.

Il lettore runtime MCP è conservato nel commit deploy 51125a9b; compilazione Python riuscita, nessuna esecuzione sul VPS e nessuna richiesta attuale all'operatore. Nessun cambio runtime, grant, SQL reset, storage, upload, profilo o Ingestion. Discovery esterna resta un problema distinto. [Decisione](OUF_SEMANTIC_ANALYSIS_BUDGET_20261107.md) · [Evidenza](../evidence/semantic-analysis-budget-review-20261107.json).


## 7 novembre 2026 — Oggetti SUE fino a 1024 colonne: primo incremento

L'owner ha richiesto 1024 colonne e adeguamento dei limiti correlati, spiegando il caso di una pratica SUE da 300–400 campi. Il lavoro ha trovato e corretto anche i limiti a 32 proprietà/segnali, il body Gateway da 64 KiB e la memoria CSV. La prima prova 1024×10000 ha esaurito 384 MiB; la versione progressiva passa nello stesso heap, così come il caso 1024×2000 valori distinti e l'Ingestion completa 1024×10000. Native SDK/APISIX, draft PostgreSQL e decisione UDP hanno prove mirate. PR Onboarding55/MCP82/Gateway86/Ingestion48/UDP49; [evidenze](../evidence/wide-object-1024-20261107.json).

La CI immagine Onboarding inizialmente rifiutata per CVE-2026-109518 in APT è stata corretta tramite pacchetti ufficiali e base fissata, senza esenzione; scan e boot passano. Nessuna modifica VPS, policy o dati reali. Budget dinamico e avanzamento semantico durevole non ancora implementati; F2–F6 restano aperti. [Sequenza e rischi](OUF_WIDE_OBJECTS_1024_20261107.md).


## 7 novembre 2026 — analisi proporzionata al lavoro e composizione OntoPiA

Su richiesta dell'owner, proseguito il supporto a 1024 colonne con un piano di attività effettive e progressi persistenti. [MCP PR83](https://github.com/GioNob/ouf-mcp-server/pull/83), sorgente `907ace32100d44a0fcf1fcbda5d713ee7bd8fd94`, compone la discovery precedente e aggiunge `source.analysis.plan/read/step`. Profilo autorevole, ricerche condivise deduplicate, consumo/risposte per attività, copertura colonne, attesa delle finestre, controlli correnti di autorizzazione e fencing. Una chiamata terminata non dichiara corretta l'associazione semantica. Nessuno scheduler o nuovo potere HUMAN.

Qualifica [mirata Go/SDK/PostgreSQL](https://github.com/GioNob/ouf-mcp-server/actions/runs/42420569961) e [CI completa](https://github.com/GioNob/ouf-mcp-server/actions/runs/42420569963) riuscite; tutti i 23 workflow del commit verdi. Casi 20–1024 colonne, otto blocchi con una sola lettura di profilo, riconnessione, revoca, concorrenza, 61ª lettura in attesa, READ503, limiti retry/storage e discovery simulata. La CI completa ha rilevato e fatto correggere la convivenza fra la primitiva privilegiata 12→13 e la nuova migrazione ordinaria14; SQL storici invariati, privilegi temporanei non conservati.

I sei nuovi strumenti analisi/discovery restano INACTIVE. Una lettura live del catalogo CAPABILITIES ha restituito400: causa non attribuita e grant discovery correnti non verificati. Nessuna query al provider OntoPiA, nuova associazione alle colonne, upload/profilazione, bozza sorgente, Ingestion o modifica VPS/permessi. [Evidenza](../evidence/profile-analysis-discovery-20261107.json) e [prossimi passi](OUF_SEMANTIC_ANALYSIS_BUDGET_20261107.md). F1 conservato, F2–F6 aperti.

## 7 novembre 2026 — sequenza di rilascio analisi/discovery e lettura target

Verificati i source-lock correnti prima del rollout: Registry `c2dae77b` discende di tre commit dall'applicazione discovery `4f8fb581` e preserva la correzione di custodia/rotazione credenziali; non installare il vecchio artefatto PR41. Gateway `81fdf7a5` e PR86 `560fbf6e` divergono (71/33): conservare l'owner operativo e riconciliare soltanto il delta necessario.

Preparato `scripts/read-analysis-discovery-runtime-20261107.py`, sorgente `7bdf0e107b534e9db90aabe5e0388c627b7150b8`, SHA256 `ef8dc8c4887122f2b2d76c05eaff7a8850c31004fcd661de2b3e49f51d6cc1b4`. Dieci prove locali e CI [42422417213](https://github.com/GioNob/ouf-deploy/actions/runs/42422417213) riuscite, log job 128553489638 letti. Fixture Docker inspect simulata, nessuna prova VPS/lifecycle native. [Unico comando corrente e interpretazione](OUF_ANALYSIS_DISCOVERY_ROLLOUT_20261107.md). Nessun effetto runtime, nuova discovery o mapping; F1 acquisito, F2–F6 aperti. Prossimo input: JSON dell'inventario target.

## 8 novembre 2026 — inventario acquisito, dipendenze discovery

Ricevuta delle 09:11:33 CET: sette immagini attese, nessun cambio durante la lettura, vecchi writer spenti. Onboarding/UDP conservano Config, HostConfig, mount e NetworkSettings dei sostituti; nessun delta MAC corrente. Altri cinque servizi: legacy ABSENT→STRING coerente con un endpoint; nessuna normalizzazione o modifica del guard. Registry trattiene il sorgente più recente ma ENV provider/worker=false; MCP ancora vecchio. [Ricevuta](../evidence/analysis-discovery-runtime-operator-20261108.json).

Preparato il lettore mirato `870b5e0cab438de2ed33936c97da28a6930da263`: un GET Admin route, metadata del mount credenziale provider senza contenuto, due sessioni SQL READ ONLY per migrazioni MCP/Semantic e conteggi discovery. Nessuna migrazione, grant, richiesta token/provider o stop/start. Dieci prove CI riuscite, zero skip, inclusa PostgreSQL17 isolata con ruoli fixture non amministrativi: [42463068093](https://github.com/GioNob/ouf-deploy/actions/runs/42463068093), log job128676349535 letti. Nove prove locali; quella PostgreSQL eseguita in CI. Route e mount-view fixture, nessuna prova VPS/provider. [Unico comando corrente](OUF_DISCOVERY_CONTRACT_READ_20261108.md). F1 conservato, F2–F6 aperti; atteso JSON del lettore mirato.

## 8 novembre 2026 — dipendenze acquisite, delta Gateway concreto

Ricevuta operatore delle 09:31:53 CET, READ_PARTIAL, runtime invariato: migrazioni MCP1–13 coincidono, resta soltanto14; tabelle analisi assenti. APISIX84 route, create256 campi/review32 segnali, tre route discovery assenti. Credenziale workload provider senza mount dichiarato, ENV provider/worker=false. Semantic DB non letto: causa e backlog ignoti. Zero modifiche e richieste token/provider/business/S3. [Sintesi normalizzata della ricevuta](../evidence/discovery-contract-operator-summary-20261108.json), non copia byte per byte del messaggio originale.

Il provider punta a un distinto gateway southbound; l'assenza dei path nell'APISIX letto non autorizza a considerarli assenti là. Non ripetere i lettori, non applicare di nuovo MCP12→13 e non accendere il worker senza riconciliare dipendenze/lavori pendenti.

Preparatore offline `5a8449b1a145a9607c5b9af537bd53d790c18aaf`: da route e stderr già conservati compone cinque aggiornamenti e tre aggiunte, conserva79 route e i binding IAM esistenti; nessuna sostituzione dell'owner Gateway, nessuna route provider creata. Script senza HTTP/Docker/SQL, applicazione non implementata, risultato target atteso. [Unico comando corrente](OUF_GATEWAY_ANALYSIS_DELTA_20261108.md).

[CI42464333835](https://github.com/GioNob/ouf-deploy/actions/runs/42464333835), job128680226233:9 PASS/0 skip, log letti, validatore JSON Schema reale1024/1025 e fixture di composizione/conservazione, non prova live APISIX. Gli altri due workflow PR dello stesso commit sono success. STATE, MiniPET2.10 e registro allineati. F1 conservato; F2–F6, installazione/attivazione budget dinamico, discovery e mapping restano aperti.

## 8 novembre 2026 — correzione della baseline del preparatore Gateway

[Ricevuta delle 09:53:25 CET](../evidence/gateway-analysis-preparation-held-operator-20261108.json): PREPARATION_INCOMPLETE/INSTALLED_MANAGED_SCHEMA_NOT_QUALIFIED_BASELINE; zero effetti runtime, query e richieste Admin/provider. Lo stderr già conservato indica MISSING_COLUMN; nome e migrazione non dimostrati.

Errore nel preparatore, non nuovo guasto SeaweedFS. Il suo schema preview includeva ASSETS non ancora installato. Review installata coincide con lo schema lessicale storico dopo la proiezione del solo identificatore annidato, già qualificata/documentata il 16 ottobre. Ricostruite tutte e quattro le impronte esatte da sorgenti, senza normalizzare lo schema target o allentare il confronto. Il candidato review conserva la stessa proiezione in assenza di riferimenti, mantenendo tutti i vincoli. Il controllo stretto è preservato.

Sorgente corretto `8a12592fdbf7b321a8b3c564081a1ab90b5b8c80`. [CI 42465156653](https://github.com/GioNob/ouf-deploy/actions/runs/42465156653), job128682843439: 13 PASS, zero skip, log letti; dodici locali, validatore JSON Schema in CI. La nuova regressione usa le impronte della ricevuta, indipendenti dal generatore. I nove test precedenti non coprivano questa divergenza e non provavano compatibilità target.

[Comando corrente aggiornato](OUF_GATEWAY_ANALYSIS_DELTA_20261108.md): stessi file privati, preparazione soltanto; può esporre dallo stderr esclusivamente i nomi della query pubblica già nota. Non riesegue SQL, non installa route, non riavvia servizi. Risultato della correzione atteso; F1 conservato, F2–F6 aperti.


## 8 novembre 2026 — proposta Gateway acquisita, applicazione qualificata

[Ricevuta operatore delle 17:32:01 CET](../evidence/gateway-analysis-prepared-operator-20261108.json): GATEWAY_DELTA_PREPARED_NOT_APPLIED, proposta `2876c0c3a892f0dce8accb08f5cbac523cfc541c43a264dfcb5944cd003c8f19`. Cinque aggiornamenti/tre aggiunte,79 route conservate; nessun effetto runtime. Stderr identifica recovery_state, introdotta nel sorgente Semantic V12; non dedotta la storia Flyway corrente.

Implementato l'applicatore `57647000a4d66ce4bc659ed54631e44ea8959978`: proposta/impronte esatte, confronto fresco dell'intera mappa, massimo8 PUT con intento durevole/ACK/rilettura, nessun retry/rollback automatico. Directory unica impedisce una ripetizione cieca. Nessun lifecycle container, owner sostituito, token/provider/S3/business. Una sessione SQL READ ONLY legge migrazioni, colonna effettiva e conteggi per stato senza identificativi o payload.

[CI42501682255](https://github.com/GioNob/ouf-deploy/actions/runs/42501682255), job128795585765:10 PASS/0 skip, log letti; APISIX reale con etcd e PostgreSQL17. Le prime prove native hanno trovato una fixture YAML errata e poi variazioni dell'ordine Mounts. Verificata uguaglianza dei record completi:28 variazioni d'ordine osservate nella prova riuscita. Il confronto ordina soltanto per Destination univoca, mantiene ogni campo mount e Config/MAC esatti, verifica prima gli hash originali della cattura. Gli errori e i limiti sono registrati nella [qualifica](../evidence/gateway-analysis-apply-qualification-20261108.json). Tutti e quattro i workflow PR del sorgente sono success.

[Unico comando corrente](OUF_GATEWAY_ANALYSIS_APPLY_20261108.md) pronto per l'operatore; applicazione sul VPS ancora attesa. Aggiornati STATE, MiniPET2.12 e registro. F1 conservato; F2–F6 e rollout completo1024/budget/discovery restano aperti.


## 8 novembre 2026 — Gateway applicato, Semantic V10 verificato e migrazione pronta

[Ricevuta operatore delle 17:56:09 CET](../evidence/gateway-analysis-applied-operator-20261108.json): otto PUT con ACK/rilettura, cinque aggiornamenti/tre aggiunte,87 route totali e79 conservate. Owner e container invariati; nessuna richiesta provider/token/S3/business. Semantic DB OID21558: V1–V10 riuscite, recovery_state assente, zero richieste discovery. Dieci checksum confrontati con il sorgente trattenuto: coincidono. Restano V11/V12; il comando Gateway è concluso e non va ripetuto.

Preparato il [comando Semantic](OUF_SEMANTIC_V11_V12_UPGRADE_20261108.md): immagine e librerie correnti, verifica dei file di migrazione nel JAR, configurazione ricostruita con configtree e binding/OID esatti, provider/worker disabilitati, due migrazioni Flyway raggruppate con limiti di lock/statement. Nessun repair, clean, inserimento manuale nella storia o riavvio; nessun dato di discovery prodotto. Un helper pubblico temporaneo in /tmp, rimosso al termine, con journal privato conservato. Esito incerto senza replay automatico.

Sorgente `33c54cf4b57a7577b9b9a8221e82d6c476976ffa`, consegna `03d2e7acf11ee3bc1f4b4a7ef164364896273831`. [CI42503772280](https://github.com/GioNob/ouf-deploy/actions/runs/42503772280), job128801887169:6 PASS/0 skip, log letti. UID10001 e ruolo DB non amministratore verificati; JRE/PropertiesLauncher/configtree/Flyway reali, storia e ricevuta sintetica preservate. Controlli negativi su checksum, descrizione Flyway, backlog, OID, package/configurazione e ripetizione. Prima prova fermata alla validazione pending; corretta soltanto la fase preliminare dopo verifica esatta delle due versioni. Fixture non amministrativa corretta usando un ruolo distinto dal bootstrap superuser. [Esiti e limiti](../evidence/semantic-v11-v12-upgrade-qualification-20261108.json).

STATE, MiniPET2.13 e registro allineati. Migrazione VPS ancora da eseguire; MCP14, rollout1024/budget, provider/grant/attivazione e mapping restano aperti. F1 conservato, F2–F6 non dichiarati conclusi.


## 8 novembre 2026 — package Semantic diverso, migrazione non partita

[Ricevuta delle 18:16:23 CET](../evidence/semantic-v11-v12-held-operator-20261108.json): HELD/INSTALLED_MIGRATIONS_DIFFER_FROM_SOURCE. Zero sessioni DB, esecuzioni Java, migrazioni, helper nel container o stop. Tentativo conservato in /var/lib/ouf-storage-migration/semantic-v11-v12-20261108; nessun replay.

Errore della ricostruzione dell'assistente: il source-lock del candidato, che dichiara allRuntimeArtifactMembershipProven=false, non prova il sorgente del JAR corrente. La corrispondenza imageId con la cattura trattenuta non colma questa lacuna. Ritirata l'affermazione “Registry già versione più recente”. I sei test nativi del migratore restano prove sul JAR ricostruito, non del package VPS. Non è ancora noto se la differenza riguardi file mancanti, aggiuntivi o byte cambiati.

Preparato il [lettore mirato](OUF_SEMANTIC_INSTALLED_PACKAGE_READ_20261108.md), sorgente `f636440dac4df2469e97d919c44fd64693b1fcea`: due GET Docker, JAR del processo corrente, hash e metadati selezionati, nessun exec/Java/SQL o effetto applicativo. Confronto preciso delle migrazioni e presenza/hash delle classi discovery; label/presenza non dichiarate prove di comportamento o provenienza. Tentativo precedente invariato, nuovo resoconto separato.

[CI42504819787](https://github.com/GioNob/ouf-deploy/actions/runs/42504819787), job128805066674:6 test riusciti/zero skip, log letti; sei locali. Fixture archivi e redazione, non JAR target. [Qualifica](../evidence/semantic-installed-package-read-qualification-20261108.json). STATE, MiniPET2.14, registro e runbook corretti. Risultato target della lettura atteso; prima riconciliare applicazione/schema, poi scegliere l'intervento. Gateway e F1 conservati.


## 8 novembre2026 — package corrente identificato; sostituzione coerente qualificata

Ricevuta operatore18:29 CET: JAR e runtime invariati, sole V1–V10 identiche al prefisso candidato, V11/V12 e tre classi discovery assenti; label eccef11a. Il vecchio tentativo rimane solo pre-dispatch. Salvato un estratto esplicito della ricevuta, non presentato come copia integrale.

Scaricato l'artefatto originale13066396654: ZIP203.419.418byte/hash coincidente, otto payload,221 blob Git del sorgente c2dae77b, dodici SQL/YAML e JAR nel layer verificati. Il sorgente dichiarato dal vecchio container ha YAML coincidente, senza dedurre l'identità dell'intero pacchetto. Serve applicazione+schema, non SQL aggiunto al vecchio JAR.

Controller c52804a, CI42506812587: job128811107718 containerd e128811107823 classic PASS; ciascuno2 cicli nativi e6 negativi MAC, zero skip, log letti. Artefatto originale, UID10001/configtree, DB owner nonadmin, V10→V12, history e ricevuta preservate, avvio Java e readiness. Conservati fallimenti CI su identificativo OCI e default Engine OOM/alias; correzioni puntuali, nessuna omissione globale di MAC. Fixture precedente in attesa, IAM/provider sintetici, nessun risultato VPS/E2E dedotto.

Consegna b2ef4a4d343716b40ae35a409c6a910a63f88721 con downloader pinned e alternativa ZIP locale. Disponibilità gh/accesso/ZIP sul VPS non osservata. Stato e MiniPET2.15 ripuliti: prossimo passo sostituzione Registry qualificata, poi MCP14/1024, provider/delega/grant e mapping Teatri→Ingestion→UDP. Nessun nuovo consenso generico, nessun merge, replay Gateway/vecchio migratore o modifica target effettuata dall'agente.


## 8 novembre2026 — consegna senza gh, archivio pubblico verificato

Ricevuta operatore: DELIVERY_INCOMPLETE/GITHUB_CLI_OR_LOCAL_CANDIDATE_ZIP_REQUIRED, serviceChanges:false. Il ramo della shell esce prima del controller; non è un fallimento della sostituzione applicativa o della migrazione.

Scaricato l'intero artifact13066396654 via nightly.link (redirect pubblico allo storage GitHub):203.419.418byte, SHA256 1a7045ffb39486f2579fb342d7fd881f5a123f74a0810d353bce3c755bfc76ba coincidente. Nessuna credenziale. Una connessione precedente scaduta, successivo GET range0–203419417 riuscito. URL firmato non pubblicato. Verifica dall'ambiente assistente, non dal VPS.

Consegna 5e61cc23259a9bae3b18e76ea147c0c9bcaf6ff7: script shell verificato con bash -n, ZIP e installer interno pinned con hash; passa OUF_SEMANTIC_CANDIDATE_ZIP al medesimo installer b2ef4a4. Nessun cambiamento al controller c52804a o alla sua qualifica nativa. Non installa gh e non configura account. MiniPET2.16 e registro aggiornati. Applicazione/schema sul VPS ancora in attesa; niente replay dei comandi storici.


## 8 novembre 2026, 19:09 CET — V11/V12 riuscite; avvio Semantic terminato

[Ricevuta operatore](../evidence/semantic-application-upgrade-held-operator-20261108.json): archivio importato, replacement 11d9362c7db484a2204266062fd54b5c08fbf1da7382076fb2a164bc1a9dd070, dodici migrazioni del JAR coincidenti col sorgente. Vecchio processo fermato e scollegato con transizione MAC riconosciuta. Flyway: due migrazioni eseguite/validate, storia precedente preservata, recovery_state presente. Dopo il segnale di avvio Java il container è uscito: HELD/APPLICATION_EXITED. Nessun rollback automatico, S3, Gateway o attivazione provider. Non presentare questo risultato come readiness o E2E.

Causa dell'uscita ancora ignota: la ricevuta non include il log. Preparato lettore standalone 7271dcce93e2ab35c575d2b32f038425a5a05ba3, senza dipendenze GitHub CLI: tre inspect e un logs sul CID esatto, nessun exec/start o query DB. Log completi privati root; report per simboli ammessi ricavati da sorgente/JAR candidati e segnali statici. Tre prove locali di redazione/estrazione PASS e compilazione Python riuscita; nessuna nuova prova CI/runtime affermata. Esecuzione diagnostica target attesa. Stato, MiniPET 2.17 e registro aggiornati; vecchi comandi di installazione dichiarati storici da non ripetere.


## 8 novembre 2026, 19:25 CET — causa d'avvio identificata: chiave discovery non trovata

[Ricevuta operatore](../evidence/semantic-application-exit-operator-20261108.json): lettura completata, frame di stato invariato; 85 righe stdout, nessuna troncatura. Bean semanticDiscoveryDelegation, codice SEM_DISCOVERY_DELEGATION_KEY_UNAVAILABLE, causa NoSuchFileException. Replacement fermo con ExitCode 1, senza OOM; vecchio container ancora fermo. Nessun avvio, query DB o migrazione in questa lettura. V11/V12 già migrate restano acquisite.

Il costruttore candidato legge la chiave se il parametro è non vuoto. La fixture nativa precedente non configurava quel parametro: questo limite spiega perché il PASS d'avvio non aveva coperto il difetto di binding reale. Non dedurre dal solo NoSuchFileException se manchi il mount, la sorgente o sia errato il percorso.

Preparato lettore d5ac065cd92f6f2b21b313009fc5c703b8a98547: dichiarazioni selezionate/errore conservato/metadata del mount host e GET corrente route APISIX; riferimenti del firmatario senza valori di chiavi. Nessuna correzione o ripartenza ancora eseguita. Tre prove locali mirate PASS e compilazione Python riuscita, senza nuova prova runtime dichiarata. STATE, MiniPET 2.18, registro e runbook aggiornati. Prossimo passo correzione del binding nominativo, prova con chiave configurata, avvio del sostituto a schema V12.


## 8 novembre 2026 — binding identificato; correzione chiave qualificata

Ricevuta operatore delle 19:40 CET: path discovery senza mount, file read-owner già montato read-only UID/GID 10001 modo 0400. Tutte e quattro le route selezionate usano OUF_SEMANTIC_READ_OWNER_KEY, distinta dal riferimento MCP; issuer/audience/workload dichiarati coincidenti. Byte ancora non confrontati. Nessun effetto della lettura.

Correzione bece4c5b3dbaf20dcec05b19b4352284a23cc92e: confronto fresco file/firmatario, un solo ENV modificato nel sostituto, stessa immagine/mount/endpoint, vecchio V10 e V12 fallito conservati spenti. Nessuna chiave scritta, import immagine, routePUT o migratore. Letture DB prima/dopo richiedono V12 e storia invariata; nuovo journal distinto. Log pubblicabili raccolti automaticamente se il nuovo avvio fallisce.

CI42511861759, job128826450209 classic e128826450480 containerd PASS: ciascuno 5 test mirati, 6 negativi MAC e 2 native, zero skip, log letti. Artefatto originale, parametro chiave non vuoto: errore mancante riprodotto, correzione/readiness riuscite, storia V12 e ricevuta sintetica preservate. Due profili legacy inizialmente presenti, processo terminato prima del detach, MAC endpoint preservata. La lacuna precedente è coperta per questo binding; IAM/policy/provider target non qualificati dalla fixture.

Consegna 7b67732a23fa8cdb7fcdcdd784bfb5f4026d93e4, SHA shell c3c741a73f3f98db400665875eaae786fa070d937065b78c763f20c1c34beae7. Sintassi shell e pin delle dipendenze verificati. STATE, MiniPET2.19 e registro aggiornati. Esecuzione VPS della correzione ancora attesa; nessuna readiness/E2E target affermata.


## 8 novembre 2026, 19:59 CET — Semantic V12 pronto; pacchetto MCP verificato

Ricevuta operatore `SEMANTIC_DISCOVERY_KEY_REPAIRED_V12_READY`: chiave esistente uguale al firmatario Gateway, cambio del solo parametro discovery, sostituto ef35ea78 con stessa immagine/mount/indirizzi/alias. StoriaV12 invariata, nessuna migrazione esplicita o scrittura chiave/route; V10 e V12 fallito trattenuti spenti. Provider e worker rimangono disabilitati. [Ricevuta](../evidence/semantic-discovery-key-repaired-operator-20261108.json). Correzione conclusa, non ripetere.

MCP PR83 ancora non installato: verificato l'archivio originale13593930449/run42420569963, cinque payload, dieci blob OCI e manifest nel binario. Il merge CI e la testa candidata hanno lo stesso albero Git. [Pacchetto](../evidence/mcp-analysis-candidate-package-20261108.json). Preparato lettore mirato fd55b273 per binding avvio/metadata reprocessing/permessi ordinari14: CI42513291665, sei nuovi test PASS inclusa query PostgreSQL; nove helper PASS e un helper native storico saltato in questo job. Nessun effetto VPS dell'assistente; [comando corrente](OUF_MCP_ANALYSIS_PREFLIGHT_20261108.md). F1 resta PASS; F2–F6, discovery reale e mapping restano aperti.


## 8 novembre 2026, 20:09 CET — Preflight MCP positivo; sostituzione qualificata

[Ricevuta operatore](../evidence/mcp-analysis-preflight-operator-20261108.json): stesso MCP/binary, schema OID21560 con checksum1–13 esatti; CREATE/USAGE schema e SELECT/INSERT storia presenti, ruolo non superuser. Cinque file montati coerenti con host, credenziali non lette. I tre metadata pubblici indicano permesso storico scaduto e hash profilo coincidente; la lettura non verifica firme, non rinnova autorità o budget.

Controller fcd06cd5, SHA256 5f6739852c1a0d4318d6427c229409882a0f66ab1ad7110ed3c599300fa24758: archivio originale PR83, ENV/mount e endpoint conservati, vecchio MCP fermato/trattenuto, migrazione ordinaria14 sotto UID10005, controllo storia completa e readiness204. Nessun reset, nuovo grant, provider o strumento attivato. [Installazione](OUF_MCP_ANALYSIS_UPGRADE_20261108.md).

CI42514478247 PASS su classic/containerd, log letti, zero skip: quattro unit, sei negativi MAC, due native e fixture firmata scaduta per backend. Storia e sessione sintetica conservate, file firmati invariati, token/policy su TLS. Il predecessore CI usa lo stesso candidato su schema13: il vecchio binario VPS è verificato dal digest osservato ma non eseguito in CI. Il primo run42514286601 è fallito sul path del picker della fixture, corretto senza cambiare il controller. Delivery e330ea6805a07f6df4f7eec7eb3ca28b5389faf4; nessun effetto VPS ancora attestato.


## 8 novembre 2026, 20:26 CET — MCP PR83 e migrazione 14 pronti sul VPS

[Ricevuta operatore](../evidence/mcp-analysis-ready-operator-20261108.json): `MCP_ANALYSIS_V14_READY`, nuovo container 41c1e01d, immagine archiviata d76fda00, migrazione ordinaria 14 verificata e readiness HTTP 204. Storia 1–13 inclusi timestamp, ENV, mount, endpoint/alias e file del permesso storico scaduto invariati. Vecchio MCP conservato spento. Nessun migratore privilegiato, scrittura credenziale, grant, route, S3 o richiesta business; strumenti ancora INACTIVE. L'avvio normale può accedere a token/policy/database. Non rigiocare l'installer.

Prossimo componente Onboarding cc6c7869: sorgente discendente del 73498c17 installato, nessun delta alle migrazioni. Archivio originale verificato (24 blob OCI, JAR e risorse V1–V38). Il sostituto SeaweedFS ha due reti; preparata lettura mirata di pacchetto/storia/binding prima di qualificare la sostituzione. F1 resta acquisito; F2–F6, analisi/discovery e mapping restano aperti.

Qualifica lettore Onboarding completata: CI42516065460/job128839231269, cinque test PASS/zero skip, log letti, inclusa query PostgreSQL 17 con ruolo SELECT-only e storia invariata. Source 91568e8d, delivery e0377f5c. [Comando corrente](OUF_ONBOARDING_WIDE_PREFLIGHT_20261108.md); esecuzione VPS attesa, nessuna prova di sostituzione container attribuita al lettore.


## 8 novembre 2026, 20:58 CET — Onboarding V38 coerente; sostituzione 1024 qualificata

[Ricevuta operatore](../evidence/onboarding-wide-preflight-operator-20261108.json): container d4f22ff3, JAR installato, 38 migrazioni e YAML confrontati; storia V38 esatta, OID21552, ruolo non superuser. Endpoint, file credenziale montati e truststore SeaweedFS coincidono con lo switch; due reti, vecchio writer MinIO spento. Nessuna modifica.

Controller d62a1707 invariato alla qualifica e5bec2ee: archivio originale cc6c7869, stop/detach privato poi backend, vecchio trattenuto spento, nuovo avvio con entrambi gli IP/MAC/alias e mount/argomenti conservati. Nessun migratore esplicito. Controllo storia V38 e impronte private delle due righe Teatri prima/dopo; nessun nuovo upload/profilo.

CI42518570091/job128846853225 classic e128846853003 containerd PASS: quattro unit e due native ciascuno, zero skip, log letti. Legacy inizialmente presente in entrambe le fixture, conservato al primo detach e assente al secondo; JAR archiviato avviato, readiness200, CA privata JVM verificata, storia/righe sintetiche invariate. Primo run42518460282 fallito nel setup PostgreSQL su rete interna prima dei native; corretto soltanto l'indirizzo della fixture. Predecessore CI con lo stesso candidato e dati/IAM/S3 sintetici: nessuna prova target aggiuntiva.

Consegna a924345385c863246fc597bbe1321965e4f93173, shell SHA256 bc2e5318f33737be0fd8e0d28559b5ea24293340259938b2705955cd89cb1dd1; download pubblico completo, pin di sette dipendenze e sintassi shell verificati. [Comando corrente](OUF_ONBOARDING_WIDE_UPGRADE_20261108.md). STATE/MiniPET2.23/registro aggiornati. Esecuzione VPS attesa; F1 resta PASS, F2–F6 e analisi/discovery/mapping aperti.


## 8 novembre 2026, 21:16 CET — Onboarding 1024 pronto sul VPS

[Ricevuta operatore](../evidence/onboarding-wide-ready-operator-20261108.json): `ONBOARDING_WIDE_1024_READY`, nuovo container d0b9ff84, immagine archiviata containerd880bbf92, readiness200. StoriaV38 e righe Teatri invariate; entrambe le reti/IP/MAC/alias e mount/truststore/argomentiJava conservati. Profilo MAC a due reti riuscito. Predecessore SeaweedFS trattenuto spento e vecchio writerMinIO sempre spento; nessun migratore esplicito, grant, route, credenziale o richiesta S3/business da script. Non ripetere l'installer. La profilazione funzionale1024 resta aperta.

Ingestion c85d9fd3: un commit sull'installato4165b9e1, soltanto adapterCSV e test; V1–V18 e YAML invariati. CI42416624781 riuscita ma non archivia il binario/immagine; viene preparata una nuova build dell'esatto commit con archivio e qualifiche pertinenti. Lettore read-only mirato in preparazione: pacchetto installato, storia e conteggi attività, senza payload/identificativi/checkpoint. Nessun nuovo effetto VPS. STATE/MiniPET2.24/registro aggiornati.


Qualifica lettore Ingestion completata: CI42519952141/job128851048745, cinque test PASS/zero skip, query esatta PostgreSQL17 con ruoloUSAGE/SELECT, storia e attività sintetiche invariate. Source4a58cd82, delivery4302953411eaa1f359f2c8fd1757eb421cebaf56, shell SHA2563f665f50627d46e731ed55fa269822ba93ebcd33d31954f17be49b35f9166321. [Comando corrente](OUF_INGESTION_WIDE_PREFLIGHT_20261108.md). Target read atteso; build archivio42519952111 ancora in corso, non dichiarata qualificata.


Archivio Ingestion completato in CI42519952111/job128851048633: nove testCSV384MiB PASS, probeSQLite/XLSX PASS e scansione senzaHIGH/CRITICAL. Nuova build dell'esatto c85d9fd3, non immagine storica recuperata. Artifact13633320899/ZIP83e15e24, scaricato e verificato; 18blobOCI, JARd0e2acc4 e migrazioni/YAML corrispondenti al sorgente. Immagineclassic ac7936d6; manifestOCI562e4c6e non ancora importato/provato concontainerd native. Nessun avvio applicativo o cambioVPS. [Pacchetto](../evidence/ingestion-wide-candidate-package-20261108.json).


## 8 novembre 2026 — Ingestion preflight acquisito, installer1024 qualificato

Ricevuta operatore21:43CET: INGESTION_WIDE_PREFLIGHT_READ, CIDd69c3f76/image d173aa8b, frame1a7e2cf5; JAR54424047 ancora precedente. Migrazioni e YAML coincidono col candidato, storia V1–V18 esatta sul DB21554 con ruolo non superuser; tre run SUCCEEDED,34 handoff ACKED, zero lease non scadute alla lettura. Nessun effetto runtime. Estratto esplicitamente parziale in evidence/ingestion-wide-preflight-operator-extract-20261108.json; dettagli completi nella ricevuta dell’operatore e prove private ux56chih.

Controller5d926783, CI42522348023: job128858382810 containerd e128858383044 classic PASS,6 test guard e2 cicli nativi ciascuno, zero skip, log letti. Stesso archivio13633320899/JARd0e2acc4, PostgreSQL17/V18, ruolo ordinario, Flywayfalse, configurazione esterna/execution beans/Gateway-read key sintetici. Entrambi i profili legacy inizialmente presenti e poi assenti solo dopo STOP/DETACH, sostituto IP/MAC/alias preservati, HTTP200 e storia/righe confrontate invariate. Il predecessore CI è il candidato, non una copia del vecchio JAR VPS; non è E2E.

Consegna e1bf9e3a9194992feeceed88d67167509903b916, wrapperSHA d1d3b916401add3f7e3740379e1cf4fe1872c414fe6008bafba5e697c8cd2bc7. Otto file letti nuovamente da GitHub/hash verificati, ZIP già verificato integralmente, shell syntax e readback wrapper esatti. Un solo intervento; nessun replay/rollback automatico. Stato e sette tabelle confrontati prima, dopo stop e dopo avvio; nessun migratore esplicito. Target ancora invariato secondo ultima ricevuta: installer da eseguire, non installazione già riuscita. STATE/MiniPET2.25/registro aggiornati; prossima azione in docs/OUF_INGESTION_WIDE_UPGRADE_20261108.md.


## 8 novembre 2026 — seconda lettura Ingestion, installazione ancora da attestare

Ricevuta operatore22:11CET: schema ouf.ingestion-wide-preflight.v1/status INGESTION_WIDE_PREFLIGHT_READ. Stessi CID d69c3f76, immagine d173aa8b, frame1a7e2cf5 e JAR54424047 della lettura21:43CET; storia V18 esatta, tre run SUCCEEDED,34 handoff ACKED,zero lease non scadute. Nuova directory privata ingestion-wide-preflight-8t473zuc; nessuno stop/import/cambio configurazione o migrazione. Estratto esplicito in evidence/ingestion-wide-preflight-repeat-operator-extract-20261108.json. La ricevuta è ancora del lettore e non dimostra l’esecuzione dell’installer. Nessun nuovo controller o test: consegna e1bf9e3a9194992feeceed88d67167509903b916/SHA d1d3b916401add3f7e3740379e1cf4fe1872c414fe6008bafba5e697c8cd2bc7 invariata. Il controller resta ancorato alla cattura originaria verificata; le nuove letture non sostituiscono né riscrivono quel binding. STATE e registro aggiornati; attesa ricevuta INGESTION_WIDE_1024_READY oppure HELD, senza replay automatico.


## 8 novembre 2026 — Ingestion HELD dopo stop, differenza DB da classificare

Ricevuta operatore 22:14:33 CET conservata integralmente in evidence/ingestion-wide-upgrade-held-operator-20261108.json: candidato 562e4c6e importato, oldStopDispatched=true, applicationStartDispatched=false, due letture SQL, motivo RETAINED_DATABASE_STATE_CHANGED. Prima dello stop: tre run SUCCEEDED,34 handoff ACKED,zero lease non scadute. Dal percorso del controller qualificato il fallimento avviene dopo la conferma STOP e prima di detach/rename/create; nessun sostituto è riportato. Non dedurre la sezione cambiata o la causa dal solo codice di errore.

Lettore standalone 1aa15097ce855a069c18b72899c44bb49795f8f6, SHA d04eb75ec6aafec7fe82c6a7bf91e88814bd47e7fee829a32eeb83e4a6e7fb8c: quattro file privati già salvati, confronto preciso delle tre sezioni e sette tabelle, un inspect nominativo corrente; nessun SQL o effetto. Cinque test locali PASS/zero skip con fixture sintetiche; nessun risultato target del lettore ancora disponibile. Controller originale e journal invariati. STATE/MiniPET2.26/AGENTS/registro aggiornati: non ripetere l’installer, prossimo passo lettura delta. La qualifica nativa precedente non prova l’invarianza dello stato applicativo reale. Nessun nuovo import, stop, start o intervento su altri servizi eseguito dall’assistente.


## 8 novembre 2026 — delta limitato allo scheduler; confronto Docker da uniformare

Ricevuta22:20:55CET conservata integralmente in evidence/ingestion-wide-held-state-operator-20261108.json. Solo ing_schedule cambia impronta, due righe in entrambi i lati; storia e sei altre tabelle invariate. Vecchio fermo/PID0/exit143/nonOOM, stessa generazione/nome/HostConfig/mount/args; journal senza detach/create/start. I false su Config/rete sono prodotti confrontando API1.44 con CLI senza pin API: non bastano a provare mutazione. Non autorizzano un’eccezione MAC.

Sorgenti ActivationLoop/ActivationRepository/RunStateRepository c85d9fd3 letti: polling e riconciliazione aggiornano discovery_verified_at/lock_version anche sulla stessa pubblicazione. Il guard completo dello scheduler e la fixture senza questo polling sono una lacuna dell’implementazione precedente. Causa VPS non provata; vecchie impronte non recuperano colonne storicamente cambiate.

Lettore combinato e22ef8e3758b216789c20c0d2aa5b5d717126c41, consegna cd143d9df586d1a9f76d71cc48cb82994d157ab3/SHA 2c5ea6d606eb97e87ea067f1e3b6647405fe651963ec35b38c1e31cdd6c25548. CI42525366640/job128867703808, sette PASS/zero skip/log letti: SQL PostgreSQL17 SELECT-only, righe conservate, riproduzione drift due campi e controllo checksum diverso; viste Docker sintetiche. Quattro file readback/hash verificati e shell syntax valida. Un’unica sessione READ ONLY, API1.44 omogenea più CLI, nuove prove private separate; nessun effetto sui servizi. STATE/MiniPET2.27/AGENTS/registro aggiornati. Ricevuta del nuovo lettore attesa; nessuna continuazione runtime ancora consegnata.


## 8 novembre 2026 — Ingestion: prefisso fermo verificato e continuazione residua qualificata

Ricevuta integrale22:32CET acquisita in evidence/ingestion-resume-prerequisites-operator-20261108.json: Config/rete API1.44 esatti rispetto al post-stop, CLI con rappresentazione differente; database identico al post-stop, due pianificazioni DISABLED/consumate/senza lease. VecchioCID fermo/PID0, nessun detach/create. La causa esatta dei campi cambiati prima/dopo stop resta non ricostruibile dalle vecchie impronte.

Controller9f1dfd3af254606afc28b85d4eef5c9d54d35b3a, CI42526435616 classic/containerd, job128870984249/128870984118: sei guard precedenti, sette nuovi e due cicli nativi per backend, zero skip/log letti. Archivio candidato esatto e ActivationLoop reale con polling ripetuto di pubblicazioni consumate; sei tabelle/storia immutate, soli due metadata polling avanzati. Due profili legacy realmente presenti, trasferimento endpoint conservato, nessun import/stop nel percorso residuo. Fixture sintetica; predecessore CI candidato, non storicoVPS. Nessuna prova E2E o della causa storica.

Delivery468fb612447f14d7dd022cdbd7d138cc69012fe7: scripts/deliver-ingestion-wide-resume-20261108.sh SHA25651a207cc40479be8b88e43e9621210d6657c3777269a393a5a58be7eb36ddf41; otto file riletti/hash verificati e moduli importati senza main. Nuovo journal esclusivo ingestion-wide-resume-20261108, tre letture READ ONLY, prefisso immutato e richiestaCREATE esatta; solo detach/rename/create/gate/start residui. Nessun replay/rollback/migratore esplicito. Risultato VPS ancora atteso; comando in OUF_INGESTION_WIDE_UPGRADE_20261108.md. STATE, MiniPET2.28, AGENTS, regolaMAC e registro aggiornati. Restano UDP1024, provider/strumenti, mapping Teatri conservato ed E2E. Nessun merge.


## 8 novembre 2026 — Ingestion 1024 pronto; lettura UDP qualificata e archivio candidato

Ricevuta operatore21:48:59UTC/22:48CET: INGESTION_WIDE_1024_READY, readiness200, nuovoCID a1bec344c54493232e52117d7e515c4f465ff0e9136eecc67dd86efa6aae9020. Storia, sei tabelle e campi stabili scheduler invariati, due pianificazioni DISABLED/consumate/senza lease; endpoint/mount/ENV/argomenti conservati, vecchio spento. Nessun nuovo stop/import/migratore, tre letture READ ONLY. schedulePollMetadataChanged=false: nessun ciclo periodico VPS provato da questa finestra. Ingestione ampia funzionale non provata. Ricevuta integrale in evidence/ingestion-wide-ready-operator-20261108.json. Non ripetere installer o continuazione.

UDP PR49 sourcec0cf1702 modifica soltanto il decoder d’identità, test e workflow: nessuna migrazione. Lettore read-udp-wide-preflight-20261108.py qualificato su commitb5a0a7b7, CI42527648147/job128874710706: sei PASS, zero skip, query su PostgreSQL17/PostGIS3.5 dopo36script in fixture, SELECT-only e righe invariate. API1.44, JAR/storia e conteggi attività, dichiarazioni SeaweedFS e metadata credenziale/hash truststore; zero stop/migrazioni/S3/token. Target non eseguito. Delivery73d98958ca93a38cbb34ecf14c9e4b3651fcac4d, wrapperSHA3840a8899299cb961c205e26aff80fb1d54f4a68d696730fc6edacff975b2c6f, cinque file riletti e verificati. Comando in OUF_UDP_WIDE_UPGRADE_20261108.md.

Archivio UDP nuovo dal sorgente esatto: CI42527648108/job128874710495 SUCCESS,19test identità/zero skip, immagine10004:10004 e scanHIGH/CRITICALPASS. Artifact13635797332/ZIPf0f55c74…,113722451byte. SQL36/YAML estratti coincidono col sorgente in CI; JAR7690ad46…. Log letti, byte scaricati non ancora verificati indipendentemente e nessun avvio candidato. Non chiamarlo immagine storica o installazione. Registry/STATE/MiniPET2.29/AGENTS e documenti aggiornati; prossimo passo preflight UDP, poi qualifica sostituzione e discovery/E2E. Nessun merge.

## 9 novembre 2026 — UDP preflight acquisito e installer qualificato

Ricevuta06:27CET UDP_WIDE_PREFLIGHT_READ: V36 esatta,34 handoff PROCESSED/34 job SUCCEEDED/110 lake VERIFIED,nessuna lease non scaduta e manutenzione non dovuta alla lettura, due reti SeaweedFS e truststore invariati. [Ricevuta integrale](../evidence/udp-wide-preflight-operator-20261109.json).

Scaricato artifact13635797332 e verificati ZIP/gzip/blob/JAR/resources; il link pubblico per run/nome restituisce gli stessi byte. Factory/adapter S3 e motore identità selezionati uguali all'installato; classe PublishedIdentityPolicy diversa. Nessuna equivalenza totale del vecchio pacchetto dichiarata.

CI42568440028 source 2a9e90cfb4a18d8a221ece1cde1019257684bdf5: classic/containerd,7 guard+2 cicli nativi ciascuno,zero skip,log letti. V36/59 tabelle sintetiche preservate,ruolo ordinario,due reti e legacy MAC corretti,JVM TLS con CA privata. Il precedente CI42568313188 falliva prima dell'avvio UDP per attesa PostGIS socket anziché TCP; fixture corretta. [Qualifica](../evidence/udp-wide-upgrade-qualification-20261109.json).

Delivery b9fa2199e22dadfd75957f773d5324228e1da4ff,8 file riletti/hash verificati,wrapper riletto e Bash verificato. [Comando](OUF_UDP_WIDE_UPGRADE_20261108.md). Esecuzione VPS attesa, nessun effetto target dell'agente; Ingestion/Onboarding/MCP/Semantic già pronti non toccati. F1 PASS,F2–F6 aperti. Nessun merge/E2E dichiarato.


## 9 novembre 2026 — UDP1024 installato, discovery ancora da attivare

**UDP 1024 è installato e pronto.** La [ricevuta delle 06:58 CET del 9 novembre](../evidence/udp-wide-ready-operator-20261109.json) conferma `UDP_WIDE_1024_READY`: nuovo container `ab8549a93e83ecf43dfb2d7d89e469405736c39bed3815fa9d15d7f8b92005e7`, immagine `sha256:c99b53016a1928e1536ab2cdae316b48e441e7ee80f41f0b10581afc324bbdec`, readiness HTTP 200. Storia delle migrazioni e 59 tabelle conservate, entrambe le reti/IP/MAC/alias, mount, truststore e argomenti Java preservati; vecchio UDP e vecchio writer MinIO spenti. Tre letture DB READ ONLY, nessun migratore esplicito o richiesta business/S3 dello script. Il normale avvio può accedere a DB e S3. **Non ripetere l'installer.** La prova funzionale1024 e la normale operazione lake restano aperte.

STATE/MiniPET2.31/AGENTS/registro/runbook aggiornati dalla ricevuta dell'operatore. Installazione dei componenti completata, non prova funzionale1024. Prossimo intervento: lettura mirata dei binding provider/southbound e attivazione MCP, preservando Teatri e la priorità SeaweedFS→E2E. F1 PASS; F2–F6 aperti. Nessun merge o nuova modifica target dell'agente.


## 9 novembre 2026 — attivazione MCP e lettura dipendenze pronta

Il sorgente MCP installato incorpora il manifesto con sei strumenti INACTIVE; main e kernel leggono l'embed, il kernel registra soltanto ACTIVE. Policy/ENV da sole non li espongono. Nessun cambio pubblicazione eseguito. Reader source 73bb41e5d6165ec704b06cb45c3a198669ebc6e1, delivery 08e179dbf5cefc415f2eb469d9bbfba2c00cef00, tre file e wrapper riletti, nove test locali PASS/zero skip e sintassi Bash verificata. Il probe /proc locale non disponibile non è contato come prova nativa. Massimo13GET Docker, metadata dei mount e namespace; zero DB/token/business/credenziali lette, nessuna modifica servizi. Target ancora non eseguito. [Comando e limiti](OUF_DISCOVERY_ACTIVATION_BINDINGS_20261109.md). STATE/MiniPET2.32/registro aggiornati; asset/profilo Teatri invariati, nessun merge.


## 9 novembre 2026 — discovery: provider v2 e southbound v2 fermi

Ricevuta operatore 07:24 CET DISCOVERY_ACTIVATION_BINDINGS_READ: Semantic ef35ea78 Java con listener8080, MCP41c1e01d running, immagini attese. Provider v2 f3d59af9 e southbound v2 1fc5ae6a exited; reti condivise configurate ma connettività non testata. Semantic dichiara provider/worker false e credenziale senza mount. Legacy10a62374 created/senza reti, da mantenere fermo. Zero DB/token/business/config/credential contents o modifiche. [Ricevuta](../evidence/discovery-activation-bindings-operator-20261109.json). I container v2 corrispondono agli ID storici della creazione/avvio con runtime personalizzato; il runtime corrente deve essere letto prima di un nuovo start. Nessun riavvio o riuso di scope consumati effettuato.


## 9 novembre 2026 — controllo avvio provider v2 pronto

Preparato il reader di runtime registrato, configurazione APISIX/adapter, certificati e materiale esistente del 29 ottobre, vincolato ai tre frame correnti. Nessun target code eseguito, broker/start/DB/token/provider invocato. Confronto di una credenziale preparata e lettura della configurazione con TLS key incorporata senza emissione di valori o hash della credenziale. Source 066168fafad38c0f722541e710fb46ce2ac370de, delivery 8d44de9007487e312514d42dbfc5a0a0beadeccf, due file e wrapper riletti. Dieci test locali PASS/zero skip, incluso OpenSSL reale su certificato temporaneo; nessuna prova Docker nativa o esecuzione VPS del nuovo reader. [Comando](OUF_DISCOVERY_STARTUP_READ_20261109.md). STATE reso più compatto, MiniPET2.33/AGENTS/registro aggiornati. Nessun merge o ripristino runtime dichiarato.


## 9 novembre 2026 — controlli avvio conclusi, ripristino provider ancora da completare

Ricevuta operatore07:51CET DISCOVERY_STARTUP_INPUTS_READ: configurazione search/fetch, scope/audience/workload e TLS dichiarato coerenti; certificati validi per data/nome. Credenziale/truststore preparati corrispondono ai riferimenti conservati ma non sono installati. Nessun handshake, token, richiesta provider/DB o modifica runtime. Runtime v4 con adapter DELETED e southbound DELETING; `startAdmitted:false` è un valore del reader, non esito di un tentativo. Task/handle nativi residui e causa DELETING non provati. [Ricevuta](../evidence/discovery-startup-inputs-operator-20261109.json).

Revisione del codice e degli handoff: prove native provider/worker disponibili, avviatore completo per lo stato corrente non ancora qualificato. Serve riconciliazione della pulizia e nuova generazione ammessa; journal storici conservati, nessun reset/replay o cambio runtime per eludere admission. Nessun nuovo comando VPS consegnato. [MCP PR84](https://github.com/GioNob/ouf-mcp-server/pull/84) prepara separatamente il requisito manifesto ACTIVE dei sei strumenti: test tramite factory normali/picker e dinieghi prima di Gateway/store. CI in corso; VPS PR83/INACTIVE invariato. Primo controllo formato fallito per newline finale del test, corretto nel successore. Stato e MiniPET2.34 aggiornati; F1 acquisito, F2–F6 e prova funzionale1024 restano aperti.

La prima CI di PR84 passa analisi/kernel/manifest con race, ma segnala il test PostgreSQL che assumeva implicitamente discovery INACTIVE. La fixture ora imposta INACTIVE prima di creare il piano: conserva il diniego indipendentemente dal catalogo di rilascio. Le descrizioni dei tre strumenti analisi sono allineate alla pubblicazione. Successore 6bbe1b587dfa6eee8ef503f11e846731c5ebd80e in qualifica; nessun controllo produttivo allentato.

Qualifica aggiuntiva: PostgreSQL/race/build sul codice eeba36ed PASS (42577858718/job129029527599); impostazione e registrazione esplicita del manifesto fixture corrette. Il successore225e625a modifica soltanto il workflow di composizione per includere i nuovi nomi dei test: pairwise SDK/schemi Gateway PASS42578075637/job129030205026, test nuovi effettivamente eseguiti e log letti. Il package httpclient non ha test corrispondenti a quel filtro, quindi non è dichiarato coperto da questo job. Suite completa/immagine corrente ancora in corso. Nessuna prova provider live o installazione VPS.


## 9 novembre 2026 — MCP pubblicazione strumenti: codice e immagine qualificati

PR84, source225e625a63536dabd4fc0ebdbb90d8b7be7ccfb8: fullCI42578075516/job129030204635 PASS, log letti. Suite normale/race con PostgreSQL, controlli staticcheck/nilness e govulncheck (nessuna vulnerabilità rilevata), build e archivio immagine completati. Artefatto13656651066,9.905.775byte,digest API sha256:6c8d62c22d7e7de33825d8db3590a2e27bdfcd188683cc210a76288e2e8721e9; archivio non ancora scaricato/verificato indipendentemente. Pairwise nuovi test SDK/Gateway PASS42578075637;10file sorgenti letti/confrontati. [Evidenza](../evidence/mcp-analysis-discovery-publication-20261109.json).

Sei publicationState ACTIVE, tre descrizioni analisi aggiornate e versione manifesto1.10.0; nessun codice esecutivo, binding autorizzativo o budget produttivo modificato. L'immagine sul VPS resta PR83 e gli strumenti INACTIVE. Nessun merge/installazione/grant/replay e nessuna nuova prova provider/E2E. Ripresa: lifecycle southbound e nuova generazione provider, poi credenziale/TLS, backlog/grant e installazione coordinata MCP. Non ripetere i reader già conclusi o gli installer1024.

## 9 novembre 2026 — Lettore dei residui provider pronto per il VPS

Sorgente789a2e131abda301424f7d011b545e4607a5703b: nuovo controllo circoscritto a provider v2 e southbound v2, frame API1.44, wrapper/configurazione osservati. Letture runc/containerd/processi/journal/netns/nft, senza invocare il runtime personalizzato o cleanup/avvio. Consultati gli esecutori terminali storici soltanto come sorgente: nessuna approvazione scaduta riusata. Il binding adapter è per candidato, distinto dal digest dell'intero file; null runc e assenza metadata containerd sono gestiti da letture riuscite, mai dai messaggi d'errore.

CI42580864748/job129038979362 PASS:16 test nuovi più10 helper, zero skip, log letti. Tre sorgenti riletti esatti; Bash verificato. Esecuzione VPS pendente, snapshot sequenziale e nessuna qualifica cleanup/start dedotta. [Runbook](OUF_DISCOVERY_LIFECYCLE_READ_20261109.md). STATE, MiniPET2.35 e registro aggiornati; nessun avanzamento funzionale F2–F6 dichiarato.

## 9 novembre 2026 — Residuo southbound circoscritto, rimozione condizionata qualificata

Ricevuta operatore07:46:05 UTC, directory discovery-lifecycle-rman5rz0: adapter senza residui; southbound senza processi/task/shim/runc/regole proprie, metadata containerd presenti e percorso netns inode 4040196 diverso dal namespace registrato. Coordinatore BLOCKED, leaseAuthorized=false, due set per famiglia vuoti. Tutti i frame/journal invariati durante la lettura sequenziale. [Ricevuta integrale](../evidence/discovery-lifecycle-operator-20261109.json).

Sorgente633aecc9ca6585ef3684f560125f64652d115c87: recupero circoscritto all'eventuale segnaposto root 0600 con byte `{}`. Preflight corrente sotto lock esistenti; verifica nsfs, mountinfo, mountID e inode, copia prima dell'unlink, secondo controllo dopo intento. Nessun umount, runtime journal reset, scrittura nft, container start/stop o accesso applicativo. Coordinatore resta BLOCKED, nuova generazione non ammessa. CI 42582681407/job 129044958878 PASS: 9 unitari e 2 nativi Linux, zero skip, log letti; nsfs e bind ordinario montati realmente e preservati, originale rimosso solo dopo smontaggio della fixture. Intero controller/VPS ancora da eseguire. [Runbook](OUF_DISCOVERY_PLACEHOLDER_RECOVERY_20261109.md). MiniPET 2.36 e stato aggiornati; F2–F6 restano aperti.

## 9 novembre 2026 — Segnaposto rimosso, quiescenza qualificata

Ricevuta operatore delle 08:06:55 UTC: SOUTHBOUND_UNMOUNTED_PLACEHOLDER_REMOVED, nessun umount, frame e journal conservati; coordinatore ancora BLOCKED e set vuoti sotto lock. Metadata containerd conservati. Provider non pronto, nuova generazione non ammessa. [Ricevuta](../evidence/discovery-placeholder-removed-operator-20261109.json). Comando completato, da non ripetere.

Sorgente 3c961d3e897d3573e6c7af2abe49cac8f53c9f45: invoca Coordinator.quiesce del repository, con moduli originali fissati per hash e trasporto nft limitato a un solo batch di flush dei quattro set posseduti. Preflight sotto i lock esistenti, journal QUIESCING → QUIESCED, lease/start sempre false, readback della struttura e dei vecchi journal. Nessun reset o riuso di ammissione storica. CI 42585264317, job 129053446029: 7 test unitari e 2 prove con nftables reale, zero skip, log letti. Test native sul confine nft/journal, non sull'intero controller VPS; esecuzione VPS pendente. [Consegna e limiti](OUF_DISCOVERY_COORDINATOR_QUIESCENCE_20261109.md). MiniPET 2.37; F2–F6 invariati.

## 9 novembre 2026 — Quiescenza fermata prima delle modifiche, confronto nft mirato

Ricevuta operatore delle 08:31:42 UTC: HELD / NFT_INSTALLATION_STRUCTURE_DRIFT nel controllo di proprietà, due letture nft, nessun intento, nessun flush o transizione. [Ricevuta](../evidence/discovery-coordinator-quiescence-held-operator-20261109.json). Quiescenza non completata, non rilanciare. L'impronta del proprietario include handle e metainfo; la prova precedente non confrontava l'impronta storica VPS con lo stato attuale.

Sorgente fcc4b80ade8a5d16e44c3e6b60d6305990beec76: lettore mirato delle tabelle conservate/correnti e dei metadata di boot, sotto i lock esistenti, con otto letture nft. Non cambia regole, journal, impronte o autorizzazioni. CI 42587680408, job 129061314739: 8 test unitari e 2 prove native, zero skip, log letti. Ricreazione nft reale riproduce impronta esatta diversa a footprint di boot invariato; causa storica VPS non provata. [Consegna](OUF_DISCOVERY_NFT_DRIFT_READ_20261109.md), esecuzione VPS pendente. MiniPET 2.38, F2–F6 invariati.

## 9 novembre 2026 — Footprint di boot coincidente, coordinatore successore preparato nel codice

Ricevuta delle 08:48:07 UTC: BOOT_FOOTPRINT_MATCHES_EXACT_DRIVER_HASH_DIFFERS. Driver e proprietario installato coincidono; formato ordinario stabile e coerente col footprint di boot, vecchia impronta esatta diversa. Quattro set vuoti. Nessuna modifica e causa storica non provata. [Ricevuta](../evidence/discovery-nft-drift-operator-20261109.json). Il percorso boot originale richiede esplicita riconciliazione della generazione nativa; una semplice modifica dello stato non risolve il controllo esatto.

Sorgente 140eaae6c6b4012c1d88b84ce33a761f442598e3: prepara un nuovo contesto separato con binding corrente e nuova transazione, journal QUIESCED/unauthorized, cinque file di profilo e dieci sorgenti originali verificati. Nessuna pubblicazione sul puntatore attivo, modifica del vecchio owner/driver/journal o nft. CI 42590320335, job 129070074610: 6 test unitari e 2 nativi, zero skip, log letti; comando owner originale eseguito sulle tabelle ricreate, modifica estranea rifiutata. [Consegna](OUF_DISCOVERY_COORDINATOR_SUCCESSOR_20261109.md). VPS pendente, attivo ancora BLOCKED; integrazione boot e nuova generazione provider da qualificare. MiniPET 2.39 e F2–F6 invariati.

## 9 novembre 2026 — correzione del pin della ricevuta discovery

Alle 10:46 CET il primo staging si è fermato su EXACT_DRIFT_RECEIPT_REQUIRED, prima di intento o modifiche: [ricevuta](../evidence/discovery-coordinator-stage-held-operator-20261109.json). La copia della ricevuta drift usata dall'agente ometteva installedBoot.retainedPreflightFootprintMatches=false. Rimosso dalla ricevuta completa, quel campo riproduce esattamente il pin errato; ripristinato, il produttore originale serializza 3.128 byte con SHA fcea4316cd6daa153c454c6ddab59feedf61ff57ffc5f921eac6eb4e6ac8eeb3.

Sorgente [c73bcf94](https://github.com/GioNob/ouf-deploy/commit/c73bcf94e305b1e812088753b38d1a2f176d9724): copia Git e pin corretti, controllo esatto preservato, hash osservato riportato in caso di nuovo diniego. CI [42596438560](https://github.com/GioNob/ouf-deploy/actions/runs/42596438560), job 129090107145: 11 test unitari e 2 nativi PASS, zero skip, log letti; ingresso main e contratto produttore/consumatore coperti. Tredici sorgenti consegnati riletti e verificati, wrapper Bash verificato. Versione corretta sul VPS pendente. Coordinatore attivo BLOCKED, provider fermo; F1 PASS, F2–F6 aperti. [Runbook](OUF_DISCOVERY_COORDINATOR_SUCCESSOR_20261109.md).

## 9 novembre 2026 — Ripresa chat: staging concluso e consegna boot

La ricevuta operatore delle 10:56 CET coincide con `evidence/discovery-coordinator-staged-operator-20261109.json` già salvata al commit cf2de72e: DISCOVERY_COORDINATOR_SUCCESSOR_STAGED_QUIESCED, contesto separato QUIESCED senza lease/avvio, attivo storico BLOCKED, puntatore/servizi/nft invariati. Non ripetere lo staging. STATE, AGENTS e MiniPET erano rimasti al comando precedente e sono riconciliati.

Il lavoro successivo della chat precedente è il controller di collegamento boot in cf2de72e. CI push 42599093020/job129098851349: 9 unitari e 3 nativi PASS/0skip, log letti; CI PR42599102979 SUCCESS. Unitari rieseguiti in questa sessione. Completato wrapper con 14 sorgenti verificati, sintassi Bash e routing provato con curl/sudo simulati. Il controller rimane byte-identico a quello qualificato.

[Runbook corrente](OUF_DISCOVERY_SUCCESSOR_BOOT_20261109.md): due comandi systemd, daemon-reload e puntatore, senza restart Docker/provider. systemd è simulato in CI; VPS pendente, nuova generazione e reboot reale non provati. F1 PASS, F2–F6 aperti; nessuna osservazione live nuova, merge, grant o attivazione di dominio.

## 9 novembre 2026 — Boot HELD prima della pubblicazione, diagnosi systemd mirata

Ricevuta operatore 10:24:44 UTC / 11:24:44 CET: SETTLED_LOADED_SYSTEMD_UNITS_REQUIRED nella verifica delle unità caricate. Intento e pubblicazione false; nessun restart/start o cambio puntatore. [Ricevuta](../evidence/discovery-successor-boot-held-operator-20261109.json). Non ripetere il controller.

Il lettore mirato confronta le proprietà restituite per le due unità con/senza --all e separa i quattro predicati della riga 170. Verifica locale simulata PASS, VPS pendente. Nessuna correzione del controllo esatto o del controller effettuata: systemd v252 mostra già valori vuoti con --property; la causa concreta va osservata. STATE e registro aggiornati, F2–F6 invariati.

## 9 novembre 2026 — ExecStartPre omesso: correzione verificata con systemd reale

La [lettura operatore delle 11:33 CET](../evidence/discovery-boot-systemd-operator-20261109.json) omette solo ExecStartPre del guard con/senza --all. Docker supera i predicati, PID26930; NeedDaemonReload=no e ControlPID=0 per entrambe le unità. Nessun effetto runtime.

Sorgente 6f378f07921baefd092b0b20b7f6368c0d10dd09: prova busctl del valore tipizzato esatto a(sasbttttuii) 0 solo per il campo omesso. Gli altri campi restano obbligatori; comandi, metadata e PID restano verificati. Ricevuta HELD originale vincolata a 1195 byte/SHA865ee49a, nessun intento esistente riutilizzato. CI42602163458/job129109035198 SUCCESS, log letti: 14 unitari, 1 test reale systemd che riproduce omissione e rifiuta array popolato, 3 native pubblicazione/nft. [Qualifica](../evidence/discovery-boot-empty-prestart-qualification-20261109.json). Continuazione VPS pendente, wrapper aggiornato al sorgente qualificato. Nessun restart Docker/provider; F2–F6 aperti.

## 9 novembre 2026 — Successore collegato al boot sul VPS

La [ricevuta operatore delle 11:42:59 CET](../evidence/discovery-successor-boot-bound-operator-20261109.json) conclude DISCOVERY_SUCCESSOR_BOOT_BOUND: intento e pubblicazione completati, puntatore attivo cambiato, comandi caricati verificati, daemon-reload e osservatore riusciti. Aggiunta la directory di scrittura prevista al guard. PID Docker/frame/staging e contesti storici conservati; niente restart/start/stop, nft, DB, S3, DNS, token o richieste provider. Ricevuta completa 43 campi, 1.434 byte nella serializzazione originale, SHAffd4362f54b766a25c7afa0dc9f62129284a72b616cfdf518c39a79f64fea585.

Coordinatore selezionato QUIESCED; lease/start false, provider non pronto, generazione non ammessa. Vecchia configurazione e journal runtime invariati. Non ripetere staging, diagnosi o boot. Prossimo sviluppo: comporre nuova creazione, profili, ammissione e switch runtime con gli owner esistenti di m2_discovery_installation_profile; il loro codice richiede binding/autorità correnti e non è un installer target già pronto. Nessun nuovo comando VPS consegnato. F1 PASS, F2–F6 aperti; nessuna prova di reboot/E2E aggiunta.

## 9 novembre 2026 — Input della nuova generazione preparati nel codice

Source b088b1f84b70e2203aa2f5c7463e37f4b988ca07 collega i template storici di adapter/southbound alla selezione del coordinatore di boot, in file privati separati e non eseguibili dal runtime. Ricevuta boot completa, pointer/guard/metadata correnti e sorgenti hash-bound verificati; nessuna credenziale, firma, CREATE, switch, avvio o modifica nft. Nuovi CID/transazioni, peer/OCI indipendenti e autorità restano da preparare.

CI42604343907/job129116339541 SUCCESS,8test/0skip e log letti. Prove pure e file reali0600, parziali e replay rifiutati;15sorgenti riletti, wrapper sintatticamente valido e dispatch simulato al solo preparatore. [Runbook](OUF_DISCOVERY_GENERATION_INPUTS_20261109.md), VPS pendente. Boot non ripetibile; F2–F6 restano aperti.

## 9 novembre 2026 — Input privati della nuova generazione completati sul VPS

[Ricevuta delle 11:55:17 CET](../evidence/discovery-generation-inputs-prepared-operator-20261109.json): DISCOVERY_GENERATION_INPUTS_PREPARED, due ruoli e tre hash verificati, directory discovery-generation-inputs-99d46y_j. Quattro percorsi storici di identità per ruolo; nessuna nuova identità o autorità. Coordinatore QUIESCED, wrapper/puntatore/journal invariati, zero CREATE/firme/avvii/reload/nft/richieste applicative. Intento presente: non ripetere il preparatore. Ricevuta originale34campi/1.383byte, SHA8c6d8eb8ae5dd47b9a12d304f53d02ad1e09afad61dfa28282ccda482182af15.

Prossimo sviluppo: consumare gli input esatti per il profilo di creazione e i binding del peer Semantic corrente, con aspettative OCI/rootfs indipendenti e nuove identità/autorità. Firma, ammissione, switch e avvio non sono effettuati; nessun nuovo comando VPS consegnato. F1 PASS, F2–F6 aperti.


## 9 novembre 2026 — Lettore delle ricette della nuova generazione qualificato

Sorgente a14e6b61c2efe56f838507990850812d694407d1; CI42608238333/job129129595875 PASS,11test/0skip, log diretti letti. Consuma la ricevuta e i tre input delle11:55:17CET; ricompila i draft OCI indipendenti e confronta le policy installate, esponendo soltanto percorsi delle differenze, NIC/peer e sigilli storici. Nessuna autenticazione o riemissione di autorità; gli indici peer e i sigilli storici non diventano correnti. Il componente recente a una rete/Registry nuovo non è già un installer per la coppia a più reti con Semantic esistente.

Consegna a17hash verificata con dispatch simulato unico e pulizia download; sorgente/compilatore riletti da GitHub. Nessuna invocazione VPS eseguita dall'agente: ricevuta attesa. Nessuna chiusura F2–F6. [Runbook](OUF_DISCOVERY_GENERATION_SOURCES_20261109.md), [qualifica](../evidence/discovery-generation-source-read-qualification-20261109.json). Non ripetere staging, boot o preparatore già conclusi.


## 9 novembre 2026 — Fonti lette e composizione della coppia qualificata

Ricevuta operatore delle 12:25:29 CET: DISCOVERY_GENERATION_SOURCES_READ, 25 metadata stabili, entrambe le ricette OCI indipendenti coincidenti con le policy installate. Adapter a due NIC e southbound a tre, dichiarazioni reciproche coerenti. Il flusso WORKLOAD_GATEWAY conserva il BRIDGE_PORT storico 1377: nessuna osservazione del Semantic corrente. Zero CREATE, firme, letture dei file credenziali/mount, richieste Engine o applicative. Ricevuta completa conservata, 7.224 byte nel formato produttore, SHA256 8a0ed83e6cbbcd4f46802d610c5382a57605381242896a0145174f7fe2a31d3d. Non ripetere il lettore.

Sorgente 33f05f1159da7a04396ded70be0d60f6b26dc2a1: nuova composizione pura della coppia. Ricompila i frame con CID distinti, conserva NIC/MAC e flussi, collega i peer reciproci e richiede una dichiarazione Semantic completa al posto di 1377. Seleziona lo stesso coordinatore successore senza cambiare kernel/DNS/lock. Nessuna firma, proprietà CREATE, aspettativa rootfs o ammissione ricavata dai dati storici. CI 42610077499, job 129135939384: 11 test PASS, zero skip, log diretti letti. Topologia operatore e baseline indipendenti, documenti/identità sintetici: non prova native VPS.

[Composizione e prossimo lavoro](OUF_DISCOVERY_SUCCESSOR_COHORT_20261109.md): aspettativa Semantic indipendente dai documenti pre-CREATE conservati, da verificare e integrare con nuove creazioni/sigilli/mandati e owner esistenti. Nessun nuovo comando VPS qualificato; F2–F6 aperti.


## 9 novembre 2026 — Ricetta indipendente del peer Semantic e lettore qualificato

Sorgente 8f99ad0a91e7276cf479b65b24d646a227328fc6, CI 42620047391, job 129169531485: 13 test unitari e 2 nativi PASS, nessun test saltato, log diretti letti. Immagine archiviata esatta verificata anche tramite attestazione del produttore. Due richieste complete ereditate da un predecessore isolato, con Binds/Mounts e hostname conservato: intera OCI derivata dalla baseline indipendente coincidente e collegamenti reciproci osservati. Java non avviato; nessuna richiesta applicativa.

La prima esecuzione CI si era fermata sulla custodia dell'eseguibile sotto /opt del runner, corretta spostando la copia runc di fixture sotto /usr/sbin. La seconda ha distinto il bundle OCI containerd 0644 dalle ricevute private 0600: lettore dedicato root-owned e stabile, senza modificare il controllo dei documenti privati; test negativo sul file scrivibile da altri. Entrambi gli esiti restano nella [qualifica](../evidence/retained-semantic-peer-qualification-20261109.json).

Pronto [il pacchetto di sola lettura](OUF_RETAINED_SEMANTIC_PEER_20261109.md), nove sorgenti vincolati a commit e SHA256. VPS non ancora osservato, nessuna ammissione o autorità. La dichiarazione del Semantic corrente non è riusabile automaticamente dopo la futura sostituzione per credenziale/provider. Attendere e riconciliare il JSON operatore, poi collegare creazione governata della coppia, nuovi sigilli e mandati. F2–F6 restano aperti.

## 10 novembre 2026 — Lettura del peer Semantic conclusa

Ricevuta operatore delle 13:29:10 CET, `SEMANTIC_PEER_RECIPE_MATCHED_NOT_AUTHORIZED` / `COMPLETE`. La richiesta pre-CREATE è stata ricostruita e la configurazione OCI coincide interamente con l'aspettativa indipendente. Dichiarazione e osservazione del peer concordano. Cinque GET Engine, sei comandi nativi di lettura e cinque file di metadati stabili. Provider e worker ancora disabilitati. Prossimo passo: preparare creazione, sigilli e ammissione della nuova coppia. [Runbook](OUF_RETAINED_SEMANTIC_PEER_20261109.md).

## 11 novembre 2026 — Cutover Semantic resistente alla perdita del terminale

Opus ha verificato la consegna precedente e segnalato il rischio di interruzione dopo lo stop. Il controller `08566c6c` isola il processo di applicazione dal terminale, ignora SIGHUP, SIGINT e SIGTERM fino alla fine e salva `result.json` in WORK, root:root, modo 0600. Il [launcher aggiornato](../scripts/deliver-semantic-provider-cutover-20261111.sh) è `58313b1d`.

[Tre test passati](https://github.com/GioNob/ouf-deploy/actions/runs/42998753504/job/130449311145). Segnali reali e stdout chiuso dopo lo stop simulato lasciano una ricevuta sia per il ripristino sia per HELD. La prova nativa separata ripristina lo stesso CID e il MAC su Docker 29.8.1. Giovanni esegue il nuovo `--plan` nel suo terminale. Nessuna prova di cutover o modifica sul VPS.

## 11 novembre 2026 — Verifica dei nomi DNS di Semantic per D

Il piano di Giovanni è uscito `HELD` su `BACKEND_PEER_CHANGED`, in sola lettura. L’inspect di Opus conferma `172.18.0.6`, MAC `b2:96:a1:e2:c1:8d`, alias configurati `790c62742c92` e `11d9362c7db4`. `ouf-semantic-registry` compare nella ricetta APISIX storica. Gli upstream attivi e gli URL dei singoli client restano da osservare sul VPS.

Controller `65635c79`, launcher `8550abc0`. [Quattro test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43000184485/job/130454096945), con rifiuto di una variazione nascosta dalla vista di compatibilità e ciclo nativo su Docker 29.8.1. Il sostituto conserva i nomi DNS effettivi e aggiunge il proprio CID breve. Il ripristino conserva gli alias configurati originali. Nessun cutover eseguito.

## 11 novembre 2026 — Inventario dei certificati per D

Il piano di Giovanni ha superato il controllo alias ed è uscito `HELD` su `CA_INVENTORY_UNPROVEN`, in sola lettura. La ricevuta GitHub del 9 novembre conferma il confronto dei byte e la dimensione del truststore, ma il totale atteso è in `public-trust-inputs.json` sul VPS.

Controller `063de27f`, launcher `8866271e`. Il controller confronta conteggio e impronte con la ricevuta preparata e separa `JAVA_CA_INVENTORY_UNPROVEN` da `PROVIDER_CA_INVENTORY_UNPROVEN`, riportando i soli conteggi. [Quattro test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43002211123/job/130460838099), inclusa la rilettura Java di ogni certificato dopo l’unione con 18 CA di prova. Nessun cutover eseguito.

## 11 novembre 2026 — Diagnosi del record di trust del provider per D

Il piano di Giovanni è uscito `HELD` con `PROVIDER_CA_INVENTORY_UNPROVEN`. Ha rilevato 118 CA Java, 151 nel truststore provider e 161 nell’unione. Il bundle provider resta integrale.

Controller `f23d5f6c`, launcher `68954ea2`. Il confronto con il writer `8cc42b0d` conferma schema, stato, campi SHA-256 del DER e hash canonico. I JSON sono UID 0, modo 0600, con GID ereditato. Il report provider aggiunge il solo codice interno e il conteggio dichiarato, se disponibile. [Quattro test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43004474173/job/130468406890). Causa VPS da confermare, nessun cutover eseguito.

## 11 novembre 2026 — Truststore conservato e CA del southbound

Giovanni ha letto `STOP_RECONCILE`, `complete: false` e `CURRENT_RETAINED_PROVIDER_IDENTITY_CHANGED` nel `result.json` del 29 ottobre. Il controllo nativo sul vecchio southbound avveniva dopo scrittura, rilettura e registrazione del truststore. Il conteggio osservato del provider resta 151 e l’unione resta 161.

Controller `9b6c0112`, launcher `8c9bad62`. D richiede i contatori `publicTrustStoresPrepared=1` e `publicTrustStoreReadbacks=1` e la conservazione del file, confronta il PKCS#12 con l’inventario completo e verifica offline la firma del certificato southbound con la sola CA registrata. [Cinque test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43006571849/job/130475418120), compreso il rifiuto di un’altra CA con lo stesso nome. Nessun cutover eseguito.

## 11 novembre 2026 — D completato e consegna della preparazione A

[Giovanni e Opus](../evidence/semantic-provider-cutover-d-operator-20261111.json) attestano `SEMANTIC_PROVIDER_CUTOVER_READY`. Semantic `43a294de…`, PID 83015, Java pronto alle 11:55:30 CET, HTTP 200, sette bind RO. Predecessore fermo e staccato. Successor ancora `created`, worker spento. CA 118/151/161, confronto issuer offline positivo.

Controller A `799350fb`, launcher `87dea4a3`. A lega il peer alla ricevuta D e osserva generazione e veth reciproco. Verifica in DER il certificato server e l’SNI del bind APISIX, con il campo key escluso dal controllo. `--apply` con hash crea solo il pacchetto privato di quattro JSON. [Cinque test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43008901347/job/130483231760), incluso veth reale su rete isolata. A resta da eseguire sul VPS.

## 11 novembre 2026 — A completato e profilo di installazione P

Giovanni riporta `SEMANTIC_PROVIDER_PREPARATION_A_STAGED`, piano `17de05e7d9b9610e58919a5b22697f28865ea0b076327d0b477fbae03d22daa8`, quattro JSON privati e zero oggetti runtime modificati. Opus conferma il veth reciproco di Semantic, `veth823719e`, ifindex 168, iflink 2. Il certificato configurato del southbound coincide in DER. I dati di transazione di A restano separati dal nuovo profilo.

Controller P `10bb8dba`, launcher `18c671c1`. Il piano in sola lettura stampa tutto il profilo stabile, con SHA-256 del file canonico più LF e hash del piano. L’apply vincolato al piano pubblica il file root:root 0600 solo se assente. [Cinque test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43022084617/job/130527496813). Rilevamento sul VPS e revisione Opus pendenti. B1/B2 non implementati.

## 11 novembre 2026 — P verifica il socket Docker attivato da systemd

Il primo `--plan` è terminato con `DOCKER_PEER_UNPROVEN`. Opus ha verificato le unità e la proprietà di `/run/docker.sock`. La modalità systemd verifica il listener tra i descriptor di `dockerd` prima di collegarsi. La modalità daemon verifica il PID del peer e il suo eseguibile.

Controller `f846940c`, launcher `2a73a13f`. [Otto test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43024793348/job/130536665105). Sul VPS sono ancora da eseguire il nuovo piano P e la revisione del profilo completo da parte di Opus.

## Cutover A2 del 21 novembre 2026

Nel run 44877430252 il daemon ha aggiunto alla Config del successore una label della sua immagine. Il confronto prima dell’avvio ha fermato il forward. Nel percorso di ritorno usato dal run 44879131658, l’osservatore richiedeva un container running. La fixture di task-17u riproduce il disaccordo e verifica ripresa, ritorno sulla testa 27 e successiva transazione. I due run sono segnalazioni dell’operatore. La prova su Docker reale è predisposta nella suite nativa esistente.

## 21 novembre 2026 · sprint-03/03

Worktree su `4adbda46`. Le fixture portabili verificano ripresa o ritorno con readiness e diniego leggibile in caso di identità o storia incerta. La fixture APISIX verifica il ritorno alla prima baseline. Qualifica Linux e osservazioni target pendenti. [Matrice](OUF_PRIVILEGED_PIPELINE.md#matrice-delle-interruzioni-di-moduli-e-gateway)

## 21 novembre 2026 · sprint-03/10

L’owner riferisce la conclusione del forward A2 sulla testa 28 nel run 44882047892. Implementato il rilascio successivo con review Flyway, archivio dei puntatori, riprese e ritorno pre-firma alla linea C. La qualifica nativa del cambiamento resta da eseguire. [Procedura](OUF_PRIVILEGED_PIPELINE.md#rilascio-semantic-dalla-testa-28)

## 21 novembre 2026 · sprint-03/10b

Verificato offline il ritorno dalla 29 al predecessore della linea C con nuova emissione 30 e ripresa da journal. Il forward next richiede i cinque binding v30, non una rinuncia al ritorno. Nessun effetto sul target. [Procedura e pin](OUF_PRIVILEGED_PIPELINE.md#rilascio-semantic-dalla-testa-28)
## 21 novembre 2026 · sprint-03/12f

Sulla base `8cbcaa40` il rilascio privilegiato di UDP e Ingestion supera le prove portabili di gate, review Flyway, segnale interrotto e ritorno. La CI include una prova UDP con Java, Flyway e PostgreSQL. Restano la sua esecuzione Linux e la verifica dei profili e dei pin reali. [Procedura](OUF_PRIVILEGED_PIPELINE.md#rilascio-di-udp-e-ingestion)

## 21 novembre 2026 · sprint-03/12f2

Sulla base `5a5871eb` la fixture portabile verifica il delta Ingestion, la review di V21, il confronto della storia dopo il segnale e il ritorno al comando e all’ambiente del predecessore. La V21 sintetica ha aggiunto la colonna attesa in SQLite. La fixture Linux usa lo stesso SQL con Flyway e PostgreSQL. La sua esecuzione e la verifica sul target restano pendenti. [Procedura](OUF_PRIVILEGED_PIPELINE.md#argomenti-di-ingestion-e-verifica-di-v21)

## 21 novembre 2026 · sprint-03/14 · storia Semantic V12 e immagine V16

L’operatore ha riferito il disallineamento sulla testa 29. La prova portabile copre il plan per prefisso, il rollback dello script interrotto, la riconciliazione da storia e la verifica prima della firma. Il confronto con Flyway reale è nella CI nativa dell’esecutore. La prossima osservazione del database vivo spetta al plan dopo l’installazione e la configurazione del binding privato. [Procedura](OUF_PRIVILEGED_PIPELINE.md#migrazione-online-del-database-semantic)

## 21 novembre 2026 · sprint-03/17 · ritorno R3 dopo la firma della 30

La prova portabile concatena i forward dalla 27 alla 30. Il ritorno firma la 31 per il CID e l’immagine della 29 con worker acceso. L’installatore verifica i 23 binding del profilo esteso e conserva la compatibilità con i due profili precedenti. La testa in esercizio riferita dall’owner è la 29 nel run 44909669060. [Procedura e pin v31](OUF_PRIVILEGED_PIPELINE.md#rilascio-semantic-dalla-testa-29)

## 21 novembre 2026 · sprint-03/24 · stop R3 e successione dei moduli

Prova locale dello stop riuscito al secondo tentativo, della nuova review per deriva dello scope e del limite di tre collisioni. Due rilasci Onboarding sintetici hanno usato lo stesso pin iniziale e una chiave di fixture temporanea. La selezione del secondo predecessore ha verificato il completamento firmato del primo. [Dettagli](OUF_PRIVILEGED_PIPELINE.md#stop-r3-durante-il-rinnovo-e-successione-dei-moduli)

## 22 novembre 2026 · sprint-03/38 · annotazioni di approvazione

Le fixture offline dei sette workflow verificano titolo, fase, fatti pubblici, escape e troncamento. Il riepilogo conserva l’elenco completo. La verifica della pagina GitHub resta aperta. [Test dei client](../tests/test_release_approval.py)

## 22 novembre 2026 · sprint-03/38b · immagini nelle approvazioni dei moduli

Il task 38b completa il checkpoint 38 per i quattro moduli. Le prove offline confrontano gli ID pubblicati da `plan` e `apply` con il piano di rilascio, anche dopo un’interruzione e con il predecessore scelto dalla ricevuta firmata. Per ogni modulo il client mostra entrambi gli ID prima delle review di `apply` e `migrate`, rifiuta una coppia incompleta o malformata e segnala l’assenza dei campi negli esecutori precedenti. [Test dell’esecutore](../tests/test_module_release.py) · [Test del client](../tests/test_release_approval.py)

## 24 novembre 2026 · sprint-03/55j · secondo passaggio

Le fixture provano il DSN con spazio codificato `%20`, il blocco di un catalogo con overload inatteso prima del worker amministrativo e il rifiuto del batch con TTL incompleto. Un’interruzione tra registrazione e avvio riprende lo stesso CID. Entrambi i comandi richiedono una riga JSON con `status=VERIFIED`. Il client è verificato sui percorsi di rilascio e ripresa manuale. [PET](../tests/test_module_release_retention_032.py) · [Prove del workflow](../tests/test_release_approval.py)
## 25 novembre 2026 · sprint-03/63k · rinnovo del lease g3

Nelle fixture portabili il tick rileva la ricreazione di una tabella nello stesso boot e chiude il journal prima del rinnovo. La perdita del sigillo dopo il plan impedisce entrambe le richieste di start. La prova in netns è collegata al workflow Linux. [Contratto e prove A3](OUF_SEMANTIC_LEASE_KERNEL_G3.md)

## 25 novembre 2026 · sprint-03/63k-b · correzioni della review

Le prove A3-26/27 interrompono le pubblicazioni tra scrittura, rename e sync. A3-30 verifica la contesa sul lock durante entrambi i POST. A3-29 introduce una sostituzione dopo la verifica degli handle e richiede che la coppia ricreata resti vuota. La ricevuta Linux con nft reale è pendente. [Contratto e prove A3](OUF_SEMANTIC_LEASE_KERNEL_G3.md)

## 25 novembre 2026 · sprint-03/63k-c · ammissione Docker

A3-33 copre il plan g2 durante lo switch a g3. A3-34 copre testa, sigillo e contesa dei writer alla frontiera dei due POST. A3-35 interrompe il CAS del puntatore prima del sync della directory e verifica la ripresa di start e tick. La qualifica CI Linux resta aperta. [Contratto e prove A3](OUF_SEMANTIC_LEASE_KERNEL_G3.md)

## 27 novembre 2026 · sprint-03/63k-d · diniego parziale e contesa dell’emittente

A3-34 verifica il risultato su disco dopo il diniego sul secondo POST e la scadenza di ogni risposta dal rispettivo invio. La prova dell’emittente ripresenta a `execute` lo stesso digest dopo la contesa. La sonda C verifica i byte Git della consegna fissata e i due digest candidati nella worktree. La qualifica Linux D-082 resta aperta. [Contratto operate](OUF_SEMANTIC_PROVIDER_R3_OPERATE.md#azioni-e-traguardi)

## 27 novembre 2026 · sprint-03/63k-e · scadenze e replay g2

A3-34 conserva l’esito HTTP 204 o 503 arrivato a 0,1 s quando il secondo gate nega a 1,1 s. Con una finestra di 1 s il polling conferma l’osservazione a 0,99 s e conserva quella a 1,01 s nella diagnosi di timeout. Le fixture dei cinque replay g2 esercitano l’emittente e l’invio HTTP al socket Engine. [Prove temporali](../tests/test_semantic_lease_kernel_g3_tick.py) · [Replay g2](../tests/test_semantic_provider_r3_ceiling_lifecycle.py)

## 27 novembre 2026 · sprint-03/63k-f · prima emissione e CI dei replay g2

Il lock comune precede il claim anche alla prima emissione. La prova portabile verifica il ritentativo con catena assente o già presente. La prova Linux usa il flock del coordinatore e verifica la testa firmata e la ricevuta su disco dopo il rilascio. Il job `r3` seleziona anche i cinque replay g2. La ricevuta Linux D-082 resta da acquisire. [Prove dell’emittente](../tests/test_semantic_provider_operation_issuance.py) · [Workflow r3](../.github/workflows/semantic-provider-r3-issuance.yml)

## 25 novembre 2026 · sprint-03/60w · DN-L3-4, scelta B

La review del 60w attesta 9/9 PET verdi in `python:3.13-slim` come root. Le prove verificano l’ordine ACTIVE, export, ACTIVE, il digest dell’export e lo scarto della ricevuta in caso di conflitto o cambio di ETag. L’owner ha accettato il journal temporaneo di `HumanSession` accanto al JWT. Entrambi hanno modo 0600 nella stessa directory 0700, eliminata a fine comando. [Lettore](../scripts/read_installation_active.py) · [PET](../tests/test_installation_active_reader.py)

## 25 novembre 2026 · sprint-03/60w-b · correzioni della review del lettore ACTIVE

Il PET 08 verifica la chiave letterale del bundle. I nuovi PET 10–12 coprono il profilo senza host, SIGINT durante la rimozione del JWT e le risposte HTTP 200 malformate con bearer sentinella. Sono passati tutti gli 11 PET eseguibili su Windows con Python 3.12.14. Il PET 09 è stato saltato perché richiede Linux root. La suite aggiornata conta 12 PET. [Prove PET](../tests/test_installation_active_reader.py)

Esecuzione successiva in `python:3.13-slim` come root: 12/12 PET verdi, compreso il PET 09 con il vero `HumanSession`.

## 26 novembre 2026 · sprint-03/60w-c · polling automatico e diagnosi del lettore ACTIVE

Il lettore mostra URL e codice sul terminale e prosegue dopo la conferma nel browser. Nel PET 16, con intervallo di 7 secondi, il token endpoint riceve i poll a 7, 14 e 26 secondi dopo `authorization_pending` e `slow_down`. Il PET 17 verifica anche la scadenza prima del primo poll e durante il rallentamento. Su Windows con Python 3.12.12 sono passati 17 PET, con il solo PET 09 saltato perché richiede Linux root. Le risposte HTTP provengono da fixture in memoria. [Prove del lettore](../tests/test_installation_active_reader.py)

## 26 novembre 2026 · sprint-03/60w-c-b · retry e scadenza del device flow

Con il clock simulato, i PET 19–20 hanno riprodotto il retry al secondo 24 e l’ultimo poll al secondo 590 per una challenge valida 900 secondi. Dopo la correzione, HTTP 429 e 503 portano il retry al secondo 31, oppure al 39 con `Retry-After: 20`. La challenge in attesa scade al secondo 900 dopo l’ultimo poll al secondo 890. Su Windows sono passati 19 PET. Docker ha negato l’accesso al daemon prima dell’avvio del container richiesto per il PET 09.

## 26 novembre 2026 · sprint-03/60w-c-c · intervallo crescente e JSON del token endpoint

Il PET 21 ha riprodotto i poll ai secondi 600, 1200 e 1800. Dopo la correzione partono ai secondi 600, 1205 e 1815 e la challenge scade al secondo 1900. Il PET 22 verifica `LOGIN_FAILED:token` per HTTP 200 con JSON illeggibile e `LOGIN_FAILED:poll` per la stessa risposta con HTTP 400. Su Windows sono passati 21 PET e il PET 09 è stato saltato. La suite dedicata a `HumanSession` si è fermata all’import di `fcntl`. [Report](../report-60w-c-c.md)

## 26 novembre 2026 · sprint-03/60w-c-d · URL di verifica e corpi del token endpoint

Il PET 23 verifica il rifiuto della challenge prima di qualsiasi messaggio o poll quando la sentinella compare in uno dei due URL di verifica. Il PET 24 verifica `LOGIN_FAILED:token` per HTTP 200 con JSON non oggetto, byte non decodificabili, errore durante la lettura o corpo di 65.537 byte. Su Windows sono passati 23 PET e il PET 09 è stato saltato. La suite dedicata a `HumanSession` si è fermata all’import di `fcntl`. [Report](../report-60w-c-d.md)

## 1 dicembre 2026 · D-091 T2 · integrazione deploy

Il merge nella worktree conserva il ritorno MCP #135 con drenaggio e fence del writer e compone il rilascio T2 con fixture da 029 a 034. Le migrazioni dei moduli e i digest degli artefatti sono verifiche di integrazione nei rispettivi repository. [Procedura T2](OUF_MODULE_RELEASE.md#t2-d-091)
## 1 dicembre 2026 · sprint-03/63k · allineamento al lotto #239

I cinque conflitti sono risolti nella worktree. Il confronto con `origin/main` d? osservazione, piano e digest g2 identici sia a coorte quiescente sia nel recupero post-boot. La prova della finestra D-107 verifica zero POST se scade dopo il ripristino dei volatili. Le prove portabili g3 conservano il diniego parziale e il controllo del sigillo. Il replay g2 su Windows passa per ceiling v24, ceiling v26 e successore senza ceiling. Le teste 30 e 31 vanno in timeout durante la verifica delle firme. La diagnosi locale con budget esteso e riuso delle verifiche identiche nella fixture passa 5/5. Resta aperta la prova Linux con nft reale.

## 1 dicembre 2026 · sprint-03/63n · scenari g3 nel banco VM

La matrice ospitata include i tre casi R-058 e sei casi g3. Il banco confronta ricevute e letture SSH del primo boot, dell’inizio del secondo boot e dell’esito post. Le suite locali del banco, del kernel g3 e dei workflow VPS passano. Il primo giro VM dei nuovi casi è pendente. Il taglio nft prima del CAS del puntatore attende il 63l. [Guida](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3) · [Report](../report-63n.md)

## 1 dicembre 2026 · sprint-03/63l · transizione D-114

Il candidato locale aggiunge staging g3, CAS subordinato alla testa autenticata e restore diretto sul sigillo g2. Le prove portabili iniettano interruzioni nella pubblicazione della generazione e nel restore. La composizione g3 e il ciclo inverso N+2 restano da completare. [Report 63l](../report-63l.md)

## 1 dicembre 2026 · sprint-03/63l-c · ritorno D-080

La revisione locale collega composizione, issuer, supervisore e upgrade R3 alla transizione D-114. Il ritorno g2 mantiene la successione della catena e controlla il sigillo al CAS inverso. La CI include i tagli delle pubblicazioni e il ciclo portabile di esercizio, stop e riapertura con N+2. [Report 63l-c](../report-63l-c.md)

## 2 dicembre 2026 · sprint-03/63n-b · caduta fra nft e CAS

La matrice include il reset QMP prima del CAS del 63l. Le ricevute confrontano il puntatore g2 al secondo boot e il CAS completato con lo stesso claim, digest e N+1 firmata. I test portabili dell’harness passano. Le ricevute dei due boot della VM restano da acquisire. [Guida](OUF_G3_VM_QUALIFICATION.md#caduta-fra-nft-e-cas-del-puntatore)
## 2 dicembre 2026 · sprint-03/63l · triage CI della PR 242

Il candidato locale ripristina la risoluzione del wrapper durante il controllo di configurazione che precede la lettura delle epoche. Le fixture modellano il file di inibizione assente e il valore predefinito D-107 di `lease_transition`. Il workflow della migrazione richiede la storia completa per leggere gli input sigillati. Su Windows passano i cinque replay R3, le 94 prove g3, la lettura del blob storico e il confronto degli argomenti D-107 con i parser. La qualifica dei job Linux resta pendente.

## 2 dicembre 2026 · sprint-03/63n-d · regressioni del banco VM

Il banco legge la quiescenza del supervisore R3 e l’archivio del runner g3. Il gate Engine rilegge la testa STOP con journal QUIESCED e deve negare ogni POST. Il reset QMP del 63l usa la ricevuta pre conservata sull’host e la persistenza dei file del writer. Passano 18 test locali dell’harness. Il giro VM di questa revisione è pendente. [Report 63n-d](../report-63n-d.md)

## 2 dicembre 2026 · sprint-03/63n-e · sigilli R3 e sonda C

Il 63k-merge (`971db8ce`) ha integrato i controlli D-107 e g2/g3 nell’emittente e in `operate.py`. Il 63l-b (`1131b495`) ha introdotto lo staging e la verifica della generazione in `cli.py`, `migration.py`, `authorization.py`, `operate.py` e `upgrade.py`. Il 63l-c (`4457efbb`) ha aggiunto la composizione e la ripresa della transizione nell’emittente, in `cli.py`, `authorization.py`, `supersede_gate.py`, `compose.py`, `ingress_memo_overlay_v27.py`, `operate.py` e `upgrade.py`. Il 63l-d (`65dcaa74`) ha corretto i temporanei di firma, l’inibizione prima del piano e la verifica dell’upgrade nell’emittente, in `cli.py` e in `upgrade.py`. Il triage 63l (`18aef1af`) ha corretto la risoluzione del wrapper in `supersede_gate.py`.

Il 63n-d (`cde9a384`) propaga `OPERATION_NOT_OPERATE` dal gate Engine. Il suo blob LF di `operate.py` ha SHA-256 `4c9df2bc…`, mentre il sigillo rimandava al blob 63l-c (`e9a491ed…`). Aggiornata questa voce del manifest candidato. Il confronto dei 141 percorsi delle due consegne e del manifest ha confermato gli altri digest applicabili e i pin storici. Entrambi i test mirati passano sui blob LF di Git. [Manifest candidato](../tests/fixtures/r3-g3-candidate-source-sha256.json)

## 2 dicembre 2026 · sprint-03/88 · provenienza del trasporto dopo il merge

Il selettore convalida la PR unita con una lettura vincolata al repository quando la run CI omette il numero atteso. Le prove offline coprono l’associazione diretta, il recupero della PR unita, il diniego su pin diversi o provenienza non valida e il vincolo al commit testato per Java e Semantic. La suite dei moduli registra 81 test passati e 12 prove native saltate. [Test](../tests/test_module_release.py)

## 2 dicembre 2026 · sprint-03/88-b · legame tra run e PR nel fallback

La correzione della review Astra limita il fallback alla lista vuota e richiede il ramo della PR, una run creata entro il merge e l’associazione univoca tra SHA della testa e PR nel repository. La regressione respinge una run della PR 43 per il rilascio della 42, oltre ai casi di ramo diverso, run successiva al merge e seconda PR con la stessa testa. Le prove offline registrano 183 passaggi e 18 prove native saltate. [Test](../tests/test_module_release.py)

## 2 dicembre 2026 · sprint-03/88-c · univocità del ramo nel fallback

Il fallback elenca tutte le PR del ramo e richiede una sola corrispondenza con la PR attesa. Le regressioni respingono il riuso del ramo da una PR precedente chiusa senza merge sullo stesso SHA, una seconda PR anche con SHA diverso e le risposte paginate in entrambi i lettori. Passano 199 test offline e 24 prove native sono saltate. Nella suite dei moduli il timestamp gzip della fixture MCP è stato fissato in memoria dopo due errori intermittenti nel confronto degli archivi. [Test del selettore](../tests/test_module_release.py) · [Test dei lettori](../tests/test_module_release_transport_http.py)

## 2 dicembre 2026 ? sprint-03/63o ? consegna del sorgente g3 al pin

Il wrapper pubblica i blob LF in una directory root:root per commit e restituisce il binding del manifesto JSON. Al pin `adcd9d31` il calcolo locale copre 142 file. Passano otto test portabili di consegna e diciotto dell'harness. Il test di pubblicazione root e il nuovo passaggio nel caso VM del CAS richiedono Linux. Il blocco 02 ricava la lista per `sha256sum` dal manifesto dopo aver verificato il binding. [Contratto](OUF_SEMANTIC_LEASE_KERNEL_G3.md#consegna-del-sorgente-al-pin--63o)

## 2 dicembre 2026 · sprint-03/63o-b · correzioni della review

Il wrapper verifica l'indice e i contenuti di tutti i file tracciati al pin, rifiuta `assume-unchanged` e `skip-worktree` e controlla i componenti di `--repo` prima di risolvere il percorso. Il blocco 02 nel contratto verifica i file con il lettore JSON dopo il controllo del binding. [Contratto](OUF_SEMANTIC_LEASE_KERNEL_G3.md#blocco-02--verifica-della-consegna) · [Prove](../tests/test_r3_g3_delivery.py)

## 2 dicembre 2026 · sprint-03/63p · osservatore live g3

Il lettore collega la testa firmata, la selezione g3 e il runtime installato a Docker, cgroup v2, epoche e supervisore. La riconciliazione passa al processo figlio i descrittori dei lock già acquisiti. Lo scenario `g3/live-observer` verifica il JSON atteso e il diniego dopo la pubblicazione di STOP. La qualifica Linux del caso e la consegna operativa restano pendenti. [Contratto](OUF_SEMANTIC_LEASE_KERNEL_G3.md#riconciliazione)

## 2 dicembre 2026 · sprint-03/63p-b · correzioni della review

L'osservatore richiede il guard esplicito e rifiuta mount che possono nascondere le foglie cgroup. Il riconciliatore esegue i byte verificati e sigillati in memoria, con stdout su pipe. Il banco verifica il guard distinto sotto contesa e traccia gli effetti del plan. Le GET Docker con timeout e i temporanei del verificatore installato seguono il contratto esistente. Resta la prova nel guest Linux. [Banco VM](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3)

## 2 dicembre 2026 · sprint-03/63p-c · alias del socket Docker

Il tracciatore confronta `st_dev` e `st_ino` dei socket risolti. La regressione locale conta la GET aggiuntiva e il POST via alias Docker e fa fallire `planReadOnly` in entrambi i casi. La qualifica nel guest Linux resta pendente. [Banco VM](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3)

## 2 dicembre 2026 · sprint-03/63q · composizione input g3

Il composer verifica testa, claim, indice, selezione di boot, input volatile e foglie cgroup v2 prima di pubblicare i due JSON privati. Passano 8 test mirati del composer e 18 del banco locale. Il caso guest `g3/compose-site` e la prova sui binding VPS restano pendenti. [Comando e contratto](OUF_SEMANTIC_LEASE_KERNEL_MIGRATION.md#comporre-gli-input-privati-della-finestra)

## 2 dicembre 2026 · sprint-03/63q-b · correzioni dalla review

Il composer mantiene i lock non bloccanti CID, autorizzazioni e coordinatore fino alla pubblicazione. Esegue i binari verificati dai descrittori e pubblica nella directory già aperta. Verifica la closure g2, i comandi systemd caricati e la visibilità del cgroup host. Il caso `g3/compose-site` conta le richieste Engine e verifica scritture, contese e sostituzioni. Passano 100 test g3 e 18 del banco locale. La qualifica nel guest resta pendente. [Scenario VM](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3)

## 2 dicembre 2026 · sprint-03/63q-d · prefisso scrivibile systemd

Con `ProtectSystem=full`, il composer rifiuta `ReadWritePaths=/etc` e accetta `/etc/ouf` per la directory di generazione sottostante. Passano i 12 test locali del composer. La qualifica nel guest resta pendente.

## 2 dicembre 2026 · sprint-03/63r · input espliciti C per A4

Il candidato lega l'indice C all'acceptance della testa autenticata e il journal al runtime, alla selezione e al boot correnti. Il banco `g3/governed-stop` confronta il binding del journal prima e dopo il reboot. La prova VM a due boot e la finestra A4 sono pendenti. [Blocchi A4 g3](OUF_PLATFORM_REBOOT.md#a4-g3--sonda-c)

## 2 dicembre 2026 · sprint-03/63r-b · correzioni della review C

La sonda verifica sigillo, ammissione e membri vivi senza acquisire il lock comune. Al cambio di pubblicazione ripete il campione e il figlio rilegge il lease prima di iniziare. Il runbook A4 verifica la custodia della directory delle ricevute. `g3/governed-stop` esegue la CLI plan/apply sui due boot e controlla i dinieghi di indice e piano precedenti. La qualifica VM e A4 resta pendente. [Contratto sonda C](OUF_SEMANTIC_PROVIDER_C_PROBE.md)

## 2 dicembre 2026 · sprint-03/63r-c · verifica prima dell'invio HTTP

Il figlio rilegge nft nel namespace host entro il termine della richiesta. Le regressioni riproducono la scadenza dei membri durante l'attesa di N4 e durante la connessione, con le pubblicazioni g3 ferme e zero invii N4. I listati nft sono letti via pipe con limite e timeout. La prova VM resta pendente. [Contratto sonda C](OUF_SEMANTIC_PROVIDER_C_PROBE.md)

## 2 dicembre 2026 · integrazione del lotto g3

Ripristinate le quattro voci del registro e l'unione degli scenari. La consegna isolata carica le CLI dei quattro task e le dipendenze R3 dai 151 sorgenti sigillati. L'harness offline verifica la matrice di 12 casi e una sola preparazione della coorte per scenario. La qualifica Linux a due boot resta pendente. [Banco VM](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3)

## 2 dicembre 2026 · lotto g3 · scrivibilità del guard con ProtectSystem=strict

Il job VM `143360350923` si ferma all'asserzione sulla deriva del comando Docker. La regressione locale riproduce `SAFE_ABSOLUTE_PATH_REQUIRED` nel controllo precedente, quando il validatore dei percorsi di boot riceve `/` come prefisso protetto. Il composer confronta ora i prefissi di mount e il test copre la deroga su un discendente, il rifiuto di `ReadWritePaths=/` e il diniego `LOADED_BOOT_COMMAND_DRIFT` per `ExecStartPre=/usr/bin/true`. La nuova esecuzione nel guest è pendente. [Test](../tests/test_semantic_lease_kernel_g3_site_composer.py)


## 2 dicembre 2026 · driver finestra g3

Candidato locale 63s con piani approvati, ricevute atomiche e ritorni D-080.
Matrice VM aggiornata. Prove native sul pin e finestra operativa pendenti.
[Guida operatore](OUF_G3_WINDOW_DRIVER.md)

## 2 dicembre 2026 · sprint-03/63s-b · driver e staging nativo nel banco

Il manifesto 63o include il driver. Il caso `g3/window-native-stage` usa il
pin del banco per preparare consegna, composer, approvazione nft, stop R3 e
staging D-050, con reset prima dell'emissione. Resta da eseguire il caso nel
guest e integrare l'emissione, lo smoke, R2 e i due tagli richiesti.
[Banco VM](OUF_G3_VM_QUALIFICATION.md#driver-dalla-consegna-sigillata-fino-allo-staging-d-050)

## 2 dicembre 2026 · sprint-03/63s-c · review Astra sul driver g3

Il driver lega la baseline alla ricevuta approvata, verifica le ricevute
start/stop con l'esito del controller e ammette la ripianificazione quando
il diniego precede il claim. La ripresa D-080 registra `issue` dopo un cambio
di boot con claim, firma e testa verificati. Il banco aggiunge i controlli
su restore, rollover, custodia del launcher e firma incerta. La prova in
guest è pendente. [Test offline](../tests/test_g3_window_driver.py)

## 2 dicembre 2026 ? sprint-03/63s-d ? ripresa del driver nel banco g3

Il retry a fixture usa il predecessore del piano originale. L?epoca VM
registra journalSha256 come stringa, la chiusura include lease_transition
e il guard con filesystem protetto dispone di un?area temporanea privata.
Il caso firmato usa il claim dell?issuer consegnato e il percorso inverso
fino al finalize N+2. La qualifica nel guest, start/smoke inverso e la
ripresa dopo CAS avanti restano pendenti. [Banco VM](OUF_G3_VM_QUALIFICATION.md#driver-dalla-consegna-sigillata-fino-allo-staging-d-050)

## 2 dicembre 2026 · sprint-03/63s-e · R2 dopo reset fra CAS e upgrade

Il driver ferma il ramo avanti in `HELD` e qualifica R2 sotto i lock D-050.
Il piano inverso lega il guard del nuovo boot. Il banco aggiunge il reset
dopo CAS e completa start e smoke N+2 anche nel caso firmato del 63s-d.
Le ricevute guest restano pendenti. [Banco VM](OUF_G3_VM_QUALIFICATION.md#driver-dalla-consegna-sigillata-fino-allo-staging-d-050)

## 2 dicembre 2026 · sprint-03/63s-f · binding Docker dello stop nativo

I job della PR 251 su `dd3f03ad` si fermano al plan di stop con
`R3_DOCKER_RUNTIME_DRIFT`. Docker aveva registrato i CID con runtime
`runc`. Il banco registra ora il binario runc del guest come
`ouf-semantic-admitted-v2` e verifica il binding Docker delle ricevute e
del piano contro la preparazione e la baseline del guest. La nuova
esecuzione VM resta pendente. [Fixture e controllo](../tests/vm/g3/native_window.py)

## 2 dicembre 2026 · sprint-03/63s-g · timeout dello stop e sigillo candidato

I tre scenari nativi della PR 251 passano il plan su `7c67d02f` e scadono
dopo 90 secondi in apply. La fixture scriveva le epoche terminali sotto
`/etc` dal supervisore con `ProtectSystem=full`, impedendo anche la
successiva quiescenza. Il processo di fixture del runtime pubblica le
epoche dopo aver osservato i due CID usciti. Il supervisore pubblica la
quiescenza e `operate` verifica entrambi gli esiti. `apply stop` ha un
limite di 80 secondi e conserva le evidenze per la riconciliazione.
Il sigillo candidato include la CLI del ritorno R2 e il binding del binario
Python risolto. Il diniego `BROKER_LIVE_CREATED_STATE_DRIFT` è quello
atteso per la prima epoca nel test di coorte. La prova VM resta pendente.
[Fixture](../tests/vm/g3/native_window.py) · [Sigilli](../tests/fixtures/r3-g3-candidate-source-sha256.json)

## 2 dicembre 2026 · sprint-03/63s-h · primo status del banco

Su `e6aee45c` il wrapper del banco rifiuta `budget_seconds` prima di
leggere la ricevuta e la CLI restituisce `WINDOW_EVIDENCE_TYPEERROR`.
Il wrapper inoltra ora il budget. Il driver valida l'oggetto JSON, i
timestamp interi e il tipo dell'eventuale `stateParent`. I test riproducono
il TypeError e il diniego prima della correzione. Con la `window.json`
generata dal banco, il primo `status` simulato restituisce `READY` con
`next=preflight` e codice 0. La prova nel guest resta pendente.
[Test del banco](../tests/test_g3_vm_harness.py) · [Test del driver](../tests/test_g3_window_driver.py)

## 2 dicembre 2026 · sprint-03/63s-i · set nft dopo lo staging nativo

Su `df37cf9a` i casi `window-native-signed` e `window-reboot-post-cas`
falliscono `A3-VM-G3-PRECONDITION` prima dell'emissione. Lo staging nativo
e il 63l usano una fixture a un flusso. Il profilo v25 dei due casi prepara
due set provider per famiglia, entrambi vuoti. Il banco ora ricava il numero
dei set dal kernel g2 iniziale, verifica entrambe le famiglie allo staging,
al reboot e al ritorno e registra nel journal iniziale gli indirizzi di
entrambi i flussi. La regressione offline passa. La verifica in VM resta
pendente. [Fixture](../tests/vm/g3/native_window.py) · [Test](../tests/test_g3_vm_harness.py)

## 2 dicembre 2026 · sprint-03/63s-j · review finale del driver

R2 riscontra l'epoca terminale di ciascun CID dalla ricevuta di stop
sotto i lock D-050. Sul secondo boot g3, un R2 ancora senza N+2 resta
`HELD`. Se unit, wrapper N+1 e risultato nativo sono già pubblicati,
il driver verifica guard e ricevuta e registra l'upgrade con il digest
già approvato. `apply` senza piano lascia assente la directory di
custodia. Le regressioni offline coprono i quattro casi. La qualifica
nel guest resta aperta per il lifecycle R3 reale.
[Driver](../tests/test_g3_window_driver.py) · [Epoche](../tests/test_semantic_provider_r3_upgrade.py) · [Banco VM](OUF_G3_VM_QUALIFICATION.md)

## 2 dicembre 2026 · sprint-03/63s-k · scenario lifecycle ammesso

Il nuovo caso usa il driver consegnato per stop entro 80 s, ritorno R1 e
smoke HTTPS. Verifica sui due CID le epoche del runtime e lo stato del
broker, e rilegge quiescenza e riattivazione dalla stessa invocazione del
supervisore v2. La matrice lo espone su un runner dedicato. Resta da
commissionare la base Debian con ammissione OCI/rootfs D-042/D-047 e peer
locali. La prova in VM resta aperta.
[Banco live](OUF_G3_VM_QUALIFICATION.md#ciclo-di-vita-ammesso-e-ritorno-r1)

## 2 dicembre 2026 · sprint-03/63s-l · matrice ospitata e readback N+2

Il workflow torna a usare solo `ubuntu-24.04`. Il caso lifecycle resta
locale, senza runner in CI. Sul merge CI `2c06bb72` della PR 251, con
testa `a51fb0e2`, entrambi i ritorni R2 hanno raggiunto l'upgrade e
fallito con `R3_SUPERVISOR_READBACK_TIMEOUT`. Il fix parte da `ca2022e8`.
L'unità aggiornata nel guest ora pubblica il readback di fixture per N+2.
Le ricevute guest restano pendenti. Il lifecycle e il readback del
supervisore reale rientrano nella finestra VPS stop → R1.
[Banco VM](OUF_G3_VM_QUALIFICATION.md#ciclo-di-vita-ammesso-e-ritorno-r1)

## 2 dicembre 2026 · sprint-03/63s-m · readback dello start N+2

La run manuale 46926310147 su `14ed16ae` passa 34 casi su 36. Entrambi
i ritorni R2 arrivano a `apply start` e il watchdog scade a 90 s prima
dello smoke. Il publisher R2 ora scrive le evidenze dopo le due risposte
Docker 204 e a lock di ammissione rilasciato. Il poll originale applica
i controlli R3. I limiti sono 100 s per il driver, 115 s per il watchdog
guest e 300 s per la fase R2. Le verifiche offline passano. Restano la
riesecuzione VM e la qualifica VPS del lifecycle reale.
[Fixture](../tests/vm/g3/window_start.py) · [Banco VM](OUF_G3_VM_QUALIFICATION.md)

## 2 dicembre 2026 · sprint-03/63s-n · finalize R2 nel banco di fixture

La run 46931281173 su `93767791` passa 34 casi su 36. I due R2
terminano lo start con `HELD R3_READBACK_TIMEOUT`. Il banco aggiornato
conclude i due casi al finalize N+2, verifica g2, fence rimosso e CID
fermi, e richiede `READY` con `next=start` e zero claim di start.
La regressione offline verifica due POST accettati dall'Engine di
fixture e lo stesso timeout entro budget. Restano le nuove ricevute VM
e le prove di lifecycle con runtime ammesso.
[Banco VM](OUF_G3_VM_QUALIFICATION.md)

## 2 dicembre 2026 · sprint-03/63s-o · modalità di qualifica stop→R1

Il driver lega `qualification-stop-r1` al digest della finestra. Plan e
apply rifiutano i passi di migrazione e i ritorni R2/R3. La selezione R1 e
lo start rileggono lo stop e il suo piano e richiedono lo stesso boot anche
in modalità `g3`. Passano 66 test offline, incluso il caso di fixture
attraverso la CLI con rifiuto di `plan stage` e completamento sulla stessa
N/g2. Un test di custodia Linux è saltato su Windows. Restano l'esecuzione
nel guest e la prova VPS.
[Guida operatore](OUF_G3_WINDOW_DRIVER.md#prova-di-qualifica-stopr1)

## 2 dicembre 2026 · sprint-03/63s-p · perimetro della riconvalida R1

La run 46934790657 su `ba12eb36` ferma `g3/window-native-stage` dopo il
reboot con `R1_STOP_BOOT_CHANGED` in `status`. In modalità `g3`, `status`
usa il boot registrato per omettere R1 e mostra `READY` con `next=issue`
dopo lo staging. La selezione R1 e il relativo start rileggono lo stop e
il piano. In qualifica il cambio di boot produce `HELD` con evidenze prima
della selezione e prima dello start. Passano 68 test offline, con un test
di custodia Linux saltato. La riesecuzione nel guest è pendente.

## 2 dicembre 2026 · sprint-03/63s-q · cambio di boot prima della selezione R1

Con `stopped=false` dopo il reboot, la regressione su `1971fb0b` osserva
`READY` con `next=return`. Il driver aggiornato verifica lo stop anche
quando la rotta è assente e risponde `HELD R1_STOP_BOOT_CHANGED` con la
ricevuta dello stop e il frame live. La verifica aggiuntiva riguarda
`qualification-stop-r1`. Passano 197 test G3 offline, con 10 skip su
Windows. [Regressione](../tests/test_g3_window_driver.py)
## 2 dicembre 2026 · D-091 T2 · retention MCP B-1

Il ramo MCP T2 conferma il sottocomando `migrate-analysis-retention-032`. Deploy usa la fase `mcp-retention-admin-032` e la ricevuta `retention-admin-032.json`. La prova offline con uscita non zero e `UNVERIFIED` conserva il worker nel journal e blocca il batch. Passano 78 test offline tra retention, client di approvazione, configurazione, T2 e guasti di lettura. La matrice dei guasti dell’esecutore copre 437 letture iniettate. [Procedura T2](OUF_MODULE_RELEASE.md#t2-d-091)

## 2 dicembre 2026 · D-091 T2 · correzioni review B-1-b

Ripristinato il caso `HELD` accanto a `UNVERIFIED`. La prova di parità inietta il guasto di lettura del catalogo nella fase amministrativa e nel batch, confronta i diagnostici con l’esecutore di riferimento e verifica la ripresa. Il controllo dei worker per `apply`, `migrate` e `rollback` usa le fasi correnti 032 e batch. Le evidenze locali di preparazione T2 non attestano worker 019 registrati in esercizio. [Test di parità](../tests/test_module_release_no_delta.py) · [Test retention](../tests/test_module_release_retention_032.py)

Passano offline 117 test di retention, parità, configurazione, T2 e approvazione. Una prova richiede `flock` su Linux ed è saltata su Windows. La verifica del catalogo copre quattro letture iniettate fra i due esecutori.

## 3 dicembre 2026 · parità T2 e driver g3

Il job `native` sul merge `4686a068` segnala hunk di lunghezza diversa in
cinque file del driver. I cinque blob prima della PR #251 coincidono con
quelli del riferimento T2 `119a2f31`. Il controllo usa il blob del merge
per ciascuno di quei cinque file e applica la stessa regola anche a un
ripristino integrale alla versione T2. [Test di parità](../tests/test_module_release_no_delta.py)

## Sprint 03/63s-r · eseguibili grandi nel driver g3

La dimensione di Docker rilevata sul VPS superava il limite di 32 MiB del
kernel di lease. Le verifiche del driver, del composer e dell'observer usano
il verificatore del composer, con SHA-256 a blocchi e limite di 256 MiB
per gli eseguibili. Il kernel sigillato è preservato. Il caso
`g3/window-native-stage` prepara il client Docker del guest con almeno
47.253.935 byte e registra la dimensione. Passano le verifiche offline di
custodia, invocazione, parità T2 e sigilli di consegna. L'esecuzione VM
è pendente.

## Sprint 03/63s-r-b · correzioni della review Astra

Il driver copia e verifica gli eseguibili a blocchi, quindi sigilla la
copia prima dell'invocazione. L'observer eredita il descrittore
dell'interprete Python verificato. Il composer e l'invocazione condividono
il controllo del launcher con limite di 32 MiB. Il banco attribuisce le
scritture temporanee agli eseguibili su descrittore usando il dispositivo
e l'inode osservati da `strace`. Le regressioni offline verificano il
limite condiviso e il rifiuto di `argv[0]` contraffatto. Le prove Linux
della modifica in-place e della sostituzione di Python, insieme alla
qualifica nel guest, restano pendenti.

## Sprint 03/63s-r-c · identità dell'eseguibile nella traccia

Il banco trattiene i descrittori dei lettori ammessi durante la prova.
Le scritture sullo spool richiedono un'identità associata all'`exec` dalle
evidenze del descrittore. Un `exec` su percorso privo di tale evidenza
risulta inatteso anche dopo la sostituzione del file o dopo un precedente
`exec` ammesso nello stesso processo. La regressione offline riproduce
il falso positivo su `a65c6ec5` e passa con la correzione. La qualifica
nel guest resta pendente.

## Sprint 03/63s-r-d · fixture Linux dell'observer

Il job `r058/c` su `af29fe30` si ferma nella suite dell'observer con
`BOUND_FILE_CUSTODY_REQUIRED` dopo che l'hash iniziale ha già verificato
la proprietà del file. Il diniego è compatibile con un mount `noexec` su
`/run`. La fixture ora usa `/root` e verifica il flag del mount. Il test
mantiene la prova dell'`exec` dal descrittore e il controllo del cambio
d'identità. Su Windows passano 28 test tra observer e composer con 5 prove
native saltate. Riesecuzione Linux pendente.
## 3 dicembre 2026 · task-89 · stop R3 parziale

Il candidato locale vincola il dispatch di compensazione al `failure-stop.claim` del run 47090705786, alla testa 38 e ai due CID dell'epoca 41. L'apply approvato ferma il solo adapter se ancora vivo. La ricevuta richiede la coppia ferma e la quiescenza verificata. La riconciliazione in esercizio resta pendente. [Procedura di ritorno](PROCEDURE_RILASCIO.md#semantic-t2--riconciliare-lo-stop-parziale-prima-del-ritorno)

## 3 dicembre 2026 · task-89-b · parità T2 della compensazione

Gli helper in coda ai quattro moduli Python mantengono le sostituzioni a righe pari nei punti di aggancio. Passano `DEP_58LO_03` sugli hunk, `DEP_58QB_06` sulla riga pubblica di errore e gli otto casi di compensazione. [Test di parità](../tests/test_module_release_no_delta.py) · [Test di compensazione](../tests/test_privileged_executor_compensation.py)

## 3 dicembre 2026 · task-89-c · correzioni della review Astra

Le 15 prove offline di compensazione includono il supervisore inattivo con journal `WAITING`, il cambio di epoca di ciascun CID fra riconciliazione, plan e apply del ritorno e il nuovo piano dopo una collisione con zero richieste Docker. Il candidato conserva il claim superato e blocca nuovi stop per i claim con esito incerto. [Test di compensazione](../tests/test_privileged_executor_compensation.py)

## 3 dicembre 2026 · task-89-d · nomi nel journal di interruzione

Il candidato locale ripristina `execute_phase` e la closure `accept` nel metodo originale. La matrice revisionata passa per 17 test, inclusi i sette casi A2 segnalati dal job native. Il caso con Engine isolato richiede l'attivazione esplicita della fixture. [Test della matrice](../tests/test_interruption_matrix.py)

Su Windows passano anche 41 test di parità T2 e 130 test dell'esecutore, inclusa la compensazione. Le due suite saltano rispettivamente un test e sette test. [Test di parità](../tests/test_module_release_no_delta.py) · [Test di compensazione](../tests/test_privileged_executor_compensation.py)

## 3 dicembre 2026 · task-89-e · tabelle residue del southbound

Nel run 47128840894 il plan ha rilevato entrambe le tabelle southbound con CID `exited`, epoca 41 `FAILED` e lease `QUIESCED/false`. Il candidato lega il residuo alla preparazione autenticata sotto la testa 38 e alla coppia di tabelle registrata, senza membri. `operate` attende la chiusura dell’adapter, verifica di nuovo il residuo sotto i lock R3 e usa il rollback del proprietario preexec. Il `RECONCILED` richiede entrambe le coppie assenti. Restano il pin di consegna di `stop-38` e la prova in esercizio. [Candidato R3](../tools/semantic_provider_r3/operate.py) · [Prove](../tests/test_semantic_provider_r3_operate.py)

## 3 dicembre 2026 · task-89-f · stato ammesso per lo stop con residui

Il candidato locale qualifica il guasto solo con il diniego `prepare` per `COMMON_LOCK_TIMEOUT` del southbound all’epoca 41 e richiede le tabelle `inet` e `bridge` dell’adapter ancora vivo. Le regressioni esercitano il lettore delle ricevute e le coppie di tabelle mancanti. La rigenerazione offline di prova ha verificato 138 sorgenti e la sintassi Bash. Il book definitivo dipende dal commit sorgente approvato. [Controllo R3](../tools/semantic_provider_r3/operate.py) · [Regressioni](../tests/test_semantic_provider_r3_operate.py)

## 3 dicembre 2026 · distinta dei wrapper R3 su c80ae973

I wrapper `r3-issue-v40.sh` e `r3-upgrade-v40.sh` condividono il pin e i 138 digest verificati del book `stop-38`. Il book copiato conserva il suo SHA-256. Passano `test_r3_runbooks.py` (5 test), `test_vps_workflows_manual_only.py` (8 test) e `bash -n` sui tre wrapper. Il profilo A2 attende il binding di `stop-38`. [Test dei wrapper](../tests/test_r3_runbooks.py)

## 3 dicembre 2026 · distinta dell'autostart R3 su c80ae973

Ricalcolati 11 digest dell'installer a partire dai blob Git di `c80ae973`. La distinta copre 140 file e l'unità systemd ha una verifica separata. Il book `stop-38` conserva lo SHA-256 `699d9cfb…`. [Test dell'autostart](../tests/test_semantic_provider_r3_autostart.py)

## 3 dicembre 2026 · chiusura degli import g3 nei wrapper R3

Il plan `stop-38` su `c80ae973` si è fermato nel ramo nft di `operate.command` per un import g3 assente dalla consegna. Il candidato su `f45eb19d` aggiunge 13 blob alla distinta comune, ricavata dagli import dei sorgenti fissati. La verifica offline trova l'omissione nella distinta precedente e raggiunge `read_output` con nft simulato nella consegna nuova. Passano 74 test delle tre suite R3, con un caso netns riservato a Linux, gli otto test dei workflow manuali e `bash -n` sui quattro wrapper. [Generatore](../scripts/gen_r3_runbook_delivery.py) · [Test dei wrapper](../tests/test_r3_runbooks.py)

## 6 dicembre 2026 · procedura di attivazione Semantic T2

Verificati in locale i 13 binding dei book con profilo sintetico e i quattro
pin SHA-256 pubblicati nel merge #283. La procedura per il 7 dicembre documenta
profilo A2, preflight, avanzamento 41 e ritorno 42. GO e accettazione sul VPS
restano da acquisire. [Procedura operatore](OUF_SEMANTIC_T2_ACTIVATION_20261207.md)

## 6 dicembre 2026 · R-050 · preflight e confronto Gateway

Il lettore non interattivo salva l'export APISIX in custodia root `0600`.
Il confronto verifica la catena tra `APPLIED`, snapshot, ZIP e readback.
Passano 15 test su fixture, inclusi digest errato, deriva delle rotte e
risposte sensibili. Rimane il confronto con il readback del VPS.
[Procedura](PROCEDURE_RILASCIO.md#25-chiudere-r-050-sulla-linea-3)

## 6 dicembre 2026 · PR #289 · terza review del riavvio

Le regressioni portabili riproducono `READINESS_NOT_UP` dopo la rotazione dei log
e `RELEASE_JOURNAL_UNVERIFIED` con il journal compatto. Il candidato riusa la
prova per CID e `StartedAt` e legge `Image` dal predecessore. Entrambe le prove
passano con la correzione. La verifica con Docker Linux resta pendente.
[Prove del riavvio](../tests/test_platform_restart.py)

## 6 dicembre 2026 · PR #290 · regressioni G3 e comando V5

La prova locale controlla la readiness di systemd, la scelta del backend e le due
invocazioni documentate. Passano 72 test G3 e sette test V5, con un caso G3 riservato
a Linux saltato. La prova degli scenari nella VM resta pendente.
[Test del banco](../tests/test_g3_vm_harness.py) · [Registro](../releases/storage-functional-status-20261107.json)

## 6 dicembre 2026 · PR #290 · allineamento al G3 della PR #289

Il candidato locale riprende il banco e le sue regressioni da `d6d8efc8`, verde
nel run `47710221103`. V5 usa `reboot` per il setup e `verify` insieme a
`check-engine.py` per le letture manuali del motore di sito. Passano 73 test G3
con uno skip e 8 test V5, compresa la verifica dei comandi del runbook.
La qualifica in VM del candidato resta pendente.
[Runbook V5](OUF_VLINE_ACTIVATION_20261206.md#preflight-in-sola-lettura) · [Registro](../releases/storage-functional-status-20261107.json)

## 7 dicembre 2026 · D4 Gateway T2 · scrittura di gruppo sullo store

Preparato il candidato locale con verifica delle impostazioni systemd e
ritorno alla preimmagine. La qualifica sul nodo Linux resta pendente.
[Procedura](OUF_GATEWAY_OPERATIONS_STORE_GROUP_WRITE_20261207.md) · [Registro](../releases/storage-functional-status-20261107.json)

## 7 dicembre 2026 · finestra R3 per la grammatica Gateway #152

La consegna locale aggiunge l'andata adapter 42 e il ritorno 43 dalla 41
Semantic T2. I book e i pin T2 della 42 restano nello storico. La build
attende la conferma della testa Gateway. La qualifica G3 in VM e il preflight
di sito restano aperti. [Procedura](OUF_R3_ADAPTER_GRAMMAR_WINDOW_20261207.md)

## 7 dicembre 2026 · aggiornamento dei pin R3 per Gateway #152

Il candidato v42 fissa Gateway `25b72ca50bda2659dfecffc6f90cd2ffb874081f`.
Il delta completo della PR determina i due override runtime. Passano sui
blob fissati 117 test v42 e 44 test storici v40. La conferma della testa
remota, la prova in immagine e la qualifica G3 in VM restano pendenti.
[Procedura](OUF_R3_ADAPTER_GRAMMAR_WINDOW_20261207.md)

## 7 dicembre 2026 — Quota D-107 dopo l’andata adapter

Il porting locale riusa i due commit quota della PR #299 e fissa l’origine
sulla 42 della finestra Gateway #152. La 43 seleziona il southbound quota e
la 44 riusa il southbound e l’acceptance della 42. A2 conserva i ruoli della
finestra adapter e aggiunge i book quota sigillati. Restano da qualificare
le prove Linux, VM e native dell’intera finestra. [Report](OUF_D107_V42_REPORT.md)

## 8 dicembre 2026 · adozione A2 di una testa R3 avanzata

Il candidato locale lega al digest approvato la catena firmata, gli indici
dei passaggi adapter o quota e il peer Semantic in esercizio. Dopo l'apply
la ricevuta privata A2 abilita il rilascio dalla testa verificata. I book
storici 41/42 si ricostruiscono dai blob pubblicati. Restano la qualifica
nel guest G3 e il preflight di sito. [Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

## 8 dicembre 2026 · correzioni della review Semantic T2

L'adozione riusa il confronto del runtime D-115 e la verifica distaccata
dell'acceptance B1. Il ritorno richiede la ricevuta N+1 con CID, indice e
digest firmato della stessa finestra. A2 archivia la N+2 come nuova base
applicativa dopo la sonda C. L'installer lega l'immagine al sito della
coppia configurata più recente. Nelle dieci suite del giro 2 passano
370 casi, con 14 skip. [Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

## 8 dicembre 2026 · mandato D-115 all'emissione

L'adozione usa l'`issuedAt` firmato di ciascuna acceptance per verificare
il mandato storico. Il controller D-115 live usa l'orologio corrente.
Le fixture con ledger e firme Ed25519 coprono scadenza, validità e revoca.
Un test A2 copre il rifiuto dell'immagine difforme prima dello stop.
Nelle dieci suite del giro 2 passano 375 test, con 14 skip.
[Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

## 8 dicembre 2026 · ripristino del modulo sigillato dei mandati

`mandates.py` coincide byte per byte con `fca9eb25`. Il book T2
verifica entrambe le acceptance D-115 all'emissione con il ledger e
l'autenticatore pubblici, respingendo anche un'emissione futura o una
modifica del ledger durante la verifica. Le 22 prove della suite
`test_semantic_t2_any_origin` passano. La selezione estesa delle regressioni
chiude con 411 prove superate e 41 skip, dopo il rilancio del caso workflow
con PyYAML locale. Passano i contratti della sonda C, owner v2, renewal e
v5.1. Le prove native Linux restano fuori dalla verifica locale.
Il coordinatore rigenera i book 43/44 dopo il commit sorgente.
[Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

## 8 dicembre 2026 · correzioni CI della PR #307

Il lock A2 torna alla riga 54 e il test di parità del messaggio pubblico
passa. In G3 la VM 24 si fermava all'import di `mandate` perché il preflight
non copiava la libreria A2 già inclusa nel pacchetto. La VM 25 si fermava
in `prepare` perché il book passava un `Path` al validatore della custodia.
Il preflight ora copia la libreria per il caso forward e il book passa la
stringa del sito al validatore esistente. Passano il test locale della
copia e degli import isolati, la suite del harness G3 e quella Semantic
T2 any-origin. La suite no-delta conferma anche la parità del messaggio
JSON malformato. Restano i quattro fallimenti di `DEP_58LO_03` già
presenti nella CI e la qualifica completa nei due guest.

## 8 dicembre 2026 · parità A2 e pin del socket G3

`DEP_58LO_03` passa su `fca9eb25`. I quattro scarti del run della
PR #307 seguivano modifiche della PR alle posizioni protette. Il candidato
rispetta i riferimenti già fissati dal test. Le VM 24 e 25 hanno rifiutato
il sito per il percorso Docker della fixture, durante adozione e prepare
rispettivamente. Il sito ora usa il percorso pubblicato dall'ingress.
Passano parità no-delta (41, uno skip Linux), Semantic T2 (23) e
harness G3 (76, uno skip Linux). La qualifica dei due guest resta pendente.

## 8 dicembre 2026 · parità del journal A2

Il tracciatore delle interruzioni registrava `pipeline.publish_closure`
al posto di `pipeline.Cutover.retire` per i marker `completed-forward` e
`last-closed`. `Cutover.retire` torna a pubblicare i record nello stesso
ordine. Passano `DEP_58LO_03` e le 18 prove portabili della matrice su
Windows. Il caso con Engine isolato resta da eseguire su Linux.
Passano anche no-delta, Semantic T2 any-origin e il harness G3.
Il test V-Line del blocco `apply` trova un argomento `n` in più per il
`\n` letterale già presente nella procedura di rilascio a `d4cfe617`.

## 8 dicembre 2026 · adozione A2 della testa 42

Il preflight di sito ha rifiutato il pin storico del journal vivo del
coordinatore. Il candidato valida il journal corrente in custodia, con
binding dell'owner e flag coerenti in `QUIESCED` o `LEASE_READY`. La
ricomposizione verifica ancora il payload firmato e gli hash degli ingressi
immutabili. Il caso G3 forward riprende il pin precedente al rinnovo sul
percorso vivo. Restano la rigenerazione dei book 43/44 e il preflight con la
nuova consegna.

Su Windows passano any-origin (26), matrice di interruzione (18, uno skip
Linux), harness G3 (76, uno skip Linux) e book Semantic T2 (5). La corsa
no-delta ha dato 40 passaggi, uno skip Linux e un errore
`DEP_58LO_03` sul primo diff. Il controllo delle righe protette passa
nella riesecuzione sul diff corretto. La prova del guest G3 resta pendente.

## 8 dicembre 2026 · R-081 / D-129

Il candidato locale A2 attende le pubblicazioni del lease quando il
preflight intercetta un rinnovo. Un rifiuto dello stop prima degli effetti
consente la rilettura del piano entro la sostanza approvata. Il dispatch
successivo verifica la ricevuta a zero effetti e ottiene la propria
approvazione. La procedura registra anche il riuso della ricevuta di
installazione come base A2 e il binding del flag del lotto Semantic al
CREATE e all'impronta R3. [Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

Il giro 2 vincola al piano T2 anche la ricevuta di ammissione dell'immagine
per la ripartenza dopo uno stop senza effetti. La finestra di attesa
comprende il processo di osservazione e conserva le diagnosi native
estranee al rinnovo. Il confronto dello stop esclude il contatore orario
del supervisore. La preparazione da ricevuta verifica il descrittore del
profilo installato e pubblica il solo stato di preparazione.

## 8 dicembre 2026 · R-081 / D-129 · Giro 3

Il preflight ritenta entro la finestra A2 anche quando G3 ripubblica lo
stesso documento `LEASE_READY`. Se la finestra scade, emerge l'ultima
diagnosi nativa di rinnovo osservata. Due regressioni offline coprono
il successo con letture identiche e la scadenza con errore persistente.

## 9 dicembre 2026 · R-081 / D-129 · Giro 4

Il candidato lega il ritiro del ritorno #79 e l'ammissione 44/45 di
Semantic #81 al digest di un solo plan A2. Il book #79 conserva la
provenienza della 43 per la sonda C e la ripresa prima della firma. Il
render dal sorgente fissato riproduce i wrapper 44 e aggiunge quelli 45.
Restano la review della testa finale, l'allineamento del kit privato e
la prova su sito. [Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ritirare-il-ritorno-79-e-ammettere-4445-per-81)

## 10 dicembre 2026 ? D-104 / D-131

Portato il delta del listener dalla PR Deploy #256. Il candidato verifica
le configurazioni effettive di tutte le repliche D-091 oppure una ricevuta
d?assenza legata al piano di laboratorio. La finestra richiede una nuova
lettura prima dell?apertura MCP?Gateway. La prova sul VPS e i due giri
CSV D-129 restano da eseguire. [Procedura](OUF_D131_AUTHORITY_ABSENCE.md)

## 10 dicembre 2026 · D-104 · Deploy #312 B-2

Il candidato fix4 applica e verifica le tabelle `inet` e `bridge` per ogni
ricevente. Il ripristino dopo un errore di apertura riapplica la coppia in
modalità di diniego. La verifica locale copre IPv4, IPv6 e il rifiuto di
una coppia incoerente. La prova di diniego sul sito resta al kit #18.
[Runbook D-104](OUF_D104_MANDATE_INSTALLATION.md#acl-dei-due-ricevitori)

## 9 dicembre 2026 · contratto di rilascio MCP D-129

Il candidato ammette dalla 029 le migrazioni 030/031 di MCP #143 con i
checksum del kit e usa la review dell'esecutore per attivare i job di
retention. T2 conserva l'obbligo del profilo amministrativo. D-126 rinvia
T2 a dopo l'E2E. La ripresa richiede migrazioni rinumerate sopra D-129.
La review del kit e l'applicazione restano pendenti.
[Contratto operativo](OUF_MODULE_RELEASE.md#mcp-d-129)

## 10 dicembre 2026 · R-081 / D-129 · Timeout della sonda C

Nel run `48495664594` il preflight della sonda C è scaduto nella
finestra di rinnovo. Il correttivo locale usa `r3ObservationSeconds`
per ogni osservazione nativa e riserva `r3RenewalWaitSeconds` all'attesa
di `LEASE_READY` e ai nuovi tentativi. La verifica sul runtime R3
resta pendente. [Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ripartire-dopo-uno-stop-senza-effetti)

## 10 dicembre 2026 · Ripristino del checkout sui runner self-hosted

Nel run `48527519377` il checkout completo ha ereditato la configurazione
parziale del runner e il trasporto MCP si è fermato all'import di `tools`.
Il candidato locale disabilita il checkout parziale dopo 77 checkout
completi, inclusi quattro checkout in sottodirectory, e verifica i percorsi
necessari. Un errore di Git o un percorso mancante produce
`HELD RUNNER_SPARSE_CHECKOUT`. La verifica sul runner resta pendente.

Workflow aggiornati in `.github/workflows/`

- `acquisition-artifact-transport.yml`
- `acquisition-redaction-artifact-transport.yml`
- `application-runtime-input-preparation.yml`
- `candidate-public-roots.yml`
- `chat-only-recovery-delivery.yml`
- `chat-only-recovery-installed-read.yml`
- `chat-recovery-effective-flags-read.yml`
- `chat-recovery-executor-delivery.yml`
- `chat-recovery-image-custody.yml`
- `chat-recovery-migration-contract.yml`
- `cloud-admission-policy-diagnosis.yml`
- `csv-functional-stage3-read.yml`
- `current-r12-custody-read.yml`
- `discovery-installation-bindings.yml`
- `discovery-operational-access.yml`
- `discovery-packaged-flyway-recovery.yml`
- `discovery-release-plan.yml`
- `discovery-rollout-topology-read.yml`
- `discovery-spring-startup-recovery.yml`
- `durable-v11-target-stage.yml`
- `gateway-release.yml`
- `java-module-artifact-transport.yml`
- `linked-property-config-read.yml`
- `linked-property-migration-read.yml`
- `linked-property-runtime-read.yml`
- `mcp-release-artifact-transport.yml`
- `mounted-configuration-custody-read.yml`
- `onboarding-release-artifact-transport.yml`
- `post-host-network-native-read.yml`
- `preboot-dns-shape-read.yml`
- `provider-role-accounts.yml`
- `provider-role-artifact-plan.yml`
- `provider-v2-admission-manifest-reader.yml`
- `provider-v2-creation-topology.yml`
- `provider-v2-frame-context-read.yml`
- `provider-v2-image-rootfs.yml`
- `provider-v2-network-collisions.yml`
- `provider-v2-network-declarations.yml`
- `provider-v2-network-handover.yml`
- `provider-v2-semantic-peer-port.yml`
- `provider-v2-target-routing-metadata.yml`
- `r12-public-service-read.yml`
- `r3-v40-adapter-transport.yml`
- `release-readiness.yml`
- `remediated-discovery-release-plan.yml`
- `remediated-discovery-target-stage.yml`
- `replacement-configuration-composition.yml`
- `resilient-worker-target-intake.yml`
- `retained-network-allocation-read.yml`
- `retained-network-dependencies-read.yml`
- `retained-udp-startup-read.yml`
- `semantic-current-cutover-host.yml`
- `semantic-current-cutover-inputs-target.yml`
- `semantic-current-r9-transition-read.yml`
- `semantic-database-cutover-metadata.yml`
- `semantic-release-artifact-transport.yml`
- `semantic-replacement-configuration.yml`
- `semantic-smoke-quiescence.yml`
- `semantic-target-backup.yml`
- `semantic-workload-custody-stage.yml`
- `signed-discovery-target-stage.yml`
- `source-revision-authorization.yml`
- `source-revision-custody.yml`
- `source-revision-delivery.yml`
- `source-revision-governed.yml`
- `source-revision-human-recovery.yml`
- `source-revision-native-owner.yml`
- `source-revision-postboot.yml`
- `source-revision-runtime-inventory.yml`
- `source-revision-spring-channel-read.yml`
- `v11-image-import-engine-read.yml`

Le 25 verifiche Python mirate sono passate, incluso il controllo dei pin
platform-restart e la parità delle righe sorgente. In una repository
temporanea, il passo MCP ha ripristinato `tools/module_release/transport.py`
da un checkout parziale e ha restituito `HELD RUNNER_SPARSE_CHECKOUT`
quando Git o il file richiesto mancavano.

## 10 dicembre 2026 · Chiave APISIX D-129

Il candidato locale aggiunge il dispatch governato per la chiave batch
in APISIX. Il piano vincola frame, file e stato Admin. La verifica
interroga il worker via socket Unix. Il ritorno usa il CID trattenuto
e la configurazione originale. La qualifica sul sito resta pendente.
[Procedura](OUF_APISIX_RUNTIME_KEY.md)

## 12 dicembre 2026 · Deploy #317, reti della prova APISIX D-129

La fixture usa il nome della rete per il lancio e un IPv4 esplicito nella
sottorete di prova, separata da quella del gate Semantic. Il log CI iniziale
non distingue tra rete inattesa e differenza nei parametri dell'endpoint.
La prova locale di disgiunzione passa. La conferma sul motore resta pendente.

## 12 dicembre 2026 · Deploy #317, confronto degli endpoint APISIX

Il secondo log CI riporta `ENDPOINT_DELTA`. Manca l'inspect del candidato.
La simulazione della [vista API 1.44](../scripts/cutover-semantic-provider-20261111.py#L356)
riproduce il blocco quando l'hostname coincide con il CID breve del
predecessore. Con l'hostname uguale all'alias della fixture, la simulazione
completa apply, verify e return anche partendo da un IPv4 dinamico.
Le prove di variazione di rete, alias, indirizzi e opzioni si fermano
prima dello stop. Il job nativo resta da verificare.

## 10 dicembre 2026 · M8 D-131 · Predecessori in custodia

Il candidato B-3 vincola al piano CID e nome dei predecessori. Il
lettore ne verifica lo stato fermo, senza reti e senza riavvio, e
mantiene la copertura Docker e degli avvii. Il controllo ENV si applica
alle repliche operative MCP. Le fixture coprono i frame dopo 11e, 15 e
19b e i rifiuti di custodia. La qualifica sul sito resta pendente.
[Contratto del piano](OUF_D131_AUTHORITY_ABSENCE.md#piano-e-custodia)

## 12 dicembre 2026 · Sprint 05 · Profili spenti e D-080

Base locale #316/#317. Aggiunti [piano e verifiche offline](OUF_ROW_MODEL_PROFILES.md) per sei moduli e V. Confrontate 51 impronte sintetiche v2 e provati ritorni su ricevute simulate. Mancano esportazioni finali 31–36, prove del predecessore esatto, misure composte e ricevute di esercizio. Nessun apply, reinstallazione, concessione o modifica al sito.

## 13 dicembre 2026 · Sprint 05 · Task 53 · D-136

Esteso il [ritiro Semantic T2](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ritirare-il-ritorno-precedente)
alle origini successive. Verificati offline il render 45/46, il mantenimento
delle prove di #309, i dinieghi per deriva o occupazione e il ritorno
simulato a #81 sulla 46. Nessun ritiro applicato. Restano la prova D-080
sul DB popolato, la review e la verifica del sito per il delta A2.
## 13 dicembre 2026 · Sprint 05 · Task 71 · Semantic D-080

Preparati i [pin #81 e #85](../config/semantic-d080/81.json) e la prova
V29 ? V32 ? ritorno su V32, mantenendo lo scenario storico #75.
Nelle copie locali degli ZIP verificati SHA-256, checkout CI dichiarati,
identità Docker e OCI e inventari SQL dei JAR contro i sorgenti.
Le prove unitarie usano tracce sintetiche. Restano da acquisire esito
del [dispatch](PROCEDURE_RILASCIO.md#semantic-t2--dispatch-d-080-prima-del-ritiro-della-45)
e review DBA/owner per D-136. Nessuna modifica al sito.

## 13 dicembre 2026 · Sprint 05 · Task 76 · Flyway UDP

Riprodotto `FLYWAY_DATASOURCE_UNPROVEN` con il valore di matrice.
Il [lettore](../tools/module_release/flyway.py) verifica ora le location dichiarate
e confronta l’inventario combinato con la storia. [Prove offline](../tests/test_module_release_flyway.py)
su JAR sintetico, dal piano con V47 al ritorno dopo V48 e V49.
Nessuna osservazione del database reale.

## 13 dicembre 2026 · Sprint 05 · Task 77b · D-139

Il [book Semantic](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-139--andata-46-su-87-e-ritorno-47-su-85)
lega la 46 all'artefatto CI #87 con 111 e la 47 al CID #85 della 45
con ENV originale. Verificati offline composizione, trasporto sintetico,
identità delle migrazioni e ritiro ripetibile della riserva verso #81.
I quattro scostamenti delle righe protette sono presenti anche a 8773e29f.
Nessuna operazione sul sito. Restano qualificazione esatta e D-080 su V32,
review Deploy e approvazioni D-072.

## 13 dicembre 2026 · Sprint 05 · Task 76 · Correzioni dopo la review

Riprodotti l’alias JVM con virgolette interne e il piano `GATED` con V50 in
`BOOT-INF/lib/extra.jar`. Dopo la correzione il [lettore](../tools/module_release/flyway.py)
rifiuta l’alias e la [prova UDP](../tests/test_module_release_flyway.py) si ferma
in `HELD` prima di scrivere il piano di migrazione o inviare il segnale.
Verifiche locali su archivi in memoria e storia simulata.

## 13 dicembre 2026 · Sprint 05 · Correzioni review 77a/b

Prove offline sui cinque rilievi del [book 46/47](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-139--andata-46-su-87-e-ritorno-47-su-85).
A2 distingue l’alias breve Docker dagli alias funzionali, rifiuta il
ritiro della 46 via sito v2 e verifica la ricevuta prima dello stop.
Controllati coda vuota, OID e storia V32 nelle riprese. Per le righe
protette dei quattro percorsi 77a/b la modifica propone il riferimento
fisso `15365bb6`. Restano da verificare qualificazione reale, D-080 e
approvazioni. Nessun apply.

## 13 dicembre 2026 · Sprint 05 · Task 76 · Seconda review Flyway

Prima della correzione il lettore accettava file di opzioni JVM e la prova UDP
raggiungeva `GATED` con `Class-Path: extra.jar`. Le [regressioni offline](../tests/test_module_release_flyway.py)
verificano ora il rifiuto dei riferimenti in ambiente e nel comando. Con il manifest
esteso la prova si ferma in `HELD` prima del piano di migrazione e del segnale.
Verificati anche i valori su più righe nei manifest delle dipendenze.

## 13 dicembre 2026 · Sprint 05 · Task 77c · D-140

[Progetto e vincoli](design/SEMANTIC_ROW_MODEL_SWITCHES.md) delle coppie
46/47 e 48/49. Prove sintetiche di andata e ritorno, ritiro e reinstallazione,
rifiuto di un ritorno a #85 dalla 48. Il secondo passo richiede la 46
chiusa e verificata e la continuità della catena firmata. La copertura
della posizione 47 resta da decidere. Nessuna emissione o installazione.
Restano pin CI task 80, qualifiche, D-080, review e approvazioni.

## 13 dicembre 2026 · Sprint 05 · Task 77d · Chiarimento D-140

Risolta la questione della 47 annotata nel task 77c.
[Ruoli e sequenze](design/SEMANTIC_ROW_MODEL_SWITCHES.md) nel profilo e
nel book. Dopo A sulla 46 si firma sulla 47 il ritorno a #85 oppure B
dopo verifica di A e ritiro del ritorno inutilizzato. La 48 serve solo
per il ritorno da B al CID originale di A. Prove offline, nessuna emissione
o installazione. Restano pin CI task 80, qualifiche, D-080 e approvazioni.

## 13 dicembre 2026 · Sprint 05 · Review 77c/d · Firma di A e stop

Riprodotti offline i due blocchi della review. Il controllo della firma
riconcilia il run emittente con intent, piano approvato, stage e claim.
[A2 e book](design/SEMANTIC_ROW_MODEL_SWITCHES.md#controlli-prima-dello-stop)
verificano la stessa chiusura di A per B. In apply A2 ripete il controllo
dopo la lettura della coda. La perdita del claim impedisce pubblicazione
e stop. Restano invariati i ruoli e la numerazione D-140. Nessun apply sul sito.

## 13 dicembre 2026 · Sprint 05 · Task 76 · Manifest della fixture native

Il run 49161638429 ha evidenziato il rifiuto del manifest costruito dalla
[fixture JDBC](../tests/privileged_executor_fixture.sh). Le [prove offline](../tests/test_module_release_flyway.py)
riproducono la lista di archivi in `lib/` e verificano l’inventario transitivo.
Con `Class-Path: extra.jar` il lettore trova V50 e la review UDP respinge la
sequenza difforme da V47–V49 prima del segnale. Restano da eseguire in CI le
prove native con le dipendenze Maven e PostgreSQL.

## 13 dicembre 2026 · Sprint 05 · Review 77c/d · Secondo giro

Riprodotti offline la perdita di un claim dopo l’avanzamento di
`forward-stage`, la deriva della qualifica e il diverso trattamento del
modo `0400`. [A2 e book](design/SEMANTIC_ROW_MODEL_SWITCHES.md#controlli-prima-dello-stop)
usano lo stesso verificatore sui quattro ruoli. La prova di parità usa
gli stessi file per entrambi i percorsi. Il render della coppia 255/256
non richiede una posizione successiva. Nessuna modifica al sito.

## 14 dicembre 2026 · Sprint 05 · Review 77c/d · Terzo giro

Riprodotti offline il digest di approvazione mancante e la perdita di
`inputs.json` dopo il piano. Il [verificatore comune](design/SEMANTIC_ROW_MODEL_SWITCHES.md#controlli-prima-dello-stop)
controlla le review del run emittente e delle riprese, la custodia e
lo SHA-256 dei byte dell'indice. La prova sui quattro ruoli confronta
le letture del book con i prerequisiti dichiarati e le riletture di A2
prima dello stop. Nessun accesso al sito o cambio della sequenza D-140.

## 14 dicembre 2026 · Sprint 04 · Task 09 · Executor A2

Riprodotta su `8254d099` la mancata lettura del profilo con lock operativo
occupato. Ripristinate la lettura unica sotto lock condiviso di installazione
e la validazione prima del lock operativo. Verificati offline i dinieghi,
la diagnostica alle righe 49 e 54 e il blocco della pipeline completa su
seed o promozioni. Restano da approvare i riferimenti dei due script A2
per `DEP_58LO_03`. Nessun intervento sul runtime.

## 14 dicembre 2026 · Sprint 05 · Task 77e · D-141

Esteso ai quattro ruoli il [controllo di drain](design/SEMANTIC_ROW_MODEL_SWITCHES.md#svuotamento-della-discovery-d-141).
A2 verifica V33 e registra la quiete prima dello stop. Il book controlla
la ricevuta a issue e upgrade. Prima di USR1 A2 richiede la stessa
generazione e il digest entrante. Provati offline il blocco su errore
e il ritorno urgente verso #85 dopo riconciliazione. Nessuna prova live,
nuova firma o installazione. Testa operativa di riferimento 45.

## 14 dicembre 2026 · Sprint 05 · Task 77e · Correzione D-141

Provata offline la [ripresa del drain](design/SEMANTIC_ROW_MODEL_SWITCHES.md#ripresa-dello-stesso-ruolo)
dopo perdita del polling e dopo quiete raggiunta in entrambe le direzioni.
Il ritorno urgente 47 → #85 collega il fallimento al primo `BEGIN` e alla
prova di arresto tramite l’evento `URGENT`. Le verifiche dello stop senza
effetto includono le ricevute validate. Nessun cambiamento sul sito.

## 14 dicembre 2026 · Sprint 05 · Integrazione A2 · Chiavi duplicate

Riprodotti su `63480e56` i quattro dinieghi errati di `initial` e `promotion`.
Le [prove sul seed](../tests/test_a2_bootstrap.py) verificano ora la precedenza
di `COMMIT_REQUIRED` e la diagnostica `INITIAL_DUPLICATE_KEY` sul campo `$`.
Sul [profilo completo](../tests/test_privileged_executor_install.py) il duplicato
precede `INVALID_DELTA`. Prove offline, riferimenti di `DEP_58LO_03` invariati.

## 13 dicembre 2026 · Sprint 05 · Task 79 · D-139

Preparato il [ritorno 47](PROCEDURE_RILASCIO.md#semantic-t2--ritorno-47-d-139)
di Semantic #87 → #85 su V32. Test locali con ZIP e tracce sintetiche.
La prova ospitata, la firma e il confronto con l'immagine destinata alla
46 restano da eseguire. Conservata la ricevuta storica D-136. Nessun apply.

## 13 dicembre 2026 · Sprint 05 · Task 79 · Diagnosi D-080, run 49157174481

L'estratto del run conferma il successo di baseline #85 e candidato #87.
Sul ritorno #85 la readiness è UP. Il POST di replay a `scenario.mjs:133`,
chiamato da riga 389, fallisce con 409 `SEM_DISCOVERY_IDEMPOTENCY_CONFLICT`.
Ricostruito offline il driver del [profilo 85](../config/semantic-d080/85.json)
con entrambe le patch. Con risposte simulate, invio originale, replay immediato
e replay dopo rilettura di `retry-after.json` hanno stesso soggetto, chiave e
corpo di 301 byte. Il 429 transitorio di `discover` riguarda una prova successiva.

`DiscoveryJobService.java:44–51,66–72` è identico nei due sorgenti. A parità
di soggetto e chiave, confronta l'impronta salvata con quella ricalcolata sui
provider correnti. In `tests/fixtures/semantic-d080-v32/switch.sh:42–48` solo
#87 abilita `ONTOPIA_MIRROR` oltre a `SCHEMA_GOV_IT`. Con il solo provider
nazionale al ritorno cambia l'impronta e la riga 71 rifiuta il replay.
Serve un intervento Semantic che distingua gli argomenti del chiamante dalla
configurazione di esecuzione e gestisca le impronte già persistite. Nessuna
modifica allo scenario o alle immagini. D-139 resta bloccata.

## 13 dicembre 2026 · Sprint 05 · Task 79 · Confronto con il book 46/47

Il riesame del run 49157174481 (registro di lavoro riservato) limita la conclusione
precedente sul fix Semantic. Deploy 77b conserva mirror, policy e batch
della 45. La funzione `row_environment` ha preservato i valori e le assenze
in 72 casi sintetici. Il codice non attesta i binding del sito.

In #87 `RowModelCatalog.load` richiede il mirror prima di registrare
la release. Con mirror spento sulla 45 la sola tripla non basta. Accenderlo
solo sulla 46 cambia l'impronta v1 con la policy predefinita e riproduce
il conflitto. Con mirror già attivo sulla 45 quel cambio non avviene.
La fixture esercita anche batch acceso → spento, estraneo a D-139.
Conservate tutte le verifiche. 36 test locali superati. Nessun nuovo
dispatch o accesso al sito. Resta da attestare la configurazione della 45.

## 14 dicembre 2026 · Task 79c · D-080 con Semantic #88

Aggiunti i profili 88a e 88b per D-140 e D-141. A include due giri,
ordinario e urgente, per il rientro a #85 sulla 47. B verifica i replay
fra #88 con mirror spento, acceso e di nuovo spento. Controlli locali
su provenienza, patch e tracce sintetiche superati. Nessun dispatch o
cambio sul sito. [Report e input](PROCEDURE_RILASCIO.md#semantic-t2-d080-88-dispatch). Restare sulla 45.

## 14 dicembre 2026 · Task 79c · Correzione della prova D-141

Riprodotta sulle tracce sintetiche l'accettazione di una scadenza urgente di
quattro secondi a fronte di uno richiesto. Il driver misura ora i tempi in
PostgreSQL, verifica il blocco durante DRAINING e fotografa le impronte di
#88 in ACTIVE prima di iniziare il drain. Verifiche locali superate con
48 test D-080 e 4 di rilascio Semantic. Nessun dispatch. Restare sulla 45.

## 14 dicembre 2026 · Task 88 · Guardia ENV del row-model

Riprodotto `SEMANTIC_ROW_MODEL_DRIFT` nel book e nella CREATE con due
canali di fixture. Il controllo ammette i riferimenti invariati dell’origine
firmata e respinge override nei nomi del configtree e nelle opzioni Java.
Verificate offline le proiezioni A e B e le riprese. Nessun accesso al sito.
[Regola e limiti del controllo](design/SEMANTIC_ROW_MODEL_SWITCHES.md#canali-di-configurazione).

## 14 dicembre 2026 · Task 88 · Correzioni della review #340

Riprodotti offline i falsi rifiuti degli argfile Java e la mancata verifica
di `ReadOnly` nella richiesta. I test ora coprono i quattro caratteri con
e senza virgolette e il rifiuto prima del journal e del motore simulato.
La guardia A2 rileva ancora il primo inserimento dopo la riga 204 di
`pipeline.py`. Riferimento `e24be8f0` invariato in attesa della review.
Nessun intervento sul sito.

14 dicembre 2026 - Task 89. Riprodotto offline su `62f13046` il rifiuto del ruolo condiviso nel passaggio 45 a 46. A2 ora lo accetta e mantiene `SEMANTIC_DATABASE_PROFILE_REQUIRED` per `semanticDatabase` assente, di tipo diverso da dizionario o con schema diverso da `ouf_sem`.

## 14 dicembre 2026 · Task 90 · Drain discovery D-141

Riprodotta la scadenza con GET passivi e base quieta nel motore simulato
per andata A e ritorno 47. A2 applica la [conferma V33](design/SEMANTIC_ROW_MODEL_SWITCHES.md#conferma-della-quiete-in-a2)
nella transazione di apertura. Conservati doppio GET, stop della coorte,
gate e attivazione prima del segnale. La prova D-080 con poller separato
resta distinta. Nessuna prova su PostgreSQL o sul sito.

## 14 dicembre 2026 · Task 91 · D-144

Aggiornato il [contratto D-141](design/SEMANTIC_ROW_MODEL_SWITCHES.md#stato-sql-e-digest-locale-d-144).
A2 osserva la vista V33 e vincola i digest locali del piano alle classi #88
e ai materiali dei due lati. La fixture D-080 confronta la prova SQL e il
calcolo con le osservazioni HTTP. Prove locali simulate. Restano qualifica
hosted, transazione PostgreSQL reale, kit 46 e sito. Nessun effetto runtime.

## 14 dicembre 2026 · Task 91 · Correzione della review D-144

A2 trasferisce l'ENV intero e tutti i mount al calcolatore e confronta
l'inspect prima dello START. Il gate confronta anche gli alberi montati
attraverso la radice del processo. In A i pin distinguono le immagini e
la proiezione su #88 deve coincidere. Aggiunte regressioni per profilo
Spring, placeholder nell'argfile e deriva di una variabile arbitraria.
Prove offline. D-080 hosted e verifica sul sito ancora da eseguire.

## 14 dicembre 2026 · Task 91-b · ENV dopo USR1 e placeholder Spring

La trap e il calcolatore condividono le assegnazioni di rilascio. Il piano
verifica i riferimenti all'ENV anche nei default annidati e nelle sorgenti
caricate da Spring sulle due immagini. Il gate ricontrolla gli input
vincolati dal piano. D-080 aggiunge una prova di rifiuto sul profilo attivo
e conserva il confronto col GET dello stesso CID e col digest storico di A.
Verifiche locali soltanto. Restano la prova hosted e i nuovi pin del sito.

## 14 dicembre 2026 · Task 91-c · Placeholder e SpEL

Il controllo Python ammette gli YAML originali #85 e #88 con password e
`spring.application.name` nel configtree e gli undici default del modello
assenti dall'ENV. D-080 confronta la regola Python e Java sul profilo
attivo, incluso il rifiuto di SpEL, e applica l'ammissione A2 agli ENV
dei controlli. Verifica Java e Docker ancora da eseguire in CI hosted.

## 15 dicembre 2026 · Task 91-d · Configurazione attiva e ordine ENV

Il controllo Python ammette gli YAML originali #85 e #88 con la sola
password nel configtree. D-080 verifica i medesimi casi con Boot.
Il [run 88b](https://github.com/GioNob/ouf-deploy/actions/runs/49414332687)
si è fermato al confronto ENV. La CLI Docker 29.5.3 locale ha inviato
ordini diversi a parità di chiavi. La fixture usa la CREATE Engine per B
e verifica la lista completa contro A2. Restano da provare in CI la
compilazione Java e le transizioni con i CID reali.

## 15 dicembre 2026 · Task 94 · Rotazione delle credenziali e D-144

Verificato nel sorgente #88 il confine tra riferimenti di configurazione
e credenziali usate durante le richieste. A2 vincola la politica v4
ai pin dei materiali. Le prove locali coprono sostituzione atomica,
calcolo simulato, deriva dei materiali e confronto con la vista del
processo entrante. Restano il nuovo pin del kit e la prova sul sito.

## 15 dicembre 2026 · Task 94 · Correzione della PR #354

D-144 passa alla politica v5. La raccolta termina prima della classificazione
di ogni mount. Le prove sintetiche riproducono gli alias, i mount sovrapposti
sull'host, la sostituzione di un materiale in una directory mista e la
pubblicazione atomica durante la scansione. A2 richiede due letture complete
consecutive uguali, anche al gate. Dopo il merge rigenerare pin e ricevuta
di calcolo e rifissare il kit. Nessuna operazione sul sito.

## 15 dicembre 2026 · Task 94-b · Impronta dei materiali

La v5 distingue gli URL remoti e i percorsi dell'immagine dai riferimenti
ai mount. Un antenato vincola tutti i file dei mount sottostanti. Le prove
locali coprono il lancio a sette mount e il temporaneo visibile per 200 ms
al calcolo iniziale. Il [design](design/SEMANTIC_ROW_MODEL_SWITCHES.md#materiali-e-credenziali-runtime-task-94)
riporta le attese per chiamante e il limite dei 700 ms condivisi del gate v27.
Nessuna installazione o modifica delle scadenze.

## 15 dicembre 2026 · Task 94-c · Conferma al gate

Il gate usa la scadenza di ingress per rileggere i materiali e accetta
subito la prima osservazione completa che conferma il pin. La coppia a
250 ms resta per il calcolo iniziale. I test simulano il rinnovo fra
150 e 350 ms, la scadenza e una sostituzione prima della validazione
del materiale. Gli URL `file:` ambigui mantengono tutti i byte vincolati.
Il design precisa il limite della validazione sequenziale. Solo prove locali.

## 26 dicembre 2026 · Task 565 · Open data

Verificate le due impronte del contratto. Preparato il profilo spento.
Confrontati i sei file della generazione sintetica senza sezione con la
base 80952587. Provati il fascicolo e le letture anonime su server locale.
Nessuna operazione sul sito.

## 26 dicembre 2026 · Task 674 · Generazione nuova

Aggiunte la preparazione separata di ruolo e database e la verifica delle
due identità al rilascio. Provati con doppi locali avvio da zero, interruzione
e ritorno per Java e MCP. Nessuna creazione reale o modifica sul sito.

## 26 dicembre 2026 · Task 674 · Review indipendente

Riprodotti i dodici difetti con prove locali prima delle correzioni.
Il bootstrap vincola la creazione alla sessione e al modulo. Il rilascio
verifica la ricevuta, l'isolamento PostgreSQL, i bind, i log e la connessione
dal candidato. A2 ricontrolla la storia prima di confermare READY e conserva
il puntatore in caso di annullamento. Provata la ripresa dopo l'uscita di
Flyway. Nessuna prova su PostgreSQL, Docker o VPS reali. Restano le
[qualifiche dell'ambiente isolato](OUF_MODULE_RELEASE.md#esclusività-postgresql).

## 26 dicembre 2026 · Task 682 · PostgreSQL separato

La [procedura corrente](OUF_MODULE_RELEASE.md#generazione-nuova) sostituisce la
riserva HBA condivisa del task 674. Aggiunti piano e applicazione dell'istanza,
bootstrap vincolato alla ricevuta, preparazione amministrativa e controlli
della storia su entrambi i CID. Provate localmente la ripresa della prima
installazione e la risposta CREATE tardiva. [Prova Docker](../tests/integration/test_postgres_generation.py)
da eseguire su Linux. Nessun accesso al sito.

## 29 dicembre 2026 · Rinnovo della copia OntoPiA

A5 aggiunge il timer al passo di avvio. Il [contratto con Semantic](OUF_A5_SERVIZI.md#contratto-con-semantic-per-la-rotazione)
distingue la consegna locale dalla pubblicazione confermata.

## 30 dicembre 2026 · Dalla macchina vuota alla ricostruzione

[Installare OUF](INSTALLARE_OUF.md) riunisce i comandi e distingue la verifica del kit dalla consegna al server. Indica dove servono interventi del gestore delle identità, del custode e di chi approva i permessi. Revisione documentale sul codice locale. Nessuna installazione o prova sul sito.

## 30 dicembre 2026 · D-245, installatore A5

[Guida](INSTALLARE_OUF.md#copia) aggiornata per la copia cifrata su richiesta,
la scelta esplicita dei timer, gli avvisi SMTP e i tempi dell’API.
Prove locali con servizi simulati. Nessun intervento sul sito o sulla postazione del custode.

## 30 dicembre 2026 · Task 1281, ripresa moduli A5

Il banco ha riprodotto `RELEASE_JOURNAL_UNVERIFIED` dopo la compensazione
del primo rilascio del Gateway. La ripresa attende con puntatore nullo o
`PENDING` e verifica di nuovo i registri dopo `APPLIED`. La mancanza di
`signal.json` resta bloccante. Verificati offline anche i filtri del resoconto.
Nessuna osservazione diretta del sito.

## 31 dicembre 2026 · Task 1281, secondo giro

Il custode rilegge motivo e contesto pubblico del Gateway. Un HTTP 400
iniettato in scrittura ha prodotto `GATEWAY_WRITE_FAILED_RESTORED`.
Due riprese hanno riportato nel riepilogo la stessa risorsa e lo stato HTTP.
Per i vecchi giornali si recuperano solo i campi presenti.

Prova offline con sorgente Gateway `885f96c7` estratto da Git, opzioni e
run 52678179908 della distinta. Per generare lo ZIP con `artifacts.bundle`
il test ha fornito al produttore il commit dell'archivio al posto di
`git rev-parse HEAD`. Con profilo sintetico, Onboarding pronto, nessuna
testa iniziale, Admin e pubblicazione ingress simulati, la finestra ha
raggiunto `APPLIED` (228 risorse). Il rifiuto della macchina resta da
identificare. Nessuna modifica alle regole di rilascio o al sito.
## 31 dicembre 2026 ? D-213, proposta permessi 1282

Riprodotto offline il rifiuto della proposta del run 52790070486 con
PermissionProposalService.compile, riga 245 di Onboarding 0600944a.
Il modello CSV e il grant diretto ripetevano la coppia Onboarding e
`ouf.semantic.reference-definition.read` su risorse diverse.
Spostato il grant diretto nella base approvata. Il compilatore accetta
12 voci e restituisce i 148 grant previsti, con ID e vincoli invariati.
Il laboratorio contratti controlla le coppie dopo l'espansione CSV.
Nessuna prova HTTP sul sito o esecuzione dei due laboratori completi.

## 31 dicembre 2026 · Collegamenti fra elenchi, task 1275

[Prova generale 3f](OUF_3F_1275.md) estesa ai due ordini di arrivo dei CSV sintetici.
Aggiunti controlli sul produttore, sui limiti della proposta di permessi e sulle risposte THS.
Il confronto fra fixture rileva una differenza su ReferenceQuestionsV1. Prova con servizi reali ancora da eseguire.
Nessuna modifica ai sigilli, alla distinta della prova o all’installazione.

## 31 dicembre 2026 · Collegamenti fra elenchi, task 1297

[Seconda prova 3f](OUF_3F_1275.md). Le 22 fixture coincidono con Onboarding, inclusi gli ordinali delle alternative.
La prova propone e pubblica con THS la relazione e la sua inversa prima dei CSV. Estesi i controlli
alle attese oltre soglia, alla saturazione e alle riprese distinte. Allineati gli inventari O V140, U V99 e S V63.
Verifica locale con 232 test Python superati, 2 saltati e 15 test della pagina superati. Test Java aggiuntivo compilato.
Restano la copia della domanda in MCP, la scelta sul singolo dubbio e la verifica su macchina con distinta aggiornata.
Nessuna concessione aggiunta, nessuna modifica alla distinta o al sito.

## 31 dicembre 2026 · Cataloghi esterni e pagina HUMAN, task 1294

[Interruttore unico e prova 3b](OUF_CSV_EXTERNAL_DISCOVERY_1294.md).
Confrontati i documenti dei moduli e il pacchetto Gateway generato localmente.
Le rotte fra servizi sono presenti nella 1302. Il selettore della pagina esclude i tre percorsi THS.
Preparati il laboratorio isolato e i controlli sulla proposta, sulle decisioni e sulla ripresa.
Compilata la prova Java. PostgreSQL e percorso su macchina restano da eseguire.
Nessuna modifica alla distinta, al filtro o ai siti.
## 31 dicembre 2026 - Task 1307, macchina sintetica

[Prove offline e limiti](OUF_PROVA_MACCHINA_1307.md). 258 test superati, un salto POSIX.
Restano da verificare i tagli sulla VM e i servizi reali. Nessun cambio al sito o ai sigilli.

## 31 dicembre 2026 · Task 1306, riavvio dei moduli

[Prove di ripresa D-213](OUF_RIPRESA_MODULI_1306.md) su giornali locali con Engine simulato.
Il controllore riconosce Onboarding prima di AVVIO e le installazioni READY in attesa di pubblicazione.
A2 verifica la partenza attestata e la disponibilità. Corretti anche l’ordine del timer MCP e il ripristino
di PostgreSQL con IAM esterno. Restano da verificare i riavvii reali sulla VM.

## 31 dicembre 2026 · Ripresa di APERTO, task 1305

[Prove offline e verifiche sulla macchina](OUF_GATEWAY_RIPRESA_1305.md).
A5 riconosce il run locale pendente e chiude i selettori prima della ripresa privata.
Gateway conferma gli artefatti già scritti e conserva i digest esatti di LIST e GET.

## 31 dicembre 2026 - Kit per versione, task 1315

Il registro contava 32 segnalazioni sul runner, 86 nelle immagini e una nella copia Gateway.
Il kit confronta SHA-256 del runner, livelli delle basi pubbliche, digest di Weed e copie
dei blob Git verificati. Le prove negative rilevano anche un segreto in un livello aggiunto
e nel runner con impronta diversa. Superati 60 test offline. Resta la prova su GitHub
con le immagini e le ricevute reali.
## 31 dicembre 2026 · Prova generale A5, task 1314

[Innesti, interruzioni e tempi di fase](OUF_PROVA_GENERALE_1314.md).
Il banco usa la finestra locale, le decisioni HUMAN e il lettore della pratica e del lotto UDP.
Verifica offline con 418 prove superate e quattro saltate. Le sei interruzioni sui servizi e i tempi restano da misurare su GitHub.

## 31 dicembre 2026 - Task 1326, letture delle banche

[Confronto con gli scrittori di sei moduli](OUF_LETTURE_BANCHE_1326.md) alle revisioni di prova generale e alle teste locali.
Corretti lettori A5, collaudo, Semantic, OntoPiA e salute MCP. Suite offline con 639 prove superate e 17 saltate.
Dopo la verifica delle condizioni di ripresa storiche, 126 superate e una saltata nella selezione mirata.
Nessuna modifica sul sito. Restano PostgreSQL, aggiornamento della vista di salute MCP con il suo sigillo e collaudo reale.
31 dicembre 2026 - Task 1327. [Confronto delle risposte dell’installatore](OUF_RISPOSTE_INSTALLATORE_1327.md).
Corrette le attese HTTP, MCP e dei rinnovi, la verifica delle pubblicazioni, l’accesso IAM esterno,
la classificazione degli errori Admin e la ripresa degli aggiornamenti automatici sul banco.
303 prove superate e una saltata per permessi POSIX. Nessuna azione sui servizi.
Resta il confronto fra impronte UDP per il task 1326.

31 dicembre 2026 - [Task 1329, orologio M8](OUF_OROLOGIO_M8_1329.md).
Limite M8 invariato a 1.000 ms. Intervallo massimo di 512 s per timesyncd attivo, verifica della misura nel collaudo e nella salute.
Il banco QEMU sintetico riceve l’ora via guestfwd e SNTP. Rimosso il campione SSH.
332 prove locali superate e una saltata per permessi POSIX. Restano da verificare le perdite consecutive sul server e i riavvii, i tagli e la sospensione sul banco.
31 dicembre 2026 - Task 1335. [Collegamenti, rinnovo CA e lettura dello stato](OUF_COLLEGAMENTI_RINNOVI_1335.md).
La prova attende il piano attivo, aggiorna entrambi gli elenchi nei due ordini e verifica pagine MCP, ambiguità e diniego.
Corretto il confronto con l’ora di emissione della CA. `ouf-stato` distingue attesa e guasto.
In locale 301 prove superate, una saltata per permessi Linux e due controlli CI separati superati.
Restano il banco, GitHub Linux e il permesso di gruppo del task 1336. Nessun intervento sul sito.

31 dicembre 2026 - [Task 1357, doppia fiducia TLS](OUF_DOPPIA_FIDUCIA_1357.md).
Con Onboarding attivo il gestore ignorava i tempi scritti accanto alla tabella dalla prova generale.
Il laboratorio applica i tempi dopo la lettura del profilo iniziale, verifica il giornale e si ferma dopo 60 osservazioni invariate.
129 prove offline superate e una saltata per permessi Linux. Resta il caso TLS su GitHub. Nessuna modifica al gestore installato.
## 31 dicembre 2026 - [Task 1356, impostazioni della prima installazione](OUF_IMPOSTAZIONI_1356.md).
Verifica offline sui sei moduli. Aggiunti tenant dei log protetti, origine THS Semantic e impronta Gateway delle revoche.
Restano da definire il mittente e lo scope delle revoche di riga, gli ID per la sonda del primo lotto e il fuso delle date Excel. Nessun intervento sul sito.
Sette prove mirate superate. Registro dei vuoti verificato per modulo.

## 1 gennaio 2027 - [Task 1377, ricerca dal vivo](OUF_RICERCA_DAL_VIVO_1377.md)

Verificati offline il lessico delle due colonne sintetiche e la compatibilità delle proposte generiche.
Corretti il controllo della porta, la versione della scheda e la ripresa del pilota. 241 test superati e uno saltato per i permessi Linux.
La colonna senza proposte e il riavvio durante una ricerca restano da provare nel laboratorio.

## 1 gennaio 2027 - [Task 1386, relazioni ordinarie](OUF_RELAZIONE_ORDINARIA_1386.md)

Riprodotti il filtro degli scope MCP e la validazione fallita senza la classe. Corretto il pilota del laboratorio.
215 test Python superati, uno saltato per permessi Linux. Un test Go e due test Java con PostgreSQL superati in copie temporanee.
Nessuna esecuzione integrata o modifica dei quattro moduli.

## 1 gennaio 2027 - [Task 1387, ritiro della CA del deposito](OUF_RITIRO_DEPOSITO_1387.md)

Riprodotti la perdita del motivo, il ritiro durante una ricarica del sito e la fiducia singola residua dopo un errore.
Verificati ripristino, nuova verifica di tutti i processi e secondo tentativo a 900 secondi con orologio simulato.
799 prove locali superate e 14 saltate. Mancano il motivo originale del fallimento e la conferma in Actions.
## 1 gennaio 2027 - [Task 1388, riavvio dopo lo stacco](OUF_STACCO_1388.md)

Riprodotti offline risposta USR1 persa, transazione aperta, scrittura interrotta, stato del guardiano
troncato e uscita anomala senza OOM. Il boot ricontrolla il piano e riprova con pausa limitata.
873 test superati e 14 saltati. Mancano la prova macchina e il riscontro della causa del singolo evento.

## 1 gennaio 2027 - [Task 1389, collegamenti fra elenchi](OUF_COLLEGAMENTI_1389.md)

Riprodotto il rifiuto di MCP e corretto il piano della destinazione. Verificati 272 invii sul kernel locale.
Con i sorgenti locali 254 prove superate e una saltata per i permessi Linux.
Banco e servizi invariati. La verifica funzionale dei due ordini resta aperta.

## 1 gennaio 2027 - Task 1419, rinnovo dei certificati e versioni dei moduli

Riprodotti in locale il rifiuto dei file TLS ruotati e quello del nuovo contenitore UDP.
Le prove verificano anche il ritorno automatico, la ripresa dopo un timeout e il rifiuto
di una firma alterata. Nessun accesso alla macchina. Resta da provare il ciclo completo sul banco.

## 1 gennaio 2027 - Task 1422, riaccensione durante il cambio della CA

Prima della correzione 24 letture in attesa e 4 rifiuti alla prima rotazione. Dopo la correzione
tutte le 28 combinazioni passano sia in riaccensione sia in copia. Simulati lo stacco dopo il
truststore, il timeout di keytool e il cambio del giornale. Un solo segnale di avvio e rinnovo
concluso nei cicli ordinari. Verificati con Python isolato e keytool locale entrambi gli archivi.
Nelle otto suite 207 prove superate su 208. Il riferimento 99dafe008 dei due avviatori differisce
da HEAD d4559dabf per identity.py, install.py e history.py. Nessun aggiornamento della consegna.
Restano da verificare sulla macchina lo stacco, le connessioni TLS dei servizi e la copia a freddo.

## 1 gennaio 2027 - Task 1426, archivio di installazione MCP nella prova TLS

Riprodotto il rifiuto della ricevuta isolata anche in test_tls_initial. Le due prove ora
usano lo stesso archivio A2 temporaneo. Il lettore riconosce una sospensione aperta come
BUSY e rifiuta una ricevuta assente con RECEIPT. Superate 62 prove offline, incluse 8.640
sequenze del modello. Verificati gli import dalla copia dei programmi e la rilettura da un
secondo processo con Python isolato. Le due unità TLS consentono la lettura dei percorsi
A2 e del giornale. Docker e custodia root simulati su Windows. La CI deve ancora provare
i servizi reali, i rinnovi ripetuti e la rotazione della CA.
## 1 gennaio 2027 - Task 1425, permessi dei collegamenti fra elenchi

Il catalogo di Onboarding rifiuta la stessa capacità due volte in un ruolo interno.
Due assegnazioni aggiuntive conservano i ruoli IAM e concedono tre letture su relazioni riservate.
La prova confronta il collegamento del pilota e del titolare temporaneo nei due versi e ricontrolla la revoca.
Verificati offline il piano di installazione e 288 invii MCP. Su 449 prove, 441 superate e 8 saltate.
Restano il banco e il permesso per la decisione sul singolo gruppo del task 1336.
[Tabella dei controlli e riscontri](OUF_PERMESSI_COLLEGAMENTI_1425.md).

## 1 gennaio 2027 - Task 1430, attesa dei lucchetti per i comandi manuali

Estesa ai sei percorsi l'attesa della copia a freddo. Il limite è di 120 secondi per acquisizione.
La copia manuale passa da `evento`. L'unità notturna continua a invocare direttamente `salva`.
L'ordine resta `/srv` per la copia, poi sito, installazione A2 ed esecutore. La prima misura
libera A2 prima di prenotare il sito. I certificati liberano A2 se il giornale TLS è occupato.
La posta usa solo il lucchetto della salute. Uno spegnimento in corso ha precedenza sul piano di avvio.

Le sei prove iniziali hanno riprodotto il problema. Superate 272 prove locali, più 10 della
suite di rinnovo con una saltata su Windows. Tempo e contesa simulati. Nessuna prova sul sito.
Secondo giro, 121 prove superate. La copia notturna attende il guardiano e il timer dei
certificati esce con 75 durante un rilascio aperto. Solo la copia manuale attende su `/srv`.

## 1 gennaio 2027 · Task 1445 · Porta dei cataloghi sulla macchina completa

Il modello facoltativo espone i quattro valori di rete. Il kit proietta il catalogo nazionale
e il profilo europeo CDM dopo il mirror. La VM isolata richiede la verifica locale della porta.
Il collaudo e la salute distinguono la mancata risoluzione da una sospensione locale. La copia
arresta la coppia dopo il timer e ne confronta le identità alla ripresa.

Su Windows 430 prove superate su 432. Ripresa con successo la prova sul contratto Semantic
nella copia indicata, resta esclusa la prova dei permessi POSIX. Verificata con simulazione
la scomparsa dell’avviso al ritorno del DNS. Nessuna esecuzione su VM, Docker o rete.
Il grafo e la sonda europei restano da confermare sul servizio.
## 1 gennaio 2027 - Task 1446, recuperi

Il campione lascia una chiave vuota e una data illeggibile. La prova richiede 25 righe
visibili e una ferma, con riscontro della ricevuta THS. Per la seconda analisi verifica
il diniego al lettore e due riletture dopo la revoca. Il promemoria si consulta una volta.
Scambi simulati in locale. Restano da verificare sul banco il trasporto HUMAN e la revoca.

## 2 gennaio 2027 - Task 1455, rilascio di un modulo senza runner

Il custode firma la richiesta preparata da `aggiorna`, verifica il piano e deposita
le impronte di apply e, se necessario, migrate. Il comando usa A2 e le ricevute
del modulo. Le prove isolate con ZIP e firme Ed25519 coprono il cambio UDP e MCP,
il rifiuto di materiali alterati, interruzioni durante il cambio e il ritorno automatico.
Nessun servizio reale modificato. [Procedura](INSTALLARE_OUF.md#rilascio-locale-senza-runner).

## 1 gennaio 2027 - Task 1456, produzione locale sul banco

Il [confronto dei percorsi](OUF_PROVA_MACCHINA_1456.md) distingue la consegna di produzione
senza runner dalle autorizzazioni del custode sintetico. Verificati offline modello, composizione
con dati sintetici, certificato con due nomi e rifiuto della custodia automatica. Restano la prova
su QEMU con custodia manuale e la verifica delle copie, escluse dall'installazione in modo locale.

## 2 gennaio 2027 - Task 1459, custode sintetico su produzione locale

Il [banco QEMU](OUF_PROVA_MACCHINA_1456.md) accetta la coppia sintetica di produzione solo con
selezione esplicita e controlli di macchina, supporto e sito. Verificati offline anche il rifiuto
delle incoerenze, la persona amministratrice, gli ingressi Caddy e il ciclo con motore simulato.
Rettifica sulle copie del task 1456. Senza runner, salute installa il profilo con destinatario age.
Restano da provare nel guest installazione, accesso THS, riavvii, stacco e collaudo.

## 2 gennaio 2027 - Task 1472, ricerca esterna sul banco QEMU

Il banco porta nel guest i due programmi di prova con cloud-init. Il catalogo parte alla comparsa di
`/srv/ouf-lab/inbox/sito.json` e a ogni avvio. Il ponte del banco evita la sovrapposizione con il suo DNS.
La prova offline copre modello, consegna simulata, guardie del laboratorio e conservazione del checkpoint.
Per importare il kit v2 usare il clone pulito della sua revisione. Restano da verificare su Debian la porta
privata, l'attesa, la scelta dalla scheda e la pubblicazione della proposta sintetica.
