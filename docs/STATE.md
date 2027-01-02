# Stato corrente OUF

Per preparare una macchina vuota, verificare gli accessi e recuperare un sito segui [Installare OUF](INSTALLARE_OUF.md). Le note datate qui sotto descrivono lo stato dei singoli lavori. La guida deriva dalla lettura del codice e non attesta un'installazione eseguita.

2 gennaio 2027 - Task 1472, [ricerca esterna sul banco QEMU](../tests/integration/macchina_ricerca.py).
La variante `ricerca-esterna` riusa il catalogo sintetico della prova generale e il solo viaggio dalla scheda.
Verificati offline la consegna di prova e il riavvio simulato. Da provare su Debian l'avvio con systemd,
le destinazioni ammesse e la ripresa della scheda in Chromium.

2 gennaio 2027 - Task 1455, [rilascio locale di un modulo](INSTALLARE_OUF.md#rilascio-locale-senza-runner).
In produzione con `runner=false` il custode verifica i materiali firmati e approva il piano A2.
UDP passa da Flyway a schema invariato, MCP termina in apply. Prove isolate su Windows
con servizi simulati. Resta la prova su un sito Linux con custodia root e servizi effettivi.

2 gennaio 2027 - Task 1459, [custode sintetico opzionale su produzione-locale](OUF_PROVA_MACCHINA_1456.md).
Prove offline del voto, della persona amministratrice e delle sonde su Caddy. Senza flag resta la custodia manuale.
Prossima prova su QEMU con kit v2 che includa la modifica, due riavvii, stacco e collaudo.
Il profilo delle copie senza runner è installato da salute se è configurato un destinatario.

1 gennaio 2027 - Task 1456, [produzione senza runner sul banco QEMU](OUF_PROVA_MACCHINA_1456.md).
La variante `produzione-locale` prepara una consegna sintetica con catena fornita e custodia manuale.
Il custode automatico resta riservato al laboratorio. Prove offline, nessun avvio della macchina.
Prossimo passo su Linux con kit v2 e operatore. Da verificare anche la sonda THS dopo il primo accesso.

1 gennaio 2027 - Task 1445, cataloghi dal vivo alla prima installazione.
Entrambi i percorsi della macchina completa usano il [modello con la porta](INSTALLARE_OUF.md).
Il banco isolato richiede la verifica locale anche dopo riavvio e stacco. Le destinazioni
senza indirizzi ammessi restano in attesa. La copia a freddo include anche la coppia della porta.
Prove locali senza rete e senza Docker. Da eseguire la macchina su Linux e da confermare
grafo e sonda del profilo europeo CDM con una ricerca e una lettura dal sito.
1 gennaio 2027 - Task 1446, viaggio facoltativo `recuperi`.
Il pilota segue la quarantena parziale e il riesame delle anomalie, legge il promemoria THS
e verifica la fermata da una nuova chat. Solo prove locali. Sul banco verificare il passaggio
del bearer HUMAN a MCP e del correlationId della revoca a Onboarding.

1 gennaio 2027 - Task 1430, attesa dei lucchetti per i comandi manuali.
Prove di accensione e spegnimento, acquisizione di A2, certificati, posta e copia manuale
attendono fino a 120 secondi per acquisizione. Anche la copia notturna attende A2 e il guardiano.
Verificati localmente contesa, scadenza e rifiuti immediati con tempo simulato.
Restano da osservare su Linux la concorrenza reale con i timer e il rilascio dei descrittori.

1 gennaio 2027 - Task 1426, archivio A2 per la prova TLS.
La prova riserva /opt/ouf-a2 solo se assente e lo rimuove alla fine. Il piano precede la
creazione di MCP. Dopo la risposta HTTP 204 la prova registra CID e impronta del container
nel giornale e nello stato A2. Approvazione e maintenance.proof appartengono al modulo
sostitutivo. Il lettore di produzione accetta lo stesso archivio anche da un secondo processo
Python isolato con Docker e custodia Linux simulati. Restano alla CI la custodia root e la
prova con systemd, riavvii, rinnovi ripetuti e cambio di CA.
1 gennaio 2027 - [Task 1425, permessi dei collegamenti fra elenchi](OUF_PERMESSI_COLLEGAMENTI_1425.md).
Con references attiva il piano aggiunge tre concessioni per le sole relazioni riservate.
Il titolare può cercarle nei due versi e il responsabile dei riferimenti può leggere i dubbi.
Le colonne riservate restano chiuse. Per decidere il dubbio serve il permesso sul gruppo del task 1336.
Da osservare sul banco la scheda THS, i due tipi di visibilità, la revoca e i due ordini di aggiornamento.

1 gennaio 2027 - Task 1422, stacco durante il cambio della CA.
Riaccensione e copia riconoscono i due file TLS anche tra le scritture registrate nel giornale.
Le prove locali verificano la ripresa del rinnovo e il nuovo tentativo dopo una lettura temporaneamente fallita.
La verifica di consegna resta aperta. Gli avviatori indicano 99dafe008, precedente al task 1419.
Dopo la revisione della consegna restano da provare lo stacco e la copia a freddo sulla macchina.

1 gennaio 2027 - Task 1419, rinnovo dei certificati dopo un aggiornamento.
Riaccensione, copia e ripristino verificano la rotazione della CA e del truststore nel giornale del sito.
Il rinnovo controlla la versione attiva con la stessa cronologia e le stesse firme della riaccensione.
Resta da provare su macchina la sequenza completa con una seconda copia e un nuovo aggiornamento.

1 gennaio 2027 - [Task 1389, collegamenti fra elenchi](OUF_COLLEGAMENTI_1389.md).
Corretto il piano della chiave materiale e verificati localmente 272 invii con MCP.
La suite con i sorgenti locali ha superato 254 prove, una saltata per i permessi Linux.
Restano da osservare sul banco i due ordini, la ripresa e la ricomposizione dopo gli aggiornamenti.

1 gennaio 2027 - [Task 1387, ritiro della CA del deposito](OUF_RITIRO_DEPOSITO_1387.md).
Il gestore coordina la ricarica dei truststore condivisi e registra il controllo fallito.
Il deposito ripristina la doppia fiducia e riprova dopo un ritiro fallito. 799 prove locali superate e 14 saltate.
Da confermare in Actions il motivo storico e il ritiro con le JVM reali.
1 gennaio 2027 - [Task 1388, riavvio dopo lo stacco](OUF_STACCO_1388.md).
Riprodotto offline l'arresto fra due moduli dopo una risposta USR1 persa.
Corrette ripresa automatica, pubblicazione delle ricevute e diagnosi della macchina.
Da osservare al prossimo stacco i codici di avvio e guardiano e l'ora di uscita di Ingestion.
La causa del singolo incidente rimane aperta.

1 gennaio 2027 - [Task 1386, relazioni ordinarie](OUF_RELAZIONE_ORDINARIA_1386.md).
Il laboratorio propone tramite il client THS del titolare e aspetta la classe pubblicata.
Verificati offline catalogo MCP e ciclo delle due relazioni in Semantic. Restano i due ordini della prova integrata.

1 gennaio 2027 - [Task 1377, ricerca dal vivo](OUF_RICERCA_DAL_VIVO_1377.md).
Il laboratorio controlla le destinazioni, riconcilia EXCLUDE e lega il riavvio alla seconda ricerca.
Le due parole sono ammesse nella prova Java locale. MCP aggiunge proposte generiche anche dopo una ricerca per titolo vuota.
D245 resta incompleta se la scheda non presenta una colonna senza proposte. Nessuna prova integrata.

31 dicembre 2026 - [Task 1357, doppia fiducia TLS](OUF_DOPPIA_FIDUCIA_1357.md).
Con Onboarding attivo il gestore ignorava i tempi scritti accanto alla tabella dalla prova generale.
Il laboratorio applica i tempi dopo la lettura del profilo iniziale, verifica il giornale e si ferma dopo 60 osservazioni invariate.
129 prove offline superate e una saltata per permessi Linux. Resta il caso TLS su GitHub. Nessuna modifica al gestore installato.
31 dicembre 2026 - [Task 1356, impostazioni della prima installazione](OUF_IMPOSTAZIONI_1356.md).
Verifica offline sui sei moduli. Aggiunti tenant dei log protetti, origine THS Semantic e impronta Gateway delle revoche.
Restano da definire il mittente e lo scope delle revoche di riga, gli ID per la sonda del primo lotto e il fuso delle date Excel. Nessun intervento sul sito.

31 dicembre 2026 - [Task 1329, orologio M8 e banco QEMU](OUF_OROLOGIO_M8_1329.md).
A5 limita timesyncd attivo a 512 s e conserva l’attesa per sincronizzazione. Il banco sintetico usa una fonte SNTP legata all’host.
332 prove locali superate e una saltata per permessi POSIX. Da verificare sul server e su VM nuova in Actions e WSL.
31 dicembre 2026 - Task 1335. [Collegamenti, rinnovo CA e lettura dello stato](OUF_COLLEGAMENTI_RINNOVI_1335.md).
La prova attende il piano attivo, aggiorna entrambi gli elenchi nei due ordini e verifica pagine MCP, ambiguità e diniego.
Corretto il confronto con l’ora di emissione della CA. `ouf-stato` distingue attesa e guasto.
In locale 301 prove superate, una saltata per permessi Linux e due controlli CI separati superati.
Restano il banco, GitHub Linux e il permesso di gruppo del task 1336. Nessun intervento sul sito.

31 dicembre 2026 - Task 1326. [Letture delle banche e scrittori dei moduli](OUF_LETTURE_BANCHE_1326.md).
Corrette le letture di catalogo, worker, frame, indici, pratica, lotto, testimoni UDP e salute MCP.
Prove locali con 639 superate e 17 saltate, poi 126 superate e una saltata sulla ripresa.
Restano il confronto PostgreSQL e il collaudo sul sito. La vista di salute MCP richiede il nuovo sigillo A5.

31 dicembre 2026 - Task 1315. Kit per versione, 60 test offline superati.
Il kit verifica runner, livelli delle immagini e copie dei sorgenti A5.
Resta da verificare su GitHub la raccolta reale e il nuovo esito delle 119 segnalazioni.
31 dicembre 2026 - [Task 1314, prova generale sulla finestra A5](OUF_PROVA_GENERALE_1314.md).
La suite offline ha superato 418 prove con quattro salti. Su GitHub restano da verificare i sei rientri, i limiti PostgreSQL, le risposte APISIX, il lotto UDP e le durate delle fasi.

31 dicembre 2026 - [Task 1307, macchina sintetica](OUF_PROVA_MACCHINA_1307.md).
Ripresa HUMAN, gate, timer, TLS, collector e grant verificati offline.
Da provare i riavvii reali e il collaudo di installazione. Pratica e lotto UDP restano fuori da questa prova.
31 dicembre 2026 · Task 1306. [Ripresa D-213](OUF_RIPRESA_MODULI_1306.md) verificata offline
prima di AVVIO, dopo READY e prima del bootstrap con IAM esterno. Prossima verifica
sulla VM con stacchi reali, incluso il riavvio del daemon durante la manutenzione MCP.
31 dicembre 2026 · Task 1305. [Ripresa di APERTO](OUF_GATEWAY_RIPRESA_1305.md)
provata offline sullo stesso run, con timeout e interruzioni del giornale.
Restano la prova a freddo con il 1306 e il confronto LIST/GET su APISIX 3.18.

31 dicembre 2026 · Task 1281, secondo giro. A5 conserva il contesto pubblico
del Gateway nel `.held` e riporta il motivo anche alla ripresa. Il primo
AVVIO dopo Onboarding arriva ad APPLIED [nella prova offline](../tests/test_a5_consegna.py).
La causa sulla macchina resta aperta. Alla prossima corsa leggere le righe
`Codice` e `Contesto` del riepilogo, senza cancellare il giornale.

30 dicembre 2026 · Task 1281. In fase moduli il primo ripristino del Gateway
può lasciare `gateway-head` a `null`. A5 rimanda la transazione al Gateway
prima di ripianificare. [Prova offline](../tests/test_a5_consegna.py)
con custode locale. Il contenuto del puntatore della macchina resta da verificare.
31 dicembre 2026 ? D-213, proposta iniziale dei permessi (1282).
Il compilatore di Onboarding 0600944a accetta offline la proposta di 12 voci.
La pubblicazione HUMAN della base include ora la lettura delle definizioni
Semantic per Onboarding. Il modello CSV resta nella scheda THS.
Restano da verificare i laboratori estensioni e tls su una nuova installazione.

31 dicembre 2026 · [Collegamenti fra elenchi, task 1297 e 1275](OUF_3F_1275.md).
Confronto delle 22 fixture con Onboarding superato. Prova estesa a pubblicazione governata,
attese D-155, saturazione e recupero graduale. Verifica offline, con 232 test Python e 15 della pagina superati.
Restano la decisione sull’autorità per un singolo gruppo, la copia della fixture MCP e la prova
su macchina con distinta aggiornata. Nessun aggiornamento del sito.

30 dicembre 2026 · [Copie e avvisi A5, D-245](INSTALLARE_OUF.md#copia).
La chiave pubblica abilita le copie su richiesta. I timer richiedono una scelta esplicita.
Posta facoltativa e registro filtrato dei tempi dell’API verificati con prove locali.
Restano da provare su macchina isolata la copia completa, il ripristino, i timer,
il registro effettivo e la consegna SMTP.

29 dicembre 2026 · [Rinnovo OntoPiA A5](OUF_A5_SERVIZI.md#aggiornamento-settimanale-di-ontopia).
D-229 riconcilia la copia con il frame D-141 prima di avviare Semantic.
Il ritorno governato richiede Semantic con V58. Restano da verificare sul
sistema isolato l'avvio dopo interruzione, la ripubblicazione con ACK e
indici e la memoria della costruzione sul mirror completo.

26 dicembre 2026 · Task 682. La [generazione nuova](OUF_MODULE_RELEASE.md#generazione-nuova)
richiede un secondo PostgreSQL 17 e due approvazioni distinte per istanza e bootstrap.
Supera la procedura di convivenza del task 674. Verifica locale con doppi.
Prossimo passo per l'architetto, eseguire la [prova Docker](../tests/integration/test_postgres_generation.py)
su Linux isolato, poi qualificare gli artefatti, compreso SQL MCP 032 ove richiesto.
Nessuna installazione sul sito.

26 dicembre 2026 · Task 674. Dopo la review, la [generazione nuova](OUF_MODULE_RELEASE.md#generazione-nuova)
richiede isolamento preesistente, ricevuta per modulo e prova SQL prima della migrazione.
Provate in locale con doppi le interruzioni e le riprese. Restano da qualificare su un
ambiente isolato HBA effettiva, autenticazione, driver, percorsi separati e ritorno.
Nessun intervento sul sito.

26 dicembre 2026 · Task 565. [Open data](OUF_ROW_MODEL_PROFILES.md#open-data) preparati e spenti.
Prove locali con dati sintetici. Nessuna modifica al sito.

25 dicembre 2026 · Task 491. [Ripartenza automatica e memoria dei servizi](OUF_SERVICE_SELF_RECOVERY.md)
disponibili nel codice e spente. La politica `on-failure` di Docker è stata
provata e scartata. Aggiunto il programma che aggiorna la chiave pubblica
dell'emittente, non ancora avviato da nessun servizio. Nessun intervento sul sito.

15 dicembre 2026 · Task 94-c. L'[impronta v5 di D-144](design/SEMANTIC_ROW_MODEL_SWITCHES.md#materiali-e-credenziali-runtime-task-94)
conserva i byte della configurazione e verifica le credenziali opache
tramite struttura e metadati stabili, anche sul CID entrante. Gli URL
`file:` ambigui vincolano tutti i byte. Il calcolo iniziale richiede due
letture uguali a distanza di almeno 250 ms. Al gate basta una lettura
completa validata che confermi il pin. Le riletture ogni 25 ms rispettano
la scadenza condivisa (700 ms su v27). Prove con orologio simulato.
Tempi sul sito da verificare. Dopo la review rifissare
il kit 46, rigenerare i pin dei materiali e la ricevuta di calcolo. Nessun intervento sul sito.

15 dicembre 2026 · Task 91-d. [D-144](design/SEMANTIC_ROW_MODEL_SWITCHES.md#stato-sql-e-digest-locale-d-144)
sostituisce i controlli remoti di D-141 con due letture SQL V33 e il
calcolo isolato con #88. Il [vincolo v3](design/SEMANTIC_ROW_MODEL_SWITCHES.md#vincolo-del-sito-per-d-144)
ammette `spring.application.name` dagli YAML attivi #85/#88. D-080
conserva l'ordine ENV dell'origine nella CREATE del mirror B.
Solo verifica offline. Restano D-080 hosted
88a/88b con confronto HTTP e ritorno urgente, qualifica PostgreSQL della
transazione A2, pin del JAR e materiali del sito, rigenerazione e
riqualifica del kit 46. Nessun cambio sul sito.

14 dicembre 2026 · Task 90. [Drain discovery D-141](design/SEMANTIC_ROW_MODEL_SWITCHES.md#conferma-della-quiete-in-a2)
verificato offline con il motore simulato per 45 → 46 → 47. A2 conferma
la quiete V33 sotto lock durante l’apertura. Lasciare #85 su `ACTIVE/LEGACY`
finché il lavoro residuo è risolto. Restano la verifica PostgreSQL e la
qualifica della sequenza sul sito. Nessun intervento sul runtime.

14 dicembre 2026 - Task 89. Verificata offline la guardia row-model con `queue.role == semanticDatabase.user` (`ouf_semantic`). Resta da ripetere sul sito il check R3 46 con il kit aggiornato.

## Sprint 05 · Task 88 · ENV di origine Semantic · 14 dicembre 2026

Riprodotto e corretto offline il rifiuto del configtree e del file Java
ereditati dalla 45. Il [book R3](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140)
e A2 controllano l’origine firmata e le chiavi esposte dai bind. Le fixture
coprono la proiezione della 46 e il delta di B. Nessun cambio sul sito.
La correzione della PR #340 gestisce quoting, escape e commenti negli
argfile Java e ricontrolla i mount della richiesta prima della CREATE.
La guardia congiunta A2 resta rossa su `pipeline.py` rispetto a `e24be8f0`.
Il coordinatore aggiornerà il riferimento dopo la review. Resta da
verificare il preflight della 46 con il kit aggiornato.

## Sprint 05 · Integrazione congiunta A2 · 14 dicembre 2026

Il ramo di integrazione parte da `origin/main` e comprende
`sprint-05/task-76-flyway-locations` per UDP e
`sprint-05/task-77a-semantic-rowmodel-r3` per Semantic (77a–77e).
Si integra anche `sprint-04/task-09-promozione-a2` per il profilo
di sito, il seed, la scelta del runner e la promozione A2 per operazione.
Per Semantic vale la sequenza D-140 con il drain D-141 su V33.
D-139 resta nel registro per tracciabilità. La posizione di riferimento
rimane la 45. Le prove sono offline, senza interventi sul sito.
Con chiavi duplicate, `initial` e `promotion` verificano il commit prima
di delegare il diniego a `bootstrap.decode`. Il profilo completo mantiene
i controlli del task 77. Restano da verificare gli hunk di installer e
pipeline prima che il coordinatore aggiorni i riferimenti di `DEP_58LO_03`.

## Sprint 05 · Task 77e · D-141

Restare sulla 45. Il [drain R3](design/SEMANTIC_ROW_MODEL_SWITCHES.md#svuotamento-della-discovery-d-141)
richiede V33 già applicata, timeout esplicito, grant operazioni e controllo
aggiornato separato. Doppia prova prima dello stop e del rilascio del gate.
La [ripresa per ruolo](design/SEMANTIC_ROW_MODEL_SWITCHES.md#ripresa-dello-stesso-ruolo)
conserva il primo `BEGIN` anche se il polling o le verifiche prima dello
stop si interrompono. Per #85 verificare la procedura urgente e l'attivazione `LEGACY`.
Solo fixture offline. Restano integrazione, D-080 per A e B, review e D-072.

## Sprint 05 · Task 77d · Semantic R3 D-140

[Book in due passi](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140) e
[ruoli e frame ammessi](design/SEMANTIC_ROW_MODEL_SWITCHES.md).
Si firma solo la posizione successiva. Dalla 45, A firma la 46 e cambia
solo immagine. Se A fallisce, il ritorno 47 ripristina il CID #85 e chiude
il percorso. Con A verificata, il custode può riassegnare la 47 ancora
libera a B. B attiva tripla e mirror sulla stessa immagine. Solo in caso
di ritorno da B si firma la 48 per riavviare il CID di A con ENV della 45.

Review 77c/d · [Controlli prima dello stop](design/SEMANTIC_ROW_MODEL_SWITCHES.md#controlli-prima-dello-stop).
Al terzo giro A2 e book usano l'elenco dei prerequisiti di ciascun ruolo
nel verificatore comune. Prima dello stop A2 riconferma anche i byte
dell'indice degli input e le impostazioni. Per B controlla manifest,
chiusura di A e review complete di apply e firma dal run emittente
fino all'ultimo retry, anche nella ripresa senza nuovo start.

Prove offline. Nessun apply. Restare sulla 45 fino ai pin CI task 80,
alle qualifiche incluse le due D-080 ora su V33, alla review Deploy e alle
approvazioni D-072.

## Sprint 05 · Task 76 · Flyway e row-model UDP

Il [frammento UDP](../profiles/row-model/udp-module-release.json) vincola il candidato
alle due directory del JAR e alla sequenza V47 → V48 → V49.
Verificati offline il piano, il controllo dei checksum e il ritorno simulato.
Le [regressioni della review](../tests/test_module_release_flyway.py) confermano
il rifiuto degli alias JVM con virgolette interne e dei riferimenti a file di opzioni
in ambiente e nel comando. Dopo il fallimento di `native` nel run 49161638429,
il lettore segue i riferimenti locali dei manifest. La simulazione di `flyway.jar`
con `lib/*.jar` elencati su più righe passa. La review si ferma prima del segnale
se `extra.jar` aggiunge V50 in `db/lot`. Resta da confermare in CI l’esito di
`native` per Semantic, Ingestion e UDP.
Per il rilascio integrare il frammento nel profilo privato e verificare
[storia e vista per replica](OUF_ROW_MODEL_PROFILES.md#flyway-per-il-candidato-udp).
Nessuna migrazione eseguita sul sito.

## Sprint 04 · Task 09 · Ordine dei dinieghi A2

L'executor verifica il profilo completo prima dello stdin e valida la
richiesta prima del lock operativo. Le prove locali sui dinieghi passano.
Il task 09 ha fissato il riferimento `52c37abb` per i due script A2.
Nell'integrazione `DEP_58LO_03` segnala scostamenti nell'installer
rispetto a `52c37abb` e `15365bb6`, e in `tools/privileged_executor/pipeline.py`
rispetto a `15365bb6`. L'executor coincide con `52c37abb`.
Restano la review degli scostamenti e la CI Linux. Nessuna modifica al sito.

## Sprint 05 · Task 79c · Semantic #88, D-140 e D-141

Restare sulla 45. I [due dispatch D-080](PROCEDURE_RILASCIO.md#semantic-t2-d080-88-dispatch)
sono pronti per la review. Il profilo 88a prova 46 e 47, con un secondo
giro obbligatorio per il ritorno urgente a #85. Il profilo 88b prepara
V32 con #85 e prova 48 e 49 con #88 e cambio dei provider. Batch acceso.
La correzione della review 79c richiede replay e rifiuto durante DRAINING,
fotografia delle impronte in ACTIVE prima dello svuotamento di #88 e tempi
PostgreSQL nella ricevuta. I 48 test D-080 e i 4 test del rilascio Semantic
sono passati in locale con dati sintetici. Mancano esecuzione hosted,
ricevute firmate, confronto delle immagini, review Deploy e approvazioni D-072.
Il caso D-139 sotto resta storico.

## Sprint 05 · Task 79 · Ritorno 47 di Semantic (D-139)

Restare sulla 45. Il [dispatch D-080](PROCEDURE_RILASCIO.md#semantic-t2--ritorno-47-d-139)
49157174481 ha superato baseline #85 e candidato #87. Al ritorno su #85
la readiness è UP, ma il replay identico della discovery riceve HTTP 409
`SEM_DISCOVERY_IDEMPOTENCY_CONFLICT`. Semantic include nell'impronta il
mirror OntoPiA, abilitato solo sul candidato nella fixture.

Il confronto con Deploy 77b (registro di lavoro riservato) precisa il blocco della 47.
Prima di ripetere la prova, verificare sulla 45 mirror, policy e batch
effettivi. La 46 li conserva. Senza mirror #87 non valida il catalogo.
Aggiungerlo solo sulla 46 riprodurrebbe il 409 con la policy predefinita.
Se è già attivo, la sola tripla non cambia l'impronta. Anche la prova batch
ereditata richiede un cambio estraneo a D-139. Mancano ricevuta firmata,
verifica dell'immagine destinata alla 46, review Deploy e approvazioni D-072.
Il risultato D-136 riguarda la coppia precedente. La riserva verso #81 è ritirata.

## Sprint 05 · Task 53 · Semantic T2 e D-136

[Procedura di ritiro](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ritirare-il-ritorno-precedente).
Codice e prove offline per conservare il ritiro 44 e riassegnare la 45
all'andata #85, con ritorno a #81 sulla 46. Nessuna modifica al sito.
Prima del ritiro servono review Deploy, prova D-080 di #81 dopo
scritture #85 con V30–V32 e verifica di testa 44 e disponibilità 45/46.
Sottoporre al custode un solo delta A2.
## Sprint 05 · Task 71 · Semantic D-080 prima del ritiro della 45

[Dispatch parametrico](PROCEDURE_RILASCIO.md#semantic-t2--dispatch-d-080-prima-del-ritiro-della-45)
per #81 → #85 → #81 preparato nella worktree. Verificati offline gli ZIP e le
migrazioni dei JAR, con V1–V29 identiche e sole aggiunte V30–V32.
Resta da eseguire il dispatch su runner GitHub ospitato e far verificare a
DBA e owner la ricevuta firmata del ritorno di #81 su V32 popolata.
D-136 resta condizionata a questa prova. Nessun ritiro o cutover eseguito.

## Sprint 05 · Task 37 · Profili spenti

[Profili, matrice e ritorni](OUF_ROW_MODEL_PROFILES.md) sulla base locale #316/#317.
La review 06/06b riporta la CI nativa verde per #317. Le prove locali di
37 usano esportazioni sintetiche. Restano da congelare i candidati 31–36,
confrontare gli export reali e qualificare ciascun salto D-080 sul DB
popolato. Nessuna reinstallazione A2, apply o apertura. V rimane separata.

## Sprint 05 · Deploy #317, prova APISIX D-129

Il secondo log CI identifica `ENDPOINT_DELTA` senza i valori di inspect.
La prova offline riproduce il blocco se l'hostname ereditato riporta il
CID breve precedente negli alias. La fixture usa ora il suo alias stabile
anche come hostname. Prima dello stop si verificano anche gli indirizzi
già valorizzati e le opzioni aggiunte. Restano da confermare sul motore
la diagnosi, la firma e il ritorno D-080. In caso di nuovo blocco il test
nativo riporta il confronto per campo senza valori privati.

## Sprint 03 · Chiave APISIX D-129

Il candidato locale aggiunge il flusso A2 per la chiave batch e il ritorno
del predecessore. La preparazione del file root e la prova sul sito restano
pendenti. [Procedura](OUF_APISIX_RUNTIME_KEY.md)

## Sprint 03 ? D-104 / D-131

Il candidato Deploy porta il listener D-104 e il precheck di laboratorio
con due percorsi espliciti. La prova D-131 richiede tutti i nodi approvati
e una rilettura sotto lock prima dell?apertura MCP?Gateway, per i soli due
giri D-129. Restano da qualificare lettore e consegna sul sito. L?opt-in
del laboratorio resta `HELD` fino alla prova di sito.
[Procedura](OUF_D131_AUTHORITY_ABSENCE.md)

Il candidato B-3 per M8 vincola al piano CID e nomi dei predecessori
MCP e Onboarding in custodia. Le prove locali coprono i frame dopo 11e,
15 e 19b. La qualifica sul sito resta pendente.

Il candidato fix4 di Deploy #312 aggiunge il recinto `bridge` a D-104 per
il traffico sulla stessa bridge. Apertura e chiusura applicano insieme le
tabelle `inet` e `bridge`. La prova di diniego sul sito resta al kit #18.
[Runbook D-104](OUF_D104_MANDATE_INSTALLATION.md#acl-dei-due-ricevitori)

## Sprint 03 · ripristino del checkout sui runner self-hosted

Il candidato locale ripristina il checkout completo in 77 passi su
71 workflow e verifica i file necessari prima di proseguire. Il run
`48527519377` aveva ereditato il checkout parziale e il modulo Python
di trasporto MCP risultava assente. La verifica sul runner resta pendente.
[Inventario nel log](OUF_M2_CHECKPOINT_LOG.md#10-dicembre-2026--ripristino-del-checkout-sui-runner-self-hosted)

## Sprint 03 · contratto di rilascio MCP D-129

Il candidato locale ammette MCP #143 dalla base 029 con la coppia 030/031
fissata dal publisher. Il workflow pubblica la review delle migrazioni e
apre automaticamente i job di retention solo con la review dell'esecutore.
MCP T2 resta soggetto al profilo `retentionAdmin032`. D-126 rinvia T2 a
dopo l'E2E, con rinumerazione sopra la 031 di D-129. Il kit operatore resta
in attesa di una revisione ammessa. Il merge attende la fine della finestra
Semantic.
[Contratto operativo](OUF_MODULE_RELEASE.md#mcp-d-129)

## Sprint 03 · R-081 / D-129

Il candidato locale A2 gestisce il rinnovo del lease nei plan di stop e
nel preflight della sonda C. Un nuovo dispatch può sostituire i puntatori
di uno stop con una ricevuta a zero effetti verificata. L'adozione root
lega l'eventuale ricevuta al proprio digest. Il profilo di Semantic può
abilitare il lotto di revisione nel CREATE. Restano da verificare la
qualifica su Linux e il collegamento al kit operatore.
Il giro 2 comprende la ripartenza T2 con l'ammissione dell'immagine
attestata, il limite temporale del comando nativo e la lettura del
profilo installato sullo stesso descrittore.
Il giro 3 ritenta il preflight quando G3 ripubblica lo stesso journal
`LEASE_READY` e conserva l'ultima diagnosi nativa di rinnovo alla scadenza.
Il giro 4 prepara il ritiro del ritorno #79 e l'ammissione 44/45 di
Semantic #81 nello stesso plan A2. La provenienza 43 resta disponibile
per la sonda C e la ripresa prima della firma. Il kit operatore richiede
l'aggiornamento dei binding privati e del pin della testa di review.
[Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

Il correttivo locale del 10 dicembre per il run `48495664594` assegna
un timeout proprio alla sonda C e al ripiano dello stop. Dopo una
lettura riuscita A2 verifica il lease corrente anche a finestra di
rinnovo scaduta. La verifica sul runtime R3 resta pendente.

## Sprint 03 · rilascio Semantic T2 da una testa avanzata

Il candidato locale aggiunge l'adozione esplicita in A2 delle teste R3
avanzate da adapter D-115 o quota D-107. Il cutover usa la ricevuta
approvata per partire dalla testa autenticata e conserva l'archivio
applicativo precedente. Restano da qualificare i due casi nel guest G3.
Il giro 3 riusa le verifiche di pubblicazione D-115, lega il ritorno
all'emissione della stessa finestra e registra la N+2 come base A2.
L'installer verifica l'immagine del book della coppia configurata più
recente, anche in presenza di pin generici per sequenze successive.
Il giro 4 verifica il mandato D-115 all'emissione firmata di ciascuna
acceptance durante l'adozione. Il controller live usa l'orologio corrente.
Il giro 5 porta la verifica storica nel book T2 e ripristina i byte
sigillati di `mandates.py` da `fca9eb25`. La rigenerazione dei book 43/44
spetta al coordinatore dopo il commit sorgente.
Il giro 6 ripristina il messaggio pubblico del lock A2 e corregge due
blocchi osservati nella CI della PR #307. Il preflight G3 copia la libreria
A2 per il caso forward. Il book valida il percorso di custodia come
stringa nel caso return. Il giro 7 verifica che `DEP_58LO_03` passi su
`fca9eb25` e riporta il delta A2 entro il vincolo sulle posizioni
sorgente. La fixture G3 usa il percorso Docker pubblicato dall'ingress
firmato per l'adozione forward e il prepare return. La qualifica completa
nei due guest resta pendente.
Il giro 8 riporta la scrittura dei marker di chiusura in `Cutover.retire`.
Il giro 7 aveva cambiato il writer registrato nei sette scenari A2.
Passano la matrice portabile su Windows e `DEP_58LO_03`.
Per il lease kernel di generazione 3 il book si ferma prima della firma.
[Procedura](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md)

### Adozione della testa 42 con journal vivo

Il preflight di sito del giorno 8 ha rilevato `R3_INPUT_HASH_DRIFT` sul
journal del coordinatore referenziato da `site.baseInputs`. Il candidato
verifica lo stato corrente solo quando il pin punta al journal dell'owner
vincolato. Le copie storiche e gli altri ingressi mantengono il controllo
SHA-256. Il caso G3 forward usa il percorso vivo con l'hash precedente al
rinnovo. Restano la rigenerazione dei book 43/44 a cura dell'owner e la
verifica su sito.

## Sprint 03/task-gw-store-perm · D4 Gateway T2

Preparato l'apply governato per l'accesso di gruppo allo store operativo
esistente. Il candidato conserva la preimmagine per il ritorno e verifica
i valori caricati da systemd e l'accesso con un account del gruppo.
La verifica su un nodo Linux con systemd resta da eseguire.
[Procedura operatore](OUF_GATEWAY_OPERATIONS_STORE_GROUP_WRITE_20261207.md)

## Sprint 03 · D-107 sopra la finestra adapter

Il candidato quota parte dalla 42 con adapter Gateway #152 e Semantic T2.
La 43 sostituisce il southbound, la 44 ripristina quello della 42 e la sua
acceptance. L’intero percorso conserva l’adapter della 42. Prima della
finestra occorrono la 42 in esercizio, sequenze 43/44 libere e la qualifica
nativa. A2 accetta un profilo quota fino alla 44.
[Procedura D-107](OUF_SEMANTIC_PROVIDER_QUOTA_D107.md) · [Report del porting](OUF_D107_V42_REPORT.md)

## Sprint 03 · finestra R3 per la grammatica Gateway

Il candidato locale prepara D-115 dalla 41 Semantic T2 alla 42 adapter, con
ritorno alla 43 sul CID e sull'acceptance adapter della 41. Il profilo A2
della finestra esclude il ritorno Semantic T2 sulla 42. Il candidato fissa
Gateway `25b72ca50bda2659dfecffc6f90cd2ffb874081f`. Passano in locale i 117
test v42 e i 44 test storici v40 sui blob fissati. Prima dello stop
servono la conferma della testa Gateway #152, l'immagine attestata e le
ricevute G3. [Procedura](OUF_R3_ADAPTER_GRAMMAR_WINDOW_20261207.md)

## Sprint 03/task-sem2-activate · procedura per il 7 dicembre

Preparata la procedura Semantic #75 → T2 su R3 40 → 41 con ritorno 42.
I quattro book hanno provenienza nel merge della PR #283. Il GO resta legato
alla custodia D-115, alle qualifiche G3 e D-080, al profilo A2 installato e al
preflight di sito. La procedura indica i riscontri da acquisire prima del
dispatch e i checkpoint da verificare nei journal. [Procedura operatore](OUF_SEMANTIC_T2_ACTIVATION_20261207.md)

## Sprint 03 · R-050 · preflight Gateway

Il Blocco 1 usa il lettore non interattivo per custodire l'export APISIX
in un file root `0600`. Il confronto lega lo ZIP originale alla ricevuta
`APPLIED` e verifica le due rotte F3, la copertura e le rimozioni.
Passano 15 test su fixture. Restano il confronto sul VPS con il journal
corrente e la prova chatbot di `urban.object.related_search` su una relazione nota.
[Procedura](PROCEDURE_RILASCIO.md#25-chiudere-r-050-sulla-linea-3)

## Sprint 03 · PR #289 · terza review del riavvio

Il candidato locale riusa la prova Java `Started` per lo stesso CID e `StartedAt`,
anche dopo la rotazione dei log. La proiezione Docker include l’`Image` necessaria
a verificare il journal compatto. Le regressioni portabili passano. La prova Docker
nativa resta da eseguire su Linux. [Riavvio governato](OUF_PLATFORM_RESTART.md)

## Sprint 03 · PR #290 · banco G3

Il candidato locale riprende runner, workflow e regressioni G3 dalla PR #289
(`d6d8efc8`), verde nel run `47710221103`. Il runner seleziona il motore per
scenario. V5 nel guest usa l'interfaccia `reboot`/`verify` del motore di sito e
mantiene la verifica dei proprietari dei socket con `check-engine.py`. Passano le
suite locali dell'harness e di V5. La qualifica in VM della PR #290 resta pendente.
[Runbook V5](OUF_VLINE_ACTIVATION_20261206.md#preflight-in-sola-lettura)

## Sprint 03/task-89 · stop parziale Semantic T2

Per il run 47090705786 l'owner ha riportato `RENEWAL_TIMEOUT` allo stop compensativo. Sulla testa 38 l'adapter è rimasto vivo all'epoca 41, con southbound fallito e lease `QUIESCED/false`. Il candidato locale aggiunge il dispatch manuale `direction=compensate` con review protetta e ricevuta richiesta dal ritorno. Il cutover resta `HELD` in attesa di installazione, letture correnti e riconciliazione in esercizio. [Procedura di ritorno](PROCEDURE_RILASCIO.md#semantic-t2--riconciliare-lo-stop-parziale-prima-del-ritorno)

Il task-89-b ripristina la parità T2 dei quattro moduli Python interessati. Passano il controllo degli hunk, la verifica della riga pubblica `mandate.py:81` e gli otto casi di compensazione. [Test di parità](../tests/test_module_release_no_delta.py) · [Test di compensazione](../tests/test_privileged_executor_compensation.py)

Il task-89-c richiede il supervisore `active/running` con journal `WAITING` per riconciliare la coppia ferma. Plan e apply del ritorno rileggono e confrontano le epoche dei due CID con la ricevuta. Una collisione di digest prima dello stop consente un nuovo piano approvato quando il journal prova zero richieste Docker. La riconciliazione in esercizio resta pendente. [Regressioni di compensazione](../tests/test_privileged_executor_compensation.py)

Il task-89-d ripristina i nomi `Cutover.execute_phase` e `Cutover.execute_phase.<locals>.accept` registrati nel journal. La preparazione del piano passa a un helper in coda, preservando le posizioni T2. La matrice offline passa con 17 test superati e il caso con Engine isolato saltato. [Matrice revisionata](../tests/interruption_matrix.json)

Nel run 47128840894 il plan di compensazione si è fermato con `PARTIAL_STOP_COHORT_DRIFT` sulle tabelle `inet` e `bridge` southbound presenti a CID fermo. Il task-89-e richiede una nuova lettura R3 che le leghi alla preparazione dell’epoca 41 sotto la testa 38, alla struttura registrata e al lease senza membri. L’apply ferma l’adapter e, se la coppia southbound è ancora presente, usa il rollback del proprietario preexec prima della nuova verifica di chiusura. Per la prova in esercizio occorre ripubblicare `stop-38` con il candidato fissato alla revisione reviewata. [Operatore R3](../tools/semantic_provider_r3/operate.py) · [Pin attuale](../ops/vps/r3-runbook-pins-v37-v38.json)

Il task-89-f richiede il file `broker-denial-prepare.json` con `COMMON_LOCK_TIMEOUT` per il CID southbound dell’epoca 41. Il plan con residui richiede anche entrambe le tabelle dell’adapter vivo. È disponibile una bozza offline del book con il pin sorgente disabilitato. La consegna richiede il commit sorgente approvato, la rigenerazione del book e l’aggiornamento del solo ruolo `stop-38` nel profilo A2. [Controllo R3](../tools/semantic_provider_r3/operate.py) · [Installatore A2](../scripts/install-ouf-a2.py)

Il plan di `stop-38` su `c80ae973` si è fermato con `R3_INPUT_OR_IO_UNPROVEN` nel ramo che legge `nft -j list tables`. La distinta di 138 blob ometteva `lease_kernel_g3.py`, importato dentro `operate.command`.

Il candidato locale fissa i quattro wrapper a `f45eb19d`. Il generatore segue gli import con AST dai punti d'ingresso e dagli input letti per percorso. La distinta comune contiene 151 blob e quella autostart ne contiene 153, con verifica separata dell'unità systemd. La consegna isolata raggiunge il lettore nft con una risposta simulata. Per `stop-38` restano la pubblicazione del book, l'aggiornamento del profilo A2 e la nuova prova in esercizio. [Generatore](../scripts/gen_r3_runbook_delivery.py) · [Registro funzionale](../releases/storage-functional-status-20261107.json)

## Sprint 03 · parità T2 dopo il merge del driver g3

`DEP-58LO-03` usa il merge `4686a068` come riferimento per i cinque file
modificati dalla PR #251. Il controllo continua a verificare gli hunk di
quei file anche se tornano alla versione T2. [Test di parità](../tests/test_module_release_no_delta.py)

## Sprint 03/63s · driver finestra g3

Il candidato locale orchestra i controller D-050 e R3 con piano approvato,
indice atomico e riconciliazione di claim e ricevute. La tabella usa la testa
autenticata come confine D-080. I casi 63s con controller di fixture coprono
avanti, R1–R3, tagli di processo, reboot, invocazione doppia, scadenza e
inibizione. Il 63s-c recepisce la review Astra e associa sequenza ed epoche
alla ricevuta di baseline approvata. Il 63s-d corregge il predecessore usato
nei retry a fixture, il digest dell?epoca e la preparazione del guard VM.
Il caso firmato chiama l?issuer consegnato e verifica il taglio al claim,
la ripresa dopo reset e il ritorno fino al finalize N+2. Il 63s-e ferma
in `HELD` il ramo avanti dopo un reset fra CAS e upgrade. Propone R2
dopo la verifica sotto lock del guard e delle evidenze della transizione.
I due casi VM di ritorno coprono la selezione di N+2 e il finalize.
Il 63s-f corregge il `R3_DOCKER_RUNTIME_DRIFT` osservato nella PR 251.
La fixture registra il runtime del guest con il nome richiesto da R3.
Prima dell'apply di stop, il banco confronta binario, hash e socket del piano
con le ricevute compose/osservatore e i CID, PID e runtime con la baseline.
La qualifica a due boot della correzione resta pendente.
Su `7c67d02f` il plan di stop passa. La fixture cercava di chiudere le epoche
da un'unità con `/etc` in sola lettura. Il 63s-g sposta quelle scritture nel
processo di fixture del runtime e lascia al supervisore la quiescenza. Il
driver limita `apply stop` a 80 secondi o alla chiusura della finestra, se
precedente. Verifiche offline eseguite, ricevute guest ancora pendenti.
Il 63s-h allinea il wrapper del banco al parametro `budget_seconds` della
CLI e valida i tipi della ricevuta prima di calcolare le scadenze. Il
primo `status` simulato sulla `window.json` del banco restituisce `READY`
con `next=preflight`. La riesecuzione dei casi nel guest resta pendente.
Su `df37cf9a` passano 49 casi su 51, incluso lo staging nativo.
Il 63s-i corregge il controllo nft del banco dopo lo staging. I due casi
con fixture v25 richiedono `provider_0` e `provider_1` vuoti in entrambe
le famiglie. Il banco ricava i set attesi dal kernel g2 iniziale e usa lo
stesso vincolo dopo reboot e ritorno. La regressione offline passa. Le
ricevute dei due casi nel guest restano pendenti.
Il 63s-j confronta sotto lock le epoche terminali dei CID con la ricevuta
di stop. Un secondo boot su g3 con R2 selezionato e N+2 ancora da firmare
resta `HELD` in attesa di qualificare il nuovo guard. Al reboot il driver
riconosce un upgrade già pubblicato e permette di registrarlo dall'approvazione
esistente. Solo `plan` può creare la directory di custodia. La qualifica
di runtime e supervisore reali resta aperta. Il banco usa runc con il nome
del runtime R3 e pubblica il readback tramite fixture.
[Guida operatore](OUF_G3_WINDOW_DRIVER.md) · [Banco VM](OUF_G3_VM_QUALIFICATION.md#driver-dalla-consegna-sigillata-fino-allo-staging-d-050)

Il 63s-k aggiunge il caso `g3/window-live-lifecycle`. Il driver esegue
stop e ritorno R1 nello stesso boot. Il banco legge le epoche del runtime,
la chiusura del broker e il lease del supervisore effettivo. Il caso resta
in attesa di una base Debian con ammissione OCI/rootfs D-042/D-047, peer
locali e baseline g2 attiva. In questa sessione QEMU è assente e WSL è
inaccessibile. Il NO-GO allo stop resta aperto.
[Banco live](OUF_G3_VM_QUALIFICATION.md#ciclo-di-vita-ammesso-e-ritorno-r1)

Il 63s-l rimuove il caso live dalla matrice ospitata per assenza di un
runner con base ammessa. Il caso locale resta disponibile. Nei due
ritorni R2 il supervisore di fixture pubblica il readback N+2 atteso
dall'upgrade. Restano le ricevute guest e la prova del lifecycle e del
readback reale nella finestra VPS stop → R1.
[Banco VM](OUF_G3_VM_QUALIFICATION.md#ciclo-di-vita-ammesso-e-ritorno-r1)

Il 63s-m corregge il publisher della fixture R2 dopo il timeout dei due
start N+2 nella run manuale 46926310147 (34/36). Epoche e lease sono
pubblicati dopo le due risposte Docker 204, a lock di ammissione
rilasciato, e verificati dal poll nativo prima dello smoke. Il banco
applica un budget driver inferiore al watchdog del guest e alla fase R2.
Verifiche offline eseguite. Restano le ricevute VM e la prova VPS del
lifecycle reale. [Banco VM](OUF_G3_VM_QUALIFICATION.md#driver-dalla-consegna-sigillata-fino-allo-staging-d-050)

Nella run 46931281173 su `93767791` passano 34 casi su 36. I due R2
escono da `apply start` con `HELD R3_READBACK_TIMEOUT`. Il 63s-n
chiude i casi di fixture al finalize N+2 con testa autenticata, g2
selezionata e CID fermi. La regressione separata verifica il timeout
entro budget dopo due richieste start. Restano le ricevute dei casi
aggiornati, la prova VPS stop → R1 e il ciclo di vita reale.
[Banco VM](OUF_G3_VM_QUALIFICATION.md#driver-dalla-consegna-sigillata-fino-allo-staging-d-050)

Il 63s-o rende esplicita la modalità `qualification-stop-r1` nella ricevuta
sigillata. La finestra ammette stop, selezione R1, start e smoke dopo la
preparazione. In entrambe le modalità R1 verifica ricevuta, piano e boot
dello stop prima della selezione e dello start. Il caso
`g3/window-qualification-r1` passa attraverso la CLI di fixture in locale.
Restano la ricevuta guest e la prova VPS con runtime e supervisore reali.
[Guida operatore](OUF_G3_WINDOW_DRIVER.md#prova-di-qualifica-stopr1)

Nella run 46934790657, `g3/window-native-stage` si ferma dopo il reboot con
`R1_STOP_BOOT_CHANGED` in `status`. Il 63s-p omette R1 quando il boot è
cambiato e mantiene `next=issue` con staging registrato. La qualifica
`qualification-stop-r1` restituisce `HELD` con le evidenze dello stop.
Il 63s-q estende la verifica al reboot prima della selezione R1 quando
`stopped=false` e la rotta di ritorno è assente. `status` restituisce
`HELD R1_STOP_BOOT_CHANGED` con la ricevuta dello stop e il frame live.
Passano 197 test G3 offline, con 10 skip su Windows. La riesecuzione nel
guest è pendente.

Il 63s-r gestisce il Docker del VPS da 47.253.935 byte. Driver, composer
e observer verificano in streaming gli eseguibili fino a 256 MiB e
mantengono aperto il descrittore per l'invocazione. Il banco
`g3/window-native-stage` usa il client Docker del guest di almeno quella
dimensione. Passano i test offline di custodia, invocazione e parità T2.
Le prove nel guest e sul VPS restano pendenti.

Il 63s-r-b recepisce la review Astra. Gli eseguibili verificati dal driver,
Docker compreso, sono eseguiti da copie sigillate in memoria. Il launcher
avvia Python dal descrittore verificato e il composer applica lo stesso
limite di 32 MiB usato per il launcher in esecuzione. La traccia classifica
gli eseguibili su descrittore usando dispositivo e inode. La verifica
nativa Linux resta pendente.

Il 63s-r-c acquisisce e mantiene aperti i descrittori dei lettori ammessi
prima della traccia del piano. Le scritture su spool di un `exec` di cui
la traccia non prova dispositivo e inode risultano inattese, anche se il
percorso torna a riferirsi al lettore ammesso. La regressione offline
passa. La qualifica nel guest resta pendente.

Il 63s-r-d sposta la fixture Python dell'observer da `/run` a `/root` e
verifica che il mount consenta l'esecuzione. Il diniego osservato su
`af29fe30` è compatibile con `noexec` su `/run`. Il test continua a
richiedere l'esecuzione dal descrittore e `BOUND_FILE_CHANGED` dopo la
sostituzione. Riesecuzione nativa Linux pendente.

## Sprint 03/88-c · provenienza del trasporto dopo il merge

Il selettore condiviso da moduli, Gateway e ammissione Semantic applica il fallback solo se `run.pull_requests` è vuota. Richiede la PR unita nel repository approvato, lo stesso ramo della run e la creazione della run entro il merge. L’elenco `state=all` per il ramo deve contenere soltanto la PR attesa, con numero, SHA e repository di testa corrispondenti. Entrambi i lettori rifiutano una risposta con altre pagine. Per Java e Semantic si applicano i controlli sul commit e sull’albero testati. Passano 93 test dei moduli con il timestamp gzip fissato in memoria nella fixture MCP, 66 di Gateway e 40 di Semantic. Saltate 24 prove native. La verifica in esercizio resta pendente. [Selettore](../tools/module_release/provenance.py) · [Test](../tests/test_module_release.py)

## Sprint 03 · integrazione del lotto g3

Il lotto riunisce consegna, osservatore live, composer e sonda C. La matrice contiene nove scenari g3 e tre r058. La chiusura VPS verificata offline comprende 151 sorgenti, incluse le dipendenze caricate a runtime. Restano la qualifica nel guest a due boot e le prove VPS. [Banco VM](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3)

## Sprint 03/63o · consegna del sorgente g3 al pin

Il wrapper prepara dai blob LF del pin un albero root:root con manifesto e binding per il fascicolo. Le prove locali coprono i rifiuti, il sigillo dello strumento e la chiusura isolata delle CLI. Il caso VM del CAS include ora la consegna nativa e il controllo della ripetizione. Restano la prova del guest e la consegna operativa. [Contratto](OUF_SEMANTIC_LEASE_KERNEL_G3.md#consegna-del-sorgente-al-pin--63o)

La revisione 63o-b verifica l'intero indice e i contenuti tracciati al pin, rifiuta i flag di esclusione Git e controlla ogni componente di `--repo` prima di risolverlo. Il frammento del blocco 02 nel contratto legge il manifesto JSON e verifica i digest della consegna. [Prove](../tests/test_r3_g3_delivery.py)

## Sprint 03/63p · osservatore live g3

Il candidato locale autentica la testa R3 e osserva i due CID, le foglie cgroup v2, le epoche terminali e il supervisore sotto i lock di D-050. La revisione 63p-b richiede un guard esplicito, rifiuta mount sovrapposti alle foglie ed esegue il launcher dai byte sigillati in memoria con stdout su pipe. Il banco traccia richieste Docker e scritture transitorie del plan oltre al confronto dello stato. Con 63p-c riconosce le richieste via alias del socket Docker tramite `st_dev` e `st_ino`. Restano la qualifica Linux del caso `g3/live-observer` e il pin della consegna operativa. [Contratto](OUF_SEMANTIC_LEASE_KERNEL_G3.md#riconciliazione) · [Banco VM](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3)

## Sprint 03/63q · composizione degli input g3

Il composer raccoglie in lettura i binding installati g2/R3 prima dello
stop e pubblica `site.json`, `g3-profile.json` e l'impronta da approvare.
La revisione 63q-b tiene i lock CID, autorizzazioni e coordinatore fino alla
pubblicazione, verifica la closure g2 e controlla i due ingressi systemd.
La revisione 63q-d richiede un `ReadWritePaths` strettamente più specifico
della directory coperta da `ProtectSystem`. Il job VM `143360350923` ha
fallito in `g3/compose-site`. La regressione locale riproduce il rifiuto di `/`
con `ProtectSystem=strict` prima del controllo del comando Docker. La correzione
tratta `/` come prefisso di mount e mantiene il requisito del discendente
stretto. Restano la nuova prova nel guest e la verifica dei binding effettivi.
[Comando e contratto](OUF_SEMANTIC_LEASE_KERNEL_MIGRATION.md#comporre-gli-input-privati-della-finestra) · [Test](../tests/test_semantic_lease_kernel_g3_site_composer.py)

## Sprint 03/63r · sonda C per A4 su g3

La revisione 63r-c ricontrolla sigillo, ammissione e membri nft nel namespace host prima di ogni invio HTTP, anche dopo l'attesa di N4. La sonda legge i listati nft via pipe con limite e timeout, senza acquisire il lock comune. Il caso VM `g3/governed-stop` invoca plan e apply della CLI sui due boot e verifica il diniego dell'indice e del piano precedenti. Restano aperte la ricevuta VM e la qualifica A4 sul VPS. [Blocchi A4 g3](OUF_PLATFORM_REBOOT.md#a4-g3--sonda-c)

## Sprint 03/63n · scenari g3 nel banco VM

Lo stop governato e il reboot da ACTIVE verificano la chiusura prodotta dal supervisore R3 e l’archiviazione del runner g3. Il caso di revoca passa dal gate di invio all’Engine con journal riconciliato e attende `OPERATION_NOT_OPERATE` con zero POST. Nel taglio fra nft e CAS, la persistenza dei file della migrazione dipende dalle sincronizzazioni del writer 63l. L’harness locale passa. La qualifica VM di questa revisione è pendente. [Guida del banco](OUF_G3_VM_QUALIFICATION.md#scenari-del-kernel-g3) · [Report 63n-d](../report-63n-d.md)

Il 63n-e aggiorna il sigillo candidato di `operate.py` al blob LF di `cde9a384`, che espone `OPERATION_NOT_OPERATE` al gate Engine. Passano entrambi i test di sigillo R3 e sonda C sui blob Git.

## Sprint 03/63l · migrazione D-050 g2 → g3

La revisione 63l-d rende durevole l’inibizione prima del piano, prepara i temporanei dell’emittente fuori dalla catena e applica il batch nft di ritiro con rilettura. Se il sigillo g2 cambia prima della firma, un nuovo piano riparte dalla testa N+1 e N+2 firma il sigillo corrente. Dopo la firma di N+2, un cambio prima del CAS richiede N+3. Le prove di ritorno dai tagli di upgrade rileggono anche lo stato con unità N+1 e wrapper N. La qualifica Linux e i due boot del banco restano da eseguire. [Contratto D-114](OUF_SEMANTIC_LEASE_KERNEL_G3.md#interfaccia-23-e-qualifica)

Le quattro correzioni del triage CI della PR 242 sono nella worktree. L’issuer risolve il wrapper al momento della verifica, il replay R3 riproduce l’assenza del file di inibizione, `migration` usa la storia Git completa e la fixture D-107 include il valore predefinito di `lease_transition`. Le ricevute dei job interessati sono pendenti.

## Sprint 03/63k · tick e start del lease g3

Il passo 2b aggiunge il rinnovo sotto lock e il controllo del sigillo in `operate`. Le prove portabili coprono entrambi i formati nft, le interruzioni e il diniego prima di Docker. La prova del rinnovo con nft reale è predisposta nella CI Linux. La composizione del passo 3 deve ancora collegare i consumatori alla testa e al supervisore installati. [Contratto e prove PET](OUF_SEMANTIC_LEASE_KERNEL_G3.md#tick-e-start-governato--passo-2b)

La revisione 63k-c applica la DN-A-3. Emittente della testa, riconciliatore del sigillo, migrazione e invio Docker condividono il lock del coordinatore. Prima di ciascun POST il gate conferma il puntatore su disco, la testa firmata e l’istanza nft. La ricevuta CI per A3-29 e la chiusura D-082 sono pendenti.

La revisione 63k-d conserva la risposta del primo CID e il readback dopo il diniego sul secondo. Ogni POST usa la propria scadenza dall’invio. In successione la contesa sul lock comune precede il claim, così il medesimo plan resta utilizzabile al rilascio del lock. [Contratto operate](OUF_SEMANTIC_PROVIDER_R3_OPERATE.md#azioni-e-traguardi)

La revisione 63k-e raccoglie ogni risposta Engine dal rispettivo invio. Nel polling g3 l’inventario nft e le letture `inet` e `bridge` condividono la scadenza della finestra. Il controllo finale rifiuta un’osservazione tardiva anche quando entrambi i CID risultano avviati. [Prove A3-34](../tests/test_semantic_lease_kernel_g3_tick.py)

Con la revisione 63k-f anche la prima emissione prende il lock comune prima di creare l’output, la radice d’installazione o la catena. Dopo una contesa il coordinatore può rilasciare il lock e l’emittente può ripresentare lo stesso digest. Il job Linux `r3` include i cinque replay g2 e la prova nativa di contesa. La ricevuta D-082 su questa revisione è pendente. [Job r3](../.github/workflows/semantic-provider-r3-issuance.yml)

L’allineamento del 1º dicembre con il lotto #239 mantiene la finestra D-107 e i controlli di recupero di `main`. Nelle fixture g2, osservazione e piano compreso il digest coincidono con `origin/main`, anche per le epoche del boot precedente. Il lock del 63k protegge la verifica prima di ogni POST. I replay g2 con OpenSSL Windows passano 3/5 con i limiti originali. Le teste 30 e 31 superano il tempo di verifica. Tutti e cinque passano nella diagnosi con budget esteso e riuso delle verifiche identiche nella sola fixture. La qualifica Linux resta aperta.

## Sprint 03/60w-c · lettura ACTIVE prima del rilascio Gateway

Il lettore accetta `--issuer`, `--subject` e `--tenant`. Per l'issuer può usare `gateway.values["gateway.issuerUrl"]` e per il tenant `queue.subjectTenants[subject]`. I campi HUMAN mancanti vengono chiesti prima del login. Quando compare la riga con URL e codice, basta confermare nel browser. Il lettore interroga il token endpoint e indica la fase in caso di errore.

Il 26 novembre sono passati 17 dei 18 PET su Windows con Python 3.12.12. Il PET 09 richiede un journal nativo Linux root ed è stato saltato. Le prove offline coprono il polling con `slow_down`, la scadenza, la classificazione degli errori e la ricevuta di successo. Il primo tentativo sul VPS con il lettore precedente aveva restituito `TRANSPORT_ERROR` senza identificare la fase.

Dopo la review 60w-c-b, un retry del token endpoint rispetta l’intervallo di polling corrente, il backoff e `Retry-After`. Con `expires_in=900` il lettore attende fino al secondo 900. Su Windows con Python 3.12.14 sono passati 19 PET su 20. La verifica Linux root del PET 09 resta aperta per accesso negato al daemon Docker.

Il 60w-c-c verifica che `slow_down` aumenti l’intervallo anche oltre 600 secondi. Con `interval=600` ed `expires_in=1900` i poll partono ai secondi 600, 1205 e 1815 e la challenge scade al secondo 1900. Un HTTP 200 con JSON illeggibile dal token endpoint produce `LOGIN_FAILED:token`. Su Windows con Python 3.12.14 sono passati 21 PET su 22. Il PET 09 richiede Linux root e la suite dedicata a `HumanSession` richiede `fcntl`.

Il 60w-c-d rifiuta prima dell’output e del polling una challenge che include il `device_code` in uno dei due URL di verifica, anche in forma percent-encoded. Gli HTTP 200 del token endpoint con corpo illeggibile, JSON non oggetto o oltre 65.536 byte producono `LOGIN_FAILED:token`. Su Windows con Python 3.12.12 sono passati 23 PET su 24. Il PET 09 è stato saltato e la suite dedicata a `HumanSession` si è fermata all’import di `fcntl`. [Report](../report-60w-c-d.md)

Il lettore confronta due letture ACTIVE attorno all’export e restituisce il digest dei byte ricevuti. Ricava l’host da `gateway.values["gateway.publicApiHost"]`. Se la chiave manca, serve `--origin` prima del login. L’owner ha accettato che `HumanSession` custodisca il JWT e il journal temporaneo (entrambi 0600) nella stessa directory 0700, eliminata a fine comando anche se arriva SIGINT durante la pulizia.

La review del 60w attesta 9/9 PET verdi in `python:3.13-slim` come root. Dopo le correzioni del 60w-b sono passati tutti gli 11 PET eseguibili su Windows, inclusi i tre nuovi. Rieseguiti poi in `python:3.13-slim` come root: 12/12 PET verdi, compreso il PET 09. La lettura ACTIVE e i grant HUMAN sul VPS restano da verificare. [Lettore](../scripts/read_installation_active.py) · [Prove PET](../tests/test_installation_active_reader.py)

## D-091 T2 · preparazione del merge

La worktree `ouf-deploy` integra il rollback MCP #135 e le aggiunte T2. Il profilo MCP T2 parte da 029 e la fixture verifica storia e schema fino a 034. Le migrazioni applicative e i pin degli artefatti vanno verificati nei rispettivi repository. [Procedura T2](OUF_MODULE_RELEASE.md#t2-d-091)

Per B-1 la fase `mcp-retention-admin-032` invoca `migrate-analysis-retention-032`, verificato nel ramo locale MCP T2. Il batch richiede la ricevuta amministrativa `VERIFIED`. Un esito `UNVERIFIED` richiede la verifica dei privilegi con il DBA prima di proseguire.

La correzione B-1-b ripristina i casi `HELD` e di parità dei guasti di lettura. `apply`, `migrate` e `rollback` controllano i journal delle fasi di retention correnti. Le evidenze locali collocano il 019 nel ramo T2 precedente e la fase amministrativa resta da eseguire per il rilascio T2. [Registro funzionale](../releases/storage-functional-status-20261107.json)

## Sprint 03/55j · retention amministrativa MCP

La fase amministrativa usa OID e ruolo applicativo osservati nel catalogo. Il profilo deve fissare `functionSha256` con `digest(sorted(definizioni))`, usando le due definizioni integrali di `pg_get_functiondef` con `search_path=pg_catalog`. Il confronto copre gli overload a quattro e cinque argomenti. I PET offline verificano il blocco prima dell’avvio su catalogo parziale o TTL mancante e la ripresa del worker già creato. La prova nativa (`test_retention_permissions_and_batch_session`) è affidata alla CI `privileged-executor-native`. La review 55j ha ripetuto catalogo, DSN e comandi su PostgreSQL 17 con il binario del task 55i. [PET 55j](../tests/test_module_release_retention_032.py)

## Sprint 03/38 · approvazioni dei rilasci

Le prove offline dei sette workflow verificano l’annotazione **Da approvare** e la sezione **Cosa approvi** nel job precedente a ogni review. Per Onboarding, MCP, UDP e Ingestion il task 38b mostra in entrambe le sedi gli ID delle immagini candidata e predecessore prima di approvare `apply` o `migrate`. La prova dell’esecutore copre anche il recupero e il predecessore selezionato dalla ricevuta del rilascio precedente. [Prove dei client](../tests/test_release_approval.py) · [Prove dell’esecutore](../tests/test_module_release.py)

## Sprint 03/24 · stop R3 e predecessore dei moduli

La qualifica locale copre il ritentativo dello stop dopo il rinnovo e due rilasci consecutivi dello stesso modulo con `oldImage` invariato. Il percorso da ricevuta richiede la firma Ed25519 del completamento e la corrispondenza con la review, il CID e il frame in esercizio. Il prossimo passaggio è la review del codice. [Contratto e binding del firmatario](OUF_PRIVILEGED_PIPELINE.md#stop-r3-durante-il-rinnovo-e-successione-dei-moduli)

## Semantic su R3 29 · rilascio task-16 e ritorno 31

L’owner riferisce la testa 29 nel run 44909669060 del 21 novembre 2026. Il task sprint-03/17 qualifica offline il forward 29→30 e il ritorno firmato 30→31 allo stesso CID e alla stessa immagine della 29. Per il rilascio operativo servono i pin dell’immagine task-16 e i cinque binding della 31 nel profilo privato. [Procedura e SHA-256](OUF_PRIVILEGED_PIPELINE.md#rilascio-semantic-dalla-testa-29)

## Semantic su R3 29 · migrazione database · 21 novembre 2026

L’operatore riferisce discovery HTTP 500, storia a V12 e immagine con V1–V16. Il task sprint-03/14 introduce il recupero online con un’approvazione e la migrazione al cancello nei rilasci A2 e next con Flyway disabilitato. La qualifica nativa PostgreSQL/Flyway è collegata alla CI. Per la prova in esercizio servono il binding privato e il plan del nuovo esecutore. [Procedura e valori da inserire](OUF_PRIVILEGED_PIPELINE.md#migrazione-online-del-database-semantic)

## Semantic su R3 28 · 21 novembre 2026

L’owner riferisce il completamento di A2 con il run 44882047892, testa 28 ACTIVE e worker abilitato. In sprint-03/10 l’esecutore prepara il rilascio 28→29 dal profilo della linea C. Il prossimo passo operativo richiede i pin CI del task-09 e i cinque binding v30 nel profilo privato. Il task-10b prova offline il ritorno al CID della linea C con emissione 30; non attesta deploy, compatibilità con il database dopo V14 o esito runtime. [Procedura e recupero](OUF_PRIVILEGED_PIPELINE.md#rilascio-semantic-dalla-testa-28)
## Rilascio UDP e Ingestion · 21 novembre 2026

Il task sprint-03/12f2 porta nel plan le due rimozioni dal comando Ingestion e l’attivazione di Flyway sul candidato. La prova portabile esegue la V21 sintetica su SQLite e verifica la nuova colonna dopo il segnale, con storia Flyway simulata. Le prove coprono anche il JSON UDP e il ritorno alla configurazione originale. Restano da eseguire la fixture Linux con Flyway e PostgreSQL e da confermare il datasource dei profili privati. [Contratto del candidato](OUF_PRIVILEGED_PIPELINE.md#argomenti-di-ingestion-e-verifica-di-v21)

Il task sprint-03/12f estende l’esecutore privilegiato ai due moduli. Le prove locali coprono rilascio, interruzioni e ritorno. Restano da qualificare la fixture Linux e gli ZIP dei PR reali. L’operatore deve completare i due binding privati e verificare la configurazione Spring effettiva. [Procedura di rilascio](OUF_PRIVILEGED_PIPELINE.md#rilascio-di-udp-e-ingestion)

## Ripresa rilasci moduli e Gateway · 21 novembre 2026

Task sprint-03/03 copre distacco, CREATE con CID, migrazione, segnale incerto e ritorno Gateway dopo PENDING. Le prove portabili esercitano il nuovo dispatch. La qualifica Docker/PostgreSQL/APISIX della CI resta da eseguire. [Matrice e limiti](OUF_PRIVILEGED_PIPELINE.md#matrice-delle-interruzioni-di-moduli-e-gateway)

## Cutover Semantic A2 del 21 novembre 2026

L’operatore segnala R3 chiuso sulla testa 27 e il successore nello stato Docker `created` dopo il fallimento di `start-gate`. La correzione in task-17u supera in fixture sia la ripresa con lo stesso CID sia il ritorno al predecessore. La qualifica Docker nativa e l’installazione in laboratorio restano da verificare. [Checkpoint A2](OUF_M2_CHECKPOINT_LOG.md#cutover-a2-del-21-novembre-2026)

10 novembre 2026, Europe/Rome. Priorità operativa **discovery OntoPiA live su schema.gov.it dal chatbot**, senza fallback locale. Agente principale, esecuzione sequenziale. Per ogni effetto sul VPS e per ogni merge serve un sì esplicito di Giovanni.

## Risultato e blocco attuale

**F1 PASS; F2–F6 aperti nel registro funzionale.** Onboarding e UDP sono collegati a SeaweedFS. Il [caso Teatri v4](https://github.com/GioNob/ouf-deploy/pull/56) è concluso fino alla ricerca MCP. I 13 teatri sono stati ricondotti agli UUID storici. Preservare i dati e il kit di quella PR.

**Collegamento al boot completato alle 11:42:59 CET.** La [ricevuta operatore](../evidence/discovery-successor-boot-bound-operator-20261109.json) riporta `DISCOVERY_SUCCESSOR_BOOT_BOUND`: puntatore attivo aggiornato, comandi systemd caricati verificati, daemon-reload effettuato, osservatore installato superato e PID Docker invariato. Aggiunta la sola directory staged a ReadWritePaths del guard. Frame container, contesti storici e staging conservati; nessun avvio/stop, restart Docker, scrittura nft o richiesta applicativa. È l'esito dell'invocazione osservata, non una verifica live successiva.

Il coordinatore selezionato dal boot è **QUIESCED**, con lease/start false. La configurazione e i journal runtime storici restano invariati. Nuova generazione provider non ammessa e provider non pronto. BOOT_BOUND non prova reboot reale, discovery o E2E. **Non ripetere staging, diagnosi o collegamento boot: l'intento di attivazione è presente e il passo è concluso.** [Runbook completato](OUF_DISCOVERY_SUCCESSOR_BOOT_20261109.md).

**Input della nuova generazione preparati alle 11:55:17 CET.** La [ricevuta operatore](../evidence/discovery-generation-inputs-prepared-operator-20261109.json) conferma entrambi i ruoli e tre file con hash verificati in `/etc/ouf/deploy-snapshots/discovery-generation-inputs-99d46y_j`. Template storici e selezione del nuovo coordinatore sono separati. Quattro percorsi di riferimento a identità storiche per ruolo; nessuna nuova identità o autorità emessa. Coordinatore QUIESCED, puntatore/wrapper/journal invariati, zero CREATE, firme, avvii e richieste applicative. **Preparazione conclusa: non ripetere il comando.** [Runbook](OUF_DISCOVERY_GENERATION_INPUTS_20261109.md).

**Lettura delle ricette conclusa alle 12:25:29 CET.** La [ricevuta](../evidence/discovery-generation-sources-read-operator-20261109.json) conferma 25 metadata stabili: entrambe le ricette OCI indipendenti coincidono con le policy installate, senza differenze. Adapter a due reti e southbound a tre, peer reciproci coerenti. L'ingresso Semantic resta il BRIDGE_PORT storico 1377 per 172.18.0.6→172.18.0.14:10443/tcp. Runtime non osservato, zero CREATE/firme/richieste Engine o applicative. **Non ripetere il lettore.** Il sigillo rootfs storico non diventa l'aspettativa del nuovo container.

**Composizione della coppia implementata e qualificata in 11 test CI.** Il [compilatore](OUF_DISCOVERY_SUCCESSOR_COHORT_20261109.md) conserva NIC/MAC, flussi e ricette indipendenti; richiede CID/transazioni distinti, ricompila i frame e collega i due nuovi peer reciproci. Sostituisce 1377 con una dichiarazione Semantic completa, senza inventare un nuovo indice. Produce soltanto una proposta non firmata, non un runtime ammesso.

**Peer Semantic verificato il 10 novembre alle 13:29:10 CET.** La ricevuta operatore riporta `SEMANTIC_PEER_RECIPE_MATCHED_NOT_AUTHORIZED`.
La ricetta indipendente coincide con l'intera configurazione OCI e il collegamento di rete coincide con la dichiarazione.
La lettura ha scritto una directory di evidenza privata e non ha ammesso o avviato la nuova generazione. Il controllo vale per il Semantic osservato.
**Prossimo passo:** preparare la creazione governata della coppia e i nuovi sigilli. Il lettore è concluso. [Runbook](OUF_RETAINED_SEMANTIC_PEER_20261109.md).

Gli input preparati non sono profili runtime e non attestano ammissione, provider pronto, TLS/issuer o discovery. Non reimpostare DELETED/DELETING e non riavviare i vecchi CID.

Segnaposto nativo, confronto nft, staging e boot sono conclusi; le precedenti ricevute HELD restano nello [storico](OUF_M2_CHECKPOINT_LOG.md). Non riaprire quei passi per preparare la nuova generazione.

**Altre dipendenze già identificate:** Semantic è running ma provider/worker restano dichiarati disabilitati; credenziale e truststore preparati sono coerenti ma non installati. Certificati validi per data/nome, TLS/issuer non provati. Legacy provider fermo e scollegato, da conservare. MCP PR84 ha qualificato codice e immagine con sei descrittori ACTIVE; non è installata, il VPS resta PR83/INACTIVE. [Stato del controllo di avvio concluso](OUF_DISCOVERY_STARTUP_READ_20261109.md).

## Componenti già aggiornati

| Componente | Esito dell'ultima ricevuta | Prova |
| --- | --- | --- |
| Gateway | 87 route; otto modifiche verificate, 79 conservate | [Ricevuta](../evidence/gateway-analysis-applied-operator-20261108.json) |
| Semantic | V12, readiness 200; corretta la chiave discovery esistente | [Ricevuta](../evidence/semantic-discovery-key-repaired-operator-20261108.json) |
| MCP | PR83/schema 14, readiness 204; strumenti nuovi ancora INACTIVE | [Ricevuta](../evidence/mcp-analysis-ready-operator-20261108.json) |
| Onboarding | 1024, readiness 200; storia e righe Teatri conservate | [Ricevuta](../evidence/onboarding-wide-ready-operator-20261108.json) |
| Ingestion | 1024, readiness 200; storia, sei tabelle e campi stabili delle pianificazioni conservati | [Ricevuta](../evidence/ingestion-wide-ready-operator-20261108.json) |
| UDP | 1024, readiness 200; storia e 59 tabelle conservate, entrambe le reti e truststore preservati | [Ricevuta](../evidence/udp-wide-ready-operator-20261109.json) |

**Non ripetere gli installer completati.** I predecessori e i vecchi writer MinIO restano spenti secondo le ricevute. Onboarding e UDP usano `https://ouf-seaweedfs-stage:9002`. Readiness e CI non dimostrano il percorso funzionale completo a 1024 colonne o E2E. CID, immagini e dettagli sono nel [registro](../releases/storage-functional-status-20261107.json).

## Dati da conservare

Teatri, senza nuovo upload o profilo:

- asset `c51745c5-1fc0-4d36-bdcf-1e9a8a049c94`;
- profilo `da3f17a2-5cbc-4d7d-9ed8-7f4b39a00342`, 13 righe e 20 colonne, UTF-8, separatore `;`;
- tutte le 20 colonne OPEN per decisione owner; questa scelta non si estende automaticamente ai dati SUE;
- associazione dei nomi/concetti delle colonne a proprietà con URI condivisi, non enumerazioni dei valori;
- policy :61 nell'ultima lettura; produttore token Semantic ripristinato. Ricerca/lettura locale Teatri via MCP riuscite, 105 statement. Discovery esterna ancora da provare.

## Sequenza rimanente

- **1 — Lettura del peer Semantic.** Conclusa con ricevuta operatore riconciliata. Conservare la dichiarazione per la generazione osservata.
- **2 — Nuova generazione provider/runtime, in preparazione.** Separare la creazione dei due container fermi dall'ammissione. La prima operazione deve produrre due nuovi ID, mantenere gli alias DNS usati da TLS e verificare due reti per l'adapter e tre per il southbound. [Precedente di creazione a container fermi](../releases/PROVIDER_V2_STOPPED_CREATION.md).
  Il controller storico della creazione è vincolato al runtime vuoto di ottobre. L'owner di installazione successivo richiede una sola rete e un Registry creato nella propria finestra. Usare il compilatore già qualificato per la coppia e mantenere i controlli di custodia e proprietà della creazione.
  Prima di ammettere la coppia, associare il peer alla generazione Semantic che monta la credenziale e il truststore. Se cambia la generazione, serve una dichiarazione indipendente e un'osservazione nuova. Verificare credenziale e TLS lungo il percorso verso schema.gov.it prima del passo 3.
  Il 10 novembre alle 13:54:15 CET, il [controllo in sola lettura](../scripts/read-discovery-stopped-creation-preflight-20261110.py) ha restituito `PREFLIGHT_PASSED`, senza scritture. Hash del readback Docker `32e8d5251c68f2d4c0b4b1f0ffe03d550f28bb0d34c50c5da6794486706f1105`.
  Gli IP previsti non hanno endpoint attivi o riserve IPAM visibili. I tre container storici sono fermi, con riavvio Docker disabilitato e senza riferimenti di avvio systemd o Compose rilevati.
  Creazione sospesa prima di qualsiasi scrittura. La ricetta storica del southbound inserisce credenziali nelle variabili Docker, che Docker conserva nei metadati della nuova istanza.
  L’11 novembre è stata preparata la [bozza del comando](../scripts/create-discovery-stopped-candidates-20261111.py). Elimina il segreto OIDC di APISIX dalla ricetta JWT/JWKS e legge la chiave HMAC dal file protetto all’avvio.
  La bozza ripete il controllo IP e alias prima di ciascun CREATE. Le prove locali con dati sintetici coprono la trasformazione delle route, il lancio e il rifiuto di un conflitto IPAM.
  La revisione ha aggiunto il confronto delle variabili storiche con l’immagine, la scelta di `noswap` in base al kernel e la rimozione separata del solo primo candidato. I test locali usano dati sintetici.
  Il [lettore in sola lettura](../scripts/read-discovery-stopped-image-review-20261111.py) dell’11 novembre ha confermato le variabili Env attese e il kernel 6.12.107 con `noswap` e senza swap attivo. Il controllo dell’immagine si è fermato con `HELD` e motivo `ValueError`.
  La nuova ricevuta conferma APISIX 3.18.0, plugin OIDC uguale all’upstream e directory `conf` di proprietà 636 con modo `0775`. Il `stat` con UID 636 fallisce nella copia offline.
  Su indicazione dell’owner, la creazione usa i metadati dell’immagine. Il link viene verificato al futuro avvio. Se fallisce, lo startup restituisce `OUF_SOUTHBOUND_APISIX_CONFIG_LINK_FAILED`.
  Il primo tentativo dell’11 novembre si è fermato con `HELD` prima della prima richiesta Docker. `createRequests` è zero e il controllo di Opus conferma che non ci sono candidati.
  Il controller ora chiude esplicitamente `HTTPConnection` e conserva la ricevuta se un comando del preflight fallisce. [Cinque test su socket Unix locale con Python 3.12](https://github.com/GioNob/ouf-deploy/actions/runs/42987989925/job/130413676928) passati sul runner GitHub ospitato.
  Il secondo tentativo si è fermato a zero CREATE. Il filtro HTTP rifiutava il digest `sha256:` della prima immagine. Opus ha confermato l’assenza dei due candidati.
  Il controller distingue gli ID container dai digest immagine. Il [launcher per Opus](../scripts/deliver-discovery-stopped-candidates-20261111.sh) supporta `--plan` e richiede per `--apply` l’hash della ricevuta `PLAN_READY`.
  Il piano `cc121972…` ha portato a una sola CREATE. L’inspect del candidato adapter aveva una chiave rete per nome e una per ID. Il controller si è fermato prima di creare il southbound.
  La rimozione autorizzata dell’adapter ha restituito `FIRST_STOPPED_CANDIDATE_REMOVED`. Opus ha verificato che non ci sono candidati, i provider storici sono spenti e Semantic è in servizio.
  La nuova consegna invia i nomi delle reti. [Undici test su socket Unix](https://github.com/GioNob/ouf-deploy/actions/runs/42990554876/job/130422110846) passati, inclusi il rifiuto delle chiavi miste e la lettura della prenotazione egress. Dopo la revisione Opus, eseguire un nuovo `--plan`.
  Creazione conclusa con piano `52cfc4fb…`: adapter `85b5302f…` e southbound `34adce78…` sono `created`, PID zero, con IP richiesti e senza endpoint attivi. Opus ha verificato gli inspect.
  Sequenza concordata D → A → B → C. D cambia Semantic, A osserva la nuova generazione, B ammette definitivamente la coppia, C prova JWT e TLS con una lease temporanea.
  D è aggiornato dopo la revisione di Opus. Il [launcher](../scripts/deliver-semantic-provider-cutover-20261111.sh) avvia il controller di `--apply` in una sessione separata. La ricevuta finale resta in `/var/lib/ouf-storage-migration/semantic-provider-cutover-20261111/result.json`, anche se si perde il terminale.
  [Tre test passati](https://github.com/GioNob/ouf-deploy/actions/runs/42998753504/job/130449311145), inclusi segnali reali e stdout chiuso dopo lo stop simulato, esito HELD su disco e ripristino di CID e MAC su Docker 29.8.1.
  Il primo `--plan` è uscito `HELD` su `BACKEND_PEER_CHANGED` perché il controller cercava l’alias storico `ouf-semantic-registry`. La lettura di Opus ha confermato IP, MAC e i due alias effettivi.
  Il nuovo controller verifica gli alias configurati e i nomi DNS, preserva tutti i nomi correnti e ripristina gli alias originali in caso di rollback. [Quattro test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43000184485/job/130454096945), incluso il ciclo con Docker 29.8.1.
  Il piano successivo ha superato il controllo alias e si è fermato su `CA_INVENTORY_UNPROVEN`. Il controller ora confronta il truststore con conteggio e impronte della ricevuta sul VPS e distingue gli errori Java e provider.
  [Quattro test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43002211123/job/130460838099). La prova Java rilegge tutti i certificati del truststore unito, con un inventario di prova che supera il precedente limite 16.
  Il piano si è fermato su `PROVIDER_CA_INVENTORY_UNPROVEN`. Misure di Opus confermate dal piano: 118 CA Java, 151 nel truststore provider, 161 nell’unione. Il bundle provider rimane integrale.
  Il [controller](../scripts/cutover-semantic-provider-20261111.py) ora riporta il codice interno e, se letto, il conteggio dichiarato. Per i due JSON richiede UID 0 e modo 0600, come il writer del 29 ottobre che lascia ereditare il GID. [Quattro test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43004474173/job/130468406890).
  Giovanni ha verificato che il contesto del 29 ottobre è `STOP_RECONCILE` per `CURRENT_RETAINED_PROVIDER_IDENTITY_CHANGED`. Il PKCS#12 era già stato preparato e riletto, prima del controllo sul vecchio southbound.
  D richiede quell’esito esatto, i contatori di preparazione e rilettura e l’inventario completo del PKCS#12. Verifica anche che la sola CA registrata firmi il certificato del southbound del bind APISIX atteso. [Cinque test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43006571849/job/130475418120).
  **D completato.** [Ricevuta Giovanni e verifica Opus](../evidence/semantic-provider-cutover-d-operator-20261111.json): Semantic `43a294de…` attivo, Java pronto alle 11:55:30 CET, salute HTTP 200, vecchio `ef35ea78…` fermo e staccato. Entrambi i successor sono ancora `created`. Worker spento.
  A è consegnato con [launcher](../scripts/deliver-semantic-provider-preparation-a-20261111.sh) e [controller](../scripts/prepare-semantic-provider-a-20261111.py). Legge generazione e veth reciproco del nuovo Semantic, verifica il certificato e SNI del bind APISIX, e prepara solo quattro file privati. [Cinque test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43008901347/job/130483231760).
  **A completato.** Ricevuta Giovanni `17de05e7…`, stato `SEMANTIC_PROVIDER_PREPARATION_A_STAGED`. Opus conferma `veth823719e`, ifindex 168, iflink 2, bridge `br-113b5f0a3c53`. Il certificato configurato coincide in DER e il southbound non è stato avviato.
  Il primo piano P si è fermato con `DOCKER_PEER_UNPROVEN`. Opus ha verificato che `/run/docker.sock` è attivato da systemd e che le credenziali del peer indicano PID 1.
  Il controller P `f846940c` controlla le unità, il binario `dockerd` e il listener aperto dal suo PID. [Otto test passati](https://github.com/GioNob/ouf-deploy/actions/runs/43024793348/job/130536665105), inclusi entrambi i modi di avvio e il rifiuto con socket inattivo.
  Prossimo passo P. Giovanni esegue il solo `--plan` con il [launcher `2a73a13f`](../scripts/deliver-semantic-provider-installation.sh) e passa profilo e hash a Opus. L’apply pubblica il file root-owned per `ouf-lab-netcup-01` dopo il sì separato.
  B1 e B2 seguono la revisione di Opus, con piani e autorizzazioni distinti. B1 prepara il wrapper e la configurazione inattiva. B2 emette i mandati a scadenza e ammette la coppia. C resta la prova JWT/TLS.
- **3 — Worker.** Verificare trasporto, identità e backlog, poi abilitare il worker.
- **4 — MCP e accesso.** Installare MCP PR84 con i sei descrittori ACTIVE e predisporre i grant coerenti per ouf-admin con scope `ouf.semantic.discovery`.
- **4-bis — Revisione semantica HUMAN.** La prova live ha restituito il solo riferimento `ths://` e il link costruito a mano ha dato 404. Nel codice Onboarding esiste un ramo semantico di `workflow-review` e il backend `SemanticTrustedHumanApi` espone scheda, decisione e pubblicazione.
  - Rendere raggiungibile e completare la pagina THS con scheda, differenze, approvazione, rifiuto e pubblicazione. Rinnovare la sessione lato server e provare la ripresa dopo la scadenza del token durante una revisione lunga. Verificare separatamente la durata e la ripresa della challenge.
  - Esporre le route northbound Gateway per scheda, decisione e pubblicazione verso l'API esistente, con le rispettive autorizzazioni HUMAN.
  - Restituire da `semantic.review.prepare` l'URL HTTPS diretto generato da OUF per la challenge. Il chatbot usa l'URL restituito dal servizio.
- **5 — Prova applicativa.** In una chat nuova, con ouf-admin, eseguire una discovery MCP reale e leggere stato e candidati OntoPiA con IRI, etichette e versione. Aprire dal link OUF una review, approvare e pubblicare il riferimento, poi provare che `source.onboarding.create` lo accetta in una bozza di prova separata. Mappare anche il profilo Teatri esistente senza creare nuove versioni della fonte.

Ogni passo richiede un risultato applicativo osservato. Nessuna data finale attendibile è ancora dimostrata. [MiniPET](OUF_STORAGE_MINIPET.md), [budget](OUF_SEMANTIC_ANALYSIS_BUDGET_20261107.md), [contratti 1024](OUF_WIDE_OBJECTS_1024_20261107.md), [cronologia](OUF_M2_CHECKPOINT_LOG.md).

Prima di confrontare o modificare container consultare la [regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md); nessuna esclusione globale di MacAddress.
