# Attivazione della linea V · D-119

Preparazione locale sul ramo `sprint-03/task-vline-prep`, in allineamento a `main` (`3adb0b70`). Stato dell'attivazione **HELD**. Verificare in esercizio ogni prerequisito con le ricevute correnti. Gli handoff locali `_handoff/sprint-03/v-enable-stato.md`, `lotto-v-enable.md`, `m8-stato-0312.md`, `task-sem2-go.md` ed `e2e-linea-v-piano.md` ricostruiscono candidati e decisioni. Per la consegna fanno fede la testa protetta, la CI, il profilo e il runtime osservato.

## Sequenza e concorrenza

Durante Semantic si possono scegliere revisioni e digest, qualificare artefatti e profili offline, preparare custodia e recinti, definire il budget per entrambe le collezioni e compilare i casi E2E e G3. Si possono raccogliere letture indipendenti. Ogni lettura che dipende dalla topologia, dal profilo A2 o dalla testa R3 va ripetuta a cutover concluso.

D-119 richiede il recupero R-069, la qualifica R3 con stop→R1, finestra G3 e reboot presidiato A4, e il gate M8/D-116 descritto sotto. Il runbook Semantic T2 riporta il cutover in **NO-GO**. A finestra Semantic chiusa acquisire la ricevuta della testa effettiva, il lease e i membri correnti, gli smoke Semantic, Gateway, Onboarding e MCP e la chiusura dell'eventuale ritorno. Il forward seleziona la 41. Il ritorno seleziona la 42 e ripristina lo stesso CID Semantic #75 con la coppia R3 della 40, conservando V27 e V28 se committate. Prima della firma, il ritorno può chiudersi sulla 40 se le prove A2 riconciliano gli effetti. Riqualificare i candidati V contro la baseline osservata e, in caso di ritorno, verificare la compatibilità con il Semantic ripristinato e la storia Flyway effettiva. Le mutazioni D-119 sul VPS sono in serie, con le finestre Semantic chiuse. Executor/profilo A2, reti, Gateway, Onboarding, MCP, discovery e quote Semantic sono risorse condivise. Una build terminata o un trasporto verificato da soli non autorizzano l'apply. [Runbook Semantic T2](OUF_SEMANTIC_T2_GO_20261206.md)

| Finestra | Input e apply | Verifica per chiudere | Ritorno |
|---|---|---|---|
| 0 · Consegna | Fissare artefatti da CI e policy private. Sono presenti nel checkout le operazioni Deploy #252–#254 raccolte nel lotto #255. Verificare la stessa disponibilità nel ref protetto e reinstallare l'esecutore allo stesso commit con la procedura A2 esistente. | SHA dei file consegnati, commit/ref dell'esecutore e profilo, digest dei candidati, disponibilità e qualifica del ritorno per la baseline effettiva. | Applicare la procedura A2 sul profilo precedente solo se ancora autorizzabile dalla testa protetta. In caso di ref drift lasciare la consegna sospesa finché esiste una coppia ref/profilo coerente. |
| 1 · Mock A | Immagine governata di `ouf-vertical-mock` con V1–V4, trasporto `vertical-mock`, poi `module-install`. Nome libero, rete e bind privati approvati, TLS, token lettura e admin distinti. | READY, TLS verificato, `vertical-mock-admin` in `status`, collezioni e versioni osservate. Nessuna rotta V pubblicata in questa finestra. | `module-install` con `return_plan` del piano originale. Conservare il bind dati e isolare il candidato. Per rilasci successivi verificare il contratto di ritorno prima del nuovo apply. |
| 1b · Mock B per V5-12 | Preparare prima della coppia E2E la seconda istanza o un verticale conforme con origine, binding, credenziali e storia distinti. Per il mock riusare immagine e trasporto. Separare frame, store e journal. Confermare il supporto per il secondo frame nell'owner di installazione prima del plan. | Lettura TLS, readiness, catalogo, schema e capacità delta con cancellazioni esplicite. Entrambi i binding ammessi dal registro fissato al profilo E2E. | Isolare solo B col piano della sua installazione, dopo il ritiro del suo ingresso. Custodire i suoi journal e lo store. |
| 2 · Quota API | `source-api-quota.yml` usa il writer e i tre ruoli dedicati nel profilo `sourceApiQuota`. Il plan legge il catalogo. Approvare il DDL solo col digest del plan e l'esito previsto dal runbook. | Piano e ricevuta con contratto SQL verificato sul writer. Leggere a parte il limite del binding e la sua ripartizione nel profilo. | Isolare l'adattatore o togliere la rotta V. Conservare ledger e migrazione additiva. Per drift, riconciliare il catalogo con l'owner prima di riaprire. |
| 3 · Frame Onboarding | Predisporre la revisione Onboarding #109 e il frame dell'owner. Le directory di custodia e proiezione sono RW e distinte. `configDelta` aggiunge solo bind RO e cambi ENV ammessi. Se mancano RW, usare il percorso governato di creazione dell'owner. | READY, mount e UID effettivi. Tenere spenti i flag di conversazione e tempo zero finché il bundle V è pronto. Se il frame esiste, la rilettura basta. | `return_plan` con D-080 qualificato oppure ritorno della prima installazione dell'owner, con ingressi V ancora chiusi. Conservare pubblicazioni, credenziali e revisioni. |
| 4 · Adattatore | Immagine Gateway #147 o successore con comando `source-api-adapter`, trasporto `gateway-source-api` e `module-install`. Registro privato sorgenti, TLS/CA e chiave ricevute APISIX coerenti, quota applicata e directory condivise provate. | READY HTTPS 204, check `shared-frame`, prova TLS e recinto egress secondo GW-A13/A16. La readiness locale non prova fetch, pubblicazione o quota SQL. | `return_plan` della prima installazione. Se la rotta è già pubblicata, ritirarla prima di isolare l'adattatore. Custodire lo stato privato. |
| 5 · Gateway | Preparare il bundle delle quattro famiglie V e l'upstream dell'adattatore nella configurazione privata. `gateway-release.yml` con piano legato a run, SHA e digest del bundle. | Ricevuta Gateway e stato attivo, rotte V legate al solo upstream approvato, smoke di regressione Semantic e riscontro nel registro delle ricevute. | Ritorno allo snapshot Gateway con receipt/run del singolo apply. Verificare lo smoke Semantic sullo snapshot ritornato. |
| 5b · Profilo Onboarding | Attivare conversazione, tempo zero, avvisi V4 e proiezione dopo il bundle. I bind e il registro sono quelli verificati nelle finestre 3 e 4. | READY e proiezione atomica prodotta dal writer, coerente con revisione registro, installation e nome file attesi dall'adattatore. Rileggere rinnovo e lease. | Tornare col piano di ritorno Onboarding qualificato. Conservare decisioni, riferimenti e store. |
| 6 · Ingestion e UDP | Prima UDP con 76b (#66) o successore che la contiene. Poi Ingestion con flag V dello scheduler/schema guard, avvisi e ripresa. Profili revisione per revisione, ciascun apply e ritorno in una finestra distinta. | READY per modulo, migrazioni coerenti e smoke predecessore; prova mirata del ritiro UDP e del blocco a cursore fermo prima della qualifica composta. | Spegnere l'ammissione nuova e lasciare finire o riconciliare il lavoro in volo. Applicare `return_plan` del modulo interessato con D-080. Conservare ACK, cursori e lineage. |
| 7 · MCP | Rilasciare il manifest #139 con i nove descrittori V ACTIVE, verificare gli owner e le rotte. Grant per il principal di laboratorio con proposta e decisione HUMAN in THS. | Ricevuta MCP, `tools/list` e `authorization.permissions.read`. Da sessione con grant assente, accesso negato anche con descrittore presente. | Revoca mirata in THS con rilettura. Se occorre tornare all'immagine precedente, usare il suo piano di ritorno approvato e la compatibilità D-080. |

**Prerequisito M8.** Prima della finestra V verificare la consegna D-116 con listener inizialmente spento e successivo `batchOptIn=true` circoscritto al laboratorio. Mantenere `dispatchEnabled=false` e `OUF_ANALYSIS_RUN_ENABLED=false`. Il workflow `gateway-analysis-batch-module-release.yml` di Deploy #256 è assente alla base locale. Verificare consegna autorizzata del listener (#148 e #256 o successori), due identità mTLS, recinti nftables, gate SQL sulle sole nuove analisi e prova di ritorno D-080. Provare mandato per una sola analisi, audit e diniego di nuovi invii e letture con revoca o scadenza. Un'ENV batch materializzata vuota richiede la transizione governata se il precheck la rifiuta. Per il ritorno chiudere ammissioni e recinti e riconciliare i run aperti col runbook D-104.

[Rilascio moduli, installazione, profili e delta](OUF_MODULE_RELEASE.md) · [Procedura Gateway/A2](PROCEDURE_RILASCIO.md) · [Admin mock](OUF_VERTICAL_MOCK_ADMIN.md) · [Quota PostgreSQL](OUF_SOURCE_API_QUOTA.md) · [Mandato e ritorno D-104](OUF_D104_MANDATE_INSTALLATION.md)

In ogni finestra usare un solo plan corrente e la review del job protetto sul digest mostrato. L'owner indica apertura, termine e tempo disponibile per il ritorno. Prima dell'apply conservare privatamente piano, fonte approvata, baseline e prerequisiti del ritorno. Se manca margine per verifica e ritorno, il passo rimane `HELD`. A fine finestra rileggere la ricevuta prodotta e il runtime. Se un apply è interrotto, riconciliare journal e CID prima di un nuovo dispatch. Una nuova esecuzione richiede un nuovo piano quando la preimmagine cambia.

**R-072.** Per Onboarding, Ingestion e UDP, sia all'andata sia al ritorno, usare l'owner del rilascio per verificare CID, `StartedAt`, PID 1 al cancello e trap, poi aprire USR1 una sola volta per la generazione. Verificare exec Java e readiness dalla ricevuta dell'owner. Usare il CID e lo `StartedAt` osservati al cancello per cercare il messaggio Spring `Started <applicazione> in … seconds` della stessa generazione. Il lettore verifica l'epoca prima e dopo la lettura del log. Se il journal lascia incerto l'invio del segnale, riconciliare processo e ricevuta prima di ogni tentativo. Usare rete, IP e alias per l'identità di rete. [Owner del rilascio](OUF_MODULE_RELEASE.md#contratto-del-plan-e-dellapply) · [Invarianti MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md)

## Preflight in sola lettura

| Controllo | Lettura pronta | HELD se |
|---|---|---|
| Consegna e baseline | Leggere ricevute Semantic/R3 e profilo A2 secondo il [preflight Semantic T2](OUF_SEMANTIC_T2_GO_20261206.md#preflight-vps-in-sola-lettura). Confrontare commit, digest e immagine con gli input approvati della finestra. Verificare i ruoli A2 e i pin della testa selezionata, compreso il D-042 della coppia 40 per 41/42. | Cambio in corso, receipt incompleta, ref drift, plan consumato o ritorno da riqualificare. |
| Mock e route | `vertical-mock-admin.yml` con `command=status`, payload `{}` e modulo dichiarato. Sonda HTTPS con CA e nome attesi dalla configurazione privata. Dopo Gateway, leggere entrambi i binding, le origini permesse e i cataloghi dal principal previsto. | TLS, readiness, binding o recinto non provati. Per V5-12 l'assenza del secondo binding lascia il caso `HELD`. |
| Profili e frame | Confrontare SHA-256 dei profili e dei file montati con i pin approvati. Rileggere l'inspect dei due CID e verificare la coppia di bind con il comando sotto. Confrontare proprietà M6/M7 con esempi e ricevute owner. | UID o bind non provati; proiezione mancante/scaduta dopo la pubblicazione; flag V o pin divergenti. |
| Quota estrazione | Leggere catalogo e permessi dal plan di [source-api-quota](OUF_SOURCE_API_QUOTA.md#piano-e-approvazione). Dal binding corrente leggere finestra, burst, limite e budget. Stimare il consumo aggregato di tempo zero, paginazione, sonde di schema, poll e retry per entrambe le collezioni, nel rispetto di TTL del cursore e pausa THS. | Drift di catalogo o permessi, concorrenza o budget senza margine documentato. Il rifiuto quota previsto dal copione si verifica durante l'E2E. |
| Quote Semantic e M8 | Leggere il budget del lavoro pianificato e la finestra effettiva, lo stato discovery di una richiesta già esistente, le ricevute D-104, i flag runtime e l'ACL corrente. Usare il lettore SQL D-104 sul writer come nel runbook. | Analisi/discovery bloccata o canale mandato non qualificato. `source.analysis.plan` crea lavoro ed è riservato al giro. |
| Chatbot | `tools/list`, `authorization.permissions.read`, `ouf.system.status`, `ouf.operations.summary`, `ouf.operations.incidents`, `source.api.bindings.read`, `source.api.read(OPEN)`, `source.onboarding.notices.read`. Leggere la baseline anche dalla sessione del principal di laboratorio. | Mancano tool, grant o binding; incidente bloccante; pratica o avviso preesistente senza riconciliazione. |

Confrontare il manifest del candidato MCP col predecessore effettivo e col pin approvato. Cercare `ACTIVE` per `ouf.source.api.{read,registration.prepare,bindings.read,collections.read,collections.select,prepare,cadence.set}`, `ouf.ingestion.delta.read` e `ouf.onboarding.schema-notices.read`. Il manifest si pubblica con il rilascio, secondo #139. Per i grant confrontare anche quelli di revisione/notice, onboarding, analisi semantica, ricerca UDP e lineage con le capability invocate nel [copione](OUF_VLINE_CHATBOT_E2E_20261206.md). Il delta usa `ingestion.operations.read`. Per una sessione senza grant, la lettura avvisi può tornare vuota per contratto.

Eseguire i controlli con valori e file privati passati esplicitamente. Il lettore stampa soltanto esito e motivo. Un esito `CHECKED` riguarda il singolo controllo.

```sh
python3 -B scripts/read-vline-preflight.py files \
  --file "$PROFILE_FILE" "$REVIEWED_PROFILE_SHA256" \
  --file "$BINDINGS_FILE" "$REVIEWED_BINDINGS_SHA256"

python3 -B scripts/read-vline-preflight.py shared-frame \
  --docker-socket "$DOCKER_SOCKET" \
  --onboarding-cid "$ONBOARDING_CID" --adapter-cid "$ADAPTER_CID" \
  --credentials "$OWNER_CREDENTIALS_TARGET" "$ADAPTER_CREDENTIALS_TARGET" \
  --publications "$OWNER_PUBLICATIONS_TARGET" "$ADAPTER_PUBLICATIONS_TARGET"

python3 -B scripts/read-vline-preflight.py java-started \
  --docker-socket "$DOCKER_SOCKET" --cid "$JAVA_CID" \
  --started-at "$JAVA_STARTED_AT" --application "$SPRING_APPLICATION_CLASS"
```

Le letture usano l'endpoint Unix locale dell'owner. Il template Docker estrae CID,
stato, utente e campi dei mount. Eseguire `shared-frame` sull'host Docker con accesso
alle directory montate dai processi dei due container. Per `dirRo` usare un'API che
esponga `HostConfig.Mounts[].BindOptions.NonRecursive`. Ripetere la verifica dopo
ogni cambio. Per il confronto storico usare API 1.44 dove lo richiede il contratto.
Con `java-started`, passare il nome esatto della classe mostrato nel log Spring della
release qualificata. Se la nuova generazione è ancora in avvio, ripetere la sola
lettura entro il margine di finestra.

**Ritorno.** Nel preflight rileggere il piano di ritorno e provare ogni invocazione privilegiata sul banco isolato con lo stesso account, comando assoluto, argomenti, directory di lavoro e modalità non interattiva previsti dal ritorno. Conservare il riscontro della prova, inclusi esito e digest approvato. Sul sito controllare la policy sudo per gli stessi argomenti sotto la stessa identità. Per esempio, per l'apply di ritorno A2 usare un solo array:

```bash
: "${RETURN_CHECKOUT:?HELD CHECKOUT_A2}" "${RETURN_PROFILE:?HELD PROFILO_A2}" \
  "${RETURN_PLAN_SHA256:?HELD DIGEST_A2}"
[[ $RETURN_PLAN_SHA256 =~ ^[0-9a-f]{64}$ ]] || { printf '%s\n' 'HELD DIGEST_A2'; exit 2; }
return_a2=(/usr/bin/python3 -I -B "$RETURN_CHECKOUT/scripts/install-ouf-a2.py" \
  apply "$RETURN_PROFILE" --plan-sha256 "$RETURN_PLAN_SHA256")
python3 -B scripts/read-vline-preflight.py return-access -- "${return_a2[@]}"
```

In prova e al ritorno autorizzato eseguire `sudo -n -- "${return_a2[@]}" </dev/null`. Il controllo della policy e la ricevuta dell'esecuzione sul banco sono entrambi richiesti. Ripetere la verifica se cambiano piano, comando, argomenti o account. Generare il piano A2 con `sudo -n` e `plan <profilo>` e passare il digest approvato all'apply. Verificare la compatibilità del profilo di ritorno con la testa Semantic/R3 effettiva prima di usarlo. [Procedura A2](PROCEDURE_RILASCIO.md#copia-verifica-sha-256-e-reinstallazione)

**Banco G3.** Per conoscere il motore scelto dal runner per uno scenario, eseguire
`python3 -I -B tests/vm/harness.py --engine <suite/caso>` dal checkout. I casi `site`
usano Docker **29.8.1** (`464cd50`) e `containerd.service` **2.3.5**. Il runner registra
`site-engine.json` con boot ID e versioni nelle letture `pre` e `boot`. I casi
`standard` usano il Docker dell'immagine guest.

Per V5 eseguito direttamente nel guest, incluso il mock, usare il motore di sito.
Su un guest `vmtest` pulito e senza `docker.io`, predisporre nella directory di staging gli script G3,
`docker-29.8.1.tgz`, `containerd-static-2.3.5-linux-amd64.tar.gz` e il relativo
file `.sha256sum` verificato. Predisporre anche il `docker-initlayer` verificato
dal workflow per `adapter-switch-mountpoints` e `adapter-switch-semantic-t2`.
Installare il motore una volta dalla directory di staging.

```bash
sudo -n bash mountpoints-engine.sh reboot
```

Dalla stessa directory, eseguire entrambi i controlli in sola lettura prima di
ogni caso V5 e dopo ogni reboot, anche su una base già predisposta.

```bash
sudo -n bash mountpoints-engine.sh verify &&
  sudo -n python3 -I -B check-engine.py
```

Custodire entrambe le letture con il verbale del caso. `verify` controlla commit e
versioni del motore di sito. `check-engine.py` verifica anche che i PID di systemd
possiedano i socket e restituisce il boot ID. Controllo fallito, boot ID discordante
o ricevuta mancante lasciano il caso `HELD`.
Tenere arresti, revoche, fault e ritorni V5 sul banco.
[Banco VM](OUF_G3_VM_QUALIFICATION.md) · [Setup del motore](../tests/vm/g3/mountpoints-engine.sh)

## Blocchi operatore

Inviare una sola richiesta alla volta, quando il file indicato è pronto e la prova del ritorno per la stessa finestra è disponibile. Compilare i riferimenti con percorsi e coordinate privati. Il messaggio chiede una sola decisione. L'approvazione resta nel job GitHub protetto o in THS. Le azioni e gli argomenti appartengono ai workflow e ai lettori esistenti.

| Quando | Testo breve da inviare | File da rileggere al rientro |
|---|---|---|
| Consegna A2 | «Verifica la distinta e il suo SHA-256. Applica la consegna A2 del ref indicato nella finestra. Se il readback differisce, fermati sul profilo osservato.» | Ricevuta installatore, pin e verifica del ref installato. |
| Singolo trasporto | «Verifica run, artifact e digest nella distinta. Approva solo il job transport indicato.» | Ricevuta di trasporto e pin dell'immagine. |
| Singolo apply | «Verifica sul file piano il digest, la baseline e il ritorno indicato. Approva solo il job apply per quel digest.» | Ricevuta READY/VERIFIED e rilettura post-apply. In caso di HELD, riconciliare prima di proporre il ritorno della tabella. |
| Grant | «Confronta il riepilogo THS con principal, scope e revisione della proposta. Decidi su quella proposta.» | Ricevuta HUMAN e rilettura grant. Il ritorno è una revoca mirata in THS. |
| Opt-in M8 | «Verifica il gate D-104 e il file del ritorno qualificato. Approva solo la fase di apertura in agenda.» | Ricevuta ACL/mandato e prove revoca/scadenza. Al primo errore applicare il recinto qualificato. |
| Singolo stimolo V4 | «Verifica nella ricevuta status collezione e versione iniziale, poi confronta il payload con il digest del job schema. Approva solo quel job.» | Ricevuta admin. Per un ritorno usare la versione iniziale sotto nuova review, secondo il copione. |
| Singolo form THS | «Apri il link del prossimo passo e confronta la collezione e la revisione indicate. Completa solo quel form.» Per la custodia iniziale, chiedere esclusivamente l'inserimento del bearer di lettura nel form. | Ricevuta di custodia, revisione o tempo zero secondo il passo. In caso di rifiuto/scadenza riprendere dal `next` e conservare l'esito. |

Mantenere un solo writer Onboarding per la proiezione.

Residui da riportare a fine finestra.
Verificare egress dell'adattatore, custodia del token admin, quota condivisa e scadenza
del cursore durante la THS. Per UDP mantenere l'emissione ROW F4 spenta fino alla
qualifica del percorso dedicato e di D-080. Il campione V3/V4 e la qualifica V5 si
verificano sul profilo effettivamente scelto.
