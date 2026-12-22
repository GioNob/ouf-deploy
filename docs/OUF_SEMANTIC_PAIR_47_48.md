# Semantic 47 e ritorno 48

Preparazione offline per il candidato sulla 47 e ritorno al CID originale della 46
con #88 sulla 48. La [bozza](../config/semantic-d080/pair.json) contiene
i due inventari sotto `imageChange.{source,target}.migrations`. Sono ricavati
dai blob Git in `src/main/resources/db/migration` dei commit indicati in
`ci.sourceCommit`. V1–33 coincidono byte per byte. La coda del candidato è V34
dynamic row model, V35 CSV delivery, V36 ammissione CSV e caricamento
catalogo, V37 catalogo vivo e V38 asserzioni mirror. SHA-256 copre i byte
originali. Il checksum Flyway è il CRC32 con segno calcolato da
`tools.module_release.flyway`. I due JAR devono confermare tutti i valori.

## 1. Materiali da raccogliere

Usare una copia di `pair.json` come `spec.json` fuori dal repository.
I `null` bloccano il profilo D-080 prima dell'acquisizione. Per ogni lato
selezionare il run **pull_request** verde di Semantic `module-ci.yml`
che ha pubblicato l'immagine approvata. Per #88 deve corrispondere alla
chiusura A della 46. Un dispatch manuale di quel workflow non pubblica
lo ZIP governato. Verificare anche la disponibilità dello ZIP originale
del seed #85 fissato da [88b](../config/semantic-d080/88b.json).

| Campo per lato | Origine |
|---|---|
| `baseBranches`, `sourceBranch`, `ci.pullRequest`, `ci.sourceCommit`, `ci.sourceTree` | PR, `base.ref`, `head.ref`, numero e `head.sha`, albero Git della testa. Confermare la base del candidato dalla PR. |
| `ci.runId`, `ci.runAttempt` | Actions, run selezionato, `id` e `run_attempt`. |
| `ci.artifactId`, `ci.zipSha256` | Artefatto `semantic-registry-governed-image-<runId>`, `id` e `digest` senza prefisso. Controllare tentativo e scadenza. |
| `testedCommit`, `archiveSha256`, config ID per il dispatch | Il comando legge `testedCommit`, SHA di `image.tar.gz` e `imageId` nel `manifest.json` dello ZIP. |
| `ci.imageId` | Il comando verifica il digest del manifesto OCI in `index.json` dell'archivio e il collegamento al config ID. Conserva il prefisso `sha256:`. |
| `harnessSha256` | Il comando compila `DiscoveryDigest.java` dal commit Deploy indicato contro ciascun JAR, con le opzioni di `frames.sh`. D-080 ricompila dalle immagini e confronta i digest. |

Compilare le prime tre righe e i cinque limiti `drain` della prova
concordati per la coppia. Vale `check_drain_limits(..., False)`.
I limiti della prova e la finestra operativa con recupero sono decisioni
distinte. Non ereditare i 120 secondi della 46. Lasciare al comando i
campi derivati. Ogni valore già presente è vincolante.

Preparare in `$CI/source` e `$CI/target` i file seguenti dello stesso
run e tentativo per ciascun lato.

- `<zipSha256>.zip` è lo ZIP governato originale, rinominato senza ricomprimerlo.
- `application.jar` e `SHA256SUMS` sono estratti dall'artefatto
  `semantic-registry-tested-application-<runId>-<runAttempt>`. Verificare il
  digest dell'artefatto prima di estrarlo. Semantic confronta il JAR con
  quello nell'immagine. Il comando confronta il JAR con `SHA256SUMS`,
  con la bozza e con `flywayMigrations` del manifesto in ordine lessicografico.

## 2. Un comando offline

Da un checkout pulito della revisione Deploy che include il compositore
aggiornato, con Python 3, Git locale e JDK 21 come nel runner, impostare
`$DEPLOY` al commit integrale dei sorgenti indicato nel §3.
`--origin` è la testa prima del cambio. `--output` deve essere una directory
nuova in una cartella di lavoro privata esistente.

```bash
python3 -B -m tools.semantic_pair --spec "$CI/spec.json" --ci "$CI" \
  --origin 46 --deploy-commit "$DEPLOY" --output "$OUT"
```

Per altre coppie usare i loro metadati e la loro origine. Con
`migrations: null` il comando ricava la lista dal JAR. Per la 47 conservare
entrambe le liste revisionate. Si applicano i vincoli del driver D-080
vigente, che per `pair` ammette la fixture 88b con A = #88 su V33.
Una diversa baseline richiede una fixture ammessa dal driver.

Il risultato comprende `pair.json`, `source-inventory.json` e
`target-inventory.json` in ordine numerico, i due `*-discovery-digest.jar`,
`dispatch.json`, `row_model_ci.json`, `books/`, `delivery/` e `pins.json`.
Il renderer è quello di `scripts/pin-semantic-t2-a2.py`. I quattro
`issue` e `upgrade` hanno SHA-256 e commit sorgente. `artifactCommit`
rimane nullo fino al commit dei libri. `manifestSha256` copre
`delivery/SHA256SUMS`. Nessun profilo A2 è emesso.

## 3. Composizione con la quota D-107 (D-172)

La 46 è la testa OPERATE di partenza. La 47 seleziona insieme Semantic
candidato, configurazione 111 e il nuovo southbound con quota 200 richieste
in 60 secondi per ciascuna rotta. La 48 riprende dalla 46 i CID di
Semantic e southbound, l'acceptance e le rotte con limite 20/60.
L'adapter rimane lo stesso. La dichiarazione del suo peer segue CID e
hash OCI del southbound. Il database conserva la coda fino a V38.

Usare i quattro libri T2 generati dalla revisione che include la composizione.
Il parametro privato `quotaPair` appartiene alla voce di `--release-books`
di B. La modalità autonoma `--quota` rimane per le consegne storiche.
Non installare due famiglie sulle stesse revisioni. L'installazione richiede
il ritiro documentato del precedente ritorno e riserva anche N+2.

| Campo di `quotaPair` | Vincolo |
|---|---|
| `origin` e `headSha256` | N e hash dei byte di `baseAuthorization`, verificati contro la catena |
| `source` e `target` | Oggetti con `count` e `timeWindowSeconds`. Verificare entrambe le rotte originarie e il profilo iniziale |
| `window` | Binding privato `path`, `sha256` della finestra D-107 verificata dai controller |

La preparazione D-107 riceve `--r3-version` dalla testa e
`--predecessor-recipe-revision` dalla ricevuta B1 conservata.
La verifica risale ai ruoli D-115 tramite i digest `supersedes`.
Il piano conserva il lease e gli hash delle epoche osservate a fermo.
Il cambio di generazione del lease resta fuori da questa coppia.
Con boot g3 legato alla testa occorre la procedura di rebind.

### Start obbligatori e autostart facoltativo (D-048)

Il pin sorgente `$DEPLOY` è `7c152dcd9dc31c34e1abd09bac7c8ad81da993c3`,
il commit della correzione 236d. Contiene il driver che segue la prova
D-042 della coorte installata, il lettore della testa autenticata e il
libro che ammette `identityProviderPeer` in attesa. Vale per i due avvii
e per i quattro libri T2. I commit successivi del ramo cambiano solo prove, documentazione
e artefatti. I pin precedenti di #372 e #373 non contengono le correzioni e non
vanno usati. Se cambia un sorgente della consegna, fissare lo SHA integrale
del nuovo commit, rigenerare i due avvii e ripartire dal passo 1 del §4.
Non usare il commit successivo degli artefatti come pin dei propri sorgenti.

Il generatore `scripts/gen_r3_runbook_delivery.py` legge i blob LF di
quel commit. Dall’output di `render` si pubblicano solo `r3-operate.sh`
e `r3-autostart-install.sh`, quest’ultimo con il protocollo di sostituzione
descritto sotto. I libri issue e upgrade già consegnati restano ai loro pin.
Distinguere il commit dei sorgenti, quello contenente i libri revisionati
(`$BOOKS_COMMIT`) e il commit di installazione A2 su main protetto.

Il pin sta sul ramo della PR #373, basata sul ramo di #372. Alla verifica
del 22 dicembre entrambe le PR sono aperte. Un merge che conserva la
testa come genitore ne mantiene la raggiungibilità anche dopo la rimozione del
ramo. Dopo l’unione eseguire su una copia completa aggiornata
`git merge-base --is-ancestor "$DEPLOY" origin/main` e pretendere exit 0.
Con squash o rebase il contenuto equivalente non basta. Se il controllo
fallisce sospendere la consegna e sottoporre i nuovi pin a review.

Per B con `quotaPair`, `artifacts.json` assegna lo stesso operate alle
due partenze. Il compositore e l’installer verificano il ritiro, il
completamento di A, la testa firmata, gli slot liberi, le due custodie
T2 e i registri A2. Bastano il piano della nuova sequenza, una review
di apply senza piano verificabile, un claim o una ricevuta, anche prima
della pubblicazione del puntatore. Il
profilo e il piano di installazione conservano in `retiredPins` i tre
vecchi pin issue, upgrade e start della 47. Stop e probe della 47
rimangono invariati. La reinstallazione verifica la storia già acquisita.

Sul sito senza autostart (D-048) lasciare assenti unit, directory,
collegamento di abilitazione e copie conservate. Non installare il servizio.
Verificare nel piano approvato `quotaPreflight.autostart = ABSENT`.
Saltare le prove di riavvio sia sulla 47 sia sulla 48. Dopo un riavvio
della macchina R3 resta fermo. Per avviarlo seguire la procedura
governata di start per la testa installata.

Solo se già installato, per l’autostart usare la copia revisionata dell’installer da
`$BOOKS_COMMIT` in `ops/vps/` con nome distinto in un checkout dedicato
con HEAD uguale a `$DEPLOY`. Controllare i byte dello script contro il
blob revisionato. Mantenere separato il checkout pulito di preparazione.
Serializzare con boot e cambi A2. Su destinazioni assenti la sostituzione
si ferma con `R3_AUTOSTART_INSTALL_ABSENT` senza installare nulla.
Con consegna presente usare `replace-plan` e
`replace <planSha256>`. Occorrono unit identica e abilitata, configurazione
e binding coerenti, ricevuta e albero completi. Sotto il lock del driver
l’installer ricalcola il piano, prepara e verifica la nuova directory,
scambia atomicamente le due directory e rilegge entrambe. Mantiene
unit e abilitazione senza avviare servizi. Conservare il rapporto e
la directory indicata da `archive`. Per annullare, finché la 46 è ancora
attiva e compatibile, usare `rollback-plan` e `rollback <planSha256>`
con un nuovo digest approvato. Restano entrambe le ricevute originali.
Dopo un’interruzione ripetere lo stesso comando con il digest approvato.
`ABSENT` e `STAGING` consentono di completare il solo prefisso identico.
`STAGED` identifica la nuova consegna in archivio, anche dopo il ritorno.
`REPLACED` la identifica attiva. A scambio già avvenuto si verificano
entrambi gli alberi senza scambiarli di nuovo. Per una nuova sostituzione
dopo il ritorno ripartire da `replace-plan`. Conservare ogni discordanza.
Il driver autentica la testa installata e verifica i CID e le impronte
di ciascuna ricevuta contro la catena. Esclude regressioni delle epoche
per lo stesso CID. Per decidere l’avvio usa le sole ricevute della testa
corrente e richiede il wrapper del relativo claim anche al ritorno.
Dallo stesso claim prende la prova D-042 della coorte, perché 47 e 48
hanno southbound diversi. Serve quindi uno start riuscito della testa
installata prima della prova di riavvio.
Non ripristinare il vecchio avvio su una testa che richiede la nuova regola.

Prima del drain e di nuovo prima del fermo A2 confronta gli SHA-256
di `operate.py` e `quota_migration.py` della consegna T2 sigillata con
i due manifest di start e, se presente, con ricevuta e file effettivi dell’autostart
individuato da `ExecStart`. `INSTALL_R3_OPERATE_WITH_QUOTA_PAIR` richiede
i libri di start aggiornati. `INSTALL_R3_AUTOSTART_WITH_QUOTA_PAIR`
segnala installazione parziale, residui, link inattesi o deriva. Riconciliare
prima del cambio. Anche una variazione tra `ABSENT` e `INSTALLED` rispetto
al piano approvato blocca il fermo con `R3_QUOTA_PREFLIGHT_DRIFT`.

### Passaggi del kit privato ancora da predisporre

1. Prima del fermo depositare in custody `quota-forward.json` in formato
   `ouf.semantic-provider-r3-inputs.v1`, modo 0600. Servono tutti i
   `SOURCE_INPUTS_V25`, i `DATA_INPUTS_V25` senza `semanticProfile` e
   `quotaMigration`. Preparare già percorsi, sorgenti e materiali statici.
   Solo per dati prodotti a fermo il piano ammette `sha256: null` su
   `acceptance`, `rootfs`, `a2Manifest`, `successors`, `identityProviderPeer`,
   `coordinationJournal`, `quotaMigration` e `southbound/*`. Tutti contengono
   il nuovo southbound o derivano dal fermo. Senza migrazione anche l'acceptance
   deve essere in attesa. Preparare separatamente il ritorno con i
   materiali conservati della 46.
2. Il piano A2 usa il libro issue in sola lettura. Verifica la testa
   firmata, l'ascendenza D-115, il lease, i materiali e la finestra
   D-107. Il margine residuo deve superare `discoveryDrain.maxSeconds`.
   Ripete i controlli prima e dopo il drain. Un diniego del piano
   lascia il servizio acceso. La finestra A2 di esercizio resta distinta.
3. Nel fermo rilevare le epoche terminali e il journal quiescente.
   Completare migrazione, candidato, mount, D-042, ricette B1 e
   acceptance firmata. Riempire solo gli hash sospesi nell'indice
   approvato. Prima di issue occorrono tutti gli hash. Il ritorno usa
   `quota-return.json` completo con l'acceptance originale e la stessa
   ricevuta di migrazione.
4. Sotto lock A2 ogni tentativo conserva nella directory della creazione
   i checkpoint per sequenza. L'ordine è `QUIESCED`, `RENEWING_ACCEPTANCE`
   (al ritorno `RESTORING_ACCEPTANCE`), `ACCEPTANCE_READY`, `SIGNED`,
   `SWITCHED`, `READ_BACK`, `OPENING`, `OPERATE`. Alla chiusura l'archivio
   lega run e impronte. La ripresa ritrova il tentativo originale.
   Una nuova andata usa una directory propria anche dopo un rientro
   da `ACCEPTANCE_PENDING`.
5. La finestra D-107 autorizza l’inizio della nuova andata fino al
   claim esclusivo di emissione. Dopo il claim resta vincolata al suo
   hash. La scadenza non blocca la pubblicazione, la rilettura o il
   ritorno. Restano validi il controllo della finestra A2 e le approvazioni
   di ciascun run. Uno start isolato di una nuova coorte senza prova
   valida di attivazione richiede ancora la finestra. Per il riavvio
   `active.json` indica la ricevuta privata. Si verificano claim, digest
   della testa, sequenza e CID. Se i CID coincidono con quelli di origine
   la migrazione non riguarda lo start, anche dopo un tentativo abbandonato.
6. Il piano di ripresa ricompone il payload firmato e verifica i CID
   fermi, gli input, le identità dei file ancora originari, i byte di unit
   e wrapper e il digest del claim. L’apply ripete la verifica sotto lock.
   Completa i soli file mancanti e accetta quelli esistenti solo se
   identici. Le prove dei tentativi di switch restano separate. La
   ricevuta positiva è `upgrade/result.json` oppure, se esiste una diagnosi
   HELD, `upgrade/reconciled-result.json`. Conservare entrambe le prove.
   Il ritorno dopo firma richiede la pubblicazione intermedia a provider
   fermo per autenticare la testa da cui si emette la 48. Non apre la
   discovery della 47 e non richiede la sua rilettura di attivazione.

### Uscite dopo un’interruzione

N è la 46, B la 47 e R la 48. Le righe interne all’upgrade indicano
posizioni ricavate dai file. Non sono flag da impostare. Su R si applicano
gli stessi controlli di pubblicazione e ripresa, con direzione già fissata
al ritorno e verifica dell’acceptance originale. In ogni riga conservare
il prefisso SQL e, se presente, V38.

| Stato osservato | Proseguire in avanti | Rientrare |
|---|---|---|
| Piano, servizio attivo | Verificare libri, lease, indice e finestra | Lasciare N attiva |
| `QUIESCED` | Riprendere il tentativo a fermo | Riaprire N |
| `RENEWING_ACCEPTANCE` o `ACCEPTANCE_PENDING` | Completare B1 e indice | N con i CID trattenuti |
| `ACCEPTANCE_READY` | Approvare issue in finestra | N prima della firma |
| Claim issue, esito ignoto | Verificare firma e ricevuta, mai rifirmare | N solo se assenza di emissione provata, altrimenti R dopo riconciliazione |
| `SIGNED`, anche con solo claim A2 | Preparare l’upgrade della testa firmata | Pubblicare B ferma, poi R |
| `CLAIMED`, pubblicazione parziale o completa | Completare e verificare la pubblicazione | Stessa verifica a fermo, poi R |
| Supervisor fermato, unit originaria | Completare il cambio unit | Completare B ferma, poi R |
| `UNIT`, wrapper originario, anche con claim di switch | Ricaricare unit e completare lo switch ancora assente | Stessa pubblicazione a fermo, poi R |
| Wrapper nuovo, `AFTER_RENAME`, HELD o ricevuta assente | Ricostruire la ricevuta senza ripetere il cambio | Completare la ricevuta, poi R |
| `SWITCHED`, ricevuta disponibile, rilettura assente o fallita | Ripetere solo la rilettura | R senza attivare B |
| `READ_BACK` | Verificare la proposta di start | R senza aprire B |
| `OPENING` | Riconciliare lo start, poi probe | Verificare il fermo prima di R |
| `OPERATE` | Riavvio autenticato o esercizio | Fermare B e passare a R |
| R in `RESTORING_ACCEPTANCE` o già firmata | Nessuna nuova andata nello stesso tentativo | Riprendere R fino a OPERATE |
| Wrapper, unit, claim, CID o catena discordanti | Diniego, conservare le prove | Diniego fino a riconciliazione della discordanza |

Le prove offline usano fixture e sostituti degli effetti esterni. Restano
da verificare sul sito la produzione degli indici, il rinnovo firmato,
i nuovi pin di start, le interruzioni reali, il reboot solo con `INSTALLED`, la riapertura e
le risposte di search e fetch. Nessuna installazione è attestata.

## 4. Ordine dopo la preparazione

Le durate sono stime di pianificazione per un tentativo con materiali
pronti, escluse code CI, attese delle approvazioni e riconciliazioni.
Misurare la prova e concordare margine e tempo di recupero prima del
fermo. Le durate sotto non determinano i timeout né autorizzano un run.

| Passo | Esecutore e risultato da verificare | Approvazione umana | Stima | Ritorno |
|---|---|---|---|---|
| 1. Sorgenti e libri | Maintainer Deploy verifica l’ascendenza del §3, esegue il comando del §2 e confronta la coppia, i quattro libri T2 e i due artefatti di avvio con le revisioni attese. | Reviewer conferma provenienza, inventari, pin e manifest. | 20–40 min | Scartare la proposta e conservare le consegne emesse. |
| 2. Pubblicazione | Maintainer pubblica insieme `$OUT/books/r3-issue-v47.sh` → `ops/vps/r3-issue-v47.sh`, `$OUT/books/r3-upgrade-v47.sh` → `ops/vps/r3-upgrade-v47.sh`, `$OUT/books/r3-issue-v48.sh` → `ops/vps/r3-issue-v48.sh`, `$OUT/books/r3-upgrade-v48.sh` → `ops/vps/r3-upgrade-v48.sh` e `$OUT/pair.json` → `config/semantic-d080/pair.json`. Fissa `$BOOKS_COMMIT` allo SHA integrale del commit pubblicato che contiene anche i due avvii del §3. | Reviewer verifica i cinque blob e l’invarianza delle consegne 42–46. | 10–20 min | Sospendere la consegna e conservare la revisione precedente. |
| 3. Verifica libri | Maintainer usa una directory nuova e gli stessi input. Esegue `python3 -B -m tools.semantic_pair --spec "$CI/spec.json" --ci "$CI" --origin 46 --deploy-commit "$DEPLOY" --output "$SEALED" --artifact-commit "$BOOKS_COMMIT"`. Usa gli output verificati in `$SEALED`, incluso `artifacts.json`, per i passi successivi. | Reviewer confronta i pin e le otto associazioni con il commit pubblicato. | 5–10 min | Fermarsi su qualsiasi discordanza. |
| 4. Prova D-080 | Operatore CI esegue `semantic-t2-d080.yml` sulla ref revisionata con `dispatch.json` e verifica le evidenze sotto. | Owner conferma immagine, coda V34–38 e rientro qualificato. | 20–45 min | Sospendere il trasporto, mantenere la 46. |
| 5. Trasporto | Operatore reinstalla A2 dopo ogni merge su main e rilegge il profilo. Esegue `semantic-release-artifact-transport.yml` su main protetto al primo tentativo. Verifica ZIP in inbox e ricevuta contro i pin. | Reviewer autorizza quel run, artefatto e inventario. | 10–20 min | Isolare l’artefatto senza attivarlo. |
| 6. Kit privato | Operatore conferma OPERATE 46, lease, assenza di run pendenti, ritorno e slot liberi. Prepara materiali, indici e rapporti del §3. Esegue i blocchi 4–11 in ordine. | Owner verifica le due immagini, i calcolatori, la qualificazione, i limiti e le finestre con recupero. Review per ultima. | 45–90 min | Conservare i parziali, restare su 46. |
| 7. Autostart | Con D-048 verificare assenza senza residui e proseguire senza installare. Se presente verificare unit, albero e ricevuta secondo §3. | Solo per sostituzione approvare il digest del piano e la conservazione del precedente. | 5–15 min | Se sostituito, approvare il piano di rollback sulla 46. Con residui sospendere il cambio. |
| 8. Libri A2 | Operatore compone il profilo come sotto. A2 ricalcola il piano sotto lock, installa e rilegge entrambi gli start. Operatore esegue `46 prepare plan` per la 47 e attende `SEMANTIC_T2_ORIGIN_PREPARED`. | Owner approva sul digest il ritiro del ritorno 47 verso #85, i tre pin dismessi e la nuova riserva 47/48. | 10–20 min | Prima dell’apply lasciare la riserva. Dopo l’apply tenere la 46 e il ritiro registrato. |
| 9. Piano a caldo | Operatore apre il run forward indicato sotto. A2 verifica entrambi gli avvii, indice, ascendenza, lease e margine D-107 prima del drain. | Reviewer confronta intent, digest, piano e tempo residuo. | 5–10 min | Negare apply e mantenere il servizio acceso. |
| 10. Andata | A2 ricontrolla attorno al drain, ferma, completa i materiali e la migrazione, emette, pubblica, rilegge e apre la 47. Operatore verifica 111, V38, lease, worker, catalogo, callback, search e fetch. | Reviewer approva separatamente apply, migrate e sign sui rispettivi digest. | 15–30 min | Prima della firma rientrare sulla 46 secondo §3. Dopo la firma passare al passo 12. |
| 11. Riavvio | Operatore verifica la ricevuta di attivazione e il rebind g3 se necessario. Solo con `INSTALLED` prova il riavvio a D-107 chiusa. Con `ABSENT` lo salta e usa lo start governato dopo un reboot reale. Controlla coorte e probe. | Solo con `INSTALLED` l’owner autorizza la prova di reboot e valuta l’esito. | 10–20 min | In caso di discordanza conservare i riscontri, riconciliare e seguire il §3. |
| 12. Rientro | Operatore apre un nuovo run return. A2 ripristina i CID originari, #88, 000, acceptance e rotte di origine sulla 48. Verificare OPERATE, V38, probe e, solo con `INSTALLED`, riavvio della 48 a finestra D-107 chiusa. | Owner approva il rientro e il reviewer le fasi richieste dal nuovo piano. | 15–30 min | Riprendere la stessa direzione secondo §3 fino a OPERATE 48. Conservare V38. |

**Parametri vincolanti**

- Il riferimento al candidato nelle istruzioni segue la coppia revisionata.
  La bozza corrente indica #93 come target. In review confrontare con
  l’owner la precedente indicazione #92. Non scambiare artefatti tra run. D-080 usa `predecessor_pr=pair`, i campi `candidate_*` del
  dispatch con il config ID pubblicato, entrambi i tested commit e
  `rebuild_expired=false`. Verificare ref, SHA, attestazione Sigstore,
  PASS, `imageChange`, 46→47→48, ritorno sullo stesso CID A con V38,
  `missing` e `corrupt` su DB distinti e hash dei due JAR. Il trasporto
  usa `source_run`, `source_artifact` e il contenuto di `row_model_ci.json`.
- Custodire separatamente origine, profilo, rapporti e vecchio ritorno.
  Preparare mirror, catalogo, release separata, canali e binding secondo i
  [vincoli di qualification.json](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#opzione-b-con-cambio-immagine).
  Usare `pin-semantic-t2-a2.py` dalla revisione aggiornata con ricevuta
  installata, relativo hash e profilo, commit Deploy di installazione,
  `--origin 46`, `--artifacts` del passo 3, `--release-books` con
  `quotaPair` e `--retire-return`. Tenere separata la decisione CSV.
- Per entrambi i run usare `semantic-a2-cutover.yml` sulla ref protetta,
  primo tentativo, `release=next`, `queue=empty`, `worker_proof=false`,
  campi failure assenti e `direction=forward` oppure `direction=return`.
  Con prefisso SQL parziale seguire la [ripresa della coda](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#ripresa-e-ritorno-della-coda-sql).
  Completare solo la parte mancante e fermarsi prima di sign per il
  rientro senza emissione. Nessuna riscrittura della storia SQL.
