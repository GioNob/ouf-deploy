# Registro della configurazione dell'host

## Seed VM A5

Il [seed per host](OUF_A5_REBUILD_HYPERV.md#seed-di-un-host-da-inventario) integra la sezione A2 iniziale. Conservare le catture private cifrate secondo D-066 con chiavi separate. Nessuna modifica SQL.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Profilo e binding di avvio · custode A5 | Contesto privato, pin di profilo, immagine e archivi, capacità, switch, prenotazione DHCP di `address` per `macAddress` statico unicast, mappa `macAddresses` del lotto multi-host, DNS, limite NTP `timeSyncSeconds` (intero 1–600), accesso, ambiente e pubbliche. Nessun segreto. | Conservare byte approvati, digest indipendenti, inventario e sorgenti al commit. | Riconvalidare l'intero lotto e le autorizzazioni. Verificare che la mappa sia comune, completa e senza MAC duplicati. Ripetere offline con nuova identità NoCloud, confrontare digest e rifiutare immagine difforme. |
| Workspace VM e accesso · custode del banco | Ricevuta A5, ISO e cache cloud-init private senza segreti nel percorso installer. Il disco guest contiene chiavi host segrete. Le private del custode e di firma restano esterne. | Conservare ricevuta e pin del seed. Escludere ISO, disco grezzo, chiavi private e materiale di registrazione. Gestire l'accesso tramite il custode delle chiavi. | Rigenerare da immagine verificata con ACL ristrette. Verificare nuova chiave host per canale indipendente, porta SSH, MAC dell’uplink, IP, risposta DNS di rete, sincronizzazione entro il limite ed esito cloud-init. |
| Binding di sistema · root del guest | Drop-in SSH, versioni pacchetti, unità e binari Docker e containerd, clone root, account e percorsi di 06/08. Configurazione senza segreti. | Censire versioni, commit, file, proprietari e modi. Escludere cache e credenziali runner. | Preparare su VM nuova, rileggere daemon, blob, UID e modi. Provare diniego per pin, tool o clone errati. |
| Journal e prove · custode del seed | In `seedRoot` configurazione, script, profilo iniziale, riserva, piano nativo, interfaccia di provisioning e impronte degli script nella correlazione firmata, intento e rilettura. Nessun segreto. | A processo fermo acquisire anche parziali, firma, digest e modi in un insieme coerente con le evidenze 06. | In isolamento confrontare i blob al commit approvato, interfaccia, bridge Docker, generazione, catena e firma. Provare il blocco con script difforme e l'esito incerto con ricevuta finale troncata. Non trasferire approvazioni tra VM. |
| Binding della review A2 · custode root | In `paths.journal` documento `ouf.a2-initial-review.v1` per digest, job e riferimento alla prova, intento e risultato nativi di 06. In `/opt/ouf-a2/a2-initial-00000001.closed.json` numero del tentativo e digest del risultato. Nessun segreto. | Acquisire insieme alla prova firmata i documenti originali del primo tentativo e la chiusura esterna al journal. Conservare anche i parziali. | Ripristinare in isolamento con file regolari 0600 e directory 0700. Confrontare piano, tempi, digest, job, review e rilettura. Provare il rifiuto di sovrascrittura e riuso. Verificare che un risultato o una chiusura assenti o difformi diano `SEED_UNCERTAIN` anche alla ripresa. |

Prove sintetiche in `tests/test_installer_seed.py` e `tests/test_capture_a5_hyperv.py`. Verifica di custodia sul banco da collegare a PET-authorization-033.

## Promozione A2 per operazione

Per la [promozione 09](OUF_PRIVILEGED_PIPELINE.md#promozione-di-a2-per-operazione)
sospendere dispatch e pubblicazioni, catturare insieme la base 06 e
le generazioni successive, inclusi i parziali. Conservare byte originali,
modi, proprietari e impronte in custodia privata cifrata D-066. Verificare
la testa rispetto alla cattura esterna per escludere un arretramento
simultaneo di journal e manifesti. Nessun nuovo archivio SQL.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Codice e binding di dispatch · root dell'host | Entrypoint di 06 con percorso della regola, blob di bootstrap e promozione al commit fissato, separazione dal profilo completo. Nessun segreto. | Acquisire clone con oggetti Git, manifesto originale e file di 06. | Ristabilire lo stesso clone e i quattro file con la custodia di 06. Verificare il rifiuto con regola alterata e il blocco della sostituzione con l'installer completo. |
| Profilo normalizzato e osservazioni · custode del sito e A2 produttore | Nel journal, `a2-site.json`, `a2-fact-*` e `a2-proof-*`. Riferimenti, identità, job, scadenze, impronte e ricevute di rilettura `ouf.a2-readback.v1` prive di segreti. | Catturare per host le versioni correnti e precedenti, insieme a prove di provenienza, firme e journal del produttore. | Ripristinare gli originali root 0600, verificare firme, profilo, digest e runner alla fonte. Riconciliare operazione, soggetto, esito, CID e impronta del frame. Rinnovare i fatti scaduti con nuova review. Provare il diniego per scambio o perdita della ricevuta, CID mutato, runner DB errato e scadenza durante la lettura. |
| Mandati e review · custode della pipeline | `a2-mandate-*` e `a2-review-*` root 0600, ambito, intervallo, decisione, digest e riferimenti ai job. Nessun segreto. | Conservare ogni versione con evidenza esterna di approvazione e revoca. | Riconciliare prima le revoche correnti, ripristinare solo le autorizzazioni ancora valide. Provare il diniego per scadenza, revoca, riuso del job e digest diverso. |
| Journal e manifesti · root A2 dell'host | Coppie `a2-promotion-*` nel journal e `a2-capabilities-*` nella radice A2. File 0600 immutabili, intenti, esiti e impronte concatenate. Nessun segreto. | Acquisire tutti i progressivi e una copia indipendente delle chiusure, senza modificare inbox e dati dei moduli. | In isolamento ripristinare le due serie della medesima generazione. Rileggere la catena dal seed. Verificare `UNCHANGED` senza scritture, diniego su coda persa o troncata e conservazione della generazione precedente. |

`tests/test_a2_promotion.py` e `tests/test_privileged_executor_install.py`
provano localmente rilettura e dinieghi. Il ripristino su host resta da provare.

## Bootstrap A2 iniziale

Per il [primo avvio](OUF_PRIVILEGED_PIPELINE.md#primo-avvio-di-un-host-senza-predecessori)
il custode conserva le catture nel contesto privato dell'installazione.
Il passo 06 non introduce un archivio applicativo né modifica dati SQL.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Configurazione e provenienza · custode del seed | Profilo iniziale, riferimenti seed e A2, identità host e runner, clone e pin C4. Nessun segreto. | Conservare profilo canonico, distinta, fatti e commit approvati con impronte e modi. | Ricostruire il clone root e rigenerare il profilo 0600 per host. Confrontare i digest e provare il rifiuto di host, UID o commit diversi. |
| Binding locali · custode host e runner | Directory runner e inbox del runner, journal di root. Il binding non contiene segreti. Contenuti esclusi dalla cattura di 06. | Registrare percorsi, proprietari e modi. Conservare separatamente dati e ricevute con i rispettivi owner, senza acquisire materiale di registrazione. | Ripristinare gli stessi binding disgiunti 0700, riconciliare il journal in custodia e verificare il diniego con directory scrivibile da terzi. |
| Eseguibile, lock e delega sudoers · root dell'host | Entrypoint autonomo 0755, lock 0600, profilo installato 0600 nella radice 0700 e regola 0440. Nessun segreto. | Conservare manifesto, blob Git e impronte con modi. Il lock in uso non è trasferibile. | A dispatch sospesi rigenerare su radice vuota con nuova review, validare sudoers e rileggere. Verificare che un secondo piano non sostituisca file e che una pubblicazione interrotta non abiliti nuovi privilegi. |
| Evidenza di review · custode del seed | File root 0600 `a2-review-<planSha256>.json` nel journal privato, decisione, host, commit, digest, riferimento alla review e job operativo. Nessun segreto. | Conservare in privato i byte canonici e la prova esterna di approvazione con hash indipendenti. | Ristabilire la custodia root e verificare la provenienza prima dell'uso. Provare il diniego per review mancante, revocata prima del lock, di altro host o con permessi difformi. |
| Journal nativo di 06 · root dell'host e custode del seed | Coppie `a2-initial-<tentativo>.intent.json` e `.result.json` root 0600. Piano, review, tempi, esito di rilettura e impronte concatenate. Nessun segreto. | A pubblicazione sospesa catturare in privato tutta la sequenza, inclusi parziali, modi e hash dei byte originali. | Ripristinare con il profilo e il manifesto corrispondenti prima di 09. Riconciliare risorse, catena, review e precondizioni. Provare la perdita dello stdout, il rifiuto di esito assente, alterato o incerto e la ripetizione conforme con nuova review. |
| Chiusure di 06 · root dell'host e custode del seed | File immutabili `a2-initial-<tentativo>.closed.json` root 0600 nella radice privata A2. Progressivo e SHA-256 della ricevuta verificata. Nessun segreto. | A pubblicazione sospesa conservare l'intera serie con modi e hash in custodia separata dal journal. | Ripristinare dalla cattura indipendente della stessa generazione. Verificare la corrispondenza con tutte le coppie prima della ripresa. Provare il diniego per ultima coppia persa, tempi alterati o chiusura assente. Un arretramento simultaneo di entrambe le copie richiede il confronto con la cattura esterna. |

Le prove sintetiche in `tests/test_a2_bootstrap.py` coprono ricostruzione
locale, ripetizione e dinieghi. La prova di ripristino su host resta operativa.

## Cattura e ricostruzione D-065

Il registro macchina aggiunge le voci `capture.*` alle otto voci storiche.
Il profilo privato associa istanze e percorsi agli ID, conserva la distinta
di custodia dei segreti e indica le tabelle di cui ripristinare il solo schema.
Il guard di boot Docker comprende unità, drop-in, puntatore e dispatcher.
La catena R3 conserva le ricevute e riemette l'autorità sull'host di prova.
[Registro](../tools/privileged_executor/host-register.json) ·
[Guard di boot](OUF_SEMANTIC_LEASE_KERNEL_MIGRATION.md)

La CI confronta unità, installer e schemi con i selettori del registro.
Ogni plan verifica indipendentemente le istanze osservate sull'host.
Il verbale del secondo host documenta la recuperabilità e l'RTO di ogni livello.
[Cattura, verifica e ricostruzione](OUF_CAPTURE_AND_REBUILD.md)

## Rilascio della configurazione APISIX

`deploy.gateway-release@2` registra il profilo privato, la chiave Admin di APISIX, lo stato per run e il puntatore all'ultimo rilascio. Il custode configura `gateway.source` con i soli campi `repository` e `workflow`. Per aggiornare un profilo precedente, rimuovere `gateway.source.tokenFile` dal JSON prima del bootstrap. Il plan e l’apply leggono i metadati e scaricano lo ZIP del repository pubblico con il token temporaneo che il workflow passa su stdin. Il bearer viene inviato solo ad `api.github.com`. Il profilo contiene anche socket Docker, container, IP di loopback e porta nel namespace APISIX, percorso della chiave Admin e dizionario `values` per i segnaposto. Il file della chiave resta privato, di proprietà di root e con antenati in custodia root. [Profilo di esempio](privileged-executor.example.json) · [Registro host](../tools/privileged_executor/host-register.json)

Nel dispatch `release`, indicare run CI, artifact ID, PR e SHA della testa revisionata. Il plan scarica lo ZIP originale, verifica i tre file v1 e pubblica i conteggi per azione con l'impronta da approvare. L'apply ripete la verifica e confronta lo stato vivo prima delle scritture. Il journal privato conserva il piano, lo snapshot, le review, gli intenti e il risultato. La ricevuta APPLIED fornisce `releaseRun` e `receipt` per un dispatch `return` con una nuova review. Il ritorno controlla il rilascio corrente, la generazione e i corpi prima di ripristinare lo snapshot. [Workflow di rilascio](../.github/workflows/gateway-release.yml)

Prima di approvare, aprire **Annotations** in cima alla pagina del run e leggere **Da approvare: apply** oppure **Da approvare: return**. Confrontare il digest con il nome del job. Se l’annotazione è troncata, la sezione **Cosa approvi** in testa al riepilogo del job precedente contiene l’elenco completo. Dopo i conteggi, la tabella elenca tutte le risorse nell’ordine del bundle. Questo esempio usa rotte illustrative.

| Risorsa | Azione | Campi che cambiano |
|---|---|---|
| `routes/a` | nuova | — |
| `routes/b` | modificata | `upstream.nodes[0].port`, `uri` |
| `routes/c` | invariata | — |

Per ogni risorsa modificata il riepilogo pubblica solo i percorsi dei campi, fino a 64. La voce finale `… N altri` indica quanti percorsi ulteriori sono stati omessi. Con un esecutore precedente che restituisce solo i conteggi, il riepilogo passa dai conteggi direttamente al job da approvare.

Per il recupero, acquisire sotto lock profilo, journal per run e `gateway-head` come insieme coerente e cifrato. Ripristinarli dopo il bootstrap dello stesso commit. Una testa `PENDING` conserva l'esclusione dopo un'interruzione o una compensazione non verificabile. Il custode riconcilia gli intenti e le risorse coinvolte prima di riaprire il rilascio. La prova nativa copre ritorno, rifiuto di una rotta e ripristino su APISIX temporaneo. [Prova nativa](../tests/test_gateway_release_native.py)

## Rilascio dei moduli applicativi

Le voci D-065 descrivono i tipi di archivio di competenza deploy. La distinta privata associa ogni istanza al modulo, alla revisione dell'esecutore, al commit del modulo e ai digest approvati. [Guida di rilascio](OUF_MODULE_RELEASE.md)

| Identificativo e versione | Responsabile, archivio e contenuto | Classe e segreti | Cattura | Ripristino, dipendenze e ordine | Prova di ripristino |
|---|---|---|---|---|---|
| `deploy.module-release.profile@2` | Custode dell'esecutore. Sezione `modules.onboarding` del profilo privato con nomi, reti, IP, alias, image ID, pin CI, migrazione, gate, readiness e percorsi. Comprende il riferimento all'inbox configurata nell'environment del trasporto. | Configurazione. Segreti esclusi dal profilo. | Acquisire copia privata, SHA-256 canonico, proprietario, permessi e versione del modulo esecutore. Registrare il collegamento tra inbox e variabile di environment. | Ripristinare percorsi, proprietari e profilo dopo l'esecutore fissato e prima dei pacchetti. Ricostituire environment e revisori secondo D-072. | Validare il profilo, confrontarne il digest e verificare che l'inbox contenga lo ZIP atteso. |
| `deploy.module-release.artifact@1` | Custode del trasporto. ZIP originale della CI, manifest, immagine e ricevuta di provenienza. | Configurazione. Immagine pubblicabile, senza credenziali di esercizio. | Conservare i byte dello ZIP e la ricevuta con repository, run, tentativo, artifact ID, commit, alberi e digest. | Dopo il profilo, ripristinare lo ZIP con nome per digest nell'inbox. Conservarlo anche oltre la scadenza dell'artefatto CI. | Ricalcolare SHA-256 esterno e interno e verificare tag, label e identità Docker/OCI con il lettore di pacchetto. |
| `deploy.module-release.journal@2` | Custode dell'esecutore. Lock, digest consumato, inspect precedente, CID, generazione al cancello, piano e consumo della migrazione, intenti e ricevuta finale. | Configurazione privata. Trattare come segreta la baseline che può includere ENV sensibili. Custode e consumatore sono l'esecutore e l'owner del recupero. Le credenziali presenti seguono la rotazione del rispettivo produttore. | Cattura privata cifrata e coerente di journal e lock durante la quiescenza. Preservare tutti i tentativi, permessi e ricevute. | Dopo profilo e archivio, ripristinare la custodia prima di abilitare apply. Riconciliare CID, reti, intento di segnale e digest consumati con i container presenti sull'host. | Verificare rifiuto del replay e ritorno simulato con stessa identità e readiness. Su un host ricostruito qualificare le identità effettive prima di riaprire il mandato. |

Il profilo `modules.mcp` aggiunge eseguibile, argv, readiness 204, pin del trasporto, CID PostgreSQL, socket locale, variabile di binding del servizio, versione iniziale, lista e impronta delle migrazioni e schema finale per la modalità dedicata. L'environment protetto custodisce il riferimento `MCP_RELEASE_TRANSPORT_PROFILE`. Conservare la ricevuta con lo ZIP e i due journal con la fotografia SQL iniziale. In prova di recupero verificare il rifiuto del ritorno a storia o schema difforme prima dello stop del candidato. [Voce D-065 deploy.module-release.mcp@1](../tools/privileged_executor/host-register.json)

Per R-059 la lista chiusa degli argv `dedicated` contiene una sola voce per `mcp`, `["/usr/local/bin/ouf-mcp","migrate"]`. Per gli altri moduli è vuota. Il custode registra in `migration.database.urlEnv` il nome della variabile del candidato. Per ampliare la lista serve una modifica di codice con review. Gli argv fuori lista sono l'unica eccezione di parità del 58q-i rispetto a `6ae7001a`. Dopo il ripristino, il custode esegue la fase `plan` governata con l'esecutore aggiornato. Il controllo del profilo installato precede il piano e segnala `MIGRATION_COMMAND_NOT_ALLOWED` senza esporre il comando o richiedere la lettura del segreto.

## Esecutore privilegiato condiviso

Per [D-140 e D-141](OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140)
`deploy.a2.semantic-row-model@5` censisce profilo A2 e custodia R3.
Cifrare siti v5, pin, wrapper, indici, manifest OntoPiA, ricevute, qualifiche
e journal prima e dopo ciascun ritiro. Conservare separatamente i due ZIP
e i pin CI di #85 e del task 80. Al ripristino confrontare catena firmata,
ruoli, chiusura di A, CID e digest. Conservare le due prove di drain e gli
eventi PostgreSQL. Escludere `operations-token.json` dalla cattura.
Provare su V33 il ritorno 47 al CID della 45 con `LEGACY` e la 48 al CID
della 46 con l’ENV originale della 45.

La voce `deploy.a2.successor-image@1` copre lo ZIP Semantic selezionato, entrambi gli image ID, gli inventari Flyway e la review sul CID al cancello. La restituzione del CID originario presuppone la compatibilità dello schema applicato con l’immagine conservata, qualificata nel task-24c. [Custodia e prova di ripristino](../tools/privileged_executor/host-register.json)

Le voci `deploy.a2.executor@2`, `deploy.a2.profile@2` e `deploy.a2.journal@2` registrano sorgenti, custode, cattura, ordine di ripristino e prova. Ripristinare insieme il journal del run e quello del modulo per riconciliare la terza approvazione con il CID al cancello. La configurazione dell’inventario contiene container, socket locale, ruolo, database e mappa IAM. La ricevuta della prova chatbot segue la ricevuta del cutover. [Registro host](../tools/privileged_executor/host-register.json)


## Profilo privato di installazione

Il [contratto di sito](../config/site-profile/README.md) descrive il desiderato.
Il lettore non crea archivi sull'host, non materializza file e non modifica il DB.

| Tipo | Responsabile, contenuto e segreti | Cattura | Ripristino | Prova |
|---|---|---|---|---|
| `ouf.site-profile.v1`, documento privato per installazione | Custode dell'ente. Inventario, reti, IAM, PKI, storage, moduli, opzioni e riferimenti alla distinta. Nessun segreto. | Conservare nel contesto privato la revisione approvata, i byte originali e la loro impronta insieme alla distinta corrispondente. | Selezionare la stessa revisione per ente e installazione, verificare impronte e rileggere il JSON originale prima di rigenerare il piano. | `test_site_profile_schema.py` verifica la rilettura sintetica V1–V3 e i dinieghi di formato. Il confronto con la cattura effettiva resta operativo. |
| Binding logici del profilo | Custode e responsabili IAM, PKI, storage e moduli. Riferimenti a identità, chiavi, certificati, credenziali DB e S3, backup, volumi e file privati. Solo riferimenti nel documento. | Acquisire associazioni, destinazioni e modalità con la revisione privata. Materiale riservato in custodia separata secondo D-066, eventuali catture cifrate con chiave fuori host e GitHub. | Ricostituire la custodia, verificare le associazioni e materializzare tramite root sul solo host autorizzato i file privati ammessi in sola lettura. | Prove locali su esclusività della sorgente, modalità e riferimenti. In esercizio verificare destinatari e permessi e allegare per PET-authorization-033 l'esito depurato su DB e risposte di configurazione. |

### Generazione locale per host

Il [generatore](../config/site-profile/README.md#generazione-locale-per-host) produce
un lotto preliminare privato. Le prove indicate sono locali e sintetiche in
`test_site_profile_generate.py`. Il ripristino operativo richiede una nuova
osservazione A2 prima di usare i risultati.

| Tipo | Responsabile, contenuto e segreti | Cattura | Ripristino | Prova |
|---|---|---|---|---|
| `ouf.site-ci.v1` | Custode del rilascio. Distinta privata dei pacchetti, provenienza e dichiarazioni del bundle. Nessun segreto. | Conservare documento, riferimento e pin approvato insieme alla revisione del profilo e al commit deploy. | Rileggere la distinta corrispondente e verificare copertura e impronta prima della generazione. Conservare separatamente gli artefatti originali. | Alterazione del digest, commit diverso, formato editore errato e rigenerazione V5. |
| `ouf.site-facts.v1` | A2 di ciascun host. Osservazioni, identità delle risorse e ricevute native di prima installazione. Dati privati senza segreti. | Conservare byte delle ricevute, riferimenti ai journal, eventuali firme e impronte fidate per host in custodia indipendente. | Verificare custodia, firme previste e journal. Riconciliare installazione, revisione, host, istanza, CID, immagine e frame. | Rifiuto di ricevuta estranea, hash alterato o osservazione incoerente. Separazione CID e immagine precedente. |
| `ouf.site-plan.v1` e proiezioni per host | Custode dell'ente e responsabili A2, IAM, PKI e moduli. Configurazione rigenerabile, policy, listener, binding di file e servizi, valori Gateway, rilascio e riavvio. Solo riferimenti ai segreti. | Conservare gli ingressi verificati, la versione del generatore e le impronte del lotto in custodia privata. Per i file risolti vale la custodia separata D-066. | Rigenerare in una nuova directory privata, confrontare byte e impronte per host, verificare i binding ro e riesaminare le fasi pendenti. | V1–V3 e V5, compresi cambio di destinazione, rigenerazione e mancata pubblicazione del lotto interrotto. |
| Trasporto `module/ci` | Custode del rilascio e runner assegnato. Coordinate di un solo pacchetto, senza segreti o configurazione di sito. | Associare l'impronta del file alla voce di distinta e all'istanza. | Rigenerare per digest, controllare i campi e ripetere le verifiche native di provenienza, ZIP e immagine prima dell'uso. | Confronto byte per byte, ammissione del trasporto e prova con sentinella sintetica. |

### Verifiche del lotto di sito

| Tipo | Responsabile, contenuto e segreti | Cattura | Ripristino | Prova |
|---|---|---|---|---|
| Ordine e verifiche in `ouf.site-plan.v1` | Custode dell'ente e responsabili dei moduli. Grafo ordinato, verifiche superate, fasi differite e impronte T2 eventuali. Nessun segreto. | Conservare il lotto privato con gli ingressi e la versione dei lettori. L'impronta preliminare include gli esiti. | Rigenerare in una nuova directory, confrontare byte e impronte e riesaminare i vincoli pendenti. Nessuna autorizzazione trasferita. | `test_site_profile_validate.py` verifica V1–V5 e l'integrità del lotto precedente al rifiuto finale. `test_site_profile_generate.py` confronta API e CLI. |
| Binding opzionale sito–IAM T2 | Custode e responsabili IAM e Gateway. Riferimento del profilo privato, audience, scope per azione e impronte dei due documenti. Solo riferimenti ai segreti. | Conservare in custodia privata i documenti originali e i pin fidati insieme alla revisione del sito. Per i segreti vale D-066. | Riselezionare i due documenti e il riferimento, verificare impronte, identità del sito, client, origine e fiducia con il lettore T2. | `test_t2_pins_native_reader_and_site_identity` controlla rilettura e dinieghi sintetici. Qualifica del provider in esercizio separata. |

## Configurazione IAM T2

| Tipo di archivio | Componente responsabile e segreti | Cattura | Ripristino | Prova |
|---|---|---|---|---|
| `deploy.iam-profile.t2@1` | IAM dell’installazione e custode della pipeline, con Gateway per i binding di autorità e owner di Gateway, MCP, DB e Semantic per i pool. Configurazione privata con soli riferimenti ai segreti e alla CA. Il materiale di autenticazione resta in custodia separata. | Acquisire profilo parametrizzato e risolto, binding Gateway revisionati, snapshot completo in lettura, inventario estraneo, plan e digest. Dopo apply acquisire nuova osservazione, misure di saturazione 55g, tracce di qualifica 55h e ricevuta verificata. Conservare data e revisione del rilascio. | Ricostituire prima trust e riferimenti privati. Confrontare identità e preimmagini con la cattura approvata. L’umano applica tramite pipeline il diff inverso verso lo snapshot originario e verifica la nuova lettura e i digest degli elementi estranei. | IAM-55M-04 verifica il ritorno offline. IAM-55M-01/02 qualificano isolamento e revoca sull’IAM effettivo. IAM-55M-03 qualifica il gate. Collegare PET-semantic-306 e PET-authorization-126 alla revisione in esame. |

Il formato di cattura, il punto di aggancio T2 e i comandi in sola lettura sono nella [guida IAM T2](IAM_PROFILE_T2.md).

## Delta di configurazione di module-release (D-065)

Il custode registra nel profilo privato il delta ENV, bind RO e alias, le allowlist e gli hash dei file. Il piano conserva il digest del delta e il frame del predecessore. Una review di rollback ripristina il CID conservato con la configurazione originaria. Per il ritorno semplice senza delta il custode imposta `readyReturn: true`.

Per il 58q, la voce di custodia prevista è `deploy.module-release.config-delta@1`. Il custode dell'esecutore conserva il profilo privato, i digest e i permessi dei file RO. Il produttore conserva i contenuti approvati e i segreti. La prova di ripristino prevista confronta i file con i digest approvati e verifica bind, ENV, reti e readiness sul CID originale.

## Prima installazione dei moduli

| Voce D-065 | Cattura privata del custode | Ripristino e verifica |
|---|---|---|
| `deploy.module-install.profile@1` | Sezione install, campi comuni e pin CI, commit A2, owner e permessi | Ripristinare dopo il bootstrap, validare radici, UID, reti e ZIP per digest |
| `deploy.module-install.receipt@1` | Ricevuta READY, puntatore `.installed`, review e risultato del run | Riconciliare digest, CID, image ID e frame con il journal e l’eventuale ritorno |
| `deploy.module-install.journal@1` | Vista coerente cifrata di piano, intenti, CID, generazione, claim USR1 e isolamento | Ripristinare insieme allo stato per run, verificare nome e label prima della ripresa |
| `deploy.module-install.store@1` | Prima dell’apply acquisire con il proprietario applicativo le directory RW, owner, ACL e copia consistente del DB condiviso, inclusi WAL e SHM quando presenti | Ripristinare con i writer coordinati, verificare consistenza e accessi del servizio, del collector e delle sonde |

## Adattatore southbound Gateway (D-115)

Collegare queste voci alla distinta privata di `modules.gateway-source-api`, al profilo Onboarding e alle ricevute di installazione, quota e bundle. Proteggere i pin privati con il meccanismo HMAC del rilascio. [Procedura M5–M6](OUF_MODULE_RELEASE.md#adattatore-southbound-gateway-d-115-m5m6)

| Archivio D-065 | Custode e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| `gateway-source-api.state@1` | Owner Gateway. Segreti sì ai fini della custodia, per classificazione prudenziale dello stato applicativo. | Catturare una vista consistente dello store RW con il writer coordinato, owner, permessi e versione dell'immagine. | Ripristinare prima dell'avvio sul bind RW e con l'UID:GID previsto. Verificare compatibilità della versione, lettura dello stato e readiness. |
| `gateway-source-api.registry@1` | Owner del registro binding. Segreti no. Configurazione privata con riferimenti. | Conservare i byte approvati, digest e `revision`, con il riferimento ai due profili. | Ripristinare lo stesso file nei due bind RO fissati, prima della produzione della prova. Verificare digest e revisioni osservate. |
| `gateway-source-api.receipt-key@1` | Custode dei segreti Gateway. Segreti sì. Chiave HMAC delle ricevute. | Conservare chiave, versione e permessi nel deposito cifrato, associati alle ricevute che la usano. | Ripristinare dal deposito prima dell'avvio. Verificare sola lettura, pin privato e verifica di una ricevuta con la chiave attesa. |
| `gateway-source-api.rate-database@1` | Owner PostgreSQL e custode dei segreti. Segreti sì per il conninfo. | Custodire conninfo e permessi in deposito cifrato. Registrare separatamente revisione SQL, owner, grant e prova quota. | Ripristinare schema e grant con il mandato database approvato e poi il file RO fissato. Verificare l'accesso del ruolo dell'adattatore e la quota condivisa. |
| `gateway-source-api.quota-profile@1` | Configurazione JSON privata A2 `sourceApiQuota`. Owner A2 e PostgreSQL. Segreti no. | Conservare CID completo, directory del socket PostgreSQL, database e nomi dei tre ruoli con commit dell'esecutore e ricevuta di piano. | Ricostituire il binding al target ripristinato, reinstallare il profilo tramite il bootstrap governato e verificare il piano sul branch protetto. |
| `gateway-source-api.quota-sql@1` | Oggetti PostgreSQL `ouf_source_api`. Owner PostgreSQL. Segreti no. | Schema, tabella `binding_rate` con PK su `binding_key`, funzione `charge(text, integer)`, owner, ACL e SHA-256 dello script e della definizione. Conservare separatamente il journal. Le righe di quota sono stato transitorio. | Predisporre i ruoli e ripristinare lo schema con [l'operazione governata](OUF_SOURCE_API_QUOTA.md), oppure verificare `UNCHANGED` dopo il ripristino PostgreSQL. Verificare i grant prima di riattivare il traffico. |
| `gateway-source-api.credentials@1` | Owner Onboarding e custode dei segreti delle fonti. Segreti sì. | Catturare in forma cifrata e consistente i file per riferimento, le versioni, i permessi e l'UID:GID condiviso. | Ricostituire la directory prima dei consumer, RW per Onboarding e RO per l'adattatore. Verificare la risoluzione di un riferimento con i permessi attesi. |
| `gateway-source-api.active-publications@1` | Owner Onboarding. Segreti no. Prova con lease, metadati privati. | Conservare il profilo produttore, installazione, revisione del registro, cadenza e una prova privata osservata per audit. | Ripristinare la directory e lasciare che Onboarding emetta una prova nuova. Verificare revisione, installazione, rinnovo entro 10 secondi e validità del lease. |

## Listener del mandato batch Gateway (D-104, D-116)

Associare le catture a `modules.gateway-analysis-batch`, all’installazione e alle ricevute governate. Conservare i pin dei bind privati nella policy di custodia e usare le impronte HMAC previste nelle ricevute. [Procedura D-104](OUF_D104_MANDATE_INSTALLATION.md)

| Archivio D-065 | Custode e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| `gateway-analysis-batch.profile@1` | Owner Gateway e A2. Segreti no. Configurazione e coordinate private. | Conservare profilo a riferimenti, JSON Gateway v2 e profili A2 e di trasporto con digest, opt-in, pin TLS, percorsi, permessi, revisione e ricevute. Conservare gli overlay MCP e Authorization con i rispettivi owner. | Ripristinare la policy e il profilo Gateway in bind RO prima del listener. Verificare che ENV, percorsi e pin coincidano col plan. Ripristinare gli overlay con gli avvii bloccati, rileggere i flag D-091 e provare la readiness HTTPS. |
| `gateway-analysis-batch.signing-keys@1` | Custodi Gateway e APISIX. Segreti sì. Quattro chiavi `startKey`, `bindingKey`, `semanticReadKey`, `semanticDiscoveryKey`. | Conservare separatamente byte, generazioni, permessi e riferimenti nel deposito cifrato. Registrare il legame della chiave di avvio con la generazione APISIX e della chiave di binding con il lavoro pendente. | Ripristinare le quattro destinazioni distinte RO dal deposito. Coordinare file e ENV APISIX per la chiave di avvio. Chiudere e riconciliare il lavoro associato prima di ruotare il binding. Verificare le prove di firma e il rifiuto delle generazioni ritirate. |
| `gateway-analysis-batch.tls@1` | PKI e owner dei workload. Segreti sì per chiavi e bundle con chiavi. Certificati, CA e pin sono metadati privati. | Inventariare `mcp-to-gateway` e `gateway-to-authorization`, i server dei due ricevitori, i canali `rights`, `mcpState`, `semantic`, il bundle Authorization→rights e la sonda. Salvare chiavi in custodia cifrata per ruolo. Conservare catene e CA, SAN, pin DER, generazioni, destinazioni e permessi. | Ripristinare coppie, CA e bundle nelle rispettive custodie e i bind RO prima dell’avvio. Verificare catena, SAN, associazione delle chiavi e pin su ogni ricevente. Provare gli handshake autorizzati e il diniego da foglia estranea. |
| `gateway-analysis-batch.network@1` | Owner rete dei due riceventi. Segreti no. Topologia privata. | Conservare frammenti `gateway-acl`, `authorization-acl` e le due varianti `*-fence`, hash, include di boot, interfacce, dipendenze del caricatore e riscontri vivi. | Ripristinare prima i recinti chiusi con gli include, verificare `nft --check` e `firewall verify`. Aprire il solo collegamento autorizzato per fase, con MCP→Gateway per ultimo. |
| `gateway-analysis-batch.new-analyses-gate@1` | Owner del writer MCP. Segreti no per SQL e catalogo. Gli ID dei piani nel gate sono dati applicativi privati. | Conservare revisione SQL, owner, ACL e ricevuta di `read-new-analyses-gate.sql`. Catturare coerentemente col database la tabella dei batch esclusi, la funzione e il trigger. Registrare separatamente lo stato del recinto MCP per il ritorno. | Ripristinare gli oggetti e gli ID esclusi dalla copia coerente del writer con gli avvii bloccati. Rileggere gate e, se previsto dal punto di ripristino, recinto MCP. Conservare la storia degli esclusi anche quando il gate viene ripristinato dopo l’emissione. |

## Verticale mockup

Per `modules["vertical-mock"]` valgono le tre voci di rilascio ordinario. La tabella specifica la custodia del verticale. I tre archivi applicativi hanno voci proprie nel [registro host](../tools/privileged_executor/host-register.json).

| Archivio D-065 | Custode e classe | Cattura | Ordine di ripristino e prova |
|---|---|---|---|
| `deploy.module-release.profile@2` | Custode root, configurazione privata | Conservare profilo di creazione del 61e e profilo ordinario, impronte, permessi, versione esecutore e riferimenti di environment `VERTICAL_MOCK_RELEASE_TRANSPORT_PROFILE` e `MODULE_RELEASE_INBOX`. | Dopo il bootstrap ripristinare profili, inbox e reviewer. Validare binding e digest. |
| `deploy.module-release.artifact@1` | Custode del trasporto, immagine e metadati CI | Conservare lo ZIP originale e la ricevuta con pin, commit testato e identità Docker/OCI. | Dopo il profilo ripristinare lo ZIP per digest nell’inbox e verificarlo con il lettore del plan. |
| `deploy.module-release.journal@2` | Custode root, journal privato potenzialmente segreto | Cifrare journal, lock, inspect, ricevuta del primo CID con image ID e 204 (61e), piani e ricevute dei successori. | Dopo profilo e ZIP ripristinare lo stato in quiescenza. Riconciliare CID e digest prima dell’apply e verificare il rifiuto del replay. |
| `vertical-mock.data@1` | Custode dell’installazione, dati di prova con chiave HMAC segreta | A scrittore fermo cifrare journal, schemi, epoca e chiave con i permessi. Per dati rigenerabili registrare la scelta di omettere la cattura. | Prima dell’avvio ripristinare il bind RW. Verificare la rilettura di una posizione conservata oppure, dopo reset, `410 CURSOR_EXPIRED` e `POSITION_LOST` lato consumatore. |
| `vertical-mock.tokens@1` | Custode dei segreti, due bearer distinti | Conservare i due file e i permessi nel deposito segreto dell’installazione. | Prima dell’avvio ripristinare i bind RO. Provare rotazione con riavvio, accessi distinti e lettura tramite `credentialRef`. |
| `vertical-mock.domain@1` | Custode dell’installazione, configurazione senza segreti | Versionare il file di dominio, la revisione approvata e il digest. | Ripristinare il bind RO prima dell’avvio. Verificare digest, collezioni e schemi su journal nuovo. Su un journal esistente verificare anche il dominio effettivamente registrato. |

## Sprint 05 · Profili row-model

Il [registro D-065 dei profili](../contracts/row-model-register.json) completa il censimento per la preparazione offline. Le cinque voci distinguono configurazione e parametri per host, selezione e pubblicazioni, segreti, stato protetto e prove. I riferimenti puntuali e i rispettivi consumatori sono nella [matrice](OUF_ROW_MODEL_PROFILES.md). Prima dell'installazione riconciliare gli archivi con le istanze private della cattura host. Nessuna modifica alle unità o ai volumi del sito in questo passaggio.

| Voce D-065 | Tipo, contenuto e segreti | Cattura | Ripristino |
|---|---|---|---|
| `deploy.row-model.profile@2` | Configurazione senza segreti. Matrice, delta, host, tenant, issuer, realm, audience, sessione e CSRF, opzioni Gateway, RowDraft, row-control, URL POST/lookup, scope e riferimenti TLS per destinatario, pin e percorsi I, workload, storico U e Flyway. | A2 conserva H del profilo, matrice estratta, routes-file e riferimenti per replica. Escludere valori risolti. | Rimontare per nodo a opzioni spente. Riconciliare certificato/client e sei canali, verificare entrambe le location a ogni avvio U. |
| `deploy.row-model.selection@2` | Configurazione privata senza segreti. Manifest, generation, regola, source, PAIR, evidenza di riga sintetica, units e H O/MCP, archivio nativo e preflight. | Copia cifrata immutabile con pin dei singoli proprietari. | Ricalcolare H, ordine e copertura. Rileggere storico e autorità prima dei consumatori. |
| `deploy.row-model.keys@2` | Segreti. Chiavi CSV e avvio, certificati e chiavi O/Authorization separati per destinatario, token per scope, token-directory I, trust e file privati dei driver. | Custode dei segreti, versioni e ACL cifrate separatamente. Nessun valore negli export. | Bind RO, rotazione con drenaggio, verifica tra repliche prima della prima pagina e riemissione dei token scaduti. |
| `deploy.row-model.state@2` | Stato protetto con segreti. Journal I, authority-directory, V61/V62, revoche e audit IAM, ACK, lookup, checkpoint, storico V48/V49 e job U. | Snapshot coerenti dei volumi e PostgreSQL, lock, watermark e fencing. | Solo in isolamento, riconciliare teste, lacune e dinieghi prima delle letture. Mai restore come ritorno D-080. |
| `deploy.row-model.qualification@2` | Prove senza segreti. Quattro vettori, piano e stato Lab, digest del banco, riferimenti CI/A2, bundle exchange e campioni sintetici con code, riavvio e pool. | Custode CI conserva artefatti originali e pin indipendenti per revisione. | Rileggere per digest, invalidare prove temporali e ripetere il confronto offline con la medesima topologia sintetica. |

## Installazione · Runner per host

| Binding D-065 | Tipo, responsabile, contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| `ouf.install-routes.v1` | Configurazione privata del custode dell’installazione. Repository, commit, label logiche, impronte dei nomi e corrispondenze istanza/modulo. Nessuna credenziale. | Nella custodia del profilo conservare il lotto verificato da 03, l’impronta approvata del preliminare e i byte canonici con SHA-256 indipendente. | Rigenerare con `tools.site_profile.runner.routes(batch, preliminary_sha256)`. Verificare byte, repository e testa protetta. Fornire a `intent` i byte nel secret Actions `OUF_INSTALL_ROUTES` e l’impronta esadecimale nella variabile `OUF_INSTALL_ROUTES_SHA256`. Provare V1/V2 e il rifiuto di duplicati e deriva prima del dispatch. |
| Runner locale | Binding del custode VM. Il seed privato conserva account senza shell, directory, unità, repository, nome e label. Token di registrazione e credenziali di sessione sono segreti effimeri. | Conservare proiezione iniziale, script e journal del seed 07 con le prove firmate e le ricevute native di 06, oltre all’archivio software con pin. Escludere token, home, diagnostica e checkout del job da log e backup. | Verificare identità della VM, impronte degli script, clone, firma storica e catena completa delle ricevute senza ripetere l’apply. Provare il blocco con firma invalida o ricevuta troncata. Per ciascun job il custode invoca `installer-seed.guest.py runner <archivio>` in modalità Python isolata come root con un nuovo token di registrazione su stdin. Il servizio transitorio usa l’account del seed e una home tmpfs senza swap. Dopo un arresto riconciliare la registrazione precedente. Provare nome effettivo, assenza di accesso Docker e shell root, smontaggio e assenza di credenziali anche in errore. |
| Journal A2 di installazione | Stato privato root di A2, senza segreti nelle voci di correlazione. `<run>/plan.host` e `install-host-<digest>` legano repository, nome del runner, commit e modulo al piano. Per plan, apply e rollback la ricevuta immutabile `<run>/<fase>.execution` registra `phase`, `runId`, `runAttempt`, `jobId`, `runnerName` e `reviewRef` del mandato. | A scrittori fermi acquisire insieme al journal cifrato, incluse richieste, piani, review, ricevute di autorizzazione e risultati nativi. Conservare permessi e impronte. | Sul solo host originale verificare policy, piano e corrispondenza di `reviewRef` con `review` di `<fase>.review`. Fermarsi e riconciliare voci mancanti o discordanti. Provare il diniego al cambio di job o host e la nuova review per ripresa o ritorno. |

Il prefisso `label-` è riservato ai runner di installazione nel repository. Il custode assegna a ogni host una `runnerLabel` univoca conforme a `label-[a-z0-9][a-z0-9-]{0,94}` per intero. Proiezione, intento e bootstrap applicano lo stesso vincolo. Prima del dispatch verificare la separazione dalle destinazioni amministrative e rigenerare mappa e impronta se cambia il profilo.

L’input `module` del dispatch identifica l’istanza. L’intento inoltra la chiave del modulo nativo ad A2. La policy dell’host promosso deve specificare `runnerName`. A2 verifica il nome effettivo e il digest di binding del job. Una label individua il destinatario del job e non conferisce autorità. La ricevuta di autorizzazione precede gli effetti. Il loro esito si verifica nel risultato nativo.

Le prove offline in `test_installer_runner.py` e `test_privileged_executor.py` verificano selezione, mandato e registrazione simulata. La prova operativa di assenza di credenziali persistenti resta a carico del banco per PET-authorization-033.

## Reti e volumi per host

Per il [passo 10](OUF_PRIVILEGED_PIPELINE.md#reti-e-volumi-per-host)
conservare gli originali privati in custodia cifrata D-066 insieme al
lotto 03 e alle prove di 06 e 09. Sospendere scrittori e dispatch e fissare
l'impronta della testa anche fuori dall'host. Nessuna modifica SQL.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Configurazione e autorità del custode | Profilo normalizzato, distinta `a2-site-ci.json`, mandato locale, riferimento al socket e all'inventario, review del job. Solo riferimenti, senza credenziali. | Conservare byte C4, impronte, custodia, validità e prove del job con la revisione del clone. | Ripristinare in isolamento, confrontare con il seed, verificare revoche, mandato e job. Provare il diniego su host diverso e review riutilizzata. |
| Binding di rete dell'A2 locale | Bridge, subnet, gateway, allocazioni, alias, interfacce, listener, flussi DNS e TCP. Configurazione privata senza segreti. | Conservare piano, etichette, identificativi Engine e riscontri delle interfacce e delle sonde. Escludere dump dei container. | Rileggere e confrontare col frame. Provare deriva di NetworkID, alias fuori rete e porta occupata. Un nuovo ID richiede un nuovo piano dei consumatori. |
| Directory e volumi del responsabile del servizio sul rispettivo host | Path, volume locale a bind, utenti, permessi, dispositivo e inode. I dati successivi possono contenere segreti. | Seguire `backupRef` di ciascun volume con copia coerente a scrittori fermi, metadati, identità e impronte. Nessun contenuto nel journal. | Ripristinare separatamente sotto la radice ammessa, verificare dati, UID, GID, modo e identità comune di produttore e lettori. Provare rifiuto di link, proprietario discordante e volume estraneo. Qualificare eventuali nuove identità con piano dedicato. |
| Osservatori DNS e TCP del custode | CID dedicati, reti, IP e permessi di collegamento nel mandato privato. Nessun segreto. | Conservare mandato, piano, ID degli endpoint, coppie di interfacce ed esiti DNS e TCP per rete. | Verificare CID, namespace, resolver e rete. Provare diniego per alias estraneo, risposta errata, collegamento non autorizzato e destinazione irraggiungibile dalla rete sorgente. |
| Journal C6 dell'A2 locale | Intenti, marcatori di effetto, risposte e ricevute `site-networks-*`, parziali e decisioni `a2-reconcile-*`. Nessun segreto. | Archiviare originali 0600 in ordine, review, sigilli separati `<ROOT>-site-networks-*.closed.json` e impronte esterne con lo stato Engine e delle directory. | Rileggere catena e stato effettivo prima di riprendere. Provare ricevuta alterata, perdita del journal, discordanza di identità, ripresa con decisione e nuova review senza duplicazioni, secondo passaggio senza scritture. |

Le prove di `test_site_networks.py` usano dati sintetici. Il ripristino
dei contenuti e la qualifica degli host restano prove di banco.

## Prima emissione TLS per host · passo 11

Il [contratto operativo](../tools/cert_autorenew/README.md#prima-emissione-per-host-con-a2)
usa le custodie di 09 e 10. Catture private cifrate secondo D-066,
con chiave di recupero separata, scrittori e dispatch sospesi e impronte
esterne. Ripristinare prima in isolamento. Nessuna modifica SQL.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Mandato e binding del custode PKI | Riferimenti, impronte, CA e leaf remoti pubblici, strumenti Java, identità, review e vincolo alla ricevuta di rete. Nessuna chiave privata. | Conservare originali, profilo, distinta, bytecode e impronte autorizzate con le prove del job. | Confrontare con seed, mandato corrente e ricevute degli owner. Provare CA estranea, identità mutata e diniego su review fuori custodia. |
| Connettore Unix del firmatario | Binding root locale, CSR e risposta pubblica. Chiave CA segreta solo in custodia del firmatario. | Conservare politica, riferimento CA ed evidenza della firma. Escludere socket e chiave dalle copie A2. Recupero della CA affidato al custode emittente. | Ripristinare il binding sotto la stessa autorità, controllare peer e diritti e confrontare CA e risposta con una richiesta sintetica autorizzata. Non ritrasmettere richieste incerte. |
| Lotto locale del servizio, gestito da A2 | Alberi di preparazione e pubblicazione, coppia TLS **segreta** per listener, CA pubblica e binding ro. | Copia coerente cifrata del lotto e degli eventuali parziali per host, con proprietari, modi e identità. Escludere chiavi da ricevute e log. | Ripristinare in area separata, verificare chiave pubblica, SAN, uso, scadenze e permessi. Provare diniego della coppia errata e pubblicazione interrotta. Nuove identità richiedono piano separato. |
| Trust store e binding dei client locali | CA PEM e PKCS12 di soli certificati pubblici. Nessun segreto. Responsabile del client con A2. | Conservare file, metadati, inventario degli anchor e digest del lotto per istanza. | Rileggere permessi e anchor. Verificare catena, nome e impronta dal client, anche Java. Provare il diniego su nome diverso. |
| Journal C6 del responsabile A2 | Intenti, impronte delle risposte, sigillo di staging, ricevute, decisioni del custode e review. Nessuna chiave privata. | Acquisire in ordine i record privati 0600, anche incompleti, con lo stato delle directory. Conservare separatamente i sigilli root 0600 accanto alla radice A2 per ogni tentativo. | Verificare ogni ricevuta contro il sigillo indipendente e la generazione riletta. Provare rimozione e alterazione, decisione vincolata alle identità discordanti, nuova review e ripresa senza doppia firma o pubblicazione. |

Le prove locali in `test_site_pki.py` non certificano la custodia operativa,
il recupero sul banco o la chiusura di PET-authorization-033.

## SeaweedFS, staging e bucket · passo 13

Per il [contratto di storage](OUF_MODULE_RELEASE.md#storage-seaweedfs-e-staging-mediato--passo-13)
usare soltanto catture private cifrate secondo D-066, chiave del custode
separata e impronte esterne. Sospendere i writer e il dispatch prima della
cattura coerente. Ripristinare inizialmente in isolamento.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Servizio e volumi SeaweedFS, responsabile storage | Binario identificato per digest, stato master, metadati filer, volumi, indici e binding locali. Dati riservati, nessuna sessione applicativa prevista. | Seguire i tre backupRef e conservare insieme versione, identità, UID, GID, modi, stato del filer e oggetti allo stesso punto di consistenza. | Ricostruire i tre ruoli dalla stessa generazione. Verificare identità, riavvio, hash e metadati degli oggetti, poi ripristino congiunto con i riferimenti UDP. |
| Bucket UDP e staging, responsabili UDP e Gateway con il custode S3 | Oggetti potenzialmente sensibili, metadati, proprietà, associazione tenant e grant. Nessuna chiave nei grant. | Per ciascun backupRef acquisire inventario, versioni, policy e impronte insieme alle associazioni applicative. Preservare anche sonde incerte. | Riconciliare nomi, ID e proprietari prima dei writer. Provare lettura autorizzata, diniego incrociato, oggetto preesistente invariato e confronto con i riferimenti applicativi. |
| Custode locale A2 e listener S3 | Mandato, digest di `sessionRoot/weed`, socket root, namespace, veth sul bridge di 10, proprietà e grant. `sessionRoot/a2-seaweedfs-private` contiene `filer.toml` e `s3.json` con **chiavi segrete** interne, inclusa quella amministrativa. | Conservare versione, mandato, binding di rete e registri di proprietà insieme ai volumi. Custodire separatamente la configurazione segreta. Escludere chiavi e socket dal journal e dai log. | Riconciliare la generazione prima di riattivare il servizio. Provare isolamento, digest, peer root, creazione, policy, dinieghi e riavvio del backend. Il recupero del custode dopo la perdita del processo resta da qualificare. |
| Sessioni e mount ro, custode dei client UDP e Gateway | File di sessione **segreti**, CA pubblica di 11, target per istanza. Per Onboarding solo riferimento al token Gateway **segreto** e rotta mediata. | Conservare riferimenti, proprietari, modi, scadenze e associazioni alla generazione PKI. Nessun valore in Git, piani o log. Custodia dei segreti presso l'emittente. | Riemettere sessioni separate e ricostruire i mount. Per un tentativo interrotto usare il digest originale in `--resume-plan-sha256` e approvare il nuovo piano residuo. Verificare ripresa dopo CREATE e PUT, scadenza, CA errata e assenza di accesso S3 diretto da Onboarding. |
| Journal C6 e sigilli, responsabile A2 | Intenti, marcatori e digest delle risposte, prove, review e ricevute per host. Nessun segreto. | Conservare in ordine gli originali 0600 anche parziali e separatamente i sigilli root accanto alla radice A2. Acquisire insieme stato delle risorse e prove dei predecessori. | Confrontare catena, sigilli e stato osservato. Provare risposta persa, interruzione, collisione, nuova review, ripresa senza duplicati e secondo passaggio senza scritture. |

Le prove locali di `test_site_seaweedfs.py` documentano controlli di
integrazione per PET-udp-014 e PET-onboarding-016. Restano da provare
il ripristino congiunto, la custodia effettiva e i client sul banco.
Nessuna modifica SQL.


## PostgreSQL di prima installazione, passo 12 — D-065

[Prerequisiti e confine di migrazione](OUF_MODULE_RELEASE.md#prerequisiti-postgresql-per-la-prima-installazione).
Conservare le catture private cifrate secondo D-066 con impronte esterne e
chiave separata presso il custode. Per la prova di ripristino isolare
scrittori, job e accessi applicativi. I record incompleti restano acquisiti.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Volume PostgreSQL e WAL, amministratore DB | Cluster, cataloghi, verificatori SCRAM, estensioni, configurazione di autenticazione e dati dei DB selezionati. Contiene segreti e dati riservati. | Seguire il `backupRef` del volume e quelli dei DB. Acquisire una copia fisica coerente con WAL necessario, ruoli globali, metadati, inventario degli archivi e pin dei binari. | Ripristinare in isolamento con la stessa versione e le librerie corrispondenti. Confrontare system identifier, OID, proprietari, storia e dati campione dopo riavvio. Provare letture consentite e dinieghi incrociati e DDL. Identità nuove richiedono piano separato. |
| Binding Engine e TLS, A2 DB e custode PKI | Immagine, UID/GID, rete, volume, policy di accesso, bind ro di certificato e chiave segreta di 11. | Acquisire mandato, distinta, immagine verificata, riferimenti e impronte del frame. Catturare il materiale segreto con il lotto PKI di 11. | Ricostruire sotto review su rete isolata, controllare mount, proprietari e impronta TLS. Provare il diniego con chiave scrivibile, CA o nome estraneo, volume o immagine differenti. |
| Credenziali SQL e passfile, custode delle identità | Oggetti segreti di migrazione e applicazione distinti per archivio, file locali root 0600. Nessuna credenziale amministrativa ai client. | Conservare riferimenti e versioni con il mandato. Recupero dei valori solo dalla custodia cifrata dedicata. Escludere passfile da log, journal esportati e copie del codice. | Rimaterializzare dal custode e verificare uid, modo, unicità, validità SCRAM, verify-full e separazione dei due login. Ripianificare dopo rotazione o cambio di binding. |
| Journal C6 e sigilli, responsabile A2 DB | Intenti, review, risposta di creazione, impronte, prove SQL/TLS ed esiti per tentativo. Metadati privati senza valori segreti. | Catturare record JSON originali in ordine, inclusi i parziali, con sigilli root separati accanto alla radice A2 e ricevute 09–11. | Rileggere la catena contro profilo, mandato, sigilli e cataloghi. Provare sigillo alterato, arresto dopo un effetto e nuova review senza ripetere la creazione. |

Il riavvio con volume conservato e la riconciliazione del journal non
certificano il recupero da backup. La prova di ripristino operativo resta
da acquisire separatamente.

## Ingresso interno del passo 15

Il custode conserva il materiale privato in catture cifrate secondo D-066,
con chiavi di recupero separate. Il piano non concede accesso pubblico.
L'operazione non include migrazioni SQL. Le prove locali sono descritte in
`tests/test_site_ingress.py`. Il recupero operativo rimane da collaudare.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Cluster etcd e volumi per membro · amministratore etcd | Dati persistenti e WAL, identità, prefisso APISIX e marcatore. Trattare lo snapshot come segreto. | Salvare uno snapshot coerente del cluster con revisione e impronta, distinta dei membri, URL, versione, `backupRef` e riferimenti PKI. Non copiare a caldo directory di membri diversi. | Ripristinare offline su volumi separati con un piano dedicato. Riconciliare le identità nuove e verificare leader, quorum, letture lineari, marcatore unico e persistenza al riavvio. La prova di riavvio non dimostra il ripristino dello snapshot. |
| Binding TLS client e peer · custode PKI | CA, nomi, endpoint e file privati. Chiavi segrete con ruoli distinti. | Cattura PKI di 11 e inventario degli usi dei certificati. Tenere separata la credenziale client di amministrazione. | Ripristinare i file con proprietari originali e accessi in sola lettura. Provare mTLS, uso client e server dei peer, rifiuto di CA o nome estraneo e corrispondenza dei membri. |
| Lettori, collector e owner · responsabile Gateway | Tre store dedicati. Dati operativi, eventi, permessi e stato di lettura privati, potenzialmente sensibili. Nessuna chiave nei binding di configurazione. | Fermare i produttori e acquisire ciascun archivio con `backupRef`, metadati e journal correlati. Per SQLite usare backup coerente comprensivo delle scritture WAL. | Ripristinare separatamente e aprire prima il collector. Verificare che l'owner acceda in sola lettura allo store del collector, controllare continuità degli eventi, isolamento tenant e diniego senza autorizzazione. |
| APISIX e Caddy · amministratore ingresso | Volumi separati, endpoint privati, listener, prefisso, policy di diniego, immagini e riferimenti ai file. Possibile materiale riservato nei volumi. | Conservare i due `backupRef`, configurazioni approvate, digest delle immagini, ZIP originale, distinta CI e proiezioni private. Catturare a parte le chiavi. | Ripristinare senza porte pubblicate. Riconvalidare manifest, selettori, TLS e flussi per ogni destinazione, inventario rotte e assenza di doppioni. Vietata la pubblicazione implicita del bundle durante il recupero. |
| File amministrativo e runtime · custode A2 | Due oggetti segreti distinti in file regolari root 0600, derivati dai riferimenti tramite `a2-ingress-key-<digest>` nel journal privato. | Escludere entrambi dai log e dalle copie del journal. Salvare separatamente i due oggetti nella custodia cifrata con versioni, riferimenti e impronte. | Rimaterializzare senza alias, verificare proprietario, modo e contenuti distinti. Ripianificare a ogni cambio di identità. Verificare separatamente Admin API e lettura runtime dai file prima dell'integrazione. |
| Binding e journal C6 · custode A2 | Mandato, prove 09–12 e 14, ZIP, descrittori per unità, review, intenti, esiti e sigilli esterni. Metadati privati privi dei valori delle chiavi. | Conservare i byte originali con identità dei file, pin e catena completa, inclusi i tentativi incerti. | Rileggere in isolamento, verificare sigilli e identità osservate. Provare diniego per deriva e ripresa con digest dell'intento originale e nuova review. Mai ricreare automaticamente una risorsa incerta. |

## IAM di sito · passo 14

La [procedura site-iam](OUF_SITE_IAM.md) distingue verifica dell'IAM esistente e preparazione Keycloak. Per D-066 conservare le catture riservate cifrate e separare le chiavi. Il passo non esegue SQL OUF.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Realm e autorizzazioni · proprietario IAM | Realm, client e UUID, mapper, scope, callback, ruoli e account di servizio. Gli export nativi possono contenere segreti. | Conservare versione del prodotto, proiezione privata e impronte. Nel gestito acquisire backup coerente del DB dedicato secondo il suo `backupRef`. Sull'esistente la custodia resta all'ente. | Ripristinare il gestito in isolamento con la versione compatibile. Confrontare UUID e appartenenze, rifiutare omonimi e provare di nuovo isolamento e revoca. Sull'esistente eseguire soltanto letture. |
| Unità e fiducia · amministratore host e PKI | Distribuzione Keycloak, digest del launcher, unità systemd, IPv4 condiviso da gateway del bridge, listener e sorgente JDBC, CA, chiave e certificato di 11, identità del DB e credenziali tramite file. | Acquisire separatamente profilo C3, ricevuta rete, unità, pin e riferimenti. Escludere chiavi e credenziali dalla copia ordinaria. | Confrontare gateway osservato, listener e sorgente hostssl /32. Verificare DNS e flusso remoto, binario, unità senza override, proprietari, SAN, prova delegata del DB, TLS e permessi effettivi prima di autorizzare il servizio. |
| Credenziali e utenti di prova · custode IAM | Nel journal privato `a2-iam-key-<digest>` e `a2-iam-db-<digest>` sono segreti root 0600. I riferimenti appartengono alla revisione approvata. | Escludere i file dalle evidenze. Custodire separatamente versioni e materiale durevole. Non archiviare bearer di prova per riutilizzarli. | Rimaterializzare i riferimenti custoditi, verificare separazione e modi. Per una nuova qualifica usare token freschi e nuovi incarichi. |
| Catena C6 · custode A2 | Mandato, prove 09–12, piani, review, intenti, risultati e sigilli esterni, fatti e digest della suite. | Conservare byte canonici e parziali in un insieme privato coerente a operazione ferma. | Verificare la catena dal seed e il digest indicato in 15. Provare diniego per sigillo alterato, ripresa con review distinta e assenza di doppie creazioni. |
