# OntoPiA a cadenza configurabile e controllo immediato · D-162 · R-111

## Attivazione con il rilascio ordinario

Il merge sul ramo predefinito protetto pubblica il workflow. Sui siti con
`semantic.ontopia` il rilascio A2 di ouf-deploy include esecutore, profilo,
due servizi, timer e regola sudoers per il solo avvio del servizio di controllo.
L'installer legge i blob dello stesso commit revisionato, verifica il
manifesto, ricarica systemd, abilita e controlla il timer. Non sono previsti
compilazione, configurazione Actions o avvio manuale.

[Il profilo di installazione](../profiles/ontopia-weekly.json) definisce
`ONTOPIA_RUNNER_LABEL` (`ouf-vps-test`) e `ONTOPIA_UNIT`
(`ouf-ontopia-weekly.service`). Il job hosted legge il profilo al SHA del
run. Il runner del sito non esegue checkout e non riceve credenziali A2.
Solo il timer del sito pianifica i controlli. Il workflow accetta esclusivamente
`workflow_dispatch` per verificare manualmente la scadenza senza forzarla.

## Cadenza e prenotazione

Il timer del sito usa `OnCalendar=hourly` e `Persistent=true`. Sotto lock
A2 riprende prima eventuali operazioni interrotte. A ogni giro ordinario
legge `schedule`. Una richiesta in attesa ha precedenza sulla scadenza.
Senza richiesta, parte al primo giro senza successi precedenti oppure
quando è trascorso l'intervallo dall'ultimo successo. Prima della scadenza
esce in silenzio senza scritture, accessi a Docker o a GitHub.
Un lock occupato rinvia il controllo al giro successivo.

Il profilo generato da A2 indica in `scheduleFile` il percorso privato
`/opt/ouf-a2/state/ontopia/schedule.json`. File assente, comando mancante,
errore o risposta non valida danno 604800 secondi e nessuna richiesta.
Il timer limita gli interi a 86400–7776000 secondi e conserva nella prova
anche `requestedIntervalSeconds` quando applica un limite. La gestione
definitiva tramite capability amministrativa e THS rientra in D-163.

Il servizio usa il lock A2 e ricava container, socket, database, limite
di svuotamento e binding iniziale dal profilo privato A2. Lo stato locale
in `/opt/ouf-a2/state/ontopia` conserva il binding attivo in `active.json`
tra rilasci. Il nome della directory è quello visto da Semantic. Il servizio
risolve la directory sorella sul nodo tramite il bind in sola lettura
del padre. L'OID del database viene vincolato al journal.

### Comandi consegnati da A2

L'installer genera gli otto argv in `lib/ontopia-weekly.json` e consegna
[`ontopia_site.py`](../tools/privileged_executor/ontopia_site.py) nella stessa
chiusura dei moduli A2. Il servizio passa il descrittore del lock al figlio,
che verifica l'inode e mantiene il flock. Nessun comando è richiesto al sito.
Il controllo `site_adapter` resta prima del drain per una consegna incompleta.
Ogni comando è un vettore argv
senza shell. Legge JSON da stdin (`null` salvo calculate e ack), restituisce solo
JSON su stdout, fallisce con exit diverso da zero. Stop, stage e start
devono essere idempotenti, serializzati e riconciliare anche timeout ambigui.

| Comando | Risultato e verifica |
|---|---|
| schedule | Restituisce per esempio `{"intervalSeconds":604800,"requestId":null}`. Con una prenotazione restituisce il suo UUID. |
| ack | Riceve `requestId`, `outcome` e `finishedAt` (secondi Unix). Azzera solo la richiesta corrispondente e salva `lastAck` con rename atomico. Una replica identica riesce senza scrivere. |
| usage | `{"complete":true,"publications":[],"rules":[]}` da una lettura coerente. Ogni elemento ha `id`, `release` e `uris` (lista di URI di classe, proprietà, range, vocabolario o concetto). Solo riferimenti, nessun valore sorgente. |
| calculate | Riceve il binding candidato e calcola `configurationDigest` con il calcolatore locale della release e i materiali effettivi. |
| probe | Lettura del processo vivo e ricerca effettiva sul mirror. Restituisce `discovery:true`, `manifestSha256` adottato e `configurationDigest`. La sola riserva nazionale non soddisfa la prova. |
| stop | Arresto governato della coorte con verifica `{"workersStopped":true}`. |
| stage | Prepara la coorte dietro il gate sul profilo corrente. Misura nuovamente `configurationDigest` e `manifestSha256` e attesta `workersStopped:true`. |
| start | Rilascia il gate dopo ACTIVE e risponde `{"started":true}`. |

### Vincolo della firma R3

R3 firma anche l'ambiente Docker. Per una nuova attivazione B con
`SPRING_CONFIG_IMPORT=configtree:/.../`, `row_environment` emette riferimenti
Spring alle due chiavi riservate `oufweeklydirectory` e `oufweeklypin`,
con i valori iniziali del profilo come default. La proiezione è soggetta
ai normali hash di qualifica e alla firma della release. Dopo aver abilitato il timer, A2 accoda il servizio di
recupero senza attendere il rilascio del lock. Il primo giro, prima della
cadenza e senza dipendere da GitHub, verifica il processo e il frame.
Se il CID usa i valori letterali esatti della firma, il servizio installa
nel configtree le due proprietà Spring
`ouf.semantic.providers.ontopia-mirror.snapshot-directory` e
`ouf.semantic.providers.ontopia-mirror.manifest-sha256`. Queste prevalgono
sui default di application.yml che leggono le variabili letterali.
CID, ambiente firmato, copia e digest iniziale restano invariati.
Si usa lo stesso ciclo D-141, con una nuova generazione. Il ritorno
rimuove le due proprietà. Dopo il controllo del gate e la prova applicativa
`binding.json` chiude la prima attivazione. Se manca dopo un arresto,
si rileggono entrambe le proprietà e si verifica il processo prima di
registrare il completamento. Serve il configtree importato in sola lettura
da Semantic e scrivibile da root sul nodo, separato dalle copie del mirror.

Il GET `/api/semantic/v1/discovery-requests/providers` usa lo stesso
IP e porta della readiness A2 e il lettore di token privati dell'esecutore.
Il binding locale previsto è `/opt/ouf-a2/semantic-discovery.token`, bearer
root-only con grant `ouf.semantic.discovery`. A2 non emette credenziali.
In assenza della credenziale la verifica iniziale fallisce prima di BEGIN.
La risposta deve essere HTTP 200 con un solo ONTOPIA_MIRROR abilitato.
L'API attuale non restituisce il pin. Si confrontano il manifesto,
i materiali del processo, il digest del calcolatore e quello ACTIVE,
ricontrollando la generazione del processo dopo il GET. Un eventuale
manifestSha256 nella risposta deve coincidere. Restano da qualificare
sul sito la credenziale, il trasporto e la precedenza Spring.

Il piano calcola D-144 con i due valori candidati nell'ambiente del solo
calcolatore isolato. Si usa il jar della release T2 selezionata dalla testa
R3, verificato con `harnessSha256`. Dopo lo stop R3 e di Semantic si
pubblicano le due chiavi con rename separati. Il journal consente il
ritorno anche tra i due rename. Tornando alla versione iniziale si
rimuovono solo le due chiavi gestite dopo averne controllato i contenuti.
Lo stesso CID riparte dietro il gate. Stage misura i materiali anche
tramite la radice del processo e controlla la ricerca sul mirror. Solo
dopo ACTIVE, avvio R3 e verifica dell'ingresso si invia SIGUSR1 alla
generazione osservata. Un timeout del figlio lascia il journal al timer
con codice 75. Il recupero rilegge coorte, processo e frame senza
riemettere claim consumati.

La lettura SQL usa una sola snapshot in transazione READ ONLY. Segue
le revisioni PUBLISHED, le dipendenze e le origini di adozione per revisione.
Per D-158 legge `candidate.rule` nelle ricevute V41 e gli IRI dei concetti
nelle pagine dello stesso tenant e indice. Le proposte restano distinte
dalle pubblicazioni. Il report conserva solo gli identificatori, il
publication set e gli URI coinvolti.

## Sequenza, prove e incidenti

Si confronta HEAD con il commit del manifesto fissato. A parità finisce
senza clonare. Il clone superficiale deve confermare lo stesso commit.
`OntopiaSnapshotBuilder` verifica i blob Turtle e produce resources.json e
manifest.json v1 in una directory nuova. Si confrontano SHA-256 dei byte
grezzi e pin del builder. Il servizio legge ID e immagine del container Semantic
in esecuzione e li ricontrolla dopo ogni comando. Il builder e
`OntopiaMirrorSearch` usano `/app/application.jar` con `PropertiesLauncher`
e `loader.main` in container effimeri senza rete, con filesystem in sola
lettura e senza capability. Il builder vede Git del sito e checkout in
sola lettura e scrive in una directory temporanea dedicata. La ricerca
`CLASS comune` passa il pin al provider per entrambe le versioni. Il provider
legge la copia e costruisce l'indice. Copia indisponibile, rifiuto o
risposta incoerente interrompono il cambio.

La prova privata `<id>.impact.json` confronta URI e tipo, ignora i soli
campi di provenienza del file e include nel vocabolario le modifiche ai
concetti. Le pubblicazioni restano legate alla release adottata.

### Journal e recupero

`pending.json` conserva identificativo, stato e piano prima degli effetti.
La tabella TRANSITIONS in ontopia_weekly.py ammette il percorso
detected → prepared → drained → stopped → installed → started → verified →
confirmed. Fino a verified incluso si può passare a returning → restored.
Prima del drain si controlla il profilo. Dopo BEGIN si rileggono stato,
generazione, decisione e digest. A coorte chiusa si osservano CID e PID.
Un piano R3 fresco può avere un nuovo journal solo dopo aver osservato
che manca l'effetto. I claim precedenti restano conservati. Con un claim
di segnale e processo già applicativo si verifica la readiness. Con gate
ancora in attesa si registra una decisione di ritiro, si svuota di nuovo
e si prepara un altro PID. Un gate consumato non riceve un secondo segnale.
Alla ripresa da verified si ripete la prova applicativa prima della conferma.
Gli esiti sono `<id>.returned` e `<id>.installed`. Proteggere anche
le copie integrali `.old` e `.new` del profilo.

### Coda locale THS per D-163

Solo dopo confirmed il produttore crea `state/ontopia/ths/<key>.json`.
La chiave è SHA-256 del JSON compatto ASCII di [installation, uri].
Ogni voce contiene key, installation (id del controllo), uri, previous
e manifest (pin SHA-256), changes (tipo, URI e variazione), references
(elenco di source, id, release, uris limitato al termine) e status
`pending`. Il produttore conserva le voci esistenti e completa quelle
mancanti dopo un arresto. Il consumatore D-163 dovrà deduplicare per key,
conservare la ricevuta di presa in carico prima di cambiare stato e
mantenere la chiave durante il recupero. Nessuna voce è marcata consegnata
dal produttore. Nessuna modifica delle regole o delle pubblicazioni.

D-141 usa status, command e same_drain di semantic_discovery_drain con
psql in modalità ON_ERROR_STOP. Prima attende fino a maxSeconds che
Semantic termini il lavoro corrente. BEGIN congela i produttori e conferma
DRAINED sotto lock solo se la quiete V33 è completa. Se c'è lavoro pendente
la transazione torna indietro e l'aggiornamento viene rinviato.
Dopo l'arresto e il rename atomico si ricontrollano generazione, decisione,
scadenza e digest prima dell'attivazione. La verifica finale confronta
ACTIVE, generazione, digest di configurazione e pin del mirror.

In caso di errore il journal precede BEGIN. Se il candidato è già ACTIVE
si esegue un altro svuotamento. Se è ancora DRAINED si riattiva direttamente
la sorgente. Si ripristinano i byte originari e si ripete la prova.
Il timer riprende il ritorno anche dopo un crash o un guasto persistente,
senza scaricare dati. Non cancellare il journal né riemettere claim.

Le letture remote fallite hanno tre tentativi a tre secondi di distanza.
Il journal di sistema registra `ONTOPIA_INCIDENT` con fase e motivo.
Codice 10 per scadenza saltata o ritorno concluso, 75 per recupero pendente.
Il job hosted controlla la coda dopo 30, 90 e 180 secondi e segnala
l'indisponibilità. Dopo la finestra il job tardivo non avvia il servizio.
Ogni controllo crea `checking.json`, poi `<id>.check.json`, anche a copia
invariata o in caso di errore. La prova riporta `reason` (`scheduled` o
`immediate`), `requestId`, `intervalSeconds`, inizio, fine ed esito. Lo stesso
id collega impatto e journal. Solo `installed` e `unchanged` aggiornano
`success.json` con l'ora di fine, anche per un controllo immediato.
La cadenza configurata resta invariata. In caso di errore con scadenza
già trascorsa si riprova al prossimo giro. Se manca la conferma di
`ack`, il timer riusa la prova per lo stesso UUID senza ripetere il controllo.

## Copertura delle prove

Le prove locali eseguono gli adattatori con Docker, systemd, R3 e database simulati. Restano
da verificare sul sito la compatibilità del binario Git con la JRE,
i mount, V33, il cambio della coorte e la consegna THS.

```sh
python -m pytest -q tests/test_ontopia_weekly.py tests/test_ontopia_site.py tests/test_semantic_discovery_drain_materials.py
```
