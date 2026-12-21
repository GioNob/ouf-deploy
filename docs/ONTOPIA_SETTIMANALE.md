# OntoPiA settimanale · D-162 · R-111

## Attivazione con il rilascio ordinario

Il merge sul ramo predefinito protetto pubblica il workflow. Sui siti con
`semantic.ontopia` il rilascio A2 di ouf-deploy include esecutore, profilo,
due servizi, timer e regola sudoers per il solo avvio del servizio settimanale.
L'installer legge i blob dello stesso commit revisionato, verifica il
manifesto, ricarica systemd, abilita e controlla il timer. Non sono previsti
compilazione, configurazione Actions o avvio manuale.

[Il profilo di installazione](../profiles/ontopia-weekly.json) definisce
`ONTOPIA_RUNNER_LABEL` (`ouf-vps-test`) e `ONTOPIA_UNIT`
(`ouf-ontopia-weekly.service`). Il job hosted legge il profilo al SHA del
run. Il runner del sito non esegue checkout e non riceve credenziali A2.
La cadenza è martedì alle 03:17 UTC. Il dispatch resta facoltativo.

Il servizio usa il lock A2 e ricava container, socket, database, limite
di svuotamento e binding iniziale dal profilo privato A2. Lo stato locale
in `/opt/ouf-a2/state/ontopia` conserva il binding attivo in `active.json`
tra rilasci. Il cambio aggiorna solo directory e pin in questo file.
Le versioni sono sorelle della copia iniziale. I book e i claim restano
immutati. L'OID letto dal database Semantic viene vincolato al journal.

### Contratto degli adattatori locali

Il cambio richiede i sei comandi del sito in `ontopiaCommands` nel profilo
A2. Questo repository non contiene una loro implementazione completa.
Se mancano e HEAD cambia, il controllo preliminare registra
`ONTOPIA_INCIDENT preflight site_adapter` prima dello svuotamento.
Ogni comando è un vettore argv
senza shell. Legge JSON da stdin (`null` salvo calculate), restituisce solo
JSON su stdout, fallisce con exit diverso da zero. Stop, stage e start
devono essere idempotenti, serializzati e riconciliare anche timeout ambigui.

| Comando | Risultato e verifica |
|---|---|
| usage | `{"complete":true,"publications":[],"rules":[]}` da una lettura coerente. Ogni elemento ha `id`, `release` e `uris` (lista di URI di classe, proprietà, range, vocabolario o concetto). Solo riferimenti, nessun valore sorgente. |
| calculate | Riceve il binding candidato e calcola `configurationDigest` con il calcolatore locale della release e i materiali effettivi. |
| probe | Lettura del processo vivo e ricerca effettiva sul mirror. Restituisce `discovery:true`, `manifestSha256` adottato e `configurationDigest`. La sola riserva nazionale non soddisfa la prova. |
| stop | Arresto governato della coorte con verifica `{"workersStopped":true}`. |
| stage | Prepara la coorte dietro il gate sul profilo corrente. Misura nuovamente `configurationDigest` e `manifestSha256` e attesta `workersStopped:true`. |
| start | Rilascia il gate dopo ACTIVE e risponde `{"started":true}`. |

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
concetti. Il consumatore THS del sito legge `thsReview` solo alla comparsa
di `<id>.installed`, deduplicando per id. Nessuna riscrittura di pubblicazioni,
regole, deleghe o valori irrisolti. I file `.returned` identificano i tentativi
annullati. Proteggere anche le copie integrali `.old` e `.new` del profilo.

D-141 usa status, command e same_drain di semantic_discovery_drain con
psql in modalità ON_ERROR_STOP. Prima attende fino a maxSeconds che
Semantic termini il lavoro corrente. BEGIN congela i produttori e conferma
DRAINED sotto lock solo se la quiete V33 è completa. Se c'è lavoro pendente
la transazione torna indietro e l'aggiornamento salta la settimana.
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
Il timer persistente di recupero controlla ogni minuto anche le scadenze
senza run GitHub. Alle 04:17 UTC del martedì registra nel journal
`ONTOPIA_INCIDENT missed_week` per ogni finestra trascorsa senza successo
dal rilascio, anche al rientro dopo un fermo. L'ora di tolleranza copre
la coda e il timeout di 45 minuti. Solo `installed` e `unchanged` aggiornano
`success.json` con l'inizio dell'esecuzione. Il cursore `checked.json`
evita di ripetere la segnalazione a ogni controllo.

## Copertura delle prove

Le prove locali simulano Docker, systemd, database e adattatori. Restano
da verificare sul sito la compatibilità del binario Git con la JRE,
i mount, V33, il cambio della coorte e la consegna THS.

```sh
python -m pytest -q tests/test_ontopia_weekly.py tests/test_semantic_discovery_drain_materials.py
```
