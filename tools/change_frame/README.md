# ouf-change-frame · D-142

Deploy mantiene il contratto `ouf.change-frame.v1` e il motore di svuotamento
per modulo. La CLI richiede Python 3.10+ e la sola libreria standard.
Dalla radice di ouf-deploy si usa la firma seguente.

```text
python -m tools.change_frame --module M --target FOTOGRAFIA --profile PROFILO.json (--plan | --verify)
```

Esempio verificato con i dati sintetici di [example.json](example.json).

```sh
python -m tools.change_frame --module semantic --target next --profile tools/change_frame/example.json --plan
python -m tools.change_frame --module semantic --target next --profile tools/change_frame/example.json --verify
```

Il piano restituisce `PLANNED`, la verifica `PROFILE_VERIFIED`. Entrambi
restituiscono lo stesso `changeSha256`. Codice 0 per il successo e 2 per
argomenti, profilo o destinazione non validi. La CLI legge il JSON locale e
scrive su stdout o stderr. Non carica adattatori, non contatta il sito,
non scrive ricevute e non concede autorizzazioni.

## Fotografia e qualifica

Il profilo è una proiezione locale del registro sotto custodia dell'owner.
L'esempio non costituisce un rilascio qualificato. Il verificatore controlla
struttura, impronte, direzione e coerenza interna. La provenienza del profilo,
i contenuti delle evidenze, lo schema installato e le autorizzazioni restano
da verificare tramite i controlli dell'esecutore.

- `contract`, `module`, `siteSha256` e `maxSeconds` sono obbligatori.
  Il timeout è un intero da 1 a 2147483647 secondi.
- `current` e `--target` selezionano due chiavi distinte di `releases`.
  Ogni fotografia comprende `image` per digest SHA-256, `configurationSha256`
  della configurazione riproducibile con i riferimenti ai materiali esterni,
  `switches` booleani ed `expectedSchema` sul database evoluto.
  Conservare i materiali fuori dal profilo e omettere i segreti.
- In `qualification`, `predecessor` e `successor` sono SHA-256 delle due
  fotografie complete. La codifica è JSON ASCII a chiavi ordinate, senza
  spazi, come in [contract.digest](contract.py). Il modulo e i ruoli
  `forwardRole` e `returnRole` appartengono alla stessa qualifica.
  `compatibilitySha256` identifica la prova D-080 di lettura, scrittura e
  retry del predecessore esatto. `urgentReturnSha256` identifica la prova
  di ritorno urgente. La verifica rifiuta coppie diverse o con schema diverso.
- Il ritorno ordinario inverte la direzione sulla stessa coppia e conserva
  lo schema e tutti i dati, inclusi quelli scritti dal successore.
  Il ripristino dei dati appartiene alla procedura separata di disaster recovery.

## Contratto dell'adattatore

L'esecutore risolve un `Change` da una coppia qualificata e usa
`Engine(change, decision, adapter, ledger)` sotto lock esclusivo.
La decisione è l'impronta del piano autorizzato nel run corrente.
Ogni adattatore dichiara `contract` e `module` e implementa
[Adapter](contract.py). Un errore interrompe la transizione.

| Operazione | Obbligo del modulo |
|---|---|
| `beginDrain(initial, seconds)` | Sotto lock congelare i produttori, vincolare generazione, decisione e scadenza, restituire la generazione e `DRAINING`. |
| `status(successor=…, deadline=…)` | Lettura fresca e autenticata del lato richiesto, entro la finestra. Restituire solo `state`, `generation`, `configurationDigest`, `urgent`. Stati possibili `ACTIVE`, `DRAINING`, `DRAINED`, `DRAIN_FAILED`. |
| `proveQuiet(observation)` | Confermare con `True` la quiete certificata dal modulo. Produttori congelati, lavoro concluso o in pausa terminale riconciliata, worker fermi, nessuna prenotazione, slot o tentativo irrisolto. La coda vuota da sola è insufficiente. |
| `authorizeUrgentReturn(initial, failure)` | Verificare autorizzazione HUMAN, prova di arresto e riconciliazione del modulo. Restituire `failedRun`, `stopProofSha256` ed `event` calcolato da `{failure, stopProofSha256}`. Nessuna autoapprovazione. |
| `verifyFrame(initial, urgent_event)` | Confermare con `True` il frame originale e l'evento `BEGIN`, più l'evento `URGENT` se richiesto. |
| `activateFrame(first, target, urgent_event, deadline)` | Ricontrollare sotto lock la quiete, gli eventi e la generazione, attivare il digest previsto e restituire `ACTIVE` con generazione incrementata di uno. |

### Transizioni, custodia e ripresa

`Ledger` usa il journal dell'esecutore con run numerici, letture private,
pubblicazione durevole esclusiva e `effect` con claim prima dell'effetto.
Il chiamante mantiene separati i contesti di rilascio e gestisce dipendenze,
arresto, isolamento, finestra e autorizzazioni. Le ricevute generiche legano
modulo, sito, ruolo, cambio, generazione, digest, run e decisione. Lo stato
viene ricostruito dalle evidenze immutabili.

Il [motore](engine.py) ammette solo le transizioni della tabella. Ogni
passaggio richiede anche le prove descritte sotto. Rileggere uno stato o
riconfermare una prova immutabile non costituisce un cambio di stato.

| Stato di partenza | Destinazioni ammesse | Ulteriori destinazioni solo al ritorno |
|---|---|---|
| `NOT_STARTED` | `BEGUN`, `DRAIN_FAILED` | `DRAINED` con stop ereditato e verificato |
| `BEGUN` | `DRAINED`, `DRAIN_FAILED` | — |
| `DRAINED` | `STOPPED`, `DRAIN_FAILED` | — |
| `DRAIN_FAILED` | Nessuna | `URGENT` con riconciliazione verificata |
| `URGENT` | `STOPPED`, `DRAIN_FAILED` | — |
| `STOPPED` | `SUCCESSOR_ISOLATED` | — |
| `SUCCESSOR_ISOLATED` | `SECOND_PROOF`, `DRAIN_FAILED` | — |
| `SECOND_PROOF` | `ACTIVATED` | — |
| `ACTIVATED` | Nessuna | — |

1. `outgoing()` passa da `NOT_STARTED` a `BEGUN` una sola volta.
   La ripresa verifica claim e ricevuta originali. Il polling sconta il tempo
   trascorso dal primo rilievo. Un timeout locale lascia il cambio sospeso.
2. `DRAINED` conserva la prima prova anche dopo un errore prima dello stop.
   Un nuovo run ricontrolla la quiete senza ripetere `BEGIN`.
   `DRAIN_FAILED` sospende il cambio. Solo sul ritorno autorizzato, dopo
   riconciliazione e una lettura `DRAINED` con `urgent=true`, si passa a
   `URGENT`. Il run che osserva il fallimento può differire da quello di
   avvio. Rimangono fisse decisione e generazione originarie.
3. Chiamare `stopped()` solo dopo aver verificato l'arresto di tutte le
   repliche. `STOPPED` conserva la stessa prova. Avviare il successore
   isolato dai worker e verificare il suo stato al gate.
4. `activate(improntaPrimaProva, improntaStage, deadline)` registra
   `SUCCESSOR_ISOLATED` per lo stage verificato, richiede una nuova lettura
   sulla stessa generazione, con digest di destinazione e identico flag
   urgente. Il claim conserva la `SECOND_PROOF`. Un vincolo comune ai run
   impedisce di ritentare un'attivazione incerta. Riconciliare manualmente
   le evidenze incomplete. Solo la ricevuta verificata porta ad `ACTIVATED`
   e consente all'esecutore di sbloccare i worker.

### Fallimento della generazione

Ogni osservazione valida di `DRAIN_FAILED` blocca l'attivazione ordinaria
per quella generazione del modulo e sito, anche cambiando run o ruolo
nello stesso journal. Il motore pubblica prima il marcatore condiviso
`failed` e poi la ricevuta del run. Il solo marcatore basta per bloccare
il cambio. Per il ritorno urgente servono entrambe le copie concordanti,
il `BEGIN` originale e l'evento `URGENT` legato al fallimento e alla prova
di arresto. Conservare le pubblicazioni incomplete per la riconciliazione.

Il motore verifica prima la struttura dell'osservazione, compreso il
formato SHA-256 del digest. Se `DRAIN_FAILED` ha generazione o digest
diversi da quelli attesi, pubblica il veto `@<generazione>-failed` per la
generazione osservata prima di rifiutare la prova. Un digest malformato
non produce alcun veto. Il veto è condiviso fra i ruoli e non può
autorizzare un ritorno urgente. A ogni verifica di `URGENT` il motore esclude dal
controllo solo il fallimento del ruolo coperto dall'evento. Qualsiasi
altro fallimento della stessa generazione blocca anche l'attivazione
del successore già isolato.

Per esempio, se la seconda prova attesa sulla 6 con digest B rileva
`DRAIN_FAILED` sulla 7 con digest A, il veto blocca la 7. Anche un evento
`URGENT` già autorizzato sulla 7 non consente il passaggio da
`SUCCESSOR_ISOLATED` a `SECOND_PROOF`. Semantic conserva la ricevuta
`discovery-generation-drift` con generazione attesa 6 e osservata 7
e restituisce `SEMANTIC_DISCOVERY_GENERATION_DRIFT`.

Se fallisce la riconferma prima dello stop, la prima prova ordinaria resta
in archivio. Il ritorno urgente verificato registra la nuova prova in
`reconciled`. Lo stop e la seconda prova usano solo quella nuova.
Se manca il `BEGIN`, se fallisce la seconda prova dopo lo stop o se si
osserva un altro fallimento dopo `URGENT` (`relapse`), il gate resta chiuso.
Riconciliare con l'owner senza riutilizzare eventi, stop o firme precedenti.

### Semantic e moduli successivi

[Semantic](../privileged_executor/semantic_discovery_drain.py) delega a
`Engine`. Conserva il formato V33 di 77e, il namespace `discovery-*`, il
piano `rowModel`, i controlli del book e gli eventi SQL. Questo implica
il modulo Semantic nelle ricevute storiche. Il digest di configurazione
del poller può differire da quello della configurazione completa.
L'evento urgente resta riservato al ritorno A verso #85 con attivazione
`LEGACY`. Prima di USR1 la pipeline passa al motore l'impronta dello stage
verificato. La CLI non sostituisce la qualifica A2 e D-080.

- **Ingestion** deve congelare l'ammissione delle nuove scadenze dello
  scheduler periodico conservando calendario, cursori e riserve. Consentire
  ACK e riconciliazioni, impedire doppie letture e promozioni al ritorno.
- **Onboarding** deve mantenere sempre operative le revoche e riconciliare
  le concessioni pendenti durante svuotamento, isolamento e ritorno.
- Qualificare ogni adattatore prima del primo cambio, incluso l'ordine di
  arresto e riattivazione rispetto ai moduli dipendenti.

## Prove e varianti sostituite

```sh
python -m unittest discover -s tests -p test_privileged_executor_change_frame.py
python -m unittest discover -s tests -p "test_privileged_executor*.py"
python -m unittest discover -s tests -p test_module_release_no_delta.py
```

La suite A2 completa richiede anche PyYAML. La guardia richiede la cronologia
Git di riferimento. Le regressioni enumerano tutte le coppie di stati e
provano in entrambe le direzioni i fallimenti fra run, le interruzioni
fra le due scritture e la ripresa da `DRAINED`. Il motore
sostituisce la sequenza interna di 77e. Restano validi i file del book,
le guardie, gli strumenti storici di rilascio e le responsabilità HUMAN.
