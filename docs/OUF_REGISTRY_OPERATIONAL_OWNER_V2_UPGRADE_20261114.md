# Aggiornamento governato del worker del registry da v1 a v2 (sprint-01, task-30b)

Riferimenti: D-029, D-031; `docs/OUF_REGISTRY_OPERATIONAL_OWNER_V2_20261114.md` (v2, task-30a).

## Aggiornamenti successivi (sprint-05, task-155)
Lo stesso percorso sostituisce anche una v2 con una v2 più recente. Nel resto del documento «v1» è l'installazione sostituita e «v2» quella nuova. Differenze rispetto al primo aggiornamento:
- `prepare <attempt>` legge dal fence globale quale installazione sostituire: non c'è più un hash da copiare;
- la ricevuta datata dell'installazione sostituita si verifica con il registro dei mandati;
- gli indirizzi di uscita aggiuntivi si leggono dal drop-in o, se manca, dall'unità stessa, e restano identici;
- **qualsiasi stato del registro sostituito è accettato**, anche `BLOCKED` o un tentativo interrotto: il processo è fermo, i lock sono presi e il tentativo è già contato;
- la policy nuova ha attese 1–60 secondi e 120 tentativi l'ora (ogni tentativo può fare fino a 3 richieste all'IAM);
- l'unità nuova si riavvia sempre, senza limite di avvii.

`attempt` deve essere un numero non ancora usato sul sito (1–9), maggiore di tutti quelli usati. Altrimenti il preflight rifiuta, senza effetti, e indica il numero giusto: `UPGRADE_ATTEMPT_ALREADY_USED_PREPARE_ATTEMPT_<n>`.

## Server attuale entro il 2 gennaio 2027, ore 17:16 CET

Verificare quale produttore indica il fence globale. Se è ancora la **v1 senza data firmata**, completare per tempo sul server attuale il passaggio governato a v2 tramite `prepare` e `apply`. Entro le **17:16 CET** verificare l'esito `V2_ACTIVE_PUBLISHED`, il fence globale sulla v2 e la ricevuta v2 con `attestedAt` firmato. La sola preparazione, il rinnovo dei mandati o il ritorno automatico alla v1 lasciano aperto il problema.

- Se la nuova installazione arriva prima, verificare l'effettivo passaggio al nuovo produttore con ricevuta datata e prima pubblicazione. Se la v1 è già fuori servizio e non serve più, evitare un secondo aggiornamento. La sola disponibilità del pacchetto non basta.
- Se arriva dopo o la data è incerta, aggiornare la v1 sul server attuale senza attendere la nuova installazione. Una v2 già datata potrà essere aggiornata anche dopo la scadenza con mandati validi.

Le 17:16 sono il termine operativo. Con i soli mandati originari il preflight richiede ancora 1.800 secondi e può riuscire al più tardi alle **17:16:57 CET**. Viene ripetuto a `issue`. Un rinnovo può coprire le nuove firme, ma la v1 resta vincolata alla chiave originaria.

Alle **17:46:57 CET** (`1798908417`, 16:46:57 UTC) la verifica della ricevuta v1 fallisce anche con mandati rinnovati. Senza un istante firmato, `upgrade.predecessor` verifica l'attestatore all'ora corrente sulla policy originaria. Da quell'istante il passaggio diretto v1 → v2 è precluso. Anche il controllo del worker v1 (`semantic_registry_operational_owner/guard.py`, `metadata_guard`) fallisce alla verifica successiva e impedisce ulteriori rinnovi. Il token già pubblicato ha una propria scadenza. Se si rimane sulla v1 occorre una nuova installazione autorizzata o un recupero separato. Non retrodatare la ricevuta (D-031).

## Cosa sostituisce
Sul VPS gira la v1 `ouf-registry-token-7cb59501000058b5dc5030ad.service` (configurazione `0b72275f…`), che rinnova la credenziale IAM del registry. Due fence le danno l'esclusiva:
- il **fence v1** (`<v1>/fence/fence.json`, `active: true`);
- il **fence globale** lasciato dal predecessore *postboot*, che dopo il CAS della v1 contiene il valore del fence v1.

La v1 tiene il **lock comune** dell'owner logico per tutta la vita del processo. Il suo ledger porta il contatore cumulativo dei tentativi: 321 storici più quelli fatti dalla v1.

## Azioni (`tools/semantic_registry_operational_owner_v2/upgrade.py`, capsula v2)
| Azione | Effetti |
|---|---|
| `upgrade-prepare <attempt>` | sola lettura sulla v1; scrive la review privata (`semantic-registry-operational-upgrade-review-…/review.json`) |
| `upgrade-preflight <review> <sha>` | sola lettura: deriva, custodia, chiavi e loro scadenza, tentativo mai usato, registro della v1 letto davvero (contatore e capacità di rinnovare) |
| `upgrade-issue <review> <sha>` | l'hash passato come argomento è l'approvazione e deve essere quello della review preparata; ripete il preflight; firme `DEPLOYMENT_INTENT` e `FINAL_DEPLOYMENT_APPROVAL` dell'installer; finestra HUMAN di 900 s |
| `upgrade-install <review> <sha>` | consegna il tentativo a un'unità systemd temporanea e ne attende l'esito; rilanciata, riporta l'esito senza ripetere nulla |
| `upgrade-transaction <review> <sha>` | la esegue solo l'unità temporanea: installazione, avvio della v2, prima pubblicazione, oppure ritorno alla v1 |

### Binding della v1 (prepare, e di nuovo a issue e install)
Tutti questi elementi sono verificati per hash e devono essere identici in ogni fase. Qualsiasi deriva produce STOP prima di qualsiasi effetto.
- configurazione v1 (`0b72275f…`), nella propria installation root;
- ricevuta completa, verificata all'ora corrente per la v1 senza data e alla data firmata per la v2;
- unità che fissa quella configurazione;
- fence v1 attivo;
- fence globale uguale al valore v1;
- custodia del lock comune (root, 0600, un solo nome).

### Configurazione v2
Restano gli stessi `ownerInputs` (credenziale, IAM, output), CA IAM, lock comune e eseguibili. Cambiano:
- root `…-v2-<attempt>-<logical>` (installazione e ledger);
- capsula v2;
- fence v2;
- `verification.mandateLedgerRoot`;
- unità `ouf-registry-token-v2-<attempt>-<logical24>.service`.

Gli altri valori:
- `predecessorInputsHash` = hash della configurazione v1;
- `proposalHash` = digest della proposta di aggiornamento (configurazione v1, manifest v2, destinazioni, tentativo);
- `priorControlledAttempts` resta 321 come base storica.

### Transazione
`ouf-registry-token-upgrade-<attempt>-<logical24>.service` è scritta e abilitata **prima** della prima modifica ed è rimossa solo a esito raggiunto. Non dipende dalla sessione SSH. Se il processo muore o il server si riavvia, systemd la rilancia: trova il claim, non ripete l'installazione e decide guardando solo ciò che è su disco.

| Situazione | Esito |
|---|---|
| la v2 ha pubblicato (anche se è stata uccisa prima di registrarlo) | `V2_ACTIVE_PUBLISHED`: v2 abilitata, v1 disabilitata |
| la v2 non ha pubblicato | `PREDECESSOR_BACK_IN_SERVICE`: v2 fermata, fence ripristinati, v1 avviata; l'esito si scrive quando la v1 tiene il lock comune da 20 s |
| la v1 non può servire (`BLOCKED`, registro danneggiato, non resta attiva) e la v2 è completa | `V2_KEPT_NOT_YET_PUBLISHED`: resta la v2, che riprova da sola |
| la v1 non è ancora tornata, o non può servire, e la v2 non è completa | nessun esito definitivo: l'unità riprova finché la v1 serve o un tentativo successivo la sostituisce |
| nessun claim e approvazione rifiutata o scaduta | `REFUSED_NOTHING_CHANGED`: l'installazione indicata dal fence globale resta abilitata e attiva |
| il fence globale indica un'installazione successiva | `SUPERSEDED_BY_A_LATER_ATTEMPT`: quella resta abilitata e attiva. Conta il fence, non il numero dei claim |

Se il server si spegne nell'istante tra la disabilitazione e la cancellazione dell'unità temporanea, ne resta il file, disabilitato e senza effetti: il servizio e l'esito sono già definitivi.

Un'interruzione precedente al claim non ha ancora cambiato nulla: se l'approvazione è ancora valida, l'installazione parte. Due tentativi non agiscono mai insieme (lock per owner logico).

L'esito è in `outcome.json`, accanto alla review. Il codice di uscita è 0 solo con `V2_ACTIVE_PUBLISHED`, 3 con gli altri esiti, 2 con un rifiuto o un'attesa interrotta; `runtimeEffectsMayBePartial` è vero solo se l'azione ha scritto qualcosa e l'esito non è ancora noto.

### Install, in ordine
1. Claim `operational-upgrade-<logical>-<attempt>.claim.json`: nessun replay dello stesso tentativo.
2. Root v2: sandbox, capsula, CA, configurazione, fence v2 inattivo, unità non abilitata.
3. `systemctl stop` della v1 e attesa dello stato inactive. Serve perché la v1 tiene il lock comune.
4. Sotto il lock comune e il lock del ledger v1:
   - lettura e validazione del ledger v1, in qualsiasi stato; se il contenuto è vuoto, troncato o assente, il contatore riparte da quello firmato nella ricevuta della v1;
   - ledger v2 con `prior` = contatore cumulativo finale della v1;
   - `attestedAt` dentro la finestra HUMAN e ricevuta v2 firmata dall'attestor (`priorControlledAttempts` = contatore v1);
   - CAS del fence globale (valore v1 → valore v2), CAS del fence v1 (`active: false`), attivazione del fence v2.

Il ledger v1 non viene mai scritto.

### Contatore
La configurazione v2 conserva la base 321. Il contatore vivo sta nella **ricevuta firmata**: il guard v2 lo legge da lì, deve essere ≥ 321 e stabile tra i cicli, e il worker lo confronta con il ledger v2.

## Ritorno alla v1
Non c'è un comando di rollback: finché la v2 non ha pubblicato il ritorno è automatico, dopo la pubblicazione non è ammesso. Il ledger della v1 resta intatto; i tentativi fatti dalla v2 prima del ritorno non vi sono contati. Un nuovo tentativo usa `attempt` + 1, con root e unità nuove.

## Interruzione
Il rinnovo si ferma dallo stop della v1 fino alla prima pubblicazione della v2, cioè per la durata della transazione, o fino al ritorno della v1. Il token già pubblicato resta valido fino alla sua scadenza.

## Runbook `ops/vps/registry-owner-upgrade.sh`
1. Dopo la revisione, sostituire i 40 zeri di `C` nello script con lo SHA Git completo del commit definitivo dei sorgenti. Finché restano gli zeri, lo script si arresta prima del download.
2. Lo script verifica le impronte del builder, della dipendenza e dei 12 sorgenti (11 moduli v2 e il registro dei mandati), poi costruisce la capsula. Rigenerare e qualificare capsula e manifesto in CI prima dell'uso.
3. Esegue l'azione richiesta.

Gli argomenti vengono ripuliti dai CR e validati prima di qualsiasi effetto.

Sequenza, con l'hash stampato da `prepare`:
```
bash registry-owner-upgrade.sh prepare <attempt>
bash registry-owner-upgrade.sh apply <review> <sha>
```
`apply` esegue preflight, issue e install di seguito, senza domande: la finestra firmata dura 900 secondi. Se il preflight rifiuta, il tentativo non è consumato.

## Scadenza delle chiavi di firma
Le identità restano quelle della policy originaria. Le nuove firme usano le finestre effettive del registro dei mandati. Il registro deve esistere. Se è vuoto vale la generazione zero. Per la prima installazione servono tutti i 900 secondi della finestra prima di consumare il tentativo. Per l'aggiornamento il preflight richiede 1.800 secondi. Una ricevuta v2 valida alla data firmata resta verificabile dopo la scadenza, salvo revoca o perdita di integrità del registro.

## Test
`test_native_upgrade.py` usa un'installazione v1 sintetica ma reale (firme Ed25519, guard v1 e v2, ledger e fence reali) e simula solo `systemctl`. Copre:
- aggiornamento completo, con contatore conservato, v1 fermata dal suo fence e guard v2 attivo;
- replay rifiutato;
- deriva tra prepare e install senza effetti;
- tentativo v1 interrotto e v2 bloccata, che non fermano l'aggiornamento;
- ritorno alla v1, v2 tenuta quando la v1 non può servire, registro della v1 danneggiato;
- secondo tentativo su root nuove;
- scope legato alla review esatta.

`test_native_transaction.py` usa systemd, worker e capsule reali. Copre: aggiornamento completo, sessione persa, IAM irraggiungibile, ripresa dalla capsula sigillata, e l'uccisione della transazione prima di ogni singola modifica (a metà, per le scritture). In CI prova un punto su sei (`OUF_UPGRADE_EVERY`).
