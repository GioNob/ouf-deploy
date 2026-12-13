# Rilascio applicativo Semantic T2 da una testa R3

## Sequenze e custodia

La testa R3 `OPERATE` autenticata determina l'origine `N`. L'andata
usa `N+1`. Il ritorno dopo firma e installazione dell'andata usa `N+2`.
La coppia richiede due posizioni disponibili nella catena e nel filesystem
delle versioni. Il limite corrente della catena è 256.

Il book custodisce il CID e il profilo Semantic dell'origine prima dello
stop. In andata osserva il nuovo CID in esecuzione al gate A2, con
l'immagine approvata e il nome, la rete e l'indirizzo del profilo autentico.
In ritorno verifica `issue/result.json` della N+1 nella custodia della
finestra. L'issuer scrive questa ricevuta dopo la rilettura della catena
firmata. La ricevuta lega il digest del payload, il CID osservato al gate
e il digest dell'indice `inputs.json` della finestra. Il book ricompone
l'andata e seleziona il CID e il profilo custoditi all'origine.

Il controllo confronta i byte canonici dei campi R3 ereditati. Sequenza,
data di emissione e supersessione seguono la nuova voce di catena. Gli
hash del runtime e dei due broker seguono i riferimenti della nuova
directory. Nel transport cambia soltanto la dichiarazione
`peerIngress/SEMANTIC_PROFILE` di southbound. CID, immagine e acceptance
dell'adapter, identità di southbound, lease, tabelle e policy di frame
provengono dalla testa d'origine. Le ricette e i mount D-107 restano
quelli impegnati da quella testa.

Il lease kernel di generazione 3 autentica nel boot il digest esatto della
testa. Il book si ferma prima della firma con
`R3_SEMANTIC_T2_G3_BOOT_REBIND_REQUIRED` finché manca una procedura
governata per associare il boot alla nuova testa.

## Comporre i pin A2

Partire dal profilo A2 installato e dalla finestra scelta dall'owner.

| Modalità | Base | Risultato |
|---|---|---|
| Storica | R3 40 | Attivazione Semantic 41 e ritorno Semantic 42 |
| `--adapter-window` | R3 41 Semantic T2 | Adapter in 42 e ritorno adapter in 43. I book privati D-115 governano issue e upgrade |
| `--quota` | R3 42 con adapter D-115 | D-107 in 43 e ritorno quota in 44 |
| `--origin N` | Testa `N` autenticata, con start, stop e probe già nel profilo | Book Semantic per `N+1` e `N+2` |

Comporre prima l'adapter e poi la quota quando previste. Sul sito
le posizioni 43 e 44 sono riservate a D-107. Attendere la testa quota 44
autenticata prima di assegnare la coppia Semantic successiva. Le modalità
sono invocazioni distinte. `--origin` legge il profilo risultante e
riutilizza gli eventuali pin generici di start, stop e probe già presenti.
Un pin issue o upgrade presente segnala una prenotazione da riconciliare.
Con il profilo storico installato, `--origin 41` è quindi bloccato dai pin
della 42, anche se le posizioni 42 e 43 sono libere in R3. I pin storici
della 42 governano il ritorno Semantic della finestra iniziata sulla 40.
Il profilo adapter rimuove quei ruoli quando l'owner sceglie la finestra
D-115. Da quel profilo `--origin 41` può comporre 42/43 solo se la coppia
è libera e assegnata al rilascio Semantic.

Dopo la review dei sorgenti, produrre la consegna dal commit esatto.
Usare una bozza del profilo installato già aggiornata con la specifica
applicativa `nextSuccessorImage` approvata per questa finestra.
Usare directory nuove e distinte. Pubblicare i quattro wrapper come
`ops/vps/r3-{issue,upgrade}-v<sequenza>.sh` in un commit di artefatti
reviewato. Fissare start e stop a `r3-operate.sh` e probe a
`c-probe.sh` già qualificati per l'installazione.

```bash
python3 -I -B scripts/pin-semantic-t2-a2.py render \
  --source-commit "$source_commit" --origin "$N" \
  --books "$new_books" --delivery "$new_delivery"

python3 -I -B scripts/pin-semantic-t2-a2.py \
  --repo "$repo" --draft "$profile_draft" --artifacts "$artifact_commits" \
  --deploy-commit "$deploy_commit" --origin "$N" --release-books "$book_bindings" \
  --output "$new_private_profile"
```

`artifact_commits` associa i ruoli ai commit Git integrali. I ruoli
generici già presenti possono essere omessi e vengono riutilizzati.
`book_bindings` contiene `site`, `python` e `d042` come binding
`path` e `sha256`, più le directory assolute `delivery` e
`volatileSource`. La prova D-042 e la sorgente volatile devono
corrispondere alla coppia R3 correntemente selezionata. Il pin riporta
i precedenti hash, commit di artefatto e commit di sorgente. L'installer
ricava i percorsi dei ruoli al momento dell'installazione.

### Ripartire dalla base A2 installata

Custodire lo stdout completo dell'apply di `install-ouf-a2.py` in un
file privato. La ricevuta comprende il manifest con il digest approvato
e termina con `OUF_A2_INSTALLED`. Verificare il digest del manifest con
quello approvato e conservare lo SHA-256 dei byte della ricevuta.
Per partire da quella base, sostituire `--draft` nel comando di pin
con questi argomenti ed eseguirlo nel perimetro root della stessa installazione.

```bash
--installed-receipt "$installer_apply_receipt" \
--installed-receipt-sha256 "$installer_apply_receipt_sha256" \
--installed-profile "$installed_a2_profile"
```

Il pin apre il profilo installato su Linux senza seguire link simbolici
e verifica modo e contenuto sullo stesso descrittore. Se il manifest
contiene un HMAC, usa la stessa chiave di impronta dell'installer nel
perimetro root. Con `--installed-receipt`, lo stdout riporta solo
`PROFILE_PREPARED` a esito positivo. Una ricevuta senza esito
positivo o un profilo cambiato richiedono la ricevuta dell'ultimo apply
riuscito. Il profilo prodotto rimane una bozza privata da installare
con il consueto plan/apply. Usare `--draft` per comporre variazioni
intenzionali del profilo, ad esempio un nuovo pin di immagine.

<a id="ritirare-il-ritorno-79-e-ammettere-4445-per-81"></a>

### Ritirare il ritorno precedente

Se l'andata da `N-1` ha raggiunto `OPERATE N`, la versione `N+1` resta
riservata al suo ritorno anche a disco vuoto. Il custode può riassegnarla
solo con una decisione esplicita, dopo la prova D-080 e la review Deploy.
La nuova coppia deve rientrare nella catena R3 fino a 256.

| Decisione | Andata conclusa | Riserva ritirata | Nuova origine | Andata / ritorno | Prove nel profilo |
|---|---|---|---|---|---|
| Deploy #309 | #79 su 43 | 44 | 43 | #81 su 44 / #79 su 45 | `retiredReturn44` |
| D-136 | #81 su 44 | 45 | 44 | #85 su 45 / #81 su 46 | `retiredReturn45` |

Per D-136 provare gli ZIP esatti #81 e #85 sullo stesso PostgreSQL
popolato. Dopo le migrazioni e le scritture di #85, riavviare #81
con V30–V32 conservate e verificare letture, scritture e retry. Fermarsi
se manca la prova o se la testa firmata, il CID e l'archivio divergono.

1. Partire dall'ultimo profilo installato verificato. Conservare tutti i book
   storici, le prove precedenti e `semantic.reviewBatch`. Preparare un file
   privato con i cinque campi seguenti.

   | Campo | Provenienza |
   |---|---|
   | `completedForwardSha256` | Campo `archive` di `state/completed-forward` per l'andata conclusa su `N` |
   | `authorizationSha256` | SHA-256 dei byte di `authorization/N.json` |
   | `signatureSha256` | SHA-256 dei byte di `authorization/N.signature.json` |
   | `inputs`, `metadata` | Due binding `path`, `sha256` per `inputs.json` e `metadata.json` in `semantic-t2-N` nella custodia del sito di `N-1` |

2. Eseguire il render sopra. Fornire i quattro commit di artefatto
   issue/upgrade di `N+1` e `N+2`. Per `N+1` verificare identità dei byte e
   del commit sorgente e riusare i generici start, stop e probe. Per
   `N+2` aggiungere anche i generici. Verificare il manifest della consegna.
3. Allineare `baseAuthorization` a `N`, `baseInputs` e la sonda C allo
   stesso indice, `image` a `nextSuccessorImage.ci.imageId` e
   `predecessorMigrations` all'archivio del predecessore (V29 per #81).
   Comporre un unico delta A2. Aggiungere al comando di pin con
   `--origin "$N"` l'opzione `--retire-return "$retirement_evidence"`.
   Per D-136 il pin conserva le origini 42 e 43 e `retiredReturn44`,
   aggiunge `releases["44"]` e `retiredReturn45`.
4. Verificare nel plan dell'installer `semanticT2Retirement` con origine
   ritirata, emissione conservata, nuova coppia e cinque digest. Il
   `planSha256` vincola entrambi i cambiamenti. L'installer ricontrolla
   sotto lock archivio, risultato della sonda, claim issue, review di firma,
   payload, firma, `issuedAt`, sito e indice. Per il nuovo ritiro esige
   catena continua fino a `N`, nessun puntatore forward/return o relativo
   stage e assenza di payload, firme e directory delle versioni `N+1` e
   `N+2`. Su deriva o occupazione fermarsi e riconciliare i journal.
5. Dopo l'apply il vecchio ritorno è negato. Per la sonda e lo start
   su `N` A2 usa ancora custodia, D-042 e sorgente volatile di `N-1`.
   Solo dopo l'andata firmata e installata su `N+1` il ritorno della
   nuova release usa `N+2`. Una reinstallazione conserva le prove
   storiche senza richiedere che le posizioni già emesse siano libere.

### Abilitare il lotto di revisione Semantic

Nel profilo A2 da installare, impostare `semantic.reviewBatch.enabled`
al booleano desiderato.

```json
{
  "semantic": {
    "reviewBatch": {
      "enabled": true
    }
  },
  "r3RenewalWaitSeconds": 15,
  "r3ObservationSeconds": 180
}
```

Il preflight segnala `SEMANTIC_REVIEW_BATCH_NOT_CONFIGURED` se manca il
parametro. In quel caso il lotto è spento. Controllare `reviewBatch`
nel piano e `OUF_SEM_REVIEW_BATCH_ENABLED` in `request.Env` prima
dell'apply. L'impronta R3 della configurazione Semantic comprende
`Config.Env` e la verifica al gate confronta l'ambiente risultante con
il CREATE approvato. Il ritorno usa il CID e l'ambiente originali.

## Preparare la finestra

1. Verificare la testa firmata, il wrapper installato e l'archivio della
   generazione applicativa. Confermare la coppia disponibile con gli owner
   adapter e quota, l'immagine ammessa dal profilo `nextSuccessorImage`,
   la compatibilità Flyway e il tempo di ritorno.
2. Preparare il sito privato con schema
   `ouf.semantic-provider-r3-t2-book-site.v2`, in custodia root.
   `baseInputs` lega l'indice dell'origine e `baseAuthorization` i
   byte della sua autorizzazione. `originalCid` è il CID integrale del
   Semantic in esercizio. `image` è l'ID immagine ammesso. Completano
   il profilo `authorityProfile`, `wrapper`, `docker` con il socket,
   `systemctl` e `custody`. La directory `custody` è privata,
   dedicata alla coppia e disponibile per entrambe le direzioni.
3. Verificare la consegna root e `SHA256SUMS` e installare il profilo A2
   con i binding della coppia. Aggiornare `roleCids`, `roleTables` e il
   profilo installativo della sonda C per la coppia in esercizio su `N`.
   L'origine più alta tra le coppie configurate identifica la coppia per
   `nextSuccessorImage` all'installazione. Il plan A2 verifica il sito
   della coppia selezionata dalla testa corrente prima dello stop.
4. Se la testa è avanzata fuori da A2, completare l'adozione descritta sotto.
5. Mentre Semantic originale è ancora in esercizio, preparare l'origine
   con la consegna fissata. Attendere `SEMANTIC_T2_ORIGIN_PREPARED` prima
   di fermare la coppia.

```bash
"$reviewed_python" -I -B "$new_delivery/scripts/semantic-t2-r3-book.py" \
  --site "$site" --site-sha256 "$site_sha256" "$N" prepare plan
```

## Adottare una testa esterna in A2

Se `completed-forward` è già sulla testa `N`, il cutover usa il percorso
ordinario. Per una testa avanzata fuori da A2, custodire in un file JSON
privato root il campo `steps`. Il suo valore è un array ordinato con un
oggetto per ciascun passaggio dopo `completed-forward`, fino a `N`
incluso. Ogni oggetto contiene in `inputs` il binding `path` e `sha256`
all'indice di composizione. L'andata D-107 contiene anche il binding
`quotaB1` al risultato B1 della ricetta quota. L'ultimo `inputs` coincide
con `baseInputs` nel sito del book. Per adottare 42 dopo l'andata Semantic
41 serve l'indice adapter 42. Per adottare 44 dalla stessa 41 servono gli
indici adapter 42, quota 43 e ritorno quota 44.

Con Semantic ancora in esercizio e le due posizioni disponibili, eseguire
come amministratore root sul sito. Rivedere `origin`, `headSha256`, il
profilo e il digest firmato di ciascun passo restituito da `plan`.
Riportare il `planSha256` approvato nell'apply.

```bash
/usr/local/sbin/ouf-a2 adopt plan "$adoption_inputs"
/usr/local/sbin/ouf-a2 adopt apply "$adoption_inputs" "$approved_adoption_sha256"
```

Il book verifica l'intera catena, la chiusura di ogni pubblicazione e la
ricomposizione di ciascun passo con i controlli D-115 o D-107. Per D-115
riusa il controllo del runtime condiviso e verifica le firme distaccate
dell'acceptance candidata e dell'acceptance precedente indicata da B1.
Per ciascuna firma valuta il mandato alla data `issuedAt` contenuta
nell'acceptance firmata. Come per la catena R3, la revoca permanente della
chiave invalida la verifica anche se registrata dopo l'emissione.
Il peer in esercizio deve corrispondere al profilo firmato di `N` e al CID
custodito da A2. L'apply ripete le letture prima di scrivere `EXTERNAL_HEAD_ADOPTED`
nello stato privato A2. Il digest lega l'archivio applicativo, il profilo
A2 installato, la catena, il peer, gli indici e la coppia disponibile.
Il puntatore `completed-forward` conserva la provenienza applicativa
e le evidenze Flyway. La ricevuta autorizza la partenza da `N` e
fornisce l'indice di quella testa alla sonda C. Se cambia la catena o il
profilo A2, serve un nuovo plan/apply sulla situazione verificata.

Se i puntatori forward appartengono a un tentativo con una ricevuta
`stop-no-effect` verificabile, il plan di adozione mostra
`noEffectDispatch` con il run e il digest della prova. Approvare il
nuovo digest di adozione che include tale prova. Una transazione con
effetti o con esito incerto resta bloccata.

## Ordine con il cutover applicativo A2

Seguire l'ordine del [cutover del 7 dicembre](OUF_SEMANTIC_T2_ACTIVATION_20261207.md).
Con la ricevuta di adozione quando richiesta e l'origine preparata,
avviare `semantic-a2-cutover.yml` con `release=next`.
Verificare la coda e approvare il piano applicativo. L'apply
ferma R3 su `N`, custodisce Semantic originale e avvia il candidato
al gate. Si eseguono i passi DBA previsti dal piano. L'immagine può
essere allestita con il container fermo. Il book issue richiede
l'osservazione della generazione avviata al gate.

Dopo l'approvazione del job `sign`, A2 esegue `issue` e `upgrade` su
`N+1` con i rispettivi digest. A2 avvia R3, apre il gate Semantic con
USR1 e completa la sonda C per la stessa generazione. Verificare il
digest della testa, i due CID R3, il CID Semantic, le epoche, il lease e
l'esito della sonda prima della prova applicativa.

Per il ritorno dopo l'andata, avviare lo stesso workflow con
`release=next` e `direction=return`. L'apply ferma la coppia R3,
custodisce il candidato Semantic fermo e avvia al gate il CID originario
con il nome previsto. Dopo l'approvazione di `sign`, A2 usa i book
`N+2` e ripete start, USR1 e sonda C. Prima della firma dell'andata
usare il recupero del cutover sulla testa `N`. Se firma, installazione
o switch restano parziali, custodire i claim e riconciliare i journal
prima di un altro dispatch.

### Ripartire dopo uno stop senza effetti

Il preflight della sonda C e il ripiano dello stop dopo una collisione
attendono `LEASE_READY` entro `r3RenewalWaitSeconds`. Il profilo A2
accetta da 1 a 60 secondi interi, con default 15. Ogni osservazione
nativa ha una propria scadenza, impostata da `r3ObservationSeconds`
tra 30 e 600 secondi interi, con default 180. Dopo un'osservazione
riuscita, A2 rilegge il lease anche a finestra di rinnovo scaduta.
Accetta il risultato se il lease è `LEASE_READY` e autorizzato e se
il risultato soddisfa i controlli previsti. Un nuovo tentativo richiede
tempo residuo nella finestra di rinnovo.

Un motivo transitorio come `G3_JOURNAL_DENIED` consente di riprovare
entro la finestra anche se G3 ha già ripubblicato lo stesso documento
`LEASE_READY`. Alla scadenza della finestra emerge l'ultima diagnosi
nativa di rinnovo, se presente. Allo scadere di un'osservazione, o
della finestra in assenza di una diagnosi di rinnovo, A2 restituisce
`HELD` con `R3_ORIGIN_NOT_OPERATING` per la sonda C e `RENEWAL_TIMEOUT`
per il ripiano dello stop. Una diagnosi estranea al rinnovo, come
`C_SEMANTIC_CONFIGURATION_DRIFT`, emerge subito.

Quando A2 registra `stop-no-effect`, conservare il journal e avviare
un nuovo dispatch con un nuovo plan e una nuova approvazione A2.
L'esecutore verifica claim, digest, ricevute del book e assenza di
effetti del cutover prima di sostituire i puntatori del run fallito.
In Semantic T2 la coppia `load-image.claim` e `load-image.receipt`
attesta l'ammissione dell'immagine nel plan. A2 la verifica contro
l'immagine di quel piano prima di ammettere un nuovo dispatch. Una
coppia mancante o divergente richiede riconciliazione.
Il tentativo precedente e le sue approvazioni restano nel journal.
Un risultato privo di prova o una richiesta Docker non nulla richiedono
la riconciliazione prevista dalla procedura A2. Se il coordinatore usa
un kit con una claim propria, il suo rilascio dipende dall'integrazione
del kit con la ricevuta A2.

### Chiusura del ritorno

Dopo la verifica di `N+2`, A2 pubblica in `completed-forward` il riferimento
all'archivio privato del ritorno. L'archivio conserva la testa firmata,
la generazione applicativa ripristinata e l'inventario delle migrazioni
dell'immagine ripristinata. `release=next` usa questa base per la coppia
successiva. Un'eventuale adozione successiva si ancora al payload firmato
del ritorno e al peer ripristinato.

