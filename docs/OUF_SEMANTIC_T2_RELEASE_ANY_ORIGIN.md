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
| D-138 e D-139 | #85 su 45, 000 | 46 verso #81 | 45 | #87 su 46, 111 / CID #85 di 45 su 47, 000 | `retiredReturn46` e `rowModelReplacement` |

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
   issue/upgrade di `N+1` e `N+2`. Salvo il ritiro 46 di D-138 e D-139, per `N+1` verificare identità dei byte e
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

### D-139 · Andata 46 su #87 e ritorno 47 su #85

D-139 aggiorna l'immagine prevista da D-138. Il [progetto](design/SEMANTIC_ROW_MODEL_SWITCHES.md)
conserva le alternative storiche. La testa attesa è
`OPERATE 45`. Confermare che sia la stessa andata chiusa in `completed-forward`,
con profilo del supervisor, CID vivo, immagine e digest coincidenti. Niente
adozione, lease G3 o riuso di versioni emesse in questa finestra.

**Prima del ritiro** congelare ingressi, opt-in e produttori, svuotare la
coda e verificare la sonda C. Conservare v1. Gli owner devono qualificare i
passi 0–2 del piano, Gateway privato, UDP, Ingestion e destinazioni delle
callback. Confermare catalogo, manifest, release, mirror, epoch, generation,
tenant, IAM, recovery trusted e chiave CSV comune RO distinta da #317, su
tutte le repliche. Bloccare la finestra se occorrono altri cambi al frame.

**Trasporto della 46.** Conservare il profilo storico #85. Ottenere dalla CI
di `GioNob/ouf-semantic-registry` PR #87 i pin completi dell'artefatto
`semantic-registry-governed-image-<runId>`. Il solo SHA breve della PR
è insufficiente. Far rivedere il JSON di `nextSuccessorImage.ci` con
`repository`, `workflow` (`module-ci.yml`), `pullRequest` (87), `runId`,
`runAttempt`, `artifactId`, `zipSha256`, `sourceCommit`, `sourceTree`,
`imageName` (`ouf-semantic-registry`), `imageId` e `manifestSchema`
(`ouf.semantic-tested-image.v1`). Nessun tag come riferimento Docker.

Nel workflow `semantic-release-artifact-transport.yml` fornire quel solo
oggetto in `row_model_ci` e gli stessi ID in `source_run` e `source_artifact`.
L'input vuoto seleziona il profilo storico. Il trasporto impone il branch
`sprint-05/task-78-semantic-avvio-sicuro`. Confrontare la ricevuta con
i pin, il commit testato e l'albero, conservare lo ZIP originale per digest
e verificare `imageId` fra le identità Docker/OCI verificate. A2 ripete
i controlli di provenienza e legge lo ZIP dall'inbox. Prima del caricamento
verifica anche il digest dell'archivio interno e l'identità dell'intero
inventario Flyway con quello ammesso sulla 45, inclusi ordine e checksum.

Il custode prepara `qualification.json` privato nella nuova `custody`.
Copiare dal modello del sito gli ID `sourceImage`, `targetImage` e i sei
digest `sourceSha256`, `targetSha256`, `sourceCiSha256`, `sourceArchiveSha256`,
`ciSha256`, `archiveSha256`. Usare SHA-256 esadecimali minuscoli.
I restanti quattro campi vincolano i rapporti verificati dal revisore.

| Campo | Evidenza da controllare |
|---|---|
| `defaultsSha256` | Origine effettivamente 000, inclusi default #85 per gli assenti, opzioni Java, argomenti, JSON, file Spring e mount. Escludere override concorrenti. |
| `startupSha256` | Avvio diretto #85 000 → #87 111 con l’immagine esatta della 46, riavvio, catalogo assente o incoerente e outbox pendente. Nessuna callback prima della validazione locale, v1 invariato. |
| `returnV32Sha256` | Nuova D-080 sullo stesso DB V32 popolato. Dopo scritture reali di #87 in 111 arrestarlo e riavviare il CID #85 della 45 in 000. Verificare storia, letture, scritture, retry v1, assenza di callback e conservazione di outbox, revoche e checkpoint. |
| `prerequisitesSha256` | Binding precedenti, quiescenza, prova di continuità, finestra sufficiente per il ritorno e review Deploy. |

Conservare i rapporti con la ricevuta. Il codice controlla struttura,
legami e digest della ricevuta. La valutazione dei risultati spetta agli
owner. La CI di #87 e la D-080 storica non qualificano il ritorno 47.
Aggiornare la prova D-080 per questa coppia esatta. Fino alla qualificazione,
alla review Deploy e alle approvazioni D-072 restare sulla 45.

**Profilo e sito.** Impostare `N=45` nella procedura di pin. Nella bozza
privata conservare `semantic.reviewBatch`, impostare `nextSuccessorImage.ci`
ai pin #87 e `migrationsField` a `flywayMigrations`. Copiare in
`predecessorMigrations` l'inventario esatto di #85 fino a V32 e
allineare la sonda all'indice di 45. Usare il sito con tutti i campi v2
descritti sotto, schema `ouf.semantic-provider-r3-t2-book-site.v3` e un
solo campo aggiuntivo `rowModel` con le seguenti chiavi obbligatorie.

* `operation` vale `rowModel`. `origin`, `forward` e `return` valgono 45, 46 e 47.
* `before`, `after` e `present` sono oggetti chiusi con i tre booleani
  `enabled`, `remoteEnabled` e `v2Enabled`. `before` è 000, `after` è 111.
  `present` registra per ciascuna chiave la presenza nel frame 45.
  Il pin riporta `after` in `semantic.rowModel`. Una tripla parziale,
  un no-op o un valore diverso da un booleano JSON fermano la preparazione.
* Conservare `sourceSha256` del profilo R3 firmato della 45. Per `targetSha256`
  applicare `semantic_configuration(row_projection(frame))` alla copia della 45
  con le sole modifiche a `Config.Image` e `Config.Env`.
  Usare l'ID #87 per `Config.Image`. In `Env` sostituire
  in posizione `OUF_SEM_ROW_MODEL_ENABLED`, `OUF_SEM_ROW_MODEL_REMOTE_ENABLED`
  e `OUF_SEM_ROW_MODEL_V2_ENABLED` con valori `true`, aggiungendo in questo
  ordine quelli assenti. Preservare il batch anche se assente, worker,
  provider e alias funzionali. Docker assegna le MAC e genera il proprio
  alias breve. La proiezione esclude dagli `Aliases` soltanto il prefisso
  di 12 caratteri dell’ID del container osservato su ciascuna rete.
  Un altro alias esadecimale rimane vincolato. Se il backend richiede il
  CID breve corrente come alias esplicito, risolvere la dipendenza prima
  della 46. Non copiarlo nella richiesta di creazione o riconnessione.
  A2 verifica il delta prima e dopo CREATE. R3 verifica il profilo completo
  dell’allocazione. Se i due digest differiscono, `allocationSha256` nella
  selezione v3 lega il profilo effettivo alla proiezione attesa. Il book
  ricalcola la proiezione sul peer della 46 durante issue e upgrade.
  La 47 ricostruisce la 46 firmata e riprende il profilo della 45.
* `sourceImage` e `targetImage` sono gli ID distinti `sha256:…` di #85 e #87.
  Il campo `image` del sito indica `targetImage`. `originalCid` resta quello della 45.
* Ricavare `sourceCiSha256` e `sourceArchiveSha256` dal piano chiuso di 45.
  Per la 46 usare `ciSha256` e `archiveSha256` dalla consegna #87.
  Le impronte CI coprono il JSON canonico A2 di `ci` incluso `zipSha256`,
  senza i campi di trasporto `sourceBranch` e `artifactPrefix`. Le impronte
  di archivio coprono `image.tar.gz`. `qualificationSha256` lega i byte
  di `qualification.json`.

**Unico delta A2.** Dopo review generare i quattro wrapper 46/47 da una
sola revisione, pubblicarli LF nella consegna separata e usare `--origin 45`
con `--retire-return`. Riusare start/stop/probe 46, aggiungere quelli per 47.
Conservare `releases["44"]`. Controllare nel manifest `semanticT2Retirement`
e `rowModelReplacement` con entrambe le terne di pin precedenti e nuove,
i due manifest e la famiglia `t2-release-45`. La prova rimane in
`releases["45"]`. In presenza di `retiredReturn46` l’installer richiede
il sito v3, `semantic.rowModel` coerente e la prova `rowModelReplacement`
anche per un profilo presentato direttamente. Confronta i blob, il render e la consegna anche
alla reinstallazione. Ripetere il pin sul profilo risultante con identici
commit, artefatti, binding e ricevuta restituisce lo stesso profilo.
Dopo l'apply A2 rileggere profilo e pin. La 46 verso
#81 è ritirata. Un futuro ritorno a #81 richiede nuova consegna e nuova D-080.

**Esecuzione e arresto.** Seguire la [procedura §4](PROCEDURE_RILASCIO.md)
e D-072. Attendere `SEMANTIC_T2_ORIGIN_PREPARED` prima dello stop.
A2 controlla i byte canonici di `origin.json` al plan e di nuovo in apply
prima dello stop della 45. La ricevuta vincola sito, autorizzazione della
45 e modello. Ogni ripresa in entrambe le direzioni richiede `queue=empty`.
Anche dopo la firma A2 confronta OID e storia Flyway con la prova V32
approvata. Ripete il controllo e legge la coda entro la finestra di
rilascio prima di registrare il tentativo di USR1.

Coordinatore per dispatch e plan `release=next`, coda vuota, revisore A2
per apply sul digest, DBA per storia e checksum V32. Nessun SQL pendente.
Approvare separatamente `migrate` anche a zero se richiesto. Autorità per
sign sul digest di issue. Dopo upgrade, start e USR1 verificare testa,
profilo, CID, lease, alias, readiness, `C_PROBE_PASSED` e archivio.
Provare binding locali, callback controllate, dinieghi, revoche, outbox,
checkpoint su altra replica, origine, CSRF, v1 e isolamento dei CID trattenuti.

Su deriva tenere chiusi gli ingressi, bloccare nuove callback e conservare
pratiche legate, checkpoint, outbox e revoche. Prima della firma usare il
recupero A2 sulla 45. Su esito incerto riconciliare claim, ricevute e
journal. Dopo firma e installazione della 46 usare `direction=return` con
nuove approvazioni per la 47. Il book verifica la ricevuta e ricompone
l'andata. Riavviare il CID custodito di 45 con la sua ENV originale, incluse
le assenze. Rileggere `completed-forward` ripristinato sulla 47. Nessun replay
o downgrade SQL. Ingresso pubblico e grant restano separati.

Per D-082 collegare continuità e v1 a `PET-semantic-168`, dipendenze locali
mancanti a `PET-semantic-287`, arresto e ritorno a `PET-semantic-327`.
Trasmettere al coordinatore data, revisione ed evidenza CI quando disponibili.
Restano da qualificare DB, job, PublicationSet e readiness sul banco.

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
parametro. Nei rilasci ordinari il lotto è allora spento. In D-139 resta invariato. Controllare `reviewBatch`
nel piano e `OUF_SEM_REVIEW_BATCH_ENABLED` in `request.Env` prima
dell'apply. L'impronta R3 della configurazione Semantic comprende
`Config.Env` e la verifica al gate confronta l'ambiente risultante con
il CREATE approvato. Il ritorno usa il CID e l'ambiente originali.

## Preparare la finestra

1. Verificare la testa firmata, il wrapper installato e l'archivio della
   generazione applicativa. Confermare la coppia disponibile con gli owner
   adapter e quota, l'immagine ammessa dal profilo `nextSuccessorImage`,
   la compatibilità Flyway e il tempo di ritorno.
2. Preparare il sito privato in custodia root con schema
   `ouf.semantic-provider-r3-t2-book-site.v2` oppure v3 per D-139.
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

