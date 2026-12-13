# Semantic R3 in due passi · D-140

Sprint 05 · task 77d · 13 dicembre 2026

D-140 sostituisce D-139. La prova D-080 con #87 ha prodotto un 409 perché
l’impronta delle richieste includeva i provider configurati. Al task 80
è affidata la correzione dell’idempotenza. Il primo passo cambia l’immagine mantenendo i
provider. Il secondo abilita il modello e il mirror sulla stessa immagine.
Il [book operativo](../OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140) descrive
qualifiche, pin e custodia. Il progetto iniziale è conservato in Git a `2ae0c27b`.

## Frame ammessi

| Ruolo | Sequenza dalla 45 | Immagine | ENV rispetto alla 45 | CID |
|---|---|---|---|---|
| Origine | 45 | #85 | 000, mirror spento | origine |
| `forward-A` | 46 | artefatto CI task 80 | identica, incluse le chiavi assenti | nuovo |
| `return-A-to-85` | 47 se A fallisce | #85 | identica | della 45 |
| `forward-B` | 47 se A è verificata | stesso artefatto di A | 111, mirror acceso con snapshot e pin | nuovo |
| `return-B-to-A` | 48 se B fallisce | stesso artefatto di A | identica, mirror spento | della 46 |

### Continuità R3

R3 firma solo `N+1` con `supersedes` uguale all’hash dell’ultima voce
firmata `N`. Ogni coppia di book descrive un’andata e un ritorno possibile.
Il ritorno si firma solo quando serve e chiude il percorso. Dopo la firma
di A, la posizione successiva può avere un solo ruolo. Se A è verificata
il custode ritira il ritorno A e assegna a B la posizione ancora libera.
Una 47 già firmata impedisce questo passaggio. Nessuna voce intermedia.

Il profilo A2 espone `rowRoles` per ogni coppia. Il sito impegna gli stessi
ruoli in `rowModel.roles` e la selezione vincola `role` alla direzione.
I numeri si ricavano dalla testa firmata. L’immagine e il delta consentito
dipendono dal ruolo. Solo il ritorno A può riavviare #85.

### Controlli prima dello stop

A2 verifica la transizione in `check_row_transition` al piano e di nuovo
in apply, dopo la lettura della coda e prima di pubblicare i puntatori e
fermare il predecessore. Un ritorno prima dell’emissione lascia invariata
la testa firmata. Dopo l’emissione richiede la posizione successiva.

Per `forward-B`, il puntatore corrente deve identificare la chiusura di A
vincolata dal sito. Per `return-B-to-A` il puntatore può essere già passato
a B. In entrambi i casi A2 e il book rileggono la chiusura di A, il risultato,
la catena dei retry e le prove dell’emissione. La richiesta `sign` deve essere
di andata e appartenere al run emittente. Il suo intent deve coincidere con
quello del piano approvato in apply, cui rimanda anche lo stage. La
`issue.claim` lega quello stage al digest dell’emissione. Un retry dello
start può chiudere il percorso in un run diverso senza trasferire la firma.

## Delta di configurazione

Solo per l’andata B il sito privato e il profilo A2 impegnano `ontopia`.
Le chiavi presenti si sostituiscono in posizione. Le assenti si aggiungono
nell’ordine seguente.

| Variabile | Valore in B |
|---|---|
| `OUF_SEM_ROW_MODEL_ENABLED` | `true` |
| `OUF_SEM_ROW_MODEL_REMOTE_ENABLED` | `true` |
| `OUF_SEM_ROW_MODEL_V2_ENABLED` | `true` |
| `OUF_ONTOPIA_MIRROR_ENABLED` | `true` |
| `OUF_ONTOPIA_SNAPSHOT_DIRECTORY` | `ontopia.snapshotDirectory` assoluta e qualificata |
| `OUF_ONTOPIA_MANIFEST_SHA256` | `ontopia.manifestSha256` verificato sui byte custoditi |

La configurazione spenta accetta assenza qualificata o `false` letterale
per i quattro interruttori. Preservare l’eventuale directory e pin storici
nel frame spento. Nessun cambio della policy di discovery. Sono ammessi il
default verificato o `MIRROR_THEN_NATIONAL` esplicito. `NATIONAL_ONLY`,
alias concorrenti, duplicati, default immagine che aggiungono variabili,
argomenti Java esterni e override Spring non qualificati bloccano la prova.
Batch, worker, Schema.gov, catalogo, release, IAM, mount e rete rimangono
invariati. Se un materiale richiede altri delta, fermarsi.

## Verifiche

1. Il trasporto e A2 confrontano il pin CI completo col branch del task 80.
   Il secondo passo riusa identici immagine, archivio, inventario V32 e pin.
2. Il generatore e l’installer verificano le prove di ritiro, il render dei
   wrapper e i digest di qualifica. B richiede `completed-forward` di A,
   sonda C superata, readiness, ingress, worker, claim e review di firma.
   Il book parte direttamente dall’autorizzazione e dagli input di A.
3. Il book confronta il frame vivo con l’origine firmata e calcola il target.
   A2 ripete il calcolo prima e dopo l’ammissione. Si proietta solo l’alias
   breve generato da Docker. Il profilo firmato include l’allocazione effettiva.
4. Al ritorno si ricompone l’andata firmata, poi si riavvia esattamente il CID
   conservato. Verificare anche la storia V32, la coda e il puntatore finale.
   Le prove offline non attestano né D-080 né l’esercizio.
