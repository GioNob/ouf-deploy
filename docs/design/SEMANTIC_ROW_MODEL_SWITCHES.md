# Semantic R3 in due passi · D-140

Sprint 05 · task 77c · 13 dicembre 2026

D-140 sostituisce D-139. La prova D-080 con #87 ha prodotto un 409 perché
l’impronta delle richieste includeva i provider configurati. Al task 80
è affidata la correzione dell’idempotenza. Il primo passo cambia l’immagine mantenendo i
provider. Il secondo abilita il modello e il mirror sulla stessa immagine.
Il [book operativo](../OUF_SEMANTIC_T2_RELEASE_ANY_ORIGIN.md#d-140) descrive
qualifiche, pin e custodia. Il progetto iniziale è conservato in Git a `2ae0c27b`.

## Frame ammessi

| Sequenza | Immagine | ENV rispetto alla 45 | CID |
|---|---|---|---|
| 45 | #85 | 000, mirror spento | origine |
| 46 | artefatto CI task 80 | identica, incluse le chiavi assenti | nuovo |
| 47 se si torna indietro | #85 | identica | della 45 |
| 48 | stesso artefatto della 46 | 111, mirror acceso con snapshot e pin | nuovo |
| 49 | stesso artefatto della 46 | identica, mirror spento | della 46 |

Un ritorno conclude il percorso. La 47 di ritorno esclude la 48.
Dopo l’attivazione il solo ritorno ammesso è la 49. Il CID #85 resta
custodito e non è una destinazione per 48 o 49.

### Continuità R3 da decidere

R3 firma solo `N+1` con `supersedes` uguale all’hash di `N`. D-140 riserva
47 al ritorno e non specifica come coprire quella posizione quando si
prosegue. **La sola chiusura della 46 non consente di firmare la 48.**
La variante condizionale implementata accetta esclusivamente una 47
già firmata che confermi la 46 senza cambiare CID, profilo, configurazione
o coorte. La ricomposizione confronta payload e documenti derivati.
Il book non emette questa conferma. Serve una decisione dell’owner sulla
sua emissione e sul ritiro della riserva. Fino ad allora fermarsi prima
del secondo passo. Mai creare una voce fittizia o saltare una firma.

## Delta di configurazione

Solo per la 48 il sito privato e il profilo A2 impegnano `ontopia`.
Le chiavi presenti si sostituiscono in posizione. Le assenti si aggiungono
nell’ordine seguente.

| Variabile | Valore sulla 48 |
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
   wrapper e i digest di qualifica. La 48 richiede `completed-forward` su 46,
   sonda C superata, readiness, ingress, worker, claim e review di firma,
   più adozione verificata della conferma prima del cutover.
3. Il book confronta il frame vivo con l’origine firmata e calcola il target.
   A2 ripete il calcolo prima e dopo l’ammissione. Si proietta solo l’alias
   breve generato da Docker. Il profilo firmato include l’allocazione effettiva.
4. Al ritorno si ricompone l’andata firmata, poi si riavvia esattamente il CID
   conservato. Verificare anche la storia V32, la coda e il puntatore finale.
   Le prove offline non attestano né D-080 né l’esercizio.
