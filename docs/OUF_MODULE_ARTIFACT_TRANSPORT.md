# Trasporto con una sola approvazione

Il [workflow manuale](../.github/workflows/module-artifact-transport.yml) deposita gli ZIP
nell'inbox comune. L'approvazione vale per tutte e sole le righe della
[distinta](../config/module-release/transport.json), nell'ordine indicato.
Restano separati il bundle Gateway, gli apply, le migrazioni e la firma Semantic.
I workflow di trasporto singoli restano disponibili.

## Preparare la distinta

Sostituire `[]` in una PR Deploy con le coordinate verificate di uno o più moduli.
La lista vuota blocca il piano. Per un sottoinsieme includere soltanto le righe
richieste. Il dispatch non accetta percorsi, coordinate o filtri.

Esempio sintetico di due righe

```json
[
  {
    "module": "udp",
    "pullRequest": 11,
    "runId": 201,
    "runAttempt": 1,
    "artifactId": 301,
    "zipSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  {
    "module": "ingestion",
    "pullRequest": 12,
    "runId": 202,
    "runAttempt": 2,
    "artifactId": 302,
    "zipSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }
]
```

Usare esattamente i sei campi mostrati. PR, run, tentativo e artefatto sono
interi positivi. `zipSha256` è lo SHA-256 dello ZIP originale, 64 cifre
esadecimali minuscole senza prefisso. Chiavi ripetute, campi extra e ripetizioni
di modulo, run, artefatto o digest vengono rifiutati.

| Modulo ammesso | Origine del profilo |
|---|---|
| `udp` | `UDP_RELEASE_TRANSPORT_PROFILE` |
| `ingestion` | `INGESTION_RELEASE_TRANSPORT_PROFILE` |
| `gateway-analysis-batch` | `GATEWAY_ANALYSIS_BATCH_RELEASE_TRANSPORT_PROFILE` per il listener |
| `onboarding` | `config/module-release/onboarding.example.json` |
| `mcp` | `MCP_RELEASE_TRANSPORT_PROFILE`, anche con la sola sezione `ci` |
| `semantic` | `imageChange.target` della coppia revisionata in `config/semantic-d080/pair.json`, validata da `row_transport_profile` |

Le variabili dei profili indicano file assoluti nell'environment protetto.
Aggiornare i pin dei profili interessati prima del lancio. La distinta deve
coincidere con i valori fissati. Per MCP la distinta fissa anche le coordinate
di run e ZIP eventualmente assenti dal profilo di trasporto.
Semantic richiede la coppia solo quando è incluso. Se manca, il job si ferma
senza ripiegare sull'immagine storica.

## Approvare e verificare

1. Dopo la review e il merge, avviare **Transport reviewed module artifacts**
   sul ramo predefinito protetto. Il job `plan` sul runner ospitato mostra nel
   riepilogo le righe ordinate e lo SHA-256 del file.
2. Confrontare commit, righe e digest con la PR. Approvare una volta il job
   `transport` in `ouf-vps-privileged`. Il job usa lo stesso commit e ricontrolla
   il digest della distinta prima di leggere i profili.
3. Il job controlla tutti i profili, i dati CI e gli eventuali ZIP presenti in
   `MODULE_RELEASE_INBOX` prima dei download. Verifica in sequenza provenienza,
   tentativo, scadenza, ZIP, manifesto, immagine e alberi con il codice dei
   trasporti singoli. Serve spazio temporaneo per tutti gli ZIP mancanti.
4. Solo dopo l'ultima verifica pubblica in ordine i file `<zipSha256>.zip`
   senza sovrascrivere. Scaricare l'artefatto `module-transport-<run>-<tentativo>`
   entro 30 giorni. Contiene una ricevuta `<modulo>.json` per ogni deposito
   completato o riuso verificato. Confrontare ogni ricevuta con la propria riga.

## Riprendere dopo un errore

Al primo errore il lavoro si ferma. Un errore di verifica lascia invariati i
depositi. Un'interruzione durante la pubblicazione può lasciare una parte degli
ZIP e delle ricevute. Il workflow tenta di caricare anche le ricevute già
complete in caso di errore.

Dopo aver riconciliato la causa, eseguire un **nuovo dispatch** sulla stessa
distinta e approvarlo. Il workflow ammette solo il primo tentativo di ogni run.
Ricontrolla anche per gli ZIP presenti la CI e il contenuto, rigenera le
ricevute e scarica solo gli ZIP mancanti. Un archivio diverso allo stesso
percorso blocca il trasporto. Conservare il file per la riconciliazione.
Qualunque variazione della distinta richiede una nuova review.
