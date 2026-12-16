# Token di servizio CSV v2

Python 3.11+ con sola libreria standard. `configura` legge l'export CSV v2 **già verificato** e il JSON privato del sito. Emette su stdout la configurazione senza aprire segreti o contattare IAM. Per ogni ruolo usa il client e i nomi di file di `credentials`. Cerca il `target` uguale a `csvDirectory` e usa il corrispondente `source` host. Per Authorization consulta i montaggi di Onboarding.

## Parametri del sito

Sostituire tutti i segnaposto. Intervallo e GID sono interi JSON. Omettere `caFile` per usare le CA di sistema, altrimenti indicare il bundle PEM. Issuer e audience vengono dalle identità verificate nell'export e non vanno indicati qui.

```json
{
  "tokenEndpoint": "https://<host>/<percorso-token>",
  "caFile": "/<custodia>/<ca.pem>",
  "intervalSeconds": 60,
  "roles": {
    "onboarding":    {"secretFile": "/<custodia>/<segreto-o>", "gid": 2001},
    "authorization": {"secretFile": "/<custodia>/<segreto-a>", "gid": 2001},
    "ingestion":     {"secretFile": "/<custodia>/<segreto-i>", "gid": 2001},
    "udp":           {"secretFile": "/<custodia>/<segreto-u>", "gid": 2001}
  }
}
```

I GID illustrano l'export di esempio. Il custode prepara su Linux le directory CSV dedicate, `root:gid` 0750, senza ACL estese, con GID uguale a quello del montaggio `dirRo`. Usare percorsi assoluti senza symlink, antenati di root senza scrittura per gruppo o altri, file regolari di root senza hard link. Tenere configurazione, CA e segreti fuori dalle directory CSV. Per ogni client usare un file 0400 o 0600 di 1–4096 byte ASCII stampabili senza spazi, con eventuale LF finale.

```sh
umask 077
python3 -I -B service_tokens.py configura --export "$EXPORT" --sito "$SITO" > "$NUOVA_CONFIG"
python3 -I -B service_tokens.py rinnova --config "$CONFIG"
python3 -I -B service_tokens.py verifica --config "$CONFIG"
```

Usare un nuovo file privato per la generazione. Solo dopo l'esito zero, a rinnovo fermo, collocarlo nel percorso stabile `$CONFIG` di root. Eseguire i due comandi operativi come root. Il rinnovo blocca con `flock` la configurazione per tutto il giro e ogni directory durante l'aggiornamento. Rimuove solo temporanei regolari di root a link singolo col nome riservato `.ouf-csv-<32 cifre hex>.tmp`. Pubblica con `fsync`, sostituzione atomica e sincronizzazione della directory. Se quest'ultima fallisce, `pubblicato_durabilita_incerta` indica che la sostituzione è già avvenuta.

IAM deve supportare `client_credentials` con `client_secret_basic` su HTTPS senza redirect. Limite di risposta 64 KiB, timeout socket 5 s, 10 s per l'intera richiesta, tre tentativi al massimo per guasti transitori (rete, 429, 500, 502, 503, 504), attese 1 e 2 s. Il JWT deve avere issuer e client esatti, audience attesa, scadenza valida, solo lo scope richiesto e nessun `source_id`. Anche `openid`, `profile` o `email` aggiuntivi causano il rifiuto. La firma resta al consumatore.

`verifica` legge solo configurazione e token, senza rete o scritture. Una riga JSON per coppia indica presenza, secondi residui e corrispondenza dello scope. `null` indica un dato non determinabile. Entrambi i comandi operativi escono con errore se fallisce anche una sola coppia.

## Modelli systemd

Rimuovere il suffisso `.in` e sostituire i segnaposto con percorsi assoluti per interprete, programma, configurazione e le sole quattro directory host `*_SOURCE`. Usare per `@INTERVAL_SECONDS@` lo stesso intero di `intervalSeconds` e per `@BOOT_SECONDS@` il ritardo iniziale in secondi. Dimensionare l'intervallo perché un giro intero termini prima del successivo, includendo i ritentativi. Il rinnovo rifiuta una vita residua inferiore a due intervalli. Se presente, anche `exp - iat` deve coprire due intervalli. Verificare il primo giro prima di aprire il percorso CSV. Nessuna installazione automatica.
