# Certificati OUF

La distinta D-213 con `access` produce `tls.json`, il comando `ouf-certificati`, un timer e i servizi che eseguono il lavoro. I percorsi qui sotto sono esempi. La macchina legge la tabella approvata tramite la sua impronta. Non modificarla a mano.

## Aggiungere, cambiare, ritirare

1. Aggiungere in `access.certificates` la riga del servizio. Per i moduli già noti basta indicare `chain` con il percorso di `ca.pem` della generazione. Il compilatore ricava i nomi, la cartella montata e l'utente. PostgreSQL richiede anche il suo UID. Gateway richiede UID e percorso. Per un nuovo servizio, un esempio completo di input è

```json
{
  "archivio": {
    "name": "Archivio comunale",
    "impact": "si ferma la lettura delle pratiche",
    "owner": "gestore archivio",
    "chain": "/esempio/ca.pem",
    "certificate": "/esempio/archivio/archivio.pem",
    "uid": 12345,
    "names": ["archivio.example"],
    "usage": ["server"],
    "unit": "ouf-prova-archivio.service",
    "client": "gateway"
  }
}
```

2. Compilare la distinta. Correggere ogni riferimento senza riga. Verificare con `ouf-certificati spiega archivio`. Per IAM e ingresso pubblico una catena esterna comporta sola sorveglianza. Per R3 valgono i percorsi selezionati dalla testa firmata. Il deposito fornisce i propri percorsi. Non duplicarli.
3. Per il primo avvio preparare le directory nella nuova generazione, di proprietà root e non scrivibili dai moduli. Montarle in sola lettura. Installare il comando come eseguibile root e le unità generate. Installare la versione corrispondente del programma A2. Evitare timer precedenti concorrenti. Usare `ouf-certificati rinnova --riga archivio --iniziale` su destinazioni vuote. Dopo la pubblicazione avviare i client. Fino alla loro prova la riga resta in attesa. Abilitare `ouf-certificati.timer` dal primo giorno. Le foglie interne durano 90 giorni con rinnovo a 30.
4. Per cambiare nomi, autorità o destinatari attendere la fine dell'operazione e rigenerare la distinta. Il rinnovo ordinario mantiene l'URI. Per ritirare un certificato togliere prima i riferimenti dei consumatori, poi la riga. Conservare il materiale necessario al ritorno finché la generazione precedente è ammessa.

## Comandi e prove

```sh
ouf-certificati stato
ouf-certificati controlla
ouf-certificati rinnova --riga archivio --prova
ouf-certificati rinnova --riga archivio
ouf-certificati ritorna --riga archivio
```

`controlla` può rinnovare. `--prova` mostra il piano senza toccare file, servizi o giornale. `ritorna` ripristina una coppia interna ancora valida. I custodi R3 e deposito gestiscono direttamente il ritorno durante il cambio. Lo stato pubblico è `scadenze.json` nella directory di stato. Il codice 75 chiede di riprovare. Gli avvisi vanno nel journal al cambio di soglia o all'ingresso in attesa.

Per le foglie interne la ricarica usa `systemctl reload-or-restart` sull'unità dichiarata. Collegarla all'avvio ordinato del servizio. Il programma di sito `/usr/libexec/ouf/prova-tls-<client>` riceve ruolo e sfida. Deve aprire una connessione nuova dal client reale, verificare catena, nome e operazione applicativa e scrivere un oggetto JSON con `client`, `role`, `challenge`, `ok` vero e `leafSha256` DER osservato sul collegamento. Per le identità client serve il riscontro del peer. Una lettura dal disco non vale come prova. Questi collegamenti di sito sono necessari prima dell'esercizio. Il token legato alla foglia va riottenuto.

## Tempi

Pubblicare atomicamente `certificate-settings.json` accanto alla tabella. Schema e limiti sono in [settings.schema.json](../tools/cert_autorenew/settings.schema.json). La tabella segue [table.schema.json](../tools/cert_autorenew/table.schema.json).

```json
{
  "schema": "ouf.certificate-settings.v1",
  "author": "amministratore",
  "date": "2026-12-27T12:00:00Z",
  "defaults": {"hourUTC": 1, "frequencyMinutes": 60, "windowStartUTC": 1, "windowHours": 4},
  "rows": {"archivio": {"days": 80, "advance": 25, "alerts": [7,14,30,60], "retryMinutes": [15,30,60]}}
}
```

Il timer passa ogni 15 minuti. Una finestra può attraversare mezzanotte. Gli orari sono UTC. Usare la stessa finestra per le righe che cambiano insieme. Un file assente, incoerente o più vecchio lascia valide le ultime impostazioni accettate. Le autorità in osservazione conservano le proprie durate.

Lettura Onboarding prevista, disattivata finché il servizio non è disponibile. `GET /internal/certificate-settings/v1` su HTTPS con token SERVICE restituisce il solo oggetto sopra. Per la consultazione esporre soltanto `checkedAt` e `items` di `scadenze.json` agli amministratori. Nessun accesso al giornale privato, alle chiavi o ai comandi.
