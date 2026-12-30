# Certificati OUF

La distinta D-213 con `access` produce `tls.json`, il comando `ouf-certificati`, un timer e i servizi che eseguono il lavoro. I percorsi qui sotto sono esempi. La macchina legge la tabella approvata tramite la sua impronta. Non modificarla a mano.

Nella [prima installazione](INSTALLARE_OUF.md) `services.py` installa già programmi e unità, emette le coppie interne e attiva il timer. Le istruzioni manuali valgono per la composizione separata. Per Internet vedere [TLS pubblico](OUF_A5_TLS_PUBBLICO.md).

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
ouf-certificati spiega postgres
ouf-certificati rinnova --riga postgres --prova
ouf-certificati rinnova --riga postgres
ouf-certificati stato
```

`controlla` può rinnovare. `--prova` mostra la riga della tabella senza toccare file, servizi o giornale. `ritorna` ripristina una coppia interna ancora valida. I custodi R3 e deposito gestiscono direttamente il ritorno durante il cambio. Lo stato pubblico è `scadenze.json` nella directory di stato. Per `stato`, 0 indica regolarità e 1 un avviso. Il codice 75 chiede di riprovare. Gli avvisi vanno nel journal al cambio di soglia o all'ingresso in attesa.

Per la generazione Docker installare anche le unità generate `ouf-tls@.service` e `ouf-prova-tls@.service`. Installare i file generati `prova-tls-*` in `/usr/libexec/ouf/` come eseguibili root, senza collegamenti simbolici. Usare il codice della stessa distinta, compresi `tools/platform_restart`, Python 3, PyYAML e nsenter. I due servizi accedono a Docker. Il coordinatore e l’emittente restano separati. La variante YAML presuppone i nomi e le directory di `tls.json`, con APISIX in modalità YAML e montaggio della cartella del Gateway privato anche in `/upstream` sul pubblico.

La prima emissione con `--iniziale` si ferma a «pubblicato» con codice 75. Preparare così tutte le coppie prima della verifica. Dopo l’avvio dei client, `systemctl enable --now ouf-certificati.timer` e `ouf-certificati controlla` avviano i controlli periodici e la verifica immediata. Non ripetere `--iniziale` per completare la verifica.

La sonda apre una nuova connessione nello spazio di rete del client e restituisce `client`, `role`, `challenge`, `ok` e `leafSha256`. PostgreSQL riceve SIGHUP e SSLRequest. Onboarding ha dieci secondi per presentare la nuova foglia prima del riavvio. Per Authorization si riavvia Onboarding e si verifica il riconoscimento del client su M8 con una richiesta priva di corpo e mandato. I token prodotti dai profili D-213 usano credenziali client senza vincolo alla foglia. La presenza di `cnf` impedisce la pubblicazione.

## Ritorno di emergenza

Solo se la verifica dopo il rinnovo fallisce e il responsabile decide esplicitamente di ripristinare la coppia precedente ancora valida, eseguire il ritorno per la riga interessata. Per PostgreSQL usare

```sh
ouf-certificati ritorna --riga postgres
ouf-certificati stato
ouf-certificati spiega postgres
```

Verificare la connessione dei client e conservare la ricevuta. Con codice 75 attendere la ripresa.

## Tempi

Con la pagina disattivata, pubblicare atomicamente `certificate-settings.json` accanto alla tabella. Schema e limiti sono in [settings.schema.json](../tools/cert_autorenew/settings.schema.json). La tabella segue [table.schema.json](../tools/cert_autorenew/table.schema.json).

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

**Amministratore.** Con il ruolo indicato in `authorization.roles.amministratore`, aprire `/trusted-human/onboarding/certificate-settings/`, impostare i tempi comuni e le eventuali eccezioni, verificare l’anteprima e confermare. La pagina mostra l’ora italiana. Controllare la data dell’ultima osservazione. Il gestore acquisisce le modifiche al controllo successivo. Se `ouf-certificati stato` indica `settings: in attesa`, i rinnovi proseguono con le ultime impostazioni valide o, al primo avvio, con i valori iniziali. Il gestore riprova da solo.

**Tecnico.** Nella distinta D-213 aggiungere ad `access` la voce `"certificateSettings":{"enabled":true,"client":"ouf-certificati","gid":19001}` con cliente e gruppo dedicati e a `secrets` il solo nome `client-certificates`. Il custode prepara la credenziale in `<root>/clients/certificates`. Senza interruttore attivo o senza `V122__certificate_settings.sql` nel JAR verificato la pagina rimane spenta. Usare le sorgenti Authorization della stessa versione e il Gateway con sessione THS GET/POST su `/trusted-human/onboarding/*`. Applicare le aggiunte IAM e i permessi generati, inclusa la conferma dei ruoli. Prima dei montaggi installare il file generato `ouf-<generazione>-certificates.conf` in `/etc/tmpfiles.d/` ed eseguire `systemd-tmpfiles --create ouf-<generazione>-certificates.conf` sostituendo il nome della generazione. Usare directory nuove e vuote. Installare il profilo `tokens-certificates.json` e abilitare `ouf-<generazione>-tokens-certificates.timer` con il suo servizio. Il gestore legge via HTTPS `GET /internal/certificate-settings/v1` all’IP di Onboarding verificando nome e CA. Conserva `certificate-settings.json` in `/var/lib/ouf-<generazione>-tls/`. Onboarding monta in sola lettura la sola cartella `certificate-report` con `scadenze.json` (root, gruppo Onboarding, 0440). Verificare con `ouf-certificati controlla` e `ouf-certificati stato` che `settings` sia `ok` e che la pagina mostri la nuova osservazione.
