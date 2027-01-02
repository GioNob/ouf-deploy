# Prova su QEMU della produzione senza runner

## Differenze alla revisione 641e516b2

Confronto fra il modello del banco con Keycloak locale e cataloghi e lo stesso sito sintetico con `ambiente=produzione`, `runner=false`. Le righe di questa tabella si riferiscono alla revisione iniziale. I percorsi Python senza prefisso sono in `scripts/a5/`. La colonna QEMU descrive il percorso previsto, da eseguire su Linux con una persona alla console.

| Punto e sorgente | Laboratorio → produzione locale | QEMU e limite della prova |
|---|---|---|
| Modello · `consegna.py:74–100,480–482,506–509`, `parametri.py:83–97` | Il laboratorio eredita i valori fuori da SITE. Produzione svuota le stringhe specifiche del sito e gli ID, propone runner e ACME, richiede tutti i campi salvo le eccezioni di `normalized`. | Modello di produzione completato con dati del banco, runner disattivato. Restano i dati del sito reale. |
| Identità · `parametri.py:209–223,276–280,303–315`, `machine.py:101–104,430–454` | Con runner falso il custode deve essere `laboratorio` nel primo caso, è vietato quel nome nel secondo. Account Linux distinti in entrambi. ID repository, ambiente e revisori positivi in laboratorio, maggiori di 1 in produzione. | Account nominativo di fantasia e ID sintetici. Nessuna verifica degli ID contro GitHub. |
| Consegna e servizi · `consegna.py:312–316,351–359,376–380`, `services.py:136–145,410–411,540–550,600–603,910–916,1051–1052`, `local_a2.py:150–154` | Cambiano home, ambiente e nome vincolato a macchina e servizi. Stesso modo locale, account tecnico separato, nessun archivio, token o registrazione runner. A2 richiede root e Python isolato. | I controlli dell'installatore restano attivi. Depositi, login e decisioni personali richiedono l'operatore. |
| Scadenze · `local_a2.py:191–213`, `destinazione.py:119–128`, `tools/site_profile/first_site.py:145–149` | Stessa finestra positiva (24 ore nel modello), registrata a banche e riusata con piano, custode e commit. Stesso inizio dei permessi sulla destinazione, preservato alla ripresa. | La prova normale non dimostra lo scadere della finestra. Si aggiungono le scadenze HTTPS indicate sotto. |
| Scelta TLS · `parametri.py:322–353`, `tls_pubblico.py:26–63`, `services.py:147–154` | Con nomi riservati il laboratorio sceglie interno. Produzione lo vieta e sceglie ACME se non specificato. Solo in laboratorio ACME richiede una directory di prova. Per la catena fornita servono due percorsi assoluti distinti, senza directory né contatto. | `catena-fornita` con CA effimera e SAN API/IAM. Staging pubblico richiede Internet. Una CA locale da sola non rende ammissibile `interno`. |
| Materiali · `raccolta.py:20–24,61,120–126,222–231`, `versione.py:38–45`, `consegna.py:169–176,203–205,328–329,361–375,393–394` | Il bordo pubblico aggiunge immagine Caddy verificata, indirizzo, configurazione, recupero e firewall TCP 80/443. L'importazione elimina Caddy solo per TLS interno, elimina il runner in entrambi i casi. | Occorre un kit con Caddy. Raccolta e provenienza dei prodotti restano separate dalla macchina offline. |
| Gateway · `raccolta.py:179`, `artifacts.py:748–763`, `consegna.py:347–354`, `local_a2.py:215–224` | Nessun cambio di editore dovuto all'ambiente. La raccolta diretta locale usa `bundle`, quella con runner `hosted_bundle`. A2 locale verifica provenienza, ZIP e valori in inbox. Il kit v2 importa lo ZIP pubblicato (`versione.py:22–32`). | Il kit permette di verificare lo ZIP locale. Nessun rilascio GitHub dal guest. |
| Ingressi · `tools/site_profile/first_site.py:173–175,229–247`, `tools/site_profile/access.py:40,130`, `services.py:649–662`, `endpoints.py:170–175,230,261–262`, `tls_pubblico.py:108–185` | IAM passa da 8443 a 443, cambia l'issuer e la proiezione OIDC. Caddy termina HTTPS davanti ad API e IAM, APISIX e Keycloak ricevono la configurazione proxy. Cessa l'esposizione diretta. | Nomi e indirizzi isolati. Restano DNS, filtro esterno, client e raggiungibilità da Internet. |
| Avvio e risorse · `services.py:82–85,1121–1123,1192–1197`, `tools/site_profile/minima.py:16,47–48,78–79`, `tools/site_profile/postgres.py:38`, `tools/site_profile/recovery.py:26,74`, `tools/platform_restart/profile.py:257–258` | Caddy aggiunge 192 MiB al bilancio, un servizio al recupero e una fase prima di avvio e salute, con controllo dell'identità e del timer. | Verificabili dopo le approvazioni. Da misurare risorse e riavvio del server. |
| Catena e scadenze · `caddy.py:43–71,85–95,113–154,162–175,179–201,240–245`, `tools/site_profile/expiry.py:210–219`, `tools/site_health/site.py:545–546` | Restano i certificati interni. Si aggiungono verifica della coppia, fiducia del sistema, nomi, reload e sonde TLS pubbliche. Il rinnovo spetta all'ente con catena fornita, a Caddy con ACME. | Prova di fiducia locale. Restano catena reale, rinnovo operativo, eventuale emissione ACME e relativi errori. |
| Copie · `consegna.py:370–372`, `salute.py:169–180` | Senza runner, se è presente `backupRecipient`, la fase salute verifica il destinatario con age e chiama `backup.install_profile` nel ramo `host.local`. Senza chiave pubblica le copie sono disabilitate. | L'installazione del profilo non attesta l'esecuzione di una copia o di un ripristino. |
| Guida · `docs/INSTALLARE_OUF.md`, `consegna.py:395–399` | Stessa guida nel supporto. Per produzione si completano modello e TLS. Senza runner si saltano i lavori GitHub, restano depositi locali e decisioni personali. | Solo sul banco isolato si può selezionare il custode sintetico. |
| Collaudo · `tools/collaudo/readers.py:457–472,547–548`, `tools/collaudo/prove_network.py:97,144`, `tools/collaudo/storage_network.py:41–42,85–90` | Con Caddy le prove controllano il bordo pubblico, la separazione delle reti e le porte pubblicate. Il nome privato può ricevere 421 per SNI. | Da verificare nel guest e poi attraverso la rete del sito. |

## Task 1459 · Custodia sul banco

La custodia rimane manuale finché non si aggiunge `--custode-sintetico` a `crea`. La scelta viene salvata separatamente dalla variante e trasmessa al guest. Il laboratorio conserva la coppia `laboratorio/laboratorio`. Solo con `--variante produzione-locale` il banco ammette `produzione/mario_rossi` senza runner.

Il voto richiede QEMU isolato, produttore DMI QEMU, UUID v4 della VM coincidente con DMI e cloud-init e impronta del supporto. Il custode rilegge i tre JSON vincolati dal manifesto e verifica anche la configurazione installata e il piano. Per la variante controlla il modello sintetico, i nomi `.test`, l'indirizzo attivo `10.0.2.15/24`, Keycloak locale e `catena-fornita` con i PEM del banco. I voti e le conferme THS seguono il percorso del laboratorio.

Il custode crea `amministratore` con il ruolo del piano e conserva nel guest l'identità usata da THS. Durante il bootstrap Caddy deve ancora partire (`scripts/a5/services.py:82–85`). Dopo l'apertura le sonde usano `https://api.ouf.test` e `https://iam.ouf.test/realms/<realm>` su `10.0.2.15:443`, con nome TLS e CA del banco. Il file hosts continua a servire i produttori interni. Le chiamate amministrative a Keycloak e il Gateway privato con mTLS restano interni. Il collaudo usa il lettore Caddy già presente in `tools/collaudo/readers.py:457–472`.

## Comandi per un banco Linux con KVM

Dalla radice del repository, impostare `VERSIONE` alla directory del kit v2 con cataloghi e Caddy, `IMPRONTA_VERSIONE` alla sua impronta separata e `IMMAGINE` al file Debian 13 già scaricato. **Il kit deve contenere questa modifica in `codice.bundle`**. Il guest importa il custode e le sonde dal codice consegnato. Il kit del task 1456 contiene ancora il rifiuto. La raccolta richiede una revisione pulita (`scripts/a5/raccolta.py:40–50`). I comandi seguenti importano il kit disponibile offline.

```sh
set -eu
umask 077
OUF_VM="$(mktemp -d)"
export OUF_VM
PROVA=tests/integration/prova_macchina.py
A5=scripts/a5/consegna.py
VARIANTE=produzione-locale
PARAMETRI="$OUF_VM/parametri.json"
KIT="$OUF_VM/consegna"
python3 -I -B "$PROVA" modello --variante "$VARIANTE" > "$PARAMETRI"
python3 -I -B "$A5" parametri "$PARAMETRI"
python3 -I -B "$A5" importa "$PARAMETRI" "${VERSIONE:?}" "$KIT" --sha256 "${IMPRONTA_VERSIONE:?}"
python3 -I -B "$A5" controlla "$KIT"
```

Confrontare le due impronte della consegna. Proseguire solo dopo il successo dei controlli.

```sh
cp -- "${IMMAGINE:?}" "$OUF_VM/debian-13-generic-amd64.qcow2"
python3 -I -B "$PROVA" immagine --motore qemu
python3 -I -B "$PROVA" crea --variante "$VARIANTE" --consegna "$KIT" --custode-sintetico --ram 16384 --disco 96
riprendi() {
    while true; do
        rc=0
        python3 -I -B "$PROVA" "$@" || rc=$?
        if [ "$rc" -ne 75 ]; then return "$rc"; fi
        sleep 5
    done
}
riprendi installa
riprendi verifica
riprendi collaudo leggi
for evento in riavvia riavvia stacca; do
    python3 -I -B "$PROVA" "$evento"
    riprendi verifica
done
riprendi collaudo leggi
riprendi collaudo prova
python3 -I -B "$PROVA" diagnosi
```

Il ciclo ripete solo il codice 75. Se l'attesa persiste, interrompere tra due tentativi, consultare `python3 -I -B "$PROVA" diagnosi` e il file privato `/var/lib/prova977/installazione.log`. Con altri codici di errore esaminare la causa prima di riprendere. Verificare due riavvii, `staccoVerificato=true`, quattro tempi di avvio e `destinazioniCataloghi=attesa` sul banco isolato. Controllare anche le eventuali voci non verificabili del collaudo.

Per la custodia manuale omettere il flag e lanciare `python3 -I -B "$PROVA" installa` dopo ogni decisione seguendo i passi 5 e 7 di [Installare OUF](INSTALLARE_OUF.md). In questa modalità il banco non crea la persona di prova richiesta dalla sonda 33. Per il laboratorio automatico usare una directory nuova, omettere `--variante` da modello e creazione e mantenere il flag. **`aggiorna`, `ritorno` e `copia` restano riservati al laboratorio**. Per dismettere il banco usare `python3 -I -B "$PROVA" distruggi`.

## Tre possibili fermate dal vivo

1. `scripts/a5/machine.py:648–652` verifica sincronizzazione, interfaccia e DNS del banco. La risoluzione locale tramite hosts da sola è insufficiente.
2. `scripts/a5/ingresso.py:85–110` richiede gli indirizzi interni corretti e il redirect THS verso l'issuer e il callback previsti prima della conferma HUMAN.
3. `scripts/a5/caddy.py:148` verifica su 443 i due nomi con la fiducia di sistema del guest. La sola verifica offline dei PEM non prova la catena servita.

## Prove offline del 2 gennaio 2027

Su Linux con dipendenze disponibili localmente e directory temporanea fuori da Git si possono eseguire le prove con questo comando.

```sh
PYTHONPATH=tests/integration:tests:tools:. python3 -B -m unittest \
  test_produzione_locale test_macchina_completa test_prova_macchina test_orologio \
  test_prova_generale.Rehearsal.test_accesso_mcp_con_messaggio_completo test_collaudo \
  test_collaudo_prova.Data test_collaudo_prova.Readers test_collaudo_prova.Common \
  test_collaudo_prova.Routes.test_ports
```

Su Windows 123 prove superate e una saltata per permessi POSIX. Per le 37 prove di CLI e orologio è stata simulata l'assenza del marcatore Git nella directory temporanea interna al worktree. Il controllo della CLI rimane attivo nel codice. Altre 22 prove con ascoltatori locali sono state bloccate prima dell'apertura delle porte. Motore, installazione, Keycloak e trasporto simulati. Generazione e verifica OpenSSL reali. Nessun avvio di QEMU o Docker e nessuna prova di installazione dal vivo.
