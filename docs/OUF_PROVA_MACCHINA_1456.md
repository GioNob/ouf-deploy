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
| Copie · `parametri.py:272–275`, `consegna.py:370–372`, `destinazione.py:146–152,217–218`, `sito_freddo.py:857–858,915–926`, `tools/capture/proposal.py:126–130` | Stessi parametri age. **Entrambi i percorsi locali saltano install_backup**, anche con destinatario. Con TLS il ripristino tratta i nomi e le porte di Caddy. Lo stato ACME ha regole proprie. | Nessuna attestazione di copie, ripristino o custodia dei PEM esterni. Verificare separatamente il requisito di copia sul server. |
| Guida · `docs/INSTALLARE_OUF.md:31–33,96,111–133,152,256–265,290–312,420–439,720–741`, `consegna.py:395–399` | Stessa guida nel supporto. Per produzione si completano modello e TLS. Senza runner si saltano i lavori GitHub, restano depositi locali e decisioni personali. Le indicazioni generali sulle copie vanno lette con la limitazione precedente. | La prova usa la copia privata della guida. Nessuna approvazione umana viene simulata per la produzione. |
| Collaudo · `tools/collaudo/readers.py:457–472,547–548`, `tools/collaudo/prove_network.py:97,144`, `tools/collaudo/storage_network.py:41–42,85–90` | Con Caddy le prove controllano il bordo pubblico, la separazione delle reti e le porte pubblicate. Il nome privato può ricevere 421 per SNI. | Da verificare nel guest e poi attraverso la rete del sito. |

## Dove si ferma l'automazione

Alla revisione di partenza `tests/integration/macchina_guest.py:168–176` richiede ambiente e custode `laboratorio`. Anche `tests/integration/custode_macchina.py:33–38,211–222` esige quella coppia e lo stesso nome in macchina e servizi. È incompatibile con `parametri.py:215–221`. Il banco rifiuta quindi `--variante produzione-locale --custode-sintetico` prima di creare il disco. Le due verifiche del laboratorio restano vincolanti. Il nuovo percorso manuale restituisce 75 in attesa, senza chiamare `review`, creare persone, depositare impronte o confermare THS.

La modifica minima **proposta e non applicata** sarebbe autorizzare nei due controlli, solo su selezione esplicita, anche l'esatta coppia sintetica `produzione/mario_rossi` coordinata dal banco. Resterebbero obbligatori QEMU isolato, identità DMI e cloud, impronta del supporto, nomi `.test`, Keycloak locale, concordanza fra parametri, macchina e servizi e tutti i controlli su piani e decisioni. Per ora il workflow completo resta invariato. Entrambi i percorsi richiedono le approvazioni automatiche e quello degli aggiornamenti richiede anche la sessione di laboratorio.

Anche dopo un'installazione manuale, la sonda THS del banco presuppone l'utente di prova `amministratore` e la sua identità predisposta dal custode sintetico (`macchina_guest.py:483–502` nella revisione iniziale, `tools/collaudo/people.py:92–93,105–122`). Il primo accesso personale della guida non prepara quella fixture. La verifica automatica può quindi fermarsi alla prova 33. Evitare di copiare credenziali personali nel banco. Per il controllo manuale usare i comandi della guida, incluso `ouf-collaudo leggi`. Questo limite impedisce di attestare l'intero ciclo automatico di riavvio e stacco.

## Comandi per un banco Linux con KVM

Usare una directory privata nuova fuori da Git. Servono un kit v2 della stessa revisione con cataloghi e Caddy, l'impronta separata e l'immagine Debian già presente. Impostare `VERSIONE`, `IMPRONTA_VERSIONE` e `IMMAGINE` prima di iniziare. L'immagine locale evita il download di `immagine`. Il guest userà il proprio motore durante l'installazione. Questi comandi sono per una prova successiva.

```sh
umask 077
export OUF_VM="$(mktemp -d)"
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
python3 -I -B "$PROVA" crea --variante "$VARIANTE" --consegna "$KIT" --ram 16384 --disco 96
python3 -I -B "$PROVA" installa
```

Con 75 leggere il giornale privato prima della ripresa. Per la porta predefinita si può entrare dalla postazione del banco con la chiave e l'identità host già fissate dal motore.

```sh
VM="$OUF_VM/vm-$(jq -r .id "$OUF_VM/stato.json")"
ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o HostKeyAlias=banco \
    -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=none -o UserKnownHostsFile="$VM/known" \
    -i "$VM/client" -p 2222 -t ouf-lab@127.0.0.1 sudo -i
```

Nel guest leggere `/var/lib/prova977/installazione.log`. Seguire [il passo 5](INSTALLARE_OUF.md#5-approva-solo-il-piano-in-attesa) e [il passo 7](INSTALLARE_OUF.md#7-fai-entrare-la-prima-persona) con persone di prova. Per il tunnel usare le stesse opzioni SSH e gli inoltri della guida. Sul banco ripetere `python3 -I -B "$PROVA" installa` dopo ogni decisione. Con 2 esaminare la causa prima di riprendere. Con 0 verificare nel guest che `/srv/ouf-lab/journal/tls-pubblico.json` riporti `attivo`, `automatic=false` e scadenze future per API e IAM. Conservare separatamente il risultato delle prove applicative.

La CA di prova nasce nel guest e viene riconosciuta solo lì. Il certificato del bordo dura 90 giorni, la chiave di firma viene eliminata con la directory temporanea. La chiave del server resta privata nel guest, fuori dal kit. La ripresa riusa la coppia. Il profilo esercita il caricamento reale dei PEM e la verifica di sistema senza una directory ACME raggiungibile. La CA interna dei servizi resta separata.

Per ripetere il laboratorio automatico usare un altro banco, omettere `--variante` da entrambi i comandi e aggiungere `--custode-sintetico` solo a `crea`. Per dismettere il banco selezionato usare `python3 -I -B "$PROVA" distruggi` dopo avere concluso le verifiche.

## File e prove locali

| File modificati o aggiunti | Intervento |
|---|---|
| `tests/integration/prova_macchina.py` | Modello, selezione, controllo dei parametri, stato, diagnosi dell'attesa manuale. |
| `tests/integration/macchina_motori.py` | Propagazione della variante, nomi e orologio del QEMU isolato. |
| `tests/integration/macchina_guest.py` | Controlli del supporto e dell'identità, certificati locali, separazione fra attesa manuale e voto sintetico. |
| `tests/integration/test_macchina_completa.py`, `tests/integration/test_produzione_locale.py`, `.github/workflows/suite-installatore.yml` | Fixture del custode di laboratorio, prove della nuova variante ed elenco CI. |
| `docs/OUF_PROVA_MACCHINA_1456.md`, `docs/STATE.md`, `docs/OUF_M2_CHECKPOINT_LOG.md`, `releases/storage-functional-status-20261107.json` | Report, stato, log e registro funzionale. |

Comando equivalente su Linux con dipendenze disponibili localmente e `OUF_GATEWAY_SOURCE` puntato ai sorgenti Gateway della distinta.

```sh
PYTHONPATH=tests/integration:tests:tools:. python3 -B -m unittest \
  test_produzione_locale test_prova_macchina test_macchina_completa test_orologio \
  test_tls_pubblico test_a5_consegna test_a5_versione
```

Su Windows con Python 3.12.14, 120 prove superate e due saltate su 122 al primo passaggio completo. La prova `test_local_gateway_from_empty` richiede i sorgenti Gateway. Il checkout locale predefinito rifiutava le opzioni della distinta. La ripetizione con i sorgenti estratti da Git alla revisione `92f2d77cdf9b161d114975bbc809397cea31782b` è riuscita. **Totale 121 superate, una saltata**. La prova preesistente `test_tls_pubblico.Public.test_chain` richiede OpenSSL 3.0. Il nuovo test ha eseguito con OpenSSL 3.5.6 generazione e verifica reale della coppia, entrambi i nomi, nome errato, riuso e rifiuto di un'altra CA.

La composizione usa i dati sintetici di `LiveDelivery` con `d213.check_delivery` simulato. Il motore, l'installazione della fiducia di sistema e l'attesa dell'installatore sono simulati. Nessun avvio di QEMU, Docker o workflow, nessuna rete, nessun commit. Restano da provare nel guest i pacchetti, la fiducia Debian, Caddy in ascolto, le decisioni personali e la ripresa completa.
