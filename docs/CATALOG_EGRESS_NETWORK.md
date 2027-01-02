# Recinto facoltativo per i cataloghi dal vivo

Il percorso locale e l'aggiornamento settimanale restano indipendenti. D-233 lascia
questa installazione fuori dai prerequisiti del primo avvio. Nessuna modifica a R3,
al servizio Docker, alla sua configurazione o alle regole dell'ente.

## Installare su Linux

Servono Docker rootful locale con bridge e filtraggio attivi, nftables con supporto
a commenti e timeout, systemd e Python 3.11 o successivo in `/usr/bin/python3`.
Eseguire dal checkout approvato. Usare [l'esempio](../ops/catalog-egress.example.json)
come base per un file amministrato da root. Il digest è un segnaposto. L'immagine
del task 924 deve già essere locale. Nessun pull da parte dell'installatore.

- Impostare `uplink` sull'interfaccia verso Internet, `resolver` sul ricorsivo
  fidato e `exclude_cidrs` sui prefissi pubblici usati internamente o riservati
  dal fornitore, inclusi eventuali servizi di piattaforma su indirizzi pubblici.
  Il filtro non può riconoscere questi usi dal solo indirizzo. Richiede routing
  ordinario, senza offload dei flussi del bridge e senza proxy trasparenti.
- Fornire in `/etc/ouf-catalog-egress/tls` solo i tre file del servizio 924
  (`server.pem`, `server.key`, `gateway-ca.pem`). Il nome nel certificato
  deve coprire `tlsName`. Per `ca` diversa da `system` e `credentialFile`
  diverso da `null`, il percorso nel container è rispettivamente sotto `/ca`
  e `/run/secrets`. Sul sistema anteporre `/etc/ouf-catalog-egress`.
  Montare solo file leggibili dal servizio, mai valori nel JSON.
- Predisporre `/var/lib/ouf-catalog-egress` scrivibile da 10001:10001 per
  `/state`. Preservarlo anche al cambio immagine per mantenere quota e pause.
- Riservare `ouf-catalog` e il bridge `br-ouf-cat` al solo servizio.
  L'ingresso previsto è TCP 8443 dall'host con mTLS del Gateway. Nessuna porta
  pubblicata. Un Gateway in un altro bridge necessita di un ingresso privato
  mediato dall'host, da configurare nel sito. Aggiungere una seconda rete al
  container invaliderebbe l'isolamento.

```sh
python3 -B tools/ontopia_egress/fence.py plan /etc/ouf-catalog-egress/site.json
sudo python3 -B tools/ontopia_egress/fence.py apply /etc/ouf-catalog-egress/site.json
sudo python3 -B tools/ontopia_egress/fence.py verify
sudo python3 -B tools/ontopia_egress/fence.py remove
```

`plan` valida offline i campi e mostra gli host per ID. `apply` installa il
programma e il risolutore esistente in `/opt/ouf-catalog-egress`, due unità in
`/etc/systemd/system`, rete e container. Il solo JSON applicativo contiene
`tlsName` e `catalogs`. La validazione specifica del profilo e la salute TLS
competono all'immagine. Un cambio di configurazione ricrea il container e può
causare una breve interruzione. Ripetere `apply` dopo aver corretto un errore
operativo. Conservare il file precedente per il ritorno.

`verify` controlla container, rete, timer e struttura delle regole. In modalità
locale `destinations` indica per ID se almeno un indirizzo consegnato è ancora
nel set. Un valore falso è compatibile con un recinto sano. Verificare a parte
la salute dell'immagine e la rotta autenticata dal Gateway. `remove` disabilita
il timer, rimuove il container e la rete prima della tabella, poi i file
installati. Conserva input del sito, TLS, stato delle quote e immagini. Il lock
transitorio in `/run` scompare al riavvio. I nomi occupati da risorse estranee
fermano l'operazione.

## Aggiungere una fonte

Aggiungere una voce completa a `catalogs` e ripetere `apply`. Non esiste un
secondo elenco di host. Esempio per lo stesso protocollo della prima voce.

```json
{
  "id": "second", "name": "Secondo catalogo", "authority": "LOW", "order": 2,
  "baseUrl": "https://catalogo.example/base", "queryPath": "/select",
  "profile": "sparql-v1", "graph": "https://catalogo.example/graph",
  "namespaces": ["https://catalogo.example/vocab/"], "metadataPrefixes": [],
  "ca": "system", "credentialFile": null, "timeoutSeconds": 4,
  "maxRequestBytes": 65536, "maxResponseBytes": 1048576,
  "concurrency": 2, "quotaPerMinute": 20
}
```

Il contratto applicativo è in `docs/ONTOPIA_LIVE_EGRESS.md` del Gateway.
Un dialetto nuovo entra in un modulo di quel repository registrato in
`tools/live_catalog.py` in `PROFILES`. Il recinto ignora il dialetto.
Il Gateway deve preservare `X-OUF-Catalog`, `X-OUF-Authority` e `Retry-After`.
Semantic associa la fonte a ogni candidato prima di aggregare e usa l'ordine
esplicito. Un indirizzo condiviso fra fonti non prova l'identità di nessuna.

## Avvio, guasti e confini

1. Docker crea il container fermo con `--restart=no`. Il timer è abilitato
   solo in `timers.target`. Nessun precomando, dipendenza o vincolo di ordine
   su Docker o su altri servizi. Prima attivazione dopo cinque secondi dal boot,
   nuovi tentativi dieci secondi dopo ogni conclusione, anche se Docker era assente.
2. All'avvio il comando del timer verifica rete esclusiva, opzioni e container.
   Prima di chiamare `docker start` applica la tabella vuota e completa una
   transazione sul set. Un errore nft interrompe il comando prima dello start.
   Dopo uno spegnimento brusco restano la policy Docker e le unità su disco.
   La tabella può mancare al boot. Con il ripristino a caldo di Docker la
   tabella del kernel rimane. Non avviare direttamente il container, né usare
   la politica di riavvio del Compose di esempio del task 924.
3. Il servizio interroga in parallelo i soli nomi configurati, record A, due
   secondi per nome. Accetta CNAME completi nella risposta e scarta risposte
   miste, non pubbliche, scadute o incomplete. Una fonte guasta viene esclusa
   da sola. Il TTL minimo della catena, limitato a 60 secondi e ridotto del
   tempo trascorso, governa la scadenza nel kernel. TTL brevi possono lasciare
   intervalli chiusi tra due rinnovi. Per IP condivisi vale l'ultima scadenza
   valida fra le fonti. `flush set` e reinserimento sono un unico batch.
4. Solo l'host interroga il DNS. Il container usa `/etc/hosts` in sola lettura
   e un DNS di ripiego su rete di documentazione, irraggiungibile dal bridge.
   Anche a processo ucciso, le connessioni iniziate dal container ripassano dal
   set a ogni pacchetto. Nessun rinnovo significa nessuna uscita alla scadenza.
   La cancellazione amministrativa della tabella a processo vivo o una modifica
   privilegiata delle reti Docker non sono coperte da questa garanzia.
5. Con `control` uguale a `site` il filtro dell'ente sostituisce completamente
   nft e la risoluzione locale. Il sito fornisce `/usr/local/sbin/ouf-catalog-control check`
   di proprietà root. Riceve su stdin il JSON di `plan`, deve confermare con
   codice zero la policy già attiva per bridge e nomi, inclusi DNS autorizzato,
   TTL e chiusura autonoma in caso di guasto. Senza conferma nessun avvio.
   La protezione durante l'esecuzione rimane responsabilità del sito. Nessuna
   regola dell'ente viene scritta o rimossa. Cambiare modalità con `remove`
   seguito da `apply`.

## PET Gateway §T11.3

[Riferimento alla baseline v1.7](baseline/v1.7/text/OUF_PET_Urban_API_Gateway_v1_5_Channel_Neutral_Operational_Awareness.txt#L1242-L1245)

| Regola | Ripartizione dei controlli |
|---|---|
| GW-NET-01 | Il sito approva e versiona il JSON. Solo gli host delle `baseUrl` HTTPS sono destinazioni. Nessun IRI di grafo o parametro del chiamante crea un upstream. Il Gateway seleziona per ID. |
| GW-NET-02 | Tabella `inet ouf_catalog` limitata al bridge dedicato. INPUT consente soltanto risposte TCP del listener. FORWARD nega DNAT e permette solo TCP 443 verso il set sull'uplink. IPv6 interamente negato. ICC disabilitato, nessun altro endpoint, privilegi rimossi. Si sommano i controlli applicativi. |
| GW-NET-03 | Risoluzione vincolata al nome, aggiornamento atomico e timeout per elemento, oppure controllo equivalente del sito. Nessuna apertura generale della 443. |
| GW-NET-04 | L'immagine 924 deve ricontrollare le risposte multiple, connettersi proprio all'indirizzo verificato, verificare TLS per il nome e rifiutare i redirect. Il set limita gli IP anche in caso di cambio DNS. Su un IP condiviso il firewall da solo non distingue i nomi. |

## Punti di integrazione ancora esterni

- `tools/site_profile` deve offrire l'opzione disattivata per default, vincolare
  file e digest alla distinta, predisporre materiali e rotta privata, verificare
  il contratto del profilo e mantenere il percorso locale indipendente.
- `tools/platform_restart` deve escludere questo container dagli start diretti
  e dal riavvio generalizzato. Per lo stop ordinato fermare prima timer e
  servizio, poi il container. Alla ripresa avviare il timer separatamente,
  segnalando il guasto solo su questa funzione. Non bloccare l'avvio generale.

## Collaudo

```sh
python3 -B -m unittest discover -s tests -p test_catalog_fence.py
bash tests/integration/catalog_fence.sh "$IMMAGINE_LAB_LOCALE"
```

Il secondo comando richiede Linux e un'immagine locale fidata per Docker
privilegiato con Bash, Docker CLI e demone, iptables, nft, iproute2, nsenter,
tar, BusyBox statico e Python 3.11+ in `/usr/bin/python3`. Kernel con namespace,
veth, bridge e nftables. Il contenitore esterno usa `--network none`, senza
mount dell'host né socket Docker. Riceve solo i file della prova da tar.
Il demone interno importa BusyBox e usa un namespace per destinazioni TCP
simulate. Le sonde entrano nel namespace di rete dell'applicazione.
La prova sostituisce systemctl ed esegue a mano il comando oneshot, compreso
il SIGKILL durante il DNS. Non prova systemd, TLS o il riavvio della macchina.
Per D-231 restano da qualificare su macchina di prova due riavvii reali e uno
spegnimento brusco, anche con errore del solo servizio opzionale.
