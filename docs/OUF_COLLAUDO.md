# Collaudo locale di OUF dopo l'installazione

Il comando confronta il sito con la distinta della prima installazione. Eseguirlo dopo l'apertura del Gateway. Dopo un aggiornamento confrontare le differenze anche con la ricevuta firmata del rilascio. La distinta iniziale resta il riferimento di `leggi`.
`prova` aggiunge le richieste che devono essere respinte (D-241). La ricevuta
distingue ciò che è provato da ciò che resta da provare, voce per voce.

## Esecuzione

Eseguire dal codice distribuito con il sito, con l'interprete dell'installatore
e con l'accesso locale già previsto per i controlli di esercizio. Usare una
radice assoluta affidabile. Non passare nomi utente, chiavi o token.

```sh
python3 -I -B scripts/ouf-collaudo leggi "$RADICE_SITO"
python3 -I -B scripts/ouf-collaudo leggi "$RADICE_SITO" --json
python3 -I -B scripts/ouf-collaudo prova "$RADICE_SITO" --json
python3 -I -B scripts/ouf-collaudo leggi "$RADICE_BANCO" --banco
```

Per A5 e per la VM, il comando trova il profilo in `inbox/sito.json` e la
distinta in `servizi/live/d213.json`. Con `--banco` usa `new/inbox/sito.json`
e `live/d213.json`. Le impronte dei file generati vengono dalla distinta.
Le due impronte nella ricevuta identificano il profilo e la distinta in JSON
canonico. La custodia della radice e del codice resta quella dell'installazione.

**leggi** non cambia autorizzazioni, dati, timer o file. Interroga i servizi
della generazione, usa transazioni PostgreSQL in sola lettura e verifica i
certificati presentati. Servono gli strumenti locali dell'installazione,
compresi OpenSSL, il runtime dei servizi e i relativi permessi di lettura.
Durante un cambio di generazione ripetere la lettura dopo la stabilizzazione.

Per D-244 il confronto iniziale verifica `validFrom` all'istante dell'installazione e
`validUntil` uguale a `UNTIL_REVOKED` per servizi, amministratori e ruoli, comprese
proposte, assegnazioni e permessi effettivi. Una data anche futura è una differenza
rispetto alla distinta iniziale. Per la sorveglianza delle pubblicazioni successive
usare [l'osservatore A5](OUF_A5_SERVIZI.md).

**prova** esegue prima gli stessi confronti di `leggi`, poi le prove di rifiuto
descritte sotto. Su Keycloak locale crea utenti temporanei. Tenta di rimuoverli anche dopo un errore o un'interruzione gestita. Se manca la conferma, ripetere `prova` appena possibile. All'inizio cerca anche gli utenti di prova rimasti. Attende la scadenza effettiva di un token.
Non lanciarla durante un cambio di generazione o insieme a un'altra `prova`.

Per Keycloak gestito su una macchina vuota, `leggi` confronta la ricevuta
di bootstrap IAM con il sistema PostgreSQL e gli OID della banca e del ruolo.
Controlla il realm, l'assenza di accessi incrociati e una sessione TLS
dall'indirizzo di Keycloak. `prova` verifica anche il rifiuto della connessione
in chiaro per la coppia IAM. Non serve la password SQL di Keycloak.
L'IAM esterno resta fuori da queste letture locali.

## Prove di rifiuto

Ogni rifiuto vale solo insieme alla richiesta gemella che deve riuscire. Se la
gemella non riesce, la voce non è conforme. Capacità, ruoli, rotte, servizi,
porte, banche e chiavi vengono dalla distinta e dai contratti.

| Area | Prova | Limite dichiarato nella ricevuta |
| --- | --- | --- |
| Ruoli | Ogni capacità destinata a persone con ogni ruolo esterno, un utente senza ruoli del sito, uno di un altro ente, un account di servizio, nessun token e un token con chiave estranea | Le capacità che si esercitano solo creando dati, perché la prova positiva lascerebbe effetti. Restano al passo `percorso` del banco |
| Token | Mancante, firma alterata, chiave estranea anche con scadenza, destinatario ed emittente diversi, destinatario diverso emesso da IAM, ruolo revocato, rinnovo dopo l'uscita, token dopo l'uscita alla scadenza | Emittente diverso con firma valida, perché servirebbe la chiave privata di IAM. Destinatario diverso quando il rifiuto è 403, perché può dipendere da attore o scope |
| Rotte | Percorso casuale, ogni metodo non dichiarato, ogni rotta interna chiesta all'ingresso pubblico | Percorsi che non si ricostruiscono dal modello |
| Certificati | Nessun certificato, certificato di un altro servizio, certificato di un'autorità creata sul momento, TLS precedente a 1.2, PostgreSQL senza TLS, token di un servizio con il certificato di un altro | La versione TLS minima non è dichiarata nella distinta. Con `want` serve una lettura applicativa ammessa con il certificato |
| Database | Per ogni ruolo accesso alle altre banche, privilegi e proprietari di ogni oggetto, tentativi di lettura, scrittura e creazione fuori dallo schema | I ruoli inerti, senza login e senza membri, sono contati in `copertura.grantRuoliInerti` |
| Deposito e reti | Lettura e scrittura con la chiave di un altro modulo, chiave errata, porte in ascolto sull'host e nei contenitori | Porte interne ai contenitori senza dichiarazione. Per etcd si prova l’isolamento della rete, senza attestare autenticazione |
| Segreti | Impronte dei valori installati e di quelli della prova cercate in registri, righe di comando e configurazione dei contenitori | Memoria dei processi e copie di sicurezza |

Per provare la revoca, il collaudo esegue una lettura consentita, toglie il ruolo
all'utente di prova e ripete la lettura con un nuovo accesso. Occorrono un rifiuto
per permessi insufficienti (403) e la stessa lettura riuscita per un secondo titolare.
La prova riguarda il permesso conferito dal ruolo IAM. La politica condivisa resta invariata.

I token non validi usano una chiave generata sul momento e cancellata subito.
La chiave di IAM non viene letta. Un token già emesso resta valido fino alla sua
scadenza anche dopo l'uscita, perché il Gateway lo verifica senza chiamare IAM.
La prova misura durata e tolleranza in `copertura`.

I tentativi SQL stanno in transazioni annullate. Nel deposito la prova riscrive
gli stessi byte dell'oggetto sintetico creato dall'installazione. Se una scrittura
vietata riesce, l'oggetto di prova viene tolto e la voce è difforme.

La ricerca dei segreti confronta solo lunghezze e impronte. La ricevuta riporta
il nome del file di origine e il punto in cui il valore compare, mai il valore.
Il percorso casuale chiesto al Gateway deve comparire nei registri, altrimenti
la ricerca non è dimostrata.

### Come leggere i risultati dell’ingresso

La composizione richiede `ouf-exposure` su ogni rotta, anche disabilitata.
Per l’ingresso seleziona le rotte `public` attive. Fissa l’host pubblico anche
quando il Gateway accetta più host sulla stessa rotta. Conserva metodi,
percorsi, condizioni e priorità. I plugin di autorizzazione restano sul Gateway.

Con A5 l’ingresso parte chiuso. A2 aggiorna il file standalone durante la
pubblicazione governata. Prima mantiene solo i selettori comuni alle due
versioni. Dopo la rilettura del Gateway pubblica la selezione di destinazione.
Il ritorno usa il verso opposto. Il rinnovo TLS usa lo stesso blocco sulla
directory. Il processo segue il file montato anche dopo una sostituzione atomica.
Una nuova rotta richiede il consueto aggiornamento del catalogo approvato,
della distinta e della pubblicazione A2. Non serve ricreare l’ingresso.
Restano valide le decisioni separate sull’apertura degli open data.

Il banco carica la selezione del proprio catalogo standalone con lo stesso
proiettore. `leggi` distingue il filtro pubblico dall’inventario completo del
Gateway. `prova` misura gli effetti HTTP dopo la propagazione della modifica.
I client interni che usavano l’origine pubblica per le chiamate di servizio
usano un ascolto TLS del Gateway privato riservato ai moduli e a Control.
Il secondo tratto usa il certificato del Gateway e conserva i controlli applicativi.

### Limiti delle prove locali

- Con `client-auth=want`, una readiness accessibile non dimostra l’accesso
  ai dati. Il collaudo ripete una GET protetta sul modulo con lo stesso token.
  Per la conformità richiede un successo con certificato prima e dopo un 401
  o 403 senza certificato. Un successo senza certificato è difforme.
  Senza una lettura ammessa l’esito resta non verificabile.
- Per etcd il collaudo confronta rete interna, identità dei due membri attivi,
  reti di ciascuno e assenza di porte pubblicate. La prova riguarda l’istante
  della lettura. Il banco standalone non usa etcd.
- Per PostgreSQL si confrontano impronta e validità del file `pg_hba.conf`
  con le coppie della generazione. La verifica delle ACL comprende anche
  le banche create dopo l’installazione. Una banca creata fuori dal bootstrap
  può ricevere grant predefiniti e restare esclusa dalle regole di rete.
- Le variabili riservate previste sono contate in
  `copertura.variabiliRiservatePreviste` solo per una corrispondenza esatta
  di servizio, nome e valore. L’amministratore del runtime può leggerle.
  Il bootstrap IAM e i riferimenti APISIX usano variabili, come i contratti
  datasource Flyway e URL MCP. I consumatori che accettano file utilizzano
  i mount dedicati. Copie inattese in altre variabili, argomenti, etichette
  o registri restano difformi.

### Utenti temporanei

| Nome | Ruoli | Ente |
| --- | --- | --- |
| `ouf-collaudo-1`, `ouf-collaudo-2` e successivi | Uno per ogni ruolo IAM distinto del profilo, in ordine alfabetico. Sul nuovo sito sono sei | Quello del sito |
| `ouf-collaudo-senza-ruolo` | Nessuno | Quello del sito |
| `ouf-collaudo-altro-ente` | Tutti i ruoli del profilo | `ouf-collaudo-altro-ente` |
| `ouf-collaudo-revoca` | Un ruolo, tolto durante la prova | Quello del sito |
| `ouf-collaudo-uscita` | Un ruolo, sessione chiusa durante la prova | Quello del sito |

Sul nuovo sito la prova completa può creare dieci utenti. Hanno l'indirizzo `<nome>@collaudo.invalid`,
il cognome `Utente temporaneo del collaudo` e una password casuale tenuta solo in
memoria. Durante la prova uno di loro ha il ruolo di amministratore del sito.
La rimozione riguarda solo gli utenti con nome, indirizzo e cognome di questo
elenco. Un utente estraneo con lo stesso nome ferma la prova senza modifiche.
Dopo un'interruzione forzata la `prova` successiva toglie i resti prima di
iniziare. Gli eventi restano nei registri di IAM e dei servizi.

Servono l'amministratore iniziale di IAM conservato dall'installazione e i
permessi di root. Con un IAM preesistente le prove che richiedono utenti sono
dichiarate non verificabili e le altre proseguono.

## Origine dei confronti

| Area | Atteso | Osservazione |
| --- | --- | --- |
| Ruoli e permessi | Piano di autorizzazione, bundle e membri della proposta | Policy attiva, registro, catalogo, designazione iniziale e assegnazioni di Onboarding |
| Rotte | Proiezione Gateway della distinta e contratto A2 nella fase APERTO | Inventario Admin APISIX completo delle rotte, comprese quelle disabilitate. Sul banco standalone si confrontano i file YAML dei due ingressi |
| Certificati | Tabella TLS, CA in uso e profili dei servizi | File, validità, nomi, impieghi, coppia locale e impronta servita dai listener supportati |
| Database | Ricevute di bootstrap, inventario delle estensioni, migrazioni e prova dello schema MCP | Cataloghi PostgreSQL, proprietario, attributi e appartenenze del ruolo, ACL della banca, lettore temporaneo e cronologia SQL |
| Token | Profili dei produttori e chiave pubblica dell'emittente installata | File correnti dei servizi, firma RS256, tipo Bearer, tempi, emittente, destinatario, client, tenant e scope |
| Deposito e reti | Policy generate per contenitore e prefisso, profilo M8, reti della generazione | Configurazioni installate, reti e pubblicazioni dei servizi nella tabella TLS |
| File riservati | Proprietari e modi indicati dai produttori | Metadati dei file TLS interni, del deposito e dei token controllati |
| Percorso umano | Percorso sintetico del banco | Il passo separato `percorso` controlla la ricevuta restituita da `prova_percorso` alla fine dell'esecuzione |

Il prodotto cartesiano usa i riferimenti di ruolo esterni distinti e tutte
le capacità della policy dichiarata. Due ruoli locali con lo stesso riferimento
IAM condividono la stessa riga. Una coppia senza grant indica l'assenza
dell'assegnazione nel documento attivo. La decisione del servizio su una richiesta
è verificata da `prova`. Il confronto integrale della policy comprende
anche i grant di servizio e i vincoli.

Per i moduli Flyway il confronto riguarda versioni, script ed esiti con checksum.
Per MCP comprende anche l'impronta dello schema. Il campo
`copertura.oggettiSenzaMatriceACL` quantifica per modulo gli oggetti per i quali
manca una dichiarazione completa dei privilegi. I conteggi non sono prove di
conformità delle singole ACL. Le verifica `prova`.

## Interpretazione

Senza `--json` il comando mostra i totali per area e i punti da esaminare.
Gli indici partono da uno e seguono l'ordine lessicografico delle chiavi della
distinta, dei ruoli esterni e delle capacità. Con `--json` emette su stdout
una sola ricevuta `ouf.collaudo.v1`. I dettagli sono in `controlli` e i limiti
di copertura sono in `limiti`. Non salva ricevute su disco.

| Codice | Significato | Azione |
| --- | --- | --- |
| 0 | Conformi tutti i controlli del perimetro di lettura selezionato | Verificare anche la copertura richiesta prima di decidere sul rilascio |
| 3 | Copertura incompleta | Verificare il lettore o fornire la ricevuta mancante |
| 75 | Attesa temporanea | Ripetere quando torna la dipendenza |
| 2 | Una o più difformità, anche in presenza di attese | Confrontare il punto indicato con il contratto della stessa generazione |

`esito` indica il risultato complessivo. Una difformità prevale sull’attesa e l’attesa sulla copertura incompleta. `provati` riassume i soli controlli eseguiti. `attese` e `incomplete` contano le due cause separatamente. Le righe con `limite: true` restano non verificate e non impediscono da sole lo 0. Senza alcuna prova lo 0 è escluso.

Per includere il percorso usare [il comando con ricevuta](INSTALLARE_OUF.md#collaudo). La riga `Fine` deve provenire da una prova fidata e riportare i due digest esadecimali di 64 caratteri. Si controllano formato e corrispondenza della distinta, senza autenticare l’autore della riga. Una distinta diversa dà 2, l’assenza del file dà 3.

Una riga con zero prove non certifica l'area. La continuità durante la rotazione
e il percorso umano completo richiedono riscontri dedicati. Il comando non interpreta
una risposta inattesa, un servizio indisponibile o una rotta assente come
prova di rifiuto per autorizzazione.

## Integrazione

La prova macchina completa richiama `leggi` dopo la verifica iniziale e dopo
la verifica dell'ultimo stacco. Per ultimo esegue `prova`, che fallisce per ogni
difformità, attesa o lettura incompleta. Dal guest escono i conteggi per area e,
solo con il custode sintetico, i punti non conformi con il loro motivo.
La verifica già esistente usa la proiezione IAM della sessione sintetica
per controllare anche lo scope di avvio.

Nella prova generale, `controlla` integra il confronto delle configurazioni
Gateway, deposito e M8. La verifica della configurazione standalone ha un
perimetro distinto dalla lettura Admin. Il passo `percorso` resta l'unico
che avvia il percorso umano e ne controlla l'esito senza ripetere l'invio.
