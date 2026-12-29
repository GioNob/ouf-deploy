# Collaudo locale di OUF dopo l'installazione

Il comando confronta una generazione D-213 installata con il suo profilo.
Usarlo sull'host della generazione, dopo l'apertura del Gateway e dopo ogni
rilascio che aggiorna la distinta. La versione 1 copre un sottoinsieme di D-241.
La ricevuta distingue il risultato delle letture dai requisiti ancora da provare.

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

**prova** aggiunge la lettura HTTPS dei metadati IAM e OAuth di MCP.
Non crea identità e non modifica sessioni o ruoli. In questa versione restituisce
75 se mancano prove D-241 e 2 se rileva una difformità. Non rilascia
un'attestazione completa. Le operazioni con effetti restano nei passi separati
del banco.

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
richiede una prova separata. Il confronto integrale della policy comprende
anche i grant di servizio e i vincoli.

Per i moduli Flyway il confronto riguarda versioni, script ed esiti con checksum.
Per MCP comprende anche l'impronta dello schema. Il campo
`copertura.oggettiSenzaMatriceACL` quantifica per modulo gli oggetti per i quali
manca una dichiarazione completa dei privilegi. I conteggi non sono prove di
conformità delle singole ACL.

## Interpretazione

Senza `--json` il comando mostra i totali per area e i punti da esaminare.
Gli indici partono da uno e seguono l'ordine lessicografico delle chiavi della
distinta, dei ruoli esterni e delle capacità. Con `--json` emette su stdout
una sola ricevuta `ouf.collaudo.v1`. I dettagli sono in `controlli` e i limiti
di copertura sono in `limiti`. Non salva ricevute su disco.

| Codice | Significato | Azione |
| --- | --- | --- |
| 0 | Conformi tutti i controlli del perimetro di lettura selezionato | Verificare anche la copertura richiesta prima di decidere sul rilascio |
| 75 | Attesa o controllo non verificabile | Leggere il motivo. Ripetere solo se la causa è transitoria o è stato ripristinato il lettore |
| 2 | Una o più difformità, anche in presenza di attese | Confrontare il punto indicato con il contratto della stessa generazione |

Una riga con zero prove non certifica l'area. I tempi di rinnovo e revoca,
le decisioni di accesso, la continuità durante la rotazione e il percorso
umano completo richiedono riscontri dedicati. Il comando non interpreta
una risposta inattesa, un servizio indisponibile o una rotta assente come
prova di rifiuto per autorizzazione.

## Integrazione

La prova macchina completa richiama `leggi` dopo la verifica iniziale e dopo
la verifica dell'ultimo stacco. Dal guest escono solo conteggi per area.
La verifica già esistente usa la proiezione IAM della sessione sintetica
per controllare anche lo scope di avvio.

Nella prova generale, `controlla` integra il confronto delle configurazioni
Gateway, deposito e M8. La verifica della configurazione standalone ha un
perimetro distinto dalla lettura Admin. Il passo `percorso` resta l'unico
che avvia il percorso umano e ne controlla l'esito senza ripetere l'invio.
