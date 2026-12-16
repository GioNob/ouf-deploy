# Banco composto CSV

Accende in locale i moduli veri del percorso CSV e permette di seguirlo dall'ingresso pubblico, con identità reali di Keycloak e mTLS. Serve a trovare i difetti fra un modulo e l'altro. Non è una procedura di installazione.

## Che cosa contiene

| Parte | Servizi |
|---|---|
| Moduli | MCP, Gateway (due data plane APISIX e listener M8), Onboarding con Authorization, Semantic, Ingestion, UDP |
| Dati | un PostgreSQL per modulo (PostGIS per UDP), archivio S3 con contenitori separati per staging e Data Lake |
| Identità | Keycloak dietro Caddy, PKI e chiavi generate sul momento |
| Servizi del banco | rinnovo dei token di servizio |

Il data plane pubblico riceve persone e chatbot. Quello privato esige un certificato e parla in HTTPS con i titolari. Onboarding, Semantic, Ingestion e UDP girano in due istanze sullo stesso database: una HTTP per le rotte storiche, una HTTPS che verifica direttamente il certificato del Gateway. Un proxy davanti non basta, perché le rotte v2 controllano il certificato nella connessione.

Il giornale dei lotti di Ingestion ammette un solo processo, quindi i lavori girano soltanto nell'istanza HTTPS.

I comandi di Onboarding e Authorization verso Ingestion e UDP usano le quattordici rotte modello `$CSV` dell'esempio pubblicato da Onboarding, con gli indirizzi e le identità del banco. Valgono per ogni CSV.

M8 usa il profilo v3: Authorization legge persona e ruoli da Keycloak e la sincronizzazione dell'orologio dal kernel. Il client `ouf-identita` ha il solo ruolo `view-users`, legge persona, stato e ruoli e introspeziona i token. Non può modificare nulla.

In `banco.json`, `opzioniCsv` accende chiave tecnica e accesso per colonna e `catalogoVivo` fa seguire a Semantic l'ultimo insieme pubblicato. Nei moduli sono spenti per difetto. Cambiare `catalogoVivo` richiede di fermare entrambe le istanze di Semantic: `sostituisci` lo fa da sé.

## Requisiti

Docker con almeno 16 GB di memoria (il banco ne usa circa 10), Python 3.12 con `PyYAML`, `cryptography` e `jsonschema`, Git. Le porte 18443 e 18446 sono pubblicate solo su 127.0.0.1.

## Comandi

Dalla cartella `tools/composed_csv`:

```bash
python banco.py contratti [--rif mcp=COMMIT ...]   # prima di costruisci: i moduli si capiscono fra loro?
python banco.py costruisci [mcp gateway onboarding semantic ingestion udp]
python banco.py accendi
python banco.py salute
python banco.py verifica [--seme N]   # quattro CSV, primo blocco di ciascuno
python banco.py esame A B C [--seme N] [--righe 240]   # percorso intero con il driver
python banco.py esame C --apri 2                  # la persona apre due colonne nella scheda prima di confermare
python banco.py esame C --apri 1 --dichiara recapito   # colonna con avviso: prima il rifiuto, poi la dichiarazione SINTETICA (non prova una decisione umana)
python banco.py esame C --guasto                  # M8 risponde 503 durante la scelta della classe, poi riprende
python banco.py ciclo [moduli]        # costruisci, accendi e verifica insieme
python banco.py sostituisci mcp       # riavvia i soli servizi di un modulo ricostruito
python banco.py catalogo ontopia      # pubblica i termini del mirror OntoPiA e aggiorna il rilascio
python banco.py catalogo sito         # sette termini del sito per adozione e cinque nativi completi
python banco.py spegni           # conserva dati e chiavi
python banco.py spegni --tutto   # elimina volumi, chiavi e configurazioni del banco
```

`costruisci` copia i sorgenti e costruisce le immagini dalla copia. L'etichetta è l'impronta della copia, quindi un modulo invariato non si ricostruisce. `accendi` si può ripetere: rigenera la configurazione, riavvia e pubblica una nuova versione dei permessi solo se sono cambiati. Attiva anche le regole `csv-draft-v2` e `csv-execution-v2`: le propone da MCP e le conferma dalla THS un amministratore sintetico. È una prova del meccanismo e non vale come decisione di una persona. I permessi iniziali non contengono le concessioni delle due regole. Ai servizi danno solo i permessi già presenti in un'installazione reale (`CONCESSI` in `catalogo.py`), mai quelli ricavati dalle rotte: un permesso mancante deve fermare la pratica.

Le altre concessioni nascono come in un'installazione vera, da proposte del chatbot e conferme sintetiche in THS. `accendi` le esegue tutte con `prova proposte`: il ruolo della scoperta tabellare (`REPLACE_ROLES`), i permessi stabili della tabella in `docs/CSV_EXECUTION.md` di Onboarding e le due regole. `accendi --senza-proposte` si ferma prima, per vedere che cosa manca. Una riaccensione conserva queste concessioni.

## Una persona vera al posto del driver

`banco.py umano` apre un browser e un chatbot dedicati. Il browser ha un profilo suo: risolve da sé i nomi del banco e accetta solo le chiavi dei suoi due certificati, quindi Windows non cambia. Il chatbot è Claude Code con i soli strumenti del banco, senza file, comandi, memoria o istruzioni del computer. Lo collega `servizi/ponte.py`, che fa accesso, rinnovo del token e trasporto e toglie dalle risposte i valori delle celle. I significati li sceglie la persona e la conferma avviene in THS; i link vanno aperti nel browser dedicato.

**Valori oscurati (`servizi/oscura.py`).** Al chatbot, e quindi al fornitore del modello, arrivano titoli, tipi, conteggi, stati, identificativi e passi successivi. Ogni altro campo è tolto e dichiarato, anche quando è nuovo: si decide dal posto nella risposta, mai dal titolo o dal contenuto. Il testo è ricostruito dalla stessa struttura, quindi mostra anche i codici di errore che MCP lascia nella sola parte strutturata. È una differenza dal prodotto, che i valori li restituisce. Non sono protetti: i titoli, che in un file senza intestazioni sono la prima riga di dati; ciò che la persona scrive in chat, nei titoli o nei rilievi in THS. Una mappa di valori o una condizione su un gruppo, se il chatbot deve conoscere i valori, qui non si può compilare: la persona può solo descriverne il significato.

I file restano nei volumi del banco. `banco.py umano --cancella` elimina browser, chatbot dedicato e tutto il banco, dati compresi; prima vanno chiuse le due finestre.

`prova ritrova [TIPO]` apre una sessione nuova del titolare e mostra che cosa ritrova del suo caricamento senza conoscere alcun identificativo.

`contratti` va eseguito **prima di ogni ricostruzione**. Compila i sorgenti indicati in `banco.json`, o quelli passati con `--rif` (provati senza le correzioni provvisorie del banco), e fa scorrere un documento dalla proposta di MCP fino alla lettura in UDP: ogni passaggio ha chi scrive davvero e chi legge davvero. Non accende il banco e non tocca le copie da cui sono nate le immagini. Ogni riga è `OK`, `FAIL` o `SALTATO` (manca il documento del passo precedente); il comando riesce solo se sono tutte `OK`. È una **prova di contratto, non un passo E2E**. Restano fuori rete, Gateway, IAM, permessi, il file sull'archivio oggetti e la decisione della persona nella THS. La prova prepara da sé alcuni dati, dichiarati in testa a ciascun file in `contratti/catena`: le etichette di accesso aperte, i termini dati per pubblicati, le righe della pratica in Onboarding, le date rinnovate per UDP. I log sono in `<dati>/contratti/log`. Un giro dura circa 10 minuti, compilazione inclusa; un modulo invariato non si ricompila. La catena comprende anche la scelta delle colonne nella THS (la applica Onboarding, la ricostruisce MCP) e le ricevute di `consultation/get`: le firma il codice Lua del Gateway, eseguito dal suo motore di prova, e le legge Semantic. Usa i volumi `ouf-banco-csv-contratti` (compilati e cache Maven), `ouf-banco-csv-contratti-pip` e `ouf-banco-csv-go`, che si possono cancellare: il primo giro successivo li ricrea scaricando da Maven Central.

I casi `tipi` e `italiano` coprono i lettori di celle, una mappa di valori, una lista locale, un punto e un oggetto collegato. In questi due casi l'esito PASS di Semantic lo mette la prova. `nodo` ripete la chiave dell'oggetto collegato in due righe. `CatenaCodici` rimette nel candidato `tipi` codici di mappa con caratteri di controllo, con tutte le impronte ricalcolate, e chiede a Onboarding, Ingestion e UDP di rifiutarli da soli; un codice ammesso, riscritto allo stesso modo, fa da confronto.

Dei moduli si compilano il programma e le sole classi di prova usate qui: una prova del modulo che non compila non ferma il giro.

`contratti --csv130 CARTELLA` aggiunge gli esempi comuni per la chiave tecnica e le colonne riservate. Prima controlla che le copie nei moduli siano identiche all'originale, poi **accende le opzioni spente per difetto** e confronta con l'esempio il candidato di Onboarding, gli handoff di Ingestion e la lettura in UDP. In UDP segue il percorso del titolare: il RAW passa dal suo ingresso, e le due risposte di Onboarding («candidato approvato», «giro attivo») le scrive la prova, sempre positive. MCP e la verifica di Semantic su questi esempi non sono ancora coperti.

`prova mappe [COMMIT]`, a banco acceso, prova le mappe di valori contro un APISIX vero con le rotte di quel commit del Gateway. Accende un data plane privato temporaneo accanto a quello del banco, con gli stessi certificati e le stesse identità, e manda proposta, verifica, attestazione, controlli di compatibilità e installazione scritti dai moduli nell'ultimo giro di `contratti`, con codici di vario genere. Guarda nel registro degli accessi se la richiesta è arrivata al titolare. I documenti non appartengono a nessuna pratica: il titolare li rifiuta, quindi la prova riguarda solo il passaggio dal Gateway.

`verifica` genera quattro CSV con un seme nuovo (A, B, C e A con virgola e BOM) e segue soltanto `next`. Scrive un rapporto in `<dati>/verifiche` con le impronte delle immagini, il primo blocco e i rifiuti registrati dai due data plane, e lo confronta con il precedente. Termina con errore solo se non ha potuto provare. Non dichiara superato alcun percorso completo.

`catalogo` serve perché la classe della riga si sceglie solo fra quelle pubblicate, e un'installazione nuova non ne ha. Usa le API governate: propone il titolare, approva il revisore, entrambi sintetici. Poi il banco aggiorna il file di rilascio. **È un'eccezione del banco, non una procedura**: finché il prodotto non ha un percorso proprio, i passi che dipendono dal catalogo non valgono come superati. `sito` è lo stato da usare prima di una persona vera: i sette termini del sito pubblicati per adozione, quindi con l'impronta della fonte, e cinque termini nativi completi. Il resto arriva durante la pratica, come termine mancante da approvare in THS. `ontopia` pubblica come termini nativi tutto ciò che il contratto riesce a esprimere, qualunque sia il CSV; circa 160 proprietà restano senza dominio o senza tipo, quindi non somiglia al sito. Ogni chiamata riparte da un archivio Semantic vuoto. Le misure finiscono in `<dati>/sessioni/catalogo.json`.

`esame` genera CSV mai visti, con il BOM in A, e li porta con il driver dal caricamento alla visibilità. Il revisore sintetico chiede una rettifica e poi conferma. Al termine seguono due prove indipendenti dal driver: una seconda persona non deve leggere la pratica (`estraneo`) e ogni riga pubblicata deve corrispondere per intero a una riga del CSV (`righe`).

## Prove

```bash
python banco.py prova negative                 # token assente o alterato
python banco.py prova private                  # data plane privato: usi validi di Onboarding, Ingestion e UDP, e usi vietati
python banco.py prova identita                 # client IAM del profilo M8 v3 e suoi limiti
python banco.py prova contratti                # a banco acceso: risposte vere di Semantic lette dal codice di MCP
python banco.py prova strumenti                # elenco MCP con il token di una persona
python banco.py prova chiama semantic.search '{"q":"scuola"}'
python banco.py prova caricamento dati.csv     # richiesta MCP, caricamento dalla THS, profilo, `next`
python banco.py prova estraneo <profileId> <versione>   # una seconda persona non legge la pratica altrui; va fatta con la pratica ancora in bozza
python banco.py prova righe <giro>             # righe conservate da UDP a confronto con il CSV, valori riservati usciti in risposte e registri
python banco.py prova concessione /sessioni/<giro>   # lettura riservata: negata, concessa dalla THS, revocata
python banco.py prova termini "indirizzo completo"   # un termine si apre anche da un insieme pubblicato precedente
python banco.py prova attese             # da avviare accanto a `esame C`: provoca veri 503 di M8 e misura le attese di MCP
python banco.py prova cerca <IRI della classe> "colonna=testo"   # quali proprietà trova un testo
python banco.py prova adotta <classe|-> <IRI> "testo" [CLASS]   # adotta dalla scoperta, approva con un revisore sintetico e ritrova nel catalogo
python banco.py giro dati.csv umano.json registro.jsonl
```

`giro` usa l'autista in `driver/`. Un percorso fermo a un passo è un risultato del banco, non un suo errore.

## Parametri

Tutti in `banco.json`: sorgenti, porte, dominio, tenant, immagini. Per ogni modulo `rif` vale `lavoro` (albero di un repository Git, con i file nuovi), `copia` (cartella senza Git) oppure un commit. Un altro file si passa con `--config`. Il tenant è un testo breve, come nelle installazioni reali, e non un UUID: i moduli devono trattarlo come opaco.

Dati, chiavi, copie e log stanno in `dati`, fuori dal repository.

## Regole

- Nessun controllo disattivato e nessuna scrittura diretta nei database. I permessi si pubblicano con le API di Authorization, attraverso il Gateway, con il token di un amministratore.
- Nessuna configurazione dipende da un CSV. Le credenziali di servizio non contengono una fonte: in `<workload>/csv` c'è un token per scope, rinnovato a metà della durata. Un ramo API userebbe `<workload>/api`, che qui non serve.
- Un difetto di un modulo si annota, non si aggira. Una correzione provvisoria è una patch in `<dati>/correzioni/<modulo>`: `costruisci` la applica alla sola copia, la stampa e la include nell'impronta dell'immagine. Se non si applica più, la costruzione si ferma.

## Requisiti emersi per l'installazione

- L'IAM deve inviare l'intestazione `Date`, direttamente o tramite proxy. Senza, i diritti non si possono verificare e nessuna analisi parte.
- Semantic richiede `ouf.semantic.review-batch.enabled=true`.
- Il file del segreto di Semantic deve essere `root:10001`, modo 0440.
- L'identità M8 presentata ad Authorization e quella del data plane sono certificati distinti, con impronte distinte.

## Differenze dall'installazione reale

Keycloak riparte dal realm generato a ogni cambio. I client di servizio hanno gli stessi mapper, scope predefiniti e ruoli del sito, letti con lo strumento `iam` del laboratorio: il banco non aggiunge nulla ai loro token. Restano queste differenze sugli accessi:

- gli scope di ouf sono tutti opzionali, come sul sito solo dopo lo spostamento dei predefiniti;
- lo scope `ouf.analysis.mandate.revoke`, il solo che porta `ouf-identita` nell'udienza, e il claim `externalRoleRefs` delle persone esistono già: sul sito li aggiunge lo strumento `iam`;
- il token del chatbot dura un'ora, perché il driver non lo rinnova;
- alcuni scope si ottengono solo con un ruolo, per provare che cosa succede a chi non lo ha;
- il claim fisso `ouf_subject` di `ouf-mcp-server` esiste in entrambi, ma quello del banco ha un valore inventato.

`titolare` ha tutti i permessi umani tranne l'amministrazione, quindi approva anche i termini che gli mancano. `proponente` può rivedere i termini ma non approvarli. Il catalogo Semantic nasce senza pubblicazioni, si riempie con `catalogo` e usa lo snapshot OntoPiA indicato in `banco.json`.
