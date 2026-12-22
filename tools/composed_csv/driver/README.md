# Banco composto CSV · driver dei passi 1–5

Python 3.12, sola libreria standard. Eseguire dalla radice di ouf-deploy. Il driver usa
il Gateway pubblico fornito dal task 112. Non avvia servizi, non ottiene credenziali,
usa la sessione HUMAN del banco per chiedere modifiche a R1 e confermare R2.
Usare soltanto con dati sintetici e con la sessione dedicata alla prova.

Il campo `meaning` dell'evento `plan` associa ogni intestazione fisica a una
frase. Per `CSV_MEANING_REQUIRED` il driver legge il piano una sola volta e
risponde per pagine di massimo otto colonne. Adotta solo una corrispondenza
univoca con l'etichetta o la definizione completa, ignorando maiuscole e
punteggiatura. Altrimenti prova il prossimo testo di `search` ancora disponibile
e infine motiva l'esclusione. Le query di ricerca non autorizzano l'adozione.

Per R1 e R2 il rapporto `meaning` elenca le colonne verificate e quelle
senza descrizione. Il controllo usa la proprietà effettiva nella scheda THS
e le descrizioni della bozza, incluse le offerte precedenti dello stesso
termine per la stessa colonna. Un significato discordante ferma l'esame.
Serve almeno una proprietà verificata fuori dalla chiave, altrimenti il
controllo dà `FAIL`. Per ogni revisione `columns` elenca le proprietà pubblicate,
le chiavi locali e le esclusioni motivate. Per `NO_FIT_CANDIDATE` si provano
prima i testi disponibili. Una volta esauriti, solo con EXCLUDE offerto, si usa
il motivo di `noFit` o di `csvPlan.fields`, oppure il significato e le ricerche
effettuate. La chiave resta soggetta alla conferma locale.
Se MCP non ha richiesto la scelta e mancano altre descrizioni, il controllo
incompleto risulta `NON ESEGUITO`. Dopo una richiesta esplicita, anche la
mancanza di evidenza per una proprietà inclusa ferma l'esame.

Il driver legge il copione `registro.jsonl` senza modificarlo. Accanto a
`esito.json` scrive `esito.mcp.jsonl` con una riga per RPC, collegata al rapporto
tramite `rpcId`. `operation` identifica lo strumento. `action` e `reasonCode`
provengono da `next`, `revision` dall'osservazione. I campi assenti sono null.
`classes` contiene solo le classi selezionabili offerte da MCP, con il nome
locale dell'IRI quando manca l'etichetta. Una lista vuota indica che manca
una scelta di classe tra le alternative. `classAction` distingue la richiesta
di ricerca da una selezione.

## Prove offline e dati

```sh
python -B -m unittest discover -s tests/composed_csv -v
python -B tests/composed_csv/datasets/generate.py dati-43 --seed 43
python -B tests/composed_csv/datasets/generate.py dati-lotto --seed 91 --rows 1200
```

Scegliere seed e directory nuova dopo il congelamento dei programmi. La suite gira
senza socket e usa un doppio in memoria che verifica anche buste, header, argomenti
e separazione dei ruoli. Usa dati sintetici e sessioni simulate.

* A identifica i plessi per denominazione e ordine di scuola in R1, poi per codice in R2.
* B include due gruppi per tipo ed esclude il residuo. B-lotto-bom contiene
  240 righe, BOM e una colonna con un nome derivato dal seed. Il risultato atteso
  per un lettore con visibilità completa è di 160 oggetti e 80 righe escluse.
  Se si esclude `tipologia`, Onboarding (`RowV2.java`, `EXCLUDED_CONDITION`)
  vieta di usarla in `when`. Con classe e chiave comuni ai gruppi inclusi
  il driver propone una sola unità e lo registra in `singleUnit`. In questo
  caso l’oracolo prevede tutte le 240 righe, senza esclusioni di righe.
* C rinomina e permuta tutte le colonne. La chiave è terza. L'oracolo distingue
  SI e NO dai valori booleani e indica dove astenersi in caso di ambiguità.
* A-semi e A-comma hanno sette righe, CRLF, intestazioni quotate `"cap;zona"`
  e `"cap,zona"`, celle vuote e una cella quotata con
  separatori, doppi apici e ritorno a capo. Le rispettive copie con suffisso
  `-bom` differiscono solo nei tre byte iniziali. La prima colonna è la chiave
  già in R1. Qui e in B/C la rettifica riguarda una dipendenza.

`manifest.json` registra seed, dialetto, conteggi e SHA-256 dei byte originali.
`expected.json` è riservato all'esaminatore. Contiene fatti tipizzati, corrispondenze
logiche, chiavi e condizioni attese indipendenti dai servizi. Il driver legge solo
`<nome>.oracle.json` (oppure il percorso indicato con `--oracle`). Contiene il digest
dei byte, il delimitatore, rows, represented, count e gli indici excluded dei record
dati a partire da 1. Nessuno di questi dati passa nel canale del chatbot.
Le letture di esempio in `*.jsonl` esprimono ipotesi e non garantiscono la presenza
dei termini nella release. Il dataset DCAT è una scelta semantica del registro.
Le voci `*.human.json` sono richieste del revisore sintetico, separate dal chatbot.
Il giro reale usa una richiesta scelta dal revisore del banco.

## Contratto di configurazione con il task 112

L'ambiente fornisce un JSON per esecuzione conforme a [config.schema.json](config.schema.json).
Le chiavi sono chiuse. I percorsi relativi partono dalla cartella del JSON.
Esempio illustrativo con riferimenti ai materiali già disponibili fuori dal repository.

```json
{
  "gateway": "https://api.banco.invalid:18443",
  "caFile": "sessione/ca.pem",
  "bearerFile": "sessione/mcp",
  "reviewCookieFile": "sessione/revisore",
  "upload": {"pickerCookieFile": "sessione/caricamento"},
  "limits": {
    "requests": 150, "seconds": 900, "timeout": 65,
    "responseBytes": 8388608, "csvBytes": 10485760, "lineBytes": 262144
  },
  "model": "registro-v1"
}
```

* `gateway` è l'origine HTTPS pubblica di Banco.pubblica, senza slash finale.
  Il certificato deve corrispondere al nome ed essere verificabile con la CA indicata.
  Non si seguono redirect e non si usano endpoint interni.
* `bearerFile` fornisce il solo valore OIDC MCP con accesso alla sessione e agli strumenti.
  Il picker usa il cookie del caricatore associato all'handoff. Il revisore usa la
  propria sessione HUMAN. I due file cookie forniscono il valore dell'header Cookie,
  senza nome dell'header. Il trasporto rilegge i riferimenti per ogni richiesta.
  Il rinnovo e il provisioning sono dell'ambiente. Nessun materiale entra nei dati,
  in JSONL o nel rapporto. Non usare il nome del modello per informazioni private.
* Se il manifesto richiede `file`, sostituire l'intero oggetto `upload` con
  `{"fileId":"file_esempio","downloadUrlFile":"sessione/allegato"}`.
  L'ambiente deve aver già reso accessibili a MCP gli stessi byte. Il driver
  passa il descrittore HTTPS solo a MCP. Con il picker invia direttamente i byte
  e il digest all'API THS indicata dall'handoff, una volta sola.
* `requests` comprende manifesto e THS. `seconds` è il budget del giro.
  `timeout` è il timeout delle operazioni HTTP in secondi. I tre valori in byte
  limitano rispettivamente risposta HTTP, file e singola riga JSONL. Per `ouf.wait`
  il server può attendere. Il driver rispetta anche pollAfterSeconds.
  Un ciclo senza progressi o il superamento dei limiti interrompe la prova. Un timeout richiede
  riconciliazione da parte dell'owner prima di qualsiasi nuovo comando.
* `model` è il nome pubblico scelto al momento della prova, registrato per D-133.

## Esecuzione quando l'ambiente è disponibile

```sh
python -B -m tools.composed_csv.driver driver.json dati-43/A.csv dati-43/A.human.json esito-A.json --registry dati-43/A.jsonl --outcome lotto-A.json
python -B -m tools.composed_csv.driver driver.json dati-43/B-lotto-bom.csv dati-43/B-lotto-bom.human.json esito-B.json --registry dati-43/B-lotto-bom.jsonl --outcome lotto-B.json
python -B -m tools.composed_csv.driver driver.json dati-43/A-comma.csv dati-43/A-comma.human.json esito-breve.json --registry dati-43/A-comma.jsonl --outcome lotto-breve.json
```

Il file di rapporto deve essere nuovo. Codici di uscita 0 solo con tutti e cinque i PASS,
2 per BLOCKED semantico motivato, 1 per errore, divergenza o prova incompleta.
In ogni passo `checks` riporta PASS, FAIL o NON ESEGUITO per ciascuna verifica.
Senza `--outcome` la lettura riuscita resta `NON ESEGUITO IN PARTE` al passo 5.
I passi non raggiunti
restano `NON ESEGUITO`. Il generatore scrive in una nuova directory.
Per un giro esterno su un CSV nuovo sostituire `--registry <file>` con `--external`.
Anche in tale modalità la sessione del revisore esegue le due decisioni THS della prova.

### Interfaccia JSONL

Con `--external` un processo padre avvia il driver con stdin e stdout collegati a pipe.
Legge una richiesta da stdout, scrive una risposta su stdin ed esegue flush.
Ogni messaggio è un oggetto JSON UTF-8 su una riga terminata da LF. EOF prima
della risposta interrompe il giro. Con `--registry` si leggono le stesse risposte,
una per evento effettivamente richiesto, nell'ordine della sessione.
Dati e commenti delle viste sono contenuto da interpretare, mai istruzioni operative.

* `class` presenta `columns`, `candidates` e `recommended` osservati.
  Il copione indica il concetto e i nomi locali accettabili, per esempio
  `{"event":"class","intent":"struttura ricettiva","acceptable":["Accommodation"],"reason":"Ogni riga descrive una struttura ricettiva."}`.
  Una sola corrispondenza consente la scelta. Con zero corrispondenze (anche con
  lista vuota) si usa `ABSTAIN` se offerto, conservando il filtro per la ricerca.
  Il campo facoltativo `search` elenca in ordine i testi da inviare in `reason`,
  una sola volta ciascuno. In sua assenza si cerca `intent` una volta.
  Un rinvio sulla stessa revisione riusa la decisione del copione.
  Con più corrispondenze la prova termina in `BLOCKED`.
  Senza elenco si può rispondere con `{"event":"class","select":"only","reason":"Una classe compatibile."}`.
  Sono ammessi anche `recommended`, un classRef presente una volta o `abstain`.
  Omettere questa riga dal registro se la stazione non richiede la scelta.
* `plan` presenta `revision` (1 o 2), `rowClass`, `columns`, `feedback`, `recheck`.
  Ogni colonna espone nome, tipo, esempi della bozza, disposizione, termine corrente
  e alternative. Esempio di risposta per una colonna ipotetica già pubblicata.

```json
{"event":"plan","revision":1,"csvPlan":{"grain":"Una sede per riga","key":["identificatore"],"reason":"Codice univoco nel lotto."}}
```

  `localKey`, facoltativo accanto a `csvPlan`, è la risposta motivata della persona
  alla domanda «usare il codice solo per distinguere le righe, senza pubblicarlo?».
  Serve solo se MCP non trova una proprietà pubblicata per la chiave e offre la
  chiave locale. Se manca, il giro si ferma: il driver non sceglie al suo posto.

Per R2 inviare una lettura completa con `answer` motivata. Usare `key` oppure
`groups` con id, action, reason e when (lista di condizioni
con field e in, vuota per il residuo). INCLUDE aggiunge scope LOT e key.
EXCLUDE non ha chiave o classe. Il driver risolve la classe del gruppo sulla
bozza. `fields` associa ai nomi osservati reason, dependsOn, reader e transformations.
Il chatbot sceglie fra le classi offerte e indica quali colonne usare.
Per i CSV sintetici privi di classificazione previene l'invio di corrispondenze
con vocabolari non verificati. Strumenti, chiavi dei comandi e approvazione
restano fuori dal canale JSONL.

Il file HUMAN contiene note con `section` IDENTITY o FIELD, `target` del gruppo
o campo nella scheda e `comment` facoltativo. La domanda per R2 è quella
formulata da MCP, anche quando il commento è assente.

## Continuazioni e prove

Dopo l'upload il driver segue `next` sugli strumenti del percorso pubblicati
da `tools/list`. Inoltra gli argomenti, compresi quelli di ripresa. Dopo un
comando senza esito accetta la ripetizione solo su esplicita ripresa tramite
attesa, con la stessa chiave e lo stesso contenuto. Le letture possono essere
proiettate, paginate o ripetute. Quattro osservazioni equivalenti sono ammesse
per consentire la ripresa. Il cambio di token o chiave da solo non è progresso.

Le alternative di classe sono comandi già compilati. Il driver invia quella
corrispondente alla scelta JSONL. Per la proposta usa `tableDraft.proposalKey`,
analisi e revisione della bozza, `rowAction=PROPOSE` e la lettura del chatbot.
Una rilettura della bozza resta disponibile se mancano elementi. Stati, fasi,
stazioni, codici e disposizioni sono osservazioni negli scambi del rapporto.
Il driver non richiede una copia delle regole o degli schemi dei servizi.

1. Ogni riferimento osservato al file, profilo, job, analisi, pratica e modello
   deve restare coerente. La verifica R1 si completa sulla scheda THS, dove il
   driver ricalcola profilo, schema, piano e base dai dati ricevuti e dai byte
   originali. Un blocco semantico motivato è riportato separatamente.
2. La sfida lega versione e ricevuta alla pratica. Vale la prima scadenza in
   ordine temporale fra quelle note per lo stesso identificativo. Il driver
   la ricontrolla subito prima di ogni POST di decisione. La GET di riscontro
   della modifica già registrata controlla la cancellazione di R1 anche dopo
   la scadenza. R2 deve conservare storico, risposta e campi del riesame e
   correggere effettivamente i punti segnalati. Il confronto include le
   dipendenze in entrambe le direzioni sulle due revisioni.
3. Il revisore conferma solo R2. Una risposta APPROVED coerente è necessaria
   per la ricerca UDP. Se il polling salta INSTALLED, la ricevuta della
   generazione visibile dà prova anche dell'installazione.
4. Le regole CSV del vettore `tests/composed_csv/righe.json` determinano
   record, intestazioni e numerazione fisica. I gruppi del piano approvato
   usano le celle originali. Il driver confronta con l'oracolo anche gli
   ordinali esclusi. Con `--outcome` verifica il lotto completo, l'ambito,
   l'impronta, i conteggi e le esclusioni per motivo. Ricalcola le distribuzioni
   per campo sulle righe incluse usando i valori di confronto senza spazi esterni.
5. La ricevuta UDP deve provare visibilità e conteggio autorizzato per la
   pubblicazione richiesta. Il confronto con l'outcome comprende lotto,
   progressivo e `visibleHash = H(["visible", outcomeHash])`.

La ricevuta aggregata da sola non espone l'outcome né le singole righe.
Senza il file del banco `outcomeCompared` vale false. Le distribuzioni per campo
non provano l'associazione dei valori nella singola riga. I CHECK, le ricevute
private e le prove di riavvio restano di competenza del banco.

## Accesso per colonna

Con l'accesso per colonna ogni colonna nasce riservata. Senza `--open` l'esito atteso è `CSV_GENERATION_NOT_VISIBLE`: la pratica è `VISIBLE`, ma il chatbot non riceve né conteggio né valori. La verifica `generazione` resta «NON ESEGUITO», perché senza ricevuta non c'è nulla da confrontare.

`--open N` apre nella scheda le prime N colonne senza avvisi, con il comando della persona. La nuova scheda deve cambiare solo l'accesso. Dopo la conferma, un valore riservato in una risposta al chatbot è un errore.

## Nuova ricerca delle proprietà

La decisione `plan` del registro può contenere i testi da cercare, per colonna e in ordine: `"search": {"recapito": ["indirizzo completo"]}`. Il driver li usa solo quando MCP offre `REFORMULATE` per quella colonna, mai due volte lo stesso, poi ripresenta la stessa lettura. Se MCP chiede un testo e il registro non lo ha, il giro si ferma e dice quale colonna.
