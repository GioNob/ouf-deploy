# Banco D-158

Eseguire da tools/composed_csv con Python 3.12, PyYAML, cryptography, jsonschema e Node.
Il primo comando usa directory temporanee e il generatore Python del Gateway.
Gli altri comandi richiedono Docker.

~~~powershell
python -B banco.py --config vocabolari/banco.json contratti
python -B banco.py --config vocabolari/banco.json costruisci
python -B banco.py --config vocabolari/banco.json accendi
python -B banco.py --config vocabolari/banco.json esame V W
python -B banco.py --config vocabolari/banco.json spegni
~~~

Il progetto ouf-banco-vocabolari usa le porte 38443 e 38446. I limiti di memoria
sono quelli di compose.yaml. L'overlay aggiunge il volume indice di UDP e passa
i PEM al solo Gateway privato, che riceve gli scambi su scambio.banco.test:19443. I sei sorgenti sono copie degli alberi di lavoro
al momento della costruzione, incluse le modifiche locali di MCP. Ripetere
contratti in caso di variazioni. Le prove offline verificano i vettori congelati
e il binding delle rotte. Non eseguono i runtime Java e Go.

La prima accensione prepara il mirror sotto _corsie/banco-vocabolari/ontopia,
propone e conferma i permessi, poi adotta classe e proprietà dal mirror con la
strada del chatbot e la revisione in THS. L'ordine conta: senza i permessi
Semantic non può notificare il catalogo. Schema e
concetti SKOS sono nel mirror indicizzato da Semantic. Il prefisso BancoSintetico
e la versione del mirror sono locali alla prova. Nessuna risorsa è prelevata da
OntoPiA. Il CSV usa una chiave pubblicata e lettori testuali. I lettori misti
restano spenti perché OPEN non ammette readerProofsContract. Nessuna fonte
API è configurata per SNAPSHOT o FIRST_LOT.

Le sessioni sono in _corsie/banco-vocabolari/sessioni. Il driver controlla i
messaggi MCP e le viste delle decisioni. Per V l'amministratore sintetico
propone e conferma in THS i grant dei due lettori sui riferimenti della scheda.
La query su Semantic legge solo il digest dell'evidenza collegata alla ricevuta.
Gli ID degli oggetti provengono dalla vista UDP della pubblicazione. Le 24 coppie
denominazione ed etichetta devono arrivare dalla GET autenticata del titolare.
Un IRI al posto dell'etichetta fa fallire la prova. Il banco non lo traduce.

Per W occorrono 23 righe risolte, una irrisolta, il messaggio di copertura
parziale e una scheda THS valida. Il driver lascia la decisione aperta.
L'esame riconosce soltanto questo blocco atteso. Ogni altro blocco resta un errore.

Una seconda accensione sugli stessi dati cambia il catalogo delle ricerche. Se
Semantic registra SEM_DISCOVERY_FRAME_NOT_DRAINED usare il comando
frame-ripara. Una migrazione modificata richiede spegni --tutto e una nuova
accensione, perché i dati esistenti conservano l'impronta precedente.
