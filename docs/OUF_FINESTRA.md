# Il cambio di generazione D-213

> Per la prima macchina seguire [Installare OUF](INSTALLARE_OUF.md). Questo promemoria riguarda le decisioni durante un cambio di generazione.

## Promemoria per chi decide

Nel percorso ordinario con distinta e senza ulteriori revisioni ci sono due approvazioni GitHub, per distinta e apertura. Le decisioni applicative riguardano la pubblicazione iniziale dei permessi, la scheda dei permessi CSV, la pratica e, se richiesta, la pubblicazione su Internet. Aggiungere le conferme IAM e quelle locali richieste dall'installatore. Verificare sempre il piano corrente.

Prima della finestra chiedi al gestore la distinta generata e l'esito del controllo preliminare. Se manca un materiale o un'impronta è diversa, la finestra non parte. Durante un'attesa lascia chiusi gli ingressi. Non approvare di nuovo un piano già approvato.

1. **Prima del cambio** verifica chi amministrerà i permessi, le sole aggiunte IAM, ruoli e regole CSV. Verifica anche il perimetro OntoPiA e il mirror. Se sono già approvati e le impronte coincidono, conserva le decisioni.
2. **Dopo il deposito automatico** controlla origine, destinazione e impronte degli ZIP. Confronta revisione, impronta della distinta e scadenza UTC con la scheda GitHub. Il voto copre PostgreSQL separato, cinque banche vuote, Onboarding, Gateway privato AVVIO con la fotografia di APISIX, preparazione e verifica delle migrazioni Semantic, UDP, Ingestion e MCP. Semantic segue la stessa procedura di installazione degli altri moduli. Se qualcosa cambia, rifiuta e chiedi la correzione.
3. **Gateway AVVIO e permessi** Dopo Onboarding il gestore applica AVVIO con la stessa distinta. Se la fotografia è cambiata, il gestore si ferma prima delle scritture e ti presenta il piano Gateway separato. Verifica le differenze prima di approvarlo. Nell’ambiente isolato l’amministratore usa il proprio accesso HUMAN. Login e callback portano alla pagina THS dei permessi. I servizi autorizzati leggono la politica attiva e comunicano tra moduli installati. Il logout THS chiude la sessione locale. Restano chiusi chatbot, metadati OAuth, altre pagine THS, proposte via MCP, discovery e dati pubblici.

   Pubblica la prima bozza mostrata da Authorization. Verifica la politica attiva e fai rimuovere lo scope temporaneo.
4. **Installazione e catalogo** Attendi le ricevute di Semantic, UDP e Ingestion. Prima della lettura del catalogo, apri il collegamento della scheda unica THS. Controlla le undici voci, la revisione e l’impronta. Conferma una sola volta oppure chiedi modifiche indicando la voce. Dopo la pubblicazione e la verifica della versione 2, il gestore verifica il catalogo e installa il chatbot. Semantic prova automaticamente la ricerca nel mirror locale. Durante l’attesa il Gateway resta in AVVIO.
5. **Apertura e CSV** Quando la scheda conferma la prova riuscita, verifica l’isolamento e autorizza una volta sola il passaggio ad APERTO per chatbot e THS completa. Anche qui i dati pubblici restano chiusi. Il ritorno ripristina lo stato precedente. Controlla significati, tipi e accessi nella scheda della pratica di prova. Conferma la scheda corrente. Verifica sul lago dati, esclusioni e scarti.
6. **Prima di Internet** controlla ente, uffici, IPA, licenza, temi, limiti, frequenze e anteprima di tutti i campi. Decide il titolare nella pagina dei dati pubblicati. Puoi mantenere il servizio privato. Le copie già scaricate non si possono richiamare.
7. **Alla fine** confronta il consuntivo e la prova di ritorno. Accetta sul digest del documento solo dopo aver verificato anche gli esiti che mancano nei giornali. La generazione precedente resta intatta. Tornando indietro non vedrai le nuove scritture.

Le nuove banche nascono vuote. Verificare le scadenze dei certificati. L'ente deve fornire le nuove coppie dove ha scelto la catena propria.

[Comandi, ricevute e limiti per il gestore](OUF_FINESTRA_TECNICA.md)
