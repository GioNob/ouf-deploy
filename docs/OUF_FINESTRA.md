# Il cambio di generazione D-213

## Promemoria per chi decide

**La finestra completa è ancora bloccata.** Prima del cambio occorre risolvere la dipendenza tra lettura del catalogo e permessi del chatbot e qualificare il percorso riservato per amministrazione e collaudo. Non aprire al pubblico per superare questi blocchi.

Prima della finestra chiedi al gestore la distinta generata e l'esito del controllo preliminare. Se manca un materiale o un'impronta è diversa, la finestra non parte. Durante un'attesa lascia chiusi gli ingressi. Non approvare di nuovo un piano già approvato.

1. **Prima del cambio** verifica chi amministrerà i permessi, le sole aggiunte IAM, ruoli e regole CSV. Verifica anche il perimetro OntoPiA e il mirror. Se sono già approvati e le impronte coincidono, conserva le decisioni.
2. **All'avvio** autorizza la distinta sulla revisione protetta. Nei passaggi GitHub confronta l'impronta del job di revisione con quella del piano prodotto dal job precedente. Approva solo per il tuo ruolo. Le cinque banche si approvano insieme dopo la creazione del server separato.
3. **Gateway AVVIO e permessi** Dopo Onboarding controlla la scheda AVVIO. Nell’ambiente isolato l’amministratore usa il proprio accesso HUMAN. Login e callback portano alla pagina THS dei permessi. I servizi autorizzati leggono la politica attiva e comunicano tra moduli installati. Il bundle corrente non offre ancora il logout THS. Restano chiusi chatbot, metadati OAuth, altre pagine THS, proposte via MCP, discovery e dati pubblici.

   Pubblica la prima bozza mostrata da Authorization. Poi, nella pagina protetta THS, confronta proposta, versione e impronta prima di ogni conferma. La proposta successiva dipende dalla precedente.
4. **Dopo la firma R3** aspetta la chiusura del run. Il gestore installa UDP e Ingestion, verifica il catalogo e installa il chatbot. COLLAUDO è predisposto nella tabella delle rotte. Manca ancora la sua attivazione riservata per la prova. La conferma worker arriva in un run separato. Confronta l’impronta della chiusura R3. Quando il gestore segnala che la verifica è pronta, invia una sola richiesta nuova dal percorso riservato. Gli accessi ordinari restano chiusi fino alla prova riuscita.
5. **Per il CSV** Solo dopo la prova worker e la distinta approvazione di apertura, APERTO rende disponibili chatbot e THS completa agli utenti abilitati. Anche qui i dati pubblici restano chiusi. Il ritorno ripristina lo stato precedente. Controlla significati, tipi e accessi nella scheda della pratica di prova. Conferma la scheda corrente. Verifica sul lago dati, esclusioni e scarti.
6. **Prima di Internet** controlla ente, uffici, IPA, licenza, temi, limiti, frequenze e anteprima di tutti i campi. Decide il titolare nella pagina dei dati pubblicati. Puoi mantenere il servizio privato. Le copie già scaricate non si possono richiamare.
7. **Alla fine** confronta il consuntivo e la prova di ritorno. Accetta sul digest del documento solo dopo aver verificato anche gli esiti che mancano nei giornali. La generazione precedente resta intatta. Tornando indietro non vedrai le nuove scritture.

Non occorre decidere di nuovo se trasferire i vecchi dati. Le banche nascono vuote. Per i certificati basta verificare le scadenze. Il rinnovo ordinario è automatico.

[Comandi, ricevute e limiti per il gestore](OUF_FINESTRA_TECNICA.md)
