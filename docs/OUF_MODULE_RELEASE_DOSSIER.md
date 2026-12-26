# Task 586 · Fascicolo per le variazioni di configurazione

Scheda di rilascio separata, da completare prima dell'accensione. Stato del
26 dicembre 2026 limitato al codice e alle prove locali con dati sintetici.

## Preparare un passo

1. Nel fascicolo [dei profili di riga](OUF_ROW_MODEL_PROFILES.md) includere
   `approved.releaseStep` con `module`, `step` ed `expiresAt` prima di calcolare
   l'impronta di approvazione. La scadenza è un istante ISO 8601 con fuso.
   Il passo, numerato da 1, indica la posizione in `forward` del
   [piano dei rilasci](../releases/row-model-plan.json). Per Onboarding
   vale la voce comune `onboarding-authorization`. Le sequenze di accensione
   di visibilità e open data restano quelle verificate dal fascicolo.
2. Nella preparazione privata eseguire
   `python -B -m tools.row_model_profiles integrated <fascicolo> --approval-hash <impronta> --receipt <file-nuovo>`.
   Solo dopo tutti i confronti, il comando crea un file privato esclusivo
   `ouf.row-model.release-step.v1`. I valori provengono dai parametri e
   dalla visibilità approvati, con la proiezione open data quando presente.
   Senza richiesta di ricevuta il comando continua a funzionare anche con
   fascicoli privi di `releaseStep`.
3. Consegnare il file nella stessa custodia degli altri file approvati
   di A2, con proprietario root, permessi 0600 e antenati protetti.
   Nel profilo privato del modulo copiare dalla ricevuta `approvalHash`,
   `module`, `step` e l'intero oggetto `expected` sotto `dossier`. Aggiungere
   `dossier.receipt` con `path` assoluto e `sha256` dei byte del file
   (64 cifre esadecimali minuscole). Conservare il file fuori dai bind,
   dall'inbox e dai journal. La fiducia nella provenienza dipende dalla
   consegna controllata e dal profilo installato. Nessuna nuova chiave,
   firma o approvazione per le verifiche di sola lettura.

## Controlli ed esiti

Il [catalogo comune](../tools/module_release/dossier.py) riconosce le 16 voci
di visibilità, i client e i parametri open data delle proiezioni. Confronta
le grafie equivalenti nelle variabili, nelle proprietà Java dei nuovi bind
in sola lettura e in `SPRING_APPLICATION_JSON`. Il lettore dei bind usa lo
stesso descrittore del controllo di custodia e impronta, anche senza estensione.
Ogni valore sensibile modificato deve coincidere con il valore previsto.
Il controllo riguarda il delta e le prove approvate. Lo stato corrente delle
altre repliche richiede le osservazioni operative previste dal piano.

In avanzamento A2 confronta la ricevuta privata con il profilo e verifica la
scadenza, anche per ripresa e migrazione. L'approvazione del piano mostra
`dossierApprovalHash` e `dossierStep`. Le ricevute del rilascio li conservano.
I valori e i percorsi restano privati. Un esito `DOSSIER_*` richiede di
riconciliare passo, profilo e file prima di avanzare.

**Emergenza.** Impostare esplicitamente a `false` gli interruttori da spegnere.
Tutte le modifiche sensibili del delta devono essere spegnimenti. Rimozioni,
date e client richiedono il fascicolo. Restano le verifiche ordinarie,
compreso il confronto col valore precedente. Per il ritorno usare il piano
originale e la procedura di rollback A2. Anche senza file o con `dossier`
illeggibile, restano vincolati profilo operativo, delta, identità, journal,
compatibilità della migrazione e readiness del predecessore.

## Reinstallazione e rientro

1. Conservare revisione e profilo precedenti, chiavi, journal e ricevute.
   Concludere o far rientrare i rilasci in corso. Qualificare in isolamento
   lo spegnimento e il ritorno con ricevuta mancante e alterata.
2. Allineare produttore e riepilogo di approvazione alla stessa revisione.
   Preparare i file dei passi richiesti e il profilo privato. Verificare
   il piano di installazione con `scripts/install-ouf-a2.py`.
3. Reinstallare l'intera consegna A2 con la procedura di promozione esistente,
   incluse le librerie `module_release`, `module_operation` e `store`.
   Verificare inventario, import isolato e piano ordinario prima dei passi
   sensibili. Nessuna accensione è inclusa nella reinstallazione.
4. In caso di difetto sospendere gli avanzamenti. Un errore del controllo
   specifico trattiene il passo interessato. Un errore condiviso di import,
   grammatica o installazione può fermare tutti i rilasci. Usare prima il
   ritorno applicativo per le operazioni già avviate, quando disponibile.
   Per ripristinare A2 ripromuovere insieme revisione e profilo precedenti
   con un nuovo piano, preservando lo stato privato. Verificare il piano
   ordinario e mantenere sospesi i cambi sensibili fino alla correzione.
