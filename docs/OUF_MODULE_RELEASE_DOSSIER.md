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
   Nel profilo privato del modulo aggiungere soltanto
   `"dossier": {"path": "<percorso assoluto>", "sha256": "<impronta dei byte>"}`.
   Modulo, passo, scadenza e valori si leggono dalla ricevuta. La ricevuta
   non è firmata: la fiducia dipende da chi consegna il file come root e
   dal profilo installato. Nessuna nuova chiave o approvazione.

## Controlli ed esiti

Il controllo sta in un punto solo, la composizione del piano, che `plan` e
`apply` eseguono in sola lettura prima di toccare un contenitore. Il
[catalogo comune](../tools/module_release/dossier.py) riconosce le voci di
visibilità, i client e i parametri open data. Le cerca nelle variabili, con
le grafie equivalenti di Spring, dentro il valore di altre variabili
(`SPRING_APPLICATION_JSON`, opzioni `-D`) e nei file aggiunti in sola lettura:
proprietà Java, YAML (anche mappe compatte), JSON, file di opzioni e nomi
di un `configtree`. JSON e YAML usano UTF-8. Per YAML si usa il lettore
PyYAML già previsto da [A2](OUF_APISIX_RUNTIME_KEY.md).

| Esito | Significato |
|---|---|
| `DOSSIER_REQUIRED` | Il delta tocca una voce sensibile e il profilo non indica la ricevuta |
| `DOSSIER_RECEIPT` | Ricevuta assente, alterata, non custodita o illeggibile |
| `DOSSIER_MODULE`, `DOSSIER_EXPIRED` | Ricevuta di un altro modulo o scaduta |
| `DOSSIER_VALUE` | Valore diverso da quello approvato, oppure rimozione di una voce sensibile |
| `DOSSIER_INVALID_UTF8` | File di configurazione con codifica UTF-8 non valida |
| `DOSSIER_YAML_INVALID` | Documento YAML illeggibile o lettore non disponibile |

L'approvazione mostra la riga `Fascicolo sha256:… passo N`. Il piano e la ricevuta
di rilascio conservano `dossierApprovalHash` e `dossierStep`. La ricevuta di
ritorno mantiene il formato precedente. Per risalire al fascicolo si legge
il piano indicato da `planSha256`. Se la ricevuta del fascicolo o il suo
riferimento cambiano fra revisione ed esecuzione, `apply` si ferma. Dopo
l'avvio di `apply` la ricevuta non serve più: una scadenza a metà non lascia
il servizio fermo al cancello.

**Limiti.** Il controllo riguarda le voci presenti nel delta. Lo stato degli
altri moduli richiede le osservazioni previste dal piano. Non segue i file già
montati prima del delta.
`module-install` crea un contenitore nuovo e non passa da qui.

**Emergenza.** Impostare esplicitamente a `false` gli interruttori da spegnere,
nello stesso posto in cui sono accesi. Il valore è `false` minuscolo, senza spazi.
Tutte le modifiche sensibili del delta devono essere spegnimenti. Rimozioni,
date e client richiedono il fascicolo. Restano le verifiche ordinarie,
compreso il confronto col valore precedente. Il ritorno al predecessore usa il
piano originale e non legge mai la ricevuta. **Non modificare il profilo prima
del ritorno**, nemmeno la voce `dossier`: la sua impronta deve coincidere con
quella del piano, come per ogni altro rilascio.

## Reinstallazione e rientro

1. Conservare revisione e profilo precedenti, chiavi, journal e ricevute.
   Concludere o far rientrare i rilasci in corso. Qualificare in isolamento
   lo spegnimento e il ritorno con ricevuta mancante e alterata.
2. Allineare produttore e riepilogo di approvazione alla stessa revisione.
   Preparare i file dei passi richiesti e il profilo privato. Verificare
   il piano di installazione con `scripts/install-ouf-a2.py`.
3. Reinstallare l'intera consegna A2 con la procedura di promozione esistente,
   inclusa la libreria `module_release`. Cambiano solo `dossier.py`, nuovo,
   e `reviewed.py`.
   Verificare inventario, import isolato e piano ordinario prima dei passi
   sensibili. Nessuna accensione è inclusa nella reinstallazione.
4. In caso di difetto sospendere gli avanzamenti. Un errore del controllo
   specifico trattiene il passo interessato. Un errore condiviso di import,
   grammatica o installazione può fermare tutti i rilasci. Usare prima il
   ritorno applicativo per le operazioni già avviate, quando disponibile.
   Per ripristinare A2 ripromuovere insieme revisione e profilo precedenti
   con un nuovo piano, preservando lo stato privato. Verificare il piano
   ordinario e mantenere sospesi i cambi sensibili fino alla correzione.
   L'esecutore precedente può far rientrare un rilascio avviato da quello nuovo,
   e viceversa, se il profilo del modulo resta identico, voce `dossier` compresa.
