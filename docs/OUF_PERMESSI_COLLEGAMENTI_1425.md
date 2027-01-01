# Task 1425 · Permessi dei collegamenti fra elenchi

1 gennaio 2027 · D-245 · Verifica offline su `ouf-deploy` da `db99f633`.

Il titolare riceve il diritto di leggere una relazione riservata e di cercarla dalla chat. Il responsabile dei riferimenti riceve la lettura necessaria alla pagina dei dubbi. Restano chiusi i valori riservati, anche quando si tratta della chiave. La decisione di un dubbio richiede ancora il permesso sul singolo gruppo previsto dal task 1336.

## Controlli lungo il percorso

T e R sono persone con il ruolo esterno di `titolare` e `riferimenti`. T comprende `openData` e `recuperoFile`, già associati allo stesso ruolo IAM. O, U e I sono i servizi Onboarding, UDP e Ingestion. La colonna capacità indica anche lo scope OAuth richiesto, identico al nome della capacità. I comandi usano `COMMAND`, le letture `READ` e la ricerca `SEARCH`. Il trattino indica un attributo assente nella richiesta. In particolare il dettaglio assente non richiede una concessione operativa. Tutti i controlli si svolgono nel tenant del piano.

| Passo e richiedente | Attore e canale | Capacità e scope | Risorsa | Etichetta | Dettaglio | Concessione o condizione |
|---|---|---|---|---|---|---|
| Elenchi pubblicati, domande, ripresa. O, `RowCsvPractice.referenceCard` | T · THS | `ouf.managed-source.onboarding.read` | `source` | — | — | T generica, stessa persona proprietaria, pratica valida e mandato attivo |
| Domande, preparazione e anteprima. O e U, `ReferenceApi` | T · THS, prova firmata per U | `ouf.managed-source.onboarding.review.prepare` | `source` | — | — | T generica, ricontrollata sul CSV |
| Richiesta delle chiavi e anteprima. O, Gateway, U | O · servizio | `ouf.udp.onboarding.references.preview` | `source` | — | — | `csv-execution-v2` per O, CSV APPROVED |
| Chiave offerta e sue dipendenze. U, `ReferenceKeys` | T · THS | `urban.object.read` | `object` | OPEN | — | T generica. Una chiave RESTRICTED resta esclusa |
| Chiavi con relazione indicata, anteprima e installazione. U, `authorizedRow` e `authorizedTargets` | T · THS | `urban.relationship.read` | `relationship` | RESTRICTED | — | Nuova T, anche per la preparazione di FOLLOW_COLUMNS |
| Candidati e lettura puntuale. O, `RowControlGateway` | O · servizio | `ouf.semantic.reference-definition.read` | `source` | — | — | `csv-execution-v2` per O |
| Candidati, revisioni, prove e definizione. Semantic, `ReferenceDefinitionApi` | O · servizio | `ouf.semantic.reference-definition.read` | `semantic.reference-definition` | — | — | Base O con modulo SEMANTIC |
| Creazione e validazione della proposta. O, `ReferencePreparation` e Semantic, `ProposalCommandApi` | T · THS | `ouf.semantic.propose`, `ouf.semantic.review.prepare` | `capability` in O, `semantic.proposalcommand` in Semantic | — | — | T generiche |
| Rilettura e richiesta di approvazione, anche alla ripresa | T · THS | `ouf.semantic.proposal.read`, `ouf.semantic.approval.request` | `capability`, `semantic.proposalcommand` | — | — | T generiche |
| Scheda, approvazione e pubblicazione. O e `SemanticTrustedHumanApi` | T · THS | `ouf.semantic.review`, `ouf.semantic.approve`, `ouf.semantic.publish` | `capability` | — | — | T generiche, decisione umana |
| Conferma, riconciliazione, revoca della regola e nuova consegna. O, `referenceAuthority` e U, `ReferenceApi` | T · THS, prova firmata per U | `ouf.onboarding.configuration.write` | `source` | — | — | `openData` associato a T, oltre a read e prepare |
| Invio INSTALL o REVOKE e ricerca della ricevuta. O, Gateway, U | O · servizio | `ouf.udp.onboarding.references.write` | `source` | — | — | `csv-execution-v2` per O. Il lookup richiede il servizio, senza nuova decisione umana |
| Controllo della definizione prima di anteprima, installazione e attivazione. U, `LotReferenceFeed` e `LotReferenceInstallation` | U · servizio | `ouf.semantic.reference-definition.read` | `semantic.reference-definition` | — | — | Concessione stabile U, modulo SEMANTIC |
| Indice, rilettura delle generazioni e accesso ai lotti OWNER. U, `LotServing.live` | U · servizio | `ouf.onboarding.configuration.read` | `published-configuration` | — | — | `mappingReader` richiede il membro esatto della regola CSV per U. L’indice non conferisce accesso alle righe |
| Ingresso della chat e inoltro. MCP, Gateway `mcp-related-search` e U, `ObjectSearchReceiptFilter` | T · chat | `urban.object.related_search` | `capability` | — | — | T generica. Anche `mcp.connect` al trasporto, identità MCP ammessa e ricevuta HUMAN |
| Partenza, arrivo e proprietà da cui dipendono. U, `RelatedSearchService` e `LotReferenceReader` | T · chat | `urban.object.read` | `object` | OPEN | — | T generica, sui due capi in entrambi i versi. RESTRICTED negato |
| Andata, ritorno e pagine. U, `RelatedLinks` e `LotServing.endpoint` | T · chat | `urban.object.related_search` | `relationship` | RESTRICTED | — | Nuova T su entrambi i capi |
| Stesse ricerche, FOLLOW_COLUMNS | T · chat | `urban.object.related_search` | `relationship` | OPEN | — | T generica se le colonne lo consentono. Restano i vincoli di eventuali mappature locali |
| Pagina dei dubbi. O, Gateway e U, `ReferenceDoubts` | R · THS | `reference.doubt.read` | `source` | — | — | R generica, per ogni sorgente e regola |
| Riga e alternative del dubbio. U, `LotReferenceReader.doubts` | R · THS | `urban.object.read` | `object` | OPEN | — | R generica, chiavi e colonne leggibili da entrambi i lati |
| Relazione del dubbio. U, `LotServing.endpoint` | R · THS | `urban.relationship.read` | `relationship` | RESTRICTED oppure OPEN | — | Nuova R per RESTRICTED, generica per OPEN. Nessuna ricerca in chat per R |
| Decisione del dubbio. O, Gateway e U | R · THS | `reference.doubt.read`, `reference.doubt.decide` | `source` | — | — | R generiche, con nuova verifica dei requisiti di lettura |
| Autorizzazione finale e prima del commit. U, `ReferenceDoubts.scoped` | R · THS | `authority.override` | `LOT_REFERENCE_DECISION` | — | — | Solo scope THS. Manca il conferimento puntuale sul gruppo, diniego previsto |
| Diagnostica grezza. U, `LotReferenceReader.readable` | Nessuna richiesta nella revisione | `lineage.raw.read` | `object` | RESTRICTED | — | Esclusa. `reviewing=true` evita il ramo diagnostico |
| Altra pagina, risoluzione di identità | Operatore · THS | `resolution.issue.read` | `resolution-issues` | RESTRICTED | TENANT_OPERATIONAL | Combinazione di controllo del ruolo operatore. Il percorso 3f non usa questa capacità |
| Revoca del ruolo, token nuovo. MCP | Ex T · chat | `urban.object.related_search` | `capability` | — | — | Nessuna concessione applicabile. Il pilota conserva l’accesso |
| Secondo invio, confronto e differenze. O e U, `CsvVersionApi` e `CsvDifferences` | O · servizio, T · THS | `ouf.udp.mapping.check` per O, `ouf.managed-source.onboarding.review.prepare` e `urban.object.read` per T | `source`, `object` | —, OPEN | — | Regola CSV O, letture T sulle righe precedenti, stessi controlli della pratica |
| Elenchi del confronto. U, `CsvVersionApi` | I · servizio | `udp.candidate.write` | `ingestion-intake` | — | — | Base I con modulo UDP, `mappingReader` anche per I |
| Candidato e conferma del lotto successivo. O e U | U, I · servizio | `ouf.onboarding.lot-candidate.read` | `source` | — | — | Regola CSV dei due lettori |
| Installazione e ricevute del lotto. U, `LotControl` e `LotCompatibility` | O · servizio | `ouf.udp.lot.onboarding.install`, `ouf.udp.lot.onboarding.installed.read`, `ouf.udp.lot.onboarding.head.read` | `source` | — | — | Regola CSV O |
| Decisioni e ritiri del lotto. U, `LotControl` | O · servizio | `ouf.udp.onboarding.decisions.write`, `ouf.udp.onboarding.withdrawals.write` | `source` | — | — | Regola CSV O. La revoca del collegamento usa invece references.write |

## Perché due gruppi interni

`AuthorizationPolicy.java:175–203` controlla scope, attore, tenant, selettori e finestra di validità. Con un’etichetta riservata richiede anche il consenso esplicito su quella etichetta. Una concessione con `allowedDataLabels` non vale per l’ammissione senza etichetta. Per questo le tre concessioni si aggiungono alle generiche.

`OufRoleCatalogue.java:31–32,53–68` rifiuta una capacità ripetuta nel medesimo ruolo interno. L’ID dipende da tenant, assegnazione e capacità. `titolare.collegamenti` e `riferimenti.collegamenti` hanno ciascuno la propria assegnazione e riusano il riferimento IAM, il tenant e la durata del ruolo di partenza. Nessun nuovo utente o ruolo IAM. Rimangono una scheda e 12 voci. I tre permessi richiedono `resourceType=relationship` e la sola etichetta RESTRICTED, con `references` accesa.

Il catalogo degli attributi di Onboarding dichiara `dataAccessLabel` per `urban.relationship.read`. Manca la voce `urban.object.related_search`. `PermissionConstraintCatalogue.java:66–76,119–139` classifica quest’ultimo vincolo come avviso `UNVERIFIABLE`. UDP passa effettivamente l’etichetta in `LotServing.java:1129–1156`. La scheda non dovrebbe essere rifiutata per questo avviso. Da confermare in THS.

`authorization_step` confronta tutte le concessioni per ID e il catalogo completo. La continuità e il collaudo contano una volta la coppia ruolo esterno e capacità. Il controllo delle pagine esamina ora sia i permessi generici sia quelli etichettati, anche sulla versione pubblicata. La matrice dei ruoli di `tools/collaudo` rimane invariata.

## Limite sulla decisione dei dubbi

`ReferenceDoubts.java:259–278,330` richiede l’ID del gruppo e tutti e quattro gli attributi `sourceRef`, `ruleId`, `version` e `groupHash`. Questi dati esistono soltanto dopo la formazione del dubbio. Nel piano di prima installazione `authority.override` è uno scope di trasporto THS. Manca nel catalogo delle capacità attive e nelle concessioni. La prima installazione non pubblica un’autorizzazione generale e non crea una decisione per conto della persona. Con il solo ruolo R la lettura è prevista, la decisione resta bloccata. La prova conserva il 403 atteso e segnala `IN_ATTESA_PERMESSO_GRUPPO_1336`. Per provare il successo serve il conferimento sul gruppo corrente e la sua verifica in UDP.

## Prove e riscontro sulla macchina

Le dieci suite hanno eseguito 449 prove, con 441 superate, 8 saltate e nessun errore. Sei richiedono PostgreSQL o inventari SQL e due richiedono permessi POSIX o Linux. Il validatore Go di MCP ha accettato 288 chiamate sintetiche. Nessuna chiamata alla rete o a Docker.

Suite eseguite con `python -B -m unittest` e i checkout locali di Onboarding, Gateway, MCP, UDP e Semantic

~~~text
test_site_authorization test_site_access test_collaudo test_collaudo_human
test_collaudo_accessi test_collaudo_prova test_d213_pipeline
test_prova_generale test_prova_percorso test_prova_sentinelle
~~~

`tests/test_site_authorization.py` verifica il catalogo, gli ID e le assegnazioni. `test_bootstrap` compila il piano con i file di Onboarding, MCP e Gateway e confronta gli insiemi esatti dei beneficiari per le risorse della tabella. Verifica anche il diniego su oggetti riservati, altre etichette e dettagli operativi, e la perdita di una singola concessione. È una verifica Python della regola applicabile al piano, senza avviare i moduli Java.

Nel viaggio `collegamenti` la regola deve essere DELIVERED, poi ACTIVE con visibilità RESTRICTED e indici di entrambe le generazioni. Fra i nove utenti temporanei unicamente il titolare deve vedere lo stesso ID del pilota e una sola destinazione in ciascun verso. Gli altri otto non devono ricevere risultati. Dopo la revoca il nuovo token deve essere respinto e il pilota deve conservare lo stesso collegamento. Restano i controlli su cursori, due alternative ambigue, rottura e ricomposizione cambiando prima A oppure prima B. La chiave materiale di B rimane OPEN anche alla seconda consegna.

Sul banco verificare la conferma della scheda e l’avviso, le proposte, l’anteprima, la consegna, i due ordini, le pagine e le revoche. Verificare anche FOLLOW_COLUMNS in un caso distinto, compresa la chiusura di una delle due colonne. La prova generale automatica continua a richiedere il caso riservato. Nessuna installazione o modifica dei cinque moduli congelati.
