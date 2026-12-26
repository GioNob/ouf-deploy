# Parametri open data prima dell’installazione

Fonti locali lette il 26 dicembre 2026. Per UDP (551) fanno fede
`application.yml`, `OpenDataConfig.problem/plain/label`, il costruttore
di `OpenDataSignals` e `OpenDataState.enabled`. Per Gateway (561)
sono stati letti `release_family_open_data.public_route`,
`gateway_release_bundle.placeholder_type` e `lua/open_data.lua`.
Per MCP (562) il riferimento è `internal/analysis/csv_open_data.go`.

## UDP

Ometto il prefisso `ouf.udp.open-data.`. La colonna serie riporta i valori
del modulo. «Sì» indica che deve esserci un valore effettivo per pubblicare.
Un controllo fallito in Config disabilita la funzione, State verifica anche
i requisiti operativi. I testi devono contenere caratteri diversi dagli
spazi e rispettare i caratteri XML, compresi tabulazione, LF e CR.

| Parametro | Formato | Obbligatorio | Serie UDP | Controllo |
|---|---|---|---|---|
| enabled | booleano | no | false | abilita il controllo Config |
| public-base-url | HTTPS con host | sì | assente | URI normalizzato senza utente, query o frammento |
| organization, ipa | testi | sì | assenti | Config, entrambi non vuoti |
| offices | mappa | sì | vuota | almeno una chiave ASCII alfanumerica con trattini, underscore e punti non iniziali |
| offices.*.name, email | testo e casella | sì | assenti | nome valido, parte locale ASCII e dominio con punto |
| title, description | testi | sì | Catalogo dei dati aperti / Tabelle pubblicate in formato aperto | Config, entrambi non vuoti |
| language | IRI UE language | sì | ITA | prefisso HTTP UE e tre maiuscole |
| license.uri, license.name | HTTPS e testo | sì | CC BY 4.0, Creative Commons Attribuzione 4.0 Internazionale | URI normalizzato e testo |
| license.type, license.type-label | HTTPS e testo | sì | A2_Attribution, Attribuzione | prefisso italiano licences e testo |
| hold-share | decimale | sì | 0.20 | da 0 a 1 inclusi |
| catalog-territorial | booleano | no | false | conversione del tipo |
| file-stem | stringa | sì | dati | minuscole ASCII, cifre, trattino o underscore. Gateway restringe ulteriormente |
| themes | codice → testo | per uso | ECON, TRAN | label alla lettura del tema, nessun controllo di completezza all’avvio |
| frequencies | codice → testo | per uso | CONT, DAILY, IRREG | label alla lettura della frequenza |
| hvd-categories | codice → testo | per uso | vuota | label se è indicata una categoria di elevato valore |
| national.tax-code, national.plate | espressioni Java | sì | modelli italiani | compilazione senza distinzione di maiuscole |
| national.phone | espressione Java | sì | modello italiano | compilazione ordinaria |
| national.iban-lengths | Paese → intero | sì | IT 27 | due lettere ASCII, 15–34 inclusi |
| tenant | testo | sì | vuoto | State, non vuoto |
| min-interval | durata | sì | 1h | State, non negativa |
| draft-hours | intero | sì | 8 | State, positivo |
| max-downloads | intero | sì | 16 | State, positivo per replica |
| max-workers | intero | sì | 1 | State, positivo |

Il profilo chiede esplicitamente i dati dell’ente, titolo e descrizione
compresi. I [valori comuni](../profiles/row-model/open-data-defaults.json)
includono i modelli UDP letterali, 13 temi e una selezione di frequenze.
Non si certifica la copertura di codici futuri. Fornire le etichette mancanti
prima dell’uso. Per i modelli personalizzati si ammette un sottoinsieme
comune a Java e Python con classi semplici e ripetizioni, senza gruppi.
Le sigle IBAN si scrivono in maiuscolo. Il profilo limita le durate alla
conversione in millisecondi con segno e gli interi operativi a 32 bit.

## Gateway e indirizzo condiviso

Le ultime cinque righe hanno prefisso `gateway.rateLimits.openData.`.
I controlli Lua avvengono alla richiesta. Il profilo li anticipa anche
con tutti gli interruttori spenti.

| Parametro | Formato | Obbligatorio | Serie | Controllo |
|---|---|---|---|---|
| OUF_GATEWAY_INCLUDE_OPEN_DATA | booleano testuale | no | false | include la rotta solo su richiesta |
| OUF_GATEWAY_OPEN_DATA_PREFIX | percorso | sì se attivo | /opendata | segmenti minuscoli alfanumerici con trattini interni singoli, prima parte diversa da api, internal, trusted-human, mcp, oauth2, login |
| OUF_GATEWAY_OPEN_DATA_FILE_STEM | segmento | sì se attivo | dati | stessa grammatica, un segmento |
| count | intero positivo | sì | assente | placeholder intero per limit-count |
| timeWindowSeconds | intero positivo | sì | assente | 60 per requestsPerMinute |
| downloadsPerAddress | stringa decimale | sì | assente | Lua 1–4096, al massimo downloadsTotal |
| downloadsTotal | stringa decimale | sì | assente | Lua 1–4096 |
| maxDurationSeconds | stringa decimale | sì | assente | Lua 1–86400 |

Il bundle usa inoltre i parametri generali già gestiti dal Gateway
`installationId`, `gateway.publicApiHost` e il binding e la porta del
servizio `ouf-udp-object-resolution`. Il dizionario Nginx condiviso e
le reti dei proxy fidati sono prerequisiti del piano dati, esterni al profilo
open data. Il fascicolo verifica la rotta pubblica nel bundle approvato.
Il piano preliminare deriva sia public-base-url sia
`MCP_OPEN_DATA_PUBLIC_BASE_URL` da publicOrigin + path. Eventuali valori
espliciti discordanti vengono rifiutati. I parametri sono in
`openData.bindings` della proiezione privata e non vengono applicati.

## Verifica proposta per stableRowIds

Far dichiarare al modulo installato che assegna gli identificativi CSV
una capacità versionata di conservazione degli ID fra caricamenti,
con versione dello schema richiesta e stato effettivo della migrazione.
Leggere la dichiarazione autenticata per ogni replica, legarla al digest
dell’immagine e alla generazione dell’installazione nelle ricevute e
confrontarla con la versione accettata da UDP. Bloccare il primo passo
in caso di assenza, discordanza o ricevuta superata. Ripetere dopo gli
aggiornamenti. La dichiarazione attuale resta manuale.

## Riscontri locali

Le prove ricostruiscono i predicati sui parametri generati. Per le regex
la prova Python approssima la classe Unicode di Java. Il confronto aggiuntivo
con una rotta costruita da public_route del Gateway è riuscito. Senza sezione,
48 file di otto profili sintetici coincidono byte per byte con bf84b83e.
Nessuna prova di avvio dei servizi o pubblicazione.

- `test_row_model_profiles*.py` — Ran 48 tests in 38.171s, OK.
- `test_site_profile*.py` — Ran 78 tests in 25.704s, OK.
