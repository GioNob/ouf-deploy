# Banco composto CSV

Accende in locale i moduli veri del percorso CSV e permette di seguirlo dall'ingresso pubblico, con identità reali di Keycloak e mTLS. Serve a trovare i difetti fra un modulo e l'altro. Non è una procedura di installazione.

## Che cosa contiene

| Parte | Servizi |
|---|---|
| Moduli | MCP, Gateway (due data plane APISIX e listener M8), Onboarding con Authorization, Semantic, Ingestion, UDP |
| Dati | un PostgreSQL per modulo (PostGIS per UDP), archivio S3 con contenitori separati per staging e Data Lake |
| Identità | Keycloak, PKI e chiavi generate sul momento |
| Servizi del banco | rinnovo dei token di servizio, diritti e orologio per M8 |

Il data plane pubblico riceve persone e chatbot. Quello privato esige un certificato e parla in HTTPS con i titolari. Onboarding, Semantic, Ingestion e UDP girano in due istanze sullo stesso database: una HTTP per le rotte storiche, una HTTPS che verifica direttamente il certificato del Gateway. Un proxy davanti non basta, perché le rotte v2 controllano il certificato nella connessione.

Il giornale dei lotti di Ingestion ammette un solo processo, quindi i lavori girano soltanto nell'istanza HTTPS. UDP distingue chi ha chiamato il Gateway dal certificato con cui il Gateway si presenta: le rotte private verso UDP ne usano tre, uno per produttore.

I comandi di Onboarding verso Ingestion e UDP (`row-control`) sono spenti, perché il modulo pretende ancora un file di rotte con una voce per fonte.

## Requisiti

Docker con almeno 16 GB di memoria (il banco ne usa circa 10), Python 3.12 con `PyYAML`, `cryptography` e `jsonschema`, Git. Le porte 18443 e 18446 sono pubblicate solo su 127.0.0.1.

## Comandi

Dalla cartella `tools/composed_csv`:

```bash
python banco.py costruisci [mcp gateway onboarding semantic ingestion udp]
python banco.py accendi
python banco.py salute
python banco.py verifica [--seme N]   # quattro CSV, primo blocco di ciascuno
python banco.py ciclo [moduli]        # costruisci, accendi e verifica insieme
python banco.py spegni           # conserva dati e chiavi
python banco.py spegni --tutto   # elimina volumi, chiavi e configurazioni del banco
```

`costruisci` copia i sorgenti e costruisce le immagini dalla copia. L'etichetta è l'impronta della copia, quindi un modulo invariato non si ricostruisce. `accendi` si può ripetere: rigenera la configurazione, riavvia e pubblica una nuova versione dei permessi solo se sono cambiati. Attiva anche la regola delle bozze CSV: la propone da MCP e la conferma dalla THS un amministratore sintetico.

Alla fine `accendi` chiede una volta il catalogo di Semantic, perché la prima risposta dopo l'avvio supera l'attesa del Gateway.

`verifica` genera quattro CSV con un seme nuovo (A, B, C e A con virgola e BOM) e segue soltanto `next`. Scrive un rapporto in `<dati>/verifiche` con le impronte delle immagini, il primo blocco e i rifiuti registrati dai due data plane, e lo confronta con il precedente. Termina con errore solo se non ha potuto provare. Non dichiara superato alcun percorso completo.

## Prove

```bash
python banco.py prova negative                 # token assente o alterato
python banco.py prova private                  # data plane privato: usi validi di Onboarding, Ingestion e UDP, e usi vietati
python banco.py prova identita                 # client IAM del profilo M8 v3 e suoi limiti
python banco.py prova strumenti                # elenco MCP con il token di una persona
python banco.py prova chiama semantic.search '{"q":"scuola"}'
python banco.py prova caricamento dati.csv     # richiesta MCP, caricamento dalla THS, profilo, `next`
python banco.py giro dati.csv umano.json registro.jsonl
```

`giro` usa l'autista in `driver/`. Un percorso fermo a un passo è un risultato del banco, non un suo errore.

## Parametri

Tutti in `banco.json`: sorgenti, porte, dominio, tenant, immagini. Per ogni modulo `rif` vale `lavoro` (albero di un repository Git, con i file nuovi), `copia` (cartella senza Git) oppure un commit. Un altro file si passa con `--config`.

Dati, chiavi, copie e log stanno in `dati`, fuori dal repository.

## Regole

- Nessun controllo disattivato e nessuna scrittura diretta nei database. I permessi si pubblicano con le API di Authorization, attraverso il Gateway, con il token di un amministratore.
- Nessuna configurazione dipende da un CSV. Le credenziali di servizio non contengono una fonte: in `<workload>/csv` c'è un token per scope, rinnovato a metà della durata. Un ramo API userebbe `<workload>/api`, che qui non serve.
- Un difetto di un modulo si annota, non si aggira. Una correzione provvisoria si applica solo alla copia e viene stampata da `accendi`.

## Sostituto dichiarato

`servizi/diritti.py` prende il posto del servizio che fornisce a M8 diritti correnti e orologio, oggi assente dai moduli. Legge la policy attiva e Keycloak e risponde con mTLS. Non prova la sincronizzazione dell'orologio dell'installazione né il livello di autenticazione della sessione originaria.

Con `"diritti": "locali"` in `banco.json` il sostituto sparisce: Authorization legge l'IAM e lo stato dell'orologio dichiarato dal kernel, e M8 usa il profilo v3. Servono le versioni di Onboarding e Gateway che lo conoscono. La configurazione è scritta ma non ancora accesa.

Il client `ouf-identita` serve a questo profilo. Legge persona, stato e ruoli e introspeziona i token, con il solo ruolo `view-users`. Non può modificare nulla.

## Differenze dall'installazione reale

Keycloak riparte dal realm generato a ogni cambio. Le persone di prova hanno tutti i permessi umani. Il catalogo Semantic nasce senza pubblicazioni e usa lo snapshot OntoPiA indicato in `banco.json`.
