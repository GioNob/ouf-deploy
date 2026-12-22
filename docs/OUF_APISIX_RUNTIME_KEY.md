# Chiave di avvio D-129 in APISIX

Il bundle Gateway #153 usa `gateway.analysisStartKeyEnv` per firmare la prova
`BATCH_V1`. Nginx espone ai worker le variabili dichiarate in
`nginx_config.envs` nella configurazione APISIX montata. Il listener D-104
deve ricevere lo stesso segreto nel binding `startKey`.
[Template APISIX](https://github.com/apache/apisix/blob/3.18.0/apisix/cli/ngx_tpl.lua#L46-L57)
[Direttiva env](https://nginx.org/en/docs/ngx_core_module.html#env)

## Preparazione dell’operatore

1. Generare in custodia root un valore casuale da 32 byte e codificarlo come
   64 cifre esadecimali. Il firmatario usa il testo esadecimale come chiave
   HMAC. Il file è regolare, appartiene a root e ha mode `0600`. Può
   terminare con un solo LF. Crearlo in una directory in custodia root,
   senza symlink e senza accesso di scrittura per gruppo e altri.
   Un esempio su una destinazione nuova è
   `(set -e -C -o pipefail; umask 077; openssl rand -hex 32 | tr -d '\n' > "$START_KEY_FILE")`,
   eseguito da root con `START_KEY_FILE` impostato al percorso privato.
2. Impostare nel profilo A2 privato, dentro `gateway.values`,
   `gateway.analysisStartKeyEnv`, `gateway.analysisStartKeyFile` e
   `gateway.delegationKeyEnv`. Il nome di avvio deve rispettare
   `^[A-Z][A-Z0-9_]{0,127}$` ed essere distinto da quello di delega.
   `gateway.analysisStartKeyFile` è il percorso assoluto del file appena
   creato. Usare quel segreto per la custodia `startKeyFile` del listener
   D-104 nella finestra M8. Il percorso visto dal listener dipende dal suo
   mount.
3. Installare il revisore A2 dal commit approvato con l’installatore ordinario.
   Il Python di sistema sul sito deve poter importare `yaml` (pacchetto
   `python3-yaml`). Verificare che l’environment `ouf-vps-privileged`
   abbia i revisori umani configurati e che il profilo A2 individui il
   runner autorizzato.

Il perimetro del workflow è APISIX avviato con Docker, policy di restart
`no`, mount bind espliciti, rete Docker nominata con indirizzi riattribuibili
e configurazione `/usr/local/apisix/conf/config.yaml` montata da file o
directory in custodia root. Programmare una finestra di indisponibilità.
La ricreazione mantiene l’ID immagine, il comando, i mount, le porte e gli
indirizzi/alias. L’allocazione delle MAC resta a Docker.

## Rilascio

1. Dal branch predefinito protetto avviare il workflow
   **Governed APISIX runtime key** con azione `release`. A2 prende nome e
   percorso dal profilo installato.
2. Consultare il riepilogo di `plan` e approvare il job `apply` per il
   digest proposto. Il piano vincola frame, generazione, file, rotte e
   dipendenze lette dall’Admin API. Il journal in custodia root conserva
   nomi delle variabili, impronte e i binding di rete per il ritorno.
3. Conservare il numero di run e il digest del piano. `apply` prepara il
   successore spento, poi ferma e scollega il predecessore e lo conserva
   come `ouf-apisix-before-<releaseRun>`. Il valore entra
   nella richiesta Docker tramite il socket locale di A2. Nella
   configurazione montata, A2 aggiunge la dichiarazione se manca e
   inserisce una sonda locale di verifica. I valori YAML esistenti vengono
   conservati. La serializzazione può cambiare formattazione e commenti.
4. Attendere `VERIFIED`. A2 confronta frame, mount e configurazione
   effettiva, rilegge l’Admin API e verifica lo stato del container e
   l’eventuale healthcheck Docker. La sonda usa un socket Unix nella
   root del container. Il worker calcola l’HMAC di una challenge casuale
   con `os.getenv` e risponde con il solo stato HTTP.

Il file di avvio compare nel journal solo come SHA-256. Docker conserva il
valore nell’ambiente del successore e chi può leggere la configurazione
privata del daemon può accedervi. Evitare di esportare `docker inspect`
o dump dell’ambiente. La copia di ritorno della configurazione APISIX è in
custodia root e può contenere valori già presenti nella configurazione.

## Ritorno D-080

Disporre un’altra finestra e avviare l’azione `return` con `releaseRun`
e `planDigest` del rilascio, poi approvare il job protetto. A2 usa la claim
originale per riconoscere il predecessore e il CID del candidato, anche
dopo un apply interrotto con esito riconoscibile. Ripristina i byte
originali della configurazione e gli endpoint del vecchio CID. La
rilettura verifica salute, frame e digest Admin. Il successore viene
conservato spento e scollegato come `ouf-apisix-returned-<releaseRun>`.

In caso di errore conservare digest, run e journal. Un CID apparso con
esito CREATE indeterminato richiede riconciliazione in custodia prima del
ritorno. Il rilascio e il ritorno usano l’Admin API in sola lettura.
Se le rotte sono cambiate dopo il piano, la rilettura
segnala la differenza e richiede una decisione sulla configurazione live.

## Prima preparazione interna con A2

Il passo `site-ingress` è distinto dal rilascio su una generazione esistente.
Usa lo slot 15 dell'installer di promozione, sotto il lock di installazione.
Il mandato del custode seleziona il Gateway e associa i membri etcd agli
endpoint client e peer e ai volumi del profilo. Le unità `readers`,
`collector`, `owner`, `apisix` e `caddy` hanno ciascuna un endpoint, un nome
di container, un'immagine fissata e un volume separato. Il riferimento
del volume indica il piano di cattura nel [registro](CONFIGURATION_REGISTER.md#ingresso-interno-del-passo-15).

Il piano vincola i due file privati mediante identità e impronta. I nomi
dei binding nel bundle sono solo identificatori. Il percorso storico con
valori nell'ambiente Docker non soddisfa C1 per la prima installazione.
Resta da qualificare la lettura da file dei consumatori del bundle. La
preparazione non usa il workflow di rotazione per risolvere questo punto.

Le prove di 12 provengono dall'A2 del DB. L'integrazione sul sito resta
bloccata fino alla disponibilità del verificatore nativo di 14 e degli
adattatori dei servizi. Le proiezioni di prova delle due modalità IAM
esistono soltanto nei test. Nessun campo del mandato abilita la simulazione.

Ogni effetto richiede digest e review propri. Un intento senza esito
o un esito `UNCERTAIN` interrompe la sequenza. La riconciliazione richiede
`--resume-plan-sha256` con il digest originale e una nuova review. Se
l'inventario Docker o la lettura concorde del marker dimostrano l'assenza
dell'effetto, `retry:` esegue l'azione una volta e conserva l'eventuale
binding originale verificato. Se l'effetto è confermato, `reconcile:`
attesta la rilettura senza ripetere l'azione. Una prova incompleta o
discordante blocca la ripresa.

Lo stesso inventario associa ogni volume al nome e al CID dell'unità.
Solo `owner` può anche leggere il volume di `collector`, in sola lettura.
Le destinazioni MCP sono vincolate ai listener risolti. La rotta interna
ammette un solo nodo HTTP `roundrobin` sul relay autorizzato, senza plugin
né riscritture. Le coordinate CI seguono lo schema chiuso del passo 03.

L'esito locale massimo è `ISOLATED`. Il piano finale espone
i candidati interni dopo le sonde. Non invia un dispatch né scrive rotte.
Se il pacchetto contiene altre risorse o ritiri, resta esclusa anche la
richiesta di piano per l'intero ZIP. Dichiarare un endpoint di recupero
MCP non materializza la rotta, che resta in attesa dell'owner competente.
