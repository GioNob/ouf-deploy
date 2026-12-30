# Kit OUF per versione

> Per una macchina vuota segui [Installare OUF](INSTALLARE_OUF.md). La versione 2 include i materiali per il server. Il comando `importa` compone la consegna offline dalla stessa revisione.

Il kit serve a ricompilare i sei prodotti e preparare l'installazione della topologia
della prova generale su Linux amd64. La versione è il commit Deploy con il suo
`tests/integration/prova-generale.json`. Solo `runs` stabilisce le revisioni dei moduli.
Cambiare un commit richiede una nuova raccolta. Conservare il kit completo fuori da
GitHub insieme all'impronta di `SHA256SUMS` in custodia separata.

## Prima raccolta connessa

Usare **Kit per versione OUF** in Actions con `workflow_dispatch` sul riferimento scelto.
Il workflow parte anche su push fuori da `main` per i percorsi indicati nel [file del workflow](../.github/workflows/kit-versione.yml).
Il primo job richiede disponibilità dei repository, degli
artefatti qualificati e dei registri. La raccolta usa la procedura della prova
generale per controllare provenienza, scadenze, immagini, lock SeaweedFS e snapshot
OntoPiA. Solo quel passo riceve il token temporaneo di lettura. Un artefatto
scaduto richiede una nuova pubblicazione qualificata e il relativo aggiornamento
della prova generale. Non sostituire i pin con tag correnti.

Su un runner Linux dedicato con gli stessi prerequisiti del workflow, dalla radice
di un checkout completo, pulito e fidato, i passi equivalenti sono i seguenti. Riservare
`/lab` a una sola versione. Per la raccolta privata predisporre l'accesso di lettura
della prova generale solo nel primo processo Python.

```sh
sudo install -d -m 700 /lab
sudo --preserve-env=GH_TOKEN /usr/bin/python3 -B tests/integration/prova_ci.py collect --server
sudo /usr/bin/python3 -I -B scripts/ouf-kit.py registra --lavoro /lab/work
sudo /usr/bin/python3 -I -B scripts/ouf-kit.py chiudi --lavoro /lab/work --kit /lab/kit
```

Riprendere sullo stesso runner, con gli stessi input e motore, ripetendo il comando
interrotto. Una sola scrittura per volta. Ogni gruppo completato ha una distinta
scritta per rinomina atomica. Alla ripresa si ricontrollano i file. Il gruppo
interrotto ricomincia in una nuova directory vuota. La chiusura esclude gli
oggetti orfani e pubblica con una rinomina. Una destinazione esistente deve
coincidere. Per spostare il kit copiare la directory chiusa in uno spazio
indipendente, poiché localmente può condividere inode con il lavoro. Non
distribuire `/lab`, la directory di lavoro, log o cache del runner.

## Contenuto e confronto

`manifest.json` collega ciascun percorso logico a origine, commit, modulo, fase,
piattaforma, dimensione in byte, SHA-256, modo eseguibile, versione e licenza
quando ricavabili. Il valore nullo indica informazione indisponibile. Per le
immagini condivise `users` indica i consumatori. `SHA256SUMS` copre la distinta,
questa guida, `INSTALLARE_OUF.md`, il verificatore Python autonomo `ouf-kit.pyz` e ogni file fisico in
`objects/<sha256>`. Percorsi diversi possono puntare agli stessi byte. La
deduplicazione opera sui file interi, senza riscrivere gli archivi qualificati.

| Percorso logico | Materiale conservato |
| --- | --- |
| `sources` | File tracciati dei sei checkout, SDK locali e migrazioni inclusi, senza configurazione Git |
| `images` | Basi e strumenti risolti per digest e ID locale, APISIX standalone, Keycloak e PostGIS. Export tramite la famiglia immagini A5 anche per immagini pubblicate |
| `dependencies` | Repository Maven per modulo, moduli Go, wheel Gateway e cache npm Semantic |
| `verification` | JAR e binario MCP prodotti durante la registrazione |
| `installation` | Distinta e inbox D-213 con pacchetti originali, prove SQL e storico, bundle Gateway, immagini M8 e SeaweedFS |
| `server` | Raccolta A5, bundle Git completo, prova schema, pacchetti Debian, runner, Caddy, immagini e ZIP del Gateway pubblicato verificato |
| `deploy-sources` | Codice Deploy selezionato e procedure A5, ripristinati in `deploy` |
| `data/ontopia` | Snapshot controllato, licenza e sorgenti delle etichette quando presenti |

`registra` interroga GitHub senza credenziali e verifica il commit del checkout.
Alla ripresa ricontrolla la visibilità anche per i gruppi già raccolti. Se GitHub
o un registro non risponde, il codice 75 indica attesa. Ripetere `registra` sullo
stesso runner con la stessa directory di lavoro.

Il filtro usa le prove Git in `proofs/<modulo>/git.json` e le impronte degli ZIP
originali fissate dalla prova generale e dal lock SeaweedFS. Per immagini e
dipendenze conserva in `proofs/<modulo>/registry.json` l'origine verificata senza
credenziali e l'impronta del file. Il digest del registro, l'ID locale e la somma
del TAR esportato identificano passaggi distinti. Go ricrea i sorgenti dei moduli
dalla cache dei download. Una discordanza delle impronte ferma il kit.

Solo i file pubblici verificati passano interi senza ispezione. Il filtro controlla
i contenuti privati, i file generati, il bundle Gateway e i profili, anche negli
archivi. `chiudi` e `verifica` ricontrollano le prove locali senza interrogare le origini.

Le schede in `tools/release_kit/build.py` descrivono i comandi e le cache.
Ogni registrazione parte da cache dedicate vuote. Per Semantic e Onboarding
si invocano gli export Maven dei checkout sullo stadio di build. Il secondo
passaggio usa Maven offline, Go con proxy spento e toolchain locale, pip senza
indice e npm offline. Si ricostruiscono gli SDK e le applicazioni Java, il
componente Java di Gateway e il binario MCP. Per Gateway si installano e
controllano i wheel dell'autorità. Per Semantic si esegue anche `npm ci`.
Il profilo copre i comandi indicati nelle schede, inclusa la prova IAM UDP.
I profili di test ulteriori, gli strumenti di sviluppo, Playwright e la CI
completa dei singoli repository non sono qualificati da questa prova.

Il confronto considera nome e contenuto di ogni voce dei JAR, anche annidati.
Ordine, compressione e orario ZIP non cambiano il contenuto. Maven riceve un
orario di output fisso. Un valore temporale scritto in una risorsa resta
visibile al confronto. Per Go si confronta l'intero binario. Nessuna deroga
è ammessa nelle versioni 1 e 2, con `differences` vuoto. Una futura eccezione
richiede percorso preciso, motivo e controllo specifico nel verificatore.

Le immagini di esercizio provengono dai pacchetti qualificati, inclusi gli
strati apt e apk e le rispettive basi. La verifica le carica e controlla ID e
piattaforma. Il confronto dei prodotti riguarda le due costruzioni del kit.
Resta da dimostrare la coincidenza con i prodotti interni delle pubblicazioni
CI. Un tag risolto oggi può essere diverso dalla base usata dal produttore.
La ricompilazione di SeaweedFS, del sistema operativo e delle immagini di
terze parti è fuori perimetro.

## Uso futuro senza rete

Serve una macchina Linux amd64 compatibile con Python 3.12 o successivo,
GNU coreutils e Docker Engine locale compatibile con gli archivi e gli ID
registrati. Non occorrono Git, Maven, Java, Node o Go host per la verifica.
Usare un motore dedicato nuovo, senza immagini, container, volumi né cache.
Isolare anche il demone. Deve essere visibile solo loopback. Il secondo job
mostra come creare un namespace di rete, uno spazio privato per il socket
e un archivio Docker nuovo con bridge predefinito disabilitato. Il trasferimento
dell'artefatto precede l'isolamento. Le compilazioni usano sempre
`--network none` e `--pull=never`. Il job non esegue checkout o installazioni
da Internet nel perimetro della prova.

Dalla copia del kit, controllare prima l'impronta rispetto al valore custodito
separatamente e poi i singoli file. Eseguire il verificatore solo dopo entrambi
i controlli. Mantenere il kit in sola lettura.

```sh
printf '%s  SHA256SUMS\n' "$IMPRONTA_CUSTODITA" | sha256sum --check
sha256sum --quiet --check SHA256SUMS
python3 -I -B ouf-kit.pyz verifica --kit . --prepara /var/lib/ouf-lab-kit
```

Omettere `--prepara` per la sola ricostruzione. In caso di errore ripartire su
un nuovo motore vuoto. Le immagini caricate restano nel motore della prova.
Il job usa un motore effimero. Per proseguire localmente tenere il motore
dedicato, con etichetta `ouf.rehearsal=kit`, e la directory appena preparata.
La directory deve prima essere assente. Viene pubblicata solo dopo i confronti.
Contiene `lock.json` con percorsi locali, `new/inbox`, `sources`, `snapshot` e
`deploy`. Le fasi successive usano le reti interne del laboratorio senza uscita.

Per l'installazione su un **laboratorio sacrificabile** predisporre anche
systemd, JDK 21, client PostgreSQL 17, OpenSSL, utilità Linux e librerie Python
della prova generale. Eseguire come root con la macchina dedicata al laboratorio.
Il punto di ingresso successivo è quello già esistente. Questi comandi creano
identità locali e modificano la macchina. Conservare il journal e fermarsi
alla prima fase fallita.

```sh
cd /var/lib/ouf-lab-kit/deploy
for fase in prepara distinta accendi permessi rinnova controlla; do
  /usr/bin/python3 -B tests/integration/prova_generale.py "$fase" --name kit || exit 1
done
```

Il workflow si ferma prima di queste fasi. La macchina compatibile è un
prerequisito. Per una macchina vuota usa la sezione [Consegna](INSTALLARE_OUF.md#consegna).
Custodisci privatamente il kit, che include la cronologia Git del deploy. La configurazione privata
del sito, le identità, i dati di esercizio e le autorizzazioni restano nella
custodia prevista dal registro. La chiusura limita le fonti e rifiuta nomi
sensibili, chiavi, token riconoscibili e dump dell'ambiente CI, controllando
anche archivi annidati. Il filtro può fermarsi su fixture e non certifica
l'assenza di ogni segreto possibile. Esaminare il produttore in caso di
arresto. Le somme verificano l'integrità e richiedono un riferimento fidato.
Resta da valutare la redistribuzione delle licenze di terze parti.

## Prima misura e prove locali

La dimensione è da misurare alla prima esecuzione. Registrare byte indicati da
`chiudi`, occupazione su disco, dimensione dell'artefatto compresso, picco di
spazio nei due job e durata. Conservare una copia indipendente solo dopo il
successo di entrambi i job. La retention di Actions è temporanea.

```sh
python3 -B -m unittest discover -s tests -p 'test_release_kit*.py'
python3 -B -m unittest discover -s tests -p test_vps_workflows_manual_only.py
python3 -B -m unittest discover -s tests -p test_configuration_register.py
```

Le prove locali usano prodotti e cache sintetici. Il controllo dei workflow
richiede PyYAML. L'installazione completa e il percorso CSV fino a UDP
richiedono una prova distinta.
