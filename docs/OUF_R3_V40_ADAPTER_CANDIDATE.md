# R3 v40 · transizione D-115 per l’adapter keyword

## Sorgenti e qualifica offline

Il manifesto fissa gli SHA-256 LF del boundary, di `scripts/verify.sh` e della fixture Gateway al merge della PR #150, `cbe3d625e94d6b43622cfe2c202deef4144dbd66`. Il confronto con il primo genitore conferma che il boundary è l’unico blob runtime modificato dalla PR. Gli altri otto blob runtime provengono dal pin `ace683b1019f79adaace86796b67e463b93ec12e`. [Manifesto v40](../releases/provider-r3-v40-adapter-sources.json) · [Manifesto storico](../releases/provider-v2-runtime-sources.json)

```powershell
python tests/r3_v40_adapter_keyword.py C:/dev/ouf/ouf-api-gateway --print-hashes
python tests/r3_v40_adapter_keyword.py C:/dev/ouf/ouf-api-gateway
```

Sui blob esatti passano 44 casi della fixture Gateway, tra cui cinque query reali di Semantic #75, 16 alterazioni non canoniche respinte e l’inoltro del relay con trasporto simulato. Il Python locale di QGIS è privo di pytest. Una compatibilità temporanea basata sulla libreria standard ha eseguito la stessa fixture, con parametrizzazione, verifica delle eccezioni e ripristino delle patch. In CI il test usa pytest. `--stage-sources` consegna al produttore i soli blob runtime dopo il passaggio della suite. [Test offline](../tests/r3_v40_adapter_keyword.py)

## Contratto D-115

| Passaggio | Condizioni |
|---|---|
| Andata | L’issuer legge la testa OPERATE autenticata e l’upgrade verifica sia la catena sia la configurazione installata. La sequenza cresce di uno. L’adapter ha CID, image ID e acceptance differenti. Il southbound conserva CID, image ID, frame, sigillo, tabella, ruolo runtime e bundle parent. L’upgrade verifica anche percorso e SHA-256 dell’eseguibile runtime condiviso. Il transport southbound ricollega al nuovo adapter il solo CID e l’hash dell’applicazione. Le altre dichiarazioni di trasporto e il binding del lease coincidono con l’origine. |
| Evidenze | L’indice porta `adapterTransition`, `adapterA2Result`, `adapterB1` e `adapterAcceptanceSignature`. Il contratto lega origine, transport southbound approvato, candidato, digest acceptance, Docker e profilo rete. Il risultato A2 e le quattro parti B1 sono vincolati dall’acceptance v5.1. Per la ricetta B1 revisione 6 l’issuer v5.1 verifica l’acceptance precedente e legge il confronto D-042 per verificare CID, image ID e sigillo effettivo del nuovo adapter. Issuer R3 e upgrade verificano la firma staccata dell’acceptance candidata. |
| Letture Docker | L’adapter candidato deve essere `created` a PID zero. Si confrontano immagine, runtime, nome, transazione, mount, ID e nome reti, IPv4 richiesti e alias di servizio. Anche l’adapter uscente deve essere fermo e coerente col profilo. La MAC viva resta di competenza delle regole ARP R3. |
| D-107 | Con i bind directory D-107 sono obbligatori `quotaMigration`, `adapterQuotaProof` v2, `adapterQuotaPostEvidence` e `adapterQuotaGetEvidence`. Il piano staged conserva i due mount firmati. Il book fissa l’indice degli input e la finestra corrente. Issuer e upgrade verificano anche i bind e i byte di `apisix.yaml` e ricontrollano la finestra prima degli effetti. |
| Ritorno | A sequenza immediatamente successiva il payload seleziona il CID adapter originario e l’acceptance vincolata dalla testa originaria. L’issuer controlla che la testa intermedia sia l’andata dichiarata. L’upgrade riusa il registro conservato dell’adapter originario. Il ritorno funziona dopo la riconciliazione di uno start parziale, con la coppia ferma, epoche terminali e lease quiescente. Entrambi gli adapter e il southbound rientrano nei lock del ritorno. Il profilo D-107 può riusare la prova di qualifica dell’andata anche se lo start del sito è fallito. |

I controller della consegna D-115 richiedono `--adapter-transition` e l’issuer richiede anche `--supersede`. Lo switch usa gli owner R3 esistenti, con nuovo registro per il solo adapter in andata. La patch della consegna estende compositore, upgrade e i due issuer a partire dai blob LF esatti di `de45cbf5`. Il preparatore confronta i digest prima e dopo l’applicazione in una directory temporanea e scrive i sorgenti in una directory nuova. I percorsi condivisi con T2 conservano i blob di origine nel worktree. [Patch D-115](../patches/r3-v40-adapter-transition.patch) · [Pin dei controller](../releases/provider-r3-v40-adapter-controllers.json)

```powershell
python scripts/stage-r3-v40-adapter-controllers.py <directory-nuova>
```

Il coordinatore integra i controller preparati nella chiusura R3 autenticata. Il template dedicato si rende separatamente per emissione e upgrade, in andata e ritorno. I book fissano i parametri del sito, input, sorgenti e plan. La consegna include `SHA256SUMS` con i sorgenti effettivi. Per l’acceptance v5.1 revisione 6, il book fissa l’issuer candidato e i suoi argomenti di plan e apply. [Preparatore](../scripts/stage-r3-v40-adapter-controllers.py) · [Template R3](../ops/vps/r3-v40-adapter-transition.sh.in) · [Regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026)

Per ciascun metodo, `evidenceSha256` deve coincidere con lo SHA-256 dei byte del documento di scambio nell’indice. Il documento contiene i CID della coppia, l’image ID e l’epoca del nuovo adapter e i digest di acceptance, piano di migrazione e routes. `requestSha256` fissa metodo, URI della route e digest di query e body. Le due osservazioni HTTP hanno ID distinti e riportano lo stesso `requestSha256`, con esito 2xx per la richiesta ammessa e 429 per quella limitata. [Validatore e schema](../tools/semantic_provider_r3/adapter_transition.py)

Per l’andata il coordinatore passa la ricetta B1 revisione 6 con i binding `previousAcceptance` e `previousAcceptanceSignature` custoditi. La ricevuta di creazione lega CID precedente, CID nuovo, CID southbound conservato, transazione nuova, image ID e SHA della policy B1. Il sigillo D-042 del candidato segue A2. B1 riusa la ricetta firmata del southbound, le sue ricevute offline e il suo sigillo effettivo. Per il ritorno si riusano A2, B1 e acceptance originari, assieme al journal quiescente corrente e al wrapper della testa d’andata. I controlli ammettono l’adapter uscente dopo un fallimento terminale e la perdita dei suoi endpoint, una volta fermo e con riavvio automatico disabilitato. [Contratto adapter](../tools/semantic_provider_r3/adapter_transition.py) · [Estensioni dei controller](../patches/r3-v40-adapter-transition.patch)

### Riprendere lo switch dopo il fallimento del supervisore

La ripresa ammette la 40 pubblicata con wrapper alla 39 e la 41 pubblicata con wrapper alla 40. L’unità della versione pubblicata deve essere già caricata. La ricevuta `HELD` deve indicare `START_SUPERVISOR` e `switchOutcome=UNCHANGED`. Generare il book con `--resume` nella direzione del tentativo originale, usando gli stessi input, directory di upgrade e digest del wrapper predecessore. In presenza di D-107 il book può fissare una nuova finestra corrente. Eseguire `plan` e approvare il nuovo digest prima di `apply`. Il plan lega il claim e la ricevuta di fallimento, la pubblicazione, il wrapper, lo stato fermo e l’ultimo claim di ripresa, se presente.

L’apply ricontrolla il piano e lo consuma sotto lock in un file monouso `adapter-resume-claim-<sha256>.json` prima di `daemon-reload` e `start`. Il nome del primo file usa il digest di `upgrade-claim.json`. I successivi usano quello del claim di ripresa precedente. Dopo un altro fallimento, eseguire un nuovo `plan` e farne approvare il digest. Per lo switch serve il readback `WAITING` della versione pubblicata. La ricevuta `adapter-resume-result.json` documenta il completamento nella stessa directory. [Runbook](OUF_R3_V40_WINDOW_RUNBOOK.md#42-ripresa-e-ritorno) · [Regressione](../tests/test_r3_v40_window.py)

## File interessati

- Sorgenti e test keyword. [Manifesto](../releases/provider-r3-v40-adapter-sources.json) · [Prova offline](../tests/r3_v40_adapter_keyword.py)
- Contratto e patch D-115 per `compose.py`, `upgrade.py`, `issue-semantic-provider-operation-authorization.py` e `issue-semantic-provider-acceptance-v51.py`. [Adapter](../tools/semantic_provider_r3/adapter_transition.py) · [Patch](../patches/r3-v40-adapter-transition.patch)
- Consegna e regressioni. [Preparatore](../scripts/stage-r3-v40-adapter-controllers.py) · [Pin dei controller](../releases/provider-r3-v40-adapter-controllers.json) · [Template v40](../ops/vps/r3-v40-adapter-transition.sh.in) · [Test D-115](../tests/test_semantic_provider_r3_adapter_transition.py) · [Test runbook](../tests/test_r3_runbooks.py)
- Tracciamento. [STATE](STATE.md) · [Registro funzionale](../releases/storage-functional-status-20261107.json) · [Log dei checkpoint](OUF_M2_CHECKPOINT_LOG.md)

## Verifiche locali dei controller

Il giro R3 esteso ha passato **505 test esistenti** con 29 skip. La suite mirata a composizione, operate, upgrade e D-107 ha passato 85 test con 6 skip. I sette test D-115 sono passati sui sorgenti preparati dopo la correzione della fixture POSIX per Windows. Passano anche gli otto test dei runbook.

Emissione R3, upgrade e issuer v5.1 caricano dalla consegna preparata con Python isolato. Passano il controllo v5.1 con Git Bash esplicito, la sintassi del template Bash e gli otto test dei workflow manuali.

La suite T2 ha passato gli altri 40 test e ha saltato un caso Linux. Il controllo delle righe protette ha richiesto la consegna separata ed è passato nel rilancio mirato dopo il ripristino dei quattro blob nel worktree. [Test D-115](../tests/test_semantic_provider_r3_adapter_transition.py) · [Test runbook](../tests/test_r3_runbooks.py) · [Parità T2](../tests/test_module_release_no_delta.py)

## Scenari G3 su VM

I casi della matrice usano il guest Debian G3 e due immagini BusyBox locali. La seconda aggiunge un marcatore al rootfs. L'host prepara i controller dai blob fissati dalla patch D-115 e registra gli hash nel manifesto del caso. Nel guest gli issuer v5.1 e R3, il compositore, la verifica D-042 sullo snapshot Engine e l'upgrade con CAS del wrapper seguono i controller consegnati.

| Caso | Criteri di passaggio |
|---|---|
| `g3/adapter-switch-forward` | La testa 39 parte con entrambi i ruoli. Lo stop osserva due PID a zero, epoche terminali e set lease vuoti. I due adapter fermi coesistono con gli stessi IP e alias richiesti. La testa 40 seleziona il nuovo adapter sigillato, conserva il southbound e rinnova le scadenze dei set nft `inet` e `bridge` con i PID invariati. |
| `g3/adapter-switch-return` | Dopo la 40 attiva, entrambi i ruoli tornano fermi. La 41 supersede la 40 e riusa CID, acceptance e registro dell'adapter della 39. L'adapter precedente riparte all'epoca 2 e la coppia rinnova il lease. |
| `g3/adapter-switch-return-resume` | La 41 è pubblicata con wrapper alla 40. Il supervisore fallisce nell'upgrade e nel primo tentativo di ripresa. Il replay del claim consumato viene respinto prima dello start. Un nuovo piano completa il ritorno e il CID originario riparte all'epoca 2 con rinnovo del lease. |
| `g3/adapter-switch-resume` | Con pubblicazione 40 presente e wrapper ancora alla 39, l'upgrade resta `HELD/START_SUPERVISOR`. Una ripresa fallita consuma il proprio claim. Il replay del digest viene respinto prima dello start e il piano seguente lega il claim consumato. Dopo lo switch, il guasto OCI del southbound lascia vivo il solo adapter. Il banco chiude l'epoca fallita e riporta il sito alla 41. |
| `g3/adapter-switch-retained-quota` | Il southbound conserva i due bind D-107 e i byte delle routes. Prima dello switch la fixture invia POST e GET con il client estratto dal nuovo CID ancora `created`. Dopo lo switch ripete le sonde con il client della 40 viva. Ogni metodo restituisce 200 e poi 429 sulla stessa richiesta. |

Gli artefatti CI contengono `pre.json`, `post.json`, `result.json`, il manifesto SHA-256 e l'identificativo boot letto via SSH. Il checkout a profondità 1 contiene i blob di base dei controller, verificati per SHA-256 prima di applicare la patch. La fixture 39 crea i lock di entrambi i CID.

Nel guest `overlay2` l’export terminava con codice zero e lasciava `MergedDir` montata. Nei quattro log successivi fallisce con exit 32 il mount `container-view`, che inseriva `UpperDir` del motore tra i `lowerdir`. Il messaggio generico di `mount` lascia indeterminata la causa kernel. La [lettura D-042 del sito](OUF_SEMANTIC_PROVIDER_B1_ROOTFS_20261113.md) contempla i CID `created` e D-115 richiede `created` per il nuovo adapter.

La fixture usa un overlay temporaneo alla volta su directory fisiche. Copia l’upper del container con metadati, xattr, hardlink e device, così il kernel interpreta whiteout e directory opache nella posizione di upper. Confronta anche l’upper fisico con le regole D-042 e ricostruisce la vista del nodo dall’albero immagine indipendente. Le eccezioni dei comandi del banco riportano exit code e stderr nelle ricevute di fase. La regressione locale simula i mount. La prova dei quattro guest resta aperta.

Il 5 dicembre i quattro casi hanno raggiunto il confronto D-042 della baseline 39 e hanno restituito `POST_CREATE_UPPER_UNDECLARED_PATH`. I log riportano il rifiuto senza i percorsi. La fixture aveva richiesto il certificato con l’endpoint archivio del southbound fermo prima della misura. Ora confronta il digest del certificato configurato con la voce del rootfs sigillato, poi registra il digest DER dopo la verifica del nome host. Se D-042 rifiuta ancora l’insieme dell’upper, `details.rootfsUpper` elenca i percorsi inattesi e mancanti per ruolo e CID. L’attribuzione del percorso storico e l’esito sui quattro guest restano da verificare.

Il banco usa runc per il lifecycle e pubblica le epoche dalla lettura Docker. L’unità systemd esegue il supervisore consegnato con un resolver DNS locale al guest. La fixture sospende il tick dell’ingresso Semantic, che richiede il driver OCI di ammissione. Per dichiarare il rinnovo, il contatore del supervisore deve crescere nella stessa sessione di recupero e ogni scadenza nft deve avanzare in entrambe le famiglie. BusyBox `nc` invia POST e GET al servizio HTTP del southbound con i mount effettivi. Il CGI verifica anche il body POST. La verifica APISIX e la query keyword sulla release applicativa restano nella qualifica del rilascio.

[Workflow G3](../.github/workflows/g3-vm-qualification.yml) · [Contratto delle ricevute](../tests/vm/g3/scenario.json)

### 5 dicembre · task-r3-v40-vm-h

Nel run 47478877685 i quattro casi hanno superato il lease della 39. La fixture cercava la firma del predecessore con il digest del manifest riserializzato senza il newline finale. Ora lega la firma al file esatto emesso dall’issuer, e pubblica la testa 39 con lo stesso digest. L’acceptance per la 40 segue il plan/apply v5.1 con la chiave Ed25519 del banco e le verifiche D-115 esistenti.

`compose-site` si è fermato alla riga 2796 della traccia per il PID 5856. I log locali riportano solo il numero. La diagnostica ora mostra la struttura oscurata della riga non classificata. Il nuovo esito dei cinque casi guest resta da acquisire.

## Filiera dell’adapter storico

| Fase | Riscontro |
|---|---|
| Produttore | `GioNob/ouf-semantic-registry`, `semantic-image-remediation.yml`, `refs/pull/26/merge`, merge `0a1b4460c52c74cefe806286f043f71cbf5a5647` nella ricevuta di provenance. Il merge sintetico manca nella copia locale. La ricetta è leggibile sul commit della branch conservato `ae099d218d0b453af4f5aa4f9a15aebfb7ca705b`. |
| Ricette | Il job `compatible-image-scan` usa il candidato `alpine-ubuntu-source-fixed` e invoca `tests/run_semantic_image_remediation.py`. Il primo packaging usa il checkout Gateway `c0b1f97bdb1fbcd6a88117dea6520ea9c322f265`, `tests/test_semantic_provider_container.py` e `Dockerfile.semantic-provider`. La ricetta mette cinque moduli in `/app/tools` sulla base Python 3.13 Alpine fissata per digest. `Dockerfile.semantic-provider-source-fixed` nel Registry applica il pacchetto custom zlib e ripristina l’utente `10006:10006`. |
| Archivio | `tests/scan_semantic_image_remediation.py` esporta e inventaria l’immagine. Il runner comprime il tar Docker in `generated/alpine-ubuntu-source-fixed/adapter.image.tar.gz` e lo conserva in `image-remediation-alpine-ubuntu-source-fixed-<run_id>`. ZIP sorgente SHA-256 `2cdd7a73c1fc2a710f1e6604eb6cab2988492e4c45b5252defffa9832b91d9d0`. Subject dell’adapter SHA-256 `8301649b854a01d0306fabb14a5f93dd08eb4b1df98c2af356c0c84773821207`. |
| Attestazioni e lettura | `actions/attest` firma SLSA provenance sui checksum e SPDX 2.3 sul subject dell’archivio. I bundle e i readback sono sotto `attestations/`. Il config `sha256:62e066bd021f386291f5de21ce0e1f9e67904a74b4146326070c7784493ad320` è legato al subject dalla ricevuta del pacchetto. La lettura Engine lega il manifest `sha256:277dcefd4744c244f4f6f23f8969f3d0acd64369e2ff1bd67594955c4ca7fbbc` all’image ID del sito. |

[Workflow storico](https://github.com/GioNob/ouf-semantic-registry/blob/ae099d218d0b453af4f5aa4f9a15aebfb7ca705b/.github/workflows/semantic-image-remediation.yml) · [Dockerfile Gateway](https://github.com/GioNob/ouf-api-gateway/blob/c0b1f97bdb1fbcd6a88117dea6520ea9c322f265/Dockerfile.semantic-provider) · [Dockerfile di remediation](https://github.com/GioNob/ouf-semantic-registry/blob/ae099d218d0b453af4f5aa4f9a15aebfb7ca705b/Dockerfile.semantic-provider-source-fixed) · [Revisione storica](../releases/PROVIDER_V2_IMAGE_REVIEW_DRAFT_20261008.md) · [Binding attestato](../evidence/provider-v2-attested-archive-binding-20261008.json) · [Identità Engine](../evidence/discovery-provider-v2-adapter-identity-target-20261008.json)

## Build v40 su GitHub Actions

Gli artifact del produttore storico sono scaduti. Il workflow `R3 v40 adapter image` ricostruisce la candidata su `ubuntu-24.04` dai due Dockerfile e dall’APKBUILD conservati byte per byte nel repository. La distinta fissa repository, commit, percorso e SHA-256 di ciascun blob. La build collega i due stadi di remediation allo stadio Gateway locale, usa Python 3.13 Alpine per digest su `linux/amd64` e compila zlib da `df84af25`. Il boundary proviene da `cbe3d625` e gli altri quattro moduli da `ace683b1`. Il produttore controlla anche gli altri blob della chiusura sorgente. [Input revisionati](../releases/r3-v40-adapter/build-inputs.json) · [Workflow](../.github/workflows/r3-v40-adapter-image.yml)

Il verificatore ricava i layer Python attesi, in ordine, dal manifest di piattaforma autenticato dal digest della distinta. Ricalcola l’identità dell’archivio e verifica blob, diff ID, indici OCI e Docker, startup ed etichette dei sorgenti. Docker carica l’archivio e il runner esegue per ID la fixture Semantic #75 con filesystem in sola lettura e rete disabilitata. La prova verifica i cinque moduli in `/app/tools` e l’effettivo runtime zlib. Le cinque wheel pure Python del test sono fissate per SHA-256 e installate con `pip --require-hashes`. [Produttore e verificatore](../scripts/build-r3-v40-adapter-image.py) · [Lock wheel](../releases/r3-v40-adapter/keyword-wheels.txt) · [Driver nella candidata](../tests/r3_v40_keyword_in_image.py)

La ricetta APK storica risolve gli strumenti di compilazione dal repository Alpine della base e genera una chiave di firma per ogni build. La ricostruzione ripete la ricetta con base e sorgenti fissati. La riproducibilità byte per byte resta aperta. Ogni run misura e attesta la propria identità OCI e i propri sigilli D-042.

Dopo aver pubblicato la revisione approvata e reso il workflow disponibile sul ramo predefinito, selezionare la ref revisionata al dispatch. Il runner deve poter leggere i due commit Gateway, il commit zlib e la base Python fissata.

```bash
gh workflow run r3-v40-adapter-image.yml --repo GioNob/ouf-deploy --ref "$REVIEWED_REF"
```

Il run riuscito pubblica `r3-v40-adapter-<run_id>-<run_attempt>`.

| Payload | Contenuto |
|---|---|
| `adapter.image.tar.gz`, `image.json`, `base/`, `build-inputs.json`, `keyword-wheels.txt` | Archivio OCI gzip con indice Docker, SHA-256 dell’archivio, digest OCI manifest/config, diff ID, descrittori Python autenticati e pin di build e prova. |
| `keyword.json`, `keyword-junit.xml`, `ci-engine.json` | Image ID osservato e tipo di ID nello store del runner, 44 casi con cinque query della fixture Semantic #75, 16 alterazioni respinte e test del relay. |
| `expected-rootfs.json`, `expected-docker-rootfs.json` | Sigillo offline dell’immagine ricostruita con umoci e sigillo dopo init-layer del commit Moby `464cd50c`. Il sealer v1 è quello di D-042. Il CID candidato e il sigillo effettivo dopo CREATE si misurano col confronto D-042 sul nodo. |
| `controllers/`, `provider-r3-v40-adapter-d115-handoff.json` | Controller preparati con la patch fissata e distinta degli input di sito per creazione, A2, confronto D-042, ricetta B1 rev. 6 e acceptance v5.1. |
| `SHA256SUMS`, `adapter.spdx.json`, `attestations/` | Checksum, inventario SPDX 2.3, bundle GitHub OIDC per SLSA provenance e SBOM, verifiche del produttore per l’archivio e l’elenco hash. |

Verifiche locali ripetibili con un clone Gateway già disponibile e senza rete.

```bash
python3 -B -m unittest discover -s tests -p test_r3_v40_adapter_image.py -v
python3 -B -m unittest discover -s tests -p test_vps_workflows_manual_only.py -v
python3 -B tests/r3_v40_adapter_keyword.py /percorso/ouf-api-gateway --print-hashes
```

## Prima della finestra

Per l'artefatto del run 47499566843 usare i blocchi operatore numerati.
Il runbook fissa trasporto, input di sito, approvazioni e ritorno alla 41.
[Runbook operativo v40](OUF_R3_V40_WINDOW_RUNBOOK.md)

1. Verificare i bundle del run 47499566843 con `gh attestation verify`, legando repository, workflow, ref e SHA approvati. Confrontare `SHA256SUMS`, manifest, config e ID sullo store previsto e approvare i byte e la prova keyword dell’artefatto. Il log VM verde di PR #271 indicato dall’owner riguarda il comportamento D-115 con la coppia di fixture.
2. Rileggere la testa OPERATE 39 autenticata, i CID fermi, profilo, rete, mount e sequenze libere. Riservare nome e transazione del nuovo adapter. Acquisire ricevuta di creazione, A2 e D-042 post-create per il CID esatto, confrontando i sigilli offline con l’Engine compatibile e la vista effettiva. Riutilizzare le prove e i binding firmati del southbound trattenuto.
3. Assemblare la ricetta B1 rev. 6 con `launch`, `context`, `template` e `policy` derivati dagli input indipendenti e con acceptance e firma del predecessore. I controller v5.1 e R3 verificano questo pacchetto. Il montaggio rev. 6 usato nella VM è una fixture. Il pacchetto operativo con input custoditi resta da preparare. Legare anche le prove D-107 nei profili che usano i due bind di quota. [Contratto B1](OUF_SEMANTIC_PROVIDER_B1_RECIPES_20261113.md) · [Distinta D-115](../releases/provider-r3-v40-adapter-d115-handoff.json)
4. Approvare il plan v5.1, l’uso della chiave installer con mandato e ledger correnti per `ARTIFACT_ACCEPTANCE`, e i book di andata e ritorno con i digest dei plan. L’issuer R3 usa la propria autorità OPERATE secondo il profilo installato. Chiavi, riferimenti di custodia privati, bind e ledger di sito restano sotto custodia degli owner. GitHub firma con l’identità OIDC del job.
5. In finestra verificare coppia selezionata, rinnovo del lease, sonda C e query multi-parola di Semantic #75 con provenienza dei risultati. Con D-107 ripetere anche POST e GET.
