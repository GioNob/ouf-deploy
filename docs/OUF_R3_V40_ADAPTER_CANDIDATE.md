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

Con v40 pubblicata, unità v40 caricata e wrapper ancora alla 39, la ricevuta dell’upgrade in `HELD` deve indicare `START_SUPERVISOR` e `switchOutcome=UNCHANGED`. Nel book di ripresa aggiungere `--resume-adapter-switch` agli argomenti dell’upgrade, usando gli stessi input, directory di output e digest del wrapper 39. In presenza di D-107 il book può fissare una nuova finestra corrente. Eseguire `plan` e approvare il nuovo digest prima di `apply`. Il plan lega il claim e la ricevuta di fallimento, la pubblicazione v40, il wrapper, lo stato fermo e l’ultimo claim di ripresa, se presente.

L’apply ricontrolla il piano e lo consuma sotto lock in un file monouso `adapter-resume-claim-<sha256>.json` prima di `daemon-reload` e `start`. Il nome del primo file usa il digest di `upgrade-claim.json`. I successivi usano quello del claim di ripresa precedente. Dopo un altro fallimento, eseguire un nuovo `plan` e farne approvare il digest. Per lo switch serve il readback `WAITING` della v40. La ricevuta `adapter-resume-result.json` documenta il completamento nella stessa directory. Con la v40 selezionata si può usare il ritorno governato alla 41. [Implementazione e regressione](../tests/test_semantic_provider_r3_adapter_transition.py)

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
| `g3/adapter-switch-resume` | Con pubblicazione 40 presente e wrapper ancora alla 39, l'upgrade resta `HELD/START_SUPERVISOR`. Una ripresa fallita consuma il proprio claim. Il replay del digest viene respinto prima dello start e il piano seguente lega il claim consumato. Dopo lo switch, il guasto OCI del southbound lascia vivo il solo adapter. Il banco chiude l'epoca fallita e riporta il sito alla 41. |
| `g3/adapter-switch-quota` | Il southbound conserva i due bind D-107 e i byte delle routes. Prima dello switch la fixture invia POST e GET con il client estratto dal nuovo CID ancora `created`. Dopo lo switch ripete le sonde con il client della 40 viva. Ogni metodo restituisce 200 e poi 429 sulla stessa richiesta. |

Gli artefatti CI contengono `pre.json`, `post.json`, `result.json`, il manifesto SHA-256 e l'identificativo boot letto via SSH. Il checkout a profondità 1 contiene i blob di base dei controller, verificati per SHA-256 prima di applicare la patch. La fixture 39 crea i lock di entrambi i CID.

Nel guest `overlay2` l’export terminava con codice zero e lasciava `MergedDir` montata. Nei quattro log successivi fallisce con exit 32 il mount `container-view`, che inseriva `UpperDir` del motore tra i `lowerdir`. Il messaggio generico di `mount` lascia indeterminata la causa kernel. La [lettura D-042 del sito](OUF_SEMANTIC_PROVIDER_B1_ROOTFS_20261113.md) contempla i CID `created` e D-115 richiede `created` per il nuovo adapter.

La fixture usa un overlay temporaneo alla volta su directory fisiche. Copia l’upper del container con metadati, xattr, hardlink e device, così il kernel interpreta whiteout e directory opache nella posizione di upper. Confronta anche l’upper fisico con le regole D-042 e ricostruisce la vista del nodo dall’albero immagine indipendente. Le eccezioni dei comandi del banco riportano exit code e stderr nelle ricevute di fase. La regressione locale simula i mount. La prova dei quattro guest resta aperta.

Il 5 dicembre i quattro casi hanno raggiunto il confronto D-042 della baseline 39 e hanno restituito `POST_CREATE_UPPER_UNDECLARED_PATH`. I log riportano il rifiuto senza i percorsi. La fixture aveva richiesto il certificato con l’endpoint archivio del southbound fermo prima della misura. Ora confronta il digest del certificato configurato con la voce del rootfs sigillato, poi registra il digest DER dopo la verifica del nome host. Se D-042 rifiuta ancora l’insieme dell’upper, `details.rootfsUpper` elenca i percorsi inattesi e mancanti per ruolo e CID. L’attribuzione del percorso storico e l’esito sui quattro guest restano da verificare.

Il banco usa runc per il lifecycle e pubblica le epoche dalla lettura Docker. L’unità systemd esegue il supervisore consegnato con un resolver DNS locale al guest. La fixture sospende il tick dell’ingresso Semantic, che richiede il driver OCI di ammissione. Per dichiarare il rinnovo, il contatore del supervisore deve crescere nella stessa sessione di recupero e ogni scadenza nft deve avanzare in entrambe le famiglie. BusyBox `nc` invia POST e GET al servizio HTTP del southbound con i mount effettivi. Il CGI verifica anche il body POST. La verifica APISIX e la query keyword sulla release applicativa restano nella qualifica del rilascio.

[Workflow G3](../.github/workflows/g3-vm-qualification.yml) · [Contratto delle ricevute](../tests/vm/g3/scenario.json)

### 5 dicembre · task-r3-v40-vm-h

Nel run 47478877685 i quattro casi hanno superato il lease della 39. La fixture cercava la firma del predecessore con il digest del manifest riserializzato senza il newline finale. Ora lega la firma al file esatto emesso dall’issuer, e pubblica la testa 39 con lo stesso digest. L’acceptance per la 40 segue il plan/apply v5.1 con la chiave Ed25519 del banco e le verifiche D-115 esistenti.

`compose-site` si è fermato alla riga 2796 della traccia per il PID 5856. I log locali riportano solo il numero. La diagnostica ora mostra la struttura oscurata della riga non classificata. Il nuovo esito dei cinque casi guest resta da acquisire.

## Prima della finestra

| Lavoro residuo | Stima operativa |
|---|---:|
| Build CI adapter, attestazione e digest OCI manifest/config, test keyword dentro l’immagine | 2–3 h |
| Qualifica su Engine equivalente o VM, comprese coesistenza IP a container fermi, stop di entrambi i ruoli, rinnovo lease, D-107 se presente e ritorno dopo start parziale | 3–6 h |
| Readback della testa 39, mount e sequenze libere, raccolta A2/B1/D-042 e acceptance v5.1, generazione e review dei book, approvazioni | 1–3 h |

La preparazione richiede **6–12 ore** e la finestra **1–2 ore**, esclusi coda CI e tempi di approvazione. L’operatore approva immagine e profilo, riserva nome e transazione della creazione, autorizza firma installer, finestra e digest dei plan. In finestra verificare la coppia selezionata e il rinnovo, eseguire sonda C e query multi-parola di Semantic #75 con provenienza dei risultati. Nel profilo D-107 eseguire anche le sonde POST e GET. Le verifiche locali esercitano contratti e letture simulate. Engine, firme e risultato applicativo sul sito sono ancora da qualificare.
