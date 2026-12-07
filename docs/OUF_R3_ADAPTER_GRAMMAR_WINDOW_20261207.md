# Finestra D-115 per la grammatica R3

| Testa | Adapter | Semantic e southbound |
|---|---|---|
| 41 | Adapter keyword in servizio | Semantic T2 e southbound della 41 |
| 42 | Nuovo adapter con Gateway PR #152 | Stesso Semantic T2 e stesso southbound |
| 43 | CID, immagine e acceptance adapter della 41 | Stesso Semantic T2 e stesso southbound |

La 43 è il ritorno della finestra adapter. I book e i pin di Semantic T2 sulla 42 restano in custodia storica. Installare il profilo A2 della finestra prima di selezionare la 42. La finestra richiede il southbound con i quattro bind file firmati. Lasciare assenti `quotaMigration`, `adapterQuotaProof`, `adapterQuotaPostEvidence` e `adapterQuotaGetEvidence`. [Contratto D-115](OUF_R3_V40_ADAPTER_CANDIDATE.md#contratto-d-115)

## Provenienza e gate

1. Confermare la testa remota di Gateway `sprint-03/task-gw-sparql-grammar` prima del dispatch. Il manifest dei blob LF e gli input di build fissano il commit locale `25b72ca50bda2659dfecffc6f90cd2ffb874081f`, che ammette la query multi-termine con aggregazione delle corrispondenze nelle descrizioni, senza `EXISTS` in `BIND`. Il manifest fissa anche la base del delta completo della PR. Se la testa è avanzata, rivedere il delta e rigenerare i pin con `tests/r3_v40_adapter_keyword.py --grammar --print-hashes` dopo aver selezionato il nuovo commit nel manifest. [Sorgenti fissate](../releases/provider-r3-v42-adapter-sources.json)
2. Eseguire il workflow `r3-v40-adapter-image.yml` con `gateway_pr_152_head` uguale allo SHA confermato. Il job verifica i blob, costruisce l'immagine, prova le forme storiche e le query H_lazy dentro l'immagine e produce `r3-v42-adapter-<run>-<attempt>`. Usare `image.json` per manifest digest, config digest, diff ID e SHA dell'archivio. Usare anche le ricevute D-042, l'SPDX e le attestazioni per gli stessi byte. [Workflow](../.github/workflows/r3-v40-adapter-image.yml) · [Input build](../releases/r3-v40-adapter/build-inputs-v42.json)
3. Acquisire le ricevute dei casi G3 `adapter-switch-v41-forward`, `adapter-switch-v41-return`, `adapter-switch-v41-resume` e `adapter-switch-v41-return-resume`. Il guest verifica la transizione su una 41 sintetica firmata. La prova in immagine e il controllo del peer T2 di sito qualificano i rispettivi passaggi. [Matrice G3](../tests/vm/g3/scenario.json)
4. Applicare la verifica di provenienza, inventario, ZIP e custodia del §1–2.1 della procedura base. Usare run, tentativo, ID artefatto, SHA ZIP, ref e commit del workflow approvati indipendentemente da `producer.json`. Aggiungere `--grammar-run "$run" "$attempt"` a `r3-v40-artifact.py verify` e `transport`. Richiedere `V42_BYTES_VERIFIED`, 117 test e lo SHA Gateway confermato. Confrontare i seal ospitati e offline prima del caricamento e della D-042. [Procedura base D-115](OUF_R3_V40_WINDOW_RUNBOOK.md#1-provenienza-e-byte--postazione-operatore)

## Profilo A2 e selezione privata

Partire dal profilo privato T2 completo fino alla 42 e portare il suo campo `commit` al commit Deploy approvato. Usare `pin-semantic-t2-a2.py --adapter-window` con una mappa di commit artefatto per i sei ruoli `start`, `stop` e `probe` delle teste 42 e 43. Il generatore calcola gli SHA sui blob Git, conserva i pin fino alla 41 e omette `issue-42` e `upgrade-42` dal profilo nuovo. Le emissioni e gli upgrade delle due teste passano per i book D-115 custoditi nella finestra. Installare con plan/apply A2 approvati e verificare il manifest del profilo installato. [Generatore pin](../scripts/pin-semantic-t2-a2.py) · [Installazione A2](PROCEDURE_RILASCIO.md#12-aggiornare-il-profilo-privato-e-installare-lesecutore)

Preparare la consegna su checkout approvato con `gen_r3_v40_window.py delivery "$deploy_commit" "$artifact/controllers" "$delivery" --origin 41`. Custodire `SHA256SUMS`, il digest emesso e tutti i file in una directory privata del sito. Compilare il documento di selezione del §2 della procedura base con questi binding:

| Campo | Valore da custodire |
|---|---|
| `originSequence`, `originInputs` | `41` e indice effettivamente usato per la 41, con `semanticT2` e `semanticProfile` T2. |
| `originB1`, `previousAcceptanceSignature` | Ricevute esatte legate all'acceptance della 41. |
| `originSouthboundTransport` | Binding all'effettivo `versions/41/documents/southbound/transport.json`, con profilo Semantic T2. |
| `originCids`, `originNetworkIps`, `adapterAlias` | CID approvati per ruolo, liste di IP ordinate e uniche per ruolo e alias adapter del sito. Confrontarli con testa autenticata, profilo e inspect. |
| `imageProducer`, `gatewaySourceCommit`, `verifiedImage` | Coordinate approvate del workflow, SHA confermato di Gateway e binding alla ricevuta `V42_BYTES_VERIFIED`. |
| `wrapperSha256`, `transitionSources` | Hash del wrapper selezionato e mappa dei blob della consegna. Per il ritorno sigillare una seconda selezione con l'hash del wrapper 42. |

Verificare che siano libere le sequenze 42 e 43 e che il peer T2 corrisponda alla 41 autenticata. Associare a ogni file il suo SHA-256 e mantenere profilo, selezioni, percorsi, CID e ricevute nel fascicolo privato. [Preparazione D-115](OUF_R3_V40_WINDOW_RUNBOOK.md#2-trasporto-esecutore-stop-e-candidato-fermo)

## Transizione e ripresa

1. Fermare la 41 con il book approvato. Richiedere i due ruoli fermi, epoche terminali e lease quiescente. Censire il southbound esistente e mantenere i due CID originari. Eseguire `create`, `a2`, `recipe`, il passaggio D-042 pertinente e `b1` con un plan e un apply approvati per fase. Firmare l'acceptance v5.1 con generazione superiore a quella originaria. Pubblicare il profilo candidato con `profile-forward` e preparare `forward/inputs.json` con `forward`. [Attestazione e firma](OUF_R3_V40_WINDOW_RUNBOOK.md#3-b1-rev-6-e-firma-v51)
2. Renderizzare l'andata dal sito sigillato. Verificare `SHA256SUMS` dei book. Eseguire il plan di `issue-42.sh`, approvare il digest e applicare una volta. Controllare la firma OPERATE con `supersedes` uguale allo SHA della 41. Eseguire il plan di `upgrade-42.sh` dopo la firma, applicare con un secondo digest approvato e richiedere 42 selezionata, supervisore `WAITING` e lease `QUIESCED/false`.

   ```bash
   python3 -I -B "$generator" books "$site" "$site_sha" "$delivery" "$delivery_sha" \
     forward "$issued_at" "$window/books42" --origin 41
   ```

3. Per lo start 42 usare il D-042 del candidato e il sealer custodito con `--volatile-rootfs-result`, `--volatile-rootfs-result-sha256` e `--volatile-source` del book operativo. Approvare lo start separatamente. Verificare nuove epoche, rinnovo nft, sonda C con l'indice dell'andata e una ricerca Semantic T2 con la forma storica. Confrontare CID, image ID, seal e PID del southbound secondo la fase osservata. Conservare il test delle forme H_lazy nell'artefatto per il successivo rilascio Semantic.
4. Per il ritorno fermare e riconciliare la 42, pubblicare `profile-return` per CAS del profilo originale e preparare `return/inputs.json` dalla nuova selezione legata al wrapper 42. Renderizzare con `return "$return_issued_at" "$window/books43" --origin 41`. Approvare e applicare separatamente `issue-43.sh` e `upgrade-43.sh`. Verificare `supersedes` uguale allo SHA della 42, acceptance della 41, CID adapter originario riselezionato e candidato fermo. Lo start 43 usa il D-042 originale e la sonda C usa l'indice di ritorno.
5. Se l'upgrade in andata o ritorno restituisce `HELD` in `START_SUPERVISOR` con `switchOutcome=UNCHANGED`, rileggere testa firmata, wrapper, pubblicazione e claim. Usare lo stesso sito, indice e timestamp della direzione e una directory di book nuova con `--resume`. Approvare il nuovo plan di `upgrade-42-resume.sh` o `upgrade-43-resume.sh`. Verificare il readback `WAITING` dopo l'apply. Prima di ogni altro tentativo conservare e riconciliare claim ed epoche. [Procedura di ripresa D-115](OUF_R3_V40_WINDOW_RUNBOOK.md#42-ripresa-e-ritorno)

La riattivazione di un rollback Semantic dopo l'occupazione della 42 richiede una decisione dell'owner e una nuova finestra governata.
