# D-107 · Quota ordinaria del provider semantico

La finestra presidiata migra una volta le rotte POST SPARQL e GET fetch. La configurazione candidata include il lettore di 69a nel file `apisix.yaml`, vincolato per SHA-256 integrale. Il file dati letto da entrambe le rotte è `/run/ouf-semantic-provider/quota/quota.json`. Il southbound vede in sola lettura la directory dedicata, così un rename del file sul VPS è visibile al processo già in esecuzione. Un bind del singolo file conserverebbe l’inode precedente.

Il lettore 69a richiede anche uno stato scrivibile condiviso tra i worker e le istanze sullo stesso host. Lo staging prepara due directory distinte `search` e `fetch`, con seed `0 0\n`, sotto `state/`. La ricetta southbound e il generatore Gateway usano `/run/ouf-semantic-provider/quota-state` nel container.

## Sequenza R3 42 → 43 → 44

Il prerequisito è la finestra adapter chiusa con 42 in esercizio. Autenticare la testa 42 e verificare che il CID, il digest dell’immagine e l’acceptance B1 rev. 6 corrispondano alle ricevute D-115 per l’andata con la grammatica Gateway #152. Usare l’identità dell’immagine `V42_BYTES_VERIFIED` e la provenienza fissata dagli input di build approvati. Lo staging quota controlla la successione da 41, il cambio di CID e immagine adapter e il ruolo southbound conservato. [Finestra adapter](OUF_R3_ADAPTER_GRAMMAR_WINDOW_20261207.md) · [Input build](../releases/r3-v40-adapter/build-inputs-v42.json) · [Manifest sorgenti](../releases/provider-r3-v42-adapter-sources.json)

| Testa | Adapter e Semantic | Southbound |
| --- | --- | --- |
| 42 | Adapter Gateway #152 e Semantic T2 | Predecessore con quota per rotta |
| 43 | Stesso adapter e stesso Semantic T2 | Nuovo CID con quota su file |
| 44 | Stesso adapter e stesso Semantic T2 | CID, ricette e acceptance della 42 |

Le sequenze 43 e 44 devono essere libere. Dopo l’emissione dell’andata quota, la 44 è riservata al ritorno D-107. Il ripristino dell’adapter della 41 o di Semantic #75 richiede una nuova finestra e una consegna qualificata. Dopo il ritorno quota la prima sequenza disponibile è la 45.

La composizione vale per la lease generation 2. La generation 3 autentica il boot contro la testa esatta e richiede una transizione coordinata che comprenda il nuovo binding di avvio. Il controller restituisce `QUOTA_G3_BOOT_REBIND_REQUIRED` per quella configurazione.

## Consegna e input

Generare i quattro book dai blob LF del commit approvato. Usare nuove
directory distinte per i book con i loro pin e per la consegna.

```bash
python3 -B scripts/gen_r3_runbook_delivery.py "$SOURCE_COMMIT" --quota \
  --books "$BOOKS" --delivery "$DELIVERY"
```

Custodire il digest di `SHA256SUMS` e i pin dei quattro book. I book
contengono lo SHA del manifesto e verificano l’intera consegna prima di
invocare Python isolato. Impostare `OUF_R3_QUOTA_DELIVERY`,
`OUF_R3_QUOTA_PYTHON` e `OUF_R3_QUOTA_PYTHON_SHA256` dai binding approvati.
Per l’ingresso equivalente dai wrapper v40 della consegna, fornire anche
`OUF_R3_QUOTA_MANIFEST_SHA256` e passare `quota 43` o `quota 44` prima
degli argomenti del controller.

### Profilo privato A2 della finestra

1. Partire dal profilo A2 della finestra adapter, con issue e upgrade fino alla 41 e start, stop e probe fino alla 43. Conservare `semanticT2Base.books` e i pin della 42 per l’adapter in esercizio in quel profilo. Impostare `commit` al commit Deploy approvato e aggiungere `r3QuotaBooks` con `delivery` assoluto e il binding `python` con `path` e `sha256`.
2. Pubblicare i quattro book generati in un commit artefatto approvato con percorsi `ops/vps/r3-{issue,upgrade}-v{43,44}.sh`. Confrontare i blob con `r3-runbook-pins-v43-v44-quota.json`. Legare i quattro ruoli issue/upgrade di 43 e 44 al commit artefatto. Aggiungere i commit artefatto per start, stop e probe della 44.
3. Preparare il profilo con il generatore dei pin e installarlo con i passaggi plan e apply A2. Verificare la testa del profilo 44 e il set dei ruoli. I book quota per issue/upgrade richiedono gli input e l’autorità della finestra. Il controller root li invoca dalla consegna verificata.

```bash
python3 -I -B scripts/pin-semantic-t2-a2.py --quota \
  --repo "$DEPLOY_CLONE" --draft "$DRAFT" --artifacts "$ARTIFACT_COMMITS" \
  --deploy-commit "$DEPLOY_COMMIT" --output "$PRIVATE_PROFILE"
```

[Installazione A2](PROCEDURE_RILASCIO.md#12-aggiornare-il-profilo-privato-e-installare-lesecutore)

### Qualifica

Il workflow D-107 genera i book 43/44, verifica la consegna ed esercita la catena firmata 42 → 43 → 44 con Docker, rootfs e systemd simulati. Lo scenario VM `g3/adapter-switch-quota` usa lo stesso percorso con un’identità adapter sintetica derivata dai due manifest Gateway #152. `g3/adapter-switch-retained-quota` conserva la qualifica HTTP nativa dell’adapter sopra il southbound con quota già montata. Il CREATE con Docker 29.8.1, le sonde APISIX e la qualifica sul binding effettivo del sito restano verifiche esplicite. [Workflow D-107](../.github/workflows/semantic-provider-d107.yml) · [Matrice G3](../tests/vm/g3/scenario.json)

## Finestra presidiata

L’operatore approva un documento root:root `0600` con schema `ouf.semantic-provider-quota-window.v1`, `opensAt` e `closesAt` come secondi Unix interi. L’intervallo include l’apertura ed esclude la chiusura. I comandi della migrazione usano il medesimo documento fissato per hash. Se un comando ha effetti parziali alla chiusura, conservarne i file di custodia per la riconciliazione.

1. Rilevare la testa R3 effettiva e i digest di wrapper, configurazione e runtime installati. Usare il percorso R3 esistente per fermare la coppia e verificare lease `QUIESCED`, epoche terminali e consumatori del file fermi. Leggere lo SHA-256 della sorgente montata indicata dal frame firmato.
2. Eseguire `plan` e confrontare la ricevuta con la testa in esercizio. `routes` mostra la quota effettiva per ciascun metodo e il digest del lettore espanso. Solo dopo la review eseguire `stage` con lo stesso input e il digest del piano. Il piano con tutti i binding è conservato nella ricevuta privata dello staging.

```bash
R3=(--r3-version "$VERSION" --r3-head-sha256 "$HEAD_SHA"
    --r3-wrapper-sha256 "$WRAPPER_SHA" --r3-configuration-sha256 "$CONFIG_SHA"
    --r3-runtime-sha256 "$RUNTIME_SHA" --adapter-cid "$PREDECESSOR_ADAPTER_CID"
    --southbound-cid "$PREDECESSOR_SOUTHBOUND_CID")
W=(--window "$WINDOW_FILE" --window-sha256 "$WINDOW_SHA")
IN=(--routes-sha256 "$ROUTES_SHA" --profile "$PROFILE" --profile-sha256 "$PROFILE_SHA")
bash "$Q" plan "${W[@]}" "${R3[@]}" "${IN[@]}"
bash "$Q" stage "${W[@]}" "${R3[@]}" "${IN[@]}" --plan-sha256 "$PLAN_SHA"
```

Il claim è `/etc/ouf/deploy-snapshots/semantic-provider-quota-d107`. Conservare `migration.json`, `predecessor-apisix.yaml` e `candidate-apisix.yaml`. Il file montato dal predecessore resta al suo percorso. Un’interruzione dello staging richiede la riconciliazione del claim esistente.

### B1, acceptance e R3

1. Usare `scripts/create-semantic-provider-d107-southbound.py` come root, prima con `--plan`, poi con `--apply --plan-sha256` dopo la review. L’owner sceglie il nome distinto e la transazione di 32 cifre esadecimali. Il controller crea un solo southbound `created` con lo stesso digest immagine del predecessore e le reti, gli IP e gli alias del suo profilo accettato. Usa i bind di `plan.candidateRoutes`, `plan.dataMount` in sola lettura e `plan.stateMount` scrivibile con propagazione privata. Docker assegna le MAC secondo la [regola corrente](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026).

   ```bash
   CREATE=(scripts/create-semantic-provider-d107-southbound.py "${W[@]}"
           --migration-sha256 "$MIGRATION_SHA"
           --acceptance "$PREDECESSOR_ACCEPTANCE" --acceptance-sha256 "$PREDECESSOR_ACCEPTANCE_SHA"
           --name "$CANDIDATE_NAME" --transaction "$CANDIDATE_TRANSACTION"
           --docker "$DOCKER" --docker-sha256 "$DOCKER_SHA" --docker-socket "$DOCKER_SOCKET"
           --output-directory "$CREATE_OUTPUT")
   python3 -I -B "${CREATE[@]}" --plan
   python3 -I -B "${CREATE[@]}" --apply --plan-sha256 "$CREATE_PLAN_SHA"
   ```

   Usare il socket locale in forma `unix:///…` e una directory di output nuova sotto un genitore protetto. `result.json` contiene i binding `template` e `context` da copiare nell’indice A2. Se Docker rifiuta l’IP perché già assegnato al predecessore fermo, l’esito è `D107_CREATE_ADDRESS_CONFLICT`. Il caso è coperto in simulazione. La coesistenza dei due container con gli stessi IP richiede una prova sul Docker reale. Se la pubblicazione o la rimozione di compensazione fallisce, l’esito `HELD` riporta il CID da riconciliare prima di ogni nuovo tentativo.
2. Per A2 usare un indice privato con i binding `{path, sha256}` di `acceptance` del predecessore, `template` OCI indipendente e `context` Docker del nuovo southbound. Con la testa 42 aggiungere `predecessorRecipes` legato al risultato B1 rev. 6 D-115 da confrontare con l’acceptance esatta. Il template mantiene i campi del predecessore e inserisce i due bind nelle posizioni OCI previste. `a2-plan` e `a2-stage` verificano il CID `created`, i suoi bind e la transazione. Conservano in `$CLAIM/a2` i nuovi riferimenti della coppia e il `candidate.json`, mantenendo la provenienza dell’adapter e del peer già accettati. Acquisire l’evidenza rootfs D-042 per il nuovo southbound e legare quella dell’adapter conservato al nuovo `aSuccessors`.
3. Aggiungere all’indice B1 `rootfs` e `recreation` come binding del risultato D-042 e di `$CLAIM/a2/candidate.json`. `preparationA` usa `root`, `planSha256` e `files` (`manifest`, `result`, `semanticPeer`, `successors`) dei byte preparati da A2. `b1-plan` e `b1-stage` compilano e rileggono i bind. Il risultato è `$CLAIM/b1/result.json` con la revisione 5 del contratto D-107. Mantiene i riferimenti della ricetta adapter accettata in D-115.
4. Usare `scripts/issue-semantic-provider-acceptance-v51.py` con `--plan`, poi `--apply --plan-sha256`, gli argomenti v5.1 della nuova generazione, `--recipes-result "$CLAIM/b1/result.json"`, `--recipes-result-sha256 "$RECIPES_SHA"` e `"${W[@]}"`. L’issuer verifica la custodia D-042 e firma l’acceptance senza autorizzare lease o start.
5. Eseguire `projection` con launch e policy della ricetta B1. Il controllo TLS v15 resta applicato. Il file viene creato in una directory root:root `0700` con modo `0600`. Usare il digest restituito per il binding `southbound/routesProjection` nell’indice R3.

```bash
A2=("${W[@]}" "${R3[@]}" --migration-sha256 "$MIGRATION_SHA"
    --inputs "$A2_INPUTS" --inputs-sha256 "$A2_INPUTS_SHA")
bash "$Q" a2-plan "${A2[@]}"
bash "$Q" a2-stage "${A2[@]}" --plan-sha256 "$A2_PLAN_SHA"
B1=("${W[@]}" "${R3[@]}" --migration-sha256 "$MIGRATION_SHA"
    --inputs "$B1_INPUTS" --inputs-sha256 "$B1_INPUTS_SHA")
bash "$Q" b1-plan "${B1[@]}"
bash "$Q" b1-stage "${B1[@]}" --plan-sha256 "$B1_PLAN_SHA"
bash "$Q" projection "${W[@]}" --migration-sha256 "$MIGRATION_SHA" --output "$PROJECTION" \
  --routes "$CLAIM/candidate-apisix.yaml" --routes-sha256 "$CANDIDATE_ROUTES_SHA" \
  --southbound-launch "$SOUTH_LAUNCH" --southbound-launch-sha256 "$SOUTH_LAUNCH_SHA" \
  --southbound-policy "$SOUTH_POLICY" --southbound-policy-sha256 "$SOUTH_POLICY_SHA" \
  --adapter-launch "$ADAPTER_LAUNCH" --adapter-launch-sha256 "$ADAPTER_LAUNCH_SHA" \
  --openssl "$OPENSSL" --openssl-sha256 "$OPENSSL_SHA"
```

6. Preparare l’indice R3 della coppia candidata con le ricette B1, l’acceptance firmata, la proiezione e `quotaMigration` legato a `$CLAIM/migration.json`. Usare gli argomenti del [percorso R3 esistente](OUF_SEMANTIC_PROVIDER_R3_UPGRADE.md#sequenza-operativa) dalla consegna di D-107 e il `compositionCeiling` in uso. Per `scripts/issue-semantic-provider-operation-authorization.py` usare `--supersede` e `"${W[@]}"` sia al plan sia all’apply. L’issuer verifica anche la firma dell’acceptance. Eseguire plan e apply con `r3-issue-v43.sh` e `r3-upgrade-v43.sh` dalla consegna generata. I book prendono gli argomenti dei controller, compresi i binding dell’indice e della finestra. L’upgrade ricompone la chiusura firmata, prepara la registry del nuovo southbound e seleziona la nuova versione con lo switch R3. Il frame observer verifica al create i due bind effettivi e tutti i precedenti digest di file, incluso quello integrale di APISIX.
7. Con il successore selezionato e fermo, `activate` confronta la testa R3 firmata con l’acceptance, la policy, i bind Docker, i byte candidati e la quota iniziale fissata nel piano. `SUCCESSOR_R3` contiene le stesse opzioni di `R3` con i digest e i CID del successore. Eseguire lo start R3 e le sonde POST/GET nella finestra. In qualifica, `QualifiedRoutes` usa un APISIX effimero e i byte forniti tramite `OUF_D107_GATEWAY_ARTIFACT` e `OUF_D107_GATEWAY_ARTIFACT_SHA256`. Provare il 503 con file assente o invalido e il passaggio con il file `200/60`. Per GET e POST verificare il 429 alla richiesta 201, `Retry-After`, il reset a fine finestra e l’origine del 429 secondo D-118.

```bash
bash "$Q" activate "${W[@]}" "${SUCCESSOR_R3[@]}" --migration-sha256 "$MIGRATION_SHA" \
  --acceptance-sha256 "$ACCEPTANCE_SHA"
```

### Primo ritorno D-080

Fermare la coppia candidata nella finestra con il percorso R3 e riconciliare eventuali effetti parziali. Ricomporre l’indice R3 con i binding originari del predecessore, la sua acceptance firmata e lo stesso `quotaMigration`. Vincolare il journal QUIESCED corrente. Ripristinare la revisione originale del profilo vincolata dall’acceptance di 42. Emettere e installare 44 con `r3-issue-v44.sh`, `r3-upgrade-v44.sh` e gli stessi controlli di finestra. La nuova sequenza seleziona il CID originale e mantiene i journal di entrambi i southbound. Prima dello start, `verify-return` confronta la catena, il bind originale, i byte conservati e l’acceptance. Le sonde POST/GET del predecessore usano la quota per rotta rilevata al piano.

```bash
bash "$Q" verify-return "${W[@]}" "${RETURN_R3[@]}" --migration-sha256 "$MIGRATION_SHA" \
  --acceptance-sha256 "$PREDECESSOR_ACCEPTANCE_SHA"
```

## Rilascio ordinario

A migrazione verificata e southbound avviato, `read` osserva i byte dal VPS e dal mount effettivo del processo Docker. `apply` richiede il digest corrente e una revisione del profilo. Il lock serializza le operazioni. Il controller scrive prima lo snapshot privato, sostituisce il file dati atomicamente e rilegge la coppia dal mount. Il percorso ordinario usa il lettore e il mount già firmati e non invoca D-052, B1, acceptance o R3.

```bash
bash "$Q" read
bash "$Q" apply --release "$NEW_RELEASE" --current-sha256 "$CURRENT_SHA" \
  --profile "$PROFILE" --profile-sha256 "$PROFILE_SHA"
bash "$Q" read
```

`return` usa lo snapshot della pubblicazione in testa e ripubblica esattamente i byte precedenti. `apply` e `return` richiedono una `--release` valida e libera anche se la quota risulta invariata. Una pubblicazione interrotta che ha spostato la testa si riconcilia per lo stesso ID. `reconcile` verifica i byte osservati e registra quale dei due lati è presente. Se la sorgente non corrisponde a nessuno dei due, fermarsi e conservare la custodia.

```bash
bash "$Q" return --release "$RETURN_RELEASE" --from-release "$CURRENT_RELEASE" \
  --current-sha256 "$CURRENT_SHA"
bash "$Q" reconcile --release "$INTERRUPTED_RELEASE"
```
