# D-107 · Quota ordinaria del provider semantico

La finestra presidiata migra una volta le rotte POST SPARQL e GET fetch. La configurazione candidata include il lettore di 69a nel file `apisix.yaml`, vincolato per SHA-256 integrale. Il file dati letto da entrambe le rotte è `/run/ouf-semantic-provider/quota/quota.json`. Il southbound vede in sola lettura la directory dedicata, così un rename del file sul VPS è visibile al processo già in esecuzione. Un bind del singolo file conserverebbe l’inode precedente.

Il lettore 69a richiede anche uno stato scrivibile condiviso tra i worker e le istanze sullo stesso host. Lo staging prepara due directory distinte `search` e `fetch`, con seed `0 0\n`, sotto `state/`. La ricetta southbound e il generatore Gateway usano `/run/ouf-semantic-provider/quota-state` nel container.

## Consegna e input

Usare una copia consegnata in custodia root. L’operatore verifica il digest della consegna e il commit approvato prima di estrarla. Il launcher verifica lo SHA-256 di Python e invoca il controller isolato. Gli esempi assumono Bash e sessione root sul VPS, con `Q` impostato al percorso di `ops/vps/semantic-provider-quota-d107.sh` nella consegna.

Nel profilo d’installazione `profili/esecutore-privilegiato.json`, impostare le due voci piatte in `gateway.values`. Passare al controller il percorso e il digest dei byte della revisione privata approvata. Il controller richiede `200/60` per lo staging e usa i valori della revisione fornita nei rilasci successivi.

```json
{
  "gateway.rateLimits.semanticProvider.count": 200,
  "gateway.rateLimits.semanticProvider.timeWindowSeconds": 60
}
```

Il file dati contiene i campi `count` e `timeWindowSeconds` interi. I rispettivi intervalli inclusivi sono 1–1000 e 1–3600. Un file assente o invalido è un errore del lettore 69a e blocca le chiamate.

## Finestra presidiata

1. Rilevare la testa R3 effettiva e i digest di wrapper, configurazione e runtime installati. Usare il percorso R3 esistente per fermare la coppia e verificare lease `QUIESCED`, epoche terminali e consumatori del file fermi. Leggere lo SHA-256 della sorgente montata indicata dal frame firmato. Consegnare in custodia root anche `tools/lua/limit_semantic_provider.lua` del commit 69a qualificato, in LF, con il digest approvato.
2. Eseguire `plan` e confrontare la ricevuta con la testa in esercizio. `plan.routes` mostra la coppia di valori realmente presente per ognuna delle rotte. Il piano espone i digest di entrambi i file APISIX e dei due reader espansi, senza riportare materiale TLS o OIDC. Solo dopo la review eseguire `stage` con lo stesso input e il digest del piano.

```bash
R3=(--r3-version "$VERSION" --r3-head-sha256 "$HEAD_SHA"
    --r3-wrapper-sha256 "$WRAPPER_SHA" --r3-configuration-sha256 "$CONFIG_SHA"
    --r3-runtime-sha256 "$RUNTIME_SHA" --adapter-cid "$PREDECESSOR_ADAPTER_CID"
    --southbound-cid "$PREDECESSOR_SOUTHBOUND_CID")
IN=(--routes-sha256 "$ROUTES_SHA" --reader "$READER" --reader-sha256 "$READER_SHA"
    --profile "$PROFILE" --profile-sha256 "$PROFILE_SHA")
bash "$Q" plan "${R3[@]}" "${IN[@]}"
bash "$Q" stage "${R3[@]}" "${IN[@]}" --plan-sha256 "$PLAN_SHA"
```

Il claim è `/etc/ouf/deploy-snapshots/semantic-provider-quota-d107`. Conservare `migration.json`, `predecessor-apisix.yaml` e `candidate-apisix.yaml`. Il file montato dal predecessore resta al suo percorso. Un’interruzione dello staging richiede la riconciliazione del claim esistente.

### B1, acceptance e R3

**Punto di arresto della consegna.** Il B1 attuale verifica sorgenti file e bind in sola lettura. Il frame observer verifica file regolari. Il southbound richiede due mount di directory e un diverso bind della sorgente APISIX. L’upgrade R3 in `tools/semantic_provider_r3/upgrade.py` esige gli stessi CID e Docker fissa i mount alla creazione. Prima della finestra serve una consegna qualificata per B1, acceptance e R3 che autorizzi e verifichi quei mount e selezioni il successore mantenendo disponibile il predecessore. I launcher storici per D-052 e D-053 non preparano questa transizione.

Una volta disponibili i nuovi artefatti governati, vincolare la ricetta al digest integrale di `candidate-apisix.yaml` e al mount `plan.dataMount` in sola lettura. Legare `plan.stateMount` alla sola directory di stato scrivibile del southbound. La proiezione per R3 usa lo stesso controllo TLS del lettore v15 e accetta i due reader solo quando il file corrisponde esattamente al delta preparato. L’output deve essere salvato in custodia root come `southbound/routesProjection` e vincolato per hash nell’indice di composizione.

```bash
bash "$Q" projection --migration-sha256 "$MIGRATION_SHA" --reader "$READER" \
  --routes "$CLAIM/candidate-apisix.yaml" --routes-sha256 "$CANDIDATE_ROUTES_SHA" \
  --southbound-launch "$SOUTH_LAUNCH" --southbound-launch-sha256 "$SOUTH_LAUNCH_SHA" \
  --southbound-policy "$SOUTH_POLICY" --southbound-policy-sha256 "$SOUTH_POLICY_SHA" \
  --adapter-launch "$ADAPTER_LAUNCH" --adapter-launch-sha256 "$ADAPTER_LAUNCH_SHA" \
  --openssl "$OPENSSL" --openssl-sha256 "$OPENSSL_SHA"
```

Con il successore già installato e fermo, `activate` confronta la nuova testa R3 firmata con l’acceptance, la policy, il bind Docker, la configurazione candidata e i `200/60` iniziali. `SUCCESSOR_R3` contiene le stesse opzioni di `R3` con i digest e i CID del successore. L’avvio e le sonde POST/GET si eseguono con la procedura R3 presidiata. Provare anche il diniego su file assente o invalido nell’ambiente di qualifica con il reader 69a prima di aprire il traffico.

```bash
bash "$Q" activate "${SUCCESSOR_R3[@]}" --migration-sha256 "$MIGRATION_SHA" \
  --acceptance-sha256 "$ACCEPTANCE_SHA"
```

### Primo ritorno D-080

Fermare la coppia candidata con il percorso R3 e riconciliare eventuali effetti parziali. Se la nuova testa è già stata firmata, il percorso di ritorno deve pubblicare una nuova sequenza che selezioni il predecessore esatto e la sua acceptance. Prima del riavvio verificare con `verify-return` la ricetta, il bind originale, i byte conservati e la quota storica. Le sonde POST/GET del predecessore usano la coppia per rotta rilevata al piano.

```bash
bash "$Q" verify-return "${RETURN_R3[@]}" --migration-sha256 "$MIGRATION_SHA" \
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

`return` usa lo snapshot della pubblicazione in testa e ripubblica esattamente i byte precedenti. Assegnare una nuova `--release` a ogni modifica o ritorno. Una pubblicazione interrotta che ha spostato la testa ma non ha ricevuta si riconcilia per lo stesso ID. `reconcile` verifica i byte osservati e registra quale dei due lati è presente. Se la sorgente non corrisponde a nessuno dei due, fermarsi e conservare la custodia.

```bash
bash "$Q" return --release "$RETURN_RELEASE" --from-release "$CURRENT_RELEASE" \
  --current-sha256 "$CURRENT_SHA"
bash "$Q" reconcile --release "$INTERRUPTED_RELEASE"
```
