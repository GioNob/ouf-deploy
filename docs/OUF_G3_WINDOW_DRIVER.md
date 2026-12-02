# Finestra g3 · guida operatore

Prima di aprire la finestra, predisporre il comando fisso `g3` per eseguire
`python3 -I -B …/scripts/g3-window.py` dalla consegna 63o revisionata. Usare il pin
qualificato del driver e il checkout locale pulito approvato per la consegna 63o.
Presidiare la finestra e riservarla alla coorte. Confermare il mandato Ed25519
`OPERATE` per avanti e ritorno e i grant HUMAN per le letture MCP.

La ricevuta privata `/root/ouf-g3-window.json` è root:root `0600`. La
predisposizione fornisce `opensAt` e `closesAt` in secondi Unix,
`tickSeconds`, `renewalMarginSeconds`, `applyBudgetSeconds`, `checkout`,
`commit`, `claimRoots` e i riferimenti `{path,sha256}` per `python`,
`autostartConfig`, `smoke` e `baseline`. Il profilo smoke privato lega origine HTTPS,
issuer, soggetto, tenant e percorso della credenziale HUMAN. `paths` e
`stateParent` consentono di predisporre i percorsi locali. Tutti questi dati
si preparano fuori dal repository.

La ricevuta `baseline` fissa la sequenza autorizzata e le epoche dei due ruoli.
Per il fascicolo v5 contiene `{"sequence":37,"epochs":{"adapter":40,"southbound":40}}`.
Il driver confronta questi valori con la testa autenticata e i reader nel
preflight e li vincola al piano di stop.

```text
g3 status
g3 plan <passo>
g3 apply <passo> --plan-sha256 <digest>
g3 return plan
g3 return apply --plan-sha256 <digest>
```

Leggere `next` e le evidenze con `status`, rivedere il piano e copiare il
digest mostrato. Ogni apply conclude al massimo il passo selezionato. Il
preflight può precedere l'apertura e legge i binding live. In `site-approval`
rivedere sito e profilo. In `nft-review` rivedere entrambi i listati popolati
prima di registrare l'approvazione n. 6.

| Ramo | Sequenza |
| --- | --- |
| Avanti | `preflight → delivery → site → site-approval → nft-review → stop → stage → issue → cas → upgrade → finalize → start → smoke` |
| R1 | Con N autenticata, `return` seleziona `restore → start → smoke`. L'assenza di effetti D-050 consente di iniziare da `start`. Se lo staging è registrato e il fence è assente, serve la ricevuta `restore` legata al piano D-050. |
| R2 | Da N+1 autenticata, anche con puntatore g2, `return` apre il tentativo inverso. `stop` si esegue se g3 è in esercizio. Seguono `stage → issue → cas → upgrade → finalize → start → smoke`. |
| R3 | Il CAS inverso può registrare `REVERSE_SEAL_CHANGED`. `return` apre un nuovo tentativo dalla testa già emessa. Si riparte da `stage` ed `issue` emette N+3. |

Dopo un'interruzione, rileggere `status`. `pending: done` indica una ricevuta
recuperabile con lo stesso apply. Una ripresa riusa il digest selezionato e il
claim originale quando il controller lo consente. `pending: replan` richiede
un nuovo piano. `HELD` mostra in `missing` la prova necessaria. Dopo un reboot
del ritorno con il solo predecessore, `return` può aprire il contesto del boot
corrente. Se il successore è già pubblicato, riprendere `issue` con il digest
originale e registrare l'emissione prima del ritorno D-080. Un claim di firma
con esito incerto e firma preparata assente richiede riconciliazione. Per
start e stop il driver verifica anche l'esito positivo del processo e il
digest del suo stdout.

`apply stop` ha un limite di 80 secondi, ridotto se la finestra chiude prima.
Il piano di `operate` lega un timeout di 40 secondi per la richiesta Docker e
per la successiva attesa del readback. Alla scadenza, leggere `status` e le
evidenze conservate prima di procedere.

Dopo un reboot fra CAS avanti e upgrade, `status` mostra
`HELD / FORWARD_POST_CAS_REBOOT`. `return plan` e `return apply` verificano
sotto i lock D-050 la testa N+1, selezione e ricevuta g3, wrapper N,
fence, CID fermi, epoche terminali e guard del boot corrente con coppia g3
vuota conforme. Con queste prove `status` propone solo R2. Il piano inverso
lega quel guard, firma N+2 sul sigillo g2 rilevato e lo rilegge prima del CAS.
Un sigillo cambiato dopo la firma richiede N+3. Il finalize rilascia il fence
dopo la verifica dell'upgrade.

La custodia si trova nella directory root:root `0700` `g3-<digest finestra>`,
accanto alla ricevuta o sotto `stateParent`. Conservare la custodia e la
consegna per tutta la vita della selezione g3. `smoke` lega la testa, il
puntatore, le epoche, il supervisore e il lease allo start. Per g3 verifica
anche la ripubblicazione dell'ammissione su un tick successivo. Il driver
ricontrolla la scadenza prima di pubblicare `APPLICATION_PASS`.

