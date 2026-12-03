# Finestra g3 · guida operatore

Prima di aprire la finestra, predisporre il comando fisso `g3` per eseguire
`python3 -I -B …/scripts/g3-window.py` dalla consegna 63o revisionata. Usare il pin
qualificato del driver e il checkout locale pulito approvato per la consegna 63o.
Presidiare la finestra e riservarla alla coorte. Confermare il mandato Ed25519
`OPERATE` per avanti e ritorno e i grant HUMAN per le letture MCP.

La ricevuta privata `/root/ouf-g3-window.json` è root:root `0600`. La
predisposizione fornisce `mode` (`g3` o `qualification-stop-r1`),
`opensAt` e `closesAt` in secondi Unix,
`tickSeconds`, `renewalMarginSeconds`, `applyBudgetSeconds`, `checkout`,
`commit`, `claimRoots` e i riferimenti `{path,sha256}` per `python`,
`autostartConfig`, `smoke` e `baseline`. Il profilo smoke privato lega origine HTTPS,
issuer, soggetto, tenant e percorso della credenziale HUMAN. `paths` e
`stateParent` consentono di predisporre i percorsi locali. Tutti questi dati
si preparano fuori dal repository. `status` mostra `mode`. Il digest della
finestra include la modalità e lega custodia e piani. Impostarla prima del
primo plan e conservare la stessa ricevuta per tutta la finestra.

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
| R1 | Con N autenticata, `return` seleziona `restore → start → smoke`. L'assenza di effetti D-050 consente di iniziare da `start`. Se lo staging è registrato e il fence è assente, serve la ricevuta `restore` legata al piano D-050. In entrambe le modalità, la selezione R1 e ogni plan/apply di start su R1 rileggono lo stop con il digest registrato e il piano approvato. Il boot dello stop deve coincidere con quello corrente. |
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

Dopo un reboot sul CAS avanti, il driver verifica prima se l'upgrade N+1
ha già pubblicato il risultato nativo. Se claim, risultato, binding
installati e guard verificano, `status` mostra `pending: done` e
`apply upgrade` registra il risultato con il digest già approvato. Le
precondizioni del finalize si verificano al relativo plan.

Se il wrapper è ancora N, `status` mostra `HELD / FORWARD_POST_CAS_REBOOT`.
`return plan` e `return apply` verificano sotto i lock D-050 la testa N+1,
selezione e ricevuta g3, wrapper N, fence, CID fermi, epoca terminale di
ciascun CID dalla ricevuta di stop e guard del boot corrente con coppia g3
vuota conforme. Con queste prove `status` propone R2. Il piano inverso
lega quel guard e le epoche, firma N+2 sul sigillo g2 rilevato e lo rilegge
prima del CAS. Un ulteriore reboot su g3 prima della firma di N+2 lascia R2
in `HELD / RETURN_REBOOT_GUARD_REQUALIFICATION_REQUIRED`. Un sigillo
cambiato dopo la firma richiede N+3. Il finalize rilascia il fence dopo la
verifica dell'upgrade.

La custodia si trova nella directory root:root `0700` `g3-<digest finestra>`,
accanto alla ricevuta o sotto `stateParent`. Solo `plan` può inizializzarla.
Conservare la custodia e la
consegna per tutta la vita della selezione g3. `smoke` lega la testa, il
puntatore, le epoche, il supervisore e il lease allo start. Per g3 verifica
anche la ripubblicazione dell'ammissione su un tick successivo. Il driver
ricontrolla la scadenza prima di pubblicare `APPLICATION_PASS`.

## Prova di qualifica stop→R1

Predisporre la ricevuta con `"mode": "qualification-stop-r1"`, un pin
qualificato con CI verde e una finestra esclusiva presidiata con tempo
riservato al recupero. Verificare mandato `OPERATE`, grant HUMAN e input
D-042/D-047 del runbook 40. In `g3 status` verificare
`mode=qualification-stop-r1`. Con `status` e i lettori R3 indipendenti
registrare boot, testa autenticata N, selezione e wrapper g2, CID ed epoche
dei due ruoli, supervisore `ACTIVE` e lease autorizzato.

Eseguire il plan e, dopo la review, l'apply con il digest di ciascun piano.
Per `site-approval` e `nft-review` usare le verifiche di sito, profilo e
listati già descritte.

```text
g3 status
g3 plan preflight
g3 apply preflight --plan-sha256 <digest-preflight>
g3 plan delivery
g3 apply delivery --plan-sha256 <digest-delivery>
g3 plan site
g3 apply site --plan-sha256 <digest-site>
g3 plan site-approval
g3 apply site-approval --plan-sha256 <digest-site-approval>
g3 plan nft-review
g3 apply nft-review --plan-sha256 <digest-nft-review>
g3 plan stop
g3 apply stop --plan-sha256 <digest-stop>
g3 status
```

Verificare due richieste stop, stessi CID fermi, epoche `DELETED`, broker
`CLEANED`, supervisore `WAITING`, journal `QUIESCED` e set provider `inet` e
`bridge` vuoti. Sullo stesso boot e sulla stessa N, senza fence né effetti
D-050, `status` indica `next=return`. `g3 plan stage` restituisce
`HELD / QUALIFICATION_STEP_NOT_ALLOWED`. Lo stesso codice blocca gli altri
passi esclusi in plan e apply, anche con digest. Per una rotta di ritorno
R2 o R3 il codice è `QUALIFICATION_RETURN_NOT_R1`.

```text
g3 return plan
g3 return apply --plan-sha256 <digest-return>
g3 status
g3 plan start
g3 apply start --plan-sha256 <digest-start>
g3 plan smoke
g3 apply smoke --plan-sha256 <digest-smoke>
g3 status
```

Attendere `R1_SELECTED` e `next=start` prima di pianificare lo start.
Per il PASS verificare due richieste start, stessi CID, epoche `STARTED`
incrementate di uno per ruolo, stessa invocazione del supervisore `ACTIVE`,
lease autorizzato, `APPLICATION_PASS`, `COMPLETE` e smoke MCP dal chatbot.

Su timeout o divergenza, conservare custodia e ricevute. Il fallback
`operate start` del runbook 40 richiede che driver e figli siano terminati e
che i lettori R3 riconfermino l'intero stato fermo su N/g2 nello stesso boot.
Preparare un nuovo piano `operate start` e applicarne il digest solo con i
gate nativi soddisfatti. Con stato parziale o incerto mantenere `HELD` e
riconciliare. Un recupero diretto riuscito lascia aperta la qualifica del
driver. [Contratto R3](OUF_SEMANTIC_PROVIDER_R3_OPERATE.md)

