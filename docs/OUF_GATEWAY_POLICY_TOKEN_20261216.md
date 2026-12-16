# Rinnovo del token del Gateway con un solo ambito

`ouf-gateway-policy-token` chiedeva un token senza indicare ambiti e viveva dei predefiniti del client. L'operazione
`gateway-policy-token` gli fa usare il programma comune `refresh-policy-token.py`, che chiede `authorization.bundle.read`.
Client, segreto, cartella, timer e regole aggiuntive già presenti restano gli stessi.

## Che cosa viene scritto

| File | Scopo |
|---|---|
| `/etc/ouf/policy-token/gateway.conf` | Configurazione per il programma comune. Contiene il percorso del segreto, mai il segreto |
| `ouf-gateway-policy-token.service.d/50-ouf-explicit-scope.conf` | Sceglie programma e configurazione |
| `ouf-policy-token@.service.d/50-ouf-keep-token.conf` | Correzione comune, vale anche per UDP e Onboarding |

**Correzione comune.** Con `RuntimeDirectory`, a ogni avvio systemd riassegna a root la cartella e il token. Se l'IAM
rifiutava o non rispondeva, il servizio perdeva subito anche il token precedente, ancora valido. Ora la cartella la crea
il servizio stesso prima di partire, e il programma la assegna al suo lettore. Il servizio continua a scrivere soltanto
lì. La correzione cambia quindi anche i rinnovi di UDP e Onboarding: il riepilogo del plan li nomina, con i file.

## Esecuzione

1. Il commit di `main` deve essere quello installato nell'esecutore A2. Dopo il merge va reinstallato, come per ogni
   altra operazione, altrimenti il workflow si ferma con `PROTECTED_REF_DRIFT`.
2. Avviare a mano **Gateway policy token renewal** con `action: install`.
3. `plan` non cambia nulla. Controlla le impronte dei due programmi, legge le regole aggiuntive e prova una richiesta
   all'IAM in una cartella temporanea. Il riepilogo elenca le direttive conservate.
4. Approvare l'ambiente `ouf-vps-privileged`. `apply` rifà i controlli: se il server è cambiato si ferma. Poi installa,
   rinnova i token di Gateway, UDP e Onboarding e verifica.

**Se l'installazione non riesce**, toglie solo ciò che ha aggiunto, e solo se in quel momento il rinnovo precedente
ottiene ancora l'ambito. Altrimenti lascia i file nuovi, completi, e i timer riprovano da soli.

**Ritorno:** stesso workflow con `action: return`. Toglie i due file del Gateway e lascia la correzione comune. Si ferma
senza cambiare nulla se il programma precedente non otterrebbe più l'ambito, cioè dopo lo spostamento dei predefiniti del
client MCP, o se l'IAM non risponde.

**Interruzioni:** in ogni punto sia la definizione caricata sia quella scritta rinnovano il token. Basta rilanciare la
stessa azione per completarla: anche una sola rilettura mancante di systemd risulta come lavoro da fare.

## Codici di arresto

| Codice | Significato |
|---|---|
| `GATEWAY_TOKEN_DROP_IN_NOT_UNDERSTOOD` | Una regola aggiuntiva usa una direttiva non prevista, indicata nel riepilogo. Va valutata e aggiunta a `KNOWN` |
| `GATEWAY_TOKEN_SECRET_PATH_NOT_FOUND` | Il programma precedente non nomina un solo file privato di root |
| `GATEWAY_TOKEN_IAM_REFUSED_OR_UNAVAILABLE` | L'IAM non concede il token con l'ambito richiesto |
| `GATEWAY_TOKEN_IDENTITY_CHANGED` | Il nuovo token avrebbe emittente, client, destinatario o attributi diversi |
| `GATEWAY_TOKEN_RETURN_WOULD_LOSE_SCOPE` | Il rinnovo precedente non otterrebbe più l'ambito: il ritorno è rifiutato |
| `GATEWAY_TOKEN_UNIT_RELOAD_PENDING` | Qualcun altro ha cambiato un'unità senza farla rileggere a systemd |
| `GATEWAY_TOKEN_PROGRAM_DRIFT` | Uno dei due programmi non ha l'impronta nota |

Codici di `apply`: `GATEWAY_TOKEN_INSTALL_FAILED_AND_RETURNED` (tornato al rinnovo precedente) e
`GATEWAY_TOKEN_RENEWAL_PENDING` (file nuovi in uso, i timer riprovano; rilanciare `install` per la verifica finale).

## Limiti

Finché i predefiniti restano sul client, Keycloak li aggiunge al token anche se non richiesti. Il token ha un solo ambito
dopo il loro spostamento.

## Prove

`tests/test_gateway_policy_token.py` usa systemd, timer e programma veri su una macchina usa e getta, con un IAM simulato.
Copre rifiuto, IAM spento, `/run` vuota, scrittura interrotta, ritorno e interruzione prima di ogni effetto.
