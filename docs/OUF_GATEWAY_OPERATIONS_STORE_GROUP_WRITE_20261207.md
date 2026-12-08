# Gateway T2 D4 · Permessi dello store operativo

L'autorità usa il database SQLite operativo esistente. Configurare il suo `install.groupAdd` con il GID effettivo della directory dello store. L'apply conserva UID, GID e contenuto. Aggiunge un drop-in per unità con `StateDirectoryMode=2770` e `UMask=0007`. Imposta `2770` sulla directory e `0660` sul database e sui file `-wal` e `-shm` presenti.

## Parametri

| Parametro | Valore predefinito o atteso |
| --- | --- |
| `--store` | `/var/lib/ouf-gateway-operations/gateway-operations.sqlite` |
| `--state-root` | `/var/lib`, radice effettiva di `StateDirectory` per il manager systemd |
| `--unit-directory` | `/etc/systemd/system`, radice persistente dei drop-in del manager |
| `--unit` | `ouf-gateway-authority-mandates-probe.service`, `ouf-gateway-etcd-probe.service`, `ouf-gateway-operational-collector.service`. Ripetere l'opzione con l'intero elenco se l'installazione differisce. |
| `--store-gid` | GID letto dalla directory. Se indicato, il valore è verificato prima di procedere. |
| `--systemctl`, `--timeout` | `/usr/bin/systemctl`, 45 secondi per comando |
| `--probe-user` | Account locale non root, diverso dai proprietari delle voci verificate (per esempio `nobody`). La prova lo aggiunge al gruppo dello store come gruppo supplementare, come fa `groupAdd` per il container: non serve che ne sia membro sull'host. |
| `--journal` | Nuovo file in una directory privata root già esistente. Conservare il journal `0600` sul nodo. |

Ogni unità selezionata deve gestire la sola `StateDirectory` dello store con UID e GID corrispondenti. L'apply sospende l'operazione in presenza di ACL estese sullo store, link simbolici o file SQLite con più hard link. Questi casi richiedono la verifica locale dei permessi prima di autorizzare il cambio.

## Procedura

Sul nodo Linux, usare Python 3.10 o successivo come root. Prima di approvare il plan, porre in quiescenza i writer, l'autorità e i timer che potrebbero avviarli. Mantenere la quiescenza fino a `APPLIED`. Usare lo stesso elenco completo di unità e gli stessi parametri per tutta l'operazione.

```bash
script=scripts/apply-gateway-operations-store-group-write-20261207.py
: "${probe_user:?}" "${journal:?}"
sudo python3 "$script" --plan --probe-user "$probe_user" --journal "$journal"
```

Leggere le differenze per unità e voce dello store. Impostare `approved` sul `planSha256` approvato. Il plan osserva modi, identità dei file e configurazione caricata, senza scrivere un journal o eseguire il probe.

```bash
: "${approved:?}"
sudo python3 "$script" --apply --probe-user "$probe_user" --journal "$journal" --plan-sha256 "$approved"
sudo python3 "$script" --verify --probe-user "$probe_user" --journal "$journal"
```

L'apply registra la preimmagine prima delle modifiche, esegue `daemon-reload`, controlla i due valori effettivi nel manager e poi applica i modi allo store. `APPLIED` e `VERIFIED` attestano la lettura del manager, l'accesso in lettura/scrittura come utente di gruppo e la creazione/rimozione di un file di prova separato con GID ereditato e modo `0660`. Nessun file SQLite viene aperto in scrittura dal probe. Il nuovo `UMask` vale per le invocazioni successive al reload. Riattivare normalmente writer e timer, poi rieseguire `--verify` per includere i sidecar creati in esercizio. Ripetendo l'apply con lo stesso journal e hash, si ottiene `ALREADY_APPLIED` dopo la verifica.

## Ritorno

Porre di nuovo in quiescenza writer, autorità e timer. Usare lo stesso journal e lo stesso hash.

```bash
sudo python3 "$script" --return --probe-user "$probe_user" --journal "$journal" --plan-sha256 "$approved"
```

`RETURNED` attesta il ripristino dei modi catturati, la rimozione dei drop-in introdotti e la verifica delle impostazioni originali dopo `daemon-reload`. Il ritorno richiede le stesse identità e presenze di database e sidecar catturate nel plan. Se i sidecar erano assenti, arrestare normalmente i writer e lasciare che SQLite li gestisca. Se un file preesistente è stato sostituito o manca al ritorno, lo script restituisce `HELD` e conserva il journal. Dopo un'interruzione, mantenere la quiescenza e usare lo stesso journal e hash per riprendere la stessa operazione o autorizzare `--return`.
