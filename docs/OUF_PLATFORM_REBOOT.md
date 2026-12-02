# Reboot presidiato della piattaforma

La linea A4 prevede due esercizi distinti. Chiudere il primo sul kernel corrente con
il confronto delle ricevute e la lettura MCP. Aprire poi una nuova finestra, con una
nuova coppia di ricevute, per il kernel approvato (D-061 punto 2, D-094).

## Prima della finestra

- Verificare il pin installato del riavvio governato e la ricevuta di uno start
  presidiato riuscito. Verificare il digest del profilo privato, i livelli, i nomi
  gestiti, i due ruoli R3 e i container conservati. Usare l'inventario dell'host.
  [Riavvio governato](OUF_PLATFORM_RESTART.md)
- Concordare autorizzazione, operatore alla console, tempo massimo di ritorno di SSH
  e del runner e kernel di ritorno. Aprire **prima** la console fuori banda
  dell'hosting e verificare che permetta di selezionare la voce precedente di GRUB.
- Verificare l'ultima cattura cifrata fuori dal VPS, se disponibile, e annotarne il
  riferimento privato. Verificare che l'esecutore non abbia transazioni aperte.
  Riservare la finestra contro operazioni concorrenti su pacchetti, Docker e lifecycle.
- Per questo esercizio con start manuale verificare che l'unità di boot della
  piattaforma sia disabilitata. Se abilitata, usare il `disable` governato nella
  finestra autorizzata e verificarne l'esito. L'abilitazione richiede la ricevuta
  di uno start presidiato riuscito (D-063). Lasciare non installato l'avvio al
  boot di R3 finché vale D-048.
- Verificare Python ≥ 3.11, `jq`, accesso dell'utente ordinario a Docker, systemd,
  dpkg e al filesystem delle ricevute. Provare il solo comando R3 ammesso con
  `sudo -n`, interprete e lettore fissati. [Lettori R3](OUF_R3_READERS.md)
- Per g3 qualificare anche il plan della sonda C sul boot iniziale, con la
  consegna completa al pin A4 e un indice esplicito preparato come sotto.
  Conservare il risultato con il baseline. [Sonda C g3](#a4-g3--sonda-c)

Se un prerequisito obbligatorio manca, rinviare il reboot. Le ricevute e gli output
dei lifecycle sono in custodia privata dell'operatore (D-065). Il lettore scrive
JSON su stdout. La shell dell'operatore salva i documenti con permessi privati.
Usare directory nuove per ciascun esercizio e per il ritorno. Trasferire la
ricevuta iniziale fuori dall'host prima del reboot tramite il canale di custodia.

## Preparazione del terminale

In Bash sul VPS, sostituire i segnaposto e scegliere una directory privata già
predisposta per questo esercizio. Usare una copia revisionata del file Python
come stdin. Il lettore gira con l'utente ordinario. Usare i privilegi previsti
dai singoli runbook soltanto per le rispettive operazioni. Dopo il reboot
ricaricare le stesse variabili e funzioni dal profilo privato dell'operatore.

```bash
umask 077
set -euo pipefail
set -o noclobber
R='<directory-privata-esercizio>'
SRC='<file-reboot-receipt.py-revisionato>'
PLAT='<runbook-platform-restart.sh>'
R3='<runbook-r3-operate.sh>'
export OUF_INSTALL_ROOT='<radice-installazione>'
RUNNER='<unita-runner>'
SUP='<unita-supervisore-lease>'
COL='<unita-collector>'
RS='sudo -n <interprete-fissato> -I -B <lettore-r3-status-fissato>'
obs=(--receipts-dir "$R" --unit "$RUNNER" --unit "$SUP" --unit "$COL" --r3-status "$RS")
snap() {
  python3 -I -B - observe --phase "$1" "${obs[@]}" < "$SRC" > "$R/$2.json"
}
```

Usare una shell dedicata. Eseguire una riga alla volta e leggere ogni plan prima dell'apply. Qualsiasi
exit diverso da zero interrompe il passo. Conservare anche gli output parziali.
Per i comandi piattaforma, `pf` rappresenta l'invocazione nella shell autorizzata
del runbook. Se serve root, usare il canale operatore previsto dall'installazione.

```bash
pf() { bash "$PLAT" "$@"; }
r3() { AZIONE="$1" bash "$R3" "$2" "${@:3}"; }
```

## Esercizio a kernel invariato

1. **Ricevuta iniziale.** Acquisire `pre`. Verificare ID, release, immagini
   avviabili, versioni Docker/containerd e relativi hold, spazio sufficiente,
   unità attive, entrambi i ruoli R3 vivi e container conservati fermi. Accertare
   che la voce di avvio selezioni proprio il kernel corrente. `grubDefault` è
   il selettore del menu generato, che può essere un indice o un ID. In caso
   di `unreadable` verificare la voce dalla console autorizzata. Se identità,
   capacità o baseline restano indeterminate, fermarsi prima dello stop.

   ```bash
   snap pre pre
   jq -e 'all(.checks[]; .status != "FAIL") and all(.units[]; .ActiveState=="active")' "$R/pre.json"
   jq -e 'all(.r3.roles[]; .state=="STARTED" and .live)' "$R/pre.json"
   ```

2. **Stop governato R3.** Acquisire il plan, leggerne esito, azione e motivi,
   approvare il digest del solo plan corrente ed eseguire una volta l'apply.
   Conservare la ricevuta e verificare con il lettore fissato entrambi i ruoli
   arrestati. Un diniego o un ruolo ancora vivo richiede diagnosi con status,
   timeline e journal del supervisore prima di toccare la piattaforma.

   ```bash
   r3 stop plan > "$R/r3-stop-plan.json"
   F="$R/r3-stop-plan.json"
   jq -e '.status=="PLAN_READY" and .action=="stop"' "$F"
   D=$(jq -er .planSha256 "$F")
   r3 stop apply "$D" > "$R/r3-stop-apply.json"
   jq -e '.status=="SEMANTIC_PROVIDER_R3_STOPPED"' "$R/r3-stop-apply.json"
   ```

3. **Stop piattaforma.** Esaminare azione, profilo, inventario e motivi del plan.
   Autorizzare l'apply del digest solo con `PLAN_READY` e `plan.reasons` vuoto.
   Esigere `SUCCEEDED`, livelli completati e container gestiti fermi. Con
   `HELD`, timeout o modifica del plan conservare i parziali, rileggere
   l'inventario e riconciliare prima di pianificare ancora.

   ```bash
   pf plan stop > "$R/stop-plan.json"
   F="$R/stop-plan.json"
   jq -e '.status=="PLAN_READY" and .action=="stop" and .plan.reasons==[]' "$F"
   D=$(jq -er .planSha256 "$F")
   pf apply stop "$D" > "$R/stop-apply.json"
   jq -e '.status=="SUCCEEDED" and .action=="stop"' "$R/stop-apply.json"
   ```

4. **Reboot.** Solo dopo le due ricevute di stop, con console presidiata e
   copia privata di `pre` al sicuro, impartire una volta il reboot dalla shell
   autorizzata. In caso di esito incerto osservare la console.

   ```bash
   systemctl reboot
   ```

5. **Ritorno di SSH e runner.** Attendere fino a `<N-minuti-concordati>`.
   Verificare la stessa identità SSH, l'unità e il runner online nel controllo
   CI. Se SSH non torna, passare alla console fuori banda. Se il runner resta
   offline, raccogliere stato e journal e sospendere lo start.

   ```bash
   systemctl is-active "$RUNNER"
   ```

6. **Ricevuta intermedia.** `post-boot.json` usa `--phase post` e precede
   qualsiasi start. Verificare nuovo boot ID e kernel atteso, stato delle unità,
   assenza di avvii inattesi dei gestiti, di R3 o dei conservati. Con anomalie
   mantenere la piattaforma ferma e diagnosticare da console.

   ```bash
   snap post post-boot
   OLD=$(jq -er .bootId "$R/pre.json")
   K=$(jq -er .kernelRelease "$R/pre.json")
   jq -e --arg b "$OLD" --arg k "$K" '.bootId!=$b and .kernelRelease==$k' "$R/post-boot.json"
   ```

7. **Start presidiato della piattaforma.** Rivedere livelli, readiness e
   inventario. Con motivi nel plan fermarsi prima dell'apply e di R3. Con
   apply parziale conservare la ricevuta, verificare livello e container
   interessati e riconciliare lo stato prima di un nuovo plan.

   ```bash
   pf plan start > "$R/start-plan.json"
   F="$R/start-plan.json"
   jq -e '.status=="PLAN_READY" and .action=="start" and .plan.reasons==[]' "$F"
   D=$(jq -er .planSha256 "$F")
   pf apply start "$D" > "$R/start-apply.json"
   jq -e '.status=="SUCCEEDED" and .action=="start"' "$R/start-apply.json"
   ```

8. **Start governato R3.** Verificare il nuovo plan nel contesto del boot
   corrente e approvare il digest solo se ammissibile. A fronte di un diniego
   sospendere senza secondo apply. Usare i lettori di stato, epoca e supervisore
   e conservare la ricevuta per la riconciliazione.

   ```bash
   r3 start plan > "$R/r3-start-plan.json"
   F="$R/r3-start-plan.json"
   jq -e '.status=="PLAN_READY" and .action=="start"' "$F"
   D=$(jq -er .planSha256 "$F")
   r3 start apply "$D" > "$R/r3-start-apply.json"
   jq -e '.status=="SEMANTIC_PROVIDER_R3_STARTED"' "$R/r3-start-apply.json"
   ```

9. **Ricevuta finale.** Dopo la qualificazione di R3 acquisire `post`.
   Verificare anche stato/epoche di supervisore e lease secondo il profilo.
   Se un lettore fallisce, conservare il codice dal relativo `check` e
   sospendere la chiusura.

   ```bash
   snap post post
   ```

10. **Confronto locale.** Trasferire i JSON integri alla custodia locale.
    Usare la copia verificata del profilo dalla quale sono stati eseguiti
    i plan. Costruire `--managed` da **tutti** i membri dei livelli.
    Aggiungere i due nomi R3 se il profilo li richiede in esecuzione con gli
    stessi CID. Per `STARTED` il confronto richiede entrambi i ruoli vivi.
    Un exit diverso da zero lascia l'esercizio aperto. Conservare il confronto
    con i motivi e i due originali. Il digest rileva alterazioni dei byte
    canonici e va custodito con la provenienza delle ricevute. Il calcolo SHA-256
    usa il JSON senza `digest`, chiavi ordinate, escape ASCII e separatori `,` e `:`
    senza spazi. I campioni e `StartedAt` documentano gli avvii osservabili.

    ```bash
    L='<directory-custodia-locale>'
    SRC='<file-locale-reboot-receipt.py>'
    PROFILE='<profilo-privato-verificato>'
    names=$(jq -er '.levels[].containers[].containerName' "$PROFILE")
    args=(--expect-r3 STARTED)
    while IFS= read -r n; do args+=(--managed "$n"); done <<< "$names"
    cmp=(python3 -I -B "$SRC" compare "$L/pre.json" "$L/post.json")
    "${cmp[@]}" "${args[@]}" > "$L/confronto.json"
    ```

11. **Lettura applicativa.** Dopo `PASS`, l'operatore del chatbot esegue
    `ouf.system.status` sulla connessione prevista e conserva l'esito nella
    stessa custodia. Su errore aprire la diagnosi applicativa e trattenere il
    passaggio al kernel nuovo. Registrare insieme esito MCP, confronto e
    ricevute dei quattro apply.

### A4 g3 · sonda C

Dopo il confronto `PASS` e lo start governato, attendere supervisore `ACTIVE`,
epoche vive e lease `LEASE_READY`. Preparare un indice privato per questo
boot partendo dall'indice di emissione/upgrade della **testa corrente**.
Per N+1 D-114 usare l'indice dell'upgrade avanti, per esempio
`r3-forward.json` nel fascicolo. La relativa acceptance deve avere il
digest firmato da N+1. La sonda lo verifica attraverso i loader installati.

Nel blocco seguente valorizzare `C_DELIVERY` con la radice della consegna
verificata, `C_PYTHON` con il suo interprete Python ≥ 3.12, `C_HEAD_INDEX`
e `C_HEAD_INDEX_SHA256` con il binding dall'upgrade, `C_RECEIPTS` con la
directory privata di questa rilevazione e `C_SNAPSHOTS` con la radice
deploy-snapshots ammessa dalla sonda. Predisporre l'array Bash `C_RUNTIME`
con `--install-root`, wrapper corrente, Docker e socket, systemctl e
nft, con i rispettivi digest. Aggiungere `--southbound-ca` e il digest del
bundle approvato. Usare gli stessi binding per plan e apply.
[Argomenti della sonda](OUF_SEMANTIC_PROVIDER_C_PROBE.md#input-e-custodia)

```bash
set -euo pipefail
umask 077
set -C
C_OUT=$C_SNAPSHOTS/semantic-provider-c-probe-$(date -u +%Y%m%dT%H%M%SZ)
"$C_PYTHON" -I -B - "$C_DELIVERY" "$C_HEAD_INDEX" "$C_HEAD_INDEX_SHA256" "$C_RECEIPTS" "$C_OUT" <<'PY'
import sys

source, index_path, index_digest, receipts, output = sys.argv[1:]
sys.path.insert(0, source)
from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_journal as J
from tools.semantic_provider_r3 import compose as C

receipts = B.safe(receipts)
J.private_directory(B, receipts)
index = C.document(B.private(index_path, index_digest))
files = index["files"]
ref = files["coordinator"]
owner = B.document(B.private(ref["path"], ref["sha256"]))
path = owner["journalFile"]
raw = B.private(path)
journal = B.document(raw)
B.need(journal["generation"] == 3 and journal["owner"] == ref["sha256"]
       and journal["bootId"] == J.current_boot_id() and journal["state"] == "LEASE_READY"
       and journal["leaseAuthorized"] is True and journal["startAuthorized"] is False,
       "A4_C_CURRENT_JOURNAL_REQUIRED")
files["coordinationJournal"] = {"path": path, "sha256": B.sha(raw)}
payload = C.canonical(index)
B.write_once(receipts / "c-inputs.json", payload)
B.write_once(receipts / "c-inputs.sha256", (B.sha(payload) + "\n").encode("ascii"))
B.write_once(receipts / "c-output", (output + "\n").encode("ascii"))
PY
```

Il fascicolo conserva l'indice di transizione e l'indice della sonda in due
file. La directory della rilevazione deve esistere con proprietà `root:root`
e modo `0700`. Ogni antenato deve essere una directory posseduta da root,
senza symlink né scrittura per gruppo o altri. Se il rinnovo è in corso,
riprendere la preparazione a lease stabile.
Per preflight e post-reboot usare directory di rilevazione distinte. Dopo
il reboot il guard e la riconciliazione devono aver qualificato il boot
corrente e lo start deve aver riaperto il lease prima di preparare l'indice.

```bash
c_receipt_directory() {
  "$C_PYTHON" -I -B - "$C_DELIVERY" "$C_RECEIPTS" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from tools.semantic_lease_kernel_migration import boot_dispatcher as B, g3_journal as J
J.private_directory(B, B.safe(sys.argv[2]))
PY
}
c_probe() {
  local i=$C_RECEIPTS/c-inputs.json
  "$C_PYTHON" -I -B "$C_DELIVERY/scripts/probe-semantic-provider-c.py" \
    "${C_RUNTIME[@]}" --inputs "$i" --inputs-sha256 "$(cat "$C_RECEIPTS/c-inputs.sha256")" \
    --installation-profile "$(jq -er '.files.installationProfile.path' "$i")" \
    --installation-profile-sha256 "$(jq -er '.files.installationProfile.sha256' "$i")" \
    --output-directory "$(cat "$C_RECEIPTS/c-output")" "$@"
}
c_receipt_directory
c_probe --plan > "$C_RECEIPTS/c-plan.json"
jq -e '.status == "PLAN_READY" and .observation.leaseKernel.generation == 3' \
  "$C_RECEIPTS/c-plan.json" >/dev/null
```

Confrontare `.observation.r3.authorization` e `.observation.leaseKernel.bootId`
con testa e boot della ricevuta A4. Dopo l'approvazione del digest del plan
post-reboot, nella stessa finestra:

```bash
c_receipt_directory
c_probe --apply --plan-sha256 "$(jq -er '.planSha256' "$C_RECEIPTS/c-plan.json")" \
  > "$C_RECEIPTS/c-apply.json"
jq -e '.status == "C_PROBE_PASSED"' "$C_RECEIPTS/c-apply.json" >/dev/null
```

Per l'accettazione A4 g3 conservare anche `C_PROBE_PASSED`,
`ouf.system.status` `HEALTHY`, una lettura semantica ammessa e una ricerca
oggetti. Su `HELD` conservare l'esito e verificare il motivo contro testa,
runtime, selezione, journal e boot correnti prima di un nuovo plan.

## Seconda finestra, kernel nuovo

Ripetere i prerequisiti e i passi 1–11 con directory nuove. Concordare
`<pacchetto-kernel>`, la versione esatta e la **release attesa in esecuzione**
prima dell'aggiornamento. Prima della nuova `pre` applicare o verificare gli
hold di tutti i pacchetti Docker e containerd installati, compresi i plugin,
secondo l'inventario verificato. Conservare gli hold per tutta la prova.

```bash
PKG='<pacchetto-kernel>'
VER='<versione-pacchetto>'
NEW='<release-kernel-attesa>'
docker_pkgs=('<pacchetto-docker>' '<pacchetto-containerd>' '<altro-pacchetto-docker>')
sudo apt-mark hold "${docker_pkgs[@]}"
apt-mark showhold
```

Tra lo stop completo (passo 3) e il reboot (passo 4), simulare la transazione
con i pacchetti approvati già disponibili. Verificare che l'unico pacchetto
installato o aggiornato sia `$PKG` alla versione `$VER`. Se apt propone altre
modifiche, rimozioni o variazioni dei blocchi, fermarsi. Controllare lo stesso
riepilogo prima della conferma interattiva.

```bash
apt_args=(--no-remove --no-install-recommends install "$PKG=$VER")
apt-get -s "${apt_args[@]}"
sudo apt-get "${apt_args[@]}"
snap pre prima-del-boot-nuovo
```

Verificare versione installata, file kernel/initramfs, selettore GRUB effettivo
e disponibilità della voce precedente dalla console. Se la voce è illeggibile
all'utente, verificarla con il presidio. In caso di discrepanza sospendere il
reboot. Al passo 6 usare `K="$NEW"` al posto dell'assegnazione da `pre`.
Al passo 10 sul terminale locale usare la release attesa già concordata.

```bash
NEW='<release-kernel-attesa>'
"${cmp[@]}" "${args[@]}" --expect-kernel "$NEW" > "$L/confronto.json"
```

## Ritorno presidiato

Se il kernel nuovo non parte, non corrisponde alla release prevista o impedisce
il ritorno del runner, conservare l'evidenza disponibile e passare alla console.
Se dei servizi sono già ripartiti ed è possibile governarli, eseguire gli stop
dei passi 2–3 prima del reboot di ritorno. Dal menu di avvio selezionare la
voce del kernel precedente verificata prima della prova. Se anche questa
fallisce, mantenere il presidio fuori banda e interrompere la procedura.

Dal passo 5 ripetere osservazione, start governato e qualificazione R3 con
ricevute di ritorno in una nuova directory. Copiarvi la `pre` originale e
usare il `post` del ritorno. Ricostruire `cmp` e `args` come al passo 10,
con `L` sulla directory locale del ritorno. Ripetere la lettura MCP dopo PASS.

```bash
OLD_KERNEL=$(jq -er .kernelRelease "$L/pre.json")
"${cmp[@]}" "${args[@]}" --expect-kernel "$OLD_KERNEL" > "$L/confronto-ritorno.json"
```

Registrare separatamente l'esito del tentativo con kernel nuovo e quello del
ritorno. L'eventuale abilitazione del boot piattaforma segue il percorso D-063
con la ricevuta dello start presidiato riuscito e l'autorizzazione prevista.
