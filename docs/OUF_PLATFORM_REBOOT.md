# Reboot presidiato della piattaforma

La linea A4 prevede due finestre. La prima chiude sul kernel corrente con
un nuovo boot, la qualifica R3 sulla testa corrente e una lettura applicativa
via MCP. Solo dopo l'accettazione della prima si apre la finestra per il
kernel approvato (D-061 punto 2, D-094). La testa 40 è il dato di partenza
riferito dall'owner e va confermata con il lettore autenticato.

## Blocchi operatore

Consegnare un blocco per messaggio e verificare il file indicato prima del
passo successivo. Custodire valori di sito, approvazioni e output fuori
dal repository (D-058). Fornire le approvazioni come input espliciti del
passo. Un input mancante o un controllo fallito lascia `HELD` con motivo.

| Blocco | Azione e prova su file | Ritorno |
| --- | --- | --- |
| 1 · Preflight | Acquisire `pre.json`, `units-pre.txt`, `gates-pre.json`, `privilege-pre.txt` e l'indice privato delle ricevute G3. | Fermarsi prima di ogni effetto. |
| 2 · Stop | Approvare e applicare i plan in ordine R3 → piattaforma. Verificare le due ricevute di stop. | Riconciliare i parziali e ripartire in ordine piattaforma → R3 con nuovi plan nello stesso boot. |
| 3 · Reboot invariato | Approvare il manifesto di reboot e presidiare la console. Acquisire `post-boot.json` prima dello start. | Alla scadenza usare la console. Conservare il primo tentativo. |
| 4 · Ripresa e lettura | Verificare guard, epoche, socket APISIX e lifecycle. Acquisire `post.json`, `confronto.json`, sonda C e risposte MCP. | Fermarsi al primo `HELD` e riprendere dal proprietario del residuo. |
| 5 · Kernel | Aprire la seconda finestra dopo l'accettazione del blocco 4. Verificare piano del pacchetto e selezione di boot. Ripetere la qualifica. | Avviare dalla console il kernel precedente e riqualificare con ricevute di ritorno. |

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
- La prima finestra prova il boot del sistema e il ripristino presidiato.
  Richiede disabilitati gli avvii automatici applicativi di piattaforma e R3.
  Se la lettura diverge, registrare `HELD`. Il proprietario riconcilia la
  configurazione in un passo autorizzato separato. Per l'abilitazione A2
  valgono D-063, D-048 e le condizioni del
  [riavvio governato](OUF_PLATFORM_RESTART.md#comportamento-al-boot).
- Verificare Python ≥ 3.11, `jq`, accesso dell'utente ordinario a Docker, systemd,
  dpkg e al filesystem delle ricevute. Qualificare dalla shell ordinaria i
  comandi privilegiati usati per stop e ritorno. [Lettori R3](OUF_R3_READERS.md)
- Richiedere le ricevute degli scenari G3 sul motore del sito, vincolate al
  commit approvato. [Qualifica G3 per il reboot](OUF_G3_VM_QUALIFICATION.md#qualifica-reboot-sul-motore-del-sito)
- Per g3 qualificare anche il plan della sonda C sul boot iniziale, con la
  consegna completa al pin A4 e un indice esplicito preparato come sotto.
  Conservare il risultato con il baseline. [Sonda C g3](#a4-g3--sonda-c)

Se un prerequisito obbligatorio manca, rinviare il reboot. Le ricevute e gli output
dei lifecycle sono in custodia privata dell'operatore (D-065). Il lettore scrive
JSON su stdout. La shell dell'operatore salva i documenti con permessi privati.
Usare directory nuove per ciascun esercizio e per il ritorno. Trasferire la
ricevuta iniziale fuori dall'host prima del reboot tramite il canale di custodia.

## Blocco 1 · Preflight in sola lettura

Da `oufadmin` sul VPS, sostituire i segnaposto in testa al blocco con i valori
del fascicolo privato e incollare il blocco intero. Usare una copia revisionata
del lettore Python, la consegna installata verificata e il CID southbound dalla
testa autenticata corrente. L'indice G3 di input raccoglie commit, tentativo,
artefatti e digest delle ricevute già verificate.
[Qualifica G3 per il reboot](OUF_G3_VM_QUALIFICATION.md#qualifica-reboot-sul-motore-del-sito)

Completare gli array con un elemento per argomento. `units` elenca engine,
socket, containerd, guard, supervisore, piattaforma, autostart R3, runner e
collector presenti secondo il profilo. `GATED` contiene l'array JSON dei nomi
con cancello USR1 ricavati dalle ricevute di rilascio. Per `r3_args` usare i
binding nativi, per `r3_volatile_args` i tre input D-047 dello start e per
`reconcile_args` i binding di ritorno, incluso `--pointer` e l'eventuale
`--guard-lock`. [Argomenti nativi R3](OUF_SEMANTIC_PROVIDER_R3_OPERATE.md#invocazione-e-plan)

```bash
bash -s <<'EOF'
set -euo pipefail
umask 077
OUT=/home/oufadmin/ouf-out
SRC='<file-reboot-receipt.py-revisionato>'
BASH_BIN='<bash-fissato>'
PLAT='<launcher-piattaforma-fissato>'
PLAT_PYTHON='<interprete-piattaforma-fissato>'
PLAT_DEST='<radice-installazione-piattaforma>'
RECONCILE='<launcher-riconciliazione-installato>'
TEST_BIN='<test-fissato>'
R3='<entry-point-operate-dalla-consegna-verificata>'
R3_PYTHON='<interprete-r3-fissato>'
R3_OUTPUT='<directory-privata-output-r3>'
RUNNER='<unita-runner>'
SUP='<unita-supervisore-lease>'
COL='<unita-collector>'
RS='sudo -n <interprete-fissato> -I -B <lettore-r3-status-fissato>'
SYSTEMCTL='<systemctl-fissato>'
DOCKER='<docker-fissato>'
DOCKER_SOCKET='<percorso-socket-docker>'
PROFILE='<profilo-privato-verificato>'
GATED='<file-json-nomi-con-cancello-usr1>'
G3_INDEX='<indice-privato-ricevute-g3-verificato>'
SOUTHBOUND_CID='<cid-southbound-dalla-testa-autenticata>'
units=( "$RUNNER" "$SUP" "$COL" '<altre-unita-presenti-dal-profilo>' )
r3_args=( '<argomenti-controller-r3>' )
r3_volatile_args=( '<argomenti-d047-start>' )
reconcile_args=( '<argomenti-riconciliazione>' )

if ! mkdir -p -m 700 -- "$OUT" || ! R=$(mktemp -d -- "$OUT/reboot-preflight.XXXXXXXX"); then
  printf 'HELD OUTPUT_DIRECTORY_UNAVAILABLE\n' >&2
  exit 1
fi
printf 'Ricevuta: %s/preflight-status.txt\n' "$R"
step=INPUTS
trap 'rc=$?; if (( rc )); then printf "HELD %s\n" "$step" > "$R/preflight-status.txt"; fi' EXIT
exec 2> "$R/preflight-errors.txt"

paths=("$SRC" "$BASH_BIN" "$PLAT" "$PLAT_PYTHON" "$PLAT_DEST" "$RECONCILE" "$TEST_BIN"
  "$R3" "$R3_PYTHON" "$R3_OUTPUT" "$SYSTEMCTL" "$DOCKER" "$DOCKER_SOCKET"
  "$PROFILE" "$GATED" "$G3_INDEX")
for path in "${paths[@]}"; do [[ $path == /* ]]; done
[[ $SOUTHBOUND_CID =~ ^[0-9a-f]{64}$ ]]
[[ -v 'r3_args[0]' && -v 'r3_volatile_args[0]' && -v 'reconcile_args[0]' ]]
for value in "$RS" "${units[@]}" "${r3_args[@]}" "${r3_volatile_args[@]}" "${reconcile_args[@]}"; do
  [[ $value != *'<'* && $value != *'>'* ]]
done

step=BASELINE
obs=(--receipts-dir "$R" --unit "$RUNNER" --unit "$SUP" --unit "$COL" --r3-status "$RS"
  --docker "$DOCKER" --docker-socket "$DOCKER_SOCKET" --systemctl "$SYSTEMCTL")
python3 -I -B - observe --phase pre "${obs[@]}" < "$SRC" > "$R/pre.json"
jq -e 'all(.checks[]; .status != "FAIL") and all(.units[]; .ActiveState == "active") and
  all(.r3.roles[]; .state == "STARTED" and .live)' "$R/pre.json" >/dev/null

step=UNITS
"$SYSTEMCTL" show --all \
  -p Id,LoadState,UnitFileState,ActiveState,SubState,NeedDaemonReload,Result \
  -p FragmentPath,DropInPaths,ExecStartPre,ExecStart,After,Before,Requires,Wants \
  -p WantedBy,RequiredBy -- "${units[@]}" </dev/null > "$R/units-pre.txt"

step=GATES
gated=$(jq -ce 'select(type == "array" and length > 0 and all(.[]; type == "string"))' "$GATED")
jq -e --argjson gated "$gated" '
  [.levels[].containers[]] as $containers |
  all($gated[]; . as $name |
    [$containers[] | select(.containerName == $name)] |
    length == 1 and (.[0] | (.gate | type == "object") and .readiness.type == "actuator"))
' "$PROFILE" </dev/null > "$R/gates-pre.json"

step=G3_INDEX
cat -- "$G3_INDEX" > "$R/g3-receipts-index.json"
test -s "$R/g3-receipts-index.json"

step=PRIVILEGE
policy() { sudo -n -l -- "$@" </dev/null >/dev/null; }
platform=("$BASH_BIN" "$PLAT" --python "$PLAT_PYTHON" --dest "$PLAT_DEST")
printf -v probe_digest '%064d' 0
for action in stop start; do
  controller=("$R3_PYTHON" -I -B "$R3" "${r3_args[@]}" --action "$action"
    --output-directory "$R3_OUTPUT/$action")
  if [[ $action == start ]]; then controller+=("${r3_volatile_args[@]}"); fi
  policy "${platform[@]}" plan "$action"
  policy "${platform[@]}" apply "$action" "$probe_digest"
  policy "${controller[@]}" --plan
  policy "${controller[@]}" --apply --plan-sha256 "$probe_digest"
done
policy "$RECONCILE" "${reconcile_args[@]}" plan
policy "$RECONCILE" "${reconcile_args[@]}" apply "$probe_digest"
policy "$SYSTEMCTL" --no-ask-password reboot

step=SOUTHBOUND_SOCKET
inspect=("$DOCKER" --host "unix://$DOCKER_SOCKET" inspect --type container
  --format '{{if .State.Running}}{{.State.Pid}} {{.State.StartedAt}}{{end}}' "$SOUTHBOUND_CID")
generation=$("${inspect[@]}" </dev/null)
pid=${generation%% *}
[[ $pid =~ ^[1-9][0-9]*$ && $generation == "$pid "* ]]
socket=/proc/$pid/root/usr/local/apisix/logs/worker_events.sock
policy "$TEST_BIN" -S "$socket"
sudo -n -- "$TEST_BIN" -S "$socket" </dev/null
[[ $("${inspect[@]}" </dev/null) == "$generation" ]]
boot_id=$(cat /proc/sys/kernel/random/boot_id)
[[ $boot_id == "$(jq -er .bootId "$R/pre.json")" ]]
printf '%s %s %s\n' "$boot_id" "$SOUTHBOUND_CID" "$generation" > "$R/socket-pre.txt"
printf 'PASS\n' > "$R/privilege-pre.txt"
step=EVIDENCE
(cd "$R" && sha256sum -- pre.json units-pre.txt gates-pre.json g3-receipts-index.json \
  socket-pre.txt privilege-pre.txt) > "$R/preflight.sha256"
printf 'READS_COMPLETE\n' > "$R/preflight-status.txt"
EOF
```

Conservare la directory indicata. `HELD` identifica il controllo interrotto.
Con `READS_COMPLETE`, verificare i riscontri descritti sotto prima dello stop.
La verifica della policy sudo usa gli argv previsti e un digest di prova.
I plan operativi producono ricevute proprie e si eseguono nei passi successivi.

### Verifica delle ricevute del blocco 1

Se l'autostart R3 è intenzionalmente assente, registrare l'assenza e verificare
anche l'assenza dalle dipendenze in entrata dei target di boot.

Confrontare l'elenco completo dei cancelli con il profilo, dimensione dei
livelli e precedenze, binding del cancello rispetto alle ricevute di rilascio,
CID e generazione correnti. Un nome assente dal profilo o un rilascio ancora
in corso dà `HELD`. Per unità attese esigere `LoadState=loaded`,
`NeedDaemonReload=no`, frammento e tutti i drop-in ai pin approvati. Accertare
inclusione nel boot e ordine, controllando sia le dipendenze sia
`After=/Before=`. Containerd di sistema e guard devono precedere Docker,
incluso l'ingresso `ExecStartPre` atteso del guard. Il supervisore segue Docker
e si ferma prima di Docker. Se abilitate in un successivo esercizio A2,
piattaforma e autostart R3 seguono Docker e R3 segue la ricevuta riuscita
della piattaforma dello stesso boot. Escludere altri writer e avviatori
concorrenti. Conservare in privato l'esito motivato con gli hash dei file letti.

## Preparazione del terminale per i blocchi successivi

In Bash sul VPS, sostituire i segnaposto con i binding del blocco 1 e usare
la directory privata indicata da quel blocco. Passare la stessa copia
revisionata del file Python su stdin. Il lettore gira con l'utente ordinario.
Usare i privilegi previsti dai runbook per le rispettive operazioni. Dopo il reboot
ricaricare le stesse variabili e funzioni dal profilo privato dell'operatore.

```bash
umask 077
set -euo pipefail
set -o noclobber
kernel_evidence=()
R='<directory-ricevute-indicata-dal-blocco-1>'
SRC='<file-reboot-receipt.py-revisionato>'
BASH_BIN='<bash-fissato>'
PLAT='<percorso-assoluto-platform-restart.sh-verificato>'
PLAT_PYTHON='<interprete-piattaforma-fissato>'
PLAT_DEST='<radice-installazione-piattaforma>'
RECONCILE='<launcher-riconciliazione-installato>'
TEST_BIN='<test-fissato>'
R3='<entry-point-operate-dalla-consegna-locale-verificata>'
R3_PYTHON='<interprete-fissato>'
R3_OUTPUT='<directory-privata-output-r3>'
RUNNER='<unita-runner>'
SUP='<unita-supervisore-lease>'
COL='<unita-collector>'
RS='sudo -n <interprete-fissato> -I -B <lettore-r3-status-fissato>'
SYSTEMCTL='<systemctl-fissato>'
DOCKER='<docker-fissato>'
DOCKER_SOCKET='<percorso-socket-docker>'
PROFILE='<profilo-privato-verificato>'
obs=(--receipts-dir "$R" --unit "$RUNNER" --unit "$SUP" --unit "$COL" --r3-status "$RS"
  --docker "$DOCKER" --docker-socket "$DOCKER_SOCKET" --systemctl "$SYSTEMCTL")
snap() {
  python3 -I -B - observe --phase "$1" "${obs[@]}" < "$SRC" > "$R/$2.json"
}
```

Usare una shell dedicata. Eseguire un solo blocco alla volta. Qualsiasi exit
diverso da zero interrompe il passo. Conservare anche gli output parziali.
Usare gli stessi percorsi assoluti verificati prima dello stop e nel
ritorno. Il launcher, l'interprete e la consegna devono essere sotto la
custodia prevista dall'installazione. Le funzioni passano i binding come
argomenti e chiudono stdin per tutte le invocazioni privilegiate.

```bash
held() { printf 'HELD %s\n' "$1" >&2; return 1; }
privileged() {
  local mode=$1
  shift
  sudo -n -l -- "$@" </dev/null >/dev/null || { held PRIVILEGE_NOT_PROVEN; return 1; }
  if [[ $mode == run ]]; then sudo -n -- "$@" </dev/null; fi
}
pf() {
  local mode=run
  if [[ ${1-} == check ]]; then mode=check; shift; fi
  [[ ${BASH_BIN-} == /* && ${PLAT-} == /* && ${PLAT_PYTHON-} == /* && ${PLAT_DEST-} == /* ]] ||
    { held PLATFORM_BINDINGS_REQUIRED; return 1; }
  privileged "$mode" "$BASH_BIN" "$PLAT" --python "$PLAT_PYTHON" --dest "$PLAT_DEST" "$@"
}
r3() {
  local mode=run
  if [[ ${1-} == check ]]; then mode=check; shift; fi
  local action=${1-} operation=${2-} digest=${3-}
  [[ $action == start || $action == stop ]] || { held R3_ACTION_REQUIRED; return 1; }
  [[ ${R3_PYTHON-} == /* && ${R3-} == /* && ${R3_OUTPUT-} == /* && -v 'r3_args[0]' ]] ||
    { held R3_BINDINGS_REQUIRED; return 1; }
  local cmd=("$R3_PYTHON" -I -B "$R3" "${r3_args[@]}" --action "$action"
    --output-directory "$R3_OUTPUT/$action")
  if [[ $action == start ]]; then
    [[ -v 'r3_volatile_args[0]' ]] || { held R3_VOLATILE_BINDINGS_REQUIRED; return 1; }
    cmd+=("${r3_volatile_args[@]}")
  fi
  case "$operation" in
    plan) privileged "$mode" "${cmd[@]}" --plan ;;
    apply)
      [[ $digest =~ ^[0-9a-f]{64}$ ]] || { held R3_APPROVAL_REQUIRED; return 1; }
      privileged "$mode" "${cmd[@]}" --apply --plan-sha256 "$digest" ;;
    *) held R3_OPERATION_REQUIRED ;;
  esac
}
reconcile() {
  local mode=run
  if [[ ${1-} == check ]]; then mode=check; shift; fi
  [[ ${RECONCILE-} == /* && -v 'reconcile_args[0]' ]] ||
    { held RECONCILE_BINDINGS_REQUIRED; return 1; }
  privileged "$mode" "$RECONCILE" "${reconcile_args[@]}" "$@"
}
southbound_socket() {
  local cid=${1-} generation pid
  [[ $cid =~ ^[0-9a-f]{64}$ ]] || { held SOUTHBOUND_CID_REQUIRED; return 1; }
  [[ ${DOCKER-} == /* && ${DOCKER_SOCKET-} == /* && ${TEST_BIN-} == /* ]] ||
    { held SOUTHBOUND_BINDINGS_REQUIRED; return 1; }
  local inspect=("$DOCKER" --host "unix://$DOCKER_SOCKET" inspect --type container
    --format '{{if .State.Running}}{{.State.Pid}} {{.State.StartedAt}}{{end}}' "$cid")
  generation=$("${inspect[@]}") || { held SOUTHBOUND_GENERATION_UNREADABLE; return 1; }
  pid=${generation%% *}
  [[ $pid =~ ^[1-9][0-9]*$ && $generation == "$pid "* ]] ||
    { held SOUTHBOUND_PROCESS_REQUIRED; return 1; }
  privileged run "$TEST_BIN" -S "/proc/$pid/root/usr/local/apisix/logs/worker_events.sock" ||
    { held APISIX_SOCKET_MISSING; return 1; }
  [[ $("${inspect[@]}") == "$generation" ]] || { held SOUTHBOUND_GENERATION_CHANGED; return 1; }
  printf '%s %s %s\n' "$(cat /proc/sys/kernel/random/boot_id)" "$cid" "$generation"
}
approved() {
  local plan=$1 supplied=${2-} actual
  [[ $supplied =~ ^[0-9a-f]{64}$ ]] || held APPROVAL_DIGEST_REQUIRED
  actual=$(jq -er .planSha256 "$plan") || held PLAN_DIGEST_UNREADABLE
  [[ $actual == "$supplied" ]] || held APPROVAL_DIGEST_MISMATCH
}
```

Impostare `r3_args` con tutti i binding espliciti del controller e
`r3_volatile_args` con i tre input D-047 dello start sulla testa corrente.
Usare una consegna verificata già disponibile. Per ciascuna azione la root
di output è nuova e resta la stessa tra plan e apply.
[Argomenti nativi R3](OUF_SEMANTIC_PROVIDER_R3_OPERATE.md#invocazione-e-plan)

Applicare la [regola MAC](OUF_LEARNED_CONTAINER_MAC_INVARIANTS.md#revisione-del-19-novembre-2026).
Per un'applicazione riavviata fuori dal controller, la procedura R-072
richiede il controllo del cancello sulla nuova generazione, un solo USR1
al CID verificato e il marker `Started` di quella generazione per i moduli
Java, oltre alla readiness. Per MCP verificare processo applicativo e la
readiness prevista dal profilo. Usare il percorso di emergenza del
[riavvio governato](OUF_PLATFORM_RESTART.md#comandi-equivalenti-in-emergenza)
quando ammesso. In caso di esito incerto del segnale riconciliare con
l'owner prima di altri effetti.

## Esercizio a kernel invariato

1. **Ricevuta iniziale.** Usare `pre.json` acquisito nel blocco 1. Verificare ID, release, immagini
   avviabili, versioni Docker/containerd e relativi hold, spazio sufficiente,
   unità attive, entrambi i ruoli R3 vivi e container conservati fermi. Accertare
   che la voce di avvio selezioni proprio il kernel corrente. `grubDefault` è
   il selettore del menu generato, che può essere un indice o un ID. In caso
   di `unreadable` verificare la voce dalla console autorizzata. Se identità,
   capacità o baseline restano indeterminate, fermarsi prima dello stop.

2. **Stop governato R3.** Acquisire il plan, leggerne esito, azione e motivi,
   approvare il digest del solo plan corrente ed eseguire una volta l'apply.
   Conservare la ricevuta e verificare con il lettore fissato entrambi i ruoli
   arrestati. Un diniego o un ruolo ancora vivo richiede diagnosi con status,
   timeline e journal del supervisore prima di toccare la piattaforma.

   ```bash
   r3 stop plan > "$R/r3-stop-plan.json"
   F="$R/r3-stop-plan.json"
   jq -e '.status=="PLAN_READY" and .action=="stop"' "$F"
   approved "$F" "${APPROVED_R3_STOP-}"
   r3 stop apply "$APPROVED_R3_STOP" > "$R/r3-stop-apply.json"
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
   approved "$F" "${APPROVED_PLATFORM_STOP-}"
   pf apply stop "$APPROVED_PLATFORM_STOP" > "$R/stop-apply.json"
   jq -e '.status=="SUCCEEDED" and .action=="stop"' "$R/stop-apply.json"
   ```

4. **Reboot.** Verificare le due ricevute di stop, la console presidiata
   e la copia privata di `pre.json`. Salvare in `boot-entry.txt` la voce
   effettiva, la release attesa e la voce di ritorno verificate. Approvare
   il digest del manifesto e passarlo come `APPROVED_REBOOT`.

   ```bash
   (cd "$R" && sha256sum -- pre.json r3-stop-apply.json stop-apply.json boot-entry.txt "${kernel_evidence[@]}") \
     > "$R/reboot-inputs.sha256"
   # Riprendere qui dopo l'approvazione.
   [[ $(sha256sum < "$R/reboot-inputs.sha256") == "${APPROVED_REBOOT:?HELD REBOOT_APPROVAL_REQUIRED}  -" ]] \
     || held REBOOT_APPROVAL_MISMATCH
   (cd "$R" && sha256sum --check --strict reboot-inputs.sha256)
   [[ $(cat /proc/sys/kernel/random/boot_id) == "$(jq -er .bootId "$R/pre.json")" ]] \
     || held PRE_BOOT_CHANGED
   privileged run "$SYSTEMCTL" --no-ask-password reboot
   ```

   In caso di esito incerto osservare la console prima di altre azioni.

5. **Ritorno di SSH e runner.** Attendere fino a `<N-minuti-concordati>`.
   Verificare la stessa identità SSH, l'unità e il runner online nel controllo
   CI. Se SSH non torna, passare alla console fuori banda. Se il runner resta
   offline, raccogliere stato e journal e sospendere lo start.

   ```bash
   "$SYSTEMCTL" is-active "$RUNNER"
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

   Leggere le stesse unità del preflight e il journal del nuovo boot.
   Verificare guard e precomando Docker riusciti, supervisore attivo e
   `WAITING` sulla stessa testa OPERATE, coorte ferma, epoche precedenti
   terminali e g3 ricostruita a set vuoti in `BLOCKED/false/false`.
   Conservare la ricevuta del guard e l'archivio. Usare il riconciliatore
   installato con `--pointer` e, per un lock distinto, `--guard-lock` nei
   `reconcile_args`. Verificare che il plan leghi testa, boot, archivio e
   handle. La ricevuta durevole deve legare piano, sigillo e journal
   `QUIESCED/false/false`. A fronte di un'interruzione rileggere ricevuta,
   claim e journal prima di un nuovo plan.
   [Contratto del riconciliatore](OUF_SEMANTIC_LEASE_KERNEL_G3.md#riconciliazione)

   ```bash
   reconcile plan > "$R/reconcile-plan.json"
   # Riprendere qui dopo l'approvazione.
   approved "$R/reconcile-plan.json" "${APPROVED_RECONCILE-}"
   reconcile apply "$APPROVED_RECONCILE" > "$R/reconcile-apply.json"
   ```

7. **Start presidiato della piattaforma.** Rivedere livelli, readiness e
   inventario. Con motivi nel plan fermarsi prima dell'apply e di R3. Con
   apply parziale conservare la ricevuta, verificare livello e container
   interessati e riconciliare lo stato prima di un nuovo plan.

   ```bash
   pf plan start > "$R/start-plan.json"
   F="$R/start-plan.json"
   jq -e '.status=="PLAN_READY" and .action=="start" and .plan.reasons==[]' "$F"
   approved "$F" "${APPROVED_PLATFORM_START-}"
   pf apply start "$APPROVED_PLATFORM_START" > "$R/start-apply.json"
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
   approved "$F" "${APPROVED_R3_START-}"
   r3 start apply "$APPROVED_R3_START" > "$R/r3-start-apply.json"
   jq -e '.status=="SEMANTIC_PROVIDER_R3_STARTED"' "$R/r3-start-apply.json"
   ```

   Verificare nel plan il ripristino volatile D-047 legato al rootfs D-042
   corrente. L'apply qualifica e rimuove soltanto i residui ammessi, incluso
   `worker_events.sock` quando residuo, e verifica i sigilli prima degli
   start. Conservare la prova D-047. Dopo lo start verificare il socket di
   APISIX nel root del nuovo processo southbound. Fornire il CID completo
   dalla testa autenticata e conservare la lettura in `socket-post.txt`.
   Un errore richiede riconciliazione del residuo da parte dell'owner D-047.
   [Ripristino volatile](OUF_SEMANTIC_PROVIDER_R3_VOLATILE_RESTORE.md)

   ```bash
   southbound_socket "${SOUTHBOUND_CID-}" > "$R/socket-post.txt"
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
    Aggiungere i due nomi R3 da governedElsewhere dopo avere verificato
    che siano i due CID della testa autenticata. Per `STARTED` il confronto richiede entrambi i ruoli vivi.
    Un exit diverso da zero lascia l'esercizio aperto. Conservare il confronto
    con i motivi e i due originali. Il digest rileva alterazioni dei byte
    canonici e va custodito con la provenienza delle ricevute. Il calcolo SHA-256
    usa il JSON senza `digest`, chiavi ordinate, escape ASCII e separatori `,` e `:`
    senza spazi. I campioni e `StartedAt` documentano gli avvii osservabili.

    ```bash
    L='<directory-custodia-locale>'
    SRC='<file-locale-reboot-receipt.py>'
    PROFILE='<profilo-privato-verificato>'
    names=$(jq -er '(.levels[].containers[].containerName), (.governedElsewhere[])' "$PROFILE")
    args=(--expect-r3 STARTED)
    while IFS= read -r n; do args+=(--managed "$n"); done <<< "$names"
    cmp=(python3 -I -B "$SRC" compare "$L/pre.json" "$L/post.json")
    "${cmp[@]}" "${args[@]}" > "$L/confronto.json"
    ```

11. **Lettura applicativa.** Dopo `PASS` e la sonda C, eseguire via MCP
    `ouf.system.status`, `semantic.get` su una revisione esatta e
    `urban.object.search` su un tipo canonico noto. Passare gli argomenti
    e i risultati attesi dal fascicolo privato. Salvare orario, stato
    `HEALTHY` ed esito delle letture. L'indice privato finale lega per SHA-256
    baseline, boot, guard, riconciliazione, start/stop, sonda C, confronto e
    risposte MCP alla testa e al boot correnti. Un diniego, una risposta
    vuota inattesa o un riscontro mancante lascia `HELD` la seconda finestra.
    Per leggere via MCP anche il documento di ricevuta, l'owner deve
    indicare una superficie autorizzata già disponibile per la sua
    proiezione redatta. La connessione corrente espone lo stato operativo
    e le letture applicative. La lettura diretta della ricevuta resta aperta.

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
approved "$C_RECEIPTS/c-plan.json" "${APPROVED_C_PROBE-}"
c_probe --apply --plan-sha256 "$APPROVED_C_PROBE" \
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
KERNEL_DEB='<percorso-assoluto-del-deb-in-custodia>'
docker_pkgs=('<pacchetto-docker>' '<pacchetto-containerd>' '<altro-pacchetto-docker>')
sudo -n apt-mark hold "${docker_pkgs[@]}"
apt-mark showhold
```

Tra lo stop completo (passo 3) e il reboot (passo 4), simulare la transazione
con il `.deb` locale. Il file e le directory che lo contengono restano sotto
custodia per tutta la finestra, con accesso in scrittura riservato a root.
APT usa sorgenti e cache vuote dedicate alla prova e il percorso del `.deb`.

```bash
[[ ${KERNEL_DEB-} == /*.deb && -f $KERNEL_DEB && ! -L $KERNEL_DEB ]] ||
  held KERNEL_ARCHIVE_REQUIRED
mkdir -- "$R/kernel-sources"
kernel_apt() {
  sudo -n env LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l \
    apt-get --no-remove --no-install-recommends -o Dir::Etc::sourcelist=/dev/null \
    -o "Dir::Etc::sourceparts=$R/kernel-sources" -o "Dir::Cache::archives=$R/kernel-archives" \
    "$@" install "$KERNEL_DEB" </dev/null
}
kernel_apt -s > "$R/kernel-plan.txt"
```

Verificare che l'unica modifica sia `$PKG` alla versione `$VER` e che resti
installato il kernel di ritorno. L'owner approva pacchetto, versione, SHA-256
del `.deb` e SHA-256 della simulazione. Fornire i due digest del fascicolo
privato come `APPROVED_KERNEL_SHA256` e `APPROVED_KERNEL_PLAN` prima
dell'apply. Qualsiasi altra modifica, rimozione o variazione degli hold dà
`HELD`. Custodire output e stato dpkg anche su errore.

```bash
[[ ${APPROVED_KERNEL_PLAN-} =~ ^[0-9a-f]{64}$ ]] || held KERNEL_APPROVAL_REQUIRED
[[ ${APPROVED_KERNEL_SHA256-} =~ ^[0-9a-f]{64}$ ]] || held KERNEL_ARCHIVE_APPROVAL_REQUIRED
[[ -n ${PKG-} && -n ${VER-} ]] || held KERNEL_ARCHIVE_IDENTITY_REQUIRED
plan_sha256=$(sha256sum < "$R/kernel-plan.txt")
[[ ${plan_sha256%% *} == "$APPROVED_KERNEL_PLAN" ]] || held KERNEL_PLAN_APPROVAL_MISMATCH
kernel_sha256=$(sha256sum < "$KERNEL_DEB")
[[ ${kernel_sha256%% *} == "$APPROVED_KERNEL_SHA256" ]] || held KERNEL_ARCHIVE_DIGEST_MISMATCH
[[ $(dpkg-deb --field "$KERNEL_DEB" Package) == "$PKG" ]] || held KERNEL_ARCHIVE_PACKAGE_MISMATCH
[[ $(dpkg-deb --field "$KERNEL_DEB" Version) == "$VER" ]] || held KERNEL_ARCHIVE_VERSION_MISMATCH
kernel_apt -s > "$R/kernel-plan-recheck.txt"
cmp -s "$R/kernel-plan.txt" "$R/kernel-plan-recheck.txt" || held KERNEL_PLAN_DRIFT
mkdir -- "$R/kernel-archives"
kernel_sha256=$(sha256sum < "$KERNEL_DEB")
[[ ${kernel_sha256%% *} == "$APPROVED_KERNEL_SHA256" ]] || held KERNEL_ARCHIVE_DIGEST_MISMATCH
kernel_apt --assume-yes > "$R/kernel-apply.txt" 2>&1
snap pre prima-del-boot-nuovo
kernel_evidence=(kernel-plan.txt kernel-apply.txt prima-del-boot-nuovo.json)
```

Verificare versione installata, file kernel/initramfs, selettore GRUB effettivo
e disponibilità della voce precedente dalla console. Rileggere hold,
versioni Docker/containerd e stato fermo dopo gli hook. Se il sito ha
verificato la selezione one-shot, usarla per il kernel approvato mantenendo
il kernel precedente come fallback. Registrare selettore e mapping a
kernel/initramfs in `boot-entry.txt`. Un selettore ambiguo o una voce di
ritorno non verificata danno `HELD`. Al passo 6 usare `K="$NEW"` al posto
dell'assegnazione da `pre`.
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

Se si annulla prima del reboot, annullare l'eventuale selezione one-shot con
il proprietario del bootloader e rileggere il selettore. Sullo stesso boot
riconciliare gli stop e riavviare piattaforma → R3 con nuovi plan. In caso
di errore applicativo o del lease sul kernel corrente, mantenere il boot
osservato e seguire il proprietario del residuo con claim, archivi e journal.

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
