# Task 1489 · Prova generale della strada A

**94 prove offline superate, 12 nuove.** Nessun avvio di macchina, collegamento di rete, comando Git o Docker. Tutti i percorsi brevi sotto sono relativi a `tests/integration/`. Installatore, workflow e strumenti esterni sono rimasti intatti.

## Modifiche e rischi coperti

| Rischio | Modifica | Prova in `test_produzione_locale.py` |
|---|---|---|
| Parametri parziali, ID fissi o uso del repository originale | `prova_macchina.py:129,139,167,256` richiede gli stessi argomenti su modello e crea, usa il modello di produzione A5 con D-254, respinge il repository del modello originale e richiede QEMU completo senza custode sintetico. | `:359,429` verificano due revisori, omissioni, duplicati, ID 1, mismatch, rifiuto della minima e della custodia locale. Eseguiti davvero `parametri.errors`, `consegna.normalized`, `consegna.py parametri` e `consegna.render`. |
| ISO o destinazione diversa, avvio col runner sbagliato | `prova_macchina.py:284` esegue `consegna.build`. `macchina_guest.py:183,200,233,386` lega UUID, DMI, cloud-init, hostname, pin e profilo a macchina, raccolta, servizi, A2 e rotte. La preparazione controlla le somme anche sulla copia privata. | `:429,664,686` alterano bind e pin, verificano il rifiuto prima del motore, i due controlli SHA e l’assenza di installazione durante la preparazione. La fixture usa un doppio per il controllo integrale del kit binario, che resta da eseguire sul kit qualificato. |
| Apertura delle varianti isolate, accesso a servizi del PC, DNS di casa, uscita libera dopo il taglio | `macchina_motori.py:342,363` mantiene l’avvio precedente per le tre varianti. `rete_actions.py:22,41,67,82` applica la tabella nft nella Debian WSL, controlla la rilettura e l’impronta dell’helper, poi esegue QEMU con GID dedicato, verificato prima di exec. | `:377,406,630` controllano tutte le eccezioni, l’ordine dei blocchi, l’ultimo scarto, reti aggiuntive, ricontrollo al successivo start, rifiuto di regole alterate o ricevuta mancante, inoltri e `restrict=on` preesistente. |
| Esposizione SSH o privilegi eccessivi per la registrazione | `macchina_motori.py:200,317` genera due alias e chiavi. Il comando sudo di `ouf-registra` include l’impronta A2. Solo la console `ouf-prova` usa l’account amministrativo del banco. | `:429` confronta il comando con quello prodotto da `scripts/a5/github.py:197-201` con API e trasporto simulati. Controlla host key fissata, porta, identità e assenza di inoltro agente. |
| DNS sintetico che impedisce la registrazione, ripartenze concorrenti, falso completamento | `macchina_guest.py:319,357,386,1090` e `macchina_motori.py:237` usano DNS pubblico in preparazione, peer del banco durante il controllo A5 e servizio/path systemd al file `macchina.pronta` e al boot. Blocco locale sul primo avvio. Il marker INSTALL rimanda a systemd. Il completamento osservato richiede marker rimosso, pin, giornale senza fase pendente e salute conclusa. | `:429,549,664` verificano unità, preparazione, vero argv di avvio, nessun secondo avvio con marker, rifiuto di marker incoerente e di giornale incompleto. Risoluzione reale da verificare. |
| Taglio prematuro, EOF interpretato come taglio, perdita di ricevute | `macchina_guest.py:280,325,344`, `macchina_motori.py:102`, `prova_macchina.py:313,341` osservano IAM senza processo figlio. Al segnale completo su SSH ancora vivo il banco usa cut e recover. Confronta machine-id, stato D-213, piano, approvazione apply, risultati, cinque ricevute, identità PostgreSQL dichiarata e profilo created. | `:395,429,532,549,597` coprono assenza configurazione, container assente, segnale troncato, SSH chiuso, cambi di piano, approvazione, istanza e profilo, boot diverso e rifiuto del secondo taglio. |
| Login con credenziale temporanea, cataloghi in attesa accettati, voti locali impliciti | `macchina_guest.py:662,1206` legge soltanto la credenziale finale dell’amministratore sintetico da un file privato del banco. `prova_macchina.py:389,463` esige cataloghi ammessi e conserva il collaudo ordinario. | `:429,706` verificano file assente, ruolo, proprietario, modo e link, attesa respinta, due riavvii, nessun voto locale. |

**Rosso e verde.** Prima dell’implementazione i quattro casi iniziali di `Actions` davano quattro errori per parser, modulo di rete, avvio filtrato e osservatore mancanti. Le prove estese hanno intercettato anche percorsi Windows e un import mancante. Per la regressione ho reso disponibili Requests 2.32.4 e PyYAML 6.0.1 già installati con QGIS tramite PYTHONPATH. Esito finale con Python 3.12.14 su Windows, rispettivamente 20, 42, 14 e 18 successi. Il modulo `integration/test_produzione_locale` è già nell’elenco «Contratti offline» in `.github/workflows/prova-macchina-completa.yml:95`. La nuova classe è raccolta dallo stesso comando senza aggiungere file di test al workflow.

```bash
python3 -B -m unittest discover -s tests/integration -p test_produzione_locale.py -k Actions
for t in test_prova_macchina test_macchina_completa test_produzione_locale test_orologio
do
  python3 -B -m unittest discover -s tests/integration -p "$t.py" || exit 1
done
```

## Patch proposta per banco-wsl, da applicare separatamente

`D:/dev/ouf/_handoff/tools/banco-wsl/prepara.sh:8` non assicura nftables, il gruppo di esecuzione o il comando privilegiato del filtro. Il gruppo riguarda i socket del processo QEMU e dei suoi figli. L’operatore resta nel suo gruppo primario e mantiene la possibilità di usare pidfd sul proprio processo. L’helper non prende argomenti. La copia installata deve essere identica allo script revisionato in questa copia di prova, con terminazioni LF.

Aggiunta proposta a `prepara.sh`, eseguibile anche come blocco autonomo da root nella Debian dedicata dopo la normale preparazione. Impostare `BANCO_SRC` alla copia con questi test. Impostare `RETI_PC` al file locale preparato dall’operatore, un IPv4 o CIDR canonico per riga, senza commenti. Includere indirizzi Windows, prefissi LAN, gateway, VPN e indirizzi pubblici del PC/router inclusi quelli raggiungibili per NAT di ritorno. Usare l’inventario corrente della postazione e del router. Le reti interne a WSL e i suoi gateway sono aggiunti dal codice. **Non procedere con inventario incompleto.** La Debian dietro NAT non può dedurre da sola tutti gli indirizzi Windows o WAN.

```bash
set -euo pipefail
test "$(id -u)" = 0
test -s "${RETI_PC:?}"
test -f "${BANCO_SRC:?}/tests/integration/rete_actions.py"
apt-get install -y --no-install-recommends nftables iproute2 passwd
getent group ouf-actions >/dev/null || groupadd --system ouf-actions
usermod -aG ouf-actions banco
install -o root -g root -m 0600 "$RETI_PC" /etc/ouf-actions-vietate
install -o root -g root -m 0755 "$BANCO_SRC/tests/integration/rete_actions.py" /usr/local/sbin/ouf-rete-actions
printf '%s\n' 'banco ALL=(root) NOPASSWD:NOSETENV: /usr/local/sbin/ouf-rete-actions ""' > /etc/sudoers.d/ouf-actions.tmp
chmod 0440 /etc/sudoers.d/ouf-actions.tmp
visudo -cf /etc/sudoers.d/ouf-actions.tmp
install -o root -g root -m 0440 /etc/sudoers.d/ouf-actions.tmp /etc/sudoers.d/ouf-actions
/usr/local/sbin/ouf-rete-actions
nft -y list table inet ouf_actions
```

Aprire una nuova sessione `banco`. L’helper sostituisce atomicamente solo la sua tabella. Non usare il gruppo per altri servizi. Mantenere invariati firewall, rete Windows e inventario per la durata della prova. Fermare la prova se cambiano. Il controllo è a ogni avvio di QEMU, senza sorveglianza continua delle modifiche amministrative dell’host. Non allentare il filtro se WSL rifiuta nft, fib, conntrack, skgid, la rilettura o il cambio gruppo.

`giro.sh:6-33` oggi raccoglie localmente, usa il custode sintetico e ripete ogni 75. `sequenza.sh:6-13` esporta la credenziale, distrugge e ricrea. Proposta minima per evitare l’uso accidentale del ciclo ordinario, prima delle operazioni attuali. Per questa variante passare da `giro.sh` solo i comandi espliciti del banco, con `BANCO_SRC` e `OUF_VM` dedicati. Usare la procedura sottostante per importare e registrare.

```diff
--- giro.sh
+++ giro.sh
@@ -6,1 +6,6 @@
 R=$1 C=$2 F=$3; shift 3
+if [[ ${VARIANTE:-} == prova-actions ]]; then
+  [[ $F == prova && $# -gt 0 ]] || exit 2
+  exec env -u GH_TOKEN -u GITHUB_TOKEN python3 -I -B \
+    "${BANCO_SRC:?}/tests/integration/prova_macchina.py" --lavoro "${OUF_VM:?}" "$@"
+fi
--- sequenza.sh
+++ sequenza.sh
@@ -6,1 +6,2 @@
 C=${1:?COMMIT}; TAGLI=${2-iam}; DA=${DA:-1}
+[[ ${VARIANTE:-} != prova-actions ]] || exit 2
--- guarda.sh
+++ guarda.sh
@@ -14,1 +14,2 @@
-cd "$HOME"/banco/vm/vm-* 2>/dev/null || { echo "Nessuna macchina di prova" >&2; exit 3; }
+V=${OUF_VM:-"$HOME/banco/vm"}
+cd "$V/vm-$(jq -er .id "$V/stato.json")" || exit 3
```

Usare `guarda.sh` dalla Debian con `OUF_VM` valorizzata. Per le attese consultare anche il journal dell’unità. Evitare la stampa indiscriminata di righe di comando e log privati tramite `guarda.sh fase`. Nessun file di questi strumenti è stato modificato.

## Creazione dalla Debian del banco

Comandi per il successivo collaudo autorizzato. Shell Bash di `banco`, Debian 13 con KVM. `BANCO_SRC` contiene le modifiche di prova, `SRC` è il checkout qualificato della revisione del kit. Impostare anche `VERSIONE`, `IMPRONTA_VERSIONE` dello step di chiusura del kit, `RID`, `EID` e `REVISORI` come lista di ID numerici separati da spazi. Passare `R` dall’esterno con il repository di prova concordato (`GioNob/ouf-deploy-prova`). Lavorare su filesystem Linux privato, fuori dai checkout.

```bash
set -euo pipefail
umask 077
: "${BANCO_SRC:?}" "${SRC:?}" "${VERSIONE:?}" "${IMPRONTA_VERSIONE:?}"
: "${R:?}" "${RID:?}" "${EID:?}" "${REVISORI:?}"
cd "$SRC"
BASE="$HOME/banco/azioni-$RID"
VM="$BASE/vm"
KIT="$BASE/consegna"
P="$BASE/parametri.json"
mkdir -p -m 700 "$VM"
test -r /dev/kvm
test -w /dev/kvm
test -x /usr/bin/sg
id -nG | tr ' ' '\n' | grep -Fx ouf-actions
sudo -n /usr/local/sbin/ouf-rete-actions
cmp "$BANCO_SRC/tests/integration/rete_actions.py" /usr/local/sbin/ouf-rete-actions
vm() {
  env -u GH_TOKEN -u GITHUB_TOKEN -u OUF_RUNNER_MEMORIA_MIB \
    python3 -I -B "$BANCO_SRC/tests/integration/prova_macchina.py" --lavoro "$VM" "$@"
}
kit() { python3 -I -B "$SRC/scripts/a5/consegna.py" "$@"; }
opzioni=(--variante prova-actions --repository "$R" --repository-id "$RID" --environment-id "$EID")
read -ra ids <<< "$REVISORI"
for id in "${ids[@]}"; do opzioni+=(--reviewer-id "$id"); done
vm modello "${opzioni[@]}" > "$P"
kit parametri "$P"
kit importa "$P" "$VERSIONE" "$KIT" --sha256 "$IMPRONTA_VERSIONE"
kit controlla "$KIT"
IMPRONTA=$(sha256sum "$KIT/SHA256SUMS" | cut -d' ' -f1)
```

Dopo aver configurato ramo, protezioni, ambiente, variabili e rotte del passo 10 nel repository di prova, proseguire nella stessa shell. L’immagine già presente viene ricontrollata. Se manca, il comando ordinario la scarica.

```bash
kit github "$P" --consegna "$KIT"
vm immagine --motore qemu
vm crea "${opzioni[@]}" --consegna "$KIT" --ram 16384 --disco 96 --porta 2222
vm stato
F="$VM/vm-$(jq -er .id "$VM/stato.json")"
ssh-keygen -lf "$F/known"
operatore() { "$F/bin/ssh" ouf-prova "$@"; }
operatore 'hostname; sudo -n id; ip -4 route'
"$F/bin/ssh" ouf-registra 'sudo -n -l'
vm prepara-azioni
operatore 'getent ahostsv4 github.com && getent ahostsv4 api.github.com && getent ahostsv4 quay.io'
operatore 'timedatectl show -p NTPSynchronized --value'
operatore 'python3 -I -B -c "import urllib.request; print(urllib.request.urlopen(\"https://api.github.com/\",timeout=15).status)"'
```

Verificare stato `pronta`, VM completa, nomi, ora sincronizzata e HTTPS 200. Verificare anche la negazione su una sentinella dedicata esclusivamente al banco in WSL, senza contattare dispositivi di casa. Controllare il GID effettivo e filesystem in `/proc/$(cat "$F/pid")/status` rispetto a `getent group ouf-actions` e ripetere dopo il taglio. Sono ammesse risposte locali TCP, DNS verso 1.1.1.1 su UDP/TCP 53 e TCP 443 verso l’esterno ammesso. IPv6 è disattivato e scartato. L’ora usa il canale interno `10.0.2.100:9123` e timesyncd. Il filtro opera su indirizzi e porte, senza ispezione TLS né elenco di domini.

## Installazione assistita, stacco e collaudo

Prima di installare, esaminare il piano. I 16 GiB e 96 GiB sono valori di partenza. Eseguire i comandi successivi **singolarmente alle rispettive attese**, senza ciclo automatico.

```bash
operatore sudo -n bash -s -- "$IMPRONTA" <<'PIANO'
set -eu
cd "$(cat /var/lib/prova977/consegna)"
printf '%s  SHA256SUMS\n' "$1" | sha256sum --check
sha256sum --strict --quiet -c SHA256SUMS
sh installa.sh --piano-postgres
PIANO
```

```bash
vm installa || test "$?" = 75
vm diagnosi
operatore 'sudo -n journalctl -b -u ouf-salvataggio-ripresa.service --no-pager -n 40'
operatore -t sudo -n -i
```

Usare la console root per i piani e i depositi controllati dei passi 13–15. Il primo avvio usa `sh installa.sh` dalla copia privata. Un 75 può richiedere un’azione umana. L’avviso ordinario su `ouf-copia` in `scripts/a5/installa.sh:18-23` da solo non arresta la ripresa. Dopo il piano draft, aprire la finestra D-213 come nel passo 14 e attendere ogni singolo job. Con `RUN` uguale all’ID verificato del run, eseguire dalla Debian per plan, apply dopo la review umana, poi bootstrap, solo quando ciascuno è in coda.

```bash
registra() {
  PATH="$F/bin:$PATH" python3 -I -B "$SRC/scripts/a5/consegna.py" runner \
    "$KIT" --run "${RUN:?}" --ssh ouf-registra
}
registra
```

Per l’interruzione, dopo le cinque ricevute e A2 created, tenere aperta una console root e armare dalla Debian alla richiesta IAM ancora priva di approvazione.

```bash
vm installa --stacca-durante iam
```

Attendere **Osservatore IAM armato** prima di depositare nella console root la sola impronta IAM riesaminata. Il taglio avviene a fase persistita, configurazione presente e Keycloak realmente in esecuzione. Dopo la riaccensione, `vm stato` deve mostrare `iam` in `tagli`. Il campo `staccoVerificato` riguarda il distinto stacco transazionale finale. Controllare il journal, ripetere il piano created, confrontare con il verbale privato e verificare su GitHub una sola review dello stesso run. Fermarsi davanti a nuove richieste di creazione o difformità. Il confronto dei file non prova da solo la disponibilità di PostgreSQL o la ripresa applicativa.

Completare i passi applicativi reali, compreso il cambio password IAM al login nel browser. Per le letture del passo 23 predisporre **solo nella VM** la credenziale finale casuale dell’utente sintetico `amministratore`, con input nascosto nella console root. Nessuna credenziale iniziale, nessuna scrittura di ricevute HUMAN.

```bash
umask 077
python3 -I -B -c 'import getpass, pathlib; p=pathlib.Path("/var/lib/prova977/user-amministratore"); value=getpass.getpass(); f=p.open("x", encoding="utf-8"); f.write(value); f.close()'
```

Al termine di A5, tornare alla Debian. Eseguire ogni controllo solo dopo il successo del precedente e ripetere le verifiche HTTPS dopo ogni boot. Conservare il banco e i codici di uscita. 0 indica esito positivo, 2 errore, 3 collaudo incompleto e 75 attesa da riconciliare.

```bash
vm installa
vm verifica --timeout 1200
vm stato
vm collaudo leggi
vm riavvia
vm verifica --timeout 1200
vm stato
vm riavvia
vm verifica --timeout 1200
vm collaudo leggi
vm collaudo prova
vm stato
```

Restano da provare sulla Debian il supporto effettivo di nft e del cambio GID, l’isolamento con sentinella e l’inventario della postazione, la persistenza del resolver, l’ora host, la corrispondenza di ens3, l’alias e sudo, l’importazione del kit binario, la coda GitHub, le review, il taglio reale e i collaudi. Nessun risultato offline attesta questi esiti.
