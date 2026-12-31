#!/usr/bin/env bash
set -euo pipefail
step=$1
SECONDS=0
metrics() {
  echo "$step durata ${SECONDS}s"
  free -m
  df -h /
}
trap metrics EXIT
test "$GITHUB_ACTIONS" = true
if [[ $step == spegni ]] && ! sudo test -f /var/lib/ouf-lab-csv732/owner; then
  echo 'Nessun laboratorio avviato'
  exit 0
fi
retry() {
  local delay=5 rc attempt cuts=0 limit=1200 max_cuts=0
  [[ $step == accendi ]] && max_cuts=2
  [[ $step == permessi ]] && max_cuts=4
  # Retiring an authority delivers trust to every service twice, one after the other.
  [[ $step == permessi || $step == rinnova ]] && limit=2700
  for ((attempt=1; ; attempt++)); do
    echo "$step tentativo $attempt"
    if "$@"; then return 0; else rc=$?; fi
    if (( rc == 76 && cuts < max_cuts )); then
      cuts=$((cuts+1))
      continue
    fi
    if [[ $step == percorso || $step == sentinelle || $step == estensioni ]] || (( rc != 75 || SECONDS + delay >= limit )); then return "$rc"; fi
    if [[ $step != permessi && $step != rinnova ]] && (( attempt - cuts >= 10 )); then return "$rc"; fi
    echo "Attesa ${delay}s"
    sleep "$delay"
    if [[ $step != rinnova ]] && (( delay < 80 )); then delay=$((delay*2)); fi
  done
}
args=()
if [[ ${PROVA:-tls} =~ ^(funzionale|estensioni)$ && $step =~ ^(controlla|percorso|sentinelle|estensioni)$ ]]; then
  args=(--initial-ca)
fi
if [[ $step == raccogli ]]; then
  if [[ ${PROVA:-tls} == funzionale ]]; then args=(--funzionale); fi
  retry sudo --preserve-env=GH_TOKEN /usr/bin/python3 -B tests/integration/prova_ci.py collect "${args[@]}"
  unset GH_TOKEN
  args=(--input /lab/ci)
fi
# Only fixed milestones and source locations may leave the private process.
retry sudo --preserve-env=OUF_REFERENCE_ORDER unshare --mount --propagation private bash -ec '
  mount --bind /usr/lib/postgresql/17/bin/psql "$(readlink -f /usr/bin/psql)"
  cd /opt/ouf-rehearsal
  exec /usr/bin/python3 -I -B -u "$@"
' lab \
  tests/integration/prova_generale.py "$step" --name csv732 "${args[@]}" 2>&1 |
  awk -v output="$RUNNER_TEMP/prova.log" '
    /^Misura [0-9]+ [0-9]+ [0-9]+$/ {print >> output; next}
    /^Fine [0-9a-f]+ [0-9a-f]+$/ && length($2)==64 && length($3)==64 {print >> output; next}
    /^ouf-salute moduli (sano|fermo)$/ {print > "/dev/stderr"; next}
    {print; fflush()}' |
  grep --line-buffered -E '^(Seme [0-9a-f]{32}|D245 [a-z_]+ [A-Z_]+ [A-Z0-9_]+|Memoria [a-z-]+ [0-9]+ [0-9]+ [0-9]+|TLS fase (ca|storage-ca|r3-ca) [A-Za-z -]+ caPhase [A-Za-z -]+ esito [A-Za-z -]+|Sentinelle (csv|xlsx) [a-z]+ [a-z_]+ [a-z]+ (OK|FUGA|ASSENTE|INATTESO|NON VERIFICABILE)|TLS (iniziali verificati|ritorno verificato|(avvio|verificato) (authorization|control|gateway|iam|ingestion|ingestion-acquisition-reader|udp-acquisition-reader|m8|mcp|onboarding|postgres|public|semantic|udp|ritorno))|Profili (draft|planned|created|live)|Stacco (gateway|onboarding|semantic|udp|mcp|apertura)|OK (finestra|trasporto|lettori|configurazione_installata|onboarding|udp|ingestion|semantic|mcp|postgres|seaweedfs|M8_TLS|gateway|tokens|authorization|catalogo|separazione)|Limiti contenitori MiB [0-9]+|Token tokens-[a-z-]+|Authorization [A-Z_]+ *|Percorso [a-z]+ [0-9.]+ s|Posizione [A-Za-z0-9_]+\.py [0-9]+ [a-zA-Z]+|Motivo .*|(onboarding|udp|ingestion|semantic|mcp|gateway) [0-9a-f]{40} [0-9a-f]{64}|[a-z]+ tentativo [0-9]+|Attesa [0-9]+s|[a-z]+ [0-9.]+ s)$'
