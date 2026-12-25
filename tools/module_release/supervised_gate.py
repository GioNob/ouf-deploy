"""Gate whose shell survives as PID 1 and starts a failed application again.

States of the shell, with the evidence visible from the host:

  ARMING      the handlers are not installed yet          USR1 and TERM not caught
  ARMED       waits for the release signal                USR1 caught
  RUNNING     admitted, one application child             TERM caught, matching child
  RESTARTING  admitted, between two application runs      TERM caught, no matching child

ARMED -> RUNNING needs the USR1 of the owner. RUNNING -> RESTARTING -> RUNNING follows
any failure, with growing delays and no last attempt. TERM leaves every state and exit 0
ends the container. Admission lives only in the memory of this shell: a container started
again by a person, by the daemon or by a boot is ARMED and still belongs to its owner.
"""
import os
from pathlib import Path
import re

SETTINGS = {"delaySeconds": ("OUF_GATE_DELAY_SECONDS", 1),
            "maxDelaySeconds": ("OUF_GATE_MAX_DELAY_SECONDS", 60),
            "stableSeconds": ("OUF_GATE_STABLE_SECONDS", 300)}
# A child that has not replaced the shell yet may swallow TERM in the handler it inherited:
# its command name is still the one of the shell, so the signal is sent again after a second.
# USR1 is trapped first and released last, so the caught signals identify the state.
GATE = r"""OUF_APPLICATION_GATE=0; OUF_GATE_STOP=; OUF_GATE_CHILD=
ouf_gate_stop() {
read OUF_GATE_SHELL 2>/dev/null </proc/$$/comm; read OUF_GATE_NAME 2>/dev/null </proc/$OUF_GATE_CHILD/comm
kill -TERM "$OUF_GATE_CHILD" 2>/dev/null
[ "$OUF_GATE_NAME" != "$OUF_GATE_SHELL" ] || { sleep 1; kill -TERM "$OUF_GATE_CHILD" 2>/dev/null; } &
}
trap "OUF_APPLICATION_GATE=1" USR1
trap 'OUF_GATE_STOP=1; [ -z "$OUF_GATE_CHILD" ] || ouf_gate_stop' TERM INT
while [ "$OUF_APPLICATION_GATE" = 0 ]; do [ -z "$OUF_GATE_STOP" ] || exit 143; sleep 1 & wait "$!"; done
trap - USR1
OUF_GATE_FIRST=${OUF_GATE_DELAY_SECONDS:-1}; OUF_GATE_NEXT=$OUF_GATE_FIRST
while :; do
OUF_GATE_SINCE=$(date +%s)
"$@" & OUF_GATE_CHILD=$!
[ -z "$OUF_GATE_STOP" ] || ouf_gate_stop
while :; do wait "$OUF_GATE_CHILD"; OUF_GATE_CODE=$?; kill -0 "$OUF_GATE_CHILD" 2>/dev/null || break; done
OUF_GATE_CHILD=; [ -z "$OUF_GATE_STOP" ] && [ "$OUF_GATE_CODE" != 0 ] || exit "$OUF_GATE_CODE"
[ "$(($(date +%s) - OUF_GATE_SINCE))" -lt "${OUF_GATE_STABLE_SECONDS:-300}" ] || OUF_GATE_NEXT=$OUF_GATE_FIRST
echo "ouf-gate: application exit $OUF_GATE_CODE, restart in ${OUF_GATE_NEXT}s" >&2
sleep "$OUF_GATE_NEXT" & wait "$!"
[ -z "$OUF_GATE_STOP" ] || exit 143
OUF_GATE_NEXT=$((OUF_GATE_NEXT * 2))
[ "$OUF_GATE_NEXT" -le "${OUF_GATE_MAX_DELAY_SECONDS:-60}" ] || OUF_GATE_NEXT=${OUF_GATE_MAX_DELAY_SECONDS:-60}
done"""
ENTRY = ["/bin/sh", "-c", GATE, "ouf-gated-application"]
USR1, TERM = 1 << 9, 1 << 14  # Linux numbers 10 and 15: the observer may run elsewhere.


def is_supervised(entrypoint):
    # The shell path belongs to the installation profile, the program does not.
    return isinstance(entrypoint, list) and entrypoint[1:] == ENTRY[1:]


def command_line(argv):
    return b"\0".join(os.fsencode(arg) for arg in argv) + b"\0"


def shell_state(process, entrypoint, command):
    """State of the PID 1 behind this /proc directory, or None if it is another program."""
    if (process / "cmdline").read_bytes() != command_line([*entrypoint, *command]):
        return None
    mask = re.search(r"^SigCgt:\s*([0-9a-fA-F]+)$", (process / "status").read_text(), re.M)
    caught = int(mask[1], 16) if mask else 0
    return "armed" if caught & USR1 else "admitted" if caught & TERM else "arming"


def application(process, command):
    """The /proc directory of the application child, or None between two runs."""
    for pid in (process / "task" / process.name / "children").read_text().split():
        child = process.parent / pid
        try:
            if (child / "cmdline").read_bytes() == command_line(command):
                return child
        except (FileNotFoundError, ProcessLookupError):
            continue  # It ended after the listing.
    return None


def pid1_state(process, gate):
    """The same states for the governed restart, which reads them from its own profile."""
    entrypoint, command = gate["entrypoint"], gate["command"]
    state = shell_state(process, entrypoint, command)
    if state != "admitted":
        return state
    child = application(process, command)
    if child is None:
        return "restarting"
    executable = (child / "exe").readlink()
    expected = command[0]
    return "application" if (executable.as_posix() if "/" in expected else executable.name) == expected else "restarting"


def observed_process(process, entrypoint, command, gated):
    """Where the release checks argv and executable: the application once admitted, else PID 1."""
    process = Path(process)
    if gated or not is_supervised(entrypoint):
        return process
    try:
        if shell_state(process, entrypoint, command) == "admitted":
            return application(process, command) or process
    except (FileNotFoundError, ProcessLookupError):
        pass
    return process
