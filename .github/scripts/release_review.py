"""Render the public facts of a release before its next deployment review."""

import json
import os
import re
import subprocess
import time


def dispatch_when_free(wire, *, deadline=None, check=False):
    delay = 5
    while True:
        out = subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/local/sbin/ouf-a2"],
                             input=wire, stdout=subprocess.PIPE)
        if not out.returncode:
            return json.loads(out.stdout)
        if out.returncode != 75 or out.stdout.strip() != b"A2_LOCK_BUSY":
            if check:
                out.check_returncode()
            raise SystemExit(out.returncode)
        if deadline is not None and time.monotonic() + delay >= deadline:
            raise SystemExit(75)
        print(f"Esecutore A2 occupato, nuovo tentativo tra {delay} s", flush=True)
        time.sleep(delay)
        if deadline is not None and time.monotonic() >= deadline:
            raise SystemExit(75)
        delay = min(60, delay * 2)


def module_call(req, *, semantic=False):
    phases = ("plan", "apply", "migrate", "sign") if semantic else ("apply", "migrate", "rollback")
    databases = req.get("operation") == "d213-databases"
    if databases:
        phases = ("plan", "apply", "bootstrap")
    elif req.get("operation") == "module-install":
        phases += ("plan",)
    wire = json.dumps({"request": req, "token": os.environ.pop("REVIEW_TOKEN")}).encode()
    attempt = 0
    while True:
        result = dispatch_when_free(wire)
        if (result.get("status") if semantic else result["status"]) != "RETRY":
            return result
        stamp, phase = req["digest"], req["phase"]
        automatic = req.get("operation") == "module-release" and result.get("automatic") is True
        if ((phase not in phases and not (automatic and phase == "plan")) or result.get("digest") != stamp
                or not re.fullmatch("[0-9a-f]{64}", stamp)):
            raise SystemExit("INVALID_EXECUTOR_RESPONSE")
        reason = result.get("reason")
        if isinstance(reason, str) and reason.startswith("RELEASE_IO_OR_INPUT_ERROR/"):
            reason = "RELEASE_IO_OR_INPUT_ERROR"
        if not isinstance(reason, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", reason):
            reason = "TEMPORARY_FAILURE"
        if automatic:
            print(f"RETRY {reason} - {req['module']} {phase} {stamp} - in attesa", flush=True)
            time.sleep(15)
            continue
        action = "da riprendere" if attempt == 2 else "in attesa"
        module = "semantic" if semantic else "postgres" if databases else req["module"]
        message = f"RETRY {reason} - {module} {phase} {stamp} - {action} sullo stesso giornale"
        if attempt == 2 and (semantic or databases or result.get("sameRun") is True):
            message += " (Actions: Re-run failed jobs)"
        elif attempt == 2:
            if phase == "rollback":
                message += f" (return_plan={stamp})"
            elif req["operation"] == "module-install":
                message += f" (resume_plan={stamp})"
            else:
                message += " (ripresa del rilascio del modulo dal piano in corso)"
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            print(message, file=summary)
        print(message, flush=True)
        if attempt == 2:
            if not semantic:
                with open(os.environ["GITHUB_OUTPUT"], "a") as output:
                    print("digest=" + stamp, "status=RETRY", sep="\n", file=output)
            raise SystemExit(75)
        attempt += 1
        time.sleep(5 * attempt)


# Budget the encoded workflow command in UTF-8, including its title and suffix.
NOTICE_BYTES = 4096
MORE = "… vedi il riepilogo del job"


def command_data(text):
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace("::", "%3A%3A")


def approval(summary, phase, digest, facts):
    lines = [f"Job {phase} {digest}", *facts]
    body = "\n".join(lines)
    prefix = f"::notice title=Da approvare: {phase}::"
    command = prefix + command_data(body)
    if len(command.encode()) > NOTICE_BYTES:
        # Slice the source so neither a UTF-8 character nor an escape is split.
        budget = NOTICE_BYTES - len((prefix + MORE).encode())
        low, high = 0, min(len(body), budget)
        while low < high:
            mid = (low + high + 1) // 2
            if len(command_data(body[:mid]).encode()) <= budget:
                low = mid
            else:
                high = mid - 1
        command = prefix + command_data(body[:low]) + MORE
    print(f"**Cosa approvi con il job {phase}**", file=summary)
    print(file=summary)
    for line in body.splitlines():
        print("    " + line, file=summary)
    print(file=summary)
    print(command)


def delta_lines(result):
    """Only the closed delta projection may reach the summary or workflow command."""
    import re
    sha = r"(?:hmac-)?sha256 [0-9a-f]{64}"
    flag = r'(?:assente|"(?:true|false|enabled|disabled)")'
    patterns = (r"Fascicolo sha256:[0-9a-f]{64} passo [1-9][0-9]*", rf"ENV [A-Z_][A-Z0-9_]* da {sha} a {sha}",
                rf"ENV SPRING_FLYWAY_ENABLED da {sha} a {flag}",
                r"Bind destinazione hmac-sha256 [0-9a-f]{64} · contenuto hmac-sha256 [0-9a-f]{64}", rf"Alias {sha} · rete {sha}", *RESILIENCE_LINES)
    lines = result.get("approvalLines", [])
    if not isinstance(lines, list) or not all(isinstance(line, str) and any(re.fullmatch(pattern, line)
            for pattern in patterns) for line in lines):
        raise SystemExit("Righe di approvazione del delta non valide")
    return lines


# Written by tools/module_release/resilience.py from integers of the reviewed profile.
RESILIENCE_LINES = (
    r"Ripartenza automatica dopo un errore: (?:spenta|attiva, attesa da [0-9]+ a [0-9]+ secondi, "
    r"di nuovo minima dopo [0-9]+ secondi di lavoro)",
    r"Memoria del servizio: (?:nessun limite|al massimo [0-9]+ byte(?:, memoria Java al [0-9]+%)?)")
