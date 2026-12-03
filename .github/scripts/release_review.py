"""Render the public facts of a release before its next deployment review."""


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
    patterns = (rf"ENV [A-Z_][A-Z0-9_]* da {sha} a {sha}",
                rf"ENV SPRING_FLYWAY_ENABLED da {sha} a {flag}",
                r"Bind destinazione hmac-sha256 [0-9a-f]{64} · contenuto hmac-sha256 [0-9a-f]{64}", rf"Alias {sha} · rete {sha}")
    lines = result.get("approvalLines", [])
    if not isinstance(lines, list) or not all(isinstance(line, str) and any(re.fullmatch(pattern, line)
            for pattern in patterns) for line in lines):
        raise SystemExit("Righe di approvazione del delta non valide")
    return lines



def module_status(summary, module, status, receipt):
    print(module, status, file=summary)
    if status == "HELD":
        print(
            f"{receipt.get('reason', 'MODULE_RELEASE_HELD')} rollback={receipt['rollback']} "
            f"cid={receipt['restoredCid']} HTTP={receipt['predecessorReadyHttp']}",
            file=summary,
        )


def module_phase(phase, status):
    terminal = dict(READY=None, HELD=None, ROLLED_BACK=None)
    following = {
        "plan": {"PLANNED": "apply"},
        "apply": {"GATED": "migrate", **terminal},
        "migrate": terminal,
        "rollback": {"ROLLED_BACK": None},
    }
    return following[phase][status]


def require_module_success(phase, status):
    if phase in ("apply", "migrate") and status not in ("READY", "GATED"):
        raise SystemExit(1)
