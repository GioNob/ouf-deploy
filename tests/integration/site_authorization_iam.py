"""Architect's lab only. Use an existing read-only kcadm session. Never log client documents."""
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.row_model_profiles import load, require
from tools.site_profile.authorization import BOOT, BOOT_CLIENT, THS_ONLY


def project(plan, get):
    roles = set(plan["roles"].values())
    for name in sorted(roles):
        if not any(r["name"] == name for r in get("roles", "name", "search="+name)):
            raise TimeoutError
    temporary, closed = False, False
    managed = {s for scopes in plan["scopes"].values() for s in scopes if s != "profile"} | {BOOT}
    for role, name in plan["clients"].items():
        clients = get("clients", "id,clientId,enabled,attributes,consentRequired", "clientId="+name)
        if not clients:
            raise TimeoutError
        client, = clients
        require(client["clientId"] == name, "Client diverso")
        attrs = client.get("attributes") or {}
        require(attrs.get("tls.client.certificate.bound.access.tokens", "false") == "false",
                "Token vincolato non previsto dalla distinta")
        if not client["enabled"]:
            raise TimeoutError
        prefix = "clients/" + str(UUID(client["id"])) + "/"
        defaults = {s["name"] for s in get(prefix+"default-client-scopes", "name")}
        optional = {s["name"] for s in get(prefix+"optional-client-scopes", "name")}
        require(BOOT not in defaults and (role == BOOT_CLIENT or BOOT not in optional), "Scope di avvio improprio")
        if role == BOOT_CLIENT:
            temporary = BOOT in optional
            if not temporary:
                sessions = get(prefix+"user-sessions", "id", "max=1")
                require(isinstance(sessions, list), "Sessioni THS non verificabili")
                closed = not sessions
        if role == "human":
            expected = set(plan["scopes"][role])
            unexpected = defaults | (optional - expected) | (optional & THS_ONLY)
            require(not unexpected, "Scope chatbot improprio "+", ".join(sorted(unexpected)))
            require(client.get("consentRequired") is False, "Consenso chatbot")
            if expected - optional:
                raise TimeoutError
            continue
        if role not in ("human", "ths"):
            require(not defaults & managed, "Scope applicativo predefinito sul servizio")
        expected = set(plan["scopes"].get(role, []))
        actual = {s for s in defaults | optional if s in expected or s in managed or s.startswith(
            ("ouf.", "authorization.", "codelist.", "urban.", "udp.", "datalake.", "mcp."))}
        require(not actual - expected - {BOOT}, "Scope applicativo inatteso per "+role)
        if expected - actual:
            raise TimeoutError
    return dict(issuer=plan["issuer"], roles=sorted(roles), bootstrap=temporary, bootstrapSessionClosed=closed)


def main():
    plan = load(Path(sys.argv[1]) / "authorization.json")
    issuer = urlsplit(plan["issuer"])
    realm = issuer.path.removeprefix("/realms/")
    require(issuer.scheme == "https" and "/" not in realm and realm, "Issuer")

    def get(path, fields, query=None):
        command = ["kcadm.sh", "get", path, "--server", "https://"+issuer.netloc, "-r", realm, "--fields", fields]
        if query:
            command.extend(["-q", query])
        return json.loads(subprocess.check_output(command, timeout=30, stderr=subprocess.DEVNULL))

    print(json.dumps(project(plan, get)))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        sys.exit(75)
    except (ValueError, KeyError, TypeError):
        sys.exit(2)
