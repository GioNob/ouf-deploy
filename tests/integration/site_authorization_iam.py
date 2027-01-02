"""Architect's lab only. Use an existing read-only kcadm session. Never log client documents."""
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.row_model_profiles import load, require
from scripts.a5.iam_read import project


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
