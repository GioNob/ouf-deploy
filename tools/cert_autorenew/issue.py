"""D-213 issuer. Stage one successor, without write access to any live mount."""
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certs
from common import Held, file, need, sha, sync_dir


def stage(state, credentials, ca_pin, current, role, *hosts):
    need(re.fullmatch("[a-f0-9]{64}", current) and hosts and role in
         ("mcp", "m8", "gateway", "semantic", "onboarding", "authorization", "udp", "ingestion", "postgres"),
         "ISSUANCE_SCOPE")
    ca = credentials / "ca.pem"
    need(sha(ca) == ca_pin and len(certs.PEM.findall(ca.read_bytes())) == 1, "ISSUANCE_CA")
    state = state.resolve(strict=True)  # DynamicUser may expose a private state directory via a symlink.
    target = state / current
    server, client = role != "authorization", role != "postgres"
    if not target.exists():
        profile = SimpleNamespace(HOST=hosts[0], LEAF_DAYS=90, P256=True,
                                  TARGETS={"ca.pem": (ca,), "issuer.key": (file(credentials / "issuer.key"),)})
        with tempfile.TemporaryDirectory(dir=state) as work:
            pair = Path(work) / "pair"
            pair.mkdir(mode=0o700)
            certs.prepare_pair(pair, False, profile=profile, aliases=hosts[1:],
                               server=server, client=client)
            for path in pair.iterdir():
                with path.open("rb") as stream:
                    os.fsync(stream.fileno())
            sync_dir(pair)
            pair.rename(target)
    sync_dir(state)
    need(target.resolve() == target and sha(target / "ca.pem") == ca_pin, "ISSUANCE_DRIFT")
    leaf = file(target / "server.pem")
    file(target / "server.key")
    certs.verify_pair(target, 90, hosts, client, server)
    pin = certs.fingerprint(leaf.read_bytes())
    need(pin != current, "ISSUANCE_UNCHANGED")
    return pin


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(stage(Path(os.environ["STATE_DIRECTORY"]), Path(os.environ["CREDENTIALS_DIRECTORY"]), *sys.argv[1:]))
    except Held as error:
        print(str(error), file=sys.stderr)
        sys.exit(75 if str(error).endswith("_TIMEOUT") else 2)
    except OSError:
        sys.exit(75)
