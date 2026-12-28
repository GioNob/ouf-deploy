"""D-213 issuer. Stage one successor, without write access to any live mount."""
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certs
from common import Held, file, need, sha, sync_dir
from identity import pin as identity_pin


def stage(state, credentials, ca_pin, current, role, *hosts, uri, days=90, usage=None, issuer=None):
    need(type(days) is int and 14 <= days <= 90, "LIFETIME")
    need(current == "initial" or re.fullmatch("[a-f0-9]{64}", current), "ISSUANCE_SCOPE")
    need(hosts and identity_pin(uri) and uri.endswith("/ouf/" + role), "ISSUANCE_SCOPE")
    ca = credentials / "ca.pem"
    need(sha(ca) == ca_pin and len(certs.PEM.findall(ca.read_bytes())) == 1, "ISSUANCE_CA")
    state = state.resolve(strict=True)  # DynamicUser may expose a private state directory via a symlink.
    target = state / current
    server, client = role != "authorization", role != "postgres"
    if usage:
        server, client = "server" in usage, "client" in usage
    if not target.exists():
        profile = SimpleNamespace(HOST=hosts[0], LEAF_DAYS=days, P256=True, URI=uri,
                                  TARGETS={"ca.pem": (ca,), "issuer.key": (file(issuer or credentials / "issuer.key"),)})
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
    certs.verify_pair(target, days, hosts, client, server, uri)
    pin = certs.fingerprint(leaf.read_bytes())
    need(pin != current, "ISSUANCE_UNCHANGED")
    return pin


if __name__ == "__main__":
    os.umask(0o077)
    try:
        import json
        credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
        job = json.loads((credentials / "job.json").read_bytes())
        need(job["role"] == sys.argv[1], "ISSUANCE_SCOPE")
        if "signer" in job:
            ca = credentials/"ca.pem"
            need(sha(ca) == job["ca"], "ISSUANCE_CA")
            blocks = list(certs.PEM.finditer(ca.read_bytes()))
            need(len(blocks) == 2, "ISSUANCE_CA")
            choices = [block[0]+b"\n" for block in blocks]
            raw, = [pem for pem in choices if hashlib.sha256(pem).hexdigest() == job["signer"]]
            with tempfile.TemporaryDirectory() as tmp:
                selected = Path(tmp)
                (selected/"ca.pem").write_bytes(raw)
                stage(Path(os.environ["STATE_DIRECTORY"]), selected, job["signer"], job["attempt"],
                      job["role"], *job["names"], uri=job["uri"], days=job["days"], usage=job["usage"],
                      issuer=credentials/"issuer.key")
            sys.exit(0)
        stage(Path(os.environ["STATE_DIRECTORY"]), credentials, job["ca"], job["attempt"],
              job["role"], *job["names"], uri=job["uri"], days=job["days"], usage=job["usage"])
    except Held as error:
        print(str(error), file=sys.stderr)
        sys.exit(75 if str(error).endswith("_TIMEOUT") else 2)
    except OSError:
        sys.exit(75)
