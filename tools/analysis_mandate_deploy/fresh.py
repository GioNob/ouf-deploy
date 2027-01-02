"""Provision a new M8 audit database and independent signing material, Linux only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile

from .signing import SIGNING_KEYS

# Reviewed Gateway 9c734a0, operational_incidents.py with LF line endings.
STORE_SOURCE = "c0a8025cac4745cc41cb55694e8c907c96f554877fce57b28a7d7ae7a981b3e2"


def provision(plan, gateway):
    from tools.semantic_policy_token_owner.producer import protected_directory
    import fcntl

    root = Path(plan["root"])
    uid = plan["uid"]
    if type(uid) is not int or uid <= 0 or root.name != "m8-" + plan["generation"]:
        raise ValueError("M8 identity")
    source = gateway / "tools" / "operational_incidents.py"
    raw = source.read_bytes().replace(b"\r\n", b"\n")
    if not hashlib.sha256(raw).hexdigest() == plan["storeSourceSha256"] == STORE_SOURCE:
        raise ValueError("M8 adapter")
    # Use the Gateway's own constructor, with no imported operational history.
    import types
    module = types.ModuleType("ouf_gateway_incidents")
    sys.modules[module.__name__] = module
    exec(compile(raw, str(source), "exec"), module.__dict__)
    with protected_directory(root.parent) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        receipt = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
        if root.exists() or root.is_symlink():
            with protected_directory(root):
                if not (root / "generation").is_file() or (root / "generation").is_symlink():
                    raise ValueError("M8 generation already occupied")
                if (root / "generation").read_text() != receipt:
                    raise ValueError("M8 generation already occupied")
                for path in [root / "state/operations.db", *(root / "config" / k for k in SIGNING_KEYS)]:
                    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
                        raise ValueError("M8 incomplete generation")
            return
        with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
            stage = Path(tmp) / "new"
            config, state = stage / "config", stage / "state"
            stage.mkdir(mode=0o700)
            config.mkdir(mode=0o700)
            state.mkdir(mode=0o700)
            for name in SIGNING_KEYS:
                path = config / name
                path.write_bytes(secrets.token_hex(32).encode("ascii"))
                os.chown(path, 0, uid)
                path.chmod(0o440)
            os.chown(config, 0, uid)
            config.chmod(0o750)
            db = state / "operations.db"
            store = module.SQLiteOperationalIncidentStore(db)
            try:
                if store.db.execute("SELECT COUNT(*) FROM gateway_operational_incident").fetchone()[0]:
                    raise ValueError("M8 history")
            finally:
                store.db.close()
            os.chown(db, uid, uid)
            db.chmod(0o600)
            os.chown(state, uid, uid)
            (stage / "generation").write_text(receipt)
            # After a power cut the new name can survive without the contents: put them on disk first.
            os.sync()
            stage.rename(root)
            os.fsync(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("plan", type=Path)
    parser.add_argument("gateway", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        provision(json.loads(args.plan.read_bytes()), args.gateway)
    except (OSError, sqlite3.OperationalError):
        return 75
    except Exception:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
