"""Persist and read back the D-104 network deny fence on a Linux receiver."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .approval import remaining
from .pki import private_path
from .profile import LINKS, acl, load, resolve, table_name
from .rollback_window import validate


NFT_TIMEOUT = 10


def nft(*args, data=None, timeout=NFT_TIMEOUT):
    run = subprocess.run(["nft", *args], input=data, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, check=False, timeout=timeout)
    if run.returncode:
        raise ValueError("nftables rejected the D-104 transaction or read")
    return run.stdout


def match(protocol, field, value):
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}},
                      "right": value}}


def check_live(table, link, document):
    chains = {}
    rules = {}
    tables = []
    for entry in document["nftables"]:
        if "table" in entry:
            tables.append(entry["table"])
        if "chain" in entry:
            item = entry["chain"]
            chains[item["name"]] = item
        if "rule" in entry:
            rule = entry["rule"]
            expressions = [{"counter": None} if "counter" in expression else expression
                           for expression in rule["expr"]]
            rules.setdefault(rule["chain"], []).append(expressions)
    hooks = ("input", "forward", "output")
    if (len(tables) != 1 or tables[0]["name"] != table or tables[0]["family"] != "inet"
            or set(chains) != {"peers", *hooks} or set(rules) != set(chains)):
        raise ValueError("unexpected D-104 table structure")
    drop = [{"counter": None}, {"drop": None}]
    if rules["peers"] != [drop] or "hook" in chains["peers"]:
        raise ValueError("the deny fence has an exception")
    family = "ip" if link.destination.version == 4 else "ip6"
    target = [match(family, "daddr", str(link.destination)), match("tcp", "dport", link.port)]
    for hook in hooks:
        chain = chains[hook]
        decision = drop if hook == "output" else [{"jump": {"target": "peers"}}]
        if ((chain.get("type"), chain.get("hook"), chain.get("prio"), chain.get("policy"))
                != ("filter", hook, -5, "accept") or rules[hook] != [target + decision]):
            raise ValueError("live D-104 deny rules differ from the plan")


def persist(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            os.replace(temp, path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temp.unlink(missing_ok=True)


def fence(operation, name, values, link, path, loader, *, guard=None):
    import fcntl

    if operation == "close" and guard is None:
        raise ValueError("closing the network requires an approved window")
    path = private_path(path)
    private_path(path.parent, directory=True)
    loader = Path(loader)
    if not loader.is_absolute() or not loader.is_file():
        raise ValueError("the boot ruleset must be an absolute file")
    include = f'include "{path}"'
    if include not in {line.strip() for line in loader.read_text(encoding="utf-8").splitlines()}:
        raise ValueError("the boot ruleset does not explicitly include the D-104 fragment")
    table = table_name(name, values["installationId"])
    closed = acl(name, link, values["installationId"], True).encode("ascii")
    active = acl(name, link, values["installationId"], False).encode("ascii")
    lock_path = path.parent / f".{path.name}.lock"
    with ExitStack() as stack:
        try:
            lock = stack.enter_context(lock_path.open("ab" if operation == "close" else "rb"))
        except FileNotFoundError:
            if operation == "close":
                raise
            lock = None
        if lock is not None:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX if operation == "close" else fcntl.LOCK_SH)
        if operation == "close":
            previous = path.read_bytes()
            if previous not in (active, closed):
                raise ValueError("installed fragment differs from the approved D-104 policy")
            guard()
            nft("--check", "--file", "-", data=closed)
            if previous != closed:
                guard()
                persist(path, closed)
            nft("--file", "-", data=closed, timeout=min(NFT_TIMEOUT, guard()))
            guard()
        if path.read_bytes() != closed:
            raise ValueError("the boot fragment does not contain the D-104 deny fence")
        check_live(table, link, json.loads(nft("--json", "list", "table", "inet", table)))
        if lock is None and lock_path.exists():
            raise ValueError("the D-104 fragment lock appeared during verification")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("close", "verify"))
    parser.add_argument("receiver", choices=LINKS)
    for name in ("profile", "fragment", "boot-ruleset"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--approval", type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        values, links = resolve(load(args.profile), os.environ)
        guard = None
        if args.operation == "close":
            if args.plan is None or args.approval is None:
                raise ValueError("close requires the approved rollback window")
            plan = load(private_path(args.plan))
            validate(plan, require_bindings=True)
            target = (args.receiver, private_path(args.profile).as_posix(), args.fragment.as_posix(),
                      args.boot_ruleset.as_posix())
            if plan["installation"] != values["installationId"] or not any(
                target == tuple(receiver[key] for key in ("role", "profile", "fragment", "bootRuleset"))
                for receiver in plan["receivers"]
            ):
                raise ValueError("receiver is outside the approved rollback plan")

            def guard():
                return remaining(args.approval, args.plan, plan, "rollback")

            guard()
        fence(args.operation, args.receiver, values, links[args.receiver], args.fragment, args.boot_ruleset,
              guard=guard)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        print("D104_NETWORK_FENCE_UNVERIFIED", file=sys.stderr)
        return 2
    print("D104_NETWORK_FENCED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
