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
from .profile import LINKS, acl, acl_tables, load, resolve, table_name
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


def normalize_expression(expression):
    if not isinstance(expression, dict):
        return expression
    counter = expression.get("counter")
    if expression.keys() == {"counter"} and isinstance(counter, dict) and counter.keys() == {"packets", "bytes"}:
        return {"counter": None}

    criterion = expression.get("match")
    if isinstance(criterion, dict) and criterion.get("op") in ("==", "in"):
        left = criterion.get("left")
        right = criterion.get("right")
        if (left in ({"payload": {"protocol": "ip", "field": "saddr"}},
                     {"payload": {"protocol": "ip6", "field": "saddr"}})
                and isinstance(right, dict) and right.keys() == {"set"}
                and isinstance(right["set"], list) and all(isinstance(item, str) for item in right["set"])):
            items = sorted(right["set"])
            source = items[0] if len(items) == 1 else {"set": items}
            return expression | {"match": criterion | {"op": "==", "right": source}}
    return expression


def check_live(table, link, document, *, fenced=True):
    tables = acl_tables(table)
    objects = {(family, name): {"table": [], "chain": [], "rule": []} for family, name, _, _ in tables}
    for entry in document["nftables"]:
        if len(entry) != 1:
            raise ValueError("unexpected D-104 table structure")
        (kind, item), = entry.items()
        if kind == "metainfo":
            continue
        identity = (item.get("family"), item.get("name" if kind == "table" else "table"))
        if identity not in objects or kind not in objects[identity]:
            raise ValueError("unexpected D-104 table structure")
        objects[identity][kind].append(item)

    drop = [{"counter": None}, {"drop": None}]
    protocol = "ip" if link.destination.version == 4 else "ip6"
    target = [match(protocol, "daddr", str(link.destination)), match("tcp", "dport", link.port)]
    sources = sorted(map(str, link.sources))
    source = sources[0] if len(sources) == 1 else {"set": sources}

    for family, name, hooks, interface_key in tables:
        items = objects[(family, name)]
        chains = {item["name"]: {key: value for key, value in item.items()
                                 if key not in {"family", "table", "name", "handle", "comment"}}
                  for item in items["chain"]}
        rules = {}
        for rule in items["rule"]:
            rules.setdefault(rule["chain"], []).append([normalize_expression(expr) for expr in rule["expr"]])
        if (len(items["table"]) != 1 or "flags" in items["table"][0]
                or len(items["chain"]) != len(chains) or set(chains) != {"peers", *hooks}
                or set(rules) != set(chains)):
            raise ValueError("unexpected D-104 table structure")

        peers = [drop]
        if not fenced:
            peers.insert(0, [
                {"match": {"op": "==", "left": {"meta": {"key": interface_key}}, "right": link.interface}},
                match(protocol, "saddr", source), {"return": None},
            ])
        if rules["peers"] != peers or chains["peers"]:
            raise ValueError("D-104 peers differ from the approved rules")
        for hook in hooks:
            decision = drop if hook == "output" else [{"jump": {"target": "peers"}}]
            expected_chain = {"type": "filter", "hook": hook, "prio": -5, "policy": "accept"}
            if chains[hook] != expected_chain or rules[hook] != [target + decision]:
                raise ValueError("live D-104 deny rules differ from the plan")


def read_live(table, link, *, fenced=True):
    entries = []
    for family, name, _, _ in acl_tables(table):
        entries.extend(json.loads(nft("--json", "list", "table", family, name))["nftables"])
    check_live(table, link, {"nftables": entries}, fenced=fenced)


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


def fence(operation, name, values, link, path, loader, *, guard=None, authorize_open=None):
    import fcntl

    if operation == "close" and guard is None:
        raise ValueError("closing the network requires an approved window")
    if operation == "open" and authorize_open is None:
        raise ValueError("opening the network requires a fresh D-131 gate")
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
            lock = stack.enter_context(lock_path.open("ab" if operation in {"open", "close"} else "rb"))
        except FileNotFoundError:
            if operation in {"open", "close"}:
                raise
            lock = None
        if lock is not None:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX if operation in {"open", "close"} else fcntl.LOCK_SH)
        if operation == "open":
            if path.read_bytes() != closed:
                raise ValueError("the D-104 boot fence must be closed before opening")
            read_live(table, link)
            nft("--check", "--file", "-", data=active)
            current = authorize_open(active)
            try:
                current()
                persist(path, active)
                nft("--check", "--file", str(loader), timeout=min(NFT_TIMEOUT, current()))
                nft("--file", "-", data=active, timeout=min(NFT_TIMEOUT, current()))
                read_live(table, link, fenced=False)
                current()
            except BaseException:
                # If this process is interrupted, the D-131 journal also preserves recovery.
                try:
                    persist(path, closed)
                finally:
                    nft("--file", "-", data=closed)
                    read_live(table, link)
                raise
            return
        if operation == "verify-open":
            if path.read_bytes() != active:
                raise ValueError("the boot fragment differs from the verified D-104 rules")
            read_live(table, link, fenced=False)
            return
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
        read_live(table, link)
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
