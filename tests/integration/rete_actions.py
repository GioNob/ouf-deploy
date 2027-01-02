#!/usr/bin/python3 -I
"""Filtro nft della sola Debian del banco. Installare una copia root, senza argomenti."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys

GROUP = "ouf-actions"
PROGRAM = "/usr/local/sbin/ouf-rete-actions"
TABLE = "inet ouf_actions"
DNS = "1.1.1.1"
BLOCKS = """
0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
""".split()


def rules(gid, local):
    if not local or type(gid) is not int or gid <= 0:
        raise ValueError()
    networks = sorted({ipaddress.IPv4Network(n) for n in [*BLOCKS, *local]})
    if any(ipaddress.IPv4Address(DNS) in n for n in networks):
        raise ValueError()
    # Dopo DNAT. Le sole risposte al client SSH locale precedono il divieto di loopback.
    lines = [f"table {TABLE} {{", "chain uscita {",
             "type filter hook output priority 10; policy accept;",
             f"meta skgid {gid} jump macchina", "}", "chain macchina {",
             "meta nfproto ipv6 drop",
             "ip saddr 127.0.0.1 ip daddr 127.0.0.1 meta l4proto tcp ct direction reply accept",
             "fib daddr type local drop",
             *[f"ip daddr {n.network_address if n.prefixlen == 32 else n} drop" for n in networks],
             f"ip daddr {DNS} udp dport 53 accept", f"ip daddr {DNS} tcp dport 53 accept",
             "tcp dport 443 accept", "counter drop", "}", "}"]
    return "\n".join(lines)+"\n"


def local_networks():
    # WSL NAT non conosce necessariamente le reti direttamente connesse a Windows.
    file = Path("/etc/ouf-actions-vietate")
    if file.is_symlink() or file.stat().st_uid or file.stat().st_mode & 0o022:
        raise ValueError()
    local = file.read_text(encoding="ascii").split()
    if not local:
        raise ValueError()
    routes = subprocess.check_output(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"], timeout=10)
    for row in json.loads(routes):
        if row.get("gateway"):
            local.append(row["gateway"])
        if row.get("dst", "default") != "default" and not row.get("gateway"):
            local.append(row["dst"])
    return local


def group_id():
    import grp
    return grp.getgrnam(GROUP).gr_gid


def signature(gid):
    return f"{gid} "+hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def install():
    if os.getuid() != 0 or len(sys.argv) != 1:
        raise ValueError()
    gid = group_id()
    policy = rules(gid, local_networks())
    nft = ["/usr/sbin/nft", "-y"]
    # Una sola transazione, senza toccare le altre tabelle né aprire una finestra.
    subprocess.run([*nft, "-f", "-"], input="destroy table "+TABLE+"\n"+policy,
                   text=True, check=True, timeout=10)
    actual = subprocess.check_output([*nft, "-s", "list", "table", *TABLE.split()], text=True, timeout=10)
    if actual.split() != policy.split():
        raise ValueError()
    print(signature(gid))


def filtered_qemu(*args):
    import shlex
    gid = group_id()
    if gid == os.getegid() or gid not in os.getgroups():
        raise ValueError()
    receipt = subprocess.check_output(["/usr/bin/sudo", "-n", PROGRAM], stdin=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, text=True, timeout=40)
    if receipt.strip() != signature(gid):
        raise ValueError()
    # sg esegue /bin/sh -c. Inserire solo argv quotati, ricontrollare il GID
    # effettivo e quello del filesystem prima della creazione dei socket.
    check = ("import os,sys; g=int(sys.argv[1]); "
             "ids=next(l for l in open('/proc/self/status') if l.startswith('Gid:')).split(); "
             "(os.getegid()==g==int(ids[4]) and g>0) or sys.exit(2); "
             "os.execve(sys.argv[2],sys.argv[2:],{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})")
    cmd = shlex.join(["/usr/bin/python3", "-I", "-B", "-c", check, str(gid),
                      "/usr/bin/qemu-system-x86_64", *map(str, args)])
    return ("/usr/bin/sg", GROUP, "-c", "exec "+cmd)


if __name__ == "__main__":
    install()
