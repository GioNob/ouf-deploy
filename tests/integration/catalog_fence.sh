#!/usr/bin/env bash
# Outer image already local. No host socket, host network, pull or published ports.
set -euo pipefail
if [[ $# = 1 ]]; then
    root=$(cd "$(dirname "$0")/../.." && pwd)
    tar -C "$root" -cf - tests/integration/catalog_fence.sh tools/ontopia_egress/fence.py \
        tools/semantic_cohort_admission/cohort-draft/tools/semantic_provider_dns.py \
        ops/catalog-egress.example.json ops/systemd/ouf-catalog-egress.{service,timer} |
        docker run -i --rm --network none --privileged --pull never --entrypoint bash "$1" \
            -ec 'mkdir /src; tar -C /src -xf -; exec bash /src/tests/integration/catalog_fence.sh'
    exit
fi
[[ $0 = /src/tests/integration/catalog_fence.sh && -e /.dockerenv ]]
[[ ! -S /var/run/docker.sock && $(ls /sys/class/net) = lo ]]
export DOCKER_HOST=unix:///var/run/docker.sock
unset DOCKER_CONTEXT
cd /src
# Nested cgroup v2: memory limits need the shell outside the root group, as in docker:dind.
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    mkdir -p /sys/fs/cgroup/init
    for task in $(cat /sys/fs/cgroup/cgroup.procs); do echo "$task" >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true; done
    sed -e 's/ / +/g' -e 's/^/+/' /sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control
fi
mkdir -p /etc/ouf-catalog-egress/tls /var/lib/ouf-catalog-egress /etc/systemd/system /run/fixture/bin
# PID 1 is bash. Run the exact oneshot command manually.
printf '#!/bin/sh\nexit 0\n' >/run/fixture/bin/systemctl
chmod +x /run/fixture/bin/systemctl
export PATH=/run/fixture/bin:$PATH
daemon() {
    dockerd --storage-driver=vfs --ip-forward=true --userland-proxy=false >/tmp/daemon.log 2>&1 &
    pid=$!
    for _ in {1..100}; do
        if docker info &>/dev/null; then return; fi
        sleep .25
    done
    cat /tmp/daemon.log
    exit 1
}
daemon
cp "$(command -v busybox)" /run/fixture/bin/busybox
tar -C /run/fixture -cf - bin/busybox | docker import -c 'CMD ["/bin/busybox","sleep","3600"]' - > /tmp/image
other() { docker run --rm --network none "$(cat /tmp/image)" /bin/busybox true; }
other

ip netns add destination
ip link add lab0 type veth peer name peer netns destination
ip addr add 192.0.2.1/30 dev lab0
ip link set lab0 up
ip -n destination link set peer up
ip -n destination addr add 192.0.2.2/30 dev peer
ip -n destination route add default via 192.0.2.1
read -r first next < <(python3 -c 'import ipaddress as i; a=i.IPv4Address((23<<24)+12345); print(a,a+1)')
for addr in "$first" "$next" 10.1.1.1 169.254.169.254; do
    ip -n destination addr add "$addr/32" dev peer
    ip route add "$addr/32" via 192.0.2.2
done
cat >/tmp/listen.py <<'PY'
import socket, sys, threading
def listen(port):
    with socket.create_server(("", int(port))) as listener:
        while True:
            listener.accept()[0].close()
for port in sys.argv[2:]:
    threading.Thread(target=listen, args=(port,), daemon=True).start()
listen(sys.argv[1])
PY
ip netns exec destination python3 /tmp/listen.py 443 80 &
python3 /tmp/listen.py 443 &
echo "$first" >/tmp/answer
python3 - <<'PY' &
import socket, struct
from pathlib import Path
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
while True:
    data, peer = s.recvfrom(1024)
    if not Path("/tmp/answer").exists():
        Path("/tmp/asked").touch()
        continue
    addr = socket.inet_aton(Path("/tmp/answer").read_text().strip())
    s.sendto(data[:2] + struct.pack("!5H", 0x8180,1,1,0,0) + data[12:] +
             struct.pack("!HHHIH", 0xc00c,1,1,7,4) + addr, peer)
PY
python3 - <<'PY'
import json
from pathlib import Path
c = json.loads(Path("ops/catalog-egress.example.json").read_text())
c.update(uplink="lab0", resolver="127.0.0.1", image=Path("/tmp/image").read_text().strip())
c["catalogs"][0]["baseUrl"]="https://catalogo.example"
Path("/tmp/test.json").write_text(json.dumps(c))
PY
cli() { python3 -B tools/ontopia_egress/fence.py "$@"; }
tick() { /usr/bin/python3 -B /opt/ouf-catalog-egress/fence.py refresh; }
name=ouf-ontopia-egress
probe() {
    local target
    target=$(docker inspect -f '{{.State.Pid}}' "$name")
    [[ $target -gt 1 ]]
    nsenter -t "$target" -n python3 - "$@" <<'PY'
import socket, sys
expected, host, port = sys.argv[1:]
try:
    socket.create_connection((host,int(port)), timeout=.5).close()
except OSError:
    actual = "deny"
else:
    actual = "allow"
assert expected == actual, (expected, actual)
PY
}
python3 - "$first" "$next" <<'PY'
import socket, sys, time
for host in [*sys.argv[1:], "10.1.1.1", "169.254.169.254", "192.0.2.1"]:
    for retry in range(20):
        try:
            socket.create_connection((host, 443), timeout=.5).close()
            break
        except OSError:
            if retry == 19:
                raise
            time.sleep(.1)
socket.create_connection((sys.argv[1], 80), timeout=.5).close()
PY
nft add table inet unrelated
cli plan /tmp/test.json
nft add table inet ouf_catalog
if cli apply /tmp/test.json; then exit 1; fi
nft list table inet ouf_catalog
if docker ps --format '{{.Names}}' | grep -Fx "$name"; then exit 1; fi
other
nft delete table inet ouf_catalog
cli apply /tmp/test.json
cli apply /tmp/test.json
cli verify
tick
probe allow "$first" 443
docker exec "$name" /bin/busybox grep -F "$first catalogo.example" /etc/hosts
probe deny "$first" 80
probe deny "$next" 443
probe deny 10.1.1.1 443
probe deny 169.254.169.254 443
probe deny 192.0.2.1 443
probe deny 2001:db8::1 443
echo "$next" >/tmp/answer
tick
probe deny "$first" 443
probe allow "$next" 443
rm /tmp/answer
/usr/bin/python3 -B /opt/ouf-catalog-egress/fence.py refresh &
worker=$!
for _ in {1..60}; do [[ ! -e /tmp/asked ]] || break; sleep .025; done
[[ -e /tmp/asked ]]
kill -KILL "$worker"
wait "$worker" || [[ $? = 137 ]]
sleep 8
probe deny "$next" 443
cli verify | python3 -c 'import json,sys; assert not any(json.load(sys.stdin)["destinations"].values())'
echo "$next" >/tmp/answer
tick
probe allow "$next" 443
rm /tmp/answer
tick
probe deny "$next" 443
echo "$first" >/tmp/answer
kill -TERM "$pid"
wait "$pid"
nft delete table inet ouf_catalog
daemon
[[ $(docker inspect -f '{{.State.Running}}' "$name") = false ]]
nft add table inet ouf_catalog
if tick; then exit 1; fi
[[ $(docker inspect -f '{{.State.Running}}' "$name") = false ]]
other
nft delete table inet ouf_catalog
tick
probe allow "$first" 443
cli remove
cli remove
if nft list table inet ouf_catalog || docker inspect "$name" || docker network inspect ouf-catalog; then exit 1; fi
[[ ! -e /etc/systemd/system/ouf-catalog-egress.service ]]
[[ ! -e /opt/ouf-catalog-egress && ! -e /etc/systemd/system/ouf-catalog-egress.timer ]]
nft list table inet unrelated
echo PASS
