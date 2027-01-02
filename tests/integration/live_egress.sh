#!/usr/bin/env bash
# Four inputs: preloaded DinD lab, 924 checkout, two single-image docker save archives.
set -euo pipefail
if [[ $# == 4 ]]; then
    root=$(cd "$(dirname "$0")/../.." && pwd)
    gateway=$(cd "$2" && pwd)
    [[ -f $3 && -f $4 && $1 != -* ]]
    unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
    export DOCKER_HOST=unix:///var/run/docker.sock
    tar -C "$root" -cf - ops/live-catalog.example.json tools/ontopia_egress/{fence,certificates,gateway,live,projection,private_bridge}.py \
        tools/cert_autorenew/{manager,model,flow,authority,settings,adapters,identity,issue,common,certs,site_profile}.py \
        tools/cert_autorenew/settings.schema.json tools/site_profile/expiry.py \
        tools/semantic_cohort_admission/cohort-draft/tools/semantic_provider_dns.py \
        tests/integration/live_egress.{py,sh} -C "$gateway" \
        deploy/live-catalog/gateway.example.json tests/integration/{catalog_lab,live_catalog}.py \
        tests/fixtures/semantic-hlazy-queries/standalone-address-native.rq \
        tools/materialize_{live_catalog,semantic_provider,semantic_provider_runtime,semantic_provider_tls}.py \
        tools/{semantic_provider_admission,semantic_provider_boundary,semantic_provider_relay,southbound_security}.py \
        tools/{live_cache,live_catalog,live_gate,live_sparql,oidc_availability,retry_after}.py \
        tools/{csv_lua,mcp_dispatch_contract,release_family_semantic_mcp,delegation_functions}.py \
        tools/lua/{admit_semantic_workload,limit_semantic_provider,live_catalog,oidc_availability,owner_exit,retry_after}.lua |
        docker run --pull=never --privileged --network none --rm -i \
            --mount "type=bind,src=$(realpath "$3"),dst=/gateway.tar,readonly" \
            --mount "type=bind,src=$(realpath "$4"),dst=/relay.tar,readonly" \
            --entrypoint bash "$1" -ec 'mkdir /src; tar -C /src -xf -; exec timeout -k 1 54 bash /src/tests/integration/live_egress.sh'
    exit
fi
[[ $# == 0 && $0 == /src/tests/integration/live_egress.sh && -e /.dockerenv ]]
[[ ! -S /var/run/docker.sock && $(ls /sys/class/net) == lo ]]
cd /src
export DOCKER_HOST=unix:///var/run/docker.sock PYTHONPATH=/src
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
    mkdir -p /sys/fs/cgroup/init
    for task in $(cat /sys/fs/cgroup/cgroup.procs); do echo "$task" >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true; done
    sed -e 's/ / +/g' -e 's/^/+/' /sys/fs/cgroup/cgroup.controllers >/sys/fs/cgroup/cgroup.subtree_control
fi
mkdir -p /etc/systemd/system /run/lab /run/bin /opt
touch /run/isolated-live-lab
# No systemd in DinD. Invoke the same refresh operation explicitly.
printf '#!/bin/sh\nexit 0\n' >/run/bin/systemctl
chmod +x /run/bin/systemctl
export PATH=/run/bin:$PATH
# As on a server, containerd is its own service and outlives a killed dockerd.
containerd >/tmp/containerd.log 2>&1 &
for _ in {1..100}; do [[ ! -S /run/containerd/containerd.sock ]] || break; sleep .1; done
daemon() {
    dockerd --containerd=/run/containerd/containerd.sock --live-restore --storage-driver=vfs --ip-forward=true --userland-proxy=false >/tmp/daemon.log 2>&1 &
    pid=$!
    for _ in {1..100}; do
        if docker info &>/dev/null; then return; fi
        sleep .1
    done
    tail -20 /tmp/daemon.log
    exit 1
}
lab() { /usr/bin/python3 -B tests/integration/live_egress.py "$@"; }
cli() { lab cli "$@"; }
lab prepare
daemon
docker load -i /gateway.tar >/dev/null
gw=$(docker image ls -q --no-trunc | sort -u)
[[ $gw =~ ^sha256:[a-f0-9]{64}$ ]]
docker load -i /relay.tar >/dev/null
relay=$(docker image ls -q --no-trunc | sort -u | grep -Fxv "$gw")
[[ $relay =~ ^sha256:[a-f0-9]{64}$ ]]
docker network create --internal --subnet=198.51.100.0/24 semantic-private >/dev/null
docker run -d --pull=never --name issuer --network semantic-private --ip 198.51.100.11 \
    --network-alias issuer.example --read-only --cap-drop=ALL --user 10001:10001 \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 -v /run/lab/issuer:/fixture:ro \
    -v /run/isolated-live-lab:/run/isolated-live-lab:ro \
    -v /src/tests/integration/catalog_lab.py:/catalog_lab.py:ro \
    -v /src/tests/integration/live_egress.py:/fixture.py:ro "$relay" python -B /fixture.py issuer >/dev/null
conf=/usr/local/apisix/conf
base=$(docker run -d --pull=never --name baseline --network semantic-private --ip 198.51.100.15 \
    -v /run/lab/catalog:/catalog:ro -v /run/lab/quota:/quota \
    -v /run/lab/config.yaml:"$conf/config.yaml":ro -v /run/lab/apisix.yaml:"$conf/apisix.yaml":ro \
    --env-file /etc/ouf-catalog-egress/oidc.env "$gw")
lab base
uid=$(docker top baseline -eo pid,uid,args | awk '/nginx: worker process/ {print $2; exit}')
[[ $uid =~ ^[0-9]+$ ]]
lab configure "$gw" "$relay" "$uid"

ip netns add destination
ip link add lab0 type veth peer name peer netns destination
ip addr add 203.0.113.1/30 dev lab0
ip link set lab0 up
ip -n destination link set peer up
ip -n destination addr add 203.0.113.2/30 dev peer
ip -n destination route add default via 203.0.113.1
for addr in 192.0.2.12 192.0.2.14; do
    ip -n destination addr add "$addr/32" dev peer
    ip route add "$addr/32" via 203.0.113.2
done
ip netns exec destination /usr/bin/python3 -B tests/integration/live_egress.py fake &
fake=$!
port=ouf-ontopia-egress
plane=ouf-catalog-gateway
site=/run/lab/site.json
home=/opt/ouf-catalog-egress
cli plan "$site"
cli apply "$site"
cli verify
lab search
# Read the kernel high-water mark, not a single sample of docker stats.
peak_memory() {
    local container process group directory peak limit
    for container in "$plane" "$port"; do
        process=$(docker inspect -f '{{.State.Pid}}' "$container")
        group=$(awk -F: '$1=="0" {print $3}' "/proc/$process/cgroup")
        [[ $group == /* && $group != / ]]
        directory=/sys/fs/cgroup$group
        peak=$(<"$directory/memory.peak")
        limit=$(<"$directory/memory.max")
        [[ $limit == "$(docker inspect -f '{{.HostConfig.Memory}}' "$container")" ]]
        (( peak > 0 && peak <= limit ))
        grep -qx 'oom_kill 0' "$directory/memory.events"
        printf '%s peakBytes=%s limitBytes=%s\n' "$container" "$peak" "$limit"
    done
}
peak_memory
echo 'OK ricerca autenticata'
# Positive control from the lab, then the very same listener from the port.
python3 -c 'import socket; socket.create_connection(("192.0.2.14",443),1).close()'
deny() {
    docker exec "$port" python -B -c '
import socket,sys
try: socket.create_connection((sys.argv[1],int(sys.argv[2])),.4).close()
except OSError: pass
else: raise SystemExit(1)' "$1" "$2"
}
deny 192.0.2.14 443
deny 198.51.100.11 443
# Put a real listener on the other end of the shared bridge and prove it
# listening. A refusal by an empty TCP port proves nothing.
worker=$(docker inspect -f '{{.State.Pid}}' "$plane")
nsenter -t "$worker" -n python3 -c '
import socket
with socket.create_server(("192.0.2.2",9443)) as listener:
    while True: listener.accept()[0].close()' &
listener=$!
# The fence drops even replies to the host, so check the listener from its own side.
nsenter -t "$worker" -n python3 -c '
import socket,time
for _ in range(25):
    try:
        socket.create_connection(("192.0.2.2",9443),.2).close()
        break
    except OSError: time.sleep(.04)
else: raise SystemExit(1)'
deny 192.0.2.2 9443
kill "$listener"
wait "$listener" || [[ $? == 143 ]]
echo 'OK destinazione non autorizzata'
started() { docker inspect -f '{{.State.StartedAt}}' "$1"; }
old=$(started "$plane")
first=$(started "$port")
cp "$home/catalog/client.pem" /tmp/client.pem
cp "$home/tls/server.pem" /tmp/server.pem
cli renew catalog-gateway-client
[[ $(started "$port") == "$first" ]]
! cmp -s /tmp/client.pem "$home/catalog/client.pem" || exit 1
cli renew catalog-port
! cmp -s /tmp/server.pem "$home/tls/server.pem" || exit 1
[[ $(started "$port") != "$first" && $(started "$plane") == "$old" ]]
lab rotated
echo 'OK rinnovo e nuova connessione'
kill -KILL "$pid"
wait "$pid" || [[ $? == 137 ]]
# With live restore the kernel rules still protect the surviving processes.
nft list table inet ouf_catalog >/dev/null
daemon
deny 192.0.2.14 443
# Now emulate loss of the volatile table ONLY after stopping the relay.
docker kill "$port" >/dev/null
[[ $(docker inspect -f '{{.State.Running}}' "$port") == false ]]
nft delete table inet ouf_catalog
docker restart -t 0 "$plane" >/dev/null
nft add table inet ouf_catalog
if cli refresh; then exit 1; fi
[[ $(docker inspect -f '{{.State.Running}}' "$port") == false ]]
lab base
nft delete table inet ouf_catalog
cli refresh
cli verify
lab recovered
deny 192.0.2.14 443
echo 'OK riavvio brusco e Gateway per primo'
kill -TERM "$fake"
wait "$fake" || [[ $? == 143 ]]
lab offline
peak_memory
echo 'OK catalogo irraggiungibile'
cli remove
cli remove
[[ ! -e $home && ! -e /etc/systemd/system/ouf-live-catalog.timer && ! -e /etc/systemd/system/ouf-live-catalog.service ]]
if docker inspect "$port" >/dev/null 2>&1 || docker inspect "$plane" >/dev/null 2>&1 ||
   docker network inspect ouf-catalog >/dev/null 2>&1 || nft list table inet ouf_catalog >/dev/null 2>&1; then exit 1; fi
[[ $(docker inspect -f '{{.Id}}' baseline) == "$base" ]]
lab base
echo 'PASS rimozione e Gateway di base sano'
