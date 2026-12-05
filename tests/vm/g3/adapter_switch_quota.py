"""D-107 HTTP fixture with real requests and retained Engine directory binds."""
from pathlib import Path
import subprocess
import time
import uuid

from adapter_switch_inputs import C, D, QUOTA_ROUTES, WORK, api, bind


CGI = b"""#!/busybox sh
set -eu
base=/run/ouf-semantic-provider
case "$QUERY_STRING" in phase=pre|phase=post) ;; *) exit 1 ;; esac
/busybox grep -Fq "\\\"$REQUEST_METHOD\\\":\\\"$SCRIPT_NAME\\\"" "$base/historical-apisix.yaml"
test "$(/busybox cat "$base/quota/limit")" = 1
if [ "$REQUEST_METHOD" = POST ]; then
    test "$CONTENT_LENGTH" = 12
    test "$(/busybox head -c 12)" = query=teatri
fi
if /busybox mkdir "$base/quota-state/worker/$REQUEST_METHOD-$QUERY_STRING" 2>/dev/null; then
    status="200 OK"
else
    status="429 Too Many Requests"
fi
printf 'Status: %s\r\nContent-Type: text/plain\r\n\r\n%s %s %s\n' \
    "$status" "$REQUEST_METHOD" "$SCRIPT_NAME" "$QUERY_STRING"
"""


def install_cgi(root):
    directory = root / "www/cgi-bin"
    directory.mkdir(mode=0o755)
    for uri in QUOTA_ROUTES.values():
        target = directory / Path(uri).name
        target.write_bytes(CGI)
        target.chmod(0o755)


def exchange(client, pid, method, uri, phase):
    query = f"phase={phase}"
    body = b"query=teatri" if method == "POST" else b""
    request = (f"{method} {uri}?{query} HTTP/1.0\r\nHost: vm-southbound\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
    contract = {"method": method, "uri": uri, "querySha256": C.sha(query.encode()), "bodySha256": C.sha(body)}
    digest = C.sha(C.canonical(contract))
    expected_body = f"{method} {uri} {query}\n".encode()
    outcomes = []
    for expected in (200, 429):
        deadline = time.monotonic() + 10
        request_id = C.sha(uuid.uuid4().bytes)
        while True:
            result = subprocess.run(["nsenter", "--target", str(pid), "--net", client, "nc",
                                     "-w", "3", "127.0.0.1", "9080"], input=request, capture_output=True, timeout=5)
            if result.stdout or result.returncode == 0 or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        header, _, observed = result.stdout.partition(b"\r\n\r\n")
        status = header.split(b"\r\n", 1)[0].split(b" ", 2)
        api.need(len(status) == 3 and status[0] in (b"HTTP/1.0", b"HTTP/1.1")
                 and status[1] == str(expected).encode() and observed == expected_body,
                 f"VM_D107_HTTP_{method}_{expected}: {header[:120]!r}")
        outcomes.append({"requestId": request_id, "requestSha256": digest, "status": int(status[1])})
    return {"request": contract, "accepted": outcomes[0], "limited": outcomes[1]}


def qualify_before_switch(data, adapter, south, image_tree, details):
    # D-115 requires the Docker candidate to remain created. Run the exact
    # BusyBox copied from that CID as the pre-qualification client, with its own
    # fixture epoch. The mounted server is the actual retained southbound CID.
    from adapter_switch import ORIGIN, docker, inspect, record_epoch, stopped

    # BusyBox dispatches by basename before looking at argv[1].
    client = WORK / "qualification-client" / "busybox"
    client.parent.mkdir(mode=0o700)
    docker("cp", f"{adapter['Id']}:/busybox", client)
    api.need(bind(client)["sha256"] == bind(image_tree / "busybox")["sha256"], "VM_D107_CLIENT_IMAGE_DRIFT")
    client.chmod(0o755)
    docker("start", south["Id"])
    frame = inspect(south["Id"])
    record_epoch(south["Id"], ORIGIN, frame)
    try:
        pid = frame["State"]["Pid"]
        migration = data["quotaMigration"]
        binding = {"cids": {"adapter": adapter["Id"], "southbound": south["Id"]},
                   "adapterImageId": adapter["Image"], "acceptanceSha256": data[D.INPUT]["forwardAcceptanceSha256"],
                   "migrationPlanSha256": migration["planSha256"],
                   "routesSha256": migration["plan"]["candidateRoutes"]["sha256"], "epoch": 1}
        proofs = {}
        for method, uri in QUOTA_ROUTES.items():
            evidence = {"schema": D.QUOTA_EVIDENCE_SCHEMA, "binding": binding,
                        **exchange(client, pid, method, uri, "pre")}
            data[D.QUOTA_EVIDENCE[method]] = evidence
            proofs[method] = {"accepted": evidence["accepted"]["status"], "limited": evidence["limited"]["status"],
                              "requestSha256": evidence["accepted"]["requestSha256"],
                              "evidenceSha256": C.sha(C.canonical(evidence))}
        data[D.PROOF] = {"schema": D.PROOF_SCHEMA, **binding, "probes": proofs}
        details["quotaQualification"] = {"clientSource": "created adapter export",
                                         "clientSha256": bind(client)["sha256"], "proof": data[D.PROOF],
                                         "exchanges": {method: data[key] for method, key in D.QUOTA_EVIDENCE.items()}}
    finally:
        docker("stop", "--time", "1", south["Id"])
        frame = inspect(south["Id"])
        api.need(stopped(frame) and inspect(adapter["Id"])["State"]["Status"] == "created", "VM_D107_QUALIFICATION_STATE")
        record_epoch(south["Id"], ORIGIN, frame, "DELETED")


def qualify_after_switch(data, live, details, check):
    from adapter_switch import inspect

    cid = live["southbound"]["containerId"]
    frame = inspect(cid)
    migration = data["quotaMigration"]["plan"]
    expected = {(row["source"], row["target"], not row["readOnly"])
                for row in (migration["dataMount"], migration["stateMount"])}
    observed = {(row["Source"], row["Destination"], row["RW"]) for row in frame["Mounts"]}
    api.need(expected <= observed and bind(Path(migration["candidateRoutes"]["path"])) == migration["candidateRoutes"]
             and live["adapter"]["containerId"] == data[D.INPUT]["forwardAdapter"]["containerId"]
             and inspect(live["adapter"]["containerId"])["State"]["Running"], "VM_D107_RETAINED_MOUNTS")
    details["quotaMounts"] = {"southboundCid": cid, "signedMounts": sorted(expected),
                              "routes": migration["candidateRoutes"]}
    check("D107-MOUNTS")
    pid = frame["State"]["Pid"]
    # Read the binary from the active adapter root, then address the mounted
    # southbound's loopback in its network namespace as in the pre-probe.
    client = Path(f"/proc/{live['adapter']['docker']['Pid']}/root/busybox")
    api.need(bind(client)["sha256"] == details["quotaQualification"]["clientSha256"], "VM_D107_LIVE_CLIENT_DRIFT")
    details["quotaLive"] = {"adapter": live["adapter"], "southbound": live["southbound"], "exchanges": {}}
    for method, uri in QUOTA_ROUTES.items():
        details["quotaLive"]["exchanges"][method] = exchange(client, pid, method, uri, "post")
        check("D107-" + method)
