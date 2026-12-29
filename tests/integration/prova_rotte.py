"""Every real Gateway resource on a real APISIX configured like the first installation: accepted, and read back equal.

Synthetic values, no Internet. OUF_GATEWAY_SOURCE names the Gateway checkout.
Usage: python -B tests/integration/prova_rotte.py APISIX_IMAGE ETCD_IMAGE
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/"tools"), str(ROOT/"tests")]
from tools.site_profile import foundation  # noqa: E402
import test_gateway_release as fixture  # noqa: E402
operation = fixture.operation

NAME = "ouf-prova-rotte-" + secrets.token_hex(4)
LUA = ROOT/"tools/chatbot_file_cohort/assets/apisix"
KEY = secrets.token_hex(24)
SITE = dict(domain="api.ouf.test", gatewayPort=443, modules=dict(udp=dict(ip="10.231.78.20")),
            access=dict(privateHost="gateway.ouf.test", exchangeHost="exchange.ouf.test", privatePort=8443,
                        control=dict(container="control")))


def run(*args):
    r = subprocess.run(args, capture_output=True, timeout=60, env=dict(os.environ, MSYS_NO_PATHCONV="1"))
    if r.returncode:
        raise SystemExit(" ".join(args[:3]) + ": " + r.stderr.decode(errors="replace")[-600:])
    return r.stdout.decode()


def ask(base, method, path, body=None):
    req = urllib.request.Request(base+path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-API-KEY": KEY, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as answer:
            return answer.status, json.loads(answer.read())
    except urllib.error.HTTPError as refused:
        return refused.code, refused.read().decode(errors="replace")[:400]


def load(base, rows):
    """Write in dependency order, as A2 does, then read back."""
    order = ("upstreams", "services", "consumers", "plugin_configs", "global_rules", "routes")
    unknown = {r["kind"] for r in rows} - set(order)
    if unknown:
        raise SystemExit("Tipi senza ordine: "+", ".join(sorted(unknown)))
    wrong = []

    def one(row):
        path = f"/apisix/admin/{row['kind']}/{row['id']}"
        status, answer = ask(base, "PUT", path, row["body"])
        if status not in (200, 201):
            return f"{row['kind']}/{row['id']} http={status} {answer}"
        status, answer = ask(base, "GET", path)
        live = {k: v for k, v in answer["value"].items() if k not in ("id", "create_time", "update_time")}
        if not operation.conforms(live, row["body"]):
            return f"{row['kind']}/{row['id']} riletta diversa: {operation.field_differences(live, row['body'])[:5]}"
    with ThreadPoolExecutor(8) as pool:
        for kind in order:
            wrong += filter(None, pool.map(one, [r for r in rows if r["kind"] == kind]))
    return wrong


def main(apisix, etcd):
    _, bundle, values = fixture.publisher()
    failures, total = [], 0
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        cert, key = folder/"gateway.pem", folder/"gateway.key"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
            "-days", "2", "-subj", "/CN=gateway.ouf.test", "-addext", "subjectAltName=DNS:gateway.ouf.test")
        (folder/"ca.pem").write_bytes(cert.read_bytes())
        names = [SITE["access"]["privateHost"], SITE["access"]["exchangeHost"]]
        bodies = [r["body"] for r in bundle["resources"] if r["kind"] == "routes"]
        config, _ = foundation.apisix(SITE, "gateway", folder, names, bodies, [], ingress="10.231.78.10")
        config["apisix"].update(enable_admin=True, extra_lua_path="/usr/local/apisix/conf/?.lua",
                                lua_module_hook="ouf_json_precision")
        config["deployment"] = dict(role="traditional", role_traditional=dict(config_provider="etcd"),
            etcd=dict(host=[f"http://{NAME}-etcd:2379"]),
            admin=dict(admin_listen=dict(ip="0.0.0.0", port=9180), allow_admin=["0.0.0.0/0"],
                       admin_key=[dict(name="ouf", key=KEY, role="admin")]))
        (folder/"config.yaml").write_text(yaml.safe_dump(config))
        for path in folder.iterdir():
            path.chmod(0o644)
        folder.chmod(0o755)
        run("docker", "network", "create", NAME)
        try:
            run("docker", "run", "-d", "--name", NAME+"-etcd", "--network", NAME, "--memory", "256m", "--entrypoint",
                "/usr/local/bin/etcd", etcd, "--data-dir=/tmp/data", "--listen-client-urls=http://0.0.0.0:2379",
                f"--advertise-client-urls=http://{NAME}-etcd:2379")
            run("docker", "run", "-d", "--name", NAME+"-gateway", "--network", NAME, "--memory", "768m",
                "-p", "127.0.0.1::9180", "-v", f"{folder}:/lab:ro",
                "-v", f"{LUA/'ouf_json_precision.lua'}:/usr/local/apisix/conf/ouf_json_precision.lua:ro",
                "-v", f"{LUA/'jsonschema.lua'}:/usr/local/apisix/deps/share/lua/5.1/jsonschema.lua:ro", "--entrypoint", "/bin/sh", apisix, "-ec",
                foundation.APISIX_START)
            port = run("docker", "port", NAME+"-gateway", "9180").split(":")[-1].strip()
            base = "http://127.0.0.1:"+port
            for _ in range(40):
                try:
                    if ask(base, "GET", "/apisix/admin/routes")[0] == 200:
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(1)
            else:
                raise SystemExit("Gateway spento: "+run("docker", "logs", "--tail", "20", NAME+"-gateway"))
            for state in ("AVVIO", "APERTO"):
                projected = json.loads(json.dumps(bundle))
                operation.chatbot_routes(projected, values, state)
                total += len(projected["resources"])
                failures += [state+" "+text for text in load(base, projected["resources"])]
        finally:
            for role in ("gateway", "etcd"):
                subprocess.run(["docker", "rm", "-f", "-v", NAME+"-"+role], capture_output=True, timeout=30)
            subprocess.run(["docker", "network", "rm", NAME], capture_output=True, timeout=30)
    for text in failures:
        print("NO", text)
    if failures or not total:
        raise SystemExit(f"Risorse rifiutate o diverse: {len(failures)} di {total}")
    print(f"ok {total} risorse accettate e rilette uguali")


if __name__ == "__main__":
    main(*sys.argv[1:])
