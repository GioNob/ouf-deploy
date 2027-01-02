"""Inside the disconnected DinD only. Reuse 924's synthetic IAM and SPARQL fixtures."""
from pathlib import Path
import json
import os
import ssl
import sys
import time
from urllib.parse import parse_qs

LAB = Path("/run/lab")


def prepare():
    from live_catalog import prepare as fixtures
    import yaml
    import shutil
    fixtures(LAB)
    # Independent existing Gateway. Keep its private listener and no catalog route.
    resources = yaml.safe_load((LAB/"apisix.yaml").read_bytes())
    resources["routes"] = [dict(id="baseline", uri="/ready", methods=["GET"],
                                plugins={"serverless-pre-function": dict(
                                    phase="rewrite", functions=[
                                        "return function() ngx.say('ready') return ngx.exit(200) end"])},
                                upstream=resources["routes"][0]["upstream"])]
    (LAB/"apisix.yaml").write_text(yaml.safe_dump(resources)+"\n#END\n")
    inputs = Path("/etc/ouf-catalog-egress")
    (inputs/"ca").mkdir(parents=True)
    for name in ("listener.pem", "listener.key", "test.pem"):
        shutil.copyfile(LAB/name, inputs/("ca/test.pem" if name == "test.pem" else name))
    shutil.copyfile(LAB/"test.pem", inputs/"trust.pem")
    (inputs/"listener.key").chmod(0o600)
    for name, value in (("oidc.env", "CATALOG_OIDC="+os.urandom(24).hex()),
                        ("client-semantic", os.urandom(24).hex())):
        (inputs/name).write_text(value)
        (inputs/name).chmod(0o600)
    shutil.copyfile(inputs/"client-semantic", LAB/"issuer/secret")
    shutil.copyfile(LAB/"client/token", LAB/"issuer/token")


def configure():
    from tools.ontopia_egress import live
    config = live.read(Path("ops/live-catalog.example.json"))
    g, f = config["gateway"], config["fence"]
    g.update(image=sys.argv[2], uid=int(sys.argv[4]))
    f.update(image=sys.argv[3])
    f["catalogs"][0]["ca"] = "/ca/test.pem"
    (LAB/"site.json").write_text(json.dumps(config))


def issuer():
    import catalog_lab as lab

    def grant(handler):
        form = parse_qs(handler.rfile.read(int(handler.headers["Content-Length"])).decode())
        if handler.path != "/protocol/openid-connect/token" or form != dict(
                client_id=["semantic"], client_secret=[(lab.ROOT/"secret").read_text()],
                grant_type=["client_credentials"], scope=["catalog.read"]):
            return handler.reply(b"", status=403)
        handler.reply(json.dumps(dict(access_token=(lab.ROOT/"token").read_text())).encode())
    lab.Fake.do_POST = grant
    lab.fake()


def cli():
    from tools.ontopia_egress import fence, live, private_bridge as net
    import catalog_lab
    # TEST-NET never qualifies as public. Restrict both lab substitutions to
    # one exact /32. Use the actual 924 listener, request grammar and transport.
    def lookup(_, host):
        assert host == "one.example"
        return [catalog_lab.ADDRESSES[host]], time.monotonic()+60

    original = net.port_command
    def command(config):
        args = original(config)
        return [*args[:-1], "--env=PYTHONPATH=/app",
                "--mount=type=bind,src=/src/tests/integration/catalog_lab.py,dst=/lab.py,readonly",
                args[-1], "python", "-B", "/lab.py", "relay"]
    fence.lookup = lookup
    net.port_command = command
    sys.argv.pop(1)
    print(live.main(), flush=True)


def check(case):
    from tools.ontopia_egress import gateway
    import catalog_lab as lab
    lab.ROOT = LAB/"client"
    tls = ssl.create_default_context(cafile=str(lab.ROOT/"trust.pem"))
    if case == "base":
        for _ in range(50):
            try:
                status, _, data = gateway.request("gateway.example", "198.51.100.15", 9443, tls, "/ready")
                if status == 200 and data.strip() == b"ready":
                    return
            except OSError:
                pass
            time.sleep(.1)
        raise AssertionError("existing listener")
    word = dict(search="Availablez", rotated="Rotatedz", recovered="Restoredz", offline="Offlinez")[case]
    status, headers, body = gateway.request(
        "gateway.example", "198.51.100.10", 9443, tls, "/catalogs/one/search", lab.search(word),
        {"Content-Type": "application/x-www-form-urlencoded",
         "Authorization": "Bearer "+gateway.token(json.loads((LAB/"site.json").read_bytes())["gateway"])})
    assert headers["X-OUF-Catalog"] == "one"
    if case == "offline":
        assert status == 503 and int(headers["Retry-After"]) > 0, status
    else:
        assert status == 200 and body == lab.JSON and headers["X-OUF-Authority"] == "LOW", status


if __name__ == "__main__":
    assert __debug__ and Path("/.dockerenv").exists() and Path("/run/isolated-live-lab").exists()
    action = sys.argv[1]
    if action == "prepare":
        prepare()
    elif action == "configure":
        configure()
    elif action == "issuer":
        issuer()
    elif action == "fake":
        import catalog_lab
        catalog_lab.ROOT = LAB/"one"
        catalog_lab.fake()
    elif action == "cli":
        cli()
    else:
        check(action)
