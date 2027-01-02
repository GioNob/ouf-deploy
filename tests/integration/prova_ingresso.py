"""Public ingress and Gateway on real APISIX: what passes, what stops, who appears as the caller.

Synthetic keys, no Internet. Usage: python -B tests/integration/prova_ingresso.py APISIX_IMAGE PYTHON_IMAGE
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.site_profile import foundation  # noqa: E402

NAME = "ouf-prova-ingresso-" + secrets.token_hex(4)
SITE = dict(domain="api.ouf.test", gatewayPort=443, modules=dict(udp=dict(ip="10.231.77.20")),
            access=dict(privateHost="gateway.ouf.test", exchangeHost="exchange.ouf.test", privatePort=8443,
                        control=dict(container="control")))
IPS = dict(public="10.231.77.10", gateway="10.231.77.11", module="10.231.77.20", stranger="10.231.77.30")
CALLS = """
import http.client, json, ssl, sys
out = {}
for key, ip, port, host, method, path, extra, *data in json.loads(sys.argv[1]):
    ctx = ssl.create_default_context(cafile="/lab/ca.pem")
    if extra.pop("certificato", None):
        ctx.load_cert_chain("/peer/gateway.pem", "/peer/gateway.key")
    try:
        c = http.client.HTTPSConnection(host, port, timeout=5, context=ctx)
        import socket
        c.sock = ctx.wrap_socket(socket.create_connection((ip, port), 5), server_hostname=host)
        c.putrequest(method, path, skip_host="Host" in extra)
        for k, v in extra.items():
            c.putheader(k, v)
        raw = json.dumps(data[0]).encode() if data else None
        if data:
            c.putheader("Content-Type", "application/json")
            c.putheader("Content-Length", str(len(raw)))
        c.endheaders(raw)
        r = c.getresponse()
        out[key] = [r.status, r.read().decode(errors="replace").strip()[:200]]
    except Exception as exc:
        out[key] = [type(exc).__name__, ""]
print(json.dumps(out))
"""


def run(*args, data=None):
    r = subprocess.run(args, input=data, capture_output=True, timeout=60,
                       env=dict(os.environ, MSYS_NO_PATHCONV="1"))
    if r.returncode:
        raise SystemExit(" ".join(args[:3]) + ": " + r.stderr.decode(errors="replace")[-600:])
    return r.stdout.decode()


def route(key, path, exposure, methods=("GET",), **extra):
    echo = "return function(conf, ctx) ngx.say(ngx.var.remote_addr..' '..ngx.var.uri); return ngx.exit(200) end"
    return dict(kind="routes", id=key, body=dict(uri=path, methods=list(methods), labels={"ouf-exposure": exposure},
                plugins={"serverless-pre-function": dict(phase="access", functions=[echo])},
                upstream=dict(type="roundrobin", nodes={"127.0.0.1:1": 1}), **extra))


def certificates(folder, extra=()):
    def openssl(*args):
        run("openssl", *args)
    os.environ["MSYS_NO_PATHCONV"] = "1"
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(folder/"ca.key"),"-out",str(folder/"ca.pem"),
            "-days","2","-subj","/CN=ouf prova")
    for role, names in (("gateway",(SITE["access"]["privateHost"],)), ("public",(SITE["domain"],)), *extra):
        (folder/"san").write_text("subjectAltName="+",".join("DNS:"+n for n in names))
        openssl("req","-newkey","rsa:2048","-nodes","-keyout",str(folder/(role+".key")),"-out",str(folder/"csr"),
                "-subj","/CN="+names[0])
        openssl("x509","-req","-in",str(folder/"csr"),"-CA",str(folder/"ca.pem"),"-CAkey",str(folder/"ca.key"),
                "-CAcreateserial","-days","2","-extfile",str(folder/"san"),"-out",str(folder/(role+".pem")))


def start(folder, role, rows, image, edge=None):
    a, private = SITE["access"], role == "gateway"
    dest = folder/role
    dest.mkdir()
    for name in ("ca.pem", role+".pem", role+".key"):
        (dest/name).write_bytes((folder/name).read_bytes())
    names = [a["privateHost"], a["exchangeHost"]] if private else [SITE["domain"]]
    config, cert = foundation.apisix(SITE, role, dest, names, rows, [], None if private else a["privateHost"],
                                     IPS["public"] if private else edge)
    (dest/"config.yaml").write_text(yaml.safe_dump(config))
    write(dest, rows, cert)
    for path in dest.iterdir():
        path.chmod(0o644)
    host = names[0]
    run("docker","run","-d","--name",NAME+"-"+role,"--network",NAME,"--ip",IPS[role],"--network-alias",host,
        *foundation.protections.cli(role, 640 << 20),
        *foundation.apisix_mounts(dest, run("docker","image","inspect","-f","{{.Id}}",image).strip()),
        "-v",f"{dest}:/lab:ro",*([] if private else ["-v",f"{folder/'gateway'}:/upstream:ro"]),
        "-e","APISIX_STAND_ALONE=true","--entrypoint","/bin/sh",image,"-ec",
        foundation.APISIX_START if private else foundation.PUBLIC_START)
    return dest, cert


def write(dest, rows, cert):
    tmp = dest/"nuovo"
    tmp.write_text(yaml.safe_dump(dict(routes=rows, ssls=[cert]))+"#END\n")
    tmp.chmod(0o644)
    os.replace(tmp, dest/"apisix.yaml")


def ask(folder, image, source, calls):
    return json.loads(run("docker","run","--rm","--network",NAME,"--ip",IPS[source],"-v",f"{folder/'public'}:/lab:ro",
                          "-v",f"{folder/'gateway'}:/peer:ro",image,"python","-c",CALLS,json.dumps(calls)))


# Same data-plane vectors as scripts/diagnose-gateway-route-package-native.py.
VECTORS = (0, 1, 9007199254740990, 9007199254740991, 9007199254740992, -1, True, 1.5)


def numeric_route():
    version = dict(type="integer", minimum=0, maximum=9007199254740991)
    schema = dict(type="object", required=["version"], properties=dict(version=version))
    echo = ("return function(conf,ctx) ngx.req.read_body(); ngx.header.content_type='application/json'; "
            "ngx.print(ngx.req.get_body_data()); return ngx.exit(200) end")
    return dict(id="ci-number-roundtrip", uri="/ci-number-roundtrip", methods=["POST"],
                plugins={"request-validation": dict(body_schema=schema),
                         "serverless-post-function": dict(phase="access", functions=[echo])},
                upstream=dict(type="roundrobin", nodes={"127.0.0.1:9":1}))


def numeric_check(folder, python, private):
    calls = []
    for i, value in enumerate(VECTORS):
        payload = dict(version=value, nested=[[],{},True,False,None,{"text":"9007199254740991"}])
        calls.append([str(i), *private, "POST", "/ci-number-roundtrip", {}, payload])
    seen = ask(folder, python, "module", calls)
    for call in calls:
        code, raw = seen[call[0]]
        value = call[-1]["version"]
        valid = type(value) is int and 0 <= value <= 9007199254740991
        if code != (200 if valid else 400) or valid and json.loads(raw) != call[-1]:
            raise ValueError("APISIX, vettore numerico "+call[0])


def main(apisix, python):
    p, g, d = (IPS["public"], 443, SITE["domain"]), (IPS["gateway"], 443, SITE["domain"]), SITE["domain"]
    private = (IPS["gateway"], 443, SITE["access"]["privateHost"])
    rows = [route("page","/trusted-human/*","public"), route("mcp","/mcp","public",("POST",)),
            route("service","/internal/capabilities/*","internal"),
            route("exchange","/api/internal/v1/lots","internal",host=SITE["access"]["exchangeHost"]),
            route("spenta","/spenta","public",status=0)]
    new = route("nuova","/pagina-nuova/x","public")
    # The Gateway already holds the new route. Only the ingress still has to open it.
    gateway = [dict(r["body"], id=r["id"]) for r in (*rows, new)]
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        certificates(folder)
        run("docker","network","create","--internal","--subnet","10.231.77.0/24",NAME)
        try:
            start(folder, "gateway", [*gateway, numeric_route()], apisix)
            dest, cert = start(folder, "public", foundation.ingress_rows(SITE, rows), apisix)
            for _ in range(20):
                if ask(folder, python, "stranger", [["x",*p,"GET","/trusted-human/a",{}]])["x"][0] == 200:
                    break
                time.sleep(1)
            numeric_check(folder, python, private)
            seen = ask(folder, python, "stranger", [
                ["pagina",*p,"GET","/trusted-human/a",{}],
                ["indirizzo falso",*p,"GET","/trusted-human/a",{"X-Forwarded-For":IPS["module"]}],
                ["metodo",*p,"DELETE","/trusted-human/a",{}], ["mcp",*p,"POST","/mcp",{}],
                ["interna",*p,"GET","/internal/capabilities/x",{}],
                ["interna doppia barra",*p,"GET","//internal/capabilities/x",{}],
                ["interna codificata",*p,"GET","/%69nternal/capabilities/x",{}],
                ["interna risalita",*p,"GET","/trusted-human/../internal/capabilities/x",{}],
                ["interna risalita codificata",*p,"GET","/trusted-human/%2e%2e/internal/capabilities/x",{}],
                ["interna barra codificata",*p,"GET","/trusted-human/..%2finternal/capabilities/x",{}],
                ["host dello scambio",*p,"GET","/api/internal/v1/lots",{"Host":SITE["access"]["exchangeHost"]}],
                ["host del gateway",*p,"GET","/internal/capabilities/x",{"Host":SITE["access"]["privateHost"]}],
                ["spenta",*p,"GET","/spenta",{}],
                ["ascolto servizi da estraneo",*private,"GET","/internal/capabilities/x",{}],
                ["porta privata senza certificato",IPS["gateway"],8443,SITE["access"]["privateHost"],"GET","/internal/capabilities/x",{}],
                # The installer is not a module. It enters here with the certificate, as people.Session does.
                ["porta privata con certificato",IPS["gateway"],8443,SITE["access"]["privateHost"],"GET","/internal/capabilities/x",
                 {"certificato":True}]])
            seen |= ask(folder, python, "module", [["servizio",*private,"GET","/internal/capabilities/x",{}]])
            before = ["nuova",*p,"GET","/pagina-nuova/x",{}]
            seen |= ask(folder, python, "stranger", [["nuova prima",*before[1:]]])
            write(dest, foundation.ingress_rows(SITE, [*rows, new]), cert)
            for _ in range(20):
                seen |= ask(folder, python, "stranger", [before])
                if seen["nuova"][0] == 200:
                    break
                time.sleep(1)
        finally:
            for role in ("gateway","public"):
                subprocess.run(["docker","rm","-f","-v",NAME+"-"+role], capture_output=True, timeout=30)
            subprocess.run(["docker","network","rm",NAME], capture_output=True, timeout=30)
    here, module = IPS["stranger"], IPS["module"]
    expected = {"pagina": (200, here+" /trusted-human/a"), "indirizzo falso": (200, here+" /trusted-human/a"),
                "mcp": (200, here+" /mcp"), "servizio": (200, module+" /internal/capabilities/x"),
                "nuova": (200, here+" /pagina-nuova/x"), "ascolto servizi da estraneo": (403, None),
                "porta privata senza certificato": ("chiusa", None),
                "porta privata con certificato": (200, here+" /internal/capabilities/x")}
    refused = ("SSLError", "ConnectionResetError", "RemoteDisconnected", "BrokenPipeError")
    wrong = [k for k, v in seen.items() if ("chiusa" if v[0] in refused else v[0]) != expected.get(k, (404,))[0]
             or expected.get(k, (0, None))[1] not in (None, v[1])]
    for key, value in seen.items():
        print("NO" if key in wrong else "ok", key, "|", value[0], value[1].split("\n")[0])
    if wrong or set(expected)-set(seen):
        raise SystemExit("Ingresso difforme: "+", ".join(wrong))


if __name__ == "__main__":
    main(*sys.argv[1:])
