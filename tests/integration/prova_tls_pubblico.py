"""Linux, Docker isolato, immagini già scaricate per digest. Nessuna CA Internet."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import prova_ingresso as lab
from scripts.a5 import tls_pubblico as tls
from tools.site_profile import foundation

EDGE = lab.NAME+"-edge"
API, IAM, CA = lab.SITE["domain"], "iam.ouf.test", "ca.ouf.test"
IPS = lab.IPS | dict(caddy="10.231.77.14", iam="10.231.77.13")
CLIENT = "10.231.78.30"

# A second HTTPS origin for IAM. Echo only headers relevant to this test.
ORIGIN = """
import http.server, json, ssl
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({k.lower():v for k,v in self.headers.items()}).encode())
server = http.server.HTTPServer(('',443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/lab/iam.pem','/lab/iam.key')
server.socket = ctx.wrap_socket(server.socket,server_side=True)
server.serve_forever()
"""

ROOT = """
import http.client, ssl
c = http.client.HTTPSConnection('ca.ouf.test',15000,context=ssl.create_default_context(cafile='/lab/test.pem'),timeout=3)
c.request('GET','/roots/0')
r = c.getresponse()
assert r.status == 200
print(r.read().decode())
"""

CHECK = """
import hashlib, http.client, json, ssl, sys
api, iam, client = sys.argv[1:]
def get(host, path, method='GET', fake=False):
    for_http = http.client.HTTPConnection(host,80,timeout=4)
    for_http.request('GET',path)
    redirect = for_http.getresponse()
    assert redirect.status == 308 and redirect.getheader('Location') == 'https://'+host+path
    c = http.client.HTTPSConnection(host,443,context=ssl.create_default_context(),timeout=5)
    c.connect()
    key = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    headers = {'X-Forwarded-For':'192.0.2.17','X-Forwarded-Proto':'http',
               'X-Forwarded-Host':'fake.invalid','X-Forwarded-Port':'80',
               'X-Forwarded-Fake':'true','Forwarded':'for=192.0.2.17','X-Real-IP':'192.0.2.17'} if fake else {}
    c.request(method,path,headers=headers)
    r = c.getresponse()
    assert r.getheader('Strict-Transport-Security') == 'max-age=31536000'
    return r.status, r.read().decode().strip(), key
code, body, first = get(api,'/trusted-human/a',fake=True)
assert (code,body) == (200,client+' /trusted-human/a'), (code,body)
assert get(api,'/opendata/')[0] == 200
assert get(api,'/opendata/', 'HEAD')[:2] == (200, '')
assert get(api,'/opendata/', 'POST')[0] == 404
assert get(iam,'/opendata/')[0] == 404
assert get(api,'/api/internal/v1/udp/csv-version/start','POST')[0] == 404
assert get(api,'/mcp','POST',True)[:2] == (200,client+' /mcp')
for path in ('/internal/capabilities/x','/trusted-human/../internal/capabilities/x','/spenta'):
    assert get(api,path)[0] == 404
assert get(api,'/mcp')[0] == 404 and get(iam,'/admin/')[0] == 404
code, body, second = get(iam,'/realms/prova/.well-known/openid-configuration',fake=True)
h = json.loads(body)
assert code == 200 and h['x-real-ip'] == h['x-forwarded-for'] == client
assert h['x-forwarded-proto'] == 'https' and h['x-forwarded-host'] == iam
assert not {'forwarded','x-forwarded-port','x-forwarded-fake'}.intersection(h)
print(first,second)
"""


def retry(call):
    for _ in range(45):
        try:
            return call()
        except SystemExit:
            time.sleep(2)
    return call()


def main(apisix, python, caddy, pebble):
    for ref in (apisix, python, caddy, pebble):
        if not re.fullmatch(r"[a-z0-9][a-z0-9./_-]*@"+tls.PIN, ref):
            raise SystemExit("Servono quattro riferimenti per digest")
        lab.run("docker", "image", "inspect", "-f", "{{.Id}}", ref)
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        lab.certificates(folder, (("iam", (IAM,)), ("pebble", (CA,))))
        for net, subnet in ((lab.NAME, "10.231.77.0/24"), (EDGE, "10.231.78.0/24")):
            lab.run("docker","network","create","--internal","--subnet",subnet,net)
            stack.callback(subprocess.run, ["docker","network","rm",net], capture_output=True, timeout=30)

        def keep(role):
            name = lab.NAME+"-"+role
            stack.callback(subprocess.run, ["docker","rm","-fv",name], capture_output=True, timeout=30)
            return name

        def subset(role, files):
            path = folder/role
            path.mkdir()
            for filename in files:
                shutil.copyfile(folder/filename, path/filename)
            return path

        rows = [lab.route("page","/trusted-human/*","public"), lab.route("mcp","/mcp","public",("POST",)),
                lab.route("internal","/internal/capabilities/*","internal"), lab.route("off","/spenta","public",status=0)]
        from tools.privileged_executor.gateway_policy import ROUTES
        spec = ROUTES["public-open-data"]
        rows.append(lab.route("public-open-data", spec.paths[0], "public", spec.methods.split(), host=API))
        keep("gateway")
        lab.start(folder, "gateway", [dict(r["body"], id=r["id"]) for r in rows], apisix)
        keep("public")
        lab.start(folder, "public", foundation.ingress_rows(lab.SITE, rows), apisix, IPS["caddy"])
        origin = subset("iam", ("iam.key", "iam.pem"))
        lab.run("docker","run","-d","--pull=never","--name",keep("iam"),"--network",lab.NAME,
                "--ip",IPS["iam"],"-v",f"{origin}:/lab:ro",python,"python","-c",ORIGIN)
        ca = subset("ca", ("pebble.pem", "pebble.key"))
        config = dict(listenAddress="0.0.0.0:14000", managementListenAddress="0.0.0.0:15000",
                      certificate="/lab/pebble.pem", privateKey="/lab/pebble.key", httpPort=80, tlsPort=443)
        (ca/"config.json").write_text(json.dumps(dict(pebble=config)))
        authority = keep("pebble")
        user = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "0:0"
        lab.run("docker","run","-d","--pull=never","--name",authority,"--network",EDGE,"--user",user,
                "--network-alias",CA,"-v",f"{ca}:/lab:ro","-e","PEBBLE_VA_NOSLEEP=1",
                "-e","PEBBLE_WFE_NONCEREJECT=0",pebble,"-config","/lab/config.json")
        private = subset("config", ("ca.pem",))
        client = subset("client", ())
        for d in (private, client):
            shutil.copyfile(folder/"ca.pem", d/"test.pem")

        def ask(program):
            return lab.run("docker","run","--rm","--pull=never","--network",EDGE,"--ip",CLIENT,
                           "-e","SSL_CERT_FILE=/lab/root.pem","-v",f"{client}:/lab:ro",python,
                           "python","-c",program,API,IAM,CLIENT)
        (client/"root.pem").write_text(retry(lambda: ask(ROOT)))
        # Only the local ACME root is trusted by this synthetic outsider.
        (client/"test.pem").unlink()
        t = dict(tls.MODEL, api=API, iam=IAM, profilo="acme", directory="https://"+CA+":14000/dir")
        data = subset("data", ())
        path = private/"Caddyfile"
        path.write_bytes(tls.caddyfile(t, IPS, "prova", active=False))
        args = tls.arguments(EDGE, private, data, caddy, "192.0.2.10/24")
        # No host publication in this test. Only the simulated Internet can enter.
        for _ in tls.PORTS:
            i = args.index("--publish")
            del args[i:i+2]
        # Caddy creates private directories as root. Return ownership of the
        # disposable bind to the test user after container removal.
        own = ("docker","run","--rm","--network=none","--pull=never","-v",f"{data}:/data",python,"chown","-R")
        stack.callback(lab.run, *own, user, "/data")
        # As in the installation: Caddy is root without DAC_OVERRIDE, so the directory must be its own.
        lab.run(*own, "0:0", "/data")
        name = keep("caddy")
        lab.run("docker","create","--pull=never","--name",name,"--network-alias",API,
                "--network-alias",IAM,"--env","SSL_CERT_FILE=/etc/ouf/test.pem",*args)
        lab.run("docker","network","connect","--ip",IPS["caddy"],lab.NAME,name)
        lab.run("docker","start",name)
        retry(lambda: lab.run("docker","exec",name,"/usr/bin/caddy","version"))
        # No certificate request before the DNS gate opens.
        lab.run("docker","exec",name,"/bin/sh","-ec",'test ! -d /data/caddy/certificates')
        path.write_bytes(tls.caddyfile(t, IPS, "prova"))
        retry(lambda: lab.run("docker","exec",name,"/usr/bin/caddy","reload","--force",
                              "--address","unix//config/admin.sock","--config","/etc/ouf/Caddyfile"))
        try:
            before = retry(lambda: ask(CHECK))
        except SystemExit:
            log = subprocess.run(["docker","logs","--tail","25",name], capture_output=True, text=True, timeout=30)
            print(log.stdout+log.stderr, flush=True)
            raise
        lab.run("docker","stop",authority)
        lab.run("docker","kill",name)
        lab.run("docker","start",name)
        assert before == retry(lambda: ask(CHECK))
        print("OK API, MCP, THS, IAM, IP, filtri, redirect, HSTS e riavvio a CA spenta")


if __name__ == "__main__":
    main(*sys.argv[1:])
