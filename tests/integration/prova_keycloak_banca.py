"""Managed Keycloak on the cluster the installer creates: first start, isolation, abrupt stop, same signing key.

Synthetic secrets, no Internet. Usage: python3 -B tests/integration/prova_keycloak_banca.py POSTGRES_IMAGE KEYCLOAK_IMAGE PYTHON_IMAGE
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.module_release import bootstrap, instance  # noqa: E402
from tools.site_profile import foundation, keycloak  # noqa: E402

NAME = "ouf-prova-kc-" + secrets.token_hex(4)
SUBNET, PG, KC = "10.231.78.0/24", "10.231.78.10", "10.231.78.11"
HOST, REALM = "iam.ouf.test", "prova"
GET = """
import json, ssl, urllib.request, urllib.parse
with open("/m/realm.json") as source:
    client, = [c for c in json.load(source)["clients"] if c["clientId"] == "prova"]
ctx = ssl.create_default_context(cafile="/m/iam/ca.pem")
base = "https://iam.ouf.test:8443/realms/prova/protocol/openid-connect/"
keys = json.load(urllib.request.urlopen(base+"certs", timeout=8, context=ctx))["keys"]
data = urllib.parse.urlencode(dict(grant_type="client_credentials", client_id="prova", client_secret=client["secret"])).encode()
token = json.load(urllib.request.urlopen(base+"token", data=data, timeout=8, context=ctx))["access_token"]
print(sorted(k["kid"] for k in keys), len(token) > 100)
"""


def run(*args, data=None, ok=True):
    r = subprocess.run(args, input=data, capture_output=True, timeout=90, env=dict(os.environ, MSYS_NO_PATHCONV="1"))
    if ok and r.returncode:
        raise SystemExit(" ".join(args[:4])+": "+r.stderr.decode(errors="replace")[-700:])
    return r.stdout.decode().strip() if ok else r


def main(postgres, image, python, *_, chatbot=None, recovery=None):
    os.environ["MSYS_NO_PATHCONV"] = "1"
    marks = []

    def mark(name, value=True):
        marks.append((name, bool(value)))
        print("ok" if value else "NO", name, f"{time.monotonic()-begin:.0f}s", flush=True)

    begin = time.monotonic()
    secret, admin, client = (secrets.token_hex(32) for _ in range(3))
    pairs = dict(iam=[keycloak.DATABASE, keycloak.ROLE], udp=["ouf_udp", "ouf_udp_app"])
    script = instance.initialization(dict(subnet=SUBNET, databaseRoles=pairs))
    doc = dict(realm=REALM, enabled=True, sslRequired="all", clients=[dict(clientId="prova", secret=client,
               serviceAccountsEnabled=True, standardFlowEnabled=False, publicClient=False)])
    site = dict(postgres=dict(network=NAME, container="postgres.ouf.test"), iamHost=HOST, iamPort=8443, realm=REALM, root="/m",
                recovery=dict(iam=1536), access=dict(certificates=dict(iam=dict(uid=1000))))
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp).resolve()
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(t/"ca.key"),"-out",str(t/"ca.pem"),"-days","2","-subj","/CN=ouf prova")
        for role, host in (("server","postgres.ouf.test"), ("iam",HOST)):
            (t/"san").write_text("subjectAltName=DNS:"+host)
            run("openssl","req","-newkey","rsa:2048","-nodes","-keyout",str(t/(role+".key")),"-out",str(t/"csr"),"-subj","/CN="+host)
            run("openssl","x509","-req","-in",str(t/"csr"),"-CA",str(t/"ca.pem"),"-CAkey",str(t/"ca.key"),"-CAcreateserial","-days","2","-extfile",str(t/"san"),"-out",str(t/(role+".pem")))
        (t/"admin-password").write_text(admin)
        (t/"keycloak.conf").write_bytes(f"db-password={secret}\nbootstrap-admin-username=ouf-admin\nbootstrap-admin-password={admin}\n".encode())
        if chatbot:
            realm = chatbot.realm(t)
            realm["clients"].extend(doc["clients"])
            doc = realm
        (t/"realm.json").write_text(json.dumps(doc))
        try:
            run("docker","network","create","--internal","--subnet",SUBNET,NAME)
            for v in ("-m","-d"):
                run("docker","volume","create",NAME+v)
            run("docker","run","--rm","-v",f"{t}:/s:ro","-v",NAME+"-m:/m",postgres,"bash","-ec",
                "mkdir -p /m/iam /m/tls; cp /s/ca.pem /s/iam.pem /s/iam.key /m/iam/; cp /s/server.pem /m/tls/server.crt; cp /s/server.key /m/tls/;"
                "cp /s/admin-password /s/keycloak.conf /s/realm.json /m/; chown -R root:1000 /m/iam /m/keycloak.conf /m/realm.json;"
                "chmod 750 /m/iam; chmod 440 /m/iam/* /m/keycloak.conf /m/realm.json; chown -R postgres /m/tls; chmod 400 /m/tls/server.key; chmod 400 /m/admin-password; chmod 755 /m")
            settings = ["-c","listen_addresses=*","-c","ssl=on","-c","ssl_cert_file=/m/tls/server.crt","-c","ssl_key_file=/m/tls/server.key",
                        "-c","password_encryption=scram-sha-256"]
            script = script.replace("/run/admin-password","/m/admin-password")
            run("docker","run","-d","--name",NAME+"-pg","--network",NAME,"--ip",PG,"--network-alias","postgres.ouf.test","--memory","1g",
                "-v",NAME+"-d:"+instance.DATA,"-v",NAME+"-m:/m:ro","-e","PGDATA="+instance.DATA+"/cluster","-e","OUF_CREATION="+"0"*64,
                "--entrypoint","/bin/sh",postgres,"-ec",script,"init",*settings)

            def psql(sql, db="postgres", user=None):
                # Root of the container through the private socket: what the backup does.
                return run("docker","exec","-i",*(["-u",user] if user else []),NAME+"-pg","psql","-XAtqv","ON_ERROR_STOP=1","-U","postgres","-d",db,data=sql.encode())

            def ready(check, seconds, what):
                last = time.monotonic()+seconds
                while time.monotonic() < last:
                    try:
                        value = check()
                        if value:
                            return value
                    except (SystemExit, subprocess.TimeoutExpired):
                        time.sleep(1)
                logs = run("docker","logs","--tail","25",NAME+what,ok=False)
                raise SystemExit("Non pronto "+what+"\n"+(logs.stdout+logs.stderr).decode(errors="replace").replace(secret,"***").replace(admin,"***"))

            ready(lambda: psql("select 1"), 40, "-pg")
            mark("banca creata, accesso locale di root come postgres")
            for db, role in pairs.values():
                psql(f"create role {role} login password '{secret}' nosuperuser nocreatedb nocreaterole noreplication nobypassrls")
                psql(f"create database {db} owner {role} template template0")
                psql(f"revoke all on database {db} from public")
            args = keycloak.arguments(site, KC, image, "/m/keycloak.conf", "/m/realm.json")
            out, i = [], 0
            while i < len(args):  # Same command. Files come from the volume prepared above.
                if args[i] == "--mount":
                    i += 2
                    continue
                out.append(args[i])
                i += 1
            at = out.index(image)
            command = [v.replace("/lab/","/m/iam/") for v in out[at+1:]]
            run("docker","run","-d","--name",NAME+"-kc",*out[:at],"-v",NAME+"-m:/m:ro","--entrypoint","/bin/bash",image,"-ec",
                "ln -sf /m/keycloak.conf /opt/keycloak/conf/keycloak.conf; mkdir -p /opt/keycloak/data/import; "
                "ln -sf /m/realm.json /opt/keycloak/data/import/"+REALM+"-realm.json; exec /opt/keycloak/bin/kc.sh \"$@\"","kc",*command)

            def token():
                return run("docker","run","--rm","--network",NAME,"-v",NAME+"-m:/m:ro",python,"python","-c",GET)

            first = ready(token, 150, "-kc")
            mark("primo avvio, token emesso", first.endswith("True"))
            if chatbot:
                outcome = run("docker","run","--rm","-i","--network",NAME,"-v",NAME+"-m:/m:ro",
                              python,"python","-B","-","--inside",data=chatbot.program(),ok=False)
                mark("chatbot, due accessi PKCE senza consenso, scope esatti e rifiuto THS",
                     outcome.returncode == 0 and outcome.stdout.strip() == b"OK")
            mark("sessioni TLS sulla banca", psql("select bool_and(ssl) from pg_stat_ssl join pg_stat_activity using(pid) where usename='"+keycloak.ROLE+"'") == "t")
            mark("nessuna password nel comando o nell'ambiente", secret not in run("docker","inspect",NAME+"-kc") and admin not in run("docker","inspect",NAME+"-kc"))

            def login(role, db):
                return run("docker","run","--rm","--network",NAME,"-e","PGPASSWORD="+secret,postgres,"psql","-XAtqc","select 1",
                           f"host=postgres.ouf.test dbname={db} user={role} sslmode=require connect_timeout=5", ok=False).returncode
            mark("ogni ruolo solo alla propria banca", login("ouf_udp_app","ouf_udp") == 0 and login("ouf_udp_app",keycloak.DATABASE)
                 and login(keycloak.ROLE,"ouf_udp") and login("postgres","postgres"))
            for name, victims in (("Keycloak ucciso", ["-kc"]), ("banca uccisa", ["-pg"]), ("tutti e due uccisi", ["-kc","-pg"])):
                run("docker","kill",*[NAME+v for v in victims])
                for v in reversed(victims):
                    run("docker","start",NAME+v)
                mark(name+": riparte da solo con la stessa chiave", ready(token, 150, "-kc") == first)
            if recovery:
                recovery(psql, token, ready, first)
        finally:
            for v in ("-kc","-pg"):
                run("docker","rm","-f","-v",NAME+v,ok=False)
            for v in ("-m","-d"):
                run("docker","volume","rm",NAME+v,ok=False)
            run("docker","network","rm",NAME,ok=False)
    if not all(v for _, v in marks):
        raise SystemExit("Keycloak su banca difforme")


if __name__ == "__main__":
    main(*sys.argv[1:4])
