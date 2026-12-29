"""Linux root, motore locale usa e getta, age e immagini locali. Nessun pull."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/"tools")]
import prova_deposito as depot
import prova_keycloak_banca as iam
from capture import cold
from capture.contract import require, sha, canonical
from scripts.a5.ripristina import cipher
from tools.module_release import frame
from tools.module_release.docker import Docker

docker, g = depot.docker, depot.g


def roundtrip(weed, psql, token, ready, first):
    # Use the actual peer, Keycloak, TLS, SCRAM, segregation and S3 fixture.
    # Only the application tables below are synthetic.
    with tempfile.TemporaryDirectory(dir="/var/lib") as work, ExitStack() as stack:
        work = Path(work)
        store = work/depot.NAME
        store.mkdir()
        net = docker("network","create","--internal","--subnet","10.231.79.0/24",depot.PRIVATE)
        stack.callback(docker,"network","rm",net)
        cfg, auth = depot.prepare(store, weed, net)
        cid = g.launch(cfg,store,dict(nonce=secrets.token_hex(16)))
        stack.callback(iam.run,"docker","rm","-f",cid,ok=False)
        row = dict(bucket=depot.NAME, knownKey="health/test", label="test",
                   knownSha256=g.sha(g.probe(depot.NAME,"test")))
        depot.wait_for(lambda: g.seed(cfg,auth,row))
        key = "managed-files/"+secrets.token_hex(8)
        content = b"code,kind\n1,example\n"
        require(g.request(cfg,auth,"PUT",depot.NAME,key,content)[0] == 200,"S3_WRITE")
        for role in ("onboarding","ingestion","mcp","semantic"):
            psql("CREATE DATABASE ouf_"+role)
        dbs = ["ouf_"+k for k in ("onboarding","ingestion","mcp","semantic","udp")]
        for db in dbs:
            psql("CREATE TABLE sample(id uuid primary key default gen_random_uuid(), value text);"
                 "INSERT INTO sample(value) VALUES ('"+db+"')",db)
        psql("GRANT SELECT ON sample TO ouf_udp_app","ouf_udp")

        def witness():
            login = ready(token,150,"-kc")
            require(login == first, "IAM_CHANGED")
            data = [psql("SELECT row_to_json(s) FROM sample s",db) for db in dbs]
            require(all(data) and psql("SELECT has_table_privilege('ouf_udp_app','sample','SELECT') "
                    "AND NOT has_table_privilege('ouf_udp_app','sample','DELETE')","ouf_udp") == "t","DATA_OR_ACL")
            def read_original():
                status, body = g.request(cfg,auth,"GET",depot.NAME,key)
                if status == 404:
                    raise g.Wait("S3_NOT_READY")
                require((status,body) == (200,content), "S3_READ")
            depot.wait_for(read_original)
            return sha(canonical([login, data, sha(content), psql("SELECT system_identifier FROM pg_control_system()")]))

        engine = Docker(dict(dockerSocket="/var/run/docker.sock"))
        names = [iam.NAME+"-pg",iam.NAME+"-kc",depot.NAME]
        frames = {}
        for name in names:
            doc = engine.inspect(name)
            frames[name] = frame.request(doc, doc["Image"])
        volumes = {iam.NAME+v:Path(docker("volume","inspect","-f","{{.Mountpoint}}",iam.NAME+v)) for v in ("-m","-d")}
        paths = [store, *volumes.values()]
        private = work/"identity"
        subprocess.run(["age-keygen","-o",private], check=True, capture_output=True)
        recipient = subprocess.check_output(["age-keygen","-y",private]).decode().strip()
        profile = cipher(dict(recipients=[recipient],minFreeMiB=256))
        info = dict(paths=list(map(str,paths)), frames=frames, sample=witness())
        begin = time.monotonic()
        for name in reversed(names):
            docker("stop",name)
        stopped = time.monotonic()
        folder = work/"saved"
        pin = cold.seal(folder,profile,info,lambda sink: cold.pack(paths,sink), defer_verification=True)
        sealed = time.monotonic()
        for name in names:
            docker("start", name)
            if name == names[0]:
                ready(lambda: psql("SELECT 1"),60,"-pg")
        require(witness() == info["sample"], "DIFFERENT_RESTART")
        end = time.monotonic()
        print(f"PostgreSQL, Keycloak, SeaweedFS · arresto {stopped-begin:.2f}s · "
              f"archivio {sealed-stopped:.2f}s · riavvio e sonde {end-sealed:.2f}s · "
              f"totale {end-begin:.2f}s", flush=True)
        cold.verify_archives(folder, pin)
        with cold.opened(folder,pin,private,work=work):
            pass
        for name in reversed(names):
            docker("stop",name)
            docker("rm","-v",name)
        for volume in volumes:
            docker("volume","rm",volume)
        shutil.rmtree(store)
        del frames, info, auth
        require(not any(p.exists() for p in paths), "SURVIVING_DATA")
        journal = cold.begin(work/"receipt", pin, paths, "fixture")
        with cold.opened(folder,pin,private,work=work) as (data,tar):
            stage = work/"stage"
            stage.mkdir()
            cold.extract(tar,stage)
            for volume, path in volumes.items():
                docker("volume","create",volume)
                # Only this newly created, empty, local volume.
                require(Path(docker("volume","inspect","-f","{{.Mountpoint}}",volume)) == path,
                        "VOLUME_DRIVER")
                path.rmdir()
            for path in paths:
                journal.move(stage/path.relative_to("/"),path)
            from capture.contract import read_json
            auth = g.credentials(read_json(store/cfg["configDir"]/"s3.json")["identities"][0])
            for name in names:
                new = engine.create(name,data["frames"][name])
                stack.callback(iam.run,"docker","rm","-f","-v",new,ok=False)
                engine.start(new)
                if name == names[0]:
                    ready(lambda: psql("SELECT 1"),60,"-pg")
            require(witness() == data["sample"], "DIFFERENT_RESTORE")
            journal.finish()
            print("PASS distruzione, recupero, sei banche, accesso, privilegi e originale S3")


if __name__ == "__main__":
    os.umask(0o077)
    require(os.geteuid() == 0 and len(sys.argv) == 5,"ROOT_AND_FOUR_IMAGES")
    pg,kc,py,weed = [docker("image","inspect","-f","{{.Id}}",name) for name in sys.argv[1:]]
    try:
        iam.main(pg,kc,py,recovery=lambda *args: roundtrip(weed,*args))
    except (Exception,SystemExit) as exc:
        raise SystemExit("Prova interrotta "+type(exc).__name__) from None
