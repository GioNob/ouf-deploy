"""Linux root, motore locale usa e getta, age e immagini locali. Nessun pull."""
from contextlib import ExitStack, contextmanager
import json
import unittest
from unittest.mock import patch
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
from capture.contract import require, sha, canonical, Held, read_json
from tools.platform_restart import identity
from scripts.a5 import sito_freddo as host, ripristina as cli
from scripts.a5.ripristina import cipher
from tools.module_release import frame
from tools.module_release.docker import Docker

docker, g = depot.docker, depot.g


class Interruzioni(unittest.TestCase):
    """Eseguibile anche senza motore. Giornale, cartelle e rinomine sono reali."""
    def setUp(self):
        self.use = self.enterContext
        self.root = Path(self.use(tempfile.TemporaryDirectory())).resolve()
        self.use(patch.multiple(host, RESUME=self.root/"resume", JOURNAL=self.root/"journal",
                                UNITS=self.root, STAGE=self.root/"stage"))
        self.use(patch.object(host.recovery, "COPY_PAUSE", self.root/"pause"))
        self.use(patch.object(host, "custody"))
        self.use(patch.object(host.os, "sync", create=True))
        self.info = dict(enabled=[host.BOOT,"ouf-guardian.timer"])
        self.use(patch.object(host.recovery,"stopping",return_value=False))

    def test_release_busy_before_stop(self):
        command = self.use(patch.object(host,"command",return_value="inactive"))
        with patch.object(identity,"maintenance_lock",side_effect=BlockingIOError), self.assertRaises(BlockingIOError):
            host.stopped_copy({},self.root,self.info)
        command.assert_not_called()
        self.assertFalse(host.RESUME.exists())

    def test_open_release_journal(self):
        def command(*args,**kw):
            if "--prova" in args:
                raise Held("RELEASE_TRANSACTION_OPEN")
            return "inactive"
        with patch.object(identity,"maintenance_lock"), patch.object(host,"command",side_effect=command) as run, \
                patch.object(host,"resume"), self.assertRaisesRegex(Held,"RELEASE_TRANSACTION_OPEN"):
            host.stopped_copy({},self.root,self.info)
        self.assertEqual(run.call_count,1)
        self.assertFalse(host.RESUME.exists())

    @unittest.skipUnless(sys.platform == "linux","flock Linux")
    def test_real_executor_lock(self):
        import fcntl
        executor = self.root/"executor"
        executor.mkdir()
        (executor/"lock").touch()
        self.use(patch.object(identity,"EXECUTOR",executor))
        self.use(patch.object(identity,"custody"))
        (self.root/"receipts").mkdir()
        self.use(patch.object(identity,"RECEIPTS",self.root/"receipts"))
        with (executor/"lock").open("rb") as release:
            fcntl.flock(release,fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError), identity.maintenance_lock(site=True):
                pass
            fcntl.flock(release,fcntl.LOCK_UN)
            with identity.maintenance_lock(site=True) as (_,fd):
                with patch.dict(os.environ,OUF_COPY_EXECUTOR_FD=str(fd)):
                    with identity.release_locks([dict(executorRoot=executor)]):
                        pass
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(release,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.flock(release,fcntl.LOCK_EX|fcntl.LOCK_NB)

    def test_two_failed_starts(self):
        log = []
        @contextmanager
        def lock(**kw):
            log.append("lock")
            try:
                yield
            finally:
                log.append("unlock")
        def command(*args,**kw):
            log.append(args[0])
            if args[0].endswith("accendi") and log.count(args[0]) < 3:
                raise Held("READINESS_NOT_UP")
            return "inactive" if "show" in args else ""
        self.use(patch.object(host,"command",command))
        self.use(patch.object(identity,"maintenance_lock",lock))
        delay = self.use(patch.object(host.time,"sleep"))
        seal = self.use(patch.object(cold,"seal",side_effect=Held("NO_SPACE")))
        with self.assertRaisesRegex(Held,"NO_SPACE"):
            host.stopped_copy({},self.root,self.info)
        self.assertEqual((log[0],log[-1]),("lock","unlock"))
        self.assertEqual(log.count("/usr/local/sbin/ouf-accendi"),3)
        self.assertEqual(seal.call_count,1)
        self.assertEqual([c.args[0] for c in delay.call_args_list],[30,60])
        self.assertFalse(host.RESUME.exists())

    def test_operator_stop_wins(self):
        cli.save(host.RESUME,self.info["enabled"])
        host.recovery.stopping.return_value = True
        with patch.object(host,"command"), patch.object(host,"wake") as wake:
            host.restart_until_ready(None)
            wake.assert_not_called()
        self.assertFalse(host.RESUME.exists())

    def test_interrupted_restore(self):
        media, code, site = [self.root/name for name in ("media","deploy","site")]
        paths = list(map(str,[media,code,site]))
        machine = dict(generation="test",iamKind="keycloak-ouf",paths=dict(root=str(site)))
        data = dict(self.info, generation="test", units=self.info["enabled"], paths=paths,
                    revision="c"*40, executables=host.executables("test",machine), machine=machine, account={}, transfer=dict(origin="a"*64),
                    backup=dict(generation="test",sample=None),sample={},
                    witnesses=dict.fromkeys(cli.CHECKS,"a"*64),
                    catalogue=dict(databases=["ouf_iam","a","b","c","d","e"],images={"pg":"image"}))
        for obj, name, result in [
                (host,"executables",data["executables"]), (host,"revision",data["revision"]), (host,"generation",site), (host,"selected",paths),
                (host,"digest_file","b"*64), (host,"private_dir",None), (host,"command",None),
                (host,"transfer",data["transfer"]), (host.m.seed,"trusted",None),
                (host.m,"validate",None), (host.m,"accounts",None), (host.m,"account_ids",None),
                (host.m,"runtime",None)]:
            self.use(patch.object(obj,name,return_value=result))
        phases = ["extract","packages","accounts","services","verified","schedule","publish"]
        failures = set(phases+paths)
        calls = []
        closed = []
        def cut(key):
            calls.append(key)
            if key in failures:
                failures.remove(key)
                raise InterruptedError(key)
        def unpack(tar, stage):
            for path in (media,code,site):
                (stage/path.relative_to(path.anchor)).mkdir(parents=True)
            (stage/media.relative_to(media.anchor)/"macchina.json").write_text(json.dumps(machine))
        def prepare(cfg, expected, journal):
            for key in ("packages","accounts"):
                journal.step(key,lambda: None)
        def gate(root, close):
            if not close:
                self.assertIn("verified",read_json(host.JOURNAL)["done"])
            closed.append(close)
        original_step, original_move = cold.Journal.step, cold.Journal.move
        def step(journal,key,action):
            def effect():
                action()
                cut(key)
            original_step(journal,key,effect)
        def move(journal,source,dest):
            if str(dest) in failures:
                with patch.object(cold,"sync_dir",side_effect=lambda _:cut(str(dest))):
                    original_move(journal,source,dest)
            else:
                original_move(journal,source,dest)
        self.use(patch.multiple(cold.Journal,step=step,move=move))
        self.use(patch.object(cold,"extract",unpack))
        self.use(patch.object(host,"prepare_machine",prepare))
        self.use(patch.object(host,"activate"))
        self.use(patch.object(host,"wake"))
        self.use(patch.object(host,"ingress",gate))
        self.use(patch.object(host,"verify_site",side_effect=[cli.SiteHeld("SAMPLE_DRIFT"),None,None]))
        from scripts.a5 import ripresa, services
        rescue = self.root/"support"
        rescue.mkdir()
        for filename in cli.FILES:
            (rescue/filename).touch()
        key = rescue/"custode"
        key.touch(mode=0o600)
        binary = self.root/"age"
        binary.touch()
        self.use(patch.multiple(host, ISSUE=self.root/"issue",NOTICE=self.root/"notice"))
        self.use(patch.multiple(cli,ROOT=self.root/"backups"))
        self.use(patch.object(cli,"locked"))
        self.use(patch.object(cli,"custody"))
        self.use(patch.object(cli,"schedule"))
        self.use(patch.object(cli.shutil,"which",return_value=str(binary)))
        self.use(patch.object(cli,"private_identity"))
        opening = self.use(patch.object(cold,"opened"))
        opening.return_value.__enter__.return_value = (data,type("Tar",(),dict(size=1))())
        self.use(patch.object(services,"install_units"))
        self.use(patch.object(services,"run",return_value="enabled"))
        self.use(patch.object(ripresa,"MARKER",host.RESUME))
        self.use(patch.object(ripresa,"digest",return_value="b"*64))
        self.use(patch.object(ripresa,"trusted"))
        self.use(patch("tools.platform_restart.profile.custody"))
        self.use(patch("tools.platform_restart.profile.sync_dir"))
        self.use(patch.object(ripresa.subprocess,"check_output",
            side_effect=lambda args,**kw: data["revision"].encode() if "HEAD" in args else b""))
        finish = cold.Journal.finish
        def final_cut(journal):
            finish(journal)
            raise InterruptedError
        self.use(patch.object(cold.Journal,"finish",final_cut))
        def launch(args):
            self.assertEqual(args[3],cli.SCRIPT)
            cli.run(list(map(str,args[4:])))
            return 0
        self.use(patch.object(ripresa.subprocess,"call",side_effect=launch))
        # Un solo comando operatore. Il boot successivo vede il supporto
        # smontato. Nessun nuovo passo finché non ricompare nello stesso punto.
        with self.assertRaises(InterruptedError):
            cli.run(["ripristina",str(rescue),str(key),"d"*64])
        key.rename(rescue/"offline")
        with self.assertRaises(TimeoutError):
            ripresa.dispatch(read_json(host.RESUME))
        (rescue/"offline").rename(key)
        for _ in range(len(failures)+3):
            try:
                ripresa.dispatch(read_json(host.RESUME))
            except (InterruptedError,cli.SiteHeld) as error:
                if isinstance(error,cli.SiteHeld):
                    self.assertEqual(str(error),"SAMPLE_DRIFT")
                journal = read_json(host.JOURNAL)
                if journal["finished"]:
                    self.assertTrue(host.NOTICE.exists())
                    opening.reset_mock()
                    key.unlink()
                if "verified" not in journal["done"]:
                    self.assertNotIn(False,closed)
            else:
                break
        opening.assert_not_called()
        self.assertFalse(host.RESUME.exists() or host.ISSUE.exists() or host.NOTICE.exists())
        self.assertFalse(failures)
        self.assertTrue(read_json(host.JOURNAL)["finished"])
        self.assertFalse(closed[-1])
        for key in phases:
            self.assertEqual(calls.count(key),2)
        for key in paths:
            self.assertEqual(calls.count(key),1)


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
        wrong = work/"other"
        subprocess.run(["age-keygen","-o",wrong], check=True, capture_output=True)
        try:
            with cold.opened(folder,pin,wrong):
                raise AssertionError("WRONG_KEY_ACCEPTED")
        except Held as exc:
            require(str(exc) == "DECRYPT_FAILED","WRONG_KEY_CHECK")
        with cold.opened(folder,pin,private):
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
        with cold.opened(folder,pin,private) as (data,tar):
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
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Interruzioni)
    if not unittest.TextTestRunner().run(suite).wasSuccessful():
        sys.exit(1)
    os.umask(0o077)
    require(os.geteuid() == 0 and len(sys.argv) == 5,"ROOT_AND_FOUR_IMAGES")
    pg,kc,py,weed = [docker("image","inspect","-f","{{.Id}}",name) for name in sys.argv[1:]]
    try:
        iam.main(pg,kc,py,recovery=lambda *args: roundtrip(weed,*args))
    except (Exception,SystemExit) as exc:
        raise SystemExit("Prova interrotta "+type(exc).__name__) from None
