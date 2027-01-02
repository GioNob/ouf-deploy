"""Linux root, motore locale usa e getta, age e immagini locali. Nessun pull."""
from contextlib import ExitStack, contextmanager
import json
import unittest
from unittest.mock import Mock, patch
import runpy
from types import SimpleNamespace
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

    def test_generation_changes_before_stop(self):
        self.info.update(generation="test", catalogue=dict(generation=dict(active={"udp":"A"}, retained={})))
        with patch.object(host, "check_mirror"), patch.object(host, "release_generation",
                return_value=dict(active={"udp":"B"}, retained={"old":"A"})), \
                patch.object(host, "command", side_effect=lambda *a, **kw: "inactive" if "show" in a else "") as command, \
                patch.object(cold,"seal"), patch.object(host,"resume"), self.assertRaises(BlockingIOError):
            host.capture_locked({}, self.root, self.info, (1,2))
        command.assert_not_called()
        self.assertFalse(host.RESUME.exists())

    def test_external_public_keys(self):
        private = self.root/"sign"
        private.write_bytes(b"never archive")
        key = self.root/"keys/udp.der"
        key.parent.mkdir()
        key.write_bytes(identity.SPKI + bytes(range(32)))
        signer = dict(privateKey=str(private),publicKey=dict(path=str(key),sha256=cli.digest_file(key)))
        policy = dict(modules={},moduleReleases={k:dict(receiptSigning=signer) for k in ("udp","ingestion")})
        with patch.object(identity,"custody"):
            keys, excluded = host.receipt_material(policy)
            self.assertEqual(keys,{str(key):key.read_bytes().hex()})
            self.assertEqual(excluded,[str(private)])
            key.write_bytes(b"changed")
            with self.assertRaises(Held):
                host.receipt_material(policy)
            key.unlink()
            with self.assertRaises(Held):
                host.restore_keys(policy,{})
            with self.assertRaisesRegex(Held,"SIGNATURE_PRIVATE_IMPORTED"):
                host.restore_keys(policy,keys)
            private.unlink()
            host.restore_keys(policy,keys)
            self.assertEqual(cli.digest_file(key),signer["publicKey"]["sha256"])
        with patch.object(cold.subprocess,"Popen") as process:
            process.return_value.__enter__.return_value.stdout.read.return_value = b""
            process.return_value.__enter__.return_value.wait.return_value = 0
            cold.pack([self.root],Mock(),exclude=excluded)
            self.assertIn("--exclude="+str(private).lstrip("/"),process.call_args.args[0])

    def test_tar_private_exclusion(self):
        import io
        import tarfile
        folder = self.root/"srv/test"
        folder.mkdir(parents=True)
        for file in ("runner.token","sign[1]","sign1","udp.der"):
            (folder/file).touch()
        popen = subprocess.Popen
        def pack(argv,**kw):
            argv[argv.index("-C")+1] = "."
            return popen(argv,cwd=self.root,**kw)
        raw = io.BytesIO()
        with patch.object(cold,"TAR",(shutil.which("tar"),)), patch.object(subprocess,"Popen",side_effect=pack):
            cold.pack(["/srv/test"],raw,exclude=["/srv/test/sign[1]"])
        raw.seek(0)
        with tarfile.open(fileobj=raw) as archive:
            self.assertEqual(set(archive.getnames()),{"srv/test","srv/test/udp.der","srv/test/sign1"})

    def test_pending_copy_on_next_boot(self):
        self.use(patch.object(cli,"ROOT",self.root))
        self.use(patch.object(cli,"private_dir"))
        self.use(patch.object(cli,"locked"))
        command = self.use(patch.object(host,"command"))
        profile = self.use(patch.object(cli,"config",return_value=dict(nightly=False)))
        attempt = self.root/"tentativo.json"
        # Copie a richiesta: un riavvio non ne avvia una che nessuno ha chiesto.
        cli.save(attempt,dict(state="DEFERRED",since=time.time(),reason="MAINTENANCE",boot="old"))
        cli.run(["scarta"])
        command.assert_not_called()
        profile.return_value = dict(nightly=True)
        cli.save(attempt,dict(state="DEFERRED",since=time.time(),reason="MAINTENANCE",boot="old"))
        cli.run(["scarta"])
        command.assert_called_once_with("systemctl","--no-block","start","ouf-salvataggio.service")
        command.reset_mock()
        cli.save(attempt,dict(state="RUNNING",since=time.time()-6*3600))
        cli.run(["scarta"])
        self.assertEqual(read_json(attempt)["state"],"INTERRUPTED")
        command.assert_not_called()

    def test_bad_publication_is_not_adopted(self):
        self.use(patch.object(cli,"ROOT",self.root))
        self.use(patch.object(cli,"private_dir"))
        path = self.root/"tentativo.json"
        name = "1"*20
        (self.root/name).mkdir()
        (self.root/name/"manifest.json").write_bytes(b"other")
        cli.save(path,dict(state="PUBLISHING",since=time.time(),folder=name,pin="a"*64,when=time.time()))
        with self.assertRaisesRegex(Held,"PUBLICATION_BINDING"):
            cli.reconcile()
        self.assertEqual(read_json(path)["state"],"FAILED")
        self.assertFalse((self.root/"pubblicata.json").exists())

    def catalogue_fixture(self, site, media, installed, gate, wakes):
        """Sostituisce solo i dati delle sonde esterne. Il catalogo viene ricalcolato."""
        from tools.module_release import instance
        from tools.site_profile import d213
        batch = site/"servizi/live/d213.json"
        batch.parent.mkdir(parents=True)
        (site/"public").mkdir()
        (site/"public/apisix.yaml").write_bytes(b"fixture")
        # This fixture has UDP and etcd only. The MCP wait volumes and SQL
        # probe are exercised separately in test_ripristina_a5.
        self.use(patch.object(host.attese,"sources",return_value={}))
        self.use(patch.object(host.attese,"recreate"))
        self.use(patch.object(host.attese,"shared_probe"))
        iam = dict(chain=str(self.root/"chain.pem"),certificate=str(site/"certificate.pem"))
        for role, name in iam.items():
            Path(name).write_text(role)
        cli.save(site/"inbox/sito.json",dict(postgres=dict(volume="pg"),
                 access=dict(installationId=site.name,iamKind="existing-iam",certificates=dict(iam=iam))))
        services = dict(udp=dict(name="fixture"),etcd=dict(name="etcd"))
        cli.save(batch,dict(recovery=dict(services=services),instanceReceipt=dict(postgresCid="pg",system="system"),
                 receipts={name:dict(database=name) for name in d213.MODULES}))
        installed.platform["generation"]["active"]["etcd"] = "9"*64
        installed.platform["levels"][0]["containers"].append(dict(containerName="etcd"))
        self.use(patch.object(host,"release_generation",side_effect=lambda:
                              identity.current_generation(installed.platform)["generation"]))
        self.use(patch.object(host,"mirror",return_value={}))
        self.use(patch.object(host.m,"STATE",site/"machine.json"))
        self.use(patch.object(host.m,"BINARIES",[]))
        cli.save(host.m.STATE,dict(done=dict(docker=identity.digest({}))))
        self.use(patch.object(instance,"system_id",return_value="system"))
        self.use(patch.object(host.campione,"sql",side_effect=lambda peer,db,*args:db.encode()))
        self.use(patch.object(host,"read_json",side_effect=lambda p:read_json(media/"servizi.json"
                              if p==Path("/opt")/(site.name+"-media")/"servizi.json" else p)))
        def command(*args,**kw):
            if args == ("/usr/local/sbin/ouf-accendi",):
                gate()
                wakes.append(True)
            if not args or args[0] != "docker":
                return ""
            if args == ("docker","ps","-q"):
                return ""
            if args[1]=="inspect":
                if args[-1] in ("retained","second"):
                    doc = installed.rt.inspect(args[-1])
                    return json.dumps([doc["Id"],doc["State"]["Status"],"no",doc["NetworkSettings"]["Networks"]])
                if args[-1]=="etcd":
                    return json.dumps(["9"*64,"etcd-image",[dict(Type="volume",Name="pg")],True,"no"])
                doc = installed.rt.inspect("fixture")
                return json.dumps([doc["Id"],doc["Image"],[dict(Type="bind",Source=str(site/"trust"))],True,"no"])
            parked = [name for name in ("retained","second") if installed.rt.inspect(name,missing=True)]
            return {"ps":"\n".join(["fixture","etcd",*parked]),"info":host.ENGINE[1],"volume":"pg",
                    "exec":json.dumps(dict(header=dict(revision=1),kvs=[dict(key="route",value="v")],count=1))}[args[1]]
        self.use(patch.object(host,"command",side_effect=command))

    def offline_copy(self, site, info, archive):
        """Use the production inventory, exclusion rules, tar and post-wake checks."""
        import tarfile
        from contextlib import nullcontext
        def seal(folder, cfg, data, write, **kwargs):
            with archive.open("wb") as stream:
                write(stream)
            return cli.digest_file(archive)
        with ExitStack() as stack:
            stack.enter_context(patch.object(identity,"maintenance_lock",return_value=nullcontext((1,2))))
            stack.enter_context(patch.object(cold,"seal",side_effect=seal))
            stack.enter_context(patch.object(host,"generation",return_value=site))
            stack.enter_context(patch.object(host.campione,"measure",return_value=info["witnesses"]))
            if os.name == "nt":
                # GNU tar on Windows needs drive-relative POSIX names.
                popen = subprocess.Popen
                def pack(argv,**kwargs):
                    if "--create" in argv:
                        argv[argv.index("-C")+1] = "."
                        argv = [arg.replace(self.root.anchor,"").replace(chr(92),"/") for arg in argv]
                        kwargs["cwd"] = self.root.anchor
                    return popen(argv,**kwargs)
                stack.enter_context(patch.object(cold,"TAR",(shutil.which("tar"),)))
                stack.enter_context(patch.object(subprocess,"Popen",side_effect=pack))
            pin = host.stopped_copy({},self.root,info)
        self.assertEqual(pin,cli.digest_file(archive))
        host.inventory(info)
        with tarfile.open(archive) as tar:
            names = tar.getnames()
            self.assertFalse(any(name.endswith(("/custodian",".key")) for name in names))
            self.assertEqual(sum(name.endswith("/receipt.ed25519") for name in names),
                             len(info["catalogue"]["generation"]["retained"]))
        return pin

    def test_restore_after_udp_update(self):
        import test_aggiornamenti_macchina as updates
        from tools.module_release import public_output, install_operation, frame_spec
        runner = subprocess.run
        installed = updates.Installed()
        installed.module = "udp"
        installed.real_signing = True
        self.addCleanup(installed.doCleanups)
        installed.setUp()
        executor = installed.state.parent
        policy = installed.cfg
        module = policy["modules"]["udp"]
        site, media = self.root/"site", self.root/"media"
        site.mkdir()
        media.mkdir()
        leaf = site/"trust"
        leaf.write_bytes(b"sealed")
        bind = dict(source=str(leaf),target="/trust",mode="ro",sha256=cli.digest_file(leaf))
        module["install"].update(user="1000",failedName="udp-failed",binds=[bind],bindRoots=[str(site)])
        key = site/"fingerprint"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        policy["fingerprintKeyFile"] = str(key)
        public = self.root/"external.der"
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)
        private = site/"custodian"
        def crypto(*args):
            runner([openssl,*args],capture_output=True,check=True)
        crypto("genpkey","-algorithm","ED25519","-out",private)
        crypto("pkey","-in",private,"-pubout","-outform","DER","-out",public)
        signer = policy["moduleReleases"]["udp"]["receiptSigning"]
        signer["privateKey"] = str(private)
        signer["publicKey"].update(path=str(public),sha256=cli.digest_file(public))
        cli.save(executor/"profile.json",policy)
        def facts(row,*args,**kw):
            st = leaf.lstat()
            return {}, dict(dev=st.st_dev,ino=st.st_ino,uid=st.st_uid,gid=st.st_gid,
                            mode=st.st_mode,sha256=cli.digest_file(leaf))
        self.use(patch.object(frame_spec,"bind_facts",side_effect=facts))
        pointer = installed.state/"module-udp.installed"
        old = read_json(pointer)["planSha256"]
        plan = read_json(executor/old/"plan.json")
        with public_output.scope(module,key_path=str(key)):
            public_output.begin(module,{},{})
            plan.update(public_output.run_fields(),profileSha256=public_output.binding("profile",module))
            fact = install_operation.public_pin(bind,facts(bind)[1])
        plan["preconditions"]["bindCustody"] = [fact]
        original = identity.digest(plan)
        (executor/old).rename(executor/original)
        cli.save(executor/original/"plan.json",plan)
        proposal = installed.state/"12/plan"
        cli.save(proposal,dict(read_json(proposal),plan=plan))
        for path in [pointer,proposal,installed.state/"12/apply.review",installed.state/"12/apply.result",
                     executor/original/"receipt.json"]:
            path.write_bytes(path.read_bytes().replace(old.encode(),original.encode()))
        self.use(patch.object(identity,"EXECUTOR",executor))
        sql = subprocess.run
        def verify(args,**kw):
            if Path(args[0]) != Path("/usr/bin/openssl"):
                return sql(args,**kw)
            self.assertIn(args[1], ("genpkey","pkey","pkeyutl"))
            if os.name == "nt" and "env" in kw:
                kw["env"] = dict(os.environ, **kw["env"])
            return runner([openssl,*args[1:]],**kw)
        self.use(patch.object(subprocess,"run",side_effect=verify))
        tip = updates.lab.release(policy,"udp")
        receipt = executor/tip["planSha256"]/"receipt.json"
        signed = receipt.with_suffix(".ed25519").read_bytes()
        current = identity.current_generation(installed.platform)
        self.assertEqual(current["generation"]["active"]["fixture"],updates.NEW)
        networks = {k:dict(IPAMConfig=dict(IPv4Address=v["ipv4"]),Aliases=v["aliases"],NetworkID="")
                    for k,v in module["networks"].items()}
        engine = Mock(cfg=current)
        engine.install_frame.side_effect = lambda cid: (installed.rt.inspect("fixture")["Id"],original,
            [dict(Type="bind",Source=str(leaf),Destination="/trust",RW=False)],networks)
        engine.release_label.side_effect = lambda cid: installed.rt.docs[cid]["Config"]["Labels"]["ouf.release.plan"]
        binding = installed.platform["levels"][0]["containers"][0]["gate"]["identity"]
        def gate():
            context = {}
            identity.install_gate(binding,installed.state,module,"fixture",installed.rt.inspect("fixture"),engine,context)
            self.assertEqual(context["readySignature"],"verified")
            return context
        gate()
        machine = dict(generation="test",iamKind="existing-iam",paths=dict(root=str(site),bundle=str(media/"kit")))
        (site/"inbox").mkdir()
        cli.save(media/"macchina.json",machine)
        cli.save(media/"servizi.json",{})
        paths = list(map(str,[media,site,executor]))
        wakes = []
        self.catalogue_fixture(site,media,installed,gate,wakes)
        catalogue = host.catalogue(site)
        self.assertEqual(catalogue["generation"]["active"]["fixture"],updates.NEW)
        keys, excluded = host.receipt_material(policy)
        self.assertEqual(excluded,[str(private)])
        host.module_mounts(policy,paths)
        data = dict(generation="test",units=[host.BOOT],enabled=[host.BOOT],paths=paths,
                    revision=policy["commit"],executables=host.executables("test",machine),machine=machine,
                    account={},transfer=dict(origin="a"*64),backup=dict(generation="test",sample=None,recipients=["age1"+"x"*58]),sample={},
                    witnesses=dict.fromkeys(cli.CHECKS,"a"*64),catalogue=catalogue,receiptKeys=keys)
        data["iam"] = host.iam_inventory(read_json(site/"inbox/sito.json")["access"]["certificates"]["iam"])
        data["executables"].update(host.archived_iam(data))
        archive = self.root/"fixture.tar"
        self.use(patch.object(host,"selected",return_value=paths))
        pin = self.offline_copy(site,data,archive)
        self.assertTrue(data["rescue"]["iam"]["chain"]["external"])
        self.assertFalse(data["rescue"]["iam"]["certificate"]["external"])
        self.assertEqual(wakes,[True])
        wakes.clear()
        stream = SimpleNamespace(size=archive.stat().st_size,open=lambda:archive.open("rb"))
        for path in map(Path,paths):
            path.rename(path.with_name(path.name+"-origin"))
            self.addCleanup(shutil.rmtree,path.with_name(path.name+"-origin"))
        public.unlink()
        if os.name == "nt":
            # bsdtar di Windows estrae i file, senza ownership POSIX.
            popen = subprocess.Popen
            def windows_tar(argv,**kw):
                if "--extract" not in argv:
                    return popen(argv,**kw)
                return popen(["C:/Windows/System32/tar.exe","-x",*argv[argv.index("-C"):]],**kw)
            self.use(patch.object(cold.subprocess,"Popen",side_effect=windows_tar))
        self.use(patch.object(host,"generation",return_value=site))
        self.use(patch.object(host,"revision",return_value=data["revision"]))
        self.use(patch.object(host,"transfer",return_value=data["transfer"]))
        self.use(patch.object(host,"notice"))
        self.use(patch.object(host,"prepare_machine",side_effect=lambda m,a,j:j.step("accounts",lambda:None)))
        self.use(patch.object(host,"storage_identity"))
        self.use(patch.object(host,"ingress"))
        self.use(patch.object(host.m.seed,"trusted"))
        for name in ("validate","accounts","account_ids","runtime","runtime_args"):
            self.use(patch.object(host.m,name,return_value=[]))
        self.use(patch.object(host.campione,"measure",return_value=data["witnesses"]))
        self.use(patch.object(identity,"RESTORE",host.JOURNAL))
        self.use(patch.object(identity,"MACHINE",self.root/"machine-id"))
        self.use(patch.multiple(updates.history, RESTORE=host.JOURNAL, MACHINE=identity.MACHINE))
        self.use(patch.object(host,"private_dir"))
        identity.MACHINE.write_bytes(b"new")
        digest = host.digest_file
        self.use(patch.object(host,"digest_file",side_effect=lambda p:digest(identity.MACHINE)
                              if p==Path("/etc/machine-id") else digest(p)))
        original_stat = Path.lstat
        offset = 1
        def stat(p):
            value = original_stat(p)
            if p==leaf:
                return os.stat_result((value.st_mode, fact["ino"]+offset,fact["dev"]+offset,*value[3:]))
            return value
        self.use(patch.object(Path,"lstat",stat))
        self.use(patch.object(host,"UNITS",self.root/"units"))
        host.UNITS.mkdir()
        alias = host.UNITS/"ouf-accendi.service"
        is_link = Path.is_symlink
        readlink = os.readlink
        with patch.object(Path,"symlink_to"), patch.object(Path,"is_symlink",
                lambda p:p==alias or is_link(p)), patch.object(os,"readlink",
                lambda p,*a,**kw:host.BOOT if p==alias else readlink(p,*a,**kw)):
            extract = cold.extract
            def damage(*args):
                extract(*args)
                (host.STAGE/leaf.relative_to(leaf.anchor)).write_bytes(b"forged")
            with patch.object(cold,"extract",side_effect=damage), self.assertRaisesRegex(Held,"INSTALL_MOUNT_DRIFT"):
                host.restore(data,stream,pin,Mock())
            self.assertNotIn("mounts",read_json(host.JOURNAL))
            self.assertFalse(wakes)
            leaf.write_bytes(b"sealed")
            openssl_call = host.receipt_openssl
            def lost(*args):
                if args[0] == "pkey":
                    raise TimeoutError
                return openssl_call(*args)
            with patch.object(host,"receipt_openssl",side_effect=lost), self.assertRaises(BlockingIOError) as failure:
                host.restore(data,stream,pin,Mock())
            self.assertTrue(cli.waiting(failure.exception))
            self.assertEqual(read_json(host.JOURNAL)["pending"],"signing")
            created, = (self.root/"ouf-receipt-keys").glob("*.key")
            first = cli.digest_file(created)
            host.restore(data,stream,pin,Mock())
            self.assertEqual(cli.digest_file(created), first)
        self.assertEqual(cli.digest_file(public),signer["publicKey"]["sha256"])
        self.assertFalse(private.exists())
        self.assertEqual(wakes,[True,True])
        self.assertTrue(read_json(host.JOURNAL)["finished"])
        self.assertEqual(read_json(host.JOURNAL)["mounts"]["udp"]["physical"],[[fact["dev"]+1,fact["ino"]+1]])
        host.module_mounts(policy,paths)
        restored = dict(data,catalogue=host.catalogue(site))
        (site/"public/apisix.yaml").write_bytes(b"changed")
        with self.assertRaisesRegex(Held,"CATALOGUE_DRIFT"):
            host.verify_site(site,restored)
        (site/"public/apisix.yaml").write_bytes(b"fixture")
        self.assertEqual(identity.digest(read_json(executor/original/"plan.json")),original)
        second, after = self.follow_release(updates, installed, gate, engine, tip, site, data, signer)
        self.assertEqual(receipt.with_suffix(".ed25519").read_bytes(),signed)

        # A further destination has the second archive alone. Neither old
        # private key nor the local A5 journal is part of it.
        archive = self.root/"second.tar"
        for path in [*map(Path, paths), self.root/"ouf-receipt-keys"]:
            prior = path.with_name(path.name+"-second")
            path.rename(prior)
            self.addCleanup(shutil.rmtree,prior)
        public.unlink()
        host.JOURNAL.rename(self.root/"first-journal")
        identity.MACHINE.write_bytes(b"third")
        offset = 2
        stream = SimpleNamespace(size=archive.stat().st_size,open=lambda:archive.open("rb"))
        with patch.object(Path,"symlink_to"), patch.object(Path,"is_symlink",
                lambda p:p==alias or is_link(p)), patch.object(os,"readlink",
                lambda p,*a,**kw:host.BOOT if p==alias else readlink(p,*a,**kw)):
            host.restore(second,stream,cli.digest_file(archive),Mock())
        self.assertEqual(identity.digest(second["receiptKeys"]),second["catalogue"]["receiptKeysSha256"])
        chain = read_json(host.JOURNAL)["receiptTransitions"][signer["publicKey"]["sha256"]]
        self.assertEqual([row["plans"] for row in chain],[[tip["planSha256"]],[after["planSha256"]]])
        self.assertEqual(len(list((self.root/"ouf-receipt-keys").glob("*.key"))),1)
        self.assertEqual(read_json(host.JOURNAL)["mounts"]["udp"]["physical"],[[fact["dev"]+2,fact["ino"]+2]])
        self.assertEqual(gate()["planSha256"],after["planSha256"])
        for release in (tip, after):
            updates.module_receipt.attest(signer,executor/release["planSha256"])
        updates.module_receipt.signing_key(signer)
        leaf.write_bytes(b"forged")
        with self.assertRaises(identity.Held):
            gate()
        leaf.write_bytes(b"sealed")
        identity.MACHINE.write_bytes(b"different")
        with self.assertRaisesRegex(identity.Held,"SIGNATURE_BINDING_CHANGED|INSTALL_MOUNT_DRIFT"):
            gate()

    def follow_release(self, updates, installed, gate, engine, tip, site, data, signer):
        from tools.site_health import site as health
        policy, rt = installed.cfg, installed.rt
        executor = installed.state.parent
        directory = self.root/"receipts"
        directory.mkdir()
        self.use(patch.object(updates.executor,"RESTART_RECEIPTS",directory))
        cfg = dict(installed.platform, recovery={}, receipts=str(directory))
        boot = updates.controller.Controller(cfg, "pin", engine, clock=lambda: 0)
        boot.gates = {"fixture":policy["modules"]["udp"]["gate"]}
        def restart(cid, release, pid):
            boot.refresh_generation()
            self.assertEqual(boot.cfg["generation"]["active"]["fixture"],cid)
            context = gate()
            self.assertEqual(context["planSha256"],release["planSha256"])
            live = rt.docs[cid]
            state = live["State"]
            step = dict(containerName="fixture", observation=dict(cid=cid,startedAt=state["StartedAt"]),
                        release=context)
            state.update(StartedAt="boot-"+str(pid), Pid=pid)
            live["NetworkSettings"]["SandboxID"] = str(pid)*32
            generation = state["StartedAt"], pid
            engine.gate_state.return_value = generation, "armed"
            self.assertEqual(boot.open_gate(step, boot.members["fixture"], "start", 10, {}), generation)
            self.assertEqual(read_json(directory/("restart-"+release["planSha256"]+".json"))["pid"],pid)
            return live
        live = restart(updates.NEW,tip,71)
        spec = policy["moduleReleases"]["udp"]
        spec.update(retainedName="second", failedName="second-failed")
        rt.blob = updates.native.artifact(spec,executor,image_env=["KEEP=fixture"])
        rt.p = updates.contract.ordinary_release(policy,"udp")
        cli.save(executor/"profile.json",policy)
        third = "4"*64
        with patch.multiple(updates.native,OLD=updates.NEW,NEW=third):
            after = updates.lab.release(policy,"udp",predecessor=live["Image"])
        restart(third,after,72)
        old = updates.module_receipt.local_binding(signer,tip["planSha256"])
        new = updates.module_receipt.local_binding(signer,after["planSha256"])
        self.assertEqual(old,signer)
        # Without the A5 transition the original profile still names the absent secret.
        with patch.object(updates.history,"RESTORE",self.root/"unrestored"):
            with self.assertRaisesRegex(updates.contract.Held,"KEY_MISMATCH"):
                updates.module_receipt.signing_key(signer)
        self.assertNotEqual(new["publicKey"],old["publicKey"])
        for release in (tip,after):
            updates.module_receipt.attest(signer,executor/release["planSha256"])
        # A valid signature from the wrong epoch must fail, even on the same host.
        with self.assertRaisesRegex(updates.contract.Held,"SIGNATURE_INVALID"):
            updates.module_receipt.attest(new,executor/tip["planSha256"])
        report, = updates.register.collect()["moduli"]
        self.assertFalse(report["daGuardare"])
        self.assertEqual(report["inUso"]["run"],after["run"])
        with patch.object(health.owners,"MODULES",["udp"]):
            self.assertEqual(health.releases().level,0)
        with patch.object(host.recovery,"observations",return_value={}), patch.object(
                host.recovery,"sample",return_value=dict(status="in esecuzione",process="boot-72")):
            host.recovery.monitor(boot,"start","boot")
            host.recovery.monitor(boot,"watch","boot")
        with patch.object(health,"BOOT",Mock(read_text=lambda:"boot")), patch.object(health,"load",read_json):
            services = health.guardian(cfg,"pin",time.time())
            self.assertEqual(services["fixture"]["cid"],third)
        copy = host.catalogue(site)
        self.assertEqual(copy["generation"],boot.cfg["generation"])
        self.assertEqual(copy["generation"]["retained"],dict(retained=updates.OLD,second=updates.NEW))
        keys, excluded = host.receipt_material(policy)
        self.assertEqual(identity.digest(keys),copy["receiptKeysSha256"])
        for binding in (old,new):
            self.assertIn(binding["publicKey"]["path"],keys)
            secret = Path(binding["privateKey"])
            self.assertIn(str(secret), excluded)
        second = dict(data,catalogue=copy)
        self.offline_copy(site,second,self.root/"second.tar")
        self.assertEqual(second["receiptKeys"],keys)
        return second, after

    def test_generation_locked_until_witness(self):
        events = []
        @contextmanager
        def lock(**kw):
            yield (1,2)
            events.append("release B")
        self.info.update(generation="test",catalogue={})
        with patch.object(identity,"maintenance_lock",lock), patch.object(host,"capture_locked",return_value="pin"), \
                patch.object(host,"verify_site",side_effect=lambda *a,**kw:events.append("verify A")):
            host.stopped_copy({},self.root,self.info)
        self.assertEqual(events, ["verify A","release B"])

    def test_copy_waits_for_release(self):
        self.use(patch.object(cli,"ROOT",self.root))
        self.use(patch.object(cli,"private_dir"))
        self.use(patch.object(cli,"locked"))
        with patch.object(cli, "capture", side_effect=[identity.OpenTransaction("executor-lock"),
                BlockingIOError(), {"folder":"new"}]) as copy:
            unit = cli.units(Path("/opt/test"))[host.UNITS/"ouf-salvataggio.service"].decode()
            for cause in ("A2_LOCK_BUSY","BlockingIOError"):
                result = cli.main(["salva"])
                self.assertIn(result, (75,76))
                self.assertRegex(unit, rf"RestartForceExitStatus=.*\b{result}\b")
                self.assertEqual(read_json(self.root/"tentativo.json")["state"], "DEFERRED")
                self.assertEqual(read_json(self.root/"tentativo.json")["cause"], cause)
            self.assertEqual(cli.main(["salva"]),0)
            self.assertEqual(copy.call_count,3)

    def test_release_waits_only_before_approval(self):
        import test_aggiornamenti_macchina  # import path dell'esecutore isolato
        entry = runpy.run_path(str(ROOT/"scripts/ouf-a2-executor"))
        invoke = runpy.run_path(str(ROOT/".github/scripts/release_review.py"))["module_call"]
        globals_ = entry["main"].__globals__
        (self.root/"lock").touch()
        req = dict(operation="module-release", module="udp", phase="apply", digest="a"*64)
        dispatch = Mock(return_value=dict(status="GATED"))
        flock = Mock(side_effect=[BlockingIOError()]*5 + [None])
        import io
        from contextlib import redirect_stdout
        def execute(*args, input, **options):
            out = io.StringIO()
            with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(input))), redirect_stdout(out):
                try:
                    entry["main"]()
                except SystemExit as exc:
                    return subprocess.CompletedProcess([],exc.code,out.getvalue().encode())
            return subprocess.CompletedProcess([],0,out.getvalue().encode())
        with patch.dict(globals_, ROOT=self.root, need=Mock(), prepare_entry_environment=Mock(),
                        complete_policy=lambda root:dict(repository="fixture"), validate=Mock(),
                        trusted=lambda p,**kw:p, github_reader=Mock(),dispatch=dispatch), \
                patch.dict(os.environ,REVIEW_TOKEN="fixture"), patch.object(sys,"argv",["entry"]), \
                patch.object(os,"geteuid",return_value=0,create=True), patch.object(time,"sleep"), \
                patch.dict(sys.modules,fcntl=SimpleNamespace(flock=flock,LOCK_EX=2,LOCK_NB=4)), \
                patch.object(subprocess,"run",side_effect=execute) as run:
            self.assertEqual(invoke(req)["status"], "GATED")
            self.assertEqual(len({c.kwargs["input"] for c in run.call_args_list}),1)
            dispatch.assert_called_once()
            dispatch.side_effect = BlockingIOError
            flock.side_effect = None
            os.environ["REVIEW_TOKEN"] = "fixture"
            with self.assertRaises(BlockingIOError):
                invoke(req)
            self.assertEqual(dispatch.call_count,2)

    def test_power_loss_and_publication(self):
        from tools.site_health import site
        class Cut(BaseException):
            pass
        self.use(patch.object(cli,"locked"))
        self.use(patch.object(cli,"private_dir"))
        self.use(patch.object(cli,"config",return_value=dict(nightly=True)))
        self.use(patch.object(cli,"cipher",return_value=dict(minFreeMiB=0,keep=3)))
        self.use(patch.object(cli,"status"))
        self.use(patch.object(cold,"verify_archives"))
        self.use(patch.object(identity,"maintenance_lock"))
        self.use(patch.object(host,"wake"))
        command = self.use(patch.object(host,"command"))
        def seal(cfg,partial):
            partial.mkdir()
            for name in cli.FILES:
                (partial/name).write_bytes(b"fixture")
            return cli.digest_file(partial/"manifest.json")
        publish = cli.publish
        for phase in ("COPY","WAKE","RENAME","PUBLISHED"):
            with self.subTest(phase=phase):
                folder = self.root/phase
                folder.mkdir()
                command.reset_mock()
                self.use(patch.multiple(cli,ROOT=folder,ACK=folder/"ack"))
                def stop(*args,**kw):
                    if phase in ("COPY","WAKE"):
                        cli.save(host.RESUME,dict(phase=phase,enabled=[host.BOOT],generation="test"))
                    else:
                        if phase == "PUBLISHED":
                            publish(*args,**kw)
                        else:
                            with patch.object(cli,"sync_dir",side_effect=Cut):
                                publish(*args,**kw)
                    raise Cut
                with patch.object(host,"backup",side_effect=seal), patch.object(cli,"publish",side_effect=stop), \
                        self.assertRaises(Cut):
                    cli.run(["salva"])
                cli.run(["riaccendi" if host.RESUME.exists() else "scarta"])
                row = read_json(folder/"tentativo.json")
                if phase in ("COPY","WAKE"):
                    self.assertEqual(row["state"], "INTERRUPTED")
                    self.assertEqual(site.attempt(folder,time.time()).level,1)
                    command.assert_any_call("systemctl","--no-block","start","ouf-salvataggio.service")
                    with patch.object(host,"backup",side_effect=seal):
                        cli.run(["salva"])
                self.assertEqual(read_json(folder/"tentativo.json")["state"],"OK")
                self.assertEqual(site.attempt(folder,time.time()).level,0)
                self.assertEqual(cli.list_runs(),[read_json(folder/"pubblicata.json")["folder"]])

    def test_release_busy_before_stop(self):
        command = self.use(patch.object(host,"command",return_value="inactive"))
        with patch.object(identity,"maintenance_lock",side_effect=BlockingIOError), patch.object(host,"LOCK_WAIT",0), \
                self.assertRaises(BlockingIOError):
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
            return "ActiveState=active" if "ouf-guardian.timer" in args and "ActiveState" in args else "active" if "ouf-guardian.timer" in args else "inactive" if "show" in args else ""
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
        with patch.object(host,"command",return_value="ActiveState=active"), patch.object(host,"wake") as wake:
            host.restart_until_ready(None)
            wake.assert_not_called()
        self.assertFalse(host.RESUME.exists())

    def test_interrupted_restore(self):
        media, code, site = [self.root/name for name in ("media","deploy","site")]
        paths = list(map(str,[media,code,site]))
        machine = dict(generation="test",iamKind="keycloak-ouf",paths=dict(root=str(site)))
        self.use(patch.object(host.attese,"recreate"))
        self.use(patch.object(host.attese,"shared_probe"))
        data = dict(self.info, generation="test", units=self.info["enabled"], paths=paths,
                    revision="c"*40, executables=host.executables("test",machine), machine=machine, account={}, transfer=dict(origin="a"*64),
                    backup=dict(generation="test",sample=None),sample={},
                    witnesses=dict.fromkeys(cli.CHECKS,"a"*64),
                    receiptKeys={},catalogue=dict(waitSources={},databases=["ouf_iam","a","b","c","d","e"],images={"pg":"image"},
                        generation={},policySha256=identity.digest(dict(modules={})),receiptKeysSha256=identity.digest({})))
        self.use(patch.object(identity,"read",return_value=dict(modules={})))
        self.use(patch.object(host,"release_generation",return_value={}))
        for obj, name, result in [
                (host,"executables",data["executables"]), (host,"revision",data["revision"]), (host,"generation",site), (host,"selected",paths),
                (host,"digest_file","b"*64), (host,"private_dir",None), (host,"command",None),
                (host,"transfer",data["transfer"]), (host.m.seed,"trusted",None),
                (host.m,"validate",None), (host.m,"accounts",None), (host.m,"account_ids",None),
                (host.m,"runtime",None)]:
            self.use(patch.object(obj,name,return_value=result))
        phases = ["extract","packages","accounts","mounts","services","verified","signing","schedule","publish"]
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
            (stage/media.relative_to(media.anchor)/"servizi.json").write_text("{}")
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
        self.use(patch.object(cli,"prepare"))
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
