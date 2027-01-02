from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import ripristina as cli, campione
from scripts.a5 import sito_freddo as host
from capture.contract import Held, digest_file, sha


class Site(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.use = stack.enter_context
        self.tmp = Path(self.use(tempfile.TemporaryDirectory()))
        self.use(patch.object(cli, "ROOT", self.tmp))
        self.use(patch.object(cli, "ACK", self.tmp/"ack"))
        self.use(patch.object(host.recovery, "COPY_PAUSE", self.tmp/"pause"))
        self.pin = "9"*64

    def test_restore_retries_only_incomplete_steps(self):
        machine = self.tmp/"id"
        machine.write_bytes(b"fixture")
        stage = self.tmp/"stage"
        journal = self.tmp/"journal"
        target = self.tmp/"site"
        media = self.tmp/"media"
        tar = type("Archive", (), dict(size=1))()
        paths = list(map(str,[media,target]))
        fixture = dict(generation="test",iamKind="keycloak-ouf",paths=dict(root=str(target)))
        data = dict(machine=fixture, executables=host.executables("test",fixture), revision="a"*40, transfer=dict(origin="b"*64),
                    generation="test",backup=dict(generation="test",sample={}),sample={},
                    witnesses=dict.fromkeys(cli.CHECKS,self.pin),
                    receiptKeys={},catalogue=dict(waitSources={},databases=["ouf_iam","a","b","c","d","e"],images={"pg":"image"},
                        generation={},policySha256=host.identity.digest(dict(modules={})),receiptKeysSha256=host.identity.digest({})),
                    units=[host.BOOT,"ouf-guardian.timer"],enabled=[host.BOOT,"ouf-guardian.timer"],paths=paths,account={})
        self.use(patch.object(host.identity,"read",return_value=dict(modules={})))
        self.use(patch.object(host,"release_generation",return_value={}))
        self.use(patch.object(host,"executables",return_value=data["executables"]))
        self.use(patch.object(host,"revision",return_value=data["revision"]))
        self.use(patch.object(host,"transfer",return_value=data["transfer"]))
        self.use(patch.object(host.os,"sync",create=True))
        self.use(patch.object(host,"notice"))
        self.use(patch.object(host,"command"))
        self.use(patch.object(host.m,"account_ids"))
        gate = self.use(patch.object(host,"ingress"))
        self.use(patch.object(host,"generation",return_value=target))
        self.use(patch.object(host,"selected",return_value=paths))
        self.use(patch.object(host,"digest_file",return_value=digest_file(machine)))
        self.use(patch.object(host,"UNITS",self.tmp))
        self.use(patch.object(host,"STAGE",stage))
        self.use(patch.object(host,"JOURNAL",journal))
        self.use(patch.object(host,"custody"))
        self.use(patch.object(host.m,"validate"))
        self.use(patch.object(host.m,"runtime"))
        self.use(patch.object(host.m,"accounts"))
        self.use(patch.object(host.m.seed,"trusted"))
        def extract(tar,root):
            for p in (media,target):
                (root/p.relative_to(p.anchor)).mkdir(parents=True)
            machine = dict(generation="test",iamKind="keycloak-ouf",paths=dict(root=str(target)))
            (root/media.relative_to(media.anchor)/"macchina.json").write_text(json.dumps(machine))
            (root/media.relative_to(media.anchor)/"servizi.json").write_text("{}")
        unpack = self.use(patch.object(host.cold,"extract",side_effect=extract))
        def prepare(machine, account, log):
            log.step("accounts",lambda:None)
        self.use(patch.object(host,"prepare_machine",side_effect=prepare))
        activate = self.use(patch.object(host,"activate",side_effect=[TimeoutError(),None]))
        empty = self.use(patch.object(host.attese,"recreate"))
        probe = self.use(patch.object(host.attese,"shared_probe"))
        self.use(patch.object(host,"current_boot",return_value="boot"))
        wake = self.use(patch.object(host,"wake",side_effect=[host.IncompleteCoverage(["ouf-guardian.timer"]),None,None]))
        retry = self.use(patch.object(host,"auxiliaries"))
        check = self.use(patch.object(host,"verify_site",side_effect=[TimeoutError(),None]))
        public = self.use(patch.object(host,"verify_public",side_effect=[ConnectionRefusedError(),None]))
        for error in (TimeoutError,host.IncompleteCoverage,TimeoutError,ConnectionRefusedError):
            with self.assertRaises(error):
                host.restore(data,tar,self.pin,lambda cfg:None)
            self.assertFalse(json.loads(journal.read_text())["finished"])
            self.assertTrue(gate.call_args.args[1])
        host.restore(data,tar,self.pin,lambda cfg:None)
        self.assertFalse(gate.call_args.args[1])
        self.assertEqual((unpack.call_count,activate.call_count,check.call_count),(1,2,2))
        retry.assert_called_once_with(data["enabled"],pending=["ouf-guardian.timer"])
        self.assertEqual(wake.call_count,3)
        self.assertEqual(public.call_count,2)
        empty.assert_called_once()
        probe.assert_called_once()
        with self.assertRaises(Held):
            host.restore(data,tar,self.pin,lambda cfg:None)

    def test_cold_wait_inventory_and_recreation(self):
        from tools.site_profile import foundation
        from scripts.a5 import attese
        root = self.tmp
        paths = dict(mcp=str(root/"data/probes"), gateway=str(root/"servizi/oidc-waits"))
        services = {role:dict(waitSource=p) for role,p in paths.items()}
        site = dict(access=dict(storage=dict(root=str(root/"data"), spaces=dict(probes=dict(name="probes")))))
        batch = dict(recovery=dict(services=services))
        (root/"data").mkdir()
        (root/"servizi").mkdir()
        def create(path, uid):
            path.mkdir(exist_ok=True)
        with patch.object(attese, "read_json", side_effect=lambda path: site if path.name=="sito.json" else batch), \
                patch.object(attese, "custody"), patch.object(foundation, "wait_directory", side_effect=create) as make:
            attese.recreate(root, paths)
            make.assert_any_call(Path(paths["mcp"]), 10005)
            make.assert_any_call(Path(paths["gateway"]), 636)
            for role in paths:
                stale = Path(paths[role])/"stale"
                stale.touch()
                with self.assertRaisesRegex(Held, "RESTORED_WAIT_NOT_EMPTY"):
                    attese.recreate(root, paths)
                stale.unlink()
        self.use(patch.object(host, "check_mirror"))
        self.use(patch.object(host, "resume"))
        self.use(patch.object(host.ripresa, "transition"))
        self.use(patch.object(host, "release_generation", return_value={}))
        self.use(patch.object(host.identity, "read", return_value={}))
        self.use(patch.object(host, "module_mounts"))
        self.use(patch.object(host, "receipt_material", return_value=({},["private"])))
        self.use(patch.object(host, "command", return_value=""))
        self.use(patch.object(host.os, "sync", create=True))
        self.use(patch.object(host.cold, "seal", side_effect=lambda c,d,i,pack,**kw:pack(None)))
        pack = self.use(patch.object(host.cold, "pack"))
        sealed = host.identity.digest({})
        info = dict(enabled=[], paths=[str(root)], catalogue=dict(generation={}, waitSources=paths,
                    policySha256=sealed, receiptKeysSha256=sealed))
        host.capture_locked({}, root, info, None)
        self.assertEqual(set(pack.call_args.kwargs["exclude"]), {"private", *paths.values()})

    def test_shared_schedule_only_before_workers(self):
        from tools.module_release import instance
        from scripts.a5 import attese
        from unittest.mock import Mock
        cid = "a"*64
        peer = dict(postgresCid=cid, system="42", dockerSocket="/local")
        db = dict(peer, database="app", databaseOid=123, role="worker", roleOid=456)
        batch = dict(instanceReceipt=peer, receipts=dict(mcp=db))
        gen = dict(active={"db":cid},roles=dict(postgres="db"))
        with patch.object(attese, "read_json", return_value=batch), patch.object(instance, "system_id", return_value="42"), \
                patch.object(attese.subprocess, "run") as sql:
            with self.assertRaisesRegex(Held, "WRITER_RUNNING"):
                attese.shared_probe(self.tmp, gen, Mock(side_effect=["","b"*64]))
            sql.assert_not_called()
            command = Mock(side_effect=["",cid,"healthy"])
            attese.shared_probe(self.tmp, gen, command)
            self.assertEqual(command.call_count, 3)
            query = sql.call_args.kwargs["input"]
            self.assertIn(b"SET LOCAL ROLE", query)
            self.assertIn(b"UPDATE ouf_mcp.iam_probe SET generation=generation+1", query)
            self.assertIn(b"not_before=NULL, lease_until=NULL", query)
            self.assertEqual(query.count(b"UPDATE "), 1)

    def test_retry_after_full_disk_always_wakes(self):
        marker = self.tmp/"resume"
        self.use(patch.object(host,"RESUME",marker))
        self.use(patch.object(host,"custody"))
        self.use(patch.object(host.os,"sync",create=True))
        self.use(patch("tools.platform_restart.identity.maintenance_lock"))
        log = []
        def command(*args,**kwargs):
            log.append(args)
            return "ActiveState=active" if "ouf-guardian.timer" in args and "ActiveState" in args else "active" if "ouf-guardian.timer" in args else "inactive" if "show" in args else ""
        self.use(patch.object(host,"command",command))
        self.use(patch.object(host.cold,"seal",side_effect=Held("CAPTURE_FREE_SPACE")))
        with self.assertRaises(Held):
            host.stopped_copy({},self.tmp,dict(enabled=[host.BOOT,"ouf-guardian.timer"]))
        self.assertIn(("/usr/local/sbin/ouf-spegni",),log)
        self.assertIn(("/usr/local/sbin/ouf-accendi",),log)
        self.assertIn(("systemctl","start","ouf-guardian.timer"),log)
        self.assertFalse(marker.exists())

    def test_copy_waits_for_the_running_timer_jobs(self):
        states = ["active", "activating", "deactivating", "inactive", "failed"]
        command = self.use(patch.object(host,"command",side_effect=states))
        sleep = self.use(patch.object(host.time,"sleep"))
        host.settle(["a.timer","b.timer"])
        self.assertEqual([c.args[2] for c in command.call_args_list], ["a.service"]*4+["b.service"])
        self.assertEqual(sleep.call_count, 3)
        with patch.object(host,"command",return_value="active"), patch.object(host,"LOCK_WAIT",0), \
                self.assertRaises(TimeoutError):
            host.settle(["a.timer"])

    def test_live_pair_in_copy_only_after_owner_and_id_checks(self):
        live, bridge = host.live, host.bridge
        units = [host.BOOT,live.UNIT+".service",live.TIMER]
        for folder in (live.REQUEST.parent,live.ROOT,bridge.STATE,bridge.QUOTA):
            self.assertIn(folder.as_posix(), host.selected("demo",units))
            self.assertNotIn(folder.as_posix(), host.selected("demo",[host.BOOT]))
        cfg = {"gateway":{"installation":"demo"}}
        site = dict(access=dict(installationId="demo"),liveCatalog=json.dumps(cfg,sort_keys=True))
        pair = {bridge.GW:"a"*64,bridge.f.APP:"b"*64}
        self.use(patch.object(live,"read",return_value=cfg))
        inspect = self.use(patch.object(bridge,"inspect",return_value=True))
        with patch.object(host,"command",side_effect=list(pair.values())):
            self.assertEqual(host.catalog_pair(site),pair)
        self.assertEqual([c.args[1] for c in inspect.call_args_list],list(pair))
        with patch.object(host,"command",return_value=self.pin), patch.object(bridge,"inspect",side_effect=ValueError):
            with self.assertRaises(ValueError):
                host.catalog_pair(site)
        self.use(patch.object(host,"RESUME",self.tmp/"resume"))
        self.use(patch.object(host,"resume"))
        self.use(patch.object(host,"read_json",return_value=site))
        self.use(patch.object(host,"settle"))
        self.use(patch("tools.platform_restart.identity.maintenance_lock"))
        self.use(patch.object(host.ripresa,"transition"))
        self.use(patch.object(host,"catalog_pair",return_value=pair))
        self.use(patch.object(host,"release_generation",return_value={}))
        self.use(patch.object(host.identity,"read",return_value={}))
        self.use(patch.object(host,"receipt_material",return_value=({},[])))
        self.use(patch.object(host,"module_mounts"))
        self.use(patch.object(host,"check_mirror"))
        command = self.use(patch.object(host,"command",return_value=""))
        seal = self.use(patch.object(host.cold,"seal",return_value=self.pin))
        self.use(patch.object(host.os,"sync",create=True))
        measured = dict(generation={},policySha256=host.identity.digest({}),receiptKeysSha256=host.identity.digest({}),
                        waitSources={},catalogPair={})
        info = dict(generation="demo",enabled=[host.BOOT,live.TIMER],catalogue=measured,paths=[])
        with self.assertRaisesRegex(Held,"CONTAINER_DRIFT"):
            host.capture_locked({},self.tmp,info,None)
        self.assertFalse(any(c.args[:2]==("docker","stop") for c in command.call_args_list))
        seal.assert_not_called()
        measured["catalogPair"] = pair
        self.assertEqual(host.capture_locked({},self.tmp,info,None),self.pin)
        calls = [c.args for c in command.call_args_list]
        stop = calls.index(("docker","stop",*pair.values()))
        self.assertLess(calls.index(("systemctl","stop",live.TIMER)),stop)
        self.assertLess(stop,calls.index(("docker","ps","-q")))

    def test_busy_writer_blocks_before_sealing(self):
        self.use(patch.object(host,"RESUME",self.tmp/"resume"))
        self.use(patch.object(host,"resume"))
        self.use(patch("tools.platform_restart.identity.maintenance_lock"))
        seal = self.use(patch.object(host.cold,"seal"))
        self.use(patch.object(host,"command",side_effect=["","","running"]))
        with self.assertRaises(Held):
            host.stopped_copy({},self.tmp,dict(enabled=[host.BOOT]))
        seal.assert_not_called()

    def test_ack_after_open_only(self):
        remote = self.tmp/"remote"
        remote.mkdir()
        for k in ("manifest.json","host-files.age","docker-inventory.age"):
            (remote/k).write_bytes(k.encode())
        run = "0"*20
        info = dict(folder=run,pin=digest_file(remote/"manifest.json"))
        confirmations = []
        def copy(args, *, data, output):
            self.assertIn("sudo", args)
            self.assertNotIn(self.pin, str(args))
            if args[-1] == "conferma":
                confirmations.append(json.loads(data))
            else:
                self.assertEqual(args[-1], "esporta")
                output.write((remote/json.loads(data)[2]).read_bytes())
        def manifest(folder,pin):
            return dict(archives={p.stem:dict(cipherBytes=p.stat().st_size,cipherSha256=digest_file(p))
                                  for p in remote.glob("*.age")})
        ssh = self.use(patch.object(cli.transfer,"ssh",return_value=json.dumps(info)))
        self.use(patch.object(cli.transfer,"execute",copy))
        self.use(patch.object(cli.cold,"manifest",manifest))
        args = ("laboratorio","demo",self.tmp,self.tmp/"key","age")
        with patch.object(cli.cold,"opened",side_effect=Held("CORRUPT")), self.assertRaises(Held):
            cli.fetch(*args,expected=(run,info["pin"]))
        self.assertEqual(ssh.call_count,1)
        with patch.object(cli.cold,"opened") as opened:
            opened.return_value.__enter__.return_value = (dict(opening=self.pin,generation="demo"),None)
            with patch.object(host,"inventory",side_effect=Held("A5_DATABASES")), self.assertRaises(Held):
                cli.fetch(*args,expected=(run,info["pin"]))
            self.assertEqual(ssh.call_count,2)
            with self.assertRaisesRegex(Held,"RESCUE_INVENTORY"):
                cli.fetch("other","different",*args[2:],expected=(run,info["pin"]))
            self.assertEqual(confirmations,[])
            with patch.object(host,"inventory"):
                self.assertEqual(cli.fetch(*args,expected=(run,info["pin"])),info)
        self.assertTrue(opened.call_args.kwargs["off_host"])
        self.assertEqual(confirmations, [[run,info["pin"],self.pin]])

    def test_pc_preserves_daily_and_previous_months(self):
        day = 86400*1000000
        runs = [f"{i*day:020d}" for i in range(160)]
        expired = cli.pc_expired(runs)
        self.assertTrue(set(runs[-14:]).isdisjoint(expired))
        self.assertIn(runs[0],expired)
        self.assertIn(len(runs)-len(expired),(16,17))

    def test_old_copy_does_not_clear_alarm(self):
        run = "0"*20
        (self.tmp/run).mkdir()
        (self.tmp/run/"manifest.json").touch()
        with patch.object(cli.cold,"manifest",return_value=dict(openingSha256=sha(self.pin.encode()))):
            cli.acknowledge(run,self.pin,self.pin)
        with self.assertRaises(Held):
            cli.monitor()

    def test_scheduling_and_no_secret(self):
        with patch.object(cli,"SCRIPT",Path("/opt/example/scripts/a5/ripristina.py")):
            units = cli.units()
        raw = b"\n".join(units.values())
        for part in (b"OnFailure=",b"02:30:00",b"hourly",b"Persistent=yes",b"ExecStopPost=",b"daemon.alert"):
            self.assertIn(part,raw)
        self.assertNotIn(b"identity",raw)

    def test_inventory_rejects_foreign_units_and_paths(self):
        with self.assertRaises(Held):
            host.selected("demo",["unrelated.service"])
        with self.assertRaises(Held):
            host.selected("../other",[host.BOOT])
        paths = host.selected("demo",[host.BOOT])
        for path in ("/srv/demo","/var/lib/docker","/var/lib/containerd",
                     "/opt/demo-media","/opt/demo-deploy","/etc/ouf/demo","/opt/ouf-platform"):
            self.assertIn(path,paths)
        self.assertNotIn("/etc",paths)

    def test_published_practice_bound_to_promoted_generation(self):
        sample = dict.fromkeys(["practice","object"],"00000000-0000-0000-0000-000000000001")
        batch = dict(instanceReceipt={},receipts={k:dict(database=k) for k in ("udp","onboarding")})
        practice = b'["lot","hash","bundle","12"]'
        for generation in (b'["hash","bundle","12","head"]',b'["hash","other","12","head"]'):
            with patch.object(campione,"sql",side_effect=[practice,generation,self.pin.encode()]):
                if b"other" in generation:
                    with self.assertRaises(cli.SiteHeld):
                        campione.rows(batch,sample)
                else:
                    self.assertEqual(campione.rows(batch,sample)[0],sha(practice))

    def test_original_compared_with_database(self):
        from tools.storage import generation as g
        store = dict(root=str(self.tmp), prefixes=dict(onboarding="managed-files/"),
                     configDir="conf",identities=dict(onboarding="a"),
                     renewal=dict(clients=dict(onboarding=dict(bucket="test"))))
        self.use(patch.object(g.site,"configure"))
        self.use(patch.object(g,"credentials"))
        self.use(patch.object(campione,"read_json",return_value=dict(identities=[dict(name="a")])))
        self.use(patch.object(campione,"sql",return_value=json.dumps([
            "object://managed-files/example","sha256:"+sha(b"file"),4])))
        args = (store,dict(instanceReceipt={},receipts=dict(onboarding=dict(database="test"))),
                "00000000-0000-0000-0000-000000000001")
        with patch.object(g,"request",return_value=(200,b"file")):
            self.assertEqual(campione.original(*args),sha(b"file"))
        with patch.object(g,"request",return_value=(200,b"else")), self.assertRaises(cli.SiteHeld):
            campione.original(*args)
