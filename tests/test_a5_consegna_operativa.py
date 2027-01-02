"""Contratti locali con risposte sintetiche, senza servizi esterni."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import artifacts, consegna as kit, github, ripristina as backup, services, ingresso
from tools.module_release import aggiorna


class Operazioni(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_preliminare(self):
        def reader(repo):
            return lambda path: dict(tree=[], truncated=False) if "/git/trees/" in path else []
        with patch.object(artifacts, "repository_reader", side_effect=reader), patch.object(artifacts, "request", return_value={}):
            with self.assertRaises(ValueError) as error:
                artifacts.preflight()
            for role in artifacts.MODULES:
                self.assertIn(role+" SQL", str(error.exception))

    def test_bundle_pubblicato_incoerente_prima_della_raccolta(self):
        import hashlib, zipfile
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            z.writestr("bundle.json", json.dumps(dict(resources=[dict(kind="routes", id="muta", body={})], placeholders=[])))
        def fetch(url, path):
            self.assertTrue(url.endswith("/actions/artifacts/7/zip"))
            path.write_bytes(raw.getvalue())
        item = dict(id=7, digest="sha256:"+hashlib.sha256(raw.getvalue()).hexdigest())
        with patch.object(artifacts, "request", side_effect=fetch):
            with self.assertRaisesRegex(ValueError, "ouf-exposure"):
                artifacts.published_bundle("owner/gateway", item)
            with self.assertRaisesRegex(ValueError, "ZIP"):
                artifacts.published_bundle("owner/gateway", dict(item, digest="sha256:"+"0"*64))

    def test_parametri(self):
        p = kit.model()
        for key in ("iamKind","iamExternal","backupRecipient"):
            del p[key]
        path = self.root/"input"
        path.write_bytes(kit.encode(p))
        self.assertEqual(kit.main(["parametri", str(path)]), 0)
        self.assertEqual(kit.parameters(path), kit.model())

    def test_ruoli(self):
        for role in ("csv","esperto","lettore","scadenza","offline_access",kit.model()["operatorRole"]):
            with self.assertRaises(kit.Stop):
                kit.validate(dict(kit.model(), adminRole=role))

    def test_pagine(self):
        first = [dict(id=i) for i in range(100)]
        with patch.object(github,"api",side_effect=[dict(total_count=101,runners=first),
                                                    dict(total_count=101,runners=[dict(id=100)])]) as api:
            self.assertEqual(len(github.pages("org/repo","/actions/runners","runners")),101)
            self.assertIn("page=2",api.call_args.args[1])

    def test_runner(self):
        for status,busy,code in [("online",True,"RUNNER_BUSY"),("offline",False,"RUNNER_OFFLINE")]:
            row = dict(id=4,name="r",labels=[dict(name="label-g")],status=status,busy=busy)
            with patch.object(github,"waiting",return_value=dict(status="queued")), patch.object(
                    github,"api",return_value=dict(total_count=1,runners=[row])) as api:
                with self.assertRaisesRegex(TimeoutError,code):
                    github.register(dict(repository="org/repo",runnerName="r"),"label-g",1,"host")
                api.assert_called_once()

    def test_token(self):
        path = self.root/"runner.token"
        path.write_bytes(b"fixture")
        record = self.root/"registrazione.json"
        with self.assertRaises(TimeoutError):
            with services.consumption(path,record):
                raise TimeoutError
        self.assertFalse(path.exists())
        self.assertTrue(record.is_file())

    def test_canale(self):
        proof = "a"*64
        with patch.object(backup.transfer,"execute",return_value=b"OK") as call:
            backup.channel("host","demo","conferma","0"*20,"b"*64,opening=proof)
            self.assertNotIn(proof,str(call.call_args.args))
            self.assertIn(proof.encode(),call.call_args.kwargs["data"])
            self.assertIn("sudo",call.call_args.args[0])
            self.assertIn("-n",call.call_args.args[0])

    def test_pin(self):
        with patch.object(backup.transfer,"ssh",return_value=json.dumps(dict(folder="1"*20,pin="a"*64))), patch.object(
                backup.transfer,"execute") as send:
            with self.assertRaisesRegex(backup.Held,"MANIFEST_PIN"):
                backup.fetch("host","demo",self.root,None,None,expected=("1"*20,"b"*64))
            send.assert_not_called()

    def test_distributore(self):
        base = dict(commit="a"*40,repository="org/repo",modules={})
        policy = dict(base,modules=dict(test={}),moduleReleases=dict(test={"saved":True}))
        new = aggiorna.realign(policy,base,dict(base,commit="b"*40))
        self.assertEqual(new,dict(policy,commit="b"*40))
        with self.assertRaises(aggiorna.contract.Held):
            aggiorna.realign(policy,base,dict(base,repository="other/repo"))

    def test_firma(self):
        old = dict(privateKey="old",publicKey=dict(sha256="a"*64,path="old.der"))
        active = dict(privateKey="new",publicKey=dict(sha256="b"*64,path="new.der"))
        with patch.object(aggiorna,"active_signer",return_value=active):
            self.assertEqual(aggiorna.release_signer(None,dict(receiptSigning=old)),(old,active))

    def test_diagnosi(self):
        out = io.StringIO()
        with contextlib.redirect_stderr(out),patch("scripts.a5.versione.importa",side_effect=kit.Stop("segreto")):
            self.assertEqual(kit.main(["importa","a","b","c","--sha256","x"]),2)
        self.assertNotIn("segreto",out.getvalue())
        self.assertIn("A5_IMPORT",out.getvalue())
        self.assertIn("parametri.json",out.getvalue())
        self.assertIn("--sostituisce",ingresso.REVIEW_REQUIRED)

    def test_sql_selezionato(self):
        for role, (_, _, count, last) in artifacts.d213.JAVA.items():
            root = "src/main/resources/db/"
            paths = [root+"migration/V"+str(i)+"__ok.sql" for i in range(1,count)]
            paths.append(root+"migration/V"+last+"__ok.sql")
            if role == "onboarding":
                paths[-7:] = [root+"migration/V138__csv_references.sql", root+"migration/V139__csv_reference_discovery.sql",
                              root+"migration/V140__csv_reference_review_pending.sql",
                              root+"migration/V141__csv_discovery_eligibility.sql",
                              root+"migration/V142__csv_discovery_offers.sql",
                              root+"migration/V143__csv_discovery_publication.sql",
                              root+"migration/V144__csv_reference_recovery.sql"]
            if role == "udp":
                paths[93] = root+"lot/V94__lot_row_quarantine.sql"
                paths[-2:] = [root+"lot/V98__reference_governance.sql", root+"lot/V99__reference_keys.sql"]
            if role == "semantic":
                paths[-3:] = [root+"migration/V62__reference_definitions.sql", root+"migration/V63__reference_discovery.sql",
                              root+"migration/V64__codelist_local_publication.sql"]
            def get(endpoint):
                self.assertEqual(endpoint, "/git/trees/"+"c"*40+"?recursive=1")
                return dict(truncated=False,tree=[dict(path=p,type="blob",sha="d"*40) for p in paths])
            self.assertTrue(artifacts.selected_sql(role,"c"*40,get),role)
            if role == "onboarding":
                self.assertTrue(artifacts.selected_sql(role,"c"*40,get, live=True))
                discovery = paths[-4:]
                del paths[-4:]
                self.assertTrue(artifacts.selected_sql(role,"c"*40,get))
                self.assertFalse(artifacts.selected_sql(role,"c"*40,get,live=True))
                paths.extend(discovery)
            paths.pop(0)
            self.assertFalse(artifacts.selected_sql(role,"c"*40,get))

    def test_inventario_mcp(self):
        import base64
        import hashlib
        from tools.module_release import bootstrap
        raw = b"SELECT 1;"
        pin = hashlib.sha256(hashlib.sha256(raw).digest()*42).hexdigest()
        names = [f"{i:03d}_test.sql" for i in range(1,42)] + ["042_iam_probe.sql"]
        def get(endpoint):
            if "/blobs/" in endpoint:
                return dict(encoding="base64",sha="d"*40,content=base64.b64encode(raw).decode())
            return dict(truncated=False,tree=[dict(type="blob",sha="d"*40,
                   path="internal/adapter/postgres/migrations/"+name) for name in names])
        with patch.object(bootstrap,"MCP_INVENTORIES",{42:pin}):
            self.assertTrue(artifacts.selected_sql("mcp","a"*40,get))
            raw = b"changed"
            self.assertFalse(artifacts.selected_sql("mcp","a"*40,get))
            names.append("043_new.sql")
            self.assertFalse(artifacts.selected_sql("mcp","a"*40,get))

    def test_ricostruzione(self):
        import hashlib
        from tools.module_release import history
        from tools.platform_restart import identity
        def public(name, data):
            path = self.root/name
            path.write_bytes(data)
            return dict(path=str(path),sha256=hashlib.sha256(data).hexdigest())
        first = public("anchor.der",identity.SPKI+bytes(32))
        new = identity.SPKI+bytes([1])*32
        pin = hashlib.sha256(new).hexdigest()
        keys = self.root/"ouf-receipt-keys"
        keys.mkdir()
        (keys/(pin+".der")).write_bytes(new)
        machine = self.root/"machine"
        machine.write_bytes(b"fixture")
        restore = ["1"*64,hashlib.sha256(machine.read_bytes()).hexdigest()]
        anchor = dict(publicKey=first,privateKey=str(self.root/"missing"))
        row = dict(previous=first["sha256"],public=pin,restore=restore,plans=["2"*64])
        journal = self.root/"journal"
        journal.write_bytes(kit.encode(dict(binding=restore+[[]],done=["signing"],signingIntent=[first["sha256"]],
                                receiptTransitions={first["sha256"]:[row]})))
        key = history.receipt_private(keys,first["sha256"],restore)
        original_stat = Path.stat
        with patch.multiple(history,RESTORE=journal,MACHINE=machine),patch.object(identity,"custody"), \
                patch.object(aggiorna.subprocess,"run") as process,patch.object(Path,"stat",autospec=True,
                side_effect=lambda p,**kw: original_stat(p,**kw) if p != key else type("Mode",(),{"st_mode":0o600})):
            process.return_value.returncode = 0
            process.return_value.stdout = new
            stored, active = aggiorna.release_signer(None,dict(receiptSigning=anchor))
            self.assertEqual(stored,anchor)
            self.assertEqual(active["privateKey"],str(key))
            self.assertEqual(active["publicKey"]["sha256"],pin)
            self.assertEqual(history.local_binding(anchor,identity.read,"2"*64),anchor)
            process.return_value.stdout = bytes(44)
            with self.assertRaisesRegex(kit.contract.Held,"MODULE_RECEIPT_KEY_MISMATCH"):
                aggiorna.active_signer(anchor)

    def test_ripresa_runner(self):
        path = self.root/"runner.token"
        record = self.root/"record"
        path.write_bytes(b"fixture")
        with services.consumption(path,record):
            path.replace(self.root/"old")
            path.write_bytes(b"other")
        self.assertEqual(path.read_bytes(),b"other")
        record.write_bytes(kit.encode(services.token_identity(path)))
        services.retire(path,record)
        self.assertFalse(path.exists())

    def test_rotte_dopo_applicazione(self):
        host = object.__new__(services.Host)
        host.c = host.cfg = {}
        host.a2 = dict(commit="a"*40,repository="org/repo")
        host.inputs = dict(routes=dict(deployCommit=host.a2["commit"]))
        host.plan = "initial"
        host.state = dict(plan=host.plan,done=dict.fromkeys(services.steps(host)),pending=None)
        with patch.object(services,"private",return_value=dict(host.a2,commit="c"*40)):
            host.installed_routes()
        self.assertEqual(host.a2["commit"],"c"*40)
        self.assertEqual(host.inputs["routes"]["deployCommit"],"c"*40)
        services.journal_state(host)

    def test_ritardo(self):
        with patch.object(backup.transfer,"ssh",side_effect=backup.subprocess.CalledProcessError(255,["ssh"])):
            self.assertEqual(backup.main(["preleva","host","demo",str(self.root),"identity","--ultima"]),75)
        with patch.object(github,"api",side_effect=[dict(total_count=101,runners=[dict(id=i) for i in range(100)]),
                                                   dict(total_count=100,runners=[])]):
            with self.assertRaises(TimeoutError):
                github.pages("org/repo","/actions/runners","runners")

    def test_conferma_server(self):
        from types import SimpleNamespace
        payload = ["1"*20,"2"*64,"3"*64]
        with patch.object(backup.sys,"stdin",SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode()))), \
                patch.object(backup,"acknowledge") as ack:
            backup.serve("conferma")
            ack.assert_called_once_with(*payload)

    def test_comando_distributore(self):
        from tools.release_kit import collect
        from unittest.mock import Mock
        import hashlib
        base = dict(commit="a"*40,repository="org/repo",modules={})
        policy = dict(base,modules=dict.fromkeys(aggiorna.MODULES,{}),d213Gateway={},
                      moduleReleases=dict(udp=dict(receiptSigning={"saved":True})))
        candidate = dict(base,commit="b"*40)
        routes = dict(deployCommit=base["commit"])
        host = Mock(waits=[],errors=[],local=False,c=dict(generation="demo"),a2=base,
                    inputs=dict(routes=routes),cfg={},plan="old")
        host.state = dict(plan="old",done=dict.fromkeys(services.steps(host)),pending=None)
        kit.save(self.root/"ingressi/a2Base.json",kit.encode(candidate))
        kit.save(self.root/"ingressi/routes.json",kit.encode(dict(routes,deployCommit=candidate["commit"])))
        kit.save(self.root/kit.SUMS,b"manifest")
        dest = self.root/"out"
        cmd = ["riallinea",str(self.root),str(dest),"--sha256",hashlib.sha256(b"manifest").hexdigest()]
        with patch.object(kit,"build"),patch.object(kit,"parameters",return_value=dict(generation="demo",runner=True)), \
                patch.object(collect,"ROOT",Mock(**{"resolve.return_value":Path("/opt/demo-deploy")})), \
                patch.object(collect,"plan",return_value=dict(deploy=candidate["commit"])), \
                patch.object(services,"private"),patch.object(services,"Host",return_value=host), \
                patch.object(aggiorna.identity,"read",return_value=policy):
            self.assertEqual(aggiorna.main(cmd),0)
            self.assertEqual(aggiorna.main(cmd),0)
            self.assertEqual(kit.read(dest/"distributore.json"),dict(policy,commit="b"*40))
            host.local = True
            self.assertEqual(aggiorna.main(cmd),2)
            host.archive.reset_mock()
            host.r = dict(ambiente="produzione", custode="anna")
            host.c["custodian"] = "anna"
            host.state["done"]["runner"] = "locale"
            with patch.object(kit, "parameters", return_value=dict(generation="demo", runner=False,
                                                                   ambiente="produzione", custode="anna")):
                self.assertEqual(aggiorna.main(cmd),0)
                host.archive.assert_not_called()
            host.local = False
            host.waits = ["retry"]
            self.assertEqual(aggiorna.main(cmd),75)
            self.assertEqual(aggiorna.main(cmd[:-1]+["0"*64]),2)

    def test_scheda_e_guida(self):
        from unittest.mock import Mock
        import sys
        out = io.StringIO()
        with patch.object(ingresso.sys,"platform","linux"),patch.object(ingresso.sys,"flags",Mock(isolated=1)), \
                patch.object(ingresso.os,"geteuid",return_value=0,create=True),patch.object(ingresso.os,"umask"), \
                patch.object(ingresso,"signal",Mock()),patch.dict(sys.modules,fcntl=Mock(LOCK_EX=2,LOCK_NB=4)), \
                patch.object(ingresso.os,"open"),patch.object(ingresso.os,"close"), \
                patch.object(ingresso.os,"O_DIRECTORY",0,create=True),patch.object(ingresso.os,"O_NOFOLLOW",0,create=True), \
                patch.object(services,"private",side_effect=ingresso.ReviewRequired("riservato")), \
                contextlib.redirect_stderr(out):
            self.assertEqual(ingresso.main(["servizi.json","attiva"]),2)
        self.assertIn("A5_THS_REVIEW",out.getvalue())
        self.assertNotIn("riservato",out.getvalue())
        self.assertIn(ingresso.REVIEW_REQUIRED,(kit.REPO/"docs/INSTALLARE_OUF.md").read_text(encoding="utf8"))

    def test_errore_transitorio_iam(self):
        from scripts.a5 import iam_esterno
        p = kit.model()
        with patch.object(iam_esterno,"validate",side_effect=TimeoutError),patch.object(kit,"read",return_value=p):
            self.assertEqual(kit.main(["parametri","input"]),75)

    def test_prima_firma_fuori_copia(self):
        for folder in ("/srv/demo/keys","/opt/demo-media/keys","/var/lib/ouf-platform/keys"):
            with self.assertRaisesRegex(kit.contract.Held,"SIGNATURE_BACKUP_ROOT"):
                aggiorna.check_signing_folder(Path(folder), "demo")
        # The boot unit cannot read these: the site would stay off after the first restart.
        unit = (kit.REPO/"ops/vps/systemd/ouf-platform-start.service").read_text(encoding="utf8")
        self.assertIn("ProtectHome=yes",unit)
        self.assertIn("PrivateTmp=yes",unit)
        for folder in ("/root/rilascio/firma","/home/custode/firma","/run/user/0/firma","/tmp/firma","/var/tmp/firma"):
            with self.assertRaisesRegex(kit.contract.Held,"SIGNATURE_BOOT_HIDDEN"):
                aggiorna.check_signing_folder(Path(folder), "demo")
        aggiorna.check_signing_folder(Path("/opt/ouf-firma"), "demo")

    def test_errore_artefatto(self):
        out = io.StringIO()
        with patch.object(kit,"hashes",return_value={}),patch.object(kit,"parameters",return_value={}), \
                patch.object(kit,"read",return_value={}),patch.object(kit,"check_raw",side_effect=kit.Stop("riservato")), \
                contextlib.redirect_stderr(out):
            self.assertEqual(kit.main(["componi","input",str(self.root)]),2)
        self.assertRegex(out.getvalue(),r"A5_ARTIFACT.*consegna\.py:\d+")
        self.assertNotIn("riservato",out.getvalue())
