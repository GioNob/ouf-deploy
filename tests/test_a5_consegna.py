"""Synthetic publishers, target paths and mirror. No engine, API, credentials or Git checkout."""
import contextlib
from datetime import datetime, timedelta
import io
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import consegna as kit, destinazione, local_a2
from tools.module_release.contract import digest
from tools.site_profile import d213, ontopia
from test_site_access import synthetic


def fixture(folder, tmp):
    source = tmp/"fake"
    source.mkdir()
    original = synthetic(source)
    a = original["access"]
    modules = {}
    gateway = a["gateway"]
    lock = kit.read(kit.LOCK)
    inbox = folder/"inbox"
    inbox.mkdir(parents=True)
    for name, row in {**original["modules"], "gateway":gateway}.items():
        ci = row["ci"]
        repo, _, _, prefix, *_ = lock["runs"][name]
        ci["repository"] = "GioNob/"+repo
        lock["runs"][name][1:3] = [ci["sourceCommit"], ci["runId"]]
        lock["sha256"][name] = ci["zipSha256"]
        if name != "gateway":
            ci["artifactPrefix"] = prefix
            modules[name] = dict(ci=ci, memoryMiB=512)
    mcp = original["modules"]["mcp"]
    modules["mcp"]["evidenceSha256"] = lock["sha256"]["evidence"] = mcp["evidenceSha256"]
    for path in source.iterdir():
        if len(path.stem) == 64:
            shutil.copyfile(path,inbox/path.name)
    lock["sha256"]["m8"] = d213.sha(b"m8")
    (inbox/(lock["sha256"]["m8"]+".zip")).write_bytes(b"m8")
    def put(name, raw=b"fixture"):
        kit.save(folder/name,raw)
        return d213.sha(raw)
    commit = "d"*40
    put("codice.bundle", ("# v2 git bundle\n"+commit+" HEAD\n\nPACK").encode())
    put("sorgenti/avvio.tar")
    for role, parts in kit.SOURCES.items():
        for part in parts:
            put("sorgenti/"+role+"/"+part)
    put("sorgenti/gateway/contracts/ouf.codelist-exchange.v1/routes.json",
        (inbox/(a["exchangeSha256"]+".json")).read_bytes())
    for name in ("pacchetti/indici/test_InRelease",
                 "pacchetti/indici/test_Packages","ontopia/LICENSE"):
        put(name)
    mirror = dict(formatVersion=2, commit=lock["ontopia"][1], topConceptLinksPreserved=True, files={"abc":"a"*64},
                  artifactSha256=put("ontopia/resources.json"), closureSha256=put("ontopia/closure.json"))
    put("ontopia/manifest.json",kit.encode(mirror))
    term = ontopia.ONTO+"CLV/Address"
    policy = dict(ontopia.inventory(folder/"ontopia"), namespaces=[ontopia.ONTO,ontopia.CITIES],
                  schemes=[ontopia.CITIES], terms=[term], search=dict(kind="CLASS",intent="Address",iri=term))
    def package(name):
        return dict(version="1.2.3",sha256=put("pacchetti/"+name))
    images = {k:"sha256:"+put("immagini/"+k+".tar",k.encode()) for k in kit.IMAGES}
    clients = a["storage"]["renewal"]["clients"]
    jdk = {k:{n:v[n] for n in ("image","java","keytool","cacerts","keytoolSha256","cacertsSha256","trustedEntries")}
           for k,v in clients.items()}
    data = dict(lock=digest(lock), runner=False, commit=commit, modules=modules, gateway=gateway,
                schema=mcp["schemaProofSha256"], exchange=a["exchangeSha256"], jdk=jdk, pgUid=999,
                images=images, created="2026-12-29T00:00:00+00:00", policy=policy, python="3.13.5",
                docker=package("docker.tgz"), containerd=package("containerd.tgz"),
                packages={name:package(name+".deb") for name in kit.m.PACKAGES})
    data["files"] = kit.hashes(folder)
    put(kit.RAW,kit.encode(data))
    kit.save(tmp/"lock",kit.encode(lock))
    return data


class Delivery(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.tmp/"consegna con spazi"
        self.data = fixture(self.folder,self.tmp)
        self.enterContext(patch.object(kit,"LOCK",self.tmp/"lock"))
        self.enterContext(patch.object(kit.access,"STORE_SOURCE",d213.sha(b"fixture")))
        self.p = kit.model()
        self.param = self.tmp/"p.json"
        kit.save(self.param,kit.encode({k:self.p[k] for k in kit.SITE}))
        self.enterContext(patch("subprocess.run", side_effect=AssertionError("offline")))

    def test_isolated_lab_delivery(self):
        from tools.release_kit.safety import check_file
        params = dict(kit.read(self.param), address="10.0.2.15/24", dnsName="banco.vm.test")
        self.param.write_bytes(kit.encode(params))
        kit.build(self.folder, self.param)
        kit.build(self.folder)
        for filename in set(kit.hashes(self.folder)) - self.data["files"].keys():
            check_file(self.folder/filename, filename)
        hosts = (self.folder/"ingressi/hosts").read_text().splitlines()
        self.assertIn("10.0.2.15 banco.vm.test", hosts)
        self.assertTrue(all(line.endswith(".test") for line in hosts))
        self.assertFalse(kit.read(self.folder/"ingressi/sito.json")["access"]["control"]["enabled"])
        self.assertEqual(kit.read(self.folder/"servizi.json")["runner"]["mode"], "locale")

    def test_old_kit_and_resume_keep_one_installation_window(self):
        data = self.data
        start = datetime.fromisoformat(data["created"]) + timedelta(days=120)
        raw = kit.render(self.p, self.folder, data)["ingressi/sito.json"]
        self.assertEqual(raw, kit.render(self.p, self.folder, dict(data, created=start.isoformat()))["ingressi/sito.json"])
        site = kit.m.parse(raw)
        self.assertIsNone(site["access"]["eligibleFrom"])
        self.assertIsNone(site["access"]["policyUntil"])
        target = self.tmp/"sito.json"
        destinazione.issue_site(site, target, start)
        installed = kit.read(target)
        a = installed["access"]
        self.assertEqual(datetime.fromisoformat(a["eligibleFrom"]), start)
        self.assertEqual(datetime.fromisoformat(a["policyUntil"]), start+timedelta(days=90))
        with patch.object(kit.m, "checked_file"):
            destinazione.issue_site(site, target, start + timedelta(days=91))
            self.assertEqual(kit.read(target), installed)
            with self.assertRaises(ValueError):
                destinazione.issue_site(dict(site, tenant="other"), target, start)
        with self.assertRaises(kit.Stop):
            destinazione.issue_site(installed, target, start)

    def test_round_trip(self):
        folder = self.folder
        kit.check_raw(self.p,folder,self.data,kit.hashes(folder))
        kit.render(self.p,folder,self.data)
        self.assertEqual(kit.main(["componi",str(self.param),str(folder)]),0)
        self.assertEqual(kit.main(["controlla",str(folder)]),0)
        sums = (folder/kit.SUMS).read_bytes()
        kit.build(folder,self.param)
        self.assertEqual(sums,(folder/kit.SUMS).read_bytes())
        c = kit.read(folder/"macchina.json")
        s = kit.read(folder/"servizi.json")
        kit.m.validate(c)
        self.assertEqual(kit.services.parameters(s),[])
        self.assertNotIn("tokenFile",s["runner"])
        site = kit.read(folder/"ingressi/sito.json")
        self.assertNotIn("networkId",site["origin"])
        self.assertEqual(site["files"],{})
        inbox = self.tmp/"arrivo"
        shutil.copytree(folder/"inbox",inbox)
        public = {}
        for name in ("ca.pem","truststore"):
            (inbox/name).write_bytes(name.encode())
            public[name] = d213.sha(name.encode())
        receipt = dict(c, files=public, root=c["paths"]["root"], networkId="b"*64,
                       secrets=site["secrets"], subnet=self.p["subnet"])
        complete = destinazione.complete(site,c,receipt)
        d213.inputs(ontopia.initial(complete,kit.read(folder/"ingressi/policy.json")),inbox)
        self.assertEqual(complete["origin"]["networkId"],"b"*64)
        self.assertFalse({"r3","semanticR3"} & complete.keys())

    def test_aggregate(self):
        kit.build(self.folder,self.param)
        names = ["macchina.json","ingressi/policy.json","ontopia/LICENSE","immagini/etcd.tar",
                 "pacchetti/git.deb","codice.bundle","sorgenti/avvio.tar","installa.sh","LEGGIMI.md"]
        for i,name in enumerate(names):
            path = self.folder/name
            if i%2:
                path.unlink()
            else:
                path.write_bytes(b"changed")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(kit.main(["controlla",str(self.folder)]),2)
        for name in names:
            self.assertIn(name,err.getvalue())
        with self.assertRaisesRegex(kit.Stop,"git.deb"):
            kit.build(self.folder,self.param)

    def test_decisions(self):
        for runner in (True,False):
            with self.assertRaisesRegex(kit.Stop,"laboratorio"):
                kit.validate(dict(self.p,ambiente="produzione",runner=runner))
        with self.assertRaises(TimeoutError):
            local_a2.vote(self.tmp,"mcp","a"*64,"plan")
        self.assertFalse((self.tmp/"rilascio-mcp.sha256").exists())
        s = kit.services.model()
        s["runner"] = dict(mode="locale",custode="laboratorio",ambiente="produzione",label="l",unit="u",windowHours=1)
        self.assertIn("laboratorio"," ".join(kit.services.parameters(s)))


class LocalExecutor(unittest.TestCase):
    def test_database_votes_and_first_module_retry(self):
        import copy
        import sys
        from types import SimpleNamespace
        import test_site_generation as fixtures
        with patch.object(sys, "path", [str(kit.REPO/"tools/privileged_executor"), str(kit.REPO/"tools"), *sys.path]):
            import d213 as executor
            import store
            from module_release import install_operation as install
            import module_operation
            import gateway_operation
            import gateway_bundle
        f = fixtures.Generation()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.site["origin"] = {k:f.site["origin"][k] for k in ("image","networkId")}
        draft, final = f.build(), f.complete()
        state = f.root/"state"
        state.mkdir()
        source = f.root/"draft"
        source.write_bytes(kit.encode(draft))
        cfg = dict(commit="a"*40, repositoryId=1, runnerName="lab", modules={},
                   d213=dict(path=str(source), sha256=ontopia.file_hash(source)))
        host = SimpleNamespace(work=f.root, plan=digest(cfg), r=dict(windowHours=24), c=dict(custodian="laboratorio"))
        def planned(body):
            return dict(status="PLANNED", planSha256=digest(body), plan=body)
        self.enterContext(patch.object(store,"trusted",side_effect=lambda p,**kw: Path(p)))
        self.enterContext(patch.object(store,"sync_dir"))
        self.enterContext(patch.object(kit.m,"checked_file"))
        self.enterContext(patch.object(local_a2.foundation,"put",side_effect=lambda p,b:p.write_bytes(b)))
        self.enterContext(patch.object(executor.instance,"plan",return_value=planned(draft["instancePlan"])))
        create = self.enterContext(patch.object(executor.instance,"apply",return_value=final["instanceReceipt"]))
        self.enterContext(patch.object(executor.instance,"approved",return_value=final["instanceReceipt"]))
        self.enterContext(patch.object(executor.bootstrap,"plan",side_effect=lambda db:
            planned(executor.bootstrap.proposal(db,final["instanceReceipt"]))))
        bootstrap = self.enterContext(patch.object(executor.bootstrap,"apply",side_effect=lambda db,pin:
            final["receipts"][db["module"]]))
        flow = dict(next=dict(workflow="d213-databases.yml"))
        db = state/local_a2.number(host.plan,"banche")
        with self.assertRaises(TimeoutError):
            local_a2.execute(host,cfg,draft,flow,state)
        create.assert_not_called()
        (f.root/"rilascio-banche.sha256").write_text(digest(store.read(db/"plan")))
        with self.assertRaises(TimeoutError):
            local_a2.execute(host,cfg,draft,flow,state)
        bootstrap.assert_not_called()
        (f.root/"rilascio-bootstrap.sha256").write_text(digest(store.read(db/"apply.result")))
        local_a2.execute(host,cfg,draft,flow,state)
        create.assert_called_once()
        self.assertEqual(bootstrap.call_count,5)
        self.assertEqual(d213.database_result(state,draft)["bootstrapReceipts"],final["receipts"])
        del cfg["d213"]
        cfg["modules"] = copy.deepcopy(final["modules"])
        for profile in cfg["modules"].values():
            if "fingerprintKeyFile" in profile:
                cfg["fingerprintKeyFile"] = profile.pop("fingerprintKeyFile")
        body = fixtures.install_plan(final["modules"]["onboarding"],final,f.root)
        self.enterContext(patch.object(install,"engine"))
        self.enterContext(patch.object(install.public_output,"fingerprint",return_value="1"*64))
        plan = self.enterContext(patch.object(install,"plan",return_value=planned(body)))
        apply = self.enterContext(patch.object(install,"apply",return_value=dict(status="RETRY",reason="WAIT")))
        flow = dict(next=dict(workflow="module-install.yml",step="onboarding"))
        with self.assertRaises(TimeoutError):
            local_a2.execute(host,cfg,final,flow,state)
        apply.assert_not_called()
        vote = f.root/"rilascio-onboarding.sha256"
        vote.write_text("0"*64)
        with self.assertRaises(kit.Stop):
            local_a2.execute(host,cfg,final,flow,state)
        apply.assert_not_called()
        vote.write_text(digest(body))
        for _ in range(2):
            with self.assertRaises(TimeoutError):
                local_a2.execute(host,cfg,final,flow,state)
        plan.assert_called_once()
        self.assertEqual(apply.call_count,2)
        self.assertEqual(apply.call_args.args[1],digest(body))
