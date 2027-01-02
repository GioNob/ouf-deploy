"""Solo byte sintetici. Nessun servizio, checkout, motore o accesso a GitHub."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.a5 import consegna as kit, artifacts
from tools.release_kit import store, replay
import test_a5_consegna as delivery


class Versione(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_modelli(self):
        for env in ("laboratorio", "produzione"):
            output, explanations = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(explanations):
                self.assertEqual(kit.main(["modello", env]), 0)
            p = json.loads(output.getvalue())
            self.assertEqual(p.keys(), kit.model().keys())
            for key, value in p.items():
                self.assertIn(key, explanations.getvalue())
                if isinstance(value, dict):
                    for child in value:
                        self.assertIn(key+"."+child, explanations.getvalue())
            self.assertEqual(p["ambiente"], env)
            self.assertEqual(p["runner"], env == "produzione")
            if p["runner"]:
                self.assertFalse(p["deploy"]["repository"])
                self.assertFalse(p["address"])
            else:
                kit.validate(p)

    def test_errori_tutti_insieme(self):
        p = kit.model()
        del p["admin"], p["tenant"], p["deploy"]["repositoryId"]
        p.update(ambiente="produzione", address="riservato", subnet=p["storageSubnet"],
                 callback="riservato", rawRetentionDays=1, postgres={"memoryMiB":-1},
                 reprocessing={"enabled":"no"})
        p["tls"].update(profilo="catena-fornita", chiave="riservato")
        target = self.root/"parametri"
        target.write_bytes(kit.encode(p))
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            self.assertEqual(kit.main(["parametri", str(target)]), 2)
        for key in ("admin", "tenant", "deploy.repositoryId", "deploy.environmentId", "deploy.reviewerIds",
                    "custode", "address", "subnet", "callback", "rawRetentionDays",
                    "postgres.memoryMiB", "reprocessing", "tls.catena", "tls.chiave"):
            self.assertIn(key, out.getvalue())
        self.assertNotIn("riservato", out.getvalue())

    def test_preflight(self):
        with patch.object(artifacts, "repository_reader", return_value=lambda path: []), \
                patch.object(artifacts, "request", return_value={}), patch.object(artifacts, "publisher") as fetch:
            with self.assertRaisesRegex(ValueError, "gateway"):
                artifacts.preflight()
            fetch.assert_not_called()

    def test_kit_rifiuta_gateway_locale_o_mancante(self):
        from tools.release_kit import collect
        with self.assertRaisesRegex(store.Invalid,"Gateway"):
            collect.server(None,dict(gateway=dict(ci={})),None,{})
        rows = [dict(name="server/raccolta.json",module="installation",commit="c"*40,
                     gateway=dict(artifactId=10,runId=12,zipSha256="a"*64))]
        plan = dict(deploy="c"*40,lock=dict(runs=dict(gateway=["repo","b"*40,12])))
        with self.assertRaisesRegex(store.Invalid,"Gateway"):
            replay.server_files(plan,rows)
        for prefix in ("server/inbox/","installation/d213/new/inbox/"):
            rows.append(dict(name=prefix+"a"*64+".zip",module="installation",commit="c"*40,sha256="a"*64))
        replay.server_files(plan,rows)
        rows[-1]["sha256"] = "b"*64
        with self.assertRaisesRegex(store.Invalid,"Gateway"):
            replay.server_files(plan,rows)

    def test_immagini_gia_registrate(self):
        from tools.release_kit import collect
        from scripts.a5 import raccolta
        (self.root/"objects").mkdir()
        record = store.Record(self.root,"images","c"*40,"deploy")
        cfg = {"postgres":"sha256:"+"a"*64}
        src = self.root/"originale"
        src.write_bytes(b"archivio")
        record.add(src,"images/postgres.tar","esercizio",imageId=cfg["postgres"])
        (self.root/"images.json").write_bytes(store.encode(record.rows))
        target = self.root/"destinazione"
        target.mkdir()
        with patch.object(artifacts,"docker",side_effect=AssertionError("seconda esportazione")):
            raccolta.export_images(target, cfg, ("postgres",), collect.saved_images(record, cfg, ("postgres",)))
        self.assertTrue((target/"postgres.tar").samefile(self.root/store.location(record.rows[0])))
        with self.assertRaises(store.Invalid):
            collect.saved_images(record, {"postgres":"sha256:"+"b"*64}, ("postgres",))

    def test_immagine_incompleta(self):
        import tarfile
        digest = lambda c: "sha256:"+c*64
        image = dict(config=dict(digest=digest("c")), layers=[dict(digest=digest("1")), dict(digest=digest("2"))])
        rows = [dict(digest=digest("a"), platform=dict(os="linux", architecture="amd64")),
                dict(digest=digest("b"), platform=dict(os="linux", architecture="arm64")),
                dict(digest=digest("d"), platform=dict(os="unknown", architecture="unknown"))]
        single = {"index.json":dict(manifests=[dict(digest=digest("a"))]), "a":image, "c":{}, "1":{}, "2":{}}
        multiple = dict(single, **{"index.json":dict(manifests=[dict(digest=digest("e"))]), "e":dict(manifests=rows)})
        path = self.root/"image.tar"
        def save(items):
            with tarfile.open(path, "w") as tar:
                for name, doc in items.items():
                    raw = json.dumps(doc).encode()
                    info = tarfile.TarInfo(name if name=="index.json" else "blobs/sha256/"+name*64)
                    info.size = len(raw)
                    tar.addfile(info, io.BytesIO(raw))
        for items in (single, multiple):
            save(items)
            artifacts.complete_image(path, "control")
            for part in items.keys()-{"index.json"}:
                with self.subTest(part=part, index="e" in items):
                    save({k:v for k,v in items.items() if k!=part})
                    with self.assertRaisesRegex(ValueError, "Immagine incompleta control"), \
                            contextlib.redirect_stdout(io.StringIO()):
                        artifacts.complete_image(path, "control")

    def test_immagini_costruite_prima_di_ogni_caricamento(self):
        # Docker skips the content of base layers already unpacked by a loaded image.
        def docker(*args, **kw):
            steps.append(args[0])
            return "sha256:"+"c"*64
        lock = dict(runs={role:("repo","a"*40,1,role) for role in ("udp","gateway","semantic")},
                    sha256=dict(udp="1",m8="2",semantic="3"))
        names = ("preflight", "hosted_bundle", "bundle", "media_types", "storage", "snapshot", "save", "checkout",
                 "save_image")
        meta = dict(head_branch="b", path="w/ci.yml", run_attempt=1)
        def get(path):
            if path.endswith("/pulls"):
                return [dict(head=dict(ref="b"), number=1)]
            if path.endswith("/artifacts"):
                return [dict(name=role+"-1", id=1) for role in lock["runs"]]
            return meta
        (self.root/"tools").mkdir()
        relay = self.root/"tools/live_http.py"
        relay.touch()
        relay.chmod(0o600)
        for live in (False, True):
            steps = []
            cfg = dict(sources={role:str(self.root) for role in lock["runs"]}, gateway=dict(ci={}),
                       modules={role:dict(ci={}) for role in ("udp","semantic")}, meaningVerification=live)
            with self.subTest(live=live), patch.object(artifacts.shared_contracts, "check"), patch.multiple(
                    artifacts, LOCK=lock, CI=self.root/"ci", TOKEN="", docker=docker,
                    first_site_owner=lambda: "owner", repository_reader=lambda repo: get,
                    download=lambda *a: self.root/"a.zip", control_image=lambda cfg: steps.append("control"),
                    image=lambda ci, key, *a: (steps.append("load "+key), ci.update(imageId="i")),
                    **{name: lambda *a, **k: None for name in names}), contextlib.redirect_stdout(io.StringIO()):
                artifacts.fetch_publishers(cfg, "token")
            # The relay is started once as its ordinary user before it is saved.
            self.assertEqual(steps[:4+2*live], ["control", *(["build", "run"] if live else []),
                                                "load m8", "load udp", "load semantic"])
        if os.name == "posix":
            self.assertEqual(relay.stat().st_mode & 0o777, 0o644)

    def test_importa(self):
        delivery.Delivery.setUp(self)
        source = self.root/"versione"
        (source/"objects").mkdir(parents=True)
        record = store.Record(source, "installation", self.data["commit"], "deploy")
        record.tree(self.folder, "server", "installazione")
        gateway = self.data["gateway"]["ci"]
        row, = [r for r in record.rows if r["name"]=="server/"+kit.RAW]
        row["gateway"] = {k:gateway[k] for k in ("artifactId","runId","zipSha256")}
        plan = dict(deploy=self.data["commit"], lock=kit.read(kit.LOCK), schema="ouf.release-kit.v2")
        manifest = dict(plan=plan, files=record.rows)
        (source/"manifest.json").write_bytes(store.encode(manifest))
        (source/kit.SUMS).write_bytes(store.checksums(manifest))
        pin = store.sha(source/kit.SUMS)
        dest = self.root/"uscita"
        args = ["importa", str(self.param), str(source), str(dest), "--sha256", pin]
        with patch.object(replay, "complete"), patch.object(store, "audit"), \
                patch("tools.release_kit.collect.plan",return_value=plan), patch.object(kit.d213,"check_delivery"):
            self.assertEqual(kit.main(args[:-1]+["0"*64]), 2)
            self.assertFalse(dest.exists())
            import shutil
            copy = shutil.copyfile
            def interrupted(src,dst):
                if (self.root/".uscita.importa/consegna/codice.bundle").exists():
                    raise TimeoutError
                return copy(src,dst)
            with patch("scripts.a5.versione.shutil.copyfile",side_effect=interrupted):
                self.assertEqual(kit.main(args),75)
            self.assertFalse(dest.exists())
            partial = self.root/".uscita.importa/consegna/codice.bundle"
            modified = partial.stat().st_mtime_ns
            self.assertEqual(kit.main(args), 0)
            self.assertEqual((dest/"codice.bundle").stat().st_mtime_ns,modified)
            intro = (dest/"LEGGIMI.md").read_text("utf8")
            self.assertIn("INSTALLARE_OUF.md", intro)
            self.assertNotIn("docs/OUF_A5_SERVIZI.md", intro)
            self.assertEqual((dest/"INSTALLARE_OUF.md").read_bytes(), (kit.REPO/"docs/INSTALLARE_OUF.md").read_bytes())
            before = {p:p.stat().st_mtime_ns for p in dest.rglob("*")}
            self.assertEqual(kit.main(args), 0)
            self.assertEqual(before, {p:p.stat().st_mtime_ns for p in dest.rglob("*")})
            (source/store.location(record.rows[0])).write_bytes(b"alterato")
            self.assertEqual(kit.main(args), 2)

    def test_github(self):
        from scripts.a5 import github
        p = kit.model()
        p["deploy"].update(repository="org/repo", repositoryId=21, environmentId=22, reviewerIds=[23])
        routes = github.routes(p, "b"*40)
        answers = {"":dict(id=21, default_branch="main", full_name="org/repo"),
                   "/branches/main":dict(protected=True, commit=dict(sha="b"*40))}
        with patch.object(github,"api",side_effect=lambda repo,path:answers.get(path)) as read:
            errors = github.inspect(p, routes)
            self.assertIn("OUF_RUNNER_LABEL", "\n".join(errors))
            self.assertIn("OUF_INSTALL_ROUTES_SHA256", "\n".join(errors))
            self.assertIn("gh secret set", "\n".join(errors))
            self.assertIn("reviewers", "\n".join(errors))
            self.assertTrue(all(len(c.args)==2 for c in read.call_args_list))
            answers.update({"/environments/ouf-vps-privileged":dict(id=22,name="ouf-vps-privileged",
                           protection_rules=[dict(type="required_reviewers",
                           reviewers=[dict(type="User",reviewer=dict(id=23))])]),
                           "/actions/variables/OUF_RUNNER_LABEL":dict(value="label-"+p["generation"]),
                           "/actions/variables/OUF_INSTALL_ROUTES_SHA256":dict(value=kit.m.seed.digest(github.route_bytes(routes))),
                           "/actions/secrets/OUF_INSTALL_ROUTES":dict(name="OUF_INSTALL_ROUTES")})
            self.assertEqual(github.inspect(p, routes), [])

    def test_runner(self):
        from scripts.a5 import github
        cfg = dict(repository="org/repo", branch="main", commit="a"*40, repositoryId=7, runnerName="demo-a2")
        run = dict(id=14, head_sha=cfg["commit"], head_branch="main", event="workflow_dispatch",
                   repository=dict(id=7), head_repository=dict(id=7), run_attempt=1,
                   path=".github/workflows/module-install.yml")
        row = dict(id=15, name="plan "+"a"*64, status="queued",labels=["self-hosted","Linux","X64","label-demo"])
        with patch.object(github, "api", side_effect=[run, dict(total_count=1,jobs=[row])]):
            self.assertEqual(github.waiting(cfg, "label-demo", 14)["id"], 15)
        with patch.object(github, "api", side_effect=[run, dict(total_count=1,jobs=[row,row])]):
            with self.assertRaises((kit.Stop, TimeoutError)):
                github.waiting(cfg, "label-demo", 14)

    def test_token_solo_su_stdin_e_nessun_rinnovo_se_attivo(self):
        from scripts.a5 import github
        cfg = dict(repository="org/repo",runnerName="demo-a2")
        page = dict(total_count=0,runners=[])
        out = io.StringIO()
        secret = "esempio_riservato"
        with patch.object(github,"waiting",return_value=dict(status="queued")), \
                patch.object(github,"api",side_effect=[page,dict(token=secret)]) as api, \
                patch("subprocess.run") as ssh, contextlib.redirect_stdout(out):
            ssh.return_value.returncode = 0
            ssh.return_value.stdout = b"Runner attivo"
            self.assertEqual(github.register(cfg,"label-demo",12,"server"),0)
            self.assertNotIn(secret,str(ssh.call_args.args)+out.getvalue())
            self.assertTrue(api.call_args.kwargs["register"])
            self.assertIn("sudo", ssh.call_args.args[0])
            self.assertIn("-n", ssh.call_args.args[0])
            self.assertEqual(ssh.call_args.kwargs["input"],secret.encode()+b"\n")
            active = dict(labels=[dict(name="label-demo")],name="demo-a2",status="online",busy=False)
            api.side_effect = [dict(total_count=1,runners=[active])]
            self.assertEqual(github.register(cfg,"label-demo",12,"server"),0)
            ssh.assert_called_once()

    def test_controllo_github_solo_lettura(self):
        from scripts.a5 import github
        with patch("subprocess.run") as gh:
            gh.return_value.returncode = 1
            gh.return_value.stderr = b"HTTP 503 riservato"
            with self.assertRaises(TimeoutError):
                github.api("org/repo","/actions/runners")
            self.assertIn("GET",gh.call_args.args[0])
            self.assertNotIn("POST",gh.call_args.args[0])

    def test_aggiornamento(self):
        from tools.module_release import aggiorna
        import test_module_release_java as java
        import aggiornamenti_macchina as lab
        p, *_ = self.enterContext(java.fixture("udp"))
        p.update(schema="ouf.module-install.v1", install={"binds":[]}, generation={})
        p["readiness"].update(path="/actuator/health/readiness",functionsPath=None)
        for key in ("oldImage","retainedName","failedName"):
            p.pop(key, None)
        ci = lab.package(p, Path(p["inbox"]), 234)
        # CI names the image by its configuration. The installed Docker answers with the OCI manifest.
        published = ci["imageId"]
        oci, = set(kit.contract.package(dict(p,ci=ci))["verifiedImageIds"])-{published}
        ci = dict(ci, imageId=oci)
        policy = dict(modules=dict(udp=p), d213Gateway={})
        signer = dict(privateKey=str(self.root/"key"), publicKey=dict(path=str(self.root/"pub"),sha256="b"*64))
        result = aggiorna.prepare(policy, "udp", ci, signer)
        self.assertEqual(result["modules"], policy["modules"])
        self.assertNotIn("moduleReleases", policy)
        self.assertEqual(result["moduleReleases"]["udp"]["ci"], ci)
        kit.contract.ordinary_release(result, "udp")
        with self.assertRaises(kit.contract.Held):
            aggiorna.prepare(policy,"udp",dict(ci,runId=235),signer)

        repo = dict(full_name=ci["repository"])
        archive = Path(p["inbox"])/(ci["zipSha256"]+".zip")
        run = dict(id=234,event="pull_request",status="completed",conclusion="success",run_attempt=1,
                   repository=repo,head_repository=repo,head_sha=ci["sourceCommit"],path=".github/workflows/ci.yml",
                   pull_requests=[dict(number=ci["pullRequest"],head=dict(sha=ci["sourceCommit"]))])
        obj = dict(id=234,expired=False,workflow_run=dict(id=234,head_sha=ci["sourceCommit"]),
                   name=ci["artifactPrefix"]+"-234",digest="sha256:"+ci["zipSha256"])
        def api(path,output=None):
            if output:
                output.write(archive.read_bytes())
            elif "/commits/" in path:
                return dict(sha=path.rsplit("/",1)[1],tree=dict(sha=ci["sourceTree"]),parents=[dict(sha=ci["sourceCommit"])])
            else:
                return run if "/runs/" in path else obj
        dest = self.root/"trasporto"
        dest.mkdir()
        args = (policy,"udp",234,234,ci["pullRequest"],ci["sourceCommit"],dest)
        with patch.object(aggiorna.transport,"github",side_effect=api):
            receipt = aggiorna.acquire(*args)
        with patch.object(aggiorna.transport,"github",side_effect=AssertionError("offline")):
            self.assertEqual(aggiorna.acquire(*args),receipt)
        target = self.root/"profilo"
        target.write_bytes(kit.encode(policy))
        folder = self.root/"output"
        cmd = ["prepara",str(target),str(receipt),str(folder),"--sha256",store.sha(receipt),
               "--firma",str(self.root/"custode"),"--schema-invariato"]
        with patch.object(aggiorna,"signing",return_value=signer):
            self.assertEqual(aggiorna.main(cmd),0)
            self.assertEqual(aggiorna.main(cmd),0)
            self.assertEqual(kit.read(folder/"candidato.json")["ci"],ci)
            self.assertEqual(kit.read(folder/"aggiornamento.json"),result)
            request = kit.read(folder/"richiesta-firma.json")
            self.assertEqual(request["profileSha256"],kit.contract.digest(result))
            self.assertNotIn("privateKey",request)
            archive.write_bytes(b"corrotto")
            self.assertEqual(aggiorna.main(cmd),2)
