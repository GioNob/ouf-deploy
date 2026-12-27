"""D-213. Synthetic publishers, no engine, network, credentials or live journal."""
import hashlib
import os
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from test_module_release import artifact
from test_mcp_image_swap import bundle
from tools.module_release import bootstrap, contract, frame_spec, generation, install_contract
from tools.row_model_profiles import release
from tools.site_profile import d213


class Generation(unittest.TestCase):
    def test_endpoint(self):
        for url in ("http://iam.example/token", "https://user@iam.example/token", "https://iam.example/?key=x"):
            with self.assertRaises(contract.Held):
                frame_spec.validate_env([dict(name="MCP_OIDC_TOKEN_ENDPOINT", value=url)], mcp_install=True)
        endpoint = [dict(name="MCP_OIDC_TOKEN_ENDPOINT",
                         value="https://iam.example/realms/test/protocol/openid-connect/token")]
        with self.assertRaises(contract.Held):
            frame_spec.validate_env(endpoint)
        frame_spec.validate_env(endpoint, mcp_install=True)

    def test_missing(self):
        with self.assertRaisesRegex(ValueError, "domain"):
            d213.build({}, Path("."), self.root)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.site = example(self.root)
        # Only the privileged SQL allowlist is replaced for the invented SQL.
        self.enterContext(patch.object(bootstrap, "MCP_INVENTORY", hashlib.sha256(
            b"".join(hashlib.sha256(script(i)).digest() for i in range(1, 39))).hexdigest()))

    def build(self):
        staging = Path(self.enterContext(tempfile.TemporaryDirectory()))
        return d213.build(self.site, self.root, staging)

    def complete(self):
        batch = self.build()
        plan = batch["instancePlan"]
        self.site["instanceReceipt"] = peer = dict(plan, planSha256=contract.digest(plan), postgresCid="8"*64,
                                                   system="82", status="READY")
        receipts = self.site["bootstrapReceipts"] = {}
        for i, (name, db) in enumerate(batch["databases"].items(), 1):
            body = bootstrap.proposal(db, peer)
            receipts[name] = dict(body, planSha256=contract.digest(body), status="CREATED",
                                  databaseOid=str(i), roleOid=str(i+10))
        return self.build()

    def test_return(self):
        batch = self.complete()
        observations = return_proof(batch, self.root)
        approved = dict(batchSha256=contract.digest(batch), observations={
            k: contract.digest(v) for k, v in observations.items()})
        release.separate_return(batch, approved, observations)
        self.site.update(approved=approved, returnProof=observations)
        path = self.root / "return.json"
        path.write_text(json.dumps(self.site))
        self.assertEqual(d213.main([str(path), str(self.root / "verified")]), 0)
        semantic = observations["semantic"]
        for section, key, value in (("return", "cid", "0"*64), ("candidate", "container", "other"),
                                    ("receipt", "probe", "PENDING"), ("candidate", "frameSha256", "0"*64)):
            with self.subTest(section=section), patch.dict(semantic[section], {key: value}), self.assertRaises(ValueError):
                approved["observations"]["semantic"] = contract.digest(semantic)
                release.separate_return(batch, approved, observations)
        approved["observations"]["semantic"] = contract.digest(semantic)
        item = observations["ingestion"]
        with patch.dict(item, status="RETRY"), self.assertRaises(TimeoutError):
            release.separate_return(batch, approved, observations)
        for obj, change, reason in (
            (item["return"], dict(database="new_ingestion"), "ritorno"),
            (item["candidate"], dict(binds=[]), "montaggi"),
            (item["receipt"], dict(imageId="sha256:" + "a"*64), "ricevuta"),
            (item["plan"]["review"], dict(user="0"), "piano"),
            (item["plan"]["generation"]["destination"], dict(system="81"), "piano"),
        ):
            with self.subTest(reason=reason), patch.dict(obj, change), self.assertRaisesRegex(ValueError, reason):
                approved["observations"]["ingestion"] = contract.digest(item)
                release.separate_return(batch, approved, observations)

    def test_draft_and_wait(self):
        p = self.build()["modules"]["udp"]
        self.assertIsNone(p["generation"]["bootstrapSha256"])
        with self.assertRaises(contract.Held):
            install_contract.validate(p)
        self.site["instanceReceipt"] = {"status": "RETRY"}
        with self.assertRaises(TimeoutError):
            self.build()

    def test_semantic_r3(self):
        batch = self.complete()
        p = batch["modules"]["semantic"]
        self.assertNotIn("install", p)
        contract.validate(p)
        self.assertEqual(p["oldImage"], self.site["origin"]["modules"]["semantic"]["imageId"])
        self.assertEqual(p["container"], "old-semantic")
        self.assertEqual(p["networks"]["apps"]["ipv4"], "192.0.2.14")
        self.assertNotIn("fingerprintKeyFile", p)
        artifact = batch["inventories"]["semantic"]["artifact"]
        r3 = artifact["r3"]
        self.assertEqual(p["semanticMigrationsSha256"], contract.digest(artifact["migrations"]))
        self.assertEqual(set(p["ci"]), set(contract.CI_COORDINATES))
        self.assertEqual(r3["queue"]["container"], batch["origin"]["sourceCid"])
        self.assertEqual(r3["queue"]["database"], batch["databases"]["semantic"]["source"])
        self.assertEqual(r3["site"]["generation"]["receiptSha256"], contract.digest(batch["receipts"]["semantic"]))
        options = self.site["semanticR3"]
        with patch.dict(options, rowRoles=True), self.assertRaisesRegex(ValueError, "previousRowImage"):
            self.build()
        with patch.dict(options, semanticFrameSha256="bad"), self.assertRaisesRegex(ValueError, "SEMANTIC_GENERATION_PROFILE"):
            self.build()

    def test_retained_identity_is_semantic_only(self):
        for name, row in self.site["modules"].items():
            for key in ("container", "ip"):
                old = self.site["origin"]["modules"][name]
                value = old[key] if name != "semantic" else ("wrong" if key == "container" else "192.0.2.72")
                with self.subTest(name=name, key=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                    self.build()

    def test_command(self):
        self.complete()
        book = {key: dict(path="/opt/r3/" + key, sha256="d"*64)
                for key in ("baseInputs", "baseAuthorization", "authorityProfile", "docker", "systemctl")}
        book["docker"]["socket"] = "unix://" + self.site["dockerSocket"]
        self.site["semanticR3"]["book"] = dict(book, custody="/srv/r3/work", wrapper="/opt/r3/wrapper")
        path = self.root / "site.json"
        path.write_text(json.dumps(self.site))
        out = self.root / "out"
        self.assertEqual(d213.main([str(path), str(out)]), 0)
        batch = d213.load(out / "d213.json")
        if os.name == "posix":
            for entry in [out, *out.rglob("*")]:
                self.assertEqual(entry.stat().st_mode & 0o777, 0o700 if entry.is_dir() else 0o600)
        self.assertEqual(batch["status"], "CREATED")
        for name, p in batch["modules"].items():
            if name == "semantic":
                contract.validate(p)
                self.assertEqual(d213.load(out / "semantic-site-v6.json"),
                                 batch["inventories"][name]["artifact"]["r3"]["site"])
                self.assertEqual(d213.load(out / "semantic-r3.json"), batch["inventories"][name]["artifact"]["r3"])
                self.assertEqual(d213.load(out / "semantic.json"), p)
                continue
            install_contract.validate(p)
            self.assertEqual(d213.load(out / (name + ".json")), p)
            if name == "mcp":
                self.assertEqual(len(list((out / "sql").glob("*.sql"))), 38)
                continue
            raw = (out / (name + ".properties")).read_bytes()
            self.assertNotRegex(raw.decode(), "datasource|password|spring.config|jdbc:")
            mount, = [b for b in p["install"]["binds"] if b["target"] == "/app/config/application.properties"]
            self.assertEqual((mount["mode"], mount["sha256"]), ("ro", d213.sha(raw)))
            for key in ("SPRING_CONFIG_ADDITIONAL_LOCATION", "SPRING_DATASOURCE_URL", "SPRING_FLYWAY_URL"):
                with self.assertRaises(contract.Held):
                    d213.admit(p, {"Env": [key + "=other"]}, "1"*64)
        self.assertEqual([r["version"] for r in batch["inventories"]["udp"]["history"]], ["1", "3.1"])

    def test_drift(self):
        self.complete()
        for obj, key, wrong, reason in [
            (self.site["modules"]["udp"]["ci"], "imageId", "sha256:"+"9"*64, "IMAGE_ID"),
            (self.site["origin"], "paths", ["/srv/new/stato/giornale"], "condiviso"),
            (self.site["instanceReceipt"], "system", "81", "Server"),
            (self.site["bootstrapReceipts"]["udp"], "role", "other", "bootstrap"),
            (self.site["modules"]["udp"], "database", "old_udp", "occupato"),
        ]:
            with self.subTest(key=key), patch.dict(obj, {key: wrong}), self.assertRaisesRegex(ValueError, reason):
                self.build()

    def test_no_extra_configuration(self):
        self.site["modules"]["udp"]["spring.datasource.url"] = "other"
        with self.assertRaisesRegex(ValueError, "configurazione"):
            self.build()

    def test_missing_all(self):
        del self.site["modules"]["mcp"]["port"]
        self.site["secrets"].remove("mcp-client")
        (self.root / "ca.pem").unlink()
        with self.assertRaises(ValueError) as error:
            self.build()
        for word in ("mcp.port", "segreto mcp-client", "file ca.pem", "custode", "PKI"):
            self.assertIn(word, str(error.exception))


def install_plan(p, batch, root):
    """Run the actual planner with synthetic host observations and no secret reader."""
    from tools.module_release import install_operation as install
    name = p["module"]
    db = batch["receipts"][name]
    rt = Mock()
    rt.inspect.return_value = None
    net = dict(NetworkID=db["networkId"], ips=[], aliases=[])
    host = batch["instance"]["container"]
    peer = dict(Id=db["postgresCid"], Name="/" + host, State=dict(Running=True),
                NetworkSettings=dict(Networks={"apps": dict(net, IPAddress="192.0.2.90")}))
    rt.inspect.side_effect = lambda cid, **kw: peer if cid == peer["Id"] else None
    observed = dict(system=db["system"], databaseOid=db["databaseOid"], roleOid=db["roleOid"],
                    exclusive=True, empty=True, marker="module-bootstrap/" + db["planSha256"],
                    extensions=batch["inventories"][name]["initial"])

    def package(profile, archive, **kw):
        return contract.package(dict(profile, inbox=str(root)), archive, **kw)

    def bind(row, roots, **kw):
        return frame_spec.bind_shape(row, roots, kw["profile"]), {k: row[k] for k in row if k == "sha256"}

    with (patch.object(install, "package", package),
          patch.object(install, "network_inventory", return_value={"apps": net}),
          patch.object(install.public_output, "fingerprint", return_value="1"*64),
          patch.object(frame_spec, "bind_facts", bind),
          patch.object(generation.instance, "password", return_value="offline"),
          patch.object(generation, "approved_target", return_value=db),
          patch.object(generation.postgres, "generation_facts", return_value=observed),
          patch.object(generation.bootstrap, "mcp_scripts")):
        result = install.plan(p, rt)
    if result["status"] != "PLANNED":
        raise AssertionError(result)
    return result["plan"]


def return_proof(batch, root):
    stamp = contract.digest
    result = {}
    for i, (name, p) in enumerate(batch["modules"].items(), 1):
        db = batch["receipts"][name]
        history = batch["inventories"][name]
        dest = {k: db[k] for k in ("postgresCid", "system", "database", "role", "databaseOid", "roleOid")}
        dest["bootstrapReceiptSha256"] = stamp(db)
        if name == "semantic":
            site = history["artifact"]["r3"]["site"]
            origin = batch["origin"]
            old = origin["modules"][name]
            pair = dict(mode="new", migrationMode="spring-flyway",
                        origin=dict(database=old["database"], postgresCid=origin["sourceCid"], system=origin["sourceSystem"]),
                        destination=dest, targetFrame=p["semanticFrameSha256"], site=site["generation"])
            image = dict(ci=p["ci"], migrations=history["artifact"]["migrations"])
            result[name] = dict(plan=dict(old=site["originalCid"], successorImage=image, semanticGeneration=pair,
                                          original=dict(image=old["imageId"], configurationSha256=old["configSha256"]),
                                          target=dict(image=p["ci"]["imageId"], configurationSha256=pair["site"]["targetSha256"])),
                                receipt=dict(ingress="VERIFIED", readiness="UP", probe="C_PROBE_PASSED", worker="on"),
                                candidate=dict(destination=dest, cid=str(i)*64, imageId=p["ci"]["imageId"],
                                               networks=p["networks"], container=p["container"], configSha256=pair["site"]["targetSha256"],
                                               frameSha256=pair["targetFrame"], historySha256=stamp(history["history"]),
                                               extensions=history["final"], emptyBefore=True))
            result[name]["return"] = dict(old, cid=site["originalCid"], networks=p["networks"], paths=origin["paths"],
                                          postgresCid=origin["sourceCid"], system=origin["sourceSystem"],
                                          status="READY", probe="C_PROBE_PASSED")
            continue
        plan = install_plan(p, batch, root)
        receipt = dict(status="READY", operation="module-install", cid=str(i)*64, imageId=p["ci"]["imageId"],
                       frameSha256="4"*64, planSha256=stamp(plan), readyHttp=p["readiness"]["acceptStatus"][0])
        candidate = dict(destination=dest, imageId=receipt["imageId"], cid=receipt["cid"],
                         frameSha256=receipt["frameSha256"], configSha256=stamp(p), binds=p["install"]["binds"],
                         historySha256=stamp(history["history"]), extensions=history["final"], emptyBefore=True)
        origin = batch["origin"]
        result[name] = {"plan": plan, "receipt": receipt, "candidate": candidate,
                        "return": dict(origin["modules"][name], paths=origin["paths"], postgresCid=origin["sourceCid"],
                                       system=origin["sourceSystem"], status="READY")}
    return result


@unittest.skipUnless("OUF_SQL_DIRECTORIES" in os.environ, "richiede i cinque inventari SQL")
class RealSql(unittest.TestCase):
    def test_archives(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as staging:
            site = example(Path(folder), json.loads(os.environ["OUF_SQL_DIRECTORIES"]))
            batch = d213.build(site, Path(folder), Path(staging))
            self.assertEqual({name: len(row["history"]) for name, row in batch["inventories"].items()},
                             dict(onboarding=118, udp=87, ingestion=39, semantic=55, mcp=38))


def script(i):
    return f"select {i};".encode()


def example(root, directories=None, *, certificates=False):
    import tarfile
    site = dict(domain="api.city.example", tenant="city", iamHost="iam.city.example", realm="city", iamPort=443,
                audience="services", client="robot", gatewayPort=443, observer="observer", attempts=30,
                root="/srv/new", dockerSocket="/var/run/docker.sock", nsenter="/usr/bin/nsenter",
                files={}, secrets=list(d213.SECRETS), modules={},
                postgres=dict(container="pg-new", volume="vol-new", network="apps", subnet="192.0.2.0/24",
                              memoryMiB=2048, sharedBuffersMiB=512, maxConnections=100),
                origin=dict(sourceCid="a"*64, sourceSystem="81", image="sha256:"+"b"*64, volume="old",
                            networkId="c"*64, paths=["/srv/old"], modules={}))
    for file in d213.PUBLIC:
        (root / file).write_bytes(file.encode())
        site["files"][file] = d213.sha(file.encode())
    for i, (name, (uid, _, _, jar)) in enumerate(d213.MODULES.items(), 1):
        site["origin"]["modules"][name] = dict(container="old-"+name, ip=f"192.0.2.{10+i}", database="old_"+name,
                                               imageId="sha256:"+str(i)*64, configSha256="a"*64, historySha256="b"*64)
        ci = dict(imageName="ouf-"+name, repository="example/"+name, workflow="ci.yml", runId=i,
                  pullRequest=i, runAttempt=1, artifactId=i, artifactPrefix=name, sourceCommit="a"*40, sourceTree="b"*40)
        row = site["modules"][name] = dict(ci=ci, container="new-"+name, ip=f"192.0.2.{20+i}", port=8080,
                                           database="new_"+name, role="app_"+name, memoryMiB=512, tmpMiB=64)
        if jar:
            ci["manifestSchema"] = f"ouf.{name}-tested-image.v1"
            row["maxRamPercentage"] = 70
            body, layer = io.BytesIO(), io.BytesIO()
            with zipfile.ZipFile(body, "w") as archive:
                files = {"migration/V1__init.sql": script(i)}
                if certificates and name == "onboarding":
                    files["migration/V122__certificate_settings.sql"] = script(122)
                if name == "udp":
                    files["lot/V3_1__lot.sql"] = script(7)
                if directories:
                    files = {path.parent.name + "/" + path.name: path.read_bytes()
                             for directory in directories[name] for path in Path(directory).glob("*.sql")}
                if name == "semantic":
                    row.update(container="old-semantic", ip="192.0.2.14")
                    ci.update(repository="example/ouf-semantic-registry", artifactPrefix="semantic-registry-governed-image")
                    first = sorted(files)[0]
                    site["semanticR3"] = dict(originalCid="e"*64, queueRole="queue_reader", rowRoles=False,
                        networks=dict(apps=dict(ipv4=row["ip"], aliases=[row["container"]])),
                        semanticFrameSha256="f"*64, targetSha256="b"*64,
                        predecessorMigrations=[dict(name=Path(first).name, sha256=d213.sha(files[first]))])
                for key, raw in files.items():
                    archive.writestr("BOOT-INF/classes/db/" + key, raw)
            with tarfile.open(fileobj=layer, mode="w") as tar:
                info = tarfile.TarInfo("app/" + jar)
                info.size = body.tell()
                body.seek(0)
                tar.addfile(info, body)
            artifact(dict(ci=ci), root, image_config=dict(User=f"{uid}:{uid}", WorkingDir="/app"),
                     layer=layer.getvalue(), qualifiedInCiOnly=True, targetApplyAuthorized=False,
                     humanBudgetGranted=False, releaseAcceptance=False,
                     flywayMigrations=[dict(name=Path(k).name, sha256=d213.sha(v)) for k, v in files.items()])
        else:
            path = root / "mcp.zip"
            pins = bundle(path)
            ci.update({k: pins[k] for k in ("imageId", "publisherCommit", "sourceCommit", "zipSha256")},
                      tag="ci", sourceBranch="fresh", publisherFormat="acquisition-mcp")
            path.replace(root / (ci["zipSha256"] + ".zip"))
            ci["transportSha256"] = contract.package(dict(ci=ci, inbox=str(root)), transport=True)["transportSha256"]
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("internal/manifest/capabilities.json", b"{}")
                sql = {f"{n:03d}_test.sql": script(n) for n in range(1, 39)}
                if directories:
                    sql = {p.name: p.read_bytes() for p in sorted(Path(directories[name]).glob("*.sql"))}
                for key, raw in sql.items():
                    archive.writestr("internal/adapter/postgres/migrations/" + key, raw)
            row["evidenceSha256"] = d213.sha(path.read_bytes())
            path.replace(root / (row["evidenceSha256"] + ".zip"))
            rows = [dict(version=n, checksum=d213.sha(raw.replace(b"\r\n", b"\n")))
                    for n, raw in enumerate(sql.values(), 1)]
            proof = dict(runId=i, runAttempt=1, imageId=ci["imageId"], evidenceSha256=row["evidenceSha256"],
                         historySha256=contract.digest(rows), targetSchemaSha256="f"*64)
            row["schemaProofSha256"] = contract.digest(proof)
            (root / (row["schemaProofSha256"] + ".json")).write_text(json.dumps(proof))
    return site
