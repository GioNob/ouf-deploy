"""Offline export doubles for tasks 31-36. No privileges or site configuration."""

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools.analysis_mandate_deploy import authority_absence as absence, profile as d104
from tools.row_model_profiles import H, ROOT, load
from tools.row_model_profiles import profile, release, selection, exchange
from tools.row_model_profiles.__main__ import integrated, report

NOW = "2026-01-02T00:00:00Z"
LATER = "2026-01-03T00:00:00Z"
ID = "00000000-0000-4000-8000-000000000001"
UNITS_PIN = "sha256:8215edef7b1b9b935974089db657dca9c8f9117bd98ac3c7a715ddad5d45cc08"


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def references(config):
    refs = {group: {k: "ref:" + group + "/" + k for k in keys}
            for group, keys in config["installationRefs"].items()}
    refs["perHost"] = {owner: {k: "ref:" + owner + "/" + k for k in refs["perHost"]}
                       for owner in [*config["bindings"], "vertical", "authorization", "iam"]}
    return refs


def sample():
    manifest = dict(publicationSetId=ID, version="one", valueMaps=[])
    pins = dict(epoch=1, catalogHash=H(manifest), mirrorManifestSha256="a"*64)
    view = dict(catalog=dict(publicationSetId=ID, version="one", hash=H(manifest)), generation="gen1")
    props = dict(code={"enum": ["A", "B"]}, label={"type": "string"})
    schema = dict(schemaVersion="one", projection=dict(document=dict(properties=props)))
    ref = dict(profileId=ID, profileVersion=1, unitRef="collection:0", schemaHash=H(schema))
    source = dict(schema, sourceId="source", mode="SCHEMA", schemaHash=H(schema), unitProfileRef=ref)
    triple = selection.TRIPLE
    rule = dict(tenant="synthetic", contract=triple[0], contracts=triple,
                readers=dict(INGESTION=triple, UDP=triple), sourceId="source",
                schemaVersion="one", schemaHash=H(schema), unitProfileRef=ref,
                policy=dict(identity="key", temporal="none", authority="source",
                            changeRepresentation="snapshot", sync="full"),
                historyAccessible=True, eligibleFrom=NOW, catalogHash=H(manifest),
                plan=dict(leaves=[dict(field="/code", action="INCLUDE", dependsOn=["/label"],
                                       codelist=dict(criterion="PAIR", descriptionField="/label"),
                                       target=dict(propertyIri="urn:code"), evidenceRefs=["proof"]),
                                  dict(field="/label", action="INCLUDE")]))
    pairs = [dict(code=k, description=k.lower()) for k in ("A", "B")]
    pair = dict(view, tenant="synthetic", sourceId="source", unitProfileRef=ref, field="/code",
                descriptionField="/label", profileHash=H(source), authorized=True, propertyIri="urn:code",
                rangeIri="urn:range", branch="b", level="l", edition="one", period="p",
                valueMapRef="mapping", sentinels=[], evidenceRef="proof", pairs=pairs, pairsHash=H(pairs))
    approval = dict(selection=[dict(ruleHash=H(rule), profileHash=H(source),
                                   generation="gen1", pairHashes=[H(pair)])], unitsHash=UNITS_PIN)
    return dict(manifest=manifest, release=pins, profiles=dict(profiles=[rule]), pairs=[[pair]],
                sources=[source], approval32=approval, **{"semantic-view": view})


def envelope(data):
    receipt = "ths:row-model:" + ID
    publication = dict(source=dict(sourceId="source"), objectTypes=[dict(typeCode="T")])
    pins = dict(onboardingVersionId=ID, configRevision=1, configurationHash=H("config"))
    model = dict(tenant="synthetic", source=data["sources"][0], catalog=data["semantic-view"]["catalog"],
                 contract=selection.TRIPLE[0])
    mapping = dict(pins, scope=dict(tenant="synthetic", sourceId="source", typeCode="T"),
                   generation="gen1", authorityPolicyRef="policy", changeRepresentationProfile="snapshot",
                   source=dict(mode="SCHEMA", sourceSchemaRef="schema"), contract=selection.TRIPLE[1],
                   model=dict(approval=dict(receiptRef=receipt)))
    mapping["bundleHash"] = H(mapping)
    evidence = dict({k: mapping[k] for k in exchange.PINS}, contracts=selection.TRIPLE,
                    model=model, manifest=data["manifest"], sourceSchemaRef="schema", receiptRef=receipt,
                    thsApproval=dict(channel="THS", decisionId=ID, receiptRef=receipt,
                                     version=1, configurationHash=H("card")),
                    nativeDecision=dict(pins, challengeId=ID, decisionId=ID, decision="APPROVE"))
    candidate = dict(publication=publication, mapping=mapping, evidence=evidence)
    pin = H(candidate)
    evidence["attestations"] = [dict(consumer=k, compatible=True, expiresAt=LATER,
                                     attestationRef=k, bundleHash=mapping["bundleHash"],
                                     configurationHash=pins["configurationHash"], configRevision=1)
                                for k in sorted(exchange.READERS)]
    return candidate, dict(bundle=publication), pin


def edge(module):
    db = module != "gateway"
    sql = ["synthetic-table"] if db else []
    approved = dict(previous=H(["old", module]), candidate=H(["new", module]),
                    previousConfig=H(["before", module]), candidateConfig=H(["after", module]),
                    database=H(module) if db else None, sql=sql, states=release.plan()["states"][module],
                    migrations=[dict(mode="additive", digest=H("expand"))] if db else [])
    checks = release.SQL_TESTS if db else ["v1", "candidate", "previous-routes", "retry", "denial-persists"]
    proof = dict(approved, module=module, restartImage=approved["previous"],
                 restartConfig=approved["previousConfig"], restartDb=approved["database"],
                 preservedSql=sql, passed=checks, faultsPassed=release.FAILURES, v1=True)
    return dict(approved, ciHash=H(proof)), proof


class Profiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = load(profile.PROFILE)
        self.matrix = self.config["bindings"]
        self.refs = references(self.config)
        self.data = sample()

    def project(self, previous=()):
        d = self.data
        path = self.root / "profiles.json"
        save(path, d["profiles"])
        return selection.project(path, d["sources"], d["approval32"], d["pairs"],
                                 d["semantic-view"], NOW, previous)

    def test_register(self):
        registry = load(ROOT / "contracts/row-model-register.json")
        schema = load(ROOT / "contracts/configuration-register-v1.schema.json")
        self.assertEqual(registry["schema"], schema["properties"]["schema"]["const"])
        required = schema["properties"]["entries"]["items"]["required"]
        self.assertEqual(len({entry["id"] for entry in registry["entries"]}), 5)
        for entry in registry["entries"]:
            self.assertEqual(set(entry), set(required))
            self.assertIs(type(entry["secrets"]), bool)
            self.assertTrue(all(entry[k] for k in required if k != "secrets"))

    def test_hash_and_json(self):
        self.assertEqual(H({"z": [1, True, None], "è": "<&>"}),
                         "sha256:cb1027a6388d9102fac977f5c41bae20c0272c273b3b3c48bfb4c271a69e54fd")
        for raw in ('{"x":0,"x":1}', '0.5', '9007199254740992', 'NaN'):
            (self.root / "bad").write_text(raw)
            self.assertRaises(ValueError, load, self.root / "bad")

    def test_off_and_preserve(self):
        before = {"OUF_SEM_REVIEW_BATCH_ENABLED": "true", "OUF_ING_VERTICAL_ENABLED": "true"}
        delta = profile.render(self.config, self.matrix, self.refs, before, {})
        self.assertEqual(set(delta), set(self.matrix))
        self.assertTrue(all(set(d.values()) == {"false"} for d in delta.values()))
        self.assertNotIn("ouf.ingestion.vertical.enabled", delta["ingestion"])
        self.assertNotIn("OUF_SEM_REVIEW_BATCH_ENABLED", delta["semantic"])
        self.assertEqual(delta["udp"]["ouf.udp.deferred-visibility.enabled"], "false")
        self.assertEqual(self.matrix["semantic"]["ouf.semantic.row-model.remote-enabled"],
                         "OUF_SEM_ROW_MODEL_REMOTE_ENABLED")
        self.assertEqual(self.matrix["onboarding"]["ouf.onboarding.row-model.v2-enabled"],
                         "OUF_ONB_ROW_MODEL_V2_ENABLED")
        self.assertEqual(self.config["gateway.rowModel.catalogMethod"], "POST")
        for key in profile.switches(self.matrix) | {"unknown"}:
            for v in ("TRUE", "true", "0", True, None):
                self.assertRaises(ValueError, profile.off, self.matrix, {}, {key: v})
        self.assertRaises(ValueError, profile.off, self.matrix, before, {"OUF_ING_VERTICAL_ENABLED": "false"})
        for owner in self.matrix:
            bad = deepcopy(self.matrix)
            bad[owner].popitem()
            self.assertRaises(ValueError, profile.render, self.config, bad, self.refs, {}, {})
        self.refs["iam"].pop("issuer")
        self.assertRaises(ValueError, profile.render, self.config, self.matrix, self.refs, {}, {})

    def test_gateway_generation(self):
        row, dual = "OUF_GATEWAY_INCLUDE_ROW_MODEL", "OUF_GATEWAY_INCLUDE_ROW_MODEL_V2"
        bundle = dict(options=["--include-row-model-v2"], privateOnly=True,
                      publicManifestHash=H("public"), grant=False)
        profile.gateway({dual: "true"}, False, bundle, H("public"))
        for bad in ("TRUE", 1, " true"):
            self.assertRaises(ValueError, profile.gateway, {dual: bad}, False, bundle, H("public"))
        for change in (dict(grant=True), dict(publicManifestHash=H("other")), dict(options=[])):
            self.assertRaises(ValueError, profile.gateway, {dual: "true"}, False, bundle | change, H("public"))
        bundle["options"] = ["--include-row-model", "--include-analysis-batch-start"]
        self.assertRaises(ValueError, profile.gateway, {row: "true"}, False, bundle, H("public"))
        profile.gateway({row: "true"}, True, bundle, H("public"))

    def test_projection_and_rejection(self):
        units = self.project()
        self.assertEqual(units[selection.UNITS + "_HASH"], UNITS_PIN)
        ref = self.data["sources"][0]["unitProfileRef"]
        self.assertRaises(ValueError, self.project, {("synthetic", H(ref))})
        for key, value in [("eligibleFrom", LATER), ("historyAccessible", False),
                           ("contract", "ouf.row-model.v3"), ("contracts", selection.TRIPLE[:2]),
                           ("readers", {}), ("schemaHash", H(1)), ("catalogHash", H(2))]:
            self.data = sample()
            self.data["profiles"]["profiles"][0][key] = value
            self.assertRaises(ValueError, self.project)
        self.data = sample()
        self.data["profiles"]["profiles"] *= 2
        self.assertRaises(ValueError, self.project)
        self.data = sample()
        self.data["approval32"]["unitsHash"] = self.data["approval32"]["selection"][0]["ruleHash"]
        self.assertRaises(ValueError, self.project)
        self.data = sample()
        self.data["sources"][0]["unitProfileRef"]["unitRef"] = "table:0"
        self.assertRaises(ValueError, self.project)

    def test_pair(self):
        for change in (dict(authorized=False), dict(descriptionField="/code"), dict(pairsHash=H(1)),
                       dict(generation="old"), dict(profileHash=H(2)), dict(pairs=[], pairsHash=H([]))):
            d = sample()
            self.assertRaises(ValueError, selection.check_pair, d["pairs"][0][0] | change,
                              d["sources"][0], d["semantic-view"], "synthetic")
        self.data["pairs"] = [[]]
        self.data["approval32"]["selection"][0]["pairHashes"] = []
        self.assertRaises(ValueError, self.project)
        self.data = sample()
        p = self.data["pairs"][0][0]
        p["pairs"].pop()
        p["pairsHash"] = H(p["pairs"])
        self.data["approval32"]["selection"][0]["pairHashes"] = [H(p)]
        self.assertRaises(ValueError, self.project)

    def test_csv_file_and_rotation(self):
        paths = [self.root / name for name in ("a", "b")]
        rows = {p.name: dict(path=p, version="csv/v1", readOnly=True) for p in paths}
        args = (rows, ["a", "b"], "csv/v1", "apisix/v1")
        key = os.urandom(32)
        for p in paths:
            p.write_bytes(key)
        profile.csv_mounts(*args)
        for bad in (key[:31], key + b"x", os.urandom(32)):
            paths[1].write_bytes(bad)
            self.assertRaises(ValueError, profile.csv_mounts, *args)
        paths[1].unlink()
        os.link(paths[0], paths[1])
        self.assertRaises(ValueError, profile.csv_mounts, *args)
        paths[1].unlink()
        paths[1].write_bytes(key)
        with patch.object(Path, "is_symlink", return_value=True):
            self.assertRaises(ValueError, profile.csv_mounts, *args)
        self.assertRaises(ValueError, profile.csv_mounts, rows, ["a", "b"], "csv/v1", "csv/v1")
        for change in (dict(version="csv/v2"), dict(readOnly=False)):
            rows["b"].update(change)
            self.assertRaises(ValueError, profile.csv_mounts, *args)
            rows["b"].update(version="csv/v1")
        steps = ["stop-sessions", "drain-or-isolate", "retain-previous", "switch-all", "reauthorize",
                 "resume-on-peer", "stop-sessions", "drain-or-isolate", "return-all", "reauthorize",
                 "resume-on-peer", "verify-drain"]
        release.rotation("csv/v1", "csv/v2", steps)
        self.assertRaises(ValueError, release.rotation, "csv/v1", "csv/v2", steps[1:])

    def test_return_and_proof_for_every_edge(self):
        plan = release.plan()
        self.assertFalse(plan["apply"])
        self.assertFalse(plan["rollbackCompatible"])
        self.assertEqual(plan["merge"]["deploy"], [316, 317, "task-37"])
        self.assertEqual(plan["return"][:-2], plan["forward"][::-1])
        for i, module in enumerate(plan["forward"]):
            approved, proof = edge(module)
            release.jump(module, approved, proof)
            for key in ("restartImage", "restartConfig", "restartDb", "preservedSql", "passed", "states"):
                bad = dict(proof, **{key: "wrong"})
                self.assertRaises(ValueError, release.jump, module, dict(approved, ciHash=H(bad)), bad)
            self.assertRaises(ValueError, release.jump, module, approved, {"rollbackCompatible": True})
            applied = plan["forward"][:i]
            self.assertEqual(release.rollback(applied), plan["beforeReturn"] + applied[::-1] + plan["return"][-2:])
        self.assertRaises(ValueError, release.rollback, ["mcp"])

    def test_m8_and_retained(self):
        self.assertEqual(len(d104.mcp({}, False)), 9)
        self.assertFalse(load(ROOT / "profiles/analysis-mandate-d104/references.json")["batchOptIn"])
        env = ["OUF_ANALYSIS_RUN_ENABLED=false"]
        live = {"current": [{"Config": {"Env": env}}]}
        kept = {"old": dict(state="exited", networks=[], restart="no")}
        release.replicas(live, kept, ["current"])
        for name in d104.mcp({}, False):
            env.append(name+"=")
            self.assertRaises(ValueError, release.replicas, live, kept, ["current"])
            env.pop()
        kept["old"]["networks"].append("attached")
        self.assertRaises(ValueError, release.replicas, live, kept, ["current"])
        t2 = {"one": {"dispatchEnabled": False}, "two": {"dispatchEnabled": False}}
        pre = dict(plan=H("plan"), image=H("image"), topology=H(t2), identities=[H("one"), H("two")],
                   checks=["human", "image-governed", "iam", "active-reader", "ths-diff", "mtls",
                           "nft-live", "nft-boot", "sql-writer", "audit", "D080", "listener", "apisix"],
                   mandates=1, batchOptIn=False)
        release.m8("porting", 0, pre, pre, t2)
        for key in pre["checks"]:
            bad = dict(pre, checks=[c for c in pre["checks"] if c != key])
            self.assertRaises(ValueError, release.m8, "porting", 0, bad, bad, t2)
        self.assertRaises(ValueError, release.m8, "porting", 0, pre, dict(pre, image=H(1)), t2)
        self.assertRaises(ValueError, release.m8, "V", 0, pre, pre, t2)
        vertical = dict(pre, checks=pre["checks"] + release.plan()["V"])
        release.m8("V", 1, vertical, vertical, t2)
        t2["two"]["dispatchEnabled"] = True
        bad = dict(pre, topology=H(t2))
        self.assertRaises(ValueError, release.m8, "porting", 0, bad, bad, t2)
        rows = {"node": dict({k: "a"*64 for k in absence.SHA_FIELDS}, authority={}, startupAuthority=False,
                             mcpBatch={"replica": absence.digest([])})}
        approved = dict(nodes={"node": {}}, profileSha256="b"*64)
        receipt = absence.issue(approved, rows, 100)
        delegated = dict(pre, topology=H(rows), plan="sha256:" + receipt["planSha256"])
        proof = (receipt, approved, rows, 101)
        for i in (0, 1):
            release.m8("D129", i, delegated, delegated, {}, proof)
        for line, i in [("porting", 0), ("V", 0), ("D129", 2)]:
            self.assertRaises(ValueError, release.m8, line, i, delegated, delegated, {}, proof)
        self.assertRaises(absence.Denied, release.m8, "D129", 1, delegated, delegated, {},
                          (receipt, approved, rows, 100+absence.TTL))

    def test_frozen_candidate(self):
        c, runtime, pin = envelope(self.data)
        exchange.candidate(c, runtime, pin, NOW)
        self.assertRaises(ValueError, exchange.candidate, c, {"bundle": {}}, pin, NOW)
        self.assertRaises(ValueError, exchange.candidate, c, runtime, pin, LATER)
        c["evidence"]["thsProof"] = {}
        self.assertRaises(ValueError, exchange.candidate, c, runtime, pin, NOW)
        del c["evidence"]["thsProof"]
        c["evidence"]["attestations"].pop()
        self.assertRaises(ValueError, exchange.candidate, c, runtime, pin, NOW)

    def test_withdrawal(self):
        store = exchange.Withdrawals()
        first, second = load(ROOT / "profiles/row-model/withdrawals.json")
        def send(body, target="UDP", crash=False, change=None):
            channel = dict(producer="onboarding", recipient=target, via="private-gateway", mtls=True,
                           authorized=True, tenant=first["tenant"], sourceId=first["sourceId"], expiresAt=LATER)
            n = body["sourceSequence"]
            return store.deliver(body, target, channel | (change or {}), n, n+7, NOW, crash)
        self.assertRaises(ValueError, send, second)
        self.assertRaises(ValueError, send, first, crash=True)
        self.assertFalse(store.commits)
        lost = send(first)
        self.assertRaises(ValueError, send, dict(first, bundleRef="changed"), "INGESTION_RUNTIME")
        self.assertFalse(store.acknowledge(first, "INGESTION_RUNTIME", send(first, "INGESTION_RUNTIME")))
        retry = send(first)
        self.assertTrue(retry["duplicate"])
        self.assertEqual(retry["receiptRef"], lost["receiptRef"])
        self.assertTrue(store.acknowledge(first, "UDP", retry))
        for target in exchange.READERS:
            store.acknowledge(second, target, send(second, target))
        self.assertEqual(len(store.denied), 4)
        self.assertTrue(send(first)["duplicate"])
        self.assertFalse(store.blocked)
        for body in (dict(first, bundleRef="changed"), dict(second, eventId=ID, sourceSequence=1),
                     dict(second, eventId=ID, sourceSequence=4)):
            self.assertRaises(ValueError, send, body)
        for change in (dict(mtls=False), dict(recipient="wrong"), dict(producer="wrong"),
                       dict(via="public"), dict(authorized=False), dict(expiresAt=NOW)):
            self.assertRaises(ValueError, send, first, change=change)
        self.assertTrue(store.blocked)
        self.assertRaises(ValueError, store.acknowledge, second, "UDP", retry)

    def test_p99(self):
        config = load(ROOT / "profiles/row-model/load.json")
        self.assertEqual((config["processes"], config["concurrentUsers"], config["fields"]), (3000, 100, 1000))
        data = dict(controls={k: 1 for k in config["controls"]}, drainMs=100, queuePeak=8,
                    restartMs=5, durationMs=10000,
                    samples=[dict(id=str(n), metric="ack", outcome="completed", ms=n) for n in range(1, 101)]
                    + [dict(id="limit", metric="ack", outcome="429", ms=999)])
        stats = report({k: data for k in config["runs"]})
        self.assertEqual(stats["v2-on"]["ack"]["p99ms"], 99)
        self.assertEqual(stats["v1-off"]["ack"]["counts"]["429"], 1)
        self.assertIsNone(stats["v1-off"]["visibility"]["p99ms"])

    def test_integrated_export_doubles(self):
        d = self.data
        d["candidate"], d["runtime"], pin = envelope(d)
        archive = self.root / "a2.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("fixture", b"fixture")
        a2 = dict(finalRef="a"*40, launcher="b"*40, zipHash="sha256:"+hashlib.sha256(archive.read_bytes()).hexdigest())
        events = [316, 317, "task-37", dict(a2, action="human-A2", result="verified")]
        release.protected(a2, events, archive)
        for bad in (events*2, [316, "apply"]+events[1:], events[:-1]):
            self.assertRaises(ValueError, release.protected, a2, bad, archive)
        order = release.plan()["forward"]
        edges = {}
        for module in order:
            edges[module], d[module+"-ci"] = edge(module)
        params = {}
        for owner, bindings in self.matrix.items():
            for name in bindings.values():
                if name in profile.switches(self.matrix):
                    continue
                value = name
                if name.endswith(("_FILE", "_PATH", ".directory")):
                    value = "/" + name
                if name.endswith(("_URL", "_URI", "_ENDPOINT")):
                    value = "https://" + owner + ".invalid/" + name
                if name.endswith((".poll-ms", ".max-partition-bytes")):
                    value = "1000"
                params[name] = value
        params.update(self.project())
        params["OUF_SEM_ROW_MODEL_TENANT"] = params["OUF_ONB_ROW_MODEL_WORKLOAD_TENANT"] = "synthetic"
        params["OUF_SEM_ROW_MODEL_CLIENT_ID"] = params["OUF_ONB_ROW_MODEL_SEMANTIC_CLIENT"]
        params["OUF_SEM_ROW_MODEL_CATALOG_HASH"] = params["OUF_ANALYSIS_TABLE_CATALOG_HASH"] = H(d["manifest"])
        params["ouf.ingestion.mapping-bundle.publication-checksums"] = H("checksum")
        d["approved"] = dict(planHash=H(release.plan()), profileHash=H(self.config), a2=a2, refs=self.refs,
                             existing={}, publicManifestHash=H("public"), edges=edges, created=NOW, bound=[],
                             catalog=dict(d["semantic-view"], releaseHash=H(d["release"])), candidateHash=pin,
                             checksums=[H("checksum")], observedAt=NOW,
                             selectionHash=H(d["approval32"]), parametersHash=H(params))
        d["observed"] = dict(events=events, order=order, bindings=self.matrix, switches={}, gateway={},
                             delta=profile.render(self.config, self.matrix, self.refs, {}, {}), parameters=params,
                             bundle=dict(options=[], publicManifestHash=H("public"), grant=False, privateOnly=True))
        d["gateway-qualification"] = {
            "off": d["observed"]["bundle"],
            "dual": dict(d["observed"]["bundle"], options=["--include-row-model-v2"]),
            "signed": dict(d["observed"]["bundle"],
                           options=["--include-row-model", "--include-analysis-batch-start"])}
        d["gateway-routes"] = {k: self.config[k] for k in
                               ("routes", "gateway.rowModel.catalogMethod", "catalogBodyBytes", "limits")}
        for name, value in d.items():
            save(self.root / (name+".json"), value)
        integrated(self.root, H(d["approved"]))
        self.assertRaises(ValueError, integrated, self.root, H("wrong"))
        for name in ("OUF_SEM_ROW_MODEL_TENANT", "OUF_ANALYSIS_TABLE_CATALOG_HASH",
                     "ouf.ingestion.mapping-bundle.publication-checksums"):
            save(self.root / "observed.json", dict(d["observed"], parameters=params | {name: "wrong"}))
            self.assertRaises(ValueError, integrated, self.root, H(d["approved"]))
        save(self.root / "observed.json", d["observed"])
        save(self.root / "gateway-routes.json", dict(d["gateway-routes"], catalogBodyBytes=1))
        self.assertRaises(ValueError, integrated, self.root, H(d["approved"]))
        save(self.root / "gateway-routes.json", d["gateway-routes"])
        archive.write_bytes(b"bad")
        self.assertRaises(ValueError, integrated, self.root, H(d["approved"]))
