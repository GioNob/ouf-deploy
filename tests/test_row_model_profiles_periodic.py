import copy
import json
import tempfile
import unittest
from pathlib import Path

from tools.row_model_profiles import H, load
from tools.row_model_profiles.periodic import (
    COMMON_BINDINGS, DIRECTORY, EXCHANGE_PEERS, OVERLAY, ROLES, ROLE_BINDINGS, SOURCE_FORMS,
    channels, check_static, rollback,
)
from tools.row_model_profiles.periodic_evidence import C8, SLOTS, bench_run, c8, compare_bench, result
from tools.row_model_profiles.periodic_vertical import compare_indexes, delete_receipt, driver, index
from tools.row_model_profiles.profile import PROFILE, PROFILE_HASH


def static_fixture(enabled=True):
    overlay = load(OVERLAY)
    roles = sorted(ROLES)
    base = load(PROFILE)
    reservations = [H("synthetic-publication")]
    images = {role: dict(revision=f"{number:040x}", digest=H(role), predecessor=H("previous:" + role),
                         predecessorConfig=H("config:" + role))
              for number, role in enumerate(roles, 1)}
    ids = {role: ["ref:" + role + "-1"] for role in roles}
    ids["ingestion"].append("ref:ingestion-2")
    approved = dict(line="ref:synthetic-line", a2Hash=H("opaque synthetic A2"), release=H("release"),
                    profileHash=H(base), overlayHash=H(overlay), images=images, replicaIds=ids,
                    mock=dict(number=7, revision=images["mock"]["revision"],
                              digest=images["mock"]["digest"], profileHash=H("mock-profile")),
                    reservations=reservations, publicManifestHash=H("manifest"), bundleHash=H("apkg"))
    frozen = load(DIRECTORY / "row-model-exchange.json")["channels"]
    routes = []
    for row in frozen[:18] + [r for r in frozen if r["uri"].startswith("/api/internal/v2/")
                              or r["uri"] in ("/api/internal/v1/lake/objects",
                                             "/api/internal/v1/handoffs/{handoffId}",
                                             "/api/internal/v1/handoff-outcomes")]:
        routes.append(dict(row, private=True, tls=True, mtls=True, retries=0))
        if row.get("query") == ["scopeHash"]:
            routes[-1]["query"] = "scopeHash=[0-9a-f]{64}"
    approved["nativeRoutes"] = {}
    for family in sorted(SOURCE_FORMS):
        route = dict(method="POST", uri="/synthetic/" + family, private=True)
        routes.append(route)
        approved["nativeRoutes"][family] = [dict(method="POST", uri=route["uri"], hash=H(route))]
    approved["baseOptions"] = [flag for flag in overlay["gatewayOptions"] if flag != "--include-periodic-lots"]
    legacy = dict(v1=True, csv=True, revocations=True, reconciliation=True, profile=PROFILE_HASH)
    approved["legacyHash"] = H(legacy)
    capture = dict(switches={}, legacy=legacy, m8=dict(batchOptIn=False, dispatchEnabled=False,
                   authorizationRef=None), parameters={}, replicas={}, bundle=dict(
                       artifactHash=approved["bundleHash"], publicManifestHash=approved["publicManifestHash"],
                       options=approved["baseOptions"][:], routes=routes))
    if enabled:
        capture["switches"] = dict.fromkeys(overlay["switches"].values(), True)
        capture["bundle"]["options"].append("--include-periodic-lots")
        for row in channels(overlay):
            routes.append(dict(row, private=True, tls=True, mtls=True, noStore=True,
                               retries=0, redirects=False, query=None))
        roles_config = {role: {key: f"ref:{role}/{key}"
                               for key in (COMMON_BINDINGS + " " + ROLE_BINDINGS.get(role, "")).split()}
                        for role in roles}
        identities = {role: dict(client=f"ref:{role}/client", certificate=H(role + ":cert"),
                                  certificateFile=f"ref:{role}/cert", keyFile=f"ref:{role}/key",
                                  trust=f"ref:{role}/trust", issuer="ref:external-iam/issuer",
                                  realm="ref:external-iam/realm", audience=f"ref:{role}/audience",
                                  tenant="ref:test-tenant", tokens={}, exchangePeers={}) for role in roles}
        for owner, targets in EXCHANGE_PEERS.items():
            for target in targets:
                root = f"ref:{owner}/to-{target}/"
                identities[owner]["exchangePeers"][target] = dict(
                    client=identities[owner]["client"], certificate=H(root + "cert"),
                    certificateFile=root + "cert", keyFile=root + "key", trust=root + "trust",
                    **{k: identities[target][k] for k in ("issuer", "audience", "tenant")})
        fetch = "test.fetch"
        for row in channels(overlay) + frozen[:18]:
            identities[row["caller"]]["tokens"][row["scope"]] = f"ref:token/{row['scope']}"
        for name in ("ouf.onboarding.configuration.read", "ouf.onboarding.mapping-evidence.read", fetch,
                     "datalake.write", "udp.candidate.write", "ouf.udp.lot-outcome.write",
                     "ouf.onboarding.lot-outcome.write"):
            identities["ingestion"]["tokens"][name] = "ref:token/" + name
        stores = {name: dict(volume="ref:" + name, owner="ingestion", durable=True, writer=ids["ingestion"][0])
                  for name in ("journal", "projection")}
        capture["parameters"] = dict(roles=roles_config, identities=identities, fetchScope=fetch,
                                     timeoutMs=dict.fromkeys(roles, 50), quota=dict.fromkeys(roles, 10),
                                     reservations=reservations[:], stores=stores)
        for role, value in identities.items():
            native = dict.fromkeys(overlay["native"].get(role, []), True)
            if role == "udp":
                native.update(base["udpCandidate"])
            mounts = {value[k]: "ro" for k in ("keyFile", "certificateFile", "trust")}
            mounts.update(dict.fromkeys(value["tokens"].values(), "ro"))
            for peer in value["exchangePeers"].values():
                mounts.update({peer[k]: "ro" for k in ("keyFile", "certificateFile", "trust")})
            capture["replicas"][role] = {}
            for replica in ids[role]:
                access = {s["volume"]: "rw" if s["writer"] == replica else "ro" for s in stores.values()
                          if role == "ingestion"}
                capture["replicas"][role][replica] = dict(
                    image=images[role]["digest"], pins={k: approved[k] for k in
                    ("release", "profileHash", "overlayHash")}, reservations=reservations[:],
                    identity=copy.deepcopy(value), mounts=dict(mounts), stores=access,
                    native=dict(native), settingsHash=H(roles_config[role]))
    approved["parametersHash"] = H(capture["parameters"])
    approved["bundleCaptureHash"] = H(capture["bundle"])
    return approved, capture


def synthetic_exchange():
    v = load(C8)["vectors"]
    slots = []
    first = v["first"]
    for seq, key in enumerate(SLOTS, 1):
        request = v[key]["request"]
        grant = first["grant"] | request
        slots.append(dict(request=request, grant=grant, command={"lot": request["lot"]},
                          O=dict(first["O"], grantHash=H(grant)), A=dict(first["A"], grantHash=H(grant)),
                          result=result(v["Q"], request["lot"], H(f"outcome-{seq}"))))
    acks = [dict(onboarding=H(f"O-{seq}"), udp=H(f"U-{seq}")) for seq in range(3)]
    return dict(
        gateway=dict(preflightHash=H(v["P"]), requests=[H(s["request"]) for s in slots],
                     grants=[H(s["grant"]) for s in slots], decisions=[[H(s["O"]), H(s["A"])] for s in slots],
                     packHash=H("apkg")),
        onboarding=dict(preflight=v["P"], installed=v["proof"], grants=[s["grant"] for s in slots],
                        commands=[s["command"] for s in slots], outcomeAcks=[a["onboarding"] for a in acks],
                        ack=dict(runId=v["receipt"]["runId"], publicationId=v["receipt"]["publicationId"],
                                 positionConfirmed=True)),
        authorization=dict(installed=v["proof"], decisions=[s["A"] for s in slots], deny=v["deny"]),
        ingestion=dict(requests=[s["request"] for s in slots],
                       decisions={p: [s[p] for s in slots] for p in ("O", "A")}, receipt=v["receipt"],
                       checkpoints=[dict(runId=s["request"]["lot"]["ingestionRunId"], fromPage=2*n+1,
                                         throughPage=2*n+2, visibleHash=s["result"]["visibleHash"],
                                         definitiveHash=H(f"definitive:{n}")) for n, s in enumerate(slots)],
                       acks=acks, postVeto=dict(observedUntil="2026-01-15T09:05:00Z", newRuns=0, newItems=0,
                                               newPromotions=0, newCheckpoints=0, denyHash=H(v["deny"]))),
        udp=dict(installed=dict(query=v["query"], proof=v["proof"], headQuery=v["Q"]),
                 heads=[s["request"]["base"] for s in slots], results=[s["result"] for s in slots],
                 handoffAcks=[a["udp"] for a in acks]),
        mcp=dict(openBefore="ATTESA_LOTTO", itemsBefore=0, runsBefore=0,
                 states=["TIME_ZERO_COMPLETE", "DELTA_COMPLETE", "DELTA_COMPLETE"],
                 initialReceiptHash=H(v["receipt"])),
    )


def returning(approved):
    state = dict(denials=[H("denial")], acks=[H("ack")], reservations=approved["reservations"])
    previous = {role: dict(image=p["predecessor"], config=p["predecessorConfig"])
                for role, p in approved["images"].items()}
    return dict(startsClosed=True, pending=0, before=state, predecessor=dict(state, images=previous))


class StaticPeriodic(unittest.TestCase):
    def test_off_and_no_legacy_drift(self):
        approved, observed = static_fixture(False)
        approved["reservations"] = []
        self.assertEqual(H(load(PROFILE)), PROFILE_HASH)
        self.assertFalse(check_static(approved, H(approved), observed))
        observed["switches"] = dict.fromkeys(load(OVERLAY)["switches"].values(), False)
        self.assertFalse(check_static(approved, H(approved), observed))
        observed["legacy"]["csv"] = False
        with self.assertRaisesRegex(ValueError, "LEGACY_DRIFT"):
            check_static(approved, H(approved), observed)

    def test_partial_switches_and_separation(self):
        approved, observed = static_fixture()
        self.assertTrue(check_static(approved, H(approved), observed))
        for key in list(observed["switches"]):
            modified = copy.deepcopy(observed)
            del modified["switches"][key]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "PARTIAL_SWITCHES"):
                check_static(approved, H(approved), modified)
        observed["m8"]["dispatchEnabled"] = True
        with self.assertRaisesRegex(ValueError, "M8_SEPARATE"):
            check_static(approved, H(approved), observed)
        observed["switches"]["OUF_PERIODIC_V_QUALIFICATION"] = True
        with self.assertRaisesRegex(ValueError, "V_SEPARATE"):
            check_static(approved, H(approved), observed)

    def test_bundle_incomplete(self):
        for case in ("flag", "exchange", "periodic", "RAW", "public"):
            approved, observed = static_fixture()
            bundle = observed["bundle"]
            if case == "flag":
                bundle["options"].remove("--include-row-model-exchange")
            elif case == "public":
                bundle["publicManifestHash"] = H("drift")
            else:
                del bundle["routes"][{"exchange": 17, "periodic": -1, "RAW": 20}[case]]
            approved["bundleCaptureHash"] = H(bundle)
            with self.subTest(case=case), self.assertRaises((ValueError, KeyError)):
                check_static(approved, H(approved), observed)

    def test_replicas_roles_and_custody(self):
        for case in ("pin", "reservations", "certificate", "peer", "writable-key", "writer", "owner", "flyway",
                     "empty", "ephemeral", "native"):
            approved, observed = static_fixture()
            replicas = observed["replicas"]
            row = replicas["ingestion"]["ref:ingestion-2"]
            if case == "pin":
                row["pins"]["release"] = H("foreign")
            elif case == "reservations":
                row["reservations"].clear()
            elif case == "certificate":
                row["identity"]["certificate"] = observed["parameters"]["identities"]["onboarding"]["certificate"]
            elif case == "peer":
                value = observed["parameters"]["identities"]["onboarding"]["exchangePeers"]
                value["udp"]["certificate"] = value["ingestion"]["certificate"]
            elif case == "writable-key":
                row["mounts"][row["identity"]["keyFile"]] = "rw"
            elif case == "writer":
                row["stores"]["ref:journal"] = "rw"
            elif case == "owner":
                replicas["onboarding"]["ref:onboarding-1"]["stores"]["ref:projection"] = "ro"
            elif case == "flyway":
                replicas["udp"]["ref:udp-1"]["native"]["SPRING_FLYWAY_LOCATIONS"] = "classpath:db/migration"
            elif case == "empty":
                observed["parameters"]["roles"]["iam"]["endpoint"] = ""
            elif case == "native":
                del row["native"]["controls"]
            else:
                observed["parameters"]["stores"]["journal"]["durable"] = False
            approved["parametersHash"] = H(observed["parameters"])
            with self.subTest(case=case), self.assertRaises(ValueError):
                check_static(approved, H(approved), observed)

    def test_exact_inventory_and_mock(self):
        approved, observed = static_fixture()
        with self.assertRaisesRegex(ValueError, "INVENTORY_PIN"):
            check_static(approved, H("other inventory"), observed)
        approved["mock"]["number"] = 8
        with self.assertRaisesRegex(ValueError, "MOCK_PIN"):
            check_static(approved, H(approved), observed)

    def test_external_iam_requires_no_local_replica_or_mount(self):
        approved, observed = static_fixture()
        approved["images"]["iam"]["revision"] = "ref:external-iam/approved-peer-profile"
        approved["replicaIds"]["iam"] = []
        observed["replicas"]["iam"] = {}
        parameters = observed["parameters"]
        del parameters["identities"]["iam"]
        parameters["roles"]["iam"] = {"endpoint": "ref:iam/endpoint", "profile": "ref:iam/profile"}
        approved["parametersHash"] = H(parameters)
        self.assertTrue(check_static(approved, H(approved), observed))

    def test_return_requires_drain_and_preserves_receipts(self):
        approved, _ = static_fixture()
        capture = returning(approved)
        rollback(approved, capture)
        with self.assertRaisesRegex(ValueError, "DRAIN_REQUIRED"):
            rollback(approved, dict(capture, pending=1))
        for key in ("denials", "acks", "reservations"):
            previous = dict(capture["predecessor"], **{key: []})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "RETURN_STATE"):
                rollback(approved, dict(capture, predecessor=previous))


class PeriodicEvidence(unittest.TestCase):
    def test_c8_and_receipt(self):
        report = c8()
        self.assertEqual(report["hashes"], 30)
        self.assertEqual(report["receiptHash"], "sha256:a8cbc04dcc7ae24fd553771d3b79b77a2fbbf8b02225f1e0fcf005992b9c7668")
        v = load(C8)
        v["vectors"]["receipt"]["runId"] = v["vectors"]["second"]["request"]["lot"]["ingestionRunId"]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "fixture.json"
            path.write_text(json.dumps(v), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "C8_HASH"):
                c8(path)

    def test_independent_comparison_shape_and_continuity(self):
        data = synthetic_exchange()
        _, slots = bench_run(data, "test.fetch")
        self.assertEqual([slot["sequenceNo"] for slot in slots], [1, 2, 3])
        for case in ("base", "checkpoint", "ack", "deny", "post-veto", "receipt"):
            altered = copy.deepcopy(data)
            if case == "base":
                altered["udp"]["heads"][1] = altered["udp"]["heads"][0]
            elif case == "checkpoint":
                altered["ingestion"]["checkpoints"][1]["fromPage"] = 1
            elif case == "ack":
                altered["udp"]["handoffAcks"][2] = H("lost")
            elif case == "deny":
                altered["authorization"]["deny"]["allowed"] = True
            elif case == "post-veto":
                altered["ingestion"]["postVeto"]["newItems"] = 1
            else:
                altered["mcp"]["initialReceiptHash"] = H("later")
            with self.subTest(case=case), self.assertRaises(ValueError):
                bench_run(altered, "test.fetch")

    def test_synthetic_run_cannot_claim_bench(self):
        approved, _ = static_fixture()
        manifest = {"kind": "synthetic", "contextHash": H("context"), "runs": [],
                    "returnHash": H("return")}
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "bench.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "BENCH_ORIGIN"):
                compare_bench(folder, approved, H(approved), H(manifest), {})
            manifest["kind"] = "isolated-bench"
            (folder / "bench.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "BENCH_ORIGIN"):
                compare_bench(folder, approved, H(approved), H("coordinator pin"), {})

    def test_v_index_and_delete_beta(self):
        events = driver()["events"]
        beta = next(e for e in events if (e["source"], e["action"]) == ("beta", "DELETE"))
        proof = {k: beta[k] for k in ("eventRef", "source", "key", "revision")}
        proof.update(applied=True, proofHash=H("native-proof"))
        delete_receipt(proof)
        with self.assertRaisesRegex(ValueError, "DELETE_BETA"):
            delete_receipt(dict(proof, source="alfa"))
        with self.assertRaises(ValueError):
            delete_receipt({})
        projections = dict(rows=[["\ue000", 2, H("row 1")], ["𐀀", 1, H("row 2")]],
                           tombstones=[["synthetic-2", 2]], measures=[["count", None, 2]],
                           graph=["<urn:s> <urn:p> <urn:o> ."], coverage=[["𐀀", 1, ["b", "a"]]])
        common = H("profile"), "10000000-0000-4000-8000-000000000003", 2, H("base")
        rebuilt = index(*common, "REBUILT", projections)
        reverse = dict(projections, rows=projections["rows"][::-1], coverage=[["𐀀", 1, ["a", "b"]]])
        snapshot = index(*common, "FULL_SNAPSHOT", reverse)
        self.assertEqual(rebuilt["rowsHash"], H(projections["rows"][::-1]))
        compare_indexes(rebuilt, snapshot)
        with self.assertRaisesRegex(ValueError, "V_DIVERGENCE"):
            compare_indexes(rebuilt, dict(snapshot, tombstonesHash=H([])))


if __name__ == "__main__":
    unittest.main()
