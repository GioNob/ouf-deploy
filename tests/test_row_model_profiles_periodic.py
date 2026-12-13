import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta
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
    for row in frozen[:20] + [r for r in frozen if r["uri"].startswith("/api/internal/v2/")
                              or r["uri"] in ("/api/internal/v1/lake/objects",
                                             "/api/internal/v1/handoffs/{handoffId}",
                                             "/api/internal/v1/handoff-outcomes")]:
        routes.append(dict(row, private=True, tls=True, mtls=True, retries=0, noStore=True, redirects=False))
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
        for row in channels(overlay) + frozen[:20]:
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


def synthetic_exchange(round_no=None, *, reuse=(), step=60, regression=None, synthetic_pins=()):
    v = load(C8)["vectors"]

    # Keep C8 shapes, but generate independent identities and recompute all downstream hashes.
    def instance(key):
        return 1 if key in reuse else round_no

    def replace(old, new):
        nonlocal v
        v = json.loads(json.dumps(v).replace(old, new))

    if round_no:
        first_request = v["first"]["request"]
        replace(v["P"]["scope"]["sourceId"], f"source-{instance('sourceId')}")
        for key in ("publicationId", "scopeId", "receiptId"):
            old = first_request[key]
            replace(old, str(instance(key) + 1) + old[1:])
        for name in SLOTS:
            for key in ("lotId", "ingestionRunId"):
                old = v[name]["request"]["lot"][key]
                replace(old, str(instance(key) + 1) + old[1:])
        if "publicationChecksum" not in synthetic_pins:
            replace(v["P"]["scope"]["bundleRef"].split(":", 2)[2], H(["publication", round_no]))
        for key in ("candidateHash", "bundleHash", "evidenceHash", "gatewayCertificateSha256"):
            if key not in synthetic_pins:
                old = v["P"][key]
                pin = H("gateway:cert") if key == "gatewayCertificateSha256" else H([key, round_no])
                replace(old[7:], pin[7:])
        replace(v["P"]["onboardingClient"], "ref:onboarding/client")
    slots = []
    first = v["first"]
    t0 = datetime.fromisoformat(first["request"]["dueAt"])

    def at(seconds):
        return (t0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")

    for seq, key in enumerate(SLOTS, 1):
        request = v[key]["request"]
        request["dueAt"] = at((seq - 1) * step)
        if slots:
            request["base"] = slots[-1]["result"]
            request["lot"]["baseVisibleHash"] = request["base"]["visibleHash"]
        command = {"lot": dict(request["lot"])}
        if regression == "bool" and seq == 1:
            command["lot"]["sequenceNo"] = True
        request["commandHash"] = H(command)
        grant = copy.deepcopy(first["grant"]) | request
        if regression == "withdrawal" and seq == 1:
            grant["withdrawalSequence"] = 7
        events = grant["events"]["AUTHORIZATION"]
        if regression == "version" and seq == 2:
            events[0]["version"] = 1
        if regression == "extend" and seq >= 2:
            events.append(dict(events[0], eventId="10000000-0000-4000-8000-000000000008",
                               sequence=2, version=12, effectiveAt=at(step)))
            v["deny"].update(sequence=3, version=13)
        outcome = H(["result", round_no, seq])
        if not round_no or f"outcome-{seq}" in synthetic_pins:
            outcome = H(f"outcome-{seq}")
        slots.append(dict(request=request, grant=grant, command=command,
                          O=dict(first["O"], grantHash=H(grant)), A=dict(first["A"], grantHash=H(grant)),
                          result=result(v["Q"], request["lot"], outcome)))
        slots[-1]["A"].update({k: events[-1][k] for k in ("sequence", "version", "effectiveAt")})
    v["deny"].update(grantHash=slots[-1]["A"]["grantHash"], effectiveAt=at(2.75 * step))

    def projections(owner):
        return [dict(receiptRef=H([owner, round_no, n]), lotId=s["result"]["lotId"],
                     ingestionRunId=s["result"]["ingestionRunId"], outcomeHash=s["result"]["outcomeHash"])
                for n, s in enumerate(slots)]

    onboarding, udp = projections("O"), projections("U")
    acks = [dict(onboarding=H(o), udp=H(u)) for o, u in zip(onboarding, udp)]
    return dict(
        gateway=dict(preflightHash=H(v["P"]), requests=[H(s["request"]) for s in slots],
                     grants=[H(s["grant"]) for s in slots], decisions=[[H(s["O"]), H(s["A"])] for s in slots],
                     packHash=H("apkg")),
        onboarding=dict(preflight=v["P"], installed=v["proof"], grants=[s["grant"] for s in slots],
                        commands=[s["command"] for s in slots], outcomeAcks=onboarding,
                        ack=dict(runId=v["receipt"]["runId"], publicationId=v["receipt"]["publicationId"],
                                 positionConfirmed=True)),
        authorization=dict(installed=v["proof"], decisions=[s["A"] for s in slots], deny=v["deny"]),
        ingestion=dict(requests=[s["request"] for s in slots],
                       decisions={p: [s[p] for s in slots] for p in ("O", "A")}, receipt=v["receipt"],
                       checkpoints=[dict(runId=s["request"]["lot"]["ingestionRunId"], fromPage=2*n+1,
                                         throughPage=2*n+2, visibleHash=s["result"]["visibleHash"],
                                         definitiveHash=H(f"definitive:{n}")) for n, s in enumerate(slots)],
                       acks=acks, postVeto=dict(observedUntil=at(5 * step), newRuns=0, newItems=0,
                                               newPromotions=0, newCheckpoints=0, denyHash=H(v["deny"]))),
        udp=dict(installed=dict(query=v["query"], proof=v["proof"], headQuery=v["Q"]),
                 heads=[s["request"]["base"] for s in slots], results=[s["result"] for s in slots],
                 handoffAcks=udp),
        mcp=dict(openBefore="ATTESA_LOTTO", itemsBefore=0, runsBefore=0,
                 states=["TIME_ZERO_COMPLETE", "DELTA_COMPLETE", "DELTA_COMPLETE"],
                 initialReceiptHash=H(v["receipt"])),
    )


def returning(approved):
    state = dict(denials=[H("denial")], acks=[H("ack")], reservations=approved["reservations"])
    previous = {role: dict(image=p["predecessor"], config=p["predecessorConfig"])
                for role, p in approved["images"].items()}
    return dict(startsClosed=True, pending=0, before=state, predecessor=dict(state, images=previous))


def compare_pair(*, reuse=(), synthetic_pins=(), omit=None, mismatch=None, poll_seconds=60):
    approved, observed = static_fixture()
    parameters = observed["parameters"]
    pair = [synthetic_exchange(n, reuse=reuse, synthetic_pins=synthetic_pins) for n in (1, 2)]
    preflights = [data["onboarding"]["preflight"] for data in pair]
    reservations = sorted({p["scope"]["bundleRef"].split(":", 2)[2] for p in preflights})
    approved["reservations"] = parameters["reservations"] = reservations
    parameters["identities"]["gateway"]["certificate"] = preflights[0]["gatewayCertificateSha256"]
    for role, replicas in observed["replicas"].items():
        for row in replicas.values():
            row.update(reservations=reservations, identity=parameters["identities"][role])
    approved["parametersHash"] = H(parameters)
    check_static(approved, H(approved), observed)
    capture = returning(approved)
    acks = {H(d["onboarding"]["ack"]) for d in pair}
    acks.update(pin for d in pair for ack in d["ingestion"]["acks"] for pin in ack.values())
    denials = {H(d["authorization"]["deny"]) for d in pair}
    for state in (capture["before"], capture["predecessor"]):
        state.update(acks=sorted(acks), denials=sorted(denials))
        if omit in state:
            state[omit] = []
        elif omit == "initial":
            state["acks"].remove(H(pair[1]["onboarding"]["ack"]))
        elif omit == "udp":
            state["acks"].remove(pair[1]["ingestion"]["acks"][-1]["udp"])
        elif omit == "veto":
            state["denials"].remove(H(pair[1]["authorization"]["deny"]))
    manifest = dict(kind="isolated-bench", contextHash=H(approved), runs=[], returnHash=H(capture))
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        for n, data in enumerate(pair, 1):
            profile = H(["profile", 1 if "profile" in reuse else n])
            candidate = dict(publicationChecksum=H(["publication", n]), candidateHash=H(["candidateHash", n]),
                             bundleHash=H(["bundleHash", n]), evidenceHash=H(["evidenceHash", n]))
            for key, label in (("publicationChecksum", "native"), ("candidateHash", "candidate"),
                               ("bundleHash", "mapping"), ("evidenceHash", "evidence")):
                if key in synthetic_pins:
                    candidate[key] = H(label)
            if mismatch and n == 2:
                candidate[mismatch] = H("other capture")
            run = dict(runRef=f"ref:round-{n}", sourceProfileHash=profile, artifacts={},
                       candidatePins=candidate, pollIntervalSeconds=poll_seconds)
            manifest["runs"].append(run)
            path = folder / f"round-{n}"
            path.mkdir()
            for owner, payload in data.items():
                origin = f"ref:{owner}-{n}"
                row = dict(kind=manifest["kind"], owner=owner, origin=origin, runRef=run["runRef"],
                           contextHash=H(approved), sourceProfileHash=profile,
                           image=approved["images"][owner]["digest"], data=payload)
                run["artifacts"][owner] = dict(origin=origin, hash=H(row))
                (path / (owner + ".json")).write_text(json.dumps(row), encoding="utf-8")
        (folder / "bench.json").write_text(json.dumps(manifest), encoding="utf-8")
        (folder / "return.json").write_text(json.dumps(capture), encoding="utf-8")
        return compare_bench(folder, approved, H(approved), H(manifest), parameters)


class StaticPeriodic(unittest.TestCase):
    def test_b5_native_constraints(self):
        for suffix, key, value in (
                ("lake/objects", "mtls", False), ("lake/objects", "retries", 5),
                ("lake/objects", "maxRequestBytes", 1), ("lake/objects", "redirects", True),
                ("lake/objects", "noStore", False), ("lake/objects", "query", ["extra"]),
                ("reconcile", "caller", "other"), ("reconcile", "alsoRequire", []),
                ("reconcile", "maxResponseBytes", 1), ("handoff-outcomes", "query", []),
                ("handoff-outcomes", "afterMin", False), ("handoffs/{handoffId}", "selector", ".*"),
                ("withdrawals", "maxResponseBytes", 1), ("withdrawals", "identityKey", "other")):
            approved, observed = static_fixture()
            bundle = observed["bundle"]
            route = next(r for r in bundle["routes"] if r["uri"].endswith(suffix))
            route[key] = value
            approved["bundleCaptureHash"] = H(bundle)
            with self.subTest(route=suffix, key=key), self.assertRaisesRegex(ValueError, "NATIVE_ROUTE"):
                check_static(approved, H(approved), observed)

    def test_b6_mapping_checks(self):
        for owner in ("ingestion", "udp"):
            for missing in ("route", "token"):
                approved, observed = static_fixture()
                scope = f"ouf.{owner}.mapping.check"
                if missing == "route":
                    routes = observed["bundle"]["routes"]
                    routes.remove(next(r for r in routes if r["scope"] == scope))
                    approved["bundleCaptureHash"] = H(observed["bundle"])
                else:
                    identity = observed["parameters"]["identities"]["onboarding"]
                    token = identity["tokens"].pop(scope)
                    for row in observed["replicas"]["onboarding"].values():
                        row["identity"] = identity
                        row["mounts"].pop(token)
                    approved["parametersHash"] = H(observed["parameters"])
                reason = "MISSING_NATIVE_ROUTE" if missing == "route" else "TOKEN_COVERAGE"
                with self.subTest(owner=owner, missing=missing), self.assertRaisesRegex(ValueError, reason):
                    check_static(approved, H(approved), observed)

    def test_b7_protected_volumes_disjoint_from_mounts(self):
        for store in ("journal", "projection"):
            for kind in ("keyFile", "certificateFile", "trust", "token", "peer"):
                approved, observed = static_fixture()
                params = observed["parameters"]
                identity = params["identities"]["onboarding"]
                refs = dict(identity, token=next(iter(identity["tokens"].values())),
                            peer=identity["exchangePeers"]["udp"]["trust"])
                volume = params["stores"][store]
                old, volume["volume"] = volume["volume"], refs[kind]
                for row in observed["replicas"]["ingestion"].values():
                    row["stores"][refs[kind]] = row["stores"].pop(old)
                approved["parametersHash"] = H(params)
                with self.subTest(store=store, kind=kind), self.assertRaisesRegex(ValueError, "CUSTODY"):
                    check_static(approved, H(approved), observed)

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
                suffix = {"exchange": "authorization/ingestion-decision", "periodic": "ingestion/lot-preflights",
                          "RAW": "lake/objects"}[case]
                bundle["routes"].remove(next(r for r in bundle["routes"] if r["uri"].endswith(suffix)))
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
    def test_pair_shape(self):
        self.assertEqual(len(compare_pair()["rounds"]), 2)

    def test_b1_relabelled_synthetic_pins(self):
        pins = ("publicationChecksum", "candidateHash", "bundleHash", "evidenceHash",
                "gatewayCertificateSha256", "outcome-1", "outcome-2", "outcome-3")
        for subset in [pins] + [(pin,) for pin in pins]:
            with self.subTest(pins=subset), self.assertRaisesRegex(ValueError, "SYNTHETIC"):
                compare_pair(synthetic_pins=subset)

    def test_b1_independent_candidate_capture(self):
        for key in ("publicationChecksum", "candidateHash", "bundleHash", "evidenceHash"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "CANDIDATE_PIN"):
                compare_pair(mismatch=key)

    def test_b2_independent_rounds(self):
        for key in ("profile", "sourceId", "publicationId", "lotId", "ingestionRunId"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "REUSE"):
                compare_pair(reuse={key})

    def test_b3_return_covers_both_rounds(self):
        for key in ("acks", "denials", "initial", "udp", "veto"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "RETURN_STATE"):
                compare_pair(omit=key)

    def test_b4_matching_replayed_acks(self):
        data = synthetic_exchange()
        for rows in (data["ingestion"]["acks"], data["onboarding"]["outcomeAcks"], data["udp"]["handoffAcks"]):
            rows[1] = rows[0]
        with self.assertRaisesRegex(ValueError, "ACK"):
            bench_run(data, "test.fetch")

    def test_b4_ack_projection_matches_promoted_lot(self):
        for key in ("lotId", "ingestionRunId", "outcomeHash", "receiptRef"):
            data = synthetic_exchange()
            rows = data["udp"]["handoffAcks"]
            rows[1][key] = rows[0][key]
            data["ingestion"]["acks"][1]["udp"] = H(rows[1])
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "ACK"):
                bench_run(data, "test.fetch")

    def test_b8_approved_interval(self):
        with self.assertRaisesRegex(ValueError, "CADENCE"):
            compare_pair(poll_seconds=120)

    def test_b8_grant_continuity(self):
        bench_run(synthetic_exchange(regression="extend", step=90), "test.fetch", 90)
        for change, step in (("withdrawal", 60), ("version", 60), ("cadence", 1), ("fraction", 60.5)):
            data = synthetic_exchange(regression=change, step=step)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "GRANT|EVENTS|CADENCE"):
                bench_run(data, "test.fetch")

    def test_n1_command_exact_types(self):
        with self.assertRaisesRegex(ValueError, "COMMAND"):
            bench_run(synthetic_exchange(regression="bool"), "test.fetch")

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
