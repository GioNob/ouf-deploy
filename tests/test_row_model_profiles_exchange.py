"""Decision 40, independent vectors and owner boundary regressions."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from tools.row_model_profiles import H, load
from tools.row_model_profiles import channels, exchange, profile, release, selection, vectors
from tools.row_model_profiles.profile import packaged
from tools.row_model_profiles.measurements import report
from test_row_model_profiles import ID, LATER, NOW, edge, envelope, sample, save


def fixture(name):
    return load(vectors.DIRECTORY / (name + ".json"))


class Vectors(unittest.TestCase):
    def test_independent_pins(self):
        env = vectors.verify()
        self.assertEqual(env[selection.UNITS + "_HASH"], vectors.UNITS_HASH)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in vectors.PINS:
                save(root / (name + ".json"), fixture(name))
            for name in vectors.PINS:
                path = root / (name + ".json")
                save(path, {})
                self.assertRaisesRegex(ValueError, "VECTOR_DRIFT", vectors.verify, root)
                save(path, fixture(name))

    def test_archive_not_install(self):
        archive = fixture("ths-api")
        base = exchange.preflight(archive)
        pins = fixture("row-model-exchange")["preflight"]
        self.assertEqual(H(base), pins["candidateHash"])
        self.assertNotIn("attestations", base["evidence"])
        self.assertIn("attestations", archive["evidence"])
        self.assertRaises(ValueError, exchange.installation, archive, {}, {}, NOW)
        for key in ("configurationHash", "version"):
            broken = deepcopy(archive)
            del broken["evidence"]["thsApproval"][key]
            self.assertRaises(ValueError, exchange.candidate, broken, dict(bundle=archive["publication"]),
                              H(exchange.preflight(broken)), NOW)
        csv, runtime, _ = envelope(sample())
        mapping, evidence = csv["mapping"], csv["evidence"]
        mapping["source"]["mode"] = evidence["model"]["source"]["mode"] = "CSV"
        del mapping["bundleHash"]
        mapping["bundleHash"] = evidence["bundleHash"] = H(mapping)
        for attestation in evidence["attestations"]:
            attestation["bundleHash"] = mapping["bundleHash"]
        ths = evidence["thsApproval"]
        ths["configurationHash"] = evidence["configurationHash"]
        self.assertRaises(ValueError, exchange.candidate, csv, runtime, H(exchange.preflight(csv)), NOW)
        del ths["version"]
        exchange.candidate(csv, runtime, H(exchange.preflight(csv)), NOW)

    def test_pair_context_order_coverage(self):
        d = sample()
        rule, src = d["profiles"]["profiles"][0], d["sources"][0]
        leaf, proof = rule["plan"]["leaves"][0], d["pairs"][0][0]
        args = rule, src, d["semantic-view"], leaf, proof
        selection.check_pair(*args)
        proof["relation"]["values"] = list(reversed(proof["relation"]["values"]))
        proof["relation"]["pairsHash"] = H(proof["relation"]["values"])
        self.assertRaisesRegex(ValueError, "CLASSIFICATION", selection.check_pair, *args)
        src["projection"]["document"]["properties"]["label"]["enum"] = ["a", "b"]
        rule.pop("pairRelations")
        self.assertRaisesRegex(ValueError, "PAIR_REQUIRED", selection.check_pair, *args)

    def test_csv_rows(self):
        d = sample()
        rule, src = d["profiles"]["profiles"][0], d["sources"][0]
        src["mode"] = "CSV"
        leaf, proof = rule["plan"]["leaves"][0], d["pairs"][0][0]
        args = rule, src, d["semantic-view"], leaf
        self.assertRaisesRegex(ValueError, "CSV_ROWS", selection.check_pair, *args, proof)
        rows = [dict(ordinal=i, profileHash=H(src), values={"/code": k, "/label": k.lower()})
                for i, k in enumerate("ABA")]
        evidence = rule["evidence"][0]
        evidence["ref"] = H(rows)
        proof["relation"]["evidenceHash"] = H(evidence)
        export = dict(classification=proof, rows=rows, values=[
            dict(code="A", description="a", count=2), dict(code="B", description="b", count=1)])
        selection.check_pair(*args, export)
        export["values"][0]["count"] = 1
        self.assertRaisesRegex(ValueError, "CSV_COUNTS", selection.check_pair, *args, export)
        rows.reverse()
        self.assertRaisesRegex(ValueError, "CSV_ROWS", selection.check_pair, *args, export)

    def test_gateway(self):
        flag = "OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE"
        args = dict(options=["--include-row-model-exchange"], publicManifestHash=H("manifest"),
                    privateOnly=True, grant=False)
        self.assertRaisesRegex(ValueError, "REQUIRES_V2", profile.gateway, {flag: "true"}, False,
                               args, H("manifest"))
        self.assertRaisesRegex(ValueError, "MISSING_EXCHANGE_ROUTE", packaged, dict(resources=[]),
                               fixture("row-model-exchange")["channels"])

    def control(self, source="$CSV", drop=()):
        """A routes file written from the shared schema, as Onboarding reads it."""
        origin = "https://gateway.invalid:9443"
        settings, routes, identities = {}, [], {}
        for prefix, audience in (("OUF_UDP_", "udp"), ("OUF_ING_", "ingestion")):
            settings[prefix+"IAM_ISSUER"], settings[prefix+"IAM_AUDIENCE"] = "https://iam.invalid/realm", audience
        for channel in channels.catalogue(source).values():
            op, producer, recipient = (channel[k] for k in ("operation", "producer", "recipient"))
            if op in drop:
                continue
            settings["OUF_UDP_"+producer+"_WORKLOAD"] = producer
            pair = [producer] if source == "$CSV" else [producer, recipient]
            common = dict(tenant="synthetic", sourceId=source, scope=channel["scope"], sslBundle="-".join(pair),
                          tokenFile="/fixture/"+channel["scope"])
            url = origin+channel["path"]
            extra = dict(lookupUrl=url+"/lookup") if "lookupUrl" in channel["fields"] else {}
            if op == "PREFLIGHT":
                extra = dict(gatewayCertificateSha256=H("gateway"), fetchScope="ouf.object-storage.content.read")
                if source != "$CSV":
                    extra["policyUntil"] = LATER
            routes.append(dict(common, producer=producer, recipient=recipient, operation=op, url=url,
                               clientId=producer, **extra))
            prefix = "OUF_UDP_" if recipient == "UDP" else "OUF_ING_"
            identities[channel["scope"]] = dict(
                common, client=producer, issuer=settings[prefix+"IAM_ISSUER"], audience=settings[prefix+"IAM_AUDIENCE"],
                certificate=H(pair), boundCertificate=H(pair))
        return [dict(routes=routes), identities, settings, "synthetic", "s", origin]

    def test_control(self):
        for source in ("$CSV", "s"):
            args = self.control(source)
            profile.control(*args)
            changed = deepcopy(args)
            route, = [r for r in changed[0]["routes"] if r["operation"] == "PREFLIGHT"]
            if source == "$CSV":
                route["policyUntil"] = LATER
            else:
                del route["policyUntil"]
            self.assertRaises(ValueError, profile.control, *changed)
            for key in ("issuer", "client", "audience", "boundCertificate", "scope", "sslBundle"):
                broken = deepcopy(args)
                next(iter(broken[1].values()))[key] = "wrong"
                self.assertRaises(ValueError, profile.control, *broken)
            for key in ("url", "scope", "clientId", "producer", "operation", "tenant", "sourceId", "tokenFile"):
                for position in range(len(args[0]["routes"])):
                    broken = deepcopy(args)
                    broken[0]["routes"][position][key] = "wrong"
                    self.assertRaises(ValueError, profile.control, *broken)
            doubled = deepcopy(args)
            doubled[0]["routes"].append(doubled[0]["routes"][0])
            self.assertRaisesRegex(ValueError, "CONTROL_ROUTE", profile.control, *doubled)

    def test_control_channels_come_from_the_shared_files(self):
        schema = fixture("row-control-routes.schema")["properties"]["routes"]["items"]
        template, single = channels.catalogue("$CSV"), channels.catalogue("s")
        self.assertEqual(len(template), len(schema["then"]["oneOf"]))
        self.assertEqual({row["operation"] for row in (template | single).values()},
                         set(schema["properties"]["operation"]["enum"]))
        visible = [row for row in template.values() if row["operation"] == "VISIBILITY"]
        self.assertEqual([(row["producer"], row["recipient"], row["scope"]) for row in visible],
                         [("ONBOARDING", "UDP", "ouf.udp.onboarding.visibility.write")])
        self.assertFalse(any(row["operation"] == "VISIBILITY" for row in single.values()))

    def test_control_coverage(self):
        self.control_accepts("$CSV", ("CUSTODY", "VISIBILITY"))
        self.control_accepts("s", ("PREFLIGHT", "INSTALLED", "HEAD", "CUSTODY", "DISTINCT", "DECISION"))
        args = self.control(drop=("VISIBILITY",))
        with self.assertRaisesRegex(ValueError, "COVERAGE"):
            profile.control(*args, visibility=True)
        profile.control(*self.control(), visibility=True)
        # A periodic source needs its five reads together.
        self.assertRaisesRegex(ValueError, "COVERAGE", profile.control, *self.control("s", ("HEAD",)))
        for source, needed in (("$CSV", ("PREFLIGHT", "CHECK", "INSTALL", "HEAD", "WITHDRAW")), ("s", ("CHECK", "INSTALL"))):
            for operation in needed:
                self.assertRaisesRegex(ValueError, "COVERAGE", profile.control, *self.control(source, (operation,)))

    def control_accepts(self, source, drop):
        for count in range(len(drop)+1):
            if source == "$CSV" or count in (0, len(drop)):
                profile.control(*self.control(source, drop[:count]))

    def test_session_and_replicas(self):
        origin = "https://semantic.invalid"
        session = dict(trusted=True, origin=origin, cookie="__Host-OUF-SEM-XSRF", header="X-XSRF-TOKEN",
                       cookieHash=H("csrf"), headerHash=H("csrf"))
        profile.recovery(session, origin)
        for change in (dict(trusted=False), dict(header="X-CSRF-TOKEN"), dict(origin="https://other.invalid"),
                       dict(headerHash=H("wrong"))):
            self.assertRaises(ValueError, profile.recovery, session | change, origin)
        row = dict(version="v2", readOnly=True, checkedBeforeFirstPage=True, sameMaterial=True, separateFromStart=True)
        profile.csv_before_page({"a": row, "b": row}, ["a", "b"], "v2", "start")
        for change in (dict(checkedBeforeFirstPage=False), dict(version="v1"), dict(separateFromStart=False)):
            self.assertRaises(ValueError, profile.csv_before_page, {"a": row, "b": row | change},
                              ["a", "b"], "v2", "start")

    def test_udp(self):
        phase = dict(environment=fixture("profile")["udpCandidate"], history=["48|188485382", "49|989364107"],
                     view="ouf_udp.lot_control_ready")
        snapshots = {k: dict(start=phase, restart=phase) for k in ("a", "b")}
        profile.flyway(snapshots, ["a", "b"])
        for bad in (dict(history=phase["history"][:1]), dict(view=None), dict(environment={})):
            snapshots["b"]["restart"] = phase | bad
            self.assertRaises(ValueError, profile.flyway, snapshots, ["a", "b"])
        approved, proof = edge("udp")
        approved["migrations"].pop()
        self.assertRaisesRegex(ValueError, "UDP_MIGRATION", release.jump, "udp", dict(approved, ciHash=H(proof)), proof)


class Streams(unittest.TestCase):
    def setUp(self):
        w = self.w = fixture("withdrawals")
        self.store = exchange.Withdrawals(w["readerByRecipient"])
        self.d = [r["body"] for r in w["decisions"]]
        self.first, self.second = [r["body"] for r in w["withdrawals"]]
        self.clock = w["clock"]

    def head(self, n):
        self.store.observe_head(self.first["tenant"], self.first["sourceId"], n)

    def send(self, body, target="UDP", crash=False, **change):
        channel = dict(producer=body.get("producer", "ONBOARDING"), recipient=target, via="private-gateway",
                       mtls=True, authorized=True, tenant=body["tenant"], sourceId=body["sourceId"], expiresAt=LATER)
        return self.store.deliver(body, target, channel | change, self.clock, crash)

    def test_withdrawal(self):
        self.clock = self.w["withdrawalClock"]
        self.assertRaises(ValueError, self.send, self.second)
        self.assertRaises(ValueError, self.send, self.first, crash=True)
        self.assertFalse(self.store.commits)
        row = self.w["withdrawals"][0]
        lookup = self.store.lookup(self.first, "UDP", row["lookup"])
        self.assertEqual(lookup, row["absent"])
        for status, answer in ((404, lookup), (200, {}), (200, dict(lookup, bodyHash=H("wrong")))):
            self.assertRaises(ValueError, self.store.reconcile, self.first, "UDP", status, answer)
            self.assertRaisesRegex(ValueError, "LOOKUP_REQUIRED", self.send, self.first)
        self.assertTrue(self.store.reconcile(self.first, "UDP", 200, lookup))
        lost = self.send(self.first)
        self.store.lost_ack(self.first, "UDP")
        self.assertRaises(ValueError, self.send, self.first)
        self.assertFalse(self.store.acknowledge(self.first, "INGESTION_RUNTIME", self.send(self.first, "INGESTION_RUNTIME")))
        retry = self.store.lookup(self.first, "UDP", row["lookup"])
        self.assertEqual(retry, dict(lost, duplicate=True))
        self.assertTrue(self.store.acknowledge(self.first, "UDP", retry))
        for reader in exchange.READERS:
            self.send(self.second, reader)
        self.assertEqual(len(self.store.denied), 4)
        self.assertTrue(self.send(self.first)["duplicate"])
        self.assertFalse(self.store.gaps)
        for change in (dict(mtls=False), dict(producer="wrong"), dict(via="public"), dict(authorized=False)):
            self.assertRaises(ValueError, self.send, self.first, **change)
        self.assertRaisesRegex(ValueError, "EVENT_CONFLICT", self.send, dict(self.first, bundleRef="other"))
        self.assertTrue(self.store.blocked)
        self.assertRaises(ValueError, self.send, dict(self.second, eventId=ID, sequence=1))
        self.assertRaises(ValueError, self.store.acknowledge, self.second, "UDP", retry)

    def test_readers_and_revocation(self):
        publish, read_i, read_u, revoke, _ = self.d
        self.assertRaises(ValueError, self.send, publish)
        self.head(0)
        for target in exchange.READERS:
            self.send(publish, target)
            self.send(read_u, target)
            self.assertEqual(self.store.allowed(publish, target, self.clock), target == "UDP")
            self.send(read_i, target)
            self.assertTrue(self.store.allowed(publish, target, self.clock))
            self.assertFalse(self.store.allowed(publish, target, publish["freshUntil"]))
        self.clock = self.w["denialClock"]
        for target in exchange.READERS:
            self.send(revoke, target)
            self.assertEqual(self.store.allowed(publish, target, self.clock), target == "UDP")
        self.assertRaises(ValueError, self.send, dict(publish, eventId=ID, sequence=2, freshUntil=LATER))
        self.head(1)
        self.assertFalse(self.store.allowed(publish, "UDP", self.clock))
        self.assertRaises(ValueError, self.head, 0)

    def test_decisions_belong_to_the_role(self):
        self.head(0)
        self.assertEqual([exchange.json.loads(row["scope"])[2] for row in self.d if row["operation"] == "MAPPING_READ"],
                         ["INGESTION_RUNTIME", "UDP", "INGESTION_RUNTIME"])
        old = dict(self.d[2], scope=self.d[2]["scope"].replace('"UDP"', '"synthetic-u"'))
        self.assertRaisesRegex(ValueError, "READ_SCOPE", self.send, old)

    def test_head_and_stream(self):
        self.head(0)
        self.clock = self.d[4]["effectiveAt"]
        self.assertRaisesRegex(ValueError, "NO_CURRENT_BASIS", self.send, self.d[4])
        self.send(self.first)
        self.send(self.d[4])
        self.assertFalse(self.store.allowed(self.d[4], "UDP", self.clock))
        self.assertRaisesRegex(ValueError, "STREAM_CONFLICT", self.send, dict(self.d[4], eventId=ID, sequence=2))

    def test_crisis_supersedes(self):
        self.head(0)
        self.send(self.d[0], "INGESTION_RUNTIME")
        row = self.w["decisions"][1]
        self.assertRaisesRegex(ValueError, "BEFORE_COMMIT", self.send, self.d[1], "INGESTION_RUNTIME", True)
        self.clock = self.w["denialClock"]
        self.assertRaisesRegex(ValueError, "CONTINUITY", self.send, self.d[3], "INGESTION_RUNTIME")
        self.assertFalse(self.store.allowed(self.d[0], "INGESTION_RUNTIME", self.clock))
        self.assertFalse(self.store.reconcile(self.d[1], "INGESTION_RUNTIME", 200, row["absent"]))
        self.assertRaises(ValueError, self.send, self.d[1], "INGESTION_RUNTIME")
        self.assertFalse(self.store.acks)


def samples(processes=100):
    """Deterministic reducer inputs, never a measurement or an owner receipt."""
    result = {}
    for version in ("v1", "v2"):
        run = version + ("-off" if version == "v1" else "-on")
        trace = dict(profile=dict(run="synthetic-"+version, scope="composed", version=version, processes=3000,
                                  users=100, fields=1000, seed=33, rttMs=80, jitterMs=20, warmup=100,
                                  warmupNs=1000000, durationNs=10000000000, drainNs=1000000,
                                  restart="synthetic", database="synthetic-populated"),
                     controls=dict(hardwareRef="fixture", databaseSnapshotRef="seed", pollMs=5, dbCapacityBytes=1024),
                     observations=dict(queuePeak=8, drainQueue=0, restartNs=100, dbUsedBytes=500,
                                       poolCapacity=12, poolPeak=8, contentionTimeouts=1, otherRequestsOk=3,
                                       acks={}, authorized=[]), samples=[])
        for i in range(1, processes+1):
            for seq, metric in enumerate(("status", "page", "decision", "ack", "ack", "visibility")):
                row = dict(process=i, sequence=seq, **{"class": metric}, outcome="ok", elapsedNs=1000000*i)
                key = f"{i}/{seq}"
                if metric == "ack":
                    trace["observations"]["acks"][key] = dict(recipient="UDP" if seq == 4 else "ONBOARDING",
                                                               receiptRef=key, durable=True)
                if metric == "visibility":
                    row.update(pollNs=1000)
                    trace["observations"]["authorized"].append(key)
                trace["samples"].append(row)
        result[run] = trace
    return result


class Measurements(unittest.TestCase):
    def test_p99(self):
        data = samples()
        trace = data["v1-off"]
        trace["samples"][0]["outcome"] = "429"
        stats = report(data)
        self.assertEqual(stats["v2-on"]["ack-UDP"]["p99ms"], 99)
        self.assertEqual(stats["v2-on"]["ack-ONBOARDING"]["p99ms"], 99)
        self.assertEqual(stats["v1-off"]["status"]["counts"]["429"], 1)
        self.assertEqual(stats["v1-off"]["visibility"]["pollP99ms"], 0.001)
        self.assertEqual(stats["v1-off"]["visibility"]["missingProcesses"], 2900)
        data = samples(1)
        del data["v1-off"]["samples"][-1]["pollNs"]
        self.assertIsNone(report(data)["v1-off"]["visibility"]["p99ms"])
        del data["v2-on"]["samples"][0]["elapsedNs"]
        self.assertIsNone(report(data)["v2-on"]["status"]["p99ms"])

    def test_bad_samples(self):
        for change in (lambda d: d["samples"].append(d["samples"][0]),
                       lambda d: d["observations"]["authorized"].clear(),
                       lambda d: d["observations"]["acks"]["1/3"].update(durable=False),
                       lambda d: d["controls"].update(dbCapacityBytes=1),
                       lambda d: d["profile"].update(users=99),
                       lambda d: d["profile"].update(jitterMs=21)):
            data = samples(1)
            change(data["v2-on"])
            self.assertRaises(ValueError, report, data)


def export_fixture(directory):
    """Write a deliberately incomplete synthetic export and complete reducer inputs."""
    from test_row_model_profiles import Profiles
    case = Profiles()
    case.setUp()
    try:
        case.root = Path(directory)
        case.root.mkdir()
        save(case.root / "samples.json", samples(3000))
        return case.export()
    finally:
        case.doCleanups()
