"""A whole dossier, from an empty folder to OFFLINE MATCH. Nothing is replaced, synthetic values only."""

import contextlib
import hashlib
import io
import unittest
from unittest.mock import patch
import zipfile

from tools.row_model_profiles import H, load
from tools.row_model_profiles import __main__ as command, exchange, profile, release, vectors, visibility
import test_row_model_profiles as base
import test_row_model_profiles_exchange as shared

ORIGIN = "https://semantic.invalid"
UDP, ONB = "OUF_UDP_", "OUF_ONB_ROW_MODEL_"
reference = base.envelope


def envelope(data):
    """The published archive, with the native parts that an installation needs."""
    archive, runtime, _ = reference(data)
    publication, mapping, evidence = (archive[k] for k in ("publication", "mapping", "evidence"))
    proofs = evidence.pop("attestations")
    publication.update(
        extractionProfile=dict(runtime=dict(execution=dict(
            adapterProfileRef="adapter", semanticPublicationSetRef=base.ID,
            sourceSchemaRef="schema", authorityPolicyRef="policy"))),
        dataAccessPolicies=[dict(scope="RELATIONSHIP", target="urn:part", label="OPEN")])
    del mapping["bundleHash"]
    mapping["model"]["catalog"] = evidence["model"]["catalog"]
    mapping.update(nodes=[dict(path=[dict(propertyIri="urn:part")])],
                   include=[dict(target=dict(propertyIri="urn:code"), dataAccessLabel="OPEN")])
    mapping["bundleHash"] = evidence["bundleHash"] = H(mapping)
    pin = H(archive)
    evidence["attestations"] = [dict(p, bundleHash=mapping["bundleHash"]) for p in proofs]
    return archive, runtime, pin


class Complete(unittest.TestCase):
    def setUp(self):
        self.case = base.Profiles("test_register")
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        with patch.object(base, "envelope", envelope):
            self.case.export()
        self.data, self.root = self.case.data, self.case.root
        self.approved, self.settings = self.data["approved"], self.data["visibility"]
        self.channels = load(vectors.DIRECTORY / "row-model-exchange.json")["channels"]
        self.private = [row for row in self.channels if "open-data" not in row["uri"].split("/")
                        and not row["uri"].endswith("/families")]
        self.on = self.settings | {k: "true" for k, v in self.settings.items() if v == "false"}
        self.a2()
        self.edges()
        self.receipts()

    def a2(self):
        path = self.root / "a2.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("synthetic.txt", "synthetic")
        pins = dict(finalRef="a"*40, launcher="b"*40,
                    zipHash="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest())
        self.approved["a2"] = pins
        self.data["observed"]["events"] = [316, 317, "task-37", dict(pins, action="human-A2", result="verified")]

    def edges(self):
        for module in release.plan()["forward"]:
            self.approved["edges"][module], proof = base.edge(module)
            base.save(self.root / (module + "-ci.json"), proof)

    def receipts(self):
        archive = self.data["candidate"]
        frozen, mapping = exchange.preflight(archive), archive["mapping"]
        proofs = {p["consumer"]: p for p in archive["evidence"]["attestations"]}
        job = dict(state="INSTALLED", jobId=base.ID, bundleHash=mapping["bundleHash"],
                   attestationRef=proofs["UDP"]["attestationRef"])
        common = {reader: dict(response=proofs[reader], candidateHash=H(frozen), evidenceHash=H(frozen["evidence"]),
                               checkedAt=base.NOW, imageDigest=self.approved["edges"][module]["candidate"])
                  for reader, module in (("UDP", "udp"), ("INGESTION_RUNTIME", "ingestion"))}
        common["UDP"].update(job=job, materialization=dict(properties=[dict(
            propertyIri="urn:code", accessLabel="OPEN", authorityOrder=["source"], canonicalType="text")]))
        common["INGESTION_RUNTIME"]["grant"] = dict(
            udpJob=job, candidateHash=H(frozen), scope=mapping["scope"], bundleHash=mapping["bundleHash"],
            generation=mapping["generation"], evidenceHash=H(frozen["evidence"]), reserved=True, newPractice=True,
            historyVerified=True, policyVerified=True, expiresAt=base.LATER, attestationExpiresAt=base.LATER)
        self.data["receipts"] = common
        self.approved["ownerPins"] = {reader: H(row) for reader, row in common.items()}

    def qualification(self, package, source="$CSV", drop=()):
        routes, identities, names, _, _, origin = shared.Vectors("test_control").control(source, drop)
        params = self.data["observed"]["parameters"]
        for row in routes["routes"]:
            row["clientId"] = params["OUF_UDP_" + row["producer"] + "_WORKLOAD"]
        for channel, identity in identities.items():
            prefix = "OUF_UDP_" if channel.startswith("ouf.udp.") else "OUF_ING_"
            identity.update(client=params["OUF_UDP_" + identity["client"] + "_WORKLOAD"],
                            issuer=params[prefix + "IAM_ISSUER"], audience=params[prefix + "IAM_AUDIENCE"])
        refs = self.approved["refs"]
        version = refs["semantic"]["csvKeyVersion"]
        phase = dict(environment=self.case.config["udpCandidate"], history=["48|188485382", "49|989364107"],
                     view="ouf_udp.lot_control_ready")
        return dict(
            routes=routes, identities=identities, origin=origin, trustedOrigin=ORIGIN,
            recovery=dict(trusted=True, origin=ORIGIN, cookie="__Host-OUF-SEM-XSRF", header="X-XSRF-TOKEN",
                          cookieHash=H("csrf"), headerHash=H("csrf")),
            udpReplicas=["a", "b"], flyway={k: dict(start=phase, restart=phase) for k in "ab"},
            semanticReplicas=["a", "b"],
            csv={k: dict(version=version, readOnly=True, checkedBeforeFirstPage=True, sameMaterial=True,
                         separateFromStart=True) for k in "ab"},
            rotation=dict(previous="previous", steps=[
                "stop-sessions", "drain-or-isolate", "retain-previous", "switch-all", "reauthorize", "resume-on-peer",
                "stop-sessions", "drain-or-isolate", "return-all", "reauthorize", "resume-on-peer", "verify-drain"]),
            packageHash=H(package))

    def run_dossier(self, values=None, rows=None, open_data=None, **control):
        """The real command on files written again from the start."""
        package = base.bundle(self.private if rows is None else rows)
        if open_data and open_data["switches"]["gateway"]:
            path = open_data["path"]
            package["resources"].append(dict(kind="routes", id="public-open-data", body=dict(
                name="public-open-data", uri=path + "/*", vars=[["uri", "~~", "^" + path + "/x$"]],
                labels={"ouf-exposure": "public", "ouf-file-stem": "dati"})))
        d = self.data
        d["visibility"] = self.settings if values is None else values
        d["exchange-bundle"], d["qualification"] = package, self.qualification(package, **control)
        approved = dict(self.approved, visibilityHash=H(d["visibility"]), qualificationHash=H(d["qualification"]),
                        parametersHash=H(d["observed"]["parameters"]))
        if open_data:
            approved["openData"] = open_data
        for name, value in dict(d, approved=approved).items():
            base.save(self.root / (name + ".json"), value)
        out = io.StringIO()
        with patch("sys.argv", ["x", "integrated", str(self.root), "--approval-hash", H(approved)]), \
                contextlib.redirect_stdout(out):
            try:
                command.main()
            except SystemExit as held:
                return str(held)
        return out.getvalue().strip()

    def test_a_right_dossier_passes(self):
        for source in ("$CSV", "source"):
            for values in (self.settings, self.on):
                self.assertEqual(self.run_dossier(values, source=source), "OFFLINE MATCH / NO APPLY", source)

    def test_a_right_dossier_with_open_data_passes(self):
        example = load(vectors.DIRECTORY / "open-data-settings.example.json")["openData"]
        planned = dict(example, stableRowIds=True,
                       switches=dict(example["switches"], semantic=True, udp=True, gateway=True))
        self.assertEqual(self.run_dossier(self.on, self.channels, planned), "OFFLINE MATCH / NO APPLY")
        self.assertEqual(self.run_dossier(self.on, open_data=example), "OFFLINE MATCH / NO APPLY")

    def test_an_incoherent_dossier_is_held(self):
        udp, onboarding = UDP + "VISIBILITY_ENABLED", ONB + "VISIBILITY_ENABLED"
        passed = "OFFLINE MATCH / NO APPLY"
        for name, value in self.on.items():
            if value == "true":
                held = self.run_dossier(self.on | {name: "false"})
                if name == onboarding:
                    self.assertEqual(held, passed)
                else:
                    self.assertIn(name, held)
        later = {UDP + "PERMITS_NOT_BEFORE": "2026-01-02T00:00:00Z"}
        self.assertIn("PERMITS_NOT_BEFORE_DIFFERENT", self.run_dossier(self.on | later))
        self.assertIn("GATEWAY_BUNDLE_WITHOUT_VISIBILITY: " + udp, self.run_dossier(self.on, self.channels[:43]))
        # The routes file of Onboarding needs the channel only when decisions are sent.
        self.assertEqual(self.run_dossier(drop=("VISIBILITY",)), passed)
        self.assertEqual(self.run_dossier(self.on, drop=("VISIBILITY",)), "HELD / INVALID OR INCOMPLETE INPUT")

    def test_a_client_can_change_while_the_dossier_stays_valid(self):
        params = self.data["observed"]["parameters"]
        original, ingestion, udp = dict(params), "OUF_UDP_INGESTION_WORKLOAD", "ouf.udp.mapping-reader"
        second = {ONB + "INGESTION_NEXT_CLIENT": "ingestion-new", ONB + "UDP_NEXT_CLIENT": "udp-new"}

        def result(changes):
            params.clear()
            params.update(original | changes)
            return self.run_dossier(self.on)

        passed, held = "OFFLINE MATCH / NO APPLY", "HELD / INVALID OR INCOMPLETE INPUT"
        for changes in (dict.fromkeys(second, ""), second, second | {ingestion: "ingestion-new", udp: "udp-new"},
                        {ONB + "INGESTION_CLIENT": "ingestion-new", ONB + "UDP_CLIENT": "udp-new",
                         ingestion: "ingestion-new", udp: "udp-new"}):
            self.assertEqual(result(changes), passed, changes)
        used = [original[k] for k in (ONB + "SEMANTIC_CLIENT", ONB + "WORKLOAD_CLIENT", ONB + "INGESTION_CLIENT",
                                      ONB + "UDP_CLIENT", "OUF_UDP_AUTHORIZATION_WORKLOAD")]
        for name in second:
            for client in used:
                self.assertEqual(result({name: client}), held, (name, client))
        for changes in ({udp: "udp-new"}, {ingestion: "ingestion-new"}, {ONB + "WORKLOAD_CLIENT": "other"},
                        dict.fromkeys(second, "same"), {ONB + "UDP_NEXT_CLIENT": " "}):
            self.assertEqual(result(changes), held, changes)
        del original[udp]
        self.assertEqual(result({}), held)


if __name__ == "__main__":
    unittest.main()
