"""Offline boundary vectors. No network or durable writes."""

from . import H, digest, fields, identifier, require, uuid
from .selection import TRIPLE, instant

READERS = {"INGESTION_RUNTIME", "UDP"}
PINS = ("scope", "bundleHash", "onboardingVersionId", "configRevision", "configurationHash",
        "generation", "authorityPolicyRef", "changeRepresentationProfile")


def candidate(envelope, runtime, approved_hash, now):
    fields(envelope, "publication mapping evidence")
    publication, mapping, evidence = (envelope[k] for k in ("publication", "mapping", "evidence"))
    fields(evidence, "contracts sourceSchemaRef model manifest receiptRef thsApproval "
           "nativeDecision attestations " + " ".join(PINS))
    frozen = {k: v for k, v in evidence.items() if k != "attestations"}
    require(publication == runtime["bundle"] and H(dict(publication=runtime["bundle"],
            mapping=mapping, evidence=frozen)) == digest(approved_hash), "CANDIDATE_HASH")
    require(mapping["contract"] == TRIPLE[1] and evidence["contracts"] == TRIPLE
            and H({k: v for k, v in mapping.items() if k != "bundleHash"}) == mapping["bundleHash"]
            and all(mapping[k] == evidence[k] for k in PINS), "BUNDLE")
    model, manifest = evidence["model"], evidence["manifest"]
    require(model["catalog"] == {"version": manifest["version"], "hash": H(manifest),
                                "publicationSetId": manifest["publicationSetId"]}
            and model["contract"] == TRIPLE[0] and model["tenant"] == mapping["scope"]["tenant"]
            and model["source"]["sourceId"] == mapping["scope"]["sourceId"]
            == publication["source"]["sourceId"]
            and len(publication["objectTypes"]) == 1
            and publication["objectTypes"][0]["typeCode"] == mapping["scope"]["typeCode"]
            and mapping["source"]["sourceSchemaRef"] == evidence["sourceSchemaRef"], "SCOPE")
    ths, native = evidence["thsApproval"], evidence["nativeDecision"]
    fields(native, "decisionId decision challengeId onboardingVersionId configRevision configurationHash")
    if mapping["source"]["mode"] == "CSV":
        fields(ths, "channel decisionId configurationHash receiptRef")
        require(ths["decisionId"] == native["decisionId"]
                and ths["configurationHash"] == evidence["configurationHash"], "CSV_APPROVAL")
    else:
        fields(ths, "channel decisionId version configurationHash receiptRef")
        require(mapping["source"]["mode"] == "SCHEMA" and type(ths["version"]) is int
                and 0 < ths["version"] < 2**31 and digest(ths["configurationHash"]), "API_APPROVAL")
    require(ths["channel"] == "THS" and native["decision"] == "APPROVE"
            and uuid(native["challengeId"]) and uuid(native["decisionId"])
            and ths["receiptRef"] == evidence["receiptRef"] == mapping["model"]["approval"]["receiptRef"]
            == "ths:row-model:" + uuid(ths["decisionId"])
            and all(native[k] == mapping[k] for k in
                    ("configurationHash", "configRevision", "onboardingVersionId")), "THS")
    proofs = evidence["attestations"]
    require(len(proofs) == 2 and {p["consumer"] for p in proofs} == READERS
            and len({identifier(p["attestationRef"]) for p in proofs}) == 2, "READERS")
    for p in proofs:
        fields(p, "consumer attestationRef configurationHash configRevision bundleHash compatible expiresAt")
        require(p["compatible"] is True and instant(p["expiresAt"]) > instant(now)
                and all(p[k] == mapping[k] for k in ("configurationHash", "configRevision", "bundleHash")),
                "ATTESTATION")


class Withdrawals:
    """Synthetic model of per-recipient commits and independent authority cursors."""

    def __init__(self):
        self.cursor = {}
        self.events = {}
        self.commits = {}
        self.denied = set()
        self.blocked = set()
        self.acks = set()

    def deliver(self, body, recipient, channel, sequence, version, now, crash=False):
        fields(body, "eventId tenant sourceId bundleRef sourceSequence version effectiveAt")
        uuid(body["eventId"])
        uuid(body["version"])
        source = (identifier(body["tenant"]), identifier(body["sourceId"]))
        key = (recipient, body["eventId"])
        scope = (recipient, *source)
        previously_blocked = scope in self.blocked
        self.blocked.add(scope)
        require(recipient in READERS and channel["producer"] == "onboarding"
                and channel["recipient"] == recipient and channel["via"] == "private-gateway"
                and channel["mtls"] is True and channel["authorized"] is True
                and (channel["tenant"], channel["sourceId"]) == source
                and instant(body["effectiveAt"]) <= instant(now) < instant(channel["expiresAt"]), "CHANNEL")
        authority = (channel["producer"], *scope)
        require(self.events.get(body["eventId"], H(body)) == H(body), "EVENT_CONFLICT")
        require(type(sequence) is int and type(version) is int, "COUNTERS")
        duplicate = key in self.commits
        if duplicate:
            original, seq, ver, receipt = self.commits[key]
            require((original, seq, ver) == (H(body), sequence, version), "CONFLICT")
        else:
            last, seq, ver = self.cursor.get(authority, (0, 0, 0))
            require(all(type(n) is int for n in (body["sourceSequence"], sequence, version))
                    and body["sourceSequence"] == last + 1 and sequence == seq + 1 and version > ver,
                    "CONTINUITY")
            if crash:
                raise ValueError("BEFORE_COMMIT")
            receipt = H([recipient, body["eventId"], H(body)])
            self.denied.add((*scope, identifier(body["bundleRef"])))
            self.events[body["eventId"]] = H(body)
            self.commits[key] = (H(body), sequence, version, receipt)
            self.cursor[authority] = (last + 1, sequence, version)
            self.blocked.discard(scope)
        if duplicate and not previously_blocked:
            self.blocked.discard(scope)
        return dict(eventId=body["eventId"], bodyHash=H(body), receiptRef=receipt, duplicate=duplicate)

    def acknowledge(self, body, recipient, ack):
        fields(ack, "eventId bodyHash receiptRef duplicate")
        key = (recipient, body["eventId"])
        require(key in self.commits and ack["eventId"] == key[1]
                and ack["bodyHash"] == H(body) == self.commits[key][0]
                and ack["receiptRef"] == self.commits[key][3] and type(ack["duplicate"]) is bool, "ACK")
        self.acks.add(key)
        return all((reader, key[1]) in self.acks and self.commits[reader, key[1]][0] == H(body)
                   for reader in READERS)
