"""Offline boundary vectors. No network or durable writes."""

import json
from datetime import timedelta

from . import H, digest, fields, identifier, require, uuid
from .selection import TRIPLE, instant

READERS = {"INGESTION_RUNTIME", "UDP"}
PINS = ("scope", "bundleHash", "onboardingVersionId", "configRevision", "configurationHash",
        "generation", "authorityPolicyRef", "changeRepresentationProfile")


def preflight(archive):
    fields(archive, "publication mapping evidence")
    frozen = dict(archive["evidence"])
    require("attestations" in frozen, "ARCHIVE")
    del frozen["attestations"]
    return dict(archive, evidence=frozen)


def candidate(envelope, runtime, approved_hash, now):
    fields(envelope, "publication mapping evidence")
    publication, mapping, evidence = (envelope[k] for k in ("publication", "mapping", "evidence"))
    fields(evidence, "contracts sourceSchemaRef model manifest receiptRef thsApproval "
           "nativeDecision attestations " + " ".join(PINS))
    frozen = preflight(envelope)["evidence"]
    require(H(publication) == H(runtime["bundle"]) and H(dict(publication=runtime["bundle"],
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
    require(mapping["source"]["mode"] == model["source"]["mode"]
            and type(mapping["configRevision"]) is int and mapping["configRevision"] > 0
            and digest(mapping["configurationHash"]) and uuid(mapping["onboardingVersionId"])
            and ths["channel"] == "THS" and native["decision"] == "APPROVE"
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


def installation(archive, receipts, approved, now):
    """External pins bind the actual owner responses. An archive alone never suffices."""
    base = preflight(archive)
    publication = base["publication"]
    execution = publication["extractionProfile"]["runtime"]["execution"]
    mapping = base["mapping"]
    require(identifier(execution.get("adapterProfileRef"))
            and execution.get("semanticPublicationSetRef") == mapping["model"]["catalog"]["publicationSetId"]
            and execution.get("sourceSchemaRef") == mapping["source"]["sourceSchemaRef"]
            and execution.get("authorityPolicyRef") == mapping["authorityPolicyRef"], "NATIVE_PINS")
    for node in mapping["nodes"]:
        for hop in node["path"]:
            policies = [p for p in publication["dataAccessPolicies"]
                        if p["scope"] == "RELATIONSHIP" and p["target"] == hop["propertyIri"]]
            require(len(policies) == 1 and policies[0]["label"] in ("OPEN", "ANONYMOUS"), "RELATIONSHIP")
    require(receipts.keys() == approved.keys() == READERS, "RECEIPTS")
    for proof in archive["evidence"]["attestations"]:
        reader = proof["consumer"]
        record = receipts[reader]
        require(H(record) == digest(approved[reader]) and record["response"] == proof
                and record["candidateHash"] == H(base) and record["evidenceHash"] == H(base["evidence"])
                and instant(record["checkedAt"]) <= instant(now) < instant(proof["expiresAt"])
                and digest(record["imageDigest"]), "OWNER_RECEIPT")
    job = receipts["UDP"]["job"]
    require(job["state"] == "INSTALLED" and job["attestationRef"] == receipts["UDP"]["response"]["attestationRef"]
            and job["bundleHash"] == mapping["bundleHash"] and uuid(job["jobId"])
            and receipts["INGESTION_RUNTIME"]["grant"]["udpJob"] == job
            and receipts["INGESTION_RUNTIME"]["grant"]["candidateHash"] == H(base), "UDP_JOB")
    grant = receipts["INGESTION_RUNTIME"]["grant"]
    require(grant["scope"] == mapping["scope"] and grant["bundleHash"] == mapping["bundleHash"]
            and grant["generation"] == mapping["generation"] and grant["evidenceHash"] == H(base["evidence"])
            and all(grant[k] is True for k in ("reserved", "newPractice", "historyVerified", "policyVerified"))
            and instant(now) < instant(grant["expiresAt"]) <= instant(grant["attestationExpiresAt"])
            and all(instant(grant["attestationExpiresAt"]) <= instant(p["expiresAt"])
                    for p in archive["evidence"]["attestations"]), "GRANT")
    rules = receipts["UDP"]["materialization"]["properties"]
    for leaf in mapping["include"]:
        match = [r for r in rules if r["propertyIri"] == leaf["target"]["propertyIri"]]
        require(len(match) == 1 and match[0]["accessLabel"] == leaf["dataAccessLabel"]
                and mapping["scope"]["sourceId"] in match[0]["authorityOrder"]
                and identifier(match[0]["canonicalType"]), "MATERIALIZATION")


COMMON = "eventId tenant sourceId bundleRef sequence version effectiveAt"
DECISION = " producer operation scope authorityVersion decisionRef allowed configRevision freshUntil withdrawalHead"


class Withdrawals:
    """In-memory receiving journals. V61 has no V62 counters."""

    def __init__(self, readers):
        require(readers.keys() == READERS and len(set(readers.values())) == 2, "READERS")
        self.readers = readers.copy()
        self.head, self.prefix, self.streams, self.scope_names = {}, {}, {}, {}
        self.events, self.commits, self.gaps = {}, {}, {}
        self.denied, self.blocked, self.acks = set(), set(), set()
        self.pending, self.uncertain, self.superseded = {}, {}, set()

    def observe_head(self, tenant, source, head):
        key = (tenant, source)
        require(type(head) is int and head >= self.head.get(key, 0), "HEAD")
        self.head[key] = head

    def _stream(self, body, now):
        if "producer" not in body:
            fields(body, COMMON)
            return None
        fields(body, COMMON + DECISION)
        require(type(body["allowed"]) is bool and type(body["withdrawalHead"]) is int
                and body["withdrawalHead"] >= 0 and identifier(body["decisionRef"])
                and all(type(body[k]) is int and body[k] > 0 for k in ("authorityVersion", "configRevision")),
                "DECISION")
        if body["allowed"]:
            require(now < instant(body["freshUntil"]) <= instant(body["effectiveAt"]) + timedelta(days=1),
                    "EXPIRED")
        bundle = body["bundleRef"]
        if body["producer"] == "ONBOARDING":
            require(body["operation"] == "PUBLISH" and body["scope"] == "PUBLISH:" + bundle, "PUBLISH")
            return "*"
        op, ref, reader = json.loads(body["scope"])
        require(body["producer"] == "AUTHORIZATION" and op == body["operation"] == "MAPPING_READ"
                and ref == bundle and reader in self.readers.values(), "READ_SCOPE")
        return reader

    def deliver(self, body, recipient, channel, now, crash=False):
        scope = (recipient, identifier(body["tenant"]), identifier(body["sourceId"]))
        key = (recipient, uuid(body["eventId"]))
        hashed = H(body)
        when = instant(now)
        producer = body.get("producer", "ONBOARDING")
        require(recipient in READERS and channel["producer"] == producer
                and channel["recipient"] == recipient and channel["via"] == "private-gateway"
                and channel["mtls"] is True and channel["authorized"] is True
                and (channel["tenant"], channel["sourceId"]) == scope[1:]
                and instant(body["effectiveAt"]) <= when < instant(channel["expiresAt"]), "CHANNEL")
        if self.events.get(key[1], hashed) != hashed:
            self.blocked.add(scope)
            raise ValueError("EVENT_CONFLICT")
        require(key not in self.pending and key not in self.superseded, "LOOKUP_REQUIRED")
        if key in self.commits:
            return dict(self.commits[key], duplicate=True)
        n = body["sequence"]
        require(type(n) is int and n > 0 and uuid(body["version"]), "SEQUENCE")
        reader = self._stream(body, when)
        bundle = (*scope, identifier(body["bundleRef"]))
        stream = (*scope, producer, body.get("scope"))
        if reader:
            name = (*bundle, producer, reader)
            if self.scope_names.get(name, body["scope"]) != body["scope"]:
                self.blocked.add(scope)
                raise ValueError("SCOPE_DRIFT")
            self.scope_names[name] = body["scope"]
            if producer == "ONBOARDING" and scope[1:] in self.head:
                self.head[scope[1:]] = max(self.head[scope[1:]], body["withdrawalHead"])
        last = self.streams.get(stream)
        previous = last["sequence"] if last else 0
        if (n <= previous or (reader and last and (body["authorityVersion"] <= last["authorityVersion"]
                or instant(body["effectiveAt"]) < instant(last["effectiveAt"])))):
            self.blocked.add(scope)
            raise ValueError("STREAM_CONFLICT")
        self.events[key[1]] = hashed
        if crash:
            self.pending[key] = hashed
            self.uncertain[key] = stream
            if not reader or not body["allowed"]:
                self.gaps[stream] = max(n, self.gaps.get(stream, 0))
            raise ValueError("BEFORE_COMMIT")
        if reader and not body["allowed"]:
            for event in self.pending:
                if event[0] == recipient and self.uncertain.get(event) == stream:
                    self.superseded.add(event)
        if not reader or not body["allowed"]:
            self.denied.add((*bundle, reader or "*"))
        if n != previous + 1:
            self.gaps[stream] = max(n, self.gaps.get(stream, 0))
            raise ValueError("CONTINUITY")
        if reader:
            if body["allowed"]:
                require(scope[1:] in self.head and self.prefix.get(scope, 0) >=
                        max(body["withdrawalHead"], self.head[scope[1:]])
                        and (*bundle, reader) not in self.denied and (*bundle, "*") not in self.denied,
                        "NO_CURRENT_BASIS")
        else:
            self.prefix[scope] = n
        if n >= self.gaps.get(stream, 0):
            self.gaps.pop(stream, None)
        self.streams[stream] = body.copy()
        ack = dict(eventId=key[1], bodyHash=hashed, receiptRef=H([recipient, key[1], hashed]), duplicate=False)
        self.commits[key] = ack
        return ack.copy()

    def allowed(self, body, recipient, now):
        scope = (recipient, body["tenant"], body["sourceId"])
        bundle = (*scope, body["bundleRef"])
        reader = self.readers[recipient]
        if (scope in self.blocked or any(s[:3] == scope for s in self.gaps)
                or scope[1:] not in self.head or self.prefix.get(scope, 0) < self.head[scope[1:]]
                or any((*bundle, k) in self.denied for k in ("*", reader))):
            return False
        active = set()
        for key, row in self.streams.items():
            if key[:3] != scope or "producer" not in row or row["bundleRef"] != body["bundleRef"]:
                continue
            if (row["allowed"] and instant(row["effectiveAt"]) <= instant(now) < instant(row["freshUntil"])
                    and all(row[k] == body[k] for k in ("configRevision", "version"))):
                active.add(self._stream(row, instant(now)))
        return {"*", reader} <= active

    def lost_ack(self, body, recipient):
        key = (recipient, body["eventId"])
        require(key in self.commits and self.commits[key]["bodyHash"] == H(body), "UNCOMMITTED")
        self.pending[key] = H(body)

    def lookup(self, body, recipient, request):
        key = (recipient, body["eventId"])
        hashed = H(body)
        require(request == dict(eventId=key[1], bodyHash=hashed, tenant=body["tenant"], sourceId=body["sourceId"])
                and self.events.get(key[1], hashed) == hashed and self.pending.get(key, hashed) == hashed,
                "LOOKUP_CONFLICT")
        if key in self.commits:
            return dict(self.commits[key], duplicate=True)
        return dict(status="ABSENT", eventId=key[1], bodyHash=hashed)

    def reconcile(self, body, recipient, status, reply):
        key = (recipient, body["eventId"])
        require(status == 200 and key in self.pending and self.pending[key] == H(body)
                and reply == dict(status="ABSENT", eventId=key[1], bodyHash=H(body))
                and key not in self.commits, "NO_REPOST")
        del self.pending[key]
        del self.uncertain[key]
        return key not in self.superseded

    def acknowledge(self, body, recipient, ack):
        fields(ack, "eventId bodyHash receiptRef duplicate")
        key = (recipient, body["eventId"])
        require(key in self.commits and ack["bodyHash"] == H(body) and type(ack["duplicate"]) is bool
                and dict(ack, duplicate=False) == self.commits[key], "ACK")
        self.pending.pop(key, None)
        self.acks.add(key)
        return all((reader, key[1]) in self.acks for reader in READERS)
