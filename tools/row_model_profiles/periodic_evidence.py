"""Compare C8 fixtures and separately pinned captures from an isolated bench."""

import re
from datetime import timedelta

from . import H, digest, fields, identifier, load, require, uuid
from .periodic import DIRECTORY, EXPORTERS, inventory, positive, ref, rollback
from .selection import instant

C8 = DIRECTORY / "periodic-c8.json"
C8_PINS = "sha256:9d7891f69eae42e5eddc83b535e951d5b09a2870a44beff16e186f7ca31c4470"
SLOTS = ("first", "second", "third")
DECISION = "producer recipient grantHash allowed sequence version scope effectiveAt expiresAt"
REQUEST = "publicationId receiptId dueAt scopeId snapshotGeneration lot base commandHash"
LOT = "scope bundleHash revision partitionKey lotId ingestionRunId sequenceNo baseVisibleHash"
PREFLIGHT = ("scope withdrawalSequence expiresAt attestationExpiresAt bundleHash generation reserved "
             "policyVerified historyVerified newPractice candidateHash evidenceHash onboardingClient "
             "gatewayCertificateSha256")


def utc(value):
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z",
                         identifier(value)), "PERIODIC_UTC")
    return instant(value)


def object_id(value):
    require(uuid(value) != "00000000-0000-0000-0000-000000000000", "PERIODIC_UUID")
    return value


def result(query, lot, outcome):
    return dict(query, sequenceNo=lot["sequenceNo"], lotId=lot["lotId"],
                ingestionRunId=lot["ingestionRunId"], outcomeHash=digest(outcome),
                visibleHash=H(["visible", outcome]))


def receipt_ack(receipt, first, checkpoint):
    fields(receipt, "publicationId publicationRef receiptId runId confirmedCheckpointRef "
           "positionConfirmed udpHandoffConfirmed")
    require(all(receipt[key] == first[key] for key in ("publicationId", "receiptId"))
            and receipt["publicationRef"] == first["lot"]["scope"]["bundleRef"]
            and receipt["runId"] == first["lot"]["ingestionRunId"]
            and receipt["confirmedCheckpointRef"] == checkpoint
            and receipt["positionConfirmed"] is True and receipt["udpHandoffConfirmed"] is True,
            "PERIODIC_FIRST_RECEIPT")
    return dict(runId=receipt["runId"], publicationId=receipt["publicationId"], positionConfirmed=True)


def chain(p, query, proof, q, slots, deny, fetch, poll_seconds=None):
    fields(p, PREFLIGHT)
    fields(p["scope"], "tenant sourceId typeCode bundleRef bundleVersion")
    for value in p["scope"].values():
        identifier(value)
    require(p["scope"]["bundleRef"].endswith(":" + digest(p["scope"]["bundleRef"].split(":", 2)[2])),
            "PERIODIC_PUBLICATION_REF")
    for key in ("candidateHash", "evidenceHash", "bundleHash", "gatewayCertificateSha256"):
        digest(p[key])
    require(all(p[k] is True for k in ("reserved", "policyVerified", "historyVerified", "newPractice"))
            and p["expiresAt"] == p["attestationExpiresAt"]
            and type(p["withdrawalSequence"]) is int and p["withdrawalSequence"] >= 0,
            "PERIODIC_PREFLIGHT")
    identifier(p["generation"])
    identifier(p["onboardingClient"])
    fields(query, "tenant sourceId bundleRef candidateHash attestationRef")
    object_id(query["attestationRef"])
    require(query["candidateHash"] == p["candidateHash"]
            and all(query[k] == p["scope"][k] for k in ("tenant", "sourceId", "bundleRef"))
            and proof == dict(query, state="INSTALLED"), "PERIODIC_INSTALLED_PROOF")
    fields(q, "scope partitionKey")
    require(q["scope"] == p["scope"] and identifier(q["partitionKey"]), "PERIODIC_PARTITION")
    require(len(slots) == 3, "PERIODIC_THREE_SLOTS")
    base = dict(q, sequenceNo=0, lotId=None, ingestionRunId=None, outcomeHash=None, visibleHash=None)
    ids, times = set(), []
    withdrawal = p["withdrawalSequence"]
    history = {"ONBOARDING": [], "AUTHORIZATION": []}
    first = slots[0]["request"]
    for seq, slot in enumerate(slots, 1):
        fields(slot, "request command grant O A result")
        request, grant = slot["request"], slot["grant"]
        fields(request, REQUEST)
        lot = request["lot"]
        fields(lot, LOT)
        require(H(request["base"]) == H(base) and lot["baseVisibleHash"] == base["visibleHash"]
                and lot["scope"] == q["scope"] and lot["partitionKey"] == q["partitionKey"]
                and lot["bundleHash"] == p["bundleHash"] and lot["revision"] == first["lot"]["revision"]
                and positive(lot["sequenceNo"]) == positive(request["snapshotGeneration"]) == seq,
                "PERIODIC_CHAIN")
        positive(lot["revision"])
        for key in ("lotId", "ingestionRunId"):
            require(object_id(lot[key]) not in ids, "PERIODIC_DUPLICATE_RUN")
            ids.add(lot[key])
        for key in ("publicationId", "receiptId", "scopeId"):
            require(object_id(request[key]) == first[key], "PERIODIC_SCOPE_DRIFT")
        due = utc(request["dueAt"])
        times.append(due)
        require(H({"lot": lot}) == H(slot["command"]) == request["commandHash"],
                "PERIODIC_COMMAND")
        fields(grant, PREFLIGHT + " " + REQUEST + " attestationRefs udpInstalled events "
               "capabilities sourceCapability lakeCapability listChanges")
        core = {k: v for k, v in p.items() if k != "expiresAt" and k != "withdrawalSequence"}
        require(all(H(grant[k]) == H(v) for k, v in (core | request).items())
                and type(grant["withdrawalSequence"]) is int
                and grant["withdrawalSequence"] >= withdrawal
                and due < utc(grant["expiresAt"]) <= utc(p["attestationExpiresAt"])
                and grant["udpInstalled"] is True and type(grant["listChanges"]) is dict,
                "PERIODIC_GRANT")
        withdrawal = grant["withdrawalSequence"]
        require(grant["attestationRefs"] == {"INGESTION_RUNTIME": "ingestion:" + p["candidateHash"][7:],
                                             "UDP": query["attestationRef"]}
                and grant["sourceCapability"] == fetch and grant["lakeCapability"] == "datalake.write"
                and grant["capabilities"] == ["ouf.onboarding.configuration.read",
                     "ouf.onboarding.mapping-evidence.read", fetch, "datalake.write", "udp.candidate.write",
                     "ouf.udp.lot-outcome.write", "ouf.onboarding.lot-outcome.write"], "PERIODIC_CAPABILITIES")
        fields(grant["events"], "ONBOARDING AUTHORIZATION")
        for key, producer in (("O", "ONBOARDING"), ("A", "AUTHORIZATION")):
            response = slot[key]
            fields(response, DECISION)
            events = grant["events"][producer]
            previous = history[producer]
            require(type(events) is list and events and H(events[:len(previous)]) == H(previous),
                    "PERIODIC_EVENTS")
            history[producer] = events
            version = 0
            event_ids = set()
            for index, event in enumerate(events, 1):
                fields(event, "eventId tenant sourceId sequence version revoked effectiveAt scope")
                require(object_id(event["eventId"]) not in event_ids, "PERIODIC_EVENTS")
                event_ids.add(event["eventId"])
                require(positive(event["sequence"]) == index and positive(event["version"]) > version
                        and type(event["revoked"]) is bool and event["scope"] == q["scope"]
                        and all(event[k] == q["scope"][k] for k in ("tenant", "sourceId")),
                        "PERIODIC_EVENTS")
                version = event["version"]
            head = events[-1]
            expected = dict(producer=producer, recipient="INGESTION_RUNTIME", grantHash=H(grant), allowed=True,
                            scope=q["scope"], expiresAt=grant["expiresAt"],
                            **{k: head[k] for k in ("sequence", "version", "effectiveAt")})
            require(H(response) == H(expected) and head["revoked"] is False
                    and utc(head["effectiveAt"]) <= due
                    and utc(grant["expiresAt"]) <= utc(head["effectiveAt"]) + timedelta(days=1),
                    "PERIODIC_DECISION")
        base = result(q, lot, slot["result"]["outcomeHash"])
        require(H(slot["result"]) == H(base), "PERIODIC_VISIBLE_RESULT")
    step = times[1] - times[0]
    require(step == times[2] - times[1] and not step.microseconds
            and 60 <= step.total_seconds() <= 2678400, "PERIODIC_CADENCE")
    if poll_seconds is not None:
        require(type(poll_seconds) is int and step.total_seconds() == poll_seconds, "PERIODIC_CADENCE")
    fields(deny, DECISION)
    last = slots[-1]["A"]
    require(all(deny[k] == last[k] for k in ("producer", "recipient", "grantHash", "scope"))
            and deny["allowed"] is False and positive(deny["sequence"]) > last["sequence"]
            and positive(deny["version"]) > last["version"]
            and times[2] < utc(deny["effectiveAt"]) < times[2] + step
            and utc(deny["effectiveAt"]) < utc(deny["expiresAt"]), "PERIODIC_VETO")
    return times[2] + 2 * step


def source_pins(p):
    return dict(publicationChecksum=p["scope"]["bundleRef"].split(":", 2)[2],
                candidateHash=p["candidateHash"], bundleHash=p["bundleHash"], evidenceHash=p["evidenceHash"])


def verified_c8(path):
    fixture = load(path)
    fields(fixture, "vectors pins")
    pins, v = fixture["pins"], fixture["vectors"]
    require(H(pins) == C8_PINS and len(pins) == 30, "PERIODIC_C8_PIN")
    fields(v, "P query proof Q first second third deny receipt args")
    first = v["first"]
    expanded = dict(v)
    for seq, name in enumerate(SLOTS, 1):
        request = v[name]["request"]
        grant = first["grant"] | request
        expanded[name] = dict(request=request, command={"lot": request["lot"]}, grant=grant,
                              O=dict(first["O"], grantHash=H(grant)), A=dict(first["A"], grantHash=H(grant)),
                              result=result(v["Q"], request["lot"], H(f"outcome-{seq}")))
    require(H(first) == H(expanded["first"]), "PERIODIC_C8_FIRST")
    for name, pin in pins.items():
        current = expanded
        for key in name.split("."):
            current = current[key]
        require(H(current) == pin, "PERIODIC_C8_HASH")
    slots = [expanded[key] for key in SLOTS]
    chain(v["P"], v["query"], v["proof"], v["Q"], slots, v["deny"], first["grant"]["sourceCapability"])
    first_request = first["request"]
    ack = receipt_ack(v["receipt"], first_request, "api-position:" + first_request["scopeId"] + "/2")
    synthetic = set(source_pins(v["P"]).values())
    synthetic.add(v["P"]["gatewayCertificateSha256"])
    synthetic.update(slot["result"]["outcomeHash"] for slot in slots)
    return {"hashes": len(pins), "receiptHash": H(v["receipt"]), "ackHash": H(ack)}, synthetic


def c8(path=C8):
    return verified_c8(path)[0]


def bench_run(data, fetch, poll_seconds=None):
    """Reconcile artifacts owned by distinct modules, preserving the initial receipt."""
    g, o, a, i, u, m = (data[key] for key in
                       ("gateway", "onboarding", "authorization", "ingestion", "udp", "mcp"))
    fields(g, "preflightHash requests grants decisions packHash")
    fields(o, "preflight installed grants commands ack outcomeAcks")
    fields(a, "installed decisions deny")
    fields(i, "requests decisions receipt checkpoints acks postVeto")
    fields(u, "installed heads results handoffAcks")
    fields(m, "openBefore itemsBefore runsBefore states initialReceiptHash")
    require(o["installed"] == a["installed"] and o["installed"] == u["installed"]["proof"]
            and i["decisions"]["A"] == a["decisions"], "PERIODIC_INDEPENDENT_MATCH")
    slots = []
    for index in range(3):
        slots.append(dict(request=i["requests"][index], command=o["commands"][index],
                          grant=o["grants"][index], O=i["decisions"]["O"][index],
                          A=a["decisions"][index], result=u["results"][index]))
    for rows in (i["requests"], o["commands"], o["grants"], i["decisions"]["O"], a["decisions"],
                 u["heads"], u["results"], i["checkpoints"], i["acks"], o["outcomeAcks"], u["handoffAcks"]):
        require(type(rows) is list and len(rows) == 3, "PERIODIC_THREE_SLOTS")
    require(g["preflightHash"] == H(o["preflight"]) and g["requests"] == [H(s["request"]) for s in slots]
            and g["grants"] == [H(s["grant"]) for s in slots]
            and g["decisions"] == [[H(s["O"]), H(s["A"])] for s in slots]
            and u["heads"] == [s["request"]["base"] for s in slots], "PERIODIC_TRANSPORT_MATCH")
    cutoff = chain(o["preflight"], u["installed"]["query"], u["installed"]["proof"],
                   u["installed"]["headQuery"], slots, a["deny"], fetch, poll_seconds)
    page = 0
    receipts = set()
    acks = zip(i["acks"], o["outcomeAcks"], u["handoffAcks"])
    for slot, checkpoint, (ack, onb_ack, udp_ack) in zip(slots, i["checkpoints"], acks):
        fields(checkpoint, "runId fromPage throughPage visibleHash definitiveHash")
        fields(ack, "onboarding udp")
        request = slot["request"]
        require(checkpoint["runId"] == request["lot"]["ingestionRunId"]
                and checkpoint["visibleHash"] == slot["result"]["visibleHash"]
                and positive(checkpoint["fromPage"]) == page + 1
                and positive(checkpoint["throughPage"]) >= checkpoint["fromPage"]
                and digest(checkpoint["definitiveHash"]),
                "PERIODIC_CHECKPOINT")
        for owner, projection in (("onboarding", onb_ack), ("udp", udp_ack)):
            fields(projection, "receiptRef lotId ingestionRunId outcomeHash")
            require(identifier(projection["receiptRef"]) not in receipts
                    and all(projection[k] == slot["result"][k] for k in ("lotId", "ingestionRunId", "outcomeHash"))
                    and ack[owner] == H(projection), "PERIODIC_OUTCOME_ACK")
            receipts.add(projection["receiptRef"])
        page = checkpoint["throughPage"]
    checkpoint_ref = "api-position:" + i["requests"][0]["scopeId"] + "/" + str(i["checkpoints"][0]["throughPage"])
    require(H(o["ack"]) == H(receipt_ack(i["receipt"], i["requests"][0], checkpoint_ref))
            and m["initialReceiptHash"] == H(i["receipt"]), "PERIODIC_RECEIPT_ACK")
    require(m["openBefore"] == "ATTESA_LOTTO" and H([m["itemsBefore"], m["runsBefore"]]) == H([0, 0])
            and m["states"] == ["TIME_ZERO_COMPLETE", "DELTA_COMPLETE", "DELTA_COMPLETE"],
            "PERIODIC_MCP")
    veto = i["postVeto"]
    fields(veto, "observedUntil newRuns newItems newPromotions newCheckpoints denyHash")
    require(utc(veto["observedUntil"]) > cutoff and veto["denyHash"] == H(a["deny"])
            and H([veto[k] for k in ("newRuns", "newItems", "newPromotions", "newCheckpoints")])
            == H([0, 0, 0, 0]), "PERIODIC_POST_VETO")
    return i["requests"][0]["scopeId"], [
        {"sequenceNo": s["request"]["lot"]["sequenceNo"], "resultRef": H(s["result"]),
         "checkpointRef": H(checkpoint), "ackRef": H(ack)}
        for s, checkpoint, ack in zip(slots, i["checkpoints"], i["acks"])
    ]


def compare_bench(folder, approved, inventory_hash, bench_hash, parameters):
    inventory(approved, inventory_hash)
    _, synthetic = verified_c8(C8)
    manifest = load(folder / "bench.json")
    fields(manifest, "kind contextHash runs returnHash")
    require(manifest["kind"] == "isolated-bench" and H(manifest) == digest(bench_hash)
            and manifest["contextHash"] == inventory_hash,
            "PERIODIC_BENCH_ORIGIN")
    require(type(manifest["runs"]) is list and len(manifest["runs"]) == 2, "PERIODIC_TWO_RUNS")
    return_capture = load(folder / "return.json")
    require(H(return_capture) == manifest["returnHash"], "PERIODIC_RETURN_PIN")
    require(H(parameters) == approved["parametersHash"], "PERIODIC_PARAMETERS_PIN")
    origins, run_refs, briefs = set(), set(), []
    seen, acks, denials = set(), set(), set()
    for index, run in enumerate(manifest["runs"], 1):
        fields(run, "runRef sourceProfileHash candidatePins pollIntervalSeconds artifacts")
        require(ref(run["runRef"]) not in run_refs and run["artifacts"].keys() == EXPORTERS,
                "PERIODIC_BENCH_ORIGIN")
        run_refs.add(run["runRef"])
        digest(run["sourceProfileHash"])
        data, references = {}, {}
        for owner, pin in run["artifacts"].items():
            fields(pin, "origin hash")
            require(ref(pin["origin"]) not in origins, "PERIODIC_BENCH_ORIGIN")
            origins.add(pin["origin"])
            row = load(folder / ("round-" + str(index)) / (owner + ".json"))
            fields(row, "kind owner origin runRef contextHash sourceProfileHash image data")
            require(row["kind"] == "isolated-bench" and H(row) == digest(pin["hash"])
                    and row["owner"] == owner and row["origin"] == pin["origin"]
                    and row["runRef"] == run["runRef"] and row["contextHash"] == manifest["contextHash"]
                    and row["sourceProfileHash"] == run["sourceProfileHash"]
                    and row["image"] == approved["images"][owner]["digest"], "PERIODIC_EXPORT_PIN")
            data[owner] = row["data"]
            references[owner] = pin["hash"]
        require(data["gateway"]["packHash"] == approved["bundleHash"], "PERIODIC_BUNDLE_PIN")
        p = data["onboarding"]["preflight"]
        pins = source_pins(p)
        require(pins == run["candidatePins"], "PERIODIC_CANDIDATE_PIN")
        outcomes = {row["outcomeHash"] for row in data["udp"]["results"]}
        require(synthetic.isdisjoint([*pins.values(), p["gatewayCertificateSha256"], *outcomes]),
                "PERIODIC_SYNTHETIC_PIN")
        require(p["gatewayCertificateSha256"] == parameters["identities"]["gateway"]["certificate"]
                and p["onboardingClient"] == parameters["identities"]["onboarding"]["client"]
                and pins["publicationChecksum"] in approved["reservations"],
                "PERIODIC_BENCH_BINDINGS")
        scope, summaries = bench_run(data, parameters["fetchScope"], positive(run["pollIntervalSeconds"]))
        requests = data["ingestion"]["requests"]
        identities = {("scope", scope), ("profile", run["sourceProfileHash"]), ("source", p["scope"]["sourceId"]),
                      ("publication", requests[0]["publicationId"]), ("receipt", requests[0]["receiptId"])}
        identities.update(("outcome", pin) for pin in outcomes)
        identities.update(("execution", r["lot"][k]) for r in requests for k in ("lotId", "ingestionRunId"))
        require(seen.isdisjoint(identities), "PERIODIC_ROUND_REUSE")
        seen.update(identities)
        acks.add(H(data["onboarding"]["ack"]))
        acks.update(pin for pair in data["ingestion"]["acks"] for pin in pair.values())
        denials.add(H(data["authorization"]["deny"]))
        briefs.append({"round": index, "profileHash": run["sourceProfileHash"], "exports": references,
                       "slots": summaries})
    rollback(approved, return_capture, acks=acks, denials=denials)
    return {"kind": "isolated-bench-export-match", "releaseRef": approved["release"],
            "contextRef": manifest["contextHash"], "rounds": briefs, "returnRef": manifest["returnHash"]}
