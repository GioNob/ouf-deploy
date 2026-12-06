#!/usr/bin/env python3
"""Check two local MCP/THS receipt projections against the synthetic fixtures."""

import argparse
import hashlib
import json
import math
import re
from pathlib import Path


class Held(Exception):
    """Evidence is incomplete or inconsistent."""


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        raise Held("argumenti mancanti o non validi")


TOOLS = {
    "upload": "source.file.upload.status",
    "profileJob": "source.file.preview",
    "profile": "source.file.preview",
    "draft": "source.onboarding.create",
    "proposal": "source.onboarding.review.prepare",
    "approval": "THS",
    "active": "source.onboarding.read",
    "ingestion": "ouf.ingestion.acquisition.read",
    "udp": "urban.acquisition.read",
    "graph": "urban.object.search",
}

ACQUISITION_MODES = {
    "XLSX": "INTERNAL_MANAGED_XLSX",
    "GEOPACKAGE": "INTERNAL_MANAGED_GEOPACKAGE",
}

REQUIRED_TRANSFORM_PARAMS = {
    "VALUE_MAP_V1": "valueMapRef",
    "WKT_V1": "crs",
}


def require(condition, reason):
    if not condition:
        raise Held(reason)


def unique_keys(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "chiavi JSON duplicate")
        value[key] = item
    return value


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)


def step(packet, name):
    value = packet.get(name)
    require(isinstance(value, dict) and value.get("tool") == TOOLS[name],
            f"{name}: ricevuta assente o capability inattesa")
    return value


def identifier(receipt, field):
    value = receipt.get(field)
    require(isinstance(value, str) and value.strip() == value and value,
            f"{field}: identificatore assente")
    return value


def digest(receipt, field):
    value = identifier(receipt, field).removeprefix("sha256:").lower()
    require(re.fullmatch(r"[0-9a-f]{64}", value), f"{field}: SHA-256 non valido")
    return value


def match(receipt, expected, message):
    require(all(key in receipt and receipt[key] == value for key, value in expected.items()),
            message)


def indexed(rows, key, label):
    require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows),
            f"{label}: lista mancante")
    result = {}
    for row in rows:
        value = identifier(row, key)
        require(value not in result, f"{label}: {key} duplicato")
        result[value] = row
    return result


def closed(receipt, label):
    require(receipt.get("partial") is False and "nextCursor" in receipt and
            receipt["nextCursor"] is None, f"{label}: lettura incompleta")


def check_profile(profile, fixture):
    match(profile, {"format": fixture["format"]}, "profilo: formato diverso")
    rows = len(fixture["rows"])
    metadata = profile["metadata"]
    if fixture["format"] == "XLSX":
        match(metadata, {"sheet": fixture["member"], "rows": rows, "headerRow": 1,
                         "workbookSheets": 2}, "profilo: foglio, intestazione o righe inattesi")
        selected = profile
    else:
        layers = indexed(metadata.get("layers"), "layer", "profilo GeoPackage")
        require(set(layers) == {fixture["member"], fixture["otherMember"]},
                "profilo: layer mancanti o inattesi")
        selected = layers[fixture["member"]]
        match(selected, {"featureCount": rows, "geometryColumn": "geom",
                         "geometryType": "POINT", "srsId": 4326, "sourceCrs": "EPSG:4326"},
              "profilo: caratteristiche del layer inattese")
        require(layers[fixture["otherMember"]].get("featureCount") == 1,
                "profilo: feature di controllo inattesa")
    columns = indexed(selected.get("columns"), "name", "profilo")
    require(list(columns) == fixture["columns"], "profilo: colonne diverse")
    require(fixture["keyField"] in selected.get("candidateKeys", []),
            "profilo: chiave candidata assente")


def approved_decisions(proposal, fixture):
    mappings = indexed(proposal.get("propertyMappings"), "sourceField", "mapping approvato")
    expected_fields = set(fixture["columns"])
    if fixture["format"] == "GEOPACKAGE":
        expected_fields.remove("fid")
    require(mappings.keys() == expected_fields, "proposta: campi del mapping approvato inattesi")
    targets = indexed(list(mappings.values()), "targetPropertyIri", "mapping approvato")
    for mapping in mappings.values():
        transform = identifier(mapping, "transform")
        params = mapping.get("transformParams", {})
        require(isinstance(params, dict), "proposta: transformParams deve essere un oggetto")
        if field := REQUIRED_TRANSFORM_PARAMS.get(transform):
            identifier(params, field)

    vocabularies = indexed(
        proposal.get("vocabularyMappings"), "sourceField", "vocabolari approvati"
    )
    require(vocabularies.keys() <= mappings.keys(), "proposta: vocabolario senza mapping")
    for vocabulary in vocabularies.values():
        for field in ("vocabularyId", "vocabularyVersion", "valueMapRef"):
            identifier(vocabulary, field)

    policies = indexed(proposal.get("dataAccessPolicies"), "target", "accesso approvato")
    require(policies.keys() == targets.keys(), "proposta: copertura delle politiche incompleta")
    for policy in policies.values():
        match(policy, {"scope": "PROPERTY"}, "proposta: ambito della politica inatteso")
        require(policy.get("label") in {"OPEN", "ANONYMOUS", "PERSONAL", "SENSITIVE", "RESTRICTED"},
                "proposta: etichetta della politica inattesa")
    return (mappings, vocabularies), policies


def check_contributions(item, policies, run_id):
    require(item.get("propertiesTruncated") is False, "UDP: contributi incompleti")
    properties = indexed(item.get("properties"), "propertyIri", "UDP: contributi")
    require(properties.keys() == policies.keys(), "UDP: contributi diversi dal mapping approvato")
    indexed(list(properties.values()), "contributionId", "UDP: contributi")
    for iri, contribution in properties.items():
        match(contribution, {"lineageRef": item["lineageId"], "provenanceRunId": run_id,
                             "accessLabel": policies[iri]["label"]},
              "UDP: contributo con provenienza o accesso inatteso")
        digest(contribution, "valueHash")


def check_graph(graph, object_ids, fixture):
    closed(graph, "grafo")
    entries = indexed(graph.get("objects"), "urbanObjectId", "grafo")
    require(object_ids <= entries.keys(), "grafo: mancano oggetti attestati da UDP")
    expected = indexed(fixture["rows"], fixture["keyField"], "manifest")
    values = {}
    for object_id, entry in entries.items():
        fields = entry.get("fields", {})
        code = fields.get(fixture["keyField"])
        require(code != fixture["excludedCode"], "grafo: presente il record di controllo escluso")
        require((object_id in object_ids) == (code in expected),
                "grafo: chiave del giro mancante, duplicata o su un oggetto estraneo")
        if object_id not in object_ids:
            continue
        require(entry.get("status") == "ACTIVE" and code not in values,
                "grafo: oggetto inattivo o codice duplicato")
        row = expected[code]
        lexical_fields = {
            key: value for key, value in row.items() if key not in {"lon", "lat", "posti"}
        }
        match(fields, lexical_fields, "grafo: proprietà del record diverse")
        if fixture["format"] == "XLSX":
            seats = fields.get("posti")
            require(type(seats) in {int, str} and seats in {row["posti"], str(row["posti"])},
                    "grafo: valore di posti diverso")
        else:
            point = entry["point"]
            match(point, {"type": "Point", "crs": "EPSG:4326"}, "grafo: geometria o CRS inattesi")
            coords = point["coordinates"]
            require(len(coords) == 2 and all(
                type(actual) in {int, float}
                and math.isclose(actual, value, rel_tol=0, abs_tol=1e-8)
                for actual, value in zip(coords, (row["lon"], row["lat"]), strict=True)
            ), "grafo: coordinate diverse")
        values[code] = object_id
    require(values.keys() == expected.keys(), "grafo: copertura dei record incompleta")


def check_run(packet, fixture, case):
    require(packet.get("case") == case, "caso non corrispondente al manifest")
    upload = step(packet, "upload")
    match(upload, {"status": "STAGED"}, "upload: file non staged")
    asset_id = identifier(upload, "assetId")
    job = step(packet, "profileJob")
    job_id = identifier(job, "jobId")
    match(job, {"assetId": asset_id, "status": "SUCCEEDED"},
          "job profilo: asset diverso o stato non riuscito")
    profile_id = identifier(job, "resultRef")

    asset = packet["asset"]
    match(asset, {"assetId": asset_id, "jobId": job_id}, "asset: binding owner diverso")
    size = asset.get("sizeBytes")
    require(type(size) is int and size == fixture["bytes"], "asset: dimensione diversa")
    file_hash = digest(asset, "contentHash")
    require(file_hash == fixture["sha256"], "asset: hash diverso dal file locale")

    profile = step(packet, "profile")
    match(profile, {"assetId": asset_id}, "profilo: asset diverso")
    match(profile, {"profileId": profile_id}, "job profilo: resultRef diverso dalla preview")
    check_profile(profile, fixture)

    draft = step(packet, "draft")
    match(draft, {"assetId": asset_id, "profileId": profile_id, "state": "DRAFT"},
          "bozza: asset, profilo o stato diverso")
    source_id = identifier(draft, "sourceId")
    version_id = identifier(draft, "onboardingVersionId")
    identity = {"sourceId": source_id, "onboardingVersionId": version_id}

    proposal = step(packet, "proposal")
    match(proposal, {**identity, "assetId": asset_id, "profileId": profile_id,
                     "state": "IN_REVIEW", "format": fixture["format"],
                     "member": fixture["member"], "keyFields": [fixture["keyField"]]},
          "proposta: vincolo al profilo, formato, selezione o review mancante")
    require(digest(proposal, "contentHash") == file_hash, "proposta: hash file diverso")
    mode = identifier(proposal, "acquisitionMode")
    require(mode == ACQUISITION_MODES[fixture["format"]],
            "proposta: modo di esecuzione incompatibile")
    config_hash = digest(proposal, "configurationHash")
    approval = step(packet, "approval")
    match(approval, {**identity, "status": "CONFIRMED"}, "THS: decisione esatta non confermata")
    require(digest(approval, "configurationHash") == config_hash,
            "THS: hash diverso dalla proposta")
    mapping, access = approved_decisions(proposal, fixture)
    active = step(packet, "active")
    match(active, {**identity, "state": "ACTIVE"}, "fonte: versione esatta non attiva")
    require(digest(active, "configurationHash") == config_hash, "fonte: hash diverso dalla review")
    bundle = {
        key: identifier(active, key)
        for key in ("bundleId", "bundleVersion", "semanticPublicationSetRef")
    }
    publication_id = identifier(active, "publicationId")

    ingestion = step(packet, "ingestion")
    closed(ingestion, "Ingestion")
    match(ingestion, {"sourceId": source_id, "state": "SUCCEEDED", **bundle},
          "Ingestion: run o binding owner inatteso")
    match(ingestion, {"publicationId": publication_id},
          "Ingestion: attivazione con pubblicazione diversa")
    require(ingestion.get("snapshotMatchesRun") is True,
            "Ingestion: attivazione senza snapshot coerente col run")
    run_id = identifier(ingestion, "runId")
    run_identity = {"sourceId": source_id, "runId": run_id}
    dispatch = ingestion.get("dispatch")
    require(isinstance(dispatch, dict), "Ingestion: dispatch automatico senza ricevuta owner")
    match(dispatch, {**run_identity, "event": "INGESTION_RUN_STARTED"},
          "Ingestion: dispatch automatico con evento, run o fonte diversi")
    history = dispatch.get("history")
    require(isinstance(history, dict), "Ingestion: dispatch senza storico della pubblicazione")
    match(history, {**run_identity, "tool": "ouf.ingestion.history",
                    "publicationId": publication_id},
          "Ingestion: dispatch con storico, run, fonte o pubblicazione diversi")

    acks = indexed(ingestion.get("items"), "handoffId", "Ingestion")
    require(len(acks) == len(fixture["rows"]), "Ingestion: conteggio degli ACK inatteso")
    lineage_ids = set(indexed(list(acks.values()), "lineageId", "Ingestion"))
    require(all(item.get("state") == "ACKED" for item in acks.values()),
            "Ingestion: ACK non terminale")
    udp = step(packet, "udp")
    closed(udp, "UDP")
    match(udp, run_identity, "UDP: run o fonte diversi")
    items = indexed(udp.get("items"), "handoffId", "UDP")
    require(items.keys() == acks.keys(), "UDP: insieme degli handoff diverso dagli ACK")
    for handoff, item in items.items():
        match(item, {"lineageId": acks[handoff]["lineageId"], "jobState": "SUCCEEDED"},
              "UDP: lineage diverso o materializzazione non riuscita")
        require(digest(item, "contentHash") == digest(acks[handoff], "contentHash"),
                "UDP: contenuto diverso dall'ACK")
        require(item.get("durableIntakeRecorded") is True and
                item.get("materializationObserved") is True,
                "UDP: intake durevole o materializzazione non attestati")
        check_contributions(item, access, run_id)
    object_ids = set(indexed(list(items.values()), "urbanObjectId", "UDP"))
    graph = step(packet, "graph")
    target_type = identifier(proposal, "targetClassIri")
    match(graph, {"type": target_type}, "grafo: classe diversa dalla proposta")
    check_graph(graph, object_ids, fixture)
    return {
        "distinct": (
            file_hash, identifier(upload, "handoffId"), asset_id, job_id, profile_id, source_id,
            version_id, config_hash, identifier(proposal, "commandKey"), bundle["bundleId"],
            publication_id, run_id,
        ),
        "common": (target_type, bundle["semanticPublicationSetRef"], mode),
        "mapping": mapping, "access": access,
        "objects": object_ids, "handoffs": set(items),
        "lineage": lineage_ids, "graph": graph,
    }


def main():
    parser = Arguments(description=__doc__)
    parser.add_argument("--format", required=True, choices=["xlsx", "gpkg"])
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--receipt-a", required=True, type=Path)
    parser.add_argument("--receipt-b", required=True, type=Path)
    try:
        args = parser.parse_args()
        manifest = load(args.manifest)
        runs = []
        for variant, path in (("a", args.receipt_a), ("b", args.receipt_b)):
            case = f"{args.format}-{variant}"
            try:
                fixture = manifest[case]
                filename = fixture["file"]
                require(filename == f"{case}.{args.format}", "percorso fixture inatteso")
                raw = args.manifest.with_name(filename).read_bytes()
                require(hashlib.sha256(raw).hexdigest() == fixture["sha256"] and
                        len(raw) == fixture["bytes"], "fixture locale alterata")
                runs.append(check_run(load(path), fixture, case))
            except Held as exc:
                raise Held(f"{case}: {exc}") from exc
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                raise Held(f"{case}: file assente o ricevuta/manifest incompleti") from exc
        a, b = runs
        require(
            all(left != right for left, right in zip(a["distinct"], b["distinct"], strict=True)),
            "confronto: riuso di file, upload, asset, job, profilo, fonte, versione, "
            "comando, bundle, pubblicazione o run",
        )
        require(a["common"] == b["common"],
                "confronto: classe, pubblicazione semantica o modo diversi")
        require(a["mapping"] == b["mapping"], "confronto: mapping approvato diverso")
        require(a["access"] == b["access"], "confronto: accesso approvato diverso")
        require(all(a[key].isdisjoint(b[key]) for key in ("objects", "handoffs", "lineage")),
                "confronto: oggetti, handoff o lineage condivisi tra i giri")
        try:
            check_graph(b["graph"], a["objects"], manifest[f"{args.format}-a"])
        except Held as exc:
            raise Held(f"confronto: verifica degli oggetti A dopo B: {exc}") from exc
    except Held as exc:
        print(json.dumps({"status": "HELD", "reason": str(exc)}, ensure_ascii=False))
        return 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print(json.dumps({"status": "HELD", "reason": "manifest assente o non valido"}))
        return 2
    print(json.dumps({"status": "PASS", "format": args.format,
                      "objectsA": len(a["objects"]), "objectsB": len(b["objects"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
