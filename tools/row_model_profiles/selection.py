"""Project the ordered Onboarding selection into the MCP wire format."""

from datetime import datetime

from . import H, canonical, digest, fields, identifier, load, require, uuid

TRIPLE = ["ouf.row-model.v2", "ouf.mapping-bundle.v1", "ouf.lot-outcome.v1"]
CONTRACTS = dict(zip(("model", "bundle", "outcome"), TRIPLE))
UNITS = "OUF_ANALYSIS_ROW_MODEL_V2_UNITS"


def instant(value):
    parsed = datetime.fromisoformat(identifier(value))
    require(parsed.tzinfo is not None, "INSTANT")
    return parsed


def catalog(manifest, release, semantic, approved):
    fields(release, "epoch catalogHash mirrorManifestSha256")
    require(type(release["epoch"]) is int and release["epoch"] > 0, "EPOCH")
    digest("sha256:" + release["mirrorManifestSha256"])
    require(isinstance(manifest["valueMaps"], list) and release["catalogHash"] == H(manifest),
            "MANIFEST")
    expected = {"hash": H(manifest), "version": identifier(manifest["version"]),
                "publicationSetId": uuid(manifest["publicationSetId"])}
    view = {"catalog": expected, "generation": identifier(semantic["generation"])}
    require(semantic == view and approved == dict(view, releaseHash=H(release)), "CATALOG_DRIFT")
    return expected["hash"]


def check_pair(proof, source, view, tenant):
    fields(proof, "tenant sourceId unitProfileRef profileHash catalog generation field "
           "descriptionField propertyIri rangeIri branch level edition period valueMapRef "
           "sentinels evidenceRef authorized pairs pairsHash")
    require(proof["authorized"] is True and proof["tenant"] == tenant
            and proof["sourceId"] == source["sourceId"]
            and proof["unitProfileRef"] == source["unitProfileRef"]
            and proof["profileHash"] == H(source)
            and all(proof[k] == view[k] for k in ("catalog", "generation")), "PAIR_SCOPE")
    for key in "field descriptionField propertyIri rangeIri branch level edition period valueMapRef evidenceRef".split():
        identifier(proof[key])
    require(type(proof["sentinels"]) is list and proof["field"] != proof["descriptionField"],
            "PAIR_FIELDS")
    pairs = proof["pairs"]
    require(type(pairs) is list and pairs and proof["pairsHash"] == H(pairs), "PAIR_HASH")
    for row in pairs:
        fields(row, "code description")
        identifier(row["code"])
        identifier(row["description"])
    codes = [p["code"] for p in pairs]
    require(len(set(codes)) == len(codes), "PAIR_DUPLICATE")
    if source["mode"] == "SCHEMA":
        props = source["projection"]["document"]["properties"]
        def column(pointer):
            require(pointer.startswith("/") and "/" not in pointer[1:], "PAIR_POINTER")
            key = pointer[1:].replace("~1", "/").replace("~0", "~")
            require(key in props, "PAIR_COLUMN")
            return props[key]

        allowed = column(proof["field"])["enum"]
        require(set(allowed) == set(codes)
                and column(proof["descriptionField"])["type"] == "string", "PAIR_COVERAGE")
    else:
        raise ValueError("CSV_PAIR_REQUIRES_SAME_ROW_EVIDENCE")


def project(profiles_file, sources, approval, proofs, view, created, previous):
    """approval is a separate, authenticated receipt from 32, never derived here."""
    document = load(profiles_file)
    fields(document, "profiles")
    fields(approval, "selection unitsHash")
    rules = document["profiles"]
    require(all(type(rows) is list for rows in (rules, approval["selection"], sources, proofs)), "SELECTION")
    units, seen, scopes = [], set(), set()
    for rule in rules:
        scope = tuple(identifier(rule[k]) for k in
                      ("tenant", "sourceId", "schemaVersion", "schemaHash", "catalogHash"))
        if rule.get("contract", "ouf.row-model.v1") == "ouf.row-model.v1":
            require("contracts" not in rule and scope not in scopes, "AMBIGUOUS_V1")
            scopes.add(scope)
            continue
        require(rule["contract"] == TRIPLE[0] and rule["contracts"] == TRIPLE
                and rule["readers"] == {"INGESTION": TRIPLE, "UDP": TRIPLE}
                and rule["historyAccessible"] is True, "CONTRACTS")
        require(scope not in scopes and instant(created) >= instant(rule["eligibleFrom"]), "INELIGIBLE")
        scopes.add(scope)
        require(all(rule["policy"].get(k) for k in
                    ("identity", "temporal", "authority", "changeRepresentation", "sync")), "POLICY")
        ref = rule["unitProfileRef"]
        fields(ref, "profileId profileVersion unitRef schemaHash")
        uuid(ref["profileId"])
        require(type(ref["profileVersion"]) is int and ref["profileVersion"] > 0, "PROFILE_VERSION")
        key = (scope[0], H(ref))
        require(key not in seen and key not in previous, "UNIT_ALREADY_BOUND")
        seen.add(key)
        index = len(units)
        require(index < len(approval["selection"]) and index < len(sources), "UNAPPROVED")
        pin, source = approval["selection"][index], sources[index]
        require(source["mode"] in ("CSV", "SCHEMA") and ref["unitRef"] ==
                ("collection:0" if source["mode"] == "SCHEMA" else "table:0"), "UNIT_KIND")
        schema = H({k: source[k] for k in ("schemaVersion", "projection")})
        require(schema == digest(ref["schemaHash"]) and rule["catalogHash"] == view["catalog"]["hash"]
                and all(rule[k] == source[k] for k in ("sourceId", "unitProfileRef",
                                                       "schemaHash", "schemaVersion")), "SOURCE_PIN")
        if source["mode"] == "CSV":
            require(rule["source"] == source, "CSV_SOURCE")
        require(pin == {"ruleHash": H(rule), "profileHash": H(source), "generation": view["generation"],
                        "pairHashes": [H(p) for p in proofs[index]]}, "SELECTION_PIN")
        leaves = rule["plan"]["leaves"]
        required = {leaf["field"] for leaf in leaves if leaf.get("codelist", {}).get("criterion") == "PAIR"}
        require(len(proofs[index]) == len({p["field"] for p in proofs[index]})
                and required == {p["field"] for p in proofs[index]}, "PAIR_REQUIRED")
        for proof in proofs[index]:
            check_pair(proof, source, view, scope[0])
            require(any(leaf["field"] == proof["field"] and leaf["action"] == "INCLUDE"
                        and leaf["codelist"]["descriptionField"] == proof["descriptionField"]
                        and proof["descriptionField"] in leaf["dependsOn"]
                        and proof["evidenceRef"] in leaf["evidenceRefs"]
                        and leaf["target"]["propertyIri"] == proof["propertyIri"] for leaf in leaves),
                    "PAIR_EVIDENCE")
            require(any(leaf["field"] == proof["descriptionField"] and leaf["action"] == "INCLUDE"
                        for leaf in leaves), "PAIR_DEPENDENCY")
        units.append(dict(tenant=scope[0], unitProfileRef=ref, contracts=CONTRACTS))
    result = {"units": units}
    require(units and len(units) == len(sources) == len(proofs) == len(approval["selection"])
            and H(result) == approval["unitsHash"], "UNITS_HASH")
    return {UNITS: canonical(result).decode(), UNITS + "_HASH": approval["unitsHash"]}
