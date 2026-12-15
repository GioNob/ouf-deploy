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


CONTEXT = ("descriptionField", "evidenceRef", "propertyIri", "rangeIri", "branch",
           "level", "edition", "period", "sentinels")


def check_pair(rule, source, view, leaf, proof):
    """Compare RowCodelist's relation to Semantic Classification, including evidence bytes."""
    field = leaf["field"]
    c = leaf["codelist"]
    description = c["descriptionField"]
    require(field != description and leaf["action"] == "INCLUDE" and leaf["reader"] == "VALUE_MAP_V2"
            and description in leaf["dependsOn"] and c["evidenceRef"] in leaf["evidenceRefs"]
            and c["propertyIri"] == leaf["target"]["propertyIri"]
            and all(identifier(c[k]) for k in CONTEXT[:-1]) and type(c["sentinels"]) is list,
            "PAIR_DEPENDENCY")
    leaves = rule["plan"]["leaves"]
    require(any(l["field"] == description and l["action"] == "INCLUDE" for l in leaves), "PAIR_DESCRIPTION")
    evidence = [e for e in rule["evidence"] if e["id"] == c["evidenceRef"]]
    require(len(evidence) == 1 and evidence[0]["kind"] == "ATTESTED", "PAIR_ATTESTED")
    context = dict(field=field, valueMapRef=identifier(leaf["valueMapRef"]), generation=view["generation"],
                   **{k: c[k] for k in CONTEXT})
    if source["mode"] == "SCHEMA":
        relation = rule.get("pairRelations", {}).get(field)
        require(type(relation) is dict, "PAIR_REQUIRED")
        pairs = relation["values"]
        expected = dict(context, authorized=True, ref=identifier(evidence[0]["ref"]), catalog=view["catalog"],
                        profileHash=H(source), unitProfileRef=source["unitProfileRef"],
                        sourceId=source["sourceId"], values=pairs, pairsHash=H(pairs))
        require(H(relation) == H(expected), "PAIR_SCOPE")
        props = source["projection"]["document"]["properties"]

        def column(pointer):
            require(pointer.startswith("/") and "/" not in pointer[1:], "PAIR_CONTEXT")
            key = pointer[1:].replace("~1", "/").replace("~0", "~")
            require(key in props, "PAIR_COLUMN")
            return props[key]

        allowed = [x for x in column(field)["enum"] if x is not None]
        labels = column(description)
        require(labels["type"] == "string" and len(allowed) == len(set(allowed))
                and set(allowed) == {row["code"] for row in pairs}
                and ("enum" not in labels or set(labels["enum"]) - {None} ==
                     {row["description"] for row in pairs}), "PAIR_COVERAGE")
    else:
        # Only a pinned, ordered same-row export is admissible. Never zip two frequency lists.
        rows = proof.get("rows")
        require(type(rows) is list and rows and evidence[0]["ref"] == H(rows), "CSV_ROWS")
        counts = {}
        for ordinal, row in enumerate(rows):
            fields(row, "ordinal profileHash values")
            require(type(row["ordinal"]) is int and row["ordinal"] == ordinal
                    and row["profileHash"] == H(source), "CSV_POSITION")
            cells = row["values"]
            if cells[field] is not None:
                key = (identifier(cells[field].strip()), identifier(cells[description].strip()))
                counts[key] = counts.get(key, 0) + 1
        pairs = [dict(code=k, description=v) for k, v in
                 sorted(counts, key=lambda pair: tuple(x.encode("utf-16-be") for x in pair))]
        require(proof.get("values") == [dict(row, count=counts[row["code"], row["description"]])
                                       for row in pairs], "CSV_COUNTS")
        proof = proof["classification"]
    require(type(pairs) is list and pairs, "PAIR_EMPTY")
    for item in pairs:
        fields(item, "code description")
        identifier(item["description"])
    codes = [identifier(item["code"]).encode("utf-16-be") for item in pairs]
    require(codes == sorted(set(codes)), "PAIR_ORDER")
    classification = dict(context, catalogHash=view["catalog"]["hash"],
                          relation=dict(values=pairs, pairsHash=H(pairs), evidenceHash=H(evidence[0])))
    require(H(proof) == H(classification), "PAIR_CLASSIFICATION")


def units_env(units, pin):
    result = {"units": units}
    require(units and H(result) == digest(pin), "UNITS_HASH")
    return {UNITS: canonical(result).decode(), UNITS + "_HASH": pin}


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
            require("contracts" not in rule and "readers" not in rule and scope not in scopes, "AMBIGUOUS_V1")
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
        key = (scope[0], ref["profileId"])
        require(key not in seen and key not in previous and (scope[0], H(ref)) not in previous, "UNIT_ALREADY_BOUND")
        seen.add(key)
        index = len(units)
        require(index < min(len(approval["selection"]), len(sources), len(proofs)), "UNAPPROVED")
        pin, source = approval["selection"][index], sources[index]
        require(source["mode"] in ("CSV", "SCHEMA") and ref["unitRef"] ==
                ("collection:0" if source["mode"] == "SCHEMA" else "table:0"), "UNIT_KIND")
        schema = H({k: source[k] for k in ("schemaVersion", "projection")})
        require(schema_matches(source, rule, ref, schema) and rule["catalogHash"] == view["catalog"]["hash"]
                and all(rule[k] == source[k] for k in ("sourceId", "unitProfileRef",
                                                       "schemaHash", "schemaVersion")), "SOURCE_PIN")
        if source["mode"] == "CSV" or "source" in rule:
            require(rule.get("source") == source, "RULE_SOURCE")
        require(pin == {"ruleHash": H(rule), "profileHash": H(source), "generation": view["generation"],
                        "pairHashes": [H(p) for p in proofs[index]]}, "SELECTION_PIN")
        leaves = rule["plan"]["leaves"]
        required = [leaf for leaf in leaves if leaf.get("codelist", {}).get("criterion") == "PAIR"]
        require(len(leaves) == len({leaf["field"] for leaf in leaves})
                and len(proofs[index]) == len(required), "PAIR_REQUIRED")
        if source["mode"] == "SCHEMA":
            require(set(rule.get("pairRelations", {})) == {leaf["field"] for leaf in required},
                    "PAIR_REQUIRED")
        for leaf, proof in zip(required, proofs[index], strict=True):
            check_pair(rule, source, view, leaf, proof)
        units.append(dict(tenant=scope[0], unitProfileRef=ref, contracts=CONTRACTS))
    require(units and len(units) == len(sources) == len(proofs) == len(approval["selection"]), "UNITS_COUNT")
    return units_env(units, approval["unitsHash"])


def schema_matches(source, rule, ref, schema):
    native = digest(ref["schemaHash"])
    return schema == rule["schemaHash"] and (source["mode"] == "CSV" or schema == native)


def csv_selection(pin, source):
    """Runtime evidence only. No selection, catalog or publication at deploy time."""
    if pin is None and source is None:
        return {}
    require(type(pin) is dict and type(source) is dict and source.get("mode") == "CSV", "CSV_SOURCE")
    unit = source.get("unitProfileRef")
    require(type(unit) is dict and unit.get("unitRef") == "table:0" and unit == pin.get("unitProfileRef")
            and identifier(source.get("sourceId")) == pin.get("sourceId"), "CSV_UNIT")
    observed = source.get("observed")
    require(type(observed) is dict and digest(observed.get("fileHash")) == pin.get("fileHash"), "CSV_FILE_PIN")
    native = digest(unit.get("schemaHash"))
    model = H({key: source.get(key) for key in ("schemaVersion", "projection")})
    require(source.get("schemaVersion") and source.get("projection") and model == source.get("schemaHash")
            and H(source) == pin.get("profileHash"), "CSV_MODEL_PIN")
    return {"nativeSchemaHash": native, "modelSchemaHash": model}
