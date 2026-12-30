"""Channels of the Onboarding routes file, read from the shared schema and the exchange vector."""

import re

from . import ROOT, load, require

FOLDER = ROOT / "profiles/row-model"
TEMPLATE = "$CSV"
# When a channel may be missing. Which channels exist is written only in the shared files.
REFERENCES = {"REFERENCES", "REFERENCE_PREVIEW", "REFERENCE_DEFINITION"}
OPTIONAL = {"CUSTODY", "VISIBILITY", "DISTINCT", "DECISION"} | REFERENCES
PERIODIC = {"PREFLIGHT", "INSTALLED", "HEAD"}
TEMPLATE_ONLY = {"CUSTODY"}


def operations(form):
    rule = form["properties"]["operation"]
    return rule.get("enum", [rule.get("const")])


def catalogue(source, folder=FOLDER):
    """path -> operation, producer, recipient, scope and exact fields, for the CSV template or one API source."""
    item = load(folder / "row-control-routes.schema.json")["properties"]["routes"]["items"]
    exchange = {c["uri"]: c for c in load(folder / "row-model-exchange.json")["channels"]}
    base = set(item["required"])
    branch = "then" if source == TEMPLATE else "else"
    extra = {op: base | set(form.get("required", ())) | set(form.get(branch, {}).get("required", ()))
             for form in item["oneOf"] for op in operations(form)}
    rows, named = {}, set()
    for rule in item["then"]["oneOf"]:
        rule = rule["properties"]
        row = {k: rule[k]["const"] for k in ("operation", "producer", "recipient", "scope")}
        path = rule["url"]["pattern"].removesuffix("$")
        require(path.startswith("/api/") and re.escape(path).replace("\\-", "-") == path, "CHANNEL_PATTERN")
        named.add(row["operation"])
        # Both files are shared with the modules: a channel cannot differ between them.
        shared = exchange.get(path)
        require(shared is None or (shared["scope"], shared["caller"]) ==
                (row["scope"], row["producer"].lower()), "CHANNEL_DRIFT")
        only = "sourceId" in rule or row["operation"] in TEMPLATE_ONLY
        if source == TEMPLATE or not only:
            rows[path] = row
    if source != TEMPLATE:
        # The schema names two more operations, only for an API source. Their channels are in the vector.
        for operation in set(item["properties"]["operation"]["enum"]) - named:
            found = [c for c in exchange.values() if not c["uri"].endswith("/lookup")
                     and operation.lower() in re.split("[/-]", c["uri"]) and type(c["caller"]) is str
                     and c["caller"].upper() in item["properties"]["producer"]["enum"]]
            require(len(found) == 1, "CHANNEL_DRIFT")
            channel = found[0]
            rows[channel["uri"]] = dict(
                operation=operation, producer=channel["caller"].upper(), scope=channel["scope"],
                recipient="UDP" if channel["uri"].split("/")[4] == "udp" else "INGESTION_RUNTIME")
    return {path: dict(row, path=path, fields=extra[row["operation"]]) for path, row in rows.items()}


def required(rows, source, present, visibility):
    """Paths that the file must hold. A periodic source brings all its reads or none."""
    skipped = set(OPTIONAL)
    if any(rows[path]["operation"] in REFERENCES for path in present):
        skipped -= REFERENCES
    if visibility and source == TEMPLATE:
        skipped.discard("VISIBILITY")
    if source != TEMPLATE and not any(rows[path]["operation"] in PERIODIC for path in present):
        skipped |= PERIODIC
    return {path for path, row in rows.items() if row["operation"] not in skipped}
