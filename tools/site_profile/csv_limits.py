"""One CSV envelope. Limits on chunks and on unrelated JSON commands stay separate."""
import re
from pathlib import Path

from tools.row_model_profiles import require

BYTES = 100 << 20
ROWS = 10_000
CELLS = 2_000_000
COLUMNS = 1024
# Onboarding refuses wider typed tables with a readable reason (CsvLimits.TYPED_COLUMNS). No module may accept less.
TYPED_COLUMNS = 512
UPLOAD = "mcp-managed-file-upload"
FILE_ROUTES = {UPLOAD, "trusted-human-managed-file-picker", "trusted-human-managed-file-upload",
               "r4a-udp-runtime-lake-write"}
# The D-081 publisher emits both guards on the delegated upload. Pin both
# expressions before adapting them, including the decimal digit count.
GUARDS = (("#length > 8", "#length > "+str(len(str(BYTES)))),
          ("tonumber(length) > 10485760", "tonumber(length) > "+str(BYTES)))


# Gateway owner_timeouts.OWNER_READ_SECONDS. The outer MCP request can include
# three reads, assessment, and 15 seconds to complete the response.
CSV_READ = dict.fromkeys(("row-model-pin", "row-model-source", "row-model-read", "row-model-reconcile",
                          "row-model-propose", "codelist-pin-csv", "codelist-source-chat", "codelist-propose",
                          "mcp-managed-file-review-read"), 35)
CSV_READ["row-model-assess"] = 50
MCP_READ = 3 * 40 + 55 + 15 + 5


def gateway(resources, *, project=False):
    for row in resources:
        if row["kind"] != "routes":
            continue
        name = row["id"]
        seconds = CSV_READ.get(name)
        if seconds is None and name != "public-mcp-endpoint":
            continue
        upstream = row["body"]["upstream"]
        timeout = upstream.get("timeout") or {}
        if project:
            read = seconds or max(MCP_READ, timeout.get("read", 0))
            upstream["timeout"] = {"connect": 60, "send": 60, **timeout, "read": read}
        else:
            read = timeout.get("read")
            require(type(read) is int and (read == seconds if seconds else read >= MCP_READ),
                    "Scadenza Gateway diversa su "+name)
    selected = [r for r in resources if r["kind"] == "routes" and r["id"] in FILE_ROUTES]
    require(len(selected) == len(FILE_ROUTES) and {r["id"] for r in selected} == FILE_ROUTES,
            "Rotte CSV incomplete")
    for route in selected:
        plugins = route["body"]["plugins"]
        limit = plugins.get("client-control", {})
        require(limit.get("max_body_size") == (10 << 20 if project else BYTES),
                "Limite Gateway diverso su "+route["id"])
        if project:
            limit["max_body_size"] = BYTES
        if route["id"] == UPLOAD:
            functions = plugins["serverless-post-function"]["functions"]
            code, = functions
            for old, new in GUARDS:
                require(code.count(old if project else new) == 1, "Controllo lunghezza MCP diverso")
                if project:
                    code = code.replace(old, new)
            functions[0] = code
    if project:
        gateway(resources)


def compiled_columns(sources):
    """Refuse at collection a module narrower than the typed tables Onboarding admits, on the pinned clean checkouts."""
    checked = {}
    for module, leaf in (("mcp", "csv_binding.go"), ("semantic", "RowModelRemoteConfiguration.java")):
        files = list(Path(sources[module]).rglob(leaf))
        require(len(files) == 1, "Sorgente CSV assente o ambiguo "+leaf)
        require(not files[0].is_symlink(), "Sorgente CSV non regolare")
        checked[module] = files[0]
        text = files[0].read_text("utf-8")
        code = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S).replace("_", "")
        # Only count bounds tied to the width, never unrelated buffer sizes,
        # lines in comments, or a second constant elsewhere in the source.
        width = r"\b\w*(?:columns?|headers?|fields?|cols?|width)\w*\b"
        bounds = re.findall(width+r"\s*(?:int\s*)?(?:[:=<>!]+|,)\s*([1-9]\d*)\b", code, re.I)
        bounds += re.findall(r"len\(\s*"+width+r"\s*\)\s*[<>]=?\s*([1-9]\d*)\b", code, re.I)
        require(len(set(bounds)) == 1 and TYPED_COLUMNS <= int(bounds[0]) <= COLUMNS,
                f"{leaf}: limite di colonne assente, discorde o sotto {TYPED_COLUMNS}")
    return checked
