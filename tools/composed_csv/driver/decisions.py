"""Scelte del chatbot. Il revisore ha un canale separato e non delegabile."""
import json
import queue
import threading
import time

from .common import fingerprint, parse, require


def bounded_read(stream, size, remaining):
    # stdin può essere una pipe anche su Windows, dove select() non la supporta.
    received = queue.Queue()

    def read():
        try:
            received.put(stream.readline(size + 1))
        except OSError:
            received.put(b"")

    threading.Thread(target=read, daemon=True).start()
    try:
        return received.get(timeout=max(0, remaining))
    except queue.Empty:
        require(False, "tempo di decisione esaurito")


class Decisions:
    def __init__(self, stream, output=None):
        self.stream, self.output = stream, output

    def choose(self, gateway, event, **view):
        report = gateway.report
        report.exchange(event, "chatbot", "driver")
        limit = gateway.limits["lineBytes"]
        if self.output is not None:
            prompt = {"event": event, **view}
            raw = json.dumps(prompt, ensure_ascii=False).encode() + b"\n"
            require(len(raw) <= limit, "vista oltre limite")
            self.output.write(raw)
            self.output.flush()
            line = bounded_read(self.stream, limit, gateway.end - time.monotonic())
        else:
            line = self.stream.readline(limit + 1)
        require(0 < len(line) <= limit, "decisione assente o troppo grande")
        choice = parse(line)
        require(choice["event"] == event, "decisione fuori sequenza")
        report.current["decisions"].append(fingerprint(choice))
        return choice


def row_class(gateway, decisions, options, row, columns):
    refs = [a["rowClassChoice"]["classRef"] for a in options if a["rowClassChoice"].get("classRef")]
    choice = decisions.choose(gateway, "class", columns=columns, candidates=refs,
                              recommended=row.get("recommendedRef"))
    require(choice.keys() == {"event", "select", "reason"} and choice["reason"].strip(),
            "scelta della classe non valida")
    selected = choice["select"]
    if selected == "only":
        require(len(refs) == 1, "classe assente o ambigua")
        selected = refs[0]
    elif selected == "recommended":
        selected = row.get("recommendedRef")
    if selected == "abstain":
        matches = [a for a in options if a["rowClassChoice"].get("action") == "ABSTAIN"]
    else:
        matches = [a for a in options if selected and a["rowClassChoice"].get("classRef") == selected]
    require(len(matches) == 1, "classe assente o ambigua")
    return matches[0]


def local_fields(plan):
    return {name for name, spec in plan.get("fields", {}).items()
            if spec.get("target", {}).get("role") == "LOCAL_KEY"}


def local_key(report, options, reading, answer):
    """MCP chiede se un codice senza proprietà pubblicata può distinguere le righe senza essere pubblicato."""
    require(len(options) == 1, "chiave locale ambigua")
    plan = options[0]["csvPlan"]
    local = local_fields(plan)
    keys = set(plan.get("key", [])).union(*(g.get("key", []) for g in plan.get("groups", [])))
    require(local <= keys and not local_fields(reading)
            and all(plan.get(k) == reading.get(k) for k in ("grain", "reason", "answer", "key", "groups"))
            and {k: v for k, v in plan["fields"].items() if k not in local}
            == {k: v for k, v in reading["fields"].items() if k not in local},
            "la chiave locale cambia anche altre scelte")
    report.exchange("key", "chatbot", "driver")
    require(answer, "uso della chiave solo locale non accettato dalla persona")
    return options[0]


def selection(item):
    d = item["disposition"]
    pub = d.get("publicationRef", {})
    return dict(name=item["name"], kind=d.get("kind"), term=pub.get("semanticId"),
                dataType=item.get("dataType"), examples=item.get("examples", []),
                alternatives=[a.get("termRef") for a in d.get("alternatives", [])])


def proposal(gateway, decisions, items, class_ref, revision, feedback, recheck):
    columns = {s["name"]: s for s in map(selection, items)}
    choice = decisions.choose(gateway, "plan", revision=revision, rowClass=class_ref,
                              columns=list(columns.values()), feedback=feedback, recheck=recheck)
    local = choice.pop("localKey", "")
    require(choice.keys() == {"event", "revision", "csvPlan"} and choice["revision"] == revision,
            "revisione della decisione errata")
    require(isinstance(local, str), "risposta sulla chiave locale non valida")
    plan = choice["csvPlan"]
    require(not plan.get("valueMaps") and all("codelist" not in spec and "valueMapRef" not in spec
            and spec.get("reader") != "VALUE_MAP_V2" for spec in plan.get("fields", {}).values()),
            "vocabolario non ancora verificato, conservare il valore originale")
    require(not {"approval", "result", "commandKey"}.intersection(plan), "decisione riservata alla THS")
    if revision == 2:
        require(plan.get("answer", "").strip(), "risposta alla rettifica assente")
    keys = [plan["key"]] if "key" in plan else []
    for group in plan.get("groups", []):
        if group["action"] == "INCLUDE":
            group.setdefault("classIri", class_ref)
            keys.append(group["key"])
    require(all(set(key) <= columns.keys() for key in keys), "chiave estranea al CSV")
    fields = plan.setdefault("fields", {})
    require(fields.keys() <= columns.keys(), "campo estraneo al CSV")
    for name, column in columns.items():
        if not column["term"]:
            fields.setdefault(name, {}).setdefault("reason", "Astensione. Manca una proprietà pubblicata verificata.")
    return plan, local.strip()
