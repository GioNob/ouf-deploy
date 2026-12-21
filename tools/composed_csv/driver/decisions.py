"""Scelte del chatbot. Il revisore ha un canale separato e non delegabile."""
import json
import queue
import re
import threading
import time
from copy import deepcopy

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
    searched = getattr(decisions, "class_search", None)
    if searched is not None and refs:
        # Dopo la ricerca con la descrizione il chatbot sceglie fra le classi trovate,
        # con la stessa descrizione e senza una nuova riga del copione: la raccomandata, altrimenti la prima.
        # La descrizione resta valida finché MCP non applica la scelta (es. TRANSIENT_OWNER_WAIT e nuova lettura).
        selected = row.get("recommendedRef") if row.get("recommendedRef") in refs else refs[0]
        return next(a for a in options if a["rowClassChoice"].get("classRef") == selected)
    abstain = [a for a in options if a["rowClassChoice"].get("action") == "ABSTAIN"]
    if searched is not None and not refs and abstain:
        # La ricerca con la descrizione non è ancora applicata (MCP l'ha rinviata): si ripete la stessa,
        # al massimo tre volte, senza consumare una nuova riga del copione.
        decisions.class_retries = getattr(decisions, "class_retries", 0) + 1
        require(decisions.class_retries <= 3, "nessuna classe trovata con la descrizione della persona")
        return dict(abstain[0], rowClassChoice=dict(abstain[0]["rowClassChoice"], reason=searched))
    choice = decisions.choose(gateway, "class", columns=columns, candidates=refs,
                              recommended=row.get("recommendedRef"))
    require(choice.keys() == {"event", "select", "reason"} and choice["reason"].strip(),
            "scelta della classe non valida")
    selected = choice["select"]
    abstain = [a for a in options if a["rowClassChoice"].get("action") == "ABSTAIN"]
    if selected == "only" and not refs and abstain:
        # Nessuna classe offerta: come il chatbot, ripete la ricerca con la descrizione della persona.
        selected = "abstain"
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
    if selected == "abstain":
        decisions.class_search = choice["reason"].strip()
        return dict(matches[0], rowClassChoice=dict(matches[0]["rowClassChoice"], reason=choice["reason"].strip()))
    return matches[0]


def local_fields(plan):
    return {name for name, spec in plan.get("fields", {}).items()
            if spec.get("target", {}).get("role") == "LOCAL_KEY"}


def without_excluded(plan, excluded):
    """Il piano dopo un'esclusione: nessun campo dipende più da una colonna esclusa."""
    if not plan or not excluded:
        return plan
    fields = {}
    for name, spec in plan.get("fields", {}).items():
        if name in excluded:
            continue
        spec = dict(spec)
        if "dependsOn" in spec:
            kept = [d for d in spec["dependsOn"] if d not in excluded]
            if kept:
                spec["dependsOn"] = kept
            else:
                del spec["dependsOn"]
        fields[name] = spec
    return dict(plan, fields=fields)


def key_fields(plan):
    return set(plan.get("key", [])).union(*(g.get("key", []) for g in plan.get("groups", [])))


def local_key(report, options, reading, answer):
    """MCP chiede se un codice senza proprietà pubblicata può distinguere le righe senza essere pubblicato."""
    require(len(options) == 1, "chiave locale ambigua")
    option = options[0]
    report.exchange("key", "chatbot", "driver")
    require(answer, "uso della chiave solo locale non accettato dalla persona")
    if option.get("rowAction") == "PROPOSE_LOCAL":
        require("csvPlan" not in option and not local_fields(reading), "conferma locale discordante")
        return dict(option, csvPlan=reading)
    plan = option["csvPlan"]
    local = local_fields(plan)
    keys = key_fields(plan)
    # MCP può solo togliere le dipendenze da colonne uscite dal piano (escluse): il resto deve coincidere.
    gone = {d for spec in reading.get("fields", {}).values() for d in spec.get("dependsOn", [])
            if d not in plan.get("fields", {}) and d not in reading.get("fields", {}) and d not in keys}
    reading, compared = without_excluded(reading, gone), without_excluded(plan, gone)
    import json as _j, sys as _s
    print("LOCALKEY lettura:", _j.dumps(reading, ensure_ascii=False), file=_s.stderr)
    print("LOCALKEY offerta:", _j.dumps(plan, ensure_ascii=False), file=_s.stderr)
    require(local <= keys and not local_fields(reading)
            and all(plan.get(k) == reading.get(k) for k in ("grain", "reason", "answer", "key", "groups"))
            and {k: v for k, v in compared["fields"].items() if k not in local}
            == {k: v for k, v in reading["fields"].items() if k not in local},
            "la chiave locale cambia anche altre scelte")
    return option


def selection(item):
    d = item["disposition"]
    pub = d.get("publicationRef", {})
    return dict(name=item["name"], kind=d.get("kind"), term=pub.get("semanticId"),
                dataType=item.get("dataType"), examples=item.get("examples", []),
                alternatives=[a.get("termRef") for a in d.get("alternatives", [])])


def search_again(report, options, items, texts, searched, refused=True):
    """Nuova ricerca delle colonne senza proprietà, mai due volte con lo stesso testo.

    Il testo è quello del registro del chatbot per quella colonna, oppure quello che MCP propone già scritto.
    Prima della proposta la ricerca è facoltativa: senza testi nel registro si prosegue.
    """
    names = {item["ordinal"]: item["name"] for item in items}
    def fresh(ordinal, text):
        return (ordinal, " ".join(text.split()).casefold()) not in searched
    chosen, offered, missing = [], [], []
    for args in options:
        own = []
        for d in args["decisions"]:
            name = names[d["ordinal"]]
            text = next((t for t in texts.get(name, []) if fresh(d["ordinal"], t)), None)
            if text:
                own.append(dict(d, intent=text))
            elif not d.get("intent"):
                missing.append(name)
        if own:
            chosen.append(dict(args, decisions=own))
        elif all(d.get("intent") and fresh(d["ordinal"], d["intent"]) for d in args["decisions"]):
            offered.append(args)
    if not chosen and not refused:
        return None
    require(chosen or offered or not missing,
            "manca nel registro un testo da cercare per la colonna " + ", ".join(dict.fromkeys(missing)))
    ready = chosen or offered
    require(len(ready) == 1, "nuova ricerca assente o ambigua")
    searched.update((d["ordinal"], " ".join(d["intent"].split()).casefold()) for d in ready[0]["decisions"])
    report.exchange("search", "chatbot", "driver")
    report.current["observed"].append(dict(searchAgain=len(searched)))
    return ready[0]


class NoFitBlocked(Exception):
    """La scelta della persona non è applicabile alle alternative di MCP."""


def linked_choice(options, items, reading, intents, attempted, roots):
    """Il catalogo espone il percorso in userMessage. La selezione in reason resta opaca."""
    names = {item["ordinal"]: item["name"] for item in items}
    keys = key_fields(reading)
    candidates = []
    for option in options:
        args = option["arguments"]
        changes = args.get("decisions", [])
        if len(changes) != 1 or changes[0].get("action") != "ADOPT" or not changes[0].get("assessRef"):
            continue
        name = names.get(changes[0]["ordinal"])
        intent = intents.get(name, {})
        if name in attempted or name in keys or intent.get("action") != "link":
            continue
        group = intent["description"]
        label = option.get("userMessage", "")
        same = label.startswith("Lo stesso oggetto descritto da «")
        if same:
            sibling, _, label = label.partition("». ")
            if intents.get(sibling.split("«", 1)[1], {}).get("description") != group:
                continue
        elif label.startswith("Un oggetto diverso. "):
            label = label.removeprefix("Un oggetto diverso. ")
            if group in roots:
                continue
        parts = label.casefold().split(" → ")
        root = parts[0] if len(parts) > 1 else ""
        if root and roots.get(group) and roots[group] != root:
            continue
        words = set(re.findall(r"\w{4,}", group.casefold()))
        overlap = len(words.intersection(re.findall(r"\w+", root)))
        score = (same, bool(root and roots.get(group) == root), overlap, name.casefold() in parts[-1])
        candidates.append((score, name, group, root, args))
    if not candidates:
        return None
    score, name, group, root, args = max(candidates, key=lambda c: c[0])
    if sum(c[0] == score for c in candidates) != 1:
        return None
    attempted.add(name)
    if root:
        roots[group] = root
    return args


def no_fit(options, items, reading, intents):
    # Le ricerche consentite sono già state tentate dal chiamante.
    keys = key_fields(reading)
    names = {item["ordinal"]: item["name"] for item in items}
    exclusions = []
    for args in options:
        batch = []
        for change in args.get("decisions", []):
            if change["action"] != "EXCLUDE":
                continue
            name = names.get(change["ordinal"])
            if name is None:
                raise NoFitBlocked("NO_FIT_CANDIDATE: posizione estranea alla bozza")
            if name not in keys and name in intents:
                batch.append(dict(change, reason=intents[name]["reason"]))
        if batch:
            exclusions.append(dict(args, decisions=batch))
    if len(exclusions) != 1:
        # Solo su stderr: forma delle alternative offerte, per capire il blocco senza tentativi.
        import json, sys
        shape = [[sorted(a), [(c.get("action"), names.get(c.get("ordinal"))) for c in a.get("decisions", [])], {k: v for k, v in a.items() if isinstance(v, str) and k in ("rowAction", "action", "reasonCode")}] for a in options]
        print("NOFIT alternative:", json.dumps(shape, ensure_ascii=False), "intenti:", sorted(intents),
              "chiave:", sorted(keys), file=sys.stderr)
        changes = [d for a in options for d in a.get("decisions", [])]
        if changes and all(d["action"] == "REFORMULATE" and names.get(d["ordinal"]) in keys for d in changes):
            exhausted = dict.fromkeys(names[d["ordinal"]] for d in changes)
            raise NoFitBlocked("NO_FIT_CANDIDATE: testi di ricerca esauriti per " + ", ".join(exhausted))
        raise NoFitBlocked("NO_FIT_CANDIDATE: esclusione assente o ambigua")
    return exclusions[0]


def proposal(gateway, decisions, items, class_ref, revision, feedback, recheck, choice=None):
    """Con choice si ripresenta la stessa lettura del chatbot, dopo una nuova ricerca delle proprietà."""
    columns = {s["name"]: s for s in map(selection, items)}
    choice = deepcopy(choice) or decisions.choose(gateway, "plan", revision=revision, rowClass=class_ref,
                                                  columns=list(columns.values()), feedback=feedback, recheck=recheck)
    taken = deepcopy(choice)
    local = choice.pop("localKey", "")
    intents = choice.pop("noFit", {})
    require(isinstance(intents, dict) and intents.keys() <= columns.keys() and all(
        isinstance(i, dict) and isinstance(i.get("reason"), str) and i["reason"].strip() and (
            i.get("action") == "exclude" and i.keys() == {"action", "reason"}
            or i.get("action") == "link" and i.keys() == {"action", "description", "reason"}
            and isinstance(i["description"], str) and i["description"].strip())
        for i in intents.values()), "intenti NO_FIT_CANDIDATE non validi")
    texts = choice.pop("search", {})
    require(texts.keys() <= columns.keys() and all(
        isinstance(t, list) and t and all(isinstance(x, str) and x.strip() for x in t) for t in texts.values()),
        "testi da cercare non validi")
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
    return plan, local.strip(), taken
