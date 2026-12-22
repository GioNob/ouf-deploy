"""Scelte del chatbot. Il revisore ha un canale separato e non delegabile."""
import json
import queue
import re
import threading
import time
from copy import deepcopy

from .common import digest, fingerprint, parse, require


def plan_offer_matches(offer, reading):
    if offer == reading:
        return True
    # csv_cited.go: Digest(previewObject(raw)), con escaping HTML di encoding/json.
    raw = json.dumps(reading, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    for char in "&<>\u2028\u2029":
        raw = raw.replace(char, f"\\u{ord(char):04x}")
    return offer == dict(grain="Piano conservato. Invia questo riferimento senza modificarlo.",
                         key=["csvPlan"], reason=digest(raw.encode()))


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
        if getattr(gateway, "vocabolari", None) in ("V", "W"):
            from .vocabolari import riservato
            riservato(view)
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
    intent = getattr(decisions, "class_intent", None)
    if searched is not None and refs and intent is None:
        # Dopo la ricerca con la descrizione il chatbot sceglie fra le classi trovate,
        # con la stessa descrizione e senza una nuova riga del copione: la raccomandata, altrimenti la prima.
        # La descrizione resta valida finché MCP non applica la scelta (es. TRANSIENT_OWNER_WAIT e nuova lettura).
        selected = row.get("recommendedRef") if row.get("recommendedRef") in refs else refs[0]
        return next(a for a in options if a["rowClassChoice"].get("classRef") == selected)
    abstain = [a for a in options if a["rowClassChoice"].get("action") == "ABSTAIN"]
    if searched is not None and abstain and intent is None:
        # Anche un rinvio di MCP riusa il motivo, senza consumare un altro evento.
        decisions.class_retries = getattr(decisions, "class_retries", 0) + 1
        require(decisions.class_retries <= 3, "nessuna classe trovata con la descrizione della persona")
        return dict(abstain[0], rowClassChoice=dict(abstain[0]["rowClassChoice"], reason=searched))
    choice = intent or decisions.choose(gateway, "class", columns=columns, candidates=refs,
                                        recommended=row.get("recommendedRef"))
    if "acceptable" in choice:
        names = choice["acceptable"]
        texts = choice.get("search", [choice["intent"]])
        require(choice.keys() - {"search"} == {"event", "intent", "acceptable", "reason"}
                and isinstance(texts, list) and texts and all(isinstance(t, str) and t.strip() for t in texts)
                and choice["intent"].strip() and choice["reason"].strip()
                and isinstance(names, list) and all(isinstance(n, str) and n.strip() for n in names),
                "intento della classe non valido")
        matches = [a for a in options if (ref := a["rowClassChoice"].get("classRef"))
                   and re.split(r"[/#:]", ref)[-1] in names]
        if len(matches) > 1:
            raise NoFitBlocked("più classi accettabili per la riga")
        decisions.class_intent = choice
        if matches:
            return matches[0]
        if not abstain:
            raise NoFitBlocked("nessuna classe accettabile e astensione non offerta")
        require(len(abstain) == 1, "astensione ambigua")
        # Un rinvio sulla stessa revisione non è un nuovo esito della ricerca.
        revision = abstain[0]["expectedRevision"]
        queries = {}
        for text in texts:
            queries.setdefault(normalize(text), text.strip())
        if revision != getattr(decisions, "class_revision", None):
            decisions.class_index = getattr(decisions, "class_index", -1) + 1
            decisions.class_revision = revision
        if decisions.class_index >= len(queries):
            raise NoFitBlocked("nessuna classe accettabile dopo le ricerche: " + ", ".join(queries.values()))
        query = list(queries.values())[decisions.class_index]
        return dict(abstain[0], rowClassChoice=dict(abstain[0]["rowClassChoice"], reason=query))
    else:
        require(choice.keys() == {"event", "select", "reason"} and choice["reason"].strip(),
                "scelta della classe non valida")
        selected = choice["select"]
    if selected == "only" and not refs and abstain:
        # Nessuna classe offerta: come il chatbot, ripete la ricerca con la descrizione della persona.
        selected = "abstain"
    if selected == "only":
        if len(refs) != 1:
            import sys as _s
            print("CLASSI offerte:", sorted(set(refs)), "raccomandata:", row.get("recommendedRef"), file=_s.stderr)
        require(len(refs) == 1, f"classe assente o ambigua ({len(refs)} offerte, {len(set(refs))} distinte)")
        selected = refs[0]
    elif selected == "recommended":
        selected = row.get("recommendedRef")
    if selected == "abstain":
        matches = abstain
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


def after_exclusions(plan, excluded):
    # csv_linked.go:91-109 (detached): EXCLUDE riguarda la disposizione.
    # Sul record resta il motivo originale, anche per un'astensione. Solo il
    # campo escluso perde dependsOn, non chi lo cita. I target restano intatti.
    fields = plan["fields"].copy()
    left = set()
    for name in excluded & fields.keys():
        spec = fields[name]
        if "target" in spec:
            continue
        if spec.get("node") not in (None, "", "record"):
            left.add(spec["node"])
            del fields[name]
        elif spec.get("dependsOn"):
            fields[name] = {k: v for k, v in spec.items() if k != "dependsOn"}
    result = dict(plan, fields=fields)
    if not left:
        return result
    # withoutUnusedNodes: un nodo rimasto senza colonne e senza figli sparisce,
    # poi si riesamina il suo genitore.
    nodes = list(plan.get("nodes") or [])
    while left:
        unused = next((n for n in nodes if n.get("id") in left
                       and all(o.get("parent") != n["id"] for o in nodes)
                       and all(f.get("node") != n["id"] for f in fields.values())), None)
        if unused is None:
            break
        nodes.remove(unused)
        left.add(unused.get("parent"))
    result.pop("nodes", None)
    if nodes:
        result["nodes"] = nodes
    return result


def key_fields(plan):
    return set(plan.get("key", [])).union(*(g.get("key", []) for g in plan.get("groups", [])))


def local_key(report, options, reading, answer, excluded=frozenset()):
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
    # csv_local_key.go:58-85 (withLocalKeys) sostituisce per intero solo
    # componenti della chiave, senza cambiare il resto della lettura TERMS.
    # Se la lettura è già passata dalle esclusioni, le colonne escluse sono staccate.
    keys = set(reading.get("key", []))
    for group in reading.get("groups", []):
        if group["action"] == "INCLUDE":
            keys.update(group["key"])
    def with_keys(base):
        fields = base["fields"].copy()
        for name in local:
            fields[name] = dict(target=dict(node="record", role="LOCAL_KEY", direction="FORWARD"))
        return dict(base, fields=fields)
    require(local and local <= keys and not any("target" in reading["fields"].get(k, {}) for k in local)
            and not local_fields(reading)
            and plan in (with_keys(reading), with_keys(after_exclusions(reading, set(excluded)))),
            "la chiave locale cambia anche altre scelte")
    return option


def selection(item):
    d = item["disposition"]
    pub = d.get("publicationRef", {})
    return dict(name=item["name"], kind=d.get("kind"), term=pub.get("semanticId"),
                dataType=item.get("dataType"), examples=item.get("examples", []),
                alternatives=[a.get("termRef") for a in d.get("alternatives", [])])


def meaning_text(value):
    if isinstance(value, dict):
        value = value.get("it") or value.get("text")
    return " ".join(value.split()) if isinstance(value, str) else ""


def accepted_labels(choice, name):
    """Il significato dichiarato e i nomi equivalenti ammessi dal registro."""
    return [choice.get("meaning", {}).get(name), *choice.get("sameMeaning", {}).get(name, [])]


def matches_meaning(expected, term):
    # Confronto di frasi intere. Le query di ricerca possono essere più generiche.
    def words(value):
        return re.findall(r"[^\W_]+", meaning_text(value).casefold())

    wanted = [w for w in map(words, expected if isinstance(expected, list) else [expected]) if w]
    return bool(not term.get("truncated") and any(words(term.get(k)) in wanted for k in ("label", "definition")))


def normalize(text):
    return " ".join(text.split()).casefold()


def exclusion_reason(choice, name, ordinal, searched):
    plan = choice.get("csvPlan", {})
    if name in key_fields(plan) or name in local_fields(plan):
        raise NoFitBlocked(f"{name}: chiave non escludibile, serve una scelta locale")
    intent = choice.get("noFit", {}).get(name, {})
    reason = intent.get("reason") or plan.get("fields", {}).get(name, {}).get("reason")
    if reason and reason.strip():
        return reason
    expected = choice.get("meaning", {}).get(name)
    if not expected:
        raise NoFitBlocked(f"{name}: significato assente per l’esclusione")
    tried = {text for i, text in searched if i == ordinal}
    queries = [t for t in choice.get("search", {}).get(name, []) if normalize(t) in tried]
    queries.extend(sorted(tried - {normalize(t) for t in queries}))
    details = ", ".join(dict.fromkeys(queries)) or "ricerca iniziale di MCP"
    return f"Nessuna proprietà pubblicata corrisponde a «{expected}» dopo le ricerche: {details}."


def meaning_batch(draft, offers, choice, searched):
    templates = {}
    for args in offers:
        require(args["analysisId"] == draft["analysisId"] and args["batchId"] == draft["tableReviewId"]
                and args["expectedRevision"] == draft["revision"] and args["commandKey"],
                "offerta di significato di altra bozza")
        for change in args["decisions"]:
            key = change["ordinal"], change["action"]
            require(key not in templates or templates[key] == args, "offerta di significato ambigua")
            templates[key] = args

    changes = []
    for item in draft["items"]:
        disp = item["disposition"]
        if disp.get("reasonCode") != "CSV_MEANING_REQUIRED":
            continue
        i, name = item["ordinal"], item["name"]
        expected = choice.get("meaning", {}).get(name)
        require(isinstance(expected, str) and expected.strip(), f"significato assente per {name}")
        searched.update((i, " ".join(text.split()).casefold()) for text in item.get("searchedIntents", []))
        matches = [o for o in disp.get("meaningOptions", []) if matches_meaning(accepted_labels(choice, name), o)]
        reason = f"Per {name} il registro indica «{expected}»."
        if len(matches) == 1 and (i, "ADOPT") in templates:
            term = matches[0]
            require(term.get("termRef") and term.get("assessRef"), "riferimento del termine assente")
            change = dict(ordinal=i, action="ADOPT", assessRef=term["assessRef"], reason=reason)
        else:
            reason = "Nessuna corrispondenza univoca. " + reason
            texts = choice.get("search", {}).get(name, [])
            require(isinstance(texts, list) and all(isinstance(t, str) and t.strip() for t in texts),
                    f"intenzioni di ricerca non valide per {name}")
            intent = next((t for t in texts if (i, " ".join(t.split()).casefold()) not in searched), None)
            if intent and (i, "REFORMULATE") in templates:
                change = dict(ordinal=i, action="REFORMULATE", intent=intent, reason=reason)
                searched.add((i, " ".join(intent.split()).casefold()))
            else:
                change = dict(ordinal=i, action="EXCLUDE", reason=exclusion_reason(choice, name, i, searched))
        require((i, change["action"]) in templates, f"decisione non offerta per {name}")
        changes.append(change)
        if len(changes) == 8:
            break
    require(changes, "pagina di significati vuota: " + ", ".join(
        f"{i['ordinal']} {i['disposition'].get('kind')}/{i['disposition'].get('reasonCode')}" for i in draft["items"])
            + f"; altra pagina {bool(draft.get('nextCursor'))}; offerte {sorted(templates)}")
    first = changes[0]
    return dict(templates[first["ordinal"], first["action"]], decisions=changes)


def search_again(report, options, items, texts, searched, refused=True, local=(), reason=None, suggestions=False):
    """Nuova ricerca delle colonne senza proprietà, mai due volte con lo stesso testo.

    Il testo è quello del registro del chatbot per quella colonna, oppure quello che MCP propone già scritto.
    Prima della proposta la ricerca è facoltativa: senza testi nel registro si prosegue.
    """
    names = {item["ordinal"]: item["name"] for item in items}
    def fresh(ordinal, text):
        return (ordinal, " ".join(text.split()).casefold()) not in searched
    chosen, offered, missing, exhausted = [], [], [], []
    for args in compatible_batches(options, "REFORMULATE"):
        own, suggested = [], []
        for d in args["decisions"]:
            name = names[d["ordinal"]]
            if name in local:
                continue
            text = next((t for t in texts.get(name, []) if fresh(d["ordinal"], t)), None)
            if text:
                own.append(dict(d, intent=text))
            elif d.get("intent") and fresh(d["ordinal"], d["intent"]):
                suggested.append(d)
            elif texts.get(name):
                exhausted.append(name)
            elif not d.get("intent"):
                missing.append(name)
        if own:
            chosen.append(dict(args, decisions=own))
        elif suggested:
            offered.append(dict(args, decisions=suggested))
    if not chosen and not refused and not (suggestions and offered):
        return None
    ready = chosen or offered
    if not ready:
        require(not missing, "manca nel registro un testo da cercare per la colonna " +
                ", ".join(dict.fromkeys(missing)))
        if exhausted:
            raise NoFitBlocked((reason or "REFORMULATE") + ": testi esauriti per " +
                               ", ".join(dict.fromkeys(exhausted)))
        if options and all(names[d["ordinal"]] in local for a in options for d in a["decisions"]):
            raise NoFitBlocked((reason or "REFORMULATE") + ": ricerca offerta solo per chiavi locali")
    require(ready, "nuova ricerca assente")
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


def compatible_batches(options, action):
    """Una sola autorizzazione per posizione. Ogni invio conserva la propria commandKey."""
    seen, batches = {}, []
    for args in options:
        batch = []
        envelope = {k: v for k, v in args.items() if k != "decisions"}
        for change in args.get("decisions", []):
            if change["action"] != action:
                continue
            ordinal = change["ordinal"]
            if ordinal in seen:
                if seen[ordinal] != (envelope, change):
                    raise NoFitBlocked(f"{action} ambiguo: comandi diversi per la posizione {ordinal}")
                continue
            seen[ordinal] = envelope, change
            batch.append(change)
        if batch:
            batches.append(dict(envelope, decisions=batch))
    return batches


def no_fit(options, items, reading, choice, searched):
    keys = key_fields(reading) | local_fields(reading)
    names = {item["ordinal"]: item["name"] for item in items}
    excluded = {item["name"] for item in items if item.get("disposition", {}).get("kind") == "EXCLUDE"}
    for args in compatible_batches(options, "EXCLUDE"):
        batch = []
        for change in args["decisions"]:
            ordinal = change["ordinal"]
            name = names.get(ordinal)
            if name is None:
                raise NoFitBlocked("NO_FIT_CANDIDATE: posizione estranea alla bozza")
            if name not in keys and name not in excluded:
                batch.append(dict(change, reason=exclusion_reason(choice, name, ordinal, searched)))
        if batch:
            return dict(args, decisions=batch)
    changes = [d for a in options for d in a.get("decisions", [])]
    if changes and all(d["action"] == "REFORMULATE" and names.get(d["ordinal"]) in keys for d in changes):
        exhausted = dict.fromkeys(names[d["ordinal"]] for d in changes)
        raise NoFitBlocked("NO_FIT_CANDIDATE: testi di ricerca esauriti per " + ", ".join(exhausted))
    raise NoFitBlocked("NO_FIT_CANDIDATE: esclusione assente per colonne non chiave")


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
    meanings = choice.pop("meaning", {})
    require(isinstance(meanings, dict) and meanings.keys() <= columns.keys() and all(
        isinstance(m, str) and m.strip() for m in meanings.values()), "significati non validi")
    same = choice.pop("sameMeaning", {})
    require(isinstance(same, dict) and same.keys() <= meanings.keys() and all(
        isinstance(v, list) and all(isinstance(m, str) and m.strip() for m in v) for v in same.values()),
        "nomi equivalenti non validi")
    texts = choice.pop("search", {})
    require(texts.keys() <= columns.keys() and all(
        isinstance(t, list) and t and all(isinstance(x, str) and x.strip() for x in t) for t in texts.values()),
        "testi da cercare non validi")
    require(choice.keys() == {"event", "revision", "csvPlan"} and choice["revision"] == revision,
            "revisione della decisione errata")
    require(isinstance(local, str), "risposta sulla chiave locale non valida")
    plan = choice["csvPlan"]
    vocabolari = getattr(gateway, "vocabolari", None) in ("V", "W")
    if vocabolari:
        from .vocabolari import piano
        for item in items:
            if item["name"] == "finitura" and not columns["finitura"]["term"]:
                columns["finitura"]["term"] = (item["disposition"].get("preferred") or {}).get("termRef")
        piano(plan, columns)
    require(not plan.get("valueMaps") and all(("codelist" not in spec or vocabolari and name == "finitura")
            and "valueMapRef" not in spec
            and spec.get("reader") != "VALUE_MAP_V2" for name, spec in plan.get("fields", {}).items()),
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
        if not column["term"] and "target" not in fields.get(name, {}):
            fields.setdefault(name, {}).setdefault("reason", "Astensione. Manca una proprietà pubblicata verificata.")
    return plan, local.strip(), taken
