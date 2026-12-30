"""Unprivileged workflow client. Summarizes the Gateway plan for approval."""
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / d) for d in ("tools/privileged_executor", "tools")]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_review import approval
from gateway_policy import ID, KINDS, MAX_CHANGE_PATHS, match
from mandate import hex64, intent, validate


RESOURCE_ACTIONS = {"create": "nuova", "update": "modificata", "unchanged": "invariata"}
RETIRE_ACTIONS = {"delete": "da rimuovere", "absent": "già assente"}
ACTIONS = RESOURCE_ACTIONS | RETIRE_ACTIONS
# field_differences uses dot names, list indices, and JSON-quoted map keys.
NAME = r"[A-Za-z0-9_-]+"
STRING = r'"(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\(?:["\\bfnrt]|u[0-9a-f]{4}))*"'
BRACKET = rf"\[(?:0|[1-9][0-9]*|{STRING})\]"
FIELD_PATH = rf"\$|(?:{NAME}|{BRACKET})(?:\.{NAME}|{BRACKET})*"


def path_cell(paths):
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_CHANGE_PATHS + 1:
        raise ValueError
    cells = []
    for index, path in enumerate(paths):
        if index == MAX_CHANGE_PATHS:
            if not match(r"… [1-9][0-9]* altri", path):
                raise ValueError
            cells.append(path)
        else:
            if not match(FIELD_PATH, path):
                raise ValueError
            # GitHub tables split on pipes even within Markdown code spans.
            fence = "`" * (1 + max((len(run) for run in re.findall(r"`+", path)), default=0))
            cells.append(fence + path.replace("|", r"\|") + fence)
    if len(set(paths)) != len(paths):
        raise ValueError
    return ", ".join(cells)


def changes_table(changes, counts):
    if not isinstance(changes, list):
        raise ValueError
    tally = dict.fromkeys(RESOURCE_ACTIONS, 0)
    if "delete" in counts:
        tally["delete"] = 0
    lines = ["| Risorsa | Azione | Campi che cambiano |", "|---|---|---|"]
    resources = []
    previous = (False, -1, "")
    managed_ids, route_ids = set(), set()
    for change in changes:
        if not isinstance(change, dict):
            raise ValueError
        kind, ident, action = change["kind"], change["id"], change["action"]
        if kind not in KINDS or not match(ID, ident) or ident in (".", "..") or action not in ACTIONS:
            raise ValueError
        fields = {"kind", "id", "action"}
        if action == "update":
            fields.add("paths")
        retired = action in RETIRE_ACTIONS
        if retired and ("delete" not in counts or kind != "routes" or ident in managed_ids):
            raise ValueError
        if "externalResolution" in change:
            if retired or change["externalResolution"] is not True:
                raise ValueError
            fields.add("externalResolution")
        if action == "delete" and "reason" in change:
            fields.add("reason")
            if not isinstance(change["reason"], str) or not change["reason"].strip():
                raise ValueError
        elif action == "delete":
            fields.add("supersededBy")
            if not match(ID, change["supersededBy"]) or change["supersededBy"] not in route_ids:
                raise ValueError
        key = retired, KINDS.index(kind), ident
        if set(change) != fields or key <= previous:
            raise ValueError
        previous = key
        if not retired:
            managed_ids.add(ident)
            if kind == "routes":
                route_ids.add(ident)
        if action in tally:
            tally[action] += 1
        paths = path_cell(change["paths"]) if action == "update" else "—"
        label = ACTIONS[action]
        table_label = label
        if "reason" in change:
            reason = " ".join(change["reason"].splitlines())
            label += f" (obsoleta: {reason})"
            # Render reviewed prose as text, including Markdown table delimiters.
            escaped = re.sub(r"([\\|`*_\[\]~])", r"\\\1", html.escape(reason))
            table_label += f" (obsoleta: {escaped})"
        elif action == "delete":
            label += f" (sostituita da {change['supersededBy']})"
            table_label = label
        if "externalResolution" in change:
            label += " (risoluzione esterna)"
            table_label = label
        detail = " (" + ", ".join(change["paths"]) + ")" if action == "update" else ""
        resources.append(f"{kind}/{ident}: {label}{detail}")
        lines.append(f"| `{kind}/{ident}` | {table_label} | {paths} |")
    if tally != counts:
        raise ValueError
    return "\n".join(lines), resources


def return_lines(changes):
    actions = {"create": "ricreare", "update": "ripristinare", "delete": "rimuovere"}
    if not isinstance(changes, list):
        raise ValueError
    lines = ["Ritorno allo snapshot originale"]
    seen = set()
    for row in changes:
        kind, ident = row["kind"], row["id"]
        if (set(row) != {"kind", "id", "action"} or kind not in KINDS or not match(ID, ident)
                or ident in (".", "..") or (kind, ident) in seen):
            raise ValueError
        seen.add((kind, ident))
        lines.append(f"{kind}/{ident} da {actions[row['action']]}")
    return lines if changes else ["Ritorno senza scritture sulle risorse"]


def main():
    env = os.environ
    inputs = json.loads(env["DISPATCH_INPUTS"])
    req = dict(operation="gateway-release", run=env["GITHUB_RUN_ID"], attempt="1",
               commit=env["GITHUB_SHA"])
    if inputs.get("window_run"):
        if inputs["action"] != "release":
            raise ValueError
        req["windowRun"] = inputs["window_run"]
    if inputs["action"] == "return":
        req.update(releaseRun=inputs["releaseRun"], phase=env.get("PHASE", "plan"))
        if req["phase"] == "plan":
            req["receipt"] = inputs["receipt"]
        req["digest"] = env.get("DIGEST") or intent(req)
    else:
        if inputs["action"] == "open-chatbot":
            req["opening"] = "chatbot"
        req.update({k: inputs[k] for k in ("sourceRun", "sourceCommit", "sourcePr", "artifact")})
        req["phase"] = env.get("PHASE", "plan")
        req["digest"] = env.get("DIGEST") or intent(req)
    validate(req, {"gateway": {}, "commit": env["GITHUB_SHA"]})
    summary = []
    facts = []
    if sys.argv[1] == "intent":
        stamp, phase = req["digest"], req["phase"]
        if "releaseRun" in req:
            summary.append("Preparazione del ritorno per il rilascio " + req["releaseRun"])
        else:
            summary.append("Source PR {sourcePr}, commit `{sourceCommit}`, CI run {sourceRun}, artifact {artifact}."
                           .format(**req))
    else:
        wire = json.dumps({"request": req, "token": env.pop("REVIEW_TOKEN")}).encode()
        import time
        deadline = time.monotonic() + 35 * 60
        delays = iter((5, 10))
        while True:
            response = subprocess.run(["/usr/bin/sudo", "-n", "--", "/usr/local/sbin/ouf-a2"],
                                      input=wire, stdout=subprocess.PIPE, check=True)
            result = json.loads(response.stdout)
            if result["status"] != "RETRY":
                break
            if result["digest"] != req["digest"]:
                raise ValueError
            delay = (5 if time.monotonic() + 5 < deadline else 0) if "opening" in req else next(delays, 0)
            if not delay:
                with open(env["GITHUB_STEP_SUMMARY"], "a") as out:
                    print("RETRY Gateway", req["phase"], req["digest"], "Re-run failed jobs", file=out)
                raise SystemExit(75)
            time.sleep(delay)
        status, stamp = result["status"], result["digest"]
        expected = {"plan": "PLANNED", "apply": "APPLIED", "return": "RETURNED"}
        if status != expected[req["phase"]] or not hex64(stamp):
            raise ValueError
        summary.append("Gateway " + status)
        phase = ""
        if status == "PLANNED" and "releaseRun" in req:
            if stamp != req["receipt"]:
                raise ValueError
            facts.append("Rilascio " + req["releaseRun"])
            facts.extend(return_lines(result["returnChanges"]))
            phase = "return"
        elif status == "PLANNED":
            facts.append("Gateway · stato PLANNED")
            if "stage" in result:
                stage = result["stage"]
                if (stage != ("APERTO" if "opening" in req else "AVVIO")
                        or type(result["deferredCount"]) is not int or result["deferredCount"] < 0
                        or type(result["logout"]) is not bool):
                    raise ValueError
                facts.extend([
                    (f"{stage} · Solo ambiente privato, con accesso personale per gli operatori autorizzati."
                     if stage == "AVVIO" else f"{stage} · Gli operatori mantengono l'accesso personale."),
                    "Amministratore HUMAN con token personale per pubblicare la politica. "
                    "Login, callback e pagina THS dei permessi con sessione personale.",
                    "Logout THS disponibile." if result["logout"] else "Logout THS assente nel bundle.",
                    "Servizi autorizzati con identità propria per politica attiva e scambi tra moduli installati.",
                    f"Destinazioni da verificare prima di attivare le relative rotte spente: {result['deferredCount']}.",
                    "Le pagine pubbliche dei dati e Internet restano chiusi." if stage == "AVVIO" else
                    "Il dominio pubblico espone in lettura il catalogo e i soli dati approvati da una persona."])
                if stage == "AVVIO":
                    facts.append("Restano chiusi chatbot MCP, metadati OAuth, altre pagine THS, proposte MCP e discovery.")
                else:
                    facts.append("Prova interna Semantic riuscita sul frame attivo con candidato OntoPiA e audit verificati. "
                                 "Conferma unica da AVVIO ad APERTO. Gli operatori abilitati accedono anche a chatbot MCP, metadati OAuth, tutta la THS, "
                                 "proposte, discovery e pratica CSV. Confermare M8, policy, catalogo, isolamento e ritorno.")
            elif "opening" in req:
                raise ValueError
            if "recoveringRun" in result:
                facts.append(f"Le risorse corrispondono allo stato precedente o successivo del run sospeso {result['recoveringRun']}.")
                facts.append("Le azioni qui sotto completano il recupero. Il ritorno è elencato a parte.")
                summary.append(f"Live resources match the before or after state of pending run {result['recoveringRun']}.")
            counts = result["counts"]
            count_keys = list(RESOURCE_ACTIONS)
            count_line = "Risorse: {create} nuove, {update} modificate, {unchanged} invariate"
            if "delete" in counts:
                count_keys.append("delete")
                count_line += ", {delete} da rimuovere"
            for key in count_keys:
                if type(counts[key]) is not int or counts[key] < 0:
                    raise ValueError
                summary.append(f"{key} {counts[key]}")
            facts.append(count_line.format(**counts))
            if "changes" in result or "delete" in counts:
                table, resources = changes_table(result["changes"], counts)
                summary.append(table)
                facts.extend(resources)
            if "recoveringRun" in result:
                facts.extend(return_lines(result["returnChanges"]))
            phase = "apply"
        if status == "APPLIED":
            summary.append(f"Return inputs: releaseRun `{req['run']}`, receipt `{stamp}`.")
    if phase:
        summary.append(f"Job `{phase} {stamp}`")
        if phase != "plan" and "windowRun" not in req:
            summary.append("Approvare il job (nessun commento richiesto)")
    with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
        if phase in ("apply", "return") and "windowRun" not in req:
            approval(stream, phase, stamp, facts)
        print(*summary, sep="\n\n", file=stream)
    with open(env["GITHUB_OUTPUT"], "a") as stream:
        print("digest=" + stamp, "phase=" + phase, sep="\n", file=stream)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("GATEWAY_WORKFLOW_REQUEST_FAILED")
