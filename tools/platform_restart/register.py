"""Read-only public projection of the A2 journals. Never emit native or request dictionaries."""
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import stat
import subprocess

from . import identity
from ..module_release import history, messages

UNAVAILABLE = "non documentato"
ERRORS = (identity.Held, history.Held, ImportError, OSError, ValueError, KeyError, TypeError, AttributeError,
          OverflowError, RecursionError, subprocess.SubprocessError)


def approval(policy, state, run):
    """Match the exact single-approval proof produced by mandate.authorize."""
    review = identity.read(state / run / "apply.review")
    window = review["request"].get("windowRun")
    if window:
        if not identity.RUN.fullmatch(window):
            return UNAVAILABLE
        review = identity.read(state / window / "apply.review")
    for user in policy.get("reviewerIds", []):
        if type(user) is int and user > 0 and review.get("review") == identity.digest(
                dict(mandate=review["request"], environmentId=policy.get("environmentId"),
                     approvalIndex=1, reviewerIds=[user])):
            return f"GitHub #{user}" + (f" (finestra {window})" if window else "")
    return UNAVAILABLE


def version(image):
    if isinstance(image, str) and re.fullmatch("sha256:[0-9a-f]{64}", image):
        return image[:19]
    return UNAVAILABLE


def event_time(receipt):
    for key in ("eventAt", "occurredAt", "decidedAt", "approvedAt", "revokedAt", "utc"):
        try:
            stamp = datetime.fromisoformat(receipt.get(key))
            if stamp.tzinfo:
                return stamp.astimezone(timezone.utc).isoformat(), key
        except (ValueError, TypeError, OverflowError):
            continue
    return UNAVAILABLE, "data evento assente o non valida"


def module_record(policy, state, module, profile):
    journal = Path(profile["journal"])
    identity.custody(journal, stat.S_ISDIR)
    h = history.classify(state, journal, module, identity.read)
    issues = [str(identity.OpenTransaction(*p).describe(module)) for p in h.problems]
    attempts = [dict(piano="non pubblicato", stato=history.CLEAN, run=run, **messages.explain(reason))
                for run, reason in sorted(h.clean_runs.items())]
    for source, status in sorted(h.states.items()):
        if not isinstance(source, str) or not identity.HEX.fullmatch(source):
            continue
        row = dict(piano=source[:12], stato=status, run=h.runs.get(source))
        if source in h.closed_by:
            row["superatoDa"] = h.closed_by[source][:12]
        result = h.results.get(source, {})
        if result.get("reason") or status in (history.CHECK, history.SUPERSEDED, history.CLEAN):
            row.update(messages.explain(result.get("reason")))
        attempts.append(row)
    notes = [f"Piano {s[:12]} con documentazione storica incompleta. Verificare l’archivio A2."
             for s in sorted(h.warnings)]
    current = None
    if h.head and h.active:
        source = h.head
        identity.check_publication(identity.publication_profile(policy, module), h.plans[source], journal / source / h.terminal,
                                   state, module, h.active, {})
        restored = h.terminal == "return-receipt.json"
        if restored:
            source = next((s for s, result in h.results.items() if h.states.get(s) == history.SUCCESS
                           and result.get("successorCid", result.get("cid")) == h.active), None)
        image = (h.plans[source].get("ci", {}).get("imageId") if source else h.plans[h.head].get("oldImage"))
        run = h.runs.get(source)
        path = journal / h.head / h.terminal
        since, field = event_time(identity.read(path))
        current = dict(versione=version(image), da=since, fonteData=field,
                       run=run, approvatore=approval(policy, state, run) if run and source not in h.warnings
                       else UNAVAILABLE)
        ci = h.plans.get(source, {}).get("ci", {})
        commit = ci.get("sourceCommit")
        if isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit):
            current["revisione"] = commit[:12]
        if type(ci.get("runId")) is int and ci["runId"] > 0:
            current["runCI"] = ci["runId"]
    return dict(modulo=module, inUso=current, tentativi=attempts, daGuardare=issues, avvisi=notes)


def collect():
    root = identity.EXECUTOR
    with identity.release_locks([dict(executorRoot=root)]):
        state = root / "state"
        identity.custody(state, stat.S_ISDIR)
        policy = identity.read(root / "profile.json")
        records = []
        for module, profile in sorted(policy["modules"].items()):
            identity.require(re.fullmatch("[a-z][a-z0-9-]{0,47}", module), "MODULE_PROFILE_DRIFT")
            try:
                records.append(module_record(policy, state, module, profile))
            except ERRORS as error:
                if isinstance(error, identity.ReleaseError):
                    issue = str(error.describe(module))
                else:
                    code = str(error) if isinstance(error, (identity.Held, history.Held)) else "RELEASE_JOURNAL_UNVERIFIED"
                    issue = messages.describe(code)
                records.append(dict(modulo=module, inUso=None, tentativi=[], avvisi=[], daGuardare=[issue]))
        return dict(fonte="Ricevute locali A2", moduli=records, errori=[])


def render(doc):
    yield doc["fonte"]
    yield from doc["errori"]
    for row in doc["moduli"]:
        current = row["inUso"]
        if current:
            when = (f'dal {current["da"]} ({current["fonteData"]})'
                    if current["da"] != UNAVAILABLE else current["fonteData"])
            yield (f'{row["modulo"]} — {current["versione"]} {when}, '
                   f'run {current["run"] or UNAVAILABLE}, approvatore {current["approvatore"]}')
        else:
            yield row["modulo"] + " — versione in uso non documentata"
        for item in row["tentativi"]:
            line = f'  Piano {item["piano"]}, run {item["run"] or UNAVAILABLE} — {item["stato"]}'
            if "superatoDa" in item:
                line += " dal piano " + item["superatoDa"]
            if "motivo" in item:
                line += f'. {item["soggetto"]} — {item["motivo"]}.'
                if item["stato"] == history.CHECK:
                    line += " Occorre " + item["azione"] + "."
            yield line
        yield from ("  Avviso — " + note for note in row["avvisi"])
        yield from ("  Da guardare — " + issue for issue in row["daGuardare"])


def show(as_json):
    try:
        doc = collect()
    except ERRORS as error:
        issue = str(error) if isinstance(error, identity.ReleaseError) else messages.describe("RELEASE_JOURNAL_INVALID")
        doc = dict(fonte="Ricevute locali A2", moduli=[], errori=[issue])
    print(json.dumps(doc, ensure_ascii=False, sort_keys=True) if as_json else "\n".join(render(doc)))
    return int(bool(doc["errori"]) or any(row["daGuardare"] for row in doc["moduli"]))
