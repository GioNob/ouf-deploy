"""Distinta e consuntivo D-213. Nessuna esecuzione dei comandi generati."""
import argparse
import json
from pathlib import Path
import re
import shlex
import shutil
import stat
import sys
import time

from tools.module_release.contract import digest, matches, SHA
from tools.row_model_profiles import load, release, require
from . import authorization_step, d213, expiry, ontopia, permission, window

MODULES = d213.MODULES
CLI = 'python3 -B -m tools.site_profile.operations '
BASE = '"$BATCH" "$STATE"'
BACK = 'python3 -B -m tools.site_profile.window "$BATCH" "$STATE" --routes "$ROUTES" --return'
AUTH = 'python3 -B -m tools.site_profile.authorization_step "$BATCH" "$DB_SNAPSHOT" "$IAM_SNAPSHOT" --journal "$STATE/authorization.wait"'
BUILD = ('python3 -B -m tools.site_profile.d213 "$SITE" "$OUTPUT" --database-state "$STATE" '
         '--a2-base "$A2" --require-access --ontopia "$POLICY" --artifact-inbox "$INBOX" '
         '--authorization-sources "$ONBOARDING" "$MCP" "$GATEWAY"')
CHECK = (CLI + 'preflight ' + BASE + ' --site "$SITE" --inbox "$INBOX" --approved "$BATCH_SHA" '
         '--expires "$ARTIFACTS" --deadlines "$SCADENZE" --until "$END" --margin "$MARGIN" '
         '--space "$DEST" "$BYTES" --origin "$OBSERVED" --site-sha "$SITE_SHA" --a2-sha "$A2_SHA"')


def repository(profile):
    return " -R " + (shlex.quote(profile["repository"]) if profile is not None else '"${REPO:?}"')


def workflow(name, profile):
    branch = shlex.quote(profile["branch"]) if profile is not None else '"${RIF:?}"'
    return "gh workflow run " + name + repository(profile) + " --ref " + branch


def dispatch(row, profile=None):
    if row["done"]:
        return CLI + "receipt " + BASE
    args = row["inputs"]
    require(args is not None, "Coordinate workflow mancanti")
    if "run" in row:
        return "gh run view " + row["run"] + repository(profile)
    def field(key, value):
        if (key, value) in (("until", "$END"), ("window_run", "$WINDOW_RUN")):
            return key + '="${' + value[1:] + ':?}"'
        return shlex.quote(key + "=" + (str(value).lower() if isinstance(value, bool) else str(value)))
    return workflow(row["workflow"], profile) + "".join(" -f " + field(k, v) for k, v in args.items())


class SizeError(ValueError):
    pass


def check_sizes(site):
    root, storage = Path(site["root"]), site["access"]["storage"]
    files = {"csv-semantic": (root/"csv-semantic", 32),
             "udp-private-value": (root/"udp-private-value", 44),
             "semantic-proposal": (root/"semantic-proposal", 64),
             "mcp-fingerprint": (root/"mcp-fingerprint", 64)}
    if "udp-recovery-cursor" in site.get("secrets", ()):
        files["udp-recovery-cursor"] = (root/"udp-recovery-cursor", 44)
    for role in ("onboarding", "udp", "ingestion"):
        config = Path(storage["root"])/storage["spaces"][role+".config"]["name"]
        files[role+"-owner"] = (config/"owner", 64)
        if role == "onboarding":
            files["cursors"] = (config/"cursors", 64)
    for name, (path, size) in files.items():
        try:
            info = path.lstat()
        except FileNotFoundError:
            info = None
        if not info or not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise SizeError(f"{name} richiede un file regolare di {size} byte")


def counts(schedule):
    return {key:schedule[key] for key in ("github", "thsPermissions", "iamApprovals", "technicalMinimum")}


def plan(batch, state, routes=None, folder=None):
    flow = window.window(batch, state, routes=routes)
    profile = load(folder/"a2.json") if folder and (folder/"a2.json").is_file() else None
    steps = flow["steps"]
    modules = {s["step"]: s for s in steps}
    gateway = modules["Gateway AVVIO"]
    opening = steps[-2]
    rows = []
    def add(owner, change, commands, gate, receipt, back, resume, approval=None):
        rows.append(dict(number=len(rows)+1, owner=owner, change=change, commands=commands,
                         gate=gate, receipt=receipt, resume=resume, approval=approval, **{"return": back}))

    files = batch.get("access", {}).get("files", {})
    auth = iam = None
    if folder:
        for name in ("authorization.json", "iam-additions.json"):
            if name in files:
                check_file(folder/name, files[name])
        if "authorization.json" in files:
            auth = load(folder/"authorization.json")
            card, = auth["proposals"]
            require(auth["confirmations"] == 1 and card["arguments"]["operation"] == "INSTALL_CSV_POLICY"
                    and len(card["arguments"]["entries"]) == authorization_step.POLICY_ENTRIES, "Conteggio THS")
        if "iam-additions.json" in files:
            iam = load(folder/"iam-additions.json")
    again = "Rileggere le stesse fonti e confrontare le impronte."
    retry = "RETRY: riprendere i job falliti dello stesso run e piano. Mai un secondo dispatch."
    isolate = "Isolare i writer, conservare i journal, poi " + BACK
    unchanged = "Nessun effetto applicativo da annullare."
    status = CLI + "receipt " + BASE
    add("gestore", "Verificare dimensioni dei file riservati, fotografia e materiali", [CHECK], "Origine invariata e preflight valido",
        "SHA-256 distinta e origine", unchanged, again)
    add("responsabile", "Controllare la distinta e la revisione A2 prima del voto al passo 6", [CLI+"plan "+BASE+' --routes "$ROUTES"'],
        "Revisione protetta e piano verificati", "Revisione e digest", "Sospendere il rilascio", again)
    add("custode", "Consegnare ZIP, SQL, profili e mirror",
        [workflow(flow["transportWorkflow"], profile)+' -f site_sha256="${SITE_SHA:?}"',
         'python3 -B -m tools.site_profile.ontopia "$SNAPSHOT" --stage "$SITE" "$POLICY"', CHECK],
        "Manifest, SQL e mirror verificati", "Pin inbox e manifest", "Conservare il deposito isolato",
        "Riconfrontare il deposito, mai sovrascrivere un pin.")
    iam_pins = [delta["approvalSha256"] for delta in (iam, auth and auth["iamAfterAccess"])
                if delta and delta["additions"]]
    timers = sorted(k for k in files if re.fullmatch(r"ouf-[a-z0-9-]+-tokens-[a-z0-9-]+\.timer", k))
    add("amministratore IAM", "Applicare le sole aggiunte mancanti e verificare il rinnovo",
        ['cat "$BATCH/iam-additions.json"', 'jq .iamAfterAccess "$BATCH/authorization.json"',
         *(['jq .iamAfterAccess.keycloak "$BATCH/authorization.json"'] if auth and auth["iamAfterAccess"].get("keycloak") else []),
         *["systemctl is-active "+t for t in timers]],
        "Rileggere IAM dopo il primo delta, verificare la base del secondo, gli scope e i token", "approvalSha256 e prova produttori",
        "Ritirare solo le aggiunte nuove inutilizzate", "Ricalcolare il delta sullo stato corrente.",
        dict(where="IAM, nell'ordine indicato", approvalSha256=iam_pins) if iam_pins else None)
    add("gestore archivio", "Preparare SeaweedFS separato e TLS",
        ['python3 -B -m tools.storage.generation prepare "$BATCH/storage.json"', 'ouf-certificati stato'],
        "READY, PUT/GET e diniego incrociato", "Journal storage e scadenze",
        "Isolare il nuovo volume, ripristinare i binding precedenti", "Stesso profilo e journal di generazione.")
    add("DBA", "Creare PostgreSQL 17 separato", [dispatch(steps[0], profile)],
        "READY, CID e sistema distinti", "apply.result", "Conservare istanza e volume isolati", retry,
        "GitHub, distinta per PostgreSQL separato, cinque banche vuote e installazioni di Onboarding, UDP, "
        "Ingestion, Semantic e MCP, deposito e Gateway AVVIO con fotografia APISIX. Conservare i vecchi dati. "
        + ("Distacco della guardia al passo 9 con copia per il ritorno. " if "modules" in batch["origin"] else "")
        + "Verificare impronta e scadenza UTC nel job plan. "
        "Istanza "+digest(batch["instancePlan"]))
    add("DBA", "Creare cinque banche vuote", [status, BUILD],
        "Cinque CREATED dello stesso run, rigenerare e installare A2", "bootstrap.result",
        "Isolare la nuova istanza, nessun downgrade SQL", retry)
    add("gestore", "Recintare upload, automatismi e writer, mantenere revoche e ACK",
        [status], "Writer fermi con restart no. Lasciare PostgreSQL disponibile per i controlli al distacco",
        "CID, configurazioni, storie e code verificati nel piano di distacco",
        "Riaprire solo la linea verificata", "Rileggere code e writer prima di proseguire.")
    if "modules" in batch["origin"]:
        guard = 'python3 -B -m tools.site_profile.detach_guard '
        add("gestore", "Sospendere il vecchio avviatore, fermare PostgreSQL e distaccare la guardia g2",
            [guard+'plan "$BATCH" "$STATE" "$POWER"', guard+'apply "$BATCH" "$STATE" "$POWER" "$DETACH_SHA"'],
            "Coppia ferma, lease BLOCKED o QUIESCED, autorizzazioni negate, nft vuoto e supervisore disabilitato",
            "Copia verificata, dipendenze Docker rilette",
            guard+'restore "$BATCH" "$STATE" "$POWER" "$DETACH_SHA"', "Riprendere solo con la stessa copia verificata.")
    else:
        add("gestore", "Verificare l'assenza di predecessori", [status],
            "Istanza e volumi nuovi", "Ricevuta istanza", isolate, again)
    add("gestore moduli", "Installare Onboarding chiuso, differire gli altri a 13–15",
        [dispatch(modules["onboarding"], profile)], "READY e storia SQL esatta", "apply.result", isolate, retry)
    add("gestore Gateway", "Abilitare Gateway AVVIO e percorso amministrativo",
        [dispatch(gateway, profile)] if gateway["inputs"] else [status], "API HUMAN, login e permessi THS, politica attiva e scambi interni verificati. MCP e dati pubblici chiusi",
        "gateway.apply.result", isolate, retry, "GitHub release, impronta gateway.plan" if gateway["approvals"] else None)
    add("amministratore", "Registrare capacità e pubblicare il bundle iniziale",
        [AUTH, AUTH+' --active "$ACTIVE"'], "ACTIVE verificata e scope temporaneo rimosso",
        "policyRef e versione", "Tenere chiusi gli ingressi",
        "Rileggere la bozza e ACTIVE con authorization_step.",
        "HUMAN_PUBLISH, If-Match 0, "+(auth["bundleSha256"] if auth else "bundleSha256"))
    add("gestore moduli", "Installare Semantic e verificare la copia locale", [dispatch(modules["semantic"], profile)],
        "READY e storia SQL esatta", "apply.result", isolate, retry)
    add("gestore moduli", "Installare UDP e Ingestion e verificare rotte private",
        [dispatch(modules[k], profile) for k in ("udp","ingestion")], "Entrambi READY e storie esatte",
        "Due apply.result", isolate, retry)
    add("responsabile THS", "Preparare e confermare la scheda CSV prima del catalogo",
        [AUTH+' --active "$ACTIVE"', AUTH+' --active "$ACTIVE" --status "$PROPOSAL_STATUS"'],
        "PUBLISHED e ACTIVE versione 2 verificata, ALIGNED", "policyRef, revision, proposedHash",
        "Chiudere le pratiche nuove", "GET della scheda. Senza ID conservare Idempotency-Key e proponente.",
        dict(where=f"THS, {authorization_step.POLICY_COUNT_TEXT} voci, proposedHash e revisione", changes=[card["sha256"]] if auth else None))
    add("gestore moduli", "Preparare M8, rileggere il catalogo, reinstallare A2 e avviare MCP",
        ['python3 -B -m tools.analysis_mandate_deploy.fresh "$BATCH/m8-init.json" "$GATEWAY"',
         BUILD.replace('"$A2"', '"$BATCH/a2.json"')+' --semantic-service "$SEMANTIC_SERVICE"', dispatch(modules["mcp"], profile)],
        "M8 pronto, CSV recintato, MCP 204 e maintenance riuscita", "apply.result e maintenance.proof",
        isolate, retry)
    # All client namespaces exist after MCP. The first cycle resumes the
    # published pairs and the persistent timer retries any unavailable peers.
    tls = (["systemctl enable --now ouf-certificati.timer", "systemctl start ouf-certificati.service"]
           if "ouf-certificati.timer" in files else [])
    add("gestore catalogo", ("Attivare il rinnovo TLS e verificare pubblicazione OntoPiA e indici del passo 16"
                            if tls else "Verificare pubblicazione OntoPiA e indici del passo 16"),
        [*tls, status], "Catalogo ACKED e indici verificati", "Distinta ACKED",
        "Isolare la pubblicazione nuova", "Ripetere la lettura sulle stesse chiavi.")
    add("responsabile CSV", "Verificare worker, poi aprire chatbot e THS e provare la pratica privata fino a UDP",
        [status,
         *([dispatch(opening, profile)] if opening["inputs"] else []),
         'python3 -B -m tools.site_profile.ontopia_check "$BATCH/d213.json" --semantic "$SEMANTIC_SERVICE" '
         '--udp "$UDP_SERVICE" --ingestion "$INGESTION_SERVICE" --source "$SOURCE" --bundle "$BUNDLE" --wait 60'],
        "Worker SUCCEEDED, ACK e lotto visibile", "gateway.plan.opening e outcomeHash",
        "Chiudere chatbot, conservare nuove scritture non visibili sul vecchio sistema",
        "Riaprire la stessa pratica. Difetto del banco se percorso interrotto richiede nuovo avvio.",
        ["GitHub, apertura dopo la verifica interna di Semantic",
         "THS, pratica CSV /trusted-human/onboarding/ su configurationHash e lockVersion"])
    add("responsabile pubblicazione", "Controllare anteprima e decidere Internet",
        [status], "Pagina e formati pubblici senza campi esclusi", "commandId e stato ACTIVE",
        "Chiudere Internet, copie già scaricate non revocabili", "Rileggere stato e commandId prima di decidere.",
        "THS /trusted-human/published-data/, cardHash della pubblicazione")
    add("responsabile", "Accettare mantenendo la vecchia generazione",
        [status+' --proof "$RETURN_PROOF" --review "$RETURN_REVIEW"',
         'python3.13 -I -B scripts/install-ouf-a2.py finish "$BATCH/a2.json"', 'ouf-stato'],
        "Ricevute complete e ritorno verificato", "Consuntivo e accettazione", isolate, again,
        None)
    count = flow["githubApprovals"]
    # One initial publication, one CSV confirmation and one Internet decision.
    decisions = ("publish", "csv", "internet")
    iam_votes = int(bool(iam_pins))
    known = count + auth["confirmations"] + len(decisions) + iam_votes if auth and iam else None
    blockers = []
    if "access" in batch:
        blockers.append("Verificare accesso riservato in AVVIO e isolamento degli ingressi")
    upcoming = flow["next"]
    if "run" in upcoming:
        run = window.run_path(state, upcoming["run"])
        if upcoming["workflow"] == steps[0]["workflow"]:
            rows[5]["commands"] = [status]
            if (run/"plan").is_file():
                proposal = load(run/"plan")
                rows[5]["approval"] += " / "+digest(proposal)+" / "+proposal["request"]["until"]
        upcoming["inspect"] = "gh run view "+run.name+repository(profile)
        upcoming["onlyOnRetry"] = "gh run rerun "+run.name+repository(profile)+" --failed"
    # These are checks or human interfaces. They must never be treated as an apply.
    for row in rows:
        if row["number"] in (2,4,8,9,12,15,18,19,20):
            row["interactive"] = True
    return dict(batchSha256=digest(batch), transportSha256=digest(batch["transport"]), github=dict(before=flow["previousApprovals"], after=count),
                blockers=blockers, thsPermissions=auth and auth["confirmations"], steps=rows, nextA2=upcoming,
                iamApprovals=iam_votes if iam and auth else None,
                technicalMinimum=known,
                semanticDecision=digest(batch["ontopia"]["policy"]) if "ontopia" in batch else None,
                openingAuthorized=False)


def check_file(path, pin):
    require(matches(SHA, pin) and ontopia.file_hash(path) == pin, "Materiale assente o discordante")


def deadlines(report, artifacts, pins, now, end, margin, rows=()):
    require(end > now and margin > 0, "Finestra non valida")
    checked = expiry.instant(report["checkedAt"])
    require(0 <= now-checked <= 36*3600 and expiry.required(rows) <= report["items"].keys(),
            "Scadenze incomplete o obsolete")
    for row in report["items"].values():
        if row.get("temporaryPermission") is True:
            continue
        if row.get("phase") == "in attesa" or row["level"] == expiry.UNKNOWN:
            raise TimeoutError
        until = expiry.instant(row["until"])
        require(until > end+margin and
                row["level"] == expiry.threshold(until-checked, row.get("alerts", [7,14,30,60])),
                "Scadenza o attesa entro il margine")
    for pin in pins:
        row = artifacts["sha256:"+pin]
        require(row["expired"] is False and expiry.instant(row["expires_at"]) > end+margin,
                "Artefatto scaduto o prossimo alla scadenza")


def capacity(spaces):
    required = {}
    for path, size in spaces:
        destination = Path(path)
        require(destination.is_dir() and int(size) > 0, "Destinazione o fabbisogno non valido")
        dev = destination.stat().st_dev
        required[dev] = required.get(dev, 0) + int(size)
        require(shutil.disk_usage(destination).free >= required[dev], "Spazio insufficiente")


class CodeRootError(ValueError):
    pass


def check_code_root(value):
    root = Path(value)
    message = ("access.codeRoot deve essere leggibile da tutti. Verificare la lettura dei file "
               "e i permessi di lettura e attraversamento delle cartelle. Verificare anche il percorso superiore.")
    try:
        if not root.is_absolute() or not root.is_dir():
            raise CodeRootError(message)
        for parent in root.parents:
            if parent.is_symlink() or parent.stat().st_mode & 0o111 != 0o111:
                raise CodeRootError(message)
        pending = [root]
        while pending:
            path = pending.pop()
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode) and mode & 0o555 == 0o555:
                pending.extend(path.iterdir())
            elif not stat.S_ISREG(mode) or mode & 0o444 != 0o444:
                raise CodeRootError(message)
    except (FileNotFoundError, PermissionError, NotADirectoryError):
        raise CodeRootError(message) from None


def preflight(args, batch):
    d213.require_current(batch)
    require(digest(batch) == args.approved, "Distinta diversa dalla revisione")
    check_file(args.site, args.site_sha)
    check_file(args.batch/"a2.json", args.a2_sha)
    site = load(args.site)
    from .recovery import check_memory, limits
    memory = limits(batch["recovery"])
    if sys.platform == "linux":
        check_memory(memory)
    check_sizes(site)
    check_code_root(site["access"]["codeRoot"])
    root = args.site.parent
    require(batch["transport"] == d213.transport_inputs(site)
            and args.inbox.resolve(strict=True) == args.inbox == Path(batch["transport"]["inbox"]),
            "Trasporto discordante")
    d213.inputs(site, root, args.inbox)
    require(load(args.origin) == batch["origin"] == site["origin"] and digest(site["access"]) == batch["access"]["inputSha256"]
            and digest(site["authorization"]) == batch["authorizationSha256"], "Sito discordante")
    release.separate(site, batch["instancePlan"], batch["instanceReceipt"], batch["databases"],
                     batch["modules"], batch["inventories"], batch["receipts"])
    ontopia.snapshot(site["root"], batch["ontopia"]["policy"])
    pins = {row["ci"]["zipSha256"] for row in batch["modules"].values()}
    pins.add(site["modules"]["mcp"]["evidenceSha256"])
    for pin in pins:
        require(matches(SHA, pin), "Pin artefatto")
        check_file(args.inbox/(pin+".zip"), pin)
    for key in (("gateway", "previousGateway") if "modules" in batch["origin"] else ("gateway",)):
        pin = site["access"][key]["ci"]["zipSha256"]
        require(matches(SHA, pin), "Pin Gateway")
        check_file(root/(pin+".zip"), pin)
        if key == "gateway":
            pins.add(pin)
    for pin in (site["modules"]["mcp"]["schemaProofSha256"], site["access"]["exchangeSha256"]):
        require(matches(SHA, pin) and digest(load(root/(pin+".json"))) == pin, "Schema o matrice discordante")
    for name, pin in batch["access"]["files"].items():
        require(re.fullmatch(r"[a-zA-Z0-9._@-]+", name), "Nome materiale")
        check_file(args.batch/name, pin)
    sql = args.batch.resolve()/"sql"
    require(not sql.is_symlink() and all(not f.is_symlink() for f in sql.glob("*.sql")), "Link SQL")
    d213.bootstrap.mcp_scripts(dict(sqlDirectory=str(sql), migrations=batch["inventories"]["mcp"]["history"]))
    profiles = {"instance": batch["instance"]}
    profiles.update({"bootstrap-"+k:v for k,v in batch["databases"].items()})
    profiles.update({k:v for k,v in batch["modules"].items() if k != "mcp" or batch["ontopia"]["phase"] != "BASE"})
    for key, value in profiles.items():
        path = args.batch/(key+".json")
        require(not path.is_symlink() and load(path) == value, "Profilo discordante")
    now, end = time.time(), expiry.instant(args.until)
    metadata = load(args.expires)
    if "artifacts" in metadata:
        metadata = {row["digest"]:row for row in metadata["artifacts"]}
    deadlines(load(args.deadlines), metadata, pins, now, end, args.margin, load(args.batch/"tls.json")["rows"])
    auth = load(args.batch/"authorization.json")
    start = authorization_step.validity(auth)
    require(permission.effective(start, site["access"]["eligibleFrom"]), "Decorrenza permessi diversa")
    capacity(args.space)
    return dict(status="VERIFIED", recovery=memory, hostMemoryChecked=sys.platform == "linux",
                transportSha256=digest(batch["transport"]), batchSha256=args.approved, originSha256=digest(batch["origin"]),
                openingAuthorized=False, **counts(plan(batch, args.state, folder=args.batch)))


def job_times(rows, jobs, run, number, split=None):
    """gh run view --json databaseId,jobs. Idle gaps include runner queueing."""
    if jobs is None:
        return
    directory = window.run_path(jobs, run)
    export = load(directory.with_suffix(".json"))
    require(str(export["databaseId"]) == run, "Run discordante")
    previous = None
    for job in export["jobs"]:
        if job["conclusion"] == "skipped":
            continue
        require(job["conclusion"] == "success", "Job incompleto")
        start, end = map(expiry.instant, (job["startedAt"], job["completedAt"]))
        require(end >= start and (previous is None or start >= previous), "Tempi non sequenziali")
        words = job["name"].split()
        review = words[0] == "review"
        target = (split or {}).get(words[int(review)], number)
        row = rows[target-1]
        gap = 0 if previous is None else start-previous
        duration = end-start
        row["machineMs"] = (row["machineMs"] or 0) + round(1000*(0 if review else duration))
        row["waitMs"] = (row["waitMs"] or 0) + round(1000*(gap + (duration if review else 0)))
        previous = end
    require(previous is not None, "Tempi assenti")


def receipt(batch, state, *, lab=None, timings=None, proof=None, review=None, jobs=None, permissions=None, folder=None):
    """Only fixed labels, verified commits and hashes can leave the private directory."""
    schedule = plan(batch, state, folder=folder)
    rows = [dict(number=s["number"], change=s["change"], status="PLAN", machineMs=None,
                 waitMs=None, evidence=[]) for s in schedule["steps"]]
    def mark(i, status, value):
        rows[i-1].update(status=status)
        rows[i-1]["evidence"].append(digest(value))

    versions = {}
    ci = {k:batch["modules"][k]["ci"] for k in MODULES}
    if "access" in batch:
        ci["gateway"] = batch["access"]["gatewayCI"]
    for k, item in ci.items():
        require(matches(r"[a-f0-9]{40}", item["sourceCommit"]) and matches(SHA, item["zipSha256"]), "Versione")
        versions[k] = dict(commit=item["sourceCommit"], zipSha256=item["zipSha256"])
        if k in MODULES:
            versions[k].update(profileSha256=digest(batch["modules"][k]),
                               historySha256=digest(batch["inventories"][k]["history"]))
    peer = batch["instanceReceipt"]
    if peer:
        require(peer == dict(batch["instancePlan"], status="READY", planSha256=digest(batch["instancePlan"]),
                             postgresCid=peer["postgresCid"], system=peer["system"])
                and matches(SHA, peer["postgresCid"]) and matches(r"[1-9][0-9]*", peer["system"])
                and peer["system"] != batch["origin"].get("sourceSystem") and peer["postgresCid"] != batch["origin"].get("sourceCid"),
                "Istanza discordante")
        mark(6, "READY", peer)
    if batch["status"] == "CREATED":
        require(peer and batch["receipts"].keys() == MODULES.keys(), "Banche incomplete")
        oids = set()
        for k in MODULES:
            db = batch["receipts"][k]
            proposal = d213.bootstrap.proposal(batch["databases"][k], peer)
            require(db == dict(proposal, status="CREATED", planSha256=digest(proposal),
                               databaseOid=db["databaseOid"], roleOid=db["roleOid"])
                    and db["planSha256"] == batch["modules"][k]["generation"]["bootstrapSha256"],
                    "Bootstrap discordante")
            for key in ("databaseOid","roleOid"):
                require(matches(r"[1-9][0-9]*", db[key]) and (key, db[key]) not in oids, "OID discordante")
                oids.add((key, db[key]))
            mark(7, "CREATED", db)
        if batch.get("ontopia", {}).get("phase") == "ACKED":
            mark(17, "ACKED", batch["ontopia"])
        if lab:
            require(batch["ontopia"]["phase"] == "ACKED", "Catalogo non vivo")
        else:
            flow = window.window(batch, state)
            runs = []
            for path in state.glob("*/bootstrap.result"):
                if not re.fullmatch("[1-9][0-9]{0,19}", path.parent.name):
                    continue
                records = load(path)
                if records.get("instanceReceipt") == peer:
                    require(records["bootstrapReceipts"] == batch["receipts"]
                            and load(path.parent/"approvals") == ["apply"], "Giornale DB discordante")
                    runs.append(path.parent.name)
            require(len(runs) <= 1, "Giornale DB ambiguo")
            if runs:
                job_times(rows, jobs, runs[0], 6, {"bootstrap":7})
                work = state/runs[0]/"guard-retirement"
                if "modules" not in batch["origin"]:
                    mark(9, "NO_PREDECESSOR", peer)
                elif (work/"detached.json").exists() and not (work/"returning.json").exists() and not (work/"restoring.json").exists():
                    saved = load(work/"backup.json")
                    require(load(work/"detached.json") == dict(plan=digest(saved))
                            and saved["evidence"]["window"] == digest(load(work.parent/"plan")),
                            "Ricevuta distacco discordante")
                    mark(9, "DETACHED", load(work/"detached.json"))
            if flow["steps"][4]["done"]:
                gateway = load(state/"gateway-head")
                opened = flow["steps"][-2]["done"]
                if opened:
                    job_times(rows, jobs, gateway["run"], 18)
                    mark(18, "OPEN", gateway)
                    gateway = load(state/gateway["run"]/"gateway.plan")["parent"]
                mark(11, "AVVIO", gateway)
                job_times(rows, jobs, gateway["run"], 11)
        for k, n in (("onboarding",10), ("semantic",13), ("udp",14), ("ingestion",14), ("mcp",16)):
            if lab:
                result = load(lab/(k+".receipt"))
                approval = load(lab/(k+".approval"))
                profile = batch["modules"][k]
                require(approval["profile"] == digest(profile) and result["planSha256"] == approval["stamp"]
                        and matches(SHA, approval["stamp"]) and result["status"] == "READY"
                        and result["imageId"] == profile["ci"]["imageId"] and matches(SHA, result["cid"])
                        and result["operation"] == "module-install" and matches(SHA, result["frameSha256"])
                        and result["readyHttp"] in profile["readiness"]["acceptStatus"], "Ricevuta laboratorio discordante")
            else:
                result = window.install_receipt(batch, state, k)
                if result and jobs:
                    job_times(rows, jobs, load(state/("module-"+k+".installed"))["run"], n)
            if result:
                mark(n, "READY", result)
        if len(rows[13]["evidence"]) == 1:
            rows[13]["status"] = "PARTIAL"
    if timings is not None:
        measure(rows, timings, digest(batch))
    if permissions:
        profile, snapshot, iam, active, status = permissions
        check_file(profile, batch["access"]["files"]["authorization.json"])
        policy = load(profile)
        outcome = authorization_step.next_action(policy, load(snapshot), authorization_step.read_iam(iam),
                                                 load(active), load(status))
        require(outcome["action"] == "ALIGNED", "Permessi non allineati")
        mark(12, "ACTIVE", policy["bundle"])
        mark(15, "ALIGNED", outcome)
    require((proof is None) == (review is None), "Prova e revisione richieste insieme")
    if proof is not None:
        release.separate_return(batch, review, proof)
        mark(20, "RETURN_VERIFIED_ONLY", review)
    result = dict(batchSha256=digest(batch), transportSha256=schedule["transportSha256"],
                  originSha256=digest(batch["origin"]), versions=versions,
                  steps=rows, returnAvailable=proof is not None, returnProofSha256=digest(proof) if proof else None,
                  simulation=lab is not None, openingAuthorized=False, **counts(schedule))
    return dict(result, receiptSha256=digest(result))


def measure(rows, lines, pin):
    """Read the fixed subset of the rehearsal log, never echo arbitrary text."""
    closed = False
    for line in lines:
        if line.startswith("Fine "):
            _, stamp, lot = line.split()
            require(not closed and stamp == pin and matches(SHA, lot), "Giro diverso")
            for i, outcome in ((18,"LAB_VISIBLE"), (19,"LAB_PUBLIC_REOPENED")):
                rows[i-1]["status"] = outcome
                rows[i-1]["evidence"].append(lot)
            closed = True
        elif line.startswith("Misura "):
            require(not closed, "Giro già chiuso")
            _, number, machine, wait = line.split()
            i, machine, wait = map(int, (number, machine, wait))
            require(1 <= i <= len(rows) and min(machine, wait) >= 0, "Misura non valida")
            row = rows[i-1]
            for k, value in (("machineMs", machine), ("waitMs", wait)):
                row[k] = (row[k] or 0) + value
    require(closed and all(rows[i-1]["machineMs"] is not None for i in (6,7,10,13,14,15,16,17,18,19)),
            "Giro incompleto")
    for row in rows:
        if row["machineMs"] is not None and row["status"] == "PLAN":
            row["status"] = "LAB_ONLY"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("plan", "receipt", "simulate", "preflight"):
        p = commands.add_parser(name)
        p.add_argument("batch", type=Path)
        if name != "simulate":
            p.add_argument("state", type=Path)
        if name == "plan":
            p.add_argument("--routes", type=Path)
        elif name == "receipt":
            p.add_argument("--jobs", type=Path)
            p.add_argument("--permissions", type=Path, nargs=4, metavar=("SNAPSHOT","IAM","ACTIVE","STATUS"))
            p.add_argument("--review", type=Path)
            p.add_argument("--proof", type=Path)
        elif name == "preflight":
            for key in ("site", "inbox", "expires", "deadlines", "origin"):
                p.add_argument("--"+key, type=Path, required=True)
            p.add_argument("--site-sha", required=True)
            p.add_argument("--a2-sha", required=True)
            p.add_argument("--approved", required=True)
            p.add_argument("--until", required=True)
            p.add_argument("--margin", type=int, required=True)
            p.add_argument("--space", nargs=2, action="append", required=True)
    args = parser.parse_args(argv)
    try:
        batch = load(args.batch/"d213.json")
        if args.action == "preflight":
            result = preflight(args, batch)
        elif args.action == "plan":
            result = plan(batch, args.state, load(args.routes) if args.routes else None, args.batch)
        elif args.action == "simulate":
            root = args.batch.parent
            result = receipt(batch, root, lab=root, timings=sys.stdin, folder=args.batch)
        else:
            result = receipt(batch, args.state, folder=args.batch, jobs=args.jobs,
                             permissions=[args.batch/"authorization.json", *args.permissions] if args.permissions else None,
                             proof=load(args.proof) if args.proof else None,
                             review=load(args.review) if args.review else None)
    except (CodeRootError, SizeError, window.restart.Held) as error:
        print(str(error), file=sys.stderr)
        return 2
    except FileNotFoundError:
        print("Materiale mancante", file=sys.stderr)
        return 2
    except OSError:
        print("RETRY", file=sys.stderr)
        return 75
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, d213.contract.Held):
        print("Distinta, materiali, scadenze, spazio o ricevute non verificati", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
