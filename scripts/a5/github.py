"""Letture di preparazione e registrazione esplicita di un runner effimero."""
import hashlib
import json
import os
import re
import shlex
import subprocess
from urllib.parse import quote

from scripts.a5 import consegna as kit
from scripts.a5.diagnostics import DeliveryError
from scripts.a5.machine import require

ENVIRONMENT = "ouf-vps-privileged"


def api(repo, path, *, register=False):
    require(kit.contract.valid_repository(repo), "deploy.repository — indicare proprietario/repository")
    method = "POST" if register else "GET"
    require(not register or path == "/actions/runners/registration-token", "Registrazione non valida")
    proc = subprocess.run(["gh","api","--hostname","github.com","--method",method,"repos/"+repo+path],
                          env=dict(os.environ,GH_PROMPT_DISABLED="1",GH_DEBUG=""),
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    if proc.returncode:
        if not register and b"HTTP 404" in proc.stderr:
            return None
        if re.search(rb"HTTP (408|429|5\d\d)|rate limit|timeout|connection|lookup|EOF",proc.stderr,re.I):
            raise TimeoutError
        raise kit.Stop("GitHub — verificare gh auth status e permessi di "+(
            "registrazione runner" if register else "lettura su "+(path.split("/")[1] if path else "repository")))
    return json.loads(proc.stdout)


def routes(p, commit):
    gen = p["generation"]
    require(kit.m.matches("[a-z][a-z0-9-]{0,40}",gen), "generation — indicare la generazione del server")
    return dict(contract="ouf.install-routes.v1",repository=p["deploy"]["repository"],deployCommit=commit,
                hosts=[dict(label="label-"+gen,runnerSha256=kit.m.seed.digest((gen+"-a2").encode()),
                            instances={role:role for role in kit.d213.MODULES})])


def route_bytes(doc):
    # gh secret set accepts stdin and can trim the final line break.
    return kit.encode(doc).rstrip(b"\n")


def inspect(p, doc):
    a = p["deploy"]
    repo = a["repository"]
    root = "repos/"+repo
    errors = []
    def check(ok, field, action):
        if not ok:
            errors.append("GitHub — "+field+" — "+action)
    info = api(repo,"")
    require(info and info["full_name"] == repo, "deploy.repository — verificare nome e accesso con gh repo view")
    branch = info["default_branch"]
    ref = "/branches/"+quote(branch,safe="")
    head = api(repo,ref) or {}
    print("repositoryId",int(info["id"]), "branch", shlex.quote(branch))
    check(info["id"] == a.get("repositoryId"),"deploy.repositoryId",
          f"riportare il risultato di gh api {root} --jq .id nei parametri")
    check(branch == a.get("branch"),"deploy.branch",f"riportare gh api {root} --jq .default_branch nei parametri")
    protection = json.dumps(dict(required_status_checks=None,enforce_admins=True,restrictions=None,
                                 required_pull_request_reviews=dict(required_approving_review_count=1)))
    check(head.get("protected") is True,"ramo predefinito da proteggere, esempio da approvare",
          f"printf '%s' {shlex.quote(protection)} | gh api --method PUT {root}{ref}/protection --input -")
    check(head.get("commit",{}).get("sha") == doc["deployCommit"],"commit diverso dalla consegna",
          f"gh api {root}{ref} --jq .commit.sha e selezionare la versione approvata corrispondente")
    path = "/environments/"+ENVIRONMENT
    env = api(repo,path) or {}
    rules = [row for row in env.get("protection_rules",[]) if row["type"]=="required_reviewers"]
    reviewers = [r for rule in rules for r in rule["reviewers"]]
    users = sorted(int(r["reviewer"]["id"]) for r in reviewers if r["type"]=="User")
    print("environmentId",int(env.get("id",0)), "reviewerIds",users)
    ids = a.get("reviewerIds")
    valid = (isinstance(ids,list) and 1 <= len(ids) <= 6 and all(type(i) is int and i>1 for i in ids)
             and len(set(ids))==len(ids))
    if valid:
        settings = {k:env[k] for k in ("deployment_branch_policy","can_admins_bypass") if k in env}
        for rule in env.get("protection_rules",[]):
            for key in ("wait_timer","prevent_self_review"):
                if key in rule:
                    settings[key] = rule[key]
        payload = json.dumps(dict(settings,reviewers=[dict(type="User",id=i) for i in ids]))
        fix = f"printf '%s' {shlex.quote(payload)} | gh api --method PUT {root}{path} --input -"
    else:
        fix = 'ricavare reviewerIds con gh api "users/$LOGIN" --jq .id e ripetere github'
    check(env.get("name")==ENVIRONMENT, "ambiente "+ENVIRONMENT+" assente",fix)
    check(env.get("id") and env["id"]==a.get("environmentId"),"deploy.environmentId",
          f"riportare gh api {root}{path} --jq .id nei parametri dopo la creazione")
    check(valid and len(rules)==1 and users==sorted(ids) and len(users)==len(reviewers),
          "reviewers User diversi da deploy.reviewerIds",fix)
    digest = hashlib.sha256(route_bytes(doc)).hexdigest()
    for key,value in (("OUF_RUNNER_LABEL",doc["hosts"][0]["label"]),("OUF_INSTALL_ROUTES_SHA256",digest)):
        row = api(repo,"/actions/variables/"+key) or {}
        check(row.get("value")==value,key,f"gh variable set {key} -R {repo} --body {shlex.quote(value)}")
    secret = api(repo,"/actions/secrets/OUF_INSTALL_ROUTES") or {}
    command = f'gh secret set OUF_INSTALL_ROUTES -R {repo} < "$KIT/ingressi/routes.json"'
    check(secret.get("name")=="OUF_INSTALL_ROUTES","segreto rotte assente",command)
    print("GitHub non restituisce i byte del segreto. Li verifica intent. Per riallinearli usare", command)
    return errors


def pages(repo, path, key):
    rows = []
    total = None
    page = 1
    while True:
        response = api(repo, path+"?per_page=100&page="+str(page))
        if not isinstance(response,dict) or not isinstance(response.get(key),list):
            raise TimeoutError
        if total is None:
            total = response.get("total_count")
        batch = response[key]
        if (type(total) is not int or response.get("total_count") != total
                or len(batch) != min(100, total-len(rows))):
            raise TimeoutError
        rows.extend(batch)
        if len(rows) == total:
            if page > 1 and (any(type(row.get("id")) is not int for row in rows)
                             or len({row["id"] for row in rows}) != total):
                raise TimeoutError
            return rows
        page += 1


def waiting(cfg, label, run_id):
    require(type(run_id) is int and run_id>0,"runner — indicare l'ID del run")
    base = "/actions/runs/"+str(run_id)
    repo = cfg["repository"]
    run = api(repo,base)
    flows = {"module-install","d213-databases","gateway-release",
             *(name+"-module-release" for name in kit.d213.MODULES)}
    require(run and run["id"]==run_id and run["head_sha"]==cfg["commit"] and run["head_branch"]==cfg["branch"]
            and run["event"]=="workflow_dispatch" and run["repository"]["id"]==run["head_repository"]["id"]==cfg["repositoryId"]
            and run["path"] in {".github/workflows/"+f+".yml" for f in flows},
            "runner — verificare repository, ramo, commit e workflow del run richiesto")
    attempt = int(run["run_attempt"])
    rows = pages(repo,base+f"/attempts/{attempt}/jobs","jobs")
    jobs = [job for job in rows if job["status"] in ("queued","in_progress")
            and label in job["labels"] and "self-hosted" in job["labels"]]
    if not jobs and run.get("status")=="completed":
        raise kit.Stop("runner — run concluso, verificare le ricevute prima del passo successivo")
    if not jobs:
        print("Nessun lavoro assegnabile. Controllare gh run view",run_id,"-R",repo)
        raise TimeoutError
    require(len(jobs)==1, "runner — più lavori in coda, riconciliare il run")
    job = jobs[0]
    phase = job["name"].split()[0]
    require(phase in ("intent","plan","apply","bootstrap","return","migrate","rollback") and type(job["id"]) is int,
            "runner — verificare il lavoro in coda")
    print("Run",run_id,"tentativo",attempt,run["path"],"lavoro",job["id"],phase,job["status"],flush=True)
    return job


def deposit(path, record, stream):
    """Under the services lock. Never overwrite an unconsumed operator token."""
    raw = stream.read(1025)
    require(re.fullmatch(rb"[A-Za-z0-9_.-]{1,1023}\n?",raw), "Registrazione — richiedere un token nuovo")
    if os.path.lexists(path):
        kit.m.checked_file(path,mode=0o600)
        attempt = kit.services.token_identity(path)
        if not record.exists() or kit.read(record)!=attempt:
            return
    kit.save(path,raw)


def register(cfg, label, run_id, alias):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*",alias),"runner — indicare un alias SSH verificato")
    job = waiting(cfg,label,run_id)
    if job["status"]=="in_progress":
        require(job.get("runner_name")==cfg["runnerName"],"runner — verificare chi sta eseguendo il lavoro")
        return 0
    repo = cfg["repository"]
    found = []
    for runner in pages(repo,"/actions/runners","runners"):
        labels = {item["name"] for item in runner["labels"]}
        if label in labels or runner["name"]==cfg["runnerName"]:
            require(label in labels and runner["name"]==cfg["runnerName"],
                    "runner — riconciliare etichetta e nome già registrati")
            found.append(runner)
    require(len(found) <= 1, "runner — riconciliare le registrazioni duplicate")
    if found:
        runner = found[0]
        if runner["status"] != "online":
            print("RUNNER_OFFLINE — verificare la macchina prima di riconciliare la registrazione", int(runner["id"]))
            raise TimeoutError("RUNNER_OFFLINE")
        if runner["busy"]:
            print("RUNNER_BUSY — attendere la fine del lavoro")
            raise TimeoutError("RUNNER_BUSY")
        print("Runner già attivo")
        return 0
    gen = label.removeprefix("label-")
    require(re.fullmatch("[a-z][a-z0-9-]{0,40}",gen), "runner — controllare la generazione")
    token = api(repo,"/actions/runners/registration-token",register=True)["token"]
    require(kit.m.matches("[A-Za-z0-9_.-]{1,1023}",token),"runner — ripetere la richiesta del token")
    remote = ["sudo","-n","--","/usr/bin/python3","-I","-B",f"/opt/{gen}-deploy/scripts/a5/services.py","runner",
              f"/opt/{gen}-media/servizi.json",kit.contract.digest(cfg)]
    proc = subprocess.run(["ssh","-T","-oForwardAgent=no","-oBatchMode=yes","-oStrictHostKeyChecking=yes",alias,*remote],
                          input=token.encode()+b"\n",capture_output=True,timeout=420)
    if proc.returncode in (75,255):
        raise TimeoutError
    require(proc.returncode==0 and b"Runner attivo" in proc.stdout,
            "runner — controllare il piano A2, l'archivio e la registrazione sul server")
    print("Runner attivo per la coda del repository")
    return 0


def execute(args):
    from tools.release_kit.collect import ROOT, git
    folder = args.cartella if args.action=="runner" else args.consegna
    if folder:
        kit.build(folder)
        p = kit.read(folder/kit.PARAM)
        a2 = kit.read(folder/"ingressi/a2Base.json")
        doc = routes(p,a2["commit"])
        require(p["runner"] and (folder/"ingressi/routes.json").read_bytes()==route_bytes(doc),
                "GitHub — ricomporre le rotte della consegna con runner")
        if args.action=="github":
            require(kit.parameters(args.parametri)==p,"GitHub — ricomporre la consegna con i parametri aggiornati")
    else:
        p = kit.read(args.parametri)
        doc = routes(p,git(ROOT,"rev-parse","HEAD"))
    errors = inspect(p,doc)
    if errors:
        raise DeliveryError("A5_GITHUB", "routes.json", "\n".join(errors))
    if args.action=="runner":
        return register(a2,doc["hosts"][0]["label"],args.run,args.ssh)
    if folder:
        print("Impronta A2 per sudo",kit.contract.digest(a2))
    print("GitHub — configurazione leggibile coerente")
    return 0
