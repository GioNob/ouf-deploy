"""Aggiornamento ordinario D-213. Nessuna applicazione, approvazione o firma anticipata."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import zipfile

from . import contract, provenance, transport
from .contract import require

MODULES = ("udp","ingestion","semantic","onboarding","mcp")


def publish(path, raw):
    """Atomic no-clobber publication, including after a lost response."""
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    try:
        try:
            os.link(out.name,path)
        except FileExistsError:
            require(not path.is_symlink() and path.is_file() and path.read_bytes()==raw,
                    "destinazione discordante, conservare i file e scegliere una cartella nuova")
    finally:
        Path(out.name).unlink()
    from tools.platform_restart.profile import sync_dir
    sync_dir(path.parent)


def encode(doc):
    return (json.dumps(doc,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()


def read(path):
    def unique(pairs):
        require(len(dict(pairs))==len(pairs),"campo duplicato, correggere il JSON")
        return dict(pairs)
    require(not path.is_symlink() and path.is_file(),"verificare i file di ingresso")
    return json.loads(path.read_bytes(),object_pairs_hook=unique)


def acquire(site, module, run, artifact, pr, commit, dest):
    """Start with the approved source and GitHub IDs. Never inherit the old image or run."""
    original = site["modules"][module]["ci"]
    require(all(i>0 for i in (run,artifact,pr)) and contract.matches("[a-f0-9]{40}",commit)
            and contract.valid_repository(original["repository"]), "verificare commit, repository, PR e ID")
    selection = dict(module=module,runId=run,artifactId=artifact,pullRequest=pr,sourceCommit=commit,
                     repository=original["repository"],workflow=original["workflow"],artifactPrefix=original["artifactPrefix"])
    receipt = dest/"verificato.json"
    if receipt.exists():
        verified = read(receipt)
        ci = verified["ci"]
        require(all(ci[key]==value for key,value in selection.items() if key!="module")
                and verified["module"]==module,"selezione diversa, usare una nuova cartella")
        facts = contract.package(dict(ci=ci,inbox=str(dest)))
        require(verified["facts"]==facts,"ripristinare la ricevuta e lo ZIP verificati")
        return receipt
    prefix = "repos/"+original["repository"]
    def get(path):
        return transport.github(prefix+path)
    ci = {k:v for k,v in selection.items() if k!="module"}
    ci["sourceTree"] = get("/git/commits/"+commit)["tree"]["sha"]
    meta = get("/actions/artifacts/"+str(artifact))
    digest = meta["digest"]
    require(meta["id"]==artifact and meta["workflow_run"]["id"]==run and meta["expired"] is False
            and meta["name"]==ci["artifactPrefix"]+"-"+str(run)
            and contract.matches("sha256:"+contract.SHA,digest),"verificare pubblicazione e scadenza artefatto")
    pin = digest[7:]
    path = dest/(pin+".zip")
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        inbox = dest if path.exists() else Path(tmp)
        local = inbox/path.name
        if not path.exists():
            with local.open("xb") as out:
                transport.github(f"{prefix}/actions/artifacts/{artifact}/zip",out)
        require(not local.is_symlink() and local.is_file(),"verificare il deposito")
        with local.open("rb") as stream:
            require(contract.checksum(stream)==pin,"ripristinare lo ZIP originale")
        with zipfile.ZipFile(local) as z:
            if module=="mcp":
                require(max(z.getinfo(n).file_size for n in ("source-commit.txt","image-id.txt"))<=1024,
                        "verificare metadati MCP")
                ci.update(publisherFormat=original["publisherFormat"],tag=original["tag"],imageName=original["imageName"],
                          publisherCommit=z.read("source-commit.txt").decode().strip(),
                          sourceBranch=get("/actions/runs/"+str(run))["head_branch"],
                          imageId=z.read("image-id.txt").decode().strip())
            else:
                require(z.getinfo("manifest.json").file_size<=65536,"verificare manifesto CI")
                manifest = json.loads(z.read("manifest.json"))
                ci.update(manifestSchema=original["manifestSchema"],imageId=manifest["imageId"],
                          imageName=manifest["imageTag"].split(":")[0])
        selected = transport.select(ci,run,artifact,transport.github)
        require(selected["zipSha256"]==pin,"artefatto cambiato, verificare la selezione")
        contract.validate_ci(selected)
        facts = contract.package(dict(ci=selected,inbox=str(inbox)),transport=True)
        provenance.verify_tested_tree(selected,facts,get)
        selected.pop("runHead",None)
        if module=="mcp":
            selected["transportSha256"] = facts["transportSha256"]
        transport.publish_zip(local,dest,pin)
    publish(receipt,encode(dict(module=module,ci=selected,facts=facts)))
    return receipt


def prepare(policy,module,ci,signer):
    """The rehearsal supplies a synthetic ZIP. Verification and composition are identical."""
    installed = policy["modules"][module]
    releases = dict(policy.get("moduleReleases",{}))
    old = releases.get(module)
    if old:
        require(old["receiptSigning"]["publicKey"]==signer["publicKey"],"ripristinare la chiave pubblica precedente")
    contract.validate_ci(ci)
    require(ci["zipSha256"]!=installed["ci"]["zipSha256"] and ci["imageId"]!=installed["ci"]["imageId"],
            "selezionare un candidato diverso dall'installazione")
    suffix = ci["zipSha256"][:16]
    base = installed["container"][:70]
    releases[module] = dict(ci=ci,receiptSigning=signer,rollbackCompatible=True,
                            retainedName=base+"-prima-"+suffix,failedName=base+"-respinto-"+suffix)
    result = dict(policy,moduleReleases=releases)
    candidate = contract.ordinary_release(result,module)
    contract.package(candidate)
    return result


def private_dir(folder):
    require(folder.is_absolute() and folder.resolve()==folder, "usare una directory assoluta senza link")
    folder.mkdir(mode=0o700,exist_ok=True)
    if os.name=="posix":
        info = folder.stat()
        require(info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700,
                "verificare titolare e modo 0700 della cartella")


def signing(folder, previous):
    private_dir(folder)
    key, public = folder/"firma",folder/"firma.der"
    def openssl(*args):
        return subprocess.run(["/usr/bin/openssl",*args],check=True,capture_output=True,
                              stdin=subprocess.DEVNULL,timeout=15).stdout
    if not os.path.lexists(key):
        require(not previous and not os.path.lexists(public),"ripristinare la chiave privata del custode")
        publish(key,openssl("genpkey","-algorithm","ED25519"))
    require(not key.is_symlink() and key.is_file() and key.stat().st_nlink==1 and
            stat.S_IMODE(key.stat().st_mode)==0o600 and key.stat().st_uid==os.geteuid(),
            "verificare titolare e modo 0600 della chiave")
    der = openssl("pkey","-in",key,"-passin","pass:","-pubout","-outform","DER")
    from tools.platform_restart.identity import SPKI
    require(der.startswith(SPKI) and len(der)==len(SPKI)+32,"verificare coppia Ed25519")
    publish(public,der)
    return dict(privateKey=str(key),publicKey=dict(path=str(public),sha256=hashlib.sha256(der).hexdigest()))


def generate(policy,verified,folder,dest):
    module, ci = verified["module"],verified["ci"]
    require(module in MODULES,"verificare modulo")
    contract.validate_ci(ci)
    profile = policy["modules"][module]
    require(set(ci)==set(profile["ci"]) and
            contract.package(dict(ci=ci,inbox=profile["inbox"]))==verified["facts"],
            "verificare coordinate e ricevuta di trasporto")
    previous = policy.get("moduleReleases",{}).get(module)
    signer = signing(folder,previous)
    result = prepare(policy,module,ci,signer)
    request = dict(module=module,algorithm="Ed25519",document="receipt.json",status="READY",
                   publicKey=signer["publicKey"],profileSha256=contract.digest(result),
                   ciSha256=contract.digest(ci))
    for name,obj in (("candidato",dict(module=module,ci=ci)),("richiesta-firma",request),("aggiornamento",result)):
        publish(dest/(name+".json"),encode(obj))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action",required=True)
    cmd = actions.add_parser("acquisisci")
    cmd.add_argument("sito",type=Path)
    cmd.add_argument("modulo",choices=MODULES)
    for key in ("run","artefatto","pr"):
        cmd.add_argument("--"+key,type=int,required=True)
    cmd.add_argument("--commit",required=True)
    cmd.add_argument("cartella",type=Path)
    cmd = actions.add_parser("prepara")
    cmd.add_argument("profilo",type=Path)
    cmd.add_argument("ricevuta",type=Path)
    cmd.add_argument("cartella",type=Path)
    cmd.add_argument("--sha256",required=True)
    cmd.add_argument("--firma",required=True,type=Path)
    cmd.add_argument("--schema-invariato",action="store_true",required=True)
    args = parser.parse_args(argv)
    try:
        private_dir(args.cartella)
        if args.action=="acquisisci":
            path = acquire(read(args.sito),args.modulo,args.run,args.artefatto,args.pr,args.commit,args.cartella)
            print("verificato.json SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
            print("ZIP",read(path)["ci"]["zipSha256"]+".zip")
        else:
            verified = read(args.ricevuta)
            require(hashlib.sha256(encode(verified)).hexdigest()==args.sha256
                    and encode(verified)==args.ricevuta.read_bytes(),"controllare impronta della ricevuta")
            generate(read(args.profilo),verified,args.firma,args.cartella)
            print("Profilo e richiesta di firma preparati. Esaminare il piano A2.")
        return 0
    except (TimeoutError,ConnectionError,subprocess.TimeoutExpired,http.client.IncompleteRead,BlockingIOError):
        print(args.action,"— servizio in attesa, ripetere lo stesso comando",file=sys.stderr)
        return 75
    except contract.Held as exc:
        print(args.action,"—",str(exc),"— verificare candidato, profilo e firma",file=sys.stderr)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,zipfile.BadZipFile,subprocess.CalledProcessError):
        print(args.action,"— verificare file privati, ZIP, coordinate CI e coppia Ed25519",file=sys.stderr)
    return 2


if __name__=="__main__":
    sys.exit(main())
