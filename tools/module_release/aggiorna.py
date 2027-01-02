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

from . import contract, history, provenance, transport
from tools.platform_restart import identity, profile as restart
from tools.release_kit.store import Wait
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


def stored_id(path, ids):
    """The CI runner may name an image by its configuration. Our Docker uses the OCI manifest, as at first installation."""
    with zipfile.ZipFile(path) as z, z.open("image.tar.gz") as archive:
        metadata, _ = contract.image_metadata(archive, False)
    if "index.json" not in metadata:
        return None
    descriptor, = json.loads(metadata["index.json"])["manifests"]
    require(descriptor["digest"] in ids, "IMAGE_ID_CHANGED")
    return descriptor["digest"]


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
        selected["imageId"] = stored_id(local,facts["verifiedImageIds"]) or selected["imageId"]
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


def check_signing_folder(folder, generation):
    # Before A2 accepts a first release the new key is absent from its exclusion list.
    from scripts.a5.ripristina import host
    roots = host.backup_paths(generation, health=True)
    require(not any(folder.is_relative_to(root) for root in roots), "SIGNATURE_BACKUP_ROOT")
    # ProtectHome and PrivateTmp hide these from the boot unit, which verifies the receipt with the public key.
    require(not any(folder.is_relative_to(root) for root in ("/root","/home","/run","/tmp","/var/tmp")),
            "SIGNATURE_BOOT_HIDDEN")


def signing(folder, generation):
    check_signing_folder(folder, generation)
    private_dir(folder)
    key, public = folder/"firma",folder/"firma.der"
    def openssl(*args):
        return subprocess.run(["/usr/bin/openssl",*args],check=True,capture_output=True,
                              stdin=subprocess.DEVNULL,timeout=15).stdout
    if not os.path.lexists(key):
        require(not os.path.lexists(public),"usare una cartella di firma nuova")
        publish(key,openssl("genpkey","-algorithm","ED25519"))
    require(not key.is_symlink() and key.is_file() and key.stat().st_nlink==1 and
            stat.S_IMODE(key.stat().st_mode)==0o600 and key.stat().st_uid==os.geteuid(),
            "verificare titolare e modo 0600 della chiave")
    der = openssl("pkey","-in",key,"-passin","pass:","-pubout","-outform","DER")
    from tools.platform_restart.identity import SPKI
    require(der.startswith(SPKI) and len(der)==len(SPKI)+32,"verificare coppia Ed25519")
    publish(public,der)
    return dict(privateKey=str(key),publicKey=dict(path=str(public),sha256=hashlib.sha256(der).hexdigest()))


def active_signer(anchor):
    current = history.local_binding(anchor, identity.read)
    for public in (anchor["publicKey"], current["publicKey"]):
        path = Path(public["path"])
        identity.custody(path)
        der = history.read_public(path.read_bytes)
        require(der.startswith(identity.SPKI) and len(der) == len(identity.SPKI)+32
                and hashlib.sha256(der).hexdigest() == public["sha256"], "MODULE_RECEIPT_PUBLIC_KEY")
    private = Path(current["privateKey"])
    identity.custody(private)
    require(not private.stat().st_mode & 0o077, "SIGNATURE_PRIVATE_MODE")
    result = subprocess.run(["/usr/bin/openssl","pkey","-in",private,"-passin","pass:",
                             "-pubout","-outform","DER"], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=15)
    require(result.returncode == 0 and result.stdout == der, "MODULE_RECEIPT_KEY_MISMATCH")
    return current


def release_signer(folder, previous, generation=None):
    if previous:
        anchor = previous["receiptSigning"]
        return anchor, active_signer(anchor)
    anchor = signing(folder, generation)
    return anchor, anchor


def signature_request(module, ci, active, result):
    return dict(module=module,algorithm="Ed25519",document="receipt.json",status="READY",
                publicKey=active["publicKey"],profileSha256=contract.digest(result),
                ciSha256=contract.digest(ci))


def generate(policy,verified,folder,dest):
    module, ci = verified["module"],verified["ci"]
    require(module in MODULES,"verificare modulo")
    contract.validate_ci(ci)
    profile = policy["modules"][module]
    require(set(ci)==set(profile["ci"]) and
            contract.package(dict(ci=ci,inbox=profile["inbox"]))==verified["facts"],
            "verificare coordinate e ricevuta di trasporto")
    previous = policy.get("moduleReleases",{}).get(module)
    signer, active = release_signer(folder,previous,Path(profile["inbox"]).parent.name)
    result = prepare(policy,module,ci,signer)
    request = signature_request(module,ci,active,result)
    for name,obj in (("candidato",dict(module=module,ci=ci)),("richiesta-firma",request),("aggiornamento",result)):
        publish(dest/(name+".json"),encode(obj))


def realign(policy, base, candidate):
    """Only the distributor changes. A2 retains the entire installed history."""
    commit = candidate["commit"]
    require(contract.matches("[0-9a-f]{40}", commit) and candidate == dict(base,commit=commit),
            "DISTRIBUTOR_BASE_CHANGED")
    require(all(policy.get(k) == v for k,v in base.items() if k not in ("modules","gateway","commit"))
            and all(policy["gateway"].get(k) == v for k,v in base.get("gateway",{}).items() if k != "values"),
            "DISTRIBUTOR_SITE_CHANGED")
    return dict(policy,commit=commit)


def _distributor(folder, pin, dest):
    from scripts.a5 import consegna as kit, services
    from tools.release_kit import collect
    require(hashlib.sha256((folder/kit.SUMS).read_bytes()).hexdigest() == pin, "DISTRIBUTOR_PIN")
    kit.build(folder)
    params = kit.parameters(folder/kit.PARAM)
    candidate = read(folder/"ingressi/a2Base.json")
    gen = params["generation"]
    require(collect.ROOT.resolve() == Path("/opt")/(gen+"-deploy")
            and collect.plan()["deploy"] == candidate["commit"], "DISTRIBUTOR_CHECKOUT")
    media = Path("/opt")/(gen+"-media")
    host = services.Host(services.private(str(media/"servizi.json")))
    if host.waits:
        raise TimeoutError
    require(not host.errors and host.local == (not params["runner"]) and host.c["generation"] == gen,
            "DISTRIBUTOR_INSTALLATION")
    done = services.journal_state(host)["done"]
    require(done.keys() == set(services.steps(host)), "DISTRIBUTOR_INSTALLATION")
    if host.local:
        require(done["runner"] == "locale" and host.r["ambiente"] == params["ambiente"] == "produzione"
                and host.c["custodian"] == host.r["custode"] == params["custode"], "DISTRIBUTOR_INSTALLATION")
    else:
        host.archive()
    policy = identity.read(identity.EXECUTOR/"profile.json")
    require("d213Gateway" in policy and set(policy["modules"]) == set(MODULES), "DISTRIBUTOR_INSTALLATION")
    result = realign(policy,host.a2,candidate)
    routes = (folder/"ingressi/routes.json").read_bytes()
    require(json.loads(routes) == dict(host.inputs["routes"],deployCommit=result["commit"]),
            "DISTRIBUTOR_ROUTES")
    publish(dest/"routes.json",routes)
    publish(dest/"distributore.json",encode(result))
    print("Profilo A2 e rotte preparati. Esaminare il piano A2.")


def distributor(folder, pin, dest):
    from scripts.a5.machine import Stop
    try:
        _distributor(folder, pin, dest)
    except Stop:
        raise contract.Held("DISTRIBUTOR_DELIVERY") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action",required=True)
    cmd = actions.add_parser("riallinea", allow_abbrev=False)
    cmd.add_argument("--con-copia", action="store_true")
    cmd.add_argument("kit",type=Path)
    cmd.add_argument("cartella",type=Path)
    cmd.add_argument("--sha256",required=True)
    cmd = actions.add_parser("acquisisci")
    cmd.add_argument("sito",type=Path)
    cmd.add_argument("modulo",choices=MODULES)
    for key in ("run","artefatto","pr"):
        cmd.add_argument("--"+key,type=int,required=True)
    cmd.add_argument("--commit",required=True)
    cmd.add_argument("cartella",type=Path)
    cmd = actions.add_parser("prepara", allow_abbrev=False)
    cmd.add_argument("--con-copia", action="store_true")
    cmd.add_argument("profilo",type=Path)
    cmd.add_argument("ricevuta",type=Path)
    cmd.add_argument("cartella",type=Path)
    cmd.add_argument("--sha256",required=True)
    cmd.add_argument("--firma",required=True,type=Path)
    cmd.add_argument("--schema-invariato",action="store_true",required=True)
    args = parser.parse_args(argv)
    try:
        private_dir(args.cartella)
        if args.action in ("riallinea", "prepara"):
            from scripts.a5 import ripristina
            try:
                ripristina.before_event(args.con_copia)
            except Exception as exc:
                print("Copia non completata. Verificare profilo, riaccensione e ultima copia.", file=sys.stderr)
                return 75 if ripristina.waiting(exc) else 2
        if args.action=="riallinea":
            distributor(args.kit,args.sha256,args.cartella)
        elif args.action=="acquisisci":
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
    except (TimeoutError,ConnectionError,subprocess.TimeoutExpired,http.client.IncompleteRead,BlockingIOError,Wait):
        print("A5_WAIT · Fase",args.action,"· file aggiorna.py · azione ripetere lo stesso comando",file=sys.stderr)
        return 75
    except contract.Held as exc:
        from scripts.a5 import diagnostics
        if str(exc) == "SIGNATURE_BACKUP_ROOT":
            print(diagnostics.notice("SIGNATURE_BACKUP_ROOT",args.action,"firma",
                  "scegliere una directory privata esterna alle radici della copia"),file=sys.stderr)
        elif str(exc) == "SIGNATURE_BOOT_HIDDEN":
            print(diagnostics.notice("SIGNATURE_BOOT_HIDDEN",args.action,"firma",
                  "scegliere una directory stabile come /opt/ouf-firma, fuori da /root, /home, /run e /tmp"),
                  file=sys.stderr)
        elif args.action == "riallinea":
            print(diagnostics.notice("A5_DISTRIBUTOR",args.action,"a2Base.json",
                  "verificare consegna, checkout, profilo installato e rotte"),file=sys.stderr)
        else:
            print(diagnostics.notice("A5_RELEASE",args.action,"aggiorna.py",
                  "verificare candidato, profilo e firma"),file=sys.stderr)
    except (restart.Held,OSError,ValueError,TypeError,KeyError,AttributeError,zipfile.BadZipFile,subprocess.CalledProcessError):
        print("A5_INPUT · Fase",args.action,"· file aggiorna.py · azione verificare ingressi e permessi",file=sys.stderr)
    return 2


if __name__=="__main__":
    sys.exit(main())
