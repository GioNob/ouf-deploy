"""Consegna A5. Importazione e composizione offline, GitHub solo su richiesta."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(REPO))

from scripts.a5 import diagnostics, machine as m, services, tls_pubblico as tls
from scripts.a5.machine import require, Stop
from scripts.a5.diagnostics import DeliveryError
from tools.module_release import contract
from tools.release_kit.store import Wait
from tools.privileged_executor.gateway_policy import valid_profile
from tools.site_profile import access, authorization, d213, first_features, first_site, ontopia, postgres, recovery, runner

CATALOG_DEFAULTS = REPO/"config/site-profile/cataloghi.json"
LOCK = REPO/"tests/integration/prova-generale.json"
RAW = "raccolta.json"
PARAM = "ingressi/parametri.json"
SUMS = "SHA256SUMS"
IMAGES = ("postgres", "weed", "apisix", "etcd", "keycloak", "m8", "control")
SOURCES = {
    "onboarding": [*(["catalogue/certificate-settings-capabilities.json"] if first_features.enabled("certificates") else []),
                   *authorization.ONBOARDING_SOURCES],
    "gateway": ["control-endpoints.json", "contracts/ouf.codelist-exchange.v1/routes.json", "tools/operational_incidents.py",
                "tools/gateway_operational_collector.py",
                *(["contracts/row-control-routes.schema.json"] if first_features.enabled("references") else []),
                *("ouf-config/capabilities/"+n+".yaml" for n in authorization.GATEWAY_CAPABILITIES)],
    "mcp": ["internal/manifest/capabilities.json", "internal/manifest/codelist_doubts.json",
            "cmd/ouf-mcp/main.go", "internal/adapter/httpclient/clients.go",
            "internal/adapter/httpclient/workload.go", "internal/operational/aggregator.go",
            "internal/kernel/profile_analysis.go", "internal/kernel/kernel.go", "internal/kernel/wait.go"],
}
CATALOG_SOURCES = [
    *("tools/"+name+".py" for name in (
        "materialize_live_catalog", "materialize_semantic_provider", "materialize_semantic_provider_runtime",
        "materialize_semantic_provider_tls", "semantic_provider_admission", "semantic_provider_boundary",
        "semantic_provider_relay", "southbound_security", "live_cache", "live_catalog", "live_gate",
        "live_sparql", "oidc_availability", "retry_after", "csv_lua", "mcp_dispatch_contract",
        "release_family_semantic_mcp", "delegation_functions")),
    *("tools/lua/"+name+".lua" for name in ("admit_semantic_workload", "limit_semantic_provider",
                                           "live_catalog", "oidc_availability", "owner_exit", "retry_after"))]


def sources(live):
    if not live:
        return SOURCES
    files = dict(SOURCES, gateway=SOURCES["gateway"] + CATALOG_SOURCES)
    if first_features.discovery_v2(live):
        files["mcp"] = SOURCES["mcp"] + ["internal/manifest/csv.go","internal/analysis/meaning_metadata.go",
                                         "internal/analysis/csv_live_delivery.go"]
    return files


README = """# Consegna OUF per il server

Segui [Installare OUF e mantenerlo in esercizio](INSTALLARE_OUF.md).
Se hai ricevuto la consegna già preparata, parti dal passo 4.
Prima di avviare qualsiasi script confronta l'impronta di SHA256SUMS
con quella della consegna ricevuta separatamente dal custode.
Conserva questa cartella privata nello stesso percorso anche durante la ripresa.
"""


SITE = ("ambiente","custode","runner","generation","zone","dnsName","address","subnet","etcdSubnet","tenant","realm")


def model():
    return dict(read(HERE/"laboratorio.json"), iamKind="keycloak-ouf", iamExternal={}, postgres={}, csvTerms={},
                quarantineChannel=False, mandateOwnerPath="", backupRecipient="", backupNightly=False, smtp={})


def parameters(path):
    return normalized(read(path))


def normalized(supplied):
    if not isinstance(supplied, dict):
        raise DeliveryError("A5_PARAMETERS", "parametri.json", "fornire un oggetto JSON come da modello")
    defaults = model()
    mandatory = set(SITE)
    if supplied.get("runner") or supplied.get("ambiente") != "laboratorio":
        mandatory = defaults.keys() - {"iamKind", "iamExternal", "tls", "postgres", "csvTerms",
                                       "backupRecipient", "backupNightly", "smtp", "quarantineChannel", "mandateOwnerPath"}
    if isinstance(supplied.get("tls"), dict):
        supplied = dict(supplied, tls=tls.MODEL | supplied["tls"])
    if isinstance(supplied.get("zone"), str):
        for key in ("callback", "officeEmail"):
            defaults[key] = defaults[key].replace(defaults["zone"], supplied["zone"])
    result = {k:v for k,v in defaults.items() if k not in mandatory} | supplied
    validate(result)
    return result


def weekly(p):
    source = p["ontopia"]
    if isinstance(source, dict) and source.get("repository") == "@initial":
        source = dict(source, repository=read(LOCK)["ontopia"][0])
    return ontopia.weekly(source)


def validate(p):
    from scripts.a5.parametri import errors
    # Keep the native registry contract (also used directly by the lab).
    if isinstance(p,dict) and "nativeMode" in p and "nativeSources" in p:
        access.native_registry(p["nativeMode"],p["nativeSources"])
    problems = errors(p, model())
    if problems:
        raise DeliveryError("A5_PARAMETERS", "parametri.json", "\n".join(problems))
    weekly(p)
    tls.options(p)


def read(path):
    return m.parse(path.read_bytes())


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()


def save(path, raw, *, temporary=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=temporary or path.parent, delete=False) as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def hashes(folder):
    files = {}
    for path in sorted(folder.rglob("*")):
        name = path.relative_to(folder).as_posix()
        require(not path.is_symlink() and not getattr(path, "is_junction", lambda: False)()
                and not re.search(r"[\x00-\x1f\\:]", name), name+" — eliminare link o nome non portabile")
        if not path.is_dir() and name != SUMS:
            require(path.is_file(), name+" — fornire un file regolare")
            with path.open("rb") as stream:
                files[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return files


def manifest(files):
    return "".join(f"{pin}  {name}\n" for name, pin in sorted(files.items())).encode()


def differences(expected, actual, action):
    return [name+" — "+("manca" if name not in actual else "impronta diversa")+" — "+action
            for name in sorted(expected) if expected[name] != actual.get(name)]


def check_raw(p, folder, data, files):
    lock = read(LOCK)
    pins = data["files"]
    errors = differences(pins, files, "ripristinare dalla raccolta verificata")
    def check(name, cond):
        if not cond:
            errors.append(name+" — ripetere raccogli in una cartella nuova")
    check(RAW, data["lock"] == contract.digest(lock) and data["runner"] is p["runner"])
    edge = tls.options(p)["profilo"] != "interno"
    images = (*IMAGES, "caddy") if edge else IMAGES
    if first_features.live_catalog(p):
        images = (*images, "catalog-egress")
        check("cataloghi", "sorgenti/catalog-egress.json" in pins)
    if edge:
        check("Caddy", m.matches(tls.PIN, data.get("caddyDigest", "")))
    check(RAW+" moduli e immagini", set(data["modules"]) == set(d213.MODULES)
          and set(data["images"]) == set(images) and type(data["pgUid"]) is int and data["pgUid"] > 0)
    check("codice.bundle", m.matches("[a-f0-9]{40}", data["commit"]))
    for name in ("codice.bundle", "sorgenti/avvio.tar", "ontopia/manifest.json", "ontopia/LICENSE",
                 "ontopia/resources.json", "ontopia/closure.json", "pacchetti/docker.tgz",
                 "pacchetti/containerd.tgz"):
        check(name, name in pins)
    for role, parts in sources(first_features.live_catalog(p)).items():
        for part in parts:
            name = "sorgenti/"+role+"/"+part
            check(name, name in pins)
    adapter = "sorgenti/gateway/tools/operational_incidents.py"
    check(adapter, pins.get(adapter) == access.STORE_SOURCE)
    from tools.site_profile import control
    collector = "sorgenti/gateway/tools/gateway_operational_collector.py"
    check(collector, pins.get(collector) == control.COLLECTOR)
    for suffix in ("InRelease", "Packages"):
        check("pacchetti/indici/"+suffix, any(k.startswith("pacchetti/indici/") and k.endswith(suffix) for k in pins))
    for role in set(m.PACKAGES) - data["packages"].keys():
        check("pacchetti/"+role+".deb", False)
    for role, pin in data["packages"].items():
        name = "pacchetti/"+role+".deb"
        check(name, pins.get(name) == pin["sha256"])
    for role in ("docker", "containerd"):
        name = "pacchetti/"+role+".tgz"
        check(name, pins.get(name) == data[role]["sha256"])
    if p["runner"]:
        name = "pacchetti/runner.tgz"
        check(name, name in pins and pins[name]+"  $archive" in (HERE.parent/"bootstrap-runner.sh").read_text())
    for role in images:
        name = "immagini/"+role+".tar"
        check(name, name in pins and m.matches(contract.IMAGE, data["images"].get(role)))
    for role, (repo, commit, run, prefix, *_) in lock["runs"].items():
        row = data["gateway"] if role == "gateway" else data["modules"][role]
        ci = row["ci"]
        pin = ci["zipSha256"]
        check(RAW+" "+role, (ci["repository"], ci["sourceCommit"], ci["runId"]) == ("GioNob/"+repo, commit, run)
              and (role == "gateway" or ci["artifactPrefix"] == prefix))
        name = "inbox/"+pin+".zip"
        check(name, pins.get(name) == pin and lock["sha256"][role] in (None, pin))
    mcp = data["modules"]["mcp"]
    for key in ("evidence", "m8"):
        pin = lock["sha256"][key]
        name = "inbox/"+pin+".zip"
        check(name, pins.get(name) == pin and (key != "evidence" or pin == mcp["evidenceSha256"]))
    for key in ("schema", "exchange"):
        pin = data[key]
        check("inbox/"+pin+".json", m.matches(contract.SHA, pin) and "inbox/"+pin+".json" in pins)
    require(not errors, "\n".join(errors))
    with (folder/"codice.bundle").open("rb") as stream:
        require(stream.readline().startswith(b"# v") and
                (data["commit"]+" HEAD\n").encode() in [stream.readline(4096) for _ in range(3)],
                "codice.bundle — ricreare dal commit deploy")
    for role, row in data["modules"].items():
        d213._package(dict(module=role, ci=row["ci"]), role)
    proof = read(folder/"inbox"/(data["schema"]+".json"))
    require(contract.digest(proof) == data["schema"] and
            all(proof[k] == mcp["ci"][k] for k in ("imageId", "runId", "runAttempt"))
            and proof["evidenceSha256"] == mcp["evidenceSha256"]
            and all(m.matches(contract.SHA, proof[k]) for k in ("historySha256","targetSchemaSha256")),
            "inbox/"+data["schema"]+".json — ripetere la prova schema MCP")
    matrix = read(folder/"inbox"/(data["exchange"]+".json"))
    require(contract.digest(matrix) == data["exchange"], "inbox/"+data["exchange"]+".json — ripristinare la matrice")


def local_hosts(c, site, services):
    access = site["access"]
    address = str(ipaddress.IPv4Interface(c["address"]).ip)
    names = {c["dnsName"]:address, c["domain"]:services["addresses"]["public"],
             c["iamHost"]:services["addresses"]["iam"],
             access["privateHost"]:services["addresses"]["gateway"],
             access["exchangeHost"]:services["addresses"]["gateway"], access["m8Host"]:access["m8Ip"]}
    require(len(names) == 6 and all(m.matches(r"[a-z0-9.-]+", n) for n in names),
            "Servono nomi distinti per la macchina e gli ingressi")
    if c.get("iamKind") == "existing-iam":
        del names[c["iamHost"]]
    return "".join(f"{ipaddress.IPv4Address(ip)} {name}\n" for name, ip in names.items()).encode()


def catalog(site, params, images, national, networks):
    """Derive private identities from the same site as the mirror and IAM."""
    from tools.ontopia_egress import fence
    from ipaddress import IPv4Network
    a = site["access"]
    if isinstance(params, dict) and "semantic" not in params and "catalogs" not in params:
        defaults = read(CATALOG_DEFAULTS)
        example = read(REPO/"ops/live-catalog.example.json")
        common, = example["semantic"].values()
        options = {entry["id"]:common | defaults["probes"][entry["id"]] for entry in national}
        params = dict(scope=example["gateway"]["scope"], quota=example["gateway"]["quota"],
                      semantic=options) | params
    required = {"bridge", "uplink", "resolver", "exclude_cidrs", "scope", "quota", "semantic"}
    external = a.get("iamKind") == "existing-iam"
    if external:
        required.add("issuerAddress")
    require(isinstance(params, dict) and required <= params.keys() <= required | {"catalogs", "settings"},
            "Parametri dei cataloghi incompleti")
    entries = params.get("catalogs", national)
    subnet = IPv4Network(site["postgres"]["subnet"])
    bridge = IPv4Network(params["bridge"])
    require(bridge.is_private and bridge.prefixlen == 29 and not any(
        bridge.overlaps(IPv4Network(value)) for value in networks.values()), "Ponte cataloghi non separato")
    root = site["root"]
    name = a["installationId"]
    base = "/etc/"+fence.UNIT
    g = dict(installation=name, hostname="catalog-"+name, network=site["postgres"]["network"],
             address=str(subnet[15]), issuer=access.origins(site)["issuer"],
             issuerAddress=params["issuerAddress"] if external else str(subnet[13]),
             workload=a["clients"]["semantic"], tenants=[site["tenant"]], audience=site["audience"],
             scope=params["scope"], quota=params["quota"], uid=a["certificates"]["gateway"]["uid"],
             semanticUid=d213.MODULES["semantic"][0], image=images["apisix"], trust=root+"/ca.pem",
             listener=base+"/listener.pem", key=base+"/listener.key", oidcEnv=base+"/oidc.env",
             semanticSecret=root+"/client-semantic")
    port = dict(control="local", tlsName="egress-"+name, catalogs=entries, image=images["catalog-egress"],
                **{k:params[k] for k in ("resolver", "uplink", "exclude_cidrs")})
    config = dict(gateway=g, fence=port, bridge=str(bridge), semantic=params["semantic"],
                  settings=params.get("settings"))
    from tools.ontopia_egress import gateway
    gateway.validate(config)
    return json.dumps(config, sort_keys=True, allow_nan=False), entries


def bind_catalog(site, policy, params, images, national, networks):
    # The bundle, IAM client and the Semantic inventory are one installation choice.
    require("meaning" in site["access"]["clients"], "Client di verifica dei significati assente")
    site["liveCatalog"], policy["liveCatalogues"] = catalog(site, params, images, national, networks)


def render(p, folder, data):
    from tools.site_profile import csv_limits, foundation
    foundation.numeric_assets(data["images"]["apisix"], read(LOCK)["images"]["apisix"])
    csv_limits.compiled_columns({role: folder/"sorgenti/csv"/role for role in ("semantic", "mcp")})
    settings = tls.options(p)
    gen, net, aux = p["generation"], p["generation"]+"-net", p["generation"]+"-store"
    root, media, code = "/srv/"+gen, "/opt/"+gen+"-media", "/opt/"+gen+"-deploy"
    paths = dict(root=root, bundle=media+"/pacchetti", runner="/home/"+p["runnerAccount"],
                 custodian="/home/"+p["custode"])
    c = dict(generation=gen, previous=dict(absent=True), dnsName=p["dnsName"], address=p["address"],
             domain=settings["api"], iamHost=settings["iam"], iamKind=p.get("iamKind", "keycloak-ouf"),
             custodian=p["custode"], runnerAccount=p["runnerAccount"], paths=paths, network=net,
             networks={net:p["subnet"], aux:p["etcdSubnet"], gen+"-s3":p["storageSubnet"]},
             **{k:data[k] for k in ("packages","docker","containerd","python")})
    if c["iamKind"] == "existing-iam":
        c["iamClients"] = p["iamExternal"]["clientDir"]
    if first_features.live_catalog(p):
        c["meaningVerification"] = True
    m.validate(c)
    cfg = dict(offlineDelivery=True, control=data["images"]["control"], modules=data["modules"], gateway=data["gateway"],
               subnet=p["subnet"], storageSubnet=p["storageSubnet"], weed=data["images"]["weed"],
               recovery=dict(recovery.DEFAULTS, etcd=dict(name=gen+"-etcd", port=2379, network=aux, memoryMiB=256)),
               sources={k:str(folder/"sorgenti"/k) for k in SOURCES})
    if settings["profilo"] != "interno":
        cfg["recovery"]["caddy"] = tls.recovery(gen, net)
    site = first_site.make(PurePosixPath(root), gen, net, cfg, data["schema"], dict(image=data["images"]["postgres"]),
                           data["jdk"], data["pgUid"], code, folder/"inbox", p)
    from tools.module_release import reprocessing
    reprocessing.options(site, [])
    a = site["access"]
    require(a["exchangeSha256"] == data["exchange"], "sorgenti/gateway — riallineare la matrice degli scambi")
    # Validate the empty-origin shape without inventing an engine identity.
    access.spaces(dict(site, origin=dict(site["origin"], networkId=None)), {k:v[0] for k,v in d213.MODULES.items()})
    policy = dict(data["policy"], decisionRef=p["decisionRef"], weekly=weekly(p))
    if first_features.live_catalog(p):
        national = read(folder/"sorgenti/catalog-egress.json")["catalogs"]
        bind_catalog(site, policy, p["liveCatalog"], data["images"], national, c["networks"])
    actual = ontopia.inventory(folder/"ontopia")
    lock = read(LOCK)
    require(all(policy[k] == v for k,v in actual.items()) and policy["commit"] == lock["ontopia"][1]
            and lock["sha256"]["snapshot"] in (None, policy["manifestSha256"]), "ontopia — ripristinare il mirror")
    ontopia.initial(site, policy)
    gw = a["gateway"]
    values = access.gateway_values(site, access.origins(site), access._open_data_projection(access.open_data_settings(a["openData"])))
    access.transport(site, access.verified(folder/"inbox", gw, values))
    socket = site["dockerSocket"]
    a2 = dict(p["deploy"], environment="ouf-vps-privileged", runner=c["runnerAccount"], runnerName=gen+"-a2",
              commit=data["commit"], socket=socket, modules={},
              gateway=first_site.gateway_admin(site))
    require(valid_profile(a2["gateway"]), "ingressi/a2Base.json ? verificare le impostazioni del Gateway")
    label, unit = "label-"+gen, gen+"-runner.service"
    runner.binding(dict(c, runnerName=a2["runnerName"], runnerRepository=a2["repository"],
                        runnerLabel=label, runnerUnit=unit))
    from scripts.a5.github import routes as install_routes, route_bytes
    routes = install_routes(p,data["commit"])
    ip = ipaddress.IPv4Network(p["subnet"])
    s = services.model(edge="caddy" in site["recovery"])
    s.update(machine=media+"/macchina.json", site=root+"/inbox/sito.json", policy=media+"/ingressi/policy.json",
             snapshot=media+"/ontopia", a2Base=media+"/ingressi/a2Base.json", routes=media+"/ingressi/routes.json",
             semanticService=p["semanticService"], sources={k:media+"/sorgenti/"+k for k in SOURCES},
             images={k:data["images"][k] for k in s["images"]},
             addresses=first_site.addresses(p["subnet"], p["etcdSubnet"]))
    s["iam"].update(callback=p["callback"], admin=p["admin"])
    if p.get("smtp"):
        s["smtp"] = p["smtp"]
    if p.get("backupRecipient"):
        s["backupRecipient"] = p["backupRecipient"]
        s["backupNightly"] = p.get("backupNightly", False)
    if "caddy" in site.get("recovery", {}):
        s["tls"] = settings | dict(ambiente=p["ambiente"])
        s["addresses"]["caddy"] = str(ip[14])
    if p["runner"]:
        s["runner"].update(archive=media+"/runner.tgz", tokenFile=root+"/runner.token", label=label, unit=unit)
    else:
        s["runner"] = dict(mode="locale", ambiente=p["ambiente"], custode=p["custode"], label=label,
                           unit=unit, windowHours=p["windowHours"])
    iam_docs = {}
    if c["iamKind"] == "existing-iam":
        from scripts.a5 import iam_esterno
        try:
            iam_docs.update(iam_esterno.bind(p, site, s, media))
        except (Stop, ValueError, KeyError, TypeError, contract.Held):
            raise DeliveryError("A5_IAM", "parametri.json",
                                "verificare iamExternal, emittente, client, ruoli e callback") from None
    errors = services.parameters(s)
    require(not errors, "\n".join(errors))
    docs = {**iam_docs, PARAM:p, "macchina.json":c, "servizi.json":s, "ingressi/sito.json":site,
            "ingressi/policy.json":policy, "ingressi/a2Base.json":a2}
    if "caddy" in site.get("recovery", {}):
        docs["ingressi/firewall.json"] = tls.firewall(p["address"])
    return {k:encode(v) for k,v in docs.items()} | {"LEGGIMI.md":README.encode(),
            "ingressi/routes.json":route_bytes(routes),
            "INSTALLARE_OUF.md":(REPO/"docs/INSTALLARE_OUF.md").read_bytes(),
            "ingressi/hosts":local_hosts(c, site, s),
            "installa.sh":(HERE/"installa.sh").read_text(encoding="utf-8").encode()}


def build(folder, param=None, *, temporary=None):
    files = hashes(folder)
    errors = []
    refused = "consegna.py"
    check = param is None
    if check:
        expected = {}
        try:
            for line in (folder/SUMS).read_text(encoding="utf-8").splitlines():
                pin, sep, name = line.partition("  ")
                if not sep or not name or not m.matches(contract.SHA,pin) or name in expected:
                    errors.append(SUMS+" — rigenerare con componi")
                expected[name] = pin
            errors.extend(differences(expected, files, "ripristinare il file approvato"))
            if manifest(expected) != (folder/SUMS).read_bytes():
                errors.append(SUMS+" — ripristinare il manifesto originale")
        except (OSError, UnicodeError):
            errors.append(SUMS+" — ripristinare il manifesto originale")
        param = folder/PARAM
    try:
        p = parameters(param)
        data = read(folder/RAW)
        check_raw(p, folder, data, files)
        generated = render(p, folder, data)
        d213.check_delivery(json.loads(generated["ingressi/sito.json"]), folder/"inbox",
                            json.loads(generated["ingressi/policy.json"]),
                            [folder/"sorgenti"/k for k in ("onboarding", "mcp", "gateway")])
        for name in files.keys() - data["files"].keys() - generated.keys() - {RAW}:
            errors.append(name+" — rimuovere il file estraneo alla consegna")
        for name, raw in generated.items():
            if check and (files.get(name) != hashlib.sha256(raw).hexdigest() or name not in expected):
                errors.append(name+" — rigenerare con componi")
        if check:
            for name in (data["files"].keys() | {RAW}) - expected.keys():
                errors.append(name+" — ripristinare la voce in "+SUMS)
    except (TimeoutError, subprocess.TimeoutExpired, BlockingIOError, ConnectionError, Wait):
        raise
    except DeliveryError:
        raise
    except Stop as exc:
        refused = diagnostics.position(exc)
        errors.extend(str(exc).splitlines())
    except FileNotFoundError as exc:
        refused = diagnostics.position(exc)
        errors.append(RAW+" — ripristinare con raccogli o componi")
    except (ValueError, KeyError) as exc:
        if str(exc) in (access.MEANING_ERROR, access.REFERENCE_ERROR):
            raise DeliveryError("A5_ARTIFACT", RAW, str(exc)) from None
        # Continuity may append site-specific failures after the public heading.
        if isinstance(exc, ValueError) and str(exc).partition("\n")[0] in diagnostics.TOOL_FAILURES:
            raise DeliveryError("A5_TOOLS", "ingressi/sito.json",
                                "Strumenti ACTIVE incompleti, verificare catalogo e permessi") from None
        refused = diagnostics.position(exc)
        errors.append(RAW+" — correggere gli ingressi e verificare gli artefatti ("+refused+")")
    except Exception as exc:
        refused = type(exc).__name__+" "+diagnostics.position(exc)
        errors.append(RAW+" — verificare parametri e artefatti ("+refused+")")
    if errors:
        if temporary is not None:
            raise DeliveryError("A5_ARTIFACT", RAW, "verificare impronte, inventari e prodotti del kit · controllo "+refused)
        stop = Stop("\n".join(dict.fromkeys(errors)))
        stop.refused = refused
        raise stop
    if not check:
        for name, raw in generated.items():
            pin = hashlib.sha256(raw).hexdigest()
            if files.get(name) != pin:
                save(folder/name, raw, temporary=temporary)
                files[name] = pin
        save(folder/SUMS, manifest(files), temporary=temporary)
        if os.name == "posix":
            (folder/"installa.sh").chmod(0o700)
    print("SHA256SUMS", ontopia.file_hash(folder/SUMS))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sub = commands.add_parser("modello")
    sub.add_argument("ambiente", nargs="?", default="laboratorio", choices=("produzione","laboratorio"))
    sub.add_argument("--cataloghi", action="store_true", help="includi la porta dei cataloghi dal vivo")
    commands.add_parser("parametri").add_argument("parametri",type=Path)
    sub = commands.add_parser("importa")
    sub.add_argument("parametri",type=Path)
    sub.add_argument("kit",type=Path)
    sub.add_argument("cartella",type=Path)
    sub.add_argument("--sha256",required=True)
    sub = commands.add_parser("github")
    sub.add_argument("parametri",type=Path)
    sub.add_argument("--consegna",type=Path)
    sub = commands.add_parser("runner")
    sub.add_argument("cartella",type=Path)
    sub.add_argument("--run",type=int,required=True)
    sub.add_argument("--ssh",required=True)
    commands.add_parser("funzioni").add_argument("parametri", nargs="?", type=Path)
    for action in ("raccogli","componi","controlla"):
        sub = commands.add_parser(action)
        if action != "controlla":
            sub.add_argument("parametri",type=Path)
        sub.add_argument("cartella",type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "funzioni":
            print(*first_features.lines(parameters(args.parametri) if args.parametri else None), sep="\n")
        elif args.action == "modello":
            from scripts.a5.parametri import template
            example = read(CATALOG_DEFAULTS)["example"] if args.cataloghi else None
            print(encode(template(normalized(model()), args.ambiente, example)).decode(), end="")
        elif args.action == "parametri":
            parameters(args.parametri)
            print("Parametri verificati")
        elif args.action == "importa":
            from scripts.a5.versione import importa
            importa(args.parametri,args.kit,args.cartella,args.sha256)
        elif args.action in ("github","runner"):
            from scripts.a5 import github
            return github.execute(args)
        elif args.action == "raccogli":
            from scripts.a5.raccolta import gather
            p = parameters(args.parametri)
            gather(p, args.cartella.resolve())
        else:
            build(args.cartella.resolve(), getattr(args, "parametri", None))
        return 0
    except (TimeoutError, subprocess.TimeoutExpired, ConnectionError, BlockingIOError, Wait):
        print(diagnostics.notice("A5_WAIT",args.action,"consegna.py",
              "attendere la dipendenza e riprendere con gli stessi input"), file=sys.stderr)
        return 75
    except DeliveryError as exc:
        print(diagnostics.notice(exc.code,args.action,exc.file,exc.action), file=sys.stderr)
        return 2
    except (Stop, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, contract.Held,
            subprocess.CalledProcessError) as exc:
        code, file = "A5_DELIVERY", "consegna.py"
        message = "verificare formato, file e prerequisiti"
        if args.action == "importa":
            code, file = "A5_IMPORT", "parametri.json e SHA256SUMS"
            message = "verificare parametri, revisione e distinta del kit"
        elif args.action == "raccogli":
            message += " · controllo "+diagnostics.position(exc)
        elif args.action in ("github","runner"):
            code, file = "A5_RUNNER" if args.action == "runner" else "A5_GITHUB", "routes.json"
            message = "verificare repository, ramo, run, rotte e accesso amministrativo"
        elif args.action in ("componi","controlla"):
            code, file = "A5_ARTIFACT", RAW
            message = "verificare impronte, inventari e prodotti del kit"
            if args.action == "controlla" and isinstance(exc, Stop):
                known = {PARAM,RAW,SUMS,"macchina.json","ingressi/policy.json","servizi.json",
                         "ingressi/sito.json","ingressi/routes.json","ingressi/hosts","LEGGIMI.md",
                         "INSTALLARE_OUF.md","installa.sh","codice.bundle","sorgenti/avvio.tar",
                         "ontopia/LICENSE","ontopia/manifest.json","ontopia/resources.json","ontopia/closure.json",
                         *("pacchetti/"+name+".deb" for name in m.PACKAGES),
                         *("immagini/"+name+".tar" for name in IMAGES)}
                names = {line.partition(" — ")[0] for line in str(exc).splitlines()}
                file = ", ".join(sorted(known & names)) or RAW
            # Solo il punto del controllo: il testo libero può riportare un parametro.
            message += " · controllo "+getattr(exc, "refused", diagnostics.position(exc))
        print(diagnostics.notice(code,args.action,file,message),file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
