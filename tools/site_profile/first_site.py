"""Construct the D-213 inputs used by both the rehearsal and the offline delivery."""
from datetime import timezone
import ipaddress
import json
from pathlib import Path
import zipfile

from tools.module_release import contract
from tools.row_model_profiles import load, require
from tools.site_profile import access, csv_config, d213, first_features, foundation, postgres
from tools.site_profile.d213 import MODULES

REPO = Path(__file__).resolve().parents[2]
SOCKET = "/var/run/docker.sock"


def gateway_defaults(names):
    refs = dict(delegationKeyEnv="DELEGATION_KEY", sourceRevisionOwnerKeyEnv="ONBOARDING_OWNER_KEY",
                semanticProposalOwnerKeyEnv="PROPOSAL_OWNER_KEY", semanticDiscoveryOwnerKeyEnv="DISCOVERY_OWNER_KEY",
                semanticReadOwnerKeyEnv="READ_OWNER_KEY", ingestionReadOwnerKeyEnv="INGESTION_OWNER_KEY",
                udpReadOwnerKeyEnv="UDP_OWNER_KEY", gatewayOperationalOwnerKeyEnv="GATEWAY_SUMMARY_KEY",
                ingestionOperationalOwnerKeyEnv="INGESTION_SUMMARY_KEY", analysisStartKeyEnv="ANALYSIS_START_KEY")
    values = {"gateway."+name:value for name,value in refs.items()}
    # O signs the short-lived delegation, UDP verifies the separate owner receipt.
    values.update({"gateway.rowModel.onboardingDelegationKeyEnv": refs["sourceRevisionOwnerKeyEnv"],
                   "gateway.rowModel.csvDifferencesReceiptKeyEnv": refs["udpReadOwnerKeyEnv"],
                   "gateway.rowModel.referenceReceiptKeyEnv": refs["udpReadOwnerKeyEnv"]})
    values.update({"gateway.managedUploadMediaTypes":first_features.FILE_MEDIA_TYPES,
                   "revision":"1", "gateway.sourceApi.readTimeoutSeconds":25,
                   "gateway.sourceApi.fetchScope":"ouf.source.api.fetch",
                   "gateway.sourceApi.onboardingReceiptKeyEnv":refs["sourceRevisionOwnerKeyEnv"]})
    for name in names:
        if name.startswith("gateway.rateLimits.") and ".openData." not in name:
            defaults = dict(count=2000, timeWindowSeconds=60, key="remote_addr")
            field = name.rsplit(".",1)[-1]
            if field in defaults:
                values[name] = defaults[field]
    return {k:v for k,v in values.items() if k in names}


def publisher_template():
    modules = {}
    memory = dict(onboarding=1024, udp=1024, ingestion=2048, semantic=2048, mcp=384)
    for name in MODULES:
        fields = contract.MCP_CI_COORDINATES+("transportSha256",) if name=="mcp" else contract.CI_COORDINATES+("artifactPrefix",)
        ci = dict.fromkeys(fields)
        modules[name] = dict(ci=ci,memoryMiB=memory[name])
        if name=="mcp":
            ci["publisherFormat"]="acquisition-mcp"
            modules[name]["evidenceSha256"]=None
        else:
            ci["manifestSchema"]=f"ouf.{name}-tested-image.v1"
    modules["semantic"]["ci"]["artifactPrefix"]="semantic-registry-governed-image"
    gateway = dict(ci=dict.fromkeys(("repository","workflow","pullRequest","runId","runAttempt","artifactId",
                                    "sourceCommit","zipSha256")), values={})
    gateway["ci"]["repository"]="GioNob/ouf-api-gateway"
    return modules, gateway


AUDIENCE = "ouf-api"


def first_clients(site=None):
    from .evidence import PROFILES
    clients = {k:"ouf-"+k for k in (*access.CSV, "semantic")}
    clients.update(control="ouf-control", mcp="ouf-mcp-server", human="ouf-chatbot",
                   identity="ouf-identita", ths="ouf-authorization-ths")
    clients.update({role: "ouf-"+role for role in PROFILES})
    if first_features.enabled("certificates"):
        clients["certificates"] = "ouf-certificati"
    if first_features.live_catalog(site):
        clients["meaning"] = "ouf-meaning"
    return clients


def first_roles(settings):
    roles = dict(recuperoFile="csv", operatore=settings["operatorRole"], titolare="csv",
                 openData="csv", vocabolari="esperto", amministratore=settings["adminRole"],
                 lettore="lettore", scadenza="scadenza")
    if first_features.enabled("references"):
        roles["riferimenti"] = "riferimenti"
    return roles


def sql_directories(cfg):
    sources = cfg["sources"]
    result = {}
    for name in MODULES:
        if name=="mcp":
            result[name] = sources[name]+"/internal/adapter/postgres/migrations"
        else:
            db = sources[name]+"/src/main/resources/db/"
            result[name] = [db+"migration"] + ([db+"lot"] if name=="udp" else [])
    return result


def storage_profile(base, name, ip, image, jdk, previous, host):
    from tools.storage import generation as g
    modules = dict(onboarding=11001, udp=11002, ingestion=11003, semantic=11004, mcp=MODULES["mcp"][0])
    spaces = {k: {"name": k, "target": target} for k, target in
              dict(journal="/stato/giornale", authority="/stato/autorita",
                   index="/stato/indice", exports="/tmp", probes="/var/lib/ouf-mcp").items()}
    for module in modules:
        for kind in ("tokens", "config"):
            spaces[module + "." + kind] = {"name": module + "-" + kind, "target": "/" + kind}
    clients = {}
    for role in g.ROLES:
        files = ([("OUF_ONBOARDING_STAGING_ACCESS_KEY_FILE", "access-key"),
                  ("OUF_ONBOARDING_STAGING_SECRET_KEY_FILE", "secret-key")] if role == "onboarding"
                 else [("AWS_SHARED_CREDENTIALS_FILE", "credentials")])
        clients[role] = dict(jdk, name=name + "-" + role, uid=modules[role], destination="/storage",
                             bucket=name + "-" + role, knownKey="health/" + name + "/" + role,
                             credentialFormat="split" if role == "onboarding" else "aws-ini",
                             credentialFiles=[dict(env=k, file=v) for k, v in files],
                             truststore="truststore.p12", application="StorageClient")
    server = dict(name=name, image=image, uid=10001, destination="/config", tlsDir="tls")
    renewal = dict(schema="ouf.seaweedfs.cert-renewal.site.v1", host=host, port=9002,
                   network=base.name, region="us-east-1", server=server, clients=clients,
                   caCommonName=name + " CA", leafDays=2, leafThresholdDays=1, caDays=365, caThresholdDays=60)
    return dict(generation=name, root=str(base / name), previous=previous, modules=modules, spaces=spaces, renewSeconds=3600,
                renewal=renewal, ip=ip, advertiseIp="127.0.0.1", bindIp="127.0.0.1", dataDir="volume",
                configDir="weed-config", dataTarget="/data", tmpTarget="/tmp", memoryBytes=768 << 20,
                tmpBytes=64 << 20, pids=256, cpus=2, timeout=10, volumeMB=32, maxVolumes=128,
                volume=18082, master=19332, filer=18882, clientDirs={r: r + "-s3" for r in g.ROLES},
                identities={r: name + "-" + r for r in (*g.ROLES, "bootstrap")},
                prefixes=dict(onboarding="managed-files/", udp=""), writeProbe="write-test", deniedProbe="denied")


def jdk_profile(image, home, base):
    from tools.storage import generation as g
    row = dict(image=image, java=home + "/bin/java", keytool=home + "/bin/keytool",
               cacerts=home + "/lib/security/cacerts", label="lab")
    for field in ("keytool", "cacerts"):
        row[field + "Sha256"] = g.docker("run", "--pull=never", "--rm", "--network=none",
                                         "--entrypoint", "sha256sum", image, row[field]).split()[0]
    work = base / "jdk"
    work.mkdir()
    raw = g.stores.keytool(row, work, "-list", "-rfc", "-keystore", row["cacerts"],
                           "-storetype", "PKCS12", "-storepass", g.stores.PASSWORD)
    row["trustedEntries"] = len(g.stores.listed(raw))
    del row["label"]
    return row


def issue(site, start):
    """Stamp the destination once. This instant also identifies CSV practices."""
    require(start.utcoffset() is not None, "Data di concessione senza fuso")
    stamp = start.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return dict(site, access=dict(site["access"], eligibleFrom=stamp))


def addresses(subnet, etcd_subnet):
    network = ipaddress.IPv4Network(subnet)
    return dict(gateway=str(network[11]), public=str(network[12]), iam=str(network[13]),
                etcd=str(ipaddress.IPv4Network(etcd_subnet)[10]))


def gateway_admin(site):
    ci = site["access"]["gateway"]["ci"]
    return dict(source={k:ci[k] for k in ("repository", "workflow")}, values=access.executor_values(site),
                container=site["access"]["installationId"]+"-gateway", dockerSocket=site["dockerSocket"],
                keyFile=site["root"]+"/servizi/admin", host="127.0.0.1", port=9180, adminPath="/apisix/admin")


def make(base, prefix, network, cfg, proof, origin, jdk, pg_uid, code, inbox, settings):
    clients = first_clients(settings)
    subnet = ipaddress.IPv4Network(cfg["subnet"])
    ip = lambda i: str(subnet[i])
    zone = settings["zone"]
    site = dict(root=str(base), recovery=cfg["recovery"], dockerSocket=SOCKET, nsenter="/usr/bin/nsenter", files={}, origin=origin,
                observer=settings["observer"], attempts=120, modules={}, secrets=list(d213.FIRST_SECRETS),
                domain=settings.get("tls", {}).get("api") or "api."+zone, realm=settings["realm"],
                tenant=settings["tenant"], audience=AUDIENCE, gatewayPort=443,
                iamHost=settings.get("tls", {}).get("iam") or "iam."+zone,
                iamPort=443 if "caddy" in cfg["recovery"] or settings.get("iamKind") == "existing-iam" else 8443, client=clients["mcp"],
                postgres=dict(container=prefix+"-pg", network=network, subnet=str(subnet), volume=prefix+"-data",
                              **postgres.preview(settings.get("postgres", {}))))
    site["rawRetentionDays"] = settings.get("rawRetentionDays", 90)
    site["reprocessing"] = settings.get("reprocessing", {"enabled": first_features.enabled("reprocessing")})
    deposit = ipaddress.IPv4Network(cfg["storageSubnet"])
    storage = storage_profile(base, prefix, str(deposit[61]), cfg["weed"], {}, {"absent": True}, "storage."+zone)
    storage["modules"] = {k:v[0] for k,v in MODULES.items()}
    renewal = storage["renewal"]
    storage["subnet"] = str(deposit)
    renewal.update(network=prefix+"-s3", leafDays=90, leafThresholdDays=30, caThresholdDays=120)
    for i, name in enumerate(sorted(MODULES), 1):
        row = cfg["modules"][name]
        m = site["modules"][name] = dict(row, database="new_"+name, role="app_"+name,
                container=prefix+"-"+name, ip=ip(20+i), port=8080, tmpMiB=64)
        if name == "mcp":
            m["schemaProofSha256"] = proof
        else:
            m["maxRamPercentage"] = 75
        if name in renewal["clients"]:
            renewal["clients"][name].update(jdk[name], name=m["container"], uid=MODULES[name][0],
                application={"udp":"UdpApplication","onboarding":"OnboardingApplication"}[name])
    data = load(REPO/"profiles/row-model/open-data-settings.example.json")["openData"]
    if "publisher" in settings:
        data.update(publisher=settings["publisher"], ipaCode=settings["ipaCode"],
                    offices={settings["reviewOffice"]:dict(name=settings["officeName"], email=settings["officeEmail"])},
                    catalog=dict(title=settings["catalogTitle"], description=settings["catalogDescription"]))
    data.update(tenant=site["tenant"], publicOrigin="https://"+site["domain"], **first_features.switches("territory"))
    data["switches"] = first_features.open_data(data["switches"])
    matrix = load(Path(cfg["sources"]["gateway"])/"contracts/ouf.codelist-exchange.v1/routes.json")
    a = site["access"] = dict(storage=storage, clients=clients, privateHost="private."+zone,
        exchangeHost="exchange."+zone, privatePort=8443, m8Ip=ip(41), m8Port=9443,
        m8Host="batch."+zone, statePort=8444, timeoutSeconds=3, installationId=prefix,
        eligibleFrom=None, schemaVersion="s1", policyVersion="p1",
        control=dict(container=prefix+"-control", port=8081, ip=ip(42), uid=11235,
                     image=cfg["control"], nativeMode=settings["nativeMode"], sources=settings["nativeSources"]),
        csvTerms=csv_config.term_settings(site["domain"], settings.get("csvTerms", {})),
        openData=data, reviewOffice=settings["reviewOffice"],
        operatorRole=settings["operatorRole"], owner=settings["owner"], renewSeconds=45, iamKind=settings.get("iamKind", "keycloak-ouf"),
        m8Uid=11234, storeSourceSha256=access.STORE_SOURCE,
        codeRoot=code, exchangeSha256=contract.digest(matrix), gateway=cfg["gateway"])
    csv_config.reminder_properties(settings)
    for key in ("mandateOwnerPath", "quarantineChannel"):
        if settings.get(key):
            a[key] = settings[key]
    if "certificates" in clients:
        a["certificateSettings"] = dict(enabled=True, client=clients["certificates"], gid=19001)
    site["authorization"] = dict(roles=first_roles(settings))
    urls = access.origins(site)
    a["observation"] = dict(issuer=urls["issuer"], facts={"client/"+clients["human"]+"/flow":"authorization_code"})
    foundation.certificate_inputs(site, pg_uid)
    # The validated port configuration is sealed by render after the site addresses are known.
    live = first_features.live_catalog(settings)
    draft = dict(site, liveCatalog=settings["liveCatalog"]) if live else site
    computed = access.gateway_values(draft, urls, access._open_data_projection(access.open_data_settings(data)))
    with zipfile.ZipFile(inbox/(a["gateway"]["ci"]["zipSha256"]+".zip")) as archive:
        declarations = json.loads(archive.read("bundle.json"))["placeholders"]
        access.check_placeholders(declarations, live)
        placeholders = {r["name"] for r in declarations}
    values = gateway_defaults(placeholders) | a["gateway"]["values"]
    if first_features.enabled("references"):
        require(values.get(access.REFERENCE_KEY) == "UDP_OWNER_KEY" and
                values.get("gateway.rowModel.onboardingDelegationKeyEnv") == "ONBOARDING_OWNER_KEY", access.REFERENCE_ERROR)
    if "gateway.managedUploadMediaTypes" in placeholders:
        require(values["gateway.managedUploadMediaTypes"] == first_features.FILE_MEDIA_TYPES,
                "Gateway, formati di caricamento diversi dal primo sito")
    missing = placeholders - computed.keys() - values.keys() - {access.META, access.CHALLENGE}
    require(not missing, "Gateway, completare values " + ", ".join(sorted(missing)))
    a["gateway"] = dict(a["gateway"], values=values)
    if not cfg.get("offlineDelivery"):
        # The catalogue pair is bound to the site later, but its memory is already taken.
        site["postgres"].update(postgres.target(draft, settings.get("postgres", {}))["values"])
    bundle = access.verified(inbox, a["gateway"], computed)
    a["humanScopes"] = access.published(bundle["resources"], source=True)
    return site
