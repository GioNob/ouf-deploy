"""Chiusura della distinta A5 dal manifest incorporato, prima di ogni avvio."""
from collections import defaultdict
from hashlib import sha256
from pathlib import PurePosixPath
import re

from tools.row_model_profiles import load, require
from tools.platform_restart.profile import ORDER
from tools.privileged_executor.gateway_policy import ROUTES
from . import access, authorization, control, evidence, renew
from .generate import _json, _write


def scalar(fields, key):
    field = fields.get(key, {})
    values = field.get("enum", [])
    return field.get("const", values[0] if len(values) == 1 else None)


def execution_paths(source):
    """Closed projection of the literal branches of GatewayClient.Execute."""
    prefix = "/internal/capabilities/v1/execute"
    cases = source.partition("switch in.CapabilityID {")[2].partition("\n\t}")[0]
    result = {"ouf.system.status": {prefix}}  # generic POST, no suffix
    for branch in re.split(r"(?m)^\tcase ", cases)[1:]:
        keys, _, code = branch.partition(":")
        capabilities = re.findall(r'"([^"]+)"', keys)
        if keys == "orchestration.HandoffIssueCapability":
            capabilities = ["ouf.managed-source.file.handoff-issue"]
        modes = dict(re.findall(r'"([^"]+)": "([^"]+)"', code))
        for cap in capabilities:
            for path, suffix in re.findall(r'endpoint.Path = strings.TrimRight\(endpoint.Path, "/"\) \+ "([^"]+)"([^\n]*)', code):
                if suffix == " + in.CapabilityID":
                    path += cap
                elif suffix == " + mode" and cap in modes:
                    path += modes[cap]
                elif suffix:
                    continue
                result.setdefault(cap, set()).add(prefix+path)
    return result


def active(mcp, artifact, env):
    path = mcp/"internal/manifest/capabilities.json"
    require(sha256(path.read_bytes()).hexdigest() == artifact["capabilitiesSha256"], "Manifest MCP diverso dalla CI")
    return publication(path, env)


def publication(path, env):
    rows = _json(path.read_bytes(), "MCP")["capabilities"]
    if env.get("OUF_MCP_CODELIST_DOUBTS_ENABLED") == "true":
        rows.append(_json(path.with_name("codelist_doubts.json").read_bytes(), "MCP"))
    # Same opt-in changes as enableRowModel in MCP. The assessment becomes
    # a command under its own permission, with the shared discovery scope.
    if env.get("OUF_ANALYSIS_ROW_MODEL_V2_ENABLED") == "true":
        for row in rows:
            if row.get("toolName") in ("semantic.discovery.assess", "semantic.discovery.row-classes"):
                row.update(requiredAuthorizationCapability=row["capabilityId"], requiredScope="ouf.semantic.discovery")
                if row["toolName"] == "semantic.discovery.assess":
                    row["operationClass"] = "COMMAND"
    caps = {r["capabilityId"]: r for r in rows if r["publicationState"] == "ACTIVE"}
    tools = [r for r in caps.values() if r.get("toolEligible") and r["mcpClass"] in ("MCP_TOOL", "MCP_PROPOSAL_ONLY")]
    require(len(rows) == len({r["capabilityId"] for r in rows}) and tools
            and len(tools) == len({r["toolName"] for r in tools}), "Manifest MCP vuoto o duplicato")
    return caps, tools


# Where MCP asks for the operational level: each of these reads needs a grant that carries it.
OPERATIONAL_READS = {"managed_profile_authorization.go", "acquisition_read.go", "ingestion_read_authorization.go",
                     "source_api.go"}


def roles(plan, cap, detail=False, labelled=False, *, public=False, client="human"):
    bundle = plan["bundle"]
    desc = next((v for v in bundle["capabilities"] if v["capabilityId"] == cap), None)
    if not desc or desc["allowedActors"] != ["HUMAN"] or desc["requiredScope"] not in plan["scopes"][client]:
        return set()
    result = set()
    for grant in bundle["grants"] + plan["proposals"][0]["members"]:
        limits = grant.get("constraints") or {}
        role = limits.get("externalRoleRef")
        if (grant["capabilityId"] == cap and grant["tenantId"] == plan["tenant"]
                and role in plan["roles"].values() and limits.get("effect") == "ALLOW"
                and (not public or "PUBLIC_OPERATIONAL" in limits.get("allowedDetailLevels", []))
                and (not detail or "TENANT_OPERATIONAL" in limits.get("allowedDetailLevels", []))
                and (not labelled or "OPEN" in limits.get("allowedDataLabels", []))):
            result.add(role)
    return result


def token(site, staging, plan, role, member, scope, mount):
    path = staging/("tokens-"+role+".json")
    row = load(path)
    a = site["access"]
    directory = str(PurePosixPath(row["directory"]).parent)
    require(row["directory"] == mount+"/"+role and row["files"].get(member) == scope
            and row["client"] == plan["clients"][role] == a["clients"][role]
            and row["credential"] == site["root"]+"/clients/"+role
            and row["interval"] == a["renewSeconds"] and scope in plan["scopes"][role]
            and row["ca"] == a["certificates"]["iam"]["chain"]
            and row["endpoint"] == row["issuer"]+"/protocol/openid-connect/token"
            and row["issuer"] == access.origins(site)["issuer"], "Credenziale "+role+"/"+member)
    if role == "onboarding":
        from .renewal import keeper_profile
        require(row.get("keeper") == keeper_profile(a["storage"]) and "catalog" in row["files"],
                "Custode chiave IAM")
    expected = renew.units(site["root"], a["codeRoot"], row["generation"]+"-"+path.stem, path.name,
                           sha256(path.read_bytes()).hexdigest(), row["interval"], directory, row.get("keeper"))
    for name, body in expected.items():
        require((staging/name).read_bytes() == body.encode("ascii"), "Rinnovo "+role)


def check(site, staging, mcp, artifact, handlers, profiles, extra):
    from . import surfaces
    result, plan, routes, service = check_tools(site, staging, mcp, artifact, handlers, profiles, extra)
    from . import first_features as features
    for role in features.DISCOVERY_ENV:
        env = {r["name"]:r["value"] for r in profiles[role]["install"]["env"]}
        features.check_discovery_environment(site,role,env,access.origins(site)["private"])
    if features.discovery_v2(features.live_catalog(site)):
        from .catalogues import check_mcp
        check_mcp(mcp)
        require("ouf.semantic.discovery" in plan["scopes"]["ths"], "Gateway: scope THS adozione assente")
    if features.live_catalog(site):
        from tools.ontopia_egress import projection
        token(site, staging, plan, "meaning", "verify", features.MEANING_SCOPE, site["root"]+"/meaning-tokens")
        profile = load(staging/"tokens-meaning.json")
        require(profile["gid"] == site["access"]["certificates"]["gateway"]["uid"]
                and profile["files"] == {"verify":features.MEANING_SCOPE}
                and plan["scopes"]["meaning"] == [features.MEANING_SCOPE]
                and [role for role, scopes in plan["scopes"].items() if features.MEANING_SCOPE in scopes] == ["meaning"]
                and ("onboarding", "POST", features.MEANING_PATH) in handlers, access.MEANING_ERROR)
        from .catalogues import configuration
        config = configuration(site)
        scope = config["gateway"]["scope"]
        require([role for role, scopes in plan["scopes"].items() if scope in scopes] == ["semantic"],
                "Scope dei cataloghi riservato a Semantic")
        mounts = profiles["semantic"]["install"]["binds"]
        for name, data in projection.files(config).items():
            require((staging/name).read_bytes() == data and any(
                b["target"] == projection.MOUNT+name and b["source"] == site["root"]+"/"+name
                and b["mode"] == "ro" and b["sha256"] == extra["ontopia"]["liveFiles"][name]
                for b in mounts), "Configurazione dei cataloghi discordante")
    surfaces.check(site, staging, plan, routes, handlers, service, result,
                   {r["name"]:r["value"] for r in profiles["mcp"]["install"]["env"]})
    _write(staging/"strumenti.json", result)


def mcp_handlers(main):
    from tools.privileged_executor.gateway_policy import TABLE_REVIEW
    for method, path in re.findall(r'mux\.Handle(?:Func)?\(\s*"(?:([A-Z]+) )?(/[^"]+)"', main):
        if path == TABLE_REVIEW:
            # A Go subtree registration dispatches the remaining path inside MCP.
            for verb in ([method] if method else ["GET", "POST"]):
                yield "mcp", verb, path+"{rest:.+}"
        else:
            yield "mcp", method or "POST", path


def check_tools(site, staging, mcp, artifact, handlers, profiles, extra):
    a = site["access"]
    plan = load(staging/"authorization.json")
    authorization.validity(plan)
    clients = plan["clients"]
    tls = load(staging/"tls.json")
    services = extra["recovery"]["services"]
    readers = extra["readers"]
    env = {r["name"]: r["value"] for r in profiles["mcp"]["install"]["env"]}
    caps, tools = active(mcp, artifact, env)
    main, dispatch, workload, kernel, analysis, wait, aggregate = [
        (mcp/path).read_text(encoding="utf-8") for path in
        ("cmd/ouf-mcp/main.go", "internal/adapter/httpclient/clients.go",
         "internal/adapter/httpclient/workload.go", "internal/kernel/kernel.go",
         "internal/kernel/profile_analysis.go", "internal/kernel/wait.go", "internal/operational/aggregator.go")]
    require("mainListenerTLS()" in main and "listenMain(" in main, "Server MCP senza TLS")
    handlers.update(mcp_handlers(main))
    asking = {p.name for p in (mcp/"internal/kernel").glob("*.go")
              if not p.name.endswith("_test.go") and '"TENANT_OPERATIONAL"' in p.read_text(encoding="utf-8")}
    require(asking <= OPERATIONAL_READS, "MCP chiede il livello operativo in un punto nuovo, verificare i permessi")
    paths = execution_paths(dispatch)
    routes = {r["id"]: r["body"] for r in load(staging/"gateway.json")["resources"] if r["kind"] == "routes"}
    by_cap = defaultdict(list)
    for rid, body in routes.items():
        if body.get("uri", "").startswith("/internal/capabilities/v1/execute"):
            schema = body["plugins"].get("request-validation", {}).get("body_schema", {})
            fields = schema.get("properties", {})
            cap = scalar(fields, "CapabilityID")
            if cap:
                by_cap[cap].append((rid, fields))
    scheduled = {role for level in ORDER for role in level}
    values = access.executor_values(site)
    checked = set()

    def service_grant(role, capability, resource=None):
        expected = dict(effect="ALLOW", resourceType=resource) if resource else {}
        require(any(g.get("servicePrincipalId") == clients[role] and g["capabilityId"] == capability
                    and g["tenantId"] == site["tenant"] and g.get("constraints", {}) == expected
                    for g in plan["bundle"]["grants"]), "Grant SERVICE "+role)

    def service(role):
        if role in checked:
            return
        spec = services[role]
        binding = tls["inventory"]["docker"][role]
        require(role in scheduled and binding["name"] == spec["name"] and tls["rows"][role]["adapter"] == "internal"
                and tls["rows"][role]["reload"] == "ouf-tls@"+role+".service"
                and all((staging/f).stat().st_size for f in ("ouf-certificati.timer", "ouf-certificati.service",
                                                             "ouf-tls@.service")), "Avvio o rinnovo TLS "+role)
        if role in profiles:
            p = profiles[role]
            require(p["container"] == spec["name"] and p["resilience"]["restart"], "Guardiano "+role)
            mounts = {b["target"]: b["source"] for b in p["install"]["binds"]}
        elif role in readers:
            reader = readers[role]
            require(reader["image"] == profiles[reader["module"]]["ci"]["imageId"]
                    and reader["container"] == spec["name"] and reader["image"] in reader["args"], "Immagine "+role)
            args = reader["args"]
            raw = (staging/(role+".properties")).read_bytes()
            require(reader["propertiesSha256"] == sha256(raw).hexdigest()
                    and reader["tables"] == list(evidence.PROFILES[role].tables)
                    and "--read-only" in args and args[args.index("--network")+1] == site["postgres"]["network"]
                    and {args[i+1] for i,v in enumerate(args) if v == "--mount"} ==
                        {f"type=bind,src={src},dst={dst},readonly" for src,dst in reader["mounts"].items()},
                    "Profilo lettore "+role)
            mounts = {dst: src for src, dst in reader["mounts"].items()}
        else:
            require(role == "control" and a["control"]["container"] == spec["name"], "Servizio "+role)
            mounts = {"/tokens": site["root"]+"/control-tokens"}
            args = control.args(site)
            require("--ouf.authorization.registry-token-file=/tokens/control/policy" in args
                    and "--ouf.summary.receipt-key-file=/config/receipt" in args, "Ricevute control")
        if role in {"mcp", "semantic", "control", *readers}:
            service_grant(role, access.POLICY)
        if role != "onboarding":
            policy = routes["mcp-authorization-policy-bundle-read"]
            require(policy["labels"].get("ouf-"+role+"-workload") == clients[role], "IAM policy "+role)
        if role == "mcp":
            access.check_mcp_server(site, p)
            require(binding["port"] == a["statePort"] and binding.get("gatewayPort") == site["modules"][role]["port"]
                    and tls["rows"]["gateway"]["names"][0] == env["MCP_SERVER_CLIENT_NAME"]
                    and tls["rows"][role]["names"] == [p["container"]], "Identità TLS MCP")
            require("NewWorkloadTokenSource(" in main and "doWorkload(req, c.Client, c.TokenSource" in dispatch
                    and "source.boundToken(" in workload
                    and env["MCP_OIDC_CLIENT_SECRET_FILE"] == "/private/client"
                    and mounts["/private/client"] == site["root"]+"/mcp-client"
                    and env["MCP_OIDC_CLIENT_ID"] == clients[role] and access.POLICY in plan["scopes"][role]
                    and env["MCP_OIDC_TOKEN_ENDPOINT"] == plan["issuer"]+"/protocol/openid-connect/token",
                    "Rinnovo OIDC MCP")
        else:
            if role == "onboarding":
                token(site, staging, plan, role, "udp-identity", access.IDENTITY, mounts["/tokens"])
                for scope in access.QUARANTINE_ROUTES.values():
                    token(site, staging, plan, role, "csv/"+scope, scope, mounts["/tokens"])
                props = (staging/"onboarding.properties").read_text().splitlines()
                require("ouf.onboarding.udp-identity.token-file=/tokens/onboarding/udp-identity" in props
                        and "ouf.onboarding.udp-identity.gateway-url="+access.origins(site)["services"] in props,
                        "Consumatore identità UDP")
            else:
                token(site, staging, plan, role, "policy", access.POLICY, mounts["/tokens"])
                if role != "control":
                    require("ouf.authorization.registry-token-file=/tokens/"+role+"/policy"
                            in (staging/(role+".properties")).read_text().splitlines(), "File policy "+role)
        checked.add(role)

    def route(rid, target, verb):
        body = routes[rid]
        upstream = body["upstream"]
        node, = upstream["nodes"]
        spec = ROUTES[rid]
        access.check_upstream(upstream)
        require(spec.minimum is not None and body.get("status", 1) == 1 and body["methods"] == [verb]
                and body["uri"] in spec.paths
                and access.SERVICES[spec.service] == target and body.get("host") == values.get(spec.host)
                and node["host"] == services[target]["name"]
                and node["port"] == site["modules"].get(target, services[target])["port"], "Rotta "+rid)
        service(target)
        path = body["plugins"].get("proxy-rewrite", {}).get("uri", body["uri"])
        require((target, verb, path) in handlers, "Endpoint "+rid)
        return path

    def execute(cap, owner, binding, permitted):
        target = {"authorization": "onboarding", "gateway": "control"}.get(owner, owner)
        links = []
        require(by_cap[cap] and cap in paths, "Rotta execute "+cap)
        declared = {routes[rid]["uri"] for rid, _ in by_cap[cap]}
        # Picker mode uses the two governed handoff calls, never the binary upload.
        expected = paths[cap]
        if cap == "ouf.managed-source.file.upload" and env["MCP_MANAGED_UPLOAD_ENABLED"] == "picker":
            expected = {p for p in expected if p.endswith("/handoff")}
        require(declared == expected, "Percorso MCP "+cap)
        for rid, fields in by_cap[cap]:
            body = routes[rid]
            require(scalar(fields, "GatewayBindingRef") == binding and scalar(fields, "Owner") == owner,
                    "Binding "+rid)
            role = access.SERVICES[ROUTES[rid].service]
            require(role == target or role in readers and readers[role]["module"] == target, "Owner "+rid)
            path = route(rid, role, "POST")
            labels, plugins = body["labels"], body["plugins"]
            require(labels.get("ouf-mcp-workload") == clients["mcp"] and
                    plugins["serverless-post-function"]["functions"], "Delega MCP "+rid)
            scopes = set(plugins["openid-connect"].get("required_scopes", []))
            requested = (set(plan["scopes"]["mcp"]) if body.get("host") == a["privateHost"]
                         else {access.POLICY, *env["MCP_OIDC_BASE_SCOPES"].split()})
            require(scopes <= requested and scopes <= set(plan["scopes"]["mcp"]), "Scope di servizio "+rid)
            if owner in ("ingestion", "udp") and cap not in authorization.OPERATIONAL:
                require(labels.get("ouf-owner-key-env") == owner.upper()+"_OWNER_KEY", "Firma lettura "+rid)
            if role in readers:
                require(path == readers[role]["endpoint"],
                        "Ricevuta "+rid)
                script = "\n".join(plugins["serverless-post-function"]["functions"])
                for required in authorization.ACQUISITION[owner]:
                    require(required in script, "Scope provenienza "+required)
                    permitted &= roles(plan, required, True, True)
            if cap in authorization.OPERATIONAL and role in ("control", "ingestion"):
                require(labels.get("ouf-owner-key-env") == owner.upper()+"_SUMMARY_KEY", "Firma "+rid)
                if role == "ingestion":
                    props = (staging/"ingestion.properties").read_text().splitlines()
                    summary = dict(enabled="true", **{"receipt-key-file":"/config/summary", "tenant-id":site["tenant"]},
                                   issuer=plan["issuer"], audience=site["audience"], workload=clients["mcp"])
                    require(all(f"ouf.summary.{k}={v}" in props for k,v in summary.items()), "Ricevuta Ingestion")
            links.append(dict(route=rid, service=role, method="POST", endpoint=path))
        return links

    def prove(item):
        name, cap, owner = item["toolName"], item["capabilityId"], item["owner"]
        permission = item["requiredAuthorizationCapability"]
        require(item["gatewayBindingRef"] == "capability://"+cap, "Riferimento "+cap)
        route("public-mcp-endpoint", "mcp", "POST")
        record = dict(capability=cap, permission=permission, ingress="public-mcp-endpoint", links=[])
        if permission == "BOUND_READ":
            require(name == cap == "ouf.wait" and owner == "mcp" and "server.registerWait(capability)" in kernel
                    and 't.capability.OperationClass != "READ"' in wait and 'ref.Read == "ouf.wait"' in wait,
                    "Lettura vincolata")
            record["boundRead"] = sorted(v["toolName"] for v in tools if v["operationClass"] == "READ" and v != item)
            require(record["boundRead"], "Nessuna lettura delegabile")
            return record
        # MCP keeps these out of the chat. Their scopes belong exclusively to THS.
        client = "ths" if permission in authorization.human.PROPOSALS.values() else "human"
        if client == "ths":
            require(permission == "ouf."+name and permission not in plan["scopes"]["human"],
                    "Comando riservato alla pagina "+name)
            record["client"] = client
        permitted = roles(plan, permission, permission in authorization.DETAIL, client=client)
        if permission == authorization.human.PREVIEW:
            # The same tool also reads one's own retained job, at the operational level.
            permitted &= roles(plan, permission, True)
        require(permitted and ("requiredScope" not in item or item["requiredScope"] in plan["scopes"][client]),
                "Permesso HUMAN "+permission)
        if owner == "mcp" and name.startswith("source.analysis."):
            require(cap == "ouf."+name and "registerAnalysisTool(" in kernel and '"'+name+'"' in analysis
                    and env["OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED"] == "true", "Analisi locale "+name)
        else:
            record["links"] = execute(cap, owner, item["gatewayBindingRef"], permitted)
            if owner == "mcp":
                permitted &= roles(plan, cap)
                if cap in authorization.OPERATIONAL:
                    suffix = cap.removeprefix("ouf.operations.")
                    dependencies = re.findall(r'CapabilityID: "([^"]+)", Owner: "([^"]+)", Scope: "([^"]+)"', aggregate)
                    children = [(c,o,s) for c,o,s in dependencies if c.endswith("."+suffix)]
                    require({o for _,o,_ in children} == {"gateway", "ingestion"}, "Aggregatore "+cap)
                    for child, producer, scope in children:
                        permitted &= roles(plan, child, True) & roles(plan, scope, True)
                        record["links"].extend(execute(child, producer, "capability://"+child, permitted))
                else:
                    permitted &= roles(plan, cap, public=True)
            if name == "source.file.upload" and env["MCP_MANAGED_UPLOAD_ENABLED"] == "picker":
                issue = caps["ouf.managed-source.file.handoff-issue"]
                require(issue["requiredAuthorizationCapability"] == permission and "registerPickerUploadTool(" in kernel,
                        "Emissione handoff")
                record["links"].extend(execute(issue["capabilityId"], issue["owner"], issue["gatewayBindingRef"], permitted))
        require(permitted, "Nessun ruolo comune a tutte le letture")
        record["roles"] = sorted(permitted)
        return record

    failures, result = [], {}
    for item in tools:
        try:
            result[item["toolName"]] = prove(item)
        except (ValueError, KeyError, IndexError, OSError, TypeError) as error:
            reason = str(error) if type(error) is ValueError else "dichiarazione o file mancante"
            failures.append(item["toolName"]+" — "+reason)
    require(not failures, "Strumenti ACTIVE incompleti\n"+"\n".join(failures))
    route("mcp-authorization-policy-bundle-read", "onboarding", "GET")
    route("onboarding-identity-preflight-read", "udp", "GET")
    for rid, scope in access.QUARANTINE_ROUTES.items():
        route(rid, authorization.QUARANTINES[scope], "POST")
    identity = routes["onboarding-identity-preflight-read"]
    service_grant("onboarding", access.IDENTITY, "identity-preflight")
    require(identity["labels"]["ouf-source-onboarding-workload"] == clients["onboarding"]
            and identity["plugins"]["openid-connect"]["required_scopes"] == [access.IDENTITY], "Autorizzazione identità UDP")
    if "source.file.upload" in result:
        require("registerPickerHandoffStatusTool(server," in kernel and '"source.file.upload.status"' in kernel
                and "source.file.upload.status" not in result, "source.file.upload.status")
        upload = result["source.file.upload"]
        status = dict(upload, links=[r for r in upload["links"] if r["endpoint"].endswith("/handoff")])
        require(len(status["links"]) == 1, "source.file.upload.status — handoff")
        result["source.file.upload.status"] = status
    if "source.onboarding.read" in result:
        from .human import RUN_LINK, SEM_LINK
        for cap, page in ((RUN_LINK, "ingestion-run-recovery"), (SEM_LINK, "semantic")):
            item = caps.get(cap, {})
            link_roles = roles(plan, cap, client="ths")
            require(item.get("owner") == "onboarding" and item["requiredAuthorizationCapability"] == cap
                    and item["gatewayBindingRef"] == "capability://"+cap and plan["roles"]["titolare"] in link_roles,
                    page+" — emissione del collegamento")
            links = execute(cap, "onboarding", item["gatewayBindingRef"], link_roles)
            result["source.onboarding.read" if cap == RUN_LINK else "semantic.proposal.read"]["links"].extend(links)
        require("mcp.attempt.recover" in plan["scopes"]["mcp"]
                and routes["mcp-generic-recovery"]["plugins"]["openid-connect"]["required_scopes"] == ["mcp.attempt.recover"]
                and routes["mcp-generic-recovery"].get("status", 1) == 1
                and env["MCP_GATEWAY_RECOVERY_ENDPOINT"] == access.origins(site)["services"]+"/internal/capabilities/v1/recovery"
                and "worker.RunOnce(" in main and "maintenance-worker" in main, "Manutenzione MCP")
    if "source.onboarding.read" in result and "certificateSettings" in a:
        token(site, staging, plan, "certificates", "settings", access.READ, site["root"]+"/certificate-tokens")
        service_grant("certificates", access.READ)
        require(("onboarding", "GET", "/internal/certificate-settings/v1") in handlers,
                "certificate-settings — lettore dei tempi")
    return result, plan, routes, service
