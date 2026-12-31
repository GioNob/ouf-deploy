"""Cross the public selectors, MVC mappings, feature flags and proposed HUMAN roles."""
import re

from tools.privileged_executor.gateway_policy import ROUTES, TABLE_SELECTORS, REFERENCE_SCOPES
from tools.row_model_profiles import require
from . import access, csv_config, first_features, human as h
from .generate import _write


# A new tool must have its possible handoffs reviewed, including a deliberate empty list.
PRACTICE = ("onboarding", "published-data", "ingestion-run-recovery", "resolution")
ANALYSIS = ("managed-files/recovery", "onboarding", "semantic", "codelist-doubts")
if "table-review" in h.PAGES:
    ANALYSIS += ("table-review",)
TOOLS = {
    **dict.fromkeys("""
        urban.object.related_search urban.object.search ouf.system.status ouf.ingestion.status ouf.ingestion.history
        ouf.operations.incidents ouf.operations.explain ouf.operations.summary ouf.ingestion.acquisition.read
        urban.acquisition.read semantic.search semantic.get semantic.discovery.request semantic.discovery.status
        semantic.discovery.candidates semantic.discovery.assess semantic.discovery.adopt semantic.propose
        source.file.preview
    """.split(), ()),
    **dict.fromkeys("authorization.permissions.read authorization.permissions.propose authorization.proposal.read".split(),
                    ("authorization",)),
    **dict.fromkeys("semantic.review.prepare semantic.approval.request semantic.proposal.read".split(), ("semantic",)),
    **dict.fromkeys("source.analysis.plan source.analysis.read source.analysis.step source.analysis.decide".split(), ANALYSIS),
    **dict.fromkeys("source.onboarding.create source.onboarding.read source.onboarding.review.prepare "
                    "source.onboarding.revision.prepare source.onboarding.revision.read".split(), PRACTICE),
    "source.file.upload": ("managed-files",),
    "source.file.upload.status": ("managed-files",),
    "source.file.profile": ("managed-files/recovery",),
    "source.values.doubts.read": ("codelist-doubts",),
}

# Relative to the page. A wildcard route alone does not establish a working controller.
ACTIONS = {
    "managed-files": ("session picker.js", "upload rejection"),
    "managed-files/expiry": ("expiry.js expiry.css api/term api/preview", "api/term"),
    "managed-files/recovery": ("recovery.js recovery.css api/x/y api/x/y/ownership",
                               "api/x/y/resume api/x/y/budget api/x/y/cancel api/x/y/ownership"),
    "ingestion-run-recovery": ("recovery.js recovery.css api/x/y", "api/x/y/resume api/x/y/abort"),
    "resolution": ("review.js review.css api/package", "api/package/confirm"),
    "authorization": ("permissions.js permissions.css session.js api/proposals/x api/permissions",
                      "api/proposals/x/confirm api/proposals/x/reject api/revocations"),
    "onboarding/recoveries": ("recoveries.js recoveries.css api/quarantine api/discovery api/materialization "
                              "api/reminders api/mandates api/materialization/x",
                              "api/quarantine/x api/discovery/x api/materialization/x api/mandates/x"),
    "onboarding": ("review.js review.css api/x api/x/term-plan api/x/values api/x/rows api/x/rows/list "
                   "api/practices/x/rows api/practices/x/rows/list row-model/x/lots/y source-api/row-model/x/y",
                   "api/x/term-plan api/x/term-plan/advance api/x/term-plan/decision "
                   "api/x/confirm api/x/reject api/x/changes api/x/activate api/x/resume api/x/budget "
                   "api/x/rows api/practices/x/rows api/x/access api/x/continue-visible api/x/meanings source-api/row-model/x/y"),
    "semantic": ("review.js review.css api/x", "api/x/decision api/x/publish"),
    "published-data": ("review.js review.css api/rows api/publications api/visibility api/open-data",
                       "api/visibility api/visibility/decide api/visibility/confirm api/visibility/seen api/withdraw "
                       "api/open-data/prepare api/open-data/preview api/open-data/decide api/open-data/stop"),
    "codelist-doubts": ("review.js review.css api/page", "api/approve"),
    "onboarding/certificate-settings": ("settings.js settings.css api/settings", "api/preview api/settings"),
}
if "reference-doubts" in h.PAGES:
    ACTIONS["reference-doubts"] = ("review.js review.css api/page", "api/decide")
    get, post = ACTIONS["onboarding"]
    ACTIONS["onboarding"] = (get+" references/ references/review.js api/x/references",
                             post+" api/x/references/prepare api/x/references/preview api/x/references/decide")
if "table-review" in h.PAGES:
    ACTIONS["table-review"] = ("review.js review.css api/x api/x/semantic",
                               "api/x/patch api/x/submit api/x/confirm api/x/semantic/decision")
NEW_SCOPES = {
    **h.PROPOSAL_ROUTES,
    **h.TABLE_ROUTES,
    h.QUARANTINE+"list": "ingestion.quarantine.read",
    h.JOB+"list": h.MATERIALIZE,
    **{"semantic-discovery-operations-"+op: h.DISCOVERY+op for op in ("read", "resume")},
}
SCOPES = {
    **{rid:scopes for rid, scopes in REFERENCE_SCOPES.items() if rid.startswith("ths-")},
    **{rid:[scope] for rid, scope in NEW_SCOPES.items()},
    "semantic-human-terms": ["ouf.semantic.review"],
    "semantic-artifact-search": ["ouf.semantic.search"],
    "trusted-human-managed-file-preview-get": ["ouf.managed-source.preview"],
    "trusted-human-managed-file-actions-post": [h.PROFILE],
    "trusted-human-managed-file-upload": [h.UPLOAD],
    "trusted-human-onboarding-approvals-get": [h.WRITE],
    "trusted-human-onboarding-approvals-post": [h.WRITE],
    "ths-published-data-read": ["urban.object.search"],
    "ths-open-data-preview": ["urban.object.search"],
    "semantic-human-card": ["ouf.semantic.review"],
    "semantic-human-decision": ["ouf.semantic.approve", h.REJECT],
    "semantic-human-publish": ["ouf.semantic.publish"],
    "ths-codelist-doubts-read": ["codelist.doubt.read"],
    "ths-codelist-doubts-approve": ["codelist.doubt.read", "codelist.doubt.decide"],
    "ths-resolution-package-read": ["resolution.issue.read"],
    "ths-resolution-package-confirm": ["resolution.match.approve"],
    **{h.RUN+k: ["ingestion.run."+k] for k in ("read", "abort", "resume")},
    h.QUARANTINE+"read": ["ingestion.quarantine.read"],
    h.QUARANTINE+"retry": ["ouf.ingestion.quarantine.retry"],
    h.JOB+"review": [h.MATERIALIZE], h.JOB+"retry": [h.MATERIALIZE],
    "row-model-catalog-changed-retry": ["ouf.semantic.row-model.retry"],
}


def check_review_routes(routes, client):
    require(bool(client), "Client THS assente")
    require({rid for rid in routes if rid.startswith("ths-table-review-")} == h.TABLE_ROUTES.keys(),
            "Rotte table-review discordanti")
    for rid, scope in NEW_SCOPES.items():
        body = routes.get(rid, {})
        labels, plugins = body.get("labels", {}), body.get("plugins", {})
        if rid in h.TABLE_ROUTES:
            spec = ROUTES[rid]
            require(body.get("uri") == spec.paths[0] and "uris" not in body
                    and not {"host", "hosts"}.intersection(body) and body.get("methods") == [spec.methods]
                    and body.get("vars") == [["uri", "~~", TABLE_SELECTORS[rid]]]
                    and body.get("status", 1) == 1, "Selettore discordante "+rid)
        oidc = plugins.get("openid-connect", {})
        require(labels.get("ouf-exposure") == "internal" and oidc.get("required_scopes") == [scope]
                and oidc.get("bearer_only") is True and oidc.get("ssl_verify") is True
                and plugins.get("serverless-post-function", {}).get("functions")
                and (rid not in h.PROPOSAL_ROUTES and rid not in h.TABLE_ROUTES
                     or labels.get("ouf-ths-client-id") == client),
                "Protezione HUMAN o client THS discordante "+rid)


def endpoint(handlers, target, verb, path):
    def matches(pattern):
        parts = re.split(r"(\{[^{}]+\})", pattern)
        return re.fullmatch("".join(
            "(?:"+(p[1:-1].partition(":")[2] or "[^/]+")+")" if p.startswith("{") else re.escape(p)
            for p in parts), path.rstrip("/"))
    return any(s == target and m == verb and matches(p) for s, m, p in handlers)


def covers(body, verb, path):
    if verb not in body["methods"]:
        return False
    if not any(p == path or p.endswith("*") and path.startswith(p[:-1])
               for p in body.get("uris", [body.get("uri")])):
        return False
    for variable, operator, pattern in body.get("vars", []):
        if variable == "uri" and operator == "~~" and not re.fullmatch(pattern, path):
            return False
    return True


def page_routes(name, routes, handlers):
    page = h.PAGES[name]
    prefix = "/trusted-human/"+name+"/"
    reads, writes = ACTIONS[name]
    for verb, actions in (("GET", ["", *reads.split()]), ("POST", writes.split())):
        for action in actions:
            if name == "onboarding" and action.startswith("api/x/references"):
                action = action.replace("/x/", "/00000000-0000-4000-8000-000000000002/")
            if name == "onboarding/recoveries":
                action = action.replace("/x", "/00000000-0000-4000-8000-000000000001")
            path = prefix+action
            require(any(covers(routes[r], verb, path) for r in page.routes)
                    and endpoint(handlers, "onboarding", verb, path), name+" — percorso mancante "+verb+" "+path)


OUTSIDE = {"source-api": "Acquisizioni da gestionali e variazioni di schema"}
if not first_features.enabled("csvVersion"):
    OUTSIDE["csv-version"] = "Sostituzione di un elenco pubblicato"
if "table-review" not in h.PAGES:
    OUTSIDE["table-review"] = first_features.FEATURES["tableReview"][2]


def check_features(site, props, env):
    live = first_features.live_catalog(site)
    expected = str(live).lower()
    require(props["onboarding"].get(first_features.MEANING_METADATA, "false") == expected
            and env.get(first_features.MEANING_ENV, "false") == expected, access.MEANING_ERROR)
    refs = first_features.enabled("references")
    udp, onb = props["udp"], props["onboarding"]
    expected = str(refs).lower()
    require(udp.get("ouf.udp.references.enabled") == expected
            and udp.get(first_features.REFERENCE_INPUT, "false") == expected
            and onb.get(first_features.REFERENCE_PRODUCER, "false") == expected
            and props.get("semantic", {}).get(first_features.REFERENCE_DEFINITIONS, "false") == expected
            and env.get("OUF_ANALYSIS_REFERENCES_ENABLED", "false") == expected
            and (not refs or udp.get("ouf.udp.deferred-visibility.enabled") == "true"),
            "Riferimenti: motore, produttore, definizioni o ingresso discordanti")
    objects = first_features.enabled("csvPublicLinks")
    expected = str(objects).lower()
    base = "https://"+site["domain"]+"/opendata"
    require(env.get("OUF_ANALYSIS_CSV_PUBLIC_LINKS_ENABLED") == expected
            and (not objects or env.get("MCP_OPEN_DATA_PUBLIC_BASE_URL") == base)
            and all(props[k].get("ouf."+k+".open-data.object-url-enabled", "false") == expected
                    and (not objects or props[k].get("ouf."+k+".open-data.public-base-url") == base
                         and props[k].get("ouf."+k+".open-data.enabled") == "true")
                    for k in ("udp","onboarding")), "Indirizzi pubblici discordanti")


def disabled(site, routes, props):
    ctrl = site["access"]["control"]
    sources = access.native_registry(ctrl["nativeMode"], ctrl["sources"])
    off = dict(OUTSIDE)
    for rid in access.NATIVE:
        require(routes[rid].get("status", 1) == int(bool(sources)), "Stato sorgente nativa "+rid)
        if not sources:
            off[rid] = "Sito senza sorgenti native"
    access.check_version_routes([dict(kind="routes", id=k, body=b) for k,b in routes.items()], site["access"]["privateHost"])
    for key, enabled in first_features.switches("csvVersion").items():
        require(props[key.split(".")[0]].get("ouf."+key) == str(enabled).lower(), "Versionamento CSV discordante")
    require(not any(covers(routes[h.REVIEW], "GET", "/trusted-human/onboarding/source-api/"+suffix)
                        for suffix in ("credential", "notices", "time-zero/x", "review/x"))
            and props["onboarding"].get("ouf.onboarding.source-api.conversation-enabled", "false") == "false"
            and not any(k.startswith("ouf.onboarding.source-api.gateway-base-url")
                        for k in props["onboarding"]), "Funzione fuori dal primo sito attiva")
    return off


def tool_pages(result):
    require(result.keys() == TOOLS.keys() | {"ouf.wait"}, "Strumenti senza censimento delle pagine: "+
            ", ".join(sorted(set(result) ^ (TOOLS.keys() | {"ouf.wait"}))))
    for tool, pages in TOOLS.items():
        result[tool]["pages"] = list(pages)
    wait = result["ouf.wait"]
    wait["pages"] = sorted({p for tool in wait["boundRead"] for p in result[tool]["pages"]})


def discovery_page(page):
    card = "/trusted-human/onboarding/api/00000000-0000-4000-8000-000000000002/discovery"
    paths = (("GET",card), ("POST",card+"-meaning"), ("POST",card+"-decision"))
    missing = [method+" "+path for method,path in paths if not page or not covers(page,method,path)]
    require(not missing, "Gateway senza percorsi THS CSV_EXTERNAL_DISCOVERY_V2 — "+", ".join(missing))
    return paths


def check(site, staging, plan, routes, handlers, service, result, env):
    tool_pages(result)
    if first_features.discovery_v2(first_features.live_catalog(site)):
        from tools.privileged_executor.gateway_policy import discovery_routes
        for rid, spec in discovery_routes(first_features).items():
            role = access.SERVICES[spec.service]
            require(endpoint(handlers, role, "POST", spec.paths[0]), role+" senza endpoint "+rid)
        for verb, path in discovery_page(routes[h.REVIEW]):
            require(endpoint(handlers,"onboarding",verb,path), "Onboarding senza percorso THS "+path)
    if first_features.enabled("references"):
        for rid in REFERENCE_SCOPES:
            spec = ROUTES[rid]
            require(endpoint(handlers, access.SERVICES[spec.service], "POST", spec.paths[0]),
                    "Riferimenti: endpoint mancante "+rid)
        # §4.11. A general THS token must never stand in for a group-bound override.
        require("authority.override" in plan["scopes"]["ths"], "Dubbi sui riferimenti, manca lo scope di trasporto THS")
        require(not any(g["capabilityId"] == "authority.override" for g in
                        plan["bundle"]["grants"] + plan["proposals"][0]["members"]),
                "Override generale non ammesso")
        page_routes("reference-doubts", routes, handlers)
    if first_features.enabled("tableReview"):
        service("mcp")
    props = {k:dict(l.split("=", 1) for l in (staging/(k+".properties")).read_text("ascii").splitlines())
             for k in ("onboarding", "semantic", "udp", "ingestion")}
    check_features(site, props, env)
    if first_features.enabled("csvPublicLinks"):
        require(("udp", "REQUEST", "/api/public/v1/open-data/{slug}/oggetti/{*tail}") in handlers,
                "Indirizzi pubblici: manca il gestore UDP")
    urls = access.origins(site)
    onb = props["onboarding"]
    reminders = csv_config.flatten(csv_config.reminder_properties(site["access"]))
    require({k:onb[k] for k in (csv_config.OWNER_PATH, csv_config.CHANNEL) if k in onb} == reminders,
            "Configurazione dei promemoria discordante")
    # Modules talk to each other through the service entrance. The public one has only pages and open data.
    require(not any(value.startswith((urls["public"]+"/api/", urls["public"]+"/internal/"))
                    for values in props.values() for value in values.values()),
            "Un servizio chiama un altro servizio dall'ingresso pubblico")
    client = "spring.security.oauth2.client.registration.ouf-ths."
    require(onb["ouf.authorization.ths.enabled"] == "true" and onb[client+"client-id"] == plan["clients"]["ths"]
            and set(onb[client+"scope"].split(",")) == set(plan["scopes"]["ths"]) | {"openid"}, "Sessione THS")
    prefix = "ouf.workflow.table-review."
    expected = {prefix+key:value for key, value in csv_config.table_review_urls(urls["services"]).items()
                if "table-review" in h.PAGES}
    require({k:v for k,v in onb.items() if k.startswith(prefix)} == expected, "Configurazione table-review")
    require(onb.get("ouf.onboarding.files.media-types") == first_features.FILE_MEDIA_TYPES, "Formati CSV ed Excel")
    terms = csv_config.term_settings(site["domain"], site["access"]["csvTerms"])
    expected.update({"ouf.onboarding.csv-terms."+k:v for k,v in terms.items()})
    expected.update({
        "ouf.workflow.ths.gateway-base-url":urls["services"], "ouf.resolution.ths.gateway-base-url":urls["services"],
        "ouf.managed-file-picker.gateway-upload-url":urls["services"]+"/api/managed-sources/v1/files",
        "ouf.semantic.discovery-recovery.operator-role":plan["roles"]["operatore"],
        "ouf.semantic.discovery-recovery.operations-tenant":plan["tenant"]})
    values = access.executor_values(site)
    check_review_routes(routes, plan["clients"]["ths"])
    cards = {}
    for name, page in h.MATRIX.items():
        try:
            cards[name] = h.rights(name, plan)
            require(onb.get("ouf.iam.enabled") == "true", "IAM Onboarding spento")
            if name in h.PAGES:
                cards[name]["path"] = "/trusted-human/"+name+"/"
            for flag in page.flags:
                role, key = flag.split(":")
                require(props[role].get(key) == expected.get(key, "true"), "servizio spento "+key)
            for rid in (*page.routes, *page.owners, "authorization-ths-login"):
                body, spec = routes[rid], ROUTES[rid]
                paths = list(spec.paths)
                target = access.SERVICES[spec.service]
                service(target)
                upstream = body["upstream"]
                node, = upstream["nodes"]
                module = site["modules"][target]
                require(body.get("status", 1) == 1 and body["methods"] == spec.methods.split()
                        and body.get("uris", [body.get("uri")]) == paths
                        and body.get("host") == values.get(spec.host)
                        and (upstream.get("scheme") == "https"
                             or rid in h.TABLE_ROUTES and upstream.get("scheme") == "http")
                        and node["host"] == module["container"] and node["port"] == module["port"], "rotta "+rid)
                if rid not in page.owners:
                    require(body["labels"]["ouf-exposure"] == "public", "pagina non pubblica "+rid)
                else:
                    scopes = body["plugins"].get("openid-connect", {}).get("required_scopes", [])
                    require(scopes and set(scopes) <= set(plan["scopes"]["ths"])
                            and set(scopes) == set(SCOPES[rid]), "scope "+rid)
                    if name in h.INTERNAL:
                        require(body["labels"]["ouf-exposure"] == "internal", "esposizione "+rid)
                    path = body["plugins"].get("proxy-rewrite", {}).get("uri", spec.paths[0])
                    suffix = {"resume": "x/resume", "abort": "x/abort", "retry": "x/retry",
                              "decision": "x/decision", "publish": "x/publish"}.get(rid.split("-")[-1], "x")
                    if rid.endswith("operations-resume"):
                        suffix = "x:resume"
                    if rid in h.TABLE_ROUTES:
                        suffix = "00000000-0000-4000-8000-000000000001"
                        if spec.methods == "POST":
                            suffix += "/"+rid.rsplit("-", 1)[1]
                    if rid.startswith("trusted-human-managed-file-") and path.endswith("*"):
                        suffix = "x/profile-jobs/y/recovery"+("/resume" if spec.methods == "POST" else "")
                    if rid.startswith("trusted-human-onboarding-approvals"):
                        suffix = "x/review"+("/confirm" if spec.methods == "POST" else "")
                    paths = [path.replace("*", suffix)]
                    if rid == "trusted-human-managed-file-preview-get":
                        paths.append(paths[0]+"/ownership")
                    if rid == "trusted-human-managed-file-actions-post":
                        paths += [paths[0].removesuffix("resume")+v for v in ("cancel", "budget", "ownership")]
                    if rid == "trusted-human-onboarding-approvals-post":
                        paths += [paths[0].removesuffix("confirm")+v for v in (
                            "reject", "changes", "activate", "resume", "budget", "access")]
                        paths.append(paths[0].removesuffix("review/confirm")+"meanings")
                    require(all(endpoint(handlers, target, spec.methods, p) for p in paths), "endpoint "+rid)
            if name in h.PAGES:
                page_routes(name, routes, handlers)
        except (ValueError, KeyError, TypeError, IndexError) as err:
            raise ValueError("Pagina "+name+" — "+str(err)) from err
    mandate = "ouf.authorization.analysis-mandate."
    require(onb[mandate+"enabled"] == "true" and onb[mandate+"mode"] == "LOCAL"
            and onb[mandate+"local.operator-role"] == plan["roles"]["operatore"]
            and onb[mandate+"local.revoke-scope"] == "ouf.analysis.mandate.revoke" in plan["scopes"]["ths"]
            and onb[mandate+"ths-client"] == plan["clients"]["ths"]
            and endpoint(handlers, "onboarding", "POST", "/api/internal/v1/authorization/analysis-mandates/revoke"),
            "Revoca mandato di analisi")
    _write(staging/"pagine.json", dict(policyVersion=2, pages=cards, disabled=disabled(site, routes, props),
                                      mandate=dict(role=plan["roles"]["operatore"], scope=onb[mandate+"local.revoke-scope"],
                                                   route="M8", resource="Mandato di analisi dell’ente")))
