"""D-213. Compile only. Publication and each THS decision belong to the designated human."""
import hashlib
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from tools.iam_profile.plan import csv_additions
from tools.module_release.contract import digest
from tools.row_model_profiles import fields, load, require
from . import access, evidence, first_features, human
from .generate import _json, _write
from .permission import UNTIL_REVOKED, instant, window

ADMIN = "authorization.policy.admin"
BOOT = "authorization.bootstrap"
# The first publication needs BOOT and ADMIN in one token. Only THS may request ADMIN.
BOOT_CLIENT = "ths"
# Aggregate, workload and producer checks all use the same tenant decision.
OPERATIONAL = {cap: (owner, scope)
               for op, scope in (("summary", "operations.status.read"), ("incidents", "operations.incident.read"))
               for owner, cap in (("ingestion", scope), ("mcp", "ouf.operations."+op),
                                  ("gateway", "ouf.gateway.operations."+op), ("ingestion", "ouf.ingestion.operations."+op))}
ACQUISITION = {
    "ingestion": ("ingestion.run.read", "ingestion.contract.read", "ingestion.lineage.read"),
    "udp": ("lineage.object.read", "lineage.property.read", "urban.object.read"),
}
DETAIL = ("ingestion.operations.read", "operations.incident.explain")
FIRST = ("authorization.permissions.read", "authorization.permissions.propose")
THS_ONLY = human.THS_ONLY
ROLES = {
    "titolare": ("Titolare CSV", "Carica, verifica e consulta il proprio elenco",
                 "Serve per preparare righe, chiavi, colonne e significati.", """
        ouf.managed-source.file.upload ouf.managed-source.file.profile ouf.managed-source.preview
        ouf.managed-source.onboarding.create ouf.managed-source.onboarding.read
        ouf.managed-source.onboarding.review.prepare ouf.onboarding.revision.prepare ouf.onboarding.revision.read
        ouf.semantic.search ouf.semantic.search.batch
        ouf.semantic.consultation.read ouf.semantic.discovery ouf.semantic.discovery.status
        ouf.semantic.discovery.candidates ouf.semantic.discovery.row-classes ouf.semantic.discovery.assess
        ouf.semantic.discovery.adopt
        ouf.semantic.propose ouf.semantic.proposal.read ouf.semantic.review.prepare ouf.semantic.approval.request
        ouf.semantic.review ouf.semantic.approve ouf.semantic.publish ouf.onboarding.ths-links.semantic-review
        urban.object.search urban.object.read urban.object.related_search urban.relationship.read codelist.doubt.count"""),
    "vocabolari": ("Responsabile vocabolari", "Vede e decide i casi dubbi in THS",
                    "La chat riceve solo i conteggi.", "codelist.doubt.count codelist.doubt.read codelist.doubt.decide"),
    "openData": ("Responsabile open data", "Conferma la pratica e decide la pubblicazione in THS",
                 "Oggi deve essere il titolare della pratica.", "ouf.onboarding.configuration.write"),
    "scadenza": ("Responsabile scadenze", "Cambia il termine di conservazione dei file",
                 "Il termine vale per l'ente.", "ouf.managed-source.file.expiry.manage"),
    "amministratore": ("Amministratore", "Legge, propone e conferma i permessi",
                       "La prima pubblicazione registra il ruolo designato.", "authorization.proposal.read"),
    "lettore": ("Lettore", "Cerca e consulta i significati",
                "Può consultare il catalogo senza modifiche.", "ouf.semantic.search ouf.semantic.consultation.read"),
}

# The two readers of the policy endpoint authenticated by scope alone need no extra grant.
CONFIG = "ouf.onboarding.configuration.read"
FILE = "ouf.object-storage.content.read"
ROW = "ouf.semantic.row-model.read"
ART = "ouf.semantic.codelist.artifact.read"
BASE = [
    ("ingestion", "ouf.semantic.read", None, None),
    ("ingestion", CONFIG, "published-configuration", "ONBOARDING"),
    ("ingestion", "datalake.write", "ingestion-intake", "UDP"),
    ("ingestion", "udp.candidate.write", "ingestion-intake", "UDP"),
    ("ingestion", FILE, None, None),
    ("ingestion", "ouf.ingestion.configuration.attest", None, None),
    ("udp", "ouf.semantic.read", None, None),
    ("udp", CONFIG, None, None),
    ("onboarding", FILE, None, None),
    ("semantic", access.POLICY, None, None),
    ("mcp", access.POLICY, None, None),
]
STABLE = [
    *((caller, ROW, "semantic.row-model", "SEMANTIC") for caller in ("onboarding", "ingestion", "udp")),
    ("ingestion", "ouf.udp.lot.ingestion.head.read", "ingestion-intake", "UDP"),
    ("ingestion", "ouf.udp.lot-outcome.write", "ingestion-intake", "UDP"),
    ("semantic", "ouf.onboarding.row-model.invalidate", "source", None),
    *((caller, ART, "semantic.row-model", "SEMANTIC") for caller in ("ingestion", "udp")),
]
# CsvDraftRule and CsvExecutionRule. Independent of the routes being checked.
DRAFT = [
    ("assess", "onboarding", "ouf.semantic.row-model.assess"),
    ("pin", "semantic", "ouf.onboarding.row-model.pin.read"),
    ("owner", "mcp", "ouf.onboarding.row-model.pin.read"),
    ("evidence", "semantic", "ouf.onboarding.row-model.evidence.read"),
    ("attest", "semantic", "ouf.onboarding.row-model.attest"),
]
QUARANTINES = {scope: scope.split(".")[1] for scope in access.QUARANTINE_ROUTES.values()}
OUTBOUND = {
    "onboarding": """ouf.ingestion.lot-preflight.write ouf.ingestion.mapping.check
        ouf.ingestion.onboarding.decisions.write ouf.ingestion.onboarding.withdrawals.write
        ouf.udp.mapping.check ouf.udp.onboarding.decisions.write ouf.udp.onboarding.withdrawals.write
        ouf.udp.onboarding.visibility.write ouf.udp.lot.onboarding.install
        ouf.udp.lot.onboarding.installed.read ouf.udp.lot.onboarding.head.read
        ouf.udp.onboarding.open-data.write""".split() + list(QUARANTINES),
    "authorization": """ouf.ingestion.authorization.decisions.write ouf.udp.authorization.decisions.write
        ouf.udp.lot.authorization.installed.read ouf.udp.lot.authorization.head.read""".split(),
}
CANDIDATE = "ouf.onboarding.lot-candidate.read"
PUBLISHED = {CONFIG, "ouf.onboarding.mapping-evidence.read", "ouf.onboarding.lot-outcome.write"}
READERS = {"udp": [CONFIG, CANDIDATE, "ouf.onboarding.lot-run.read"],
           "ingestion": [CONFIG, CANDIDATE, FILE, "ouf.onboarding.mapping-evidence.read",
                         "ouf.onboarding.lot-outcome.write", "ouf.onboarding.lot-grant.request",
                         "ouf.onboarding.ingestion-decision.read", "ouf.authorization.ingestion-decision.read"]}
if first_features.enabled("references"):
    OUTBOUND["onboarding"].extend(("ouf.udp.onboarding.references.preview", "ouf.udp.onboarding.references.write",
                                   "ouf.semantic.reference-definition.read"))
    # Semantic checks the definition itself. CsvExecutionRule also grants Onboarding
    # the same capability on an approved source. Only one grant per service and
    # capability may be proposed, so include the definition in the approved base.
    definition = ("ouf.semantic.reference-definition.read", "semantic.reference-definition", "SEMANTIC")
    BASE.append(("onboarding", *definition))
    STABLE.append(("udp", *definition))
    ROLES["riferimenti"] = ("Responsabile riferimenti", "Esamina i dubbi fra elenchi",
                            "La decisione richiede anche l'autorità sul singolo gruppo.",
                            " ".join((*human.REFERENCE_PAGE.read, *human.REFERENCE_PAGE.decide)))
# One role catalogue, two CSV policies and one entry per stable grant.
POLICY_ENTRIES = 3 + len(STABLE)
EXECUTION = [(role + ":" + cap, role, cap) for role, caps in (OUTBOUND | READERS).items() for cap in caps]


ONBOARDING_CATALOGUES = ("r4a-managed-profile-recovery", "chatbot-source-review-capabilities", "r4a-semantic-human-capabilities",
                 "semantic-table-discovery-capabilities", "file-expiry-capabilities", "codelist-doubts-capabilities",
                 "quarantine-reminder-capabilities", "row-model-capabilities", "row-model-v2-capabilities", "open-data-capabilities",
                 "r4a-managed-file-intake", "r4a-onboarding-lifecycle", "r4a-udp-published-execution", "r4a-udp-search")
if first_features.enabled("references"):
    ONBOARDING_CATALOGUES += ("reference-capabilities",)
# Onboarding registers these files by itself at startup, even for functions that are still off.
RELEASED = ("chatbot-source-review-capabilities", "r4a-semantic-human-capabilities", "semantic-table-discovery-capabilities",
            "file-expiry-capabilities", "source-api-capabilities", "row-model-capabilities", "row-model-v2-capabilities",
            "quarantine-reminder-capabilities", "open-data-capabilities", "codelist-doubts-capabilities")
RELEASER = "src/main/java/it/comune/trieste/ouf/onboarding/authorization/ReleaseCapabilityRegistration.java"
# Declared by Onboarding behind switches that this installer never turns on.
UNRELEASED = {"original-custody-capabilities"}
# Everything this module reads from Onboarding, shipped as is by the delivery.
ATTRIBUTES = "catalogue/resource-attributes-capabilities.json"
ONBOARDING_SOURCES = tuple(dict.fromkeys((RELEASER, ATTRIBUTES, "contracts/row-control-routes.schema.json",
    *("catalogue/"+name+".json" for name in (*ONBOARDING_CATALOGUES, *RELEASED)))))
GATEWAY_CAPABILITIES = ("datalake.write", "udp.candidate.write", "urban.object.read", "ouf.semantic.consultation.read")


def role_specs(roles):
    if "operatore" not in roles:
        return ROLES
    result = dict(ROLES)
    title, action, _, caps = result["titolare"]
    caps = caps.split()
    if human.TABLE_ROUTES:
        caps.extend(human.TABLE_ROUTES.values())
        action += ", legge, corregge, invia e conferma la mappatura delle proprie tabelle"
    result["titolare"] = (title, action+" e decide le proposte semantiche",
                           "Può approvare, rifiutare, chiedere modifiche e ottenere il link per le proprie lavorazioni.",
                           " ".join([*caps, human.REJECT, human.RUN_LINK]))
    # Same three permissions as Onboarding's managed-profile-recovery-v1. Reading one's own job is
    # also what the chat needs after every upload.
    result["recuperoFile"] = ("Recupero dei propri file", "Segue la lettura dei file caricati, la riprende, la annulla "
                               "o concede nuovi tentativi", "Serve la proprietà del file e del lavoro di profilazione.",
                               " ".join((human.PREVIEW, human.PROFILE, human.RELEASE)))
    result["operatore"] = ("Operatore dei recuperi", "Riprende o annulla lavorazioni e risolve identità",
                            "Interviene su quarantena, materializzazione e ricerca dell’ente. "
                            "Vede identità anche sensibili e può revocare mandati di analisi.",
                            " ".join(human.OPERATOR))
    return result


def permission_groups(role, caps):
    yield role, [(cap, human.constraints(role, cap)) for cap in caps.split()]
    # OufRoleCatalogue allows each capability once per internal role and
    # derives grant IDs from assignmentId and capabilityId. Keep the IAM role.
    if first_features.enabled("references") and role in human.RESTRICTED_LINKS:
        yield human.link_role(role), [(cap, human.link_limits()) for cap in human.RESTRICTED_LINKS[role]]


def applicable(onboarding, roles):
    """Refuse here a limit that Onboarding would refuse when the proposal is confirmed."""
    declared = load(onboarding/ATTRIBUTES)["capabilities"]
    for role, (*_, caps) in role_specs(roles or {}).items():
        for cap, limits in (p for _, group in permission_groups(role, caps) for p in group):
            for field, attribute in (("allowedDetailLevels", "detailLevel"), ("allowedDataLabels", "dataAccessLabel")):
                require(not limits.get(field) or cap not in declared or attribute in declared[cap],
                        "Onboarding non applica il vincolo "+field+" del permesso "+cap)


def catalogue(onboarding, mcp, gateway, certificates=False, roles=None):
    entries = {}

    def add(owner, cap, operation, actor, scope=None):
        descriptor = dict(capabilityId=cap, operation=operation, requiredScope=scope or cap, allowedActors=[actor])
        entry = dict(ownerRef=owner, descriptor=descriptor)
        require(entries.setdefault(cap, entry) == entry, "Collisione capability " + cap)

    extra = ("certificate-settings-capabilities",) if certificates else ()
    for name in (*extra, *ONBOARDING_CATALOGUES):
        for item in load(onboarding / "catalogue" / (name + ".json")):
            fields(item, "ownerRef descriptor")
            d = item["descriptor"]
            fields(d, "capabilityId operation requiredScope allowedActors")
            actor, = d["allowedActors"]
            add(item["ownerRef"], d["capabilityId"], d["operation"], actor, d["requiredScope"])
    if roles and "operatore" in roles:
        add("semantic", human.REJECT, "COMMAND", "HUMAN")
        for cap in human.OPERATOR:
            owner = ("ingestion" if "ingestion." in cap else "semantic" if "semantic." in cap else "udp")
            add(owner, cap, "READ" if cap.endswith(".read") else "COMMAND", "HUMAN")
    # AuthorizationCapabilities.java uses EXECUTE for the admin decision, not the HTTP verb.
    add("authorization", ADMIN, "EXECUTE", "HUMAN")
    add("authorization", access.POLICY, "READ", "SERVICE")
    manifest = _json((mcp / "internal/manifest/capabilities.json").read_bytes(), "MCP")
    for item in manifest["capabilities"]:
        cap = item["requiredAuthorizationCapability"]
        if cap == item["capabilityId"] and cap in human_ids(roles):
            require(item["publicationState"] == "ACTIVE" and "HUMAN" in item.get("allowedActors", ["HUMAN"]),
                    "MCP non attivo " + cap)
            if cap not in entries:
                add(item["owner"], cap, item["operationClass"], "HUMAN", item.get("requiredScope"))
            else:
                descriptor = entries[cap]["descriptor"]
                require(descriptor["operation"] == item["operationClass"]
                        and item.get("requiredScope", descriptor["requiredScope"]) == descriptor["requiredScope"],
                        "Operazione MCP discordante " + cap)
    # Closed projection of the simple, block-form Gateway descriptors. Reject other forms.
    for cap in GATEWAY_CAPABILITIES:
        raw = (gateway / "ouf-config/capabilities" / (cap + ".yaml")).read_text(encoding="utf-8")
        def scalar(key):
            value, = re.findall(r"^  " + key + r": ([\w.-]+)$", raw, re.M)
            return value
        require(scalar("id") == cap and scalar("status") == "ACTIVE", "Gateway capability")
        if cap == "ouf.semantic.consultation.read":
            require(scalar("scope") == "ouf.semantic.read", "Scope consultazione Gateway")
        else:
            require(scalar("owner") == "udp" and scalar("scope") == cap, "Gateway UDP")
            add("udp", cap, scalar("operationType"), "SERVICE" if cap.endswith(".write") else "HUMAN")
    # UDP CsvLinks also checks this read when displaying linked objects.
    add("udp", "urban.relationship.read", "READ", "HUMAN")
    return entries


def released(onboarding, planned, certificates):
    """Exact descriptors that Onboarding adds to the planned ones. They grant nothing by themselves."""
    source = (onboarding / RELEASER).read_text(encoding="utf-8")
    optional = {"reference-capabilities": first_features.enabled("references"),
                "certificate-settings-capabilities": certificates}
    declared = set(re.findall(r'"catalogue/([a-z0-9-]+)\.json"', source))
    require(declared == {*RELEASED, *optional, *UNRELEASED}, "Cataloghi registrati da Onboarding diversi")
    known = {row["descriptor"]["capabilityId"]: row for row in planned}
    extra = {}
    for name in (*RELEASED, *(k for k, on in optional.items() if on)):
        for item in load(onboarding / "catalogue" / (name + ".json")):
            fields(item, "ownerRef descriptor")
            cap = item["descriptor"]["capabilityId"]
            require(known.get(cap, item) == item and extra.setdefault(cap, item) == item, "Collisione capability " + cap)
    return [extra[k] for k in sorted(extra.keys() - known.keys())]


def human_ids(roles=None):
    return {ADMIN, *FIRST, *(cap for *_, caps in role_specs(roles or {}).values() for cap in caps.split())}


def tool_scopes(tools, descriptors):
    """Independent check of HUMAN decisions, shared transport and compound reads."""
    required = {"mcp.connect"}
    for row in tools:
        cap = row["requiredAuthorizationCapability"]
        name = row["toolName"]
        if name == "ouf.wait" and cap == "BOUND_READ":
            continue
        needs = {cap}
        if name == "semantic.get":
            required.add("ouf.semantic.read")
        if name in ("semantic.discovery.status", "semantic.discovery.candidates"):
            needs.add("ouf.semantic.discovery")
        if name in ("urban.acquisition.read", "ouf.ingestion.acquisition.read"):
            needs.update(ACQUISITION[row["owner"]])
        for key in sorted(needs):
            desc = descriptors.get(key)
            require(desc and desc["allowedActors"] == ["HUMAN"], "Manca descrittore HUMAN "+key)
            scope = desc["requiredScope"]
            expected = row.get("requiredScope", key) if key == cap else key
            # MCP admission also needs the individual read scope. The current
            # Onboarding descriptors use the shared discovery scope for these reads.
            if (name in ("semantic.discovery.status", "semantic.discovery.candidates")
                    and expected == key == cap == "ouf."+name and scope == "ouf.semantic.discovery"):
                required.add(key)
            else:
                require(scope == expected, "Scope discordanti "+scope+" / "+expected)
            if scope in human.PROPOSALS.values():
                require(key == scope == "ouf."+name, "Strumento inatteso con scope THS "+name)
            else:
                required.add(scope)
    return sorted(required)


def validate_roles(roles, operator, first):
    if first:
        require(roles["operatore"] == operator and roles["recuperoFile"] == roles["titolare"],
                "Operatore dei recuperi o proprietario del file discordante")
    require(all(re.fullmatch(r"[A-Za-z0-9_:./-]{1,128}", role) and not role.startswith("default-roles-")
                and role not in ("offline_access", "uma_authorization")
                for role in roles.values()) and len(set(roles.values())) == (6 if first else 5) + int(first_features.enabled("references"))
            and roles["openData"] == roles["titolare"] and (first or operator not in roles.values()),
            "Ruoli distinti salvo openData e titolare, oggi inseparabili in Onboarding")


def bootstrap_properties(issuer, tenant, roles):
    return {"ouf.authorization.bootstrap." + k: v for k, v in
                 (("admin-issuer", issuer), ("admin-tenant", tenant),
                  ("superadmin-role", roles["amministratore"]), ("superadmin-subject", ""))}


def prepare(site, onboarding, mcp, gateway):
    fields(site["authorization"], "roles")
    roles = site["authorization"]["roles"]
    first = "nativeMode" in site["access"]["control"]
    fields(roles, " ".join(ROLES) + (" operatore recuperoFile" if first else ""))
    validate_roles(roles, site["access"]["operatorRole"], first)
    certificates = "certificateSettings" in site["access"]
    entries = catalogue(onboarding, mcp, gateway, certificates, roles)
    applicable(onboarding, roles)
    humans = human_ids(roles)
    services = {cap for _, cap, *_ in BASE + STABLE} | {cap for _, _, cap in DRAFT + EXECUTION}
    if "control" in site["access"]["clients"]:
        manifest = _json((mcp/"internal/manifest/capabilities.json").read_bytes(), "MCP")
        services.add(access.IDENTITY)
        entries[access.IDENTITY] = dict(ownerRef="udp", descriptor=dict(capabilityId=access.IDENTITY,
                                       operation="READ", allowedActors=["SERVICE"], requiredScope=access.IDENTITY))
        reads = {cap: (owner, cap) for owner, caps in ACQUISITION.items() for cap in caps}
        reads.update({cap: ("ingestion", cap) for cap in DETAIL})
        reads["ouf.system.status"] = ("mcp", "operations.status.read")
        for cap, (owner, scope) in (OPERATIONAL | reads).items():
            if owner == "mcp":
                item, = [v for v in manifest["capabilities"] if v["capabilityId"] == cap]
                require(item["publicationState"] == "ACTIVE" and item["requiredAuthorizationCapability"] == scope
                        and item["operationClass"] == "READ", "MCP operations "+cap)
            entry = dict(ownerRef=owner, descriptor=dict(capabilityId=cap, operation="READ",
                         allowedActors=["HUMAN"], requiredScope=scope))
            require(entries.setdefault(cap, entry) == entry, "Capability operativa discordante "+cap)
            humans.add(cap)
    if certificates:
        humans.add(access.MANAGE)
        services.add(access.READ)
        for cap, operation in ((access.MANAGE, "COMMAND"), (access.READ, "READ")):
            require(cap in entries, "Capability mancante " + cap)
            entry = entries[cap]
            require(entry["ownerRef"] == "onboarding" and entry["descriptor"]["requiredScope"] == cap
                    and entry["descriptor"]["operation"] == operation, "Certificate capability")
    for cap in sorted(services | humans):
        require(cap in entries, "Capability mancante " + cap)
        if cap in QUARANTINES:
            require(entries[cap]["ownerRef"] == QUARANTINES[cap], "Responsabile quarantene "+cap)
        desc = entries[cap]["descriptor"]
        service = cap in services
        require(desc["allowedActors"] == ["SERVICE" if service else "HUMAN"], "Attore " + cap)
        if cap in human.TABLE_ROUTES.values():
            require(desc["requiredScope"] == cap, "Scope di revisione tabella discordante "+cap)
        if service:
            require(desc["operation"] == ("READ" if cap.endswith(".read") else "COMMAND")
                    and desc["requiredScope"] == ("ouf.internal.object-storage.read" if cap == FILE else cap),
                    "Contratto di servizio " + cap)
    a = site["access"]
    matrix = load(gateway / "contracts/ouf.codelist-exchange.v1/routes.json")
    require(matrix["routes"] and digest(matrix) == a["exchangeSha256"],
            "Matrice degli scambi discordante")
    from .continuity import publication
    from .csv_config import mcp_features
    _, tools = publication(mcp/"internal/manifest/capabilities.json", mcp_features(site))
    required = tool_scopes(tools, {k: entries[k]["descriptor"] for k in humans})
    access.same_scopes(required, a["humanScopes"], "Authorization e chatbot")
    schema = load(onboarding / "contracts/row-control-routes.schema.json")
    rules = schema["properties"]["routes"]["items"]["then"]["oneOf"]
    keys = ("operation", "producer", "recipient", "scope")
    contract = []
    for rule in rules:
        props = rule["properties"]
        row = {k: props[k]["const"] for k in keys}
        if access.control_enabled(row["operation"]):
            contract.append(dict(row, path=props["url"]["pattern"].removesuffix("$")))
    if first_features.enabled("references"):
        # RowControlGateway validates these commands separately in older Onboarding versions.
        # Check the publisher's pinned schema even when Onboarding also declares them.
        from tools.row_model_profiles import H
        from tools.row_model_profiles.vectors import PINS
        published = load(gateway / "contracts/row-control-routes.schema.json")
        require(H(published) == PINS["row-control-routes.schema"], "Contratto Gateway dei collegamenti discordante")
        if not any(row["operation"] in access.channels.REFERENCES for row in contract):
            for rule in published["properties"]["routes"]["items"]["then"]["oneOf"]:
                props = rule["properties"]
                if props["operation"]["const"] in access.channels.REFERENCES:
                    contract.append(dict({k: props[k]["const"] for k in keys},
                                         path=props["url"]["pattern"].removesuffix("$")))
    generated = access.controls(site, access.origins(site))["routes"]
    projected = [dict({k: r[k] for k in keys}, path=urlsplit(r["url"]).path) for r in generated]
    require(sorted(map(digest, projected)) == sorted(map(digest, contract)), "Contratto rotte Onboarding")
    issuer = access.origins(site)["issuer"]
    registrations = [entries[k] for k in sorted(services | humans)]
    bootstrap = bootstrap_properties(issuer, site["tenant"], roles)
    return site, dict(bootstrap=bootstrap, issuer=issuer, tenant=site["tenant"], clients=a["clients"],
                      registrations=registrations, operations=contract,
                      released=released(onboarding, registrations, certificates),
                      temporaryScope=BOOT, iamKind=a["iamKind"], roles=roles)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def role_grant_id(tenant, assignment, capability):
    return "ouf-role:" + sha(tenant)[:16] + ":" + sha(assignment + "\n" + capability)


def validity(plan, observed=()):
    """Check all installation grants, including proposal inputs and expanded roles."""
    bundle = plan["bundle"]
    card, = plan["proposals"]
    items = bundle["grants"] + card["members"]
    items.extend(observed)
    for entry in card["arguments"]["entries"]:
        if entry["operation"] == "REPLACE_ROLES":
            items.extend(entry["roleCatalogue"]["assignments"])
        else:
            items.append(entry["grant"])
    start = bundle["publishedAt"]
    expected = instant(start), None
    require(all(window(g) == expected for g in items),
            "Permesso diverso dalla concessione fino a revoca")
    return start


def check_installation(change):
    # PermissionProposalApi and PermissionProposalService validate the single HUMAN card.
    def size(value):
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    entries = change["entries"]
    error = "Piano permessi oltre i limiti di Onboarding"
    require(1 <= len(entries) <= 32 and size({"Arguments":change}) <= 5*1024*1024, error)
    for entry in entries:
        require(len(entry["reason"]) <= 1000, error)
        if entry["operation"] == "REPLACE_ROLES":
            catalogue = entry["roleCatalogue"]
            roles = catalogue["roles"]
            require(size(entry) <= 48000 and len(roles) <= 100 and len(catalogue["assignments"]) <= 1000
                    and all(len(r["permissions"]) <= 100 for r in roles)
                    and sum(len(r["permissions"]) for r in roles) <= 200, error)
            for role in roles:
                permissions = role["permissions"]
                require(len({p["capabilityId"] for p in permissions}) == len(permissions),
                        "Permesso duplicato nel ruolo " + role["roleId"])
        else:
            require(size(entry) <= 16384 and len(entry["grantId"]) <= 128, error)


def compile_policy(site, plan):
    a, tenant, roles = site["access"], site["tenant"], plan["roles"]
    require(a["eligibleFrom"], "Concedere i permessi sulla destinazione")
    dates = dict(validFrom=a["eligibleFrom"], validUntil=UNTIL_REVOKED)
    window(dates)
    bundle_id = "d213-" + digest([a["installationId"], tenant, plan["issuer"]])[:24]

    def grant(key, cap, client=None, **constraints):
        result = dict(grantId=key, capabilityId=cap, tenantId=tenant, **dates)
        if client:
            result["servicePrincipalId"] = plan["clients"][client]
        if constraints:
            result["constraints"] = dict(effect="ALLOW", **constraints)
        return result

    def service(row):
        client, cap, resource, module = row
        constraints = dict(resourceType=resource) if resource else {}
        if module:
            constraints["resourceAttributes"] = {"module": module}
        return grant("d213-" + client + "-" + cap, cap, client, **constraints)

    grants = [service(row) for row in BASE]
    if "control" in a["clients"]:
        grants.extend(service((role, access.POLICY, None, None)) for role in ("control", *evidence.PROFILES))
        grants.append(service(("onboarding", access.IDENTITY, "identity-preflight", None)))
        # Bootstrap governed by the approval of the exact bundle. Both owners
        # check the detail level, UDP also requires an explicit data label.
        for cap in (*DETAIL, *(c for group in ACQUISITION.values() for c in group)):
            limits = {} if cap in DETAIL else dict(allowedDataLabels=["OPEN"])
            grants.append(grant("d213-evidence-"+cap, cap, externalRoleRef=roles["amministratore"],
                                allowedDetailLevels=["TENANT_OPERATIONAL"], **limits))
        grants.append(grant("d213-system-status", "ouf.system.status", externalRoleRef=roles["amministratore"],
                            allowedDetailLevels=["PUBLIC_OPERATIONAL"]))
        for cap in OPERATIONAL:
            for level in ("base", "detail"):
                # MCP asks for the platform level before reading the Gateway's own incidents.
                levels = ["RESTRICTED_OPERATIONAL"] * (OPERATIONAL[cap][0] == "gateway") + ["TENANT_OPERATIONAL"]
                detail = dict(allowedDetailLevels=levels) if level == "detail" else {}
                grants.append(grant("d213-"+cap+"-"+level, cap, externalRoleRef=roles["amministratore"], **detail))
    if "certificateSettings" in a:
        grants.append(service(("certificates", access.READ, None, None)))
    # Preserve the initial grants. Admin authority comes from the protected binding.
    grants.extend(grant("d213-" + cap, cap, externalRoleRef=roles["amministratore"]) for cap in FIRST)
    plan["bundle"] = dict(bundleId=bundle_id, version=1, publishedAt=dates["validFrom"],
                          capabilities=[v["descriptor"] for v in plan["registrations"]], grants=grants)
    plan["bundleSha256"] = digest(plan["bundle"])
    entries, grants = [], []

    def step(reason, members, **change):
        change["reason"] = reason
        entries.append(change)
        grants.extend(members)

    catalogue = dict(issuer=plan["issuer"], roles=[], assignments=[])
    discovery = first_features.discovery_v2(first_features.live_catalog(site))
    adoption = (" Il titolare CSV del Comune può adottare significati dai cataloghi europei per le proprie analisi. "
                "Una persona conferma ogni adozione in THS." if discovery else "")
    links = (" Chi carica gli elenchi vede anche i collegamenti riservati fra le righe se può già leggere "
             "le colonne collegate in entrambi gli elenchi." if first_features.enabled("references") else "")
    table = plan["table"] = []
    members = []
    for key, (title, action, why, caps) in role_specs(roles).items():
        if key == "titolare" and (adoption or links):
            action += "." + adoption + links
        if key == "amministratore" and "certificateSettings" in a:
            caps += " " + access.MANAGE
            action += " e modifica i tempi dei certificati"
        table.append(dict(ruolo=title, keycloak=roles[key], azione=action, motivo=why))
        for internal, group in permission_groups(key, caps):
            permissions = []
            name = title if internal == key else title + " — collegamenti riservati"
            catalogue["roles"].append(dict(roleId=internal, displayName=name, permissions=permissions))
            catalogue["assignments"].append(dict(assignmentId=internal, roleId=internal, externalRoleRef=roles[key], **dates))
            for cap, limits in group:
                gid = role_grant_id(tenant, internal, cap)
                permission = dict(capabilityId=cap)
                if limits:
                    permission["constraints"] = dict(effect="ALLOW", **limits)
                permissions.append(permission)
                members.append(grant(gid, cap, externalRoleRef=roles[key], **limits))
    step("Assegna i ruoli dell'ente per le pratiche CSV."+adoption+links, members, operation="REPLACE_ROLES", roleCatalogue=catalogue)

    def stable(row):
        item = service(row)
        step(f"Consenti a {row[0]} l'operazione {row[1]} sulla risorsa {row[2]} per i CSV.",
             [item], operation="UPSERT", grantId=item["grantId"], grant=item)

    for row in STABLE[:3]:
        stable(row)
    for name, state, group, reason in (
        ("csv-draft-v2", "DRAFT", DRAFT, "Verifica significati e prove della bozza CSV."),
        ("csv-execution-v2", "APPROVED", EXECUTION, "Esegui i CSV approvati, inclusi visibilità e open data.")):
        # java.util.UUID.nameUUIDFromBytes, only for matching server-generated member IDs.
        prefix = name + ":" + str(UUID(bytes=hashlib.md5(tenant.encode(), usedforsecurity=False).digest(), version=3)) + ":"
        members = []
        for suffix, client, cap in group:
            resource = ("semantic.row-model" if suffix == "assess" else
                        "published-configuration" if cap in PUBLISHED else "source")
            members.append(grant(prefix + suffix, cap, client, resourceType=resource,
                                 resourceAttributes=dict(sourceMode="CSV", sourceState=state)))
        step(reason, members, operation="UPSERT", grantId=name, grant=dict(members[0], grantId=name))
    for row in STABLE[3:]:
        stable(row)
    change = dict(operation="INSTALL_CSV_POLICY", reason="Autorizzare le pratiche CSV."+adoption+links, entries=entries)
    check_installation(change)
    plan["proposals"] = [dict(order=1, arguments=change, sha256=digest(change), members=grants)]
    plan["confirmations"] = 1
    plan["publicOrigin"] = access.origins(site)["public"]


def finish(site, ctx, staging, plan):
    compile_policy(site, plan)
    receipt = site.get("bootstrapReceipts", {}).get("onboarding")
    plan["target"] = None
    if receipt:
        plan["target"] = dict(database=receipt["database"], databaseOid=str(receipt["databaseOid"]),
                              roleOid=str(receipt["roleOid"]), marker="module-bootstrap/"+receipt["planSha256"])
    routes = load(staging / "rotte.json")["routes"]
    check_routes(plan, routes)
    plan["routesSha256"] = digest(routes)
    plan["exchangeSha256"] = site["access"]["exchangeSha256"]
    # access.tokens sees the labelled callers. MCP also uses private delegated
    # routes with no ouf-caller, and some service grants predate those labels.
    scopes = {k: set(v) for k, v in ctx["scopes"].items()}
    access.same_scopes(access.published(load(staging/"gateway.json")["resources"]), scopes["human"],
                       "Gateway e Authorization")
    scopes["mcp"].update(("ouf.semantic.discovery", "ouf.semantic.consultation.read"))
    if "control" in site["access"]["clients"]:
        scopes["mcp"].update(scope for _, scope in OPERATIONAL.values())
    descriptors = {d["capabilityId"]: d for d in plan["bundle"]["capabilities"]}
    for role, cap, *_ in BASE + STABLE:
        scopes[role].add(descriptors[cap]["requiredScope"])
    for _, role, cap in DRAFT + EXECUTION:
        scopes[role].add(descriptors[cap]["requiredScope"])
    require(all("lineage.raw.read" not in values and ("authority.override" not in values or
                role == "ths" and first_features.enabled("references")) for role, values in scopes.items()),
            "Permesso di governo o lettura grezza nella configurazione generale")
    require(all(BOOT not in values for values in scopes.values()), "Bootstrap permanente")
    require(access.quarantine_scopes_reserved(scopes), "Quarantene riservate al servizio Onboarding")
    check_exchange(ctx["exchange"], scopes, descriptors)
    plan["scopes"] = {role: sorted(values) for role, values in scopes.items()}
    # Add only what is still missing after the existing access plan.
    observed = site["access"]["observation"]
    facts = dict(observed["facts"])
    for change in load(staging / "iam-additions.json")["additions"]:
        facts[change["path"]] = change["value"]
    plan["iamAfterAccess"] = csv_additions(plan["iamKind"], plan["issuer"], dict(observed, facts=facts),
        plan["clients"], scopes, site["audience"], plan["tenant"], ctx["urls"]["public"]+"/login/oauth2/code/ouf-ths",
        temporary=dict(client=plan["clients"][BOOT_CLIENT], scope=BOOT,
                       istruzioni="Creare se assente, assegnare come facoltativo solo per la prima pubblicazione. "
                                  "Rimuovere al passo REMOVE_TEMPORARY_SCOPE. Al passo CLOSE_BOOTSTRAP_SESSION "
                                  "chiudere la sessione THS e verificarne la fine."))
    plan["audience"] = site["audience"]
    _write(staging / "authorization.json", plan)


def check_exchange(exchange, scopes, descriptors):
    # Transport-only scopes (including probes) are not grants in Authorization.
    transport = {
        "onboarding": {"ouf.ingestion.codelist.first-lot", "ouf.ingestion.codelist.first-lot.probe",
                       "ouf.semantic.row-model.assess.probe"},
        "udp": {"ouf.ingestion.codelist.recheck", "ouf.ingestion.codelist.recheck.probe"},
        "ingestion": {prefix + suffix for prefix in ("ouf.onboarding.codelist.mandate",
                      "ouf.source.codelist.snapshot", "ouf.udp.codelist.original") for suffix in (".read", ".probe")},
        "mcp": {"ouf.source.api.prepare", "ouf.source.api.read", "ouf.managed-source.onboarding.create",
                "ouf.managed-source.onboarding.read", "ouf.managed-source.onboarding.review.prepare"},
    }
    permitted = {(role, descriptors[cap]["requiredScope"]) for _, role, cap in DRAFT + EXECUTION}
    permitted.update((role, cap) for role, cap, *_ in STABLE)
    permitted.update((role, scope) for role, values in transport.items() for scope in values)
    for name, row in exchange.items():
        role, scope = access.CALLERS[row["from"]], row["scope"]
        require((role, scope) in permitted and (row["method"] == "HEAD" or scope in scopes[role]),
                "Scambio senza permesso " + name)


def check_routes(plan, routes):
    # Match each operation to its own route before accounting for the shared CHECK grant.
    catalogue = {path: rule for path, rule in access.channels.catalogue("$CSV").items()
                 if access.control_enabled(rule["operation"])}
    actual = []
    origins = set()
    for row in routes:
        url = urlsplit(row["url"])
        require(url.scheme == "https" and url.hostname and not (url.username or url.query or url.fragment),
                "Origine delle rotte CSV discordante")
        origins.add(url.netloc)
        rule = catalogue.pop(url.path, None)
        require(rule and all(row[k] == rule[k] for k in ("operation", "producer", "recipient", "scope"))
                and row["sslBundle"] == ("ingresso" if rule["producer"] == "ONBOARDING" else rule["producer"].lower())
                and row["tokenFile"] == "/tokens/"+rule["producer"].lower()+"/"+access.control_file(rule),
                "Rotta o credenziale CSV discordante")
        if rule["operation"].startswith("REFERENCE"):
            require(row.get("lookupUrl") == (row["url"]+"/lookup" if rule["operation"] == "REFERENCES" else None),
                    "Riferimenti: recupero esito discordante")
        if rule["operation"] != "CSV_VERSION":
            actual.append((row["clientId"], row["scope"]))
    require(not catalogue and len(origins) == 1, "Rotte CSV incomplete o di origini diverse")
    card, = plan["proposals"]
    callers = {plan["clients"][k] for k in OUTBOUND}
    expected = [(g["servicePrincipalId"], g["capabilityId"]) for g in card["members"]
                if g["grantId"].startswith("csv-execution-v2:") and g["servicePrincipalId"] in callers]
    require(len(actual) == len(set(actual)) and sorted(actual) == sorted(expected), "Rotte e permessi CSV discordanti")
    for r in routes:
        require(r["tenant"] == plan["tenant"] and r["sourceId"] == "$CSV"
                and r["clientId"] == plan["clients"][r["producer"].lower()], "Produttore CSV")
