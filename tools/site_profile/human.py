"""Contratti HUMAN del primo sito. Le API interne non sono pagine browser."""
from typing import NamedTuple

from tools.row_model_profiles import require
from . import first_features


class Page(NamedTuple):
    role: str
    resource: str
    read: tuple
    decide: tuple
    routes: tuple
    owners: tuple = ()
    flags: tuple = ()
    link: str = ""
    reader: str = ""
    transport: tuple = ()


PROFILE = "ouf.managed-source.file.profile"
PREVIEW = "ouf.managed-source.preview"
RELEASE = "ouf.onboarding.quarantine.release"
RUN_LINK = "ouf.onboarding.ths-links.ingestion-run-recovery"
SEM_LINK = "ouf.onboarding.ths-links.semantic-review"
MANAGE = "ouf.certificate-settings.manage"
WRITE = "ouf.onboarding.configuration.write"
UPLOAD = "ouf.managed-source.file.upload"
ADMIN = "authorization.policy.admin"
REJECT = "ouf.semantic.reject"
ADOPT = "ouf.semantic.discovery.adopt"
ADOPTION_DRIFT = ("Il permesso di adozione dei significati manca o è diverso da quello previsto "
                  "per il titolare CSV. Riesaminare i ruoli in THS.")
DISCOVERY = "ouf.semantic.discovery.operations."
MATERIALIZE = "udp.materialization.retry"
PROPOSALS = {"create": "ouf.semantic.propose", "validate": "ouf.semantic.review.prepare",
             "review": "ouf.semantic.approval.request", "read": "ouf.semantic.proposal.read"}
PROPOSAL_ROUTES = {"semantic-human-proposal-"+op: cap for op, cap in PROPOSALS.items()}
TABLE_ROUTES = {"ths-table-review-"+op: "ouf.source.analysis.table-review."+op
                for op in first_features.review_actions()}
WORKFLOW = "onboarding:ouf.workflow.ths.gateway-base-url"
PICKER = "trusted-human-managed-file-picker"
REVIEW = "trusted-human-onboarding-review"
RUN = "trusted-human-ingestion-run-"
QUARANTINE = "r4a-ingestion-human-quarantine-"
JOB = "r4a-udp-human-materialization-"
PAGES = {
    "managed-files": Page("titolare", "Selezione del proprio file", (UPLOAD,), (UPLOAD,), (PICKER,),
                          ("trusted-human-managed-file-upload",), ("onboarding:ouf.managed-file-picker.gateway-upload-url",)),
    "managed-files/expiry": Page("scadenza", "Conservazione dei file dell’ente",
                                 ("ouf.managed-source.file.expiry.manage",), ("ouf.managed-source.file.expiry.manage",),
                                 (PICKER,)),
    "managed-files/recovery": Page("recuperoFile", "Solo chi ha caricato il file può riprendere, annullare o concedere tentativi",
                                   (PROFILE,), (PROFILE, RELEASE), (PICKER,),
                                   ("trusted-human-managed-file-preview-get", "trusted-human-managed-file-actions-post"),
                                   (WORKFLOW,), transport=("ouf.managed-source.preview",)),
    "onboarding": Page("openData", "Pratica del titolare, conferma, modifiche, ripresa e tentativi", (WRITE,), (WRITE,),
                       (REVIEW,), ("trusted-human-onboarding-approvals-get", "trusted-human-onboarding-approvals-post",
                                   *PROPOSAL_ROUTES, "semantic-human-terms", "semantic-artifact-search"),
                       (WORKFLOW, "onboarding:ouf.onboarding.row-model.enabled",
                        "onboarding:ouf.onboarding.row-model.v2-enabled", "onboarding:ouf.onboarding.csv-meaning-review-enabled",
                        *("onboarding:ouf.onboarding.csv-terms."+k for k in ("namespace", "owner-ref", "authority-ref"))),
                       transport=(*PROPOSALS.values(), "ouf.semantic.search", "ouf.semantic.review")),
    "onboarding/recoveries": Page("operatore", "Quarantene, ricerca, lavori UDP e mandati dell’ente",
        ("ingestion.quarantine.read", DISCOVERY+"read", MATERIALIZE),
        ("ouf.ingestion.quarantine.retry", DISCOVERY+"resume", MATERIALIZE), (REVIEW,),
        (QUARANTINE+"list", JOB+"list", "semantic-discovery-operations-read",
         "semantic-discovery-operations-resume", QUARANTINE+"retry", JOB+"review", JOB+"retry"),
        (WORKFLOW, "udp:ouf.udp.materialization-recovery.enabled", "onboarding:ouf.authorization.analysis-mandate.enabled")),
    "semantic": Page("titolare", "Proposta singola o gruppo, anche con modifiche o rifiuto",
                     ("ouf.semantic.review",), ("ouf.semantic.approve", REJECT, "ouf.semantic.publish"),
                     ("trusted-human-semantic-review",), ("semantic-human-card", "semantic-human-decision", "semantic-human-publish"),
                     (WORKFLOW, "semantic:ouf.semantic.review-batch.enabled"), SEM_LINK),
    "authorization": Page("amministratore", "Permessi dell’ente e prima conferma protetta",
                          ("authorization.permissions.read",), (ADMIN,),
                          ("authorization-ths-page", "authorization-ths-api")),
    "published-data": Page("openData", "Visibilità e pubblicazione della propria pratica",
                           ("urban.object.search",), (WRITE,),
                           ("trusted-human-published-data", "trusted-human-published-data-post",
                            "trusted-human-open-data", "trusted-human-open-data-post"),
                           ("ths-published-data-read", "ths-open-data-preview"),
                           ("onboarding:ouf.onboarding.published-data.enabled", "onboarding:ouf.onboarding.open-data.enabled",
                            "onboarding:ouf.onboarding.row-model.visibility-enabled", "udp:ouf.udp.published-data.enabled",
                            "udp:ouf.udp.visibility.enabled", "udp:ouf.udp.open-data.enabled"), reader="titolare"),
    "codelist-doubts": Page("vocabolari", "Valori dubbi dei vocabolari", ("codelist.doubt.read",), ("codelist.doubt.decide",),
                            ("trusted-human-codelist-doubts", "trusted-human-codelist-doubts-approve"),
                            ("ths-codelist-doubts-read", "ths-codelist-doubts-approve"),
                            ("onboarding:ouf.onboarding.codelist-doubts.enabled", "udp:ouf.udp.codelist-doubts.enabled")),
    "ingestion-run-recovery": Page("operatore", "Il titolare della sorgente ottiene il link, l’operatore interviene sulla lavorazione dell’ente",
                                   ("ingestion.run.read",), ("ingestion.run.resume", "ingestion.run.abort"),
                                   (RUN+"recovery",), (RUN+"read", RUN+"resume", RUN+"abort"),
                                   (WORKFLOW, "ingestion:ouf.ingestion.activation.enabled", "ingestion:ouf.ingestion.execution.enabled"), RUN_LINK),
    "resolution": Page("operatore", "Pacchetto delle identità dell’ente, anche dati sensibili",
                       ("resolution.issue.read",), ("resolution.match.approve",), ("trusted-human-resolution-review",),
                       ("ths-resolution-package-read", "ths-resolution-package-confirm"),
                       ("onboarding:ouf.resolution.ths.gateway-base-url", "udp:ouf.udp.execution.enabled")),
}
REFERENCE_PAGE = Page("riferimenti", "Dubbi sui riferimenti fra elenchi",
                      ("reference.doubt.read", "urban.object.read", "urban.relationship.read"),
                      ("reference.doubt.decide",),
                      ("trusted-human-reference-doubts", "trusted-human-reference-doubts-decide"),
                      ("ths-reference-doubts-read", "ths-reference-doubts-decide"),
                      ("onboarding:"+first_features.REFERENCE_PRODUCER, "udp:"+first_features.REFERENCE_INPUT,
                       "udp:ouf.udp.references.enabled", "udp:ouf.udp.deferred-visibility.enabled"))
RESTRICTED_LINKS = {"titolare": ("urban.relationship.read", "urban.object.related_search"),
                    "riferimenti": ("urban.relationship.read",)}


def link_role(role):
    return role + ".collegamenti"


def link_limits():
    return dict(resourceType="relationship", allowedDataLabels=["RESTRICTED"])


if first_features.enabled("references"):
    PAGES["reference-doubts"] = REFERENCE_PAGE
    page = PAGES["onboarding"]
    PAGES["onboarding"] = page._replace(
        resource=page.resource+" e collegamenti anche dopo la pubblicazione",
        transport=tuple(dict.fromkeys((*page.transport, "ouf.managed-source.onboarding.read",
                                      "ouf.managed-source.onboarding.review.prepare", *PROPOSALS.values(),
                                      "ouf.semantic.review", "ouf.semantic.approve", "ouf.semantic.publish"))))

if first_features.enabled("certificates"):
    PAGES["onboarding/certificate-settings"] = Page(
        "amministratore", "Anteprima e modifica dei tempi dei certificati", (MANAGE,), (MANAGE,), (REVIEW,),
        flags=("onboarding:ouf.onboarding.certificate-settings.enabled",))
if TABLE_ROUTES:
    PAGES["table-review"] = Page("titolare", "Revisione di una tabella della propria pratica",
        (TABLE_ROUTES["ths-table-review-read"],),
        tuple(cap for rid, cap in TABLE_ROUTES.items() if rid != "ths-table-review-read"),
        (REVIEW,), tuple(TABLE_ROUTES), (WORKFLOW, "onboarding:ouf.workflow.table-review.mcp-url"))

INTERNAL = {
    "quarantena": Page("operatore", "Voce in quarantena dell’ente, nuovo tentativo sulla versione letta",
                       ("ingestion.quarantine.read",), ("ouf.ingestion.quarantine.retry",), (),
                       (QUARANTINE+"read", QUARANTINE+"retry")),
    "materializzazione": Page("operatore", "Singolo lavoro UDP su originale riservato", (MATERIALIZE,), (MATERIALIZE,), (),
                              (JOB+"review", JOB+"retry"), ("udp:ouf.udp.materialization-recovery.enabled",)),
    "discovery": Page("operatore", "Incidente di ricerca semantica dell’ente, ripresa motivata per generazione",
                      (DISCOVERY+"read",), (DISCOVERY+"resume",), (),
                      ("semantic-discovery-operations-read", "semantic-discovery-operations-resume"),
                      ("semantic:ouf.semantic.discovery-recovery.operator-role",
                       "semantic:ouf.semantic.discovery-recovery.operations-tenant")),
    "catalogo": Page("operatore", "Modello di riga fermato dal cambio di catalogo",
                    (), ("ouf.semantic.row-model.retry",), (),
                    ("row-model-catalog-changed-retry",), ("semantic:ouf.semantic.row-model.v2-enabled",
                     "semantic:ouf.semantic.row-model.remote-enabled", "semantic:ouf.semantic.row-model.enabled")),
}
MATRIX = PAGES | INTERNAL
OPERATOR = sorted({cap for row in MATRIX.values() if row.role == "operatore" for cap in row.read+row.decide})
THS_ONLY = {*OPERATOR, *PROPOSALS.values(), RELEASE, REJECT, WRITE, ADMIN, MANAGE, RUN_LINK, SEM_LINK,
            "ouf.managed-source.file.expiry.manage", "ouf.analysis.mandate.revoke",
            *TABLE_ROUTES.values(),
            "ouf.semantic.approve", "ouf.semantic.publish", "ouf.semantic.review",
            "codelist.doubt.read", "codelist.doubt.decide"}
if first_features.enabled("references"):
    THS_ONLY.update(("reference.doubt.read", "reference.doubt.decide"))
# ingestion.run.read is also one of the three preconditions for acquisition evidence.
THS_ONLY.discard("ingestion.run.read")


def constraints(role, cap):
    # Semantic and Onboarding require the explicit type for every adoption, OntoPiA included.
    if role == "titolare" and cap == ADOPT:
        return dict(resourceType="semantic.proposalcommand", resourceAttributes={"module":"SEMANTIC"})
    if role == "recuperoFile":
        return dict(resourceType="managed-profile-job", allowedDetailLevels=["TENANT_OPERATIONAL"])
    if cap == "ouf.semantic.row-model.retry":
        return dict(resourceType="semantic.row-model", resourceAttributes={"module":"SEMANTIC"})
    if cap == MATERIALIZE:
        return dict(resourceType="materialization-job", allowedDataLabels=["RESTRICTED"])
    if cap.startswith("resolution."):
        # UDP validates all twenty combinations before disclosing the mixed package.
        return dict(resourceType="resolution-issues",
                    allowedDataLabels=["ANONYMOUS", "OPEN", "PERSONAL", "RESTRICTED", "SENSITIVE"],
                    allowedDetailLevels=["PUBLIC_OPERATIONAL", "RESTRICTED_OPERATIONAL", "SECURITY_SENSITIVE", "TENANT_OPERATIONAL"])
    return {}


def adoption_granted(plan, grants):
    expected = dict(effect="ALLOW", externalRoleRef=plan["roles"]["titolare"],
                    **constraints("titolare", ADOPT))
    rows = [g for g in grants if g["capabilityId"] == ADOPT]
    return (len(rows) == 1 and rows[0]["tenantId"] == plan["tenant"]
            and rows[0].get("constraints") == expected
            and not rows[0].get("subjectId") and not rows[0].get("servicePrincipalId"))


def rights(name, plan, active=None):
    """Check proposed V2 at composition, exclusively the published grants at inspection."""
    page = MATRIX[name]
    role = plan["roles"][page.role]
    catalogue = active if active is not None else plan["bundle"]
    grants = catalogue["grants"] if active is not None else catalogue["grants"] + plan["proposals"][0]["members"]
    if active is not None:
        from .authorization_step import compact
        require(active["version"] == 2, name+" — politica non pubblicata")
        grants = compact(grants)
    descriptors = {d["capabilityId"]: d for d in catalogue["capabilities"]}

    def check(cap, key, client, *, restricted=False):
        ref = plan["roles"][key]
        d = descriptors.get(cap, {})
        if cap in TABLE_ROUTES.values():
            require(d.get("requiredScope") == cap, name+" — scope discordante "+cap)
        require(d.get("allowedActors") == ["HUMAN"] and d.get("requiredScope") in plan["scopes"][client],
                name+" — manca il diritto o lo scope "+cap)
        if cap == ADMIN:
            require(plan["bootstrap"].get("ouf.authorization.bootstrap.superadmin-role") == ref,
                    name+" — amministratore non designato")
            return
        limits = link_limits() if restricted else constraints(key, cap)
        internal = link_role(key) if restricted else key
        expected = dict(effect="ALLOW", externalRoleRef=ref, **limits)
        if cap == ADOPT:
            require(adoption_granted(plan, grants), name+" — "+ADOPTION_DRIFT)
        else:
            require(any(g["capabilityId"] == cap and g["tenantId"] == plan["tenant"]
                        and g.get("constraints") == expected and not g.get("subjectId") and not g.get("servicePrincipalId")
                        for g in grants), name+" — manca chi può usare "+cap)
        if active is None and not any(g["capabilityId"] == cap and g.get("constraints") == expected
                                      for g in catalogue["grants"]):
            card, = plan["proposals"]
            roles, = [e["roleCatalogue"] for e in card["arguments"]["entries"] if e["operation"] == "REPLACE_ROLES"]
            permission = dict(capabilityId=cap)
            if limits:
                permission["constraints"] = dict(effect="ALLOW", **limits)
            require(any(a["roleId"] == internal and a["externalRoleRef"] == ref for a in roles["assignments"])
                    and any(r["roleId"] == internal and permission in r["permissions"] for r in roles["roles"]),
                    name+" — assegnazione incompleta "+cap)
        if cap in THS_ONLY or cap in (MANAGE, RUN_LINK, SEM_LINK):
            require(all(g["capabilityId"] != cap or g.get("constraints", {}).get("externalRoleRef") == ref
                        for g in grants), name+" — permesso assegnato a un altro ruolo")
        if cap in THS_ONLY or cap == MANAGE:
            require(d["requiredScope"] not in plan["scopes"]["human"], name+" — scope THS nella chat")

    reader = page.reader or page.role
    for cap in page.read:
        check(cap, reader, "ths")
    for cap in page.decide:
        check(cap, page.role, "ths")
    for cap in page.transport:
        check(cap, "titolare", "ths")
    if first_features.enabled("references") and name in ("onboarding", "reference-doubts"):
        key = "titolare" if name == "onboarding" else "riferimenti"
        if key == "titolare":
            check("urban.object.read", key, "ths")
            check("urban.object.read", key, "human")
        for cap in RESTRICTED_LINKS[key]:
            client = "human" if cap == "urban.object.related_search" else "ths"
            if cap not in page.read:
                check(cap, key, client)
            check(cap, key, client, restricted=True)
    if name == "onboarding":
        # The page asks for the scope only when it can offer European meanings.
        if first_features.discovery_v2("ouf.semantic.discovery" in plan["scopes"]["ths"]):
            check(ADOPT, "titolare", "ths")
    if page.link:
        check(page.link, "titolare", "ths")
    return dict(resource=page.resource, reader=plan["roles"][reader], decider=role, read=list(page.read), decide=list(page.decide),
                routes=list(page.routes), ownerRoutes=list(page.owners), transport=list(page.transport),
                **(dict(link=page.link, requester=plan["roles"]["titolare"]) if page.link else {}))
