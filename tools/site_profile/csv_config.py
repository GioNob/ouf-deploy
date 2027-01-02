"""CSV properties. Only references to separately provisioned credentials."""


import json
import re

from tools.row_model_profiles import require
from . import csv_limits as csv, first_features


CHANNEL = "ouf.onboarding.quarantine-channel.enabled"
OWNER_PATH = "ouf.workflow.ths.mandate-owner-path"


def reminder_properties(settings):
    path = settings.get("mandateOwnerPath", "")
    channel = settings.get("quarantineChannel", False)
    require(isinstance(path, str) and (not path or re.fullmatch(r"(/[A-Za-z0-9_-]+)+/?", path)),
            "Percorso personale dei mandati non valido")
    require(type(channel) is bool, "Canale dei promemoria non valido")
    return ({OWNER_PATH: path} if path else {}) | ({CHANNEL: True} if channel else {})


def retention(site):
    days = site.get("rawRetentionDays", 90)
    require(type(days) is int and days >= 90, "Conservazione RAW inferiore a 90 giorni")
    return days


def flatten(values, prefix=""):
    result = {}
    for key, value in values.items():
        name = prefix + key.replace("_", "-") if not key.startswith("[") else prefix + key
        if isinstance(value, dict):
            result.update(flatten(value, name + "."))
        else:
            result[name] = str(value).lower() if isinstance(value, bool) else str(value)
    return result


def public_objects(site, ctx):
    if not first_features.enabled("csvPublicLinks"):
        return {}
    data = ctx["data"]
    base = "https://" + site["domain"] + "/opendata"
    bindings = data["bindings"]
    require(first_features.enabled("openData") and data["stableRowIds"] is True
            and all(data["switches"].values()) and len(base)+126 <= 2048
            and data["publicOrigin"] == ctx["urls"]["public"] == "https://" + site["domain"]
            and data["path"] == "/opendata"
            and bindings["MCP_OPEN_DATA_PUBLIC_BASE_URL"] == bindings["ouf.udp.open-data"]["public-base-url"] == base,
            "Indirizzi degli oggetti senza identità stabili o origine HTTPS coerente")
    return {"object-url-enabled": True}


def mcp(site, ctx):
    public_objects(site, ctx)
    urls = ctx["urls"]
    # CSVTable, the picker and published-data links also validate this origin.
    env = dict(MCP_CSV_GATEWAY_AUDIENCE=site["audience"],
               MCP_GATEWAY_PRIVATE_ENDPOINT=urls["private"], MCP_GATEWAY_PRIVATE_CA_FILE="/config/ca.pem",
               MCP_GATEWAY_PRIVATE_CERT_FILE="/config/mcp.pem", MCP_GATEWAY_PRIVATE_KEY_FILE="/config/mcp.key",
               MCP_OIDC_BASE_SCOPES="",
               MCP_MANAGED_FILE_PICKER_URL=urls["public"] + "/trusted-human/managed-files/",
               MCP_TABLE_REVIEW_ORIGIN=urls["public"], MCP_CODELIST_GATEWAY_ENDPOINT=urls["exchange"],
               MCP_OPEN_DATA_PUBLIC_BASE_URL=ctx["data"]["bindings"]["MCP_OPEN_DATA_PUBLIC_BASE_URL"],
               OUF_ANALYSIS_TABLE_CATALOG_HASH=site["access"]["catalogHash"])
    if first_features.enabled("picker"):
        setting, = first_features.switches("picker")
        key, value = setting.split("=")
        env[key] = value
    env.update(mcp_features(site))
    if "nativeMode" not in site["access"]["control"]:
        # Older profiles do not publish the protected table page.
        env.pop("OUF_MCP_TABLE_REVIEW_ENABLED")
    return env


def mcp_features(site=None):
    env = {k:str(v).lower() for k, v in first_features.mcp_switches(site).items()}
    for family in ("analysis", "mcp"):
        for option, enabled in first_features.switches(family).items():
            env[f"OUF_{family.upper()}_{option}_ENABLED"] = str(enabled).lower()
    return env


def term_settings(domain, overrides):
    """Stable public identifiers, independent of the installation generation."""
    base = "https://"+domain+"/id/"
    defaults = {"namespace":base+"terms/", "owner-ref":base+"organization", "authority-ref":base+"authority"}
    require(isinstance(overrides, dict) and overrides.keys() <= defaults.keys(), "csvTerms: campi non previsti")
    result = defaults | overrides
    for name, value in result.items():
        require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~:/#-]*", value),
                "csvTerms: riferimento non valido "+name)
    require(re.fullmatch(r"(?:https://[a-zA-Z0-9.-]+(?:/[\w.~/-]*)?[/#]|urn:[\w.-]+:[\w.:-]*:)",
                         result["namespace"]), "csvTerms: namespace non valido")
    return result


def table_review_urls(services):
    return {"mcp-url":services+"/api/internal/v1/mcp/table-review"}


def source_zone(site):
    zone = site.get("sourceTimeZone", "Europe/Rome")
    require(isinstance(zone, str) and re.fullmatch(r"[A-Za-z]+(?:/[A-Za-z0-9_+-]+)*", zone), "Fuso orario dei file")
    return zone


def properties(site, ctx, role):
    a, urls, data = site["access"], ctx["urls"], ctx["data"]
    c, pins = a["clients"], a["pins"]
    private, exchange, public, issuer = (urls[k] for k in ("private", "exchange", "public", "issuer"))
    tenant, aud = site["tenant"], site["audience"]
    gw = "sha256:" + pins["gateway"]
    tokens = "/tokens/" + role + "/"
    routes = ctx["exchange"]
    def url(key):
        return exchange + routes[key]["path"]

    def token(key):
        return tokens + "csv/" + routes[key]["scope"]

    def tls(name):
        return dict(keystore=dict(certificate="file:/config/" + name + ".pem",
                                  private_key="file:/config/" + name + ".key"),
                    truststore=dict(certificate="file:/config/ca.pem"))

    # No alternate datasource, profile or config location. Supply only the
    # individual private Spring values as configtree leaves with fixed names.
    root = {"spring.ssl.bundle.pem.ingresso": tls(role), "server.ssl.bundle": "ingresso",
            "spring.ssl.bundle.pem.ingresso.reload-on-update": True,
            "server.ssl.client-auth": "want", "server.ssl.enabled": True}
    if role in ("onboarding", "semantic"):
        root["ouf.iam.actor-type-claim"] = "ouf_actor_type"
    if role in ("onboarding", "ingestion"):
        root["ouf.protected-log.tenant-id"] = tenant
    if role in ("onboarding", "udp", "ingestion"):
        root["spring.config.import"] = "configtree:/database/"
    if role in ("onboarding", "udp"):
        root["spring.config.import"] += ",configtree:/private-values/"
        store = a["storage"]["renewal"]
        s3 = dict(endpoint=f"https://{store['host']}:{store['port']}", bucket=store["clients"][role]["bucket"],
                  region=store["region"])
    if role != "onboarding":
        root["ouf.authorization.registry-token-file"] = tokens + "policy"
    if role == "semantic":
        root["ouf.authorization.ths.public-origin"] = public
        # D-144 and the running worker must see the same identity across image changes.
        root["ouf.semantic.discovery-worker.frame-id"] = a["installationId"]
        if "nativeMode" in a["control"]:
            root["ouf.semantic.discovery-recovery"] = dict(operator_role=a["operatorRole"], operations_tenant=tenant)
        # Additional local catalogue properties are bound after JAR verification.
        return flatten(root)
    if "nativeMode" in a["control"]:
        for group in ("sourceApi", "optional"):
            root.update({"ouf."+key:value for key, value in first_features.switches(group).items()
                         if key.startswith(role+".") or role == "onboarding" and key.startswith("managed-file-picker.")})
    if first_features.enabled("references") and role in ("onboarding", "udp"):
        root[first_features.REFERENCE_PRODUCER if role == "onboarding" else first_features.REFERENCE_INPUT] = True
    if role == "onboarding" and first_features.live_catalog(site):
        root[first_features.MEANING_METADATA] = True
    version = first_features.enabled("csvVersion")
    periodic = first_features.enabled("periodic")
    model = dict(codelist_v1_enabled=True, codelist_v2_enabled=True, codelist_v3_enabled=True, links_choice=True)
    if role == "onboarding":
        root.update(ctx.get("bootstrap", {}))
        if version or first_features.enabled("references"):
            root["ouf.authorization.onboarding-delegation"] = dict(key_file="/config/owner", audience=aud)
        root["spring.servlet.multipart"] = dict(max_file_size=str(csv.BYTES)+"B", max_request_size=str(csv.BYTES)+"B")
        root["ouf.onboarding.files.csv"] = dict(max_bytes=csv.BYTES, max_rows=csv.ROWS,
                                                max_cells=csv.CELLS, max_columns=csv.COLUMNS)
        if "control" in c:
            root["ouf.onboarding.udp-identity"] = dict(gateway_url=urls["services"], token_file=tokens+"udp-identity")
        root["spring.ssl.bundle.pem.authorization.reload-on-update"] = True
        readers = "ouf.row-model.v2,ouf.mapping-bundle.v1,ouf.lot-outcome.v1"
        model.update(enabled=True, v2_enabled=True, csv_column_access_v1=True, csv_local_key_enabled=True,
                     csv_version_enabled=version, csv_row_number_enabled=True, csv_lot_bulk_enabled=True,
                     csv_reader_proofs_v1=True, visibility_enabled=True, csv_max_rows=csv.ROWS,
                     csv_lot_max_elements=40000, csv_environment=a["installationId"], csv_eligible_from=a["eligibleFrom"],
                     csv_schema_version=a["schemaVersion"], csv_policy_version=a["policyVersion"],
                     ingestion_readers=readers, udp_readers=readers, workload_client=c[role], workload_tenant=tenant,
                     ingestion_client=c["ingestion"], udp_client=c["udp"], semantic_client=c["semantic"],
                     gateway_audience=aud, gateway_issuer=issuer, issuer_public_key="/config/issuer.pem",
                     catalog_token_file=tokens+"catalog", assess_token_file=tokens+"assess",
                     assess_token_directory=tokens+"assessments", catalog_url=url("CATALOG"), codelist_url=url("VERIFY"),
                     assess_url=private+"/api/internal/v1/semantic/row-model/assess",
                     terms_url=private+"/api/internal/v1/semantic/row-model/terms",
                     first_lot_url=url("FIRST_LOT"), first_lot_token_file=token("FIRST_LOT"), first_lot_client=c["ingestion"])
        local = dict(tenant=tenant, plan_client=c["human"], audience=aud, operator_role=a["operatorRole"],
                     revoke_scope="ouf.analysis.mandate.revoke", probe="kernel", freshness_ms=10000,
                     keycloak=dict(realm=site["realm"], token_uri=issuer+"/protocol/openid-connect/token",
                                   introspection_uri=issuer+"/protocol/openid-connect/token/introspect",
                                   users_uri=issuer.replace("/realms/", "/admin/realms/")+"/users",
                                   client_id=c["identity"], secret_file="/config/identity", ssl_bundle="authorization",
                                   tenant_attribute="tenant_id", actor_attribute="ouf_actor_type", tenant_claim="tenant_id",
                                   timeout_ms=2000, max_bytes=65536))
        root.update(reminder_properties(a))
        root.update({"spring.ssl.bundle.pem.authorization": tls("authorization"),
                     "server.servlet.session.cookie.secure": True, "server.tomcat.use-relative-redirects": True,
                     "spring.security.oauth2.client.registration.ouf-ths": dict(
                         client_id=c["ths"], authorization_grant_type="authorization_code", provider="ouf",
                         scope=",".join(sorted(ctx["scopes"]["ths"] | {"openid"})),
                         redirect_uri=public+"/login/oauth2/code/ouf-ths"),
                     "spring.security.oauth2.client.provider.ouf.issuer-uri": issuer,
                     "ouf.authorization.analysis-mandate": dict(enabled=True, mode="LOCAL", local=local,
                         installation=a["installationId"], issuer=issuer, mcp_workload=c["mcp"], ths_client=c["ths"],
                         gateway_cert_sha256=pins["m8"], clock_skew_ms=2000),
                     "ouf.authorization.delegation": dict(key_file="/config/owner", workload=c["mcp"]),
                     "ouf.authorization.ths": dict(enabled=True, public_origin=public),
                     "ouf.authorization.row-control.periodic-enabled": periodic,
                     "ouf.authorization.row-control.revocation-gateway-sha256": gw,
                     "ouf.workflow.ths.gateway-base-url": urls["services"], "ouf.resolution.ths.gateway-base-url": urls["services"],
                     "ouf.managed-file-picker.gateway-upload-url": urls["services"] + "/api/managed-sources/v1/files"})
        udp = data["bindings"]["ouf.udp.open-data"]
        opened = {k: udp[k] for k in ("enabled", "public-base-url", "themes", "frequencies", "hvd-categories")}
        opened.update(public_objects(site, ctx))
        opened.update(license=data["license"]["name"], review_office=a["reviewOffice"],
                      offices={k: v["name"] for k, v in udp["offices"].items()})
        for key, roots in data["roots"].items():
            opened[key + "-roots"] = ",".join(roots)
        # Excel stores local dates and times without a zone. Unless the site says otherwise they are Italian,
        # as the chat shows them. Without a zone every sheet with a time of day would be refused.
        root["ouf.onboarding"] = dict(source_time_zone=source_zone(site), default_owner=a["owner"], row_model=model, published_data=dict(enabled=True),
            csv_meaning_review_enabled=True, codelist_doubts=dict(enabled=True), open_data=opened, staging=s3,
            semantic=dict(gateway_url=urls["services"], token_file=tokens+"semantic"), preview=dict(cursor_key_file="/config/cursors"),
            object_store=dict(gateway_base_url=urls["services"], token_file=tokens+"objects"),
            row_control=dict(enabled=True, periodic_enabled=periodic, issuer=issuer, audience=aud,
                             issuer_public_key="/config/issuer.pem", routes_file="/csv/rotte.json",
                             # Two readers of one certificate: the acquisition and the authority.
                             periodic_gateway_sha256=gw, csv_gateway_cert_sha256=pins["gateway"]))
        if "nativeMode" in a["control"] and first_features.enabled("tableReview"):
            root["ouf.workflow.table-review"] = table_review_urls(urls["services"])
        if "nativeMode" in a["control"]:
            root["ouf.onboarding.files.media-types"] = first_features.FILE_MEDIA_TYPES
            root["ouf.onboarding"]["csv_terms"] = term_settings(site["domain"], a["csvTerms"])
        if "tlsRows" in ctx and "certificateSettings" in a:
            rows = {k: dict(days=v["days"], advance=v["advance"]) if v["adapter"] == "storage"
                    else "watch" if v["adapter"] == "watch" else "managed" for k, v in ctx["tlsRows"].items()}
            root["ouf.onboarding"]["certificate_settings"] = dict(enabled=True, rows=json.dumps(rows, sort_keys=True),
                                                                 report="/certificate-report/scadenze.json")
    elif role == "udp":
        root.update(first_features.switches("references"))
        root["ouf.ths.origin"] = public
        root["ouf.udp"] = dict(**model, mapping_reader=c["udp"], onboarding_workload=c["onboarding"],
            authorization_workload=c["authorization"], ingestion_workload=c["ingestion"],
            codelist_recovery_enabled=True, codelist_gateway_url=exchange, codelist_recheck_path=routes["RECHECK"]["path"],
            lake=dict(required=True, tenant_id=tenant, raw_retention_days=retention(site), raw_retention_class="OPERATIONAL",
                      raw_access_label="RESTRICTED", s3=dict(s3, path_style=True)),
            search=dict(tenant_id=tenant, issuer=issuer, audience=aud, workload=c["mcp"], owner_key_file="/config/owner"),
            execution=dict(enabled=True, gateway_url=private, token_file=tokens+"base",
                           csv_token_directory=tokens+"csv", gateway_certificate_sha256=gw),
            deferred_visibility=dict(enabled=True, csv_local_key_enabled=True, csv_max_rows=csv.ROWS, periodic_enabled=periodic),
            open_data=data["bindings"]["ouf.udp.open-data"] | public_objects(site, ctx), csv_version=dict(enabled=version))
        for key in ("lot-bulk", "visibility", "published-data", "materialization-recovery", "csv-row-number", "codelist-doubts"):
            root["ouf.udp"][key] = dict(enabled=first_features.enabled("udp"))
    else:
        if "control" in c:
            root["ouf.summary"] = dict(enabled=True, receipt_key_file="/config/summary",
                                       tenant_id=tenant, issuer=issuer, audience=aud, workload=c["mcp"])
        ing = root["ouf.ingestion"] = dict(
            activation=dict(enabled=True, gateway_url=private, token_file=tokens+"base"),
            execution=dict(enabled=True), lot_bulk=dict(enabled=True),
            gateway_read=dict(enabled=True, issuer=issuer, audience=aud, workload=c["mcp"], key_file="/config/owner"),
            mapping_bundle=dict(enabled=True, controls_enabled=True, csv_local_key_enabled=True, links_choice=True,
                periodic_enabled=periodic, csv_version_enabled=version, token_directory=tokens+"api",
                csv_token_directory=tokens+"csv", exchange_gateway_url=exchange, gateway_certificate_sha256=gw,
                client_certificate_sha256="sha256:"+pins[role], ingestion_reader=c[role], udp_reader=c["udp"],
                onboarding_client=c["onboarding"], authorization_client=c["authorization"],
                onboarding_decision_path="/api/internal/v1/onboarding/ingestion-decision",
                authorization_decision_path="/api/internal/v1/authorization/ingestion-decision"),
            codelist_v1_enabled=True, codelist_v2_enabled=True, codelist_v3_enabled=True,
            codelist_semantic_enabled=True, codelist_first_lot_enabled=True, codelist_recovery_enabled=True,
            codelist_first_lot_client=c["onboarding"], codelist_recovery_client=c["udp"],
            codelist_first_lot_probe_certificate_sha256=gw)
        for key, name in dict(MANDATE="first-lot", READ="recovery", SNAPSHOT="snapshot", PROBE_MANDATE="probe-mandate",
                              PROBE_READ="probe-read", PROBE_SNAPSHOT="probe-snapshot", MANIFEST_I="semantic",
                              ARTIFACT_I_receipt="artifact").items():
            prefix = "codelist-" + name
            ing[prefix + ("-index-url" if name == "semantic" else "-url")] = url(key)
            ing[prefix + "-token-file"] = token(key)
    return flatten(root)
