"""Scrive in <dati>/generati la configurazione di ogni servizio.

Nessun valore dipende da un CSV: si configurano identità, indirizzi, chiavi e
limiti dell'installazione. Le rotte del Gateway nascono dal suo generatore di
rilascio, con il commit e i sorgenti delle immagini in uso.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import sys
import uuid
from pathlib import Path

import yaml

import catalogo
import iam
from config import Banco, esegui
from materiale import impronta, leggi, password, soggetti

TLS, CHIAVI, SEGRETI = "/materiale/tls", "/materiale/chiavi", "/materiale/client"
TOKEN, GENERATI = "/token", "/generati"
MANDATO_V3 = "ouf.analysis.batch.installation.v3"
CONTRATTI_CSV = "ouf.row-model.v2,ouf.mapping-bundle.v1,ouf.lot-outcome.v1"
P_HTTP, P_TLS, P_PRIVATA, P_M8, P_STATO = 8080, 8443, 19443, 19444, 19445
# Nome della variabile nel data plane -> file della chiave.
CHIAVI_GATEWAY = {
    "DELEGATION_KEY": "delega", "ONBOARDING_OWNER_KEY": "titolare-onboarding", "PROPOSAL_OWNER_KEY": "titolare-proposte",
    "DISCOVERY_OWNER_KEY": "titolare-scoperta", "READ_OWNER_KEY": "titolare-lettura-semantic",
    "INGESTION_OWNER_KEY": "titolare-ingestion", "UDP_OWNER_KEY": "titolare-udp",
    "GATEWAY_SUMMARY_KEY": "operativa-gateway", "INGESTION_SUMMARY_KEY": "operativa-ingestion",
    "ANALYSIS_START_KEY": "avvio-analisi",
}
SERVIZI_GATEWAY = {  # nome nel bundle -> servizio del banco
    "ouf-mcp-server": "mcp", "mcp-operational-aggregate": "mcp", "ouf-onboarding": "onboarding",
    "ouf-semantic-registry": "semantic", "ouf-ingestion-runtime": "ingestion",
    "ingestion-acquisition-reader": "ingestion", "ouf-udp-object-resolution": "udp", "udp-acquisition-reader": "udp",
    "ouf-gateway-control-plane": "controllo",
}
QUOTA = 6000  # richieste al minuto per rotta: il banco misura il percorso, non la quota


def _scrivi(percorso: Path, testo: str) -> None:
    percorso.parent.mkdir(parents=True, exist_ok=True)
    percorso.write_text(testo, encoding="utf-8", newline="\n")


def _json(percorso: Path, valore) -> None:
    _scrivi(percorso, json.dumps(valore, indent=1, ensure_ascii=False))


def bundle(banco: Banco, *, origine=None, revisione=None) -> dict:
    """Bundle di rilascio generato dal modulo Gateway, con la sua riga di comando."""
    uscita = banco.generati / "bundle"
    shutil.rmtree(uscita, ignore_errors=True)
    uscita.parent.mkdir(parents=True, exist_ok=True)
    sorgente = origine or banco.sorgente("gateway")
    programma = ("import pathlib,sys;sys.path.insert(0,'.');from tools.gateway_release_bundle import generate;"
                 "generate(pathlib.Path(sys.argv[1]),sys.argv[2],'.github/workflows/ci.yml','1',"
                 "include_analysis_batch_start=True,include_row_model=True,include_row_model_v2=True,"
                 "include_row_model_exchange=True" + f",analysis_batch_contract={MANDATO_V3!r},csv_local_key={banco.opzioni_csv}"
                 + (",publishedData=True)" if banco.dati_pubblicati else ")"))
    esegui(sys.executable, *(("-B",) if origine else ()), "-c", programma, uscita,
           revisione or (sorgente.parent / "gateway.base").read_text(), cwd=sorgente)
    return json.loads((uscita / "bundle.json").read_text(encoding="utf-8"))


def _pubblico_mcp(banco: Banco) -> dict:
    sorgente = banco.sorgente("gateway")
    politica = yaml.safe_load((sorgente / "ouf-config/protocol/mcp-endpoint.yaml").read_bytes())["spec"]["policy"]
    programma = ("import json,sys;sys.path.insert(0,'.');from tools.release_family_public_mcp import oauth_profile_values;"
                 "print(json.dumps(oauth_profile_values(*json.loads(sys.argv[1]))))")
    return json.loads(esegui(sys.executable, "-c", programma, json.dumps(
        [{"publicApiBaseUrl": banco.pubblica, "issuerUrl": banco.emittente}, politica]), cwd=sorgente))


def profilo(banco: Banco, privato: bool) -> dict:
    """Valori dei segnaposto. Pubblico: titolari in HTTP. Privato: titolari in HTTPS."""
    ambiente = yaml.safe_load((banco.sorgente("gateway") / "config/environments/dev.yaml").read_bytes())
    chiave = {"delegationKeyEnv": "DELEGATION_KEY", "sourceRevisionOwnerKeyEnv": "ONBOARDING_OWNER_KEY",
              "semanticProposalOwnerKeyEnv": "PROPOSAL_OWNER_KEY", "semanticDiscoveryOwnerKeyEnv": "DISCOVERY_OWNER_KEY",
              "semanticReadOwnerKeyEnv": "READ_OWNER_KEY", "ingestionReadOwnerKeyEnv": "INGESTION_OWNER_KEY",
              "udpReadOwnerKeyEnv": "UDP_OWNER_KEY", "gatewayOperationalOwnerKeyEnv": "GATEWAY_SUMMARY_KEY",
              "ingestionOperationalOwnerKeyEnv": "INGESTION_SUMMARY_KEY", "analysisStartKeyEnv": "ANALYSIS_START_KEY",
              "sourceApi.onboardingReceiptKeyEnv": "ONBOARDING_OWNER_KEY"}
    return {
        **({"services.bindings.ouf-source-api-adapter": "non-configurato.invalid",
            "services.ports.ouf-source-api-adapter": P_TLS} if banco.vocabolari else {}),
        "installationId": banco.parametri["installazione"], "revision": "1", **_pubblico_mcp(banco),
        "caddy.oidcDiscoveryUrl": banco.emittente + "/.well-known/openid-configuration",
        "gateway.issuerUrl": banco.emittente, "gateway.requiredAudience": banco.parametri["udienza"],
        "gateway.publicApiHost": banco.nome("api"), "gateway.oidcClientSecretRef": "$ENV://OIDC_SECRET",
        "gateway.managedUploadMediaTypes": ambiente["values"]["gateway.managedUploadMediaTypes"],
        "gateway.sourceApi.internalHost": banco.nome("interno"), "gateway.sourceApi.readTimeoutSeconds": 25,
        "gateway.sourceApi.fetchScope": "ouf.source.api.fetch",
        "gateway.rowModel.exchangeHost": banco.nome("scambio"),
        "gateway.rowModel.semanticOriginUrl": f"https://{banco.nome('semantic')}:{P_TLS}",
        **{f"gateway.{nome}": valore for nome, valore in chiave.items()},
        **{f"gateway.rowModel.clientCertSha256.{n}": impronta(banco, n)
           for n in ("onboarding", "authorization", "semantic", "mcp", "ingestion", "udp")},
        "iam.workloadClients.mcpServer": "ouf-mcp-server", "iam.workloadClients.onboarding": "ouf-onboarding",
        "iam.workloadClients.sourceOnboarding": "ouf-onboarding", "iam.workloadClients.semantic": "ouf-semantic",
        "iam.workloadClients.authorization": "ouf-authorization", "iam.thsClientId": "ouf-authorization-ths",
        "iam.workloadClients.ingestion": "ouf-ingestion", "iam.workloadClients.udp": "ouf-udp",
        **{f"services.bindings.{s}": banco.nome(n if privato else n + "-http") for s, n in SERVIZI_GATEWAY.items()},
        **{f"services.ports.{s}": P_TLS if privato else P_HTTP for s in SERVIZI_GATEWAY},
    }


def _quota(nome: str):
    campo = nome.rsplit(".", 1)[1]
    return {"count": QUOTA, "timeWindowSeconds": 60, "key": "remote_addr"}[campo]


def risolvi(documento: dict, valori: dict) -> list:
    """Sostituisce i segnaposto; un nome sconosciuto o di tipo diverso ferma l'accensione."""
    tipi = {p["name"]: p["type"] for p in documento["placeholders"]}

    def visita(nodo):
        if isinstance(nodo, list):
            return [visita(v) for v in nodo]
        if not isinstance(nodo, dict):
            return nodo
        if set(nodo) != {"$installation"}:
            return {k: visita(v) for k, v in nodo.items()}
        nome = nodo["$installation"]
        valore = _quota(nome) if nome.startswith("gateway.rateLimits.") else valori[nome]
        if type(valore) is not (int if tipi[nome] == "integer" else str):
            raise SystemExit(f"segnaposto {nome}: tipo inatteso")
        return valore

    return [{**visita(r["body"]), "id": r["id"]} for r in documento["resources"]]


def gateway(banco: Banco, documento: dict) -> None:
    tls_monte = [f"proxy_ssl_trusted_certificate {TLS}/ca.pem;", "proxy_ssl_verify on;", "proxy_ssl_verify_depth 2;",
                 "proxy_ssl_name $upstream_host;", "proxy_ssl_server_name on;",
                 f"proxy_ssl_certificate {TLS}/gateway-privato.pem;", f"proxy_ssl_certificate_key {TLS}/gateway-privato.key;",
                 "set $ouf_source_api_tls_verified 1;"]
    for nome, privato in (("gateway", False), ("gateway-privato", True)):
        rotte = risolvi(documento, profilo(banco, False))
        if privato:
            # Il modulo ha un solo indirizzo per titolare, ma qui convivono rotte HTTP (storiche) e HTTPS (v2).
            rotte = [tls if tls.get("upstream", {}).get("scheme") == "https" else storica
                     for storica, tls in zip(rotte, risolvi(documento, profilo(banco, True)))]
        if banco.vocabolari:
            from vocabolari.impianto import private, lettura
            (private if privato else lettura)(banco, rotte)
        plugin = sorted({p for r in rotte for p in r["plugins"]})
        configurazione = {
            "apisix": {"node_listen": [9080], "dns_resolver_valid": 5, "enable_admin": False,
                       "ssl": {"enable": True, "ssl_trusted_certificate": f"{TLS}/ca.pem",
                               "listen": [{"port": P_PRIVATA if privato else banco.porte["pubblica"]}]}},
            "plugins": plugin, "stream_plugins": [],
            "deployment": {"role": "data_plane", "role_data_plane": {"config_provider": "yaml"}},
            "nginx_config": {"worker_processes": 4, "error_log_level": "warn", "envs": ["OIDC_SECRET", *CHIAVI_GATEWAY]}}
        if privato:
            if banco.vocabolari:
                configurazione["nginx_config"]["envs"].extend(["OUF_CODELIST_CLIENT_CERT", "OUF_CODELIST_CLIENT_KEY"])
            configurazione["nginx_config"]["http_server_location_configuration_snippet"] = "\n".join(tls_monte)
        certificato = {"id": nome, "cert": leggi(banco, "tls", nome + ".pem"), "key": leggi(banco, "tls", nome + ".key"),
                       "snis": [banco.nome(n) for n in (("interno", "scambio") if privato else ("api",))]}
        if privato:
            certificato["client"] = {"ca": leggi(banco, "tls", "ca.pem"), "depth": 2}
        _scrivi(banco.generati / nome / "config.yaml", yaml.safe_dump(configurazione, sort_keys=False))
        _scrivi(banco.generati / nome / "apisix.yaml", yaml.safe_dump(
            {"routes": rotte, "ssls": [certificato]}, sort_keys=False, allow_unicode=True) + "#END\n")
    ambiente = {"OIDC_SECRET": leggi(banco, "client", banco.parametri["udienza"]),
                **{n: leggi(banco, "chiavi", f) for n, f in CHIAVI_GATEWAY.items()}}
    _scrivi(banco.generati / "gateway.env", "".join(f"{k}={v}\n" for k, v in ambiente.items()))


def _iam(banco: Banco) -> dict:
    return {"enabled": True, "issuer": banco.emittente, "audience": banco.parametri["udienza"]}


def _ssl(banco: Banco, nome: str, identita: str) -> dict:
    segreto = password(banco, "truststore")
    return {nome: {"key": {"alias": identita},
                   "keystore": {"location": f"file:{TLS}/{identita}.p12", "password": segreto, "type": "PKCS12"},
                   "truststore": {"location": f"file:{TLS}/fiducia.p12", "password": segreto, "type": "PKCS12"}}}


def _diritti_di_authorization(banco: Banco) -> dict:
    """Profilo M8 v3: Authorization interroga l'IAM e legge dal kernel la sincronizzazione dell'orologio."""
    return {"mode": "LOCAL", "clock-skew-ms": 2000, "local": {
        "tenant": banco.parametri["tenant"], "plan-client": "ouf-chatbot", "audience": banco.parametri["udienza"],
        "operator-role": iam.RUOLO_REVOCA, "revoke-scope": iam.SCOPE_REVOCA, "probe": "kernel",
        "freshness-ms": 10000, "keycloak": {
            "realm": banco.parametri["realm"], "token-uri": banco.emittente + "/protocol/openid-connect/token",
            "introspection-uri": banco.emittente + "/protocol/openid-connect/token/introspect",
            "users-uri": banco.emittente.replace("/realms/", "/admin/realms/") + "/users",
            "client-id": "ouf-identita", "secret-file": f"{SEGRETI}/ouf-identita", "ssl-bundle": "authorization",
            "tenant-attribute": "tenant_id", "actor-attribute": "ouf_actor_type",
            "tenant-claim": "tenant_id", "timeout-ms": 2000, "max-bytes": 65536}}}


def rotte_di_controllo(banco: Banco) -> dict:
    """Comandi verso Ingestion e UDP: l'esempio del modulo con i valori dell'installazione, una voce modello per ogni CSV."""
    documento = json.loads((banco.sorgente("onboarding") / "contracts/row-control-routes.example.json").read_text(encoding="utf-8"))
    privata = f"https://{banco.nome('interno')}:{P_PRIVATA}"
    for rotta in documento["routes"]:
        servizio = rotta["producer"].lower()
        rotta |= {c: privata + rotta[c][rotta[c].index("/api/"):] for c in ("url", "lookupUrl") if c in rotta}
        if banco.vocabolari:
            from vocabolari.impianto import origine, matrice
            if rotta["scope"] in {v["scope"] for v in matrice(banco).values()}:
                rotta["url"] = rotta["url"].replace(privata, origine(banco))
        rotta |= {"tenant": banco.parametri["tenant"], "clientId": "ouf-" + servizio,
                  "sslBundle": {"onboarding": "ingresso", "authorization": "authorization"}[servizio],
                  "tokenFile": f"{TOKEN}/{servizio}/csv/{rotta['scope']}"}
        if "policyUntil" in rotta:
            rotta |= {"gatewayCertificateSha256": "sha256:" + impronta(banco, "gateway-privato"),
                      "policyUntil": f"{dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=60):%Y-%m-%dT%H:%M:%SZ}"}
    return documento


def onboarding(banco: Banco, voci: list) -> None:
    interno = f"https://{banco.nome('interno')}:{P_PRIVATA}"
    tenant, udienza = banco.parametri["tenant"], banco.parametri["udienza"]
    scope_ths = sorted(s for s in catalogo.scope(voci, "HUMAN") if s != catalogo.TRASPORTO)
    comune = {
        # Porta pubblica non standard: un rinvio assoluto uscirebbe come http:// e il browser di una persona si fermerebbe.
        "server": {"forward-headers-strategy": "none", "tomcat": {"use-relative-redirects": True},
                   "servlet": {"session": {"cookie": {"secure": True}}}},
        "spring": {
            "datasource": {"url": f"jdbc:postgresql://{banco.nome('pg-onboarding')}:5432/onboarding", "username": "onboarding",
                           "password": password(banco, "pg-onboarding")},
            "ssl": {"bundle": {"jks": {**_ssl(banco, "ingresso", "onboarding"), **_ssl(banco, "authorization", "authorization")}}},
            "security": {"oauth2": {"client": {
                "registration": {"ouf-ths": {
                    "client-id": "ouf-authorization-ths", "client-secret": leggi(banco, "client", "ouf-authorization-ths"),
                    "authorization-grant-type": "authorization_code", "scope": ["openid", *scope_ths],
                    "redirect-uri": banco.pubblica + "/login/oauth2/code/ouf-ths", "provider": "ouf"}},
                "provider": {"ouf": {"issuer-uri": banco.emittente}}}}}},
        "ouf": {
            "iam": _iam(banco), "runtime-publications": {"tenant-id": tenant},
            "authorization": {
                "owner-refresh-ms": 5000,
                "bootstrap": {"admin-issuer": banco.emittente, "admin-tenant": tenant,
                              "superadmin-subject": soggetti(banco)["admin"], "superadmin-role": ""},
                "delegation": {"key-file": f"{CHIAVI}/titolare-onboarding", "workload": "ouf-mcp-server"},
                "ths": {"enabled": True, "public-origin": banco.pubblica},
                "analysis-mandate": {
                    **_diritti_di_authorization(banco), "enabled": True, "installation": banco.parametri["installazione"], "issuer": banco.emittente,
                    "mcp-workload": "ouf-mcp-server", "ths-client": "ouf-authorization-ths",
                    # M8 e il data plane hanno certificati diversi e due controlli separati.
                    "gateway-cert-sha256": impronta(banco, "m8")}},
            "workflow": {"ths": {"gateway-base-url": banco.pubblica}},
            "resolution": {"ths": {"gateway-base-url": banco.pubblica}},
            "managed-file-picker": {"gateway-upload-url": banco.pubblica + "/api/managed-sources/v1/files"},
            "onboarding": {
                "default-owner": "ufficio-di-prova", "published-data": {"enabled": banco.dati_pubblicati},
                "object-store": {"gateway-base-url": banco.pubblica, "token-file": f"{TOKEN}/onboarding-oggetti"},
                "staging": {"endpoint": f"http://{banco.nome('oggetti')}:9000", "bucket": "staging",
                            "access-key-file": f"{CHIAVI}/s3-accesso", "secret-key-file": f"{CHIAVI}/s3-segreto"},
                "semantic": {"gateway-url": banco.pubblica, "token-file": f"{TOKEN}/onboarding-semantic"},
                "preview": {"cursor-key-file": f"{CHIAVI}/cursori"},
                "row-control": {
                    "enabled": True, "routes-file": f"{GENERATI}/onboarding/rotte.json", "issuer": banco.emittente,
                    "audience": udienza, "issuer-public-key": f"{GENERATI}/emittente.pem",
                    "csv-gateway-cert-sha256": impronta(banco, "gateway-privato"),
                    "periodic-gateway-sha256": "sha256:" + impronta(banco, "gateway-privato")},
                "row-model": {
                    "enabled": True, "v2-enabled": True, "csv-column-access-v1": banco.opzioni_csv,
                    "csv-local-key-enabled": banco.opzioni_csv, "csv-schema-version": "banco-1", "csv-policy-version": "banco-1",
                    "csv-environment": banco.parametri["installazione"],
                    "csv-eligible-from": "2026-01-01T00:00:00Z", "ingestion-readers": CONTRATTI_CSV, "udp-readers": CONTRATTI_CSV,
                    "ingestion-client": "ouf-ingestion", "udp-client": "ouf-udp", "semantic-client": "ouf-semantic",
                    "workload-client": "ouf-onboarding", "workload-tenant": tenant,
                    "gateway-audience": udienza, "gateway-issuer": banco.emittente,
                    "issuer-public-key": f"{GENERATI}/emittente.pem",
                    "catalog-token-file": f"{TOKEN}/onboarding-catalogo",
                    "assess-token-file": f"{TOKEN}/onboarding-verifica-csv", "assess-token-directory": f"{TOKEN}/verifiche",
                    "catalog-url": f"{interno}/api/internal/v1/semantic/row-model/catalog",
                    "assess-url": f"{interno}/api/internal/v1/semantic/row-model/assess",
                    "terms-url": f"{interno}/api/internal/v1/semantic/row-model/terms",
                    "codelist-url": f"{interno}/api/internal/v1/semantic/row-model/codelist"}}}}
    if banco.vocabolari:
        from vocabolari.impianto import configura
        configura(banco, "onboarding", comune["ouf"]["onboarding"]["row-model"])
    _json(banco.generati / "onboarding/rotte.json", rotte_di_controllo(banco))
    _json(banco.generati / "onboarding/application.yml", comune)
    _json(banco.generati / "onboarding-tls/application.yml", {**comune, "server": {
        **comune["server"], "port": P_TLS, "ssl": {"bundle": "ingresso", "client-auth": "want"}}})


def semantic(banco: Banco) -> None:
    udienza, mcp = banco.parametri["udienza"], "ouf-mcp-server"
    interno = f"https://{banco.nome('interno')}:{P_PRIVATA}/api/internal/v2/onboarding/row-model/"
    if banco.vocabolari:
        from vocabolari import mirror
        mirror(banco.parametri["ontopia"])
    manifesto = hashlib.sha256((banco.parametri["ontopia"] / "manifest.json").read_bytes()).hexdigest()
    # Appena nata, l'installazione non ha termini pubblicati: li aggiunge `banco.py catalogo`. Fino ad allora il catalogo
    # vivo resta spento: con nessuna pubblicazione Semantic non si dichiara pronto, e non si potrebbe pubblicare la prima.
    scelto = banco.generati / "semantic/pubblicato.json"
    scelto = json.loads(scelto.read_text()) if scelto.exists() else {
        "epoch": 1, "publicationSetId": str(uuid.uuid5(uuid.NAMESPACE_URL, banco.emittente))}
    # Il Gateway pretende `turtle` (difetto 65). Vuoto: la base del banco è il mirror, non un testo nel manifesto.
    catalogo = {"publicationSetId": scelto["publicationSetId"], "turtle": "", "valueMaps": [], "version": str(scelto["epoch"])}
    canonico = json.dumps(catalogo, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    _scrivi(banco.generati / "semantic/catalogo.json", canonico.decode())
    _json(banco.generati / "semantic/rilascio.json", {
        "epoch": scelto["epoch"], "catalogHash": "sha256:" + hashlib.sha256(canonico).hexdigest(), "mirrorManifestSha256": manifesto})
    comune = {
        "spring": {"ssl": {"bundle": {"jks": _ssl(banco, "ingresso", "semantic")}}, "datasource": {"url": f"jdbc:postgresql://{banco.nome('pg-semantic')}:5432/semantic",
                                  "username": "semantic", "password": password(banco, "pg-semantic")}},
        "ouf": {
            "iam": _iam(banco),
            "authorization": {"registry-url": banco.pubblica + "/internal/capabilities/v1/authorization/policy-bundle/active",
                              "registry-token-file": f"{TOKEN}/semantic-policy", "refresh-seconds": 5,
                              "ths": {"public-origin": banco.pubblica}},
            "semantic": {
                "delegation": {"key-file": f"{CHIAVI}/titolare-lettura-semantic", "workload": mcp},
                "discovery-delegation": {"key-file": f"{CHIAVI}/titolare-scoperta", "workload": mcp},
                "proposal-receipt": {"key-file": f"{CHIAVI}/titolare-proposte", "issuer": banco.emittente,
                                     "audience": udienza, "workload": mcp},
                "providers": {"source-policy": "MIRROR_ONLY", "ontopia-mirror": {
                    "enabled": True, "snapshot-directory": "/ontopia", "manifest-sha256": manifesto,
                    "provenance-base-url": "https://schema.gov.it"}},
                "review-batch": {"enabled": True},
                "row-model": {
                    "enabled": True, "v2-enabled": True, "remote-enabled": True, "csv-local-key-enabled": banco.opzioni_csv,
                    "live-catalog": banco.catalogo_vivo and "stato" in scelto, "csv-key-file": f"{CHIAVI}/csv-semantic",
                    "remote": {"tenant": banco.parametri["tenant"], "onboarding-client": "ouf-onboarding",
                               "release-file": f"{GENERATI}/semantic/rilascio.json",
                               "catalog-file": f"{GENERATI}/semantic/catalogo.json",
                               "attest-uri": interno + "attest", "invalidate-uri": interno + "catalog-changed",
                               "token-endpoint": banco.emittente + "/protocol/openid-connect/token",
                               "client-id": "ouf-semantic", "client-secret-file": f"{SEGRETI}/ouf-semantic"}}}}}
    if banco.vocabolari:
        from vocabolari.impianto import configura
        configura(banco, "semantic", comune["ouf"]["semantic"]["row-model"])
    _json(banco.generati / "semantic/application.yml", comune)
    # v2 pretende che Semantic stesso verifichi il certificato: un proxy davanti verrebbe respinto.
    _json(banco.generati / "semantic-tls/application.yml", {**comune, "server": {
        "port": P_TLS, "ssl": {"bundle": "ingresso", "client-auth": "want"}}})


def _due_ingressi(banco: Banco, servizio: str, comune: dict, privato: dict) -> None:
    """Due istanze sullo stesso database: HTTP per le rotte storiche, HTTPS con i lavori e le rotte private."""
    if banco.vocabolari:
        from vocabolari.impianto import configura
        configura(banco, servizio, privato if servizio == "ingestion" else comune["ouf"][servizio])
    comune["ouf"]["authorization"] = {
        "registry-url": banco.pubblica + "/internal/capabilities/v1/authorization/policy-bundle/active",
        "registry-token-file": f"{TOKEN}/{servizio}/permessi", "refresh-seconds": 5}
    _json(banco.generati / servizio / "application.yml", comune)
    _json(banco.generati / f"{servizio}-tls/application.yml", {
        **comune, "server": {"port": P_TLS, "ssl": {"bundle": "ingresso", "client-auth": "want"}},
        "ouf": {**comune["ouf"], servizio: {**comune["ouf"][servizio], **privato}}})


def _base(banco: Banco, servizio: str) -> dict:
    return {"ssl": {"bundle": {"jks": _ssl(banco, "ingresso", servizio)}}, "datasource": {
        "url": f"jdbc:postgresql://{banco.nome('pg-' + servizio)}:5432/{servizio}", "username": servizio,
        "password": password(banco, "pg-" + servizio)}}


def ingestion(banco: Banco) -> None:
    sha = lambda identita: "sha256:" + impronta(banco, identita)
    tenant = banco.parametri["tenant"]
    _due_ingressi(banco, "ingestion", {"spring": _base(banco, "ingestion"), "ouf": {"ingestion": {
        "iam": _iam(banco), "activation": {"tenant-id": tenant},
        "gateway-read": {"enabled": True, "issuer": banco.emittente, "audience": banco.parametri["udienza"],
                         "workload": "ouf-mcp-server", "key-file": f"{CHIAVI}/titolare-ingestion"}}}}, {
        "activation": {"enabled": True, "gateway-url": f"https://{banco.nome('interno')}:{P_PRIVATA}", "tenant-id": tenant,
                       "token-file": f"{TOKEN}/ingestion/base"},
        "execution": {"enabled": True},
        "mapping-bundle": {
            "enabled": True, "controls-enabled": True, "csv-local-key-enabled": banco.opzioni_csv, "directory": "/stato/giornale", "authority-directory": "/stato/autorita",
            "token-directory": f"{TOKEN}/ingestion/api", "csv-token-directory": f"{TOKEN}/ingestion/csv",
            "exchange-gateway-url": f"https://{banco.nome('scambio')}:{P_PRIVATA}", "client-certificate-sha256": sha("ingestion"),
            "gateway-certificate-sha256": sha("gateway-privato"), "ingestion-reader": "ouf-ingestion", "udp-reader": "ouf-udp",
            "onboarding-client": "ouf-onboarding", "authorization-client": "ouf-authorization",
            "onboarding-decision-path": "/api/internal/v1/onboarding/ingestion-decision",
            "authorization-decision-path": "/api/internal/v1/authorization/ingestion-decision"}})


def udp(banco: Banco) -> None:
    # Come da LOT_QUALIFICATION.md: le tabelle dei lotti stanno in una seconda cartella, da attivare in installazione.
    base = {**_base(banco, "udp"), "flyway": {"locations": "classpath:db/migration,classpath:db/lot"}}
    _due_ingressi(banco, "udp", {"spring": base, "ouf": {"udp": {
        "iam": _iam(banco),
        "lake": {"required": True, "tenant-id": banco.parametri["tenant"], "raw-retention-days": 30,
                 "raw-retention-class": "OPERATIONAL", "raw-access-label": "RESTRICTED",
                 "s3": {"bucket": "lago", "endpoint": f"http://{banco.nome('oggetti')}:9000", "path-style": True}},
        "search": {"tenant-id": banco.parametri["tenant"], "issuer": banco.emittente, "audience": banco.parametri["udienza"],
                   "workload": "ouf-mcp-server", "owner-key-file": f"{CHIAVI}/titolare-udp"},
        # Uguali nelle due istanze: la ricerca del chatbot entra da quella HTTP e deve vedere i lotti.
        "execution": {"enabled": True, "gateway-url": f"https://{banco.nome('interno')}:{P_PRIVATA}",
                      "token-file": f"{TOKEN}/udp/base",
                      "csv-token-directory": f"{TOKEN}/udp/csv",
                      "gateway-certificate-sha256": "sha256:" + impronta(banco, "gateway-privato")},
        "published-data": {"enabled": banco.dati_pubblicati}, "mapping-reader": "ouf-udp", "onboarding-workload": "ouf-onboarding", "authorization-workload": "ouf-authorization",
        "ingestion-workload": "ouf-ingestion", "deferred-visibility": {"enabled": True, "csv-local-key-enabled": banco.opzioni_csv},
        "materialization-recovery": {"enabled": True}}}}, {})


def mcp(banco: Banco) -> None:
    catalogo_tabelle = json.loads((banco.generati / "semantic/rilascio.json").read_text())["catalogHash"]
    esecuzione = banco.pubblica + "/internal/capabilities/v1/execute"
    ambiente = {
        "MCP_DATABASE_URL": f"postgres://mcp:{password(banco, 'pg-mcp')}@{banco.nome('pg-mcp')}:5432/mcp?sslmode=disable",
        "SSL_CERT_FILE": f"{TLS}/ca.pem",
        "MCP_GATEWAY_ENDPOINT": esecuzione,
        "MCP_GATEWAY_RECOVERY_ENDPOINT": banco.pubblica + "/internal/capabilities/v1/recovery",
        "MCP_GATEWAY_PRIVATE_ENDPOINT": f"https://{banco.nome('interno')}:{P_PRIVATA}",
        "MCP_GATEWAY_PRIVATE_CA_FILE": f"{TLS}/ca.pem", "MCP_GATEWAY_PRIVATE_CERT_FILE": f"{TLS}/mcp.pem",
        "MCP_GATEWAY_PRIVATE_KEY_FILE": f"{TLS}/mcp.key",
        "MCP_AUTHORIZATION_BUNDLE_ENDPOINT": banco.pubblica + "/internal/capabilities/v1/authorization/policy-bundle/active",
        "MCP_OIDC_TOKEN_ENDPOINT": banco.emittente + "/protocol/openid-connect/token", "MCP_OIDC_CLIENT_ID": "ouf-mcp-server",
        "MCP_OIDC_CLIENT_SECRET_FILE": f"{SEGRETI}/ouf-mcp-server", "MCP_FINGERPRINT_KEY_FILE": f"{CHIAVI}/impronte-mcp",
        "MCP_MANAGED_UPLOAD_ENABLED": "picker", "MCP_MANAGED_FILE_PICKER_URL": banco.pubblica + "/trusted-human/managed-files/",
        "MCP_TABLE_REVIEW_ORIGIN": banco.pubblica,
        "OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED": "true", "OUF_ANALYSIS_ROW_MODEL_ENABLED": "true",
        "OUF_ANALYSIS_ROW_MODEL_V2_ENABLED": "true", "OUF_ANALYSIS_CSV_LOCAL_KEY_ENABLED": str(banco.opzioni_csv).lower(), "OUF_ANALYSIS_TABLE_CATALOG_HASH": catalogo_tabelle,
        "OUF_ANALYSIS_CSV_MISSING_TERMS_ENABLED": str(banco.termini_mancanti).lower(),
        "MCP_ANALYSIS_BATCH_GATEWAY_ENDPOINT": f"https://{banco.nome('m8')}:{P_M8}",
        "MCP_ANALYSIS_BATCH_GATEWAY_CA_FILE": f"{TLS}/ca.pem", "MCP_ANALYSIS_BATCH_WORKLOAD_CERT_FILE": f"{TLS}/mcp.pem",
        "MCP_ANALYSIS_BATCH_WORKLOAD_KEY_FILE": f"{TLS}/mcp.key", "MCP_ANALYSIS_BATCH_STATE_LISTEN": f"0.0.0.0:{P_STATO}",
        "MCP_ANALYSIS_BATCH_STATE_CA_FILE": f"{TLS}/ca.pem", "MCP_ANALYSIS_BATCH_STATE_CERT_FILE": f"{TLS}/mcp.pem",
        "MCP_ANALYSIS_BATCH_STATE_KEY_FILE": f"{TLS}/mcp.key",
        "MCP_ANALYSIS_BATCH_STATE_GATEWAY_CERT_SHA256": impronta(banco, "m8"),
    }
    if banco.vocabolari:
        from vocabolari.impianto import origine
        ambiente.update(OUF_MCP_CODELIST_V1_ENABLED="true", OUF_MCP_CSV_READER_PROOFS_V1_ENABLED="false",
                        MCP_GATEWAY_PRIVATE_ENDPOINT=origine(banco))
    _scrivi(banco.generati / "mcp.env", "".join(f"{k}={v}\n" for k, v in ambiente.items()))


def m8(banco: Banco) -> None:
    tls = lambda nome: {"caFile": f"{TLS}/ca.pem", "certFile": f"{TLS}/{nome}.pem", "keyFile": f"{TLS}/{nome}.key"}
    _json(banco.generati / "m8.json", {
        "contract": MANDATO_V3, "localClock": {"mode": "linux-adjtimex", "maxErrorMs": 1000, "holdoverMs": 10000},
        "installationId": banco.parametri["installazione"],
        "issuer": banco.emittente, "audience": banco.parametri["udienza"], "workload": "ouf-mcp-server",
        "authorization": {"url": f"https://{banco.nome('onboarding')}:{P_TLS}", **tls("m8")},
        "mcpState": {"url": f"https://{banco.nome('mcp')}:{P_STATO}/internal/analysis-batch/v1/state", **tls("m8")},
        "semantic": {"url": f"https://{banco.nome('semantic')}:{P_TLS}", **tls("m8")},
        "clockSkewMs": 2000, "timeoutSeconds": 10, "readinessSeconds": 5, "maxResultBytes": 262144, "dispatchCapacity": 8,
        "listen": {"host": "0.0.0.0", "port": P_M8, **tls("m8"), "mcpCertSha256": impronta(banco, "mcp"),
                   "humanRelayCertSha256": impronta(banco, "authorization")},
        "rowModelEnabled": True, "rowModelV2Enabled": True, "startKeyFile": f"{CHIAVI}/avvio-analisi", "bindingKeyFile": f"{CHIAVI}/legame-analisi",
        "semanticReadKeyFile": f"{CHIAVI}/titolare-lettura-semantic", "semanticDiscoveryKeyFile": f"{CHIAVI}/titolare-scoperta"})


def credenziali(banco: Banco, risorse: list) -> None:
    """Token di servizio letti da file: un file, un client, gli scope esatti."""
    _json(banco.generati / "credenziali.json", {
        "token": banco.emittente + "/protocol/openid-connect/token", "cartella": TOKEN, "segreti": SEGRETI, "voci": [
            {"file": "semantic-policy", "client": "ouf-semantic", "scope": "authorization.bundle.read"},
            {"file": "onboarding-oggetti", "client": "ouf-onboarding", "scope": "ouf.internal.object-storage.read"},
            {"file": "onboarding-semantic", "client": "ouf-onboarding", "scope": "ouf.semantic.read"},
            {"file": "onboarding-catalogo", "client": "ouf-onboarding", "scope": "ouf.semantic.row-model.read"},
            {"file": "onboarding-verifica-csv", "client": "ouf-onboarding", "scope": "ouf.semantic.row-model.assess"},
            {"file": "ingestion/permessi", "client": "ouf-ingestion", "scope": "authorization.bundle.read"},
            {"file": "udp/permessi", "client": "ouf-udp", "scope": "authorization.bundle.read"},
            # Letture senza etichetta del ramo CSV: un solo token con i due ambiti, come prevede `activation.token-file`.
            *({"file": f"{c}/base", "client": f"ouf-{c}", "scope": " ".join(catalogo.LETTURE_DI_BASE)} for c in ("ingestion", "udp")),
            # Ramo CSV: un file per scope, con il nome dello scope, mai una fonte nel token. Un ramo API avrebbe
            # `<workload>/api`, con un token per fonte: il banco non ha fonti API e non lo crea.
            *({"file": f"{c.removeprefix('ouf-')}/csv/{s}", "client": c, "scope": s}
              for c in catalogo.WORKLOAD_CSV for s in catalogo.scope_csv(risorse, c))]})


def strumenti(banco: Banco) -> None:
    """Parametri dei programmi che agiscono come persona o preparano l'infrastruttura."""
    _json(banco.generati / "strumenti.json", {
        "pubblica": banco.pubblica, "privata": f"https://{banco.nome('interno')}:{P_PRIVATA}",
        "emittente": banco.emittente, "tenant": banco.parametri["tenant"],
        "chatbot": {"client": "ouf-chatbot", "ritorno": iam.RITORNO_CHATBOT},
        "oggetti": f"http://{banco.nome('oggetti')}:9000", "contenitori": ["staging", "lago"]})


def compose(banco: Banco) -> Path:
    immagini = {**banco.parametri["immagini"], **banco.immagini()}
    variabili = {
        "BANCO": banco.progetto, "DOMINIO": banco.parametri["dominio"], "REALM": banco.parametri["realm"],
        "MATERIALE": banco.materiale.as_posix(), "GENERATI": banco.generati.as_posix(),
        "SERVIZI": (Path(__file__).parent / "servizi").as_posix(), "ONTOPIA": banco.parametri["ontopia"].as_posix(),
        "DRIVER": banco.parametri["driver"].as_posix(), "SESSIONI": (banco.dati / "sessioni").as_posix(),
        "PORTA_PUBBLICA": banco.porte["pubblica"], "PORTA_IAM": banco.porte["iam"], "TRUSTSTORE": password(banco, "truststore"),
        "S3_ACCESSO": leggi(banco, "chiavi", "s3-accesso"), "S3_SEGRETO": leggi(banco, "chiavi", "s3-segreto"),
        "PW_IAM": password(banco, "pg-iam"), "PW_IAM_ADMIN": password(banco, "iam-admin"),
        **{"IMG_" + n.upper(): v for n, v in immagini.items()}}
    percorso = banco.generati / "compose.env"
    _scrivi(percorso, "".join(f"{k}={v}\n" for k, v in variabili.items()))
    return percorso


def tutto(banco: Banco) -> None:
    documento = bundle(banco)
    if banco.vocabolari:
        from vocabolari.impianto import completa, overlay
        completa(banco, documento)
        overlay(banco)
    voci = catalogo.capability(banco, documento["resources"])
    adesso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    da_registrare = catalogo.registrate(voci)
    _json(banco.generati / "permessi.json", {"capability": da_registrare, "bundle": catalogo.bundle_iniziale(
        da_registrare, banco.parametri["tenant"], soggetti(banco), f"{adesso:%Y-%m-%dT%H:%M:%SZ}",
        f"{adesso + dt.timedelta(days=90):%Y-%m-%dT%H:%M:%SZ}")})
    _json(banco.generati / f"realm/{banco.parametri['realm']}-realm.json", iam.realm(banco, voci, documento["resources"]))
    gateway(banco, documento)
    onboarding(banco, voci)
    semantic(banco)
    ingestion(banco)
    udp(banco)
    mcp(banco)
    m8(banco)
    credenziali(banco, documento["resources"])
    strumenti(banco)
    compose(banco)
