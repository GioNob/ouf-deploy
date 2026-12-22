"""Realm Keycloak sintetico: client, utenti, scope e attributi delle identità."""
from __future__ import annotations

import json

import catalogo
from config import Banco
from materiale import leggi, password, soggetti

RITORNO_CHATBOT = "http://127.0.0.1/ritorno"
RUOLO_REVOCA = "ouf-revoca-mandati"
SCOPE_REVOCA = "ouf.analysis.mandate.revoke"
# Verso il catalogo nazionale simulato Semantic si presenta come sul sito, con un token proprio.
SCOPE_NAZIONALE = "banco.catalogo-nazionale.read"


def _mappa(nome, tipo, **config):
    return {"name": nome, "protocol": "openid-connect", "protocolMapper": tipo,
            "config": {"access.token.claim": "true", "introspection.token.claim": "true", **config}}


def _comuni(banco: Banco) -> list:
    return [_mappa("sub", "oidc-sub-mapper"), _mappa("acr", "oidc-acr-mapper"),
            _mappa("udienza", "oidc-audience-mapper",
                   **{"included.custom.audience": banco.parametri["udienza"]})]


def _fisso(nome, valore):
    return _mappa(nome, "oidc-hardcoded-claim-mapper",
                  **{"claim.name": nome, "claim.value": valore, "jsonType.label": "String"})


def _attributo(nome):
    return _mappa(nome, "oidc-usermodel-attribute-mapper",
                  **{"claim.name": nome, "user.attribute": nome, "jsonType.label": "String"})


def _nota(nome):
    return _mappa(nome, "oidc-usersessionmodel-note-mapper",
                  **{"claim.name": nome, "user.session.note": nome, "jsonType.label": "String"})


def _ruolo(nome, tipo):
    return _mappa(nome, tipo, **{"claim.name": nome, "multivalued": "true", "jsonType.label": "String"})


# Client di servizio come sul sito. Qui non si aggiunge nulla che il sito non abbia: un token più ricco nasconde difetti.
# I nuovi li crea lo strumento `iam` del laboratorio, con i propri claim e il solo `service_account` predefinito.
# Gli altri ricevono `sub` e `acr` dagli scope predefiniti di Keycloak, che non entrano nel campo `scope` del token.
NUOVI = {"ouf-authorization", "ouf-identita"}
PREDEFINITI = {
    "acr": [_mappa("acr", "oidc-acr-mapper")],
    "basic": [_mappa("sub", "oidc-sub-mapper"),
              _mappa("auth_time", "oidc-usersessionmodel-note-mapper",
                     **{"claim.name": "auth_time", "user.session.note": "AUTH_TIME", "jsonType.label": "long"})],
    "roles": [_mappa("udienze dei ruoli", "oidc-audience-resolve-mapper"),
              _ruolo("realm_access.roles", "oidc-usermodel-realm-role-mapper"),
              _ruolo("resource_access.${client_id}.roles", "oidc-usermodel-client-role-mapper")],
    "service_account": [_nota("client_id"), _nota("clientHost"), _nota("clientAddress")],
    "web-origins": [_mappa("origini", "oidc-allowed-origins-mapper")],
}


def _servizio(banco, nome, **campi):
    identita = [_fisso("tenant_id", banco.parametri["tenant"]), _fisso("ouf_actor_type", "SERVICE")]
    if nome in NUOVI:
        mappe, predefiniti = [*_comuni(banco), *identita], ["service_account"]
    else:
        # Sul sito il token di Semantic ha anche sé stesso nell'udienza.
        udienze = [banco.parametri["udienza"], *(["ouf-semantic"] if nome == "ouf-semantic" else [])]
        mappe = [*identita, *(_mappa("udienza " + u, "oidc-audience-mapper", **{"included.client.audience": u}) for u in udienze)]
        predefiniti = sorted(PREDEFINITI)
        if nome == "ouf-mcp-server":  # alcuni moduli lo leggono al posto di `sub`; il valore vero del sito non è raccolto
            mappe.append(_fisso("ouf_subject", "workload:" + nome))
    # fullScopeAllowed: valore che Keycloak dà a un client creato senza indicarlo.
    return _client(banco, nome, mappe, serviceAccountsEnabled=True, fullScopeAllowed=True,
                   **{"defaultClientScopes": predefiniti, **campi})


def _client(banco, nome, mappe, **campi):
    return {"clientId": nome, "enabled": True, "protocol": "openid-connect", "publicClient": False,
            "secret": leggi(banco, "client", nome), "standardFlowEnabled": False, "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False, "fullScopeAllowed": False,
            "protocolMappers": mappe, "defaultClientScopes": [], "optionalClientScopes": [], **campi}


def realm(banco: Banco, voci: list, risorse: list) -> dict:
    umani, servizi = catalogo.scope(voci, "HUMAN"), catalogo.scope(voci, "SERVICE")
    umani = sorted({*umani, "authorization.bootstrap"})
    # Scope legati a un ruolo: Keycloak li mette nel token solo di chi ha il ruolo, servizi compresi.
    riservati = catalogo.scope_gateway(banco, voci)
    ruolo = lambda s: "scope:" + s
    revoca_csv = ["ouf.authorization.row-revocations.write"] if banco.parametri.get("riprese") else []
    nazionale = [SCOPE_NAZIONALE] if banco.parametri.get("riprese") else []
    conti = {"ouf-identita": {"clientRoles": {"realm-management": ["view-users"]}}}
    tenant = banco.parametri["tenant"]
    di_persona = [*_comuni(banco), _attributo("tenant_id"),
                  _attributo("ouf_actor_type"), _ruolo("externalRoleRefs", "oidc-usermodel-realm-role-mapper"),
                  _mappa("auth_time", "oidc-usersessionmodel-note-mapper",
                         **{"claim.name": "auth_time", "user.session.note": "AUTH_TIME", "jsonType.label": "long"})]
    accesso = {"standardFlowEnabled": True, "attributes": {"pkce.code.challenge.method": "S256"}}
    amministrativi = ["authorization.bootstrap", "authorization.policy.admin"]
    richiesti = {v["descriptor"]["capabilityId"]: v["descriptor"]["requiredScope"] for v in voci}
    di_mcp = catalogo.scope_mcp(risorse, voci)
    client = []
    for nome, elenco in catalogo.servizi(risorse, voci).items():
        conti.setdefault(nome, {})
        # Nessuno scope di ouf predefinito: ogni chiamata di servizio chiede il proprio scope esatto.
        facoltativi = {richiesti[c] for c in elenco} | set(catalogo.scope_csv(risorse, nome)) | ({*di_mcp, catalogo.RECUPERO} if nome == "ouf-mcp-server" else set())
        if facoltativi & riservati.keys():
            conti[nome] = {"realmRoles": [ruolo(s) for s in sorted(facoltativi & riservati.keys())]}
        if nome == "ouf-semantic":
            facoltativi |= set(nazionale)
        client.append(_servizio(banco, nome, optionalClientScopes=sorted(facoltativi)))
    client += [
        # Profilo M8 v3: Authorization rilegge persona e ruoli e introspeziona il token. Nessuno scope di ouf.
        _servizio(banco, "ouf-identita", **({"optionalClientScopes": revoca_csv} if revoca_csv else {})),
        _client(banco, banco.parametri["udienza"], []),
        _client(banco, "ouf-chatbot", di_persona, redirectUris=[RITORNO_CHATBOT],
                # Un giro intero del driver usa un solo token: il rinnovo spetta al connettore, che qui non c'è.
                defaultClientScopes=[*(s for s in umani if s not in amministrativi), *riservati],
                optionalClientScopes=amministrativi, standardFlowEnabled=True,
                attributes={**accesso["attributes"], "access.token.lifespan": "3600"}),
        _client(banco, "ouf-authorization-ths", di_persona,
                redirectUris=[banco.pubblica + "/login/oauth2/code/ouf-ths"],
                optionalClientScopes=[*(s for s in umani if s != "authorization.bootstrap"), SCOPE_REVOCA], **accesso)]
    # Sul sito Keycloak dà i ruoli predefiniti a ogni persona e a ogni account di servizio.
    predefinito = f"default-roles-{banco.parametri['realm']}"
    utenti = [{"id": soggetto, "username": nome, "enabled": True, "firstName": nome.capitalize(), "lastName": "Banco",
               "email": f"{nome}@{banco.parametri['dominio']}", "emailVerified": True,
               "attributes": {"tenant_id": [tenant], "ouf_actor_type": ["HUMAN"]},
               "realmRoles": [predefinito, *([RUOLO_REVOCA] if nome == "admin" else []),
                              *(ruolo(s) for s, persone in riservati.items() if nome in persone)],
               "credentials": [{"type": "password", "value": password(banco, f"utente-{nome}")}]}
              for nome, soggetto in soggetti(banco).items()]
    utenti += [{"username": f"service-account-{nome}", "enabled": True, "serviceAccountClientId": nome, **ruoli_del_conto,
                "realmRoles": [predefinito, *ruoli_del_conto.get("realmRoles", [])]}
               for nome, ruoli_del_conto in conti.items()]
    attributo = lambda nome: {"name": nome, "displayName": nome, "multivalued": False,
                              "permissions": {"view": ["admin"], "edit": ["admin"]}}
    anagrafica = lambda nome: {"name": nome, "displayName": nome, "multivalued": False,
                               "permissions": {"view": ["admin", "user"], "edit": ["admin"]}}
    return {
        "realm": banco.parametri["realm"], "enabled": True, "sslRequired": "all", "accessTokenLifespan": 900,
        "roles": {"realm": [{"name": n} for n in (RUOLO_REVOCA, *map(ruolo, riservati))]},
        "scopeMappings": [{"clientScope": s, "roles": [ruolo(s)]} for s in riservati], "clients": client, "users": utenti,
        "clientScopes": [
            {"name": s, "protocol": "openid-connect", "attributes": {
                "include.in.token.scope": "true", "display.on.consent.screen": "false"}}
            for s in sorted({*umani, *servizi, *riservati, *revoca_csv, *nazionale, catalogo.RECUPERO})] + [
            # Keycloak introspeziona un token solo per un client compreso nella sua udienza: la porta lo scope di revoca, chiesto apposta.
            {"name": SCOPE_REVOCA, "protocol": "openid-connect", "protocolMappers": [
                _mappa("udienza", "oidc-audience-mapper", **{"included.custom.audience": "ouf-identita"})],
             "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"}}] + [
            {"name": s, "protocol": "openid-connect", "protocolMappers": mappe,
             "attributes": {"include.in.token.scope": "false", "display.on.consent.screen": "false"}}
            for s, mappe in PREDEFINITI.items()],
        "components": {"org.keycloak.userprofile.UserProfileProvider": [{
            "providerId": "declarative-user-profile", "config": {"kc.user.profile.config": [json.dumps({
                "attributes": [anagrafica("username"), anagrafica("email"), anagrafica("firstName"),
                               anagrafica("lastName"), attributo("tenant_id"), attributo("ouf_actor_type")]})]}}]},
    }
