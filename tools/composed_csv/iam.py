"""Realm Keycloak sintetico: client, utenti, scope e attributi delle identità."""
from __future__ import annotations

import json

import catalogo
from config import Banco
from materiale import leggi, password, soggetti

RITORNO_CHATBOT = "http://127.0.0.1/ritorno"
RUOLO_REVOCA = "ouf-revoca-mandati"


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
    conti = {"ouf-identita": {"clientRoles": {"realm-management": ["view-users"]}}}
    tenant = banco.parametri["tenant"]
    di_servizio = [*_comuni(banco), _fisso("tenant_id", tenant), _fisso("ouf_actor_type", "SERVICE"),
                   _mappa("client_id", "oidc-usersessionmodel-note-mapper",
                          **{"claim.name": "client_id", "user.session.note": "client_id", "jsonType.label": "String"})]
    di_persona = [*_comuni(banco), _attributo("tenant_id"),
                  # Keycloak introspeziona un token solo per un client compreso nella sua udienza.
                  _mappa("introspezione", "oidc-audience-mapper", **{"included.client.audience": "ouf-identita"}), _attributo("ouf_actor_type"),
                  _mappa("auth_time", "oidc-usersessionmodel-note-mapper",
                         **{"claim.name": "auth_time", "user.session.note": "AUTH_TIME", "jsonType.label": "long"})]
    accesso = {"standardFlowEnabled": True, "attributes": {"pkce.code.challenge.method": "S256"}}
    amministrativi = ["authorization.bootstrap", "authorization.policy.admin"]
    richiesti = {v["descriptor"]["capabilityId"]: v["descriptor"]["requiredScope"] for v in voci}
    di_mcp = catalogo.scope_mcp(risorse, voci)
    ruoli = _mappa("ruoli", "oidc-usermodel-client-role-mapper", **{
        "claim.name": "resource_access.${client_id}.roles", "multivalued": "true", "jsonType.label": "String"})
    client = []
    for nome, elenco in catalogo.servizi(risorse, voci).items():
        # Nessuno scope predefinito: ogni chiamata di servizio chiede il proprio scope esatto.
        facoltativi = {richiesti[c] for c in elenco} | set(catalogo.scope_csv(risorse, nome)) | ({*di_mcp, catalogo.RECUPERO} if nome == "ouf-mcp-server" else set())
        if facoltativi & riservati.keys():
            conti[nome] = {"realmRoles": [ruolo(s) for s in sorted(facoltativi & riservati.keys())]}
        client.append(_client(
            banco, nome, [*di_servizio], serviceAccountsEnabled=True, optionalClientScopes=sorted(facoltativi)))
    client += [
        # Profilo M8 v3: Authorization rilegge persona e ruoli e introspeziona il token. Nessuno scope di ouf.
        _client(banco, "ouf-identita", [ruoli], serviceAccountsEnabled=True, fullScopeAllowed=True),
        _client(banco, banco.parametri["udienza"], []),
        _client(banco, "ouf-chatbot", di_persona, redirectUris=[RITORNO_CHATBOT],
                # Un giro intero del driver usa un solo token: il rinnovo spetta al connettore, che qui non c'è.
                defaultClientScopes=[*(s for s in umani if s not in amministrativi), *riservati],
                optionalClientScopes=amministrativi, standardFlowEnabled=True,
                attributes={**accesso["attributes"], "access.token.lifespan": "3600"}),
        _client(banco, "ouf-authorization-ths", di_persona,
                redirectUris=[banco.pubblica + "/login/oauth2/code/ouf-ths"],
                optionalClientScopes=[s for s in umani if s != "authorization.bootstrap"], **accesso)]
    utenti = [{"id": soggetto, "username": nome, "enabled": True, "firstName": nome.capitalize(), "lastName": "Banco",
               "email": f"{nome}@{banco.parametri['dominio']}", "emailVerified": True,
               "attributes": {"tenant_id": [tenant], "ouf_actor_type": ["HUMAN"], "ouf_scopes": [
                   "openid", *umani, *(s for s, persone in riservati.items() if nome in persone)]},
               "realmRoles": [*([RUOLO_REVOCA] if nome == "admin" else []),
                              *(ruolo(s) for s, persone in riservati.items() if nome in persone)],
               "credentials": [{"type": "password", "value": password(banco, f"utente-{nome}")}]}
              for nome, soggetto in soggetti(banco).items()]
    utenti += [{"username": f"service-account-{nome}", "enabled": True, "serviceAccountClientId": nome, **ruoli_del_conto}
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
            for s in sorted({*umani, *servizi, *riservati, catalogo.RECUPERO})],
        "components": {"org.keycloak.userprofile.UserProfileProvider": [{
            "providerId": "declarative-user-profile", "config": {"kc.user.profile.config": [json.dumps({
                "attributes": [anagrafica("username"), anagrafica("email"), anagrafica("firstName"),
                               anagrafica("lastName"), attributo("tenant_id"), attributo("ouf_actor_type"),
                               {**attributo("ouf_scopes"), "multivalued": True}]})]}}]},
    }
