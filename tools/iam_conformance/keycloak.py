"""Keycloak Admin REST and read-only probes. Nothing follows redirects."""
from base64 import b64encode
import http.client
import json
import re
import ssl
from urllib.parse import urlencode, urlsplit
from uuid import UUID, uuid5

if __name__ != "a2_keycloak":
    from . import suite

check = suite.check


def representation(site, bindings):
    """IDs are private pins on existing realms and deterministic on new imports."""
    iam = site["iam"]
    name = iam.get("realm", bindings.get("realm"))
    check(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", name), "IAM_REALM")
    check(urlsplit(iam["issuer"]).path.endswith("/realms/" + name), "IAM_ISSUER")
    ids = bindings["ids"]
    managed = iam["kind"] == "keycloak-ouf"
    namespace = UUID(suite.digest([site["site"]["installationId"], iam["providerId"]])[:32])
    seen = {}

    def identity(kind, *keys):
        key = "/".join((kind, *keys))
        value = str(uuid5(namespace, key)) if managed else ids.get(key)
        check(isinstance(value, str) and str(UUID(value)) == value and value not in seen.values(), "IAM_IDENTITY")
        seen[key] = value
        return value

    scopes, roles, clients, users = {}, {}, [], []
    for key, client in sorted(iam["clients"].items()):
        settings = bindings["clients"][key]
        redirects = []
        for ref in settings["callbacks"]:
            ep = site["endpoints"][ref]
            origin = ep.get("publicOrigin", ep["internalOrigin"])
            check(origin.startswith("https://") and ep["path"].startswith("/") and "*" not in ep["path"],
                  "IAM_CALLBACK")
            redirects.append(origin + ep["path"])
        for scope in sorted(client["scopes"]):
            if scope not in scopes:
                scopes[scope] = {"id": identity("scope", scope), "name": scope, "protocol": "openid-connect",
                                 "attributes": {"include.in.token.scope": "true"}}
        tenant = bindings["cases"][key]["tenant"]
        allowed = site["tenants"][tenant]["roles"]
        assigned = settings["serviceRoles"]
        check(isinstance(assigned, list) and len(assigned) == len(set(assigned))
              and set(assigned) <= set(allowed) and (settings["serviceAccount"] or not assigned), "IAM_EXCESS")
        for role in sorted(allowed):
            if role not in roles:
                roles[role] = {"id": identity("role", role), "name": role, "composite": False}
        mappers = []
        for claim, value in sorted({**client["claims"], "aud": client["audience"]}.items()):
            if claim == "iss":
                continue
            check(claim not in {"sub", "exp", "nbf", "iat", "azp", "client_id", "scope"}, "IAM_CLAIM")
            audience = claim == "aud"
            config = ({"included.custom.audience": value} if audience else
                      {"claim.name": claim, "claim.value": value, "jsonType.label": "String"})
            mappers.append({"id": identity("mapper", key, claim), "name": claim, "protocol": "openid-connect",
                            "protocolMapper": "oidc-audience-mapper" if audience else "oidc-hardcoded-claim-mapper",
                            "config": {**config, "access.token.claim": "true", "introspection.token.claim": "true"}})
        service = settings["serviceAccount"]
        check(type(service) is bool and (not service or "secretRef" in client), "IAM_SERVICE_ACCOUNT")
        row = {"id": identity("client", key), "clientId": client["clientId"], "protocol": "openid-connect",
               "enabled": True, "serviceAccountsEnabled": service, "publicClient": "secretRef" not in client,
               "implicitFlowEnabled": False, "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
               "standardFlowEnabled": bool(redirects), "redirectUris": sorted(redirects),
               "defaultClientScopes": sorted(client["scopes"]), "optionalClientScopes": [], "protocolMappers": mappers}
        clients.append(row)
        if service:
            users.append({"id": identity("service", key), "serviceAccountClientId": row["clientId"], "enabled": True,
                          "username": "service-account-" + row["clientId"], "realmRoles": sorted(assigned)})
    realm = {"id": identity("realm"), "realm": name, "enabled": True, "sslRequired": "all",
             "clientScopes": list(scopes.values()), "roles": {"realm": list(roles.values())},
             "clients": clients, "users": users}
    check(ids == ({} if managed else seen), "IAM_IDENTITY")
    return realm


def indexed(rows, field):
    check(isinstance(rows, list) and len({row[field] for row in rows}) == len(rows), "IAM_INVENTORY")
    return {row[field]: row for row in rows}


def compare(row, wanted, error, skip=()):
    for key, expected in wanted.items():
        if key in skip:
            continue
        actual = row.get(key)
        if isinstance(expected, list):
            check(isinstance(actual, list) and sorted(actual) == sorted(expected), error)
        elif isinstance(expected, dict):
            compare(actual, expected, error)
        else:
            check(type(actual) is type(expected) and actual == expected, error)


class Keycloak:
    def __init__(self, spec, context, secret):
        self.spec, self.context, self.secret = spec, context, secret
        self.iam, self.realm = spec["iam"], spec["realm"]
        self.admin = self.iam["issuer"].rsplit("/realms/", 1)[0] + "/admin/realms"

    def request(self, url, headers=None, data=None, *, create=False, guard=None):
        target = urlsplit(url)
        check(target.scheme == "https" and target.hostname and not target.username and not target.fragment,
              "IAM_TLS")
        check(data is None or create or url == self.iam["introspection"], "IAM_READ_ONLY")
        connection = http.client.HTTPSConnection(target.hostname, target.port, context=self.context,
                                                 timeout=self.spec["timeout"])
        try:
            path = target.path + ("?" + target.query if target.query else "")
            if create:
                check(self.iam["kind"] == "keycloak-ouf" and url == self.admin, "IAM_READ_ONLY")
                connection.connect()
                guard()
            connection.request("POST" if data is not None else "GET", path, data, headers or {})
            response = connection.getresponse()
            raw = response.read(2**20 + 1)
            check(response.status == (201 if create else 200) and len(raw) <= 2**20, "IAM_HTTP")
            return None if create else suite.decode(raw)
        except ssl.SSLError:
            raise suite.Denied("IAM_TLS") from None
        finally:
            connection.close()

    def discovery(self):
        return self.request(self.iam["issuer"] + "/.well-known/openid-configuration")

    def keys(self):
        return self.request(self.iam["jwks"])

    def bearer(self, reference):
        return self.secret(reference)

    def introspect(self, client, token):
        reader = self.iam["clients"][self.spec["reader"]]
        credentials = reader["clientId"] + ":" + self.secret(reader["secretRef"])
        headers = {"Authorization": "Basic " + b64encode(credentials.encode()).decode(),
                   "Content-Type": "application/x-www-form-urlencoded"}
        return self.request(self.iam["introspection"], headers, urlencode({"token": token}).encode())

    def permits(self, token, mandate, tenant, permission):
        query = urlencode({"mandate": mandate, "tenant": tenant, "permission": permission})
        reply = self.request(self.spec["decision"] + "?" + query, {"Authorization": "Bearer " + token})
        check(type(reply.get("allowed")) is bool and reply.get("mandate") == mandate
              and reply.get("tenant") == tenant and reply.get("permission") == permission, "IAM_DECISION")
        return reply["allowed"]

    def credentials(self):
        return {"Authorization": "Bearer " + self.secret(self.spec["adminRef"])}

    def create(self, origin, guard):
        import copy
        check(self.iam["kind"] == "keycloak-ouf", "IAM_READ_ONLY")
        realm = copy.deepcopy(self.realm)
        realm["attributes"] = {"ouf.plan": origin}
        by_name = {c["clientId"]: c for c in self.iam["clients"].values()}
        for client in realm["clients"]:
            row = by_name[client["clientId"]]
            if "secretRef" in row:
                client["secret"] = self.secret(row["secretRef"])
        self.request(self.admin, {**self.credentials(), "Content-Type": "application/json"},
                     json.dumps(realm).encode(), create=True, guard=guard)

    def inventory(self):
        """Read by UUID, reject a foreign namesake even in a reordered listing."""
        realm = self.realm
        managed = self.iam["kind"] == "keycloak-ouf"
        realms = self.request(self.admin, self.credentials())
        names, ids = indexed(realms, "realm"), indexed(realms, "id")
        if realm["realm"] not in names and realm["id"] not in ids:
            check(managed, "IAM_REALM_MISSING")
            return {}
        check(names.get(realm["realm"]) is ids.get(realm["id"]), "IAM_REALM_FOREIGN")

        def read(path):
            return self.request(self.admin + "/" + realm["realm"] + path, self.credentials())

        current = read("")
        compare(current, realm, "IAM_REALM", ("clients", "clientScopes", "users", "roles"))
        origin = current.get("attributes", {}).get("ouf.plan") if managed else "external"
        check(not managed or re.fullmatch("[a-f0-9]{64}", origin or ""), "IAM_REALM_FOREIGN")
        scopes = indexed(read("/client-scopes"), "id")
        for scope in realm["clientScopes"]:
            compare(scopes.get(scope["id"], {}), scope, "IAM_SCOPE")
        for role in realm["roles"]["realm"]:
            compare(read("/roles-by-id/" + role["id"]), role, "IAM_ROLE")
        users = indexed(realm["users"], "serviceAccountClientId")
        services = {}
        for client in realm["clients"]:
            cid, name = client["id"], client["clientId"]
            listing = read("/clients?" + urlencode({"clientId": name, "search": "false"}))
            check(len(listing) == 1 and listing[0]["id"] == cid, "IAM_CLIENT_FOREIGN")
            path = "/clients/" + cid
            actual = read(path)
            compare(actual, client, "IAM_CLIENT", ("protocolMappers", "redirectUris"))
            compare(actual, {"redirectUris": client["redirectUris"]}, "IAM_CALLBACK")
            mappers = indexed(actual["protocolMappers"], "id")
            check(len(mappers) == len(client["protocolMappers"]), "IAM_MAPPER")
            for mapper in client["protocolMappers"]:
                compare(mappers.get(mapper["id"], {}), mapper, "IAM_MAPPER")
            if name in users:
                account = read(path + "/service-account-user")
                compare(account, users[name], "IAM_SERVICE_ACCOUNT", ("realmRoles",))
                uid = users[name]["id"]
                assigned = read("/users/" + uid + "/role-mappings/realm/composite")
                roles = indexed(realm["roles"]["realm"], "name")
                expected = sorted((k, roles[k]["id"]) for k in users[name]["realmRoles"])
                check(sorted((r["name"], r["id"]) for r in assigned) == expected, "IAM_EXCESS")
                services[cid] = uid
        return {"id": realm["id"], "planSha256": origin, "configurationSha256": suite.digest(realm),
                "services": services}
