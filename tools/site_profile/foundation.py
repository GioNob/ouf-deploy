"""Operazioni di prima installazione condivise fra A5 e la prova generale."""
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

from tools.analysis_mandate_deploy import fresh
from tools.module_release import contract, generation, protections
from tools.row_model_profiles import load, require
from tools.site_profile import authorization_step as step, renew
from tools.site_profile.d213 import MODULES


def put(path, data, gid=0, mode=None):
    if path.exists():
        require(not path.is_symlink() and path.read_bytes() == data, "Materiale cambiato " + path.name)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        if os.name == "posix":
            os.fchown(out.fileno(), 0, gid)
            os.fchmod(out.fileno(), mode or (0o440 if gid else 0o600))
        os.fsync(out.fileno())
    os.replace(out.name, path)
    if os.name == "posix":
        from tools.platform_restart.profile import sync_dir
        sync_dir(path.parent)


def key(path, gid=0, binary=False):
    if not path.exists():
        put(path, secrets.token_bytes(32) if binary else secrets.token_hex(32).encode(), gid)
    return path.read_bytes()


def certificate_pins(installation, *, control=True):
    from .evidence import PROFILES
    from tools.cert_autorenew.identity import pin
    return {role: pin(f"spiffe://{installation}/ouf/{role}")
            for role in (*MODULES, "authorization", "gateway", "m8", *(["control", *PROFILES] if control else []))}


def certificate_inputs(site, pg_uid):
    a = site["access"]
    roles = a["pins"] = certificate_pins(a["installationId"], control="uid" in a.get("control", {}))
    specs = a["certificates"] = {role: dict(chain=site["root"]+"/ca.pem")
                                 for role in (*roles, "iam", "public", "postgres")}
    if "control" in roles:
        from .evidence import profiles
        for role, reader in profiles(site).items():
            specs[role].update(uid=reader["uid"], certificate=f"{site['root']}/{role}/{role}.pem")
        specs["control"].update(uid=a["control"]["uid"], certificate=site["root"]+"/control/control.pem")
    specs["postgres"]["uid"] = pg_uid
    for role, uid in (("gateway", 636), ("public", 636), ("iam", 1000)):
        specs[role].update(uid=uid, certificate=f"{site['root']}/{role}/{role}.pem")


def expect(result, status):
    if result["status"] == "RETRY" or (result["status"] == "HELD" and
            generation.transient(contract.Held(result.get("reason", "")))):
        raise TimeoutError(str(result.get("reason", "")))
    require(result["status"] == status, str(result.get("reason", result["status"])))
    return result


def container(docker, label, name, args, start=True, expected=None, *, role):
    memory = protections.check_cli(role, args)
    ids = docker("ps", "-aq", "--no-trunc", "--filter", "name=^/"+name+"$", "--filter", "label="+label)
    require(expected is None or expected == ids, "Identità cambiata " + name)
    if not ids:
        ids = docker("create", "--pull=never", "--restart=no", "--label", label, "--name", name, *args)
    require(contract.matches(contract.SHA, ids), "Identità " + name)
    if start:
        protections.inspect(docker, role, memory, ids)
    if start and docker("inspect", "-f", "{{.State.Running}}", ids) != "true":
        docker("start", ids)
    return ids


def delegates(rows):
    # One transaction per adapter. The southbound shares the provider's journal.
    owners = {}
    for role, row in rows.items():
        if row["adapter"] not in ("storage", "r3") or role == row["authority"] or role == "r3-southbound":
            continue
        issuer = row["authority"]
        require(issuer in rows and rows[issuer]["adapter"] == row["adapter"]
                and "overlapDays" in rows[issuer], "Autorità delegata assente")
        owners[role] = issuer
    require("storage" in owners, "Delegato deposito assente")
    return owners


def token_units(files):
    return {name for name in files
            if re.fullmatch(r"ouf-[a-z0-9-]+-tokens-[a-z0-9-]+[.](service|timer)", name)}


def tls_units(files, rows):
    units = ["ouf-certificati@.service", "ouf-tls@.service", "ouf-prova-tls@.service",
             "ouf-autorita.service", "ouf-fiducia.service", "ouf-certificati.service", "ouf-certificati.timer"]
    services = {"storage":"ouf-certificati-storage.service", "r3":"ouf-r3-cert-renewal.service"}
    units.extend(services[rows[role]["adapter"]] for role in delegates(rows))
    require(set(units) <= files.keys(), "Unità TLS mancante")
    return units


def mount(path, target):
    return ["--mount", f"type=bind,src={path},dst={target},readonly"]


def initial(base, role, directory, observe, issue):
    from tools.cert_autorenew import identity, manager
    row = load(base/"tls.json")["rows"][role]
    leaf, keyfile = (Path(f["path"]) for f in row["files"])
    require(leaf.parent == directory, "Destinazione TLS")
    tx = observe()
    if tx.get("phase") not in (manager.LIVE, manager.DONE):
        tx = issue()
    if tx.get("phase") not in (manager.LIVE, manager.DONE):
        raise TimeoutError("Prima emissione "+role)
    require(tx["initial"] and identity.validate(row, leaf, keyfile) == tx["new"], "Prima emissione")


def waiting(job):
    """Name the renewals that are waiting: fixed labels only, never a value."""
    from tools.site_profile import renewal_state
    name = job.name
    try:
        profile = load(job)
        rows = [("profilo", Path(profile["credential"]).parent.parent/"renewals"/name)]
        rows += [(member, renewal_state.record(profile, member)) for member in sorted(profile["files"])]
    except (OSError, ValueError, KeyError, TypeError):
        return
    for member, path in rows:
        try:
            row = load(path)
            if row["state"] != renewal_state.CURRENT and row["reason"] in renewal_state.REASONS:
                print("Motivo Rinnovo", name[7:-5], member.replace("/", "-"), row["state"], row["reason"],
                      round(row["delay"]), flush=True)
        except (OSError, ValueError, KeyError, TypeError):
            continue


def refresh(out, *, quiet=False, installed=None):
    files = load(out/"d213.json")["access"]["files"]
    paths = sorted(out.glob("tokens-*.json"))
    expected = {name for name in files if re.fullmatch(r"tokens-[a-z0-9-]+\.json", name)}
    require(expected and {path.name for path in paths} == expected, "Inventario produttori token")
    pending = False
    for path in paths:
        if not quiet:
            print("Token",path.stem,flush=True)
        result = renew.main((installed or out)/path.name, files[path.name])
        require(result in (0, 75), path.name)
        if result == 75:
            pending = True
            if not quiet:
                waiting(path)
    if pending:
        raise TimeoutError


def database_files(batch):
    for role in generation.FILE_MODULES:
        profile = batch["modules"][role]
        source = generation.file_source(profile)
        require(source and profile["generation"]["bootstrapSha256"] == batch["receipts"][role]["planSha256"],
                "Ricevuta banca " + role)
        put(source, generation.bootstrap_password(profile).encode("ascii"), MODULES[role][0])
        generation.environment(profile)  # Recheck ownership, mode and contents even after resume.


def provision(base, gateway, out, tls):
    storage = load(out/"storage.json")
    m8 = load(out/"m8-init.json")
    fresh.provision(m8, gateway)
    folder = Path(m8["root"])/"config"
    tls(folder, m8["uid"], "m8")
    put(folder/"m8.json", (out/"m8.json").read_bytes(), m8["uid"])
    for role, (uid,*_) in MODULES.items():
        dest = Path(storage["root"])/storage["spaces"][role+".config"]["name"]
        tls(dest, uid, role, *(["authorization"] if role == "onboarding" else []))
        if role != "mcp":
            name = role+".properties"
            put(base/name, (out/name).read_bytes(), uid)
        if role in ("onboarding","udp","ingestion"):
            put(dest/"owner", (base/(role+"-owner")).read_bytes(), uid)
        if role == "onboarding":
            put(base/"rotte.json", (out/"rotte.json").read_bytes(), uid)
            put(dest/"identity", (base/"clients/identity").read_bytes(), uid)
            put(dest/"cursors", (base/"cursors").read_bytes(), uid)
        if role == "semantic":
            for name in ("semanticReadKey","semanticDiscoveryKey"):
                put(dest/name, (folder/name).read_bytes(), uid)
            extra = ("live.json", "live.properties") if (out/"live.properties").is_file() else ()
            for name in ("catalogo.json","rilascio.json", *extra):
                put(base/name, (out/name).read_bytes(), uid)
    (base/"sql").mkdir(exist_ok=True)
    for file in (out/"sql").glob("*.sql"):
        put(base/"sql"/file.name, file.read_bytes())


def m8_args(site, image, out):
    init = load(out/"m8-init.json")
    uid = init["uid"]
    a = site["access"]
    return ["--network",site["postgres"]["network"],*protections.cli("m8", site["recovery"]["m8"] << 20),"--ip",a["m8Ip"],
        "--network-alias",a["m8Host"],"--user",f"{uid}:{uid}","--read-only",
        # The image declares a volume here. Without this Docker keeps an anonymous one on disk.
        "--tmpfs","/tmp:rw,nosuid,nodev,noexec,mode=1777",
        *mount(Path(init["root"])/"config","/config"),"--mount","type=bind,src="+init["root"]+"/state,dst=/state",
        "--env","OUF_ANALYSIS_BATCH_PROFILE=/config/m8.json",image,"analysis-batch"]


def mapper(name, kind, **settings):
    return dict(name=name, protocol="openid-connect", protocolMapper="oidc-"+kind+"-mapper",
                config={"access.token.claim":"true", "introspection.token.claim":"true", **settings})


def audience(value):
    return mapper(value, "audience", **{"included.custom.audience":value})


def realm(site, out, read, callback, *, sample_users=True):
    from . import access
    plan = load(out/"authorization.json")
    published = access.published(load(out/"gateway.json")["resources"])
    access.same_scopes(published, plan["scopes"]["human"], "Gateway e piano IAM")
    facts = dict(site["access"]["observation"]["facts"])
    for delta in (load(out/"iam-additions.json"), plan["iamAfterAccess"]):
        for item in delta["additions"]:
            require(item["path"] not in facts, "IAM duplicate")
            facts[item["path"]] = item["value"]
    clients, users, mappings = [], [], {}
    scopes = {step.BOOT}
    for role, name in plan["clients"].items():
        prefix = "client/"+name+"/"
        entries = {k[len(prefix):]:v for k,v in facts.items() if k.startswith(prefix)}
        human = entries["flow"] == "authorization_code"
        optional = sorted(k[9:] for k in entries if k.startswith("optional/"))
        if role == "human":
            access.same_scopes(published, optional, "Gateway e Keycloak")
            require(human and entries["consentRequired"] is False, "Accesso chatbot fidato")
            for key, value in entries.items():
                if key.startswith(("default/", "optional/")):
                    require(key.startswith("optional/") and value is True, "IAM scope "+key)
        require(set(optional) == set(plan["scopes"].get(role, [])), "IAM scope "+role)
        if role == "identity":
            require(not human and entries["fullScopeAllowed"] is False
                    and entries["role/realm-management/view-users"] is True
                    and entries["scope-mapping/realm-management/view-users"] is True, "IAM identity")
            mappings["realm-management"] = [dict(client=name, roles=["view-users"])]
        require(step.BOOT not in optional, "Bootstrap permanente")
        if role == step.BOOT_CLIENT:
            optional.append(step.BOOT)
        scopes.update(optional)
        maps = [mapper("sub","sub"), mapper("acr","acr")]
        for k, v in entries.items():
            field, _, claim = k.partition("/")
            if field == "audience":
                maps.append(audience(claim))
            if field != "claim":
                continue
            require(claim.split(".")[0] != "cnf", "Mapper token vincolato")
            attrs = {"claim.name":claim, "jsonType.label":"String"}
            if v.startswith("constant:"):
                kind = "hardcoded-claim"
                attrs["claim.value"] = v[9:]
            elif v.startswith("attribute:"):
                kind = "usermodel-attribute"
                attrs["user.attribute"] = v[10:]
            elif role == "identity" and v == "client-roles:realm-management":
                kind = "usermodel-client-role"
                attrs.update({"usermodel.clientRoleMapping.clientId":"realm-management", "multivalued":"true"})
            elif v == "realm-roles":
                kind = "usermodel-realm-role"
                attrs["multivalued"] = "true"
            else:
                require(v == "session:AUTH_TIME", "IAM claim")
                kind = "usersessionmodel-note"
                attrs.update({"user.session.note":"AUTH_TIME", "jsonType.label":"long"})
            maps.append(mapper(claim, kind, **attrs))
        redirects = [callback] if role == "human" else [k[9:] for k in entries if k.startswith("redirect/")]
        clients.append(dict(clientId=name, enabled=True, protocol="openid-connect", publicClient=False,
            secret=read(role), consentRequired=False, standardFlowEnabled=human, serviceAccountsEnabled=not human,
            directAccessGrantsEnabled=False, implicitFlowEnabled=False, fullScopeAllowed=human,
            attributes={"pkce.code.challenge.method":"S256"} if human else {},
            redirectUris=redirects, defaultClientScopes=[], optionalClientScopes=optional, protocolMappers=maps))
        if not human:
            grants = {"realm-management":["view-users"]} if role == "identity" else {}
            users.append(dict(username="service-account-"+name, enabled=True, serviceAccountClientId=name, clientRoles=grants))
    # Baseline confidential audience client for the gateway. No login or service account.
    clients.append(dict(clientId=plan["audience"], enabled=True, secret=read("gateway"), standardFlowEnabled=False,
                        directAccessGrantsEnabled=False, serviceAccountsEnabled=False, defaultClientScopes=[]))
    for role, assignment in (plan["roles"].items() if sample_users else ()):
        users.append(dict(username=role, firstName=role, lastName="Lab", email=role+"@lab.test",
                          emailVerified=True, enabled=True, realmRoles=[assignment],
                          attributes={"tenant_id":[plan["tenant"]], "ouf_actor_type":["HUMAN"]},
                          credentials=[dict(type="password", value=read("user-"+role))]))
    attrs = [dict(name=k, permissions=dict(view=["admin","user"], edit=["admin"] if k.startswith(("ouf","tenant"))
                  else ["admin","user"])) for k in ("username","email","firstName","lastName","tenant_id","ouf_actor_type")]
    profile = {"providerId":"declarative-user-profile", "config":{"kc.user.profile.config":[json.dumps({"attributes":attrs})]}}
    scope_rows = []
    for name in sorted(scopes):
        maps = []
        if name == "ouf.analysis.mandate.revoke":
            maps.append(audience(plan["clients"]["identity"]))
        if name == "profile":
            maps.append(mapper("name", "full-name", **{"id.token.claim":"true","userinfo.token.claim":"true"}))
        scope_rows.append(dict(name=name, protocol="openid-connect", protocolMappers=maps,
                          attributes={"include.in.token.scope":"true"}))
    return dict(realm=site["realm"], enabled=True, sslRequired="all", accessTokenLifespan=900,
                clients=clients, clientScopeMappings=mappings, clientScopes=scope_rows, users=users,
                components={"org.keycloak.userprofile.UserProfileProvider":[profile]},
                roles=dict(realm=[dict(name=k) for k in sorted(set(plan["roles"].values()))]))


def gateway_env(base, storage, folder, keys_root, env, sources=None):
    def owner(role):
        return Path(storage["root"])/storage["spaces"][role+".config"]["name"]/"owner"
    keys = dict(OIDC_SECRET=base/"clients/gateway", DELEGATION_KEY=key_path(keys_root,"delegation"),
                ONBOARDING_OWNER_KEY=owner("onboarding"), INGESTION_OWNER_KEY=owner("ingestion"),
                UDP_OWNER_KEY=owner("udp"), PROPOSAL_OWNER_KEY=base/"semantic-proposal",
                READ_OWNER_KEY=folder/"semanticReadKey", DISCOVERY_OWNER_KEY=folder/"semanticDiscoveryKey",
                ANALYSIS_START_KEY=folder/"startKey", GATEWAY_SUMMARY_KEY=key_path(keys_root,"gateway-summary"),
                INGESTION_SUMMARY_KEY=key_path(keys_root,"ingestion-summary"))
    values = {k:v.read_text() for k,v in keys.items()}
    if sources:
        name = "OUF_CODELIST_NATIVE_BINDINGS"
        values[name] = json.dumps(sources, sort_keys=True, separators=(",", ":"))
        keys[name] = None
    put(env, "".join(k+"="+v+"\n" for k,v in values.items()).encode())
    return list(keys)


def key_path(root, name):
    key(root/name)
    return root/name


# APISIX 3.18.0-debian, linux/amd64. Index, selected manifest and config
# are distinct digests. See chatbot-gateway-numeric-qualification-20261016.
APISIX_REF = "apache/apisix@sha256:51bb7b7fcd4162bec53f276c5a9b7b93d5de55723586842becb3e5f165fc0281"
# Docker reports the config with the classic store and the pulled digest with the containerd store.
APISIX_IDS = ("sha256:84e6b5e787e9f889ebff88161cb9a16599bafcffa236c6b54c7f779a0655940d",
              APISIX_REF.split("@")[1],
              "sha256:b6fd21b8c341f3bf274ddabbad2e3c1bbb6a17566f0e41bf618166e63e4641e4")
CONFIG = "/usr/local/apisix/conf/config.yaml"
LUA = {
    "/usr/local/apisix/deps/share/lua/5.1/jsonschema.lua":
        "f8c1fa8f9e8535467d4e8880312d769cdbf5e047d32593ab73d2fefb71e44364",
    "/usr/local/apisix/conf/ouf_json_precision.lua":
        "0444d8b4d6cab03ccc4b6cf47364d606b81ec11a843f7ab4714208d79dfb1eaa",
}
ASSETS = Path(__file__).resolve().parents[1]/"chatbot_file_cohort/assets/apisix"


def numeric_assets(image, ref=APISIX_REF):
    from .d213 import sha
    require(ref == APISIX_REF and image in APISIX_IDS, "Versione APISIX non qualificata")
    assets = {}
    for target, expected in LUA.items():
        path = ASSETS/Path(target).name
        require(not path.is_symlink() and sha(path.read_bytes()) == expected, "Impronta Lua "+path.name)
        assets[target] = path
    return assets


def wait_directory(path, uid):
    """Retry even a cut between mkdir, chmod and chown. Never unlink a checkpoint."""
    import stat
    path.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid in (0, uid), "Proprietario delle attese inatteso")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(fd, 0o700)
        if (info.st_uid, info.st_gid) != (uid, uid):
            os.fchown(fd, uid, uid)
        os.fsync(fd)
    finally:
        os.close(fd)
    from tools.platform_restart.profile import sync_dir
    sync_dir(path.parent)


def meaning_mount(site):
    from .first_features import live_catalog
    return mount(site["root"]+"/meaning-tokens", "/tokens") if live_catalog(site) else []


def verify_meaning_mount(site, role, mounts):
    from .first_features import live_catalog
    source = site["root"]+"/meaning-tokens"
    expected = [(source, "/tokens", "bind", False)] if role == "gateway" and live_catalog(site) else []
    actual = [(m["Source"], m["Destination"], m["Type"], m.get("RW")) for m in mounts
              if m["Destination"].split("/")[:2] == ["", "tokens"] or m["Source"] == source]
    require(actual == expected, "Montaggio privato del token di verifica discordante")


def oidc_args(root):
    from tools.platform_restart.profile import WAIT_DIRS
    target, uid = WAIT_DIRS["gateway"]
    return ["--user", f"{uid}:{uid}", "--env", "OUF_OIDC_WAIT_DIR="+target,
            "--mount", f"type=bind,src={root/'oidc-waits'},dst={target}"]


def apisix_mounts(folder, image):
    files = {CONFIG: folder/"config.yaml", **numeric_assets(image)}
    return [arg for target, path in files.items() for arg in mount(path, target)]


def verify_apisix(folder, image, mounts):
    expected = {CONFIG: folder/"config.yaml", **numeric_assets(image), "/lab": folder}
    binds = {m["Destination"]: m for m in mounts}
    require(all(target in binds and binds[target]["Type"] == "bind" and not binds[target]["RW"]
                and binds[target]["Source"] == str(path) for target, path in expected.items()),
            "Montaggi APISIX discordanti")


# The static config is a read-only file mount. The watcher must instead
# follow atomic replacements of routes and renewed listeners under /lab.
PUBLIC_START = ("ln -sf /lab/apisix.yaml /usr/local/apisix/conf/apisix.yaml; "
                "exec /docker-entrypoint.sh docker-start")
APISIX_START = PUBLIC_START


def ingress_rows(site, resources, *, stage=None):
    from tools.privileged_executor.gateway_policy import public_routes
    a = site["access"]
    rows = public_routes(resources, site["domain"], a["privateHost"], a["privatePort"])
    if stage is not None:
        opened = [r for r in rows if r["id"] == "public-open-data"]
        if stage not in ("AVVIO", "APERTO") or len(opened) != int(stage == "APERTO"):
            raise ValueError("Esposizione open data discordante con lo stadio Gateway")
    return rows


def apisix(site, role, folder, names, rows, keys, upstream_name=None, ingress=None):
    """Each listener trusts only the previous hop. Gateway also handles its private loopback."""
    private = role == "gateway"
    a = site["access"]
    cert = dict(id=role, snis=names, cert=(folder/(role+".pem")).read_text(),
                key=(folder/(role+".key")).read_text())
    if private:
        cert["client"] = dict(ca=(folder/"ca.pem").read_text(), depth=2)
    tls_name = upstream_name or "$upstream_host"
    upstream = "/lab" if private else "/upstream"
    snippet = ("proxy_ssl_protocols TLSv1.3;\nproxy_ssl_trusted_certificate /lab/ca.pem;\nproxy_ssl_verify on;\n"
               f"proxy_ssl_name {tls_name};\nproxy_ssl_server_name on;\n"
               f"proxy_ssl_certificate {upstream}/gateway.pem;\nproxy_ssl_certificate_key {upstream}/gateway.key;\n"
               "set $ouf_source_api_tls_verified 1;\nlua_check_client_abort on;")
    from . import csv_limits
    config = dict(apisix=dict(extra_lua_path="/usr/local/apisix/conf/?.lua", lua_module_hook="ouf_json_precision",
        node_listen=[], enable_admin=False, dns_resolver_valid=5,
        # Routes carry only $ENV references. APISIX would rewrite them with its published default key,
        # which protects nothing and hides a changed reference from the exact readback of every write.
        data_encryption=dict(enable_encrypt_fields=False),
        ssl=dict(enable=True, ssl_trusted_certificate="/lab/ca.pem",
                 listen=[dict(port=a["privatePort"] if private else site["gatewayPort"])])),
        plugins=sorted({plugin for row in rows for plugin in row.get("plugins",{})}), stream_plugins=[],
        deployment=dict(role="data_plane", role_data_plane=dict(config_provider="yaml")),
        nginx_config=dict(worker_processes=1,
            http_configuration_snippet="lua_shared_dict ouf_open_data 2m;",
            http_server_location_configuration_snippet=snippet))
    config["nginx_config"]["http"] = dict(client_max_body_size=str(csv_limits.BYTES))
    if private:
        keys = [*keys, "OUF_OIDC_WAIT_DIR"]
    if keys:  # APISIX refuses to start with an empty list.
        config["nginx_config"]["envs"] = list(keys)
    if private:
        # Legacy module clients send a bearer token without a TLS identity. Keep their former
        # second hop on the private Gateway, reachable only from the fixed module addresses.
        from ipaddress import IPv4Address
        port = site["gatewayPort"]
        require(type(port) is int and 0 < port <= 65535 and port != a["privatePort"]
                and all(re.fullmatch("[a-z0-9.-]+", h) for h in (site["domain"], a["privateHost"])),
                "Gateway service listener")
        from .evidence import profiles
        peers = [*site["modules"].values(), *profiles(site).values()]
        if "ip" in a["control"]:
            peers.append(a["control"])
            from .evidence import profiles
            peers.extend(profiles(site).values())
        allow = "".join(f'allow {IPv4Address(row["ip"])};\n' for row in peers)
        config["nginx_config"]["http_configuration_snippet"] += f"""
server {{
    listen {port} ssl;
    ssl_certificate /lab/gateway.pem;
    ssl_certificate_key /lab/gateway.key;
    {allow}deny all;
    location / {{
        proxy_read_timeout 300s;
        proxy_set_header Host {site["domain"]};
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_ssl_protocols TLSv1.3;
        proxy_ssl_trusted_certificate /lab/ca.pem;
        proxy_ssl_verify on;
        proxy_ssl_name {a["privateHost"]};
        proxy_ssl_server_name on;
        proxy_ssl_certificate /lab/gateway.pem;
        proxy_ssl_certificate_key /lab/gateway.key;
        proxy_pass https://127.0.0.1:{a["privatePort"]};
    }}
}}"""
    if ingress:
        config["nginx_config"]["http"].update(real_ip_header="X-Forwarded-For", real_ip_recursive="on",
                                              real_ip_from=[ingress+"/32"] + (["127.0.0.1/32"] if private else []))
    from .minima import gateway_config
    gateway_config(config, role, profiles(site) if private else {})
    return config, cert
