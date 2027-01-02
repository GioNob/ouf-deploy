"""Acceptance baseline for D-213. Independent of the Engine request builder."""
from tools.module_release import protections
from tools.row_model_profiles import require

# RAM floor (MiB), PID ceiling, CPU ceiling (0 = no historical quota).
# The whole site, with the public ingress and the catalogue pair, fits a 16 GiB host (15996 MiB visible).
# Measured with journeys: iam 608 MiB at peak, storage 211. Both keep a margin.
LIMITS = {
    "semantic": (2048, 512, 2),
    "mcp": (384, 512, 0),
    "onboarding": (1024, 512, 0),
    "ingestion": (2048, 512, 0),
    "udp": (1024, 512, 0),
    "gateway": (640, 256, 0),
    "public": (384, 256, 0),
    "caddy": (192, 128, 1),
    "control": (512, 512, 0),
    "storage": (768, 256, 2),
    "iam": (1024, 512, 0),
    "postgres": (1024, 512, 0),
    "etcd": (256, 256, 0),
    "m8": (256, 256, 0),
    "udp-acquisition-reader": (512, 128, 0),
    "ingestion-acquisition-reader": (512, 128, 0),
}


# The disposable bench shares 16 GiB with the runner. Only the rehearsal program
# can ask for these, by an in-process argument: no site file or command line can.
# The laboratory with the optional catalogue pair also lowers these two module limits.
BENCH = {"semantic": 1200, "ingestion": 1200}
RESERVE, BENCH_RESERVE = 2048, 1024
# Left out of the database quota. A kernel update may take a few MiB, and every start compares the
# limits with the memory of that moment: without this room the whole site would stay off.
SLACK = 128


def pair_mib():
    from tools.ontopia_egress.fence import GATEWAY_MIB, RELAY_MIB
    return GATEWAY_MIB + RELAY_MIB


def catalog_mib(site):
    return pair_mib() if "liveCatalog" in site else 0


def minimum_mib(*, caddy, live):
    return (sum(value[0] for role, value in LIMITS.items() if caddy or role != "caddy")
            + RESERVE + SLACK + (pair_mib() if live else 0))


def compare(role, actual, bench=False):
    require(role in LIMITS, "Minimi mancanti per "+role)
    memory, pids, cpus = LIMITS[role]
    if bench:
        memory = BENCH.get(role, memory)
    if role == "mcp":
        require(not actual.get("PortBindings") and not actual.get("PublishAllPorts"), "Porte MCP pubblicate")
    h = protections.normalized(actual)
    require(h.get("SecurityOpt") == ["no-new-privileges"] and not h.get("Privileged")
            and h.get("CapDrop") == ["ALL"]
            and set(h.get("CapAdd") or ()) == {"postgres": {"CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE"},
                                               "caddy": {"NET_BIND_SERVICE"}}.get(role, set())
            and 0 < h.get("PidsLimit", 0) <= pids
            and (not cpus or 0 < h.get("NanoCpus", 0) <= cpus * 10**9)
            and h.get("Memory", 0) >= memory << 20 and h.get("MemorySwap") == h["Memory"]
            and (role != "postgres" or h.get("ShmSize", 0) >= 256 << 20)
            and h.get("LogConfig") == {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "5"}},
            "Protezioni insufficienti per "+role)


def inventory(spec, *, site, bench=False):
    expected = set(LIMITS)
    if site["access"]["iamKind"] == "existing-iam":
        expected.remove("iam")
    if bench and "etcd" not in site["recovery"]:
        expected.remove("etcd")
    if "caddy" not in site["recovery"]:
        expected.remove("caddy")
    require(spec["services"].keys() == expected and spec["reserveMiB"] >= (BENCH_RESERVE if bench else RESERVE) + catalog_mib(site),
            "Inventario o riserva non conforme")
    for role, row in spec["services"].items():
        compare(role, protections.host(role, row["memoryBytes"]), bench)


def applications(site, profiles, readers, directory, gateway, instance):
    """Check the rendered files and bindings, independently of their generators."""
    from . import access, csv_config, csv_limits, evidence
    from tools.module_release import generation, reprocessing
    from tools.module_release.instance import hba_rules
    from .d213 import sha

    def props(role):
        raw = (directory/(role+".properties")).read_bytes()
        if role in readers:
            pin = readers[role]["propertiesSha256"]
        else:
            binding, = [b for b in profiles[role]["install"]["binds"]
                        if b["target"] == "/app/config/application.properties" and b["mode"] == "ro"]
            pin = binding["sha256"]
        lines = raw.decode("ascii").splitlines()
        values = dict(line.split("=", 1) for line in lines)
        require(len(lines) == len(values) and pin == sha(raw), "Proprietà discordanti "+role)
        return values

    def env(role):
        return {r["name"]: r["value"] for r in profiles[role]["install"]["env"]}

    urls = access.origins(site)
    require(csv_limits.BYTES >= 100 << 20 and csv_limits.ROWS >= 10000 and csv_limits.CELLS >= 2000000
            and csv_limits.COLUMNS == 1024, "Capacità CSV ridotta")
    csv_limits.gateway(gateway["resources"])
    udp, onboarding = props("udp"), props("onboarding")
    require(int(udp["ouf.udp.lake.raw-retention-days"]) == site.get("rawRetentionDays", 90) >= 90
            and udp["ouf.udp.lake.raw-access-label"] == "RESTRICTED"
            and udp["ouf.udp.lake.raw-retention-class"] == "OPERATIONAL"
            and udp["ouf.ths.origin"] == urls["public"]
            and all(env(role).get("AWS_EC2_METADATA_DISABLED") == "true" for role in ("udp", "onboarding")),
            "RAW, origine THS o client S3")
    require(onboarding["ouf.onboarding.udp-identity.gateway-url"] == urls["services"]
            and onboarding["ouf.onboarding.udp-identity.token-file"] == "/tokens/onboarding/udp-identity"
            and all(props(role)["ouf.iam.actor-type-claim"] == "ouf_actor_type"
                    for role in ("semantic", "onboarding")), "Identità IAM o UDP")
    require(int(udp["ouf.udp.deferred-visibility.csv-max-rows"])
            == int(onboarding["ouf.onboarding.row-model.csv-max-rows"]) == csv_limits.ROWS
            and all(int(onboarding["ouf.onboarding.files.csv.max-"+field]) == limit for field, limit in
                    dict(rows=csv_limits.ROWS, bytes=csv_limits.BYTES, cells=csv_limits.CELLS,
                         columns=csv_limits.COLUMNS).items()), "Limiti CSV discordanti")
    for role in generation.FILE_MODULES:
        require("configtree:/database/" in props(role)["spring.config.import"].split(",")
                and generation.file_source(profiles[role])
                and profiles[role]["migration"]["flyway"].get("passwordFiles") is True,
                "Credenziale DB su file richiesta")
    storage = site["access"]["storage"]
    source = storage["root"]+"/"+storage["spaces"]["probes"]["name"]
    require([(r, b["source"], b["mode"]) for r, p in profiles.items() for b in p["install"]["binds"]
             if b["target"] == "/var/lib/ouf-mcp" or b["source"] == source] == [("mcp", source, "rw")],
            "Volume privato MCP")
    require(env("udp").get("SPRING_FLYWAY_LOCATIONS") == "classpath:db/migration,classpath:db/lot"
            and props("semantic").get("ouf.semantic.discovery-worker.frame-id") == site["access"]["installationId"],
            "Migrazioni UDP o identita Semantic")
    access.check_mcp_server(site, profiles["mcp"])
    for resource in gateway["resources"]:
        if resource["kind"] == "routes":
            upstream = resource["body"].get("upstream", {})
            if any(node["host"] == site["modules"]["mcp"]["container"] for node in upstream.get("nodes", [])):
                access.check_upstream(upstream)
                require(upstream["nodes"][0]["port"] == site["modules"]["mcp"]["port"], "Porta MCP")
    mcp = env("mcp")
    require(csv_config.mcp_features(site).items() <= mcp.items()
            and mcp["MCP_MANAGED_UPLOAD_ENABLED"] == "picker"
            and {k:v for k,v in mcp.items() if k.startswith(reprocessing.PREFIX)} == reprocessing.options(site, []),
            "Configurazione MCP")
    hba = hba_rules(instance).splitlines()
    require(readers.keys() == evidence.profiles(site).keys() and hba[-1] == "host all all all reject",
            "Inventario lettori")
    for role, reader in readers.items():
        spec = evidence.PROFILES[role]
        data = props(role)
        db = site["modules"][spec.module]["database"]
        rules = [line for line in hba if '"'+spec.database_user+'"' in line]
        require(len(rules) == 1 and rules[0].startswith(f'hostssl "{db}" ')
                and data["spring.datasource.username"] == spec.database_user
                and data["spring.datasource.hikari.read-only"] == "true"
                and data["ouf.authorization.registry-url"] == urls["services"]+
                    "/internal/capabilities/v1/authorization/policy-bundle/active"
                and reader["args"][reader["args"].index("--pids-limit")+1] == "128",
                "Accesso lettore "+role)


def gateway_config(config, role, readers):
    from . import csv_limits
    nginx = config["nginx_config"]
    require(config["apisix"]["lua_module_hook"] == "ouf_json_precision"
            and config["apisix"]["extra_lua_path"] == "/usr/local/apisix/conf/?.lua"
            and config["apisix"].get("data_encryption") == dict(enable_encrypt_fields=False)
            and int(nginx["http"]["client_max_body_size"]) == csv_limits.BYTES,
            "Configurazione Gateway")
    location = nginx["http_server_location_configuration_snippet"].splitlines()
    folder = "/lab" if role == "gateway" else "/upstream"
    require({"proxy_ssl_protocols TLSv1.3;", "proxy_ssl_verify on;", "proxy_ssl_server_name on;",
             "proxy_ssl_trusted_certificate /lab/ca.pem;", f"proxy_ssl_certificate {folder}/gateway.pem;",
             f"proxy_ssl_certificate_key {folder}/gateway.key;"} <= set(location), "TLS Gateway")
    if role == "gateway":
        require("proxy_ssl_name $upstream_host;" in location, "SNI Gateway")
        require(nginx.get("envs", []).count("OUF_OIDC_WAIT_DIR") == 1, "Ambiente OIDC Gateway")
        lines = [line.strip() for line in nginx["http_configuration_snippet"].splitlines()]
        require("proxy_read_timeout 300s;" in lines and "deny all;" in lines and all("allow "+r["ip"]+";" in lines[:lines.index("deny all;")]
                for r in readers.values()), "Filtro dei lettori")


def installed(src):
    """Same floor on the live Engine projection, including the standalone bench."""
    import json
    from . import foundation, d213
    from scripts.a5.evidence import readonly
    spec = src.batch["recovery"]
    inventory(spec, site=src.site, bench=src.bench)
    applications(src.site, src.batch["modules"], src.batch["readers"], src.out,
                 src.document("gateway.json"), src.batch["instance"])
    for role, row in spec["services"].items():
        fmt = "[{{json .HostConfig}},{{json .Image}},{{json .Mounts}},{{json .State.Running}}]"
        host, image, mounts, running = json.loads(src.service(role, "inspect", "-f", fmt))
        require(running and host.get("Memory") == row["memoryBytes"], "Stato o limite diverso")
        compare(role, host, bench=src.bench)
        protections.verify(role, row["memoryBytes"], host)
        if role in ("gateway", "public"):
            import yaml
            foundation.verify_apisix(src.base/role, image, mounts)
            foundation.verify_meaning_mount(src.site, role, mounts)
            gateway_config(yaml.safe_load((src.base/role/"config.yaml").read_bytes()), role, src.batch["readers"])
        if role in ("gateway", "mcp"):
            from tools.platform_restart.profile import wait_mount
            wait_mount(role, row["waitSource"], mounts)
        if role in src.batch["readers"]:
            reader = src.batch["readers"][role]
            require(readonly(mounts, reader) and image == reader["image"]
                    and d213.sha((src.base/role/"application.properties").read_bytes()) == reader["propertiesSha256"],
                    "Profilo installato del lettore")
        if role in ("udp", "onboarding", "mcp", "gateway"):
            flag = "MCP_MANAGED_UPLOAD_ENABLED=picker" if role == "mcp" else "AWS_EC2_METADATA_DISABLED=true"
            if role == "gateway":
                flag = "OUF_OIDC_WAIT_DIR=/var/lib/ouf-oidc"
            fmt = '{{range .Config.Env}}{{if eq . "'+flag+'"}}ok{{end}}{{end}}'
            require(src.service(role, "inspect", "-f", fmt).strip() == b"ok", "Opzione assente "+role)
        if role in src.batch["modules"]:
            for bind in src.batch["modules"][role]["install"]["binds"]:
                if bind["target"] == "/app/config/application.properties":
                    require(bind["source"] == str(src.base/(role+".properties"))
                            and d213.sha((src.base/(role+".properties")).read_bytes()) == bind["sha256"],
                            "File applicativo diverso")
                if bind["mode"] in ("ro", "dirRo"):
                    require(any(m["Type"] == "bind" and not m["RW"] and m["Source"] == bind["source"]
                                and m["Destination"] == bind["target"] for m in mounts), "Montaggio diverso")
    return len(spec["services"])
