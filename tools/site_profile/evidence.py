"""Profili READ della stessa immagine certificata del modulo proprietario."""
from dataclasses import dataclass
from ipaddress import IPv4Network
from . import csv_config
from tools.row_model_profiles import require


@dataclass(frozen=True)
class Reader:
    module: str
    main: str
    endpoint: str
    tables: tuple
    journal: str = ""

    @property
    def database_user(self):
        return "evidence_" + self.module

    @property
    def role(self):
        return self.module + "-acquisition-reader"


PROFILES = {p.role: p for p in (
    Reader("ingestion", "IngestionAcquisitionReadApplication",
           "/api/internal/v1/ingestion/operations/acquisition",
           tuple("api_time_zero ing_run runtime_configuration_snapshot periodic_slot api_copy api_cursor "
                 "ing_lineage handoff_outbox api_event api_delivery ing_partition ing_watermark "
                 "processing_attempt ing_quarantine".split()), "journal"),
    Reader("udp", "UdpAcquisitionReadApplication", "/api/udp/v1/operations/acquisition",
           tuple("api_source_block source_binding resolution_issue handoff_intake materialization_job "
                 "resolution_decision materialization_observation urban_object_record lake_object "
                 "property_value property_contribution_record handoff_event".split())),
)}


def profiles(site):
    from .d213 import MODULES
    a = site["access"]
    if "sources" not in a.get("control", {}):
        return {}
    network = IPv4Network(site["postgres"]["subnet"])
    return {role: dict(module=p.module, container=a["installationId"]+"-"+role,
                       uid=MODULES[p.module][0], ip=str(network[index]), port=8080,
                       memoryMiB=512, image=site["modules"][p.module]["ci"]["imageId"])
            for index, (role, p) in enumerate(PROFILES.items(), 43)}


def properties(site, ctx, role):
    p = PROFILES[role]
    a = site["access"]
    module = site["modules"][p.module]
    base = csv_config.properties(site, ctx, p.module)
    prefix = "ouf.ingestion.gateway-read." if p.module == "ingestion" else "ouf.udp.search."
    props = {k: v.replace("/config/"+p.module+".", "/config/"+role+".") if isinstance(v, str) else v
             for k, v in base.items() if k.startswith(("spring.ssl.", "server.ssl.", prefix))}
    props.update({"server.port": profiles(site)[role]["port"], "server.ssl.client-auth": "need",
        "spring.config.import": "configtree:/database/",
        "spring.datasource.url": "jdbc:postgresql://"+site["postgres"]["container"]+"/"+module["database"]+"?sslmode=verify-full",
        "spring.datasource.username": p.database_user,
        "spring.datasource.hikari.read-only": "true", "spring.flyway.enabled": "false",
        "spring.sql.init.mode": "never", "ouf."+p.module+".execution.enabled": "false",
        "ouf.authorization.registry-url": ctx["urls"]["services"]+"/internal/capabilities/v1/authorization/policy-bundle/active",
        "ouf.authorization.registry-token-file": "/tokens/"+role+"/policy"})
    if p.journal:
        props["ouf.ingestion.mapping-bundle.directory"] = a["storage"]["spaces"][p.journal]["target"]
    if p.module == "ingestion":
        from . import first_features
        props["ouf.ingestion.acquisition-reader"] = str(first_features.enabled("readers")).lower()
    if p.module == "udp":
        props["ouf.udp.lake.tenant-id"] = site["tenant"]
    return props


def compile_profiles(site, ctx, staging, mains):
    from tools.module_release.protections import cli
    from . import access, d213, foundation
    root, storage = site["root"], site["access"]["storage"]
    result = {}
    for role, row in profiles(site).items():
        p = PROFILES[role]
        require(p.module in mains and mains[p.module].endswith("."+p.main), "Entrypoint lettore assente "+role)
        folder = root+"/"+role
        mounts = [(folder, "/config"), (folder+"-tokens", "/tokens"), (folder+"-db", "/database"),
                  (root+"/truststore", "/trust/cacerts"), (root+"/ca.pem", "/home/ouf/.postgresql/root.crt")]
        if p.journal:
            volume = storage["spaces"][p.journal]
            mounts.append((storage["root"]+"/"+volume["name"], volume["target"]))
        raw = d213.properties_bytes(properties(site, ctx, role))
        d213.private_bytes(staging/(role+".properties"), raw)
        args = ["--network", site["postgres"]["network"], "--ip", row["ip"], "--network-alias", row["container"],
                *cli(role, row["memoryMiB"] << 20), "--user", "{uid}:{uid}".format(**row),
                "--read-only",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777"]
        for source, target in mounts:
            args.extend(foundation.mount(source, target))
        for key, value in access.truststore_environment(p.module, "/trust/cacerts").items():
            args.extend(["--env", key+"="+value])
        args.extend(["--entrypoint", "java", row["image"], "-Dloader.main="+mains[p.module],
                     "-XX:MaxRAMPercentage=70", "-cp", "/app/"+d213.MODULES[p.module][3],
                     "org.springframework.boot.loader.launch.PropertiesLauncher",
                     "--spring.config.additional-location=file:/config/application.properties"])
        result[role] = dict(row, args=args, propertiesSha256=d213.sha(raw), endpoint=p.endpoint,
                            tables=list(p.tables), mounts=dict(mounts))
    return result
