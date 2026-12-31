"""Budget for the new A5 cluster. All memory quantities are whole MiB."""
from .contract import require

# Keycloak --db-pool-max-size, four Spring publishers, MCP and two READ roles.
# Apply the same ceiling on the database side, including clients without Hikari.
POOL = 10
CONNECTIONS = dict.fromkeys(("iam", "onboarding", "udp", "ingestion", "semantic", "mcp",
                             "evidence_ingestion", "evidence_udp"), POOL)
# flyway.spring_properties gives Flyway its own URL, so it never borrows from the pool: main, migration
# and event connections. Hikari fills its pool at once. Without this room a slower start is refused forever.
MIGRATION = 3
CONNECTIONS.update(dict.fromkeys(("onboarding", "udp", "ingestion", "semantic"), POOL+MIGRATION))
FIELDS = {"memoryMiB", "sharedBuffersMiB", "maxConnections"}


def plan(memory, cpus, *, limit=None, reserved=0, pins=None):
    """Use only the destination's resources. Never silently clamp a pinned value."""
    pins = {} if pins is None else pins
    if not (all(type(v) is int and v > 0 for v in (memory, cpus))
            and (limit is None or type(limit) is int and limit > 0)
            and type(reserved) is int and reserved >= 0
            and isinstance(pins, dict) and pins.keys() <= FIELDS
            and all(type(v) is int and v > 0 for v in pins.values())):
        raise ValueError("Profilo PostgreSQL non valido")
    available = min(memory - reserved, limit or memory)
    quota = pins.get("memoryMiB", min(memory // 4, available))
    shared = pins.get("sharedBuffersMiB", min(quota // 4, 16384))
    demand = sum(CONNECTIONS.values())
    ceiling = min(500, quota // 4)  # 512 PID, lasciare posto ai processi di servizio.
    margin = min(max(8, 2 * cpus), ceiling - demand)
    maximum = pins.get("maxConnections", demand + margin)
    if not 512 <= quota <= available or not 128 <= shared <= quota * 2 // 5:
        raise ValueError("PostgreSQL: memoria insufficiente o shared_buffers fuori quota")
    if not demand + 8 <= maximum <= ceiling:
        raise ValueError("PostgreSQL: connessioni dei servizi, riserva o memoria incompatibili")
    values = dict(memoryMiB=quota, sharedBuffersMiB=shared, maxConnections=maximum)
    reasons = dict(memoryMiB="Un quarto della RAM, entro il residuo e il limite del contenitore",
                   sharedBuffersMiB="Un quarto della quota PostgreSQL, fino a 16 GiB",
                   maxConnections=f"{demand} connessioni dei servizi più {margin} di riserva (2 per CPU, minimo 8, entro RAM e PID)")
    reasons.update(dict.fromkeys(pins, "Impostato dall'installatore"))
    return dict(memoryMiB=memory, cpus=cpus, limitMiB=limit, reservedMiB=reserved,
                connections=CONNECTIONS.copy(), values=values, reasons=reasons, settings=settings(values))


def settings(values):
    quota = values["memoryMiB"]
    shared = values["sharedBuffersMiB"]
    maximum = values["maxConnections"]
    # Leave room for hash_mem_multiplier=2 and three parallel participants
    # sharing the 256 MiB /dev/shm allocated by protections.host.
    work = max(1, min(32, quota // (maximum * 4)))
    wal = min(16384, max(1024, shared * 8))
    return dict(shared_buffers=f"{shared}MB", max_connections=str(maximum),
                work_mem=f"{work}MB", maintenance_work_mem=f"{min(1024, quota // 12)}MB",
                effective_cache_size=f"{quota * 3 // 4}MB", wal_buffers=f"{min(64, max(16, shared // 16))}MB",
                max_wal_size=f"{wal}MB", min_wal_size=f"{wal // 8}MB",
                checkpoint_timeout="900s", jit="off", wal_compression="pglz")


def validate(profile):
    if profile.get("sourceCid") is not None or not profile.get("databaseRoles"):
        return
    clients = set(profile["databaseRoles"]) | set(profile.get("evidenceRoles", {}).values())
    require(clients <= CONNECTIONS.keys() and
            sum(CONNECTIONS[name] for name in clients) + 8 <= profile["maxConnections"],
            "POSTGRES_CONNECTION_BUDGET")
    require(512 <= profile["memoryMiB"] and 128 <= profile["sharedBuffersMiB"] <= profile["memoryMiB"] * 2 // 5
            and profile["maxConnections"] <= min(500, profile["memoryMiB"] // 4), "POSTGRES_MEMORY_BUDGET")


def preview(pins, *, floor=512):
    """Minimum viable projection for offline JAR validation, never probe the build host."""
    if not isinstance(pins, dict) or not all(type(v) is int and v > 0 for v in pins.values()):
        raise ValueError("Profilo PostgreSQL non valido")
    if pins.get("memoryMiB", floor) < floor:
        raise ValueError("PostgreSQL: memoria inferiore al minimo del profilo")
    minimum = max(floor, pins.get("memoryMiB", 0), 4 * pins.get("sharedBuffersMiB", 0),
                  4 * pins.get("maxConnections", 0))
    return plan(4 * minimum, 1, pins=pins)["values"]
