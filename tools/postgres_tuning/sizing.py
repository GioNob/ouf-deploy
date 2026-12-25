"""Pure sizing rules. Every derived value carries the reason shown to the operator."""
import re

KIB, MIB, GIB = 1024, 1024 ** 2, 1024 ** 3
SIZE_UNITS = {"B": 1, "kB": KIB, "8kB": 8 * KIB, "MB": MIB, "GB": GIB, "TB": 1024 * GIB}
TIME_UNITS = {"ms": 1, "s": 1000, "min": 60_000, "h": 3_600_000}
KINDS = {
    "shared_buffers": "size", "effective_cache_size": "size", "wal_buffers": "size",
    "max_wal_size": "size", "min_wal_size": "size", "work_mem": "size",
    "maintenance_work_mem": "size", "checkpoint_timeout": "time", "random_page_cost": "real",
    "wal_compression": "word", "jit": "word",
}
SHARED_PERCENT = 25
MIN_VERSION = 150000  # First major with lz4 for full-page images.


def parse(name, text):
    """Canonical comparable value of the notation accepted in the profile."""
    kind = KINDS[name]
    if kind in ("size", "time"):
        units = SIZE_UNITS if kind == "size" else TIME_UNITS
        match = re.fullmatch(r"([1-9][0-9]{0,9})([a-zA-Z]+)", text)
        if not match or match[2] not in units:
            raise ValueError(name)
        return int(match[1]) * units[match[2]]
    if kind == "real":
        if not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6})?", text):
            raise ValueError(name)
        return float(text)
    if not re.fullmatch(r"[a-z][a-z0-9]{0,15}", text):
        raise ValueError(name)
    return text


def observed(name, setting, unit):
    """Canonical value of a pg_settings row."""
    kind = KINDS[name]
    if kind == "size":
        return int(setting) * SIZE_UNITS[unit]
    if kind == "time":
        return int(setting) * TIME_UNITS[unit]
    return float(setting) if kind == "real" else setting


def limits(name, unit, low, high):
    """Step and range accepted by the server, in canonical values. A real number has no step."""
    if KINDS[name] == "real":
        return [None, float(low), float(high)]
    step = (SIZE_UNITS if KINDS[name] == "size" else TIME_UNITS)[unit]
    return [step, int(low) * step, int(high) * step]


def show(name, value):
    kind = KINDS[name]
    if kind in ("size", "time"):
        units = SIZE_UNITS if kind == "size" else TIME_UNITS
        for unit, factor in sorted(units.items(), key=lambda row: -row[1]):
            if unit != "8kB" and value and value % factor == 0:
                return f"{value // factor}{unit}"
        return f"{value}B" if kind == "size" else f"{value}ms"
    return f"{value:g}" if kind == "real" else value


def clamp(value, low, high):
    return max(low, min(high, value))


def power(value):
    """Largest power of two not above value, in whole MiB."""
    return MIB << max(0, (value // MIB).bit_length() - 1)


def nearest(value, step):
    return (value + step // 2) // step * step


def memory_base(facts):
    return min(facts["memoryTotal"], facts["memoryLimit"] or facts["memoryTotal"])


def sessions(facts):
    return min(facts["maxConnections"], 2 * facts["cpus"])


def memory_need(values, facts):
    """Growth of the shared area plus the memory of the sessions that can be busy together."""
    growth = max(0, values["shared_buffers"] - facts["current"]["shared_buffers"])
    busy = sessions(facts) * values["work_mem"] * facts["hashMemMultiplier"]
    return int(growth + busy + facts["autovacuumWorkers"] * values["maintenance_work_mem"])


def shm_cap(facts):
    """Parallel hashes allocate their work memory in /dev/shm, which Docker limits per container."""
    if facts["dynamicSharedMemory"] != "posix":
        return None
    return int(facts["shm"] / (facts["hashMemMultiplier"] * (facts["gatherWorkers"] + 1)))


def wal_room(facts, policy):
    return facts["walDiskFree"] + facts["walBytes"] - policy["minFreeDisk"]


def candidate(budget, facts, policy, pins):
    text = {}
    mib = budget // MIB
    base = f"quota di memoria per PostgreSQL {mib} MiB"
    raw = budget // 4
    shared = clamp(nearest(raw, 256 * MIB) if raw >= 768 * MIB else nearest(raw, 64 * MIB),
                   128 * MIB, 16 * GIB)
    shared = pins.get("shared_buffers", shared)  # Dependent values follow a pinned one.
    text["shared_buffers"] = f"un quarto della {base}, fra 128MB e 16GB"
    cache = clamp(nearest(min(budget, memory_base(facts) * 3 // 4), 128 * MIB), 128 * MIB, 1024 * GIB)
    text["effective_cache_size"] = (f"la {base}, al massimo tre quarti della macchina; "
                                    "e' una stima per le query, non riserva memoria")
    wal = clamp(nearest(8 * shared, GIB), GIB, 16 * GIB)
    room = max(0, wal_room(facts, policy))
    allowed = max(GIB, room // 5 // GIB * GIB)
    text["max_wal_size"] = "otto volte shared_buffers, fra 1GB e 16GB: meno salvataggi forzati"
    if wal > allowed:
        wal = allowed
        text["max_wal_size"] = f"limitato a un quinto dei {room // GIB} GiB utilizzabili sul disco del WAL"
    wal = pins.get("max_wal_size", wal)
    low = max(wal // 8, 128 * MIB, 2 * facts["walSegment"])
    text["min_wal_size"] = "un ottavo di max_wal_size: riusa i file di WAL gia' creati"
    work = clamp(power(max(MIB, budget // (2 * facts["maxConnections"]))), 4 * MIB, 64 * MIB)
    text["work_mem"] = (f"{base} divisa per il doppio delle {facts['maxConnections']} connessioni, "
                        "fra 4MB e 64MB")
    cap = shm_cap(facts)
    if cap is not None and work > cap:
        work = max(4 * MIB, power(max(MIB, cap)))
        text["work_mem"] = (f"limitato da /dev/shm del contenitore ({facts['shm'] // MIB} MiB), "
                            "usata dalle query parallele")
    maintenance = clamp(power(max(MIB, budget // 12)), 64 * MIB, GIB)
    text["maintenance_work_mem"] = f"un dodicesimo della {base}, fra 64MB e 1GB"
    buffers = clamp(power(shared // 16), 16 * MIB, 64 * MIB)
    text["wal_buffers"] = "un sedicesimo di shared_buffers, fra 16MB e 64MB"
    values = dict(shared_buffers=shared, effective_cache_size=cache, wal_buffers=buffers,
                  max_wal_size=wal, min_wal_size=low, work_mem=work, maintenance_work_mem=maintenance,
                  checkpoint_timeout=15 * 60_000, jit="off")
    text["checkpoint_timeout"] = "salvataggi periodici distanziati; dopo un guasto la ripresa puo' durare di piu'"
    text["jit"] = "le query di ouf sono brevi: compilarle costa piu' del guadagno"
    methods = facts["walCompressionMethods"]
    values["wal_compression"] = next(m for m in ("lz4", "pglz") if m in methods)
    text["wal_compression"] = ("lz4 disponibile: meno WAL a costo di CPU minimo" if "lz4" in methods
                               else "lz4 non compreso in questo PostgreSQL: si usa pglz")
    if facts["storage"] == "ssd":
        values["random_page_cost"] = 1.1
        text["random_page_cost"] = "disco a stato solido: letture sparse quasi al costo di quelle in sequenza"
    else:
        values["random_page_cost"] = facts["current"]["random_page_cost"]
        text["random_page_cost"] = ("disco rotante: resta il valore attuale" if facts["storage"] == "hdd" else
                                    "tipo di disco non riconosciuto: resta il valore attuale (dichiararlo in storage)")
    return values, text


def check(values, facts, policy):
    """Hard limits, evaluated both on the proposal and again right before each change."""
    problems = []
    for name, (step, low, high) in facts.get("limits", {}).items():
        # PostgreSQL would round these values silently: the running ones would never match the plan.
        if values[name] % step if step else float(show(name, values[name])) != values[name]:
            problems.append("SETTING_NOT_REPRESENTABLE:" + name)
        elif not low <= values[name] <= high:
            problems.append("SETTING_OUT_OF_RANGE:" + name)
    total = memory_base(facts)
    if values["shared_buffers"] > total * 2 // 5:
        problems.append("SHARED_BUFFERS_TOO_LARGE")
    if memory_need(values, facts) > min(facts["memoryAvailable"], total) - policy["minFreeMemory"]:
        problems.append("MEMORY_INSUFFICIENT")
    if wal_room(facts, policy) < 2 * values["max_wal_size"]:
        problems.append("DISK_INSUFFICIENT")
    if values["min_wal_size"] < 2 * facts["walSegment"] or values["min_wal_size"] > values["max_wal_size"]:
        problems.append("MIN_WAL_SIZE_INVALID")
    if values["wal_compression"] not in facts["walCompressionMethods"]:
        problems.append("WAL_COMPRESSION_UNAVAILABLE")
    return problems


def propose(facts, policy, pins):
    """Return values, reasons, problems and warnings. Pins always win and are checked, never adjusted."""
    pins = {name: parse(name, value) for name, value in pins.items()}
    total = memory_base(facts)
    percent = policy["percent"]
    budget = start = total * percent // 100
    while True:
        values, reasons = candidate(budget, facts, policy, pins)
        values.update(pins)
        if "MEMORY_INSUFFICIENT" not in check(values, facts, policy) or budget <= 512 * MIB:
            break
        budget = budget * 9 // 10
    if budget < start:
        for name in ("shared_buffers", "effective_cache_size", "work_mem", "maintenance_work_mem"):
            reasons[name] += f"; quota ridotta da {start // MIB} MiB per la memoria libera adesso"
    reasons.update(dict.fromkeys(pins, "fissato nel profilo"))
    warnings = []
    cap = shm_cap(facts)
    if cap is not None and values["work_mem"] > cap:
        warnings.append("WORK_MEM_ABOVE_SHM")
    return values, reasons, check(values, facts, policy), warnings
