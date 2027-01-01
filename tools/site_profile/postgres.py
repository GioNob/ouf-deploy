"""Complete the A5 sizing plan on the target, before binding the instance digest."""
import os
from pathlib import Path

from tools.module_release import pg_capacity
from . import evidence, minima, recovery


def resources():
    ram = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    cpus = len(os.sched_getaffinity(0))
    # Unified hierarchy on Debian 13, including inherited restrictions.
    root = Path("/sys/fs/cgroup")
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::/"):
            folder = root / line[4:]
            while folder.is_relative_to(root):
                for kind in ("memory", "cpu"):
                    path = folder / (kind+".max")
                    if path.exists():
                        value, *rest = path.read_text().split()
                        if value != "max":
                            if kind == "memory":
                                ram = min(ram, int(value))
                            else:
                                cpus = min(cpus, max(1, int(value) // int(rest[0])))
                folder = folder.parent
    return ram >> 20, cpus


def preview(pins):
    return pg_capacity.preview(pins, floor=minima.LIMITS["postgres"][0])


def target(site, pins):
    cfg = recovery.DEFAULTS | site["recovery"]
    used = sum(cfg[k] for k in recovery.DEFAULTS) + minima.catalog_mib(site)
    used += sum(cfg[k]["memoryMiB"] for k in ("etcd", "caddy") if k in cfg)
    used += sum(row["memoryMiB"] for row in site["modules"].values())
    used += sum(row["memoryMiB"] for row in evidence.profiles(site).values())
    used += site["access"]["storage"]["memoryBytes"] >> 20
    if "memoryMiB" not in pins:  # A resumed or declared quota is already decided.
        used += minima.SLACK
    plan = pg_capacity.plan(*resources(), reserved=used, pins=pins)
    if plan["values"]["memoryMiB"] < minima.LIMITS["postgres"][0]:
        raise ValueError("PostgreSQL: memoria insufficiente per la prima installazione")
    return plan
