"""Reduce MCP 33 rowload.Trace without aggregating percentiles or host clocks."""
from collections import Counter

from . import ROOT, fields, identifier, load, require


def percentile(values):
    return sorted(values)[(99 * len(values) - 1) // 100] / 1e6 if values else None


def natural(value):
    return type(value) is int and value >= 0


def report(samples):
    config = load(ROOT / "profiles/row-model/load.json")
    require(set(samples) == set(config["runs"]), "RUNS")
    results, baseline = {}, None
    for run in config["runs"]:
        data = samples[run]
        fields(data, "profile samples controls observations")
        p, controls, obs = data["profile"], data["controls"], data["observations"]
        fields(p, "run scope version processes users fields seed rttMs jitterMs warmup durationNs "
               "warmupNs drainNs restart database")
        fields(controls, "hardwareRef databaseSnapshotRef pollMs dbCapacityBytes")
        fields(obs, "queuePeak drainQueue restartNs dbUsedBytes poolCapacity poolPeak contentionTimeouts otherRequestsOk acks authorized")
        require(identifier(p["run"]) and p["version"] == run[:2] and p["scope"] in ("local", "composed")
                and identifier(p["database"]) and identifier(p["restart"])
                and all(natural(p[k]) for k in ("rttMs", "jitterMs", "warmup", "warmupNs", "durationNs", "drainNs"))
                and p["durationNs"] > 0 and p["durationNs"] >= p["drainNs"] and p["rttMs"] > 0
                and (p["processes"], p["users"], p["fields"], p["seed"]) ==
                (config["processes"], config["concurrentUsers"], config["fields"], config["seed"]), "LOAD_PROFILE")
        require(identifier(controls["hardwareRef"]) and identifier(controls["databaseSnapshotRef"])
                and natural(controls["pollMs"]) and controls["pollMs"] > 0
                and all(natural(obs[k]) for k in ("queuePeak", "drainQueue"))
                and obs["drainQueue"] <= obs["queuePeak"], "CONTROLS")
        if p["scope"] == "composed":
            require(p["database"] != "memory" and p["restart"] != "not measured"
                    and natural(obs["restartNs"]) and obs["restartNs"] > 0
                    and natural(controls["dbCapacityBytes"]) and natural(obs["dbUsedBytes"])
                    and 0 < obs["dbUsedBytes"] <= controls["dbCapacityBytes"]
                    and all(natural(obs[k]) for k in ("poolCapacity", "poolPeak", "contentionTimeouts", "otherRequestsOk"))
                    and 0 < obs["poolPeak"] <= obs["poolCapacity"], "DB_CAPACITY")
        compare = [controls, obs["poolCapacity"], *(p[k] for k in ("scope", "database", "rttMs", "jitterMs", "warmup"))]
        require(baseline in (None, compare), "LOAD_CONTROLS")
        baseline = compare
        result = {k: obs[k] for k in obs if k not in ("acks", "authorized")}
        result.update(scope=p["scope"], durationNs=p["durationNs"], drainNs=p["drainNs"], controls=controls)
        results[run] = result
        groups = {name: [] for name in config["metrics"]}
        require(type(obs["acks"]) is dict and type(obs["authorized"]) is list, "OBSERVATIONS")
        acks, authorized = dict(obs["acks"]), set(obs["authorized"])
        require(len(authorized) == len(obs["authorized"]), "DUPLICATE_READ")
        seen, receipts = set(), set()
        require(type(data["samples"]) is list and data["samples"], "EMPTY_TRACE")
        for row in data["samples"]:
            fields(row, "process class sequence outcome" + (" elapsedNs" if "elapsedNs" in row else "")
                   + (" pollNs" if "pollNs" in row else ""))
            process, seq, kind = row["process"], row["sequence"], row["class"]
            ns, outcome = row.get("elapsedNs"), row["outcome"]
            key = (process, seq, kind)
            require(natural(process) and 1 <= process <= p["processes"] and natural(seq) and key not in seen
                    and outcome in config["outcomes"] and (ns is None or natural(ns) and ns <= p["durationNs"])
                    and (outcome != "expectedInvisible" or kind == "visibility")
                    and ("pollNs" not in row or kind == "visibility" and natural(row["pollNs"])
                         and ns is not None and row["pollNs"] <= ns), "SAMPLE")
            seen.add(key)
            ref = f"{process}/{seq}"
            if kind == "ack":
                item = acks.pop(ref, None)
                require(item and item["recipient"] in ("ONBOARDING", "UDP"), "ACK_TARGET")
                kind += "-" + item["recipient"]
                if outcome == "ok":
                    receipt = identifier(item["receiptRef"])
                    require(item["durable"] is True and receipt not in receipts, "DUPLICATE_ACK")
                    receipts.add(receipt)
            if kind == "visibility" and outcome == "ok":
                require(ref in authorized, "UNAUTHORIZED_READ")
                authorized.remove(ref)
            require(kind in groups, "METRIC")
            groups[kind].append(row)
        require(not acks and not authorized, "ORPHAN_OBSERVATION")
        for kind, rows in groups.items():
            complete = [r for r in rows if r["outcome"] == "ok" and r.get("elapsedNs")
                        and (kind != "visibility" or "pollNs" in r)]
            counts = Counter(r["outcome"] for r in rows)
            counts["incomplete"] += counts["ok"] - len(complete)
            counts["ok"] = len(complete)
            result[kind] = dict(counts=counts, missingProcesses=p["processes"] - len({r["process"] for r in rows}),
                                completedPerSecond=len(complete)*1e9/p["durationNs"],
                                p99ms=percentile([r["elapsedNs"] for r in complete]))
            if kind == "visibility":
                result[kind]["pollP99ms"] = percentile([r["pollNs"] for r in complete])
    return results
