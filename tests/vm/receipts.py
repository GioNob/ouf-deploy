"""Host-side protocol and qualification report (standard library only)."""
import json
from pathlib import Path
import re
import sys
from uuid import UUID


MOUNTPOINTS = "g3/adapter-switch-mountpoints"
SEMANTIC_T2 = "g3/adapter-switch-semantic-t2"
D042_CASES = {MOUNTPOINTS, SEMANTIC_T2}
SITE_ENGINE_CASES = D042_CASES | {
    "g3/governed-stop", "g3/active-reboot", "g3/same-boot-replacement",
    "g3/window-live-lifecycle",
}


def requires_site_engine(scenario):
    return scenario in SITE_ENGINE_CASES or (
        scenario == "g3/window-reboot" or scenario.startswith("g3/window-reboot-")
    )


def engine_observation(boot_id):
    return {"bootId": boot_id, "dockerVersion": "29.8.1", "dockerCommit": "464cd50",
            "systemContainerdVersion": "2.3.5"}


def contract(scenario):
    if not re.fullmatch(r"[a-z0-9_-]+/[a-z0-9_-]+", scenario):
        raise ValueError("expected suite/case")
    suite, case = scenario.split("/")
    directory = Path(__file__).resolve().parent / suite
    spec = json.loads((directory / "scenario.json").read_text())
    if spec["cases"].get(case) not in ("clean", "reset", "same-boot"):
        raise ValueError("unknown case or reboot mode")
    if case in spec.get("pending", {}):
        raise ValueError(f"{scenario}: requires {spec['pending'][case]}")
    return directory, spec | spec.get("caseReceipts", {}).get(case, {})


def boot_id(value):
    if not isinstance(value, str) or str(UUID(value)) != value or UUID(value).version != 4:
        raise ValueError("expected a canonical kernel boot UUID")
    return value


def receipt(path, phase, scenario, spec):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or (data.get("phase"), data.get("scenario")) != (phase, scenario):
        raise ValueError(f"{phase}: receipt belongs to a different phase or case")
    boot_id(data.get("bootId"))
    versions = data.get("versions")
    required = ("kernel", "systemd", "docker", "nft", "python")
    if not isinstance(versions, dict) or any(
        not isinstance(versions.get(k), str) or not versions[k].strip() for k in required
    ):
        raise ValueError(f"{phase}: missing versions")
    checks = data.get("checks")
    if (not isinstance(checks, dict) or not checks or set(checks) != set(spec[phase])
            or any(type(v) is not bool for v in checks.values())):
        raise ValueError(f"{phase}: incomplete or invalid checks")
    return data


def evaluate(pre, post, ssh_boots, ssh_state=None, *, observe=False, same_boot=False):
    checks = {f"{p['phase']}/{k}": v for p in (pre, post) for k, v in p["checks"].items()}
    checks["A4-VM-BOOT"] = (pre["bootId"] == post["bootId"]) == same_boot
    checks["A4-VM-SSH"] = ssh_boots == {"pre": pre["bootId"], "post": post["bootId"]}
    if observe:
        expected = {"pre": pre.get("observation"), "boot": post.get("bootObservation"),
                    "post": post.get("observation")}
        checks["A3-VM-SSH-STATE"] = (
            isinstance(ssh_boots, dict)
            and all(isinstance(value, dict) and value.get("bootId") == ssh_boots.get(
                phase if phase != "boot" else "post") for phase, value in expected.items())
            and json.dumps(expected, sort_keys=True) == json.dumps(ssh_state, sort_keys=True)
        )
    return {"preBootId": pre["bootId"], "postBootId": post["bootId"], "checks": checks,
            "passed": all(checks.values())}


def report(scenario, directory):
    directory.mkdir(parents=True, exist_ok=True)
    result = {"scenario": scenario, "passed": False}
    checks = {}
    try:
        _, spec = contract(scenario)
        result["reboot"] = spec["cases"][scenario.split("/")[1]]
        for phase in ("pre", "post"):
            for name in spec[phase]:
                checks[f"{phase}/{name}"] = None
        checks.update({"A4-VM-BOOT": None, "A4-VM-SSH": None})
        site_engine = requires_site_engine(scenario)
        if site_engine:
            checks["A4-VM-SITE-ENGINE"] = None
        observe = spec.get("observe", False)
        if observe:
            checks["A3-VM-SSH-STATE"] = None
        records = {}
        for phase in ("pre", "post"):
            record = receipt(directory / f"{phase}.json", phase, scenario, spec)
            records[phase] = record
            checks.update({f"{phase}/{k}": v for k, v in record["checks"].items()})
        ssh_boots = json.loads((directory / "ssh-boots.json").read_text())
        ssh_state = json.loads((directory / "ssh-state.json").read_text()) if observe else None
        if site_engine:
            checks["A4-VM-SITE-ENGINE"] = False
            observations = json.loads((directory / "site-engine.json").read_text())
            checks["A4-VM-SITE-ENGINE"] = observations == {
                "pre": engine_observation(records["pre"]["bootId"]),
                "boot": engine_observation(records["post"]["bootId"]),
            }
        result.update(evaluate(records["pre"], records["post"], ssh_boots, ssh_state, observe=observe,
                               same_boot=result["reboot"] == "same-boot"))
        if site_engine:
            result["checks"]["A4-VM-SITE-ENGINE"] = checks["A4-VM-SITE-ENGINE"]
            result["passed"] = all(result["checks"].values())
    except (ValueError, OSError) as exc:
        result["error"] = str(exc)
        result["checks"] = checks
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"### {scenario}\n\n| Controllo | Esito |\n|---|---|")
    for check, passed in result.get("checks", {}).items():
        label = {True: "PASS", False: "FAIL", None: "MANCANTE"}[passed]
        print(f"| {check} | {label} |")
    print(f"| **Caso** | **{'PASS' if result['passed'] else 'FAIL'}** |")
    if "error" in result:
        print("\nRicevute incomplete o invalide. Vedere `result.json` e il log del job.")
    return result["passed"]


if __name__ == "__main__":
    sys.exit(0 if report(sys.argv[1], Path(sys.argv[2])) else 1)
