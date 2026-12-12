"""Check exported synthetic evidence offline. Never launch services or print inputs."""

import argparse
from collections import Counter
import json
from pathlib import Path
import zipfile

from . import H, ROOT, fields, identifier, load, require
from .exchange import candidate
from .profile import PROFILE, gateway, parameters, render
from .release import jump, plan, protected
from .selection import catalog, project


def reference(folder):
    pins = load(folder / "impronte.json")
    files = {f.relative_to(folder).as_posix() for f in folder.rglob("*.json")
             if f != folder / "impronte.json"}
    require(len(pins) == 51 and files == pins.keys()
            and all(H(load(folder / f)) == pin for f, pin in pins.items()), "REFERENCE_DRIFT")


def integrated(folder, approval_hash):
    def read(name):
        return load(folder / (name + ".json"))

    approved = read("approved")
    require(H(approved) == approval_hash, "APPROVAL_DRIFT")
    fields(approved, "planHash profileHash a2 refs existing publicManifestHash edges created bound "
           "catalog candidateHash checksums observedAt selectionHash parametersHash")
    actual = read("observed")
    fields(actual, "events order bindings switches gateway delta bundle parameters")
    require(approved["planHash"] == H(plan()) and approved["profileHash"] == H(load(PROFILE)),
            "PLAN_PIN")
    protected(approved["a2"], actual["events"], folder / "a2.zip")
    order = plan()["forward"]
    require(actual["order"] == order and set(order) == approved["edges"].keys(), "ORDER")
    for module in order:
        jump(module, approved["edges"][module], read(module + "-ci"))
    delta = render(load(PROFILE), actual["bindings"], approved["refs"],
                   approved["existing"], actual["switches"])
    require(delta == actual["delta"], "RENDER")
    effective = approved["existing"] | actual["switches"]
    require(actual["gateway"] == {k: effective[k] for k in load(PROFILE)["bindings"]["gateway"].values()
                                  if k in effective}, "GATEWAY_SWITCHES")
    gateway(actual["gateway"], load(PROFILE)["analysisBatchStart"], actual["bundle"],
            approved["publicManifestHash"])
    view = read("semantic-view")
    pin = catalog(read("manifest"), read("release"), view, approved["catalog"])
    approval32 = read("approval32")
    require(H(approval32) == approved["selectionHash"]
            and H(actual["parameters"]) == approved["parametersHash"], "PARAMETER_DRIFT")
    units = project(folder / "profiles.json", read("sources"), approval32, read("pairs"),
                    view, approved["created"], {tuple(k) for k in approved["bound"]})
    parameters(actual["parameters"], pin, units, approved["checksums"])
    frozen = read("candidate")
    require(frozen["evidence"]["manifest"] == read("manifest")
            and frozen["evidence"]["generation"] == view["generation"]
            and frozen["evidence"]["model"]["source"] in read("sources")
            and frozen["evidence"]["model"]["tenant"] == actual["parameters"]["OUF_SEM_ROW_MODEL_TENANT"],
            "PUBLICATION_DRIFT")
    candidate(frozen, read("runtime"), approved["candidateHash"], approved["observedAt"])
    qualification = read("gateway-qualification")
    fields(qualification, "off dual signed")
    for mode, evidence in qualification.items():
        settings = {"off": {}, "dual": {"OUF_GATEWAY_INCLUDE_ROW_MODEL_V2": "true"},
                    "signed": {"OUF_GATEWAY_INCLUDE_ROW_MODEL": "true"}}[mode]
        gateway(settings, mode == "signed", evidence, approved["publicManifestHash"])
    config = load(PROFILE)
    keys = ("routes", "gateway.rowModel.catalogMethod", "catalogBodyBytes", "limits")
    require(H(read("gateway-routes")) == H({k: config[k] for k in keys}), "ROUTES")


def report(samples):
    config = load(ROOT / "profiles/row-model/load.json")
    require(set(samples) == set(config["runs"]), "RUNS")
    results = {}
    controls = None
    for run, data in samples.items():
        fields(data, "controls samples drainMs queuePeak restartMs durationMs")
        require(data["controls"].keys() == set(config["controls"])
                and controls in (None, data["controls"]), "LOAD_CONTROLS")
        controls = data["controls"]
        results[run] = {k: data[k] for k in ("drainMs", "queuePeak", "restartMs", "durationMs")}
        require(all(type(v) is int and v >= 0 for v in results[run].values())
                and data["durationMs"] > 0, "LOAD_TIMES")
        seen = set()
        for row in data["samples"]:
            fields(row, "id metric outcome ms")
            key = (identifier(row["id"]), row["metric"])
            require(key not in seen and row["metric"] in config["metrics"]
                    and row["outcome"] in config["outcomes"] and type(row["ms"]) is int
                    and row["ms"] >= 0, "SAMPLE")
            seen.add(key)
        results[run]["completedPerSecond"] = (
            1000 * sum(r["outcome"] == "completed" for r in data["samples"]) / data["durationMs"])
        for metric in config["metrics"]:
            rows = [r for r in data["samples"] if r["metric"] == metric]
            times = sorted(r["ms"] for r in rows if r["outcome"] == "completed")
            n = len(times)
            results[run][metric] = dict(counts=Counter(r["outcome"] for r in rows),
                                        p99ms=times[(99*n-1)//100] if n else None)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["reference", "integrated", "load"])
    parser.add_argument("path", type=Path)
    parser.add_argument("--approval-hash")
    args = parser.parse_args()
    try:
        if args.mode == "load":
            print(json.dumps(report(load(args.path))))
        elif args.mode == "reference":
            reference(args.path)
            print("51 H OK")
        else:
            integrated(args.path, args.approval_hash)
            print("OFFLINE MATCH / NO APPLY")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            RuntimeError, zipfile.BadZipFile):
        raise SystemExit("HELD / INVALID OR INCOMPLETE INPUT") from None


if __name__ == "__main__":
    main()
