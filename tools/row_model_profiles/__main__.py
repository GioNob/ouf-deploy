"""Check exported synthetic evidence offline. Never launch services or print inputs."""

import argparse
import json
from pathlib import Path
import zipfile

from . import H, fields, load, require
from .exchange import candidate, installation
from .measurements import report
from .periodic import check_static
from .periodic_evidence import c8, compare_bench
from .periodic_vertical import compare_indexes, delete_receipt, driver
from .vectors import DIRECTORY, verify
from .profile import (PROFILE, control, csv_before_page, flyway, gateway, packaged,
                      parameters, recovery, render)
from .release import jump, plan, protected, rotation
from .selection import catalog, project


def reference(folder):
    pins = load(folder / "impronte.json")
    files = {f.relative_to(folder).as_posix() for f in folder.rglob("*.json")
             if f != folder / "impronte.json"}
    require(len(pins) == 51 and files == pins.keys()
            and all(H(load(folder / f)) == pin for f, pin in pins.items()), "REFERENCE_DRIFT")


def integrated(folder, approval_hash, vectors=DIRECTORY):
    verify(vectors)

    def read(name):
        return load(folder / (name + ".json"))

    approved = read("approved")
    require(H(approved) == approval_hash, "APPROVAL_DRIFT")
    fields(approved, "planHash profileHash a2 refs existing publicManifestHash edges created bound "
           "catalog candidateHash checksums observedAt selectionHash parametersHash qualificationHash ownerPins")
    actual = read("observed")
    fields(actual, "events order bindings switches gateway delta bundle parameters")
    require(approved["planHash"] == H(plan()) and approved["profileHash"] == H(load(PROFILE)),
            "PLAN_PIN")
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
    fields(qualification, "off dual signed exchange")
    for mode, evidence in qualification.items():
        settings = {"off": {}, "dual": {"OUF_GATEWAY_INCLUDE_ROW_MODEL_V2": "true"},
                    "exchange": {"OUF_GATEWAY_INCLUDE_ROW_MODEL_V2": "true",
                                 "OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE": "true"},
                    "signed": {"OUF_GATEWAY_INCLUDE_ROW_MODEL": "true"}}[mode]
        gateway(settings, mode == "signed", evidence, approved["publicManifestHash"])
    config = load(PROFILE)
    keys = ("routes", "gateway.rowModel.catalogMethod", "catalogBodyBytes", "limits")
    require(H(read("gateway-routes")) == H({k: config[k] for k in keys}), "ROUTES")

    evidence = read("qualification")
    require(H(evidence) == approved["qualificationHash"], "QUALIFICATION_PIN")
    require(evidence, "QUALIFICATION_REQUIRED")
    fields(evidence, "routes identities origin recovery trustedOrigin udpReplicas flyway semanticReplicas csv "
           "rotation packageHash")
    scope = frozen["mapping"]["scope"]
    control(evidence["routes"], evidence["identities"], actual["parameters"], scope["tenant"],
            scope["sourceId"], evidence["origin"])
    recovery(evidence["recovery"], evidence["trustedOrigin"])
    flyway(evidence["flyway"], evidence["udpReplicas"])
    refs = approved["refs"]
    version = refs["semantic"]["csvKeyVersion"]
    csv_before_page(evidence["csv"], evidence["semanticReplicas"], version, refs["gateway"]["startKeyVersion"])
    rotation(evidence["rotation"]["previous"], version, evidence["rotation"]["steps"])
    package = read("exchange-bundle")
    require(H(package) == evidence["packageHash"], "PACKAGING")
    packaged(package, load(vectors / "row-model-exchange.json")["channels"])
    receipts = read("receipts")
    installation(frozen, receipts, approved["ownerPins"], approved["observedAt"])
    for reader, module in (("UDP", "udp"), ("INGESTION_RUNTIME", "ingestion")):
        require(receipts[reader]["imageDigest"] == approved["edges"][module]["candidate"], "IMAGE_PIN")
    protected(approved["a2"], actual["events"], folder / "a2.zip")
    order = plan()["forward"]
    require(actual["order"] == order and set(order) == approved["edges"].keys(), "ORDER")
    for module in order:
        jump(module, approved["edges"][module], read(module + "-ci"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = ["reference", "integrated", "load", "vectors", "periodic-static",
             "periodic-c8", "periodic-bench", "periodic-driver", "periodic-v"]
    parser.add_argument("mode", choices=modes)
    parser.add_argument("path", type=Path, nargs="?")
    parser.add_argument("--approval-hash")
    parser.add_argument("--bench-hash")
    parser.add_argument("--vectors", type=Path, default=DIRECTORY)
    args = parser.parse_args()
    if args.path is None and args.mode not in ("periodic-c8", "periodic-driver"):
        parser.error("this mode requires a path")
    try:
        if args.mode == "vectors":
            verify(args.path)
            print("4 H OK / SHAPE ONLY")
        elif args.mode == "load":
            print(json.dumps(report(load(args.path))))
        elif args.mode == "reference":
            reference(args.path)
            print("51 H OK")
        elif args.mode == "periodic-c8":
            summary = c8() if args.path is None else c8(args.path)
            print(json.dumps(dict(summary, kind="synthetic-c8")))
        elif args.mode == "periodic-driver":
            print(json.dumps(driver()))
        elif args.mode == "periodic-v":
            comparison = load(args.path)
            fields(comparison, "rebuilt snapshot deleteBeta")
            compare_indexes(comparison["rebuilt"], comparison["snapshot"])
            delete_receipt(comparison["deleteBeta"])
            print("C7 INDEX MATCH / V HELD")
        elif args.mode in ("periodic-static", "periodic-bench"):
            approved = load(args.path / "inventory.json")
            observed = load(args.path / "observed.json")
            enabled = check_static(approved, args.approval_hash, observed)
            if args.mode == "periodic-static":
                print("CANDIDATE STATIC MATCH / NO APPLY" if enabled else "OFF PROFILE MATCH / NO APPLY")
            else:
                require(enabled, "PERIODIC_BENCH_SWITCHES")
                summary = compare_bench(args.path, approved, args.approval_hash, args.bench_hash,
                                        observed["parameters"])
                print(json.dumps(summary))
        else:
            integrated(args.path, args.approval_hash, args.vectors)
            print("OFFLINE MATCH / NO APPLY")
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            RuntimeError, zipfile.BadZipFile) as exc:
        if args.mode.startswith("periodic"):
            error = str(exc)
            if isinstance(exc, ValueError) and error.startswith("PERIODIC_") and error.isidentifier():
                raise SystemExit("HELD / " + error) from None
            raise SystemExit("HELD / INVALID OR INCOMPLETE PERIODIC INPUT") from None
        if str(exc) == "QUALIFICATION_REQUIRED":
            raise SystemExit("HELD / QUALIFICATION_REQUIRED") from None
        raise SystemExit("HELD / INVALID OR INCOMPLETE INPUT") from None


if __name__ == "__main__":
    main()
