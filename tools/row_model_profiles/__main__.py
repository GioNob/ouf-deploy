"""Check exported synthetic evidence offline. Never launch services or print inputs."""

import argparse
import json
from pathlib import Path
import zipfile

from . import H, canonical, fields, load, require
from .exchange import candidate, installation
from .measurements import report
from .vectors import DIRECTORY, PINS, verify
from .profile import (PROFILE, control, csv_before_page, flyway, gateway, packaged,
                      open_data, parameters, recovery, render, visibility)
from .release import jump, plan, protected, rotation
from .selection import catalog, project
from .visibility import UDP, Refused, problems, refuse, sends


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
    planned_open_data = open_data(approved)
    fields(approved, "planHash profileHash a2 refs existing publicManifestHash edges created bound "
           "catalog candidateHash checksums observedAt selectionHash parametersHash visibilityHash "
           "qualificationHash ownerPins" + (" openData" if planned_open_data else "")
           + (" releaseStep" if "releaseStep" in approved else ""))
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
    visibility(effective, actual["parameters"])
    # The dossier installs everything off. These are the settings planned after the activation.
    planned = read("visibility")
    require(H(planned) == approved["visibilityHash"], "PARAMETER_DRIFT")
    refuse(problems(planned, read("exchange-bundle") if planned.get(UDP) == "true" else None))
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
            scope["sourceId"], evidence["origin"], visibility=sends(planned))
    recovery(evidence["recovery"], evidence["trustedOrigin"])
    flyway(evidence["flyway"], evidence["udpReplicas"])
    refs = approved["refs"]
    version = refs["semantic"]["csvKeyVersion"]
    csv_before_page(evidence["csv"], evidence["semanticReplicas"], version, refs["gateway"]["startKeyVersion"])
    rotation(evidence["rotation"]["previous"], version, evidence["rotation"]["steps"])
    package = read("exchange-bundle")
    require(H(package) == evidence["packageHash"], "PACKAGING")
    packaged(package, load(vectors / "row-model-exchange.json")["channels"],
             open_data=planned_open_data.get("openData"))
    receipts = read("receipts")
    installation(frozen, receipts, approved["ownerPins"], approved["observedAt"])
    for reader, module in (("UDP", "udp"), ("INGESTION_RUNTIME", "ingestion")):
        require(receipts[reader]["imageDigest"] == approved["edges"][module]["candidate"], "IMAGE_PIN")
    protected(approved["a2"], actual["events"], folder / "a2.zip")
    order = plan()["forward"]
    require(actual["order"] == order and set(order) == approved["edges"].keys(), "ORDER")
    for module in order:
        jump(module, approved["edges"][module], read(module + "-ci"))
    if "releaseStep" in approved:
        return release_receipt(approved["releaseStep"], order, approval_hash, actual["parameters"] | planned,
                               planned_open_data.get("openData"))


def release_receipt(step, order, approval, settings, open_data):
    """Project only values covered by the completed checks, without reopening input files."""
    from tools.module_release import dossier
    from .selection import instant

    fields(step, "module step expiresAt")
    module = step["module"]
    edge = "onboarding-authorization" if module == "onboarding" else module
    require(type(step["step"]) is int and edge in order and step["step"] == order.index(edge) + 1,
            "RELEASE_STEP")
    instant(step["expiresAt"])
    expected = {k: v for k, v in settings.items() if dossier.owner(k) == module}
    if open_data:
        from tools.site_profile.projections import _open_data_projection

        def project(name, value):
            if isinstance(value, dict):
                for child, item in value.items():
                    project(name + "." + child, item)
            elif dossier.owner(name) == module:
                expected[name] = str(value).lower() if type(value) is bool else str(value)

        for name, value in _open_data_projection(open_data)["bindings"].items():
            project(name, value)
    require(module in dossier.PARAMETERS and expected, "RELEASE_MODULE")
    return dict(step, schema=dossier.SCHEMA, approvalHash=approval, expected=expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["reference", "integrated", "load", "vectors", "visibility", "open-data"])
    parser.add_argument("path", type=Path)
    parser.add_argument("--approval-hash")
    parser.add_argument("--receipt", type=Path, help="New private file for the approved release step")
    parser.add_argument("--bundle", type=Path, help="Gateway bundle.json, with visibility on in UDP")
    parser.add_argument("--vectors", type=Path, default=DIRECTORY)
    args = parser.parse_args()
    if args.receipt and args.mode != "integrated":
        parser.error("--receipt requires integrated")
    try:
        if args.mode == "vectors":
            verify(args.path)
            print(f"{len(PINS)} H OK / SHAPE ONLY")
        elif args.mode == "open-data":
            installation = load(args.path)
            fields(installation, "openData")
            open_data(installation)
            print("SETTINGS OK / NO APPLY")
        elif args.mode == "visibility":
            refuse(problems(load(args.path), load(args.bundle) if args.bundle else None))
            print("SETTINGS OK / NO APPLY")
        elif args.mode == "load":
            print(json.dumps(report(load(args.path))))
        elif args.mode == "reference":
            reference(args.path)
            print("51 H OK")
        else:
            receipt = integrated(args.path, args.approval_hash, args.vectors)
            if args.receipt:
                import os
                require(receipt, "RELEASE_STEP")
                with open(args.receipt, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                    stream.write(canonical(receipt))
            print("OFFLINE MATCH / NO APPLY")
    except Refused as exc:
        raise SystemExit("\n".join("HELD / " + line for line in exc.args)) from None
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError,
            RuntimeError, zipfile.BadZipFile) as exc:
        if str(exc) == "QUALIFICATION_REQUIRED":
            raise SystemExit("HELD / QUALIFICATION_REQUIRED") from None
        raise SystemExit("HELD / INVALID OR INCOMPLETE INPUT") from None


if __name__ == "__main__":
    main()
