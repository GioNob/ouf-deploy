"""Read the native Docker bundle at the plain-runc edge used by D-115 G3."""
import os
from pathlib import Path
import runpy
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from adapter_switch_inputs import C, DELIVERY, I, INSTALL, WORK, WRAPPER, api, binary, write

PROBE = WORK / "runtime-probe.json"
PROBE_RECEIPT = WORK / "runtime-probe-result.json"


def selected_code():
    return I.wrapper_code_root(INSTALL, WRAPPER.read_bytes())


def receipt_path(code, cid, phase):
    return WORK / "native-runtime" / code.name / (cid + "." + phase + ".json")


def runtime_receipt(cid):
    return C.document(api.private(receipt_path(selected_code(), cid, "start")))


def bundle_binding(options, cid):
    bundle = Path(options.get("--bundle", options.get("-b"))).resolve(strict=True)
    api.need(bundle.name == cid, "VM_D042_NATIVE_BUNDLE_CID_DRIFT")
    root = Path(options["--root"]).resolve()
    config = bundle / "config.json"
    info = config.lstat()
    return config, {"containerId": cid, "bundle": str(bundle), "bundleParent": str(bundle.parent),
                    "runtimeRoot": str(root),
                    "ociFile": {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
                                "links": info.st_nlink, "bytes": info.st_size}}


def check_binding(runtime, cfg, raw, cid, config_path, observed):
    root, parent = Path(observed["runtimeRoot"]), Path(cfg["runtimeStateRoot"])
    api.need(root.is_relative_to(parent) and root != parent
             and observed["bundleParent"] in cfg["candidates"][cid]["bundleParents"],
             "VM_D042_NATIVE_RUNTIME_SCOPE_DRIFT")
    # Keep the actual v52 file-custody check on the Engine-created OCI file.
    oci = runtime["parse"](runtime["read"](config_path, private=False))
    auth, _ = runtime["operation_modules"](cfg)
    head = runtime["authorization_head"](cfg, raw, cid, auth)
    role = cfg["candidates"][cid]["role"]
    admission = runtime["parse"](runtime["bound_bytes"](cfg["admissionConfigurations"][cid]))
    seal = runtime["parse"](runtime["bound_bytes"](admission["rootfsSealBinding"]))
    policy = runtime["parse"](runtime["bound_bytes"](admission["framePolicyBinding"]))
    api.need(oci["root"] == policy["expectedOci"]["root"]
             and oci["process"]["args"] == policy["expectedOci"]["process"]["args"], "VM_D042_NATIVE_OCI_DRIFT")
    prepared = head["authorization"]["roles"][role]
    api.need(prepared["rootfsSealSha256"] == admission["rootfsSealBinding"]["sha256"]
             and prepared["framePolicySha256"] == admission["framePolicyBinding"]["sha256"],
             "VM_D042_COMPOSED_ADMISSION_DRIFT")
    historic = DELIVERY / "tools/semantic_cohort_admission/cohort-draft"
    module = runpy.run_path(str(DELIVERY / "scripts/prepare-r3-v40-window.py"))["controller"]("d042")
    with I.module_scope():
        sealer = module["load_sealer"](historic, C.sha((historic / "sources.json").read_bytes()))
        actual = sealer(Path(oci["root"]["path"]), admission["rootfsLimits"], module["Budget"]())
    api.need(module["V1"].effective_seal(actual) == seal, "VM_D042_NATIVE_FIRST_CREATE_SEAL_DRIFT")
    return {"configurationSha256": runtime["sha"](raw), "authorizationSha256": head["sha256"],
            "rootfsSeal": seal, "v52Sha256": cfg["sourceHash"], "bundleSha256": runtime["digest"](oci)}


def main(argv):
    runc = binary("runc")["path"]
    if "create" not in argv and "start" not in argv:
        os.execv(runc, [runc, *argv])
    if PROBE.is_file():
        runtime = runpy.run_path(str(DELIVERY / C.RUNTIME))
        operation, cid, options = runtime["arguments"](argv)
        api.need(operation == "create" and cid == C.document(api.private(PROBE))["containerId"],
                 "VM_D042_PROBE_SCOPE_DRIFT")
        config, observed = bundle_binding(options, cid)
        try:
            runtime["read"](config, private=False)
        except Exception as error:
            write(PROBE_RECEIPT, {**observed, "denial": str(error)})
            raise
        write(PROBE_RECEIPT, observed)
        return 1
    code = selected_code()
    runtime = runpy.run_path(str(code / "source" / C.RUNTIME))
    cfg, raw = runtime["load_configuration"](code / "runtime-configuration.json")
    runtime["verify_files"](cfg)
    operation, cid, options = runtime["arguments"](argv)
    if operation == "create":
        config, observed = bundle_binding(options, cid)
        try:
            binding = check_binding(runtime, cfg, raw, cid, config, observed)
        except Exception as error:
            raise RuntimeError(f"VM_D042_NATIVE_BINDING {observed}: {error}") from error
        write(receipt_path(code, cid, "create"), {**observed, **binding})
    else:
        observed = C.document(api.private(receipt_path(code, cid, "create")))
        root = str(Path(options["--root"]).resolve())
        api.need(observed["runtimeRoot"] == root and observed["configurationSha256"] == runtime["sha"](raw),
                 "VM_D042_NATIVE_RUNTIME_ROOT_DRIFT")
        bundle = Path(observed["bundleParent"]) / cid
        state = runtime["parse"](runtime["capture"]([cfg["runtimePath"], "--root", root, "state", cid]))
        api.need(state["id"] == cid and state["bundle"] == str(bundle) and state["status"] == "created"
                 and type(state["pid"]) is int and state["pid"] > 1, "VM_D042_NATIVE_CREATED_TASK_DRIFT")
        binding = check_binding(runtime, cfg, raw, cid, bundle / "config.json", observed)
        api.need(all(binding[key] == observed[key] for key in binding), "VM_D042_NATIVE_START_BINDING_DRIFT")
        write(receipt_path(code, cid, "start"), {**observed, "pid": state["pid"]})
    os.execv(runc, [runc, *argv])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
