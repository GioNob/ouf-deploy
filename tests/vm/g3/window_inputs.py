"""Rebind the existing v25 composition fixture to the disposable VM cohort."""
from pathlib import PurePosixPath

from tools.semantic_lease_kernel_migration import boot_dispatcher as api
from tools.semantic_provider_r3 import compose


def rebind(files, cids, settings, commands, python, docker):
    """Rebuild the subordinate hashes after binding the actual guest CIDs."""
    data = {name: compose.document(raw) for name, raw in files.items()}
    acceptance = data["acceptance"]
    prior = {role: row["containerId"] for role, row in acceptance["roles"].items()}
    for role, cid in cids.items():
        row = acceptance["roles"][role]
        row["containerId"] = data["rootfs"]["roles"][role]["containerId"] = cid
        context = data[f"{role}/context"]
        context["containerId"] = cid
        context["rootfsPath"] = str(PurePosixPath(context["rootfsPath"]).parent / cid)
        template = data[f"{role}/historicalTemplate"]
        template.update(pythonPath=python["path"], pythonHash=python["sha256"],
                        commands={k: v["path"] for k, v in commands.items()},
                        commandHashes={k: v["sha256"] for k, v in commands.items()})
        policy = compose.compile_policy(data[f"{role}/template"], data[f"{role}/launch"], context)
        data[f"{role}/policy"] = policy
        for key in ("context", "policy"):
            row["recipe"][key]["sha256"] = api.sha(api.canonical(data[f"{role}/{key}"]) + b"\n")
    successors = data["successors"]
    replacement = {prior[role]: cid for role, cid in cids.items()}
    for row in successors["containers"]:
        row["containerId"] = replacement[row["containerId"]]
    successors["transactions"] = {row["containerId"]: row["transaction"] for row in successors["containers"]}
    manifest = data["a2Manifest"]["manifest"]
    manifest["successors"] = successors
    prep = acceptance["preparationA"]["files"]
    for entry in manifest["filesCreated"]:
        if entry["path"] == prep["successors"]["path"]:
            entry["sha256"] = api.sha(api.canonical(successors) + b"\n")
            prep["successors"]["sha256"] = entry["sha256"]
    data["rootfs"]["aSuccessors"] = prep["successors"]
    prep["manifest"]["sha256"] = api.sha(api.canonical(data["a2Manifest"]) + b"\n")
    identity = data["identityProviderPeer"]
    identity["southbound"]["containerId"] = cids["southbound"]
    identity["peer"]["dockerBinding"] = docker
    profile = data["installationProfile"]
    profile.update({k: settings[k] for k in ("installationRef", "entityRef")})
    acceptance["profile"]["sha256"] = api.sha(api.canonical(profile) + b"\n")
    acceptance.update(trustPolicy=settings["anchorBinding"],
                      installationRef=settings["installationRef"], entityRef=settings["entityRef"])
    data["settings"].update(settings)
    return {name: api.canonical(doc) + b"\n" for name, doc in data.items()}
