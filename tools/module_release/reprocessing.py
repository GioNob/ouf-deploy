"""An exceptional, separately approved MCP session. No permit in the kit."""
import base64
import hashlib
import json
from pathlib import Path
import time

from .contract import SHA, matches, require

FILES = {"profile": "KEY_PROFILE_FILE", "permit": "PERMIT_FILE", "policy": "EXISTING_POLICY_FILE"}
PREFIX = "MCP_REPROCESSING_"
ROOT = "/reprocessing/"


def options(site, binds):
    spec = site.get("reprocessing", {"enabled": False})
    require(isinstance(spec, dict) and type(spec.get("enabled")) is bool, "REPROCESSING_OPTION")
    if not spec["enabled"]:
        require(set(spec) == {"enabled"}, "REPROCESSING_DISABLED")
        return {}
    require(set(spec) == {"enabled", "decisionRef", "sha256"}
            and matches(r"[a-zA-Z0-9._:/-]{1,200}", spec["decisionRef"])
            and isinstance(spec["sha256"], dict) and spec["sha256"].keys() == FILES.keys()
            and all(matches(SHA, pin) for pin in spec["sha256"].values()), "REPROCESSING_APPROVAL")
    env = {}
    for name, key in FILES.items():
        leaf = name+".json"
        binds.append(dict(source=site["root"]+"/mcp-reprocessing/"+leaf,
                          target=ROOT+leaf, mode="ro", sha256=spec["sha256"][name]))
        env[PREFIX+key] = ROOT+leaf
    env[PREFIX+"KEY_PROFILE_SHA256"] = spec["sha256"]["profile"]
    return env


def check_permit(p):
    """Check scope and freshness again at installation. MCP verifies the signatures."""
    env = {r["name"]: r["value"] for r in p["install"].get("env", []) if r["name"].startswith(PREFIX)}
    binds = [b for b in p["install"].get("binds", []) if b["target"].startswith(ROOT)]
    approval = p["generation"].get("reprocessing")
    if not approval:
        require(not env and not binds, "REPROCESSING_DISABLED")
        return
    wanted = []
    site = dict(root=Path(p["journal"]).parent.as_posix(), reprocessing=approval["option"])
    require(env == options(site, wanted) and wanted == binds and len(binds) == 3, "REPROCESSING_BINDING")
    for row in binds:
        path = Path(row["source"])
        require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 1 << 20
                and hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], "REPROCESSING_FILE")
    envelope = json.loads((Path(site["root"])/"mcp-reprocessing/permit.json").read_bytes())
    permit = json.loads(base64.b64decode(envelope["payload"], validate=True))
    require(envelope["intent"]["role"] == "DEPLOYMENT_INTENT"
            and envelope["approval"]["role"] == "FINAL_DEPLOYMENT_APPROVAL"
            and permit["schema"] == "ouf.mcp-semantic-reprocessing-session.v1"
            and permit["decisionRef"] == approval["option"]["decisionRef"]
            and permit["installationRef"] == approval["installation"] and permit["tenantId"] == approval["tenant"]
            and permit["keyProfileHash"] == env[PREFIX+"KEY_PROFILE_SHA256"]
            and permit["issuedAt"] <= time.time() < permit["expiresAt"]
            and permit["owner"] == "semantic" and permit["capabilityId"] == "ouf.semantic.propose"
            and permit["maximumNewToolCalls"] == 1, "REPROCESSING_SCOPE")
