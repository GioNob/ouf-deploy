"""Use the VPS delivery entry point with the real runner commit in the guest."""
import hashlib
import json
import os
import stat
import subprocess
import sys


def exercise_delivery(root):
    repo = root / "delivery-checkout"
    pin = (root / "delivery-pin").read_text().strip()
    parent = root / "delivered"
    parent.mkdir(mode=0o700)
    subprocess.run(["git", "-C", repo, "-c", "core.autocrlf=false", "checkout", "--detach", pin],
                   check=True, stdout=subprocess.DEVNULL, timeout=45)
    wrapper = root / "source/ops/vps/r3-g3-delivery.sh"
    deliver = ["bash", wrapper, "--repo", repo, "--destination", parent, "--commit", pin]
    env = {**os.environ, "OUF_PYTHON": sys.executable}

    def run_delivery():
        return subprocess.check_output(deliver, env=env, timeout=20)

    marker = repo / "g3-vm-untracked"
    marker.touch(exist_ok=False)
    rejected = subprocess.run(deliver, env=env, capture_output=True, timeout=20)
    assert rejected.returncode != 0 and rejected.stderr.strip() == b"R3_G3_DELIVERY_DIRTY"
    assert not list(parent.iterdir()), "dirty checkout produced an output"
    marker.unlink()

    first = run_delivery()
    assert first == run_delivery(), "delivery receipt changed on repeat"
    receipt = json.loads(first)
    tree = parent / pin
    binding = receipt["deliveryManifest"]
    path = tree / "delivery-manifest.json"
    raw = path.read_bytes()
    assert receipt["delivery"] == str(tree) and binding == {
        "path": str(path), "sha256": hashlib.sha256(raw).hexdigest(),
    }
    manifest = json.loads(raw)
    assert manifest["schema"] == "ouf.r3-g3-delivery/v1" and manifest["commit"] == pin
    assert {file.relative_to(tree).as_posix() for file in tree.rglob("*") if file.is_file()} == {
        path.name, *(row["path"] for row in manifest["files"]),
    }
    for file in (tree, *tree.rglob("*")):
        info = file.lstat()
        assert info.st_uid == info.st_gid == 0
        assert stat.S_IMODE(info.st_mode) == (0o700 if file.is_dir() else 0o600)
    for row in manifest["files"]:
        file = tree / row["path"]
        blob = subprocess.check_output(["git", "-C", repo, "cat-file", "blob", f"{pin}:{row['path']}"],
                                       timeout=5)
        assert file.read_bytes() == blob and hashlib.sha256(blob).hexdigest() == row["sha256"]
    for entry in ("compose-semantic-lease-kernel-g3", "g3-window", "migrate-semantic-lease-kernel",
                  "observe-semantic-lease-kernel-g3", "issue-semantic-provider-operation-authorization",
                  "upgrade-semantic-provider-r3", "operate-semantic-provider-r3",
                  "probe-semantic-provider-c", "reboot-receipt"):
        subprocess.run([sys.executable, "-I", "-B", tree / f"scripts/{entry}.py", "--help"],
                       check=True, stdout=subprocess.DEVNULL, timeout=10)
    subprocess.run([sys.executable, "-I", "-B", "-c",
                    'import runpy,sys; sys.path.insert(0,"."); runpy.run_module('
                    '"tools.semantic_lease_kernel_migration.g3_reconcile", run_name="__main__")',
                    "--help"], cwd=tree, check=True, stdout=subprocess.DEVNULL, timeout=10)
    return {"commit": pin, "manifestSha256": binding["sha256"], "files": len(manifest["files"])}
