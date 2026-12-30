"""Follow release entry points and local workflow calls, including YAML aliases."""
from pathlib import Path
import re
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
LABEL = "${{ vars.OUF_RUNNER_LABEL }}"
HOSTED = ("ubuntu-latest", "ubuntu-24.04", "windows-2022")
RELEASE = """
d213-databases gateway-release mcp-release-artifact-transport java-module-artifact-transport
onboarding-release-artifact-transport semantic-release-artifact-transport semantic-a2-cutover
semantic-database-migration mcp-module-release ingestion-module-release udp-module-release semantic-module-release
onboarding-module-release gateway-analysis-batch-module-release gateway-iam-adapter-module-release
gateway-authority-module-release gateway-source-api-module-release source-api-quota apisix-runtime-key
seaweedfs-cert-renewal
module-install
""".split()


def roots():
    paths = {name+".yml" for name in RELEASE}
    for path in (ROOT/"tools/site_profile").glob("*.py"):
        # A name after "/" is part of a file path, not a workflow to dispatch.
        paths.update(re.findall(r'(?<!/)["\x27]([\w-]+\.ya?ml)["\x27]', path.read_text(encoding="utf-8")))
    for folder in (ROOT/"scripts/a5", ROOT/"tools/release_kit"):
        for path in folder.glob("*.py"):
            paths.update(re.findall(r"(?:[.]/[.]github/workflows/|gh workflow run )([\w-]+\.ya?ml)", path.read_text(encoding="utf-8")))
    return paths


def check(folder, entries):
    visited, pending = set(), set(entries)
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        visited.add(name)
        raw = (folder/name).read_text(encoding="utf-8")
        pending.update(re.findall(r"(?:[.]/[.]github/workflows/|gh workflow run )([\w-]+\.ya?ml)", raw))
        for job, spec in yaml.safe_load(raw)["jobs"].items():
            if "uses" in spec:
                if not re.fullmatch(r"[.]/[.]github/workflows/[\w-]+\.ya?ml", spec["uses"]):
                    raise ValueError(f"{name}/{job}: workflow non verificabile")
                continue
            target = spec["runs-on"]
            if target in HOSTED:
                continue
            label = "${{ needs.intent.outputs.label }}" if name == "module-install.yml" else LABEL
            if target != ["self-hosted", "Linux", "X64", label]:
                raise ValueError(f"{name}/{job}: etichetta runner non conforme")
    return visited


class ReleasePath(unittest.TestCase):
    def test_reachable_jobs(self):
        check(ROOT/".github/workflows", roots())

    def test_nested_fixed_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder/"release.yml").write_text("jobs: {child: {uses: ./.github/workflows/nested.yml}}")
            (folder/"nested.yml").write_text("jobs: {apply: {runs-on: [self-hosted, Linux, X64, fixed]}}")
            with self.assertRaisesRegex(ValueError, "nested.yml/apply"):
                check(folder, {"release.yml"})
