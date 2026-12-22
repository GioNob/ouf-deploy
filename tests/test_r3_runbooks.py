"""R3 runbook contracts for shared deliveries, pinned LF blobs, and full closure."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import gen_r3_runbook_delivery as generation
finally:
    sys.path.remove(str(ROOT / "scripts"))

RUNBOOK_DIR = ROOT / "ops/vps"
D115_TEMPLATE = "ops/vps/r3-v40-adapter-transition.sh.in"
D115_FILES = {D115_TEMPLATE, "scripts/issue-semantic-provider-acceptance-v51.py",
              "scripts/issue-semantic-provider-operation-authorization.py",
              "tools/semantic_provider_r3/adapter_transition.py", "tools/semantic_provider_r3/compose.py",
              "tools/semantic_provider_r3/upgrade.py"}
LEGACY_RUNBOOKS = (
    *(RUNBOOK_DIR / f"r3-{action}.sh" for action in ("issue", "install", "restore")),
    *(RUNBOOK_DIR / f"r3-{action}-v{version}.sh" for version in range(2, 10)
      for action in ("issue", "upgrade")),
)
FETCH = re.compile(r"^  fetch (\S+) ([0-9a-f]{64})$", re.M)
PIN = re.compile(r"^C=([0-9a-f]{40})$", re.M)
# These host-side tools evolve independently. Legacy runbooks fetch their pinned blobs.
VERSIONED_TOOLS = {"tools/semantic_provider_r3/" + name for name in
                   ("compose.py", "install_common.py", "operate.py")}
VERSIONED_TOOLS.add("tools/semantic_provider_routes/quota_b1.py")
# Historical delivery of the issuer/installer/restore entrypoints (traced with the real interpreter,
# task-41c review) plus the 29b switch boundary reused unchanged by install_common.native_switch.
LEGACY_CLOSURE = {
    "scripts/issue-semantic-provider-operation-authorization.py",
    "scripts/install-semantic-provider-r3.py", "scripts/restore-semantic-provider-r3.py",
    "ops/vps/r3-settings.json",
    "tools/semantic_acceptance_v51/__init__.py", "tools/semantic_acceptance_v51/issuance.py",
    "tools/semantic_b1_acceptance/__init__.py", "tools/semantic_b1_acceptance/acceptance.py",
    "tools/semantic_b1b2_authority/__init__.py", "tools/semantic_b1b2_authority/authority.py",
    "tools/semantic_frame_compiler/compile_creation_frame_policy.py",
    # D-107 host-side quota migration and observer build dependencies.
    "tools/semantic_frame_compiler/build_frame_observer_v2.py", "tools/semantic_frame_compiler/quota_policy.py",
    "tools/semantic_provider_config/observation.py", "tools/semantic_provider_r3/quota_observer.py",
    "tools/semantic_provider_routes/publication.py",
    "tools/semantic_provider_routes/quota_b1.py", "tools/semantic_provider_routes/quota_migration.py",
    "tools/semantic_provider_routes/quota_release.py", "tools/semantic_provider_routes/quota_window.py",
    "tools/semantic_provider_admission_v2/__init__.py", "tools/semantic_provider_admission_v2/broker_v2.py",
    "tools/semantic_provider_admission_v2/consumption_v2.py", "tools/semantic_provider_admission_v2/driver_v7.py",
    "tools/semantic_provider_admission_v2/evidence_v2.py", "tools/semantic_provider_admission_v2/preparer_v2.py",
    "tools/semantic_provider_admission_v2/reauthorization_v2.py",
    "tools/semantic_provider_operation/__init__.py", "tools/semantic_provider_operation/authorization.py",
    "tools/semantic_provider_r3/__init__.py", "tools/semantic_provider_r3/compose.py",
    "tools/semantic_provider_r3/install_common.py",
    "tools/semantic_provider_r3/operate.py", "scripts/operate-semantic-provider-r3.py",
    # D-047 (task-59): volatile restore before start, plus the unchanged rootfs v3 modules it imports.
    "tools/semantic_provider_r3/volatile_restore.py",
    "scripts/prepare-semantic-provider-b1-rootfs-v3.py", "scripts/prepare-semantic-provider-b1-rootfs.py",
    "tools/semantic_image_rootfs/prepare_provider_image_rootfs.py",
    "tools/semantic_stopped_rootfs/stopped_rootfs_comparison.py",
    "tools/semantic_stopped_rootfs/rootfs_difference_report.py",
    "tools/semantic_stopped_rootfs/rootfs_image_equivalence.py",
    # D-050 (task-65): governed lease-kernel migration, delivered for r3-lease-kernel.sh.
    "scripts/migrate-semantic-lease-kernel.py",
    # D-051 (task-67): v13 identity-provider overlay (imported by compose) and its read-only reader.
    "tools/semantic_provider_r3/identity_overlay_v13.py", "tools/semantic_provider_r3/read_identity_provider_v13.py",
    # D-053.3: v16 driver-denial overlay, imported by compose and by install_common (operate/probe).
    "tools/semantic_provider_r3/driver_denial_overlay_v16.py",
    # R-030 (task-74): v17 driver budget overlay and its pinned installation input.
    "tools/semantic_provider_r3/driver_budget_v17.py", "ops/vps/r3-driver-budget.json",
    # R-022 (task-76/77/78): v18 lease renewal and observability overlays and their pinned input.
    "tools/semantic_provider_r3/lease_renewal_v18.py", "tools/semantic_provider_r3/lease_renewal_overlay_v18.py",
    "tools/semantic_provider_r3/lease_observability_overlay_v18.py", "ops/vps/r3-lease-renewal.json",
    # R-031 (task-81): supersession gate imported by the issuer.
    "tools/semantic_provider_operation/supersede_gate.py",
    # R-031 (task-82): v19 runtime overlay (kill/delete passthrough on proven-absent terminal epochs).
    "tools/semantic_provider_r3/runtime_absent_overlay_v19.py",
    # R-022 (task-90): v20 DNS UDP retransmission overlay.
    "tools/semantic_provider_r3/dns_retransmit_overlay_v20.py",
    # R-022 (task-97): v21 renewal timing observability overlay.
    "tools/semantic_provider_r3/lease_timing_overlay_v21.py",
    # R-022 (task-104): v22 renewal band, composed budgets, parallel DNS and its input.
    "tools/semantic_provider_r3/renewal_overlay_v22.py", "tools/semantic_provider_r3/dns_parallel_overlay_v22.py",
    "ops/vps/r3-lease-renewal-v22.json",
    # R-022 (task-105): v23 DNS cache rollover overlay.
    "tools/semantic_provider_r3/cache_rollover_overlay_v23.py",
    # R-022 (task-109): v24 supervised cache wait overlay.
    "tools/semantic_provider_r3/cache_watch_overlay_v24.py",
    # R-002 (task-07…13d): v25 stable Semantic identity overlay, input preparer and lease renewal input.
    "tools/semantic_provider_r3/semantic_overlay_v25.py", "scripts/prepare-semantic-provider-r3-v25-inputs.py",
    "ops/vps/r3-lease-renewal-v25.json",
    # R-002 (task-13f): v26 = v25 code with the ingress tick budget at 2.5 s (chain verification inside the budget).
    "ops/vps/r3-lease-renewal-v26.json",
    # R-002 (task-13h/13i): v27 = signature memo and committed-renewal ingress tick, v25 parameters.
    "ops/vps/r3-lease-renewal-v27.json", "tools/semantic_provider_r3/ingress_memo_overlay_v27.py",
    *("tools/semantic_lease_kernel_migration/" + n for n in (
        "__init__.py", "boot_dispatcher.py", "boot_runner_v2.py", "cli.py", "migration.py", "native.py")),
    "tools/semantic_provider_r3/upgrade.py", "scripts/upgrade-semantic-provider-r3.py",
    "tools/semantic_runtime_v51_install/__init__.py", "tools/semantic_runtime_v51_install/common.py",
    "tools/semantic_transaction_profiles/guarded_runtime_switch.py",
    "tools/semantic_transaction_profiles/authenticate_provider_transaction.py",
    "tools/semantic_transaction_profiles/assemble_provider_profiles.py",
    "tools/semantic_transaction_profiles/publish_provider_transaction.py",
    *("tools/semantic_cohort_admission/cohort-draft/tools/" + n + ".py" for n in (
        "semantic_provider_deployment_authentication", "semantic_provider_deployment_protocol",
        "semantic_provider_preexec", "semantic_provider_deployment_admission", "materialize_semantic_shared_faces",
        "materialize_southbound_kernel", "semantic_provider_preexec_native", "semantic_provider_peer_bindings",
        "semantic_provider_lease_coordination", "semantic_provider_lease_nft")),
}


def blob(rev, path):
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{rev}:{path}"], capture_output=True, check=True).stdout


CURRENT_RUNBOOKS = generation.current_books()
RUNBOOK_GROUPS = (CURRENT_RUNBOOKS[:1], CURRENT_RUNBOOKS[1:], LEGACY_RUNBOOKS)


class R3Runbooks(unittest.TestCase):
    def setUp(self):
        self.texts = {path: path.read_text(encoding="utf-8") for group in RUNBOOK_GROUPS for path in group}
        self.deliveries = {path: FETCH.findall(text) for path, text in self.texts.items()}

    def test_same_delivery_within_each_generation(self):
        for reference, *others in RUNBOOK_GROUPS:
            self.assertTrue(self.deliveries[reference], reference.name)
            for other in others:
                with self.subTest(reference=reference.name, wrapper=other.name):
                    self.assertEqual(self.deliveries[reference], self.deliveries[other])

    def test_legacy_delivery_matches_its_historical_contract(self):
        sys.path.insert(0, str(ROOT))
        try:
            from tools.semantic_provider_r3 import compose as C
        finally:
            sys.path.remove(str(ROOT))
        expected = (LEGACY_CLOSURE | set(C.SOURCE_INPUTS) | set(C.SOURCE_INPUTS_V6) | set(C.SOURCE_INPUTS_V11)
                    | set(C.SOURCE_INPUTS_V12) | set(C.SOURCE_INPUTS_V13)
                    | set(C.SOURCE_INPUTS_V15) | set(C.SOURCE_INPUTS_V16)
                    | set(C.SOURCE_INPUTS_V17) | set(C.SOURCE_INPUTS_V18) | set(C.SOURCE_INPUTS_V19)
                    | set(C.SOURCE_INPUTS_V20) | set(C.SOURCE_INPUTS_V21) | set(C.SOURCE_INPUTS_V22)
                    | set(C.SOURCE_INPUTS_V23) | set(C.SOURCE_INPUTS_V24) | set(C.SOURCE_INPUTS_V25))
        self.assertEqual({path for path, _ in self.deliveries[LEGACY_RUNBOOKS[0]]}, expected)

    def test_current_delivery_contains_imports_of_every_pinned_python_file(self):
        for wrapper in CURRENT_RUNBOOKS:
            commit = PIN.search(self.texts[wrapper])[1]
            delivered = set(dict(self.deliveries[wrapper]))
            with self.subTest(wrapper=wrapper.name), generation.git_sources(commit) as sources:
                graph = generation.ImportClosure(sources)
                for path in sorted(p for p in delivered if p.endswith(".py")):
                    with self.subTest(importer=path):
                        self.assertEqual(graph.dependencies(path) - delivered, set())

    def test_current_delivery_matches_generated_union(self):
        texts = {path.name: self.texts[path] for path in CURRENT_RUNBOOKS}
        installer = RUNBOOK_DIR / generation.AUTOSTART
        texts[installer.name] = installer.read_text(encoding="utf-8")
        for commit in {PIN.search(text)[1] for text in texts.values()}:
            with generation.git_sources(commit) as sources:
                rendered = generation.render(sources, texts)
            for name, text in rendered.items():
                if PIN.search(texts[name])[1] == commit:
                    with self.subTest(wrapper=name):
                        self.assertEqual(texts[name], text)

    def test_sealed_hashes_are_lf_blobs_at_head(self):
        candidates = json.loads((ROOT / "tests/fixtures/r3-g3-candidate-source-sha256.json").read_bytes())
        for path, digest in self.deliveries[LEGACY_RUNBOOKS[0]]:
            if path in candidates:
                raw = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
                self.assertEqual(hashlib.sha256(raw).hexdigest(), candidates[path], path)
                continue
            if path in VERSIONED_TOOLS:
                continue
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256(blob("HEAD", path)).hexdigest(), digest)

    def test_semantic_t2_windows_a_and_b_match_reviewed_wrappers(self):
        # Rendered from task 88 (row-model ENV guard): the sealed delivery carries its books.
        # 47 and 48 come from the quota-aware delivery of the #93/#88 pair (task 236).
        first = ("e2d7cb0227889876437608f1f9d648b7c887f336",
                 "eee55979d141fd6e35808d0f01de55158022b0f37ae3a9c0162ea4ee94cc19c5")
        pair = ("155f2f037f2257ec3c22bcee3e483b378d62c705",
                "8e04f19e3452214f213b466afa4fd71b9a5ae679f034158908f9e930e7f04a11")
        pin = runpy.run_path(str(ROOT / "scripts/pin-semantic-t2-a2.py"))
        for sequence, (source, manifest) in ((46, first), (47, pair), (48, pair)):
            template = blob(source, "ops/vps/r3-semantic-t2.sh.in").decode("ascii")
            for operation in ("issue", "upgrade"):
                path = RUNBOOK_DIR / f"r3-{operation}-v{sequence}.sh"
                with self.subTest(wrapper=path.name):
                    expected = pin["release_wrapper"](template, source, manifest, operation, sequence)
                    self.assertEqual(path.read_bytes(), expected)

    def test_d115_template_pins_its_own_candidate(self):
        stage = runpy.run_path(str(ROOT / "scripts/stage-r3-v40-adapter-controllers.py"))
        candidates = stage["candidate_sources"]()
        self.assertEqual(candidates.keys(), D115_FILES)
        text = candidates[D115_TEMPLATE].decode()
        for marker in ("--adapter-transition", "--supersede", "@R3_INPUTS_SHA256@", "@DELIVERY_MANIFEST_SHA256@"):
            self.assertIn(marker, text)
        for operation in ("issue", "upgrade"):
            self.assertNotIn((RUNBOOK_DIR / f"r3-{operation}-v40.sh").name, text)

    def test_pinned_commit_serves_the_same_blobs(self):
        for group in RUNBOOK_GROUPS:
            reference = group[0]
            with self.subTest(reference=reference.name):
                pins = set()
                for wrapper in group:
                    matches = PIN.findall(self.texts[wrapper])
                    self.assertEqual(len(matches), 1, wrapper.name)
                    pins.add(matches[0])
                self.assertEqual(len(pins), 1, pins)
                commit = pins.pop()
                self.assertNotEqual(commit, "0" * 40)
                for path, digest in self.deliveries[reference]:
                    with self.subTest(path=path):
                        self.assertEqual(hashlib.sha256(blob(commit, path)).hexdigest(), digest)

    def test_no_container_start_or_restart_policy(self):
        for text in self.texts.values():
            for word in ("docker start", "docker update", "docker run", "--restart"):
                self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
